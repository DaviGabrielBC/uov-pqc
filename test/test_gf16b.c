// build: once
// M4 -- src/gf16-batch-ops.h: batched ("Macaulay") operations over GF(16).
//
// Layout: m polynomials are handled at once. A "slot" holds the m coefficients
// of one matrix position, one per polynomial: a packed vector of m elements
// (m/2 bytes).
//   - upper-triangular dim x dim (P1, P3): slots of the triangle row by row,
//     (0,0), (0,1), ..., (0,dim-1), (1,1), ...
//   - v x m (P2, S, and the output C of trimat_madd / trimatT_madd): slots row by row, (j,c) at j*m + c
//   - O: ONE v x m matrix (not batched), column by column, like in M3.
//
// Every function is compared with an independent model that handles each
// polynomial separately and finds slots by counting (not with tri_idx).

#include <stdint.h>
#include "gf16-batch-ops.h"
#include "check.h"

// Switch each block on once the function exists in src/gf16-batch-ops.h.
// (Turn one off temporarily if you want to run the others while writing it.)
#define TEST_TRIMAT_MADD 1
#define TEST_TRIMATT_MADD 1
#define TEST_UPPER_OTM 1
#define TEST_VT_MAT 1
#define TEST_TRAPDOOR 1     // needs every function above: the whole of M4 working together

// ---- Independent models ----------------------------------------------------

static unsigned model_get(const uint8_t *v, unsigned i) {
    return (v[i >> 1] >> (4u * (i & 1u))) & 0xFu;
}

static unsigned model_mul(unsigned a, unsigned b) {
    unsigned r = 0;
    a &= 0xFu;
    b &= 0xFu;
    for (unsigned i = 0; i < 4; i++) {
        if ((b >> i) & 1u) {
            r ^= a << i;
        }
    }
    for (unsigned d = 6; d >= 4; d--) {
        if ((r >> d) & 1u) {
            r ^= 0x13u << (d - 4);
        }
    }
    return r;
}

// Slot numbers of a dim x dim upper triangle, found by counting it row by row
// (filled once per size, so the models below stay independent of tri_idx).
static unsigned slot_of[96][96];
static unsigned slot_dim = 0;
static void model_count_slots(unsigned dim) {
    if (slot_dim == dim) {
        return;
    }
    unsigned n = 0;
    for (unsigned r = 0; r < dim; r++) {
        for (unsigned c = r; c < dim; c++) {
            slot_of[r][c] = n++;
        }
    }
    slot_dim = dim;
}

// Coefficient of polynomial i at position (j, k) of a batched upper triangle.
static unsigned model_tri_coef(const uint8_t *P, unsigned dim, unsigned m, unsigned i, unsigned j, unsigned k) {
    model_count_slots(dim);
    return model_get(P + slot_of[j][k] * (m / 2), i);
}

// Value of polynomial i at x: sum over j <= k of P_i[j][k] * x_j * x_k.
static unsigned model_quad(const uint8_t *P, const uint8_t *x, unsigned dim, unsigned m, unsigned i) {
    unsigned acc = 0;
    for (unsigned j = 0; j < dim; j++) {
        for (unsigned k = j; k < dim; k++) {
            acc ^= model_mul(model_tri_coef(P, dim, m, i, j, k), model_mul(model_get(x, j), model_get(x, k)));
        }
    }
    return acc;
}

// Element (k, c) of the single column-stored v x m matrix O.
static unsigned model_O(const uint8_t *O, unsigned v, unsigned k, unsigned c) {
    return model_get(O + c * (v / 2), k);
}

// Element i of slot (j, c) of a v x m batched matrix stored row by row.
static unsigned model_rect(const uint8_t *C, unsigned m, unsigned i, unsigned j, unsigned c) {
    return model_get(C + (j * m + c) * (m / 2), i);
}

// Polynomial i of the whole P at s = (s_v, s_o): the three blocks of
//   [ P1 P2 ]
//   [  0 P3 ]
// summed one term at a time. Independent of every function in gf16-batch-ops.h.
static unsigned model_P(const uint8_t *P1, const uint8_t *P2, const uint8_t *P3, const uint8_t *s_v,
                        const uint8_t *s_o, unsigned v, unsigned m, unsigned i) {
    unsigned acc = model_quad(P1, s_v, v, m, i);
    for (unsigned j = 0; j < v; j++) {
        for (unsigned k = 0; k < m; k++) {
            acc ^= model_mul(model_rect(P2, m, i, j, k), model_mul(model_get(s_v, j), model_get(s_o, k)));
        }
    }
    return acc ^ model_quad(P3, s_o, m, m, i);
}

// Small deterministic generator (not cryptographic, and deliberately not a
// xorshift: see test_gf16m.c).
static uint32_t rng_state = 0x13579BDFu;
static uint8_t rnd(void) {
    rng_state = rng_state * 1103515245u + 12345u;
    return (uint8_t)(rng_state >> 24);
}

static void fill(uint8_t *v, unsigned nbytes) {
    for (unsigned k = 0; k < nbytes; k++) {
        v[k] = rnd();
    }
}

static void copy(uint8_t *dst, const uint8_t *src, unsigned nbytes) {
    for (unsigned k = 0; k < nbytes; k++) {
        dst[k] = src[k];
    }
}

// Buffers big enough for uov-Is: v = 96, m = 64.
#define V_MAX 96
#define M_MAX 64
#define TRI_BYTES (V_MAX * (V_MAX + 1) / 2 * (M_MAX / 2))   // P1: 148 992 bytes
#define RECT_BYTES (V_MAX * M_MAX * (M_MAX / 2))            // C:  196 608 bytes
static uint8_t P[TRI_BYTES], P_copy[TRI_BYTES];
static uint8_t O[V_MAX * M_MAX / 2], O_copy[V_MAX * M_MAX / 2];
static uint8_t C[RECT_BYTES], C0[RECT_BYTES];
#define L_BYTES (M_MAX * (M_MAX / 2))                       // L: 2 048 bytes
static uint8_t L[L_BYTES + 64], L_copy[L_BYTES + 64];       // + 64: canary after a full-size L
static uint8_t P3[M_MAX * (M_MAX + 1) / 2 * (M_MAX / 2)];   // P3: 66 560 bytes

int main(void) {
    // =====================================================================
    // gf16b_tri_idx: slot number of (j, k) in a dim x dim upper triangle
    // =====================================================================
    CHECK_EQ(gf16b_tri_idx(0, 0, 3), 0);
    CHECK_EQ(gf16b_tri_idx(0, 2, 3), 2);
    CHECK_EQ(gf16b_tri_idx(1, 1, 3), 3);
    CHECK_EQ(gf16b_tri_idx(2, 2, 3), 5);
    CHECK_EQ(gf16b_tri_idx(2, 3, 4), 8);
    for (unsigned dim = 1; dim <= V_MAX; dim++) {
        unsigned bad = 0, n = 0;
        for (unsigned j = 0; j < dim; j++) {
            for (unsigned k = j; k < dim; k++) {
                bad += gf16b_tri_idx(j, k, dim) != n++;
            }
        }
        CHECK_EQ(bad, 0);
    }

    // =====================================================================
    // gf16b_quad_eval: y_i = x^T P_i x for every polynomial i
    // =====================================================================
    {
        // 2 polynomials, dim 2: P1_0 = [1 3; . 5], P1_1 = [2 4; . 6], x = (2, 3)  ->  y = (12, 14)
        const uint8_t tp[3] = {0x21, 0x43, 0x65}, tx[1] = {0x32};
        uint8_t y[1] = {0xFF};
        gf16b_quad_eval(y, tp, tx, 2, 2);
        CHECK_EQ(y[0], 0xEC);
    }
    {
        static const unsigned dims[] = {2, 4, 64, 96};
        static const unsigned ms[] = {2, 64};
        uint8_t x[V_MAX / 2], x_copy[V_MAX / 2], y[M_MAX / 2];
        for (unsigned a = 0; a < 4; a++) {
            for (unsigned b = 0; b < 2; b++) {
                unsigned dim = dims[a], m = ms[b], tri = dim * (dim + 1) / 2 * (m / 2);
                for (unsigned t = 0; t < 3; t++) {
                    fill(P, tri);
                    fill(x, dim / 2);
                    copy(P_copy, P, tri);
                    copy(x_copy, x, dim / 2);
                    fill(y, m / 2);                                   // garbage on purpose
                    gf16b_quad_eval(y, P, x, dim, m);
                    unsigned bad = 0;
                    for (unsigned i = 0; i < m; i++) {
                        bad += model_get(y, i) != model_quad(P, x, dim, m, i);
                    }
                    CHECK_EQ(bad, 0);
                    CHECK_MEM_EQ(P, P_copy, tri);                     // inputs untouched
                    CHECK_MEM_EQ(x, x_copy, dim / 2);
                }
            }
        }
    }

    // =====================================================================
    // gf16b_quad_madd: y_i += x^T P_i x (keeps what y already holds)
    // =====================================================================
    {
        // Same example as quad_eval, y starts at (1, 2):  y = (12 + 1, 14 + 2) = (13, 12)
        const uint8_t tp[3] = {0x21, 0x43, 0x65}, tx[1] = {0x32};
        uint8_t y[1] = {0x21};
        gf16b_quad_madd(y, tp, tx, 2, 2);
        CHECK_EQ(y[0], 0xCD);
    }
    {
        static const unsigned dims[] = {2, 4, 64, 96};
        static const unsigned ms[] = {2, 64};
        uint8_t x[V_MAX / 2], x_copy[V_MAX / 2], y[M_MAX / 2], y0[M_MAX / 2];
        for (unsigned a = 0; a < 4; a++) {
            for (unsigned b = 0; b < 2; b++) {
                unsigned dim = dims[a], m = ms[b], tri = dim * (dim + 1) / 2 * (m / 2);
                for (unsigned t = 0; t < 2; t++) {
                    fill(P, tri);
                    fill(x, dim / 2);
                    fill(y0, m / 2);                                  // what y holds before
                    copy(P_copy, P, tri);
                    copy(x_copy, x, dim / 2);
                    copy(y, y0, m / 2);
                    gf16b_quad_madd(y, P, x, dim, m);
                    unsigned bad = 0;
                    for (unsigned i = 0; i < m; i++) {
                        bad += model_get(y, i) != (model_get(y0, i) ^ model_quad(P, x, dim, m, i));
                    }
                    CHECK_EQ(bad, 0);
                    CHECK_MEM_EQ(P, P_copy, tri);                     // inputs untouched
                    CHECK_MEM_EQ(x, x_copy, dim / 2);
                }
            }
        }
    }

    // =====================================================================
    // gf16b_bilinear_madd: y_i += x^T P2_i z, P2 is v x m (x has v elements, z has m)
    // =====================================================================
    {
        // 2 polynomials, v = m = 2: P2_0 = [1 2; 3 4], P2_1 = [5 6; 7 8], x = (2, 3), z = (1, 2)
        // y_0 = 2*1*1 + 2*2*2 + 3*3*1 + 3*4*2 = 2 + 8 + 5 + 11 = 4
        // y_1 = 2*5*1 + 2*6*2 + 3*7*1 + 3*8*2 = 10 + 11 + 9 + 5 = 13
        const uint8_t tp[4] = {0x51, 0x62, 0x73, 0x84}, tx[1] = {0x32}, tz[1] = {0x21};
        uint8_t y[1] = {0x00};
        gf16b_bilinear_madd(y, tp, tx, tz, 2, 2);
        CHECK_EQ(y[0], 0xD4);
        y[0] = 0x21;                                                  // adds onto (1, 2): (5, 15)
        gf16b_bilinear_madd(y, tp, tx, tz, 2, 2);
        CHECK_EQ(y[0], 0xF5);
    }
    {
        static const unsigned vs[] = {2, 4, 2, 96};
        static const unsigned ms[] = {2, 2, 64, 64};
        uint8_t x[V_MAX / 2], x_copy[V_MAX / 2], z[M_MAX / 2], z_copy[M_MAX / 2], y[M_MAX / 2], y0[M_MAX / 2];
        for (unsigned a = 0; a < 4; a++) {
            unsigned v = vs[a], m = ms[a], rect = v * m * (m / 2);
            for (unsigned t = 0; t < 2; t++) {
                fill(C, rect);                                        // C plays P2 here
                fill(x, v / 2);
                fill(z, m / 2);
                fill(y0, m / 2);
                copy(C0, C, rect);
                copy(x_copy, x, v / 2);
                copy(z_copy, z, m / 2);
                copy(y, y0, m / 2);
                gf16b_bilinear_madd(y, C, x, z, v, m);
                unsigned bad = 0;
                for (unsigned i = 0; i < m; i++) {
                    unsigned acc = model_get(y0, i);
                    for (unsigned j = 0; j < v; j++) {
                        for (unsigned c = 0; c < m; c++) {
                            acc ^= model_mul(model_rect(C, m, i, j, c), model_mul(model_get(x, j), model_get(z, c)));
                        }
                    }
                    bad += model_get(y, i) != acc;
                }
                CHECK_EQ(bad, 0);
                CHECK_MEM_EQ(C, C0, rect);                            // inputs untouched
                CHECK_MEM_EQ(x, x_copy, v / 2);
                CHECK_MEM_EQ(z, z_copy, m / 2);
            }
        }
    }

    // =====================================================================
    // gf16b_sym_mulv: w = (P1 + P1^T)·v for every polynomial (the diagonal cancels)
    // =====================================================================
    {
        // 2 polynomials, dim 3: P1_0 = [1 2 3; . 4 5; . . 6], P1_1 = [7 8 9; . 10 11; . . 12], v = (1, 2, 3)
        // With P1 = [a b c; . d e; . . f]:  w_0 = b·v1 + c·v2,  w_1 = b·v0 + e·v2,  w_2 = c·v0 + e·v1
        //   poly 0: (2·2 + 3·3,  2·1 + 5·3,  3·1 + 5·2)  = (4+5, 2+15, 3+10) = (1, 13, 9)
        //   poly 1: (8·2 + 9·3,  8·1 + 11·3, 9·1 + 11·2) = (3+8, 8+14, 9+5)  = (11, 6, 12)
        const uint8_t tp[6] = {0x71, 0x82, 0x93, 0xA4, 0xB5, 0xC6}, tv[2] = {0x21, 0x03};
        uint8_t tw[3] = {0xFF, 0xFF, 0xFF};                           // garbage on purpose
        gf16b_sym_mulv(tw, tp, tv, 3, 2);
        const uint8_t want[3] = {0xB1, 0x6D, 0xC9};
        CHECK_MEM_EQ(tw, want, 3);
    }
    {
        static const unsigned dims[] = {2, 4, 64, 96};
        static const unsigned ms[] = {2, 64};
        static uint8_t w[V_MAX * (M_MAX / 2) + 16];
        uint8_t x[V_MAX / 2], x_copy[V_MAX / 2];
        for (unsigned a = 0; a < 4; a++) {
            for (unsigned b = 0; b < 2; b++) {
                unsigned dim = dims[a], m = ms[b], tri = dim * (dim + 1) / 2 * (m / 2), wlen = dim * (m / 2);
                for (unsigned t = 0; t < 2; t++) {
                    fill(P, tri);
                    fill(x, dim / 2);
                    copy(P_copy, P, tri);
                    copy(x_copy, x, dim / 2);
                    for (unsigned k = 0; k < wlen + 16; k++) {
                        w[k] = 0xA5;                                  // garbage in w, canary after it
                    }
                    gf16b_sym_mulv(w, P, x, dim, m);
                    unsigned bad = 0, past = 0;
                    for (unsigned i = 0; i < m; i++) {
                        for (unsigned k = 0; k < dim; k++) {          // w_k = sum over j != k of (P1 + P1^T)[k][j]·x_j
                            unsigned acc = 0;
                            for (unsigned j = 0; j < dim; j++) {
                                if (j != k) {
                                    unsigned c = j < k ? model_tri_coef(P, dim, m, i, j, k) : model_tri_coef(P, dim, m, i, k, j);
                                    acc ^= model_mul(c, model_get(x, j));
                                }
                            }
                            bad += model_get(w + k * (m / 2), i) != acc;
                        }
                    }
                    for (unsigned k = wlen; k < wlen + 16; k++) {
                        past += w[k] != 0xA5;
                    }
                    CHECK_EQ(bad, 0);
                    CHECK_EQ(past, 0);
                    CHECK_MEM_EQ(P, P_copy, tri);                     // inputs untouched
                    CHECK_MEM_EQ(x, x_copy, dim / 2);
                }
            }
        }
    }

#ifdef TEST_TRIMAT_MADD
    // =====================================================================
    // gf16b_trimat_madd: C[j][c] += sum_{k=j..v-1} O[k][c] * P1[j][k], every polynomial
    // =====================================================================
    {
        // 2 polynomials, v = m = 2: P1_0 = [1 3; . 5], P1_1 = [2 4; . 6], O = [1 2; 3 4]
        // P1_0 * O = [4 14; 15 7],  P1_1 * O = [14 7; 10 11]
        const uint8_t tp[3] = {0x21, 0x43, 0x65}, to[2] = {0x31, 0x42};
        uint8_t tc[4] = {0, 0, 0, 0};
        gf16b_trimat_madd(tc, tp, to, 2, 2);
        const uint8_t want[4] = {0xE4, 0x7E, 0xAF, 0xB7};
        CHECK_MEM_EQ(tc, want, 4);
    }
    {
        // Random, starting from a random C (it must ADD into C), every size up to uov-Is.
        static const unsigned vs[] = {2, 4, 96};
        static const unsigned ms[] = {2, 64};
        for (unsigned a = 0; a < 3; a++) {
            for (unsigned b = 0; b < 2; b++) {
                unsigned v = vs[a], m = ms[b];
                unsigned tri = v * (v + 1) / 2 * (m / 2), rect = v * m * (m / 2), osz = v * m / 2;
                unsigned trials = (v == V_MAX && m == M_MAX) ? 1 : 3;     // the big one is slow in debug
                for (unsigned t = 0; t < trials; t++) {
                    fill(P, tri);
                    fill(O, osz);
                    fill(C, rect);
                    copy(C0, C, rect);
                    copy(P_copy, P, tri);
                    copy(O_copy, O, osz);
                    gf16b_trimat_madd(C, P, O, v, m);
                    unsigned bad = 0;
                    for (unsigned i = 0; i < m; i++) {
                        for (unsigned j = 0; j < v; j++) {
                            for (unsigned c = 0; c < m; c++) {
                                unsigned want = model_rect(C0, m, i, j, c);
                                for (unsigned k = j; k < v; k++) {
                                    want ^= model_mul(model_O(O, v, k, c), model_tri_coef(P, v, m, i, j, k));
                                }
                                bad += model_rect(C, m, i, j, c) != want;
                            }
                        }
                    }
                    CHECK_EQ(bad, 0);
                    CHECK_MEM_EQ(P, P_copy, tri);                     // inputs untouched
                    CHECK_MEM_EQ(O, O_copy, osz);
                }
            }
        }
    }
#endif

#ifdef TEST_TRIMATT_MADD
    // =====================================================================
    // gf16b_trimatT_madd: C[j][c] += sum_{k=0..j} P1[k][j] * O[k][c], every polynomial
    // P1 is passed as stored (the upper triangle) and must be read transposed.
    // =====================================================================
    {
        // Same P1 and O as the trimat_madd example:
        // P1_0^T = [1 0; 3 5], P1_0^T * O = [1 2; 12 1]
        // P1_1^T = [2 0; 4 6], P1_1^T * O = [2 4; 14 3]
        const uint8_t tp[3] = {0x21, 0x43, 0x65}, to[2] = {0x31, 0x42};
        uint8_t tc[4] = {0, 0, 0, 0};
        gf16b_trimatT_madd(tc, tp, to, 2, 2);
        const uint8_t want[4] = {0x21, 0x42, 0xEC, 0x31};
        CHECK_MEM_EQ(tc, want, 4);
    }
    {
        // Random, starting from a random C (it must ADD into C), every size up to uov-Is.
        static const unsigned vs[] = {2, 4, 96};
        static const unsigned ms[] = {2, 64};
        for (unsigned a = 0; a < 3; a++) {
            for (unsigned b = 0; b < 2; b++) {
                unsigned v = vs[a], m = ms[b];
                unsigned tri = v * (v + 1) / 2 * (m / 2), rect = v * m * (m / 2), osz = v * m / 2;
                unsigned trials = (v == V_MAX && m == M_MAX) ? 1 : 3;     // the big one is slow in debug
                for (unsigned t = 0; t < trials; t++) {
                    fill(P, tri);
                    fill(O, osz);
                    fill(C, rect);
                    copy(C0, C, rect);
                    copy(P_copy, P, tri);
                    copy(O_copy, O, osz);
                    gf16b_trimatT_madd(C, P, O, v, m);
                    unsigned bad = 0;
                    for (unsigned i = 0; i < m; i++) {
                        for (unsigned j = 0; j < v; j++) {
                            for (unsigned c = 0; c < m; c++) {
                                unsigned want = model_rect(C0, m, i, j, c);
                                for (unsigned k = 0; k <= j; k++) {
                                    want ^= model_mul(model_O(O, v, k, c), model_tri_coef(P, v, m, i, k, j));
                                }
                                bad += model_rect(C, m, i, j, c) != want;
                            }
                        }
                    }
                    CHECK_EQ(bad, 0);
                    CHECK_MEM_EQ(P, P_copy, tri);                     // inputs untouched
                    CHECK_MEM_EQ(O, O_copy, osz);
                }
            }
        }
    }
#endif

#ifdef TEST_UPPER_OTM
    // =====================================================================
    // gf16b_upper_OTM: P3 = Upper(O^T * S), every polynomial
    //   M = O^T * S is m x m;  P3[r][r] = M[r][r],  P3[r][c] = M[r][c] + M[c][r] for r < c
    // S is v x m (slots row by row, like C above); P3 is an m x m upper triangle
    // (slots numbered like P1, with dim = m). P3 is written, not added into.
    // =====================================================================
    {
        // 2 polynomials, v = m = 2, O = [1 2; 3 4], S_0 = [1 0; 2 3], S_1 = [4 5; 6 7]
        // O^T * S_0 = [7 5; 10 12]  -> Upper = [7 15; . 12]
        // O^T * S_1 = [14 12; 3 5]  -> Upper = [14 15; . 5]
        const uint8_t to[2] = {0x31, 0x42}, ts[4] = {0x41, 0x50, 0x62, 0x73};
        uint8_t tp3[3] = {0xAA, 0xAA, 0xAA};                       // garbage: must be overwritten
        gf16b_upper_OTM(tp3, to, ts, 2, 2);
        const uint8_t want[3] = {0xE7, 0xFF, 0x5C};
        CHECK_MEM_EQ(tp3, want, 3);
    }
    {
        // Random, P3 starting as garbage, every size up to uov-Is. The rest of the
        // P buffer after the triangle is a canary: nothing may be written past P3.
        static const unsigned vs[] = {2, 4, 96};
        static const unsigned ms[] = {2, 4, 64};
        for (unsigned a = 0; a < 3; a++) {
            for (unsigned b = 0; b < 3; b++) {
                unsigned v = vs[a], m = ms[b];
                unsigned tri = m * (m + 1) / 2 * (m / 2), rect = v * m * (m / 2), osz = v * m / 2;
                unsigned trials = (v == V_MAX && m == M_MAX) ? 1 : 3;     // the big one is slow in debug
                for (unsigned t = 0; t < trials; t++) {
                    fill(C, rect);                                    // C plays S here
                    fill(O, osz);
                    fill(P, TRI_BYTES);                               // P plays P3 here
                    copy(C0, C, rect);
                    copy(O_copy, O, osz);
                    copy(P_copy, P, TRI_BYTES);
                    gf16b_upper_OTM(P, O, C, v, m);
                    unsigned bad = 0;
                    for (unsigned i = 0; i < m; i++) {
                        for (unsigned r = 0; r < m; r++) {
                            for (unsigned c = r; c < m; c++) {
                                unsigned want = 0;
                                for (unsigned k = 0; k < v; k++) {
                                    want ^= model_mul(model_O(O, v, k, r), model_rect(C, m, i, k, c));
                                    if (r != c) {
                                        want ^= model_mul(model_O(O, v, k, c), model_rect(C, m, i, k, r));
                                    }
                                }
                                bad += model_tri_coef(P, m, m, i, r, c) != want;
                            }
                        }
                    }
                    CHECK_EQ(bad, 0);
                    CHECK_MEM_EQ(P + tri, P_copy + tri, TRI_BYTES - tri); // nothing written past P3
                    CHECK_MEM_EQ(C, C0, rect);                        // inputs untouched
                    CHECK_MEM_EQ(O, O_copy, osz);
                }
            }
        }
    }
#endif

#ifdef TEST_VT_MAT
    // =====================================================================
    // gf16b_vT_mat: L = x^T * S.  Row i of L is x^T * S_i, so L[i][c] = sum_j x[j] * S_i[j][c].
    // L is one plain m x m matrix, column by column: slot c of L is column c.
    // =====================================================================
    {
        // 2 polynomials, v = m = 2, S_0 = [1 0; 2 3], S_1 = [4 5; 6 7], x = (2, 3)  ->  L = [4 5; 2 3]
        const uint8_t ts[4] = {0x41, 0x50, 0x62, 0x73}, tx[1] = {0x32};
        uint8_t tl[2] = {0xAA, 0xAA};                               // garbage: must be overwritten
        gf16b_vT_mat(tl, tx, ts, 2, 2);
        const uint8_t want[2] = {0x24, 0x35};
        CHECK_MEM_EQ(tl, want, 2);
    }
    {
        // Random, L starting as garbage, every size up to uov-Is. The rest of the
        // L buffer is a canary: nothing may be written past m x m.
        static const unsigned vs[] = {2, 4, 96};
        static const unsigned ms[] = {2, 4, 64};
        uint8_t x[V_MAX / 2], x_copy[V_MAX / 2];
        for (unsigned a = 0; a < 3; a++) {
            for (unsigned b = 0; b < 3; b++) {
                unsigned v = vs[a], m = ms[b], rect = v * m * (m / 2), lsz = m * (m / 2);
                for (unsigned t = 0; t < 3; t++) {
                    fill(C, rect);                                    // C plays S here
                    fill(x, v / 2);
                    fill(L, sizeof L);
                    copy(C0, C, rect);
                    copy(x_copy, x, v / 2);
                    copy(L_copy, L, sizeof L);
                    gf16b_vT_mat(L, x, C, v, m);
                    unsigned bad = 0;
                    for (unsigned i = 0; i < m; i++) {
                        for (unsigned c = 0; c < m; c++) {
                            unsigned want = 0;
                            for (unsigned j = 0; j < v; j++) {
                                want ^= model_mul(model_get(x, j), model_rect(C, m, i, j, c));
                            }
                            bad += model_get(L + c * (m / 2), i) != want;
                        }
                    }
                    CHECK_EQ(bad, 0);
                    CHECK_MEM_EQ(L + lsz, L_copy + lsz, sizeof L - lsz); // nothing written past L
                    CHECK_MEM_EQ(C, C0, rect);                        // inputs untouched
                    CHECK_MEM_EQ(x, x_copy, v / 2);
                }
            }
        }
    }
#endif

#ifdef TEST_TRAPDOOR
    // =====================================================================
    // Everything together, in the KeyGen order:
    //   S' = P2 + P1 * O,  P3 = Upper(O^T * S'),  S = S' + P1^T * O
    // 1. The trapdoor: P(O*x, x) = 0 for all m polynomials and every x.
    // 2. The signing identity: P(vin + O*x, x) = y + L*x, with y = P(vin) and L = vin^T * S.
    // P is evaluated term by term with model_P, so this doesn't trust any batched function.
    // =====================================================================
    {
        static const unsigned vs[] = {4, 8, 96};
        static const unsigned ms[] = {2, 4, 64};
        uint8_t x[M_MAX / 2], vin[V_MAX / 2], ox[V_MAX / 2], s_v[V_MAX / 2], y[M_MAX / 2], lx[M_MAX / 2];
        for (unsigned a = 0; a < 3; a++) {
            unsigned v = vs[a], m = ms[a];
            unsigned tri = v * (v + 1) / 2 * (m / 2), rect = v * m * (m / 2), osz = v * m / 2;
            for (unsigned t = 0; t < 3; t++) {
                fill(P, tri);                                         // P1
                fill(C0, rect);                                       // P2
                fill(O, osz);
                copy(C, C0, rect);                                    // C: S' and then S
                gf16b_trimat_madd(C, P, O, v, m);
                gf16b_upper_OTM(P3, O, C, v, m);
                gf16b_trimatT_madd(C, P, O, v, m);

                fill(x, m / 2);
                gf16m_mulv(ox, O, v, m, x);                           // O * x
                unsigned bad = 0;
                for (unsigned i = 0; i < m; i++) {
                    bad += model_P(P, C0, P3, ox, x, v, m, i) != 0;
                }
                CHECK_EQ(bad, 0);

                fill(vin, v / 2);
                copy(s_v, vin, v / 2);
                gf16v_add(s_v, ox, v / 2);                            // vin + O * x
                gf16b_quad_eval(y, P, vin, v, m);
                gf16b_vT_mat(L, vin, C, v, m);
                gf16m_mulv(lx, L, m, m, x);                           // L * x
                bad = 0;
                for (unsigned i = 0; i < m; i++) {
                    bad += model_P(P, C0, P3, s_v, x, v, m, i) != (model_get(y, i) ^ model_get(lx, i));
                }
                CHECK_EQ(bad, 0);
            }
        }
    }
#endif

    return check_summary();
}
