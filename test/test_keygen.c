// build: once
// M6 -- src/keygen.c: Expand_sk, ExpandP, P3 and S, and the three key procedures (spec Fig. 2).
//
// Expected bytes: SHAKE256 from Python's hashlib, AES-128-CTR from the openssl command line.
// P3 and S are compared with the spec's formulas through an independent, naive GF(16) model
// (one polynomial at a time, slots found by counting, not with tri_idx), and checked with
// the trapdoor P(O·x, x) = 0 and the signing identity P(v + O·x, x) = P(v, 0) + vᵀ·S·x.
//
// Layouts (same as test_gf16b.c): a slot holds one coefficient of each of the m polynomials
// (m/2 bytes); P1 and P3 = upper-triangle slots row by row; P2 and S = slot (j, c) at j*m + c;
// O = one v x m matrix, column by column.

#include <stdint.h>
#include <string.h>
#include "keygen.h"
#include "check.h"

#define NV _V                // 96 vinegar variables
#define NO _O                // 64 oil variables = 64 polynomials
#define SLOT (_O / 2)        // 32 bytes per slot

// ---- Expected values -------------------------------------------------------

static const struct {
    uint8_t fill;            // seed_sk[k] = k (fill 0) or seed_sk[k] = fill
    const char *seed_pk, *O_first, *O_last;       // hashlib.shake_256(seed_sk).digest(16 + 3072)
    const char *P1_first, *P2_first, *P2_last;    // openssl enc -aes-128-ctr -K seed_pk, zero IV
} CASES[] = {
    { 0x00, "69f07c8840ce80024db30939882c3d5b", "bc9c98b3e31e4513ebd2ca9b4503cdd3", "eb5de6925fe6abb6ee2b7511c7282858",
            "7b2d89fdb61420b996f2acbb8090dc36", "81ce62ce8c5118d81af6b541ba8d7721", "dc17d7bcc01d8c0d4a00504437f0088d" },
    { 0x5a, "bb7fbe60ca23013e1ba589647d74cb72", "d9998a7ee681196d077a83bbf21ac956", "78f4dfe8d06aa3185b5d2d655d6e7a1e",
            "52f9b1636915342fc2da192eab42c51c", "65790693549bf78befe2fcd8025c8f8d", "1dcb79696ae45589b4033cefd3f65228" },
};
#define N_CASES (sizeof CASES / sizeof CASES[0])

// Polynomials whose P3 and S are recomputed entry by entry (all 64 would take minutes at -O0).
static const unsigned EXACT_POLYS[] = { 0, 1, 37, 63 };

// ---- Independent model -----------------------------------------------------

static unsigned model_get(const uint8_t *p, unsigned i) {
    return (p[i >> 1] >> (4u * (i & 1u))) & 0xFu;
}

static unsigned model_mul(unsigned a, unsigned b) {
    unsigned r = 0;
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

// Slot numbers of the upper triangles, found by counting them row by row.
static unsigned tri_v[NV][NV], tri_m[NO][NO];
static void model_count_slots(void) {
    unsigned n = 0;
    for (unsigned r = 0; r < NV; r++) {
        for (unsigned c = r; c < NV; c++) {
            tri_v[r][c] = n++;
        }
    }
    n = 0;
    for (unsigned r = 0; r < NO; r++) {
        for (unsigned c = r; c < NO; c++) {
            tri_m[r][c] = n++;
        }
    }
}

// Coefficient of polynomial i at one position of each matrix.
static unsigned P1_at(const uint8_t *P1, unsigned j, unsigned k, unsigned i) {     // j <= k
    return model_get(P1 + tri_v[j][k] * SLOT, i);
}
static unsigned rect_at(const uint8_t *R, unsigned j, unsigned c, unsigned i) {    // P2 or S
    return model_get(R + (j * NO + c) * SLOT, i);
}
static unsigned P3_at(const uint8_t *P3, unsigned a, unsigned b, unsigned i) {     // a <= b
    return model_get(P3 + tri_m[a][b] * SLOT, i);
}
static unsigned O_at(const uint8_t *O, unsigned k, unsigned c) {
    return model_get(O, c * NV + k);
}

// Polynomial i of the public map at s = (sv, so).
static unsigned model_P(const uint8_t *P1, const uint8_t *P2, const uint8_t *P3,
                        const unsigned *sv, const unsigned *so, unsigned i) {
    unsigned y = 0;
    for (unsigned j = 0; j < NV; j++) {
        for (unsigned k = j; k < NV; k++) {
            y ^= model_mul(P1_at(P1, j, k, i), model_mul(sv[j], sv[k]));
        }
        for (unsigned c = 0; c < NO; c++) {
            y ^= model_mul(rect_at(P2, j, c, i), model_mul(sv[j], so[c]));
        }
    }
    for (unsigned a = 0; a < NO; a++) {
        for (unsigned b = a; b < NO; b++) {
            y ^= model_mul(P3_at(P3, a, b, i), model_mul(so[a], so[b]));
        }
    }
    return y;
}

// Entries of P3 and S for polynomial i that differ from the spec's formulas:
//   S' = P1·O + P2,   P3 = Upper(Oᵀ·S'),   S = S' + P1ᵀ·O
static unsigned model_check_P3_S(const uint8_t *P1, const uint8_t *P2, const uint8_t *O,
                                 const uint8_t *P3, const uint8_t *S, unsigned i) {
    static unsigned Sp[NV][NO], M[NO][NO];
    unsigned bad = 0;
    for (unsigned j = 0; j < NV; j++) {
        for (unsigned c = 0; c < NO; c++) {
            unsigned acc = rect_at(P2, j, c, i);
            for (unsigned k = j; k < NV; k++) {
                acc ^= model_mul(P1_at(P1, j, k, i), O_at(O, k, c));
            }
            Sp[j][c] = acc;
        }
    }
    for (unsigned a = 0; a < NO; a++) {
        for (unsigned b = 0; b < NO; b++) {
            unsigned acc = 0;
            for (unsigned j = 0; j < NV; j++) {
                acc ^= model_mul(O_at(O, j, a), Sp[j][b]);
            }
            M[a][b] = acc;
        }
    }
    for (unsigned a = 0; a < NO; a++) {
        for (unsigned b = a; b < NO; b++) {
            unsigned want = (a == b) ? M[a][a] : (M[a][b] ^ M[b][a]);
            bad += P3_at(P3, a, b, i) != want;
        }
    }
    for (unsigned j = 0; j < NV; j++) {
        for (unsigned c = 0; c < NO; c++) {
            unsigned want = Sp[j][c];
            for (unsigned k = 0; k <= j; k++) {
                want ^= model_mul(P1_at(P1, k, j, i), O_at(O, k, c));
            }
            bad += rect_at(S, j, c, i) != want;
        }
    }
    return bad;
}

// ---- Helpers ---------------------------------------------------------------

static unsigned hexval(char ch) {
    if (ch >= '0' && ch <= '9') {
        return (unsigned) (ch - '0');
    }
    return (unsigned) (ch - 'a') + 10u;
}

static void from_hex(uint8_t *out, const char *hex, size_t nbytes) {
    for (size_t i = 0; i < nbytes; i++) {
        out[i] = (uint8_t) ((hexval(hex[2 * i]) << 4) | hexval(hex[2 * i + 1]));
    }
}

static uint32_t rng_state = 0x2468ACE1u;
static unsigned rand_elem(void) {
    rng_state = rng_state * 1103515245u + 12345u;
    return (rng_state >> 24) & 0xFu;
}

#define CANARY_BYTE 0xA5
static unsigned past_end(const uint8_t *buf, size_t len) {    // canary bytes changed after buf[len-1]
    unsigned bad = 0;
    for (size_t k = len; k < len + 32; k++) {
        bad += buf[k] != CANARY_BYTE;
    }
    return bad;
}

static uint8_t seed_pk[LEN_PKSEED], O[_O_MATRIX_BYTE];
static uint8_t P1P2[_PK_P1_BYTE + _PK_P2_BYTE], P3[_PK_P3_BYTE], S[_S_MATRIX_BYTE];
static uint8_t cpk[_CPK_BYTE + 32], csk[_CSK_BYTE + 32], esk[_ESK_BYTE + 32], epk[_EPK_BYTE + 32];
static uint8_t cpk2[_CPK_BYTE], cpk_first[N_CASES][_CPK_BYTE];

int main(void) {
    model_count_slots();
    const uint8_t *P1 = P1P2, *P2 = P1P2 + _PK_P1_BYTE;

    for (size_t t = 0; t < N_CASES; t++) {
        uint8_t seed_sk[LEN_SKSEED], seed_copy[LEN_SKSEED], want[16];
        for (unsigned k = 0; k < LEN_SKSEED; k++) {
            seed_sk[k] = CASES[t].fill ? CASES[t].fill : (uint8_t) k;
        }
        memcpy(seed_copy, seed_sk, sizeof seed_sk);

        // =================================================================
        // expand_sk: SHAKE256(seed_sk) = seed_pk || O
        // =================================================================
        expand_sk(seed_pk, O, seed_sk);
        from_hex(want, CASES[t].seed_pk, 16);
        CHECK_MEM_EQ(seed_pk, want, 16);
        from_hex(want, CASES[t].O_first, 16);
        CHECK_MEM_EQ(O, want, 16);
        from_hex(want, CASES[t].O_last, 16);
        CHECK_MEM_EQ(O + _O_MATRIX_BYTE - 16, want, 16);
        CHECK_MEM_EQ(seed_sk, seed_copy, sizeof seed_sk);              // input untouched

        // =================================================================
        // expand_P: AES-128-CTR(seed_pk) = P1 || P2, one stream
        // =================================================================
        expand_P(P1P2, seed_pk);
        from_hex(want, CASES[t].P1_first, 16);
        CHECK_MEM_EQ(P1P2, want, 16);
        from_hex(want, CASES[t].P2_first, 16);
        CHECK_MEM_EQ(P1P2 + _PK_P1_BYTE, want, 16);
        from_hex(want, CASES[t].P2_last, 16);
        CHECK_MEM_EQ(P1P2 + _PK_P1_BYTE + _PK_P2_BYTE - 16, want, 16);

        // =================================================================
        // calc_S_P3: the formulas entry by entry, the trapdoor, the signing identity
        // =================================================================
        calc_S_P3(P3, S, P1, P2, O);
        for (size_t e = 0; e < sizeof EXACT_POLYS / sizeof EXACT_POLYS[0]; e++) {
            CHECK_EQ(model_check_P3_S(P1, P2, O, P3, S, EXACT_POLYS[e]), 0);
        }
        unsigned trap_bad = 0, id_bad = 0, nonzero = 0;
        for (unsigned trial = 0; trial < 3; trial++) {
            unsigned x[NO], ox[NV], v[NV], sv[NV], zero[NO];
            for (unsigned c = 0; c < NO; c++) {
                x[c] = rand_elem();
                zero[c] = 0;
            }
            for (unsigned k = 0; k < NV; k++) {
                unsigned acc = 0;
                for (unsigned c = 0; c < NO; c++) {
                    acc ^= model_mul(O_at(O, k, c), x[c]);
                }
                ox[k] = acc;
                v[k] = rand_elem();
                sv[k] = v[k] ^ ox[k];
            }
            for (unsigned i = 0; i < NO; i++) {
                trap_bad += model_P(P1, P2, P3, ox, x, i) != 0;            // P(O·x, x) = 0
                unsigned lin = 0;                                          // vᵀ·S_i·x
                for (unsigned j = 0; j < NV; j++) {
                    for (unsigned c = 0; c < NO; c++) {
                        lin ^= model_mul(rect_at(S, j, c, i), model_mul(v[j], x[c]));
                    }
                }
                unsigned lhs = model_P(P1, P2, P3, sv, x, i);
                id_bad += lhs != (model_P(P1, P2, P3, v, zero, i) ^ lin);
                nonzero += lhs != 0;
            }
        }
        CHECK_EQ(trap_bad, 0);
        CHECK_EQ(id_bad, 0);
        CHECK(nonzero > 0);                                                // the model is not trivially 0

        // =================================================================
        // compact_keygen: cpk = seed_pk || P3, csk = seed_sk
        // =================================================================
        memset(cpk, CANARY_BYTE, sizeof cpk);
        memset(csk, CANARY_BYTE, sizeof csk);
        compact_keygen(cpk, csk, seed_sk);
        CHECK_MEM_EQ(csk, seed_sk, LEN_SKSEED);
        CHECK_MEM_EQ(cpk, seed_pk, LEN_PKSEED);
        CHECK_MEM_EQ(cpk + LEN_PKSEED, P3, _PK_P3_BYTE);
        CHECK_EQ(past_end(cpk, _CPK_BYTE), 0);
        CHECK_EQ(past_end(csk, _CSK_BYTE), 0);
        CHECK_MEM_EQ(seed_sk, seed_copy, sizeof seed_sk);              // input untouched

        compact_keygen(cpk2, csk, seed_sk);                            // same seed, same key
        CHECK_MEM_EQ(cpk2, cpk, _CPK_BYTE);
        memcpy(cpk_first[t], cpk, _CPK_BYTE);

        // =================================================================
        // expand_esk: esk = seed_sk || O || P1 || S
        // =================================================================
        uint8_t csk_copy[_CSK_BYTE];
        memcpy(csk_copy, csk, _CSK_BYTE);
        memset(esk, CANARY_BYTE, sizeof esk);
        expand_esk(esk, csk);
        CHECK_MEM_EQ(esk, seed_sk, LEN_SKSEED);
        CHECK_MEM_EQ(esk + LEN_SKSEED, O, _O_MATRIX_BYTE);
        CHECK_MEM_EQ(esk + LEN_SKSEED + _O_MATRIX_BYTE, P1, _PK_P1_BYTE);
        CHECK_MEM_EQ(esk + LEN_SKSEED + _O_MATRIX_BYTE + _PK_P1_BYTE, S, _S_MATRIX_BYTE);
        CHECK_EQ(past_end(esk, _ESK_BYTE), 0);
        CHECK_MEM_EQ(csk, csk_copy, _CSK_BYTE);                        // input untouched

        // =================================================================
        // expand_epk: epk = P1 || P2 || P3, rebuilt from cpk alone
        // =================================================================
        memcpy(cpk2, cpk, _CPK_BYTE);
        memset(epk, CANARY_BYTE, sizeof epk);
        expand_epk(epk, cpk);
        CHECK_MEM_EQ(epk, P1P2, _PK_P1_BYTE + _PK_P2_BYTE);
        CHECK_MEM_EQ(epk + _PK_P1_BYTE + _PK_P2_BYTE, P3, _PK_P3_BYTE);
        CHECK_EQ(past_end(epk, _EPK_BYTE), 0);
        CHECK_MEM_EQ(cpk, cpk2, _CPK_BYTE);                            // input untouched
    }

    // different seeds give different keys
    CHECK(memcmp(cpk_first[0], cpk_first[1], _CPK_BYTE) != 0);

    return check_summary();
}
