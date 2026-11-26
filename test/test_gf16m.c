// build: once
// M3 -- src/gf16-mat-ops.h: matrices over GF(16).
//
// Storage convention: a matrix with nrows rows and ncols columns is stored
// column by column; each column is a packed vector of nrows elements
// (nrows/2 bytes), and column j starts at byte j * (nrows/2).
//
// Checks gf16m_mulv (res = M * x), gf16m_transpose and gf16m_solve against
// independent models written below (no project functions used in the models).
//
// gf16m_solve is expected to: take the n x n matrix as ROWS (row r at
// A + r*(n/2)), overwrite A, replace b by the solution x, and return nonzero if
// the system was solvable, 0 if the matrix is singular.

#include <stdint.h>
#include "gf16-mat-ops.h"
#include "check.h"

// The one place that knows gf16m_solve's argument list.
#define SOLVE(A, b, n) gf16m_solve((A), (b), (n))

// ---- Independent models (no project functions used) ----------------------

static unsigned model_get(const uint8_t *v, unsigned i) {
    return (v[i >> 1] >> (4u * (i & 1u))) & 0xFu;
}

static void model_set(uint8_t *v, unsigned i, unsigned x) {
    unsigned s = 4u * (i & 1u);
    v[i >> 1] = (uint8_t)((v[i >> 1] & ~(0xFu << s)) | ((x & 0xFu) << s));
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

// Element (row r, column c) of a column-stored matrix.
static unsigned model_entry(const uint8_t *M, unsigned nrows, unsigned r, unsigned c) {
    return model_get(M + c * (nrows / 2), r);
}

// Row by row: res_r = sum over c of M[r][c] * x_c.
static void model_mulv(uint8_t *res, const uint8_t *M, unsigned nrows, unsigned ncols, const uint8_t *x) {
    for (unsigned r = 0; r < nrows; r++) {
        unsigned acc = 0;
        for (unsigned c = 0; c < ncols; c++) {
            acc ^= model_mul(model_entry(M, nrows, r, c), model_get(x, c));
        }
        model_set(res, r, acc);
    }
}

static unsigned model_inv(unsigned a) {               // brute force; inv(0) = 0
    for (unsigned b = 1; b < 16; b++) {
        if (model_mul(a, b) == 1) {
            return b;
        }
    }
    return 0;
}

// Rows of a column-stored n x n matrix: row r (n elements) at R + r*(n/2).
static void model_rows(uint8_t *R, const uint8_t *M, unsigned n) {
    for (unsigned r = 0; r < n; r++) {
        for (unsigned c = 0; c < n; c++) {
            model_set(R + r * (n / 2), c, model_entry(M, n, r, c));
        }
    }
}

// Textbook Gaussian elimination on an unpacked copy (with branches and row
// swaps: this is test code). Returns 1 if the column-stored n x n matrix is singular.
static int model_is_singular(const uint8_t *M, unsigned n) {
    static unsigned U[64][64];
    for (unsigned r = 0; r < n; r++) {
        for (unsigned c = 0; c < n; c++) {
            U[r][c] = model_entry(M, n, r, c);
        }
    }
    for (unsigned i = 0; i < n; i++) {
        unsigned p = i;
        while (p < n && U[p][i] == 0) {
            p++;
        }
        if (p == n) {
            return 1;
        }
        for (unsigned c = 0; c < n; c++) {
            unsigned t = U[i][c]; U[i][c] = U[p][c]; U[p][c] = t;
        }
        unsigned inv = model_inv(U[i][i]);
        for (unsigned j = i + 1; j < n; j++) {
            unsigned f = model_mul(U[j][i], inv);
            for (unsigned c = 0; c < n; c++) {
                U[j][c] ^= model_mul(f, U[i][c]);
            }
        }
    }
    return 0;
}

// Small deterministic generator for test data (not cryptographic). It must NOT
// be a xorshift: xorshift is linear over bits, so matrices built from it have
// rank <= 32 over GF(16) and every 64 x 64 system would come out singular.
static uint32_t rng_state = 0x2468ACE1u;
static uint8_t rnd(void) {
    rng_state = rng_state * 1103515245u + 12345u;   // LCG: the carries make it non-linear
    return (uint8_t)(rng_state >> 24);              // high bits are the good ones
}

static void fill(uint8_t *v, unsigned nbytes) {
    for (unsigned k = 0; k < nbytes; k++) {
        v[k] = rnd();
    }
}

static int same(const uint8_t *a, const uint8_t *b, unsigned nbytes) {
    for (unsigned k = 0; k < nbytes; k++) {
        if (a[k] != b[k]) {
            return 0;
        }
    }
    return 1;
}

#define MAXR 96
#define MAXC 96
static uint8_t M[MAXC * MAXR / 2], M_copy[MAXC * MAXR / 2];
static uint8_t x[MAXC / 2], x_copy[MAXC / 2], y[MAXC / 2], xy[MAXC / 2];
static uint8_t res[MAXR / 2], want[MAXR / 2], ry[MAXR / 2], rxy[MAXR / 2];

int main(void) {
    // ---- Known answers.
    {
        // 2x2: columns (1,2) and (3,4); x = (2,3).  2*(1,2) + 3*(3,4) = (2,4) + (5,12) = (7,8)
        const uint8_t A[2] = {0x21, 0x43}, v[1] = {0x32};
        uint8_t r[1] = {0xFF};
        gf16m_mulv(r, A, 2, 2, v);
        CHECK_EQ(r[0], 0x87);

        // 2x4: columns (1,2) (3,4) (5,6) (7,8); x = (1,2,3,4).
        // row 0: 1*1 + 3*2 + 5*3 + 7*4 = 1 ^ 6 ^ 15 ^ 15 = 7
        // row 1: 2*1 + 4*2 + 6*3 + 8*4 = 2 ^ 8 ^ 10 ^ 6  = 6
        const uint8_t B[4] = {0x21, 0x43, 0x65, 0x87}, w[2] = {0x21, 0x43};
        uint8_t s[1] = {0xFF};
        gf16m_mulv(s, B, 2, 4, w);
        CHECK_EQ(s[0], 0x67);
    }

    // ---- Identity matrix: I * x = x (64 x 64, the size of L).
    {
        for (unsigned k = 0; k < 64 * 32; k++) {
            M[k] = 0;
        }
        for (unsigned j = 0; j < 64; j++) {
            model_set(M + j * 32, j, 1);              // column j has a 1 in row j
        }
        fill(x, 32);
        gf16m_mulv(res, M, 64, 64, x);
        CHECK_MEM_EQ(res, x, 32);
    }

    // ---- Random matrices of every shape against the row-by-row model.
    // Also: res starts as garbage (must be overwritten), and M and x must not change.
    static const unsigned rows[] = {2, 4, 64, 96};
    static const unsigned cols[] = {2, 4, 64, 96};
    for (unsigned a = 0; a < 4; a++) {
        for (unsigned b = 0; b < 4; b++) {
            unsigned nr = rows[a], nc = cols[b];
            for (unsigned t = 0; t < 10; t++) {
                fill(M, nc * nr / 2);
                fill(x, nc / 2);
                for (unsigned k = 0; k < nc * nr / 2; k++) M_copy[k] = M[k];
                for (unsigned k = 0; k < nc / 2; k++) x_copy[k] = x[k];
                fill(res, nr / 2);                    // garbage on purpose

                gf16m_mulv(res, M, nr, nc, x);
                model_mulv(want, M, nr, nc, x);
                CHECK_MEM_EQ(res, want, nr / 2);
                CHECK(same(M, M_copy, nc * nr / 2));
                CHECK(same(x, x_copy, nc / 2));
            }
        }
    }

    // ---- Linearity: M * (x + y) = M * x + M * y   (96 x 64, the shape of O).
    for (unsigned t = 0; t < 20; t++) {
        fill(M, 64 * 96 / 2);
        fill(x, 32);
        fill(y, 32);
        for (unsigned k = 0; k < 32; k++) xy[k] = (uint8_t)(x[k] ^ y[k]);
        gf16m_mulv(res, M, 96, 64, x);
        gf16m_mulv(ry, M, 96, 64, y);
        gf16m_mulv(rxy, M, 96, 64, xy);
        for (unsigned k = 0; k < 48; k++) res[k] ^= ry[k];
        CHECK_MEM_EQ(rxy, res, 48);
    }

    // ---- Zero vector gives the zero result.
    {
        fill(M, 64 * 96 / 2);
        for (unsigned k = 0; k < 32; k++) x[k] = 0;
        gf16m_mulv(res, M, 96, 64, x);
        static const uint8_t zero[48] = {0};
        CHECK_MEM_EQ(res, zero, 48);
    }

    // =====================================================================
    // gf16m_transpose
    // =====================================================================

    // Known answers.
    {
        const uint8_t A[2] = {0x21, 0x43};                // [1 3; 2 4]
        uint8_t T[2] = {0, 0};
        gf16m_transpose(T, A, 2, 2);
        const uint8_t want_t[2] = {0x31, 0x42};           // [1 2; 3 4]: columns (1,3), (2,4)
        CHECK_MEM_EQ(T, want_t, 2);

        const uint8_t B[4] = {0x21, 0x43, 0x65, 0x87};    // 2 x 4: rows (1,3,5,7) and (2,4,6,8)
        uint8_t U[4] = {0, 0, 0, 0};
        gf16m_transpose(U, B, 2, 4);                    // 4 x 2: its columns are B's rows
        const uint8_t want_u[4] = {0x31, 0x75, 0x42, 0x86};
        CHECK_MEM_EQ(U, want_u, 4);
    }

    // Random matrices of every shape: entry (c, r) of T = entry (r, c) of A,
    // A is not modified, and transposing twice gives A back.
    {
        static uint8_t T[MAXC * MAXR / 2], TT[MAXC * MAXR / 2];
        for (unsigned a = 0; a < 4; a++) {
            for (unsigned b = 0; b < 4; b++) {
                unsigned nr = rows[a], nc = cols[b];
                for (unsigned t = 0; t < 5; t++) {
                    fill(M, nc * nr / 2);
                    for (unsigned k = 0; k < nc * nr / 2; k++) M_copy[k] = M[k];
                    gf16m_transpose(T, M, nr, nc);
                    unsigned bad = 0;
                    for (unsigned r = 0; r < nr; r++) {
                        for (unsigned c = 0; c < nc; c++) {
                            bad += model_entry(T, nc, c, r) != model_entry(M, nr, r, c);
                        }
                    }
                    CHECK_EQ(bad, 0);
                    CHECK(same(M, M_copy, nc * nr / 2));
                    gf16m_transpose(TT, T, nc, nr);
                    CHECK_MEM_EQ(TT, M, nc * nr / 2);
                }
            }
        }
    }

    // =====================================================================
    // gf16m_solve   (A given as rows, b replaced by x, returns nonzero if solvable)
    // =====================================================================

    // Known answers, 2 x 2.
    {
        // A = [1 3; 2 4], x = (2, 3)  ->  b = (7, 8)  (the mulv example above)
        uint8_t A[2] = {0x31, 0x42};                      // rows (1,3) and (2,4)
        uint8_t b[1] = {0x87};
        CHECK(SOLVE(A, b, 2) != 0);
        CHECK_EQ(b[0], 0x32);

        // First pivot is 0: A = [0 3; 2 4], x = (2, 3)  ->  b = (3*3, 2*2 + 4*3) = (5, 8)
        uint8_t Z[2] = {0x30, 0x42};
        uint8_t bz[1] = {0x85};
        CHECK(SOLVE(Z, bz, 2) != 0);
        CHECK_EQ(bz[0], 0x32);

        // Singular: row 1 = 2 * row 0  ->  must report 0.
        uint8_t S[2] = {0x21, 0x42};                      // rows (1,2) and (2,4)
        uint8_t bs[1] = {0x00};
        CHECK_EQ(SOLVE(S, bs, 2), 0);
    }

    // Random systems: b = A * x (model); solve must give x back exactly when A is
    // invertible, and must report 0 exactly when the model says A is singular.
    {
        static uint8_t R[64 * 32];
        static const unsigned sizes[] = {2, 4, 64};
        static const unsigned trials[] = {300, 300, 1000};
        unsigned singular64 = 0;
        for (unsigned s = 0; s < 3; s++) {
            unsigned n = sizes[s];
            for (unsigned t = 0; t < trials[s]; t++) {
                fill(M, n * n / 2);                       // column-stored
                if (t % 10 == 0) {
                    model_set(M, 0, 0);                   // every 10th: first pivot is 0
                }
                fill(x, n / 2);
                uint8_t b[32];
                model_mulv(b, M, n, n, x);
                model_rows(R, M, n);
                int singular = model_is_singular(M, n);
                unsigned ok = (unsigned)SOLVE(R, b, n);
                CHECK_EQ(ok != 0, !singular);             // the flag tells the truth
                if (!singular) {
                    CHECK_MEM_EQ(b, x, n / 2);            // and the answer is right
                }
                if (n == 64) {
                    singular64 += (unsigned)singular;
                }
            }
        }
        // Sanity check of the generator itself: about 6.6 % of random 64 x 64
        // matrices are singular (a 10 % share of them had a forced zero pivot,
        // which doesn't change that). A xorshift generator would give 100 %.
        CHECK(singular64 > 20 && singular64 < 140);
    }

    // Forced singular 64 x 64: row 2 = row 0 + row 1.
    {
        static uint8_t R[64 * 32];
        fill(M, 64 * 32);
        model_rows(R, M, 64);
        for (unsigned k = 0; k < 32; k++) {
            R[2 * 32 + k] = (uint8_t)(R[k] ^ R[32 + k]);
        }
        uint8_t b[32];
        fill(b, 32);
        CHECK_EQ(SOLVE(R, b, 64), 0);
    }

    return check_summary();
}
