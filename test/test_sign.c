// build: once
// M8 -- src/sign.c (spec Fig. 2, Sign): expand_v, the helpers solve_L and build_sig, the classic
// sign (the esk holds S), and the pkc+skc path calc_L_csk / sign_csk (only seed_sk, S never built).
//
// expand_v is compared with Python's hashlib. solve_L, build_sig and sign are compared with an
// independent, naive model: L_i = vᵀ·S_i and vᵀ·P1_i·v computed one polynomial at a time (slots found
// by counting, not with tri_idx), solved by plain Gauss-Jordan elimination. The model signer follows
// the spec exactly (vinegar = SHAKE256(M ‖ salt ‖ seed_sk ‖ ctr), the FIRST ctr whose L is
// invertible), so sign() must match it byte for byte, also for messages that need a retry.
// The pkc+skc path must give the same bytes: calc_L_csk == vT_mat(v, S), sign_csk == sign.
//
// Conventions: sign(), sign_csk() and verify() return 1 = success, 0 = failure;
// solve_L returns 1 if L is invertible.
// Layouts: signature = s_v (48 B) || s_o (32 B) || salt (16 B); esk = seed_sk || O || P1 || S.
//
// This is test code: the constant-time rules for src/ do not apply here.

#include <stdint.h>
#include <string.h>
#include "keygen.h"
#include "verify.h"
#include "sign.h"
#include "shake256.h"
#include "gf16-batch-ops.h"
#include "check.h"

#define NV _V                // 96 vinegar variables
#define NO _O                // 64 oil variables = 64 polynomials
#define SLOT (_O / 2)        // 32 bytes per slot

// ---- Expected values -------------------------------------------------------

// expand_v: hashlib.shake_256(M + salt + seed_sk + bytes([ctr])).digest(48),
// with salt = 00..0f, seed_sk = 00..1f, and M = "abc" or M[k] = 3k + 1 (mod 256).
static const struct {
    unsigned mlen;
    int abc;
    unsigned ctr;
    const char *v;
} EXPAND_V_CASES[] = {
    {   3, 1,   0, "f774ae2e6a06e1acefdf6245f6dea45eea2700db59f00e64644b55c4060537c7ff400c47adad5dca46b1dacbb4d3b68e" },
    {   3, 1,   1, "965d483b84e7b1fafaca0aca6789ae2003f810c8410b137621786a2ecca9ae2e830475256a76d977616c16031fa19038" },
    {   3, 1, 255, "4411d47a9b2389475a22fb71f5a1bb1f8f6ee873beb4b036e9084eba3d7a51a540158045a778661e0863eea28f53ccae" },
    {   0, 0,   0, "e17d4c34cc32380246e945b589660e58e8d79d5bd7e96bff7aa29f309066d2dce5a72a7cecb765065c5555f08a27e4bb" },
    {  87, 0,   7, "e69c7d9308f8250444d106d1d1ceaaf79ef3d88b3afa740b2b47acaed0f82564c6a8373302d78c15ae8c53f6a547a7e8" },  // 136 B in = one block
    {  88, 0,   7, "d671028bbac0167124eeb0ba177724a788eb190b17cca30dfc312be6c82b501bbc316fd2080b922ff9cfbbeaea41ce2c" },
    { 300, 0,   2, "fa8d7a7554fb6cd0e392a9470158f55e32cc5cb4782805b0edf444a62d6b4503fc6c50790827a661767bbe3ec58a66b8" },
};
#define N_EXPAND_V_CASES (sizeof EXPAND_V_CASES / sizeof EXPAND_V_CASES[0])

// seed_sk = 00..1f, M = "abc", salt = 00..0f (the first attempt, ctr = 0, succeeds).
static const char *X_ABC = "c3be252020d0918d943e3531d47d7b1d777dbe16e148fcb3fd94a2f8bd85579f";
static const char *SIG_ABC = "cd0c86cb554b11942905e6cba20b84fd1e8f53da9f9797fb8a815508a6470c6c"
                             "058eaabcb386bbc9df8c1d84b598ec73c3be252020d0918d943e3531d47d7b1d"
                             "777dbe16e148fcb3fd94a2f8bd85579f000102030405060708090a0b0c0d0e0f";

// Salts (salt[0] = k, the rest 0) for which "abc" needs a retry: found by a search, and the
// model below confirms the counter.
static const struct { uint8_t k; unsigned ctr; } RETRY_CASES[] = { { 11, 1 }, { 62, 2 } };
#define N_RETRY_CASES (sizeof RETRY_CASES / sizeof RETRY_CASES[0])

// ---- Independent model -----------------------------------------------------

static unsigned model_get(const uint8_t *p, unsigned i) {
    return (p[i >> 1] >> (4u * (i & 1u))) & 0xFu;
}

static void model_set(uint8_t *p, unsigned i, unsigned val) {
    unsigned shift = 4u * (i & 1u);
    p[i >> 1] = (uint8_t) ((p[i >> 1] & ~(0xFu << shift)) | (val << shift));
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

static unsigned model_inv(unsigned a) {
    for (unsigned b = 1; b < 16; b++) {
        if (model_mul(a, b) == 1) {
            return b;
        }
    }
    return 0;
}

// Slot numbers of P1's upper triangle, found by counting them row by row.
static unsigned tri_v[NV][NV];
static void model_count_slots(void) {
    unsigned n = 0;
    for (unsigned r = 0; r < NV; r++) {
        for (unsigned c = r; c < NV; c++) {
            tri_v[r][c] = n++;
        }
    }
}

// One attempt: A = [ L | t + vᵀ·P1·v ], row i = polynomial i, then Gauss-Jordan.
// Returns 1 and the 64 oil values, or 0 if L is singular.
static unsigned A[NO][NO + 1];
static int model_attempt(unsigned x[NO], const uint8_t *esk, const uint8_t vin[_V_BYTE], const uint8_t t[_PUB_M_BYTE]) {
    const uint8_t *P1 = esk + LEN_SKSEED + _O_MATRIX_BYTE;
    const uint8_t *S = P1 + _PK_P1_BYTE;
    for (unsigned i = 0; i < NO; i++) {
        unsigned rhs = model_get(t, i);
        for (unsigned j = 0; j < NV; j++) {
            for (unsigned k = j; k < NV; k++) {
                rhs ^= model_mul(model_get(P1 + tri_v[j][k] * SLOT, i), model_mul(model_get(vin, j), model_get(vin, k)));
            }
        }
        A[i][NO] = rhs;
        for (unsigned c = 0; c < NO; c++) {
            unsigned acc = 0;
            for (unsigned j = 0; j < NV; j++) {
                acc ^= model_mul(model_get(vin, j), model_get(S + (j * NO + c) * SLOT, i));
            }
            A[i][c] = acc;
        }
    }
    for (unsigned col = 0; col < NO; col++) {
        unsigned p = col;
        while (p < NO && A[p][col] == 0) {
            p++;
        }
        if (p == NO) {
            return 0;
        }
        for (unsigned c = 0; c <= NO; c++) {
            unsigned tmp = A[p][c];
            A[p][c] = A[col][c];
            A[col][c] = tmp;
        }
        unsigned iv = model_inv(A[col][col]);
        for (unsigned c = 0; c <= NO; c++) {
            A[col][c] = model_mul(A[col][c], iv);
        }
        for (unsigned r = 0; r < NO; r++) {
            unsigned f = A[r][col];
            if (r != col && f != 0) {
                for (unsigned c = 0; c <= NO; c++) {
                    A[r][c] ^= model_mul(f, A[col][c]);
                }
            }
        }
    }
    for (unsigned c = 0; c < NO; c++) {
        x[c] = A[c][NO];
    }
    return 1;
}

// The spec's signer: vinegar from SHAKE256(M ‖ salt ‖ seed_sk ‖ ctr), the first ctr that works.
// Returns 1 and the counter used, or 0 after 256 singular attempts.
static int model_sign(uint8_t sig[OV_SIGNATUREBYTES], const uint8_t *esk, const uint8_t *M, unsigned mlen,
                      const uint8_t salt[_SALT_BYTE], unsigned *ctr_used) {
    const uint8_t *O = esk + LEN_SKSEED;
    uint8_t t[_PUB_M_BYTE], vin[_V_BYTE];
    unsigned x[NO];
    hash_msg(t, M, mlen, salt);
    for (unsigned ctr = 0; ctr < 256; ctr++) {
        shake256_ctx h;
        uint8_t c8 = (uint8_t) ctr;
        shake256_init(&h);
        shake256_absorb(&h, M, mlen);
        shake256_absorb(&h, salt, _SALT_BYTE);
        shake256_absorb(&h, esk, LEN_SKSEED);                  // seed_sk = the first 32 bytes of esk
        shake256_absorb(&h, &c8, 1);
        shake256_finalize(&h);
        shake256_squeeze(&h, vin, _V_BYTE);
        if (!model_attempt(x, esk, vin, t)) {
            continue;
        }
        memset(sig, 0, OV_SIGNATUREBYTES);
        for (unsigned k = 0; k < NV; k++) {                     // s_v = vin + O·x
            unsigned acc = model_get(vin, k);
            for (unsigned c = 0; c < NO; c++) {
                acc ^= model_mul(model_get(O + c * _V_BYTE, k), x[c]);
            }
            model_set(sig, k, acc);
        }
        for (unsigned c = 0; c < NO; c++) {                     // s_o = x
            model_set(sig, NV + c, x[c]);
        }
        memcpy(sig + _PUB_N_BYTE, salt, _SALT_BYTE);
        *ctr_used = ctr;
        return 1;
    }
    return 0;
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

// Multiply-based generator (not xorshift: see IMPROVEMENTS 6.2).
static uint32_t rng_state = 0x5EEDF00Du;
static uint32_t rnd32(void) {
    rng_state = rng_state * 1103515245u + 12345u;
    return rng_state;
}
static void fill(uint8_t *p, size_t n) {
    for (size_t k = 0; k < n; k++) {
        p[k] = (uint8_t) (rnd32() >> 24);
    }
}

#define CANARY_BYTE 0xA5
static unsigned past_end(const uint8_t *buf, size_t len) {    // canary bytes changed after buf[len-1]
    unsigned bad = 0;
    for (size_t k = len; k < len + 16; k++) {
        bad += buf[k] != CANARY_BYTE;
    }
    return bad;
}

static uint8_t cpk[_CPK_BYTE], csk[_CSK_BYTE], esk[_ESK_BYTE], esk_copy[_ESK_BYTE], esk_noS[_ESK_BYTE];
static uint8_t epk[_EPK_BYTE];
static uint8_t M[3300], M_copy[3300];

int main(void) {
    model_count_slots();

    uint8_t seed_sk[LEN_SKSEED], salt0[_SALT_BYTE];
    for (unsigned k = 0; k < LEN_SKSEED; k++) {
        seed_sk[k] = (uint8_t) k;
    }
    for (unsigned k = 0; k < _SALT_BYTE; k++) {
        salt0[k] = (uint8_t) k;
    }
    compact_keygen(cpk, csk, seed_sk);
    expand_esk(esk, csk);
    expand_epk(epk, cpk);
    memcpy(esk_copy, esk, _ESK_BYTE);
    static const uint8_t abc[3] = { 'a', 'b', 'c' };
    const uint8_t *O = esk + LEN_SKSEED;                        // esk = seed_sk || O || P1 || S
    const uint8_t *P1 = O + _O_MATRIX_BYTE;
    const uint8_t *S = P1 + _PK_P1_BYTE;
    const uint8_t *P2 = epk + _PK_P1_BYTE;                      // epk = P1 || P2 || P3

    // =====================================================================
    // expand_v: vin = SHAKE256(M || salt || seed_sk || ctr), 48 bytes
    // =====================================================================
    {
        uint8_t v[_V_BYTE + 16], want[_V_BYTE], salt_copy[_SALT_BYTE], seed_copy[LEN_SKSEED];
        for (unsigned k = 0; k < 300; k++) {
            M[k] = (uint8_t) (3u * k + 1u);
        }
        memcpy(M_copy, M, 300);
        memcpy(salt_copy, salt0, _SALT_BYTE);
        memcpy(seed_copy, seed_sk, LEN_SKSEED);
        for (size_t c = 0; c < N_EXPAND_V_CASES; c++) {
            memset(v, CANARY_BYTE, sizeof v);
            expand_v(v, EXPAND_V_CASES[c].abc ? abc : M, EXPAND_V_CASES[c].mlen, salt0, seed_sk,
                     (uint8_t) EXPAND_V_CASES[c].ctr);
            from_hex(want, EXPAND_V_CASES[c].v, _V_BYTE);
            CHECK_MEM_EQ(v, want, _V_BYTE);
            CHECK_EQ(past_end(v, _V_BYTE), 0);
        }
        CHECK_MEM_EQ(M, M_copy, 300);                            // inputs untouched
        CHECK_MEM_EQ(salt0, salt_copy, _SALT_BYTE);
        CHECK_MEM_EQ(seed_sk, seed_copy, LEN_SKSEED);
    }

    // =====================================================================
    // solve_L: x = t + vᵀ·P1·v, then solves L·x = that; returns 1 if L is invertible.
    // L comes from the classic gf16b_vT_mat(v, S) (checked in test_gf16b.c).
    // =====================================================================
    {
        uint8_t t[_PUB_M_BYTE], t_copy[_PUB_M_BYTE], v[_V_BYTE], v_copy[_V_BYTE], x[_O_BYTE + 16], want[_O_BYTE];
        uint8_t Lcol[_O * _O_BYTE], L_copy[_O * _O_BYTE];
        hash_msg(t, abc, 3, salt0);
        expand_v(v, abc, 3, salt0, seed_sk, 0);
        gf16b_vT_mat(Lcol, v, S, _V, _O);
        memcpy(L_copy, Lcol, sizeof Lcol);
        memset(x, CANARY_BYTE, sizeof x);                       // garbage in x on purpose
        CHECK_EQ(solve_L(x, Lcol, v, P1, t), 1);
        from_hex(want, X_ABC, _O_BYTE);
        CHECK_MEM_EQ(x, want, _O_BYTE);
        CHECK_EQ(past_end(x, _O_BYTE), 0);
        CHECK_MEM_EQ(Lcol, L_copy, sizeof Lcol);                // L is only read

        // Random vinegars and targets: the same flag as the model, and the same x when L is invertible.
        unsigned flag_bad = 0, x_bad = 0, invertible = 0, inputs_changed = 0;
        for (unsigned trial = 0; trial < 16; trial++) {
            unsigned mx[NO];
            fill(v, _V_BYTE);
            fill(t, _PUB_M_BYTE);
            memcpy(v_copy, v, _V_BYTE);
            memcpy(t_copy, t, _PUB_M_BYTE);
            int model_ok = model_attempt(mx, esk, v, t);
            gf16b_vT_mat(Lcol, v, S, _V, _O);
            uint8_t ok = solve_L(x, Lcol, v, P1, t);
            flag_bad += ok != (uint8_t) model_ok;
            if (model_ok && ok) {
                invertible++;
                for (unsigned c = 0; c < NO; c++) {
                    x_bad += model_get(x, c) != mx[c];
                }
            }
            inputs_changed += memcmp(v, v_copy, _V_BYTE) != 0;
            inputs_changed += memcmp(t, t_copy, _PUB_M_BYTE) != 0;
        }
        CHECK_EQ(flag_bad, 0);
        CHECK_EQ(x_bad, 0);
        CHECK(invertible > 0);                                   // the comparison is not vacuous
        CHECK_EQ(inputs_changed, 0);

        memset(Lcol, 0, sizeof Lcol);                            // L = 0: singular
        CHECK_EQ(solve_L(x, Lcol, v, P1, t), 0);
        CHECK_MEM_EQ(esk, esk_copy, _ESK_BYTE);
    }

    // =====================================================================
    // build_sig: sig = (v + O·x) || x || salt
    // =====================================================================
    {
        uint8_t v[_V_BYTE], x[_O_BYTE], salt[_SALT_BYTE], sig[OV_SIGNATUREBYTES + 16], want[OV_SIGNATUREBYTES], msig[OV_SIGNATUREBYTES];
        expand_v(v, abc, 3, salt0, seed_sk, 0);
        from_hex(x, X_ABC, _O_BYTE);
        memset(sig, CANARY_BYTE, sizeof sig);
        build_sig(sig, v, O, x, salt0);
        from_hex(want, SIG_ABC, OV_SIGNATUREBYTES);
        CHECK_MEM_EQ(sig, want, OV_SIGNATUREBYTES);
        CHECK_EQ(past_end(sig, OV_SIGNATUREBYTES), 0);

        unsigned mismatches = 0;                                 // random v, x, salt vs the model
        for (unsigned trial = 0; trial < 8; trial++) {
            fill(v, _V_BYTE);
            fill(x, _O_BYTE);
            fill(salt, _SALT_BYTE);
            memset(msig, 0, sizeof msig);
            for (unsigned k = 0; k < NV; k++) {
                unsigned acc = model_get(v, k);
                for (unsigned c = 0; c < NO; c++) {
                    acc ^= model_mul(model_get(O + c * _V_BYTE, k), model_get(x, c));
                }
                model_set(msig, k, acc);
            }
            memcpy(msig + _V_BYTE, x, _O_BYTE);
            memcpy(msig + _PUB_N_BYTE, salt, _SALT_BYTE);
            build_sig(sig, v, O, x, salt);
            mismatches += memcmp(sig, msig, OV_SIGNATUREBYTES) != 0;
        }
        CHECK_EQ(mismatches, 0);
    }

    // =====================================================================
    // calc_L_csk: L = vᵀ·P2 + ((P1 + P1ᵀ)·v)ᵀ·O, must equal the classic vᵀ·S byte for byte
    // =====================================================================
    {
        uint8_t v[_V_BYTE], L[_O * _O_BYTE + 16], Lc[_O * _O_BYTE];
        expand_v(v, abc, 3, salt0, seed_sk, 0);
        memset(L, CANARY_BYTE, sizeof L);                        // garbage in L on purpose
        calc_L_csk(L, P1, P2, O, v);
        gf16b_vT_mat(Lc, v, S, _V, _O);
        CHECK_MEM_EQ(L, Lc, sizeof Lc);
        CHECK_EQ(past_end(L, sizeof Lc), 0);
        unsigned differ = 0;
        for (unsigned trial = 0; trial < 8; trial++) {
            fill(v, _V_BYTE);
            calc_L_csk(L, P1, P2, O, v);
            gf16b_vT_mat(Lc, v, S, _V, _O);
            differ += memcmp(L, Lc, sizeof Lc) != 0;
        }
        CHECK_EQ(differ, 0);
        CHECK_MEM_EQ(esk, esk_copy, _ESK_BYTE);
    }

    // =====================================================================
    // sign: sig = (v + O·x) || x || salt, the same bytes as the spec's model
    // =====================================================================
    {
        uint8_t sig[OV_SIGNATUREBYTES + 16], sig2[OV_SIGNATUREBYTES], msig[OV_SIGNATUREBYTES];
        uint8_t want[OV_SIGNATUREBYTES], salt[_SALT_BYTE], salt_copy[_SALT_BYTE];
        unsigned ctr_used;

        // The checkpoint
        memset(sig, CANARY_BYTE, sizeof sig);
        CHECK_EQ(sign(sig, esk, abc, 3, salt0), 1);
        from_hex(want, SIG_ABC, OV_SIGNATUREBYTES);
        CHECK_MEM_EQ(sig, want, OV_SIGNATUREBYTES);
        CHECK_EQ(past_end(sig, OV_SIGNATUREBYTES), 0);
        CHECK_EQ(verify(epk, abc, 3, sig), 1);

        // Retries: sign must take the FIRST counter whose L is invertible, as the model does
        for (size_t r = 0; r < N_RETRY_CASES; r++) {
            memset(salt, 0, sizeof salt);
            salt[0] = RETRY_CASES[r].k;
            ctr_used = 999;
            CHECK_EQ(model_sign(msig, esk, abc, 3, salt, &ctr_used), 1);
            CHECK_EQ(ctr_used, RETRY_CASES[r].ctr);
            CHECK_EQ(verify(epk, abc, 3, msig), 1);              // the model itself is right
            CHECK_EQ(sign(sig, esk, abc, 3, salt), 1);
            CHECK_MEM_EQ(sig, msig, OV_SIGNATUREBYTES);
        }

        // The model and sign() agree for message lengths around the 136-byte SHAKE block
        static const unsigned MLENS[] = { 0, 1, 87, 88, 119, 120, 135, 136, 1000 };
        for (size_t n = 0; n < sizeof MLENS / sizeof MLENS[0]; n++) {
            unsigned mlen = MLENS[n];
            fill(M, mlen);
            fill(salt, _SALT_BYTE);
            memcpy(M_copy, M, mlen);
            memcpy(salt_copy, salt, _SALT_BYTE);
            CHECK_EQ(model_sign(msig, esk, M, mlen, salt, &ctr_used), 1);
            CHECK_EQ(sign(sig, esk, M, mlen, salt), 1);
            CHECK_MEM_EQ(sig, msig, OV_SIGNATUREBYTES);
            CHECK_MEM_EQ(M, M_copy, mlen);                       // inputs untouched
            CHECK_MEM_EQ(salt, salt_copy, _SALT_BYTE);
        }
        CHECK_MEM_EQ(esk, esk_copy, _ESK_BYTE);

        // Many messages (0..3299 bytes): signed, accepted by verify, and the same inputs give the
        // same signature. (In a debug build one sign takes ~23 ms and one verify ~18 ms, hence 40.)
        unsigned n_msgs = 40, signed_ok = 0, accepted = 0, same = 0;
        for (unsigned n = 0; n < n_msgs; n++) {
            unsigned mlen = (rnd32() >> 8) % 3300;
            fill(M, mlen);
            fill(salt, _SALT_BYTE);
            signed_ok += sign(sig, esk, M, mlen, salt) == 1;
            accepted += verify(epk, M, mlen, sig) == 1;
            sign(sig2, esk, M, mlen, salt);
            same += memcmp(sig, sig2, OV_SIGNATUREBYTES) == 0;
        }
        CHECK_EQ(signed_ok, n_msgs);
        CHECK_EQ(accepted, n_msgs);
        CHECK_EQ(same, n_msgs);

        // A different salt or message gives a different signature
        fill(M, 100);
        fill(salt, _SALT_BYTE);
        sign(sig, esk, M, 100, salt);
        salt[5] ^= 0x01;
        sign(sig2, esk, M, 100, salt);
        CHECK(memcmp(sig, sig2, OV_SIGNATUREBYTES) != 0);
        salt[5] ^= 0x01;
        M[50] ^= 0x01;
        sign(sig2, esk, M, 100, salt);
        CHECK(memcmp(sig, sig2, OV_SIGNATUREBYTES) != 0);

        // Anything changed after signing is rejected (test_verify.c flips every byte; a sample here)
        uint8_t m3[3];
        memcpy(m3, abc, 3);
        sign(sig, esk, m3, 3, salt0);
        unsigned not_rejected = 0;
        for (unsigned byte = 0; byte < 3; byte++) {              // one bit of each message byte
            m3[byte] ^= (uint8_t) (1u << (3 * byte));
            not_rejected += verify(epk, m3, 3, sig) != 0;
            m3[byte] ^= (uint8_t) (1u << (3 * byte));
        }
        static const unsigned FLIP[] = { 0, 47, 48, 79, 80, 95 };  // first and last byte of s_v, s_o, salt
        for (size_t f = 0; f < sizeof FLIP / sizeof FLIP[0]; f++) {
            sig[FLIP[f]] ^= (uint8_t) (1u << (f % 8));
            not_rejected += verify(epk, m3, 3, sig) != 0;
            sig[FLIP[f]] ^= (uint8_t) (1u << (f % 8));
        }
        CHECK_EQ(not_rejected, 0);
        CHECK_EQ(verify(epk, m3, 3, sig), 1);                    // and untouched again: accepted
    }

    // =====================================================================
    // sign_csk: from the 32-byte seed_sk only, the same bytes as the classic sign
    // (its "all 256 attempts fail" path can't be forced from a seed, unlike S = 0 below)
    // =====================================================================
    {
        uint8_t sig[OV_SIGNATUREBYTES + 16], sig2[OV_SIGNATUREBYTES], want[OV_SIGNATUREBYTES];
        uint8_t salt[_SALT_BYTE], seed_copy[LEN_SKSEED];
        memcpy(seed_copy, seed_sk, LEN_SKSEED);

        memset(sig, CANARY_BYTE, sizeof sig);                    // the checkpoint
        CHECK_EQ(sign_csk(sig, seed_sk, abc, 3, salt0), 1);
        from_hex(want, SIG_ABC, OV_SIGNATUREBYTES);
        CHECK_MEM_EQ(sig, want, OV_SIGNATUREBYTES);
        CHECK_EQ(past_end(sig, OV_SIGNATUREBYTES), 0);
        CHECK_EQ(verify(epk, abc, 3, sig), 1);

        for (size_t r = 0; r < N_RETRY_CASES; r++) {             // retries: the same first counter as sign
            memset(salt, 0, sizeof salt);
            salt[0] = RETRY_CASES[r].k;
            CHECK_EQ(sign_csk(sig, seed_sk, abc, 3, salt), 1);
            CHECK_EQ(sign(sig2, esk, abc, 3, salt), 1);
            CHECK_MEM_EQ(sig, sig2, OV_SIGNATUREBYTES);
        }

        unsigned n_msgs = 12, same = 0, accepted = 0;            // random messages, 0..3299 bytes
        for (unsigned n = 0; n < n_msgs; n++) {
            unsigned mlen = (rnd32() >> 8) % 3300;
            fill(M, mlen);
            fill(salt, _SALT_BYTE);
            memcpy(M_copy, M, mlen);
            sign_csk(sig, seed_sk, M, mlen, salt);
            sign(sig2, esk, M, mlen, salt);
            same += memcmp(sig, sig2, OV_SIGNATUREBYTES) == 0;
            accepted += verify(epk, M, mlen, sig) == 1;
            CHECK_MEM_EQ(M, M_copy, mlen);                       // inputs untouched
        }
        CHECK_EQ(same, n_msgs);
        CHECK_EQ(accepted, n_msgs);
        CHECK_MEM_EQ(seed_sk, seed_copy, LEN_SKSEED);
    }

    // =====================================================================
    // sign, failure path: with S = 0 every L is 0, so all 256 attempts fail
    // =====================================================================
    {
        uint8_t sig[OV_SIGNATUREBYTES + 16];
        memcpy(esk_noS, esk, _ESK_BYTE);
        memset(esk_noS + LEN_SKSEED + _O_MATRIX_BYTE + _PK_P1_BYTE, 0, _S_MATRIX_BYTE);
        memset(sig, CANARY_BYTE, sizeof sig);
        CHECK_EQ(sign(sig, esk_noS, abc, 3, salt0), 0);
        unsigned written = 0;
        for (size_t k = 0; k < sizeof sig; k++) {
            written += sig[k] != CANARY_BYTE;
        }
        CHECK_EQ(written, 0);                                    // nothing written on failure
    }

    return check_summary();
}
