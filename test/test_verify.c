// build: once
// M7 -- src/verify.c: hash_msg, eval_public_map and verify (spec Fig. 2, Verify).
//
// Expected hash bytes come from Python's hashlib (shake_256(M || salt).digest(32)).
// eval_public_map is compared with an independent, naive GF(16) model of P(s), one
// polynomial at a time, slots found by counting (not with tri_idx).
//
// Real signatures are made here by a naive model signer that uses the classic esk
// (O and S), exactly like Sign will:
//   pick vinegar v, solve (vᵀ·S_i)·x = t_i + vᵀ·P1_i·v for i = 0..63, then s = (v + O·x, x).
// The signer is checked against the model of P before verify() ever sees its output, so a
// rejected signature points at verify(), not at the test.
//
// Layouts: signature = s_v (48 B) || s_o (32 B) || salt (16 B); epk = P1 || P2 || P3;
// esk = seed_sk || O || P1 || S. A slot holds one coefficient of each of the 64 polynomials.
//
// This is test code: the constant-time rules for src/ do not apply here.

#include <stdint.h>
#include <string.h>
#include "keygen.h"
#include "verify.h"
#include "check.h"

#define NV _V                // 96 vinegar variables
#define NO _O                // 64 oil variables = 64 polynomials
#define SLOT (_O / 2)        // 32 bytes per slot

// ---- Expected values (hashlib) --------------------------------------------

// hash_msg cases. M is built from m_kind (see make_msg); salt is 00..0f or a fill byte.
static const struct {
    unsigned mlen;
    unsigned m_kind;         // 0: "abc", 1: M[k] = k, 2: M[k] = 7k
    int salt_fill;           // -1: salt[k] = k, else every byte = salt_fill
    const char *t;
} HASH_CASES[] = {
    {   3, 0,   -1, "5f4cca87b6a970bd06653fefd0f239eea20832be4780abfa7a86c722833f8e3c" },
    {   0, 1,   -1, "11a535d23a5aa23d22f8a025ad4253c606e9244d648faa06071735c215a1e349" },
    { 120, 1, 0xff, "3df379ea1a2f980defa9bd60fbe2cab95265d87ca2bbc57383b1e0d0baca5895" },  // M || salt = 136 = the rate
    { 300, 2, 0xa5, "193722da1d00cab0ca9f5fd31854a1e107fc2547275f41a94832afa8afd9b66a" },  // crosses 2 blocks
};
#define N_HASH_CASES (sizeof HASH_CASES / sizeof HASH_CASES[0])

// eval_public_map with seed_sk = 00..1f: one block at a time, then all three.
//   s_v[0] = 1 picks P1 slot (0,0); s_o[0] = 1 picks P3 slot (0,0); both add P2 slot (0,0).
static const char *EVAL_V0 = "7b2d89fdb61420b996f2acbb8090dc36b4bdcfc8cc8e98132642a249c89425c6";
static const char *EVAL_O0 = "b2d5da2567b1573f343b33b5da77513a936ce3e00309fee48bb6eb03c67aba45";
static const char *EVAL_BOTH = "483631165df46f5eb83f2a4fe06afa2d749a39925d6282c6359cf91722c59f3a";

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

// Polynomial i of P at s = (s_v, s_o): the three blocks of [[P1, P2], [0, P3]], term by term.
static unsigned model_P(const uint8_t *epk, const uint8_t *s, unsigned i) {
    const uint8_t *P1 = epk, *P2 = epk + _PK_P1_BYTE, *P3 = P2 + _PK_P2_BYTE;
    unsigned y = 0;
    for (unsigned j = 0; j < NV; j++) {
        unsigned sj = model_get(s, j);
        for (unsigned k = j; k < NV; k++) {
            y ^= model_mul(model_get(P1 + tri_v[j][k] * SLOT, i), model_mul(sj, model_get(s, k)));
        }
        for (unsigned c = 0; c < NO; c++) {
            y ^= model_mul(model_get(P2 + (j * NO + c) * SLOT, i), model_mul(sj, model_get(s, NV + c)));
        }
    }
    for (unsigned a = 0; a < NO; a++) {
        for (unsigned b = a; b < NO; b++) {
            y ^= model_mul(model_get(P3 + tri_m[a][b] * SLOT, i), model_mul(model_get(s, NV + a), model_get(s, NV + b)));
        }
    }
    return y;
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
static uint32_t rng_state = 0x0BADC0DEu;
static uint8_t rnd(void) {
    rng_state = rng_state * 1103515245u + 12345u;
    return (uint8_t) (rng_state >> 24);
}

#define CANARY_BYTE 0xA5
static unsigned past_end(const uint8_t *buf, size_t len) {    // canary bytes changed after buf[len-1]
    unsigned bad = 0;
    for (size_t k = len; k < len + 16; k++) {
        bad += buf[k] != CANARY_BYTE;
    }
    return bad;
}

// Model signer (see the top of the file). Returns 0 on success, -1 if 50 vinegars in a row
// gave a singular system (probability about 0.07 per try, so this never happens).
// wrong_poly < 64 makes a near miss: P(s) = t everywhere except polynomial wrong_poly (t + 1 there).
#define NONE NO
static unsigned A[NO][NO + 1];
static int model_sign(uint8_t sig[OV_SIGNATUREBYTES], const uint8_t *esk,
                      const uint8_t *M, unsigned mlen, const uint8_t salt[_SALT_BYTE], unsigned wrong_poly) {
    const uint8_t *O = esk + LEN_SKSEED;
    const uint8_t *P1 = O + _O_MATRIX_BYTE;
    const uint8_t *S = P1 + _PK_P1_BYTE;
    uint8_t t[_PUB_M_BYTE], v[_V_BYTE];
    hash_msg(t, M, mlen, salt);

    for (unsigned tries = 0; tries < 50; tries++) {
        for (unsigned k = 0; k < _V_BYTE; k++) {
            v[k] = rnd();
        }
        // Row i: (vᵀ·S_i) | t_i + vᵀ·P1_i·v
        for (unsigned i = 0; i < NO; i++) {
            unsigned rhs = model_get(t, i) ^ (i == wrong_poly);
            for (unsigned j = 0; j < NV; j++) {
                for (unsigned k = j; k < NV; k++) {
                    rhs ^= model_mul(model_get(P1 + tri_v[j][k] * SLOT, i), model_mul(model_get(v, j), model_get(v, k)));
                }
            }
            A[i][NO] = rhs;
            for (unsigned c = 0; c < NO; c++) {
                unsigned acc = 0;
                for (unsigned j = 0; j < NV; j++) {
                    acc ^= model_mul(model_get(v, j), model_get(S + (j * NO + c) * SLOT, i));
                }
                A[i][c] = acc;
            }
        }
        // Gauss-Jordan elimination
        int singular = 0;
        for (unsigned col = 0; col < NO && !singular; col++) {
            unsigned p = col;
            while (p < NO && A[p][col] == 0) {
                p++;
            }
            if (p == NO) {
                singular = 1;
                break;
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
        if (singular) {
            continue;
        }
        // s = (v + O·x, x), then the salt
        memset(sig, 0, OV_SIGNATUREBYTES);
        for (unsigned k = 0; k < NV; k++) {
            unsigned acc = model_get(v, k);
            for (unsigned c = 0; c < NO; c++) {
                acc ^= model_mul(model_get(O + c * _V_BYTE, k), A[c][NO]);
            }
            model_set(sig, k, acc);
        }
        for (unsigned c = 0; c < NO; c++) {
            model_set(sig, NV + c, A[c][NO]);
        }
        memcpy(sig + _PUB_N_BYTE, salt, _SALT_BYTE);
        return 0;
    }
    return -1;
}

// Bytes of a message of the given kind (see HASH_CASES).
static void make_msg(uint8_t *M, unsigned mlen, unsigned kind) {
    for (unsigned k = 0; k < mlen; k++) {
        M[k] = kind == 0 ? (uint8_t) "abc"[k % 3] : kind == 1 ? (uint8_t) k : (uint8_t) (7u * k);
    }
}

static uint8_t cpk[_CPK_BYTE], csk[_CSK_BYTE], esk[_ESK_BYTE];
static uint8_t epk[_EPK_BYTE], epk_copy[_EPK_BYTE], epk_other[_EPK_BYTE];

int main(void) {
    model_count_slots();

    uint8_t seed_sk[LEN_SKSEED];
    for (unsigned k = 0; k < LEN_SKSEED; k++) {
        seed_sk[k] = (uint8_t) k;
    }
    compact_keygen(cpk, csk, seed_sk);
    expand_esk(esk, csk);
    expand_epk(epk, cpk);
    memcpy(epk_copy, epk, _EPK_BYTE);
    memset(seed_sk, 0x5a, LEN_SKSEED);                          // a second key, for "wrong key"
    compact_keygen(cpk, csk, seed_sk);
    expand_epk(epk_other, cpk);

    // =====================================================================
    // hash_msg: t = SHAKE256(M || salt), 32 bytes
    // =====================================================================
    for (size_t h = 0; h < N_HASH_CASES; h++) {
        uint8_t M[300], M_copy[300], salt[_SALT_BYTE], salt_copy[_SALT_BYTE];
        uint8_t t[_PUB_M_BYTE + 16], want[_PUB_M_BYTE];
        unsigned mlen = HASH_CASES[h].mlen;
        make_msg(M, mlen, HASH_CASES[h].m_kind);
        for (unsigned k = 0; k < _SALT_BYTE; k++) {
            salt[k] = HASH_CASES[h].salt_fill < 0 ? (uint8_t) k : (uint8_t) HASH_CASES[h].salt_fill;
        }
        memcpy(M_copy, M, mlen);
        memcpy(salt_copy, salt, _SALT_BYTE);
        memset(t, CANARY_BYTE, sizeof t);

        hash_msg(t, M, mlen, salt);
        from_hex(want, HASH_CASES[h].t, _PUB_M_BYTE);
        CHECK_MEM_EQ(t, want, _PUB_M_BYTE);
        CHECK_EQ(past_end(t, _PUB_M_BYTE), 0);
        CHECK_MEM_EQ(M, M_copy, mlen);                          // inputs untouched
        CHECK_MEM_EQ(salt, salt_copy, _SALT_BYTE);
    }

    // =====================================================================
    // eval_public_map: y = P(s) = s_vᵀP1s_v + s_vᵀP2s_o + s_oᵀP3s_o
    // =====================================================================
    {
        uint8_t s[_PUB_N_BYTE], s_copy[_PUB_N_BYTE], y[_PUB_M_BYTE + 16], want[_PUB_M_BYTE];

        memset(s, 0, sizeof s);                                // P(0) = 0
        memset(y, CANARY_BYTE, sizeof y);
        eval_public_map(y, epk, s);
        memset(want, 0, sizeof want);
        CHECK_MEM_EQ(y, want, _PUB_M_BYTE);
        CHECK_EQ(past_end(y, _PUB_M_BYTE), 0);

        s[0] = 0x01;                                            // s_v[0] = 1: P1 only
        memset(y, CANARY_BYTE, sizeof y);
        eval_public_map(y, epk, s);
        from_hex(want, EVAL_V0, _PUB_M_BYTE);
        CHECK_MEM_EQ(y, want, _PUB_M_BYTE);

        s[0] = 0x00;
        s[_V_BYTE] = 0x01;                                      // s_o[0] = 1: P3 only
        memset(y, CANARY_BYTE, sizeof y);
        eval_public_map(y, epk, s);
        from_hex(want, EVAL_O0, _PUB_M_BYTE);
        CHECK_MEM_EQ(y, want, _PUB_M_BYTE);

        s[0] = 0x01;                                            // both: P1 + P2 + P3
        memset(y, CANARY_BYTE, sizeof y);
        eval_public_map(y, epk, s);
        from_hex(want, EVAL_BOTH, _PUB_M_BYTE);
        CHECK_MEM_EQ(y, want, _PUB_M_BYTE);
        CHECK_EQ(past_end(y, _PUB_M_BYTE), 0);

        for (unsigned trial = 0; trial < 4; trial++) {          // random s vs the model, all 64 polynomials
            for (unsigned k = 0; k < _PUB_N_BYTE; k++) {
                s[k] = rnd();
            }
            memcpy(s_copy, s, sizeof s);
            memset(y, CANARY_BYTE, sizeof y);
            eval_public_map(y, epk, s);
            unsigned bad = 0;
            for (unsigned i = 0; i < NO; i++) {
                bad += model_get(y, i) != model_P(epk, s, i);
            }
            CHECK_EQ(bad, 0);
            CHECK_EQ(past_end(y, _PUB_M_BYTE), 0);
            CHECK_MEM_EQ(s, s_copy, _PUB_N_BYTE);               // inputs untouched
        }
        CHECK_MEM_EQ(epk, epk_copy, _EPK_BYTE);
    }

    // =====================================================================
    // verify: valid signatures are accepted (returns 1)
    // =====================================================================
    static const unsigned MLENS[] = { 0, 1, 3, 119, 120, 121, 135, 300 };   // around the 136-byte rate
    uint8_t M[300], sig[OV_SIGNATUREBYTES];
    unsigned signer_bad = 0;
    for (size_t n = 0; n < sizeof MLENS / sizeof MLENS[0]; n++) {
        uint8_t salt[_SALT_BYTE], t[_PUB_M_BYTE], M_copy[300], sig_copy[OV_SIGNATUREBYTES];
        unsigned mlen = MLENS[n];
        for (unsigned k = 0; k < mlen; k++) {
            M[k] = rnd();
        }
        for (unsigned k = 0; k < _SALT_BYTE; k++) {
            salt[k] = rnd();
        }
        CHECK_EQ(model_sign(sig, esk, M, mlen, salt, NONE), 0);
        hash_msg(t, M, mlen, salt);                             // the signer itself: model P(s) = t
        for (unsigned i = 0; i < NO; i++) {
            signer_bad += model_P(epk, sig, i) != model_get(t, i);
        }
        memcpy(M_copy, M, mlen);
        memcpy(sig_copy, sig, sizeof sig);
        CHECK_EQ(verify(epk, M, mlen, sig), 1);
        CHECK_MEM_EQ(M, M_copy, mlen);                          // inputs untouched
        CHECK_MEM_EQ(sig, sig_copy, OV_SIGNATUREBYTES);
    }
    CHECK_EQ(signer_bad, 0);
    CHECK_MEM_EQ(epk, epk_copy, _EPK_BYTE);

    // =====================================================================
    // verify: anything changed is rejected (returns 0)
    // =====================================================================
    {
        uint8_t salt[_SALT_BYTE];
        for (unsigned k = 0; k < _SALT_BYTE; k++) {
            salt[k] = (uint8_t) k;
        }
        memcpy(M, "abc", 3);

        // Near misses: right on 63 polynomials, off by 1 on the first, a middle or the last one.
        // Catches a comparison that skips bytes or nibbles of y and t.
        uint8_t t[_PUB_M_BYTE];
        hash_msg(t, M, 3, salt);
        static const unsigned WRONG[] = { 0, 1, 37, 62, 63 };
        for (unsigned w = 0; w < sizeof WRONG / sizeof WRONG[0]; w++) {
            CHECK_EQ(model_sign(sig, esk, M, 3, salt, WRONG[w]), 0);
            unsigned off = 0;
            for (unsigned i = 0; i < NO; i++) {
                off += model_P(epk, sig, i) != model_get(t, i);
            }
            CHECK_EQ(off, 1);                                   // the near miss really is one polynomial off
            CHECK_EQ(verify(epk, M, 3, sig), 0);
        }

        CHECK_EQ(model_sign(sig, esk, M, 3, salt, NONE), 0);
        CHECK_EQ(verify(epk, M, 3, sig), 1);                    // untampered: accepted

        unsigned not_rejected = 0;
        for (unsigned bit = 0; bit < 3 * 8; bit++) {            // every bit of the message
            M[bit / 8] ^= (uint8_t) (1u << (bit % 8));
            not_rejected += verify(epk, M, 3, sig) != 0;
            M[bit / 8] ^= (uint8_t) (1u << (bit % 8));
        }
        CHECK_EQ(not_rejected, 0);

        CHECK_EQ(verify(epk, M, 2, sig), 0);                   // message cut short
        M[3] = 0;
        CHECK_EQ(verify(epk, M, 4, sig), 0);                   // message with an extra byte

        not_rejected = 0;
        for (unsigned b = 0; b < OV_SIGNATUREBYTES; b++) {      // one bit of every byte: s_v, s_o, salt
            sig[b] ^= (uint8_t) (1u << (b % 8));
            not_rejected += verify(epk, M, 3, sig) != 0;
            sig[b] ^= (uint8_t) (1u << (b % 8));
        }
        CHECK_EQ(not_rejected, 0);

        // One bit of epk in each block, at a slot whose term is non-zero for this s,
        // so the change must reach y (a slot multiplied by a zero s_j would not).
        unsigned j = 0, a = 0;
        while (model_get(sig, j) == 0) {
            j++;
        }
        while (model_get(sig, NV + a) == 0) {
            a++;
        }
        const size_t offs[3] = {
            (size_t) tri_v[j][j] * SLOT,                                         // P1 slot (j, j)
            _PK_P1_BYTE + (size_t) (j * NO + a) * SLOT,                          // P2 slot (j, a)
            _PK_P1_BYTE + _PK_P2_BYTE + (size_t) tri_m[a][a] * SLOT,             // P3 slot (a, a)
        };
        for (unsigned b = 0; b < 3; b++) {
            epk[offs[b]] ^= 0x01;
            CHECK_EQ(verify(epk, M, 3, sig), 0);
            epk[offs[b]] ^= 0x01;
        }

        CHECK_EQ(verify(epk_other, M, 3, sig), 0);             // someone else's key
        memset(sig, 0, _PUB_N_BYTE);                            // s = 0 gives P(s) = 0, never a hash
        CHECK_EQ(verify(epk, M, 3, sig), 0);
    }

    return check_summary();
}
