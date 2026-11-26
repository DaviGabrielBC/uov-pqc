// build: once
// M2 -- src/gf16-vec-ops.h: packed GF(16) vectors, two elements per byte, spec §3.3:
// element 2k is the LOW nibble of byte k, element 2k+1 the HIGH nibble.
//
// Every function is compared with an independent element-by-element model on
// random vectors of every length UOV-Is uses (in bytes: m/2 = 32, v/2 = 48,
// n/2 = 80) plus small edge cases, and for all 16 scalars.

#include <stdint.h>
#include "gf16-vec-ops.h"
#include "check.h"

// Independent models: element i read straight from the bytes, and the
// textbook GF(16) product (same as in test_gf16.c).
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

// Small deterministic generator for test data (not cryptographic).
static uint32_t rng_state = 0x12345678u;
static uint8_t rnd(void) {
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 17;
    rng_state ^= rng_state << 5;
    return (uint8_t)rng_state;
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

#define MAXB 80
static const unsigned lengths[] = {0, 1, 2, 3, 32, 48, 80};
#define NLEN (sizeof(lengths) / sizeof(lengths[0]))

int main(void) {
    // ---- get / set: known answers. {0x21, 0x43} holds the elements 1, 2, 3, 4.
    {
        const uint8_t ex[2] = {0x21, 0x43};
        CHECK_EQ(gf16v_get(ex, 0), 1);
        CHECK_EQ(gf16v_get(ex, 1), 2);
        CHECK_EQ(gf16v_get(ex, 2), 3);
        CHECK_EQ(gf16v_get(ex, 3), 4);

        uint8_t v[2] = {0x21, 0x43};
        gf16v_set(v, 2, 9);                       // low nibble of byte 1
        const uint8_t want_a[2] = {0x21, 0x49};
        CHECK_MEM_EQ(v, want_a, 2);

        uint8_t w[2] = {0x21, 0x43};
        gf16v_set(w, 3, 9);                       // high nibble of byte 1
        const uint8_t want_b[2] = {0x21, 0x93};
        CHECK_MEM_EQ(w, want_b, 2);

        uint8_t g[2] = {0x21, 0x43};
        gf16v_set(g, 1, 0xA7);                    // upper bits of x must be ignored
        const uint8_t want_c[2] = {0x71, 0x43};
        CHECK_MEM_EQ(g, want_c, 2);
    }

    // ---- get / set: every position of a 2-byte vector, every byte value of x.
    // The written element must read back as x & 0xF; the other three stay put.
    for (unsigned i = 0; i < 4; i++) {
        for (unsigned x = 0; x < 256; x++) {
            uint8_t v[2] = {0x5A, 0xC3};
            uint8_t before[2] = {0x5A, 0xC3};
            gf16v_set(v, i, (uint8_t)x);
            for (unsigned j = 0; j < 4; j++) {
                unsigned want = (j == i) ? (x & 0xFu) : model_get(before, j);
                CHECK_EQ(model_get(v, j), want);
                CHECK_EQ(gf16v_get(v, j), want);
            }
        }
    }

    // ---- add / scale / scadd: random vectors, every length, every scalar.
    for (unsigned li = 0; li < NLEN; li++) {
        unsigned nb = lengths[li];
        for (unsigned x = 0; x < 16; x++) {
            uint8_t a[MAXB], b[MAXB], r[MAXB], r0[MAXB];
            fill(a, MAXB);
            fill(b, MAXB);

            // add: r = a + b, byte by byte (both elements at once)
            copy(r, a, nb);
            gf16v_add(r, b, nb);
            for (unsigned k = 0; k < nb; k++) {
                CHECK_EQ(r[k], a[k] ^ b[k]);
            }

            // scale: every element of a times x; garbage in x's upper nibble must not matter
            copy(r, a, nb);
            gf16v_scale(r, (uint8_t)(x | 0xA0u), nb);
            for (unsigned e = 0; e < 2 * nb; e++) {
                CHECK_EQ(model_get(r, e), model_mul(model_get(a, e), x));
            }

            // scadd: r = r0 + x * a, and a must not change
            copy(r, b, nb);
            copy(r0, b, nb);
            uint8_t a_before[MAXB];
            copy(a_before, a, nb);
            gf16v_scadd(r, a, (uint8_t)(x | 0x50u), nb);
            for (unsigned e = 0; e < 2 * nb; e++) {
                CHECK_EQ(model_get(r, e), model_get(r0, e) ^ model_mul(model_get(a, e), x));
            }
            CHECK_MEM_EQ(a, a_before, nb);

            // scadd into itself: r = r + x * r = (1 + x) * r
            copy(r, b, nb);
            gf16v_scadd(r, r, (uint8_t)x, nb);
            for (unsigned e = 0; e < 2 * nb; e++) {
                CHECK_EQ(model_get(r, e), model_mul(model_get(b, e), x ^ 1u));
            }
        }
    }

    // ---- scale / scadd: known answers.
    {
        uint8_t v[2] = {0x21, 0x43};              // 1, 2, 3, 4  times 2  ->  2, 4, 6, 8
        gf16v_scale(v, 2, 2);
        const uint8_t want[2] = {0x42, 0x86};
        CHECK_MEM_EQ(v, want, 2);

        uint8_t acc[1] = {0x00};
        const uint8_t a[1] = {0x21};              // 0 + 3 * (1, 2)  ->  (3, 6)
        gf16v_scadd(acc, a, 3, 1);
        CHECK_EQ(acc[0], 0x63);
    }

    // ---- is_nonzero: zero vectors give 0; a single nonzero element anywhere gives 1.
    for (unsigned li = 0; li < NLEN; li++) {
        unsigned nb = lengths[li];
        uint8_t z[MAXB] = {0};
        CHECK_EQ(gf16v_is_nonzero(z, nb), 0);
        for (unsigned e = 0; e < 2 * nb; e++) {
            for (unsigned val = 1; val < 16; val += 7) {        // values 1, 8, 15
                z[e >> 1] = (uint8_t)(val << (4u * (e & 1u)));
                CHECK_EQ(gf16v_is_nonzero(z, nb), 1);
                z[e >> 1] = 0;
            }
        }
    }

    return check_summary();
}
