// build: once
// M1 -- src/gf16-ops.h: arithmetic in GF(16) = F2[x]/(x^4 + x + 1), spec §3.3.
//
// Every function is compared, on every possible input byte, with a slow
// "textbook" model written independently below. The upper nibble of each input
// byte is garbage on purpose: only the low 4 bits are the element.

#include <stdint.h>
#include "gf16-ops.h"
#include "check.h"

// Textbook multiplication: schoolbook carry-less product, then reduce the
// x^6, x^5, x^4 terms with x^4 + x + 1 (0x13), from the top down.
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

int main(void) {
    // Known answers.
    CHECK_EQ(gf16_mul(8, 2), 3);            // x^3 * x = x^4 = x + 1
    CHECK_EQ(gf16_mul(6, 11), 15);
    CHECK_EQ(gf16_mul(3, 7), 9);
    CHECK_EQ(gf16_mul(9, 9), 13);
    CHECK_EQ(gf16_mul(15, 15), 10);

    static const uint8_t squares[16]  = {0, 1, 4, 5, 3, 2, 7, 6, 12, 13, 8, 9, 15, 14, 11, 10};
    static const uint8_t inverses[16] = {0, 1, 9, 14, 13, 11, 7, 6, 15, 2, 12, 5, 10, 4, 3, 8};
    for (unsigned a = 0; a < 16; a++) {
        CHECK_EQ(gf16_squ((uint8_t)a), squares[a]);
        CHECK_EQ(gf16_inv((uint8_t)a), inverses[a]);
    }

    // Every pair of input bytes (65 536 pairs), garbage in the upper nibble included.
    for (unsigned a = 0; a < 256; a++) {
        for (unsigned b = 0; b < 256; b++) {
            CHECK_EQ(gf16_add((uint8_t)a, (uint8_t)b), (a ^ b) & 0xFu);
            CHECK_EQ(gf16_mul((uint8_t)a, (uint8_t)b), model_mul(a, b));
        }
    }

    // Every input byte for the one-argument functions.
    for (unsigned a = 0; a < 256; a++) {
        unsigned x = a & 0xFu;
        CHECK_EQ(gf16_squ((uint8_t)a), model_mul(x, x));
        if (x == 0) {
            CHECK_EQ(gf16_inv((uint8_t)a), 0);                  // convention: inv(0) = 0
        } else {
            CHECK_EQ(model_mul(x, gf16_inv((uint8_t)a)), 1);    // a * a^-1 = 1
        }
    }

    // Field laws on all 16^3 triples.
    for (unsigned a = 0; a < 16; a++) {
        for (unsigned b = 0; b < 16; b++) {
            uint8_t ab = gf16_mul((uint8_t)a, (uint8_t)b);
            CHECK_EQ(ab, gf16_mul((uint8_t)b, (uint8_t)a));                         // commutative
            for (unsigned c = 0; c < 16; c++) {
                uint8_t bc = gf16_mul((uint8_t)b, (uint8_t)c);
                uint8_t ac = gf16_mul((uint8_t)a, (uint8_t)c);
                CHECK_EQ(gf16_mul(ab, (uint8_t)c), gf16_mul((uint8_t)a, bc));       // associative
                CHECK_EQ(gf16_mul((uint8_t)a, gf16_add((uint8_t)b, (uint8_t)c)),
                         gf16_add(ab, ac));                                         // distributive
            }
        }
    }

    // is_nonzero: 1 for a nonzero element, 0 for zero, for all 256 bytes.
    for (unsigned a = 0; a < 256; a++) {
        CHECK_EQ(gf16_is_nonzero((uint8_t)a), (a & 0xFu) != 0);
    }

    return check_summary();
}
