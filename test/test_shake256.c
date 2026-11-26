// build: once
// M5 -- src/shake256.c: Keccak-f[1600] and SHAKE256 (FIPS 202).
//
// Expected values come from Python's hashlib.shake_256 and from an independent
// Keccak-f written from FIPS 202 (not from src/). The test message is
//     msg[k] = (37k + 11) mod 256,
// so any case can be rebuilt in Python with
//     hashlib.shake_256(bytes((37*k + 11) % 256 for k in range(L))).digest(n)
//
// Lengths are picked around the 136-byte block (the rate): one byte before,
// exactly at, and one byte after a block boundary, both for absorbing and for
// squeezing.

#include <stdint.h>
#include <string.h>
#include "shake256.h"
#include "check.h"

// ---- Expected values -------------------------------------------------------

// keccak_f1600 applied once / twice to the all-zero state (lane A[x + 5y]).
static const uint64_t ZERO_1X[25] = {
    0xF1258F7940E1DDE7ULL, 0x84D5CCF933C0478AULL, 0xD598261EA65AA9EEULL,
    0xBD1547306F80494DULL, 0x8B284E056253D057ULL, 0xFF97A42D7F8E6FD4ULL,
    0x90FEE5A0A44647C4ULL, 0x8C5BDA0CD6192E76ULL, 0xAD30A6F71B19059CULL,
    0x30935AB7D08FFC64ULL, 0xEB5AA93F2317D635ULL, 0xA9A6E6260D712103ULL,
    0x81A57C16DBCF555FULL, 0x43B831CD0347C826ULL, 0x01F22F1A11A5569FULL,
    0x05E5635A21D9AE61ULL, 0x64BEFEF28CC970F2ULL, 0x613670957BC46611ULL,
    0xB87C5A554FD00ECBULL, 0x8C3EE88A1CCF32C8ULL, 0x940C7922AE3A2614ULL,
    0x1841F924A2C509E4ULL, 0x16F53526E70465C2ULL, 0x75F644E97F30A13BULL,
    0xEAF1FF7B5CECA249ULL,
};
static const uint64_t ZERO_2X[25] = {
    0x2D5C954DF96ECB3CULL, 0x6A332CD07057B56DULL, 0x093D8D1270D76B6CULL,
    0x8A20D9B25569D094ULL, 0x4F9C4F99E5E7F156ULL, 0xF957B9A2DA65FB38ULL,
    0x85773DAE1275AF0DULL, 0xFAF4F247C3D810F7ULL, 0x1F1B9EE6F79A8759ULL,
    0xE4FECC0FEE98B425ULL, 0x68CE61B6B9CE68A1ULL, 0xDEEA66C4BA8F974FULL,
    0x33C43D836EAFB1F5ULL, 0xE00654042719DBD9ULL, 0x7CF8A9F009831265ULL,
    0xFD5449A6BF174743ULL, 0x97DDAD33D8994B40ULL, 0x48EAD5FC5D0BE774ULL,
    0xE3B8C8EE55B7B03CULL, 0x91A0226E649E42E9ULL, 0x900E3129E7BADD7BULL,
    0x202A9EC5FAA3CCE8ULL, 0x5B3402464E1C3DB6ULL, 0x609F4E62A44C1059ULL,
    0x20D06CD26A8FBF5CULL,
};

// First 32 bytes of SHAKE256(msg[0..len)).
static const struct {
    size_t len;
    const char *hex;
} FIRST32[] = {
    {   0, "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f" },  // empty message
    {   1, "eff575e75502a07a1dcf57937dfd53a90073659eededed0b7e6f6ebb886d39ad" },
    {   7, "34098a60d19bcad7c292eca6e6523363f9c944c58018fd4059c49977d1c18fe1" },  // 1 lane - 1 byte
    {   8, "bd74c1df42f2bb96c960bb2fd6251423baf4e6eaf5420bf4d54380aca38ee067" },  // 1 lane
    { 135, "8718c5da8c17af4eddafe058d4d6cdb76d17fed735aea8367049bd5cf34fc69c" },  // 0x1F and 0x80 in one byte
    { 136, "579616897b9db8dc567cd07f9b81d4e4a2d823203b5ae45e9d285fd909705860" },  // exactly 1 block
    { 137, "59df4c6a3829eaceca408cdbab359adc237e09090b085c98709ba7424cfe72a5" },
    { 271, "7f28cd284adf124b8fd7c0ff572aa5b1ce2c98b748df1e9e898f2773398bba9d" },
    { 272, "c68aea1d0cb8c6a6d3cc6c37cb5c5ecc00a2706df5913e94ee308700eab564df" },  // exactly 2 blocks
    { 273, "e9b8c643c386a71e652c1a0a4eb1041a6bf5350df83fe2c9171e955fe50c7f4c" },
};
#define N_FIRST32 (sizeof FIRST32 / sizeof FIRST32[0])

// SHAKE256("abc"), 300 bytes: the output crosses two block boundaries (136, 272).
static const char ABC_300[] =
    "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"
    "d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4"
    "1385141204f329979fd3047a13c5657724ada64d2470157b3cdc288620944d78"
    "dbcddbd912993f0913f164fb2ce95131a2d09a3e6d51cbfc622720d7a75c6334"
    "e8a2d7ec71a7cc29cf0ea610eeff1a588290a53000faa79932becec0bd3cd0b3"
    "3a7e5d397fed1ada9442b99903f4dcfd8559ed3950faf40fe6f3b5d710ed3b67"
    "7513771af6bfe11934817e8762d9896ba579d88d84ba7aa3cdc7055f6796f195"
    "bd9ae788f2f5bb96100d6bbaff7fbc6eea24d4449a2477d172a5507dcc931412"
    "fc346b1bb39b878330e026b12ddf384af3334560ea1d363966caa7d8ddcbec7d"
    "a52b42215c11d5f8ee57f341";

// Last 32 bytes of SHAKE256(msg[0..32)) squeezed to 3072 bytes, the size of O in uov-Is
// (v * m / 2 = 96 * 64 / 2): 23 blocks of output.
static const char LONG_LAST32[] = "96b3769a0c3393c2e57369ab1583201b13962a440ac15c35aec5679541e557a5";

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

// init + absorb + finalize + squeeze, in one go.
static void shake_once(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen) {
    shake256_ctx c;
    shake256_init(&c);
    shake256_absorb(&c, in, inlen);
    shake256_finalize(&c);
    shake256_squeeze(&c, out, outlen);
}

#define CANARY 0xA5
#define LONG_LEN 3072
static uint8_t msg[300], msg_copy[300];
static uint8_t out[LONG_LEN + 16];
static uint8_t want[300];

int main(void) {
    for (unsigned k = 0; k < sizeof msg; k++) {
        msg[k] = (uint8_t) (37u * k + 11u);
    }
    memcpy(msg_copy, msg, sizeof msg);

    // =====================================================================
    // keccak_f1600 on the all-zero state, once and twice
    // =====================================================================
    {
        uint64_t A[25] = {0};
        keccak_f1600(A);
        CHECK_MEM_EQ(A, ZERO_1X, sizeof A);
        keccak_f1600(A);
        CHECK_MEM_EQ(A, ZERO_2X, sizeof A);
    }

    // =====================================================================
    // Known answers: "abc", and messages around the block boundaries
    // =====================================================================
    {
        shake_once(out, 32, (const uint8_t *) "abc", 3);
        from_hex(want, ABC_300, 32);
        CHECK_MEM_EQ(out, want, 32);

        for (size_t t = 0; t < N_FIRST32; t++) {
            shake_once(out, 32, msg, FIRST32[t].len);
            from_hex(want, FIRST32[t].hex, 32);
            CHECK_MEM_EQ(out, want, 32);
        }
        CHECK_MEM_EQ(msg, msg_copy, sizeof msg);                  // input untouched
    }

    // =====================================================================
    // Squeeze lengths: every length gives a prefix of the same stream,
    // and nothing is written past it
    // =====================================================================
    {
        const size_t lens[] = { 0, 1, 32, 135, 136, 137, 271, 272, 273, 300 };
        from_hex(want, ABC_300, 300);
        for (size_t t = 0; t < sizeof lens / sizeof lens[0]; t++) {
            memset(out, CANARY, sizeof out);
            shake_once(out, lens[t], (const uint8_t *) "abc", 3);
            CHECK_MEM_EQ(out, want, lens[t]);
            unsigned bad = 0;
            for (size_t k = lens[t]; k < 300 + 16; k++) {
                bad += out[k] != CANARY;
            }
            CHECK_EQ(bad, 0);
        }
    }

    // =====================================================================
    // Absorb in pieces: msg[0..273) split at every point, with an empty
    // absorb in the middle, and byte by byte
    // =====================================================================
    {
        from_hex(want, FIRST32[N_FIRST32 - 1].hex, 32);           // len 273
        unsigned bad = 0;
        for (size_t cut = 0; cut <= 273; cut++) {
            shake256_ctx c;
            shake256_init(&c);
            shake256_absorb(&c, msg, cut);
            shake256_absorb(&c, msg + cut, 0);
            shake256_absorb(&c, msg + cut, 273 - cut);
            shake256_finalize(&c);
            shake256_squeeze(&c, out, 32);
            bad += memcmp(out, want, 32) != 0;
        }
        CHECK_EQ(bad, 0);

        shake256_ctx c;
        shake256_init(&c);
        for (size_t k = 0; k < 273; k++) {
            shake256_absorb(&c, msg + k, 1);
        }
        shake256_finalize(&c);
        shake256_squeeze(&c, out, 32);
        CHECK_MEM_EQ(out, want, 32);
    }

    // =====================================================================
    // Squeeze in pieces: 300 bytes of SHAKE256("abc") in different cuts
    // =====================================================================
    {
        // each row: piece sizes adding up to 300 (0 = an empty squeeze)
        const size_t cuts[][5] = {
            { 1, 135, 1, 163, 0 },      // pieces end just before / at / after 136
            { 136, 136, 28, 0, 0 },     // pieces end exactly on block boundaries
            { 0, 135, 0, 2, 163 },
            { 137, 134, 29, 0, 0 },
        };
        from_hex(want, ABC_300, 300);
        for (size_t t = 0; t < sizeof cuts / sizeof cuts[0]; t++) {
            shake256_ctx c;
            shake256_init(&c);
            shake256_absorb(&c, (const uint8_t *) "abc", 3);
            shake256_finalize(&c);
            size_t at = 0;
            for (size_t p = 0; p < 5; p++) {
                shake256_squeeze(&c, out + at, cuts[t][p]);
                at += cuts[t][p];
            }
            CHECK_EQ(at, 300);
            CHECK_MEM_EQ(out, want, 300);
        }

        shake256_ctx c;
        shake256_init(&c);
        shake256_absorb(&c, (const uint8_t *) "abc", 3);
        shake256_finalize(&c);
        for (size_t k = 0; k < 300; k++) {
            shake256_squeeze(&c, out + k, 1);
        }
        CHECK_MEM_EQ(out, want, 300);
    }

    // =====================================================================
    // Long output: 3072 bytes (the size of O in uov-Is)
    // =====================================================================
    {
        shake_once(out, LONG_LEN, msg, 32);
        from_hex(want, LONG_LAST32, 32);
        CHECK_MEM_EQ(out + LONG_LEN - 32, want, 32);
    }

    // =====================================================================
    // Two contexts at once do not disturb each other (no hidden global state)
    // =====================================================================
    {
        shake256_ctx a, b;
        uint8_t oa[300], ob[32];
        shake256_init(&a);
        shake256_init(&b);
        shake256_absorb(&a, (const uint8_t *) "ab", 2);
        shake256_absorb(&b, msg, 100);
        shake256_absorb(&a, (const uint8_t *) "c", 1);
        shake256_absorb(&b, msg + 100, 37);                     // 137 bytes in total
        shake256_finalize(&a);
        shake256_finalize(&b);
        shake256_squeeze(&a, oa, 150);
        shake256_squeeze(&b, ob, 32);
        shake256_squeeze(&a, oa + 150, 150);
        from_hex(want, ABC_300, 300);
        CHECK_MEM_EQ(oa, want, 300);
        from_hex(want, FIRST32[6].hex, 32);                       // len 137
        CHECK_MEM_EQ(ob, want, 32);
    }

    return check_summary();
}
