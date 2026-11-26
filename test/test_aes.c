// build: once
// M5 -- src/aes.c: AES-128 (FIPS-197) and AES-128-CTR (ExpandP).
//
// Expected values: FIPS-197 Appendix A.1 / B / C.1, NIST SP 800-38A F.1.1
// (ECB-AES128), and the openssl command line for CTR:
//     head -c N /dev/zero | openssl enc -aes-128-ctr -K <key hex> -iv 00000000000000000000000000000000
// CTR here = ExpandP's format: block i = AES(key, 12 zero bytes || i as a big-endian 32-bit number).

#include <stdint.h>
#include <string.h>
#include "aes.h"
#include "check.h"

// ---- Expected values -------------------------------------------------------

static const char KEY_B[] = "2b7e151628aed2a6abf7158809cf4f3c";   // FIPS-197 Appendix A.1 / B, SP 800-38A
static const char KEY_C1[] = "000102030405060708090a0b0c0d0e0f";  // FIPS-197 C.1

// FIPS-197 A.1: all 11 round keys of KEY_B.
static const char RK_B[] =
    "2b7e151628aed2a6abf7158809cf4f3c" "a0fafe1788542cb123a339392a6c7605"
    "f2c295f27a96b9435935807a7359f67f" "3d80477d4716fe3e1e237e446d7a883b"
    "ef44a541a8525b7fb671253bdb0bad00" "d4d1c6f87c839d87caf2b8bc11f915bc"
    "6d88a37a110b3efddbf98641ca0093fd" "4e54f70e5f5fc9f384a64fb24ea6dc4f"
    "ead27321b58dbad2312bf5607f8d292f" "ac7766f319fadc2128d12941575c006e"
    "d014f9a8c9ee2589e13f0cc8b6630ca6";

// One block each: { key, plaintext, ciphertext }.
static const char *const BLOCKS[][3] = {
    { KEY_B,  "3243f6a8885a308d313198a2e0370734", "3925841d02dc09fbdc118597196a0b32" },  // FIPS-197 B
    { KEY_C1, "00112233445566778899aabbccddeeff", "69c4e0d86a7b0430d8cdb78070b4c55a" },  // FIPS-197 C.1
    { KEY_B,  "6bc1bee22e409f96e93d7e117393172a", "3ad77bb40d7a3660a89ecaf32466ef97" },  // SP 800-38A F.1.1
    { KEY_B,  "ae2d8a571e03ac9c9eb76fac45af8e51", "f5d3d58503b9699de785895a96fdbaaf" },
    { KEY_B,  "30c81c46a35ce411e5fbc1191a0a52ef", "43b1cd7f598ece23881b00e3ed030688" },
    { KEY_B,  "f69f2445df4f9b17ad2b417be66c3710", "7b0c785e27e8ad3f8223207104725dd4" },
};
#define N_BLOCKS (sizeof BLOCKS / sizeof BLOCKS[0])

// CTR with KEY_C1, first 300 bytes (blocks 0..18; the last one partial).
static const char CTR_C1_300[] =
    "c6a13b37878f5b826f4f8162a1c8d8797346139595c0b41e497bbde365f42d0a"
    "49d68753999ba68ce3897a686081b09db9ad2b2e346ac238505d365e9cb7fc56"
    "3063b6df0a2cdbb0851251d2c669d1bf9b82998964728141405e23dd9f1dd01b"
    "d45efc5268a9afeac1d229e7a1421662b9322f19c62b38e9bed82bd3e67b1319"
    "a524c76df94fdd98f7d6550dd0b94a936142645a1f33235e77ec0ffbea341608"
    "6c498e34839c432cf0fc5e3caf94f42db21b96c0e795029a6c2b96f3915c91d0"
    "67a5e5bd18648f107136fc5fc5b4f606cb9c9b0fbf9e070e98f6036e8d7dc2cf"
    "3215acd0e24cdfa7b4c3eb57e6283e64b972098e54cb97c2817be5807b64adbf"
    "d565ee30a47ff43e31f14a71bbf8beb74493ada3306ce110f48157d8668959d7"
    "3559185662f003aade70f8da";

// CTR with KEY_B at the size of ExpandP in uov-Is: P1 (148 992 bytes) + P2 (196 608 bytes).
#define EXPANDP_LEN 345600u
static const struct {
    size_t at;
    const char *hex;   // 32 bytes from offset `at`
} CTR_B_WINDOWS[] = {
    {   4080, "a18c80e3b93a86d370cfef49ce429bd5a0733521fefc4ce22b1981d3ec0df91c" },  // blocks 255 | 256 (carry into ctr[14])
    { 148976, "4a3177f34991e9b0c350224fed6d15896576a2751eb1fa56bb63620a2920e485" },  // end of P1 | start of P2
    { 345568, "cca32fa4506527090f6dd9848c06216362b5a027d494ad0befd7cc45dc414dbe" },  // last 2 blocks
};
#define N_WINDOWS (sizeof CTR_B_WINDOWS / sizeof CTR_B_WINDOWS[0])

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

#define CANARY 0xA5
static uint8_t big[EXPANDP_LEN + 32];   // + 32: canary after the stream

int main(void) {
    uint8_t key[16], key_copy[16], rk[176], rk_copy[176], want[300], in[16], out[300 + 32];

    // =====================================================================
    // aes128_key_expansion: all 176 bytes of FIPS-197 A.1
    // =====================================================================
    {
        from_hex(key, KEY_B, 16);
        memcpy(key_copy, key, 16);
        memset(rk, 0, sizeof rk);
        aes128_key_expansion(rk, key);
        from_hex(want, RK_B, 176);
        CHECK_MEM_EQ(rk, want, 176);
        CHECK_MEM_EQ(key, key_copy, 16);                        // input untouched
    }

    // =====================================================================
    // aes_encrypt_block: known answers, in place, inputs untouched
    // =====================================================================
    {
        for (size_t t = 0; t < N_BLOCKS; t++) {
            from_hex(key, BLOCKS[t][0], 16);
            from_hex(in, BLOCKS[t][1], 16);
            from_hex(want, BLOCKS[t][2], 16);
            aes128_key_expansion(rk, key);
            memcpy(rk_copy, rk, sizeof rk);
            uint8_t in_copy[16];
            memcpy(in_copy, in, 16);

            aes_encrypt_block(out, in, rk, 10);
            CHECK_MEM_EQ(out, want, 16);
            CHECK_MEM_EQ(in, in_copy, 16);                      // inputs untouched
            CHECK_MEM_EQ(rk, rk_copy, sizeof rk);

            aes_encrypt_block(in, in, rk, 10);                  // out and in the same buffer
            CHECK_MEM_EQ(in, want, 16);
        }
    }

    // =====================================================================
    // aes128_ctr: every length is a prefix of the same stream, and nothing
    // is written past `len`
    // =====================================================================
    {
        const size_t lens[] = { 0, 1, 15, 16, 17, 31, 32, 33, 40, 300 };
        from_hex(key, KEY_C1, 16);
        memcpy(key_copy, key, 16);
        from_hex(want, CTR_C1_300, 300);
        for (size_t t = 0; t < sizeof lens / sizeof lens[0]; t++) {
            memset(out, CANARY, sizeof out);
            aes128_ctr(out, lens[t], key);
            CHECK_MEM_EQ(out, want, lens[t]);
            unsigned bad = 0;
            for (size_t k = lens[t]; k < sizeof out; k++) {
                bad += out[k] != CANARY;
            }
            CHECK_EQ(bad, 0);
        }
        CHECK_MEM_EQ(key, key_copy, 16);                        // input untouched

        // block 0 of CTR = AES(key, all zeros)
        uint8_t zero[16] = {0};
        aes128_key_expansion(rk, key);
        aes_encrypt_block(in, zero, rk, 10);
        CHECK_MEM_EQ(in, want, 16);
    }

    // =====================================================================
    // aes128_ctr at ExpandP size: 345 600 bytes = 21 600 blocks
    // =====================================================================
    {
        from_hex(key, KEY_B, 16);
        memset(big, CANARY, sizeof big);
        aes128_ctr(big, EXPANDP_LEN, key);
        for (size_t t = 0; t < N_WINDOWS; t++) {
            from_hex(want, CTR_B_WINDOWS[t].hex, 32);
            CHECK_MEM_EQ(big + CTR_B_WINDOWS[t].at, want, 32);
        }
        unsigned bad = 0;
        for (size_t k = EXPANDP_LEN; k < sizeof big; k++) {
            bad += big[k] != CANARY;
        }
        CHECK_EQ(bad, 0);
    }

    return check_summary();
}
