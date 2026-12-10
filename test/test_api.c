// M9 -- src/api.c (the NIST interface) and src/randombytes.c.
// Built once PER VARIANT: build.ps1 runs this file for uov-Is classic, pkc and pkc+skc.
//
// The seed and the salt are random, so most checks are about behaviour, not fixed bytes:
//   - sizes and algorithm name match the variant;
//   - a key pair is exactly what the seed stored at the start of its secret key regenerates
//     (byte for byte, through the KeyGen functions tested in test_keygen.c);
//   - detached (crypto_sign_signature / crypto_sign_verify) and attached (crypto_sign /
//     crypto_sign_open) round trips, called the way NIST's PQCgenKAT_sign.c calls them;
//   - every kind of tampering is rejected, and a rejected message is not handed out;
//   - NIST's convention: 0 = success, -1 = failure.
//
// This is test code: the constant-time rules for src/ do not apply here.

#include <stdlib.h>
#include <string.h>
#include "api.h"
#include "keygen.h"
#include "randombytes.h"
#include "check.h"

#define CANARY 0xA5
#define MAXMSG 3300

static unsigned char pk[CRYPTO_PUBLICKEYBYTES + 16], sk[CRYPTO_SECRETKEYBYTES + 16];
static unsigned char pk2[CRYPTO_PUBLICKEYBYTES], sk2[CRYPTO_SECRETKEYBYTES];
static unsigned char pk_re[CRYPTO_PUBLICKEYBYTES], sk_re[CRYPTO_SECRETKEYBYTES];
static unsigned char m[MAXMSG], m1[MAXMSG + 16], sm[MAXMSG + CRYPTO_BYTES + 16], buf[MAXMSG + CRYPTO_BYTES];

// Canary bytes changed in the 16 bytes after p[len-1].
static unsigned changed_after(const unsigned char *p, size_t len) {
    unsigned n = 0;
    for (size_t k = len; k < len + 16; k++) {
        n += p[k] != CANARY;
    }
    return n;
}

static void fill_msg(unsigned char *x, unsigned long long len, unsigned seed) {
    for (unsigned long long k = 0; k < len; k++) {
        x[k] = (unsigned char) (7u * (unsigned) k + seed);
    }
}

int main(void) {
    // =====================================================================
    // Sizes and name of the variant this file was built for
    // =====================================================================
#if defined(_OV_CLASSIC)
    CHECK_EQ(CRYPTO_PUBLICKEYBYTES, 412160);
    CHECK_EQ(CRYPTO_SECRETKEYBYTES, 348704);
    CHECK(strcmp(CRYPTO_ALGNAME, "OV(16,160,64)-classic") == 0);
#elif defined(_OV_PKC)
    CHECK_EQ(CRYPTO_PUBLICKEYBYTES, 66576);
    CHECK_EQ(CRYPTO_SECRETKEYBYTES, 348704);
    CHECK(strcmp(CRYPTO_ALGNAME, "OV(16,160,64)-pkc") == 0);
#else
    CHECK_EQ(CRYPTO_PUBLICKEYBYTES, 66576);
    CHECK_EQ(CRYPTO_SECRETKEYBYTES, 32);
    CHECK(strcmp(CRYPTO_ALGNAME, "OV(16,160,64)-pkc-skc") == 0);
#endif
    CHECK_EQ(CRYPTO_BYTES, 96);

    // =====================================================================
    // randombytes: 0 = ok, two draws differ, nothing written past, > 4 GB refused
    // =====================================================================
    {
        unsigned char a[32 + 16], b[32];
        memset(a, CANARY, sizeof a);
        CHECK_EQ(randombytes(a, 32), 0);
        CHECK_EQ(randombytes(b, 32), 0);
        CHECK(memcmp(a, b, 32) != 0);                         // equal with probability 2^-256
        CHECK_EQ(changed_after(a, 32), 0);
        CHECK_EQ(randombytes(b, 0), 0);
        CHECK_EQ(randombytes(b, 0x100000000ull), -1);         // refused, not cut to 32 bits
    }

    // =====================================================================
    // crypto_sign_keypair: the keys are what the stored seed regenerates
    // =====================================================================
    memset(pk, CANARY, sizeof pk);
    memset(sk, CANARY, sizeof sk);
    CHECK_EQ(crypto_sign_keypair(pk, sk), 0);
    CHECK_EQ(changed_after(pk, CRYPTO_PUBLICKEYBYTES), 0);
    CHECK_EQ(changed_after(sk, CRYPTO_SECRETKEYBYTES), 0);
    {
        unsigned char seed[LEN_SKSEED], csk_re[_CSK_BYTE];
        memcpy(seed, sk, LEN_SKSEED);                         // every variant's sk starts with seed_sk
#if defined(_OV_CLASSIC)
        unsigned char *cpk_re = malloc(_CPK_BYTE);
        CHECK(cpk_re != NULL);
        compact_keygen(cpk_re, csk_re, seed);
        expand_epk(pk_re, cpk_re);
        expand_esk(sk_re, csk_re);
        free(cpk_re);
#elif defined(_OV_PKC)
        compact_keygen(pk_re, csk_re, seed);
        expand_esk(sk_re, csk_re);
#else
        compact_keygen(pk_re, sk_re, seed);
        (void) csk_re;
#endif
        CHECK_MEM_EQ(pk, pk_re, CRYPTO_PUBLICKEYBYTES);
        CHECK_MEM_EQ(sk, sk_re, CRYPTO_SECRETKEYBYTES);
    }
    CHECK_EQ(crypto_sign_keypair(pk2, sk2), 0);
    CHECK(memcmp(sk, sk2, LEN_SKSEED) != 0);                  // a fresh seed every time
    CHECK(memcmp(pk, pk2, CRYPTO_PUBLICKEYBYTES) != 0);

    // =====================================================================
    // Detached: crypto_sign_signature / crypto_sign_verify
    // =====================================================================
    {
        unsigned char sig[CRYPTO_BYTES + 16], sig2[CRYPTO_BYTES];
        unsigned long long siglen = 0, siglen2 = 0;
        fill_msg(m, 100, 1);
        memset(sig, CANARY, sizeof sig);
        CHECK_EQ(crypto_sign_signature(sig, &siglen, m, 100, sk), 0);
        CHECK_EQ(siglen, CRYPTO_BYTES);
        CHECK_EQ(changed_after(sig, CRYPTO_BYTES), 0);
        CHECK_EQ(crypto_sign_verify(sig, siglen, m, 100, pk), 0);
        CHECK_EQ(crypto_sign_signature(sig2, &siglen2, m, 100, sk), 0);
        CHECK(memcmp(sig, sig2, CRYPTO_BYTES) != 0);          // a fresh salt every time
        CHECK_EQ(crypto_sign_verify(sig2, siglen2, m, 100, pk), 0);

        unsigned not_rejected = 0;
        m[10] ^= 0x01;                                        // one bit of the message
        not_rejected += crypto_sign_verify(sig, siglen, m, 100, pk) != -1;
        m[10] ^= 0x01;
        not_rejected += crypto_sign_verify(sig, siglen, m, 99, pk) != -1;      // message cut short
        static const unsigned FLIP[] = { 0, 47, 48, 79, 80, 95 };              // first / last byte of s_v, s_o, salt
        for (size_t f = 0; f < sizeof FLIP / sizeof FLIP[0]; f++) {
            sig[FLIP[f]] ^= 0x04;
            not_rejected += crypto_sign_verify(sig, siglen, m, 100, pk) != -1;
            sig[FLIP[f]] ^= 0x04;
        }
#if defined(_OV_CLASSIC)
        // A bit of P1 slot (j, j) with s_j != 0, so the change must reach P(s).
        unsigned j = 0;
        while (((sig[j / 2] >> (4 * (j % 2))) & 0xF) == 0) {
            j++;
        }
        size_t off = 0;
        for (unsigned r = 0; r < j; r++) {
            off += 96 - r;
        }
        off *= 32;
#else
        size_t off = 0;                                       // seed_pk: P1 and P2 change completely
#endif
        pk[off] ^= 0x01;
        not_rejected += crypto_sign_verify(sig, siglen, m, 100, pk) != -1;
        pk[off] ^= 0x01;
        not_rejected += crypto_sign_verify(sig, siglen, m, 100, pk2) != -1;    // someone else's key
        not_rejected += crypto_sign_verify(sig, CRYPTO_BYTES - 1, m, 100, pk) != -1;
        not_rejected += crypto_sign_verify(sig, CRYPTO_BYTES + 1, m, 100, pk) != -1;
        CHECK_EQ(not_rejected, 0);
        CHECK_EQ(crypto_sign_verify(sig, siglen, m, 100, pk), 0);              // untouched again: accepted
    }

    // =====================================================================
    // Attached: crypto_sign / crypto_sign_open, as NIST's KAT program uses them
    // =====================================================================
    {
        static const unsigned long long LENS[] = { 0, 33, 1000, MAXMSG };     // 33 = the KATs' first length
        for (size_t t = 0; t < sizeof LENS / sizeof LENS[0]; t++) {
            unsigned long long mlen = LENS[t], smlen = 0, mlen1 = 0;
            fill_msg(m, mlen, (unsigned) t + 3);
            memset(sm, CANARY, sizeof sm);
            CHECK_EQ(crypto_sign(sm, &smlen, m, mlen, sk), 0);
            CHECK_EQ(smlen, mlen + CRYPTO_BYTES);
            CHECK_MEM_EQ(sm, m, mlen);                                         // sm = m || sig
            CHECK_EQ(changed_after(sm, smlen), 0);
            CHECK_EQ(crypto_sign_verify(sm + mlen, CRYPTO_BYTES, m, mlen, pk), 0);   // its tail is a detached signature
            memset(m1, CANARY, sizeof m1);
            CHECK_EQ(crypto_sign_open(m1, &mlen1, sm, smlen, pk), 0);
            CHECK_EQ(mlen1, mlen);
            CHECK_MEM_EQ(m1, m, mlen);
            CHECK_EQ(changed_after(m1, mlen), 0);
        }

        unsigned long long smlen = 0, mlen1 = 0;
        fill_msg(buf, 33, 9);                                 // in place: message and signed message share one buffer
        fill_msg(m, 33, 9);
        CHECK_EQ(crypto_sign(buf, &smlen, buf, 33, sk), 0);
        CHECK_EQ(crypto_sign_open(buf, &mlen1, buf, smlen, pk), 0);
        CHECK_EQ(mlen1, 33);
        CHECK_MEM_EQ(buf, m, 33);

        fill_msg(m, 33, 5);
        CHECK_EQ(crypto_sign(sm, &smlen, m, 33, sk), 0);
        unsigned not_rejected = 0;
        sm[5] ^= 0x01;                                        // message part
        not_rejected += crypto_sign_open(m1, &mlen1, sm, smlen, pk) != -1;
        sm[5] ^= 0x01;
        sm[60] ^= 0x01;                                       // signature part
        not_rejected += crypto_sign_open(m1, &mlen1, sm, smlen, pk) != -1;
        sm[60] ^= 0x01;
        not_rejected += crypto_sign_open(m1, &mlen1, sm, smlen, pk2) != -1;                // someone else's key
        not_rejected += crypto_sign_open(m1, &mlen1, sm, smlen - 1, pk) != -1;             // cut short by one
        not_rejected += crypto_sign_open(m1, &mlen1, sm, CRYPTO_BYTES - 1, pk) != -1;      // too short for a signature
        not_rejected += crypto_sign_open(m1, &mlen1, sm, 0, pk) != -1;
        CHECK_EQ(not_rejected, 0);

        memset(m1, CANARY, sizeof m1);                        // a rejected message is not handed out
        sm[5] ^= 0x01;
        crypto_sign_open(m1, &mlen1, sm, smlen, pk);
        sm[5] ^= 0x01;
        unsigned leaked = 0;
        for (unsigned k = 0; k < 33; k++) {
            leaked += m1[k] != CANARY;
        }
        CHECK_EQ(leaked, 0);
        CHECK_EQ(crypto_sign_open(m1, &mlen1, sm, smlen, pk), 0);          // untouched again: accepted
    }

    return check_summary();
}
