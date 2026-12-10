#ifndef API_H
#define API_H

#include "params.h"

#define CRYPTO_SECRETKEYBYTES _SK_SIZE
#define CRYPTO_PUBLICKEYBYTES _PK_SIZE
#define CRYPTO_BYTES          OV_SIGNATUREBYTES

#if   defined(_OV_CLASSIC)
#define CRYPTO_ALGNAME "OV(16,160,64)-classic"
#elif defined(_OV_PKC)
#define CRYPTO_ALGNAME "OV(16,160,64)-pkc"
#elif defined(_OV_PKC_SKC)
#define CRYPTO_ALGNAME "OV(16,160,64)-pkc-skc"
#endif

// 0 = success, -1 = fail
// Generates keypair using randombytes for each variant
int crypto_sign_keypair(unsigned char *pk, unsigned char *sk);


int crypto_sign_signature(unsigned char *sig, unsigned long long *siglen, const unsigned char *m, const unsigned long long mlen, const unsigned char *sk);


int crypto_sign_verify(const unsigned char *sig, unsigned long long siglen, const unsigned char *m, const unsigned long long mlen, const unsigned char *pk);


int crypto_sign(unsigned char *sm, unsigned long long *smlen, const unsigned char *m, const unsigned long long mlen, const unsigned char *sk);


int crypto_sign_open(unsigned char *m, unsigned long long *mlen, const unsigned char *sm, const unsigned long long smlen, const unsigned char *pk);


#endif
