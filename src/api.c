#include <stdlib.h>
#include <string.h>

#include "api.h"
#include "sign.h"
#include "keygen.h"
#include "verify.h"
#include "randombytes.h"

int crypto_sign_keypair(unsigned char *pk, unsigned char *sk){
    uint8_t seed_sk[LEN_SKSEED];
    uint8_t csk[_CSK_BYTE];
    
    if(randombytes(seed_sk, LEN_SKSEED) != 0) return -1; // PUBLIC

    #if   defined(_OV_CLASSIC)
        uint8_t *cpk = malloc(_CPK_BYTE); 
        if(cpk == NULL){
            memset(seed_sk, 0, sizeof(seed_sk));
            return -1;
        }
        compact_keygen(cpk, csk, seed_sk);
        expand_epk(pk, cpk);
        expand_esk(sk, csk);
        free(cpk);
    #elif defined(_OV_PKC)
        compact_keygen(pk, csk, seed_sk);
        expand_esk(sk, csk);
    #elif defined(_OV_PKC_SKC)
        compact_keygen(pk, sk, seed_sk);
    #else
        #error "choose a variant"
    #endif
    
    memset(seed_sk, 0, sizeof(seed_sk));
    memset(csk, 0, sizeof(csk));
    return 0;
}


int crypto_sign_signature(unsigned char *sig, unsigned long long *siglen, const unsigned char *m, const unsigned long long mlen, const unsigned char *sk){
    uint8_t salt[_SALT_BYTE], r = 0;

    if(randombytes(salt, _SALT_BYTE) != 0) return -1; // PUBLIC

    #if   defined(_OV_CLASSIC) || defined(_OV_PKC)
        r = sign(sig, sk, m, mlen, salt);
    #elif defined(_OV_PKC_SKC)
        r = sign_csk(sig, sk, m, mlen, salt);
    #else
        #error "choose a variant"
    #endif

    *siglen = CRYPTO_BYTES;
    return r ? 0 : -1;
}


int crypto_sign_verify(const unsigned char *sig, unsigned long long siglen, const unsigned char *m, const unsigned long long mlen, const unsigned char *pk){
    if (siglen != CRYPTO_BYTES) return -1; 
    uint8_t r = 0;

    #if   defined(_OV_CLASSIC)
        r = verify(pk, m, mlen, sig);
    #elif defined(_OV_PKC_SKC) || defined(_OV_PKC)
        uint8_t *epk = malloc(_PK_P1_BYTE + _PK_P2_BYTE + _PK_P3_BYTE);
        if(epk == NULL) return -1;
        
        expand_epk(epk, pk);
        r = verify(epk, m, mlen, sig);
        free(epk);
    #else
        #error "choose a variant"
    #endif

    return r ? 0 : -1;
}

int crypto_sign(unsigned char *sm, unsigned long long *smlen, const unsigned char *m, const unsigned long long mlen, const unsigned char *sk){
    unsigned long long siglen;
    if(crypto_sign_signature(sm + mlen, &siglen, m, mlen, sk) != 0)
        return -1; // sm = [0 | sign(m)]

    memmove(sm, m, mlen);
    *smlen = mlen + siglen;
    return 0;
}

int crypto_sign_open(unsigned char *m, unsigned long long *mlen, const unsigned char *sm, const unsigned long long smlen, const unsigned char *pk){
    if(smlen < OV_SIGNATUREBYTES) 
        return -1;
    *mlen = smlen - CRYPTO_BYTES;
    
    if(crypto_sign_verify(sm+*mlen, CRYPTO_BYTES, sm, *mlen, pk)) return -1;

    memmove(m, sm, *mlen);
    return 0;
}
