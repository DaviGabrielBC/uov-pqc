#include <string.h>
#include "verify.h"
#include "gf16-batch-ops.h"

void hash_msg(uint8_t t[_PUB_M_BYTE], const uint8_t *M, size_t mlen, const uint8_t salt[_SALT_BYTE]){
    shake256_ctx sc;

    shake256_init(&sc);
    shake256_absorb(&sc, M, mlen);
    shake256_absorb(&sc, salt, _SALT_BYTE);
    shake256_finalize(&sc);

    shake256_squeeze(&sc, t, _PUB_M_BYTE);
}

void eval_public_map(uint8_t y[_PUB_M_BYTE], const uint8_t epk[_EPK_BYTE], const uint8_t s[_PUB_N_BYTE]){
    gf16b_quad_eval(y, epk, s, _V, _PUB_M);
    gf16b_bilinear_madd(y, epk+_PK_P1_BYTE, s, s+_V_BYTE, _V, _O);
    
    uint8_t temp[_PUB_M_BYTE];
    gf16b_quad_eval(temp, epk+_PK_P1_BYTE + _PK_P2_BYTE, s+_V_BYTE, _O,_PUB_M);
    gf16v_add(y, temp, _PUB_M_BYTE);
}

uint8_t verify(const uint8_t epk[_EPK_BYTE], const uint8_t *M, size_t mlen, const uint8_t sig[OV_SIGNATUREBYTES]){
    uint8_t t[_PUB_M_BYTE];
    hash_msg(t, M, mlen, sig+_PUB_N_BYTE);
    
    uint8_t y[_PUB_M_BYTE];
    eval_public_map(y, epk, sig);
    
    return (memcmp(y, t, _PUB_M_BYTE) == 0); // convention should be 0 = success, -1 = fail
}

