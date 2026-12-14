#ifndef VERIFY_H
#define VERIFY_H

#include "params.h"
#include "shake256.h"

// ---------------------------- Given s, verify P(s) = t ----------------------------

// t = shake256(M, salt)
void hash_msg(uint8_t t[_PUB_M_BYTE], const uint8_t *M, size_t mlen, const uint8_t salt[_SALT_BYTE]);

// y = P(s) 
void eval_public_map(uint8_t y[_PUB_M_BYTE], const uint8_t epk[_EPK_BYTE], const uint8_t s[_PUB_N_BYTE]);

// validates sign(M) = sig
uint8_t verify(const uint8_t epk[_EPK_BYTE], const uint8_t *M, size_t mlen, const uint8_t sig[OV_SIGNATUREBYTES]);

#endif
