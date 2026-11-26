#ifndef SIGN_H
#define SIGN_H

#include "params.h"
#include <stdint.h>
#include "shake256.h"

// ---------------------------- Given M, salt, seed_sk, perform Sign(M) ----------------------------

// v = SHAKE256(M || salt || seed_sk || ctr)
void expand_v(uint8_t v[_V_BYTE], const uint8_t *M, size_t mlen, const uint8_t salt[_SALT_BYTE], 
                                  const uint8_t seed_sk[LEN_SKSEED], uint8_t ctr);

// solves L.x = t + v^T . P1 . v
uint8_t solve_L(uint8_t x[_O_BYTE], const uint8_t Lcol[_O * _O_BYTE], const uint8_t v[_V_BYTE], const uint8_t P1[_PK_P1_BYTE], const uint8_t t[_PUB_M_BYTE]);

// builds sig = [ v + O.x | x | salt ]
void build_sig(uint8_t sig[OV_SIGNATUREBYTES], const uint8_t v[_V_BYTE], const uint8_t O[_O_MATRIX_BYTE], const uint8_t x[_O_BYTE], const uint8_t salt[_SALT_BYTE]);

// puts signature into sig and returns 1 if solvable, 0 otherwise (no singular matrix)
uint8_t sign(uint8_t sig[OV_SIGNATUREBYTES], const uint8_t esk[_ESK_BYTE], const uint8_t *M, size_t mlen, const uint8_t salt[_SALT_BYTE]);

// ----- compressed secret key variant

// L = v^T . P2 + ((P1 + P1^T). v)^T . O
void calc_L_csk(uint8_t Lcol[_O * _O_BYTE], const uint8_t *P1, const uint8_t *P2, const uint8_t O[_O_MATRIX_BYTE], const uint8_t v[_V_BYTE]);

// sig = [ v + O.x | x | salt] built from seed_sk
uint8_t sign_csk(uint8_t sig[OV_SIGNATUREBYTES], const uint8_t seed_sk[LEN_SKSEED], const uint8_t *M, size_t mlen, const uint8_t salt[_SALT_BYTE]);


#endif
