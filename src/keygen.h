#ifndef KEYGEN_H
#define KEYGEN_H

#include <stdint.h>
#include "params.h"

// ---------------------------- Generate keypair from seeds ----------------------------

// shake256 - absorb (seed_pk) -> finalize, squeezes into (O) and (seed_sk)
void expand_sk(uint8_t seed_pk[LEN_PKSEED], uint8_t O[_O_MATRIX_BYTE], const uint8_t seed_sk[LEN_SKSEED]);

// aes to create P1P2 from seed_pk
void expand_P(uint8_t P1P2[_PK_P1_BYTE + _PK_P2_BYTE], const uint8_t seed_pk[LEN_PKSEED]);

// S = P1.O + P1^T . O + P2; P3 = Upper(O^T . (P1.O + P2)) - both batched
void calc_S_P3(uint8_t P3[_PK_P3_BYTE], uint8_t S[_S_MATRIX_BYTE],
               const uint8_t P1[_PK_P1_BYTE],  const uint8_t P2[_PK_P2_BYTE], const uint8_t O[_O_MATRIX_BYTE]);

// generates a compact key pair from seed_sk
void compact_keygen(uint8_t cpk[_CPK_BYTE], uint8_t csk[_CSK_BYTE], const uint8_t seed_sk[LEN_SKSEED]);

// expands a compact secret key
void expand_esk(uint8_t esk[_ESK_BYTE], const uint8_t csk[_CSK_BYTE]);

// expands a compact private key
void expand_epk(uint8_t epk[_EPK_BYTE], const uint8_t cpk[_CPK_BYTE]);

#endif
