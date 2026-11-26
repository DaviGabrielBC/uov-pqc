#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "params.h"
#include "keygen.h"
#include "aes.h"
#include "shake256.h"
#include "gf16-batch-ops.h"

void expand_sk(uint8_t seed_pk[LEN_PKSEED], uint8_t O[_O_MATRIX_BYTE], const uint8_t seed_sk[LEN_SKSEED]){
    shake256_ctx sc;
    
    shake256_init(&sc);
    shake256_absorb(&sc, seed_sk, LEN_SKSEED);
    shake256_finalize(&sc);

    shake256_squeeze(&sc, seed_pk, LEN_PKSEED);
    shake256_squeeze(&sc, O, _O_MATRIX_BYTE);
}   

void expand_P(uint8_t P1P2[_PK_P1_BYTE + _PK_P2_BYTE], const uint8_t seed_pk[LEN_PKSEED]){
    unsigned lenP1P2 = _PK_P1_BYTE + _PK_P2_BYTE;
    aes128_ctr(P1P2, lenP1P2, seed_pk);
}

void calc_S_P3(uint8_t P3[_PK_P3_BYTE], uint8_t S[_S_MATRIX_BYTE],
               const uint8_t P1[_PK_P1_BYTE],  const uint8_t P2[_PK_P2_BYTE], const uint8_t O[_O_MATRIX_BYTE]){
    
    memcpy(S, P2, _S_MATRIX_BYTE);          // S = P2
    gf16b_trimat_madd(S, P1, O, _V, _O);    // S = P2 + P1.O
    gf16b_upper_OTM(P3, O, S, _V, _O);      // P3 = upper(O^T . (P2 + P1.O))
    gf16b_trimatT_madd(S, P1, O, _V, _O);   // S = P2 + P1.O + P1^T.O
}

void compact_keygen(uint8_t cpk[_CPK_BYTE], uint8_t csk[_CSK_BYTE], const uint8_t seed_sk[LEN_SKSEED]){
    uint8_t *O;
    O = malloc(_O_MATRIX_BYTE);
    memcpy(csk, seed_sk, LEN_SKSEED);
    expand_sk(cpk, O, seed_sk);
 
    uint8_t *P1P2, *S, *P3;
    P1P2 = malloc(_PK_P1_BYTE + _PK_P2_BYTE);
    S = malloc(_S_MATRIX_BYTE);
    P3 = malloc(_PK_P3_BYTE);
    expand_P(P1P2, cpk);
    calc_S_P3(P3, S, P1P2, P1P2 + _PK_P1_BYTE, O); // can insert cpk+LEN_PKSEED in place of P3
    memcpy(cpk+LEN_PKSEED, P3, _PK_P3_BYTE);

    free(P3); free(S); free(P1P2); free(O);
}

void expand_esk(uint8_t esk[_ESK_BYTE], const uint8_t csk[_CSK_BYTE]){
    uint8_t *P1P2, *P3, *seed_pk;
    P1P2 = malloc((_PK_P1_BYTE+_PK_P2_BYTE));
    P3 = malloc(_PK_P3_BYTE);
    seed_pk = malloc(LEN_PKSEED);

    memcpy(esk, csk, _CSK_BYTE);                               // esk = seed_sk
    expand_sk(seed_pk, esk+LEN_SKSEED, csk);                   // esk = seed_sk | O
    expand_P(P1P2, seed_pk);                       
    memcpy(esk+LEN_SKSEED+_O_MATRIX_BYTE, P1P2, _PK_P1_BYTE);  // esk = seed_sk | O | P1
    calc_S_P3(P3, esk+LEN_SKSEED+_O_MATRIX_BYTE+_PK_P1_BYTE, 
                     P1P2, P1P2+_PK_P1_BYTE, esk+LEN_SKSEED);  //esk = seed_sk | O | P1 |S

    free(seed_pk); free(P3); free(P1P2);
}

void expand_epk(uint8_t epk[_EPK_BYTE], const uint8_t cpk[_CPK_BYTE]){
    expand_P(epk, cpk);                                                // epk = P1 | P2
    memcpy(epk+_PK_P1_BYTE+_PK_P2_BYTE, cpk+LEN_PKSEED, _PK_P3_BYTE);  // epk = P1 | P2 | P3
}
