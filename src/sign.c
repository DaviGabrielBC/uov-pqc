#include <string.h>
#include <stdlib.h>
#include "gf16-batch-ops.h"
#include "sign.h"
#include "verify.h"
#include "keygen.h"

void expand_v(uint8_t v[_V_BYTE], const uint8_t *M, size_t mlen, const uint8_t salt[_SALT_BYTE], 
                                  const uint8_t seed_sk[LEN_SKSEED], uint8_t ctr){
    shake256_ctx sc;

    shake256_init(&sc);
    shake256_absorb(&sc, M, mlen);
    shake256_absorb(&sc, salt, _SALT_BYTE);
    shake256_absorb(&sc, seed_sk, LEN_SKSEED);
    shake256_absorb(&sc, &ctr, 1);
    
    shake256_finalize(&sc);
    shake256_squeeze(&sc, v, _V_BYTE);
}

uint8_t solve_L(uint8_t x[_O_BYTE], const uint8_t Lcol[_O * _O_BYTE], const uint8_t v[_V_BYTE], const uint8_t P1[_PK_P1_BYTE], const uint8_t t[_PUB_M_BYTE]){
    uint8_t Lrow[_O * _O_BYTE];
    gf16m_transpose(Lrow, Lcol, _O, _O);                // Lrow = (v^T . S)^T
    
    memcpy(x, t, _PUB_M_BYTE);                          // x = t
    gf16b_quad_madd(x, P1, v,  _V, _O);                 // x = t + v^T . P1 . v

    uint8_t solvable = gf16m_solve(Lrow, x, _O);        // Lrow . x = t + v^T.P1.v
    memset(Lrow, 0, _O * _O_BYTE);
    return solvable;
} 

void build_sig(uint8_t sig[OV_SIGNATUREBYTES], const uint8_t v[_V_BYTE], const uint8_t O[_O_MATRIX_BYTE], const uint8_t x[_O_BYTE], const uint8_t salt[_SALT_BYTE]){
    gf16m_mulv(sig, O, _V, _O, x);                      // sig = O.x
    gf16v_add(sig, v, _V_BYTE);                         // sig = v + O.x
    memcpy(sig+_V_BYTE, x, _O_BYTE);                    // sig = [v + O.x | x]
    memcpy(sig+_V_BYTE+_O_BYTE, salt, _SALT_BYTE);      // sig = [v + O.x | x | salt]
}

uint8_t sign(uint8_t sig[OV_SIGNATUREBYTES], const uint8_t esk[_ESK_BYTE], const uint8_t *M, size_t mlen, const uint8_t salt[_SALT_BYTE]){
    uint8_t v[_V_BYTE], t[_PUB_M_BYTE], x[_O_BYTE];
    uint8_t solvable = 0;

    hash_msg(t, M, mlen, salt);

    const uint8_t *P1 = esk + LEN_SKSEED + _O_MATRIX_BYTE;
    const uint8_t *S = P1 + _PK_P1_BYTE;               
    uint8_t Lcol[_O * _O_BYTE];  

    for(unsigned ctr = 0; ctr < (1 << 8); ctr++){
        expand_v(v, M, mlen, salt, esk, (uint8_t) ctr); // Calculating v
        gf16b_vT_mat(Lcol, v, S, _V, _O);               // Lcol =  v^T . S

        if(solve_L(x, Lcol, v, P1, t)){ // PUBLIC
            solvable = 1;
            break;
        }
    }

    if(solvable){ // PUBLIC
        build_sig(sig, v, esk+LEN_SKSEED, x, salt);
    }

    memset(Lcol, 0, sizeof(Lcol));
    memset(x, 0, sizeof(x));
    memset(t, 0, sizeof(t));
    memset(v, 0, sizeof(v));
    return solvable;
}

// ----- compressed secret key variant

void calc_L_csk(uint8_t Lcol[_O * _O_BYTE], const uint8_t *P1, const uint8_t *P2, const uint8_t O[_O_MATRIX_BYTE], const uint8_t v[_V_BYTE]){
    memset(Lcol, 0, _O * _O_BYTE);
    unsigned n = _V, m = _O;
    
    for(unsigned i = 0; i < n; i++){
        for(unsigned j = 0; j < m; j++){
            gf16v_scadd(Lcol + j*(m/2), P2 + (i*m + j)*m/2, gf16v_get(v, i), m/2); // Lcol[j] += v[i] * P2[i][j]
        }
    }
    
    uint8_t w[_V* _O_BYTE];
    gf16b_sym_mulv(w, P1, v, n, m); // w = (P1 + P1^T) . v

    for(unsigned i = 0; i < n; i++){
        for(unsigned j = 0; j < m; j++){
            gf16v_scadd(Lcol + j*(m/2), w + i*(m/2), gf16v_get(O, j*n+i), m/2); // Lcol[j] += w[i] * O[i][j]
        }
    }
    
    memset(w, 0, n * _O_BYTE);
}

uint8_t sign_csk(uint8_t sig[OV_SIGNATUREBYTES], const uint8_t seed_sk[LEN_SKSEED], const uint8_t *M, size_t mlen, const uint8_t salt[_SALT_BYTE]){
    uint8_t seed_pk[LEN_PKSEED], O[_O_MATRIX_BYTE];
    expand_sk(seed_pk, O, seed_sk);                     // Calculating O, seed_pk
    
    uint8_t *P1P2 = malloc(_PK_P1_BYTE + _PK_P2_BYTE);
    if(P1P2 == NULL){
        memset(O, 0, sizeof(O));
        memset(seed_pk, 0, sizeof(seed_pk));
        return 0;
    }
    expand_P(P1P2, seed_pk);                           // Calculating P1, P2
    const uint8_t *P1 = P1P2, *P2 = P1 + _PK_P1_BYTE;          

    uint8_t v[_V_BYTE], t[_PUB_M_BYTE], x[_O_BYTE];
    uint8_t solvable = 0;

    hash_msg(t, M, mlen, salt);

    uint8_t Lcol[_O * _O_BYTE];  

    for(unsigned ctr = 0; ctr < (1 << 8); ctr++){
        expand_v(v, M, mlen, salt, seed_sk, (uint8_t) ctr); // Calculating v
        calc_L_csk(Lcol, P1, P2, O, v);                 // Lcol =  v^T . S
                                                        
        if(solve_L(x, Lcol, v, P1, t)){ // PUBLIC
            solvable = 1;
            break;
        }
    }

    if(solvable){ // PUBLIC
        build_sig(sig, v, O, x, salt);
    }

    memset(Lcol, 0, sizeof(Lcol));
    memset(x, 0, sizeof(x));
    memset(t, 0, sizeof(t));
    memset(v, 0, sizeof(v));
    free(P1P2);
    memset(O, 0, sizeof(O));
    memset(seed_pk, 0, sizeof(seed_pk));
    return solvable;
}
