#ifndef GF16_BATCH_OPS_H
#define GF16_BATCH_OPS_H

#include <stdint.h>
#include <string.h>
#include "gf16-ops.h"
#include "gf16-vec-ops.h"
#include "gf16-mat-ops.h"

// Batched (matrices where each entry is an array) operations in GF16 = F2[x]/(x^4+x+1)

// index of (j, k) for batched triangle matrices
static inline unsigned gf16b_tri_idx(unsigned j, unsigned k, unsigned dim){
    return (((((dim << 1) - j + 1) * j) >> 1) + (k-j)); 
}

// y_i =  y_i + x^T . P_i . x where P is a triangular matrix
static inline void gf16b_quad_madd(uint8_t *y, const uint8_t *P, const uint8_t *x, unsigned dim, unsigned m){
    for(unsigned i = 0; i < dim; i++){
        for(unsigned j = i; j < dim; j++){
            uint8_t xixj = gf16_mul(gf16v_get(x, i), gf16v_get(x, j));
            gf16v_scadd(y, P + gf16b_tri_idx(i, j, dim)*m/2, xixj, m/2);
        }
    }
}

// y_i = x^T . P_i . x where P is a triangular matrix
static inline void gf16b_quad_eval(uint8_t *y, const uint8_t *P, const uint8_t *x, unsigned dim, unsigned m){
    memset(y, 0, m/2);
    gf16b_quad_madd(y, P, x, dim, m);
}

// C = C + P1.O
// C is (v x m)
static inline void gf16b_trimat_madd(uint8_t *C, const uint8_t *P1, const uint8_t *O, unsigned v, unsigned m){
    for(unsigned i = 0; i < v; i++){
        for(unsigned j = 0; j < m; j++){
            for(unsigned k = i; k < v; k++){
                gf16v_scadd(C + (i*m+j)*m/2, P1 + gf16b_tri_idx(i, k, v)*m/2, gf16v_get(O, j*v+k), m/2);
        
            }
        }
    }
}

// C = C + P1^T.O
// C is (v x m)
static inline void gf16b_trimatT_madd(uint8_t *C, const uint8_t *P1, const uint8_t *O, unsigned v, unsigned m){
    for(unsigned i = 0; i < v; i++){
        for(unsigned j = 0; j < m; j++){
            for(unsigned k = 0; k <= i; k++){
                gf16v_scadd(C + (i*m+j)*m/2, P1 + gf16b_tri_idx(k, i, v)*m/2, gf16v_get(O, j*v+k), m/2);
        
            }
        }
    }
}

// P3 = upper(O^T . S')
static inline void gf16b_upper_OTM(uint8_t *P3, const uint8_t *O, const uint8_t *S_, unsigned v, unsigned m){

    for(unsigned i = 0; i < m; i++){
        for(unsigned i2 = i; i2 < m; i2++){
            gf16v_scale(P3 + gf16b_tri_idx(i, i2, m)*m/2, 0x0, m/2);
        }

        for(unsigned j = 0; j < v; j++){
            uint8_t mask = 0x0;
            for(unsigned k = 0; k < m; k++){
                uint8_t comp = (0x1 ^ (i == k));
                mask ^= (i == k); 
                gf16v_scadd(P3 + (gf16b_tri_idx(i, k, m))*m/2, S_ + (j*m+k)*m/2, gf16v_get(O, i*v + j), mask*m/2);
                gf16v_scadd(P3 + (gf16b_tri_idx(i, k, m))*m/2, S_ + (j*m+i)*m/2, gf16v_get(O, k*v + j), mask*comp*m/2);
            }
        }
    }
}

// L = x^T . S = S^T . x
static inline void gf16b_vT_mat(uint8_t *L, const uint8_t *x, const uint8_t *S, unsigned v, unsigned m){
    gf16m_mulv(L, S, m*m, v, x);
}

// y_i = x^T . P2_i . z
static inline void gf16b_bilinear_madd(uint8_t *y, const uint8_t *P2, const uint8_t *x, const uint8_t *z, unsigned v, unsigned m){
    for(unsigned j = 0; j < m; j++){
        for(unsigned k = 0; k < v; k++){
            gf16v_scadd(y, P2 + (k*m+j)*m/2, gf16_mul(gf16v_get(x, k), gf16v_get(z, j)), m/2);
        }
    }
}

// w = (P1 + P1^T).v
static inline void gf16b_sym_mulv(uint8_t *w, const uint8_t *P1, const uint8_t *v, unsigned dim, unsigned m){
    memset(w, 0, dim*(m/2));

    for(unsigned i = 0; i < dim; i++){
        for(unsigned j = i; j < dim; j++){
            // Since P1 + P1^T is symmetrical and only P1[min(i,j)][max(i,j)] is non-zero
            gf16v_scadd(w + i*(m/2), P1 + gf16b_tri_idx(i,j,dim)*(m/2), gf16v_get(v, j), m/2);
            gf16v_scadd(w + j*(m/2), P1 + gf16b_tri_idx(i,j,dim)*(m/2), gf16v_get(v, i), m/2);
        }
    }
}

#endif 
