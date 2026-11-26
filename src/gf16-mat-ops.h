#ifndef GF16_MAT_OPS_H
#define GF16_MAT_OPS_H

#include <stdint.h>
#include <string.h>
#include "gf16-ops.h"
#include "gf16-vec-ops.h"

// Matrix operations in GF16 = F2[x]/(x^4+x+1)

// res = A.x
static inline void gf16m_mulv(uint8_t *res, const uint8_t *A, unsigned nrows, unsigned ncols, const uint8_t *x){
    memset(res, 0, nrows / 2);
    for(unsigned i = 0; i < ncols/2; i++){
        gf16v_scadd(res, A + (2*i + 1) * nrows/2, gf16_high(x[i]), nrows/2);
        gf16v_scadd(res, A + (2*i) * nrows/2, gf16_low(x[i]), nrows/2);
    }    
}

//res = A^T
static inline void gf16m_transpose(uint8_t *res, const uint8_t *A, unsigned nrows, unsigned ncols){
    for(unsigned i = 0; i < ncols; i++){
        for(unsigned j = 0; j < nrows; j++){
            uint8_t temp = gf16v_get(A + i*nrows/2, j);
            gf16v_set(res + j*ncols/2, i, temp);
        }
    }
}

// A.x = b
static inline uint8_t gf16m_solve(uint8_t *A, uint8_t *b, unsigned n){
    uint8_t solvable = 0x1;

    for(unsigned i = 0; i < n; i++){
        for(unsigned j = i+1; j < n; j++){
            uint8_t mask = gf16_bit_mul(gf16_is_nonzero(gf16v_get(A + i*n/2, i)) ^ 0x1);
            gf16v_scadd(A + i*n/2, A + j*n/2, mask, n/2);
            gf16v_set(b, i, gf16_add(gf16v_get(b, i), gf16_mul(gf16v_get(b, j), mask)));
        }
        // if aii = 0 aii_inv returns 0 so everything beyond here is multiplied by 0
        uint8_t aii = gf16v_get(A + i*n/2, i);
        uint8_t aii_inv = gf16_inv(aii);

        solvable &= gf16_is_nonzero(aii);
        
        for(unsigned j = i+1; j < n; j++){
            // gf16_is_nonzero(aii)
            uint8_t fac = gf16_mul(aii_inv, gf16v_get(A + j*n/2, i)) & gf16_bit_mul(solvable);
            gf16v_scadd(A + j*n/2, A + i*n/2, fac, n/2);
            gf16v_set(b, j, gf16_add(gf16v_get(b, j), gf16_mul(gf16v_get(b, i), fac)));
        }
    }

    // now solve since we are done with gaussian elimination x_{n-1} = gf16_inv(a_n-1n-1) + b_{n-1}
    // and solve up to x0.

    for(unsigned i = n; i > 0; i--){
        uint8_t x = gf16v_get(b, i-1);
        for(unsigned j = n-1; j >= i; j--){
            x ^= gf16_mul(gf16v_get(b, j), gf16v_get(A + (i-1)*n/2, j));
        }
        x &= (gf16_bit_mul(solvable) ^ (gf16_bit_mul(solvable) << 4));
        gf16v_set(b, (i-1), gf16_mul(x, gf16_inv(gf16v_get(A + (i-1)*n/2, (i-1)))));
    }

    return solvable;
}

#endif
