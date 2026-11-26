#ifndef GF16_VEC_OPS_H
#define GF16_VEC_OPS_H

#include <stdint.h>
#include "gf16-ops.h"

// Vector operations in GF16 = F2[x]/(x^4+x+1)

static inline uint8_t gf16v_get(const uint8_t *v, unsigned i){
    uint8_t mask = (uint8_t) (0xF << (i%2 << 2));
    return ((v[i/2] & mask) >> (i%2 << 2));
}

static inline void gf16v_set(uint8_t *v, unsigned i, uint8_t x){
    uint8_t mask = (uint8_t) (0xF << ((i%2 ^ 0x1) << 2));
    v[i/2] = v[i/2] & mask;

    x = gf16_low(x);
    x <<= (i%2 << 2); 
    v[i/2] = v[i/2] ^ x;
}

// res += v
static inline void gf16v_add(uint8_t *res, const uint8_t *v, unsigned nbytes){
    for(unsigned i = 0; i < nbytes; i++){
        res[i] ^= v[i];
    }
}

// v = v.x
static inline void gf16v_scale(uint8_t *v, uint8_t x, unsigned nbytes){
    x = gf16_low(x);
    for(unsigned i = 0; i < nbytes; i++){
        v[i] = (uint8_t) ((gf16_mul(gf16_high(v[i]), x) << 4) ^ (gf16_mul(gf16_low(v[i]), x)));
    }
}

// res = res + v.x
static inline void gf16v_scadd(uint8_t *res, const uint8_t *v, uint8_t x, unsigned nbytes){
    x = gf16_low(x);
    for(unsigned i = 0; i < nbytes; i++){
        res[i] ^= ((gf16_mul(gf16_high(v[i]), x) << 4) ^ (gf16_mul(gf16_low(v[i]), x)));
    }
}

static inline uint8_t gf16v_is_nonzero(const uint8_t *v, unsigned nbytes){
    uint8_t res = 0x0;
    for(unsigned i = 0; i < nbytes; i++){
        res |= v[i];  
    }
    return (gf16_is_nonzero(res >> 4) | gf16_is_nonzero(res));
}

#endif
