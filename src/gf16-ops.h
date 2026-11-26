#ifndef GF16_OPS_H
#define GF16_OPS_H

#include <stdint.h>

// Arithmetic operations for GF16 = F2[x]/(x^4+x+1)

static inline uint8_t gf16_low(uint8_t a){
    return (uint8_t) (a & 0xF);
}

static inline uint8_t gf16_high(uint8_t a){
    return (uint8_t) (a >> 4);
}

static inline uint8_t gf16_is_nonzero(uint8_t a){
    a = gf16_low(a);
    return (uint8_t) (((0u - a) >> 4) & 1);
}

// returns 0x0 in case a0=0 or 0xF in case a0=1
static inline uint8_t gf16_bit_mul(uint8_t a){
    return gf16_low((0u - (a&1)));
}

// simple XOR
static inline uint8_t gf16_add(uint8_t a, uint8_t b){
    a = gf16_low(a);
    b = gf16_low(b);
    return a ^ b;
}

static inline uint8_t gf16_mul(uint8_t a, uint8_t b){
    a = gf16_low(a);
    b = gf16_low(b);
    
    uint8_t res = gf16_bit_mul(a) & b;
    res ^= ((gf16_bit_mul(a >> 1) & b) << 1);
    res ^= ((gf16_bit_mul(a >> 2) & b) << 2);
    res ^= ((gf16_bit_mul(a >> 3) & b) << 3);
    
    return (gf16_low(res) ^ gf16_add(gf16_high(res), (uint8_t) (gf16_high(res) << 1))); // x^4 = x+1
}

static inline uint8_t gf16_squ(uint8_t a){
    a = gf16_low(a);

    uint8_t s = (gf16_bit_mul(a) & 0x1);         // x^0
    s = gf16_add(s, gf16_bit_mul(a >> 1) & 0x4); // x^2
    s = gf16_add(s, gf16_bit_mul(a >> 2) & 0x3); // x^4 
    s = gf16_add(s, gf16_bit_mul(a >> 3) & 0xC); // x^6

    return s;
}

static inline uint8_t gf16_inv(uint8_t a){
    a = gf16_low(a);
    
    uint8_t a2 = gf16_squ(a);
    uint8_t a4 = gf16_squ(a2);
    uint8_t a8 = gf16_squ(a4);
    uint8_t aI = gf16_mul(gf16_mul(a8, a4), a2);
    
    return aI;
}

#endif
