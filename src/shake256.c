#include "shake256.h"

// rotation amount of lane (x, y), stored at R[x + 5*y]
static const uint8_t R[25] = {
     0,  1, 62, 28, 27,
    36, 44,  6, 55, 20,
     3, 10, 43, 25, 39,
    41, 45, 15, 21,  8,
    18,  2, 61, 56, 14,
};
// one constant per round
static const uint64_t RC[24] = {
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
};

// rotates left by l bits
static inline uint64_t rotl(uint64_t x, unsigned l){
    return (x << l) | (x >> ((64-l) & 63));
}

// state byte k of A has byte b XORed into it: A_k ^= b
static inline void state_xor_byte(uint64_t A[25], unsigned k, uint8_t b){
    unsigned idx = (k >> 3);
    unsigned offset = (k & 0x7) << 3;

    A[idx] ^= ((uint64_t) b) << offset; // xor into
}

// returns the state byte k of A: A_k
static inline uint8_t state_get_byte(uint64_t A[25], unsigned k){
    unsigned idx = (k >> 3);
    unsigned offset = (k & 0x7) << 3;

    return (uint8_t) (A[idx] >> offset);
}

void keccak_f1600(uint64_t A[25]){
    for(unsigned round = 0;  round < 24; round++){
        //mix
        uint64_t C[5], D[5];
        for(unsigned i = 0; i < 5; i++){
            C[i] = A[i] ^ A[i+5] ^ A[i+10] ^ A[i+15] ^ A[i+20];
        }
        for(unsigned i = 0; i < 5; i++){
            D[i] = C[(i+4)%5] ^ rotl(C[(i+1)%5], 1);
        }
        for(unsigned i = 0; i < 5; i++){
            for(unsigned j = 0; j < 5; j++){
                A[5*i + j] ^= D[j];
            }
        }
        //rotate
        uint64_t B[25];
        for(unsigned i = 0; i < 5; i++){
            for(unsigned j = 0; j < 5; j++){
                B[i + 5*((2*j + 3*i)%5)] = rotl(A[5*i + j], R[5*i + j]);
            }
        }
        //mix row
        for(unsigned i = 0; i < 5; i++){
            for(unsigned j = 0; j < 5; j++){
                A[5*i + j] = B[5*i + j] ^ ((~ B[5*i + (j+1)%5]) & B[5*i + (j+2)%5]);
            }
        }
        //round constant
        A[0] ^= RC[round];
    }
}

void shake256_init(shake256_ctx *c){
    for(unsigned i = 0; i < 25; i++) 
        c->A[i] = 0;
    c->pos = 0;
}

void shake256_absorb(shake256_ctx *c, const uint8_t *in, size_t len){
    for(unsigned i = 0; i < len; i++){
        state_xor_byte(c->A, c->pos, in[i]);
        c->pos++;                                          

        if(c->pos == 136){
            keccak_f1600(c->A);
            c->pos = 0;
        }
    }
}

void shake256_finalize(shake256_ctx *c){
    unsigned idx = ((c->pos) >> 3);
    unsigned offset = (c->pos & 0x7);

    state_xor_byte(c->A, c->pos, 0x1F);
    state_xor_byte(c->A, 135, 0x80);
    keccak_f1600(c->A);
    c->pos = 0;
}

void shake256_squeeze(shake256_ctx *c, uint8_t *out, size_t len){
    for(size_t i = 0; i < len; i++){
        out[i] = state_get_byte(c->A, c->pos);
        c->pos++; 

        if(c->pos == 136){
            keccak_f1600(c->A);
            c-> pos = 0;
        }
    }
}