#include <string.h>

#include "aes.h"

static const uint8_t SBOX[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
};

static const uint8_t RCON[10] = { 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36 };

// x.P(x) in GF256(x)
static inline uint8_t xtime(uint8_t a){
    return (uint8_t) (a << 1) ^ (0x1B & (uint8_t) (0u - (a >> 7)));
}

void aes128_key_expansion(uint8_t rk[176], const uint8_t key[16]){
    for(unsigned i = 0; i < 16; i++)
        rk[i] = key[i];

    for(unsigned i = 4; i < 44; i++){
        uint8_t temp[4];
        temp[0] = rk[(i << 2) - 4]; 
        temp[1] = rk[(i << 2) - 3]; 
        temp[2] = rk[(i << 2) - 2];
        temp[3] = rk[(i << 2) - 1];

        if(i%4 == 0){
            uint8_t t[4];
            for(unsigned j = 0; j < 4; j++)
                t[j] = SBOX[temp[(j+1) & 0x3]];
            for(unsigned j = 0; j < 4; j++)
                temp[j] = t[j];
            
            temp[0] ^= RCON[(i >> 2) - 1];
        }

        rk[i << 2]       = rk[(i << 2) - 16] ^ temp[0];
        rk[(i << 2) + 1] = rk[(i << 2) - 15] ^ temp[1];
        rk[(i << 2) + 2] = rk[(i << 2) - 14] ^ temp[2];
        rk[(i << 2) + 3] = rk[(i << 2) - 13] ^ temp[3];
    }
}

static inline void add_round_key(uint8_t s[16], const uint8_t k[16]){
    for(unsigned i = 0; i < 16; i++)
        s[i] ^= k[i];
}

static inline void sub_bytes(uint8_t s[16]){
    for(unsigned i = 0; i < 16; i++)
        s[i] = SBOX[s[i]];
}

static inline void shift_rows(uint8_t s[16]){
    for(unsigned i = 0; i < 4; i++){
        uint8_t temp[4];
        for(unsigned j = 0; j < 4; j++){
            temp[j] = s[i + (j << 2)];
        }
        for(unsigned j = 0; j < 4; j++){
            s[i + (j << 2)] = temp[(j+i) & 0x3];
        }
    }
}

static inline void mix_columns(uint8_t s[16]){
    uint8_t coeff[4] = {2, 3, 1, 1};
    uint8_t temp[16];

    for(unsigned i = 0; i < 16; i++) temp[i] = 0;

    for(unsigned i = 0; i < 4; i++){ // column
        for(unsigned j = 0; j < 4; j++){
            for(unsigned k = 0; k < 4; k++){ 
                uint8_t c = coeff[(uint8_t) ((4+j-k) & 0x3)];
                temp[(i << 2) + k] ^= (((c & 0x2) >> 1) * xtime(s[(i << 2) + j])) ^ ((c & 0x1) * s[(i << 2) + j]);
            }
        }
    }

    for(unsigned i = 0; i < 16; i++) s[i] = temp[i];
}

static inline void rot_word(uint8_t w[4]){
    uint8_t aux = w[0];
    
    for(unsigned i = 0; i < 3; i++)
        w[i] = w[i+1];

    w[3] = aux;
}

static inline void sub_word(uint8_t w[4]){
    for(unsigned i = 0; i < 4; i++)
        w[i] = SBOX[w[i]];
}



void aes_encrypt_block(uint8_t out[16], const uint8_t in[16], const uint8_t *rk, unsigned nr){
    uint8_t temp[16];
    for(unsigned i = 0; i < 16; i++)
        temp[i] = in[i];

    add_round_key(temp, rk);

    for(unsigned round = 1; round < nr; round++){
        sub_bytes(temp);
        shift_rows(temp);
        mix_columns(temp);
        add_round_key(temp, rk + (uint8_t) (round << 4));
    }

    sub_bytes(temp); 
    shift_rows(temp); 
    add_round_key(temp, rk + (uint8_t) (nr << 4));

    for(unsigned i = 0; i < 16; i++)
        out[i] = temp[i];
}

void aes128_ctr(uint8_t *out, size_t len, const uint8_t key[16]){
    uint8_t rk[176];
    aes128_key_expansion(rk, key);

    uint8_t ctr[16];
    uint8_t blk[16];
    for(unsigned i = 0; i < 16; i++) 
        ctr[i] = 0;

    uint32_t b = 0;
    for(size_t i = 0; i < len; i += 16){
        for(unsigned j = 12; j < 16; j++)
            ctr[j] = (uint8_t)(b >> ((15-j) << 3));

        aes_encrypt_block(blk, ctr, rk, 10);
        
        if(len-i > 16){
            memcpy(out+i, blk, 16);
        }else{
            memcpy(out+i, blk, len-i);
        }
        
        b++;
    }
}

void aes256_key_expansion(uint8_t rk[240], const uint8_t key[32]){
    uint8_t temp[4];
    unsigned i = 0, j = 0;

    for(i = 0; i < 32; i++) rk[i] = key[i];
    
    for(i = 8; i < 60; i++){
        for(j = 0; j < 4; j++)
            temp[j] =  rk[((i-1) << 2) + j];

        if(i % 8 == 0){
            rot_word(temp); sub_word(temp);
            temp[0] ^= RCON[(i >> 3) - 1];
        }else if(i % 4 == 0){
            sub_word(temp);
        }

        for(j = 0; j < 4; j++)
            rk[(i << 2) + j] = rk[(i << 2) + j - 32] ^ temp[j];
    }
}
