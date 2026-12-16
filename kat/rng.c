#include "rng.h"
#include "aes.h"
#include <string.h>

static unsigned char Key[32];
static unsigned char V[16];

// V + 1 with carries
static void increment_V(void){
    int inc = 1;
    for(int j = (1 << 4)-1; j >= 0; j--){
        int t = (int) (V[j]) + inc;
        V[j] = (unsigned char) (t & 0xFF);
        inc = t >> 8;
    }
}

// out = AES-256(key, in)
static void aes256_ecb(const unsigned char key[32], const unsigned char in[16], unsigned char out[16]){
    uint8_t rk[240];
 
    aes256_key_expansion(rk, key);
    aes_encrypt_block(out, in, rk, 14);
}

// updates memory (Key, V) via AES
static void update(const unsigned char *data){
    unsigned char temp[48];
    for(unsigned i = 0; i < 3; i++){
        increment_V();

        aes256_ecb(Key, V, temp + (i << 4));
    }

    if(data != NULL){ // PUBLIC
        for(unsigned i = 0; i < 48; i++){
            temp[i] = (unsigned char) ((uint8_t) temp[i] ^ (uint8_t) (data[i]));
        }
    }

    memcpy(Key, temp, 32);
    memcpy(V, temp + 32, 16);
}

void randombytes_init(unsigned char *entropy_input, unsigned char *personalization_string, int security_strength){
    unsigned char seed[48];
    memcpy(seed, entropy_input, 48);

    if(personalization_string != NULL){ // PUBLIC
        for(unsigned i = 0; i < 48; i++){
            seed[i] = (unsigned char) ((uint8_t) seed[i] ^ (uint8_t) (personalization_string[i]));
        }
    }

    memset(Key, 0, 32);
    memset(V, 0, 16);
    update(seed);

    (void) security_strength;
}
int randombytes(unsigned char *x, unsigned long long xlen){
    unsigned char block[16];
    unsigned long long n, pos = 0;
    

    while(xlen > 0){
        increment_V();
        aes256_ecb(Key, V, block);
        
        n = xlen;
        if(xlen >= 16) n = 16;
        memcpy(x+pos, block, n);
        pos += n; xlen -= n;
    }

    update(NULL);
    return RNG_SUCCESS;
}
