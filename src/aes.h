#ifndef AES_H
#define AES_H

#include <stdint.h>
#include <stddef.h>

void aes128_key_expansion(uint8_t rk[176], const uint8_t key[16]);    
     
void aes_encrypt_block(uint8_t out[16], const uint8_t in[16], const uint8_t *rk, unsigned nr); 

void aes128_ctr(uint8_t *out, size_t len, const uint8_t key[16]);

#endif