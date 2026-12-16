#ifndef SHAKE256_H
#define SHAKE256_H

#include <stdint.h>
#include <stddef.h>

typedef struct{
    uint64_t A[25];
    unsigned pos;
} shake256_ctx;

void keccak_f1600(uint64_t A[25]);

void shake256_init(shake256_ctx *c);

void shake256_absorb(shake256_ctx *c, const uint8_t *in, size_t len);

void shake256_finalize(shake256_ctx *c);

void shake256_squeeze(shake256_ctx *c, uint8_t *out, size_t len);

#endif
