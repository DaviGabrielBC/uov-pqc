#ifndef RNG_H
#define RNG_H

#define RNG_SUCCESS 0

#include <stdint.h>

// NIST's deterministic AES-256 CTR_DRBG, behaving like the rng.c NIST ships with its KAT generator.
// Used only to generate the KAT files.

void randombytes_init(unsigned char *entropy_input, unsigned char *personalization_string, int security_strength);

int randombytes(unsigned char *x, unsigned long long xlen);

#endif
