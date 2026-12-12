// bench/randombytes_linux.c -- randombytes() for the Linux (WSL) benchmark build only.
// src/randombytes.c uses Windows' BCryptGenRandom, which does not exist on Linux; this file takes
// its place in the benchmark, with the same prototype and convention (0 = ok, -1 = failed).

#include <sys/random.h>
#include "randombytes.h"

int randombytes(unsigned char *x, unsigned long long xlen) {
    while (xlen > 0) {
        size_t chunk = xlen > 256 ? 256 : (size_t) xlen;
        ssize_t r = getrandom(x, chunk, 0);
        if (r < 0) {
            return -1;
        }
        x += r;
        xlen -= (unsigned long long) r;
    }
    return 0;
}
