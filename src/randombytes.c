#include <windows.h>
#include <bcrypt.h>
#include "randombytes.h"

int randombytes(unsigned char *x, unsigned long long xlen){
    if(xlen > 0xFFFFFFFFull) return -1;
    NTSTATUS status = BCryptGenRandom(NULL, x, (ULONG) xlen, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    return BCRYPT_SUCCESS(status) ? 0 : -1;
}
