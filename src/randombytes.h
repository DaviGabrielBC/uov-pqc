#ifndef RANDOMBYTES_H
#define RANDOMBYTES_H

// fills x with xlen bytes from the operating system's random generator; returns 0 = ok, -1 = failed
int randombytes(unsigned char *x, unsigned long long xlen);

#endif
