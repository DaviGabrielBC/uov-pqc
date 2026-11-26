// uov-Is, q=16, n=160, m=64 

#ifndef UOV_PARAMS_H
#define UOV_PARAMS_H

#if defined(_OV256_119_45) || defined(_OV256_193_72) || defined(_OV256_259_96)
#error "only uov-Is is implemented"
#endif

#define _GFSIZE 16
#define _PUB_N 160
#define _PUB_M 64
#define _HASH_LEN 32

/// length of seed for public key, in # bytes
#define LEN_PKSEED 16

/// length of seed for secret key, in # bytes
#define LEN_SKSEED 32

/// length of salt for a signature, in # bytes
#define _SALT_BYTE 16

/// length of a signature
#define OV_SIGNATUREBYTES (_PUB_N_BYTE + _SALT_BYTE )

#define N_TRIANGLE_TERMS(n_var) ((n_var)*((n_var)+1)/2)

#define _O (_PUB_M)
#define _V ((_PUB_N)-(_O))

#define _V_BYTE (_V/2)
#define _O_BYTE (_O/2)
#define _PUB_N_BYTE  (_PUB_N/2)
#define _PUB_M_BYTE  (_PUB_M/2)

/// length of components of public key, in # bytes
#define _EPK_BYTE     (_PUB_M_BYTE * N_TRIANGLE_TERMS(_PUB_N))
#define _PK_P1_BYTE   (_O_BYTE * N_TRIANGLE_TERMS(_V))
#define _PK_P2_BYTE   (_O_BYTE * _V * _O)
#define _PK_P3_BYTE   (_O_BYTE * N_TRIANGLE_TERMS(_O))

#define _O_MATRIX_BYTE (_V_BYTE*_O)
#define _S_MATRIX_BYTE (_O_BYTE*_V*_O)
#define _ESK_BYTE (LEN_SKSEED+_O_MATRIX_BYTE+_PK_P1_BYTE+_S_MATRIX_BYTE)
#define _CPK_BYTE (LEN_PKSEED+_PK_P3_BYTE)
#define _CSK_BYTE LEN_SKSEED

#if defined(_OV_CLASSIC)
#define _PK_SIZE _EPK_BYTE
#define _SK_SIZE _ESK_BYTE
#elif defined(_OV_PKC)
#define _PK_SIZE _CPK_BYTE
#define _SK_SIZE _ESK_BYTE
#elif defined(_OV_PKC_SKC)
#define _PK_SIZE _CPK_BYTE
#define _SK_SIZE _CSK_BYTE
#else
#error "choose a variant: -D_OV_CLASSIC, -D_OV_PKC or -D_OV_PKC_SKC"
#endif

#endif
