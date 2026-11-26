// M0 -- src/params.h against the spec: §3.3 (size formulas) and Table 4 (byte sizes).
//
// scripts/build.ps1 compiles this file once per instance (4 parameter sets x 3
// variants, each selected with -D macros), so each binary checks exactly the
// instance that params.h picked for it. Only uov-Is is implemented, so run it
// with -Instance Is-* (the other sets stop at params.h's #error on purpose).

#include "params.h"
#include "check.h"

int main(void) {
    // Table 4, uov-Is: (n, m, q) = (160, 64, 16)
    CHECK_EQ(_EPK_BYTE, 412160);           // expanded public key: P1 | P2 | P3
    CHECK_EQ(_ESK_BYTE, 348704);           // expanded secret key: seed_sk | O | P1 | S
    CHECK_EQ(_CPK_BYTE, 66576);            // compact public key:  seed_pk | P3
    CHECK_EQ(_CSK_BYTE, 32);               // compact secret key:  seed_sk
    CHECK_EQ(OV_SIGNATUREBYTES, 96);       // s (160 elements, 80 bytes) | salt (16 bytes)

    // The pieces the sizes are built from.
    CHECK_EQ(_V, 96);
    CHECK_EQ(_PK_P1_BYTE + _PK_P2_BYTE + _PK_P3_BYTE, _EPK_BYTE);

    // The n x n upper triangle splits exactly into the P1, P2 and P3 blocks.
    CHECK_EQ(N_TRIANGLE_TERMS(_PUB_N),
             N_TRIANGLE_TERMS(_V) + _V * _O + N_TRIANGLE_TERMS(_O));

    // Assumptions later modules rely on.
    CHECK_EQ(_PUB_N % 2, 0);               // GF(16) packs two elements per byte
    CHECK_EQ(_PUB_M % 2, 0);
    CHECK_EQ(_V % 2, 0);
    CHECK(_V > _O);                        // "unbalanced": more vinegar than oil

    // Key sizes of the variant this binary was built for (spec Fig. 3).
#if defined(_OV_CLASSIC)
    CHECK_EQ(_PK_SIZE, 412160);            // epk
    CHECK_EQ(_SK_SIZE, 348704);            // esk
#elif defined(_OV_PKC)
    CHECK_EQ(_PK_SIZE, 66576);             // cpk
    CHECK_EQ(_SK_SIZE, 348704);            // esk
#elif defined(_OV_PKC_SKC)
    CHECK_EQ(_PK_SIZE, 66576);             // cpk
    CHECK_EQ(_SK_SIZE, 32);                // csk
#endif

    return check_summary();
}
