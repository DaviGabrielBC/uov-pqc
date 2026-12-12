// bench/bench.c -- speed and memory of one UOV implementation, through the NIST API only.
//
// The same file is compiled against our src/ and against pqov (ref, avx2, gfni), with the same
// compiler, flags and machine, so every number is measured the same way. It uses nothing but
// crypto_sign_keypair, crypto_sign, crypto_sign_open and the CRYPTO_* sizes from api.h.
//
//   bench time   median CPU cycles (rdtsc) and microseconds of 100 key generations, 1000
//                signatures and 1000 sign-opens of a 256-byte message (as pqov's own
//                rec-sign-benchmark); every open must give the message back
//   bench mem    peak stack and peak heap of ONE call of each operation
//   bench rss    peak resident memory of a process that does keygen + sign + open once
//   bench rss0   the same process doing nothing (baseline for rss)
//
// Output: lines "metric,op,unit,value". Heap is counted by wrapping malloc/free/calloc/realloc
// (link with -Wl,--wrap=...), so it covers the implementation's own allocations, not those made
// inside shared libraries such as OpenSSL. Stack is measured by painting: fill a large region
// below this frame with a pattern, run the operation, count how much of the pattern was overwritten.
//
// This is measurement code: the constant-time rules for src/ do not apply here.

#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <x86intrin.h>
#include "api.h"

#define MLEN     256
#define N_KEYGEN 100
#define N_SIGN   1000

static unsigned char pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES];
static unsigned char m[MLEN], m1[MLEN + CRYPTO_BYTES], sm[MLEN + CRYPTO_BYTES];

// ---- heap accounting (malloc wrappers) ------------------------------------

void *__real_malloc(size_t n);
void __real_free(void *p);
static size_t heap_live, heap_peak;
#define HDR 32                               // keeps the alignment malloc gave

void *__wrap_malloc(size_t n) {
    unsigned char *p = __real_malloc(n + HDR);
    if (p == NULL) {
        return NULL;
    }
    memcpy(p, &n, sizeof n);
    heap_live += n;
    if (heap_live > heap_peak) {
        heap_peak = heap_live;
    }
    return p + HDR;
}

void __wrap_free(void *q) {
    if (q == NULL) {
        return;
    }
    unsigned char *p = (unsigned char *) q - HDR;
    size_t n;
    memcpy(&n, p, sizeof n);
    heap_live -= n;
    __real_free(p);
}

void *__wrap_calloc(size_t a, size_t b) {
    void *q = __wrap_malloc(a * b);
    if (q != NULL) {
        memset(q, 0, a * b);
    }
    return q;
}

void *__wrap_realloc(void *q, size_t n) {
    if (q == NULL) {
        return __wrap_malloc(n);
    }
    size_t old;
    memcpy(&old, (unsigned char *) q - HDR, sizeof old);
    void *r = __wrap_malloc(n);
    if (r != NULL) {
        memcpy(r, q, old < n ? old : n);
        __wrap_free(q);
    }
    return r;
}

// ---- helpers ----------------------------------------------------------------

static uint64_t now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t) t.tv_sec * 1000000000ull + (uint64_t) t.tv_nsec;
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *) a, y = *(const uint64_t *) b;
    return (x > y) - (x < y);
}

static uint64_t median(uint64_t *v, size_t n) {
    qsort(v, n, sizeof *v, cmp_u64);
    return n % 2 ? v[n / 2] : (v[n / 2 - 1] + v[n / 2]) / 2;
}

static void fill_message(void) {
    uint32_t r = 12345u;
    for (unsigned i = 0; i < MLEN; i++) {
        r = r * 1103515245u + 12345u;
        m[i] = (unsigned char) (r >> 24);
    }
}

static void print_sizes(void) {
    printf("size,public_key,bytes,%llu\n", (unsigned long long) CRYPTO_PUBLICKEYBYTES);
    printf("size,secret_key,bytes,%llu\n", (unsigned long long) CRYPTO_SECRETKEYBYTES);
    printf("size,signature,bytes,%llu\n", (unsigned long long) CRYPTO_BYTES);
}

// ---- time --------------------------------------------------------------------

static void bench_time(void) {
    static uint64_t kc[N_KEYGEN], kn[N_KEYGEN], sc[N_SIGN], sn[N_SIGN], oc[N_SIGN], on[N_SIGN];
    unsigned failures = 0;

    for (unsigned i = 0; i < N_KEYGEN; i++) {
        uint64_t t0 = now_ns(), c0 = __rdtsc();
        int r = crypto_sign_keypair(pk, sk);
        uint64_t c1 = __rdtsc(), t1 = now_ns();
        kc[i] = c1 - c0;
        kn[i] = t1 - t0;
        failures += r != 0;
    }

    fill_message();
    for (unsigned i = 0; i < N_SIGN; i++) {
        unsigned long long smlen = 0, mlen1 = 0;
        m[i % MLEN] ^= (unsigned char) (i + 1);             // a different message each time

        uint64_t t0 = now_ns(), c0 = __rdtsc();
        int r1 = crypto_sign(sm, &smlen, m, MLEN, sk);
        uint64_t c1 = __rdtsc(), t1 = now_ns();
        int r2 = crypto_sign_open(m1, &mlen1, sm, smlen, pk);
        uint64_t c2 = __rdtsc(), t2 = now_ns();

        sc[i] = c1 - c0;  sn[i] = t1 - t0;
        oc[i] = c2 - c1;  on[i] = t2 - t1;
        failures += r1 != 0 || smlen != MLEN + CRYPTO_BYTES;
        failures += r2 != 0 || mlen1 != MLEN || memcmp(m1, m, MLEN) != 0;
    }

    printf("time,keygen,cycles,%llu\n", (unsigned long long) median(kc, N_KEYGEN));
    printf("time,keygen,us,%.1f\n", (double) median(kn, N_KEYGEN) / 1000.0);
    printf("time,sign,cycles,%llu\n", (unsigned long long) median(sc, N_SIGN));
    printf("time,sign,us,%.1f\n", (double) median(sn, N_SIGN) / 1000.0);
    printf("time,open,cycles,%llu\n", (unsigned long long) median(oc, N_SIGN));
    printf("time,open,us,%.1f\n", (double) median(on, N_SIGN) / 1000.0);
    printf("check,all,failures,%u\n", failures);
    print_sizes();
}

// ---- memory ------------------------------------------------------------------

#define PAINT ((size_t) 48 << 20)                           // 48 MB below this frame
#define PATTERN 0xA7

static __attribute__((noinline, noclone)) void stack_paint(void) {
    volatile unsigned char b[PAINT];
    for (size_t i = 0; i < PAINT; i++) {
        b[i] = PATTERN;
    }
}

static __attribute__((noinline, noclone)) size_t stack_untouched(void) {
    volatile unsigned char b[PAINT];                        // same addresses as stack_paint's array
    size_t i = 0;
    while (i < PAINT && b[i] == PATTERN) {
        i++;
    }
    return i;
}

static unsigned long long g_smlen, g_mlen1;
static int op_keygen(void) { return crypto_sign_keypair(pk, sk); }
static int op_sign(void)   { return crypto_sign(sm, &g_smlen, m, MLEN, sk); }
static int op_open(void)   { return crypto_sign_open(m1, &g_mlen1, sm, g_smlen, pk); }

static __attribute__((noinline, noclone)) size_t stack_of(int (*op)(void)) {
    stack_paint();
    (void) op();
    return PAINT - stack_untouched();
}

static size_t heap_of(int (*op)(void)) {
    size_t base = heap_live;
    heap_peak = heap_live;
    (void) op();
    return heap_peak - base;
}

static void bench_mem(void) {
    static const char *names[3] = { "keygen", "sign", "open" };
    int (*ops[3])(void) = { op_keygen, op_sign, op_open };
    fill_message();
    for (unsigned k = 0; k < 3; k++) {                      // keygen first: sign and open need its keys,
        size_t st = stack_of(ops[k]);                       // open needs sign's output
        size_t hp = heap_of(ops[k]);
        printf("mem,%s,stack_bytes,%zu\n", names[k], st);
        printf("mem,%s,heap_bytes,%zu\n", names[k], hp);
    }
    printf("check,mem,open_ok,%d\n", op_open() == 0 && g_mlen1 == MLEN && memcmp(m1, m, MLEN) == 0);
}

// Peak resident memory of THIS process image, from /proc/self/status (VmHWM). getrusage's
// ru_maxrss would also count whatever ran before exec (setarch, taskset), so it is not used.
static long peak_rss_kb(void) {
    FILE *f = fopen("/proc/self/status", "r");
    char line[256];
    long kb = -1;
    while (f != NULL && fgets(line, sizeof line, f) != NULL) {
        if (strncmp(line, "VmHWM:", 6) == 0) {
            kb = strtol(line + 6, NULL, 10);
            break;
        }
    }
    if (f != NULL) {
        fclose(f);
    }
    return kb;
}

static void bench_rss(int work) {
    if (work) {
        fill_message();
        (void) op_keygen();
        (void) op_sign();
        (void) op_open();
    }
    printf("mem,%s,maxrss_kb,%ld\n", work ? "process" : "baseline", peak_rss_kb());
}

int main(int argc, char **argv) {
    const char *mode = argc > 1 ? argv[1] : "time";
    if (strcmp(mode, "time") == 0) {
        bench_time();
    } else if (strcmp(mode, "mem") == 0) {
        bench_mem();
    } else if (strcmp(mode, "rss") == 0) {
        bench_rss(1);
    } else if (strcmp(mode, "rss0") == 0) {
        bench_rss(0);
    } else {
        fprintf(stderr, "usage: %s time|mem|rss|rss0\n", argv[0]);
        return 2;
    }
    return 0;
}
