// check.h -- a tiny test harness (no UOV code).
//
//   CHECK(cond)                  cond must be true
//   CHECK_EQ(actual, expected)   two integers must be equal (both are printed on failure)
//   CHECK_MEM_EQ(a, b, len)      two byte arrays must be equal (the first difference is printed)
//   return check_summary();      last line of main()
//
// Exit code of the test binary, read by scripts/build.ps1:
//   0 = every check passed, 1 = some check failed,
//   2 = no check ran at all (a test that checks nothing must not count as a pass).
//
// Only the first CHECK_MAX_REPORTS failures are printed, so an exhaustive loop
// over 65 536 cases cannot flood the console; all of them are still counted.
//
// This is test code: the constant-time rules for src/ do not apply here.

#ifndef CHECK_H
#define CHECK_H

#include <stddef.h>
#include <stdio.h>

#ifndef CHECK_MAX_REPORTS
#define CHECK_MAX_REPORTS 10
#endif

static unsigned long check_count;
static unsigned long check_failed;

// Counts one check. Returns 1 when the caller should print the failure details.
static inline int check_begin(int ok, const char *file, int line) {
    check_count++;
    if (ok) {
        return 0;
    }
    check_failed++;
    if (check_failed > CHECK_MAX_REPORTS) {
        return 0;
    }
    printf("  %s:%d: FAIL  ", file, line);
    return 1;
}

static inline void check_true(int ok, const char *expr, const char *file, int line) {
    if (check_begin(ok, file, line)) {
        printf("%s\n", expr);
    }
}

static inline void check_eq(unsigned long long got, unsigned long long want,
                            const char *got_expr, const char *want_expr,
                            const char *file, int line) {
    if (check_begin(got == want, file, line)) {
        printf("%s == %s\n        got %llu (0x%llx), expected %llu (0x%llx)\n",
               got_expr, want_expr, got, got, want, want);
    }
}

static inline void check_mem_eq(const void *a, const void *b, size_t len,
                                const char *a_expr, const char *b_expr,
                                const char *file, int line) {
    const unsigned char *x = (const unsigned char *) a;
    const unsigned char *y = (const unsigned char *) b;
    size_t i = 0;
    while (i < len && x[i] == y[i]) {
        i++;
    }
    if (check_begin(i == len, file, line)) {
        printf("%s == %s  (%llu bytes)\n        first difference at byte %llu: 0x%02x vs 0x%02x\n",
               a_expr, b_expr, (unsigned long long) len, (unsigned long long) i,
               (unsigned) x[i], (unsigned) y[i]);
    }
}

static inline int check_summary(void) {
    if (check_count == 0) {
        printf("  no checks ran\n");
        return 2;
    }
    if (check_failed > CHECK_MAX_REPORTS) {
        printf("  (%lu more failures not shown)\n", check_failed - CHECK_MAX_REPORTS);
    }
    if (check_failed) {
        printf("  %lu of %lu checks FAILED\n", check_failed, check_count);
        return 1;
    }
    printf("  all %lu checks passed\n", check_count);
    return 0;
}

#define CHECK(cond) \
    check_true((cond) != 0, #cond, __FILE__, __LINE__)
#define CHECK_EQ(actual, expected) \
    check_eq((unsigned long long) (actual), (unsigned long long) (expected), #actual, #expected, __FILE__, __LINE__)
#define CHECK_MEM_EQ(a, b, len) \
    check_mem_eq((a), (b), (len), #a, #b, __FILE__, __LINE__)

#endif // CHECK_H
