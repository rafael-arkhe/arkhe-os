#ifndef ARKHE_C_LABS_TEST_FRAMEWORK_H
#define ARKHE_C_LABS_TEST_FRAMEWORK_H

#include <stdio.h>
#include <stdlib.h>

static int g_tests_run = 0;
static int g_tests_failed = 0;

#define TEST_ASSERT(cond)                                                                      \
    do {                                                                                       \
        if (!(cond)) {                                                                         \
            fprintf(stderr, "  [FAIL] %s:%d: asserção falhou: %s\n", __FILE__, __LINE__, #cond); \
            return 1;                                                                          \
        }                                                                                      \
    } while (0)

#define TEST_ASSERT_EQ_INT(expected, actual)                                                   \
    do {                                                                                       \
        long long _exp = (long long)(expected);                                                \
        long long _act = (long long)(actual);                                                  \
        if (_exp != _act) {                                                                    \
            fprintf(                                                                           \
                stderr,                                                                        \
                "  [FAIL] %s:%d: esperado=%lld obtido=%lld (%s == %s)\n",                      \
                __FILE__,                                                                      \
                __LINE__,                                                                      \
                _exp,                                                                          \
                _act,                                                                          \
                #expected,                                                                     \
                #actual                                                                        \
            );                                                                                 \
            return 1;                                                                          \
        }                                                                                      \
    } while (0)

#define RUN_TEST(fn)                                                                           \
    do {                                                                                       \
        g_tests_run++;                                                                         \
        int _rc = fn();                                                                        \
        if (_rc == 0) {                                                                        \
            printf("  [PASS] %s\n", #fn);                                                      \
            fflush(stdout);                                                                    \
        } else {                                                                               \
            g_tests_failed++;                                                                  \
            fprintf(stderr, "  [FAIL] %s\n", #fn);                                             \
        }                                                                                      \
    } while (0)

#define TEST_SUMMARY()                                                                         \
    do {                                                                                       \
        printf("Resumo: %d executados, %d falhas\n", g_tests_run, g_tests_failed);             \
        return g_tests_failed == 0 ? 0 : 1;                                                    \
    } while (0)

#endif /* ARKHE_C_LABS_TEST_FRAMEWORK_H */
