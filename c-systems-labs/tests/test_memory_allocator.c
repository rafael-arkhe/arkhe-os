#include "memory_allocator.h"
#include "test_framework.h"

#include <stdint.h>
#include <string.h>

static int test_ma_alignment_splitting_and_coalescing(void) {
    uint8_t backing[4096];
    ma_arena_t arena;
    TEST_ASSERT_EQ_INT(MA_OK, ma_init(&arena, backing, sizeof(backing)));
    TEST_ASSERT_EQ_INT(MA_OK, ma_validate(&arena));

    void *p1 = NULL;
    void *p2 = NULL;
    void *p3 = NULL;
    TEST_ASSERT_EQ_INT(MA_OK, ma_alloc(&arena, 1000, &p1));
    TEST_ASSERT_EQ_INT(MA_OK, ma_alloc(&arena, 1000, &p2));
    TEST_ASSERT_EQ_INT(MA_OK, ma_alloc(&arena, 1000, &p3));

    TEST_ASSERT(((uintptr_t)p1 % MA_ALIGNMENT) == 0);
    TEST_ASSERT(((uintptr_t)p2 % MA_ALIGNMENT) == 0);
    TEST_ASSERT(((uintptr_t)p3 % MA_ALIGNMENT) == 0);

    memset(p1, 0x11, 1000);
    memset(p2, 0x22, 1000);
    memset(p3, 0x33, 1000);
    TEST_ASSERT_EQ_INT(MA_OK, ma_validate(&arena));

    /* Libera em ordem para exercitar coalescing com prev e next */
    TEST_ASSERT_EQ_INT(MA_OK, ma_free(&arena, p1));
    TEST_ASSERT_EQ_INT(MA_OK, ma_free(&arena, p3));
    TEST_ASSERT_EQ_INT(MA_OK, ma_free(&arena, p2));
    TEST_ASSERT_EQ_INT(MA_OK, ma_validate(&arena));

    ma_stats_t stats;
    TEST_ASSERT_EQ_INT(MA_OK, ma_stats(&arena, &stats));
    TEST_ASSERT_EQ_INT(1, stats.total_blocks);
    TEST_ASSERT_EQ_INT(1, stats.free_blocks);

    /* Alocação maior que qualquer bloco individual prova que o coalescing funcionou */
    void *big = NULL;
    TEST_ASSERT_EQ_INT(MA_OK, ma_alloc(&arena, 3200, &big));
    TEST_ASSERT(big != NULL);
    TEST_ASSERT_EQ_INT(MA_OK, ma_free(&arena, big));
    TEST_ASSERT_EQ_INT(MA_OK, ma_validate(&arena));
    return 0;
}

static int test_ma_calloc_zeroing_and_overflow_fail_closed(void) {
    uint8_t backing[2048];
    memset(backing, 0xAA, sizeof(backing));

    ma_arena_t arena;
    TEST_ASSERT_EQ_INT(MA_OK, ma_init(&arena, backing, sizeof(backing)));

    void *zptr = NULL;
    TEST_ASSERT_EQ_INT(MA_OK, ma_calloc(&arena, 32, sizeof(uint64_t), &zptr));
    const uint8_t *bytes = (const uint8_t *)zptr;
    for (size_t i = 0; i < 32 * sizeof(uint64_t); i++) {
        TEST_ASSERT_EQ_INT(0, bytes[i]);
    }

    /* Overflow de multiplicação em calloc */
    void *ovf = NULL;
    TEST_ASSERT_EQ_INT(MA_ERR_OVERFLOW, ma_calloc(&arena, (SIZE_MAX / 2) + 1, 2, &ovf));
    TEST_ASSERT(ovf == NULL);

    TEST_ASSERT_EQ_INT(MA_ERR_INVALID_SIZE, ma_calloc(&arena, 0, 16, &ovf));
    TEST_ASSERT_EQ_INT(MA_OK, ma_free(&arena, zptr));
    return 0;
}

static int test_ma_double_free_invalid_ptr_oom_and_corruption(void) {
    uint8_t backing[1024];
    ma_arena_t arena;
    TEST_ASSERT_EQ_INT(MA_OK, ma_init(&arena, backing, sizeof(backing)));

    /* OOM fail-closed */
    void *too_big = NULL;
    TEST_ASSERT_EQ_INT(MA_ERR_OOM, ma_alloc(&arena, 4096, &too_big));
    TEST_ASSERT(too_big == NULL);

    void *p = NULL;
    TEST_ASSERT_EQ_INT(MA_OK, ma_alloc(&arena, 128, &p));

    /* Ponteiros inválidos: NULL, fora da arena, interior desalinhado e interior alinhado */
    int stack_var = 42;
    TEST_ASSERT_EQ_INT(MA_ERR_INVALID_PTR, ma_free(&arena, NULL));
    TEST_ASSERT_EQ_INT(MA_ERR_INVALID_PTR, ma_free(&arena, &stack_var));
    TEST_ASSERT_EQ_INT(MA_ERR_INVALID_PTR, ma_free(&arena, ((uint8_t *)p) + 1));
    TEST_ASSERT_EQ_INT(MA_ERR_INVALID_PTR, ma_free(&arena, ((uint8_t *)p) + MA_ALIGNMENT));

    /* Double-free detectado */
    TEST_ASSERT_EQ_INT(MA_OK, ma_free(&arena, p));
    TEST_ASSERT_EQ_INT(MA_ERR_DOUBLE_FREE, ma_free(&arena, p));

    /* Corrupção de cabeçalho/canário detectada */
    TEST_ASSERT_EQ_INT(MA_OK, ma_alloc(&arena, 64, &p));
    uint8_t *hdr_byte = ((uint8_t *)p) - 1;
    uint8_t saved = *hdr_byte;
    *hdr_byte ^= 0xFF;
    TEST_ASSERT_EQ_INT(MA_ERR_CORRUPTION, ma_validate(&arena));
    TEST_ASSERT_EQ_INT(MA_ERR_CORRUPTION, ma_free(&arena, p));
    *hdr_byte = saved;
    TEST_ASSERT_EQ_INT(MA_OK, ma_free(&arena, p));

    TEST_ASSERT(ma_status_str(MA_ERR_DOUBLE_FREE) != NULL);
    return 0;
}

int main(void) {
    RUN_TEST(test_ma_alignment_splitting_and_coalescing);
    RUN_TEST(test_ma_calloc_zeroing_and_overflow_fail_closed);
    RUN_TEST(test_ma_double_free_invalid_ptr_oom_and_corruption);
    TEST_SUMMARY();
}
