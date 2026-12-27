#ifndef ARKHE_C_LABS_MEMORY_ALLOCATOR_H
#define ARKHE_C_LABS_MEMORY_ALLOCATOR_H

#include <stddef.h>
#include <stdint.h>

/* Alinhamento mínimo garantido (>= _Alignof(max_align_t) em 64-bit) */
enum {
    MA_ALIGNMENT = 16
};

/* Enum fechado de códigos de retorno */
typedef enum {
    MA_OK = 0,
    MA_ERR_NULL_ARG,
    MA_ERR_INVALID_SIZE,
    MA_ERR_ARENA_TOO_SMALL,
    MA_ERR_OVERFLOW,
    MA_ERR_OOM,
    MA_ERR_INVALID_PTR,
    MA_ERR_DOUBLE_FREE,
    MA_ERR_CORRUPTION
} ma_status_t;

/* Cabeçalho interno de bloco (declarado incompleto na interface pública) */
typedef struct ma_block ma_block_t;

/* Descritor da arena fixa com free-list explícita */
typedef struct {
    uint8_t *base;
    size_t total_size;
    ma_block_t *phys_head;
    ma_block_t *free_head;
    uint64_t canary_seed;
} ma_arena_t;

/* Estatísticas observáveis da arena */
typedef struct {
    size_t total_bytes;
    size_t used_payload_bytes;
    size_t free_payload_bytes;
    size_t total_blocks;
    size_t free_blocks;
    size_t largest_free_block;
} ma_stats_t;

/*
 * Inicializa o alocador sobre um buffer de memória fornecido pelo chamador.
 * O buffer permanece sob propriedade do chamador e deve sobreviver à arena.
 */
ma_status_t ma_init(ma_arena_t *arena, void *backing_mem, size_t backing_size);

/*
 * Aloca size bytes alinhados a MA_ALIGNMENT.
 * Retorna MA_ERR_OOM se não houver bloco livre suficiente (fail-closed).
 */
ma_status_t ma_alloc(ma_arena_t *arena, size_t size, void **out_ptr);

/*
 * Aloca count * elem_size bytes zerados com proteção fail-closed contra
 * overflow de multiplicação (SIZE_MAX / elem_size).
 */
ma_status_t ma_calloc(ma_arena_t *arena, size_t count, size_t elem_size, void **out_ptr);

/*
 * Libera ponteiro previamente alocado na arena, executando coalescing com
 * blocos livres adjacentes. Rejeita ponteiros fora da arena, ponteiros
 * desalinhados/interiores, double-free e corrupção de cabeçalho/canário.
 */
ma_status_t ma_free(ma_arena_t *arena, void *ptr);

/* Verifica invariantes estruturais de toda a arena e free-list. */
ma_status_t ma_validate(const ma_arena_t *arena);

/* Coleta estatísticas atuais da arena. */
ma_status_t ma_stats(const ma_arena_t *arena, ma_stats_t *out_stats);

/* Retorna descrição legível em pt-BR para o código de status. */
const char *ma_status_str(ma_status_t status);

#endif /* ARKHE_C_LABS_MEMORY_ALLOCATOR_H */
