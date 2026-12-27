#include "memory_allocator.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define MA_MAGIC_ALLOC UINT64_C(0xA7C4E10CA7EDBEEF)
#define MA_MAGIC_FREE  UINT64_C(0xF7EEB10CF7EEB10C)
#define MA_CANARY_SEED UINT64_C(0x9E3779B97F4A7C15)

struct ma_block {
    uint64_t magic;
    size_t size;
    struct ma_block *prev_phys;
    struct ma_block *next_phys;
    struct ma_block *prev_free;
    struct ma_block *next_free;
    uint64_t is_free;
    uint64_t canary;
};

_Static_assert(MA_ALIGNMENT >= _Alignof(max_align_t), "MA_ALIGNMENT deve cobrir max_align_t");
_Static_assert((sizeof(ma_block_t) % MA_ALIGNMENT) == 0, "Header deve ser múltiplo de MA_ALIGNMENT");

static uint64_t compute_canary(const ma_arena_t *arena, const ma_block_t *blk) {
    uint64_t addr = (uint64_t)(uintptr_t)blk;
    return arena->canary_seed ^ addr ^ ((uint64_t)blk->size * UINT64_C(0xBF58476D1CE4E5B9));
}

static size_t align_up(size_t val, size_t align) {
    size_t mask = align - 1;
    if (val > SIZE_MAX - mask) {
        return 0; /* indica overflow */
    }
    return (val + mask) & ~mask;
}

static uint8_t *block_payload(ma_block_t *blk) {
    return ((uint8_t *)blk) + sizeof(ma_block_t);
}

static void free_list_insert(ma_arena_t *arena, ma_block_t *blk) {
    blk->prev_free = NULL;
    blk->next_free = arena->free_head;
    if (arena->free_head != NULL) {
        arena->free_head->prev_free = blk;
    }
    arena->free_head = blk;
}

static void free_list_remove(ma_arena_t *arena, ma_block_t *blk) {
    if (blk->prev_free != NULL) {
        blk->prev_free->next_free = blk->next_free;
    } else if (arena->free_head == blk) {
        arena->free_head = blk->next_free;
    }
    if (blk->next_free != NULL) {
        blk->next_free->prev_free = blk->prev_free;
    }
    blk->prev_free = NULL;
    blk->next_free = NULL;
}

static ma_status_t check_block_integrity(const ma_arena_t *arena, const ma_block_t *blk) {
    uint64_t expected_canary = compute_canary(arena, blk);
    if (blk->canary != expected_canary) {
        return MA_ERR_CORRUPTION;
    }
    if (blk->is_free == 1) {
        if (blk->magic != MA_MAGIC_FREE) {
            return MA_ERR_CORRUPTION;
        }
    } else if (blk->is_free == 0) {
        if (blk->magic != MA_MAGIC_ALLOC) {
            return MA_ERR_CORRUPTION;
        }
    } else {
        return MA_ERR_CORRUPTION;
    }
    return MA_OK;
}

ma_status_t ma_init(ma_arena_t *arena, void *backing_mem, size_t backing_size) {
    if (arena == NULL || backing_mem == NULL) {
        return MA_ERR_NULL_ARG;
    }

    uintptr_t raw_addr = (uintptr_t)backing_mem;
    uintptr_t aligned_addr = (raw_addr + (uintptr_t)(MA_ALIGNMENT - 1)) &
                             ~(uintptr_t)(MA_ALIGNMENT - 1);
    size_t pad = (size_t)(aligned_addr - raw_addr);

    if (backing_size <= pad) {
        return MA_ERR_ARENA_TOO_SMALL;
    }
    size_t usable = (backing_size - pad) & ~(size_t)(MA_ALIGNMENT - 1);
    if (usable < sizeof(ma_block_t) + MA_ALIGNMENT) {
        return MA_ERR_ARENA_TOO_SMALL;
    }

    arena->base = (uint8_t *)aligned_addr;
    arena->total_size = usable;
    arena->canary_seed = MA_CANARY_SEED ^ (uint64_t)aligned_addr;

    ma_block_t *first = (ma_block_t *)(void *)arena->base;
    first->magic = MA_MAGIC_FREE;
    first->size = usable - sizeof(ma_block_t);
    first->prev_phys = NULL;
    first->next_phys = NULL;
    first->prev_free = NULL;
    first->next_free = NULL;
    first->is_free = 1;
    first->canary = compute_canary(arena, first);

    arena->phys_head = first;
    arena->free_head = first;
    return MA_OK;
}

ma_status_t ma_alloc(ma_arena_t *arena, size_t size, void **out_ptr) {
    if (arena == NULL || out_ptr == NULL || arena->base == NULL) {
        return MA_ERR_NULL_ARG;
    }
    *out_ptr = NULL;
    if (size == 0) {
        return MA_ERR_INVALID_SIZE;
    }

    size_t aligned_size = align_up(size, MA_ALIGNMENT);
    if (aligned_size == 0) {
        return MA_ERR_OVERFLOW;
    }

    ma_block_t *cur = arena->free_head;
    while (cur != NULL) {
        ma_status_t chk = check_block_integrity(arena, cur);
        if (chk != MA_OK || cur->is_free != 1) {
            return MA_ERR_CORRUPTION;
        }
        if (cur->size >= aligned_size) {
            break;
        }
        cur = cur->next_free;
    }

    if (cur == NULL) {
        return MA_ERR_OOM;
    }

    free_list_remove(arena, cur);

    /* Splitting se sobrar espaço para novo cabeçalho + pelo menos MA_ALIGNMENT bytes */
    if (cur->size >= aligned_size + sizeof(ma_block_t) + MA_ALIGNMENT) {
        uint8_t *split_addr = block_payload(cur) + aligned_size;
        ma_block_t *rem = (ma_block_t *)(void *)split_addr;
        rem->magic = MA_MAGIC_FREE;
        rem->size = cur->size - aligned_size - sizeof(ma_block_t);
        rem->prev_phys = cur;
        rem->next_phys = cur->next_phys;
        rem->prev_free = NULL;
        rem->next_free = NULL;
        rem->is_free = 1;
        rem->canary = compute_canary(arena, rem);

        if (cur->next_phys != NULL) {
            cur->next_phys->prev_phys = rem;
        }
        cur->next_phys = rem;
        cur->size = aligned_size;
        free_list_insert(arena, rem);
    }

    cur->is_free = 0;
    cur->magic = MA_MAGIC_ALLOC;
    cur->canary = compute_canary(arena, cur);

    *out_ptr = block_payload(cur);
    return MA_OK;
}

ma_status_t ma_calloc(ma_arena_t *arena, size_t count, size_t elem_size, void **out_ptr) {
    if (arena == NULL || out_ptr == NULL) {
        return MA_ERR_NULL_ARG;
    }
    *out_ptr = NULL;
    if (count == 0 || elem_size == 0) {
        return MA_ERR_INVALID_SIZE;
    }
    if (count > SIZE_MAX / elem_size) {
        return MA_ERR_OVERFLOW;
    }

    size_t total = count * elem_size;
    void *ptr = NULL;
    ma_status_t st = ma_alloc(arena, total, &ptr);
    if (st != MA_OK) {
        return st;
    }
    memset(ptr, 0, total);
    *out_ptr = ptr;
    return MA_OK;
}

ma_status_t ma_free(ma_arena_t *arena, void *ptr) {
    if (arena == NULL || arena->base == NULL) {
        return MA_ERR_NULL_ARG;
    }
    if (ptr == NULL) {
        return MA_ERR_INVALID_PTR;
    }

    uintptr_t p = (uintptr_t)ptr;
    uintptr_t start = (uintptr_t)arena->base;
    uintptr_t end = start + arena->total_size;
    if (p < start + sizeof(ma_block_t) || p >= end) {
        return MA_ERR_INVALID_PTR;
    }
    if ((p % MA_ALIGNMENT) != 0) {
        return MA_ERR_INVALID_PTR;
    }

    /* Percorre cadeia física para garantir que ptr é exatamente um bloco válido */
    ma_block_t *target = NULL;
    for (ma_block_t *cur = arena->phys_head; cur != NULL; cur = cur->next_phys) {
        ma_status_t chk = check_block_integrity(arena, cur);
        if (chk != MA_OK) {
            return MA_ERR_CORRUPTION;
        }
        if ((void *)block_payload(cur) == ptr) {
            target = cur;
            break;
        }
    }

    if (target == NULL) {
        return MA_ERR_INVALID_PTR;
    }

    if (target->is_free == 1 || target->magic == MA_MAGIC_FREE) {
        return MA_ERR_DOUBLE_FREE;
    }

    target->is_free = 1;
    target->magic = MA_MAGIC_FREE;
    target->canary = compute_canary(arena, target);

    /* Coalescing com o próximo bloco físico, se livre */
    ma_block_t *next = target->next_phys;
    if (next != NULL) {
        ma_status_t chk = check_block_integrity(arena, next);
        if (chk != MA_OK) {
            return MA_ERR_CORRUPTION;
        }
        if (next->is_free == 1) {
            free_list_remove(arena, next);
            target->size += sizeof(ma_block_t) + next->size;
            target->next_phys = next->next_phys;
            if (next->next_phys != NULL) {
                next->next_phys->prev_phys = target;
            }
            target->canary = compute_canary(arena, target);
        }
    }

    /* Coalescing com o bloco físico anterior, se livre */
    ma_block_t *prev = target->prev_phys;
    if (prev != NULL) {
        ma_status_t chk = check_block_integrity(arena, prev);
        if (chk != MA_OK) {
            return MA_ERR_CORRUPTION;
        }
        if (prev->is_free == 1) {
            prev->size += sizeof(ma_block_t) + target->size;
            prev->next_phys = target->next_phys;
            if (target->next_phys != NULL) {
                target->next_phys->prev_phys = prev;
            }
            prev->canary = compute_canary(arena, prev);
            return MA_OK; /* prev já está na free-list */
        }
    }

    free_list_insert(arena, target);
    return MA_OK;
}

ma_status_t ma_validate(const ma_arena_t *arena) {
    if (arena == NULL || arena->base == NULL || arena->phys_head == NULL) {
        return MA_ERR_NULL_ARG;
    }

    size_t accounted = 0;
    size_t phys_free_count = 0;
    const ma_block_t *prev = NULL;

    for (const ma_block_t *cur = arena->phys_head; cur != NULL; cur = cur->next_phys) {
        ma_status_t chk = check_block_integrity(arena, cur);
        if (chk != MA_OK) {
            return chk;
        }
        if (cur->prev_phys != prev) {
            return MA_ERR_CORRUPTION;
        }
        if ((cur->size % MA_ALIGNMENT) != 0) {
            return MA_ERR_CORRUPTION;
        }
        if (cur->is_free == 1) {
            phys_free_count++;
            if (prev != NULL && prev->is_free == 1) {
                return MA_ERR_CORRUPTION; /* coalescing deveria ter fundido */
            }
        }
        accounted += sizeof(ma_block_t) + cur->size;
        prev = cur;
    }

    if (accounted != arena->total_size) {
        return MA_ERR_CORRUPTION;
    }

    size_t list_free_count = 0;
    for (const ma_block_t *f = arena->free_head; f != NULL; f = f->next_free) {
        ma_status_t chk = check_block_integrity(arena, f);
        if (chk != MA_OK || f->is_free != 1) {
            return MA_ERR_CORRUPTION;
        }
        list_free_count++;
        if (list_free_count > phys_free_count) {
            return MA_ERR_CORRUPTION;
        }
    }

    if (list_free_count != phys_free_count) {
        return MA_ERR_CORRUPTION;
    }

    return MA_OK;
}

ma_status_t ma_stats(const ma_arena_t *arena, ma_stats_t *out_stats) {
    if (arena == NULL || out_stats == NULL || arena->base == NULL) {
        return MA_ERR_NULL_ARG;
    }

    memset(out_stats, 0, sizeof(*out_stats));
    out_stats->total_bytes = arena->total_size;

    for (const ma_block_t *cur = arena->phys_head; cur != NULL; cur = cur->next_phys) {
        ma_status_t chk = check_block_integrity(arena, cur);
        if (chk != MA_OK) {
            return chk;
        }
        out_stats->total_blocks++;
        if (cur->is_free == 1) {
            out_stats->free_blocks++;
            out_stats->free_payload_bytes += cur->size;
            if (cur->size > out_stats->largest_free_block) {
                out_stats->largest_free_block = cur->size;
            }
        } else {
            out_stats->used_payload_bytes += cur->size;
        }
    }

    return MA_OK;
}

const char *ma_status_str(ma_status_t status) {
    switch (status) {
        case MA_OK: return "ok";
        case MA_ERR_NULL_ARG: return "argumento nulo";
        case MA_ERR_INVALID_SIZE: return "tamanho de alocação inválido";
        case MA_ERR_ARENA_TOO_SMALL: return "arena insuficiente para cabeçalho e alinhamento";
        case MA_ERR_OVERFLOW: return "overflow de tamanho ou multiplicação";
        case MA_ERR_OOM: return "arena sem memória disponível (OOM)";
        case MA_ERR_INVALID_PTR: return "ponteiro inválido ou fora da arena";
        case MA_ERR_DOUBLE_FREE: return "double-free detectado";
        case MA_ERR_CORRUPTION: return "corrupção de cabeçalho ou canário detectada";
    }
    return "erro desconhecido";
}
