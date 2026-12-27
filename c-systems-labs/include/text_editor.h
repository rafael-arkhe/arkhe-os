#ifndef ARKHE_C_LABS_TEXT_EDITOR_H
#define ARKHE_C_LABS_TEXT_EDITOR_H

#include <stddef.h>
#include <stdint.h>

/* Limites rígidos fail-closed do editor */
enum {
    TE_HARD_MAX_BYTES = 1024 * 1024,
    TE_HARD_MAX_LINES = 16384,
    TE_MAX_PATH_LEN = 4096
};

/* Enum fechado de códigos de retorno */
typedef enum {
    TE_OK = 0,
    TE_ERR_NULL_ARG,
    TE_ERR_INVALID_ARG,
    TE_ERR_OUT_OF_RANGE,
    TE_ERR_CAPACITY_EXCEEDED,
    TE_ERR_OOM,
    TE_ERR_NOT_FOUND,
    TE_ERR_PATH_TRAVERSAL,
    TE_ERR_PATH_TOO_LONG,
    TE_ERR_IO
} te_status_t;

/*
 * Gap buffer em memória com propriedade explícita do bloco alocado.
 * O chamador inicializa com te_init() e libera obrigatoriamente com te_destroy().
 */
typedef struct {
    char *data;
    size_t capacity;
    size_t gap_start;
    size_t gap_end;
    size_t max_bytes;
    size_t max_lines;
    size_t line_count;
} te_buffer_t;

/* Inicializa o gap buffer com limites explícitos de bytes e linhas. */
te_status_t te_init(te_buffer_t *buf, size_t max_bytes, size_t max_lines);

/* Libera a memória do buffer e zera todos os campos e ponteiros. */
void te_destroy(te_buffer_t *buf);

/* Retorna comprimento lógico em bytes, contagem de linhas e posição do cursor. */
size_t te_length(const te_buffer_t *buf);
size_t te_line_count(const te_buffer_t *buf);
size_t te_cursor(const te_buffer_t *buf);

/* Move o cursor para a posição absoluta pos (0 <= pos <= te_length(buf)). */
te_status_t te_move_cursor(te_buffer_t *buf, size_t pos);

/* Insere len bytes na posição atual do cursor, respeitando max_bytes e max_lines. */
te_status_t te_insert(te_buffer_t *buf, const char *text, size_t len);

/* Remove count bytes a partir da posição atual do cursor. */
te_status_t te_delete(te_buffer_t *buf, size_t count);

/*
 * Obtém a linha de índice 0-based sem incluir o '\n' final.
 * Copia até out_cap - 1 bytes em out_buf, sempre terminando com '\0'.
 * Grava o comprimento da linha em *out_len se não for NULL.
 */
te_status_t te_get_line(
    const te_buffer_t *buf,
    size_t line_index,
    char *out_buf,
    size_t out_cap,
    size_t *out_len
);

/*
 * Busca a primeira ocorrência de needle (comprimento needle_len) a partir de start_pos.
 * Em sucesso, grava a posição encontrada em *out_pos.
 */
te_status_t te_find(
    const te_buffer_t *buf,
    const char *needle,
    size_t needle_len,
    size_t start_pos,
    size_t *out_pos
);

/*
 * Valida caminho relativo confinado: rejeita vazio, bytes nulos embutidos,
 * caminhos absolutos ('/'), barras invertidas e segmentos '..' (path traversal).
 */
te_status_t te_validate_rel_path(const char *rel_path, size_t rel_path_len);

/*
 * Salva o conteúdo do buffer de forma atômica em <base_dir>/<rel_path>:
 * cria arquivo temporário no mesmo diretório, escreve com tratamento de EINTR
 * e escritas parciais, executa fsync, fecha e renomeia atomicamente.
 * Em erro de I/O, preserva errno em *out_errno (se não for NULL).
 */
te_status_t te_save_atomic(
    const te_buffer_t *buf,
    const char *base_dir,
    const char *rel_path,
    int *out_errno
);

/*
 * Carrega arquivo confinado em <base_dir>/<rel_path> substituindo o conteúdo
 * do buffer caso caiba nos limites configurados.
 */
te_status_t te_load_file(
    te_buffer_t *buf,
    const char *base_dir,
    const char *rel_path,
    int *out_errno
);

/* Retorna descrição legível em pt-BR para o código de status. */
const char *te_status_str(te_status_t status);

#endif /* ARKHE_C_LABS_TEXT_EDITOR_H */
