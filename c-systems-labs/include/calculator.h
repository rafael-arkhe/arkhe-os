#ifndef ARKHE_C_LABS_CALCULATOR_H
#define ARKHE_C_LABS_CALCULATOR_H

#include <stddef.h>
#include <stdint.h>

/* Limites explícitos fail-closed do lexer e parser */
enum {
    CALC_MAX_EXPR_LEN = 4096,
    CALC_MAX_TOKENS = 1024,
    CALC_MAX_RECURSION_DEPTH = 64
};

/* Enum fechado de códigos de retorno */
typedef enum {
    CALC_OK = 0,
    CALC_ERR_NULL_ARG,
    CALC_ERR_EMPTY_EXPR,
    CALC_ERR_EXPR_TOO_LONG,
    CALC_ERR_TOO_MANY_TOKENS,
    CALC_ERR_MAX_DEPTH,
    CALC_ERR_INVALID_CHAR,
    CALC_ERR_SYNTAX,
    CALC_ERR_UNMATCHED_PAREN,
    CALC_ERR_DIV_BY_ZERO,
    CALC_ERR_OVERFLOW
} calc_status_t;

/* Tipo de token para tagged union do lexer */
typedef enum {
    CALC_TOK_EOF = 0,
    CALC_TOK_NUMBER,
    CALC_TOK_PLUS,
    CALC_TOK_MINUS,
    CALC_TOK_STAR,
    CALC_TOK_SLASH,
    CALC_TOK_PERCENT,
    CALC_TOK_LPAREN,
    CALC_TOK_RPAREN
} calc_token_kind_t;

/* Tagged union representando um token léxico */
typedef struct {
    calc_token_kind_t kind;
    size_t offset;
    union {
        uint64_t magnitude;
        char symbol;
    } value;
} calc_token_t;

/*
 * Tokeniza uma expressão aritmética com tamanho explícito.
 * Preenche out_tokens até out_cap e grava o número de tokens em *out_count.
 * Sempre inclui CALC_TOK_EOF ao final em caso de sucesso.
 */
calc_status_t calc_tokenize(
    const char *expr,
    size_t expr_len,
    calc_token_t *out_tokens,
    size_t out_cap,
    size_t *out_count
);

/*
 * Avalia uma expressão aritmética inteira de 64 bits (int64_t) com
 * precedência padrão (+, -, *, /, %, unários + e -, parênteses).
 * Em erro, retorna código diferente de CALC_OK e não produz UB.
 */
calc_status_t calc_eval(const char *expr, size_t expr_len, int64_t *out_value);

/*
 * Conveniência para string terminada em '\0'.
 */
calc_status_t calc_eval_cstr(const char *expr, int64_t *out_value);

/*
 * Retorna descrição legível em pt-BR para o código de status.
 */
const char *calc_status_str(calc_status_t status);

#endif /* ARKHE_C_LABS_CALCULATOR_H */
