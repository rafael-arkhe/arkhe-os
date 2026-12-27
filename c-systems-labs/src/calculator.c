#include "calculator.h"

#include <limits.h>
#include <stdbool.h>
#include <string.h>

typedef struct {
    const calc_token_t *tokens;
    size_t count;
    size_t pos;
    size_t depth;
} calc_parser_t;

static bool is_ascii_space(char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f';
}

static bool is_ascii_digit(char c) {
    return c >= '0' && c <= '9';
}

static calc_status_t checked_add_i64(int64_t a, int64_t b, int64_t *out) {
    if ((b > 0 && a > INT64_MAX - b) || (b < 0 && a < INT64_MIN - b)) {
        return CALC_ERR_OVERFLOW;
    }
    *out = a + b;
    return CALC_OK;
}

static calc_status_t checked_sub_i64(int64_t a, int64_t b, int64_t *out) {
    if ((b < 0 && a > INT64_MAX + b) || (b > 0 && a < INT64_MIN + b)) {
        return CALC_ERR_OVERFLOW;
    }
    *out = a - b;
    return CALC_OK;
}

static calc_status_t checked_mul_i64(int64_t a, int64_t b, int64_t *out) {
    if (a == 0 || b == 0) {
        *out = 0;
        return CALC_OK;
    }
    if (a > 0) {
        if (b > 0) {
            if (a > INT64_MAX / b) {
                return CALC_ERR_OVERFLOW;
            }
        } else {
            if (b < INT64_MIN / a) {
                return CALC_ERR_OVERFLOW;
            }
        }
    } else {
        if (b > 0) {
            if (a < INT64_MIN / b) {
                return CALC_ERR_OVERFLOW;
            }
        } else {
            /* Ambos negativos: resultado positivo <= INT64_MAX */
            if (a == INT64_MIN || b == INT64_MIN || (-a) > INT64_MAX / (-b)) {
                return CALC_ERR_OVERFLOW;
            }
        }
    }
    *out = a * b;
    return CALC_OK;
}

static calc_status_t checked_div_i64(int64_t a, int64_t b, int64_t *out) {
    if (b == 0) {
        return CALC_ERR_DIV_BY_ZERO;
    }
    if (a == INT64_MIN && b == -1) {
        return CALC_ERR_OVERFLOW;
    }
    *out = a / b;
    return CALC_OK;
}

static calc_status_t checked_mod_i64(int64_t a, int64_t b, int64_t *out) {
    if (b == 0) {
        return CALC_ERR_DIV_BY_ZERO;
    }
    if (a == INT64_MIN && b == -1) {
        return CALC_ERR_OVERFLOW;
    }
    *out = a % b;
    return CALC_OK;
}

static calc_status_t checked_neg_i64(int64_t a, int64_t *out) {
    if (a == INT64_MIN) {
        return CALC_ERR_OVERFLOW;
    }
    *out = -a;
    return CALC_OK;
}

calc_status_t calc_tokenize(
    const char *expr,
    size_t expr_len,
    calc_token_t *out_tokens,
    size_t out_cap,
    size_t *out_count
) {
    if (expr == NULL || out_tokens == NULL || out_count == NULL) {
        return CALC_ERR_NULL_ARG;
    }
    if (expr_len == 0) {
        return CALC_ERR_EMPTY_EXPR;
    }
    if (expr_len > (size_t)CALC_MAX_EXPR_LEN) {
        return CALC_ERR_EXPR_TOO_LONG;
    }
    if (out_cap == 0) {
        return CALC_ERR_TOO_MANY_TOKENS;
    }

    size_t i = 0;
    size_t count = 0;
    const uint64_t max_neg_mag = ((uint64_t)INT64_MAX) + 1ULL;

    while (i < expr_len) {
        char c = expr[i];
        if (c == '\0') {
            return CALC_ERR_INVALID_CHAR;
        }
        if (is_ascii_space(c)) {
            i++;
            continue;
        }

        if (count + 1 >= out_cap || count + 1 >= (size_t)CALC_MAX_TOKENS) {
            return CALC_ERR_TOO_MANY_TOKENS;
        }

        if (is_ascii_digit(c)) {
            size_t start = i;
            uint64_t acc = 0;
            while (i < expr_len && is_ascii_digit(expr[i])) {
                uint64_t digit = (uint64_t)(expr[i] - '0');
                if (acc > (max_neg_mag - digit) / 10ULL) {
                    return CALC_ERR_OVERFLOW;
                }
                acc = acc * 10ULL + digit;
                i++;
            }
            out_tokens[count].kind = CALC_TOK_NUMBER;
            out_tokens[count].offset = start;
            out_tokens[count].value.magnitude = acc;
            count++;
            continue;
        }

        calc_token_kind_t kind;
        switch (c) {
            case '+': kind = CALC_TOK_PLUS; break;
            case '-': kind = CALC_TOK_MINUS; break;
            case '*': kind = CALC_TOK_STAR; break;
            case '/': kind = CALC_TOK_SLASH; break;
            case '%': kind = CALC_TOK_PERCENT; break;
            case '(': kind = CALC_TOK_LPAREN; break;
            case ')': kind = CALC_TOK_RPAREN; break;
            default:
                return CALC_ERR_INVALID_CHAR;
        }

        out_tokens[count].kind = kind;
        out_tokens[count].offset = i;
        out_tokens[count].value.symbol = c;
        count++;
        i++;
    }

    if (count == 0) {
        return CALC_ERR_EMPTY_EXPR;
    }

    out_tokens[count].kind = CALC_TOK_EOF;
    out_tokens[count].offset = expr_len;
    out_tokens[count].value.symbol = '\0';
    count++;

    *out_count = count;
    return CALC_OK;
}

static const calc_token_t *peek_token(const calc_parser_t *p) {
    return &p->tokens[p->pos];
}

static calc_status_t parse_expr(calc_parser_t *p, int64_t *out);

static calc_status_t parse_primary(calc_parser_t *p, int64_t *out) {
    const calc_token_t *tok = peek_token(p);

    if (tok->kind == CALC_TOK_NUMBER) {
        uint64_t mag = tok->value.magnitude;
        if (mag > (uint64_t)INT64_MAX) {
            return CALC_ERR_OVERFLOW;
        }
        p->pos++;
        *out = (int64_t)mag;
        return CALC_OK;
    }

    if (tok->kind == CALC_TOK_LPAREN) {
        if (p->depth >= (size_t)CALC_MAX_RECURSION_DEPTH) {
            return CALC_ERR_MAX_DEPTH;
        }
        p->pos++;
        p->depth++;
        calc_status_t st = parse_expr(p, out);
        p->depth--;
        if (st != CALC_OK) {
            return st;
        }
        if (peek_token(p)->kind != CALC_TOK_RPAREN) {
            return CALC_ERR_UNMATCHED_PAREN;
        }
        p->pos++;
        return CALC_OK;
    }

    return CALC_ERR_SYNTAX;
}

static calc_status_t parse_unary(calc_parser_t *p, int64_t *out) {
    const calc_token_t *tok = peek_token(p);

    if (tok->kind == CALC_TOK_PLUS) {
        if (p->depth >= (size_t)CALC_MAX_RECURSION_DEPTH) {
            return CALC_ERR_MAX_DEPTH;
        }
        p->pos++;
        p->depth++;
        calc_status_t st = parse_unary(p, out);
        p->depth--;
        return st;
    }

    if (tok->kind == CALC_TOK_MINUS) {
        if (p->depth >= (size_t)CALC_MAX_RECURSION_DEPTH) {
            return CALC_ERR_MAX_DEPTH;
        }
        p->pos++;
        /* Caso especial seguro para literal -9223372036854775808 (INT64_MIN) */
        const calc_token_t *next = peek_token(p);
        if (next->kind == CALC_TOK_NUMBER &&
            next->value.magnitude == ((uint64_t)INT64_MAX) + 1ULL) {
            p->pos++;
            *out = INT64_MIN;
            return CALC_OK;
        }
        int64_t val = 0;
        p->depth++;
        calc_status_t st = parse_unary(p, &val);
        p->depth--;
        if (st != CALC_OK) {
            return st;
        }
        return checked_neg_i64(val, out);
    }

    return parse_primary(p, out);
}

static calc_status_t parse_term(calc_parser_t *p, int64_t *out) {
    int64_t lhs = 0;
    calc_status_t st = parse_unary(p, &lhs);
    if (st != CALC_OK) {
        return st;
    }

    for (;;) {
        calc_token_kind_t kind = peek_token(p)->kind;
        if (kind != CALC_TOK_STAR && kind != CALC_TOK_SLASH && kind != CALC_TOK_PERCENT) {
            break;
        }
        p->pos++;
        int64_t rhs = 0;
        st = parse_unary(p, &rhs);
        if (st != CALC_OK) {
            return st;
        }
        if (kind == CALC_TOK_STAR) {
            st = checked_mul_i64(lhs, rhs, &lhs);
        } else if (kind == CALC_TOK_SLASH) {
            st = checked_div_i64(lhs, rhs, &lhs);
        } else {
            st = checked_mod_i64(lhs, rhs, &lhs);
        }
        if (st != CALC_OK) {
            return st;
        }
    }

    *out = lhs;
    return CALC_OK;
}

static calc_status_t parse_expr(calc_parser_t *p, int64_t *out) {
    int64_t lhs = 0;
    calc_status_t st = parse_term(p, &lhs);
    if (st != CALC_OK) {
        return st;
    }

    for (;;) {
        calc_token_kind_t kind = peek_token(p)->kind;
        if (kind != CALC_TOK_PLUS && kind != CALC_TOK_MINUS) {
            break;
        }
        p->pos++;
        int64_t rhs = 0;
        st = parse_term(p, &rhs);
        if (st != CALC_OK) {
            return st;
        }
        if (kind == CALC_TOK_PLUS) {
            st = checked_add_i64(lhs, rhs, &lhs);
        } else {
            st = checked_sub_i64(lhs, rhs, &lhs);
        }
        if (st != CALC_OK) {
            return st;
        }
    }

    *out = lhs;
    return CALC_OK;
}

calc_status_t calc_eval(const char *expr, size_t expr_len, int64_t *out_value) {
    if (expr == NULL || out_value == NULL) {
        return CALC_ERR_NULL_ARG;
    }

    calc_token_t tokens[CALC_MAX_TOKENS];
    size_t token_count = 0;
    calc_status_t st = calc_tokenize(expr, expr_len, tokens, CALC_MAX_TOKENS, &token_count);
    if (st != CALC_OK) {
        return st;
    }

    calc_parser_t parser;
    parser.tokens = tokens;
    parser.count = token_count;
    parser.pos = 0;
    parser.depth = 0;

    int64_t result = 0;
    st = parse_expr(&parser, &result);
    if (st != CALC_OK) {
        return st;
    }

    if (peek_token(&parser)->kind != CALC_TOK_EOF) {
        if (peek_token(&parser)->kind == CALC_TOK_RPAREN) {
            return CALC_ERR_UNMATCHED_PAREN;
        }
        return CALC_ERR_SYNTAX;
    }

    *out_value = result;
    return CALC_OK;
}

calc_status_t calc_eval_cstr(const char *expr, int64_t *out_value) {
    if (expr == NULL || out_value == NULL) {
        return CALC_ERR_NULL_ARG;
    }
    return calc_eval(expr, strlen(expr), out_value);
}

const char *calc_status_str(calc_status_t status) {
    switch (status) {
        case CALC_OK: return "ok";
        case CALC_ERR_NULL_ARG: return "argumento nulo";
        case CALC_ERR_EMPTY_EXPR: return "expressão vazia";
        case CALC_ERR_EXPR_TOO_LONG: return "expressão excede o tamanho máximo";
        case CALC_ERR_TOO_MANY_TOKENS: return "número máximo de tokens excedido";
        case CALC_ERR_MAX_DEPTH: return "profundidade máxima de recursão excedida";
        case CALC_ERR_INVALID_CHAR: return "caractere inválido na expressão";
        case CALC_ERR_SYNTAX: return "erro de sintaxe";
        case CALC_ERR_UNMATCHED_PAREN: return "parêntese sem correspondência";
        case CALC_ERR_DIV_BY_ZERO: return "divisão ou módulo por zero";
        case CALC_ERR_OVERFLOW: return "overflow ou underflow em inteiro de 64 bits";
    }
    return "erro desconhecido";
}
