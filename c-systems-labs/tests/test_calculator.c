#include "calculator.h"
#include "test_framework.h"

#include <limits.h>
#include <string.h>

static int test_calc_precedence_and_parens(void) {
    int64_t val = 0;
    TEST_ASSERT_EQ_INT(CALC_OK, calc_eval_cstr("2 + 3 * 4", &val));
    TEST_ASSERT_EQ_INT(14, val);

    TEST_ASSERT_EQ_INT(CALC_OK, calc_eval_cstr("(2 + 3) * 4", &val));
    TEST_ASSERT_EQ_INT(20, val);

    TEST_ASSERT_EQ_INT(CALC_OK, calc_eval_cstr("100 - 20 / 4 + 17 % 5", &val));
    TEST_ASSERT_EQ_INT(97, val);

    TEST_ASSERT_EQ_INT(CALC_OK, calc_eval_cstr("-(-5) + +3 * -(2 + 1)", &val));
    TEST_ASSERT_EQ_INT(-4, val);

    TEST_ASSERT_EQ_INT(CALC_OK, calc_eval_cstr("9223372036854775807", &val));
    TEST_ASSERT_EQ_INT(INT64_MAX, val);

    TEST_ASSERT_EQ_INT(CALC_OK, calc_eval_cstr("-9223372036854775808", &val));
    TEST_ASSERT_EQ_INT(INT64_MIN, val);
    return 0;
}

static int test_calc_tokenizer_tagged_union(void) {
    calc_token_t tokens[16];
    size_t count = 0;
    TEST_ASSERT_EQ_INT(CALC_OK, calc_tokenize("42 + (7)", 8, tokens, 16, &count));
    TEST_ASSERT_EQ_INT(6, count);
    TEST_ASSERT_EQ_INT(CALC_TOK_NUMBER, tokens[0].kind);
    TEST_ASSERT(tokens[0].value.magnitude == 42ULL);
    TEST_ASSERT_EQ_INT(CALC_TOK_PLUS, tokens[1].kind);
    TEST_ASSERT_EQ_INT('+', tokens[1].value.symbol);
    TEST_ASSERT_EQ_INT(CALC_TOK_LPAREN, tokens[2].kind);
    TEST_ASSERT_EQ_INT(CALC_TOK_NUMBER, tokens[3].kind);
    TEST_ASSERT_EQ_INT(CALC_TOK_RPAREN, tokens[4].kind);
    TEST_ASSERT_EQ_INT(CALC_TOK_EOF, tokens[5].kind);
    return 0;
}

static int test_calc_div_and_mod_by_zero_fail_closed(void) {
    int64_t val = 0;
    TEST_ASSERT_EQ_INT(CALC_ERR_DIV_BY_ZERO, calc_eval_cstr("10 / 0", &val));
    TEST_ASSERT_EQ_INT(CALC_ERR_DIV_BY_ZERO, calc_eval_cstr("10 / (5 - 5)", &val));
    TEST_ASSERT_EQ_INT(CALC_ERR_DIV_BY_ZERO, calc_eval_cstr("10 % 0", &val));
    return 0;
}

static int test_calc_overflow_and_underflow_fail_closed(void) {
    int64_t val = 0;
    TEST_ASSERT_EQ_INT(CALC_ERR_OVERFLOW, calc_eval_cstr("9223372036854775807 + 1", &val));
    TEST_ASSERT_EQ_INT(CALC_ERR_OVERFLOW, calc_eval_cstr("-9223372036854775808 - 1", &val));
    TEST_ASSERT_EQ_INT(CALC_ERR_OVERFLOW, calc_eval_cstr("-9223372036854775808 / -1", &val));
    TEST_ASSERT_EQ_INT(CALC_ERR_OVERFLOW, calc_eval_cstr("-9223372036854775808 % -1", &val));
    TEST_ASSERT_EQ_INT(CALC_ERR_OVERFLOW, calc_eval_cstr("-(-9223372036854775808)", &val));
    TEST_ASSERT_EQ_INT(CALC_ERR_OVERFLOW, calc_eval_cstr("9223372036854775808", &val));
    TEST_ASSERT_EQ_INT(CALC_ERR_OVERFLOW, calc_eval_cstr("9223372036854775807 * 2", &val));
    TEST_ASSERT_EQ_INT(CALC_ERR_OVERFLOW, calc_eval_cstr("-3037000500 * -3037000500", &val));
    TEST_ASSERT_EQ_INT(CALC_ERR_OVERFLOW, calc_eval_cstr("3037000500 * -3037000500", &val));
    return 0;
}

static int test_calc_malformed_and_invalid_chars_fail_closed(void) {
    int64_t val = 0;
    TEST_ASSERT_EQ_INT(CALC_ERR_NULL_ARG, calc_eval_cstr(NULL, &val));
    TEST_ASSERT_EQ_INT(CALC_ERR_EMPTY_EXPR, calc_eval_cstr("", &val));
    TEST_ASSERT_EQ_INT(CALC_ERR_EMPTY_EXPR, calc_eval_cstr("   \t\n ", &val));
    TEST_ASSERT_EQ_INT(CALC_ERR_INVALID_CHAR, calc_eval_cstr("1 + a", &val));
    TEST_ASSERT_EQ_INT(CALC_ERR_INVALID_CHAR, calc_eval_cstr("2 ^ 3", &val));
    TEST_ASSERT_EQ_INT(CALC_ERR_SYNTAX, calc_eval_cstr("1 +", &val));
    TEST_ASSERT_EQ_INT(CALC_ERR_SYNTAX, calc_eval_cstr("* 3", &val));
    TEST_ASSERT_EQ_INT(CALC_ERR_SYNTAX, calc_eval_cstr("1 2", &val));
    TEST_ASSERT_EQ_INT(CALC_ERR_UNMATCHED_PAREN, calc_eval_cstr("(1 + 2", &val));
    TEST_ASSERT_EQ_INT(CALC_ERR_UNMATCHED_PAREN, calc_eval_cstr("1 + 2)", &val));
    return 0;
}

static int test_calc_max_depth_and_length_fail_closed(void) {
    char deep[256];
    size_t pos = 0;
    for (int i = 0; i < CALC_MAX_RECURSION_DEPTH + 2; i++) {
        deep[pos++] = '(';
    }
    deep[pos++] = '1';
    for (int i = 0; i < CALC_MAX_RECURSION_DEPTH + 2; i++) {
        deep[pos++] = ')';
    }
    deep[pos] = '\0';

    int64_t val = 0;
    TEST_ASSERT_EQ_INT(CALC_ERR_MAX_DEPTH, calc_eval(deep, pos, &val));

    char huge[CALC_MAX_EXPR_LEN + 8];
    memset(huge, '1', sizeof(huge) - 1);
    huge[sizeof(huge) - 1] = '\0';
    TEST_ASSERT_EQ_INT(CALC_ERR_EXPR_TOO_LONG, calc_eval(huge, CALC_MAX_EXPR_LEN + 1, &val));
    TEST_ASSERT(calc_status_str(CALC_ERR_MAX_DEPTH) != NULL);
    return 0;
}

int main(void) {
    RUN_TEST(test_calc_precedence_and_parens);
    RUN_TEST(test_calc_tokenizer_tagged_union);
    RUN_TEST(test_calc_div_and_mod_by_zero_fail_closed);
    RUN_TEST(test_calc_overflow_and_underflow_fail_closed);
    RUN_TEST(test_calc_malformed_and_invalid_chars_fail_closed);
    RUN_TEST(test_calc_max_depth_and_length_fail_closed);
    TEST_SUMMARY();
}
