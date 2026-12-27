#include "shell.h"
#include "test_framework.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int read_file_str(const char *path, char *buf, size_t cap) {
    FILE *fp = fopen(path, "r");
    if (fp == NULL) {
        return -1;
    }
    size_t n = fread(buf, 1, cap - 1, fp);
    buf[n] = '\0';
    fclose(fp);
    return 0;
}

static int test_sh_real_pipeline_and_redirection(void) {
    char tmpl[] = "/tmp/arkhe_sh_test_XXXXXX";
    char *dir = mkdtemp(tmpl);
    TEST_ASSERT(dir != NULL);

    char out1[256];
    char out2[256];
    snprintf(out1, sizeof(out1), "%s/pipe_out.txt", dir);
    snprintf(out2, sizeof(out2), "%s/redir_out.txt", dir);

    char cmd[1024];
    int n = snprintf(cmd, sizeof(cmd), "echo \"arkhe systems\" | tr a-z A-Z > %s", out1);
    TEST_ASSERT(n > 0 && (size_t)n < sizeof(cmd));

    sh_exec_result_t res;
    TEST_ASSERT_EQ_INT(SH_OK, sh_eval_cstr(cmd, &res));
    TEST_ASSERT_EQ_INT(0, res.exit_code);
    TEST_ASSERT(!res.signaled);

    char content[256];
    TEST_ASSERT_EQ_INT(0, read_file_str(out1, content, sizeof(content)));
    TEST_ASSERT(strcmp(content, "ARKHE SYSTEMS\n") == 0);

    /* Testa redirecionamento de entrada '<' e append '>>' */
    snprintf(cmd, sizeof(cmd), "cat < %s > %s", out1, out2);
    TEST_ASSERT_EQ_INT(SH_OK, sh_eval_cstr(cmd, &res));
    TEST_ASSERT_EQ_INT(0, res.exit_code);

    snprintf(cmd, sizeof(cmd), "echo OK >> %s", out2);
    TEST_ASSERT_EQ_INT(SH_OK, sh_eval_cstr(cmd, &res));
    TEST_ASSERT_EQ_INT(0, res.exit_code);

    TEST_ASSERT_EQ_INT(0, read_file_str(out2, content, sizeof(content)));
    TEST_ASSERT(strcmp(content, "ARKHE SYSTEMS\nOK\n") == 0);

    unlink(out1);
    unlink(out2);
    rmdir(dir);
    return 0;
}

static int test_sh_nonexistent_command_propagates_exit_code(void) {
    sh_exec_result_t res;
    TEST_ASSERT_EQ_INT(SH_OK, sh_eval_cstr("__comando_inexistente_arkhe_12345__", &res));
    TEST_ASSERT_EQ_INT(127, res.exit_code);
    return 0;
}

static int test_sh_parser_fail_closed_limits_and_quotes(void) {
    sh_pipeline_t p;

    TEST_ASSERT_EQ_INT(SH_ERR_EMPTY_CMD, sh_parse_line("", 0, &p));
    TEST_ASSERT_EQ_INT(SH_ERR_EMPTY_CMD, sh_parse_line("   \t ", 5, &p));
    TEST_ASSERT_EQ_INT(SH_ERR_UNCLOSED_QUOTE, sh_parse_line("echo \"aberto", 12, &p));
    TEST_ASSERT_EQ_INT(SH_ERR_UNCLOSED_QUOTE, sh_parse_line("echo 'aberto", 12, &p));

    /* Redirecionamentos inválidos ou duplicados */
    TEST_ASSERT_EQ_INT(SH_ERR_INVALID_REDIR, sh_parse_line("cat <", 5, &p));
    TEST_ASSERT_EQ_INT(SH_ERR_INVALID_REDIR, sh_parse_line("echo a >", 8, &p));
    TEST_ASSERT_EQ_INT(SH_ERR_INVALID_REDIR, sh_parse_line("cat < a < b", 11, &p));
    TEST_ASSERT_EQ_INT(SH_ERR_INVALID_REDIR, sh_parse_line("echo a > x > y", 14, &p));
    TEST_ASSERT_EQ_INT(SH_ERR_INVALID_REDIR, sh_parse_line("cat < > out", 11, &p));

    /* Pipeline malformado */
    TEST_ASSERT_EQ_INT(SH_ERR_SYNTAX, sh_parse_line("| ls", 4, &p));
    TEST_ASSERT_EQ_INT(SH_ERR_SYNTAX, sh_parse_line("ls |", 4, &p));
    TEST_ASSERT_EQ_INT(SH_ERR_SYNTAX, sh_parse_line("ls | | wc", 9, &p));

    /* Excesso de argumentos (> SH_MAX_ARGS) */
    char many_args[1024];
    size_t off = 0;
    for (int i = 0; i < SH_MAX_ARGS + 2; i++) {
        int n = snprintf(many_args + off, sizeof(many_args) - off, "a ");
        TEST_ASSERT(n > 0);
        off += (size_t)n;
    }
    TEST_ASSERT_EQ_INT(SH_ERR_TOO_MANY_ARGS, sh_parse_line(many_args, off, &p));

    /* Excesso de estágios (> SH_MAX_STAGES) */
    char many_pipes[512];
    off = 0;
    for (int i = 0; i < SH_MAX_STAGES + 2; i++) {
        int n = snprintf(
            many_pipes + off,
            sizeof(many_pipes) - off,
            i == 0 ? "cat" : " | cat"
        );
        TEST_ASSERT(n > 0);
        off += (size_t)n;
    }
    TEST_ASSERT_EQ_INT(SH_ERR_TOO_MANY_STAGES, sh_parse_line(many_pipes, off, &p));
    return 0;
}

static int test_sh_signal_handler_minimalist(void) {
    TEST_ASSERT_EQ_INT(SH_OK, sh_install_signal_handlers());
    sh_clear_signal();
    TEST_ASSERT_EQ_INT(0, sh_last_signal());
    TEST_ASSERT_EQ_INT(0, raise(SIGINT));
    TEST_ASSERT_EQ_INT(SIGINT, sh_last_signal());
    sh_clear_signal();
    TEST_ASSERT_EQ_INT(0, sh_last_signal());
    TEST_ASSERT(sh_status_str(SH_ERR_UNCLOSED_QUOTE) != NULL);
    return 0;
}

int main(void) {
    RUN_TEST(test_sh_real_pipeline_and_redirection);
    RUN_TEST(test_sh_nonexistent_command_propagates_exit_code);
    RUN_TEST(test_sh_parser_fail_closed_limits_and_quotes);
    RUN_TEST(test_sh_signal_handler_minimalist);
    TEST_SUMMARY();
}
