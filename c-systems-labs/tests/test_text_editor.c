#include "text_editor.h"
#include "test_framework.h"

#include <dirent.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int test_te_gap_buffer_edit_and_find(void) {
    te_buffer_t buf;
    TEST_ASSERT_EQ_INT(TE_OK, te_init(&buf, 4096, 64));
    TEST_ASSERT_EQ_INT(0, te_length(&buf));
    TEST_ASSERT_EQ_INT(1, te_line_count(&buf));

    const char *l1 = "primeira linha\nsegunda linha\nterceira linha";
    TEST_ASSERT_EQ_INT(TE_OK, te_insert(&buf, l1, strlen(l1)));
    TEST_ASSERT_EQ_INT(3, te_line_count(&buf));

    /* Move cursor para o meio e insere + remove */
    TEST_ASSERT_EQ_INT(TE_OK, te_move_cursor(&buf, 15));
    TEST_ASSERT_EQ_INT(TE_OK, te_insert(&buf, "NOVA ", 5));
    TEST_ASSERT_EQ_INT(TE_OK, te_move_cursor(&buf, 15));
    TEST_ASSERT_EQ_INT(TE_OK, te_delete(&buf, 5));

    char line[128];
    size_t line_len = 0;
    TEST_ASSERT_EQ_INT(TE_OK, te_get_line(&buf, 0, line, sizeof(line), &line_len));
    TEST_ASSERT(strcmp(line, "primeira linha") == 0);
    TEST_ASSERT_EQ_INT(TE_OK, te_get_line(&buf, 1, line, sizeof(line), &line_len));
    TEST_ASSERT(strcmp(line, "segunda linha") == 0);
    TEST_ASSERT_EQ_INT(TE_OK, te_get_line(&buf, 2, line, sizeof(line), &line_len));
    TEST_ASSERT(strcmp(line, "terceira linha") == 0);

    size_t found_pos = 0;
    TEST_ASSERT_EQ_INT(TE_OK, te_find(&buf, "segunda", 7, 0, &found_pos));
    TEST_ASSERT_EQ_INT(15, found_pos);
    TEST_ASSERT_EQ_INT(TE_ERR_NOT_FOUND, te_find(&buf, "inexistente", 11, 0, &found_pos));

    te_destroy(&buf);
    return 0;
}

static int test_te_capacity_limits_fail_closed(void) {
    te_buffer_t buf;
    TEST_ASSERT_EQ_INT(TE_OK, te_init(&buf, 16, 2));

    TEST_ASSERT_EQ_INT(TE_OK, te_insert(&buf, "1234567890", 10));
    TEST_ASSERT_EQ_INT(TE_ERR_CAPACITY_EXCEEDED, te_insert(&buf, "1234567", 7));
    TEST_ASSERT_EQ_INT(10, te_length(&buf));

    /* Limite de linhas: max_lines = 2 permite 1 '\n', rejeita 2 '\n' */
    TEST_ASSERT_EQ_INT(TE_ERR_CAPACITY_EXCEEDED, te_insert(&buf, "\n\n", 2));
    TEST_ASSERT_EQ_INT(TE_OK, te_insert(&buf, "\n", 1));
    TEST_ASSERT_EQ_INT(2, te_line_count(&buf));
    TEST_ASSERT_EQ_INT(TE_ERR_CAPACITY_EXCEEDED, te_insert(&buf, "\n", 1));

    TEST_ASSERT_EQ_INT(TE_ERR_OUT_OF_RANGE, te_move_cursor(&buf, 999));
    TEST_ASSERT_EQ_INT(TE_ERR_OUT_OF_RANGE, te_delete(&buf, 999));
    te_destroy(&buf);
    return 0;
}

static int test_te_path_traversal_fail_closed(void) {
    te_buffer_t buf;
    TEST_ASSERT_EQ_INT(TE_OK, te_init(&buf, 256, 16));
    TEST_ASSERT_EQ_INT(TE_OK, te_insert(&buf, "dados", 5));

    int io_err = 0;
    TEST_ASSERT_EQ_INT(TE_ERR_PATH_TRAVERSAL, te_save_atomic(&buf, "/tmp", "../escape.txt", &io_err));
    TEST_ASSERT_EQ_INT(TE_ERR_PATH_TRAVERSAL, te_save_atomic(&buf, "/tmp", "a/../b.txt", &io_err));
    TEST_ASSERT_EQ_INT(TE_ERR_PATH_TRAVERSAL, te_save_atomic(&buf, "/tmp", "..", &io_err));
    TEST_ASSERT_EQ_INT(TE_ERR_PATH_TRAVERSAL, te_save_atomic(&buf, "/tmp", "/etc/passwd", &io_err));
    TEST_ASSERT_EQ_INT(TE_ERR_PATH_TRAVERSAL, te_save_atomic(&buf, "/tmp", "sub\\file.txt", &io_err));

    /* Validação explícita de byte nulo embutido */
    const char nul_path[7] = {'a', 'b', 'c', '\0', 'd', 'e', 'f'};
    TEST_ASSERT_EQ_INT(TE_ERR_PATH_TRAVERSAL, te_validate_rel_path(nul_path, sizeof(nul_path)));

    te_destroy(&buf);
    return 0;
}

static int test_te_atomic_save_load_and_errno(void) {
    char tmpl[] = "/tmp/arkhe_te_test_XXXXXX";
    char *dir = mkdtemp(tmpl);
    TEST_ASSERT(dir != NULL);

    te_buffer_t buf;
    TEST_ASSERT_EQ_INT(TE_OK, te_init(&buf, 4096, 64));
    const char *content = "linha 1\nlinha 2 com gap\n";
    TEST_ASSERT_EQ_INT(TE_OK, te_insert(&buf, content, strlen(content)));
    /* Move cursor para o meio para garantir que as duas metades do gap são salvas */
    TEST_ASSERT_EQ_INT(TE_OK, te_move_cursor(&buf, 8));

    int io_err = 0;
    TEST_ASSERT_EQ_INT(TE_OK, te_save_atomic(&buf, dir, "doc.txt", &io_err));
    TEST_ASSERT_EQ_INT(0, io_err);

    /* Verifica que não restaram arquivos temporários .te_tmp_* no diretório */
    DIR *d = opendir(dir);
    TEST_ASSERT(d != NULL);
    int tmp_leftovers = 0;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        if (strncmp(ent->d_name, ".te_tmp_", 8) == 0) {
            tmp_leftovers++;
        }
    }
    closedir(d);
    TEST_ASSERT_EQ_INT(0, tmp_leftovers);

    /* Carrega em um segundo buffer e verifica conteúdo idêntico */
    te_buffer_t loaded;
    TEST_ASSERT_EQ_INT(TE_OK, te_init(&loaded, 4096, 64));
    TEST_ASSERT_EQ_INT(TE_OK, te_load_file(&loaded, dir, "doc.txt", &io_err));
    TEST_ASSERT_EQ_INT(strlen(content), te_length(&loaded));

    char line[64];
    TEST_ASSERT_EQ_INT(TE_OK, te_get_line(&loaded, 0, line, sizeof(line), NULL));
    TEST_ASSERT(strcmp(line, "linha 1") == 0);
    TEST_ASSERT_EQ_INT(TE_OK, te_get_line(&loaded, 1, line, sizeof(line), NULL));
    TEST_ASSERT(strcmp(line, "linha 2 com gap") == 0);

    /* Erro de errno em diretório inexistente */
    io_err = 0;
    TEST_ASSERT_EQ_INT(
        TE_ERR_IO, te_save_atomic(&buf, "/tmp/arkhe_dir_que_nao_existe_99999", "x.txt", &io_err)
    );
    TEST_ASSERT_EQ_INT(ENOENT, io_err);

    /* Erro de errno ao abrir arquivo inexistente */
    io_err = 0;
    TEST_ASSERT_EQ_INT(TE_ERR_IO, te_load_file(&loaded, dir, "nao_existe.txt", &io_err));
    TEST_ASSERT_EQ_INT(ENOENT, io_err);

    /* Limpeza */
    char full[256];
    snprintf(full, sizeof(full), "%s/doc.txt", dir);
    unlink(full);
    rmdir(dir);

    te_destroy(&loaded);
    te_destroy(&buf);
    TEST_ASSERT(te_status_str(TE_ERR_PATH_TRAVERSAL) != NULL);
    return 0;
}

int main(void) {
    RUN_TEST(test_te_gap_buffer_edit_and_find);
    RUN_TEST(test_te_capacity_limits_fail_closed);
    RUN_TEST(test_te_path_traversal_fail_closed);
    RUN_TEST(test_te_atomic_save_load_and_errno);
    TEST_SUMMARY();
}
