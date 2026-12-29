/*
 * Contrato da Interface de Linha de Comando (CLI) — arkhe_hog_cli
 * ===============================================================
 *
 * Driver CLI separado do núcleo puro (arkhe_hog_perceptron.h / .c) responsável
 * exclusivamente por E/S de arquivos IDX (MNIST) e modelos binários (.ahog).
 *
 * Subcomandos determinísticos:
 *   1. train --images <idx3> --labels <idx1> --out <model.ahog>
 *            [--epochs <N>] [--min-margin <M>]
 *      - Lê cabeçalhos big-endian IDX3 (0x00000803, N x 28 x 28) e IDX1
 *        (0x00000801, N rótulos em [0, 9]), rejeitando N == 0, dimensões != 28x28,
 *        divergência N_images != N_labels, EOF truncado ou bytes excedentes.
 *      - Treina o perceptron inteiro por N épocas (padrão 1, N >= 1), tirando
 *        1 snapshot por época, finaliza o modelo e grava exatamente
 *        ARKHE_HOG_SERIALIZED_SIZE bytes em --out.
 *      - Imprime em stdout: status=OK samples=<N> epochs=<E> model_sha256=<64 hex>
 *
 *   2. verify --model <model.ahog>
 *      - Lê exatamente ARKHE_HOG_SERIALIZED_SIZE bytes (sem truncamento ou bytes
 *        excedentes), valida cabeçalho, versão, dimensões, samples > 0 e
 *        integridade model_sha256 em tempo constante.
 *      - Imprime em stdout: status=OK samples=<N> model_sha256=<64 hex>
 *
 *   3. classify --model <model.ahog> --images <idx3>
 *               [--index <I>] [--min-margin <M>]
 *      - Valida o modelo e o arquivo IDX3 de imagens, seleciona a imagem no
 *        índice I (padrão 0, exigindo 0 <= I < N) e aplica o portão fail-closed
 *        com limiar --min-margin (padrão 1, exigindo M >= 0).
 *      - Imprime decisão estruturada em stdout:
 *          predicted_digit=<d> runner_up_digit=<r> top_score=<s>
 *          runner_up_score=<rs> margin=<m>
 *          gate_state=<NOMINAL|OFF_NOMINAL_DEFER|FAULT_CLOSED>
 *          model_sha256=<64 hex>
 *
 * Códigos de saída fail-closed:
 *   0 - Execução nominal (ARKHE_PERC_OK / NOMINAL).
 *   2 - Deferimento fail-closed por margem insuficiente
 *       (ARKHE_PERC_DEFER_LOW_MARGIN / OFF_NOMINAL_DEFER).
 *   1 - Erro fail-closed (argumentos inválidos, erro de E/S, IDX inválido ou
 *       truncado, modelo adulterado / divergência SHA-256, FAULT_CLOSED).
 */

#include "arkhe_hog_perceptron.h"
#include "test_framework.h"

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef ARKHE_HOG_CLI_BIN
#define ARKHE_HOG_CLI_BIN "./build/plain/arkhe_hog_cli"
#endif

enum {
    CLI_EXIT_NOMINAL = 0,
    CLI_EXIT_ERROR = 1,
    CLI_EXIT_DEFER_LOW_MARGIN = 2,
    CLI_CAPTURE_BUF_SIZE = 8192
};

typedef struct {
    int exit_code;
    char stdout_buf[CLI_CAPTURE_BUF_SIZE];
    char stderr_buf[CLI_CAPTURE_BUF_SIZE];
} cli_result_t;

static const char *get_cli_bin_path(void) {
    const char *env_bin = getenv("ARKHE_HOG_CLI_BIN");
    if (env_bin != NULL && env_bin[0] != '\0') {
        return env_bin;
    }
    return ARKHE_HOG_CLI_BIN;
}

static void write_u32_be(uint8_t dst[4], uint32_t v) {
    dst[0] = (uint8_t)((v >> 24U) & 0xFFU);
    dst[1] = (uint8_t)((v >> 16U) & 0xFFU);
    dst[2] = (uint8_t)((v >> 8U) & 0xFFU);
    dst[3] = (uint8_t)(v & 0xFFU);
}

/* Gera padrões sintéticos 28x28 determinísticos distintos para cada dígito */
static void make_synthetic_digit_image(uint8_t digit, uint8_t out_img[ARKHE_HOG_IMG_SIZE]) {
    memset(out_img, 0, ARKHE_HOG_IMG_SIZE);

    for (int y = 3; y <= 24; y++) {
        for (int x = 3; x <= 24; x++) {
            uint8_t val = 0;
            switch (digit) {
                case 0:
                    if ((x >= 6 && x <= 21) && (y == 5 || y == 6 || y == 21 || y == 22)) {
                        val = 240;
                    }
                    if ((y >= 5 && y <= 22) && (x == 6 || x == 7 || x == 20 || x == 21)) {
                        val = 240;
                    }
                    break;
                case 1:
                    if (x >= 13 && x <= 15 && y >= 4 && y <= 23) {
                        val = 250;
                    }
                    break;
                case 2:
                    if ((y >= 5 && y <= 7 && x >= 6 && x <= 21) ||
                        (y >= 20 && y <= 22 && x >= 6 && x <= 21) ||
                        ((x + y) >= 26 && (x + y) <= 28 && y >= 7 && y <= 20)) {
                        val = 235;
                    }
                    break;
                case 3:
                    if ((x >= 8 && x <= 21) &&
                        (y == 5 || y == 6 || y == 13 || y == 14 || y == 21 || y == 22)) {
                        val = 240;
                    }
                    if (x >= 19 && x <= 21 && y >= 5 && y <= 22) {
                        val = 240;
                    }
                    break;
                case 4:
                    if ((x >= 6 && x <= 8 && y >= 5 && y <= 14) ||
                        (y >= 13 && y <= 15 && x >= 6 && x <= 21) ||
                        (x >= 18 && x <= 20 && y >= 5 && y <= 23)) {
                        val = 245;
                    }
                    break;
                case 5:
                    if ((y >= 5 && y <= 6 && x >= 6 && x <= 20) ||
                        (x >= 6 && x <= 8 && y >= 5 && y <= 14) ||
                        (y >= 13 && y <= 14 && x >= 6 && x <= 20) ||
                        (x >= 18 && x <= 20 && y >= 13 && y <= 22) ||
                        (y >= 21 && y <= 22 && x >= 6 && x <= 20)) {
                        val = 240;
                    }
                    break;
                case 6:
                    if ((x >= 6 && x <= 8 && y >= 5 && y <= 22) ||
                        (y >= 14 && y <= 22 && x >= 6 && x <= 19 &&
                         (y == 14 || y == 15 || y == 21 || y == 22 || x == 18 || x == 19))) {
                        val = 240;
                    }
                    break;
                case 7:
                    if ((y >= 5 && y <= 7 && x >= 5 && x <= 22) ||
                        ((27 - x - y) >= -1 && (27 - x - y) <= 1 && y >= 7 && y <= 23)) {
                        val = 250;
                    }
                    break;
                case 8:
                    if ((x - y >= -1 && x - y <= 1) || (x + y >= 26 && x + y <= 28)) {
                        val = 240;
                    }
                    break;
                case 9:
                    if ((x >= 19 && x <= 21 && y >= 5 && y <= 23) ||
                        (y >= 5 && y <= 14 && x >= 8 && x <= 21 &&
                         (y == 5 || y == 6 || y == 13 || y == 14 || x == 8 || x == 9))) {
                        val = 240;
                    }
                    break;
                default:
                    break;
            }
            out_img[(size_t)y * ARKHE_HOG_IMG_WIDTH + (size_t)x] = val;
        }
    }
}

static int write_raw_file(const char *path, const uint8_t *data, size_t len) {
    FILE *fp = fopen(path, "wb");
    if (fp == NULL) {
        return -1;
    }
    if (len > 0 && fwrite(data, 1, len, fp) != len) {
        (void)fclose(fp);
        return -1;
    }
    if (fclose(fp) != 0) {
        return -1;
    }
    return 0;
}

static int read_raw_file(const char *path, uint8_t *out_buf, size_t max_len, size_t *out_len) {
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) {
        return -1;
    }
    size_t n = fread(out_buf, 1, max_len, fp);
    int had_err = ferror(fp);
    int extra = fgetc(fp);
    if (fclose(fp) != 0 || had_err || extra != EOF) {
        return -1;
    }
    *out_len = n;
    return 0;
}

static int write_idx3_file(
    const char *path,
    uint32_t magic,
    uint32_t count,
    uint32_t rows,
    uint32_t cols,
    const uint8_t *pixels,
    size_t pixel_bytes
) {
    FILE *fp = fopen(path, "wb");
    if (fp == NULL) {
        return -1;
    }
    uint8_t header[16];
    write_u32_be(&header[0], magic);
    write_u32_be(&header[4], count);
    write_u32_be(&header[8], rows);
    write_u32_be(&header[12], cols);
    if (fwrite(header, 1, sizeof(header), fp) != sizeof(header)) {
        (void)fclose(fp);
        return -1;
    }
    if (pixel_bytes > 0 && fwrite(pixels, 1, pixel_bytes, fp) != pixel_bytes) {
        (void)fclose(fp);
        return -1;
    }
    if (fclose(fp) != 0) {
        return -1;
    }
    return 0;
}

static int write_idx1_file(
    const char *path,
    uint32_t magic,
    uint32_t count,
    const uint8_t *labels,
    size_t label_bytes
) {
    FILE *fp = fopen(path, "wb");
    if (fp == NULL) {
        return -1;
    }
    uint8_t header[8];
    write_u32_be(&header[0], magic);
    write_u32_be(&header[4], count);
    if (fwrite(header, 1, sizeof(header), fp) != sizeof(header)) {
        (void)fclose(fp);
        return -1;
    }
    if (label_bytes > 0 && fwrite(labels, 1, label_bytes, fp) != label_bytes) {
        (void)fclose(fp);
        return -1;
    }
    if (fclose(fp) != 0) {
        return -1;
    }
    return 0;
}

static int write_synthetic_dataset(const char *images_path, const char *labels_path) {
    uint8_t images[ARKHE_HOG_DIGITS * ARKHE_HOG_IMG_SIZE];
    uint8_t labels[ARKHE_HOG_DIGITS];

    for (uint8_t d = 0; d < ARKHE_HOG_DIGITS; d++) {
        make_synthetic_digit_image(d, &images[(size_t)d * ARKHE_HOG_IMG_SIZE]);
        labels[d] = d;
    }

    if (write_idx3_file(
            images_path,
            0x00000803U,
            ARKHE_HOG_DIGITS,
            ARKHE_HOG_IMG_HEIGHT,
            ARKHE_HOG_IMG_WIDTH,
            images,
            sizeof(images)) != 0) {
        return -1;
    }
    if (write_idx1_file(labels_path, 0x00000801U, ARKHE_HOG_DIGITS, labels, sizeof(labels)) != 0) {
        return -1;
    }
    return 0;
}

static void drain_fd_to_buf(int fd, char *buf, size_t buf_size) {
    size_t pos = 0;
    uint8_t discard[256];
    for (;;) {
        ssize_t n;
        if (pos + 1 < buf_size) {
            n = read(fd, &buf[pos], buf_size - 1 - pos);
        } else {
            n = read(fd, discard, sizeof(discard));
        }
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (n == 0) {
            break;
        }
        if (pos + 1 < buf_size) {
            pos += (size_t)n;
        }
    }
    buf[pos] = '\0';
}

/* Executa o binário CLI diretamente via fork/execv sem shell intermediário */
static int run_cli(char *const argv[], cli_result_t *out) {
    memset(out, 0, sizeof(*out));
    out->exit_code = -1;

    int out_pipe[2] = {-1, -1};
    int err_pipe[2] = {-1, -1};
    if (pipe(out_pipe) != 0) {
        return -1;
    }
    if (pipe(err_pipe) != 0) {
        (void)close(out_pipe[0]);
        (void)close(out_pipe[1]);
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        (void)close(out_pipe[0]);
        (void)close(out_pipe[1]);
        (void)close(err_pipe[0]);
        (void)close(err_pipe[1]);
        return -1;
    }

    if (pid == 0) {
        (void)close(out_pipe[0]);
        (void)close(err_pipe[0]);
        if (dup2(out_pipe[1], STDOUT_FILENO) < 0 || dup2(err_pipe[1], STDERR_FILENO) < 0) {
            _exit(126);
        }
        (void)close(out_pipe[1]);
        (void)close(err_pipe[1]);
        execv(argv[0], argv);
        _exit(127);
    }

    (void)close(out_pipe[1]);
    (void)close(err_pipe[1]);
    drain_fd_to_buf(out_pipe[0], out->stdout_buf, sizeof(out->stdout_buf));
    drain_fd_to_buf(err_pipe[0], out->stderr_buf, sizeof(out->stderr_buf));
    (void)close(out_pipe[0]);
    (void)close(err_pipe[0]);

    int status = 0;
    pid_t waited;
    do {
        waited = waitpid(pid, &status, 0);
    } while (waited < 0 && errno == EINTR);

    if (waited < 0) {
        return -1;
    }
    if (WIFEXITED(status)) {
        out->exit_code = WEXITSTATUS(status);
        return 0;
    }
    return -1;
}

static int extract_kv_token(
    const char *text,
    const char *key_eq,
    char *out_val,
    size_t out_val_size
) {
    const char *p = strstr(text, key_eq);
    if (p == NULL) {
        return -1;
    }
    p += strlen(key_eq);
    size_t i = 0;
    while (p[i] != '\0' && p[i] != ' ' && p[i] != '\n' && p[i] != '\r' && p[i] != '\t') {
        if (i + 1 >= out_val_size) {
            return -1;
        }
        out_val[i] = p[i];
        i++;
    }
    out_val[i] = '\0';
    return (i > 0) ? 0 : -1;
}

static int is_valid_sha256_hex(const char *hex) {
    if (strlen(hex) != 64U) {
        return 0;
    }
    for (size_t i = 0; i < 64U; i++) {
        char c = hex[i];
        int ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
        if (!ok) {
            return 0;
        }
    }
    return 1;
}

static int make_temp_path(char *dst, size_t dst_size, const char *dir, const char *name) {
    int n = snprintf(dst, dst_size, "%s/%s", dir, name);
    return (n > 0 && (size_t)n < dst_size) ? 0 : -1;
}

/* ========================================================================= */
/* Teste 1: Rejeição fail-closed de cabeçalhos IDX inválidos e EOF truncado  */
/* ========================================================================= */
static int test_cli_rejects_invalid_idx_header_and_truncated_input(void) {
    char tmpdir[] = "/tmp/arkhe_hog_cli_idx_XXXXXX";
    TEST_ASSERT(mkdtemp(tmpdir) != NULL);

    char valid_imgs[256];
    char valid_lbls[256];
    char bad_magic_imgs[256];
    char bad_magic_lbls[256];
    char bad_dims_imgs[256];
    char mismatch_lbls[256];
    char trunc_imgs[256];
    char extra_imgs[256];
    char bad_label_lbls[256];
    char zero_imgs[256];
    char zero_lbls[256];
    char out_model[256];

    TEST_ASSERT_EQ_INT(0, make_temp_path(valid_imgs, sizeof(valid_imgs), tmpdir, "valid.idx3"));
    TEST_ASSERT_EQ_INT(0, make_temp_path(valid_lbls, sizeof(valid_lbls), tmpdir, "valid.idx1"));
    TEST_ASSERT_EQ_INT(0, make_temp_path(bad_magic_imgs, sizeof(bad_magic_imgs), tmpdir, "bad_magic.idx3"));
    TEST_ASSERT_EQ_INT(0, make_temp_path(bad_magic_lbls, sizeof(bad_magic_lbls), tmpdir, "bad_magic.idx1"));
    TEST_ASSERT_EQ_INT(0, make_temp_path(bad_dims_imgs, sizeof(bad_dims_imgs), tmpdir, "bad_dims.idx3"));
    TEST_ASSERT_EQ_INT(0, make_temp_path(mismatch_lbls, sizeof(mismatch_lbls), tmpdir, "mismatch.idx1"));
    TEST_ASSERT_EQ_INT(0, make_temp_path(trunc_imgs, sizeof(trunc_imgs), tmpdir, "trunc.idx3"));
    TEST_ASSERT_EQ_INT(0, make_temp_path(extra_imgs, sizeof(extra_imgs), tmpdir, "extra.idx3"));
    TEST_ASSERT_EQ_INT(0, make_temp_path(bad_label_lbls, sizeof(bad_label_lbls), tmpdir, "bad_label.idx1"));
    TEST_ASSERT_EQ_INT(0, make_temp_path(zero_imgs, sizeof(zero_imgs), tmpdir, "zero.idx3"));
    TEST_ASSERT_EQ_INT(0, make_temp_path(zero_lbls, sizeof(zero_lbls), tmpdir, "zero.idx1"));
    TEST_ASSERT_EQ_INT(0, make_temp_path(out_model, sizeof(out_model), tmpdir, "model.ahog"));

    TEST_ASSERT_EQ_INT(0, write_synthetic_dataset(valid_imgs, valid_lbls));

    uint8_t one_img[ARKHE_HOG_IMG_SIZE];
    make_synthetic_digit_image(1, one_img);
    uint8_t one_lbl[1] = {1};

    /* 1) Magic inválido em imagens */
    TEST_ASSERT_EQ_INT(0, write_idx3_file(bad_magic_imgs, 0x00000804U, 1, 28, 28, one_img, sizeof(one_img)));
    /* 2) Magic inválido em labels */
    TEST_ASSERT_EQ_INT(0, write_idx1_file(bad_magic_lbls, 0x00000802U, 1, one_lbl, sizeof(one_lbl)));
    /* 3) Dimensões != 28x28 */
    TEST_ASSERT_EQ_INT(0, write_idx3_file(bad_dims_imgs, 0x00000803U, 1, 27, 28, one_img, 27U * 28U));
    /* 4) Contagem divergente entre imagens (10) e labels (1) */
    TEST_ASSERT_EQ_INT(0, write_idx1_file(mismatch_lbls, 0x00000801U, 1, one_lbl, sizeof(one_lbl)));
    /* 5) EOF truncado (declara 1 imagem 28x28 mas só possui 100 bytes) */
    TEST_ASSERT_EQ_INT(0, write_idx3_file(trunc_imgs, 0x00000803U, 1, 28, 28, one_img, 100));
    /* 6) Bytes excedentes após payload válido */
    uint8_t extra_buf[ARKHE_HOG_IMG_SIZE + 1];
    memcpy(extra_buf, one_img, ARKHE_HOG_IMG_SIZE);
    extra_buf[ARKHE_HOG_IMG_SIZE] = 0xAAU;
    TEST_ASSERT_EQ_INT(0, write_idx3_file(extra_imgs, 0x00000803U, 1, 28, 28, extra_buf, sizeof(extra_buf)));
    /* 7) Rótulo fora do intervalo 0..9 */
    uint8_t bad_labels[ARKHE_HOG_DIGITS] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 10};
    TEST_ASSERT_EQ_INT(0, write_idx1_file(bad_label_lbls, 0x00000801U, ARKHE_HOG_DIGITS, bad_labels, sizeof(bad_labels)));
    /* 8) N == 0 */
    TEST_ASSERT_EQ_INT(0, write_idx3_file(zero_imgs, 0x00000803U, 0, 28, 28, NULL, 0));
    TEST_ASSERT_EQ_INT(0, write_idx1_file(zero_lbls, 0x00000801U, 0, NULL, 0));

    char *cli = (char *)get_cli_bin_path();
    cli_result_t res;

    struct {
        char *img;
        char *lbl;
    } bad_cases[] = {
        {bad_magic_imgs, mismatch_lbls},
        {valid_imgs, bad_magic_lbls},
        {bad_dims_imgs, mismatch_lbls},
        {valid_imgs, mismatch_lbls},
        {trunc_imgs, mismatch_lbls},
        {extra_imgs, mismatch_lbls},
        {valid_imgs, bad_label_lbls},
        {zero_imgs, zero_lbls}
    };

    for (size_t i = 0; i < sizeof(bad_cases) / sizeof(bad_cases[0]); i++) {
        char *argv[] = {
            cli, "train",
            "--images", bad_cases[i].img,
            "--labels", bad_cases[i].lbl,
            "--out", out_model,
            NULL
        };
        TEST_ASSERT_EQ_INT(0, run_cli(argv, &res));
        TEST_ASSERT_EQ_INT(CLI_EXIT_ERROR, res.exit_code);
        TEST_ASSERT(res.stderr_buf[0] != '\0');
    }

    (void)unlink(valid_imgs);
    (void)unlink(valid_lbls);
    (void)unlink(bad_magic_imgs);
    (void)unlink(bad_magic_lbls);
    (void)unlink(bad_dims_imgs);
    (void)unlink(mismatch_lbls);
    (void)unlink(trunc_imgs);
    (void)unlink(extra_imgs);
    (void)unlink(bad_label_lbls);
    (void)unlink(zero_imgs);
    (void)unlink(zero_lbls);
    (void)unlink(out_model);
    (void)rmdir(tmpdir);
    return 0;
}

/* ========================================================================= */
/* Teste 2: Rejeição fail-closed de modelo adulterado / SHA-256 inválido     */
/* ========================================================================= */
static int test_cli_rejects_tampered_model_sha256(void) {
    char tmpdir[] = "/tmp/arkhe_hog_cli_tamper_XXXXXX";
    TEST_ASSERT(mkdtemp(tmpdir) != NULL);

    char imgs_path[256];
    char lbls_path[256];
    char model_path[256];
    char tampered_w_path[256];
    char tampered_h_path[256];
    char trunc_model_path[256];

    TEST_ASSERT_EQ_INT(0, make_temp_path(imgs_path, sizeof(imgs_path), tmpdir, "imgs.idx3"));
    TEST_ASSERT_EQ_INT(0, make_temp_path(lbls_path, sizeof(lbls_path), tmpdir, "lbls.idx1"));
    TEST_ASSERT_EQ_INT(0, make_temp_path(model_path, sizeof(model_path), tmpdir, "model.ahog"));
    TEST_ASSERT_EQ_INT(0, make_temp_path(tampered_w_path, sizeof(tampered_w_path), tmpdir, "tampered_w.ahog"));
    TEST_ASSERT_EQ_INT(0, make_temp_path(tampered_h_path, sizeof(tampered_h_path), tmpdir, "tampered_h.ahog"));
    TEST_ASSERT_EQ_INT(0, make_temp_path(trunc_model_path, sizeof(trunc_model_path), tmpdir, "trunc.ahog"));

    TEST_ASSERT_EQ_INT(0, write_synthetic_dataset(imgs_path, lbls_path));

    char *cli = (char *)get_cli_bin_path();
    cli_result_t res;

    char *train_argv[] = {
        cli, "train",
        "--images", imgs_path,
        "--labels", lbls_path,
        "--out", model_path,
        "--epochs", "4",
        NULL
    };
    TEST_ASSERT_EQ_INT(0, run_cli(train_argv, &res));
    TEST_ASSERT_EQ_INT(CLI_EXIT_NOMINAL, res.exit_code);

    uint8_t model_bytes[ARKHE_HOG_SERIALIZED_SIZE];
    size_t model_len = 0;
    TEST_ASSERT_EQ_INT(0, read_raw_file(model_path, model_bytes, sizeof(model_bytes), &model_len));
    TEST_ASSERT_EQ_INT(ARKHE_HOG_SERIALIZED_SIZE, model_len);

    /* Adultera 1 byte na região de pesos */
    uint8_t tampered_w[ARKHE_HOG_SERIALIZED_SIZE];
    memcpy(tampered_w, model_bytes, sizeof(model_bytes));
    tampered_w[ARKHE_HOG_HEADER_SIZE + 17] ^= 0x01U;
    TEST_ASSERT_EQ_INT(0, write_raw_file(tampered_w_path, tampered_w, sizeof(tampered_w)));

    /* Adultera 1 byte no digest model_sha256 */
    uint8_t tampered_h[ARKHE_HOG_SERIALIZED_SIZE];
    memcpy(tampered_h, model_bytes, sizeof(model_bytes));
    tampered_h[ARKHE_HOG_SERIALIZED_SIZE - 1] ^= 0x80U;
    TEST_ASSERT_EQ_INT(0, write_raw_file(tampered_h_path, tampered_h, sizeof(tampered_h)));

    /* Modelo truncado em 1 byte */
    TEST_ASSERT_EQ_INT(0, write_raw_file(trunc_model_path, model_bytes, ARKHE_HOG_SERIALIZED_SIZE - 1));

    char *bad_models[3] = {tampered_w_path, tampered_h_path, trunc_model_path};
    for (size_t i = 0; i < 3; i++) {
        char *verify_argv[] = {cli, "verify", "--model", bad_models[i], NULL};
        TEST_ASSERT_EQ_INT(0, run_cli(verify_argv, &res));
        TEST_ASSERT_EQ_INT(CLI_EXIT_ERROR, res.exit_code);
        TEST_ASSERT(res.stderr_buf[0] != '\0');

        char *classify_argv[] = {
            cli, "classify",
            "--model", bad_models[i],
            "--images", imgs_path,
            "--index", "0",
            NULL
        };
        TEST_ASSERT_EQ_INT(0, run_cli(classify_argv, &res));
        TEST_ASSERT_EQ_INT(CLI_EXIT_ERROR, res.exit_code);
        TEST_ASSERT(res.stderr_buf[0] != '\0');
    }

    (void)unlink(imgs_path);
    (void)unlink(lbls_path);
    (void)unlink(model_path);
    (void)unlink(tampered_w_path);
    (void)unlink(tampered_h_path);
    (void)unlink(trunc_model_path);
    (void)rmdir(tmpdir);
    return 0;
}

/* ========================================================================= */
/* Teste 3: Deferimento fail-closed (exit code dedicado) em margem baixa     */
/* ========================================================================= */
static int test_cli_defers_fail_closed_on_low_margin(void) {
    char tmpdir[] = "/tmp/arkhe_hog_cli_defer_XXXXXX";
    TEST_ASSERT(mkdtemp(tmpdir) != NULL);

    char imgs_path[256];
    char lbls_path[256];
    char blank_path[256];
    char model_path[256];

    TEST_ASSERT_EQ_INT(0, make_temp_path(imgs_path, sizeof(imgs_path), tmpdir, "imgs.idx3"));
    TEST_ASSERT_EQ_INT(0, make_temp_path(lbls_path, sizeof(lbls_path), tmpdir, "lbls.idx1"));
    TEST_ASSERT_EQ_INT(0, make_temp_path(blank_path, sizeof(blank_path), tmpdir, "blank.idx3"));
    TEST_ASSERT_EQ_INT(0, make_temp_path(model_path, sizeof(model_path), tmpdir, "model.ahog"));

    TEST_ASSERT_EQ_INT(0, write_synthetic_dataset(imgs_path, lbls_path));

    uint8_t blank_img[ARKHE_HOG_IMG_SIZE];
    memset(blank_img, 0, sizeof(blank_img));
    TEST_ASSERT_EQ_INT(0, write_idx3_file(blank_path, 0x00000803U, 1, 28, 28, blank_img, sizeof(blank_img)));

    char *cli = (char *)get_cli_bin_path();
    cli_result_t res;

    char *train_argv[] = {
        cli, "train",
        "--images", imgs_path,
        "--labels", lbls_path,
        "--out", model_path,
        "--epochs", "12",
        NULL
    };
    TEST_ASSERT_EQ_INT(0, run_cli(train_argv, &res));
    TEST_ASSERT_EQ_INT(CLI_EXIT_NOMINAL, res.exit_code);

    /* 1) Limiar --min-margin artificialmente muito alto força deferimento */
    char *high_margin_argv[] = {
        cli, "classify",
        "--model", model_path,
        "--images", imgs_path,
        "--index", "1",
        "--min-margin", "2000000000",
        NULL
    };
    TEST_ASSERT_EQ_INT(0, run_cli(high_margin_argv, &res));
    TEST_ASSERT_EQ_INT(CLI_EXIT_DEFER_LOW_MARGIN, res.exit_code);
    TEST_ASSERT(strstr(res.stdout_buf, "gate_state=OFF_NOMINAL_DEFER") != NULL);

    /* 2) Imagem zerada produz margem 0 e deve diferir com --min-margin 1 */
    char *blank_argv[] = {
        cli, "classify",
        "--model", model_path,
        "--images", blank_path,
        "--index", "0",
        "--min-margin", "1",
        NULL
    };
    TEST_ASSERT_EQ_INT(0, run_cli(blank_argv, &res));
    TEST_ASSERT_EQ_INT(CLI_EXIT_DEFER_LOW_MARGIN, res.exit_code);
    TEST_ASSERT(strstr(res.stdout_buf, "gate_state=OFF_NOMINAL_DEFER") != NULL);
    TEST_ASSERT(strstr(res.stdout_buf, "margin=0") != NULL);

    (void)unlink(imgs_path);
    (void)unlink(lbls_path);
    (void)unlink(blank_path);
    (void)unlink(model_path);
    (void)rmdir(tmpdir);
    return 0;
}

/* ========================================================================= */
/* Teste 4: Fluxo determinístico completo train -> verify -> classify        */
/* ========================================================================= */
static int test_cli_deterministic_train_verify_and_classify(void) {
    char tmpdir[] = "/tmp/arkhe_hog_cli_e2e_XXXXXX";
    TEST_ASSERT(mkdtemp(tmpdir) != NULL);

    char imgs_path[256];
    char lbls_path[256];
    char model_a_path[256];
    char model_b_path[256];

    TEST_ASSERT_EQ_INT(0, make_temp_path(imgs_path, sizeof(imgs_path), tmpdir, "imgs.idx3"));
    TEST_ASSERT_EQ_INT(0, make_temp_path(lbls_path, sizeof(lbls_path), tmpdir, "lbls.idx1"));
    TEST_ASSERT_EQ_INT(0, make_temp_path(model_a_path, sizeof(model_a_path), tmpdir, "model_a.ahog"));
    TEST_ASSERT_EQ_INT(0, make_temp_path(model_b_path, sizeof(model_b_path), tmpdir, "model_b.ahog"));

    TEST_ASSERT_EQ_INT(0, write_synthetic_dataset(imgs_path, lbls_path));

    char *cli = (char *)get_cli_bin_path();
    cli_result_t res_a;
    cli_result_t res_b;

    char *train_a_argv[] = {
        cli, "train",
        "--images", imgs_path,
        "--labels", lbls_path,
        "--out", model_a_path,
        "--epochs", "12",
        "--min-margin", "20000",
        NULL
    };
    char *train_b_argv[] = {
        cli, "train",
        "--images", imgs_path,
        "--labels", lbls_path,
        "--out", model_b_path,
        "--epochs", "12",
        "--min-margin", "20000",
        NULL
    };
    TEST_ASSERT_EQ_INT(0, run_cli(train_a_argv, &res_a));
    TEST_ASSERT_EQ_INT(CLI_EXIT_NOMINAL, res_a.exit_code);
    TEST_ASSERT_EQ_INT(0, run_cli(train_b_argv, &res_b));
    TEST_ASSERT_EQ_INT(CLI_EXIT_NOMINAL, res_b.exit_code);

    char hash_a[80];
    char hash_b[80];
    TEST_ASSERT_EQ_INT(0, extract_kv_token(res_a.stdout_buf, "model_sha256=", hash_a, sizeof(hash_a)));
    TEST_ASSERT_EQ_INT(0, extract_kv_token(res_b.stdout_buf, "model_sha256=", hash_b, sizeof(hash_b)));
    TEST_ASSERT(is_valid_sha256_hex(hash_a));
    TEST_ASSERT(strcmp(hash_a, hash_b) == 0);

    /* Identidade bit-a-bit dos dois artefatos de modelo gravados em disco */
    uint8_t bytes_a[ARKHE_HOG_SERIALIZED_SIZE];
    uint8_t bytes_b[ARKHE_HOG_SERIALIZED_SIZE];
    size_t len_a = 0;
    size_t len_b = 0;
    TEST_ASSERT_EQ_INT(0, read_raw_file(model_a_path, bytes_a, sizeof(bytes_a), &len_a));
    TEST_ASSERT_EQ_INT(0, read_raw_file(model_b_path, bytes_b, sizeof(bytes_b), &len_b));
    TEST_ASSERT_EQ_INT(ARKHE_HOG_SERIALIZED_SIZE, len_a);
    TEST_ASSERT_EQ_INT(ARKHE_HOG_SERIALIZED_SIZE, len_b);
    TEST_ASSERT(memcmp(bytes_a, bytes_b, ARKHE_HOG_SERIALIZED_SIZE) == 0);

    /* Subcomando verify confirma integridade e imprime o mesmo hash canônico */
    cli_result_t verify_res;
    char *verify_argv[] = {cli, "verify", "--model", model_a_path, NULL};
    TEST_ASSERT_EQ_INT(0, run_cli(verify_argv, &verify_res));
    TEST_ASSERT_EQ_INT(CLI_EXIT_NOMINAL, verify_res.exit_code);

    char hash_verify[80];
    TEST_ASSERT_EQ_INT(0, extract_kv_token(verify_res.stdout_buf, "model_sha256=", hash_verify, sizeof(hash_verify)));
    TEST_ASSERT(strcmp(hash_a, hash_verify) == 0);
    TEST_ASSERT(strstr(verify_res.stdout_buf, "samples=12") != NULL);

    /* Subcomando classify acerta todos os 10 dígitos sintéticos em modo NOMINAL */
    for (uint8_t d = 0; d < ARKHE_HOG_DIGITS; d++) {
        char idx_str[8];
        snprintf(idx_str, sizeof(idx_str), "%u", (unsigned)d);

        cli_result_t cls_res;
        char *classify_argv[] = {
            cli, "classify",
            "--model", model_a_path,
            "--images", imgs_path,
            "--index", idx_str,
            "--min-margin", "100",
            NULL
        };
        TEST_ASSERT_EQ_INT(0, run_cli(classify_argv, &cls_res));
        TEST_ASSERT_EQ_INT(CLI_EXIT_NOMINAL, cls_res.exit_code);
        TEST_ASSERT(strstr(cls_res.stdout_buf, "gate_state=NOMINAL") != NULL);

        char pred_str[16];
        char hash_cls[80];
        TEST_ASSERT_EQ_INT(0, extract_kv_token(cls_res.stdout_buf, "predicted_digit=", pred_str, sizeof(pred_str)));
        TEST_ASSERT_EQ_INT(0, extract_kv_token(cls_res.stdout_buf, "model_sha256=", hash_cls, sizeof(hash_cls)));
        TEST_ASSERT(strcmp(pred_str, idx_str) == 0);
        TEST_ASSERT(strcmp(hash_a, hash_cls) == 0);
    }

    (void)unlink(imgs_path);
    (void)unlink(lbls_path);
    (void)unlink(model_a_path);
    (void)unlink(model_b_path);
    (void)rmdir(tmpdir);
    return 0;
}

int main(void) {
    RUN_TEST(test_cli_rejects_invalid_idx_header_and_truncated_input);
    RUN_TEST(test_cli_rejects_tampered_model_sha256);
    RUN_TEST(test_cli_defers_fail_closed_on_low_margin);
    RUN_TEST(test_cli_deterministic_train_verify_and_classify);
    TEST_SUMMARY();
}
