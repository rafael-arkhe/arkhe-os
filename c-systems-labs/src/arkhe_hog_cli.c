/*
 * Driver CLI determinístico em C11 para o núcleo puro arkhe_hog_perceptron.
 *
 * Isolamento arquitetural:
 *   - Toda E/S de arquivos (FILE*, leitura IDX MNIST e carga/gravação de
 *     artefatos .ahog) e alocação de buffers de entrada vive exclusivamente
 *     neste driver.
 *   - Aritmética 100% inteira (sem ponto flutuante) e tratamento fail-closed
 *     em todos os caminhos de erro.
 */

#include "arkhe_hog_perceptron.h"

#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum {
    ARKHE_CLI_EXIT_NOMINAL = 0,
    ARKHE_CLI_EXIT_ERROR = 1,
    ARKHE_CLI_EXIT_DEFER_LOW_MARGIN = 2,
    ARKHE_CLI_IDX3_MAGIC = 0x00000803U,
    ARKHE_CLI_IDX1_MAGIC = 0x00000801U,
    ARKHE_CLI_MAX_SAMPLES = 1000000U,
    ARKHE_CLI_MAX_EPOCHS = 100000U
};

typedef struct {
    uint32_t count;
    uint8_t *pixels;
} idx_images_t;

typedef struct {
    uint32_t count;
    uint8_t *labels;
} idx_labels_t;

static uint32_t read_u32_be(const uint8_t src[4]) {
    return ((uint32_t)src[0] << 24U) |
           ((uint32_t)src[1] << 16U) |
           ((uint32_t)src[2] << 8U) |
           ((uint32_t)src[3]);
}

static void format_sha256_hex(
    const uint8_t digest[ARKHE_HOG_SHA256_LEN],
    char out_hex[ARKHE_HOG_SHA256_LEN * 2 + 1]
) {
    static const char HEX_DIGITS[] = "0123456789abcdef";
    for (size_t i = 0; i < ARKHE_HOG_SHA256_LEN; i++) {
        out_hex[i * 2U] = HEX_DIGITS[(digest[i] >> 4U) & 0x0FU];
        out_hex[i * 2U + 1U] = HEX_DIGITS[digest[i] & 0x0FU];
    }
    out_hex[ARKHE_HOG_SHA256_LEN * 2U] = '\0';
}

static const char *gate_state_str(arkhe_perc_gate_state_t state) {
    switch (state) {
        case ARKHE_PERC_GATE_NOMINAL:
            return "NOMINAL";
        case ARKHE_PERC_GATE_OFF_NOMINAL_DEFER:
            return "OFF_NOMINAL_DEFER";
        case ARKHE_PERC_GATE_FAULT_CLOSED:
        default:
            return "FAULT_CLOSED";
    }
}

static bool parse_u32_strict(const char *s, uint32_t *out_val) {
    if (s == NULL || s[0] == '\0' || out_val == NULL) {
        return false;
    }
    if (s[0] < '0' || s[0] > '9') {
        return false;
    }
    errno = 0;
    char *end = NULL;
    unsigned long val = strtoul(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0') {
        return false;
    }
    if (val > (unsigned long)UINT32_MAX) {
        return false;
    }
    *out_val = (uint32_t)val;
    return true;
}

static bool parse_i32_nonneg_strict(const char *s, int32_t *out_val) {
    uint32_t raw = 0U;
    if (!parse_u32_strict(s, &raw) || raw > (uint32_t)INT32_MAX) {
        return false;
    }
    *out_val = (int32_t)raw;
    return true;
}

static void idx_images_free(idx_images_t *imgs) {
    if (imgs != NULL) {
        free(imgs->pixels);
        imgs->pixels = NULL;
        imgs->count = 0U;
    }
}

static void idx_labels_free(idx_labels_t *lbls) {
    if (lbls != NULL) {
        free(lbls->labels);
        lbls->labels = NULL;
        lbls->count = 0U;
    }
}

/* Carrega e valida estritamente arquivo IDX3 big-endian (N x 28 x 28) */
static bool load_idx3_images(const char *path, idx_images_t *out) {
    memset(out, 0, sizeof(*out));
    if (path == NULL || path[0] == '\0') {
        fprintf(stderr, "erro: caminho de arquivo IDX3 de imagens vazio\n");
        return false;
    }

    FILE *fp = fopen(path, "rb");
    if (fp == NULL) {
        fprintf(stderr, "erro: falha ao abrir arquivo de imagens '%s': %s\n", path, strerror(errno));
        return false;
    }

    uint8_t header[16];
    if (fread(header, 1U, sizeof(header), fp) != sizeof(header)) {
        fprintf(stderr, "erro: cabeçalho IDX3 truncado em '%s'\n", path);
        (void)fclose(fp);
        return false;
    }

    uint32_t magic = read_u32_be(&header[0]);
    uint32_t count = read_u32_be(&header[4]);
    uint32_t rows = read_u32_be(&header[8]);
    uint32_t cols = read_u32_be(&header[12]);

    if (magic != ARKHE_CLI_IDX3_MAGIC) {
        fprintf(stderr, "erro: magic IDX3 inválido (0x%08x) em '%s'\n", magic, path);
        (void)fclose(fp);
        return false;
    }
    if (count == 0U || count > ARKHE_CLI_MAX_SAMPLES) {
        fprintf(stderr, "erro: contagem de imagens IDX3 inválida (%u) em '%s'\n", count, path);
        (void)fclose(fp);
        return false;
    }
    if (rows != (uint32_t)ARKHE_HOG_IMG_HEIGHT || cols != (uint32_t)ARKHE_HOG_IMG_WIDTH) {
        fprintf(
            stderr,
            "erro: dimensões IDX3 inválidas (%ux%u, esperado %ux%u) em '%s'\n",
            rows,
            cols,
            (unsigned)ARKHE_HOG_IMG_HEIGHT,
            (unsigned)ARKHE_HOG_IMG_WIDTH,
            path
        );
        (void)fclose(fp);
        return false;
    }
    size_t count_sz = (size_t)count;
    if (count_sz > SIZE_MAX / (size_t)ARKHE_HOG_IMG_SIZE) {
        fprintf(stderr, "erro: estouro de tamanho ao alocar imagens de '%s'\n", path);
        (void)fclose(fp);
        return false;
    }

    size_t total_bytes = count_sz * (size_t)ARKHE_HOG_IMG_SIZE;
    uint8_t *pixels = (uint8_t *)malloc(total_bytes);
    if (pixels == NULL) {
        fprintf(stderr, "erro: falha de alocação de memória para imagens de '%s'\n", path);
        (void)fclose(fp);
        return false;
    }

    size_t read_bytes = fread(pixels, 1U, total_bytes, fp);
    int had_err = ferror(fp);
    int trailing = fgetc(fp);
    int trailing_err = ferror(fp);
    int close_rc = fclose(fp);

    if (had_err || trailing_err || close_rc != 0) {
        fprintf(stderr, "erro: falha de leitura/fechamento de '%s'\n", path);
        free(pixels);
        return false;
    }
    if (read_bytes != total_bytes) {
        fprintf(
            stderr,
            "erro: EOF truncado em '%s' (lidos %zu de %zu bytes)\n",
            path,
            read_bytes,
            total_bytes
        );
        free(pixels);
        return false;
    }
    if (trailing != EOF) {
        fprintf(stderr, "erro: bytes excedentes após payload IDX3 em '%s'\n", path);
        free(pixels);
        return false;
    }

    out->count = count;
    out->pixels = pixels;
    return true;
}

/* Carrega e valida estritamente arquivo IDX1 big-endian (N rótulos em 0..9) */
static bool load_idx1_labels(const char *path, idx_labels_t *out) {
    memset(out, 0, sizeof(*out));
    if (path == NULL || path[0] == '\0') {
        fprintf(stderr, "erro: caminho de arquivo IDX1 de rótulos vazio\n");
        return false;
    }

    FILE *fp = fopen(path, "rb");
    if (fp == NULL) {
        fprintf(stderr, "erro: falha ao abrir arquivo de rótulos '%s': %s\n", path, strerror(errno));
        return false;
    }

    uint8_t header[8];
    if (fread(header, 1U, sizeof(header), fp) != sizeof(header)) {
        fprintf(stderr, "erro: cabeçalho IDX1 truncado em '%s'\n", path);
        (void)fclose(fp);
        return false;
    }

    uint32_t magic = read_u32_be(&header[0]);
    uint32_t count = read_u32_be(&header[4]);

    if (magic != ARKHE_CLI_IDX1_MAGIC) {
        fprintf(stderr, "erro: magic IDX1 inválido (0x%08x) em '%s'\n", magic, path);
        (void)fclose(fp);
        return false;
    }
    if (count == 0U || count > ARKHE_CLI_MAX_SAMPLES) {
        fprintf(stderr, "erro: contagem de rótulos IDX1 inválida (%u) em '%s'\n", count, path);
        (void)fclose(fp);
        return false;
    }

    uint8_t *labels = (uint8_t *)malloc((size_t)count);
    if (labels == NULL) {
        fprintf(stderr, "erro: falha de alocação de memória para rótulos de '%s'\n", path);
        (void)fclose(fp);
        return false;
    }

    size_t read_bytes = fread(labels, 1U, (size_t)count, fp);
    int had_err = ferror(fp);
    int trailing = fgetc(fp);
    int trailing_err = ferror(fp);
    int close_rc = fclose(fp);

    if (had_err || trailing_err || close_rc != 0) {
        fprintf(stderr, "erro: falha de leitura/fechamento de '%s'\n", path);
        free(labels);
        return false;
    }
    if (read_bytes != (size_t)count) {
        fprintf(
            stderr,
            "erro: EOF truncado em '%s' (lidos %zu de %u bytes)\n",
            path,
            read_bytes,
            count
        );
        free(labels);
        return false;
    }
    if (trailing != EOF) {
        fprintf(stderr, "erro: bytes excedentes após payload IDX1 em '%s'\n", path);
        free(labels);
        return false;
    }

    for (uint32_t i = 0U; i < count; i++) {
        if (labels[i] >= (uint8_t)ARKHE_HOG_DIGITS) {
            fprintf(
                stderr,
                "erro: rótulo inválido (%u) no índice %u em '%s'\n",
                (unsigned)labels[i],
                i,
                path
            );
            free(labels);
            return false;
        }
    }

    out->count = count;
    out->labels = labels;
    return true;
}

static bool load_model_file(const char *path, arkhe_hog_model_t *out_model) {
    memset(out_model, 0, sizeof(*out_model));
    if (path == NULL || path[0] == '\0') {
        fprintf(stderr, "erro: caminho de arquivo de modelo vazio\n");
        return false;
    }

    FILE *fp = fopen(path, "rb");
    if (fp == NULL) {
        fprintf(stderr, "erro: falha ao abrir modelo '%s': %s\n", path, strerror(errno));
        return false;
    }

    uint8_t buf[ARKHE_HOG_SERIALIZED_SIZE];
    size_t read_bytes = fread(buf, 1U, sizeof(buf), fp);
    int had_err = ferror(fp);
    int trailing = fgetc(fp);
    int trailing_err = ferror(fp);
    int close_rc = fclose(fp);

    if (had_err || trailing_err || close_rc != 0) {
        fprintf(stderr, "erro: falha de leitura/fechamento do modelo '%s'\n", path);
        return false;
    }
    if (read_bytes != sizeof(buf)) {
        fprintf(
            stderr,
            "erro: tamanho inválido do modelo '%s' (lidos %zu de %zu bytes)\n",
            path,
            read_bytes,
            sizeof(buf)
        );
        return false;
    }
    if (trailing != EOF) {
        fprintf(stderr, "erro: bytes excedentes no arquivo de modelo '%s'\n", path);
        return false;
    }

    arkhe_perc_status_t st = arkhe_hog_model_deserialize(buf, sizeof(buf), out_model);
    if (st != ARKHE_PERC_OK) {
        fprintf(
            stderr,
            "erro: falha ao validar modelo '%s': %s\n",
            path,
            arkhe_perc_status_str(st)
        );
        return false;
    }
    return true;
}

static bool save_model_file(const char *path, const arkhe_hog_model_t *model) {
    if (path == NULL || path[0] == '\0') {
        fprintf(stderr, "erro: caminho de saída de modelo vazio\n");
        return false;
    }

    uint8_t buf[ARKHE_HOG_SERIALIZED_SIZE];
    size_t written = 0U;
    arkhe_perc_status_t st = arkhe_hog_model_serialize(model, buf, sizeof(buf), &written);
    if (st != ARKHE_PERC_OK || written != sizeof(buf)) {
        fprintf(stderr, "erro: falha ao serializar modelo: %s\n", arkhe_perc_status_str(st));
        return false;
    }

    FILE *fp = fopen(path, "wb");
    if (fp == NULL) {
        fprintf(stderr, "erro: falha ao criar modelo '%s': %s\n", path, strerror(errno));
        return false;
    }

    size_t n = fwrite(buf, 1U, written, fp);
    int had_err = ferror(fp);
    int close_rc = fclose(fp);
    if (n != written || had_err || close_rc != 0) {
        fprintf(stderr, "erro: falha ao gravar modelo '%s'\n", path);
        return false;
    }
    return true;
}

static void print_usage(FILE *stream) {
    fprintf(
        stream,
        "Uso:\n"
        "  arkhe_hog_cli train --images <idx3> --labels <idx1> --out <model.ahog> [--epochs <N>] [--min-margin <M>]\n"
        "  arkhe_hog_cli verify --model <model.ahog>\n"
        "  arkhe_hog_cli classify --model <model.ahog> --images <idx3> [--index <I>] [--min-margin <M>]\n"
    );
}

static int cmd_train(int argc, char **argv) {
    const char *images_path = NULL;
    const char *labels_path = NULL;
    const char *out_path = NULL;
    uint32_t epochs = 1U;
    int32_t train_margin = ARKHE_HOG_DEFAULT_TRAIN_MARGIN;
    bool has_epochs = false;
    bool has_margin = false;

    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--images") == 0) {
            if (images_path != NULL || i + 1 >= argc) {
                fprintf(stderr, "erro: argumento --images inválido ou duplicado\n");
                return ARKHE_CLI_EXIT_ERROR;
            }
            images_path = argv[++i];
        } else if (strcmp(argv[i], "--labels") == 0) {
            if (labels_path != NULL || i + 1 >= argc) {
                fprintf(stderr, "erro: argumento --labels inválido ou duplicado\n");
                return ARKHE_CLI_EXIT_ERROR;
            }
            labels_path = argv[++i];
        } else if (strcmp(argv[i], "--out") == 0) {
            if (out_path != NULL || i + 1 >= argc) {
                fprintf(stderr, "erro: argumento --out inválido ou duplicado\n");
                return ARKHE_CLI_EXIT_ERROR;
            }
            out_path = argv[++i];
        } else if (strcmp(argv[i], "--epochs") == 0) {
            if (has_epochs || i + 1 >= argc || !parse_u32_strict(argv[i + 1], &epochs) ||
                epochs == 0U || epochs > ARKHE_CLI_MAX_EPOCHS) {
                fprintf(stderr, "erro: argumento --epochs inválido\n");
                return ARKHE_CLI_EXIT_ERROR;
            }
            has_epochs = true;
            i++;
        } else if (strcmp(argv[i], "--min-margin") == 0) {
            if (has_margin || i + 1 >= argc || !parse_i32_nonneg_strict(argv[i + 1], &train_margin) ||
                train_margin <= 0) {
                fprintf(stderr, "erro: argumento --min-margin inválido\n");
                return ARKHE_CLI_EXIT_ERROR;
            }
            has_margin = true;
            i++;
        } else {
            fprintf(stderr, "erro: opção desconhecida em train: '%s'\n", argv[i]);
            return ARKHE_CLI_EXIT_ERROR;
        }
    }

    if (images_path == NULL || labels_path == NULL || out_path == NULL) {
        fprintf(stderr, "erro: train exige --images, --labels e --out\n");
        return ARKHE_CLI_EXIT_ERROR;
    }

    idx_images_t images;
    idx_labels_t labels;
    memset(&images, 0, sizeof(images));
    memset(&labels, 0, sizeof(labels));

    int exit_code = ARKHE_CLI_EXIT_ERROR;
    if (!load_idx3_images(images_path, &images)) {
        goto cleanup;
    }
    if (!load_idx1_labels(labels_path, &labels)) {
        goto cleanup;
    }
    if (images.count != labels.count) {
        fprintf(
            stderr,
            "erro: contagem divergente entre imagens (%u) e rótulos (%u)\n",
            images.count,
            labels.count
        );
        goto cleanup;
    }

    arkhe_hog_trainer_t trainer;
    arkhe_perc_status_t st = arkhe_hog_trainer_init(&trainer, train_margin);
    if (st != ARKHE_PERC_OK) {
        fprintf(stderr, "erro: falha ao inicializar treinador: %s\n", arkhe_perc_status_str(st));
        goto cleanup;
    }

    for (uint32_t ep = 0U; ep < epochs; ep++) {
        for (uint32_t idx = 0U; idx < images.count; idx++) {
            const uint8_t *img = &images.pixels[(size_t)idx * (size_t)ARKHE_HOG_IMG_SIZE];
            st = arkhe_hog_trainer_step(&trainer, img, labels.labels[idx], NULL);
            if (st != ARKHE_PERC_OK) {
                fprintf(
                    stderr,
                    "erro: falha no passo de treinamento (época %u, amostra %u): %s\n",
                    ep,
                    idx,
                    arkhe_perc_status_str(st)
                );
                goto cleanup;
            }
        }
        st = arkhe_hog_trainer_snapshot(&trainer);
        if (st != ARKHE_PERC_OK) {
            fprintf(
                stderr,
                "erro: falha no snapshot da época %u: %s\n",
                ep,
                arkhe_perc_status_str(st)
            );
            goto cleanup;
        }
    }

    arkhe_hog_model_t model;
    st = arkhe_hog_trainer_finalize(&trainer, &model);
    if (st != ARKHE_PERC_OK) {
        fprintf(stderr, "erro: falha ao finalizar modelo: %s\n", arkhe_perc_status_str(st));
        goto cleanup;
    }

    if (!save_model_file(out_path, &model)) {
        goto cleanup;
    }

    char sha_hex[ARKHE_HOG_SHA256_LEN * 2 + 1];
    format_sha256_hex(model.model_sha256, sha_hex);
    printf("status=OK samples=%u epochs=%u model_sha256=%s\n", model.samples, epochs, sha_hex);
    exit_code = ARKHE_CLI_EXIT_NOMINAL;

cleanup:
    idx_images_free(&images);
    idx_labels_free(&labels);
    return exit_code;
}

static int cmd_verify(int argc, char **argv) {
    const char *model_path = NULL;

    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--model") == 0) {
            if (model_path != NULL || i + 1 >= argc) {
                fprintf(stderr, "erro: argumento --model inválido ou duplicado\n");
                return ARKHE_CLI_EXIT_ERROR;
            }
            model_path = argv[++i];
        } else {
            fprintf(stderr, "erro: opção desconhecida em verify: '%s'\n", argv[i]);
            return ARKHE_CLI_EXIT_ERROR;
        }
    }

    if (model_path == NULL) {
        fprintf(stderr, "erro: verify exige --model\n");
        return ARKHE_CLI_EXIT_ERROR;
    }

    arkhe_hog_model_t model;
    if (!load_model_file(model_path, &model)) {
        return ARKHE_CLI_EXIT_ERROR;
    }

    char sha_hex[ARKHE_HOG_SHA256_LEN * 2 + 1];
    format_sha256_hex(model.model_sha256, sha_hex);
    printf("status=OK samples=%u model_sha256=%s\n", model.samples, sha_hex);
    return ARKHE_CLI_EXIT_NOMINAL;
}

static int cmd_classify(int argc, char **argv) {
    const char *model_path = NULL;
    const char *images_path = NULL;
    uint32_t index = 0U;
    int32_t min_margin = 1;
    bool has_index = false;
    bool has_margin = false;

    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--model") == 0) {
            if (model_path != NULL || i + 1 >= argc) {
                fprintf(stderr, "erro: argumento --model inválido ou duplicado\n");
                return ARKHE_CLI_EXIT_ERROR;
            }
            model_path = argv[++i];
        } else if (strcmp(argv[i], "--images") == 0) {
            if (images_path != NULL || i + 1 >= argc) {
                fprintf(stderr, "erro: argumento --images inválido ou duplicado\n");
                return ARKHE_CLI_EXIT_ERROR;
            }
            images_path = argv[++i];
        } else if (strcmp(argv[i], "--index") == 0) {
            if (has_index || i + 1 >= argc || !parse_u32_strict(argv[i + 1], &index)) {
                fprintf(stderr, "erro: argumento --index inválido\n");
                return ARKHE_CLI_EXIT_ERROR;
            }
            has_index = true;
            i++;
        } else if (strcmp(argv[i], "--min-margin") == 0) {
            if (has_margin || i + 1 >= argc || !parse_i32_nonneg_strict(argv[i + 1], &min_margin)) {
                fprintf(stderr, "erro: argumento --min-margin inválido\n");
                return ARKHE_CLI_EXIT_ERROR;
            }
            has_margin = true;
            i++;
        } else {
            fprintf(stderr, "erro: opção desconhecida em classify: '%s'\n", argv[i]);
            return ARKHE_CLI_EXIT_ERROR;
        }
    }

    if (model_path == NULL || images_path == NULL) {
        fprintf(stderr, "erro: classify exige --model e --images\n");
        return ARKHE_CLI_EXIT_ERROR;
    }

    arkhe_hog_model_t model;
    if (!load_model_file(model_path, &model)) {
        return ARKHE_CLI_EXIT_ERROR;
    }

    idx_images_t images;
    memset(&images, 0, sizeof(images));
    if (!load_idx3_images(images_path, &images)) {
        return ARKHE_CLI_EXIT_ERROR;
    }

    int exit_code = ARKHE_CLI_EXIT_ERROR;
    if (index >= images.count) {
        fprintf(
            stderr,
            "erro: índice %u fora do intervalo [0, %u)\n",
            index,
            images.count
        );
        goto cleanup;
    }

    const uint8_t *img = &images.pixels[(size_t)index * (size_t)ARKHE_HOG_IMG_SIZE];
    arkhe_perc_decision_t decision;
    arkhe_perc_status_t st = arkhe_hog_classify(&model, img, min_margin, &decision);

    char sha_hex[ARKHE_HOG_SHA256_LEN * 2 + 1];
    format_sha256_hex(decision.model_sha256, sha_hex);

    printf(
        "predicted_digit=%u runner_up_digit=%u top_score=%d runner_up_score=%d margin=%d gate_state=%s model_sha256=%s\n",
        (unsigned)decision.predicted_digit,
        (unsigned)decision.runner_up_digit,
        decision.top_score,
        decision.runner_up_score,
        decision.margin,
        gate_state_str(decision.gate_state),
        sha_hex
    );

    if (st == ARKHE_PERC_OK) {
        exit_code = ARKHE_CLI_EXIT_NOMINAL;
    } else if (st == ARKHE_PERC_DEFER_LOW_MARGIN) {
        exit_code = ARKHE_CLI_EXIT_DEFER_LOW_MARGIN;
    } else {
        fprintf(stderr, "erro: falha na classificação: %s\n", arkhe_perc_status_str(st));
        exit_code = ARKHE_CLI_EXIT_ERROR;
    }

cleanup:
    idx_images_free(&images);
    return exit_code;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        print_usage(stderr);
        return ARKHE_CLI_EXIT_ERROR;
    }

    if (strcmp(argv[1], "train") == 0) {
        return cmd_train(argc, argv);
    }
    if (strcmp(argv[1], "verify") == 0) {
        return cmd_verify(argc, argv);
    }
    if (strcmp(argv[1], "classify") == 0) {
        return cmd_classify(argc, argv);
    }

    fprintf(stderr, "erro: subcomando desconhecido '%s'\n", argv[1]);
    print_usage(stderr);
    return ARKHE_CLI_EXIT_ERROR;
}
