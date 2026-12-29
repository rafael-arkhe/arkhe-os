#include "arkhe_hog_perceptron.h"
#include "test_framework.h"

#include <limits.h>
#include <string.h>

/* Gera padrões sintéticos 28x28 determinísticos distintos para cada dígito */
static void make_synthetic_digit_image(uint8_t digit, uint8_t out_img[ARKHE_HOG_IMG_SIZE]) {
    memset(out_img, 0, ARKHE_HOG_IMG_SIZE);

    /*
     * Cada dígito recebe traços geométricos distintos (barras horizontais,
     * verticais e diagonais em regiões diferentes da grade 28x28) para produzir
     * histogramas HOG fortemente separáveis de forma 100% determinística.
     */
    for (int y = 3; y <= 24; y++) {
        for (int x = 3; x <= 24; x++) {
            uint8_t val = 0;
            switch (digit) {
                case 0: /* Anel externo */
                    if ((x >= 6 && x <= 21) && (y == 5 || y == 6 || y == 21 || y == 22)) {
                        val = 240;
                    }
                    if ((y >= 5 && y <= 22) && (x == 6 || x == 7 || x == 20 || x == 21)) {
                        val = 240;
                    }
                    break;
                case 1: /* Barra vertical central */
                    if (x >= 13 && x <= 15 && y >= 4 && y <= 23) {
                        val = 250;
                    }
                    break;
                case 2: /* Barra horizontal superior + diagonal decrescente */
                    if ((y >= 5 && y <= 7 && x >= 6 && x <= 21) ||
                        (y >= 20 && y <= 22 && x >= 6 && x <= 21) ||
                        ((x + y) >= 26 && (x + y) <= 28 && y >= 7 && y <= 20)) {
                        val = 235;
                    }
                    break;
                case 3: /* Três barras horizontais à direita */
                    if ((x >= 8 && x <= 21) &&
                        (y == 5 || y == 6 || y == 13 || y == 14 || y == 21 || y == 22)) {
                        val = 240;
                    }
                    if (x >= 19 && x <= 21 && y >= 5 && y <= 22) {
                        val = 240;
                    }
                    break;
                case 4: /* L superior esquerdo + haste direita */
                    if ((x >= 6 && x <= 8 && y >= 5 && y <= 14) ||
                        (y >= 13 && y <= 15 && x >= 6 && x <= 21) ||
                        (x >= 18 && x <= 20 && y >= 5 && y <= 23)) {
                        val = 245;
                    }
                    break;
                case 5: /* S angular */
                    if ((y >= 5 && y <= 6 && x >= 6 && x <= 20) ||
                        (x >= 6 && x <= 8 && y >= 5 && y <= 14) ||
                        (y >= 13 && y <= 14 && x >= 6 && x <= 20) ||
                        (x >= 18 && x <= 20 && y >= 13 && y <= 22) ||
                        (y >= 21 && y <= 22 && x >= 6 && x <= 20)) {
                        val = 240;
                    }
                    break;
                case 6: /* Haste esquerda + bloco inferior */
                    if ((x >= 6 && x <= 8 && y >= 5 && y <= 22) ||
                        (y >= 14 && y <= 22 && x >= 6 && x <= 19 &&
                         (y == 14 || y == 15 || y == 21 || y == 22 || x == 18 || x == 19))) {
                        val = 240;
                    }
                    break;
                case 7: /* Topo horizontal + diagonal longa */
                    if ((y >= 5 && y <= 7 && x >= 5 && x <= 22) ||
                        ((27 - x - y) >= -1 && (27 - x - y) <= 1 && y >= 7 && y <= 23)) {
                        val = 250;
                    }
                    break;
                case 8: /* Cruz diagonal X */
                    if ((x - y >= -1 && x - y <= 1) || (x + y >= 26 && x + y <= 28)) {
                        val = 240;
                    }
                    break;
                case 9: /* Bloco superior + haste direita */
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

static int train_deterministic_synthetic_model(arkhe_hog_model_t *out_model) {
    arkhe_hog_trainer_t trainer;
    TEST_ASSERT_EQ_INT(ARKHE_PERC_OK, arkhe_hog_trainer_init(&trainer, ARKHE_HOG_DEFAULT_TRAIN_MARGIN));

    uint8_t images[ARKHE_HOG_DIGITS][ARKHE_HOG_IMG_SIZE];
    for (uint8_t d = 0; d < ARKHE_HOG_DIGITS; d++) {
        make_synthetic_digit_image(d, images[d]);
    }

    for (int epoch = 0; epoch < 12; epoch++) {
        for (uint8_t d = 0; d < ARKHE_HOG_DIGITS; d++) {
            bool updated = false;
            TEST_ASSERT_EQ_INT(
                ARKHE_PERC_OK,
                arkhe_hog_trainer_step(&trainer, images[d], d, &updated)
            );
        }
        TEST_ASSERT_EQ_INT(ARKHE_PERC_OK, arkhe_hog_trainer_snapshot(&trainer));
    }

    TEST_ASSERT_EQ_INT(12, trainer.samples);
    TEST_ASSERT_EQ_INT(ARKHE_PERC_OK, arkhe_hog_trainer_finalize(&trainer, out_model));
    TEST_ASSERT_EQ_INT(12, out_model->samples);
    TEST_ASSERT_EQ_INT(ARKHE_PERC_OK, arkhe_hog_model_verify_sha256(out_model));
    return 0;
}

static int test_consumer_low_margin_defers_fail_closed(void) {
    arkhe_hog_model_t model;
    if (train_deterministic_synthetic_model(&model) != 0) {
        return 1;
    }

    uint8_t img[ARKHE_HOG_IMG_SIZE];
    make_synthetic_digit_image(1, img);

    /* Primeiro obtém a margem nominal para escolher um limiar estritamente maior */
    arkhe_perc_decision_t nominal;
    TEST_ASSERT_EQ_INT(ARKHE_PERC_OK, arkhe_hog_classify(&model, img, 1, &nominal));
    TEST_ASSERT_EQ_INT(ARKHE_PERC_GATE_NOMINAL, nominal.gate_state);
    TEST_ASSERT(nominal.margin > 0);

    /* Exige margem superior à margem observada -> deve diferir em modo Off-nominal */
    int32_t strict_min_margin = nominal.margin + 1;
    arkhe_perc_decision_t deferred;
    TEST_ASSERT_EQ_INT(
        ARKHE_PERC_DEFER_LOW_MARGIN,
        arkhe_hog_classify(&model, img, strict_min_margin, &deferred)
    );
    TEST_ASSERT_EQ_INT(ARKHE_PERC_DEFER_LOW_MARGIN, deferred.status);
    TEST_ASSERT_EQ_INT(ARKHE_PERC_GATE_OFF_NOMINAL_DEFER, deferred.gate_state);
    TEST_ASSERT_EQ_INT(nominal.margin, deferred.margin);
    TEST_ASSERT(memcmp(deferred.model_sha256, model.model_sha256, ARKHE_HOG_SHA256_LEN) == 0);

    /* Imagem toda zerada produz margem 0 e deve diferir para qualquer min_margin >= 1 */
    uint8_t blank[ARKHE_HOG_IMG_SIZE];
    memset(blank, 0, sizeof(blank));
    arkhe_perc_decision_t blank_dec;
    TEST_ASSERT_EQ_INT(
        ARKHE_PERC_DEFER_LOW_MARGIN,
        arkhe_hog_classify(&model, blank, 1, &blank_dec)
    );
    TEST_ASSERT_EQ_INT(0, blank_dec.margin);
    TEST_ASSERT_EQ_INT(ARKHE_PERC_GATE_OFF_NOMINAL_DEFER, blank_dec.gate_state);
    return 0;
}

static int test_consumer_model_sha256_tamper_rejected(void) {
    arkhe_hog_model_t model;
    if (train_deterministic_synthetic_model(&model) != 0) {
        return 1;
    }

    uint8_t serialized[ARKHE_HOG_SERIALIZED_SIZE];
    size_t written = 0;
    TEST_ASSERT_EQ_INT(
        ARKHE_PERC_OK,
        arkhe_hog_model_serialize(&model, serialized, sizeof(serialized), &written)
    );
    TEST_ASSERT_EQ_INT(ARKHE_HOG_SERIALIZED_SIZE, written);

    /* 1) Adulteração de 1 bit na região de pesos do buffer serializado */
    uint8_t tampered_weights_buf[ARKHE_HOG_SERIALIZED_SIZE];
    memcpy(tampered_weights_buf, serialized, sizeof(serialized));
    tampered_weights_buf[ARKHE_HOG_HEADER_SIZE + 42] ^= 0x01U;

    arkhe_hog_model_t decoded;
    TEST_ASSERT_EQ_INT(
        ARKHE_PERC_ERR_HASH_MISMATCH,
        arkhe_hog_model_deserialize(tampered_weights_buf, sizeof(tampered_weights_buf), &decoded)
    );

    /* 2) Adulteração de 1 bit no digest model_sha256 serializado */
    uint8_t tampered_hash_buf[ARKHE_HOG_SERIALIZED_SIZE];
    memcpy(tampered_hash_buf, serialized, sizeof(serialized));
    tampered_hash_buf[ARKHE_HOG_SERIALIZED_SIZE - 1] ^= 0x80U;

    TEST_ASSERT_EQ_INT(
        ARKHE_PERC_ERR_HASH_MISMATCH,
        arkhe_hog_model_deserialize(tampered_hash_buf, sizeof(tampered_hash_buf), &decoded)
    );

    /* 3) Adulteração de 1 bit nos pesos em memória antes de arkhe_hog_classify */
    arkhe_hog_model_t tampered_model = model;
    tampered_model.weights[10][3] ^= 1;

    uint8_t img[ARKHE_HOG_IMG_SIZE];
    make_synthetic_digit_image(3, img);
    arkhe_perc_decision_t decision;
    TEST_ASSERT_EQ_INT(
        ARKHE_PERC_ERR_HASH_MISMATCH,
        arkhe_hog_classify(&tampered_model, img, 1, &decision)
    );
    TEST_ASSERT_EQ_INT(ARKHE_PERC_ERR_HASH_MISMATCH, decision.status);
    TEST_ASSERT_EQ_INT(ARKHE_PERC_GATE_FAULT_CLOSED, decision.gate_state);
    return 0;
}

static int test_consumer_overflow_and_zero_samples_rejected(void) {
    /* 1) Finalização com samples == 0 deve falhar fechado */
    arkhe_hog_trainer_t trainer;
    arkhe_hog_model_t model;
    TEST_ASSERT_EQ_INT(ARKHE_PERC_OK, arkhe_hog_trainer_init(&trainer, 0));
    TEST_ASSERT_EQ_INT(
        ARKHE_PERC_ERR_INVALID_SAMPLES,
        arkhe_hog_trainer_finalize(&trainer, &model)
    );

    /* 2) Overflow no acumulador int32_t total[i][d] em snapshot sem UB */
    trainer.weights[0][0] = 400; /* v / 4 == 100 */
    trainer.total[0][0] = INT32_MAX - 50;
    TEST_ASSERT_EQ_INT(ARKHE_PERC_ERR_OVERFLOW, arkhe_hog_trainer_snapshot(&trainer));
    /* Estado não deve ter sido parcialmente mutado */
    TEST_ASSERT_EQ_INT(0, trainer.samples);
    TEST_ASSERT_EQ_INT(INT32_MAX - 50, trainer.total[0][0]);

    /* Underflow negativo no acumulador int32_t */
    trainer.weights[0][0] = -400; /* v / 4 == -100 */
    trainer.total[0][0] = INT32_MIN + 50;
    TEST_ASSERT_EQ_INT(ARKHE_PERC_ERR_OVERFLOW, arkhe_hog_trainer_snapshot(&trainer));
    TEST_ASSERT_EQ_INT(0, trainer.samples);

    /* 3) Overflow na inferência (acumulador score int32_t) deve falhar fechado */
    memset(&model, 0, sizeof(model));
    model.samples = 1;
    for (int i = 0; i < ARKHE_HOG_BINS; i++) {
        model.weights[i][0] = 30000;
    }
    TEST_ASSERT_EQ_INT(ARKHE_PERC_OK, arkhe_hog_model_compute_sha256(&model, model.model_sha256));

    int16_t huge_features[ARKHE_HOG_BINS];
    for (int i = 0; i < ARKHE_HOG_BINS; i++) {
        huge_features[i] = 30000;
    }
    arkhe_perc_decision_t decision;
    TEST_ASSERT_EQ_INT(
        ARKHE_PERC_ERR_OVERFLOW,
        arkhe_hog_classify_features(&model, huge_features, 1, &decision)
    );
    TEST_ASSERT_EQ_INT(ARKHE_PERC_ERR_OVERFLOW, decision.status);
    TEST_ASSERT_EQ_INT(ARKHE_PERC_GATE_FAULT_CLOSED, decision.gate_state);

    /* 4) Cabeçalho inválido, tamanho inválido e samples == 0 na desserialização */
    uint8_t valid_buf[ARKHE_HOG_SERIALIZED_SIZE];
    size_t written = 0;
    TEST_ASSERT_EQ_INT(
        ARKHE_PERC_OK,
        arkhe_hog_model_serialize(&model, valid_buf, sizeof(valid_buf), &written)
    );

    arkhe_hog_model_t out_model;
    TEST_ASSERT_EQ_INT(
        ARKHE_PERC_ERR_INVALID_SIZE,
        arkhe_hog_model_deserialize(valid_buf, sizeof(valid_buf) - 1, &out_model)
    );

    uint8_t bad_header[ARKHE_HOG_SERIALIZED_SIZE];
    memcpy(bad_header, valid_buf, sizeof(valid_buf));
    bad_header[0] = 'X';
    TEST_ASSERT_EQ_INT(
        ARKHE_PERC_ERR_INVALID_HEADER,
        arkhe_hog_model_deserialize(bad_header, sizeof(bad_header), &out_model)
    );

    uint8_t bad_version[ARKHE_HOG_SERIALIZED_SIZE];
    memcpy(bad_version, valid_buf, sizeof(valid_buf));
    bad_version[4] = 99;
    TEST_ASSERT_EQ_INT(
        ARKHE_PERC_ERR_INVALID_HEADER,
        arkhe_hog_model_deserialize(bad_version, sizeof(bad_version), &out_model)
    );

    uint8_t zero_samples_buf[ARKHE_HOG_SERIALIZED_SIZE];
    memcpy(zero_samples_buf, valid_buf, sizeof(valid_buf));
    /* Bytes 16..19 correspondem ao campo samples (uint32_t little-endian) */
    zero_samples_buf[16] = 0;
    zero_samples_buf[17] = 0;
    zero_samples_buf[18] = 0;
    zero_samples_buf[19] = 0;
    TEST_ASSERT_EQ_INT(
        ARKHE_PERC_ERR_INVALID_SAMPLES,
        arkhe_hog_model_deserialize(zero_samples_buf, sizeof(zero_samples_buf), &out_model)
    );

    return 0;
}

static int test_consumer_deterministic_hog_train_and_classify(void) {
    arkhe_hog_model_t model_a;
    arkhe_hog_model_t model_b;

    if (train_deterministic_synthetic_model(&model_a) != 0) {
        return 1;
    }
    if (train_deterministic_synthetic_model(&model_b) != 0) {
        return 1;
    }

    /* Determinismo bit-a-bit entre execuções repetidas de treinamento */
    TEST_ASSERT(memcmp(model_a.weights, model_b.weights, sizeof(model_a.weights)) == 0);
    TEST_ASSERT_EQ_INT(model_a.samples, model_b.samples);
    TEST_ASSERT(memcmp(model_a.model_sha256, model_b.model_sha256, ARKHE_HOG_SHA256_LEN) == 0);

    /* Roundtrip de serialização e desserialização */
    uint8_t buf[ARKHE_HOG_SERIALIZED_SIZE];
    size_t written = 0;
    TEST_ASSERT_EQ_INT(
        ARKHE_PERC_OK,
        arkhe_hog_model_serialize(&model_a, buf, sizeof(buf), &written)
    );
    TEST_ASSERT_EQ_INT(ARKHE_HOG_SERIALIZED_SIZE, written);

    arkhe_hog_model_t reloaded;
    TEST_ASSERT_EQ_INT(
        ARKHE_PERC_OK,
        arkhe_hog_model_deserialize(buf, written, &reloaded)
    );
    TEST_ASSERT(memcmp(model_a.weights, reloaded.weights, sizeof(model_a.weights)) == 0);
    TEST_ASSERT_EQ_INT(model_a.samples, reloaded.samples);
    TEST_ASSERT(memcmp(model_a.model_sha256, reloaded.model_sha256, ARKHE_HOG_SHA256_LEN) == 0);

    /* Classificação nominal idêntica bit-a-bit para todos os 10 dígitos sintéticos */
    for (uint8_t d = 0; d < ARKHE_HOG_DIGITS; d++) {
        uint8_t img[ARKHE_HOG_IMG_SIZE];
        make_synthetic_digit_image(d, img);

        arkhe_perc_decision_t dec1;
        arkhe_perc_decision_t dec2;
        TEST_ASSERT_EQ_INT(ARKHE_PERC_OK, arkhe_hog_classify(&model_a, img, 100, &dec1));
        TEST_ASSERT_EQ_INT(ARKHE_PERC_OK, arkhe_hog_classify(&reloaded, img, 100, &dec2));

        TEST_ASSERT_EQ_INT(d, dec1.predicted_digit);
        TEST_ASSERT_EQ_INT(ARKHE_PERC_OK, dec1.status);
        TEST_ASSERT_EQ_INT(ARKHE_PERC_GATE_NOMINAL, dec1.gate_state);
        TEST_ASSERT(dec1.margin >= 100);
        TEST_ASSERT(dec1.runner_up_digit != dec1.predicted_digit);
        TEST_ASSERT_EQ_INT(dec1.top_score - dec1.runner_up_score, dec1.margin);

        /* Identidade bit-a-bit entre execução original e modelo recarregado */
        TEST_ASSERT(memcmp(&dec1, &dec2, sizeof(dec1)) == 0);
    }

    return 0;
}

static int test_null_args_and_invalid_label_fail_closed(void) {
    arkhe_hog_trainer_t trainer;
    arkhe_hog_model_t model;
    arkhe_perc_decision_t decision;
    uint8_t img[ARKHE_HOG_IMG_SIZE];
    int16_t features[ARKHE_HOG_BINS];
    memset(img, 0, sizeof(img));

    TEST_ASSERT_EQ_INT(ARKHE_PERC_ERR_NULL, arkhe_hog_extract_features(NULL, features));
    TEST_ASSERT_EQ_INT(ARKHE_PERC_ERR_NULL, arkhe_hog_extract_features(img, NULL));
    TEST_ASSERT_EQ_INT(ARKHE_PERC_ERR_NULL, arkhe_hog_trainer_init(NULL, 0));
    TEST_ASSERT_EQ_INT(ARKHE_PERC_OK, arkhe_hog_trainer_init(&trainer, 0));
    TEST_ASSERT_EQ_INT(
        ARKHE_PERC_ERR_INVALID_LABEL,
        arkhe_hog_trainer_step(&trainer, img, ARKHE_HOG_DIGITS, NULL)
    );
    TEST_ASSERT_EQ_INT(ARKHE_PERC_ERR_NULL, arkhe_hog_trainer_snapshot(NULL));
    TEST_ASSERT_EQ_INT(ARKHE_PERC_ERR_NULL, arkhe_hog_trainer_finalize(&trainer, NULL));
    TEST_ASSERT_EQ_INT(ARKHE_PERC_ERR_NULL, arkhe_hog_classify(NULL, img, 1, &decision));
    TEST_ASSERT_EQ_INT(ARKHE_PERC_GATE_FAULT_CLOSED, decision.gate_state);
    TEST_ASSERT_EQ_INT(ARKHE_PERC_ERR_NULL, arkhe_hog_classify(&model, img, 1, NULL));
    TEST_ASSERT(arkhe_perc_status_str(ARKHE_PERC_OK) != NULL);
    TEST_ASSERT(arkhe_perc_status_str(ARKHE_PERC_DEFER_LOW_MARGIN) != NULL);
    TEST_ASSERT(arkhe_perc_status_str(ARKHE_PERC_ERR_HASH_MISMATCH) != NULL);
    return 0;
}

int main(void) {
    RUN_TEST(test_consumer_low_margin_defers_fail_closed);
    RUN_TEST(test_consumer_model_sha256_tamper_rejected);
    RUN_TEST(test_consumer_overflow_and_zero_samples_rejected);
    RUN_TEST(test_consumer_deterministic_hog_train_and_classify);
    RUN_TEST(test_null_args_and_invalid_label_fail_closed);
    TEST_SUMMARY();
}
