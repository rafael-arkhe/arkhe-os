#ifndef ARKHE_C_LABS_HOG_PERCEPTRON_H
#define ARKHE_C_LABS_HOG_PERCEPTRON_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * Núcleo puro em C11 de extração HOG (28x28 -> 512 bins) e perceptron inteiro
 * determinístico, sem ponto flutuante, sem alocação dinâmica e sem E/S direta.
 */

/* Dimensões e limites canônicos do modelo e da serialização binária */
enum {
    ARKHE_HOG_IMG_WIDTH = 28,
    ARKHE_HOG_IMG_HEIGHT = 28,
    ARKHE_HOG_IMG_SIZE = ARKHE_HOG_IMG_WIDTH * ARKHE_HOG_IMG_HEIGHT,
    ARKHE_HOG_BINS = 8 * 8 * 8,
    ARKHE_HOG_DIGITS = 10,
    ARKHE_HOG_SHA256_LEN = 32,
    ARKHE_HOG_DEFAULT_TRAIN_MARGIN = 20000,
    ARKHE_HOG_WEIGHT_MIN = -2032,
    ARKHE_HOG_WEIGHT_MAX = 2032,
    ARKHE_HOG_FORMAT_VERSION = 1,
    ARKHE_HOG_HEADER_SIZE = 20,
    ARKHE_HOG_WEIGHTS_BYTES = ARKHE_HOG_BINS * ARKHE_HOG_DIGITS * 2,
    ARKHE_HOG_SERIALIZED_SIZE =
        ARKHE_HOG_HEADER_SIZE + ARKHE_HOG_WEIGHTS_BYTES + ARKHE_HOG_SHA256_LEN
};

/* Enum fechado de códigos de retorno fail-closed */
typedef enum {
    ARKHE_PERC_OK = 0,
    ARKHE_PERC_DEFER_LOW_MARGIN,
    ARKHE_PERC_ERR_NULL,
    ARKHE_PERC_ERR_INVALID_HEADER,
    ARKHE_PERC_ERR_INVALID_SIZE,
    ARKHE_PERC_ERR_INVALID_SAMPLES,
    ARKHE_PERC_ERR_HASH_MISMATCH,
    ARKHE_PERC_ERR_OVERFLOW,
    ARKHE_PERC_ERR_INVALID_LABEL
} arkhe_perc_status_t;

/* Estado do portão para integração com ActionGate e TRACE */
typedef enum {
    ARKHE_PERC_GATE_NOMINAL = 0,
    ARKHE_PERC_GATE_OFF_NOMINAL_DEFER,
    ARKHE_PERC_GATE_FAULT_CLOSED
} arkhe_perc_gate_state_t;

/* Decisão auditável emitida pela inferência fail-closed */
typedef struct {
    uint8_t predicted_digit;
    uint8_t runner_up_digit;
    int32_t top_score;
    int32_t runner_up_score;
    int32_t margin;
    arkhe_perc_status_t status;
    arkhe_perc_gate_state_t gate_state;
    uint8_t model_sha256[ARKHE_HOG_SHA256_LEN];
} arkhe_perc_decision_t;

/* Modelo imutável de tamanho fixo pronto para inferência e serialização */
typedef struct {
    int16_t weights[ARKHE_HOG_BINS][ARKHE_HOG_DIGITS];
    uint32_t samples;
    uint8_t model_sha256[ARKHE_HOG_SHA256_LEN];
} arkhe_hog_model_t;

/* Estado de treinamento de tamanho fixo com acumuladores int32_t verificados */
typedef struct {
    int16_t weights[ARKHE_HOG_BINS][ARKHE_HOG_DIGITS];
    int32_t total[ARKHE_HOG_BINS][ARKHE_HOG_DIGITS];
    uint32_t samples;
    int32_t train_margin;
} arkhe_hog_trainer_t;

/*
 * Extrai o histograma HOG determinístico (512 bins normalizados em [0, 15])
 * a partir de uma imagem 28x28 em escala de cinza (8 bits por pixel).
 */
arkhe_perc_status_t arkhe_hog_extract_features(
    const uint8_t image[ARKHE_HOG_IMG_SIZE],
    int16_t out_features[ARKHE_HOG_BINS]
);

/*
 * Inicializa o estado de treinamento zerando pesos, acumuladores e amostras.
 * Se train_margin <= 0, adota ARKHE_HOG_DEFAULT_TRAIN_MARGIN.
 */
arkhe_perc_status_t arkhe_hog_trainer_init(
    arkhe_hog_trainer_t *trainer,
    int32_t train_margin
);

/*
 * Executa um passo determinístico do perceptron inteiro sobre uma imagem 28x28
 * e rótulo em [0, 9], atualizando pesos com saturação em [-2032, 2032] quando
 * (score[label] - score[rival]) < train_margin.
 */
arkhe_perc_status_t arkhe_hog_trainer_step(
    arkhe_hog_trainer_t *trainer,
    const uint8_t image[ARKHE_HOG_IMG_SIZE],
    uint8_t label,
    bool *out_updated
);

/*
 * Registra uma captura (snapshot) dos pesos atuais nos acumuladores int32_t
 * (total[i][d] += weights[i][d] / 4, truncado em direção a zero) e incrementa
 * samples com verificação estrita de overflow antes de mutar o estado.
 */
arkhe_perc_status_t arkhe_hog_trainer_snapshot(arkhe_hog_trainer_t *trainer);

/*
 * Finaliza o treinamento calculando a média inteira dos acumuladores sobre
 * samples (> 0) e preenchendo model_sha256 canônico do modelo resultante.
 */
arkhe_perc_status_t arkhe_hog_trainer_finalize(
    const arkhe_hog_trainer_t *trainer,
    arkhe_hog_model_t *out_model
);

/*
 * Classifica diretamente um vetor de 512 features com validação prévia de
 * integridade (samples > 0 e model_sha256), aritmética int32_t verificada e
 * gate fail-closed de margem mínima.
 */
arkhe_perc_status_t arkhe_hog_classify_features(
    const arkhe_hog_model_t *model,
    const int16_t features[ARKHE_HOG_BINS],
    int32_t min_margin,
    arkhe_perc_decision_t *out_decision
);

/*
 * Extrai features HOG de uma imagem 28x28 e executa a classificação governada.
 * Em qualquer erro, preenche out_decision->gate_state = ARKHE_PERC_GATE_FAULT_CLOSED.
 * Quando margin < min_margin, retorna ARKHE_PERC_DEFER_LOW_MARGIN e
 * out_decision->gate_state = ARKHE_PERC_GATE_OFF_NOMINAL_DEFER.
 */
arkhe_perc_status_t arkhe_hog_classify(
    const arkhe_hog_model_t *model,
    const uint8_t image[ARKHE_HOG_IMG_SIZE],
    int32_t min_margin,
    arkhe_perc_decision_t *out_decision
);

/*
 * Calcula o digest SHA-256 canônico em ordem little-endian sobre samples e
 * weights[512][10] de um modelo.
 */
arkhe_perc_status_t arkhe_hog_model_compute_sha256(
    const arkhe_hog_model_t *model,
    uint8_t out_sha256[ARKHE_HOG_SHA256_LEN]
);

/*
 * Verifica em tempo constante se model->model_sha256 corresponde ao SHA-256
 * canônico recalculado sobre samples e weights.
 */
arkhe_perc_status_t arkhe_hog_model_verify_sha256(const arkhe_hog_model_t *model);

/*
 * Serializa o modelo em formato binário canônico little-endian com cabeçalho
 * (magic, versão, dimensões, samples), pesos e model_sha256.
 */
arkhe_perc_status_t arkhe_hog_model_serialize(
    const arkhe_hog_model_t *model,
    uint8_t *out_buf,
    size_t out_buf_size,
    size_t *out_written
);

/*
 * Desserializa um buffer binário validando tamanho exato, magic, versão,
 * dimensões, samples > 0 e integridade via model_sha256.
 */
arkhe_perc_status_t arkhe_hog_model_deserialize(
    const uint8_t *buf,
    size_t buf_size,
    arkhe_hog_model_t *out_model
);

/*
 * Retorna descrição legível em pt-BR para o código de status.
 */
const char *arkhe_perc_status_str(arkhe_perc_status_t status);

#endif /* ARKHE_C_LABS_HOG_PERCEPTRON_H */
