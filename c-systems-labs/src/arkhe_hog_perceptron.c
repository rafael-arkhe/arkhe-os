#include "arkhe_hog_perceptron.h"

#include <limits.h>
#include <string.h>

/* Magic binário do formato serializado ("AHOG") */
static const uint8_t ARKHE_HOG_MAGIC[4] = {0x41U, 0x48U, 0x4FU, 0x47U};

/* ========================================================================= */
/* Aritmética inteira verificada (zero signed integer overflow UB)           */
/* ========================================================================= */

static bool checked_add_i32(int32_t a, int32_t b, int32_t *out) {
    if ((b > 0 && a > INT32_MAX - b) || (b < 0 && a < INT32_MIN - b)) {
        return false;
    }
    *out = a + b;
    return true;
}

static bool checked_sub_i32(int32_t a, int32_t b, int32_t *out) {
    if ((b < 0 && a > INT32_MAX + b) || (b > 0 && a < INT32_MIN + b)) {
        return false;
    }
    *out = a - b;
    return true;
}

static bool checked_mul_i32(int32_t a, int32_t b, int32_t *out) {
    int64_t prod = (int64_t)a * (int64_t)b;
    if (prod > (int64_t)INT32_MAX || prod < (int64_t)INT32_MIN) {
        return false;
    }
    *out = (int32_t)prod;
    return true;
}

static int16_t clamp_weight(int32_t value) {
    if (value < ARKHE_HOG_WEIGHT_MIN) {
        return (int16_t)ARKHE_HOG_WEIGHT_MIN;
    }
    if (value > ARKHE_HOG_WEIGHT_MAX) {
        return (int16_t)ARKHE_HOG_WEIGHT_MAX;
    }
    return (int16_t)value;
}

/* ========================================================================= */
/* Codificação canônica little-endian                                        */
/* ========================================================================= */

static void write_u16_le(uint8_t dst[2], uint16_t v) {
    dst[0] = (uint8_t)(v & 0xFFU);
    dst[1] = (uint8_t)((v >> 8U) & 0xFFU);
}

static uint16_t read_u16_le(const uint8_t src[2]) {
    return (uint16_t)((uint16_t)src[0] | ((uint16_t)src[1] << 8U));
}

static int16_t u16_to_i16(uint16_t u) {
    if (u <= 32767U) {
        return (int16_t)u;
    }
    return (int16_t)((int32_t)u - 65536);
}

static void write_u32_le(uint8_t dst[4], uint32_t v) {
    dst[0] = (uint8_t)(v & 0xFFU);
    dst[1] = (uint8_t)((v >> 8U) & 0xFFU);
    dst[2] = (uint8_t)((v >> 16U) & 0xFFU);
    dst[3] = (uint8_t)((v >> 24U) & 0xFFU);
}

static uint32_t read_u32_le(const uint8_t src[4]) {
    return ((uint32_t)src[0]) |
           ((uint32_t)src[1] << 8U) |
           ((uint32_t)src[2] << 16U) |
           ((uint32_t)src[3] << 24U);
}

/* ========================================================================= */
/* SHA-256 puro em C11 (FIPS 180-4), auto-contido e sem estado global        */
/* ========================================================================= */

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t data[64];
    size_t datalen;
} arkhe_sha256_ctx_t;

static const uint32_t SHA256_K[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
    0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
    0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
    0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
    0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
    0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
    0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
    0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
    0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};

static uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32U - n));
}

static void sha256_transform(arkhe_sha256_ctx_t *ctx, const uint8_t block[64]) {
    uint32_t m[64];
    for (size_t i = 0; i < 16; i++) {
        size_t j = i * 4U;
        m[i] = ((uint32_t)block[j] << 24U) |
               ((uint32_t)block[j + 1U] << 16U) |
               ((uint32_t)block[j + 2U] << 8U) |
               ((uint32_t)block[j + 3U]);
    }
    for (size_t i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(m[i - 15U], 7U) ^ rotr32(m[i - 15U], 18U) ^ (m[i - 15U] >> 3U);
        uint32_t s1 = rotr32(m[i - 2U], 17U) ^ rotr32(m[i - 2U], 19U) ^ (m[i - 2U] >> 10U);
        m[i] = m[i - 16U] + s0 + m[i - 7U] + s1;
    }

    uint32_t a = ctx->state[0];
    uint32_t b = ctx->state[1];
    uint32_t c = ctx->state[2];
    uint32_t d = ctx->state[3];
    uint32_t e = ctx->state[4];
    uint32_t f = ctx->state[5];
    uint32_t g = ctx->state[6];
    uint32_t h = ctx->state[7];

    for (size_t i = 0; i < 64; i++) {
        uint32_t S1 = rotr32(e, 6U) ^ rotr32(e, 11U) ^ rotr32(e, 25U);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + SHA256_K[i] + m[i];
        uint32_t S0 = rotr32(a, 2U) ^ rotr32(a, 13U) ^ rotr32(a, 22U);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

static void sha256_init(arkhe_sha256_ctx_t *ctx) {
    ctx->datalen = 0U;
    ctx->bitlen = 0U;
    ctx->state[0] = 0x6a09e667U;
    ctx->state[1] = 0xbb67ae85U;
    ctx->state[2] = 0x3c6ef372U;
    ctx->state[3] = 0xa54ff53aU;
    ctx->state[4] = 0x510e527fU;
    ctx->state[5] = 0x9b05688cU;
    ctx->state[6] = 0x1f83d9abU;
    ctx->state[7] = 0x5be0cd19U;
}

static void sha256_update(arkhe_sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; i++) {
        ctx->data[ctx->datalen] = data[i];
        ctx->datalen++;
        if (ctx->datalen == 64U) {
            sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512U;
            ctx->datalen = 0U;
        }
    }
}

static void sha256_final(arkhe_sha256_ctx_t *ctx, uint8_t hash[ARKHE_HOG_SHA256_LEN]) {
    size_t i = ctx->datalen;

    if (ctx->datalen < 56U) {
        ctx->data[i++] = 0x80U;
        while (i < 56U) {
            ctx->data[i++] = 0x00U;
        }
    } else {
        ctx->data[i++] = 0x80U;
        while (i < 64U) {
            ctx->data[i++] = 0x00U;
        }
        sha256_transform(ctx, ctx->data);
        memset(ctx->data, 0, 56U);
    }

    ctx->bitlen += (uint64_t)ctx->datalen * 8U;
    ctx->data[63] = (uint8_t)(ctx->bitlen & 0xFFU);
    ctx->data[62] = (uint8_t)((ctx->bitlen >> 8U) & 0xFFU);
    ctx->data[61] = (uint8_t)((ctx->bitlen >> 16U) & 0xFFU);
    ctx->data[60] = (uint8_t)((ctx->bitlen >> 24U) & 0xFFU);
    ctx->data[59] = (uint8_t)((ctx->bitlen >> 32U) & 0xFFU);
    ctx->data[58] = (uint8_t)((ctx->bitlen >> 40U) & 0xFFU);
    ctx->data[57] = (uint8_t)((ctx->bitlen >> 48U) & 0xFFU);
    ctx->data[56] = (uint8_t)((ctx->bitlen >> 56U) & 0xFFU);
    sha256_transform(ctx, ctx->data);

    for (size_t w = 0; w < 8U; w++) {
        hash[w * 4U] = (uint8_t)((ctx->state[w] >> 24U) & 0xFFU);
        hash[w * 4U + 1U] = (uint8_t)((ctx->state[w] >> 16U) & 0xFFU);
        hash[w * 4U + 2U] = (uint8_t)((ctx->state[w] >> 8U) & 0xFFU);
        hash[w * 4U + 3U] = (uint8_t)(ctx->state[w] & 0xFFU);
    }
}

static bool ct_equal_sha256(
    const uint8_t a[ARKHE_HOG_SHA256_LEN],
    const uint8_t b[ARKHE_HOG_SHA256_LEN]
) {
    uint8_t diff = 0U;
    for (size_t i = 0; i < ARKHE_HOG_SHA256_LEN; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0U;
}

/* ========================================================================= */
/* Extração determinística de features HOG (28x28 -> 512 bins)               */
/* ========================================================================= */

static void hog_vote(int32_t *p, int32_t amount, int32_t u, int32_t v) {
    p[0] += amount * (4 - u) * (4 - v);
    p[8] += amount * u * (4 - v);
    p[64] += amount * (4 - u) * v;
    p[72] += amount * u * v;
}

arkhe_perc_status_t arkhe_hog_extract_features(
    const uint8_t image[ARKHE_HOG_IMG_SIZE],
    int16_t out_features[ARKHE_HOG_BINS]
) {
    if (image == NULL || out_features == NULL) {
        return ARKHE_PERC_ERR_NULL;
    }

    int32_t hist[ARKHE_HOG_BINS];
    memset(hist, 0, sizeof(hist));

    for (int32_t y = 1; y < ARKHE_HOG_IMG_HEIGHT - 1; y++) {
        int32_t cy = y / 4;
        int32_t v = y % 4;
        for (int32_t x = 1; x < ARKHE_HOG_IMG_WIDTH - 1; x++) {
            size_t idx = (size_t)y * ARKHE_HOG_IMG_WIDTH + (size_t)x;
            int32_t dx = (int32_t)image[idx + 1U] - (int32_t)image[idx - 1U];
            int32_t dy = (int32_t)image[idx + ARKHE_HOG_IMG_WIDTH] -
                         (int32_t)image[idx - ARKHE_HOG_IMG_WIDTH];

            int32_t cx = x / 4;
            int32_t u = x % 4;
            size_t base = (size_t)(cy * 8 + cx) * 8U;

            /* Direções cardeais: leste (0) / oeste (4) e sul (2) / norte (6) */
            int32_t mag_ew = ((dx >= 0) ? dx : -dx) / 4;
            if (mag_ew > 0) {
                size_t ori_ew = (dx >= 0) ? 0U : 4U;
                hog_vote(&hist[base + ori_ew], mag_ew, u, v);
            }

            int32_t mag_sn = ((dy >= 0) ? dy : -dy) / 4;
            if (mag_sn > 0) {
                size_t ori_sn = (dy >= 0) ? 2U : 6U;
                hog_vote(&hist[base + ori_sn], mag_sn, u, v);
            }

            /* Direções diagonais: sudeste (1) / noroeste (5) e sudoeste (3) / nordeste (7) */
            int32_t d1 = dx + dy;
            int32_t mag_d1 = ((d1 >= 0) ? d1 : -d1) / 4;
            if (mag_d1 > 0) {
                size_t ori_d1 = (d1 >= 0) ? 1U : 5U;
                hog_vote(&hist[base + ori_d1], mag_d1, u, v);
            }

            int32_t d2 = dy - dx;
            int32_t mag_d2 = ((d2 >= 0) ? d2 : -d2) / 4;
            if (mag_d2 > 0) {
                size_t ori_d2 = (d2 >= 0) ? 3U : 7U;
                hog_vote(&hist[base + ori_d2], mag_d2, u, v);
            }
        }
    }

    for (size_t i = 0; i < ARKHE_HOG_BINS; i++) {
        int32_t h = hist[i];
        int32_t norm = 15 - (8191 / (h + 512));
        out_features[i] = (int16_t)norm;
    }

    return ARKHE_PERC_OK;
}

/* ========================================================================= */
/* Produto escalar verificado e auxiliares fail-closed                       */
/* ========================================================================= */

static arkhe_perc_status_t compute_scores_checked(
    const int16_t *weights,
    const int16_t features[ARKHE_HOG_BINS],
    int32_t out_scores[ARKHE_HOG_DIGITS]
) {
    for (size_t d = 0; d < ARKHE_HOG_DIGITS; d++) {
        int32_t acc = 0;
        for (size_t i = 0; i < ARKHE_HOG_BINS; i++) {
            int32_t term = 0;
            int16_t w = weights[i * ARKHE_HOG_DIGITS + d];
            if (!checked_mul_i32((int32_t)features[i], (int32_t)w, &term)) {
                return ARKHE_PERC_ERR_OVERFLOW;
            }
            if (!checked_add_i32(acc, term, &acc)) {
                return ARKHE_PERC_ERR_OVERFLOW;
            }
        }
        out_scores[d] = acc;
    }
    return ARKHE_PERC_OK;
}

static void set_decision_fault(arkhe_perc_decision_t *decision, arkhe_perc_status_t status) {
    memset(decision, 0, sizeof(*decision));
    decision->status = status;
    decision->gate_state = ARKHE_PERC_GATE_FAULT_CLOSED;
}

/* ========================================================================= */
/* Treinamento do perceptron inteiro com acumuladores int32_t                */
/* ========================================================================= */

arkhe_perc_status_t arkhe_hog_trainer_init(
    arkhe_hog_trainer_t *trainer,
    int32_t train_margin
) {
    if (trainer == NULL) {
        return ARKHE_PERC_ERR_NULL;
    }
    memset(trainer, 0, sizeof(*trainer));
    trainer->train_margin =
        (train_margin > 0) ? train_margin : ARKHE_HOG_DEFAULT_TRAIN_MARGIN;
    return ARKHE_PERC_OK;
}

arkhe_perc_status_t arkhe_hog_trainer_step(
    arkhe_hog_trainer_t *trainer,
    const uint8_t image[ARKHE_HOG_IMG_SIZE],
    uint8_t label,
    bool *out_updated
) {
    if (out_updated != NULL) {
        *out_updated = false;
    }
    if (trainer == NULL || image == NULL) {
        return ARKHE_PERC_ERR_NULL;
    }
    if (label >= ARKHE_HOG_DIGITS) {
        return ARKHE_PERC_ERR_INVALID_LABEL;
    }

    int16_t features[ARKHE_HOG_BINS];
    arkhe_perc_status_t st = arkhe_hog_extract_features(image, features);
    if (st != ARKHE_PERC_OK) {
        return st;
    }

    int32_t scores[ARKHE_HOG_DIGITS];
    st = compute_scores_checked(&trainer->weights[0][0], features, scores);
    if (st != ARKHE_PERC_OK) {
        return st;
    }

    uint8_t rival = (label == 0U) ? 1U : 0U;
    for (uint8_t d = 0U; d < ARKHE_HOG_DIGITS; d++) {
        if (d != label && scores[d] > scores[rival]) {
            rival = d;
        }
    }

    int32_t gap = 0;
    if (!checked_sub_i32(scores[label], scores[rival], &gap)) {
        return ARKHE_PERC_ERR_OVERFLOW;
    }

    if (gap < trainer->train_margin) {
        for (size_t i = 0; i < ARKHE_HOG_BINS; i++) {
            int32_t h = (int32_t)features[i];
            int32_t w_label = (int32_t)trainer->weights[i][label] + h;
            int32_t w_rival = (int32_t)trainer->weights[i][rival] - h;
            trainer->weights[i][label] = clamp_weight(w_label);
            trainer->weights[i][rival] = clamp_weight(w_rival);
        }
        if (out_updated != NULL) {
            *out_updated = true;
        }
    }

    return ARKHE_PERC_OK;
}

arkhe_perc_status_t arkhe_hog_trainer_snapshot(arkhe_hog_trainer_t *trainer) {
    if (trainer == NULL) {
        return ARKHE_PERC_ERR_NULL;
    }
    if (trainer->samples >= (uint32_t)INT32_MAX) {
        return ARKHE_PERC_ERR_OVERFLOW;
    }

    /* Primeira passada: verifica overflow em todos os acumuladores antes de mutar */
    for (size_t i = 0; i < ARKHE_HOG_BINS; i++) {
        for (size_t d = 0; d < ARKHE_HOG_DIGITS; d++) {
            int32_t delta = (int32_t)trainer->weights[i][d] / 4;
            int32_t next_val = 0;
            if (!checked_add_i32(trainer->total[i][d], delta, &next_val)) {
                return ARKHE_PERC_ERR_OVERFLOW;
            }
        }
    }

    /* Segunda passada: aplica as somas já verificadas atomicamente */
    for (size_t i = 0; i < ARKHE_HOG_BINS; i++) {
        for (size_t d = 0; d < ARKHE_HOG_DIGITS; d++) {
            int32_t delta = (int32_t)trainer->weights[i][d] / 4;
            trainer->total[i][d] += delta;
        }
    }
    trainer->samples++;
    return ARKHE_PERC_OK;
}

arkhe_perc_status_t arkhe_hog_trainer_finalize(
    const arkhe_hog_trainer_t *trainer,
    arkhe_hog_model_t *out_model
) {
    if (out_model != NULL) {
        memset(out_model, 0, sizeof(*out_model));
    }
    if (trainer == NULL || out_model == NULL) {
        return ARKHE_PERC_ERR_NULL;
    }
    if (trainer->samples == 0U) {
        return ARKHE_PERC_ERR_INVALID_SAMPLES;
    }
    if (trainer->samples > (uint32_t)INT32_MAX) {
        return ARKHE_PERC_ERR_OVERFLOW;
    }

    int32_t denom = (int32_t)trainer->samples;
    for (size_t i = 0; i < ARKHE_HOG_BINS; i++) {
        for (size_t d = 0; d < ARKHE_HOG_DIGITS; d++) {
            int32_t avg = trainer->total[i][d] / denom;
            if (avg < (int32_t)INT16_MIN || avg > (int32_t)INT16_MAX) {
                memset(out_model, 0, sizeof(*out_model));
                return ARKHE_PERC_ERR_OVERFLOW;
            }
            out_model->weights[i][d] = (int16_t)avg;
        }
    }

    out_model->samples = trainer->samples;
    return arkhe_hog_model_compute_sha256(out_model, out_model->model_sha256);
}

/* ========================================================================= */
/* Integridade criptográfica SHA-256 canônica                                */
/* ========================================================================= */

arkhe_perc_status_t arkhe_hog_model_compute_sha256(
    const arkhe_hog_model_t *model,
    uint8_t out_sha256[ARKHE_HOG_SHA256_LEN]
) {
    if (model == NULL || out_sha256 == NULL) {
        return ARKHE_PERC_ERR_NULL;
    }

    arkhe_sha256_ctx_t ctx;
    sha256_init(&ctx);

    uint8_t samples_le[4];
    write_u32_le(samples_le, model->samples);
    sha256_update(&ctx, samples_le, sizeof(samples_le));

    for (size_t i = 0; i < ARKHE_HOG_BINS; i++) {
        uint8_t row_le[ARKHE_HOG_DIGITS * 2];
        for (size_t d = 0; d < ARKHE_HOG_DIGITS; d++) {
            write_u16_le(&row_le[d * 2U], (uint16_t)model->weights[i][d]);
        }
        sha256_update(&ctx, row_le, sizeof(row_le));
    }

    sha256_final(&ctx, out_sha256);
    return ARKHE_PERC_OK;
}

arkhe_perc_status_t arkhe_hog_model_verify_sha256(const arkhe_hog_model_t *model) {
    if (model == NULL) {
        return ARKHE_PERC_ERR_NULL;
    }
    uint8_t computed[ARKHE_HOG_SHA256_LEN];
    arkhe_perc_status_t st = arkhe_hog_model_compute_sha256(model, computed);
    if (st != ARKHE_PERC_OK) {
        return st;
    }
    if (!ct_equal_sha256(computed, model->model_sha256)) {
        return ARKHE_PERC_ERR_HASH_MISMATCH;
    }
    return ARKHE_PERC_OK;
}

/* ========================================================================= */
/* Inferência governada com gate fail-closed de margem mínima                */
/* ========================================================================= */

arkhe_perc_status_t arkhe_hog_classify_features(
    const arkhe_hog_model_t *model,
    const int16_t features[ARKHE_HOG_BINS],
    int32_t min_margin,
    arkhe_perc_decision_t *out_decision
) {
    if (out_decision == NULL) {
        return ARKHE_PERC_ERR_NULL;
    }
    if (model == NULL || features == NULL) {
        set_decision_fault(out_decision, ARKHE_PERC_ERR_NULL);
        return ARKHE_PERC_ERR_NULL;
    }
    if (model->samples == 0U) {
        set_decision_fault(out_decision, ARKHE_PERC_ERR_INVALID_SAMPLES);
        return ARKHE_PERC_ERR_INVALID_SAMPLES;
    }

    arkhe_perc_status_t st = arkhe_hog_model_verify_sha256(model);
    if (st != ARKHE_PERC_OK) {
        set_decision_fault(out_decision, st);
        return st;
    }

    int32_t scores[ARKHE_HOG_DIGITS];
    st = compute_scores_checked(&model->weights[0][0], features, scores);
    if (st != ARKHE_PERC_OK) {
        set_decision_fault(out_decision, st);
        return st;
    }

    uint8_t best = 0U;
    for (uint8_t d = 1U; d < ARKHE_HOG_DIGITS; d++) {
        if (scores[d] > scores[best]) {
            best = d;
        }
    }

    uint8_t runner_up = (best == 0U) ? 1U : 0U;
    for (uint8_t d = 0U; d < ARKHE_HOG_DIGITS; d++) {
        if (d != best && scores[d] > scores[runner_up]) {
            runner_up = d;
        }
    }

    int32_t margin = 0;
    if (!checked_sub_i32(scores[best], scores[runner_up], &margin)) {
        set_decision_fault(out_decision, ARKHE_PERC_ERR_OVERFLOW);
        return ARKHE_PERC_ERR_OVERFLOW;
    }

    memset(out_decision, 0, sizeof(*out_decision));
    out_decision->predicted_digit = best;
    out_decision->runner_up_digit = runner_up;
    out_decision->top_score = scores[best];
    out_decision->runner_up_score = scores[runner_up];
    out_decision->margin = margin;
    memcpy(out_decision->model_sha256, model->model_sha256, ARKHE_HOG_SHA256_LEN);

    if (margin < min_margin) {
        out_decision->status = ARKHE_PERC_DEFER_LOW_MARGIN;
        out_decision->gate_state = ARKHE_PERC_GATE_OFF_NOMINAL_DEFER;
        return ARKHE_PERC_DEFER_LOW_MARGIN;
    }

    out_decision->status = ARKHE_PERC_OK;
    out_decision->gate_state = ARKHE_PERC_GATE_NOMINAL;
    return ARKHE_PERC_OK;
}

arkhe_perc_status_t arkhe_hog_classify(
    const arkhe_hog_model_t *model,
    const uint8_t image[ARKHE_HOG_IMG_SIZE],
    int32_t min_margin,
    arkhe_perc_decision_t *out_decision
) {
    if (out_decision == NULL) {
        return ARKHE_PERC_ERR_NULL;
    }
    if (model == NULL || image == NULL) {
        set_decision_fault(out_decision, ARKHE_PERC_ERR_NULL);
        return ARKHE_PERC_ERR_NULL;
    }

    int16_t features[ARKHE_HOG_BINS];
    arkhe_perc_status_t st = arkhe_hog_extract_features(image, features);
    if (st != ARKHE_PERC_OK) {
        set_decision_fault(out_decision, st);
        return st;
    }

    return arkhe_hog_classify_features(model, features, min_margin, out_decision);
}

/* ========================================================================= */
/* Serialização e desserialização binária canônica em buffer                 */
/* ========================================================================= */

arkhe_perc_status_t arkhe_hog_model_serialize(
    const arkhe_hog_model_t *model,
    uint8_t *out_buf,
    size_t out_buf_size,
    size_t *out_written
) {
    if (out_written != NULL) {
        *out_written = 0U;
    }
    if (model == NULL || out_buf == NULL) {
        return ARKHE_PERC_ERR_NULL;
    }
    if (out_buf_size < (size_t)ARKHE_HOG_SERIALIZED_SIZE) {
        return ARKHE_PERC_ERR_INVALID_SIZE;
    }
    if (model->samples == 0U) {
        return ARKHE_PERC_ERR_INVALID_SAMPLES;
    }

    arkhe_perc_status_t st = arkhe_hog_model_verify_sha256(model);
    if (st != ARKHE_PERC_OK) {
        return st;
    }

    size_t pos = 0U;
    memcpy(&out_buf[pos], ARKHE_HOG_MAGIC, sizeof(ARKHE_HOG_MAGIC));
    pos += 4U;

    write_u32_le(&out_buf[pos], (uint32_t)ARKHE_HOG_FORMAT_VERSION);
    pos += 4U;

    write_u32_le(&out_buf[pos], (uint32_t)ARKHE_HOG_BINS);
    pos += 4U;

    write_u32_le(&out_buf[pos], (uint32_t)ARKHE_HOG_DIGITS);
    pos += 4U;

    write_u32_le(&out_buf[pos], model->samples);
    pos += 4U;

    for (size_t i = 0; i < ARKHE_HOG_BINS; i++) {
        for (size_t d = 0; d < ARKHE_HOG_DIGITS; d++) {
            write_u16_le(&out_buf[pos], (uint16_t)model->weights[i][d]);
            pos += 2U;
        }
    }

    memcpy(&out_buf[pos], model->model_sha256, ARKHE_HOG_SHA256_LEN);
    pos += ARKHE_HOG_SHA256_LEN;

    if (out_written != NULL) {
        *out_written = pos;
    }
    return ARKHE_PERC_OK;
}

arkhe_perc_status_t arkhe_hog_model_deserialize(
    const uint8_t *buf,
    size_t buf_size,
    arkhe_hog_model_t *out_model
) {
    if (out_model != NULL) {
        memset(out_model, 0, sizeof(*out_model));
    }
    if (buf == NULL || out_model == NULL) {
        return ARKHE_PERC_ERR_NULL;
    }
    if (buf_size != (size_t)ARKHE_HOG_SERIALIZED_SIZE) {
        return ARKHE_PERC_ERR_INVALID_SIZE;
    }

    if (memcmp(buf, ARKHE_HOG_MAGIC, sizeof(ARKHE_HOG_MAGIC)) != 0) {
        return ARKHE_PERC_ERR_INVALID_HEADER;
    }

    uint32_t version = read_u32_le(&buf[4]);
    uint32_t bins = read_u32_le(&buf[8]);
    uint32_t digits = read_u32_le(&buf[12]);
    if (version != (uint32_t)ARKHE_HOG_FORMAT_VERSION ||
        bins != (uint32_t)ARKHE_HOG_BINS ||
        digits != (uint32_t)ARKHE_HOG_DIGITS) {
        return ARKHE_PERC_ERR_INVALID_HEADER;
    }

    uint32_t samples = read_u32_le(&buf[16]);
    if (samples == 0U) {
        return ARKHE_PERC_ERR_INVALID_SAMPLES;
    }

    arkhe_hog_model_t candidate;
    memset(&candidate, 0, sizeof(candidate));
    candidate.samples = samples;

    size_t pos = (size_t)ARKHE_HOG_HEADER_SIZE;
    for (size_t i = 0; i < ARKHE_HOG_BINS; i++) {
        for (size_t d = 0; d < ARKHE_HOG_DIGITS; d++) {
            uint16_t raw = read_u16_le(&buf[pos]);
            candidate.weights[i][d] = u16_to_i16(raw);
            pos += 2U;
        }
    }

    memcpy(candidate.model_sha256, &buf[pos], ARKHE_HOG_SHA256_LEN);

    arkhe_perc_status_t st = arkhe_hog_model_verify_sha256(&candidate);
    if (st != ARKHE_PERC_OK) {
        memset(out_model, 0, sizeof(*out_model));
        return st;
    }

    *out_model = candidate;
    return ARKHE_PERC_OK;
}

const char *arkhe_perc_status_str(arkhe_perc_status_t status) {
    switch (status) {
        case ARKHE_PERC_OK:
            return "sucesso";
        case ARKHE_PERC_DEFER_LOW_MARGIN:
            return "deferido por margem abaixo do limiar mínimo";
        case ARKHE_PERC_ERR_NULL:
            return "argumento nulo";
        case ARKHE_PERC_ERR_INVALID_HEADER:
            return "cabeçalho binário inválido";
        case ARKHE_PERC_ERR_INVALID_SIZE:
            return "tamanho de buffer inválido";
        case ARKHE_PERC_ERR_INVALID_SAMPLES:
            return "contagem de amostras inválida (zero)";
        case ARKHE_PERC_ERR_HASH_MISMATCH:
            return "divergência de integridade SHA-256 do modelo";
        case ARKHE_PERC_ERR_OVERFLOW:
            return "estouro aritmético inteiro detectado";
        case ARKHE_PERC_ERR_INVALID_LABEL:
            return "rótulo de dígito fora do intervalo [0, 9]";
        default:
            return "status desconhecido";
    }
}
