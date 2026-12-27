#ifndef ARKHE_C_LABS_HTTP_SERVER_H
#define ARKHE_C_LABS_HTTP_SERVER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Limites explícitos fail-closed do parser e servidor HTTP/1.1 */
enum {
    HTTP_MAX_REQUEST_LINE = 2048,
    HTTP_MAX_METHOD_LEN = 16,
    HTTP_MAX_URI_LEN = 1024,
    HTTP_MAX_HEADERS = 32,
    HTTP_MAX_HEADER_NAME = 128,
    HTTP_MAX_HEADER_VALUE = 1024,
    HTTP_MAX_HEADER_BYTES = 8192,
    HTTP_MAX_BODY_BYTES = 65536,
    HTTP_MAX_RESPONSE_BODY = 65536
};

/* Enum fechado de códigos de retorno do parser e servidor */
typedef enum {
    HTTP_OK = 0,
    HTTP_ERR_NULL_ARG,
    HTTP_ERR_INCOMPLETE,
    HTTP_ERR_INVALID_CRLF,
    HTTP_ERR_BAD_REQUEST_LINE,
    HTTP_ERR_BAD_METHOD,
    HTTP_ERR_BAD_URI,
    HTTP_ERR_PATH_TRAVERSAL,
    HTTP_ERR_UNSUPPORTED_VERSION,
    HTTP_ERR_BAD_HEADER,
    HTTP_ERR_HEADERS_TOO_LARGE,
    HTTP_ERR_TOO_MANY_HEADERS,
    HTTP_ERR_SMUGGLING,
    HTTP_ERR_BAD_CONTENT_LENGTH,
    HTTP_ERR_BODY_TOO_LARGE,
    HTTP_ERR_SOCKET,
    HTTP_ERR_THREAD,
    HTTP_ERR_OOM,
    HTTP_ERR_STATE
} http_status_t;

/* Par nome/valor de cabeçalho HTTP */
typedef struct {
    char name[HTTP_MAX_HEADER_NAME];
    char value[HTTP_MAX_HEADER_VALUE];
} http_header_t;

/* Requisição HTTP/1.1 validada */
typedef struct {
    char method[HTTP_MAX_METHOD_LEN];
    char uri[HTTP_MAX_URI_LEN];
    http_header_t headers[HTTP_MAX_HEADERS];
    size_t header_count;
    bool has_content_length;
    size_t content_length;
    uint8_t *body;
    size_t body_len;
} http_request_t;

/* Resposta HTTP/1.1 construída pelo handler */
typedef struct {
    uint16_t status_code;
    char reason[64];
    char content_type[64];
    uint8_t body[HTTP_MAX_RESPONSE_BODY];
    size_t body_len;
} http_response_t;

/* Métricas compartilhadas protegidas por pthread_mutex_t */
typedef struct {
    uint64_t total_requests;
    uint64_t ok_responses;
    uint64_t error_responses;
    uint64_t rejected_smuggling;
    uint64_t active_connections;
} http_server_metrics_t;

/* Callback opcional de roteamento; se NULL, usa rotas padrão (/health, /echo). */
typedef void (*http_handler_fn)(
    const http_request_t *req,
    http_response_t *resp,
    void *user_ctx
);

/* Configuração de inicialização do servidor */
typedef struct {
    uint16_t port;              /* 0 para porta efêmera em 127.0.0.1 */
    uint32_t worker_count;      /* 1..16 (padrão 4 se 0) */
    uint32_t io_timeout_ms;     /* timeout SO_RCVTIMEO/SO_SNDTIMEO (padrão 2000 se 0) */
    http_handler_fn handler;    /* opcional */
    void *user_ctx;             /* opcional */
} http_server_config_t;

/* Estrutura opaca do servidor */
typedef struct http_server http_server_t;

/*
 * Analisa uma requisição HTTP/1.1 completa de forma fail-closed.
 * Rejeita smuggling (Content-Length duplicado ou Transfer-Encoding + Content-Length),
 * CRLF inválido, caracteres de controle, path traversal na URI e excesso de limites.
 * Em sucesso, o chamador deve liberar out_req com http_request_destroy().
 */
http_status_t http_parse_request(
    const uint8_t *raw,
    size_t raw_len,
    http_request_t *out_req,
    size_t *out_consumed
);

/* Libera recursos alocados em req (como body) e zera ponteiros. */
void http_request_destroy(http_request_t *req);

/* Cria e inicia o servidor POSIX em 127.0.0.1. */
http_status_t http_server_start(const http_server_config_t *cfg, http_server_t **out_server);

/* Retorna a porta efetivamente vinculada (útil quando cfg->port == 0). */
uint16_t http_server_port(const http_server_t *server);

/* Lê um snapshot consistente das métricas protegido por mutex. */
http_status_t http_server_get_metrics(
    http_server_t *server,
    http_server_metrics_t *out_metrics
);

/* Executa shutdown gracioso, aguarda todas as threads e libera recursos. */
http_status_t http_server_stop(http_server_t *server);

/* Retorna descrição legível em pt-BR para o código de status. */
const char *http_status_str(http_status_t status);

#endif /* ARKHE_C_LABS_HTTP_SERVER_H */
