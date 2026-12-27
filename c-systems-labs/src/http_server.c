#include "http_server.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

enum {
    HTTP_DEFAULT_WORKERS = 4,
    HTTP_MAX_WORKERS = 16,
    HTTP_DEFAULT_TIMEOUT_MS = 2000,
    HTTP_QUEUE_CAP = 64
};

struct http_server {
    int listen_fd;
    uint16_t bound_port;
    uint32_t worker_count;
    uint32_t io_timeout_ms;
    http_handler_fn handler;
    void *user_ctx;

    pthread_t accept_thread;
    pthread_t workers[HTTP_MAX_WORKERS];

    pthread_mutex_t lock;
    pthread_cond_t queue_not_empty;
    pthread_cond_t queue_not_full;

    int conn_queue[HTTP_QUEUE_CAP];
    size_t q_head;
    size_t q_tail;
    size_t q_count;

    bool stopping;
    http_server_metrics_t metrics;
};

static char ascii_tolower(char c) {
    if (c >= 'A' && c <= 'Z') {
        return (char)(c + ('a' - 'A'));
    }
    return c;
}

static bool str_ieq(const char *a, const char *b) {
    while (*a != '\0' && *b != '\0') {
        if (ascii_tolower(*a) != ascii_tolower(*b)) {
            return false;
        }
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

static bool is_tchar(uint8_t c) {
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) {
        return true;
    }
    switch (c) {
        case '!': case '#': case '$': case '%': case '&': case '\'':
        case '*': case '+': case '-': case '.': case '^': case '_':
        case '`': case '|': case '~':
            return true;
        default:
            return false;
    }
}

static bool is_upper_alpha(uint8_t c) {
    return c >= 'A' && c <= 'Z';
}

static int hex_val(uint8_t c) {
    if (c >= '0' && c <= '9') {
        return (int)(c - '0');
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (int)(c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (int)(c - 'A');
    }
    return -1;
}

/* Rejeita caracteres de controle, bytes nulos, barras invertidas e path traversal (inclusive %2e%2e) */
static http_status_t validate_uri(const uint8_t *uri, size_t len) {
    if (len == 0 || len >= (size_t)HTTP_MAX_URI_LEN) {
        return HTTP_ERR_BAD_URI;
    }
    if (uri[0] != '/') {
        return HTTP_ERR_BAD_URI;
    }

    char decoded[HTTP_MAX_URI_LEN];
    size_t dec_len = 0;

    for (size_t i = 0; i < len; i++) {
        uint8_t c = uri[i];
        if (c <= 0x20U || c >= 0x7FU) {
            return HTTP_ERR_BAD_URI;
        }
        if (c == '\\') {
            return HTTP_ERR_PATH_TRAVERSAL;
        }
        if (c == '%') {
            if (i + 2 >= len) {
                return HTTP_ERR_BAD_URI;
            }
            int hi = hex_val(uri[i + 1]);
            int lo = hex_val(uri[i + 2]);
            if (hi < 0 || lo < 0) {
                return HTTP_ERR_BAD_URI;
            }
            uint8_t dec = (uint8_t)((hi << 4) | lo);
            if (dec == 0 || dec < 0x20U || dec == 0x7FU || dec == '\\') {
                return HTTP_ERR_PATH_TRAVERSAL;
            }
            decoded[dec_len++] = (char)dec;
            i += 2;
        } else {
            decoded[dec_len++] = (char)c;
        }
    }
    decoded[dec_len] = '\0';

    /* Verifica segmentos de caminho antes de '?' */
    size_t path_end = dec_len;
    for (size_t i = 0; i < dec_len; i++) {
        if (decoded[i] == '?') {
            path_end = i;
            break;
        }
    }

    size_t seg_start = 0;
    for (size_t i = 0; i <= path_end; i++) {
        char c = (i < path_end) ? decoded[i] : '/';
        if (c == '/') {
            size_t seg_len = i - seg_start;
            if (seg_len == 2 && decoded[seg_start] == '.' && decoded[seg_start + 1] == '.') {
                return HTTP_ERR_PATH_TRAVERSAL;
            }
            seg_start = i + 1;
        }
    }

    return HTTP_OK;
}

/* Procura "\r\n" a partir de pos, rejeitando '\r' ou '\n' isolados */
static http_status_t find_crlf(
    const uint8_t *buf,
    size_t len,
    size_t pos,
    size_t max_end,
    size_t *out_line_end
) {
    size_t limit = len < max_end ? len : max_end;
    for (size_t i = pos; i < limit; i++) {
        if (buf[i] == '\n') {
            return HTTP_ERR_INVALID_CRLF;
        }
        if (buf[i] == '\r') {
            if (i + 1 >= len) {
                return HTTP_ERR_INCOMPLETE;
            }
            if (buf[i + 1] != '\n') {
                return HTTP_ERR_INVALID_CRLF;
            }
            *out_line_end = i;
            return HTTP_OK;
        }
    }
    if (len >= max_end) {
        return HTTP_ERR_HEADERS_TOO_LARGE;
    }
    return HTTP_ERR_INCOMPLETE;
}

static http_status_t parse_content_length_value(const char *val, size_t *out_len) {
    if (val[0] == '\0') {
        return HTTP_ERR_BAD_CONTENT_LENGTH;
    }
    size_t acc = 0;
    for (size_t i = 0; val[i] != '\0'; i++) {
        char c = val[i];
        if (c < '0' || c > '9') {
            return HTTP_ERR_BAD_CONTENT_LENGTH;
        }
        size_t digit = (size_t)(c - '0');
        if (acc > (SIZE_MAX - digit) / 10U) {
            return HTTP_ERR_BODY_TOO_LARGE;
        }
        acc = acc * 10U + digit;
        if (acc > (size_t)HTTP_MAX_BODY_BYTES) {
            return HTTP_ERR_BODY_TOO_LARGE;
        }
    }
    *out_len = acc;
    return HTTP_OK;
}

http_status_t http_parse_request(
    const uint8_t *raw,
    size_t raw_len,
    http_request_t *out_req,
    size_t *out_consumed
) {
    if (raw == NULL || out_req == NULL) {
        return HTTP_ERR_NULL_ARG;
    }

    memset(out_req, 0, sizeof(*out_req));
    if (raw_len == 0) {
        return HTTP_ERR_INCOMPLETE;
    }

    size_t header_limit = (size_t)HTTP_MAX_HEADER_BYTES;
    size_t line_end = 0;
    size_t req_line_limit = (size_t)HTTP_MAX_REQUEST_LINE;
    http_status_t st = find_crlf(raw, raw_len, 0, req_line_limit, &line_end);
    if (st != HTTP_OK) {
        return st == HTTP_ERR_HEADERS_TOO_LARGE ? HTTP_ERR_BAD_REQUEST_LINE : st;
    }

    /* Parse METHOD SP URI SP HTTP/1.1 */
    size_t sp1 = 0;
    while (sp1 < line_end && raw[sp1] != ' ') {
        sp1++;
    }
    if (sp1 == 0 || sp1 >= line_end || sp1 >= (size_t)HTTP_MAX_METHOD_LEN) {
        return HTTP_ERR_BAD_METHOD;
    }
    for (size_t i = 0; i < sp1; i++) {
        if (!is_upper_alpha(raw[i])) {
            return HTTP_ERR_BAD_METHOD;
        }
    }

    size_t uri_start = sp1 + 1;
    size_t sp2 = uri_start;
    while (sp2 < line_end && raw[sp2] != ' ') {
        sp2++;
    }
    if (sp2 == uri_start || sp2 >= line_end) {
        return HTTP_ERR_BAD_REQUEST_LINE;
    }

    size_t uri_len = sp2 - uri_start;
    st = validate_uri(raw + uri_start, uri_len);
    if (st != HTTP_OK) {
        return st;
    }

    size_t ver_start = sp2 + 1;
    size_t ver_len = line_end - ver_start;
    if (ver_len != 8 || memcmp(raw + ver_start, "HTTP/1.1", 8) != 0) {
        return HTTP_ERR_UNSUPPORTED_VERSION;
    }

    memcpy(out_req->method, raw, sp1);
    out_req->method[sp1] = '\0';
    memcpy(out_req->uri, raw + uri_start, uri_len);
    out_req->uri[uri_len] = '\0';

    size_t pos = line_end + 2;
    bool has_transfer_encoding = false;

    for (;;) {
        if (pos > header_limit) {
            return HTTP_ERR_HEADERS_TOO_LARGE;
        }
        size_t h_end = 0;
        st = find_crlf(raw, raw_len, pos, header_limit, &h_end);
        if (st != HTTP_OK) {
            return st;
        }

        if (h_end == pos) {
            /* Fim do bloco de headers ("\r\n") */
            pos += 2;
            break;
        }

        if (out_req->header_count >= (size_t)HTTP_MAX_HEADERS) {
            return HTTP_ERR_TOO_MANY_HEADERS;
        }

        /* Rejeita obs-fold (linha começando com espaço/tab) */
        if (raw[pos] == ' ' || raw[pos] == '\t') {
            return HTTP_ERR_BAD_HEADER;
        }

        size_t colon = pos;
        while (colon < h_end && raw[colon] != ':') {
            colon++;
        }
        if (colon == pos || colon >= h_end) {
            return HTTP_ERR_BAD_HEADER;
        }

        size_t name_len = colon - pos;
        if (name_len >= (size_t)HTTP_MAX_HEADER_NAME) {
            return HTTP_ERR_BAD_HEADER;
        }
        for (size_t i = 0; i < name_len; i++) {
            if (!is_tchar(raw[pos + i])) {
                return HTTP_ERR_BAD_HEADER;
            }
        }

        size_t val_start = colon + 1;
        while (val_start < h_end && (raw[val_start] == ' ' || raw[val_start] == '\t')) {
            val_start++;
        }
        size_t val_end = h_end;
        while (val_end > val_start && (raw[val_end - 1] == ' ' || raw[val_end - 1] == '\t')) {
            val_end--;
        }
        size_t val_len = val_end - val_start;
        if (val_len >= (size_t)HTTP_MAX_HEADER_VALUE) {
            return HTTP_ERR_BAD_HEADER;
        }
        for (size_t i = 0; i < val_len; i++) {
            uint8_t c = raw[val_start + i];
            if ((c < 0x20U && c != '\t') || c == 0x7FU) {
                return HTTP_ERR_BAD_HEADER;
            }
        }

        http_header_t *hdr = &out_req->headers[out_req->header_count];
        memcpy(hdr->name, raw + pos, name_len);
        hdr->name[name_len] = '\0';
        memcpy(hdr->value, raw + val_start, val_len);
        hdr->value[val_len] = '\0';
        out_req->header_count++;

        if (str_ieq(hdr->name, "Content-Length")) {
            if (out_req->has_content_length) {
                /* Content-Length duplicado -> request smuggling fail-closed */
                return HTTP_ERR_SMUGGLING;
            }
            if (has_transfer_encoding) {
                /* Transfer-Encoding + Content-Length -> request smuggling fail-closed */
                return HTTP_ERR_SMUGGLING;
            }
            size_t cl = 0;
            st = parse_content_length_value(hdr->value, &cl);
            if (st != HTTP_OK) {
                return st;
            }
            out_req->has_content_length = true;
            out_req->content_length = cl;
        } else if (str_ieq(hdr->name, "Transfer-Encoding")) {
            has_transfer_encoding = true;
            if (out_req->has_content_length) {
                return HTTP_ERR_SMUGGLING;
            }
            /* Rejeita Transfer-Encoding ambíguo/não suportado de forma fail-closed */
            return HTTP_ERR_SMUGGLING;
        }

        pos = h_end + 2;
    }

    size_t body_needed = out_req->has_content_length ? out_req->content_length : 0;
    if (body_needed > (size_t)HTTP_MAX_BODY_BYTES) {
        return HTTP_ERR_BODY_TOO_LARGE;
    }
    if (raw_len - pos < body_needed) {
        return HTTP_ERR_INCOMPLETE;
    }

    if (body_needed > 0) {
        out_req->body = (uint8_t *)malloc(body_needed + 1);
        if (out_req->body == NULL) {
            return HTTP_ERR_OOM;
        }
        memcpy(out_req->body, raw + pos, body_needed);
        out_req->body[body_needed] = '\0';
        out_req->body_len = body_needed;
    }

    if (out_consumed != NULL) {
        *out_consumed = pos + body_needed;
    }
    return HTTP_OK;
}

void http_request_destroy(http_request_t *req) {
    if (req == NULL) {
        return;
    }
    free(req->body);
    req->body = NULL;
    req->body_len = 0;
}

static int send_all_sock(int fd, const uint8_t *data, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, data + sent, len - sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            return -1;
        }
        sent += (size_t)n;
    }
    return 0;
}

static void default_handler(const http_request_t *req, http_response_t *resp, void *user_ctx) {
    (void)user_ctx;
    if (strcmp(req->method, "GET") == 0 && strcmp(req->uri, "/health") == 0) {
        const char *msg = "{\"status\":\"ok\"}";
        resp->status_code = 200;
        snprintf(resp->reason, sizeof(resp->reason), "OK");
        snprintf(resp->content_type, sizeof(resp->content_type), "application/json");
        resp->body_len = strlen(msg);
        memcpy(resp->body, msg, resp->body_len);
        return;
    }
    if (strcmp(req->method, "POST") == 0 && strcmp(req->uri, "/echo") == 0) {
        resp->status_code = 200;
        snprintf(resp->reason, sizeof(resp->reason), "OK");
        snprintf(resp->content_type, sizeof(resp->content_type), "text/plain");
        size_t copy_len = req->body_len < sizeof(resp->body) ? req->body_len : sizeof(resp->body);
        if (copy_len > 0 && req->body != NULL) {
            memcpy(resp->body, req->body, copy_len);
        }
        resp->body_len = copy_len;
        return;
    }
    const char *nf = "not found";
    resp->status_code = 404;
    snprintf(resp->reason, sizeof(resp->reason), "Not Found");
    snprintf(resp->content_type, sizeof(resp->content_type), "text/plain");
    resp->body_len = strlen(nf);
    memcpy(resp->body, nf, resp->body_len);
}

static void send_http_response(int fd, const http_response_t *resp) {
    char header_buf[512];
    int hlen = snprintf(
        header_buf,
        sizeof(header_buf),
        "HTTP/1.1 %u %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "Connection: close\r\n"
        "\r\n",
        (unsigned)resp->status_code,
        resp->reason[0] != '\0' ? resp->reason : "OK",
        resp->content_type[0] != '\0' ? resp->content_type : "text/plain",
        resp->body_len
    );
    if (hlen < 0 || (size_t)hlen >= sizeof(header_buf)) {
        return;
    }
    if (send_all_sock(fd, (const uint8_t *)header_buf, (size_t)hlen) == 0 &&
        resp->body_len > 0) {
        send_all_sock(fd, resp->body, resp->body_len);
    }
}

static uint16_t status_to_http_code(http_status_t st, const char **out_reason) {
    switch (st) {
        case HTTP_ERR_BODY_TOO_LARGE:
            *out_reason = "Payload Too Large";
            return 413;
        case HTTP_ERR_HEADERS_TOO_LARGE:
        case HTTP_ERR_TOO_MANY_HEADERS:
            *out_reason = "Request Header Fields Too Large";
            return 431;
        case HTTP_ERR_UNSUPPORTED_VERSION:
            *out_reason = "HTTP Version Not Supported";
            return 505;
        default:
            *out_reason = "Bad Request";
            return 400;
    }
}

static void handle_client_connection(http_server_t *srv, int client_fd) {
    struct timeval tv;
    tv.tv_sec = (time_t)(srv->io_timeout_ms / 1000U);
    tv.tv_usec = (suseconds_t)((srv->io_timeout_ms % 1000U) * 1000U);
    (void)setsockopt(client_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(client_fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    size_t max_buf = (size_t)HTTP_MAX_HEADER_BYTES + (size_t)HTTP_MAX_BODY_BYTES + 16U;
    uint8_t *buf = (uint8_t *)malloc(max_buf);
    if (buf == NULL) {
        return;
    }

    size_t total = 0;
    http_request_t req;
    memset(&req, 0, sizeof(req));
    http_status_t parse_st = HTTP_ERR_INCOMPLETE;

    while (total < max_buf) {
        ssize_t n = recv(client_fd, buf + total, max_buf - total, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;

        parse_st = http_parse_request(buf, total, &req, NULL);
        if (parse_st != HTTP_ERR_INCOMPLETE) {
            break;
        }
    }

    http_response_t resp;
    memset(&resp, 0, sizeof(resp));

    bool is_ok = false;
    bool is_smuggling = false;

    if (parse_st == HTTP_OK) {
        http_handler_fn fn = srv->handler != NULL ? srv->handler : default_handler;
        fn(&req, &resp, srv->user_ctx);
        is_ok = (resp.status_code >= 200 && resp.status_code < 400);
        http_request_destroy(&req);
    } else {
        const char *reason = "Bad Request";
        resp.status_code = status_to_http_code(parse_st, &reason);
        snprintf(resp.reason, sizeof(resp.reason), "%s", reason);
        snprintf(resp.content_type, sizeof(resp.content_type), "text/plain");
        const char *detail = http_status_str(parse_st);
        resp.body_len = strlen(detail);
        if (resp.body_len > sizeof(resp.body)) {
            resp.body_len = sizeof(resp.body);
        }
        memcpy(resp.body, detail, resp.body_len);
        is_smuggling = (parse_st == HTTP_ERR_SMUGGLING);
    }

    send_http_response(client_fd, &resp);
    free(buf);

    pthread_mutex_lock(&srv->lock);
    srv->metrics.total_requests++;
    if (is_ok) {
        srv->metrics.ok_responses++;
    } else {
        srv->metrics.error_responses++;
    }
    if (is_smuggling) {
        srv->metrics.rejected_smuggling++;
    }
    pthread_mutex_unlock(&srv->lock);
}

static void *worker_main(void *arg) {
    http_server_t *srv = (http_server_t *)arg;

    for (;;) {
        pthread_mutex_lock(&srv->lock);
        while (srv->q_count == 0 && !srv->stopping) {
            pthread_cond_wait(&srv->queue_not_empty, &srv->lock);
        }
        if (srv->q_count == 0 && srv->stopping) {
            pthread_mutex_unlock(&srv->lock);
            break;
        }

        int client_fd = srv->conn_queue[srv->q_head];
        srv->q_head = (srv->q_head + 1) % (size_t)HTTP_QUEUE_CAP;
        srv->q_count--;
        srv->metrics.active_connections++;
        pthread_cond_signal(&srv->queue_not_full);
        pthread_mutex_unlock(&srv->lock);

        handle_client_connection(srv, client_fd);
        close(client_fd);

        pthread_mutex_lock(&srv->lock);
        if (srv->metrics.active_connections > 0) {
            srv->metrics.active_connections--;
        }
        pthread_mutex_unlock(&srv->lock);
    }

    return NULL;
}

static void *accept_main(void *arg) {
    http_server_t *srv = (http_server_t *)arg;

    for (;;) {
        pthread_mutex_lock(&srv->lock);
        bool stop = srv->stopping;
        pthread_mutex_unlock(&srv->lock);
        if (stop) {
            break;
        }

        struct pollfd pfd;
        pfd.fd = srv->listen_fd;
        pfd.events = POLLIN;
        pfd.revents = 0;

        int pr = poll(&pfd, 1, 50);
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (pr == 0) {
            continue;
        }

        int client_fd = accept(srv->listen_fd, NULL, NULL);
        if (client_fd < 0) {
            if (errno == EINTR) {
                continue;
            }
            pthread_mutex_lock(&srv->lock);
            stop = srv->stopping;
            pthread_mutex_unlock(&srv->lock);
            if (stop) {
                break;
            }
            continue;
        }

        pthread_mutex_lock(&srv->lock);
        while (srv->q_count >= (size_t)HTTP_QUEUE_CAP && !srv->stopping) {
            pthread_cond_wait(&srv->queue_not_full, &srv->lock);
        }
        if (srv->stopping) {
            pthread_mutex_unlock(&srv->lock);
            close(client_fd);
            break;
        }
        srv->conn_queue[srv->q_tail] = client_fd;
        srv->q_tail = (srv->q_tail + 1) % (size_t)HTTP_QUEUE_CAP;
        srv->q_count++;
        pthread_cond_signal(&srv->queue_not_empty);
        pthread_mutex_unlock(&srv->lock);
    }

    return NULL;
}

http_status_t http_server_start(const http_server_config_t *cfg, http_server_t **out_server) {
    if (cfg == NULL || out_server == NULL) {
        return HTTP_ERR_NULL_ARG;
    }
    *out_server = NULL;

    http_server_t *srv = (http_server_t *)calloc(1, sizeof(*srv));
    if (srv == NULL) {
        return HTTP_ERR_OOM;
    }
    srv->listen_fd = -1;
    srv->worker_count = cfg->worker_count == 0 ? (uint32_t)HTTP_DEFAULT_WORKERS : cfg->worker_count;
    if (srv->worker_count > (uint32_t)HTTP_MAX_WORKERS) {
        srv->worker_count = (uint32_t)HTTP_MAX_WORKERS;
    }
    srv->io_timeout_ms =
        cfg->io_timeout_ms == 0 ? (uint32_t)HTTP_DEFAULT_TIMEOUT_MS : cfg->io_timeout_ms;
    srv->handler = cfg->handler;
    srv->user_ctx = cfg->user_ctx;

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        free(srv);
        return HTTP_ERR_SOCKET;
    }

    int opt = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(cfg->port);
    if (inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) != 1) {
        close(fd);
        free(srv);
        return HTTP_ERR_SOCKET;
    }

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        free(srv);
        return HTTP_ERR_SOCKET;
    }

    if (listen(fd, 64) < 0) {
        close(fd);
        free(srv);
        return HTTP_ERR_SOCKET;
    }

    struct sockaddr_in bound;
    socklen_t bound_len = sizeof(bound);
    if (getsockname(fd, (struct sockaddr *)&bound, &bound_len) < 0) {
        close(fd);
        free(srv);
        return HTTP_ERR_SOCKET;
    }

    srv->listen_fd = fd;
    srv->bound_port = ntohs(bound.sin_port);

    if (pthread_mutex_init(&srv->lock, NULL) != 0) {
        close(fd);
        free(srv);
        return HTTP_ERR_THREAD;
    }
    if (pthread_cond_init(&srv->queue_not_empty, NULL) != 0) {
        pthread_mutex_destroy(&srv->lock);
        close(fd);
        free(srv);
        return HTTP_ERR_THREAD;
    }
    if (pthread_cond_init(&srv->queue_not_full, NULL) != 0) {
        pthread_cond_destroy(&srv->queue_not_empty);
        pthread_mutex_destroy(&srv->lock);
        close(fd);
        free(srv);
        return HTTP_ERR_THREAD;
    }

    uint32_t started = 0;
    for (uint32_t i = 0; i < srv->worker_count; i++) {
        if (pthread_create(&srv->workers[i], NULL, worker_main, srv) != 0) {
            pthread_mutex_lock(&srv->lock);
            srv->stopping = true;
            pthread_cond_broadcast(&srv->queue_not_empty);
            pthread_mutex_unlock(&srv->lock);
            for (uint32_t j = 0; j < started; j++) {
                pthread_join(srv->workers[j], NULL);
            }
            pthread_cond_destroy(&srv->queue_not_full);
            pthread_cond_destroy(&srv->queue_not_empty);
            pthread_mutex_destroy(&srv->lock);
            close(fd);
            free(srv);
            return HTTP_ERR_THREAD;
        }
        started++;
    }

    if (pthread_create(&srv->accept_thread, NULL, accept_main, srv) != 0) {
        pthread_mutex_lock(&srv->lock);
        srv->stopping = true;
        pthread_cond_broadcast(&srv->queue_not_empty);
        pthread_mutex_unlock(&srv->lock);
        for (uint32_t j = 0; j < started; j++) {
            pthread_join(srv->workers[j], NULL);
        }
        pthread_cond_destroy(&srv->queue_not_full);
        pthread_cond_destroy(&srv->queue_not_empty);
        pthread_mutex_destroy(&srv->lock);
        close(fd);
        free(srv);
        return HTTP_ERR_THREAD;
    }

    *out_server = srv;
    return HTTP_OK;
}

uint16_t http_server_port(const http_server_t *server) {
    if (server == NULL) {
        return 0;
    }
    return server->bound_port;
}

http_status_t http_server_get_metrics(
    http_server_t *server,
    http_server_metrics_t *out_metrics
) {
    if (server == NULL || out_metrics == NULL) {
        return HTTP_ERR_NULL_ARG;
    }
    pthread_mutex_lock(&server->lock);
    *out_metrics = server->metrics;
    pthread_mutex_unlock(&server->lock);
    return HTTP_OK;
}

http_status_t http_server_stop(http_server_t *server) {
    if (server == NULL) {
        return HTTP_ERR_NULL_ARG;
    }

    pthread_mutex_lock(&server->lock);
    server->stopping = true;
    pthread_cond_broadcast(&server->queue_not_empty);
    pthread_cond_broadcast(&server->queue_not_full);
    pthread_mutex_unlock(&server->lock);

    pthread_join(server->accept_thread, NULL);

    for (uint32_t i = 0; i < server->worker_count; i++) {
        pthread_join(server->workers[i], NULL);
    }

    if (server->listen_fd >= 0) {
        close(server->listen_fd);
        server->listen_fd = -1;
    }

    pthread_cond_destroy(&server->queue_not_full);
    pthread_cond_destroy(&server->queue_not_empty);
    pthread_mutex_destroy(&server->lock);
    free(server);
    return HTTP_OK;
}

const char *http_status_str(http_status_t status) {
    switch (status) {
        case HTTP_OK: return "ok";
        case HTTP_ERR_NULL_ARG: return "argumento nulo";
        case HTTP_ERR_INCOMPLETE: return "requisição HTTP incompleta";
        case HTTP_ERR_INVALID_CRLF: return "delimitador CRLF inválido";
        case HTTP_ERR_BAD_REQUEST_LINE: return "linha de requisição malformada";
        case HTTP_ERR_BAD_METHOD: return "método HTTP inválido";
        case HTTP_ERR_BAD_URI: return "URI inválida";
        case HTTP_ERR_PATH_TRAVERSAL: return "tentativa de path traversal na URI";
        case HTTP_ERR_UNSUPPORTED_VERSION: return "versão HTTP não suportada";
        case HTTP_ERR_BAD_HEADER: return "cabeçalho HTTP malformado";
        case HTTP_ERR_HEADERS_TOO_LARGE: return "bloco de cabeçalhos excede o limite";
        case HTTP_ERR_TOO_MANY_HEADERS: return "número máximo de cabeçalhos excedido";
        case HTTP_ERR_SMUGGLING: return "tentativa de request smuggling rejeitada";
        case HTTP_ERR_BAD_CONTENT_LENGTH: return "cabeçalho Content-Length inválido";
        case HTTP_ERR_BODY_TOO_LARGE: return "corpo da requisição excede o limite";
        case HTTP_ERR_SOCKET: return "erro de socket POSIX";
        case HTTP_ERR_THREAD: return "erro de thread POSIX";
        case HTTP_ERR_OOM: return "memória insuficiente";
        case HTTP_ERR_STATE: return "estado inválido do servidor";
    }
    return "erro desconhecido";
}
