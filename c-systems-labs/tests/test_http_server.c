#include "http_server.h"
#include "test_framework.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int test_http_parser_valid_requests(void) {
    const char *raw_get =
        "GET /health HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "\r\n";
    http_request_t req;
    size_t consumed = 0;
    TEST_ASSERT_EQ_INT(
        HTTP_OK, http_parse_request((const uint8_t *)raw_get, strlen(raw_get), &req, &consumed)
    );
    TEST_ASSERT(strcmp(req.method, "GET") == 0);
    TEST_ASSERT(strcmp(req.uri, "/health") == 0);
    TEST_ASSERT_EQ_INT(1, req.header_count);
    TEST_ASSERT_EQ_INT(strlen(raw_get), consumed);
    http_request_destroy(&req);

    const char *raw_post =
        "POST /echo HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "Content-Length: 5\r\n"
        "\r\n"
        "hello";
    TEST_ASSERT_EQ_INT(
        HTTP_OK, http_parse_request((const uint8_t *)raw_post, strlen(raw_post), &req, &consumed)
    );
    TEST_ASSERT_EQ_INT(5, req.body_len);
    TEST_ASSERT(memcmp(req.body, "hello", 5) == 0);
    http_request_destroy(&req);
    return 0;
}

static int test_http_parser_smuggling_and_limits_fail_closed(void) {
    http_request_t req;

    /* Content-Length duplicado */
    const char *dup_cl =
        "POST /echo HTTP/1.1\r\n"
        "Content-Length: 4\r\n"
        "Content-Length: 4\r\n"
        "\r\n"
        "test";
    TEST_ASSERT_EQ_INT(
        HTTP_ERR_SMUGGLING, http_parse_request((const uint8_t *)dup_cl, strlen(dup_cl), &req, NULL)
    );

    /* Transfer-Encoding + Content-Length */
    const char *te_cl =
        "POST /echo HTTP/1.1\r\n"
        "Transfer-Encoding: chunked\r\n"
        "Content-Length: 4\r\n"
        "\r\n"
        "test";
    TEST_ASSERT_EQ_INT(
        HTTP_ERR_SMUGGLING, http_parse_request((const uint8_t *)te_cl, strlen(te_cl), &req, NULL)
    );

    /* Content-Length + Transfer-Encoding (ordem inversa) */
    const char *cl_te =
        "POST /echo HTTP/1.1\r\n"
        "Content-Length: 4\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n"
        "test";
    TEST_ASSERT_EQ_INT(
        HTTP_ERR_SMUGGLING, http_parse_request((const uint8_t *)cl_te, strlen(cl_te), &req, NULL)
    );

    /* CRLF inválido (bare LF) */
    const char *bad_crlf = "GET /health HTTP/1.1\nHost: localhost\n\n";
    TEST_ASSERT_EQ_INT(
        HTTP_ERR_INVALID_CRLF,
        http_parse_request((const uint8_t *)bad_crlf, strlen(bad_crlf), &req, NULL)
    );

    /* Método malformado */
    const char *bad_method = "get /health HTTP/1.1\r\n\r\n";
    TEST_ASSERT_EQ_INT(
        HTTP_ERR_BAD_METHOD,
        http_parse_request((const uint8_t *)bad_method, strlen(bad_method), &req, NULL)
    );

    /* URI malformada e path traversal */
    const char *bad_uri = "GET no_slash HTTP/1.1\r\n\r\n";
    TEST_ASSERT_EQ_INT(
        HTTP_ERR_BAD_URI, http_parse_request((const uint8_t *)bad_uri, strlen(bad_uri), &req, NULL)
    );

    const char *trav_uri = "GET /../../etc/passwd HTTP/1.1\r\n\r\n";
    TEST_ASSERT_EQ_INT(
        HTTP_ERR_PATH_TRAVERSAL,
        http_parse_request((const uint8_t *)trav_uri, strlen(trav_uri), &req, NULL)
    );

    const char *pct_trav = "GET /%2e%2e/secret HTTP/1.1\r\n\r\n";
    TEST_ASSERT_EQ_INT(
        HTTP_ERR_PATH_TRAVERSAL,
        http_parse_request((const uint8_t *)pct_trav, strlen(pct_trav), &req, NULL)
    );

    /* Body acima do limite */
    const char *big_body =
        "POST /echo HTTP/1.1\r\n"
        "Content-Length: 999999\r\n"
        "\r\n";
    TEST_ASSERT_EQ_INT(
        HTTP_ERR_BODY_TOO_LARGE,
        http_parse_request((const uint8_t *)big_body, strlen(big_body), &req, NULL)
    );

    /* Excesso de headers (> HTTP_MAX_HEADERS) */
    char many_hdrs[4096];
    int off = snprintf(many_hdrs, sizeof(many_hdrs), "GET /health HTTP/1.1\r\n");
    for (int i = 0; i < HTTP_MAX_HEADERS + 2; i++) {
        off += snprintf(
            many_hdrs + off, sizeof(many_hdrs) - (size_t)off, "X-H%d: val\r\n", i
        );
    }
    off += snprintf(many_hdrs + off, sizeof(many_hdrs) - (size_t)off, "\r\n");
    TEST_ASSERT_EQ_INT(
        HTTP_ERR_TOO_MANY_HEADERS,
        http_parse_request((const uint8_t *)many_hdrs, (size_t)off, &req, NULL)
    );

    TEST_ASSERT(http_status_str(HTTP_ERR_SMUGGLING) != NULL);
    return 0;
}

static int send_raw_http(uint16_t port, const char *raw_req, char *resp_buf, size_t resp_cap) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) != 1) {
        close(fd);
        return -1;
    }

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    }

    size_t req_len = strlen(raw_req);
    size_t sent = 0;
    while (sent < req_len) {
        ssize_t n = send(fd, raw_req + sent, req_len - sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return -1;
        }
        sent += (size_t)n;
    }

    size_t recvd = 0;
    while (recvd + 1 < resp_cap) {
        ssize_t n = recv(fd, resp_buf + recvd, resp_cap - 1 - recvd, 0);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return -1;
        }
        if (n == 0) {
            break;
        }
        recvd += (size_t)n;
    }
    resp_buf[recvd] = '\0';
    close(fd);
    return 0;
}

typedef struct {
    uint16_t port;
    int id;
    int failed;
} client_arg_t;

static void *client_worker(void *arg) {
    client_arg_t *c = (client_arg_t *)arg;
    char resp[1024];

    for (int i = 0; i < 4; i++) {
        if (send_raw_http(c->port, "GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n", resp, sizeof(resp)) != 0 ||
            strstr(resp, "HTTP/1.1 200 OK") == NULL ||
            strstr(resp, "{\"status\":\"ok\"}") == NULL) {
            c->failed = 1;
            return NULL;
        }

        if (send_raw_http(
                c->port,
                "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\n\r\narkhe",
                resp,
                sizeof(resp)
            ) != 0 ||
            strstr(resp, "HTTP/1.1 200 OK") == NULL ||
            strstr(resp, "arkhe") == NULL) {
            c->failed = 1;
            return NULL;
        }
    }

    /* Envia 1 tentativa de smuggling por thread cliente */
    const char *smug =
        "POST /echo HTTP/1.1\r\n"
        "Content-Length: 3\r\n"
        "Content-Length: 3\r\n"
        "\r\n"
        "abc";
    if (send_raw_http(c->port, smug, resp, sizeof(resp)) != 0 ||
        strstr(resp, "HTTP/1.1 400 Bad Request") == NULL) {
        c->failed = 1;
        return NULL;
    }

    return NULL;
}

static int test_http_server_loopback_multithread_concurrency(void) {
    http_server_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.port = 0; /* porta efêmera */
    cfg.worker_count = 4;
    cfg.io_timeout_ms = 2000;

    http_server_t *srv = NULL;
    TEST_ASSERT_EQ_INT(HTTP_OK, http_server_start(&cfg, &srv));
    uint16_t port = http_server_port(srv);
    TEST_ASSERT(port > 0);

    enum { CLIENT_THREADS = 6 };
    pthread_t threads[CLIENT_THREADS];
    client_arg_t args[CLIENT_THREADS];

    for (int i = 0; i < CLIENT_THREADS; i++) {
        args[i].port = port;
        args[i].id = i;
        args[i].failed = 0;
        TEST_ASSERT_EQ_INT(0, pthread_create(&threads[i], NULL, client_worker, &args[i]));
    }

    for (int i = 0; i < CLIENT_THREADS; i++) {
        TEST_ASSERT_EQ_INT(0, pthread_join(threads[i], NULL));
        TEST_ASSERT_EQ_INT(0, args[i].failed);
    }

    http_server_metrics_t m;
    TEST_ASSERT_EQ_INT(HTTP_OK, http_server_get_metrics(srv, &m));
    /* Cada thread faz 4 GET + 4 POST + 1 smuggling = 9 requisições */
    TEST_ASSERT_EQ_INT(CLIENT_THREADS * 9, m.total_requests);
    TEST_ASSERT_EQ_INT(CLIENT_THREADS * 8, m.ok_responses);
    TEST_ASSERT_EQ_INT(CLIENT_THREADS * 1, m.error_responses);
    TEST_ASSERT_EQ_INT(CLIENT_THREADS * 1, m.rejected_smuggling);

    TEST_ASSERT_EQ_INT(HTTP_OK, http_server_stop(srv));
    return 0;
}

int main(void) {
    RUN_TEST(test_http_parser_valid_requests);
    RUN_TEST(test_http_parser_smuggling_and_limits_fail_closed);
    RUN_TEST(test_http_server_loopback_multithread_concurrency);
    TEST_SUMMARY();
}
