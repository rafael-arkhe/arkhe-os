/*
 * Harness C11 mínimo de segurança de memória (ASan/UBSan/LSan) para a fronteira
 * C-ABI de `crates/arkhe-ffi` via `bindings/c/arkhe_ffi.h`.
 *
 * Compilado com:
 *   clang -std=c11 -Wall -Wextra -Werror -pedantic -O1 -g \
 *     -fno-omit-frame-pointer -fsanitize=address,undefined \
 *     -fno-sanitize-recover=all \
 *     -Ibindings/c bindings/c/test_arkhe_ffi_asan.c \
 *     -Ltarget/debug -larkhe_ffi -Wl,-rpath,target/debug \
 *     -o <binario>
 *
 * O harness completo PL-T001..PL-T016 permanece reservado para PR dedicado.
 */

#include "arkhe_ffi.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void fail_closed(const char* check_name, const char* detail) {
    fprintf(stderr, "FAIL_CLOSED [arkhe_ffi_asan]: %s: %s\n", check_name, detail);
    exit(1);
}

static void require_true(int condition, const char* check_name, const char* detail) {
    if (!condition) {
        fail_closed(check_name, detail);
    }
}

static void test_abi_and_version(void) {
    const uint32_t abi = arkhe_ffi_abi_version();
    require_true(abi == ARKHE_FFI_ABI_VERSION, "abi_version", "divergência na versão da ABI");
    require_true(abi != 0u, "abi_version", "versão da ABI não pode ser zero");
    require_true(
        (abi >> 16) == ARKHE_FFI_ABI_MAJOR && (abi & 0xFFFFu) == ARKHE_FFI_ABI_MINOR,
        "abi_version",
        "componentes MAJOR/MINOR incompatíveis"
    );

    char* ver = arkhe_ffi_version();
    require_true(ver != NULL, "version", "arkhe_ffi_version retornou NULL");
    require_true(strlen(ver) > 0u, "version", "arkhe_ffi_version retornou string vazia");
    arkhe_ffi_free_string(ver);
    ver = NULL;

    /* Liberar ponteiro nulo deve permanecer no-op seguro. */
    arkhe_ffi_free_string(NULL);
}

static void test_verify_module_memory_safety(void) {
    /* Buffers exatos no heap para ativar redzones do AddressSanitizer. */
    uint8_t* payload_8 = (uint8_t*)malloc(8u);
    require_true(payload_8 != NULL, "verify_module", "falha ao alocar payload_8");
    memcpy(payload_8, "12345678", 8u);
    require_true(
        arkhe_ffi_verify_module(payload_8, 8u) == ARKHE_FFI_FAIL,
        "verify_module",
        "payload sem prova deveria retornar ARKHE_FFI_FAIL"
    );
    free(payload_8);
    payload_8 = NULL;

    uint8_t* payload_3 = (uint8_t*)malloc(3u);
    require_true(payload_3 != NULL, "verify_module", "falha ao alocar payload_3");
    memcpy(payload_3, "123", 3u);
    require_true(
        arkhe_ffi_verify_module(payload_3, 3u) == ARKHE_FFI_FAIL,
        "verify_module",
        "payload curto sem prova deveria retornar ARKHE_FFI_FAIL"
    );
    free(payload_3);
    payload_3 = NULL;

    uint8_t* binary_nul = (uint8_t*)malloc(4u);
    require_true(binary_nul != NULL, "verify_module", "falha ao alocar binary_nul");
    binary_nul[0] = 0x00u;
    binary_nul[1] = 0x01u;
    binary_nul[2] = 0x02u;
    binary_nul[3] = 0x03u;
    require_true(
        arkhe_ffi_verify_module(binary_nul, 4u) == ARKHE_FFI_FAIL,
        "verify_module",
        "payload binário com NUL deveria retornar ARKHE_FFI_FAIL"
    );
    free(binary_nul);
    binary_nul = NULL;

    /* Ponteiro nulo (len 0 e len > 0) deve falhar fechado sem dereferência. */
    require_true(
        arkhe_ffi_verify_module(NULL, 0u) == ARKHE_FFI_ERR_INVALID_INPUT,
        "verify_module_null",
        "NULL com len=0 deveria retornar ARKHE_FFI_ERR_INVALID_INPUT"
    );
    require_true(
        arkhe_ffi_verify_module(NULL, 64u) == ARKHE_FFI_ERR_INVALID_INPUT,
        "verify_module_null",
        "NULL com len=64 deveria retornar ARKHE_FFI_ERR_INVALID_INPUT"
    );

    /* Comprimento > 16 MiB em buffer de 1 byte: qualquer leitura além de 1 byte dispara ASan. */
    uint8_t* sentinel = (uint8_t*)malloc(1u);
    require_true(sentinel != NULL, "verify_module_oversized", "falha ao alocar sentinel");
    sentinel[0] = 0x42u;
    require_true(
        arkhe_ffi_verify_module(sentinel, 0u) == ARKHE_FFI_FAIL,
        "verify_module_empty",
        "ponteiro não nulo com len=0 deveria retornar ARKHE_FFI_FAIL"
    );
    require_true(
        arkhe_ffi_verify_module(sentinel, ARKHE_FFI_MAX_PAYLOAD_BYTES + 1u)
            == ARKHE_FFI_ERR_PAYLOAD_TOO_LARGE,
        "verify_module_oversized",
        "len > 16 MiB deveria retornar ARKHE_FFI_ERR_PAYLOAD_TOO_LARGE sem leitura OOB"
    );
    require_true(
        arkhe_ffi_verify_module(sentinel, SIZE_MAX) == ARKHE_FFI_ERR_PAYLOAD_TOO_LARGE,
        "verify_module_size_max",
        "SIZE_MAX deveria retornar ARKHE_FFI_ERR_PAYLOAD_TOO_LARGE sem leitura OOB"
    );
    free(sentinel);
    sentinel = NULL;
}

static void test_verify_module_json_memory_safety(void) {
    uint8_t* payload = (uint8_t*)malloc(8u);
    require_true(payload != NULL, "verify_module_json", "falha ao alocar payload");
    memcpy(payload, "12345678", 8u);

    char* json = arkhe_ffi_verify_module_json(payload, 8u);
    require_true(json != NULL, "verify_module_json", "retorno JSON não pode ser NULL");
    require_true(
        strstr(json, "\"status\":\"fail\"") != NULL,
        "verify_module_json",
        "payload sem prova deveria retornar status fail em JSON"
    );
    arkhe_ffi_free_string(json);
    json = NULL;

    char* empty_json = arkhe_ffi_verify_module_json(payload, 0u);
    require_true(empty_json != NULL, "verify_module_json_empty", "retorno JSON vazio é NULL");
    require_true(
        strstr(empty_json, "\"status\":\"fail\"") != NULL,
        "verify_module_json_empty",
        "len=0 deveria retornar status fail em JSON"
    );
    arkhe_ffi_free_string(empty_json);
    empty_json = NULL;

    char* oversized_json =
        arkhe_ffi_verify_module_json(payload, ARKHE_FFI_MAX_PAYLOAD_BYTES + 1u);
    require_true(
        oversized_json != NULL,
        "verify_module_json_oversized",
        "retorno JSON oversized é NULL"
    );
    require_true(
        strstr(oversized_json, "\"code\":-2") != NULL
            && strstr(oversized_json, "\"error_code\":\"PAYLOAD_TOO_LARGE\"") != NULL,
        "verify_module_json_oversized",
        "len > 16 MiB deveria retornar PAYLOAD_TOO_LARGE (-2)"
    );
    arkhe_ffi_free_string(oversized_json);
    oversized_json = NULL;

    free(payload);
    payload = NULL;

    char* null_json = arkhe_ffi_verify_module_json(NULL, 0u);
    require_true(null_json != NULL, "verify_module_json_null", "retorno JSON NULL é NULL");
    require_true(
        strstr(null_json, "\"code\":-1") != NULL
            && strstr(null_json, "\"error_code\":\"INVALID_INPUT\"") != NULL,
        "verify_module_json_null",
        "ponteiro nulo deveria retornar INVALID_INPUT (-1)"
    );
    arkhe_ffi_free_string(null_json);
    null_json = NULL;
}

static void test_execute_mcp_memory_safety(void) {
    const char* smoke_lit = "smoke-test";
    const size_t smoke_len = strlen(smoke_lit);
    char* prompt = (char*)malloc(smoke_len + 1u);
    require_true(prompt != NULL, "execute_mcp", "falha ao alocar prompt");
    memcpy(prompt, smoke_lit, smoke_len + 1u);

    char* res = arkhe_ffi_execute_mcp(prompt);
    require_true(res != NULL, "execute_mcp", "retorno MCP não pode ser NULL");
    require_true(
        strstr(res, "\"status\":\"unavailable\"") != NULL
            && strstr(res, "\"fail_closed\":true") != NULL,
        "execute_mcp",
        "MCP sem modelo verificado deveria retornar unavailable com fail_closed=true"
    );
    arkhe_ffi_free_string(res);
    res = NULL;
    free(prompt);
    prompt = NULL;

    /* Ponteiro nulo */
    char* null_res = arkhe_ffi_execute_mcp(NULL);
    require_true(null_res != NULL, "execute_mcp_null", "retorno MCP NULL é NULL");
    require_true(
        strstr(null_res, "\"code\":-1") != NULL
            && strstr(null_res, "\"error_code\":\"INVALID_INPUT\"") != NULL,
        "execute_mcp_null",
        "prompt NULL deveria retornar INVALID_INPUT (-1)"
    );
    arkhe_ffi_free_string(null_res);
    null_res = NULL;

    /* Sequência UTF-8 inválida terminada em NUL no heap */
    char* bad_utf8 = (char*)malloc(4u);
    require_true(bad_utf8 != NULL, "execute_mcp_bad_utf8", "falha ao alocar bad_utf8");
    bad_utf8[0] = (char)0xFFu;
    bad_utf8[1] = (char)0xFEu;
    bad_utf8[2] = (char)0xFDu;
    bad_utf8[3] = '\0';

    char* bad_utf8_res = arkhe_ffi_execute_mcp(bad_utf8);
    require_true(bad_utf8_res != NULL, "execute_mcp_bad_utf8", "retorno UTF-8 inválido é NULL");
    require_true(
        strstr(bad_utf8_res, "\"code\":-1") != NULL
            && strstr(bad_utf8_res, "\"message\":\"invalid utf-8\"") != NULL,
        "execute_mcp_bad_utf8",
        "UTF-8 inválido deveria retornar INVALID_INPUT (-1)"
    );
    arkhe_ffi_free_string(bad_utf8_res);
    bad_utf8_res = NULL;
    free(bad_utf8);
    bad_utf8 = NULL;

    /* Prompt acima do limite de 16 MiB (testa varredura limitada sem leitura OOB) */
    const size_t oversized_alloc = ARKHE_FFI_MAX_PAYLOAD_BYTES + 2u;
    char* oversized = (char*)malloc(oversized_alloc);
    require_true(oversized != NULL, "execute_mcp_oversized", "falha ao alocar prompt > 16 MiB");
    memset(oversized, 'a', ARKHE_FFI_MAX_PAYLOAD_BYTES + 1u);
    oversized[ARKHE_FFI_MAX_PAYLOAD_BYTES + 1u] = '\0';

    char* oversized_res = arkhe_ffi_execute_mcp(oversized);
    require_true(
        oversized_res != NULL,
        "execute_mcp_oversized",
        "retorno de prompt oversized é NULL"
    );
    require_true(
        strstr(oversized_res, "\"code\":-2") != NULL
            && strstr(oversized_res, "\"error_code\":\"PAYLOAD_TOO_LARGE\"") != NULL,
        "execute_mcp_oversized",
        "prompt > 16 MiB deveria retornar PAYLOAD_TOO_LARGE (-2)"
    );
    arkhe_ffi_free_string(oversized_res);
    oversized_res = NULL;
    free(oversized);
    oversized = NULL;
}

static void test_repeated_allocation_no_leaks(void) {
    uint8_t* sample = (uint8_t*)malloc(4u);
    require_true(sample != NULL, "leak_loop", "falha ao alocar sample");
    memcpy(sample, "test", 4u);

    for (size_t i = 0u; i < 64u; ++i) {
        char* ver = arkhe_ffi_version();
        require_true(ver != NULL, "leak_loop", "arkhe_ffi_version retornou NULL no loop");
        arkhe_ffi_free_string(ver);

        char* json = arkhe_ffi_verify_module_json(sample, 4u);
        require_true(json != NULL, "leak_loop", "verify_module_json retornou NULL no loop");
        arkhe_ffi_free_string(json);

        char* mcp = arkhe_ffi_execute_mcp("loop-check");
        require_true(mcp != NULL, "leak_loop", "execute_mcp retornou NULL no loop");
        arkhe_ffi_free_string(mcp);
    }

    free(sample);
    sample = NULL;
}

int main(void) {
    test_abi_and_version();
    test_verify_module_memory_safety();
    test_verify_module_json_memory_safety();
    test_execute_mcp_memory_safety();
    test_repeated_allocation_no_leaks();
    printf("C11 ASan/UBSan FFI memory-safety checks passed!\n");
    return 0;
}
