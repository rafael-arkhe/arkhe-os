#ifndef ARKHE_FFI_H
#define ARKHE_FFI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Versão canônica da ABI C do Arkhe FFI (codificada em uint32_t como (MAJOR << 16) | MINOR).
 */
#define ARKHE_FFI_ABI_MAJOR 1u
#define ARKHE_FFI_ABI_MINOR 0u
#define ARKHE_FFI_ABI_VERSION \
    (((uint32_t)(ARKHE_FFI_ABI_MAJOR) << 16) | (uint32_t)(ARKHE_FFI_ABI_MINOR))

/**
 * Limite máximo aceito para payloads na fronteira FFI (16 MiB) em modo fail-closed.
 */
#define ARKHE_FFI_MAX_PAYLOAD_BYTES ((size_t)(16u * 1024u * 1024u))

/**
 * Códigos de retorno explícitos da fronteira FFI (modo fail-closed).
 */
#define ARKHE_FFI_OK 0
#define ARKHE_FFI_FAIL 1
#define ARKHE_FFI_ERR_INVALID_INPUT (-1)             /* NULL / entrada inválida */
#define ARKHE_FFI_ERR_PAYLOAD_TOO_LARGE (-2)         /* Payload excede ARKHE_FFI_MAX_PAYLOAD_BYTES */
#define ARKHE_FFI_ERR_UNSUPPORTED_VERSION (-3)       /* Versão de ABI incompatível */
#define ARKHE_FFI_ERR_INTERNAL_PANIC_CONTAINED (-4)  /* Pânico interno contido na fronteira FFI */

/**
 * Retorna a versão empacotada da ABI FFI: ((ARKHE_FFI_ABI_MAJOR << 16) | ARKHE_FFI_ABI_MINOR).
 * Não aloca memória.
 */
uint32_t arkhe_ffi_abi_version(void);

/**
 * Retorna a versão textual da ponte Arkhe FFI.
 * A memória alocada deve ser liberada com arkhe_ffi_free_string.
 */
char* arkhe_ffi_version(void);

/**
 * Verifica um payload binário no pipeline de 4 portões do Arkhe.
 * Rejeita ponteiro nulo e payloads acima de ARKHE_FFI_MAX_PAYLOAD_BYTES antes de acessar o buffer.
 * Retorna:
 *   0 (ARKHE_FFI_OK) = Aprovado
 *   1 (ARKHE_FFI_FAIL) = Reprovado
 *  -1 (ARKHE_FFI_ERR_INVALID_INPUT) = Ponteiro nulo ou entrada inválida
 *  -2 (ARKHE_FFI_ERR_PAYLOAD_TOO_LARGE) = Payload excede 16 MiB
 *  -3 (ARKHE_FFI_ERR_UNSUPPORTED_VERSION) = Versão de ABI não suportada
 *  -4 (ARKHE_FFI_ERR_INTERNAL_PANIC_CONTAINED) = Pânico interno contido
 */
int32_t arkhe_ffi_verify_module(const uint8_t* data_ptr, size_t data_len);

/**
 * Verifica um payload no pipeline de 4 portões do Arkhe e retorna um resumo JSON.
 * A memória alocada deve ser liberada com arkhe_ffi_free_string.
 */
char* arkhe_ffi_verify_module_json(const uint8_t* data_ptr, size_t data_len);

/**
 * Executa uma requisição MCP através da ponte FFI (fail-closed quando sem modelo verificado).
 * A memória alocada deve ser liberada com arkhe_ffi_free_string.
 */
char* arkhe_ffi_execute_mcp(const char* prompt_json);

/**
 * Libera C-strings alocadas pelas funções da ponte Arkhe FFI.
 * Aceita NULL com segurança (no-op).
 */
void arkhe_ffi_free_string(char* ptr);

#ifdef __cplusplus
}
#endif

#endif /* ARKHE_FFI_H */
