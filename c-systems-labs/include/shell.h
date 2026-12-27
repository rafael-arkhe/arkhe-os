#ifndef ARKHE_C_LABS_SHELL_H
#define ARKHE_C_LABS_SHELL_H

#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Limites explícitos fail-closed do parser e executor */
enum {
    SH_MAX_LINE_LEN = 4096,
    SH_MAX_ARGS = 64,
    SH_MAX_STAGES = 16,
    SH_MAX_TOKEN_LEN = 512
};

/* Enum fechado de códigos de retorno */
typedef enum {
    SH_OK = 0,
    SH_ERR_NULL_ARG,
    SH_ERR_EMPTY_CMD,
    SH_ERR_LINE_TOO_LONG,
    SH_ERR_TOKEN_TOO_LONG,
    SH_ERR_TOO_MANY_ARGS,
    SH_ERR_TOO_MANY_STAGES,
    SH_ERR_UNCLOSED_QUOTE,
    SH_ERR_INVALID_REDIR,
    SH_ERR_SYNTAX,
    SH_ERR_PIPE,
    SH_ERR_FORK,
    SH_ERR_WAIT,
    SH_ERR_SIGNAL
} sh_status_t;

/* Modo de redirecionamento de saída */
typedef enum {
    SH_REDIR_NONE = 0,
    SH_REDIR_TRUNC,
    SH_REDIR_APPEND
} sh_redir_mode_t;

/* Um estágio individual de comando dentro de um pipeline */
typedef struct {
    char argv_storage[SH_MAX_ARGS][SH_MAX_TOKEN_LEN];
    char *argv[SH_MAX_ARGS + 1];
    size_t argc;
    bool has_input_redir;
    char input_path[SH_MAX_TOKEN_LEN];
    sh_redir_mode_t output_mode;
    char output_path[SH_MAX_TOKEN_LEN];
} sh_command_t;

/* Pipeline completo de 1..SH_MAX_STAGES comandos */
typedef struct {
    sh_command_t stages[SH_MAX_STAGES];
    size_t stage_count;
} sh_pipeline_t;

/* Resultado estruturado da execução POSIX do pipeline */
typedef struct {
    int32_t exit_code;
    bool signaled;
    int32_t term_signal;
    int32_t last_errno;
} sh_exec_result_t;

/*
 * Analisa uma linha de comando em um sh_pipeline_t validado.
 * Rejeita comandos vazios, aspas não fechadas, excesso de argumentos/estágios
 * e redirecionamentos inválidos ou duplicados.
 */
sh_status_t sh_parse_line(const char *line, size_t line_len, sh_pipeline_t *out_pipeline);

/*
 * Executa um pipeline validado utilizando fork, pipe, dup2, execvp e waitpid.
 * O código de saída registrado corresponde ao último estágio do pipeline.
 */
sh_status_t sh_execute_pipeline(const sh_pipeline_t *pipeline, sh_exec_result_t *out_result);

/*
 * Conveniência: analisa e executa uma string terminada em '\0'.
 */
sh_status_t sh_eval_cstr(const char *line, sh_exec_result_t *out_result);

/*
 * Instala manipuladores minimalistas via sigaction (SIGINT, SIGTERM) que apenas
 * atualizam uma flag volatile sig_atomic_t.
 */
sh_status_t sh_install_signal_handlers(void);

/* Consulta e limpa a flag de sinal recebido. */
sig_atomic_t sh_last_signal(void);
void sh_clear_signal(void);

/* Retorna descrição legível em pt-BR para o código de status. */
const char *sh_status_str(sh_status_t status);

#endif /* ARKHE_C_LABS_SHELL_H */
