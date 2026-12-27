#include "shell.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile sig_atomic_t g_last_signal = 0;

static void sh_signal_handler(int signo) {
    g_last_signal = (sig_atomic_t)signo;
}

sh_status_t sh_install_signal_handlers(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = sh_signal_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;

    if (sigaction(SIGINT, &sa, NULL) < 0) {
        return SH_ERR_SIGNAL;
    }
    if (sigaction(SIGTERM, &sa, NULL) < 0) {
        return SH_ERR_SIGNAL;
    }
    return SH_OK;
}

sig_atomic_t sh_last_signal(void) {
    return g_last_signal;
}

void sh_clear_signal(void) {
    g_last_signal = 0;
}

static bool is_ws(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static bool is_op_char(char c) {
    return c == '|' || c == '<' || c == '>';
}

static sh_status_t read_word(
    const char *line,
    size_t line_len,
    size_t *pos,
    char *out_buf,
    size_t out_cap
) {
    size_t i = *pos;
    size_t out_len = 0;
    bool in_single = false;
    bool in_double = false;

    while (i < line_len) {
        char c = line[i];
        if (!in_single && !in_double) {
            if (is_ws(c) || is_op_char(c)) {
                break;
            }
            if (c == '\'') {
                in_single = true;
                i++;
                continue;
            }
            if (c == '"') {
                in_double = true;
                i++;
                continue;
            }
            if (c == '\\') {
                if (i + 1 >= line_len) {
                    return SH_ERR_SYNTAX;
                }
                i++;
                c = line[i];
            }
        } else if (in_single) {
            if (c == '\'') {
                in_single = false;
                i++;
                continue;
            }
        } else if (in_double) {
            if (c == '"') {
                in_double = false;
                i++;
                continue;
            }
            if (c == '\\' && i + 1 < line_len &&
                (line[i + 1] == '"' || line[i + 1] == '\\')) {
                i++;
                c = line[i];
            }
        }

        if (out_len + 1 >= out_cap) {
            return SH_ERR_TOKEN_TOO_LONG;
        }
        out_buf[out_len++] = c;
        i++;
    }

    if (in_single || in_double) {
        return SH_ERR_UNCLOSED_QUOTE;
    }

    out_buf[out_len] = '\0';
    *pos = i;
    return SH_OK;
}

sh_status_t sh_parse_line(const char *line, size_t line_len, sh_pipeline_t *out_pipeline) {
    if (line == NULL || out_pipeline == NULL) {
        return SH_ERR_NULL_ARG;
    }
    if (line_len == 0) {
        return SH_ERR_EMPTY_CMD;
    }
    if (line_len > (size_t)SH_MAX_LINE_LEN) {
        return SH_ERR_LINE_TOO_LONG;
    }

    memset(out_pipeline, 0, sizeof(*out_pipeline));

    size_t pos = 0;
    size_t stage_idx = 0;
    bool expect_stage = true;

    while (pos < line_len) {
        while (pos < line_len && is_ws(line[pos])) {
            pos++;
        }
        if (pos >= line_len) {
            break;
        }

        if (line[pos] == '\0') {
            return SH_ERR_SYNTAX;
        }

        if (line[pos] == '|') {
            if (expect_stage || out_pipeline->stages[stage_idx].argc == 0) {
                return SH_ERR_SYNTAX;
            }
            stage_idx++;
            if (stage_idx >= (size_t)SH_MAX_STAGES) {
                return SH_ERR_TOO_MANY_STAGES;
            }
            expect_stage = true;
            pos++;
            continue;
        }

        sh_command_t *cmd = &out_pipeline->stages[stage_idx];

        if (line[pos] == '<' || line[pos] == '>') {
            bool is_input = (line[pos] == '<');
            sh_redir_mode_t mode = SH_REDIR_TRUNC;
            pos++;
            if (!is_input && pos < line_len && line[pos] == '>') {
                mode = SH_REDIR_APPEND;
                pos++;
            }

            while (pos < line_len && is_ws(line[pos])) {
                pos++;
            }
            if (pos >= line_len || is_op_char(line[pos])) {
                return SH_ERR_INVALID_REDIR;
            }

            char target[SH_MAX_TOKEN_LEN];
            sh_status_t st = read_word(line, line_len, &pos, target, sizeof(target));
            if (st != SH_OK) {
                return st;
            }
            if (target[0] == '\0') {
                return SH_ERR_INVALID_REDIR;
            }

            if (is_input) {
                if (cmd->has_input_redir) {
                    return SH_ERR_INVALID_REDIR;
                }
                cmd->has_input_redir = true;
                memcpy(cmd->input_path, target, strlen(target) + 1);
            } else {
                if (cmd->output_mode != SH_REDIR_NONE) {
                    return SH_ERR_INVALID_REDIR;
                }
                cmd->output_mode = mode;
                memcpy(cmd->output_path, target, strlen(target) + 1);
            }
            expect_stage = false;
            continue;
        }

        if (cmd->argc >= (size_t)SH_MAX_ARGS) {
            return SH_ERR_TOO_MANY_ARGS;
        }

        sh_status_t st = read_word(
            line, line_len, &pos, cmd->argv_storage[cmd->argc], SH_MAX_TOKEN_LEN
        );
        if (st != SH_OK) {
            return st;
        }
        cmd->argv[cmd->argc] = cmd->argv_storage[cmd->argc];
        cmd->argc++;
        cmd->argv[cmd->argc] = NULL;
        expect_stage = false;
    }

    if (expect_stage) {
        if (stage_idx == 0 && out_pipeline->stages[0].argc == 0) {
            return SH_ERR_EMPTY_CMD;
        }
        return SH_ERR_SYNTAX;
    }

    out_pipeline->stage_count = stage_idx + 1;
    for (size_t s = 0; s < out_pipeline->stage_count; s++) {
        if (out_pipeline->stages[s].argc == 0) {
            return SH_ERR_SYNTAX;
        }
    }

    return SH_OK;
}

static void close_all_pipes(int pipes[][2], size_t pipe_count) {
    for (size_t i = 0; i < pipe_count; i++) {
        if (pipes[i][0] >= 0) {
            close(pipes[i][0]);
            pipes[i][0] = -1;
        }
        if (pipes[i][1] >= 0) {
            close(pipes[i][1]);
            pipes[i][1] = -1;
        }
    }
}

sh_status_t sh_execute_pipeline(const sh_pipeline_t *pipeline, sh_exec_result_t *out_result) {
    if (pipeline == NULL || out_result == NULL) {
        return SH_ERR_NULL_ARG;
    }
    if (pipeline->stage_count == 0 || pipeline->stage_count > (size_t)SH_MAX_STAGES) {
        return SH_ERR_SYNTAX;
    }

    memset(out_result, 0, sizeof(*out_result));

    size_t n = pipeline->stage_count;
    size_t pipe_count = (n > 1) ? (n - 1) : 0;
    int pipes[SH_MAX_STAGES][2];
    for (size_t i = 0; i < (size_t)SH_MAX_STAGES; i++) {
        pipes[i][0] = -1;
        pipes[i][1] = -1;
    }

    for (size_t i = 0; i < pipe_count; i++) {
        if (pipe(pipes[i]) < 0) {
            out_result->last_errno = errno;
            close_all_pipes(pipes, i);
            return SH_ERR_PIPE;
        }
    }

    pid_t pids[SH_MAX_STAGES];
    size_t spawned = 0;

    for (size_t i = 0; i < n; i++) {
        pid_t pid = fork();
        if (pid < 0) {
            out_result->last_errno = errno;
            close_all_pipes(pipes, pipe_count);
            for (size_t j = 0; j < spawned; j++) {
                int wstatus = 0;
                while (waitpid(pids[j], &wstatus, 0) < 0 && errno == EINTR) {
                }
            }
            return SH_ERR_FORK;
        }

        if (pid == 0) {
            /* Processo filho: restaura sinais padrão */
            struct sigaction dsa;
            memset(&dsa, 0, sizeof(dsa));
            dsa.sa_handler = SIG_DFL;
            sigemptyset(&dsa.sa_mask);
            sigaction(SIGINT, &dsa, NULL);
            sigaction(SIGTERM, &dsa, NULL);

            if (i > 0) {
                if (dup2(pipes[i - 1][0], STDIN_FILENO) < 0) {
                    _exit(126);
                }
            }
            if (i + 1 < n) {
                if (dup2(pipes[i][1], STDOUT_FILENO) < 0) {
                    _exit(126);
                }
            }
            close_all_pipes(pipes, pipe_count);

            const sh_command_t *cmd = &pipeline->stages[i];
            if (cmd->has_input_redir) {
                int in_fd = open(cmd->input_path, O_RDONLY);
                if (in_fd < 0) {
                    _exit(126);
                }
                if (dup2(in_fd, STDIN_FILENO) < 0) {
                    close(in_fd);
                    _exit(126);
                }
                close(in_fd);
            }

            if (cmd->output_mode != SH_REDIR_NONE) {
                int flags = O_WRONLY | O_CREAT |
                            ((cmd->output_mode == SH_REDIR_APPEND) ? O_APPEND : O_TRUNC);
                int out_fd = open(cmd->output_path, flags, 0644);
                if (out_fd < 0) {
                    _exit(126);
                }
                if (dup2(out_fd, STDOUT_FILENO) < 0) {
                    close(out_fd);
                    _exit(126);
                }
                close(out_fd);
            }

            /* execvp exige char *const argv[] */
            char *exec_argv[SH_MAX_ARGS + 1];
            for (size_t a = 0; a < cmd->argc; a++) {
                exec_argv[a] = cmd->argv[a];
            }
            exec_argv[cmd->argc] = NULL;

            execvp(exec_argv[0], exec_argv);
            _exit(errno == ENOENT ? 127 : 126);
        }

        pids[spawned++] = pid;
    }

    close_all_pipes(pipes, pipe_count);

    sh_status_t wait_err = SH_OK;
    for (size_t i = 0; i < spawned; i++) {
        int wstatus = 0;
        pid_t w;
        do {
            w = waitpid(pids[i], &wstatus, 0);
        } while (w < 0 && errno == EINTR);

        if (w < 0) {
            out_result->last_errno = errno;
            wait_err = SH_ERR_WAIT;
            continue;
        }

        if (i + 1 == spawned) {
            if (WIFEXITED(wstatus)) {
                out_result->exit_code = (int32_t)WEXITSTATUS(wstatus);
                out_result->signaled = false;
                out_result->term_signal = 0;
            } else if (WIFSIGNALED(wstatus)) {
                out_result->signaled = true;
                out_result->term_signal = (int32_t)WTERMSIG(wstatus);
                out_result->exit_code = 128 + out_result->term_signal;
            }
        }
    }

    return wait_err;
}

sh_status_t sh_eval_cstr(const char *line, sh_exec_result_t *out_result) {
    if (line == NULL || out_result == NULL) {
        return SH_ERR_NULL_ARG;
    }
    sh_pipeline_t pipeline;
    sh_status_t st = sh_parse_line(line, strlen(line), &pipeline);
    if (st != SH_OK) {
        return st;
    }
    return sh_execute_pipeline(&pipeline, out_result);
}

const char *sh_status_str(sh_status_t status) {
    switch (status) {
        case SH_OK: return "ok";
        case SH_ERR_NULL_ARG: return "argumento nulo";
        case SH_ERR_EMPTY_CMD: return "comando vazio";
        case SH_ERR_LINE_TOO_LONG: return "linha de comando excede o limite";
        case SH_ERR_TOKEN_TOO_LONG: return "argumento excede o limite de caracteres";
        case SH_ERR_TOO_MANY_ARGS: return "número máximo de argumentos excedido";
        case SH_ERR_TOO_MANY_STAGES: return "número máximo de estágios no pipeline excedido";
        case SH_ERR_UNCLOSED_QUOTE: return "aspas não fechadas";
        case SH_ERR_INVALID_REDIR: return "redirecionamento inválido ou duplicado";
        case SH_ERR_SYNTAX: return "erro de sintaxe no pipeline";
        case SH_ERR_PIPE: return "falha ao criar pipe POSIX";
        case SH_ERR_FORK: return "falha ao criar processo filho (fork)";
        case SH_ERR_WAIT: return "falha ao aguardar processo filho (waitpid)";
        case SH_ERR_SIGNAL: return "falha ao configurar manipulador de sinal";
    }
    return "erro desconhecido";
}
