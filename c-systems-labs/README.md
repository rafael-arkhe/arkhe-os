# Laboratórios de Programação em C de Sistemas (`c-systems-labs`)

Implementação dos **5 Projetos Canônicos em C** do *C Programming Roadmap*, estritamente isolados em `c-systems-labs/`, seguindo o padrão **C11** (`-std=c11 -Wall -Wextra -Werror -pedantic -D_POSIX_C_SOURCE=200809L`) com disciplina *fail-closed* de segurança de memória, aritmética verificada, tratamento de `errno`/`EINTR` e verificação obrigatória com **ASan**, **UBSan**, **TSan** e **Valgrind**.

## Projetos Canônicos

| Projeto | Referência USF | Contrato Público | Implementação | Escopo Principal |
| :--- | :--- | :--- | :--- | :--- |
| **Calculator** | `LAB-06` / `LAB-07` | `include/calculator.h` | `src/calculator.c` | Lexer (*tagged union*), parser *recursive descent* determinístico e avaliador `int64_t` com detecção *fail-closed* de divisão/módulo por zero, *overflow/underflow* e profundidade máxima. |
| **Text Editor** | `LAB-18` | `include/text_editor.h` | `src/text_editor.c` | *Gap buffer* em memória com limites explícitos de bytes/linhas, busca/leitura segura, salvamento atômico (`mkstemp` + `write` loop + `fsync` + `rename`) e rejeição de *path traversal*. |
| **Shell** | `LAB-15` | `include/shell.h` | `src/shell.c` | Parser seguro de linha de comando (limites de argumentos/estágios, aspas, redirecionamentos) e execução POSIX real (`fork`, `execvp`, `waitpid`, pipes, `<`/`>`/`>>`, `sigaction` + `volatile sig_atomic_t`). |
| **Memory Allocator** | `LAB-24` | `include/memory_allocator.h` | `src/memory_allocator.c` | Alocador em arena fixa com *free-list* explícita, alinhamento `max_align_t`/16 bytes, *splitting*, *coalescing*, proteção de *overflow* em `calloc`, detecção de *double-free*, ponteiro inválido e canário. |
| **HTTP Server** | `LAB-04` | `include/http_server.h` | `src/http_server.c` | Parser HTTP/1.1 *fail-closed* contra *request smuggling* (`Content-Length` duplicado, `Transfer-Encoding` + `Content-Length`, `CRLF` inválido, *path traversal*) e servidor POSIX multi-thread (`pthread` + `pthread_mutex_t` + timeouts + shutdown gracioso). |

## Compilação e Verificação

Execute a partir do diretório `c-systems-labs/`:

```bash
# Compilar e executar todos os testes com AddressSanitizer + UndefinedBehaviorSanitizer
make test-asan

# Compilar e executar os testes concorrentes do servidor HTTP com ThreadSanitizer
make test-tsan

# Compilar sem sanitizers e executar todos os testes sob Valgrind
make test-valgrind

# Limpar artefatos de build
make clean
```
