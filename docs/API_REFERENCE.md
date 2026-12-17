# Referência da API e Protocolos — Arkhe OS

Este documento fornece a especificação completa das interfaces HTTP/REST, do protocolo MCP (Model Context Protocol) e das funções C-ABI móveis do Arkhe OS.

---

## 1. Endpoints HTTP/REST — Arkhe Kernel OS (`arkhe-os`)

**Porta Padrão**: `8080`

### `GET /health`
Retorna o estado de saúde básico do nó.

- **Resposta de Sucesso (`200 OK`)**:
  ```text
  OK
  ```

---

## 2. Servidor MCP de IA (`arkhe-mcp`)

**Porta Padrão (HTTP)**: `8081` (configurável via `ARKHE_MCP_ADDR`)

### Transporte Local `stdio` (`arkhe-mcp --stdio`)
Para hosts MCP locais como **Claude Desktop** e **Cursor**, execute o binário diretamente com a flag `--stdio`, sem iniciar um servidor TCP em segundo plano:

```bash
arkhe-mcp --stdio
```

- **Protocolo**: JSON-RPC 2.0 delimitado por quebra de linha (`\n`) em `stdin` e `stdout`.
- **Isolamento de logs**: No modo `--stdio`, o tracing em `stdout` é suprimido para que apenas quadros JSON-RPC 2.0 válidos sejam gravados em `stdout`; diagnósticos e erros são enviados para `stderr`.
- **Autenticação**: Como o processo é iniciado diretamente pelo host local via pipes `stdin`/`stdout`, `ARKHE_MCP_TOKEN` não é obrigatório no modo `--stdio`.
- **Exemplo de configuração para hosts MCP (Claude Desktop / Cursor)**:
  ```json
  {
    "mcpServers": {
      "arkhe-os": {
        "command": "arkhe-mcp",
        "args": ["--stdio"],
        "env": {
          "ARKHE_RUNTIME_URL": "http://127.0.0.1:8080",
          "ARKHE_RUNTIME_TOKEN": "<seu-token-runtime-opcional>"
        }
      }
    }
  }
  ```

### `POST /mcp`
Endpoint HTTP stateless para requisições JSON-RPC 2.0 do protocolo MCP.

- **Autenticação (fail-closed)**:
  - Exige `ARKHE_MCP_TOKEN` configurado no servidor com pelo menos **32 bytes** e sem espaços em branco.
  - Exige cabeçalho `Authorization: Bearer <ARKHE_MCP_TOKEN>` (validado com comparação em tempo constante sobre digests BLAKE3).
- **Ferramentas expostas em `tools/list`**:
  - `arkhe_status`: informa os componentes do Arkhe OS e, quando configurado, o estado de saúde do `arkhe-runtime`.
  - `arkhe_runtime_health`: consulta somente leitura em `GET /health` do `arkhe-runtime`.
  - `arkhe_evidence_get`: consulta somente leitura em `GET /v1/evidence/{digest}` no `arkhe-runtime` (requer digest BLAKE3 hexadecimal de 64 caracteres).
  - `arkhe_submit_work`: submete trabalho governado (`ProposedWork`) para `POST /v1/work` no `arkhe-runtime`.
- **Erros estruturados**:
  Respostas de falha de autenticação, configuração ausente do servidor ou `ARKHE_RUNTIME_URL` não configurado retornam campos estruturados `error_code`, `hint` (em `pt-BR`) e `doc_url` apontando para `docs/API_REFERENCE.md`:
  - `503 Service Unavailable` (`error_code`: `MCP_AUTH_UNCONFIGURED`): `ARKHE_MCP_TOKEN` ausente ou inválido.
  - `401 Unauthorized` (`error_code`: `AUTH_REQUIRED`): cabeçalho `Authorization: Bearer <token>` ausente ou incorreto.
  - Erro de ferramenta com `isError: true` (`error_code`: `MCP_RUNTIME_UNCONFIGURED`): `ARKHE_RUNTIME_URL` não definido ao invocar `arkhe_runtime_health`, `arkhe_evidence_get` ou `arkhe_submit_work`.

### `GET /health`
Retorna o estado de prontidão do servidor de contexto de IA.

- **Resposta de Sucesso (`200 OK`)**:
  ```text
  OK
  ```

---

## 3. Interfaces C-ABI / FFI Móveis (`libarkhe_mobile`)

Definidas em `crates/arkhe-mobile/src/lib.rs` e expostas em `arkhe_mobile.h`.

### `arkhe_mobile_init`
```c
char* arkhe_mobile_init(const char* config_json);
```
Inicializa o contexto do Arkhe OS na aplicação móvel.
- **Parâmetros**: `config_json` — String JSON com `trust_anchor`, `max_memory_mb` e `enable_pqc`.
- **Retorno**: Ponteiro para string JSON contendo resultado da inicialização. *(Deve ser liberada com `arkhe_mobile_free_string`)*.

### `arkhe_mobile_verify`
```c
int32_t arkhe_mobile_verify(const char* hash_ptr);
```
Verifica um hash criptográfico contra as regras zero-trust do Arkhe.
- **Retorno**: `1` em caso de sucesso, `0` para falha de verificação, `-1` para entrada inválida.

### `arkhe_mobile_execute_mcp`
```c
char* arkhe_mobile_execute_mcp(const char* prompt_json);
```
Executa um enquadramento e roteamento MCP diretamente no dispositivo móvel.
- **Retorno**: Ponteiro para resposta JSON da execução com proteção fail-closed.

### `arkhe_mobile_status`
```c
char* arkhe_mobile_status(void);
```
Retorna o estado atual da runtime móvel em formato JSON.

### `arkhe_mobile_free_string`
```c
void arkhe_mobile_free_string(char* ptr);
```
Libera a memória alocada por strings de retorno das funções FFI.

---

## 4. Variáveis de Ambiente e Flags CLI

| Variável de Ambiente | Descrição | Valor Padrão |
|---|---|---|
| `ARKHE_MCP_ADDR` | Endereço TCP de escuta do servidor HTTP `arkhe-mcp` | `0.0.0.0:8081` |
| `ARKHE_MCP_TOKEN` | Token Bearer de entrada obrigatório para `POST /mcp` (mínimo de 32 bytes, sem espaços; fail-closed 503 se ausente) | *(não definido)* |
| `ARKHE_RUNTIME_URL` | URL base do `arkhe-runtime` consumido pelas ferramentas MCP (`arkhe_runtime_health`, `arkhe_evidence_get`, `arkhe_submit_work`) | *(não definido)* |
| `ARKHE_RUNTIME_TOKEN` | Token Bearer de saída opcional enviado pelo `arkhe-mcp` ao `arkhe-runtime` | *(não definido)* |
| `ARKHE_TRUST_ANCHOR` | Identificador da âncora de confiança do nó | `arkhe:reference-node-2026` |
| `ARKHE_DISK_BUDGET_BYTES` | Orçamento máximo de espaço em disco em bytes | `1073741824` (1GB) |
| `ARKHE_BUDGET` | Orçamento de cota para operações MCP | `100.0` |
| `RUST_LOG` | Nível de verbosidade de logs | `info` |
| `SOURCE_DATE_EPOCH` | Timestamp fixo para compilação reprodutível | `1787836800` |

### Flags CLI de `arkhe-mcp`

| Flag CLI | Descrição |
|---|---|
| `--stdio` | Inicia o servidor MCP em modo JSON-RPC 2.0 sobre `stdin`/`stdout` (com diagnósticos apenas em `stderr`) |
| `--probe-readyz` | Executa sonda HTTP em `GET /readyz` do endereço configurado em `ARKHE_MCP_ADDR` e retorna código `0` se saudável |
