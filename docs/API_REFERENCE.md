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

## 2. Endpoints HTTP/REST — Servidor MCP de IA (`arkhe-mcp`)

**Porta Padrão**: `8081` (configurável via `ARKHE_MCP_ADDR`)

### `GET /health`, `GET /healthz`, `GET /readyz`, `GET /metrics`
Sondas de saúde, prontidão e métricas Prometheus do servidor de contexto de IA (abertas sem autenticação Bearer).

- **Resposta de Sucesso (`200 OK` em `/health`)**:
  ```text
  OK
  ```

### Transporte `stdio` (`arkhe-mcp --stdio`)

Para hosts MCP locais (como Claude Desktop e Cursor), execute `arkhe-mcp --stdio` como subprocesso sem vincular porta TCP nem configurar `ARKHE_MCP_TOKEN`:

- **`stdin` / `stdout`**: quadros JSON-RPC 2.0 delimitados por quebra de linha (`\n`). A telemetria em `stdout` é suprimida para garantir zero bytes não-JSON no fluxo de saída.
- **`stderr`**: reservado exclusivamente para diagnósticos operacionais e mensagens de erro.
- **Negociação de protocolo**: `initialize` aceita `2025-03-26` (mais recente) e preserva retrocompatibilidade com `2024-11-05`.
- **Ferramentas expostas em `tools/list`**: `arkhe_status`, `arkhe_runtime_health`, `arkhe_evidence_get` e `arkhe_submit_work`.

Exemplo de configuração em um host MCP local:

```json
{
  "mcpServers": {
    "arkhe-os": {
      "command": "arkhe-mcp",
      "args": ["--stdio"],
      "env": {
        "ARKHE_RUNTIME_URL": "http://127.0.0.1:8080",
        "ARKHE_RUNTIME_TOKEN": "<token-opcional-do-runtime>"
      }
    }
  }
}
```

### Transporte Streamable HTTP

Todos os métodos em `/mcp` (`POST`, `GET` e `DELETE`) exigem autenticação Bearer fail-closed (`Authorization: Bearer <ARKHE_MCP_TOKEN>`), validada em tempo constante com digest BLAKE3 e comprimento mínimo de 32 bytes (`MIN_MCP_TOKEN_LEN = 32`).

- **`POST /mcp`**: recebe requisições JSON-RPC 2.0 (`initialize`, `tools/list`, `tools/call`, `ping`, `notifications/initialized`). Ao receber `initialize`, negocia `protocolVersion` (`2025-03-26` ou `2024-11-05`) e retorna o cabeçalho `Mcp-Session-Id` com o identificador da sessão ativa. Requisições subsequentes com `Mcp-Session-Id` têm a sessão validada.
- **`GET /mcp`**: abre fluxo Server-Sent Events (`Content-Type: text/event-stream`, `Cache-Control: no-cache`) quando chamado com `Accept: text/event-stream` e um `Mcp-Session-Id` válido.
- **`DELETE /mcp`**: encerra a sessão informada em `Mcp-Session-Id` retornando `204 No Content`. Chamadas posteriores com o mesmo `Mcp-Session-Id` retornam `404 Not Found` (`MCP_SESSION_NOT_FOUND`).

### Erros Estruturados

Erros de autenticação, sessão e configuração de runtime retornam payload JSON estruturado com `error_code`, `message`, `hint` (em `pt-BR`) e `doc_url`:

| Código (`error_code`) | Status / Contexto | Causa e Remediação |
|---|---|---|
| `MCP_AUTH_UNCONFIGURED` | `503 Service Unavailable` em `/mcp` | `ARKHE_MCP_TOKEN` ausente ou menor que 32 bytes. Defina `ARKHE_MCP_TOKEN` (>= 32 bytes sem espaços) ou use `arkhe-mcp --stdio`. |
| `AUTH_REQUIRED` | `401 Unauthorized` em `/mcp` | Cabeçalho `Authorization: Bearer <ARKHE_MCP_TOKEN>` ausente ou inválido. |
| `ARKHE_RUNTIME_URL_UNCONFIGURED` | `isError: true` em `tools/call` | `ARKHE_RUNTIME_URL` não configurado ao chamar `arkhe_runtime_health`, `arkhe_evidence_get` ou `arkhe_submit_work`. Defina `ARKHE_RUNTIME_URL` e opcionalmente `ARKHE_RUNTIME_TOKEN`. |
| `MCP_SESSION_REQUIRED` | `400 Bad Request` em `GET`/`DELETE /mcp` | Cabeçalho `Mcp-Session-Id` ausente. Execute `POST /mcp` com `initialize` primeiro. |
| `MCP_SESSION_NOT_FOUND` | `404 Not Found` em `/mcp` | `Mcp-Session-Id` inexistente ou já encerrado via `DELETE /mcp`. |
| `MCP_NOT_ACCEPTABLE` | `406 Not Acceptable` em `GET /mcp` | Cabeçalho `Accept` não aceita `text/event-stream`. |
| `MCP_ORIGIN_FORBIDDEN` | `403 Forbidden` em `/mcp` | Cabeçalho `Origin` fora da allowlist configurada em `ARKHE_MCP_ALLOWED_ORIGINS` (MCP 2025-03-26). |
| `MCP_SESSION_CAPACITY_EXCEEDED` | `429 Too Many Requests` em `POST /mcp` | Limite `ARKHE_MCP_MAX_SESSIONS` atingido após purga de sessões expiradas por `idle_ttl`. |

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
| `ARKHE_TRUST_ANCHOR` | Identificador da âncora de confiança do nó | `arkhe:reference-node-2026` |
| `ARKHE_DISK_BUDGET_BYTES` | Orçamento máximo de espaço em disco em bytes | `1073741824` (1GB) |
| `ARKHE_BUDGET` | Orçamento de cota para operações MCP | `100.0` |
| `ARKHE_MCP_ADDR` | Endereço TCP de escuta HTTP do `arkhe-mcp` | `127.0.0.1:8081` |
| `ARKHE_MCP_ALLOWED_ORIGINS` | Lista separada por vírgulas de origens `Origin` permitidas em `/mcp` (MCP 2025-03-26) | Origens loopback (`localhost`, `127.0.0.1`, `[::1]`) |
| `ARKHE_MCP_MAX_SESSIONS` | Capacidade máxima de sessões Streamable HTTP simultâneas em memória | `1024` |
| `ARKHE_MCP_SESSION_IDLE_TTL_SECS` | Tempo de vida ocioso (`idle_ttl`) de uma sessão Streamable HTTP em segundos | `1800` (30 min) |
| `ARKHE_MCP_TOKEN` | Token Bearer de entrada obrigatório para `/mcp` (mínimo 32 bytes sem espaços; fail-closed 503 se ausente) | *(obrigatório em modo HTTP)* |
| `ARKHE_RUNTIME_URL` | URL base da instância `arkhe-runtime` consultada pelas ferramentas MCP | *(não configurado)* |
| `ARKHE_RUNTIME_TOKEN` | Token Bearer de saída enviado pelo `arkhe-mcp` ao `arkhe-runtime` | *(opcional)* |
| `RUST_LOG` | Nível de verbosidade de logs | `info` |
| `SOURCE_DATE_EPOCH` | Timestamp fixo para compilação reprodutível | `1787836800` |

### Flags CLI (`arkhe-mcp`)

| Flag | Descrição |
|---|---|
| `--stdio` | Executa o servidor MCP em modo JSON-RPC 2.0 delimitado por quebra de linha sobre `stdin`/`stdout`, com diagnósticos apenas em `stderr`. |
| `--probe-readyz` | Executa sonda HTTP em `/readyz` contra `ARKHE_MCP_ADDR` e retorna código de saída `0` se pronto. |
