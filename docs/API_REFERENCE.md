# Referência da API e Protocolos — Arkhe OS

Este documento fornece a especificação completa das interfaces HTTP/REST, do protocolo MCP (Model Context Protocol) e das funções C-ABI móveis do Arkhe OS.

---

## 1. Endpoints HTTP/REST — Arkhe Kernel OS (`arkhe-os`)

O binário `arkhe-os` (`crates/arkhe-os-core/src/main.rs` e `crates/arkhe-os-core/src/http.rs`) separa explicitamente as sondas públicas dos endpoints operacionais de telemetria em dois listeners TCP:

1. **Listener público de sondas (`ARKHE_OS_ADDR`, padrão `127.0.0.1:8080`)**: expõe apenas `GET /health`, `GET /healthz` e `GET /readyz` sem autenticação. Rotas operacionais (`/status`, `/v1/*`, `/metrics`) são isoladas e retornam `404 Not Found` neste listener.
2. **Listener loopback de telemetria (`ARKHE_OS_TELEMETRY_ADDR`, padrão `127.0.0.1:8081`, estritamente loopback `127.0.0.0/8` ou `::1`)**: expõe `GET /status`, `GET /v1/budget`, `GET /v1/wormgraph/events`, `GET /v1/invariants` e `GET /metrics`, todos protegidos por autenticação Bearer **fail-closed**.

> **Atenção ao executar `arkhe-os` e `arkhe-mcp` na mesma máquina:** ambos usam `127.0.0.1:8081` por padrão (`ARKHE_OS_TELEMETRY_ADDR` vs `ARKHE_MCP_ADDR`). Defina `ARKHE_OS_TELEMETRY_ADDR` para outra porta loopback (por exemplo, `127.0.0.1:8082`) para evitar conflito de porta.

> **Nota para consumidores de biblioteca:** o roteador programático `arkhe_os_core::http::build_router(state)` combina as sondas (`/health`, `/healthz`, `/readyz`, sem autenticação) e o sub-roteador `telemetry_router(state)` (`/status`, `/v1/*`, com autenticação Bearer fail-closed) em um único `axum::Router`.

### Sondas de Saúde e Prontidão (Listener de Sondas — porta padrão `8080`, sem autenticação)

#### `GET /health`
Sonda de liveness legada para compatibilidade com verificadores simples.

- **Resposta de Sucesso (`200 OK`) no binário `arkhe-os`**:
  ```text
  OK
  ```
  *(Em `arkhe_os_core::http::build_router`, `/health` atua como alias de `/healthz` e retorna JSON.)*

#### `GET /healthz`
Sonda estruturada de liveness (`arkhe-health`), confirmando que o processo está ativo e aceitando conexões HTTP.

- **Resposta de Sucesso (`200 OK`, `application/json`)**:
  ```json
  {
    "status": "ok",
    "service": "arkhe-os-core"
  }
  ```

#### `GET /readyz`
Sonda estruturada de prontidão (`arkhe-health`). Verifica de forma somente leitura o check `ledger_dir`: o nó só é considerado pronto quando `ARKHE_LEDGER_DIR` contém um banco SQLite legível do WormGraph (`wormgraph.db` ou `index.db` com a tabela `events`), ou quando `ARKHE_OS_ALLOW_EMPTY_LEDGER` está definido como `1`/`true` e `ARKHE_LEDGER_DIR` aponta para um diretório existente ainda sem banco inicializado.

- **Resposta de Sucesso (`200 OK`, `application/json`)**:
  ```json
  {
    "ready": true,
    "service": "arkhe-os-core",
    "checks": {
      "ledger_dir": "ok"
    }
  }
  ```
- **Resposta Indisponível (`503 Service Unavailable`, `application/json`)**:
  ```json
  {
    "ready": false,
    "service": "arkhe-os-core",
    "checks": {
      "ledger_dir": "unavailable"
    }
  }
  ```

### Autenticação Fail-Closed dos Endpoints de Telemetria e Métricas

Todas as rotas do listener loopback (`GET /metrics`, `GET /status`, `GET /v1/budget`, `GET /v1/wormgraph/events` e `GET /v1/invariants`) exigem `ARKHE_OS_TELEMETRY_TOKEN` configurado com no mínimo **32 bytes** sem espaços em branco (`MIN_TELEMETRY_TOKEN_LEN = 32`) e o cabeçalho `Authorization: Bearer <ARKHE_OS_TELEMETRY_TOKEN>`:

| Status HTTP | Condição | Resposta |
|---|---|---|
| `503 Service Unavailable` | `ARKHE_OS_TELEMETRY_TOKEN` ausente, vazio, com espaços ou `< 32` bytes | JSON `{"error": "TELEMETRY_AUTH_UNCONFIGURED", "message": "..."}` |
| `401 Unauthorized` | Cabeçalho `Authorization: Bearer <token>` ausente ou inválido | Cabeçalho `WWW-Authenticate: Bearer`; JSON `{"error": "AUTH_REQUIRED", "message": "..."}` em `/status` e `/v1/*`, ou texto `unauthorized\n` em `/metrics` |

### Telemetria e Métricas (Listener Loopback — porta padrão `8081`, Bearer obrigatório)

#### `GET /metrics`
Expõe métricas no formato texto Prometheus (`arkhe-observability`), incluindo contadores e histogramas HTTP (`http_requests_total`, `http_request_duration_seconds_bucket` com `service="arkhe-os-core"`) e erros de leitura SQLite do WormGraph (`arkhe_wormgraph_telemetry_read_errors_total`).

- **Resposta de Sucesso (`200 OK`, `text/plain`)**: payload Prometheus compatível com scraping autenticado via Bearer token.

#### `GET /status`
Retorna o relatório vivo dos componentes do nó (`Vec<ComponentStatus>`). Segue disciplina epistêmica estrita: `liveness` permanece `UP` (sem `record_hash`) e nunca é promovido a `VERIFIED`; `wormgraph` reporta `VERIFIED` com `record_hash` BLAKE3 (64 caracteres hex) apenas quando há registro válido no ledger, ou `UNAVAILABLE` caso contrário.

- **Resposta de Sucesso (`200 OK`, `application/json`)**:
  ```json
  [
    {
      "name": "liveness",
      "state": "UP",
      "detail": "the process accepts connections"
    },
    {
      "name": "wormgraph",
      "state": "VERIFIED",
      "detail": "ledger de proveniência BLAKE3 encadeado e verificado",
      "record_hash": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    }
  ]
  ```

#### `GET /v1/budget`
Retorna a política atual de orçamento operacional (`BudgetDto`), carregada das variáveis `ARKHE_BUDGET_TOTAL`, `ARKHE_BUDGET_USED` e `ARKHE_BUDGET_UNIT`. Quando `ARKHE_BUDGET_TOTAL` não está definido, retorna `configured: false`.

- **Resposta de Sucesso (`200 OK`, `application/json`)**:
  ```json
  {
    "configured": true,
    "used": 12.5,
    "total": 50.0,
    "unit": "USD"
  }
  ```

#### `GET /v1/wormgraph/events`
Retorna eventos recentes de proveniência do ledger WormGraph em ordem decrescente de `sequence` (`WormEventsResponseDto`), atendidos a partir de um snapshot compartilhado em cache de TTL curto (`500 ms`).

- **Parâmetros de consulta**:
  - `limit` *(opcional, inteiro)*: quantidade máxima de eventos retornados. Padrão `50` (`DEFAULT_WORMGRAPH_LIMIT`); valores acima de `200` são truncados de forma segura pelo servidor (`MAX_WORMGRAPH_LIMIT = 200`).
- **Tipos de evento (`kind`)**: `BOOT`, `VERIFY_OK`, `VERIFY_FAIL`, `SIGN`, `REKOR`, `IDE`, `DEFENSE`, `MONITOR`.
- **Resposta de Sucesso (`200 OK`, `application/json`)**:
  ```json
  {
    "total": 5,
    "events": [
      {
        "sequence": 5,
        "kind": "VERIFY_OK",
        "summary": "Evento WormGraph #5 (VERIFY_OK)",
        "cid": "bafk...",
        "timestamp_ns": 1700000000000000005,
        "payload_hex": "...",
        "record_hash": "..."
      }
    ]
  }
  ```

#### `GET /v1/invariants`
Retorna a avaliação viva das invariantes operacionais do nó (`Vec<InvariantDto>`: `INV-OS-01` a `INV-OS-05`), indicando `status` (`VERIFIED`, `PARTIAL` ou `FAILED`), `category` (`AUDIT`, `SAFETY`, `CRYPTO`, `GOV`), `statement` e `falsifier`.

- **Resposta de Sucesso (`200 OK`, `application/json`)**:
  ```json
  [
    {
      "id": "INV-OS-01",
      "statement": "Liveness HTTP não é promovida a verificação criptográfica",
      "falsifier": "Componente liveness reportar VERIFIED ou fabricar record_hash",
      "category": "AUDIT",
      "status": "VERIFIED"
    }
  ]
  ```

---

## 2. Servidor MCP de IA (`arkhe-mcp`)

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
| `ARKHE_OS_ADDR` | Endereço TCP de escuta do listener público de sondas do `arkhe-os` (`/health`, `/healthz`, `/readyz`) | `127.0.0.1:8080` |
| `ARKHE_OS_TELEMETRY_ADDR` | Endereço loopback obrigatório (`127.0.0.0/8` ou `::1`) do listener de telemetria do `arkhe-os` (`/status`, `/v1/*`, `/metrics`) | `127.0.0.1:8081` |
| `ARKHE_OS_TELEMETRY_TOKEN` | Token Bearer obrigatório para `/status`, `/v1/*` e `/metrics` do `arkhe-os` (mínimo 32 bytes sem espaços; fail-closed `503` se ausente) | *(obrigatório para telemetria)* |
| `ARKHE_LEDGER_DIR` | Diretório do ledger SQLite do WormGraph (`wormgraph.db` ou `index.db`) lido pelo `arkhe-os` | *(não configurado / modo efêmero)* |
| `ARKHE_OS_ALLOW_EMPTY_LEDGER` | Quando `1` ou `true`, permite que `/readyz` aceite `ARKHE_LEDGER_DIR` existente ainda sem arquivo SQLite | `false` |
| `ARKHE_BUDGET_TOTAL` | Limite total de orçamento exposto em `GET /v1/budget` (quando ausente, `configured: false`) | *(não configurado)* |
| `ARKHE_BUDGET_USED` | Valor consumido do orçamento exposto em `GET /v1/budget` | `0.0` |
| `ARKHE_BUDGET_UNIT` | Unidade monetária/de cota exposta em `GET /v1/budget` | `USD` |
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

### Flags CLI (`arkhe-os` e `arkhe-mcp`)

| Binário | Flag | Descrição |
|---|---|---|
| `arkhe-os` | `--probe-readyz` | Executa sonda HTTP em `/readyz` contra `ARKHE_OS_ADDR` (com limite de 64 KiB e timeout de 2 s) e retorna código de saída `0` se pronto. |
| `arkhe-mcp` | `--stdio` | Executa o servidor MCP em modo JSON-RPC 2.0 delimitado por quebra de linha sobre `stdin`/`stdout`, com diagnósticos apenas em `stderr`. |
| `arkhe-mcp` | `--probe-readyz` | Executa sonda HTTP em `/readyz` contra `ARKHE_MCP_ADDR` e retorna código de saída `0` se pronto. |
