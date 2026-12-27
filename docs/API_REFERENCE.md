# Referência da API e Protocolos — Arkhe OS

Este documento fornece a especificação completa das interfaces HTTP/REST, do protocolo MCP (Model Context Protocol) e das funções C-ABI móveis do Arkhe OS.

---

## 1. Endpoints HTTP/REST — Arkhe Kernel OS (`arkhe-os`)

O binário `arkhe-os` (`crates/arkhe-os-core/src/main.rs`) separa explicitamente as sondas públicas de saúde dos endpoints operacionais de telemetria e métricas em dois listeners HTTP distintos:

1. **Listener público de sondas (`ARKHE_OS_ADDR`, padrão `127.0.0.1:8080`)**: expõe apenas `/health`, `/healthz` e `/readyz` sem autenticação Bearer. Rotas de telemetria e métricas (`/status`, `/v1/*`, `/metrics`) são isoladas fora deste listener e retornam `404 Not Found`.
2. **Listener de telemetria loopback (`ARKHE_OS_TELEMETRY_ADDR`, padrão `127.0.0.1:8081`)**: aceita apenas endereços loopback (`127.0.0.0/8` ou `::1`) e expõe `/status`, `/v1/budget`, `/v1/wormgraph/events`, `/v1/invariants` e `/metrics`, todos protegidos por autenticação Bearer **fail-closed**.

> **Nota sobre portas locais:** o padrão de `ARKHE_OS_TELEMETRY_ADDR` (`127.0.0.1:8081`) coincide com o padrão de `ARKHE_MCP_ADDR`. Ao executar `arkhe-os` e `arkhe-mcp` na mesma máquina, defina `ARKHE_OS_TELEMETRY_ADDR` para outra porta loopback (por exemplo, `127.0.0.1:8082`).
>
> **Nota de biblioteca:** `arkhe_os_core::http::build_router` (`crates/arkhe-os-core/src/http.rs`) combina `/health`, `/healthz`, `/readyz`, `/status` e `/v1/*` em um único `Router` Axum para consumidores embarcados e testes, preservando o mesmo middleware Bearer fail-closed em `/status` e `/v1/*`.

### Sondas Públicas (`ARKHE_OS_ADDR`, padrão `127.0.0.1:8080`)

#### `GET /health`
Sonda legada de saúde básica do nó (sem autenticação).

- **Resposta de Sucesso (`200 OK`)**:
  ```text
  OK
  ```

#### `GET /healthz`
Sonda de liveness (`arkhe-health`), acessível sem autenticação.

- **Resposta de Sucesso (`200 OK`)**: payload JSON indicando que o processo `arkhe-os-core` está ativo.

#### `GET /readyz`
Sonda de readiness (`arkhe-health`), acessível sem autenticação. Verifica se o ledger SQLite do WormGraph em `ARKHE_LEDGER_DIR` está legível e persistido (ou se o diretório existe e está vazio quando `ARKHE_OS_ALLOW_EMPTY_LEDGER=1` ou `true`).

- **Resposta de Sucesso (`200 OK`)**: JSON com `"ready": true` e estado `"ok"` do componente `ledger_dir`.
- **Resposta Indisponível (`503 Service Unavailable`)**: JSON com `"ready": false` e `"ledger_dir": "unavailable"` quando o diretório/banco não está configurado ou não está legível.

### Autenticação Fail-Closed dos Endpoints de Telemetria e Métricas

Todos os endpoints do listener `ARKHE_OS_TELEMETRY_ADDR` exigem o cabeçalho `Authorization: Bearer <ARKHE_OS_TELEMETRY_TOKEN>` validado em tempo constante (`MIN_TELEMETRY_TOKEN_LEN = 32` bytes, sem espaços em branco):

| Status HTTP | Código / Corpo | Condição |
|---|---|---|
| `503 Service Unavailable` | `{"error": "TELEMETRY_AUTH_UNCONFIGURED", "message": "..."}` | `ARKHE_OS_TELEMETRY_TOKEN` ausente, vazio, com espaços ou menor que 32 bytes (fail-closed). |
| `401 Unauthorized` | `{"error": "AUTH_REQUIRED", "message": "..."}` em `/status` e `/v1/*` (ou `unauthorized\n` em `/metrics`) + cabeçalho `WWW-Authenticate: Bearer` | Cabeçalho `Authorization: Bearer` ausente ou inválido. |

### Telemetria e Métricas (`ARKHE_OS_TELEMETRY_ADDR`, padrão `127.0.0.1:8081`)

#### `GET /status`
Retorna o estado real dos subsistemas do nó (`Vec<ComponentStatus>`), incluindo `liveness`, `verify`, `wormgraph`, `mcp`, `iso`, `groth16`, `tpm` e `boot`.

- **Resposta de Sucesso (`200 OK`, `application/json`)**: array de objetos com `name`, `state`, `detail` e, quando aplicável (por exemplo, `wormgraph` verificado), `record_hash` (hex BLAKE3 de 64 caracteres).

#### `GET /v1/budget`
Retorna a política de orçamento configurada no nó (`BudgetDto`), carregada a partir de `ARKHE_BUDGET_TOTAL`, `ARKHE_BUDGET_USED` e `ARKHE_BUDGET_UNIT`.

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
Retorna os eventos mais recentes do registro imutável WormGraph (`WormEventsResponseDto`), ordenados do mais recente para o mais antigo.

- **Parâmetros de Consulta**:
  - `limit` *(opcional, inteiro)*: quantidade máxima de eventos retornados. Padrão `50` (`DEFAULT_WORMGRAPH_LIMIT`), truncado no máximo em `200` (`MAX_WORMGRAPH_LIMIT`).
- **Resposta de Sucesso (`200 OK`, `application/json`)**: objeto com `total` (total de eventos) e `events` (array com `sequence`, `kind`, `summary`, `cid`, `timestamp_ns` e campos opcionais `payload_hex` e `record_hash`).

#### `GET /v1/invariants`
Retorna a avaliação viva dos invariantes operacionais do sistema (`Vec<InvariantDto>`, por exemplo `INV-OS-01`, `INV-OS-02`, `INV-OS-03`).

- **Resposta de Sucesso (`200 OK`, `application/json`)**: array de objetos com `id`, `statement`, `falsifier`, `category` e `status`.

#### `GET /metrics`
Expõe métricas no formato texto Prometheus (`http_requests_total`, `http_request_duration_seconds_bucket`, contadores de leitura do WormGraph, etc.) com rótulo `service="arkhe-os-core"`, protegido pelo mesmo token Bearer fail-closed (`ARKHE_OS_TELEMETRY_TOKEN`).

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
| `ARKHE_OS_ADDR` | Endereço TCP de escuta HTTP das sondas públicas do `arkhe-os` (`/health`, `/healthz`, `/readyz`) | `127.0.0.1:8080` |
| `ARKHE_OS_TELEMETRY_ADDR` | Endereço TCP loopback (`127.0.0.0/8` ou `::1`) de telemetria e métricas do `arkhe-os` (`/status`, `/v1/*`, `/metrics`) | `127.0.0.1:8081` |
| `ARKHE_OS_TELEMETRY_TOKEN` | Token Bearer obrigatório para `/status`, `/v1/*` e `/metrics` do `arkhe-os` (mínimo 32 bytes sem espaços; fail-closed 503 se ausente) | *(obrigatório para telemetria)* |
| `ARKHE_LEDGER_DIR` | Diretório persistente do banco SQLite do WormGraph (`wormgraph.db` / `index.db`) verificado por `/readyz` e `/v1/*` | *(não configurado)* |
| `ARKHE_OS_ALLOW_EMPTY_LEDGER` | Permite que `/readyz` retorne `200 OK` quando `ARKHE_LEDGER_DIR` existe mas ainda não possui banco SQLite (`1` ou `true`) | `false` |
| `ARKHE_BUDGET_TOTAL` | Limite total de orçamento exposto por `GET /v1/budget` | *(não configurado)* |
| `ARKHE_BUDGET_USED` | Consumo atual de orçamento exposto por `GET /v1/budget` | `0.0` |
| `ARKHE_BUDGET_UNIT` | Unidade monetária/métrica do orçamento exposto por `GET /v1/budget` | `USD` |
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

| Binário / Flag | Descrição |
|---|---|
| `arkhe-os --probe-readyz` | Executa sonda HTTP em `/readyz` contra `ARKHE_OS_ADDR` (limite de resposta de 64 KiB) e retorna código de saída `0` se pronto. |
| `arkhe-mcp --stdio` | Executa o servidor MCP em modo JSON-RPC 2.0 delimitado por quebra de linha sobre `stdin`/`stdout`, com diagnósticos apenas em `stderr`. |
| `arkhe-mcp --probe-readyz` | Executa sonda HTTP em `/readyz` contra `ARKHE_MCP_ADDR` e retorna código de saída `0` se pronto. |
