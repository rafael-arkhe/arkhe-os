# Contratos do Sistema

## 1. Tipos Fundamentais do Núcleo

- `GateResult`: `Success | Failure(ArkheError)`
- `Record CID`: `CIDv1` com `blake3-256`

## 2. Contrato de Fronteira E2E MCP

A arquitetura MCP segue [ADR-SYS-006](adr/ADR-SYS-006-mcp-proprio.md) com separação estrita entre servidores de **verificação somente leitura** (`verify-mcp`, `arkhe-provenance-mcp`) e servidores de **mediação de execução** (`arkhe-ai-mcp`, `@arkhe/agi-mcp`).

### 2.1 Invariantes de Mediação (`@arkhe/agi-mcp` -> `ContainmentGate`)

- **Autoridade única:** `MCP_AUTHORITY_MODE = "containment_gate"` e `MCP_MEDIATION_POLICY = "fail_closed"`.
- **Autenticação delegada:** cabeçalho `Authorization: Bearer v1.<base64url>.<sig>` (HMAC-SHA256 com `aud = "arkhe-runtime"`, `scope = "work:submit"`, TTL `<= 300s`) e `X-Arkhe-Fencing-Epoch >= 1`.
- **Cancelamento obrigatório por timeout:** toda chamada `fetchImpl` em `authorize()` DEVE transportar `signal: AbortSignal.timeout(timeoutMs)` com padrão `DEFAULT_CONTAINMENT_TIMEOUT_MS = 5000` (alinhado ao `DEFAULT_RUNTIME_TIMEOUT = 5s` de `crates/arkhe-ai-mcp/src/rpc.rs:298`).
- **Conversão fail-closed de timeout:** `TimeoutError` ou `AbortError` em `fetchImpl` ou na leitura do corpo JSON DEVE ser convertido em `ContainmentMediationError("CONTAINMENT_GATE_TIMEOUT", "FAIL_CLOSED: ...", 504)`.

### 2.2 Orçamentos de Latência (Local vs. Remoto)

| Camada | Limite Contratual | Regra de Conformidade |
| --- | --- | --- |
| Verificação local por módulo (NFR-03) | `< 100 ms` | Execução local WASM / BLAKE3 / MMR / validação de contrato |
| Sonda `/readyz` (`arkhe-ai-mcp`) | `3 000 ms` | `PROBE_TIMEOUT` em `crates/arkhe-ai-mcp/src/main.rs:18` |
| RPC remoto ao `arkhe-runtime` (`arkhe-ai-mcp` e `@arkhe/agi-mcp`) | `5 000 ms` | `DEFAULT_RUNTIME_TIMEOUT` (`src/rpc.rs:298`) / `DEFAULT_CONTAINMENT_TIMEOUT_MS` (`containment-contract.js`) |
| Sidecar C2PA COSE_Sign1+X.509 (`verify-mcp`) | `30 000 ms` | `SIDECAR_TIMEOUT_MS` (`verify-c2pa-signature.ts:7`), rede bloqueada |

### 2.3 Tabela de Códigos Fail-Closed na Fronteira MCP

| Código | HTTP | Condição |
| --- | --- | --- |
| `CONTAINMENT_GATE_TIMEOUT` | `504` | Estouro de `AbortSignal.timeout(timeoutMs)` aguardando o `ContainmentGate` |
| `CONTAINMENT_GATE_UNAVAILABLE` | `503` | Erro de transporte, resposta inválida ou `5xx` do `ContainmentGate` |
| `CONTAINMENT_GATE_UNCONFIGURED` | `503` | `ARKHE_RUNTIME_URL` ausente ou `timeoutMs` inválido |
| `CONTAINMENT_CREDENTIAL_MISSING` | `503` | `ARKHE_RUNTIME_DELEGATION_KEY` ausente ou vazia |
| `CONTAINMENT_GATE_DENIED` | `403` | Negação explícita (`401`/`403` ou veredito não admitido) pelo `ContainmentGate` |
| `UNMEDIATED_CALL_REJECTED` | `403` / `503` | Tentativa de `authority: "none"`, bypass ou gate ausente |
| `INVALID_FENCING_EPOCH` | `400` | `X-Arkhe-Fencing-Epoch` ausente ou `< 1` |
| `INVALID_MCP_REQUEST` | `400` | Payload JSON inválido ou campos obrigatórios ausentes |
| `PAYLOAD_TOO_LARGE` | `413` | Corpo HTTP acima de `256 KiB` |
| `CONTAINMENT_GATE_ERROR` | `503` | Erro interno inesperado na mediação |

### 2.4 Verificação Automatizada de Contrato

- `arkhe-chain/integrations/mcp-server/tests/health.test.mjs::test_authorize_aborts_fail_closed_on_containment_gate_timeout`
- `arkhe-chain/integrations/mcp-server/tests/health.test.mjs::test_mcp_rejects_unmediated_call`

