# ADR-SYS-006: MCP Próprio e Topologia E2E de Servidores MCP

**Status:** Aceito  
**Escopo:** Fronteira MCP (`arkhe-os` e `arkhe-chain`)  
**Requisitos relacionados:** `architecture/nfrs.md` (NFR-02 fail-closed, NFR-03 `< 100ms` por módulo local) e `architecture/contracts.md`

## 1. Decisão

Manter a implementação do servidor MCP nativo em Rust (`arkhe-ai-mcp`, binário `arkhe-mcp`, com suporte a `stdio`, Streamable HTTP `/mcp` e enquadramento binário `Postcard+Deflate`) como ponto de entrada local do `arkhe-os`, governado por uma topologia explícita de **4 servidores MCP** distribuídos entre `arkhe-os` e `arkhe-chain`.

Toda fronteira MCP obedece à disciplina **fail-closed** (NFR-02): ausência de credencial, erro de validação, negação do `ContainmentGate` ou estouro de orçamento de tempo resultam em recusa explícita, nunca em aprovação silenciosa ou fallback não mediado.

## 2. Diagrama de Topologia dos 4 Servidores MCP

```text
Clientes MCP (IDE, Agentes, CLI, Automação)
  │
  ├── [1] arkhe-ai-mcp (Rust — arkhe-os/crates/arkhe-ai-mcp, binário `arkhe-mcp`)
  │       Transporte : stdio (`--stdio`) | Streamable HTTP `/mcp` (127.0.0.1:8081)
  │       Codec      : JSON-RPC 2.0 + Postcard+Deflate (enquadramento binário local)
  │       Autoridade : Delegada ao `arkhe-runtime` via `ArkheRuntimeClient`
  │       Timeout    : `DEFAULT_RUNTIME_TIMEOUT = 5s` (`src/rpc.rs:298`), `PROBE_TIMEOUT = 3s`
  │       Upstream   : `arkhe-runtime` HTTP RPC
  │
  ├── [2] @arkhe/agi-mcp (Node — arkhe-chain/integrations/mcp-server)
  │       Transporte : HTTP `POST /mcp`, `GET /health`, `GET /metrics` (porta padrão 8787)
  │       Autoridade : `authority = "containment_gate"`, `mediation = "fail_closed"`
  │       Auth       : Token delegado HMAC-SHA256 `v1.<base64url>.<sig>` + `X-Arkhe-Fencing-Epoch`
  │       Timeout    : `DEFAULT_CONTAINMENT_TIMEOUT_MS = 5000 ms` via `AbortSignal.timeout(timeoutMs)`
  │       Upstream   : `ContainmentGate` (`POST /v1/work/simple` no `arkhe-runtime`) -> `504` em timeout
  │
  ├── [3] verify-mcp (Node/TS — arkhe-chain/integrations/verify-mcp, pacote `@arkhe/mcp-server`)
  │       Transporte : stdio somente leitura (`authority: false`, sem execução no runtime)
  │       Local      : `arkhe-verify-wasm` (`blake3`, `gguf`, `c2pa`, `verify_mmr`, entrada <= 64 KiB)
  │       Sidecar    : Validação C2PA COSE_Sign1+X.509 com rede bloqueada (`HTTP_PROXY=http://127.0.0.1:1`)
  │       Timeout    : Local `< 100ms` (NFR-03) | Sidecar `SIDECAR_TIMEOUT_MS = 30_000 ms`
  │                    (`src/tools/verify-c2pa-signature.ts:7`)
  │
  └── [4] arkhe-provenance-mcp (Rust — arkhe-chain/packaging/core/crates/arkhe-provenance-mcp)
          Transporte : stdio (`verify_receipt`, sem banco) | HTTP `GET /health`, `POST /v1/verify` (127.0.0.1:8080)
          Autoridade : Somente auditoria/verificação (`arkhe-flow`, `arkhe-verify-core`, `arkhe-wormgraph`)
          Upstream   : Opcionalmente PostgreSQL (`DATABASE_URL`) para `provenance_observations`
```

## 3. Conciliação de SLAs: Local (NFR-03) vs. Orçamento Remoto e Sidecar

O requisito **NFR-03** (`architecture/nfrs.md`: `< 100ms` por módulo) aplica-se exclusivamente à **verificação local em processo / WASM / enquadramento local**. Chamadas que atravessam fronteira de rede (RPC ao `arkhe-runtime` / `ContainmentGate`) ou iniciam subprocesso externo (sidecar C2PA) possuem orçamentos explícitos e finitos com cancelamento fail-closed:

| Escopo / Caminho | Servidor MCP | Orçamento / SLA | Fonte no Código | Comportamento ao Exceder |
| --- | --- | --- | --- | --- |
| Verificação local (WASM, hash BLAKE3, MMR, canonicalização, validação de schema/token) | `arkhe-ai-mcp`, `verify-mcp`, `arkhe-provenance-mcp`, `@arkhe/agi-mcp` | **`< 100 ms`** (SLA local — NFR-03) | `arkhe-os/architecture/nfrs.md` | Regressão de desempenho; não relaxa validação fail-closed |
| Sonda de prontidão (`/readyz` local) | `arkhe-ai-mcp` | **`3 000 ms`** (`PROBE_TIMEOUT`) | `arkhe-os/crates/arkhe-ai-mcp/src/main.rs:18` | Exit code de falha (`ExitCode::FAILURE`) |
| RPC remoto ao `arkhe-runtime` | `arkhe-ai-mcp` | **`5 000 ms`** (`DEFAULT_RUNTIME_TIMEOUT`) | `arkhe-os/crates/arkhe-ai-mcp/src/rpc.rs:298` | Erro RPC fail-closed, sem retry silencioso |
| Mediação remota no `ContainmentGate` (`POST /v1/work/simple`) | `@arkhe/agi-mcp` | **`5 000 ms`** (`DEFAULT_CONTAINMENT_TIMEOUT_MS`, `AbortSignal.timeout`) | `arkhe-chain/integrations/mcp-server/src/containment-contract.js` e `src/index.js` | Aborta `fetchImpl` e retorna HTTP **`504`** com `CONTAINMENT_GATE_TIMEOUT` |
| Verificação C2PA via sidecar nativo (COSE_Sign1 + X.509) | `verify-mcp` | **`30 000 ms`** (`SIDECAR_TIMEOUT_MS`) | `arkhe-chain/integrations/verify-mcp/src/tools/verify-c2pa-signature.ts:7` | Encerra subprocesso e falha fechado com erro estruturado |

## 4. Matriz de Códigos Fail-Closed

Toda rejeição na fronteira MCP emite código determinístico, status HTTP explícito (quando sobre HTTP) e prefixo `FAIL_CLOSED:` nas mensagens de mediação:

| Código | Servidor | HTTP | Gatilho | Efeito Fail-Closed |
| --- | --- | --- | --- | --- |
| `CONTAINMENT_GATE_TIMEOUT` | `@arkhe/agi-mcp` | `504` | `AbortSignal.timeout(timeoutMs)` dispara (`TimeoutError` / `AbortError`) no `fetchImpl` ou leitura do corpo JSON | Aborta a chamada ao `ContainmentGate`, incrementa `arkhe_mcp_containment_denied_total`, nega execução |
| `CONTAINMENT_GATE_UNAVAILABLE` | `@arkhe/agi-mcp` | `503` | Falha de rede/conexão, resposta vazia/inválida ou HTTP `5xx` do `ContainmentGate` | Nega execução; nunca faz fallback local |
| `CONTAINMENT_GATE_UNCONFIGURED` | `@arkhe/agi-mcp` | `503` | `ARKHE_RUNTIME_URL` ausente ou `timeoutMs` inválido (`<= 0` ou não inteiro) | Bloqueia inicialização/mediação do cliente |
| `CONTAINMENT_CREDENTIAL_MISSING` | `@arkhe/agi-mcp` | `503` | `ARKHE_RUNTIME_DELEGATION_KEY` ausente ou vazia | Impede assinatura do token delegado `v1.*` |
| `UNMEDIATED_CALL_REJECTED` | `@arkhe/agi-mcp` | `403` / `503` | `authority: "none"`, flags/cabeçalhos de bypass, `tenant_id` ausente ou gate não configurado | Bloqueia chamada mutável antes de atingir o runtime |
| `CONTAINMENT_GATE_DENIED` | `@arkhe/agi-mcp` | `403` | `ContainmentGate` retorna `401`/`403` ou decisão diferente de permissão explícita | Rejeita execução sem efeito colateral |
| `INVALID_FENCING_EPOCH` | `@arkhe/agi-mcp` | `400` | `X-Arkhe-Fencing-Epoch` ausente ou `< 1` | Bloqueia chamada mutável sem época de fencing válida |
| `INVALID_MCP_REQUEST` / `PAYLOAD_TOO_LARGE` | `@arkhe/agi-mcp` | `400` / `413` | JSON malformado, campos obrigatórios ausentes ou corpo `> 256 KiB` | Descarta requisição antes da mediação |
| `CONTAINMENT_GATE_ERROR` | `@arkhe/agi-mcp` | `503` | Exceção interna inesperada na fronteira de mediação | Fallback fail-closed universal |
| `MCP_NOT_ACCEPTABLE` / `MCP_ORIGIN_FORBIDDEN` | `arkhe-ai-mcp` | `406` / `403` | `Accept` inválido em SSE ou `Origin` fora da allowlist | Bloqueia sessão Streamable HTTP não autorizada |
| `MCP_SESSION_CAPACITY_EXCEEDED` / `MCP_SESSION_ENTROPY_UNAVAILABLE` | `arkhe-ai-mcp` | `429` / `503` | Limite de sessões ativas atingido ou falha de CSPRNG | Recusa criação de nova sessão sem degradar segurança |

## 5. Rastreabilidade e Testes de Consumidor

- **Timeout fail-closed no cliente MCP Node:** `arkhe-chain/integrations/mcp-server/tests/health.test.mjs::test_authorize_aborts_fail_closed_on_containment_gate_timeout` — simula um `ContainmentGate` HTTP travado e exige resposta HTTP `504` com `error.code === "CONTAINMENT_GATE_TIMEOUT"` dentro do orçamento configurado.
- **Rejeição de chamadas não mediadas:** `arkhe-chain/integrations/mcp-server/tests/health.test.mjs::test_mcp_rejects_unmediated_call` — comprova bloqueio de `authority: "none"`, cabeçalhos/campos de bypass e mediação HMAC-SHA256 `v1.*`.
- **Contrato de mediação:** `arkhe-chain/integrations/mcp-server/src/containment-contract.js` (`DEFAULT_CONTAINMENT_TIMEOUT_MS = 5000`, `CONTAINMENT_GATE_TIMEOUT`).

## 6. Alternativas Rejeitadas

- **Adotar um servidor MCP monolítico único para verificação e execução:** rejeitada por misturar superfícies somente leitura (`verify-mcp`, `arkhe-provenance-mcp`) com fronteiras de mutação mediadas pelo `ContainmentGate` (`arkhe-ai-mcp`, `@arkhe/agi-mcp`), violando o princípio de privilégio mínimo.
- **Delegar a camada MCP inteiramente a um SDK/proxy genérico de terceiros sem enquadramento `Postcard+Deflate` nem timeout *fail-closed*:** rejeitada por perder o controle sobre códigos determinísticos de recusa, autenticação delegada HMAC-SHA256 e orçamento local `< 100ms` (NFR-03).

## 7. Premissas & Incertezas

- **Premissas verificadas:** a separação entre verificação local (`< 100ms`) e mediação remota com timeouts explícitos (`3s`/`5s`/`30s`) permite cumprir NFR-02 e NFR-03 sem mascarar falhas de rede ou sidecar.
- **Incertezas declaradas:** evoluções futuras da especificação MCP (como novos transportes ou negociação de capacidades) podem exigir extensão da matriz de códigos *fail-closed* nos 4 servidores.

## 8. Tensões / Paradoxos Aceitos

- **Isolamento em 4 servidores especializados vs. simplicidade operacional:** operar 4 servidores MCP exige manutenção coordenada de contratos e timeouts entre `arkhe-os` e `arkhe-chain`, mas evita que falhas ou comprometimentos em ferramentas de leitura ampliem autoridade sobre o runtime.

## 9. Critério de Falsificação / Gatilho de Revisão

- **Critério de falsificação:** vazamento de chamada não mediada (`authority: "none"`) ao runtime, estouro recorrente do SLA local `< 100ms` (NFR-03), ou divergência de contrato entre `arkhe-ai-mcp` e `@arkhe/agi-mcp`.
- **Gatilho de revisão:** atualização *breaking* da especificação MCP, alteração de porta/timeout canônico, ou revisão semestral em `2027-06-30`.

## 10. Responsável pela Revisão

- **Equipe responsável:** Fronteira MCP & Contenção (`crates/arkhe-ai-mcp` em `arkhe-os` e `integrations/mcp-server` em `arkhe-chain`), com revisão semestral.


