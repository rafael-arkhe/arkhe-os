> [!WARNING]
> **Repositório consolidado e em processo de arquivamento (somente leitura):**
> Este repositório foi consolidado no monorepo Cargo unificado [**`rafael-arkhe/arkhe-chain`**](https://github.com/rafael-arkhe/arkhe-chain), preservando o histórico Git. Todo o desenvolvimento ativo continua lá:
> - Camada Arkhe OS (`crates/`, `tools/`, `docs/`) → [`os/`](https://github.com/rafael-arkhe/arkhe-chain/tree/main/os)
> - Integração WormGraph (`arkhe-os-wormgraph`) → acoplada diretamente a [`evidence/arkhe-wormgraph/`](https://github.com/rafael-arkhe/arkhe-chain/tree/main/evidence/arkhe-wormgraph) (`AKG-MMR-v2`)
> - Licenciamento `AGPL-3.0-only` preservado integralmente conforme [`LICENSING.md`](https://github.com/rafael-arkhe/arkhe-chain/blob/main/LICENSING.md)
>
> Após a conclusão da consolidação, este repositório deve permanecer arquivado em modo somente leitura.

# Arkhe OS

**Base em Rust para verificação criptográfica de artefatos, auditoria imutável e servidor MCP de IA com comportamento *fail-closed* (falha fechada).**

[![Rust](https://img.shields.io/badge/Rust-1.96.0-orange.svg)](rust-toolchain.toml)
[![Licença](https://img.shields.io/badge/Licen%C3%A7a-AGPL--3.0--only-blue.svg)](LICENSE)
[![Workspace](https://img.shields.io/badge/Workspace-20%20crates-2ea44f.svg)](Cargo.toml)
[![Idioma](https://img.shields.io/badge/Idioma-pt--BR-informational.svg)](AGENTS.md)

---

## Navegação rápida

- [Em termos simples: o que é este projeto?](#em-termos-simples-o-que-é-este-projeto)
- [O que funciona hoje (transparência de status)](#o-que-funciona-hoje-transparência-de-status)
- [Arquitetura e mapa do workspace](#arquitetura-e-mapa-do-workspace)
- [Guia de início rápido (Quickstart)](#guia-de-início-rápido-quickstart)
- [Integração móvel (Android e iOS)](#integração-móvel-android-e-ios)
- [Testes, guardrails e pipeline local](#testes-guardrails-e-pipeline-local)
- [Relação com o monorepo canônico (`arkhe-chain`)](#relação-com-o-monorepo-canônico-arkhe-chain)
- [Documentação técnica complementar](#documentação-técnica-complementar)
- [Licença](#licença)

---

## Em termos simples: o que é este projeto?

### O que é o Arkhe OS?
O **Arkhe OS** é a base em linguagem **Rust** de uma plataforma voltada a conferir, com provas criptográficas, se arquivos, pacotes de sistema e contextos enviados a sistemas de inteligência artificial (IA) são autênticos e íntegros antes de serem aceitos.

Em vez de confiar cegamente no que chega pela rede ou pelo disco, o sistema adota a regra de **falha fechada (*fail-closed*)**: pense em um cofre que permanece trancado sempre que a chave estiver faltando, expirada ou não puder ser conferida. Se não houver prova suficiente, a operação é recusada em vez de seguir adiante.

### Qual problema resolve?
Aplicações modernas — especialmente ferramentas que integram modelos de IA — costumam executar arquivos, consultar dados externos e acionar comandos sem conseguir responder a perguntas básicas de segurança:
- *Este arquivo é exatamente o mesmo que foi gerado originalmente ou foi adulterado no caminho?*
- *Quem assinou este artefato e em qual ordem os eventos aconteceram?*
- *Se uma etapa de segurança não estiver configurada (como um token de acesso ou uma chave de verificação), o sistema bloqueia a chamada ou deixa passar?*

### Por que isso importa?
Falhas silenciosas de confiança abrem espaço para execução de código adulterado, vazamento de dados e auditorias impossíveis de reproduzir. Além disso, o Arkhe OS segue uma postura estrita de **transparência epistêmica**: o código não promete nem simula garantias que ainda não existem. O que já tem verificação implementada funciona e pode ser testado; o que depende de hardware ou componentes ainda ausentes permanece explicitamente bloqueado e reportado como indisponível.

### Como funciona na prática?
1. **Verificação em etapas (*4 gates*):** um artefato só é aprovado quando apresenta integridade conferida via hash **BLAKE3**, assinatura digital **Ed25519** e caminho de inclusão válidos. Dados sem essa prova são rejeitados.
2. **Registro auditável (`WormGraph`):** eventos de verificação podem ser gravados em um registro encadeado e imutável para auditoria posterior.
3. **Serviços locais isolados:** o binário `arkhe-os` expõe sondas de saúde (`/health`, `/healthz`, `/readyz`) e telemetria autenticada (`/status`, `/v1/*`, `/metrics`), enquanto `arkhe-mcp` expõe um endpoint JSON-RPC do protocolo **MCP** (*Model Context Protocol*) com autenticação obrigatória por token Bearer.
4. **Ferramentas de apoio:** o workspace inclui CLI, interface de terminal (TUI), geradores de imagem/ISO, bridges C-ABI/FFI (incluindo Android/iOS), execução com replay verificável e os módulos do *Universal Systems Foundry* (`arkhe-usf`).

---

## O que funciona hoje (transparência de status)

O próprio serviço `arkhe-os` relata o estado real de cada subsistema em `crates/arkhe-os-core/src/status.rs` (`component_status()`). A tabela abaixo reflete exatamente o que esta revisão entrega e o que permanece fechado (*fail-closed*):

| Componente | Estado atual | Comportamento real nesta revisão |
|---|---|---|
| `liveness` | `UP` | O processo aceita conexões HTTP e responde nas sondas de saúde (`/health`, `/healthz`, `/readyz`). |
| `verify` | `PARTIAL` | Verifica assinatura **Ed25519** e caminho de inclusão **BLAKE3** quando ambos são fornecidos; bytes sem prova falham. |
| `mcp` | `PARTIAL` | Responde JSON-RPC 2.0 (`initialize`, `tools/list`, `tools/call` de `arkhe_status`) via HTTP (com token Bearer) ou `--stdio`. **Não executa modelo de IA** (stub legado para diagnóstico local; o runtime canônico da AGI reside em `arkhe-chain/orchestration/arkhe-runtime`). |
| `iso` | `PARTIAL` | `arkhe-iso` grava um volume ISO 9660 com identificador `CD001`. **Não é uma imagem bootável.** |
| `groth16` | `UNBOUND` | Provas Groth16 sem chave de verificação não são aceitas (*fail-closed*). |
| `tpm` | `UNAVAILABLE` | Verificação de registrador PCR sem *quote* medido permanece fechada. |
| `boot` | `UNAVAILABLE` | Sem cadeia de boot UEFI medida; a checagem de ambiente falha de forma segura. |
| `arkhe-mobile` (FFI) | `PARTIAL` | Inicializa configuração e expõe verificação via C-ABI (`pqc_active: false`); `arkhe_mobile_execute_mcp` retorna `unavailable` com `fail_closed: true` por não haver modelo verificado vinculado. |

---

## Arquitetura e mapa do workspace

O projeto segue uma arquitetura modular em camadas unidirecionais (detalhada em [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)):

```text
┌─────────────────────────────────────────────────────────────────────────┐
│ Camada 3 — Extensões, CLI/TUI, FFI, Replay/Exec e USF                   │
│ (cli, cli-tui, mobile, ffi, code-review, eval, test, replay, exec,      │
│  e2e, usf)                                                              │
├─────────────────────────────────────────────────────────────────────────┤
│ Camada 2 — Servidor MCP de IA (Fail-Closed)                             │
│ (ai-context, ai-routing, ai-verify, ai-mcp)                             │
├─────────────────────────────────────────────────────────────────────────┤
│ Camada 1 — Sistema Operacional                                          │
│ (os-core, os-verify, os-wormgraph, iso, image-builder)                  │
├─────────────────────────────────────────────────────────────────────────┤
│ Camada 0 — Fundamentos (dependências canônicas via arkhe / arkhe-chain) │
│ (arkhe-mmr, arkhe-pqc-core, arkhe-verify-primitives, arkhe-core,        │
│  arkhe-l10n, arkhe-health, arkhe-observability, arkhe-telemetry,        │
│  arkhe-runtime-client, usf-contracts)                                   │
└─────────────────────────────────────────────────────────────────────────┘
```

### Crates declarados no workspace (`Cargo.toml`)

O workspace raiz declara **20 crates** em `crates/`:

| Grupo | Crate | Binário | Papel principal |
|---|---|---|---|
| **Camada 1 — SO** | `arkhe-os-core` | `arkhe-os` | Processo principal do serviço, sondas HTTP (`/health`, `/healthz`, `/readyz`) e telemetria autenticada (`/status`, `/v1/*`, `/metrics`). |
| **Camada 1 — SO** | `arkhe-os-verify` | `arkhe-verify` | Verificação dos 4 gates de integridade (BLAKE3, Ed25519, inclusão) e validação de manifestos de release. |
| **Camada 1 — SO** | `arkhe-os-wormgraph` | `arkhe-wormgraph` | Grafo/registro imutável de proveniência (*WormGraph*) respaldado em SQLite/MMR. |
| **Camada 1 — SO** | `arkhe-iso` | `arkhe-iso` | Geração de volume ISO 9660 (`CD001`; não bootável nesta revisão). |
| **Camada 1 — SO** | `arkhe-image-builder` | `arkhe-image-builder` | Construção de imagens e artefatos de sistema. |
| **Camada 2 — MCP IA** | `arkhe-ai-context` | — | Enquadramento e limites de contexto para interações com modelos. |
| **Camada 2 — MCP IA** | `arkhe-ai-routing` | — | Roteamento e validação de políticas de requisições de IA. |
| **Camada 2 — MCP IA** | `arkhe-ai-verify` | — | Validação de entrada e proteção contra injeção em prompts. |
| **Camada 2 — MCP IA** | `arkhe-ai-mcp` | `arkhe-mcp` | Servidor MCP (HTTP Streamable com Bearer token obrigatório e transporte `--stdio`) em modo *fail-closed*. |
| **Camada 3 — Extensões** | `arkhe-cli` | `arkhe` | Interface de linha de comando unificada do Arkhe OS. |
| **Camada 3 — Extensões** | `arkhe-cli-tui` | `arkhe-tui` | Interface de terminal (TUI), incluindo modo `--demo` para pré-visualização local. |
| **Camada 3 — Extensões** | `arkhe-mobile` | — | Bindings C-ABI/FFI para integração em Android e iOS. |
| **Camada 3 — Extensões** | `arkhe-ffi` | — | Bridge C-ABI e FFI multi-linguagem (com bindings em `bindings/c/` e `bindings/python/`). |
| **Camada 3 — Extensões** | `arkhe-code-review` | — | Análise estática e revisão automatizada de código. |
| **Camada 3 — Extensões** | `arkhe-eval` | — | Rotinas de avaliação de comportamento e regressão. |
| **Camada 3 — Extensões** | `arkhe-test` | `arkhe-test` | Pipeline contínuo de testes e falsificação de invariantes. |
| **Replay & Exec** | `arkhe-replay` | — | Cache de operações verificadas indexado por `record_hash`. |
| **Replay & Exec** | `arkhe-exec` | — | Escopos de execução isolados com `record_hash`. |
| **Replay & Exec** | `arkhe-e2e` | — | Framework ponta a ponta com asserções determinísticas. |
| **USF** | `arkhe-usf` | — | Runtime de sistema operacional do *Universal Systems Foundry* (delegando primitivas puras ao SSOT `usf-contracts`). |

### Mapa de integração USF P7 no workspace

Os contratos *fail-closed* de `crates/arkhe-usf` (`UsfAcMatrixTelemetryV1` com `25/25` laboratórios e `16/16` portões `AC-01..AC-16`, `CANONICAL_LAB_CATALOG`, `FhsMountPolicy`, `EvidenceVerdict`, `USF-FND-003`, `Freeze Gate: NOT_AUTHORIZED` e aviso `Sem autoridade de segurança`) estão conectados diretamente aos seguintes crates e recipes do workspace (sem dependências circulares):

| Crate / Arquivo | Ponto de integração real com `arkhe-usf` | Verificação local |
|---|---|---|
| `crates/arkhe-usf` | SSOT de contratos USF P7 (`usf_p7_status_summary` via `emit_live_ac_matrix_telemetry`, `evaluate_fhs_access_fail_closed`, `validate_evidence_verdict_fail_closed`). | `cargo test -p arkhe-usf --test schema_f1_contracts` |
| `crates/arkhe-cli` | Subcomandos `arkhe usf status`, `catalog`, `check-fhs` e `check-evidence` com saída `--json` e código de saída não-zero em rejeição *fail-closed*. | `cargo test -p arkhe-cli --test cli_verify` |
| `crates/arkhe-cli-tui` | Tela `S8 · USF P7 Studio`, resumo USF P7 no `Dashboard`, atalho contextual `u` nas demais telas para salto direto à sub-visão USF correspondente e `usf_summary` no `TuiSnapshot`. | `cargo test -p arkhe-cli-tui --test tui_navigation_and_hints` |
| `crates/arkhe-ai-mcp` | Ferramenta somente leitura `arkhe_usf_status` (com avaliação *fail-closed* de `FhsMountPolicy`) e recurso `arkhe://usf/status`. | `cargo test -p arkhe-ai-mcp --test canonical_tool_catalog_contract` |
| `crates/arkhe-os-verify` | Pontes `verify_usf_evidence_report` e `verify_usf_fhs_policy_report` integrando `EvidenceVerdict` e `FhsMountPolicy` ao `VerifyReport`. | `cargo test -p arkhe-os-verify --lib usf_verify_tests` |
| `crates/arkhe-eval` | Ponte `EvalVerdict::to_usf_evidence_verdict` e `validate_usf_fail_closed` sob `USF-FND-003`. | `cargo test -p arkhe-eval` |
| `crates/arkhe-e2e` | Verificadores determinísticos `UsfFhsPolicyChecker` e `UsfEvidenceVerdictChecker` para `TestRun`. | `cargo test -p arkhe-e2e` |
| `justfile` | Recipes `just usf-test` e `just usf-audit` preservando os 6 estágios locais e `pipeline-local`. | `just usf-test && just usf-audit` |

---

## Guia de início rápido (Quickstart)

### Pré-requisitos
- **Rust `1.96.0`** (fixado em [`rust-toolchain.toml`](rust-toolchain.toml), com `rustfmt` e `clippy`)
- Ferramentas de compilação C (`gcc` ou `clang`), `pkg-config` e `libssl-dev`
- Opcional: [`just`](https://github.com/casey/just) (para o pipeline local de 7 estágios), Python 3.10+ (para guardrails), Docker com Compose v2

### Compilar e executar localmente no PC

```bash
# 1. Clonar o repositório
git clone https://github.com/rafael-arkhe/arkhe-os.git
cd arkhe-os

# 2. Verificar o workspace
cargo check --workspace

# 3. Compilar binários em modo release
bash scripts/build-pc.sh release native
```

Os endpoints de telemetria (`/status`, `/v1/*`, `/metrics`) e de MCP (`POST /mcp`) operam em modo **fail-closed**: sem um token Bearer de pelo menos **32 bytes**, eles respondem `HTTP 503`. Além disso, `arkhe-os` usa `127.0.0.1:8081` como porta padrão de telemetria, a mesma porta padrão do `arkhe-mcp` — ao rodar ambos na mesma máquina, defina `ARKHE_OS_TELEMETRY_ADDR` para outra porta loopback (por exemplo, `127.0.0.1:8082`):

```bash
# Terminal 1 — Processo Arkhe OS (sondas em :8080, telemetria autenticada em :8082)
export ARKHE_OS_TELEMETRY_ADDR="127.0.0.1:8082"
export ARKHE_OS_TELEMETRY_TOKEN="troque-por-um-token-secreto-com-32-bytes-ou-mais"
./target/release/arkhe-os

# Em outro terminal, consultar saúde e status real dos componentes:
curl http://127.0.0.1:8080/health
curl -s http://127.0.0.1:8082/status \
  -H "Authorization: Bearer ${ARKHE_OS_TELEMETRY_TOKEN}"
```

```bash
# Terminal 2 — Endpoint MCP (porta 8081)
export ARKHE_MCP_TOKEN="outro-token-secreto-distinto-com-32-bytes-ou-mais"
./target/release/arkhe-mcp

# Em outro terminal, testar handshake JSON-RPC no endpoint MCP:
curl -s http://127.0.0.1:8081/mcp \
  -H "Authorization: Bearer ${ARKHE_MCP_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize"}'
```

> **Dica:** `arkhe-mcp` também suporta transporte local via entrada/saída padrão (`./target/release/arkhe-mcp --stdio`).

### Executar via Docker Compose

O arquivo [`docker-compose.yml`](docker-compose.yml) sobe `arkhe-os` (`:8080`), `arkhe-mcp` (`:8081`), o sidecar `arkhe-health-agent` (`127.0.0.1:9091`), `otel-collector` (`127.0.0.1:4317`/`4318`) e `edge-proxy` (`127.0.0.1:8000`):

```bash
export ARKHE_MCP_TOKEN="token-secreto-com-pelo-menos-32-bytes-para-mcp"
docker compose up -d

# Verificar sondas de saúde
curl http://127.0.0.1:8080/health
curl http://127.0.0.1:8081/health

# Opcional: abrir a pré-visualização TUI em modo demonstração (dados sintéticos)
docker compose --profile tui run --rm arkhe-tui
```

### Instalar no PC (Linux / macOS / Windows)

```bash
bash scripts/install-pc.sh
```

Para instruções detalhadas de instalação e empacotamento, consulte [`docs/PC_INSTALLATION.md`](docs/PC_INSTALLATION.md).

---

## Integração móvel (Android e iOS)

O crate `arkhe-mobile` expõe uma interface C-ABI/FFI para integração em aplicativos Android (JNI/Termux) e iOS (Swift/Xcode).

### Compilação e instalação móvel

```bash
# Gera bibliotecas estáticas/dinâmicas e o cabeçalho include/arkhe_mobile.h
bash scripts/build-mobile.sh

# Instalação em ambiente Android (Termux / NDK)
bash scripts/install-mobile.sh
```

### Exemplo de uso em C / C++ / Swift / Kotlin

```c
#include "arkhe_mobile.h"
#include <stdio.h>

// Inicializar contexto móvel (retorna JSON; nesta revisão pqc_active é false)
const char* config = "{\"trust_anchor\":\"arkhe:mobile-node-2026\",\"max_memory_mb\":16,\"enable_pqc\":true}";
char* res = arkhe_mobile_init(config);
printf("Arkhe Init: %s\n", res);
arkhe_mobile_free_string(res);

// Consultar status do runtime móvel
char* status = arkhe_mobile_status();
printf("Status: %s\n", status);
arkhe_mobile_free_string(status);

// Chamada MCP móvel (fail-closed: retorna status "unavailable" sem modelo verificado)
char* mcp_res = arkhe_mobile_execute_mcp("Analisar contexto seguro");
printf("MCP Res: %s\n", mcp_res);
arkhe_mobile_free_string(mcp_res);
```

Mais detalhes sobre integração Android/iOS estão em [`docs/MOBILE_INSTALLATION.md`](docs/MOBILE_INSTALLATION.md).

---

## Testes, guardrails e pipeline local

### Pipeline local via `justfile`

O [`justfile`](justfile) na raiz reproduz localmente os estágios `1–6` do CI em modo *fail-closed* (o estágio `7` — `deploy` — é estritamente remoto):

```bash
just validate        # Estágio 1: guardrail_preflight, workspace/compose, Ruff, rustfmt e Clippy --locked
just compile         # Estágio 2: cargo check --all-targets --locked e cargo build --workspace --locked
just test            # Estágio 3: laboratórios C11 (ASan/UBSan/TSan), cargo test --workspace --all-features e pytest
just package         # Estágio 4: build release --locked, manifesto de release e verificação com arkhe-verify
just verify          # Estágio 5: arquitetura, meta-invariantes, escape-hatch, threat-model e consistência interna
just install         # Estágio 6: cargo fetch --locked, cargo metadata --locked e guardrail_preflight
just pipeline-local  # Executa os estágios 1–6 em sequência
```

### Comandos diretos (sem `just`)

```bash
# Suíte completa de testes Rust
cargo test --workspace --all-features

# Verificações arquiteturais, meta-invariantes e consistência interna
bash architecture/test.sh
bash architecture/verify-reference.sh
bash scripts/verify-meta-invariants.sh
bash scripts/ci/check-internal-consistency.sh

# Guardrails de preflight, idioma pt-BR e paridade de documentação
python3 tools/scripts/guardrail_preflight.py
python3 scripts/ci/check_pt_br_locale.py
python3 scripts/check_docs_i18n_parity.py --mode strict
node scripts/ci/check_ptbr_localization.mjs
```

---

## Relação com o monorepo canônico (`arkhe-chain`)

O repositório [`rafael-arkhe/arkhe-chain`](https://github.com/rafael-arkhe/arkhe-chain) é a única fonte canônica para os crates de kernel, verificação (`arkhe-core`, `arkhe-verify-core`, `arkhe-verify-wasm`), conformidade E02 e aplicações web:

| Pacote | Caminho canônico em `rafael-arkhe/arkhe-chain` | Domínio `i18n` (`pt-BR`) |
|---|---|---|
| `@arkhe/preflight-ui` | `apps/preflight` | `preflight` |
| `@arkhe/melodic-lab` | `apps/melodic-lab` | `melodic` |
| `@arkhe/intra` | `apps/arkhe-intra` | `e02` |

O `arkhe-os` mantém apenas os crates nativos do sistema operacional declarados em [`Cargo.toml`](Cargo.toml) e não espelha código nem pipelines de CI do `arkhe-chain`.

---

## Documentação técnica complementar

| Documento | Conteúdo |
|---|---|
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Arquitetura em camadas, fronteira SSOT `usf-contracts` ↔ `arkhe-usf` e metas de recursos. |
| [`docs/SECURITY.md`](docs/SECURITY.md) | Princípios Zero-Trust, primitivas criptográficas (BLAKE3, Ed25519, ML-DSA / FIPS 204, ChaCha20-Poly1305) e matriz de ameaças. |
| [`docs/threat-model.md`](docs/threat-model.md) | Modelo de ameaças detalhado e cobertura de mitigações. |
| [`docs/invariants.md`](docs/invariants.md) | Catálogo de invariantes verificados pelo sistema. |
| [`docs/API_REFERENCE.md`](docs/API_REFERENCE.md) | Referência das APIs HTTP e do protocolo MCP. |
| [`docs/PC_INSTALLATION.md`](docs/PC_INSTALLATION.md) | Guia de compilação e instalação para PC e servidor. |
| [`docs/MOBILE_INSTALLATION.md`](docs/MOBILE_INSTALLATION.md) | Guia de compilação e integração para Android e iOS. |
| [`docs/RELEASES_AND_PACKAGES.md`](docs/RELEASES_AND_PACKAGES.md) | Processo de empacotamento, manifestos e releases. |
| [`docs/EXTENSOES_E_FORMATOS.md`](docs/EXTENSOES_E_FORMATOS.md) | Especificação de extensões e formatos do corpus. |
| [`docs/research-multi-language-bindings.md`](docs/research-multi-language-bindings.md) | Pesquisa e avaliação de bindings multi-linguagem. |
| [`AGENTS.md`](AGENTS.md) | Política de idioma `pt-BR`, guardrails de `pre-commit` e verificações locais de CI. |
| [`CONTRIBUTING.md`](CONTRIBUTING.md) | Diretrizes para contribuição no repositório. |
| [`CHANGELOG.md`](CHANGELOG.md) | Histórico de alterações registradas. |

---

## Licença

Distribuído sob a **GNU Affero General Public License v3.0 only (`AGPL-3.0-only`)**. Consulte o arquivo [`LICENSE`](LICENSE) para o texto completo. Uma licença comercial está disponível junto ao titular do copyright para usos que não desejem as obrigações da licença Affero.
