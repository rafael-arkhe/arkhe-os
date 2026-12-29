# Especificação Arquitetural do Arkhe OS

## 1. Visão Geral da Arquitetura

O Arkhe OS é concebido sob um modelo de **segurança em camadas (Defense in Depth)** com fronteiras unidirecionais rígidas de dependência. Cada camada apenas consome serviços das camadas inferiores, impedindo acoplamento circular ou vazamento de estado não verificado.

```
┌─────────────────────────────────────────────────────────┐
│ Camada 3: Extensões & Interfaces (mobile, ffi, cli-tui) │
└───────────────┬─────────────────────────────────────────┘
                │
┌───────────────▼─────────────────────────────────────────┐
│ Camada 2: Servidor MCP de IA Fail-Closed               │
└───────────────┬─────────────────────────────────────────┘
                │
┌───────────────▼─────────────────────────────────────────┐
│ Camada 1: Kernel & Orquestrador SO                      │
└───────────────┬─────────────────────────────────────────┘
                │
┌───────────────▼─────────────────────────────────────────┐
│ Camada 0: Fundamentos (l10n, observability, mmr)        │
└─────────────────────────────────────────────────────────┘
```

---

## 2. Detalhamento das Camadas

### Camada 0 — Fundamentos
- **`arkhe-l10n`**: Localização e catálogos de mensagens (`pt-BR`).
- **`arkhe-observability`** *(dependência externa via `arkhe-chain`)*: Exposição compartilhada de métricas Prometheus e instrumentação HTTP consumidas por `arkhe-os-core` e `arkhe-ai-mcp` a partir da fonte única em `rafael-arkhe/arkhe-chain`.
- **`arkhe-mmr`**: Implementação de Merkle Mountain Range (AKG-MMR-v2) com BLAKE3.
- **`arkhe-health`** *(dependência externa via `arkhe-chain`)*: Sondas de vivacidade e prontidão consumidas por `arkhe-os-core` e `arkhe-ai-mcp` a partir da fonte única em `rafael-arkhe/arkhe-chain`.

### Camada 1 — Sistema Operacional
- **`arkhe-os-core`**: Ponto de entrada do serviço e orquestração da camada de serviços de usuário sobre `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` (Linux LTS modular; `seL4` mantido apenas como pesquisa futura `AOS-MICROKERNEL`).
- **`arkhe-os-verify`**: Mecanismo de verificação de invariantes e portas de integridade de 4 estágios.
- **`arkhe-os-wormgraph`**: Grafo de proveniência de dados imutável para auditoria de operações.
- **`arkhe-iso` / `arkhe-image-builder`**: Geradores de imagens ISO e artefatos de sistema.

### Camada 2 — Servidor MCP de IA (Fail-Closed)
- **`arkhe-ai-context`**: Limites e enquadramento de janelas de contexto para LLMs.
- **`arkhe-ai-routing`**: Roteador estatístico e seguro de requisições de IA.
- **`arkhe-ai-verify`**: Verificador de sanidade e ausência de injeção em prompts.
- **`arkhe-ai-mcp`**: Implementação do protocolo MCP (Model Context Protocol) com resposta fail-closed sob anomalia.

### Camada 3 — Extensões e Interfaces Cross-Platform
- **`arkhe-mobile`**: Binding C-ABI/FFI para execução em Android (JNI/Termux) e iOS (Swift).
- **`arkhe-ffi`**: C-ABI e bridge FFI unificado para geração de bindings multi-linguagem.
- **`arkhe-code-review`**: Analisador estático de código acoplado à IA.
- **`arkhe-eval` / `arkhe-test` / `arkhe-cli-tui`**: Suíte de avaliação, testes e interface CLI/TUI.

### Replay & Exec
- **`arkhe-replay` / `arkhe-e2e` / `arkhe-exec`**: Execução determinística, replay e verificação ponta a ponta.

### Universal Systems Foundry (USF) — Fronteira SSOT (`usf-contracts` ↔ `arkhe-usf`)

O crate `usf-contracts` em `rafael-arkhe/arkhe-chain/kernel/usf-contracts` (`Apache-2.0 OR MIT`, Rust puro compatível com WASM) é a **Fonte Única da Verdade (SSOT)** para as primitivas normativas puras da USF. O crate `arkhe-usf` em `crates/arkhe-usf` (`AGPL-3.0-only`) depende explicitamente de `usf-contracts` e mantém exclusivamente o runtime de sistema operacional:

| Domínio / Primitiva | Fonte Única (SSOT) | Papel em `arkhe-usf` |
|---|---|---|
| Canonicalização `USF-CANON-1` (RFC 8785 JCS, NFC, SHA-256, parsing estrito) | `usf-contracts::canon` (`arkhe-chain/kernel/usf-contracts`) | Reexporta e delega via `arkhe_usf::canonical` (sem parser/serializador JCS duplicado) |
| Identidade e catálogo (`PrincipalId`, `PrincipalType`, `PrincipalRole`, `CANONICAL_LAB_IDS`) | `usf-contracts::identity` (`arkhe-chain/kernel/usf-contracts`) | Reexporta diretamente na raiz de `arkhe-usf` |
| Estados de observação e mutação (`ExecutionObservationState`, `MutationOperationState`, `ComponentLifecycleState`) | `usf-contracts::lifecycle` (`arkhe-chain/kernel/usf-contracts`) | Reexporta diretamente na raiz de `arkhe-usf` |
| Runtime OS (`ArtifactStore`, `BuildOrchestrator`, `ExecutionBroker`, `FhsMountPolicy`, `sec_hardening`, `fs_hierarchy`, `LAB-01..25`) | `arkhe-usf` (`arkhe-os/crates/arkhe-usf`) | Implementação canônica de domínio OS |

---

## 3. Limites de Recursos e Performance

| Métrica | Limite Tolerável | Mecanismo de Garantia |
|---|---|---|
| **Consumo de Memória (RSS)** | < 20 MB no PC / < 15 MB no Mobile | Desalocação e zeroize explícito |
| **Tempo de Boot Kernel** | < 150 ms | Compilação estática em Rust e inicialização lazy |
| **Verificação de Hash (BLAKE3)** | > 3.5 GB/s por core | Otimização SIMD nativa do blake3 |
| **Latência de Resposta MCP** | < 5 ms overhead | Servidor assíncrono Tokio / Axum |

---

## 4. Reprodutibilidade e Build Determinístico

Toda a compilação do Arkhe OS pode utilizar a variável de ambiente `SOURCE_DATE_EPOCH` (padrão `1787836800`).
Isso garante que a compilação gere hashes de saída idênticos independentemente da máquina ou do momento de compilação.

---

## 5. Suporte a Extensões e Formatos do Corpus

O Arkhe OS reconhece e valida um catálogo canônico de extensões em 10 categorias cruciais para operabilidade (P0), integração (P1), rigor formal (P2), distribuição (P3) e análise em escala (P4). Para a especificação exata de cada extensão, ponto de ligação arquitetural e falsificador associado, consulte [**Especificação de Extensões e Formatos do Corpus**](EXTENSOES_E_FORMATOS.md).
