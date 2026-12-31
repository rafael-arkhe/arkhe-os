# Reconciliação Normativa Poliglota — `ARKHE-POLYGLOT-RECONCILIATION-v0.1` (Fase `F0`)

> **AVISO EPISTÊMICO ESTRITO (NÃO REMOVER NEM ATENUAR)**
>
> - **Documento:** `ARKHE-POLYGLOT-RECONCILIATION-v0.1` (`0.1.0-draft`, Fase `F0`)
> - **Contrato e Manifesto Canônico:** `docs/contracts/ARKHE-POLYGLOT-INTEROPERABILITY-CONTRACT-v0.1.json`
> - **Substrato Oficial (`§2.4`):** `ARKHE-OS / LINUX-KERNEL-SUBSTRATE`
> - **Estado Epistêmico:** `SPECIFIED_DRAFT`
> - **Contratos Centrais (`AOS-CORE`, `UCF`, `AGI.go`):** `BASELINE_PRESERVED` (nenhum contrato poliglota `APL-C01..C18` cria padrão concorrente nem muta silenciosamente os schemas existentes em `docs/contracts/`)
> - **Implementação:** `IMPLEMENTATION = NOT_AUTHORIZED`
> - **Parsers de Produção:** `PARSERS = NOT_AUTHORIZED`
> - **Congelamento (Freeze):** `FREEZE = NOT_AUTHORIZED`

---

## 1. Propósito e Regra de Não-Concorrência

Este documento materializa o baseline normativo da Fase `F0` de interoperabilidade poliglota do Arkhe-OS. Ele reconcilia **1-para-1** todos os 18 contratos poliglotas **`APL-C01..APL-C18`** com os 18 contratos JSON Schema já publicados em `docs/contracts/` (`AOS-CORE`, `UCF` e `AGI.go`), evitando padrões concorrentes e mantendo a integridade do baseline fechado.

Regras normativas da Fase `F0`:

1. Toda referência `APL-C01..APL-C18` opera em modo `REUSE_BY_IMMUTABLE_REFERENCE` (`baseline_mutation_permitted = false`).
2. A existência desta especificação e da matriz de reconciliação **não** autoriza implementação em produção nem congelamento de ABI: `IMPLEMENTATION = NOT_AUTHORIZED` e `FREEZE = NOT_AUTHORIZED` permanecem ativos até o fechamento verificável dos bloqueios `APL-B01..APL-B15` e `IPC-B01..IPC-B15`.
3. Declarações como `IMPLEMENTATION_AUTHORIZED`, `FREEZE_AUTHORIZED`, `POLYGLOT_RUNTIME_VERIFIED` ou `IPC_CONFORMANCE_CERTIFIED` são **expressamente proibidas** na Fase `F0`.

---

## 2. Matriz Canônica 1-para-1 (`APL-C01..C18 ↔ AOS-CORE / UCF / AGI.go`)

| Contrato Poliglota | Domínio Funcional | Contrato Canônico Alvo | Schema Existente em `docs/contracts/` | Modo de Reconciliação | Mutação do Baseline |
| --- | --- | --- | --- | --- | --- |
| `APL-C01` | Autoridade, capacidades `COSE_Sign1` e não-amplificação poliglota | `AOS-AUTH-001` | `docs/contracts/AOS-AUTH-001.schema.json` | `REUSE_BY_IMMUTABLE_REFERENCE` | `false` |
| `APL-C02` | Effect Ledger append-only e máquina de estados de efeitos externos | `AOS-EFFECT-001` | `docs/contracts/AOS-EFFECT-001.schema.json` | `REUSE_BY_IMMUTABLE_REFERENCE` | `false` |
| `APL-C03` | Recuperação pós-falha, contenção e reconciliação de efeitos | `AOS-RECOVERY-001` | `docs/contracts/AOS-RECOVERY-001.schema.json` | `REUSE_BY_IMMUTABLE_REFERENCE` | `false` |
| `APL-C04` | Vinculação federada de identidades entre runtimes poliglotas | `AOS-IDENTITY-BINDING-001` | `docs/contracts/AOS-IDENTITY-BINDING-001.schema.json` | `REUSE_BY_IMMUTABLE_REFERENCE` | `false` |
| `APL-C05` | Cotas, orçamento de recursos e disciplina epistêmica | `AOS-RESOURCE-001` | `docs/contracts/AOS-RESOURCE-001.schema.json` | `REUSE_BY_IMMUTABLE_REFERENCE` | `false` |
| `APL-C06` | Canais de comunicação, envelopes canônicos e enquadramento `ARKHEIPC` | `AOS-COMMUNICATION-001` | `docs/contracts/AOS-COMMUNICATION-001.schema.json` | `REUSE_BY_IMMUTABLE_REFERENCE` | `false` |
| `APL-C07` | Envelope de evento e idempotência estrita cross-language | `AOS-EVENT-001` | `docs/contracts/AOS-EVENT-001.schema.json` | `REUSE_BY_IMMUTABLE_REFERENCE` | `false` |
| `APL-C08` | Proveniência, encadeamento de hash e verificação independente | `AOS-PROVENANCE-001` | `docs/contracts/AOS-PROVENANCE-001.schema.json` | `REUSE_BY_IMMUTABLE_REFERENCE` | `false` |
| `APL-C09` | Intenção durável, `K_idem` e Transactional Outbox | `AOS-INTENT-001` | `docs/contracts/AOS-INTENT-001.schema.json` | `REUSE_BY_IMMUTABLE_REFERENCE` | `false` |
| `APL-C10` | Manifesto estrutural de adaptador poliglota UCF | `AOS-UCF-ADAPTER-MANIFEST-v0.2` | `docs/contracts/AOS-UCF-ADAPTER-MANIFEST-v0.2.schema.json` | `REUSE_BY_IMMUTABLE_REFERENCE` | `false` |
| `APL-C11` | Conservação de orçamento por linhagem AGI.go (`AGI-GO-I05`: `B_descendentes <= B_linhagem`) | `AGI-GO-RESOURCE-GOVERNANCE-001` | `docs/contracts/AGI-GO-RESOURCE-GOVERNANCE-001.schema.json` | `REUSE_BY_IMMUTABLE_REFERENCE` | `false` |
| `APL-C12` | Causalidade distribuída, HLC e limite de 256 pais causais | `AOS-CAUSALITY-001` | `docs/contracts/AOS-CAUSALITY-001.schema.json` | `REUSE_BY_IMMUTABLE_REFERENCE` | `false` |
| `APL-C13` | Transporte, sessão e integridade de rede IPC/remota | `AOS-NET-001` | `docs/contracts/AOS-NET-001.schema.json` | `REUSE_BY_IMMUTABLE_REFERENCE` | `false` |
| `APL-C14` | Contenção e isolamento fail-closed de rede | `AOS-NET-CONTAINMENT-001` | `docs/contracts/AOS-NET-CONTAINMENT-001.schema.json` | `REUSE_BY_IMMUTABLE_REFERENCE` | `false` |
| `APL-C15` | Controle de saída, roteamento e privacidade de egresso | `AOS-EGRESS-001` | `docs/contracts/AOS-EGRESS-001.schema.json` | `REUSE_BY_IMMUTABLE_REFERENCE` | `false` |
| `APL-C16` | Classificação determinística de risco `R0–R4` para adaptadores poliglotas | `AOS-UCF-RISK-CLASSIFICATION-v0.1` | `docs/contracts/AOS-UCF-RISK-CLASSIFICATION-v0.1.schema.json` | `REUSE_BY_IMMUTABLE_REFERENCE` | `false` |
| `APL-C17` | Descoberta de hardware e fronteira de substrato poliglota | `AOS-HW-001` | `docs/contracts/AOS-HW-001.schema.json` | `REUSE_BY_IMMUTABLE_REFERENCE` | `false` |
| `APL-C18` | Validação de boot e cadeia de confiança inicial dos runtimes | `AOS-BOOT-001` | `docs/contracts/AOS-BOOT-001.schema.json` | `REUSE_BY_IMMUTABLE_REFERENCE` | `false` |

---

## 3. Especificação Binária `ARKHEIPC` (Cabeçalho Fixo de 84 Bytes + Payload CBOR + Trailer `FRAME_DIGEST` de 32 Bytes)

Todo quadro trocado entre runtimes poliglotas sobre `ARKHEIPC` deve obedecer ao layout único SSOT composto por cabeçalho fixo de exatamente **84 bytes** em ordem de bytes de rede (*big-endian*), payload `ARKHE-CBOR-C14N-1` e trailer `FRAME_DIGEST` SHA-256 de **32 bytes**:

| Offset | Tamanho (bytes) | Campo | Codificação | Regra Normativa |
| --- | --- | --- | --- | --- |
| `0` | `8` | `magic` | ASCII fixo `ARKHEIPC` (`0x41524B4845495043`) | Qualquer valor divergente falha fechado imediatamente. |
| `8` | `2` | `protocol_major` | `u16` big-endian (`1`) | Versões maiores desconhecidas falham fechado. |
| `10` | `2` | `protocol_minor` | `u16` big-endian (`0`) | Versões menores desconhecidas falham fechado. |
| `12` | `4` | `header_length` | `u32` big-endian (`84`) | Deve ser exatamente `84` (`0x00000054`). |
| `16` | `4` | `flags` | `u32` big-endian (`0`) | Deve ser estritamente `0`; bits reservados não nulos falham fechado. |
| `20` | `4` | `payload_length` | `u32` big-endian | Limite estrito `<= 16777216` bytes (`16 MiB`). |
| `24` | `16` | `message_type_id` | `[u8; 16]` (`id128`) | Identificador binário de 128 bits do tipo normativo da mensagem. |
| `40` | `4` | `contract_version` | `u32` big-endian | Versão fechada do contrato de payload. |
| `44` | `16` | `message_id` | `[u8; 16]` (`id128`) | Identificador binário único de 128 bits da mensagem. |
| `60` | `16` | `correlation_id` | `[u8; 16]` (`id128`) | Identificador binário de 128 bits para correlação causal. |
| `76` | `8` | `sequence_number` | `u64` big-endian | Número de sequência monotônico do quadro no canal IPC. |

- **Comprimento total do cabeçalho:** `8 + 2 + 2 + 4 + 4 + 4 + 16 + 4 + 16 + 16 + 8 = 84 bytes`.
- **Payload (`payload_length` bytes):** documento válido em `ARKHE-CBOR-C14N-1` (superconjunto de `AOS-CBOR-C14N-1`).
- **Trailer `FRAME_DIGEST` (32 bytes após o payload):** `SHA-256("ARKHE:POLYGLOT:FRAME:V1\x00" || header[0..84] || payload)`.
  - Separador de domínio único (24 bytes, terminação `0x00`): `ARKHE:POLYGLOT:FRAME:V1\x00` (`41524b48453a504f4c59474c4f543a4652414d453a563100`).
  - Comprimento total do quadro no fio: `84 + payload_length + 32` bytes.
- **Limites estruturais obrigatórios:**
  - Payload máximo por quadro: **`16 MiB`** (`16777216` bytes).
  - Profundidade máxima de aninhamento: **`32`**.
  - Máximo de extensões por quadro: **`32`**.
  - Máximo de pais causais por quadro: **`256`**.

---

## 4. Catálogo Poliglota, Invariantes e Bloqueios da Fase `F0`

Todos os conjuntos abaixo estão formalizados em `docs/contracts/ARKHE-POLYGLOT-INTEROPERABILITY-CONTRACT-v0.1.json`, espelhados em `docs/contracts/ARKHE-POLYGLOT-BASELINE-STATUS.json` e verificados pela guarda executável em `crates/arkhe-os-core/tests/aos_terminology_and_epistemic_guard_test.rs`:

- **Perfis de Linguagem (`LANG-001..LANG-015`, Classes `CLASS_A..CLASS_D`):**
  - **`CLASS_A`:** `LANG-001` (Go), `LANG-002` (Rust), `LANG-003` (Python) e `LANG-004` (Lean 4).
  - **`CLASS_B`:** `LANG-005` (C), `LANG-006` (C++), `LANG-007` (TypeScript) e `LANG-008` (SQL).
  - **`CLASS_C`:** `LANG-009` (SystemVerilog), `LANG-010` (Solidity) e `LANG-011` (Assembly).
  - **`CLASS_D`:** `LANG-012` (Nix), `LANG-013` (HCL), `LANG-014` (Bash) e `LANG-015` (CUDA C++).
- **Exclusões Explícitas v0.1 (`excluded_languages_v0_1`):** `Julia`, `R`, `Java`, `Kotlin`, `Haskell`, `Erlang`, `Elixir`, `OCaml` e `Scala` estão formalmente excluídas do baseline v0.1 (`ADR-033` permanece registrada como exceção mobile controlada isolada em `rafael-arkhe/arkhe-chain`, fora do inventário `LANG-001..015` da Fase `F0`).
- **Formatos de Schema de Contrato (`contract_schema_formats`, fora de `LANG-001..015`):** `CDDL` (RFC 8610 / `docs/contracts/aos-core-v0.1.cddl`), `JSON Schema Draft 2020-12` e `Protocol Buffers` (`protocol/mcp.proto`) são classificados como notações de contrato/IDL e não como linguagens de runtime do vetor `LANG-001..015`.
- **Invariantes da Camada Poliglota (`LANG-I01..LANG-I12`):** parsing fail-closed, serialização determinística (`ARKHE-CBOR-C14N-1`/`AOS-CBOR-C14N-1`/`AOS-JSON-C14N-1`), proibição de `float` em autoridade/estado/evidência, UTF-8/NFC estrito, proibição de coerção implícita, ausência de autoridade ambiente, taxonomia determinística de erros, limites rígidos de alocação, preservação de proveniência, paridade diferencial cruzada, isolamento de falhas e disciplina epistêmica.
- **Invariantes de Enquadramento `ARKHEIPC` (`POLY-IPC-I01..POLY-IPC-I12`):** cabeçalho fixo de 84 bytes, `header_length == 84`, verificação prévia do trailer `FRAME_DIGEST` SHA-256 (32 bytes) sob domínio `ARKHE:POLYGLOT:FRAME:V1\x00`, teto de `16 MiB`, profundidade máxima `32`, teto de `32` extensões, teto de `256` pais causais, rejeição de flags/versões/tipos desconhecidos, ausência de truncamento silencioso, proteção contra replay, não-amplificação de autoridade/orçamento e distinção `ACK != COMPLETED`.
- **Bloqueios Abertos de Arquitetura Poliglota (`APL-B01..APL-B15`):** todos `OPEN_BLOCKING` até a conclusão da verificação independente de Fase `F0`.
- **Bloqueios Abertos de Protocolo `ARKHEIPC` (`IPC-B01..IPC-B15`):** todos `OPEN_BLOCKING` até a publicação de vetores binários, fuzzing diferencial e relatório reproduzível.

---

## 5. Estado Epistêmico e Condições de Saída da Fase `F0`

- `IMPLEMENTATION = NOT_AUTHORIZED`
- `PARSERS = NOT_AUTHORIZED`
- `FREEZE = NOT_AUTHORIZED`
- A saída da Fase `F0` exige fechamento auditável de `APL-B01..APL-B15` e `IPC-B01..IPC-B15` com validação diferencial independente entre múltiplos runtimes; qualquer tentativa de promover este contrato sem evidência verificada é bloqueada em modo *fail-closed* pela guarda consumidora `test_polyglot_f0_baseline_reconciliation_and_epistemic_lock`.
