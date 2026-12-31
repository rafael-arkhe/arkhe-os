# Baseline Normativo — `ARKHE-OS-ARCHITECTURE-v0.1`

> **Status do Documento:** `SPECIFICATION DRAFT` · `IMPLEMENTATION NOT AUTHORIZED` · `FREEZE_NOT_AUTHORIZED`
> **Versão:** `0.1.0-draft`
> **Substrato Oficial (`§2.4`):** `ARKHE-OS / LINUX-KERNEL-SUBSTRATE`
> **Princípio Epistêmico (`AOS-I20`):** provar, não prometer — alegações de segurança e maturidade nunca excedem a evidência verificável disponível.

---

## 1. Estado Epistêmico Real

Nenhuma propriedade arquitetural é promovida automaticamente de especificada para implementada, testada ou verificada. O estado real vigente desta especificação em `rafael-arkhe/arkhe-os` é:

| Dimensão | Estado Atual | Regra Normativa |
| --- | --- | --- |
| **Arquitetura** | `SPECIFIED_DRAFT` | Rascunho normativo preliminar (`0.1.0-draft`) |
| **Implementação** | `NOT_STARTED` | Implementação dos contratos formais v0.1 não autorizada |
| **Testes** | `NOT_RUN` | Fixtures e suítes de homologação v0.1 ainda não executadas |
| **Homologação** | `NOT_ESTABLISHED` | Depende da conclusão integral dos Gates `G0–G11` |
| **Reprodução independente** | `PENDING` | Depende do Gate `G12` com relatório independente |
| **Freeze** | `NOT_AUTHORIZED` (`FREEZE_NOT_AUTHORIZED`) | Proibido congelar antes dos 10 critérios de `§15.4` |

### 1.1 Regra Terminológica Obrigatória (`§2.4`)

O perfil inicial do Arkhe-OS adota o **kernel Linux LTS modular** como substrato de execução, com separação explícita de serviços em espaço de usuário, `LSM`, `seccomp`, *namespaces*, `cgroups` e `Landlock`.

- **Denominação obrigatória:** `ARKHE-OS / LINUX-KERNEL-SUBSTRATE`.
- **Pesquisa futura:** `seL4` é mantido exclusivamente como referência de pesquisa para a plataforma futura `AOS-MICROKERNEL`, sem constituir dependência do release `v0.1`.
- **Proibição expressa:** é proibido denominar o substrato Linux de `"Kernel Arkhe"` ou `"Arkhe Kernel"` na documentação arquitetural. Um kernel próprio só poderá receber essa denominação quando existir implementação própria identificada por commit, configuração, *toolchain*, artefato de boot e testes reproduzíveis.

### 1.2 Guarda Epistêmica (`AOS-I20` — *Scope-Bounded Claims*)

Este documento **não pode declarar** `VERIFIED_IN_SCOPE` nem `FREEZE_AUTHORIZED` sem referência explícita e verificável a um relatório de homologação válido (`HOMOLOGATION-REPORT: <caminho>`) correspondente aos Gates `G11–G12`. Qualquer promoção sem relatório existente viola `AOS-I20` e é rejeitada de forma *fail-closed* pela guarda executável em `crates/arkhe-os-core/tests/aos_terminology_and_epistemic_guard_test.rs`.

---

## 2. Catálogo dos 11 Contratos entre Subsistemas (`§12.2`)

Os subsistemas do Arkhe-OS não compartilham estado privilegiado por convenção implícita. Toda fronteira exige contrato versionado, identidade explícita, modelo de erro *fail-closed* e regras de compatibilidade:

| Contrato | Produtor | Consumidor | Responsabilidade | Schema Fechado | Estado v0.1 |
| --- | --- | --- | --- | --- | --- |
| `AOS-HW-001` | Hardware Adapter | Kernel | Descoberta e recursos de hardware | `docs/contracts/AOS-HW-001.schema.json` | `SPECIFIED_DRAFT` |
| `AOS-BOOT-001` | Boot Verifier | System Manager | Resultado da validação do boot | `docs/contracts/AOS-BOOT-001.schema.json` | `SPECIFIED_DRAFT` |
| `AOS-PROC-001` | Process Manager | Trust Layer | Identidade e ciclo de vida de processos | `docs/contracts/AOS-PROC-001.schema.json` | `SPECIFIED_DRAFT` |
| `AOS-MEM-001` | Memory Manager | Process Manager | Mapeamento e limites de memória | `docs/contracts/AOS-MEM-001.schema.json` | `SPECIFIED_DRAFT` |
| `AOS-IPC-001` | IPC Service | System Services | Comunicação autenticada | `docs/contracts/AOS-IPC-001.schema.json` | `SPECIFIED_DRAFT` |
| `AOS-DEV-001` | Device Manager | Drivers e serviços | Ciclo de vida de dispositivos | `docs/contracts/AOS-DEV-001.schema.json` | `SPECIFIED_DRAFT` |
| `AOS-FS-001` | Filesystem Service | Applications | Operações de armazenamento | `docs/contracts/AOS-FS-001.schema.json` | `SPECIFIED_DRAFT` |
| `AOS-AUTH-001` | Capability Authority | Authorized Executor | Decisão de autoridade | `docs/contracts/AOS-AUTH-001.schema.json` | `SPECIFIED_DRAFT` |
| `AOS-EFFECT-001` | Effect Ledger | Outcome Verifier | Registro de intenção e resultado | `docs/contracts/AOS-EFFECT-001.schema.json` | `SPECIFIED_DRAFT` |
| `AOS-RECOVERY-001` | Recovery Manager | System Manager | Reconciliação após falha | `docs/contracts/AOS-RECOVERY-001.schema.json` | `SPECIFIED_DRAFT` |
| `AOS-EVIDENCE-001` | Evidence Engine | Auditor | Exportação de evidência verificável | `docs/contracts/AOS-EVIDENCE-001.schema.json` | `SPECIFIED_DRAFT` |

---

## 3. Gates de Maturidade e Dependências (`G0–G12`, `§15.1`)

| Fase | Entrega | Pré-requisitos | Critério de Gate | Estado Atual |
| --- | --- | --- | --- | --- |
| `G0` | Arquitetura e contratos | Revisão do `v0.1` | Aprovação documental | `SPECIFIED_DRAFT` |
| `G1` | Hardware e boot de referência | Hardware escolhido | Boot reproduzível | `NOT_STARTED` |
| `G2` | Linux substrate mínimo | `G1` | Sistema inicializa | `NOT_STARTED` |
| `G3` | Identidade e isolamento | `G2` | Testes de isolamento | `NOT_STARTED` |
| `G4` | Processos e recursos | `G2–G3` | Contabilidade e limites | `NOT_STARTED` |
| `G5` | IPC e serviços | `G3–G4` | Contratos e testes | `NOT_STARTED` |
| `G6` | Filesystem e recuperação | `G2–G5` | Testes de crash | `NOT_STARTED` |
| `G7` | Arkhe Trust Layer | `G3–G6` | Autorização e ledger | `NOT_STARTED` |
| `G8` | Segurança e contenção | `G7` | Testes adversariais | `NOT_STARTED` |
| `G9` | CLI e desktop | `G2–G8` | Usabilidade e isolamento | `NOT_STARTED` |
| `G10` | Pacote de atualização | `G2–G9` | Assinatura e rollback | `NOT_STARTED` |
| `G11` | Homologação | `G0–G10` | Critérios de aceitação | `NOT_ESTABLISHED` |
| `G12` | Reprodução independente | `G11` | Relatório independente | `PENDING` |

---

## 4. Matriz `ATK-M01..M12` ↔ Crates Existentes (Reutilização sem Crates Redundantes)

O **Arkhe Trust Kernel** (`§10`) é uma camada lógica de autoridade e governança executada em espaço de usuário sobre `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` (não em *ring 0* no `v0.1`). A implementação futura deve **reutilizar os crates existentes** em `rafael-arkhe/arkhe-os` (`arkhe-usf`, `arkhe-os-wormgraph`, `arkhe-os-core`, `arkhe-exec`), sem criar crates redundantes:

| Módulo | Nome | Responsabilidade (`§10.2`) | Crate Existente Alvo | Contratos Associados | Estado v0.1 |
| --- | --- | --- | --- | --- | --- |
| `ATK-M01` | Identity Registry | Identidades de usuários, serviços, processos e agentes | `arkhe-usf` (reexportando `usf-contracts::identity`) | `AOS-PROC-001`, `AOS-AUTH-001` | `NOT_STARTED` |
| `ATK-M02` | Capability Authority | Emissão, validação e revogação de capacidades | `arkhe-usf` (`governance`, `security_contracts`) | `AOS-AUTH-001` | `NOT_STARTED` |
| `ATK-M03` | Policy Engine | Decisão de autorização | `arkhe-usf` (`governance`, `fhs_policy`, `contracts`) | `AOS-AUTH-001` | `NOT_STARTED` |
| `ATK-M04` | Scope Validator | Validação de recurso, origem, ação e limites | `arkhe-usf` (`contracts`, `fhs_policy`) + `arkhe-exec` (`ScopeSpec`) | `AOS-AUTH-001`, `AOS-FS-001` | `NOT_STARTED` |
| `ATK-M05` | Human Approval Gateway | Aprovação humana quando exigida | `arkhe-usf` (`governance`) + `arkhe-os-core` | `AOS-AUTH-001` | `NOT_STARTED` |
| `ATK-M06` | Authorized Executor | Despacho de operações autorizadas | `arkhe-usf` (`execution_broker`) + `arkhe-exec` (`ExecScope`) | `AOS-AUTH-001`, `AOS-EFFECT-001` | `NOT_STARTED` |
| `ATK-M07` | Effect Ledger | Persistência de intenções e resultados | `arkhe-os-wormgraph` (WAL, MMR, `cll`, encadeamento) | `AOS-EFFECT-001` | `NOT_STARTED` |
| `ATK-M08` | Outcome Verifier | Verificação independente do efeito | `arkhe-os-core` (`types::VerificationOutcome`, `status`) | `AOS-EFFECT-001`, `AOS-EVIDENCE-001` | `NOT_STARTED` |
| `ATK-M09` | Containment Manager | Suspensão, isolamento e contenção | `arkhe-exec` (`ExecScope::freeze`) + `arkhe-usf` (`security_contracts`) | `AOS-PROC-001`, `AOS-AUTH-001` | `NOT_STARTED` |
| `ATK-M10` | Global Kill Switch | Bloqueio emergencial | `arkhe-os-core` (ciclo de vida/encerramento) + `arkhe-exec` | `AOS-PROC-001`, `AOS-RECOVERY-001` | `NOT_STARTED` |
| `ATK-M11` | Evidence Engine | Recibos, hashes, proveniência e evidência | `arkhe-os-wormgraph` (CID/MMR) + `arkhe-usf` (`ac_matrix_telemetry`, `store`) | `AOS-EVIDENCE-001` | `NOT_STARTED` |
| `ATK-M12` | Recovery Manager | Reconciliação após crash e reinicialização | `arkhe-os-wormgraph` (reconstrução WAL/índice) + `arkhe-os-core` | `AOS-RECOVERY-001`, `AOS-EFFECT-001` | `NOT_STARTED` |

---

## 5. Fronteiras de Escopo e Não-Sobreposição

Para preservar a disciplina de Fonte Única da Verdade (SSOT) e evitar duplicação entre frentes paralelas:

1. **Fronteira com `7JuoNEQC2Xs`:** a generalidade normativa e os contratos puros/WASM (`usf-contracts`, `arkhe-core`, `arkhe-l10n`, `arkhe-observability`, `arkhe-health`) permanecem sob responsabilidade canônica de `rafael-arkhe/arkhe-chain`. Este baseline em `rafael-arkhe/arkhe-os` apenas consome essas primitivas via dependência explícita, sem redefini-las.
2. **Fronteira com `jHHI2sElAMY`:** escopos de execução e validação pertencentes à trilha `jHHI2sElAMY` não são sobrepostos nem duplicados por este índice normativo; qualquer evolução futura dos contratos `AOS-AUTH-001`, `AOS-EFFECT-001` e `AOS-RECOVERY-001` deverá acoplar-se diretamente aos crates já mapeados na Seção 4 (`arkhe-usf`, `arkhe-os-wormgraph`, `arkhe-os-core`, `arkhe-exec`).
3. **Fronteira ASI-Ready v0.1 e coordenação `P9/M04/M07` com `NvFGKO7LV4A`:** a reconciliação normativa de `ASI-I01..I10`, `ASI-TH-01..20`, `SC-01..SC-10`, `M01–M10` e `ASI-B01..B15` contra `AOS-AUTH-001`, `AOS-EFFECT-001` e `AOS-RECOVERY-001` é consolidada em `docs/contracts/ARKHE-OS-ASI-CONTRACT-RECONCILIATION-v0.1.md` e `docs/contracts/asi-reconciliation-matrix-v0.1.json`. A aprovação externa no plano `P9` (`M04`/`M07`, decisão `ASI-B08`) é coordenada com `NvFGKO7LV4A` sem reimplementar os controles L7–L10/Seams `S6–S7`, preservando `B_descendentes <= B_linhagem` (`ASI-I03`), `IMPLEMENTATION M01–M10 = NOT_AUTHORIZED`, `FREEZE = NOT_AUTHORIZED` e o teto epistêmico `CONTROL_CONFORMANCE_VERIFIED_WITHIN_DECLARED_SCOPE` (sendo proibido declarar `ASI_READY` ou `ASI_SAFE`).
4. **Baseline de Segurança do Substrato Linux (`ARKHE-OS-KERNEL-SECURITY-BASELINE-v0.1`):** a especificação normativa de segurança do candidato `Linux 6.18.y LTS` (manifesto de build de 12 campos sem patchlevel congelado e sem `.config` de produção, invariantes `K-I01..K-I12`, mapeamento `K-T01..K-T40`, pilha de controles sem implementação de runtime, suíte `KSB-TC-001..KSB-TC-027` em `NOT_RUN`, bloqueios `KSB-B01..KSB-B15`, ADRs `ADR-KSB-001..ADR-KSB-015` alinhadas a `D01–D15` e 18 evidências `PENDING`) é consolidada em `docs/contracts/ARKHE-OS-KERNEL-SECURITY-BASELINE-v0.1.md` e `docs/contracts/kernel-security-baseline-v0.1.json`, sem conflito com `ARKHE-OS-KERNEL-THREAT-MODEL-v0.1` e apontando como próximo documento normativo `ARKHE-OS-KERNEL-BOOT-INTEGRITY-CONTRACT-v0.1`.
5. **Fronteira de Integridade de Boot (`AOS-BOOT-001` ↔ `ARKHE-OS-KERNEL-BOOT-INTEGRITY-CONTRACT-v0.1`):** a cadeia de boot e medição `L0–L8`, os invariantes `BI-01..BI-12`, `boot_instance_id`, os 14 estados (`BOOT_NOT_STARTED`..`RECOVERY_FAILED`), o contrato do `BootIntegrityMonitor`, `BT-T01..BT-T10`, `BIC-E01..BIC-E15` (`PENDENTE`), `BIC-T001..BIC-T027` (`TESTS: NOT_RUN`), `BIC-ADR-001..BIC-ADR-015` e o gate de 15 critérios são formalizados em `docs/contracts/ARKHE-OS-KERNEL-BOOT-INTEGRITY-CONTRACT-v0.1.md`, preservando integralmente o schema fechado `docs/contracts/AOS-BOOT-001.schema.json` e mantendo `IMPLEMENTATION: NOT_AUTHORIZED`, `PRODUCTION_CONFIG: NOT_GENERATED`, `BUILD: NOT_AUTHORIZED`, `HOMOLOGATION: NOT_ESTABLISHED` e `FREEZE: NOT_AUTHORIZED`.
6. **Verificação executável:** a aderência terminológica (`§2.4`) e a integridade do status epistêmico (`AOS-I20`) são protegidas por `crates/arkhe-os-core/tests/aos_terminology_and_epistemic_guard_test.rs::enforces_linux_kernel_substrate_naming_and_epistemic_status`; os contratos fechados da primeira onda pós-G0 (Gates `G1–G2`: `AOS-HW-001` e `AOS-BOOT-001`) são validados em modo *fail-closed* por `crates/arkhe-os-core/tests/aos_terminology_and_epistemic_guard_test.rs::test_aos_hw_001_and_boot_001_fail_closed_contracts`; os contratos fechados de substrato e evidência (Onda 2 — Gates `G3–G4`: `AOS-PROC-001` e `AOS-MEM-001`, fixtures `AOS-FX-001..016`; Onda 3 — Gate `G5`: `AOS-IPC-001` e `AOS-DEV-001`, fixtures `AOS-FX-017..028`; Onda 4 — Gate `G6`: `AOS-FS-001` e `AOS-EVIDENCE-001`, fixtures `AOS-FX-029..040`) são validados em modo *fail-closed* por `crates/arkhe-os-core/tests/aos_terminology_and_epistemic_guard_test.rs::test_aos_substrate_and_evidence_contracts_fail_closed`; a reconciliação ASI-Ready v0.1 e o teto epistêmico são protegidos por `crates/arkhe-os-core/tests/aos_terminology_and_epistemic_guard_test.rs::enforces_asi_contract_reconciliation_and_epistemic_ceiling`; o contrato `ARKHE-OS-KERNEL-SECURITY-BASELINE-v0.1` é protegido em modo *fail-closed* por `crates/arkhe-os-core/tests/aos_terminology_and_epistemic_guard_test.rs::enforces_kernel_security_baseline_v0_1_contract_and_epistemic_guards`; e o contrato de integridade de boot do kernel (`ARKHE-OS-KERNEL-BOOT-INTEGRITY-CONTRACT-v0.1`) é protegido em modo *fail-closed* por `crates/arkhe-os-core/tests/aos_terminology_and_epistemic_guard_test.rs::enforces_kernel_boot_integrity_contract_v0_1_fail_closed`.
