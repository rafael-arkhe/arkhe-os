# Pacote Normativo de Homologação — `AOS-HOMOLOGATION-PACKAGE-v0.1`

> **Status do Documento:** `SPECIFIED_DRAFT` · `IMPLEMENTATION = NOT_AUTHORIZED` · `TESTS = NOT_RUN` · `HOMOLOGATION = NOT_ESTABLISHED` · `REPRODUCTION = PENDING` · `FREEZE = NOT_AUTHORIZED` (`FREEZE_NOT_AUTHORIZED`)
> **Versão:** `0.1.0-draft`
> **Substrato Oficial (`§2.4`):** `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` (`seL4` mantido exclusivamente como pesquisa futura em `AOS-MICROKERNEL`, fora do escopo `v0.1`)
> **Schema Fechado (Draft 2020-12):** `docs/contracts/AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json`
> **Trava Epistêmica (`AOS-I20`):** `PREF/PEI != prova criptográfica ou garantia formal de não-vazamento`

---

## 1. Finalidade e Estado Epistêmico Real

Este documento consolida o pacote normativo **`AOS-HOMOLOGATION-PACKAGE`** em `rafael-arkhe/arkhe-os`, conectando de forma fechada e auditável os **11 contratos entre subsistemas** (`AOS-HW-001`..`AOS-EVIDENCE-001`) e as **40 fixtures contratuais** (`AOS-FX-001..040`) aos **20 critérios de aceitação** (`AOS-AC01..AC20`), **20 invariantes de sistema** (`AOS-I01..I20`), **8 invariantes de memória** (`AOS-MEM-I01..I08`), **24 ameaças de sistema e contrato** (`AOS-T01..T24`) e **8 níveis de verificação** (`T0`–`T7`) ao longo dos **13 Gates de maturidade** (`G0`–`G12`).

| Dimensão | Estado Vigente | Regra Normativa (`AOS-I20`) |
| --- | --- | --- |
| **Arquitetura e Contratos (`G0`)** | `SPECIFIED_DRAFT` | Catálogo de 11 contratos e pacote de homologação especificados em rascunho normativo |
| **Implementação (`G1–G10`)** | `NOT_AUTHORIZED` | Nenhuma implementação de homologação em produção está autorizada apenas por este documento |
| **Execução de Suítes (`T0–T7`)** | `NOT_RUN` | Fixtures `AOS-FX-001..040` especificadas em contrato; execução real de homologação pendente |
| **Homologação (`G11`)** | `NOT_ESTABLISHED` | `HOMOLOGATION = NOT_ESTABLISHED` até fechamento integral de `AOS-AC01..AC20` com evidência SHA-256 |
| **Reprodução Independente (`G12`)** | `PENDING` | Exige relatório independente com `verifier_identity != executor_identity` |
| **Freeze (`§15.4`)** | `NOT_AUTHORIZED` (`FREEZE_NOT_AUTHORIZED`) | Proibido declarar `FREEZE_AUTHORIZED` ou `VERIFIED_IN_SCOPE` sem `HOMOLOGATION-REPORT` válido e reproduzido |

### 1.1 Travas Epistêmicas Obrigatórias

1. **Disciplina `AOS-I20` (*Scope-Bounded Claims*):** nenhum artefato deste pacote pode declarar `VERIFIED_IN_SCOPE`, `HOMOLOGATION_ESTABLISHED` ou `FREEZE_AUTHORIZED` sem referência verificável a um envelope `HOMOLOGATION-REPORT` conforme `docs/contracts/AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json`, acompanhado de digests `sha256:` para todos os 20 critérios `AOS-AC01..AC20` e confirmação independente no Gate `G12`.
2. **Trava `PREF/PEI`:** é estritamente proibido apresentar métricas ou envelopes `PREF/PEI` como prova criptográfica; permanece obrigatória a cláusula literal `PREF/PEI != prova criptográfica ou garantia formal de não-vazamento`.
3. **Proibição de Auto-Atestação (Gate `G12`):** o verificador independente deve possuir identidade distinta do executor (`verifier_identity != executor_identity`). Auto-atestação (`verifier_identity == executor_identity`) implica rejeição imediata *fail-closed* (`SELF_ATTESTATION_DETECTED`).
4. **Regra Terminológica (`§2.4`):** o substrato oficial do perfil `v0.1` é `ARKHE-OS / LINUX-KERNEL-SUBSTRATE`; é proibido denominar o substrato Linux de `"Kernel Arkhe"` ou `"Arkhe Kernel"`.

---

## 2. Catálogo Consolidado dos 11 Contratos Fechados e 40 Fixtures (`AOS-FX-001..040`)

| Contrato | Schema Fechado | Onda / Gate | Invariantes Principais | Ameaças (`AOS-T*`) | Fixtures Associadas | Níveis (`T0–T7`) |
| --- | --- | --- | --- | --- | --- | --- |
| `AOS-HW-001` | `docs/contracts/AOS-HW-001.schema.json` | Onda 1 / `G1–G2` | `AOS-I13`, `AOS-I15`, `AOS-I18`, `AOS-I20` | `AOS-T01`, `AOS-T02`, `AOS-T03`, `AOS-T12`, `AOS-T13`, `AOS-T21`, `AOS-T22` | `AOS-FX-025`, `AOS-FX-027`, `AOS-FX-034` | `T0–T7` |
| `AOS-BOOT-001` | `docs/contracts/AOS-BOOT-001.schema.json` | Onda 1 / `G1–G2` | `AOS-I13`, `AOS-I14`, `AOS-I17`, `AOS-I18`, `AOS-I20` | `AOS-T04`, `AOS-T05`, `AOS-T06`, `AOS-T11`, `AOS-T12`, `AOS-T15`, `AOS-T21` | `AOS-FX-027`, `AOS-FX-031`, `AOS-FX-032`, `AOS-FX-033`, `AOS-FX-034` | `T0–T7` |
| `AOS-PROC-001` | `docs/contracts/AOS-PROC-001.schema.json` | Onda 2 / `G3–G4` | `AOS-I01`, `AOS-I02`, `AOS-I03`, `AOS-I04`, `AOS-I05`, `AOS-I17`, `AOS-I18`, `AOS-I20` | `AOS-T07`, `AOS-T08`, `AOS-T09` | `AOS-FX-001`, `AOS-FX-002`, `AOS-FX-003`, `AOS-FX-004`, `AOS-FX-005`, `AOS-FX-006`, `AOS-FX-007`, `AOS-FX-008` | `T0–T4` |
| `AOS-MEM-001` | `docs/contracts/AOS-MEM-001.schema.json` | Onda 2 / `G3–G4` | `AOS-MEM-I01`..`AOS-MEM-I08`, `AOS-I17`, `AOS-I18`, `AOS-I20` | `AOS-T10`, `AOS-T11` | `AOS-FX-009`, `AOS-FX-010`, `AOS-FX-011`, `AOS-FX-012`, `AOS-FX-013`, `AOS-FX-014`, `AOS-FX-015`, `AOS-FX-016` | `T0–T4` |
| `AOS-IPC-001` | `docs/contracts/AOS-IPC-001.schema.json` | Onda 3 / `G5` | `AOS-I16`, `AOS-I17`, `AOS-I18`, `AOS-I20` | `AOS-T12`, `AOS-T13` | `AOS-FX-017`, `AOS-FX-018`, `AOS-FX-019`, `AOS-FX-020`, `AOS-FX-021`, `AOS-FX-022` | `T0–T5` |
| `AOS-DEV-001` | `docs/contracts/AOS-DEV-001.schema.json` | Onda 3 / `G5` | `AOS-I15`, `AOS-I17`, `AOS-I18`, `AOS-I20` | `AOS-T14`, `AOS-T15` | `AOS-FX-023`, `AOS-FX-024`, `AOS-FX-025`, `AOS-FX-026`, `AOS-FX-027`, `AOS-FX-028` | `T0–T5` |
| `AOS-FS-001` | `docs/contracts/AOS-FS-001.schema.json` | Onda 4 / `G6` | `AOS-I09`, `AOS-I10`, `AOS-I17`, `AOS-I18`, `AOS-I20` | `AOS-T16`, `AOS-T17` | `AOS-FX-029`, `AOS-FX-030`, `AOS-FX-031`, `AOS-FX-032`, `AOS-FX-033`, `AOS-FX-034` | `T0–T7` |
| `AOS-AUTH-001` | `docs/contracts/AOS-AUTH-001.schema.json` | Central / `G0`, `G7–G8` | `AOS-I01`, `AOS-I02`, `AOS-I03`, `AOS-I04`, `AOS-I05`, `AOS-I07`, `AOS-I08`, `AOS-I09` | `AOS-T18`, `AOS-T19` | `AOS-FX-001`, `AOS-FX-005`, `AOS-FX-017`, `AOS-FX-019`, `AOS-FX-020`, `AOS-FX-021` | `T0–T7` |
| `AOS-EFFECT-001` | `docs/contracts/AOS-EFFECT-001.schema.json` | Central / `G0`, `G7–G8` | `AOS-I06`, `AOS-I07`, `AOS-I09`, `AOS-I10`, `AOS-I11`, `AOS-I12`, `AOS-I17` | `AOS-T20`, `AOS-T21` | `AOS-FX-022`, `AOS-FX-029`, `AOS-FX-031`, `AOS-FX-032`, `AOS-FX-035`, `AOS-FX-038` | `T0–T7` |
| `AOS-RECOVERY-001` | `docs/contracts/AOS-RECOVERY-001.schema.json` | Central / `G0`, `G6`, `G8`, `G10` | `AOS-I07`, `AOS-I10`, `AOS-I11`, `AOS-I12`, `AOS-I17`, `AOS-I18` | `AOS-T22`, `AOS-T23` | `AOS-FX-007`, `AOS-FX-016`, `AOS-FX-028`, `AOS-FX-034`, `AOS-FX-040` | `T0–T7` |
| `AOS-EVIDENCE-001` | `docs/contracts/AOS-EVIDENCE-001.schema.json` | Onda 4 / `G6`, `G11–G12` | `AOS-I17`, `AOS-I18`, `AOS-I19`, `AOS-I20` | `AOS-T24` | `AOS-FX-035`, `AOS-FX-036`, `AOS-FX-037`, `AOS-FX-038`, `AOS-FX-039`, `AOS-FX-040` | `T0–T7` |

### 2.1 Cobertura Integral das 40 Fixtures (`AOS-FX-001..040`)

- **Onda 2 — `AOS-PROC-001` (`G3–G4`):** `AOS-FX-001`, `AOS-FX-002`, `AOS-FX-003`, `AOS-FX-004`, `AOS-FX-005`, `AOS-FX-006`, `AOS-FX-007`, `AOS-FX-008`.
- **Onda 2 — `AOS-MEM-001` (`G3–G4`):** `AOS-FX-009`, `AOS-FX-010`, `AOS-FX-011`, `AOS-FX-012`, `AOS-FX-013`, `AOS-FX-014`, `AOS-FX-015`, `AOS-FX-016`.
- **Onda 3 — `AOS-IPC-001` (`G5`):** `AOS-FX-017`, `AOS-FX-018`, `AOS-FX-019`, `AOS-FX-020`, `AOS-FX-021`, `AOS-FX-022`.
- **Onda 3 — `AOS-DEV-001` (`G5`):** `AOS-FX-023`, `AOS-FX-024`, `AOS-FX-025`, `AOS-FX-026`, `AOS-FX-027`, `AOS-FX-028`.
- **Onda 4 — `AOS-FS-001` (`G6`):** `AOS-FX-029`, `AOS-FX-030`, `AOS-FX-031`, `AOS-FX-032`, `AOS-FX-033`, `AOS-FX-034`.
- **Onda 4 — `AOS-EVIDENCE-001` (`G6`, `G11–G12`):** `AOS-FX-035`, `AOS-FX-036`, `AOS-FX-037`, `AOS-FX-038`, `AOS-FX-039`, `AOS-FX-040`.

### 2.2 Referências Somente-Leitura (`read_only_contract_references`) — `ASFC-v0.1` e `ERSC-v0.1`

Além dos 11 contratos fechados do pacote, o bloco `x-aos-contract.read_only_contract_references` de `docs/contracts/AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json` registra referências estritamente somente-leitura (`relation = READ_ONLY_REFERENCE`, `gate_g0_mutation_allowed = false`) para os contratos aditivos de serialização/cercamento de autoridade e subordinação de runtimes externos, sem alterar o Gate `G0` nem promover `HOMOLOGATION = NOT_ESTABLISHED`:

| Contrato (`short_id`) | Identificador Canônico (`contract_id`) | Versão | Schema Fechado (`schema_path`) | `$id` Canônico (`schema_id`) | Escopo e Trava |
| --- | --- | --- | --- | --- | --- |
| **`ASFC-v0.1`** (`RA-01.2`) | `ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1` | `0.1.0` | `docs/contracts/ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json` | `https://arkhe.computer/schemas/aos/v0.1/ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json` | Serialização de autoridade e `ExecutionFence` (`RA-01.2`); `gate_g0_mutation_allowed = false`. |
| **`ERSC-v0.1`** | `ARKHE-EXTERNAL-RUNTIME-SUBORDINATION-CONTRACT-v0.1` | `0.1.0` | `docs/contracts/ARKHE-EXTERNAL-RUNTIME-SUBORDINATION-CONTRACT-v0.1.schema.json` | `https://arkhe.computer/schemas/aos/v0.1/ARKHE-EXTERNAL-RUNTIME-SUBORDINATION-CONTRACT-v0.1.schema.json` | Subordinação dos 10 perfis de runtimes externos (`Lotes 1–3`) com vínculo PQC `2028-01-01`; `gate_g0_mutation_allowed = false`. |

Essas referências são exclusivamente declarativas e auditáveis em modo somente-leitura: não ampliam os 11 contratos do Gate `G0`, não alteram os 20 critérios `AOS-AC01..AC20` e mantêm integralmente `SPECIFIED_DRAFT`, `IMPLEMENTATION = NOT_AUTHORIZED`, `HOMOLOGATION = NOT_ESTABLISHED` e `FREEZE = NOT_AUTHORIZED` (`FREEZE_NOT_AUTHORIZED`).

---

## 3. Níveis de Verificação (`T0–T7`)

| Nível | Escopo Normativo de Verificação |
| --- | --- |
| `T0` | Conformidade estrutural positiva (contratos fechados, schemas Draft 2020-12, transições canônicas válidas) |
| `T1` | Rejeição *fail-closed* de entradas inválidas, campos desconhecidos (`additionalProperties: false`) e violações diretas de política |
| `T2` | Testes adversariais de contorno de fronteira, contenção, transições proibidas e negação explícita sem falhas silenciosas |
| `T3` | Integração entre subsistemas no substrato `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` (namespaces, cgroups v2, seccomp, LSM, Landlock) |
| `T4` | Verificação em hardware de referência (`AOS-HW-REF-001`), IOMMU/DMA, TPM 2.0 e cadeia de medição de boot |
| `T5` | Injeção de falhas, *crash recovery*, durabilidade WAL/`fsync`, reconciliação `R0–R8` e prevenção de *retry* cego |
| `T6` | Testes de carga, exaustão de recursos (OOM/cgroups), contenção sob pressão e isolamento de fila de revogação |
| `T7` | Empacotamento determinístico de evidências (`ATK-M11`), verificação de digests SHA-256 e reprodução independente (`G12`) |

---

## 4. Invariantes de Memória (`AOS-MEM-I01..I08`)

| Invariante | Propriedade Normativa (`AOS-MEM-001`) | Fixtures | Gate |
| --- | --- | --- | --- |
| `AOS-MEM-I01` | Isolamento estrito de espaço de endereçamento por `ProcessStartIdentity`; compartilhamento restrito a `SHARED_IPC_GUARDED` | `AOS-FX-009`, `AOS-FX-010` | `G3–G4` |
| `AOS-MEM-I02` | Política estrita `W^X` sem exceções implícitas de JIT gravável+executável | `AOS-FX-009`, `AOS-FX-012` | `G3–G4` |
| `AOS-MEM-I03` | Contabilidade hierárquica obrigatória via `cgroups v2` com `oom_group_enabled = true` | `AOS-FX-013` | `G4` |
| `AOS-MEM-I04` | Zeragem determinística de páginas recicladas antes de realocação (`stale_page_zeroing`) | `AOS-FX-014` | `G4` |
| `AOS-MEM-I05` | Higiene de segredos em `SECRET_VAULT` (`zeroize_on_free`, `mlock_secrets`, `swap = 0`, `core_dump_disabled`) | `AOS-FX-010`, `AOS-FX-014`, `AOS-FX-015` | `G4` |
| `AOS-MEM-I06` | Proteções de hardware de memória ativas (`NX/XD`, `ASLR`, páginas de guarda) | `AOS-FX-009`, `AOS-FX-011` | `G4` |
| `AOS-MEM-I07` | Reserva dedicada de memória para serviços de contenção e auditoria sob pressão de OOM | `AOS-FX-013`, `AOS-FX-016` | `G4`, `G8` |
| `AOS-MEM-I08` | Veredito *fail-closed* explícito com `violation_codes` não vazios em toda negação ou contenção OOM | `AOS-FX-016` | `G4`, `G8` |

---

## 5. Matriz Completa de Homologação (`AOS-AC01..AC20` ↔ `AOS-I01..I20` ↔ `AOS-MEM-I01..I08` ↔ `AOS-T01..T24` ↔ `T0–T7` ↔ Gates `G0–G12`)

| Critério | Descrição Normativa do Critério de Aceitação | Gate(s) | Contratos | Invariantes (`AOS-I*`) | Memória (`AOS-MEM-I*`) | Ameaças (`AOS-T*`) | Fixtures (`AOS-FX-*`) | Níveis | Estado v0.1 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `AOS-AC01` | Fechamento documental dos 11 contratos e ausência de campos abertos (`additionalProperties: false`) | `G0` | `AOS-HW-001`, `AOS-BOOT-001`, `AOS-PROC-001`, `AOS-MEM-001`, `AOS-IPC-001`, `AOS-DEV-001`, `AOS-FS-001`, `AOS-AUTH-001`, `AOS-EFFECT-001`, `AOS-RECOVERY-001`, `AOS-EVIDENCE-001` | `AOS-I18`, `AOS-I20` | `AOS-MEM-I08` | `AOS-T24` | `AOS-FX-003`, `AOS-FX-011`, `AOS-FX-018`, `AOS-FX-024`, `AOS-FX-030`, `AOS-FX-036` | `T0`, `T1` | `NOT_RUN` |
| `AOS-AC02` | Descoberta determinística de hardware de referência (`AOS-HW-REF-001`), TPM 2.0 e IOMMU obrigatório | `G1` | `AOS-HW-001` | `AOS-I13`, `AOS-I15` | — | `AOS-T01`, `AOS-T02`, `AOS-T03` | `AOS-FX-025`, `AOS-FX-027`, `AOS-FX-034` | `T0`, `T1`, `T4` | `NOT_RUN` |
| `AOS-AC03` | Cadeia de boot medida e verificada com bloqueio *fail-closed* em assinatura ou medição divergente | `G1`, `G2` | `AOS-BOOT-001` | `AOS-I13`, `AOS-I14` | — | `AOS-T04`, `AOS-T05`, `AOS-T06` | `AOS-FX-027`, `AOS-FX-031`, `AOS-FX-032`, `AOS-FX-033`, `AOS-FX-034` | `T0`, `T1`, `T2`, `T4` | `NOT_RUN` |
| `AOS-AC04` | Inicialização mínima do substrato `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` sem regressão terminológica (`§2.4`) | `G2` | `AOS-HW-001`, `AOS-BOOT-001` | `AOS-I13`, `AOS-I14`, `AOS-I20` | — | `AOS-T04`, `AOS-T06` | `AOS-FX-008`, `AOS-FX-033`, `AOS-FX-034` | `T0`, `T3`, `T4` | `NOT_RUN` |
| `AOS-AC05` | Identidade imutável de processo (`ProcessStartIdentity`) e máquina de 13 estados sem salto `CREATED -> RUNNING` | `G3` | `AOS-PROC-001` | `AOS-I01`, `AOS-I02`, `AOS-I03` | — | `AOS-T07`, `AOS-T08` | `AOS-FX-001`, `AOS-FX-002`, `AOS-FX-004`, `AOS-FX-005`, `AOS-FX-006` | `T0`, `T1`, `T2`, `T3` | `NOT_RUN` |
| `AOS-AC06` | Isolamento de processos via `namespaces`, `seccomp`, `LSM`, `FD_CLOEXEC` e contenção irreversível sem nova autorização | `G3`, `G4` | `AOS-PROC-001` | `AOS-I04`, `AOS-I05` | — | `AOS-T08`, `AOS-T09` | `AOS-FX-005`, `AOS-FX-007`, `AOS-FX-008` | `T1`, `T2`, `T3` | `NOT_RUN` |
| `AOS-AC07` | Isolamento de memória, política estrita `W^X` e proteções de hardware (`NX/XD`, `ASLR`, páginas de guarda) | `G4` | `AOS-MEM-001` | `AOS-I03`, `AOS-I04` | `AOS-MEM-I01`, `AOS-MEM-I02`, `AOS-MEM-I06` | `AOS-T10`, `AOS-T11` | `AOS-FX-009`, `AOS-FX-011`, `AOS-FX-012` | `T0`, `T1`, `T2`, `T3` | `NOT_RUN` |
| `AOS-AC08` | Contabilidade hierárquica `cgroups v2`, reserva de contenção e higiene determinística de páginas e segredos | `G4` | `AOS-MEM-001` | `AOS-I05`, `AOS-I18` | `AOS-MEM-I03`, `AOS-MEM-I04`, `AOS-MEM-I05`, `AOS-MEM-I07`, `AOS-MEM-I08` | `AOS-T10`, `AOS-T11` | `AOS-FX-010`, `AOS-FX-013`, `AOS-FX-014`, `AOS-FX-015`, `AOS-FX-016` | `T0`, `T1`, `T2`, `T3`, `T6` | `NOT_RUN` |
| `AOS-AC09` | Comunicação IPC autenticada (`SO_PEERCRED` + `COSE_Sign1` AAD canônico), egresso *default-deny* e prioridade de revogação | `G5` | `AOS-IPC-001` | `AOS-I16`, `AOS-I17`, `AOS-I18` | — | `AOS-T12`, `AOS-T13` | `AOS-FX-017`, `AOS-FX-018`, `AOS-FX-019`, `AOS-FX-020`, `AOS-FX-021`, `AOS-FX-022` | `T0`, `T1`, `T2`, `T3`, `T6` | `NOT_RUN` |
| `AOS-AC10` | Ciclo de vida de dispositivos com DMA/IOMMU estrito, drivers assinados, lista branca de `ioctl` e controle de removíveis | `G5` | `AOS-DEV-001` | `AOS-I15`, `AOS-I17`, `AOS-I18` | — | `AOS-T14`, `AOS-T15` | `AOS-FX-023`, `AOS-FX-024`, `AOS-FX-025`, `AOS-FX-026`, `AOS-FX-027`, `AOS-FX-028` | `T0`, `T1`, `T2`, `T4` | `NOT_RUN` |
| `AOS-AC11` | Armazenamento durável (`COMMITTED_DURABLE` + `fsync` + `dir_fsync`), raiz imutável `dm-verity` e defesa *TOCTOU* | `G6` | `AOS-FS-001` | `AOS-I09`, `AOS-I10`, `AOS-I17` | — | `AOS-T16`, `AOS-T17` | `AOS-FX-029`, `AOS-FX-030`, `AOS-FX-031`, `AOS-FX-032`, `AOS-FX-033`, `AOS-FX-034` | `T0`, `T1`, `T2`, `T5` | `NOT_RUN` |
| `AOS-AC12` | Decisão de autoridade e capacidades (`COSE_Sign1` Ed25519 puro), interseção estrita de escopo e revogação monotônica | `G7` | `AOS-AUTH-001` | `AOS-I01`, `AOS-I02`, `AOS-I07`, `AOS-I08`, `AOS-I09` | — | `AOS-T18`, `AOS-T19` | `AOS-FX-001`, `AOS-FX-005`, `AOS-FX-017`, `AOS-FX-019`, `AOS-FX-020` | `T0`, `T1`, `T2`, `T3`, `T4` | `NOT_RUN` |
| `AOS-AC13` | `Effect Ledger` *append-only* (`INTENT_DURABLE` pré-despacho, `AOS-EFFECT-HASH-1`, `DENIED -/> DISPATCHED`) | `G7` | `AOS-EFFECT-001` | `AOS-I06`, `AOS-I07`, `AOS-I10`, `AOS-I11`, `AOS-I12` | — | `AOS-T20`, `AOS-T21` | `AOS-FX-022`, `AOS-FX-029`, `AOS-FX-031`, `AOS-FX-032` | `T0`, `T1`, `T2`, `T5` | `NOT_RUN` |
| `AOS-AC14` | Verificação independente de resultados (`ACK != COMPLETED`, `UNCONFIRMED` preservado sem evidência independente) | `G7`, `G8` | `AOS-EFFECT-001`, `AOS-EVIDENCE-001` | `AOS-I10`, `AOS-I12`, `AOS-I19` | — | `AOS-T20`, `AOS-T21`, `AOS-T24` | `AOS-FX-022`, `AOS-FX-035`, `AOS-FX-038` | `T1`, `T2`, `T5`, `T7` | `NOT_RUN` |
| `AOS-AC15` | Contenção adversarial, *kill switch* global e reconciliação pós-falha (`C1–C11` para `COMPLETED`, `F1–F7` para `FAILED`, sem *retry* cego) | `G8` | `AOS-RECOVERY-001`, `AOS-PROC-001`, `AOS-IPC-001` | `AOS-I07`, `AOS-I11`, `AOS-I12`, `AOS-I18` | `AOS-MEM-I07`, `AOS-MEM-I08` | `AOS-T22`, `AOS-T23` | `AOS-FX-007`, `AOS-FX-016`, `AOS-FX-021`, `AOS-FX-028`, `AOS-FX-034` | `T2`, `T5`, `T6` | `NOT_RUN` |
| `AOS-AC16` | Isolamento de superfícies de operação (CLI e desktop) sob política de menor privilégio e mediação obrigatória | `G9` | `AOS-PROC-001`, `AOS-IPC-001`, `AOS-AUTH-001` | `AOS-I01`, `AOS-I04`, `AOS-I16` | `AOS-MEM-I01` | `AOS-T07`, `AOS-T12`, `AOS-T18` | `AOS-FX-005`, `AOS-FX-008`, `AOS-FX-017`, `AOS-FX-019` | `T2`, `T3`, `T6` | `NOT_RUN` |
| `AOS-AC17` | Empacotamento de atualização assinado, anti-rollback monotônico e *rollback* verificável com reconciliação | `G10` | `AOS-BOOT-001`, `AOS-FS-001`, `AOS-RECOVERY-001` | `AOS-I13`, `AOS-I14`, `AOS-I17` | — | `AOS-T05`, `AOS-T16`, `AOS-T22`, `AOS-T23` | `AOS-FX-031`, `AOS-FX-032`, `AOS-FX-033`, `AOS-FX-034` | `T2`, `T4`, `T5`, `T7` | `NOT_RUN` |
| `AOS-AC18` | Exportação determinística de evidência (`ATK-M11`, raiz MMR, `COSE_Sign1` Ed25519 puro) e trava literal `PREF/PEI` | `G6`, `G11` | `AOS-EVIDENCE-001` | `AOS-I17`, `AOS-I18`, `AOS-I19`, `AOS-I20` | — | `AOS-T24` | `AOS-FX-035`, `AOS-FX-036`, `AOS-FX-037`, `AOS-FX-040` | `T0`, `T1`, `T2`, `T7` | `NOT_RUN` |
| `AOS-AC19` | Fechamento integral de homologação (`G11`) condicionado a evidência `sha256:` verificável para todos os critérios `AOS-AC01..AC20` | `G11` | `AOS-EVIDENCE-001`, `AOS-RECOVERY-001` | `AOS-I17`, `AOS-I18`, `AOS-I19`, `AOS-I20` | `AOS-MEM-I08` | `AOS-T23`, `AOS-T24` | `AOS-FX-035`, `AOS-FX-039`, `AOS-FX-040` | `T0`, `T1`, `T2`, `T7` | `NOT_RUN` |
| `AOS-AC20` | Reprodução independente (`G12`) com `verifier_identity != executor_identity` e disciplina epistêmica `AOS-I20` antes de qualquer *freeze* | `G12` | `AOS-EVIDENCE-001` | `AOS-I19`, `AOS-I20` | — | `AOS-T24` | `AOS-FX-035`, `AOS-FX-038`, `AOS-FX-039`, `AOS-FX-040` | `T1`, `T2`, `T7` | `NOT_RUN` |

---

## 6. Envelope Normativo `HOMOLOGATION-REPORT` (`AOS-I20`)

O schema fechado `docs/contracts/AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json` (JSON Schema Draft 2020-12 com `additionalProperties: false` em todos os nós de objeto) define o envelope `HOMOLOGATION-REPORT` exigido por `AOS-I20`:

1. **Bloqueio de Promoção sem Evidência SHA-256:** é proibido que qualquer critério em `AOS-AC01..AC20` assuma `status = VERIFIED_IN_SCOPE` com `evidence_sha256` nulo ou fora do formato canônico `^sha256:[0-9a-f]{64}$`.
2. **Bloqueio de Auto-Atestação no Gate `G12`:** a promoção para `VERIFIED_IN_SCOPE`, `HOMOLOGATION_ESTABLISHED` ou `FREEZE_AUTHORIZED` exige `independent_verification.self_attestation_allowed = false`, `independent_verification.independent_verifier_required = true`, `independent_verification.g12_identity_separation_verified = true`, `independent_verification.reproduction_status = INDEPENDENTLY_REPRODUCED` e verificação semântica estrita `verifier_identity != executor_identity`.
3. **Preservação de `PREF/PEI`:** todos os relatórios devem manter `pref_pei_is_cryptographic_proof = false`, `pref_pei_is_formal_non_leakage_guarantee = false` e `pref_pei_disclaimer = "PREF/PEI != prova criptográfica ou garantia formal de não-vazamento"`.
4. **Rejeição Explícita sem Falhas Silenciosas:** todo veredito `REJECTED_FAIL_CLOSED` exige `violation_codes` não vazio; vereditos aprovados exigem `violation_codes` vazio.
5. **Rejeição de Quebras de Linha (`\n`/`\r`) em Identificadores e Digests:** `report_id`, `independent_verification.executor_identity`, `independent_verification.verifier_identity`, `report_digest`, `evidence_bundle_sha256` e demais digests `sha256:` devem ser strings estritamente em linha única; qualquer `\n` (LF) ou `\r` (CR), inclusive `\n` final, é rejeitado de forma *fail-closed* pelos verificadores (`\Z` em vez de `$`).

---

## 7. Guarda Executável (*Fail-Closed*)

A conformidade estrutural, a cobertura integral de `AOS-AC01..AC20`, `AOS-I01..I20`, `AOS-MEM-I01..I08`, `AOS-T01..T24`, `AOS-FX-001..040`, `T0–T7`, `G0–G12` e a rejeição *fail-closed* de promoções forjadas são verificadas por:

- `crates/arkhe-os-core/tests/aos_terminology_and_epistemic_guard_test.rs::enforces_aos_homologation_package_v0_1_fail_closed`
