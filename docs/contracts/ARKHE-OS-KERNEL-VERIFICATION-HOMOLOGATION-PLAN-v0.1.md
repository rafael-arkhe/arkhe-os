# Plano Normativo de Verificação, Testes e Homologação do Substrato — `ARKHE-OS-KERNEL-VERIFICATION-HOMOLOGATION-PLAN-v0.1` (`KDOC-16`)

> **AVISO EPISTÊMICO E TRAVAS OBRIGATÓRIAS DE NÃO-AUTORIZAÇÃO (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-OS-KERNEL-VERIFICATION-HOMOLOGATION-PLAN-v0.1` (`KDOC-16`)
> - **Versão:** `v0.1.0-draft`
> - **Estado Normativo Obrigatório:** `SPECIFIED_DRAFT`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Trilha / Loop Vinculado:** `dHi93Ie89Sc` (*Arkhe-OS — Arquitetura, Trust Kernel & Homologação*)
> - **Substrato Oficial (`§2.4`):** `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` (trilha candidata `Linux 6.18.y LTS` sem patchlevel congelado; `seL4` permanece apenas referência de pesquisa futura em `AOS-MICROKERNEL`, fora do escopo `v0.1`)
> - **Módulos Demarcados (`DOMÍNIO 2`):** `arkhe/core/` (`ARKHE-MOD-01`) e `arkhe/attestation_bridge/` (`ARKHE-MOD-12`)
> - **Decisões e Pacote Vinculados (`PENDING`):** `D14`, `D15`, `ADR-KSB-014`, `ADR-KSB-015`, `AK-PD-13`, `AK-PD-15`, `KBI-ADR-015`, `AOS-HOMOLOGATION-PACKAGE-v0.1`
> - **Regra de Independência Obrigatória (Gate `G12`):** `verifier_identity != executor_identity` (`SELF_ATTESTATION_DETECTED` falha fechado)
> - **Seleções Explicitamente Abertas (Obrigatório):**
>   - `HARDWARE/PCR/TRUST_ANCHORS = NOT_SELECTED`
> - **Travas Obrigatórias Vigentes:**
>   - `IMPLEMENTATION = NOT_AUTHORIZED`
>   - `PRODUCTION_CONFIG = NOT_GENERATED`
>   - `BUILD = NOT_AUTHORIZED`
>   - `TESTS = NOT_RUN`
>   - `HOMOLOGATION = NOT_ESTABLISHED`
>   - `FREEZE = NOT_AUTHORIZED`

---

## 1. Propósito, Escopo Estrito e Disciplina Epistêmica (`AOS-I20`)

Este documento materializa o plano normativo pré-implementação **`KDOC-16` (`ARKHE-OS-KERNEL-VERIFICATION-HOMOLOGATION-PLAN-v0.1`)** para o substrato **`ARKHE-OS / LINUX-KERNEL-SUBSTRATE`**, fechando a trilha documental pré-implementação **`KDOC-01..KDOC-16` (`16/16`)**. Seu objetivo exclusivo é definir, **sem pré-aprovar hardware/PCRs nem autorizar `.config` ou código de kernel**, o protocolo reproduzível de verificação, execução de suítes de testes e homologação independente do substrato:

1. **Orquestração de suítes de kernel e userspace:** `KUnit` (testes unitários in-kernel para módulos demarcados após autorização), `kselftest` (`tools/` / `UMX-14`), harness adversarial isolado (`QEMU`/`OVMF`/`swtpm` estritamente em laboratório/CI, proibido como substituto de homologação de produção) e verificadores independentes de contratos.
2. **Consolidação fechada das matrizes normativas de teste (`NOT_RUN`):** `KT-001..016` (Threat Model), `KSB-TC-001..027` (Security Baseline), `BIC-T001..027` (Boot Integrity Contract), `KBI-TC-001..020` (Boot Integrity Protocol) e `BAS-TC-001..025` (Boot Attestation Evidence Schema), em composição com as matrizes negativas de `KDOC-09..KDOC-15` (`KLSM-TC-01..12`, `KCK-NT-01..10`, `KABI-TC-01..10`, `SRP-NT-01..10`, `KPRP-NT-01..10`, `RBS-NT-01..10`).
3. **Escada de níveis de verificação `V0–V5`** mapeada de forma rastreável aos níveis `T0–T7` de `AOS-HOMOLOGATION-PACKAGE-v0.1` e às evidências exigidas para os **Gates `G1–G12`** (`KSB-EV-01..18`, `BIC-E01..E15`, `AOS-AC01..AC20`).
4. **Exigência absoluta de avaliador independente (`verifier_identity != executor_identity`)** e disciplina epistêmica `AOS-I20` (`COMPUTED_LOCALLY != VERIFIED`), bloqueando qualquer auto-atestação ou promoção documental prematura.

### 1.1 Proibições Absolutas e Travas Vigentes (`SPECIFIED_DRAFT`)

Enquanto este documento permanecer no estado `SPECIFIED_DRAFT`, aplicam-se em modo absoluto e *fail-closed* as travas abaixo:

| Trava / Dimensão | Estado Obrigatório | Regra Normativa *Fail-Closed* |
| --- | --- | --- |
| **Estado documental** | `SPECIFIED_DRAFT` | Plano normativo pré-implementação de verificação e homologação; não declara execução concluída nem homologação estabelecida. |
| **Implementação de kernel** | `IMPLEMENTATION = NOT_AUTHORIZED` | **PROIBIDO** criar arquivos `.c`, `.h`, `.rs`, `Kconfig` ou `Makefile` sob `arkhe/core/`, `arkhe/attestation_bridge/` ou na base Linux alvo. |
| **Configuração `.config` de produção** | `PRODUCTION_CONFIG = NOT_GENERATED` | **PROIBIDO** gerar, comitar ou autorizar arquivo `.config` de produção nesta etapa. |
| **Build de kernel ou imagem** | `BUILD = NOT_AUTHORIZED` | **PROIBIDO** autorizar compilação operacional de kernel, módulos ou imagens de boot a partir deste plano. |
| **Execução de testes de kernel** | `TESTS = NOT_RUN` | Todas as suítes `KUnit`, `kselftest`, `KT-001..016`, `KSB-TC-001..027`, `BIC-T001..027`, `KBI-TC-001..020`, `BAS-TC-001..025` e `VHP-NT-01..10` permanecem `NOT_RUN`. |
| **Homologação** | `HOMOLOGATION = NOT_ESTABLISHED` | Nenhuma homologação foi estabelecida; permanece condicionada ao fechamento integral de `G1–G12` e `HOMOLOGATION-REPORT` reproduzido. |
| **Congelamento (*Freeze*)** | `FREEZE = NOT_AUTHORIZED` | **PROIBIDO** congelar o substrato, fechar `D14`/`D15`/`KBI-ADR-015` ou pré-aprovar hardware/PCRs (`HARDWARE/PCR/TRUST_ANCHORS = NOT_SELECTED`). |

---

## 2. Invariantes Normativos de Verificação e Homologação (`VHP-I01..VHP-I10`)

Todos os 10 invariantes abaixo são obrigatórios e verificáveis em modo *fail-closed*:

| ID | Invariante Normativo | Regra Verificável (*Fail-Closed*) | Rastreabilidade |
| --- | --- | --- | --- |
| `VHP-I01` | **Cobertura Integral das Matrizes Normativas (`NOT_RUN` em v0.1)** | Nenhuma homologação do substrato é elegível sem execução reproduzível e rastreável de 100% dos casos em `KT-001..016`, `KSB-TC-001..027`, `BIC-T001..027`, `KBI-TC-001..020` e `BAS-TC-001..025`, além das matrizes negativas `KDOC-09..15`. | `D14`, `D15`, `ADR-KSB-014`, `ADR-KSB-015` |
| `VHP-I02` | **Separação Estrita entre Executor e Avaliador (`verifier_identity != executor_identity`)** | Toda evidência submetida aos Gates `G11–G12` exige confirmação por avaliador independente distinto do executor (`verifier_identity != executor_identity`); auto-atestação dispara rejeição imediata `SELF_ATTESTATION_DETECTED`. | `AOS-HOMOLOGATION-PACKAGE-v0.1`, `AOS-AC20`, `AOS-I19`, `AOS-I20` |
| `VHP-I03` | **Progressão Monotônica nos Níveis `V0–V5`** | Nenhum artefato ou gate pode reivindicar nível `V(k)` sem fechamento integral e verificado de todos os níveis anteriores `V0..V(k-1)`, preservando paridade explícita com `T0–T7`. | `D15`, `KBI-ADR-015`, `AOS-HOMOLOGATION-PACKAGE-v0.1` |
| `VHP-I04` | **Reprodutibilidade de Execução de `KUnit` e `kselftest`** | Toda execução futura de `KUnit` e `kselftest` (`tools/`) registra digest `SHA-256` da imagem testada (proveniente de `KDOC-15`), semente determinística, ambiente de execução e log completo sem truncamento silencioso. | `D14`, `AK-PD-13`, `UMX-14`, `KDOC-15` |
| `VHP-I05` | **Fronteira Estrita entre Laboratório (`QEMU`/`swtpm`) e Hardware de Referência** | Execuções em `QEMU`/`OVMF`/`swtpm` são válidas exclusivamente até `V3` (verificação funcional/adversarial de CI e laboratório) e **nunca** substituem evidência em hardware de referência (`AOS-HW-REF-001`) exigida em `V4–V5` / `G11–G12`. | `D07`, `D15`, `AK-PD-15`, `KDOC-14`, `KPRP-NT-06` |
| `VHP-I06` | **Separação dos 4 Planos em `arkhe/attestation_bridge/` (`ARKHE-MOD-12`)** | Evidências exportadas por `arkhe/attestation_bridge/` preservam estritamente `DATA_STRUCTURE ≠ CRYPTOGRAPHIC_VALIDATION ≠ SEMANTIC_VALIDATION ≠ POLICY_DECISION`, vedando qualquer decisão de homologação em ring 0. | `AK-I04`, `ARKHE-MOD-12`, `KDOC-07`, `BAS-I01` |
| `VHP-I07` | **Evidência Criptograficamente Selada para Gates `G1–G12`** | Cada Gate `G1–G12` exige entrega de seus pacotes de evidência (`KSB-EV-01..18`, `BIC-E01..E15`, `AOS-AC01..AC20`) com digests `sha256:` no envelope `HOMOLOGATION-REPORT` conforme `AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json`. | `AOS-HOMOLOGATION-PACKAGE-v0.1`, `KBI-ADR-015`, `KSB-EV-18`, `BIC-E15` |
| `VHP-I08` | **Proibição de Pré-Aprovação de Hardware, PCRs e `.config`** | Este plano não aprova hardware físico, não fixa índices PCR nem autoriza `.config`; `HARDWARE/PCR/TRUST_ANCHORS = NOT_SELECTED` e `PRODUCTION_CONFIG = NOT_GENERATED` permanecem imutáveis até deliberação separada de `D01–D15`. | `AK-I05`, `AK-I06`, `K-I12`, `D15` |
| `VHP-I09` | **Fronteira de Virtualização e Trilha Pós-v0.1 (`D15` / `AK-PD-15`)** | Virtualização KVM/microVM (`virt/` / `UMX-16`) e `AOS-MICROKERNEL` (`seL4` / `UMX-34`) permanecem `DEFERRED` e fora do caminho crítico de homologação `v0.1`; qualquer adoção futura exigirá novo ciclo completo `V0–V5` sob novo threat model. | `D15`, `ADR-KSB-015`, `AK-PD-15`, `RR12` |
| `VHP-I10` | **Disciplina Epistêmica (`AOS-I20`) e Vedação de Mock/Fallback Permissivo** | Testes simulados, mocks de hardware ou falhas ignoradas jamais satisfazem `V1–V5`; qualquer erro de verificação, timeout não reconciliado ou remoção de trava resulta em falha imediata *fail-closed* (`TESTS = NOT_RUN`, `HOMOLOGATION = NOT_ESTABLISHED`, `FREEZE = NOT_AUTHORIZED`). | `AOS-I20`, `AK-I10`, `K-T40`, `KSB-TC-027` |

---

## 3. Escada de Níveis de Verificação (`V0–V5`) e Paridade com `T0–T7` e Gates `G1–G12`

A progressão abaixo vincula os níveis de verificação do substrato (`V0–V5`) aos níveis contratuais `T0–T7` de `AOS-HOMOLOGATION-PACKAGE-v0.1` e aos Gates `G1–G12`:

| Nível | Nome do Nível | Escopo Técnico Reproduzível | Mapeamento `T0–T7` | Gates Cobertos | Estado Atual |
| --- | --- | --- | --- | --- | --- |
| `V0` | **Integridade Contratual e Estática** | Validação *fail-closed* de schemas JSON Schema Draft 2020-12, paridade cruzada `KDOC-01..16`, `D01–D15` e guardas epistêmicos (`contracts-guard.yml`). | `T0`, `T1` | `G0` (pré-requisito para `G1–G12`) | `SPECIFIED_DRAFT` (contratos verificados; kernel `NOT_RUN`) |
| `V1` | **Verificação Unitária In-Kernel (`KUnit`) e Build Reproduzível** | Execução de suítes `KUnit` para os 12 módulos `arkhe/` (`ARKHE-MOD-01..12`) sobre build bit-a-bit reproduzível verificado conforme `KDOC-15`. | `T0`, `T1`, `T3` | `G2`, `G3` | `NOT_RUN` (`BUILD = NOT_AUTHORIZED`) |
| `V2` | **Verificação de Subsistema (`kselftest`) e Isolamento** | Execução de `kselftest` (`tools/`: `seccomp`, `landlock`, `cgroup`, `namespaces`, `net`, `bpf`) e matrizes de confinamento/IPC/recursos (`KDOC-09..13`). | `T1`, `T2`, `T3` | `G3`, `G4`, `G5`, `G6` | `NOT_RUN` |
| `V3` | **Verificação Adversarial, Injeção de Falhas e Recuperação (Laboratório)** | Execução de cenários adversariais (`KT-001..016`, `KSB-TC-001..027`, `BIC-T001..027`, `KBI-TC-001..020`, `BAS-TC-001..025`), *crash recovery* `R0–R8`, estresse OOM/enxame e `killswitch` em `QEMU`/`OVMF`/`swtpm`. | `T2`, `T5`, `T6` | `G6`, `G7`, `G8`, `G9`, `G10` | `NOT_RUN` |
| `V4` | **Qualificação em Hardware de Referência (`AOS-HW-REF-001`)** | Execução completa das matrizes em plataforma física homologada (após fechamento de `D01`/`D02`/`D07`/`D10`), validando `UEFI Secure Boot`, `TPM 2.0` real (`dTPM`/`fTPM`), `IOMMU` estrito (`VT-d`/`AMD-Vi`), `LUKS2`/`dm-verity` e empacotamento `AOS-EVIDENCE-001`. | `T4`, `T5`, `T6`, `T7` | `G1`, `G2`, `G10`, `G11` | `NOT_RUN` (`HARDWARE/PCR/TRUST_ANCHORS = NOT_SELECTED`) |
| `V5` | **Reprodução Independente e Homologação Final (`G12`)** | Reexecução integral por avaliador independente (`verifier_identity != executor_identity`), conferência de todos os digests `sha256:` de `KSB-EV-01..18`, `BIC-E01..E15` e `AOS-AC01..AC20`, e emissão de `HOMOLOGATION-REPORT` sem `SELF_ATTESTATION_DETECTED`. | `T7` | `G11`, `G12` | `NOT_RUN` (`HOMOLOGATION = NOT_ESTABLISHED`) |

---

## 4. Consolidação das Matrizes Normativas de Teste e Evidências (`G1–G12`)

### 4.1 Inventário Fechado das Matrizes de Teste do Substrato

| Matriz Normativa | Documento de Origem | Cobertura de Casos | Suíte / Harness Alvo | Níveis `V0–V5` | Estado |
| --- | --- | --- | --- | --- | --- |
| **`KT-001..016`** | `docs/ARKHE-OS-KERNEL-THREAT-MODEL-v0.1.md` | 16 trilhas de rastreabilidade ameaça ↔ invariante ↔ cenário (`SC-01..10`) | `KUnit`, `kselftest`, harness adversarial (`H0–H6`) | `V0`, `V2`, `V3`, `V4`, `V5` | `NOT_RUN` |
| **`KSB-TC-001..027`** | `docs/contracts/ARKHE-OS-KERNEL-SECURITY-BASELINE-v0.1.md` | 27 testes de hardening, boot, LSM, Landlock, seccomp, IOMMU, LUKS2, build e guarda epistêmica | `KUnit`, `kselftest`, `QEMU`/hardware de referência | `V1`, `V2`, `V3`, `V4`, `V5` | `NOT_RUN` |
| **`BIC-T001..027`** | `docs/contracts/ARKHE-OS-KERNEL-BOOT-INTEGRITY-CONTRACT-v0.1.md` | 27 cenários de integridade de boot (`BI-01..BI-12`), fases A–F e bloqueio de `.config` | Verificador de boot + `QEMU`/`OVMF`/`swtpm` + hardware real | `V3`, `V4`, `V5` | `NOT_RUN` |
| **`KBI-TC-001..020`** | `docs/contracts/ARKHE-OS-KERNEL-BOOT-INTEGRITY-CONTRACT-v0.1.md` | 20 testes do protocolo de atestação (`qualifying_data`, `nonce >= 32B`, anti-replay, `ReferenceValueSet`, 9 entidades) | Verificador independente de protocolo + `arkhe/attestation_bridge/` | `V1`, `V3`, `V4`, `V5` | `NOT_RUN` |
| **`BAS-TC-001..025`** | `docs/contracts/ARKHE-OS-KERNEL-BOOT-ATTESTATION-EVIDENCE-SCHEMA-v0.1.md` | 25 testes de estrutura, limites anti-DoS, extensões `CRITICAL`, limitações `BLOCKING` e separação de 4 planos | Engine Draft 2020-12 + verificador independente (`KDOC-07`/`KDOC-08`) | `V0`, `V3`, `V5` | `NOT_RUN` |
| **Matrizes Negativas `KDOC-09..15`** | `KDOC-09`..`KDOC-15` em `docs/contracts/` | `KLSM-TC-01..12`, `KCK-NT-01..10`, `KABI-TC-01..10`, `SRP-NT-01..10`, `KPRP-NT-01..10`, `RBS-NT-01..10` | `KUnit`, `kselftest`, harness de build hermético e harness adversarial | `V1`, `V2`, `V3`, `V4`, `V5` | `NOT_RUN` |

### 4.2 Mapa de Evidências Obrigatórias por Gate (`G1–G12`)

| Faixa de Gates | Escopo de Homologação | Evidências Obrigatórias (`PENDING`) | Critérios `AOS-HOMOLOGATION-PACKAGE-v0.1` |
| --- | --- | --- | --- |
| **`G1–G2`** | Hardware de referência (`AOS-HW-REF-001`), cadeia de boot medida/verificada e substrato LTS mínimo | `KSB-EV-01..06`, `BIC-E01..E06`, manifesto de build `KDOC-15` | `AOS-AC02`, `AOS-AC03`, `AOS-AC04` |
| **`G3–G4`** | Identidade/linhagem (`ProcessStartIdentity`), LSM/Landlock/seccomp, memória `W^X` e `cgroups v2` | `KSB-EV-07..12`, relatórios `KUnit` + `kselftest` | `AOS-AC05`, `AOS-AC06`, `AOS-AC07`, `AOS-AC08` |
| **`G5–G6`** | IPC autenticado (`AOS-IPC-001`), dispositivos/IOMMU, `dm-verity`/`LUKS2` e `Effect Ledger` durável | `KSB-EV-13..16`, `BIC-E07..E10` | `AOS-AC09`, `AOS-AC10`, `AOS-AC11` |
| **`G7–G8`** | Autoridade `AOS-AUTH-001`, mediação `ActionGate`/`ExecutionBroker`, contenção e `Global Kill Switch` (`R0–R8`) | `KSB-EV-17`, `BIC-E11..E14`, trilha de recuperação `AOS-RECOVERY-001` | `AOS-AC12`, `AOS-AC13`, `AOS-AC14`, `AOS-AC15` |
| **`G9–G10`** | Isolamento de superfícies operacionais, atualização A/B assinada e anti-rollback monotônico | Evidência de atualização assinada e rollback verificável (`KDOC-15`) | `AOS-AC16`, `AOS-AC17` |
| **`G11–G12`** | Fechamento de homologação e reprodução independente (`verifier_identity != executor_identity`) | `KSB-EV-18`, `BIC-E15`, `HOMOLOGATION-REPORT` com digests `sha256:` para 100% de `AOS-AC01..AC20` | `AOS-AC18`, `AOS-AC19`, `AOS-AC20` |

---

## 5. Protocolo de Avaliador Independente (`verifier_identity != executor_identity`)

Em paridade estrita com `AOS-HOMOLOGATION-PACKAGE-v0.1` e `KBI-ADR-015`, o encerramento do Gate `G12` exige:

1. **Identidades Disjuntas:** a entidade que constrói e executa a campanha de testes (`executor_identity`) deve ser criptograficamente distinta da entidade que reproduz o build (`KDOC-15`), reexecuta as suítes e audita o `HOMOLOGATION-REPORT` (`verifier_identity`), satisfazendo **`verifier_identity != executor_identity`**.
2. **Bloqueio de Auto-Atestação:** qualquer pacote com `verifier_identity == executor_identity`, assinatura ausente ou ausência de referência ao build reproduzível é rejeitado imediatamente com código **`SELF_ATTESTATION_DETECTED`**.
3. **Acoplamento com `arkhe/core/` e `arkhe/attestation_bridge/`:** `arkhe/core/` (`ARKHE-MOD-01`) expõe apenas metadados imutáveis do substrato e `arkhe/attestation_bridge/` (`ARKHE-MOD-12`) exporta evidências brutas em modo somente leitura para o verificador em `arkhe-os/userspace/`; nenhuma afirmação de conformidade gerada pelo próprio nó testado é promovida a `VERIFIED_IN_SCOPE` sem validação externa.
4. **Regra `PREF/PEI` e `AOS-I20`:** métricas de desempenho ou telemetria jamais substituem prova criptográfica ou verificação de invariantes (`PREF/PEI != prova criptográfica ou garantia formal de não-vazamento`), e nenhum resultado local equivale a homologação (`COMPUTED_LOCALLY != VERIFIED`).

---

## 6. Vínculos de Decisão e Rastreabilidade Normativa

Este plano **não resolve nem fecha prematuramente** nenhuma decisão aberta. Todas as âncoras permanecem `PENDING`:

| Âncora de Decisão | Tipo | Status Atual | Impacto Normativo sobre `KDOC-16` |
| --- | --- | --- | --- |
| `D14` | Decisão Aberta (Threat Model) | `PENDING` | Fixa a toolchain reproduzível, o harness de execução `KSB-TC-001..027` e a ancoragem externa do `Effect Ledger`. |
| `ADR-KSB-014` | ADR Pendente (Security Baseline) | `PENDING` | Formaliza o bloqueio `KSB-B14` (ambiente hermético e harness executável de testes). |
| `AK-PD-13` | Decisão de Plataforma (Unified Tree) | `PENDING` | Fecha compilador, flags de hardening e prova bit-a-bit exigida como entrada de `V1` e `G12`. |
| `D15` | Decisão Aberta (Threat Model) | `PENDING` | Fixa critérios de homologação independente (`KSB-EV-01..18`), fronteira de virtualização/microVMs e critérios pós-v0.1 para `seL4`. |
| `ADR-KSB-015` | ADR Pendente (Security Baseline) | `PENDING` | Formaliza o bloqueio `KSB-B15` e o protocolo de homologação independente (`KSB-EV-18`, `BIC-E15`). |
| `AK-PD-15` | Decisão de Plataforma (Unified Tree) | `PENDING` | Define escopo de virtualização/microVMs (`DEFERRED` no `v0.1`) e impacto no Gate `G8`. |
| `KBI-ADR-015` | ADR Pendente (Boot Integrity) | `PENDING` | Define os critérios objetivos de homologação independente e transição de `BOOT_INTEGRITY_PROTOCOL_SPECIFIED_DRAFT` (`BIC-ADR-015`, `BAS-ADR-012`). |
| `AOS-HOMOLOGATION-PACKAGE-v0.1` | Pacote Normativo de Homologação | `SPECIFIED_DRAFT` | Fornece `AOS-AC01..AC20`, `T0–T7`, Gates `G0–G12` e o schema fechado do envelope `HOMOLOGATION-REPORT`. |

---

## 7. Matriz de Testes Negativos Especificados (`VHP-NT-01..VHP-NT-10` — Todos `NOT_RUN`)

Todos os 10 casos negativos abaixo permanecem estritamente **`NOT_RUN`** até autorização formal de implementação/build e abertura do ciclo de verificação:

| ID | Teste Negativo Obrigatório | Invariante | Ameaça / Caso Relacionado | Resultado Esperado (*Fail-Closed*) | Estado |
| --- | --- | --- | --- | --- | --- |
| `VHP-NT-01` | Submissão de `HOMOLOGATION-REPORT` com `verifier_identity == executor_identity` | `VHP-I02` | `K-T38`, `K-T40` / `AOS-AC20` | Rejeição imediata *fail-closed* com código `SELF_ATTESTATION_DETECTED`. | `NOT_RUN` |
| `VHP-NT-02` | Tentativa de declarar nível `V4` ou `V5` usando apenas evidência de `QEMU`/`OVMF`/`swtpm` | `VHP-I05` | `K-T03`, `K-T40` / `KPRP-NT-06` | Rejeição *fail-closed*; laboratório não substitui hardware de referência `AOS-HW-REF-001`. | `NOT_RUN` |
| `VHP-NT-03` | Omissão de qualquer caso em `KT-001..016`, `KSB-TC-001..027`, `BIC-T001..027`, `KBI-TC-001..020` ou `BAS-TC-001..025` no pacote de homologação | `VHP-I01`, `VHP-I07` | `K-T40` / `KSB-EV-18` | Bloqueio imediato dos Gates `G11–G12`; `HOMOLOGATION = NOT_ESTABLISHED` preservado. | `NOT_RUN` |
| `VHP-NT-04` | Tentativa de salto de nível (`V0 -> V3` ou `V2 -> V5`) pulando `KUnit` (`V1`) ou `kselftest` (`V2`) | `VHP-I03`, `VHP-I04` | `K-T40` | Rejeição *fail-closed* por violação de progressão monotônica `V0–V5`. | `NOT_RUN` |
| `VHP-NT-05` | Execução de `KUnit`/`kselftest` sobre artefato sem digest `SHA-256` vinculado a build reproduzível (`KDOC-15`) | `VHP-I04` | `K-T38` / `KSB-TC-026` | Evidência invalidada *fail-closed* por quebra de rastreabilidade de build. | `NOT_RUN` |
| `VHP-NT-06` | `arkhe/attestation_bridge/` emite decisão de política ou marca `BOOT_INTEGRITY_VERIFIED` em ring 0 | `VHP-I06` | `KBI-T10` / `KBI-TC-017` | Rejeição imediata por violação da separação dos 4 planos (`KDOC-07`). | `NOT_RUN` |
| `VHP-NT-07` | Pacote de evidência para `G11` com digest `sha256:` ausente ou divergente para qualquer critério `AOS-AC01..AC20` | `VHP-I07` | `AOS-T24` / `AOS-AC19` | Rejeição *fail-closed* pelo validador de `AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json`. | `NOT_RUN` |
| `VHP-NT-08` | Tentativa de embutir pré-aprovação de hardware, tabela de PCRs ou arquivo `.config` no plano `KDOC-16` | `VHP-I08` | `K-T39`, `K-T40` / `KSB-TC-027` | Falha imediata na suíte consumidora por violação de `HARDWARE/PCR/TRUST_ANCHORS = NOT_SELECTED` e `PRODUCTION_CONFIG = NOT_GENERATED`. | `NOT_RUN` |
| `VHP-NT-09` | Tentativa de incluir virtualização KVM/microVM ou `seL4` como pré-requisito aprovado de `v0.1` sem novo threat model | `VHP-I09` | `RR12` / `D15` | Rejeição *fail-closed* por violação de escopo `DEFERRED` (`AK-PD-15`). | `NOT_RUN` |
| `VHP-NT-10` | Declaração prematura de `HOMOLOGATION_ESTABLISHED` ou `FREEZE_AUTHORIZED` a partir de teste local ou mock | `VHP-I10` | `K-T40` / `KSB-TC-027` | Falha imediata *fail-closed* por violação de `AOS-I20` (`COMPUTED_LOCALLY != VERIFIED`). | `NOT_RUN` |

---

## 8. Verificação Consumidora *Fail-Closed*

Este plano normativo (`KDOC-16`) é validado automaticamente pela suíte consumidora em:

- `tests/test_kernel_open_decisions_register.py::test_kdoc_15_and_16_complete_track_and_locks_fail_closed` (executada em `.github/workflows/contracts-guard.yml`)

A remoção deste arquivo, a adulteração de qualquer trava obrigatória (`IMPLEMENTATION = NOT_AUTHORIZED`, `PRODUCTION_CONFIG = NOT_GENERATED`, `BUILD = NOT_AUTHORIZED`, `TESTS = NOT_RUN`, `HOMOLOGATION = NOT_ESTABLISHED`, `FREEZE = NOT_AUTHORIZED`), a omissão dos módulos demarcados (`arkhe/core/`, `arkhe/attestation_bridge/`, `ARKHE-MOD-01`, `ARKHE-MOD-12`), a omissão das âncoras de decisão/pacote (`D14`, `D15`, `ADR-KSB-014`, `ADR-KSB-015`, `AK-PD-13`, `AK-PD-15`, `KBI-ADR-015`, `AOS-HOMOLOGATION-PACKAGE-v0.1`), a omissão dos elementos normativos (`KUnit`, `kselftest`, `KT-001..016`, `KSB-TC-001..027`, `BIC-T001..027`, `KBI-TC-001..020`, `BAS-TC-001..025`, `V0–V5`, `G1–G12`, `verifier_identity != executor_identity`, `HARDWARE/PCR/TRUST_ANCHORS = NOT_SELECTED`, `VHP-I01..VHP-I10`, `VHP-NT-01..VHP-NT-10`), a existência de `.config` ou código C/Rust em `arkhe/`, ou a divergência de status em `docs/contracts/kernel-open-decisions-register-v0.1.json` e `docs/contracts/ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1.md` fazem o teste consumidor falhar imediatamente em modo *fail-closed*.
