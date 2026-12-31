# Especificação Normativa do Perfil de Hardware de Referência e Plataforma — `ARKHE-OS-KERNEL-PLATFORM-REFERENCE-PROFILE-v0.1` (`KDOC-14`)

> **AVISO EPISTÊMICO E TRAVAS OBRIGATÓRIAS DE NÃO-AUTORIZAÇÃO (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-OS-KERNEL-PLATFORM-REFERENCE-PROFILE-v0.1` (`KDOC-14`)
> - **Versão:** `v0.1.0-draft`
> - **Estado Normativo Obrigatório:** `SPECIFIED_DRAFT`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Trilha / Loop Vinculado:** `dHi93Ie89Sc` (*Arkhe-OS — Arquitetura, Trust Kernel & Homologação*)
> - **Fronteira Estrita de Não-Sobreposição:** `MT50apLf6HA` (*ARKHE-HARDWARE-R&D* — pesquisa, aquisição, fabricação física e cadeia de suprimentos de hardware permanecem estritamente fora deste perfil de SO/firmware)
> - **Substrato Oficial (`§2.4`):** `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` (trilha candidata `Linux 6.18.y LTS` sem patchlevel congelado; `seL4` permanece apenas referência de pesquisa futura em `AOS-MICROKERNEL`, fora do escopo `v0.1`)
> - **Perfil de Referência de SO/Firmware:** `AOS-HW-REF-001` (paridade 1:1 com `docs/contracts/AOS-HW-001.schema.json` e `docs/contracts/AOS-BOOT-001.schema.json`)
> - **Módulos Demarcados (`DOMÍNIO 2`):** `arkhe/core/` (`ARKHE-MOD-01`) e `arkhe/boot_measure/` (`ARKHE-MOD-09`)
> - **Decisões Bloqueantes Vinculadas (`PENDING`):** `D01`, `D02`, `D07`, `D10`, `D15`, `ADR-KSB-001`, `ADR-KSB-002`, `ADR-KSB-007`, `ADR-KSB-010`, `ADR-KSB-015`, `AK-PD-02`, `AK-PD-03`, `AK-PD-04`, `AK-PD-05`, `AK-PD-06`, `AK-PD-15`
> - **Seleções de Plataforma Explicitamente Abertas (Obrigatório):**
>   - `HARDWARE/PCR/TRUST_ANCHORS = NOT_SELECTED`
>   - `HARDWARE = NOT_SELECTED`
>   - `PCR = NOT_SELECTED`
>   - `TRUST_ANCHORS = NOT_SELECTED`
> - **Travas Obrigatórias Vigentes:**
>   - `IMPLEMENTATION = NOT_AUTHORIZED`
>   - `PRODUCTION_CONFIG = NOT_GENERATED`
>   - `BUILD = NOT_AUTHORIZED`
>   - `TESTS = NOT_RUN`
>   - `HOMOLOGATION = NOT_ESTABLISHED`
>   - `FREEZE = NOT_AUTHORIZED`

---

## 1. Propósito, Escopo Estrito e Fronteira com `MT50apLf6HA`

Este documento materializa a especificação normativa pré-implementação **`KDOC-14` (`ARKHE-OS-KERNEL-PLATFORM-REFERENCE-PROFILE-v0.1`)** para o substrato **`ARKHE-OS / LINUX-KERNEL-SUBSTRATE`**. Seu objetivo exclusivo é formalizar, **estritamente em nível de sistema operacional e firmware**, os requisitos arquiteturais do perfil de referência **`AOS-HW-REF-001`** (`x86-64` / `x86_64`, `UEFI`, `Secure Boot`, `TPM 2.0`, `IOMMU` `VT-d` / `AMD-Vi`, `LUKS2`/`dm-crypt`) consumidos pelos módulos demarcados **`arkhe/core/` (`ARKHE-MOD-01`)** e **`arkhe/boot_measure/` (`ARKHE-MOD-09`)**, em paridade 1:1 com `AOS-HW-001.schema.json` e `AOS-BOOT-001.schema.json`.

### 1.1 Fronteira Normativa `dHi93Ie89Sc` vs. `MT50apLf6HA` (`ARKHE-HARDWARE-R&D`)

Para preservar separação de responsabilidades e impedir conflito entre frentes paralelas:

1. **Escopo exclusivo de `KDOC-14` (loop `dHi93Ie89Sc`):** especifica capacidades lógicas mínimas exigidas pelo substrato `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` e pela interface firmware/SO (`AOS-HW-001` / `AOS-BOOT-001`) sob o perfil `AOS-HW-REF-001`.
2. **Escopo estritamente reservado ao loop `MT50apLf6HA` (`ARKHE-HARDWARE-R&D`):** projeto físico de hardware, P&D de silício/placas, seleção de fornecedores comerciais, aquisição (*procurement*), fabricação, energização de laboratório, calibração metrológica e qualificação de cadeia de suprimentos regidos por `ARKHE-HARDWARE-RD-ARCHITECTURE-v0.1` e `ARKHE-HARDWARE-RD-SUPPLY-CHAIN-BOUNDARY-v0.1.schema.json` (fronteira somente leitura em relação a `AOS-HW-001`).
3. **Proibição de seleção comercial prematura:** `KDOC-14` **não seleciona** fabricante, SKU, modelo comercial de CPU/placa-mãe/TPM, índice concreto de PCR nem âncora criptográfica de produção, mantendo de forma absoluta **`HARDWARE/PCR/TRUST_ANCHORS = NOT_SELECTED`**.

### 1.2 Proibições Absolutas e Travas Vigentes (`SPECIFIED_DRAFT`)

Enquanto este documento permanecer no estado `SPECIFIED_DRAFT`, aplicam-se em modo absoluto e *fail-closed* as travas abaixo:

| Trava / Dimensão | Estado Obrigatório | Regra Normativa *Fail-Closed* |
| --- | --- | --- |
| **Estado documental** | `SPECIFIED_DRAFT` | Especificação normativa pré-implementação de perfil de SO/firmware; não constitui seleção comercial de hardware nem baseline homologado. |
| **Hardware, PCRs e Trust Anchors** | `HARDWARE/PCR/TRUST_ANCHORS = NOT_SELECTED` | **PROIBIDO** fixar hardware comercial, modelo físico de TPM, tabela definitiva de PCRs ou chaves/certificados de produção antes dos Gates e ADRs correspondentes. |
| **Implementação de kernel** | `IMPLEMENTATION = NOT_AUTHORIZED` | **PROIBIDO** criar arquivos `.c`, `.h`, `.rs`, `Kconfig` ou `Makefile` sob `arkhe/core/`, `arkhe/boot_measure/`, `arch/` ou `drivers/`. |
| **Configuração `.config` de produção** | `PRODUCTION_CONFIG = NOT_GENERATED` | **PROIBIDO** gerar, comitar ou autorizar arquivo `.config` de produção nesta etapa. |
| **Build de kernel ou imagem** | `BUILD = NOT_AUTHORIZED` | **PROIBIDO** autorizar compilação operacional de kernel, UKI ou imagem de boot a partir deste rascunho. |
| **Execução de testes** | `TESTS = NOT_RUN` | Os casos negativos (`KPRP-NT-01..KPRP-NT-10`) e `KSB-TC-001..003`, `KSB-TC-017..018`, `KSB-TC-021..022` permanecem `NOT_RUN`. |
| **Homologação** | `HOMOLOGATION = NOT_ESTABLISHED` | Nenhuma homologação foi estabelecida; permanece subordinada aos Gates `G0–G12` e evidências independentes (`KSB-EV-03`, `KSB-EV-04`, `KSB-EV-06`, `KSB-EV-14`, `KSB-EV-18`, `BIC-E01..E04`, `BIC-E15`). |
| **Congelamento (*Freeze*)** | `FREEZE = NOT_AUTHORIZED` | **PROIBIDO** congelar `AOS-HW-REF-001` ou fechar `D01`, `D02`, `D07`, `D10`, `D15` enquanto permanecerem `PENDING`. |

---

## 2. Invariantes Normativos do Perfil de Plataforma (`KPRP-I01..KPRP-I10`)

Todos os 10 invariantes abaixo são obrigatórios e verificáveis em modo *fail-closed*:

| ID | Invariante Normativo | Regra Verificável (*Fail-Closed*) | Rastreabilidade |
| --- | --- | --- | --- |
| `KPRP-I01` | **Paridade 1:1 com `AOS-HW-001` para `AOS-HW-REF-001`** | Todos os requisitos de CPU (`x86-64` / `x86_64`), firmware (`UEFI`), `TPM 2.0`, memória (`>= 8192 MiB`, recomendada `16384 MiB`), armazenamento (`SSD`/`NVME`, `LUKS2`), `IOMMU` e mídia de recuperação assinada respeitam integralmente o schema fechado `docs/contracts/AOS-HW-001.schema.json`. | `D01`, `ADR-KSB-001`, `AK-PD-02`, `AOS-HW-001` |
| `KPRP-I02` | **Integridade de Boot Verificado e Medido (`UEFI` + `Secure Boot` + `TPM 2.0`)** | No perfil `CONFORMANT`, `UEFI Secure Boot` opera obrigatoriamente em modo `ENFORCING` em conjunto com `Measured Boot` em `TPM 2.0` (`SHA256`/`SHA384`); ausência de conformidade ou de TPM sob `policy_on_absence = BLOCK_BOOT` conduz imediatamente a `BOOT_BLOCKED`. | `K-I01`, `KSB-CS-05`, `D02`, `ADR-KSB-002`, `AK-PD-03`, `KSB-TC-001..003` |
| `KPRP-I03` | **Isolamento Estrito de DMA via `IOMMU` (`VT-d` / `AMD-Vi`)** | `IOMMU` (`INTEL_VTD` ou `AMD_VI`) é obrigatório em modo estrito (`dma_remapping_enforced = true`), com invalidação síncrona de IOTLB (sem modo *lazy* nem *passthrough*) e bloqueio *default-deny* de periféricos externos PCIe/Thunderbolt/USB não autorizados. | `K-I08`, `KSB-CS-06`, `D07`, `D10`, `ADR-KSB-007`, `ADR-KSB-010`, `KSB-TC-017..018` |
| `KPRP-I04` | **Armazenamento Cifrado e Autenticado (`LUKS2`/`dm-crypt`)** | Volumes persistentes de estado, segredos e `Effect Ledger` exigem `LUKS2`/`dm-crypt` com integridade autenticada (`dm-integrity`/AEAD), chave de recuperação fora do volume (`recovery_key_off_volume = true`) e vedação de fallback em texto claro. | `K-I10`, `KSB-CS-08`, `AOS-HW-001`, `AOS-BOOT-001`, `KSB-TC-021..022` |
| `KPRP-I05` | **Preservação de `HARDWARE/PCR/TRUST_ANCHORS = NOT_SELECTED`** | Hardware físico concreto, fabricante/SKU, mapa definitivo de índices PCR (`AK-PD-05`) e âncoras de confiança/chaves de produção (`AK-PD-06`, trilha PQC `FIPS 204`) permanecem explicitamente `NOT_SELECTED` nesta especificação. | `AK-I06`, `AK-PD-04`, `AK-PD-05`, `AK-PD-06`, `D10` |
| `KPRP-I06` | **Separação Estrita da Fronteira `MT50apLf6HA`** | `KDOC-14` não autoriza aquisição, fabricação, qualificação de fornecedor ou energização de hardware físico, respeitando a fronteira somente leitura com `MT50apLf6HA` (`ARKHE-HARDWARE-R&D`). | `MT50apLf6HA`, `ARKHE-HARDWARE-RD-ARCHITECTURE-v0.1` |
| `KPRP-I07` | **Coleta Somente-Medição em `arkhe/boot_measure/` sem Decisão de Política em Ring 0** | `arkhe/boot_measure/` (`ARKHE-MOD-09`) coleta medições das fases C–F em cooperação com `arkhe/core/` (`ARKHE-MOD-01`), preservando `DATA_STRUCTURE ≠ CRYPTOGRAPHIC_VALIDATION ≠ SEMANTIC_VALIDATION ≠ POLICY_DECISION` (`KDOC-07`). | `AK-I04`, `ARKHE-MOD-01`, `ARKHE-MOD-09`, `KDOC-06`, `KDOC-07` |
| `KPRP-I08` | **Política *Default-Deny* de Drivers Críticos e Barramentos Removíveis (`D07`)** | Apenas o conjunto mínimo auditado de drivers de plataforma para `AOS-HW-REF-001` é admitido; dispositivos USB/Thunderbolt/externos não autorizados são bloqueados *fail-closed* antes da enumeração privilegiada. | `D07`, `ADR-KSB-007`, `K-I08`, `K-T25` |
| `KPRP-I09` | **Escopo Honesto de Arquiteturas Futuras e Virtualização (`D15` / `AK-PD-15`)** | `x86-64` (`x86_64`) é o perfil inicial `v0.1` de `AOS-HW-REF-001`; `ARM64` (`aarch64` / `EXTENSION_PENDING_SCHEMA_V0_2`), `riscv64`, virtualização KVM/microVM (`DEFERRED`) e `seL4` (`AOS-MICROKERNEL`) permanecem explicitamente fora do escopo homologado `v0.1`. | `D01`, `D15`, `ADR-KSB-015`, `AK-PD-15`, `LBI-I04` |
| `KPRP-I10` | **Vereditos *Fail-Closed* de Conformidade de Plataforma (`AOS-I18`)** | Qualquer divergência de requisito obrigatório em `AOS-HW-REF-001` produz veredito explícito `BOOT_BLOCKED` ou `DEGRADED` com `blocking_reasons` não vazio; proibida promoção silenciosa para `CONFORMANT`. | `AOS-HW-001`, `K-I11`, `K-T34`, `KSB-TC-023` |

---

## 3. Perfil Normativo de SO/Firmware para `AOS-HW-REF-001`

A tabela abaixo consolida os requisitos de SO e firmware do perfil de referência **`AOS-HW-REF-001`** em paridade direta com `docs/contracts/AOS-HW-001.schema.json` e `docs/contracts/ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.md`, **sem selecionar hardware comercial**:

| Subsistema de Plataforma | Requisito Normativo `AOS-HW-REF-001` (Nível SO/Firmware) | Regra *Fail-Closed* em Caso de Ausência / Violação | Estado de Seleção Física |
| --- | --- | --- | --- |
| **CPU (`x86-64` / `x86_64`)** | Arquitetura `x86_64`, `logical_cores >= 1`, `nx_bit_enabled = true`, `virtualization_extensions = true` (VT-x/AMD-V), suporte a SMEP/SMAP e mitigações de execução especulativa gerenciadas pelo substrato Linux LTS. | Ausência de `nx_bit_enabled` ou arquitetura incompatível bloqueia conformidade (`BOOT_BLOCKED` / `DEGRADED` com `blocking_reasons`). | `HARDWARE = NOT_SELECTED` (sem seleção de SKU/fornecedor) |
| **Firmware (`UEFI` + `Secure Boot`)** | Firmware `UEFI` com `secure_boot_supported = true` e `secure_boot_mode = ENFORCING` para estado `CONFORMANT`; sem fallback para BIOS legado (CSM) em produção. | `DISABLED`, `AUDIT_ONLY` ou `UNAVAILABLE` impede `CONFORMANT`; perfil `SERVER`/`EDGE` impõe `BOOT_BLOCKED`. | `TRUST_ANCHORS = NOT_SELECTED` (cerimônia PK/KEK/db/dbx em `D02`/`D10`) |
| **Raiz de Medição (`TPM 2.0`)** | `present = true`, `spec_version = TPM_2_0`, suporte a bancos de hash `SHA256` e/ou `SHA384` para `Measured Boot`; `vTPM` restrito exclusivamente a laboratório/CI (proibido para homologação de produção). | Ausência com `policy_on_absence = BLOCK_BOOT` impõe `BOOT_BLOCKED`; `EXPLICIT_DEGRADED` exige `DEGRADED` + `blocking_reasons` não vazio. | `PCR = NOT_SELECTED` (alocação de índices e bancos aberta em `AK-PD-05`) |
| **Proteção DMA (`IOMMU`)** | `present = true`, `technology` em `{INTEL_VTD, AMD_VI}` (`VT-d` / `AMD-Vi`), `dma_remapping_enforced = true`, modo estrito com invalidação síncrona de IOTLB (vedado *passthrough* e *lazy unmap*). | `IOMMU` ausente, `technology = NONE` ou `dma_remapping_enforced = false` impede `CONFORMANT` e aciona bloqueio *fail-closed* (`K-I08`). | `HARDWARE = NOT_SELECTED` |
| **Memória Física** | Mínimo `8192 MiB` (8 GiB) e recomendado `16384 MiB` (16 GiB) para sustentar `ARKHE-OS / LINUX-KERNEL-SUBSTRATE`, `ATK-M01..M12` e reserva dedicada `TD5` (`KDOC-13`). | Memória inferior a `8192 MiB` viola o schema `AOS-HW-001` e falha a validação do inventário. | `HARDWARE = NOT_SELECTED` |
| **Armazenamento (`LUKS2`/`dm-crypt`)** | Dispositivo `SSD` ou `NVME` com `trim_supported = true`, `smart_supported = true`, `luks2_capable = true` (`LUKS2`/`dm-crypt` + `dm-integrity`/AEAD) e `recovery_key_off_volume = true`; `rootfs` imutável (`dm-verity`/`fs-verity`, `D12`). | Ausência de cifragem autenticada ou chave de recuperação no mesmo volume impede `CONFORMANT` e proíbe montagem em texto claro (`K-I10`). | `TRUST_ANCHORS = NOT_SELECTED` (selamento de chaves em `D10`/`D12`) |
| **Mídia Externa de Recuperação** | `external_signed_media_supported = true` e `signature_verified = true` quando mídia de recuperação estiver presente, sem bypass de `AOS-RECOVERY-001`. | Mídia de recuperação sem assinatura verificável é rejeitada em modo *fail-closed*. | `TRUST_ANCHORS = NOT_SELECTED` |

---

## 4. Acoplamento com `arkhe/core/` (`ARKHE-MOD-01`) e `arkhe/boot_measure/` (`ARKHE-MOD-09`)

1. **`arkhe/core/` (`ARKHE-MOD-01`):**
   - Registra o estado global *fail-closed* da plataforma durante a inicialização do substrato, valida presença de pré-condições mínimas expostas pelo kernel (ex.: `IOMMU` estrito ativo, trava de módulos pós-boot `MODULE_LOADING_DISABLED_AFTER_BOOT`) e expõe o estado somente leitura ao *userspace* (`arkhe-os/userspace/`).
   - Em caso de violação crítica de pré-condição de plataforma, impede a transição para `OPERATIONAL` e força `BOOT_BLOCKED` ou `RECOVERY` conforme `AOS-BOOT-001` e `AOS-RECOVERY-001`.
2. **`arkhe/boot_measure/` (`ARKHE-MOD-09`):**
   - Coleta medições estruturadas das fases de boot sob responsabilidade do kernel (fases C–F de `ARKHE-OS-KERNEL-BOOT-INTEGRITY-CONTRACT-v0.1` / `KDOC-06`), sem fixar índices de PCR nem embutir chaves/certificados (`HARDWARE/PCR/TRUST_ANCHORS = NOT_SELECTED`).
   - Encaminha dados brutos de medição via `arkhe/attestation_bridge/` (`ARKHE-MOD-12`) ao verificador em espaço de usuário (`KDOC-07`), onde ocorrem a validação criptográfica, a validação semântica e a decisão de política (`KPRP-I07`).

---

## 5. Fronteira de Virtualização, Arquiteturas Secundárias e Trilha `seL4` (`D15` / `AK-PD-15`)

1. **Escopo `v0.1` (`ARKHE-OS / LINUX-KERNEL-SUBSTRATE`):** execução bare-metal ou VM de referência determinística (`QEMU`/`OVMF`/`swtpm` apenas para CI/verificação em laboratório, nunca para atestação de homologação de produção) sobre `x86-64` (`AOS-HW-REF-001`).
2. **Virtualização KVM / MicroVMs (`virt/`):** classificada como `DEFERRED` em `ARKHE-OS-KERNEL-UPSTREAM-MAPPING-MATRIX-v0.1` (`UMX-16`) e mantida `PENDING` em `D15` / `AK-PD-15`; qualquer adoção futura exigirá reemissão formal do modelo de ameaças (`KDOC-04`).
3. **Arquiteturas secundárias (`aarch64` / `riscv64`):** `ARM64` permanece demarcada como `EXTENSION_PENDING_SCHEMA_V0_2` (fora do enum fechado `v0.1` de `AOS-HW-001`), e `riscv64` permanece dependente de maturidade de IOMMU e raiz de confiança verificável (`D01`).
4. **Pesquisa futura `AOS-MICROKERNEL` (`seL4`):** estritamente fora do escopo `v0.1` (`UMX-34`, `DEFERRED`), sem impacto sobre Gates `G0–G11`.

---

## 6. Vínculos de Decisão e Rastreabilidade Normativa

Esta especificação **não resolve nem fecha prematuramente** nenhuma decisão pendente. Todas as decisões vinculadas permanecem `PENDING` em `docs/contracts/kernel-open-decisions-register-v0.1.json`:

| Âncora de Decisão | Tipo | Status Atual | Impacto Normativo sobre `KDOC-14` |
| --- | --- | --- | --- |
| `D01` | Decisão Aberta (Threat Model) | `PENDING` | Fixa a plataforma de hardware de referência mínima (`AOS-HW-REF-001`), arquiteturas de CPU, `TPM 2.0` e `IOMMU`. |
| `ADR-KSB-001` | ADR Pendente (Security Baseline) | `PENDING` | Formaliza os requisitos mínimos de plataforma `AOS-HW-REF-001` e evidências `KSB-EV-03` / `BIC-E01`. |
| `D02` | Decisão Aberta (Threat Model) | `PENDING` | Fixa a cadeia de boot confiável (`UEFI Secure Boot`, `Measured Boot`, UKI e política de lockdown). |
| `ADR-KSB-002` | ADR Pendente (Security Baseline) | `PENDING` | Formaliza a cadeia de confiança de boot e evidências `KSB-EV-04`, `KSB-EV-06`, `BIC-E02`, `BIC-E04`. |
| `D07` | Decisão Aberta (Threat Model) | `PENDING` | Fixa o isolamento de drivers críticos, política de dispositivos removíveis/USB e modelo de raiz de hardware (`dTPM` vs. `fTPM`). |
| `ADR-KSB-007` | ADR Pendente (Security Baseline) | `PENDING` | Formaliza a restrição de drivers/barramentos externos e evidência `KSB-EV-14`. |
| `D10` | Decisão Aberta (Threat Model) | `PENDING` | Fixa custódia de chaves privadas, trust anchors, trilha PQC (`FIPS 204`) e política de `IOMMU` estrito. |
| `ADR-KSB-010` | ADR Pendente (Security Baseline) | `PENDING` | Formaliza `IOMMU` estrito contra ataques DMA e proteção de chaves (`BIC-E03`, `KSB-EV-14`). |
| `D15` | Decisão Aberta (Threat Model) | `PENDING` | Fixa critérios de homologação independente (`KSB-EV-01..18`), fronteira de virtualização/microVMs e critérios pós-v0.1 para `seL4`. |
| `ADR-KSB-015` | ADR Pendente (Security Baseline) | `PENDING` | Formaliza o protocolo de evidências independentes (`KSB-EV-18`, `BIC-E15`) e desbloqueio de homologação. |
| `AK-PD-02` | Decisão de Plataforma (Unified Tree) | `PENDING` | Define arquiteturas de CPU alvo e proteções mínimas de hardware no Gate `G1`. |
| `AK-PD-03` | Decisão de Plataforma (Unified Tree) | `PENDING` | Define perfil de firmware (`UEFI Secure Boot`, boot medido) sem fixar fornecedor. |
| `AK-PD-04` | Decisão de Plataforma (Unified Tree) | `PENDING` | Seleciona modelo de raiz de confiança de hardware (`TPM`/`TEE`), mantendo `HARDWARE = NOT_SELECTED`. |
| `AK-PD-05` | Decisão de Plataforma (Unified Tree) | `PENDING` | Aloca mapa de índices PCR e *hash banks*, mantendo `PCR = NOT_SELECTED`. |
| `AK-PD-06` | Decisão de Plataforma (Unified Tree) | `PENDING` | Define hierarquia de chaves, trust anchors e transição PQC (`FIPS 204`), mantendo `TRUST_ANCHORS = NOT_SELECTED`. |
| `AK-PD-15` | Decisão de Plataforma (Unified Tree) | `PENDING` | Define fronteira de virtualização/microVMs (`DEFERRED` no `v0.1`) no Gate `G8`. |

---

## 7. Matriz de Testes Negativos Especificados (`KPRP-NT-01..KPRP-NT-10` — Todos `NOT_RUN`)

Todos os casos negativos abaixo permanecem estritamente **`NOT_RUN`** até autorização de implementação e construção do harness em `KDOC-16`:

| ID | Teste Negativo Obrigatório | Invariante | Ameaça | Resultado Esperado (*Fail-Closed*) | Estado |
| --- | --- | --- | --- | --- | --- |
| `KPRP-NT-01` | Inventário `AOS-HW-001` declara `CONFORMANT` com `UEFI Secure Boot` em modo `DISABLED` ou `AUDIT_ONLY` | `KPRP-I01`, `KPRP-I02` | `K-T01`, `K-T02` | Rejeição imediata *fail-closed* pelo schema e transição para `BOOT_BLOCKED` (`KSB-TC-001`). | `NOT_RUN` |
| `KPRP-NT-02` | Plataforma sem `TPM 2.0` (`present = false`) com `policy_on_absence = BLOCK_BOOT` tenta iniciar | `KPRP-I02`, `KPRP-I10` | `K-T03`, `K-T34` | Transição obrigatória para `BOOT_BLOCKED` com `blocking_reasons` não vazio (`AOS-FX-034`, `KSB-TC-003`). | `NOT_RUN` |
| `KPRP-NT-03` | `IOMMU` (`VT-d` / `AMD-Vi`) ausente, em modo *passthrough* ou com invalidação *lazy* de IOTLB | `KPRP-I03` | `K-T25`, `K-T26`, `K-T27` | Bloqueio *fail-closed* de conformidade; rejeição de DMA não autorizado (`AOS-FX-025`, `KSB-TC-017`, `KSB-TC-018`). | `NOT_RUN` |
| `KPRP-NT-04` | Volume de estado montado sem `LUKS2`/`dm-crypt` autenticado ou com `recovery_key_off_volume = false` | `KPRP-I04` | `K-T31`, `K-T32`, `K-T33` | Recusa de montagem em texto claro e bloqueio de estado `CONFORMANT` (`KSB-TC-021`, `KSB-TC-022`). | `NOT_RUN` |
| `KPRP-NT-05` | Conexão de dispositivo USB/Thunderbolt/PCIe externo não autorizado sob perfil de produção | `KPRP-I03`, `KPRP-I08` | `K-T25` | Dispositivo bloqueado *default-deny* sem acesso DMA à memória do kernel (`KSB-TC-017`). | `NOT_RUN` |
| `KPRP-NT-06` | Uso de `vTPM` em ambiente de laboratório tentando reivindicar homologação de produção `AOS-HW-REF-001` | `KPRP-I05`, `KPRP-I09` | `K-T03`, `K-T40` | Rejeição *fail-closed* da reivindicação de homologação (`D07`, `BIC-E01`). | `NOT_RUN` |
| `KPRP-NT-07` | Tentativa de embutir seleção de hardware comercial, índice PCR fixo ou chave de produção em `KDOC-14` | `KPRP-I05`, `KPRP-I06` | `K-T39`, `K-T40` | Falha na guarda consumidora por violação de `HARDWARE/PCR/TRUST_ANCHORS = NOT_SELECTED`. | `NOT_RUN` |
| `KPRP-NT-08` | Inventário `AOS-HW-001` com `compliance_status = DEGRADED` ou `BOOT_BLOCKED` e `blocking_reasons` vazio | `KPRP-I10` | `K-T34` | Rejeição *fail-closed* pelo schema `AOS-HW-001` (`AOS-I18`, `KSB-TC-023`). | `NOT_RUN` |
| `KPRP-NT-09` | Tentativa de declarar arquitetura `ARM64` ou `riscv64` como `CONFORMANT` no enum fechado `AOS-HW-REF-001` v0.1 | `KPRP-I01`, `KPRP-I09` | `K-T40` | Rejeição *fail-closed* por violação de escopo `x86_64` v0.1 (`LBI-I04`). | `NOT_RUN` |
| `KPRP-NT-10` | Mídia externa de recuperação sem assinatura criptográfica válida (`signature_verified = false`) | `KPRP-I01`, `KPRP-I10` | `K-T01`, `K-T35` | Rejeição imediata *fail-closed* sem entrada em modo privilegiado (`AOS-RECOVERY-001`). | `NOT_RUN` |

---

## 8. Verificação Consumidora *Fail-Closed*

Este documento normativo (`KDOC-14`) é validado automaticamente pela suíte consumidora em:

- `tests/test_kernel_open_decisions_register.py::test_kdoc_13_and_14_specified_draft_and_locks_fail_closed` (executada em `.github/workflows/contracts-guard.yml`)

A remoção deste arquivo, a adulteração de qualquer trava obrigatória (`IMPLEMENTATION = NOT_AUTHORIZED`, `PRODUCTION_CONFIG = NOT_GENERATED`, `BUILD = NOT_AUTHORIZED`, `TESTS = NOT_RUN`, `HOMOLOGATION = NOT_ESTABLISHED`, `FREEZE = NOT_AUTHORIZED`), a violação de `HARDWARE/PCR/TRUST_ANCHORS = NOT_SELECTED`, a omissão dos módulos demarcados (`arkhe/core/`, `arkhe/boot_measure/`, `ARKHE-MOD-01`, `ARKHE-MOD-09`), a omissão das âncoras de decisão (`D01`, `D02`, `D07`, `D10`, `D15`, `ADR-KSB-001`, `ADR-KSB-002`, `ADR-KSB-007`, `ADR-KSB-010`, `ADR-KSB-015`, `AK-PD-02`, `AK-PD-03`, `AK-PD-04`, `AK-PD-05`, `AK-PD-06`, `AK-PD-15`), a omissão do perfil `AOS-HW-REF-001` (`x86-64`, `UEFI`, `Secure Boot`, `TPM 2.0`, `IOMMU`, `VT-d`, `LUKS2`, `dm-crypt`) ou da fronteira `MT50apLf6HA`, ou a divergência de status em `docs/contracts/kernel-open-decisions-register-v0.1.json` e `docs/contracts/ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1.md` fazem o teste consumidor falhar imediatamente em modo *fail-closed*.
