# Contrato Normativo de Integridade de Boot do Arkhe-Linux — `ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1`

> **AVISO EPISTÊMICO E TRAVAS OBRIGATÓRIAS DE NÃO-AUTORIZAÇÃO (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1`
> - **Versão:** `v0.1.0`
> - **Estado Normativo Obrigatório:** `NORMATIVE_DRAFT`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Substrato Oficial (`§2.4`):** `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` (`seL4` permanece apenas referência de pesquisa futura em `AOS-MICROKERNEL`, fora do escopo `v0.1`)
> - **Schemas Consumidos em Modo *Read-Only*:**
>   - `docs/contracts/AOS-HW-001.schema.json` (perfil `AOS-HW-REF-001`)
>   - `docs/contracts/AOS-BOOT-001.schema.json` (vereditos e códigos de falha de boot)
>   - `docs/contracts/AOS-RECOVERY-001.schema.json` (estados e transições do OS e ciclo `R0–R8`)
> - **Referência de Unidade *Systemd* (*Read-Only*):** `packaging/arkhe-os/etc/systemd/system/arkhe-boot-verify.service` (`/usr/bin/arkhe-verify --boot-check`)
> - **Travas Obrigatórias Vigentes:**
>   - `KERNEL_BASELINE=NOT_FROZEN`
>   - `BOOT_CHAIN=NOT_IMPLEMENTED`
>   - `IMPLEMENTATION=NOT_AUTHORIZED`
>   - `FREEZE=NOT_AUTHORIZED`

---

## 1. Propósito, Escopo Estrito e Proibições Absolutas (*Fail-Closed*)

Este documento estabelece o contrato normativo **`ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1`** para a matriz de hardware, a base Linux inicial, a cadeia de boot verificada e medida por variante, a governança de chaves, a política anti-rollback e o ambiente mínimo de recuperação **`ARKHE-RECOVERY`** no repositório `rafael-arkhe/arkhe-os`.

Este contrato consome exclusivamente em modo *read-only* os contratos JSON Schema já publicados em `docs/contracts/AOS-HW-001.schema.json`, `docs/contracts/AOS-BOOT-001.schema.json` e `docs/contracts/AOS-RECOVERY-001.schema.json`, sem duplicar nem divergir de seus conjuntos fechados de enums.

### 1.1 Proibições Absolutas Vigentes

Enquanto este contrato permanecer em `NORMATIVE_DRAFT` com as travas abaixo ativas, aplicam-se de forma absoluta e *fail-closed* as seguintes proibições:

| Trava / Dimensão | Estado Obrigatório | Regra *Fail-Closed* |
| --- | --- | --- |
| **Baseline de Kernel** | `KERNEL_BASELINE=NOT_FROZEN` | **PROIBIDO** congelar versão exata de kernel, gerar `.config` ou abrir *fork* customizado de kernel nesta fase. |
| **Cadeia de Boot** | `BOOT_CHAIN=NOT_IMPLEMENTED` | **PROIBIDO** declarar cadeia de boot implementada, assinada ou homologada operacionalmente a partir deste contrato. |
| **Implementação** | `IMPLEMENTATION=NOT_AUTHORIZED` | **PROIBIDO** gerar ou comitar `.config`, imagem ISO (`.iso`), instalador ou kernel customizado nesta etapa. |
| **Congelamento (Freeze)** | `FREEZE=NOT_AUTHORIZED` | **PROIBIDO** congelar o contrato, a matriz de variantes ou a política de chaves antes do fechamento dos Bloqueios `#1`–`#4`. |

Proibições literais adicionais:
- **Sem `.config`** de kernel na raiz do repositório ou em `docs/contracts/`.
- **Sem ISO** (nenhuma imagem `.iso` ou gerador de imagem de produção autorizado).
- **Sem instalador** (nenhum instalador de sistema ou particionador autorizado nesta etapa).
- **Sem kernel customizado** (nenhum *fork* inicial ou patch de kernel fora da base oficial `Ubuntu 26.04 LTS`).

---

## 2. Matriz de Hardware, Base Linux e Bloqueios (`#1`–`#4`)

### 2.1 Matriz de Arquiteturas de Hardware (`AOS-HW-001.schema.json`)

O perfil inicial de referência está estritamente vinculado a `AOS-HW-REF-001` em `docs/contracts/AOS-HW-001.schema.json`:

<!-- BEGIN: ARKHE-LINUX-HARDWARE-MATRIX -->
| Arquitetura | Estágio no Escopo | Perfil `AOS-HW-001` | Requisitos Normativos |
| --- | --- | --- | --- |
| `x86_64` | **Inicial (v0.1)** | `AOS-HW-REF-001` | CPU `x86_64` com `virtualization_extensions` (VT-x/AMD-V), `nx_bit_enabled`, `logical_cores >= 1`; firmware `UEFI` com Secure Boot (`ENFORCING`, `AUDIT_ONLY`, `DISABLED`, `UNAVAILABLE`); `TPM_2_0` com bancos `SHA256`/`SHA384` e `policy_on_absence` em `{BLOCK_BOOT, EXPLICIT_DEGRADED}`; memória mínima `8192` MiB (8 GiB) e recomendada `16384` MiB (16 GiB); armazenamento `SSD` ou `NVME` com `trim_supported`, `smart_supported`, `luks2_capable` e `recovery_key_off_volume`; IOMMU (`INTEL_VTD`, `AMD_VI`, `NONE`) com `dma_remapping_enforced`; mídia externa de recuperação assinada (`external_signed_media_supported`, `signature_verified`). |
| `ARM64` | **Futuro** | `NOT_FROZEN` (fora de `AOS-HW-REF-001` v0.1) | Suporte planejado após homologação de `x86_64` e definição formal de perfil `AOS-HW-REF-*` equivalente com firmware seguro e raiz de confiança de hardware. |
| `RISC-V` | **Pesquisa** | `RESEARCH_ONLY` | Linha estritamente exploratória; sem promessa de suporte operacional ou homologação na série v0.1. |
<!-- END: ARKHE-LINUX-HARDWARE-MATRIX -->

Vereditos fechados de conformidade de hardware consumidos de `AOS-HW-001.schema.json` (`compliance_status`):
- `CONFORMANT`
- `DEGRADED`
- `BOOT_BLOCKED`

### 2.2 Base Linux Inicial (`Ubuntu 26.04 LTS`)

- **Distribuição base:** `Ubuntu 26.04 LTS`.
- **Política de kernel:** utilizar exclusivamente o **kernel suportado pela base** `Ubuntu 26.04 LTS` (sem *fork* inicial, sem kernel customizado e sem `.config` próprio).
- **Trava de baseline:** `KERNEL_BASELINE=NOT_FROZEN` permanece obrigatório até que os critérios de homologação e os bloqueios `#1`–`#4` sejam formalmente fechados.
- **Integração *systemd* (*read-only*):** a verificação de boot em espaço de usuário ancora-se conceitualmente na unidade `packaging/arkhe-os/etc/systemd/system/arkhe-boot-verify.service` (`ExecStart=/usr/bin/arkhe-verify --boot-check`, `Before=arkhe-boot-verify.target`, `ProtectSystem=strict`, `NoNewPrivileges=true`), mantendo `BOOT_CHAIN=NOT_IMPLEMENTED` até implementação verificada.

### 2.3 Registro Normativo de Bloqueios (`#1`–`#4`)

| Bloqueio | Escopo | Estado | Condição de Fechamento |
| --- | --- | --- | --- |
| `Bloqueio #1` | **Matriz de hardware e perfil `AOS-HW-REF-001`** | `BLOCKED` | Validação empírica das fixtures `AOS-FX-025`, `AOS-FX-027` e `AOS-FX-034` em hardware `x86_64` antes de qualquer expansão para `ARM64` (futuro) ou `RISC-V` (pesquisa). |
| `Bloqueio #2` | **Base Linux `Ubuntu 26.04 LTS` e política de kernel** | `BLOCKED` | Manter kernel suportado pela base sem *fork* inicial enquanto `KERNEL_BASELINE=NOT_FROZEN`; proibido gerar `.config`, ISO ou instalador. |
| `Bloqueio #3` | **Congelamento de baseline e homologação de plataforma** | `BLOCKED` | `FREEZE=NOT_AUTHORIZED` e `IMPLEMENTATION=NOT_AUTHORIZED` até evidência reproduzível e fechamento dos gates `G1–G2`. |
| `Bloqueio #4` | **Cadeia de boot, chaves e política anti-rollback** | `BLOCKED` | `BOOT_CHAIN=NOT_IMPLEMENTED` até cerimônia de chaves, verificação ponta a ponta das 5 variantes, testes de rollback e conformidade com `AOS-BOOT-001.schema.json`. |

---

## 3. Invariantes Normativos (`AL-I01..AL-I12`)

| ID | Invariante | Regra Verificável (*Fail-Closed*) |
| --- | --- | --- |
| `AL-I01` | **Cadeia de boot verificada e *fail-closed*** | Toda inicialização sob `AOS-BOOT-001` parte de `BOOT_VALIDATING` e nunca converte falha de UEFI Secure Boot, assinatura de bootloader/kernel, integridade de initramfs/rootfs ou TPM obrigatório em inicialização normal silenciosa; falhas obrigatórias impõem `BOOT_BLOCKED`. |
| `AL-I02` | **Separação entre Verified Boot, Measured Boot e Criptografia** | Conforme `AOS-BOOT-001.schema.json`, `storage_encryption.proves_boot_integrity` é estritamente `false`; LUKS2/dm-crypt protege confidencialidade em repouso e jamais substitui Verified Boot ou Measured Boot. |
| `AL-I03` | **Aderência fechada ao perfil `AOS-HW-REF-001`** | A arquitetura inicial é `x86_64` conforme `AOS-HW-001.schema.json`; `ARM64` é futuro e `RISC-V` é pesquisa, sem promoção implícita de arquitetura fora de escopo. |
| `AL-I04` | **Base `Ubuntu 26.04 LTS` sem *fork* inicial** | O kernel permanece o suportado pela base `Ubuntu 26.04 LTS` com `KERNEL_BASELINE=NOT_FROZEN`, sem `.config`, sem ISO, sem instalador e sem kernel customizado. |
| `AL-I05` | **Cobertura fechada das 5 variantes** | Toda variante oficial (`DESKTOP`, `SERVER`, `WSL`, `EDGE`, `ARKHE-RECOVERY`) possui requisitos explícitos de verificação de boot e vereditos permitidos em `AOS-BOOT-001`. |
| `AL-I06` | **Explicitude obrigatória de códigos de falha** | Sempre que `verdict != BOOT_VERIFIED`, `failure_codes` em `AOS-BOOT-001` deve ser não vazio e restrito aos 10 códigos canônicos do schema. |
| `AL-I07` | **Política explícita de ausência de TPM** | Ausência de `TPM_2_0` nunca degrada silenciosamente: aplica `BLOCK_BOOT` (`BOOT_BLOCKED`) ou `EXPLICIT_DEGRADED` (`DEGRADED` / `BOOT_DEGRADED`) com registro obrigatório de motivo. |
| `AL-I08` | **Transições restritas à matriz `AOS-RECOVERY-001`** | Nenhum estado operacional pode violar a matriz fechada de 15 estados `OsState` e arestas permitidas de `AOS-RECOVERY-001.schema.json`. |
| `AL-I09` | **Proibição absoluta de *retry* cego em recuperação** | O ambiente de recuperação preserva `blind_retry_attempted = false` e exige os critérios `C1–C11` para `COMPLETED` e `F1–F7` para `FAILED`. |
| `AL-I10` | **Recuperação independente de `P8 AGI.go`** | `ARKHE-RECOVERY` é definido como ambiente mínimo estritamente independente de `P8 AGI.go` (`AGI.go`); a indisponibilidade, falha ou quarentena de `P8 AGI.go` jamais impede o boot, a autenticação ou a execução determinística de `ARKHE-RECOVERY`. |
| `AL-I11` | **Custódia separada de chave de recuperação** | A chave de recuperação de volume permanece fora do volume protegido (`recovery_key_off_volume = true`) e a mídia externa de recuperação exige assinatura criptográfica verificada (`signature_verified`). |
| `AL-I12` | **Anti-rollback monotônico e governança de chaves** | Toda rotação de chaves e atualização de componentes de boot exige âncora monotônica anti-rollback (`dbx`/SBAT/contador TPM NV) e revogação auditável; qualquer tentativa de downgrade ou chave revogada resulta em `BOOT_BLOCKED`. |

---

## 4. Cadeia de Boot, Chaves e Anti-Rollback (Bloqueio `#4`, `AL-I01`, `AL-I12`)

### 4.1 Requisitos de Verificação de Boot por Variante (5 Variantes Obrigatórias)

<!-- BEGIN: ARKHE-LINUX-VARIANT-BOOT-MATRIX -->
| Variante | Perfil de Hardware / Ambiente | Verified Boot & Assinaturas | Measured Boot & TPM 2.0 | Chaves & Anti-Rollback (`AL-I12`) | Vereditos `AOS-BOOT-001` Permitidos |
| --- | --- | --- | --- | --- | --- |
| `DESKTOP` | `x86_64` (`AOS-HW-REF-001`, UEFI) | UEFI Secure Boot `ENFORCING`, bootloader, kernel, política de módulos, initramfs e rootfs verificados; falha impõe `BOOT_BLOCKED`. | `TPM_2_0` obrigatório por padrão (`SHA256`/`SHA384`); divergência de PCR gera `BOOT_BLOCKED` ou `BOOT_DEGRADED` explícito conforme política. | Chaves PK/KEK/db/dbx + SBAT e contador anti-rollback monotônico; downgrade bloqueado (`BOOT_BLOCKED`). | `BOOT_VERIFIED`, `BOOT_BLOCKED`, `BOOT_DEGRADED`, `RECOVERY_LIMITED` |
| `SERVER` | `x86_64` (`AOS-HW-REF-001`, UEFI + IOMMU estrito) | UEFI Secure Boot `ENFORCING` obrigatório, validação estrita de bootloader, kernel, módulos, initramfs, rootfs e drivers críticos sem bypass. | `TPM_2_0` obrigatório (`BLOCK_BOOT` na ausência); `attestation_status = VERIFIED` exigido para `BOOT_VERIFIED`. | Rotação dupla (staging/ativa) com revogação imediata via `dbx`/SBAT e política anti-rollback estrita sem exceção. | `BOOT_VERIFIED`, `BOOT_BLOCKED`, `RECOVERY_LIMITED` |
| `WSL` | Subsistema `x86_64` hospedado em Windows/WSL2 (sem controle direto de UEFI/TPM bare-metal) | Kernel e camadas de inicialização delegados ao host WSL2; verificação de integridade de userspace/contrato explícita sem alegar Secure Boot bare-metal. | `TPM_2_0` bare-metal indisponível (`UNAVAILABLE` ou `SKIPPED_BY_POLICY` explícito); nunca promove silenciosamente para `BOOT_VERIFIED` bare-metal. | Validação de versões mínimas de política e artefatos assinados em userspace; downgrade de política bloqueado (`BOOT_BLOCKED`). | `BOOT_BLOCKED`, `BOOT_DEGRADED`, `RECOVERY_LIMITED` |
| `EDGE` | `x86_64` embarcado/borda (`AOS-HW-REF-001`; `ARM64` futuro) | UEFI Secure Boot `ENFORCING`, rootfs somente-leitura íntegro, initramfs e política de módulos estritos; sem console interativo não autenticado. | `TPM_2_0` obrigatório com medição de PCRs e `BLOCK_BOOT` em caso de ausência ou violação de integridade. | Atualização atômica A/B com contador anti-rollback monotônico em TPM NV e revogação offline via `dbx`/SBAT. | `BOOT_VERIFIED`, `BOOT_BLOCKED`, `RECOVERY_LIMITED` |
| `ARKHE-RECOVERY` | Ambiente mínimo de recuperação (mídia externa assinada ou partição isolada, `AL-I10`) | Mídia/imagem de recuperação obrigatoriamente assinada (`signature_verified`); falha de assinatura impõe `BOOT_BLOCKED`; zero dependência de `P8 AGI.go`. | Medição em `TPM_2_0` quando presente; ausência de TPM em emergência exige marcação explícita `UNAVAILABLE` e veredito `RECOVERY_LIMITED` (nunca `BOOT_VERIFIED`). | Chave de recuperação isolada (`recovery_key_off_volume = true`), sujeita a revogação e piso mínimo anti-rollback; proibido aceitar mídia revogada. | `BOOT_BLOCKED`, `RECOVERY_LIMITED` |
<!-- END: ARKHE-LINUX-VARIANT-BOOT-MATRIX -->

### 4.2 Gerenciamento, Custódia e Rotação de Chaves (`AL-I12`)

1. **Hierarquia de Chaves:** separação normativa entre chaves de plataforma/firmware (`PK`, `KEK`, `db`, `dbx`), chaves de assinatura de artefatos de boot (bootloader, kernel suportado pela base, initramfs, política de módulos) e chave dedicada de mídia de recuperação (`ARKHE-RECOVERY`).
2. **Custódia Offline e Separação de Funções:** chaves raiz de assinatura devem residir fora do volume do sistema operacional (`recovery_key_off_volume = true` para chaves de recuperação) e nunca ser embutidas em código-fonte ou imagens públicas.
3. **Rotação Controlada sem Quebra Silenciosa:** a rotação segue janela de dupla confiança controlada (*dual-signing* ou pré-aprovisionamento de nova chave confiável) seguida de revogação explícita da chave anterior em `dbx` após confirmação de transição.
4. **Revogação Imediata em Comprometimento:** comprometimento de chave de bootloader, kernel ou mídia de recuperação exige inclusão em lista de revogação (`dbx` / SBAT) e transição *fail-closed* para `BOOT_BLOCKED` em qualquer tentativa de boot com artefato assinado pela chave revogada.
5. **Estado Epistêmico Atual:** nenhuma chave de produção foi gerada nesta etapa (`BOOT_CHAIN=NOT_IMPLEMENTED`, `IMPLEMENTATION=NOT_AUTHORIZED`).

### 4.3 Política Anti-Rollback (`AL-I12`)

1. **Monotonicidade Obrigatória:** cada política de boot (`policy_version`), bootloader e imagem de recuperação deve carregar nível de segurança monotônico verificado contra âncora persistente (contador monotônico TPM NV, `dbx` e metadados SBAT).
2. **Bloqueio de Downgrade:** qualquer tentativa de inicializar versão inferior ao piso monotônico aprovado (ou com âncora monotônica divergente) é rejeitada em modo *fail-closed* com veredito `BOOT_BLOCKED`.
3. **Exceção de Recuperação Controlada:** `ARKHE-RECOVERY` não autoriza downgrade silencioso do sistema operacional; qualquer restauração exige registro auditável sob `AOS-RECOVERY-001` e aprovação explícita quando aplicável.

### 4.4 Vereditos *Fail-Closed* e Vínculo Exato com `AOS-BOOT-001.schema.json`

Todos os vereditos e estados abaixo são consumidos exatamente de `docs/contracts/AOS-BOOT-001.schema.json` (sem renomeação ou extensão ad hoc):

- **Estado de origem (`from_os_state`):** `BOOT_VALIDATING`.
- **Vereditos (`verdict`):**
  - `BOOT_VERIFIED` → `target_os_state = KERNEL_INITIALIZING` (exige `uefi_secure_boot_enforcing = true`, `bootloader_signature_valid = true`, `kernel_signature_valid = true`, `module_policy_enforced = true`, `initramfs_integrity_valid = true`, `root_filesystem_integrity_valid = true`, `critical_driver_init_ok = true`, `measurements_match_expected = true`, `attestation_status = VERIFIED` e `failure_codes = []`).
  - `BOOT_BLOCKED` → `target_os_state = BOOT_BLOCKED` (exige `failure_codes` não vazio; terminal sem transição automática).
  - `BOOT_DEGRADED` → `target_os_state = DEGRADED` (exige `failure_codes` não vazio; nunca silencioso).
  - `RECOVERY_LIMITED` → `target_os_state = RECOVERY` (exige `failure_codes` não vazio; entrada controlada em `ARKHE-RECOVERY`).
- **Estados alvo (`target_os_state`):** `KERNEL_INITIALIZING`, `BOOT_BLOCKED`, `RECOVERY`, `DEGRADED`.
- **Estados de atestação (`measured_boot.attestation_status`):** `VERIFIED`, `DIVERGENT`, `UNAVAILABLE`, `SKIPPED_BY_POLICY`.
- **Códigos de falha fechados (`failure_codes`):**
  - `SECURE_BOOT_DISABLED`
  - `BOOTLOADER_SIGNATURE_INVALID`
  - `KERNEL_SIGNATURE_INVALID`
  - `MODULE_POLICY_VIOLATION`
  - `INITRAMFS_INTEGRITY_FAILED`
  - `ROOTFS_INTEGRITY_FAILED`
  - `CRITICAL_DRIVER_FAILED`
  - `TPM_MISSING_REQUIRED`
  - `TPM_MEASUREMENT_DIVERGENT`
  - `VOLUME_UNLOCK_FAILED`
- **Invariante de Criptografia de Armazenamento:** `storage_encryption.proves_boot_integrity = false` (`LUKS2`/`dm-crypt` protege confidencialidade em repouso e jamais prova integridade da cadeia de boot).

---

## 5. Recuperação Independente da AGI — `ARKHE-RECOVERY` (`AL-I10`)

<!-- BEGIN: ARKHE-RECOVERY-INDEPENDENCE -->
### 5.1 Definição Normativa e Independência Absoluta de `P8 AGI.go` (`AL-I10`)

`ARKHE-RECOVERY` é o ambiente mínimo de recuperação do Arkhe-Linux projetado para operar de forma **estritamente independente de `P8 AGI.go`** (`AGI.go`):

1. **Zero Dependência de Runtime de `P8 AGI.go`:** `ARKHE-RECOVERY` **não depende** de `P8 AGI.go`, de binários, bibliotecas, daemons, agentes cognitivos, APIs de inferência ou decisões produzidas por `AGI.go` para inicializar, verificar mídia assinada, inspecionar WAL/ledger ou conduzir a reconciliação.
2. **Isolamento de Falha e Quarentena:** mesmo que `P8 AGI.go` esteja corrompido, indisponível, revogado ou em estado `CONTAINMENT`, `ARKHE-RECOVERY` deve permanecer inicializável e funcional em modo determinístico local.
3. **Superfície Mínima Verificável:** `ARKHE-RECOVERY` contém apenas o kernel suportado pela base (ou mídia externa assinada verificada), ferramentas determinísticas de verificação de integridade, desbloqueio controlado de volume (`recovery_key_off_volume`) e o fluxo de reconciliação `AOS-RECOVERY-001`.
4. **Proibição de Decisão Autônoma Não Auditada:** nenhuma ação em `ARKHE-RECOVERY` pode delegar autoridade a `P8 AGI.go` nem executar *retry* cego (`blind_retry_attempted = false`).
<!-- END: ARKHE-RECOVERY-INDEPENDENCE -->

### 5.2 Alinhamento com a Máquina de Estados de `AOS-RECOVERY-001.schema.json`

`ARKHE-RECOVERY` opera estritamente dentro do conjunto fechado dos 15 estados `OsState` definidos em `docs/contracts/AOS-RECOVERY-001.schema.json`:

`POWERED_OFF`, `FIRMWARE_INITIALIZING`, `BOOT_VALIDATING`, `BOOT_BLOCKED`, `KERNEL_INITIALIZING`, `INITRAMFS_ACTIVE`, `ROOT_VALIDATING`, `TRUST_INITIALIZING`, `SYSTEM_STARTING`, `OPERATIONAL`, `DEGRADED`, `CONTAINMENT`, `RECOVERY`, `SHUTTING_DOWN`, `HALTED`.

Regras normativas de transição alinhadas a `x-os-transition-matrix` de `AOS-RECOVERY-001.schema.json`:

| Origem (`from_state`) | Destinos Permitidos (`to_state`) | Regra Normativa |
| --- | --- | --- |
| `BOOT_VALIDATING` | `KERNEL_INITIALIZING`, `BOOT_BLOCKED` | Transição direta de validação de boot conforme `AOS-BOOT-001` e `AOS-RECOVERY-001`. |
| `BOOT_BLOCKED` | *(nenhum — terminal)* | Estado bloqueado sem saída automática; exige intervenção física/mídia externa assinada controlada. |
| `ROOT_VALIDATING` | `TRUST_INITIALIZING`, `RECOVERY` | Falha na validação de rootfs redireciona para `RECOVERY` (`ARKHE-RECOVERY`). |
| `DEGRADED` | `RECOVERY` | Escalação controlada de estado degradado para `RECOVERY`. |
| `CONTAINMENT` | `RECOVERY` | Saída de contenção exclusivamente via `RECOVERY`. |
| `RECOVERY` | `OPERATIONAL`, `HALTED` | Saída para `OPERATIONAL` exige `safe_recovery_proven = true`, `ledger_verified = true`, `mandatory_checks_passed = true` e `recovery_report_ref` presente; na ausência de prova, transição obrigatória para `HALTED`. |
| `HALTED` | *(nenhum — terminal)* | Estado terminal *fail-closed* após encerramento ou falha irrecuperável. |

Estados válidos de origem para `RecoveryRequest.source_os_state`: `ROOT_VALIDATING`, `DEGRADED`, `CONTAINMENT`, `RECOVERY`.
Estados recomendados válidos em `RecoveryReport.recommended_os_state`: `OPERATIONAL`, `HALTED`.

### 5.3 Estágios Determinísticos de Reconciliação (`R0–R8`)

Durante a operação em `RECOVERY`, `ARKHE-RECOVERY` respeita os 9 estágios determinísticos definidos em `AOS-RECOVERY-001.schema.json` (`RecoveryStage`), sem dependência de `P8 AGI.go`:
1. `R0_FREEZE_DISPATCH`
2. `R1_VALIDATE_LEDGER_CHECKPOINT`
3. `R2_REBUILD_PROJECTION`
4. `R3_ENUMERATE_PENDING`
5. `R4_QUERY_RECEIVER`
6. `R5_EVALUATE_PROFILE`
7. `R6_DECIDE_RECONCILIATION`
8. `R7_RECORD_EVENTS`
9. `R8_RELEASE_OR_HALT`

---

## 6. Rastreabilidade e Critério de Teste Consumidor (*Fail-Closed*)

A integridade normativa deste contrato é protegida pelo teste consumidor *fail-closed* `tests/test_arkhe_linux_boot_integrity_contract.py`, que carrega `docs/contracts/AOS-HW-001.schema.json`, `docs/contracts/AOS-BOOT-001.schema.json` e `docs/contracts/AOS-RECOVERY-001.schema.json` em modo *read-only* e falha imediatamente caso:
1. Este contrato ou qualquer um dos 3 schemas `AOS-*-001.schema.json` seja removido.
2. Ocorra divergência entre os enums dos schemas e os valores declarados neste contrato.
3. Qualquer uma das 5 variantes (`DESKTOP`, `SERVER`, `WSL`, `EDGE`, `ARKHE-RECOVERY`) seja omitida.
4. Seja introduzida dependência de `AGI.go` / `P8 AGI.go` em `ARKHE-RECOVERY` ou removida a cláusula `AL-I10`.
5. Qualquer trava obrigatória (`KERNEL_BASELINE=NOT_FROZEN`, `BOOT_CHAIN=NOT_IMPLEMENTED`, `IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED`) seja removida ou adulterada, ou qualquer artefato proibido (`.config`, `.iso`, instalador ou kernel customizado) seja introduzido.
