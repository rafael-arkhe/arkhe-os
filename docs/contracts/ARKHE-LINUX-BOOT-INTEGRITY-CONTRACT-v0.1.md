# Contrato Normativo de Integridade de Boot do ARKHE-LINUX — `ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1`

> **AVISO EPISTÊMICO E TRAVAS OBRIGATÓRIAS DE NÃO-AUTORIZAÇÃO (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1`
> - **Matriz Estruturada Associada:** `docs/contracts/arkhe-linux-hardware-boot-matrix-v0.1.json`
> - **Versão:** `v0.1.0 · Normative Draft`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Substrato Oficial (`§2.4`):** `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` (`seL4` permanece apenas referência de pesquisa futura em `AOS-MICROKERNEL`, fora do escopo `v0.1`)
> - **Estado Normativo Obrigatório:** `SPECIFIED_DRAFT` (`NORMATIVE_DRAFT`)
> - **Política de Consumo de Schemas Canônicos:** `READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS` (`docs/contracts/AOS-HW-001.schema.json`, `docs/contracts/AOS-BOOT-001.schema.json`, `docs/contracts/AOS-RECOVERY-001.schema.json`)
> - **Referência de Unidade *Systemd* (*Read-Only*):** `packaging/arkhe-os/etc/systemd/system/arkhe-boot-verify.service` (`/usr/bin/arkhe-verify --boot-check`)
> - **Travas Obrigatórias Vigentes:**
>   - `KERNEL_BASELINE=NOT_FROZEN`
>   - `BOOT_CHAIN=NOT_IMPLEMENTED`
>   - `IMPLEMENTATION=NOT_AUTHORIZED`
>   - `FREEZE=NOT_AUTHORIZED`
>   - `PRODUCTION_CONFIG=NOT_GENERATED`
>   - `TESTS=NOT_RUN`
>   - `HOMOLOGATION=NOT_ESTABLISHED`
>   - `KEY_CEREMONY=NOT_EXECUTED`
>   - `TRUST_ANCHORS=NOT_SELECTED`

---

## 1. Propósito, Escopo, Travas Epistêmicas e Proibições Absolutas (*Fail-Closed*)

Este documento estabelece o contrato normativo **`ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1`** para as variantes de distribuição, implantação e operação do **`ARKHE-LINUX`** executadas sobre o substrato oficial **`ARKHE-OS / LINUX-KERNEL-SUBSTRATE`**. Seu escopo cobre:

1. A matriz estruturada das **5 variantes de implantação** (`ARKHE-LINUX-CORE`, `ARKHE-LINUX-WORKSTATION`, `ARKHE-LINUX-SERVER`, `ARKHE-LINUX-EDGE` e `ARKHE-LINUX-CLOUD`) em `docs/contracts/arkhe-linux-hardware-boot-matrix-v0.1.json`, bem como a matriz operacional das **5 variantes de boot** (`DESKTOP`, `SERVER`, `WSL`, `EDGE`, `ARKHE-RECOVERY`).
2. Os requisitos normativos de arquitetura de hardware e firmware para **`x86_64`** (inicial, vinculado diretamente ao perfil `AOS-HW-REF-001` em `AOS-HW-001.schema.json`), **`ARM64`** (`aarch64`, futuro / `EXTENSION_PENDING_SCHEMA_V0_2` sem mutação de `AOS-HW-001.schema.json`) e **`RISC-V`** (pesquisa), sobre a base inicial **`Ubuntu 26.04 LTS`** com kernel suportado pela base (sem *fork* inicial).
3. A separação estrita entre **Verified Boot**, **Measured Boot** e **criptografia de disco (`LUKS2`/`dm-crypt`)**, preservando a invariante `storage_encryption.proves_boot_integrity = false`.
4. A **hierarquia de chaves**, política de custódia, revogação (`dbx` / SBAT) e transição pós-quântica (`FIPS 204` / ML-DSA) com cerimônia ainda não executada (`KEY_CEREMONY=NOT_EXECUTED`, `TRUST_ANCHORS=NOT_SELECTED`).
5. A política de **anti-rollback monotônico** (`SVN` — *Security Version Number*, `AL-I12`) com recusa *fail-closed* (`BOOT_BLOCKED`) diante de qualquer tentativa de downgrade ou contador ilegível.
6. O contrato do modo de recuperação assinado **`ARKHE-RECOVERY`**, estritamente independente de **`P8 AGI.go`** (`AL-I10`), e sua paridade fechada com **`AOS-RECOVERY-001.schema.json`**.
7. O vínculo somente leitura com a unidade systemd empacotada em `packaging/arkhe-os/etc/systemd/system/arkhe-boot-verify.service`.

### 1.1 Travas Obrigatórias Vigentes e Proibições Absolutas (`FAIL-CLOSED`)

Enquanto os bloqueios `Bloqueio #1`–`Bloqueio #4` e `LBI-B01..LBI-B08` não forem encerrados com evidência reproduzível (Gates `G0–G2` e `AOS-I20`), vigoram de forma absoluta:

| Trava / Dimensão | Estado Obrigatório | Regra *Fail-Closed* |
| --- | --- | --- |
| **Baseline de kernel** | `KERNEL_BASELINE=NOT_FROZEN` | A série LTS, opções Kconfig e perfil de kernel Linux não estão congelados; proibido gerar `.config` ou abrir *fork* customizado de kernel nesta fase. |
| **Cadeia de boot executável** | `BOOT_CHAIN=NOT_IMPLEMENTED` | Nenhuma cadeia de boot assinada em produção está implementada; `arkhe-boot-verify.service` é apenas gancho de empacotamento em espaço de usuário. |
| **Implementação** | `IMPLEMENTATION=NOT_AUTHORIZED` | Proibido implementar código de bootloader, módulos de kernel, `.config` de produção, imagem `.iso`, instalador ou cerimônia de chaves a partir deste rascunho. |
| **Congelamento (Freeze)** | `FREEZE=NOT_AUTHORIZED` | Proibido congelar este contrato ou promover para `VERIFIED_IN_SCOPE` apenas por documentação ou schema (`AOS-I20`). |
| **Configuração `.config`** | `PRODUCTION_CONFIG=NOT_GENERATED` | Proibido gerar ou comitar `.config` de kernel de produção nesta etapa. |
| **Testes operacionais de boot** | `TESTS=NOT_RUN` | Testes de contrato validam apenas consistência documental/schema; nenhum boot operacional em hardware foi homologado. |
| **Homologação** | `HOMOLOGATION=NOT_ESTABLISHED` | Permanece subordinada aos Gates `G1–G2`, `G11–G12` e fixtures `AOS-FX-025`, `AOS-FX-027`, `AOS-FX-031..034`. |

Proibições literais adicionais:
- **Sem `.config`** de kernel na raiz do repositório ou em `docs/contracts/`.
- **Sem ISO** (nenhuma imagem `.iso` ou gerador de imagem de produção autorizado).
- **Sem instalador** (nenhum instalador de sistema ou particionador autorizado nesta etapa).
- **Sem kernel customizado** (nenhum *fork* inicial ou patch de kernel fora da base oficial `Ubuntu 26.04 LTS`).

### 1.2 Regra Terminológica e Consumo *Read-Only* (`§2.4` e `AOS-I20`)

- O substrato oficial `v0.1` é obrigatoriamente denominado **`ARKHE-OS / LINUX-KERNEL-SUBSTRATE`**.
- É estritamente vedado atribuir status operacional à cadeia de boot, fabricar digests ou alterar os schemas canônicos `docs/contracts/AOS-HW-001.schema.json`, `docs/contracts/AOS-BOOT-001.schema.json` e `docs/contracts/AOS-RECOVERY-001.schema.json`, que são consumidos exclusivamente em modo **somente leitura**.

---

## 2. Variantes do `ARKHE-LINUX`, Matriz de Hardware e Base Linux (`Bloqueios #1–#4`)

### 2.1 As 5 Variantes de Implantação (`arkhe-linux-hardware-boot-matrix-v0.1.json`)

As 5 variantes canônicas abaixo compartilham o mesmo núcleo normativo de verificação de boot (*fail-closed*), diferenciando-se por arquitetura primária, perfil de hardware mínimo, política de TPM, requisitos de IOMMU/SMMU e perfil operacional de recuperação. A representação legível por máquina reside em `docs/contracts/arkhe-linux-hardware-boot-matrix-v0.1.json`.

<!-- BEGIN: ARKHE-LINUX-VARIANTS-MATRIX -->
| Variante (`variant_id`) | Perfil de Implantação | Arquitetura Primária / Suportada | Perfil `AOS-HW-001` | RAM Mín. / Rec. (MiB) | Secure Boot | TPM 2.0 / Política em Ausência | IOMMU / SMMU | LUKS2 (`proves_boot_integrity`) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `ARKHE-LINUX-CORE` | Base minimalista *headless* de referência | `x86_64` (primária), `ARM64` (extensão `v0.2`) | `AOS-HW-REF-001` (`DIRECT_SCHEMA_MATCH`) | `8192` / `16384` | `ENFORCING` | Obrigatório / `BLOCK_BOOT` | Obrigatório (`INTEL_VTD` / `AMD_VI` / `ARM_SMMU`) | Obrigatório (`false`) |
| `ARKHE-LINUX-WORKSTATION` | Estação de trabalho desktop isolada | `x86_64` (primária), `ARM64` (extensão `v0.2`) | `AOS-HW-REF-001` (`DIRECT_SCHEMA_MATCH`) | `16384` / `32768` | `ENFORCING` | Obrigatório / `BLOCK_BOOT` | Obrigatório (`INTEL_VTD` / `AMD_VI` / `ARM_SMMU`) | Obrigatório (`false`) |
| `ARKHE-LINUX-SERVER` | Servidor bare-metal / datacenter auditado | `x86_64` (primária), `ARM64` (extensão `v0.2`) | `AOS-HW-REF-001` (`DIRECT_SCHEMA_MATCH`) | `16384` / `65536` | `ENFORCING` | Obrigatório / `BLOCK_BOOT` | Obrigatório (`INTEL_VTD` / `AMD_VI` / `ARM_SMMU`) | Obrigatório (`false`) |
| `ARKHE-LINUX-EDGE` | Nó edge, industrial e robótica embarcada | `ARM64` (primária, extensão `v0.2`), `x86_64` (secundária `AOS-HW-REF-001`) | `AOS-HW-REF-001` em `x86_64` / `EXTENSION_PENDING_SCHEMA_V0_2` em `ARM64` | `8192` / `16384` | `ENFORCING` | Obrigatório / `BLOCK_BOOT` (ou `EXPLICIT_DEGRADED` apenas sob política assinada) | Obrigatório (`ARM_SMMU` / `INTEL_VTD` / `AMD_VI`) | Obrigatório (`false`) |
| `ARKHE-LINUX-CLOUD` | Instância cloud / VM / microVM confidencial | `x86_64` (primária), `ARM64` (extensão `v0.2`) | `AOS-HW-REF-001` (`DIRECT_SCHEMA_MATCH` com vTPM 2.0 atestado) | `8192` / `16384` | `ENFORCING` | Obrigatório (vTPM 2.0 atestado) / `BLOCK_BOOT` | Obrigatório (virtual/pass-through) | Obrigatório (`false`) |
<!-- END: ARKHE-LINUX-VARIANTS-MATRIX -->

> **Regra de Consistência com `AOS-HW-001.schema.json`:** todas as 5 variantes respeitam ou superam o piso normativo de memória física (`total_mib >= 8192`, `recommended_mib >= 16384`), exigem `recovery_key_off_volume = true`, `trim_supported = true`, `smart_supported = true` (ou equivalente paravirtualizado auditado em `ARKHE-LINUX-CLOUD`) e jamais permitem `compliance_status = CONFORMANT` com `blocking_reasons` não vazio ou com Secure Boot fora de `ENFORCING`.

### 2.2 Requisitos de Verificação de Boot por Variante Operacional (`DESKTOP`, `SERVER`, `WSL`, `EDGE`, `ARKHE-RECOVERY`)

<!-- BEGIN: ARKHE-LINUX-VARIANT-BOOT-MATRIX -->
| Variante | Perfil de Hardware / Ambiente | Verified Boot & Assinaturas | Measured Boot & TPM 2.0 | Chaves & Anti-Rollback (`AL-I12`) | Vereditos `AOS-BOOT-001` Permitidos |
| --- | --- | --- | --- | --- | --- |
| `DESKTOP` | `x86_64` (`AOS-HW-REF-001`, UEFI — `ARKHE-LINUX-WORKSTATION`) | UEFI Secure Boot `ENFORCING`, bootloader, kernel, política de módulos, initramfs e rootfs verificados; falha impõe `BOOT_BLOCKED`. | `TPM_2_0` obrigatório por padrão (`SHA256`/`SHA384`); divergência de PCR gera `BOOT_BLOCKED` ou `BOOT_DEGRADED` explícito conforme política. | Chaves PK/KEK/db/dbx + SBAT e contador anti-rollback monotônico (`SVN`); downgrade bloqueado (`BOOT_BLOCKED`). | `BOOT_VERIFIED`, `BOOT_BLOCKED`, `BOOT_DEGRADED`, `RECOVERY_LIMITED` |
| `SERVER` | `x86_64` (`AOS-HW-REF-001`, UEFI + IOMMU estrito — `ARKHE-LINUX-SERVER` / `ARKHE-LINUX-CORE` / `ARKHE-LINUX-CLOUD`) | UEFI Secure Boot `ENFORCING` obrigatório, validação estrita de bootloader, kernel, módulos, initramfs, rootfs e drivers críticos sem bypass. | `TPM_2_0` obrigatório (`BLOCK_BOOT` na ausência); `attestation_status = VERIFIED` exigido para `BOOT_VERIFIED`. | Rotação dupla (staging/ativa) com revogação imediata via `dbx`/SBAT e política anti-rollback estrita sem exceção. | `BOOT_VERIFIED`, `BOOT_BLOCKED`, `RECOVERY_LIMITED` |
| `WSL` | Subsistema `x86_64` hospedado em Windows/WSL2 (sem controle direto de UEFI/TPM bare-metal) | Kernel e camadas de inicialização delegados ao host WSL2; verificação de integridade de userspace/contrato explícita sem alegar Secure Boot bare-metal. | `TPM_2_0` bare-metal indisponível (`UNAVAILABLE` ou `SKIPPED_BY_POLICY` explícito); nunca promove silenciosamente para `BOOT_VERIFIED` bare-metal. | Validação de versões mínimas de política e artefatos assinados em userspace; downgrade de política bloqueado (`BOOT_BLOCKED`). | `BOOT_BLOCKED`, `BOOT_DEGRADED`, `RECOVERY_LIMITED` |
| `EDGE` | `x86_64` embarcado/borda (`AOS-HW-REF-001`; `ARM64` futuro — `ARKHE-LINUX-EDGE`) | UEFI Secure Boot `ENFORCING`, rootfs somente-leitura íntegro, initramfs e política de módulos estritos; sem console interativo não autenticado. | `TPM_2_0` obrigatório com medição de PCRs e `BLOCK_BOOT` em caso de ausência ou violação de integridade. | Atualização atômica A/B com contador anti-rollback monotônico em TPM NV e revogação offline via `dbx`/SBAT. | `BOOT_VERIFIED`, `BOOT_BLOCKED`, `RECOVERY_LIMITED` |
| `ARKHE-RECOVERY` | Ambiente mínimo de recuperação (mídia externa assinada ou partição isolada, `AL-I10`) | Mídia/imagem de recuperação obrigatoriamente assinada (`signature_verified`); falha de assinatura impõe `BOOT_BLOCKED`; zero dependência de `P8 AGI.go`. | Medição em `TPM_2_0` quando presente; ausência de TPM em emergência exige marcação explícita `UNAVAILABLE` e veredito `RECOVERY_LIMITED` (nunca `BOOT_VERIFIED`). | Chave de recuperação isolada (`recovery_key_off_volume = true`), sujeita a revogação e piso mínimo anti-rollback; proibido aceitar mídia revogada. | `BOOT_BLOCKED`, `RECOVERY_LIMITED` |
<!-- END: ARKHE-LINUX-VARIANT-BOOT-MATRIX -->

### 2.3 Matriz de Arquiteturas de Hardware e Base Linux Inicial (`Ubuntu 26.04 LTS`)

<!-- BEGIN: ARKHE-LINUX-HARDWARE-MATRIX -->
| Arquitetura | Estágio no Escopo | Perfil `AOS-HW-001` | Requisitos Normativos |
| --- | --- | --- | --- |
| `x86_64` | **Inicial (v0.1)** | `AOS-HW-REF-001` (`DIRECT_SCHEMA_MATCH`) | CPU `x86_64` com `virtualization_extensions` (VT-x/AMD-V), `nx_bit_enabled`, `logical_cores >= 1`; firmware `UEFI` com Secure Boot (`ENFORCING`, `AUDIT_ONLY`, `DISABLED`, `UNAVAILABLE`); `TPM_2_0` com bancos `SHA256`/`SHA384` e `policy_on_absence` em `{BLOCK_BOOT, EXPLICIT_DEGRADED}`; memória mínima `8192` MiB (8 GiB) e recomendada `16384` MiB (16 GiB); armazenamento `SSD` ou `NVME` com `trim_supported`, `smart_supported`, `luks2_capable` e `recovery_key_off_volume`; IOMMU (`INTEL_VTD`, `AMD_VI`, `NONE`) com `dma_remapping_enforced`; mídia externa de recuperação assinada (`external_signed_media_supported`, `signature_verified`). |
| `ARM64` | **Futuro (`EXTENSION_PENDING_SCHEMA_V0_2`)** | `NOT_FROZEN` (fora de `AOS-HW-REF-001` v0.1) | Suporte planejado após homologação de `x86_64` e extensão formal de `AOS-HW-001` v0.2 com UEFI sobre EBBR / `TF-A`, `EL2`, `PXN`/`UXN`, `PAN`/`PAC`/`BTI` e `ARM SMMU` (`SMMUv3`). |
| `RISC-V` | **Pesquisa** | `RESEARCH_ONLY` | Linha estritamente exploratória; sem promessa de suporte operacional ou homologação na série v0.1. |
<!-- END: ARKHE-LINUX-HARDWARE-MATRIX -->

Vereditos fechados de conformidade de hardware consumidos de `AOS-HW-001.schema.json` (`compliance_status`): `CONFORMANT`, `DEGRADED`, `BOOT_BLOCKED`.

- **Distribuição base inicial:** `Ubuntu 26.04 LTS`.
- **Política de kernel:** utilizar exclusivamente o **kernel suportado pela base** `Ubuntu 26.04 LTS` (sem *fork* inicial, sem kernel customizado e sem `.config` próprio), mantendo `KERNEL_BASELINE=NOT_FROZEN`.

---

## 3. Requisitos de Arquitetura: `x86_64` e `ARM64` (`aarch64`)

### 3.1 Arquitetura `x86_64` (Perfil de Referência `AOS-HW-REF-001`)

A arquitetura `x86_64` possui vínculo direto com o schema canônico `docs/contracts/AOS-HW-001.schema.json` (`hardware_profile_id = "AOS-HW-REF-001"`, `cpu.architecture = "x86_64"`):

- **Firmware e Boot:** `UEFI` com Secure Boot obrigatoriamente em modo `ENFORCING` (`AUDIT_ONLY`, `DISABLED` ou `UNAVAILABLE` impõem `BOOT_BLOCKED` em `AOS-BOOT-001`).
- **Isolamento de CPU e Memória:** extensões de virtualização (`VT-x` / `AMD-V`, `virtualization_extensions = true`), proteção `NX/XD` (`nx_bit_enabled = true`), `SMEP` e `SMAP` habilitados.
- **Isolamento de DMA:** IOMMU ativo e em enforcement (`INTEL_VTD` ou `AMD_VI`, `present = true`, `dma_remapping_enforced = true`, mitigando `AOS-T13` e `AOS-FX-025`).
- **Raiz de Medição:** TPM 2.0 (`spec_version = "TPM_2_0"`) com bancos de PCR `SHA256` e/ou `SHA384` (índices de PCR exatos permanecem `NOT_SELECTED` até fechamento de `AK-PD-05`).
- **Armazenamento:** `SSD` ou `NVME` com `luks2_capable = true` e `recovery_key_off_volume = true`.

### 3.2 Arquitetura `ARM64` (`aarch64` — `EXTENSION_PENDING_SCHEMA_V0_2`)

O schema canônico `AOS-HW-001.schema.json` (`v0.1.0-draft`) fecha `cpu.architecture` em `["x86_64"]` e `iommu.technology` em `["INTEL_VTD", "AMD_VI", "NONE"]`. Para preservar o consumo *read-only* sem deriva silenciosa, os requisitos `ARM64` são especificados normativamente neste contrato com status **`EXTENSION_PENDING_SCHEMA_V0_2`**:

- **Firmware e Cadeia de Confiança Inicial:** UEFI sobre EBBR (*Embedded Base Boot Requirements*) ou cadeia de boot verificada via `TF-A` (*Trusted Firmware-A* BL1/BL2/BL31) + `U-Boot` / bootloader UEFI assinado em modo `ENFORCING`.
- **Isolamento de CPU e Memória:** suporte a virtualização `EL2`, proteção `PXN`/`UXN` (equivalente funcional de `NX`), `PAN`, `PAC` (*Pointer Authentication*) e `BTI` (*Branch Target Identification*).
- **Isolamento de DMA:** `ARM SMMU` (`SMMUv3` preferencial) com remapeamento restritivo de DMA ativo (`dma_remapping_enforced = true`).
- **Raiz de Medição:** TPM 2.0 discreto, fTPM em conformidade com TPM 2.0 ou medição ancorada em TEE/RoT com bancos `SHA256`/`SHA384` (`TRUST_ANCHORS=NOT_SELECTED`).
- **Armazenamento:** `NVME` ou `SSD` (ou flash industrial verificada em `ARKHE-LINUX-EDGE` sob revisão `v0.2`) com `dm-verity` para `rootfs` somente leitura, `LUKS2` para dados e `recovery_key_off_volume = true`.

---

## 4. Cadeia de Integridade de Boot e Paridade com `AOS-BOOT-001`

### 4.1 Separação Normativa Obrigatória (`Verified Boot ≠ Measured Boot ≠ Storage Encryption`)

1. **Verified Boot (Impedimento de Execução Não Autorizada):** valida criptograficamente cada estágio antes da transferência de controle (`UEFI/Firmware -> Bootloader -> Kernel -> Módulos -> Initramfs -> RootFS`). Qualquer falha em `uefi_secure_boot_enforcing`, `bootloader_signature_valid` (`AOS-FX-031`) ou `kernel_signature_valid` (`AOS-FX-032`) impõe obrigatoriamente `verdict = BOOT_BLOCKED` e `target_os_state = BOOT_BLOCKED`.
2. **Measured Boot e Atestação (Evidência Criptográfica):** registra medições dos artefatos de boot nos bancos de PCR (`SHA256`/`SHA384`) e produz `pcr_digest_sha256` e `attestation_status` (`VERIFIED`, `DIVERGENT`, `UNAVAILABLE`, `SKIPPED_BY_POLICY`). Ausência de TPM quando `tpm_required_by_profile = true` (`AOS-FX-034`) impõe `BOOT_BLOCKED`; divergência de medições (`AOS-FX-033`) impõe `BOOT_BLOCKED` ou `BOOT_DEGRADED` com `failure_codes` não vazio.
3. **Storage Encryption (`LUKS2`/`dm-crypt`):** protege confidencialidade de dados em repouso. Em paridade estrita com `AOS-BOOT-001.schema.json`, **`storage_encryption.proves_boot_integrity = false`** (`proves_boot_integrity = false`); criptografia de disco **nunca** prova integridade do boot nem substitui Verified Boot ou Measured Boot.

### 4.2 Vereditos, Estados e Códigos de Falha Canônicos (`AOS-BOOT-001.schema.json`)

- **Estado de origem (`from_os_state`):** `BOOT_VALIDATING`.
- **Vereditos (`verdict`):** `BOOT_VERIFIED` (`target_os_state = KERNEL_INITIALIZING`), `BOOT_BLOCKED` (`target_os_state = BOOT_BLOCKED`), `BOOT_DEGRADED` (`target_os_state = DEGRADED`), `RECOVERY_LIMITED` (`target_os_state = RECOVERY`).
- **Estados alvo (`target_os_state`):** `KERNEL_INITIALIZING`, `BOOT_BLOCKED`, `RECOVERY`, `DEGRADED`.
- **Estados de atestação (`measured_boot.attestation_status`):** `VERIFIED`, `DIVERGENT`, `UNAVAILABLE`, `SKIPPED_BY_POLICY`.
- **Códigos de falha fechados (`failure_codes`):** todo veredito diferente de `BOOT_VERIFIED` exige ao menos um código do conjunto fechado de `AOS-BOOT-001.schema.json`:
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

### 4.3 Vínculo *Read-Only* com `arkhe-boot-verify.service`

O repositório já empacota a unidade systemd `packaging/arkhe-os/etc/systemd/system/arkhe-boot-verify.service` (e `arkhe-boot-verify.target`):

- `ExecStart=/usr/bin/arkhe-verify --boot-check`
- `Before=arkhe-boot-verify.target` e `WantedBy=arkhe-boot-verify.target`
- `Type=oneshot`, `DefaultDependencies=no`
- Endurecimento declarado: `NoNewPrivileges=true`, `ProtectSystem=strict`, `ProtectHome=true`, `PrivateTmp=true`, `PrivateDevices=false`, `ReadWritePaths=/var/lib/arkhe/boot`

**Regra epistêmica obrigatória:** a existência desta unidade systemd **não** implementa a cadeia de boot (`BOOT_CHAIN=NOT_IMPLEMENTED`). Ela representa exclusivamente o ponto de integração futuro em espaço de usuário onde o *Boot Verifier* emitirá o resultado `AOS-BOOT-001` para o *System Manager* antes da transição para `OPERATIONAL`.

---

## 5. Hierarquia de Chaves, Custódia e Revogação (`AL-I12`)

Nenhuma chave de produção está gerada nem selecionada (`KEY_CEREMONY=NOT_EXECUTED`, `TRUST_ANCHORS=NOT_SELECTED`, alinhado a `AK-PD-06` e `BAS-ADR-007`). A arquitetura normativa exige segregação estrita de papéis:

| Papel de Chave (`key_role`) | Escopo de Assinatura / Controle | Custódia Obrigatória | Mecanismo de Revogação / Rotação |
| --- | --- | --- | --- |
| `PK` (*Platform Key*) | Raiz de propriedade da plataforma UEFI; autoriza alterações em `KEK`. | Offline em HSM / cofre com quórum humano (`M-of-N`) | Substituição controlada por cerimônia física/autenticada |
| `KEK` (*Key Exchange Key*) | Autoriza atualizações autenticadas em `db` e `dbx`. | Offline em HSM com separação de deveres | Rotação via atualização assinada por `PK` |
| `db` (*Allowed Signature Database*) | Certificados/hashes autorizados para bootloaders e artefatos EFI. | HSM de liberação auditado | Revogação imediata por inclusão em `dbx` |
| `dbx` (*Forbidden Signature Database*) | Lista negativa de bootloaders, certificados e hashes revogados. | Atualizações assinadas por `KEK` | Monotônica; proibida remoção silenciosa de revogações |
| `KERNEL_SIGNING_KEY` | Assinatura do kernel Linux LTS e política de módulos carregáveis (`module_policy_enforced`). | HSM de build reproduzível (separada de `PK`/`KEK`) | Rotação por geração de chave + revogação em `dbx`/blacklist do kernel |
| `ROOTFS_VERITY_KEY` | Assinatura da raiz Merkle (`dm-verity` root hash) do `rootfs` e manifesto do `initramfs`. | HSM de release com janela de validade explícita | Rotação vinculada a incremento de `SVN` anti-rollback |
| `RECOVERY_SIGNING_KEY` | Assinatura exclusiva da imagem e mídia externa de **`ARKHE-RECOVERY`**. | HSM isolado (domínio distinto da chave de runtime) | Revogação independente em `dbx` + validação obrigatória em `recovery_media.signature_verified` |

**Transição Criptográfica e PQC:** a especificação prevê compatibilidade futura com perfis híbridos e assinatura pós-quântica baseada em `FIPS 204` (`ML-DSA`) em coordenação com `AK-PD-06` e `AOS-AUTH-001`, sem pré-selecionar algoritmos ou âncoras concretas antes da aprovação dos gates `G0–G1`.

---

## 6. Política de Anti-Rollback Monotônico (`SVN`, `AL-I12`)

Para mitigar ataques de downgrade para versões antigas e vulneráveis (mesmo quando legitimamente assinadas no passado), toda variante `ARKHE-LINUX` impõe controle anti-rollback monotônico:

1. **Versão de Segurança Monotônica (`SVN`):** cada artefato crítico (bootloader, kernel, `initramfs`, `rootfs` `dm-verity` e imagem `ARKHE-RECOVERY`) carrega um inteiro monotônico não decrescente `security_version_number` (`SVN >= 1`) coberto pela assinatura criptográfica.
2. **Armazenamento Monotônico Protegido:**
   - Em `x86_64`: índice NV monotônico do TPM 2.0 (com política de escrita autenticada) e/ou variáveis UEFI autenticadas protegidas por `KEK`/`dbx` e metadados SBAT.
   - Em `ARM64`: índice NV do TPM 2.0 / fTPM ou contadores monotônicos protegidos por hardware (`OTP fuses` / RPMB autenticado pela RoT).
3. **Regra de Promoção Segura (Anti-Brick):** o piso monotônico armazenado em hardware só pode ser avançado **após** a confirmação de boot saudável (`BOOT_VERIFIED` e alcance estável do estado `OPERATIONAL`), preservando capacidade de fallback controlado dentro da mesma janela de `SVN` antes da efetivação.
4. **Regra *Fail-Closed* em Downgrade ou Falha de Leitura:**
   - Se `artifact.SVN < stored_min_svn`: o boot é recusado imediatamente com `verdict = BOOT_BLOCKED`, `target_os_state = BOOT_BLOCKED` e código de falha explícito correspondente ao componente rejeitado (`BOOTLOADER_SIGNATURE_INVALID`, `KERNEL_SIGNATURE_INVALID`, `INITRAMFS_INTEGRITY_FAILED` ou `ROOTFS_INTEGRITY_FAILED`).
   - Se o contador monotônico estiver ausente, corrompido ou ilegível quando exigido pela variante: o boot **nunca** cai em modo permissivo — transita obrigatoriamente para `BOOT_BLOCKED`.

---

## 7. Modo `ARKHE-RECOVERY`, Independência de `P8 AGI.go` (`AL-I10`) e Paridade com `AOS-RECOVERY-001`

<!-- BEGIN: ARKHE-RECOVERY-INDEPENDENCE -->
### 7.1 Definição Normativa e Independência Absoluta de `P8 AGI.go` (`AL-I10`)

`ARKHE-RECOVERY` é o ambiente mínimo de recuperação do Arkhe-Linux projetado para operar de forma **estritamente independente de `P8 AGI.go`** (`AGI.go`):

1. **Zero Dependência de Runtime de `P8 AGI.go`:** `ARKHE-RECOVERY` **não depende** de `P8 AGI.go`, de binários, bibliotecas, daemons, agentes cognitivos, APIs de inferência ou decisões produzidas por `AGI.go` para inicializar, verificar mídia assinada, inspecionar WAL/ledger ou conduzir a reconciliação.
2. **Isolamento de Falha e Quarentena:** mesmo que `P8 AGI.go` esteja corrompido, indisponível, revogado ou em estado `CONTAINMENT`, `ARKHE-RECOVERY` deve permanecer inicializável e funcional em modo determinístico local.
3. **Superfície Mínima Verificável:** `ARKHE-RECOVERY` exige mídia/imagem externa assinada (`external_signed_media_supported = true`, `signature_verified = true` com `RECOVERY_SIGNING_KEY`), chave de recuperação fora do volume (`recovery_key_off_volume = true`) e o fluxo determinístico `AOS-RECOVERY-001`.
4. **Proibição de Decisão Autônoma Não Auditada e Bypass:** nenhuma ação em `ARKHE-RECOVERY` pode delegar autoridade a `P8 AGI.go`, executar *retry* cego (`blind_retry_attempted = false`) nem saltar diretamente de `BOOT_BLOCKED` para `OPERATIONAL` ou de `BOOT_VALIDATING` para `OPERATIONAL` pulando validação de kernel/initramfs/root/trust.
<!-- END: ARKHE-RECOVERY-INDEPENDENCE -->

### 7.2 Paridade Estrita com `AOS-RECOVERY-001.schema.json`

`ARKHE-RECOVERY` adota integralmente, em modo *read-only*, os conjuntos fechados de `docs/contracts/AOS-RECOVERY-001.schema.json`:

- **15 Estados do OS (`OsState`):** `POWERED_OFF`, `FIRMWARE_INITIALIZING`, `BOOT_VALIDATING`, `BOOT_BLOCKED`, `KERNEL_INITIALIZING`, `INITRAMFS_ACTIVE`, `ROOT_VALIDATING`, `TRUST_INITIALIZING`, `SYSTEM_STARTING`, `OPERATIONAL`, `DEGRADED`, `CONTAINMENT`, `RECOVERY`, `SHUTTING_DOWN`, `HALTED`.
- **Transições de Entrada em `RECOVERY`:** permitidas somente a partir de `ROOT_VALIDATING`, `DEGRADED` ou `CONTAINMENT` (`RecoveryRequest.source_os_state` em `{ROOT_VALIDATING, DEGRADED, CONTAINMENT, RECOVERY}`); saídas de `RECOVERY` permitidas somente para `OPERATIONAL` (após reconciliação verificada) ou `HALTED` (`RecoveryReport.recommended_os_state`). `BOOT_BLOCKED` e `HALTED` permanecem estados terminais (`[]`).
- **Estágios Determinísticos (`R0–R8`):** `R0_FREEZE_DISPATCH`, `R1_VALIDATE_LEDGER_CHECKPOINT`, `R2_REBUILD_PROJECTION`, `R3_ENUMERATE_PENDING`, `R4_QUERY_RECEIVER`, `R5_EVALUATE_PROFILE`, `R6_DECIDE_RECONCILIATION`, `R7_RECORD_EVENTS`, `R8_RELEASE_OR_HALT`.
- **Critérios de Promoção e Falha:** promoção de efeito `UNCONFIRMED -> COMPLETED` exige `C1–C11` (ACK isolado não satisfaz); marcação de `FAILED` exige `F1–F7` (timeout/socket fechado não satisfaz); `PARTIAL` permanece distinto de `FAILED`.
- **Política de Idempotência (`IdempotencyMode`):** `IDEMPOTENT_NATIVE`, `IDEMPOTENT_KEYED`, `NON_IDEMPOTENT`, `UNKNOWN_FAIL_CLOSED` — retry cego é estritamente proibido (`blind_retry_attempted = false`).

---

## 8. Invariantes Normativos (`LBI-I01..LBI-I10` e `AL-I01..AL-I12`)

<!-- BEGIN: LBI-INVARIANTS -->
| ID | Invariante | Regra Verificável (*Fail-Closed*) |
| --- | --- | --- |
| `LBI-I01` | **Preservação das travas epistêmicas** | `KERNEL_BASELINE=NOT_FROZEN`, `BOOT_CHAIN=NOT_IMPLEMENTED`, `IMPLEMENTATION=NOT_AUTHORIZED` e `FREEZE=NOT_AUTHORIZED` permanecem ativos até evidência auditável nos Gates `G0–G2` e `G11–G12`. |
| `LBI-I02` | **Consumo *read-only* dos schemas canônicos** | `AOS-HW-001.schema.json`, `AOS-BOOT-001.schema.json` e `AOS-RECOVERY-001.schema.json` são consumidos sem mutação e com paridade exata de enums e transições. |
| `LBI-I03` | **Cobertura fechada das 5 variantes** | Todas as 5 variantes (`ARKHE-LINUX-CORE`, `ARKHE-LINUX-WORKSTATION`, `ARKHE-LINUX-SERVER`, `ARKHE-LINUX-EDGE`, `ARKHE-LINUX-CLOUD`) estão declaradas em paridade entre este documento e `arkhe-linux-hardware-boot-matrix-v0.1.json`. |
| `LBI-I04` | **Honestidade de escopo `x86_64` vs `ARM64`** | `x86_64` vincula-se diretamente a `AOS-HW-REF-001`; `ARM64` é demarcado explicitamente como `EXTENSION_PENDING_SCHEMA_V0_2` sem fingir conformidade silenciosa com o enum fechado v0.1. |
| `LBI-I05` | **Separação Verified Boot / Measured Boot / LUKS2** | `storage_encryption.proves_boot_integrity` é obrigatoriamente `false` em todas as variantes; criptografia de disco nunca prova integridade do boot. |
| `LBI-I06` | **Bloqueio obrigatório em falhas críticas de boot** | Secure Boot fora de `ENFORCING`, assinatura inválida de bootloader/kernel ou ausência de TPM obrigatório impõem `verdict = BOOT_BLOCKED` e `target_os_state = BOOT_BLOCKED` com `failure_codes` não vazio. |
| `LBI-I07` | **Segregação e custódia de chaves** | `PK`, `KEK`, `db`, `dbx`, `KERNEL_SIGNING_KEY`, `ROOTFS_VERITY_KEY` e `RECOVERY_SIGNING_KEY` possuem papéis disjuntos; `KEY_CEREMONY=NOT_EXECUTED` e `TRUST_ANCHORS=NOT_SELECTED` permanecem explícitos. |
| `LBI-I08` | **Anti-rollback monotônico *fail-closed*** | Qualquer artefato com `SVN < stored_min_svn` ou falha na leitura do contador monotônico impõe `BOOT_BLOCKED` sem fallback permissivo. |
| `LBI-I09` | **Integridade de `ARKHE-RECOVERY` e terminalidade de `BOOT_BLOCKED`** | `ARKHE-RECOVERY` exige mídia/imagem assinada (`signature_verified = true`), `recovery_key_off_volume = true`, estágios `R0–R8`, critérios `C1–C11`/`F1–F7` e preserva `BOOT_BLOCKED` como estado terminal (`[]`). |
| `LBI-I10` | **Fronteira honesta de `arkhe-boot-verify.service`** | O vínculo com `packaging/arkhe-os/etc/systemd/system/arkhe-boot-verify.service` declara expressamente que a unidade é um gancho de userspace e mantém `BOOT_CHAIN=NOT_IMPLEMENTED`. |
<!-- END: LBI-INVARIANTS -->

### 8.1 Alinhamento com Invariantes `AL-I01..AL-I12` (`arkhe-linux-baseline-status-v0.1.json`)

| ID | Invariante | Regra Verificável (*Fail-Closed*) |
| --- | --- | --- |
| `AL-I01` | **Cadeia de boot verificada e *fail-closed*** | Toda inicialização sob `AOS-BOOT-001` parte de `BOOT_VALIDATING` e nunca converte falha de UEFI Secure Boot, assinatura de bootloader/kernel, integridade de initramfs/rootfs ou TPM obrigatório em inicialização normal silenciosa; falhas obrigatórias impõem `BOOT_BLOCKED`. |
| `AL-I10` | **Recuperação independente de `P8 AGI.go`** | `ARKHE-RECOVERY` é definido como ambiente mínimo estritamente independente de `P8 AGI.go` (`AGI.go`); a indisponibilidade, falha ou quarentena de `P8 AGI.go` jamais impede o boot, a autenticação ou a execução determinística de `ARKHE-RECOVERY`. |
| `AL-I12` | **Anti-rollback monotônico e governança de chaves** | Toda rotação de chaves e atualização de componentes de boot exige âncora monotônica anti-rollback (`dbx`/SBAT/contador TPM NV) e revogação auditável; qualquer tentativa de downgrade ou chave revogada resulta em `BOOT_BLOCKED`. |

---

## 9. Modelo de Ameaças STRIDE (`LBI-TM-01..LBI-TM-08`)

| ID | Categoria STRIDE | Vetor de Ataque | Mitigação Normativa |
| --- | --- | --- | --- |
| `LBI-TM-01` | Tampering | Adulteração de bootloader, kernel, `initramfs` ou `rootfs` (`AOS-T11`, `AOS-FX-031/032`) | Verified Boot em modo `ENFORCING` + `dm-verity` + bloqueio obrigatório `BOOT_BLOCKED`. |
| `LBI-TM-02` | Spoofing / Tampering | Downgrade para imagem antiga vulnerável assinada no passado | Anti-rollback monotônico (`SVN`) em TPM NV / UEFI auth vars / OTP fuses + atualização de `dbx`. |
| `LBI-TM-03` | Elevation of Privilege | Ataque de DMA por dispositivo PCIe/USB malicioso (`AOS-T13`, `AOS-FX-025`) | Exigência de IOMMU (`INTEL_VTD` / `AMD_VI`) em `x86_64` e `ARM SMMU` em `ARM64` com `dma_remapping_enforced = true`. |
| `LBI-TM-04` | Repudiation / Spoofing | Desabilitação silenciosa de TPM ou divergência de PCR mascarada (`AOS-T12`, `AOS-FX-033/034`) | `TPM_MISSING_REQUIRED` impõe `BOOT_BLOCKED`; `TPM_MEASUREMENT_DIVERGENT` exige `BOOT_BLOCKED` ou `BOOT_DEGRADED` explícito. |
| `LBI-TM-05` | Information Disclosure | Exposição de dados em disco roubado ou co-localização da chave de recuperação | `LUKS2`/`dm-crypt` obrigatório com `recovery_key_off_volume = true` e `proves_boot_integrity = false`. |
| `LBI-TM-06` | Elevation of Privilege | Boot por mídia de recuperação não assinada para burlar políticas do OS | `ARKHE-RECOVERY` exige assinatura verificada com `RECOVERY_SIGNING_KEY` (`signature_verified = true`) e independência de `P8 AGI.go`. |
| `LBI-TM-07` | Denial of Service | Atualização defeituosa avançando `SVN` prematuramente e inutilizando o dispositivo | Piso monotônico de `SVN` só é promovido após `BOOT_VERIFIED` e alcance de `OPERATIONAL`. |
| `LBI-TM-08` | Tampering / Repudiation | Deriva silenciosa entre especificação `ARKHE-LINUX` e schemas `AOS-HW-001`/`AOS-BOOT-001`/`AOS-RECOVERY-001` | Matriz JSON fechada (`arkhe-linux-hardware-boot-matrix-v0.1.json`) guardada por teste consumidor *fail-closed* (`tests/test_arkhe_linux_boot_integrity_contract.py`). |

---

## 10. Bloqueios Pendentes (`Bloqueio #1–#4` e `LBI-B01..LBI-B08`) e Critério de Teste Consumidor

Nenhuma promoção de status (`KERNEL_BASELINE`, `BOOT_CHAIN`, `IMPLEMENTATION` ou `FREEZE`) é autorizada antes do encerramento auditável dos bloqueios abaixo:

| Bloqueio | Escopo | Estado | Condição de Fechamento |
| --- | --- | --- | --- |
| `Bloqueio #1` | **Matriz de hardware e perfil `AOS-HW-REF-001`** | `BLOCKED` | Validação empírica das fixtures `AOS-FX-025`, `AOS-FX-027` e `AOS-FX-034` em hardware `x86_64` antes de qualquer expansão para `ARM64` (futuro) ou `RISC-V` (pesquisa). |
| `Bloqueio #2` | **Base Linux `Ubuntu 26.04 LTS` e política de kernel** | `BLOCKED` | Manter kernel suportado pela base sem *fork* inicial enquanto `KERNEL_BASELINE=NOT_FROZEN`; proibido gerar `.config`, ISO ou instalador. |
| `Bloqueio #3` | **Congelamento de baseline e homologação de plataforma** | `BLOCKED` | `FREEZE=NOT_AUTHORIZED` e `IMPLEMENTATION=NOT_AUTHORIZED` até evidência reproduzível e fechamento dos gates `G1–G2`. |
| `Bloqueio #4` | **Cadeia de boot, chaves e política anti-rollback** | `BLOCKED` | `BOOT_CHAIN=NOT_IMPLEMENTED` até cerimônia de chaves, verificação ponta a ponta das variantes, testes de rollback e conformidade com `AOS-BOOT-001.schema.json`. |

| ID | Bloqueio | Dependência Normativa | Estado |
| --- | --- | --- | --- |
| `LBI-B01` | Congelamento da série Linux LTS e baseline de kernel | `AK-PD-01`, `AK-PD-07`, Gate `G2` | `BLOCKED` |
| `LBI-B02` | Extensão formal de `AOS-HW-001` para `ARM64` (`SMMU`, `EBBR`/`TF-A`) | `AOS-HW-001` v0.2, `AK-PD-02` | `BLOCKED` |
| `LBI-B03` | Cerimônia offline de chaves (`PK`/`KEK`/`db`/`dbx`/kernel/recovery) e perfil PQC | `AK-PD-06`, `BAS-ADR-007` | `BLOCKED` |
| `LBI-B04` | Seleção de índices de PCR, *hash banks* e formato de *event log* | `AK-PD-04`, `AK-PD-05`, `BAS-ADR-005` | `BLOCKED` |
| `LBI-B05` | Implementação e auditoria de `/usr/bin/arkhe-verify --boot-check` | `arkhe-boot-verify.service`, Gate `G1` | `BLOCKED` |
| `LBI-B06` | Implementação verificada de anti-rollback monotônico (`x86_64` e `ARM64`) | `AOS-BOOT-001`, Gate `G10` | `BLOCKED` |
| `LBI-B07` | Execução em hardware das fixtures `AOS-FX-025`, `AOS-FX-027` e `AOS-FX-031..034` | Gates `G1–G2`, `AOS-I20` | `BLOCKED` |
| `LBI-B08` | Relatório de homologação e reprodução independente | Gates `G11–G12`, `AOS-I20` | `BLOCKED` |

**Guarda Consumidora (*Fail-Closed*):** qualquer remoção, truncamento, quebra de trava epistêmica, introdução de dependência de `P8 AGI.go` em `ARKHE-RECOVERY`, artefato proibido (`.config`, `.iso`, instalador) ou deriva de paridade entre este documento, `docs/contracts/arkhe-linux-hardware-boot-matrix-v0.1.json`, `docs/contracts/AOS-HW-001.schema.json`, `docs/contracts/AOS-BOOT-001.schema.json`, `docs/contracts/AOS-RECOVERY-001.schema.json` e `packaging/arkhe-os/etc/systemd/system/arkhe-boot-verify.service` falha imediatamente em `tests/test_arkhe_linux_boot_integrity_contract.py`.
