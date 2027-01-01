# Contrato Normativo de Integridade de Boot do ARKHE-LINUX — `ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1`

> **AVISO EPISTÊMICO E TRAVAS OBRIGATÓRIAS DE NÃO-AUTORIZAÇÃO (*FAIL-CLOSED* — NÃO REMOVER NEM ATENUAR)**
>
> - **Documento / Identificador:** `ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1`
> - **Tipo:** `Normative Security Contract`
> - **Sistema:** `ARKHE-LINUX`
> - **Domínio:** `Boot Integrity, Verified Boot, Measured Boot and Recovery`
> - **Matriz Estruturada Associada:** `docs/contracts/arkhe-linux-hardware-boot-matrix-v0.1.json`
> - **Manifesto de Integridade de Referência (RIM) Associado:** `docs/contracts/ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1.md` (`ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1`) e `docs/contracts/ARKHE-LINUX-BOOT-RIM-v0.1.schema.json`
> - **Perfil de PCR Associado (`SPECIFIED_DRAFT`):** `docs/contracts/ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1.md` (`ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1`, mantendo `TPM_PROFILE=NOT_FROZEN` e `FREEZE=NOT_AUTHORIZED`)
> - **Perfil de Cerimônia de Chaves e UKI Associado (`SPECIFIED_DRAFT`):** `docs/contracts/ARKHE-LINUX-KEY-CEREMONY-AND-UKI-PROFILE-v0.1.md` (`ARKHE-LINUX-KEY-CEREMONY-AND-UKI-PROFILE-v0.1`, mantendo `KEY_CEREMONY=NOT_EXECUTED`, `TRUST_ANCHORS=NOT_SELECTED` e `UKI_PROFILE=SPECIFIED_DRAFT`)
> - **Versão:** `v0.1.0 · Normative Draft`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Substrato Oficial (`§2.4`):** `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` (`seL4` permanece apenas referência de pesquisa futura em `AOS-MICROKERNEL`, fora do escopo `v0.1`)
> - **Estado Normativo Obrigatório:** `SPECIFIED_DRAFT` (`CONTRACT=SPECIFIED_DRAFT`, `NORMATIVE_DRAFT`)
> - **Separação Arquitetural Obrigatória:** `Boot verification ≠ Measured boot ≠ Remote attestation`
> - **Política de Consumo de Schemas Canônicos:** `READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS` (`docs/contracts/AOS-HW-001.schema.json`, `docs/contracts/AOS-BOOT-001.schema.json`, `docs/contracts/AOS-RECOVERY-001.schema.json`)
> - **Política de Transição PQC Associada (*Read-Only*):** `docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.md` (`AOS-PQC-TRANSITION-POLICY-v0.1`) e `docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json` (consumo *read-only*, estritamente aditivo, preservando `KEY_CEREMONY=NOT_EXECUTED`, `TRUST_ANCHORS=NOT_SELECTED`, `IMPLEMENTATION=NOT_AUTHORIZED` e `FREEZE=NOT_AUTHORIZED`)
> - **Referência de Unidade *Systemd* (*Read-Only*):** `packaging/arkhe-os/etc/systemd/system/arkhe-boot-verify.service` (`/usr/bin/arkhe-verify --boot-check`)
> - **Escopo desta Versão:** Especificação estritamente documental e contratual em modo *fail-closed*. Não gera `.config` de kernel, imagem ISO, instalador, scripts de build nem customização de kernel, e não autoriza implementação operacional, homologação ou congelamento (*freeze*).

---

## 1. Propósito, Separação Arquitetural e Semântica *Fail-Closed*

Este documento estabelece o **contrato normativo de segurança** (`Normative Security Contract`) **`ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1`** do sistema **`ARKHE-LINUX`** no domínio **`Boot Integrity, Verified Boot, Measured Boot and Recovery`**, executado sobre o substrato oficial **`ARKHE-OS / LINUX-KERNEL-SUBSTRATE`**. Seu escopo unificado cobre:

1. A matriz estruturada das **5 variantes de distribuição e implantação** (`ARKHE-LINUX-CORE`, `ARKHE-LINUX-WORKSTATION`, `ARKHE-LINUX-SERVER`, `ARKHE-LINUX-EDGE` e `ARKHE-LINUX-CLOUD`) em `docs/contracts/arkhe-linux-hardware-boot-matrix-v0.1.json`, bem como a matriz operacional das **5 variantes de boot** (`DESKTOP`, `SERVER`, `WSL`, `EDGE`, `ARKHE-RECOVERY`).
2. Os requisitos normativos de arquitetura de hardware e firmware para **`x86_64`** (inicial, vinculado diretamente ao perfil `AOS-HW-REF-001` em `AOS-HW-001.schema.json`), **`ARM64`** (`aarch64`, futuro / `EXTENSION_PENDING_SCHEMA_V0_2` sem mutação de `AOS-HW-001.schema.json`) e **`RISC-V`** (pesquisa), sobre a base inicial **`Ubuntu 26.04 LTS`** com kernel suportado pela base (sem *fork* inicial).
3. A separação estrita entre **Boot verification / Verified Boot**, **Measured boot**, **Remote attestation** e **criptografia de disco (`LUKS2`/`dm-crypt`)**, preservando a invariante `storage_encryption.proves_boot_integrity = false` (`proves_boot_integrity = false`).
4. A cadeia lógica de inicialização baseada em *Unified Kernel Image* (UKI), o tratamento não-destrutivo de variáveis UEFI (`PK`, `KEK`, `db`, `dbx`, `BootOrder`, `Boot####`), a hierarquia de chaves (tanto os papéis UEFI/assinatura da matriz quanto a hierarquia de 5 chaves lógicas `ARKHE-*`), a integridade de UKI e kernel, o modelo de medição TPM (`SHA-256`), o protocolo de atestação remota (`nonce` + `Quote` assinado por `AK`), a disciplina de anti-rollback monotônico (`SVN` / `NOT_ENFORCED`, `AL-I12`), o modo de recuperação isolado **`ARKHE-RECOVERY`** estritamente independente de **`P8 AGI.go`** (`AL-I10`) em paridade fechada com `AOS-RECOVERY-001.schema.json` e o vínculo somente leitura com `packaging/arkhe-os/etc/systemd/system/arkhe-boot-verify.service`.
5. Os invariantes normativos (`AL-BOOT-I01..AL-BOOT-I12`, `LBI-I01..LBI-I10` e `AL-I01..AL-I12`), o modelo de ameaças STRIDE (`LBI-TM-01..LBI-TM-08`), a máquina de estados de 9 estados, os 18 critérios de aceitação (`BOOT-AT-001..BOOT-AT-018` em `NOT_RUN`), o modelo de evidência de 19 campos, as 9 limitações explícitas (`AL-BOOT-L01..AL-BOOT-L09`) e os bloqueios pendentes (`AL-BOOT-B01..AL-BOOT-B12`, `Bloqueio #1`–`Bloqueio #4` e `LBI-B01..LBI-B08`).

### 1.1 Separação Arquitetural Estrita

Todo verificador, auditor, especificação derivada ou implementação futura deve preservar sem colapso a separação estrita entre garantias fundamentalmente distintas:

```text
Boot verification ≠ Measured boot ≠ Remote attestation
```

1. **Verificação de Boot (*Boot verification* / *Verified Boot*):** controle local preventivo baseado em assinatura criptográfica (UEFI Secure Boot, cadeia de carregamento e assinatura da UKI/kernel) que decide se um artefato é autorizado a executar na máquina local (`UEFI/Firmware -> Bootloader -> Kernel -> Módulos -> Initramfs -> RootFS`). Qualquer falha em `uefi_secure_boot_enforcing`, `bootloader_signature_valid` (`AOS-FX-031`) ou `kernel_signature_valid` (`AOS-FX-032`) impõe obrigatoriamente `verdict = BOOT_BLOCKED` e `target_os_state = BOOT_BLOCKED`. Verificar assinatura de boot **não** substitui medição TPM nem prova estado a terceiros remotos.
2. **Medição de Boot (*Measured boot*):** registro criptográfico extensível em registradores PCR do TPM (`SHA-256`, e `SHA384` quando suportado pela matriz `AOS-HW-001`) acompanhado de `Event Log` reproduzível, produzindo `pcr_digest_sha256` e `attestation_status` (`VERIFIED`, `DIVERGENT`, `UNAVAILABLE`, `SKIPPED_BY_POLICY`). Ausência de TPM quando `tpm_required_by_profile = true` (`AOS-FX-034`) impõe `BOOT_BLOCKED`; divergência de medições (`AOS-FX-033`) impõe `BOOT_BLOCKED` ou `BOOT_DEGRADED` com `failure_codes` não vazio. Medir componentes durante o boot **não** bloqueia sozinho código não confiável nem equivale a uma verificação remota concluída.
3. **Atestação Remota (*Remote attestation*):** protocolo criptográfico com desafio fresco (`nonce`) anti-replay e `Quote` assinado por `AK` verificável por parte remota independente contra valores de referência. Atestar remotamente **não** substitui o bloqueio local de boot nem confere autoridade operacional fora do escopo verificado.
4. **Criptografia de Armazenamento (*Storage Encryption* — `LUKS2`/`dm-crypt`):** protege confidencialidade de dados em repouso. Em paridade estrita com `AOS-BOOT-001.schema.json`, **`storage_encryption.proves_boot_integrity = false`** (`proves_boot_integrity = false`); criptografia de disco **nunca** prova integridade do boot nem substitui Verified Boot, Measured Boot ou Remote Attestation.

### 1.2 Semântica *Fail-Closed* e Regra Terminológica (`§2.4` e `AOS-I20`)

- Incerteza, lacuna, corrupção ou ausência de evidência em **qualquer** propriedade obrigatória **impede** a transição ou classificação como `VERIFIED_WITHIN_SCOPE`.
- Diante de qualquer evidência ausente, incompleta, inconsistente ou não verificável, o sistema deve resultar obrigatoriamente em **`INDETERMINATE`**, **`REJECTED`** ou **`RECOVERY_REQUIRED`**, conforme a gravidade da falha e o estado da cadeia de inicialização.
- Nenhum fallback permissivo, suposição otimista ou auto-declaração de integridade pode promover o estado para `VERIFIED_WITHIN_SCOPE`.
- O substrato oficial `v0.1` é obrigatoriamente denominado **`ARKHE-OS / LINUX-KERNEL-SUBSTRATE`**.
- É estritamente vedado atribuir status operacional à cadeia de boot, fabricar digests ou alterar os schemas canônicos `docs/contracts/AOS-HW-001.schema.json`, `docs/contracts/AOS-BOOT-001.schema.json` e `docs/contracts/AOS-RECOVERY-001.schema.json`, que são consumidos exclusivamente em modo **somente leitura** (`READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS`).

---

## 2. Travas de Status Obrigatórias e Proibições Absolutas (`FAIL-CLOSED`)

Enquanto o documento permanecer no estágio `CONTRACT=SPECIFIED_DRAFT` e os bloqueios (`AL-BOOT-B01..AL-BOOT-B12`, `Bloqueio #1`–`Bloqueio #4` e `LBI-B01..LBI-B08`) não forem encerrados com evidência reproduzível (Gates `G0–G2`, `G11–G12` e `AOS-I20`), todas as travas de status abaixo vigoram de forma absoluta e não podem ser removidas, atenuadas ou promovidas:

| # | Trava de Status Obrigatória | Significado Normativo *Fail-Closed* |
| --- | --- | --- |
| 1 | `CONTRACT=SPECIFIED_DRAFT` | Contrato especificado em rascunho normativo; sem promoção para baseline congelado. |
| 2 | `KERNEL_BASELINE=NOT_FROZEN` | A série LTS, opções Kconfig e perfil de kernel Linux não estão congelados. |
| 3 | `BOOT_CHAIN=NOT_IMPLEMENTED` | Cadeia de boot UKI ainda não implementada em artefatos executáveis; `arkhe-boot-verify.service` é apenas gancho de empacotamento em espaço de usuário. |
| 4 | `UKI_PROFILE=SPECIFIED_DRAFT` | Perfil de *Unified Kernel Image* especificado em rascunho normativo (`docs/contracts/ARKHE-LINUX-KEY-CEREMONY-AND-UKI-PROFILE-v0.1.md`); sem artefato compilado. |
| 5 | `KEY_HIERARCHY=SPECIFIED_DRAFT` | Hierarquia de chaves especificada em rascunho normativo; sem cerimônia de geração de chaves em produção. |
| 6 | `KEY_CEREMONY=NOT_EXECUTED` | Nenhuma cerimônia offline de geração de chaves foi executada. |
| 7 | `TRUST_ANCHORS=NOT_SELECTED` | Nenhuma âncora de confiança concreta de produção foi selecionada. |
| 8 | `TPM_PROFILE=NOT_FROZEN` | Perfil de uso do TPM não está congelado. |
| 9 | `PCR_PROFILE=SPECIFIED_DRAFT` | Perfil de alocação e política de PCR (`ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1`, publicado em `docs/contracts/ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1.md`) especificado em rascunho normativo e não congelado (`TPM_PROFILE=NOT_FROZEN`); `PCR_PROFILE=SPECIFIED_DRAFT` ou `TPM_PROFILE=NOT_FROZEN` resulta em `INDETERMINATE` (nunca `VERIFIED_WITHIN_SCOPE`). |
| 10 | `ATTESTATION=NOT_IMPLEMENTED` | Protocolo de atestação remota ainda não implementado em runtime ou verificador operacional. |
| 11 | `ANTI_ROLLBACK=PLATFORM_DEPENDENT` | Proteção anti-rollback depende de suporte monotônico validado em hardware/plataforma. |
| 12 | `RECOVERY=NOT_IMPLEMENTED` | Modo de recuperação independente (`ARKHE-RECOVERY`) ainda não implementado nem testado. |
| 13 | `TESTS=NOT_RUN` | Nenhum dos 18 critérios de aceitação (`BOOT-AT-001..BOOT-AT-018`) nem boots operacionais em hardware foram executados. |
| 14 | `HOMOLOGATION=NOT_ESTABLISHED` | Nenhuma homologação de firmware, bootloader, imagem ou plataforma foi estabelecida (subordinada aos Gates `G1–G2`, `G11–G12` e fixtures `AOS-FX-025`, `AOS-FX-027`, `AOS-FX-031..034`). |
| 15 | `KERNEL_CONFIG=NOT_GENERATED` | Nenhum arquivo `.config` de kernel foi gerado por este contrato. |
| 16 | `PRODUCTION_CONFIG=NOT_GENERATED` | Proibido gerar ou comitar `.config` de kernel de produção nesta etapa. |
| 17 | `ISO=NOT_GENERATED` | Nenhuma imagem ISO instalável ou executável foi gerada. |
| 18 | `INSTALLER=NOT_GENERATED` | Nenhum instalador do sistema foi gerado. |
| 19 | `KERNEL_CUSTOMIZATION=NOT_AUTHORIZED` | Nenhuma customização de código-fonte ou configuração de kernel está autorizada. |
| 20 | `IMPLEMENTATION=NOT_AUTHORIZED` | Nenhuma implementação operacional de bootloaders, módulos de kernel, scripts de build ou serviços está autorizada por este documento. |
| 21 | `FREEZE=NOT_AUTHORIZED` | Nenhum congelamento (*freeze*) do contrato, perfil TPM/PCR ou cadeia de boot está autorizado (`AOS-I20`). |

Proibições literais adicionais:
- **Sem `.config`** de kernel na raiz do repositório ou em `docs/contracts/`.
- **Sem ISO** (nenhuma imagem `.iso` ou gerador de imagem de produção autorizado).
- **Sem instalador** (nenhum instalador de sistema ou particionador autorizado nesta etapa).
- **Sem kernel customizado** (nenhum *fork* inicial ou patch de kernel fora da base oficial `Ubuntu 26.04 LTS`).

---

## 3. Variantes do `ARKHE-LINUX`, Matriz de Hardware e Base Linux (`Bloqueios #1–#4`)

### 3.1 As 5 Variantes de Implantação (`arkhe-linux-hardware-boot-matrix-v0.1.json`) e Vínculos `AOS-HW-001` / `AOS-BOOT-001`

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

### 3.2 Requisitos de Verificação de Boot por Variante Operacional (`DESKTOP`, `SERVER`, `WSL`, `EDGE`, `ARKHE-RECOVERY`)

<!-- BEGIN: ARKHE-LINUX-VARIANT-BOOT-MATRIX -->
| Variante | Perfil de Hardware / Ambiente | Verified Boot & Assinaturas | Measured Boot & TPM 2.0 | Chaves & Anti-Rollback (`AL-I12`) | Vereditos `AOS-BOOT-001` Permitidos |
| --- | --- | --- | --- | --- | --- |
| `DESKTOP` | `x86_64` (`AOS-HW-REF-001`, UEFI — `ARKHE-LINUX-WORKSTATION`) | UEFI Secure Boot `ENFORCING`, bootloader, kernel, política de módulos, initramfs e rootfs verificados; falha impõe `BOOT_BLOCKED`. | `TPM_2_0` obrigatório por padrão (`SHA256`/`SHA384`); divergência de PCR gera `BOOT_BLOCKED` ou `BOOT_DEGRADED` explícito conforme política. | Chaves PK/KEK/db/dbx + SBAT e contador anti-rollback monotônico (`SVN`); downgrade bloqueado (`BOOT_BLOCKED`). | `BOOT_VERIFIED`, `BOOT_BLOCKED`, `BOOT_DEGRADED`, `RECOVERY_LIMITED` |
| `SERVER` | `x86_64` (`AOS-HW-REF-001`, UEFI + IOMMU estrito — `ARKHE-LINUX-SERVER` / `ARKHE-LINUX-CORE` / `ARKHE-LINUX-CLOUD`) | UEFI Secure Boot `ENFORCING` obrigatório, validação estrita de bootloader, kernel, módulos, initramfs, rootfs e drivers críticos sem bypass. | `TPM_2_0` obrigatório (`BLOCK_BOOT` na ausência); `attestation_status = VERIFIED` exigido para `BOOT_VERIFIED`. | Rotação dupla (staging/ativa) com revogação imediata via `dbx`/SBAT e política anti-rollback estrita sem exceção. | `BOOT_VERIFIED`, `BOOT_BLOCKED`, `RECOVERY_LIMITED` |
| `WSL` | Subsistema `x86_64` hospedado em Windows/WSL2 (sem controle direto de UEFI/TPM bare-metal) | Kernel e camadas de inicialização delegados ao host WSL2; verificação de integridade de userspace/contrato explícita sem alegar Secure Boot bare-metal. | `TPM_2_0` bare-metal indisponível (`UNAVAILABLE` ou `SKIPPED_BY_POLICY` explícito); nunca promove silenciosamente para `BOOT_VERIFIED` bare-metal. | Validação de versões mínimas de política e artefatos assinados em userspace; downgrade de política bloqueado (`BOOT_BLOCKED`). | `BOOT_BLOCKED`, `BOOT_DEGRADED`, `RECOVERY_LIMITED` |
| `EDGE` | `x86_64` embarcado/borda (`AOS-HW-REF-001`; `ARM64` futuro — `ARKHE-LINUX-EDGE`) | UEFI Secure Boot `ENFORCING`, rootfs somente-leitura íntegro, initramfs e política de módulos estritos; sem console interativo não autenticado. | `TPM_2_0` obrigatório com medição de PCRs e `BLOCK_BOOT` em caso de ausência ou violação de integridade. | Atualização atômica A/B com contador anti-rollback monotônico em TPM NV e revogação offline via `dbx`/SBAT. | `BOOT_VERIFIED`, `BOOT_BLOCKED`, `RECOVERY_LIMITED` |
| `ARKHE-RECOVERY` | Ambiente mínimo de recuperação (mídia externa assinada ou partição isolada, `AL-I10`) | Mídia/imagem de recuperação obrigatoriamente assinada (`signature_verified`); falha de assinatura impõe `BOOT_BLOCKED`; zero dependência de `P8 AGI.go`. | Medição em `TPM_2_0` quando presente; ausência de TPM em emergência exige marcação explícita `UNAVAILABLE` e veredito `RECOVERY_LIMITED` (nunca `BOOT_VERIFIED`). | Chave de recuperação isolada (`recovery_key_off_volume = true`), sujeita a revogação e piso mínimo anti-rollback; proibido aceitar mídia revogada. | `BOOT_BLOCKED`, `RECOVERY_LIMITED` |
<!-- END: ARKHE-LINUX-VARIANT-BOOT-MATRIX -->

### 3.3 Matriz de Arquiteturas de Hardware e Base Linux Inicial (`Ubuntu 26.04 LTS`)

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

### 3.4 Arquitetura `x86_64` (Perfil de Referência `AOS-HW-REF-001`)

A arquitetura `x86_64` possui vínculo direto com o schema canônico `docs/contracts/AOS-HW-001.schema.json` (`hardware_profile_id = "AOS-HW-REF-001"`, `cpu.architecture = "x86_64"`):

- **Firmware e Boot:** `UEFI` com Secure Boot obrigatoriamente em modo `ENFORCING` (`AUDIT_ONLY`, `DISABLED` ou `UNAVAILABLE` impõem `BOOT_BLOCKED` em `AOS-BOOT-001`).
- **Isolamento de CPU e Memória:** extensões de virtualização (`VT-x` / `AMD-V`, `virtualization_extensions = true`), proteção `NX/XD` (`nx_bit_enabled = true`), `SMEP` e `SMAP` habilitados.
- **Isolamento de DMA:** IOMMU ativo e em enforcement (`INTEL_VTD` ou `AMD_VI`, `present = true`, `dma_remapping_enforced = true`, mitigando `AOS-T13` e `AOS-FX-025`).
- **Raiz de Medição:** TPM 2.0 (`spec_version = "TPM_2_0"`) com bancos de PCR `SHA256` e/ou `SHA384` (perfil candidato publicado em `docs/contracts/ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1.md` sob `PCR_PROFILE=SPECIFIED_DRAFT` e `TPM_PROFILE=NOT_FROZEN` até fechamento de `AK-PD-05`, resultando em `INDETERMINATE` e nunca em `VERIFIED_WITHIN_SCOPE`).
- **Armazenamento:** `SSD` ou `NVME` com `luks2_capable = true` e `recovery_key_off_volume = true`.

### 3.5 Arquitetura `ARM64` (`aarch64` — `EXTENSION_PENDING_SCHEMA_V0_2`)

O schema canônico `AOS-HW-001.schema.json` (`v0.1.0-draft`) fecha `cpu.architecture` em `["x86_64"]` e `iommu.technology` em `["INTEL_VTD", "AMD_VI", "NONE"]`. Para preservar o consumo *read-only* sem deriva silenciosa, os requisitos `ARM64` são especificados normativamente neste contrato com status **`EXTENSION_PENDING_SCHEMA_V0_2`**:

- **Firmware e Cadeia de Confiança Inicial:** UEFI sobre EBBR (*Embedded Base Boot Requirements*) ou cadeia de boot verificada via `TF-A` (*Trusted Firmware-A* BL1/BL2/BL31) + `U-Boot` / bootloader UEFI assinado em modo `ENFORCING`.
- **Isolamento de CPU e Memória:** suporte a virtualização `EL2`, proteção `PXN`/`UXN` (equivalente funcional de `NX`), `PAN`, `PAC` (*Pointer Authentication*) e `BTI` (*Branch Target Identification*).
- **Isolamento de DMA:** `ARM SMMU` (`SMMUv3` preferencial) com remapeamento restritivo de DMA ativo (`dma_remapping_enforced = true`).
- **Raiz de Medição:** TPM 2.0 discreto, fTPM em conformidade com TPM 2.0 ou medição ancorada em TEE/RoT com bancos `SHA256`/`SHA384` (`TRUST_ANCHORS=NOT_SELECTED`).
- **Armazenamento:** `NVME` ou `SSD` (ou flash industrial verificada em `ARKHE-LINUX-EDGE` sob revisão `v0.2`) com `dm-verity` para `rootfs` somente leitura, `LUKS2` para dados e `recovery_key_off_volume = true`.

---

## 4. Cadeia Lógica de Boot UKI, Códigos `AOS-BOOT-001` e `arkhe-boot-verify.service`

### 4.1 Cadeia Lógica de Boot UKI

A cadeia lógica de inicialização proposta para o `ARKHE-LINUX` organiza a transferência de controle e verificação criptográfica em oito elos ordenados:

```text
UEFI Firmware
  -> First-Stage Bootloader (shim)
  -> Second-Stage Bootloader (boot manager)
  -> Signed Unified Kernel Image (systemd-stub + kernel + initramfs + cmdline + metadados)
  -> Linux Kernel
  -> Initramfs
  -> Root Filesystem
  -> Essential Services
```

| Elo | Componente da Cadeia | Papel Normativo na Cadeia | Estado Atual |
| --- | --- | --- | --- |
| 1 | `UEFI Firmware` | Raiz de firmware da plataforma; valida o primeiro estágio contra variáveis UEFI (`PK`, `KEK`, `db`, `dbx`) e inicia medições iniciais no TPM. | `HOMOLOGATION=NOT_ESTABLISHED` |
| 2 | `First-Stage Bootloader (shim)` | Carregador de primeiro estágio assinado de modo compatível com a política UEFI da plataforma, delegando verificação controlada ao segundo estágio (`boot manager`). | `BOOT_CHAIN=NOT_IMPLEMENTED` |
| 3 | `Second-Stage Bootloader` | Carregador de segundo estágio (`boot manager`) responsável por selecionar e verificar a *Unified Kernel Image* assinada ou a imagem de recuperação. | `BOOT_CHAIN=NOT_IMPLEMENTED` |
| 4 | `Signed Unified Kernel Image` | Artefato PE/COFF unificado e assinado por `ARKHE-BOOT-SIGNING-KEY` contendo `systemd-stub`, kernel, `initramfs`, `cmdline` e metadados imutáveis. | `UKI_PROFILE=SPECIFIED_DRAFT` |
| 5 | `Linux Kernel` | Núcleo carregado exclusivamente a partir da UKI verificada, executando sob `lockdown` e verificação obrigatória de módulos assinados. | `KERNEL_CONFIG=NOT_GENERATED` |
| 6 | `Initramfs` | Espaço inicial de usuário embutido na UKI assinada, responsável por validar e montar o sistema de arquivos raiz sem entradas mutáveis não autenticadas. | `UKI_PROFILE=SPECIFIED_DRAFT` |
| 7 | `Root Filesystem` | Sistema de arquivos raiz verificado por integridade (ex.: `dm-verity`/hashes autenticados em perfil futuro) antes de liberar a execução de serviços. | `BOOT_CHAIN=NOT_IMPLEMENTED` |
| 8 | `Essential Services` | Conjunto mínimo de serviços essenciais locais necessários para inicializar a estação/nó, expor estado de verificação e encaminhar evidências sem colapsar `Recovery`. | `IMPLEMENTATION=NOT_AUTHORIZED` |

> **Declaração Explícita de Não-Homologação da Cadeia de Boot:** a combinação **`shim + segundo estágio`** ainda **não foi compilada nem homologada** (`BOOT_CHAIN=NOT_IMPLEMENTED`, `HOMOLOGATION=NOT_ESTABLISHED`). Nenhum binário de `shim`, bootloader de segundo estágio ou UKI compilada existe ou está autorizado sob esta versão do contrato.

### 4.2 Vereditos, Estados e Códigos de Falha Canônicos (`AOS-BOOT-001.schema.json`)

- **Estado de origem (`from_os_state`):** `BOOT_VALIDATING`.
- **Vereditos (`verdict`):** `BOOT_VERIFIED` (`target_os_state = KERNEL_INITIALIZING`), `BOOT_BLOCKED` (`target_os_state = BOOT_BLOCKED`), `BOOT_DEGRADED` (`target_os_state = DEGRADED`), `RECOVERY_LIMITED` (`target_os_state = RECOVERY`).
- **Estados alvo (`target_os_state`):** `KERNEL_INITIALIZING`, `BOOT_BLOCKED`, `RECOVERY`, `DEGRADED`.
- **Estados de atestação (`measured_boot.attestation_status`):** `VERIFIED`, `DIVERGENT`, `UNAVAILABLE`, `SKIPPED_BY_POLICY`.
- **Códigos de falha fechados (`failure_codes`):** todo veredito diferente de `BOOT_VERIFIED` exige ao menos um código do conjunto fechado de `docs/contracts/AOS-BOOT-001.schema.json`:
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

## 5. Especificações Técnicas Obrigatórias

### 5.1 UEFI Trust Variables

O contrato governa a auditoria e o uso não-destrutivo das variáveis de confiança UEFI essenciais à inicialização segura:

- **`PK`** (*Platform Key*): chave raiz da plataforma UEFI; não deve ser substituída destrutivamente por procedimentos automáticos do `ARKHE-LINUX`.
- **`KEK`** (*Key Exchange Key*): chaves autorizadas a atualizar `db` e `dbx`; alterações exigem governança explícita e preservação das âncoras do fabricante.
- **`db`** (*Signature Database*): base de certificados/hashes autorizados para execução em UEFI Secure Boot.
- **`dbx`** (*Forbidden Signatures Database*): lista de revogação de assinaturas e hashes banidos, consultada obrigatoriamente antes de aceitar executáveis UEFI.
- **`BootOrder`**: ordem normativa de seleção de entradas de boot UEFI; desvios não autorizados devem ser detectáveis em auditoria.
- **`Boot####`**: entradas individuais de carregamento UEFI (caminho EFI, partição e parâmetros) sujeitas a verificação de integridade.

**Regra Obrigatória de Preservação OEM e Microsoft:** o `ARKHE-LINUX` deve operar **preservando chaves OEM e certificados Microsoft** previamente provisionados no firmware da máquina. É **estritamente proibido** substituir, limpar ou apagar chaves OEM ou certificados Microsoft de forma destrutiva, evitando *bricking* de firmwares de dispositivos PCIe/Option ROM e incompatibilidade com hardware de campo.

### 5.2 Hierarquia de Chaves, Custódia e Revogação (`KEY_HIERARCHY=SPECIFIED_DRAFT`)

Nenhuma chave de produção está gerada nem selecionada (`KEY_CEREMONY=NOT_EXECUTED`, `TRUST_ANCHORS=NOT_SELECTED`, alinhado a `AK-PD-06` e `BAS-ADR-007`).

#### 5.2.1 Hierarquia Lógica de 5 Chaves do `ARKHE-LINUX`

A governança criptográfica da cadeia de boot e distribuição do `ARKHE-LINUX` separa estritamente responsabilidades em **5 chaves lógicas distintas**:

| # | Identificador da Chave | Papel e Escopo Autorizado | Separação de Responsabilidades (*Fail-Closed*) |
| --- | --- | --- | --- |
| 1 | `ARKHE-ROOT-RELEASE-KEY` | Raiz offline de confiança de release do `ARKHE-LINUX`; ancora a delegação e certificação das chaves subordinadas de assinatura de boot, recuperação e repositório. | Mantida offline sob custódia restrita; nunca usada diretamente em builds automatizados, nem para assinar UKIs rotineiras ou Quotes TPM. |
| 2 | `ARKHE-BOOT-SIGNING-KEY` | Assinatura de artefatos de inicialização operacional, incluindo a `Signed Unified Kernel Image` (UKI) e componentes autorizados da cadeia de boot normal. | Separada da chave de recuperação e de repositório; comprometimento exige revogação via `dbx` e rotação sem invalidar a raiz offline. |
| 3 | `ARKHE-RECOVERY-SIGNING-KEY` | Assinatura exclusiva de imagens e artefatos do modo de recuperação independente (`RECOVERY_BOOTED` / `ARKHE-RECOVERY`). | Estritamente isolada da `ARKHE-BOOT-SIGNING-KEY`, garantindo que falhas ou revogações na linha operacional não colapsem o domínio de recuperação. |
| 4 | `ARKHE-REPOSITORY-KEY` | Assinatura de metadados de repositórios de pacotes, índices de atualização e manifestos de distribuição de software em espaço de usuário. | Nunca possui autoridade para assinar UKI, módulos de kernel privilegiados ou entradas de firmware UEFI. |
| 5 | `ARKHE-ATTESTATION-AK` | Chave de Atestação (*Attestation Key* — `AK`) vinculada ao TPM da plataforma para assinatura de `Quote` no protocolo de atestação remota. | Exclusiva para atestação de medições TPM; não assina binários, releases, UKIs nem políticas de boot. |

#### 5.2.2 Papéis de Chave da Matriz `arkhe-linux-hardware-boot-matrix-v0.1.json`

Em paridade com `docs/contracts/arkhe-linux-hardware-boot-matrix-v0.1.json`, os papéis de assinatura e custódia de plataforma/firmware são:

| Papel de Chave (`key_role`) | Escopo de Assinatura / Controle | Custódia Obrigatória | Mecanismo de Revogação / Rotação |
| --- | --- | --- | --- |
| `PK` (*Platform Key*) | Raiz de propriedade da plataforma UEFI; autoriza alterações em `KEK`. | Offline em HSM / cofre com quórum humano (`M-of-N`) | Substituição controlada por cerimônia física/autenticada |
| `KEK` (*Key Exchange Key*) | Autoriza atualizações autenticadas em `db` e `dbx`. | Offline em HSM com separação de deveres | Rotação via atualização assinada por `PK` |
| `db` (*Allowed Signature Database*) | Certificados/hashes autorizados para bootloaders e artefatos EFI. | HSM de liberação auditado | Revogação imediata por inclusão em `dbx` |
| `dbx` (*Forbidden Signature Database*) | Lista negativa de bootloaders, certificados e hashes revogados. | Atualizações assinadas por `KEK` | Monotônica; proibida remoção silenciosa de revogações |
| `KERNEL_SIGNING_KEY` | Assinatura do kernel Linux LTS e política de módulos carregáveis (`module_policy_enforced`). | HSM de build reproduzível (separada de `PK`/`KEK`) | Rotação por geração de chave + revogação em `dbx`/blacklist do kernel |
| `ROOTFS_VERITY_KEY` | Assinatura da raiz Merkle (`dm-verity` root hash) do `rootfs` e manifesto do `initramfs`. | HSM de release com janela de validade explícita | Rotação vinculada a incremento de `SVN` anti-rollback |
| `RECOVERY_SIGNING_KEY` | Assinatura exclusiva da imagem e mídia externa de **`ARKHE-RECOVERY`**. | HSM isolado (domínio distinto da chave de runtime) | Revogação independente em `dbx` + validação obrigatória em `recovery_media.signature_verified` |

**Transição Criptográfica e PQC:** a especificação consome em modo estritamente *read-only* a política normativa **`AOS-PQC-TRANSITION-POLICY-v0.1`** (`docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.md` e `docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json`), prevendo compatibilidade com perfis híbridos (`Ed25519 + ML-DSA-65`) e assinatura pós-quântica baseada em `FIPS 204` (`ML-DSA`) em coordenação com `AK-PD-06`, `AOS-AUTH-001` e o perfil dedicado `docs/contracts/ARKHE-LINUX-KEY-CEREMONY-AND-UKI-PROFILE-v0.1.md` (`ARKHE-LINUX-KEY-CEREMONY-AND-UKI-PROFILE-v0.1`), sem duplicar regras PQC e sem pré-selecionar algoritmos ou âncoras concretas antes da aprovação dos gates `G0–G1`.

#### 5.2.3 Vínculo *Read-Only* e Mapeamento das 5 Chaves para `AOS-PQC-TRANSITION-POLICY-v0.1`

Este contrato estabelece vínculo normativo **estritamente *read-only* e aditivo** com `docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.md` (`AOS-PQC-TRANSITION-POLICY-v0.1`) e seu schema fechado `docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json` (JSON Schema Draft 2020-12), sem mutar nenhum schema canônico (`READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS`). Sob a janela normativa do `NIST Catalog v0.1.0`:

- `Ed25519` (`ED25519`) isolado permanece em estado **`deprecated`** até **`2027-12-31`**;
- a partir da data de corte **`2028-01-01`**, `Ed25519` isolado torna-se **`disallowed`** para `sign` (`REJECT_FAIL_CLOSED`, código `ED25519_SIGN_DISALLOWED_POST_2028`);
- a operação `verify` pós-corte de artefatos legados em `Ed25519` isolado restringe-se exclusivamente a **`legacy-use`** acompanhado de **`legacy-provenance`** verificável com emissão pré-corte (`origin_signed_date < 2028-01-01`);
- os perfis alvo autorizados pré e pós-corte são **`HYBRID_ED25519_ML_DSA_65`** (`Ed25519 + ML-DSA-65`, política `BOTH_SIGNATURES_REQUIRED_FAIL_CLOSED`) e **`ML_DSA_65`** (`ML-DSA-65 (FIPS 204)`).

<!-- BEGIN: ARKHE-LINUX-PQC-KEY-MAPPING -->
| Chave Lógica (`key_id`) | Janela Pré-Corte (`<= 2027-12-31`) | Perfil Alvo Pós-Corte `sign` (`>= 2028-01-01`) | Verificação Pós-Corte `verify` Legado (`>= 2028-01-01`) | Travas e Pendências Preservadas |
| --- | --- | --- | --- | --- |
| `ARKHE-ROOT-RELEASE-KEY` | `ED25519` (`deprecated` em transição controlada) ou `HYBRID_ED25519_ML_DSA_65` | `HYBRID_ED25519_ML_DSA_65` (`BOTH_SIGNATURES_REQUIRED_FAIL_CLOSED`) ou `ML_DSA_65` (`FIPS 204`); `ED25519` isolado `disallowed` (`ED25519_SIGN_DISALLOWED_POST_2028`) | Exclusivamente `legacy-use` com `legacy-provenance` pré-corte (`origin_signed_date < 2028-01-01`) | `KEY_CEREMONY=NOT_EXECUTED`, `TRUST_ANCHORS=NOT_SELECTED`, `IMPLEMENTATION=NOT_AUTHORIZED`, `AL-BOOT-B04` (`BLOCKED`) |
| `ARKHE-BOOT-SIGNING-KEY` | `ED25519` (`deprecated`) ou `HYBRID_ED25519_ML_DSA_65` em metadados/envelopes de boot (respeitada compatibilidade UEFI Secure Boot/PE-COFF) | `HYBRID_ED25519_ML_DSA_65` (`BOTH_SIGNATURES_REQUIRED_FAIL_CLOSED`) ou `ML_DSA_65` (`FIPS 204`) em envelopes Arkhe-OS; `ED25519` isolado `disallowed` | Exclusivamente `legacy-use` com `legacy-provenance` pré-corte (`origin_signed_date < 2028-01-01`) | `KEY_CEREMONY=NOT_EXECUTED`, `UKI_PROFILE=SPECIFIED_DRAFT`, `IMPLEMENTATION=NOT_AUTHORIZED`, `AL-BOOT-B04` / `AL-BOOT-B06` (`BLOCKED`) |
| `ARKHE-RECOVERY-SIGNING-KEY` | `ED25519` (`deprecated`) ou `HYBRID_ED25519_ML_DSA_65` no domínio isolado de mídia/imagem `ARKHE-RECOVERY` | `HYBRID_ED25519_ML_DSA_65` (`BOTH_SIGNATURES_REQUIRED_FAIL_CLOSED`) ou `ML_DSA_65` (`FIPS 204`); `ED25519` isolado `disallowed` | Exclusivamente `legacy-use` com `legacy-provenance` pré-corte (`origin_signed_date < 2028-01-01`) para mídia histórica não revogada | `KEY_CEREMONY=NOT_EXECUTED`, `RECOVERY=NOT_IMPLEMENTED`, `IMPLEMENTATION=NOT_AUTHORIZED`, `AL-BOOT-B04` / `AL-BOOT-B10` (`BLOCKED`) |
| `ARKHE-REPOSITORY-KEY` | `ED25519` (`deprecated`) ou `HYBRID_ED25519_ML_DSA_65` para metadados/proveniência de `packages.arkhe.computer` (em paridade com `ARKHE-LINUX-PACKAGING-AND-SUPPLY-CHAIN-CONTRACT-v0.1.md`) | `HYBRID_ED25519_ML_DSA_65` (`BOTH_SIGNATURES_REQUIRED_FAIL_CLOSED`) ou `ML_DSA_65` (`FIPS 204`); `ED25519` isolado `disallowed` (`ED25519_SIGN_DISALLOWED_POST_2028`) | Exclusivamente `legacy-use` com `legacy-provenance` pré-corte (`origin_signed_date < 2028-01-01`) | `KEY_CEREMONY=NOT_EXECUTED`, `IMPLEMENTATION=NOT_AUTHORIZED`, `AL-BOOT-B04` (`BLOCKED`) |
| `ARKHE-ATTESTATION-AK` | `Quote` TPM 2.0 na camada de hardware + envelope de verificação/atestação Arkhe-OS sob `ED25519` (`deprecated`) ou `HYBRID_ED25519_ML_DSA_65` (sem alegar PQC nativo em silício TPM 2.0 não homologado) | `HYBRID_ED25519_ML_DSA_65` (`BOTH_SIGNATURES_REQUIRED_FAIL_CLOSED`) ou `ML_DSA_65` (`FIPS 204`) nos envelopes de atestação/verificação Arkhe-OS; `ED25519` isolado `disallowed` | Exclusivamente `legacy-use` com `legacy-provenance` pré-corte (`origin_signed_date < 2028-01-01`) | `KEY_CEREMONY=NOT_EXECUTED`, `ATTESTATION=NOT_IMPLEMENTED`, `IMPLEMENTATION=NOT_AUTHORIZED`, `AL-BOOT-B04` / `AL-BOOT-B08` (`BLOCKED`) |
<!-- END: ARKHE-LINUX-PQC-KEY-MAPPING -->

> **Limitação Explícita de Escopo (*Fail-Closed*):** este vínculo *read-only* a `docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.md` e `docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json` preserva integralmente `KEY_CEREMONY=NOT_EXECUTED`, `TRUST_ANCHORS=NOT_SELECTED`, `IMPLEMENTATION=NOT_AUTHORIZED` e `FREEZE=NOT_AUTHORIZED`, e **mantém `AL-BOOT-B04` (cerimônia HSM/offline das 5 chaves), `AL-BOOT-B06` (perfil técnico dedicado da UKI) e `LBI-B03` em estado `BLOCKED`**, sem documento dedicado de cerimônia HSM/UKI nesta etapa.

### 5.3 UKI Integrity (`UKI_PROFILE=SPECIFIED_DRAFT`)

A seção de **UKI Integrity** exige que cada *Unified Kernel Image* seja construída e verificada como uma unidade criptográfica indivisível:

- **Unificação Atômica:** a UKI encapsula em um único binário PE/COFF assinado: o **`systemd-stub`**, o **Linux Kernel**, o **`initramfs`**, a linha de comando de boot (**`cmdline`**) e os **metadados** de identificação, versão e política do sistema.
- **Imutabilidade de Parâmetros:** parâmetros de kernel (`cmdline`) não podem ser editados livremente em tempo de boot sem invalidar a assinatura da UKI ou forçar transição para estado não verificado (`INDETERMINATE` / `REJECTED`).
- **Verificação Única e Completa:** a assinatura cobrindo toda a UKI (por `ARKHE-BOOT-SIGNING-KEY` no boot normal ou `ARKHE-RECOVERY-SIGNING-KEY` no modo de recuperação) deve ser validada antes da transferência de controle ao kernel.

### 5.4 Kernel Integrity

A seção de **Kernel Integrity** impõe endurecimento mínimo obrigatório do núcleo Linux em execução (sem gerar `.config` nesta fase: `KERNEL_CONFIG=NOT_GENERATED`, `PRODUCTION_CONFIG=NOT_GENERATED`, `KERNEL_CUSTOMIZATION=NOT_AUTHORIZED`):

- **Modo `lockdown` Obrigatório:** o kernel deve operar com `lockdown` ativo (bloqueando escrita arbitrária em memória de kernel, acesso irrestrito a `/dev/mem`, carregamento não autenticado via `kexec` e modificações em runtime que violem a fronteira kernel/usuário).
- **Módulos Assinados Obrigatórios:** somente módulos de kernel criptograficamente assinados por chave autorizada na cadeia de confiança de boot podem ser carregados pelo kernel.
- **Vedação a DKMS e Módulos de Terceiros Implícitos:** não há **nenhuma autorização implícita de DKMS** (*Dynamic Kernel Module Support*) nem de **módulos de terceiros** fora da cadeia assinada e auditada. Qualquer tentativa de carregar módulo não assinado ou compilado localmente via DKMS deve falhar fechado ou retirar o sistema de `VERIFIED_WITHIN_SCOPE`.

### 5.5 TPM Measured Boot (`TPM_PROFILE=NOT_FROZEN`, `PCR_PROFILE=SPECIFIED_DRAFT`)

A seção de **TPM Measured Boot** define os requisitos mínimos de medição criptográfica da plataforma:

- **Algoritmo Obrigatório:** todas as medições PCR e extensões de cadeia devem utilizar o banco criptográfico **`SHA-256`** (bancos legados `SHA-1` não conferem garantia normativa para `VERIFIED_WITHIN_SCOPE`).
- **Componentes Obrigatórios:** o sistema deve coletar e expor o **`Event Log`** completo da inicialização (TCG PC Client), o **`Quote`** gerado pelo TPM sobre os PCRs selecionados e a identidade/certificação da **`AK`** (`ARKHE-ATTESTATION-AK`).
- **Perfil de PCR em Rascunho Não Congelado:** fica registrado explicitamente que o perfil **`ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1`** (`docs/contracts/ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1.md`) está publicado em rascunho normativo (**`PCR_PROFILE=SPECIFIED_DRAFT`**) e **`TPM_PROFILE=NOT_FROZEN`**. Nenhum índice específico de PCR está congelado por este documento, e qualquer avaliação sob `PCR_PROFILE=SPECIFIED_DRAFT` ou `TPM_PROFILE=NOT_FROZEN` resulta obrigatoriamente em **`INDETERMINATE`** (nunca **`VERIFIED_WITHIN_SCOPE`**).

### 5.6 Attestation Protocol (`ATTESTATION=NOT_IMPLEMENTED`)

A seção de **Attestation Protocol** especifica o fluxo normativo mínimo de atestação remota independente:

1. **Desafio Anti-Replay (`nonce`):** o verificador remoto gera um `nonce` criptograficamente imprevisível e de uso único por sessão de atestação.
2. **Emissão do `Quote` Assinado pela `AK`:** o nó atestado solicita ao TPM um `Quote` cobrindo os registradores PCR definidos pelo perfil aplicável e vinculando o `nonce` recebido no campo de dados qualificadores, assinado pela `AK` (`ARKHE-ATTESTATION-AK`).
3. **Envio de Evidências Completas:** o nó transmite o `Quote`, o `Event Log` em `SHA-256`, a cadeia de certificação da `AK` e os metadados de boot exigidos pelo modelo de evidência.
4. **Verificação Independente e *Fail-Closed*:** o verificador remoto valida a assinatura da `AK`, confere a correspondência exata do `nonce` (bloqueando *replay*), reconstrói os valores esperados a partir do `Event Log` e compara contra o manifesto de integridade de referência (`docs/contracts/ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1.md`). Qualquer divergência, ausência de `nonce` ou falha de assinatura resulta em `REJECTED` ou `INDETERMINATE`.

### 5.7 Anti-Rollback Monotônico (`SVN` e `ANTI_ROLLBACK=PLATFORM_DEPENDENT`)

A proteção **Anti-Rollback** contra regressão para imagens antigas ou vulneráveis obedece simultaneamente à política monotônica (`SVN`) das variantes e à regra estrita de honestidade técnica:

1. **Versão de Segurança Monotônica (`SVN`):** cada artefato crítico (bootloader, kernel, `initramfs`, `rootfs` `dm-verity` e imagem `ARKHE-RECOVERY`) carrega um inteiro monotônico não decrescente `security_version_number` (`SVN >= 1`) coberto pela assinatura criptográfica.
2. **Armazenamento Monotônico Protegido:**
   - Em `x86_64`: índice NV monotônico do TPM 2.0 (com política de escrita autenticada) e/ou variáveis UEFI autenticadas protegidas por `KEK`/`dbx` e metadados SBAT.
   - Em `ARM64`: índice NV do TPM 2.0 / fTPM ou contadores monotônicos protegidos por hardware (`OTP fuses` / RPMB autenticado pela RoT).
3. **Regra de Promoção Segura (Anti-Brick):** o piso monotônico armazenado em hardware só pode ser avançado **após** a confirmação de boot saudável (`BOOT_VERIFIED` e alcance estável do estado `OPERATIONAL`).
4. **Regra *Fail-Closed* em Downgrade ou Falha de Leitura:** se `artifact.SVN < stored_min_svn` ou se o contador monotônico exigido pela variante estiver ausente/corrompido/ilegível, o boot transita obrigatoriamente para `BOOT_BLOCKED` com código de falha explícito (`BOOTLOADER_SIGNATURE_INVALID`, `KERNEL_SIGNATURE_INVALID`, `INITRAMFS_INTEGRITY_FAILED` ou `ROOTFS_INTEGRITY_FAILED`).
5. **Regra Explícita *Fail-Closed* na Ausência de Suporte de Hardware:** o controle anti-rollback é classificado como `ANTI_ROLLBACK=PLATFORM_DEPENDENT`; sempre que **não houver contador monotônico validado em hardware/plataforma**, o estado de anti-rollback na evidência e no veredito **deve ser marcado explicitamente como `NOT_ENFORCED`**. É proibido simular proteção anti-rollback apenas em arquivo mutável no disco ou reportá-la como ativa sem ancoragem em hardware validado.

### 5.8 Recovery (`ARKHE-RECOVERY`, `RECOVERY=NOT_IMPLEMENTED` e Paridade `AOS-RECOVERY-001`)

A seção de **Recovery** estabelece os requisitos de sobrevivência, isolamento e paridade do ambiente **`ARKHE-RECOVERY`**:

- **Independência Total:** o modo de recuperação (`RECOVERY_BOOTED` / `ARKHE-RECOVERY`) deve funcionar de forma **totalmente independente de rede**, **independente de `AGI.go`** e **independente do `Arkhe Governance Runtime`**.
- **Assinatura e Isolamento Próprios:** a imagem interna ou mídia externa de recuperação deve ser assinada exclusivamente por `ARKHE-RECOVERY-SIGNING-KEY` / `RECOVERY_SIGNING_KEY` (`recovery_media.external_signed_media_supported = true` e `recovery_media.signature_verified = true` em `AOS-HW-001`). Mídia não assinada ou adulterada é rejeitada com `BOOT_BLOCKED`.
- **Chave Fora do Volume e Não-Escalonamento:** em conformidade com `AOS-HW-001` (`§3.5`), a chave de recuperação de volumes `LUKS2` jamais reside no mesmo volume protegido (`storage.recovery_key_off_volume = true`). Inicializar em `RECOVERY_BOOTED` nunca equivale a `VERIFIED_WITHIN_SCOPE` para a operação normal do sistema.
- **Imutabilidade de `BOOT_BLOCKED` e Paridade Estrita com `AOS-RECOVERY-001.schema.json`:**
  - O estado `BOOT_BLOCKED` é **terminal** (`allowed_transitions["BOOT_BLOCKED"] == []`).
  - **15 Estados do OS (`OsState`):** `POWERED_OFF`, `FIRMWARE_INITIALIZING`, `BOOT_VALIDATING`, `BOOT_BLOCKED`, `KERNEL_INITIALIZING`, `INITRAMFS_ACTIVE`, `ROOT_VALIDATING`, `TRUST_INITIALIZING`, `SYSTEM_STARTING`, `OPERATIONAL`, `DEGRADED`, `CONTAINMENT`, `RECOVERY`, `SHUTTING_DOWN`, `HALTED`.
  - **Estágios Determinísticos (`R0–R8`):** `R0_FREEZE_DISPATCH`, `R1_VALIDATE_LEDGER_CHECKPOINT`, `R2_REBUILD_PROJECTION`, `R3_ENUMERATE_PENDING`, `R4_QUERY_RECEIVER`, `R5_EVALUATE_PROFILE`, `R6_DECIDE_RECONCILIATION`, `R7_RECORD_EVENTS`, `R8_RELEASE_OR_HALT`.
  - **Critérios de Promoção e Falha:** `UNCONFIRMED -> COMPLETED` exige `C1–C11`; marcação de `FAILED` exige `F1–F7`; `PARTIAL` permanece distinto de `FAILED`.
  - **Política de Idempotência (`IdempotencyMode`):** `IDEMPOTENT_NATIVE`, `IDEMPOTENT_KEYED`, `NON_IDEMPOTENT`, `UNKNOWN_FAIL_CLOSED`.

---

<!-- BEGIN: ARKHE-RECOVERY-INDEPENDENCE -->
#### 5.8.1 Independência Absoluta de `P8 AGI.go` (`AL-I10`)

`ARKHE-RECOVERY` é o ambiente mínimo de recuperação do Arkhe-Linux projetado para operar de forma **estritamente independente de `P8 AGI.go`** (`AGI.go`):

1. **Zero Dependência de Runtime de `P8 AGI.go`:** `ARKHE-RECOVERY` **não depende** de `P8 AGI.go`, de binários, bibliotecas, daemons, agentes cognitivos, APIs de inferência ou decisões produzidas por `AGI.go` para inicializar, verificar mídia assinada, inspecionar WAL/ledger ou conduzir a reconciliação.
2. **Isolamento de Falha e Quarentena:** mesmo que `P8 AGI.go` esteja corrompido, indisponível, revogado ou em estado `CONTAINMENT`, `ARKHE-RECOVERY` deve permanecer inicializável e funcional em modo determinístico local.
3. **Superfície Mínima Verificável:** `ARKHE-RECOVERY` exige mídia/imagem externa assinada (`external_signed_media_supported = true`, `signature_verified = true` com `RECOVERY_SIGNING_KEY`), chave de recuperação fora do volume (`recovery_key_off_volume = true`) e o fluxo determinístico `AOS-RECOVERY-001`.
4. **Proibição de Decisão Autônoma Não Auditada e Bypass:** nenhuma ação em `ARKHE-RECOVERY` pode delegar autoridade a `P8 AGI.go`, executar *retry* cego (`blind_retry_attempted = false`) nem saltar diretamente de `BOOT_BLOCKED` para `OPERATIONAL` ou de `BOOT_VALIDATING` para `OPERATIONAL` pulando validação de kernel/initramfs/root/trust.
<!-- END: ARKHE-RECOVERY-INDEPENDENCE -->

- **Transições de Entrada em `RECOVERY`:** permitidas somente a partir de `ROOT_VALIDATING`, `DEGRADED` ou `CONTAINMENT` (`RecoveryRequest.source_os_state` em `{ROOT_VALIDATING, DEGRADED, CONTAINMENT, RECOVERY}`); saídas de `RECOVERY` permitidas somente para `OPERATIONAL` (após reconciliação verificada) ou `HALTED` (`RecoveryReport.recommended_os_state`). `BOOT_BLOCKED` e `HALTED` permanecem estados terminais (`[]`).

---

## 6. Invariantes Normativos

### 6.1 Invariantes de Integridade de Boot (`AL-BOOT-I01` .. `AL-BOOT-I12`)

| Invariante | Nome Curto | Regra Normativa *Fail-Closed* |
| --- | --- | --- |
| `AL-BOOT-I01` | **Separação Estrita de Garantias** | Preservar integralmente `Boot verification ≠ Measured boot ≠ Remote attestation`; nenhuma das três propriedades pode ser inferida automaticamente a partir das demais. |
| `AL-BOOT-I02` | **Disciplina *Fail-Closed* sob Incerteza** | Qualquer ausência, truncamento, corrupção ou indeterminação em evidência obrigatória impede `VERIFIED_WITHIN_SCOPE` e impõe `INDETERMINATE`, `REJECTED` ou `RECOVERY_REQUIRED`. |
| `AL-BOOT-I03` | **Integridade da Cadeia de Confiança UKI** | Todo elo da cadeia lógica (`UEFI Firmware` -> `First-Stage Bootloader (shim)` -> `Second-Stage Bootloader` -> `Signed Unified Kernel Image` -> `Linux Kernel` -> `Initramfs` -> `Root Filesystem` -> `Essential Services`) deve ser verificável sem saltos implícitos, reconhecendo que `shim + segundo estágio` ainda não foi compilada nem homologada. |
| `AL-BOOT-I04` | **Preservação Não-Destrutiva de Variáveis UEFI** | A gestão das variáveis UEFI (`PK`, `KEK`, `db`, `dbx`, `BootOrder`, `Boot####`) deve preservar chaves OEM e certificados Microsoft existentes, sendo proibida substituição ou remoção destrutiva de âncoras OEM/Microsoft. |
| `AL-BOOT-I05` | **Separação de Papéis na Hierarquia de 5 Chaves** | As chaves `ARKHE-ROOT-RELEASE-KEY`, `ARKHE-BOOT-SIGNING-KEY`, `ARKHE-RECOVERY-SIGNING-KEY`, `ARKHE-REPOSITORY-KEY` e `ARKHE-ATTESTATION-AK` devem manter escopos disjuntos; é proibido reutilizar uma chave fora de seu papel normativo. |
| `AL-BOOT-I06` | **Unificação e Assinatura Atômica da UKI** | A *Unified Kernel Image* deve vincular de forma atômica e assinada o kernel Linux, o `initramfs`, a linha de comando (`cmdline`) e os metadados de versão/integridade, impedindo parâmetros mutáveis fora da assinatura. |
| `AL-BOOT-I07` | **Integridade Estrita do Kernel Linux** | O kernel em operação deve operar sob `lockdown` ativo com exigência obrigatória de módulos assinados, sem autorização implícita de DKMS ou módulos de terceiros não confiáveis. |
| `AL-BOOT-I08` | **Medição TPM em `SHA-256` e Perfil PCR Não Congelado** | A medição de boot deve usar exclusivamente o banco `SHA-256` com `Event Log`, `Quote` e `AK`, registrando explicitamente que `ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1` (`docs/contracts/ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1.md`) permanece em rascunho não congelado (`PCR_PROFILE=SPECIFIED_DRAFT` e `TPM_PROFILE=NOT_FROZEN`), resultando em `INDETERMINATE` e nunca em `VERIFIED_WITHIN_SCOPE`. |
| `AL-BOOT-I09` | **Atestação Remota com Anti-Replay Vinculado a `nonce`** | Toda atestação remota exige `nonce` fresco de desafio vinculado criptograficamente ao `Quote` assinado pela `AK`; respostas sem `nonce` correspondente ou com `Quote` reutilizado são rejeitadas (`REJECTED`). |
| `AL-BOOT-I10` | **Honestidade Epistêmica em Anti-Rollback** | Sempre que não houver contador monotônico validado em hardware/plataforma, o controle anti-rollback deve ser marcado explicitamente como `NOT_ENFORCED`, sendo proibido reivindicar proteção anti-rollback efetiva. |
| `AL-BOOT-I11` | **Independência Total do Modo de Recuperação** | O ambiente de recuperação (`RECOVERY_BOOTED`) deve ser completamente independente de rede, de `AGI.go` e do `Arkhe Governance Runtime`, mantendo integridade própria assinada por `ARKHE-RECOVERY-SIGNING-KEY`. |
| `AL-BOOT-I12` | **Vedação a Alegações Prematuras e Preservação de Travas** | É proibido remover ou adulterar qualquer uma das travas de status ou declarar `.config` gerado, ISO gerada, instalador gerado, perfil TPM/PCR congelado, implementação autorizada ou freeze autorizado antes dos gates formais. |

### 6.2 Invariantes de Paridade `ARKHE-LINUX <-> AOS-HW/BOOT/RECOVERY` (`LBI-I01..LBI-I10`)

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

### 6.3 Alinhamento com Invariantes `AL-I01..AL-I12` (`ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1.md`)

| ID | Invariante | Regra Verificável (*Fail-Closed*) |
| --- | --- | --- |
| `AL-I01` | **Cadeia de boot verificada e *fail-closed*** | Toda inicialização sob `AOS-BOOT-001` parte de `BOOT_VALIDATING` e nunca converte falha de UEFI Secure Boot, assinatura de bootloader/kernel, integridade de initramfs/rootfs ou TPM obrigatório em inicialização normal silenciosa; falhas obrigatórias impõem `BOOT_BLOCKED`. |
| `AL-I10` | **Recuperação independente de `P8 AGI.go`** | `ARKHE-RECOVERY` é definido como ambiente mínimo estritamente independente de `P8 AGI.go` (`AGI.go`); a indisponibilidade, falha ou quarentena de `P8 AGI.go` jamais impede o boot, a autenticação ou a execução determinística de `ARKHE-RECOVERY`. |
| `AL-I12` | **Anti-rollback monotônico e governança de chaves** | Toda rotação de chaves e atualização de componentes de boot exige âncora monotônica anti-rollback (`dbx`/SBAT/contador TPM NV) e revogação auditável; qualquer tentativa de downgrade ou chave revogada resulta em `BOOT_BLOCKED`. |

---

## 7. Máquina de Estados (9 Estados Obrigatórios)

O ciclo de avaliação de integridade de boot do `ARKHE-LINUX` possui exatamente **9 estados normativos**:

| # | Estado Normativo | Semântica e Condição de Entrada | Regra *Fail-Closed* |
| --- | --- | --- | --- |
| 1 | `UNVERIFIED` | Estado inicial padrão antes da conclusão de qualquer verificação criptográfica ou coleta de evidências. | Nunca pode ser tratado como apto para carga confiável. |
| 2 | `VERIFIED_BOOT_CHAIN` | A cadeia local de boot verificado (`Boot verification`) foi validada com sucesso até a UKI e o kernel, sem implicar medição TPM ou atestação remota concluída. | Preserva `Boot verification ≠ Measured boot ≠ Remote attestation`. |
| 3 | `MEASURED_BOOT_AVAILABLE` | Evidências de medição TPM (`SHA-256`, `Event Log`, `Quote` e `AK`) estão disponíveis e estruturalmente íntegras para inspeção. | Não equivale sozinho a `VERIFIED_WITHIN_SCOPE` sem política e atestação dentro do escopo. |
| 4 | `VERIFIED_WITHIN_SCOPE` | Todas as propriedades obrigatórias aplicáveis ao escopo (cadeia de boot verificada, medição TPM coerente, atestação válida quando exigida e ausência de violações bloqueantes) foram verificadas com evidência completa. | Bloqueado imediatamente diante de qualquer incerteza ou ausência de evidência obrigatória. |
| 5 | `INDETERMINATE` | Evidência obrigatória ausente, incompleta, perfil não congelado (`PCR_PROFILE=SPECIFIED_DRAFT` ou `TPM_PROFILE=NOT_FROZEN`) ou impossibilidade técnica de confirmar ou refutar uma propriedade obrigatória. | Impede `VERIFIED_WITHIN_SCOPE`; exige tratamento conservador pela política. |
| 6 | `REJECTED` | Violação explícita detectada (assinatura inválida, `dbx` revogado, `nonce` divergente/replay, `Quote` adulterado, violação de `lockdown` ou módulo não assinado). | Bloqueia execução normal confiável e registra evidência de rejeição. |
| 7 | `RECOVERY_REQUIRED` | Falha crítica na cadeia de boot operacional ou estado corrompido que exige intervenção via ambiente de recuperação isolado. | Impede inicialização operacional normal até recuperação verificada. |
| 8 | `RECOVERY_BOOTED` | Sistema inicializado no modo de recuperação assinado por `ARKHE-RECOVERY-SIGNING-KEY`, totalmente independente de rede, `AGI.go` e `Arkhe Governance Runtime`. | Isolado do modo operacional normal; nunca confere `VERIFIED_WITHIN_SCOPE`. |
| 9 | `QUARANTINED` | Sistema isolado após violação grave ou persistente (ex.: comprometimento suspeito de integridade, falha repetida de atestação ou tentativa de rollback bloqueada), impedindo participação em operações confiáveis. | Exige investigação forense e re-homologação antes de sair da quarentena. |

---

## 8. Critérios de Aceitação (`BOOT-AT-001` .. `BOOT-AT-018` — Todos em `NOT_RUN`)

Os **18 critérios de aceitação** abaixo definem a suíte de verificação futura necessária para homologação da fase de boot. Todos permanecem explicitamente em **`NOT_RUN`** (`TESTS=NOT_RUN`) até execução real, independente e reproduzível:

| ID | Critério de Aceitação Normativo | Propriedade / Invariante Alvo | Status |
| --- | --- | --- | --- |
| `BOOT-AT-001` | Validar preservação da separação `Boot verification ≠ Measured boot ≠ Remote attestation` nos relatórios de veredito. | `AL-BOOT-I01` | `NOT_RUN` |
| `BOOT-AT-002` | Comprovar que ausência ou incerteza em qualquer evidência obrigatória bloqueia `VERIFIED_WITHIN_SCOPE` e produz `INDETERMINATE`, `REJECTED` ou `RECOVERY_REQUIRED`. | `AL-BOOT-I02` | `NOT_RUN` |
| `BOOT-AT-003` | Verificar encadeamento completo e determinístico da cadeia UKI desde `UEFI Firmware` até `Essential Services`. | `AL-BOOT-I03` | `NOT_RUN` |
| `BOOT-AT-004` | Confirmar validação de `PK`, `KEK`, `db`, `dbx`, `BootOrder` e `Boot####` preservando chaves OEM e certificados Microsoft sem apagamento destrutivo. | `AL-BOOT-I04` | `NOT_RUN` |
| `BOOT-AT-005` | Rejeitar artefatos revogados presentes em `dbx` antes da transferência de controle de boot. | `AL-BOOT-I04` | `NOT_RUN` |
| `BOOT-AT-006` | Validar separação estrita de escopos entre as 5 chaves (`ARKHE-ROOT-RELEASE-KEY`, `ARKHE-BOOT-SIGNING-KEY`, `ARKHE-RECOVERY-SIGNING-KEY`, `ARKHE-REPOSITORY-KEY`, `ARKHE-ATTESTATION-AK`). | `AL-BOOT-I05` | `NOT_RUN` |
| `BOOT-AT-007` | Verificar que `ARKHE-REPOSITORY-KEY` e `ARKHE-ATTESTATION-AK` são rejeitadas caso usadas para assinar UKI ou imagem de boot. | `AL-BOOT-I05` | `NOT_RUN` |
| `BOOT-AT-008` | Comprovar que mutação em kernel, `initramfs`, `cmdline` ou metadados invalida a assinatura da `Signed Unified Kernel Image`. | `AL-BOOT-I06` | `NOT_RUN` |
| `BOOT-AT-009` | Verificar ativação efetiva de `lockdown` no kernel Linux em runtime durante boot verificado. | `AL-BOOT-I07` | `NOT_RUN` |
| `BOOT-AT-010` | Comprovar bloqueio de carregamento de módulos não assinados, módulos DKMS locais ou módulos de terceiros sem autorização explícita. | `AL-BOOT-I07` | `NOT_RUN` |
| `BOOT-AT-011` | Verificar coleta de medições TPM em banco `SHA-256` com `Event Log` completo e reconstrução determinística contra `Quote`. | `AL-BOOT-I08` | `NOT_RUN` |
| `BOOT-AT-012` | Confirmar rejeição ou classificação `INDETERMINATE` quando `ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1` não estiver congelado ou houver lacuna no `Event Log`. | `AL-BOOT-I08`, `AL-BOOT-I02` | `NOT_RUN` |
| `BOOT-AT-013` | Validar protocolo de atestação remota com `nonce` fresco vinculado ao `Quote` assinado pela `AK` (`ARKHE-ATTESTATION-AK`). | `AL-BOOT-I09` | `NOT_RUN` |
| `BOOT-AT-014` | Comprovar rejeição imediata (`REJECTED`) diante de replay de `Quote` antigo ou divergência de `nonce`. | `AL-BOOT-I09` | `NOT_RUN` |
| `BOOT-AT-015` | Verificar que ausência de contador monotônico em hardware/plataforma reporta explicitamente `NOT_ENFORCED` para anti-rollback. | `AL-BOOT-I10` | `NOT_RUN` |
| `BOOT-AT-016` | Verificar bloqueio de downgrade de imagem quando contador monotônico validado em hardware/plataforma estiver presente e ativo. | `AL-BOOT-I10` | `NOT_RUN` |
| `BOOT-AT-017` | Comprovar inicialização e operação completa do modo de recuperação (`RECOVERY_BOOTED`) sem rede, sem `AGI.go` e sem `Arkhe Governance Runtime`, assinado por `ARKHE-RECOVERY-SIGNING-KEY`. | `AL-BOOT-I11` | `NOT_RUN` |
| `BOOT-AT-018` | Validar todas as transições permitidas e proibidas dos 9 estados da máquina de estados, incluindo transição para `QUARANTINED` sob violação persistente. | `AL-BOOT-I02`, `AL-BOOT-I12` | `NOT_RUN` |

---

## 9. Modelo de Evidência (19 Campos Obrigatórios)

Toda avaliação, auditoria ou veredito de integridade de boot do `ARKHE-LINUX` deve registrar os **19 campos obrigatórios** abaixo (ausência de qualquer campo obrigatório impede `VERIFIED_WITHIN_SCOPE`):

| # | Campo de Evidência | Tipo / Conteúdo Normativo | Regra *Fail-Closed* |
| --- | --- | --- | --- |
| 1 | `evidence_schema_version` | Identificador da versão do modelo de evidência vinculado ao contrato. | Ausente ou desconhecido -> `INDETERMINATE`. |
| 2 | `boot_session_id` | Identificador único e imutável da sessão de inicialização avaliada. | Ausente ou reutilizado indevidamente -> `REJECTED`. |
| 3 | `timestamp_utc` | Marca temporal em UTC da coleta/emissão do pacote de evidências. | Ausente ou malformado -> `INDETERMINATE`. |
| 4 | `platform_identity_ref` | Referência de identidade da plataforma/firmware (sem vincular hardware proprietário não homologado). | Ausente -> `INDETERMINATE`. |
| 5 | `uefi_secure_boot_state` | Estado reportado de UEFI Secure Boot e modo de implantação (`UserMode` / `SetupMode` / `AuditMode`). | Inativo ou desconhecido -> impede `VERIFIED_WITHIN_SCOPE`. |
| 6 | `uefi_trust_variables_digest` | Resumo `SHA-256` do estado auditado de `PK`, `KEK`, `db`, `dbx`, `BootOrder` e `Boot####` com sinalização de preservação OEM/Microsoft. | Ausente ou violação OEM/Microsoft -> `INDETERMINATE` / `REJECTED`. |
| 7 | `bootloader_chain_status` | Estado de verificação de `First-Stage Bootloader (shim)` e `Second-Stage Bootloader` (incluindo versão e hash). | Não verificado ou não homologado -> impede `VERIFIED_WITHIN_SCOPE`. |
| 8 | `uki_digest_sha256` | Resumo `SHA-256` canônico da `Signed Unified Kernel Image` executada. | Divergente ou ausente -> `REJECTED` / `INDETERMINATE`. |
| 9 | `uki_signer_key_id` | Identificador da chave que assinou a UKI (`ARKHE-BOOT-SIGNING-KEY` ou `ARKHE-RECOVERY-SIGNING-KEY`). | Chave fora do papel autorizado -> `REJECTED`. |
| 10 | `kernel_cmdline_effective` | Linha de comando efetiva do kernel embutida na UKI e verificada em runtime. | Divergência entre UKI e runtime -> `REJECTED`. |
| 11 | `kernel_lockdown_mode` | Modo efetivo de `lockdown` do kernel Linux (`integrity` / `confidentiality` / `none`). | `none` ou desconhecido -> impede `VERIFIED_WITHIN_SCOPE`. |
| 12 | `kernel_module_enforcement_state` | Estado da exigência de módulos assinados e confirmação de ausência de DKMS/terceiros não autorizados. | Relaxado ou módulo não assinado -> `REJECTED`. |
| 13 | `rootfs_integrity_state` | Estado de verificação de integridade do `Root Filesystem` montado. | Não verificado -> impede `VERIFIED_WITHIN_SCOPE`. |
| 14 | `tpm_hash_bank` | Algoritmo de banco PCR utilizado na medição (exigido `SHA-256`). | Diferente de `SHA-256` ou ausente -> impede `VERIFIED_WITHIN_SCOPE`. |
| 15 | `tpm_pcr_profile_ref` | Referência ao perfil de PCR aplicado (`ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1` em `docs/contracts/ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1.md` sob status `SPECIFIED_DRAFT`). | `PCR_PROFILE=SPECIFIED_DRAFT` ou `TPM_PROFILE=NOT_FROZEN` -> `INDETERMINATE` (nunca `VERIFIED_WITHIN_SCOPE`). |
| 16 | `tpm_event_log_digest_sha256` | Resumo `SHA-256` e integridade estrutural do `Event Log` TCG coletado. | Truncado, corrompido ou ausente -> `INDETERMINATE` / `REJECTED`. |
| 17 | `attestation_quote_envelope` | Envelope contendo `Quote`, `nonce` anti-replay vinculado, assinatura da `AK` (`ARKHE-ATTESTATION-AK`) e cadeia de certificação da `AK`. | `nonce` ausente/divergente ou assinatura inválida -> `REJECTED`. |
| 18 | `anti_rollback_status` | Estado explícito do controle anti-rollback (`ENFORCED` somente com contador monotônico validado em hardware; caso contrário obrigatoriamente `NOT_ENFORCED`). | Alegação sem contador monotônico validado -> `REJECTED`. |
| 19 | `boot_integrity_state` | Estado resultante da máquina de estados (`UNVERIFIED`, `VERIFIED_BOOT_CHAIN`, `MEASURED_BOOT_AVAILABLE`, `VERIFIED_WITHIN_SCOPE`, `INDETERMINATE`, `REJECTED`, `RECOVERY_REQUIRED`, `RECOVERY_BOOTED` ou `QUARANTINED`). | Qualquer valor fora dos 9 estados -> `REJECTED`. |

---

## 10. Modelo de Ameaças STRIDE (`LBI-TM-01..LBI-TM-08`) e Limitações Explícitas (`AL-BOOT-L01..AL-BOOT-L09`)

### 10.1 Modelo de Ameaças STRIDE (`LBI-TM-01..LBI-TM-08`)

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

### 10.2 Limitações Explícitas (9 Limitações)

| # | ID | Limitação Explícita |
| --- | --- | --- |
| 1 | `AL-BOOT-L01` | **Contrato Puramente Documental:** este documento especifica requisitos normativos, mas não implementa código, scripts de build, `.config` de kernel, ISO ou instalador. |
| 2 | `AL-BOOT-L02` | **`shim + segundo estágio` Não Compilados nem Homologados:** a cadeia de carregadores de primeiro e segundo estágio ainda não foi compilada, assinada ou homologada em hardware real ou virtualizado. |
| 3 | `AL-BOOT-L03` | **Perfil PCR em Rascunho Não Congelado:** `ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1` (`docs/contracts/ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1.md`) permanece em rascunho não congelado (`PCR_PROFILE=SPECIFIED_DRAFT`, `TPM_PROFILE=NOT_FROZEN`), resultando em `INDETERMINATE` e impedindo `VERIFIED_WITHIN_SCOPE` nesta versão. |
| 4 | `AL-BOOT-L04` | **Ausência de Verificação de Firmware Proprietário Interno:** o contrato não audita o código-fonte interno de firmwares fechados (UEFI OEM, Intel ME, AMD PSP ou EC), dependendo das superfícies expostas por UEFI/TPM. |
| 5 | `AL-BOOT-L05` | **Anti-Rollback Dependente de Plataforma:** em plataformas sem contador monotônico validado em hardware, o anti-rollback permanece obrigatoriamente `NOT_ENFORCED` (`ANTI_ROLLBACK=PLATFORM_DEPENDENT`). |
| 6 | `AL-BOOT-L06` | **Cobertura Limitada a Ataques Físicos Avançados de Hardware:** ataques físicos invasivos ao barramento LPC/SPI do TPM (*interposer*), cold-boot ou decapsulamento de silício estão fora da garantia isolada de software deste contrato. |
| 7 | `AL-BOOT-L07` | **Atestação Remota Não Implementada:** o verificador remoto, a infraestrutura de emissão de `nonce` e o serviço de validação de cadeia de `AK` ainda não foram implementados (`ATTESTATION=NOT_IMPLEMENTED`). |
| 8 | `AL-BOOT-L08` | **Modo de Recuperação Não Implementado:** o ambiente isolado de recuperação (`RECOVERY_BOOTED`) ainda não possui imagem assinada nem procedimento operacional testado (`RECOVERY=NOT_IMPLEMENTED`). |
| 9 | `AL-BOOT-L09` | **Suíte de Aceitação Não Executada:** todos os 18 critérios `BOOT-AT-001..BOOT-AT-018` permanecem em `NOT_RUN` (`TESTS=NOT_RUN`), sem evidência empírica de homologação (`HOMOLOGATION=NOT_ESTABLISHED`). |

---

## 11. Bloqueios Pendentes da Fase de Boot (`AL-BOOT-B01..AL-BOOT-B12`, `Bloqueio #1–#4` e `LBI-B01..LBI-B08`)

### 11.1 Bloqueios da Fase de Boot UKI / Atestação (`AL-BOOT-B01..AL-BOOT-B12`)

| # | Bloqueio | Descrição Objetiva da Condição Bloqueante | Trava Associada | Status |
| --- | --- | --- | --- | --- |
| 1 | `AL-BOOT-B01` | Aprovação formal deste contrato normativo (`AL-BOOT-I01..AL-BOOT-I12`) e da separação `Boot verification ≠ Measured boot ≠ Remote attestation`. | `CONTRACT=SPECIFIED_DRAFT` | `BLOCKED` |
| 2 | `AL-BOOT-B02` | Especificação e revisão do manifesto de integridade de referência (`docs/contracts/ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1.md` e `docs/contracts/ARKHE-LINUX-BOOT-RIM-v0.1.schema.json`, publicados em rascunho normativo; aguarda revisão de segurança e congelamento). | `RIM_SCHEMA=SPECIFIED_DRAFT` / `IMPLEMENTATION=NOT_AUTHORIZED` | `SPECIFIED_DRAFT` |
| 3 | `AL-BOOT-B03` | Revisão de segurança e congelamento formal de `ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1` (`docs/contracts/ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1.md` publicado em rascunho normativo `PCR_PROFILE=SPECIFIED_DRAFT`) em banco `SHA-256`. | `PCR_PROFILE=SPECIFIED_DRAFT` / `TPM_PROFILE=NOT_FROZEN` | `BLOCKED` |
| 4 | `AL-BOOT-B04` | Definição de cerimônia de chaves, política HSM/offline e revogação para a hierarquia de 5 chaves (`ARKHE-ROOT-RELEASE-KEY` .. `ARKHE-ATTESTATION-AK`), com rascunho normativo em `docs/contracts/ARKHE-LINUX-KEY-CEREMONY-AND-UKI-PROFILE-v0.1.md` alinhado *read-only* a `AOS-PQC-TRANSITION-POLICY-v0.1` (aguarda execução auditada da cerimônia e aprovação de governança). | `KEY_HIERARCHY=SPECIFIED_DRAFT` | `BLOCKED` |
| 5 | `AL-BOOT-B05` | Compilação reproduzível, auditoria de assinatura e homologação da combinação `shim + segundo estágio` preservando chaves OEM e certificados Microsoft. | `BOOT_CHAIN=NOT_IMPLEMENTED` / `HOMOLOGATION=NOT_ESTABLISHED` | `BLOCKED` |
| 6 | `AL-BOOT-B06` | Fechamento do perfil técnico completo da UKI (`Signed Unified Kernel Image`) unificando kernel, `initramfs`, `cmdline` e metadados, com rascunho normativo em `docs/contracts/ARKHE-LINUX-KEY-CEREMONY-AND-UKI-PROFILE-v0.1.md` vinculado a `ARKHE-LINUX-BOOT-RIM-v0.1.schema.json` (aguarda revisão e homologação). | `UKI_PROFILE=SPECIFIED_DRAFT` | `BLOCKED` |
| 7 | `AL-BOOT-B07` | Autorização formal de linha de base de kernel com `lockdown`, módulos assinados e vedação a DKMS/terceiros antes de qualquer geração de `.config`. | `KERNEL_CONFIG=NOT_GENERATED` / `KERNEL_CUSTOMIZATION=NOT_AUTHORIZED` | `BLOCKED` |
| 8 | `AL-BOOT-B08` | Implementação e verificação independente do protocolo de atestação remota (`nonce` anti-replay + `Quote` assinado por `AK` + reconstrução de `Event Log`). | `ATTESTATION=NOT_IMPLEMENTED` | `BLOCKED` |
| 9 | `AL-BOOT-B09` | Qualificação de suporte de contador monotônico por plataforma alvo e verificação do marcador `NOT_ENFORCED` na ausência de suporte em hardware. | `ANTI_ROLLBACK=PLATFORM_DEPENDENT` | `BLOCKED` |
| 10 | `AL-BOOT-B10` | Especificação detalhada, construção e teste do modo de recuperação independente de rede, `AGI.go` e `Arkhe Governance Runtime`. | `RECOVERY=NOT_IMPLEMENTED` | `BLOCKED` |
| 11 | `AL-BOOT-B11` | Execução independente e auditável de todos os 18 critérios de aceitação `BOOT-AT-001..BOOT-AT-018` com evidência completa nos 19 campos. | `TESTS=NOT_RUN` | `BLOCKED` |
| 12 | `AL-BOOT-B12` | Decisão explícita de governança autorizando geração de artefatos (`ISO`, `INSTALLER`), implementação operacional e congelamento (*freeze*) após fechamento de `AL-BOOT-B01..AL-BOOT-B11`. | `ISO=NOT_GENERATED` / `INSTALLER=NOT_GENERATED` / `FREEZE=NOT_AUTHORIZED` | `BLOCKED` |

### 11.2 Bloqueios de Integração de Hardware / `AOS-HW/BOOT/RECOVERY` (`LBI-B01..LBI-B08`)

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
| `LBI-B03` | Cerimônia offline de chaves (`PK`/`KEK`/`db`/`dbx`/kernel/recovery) e perfil PQC (`ARKHE-LINUX-KEY-CEREMONY-AND-UKI-PROFILE-v0.1` + `AOS-PQC-TRANSITION-POLICY-v0.1` *read-only*) | `AK-PD-06`, `BAS-ADR-007`, `AOS-PQC-TRANSITION-POLICY-v0.1` | `BLOCKED` |
| `LBI-B04` | Seleção de índices de PCR, *hash banks* e formato de *event log* | `AK-PD-04`, `AK-PD-05`, `BAS-ADR-005` | `BLOCKED` |
| `LBI-B05` | Implementação e auditoria de `/usr/bin/arkhe-verify --boot-check` | `arkhe-boot-verify.service`, Gate `G1` | `BLOCKED` |
| `LBI-B06` | Implementação verificada de anti-rollback monotônico (`x86_64` e `ARM64`) | `AOS-BOOT-001`, Gate `G10` | `BLOCKED` |
| `LBI-B07` | Execução em hardware das fixtures `AOS-FX-025`, `AOS-FX-027` e `AOS-FX-031..034` | Gates `G1–G2`, `AOS-I20` | `BLOCKED` |
| `LBI-B08` | Relatório de homologação e reprodução independente | Gates `G11–G12`, `AOS-I20` | `BLOCKED` |

---

## 12. Próximo Documento Recomendado e Veredito Final

- **Manifesto de Integridade de Referência (RIM) Publicado em Rascunho Normativo:** **`ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1`** (`docs/contracts/ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1.md`) — formaliza a estrutura do RIM para replay determinístico de `Event Log` TPM 2.0 `SHA-256` e verificação de `Quote` com `nonce` de desafio e `AK`, vinculado ao perfil `ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1` (`docs/contracts/ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1.md`, `PCR_PROFILE=SPECIFIED_DRAFT`, `TPM_PROFILE=NOT_FROZEN`), preservando todas as travas de não-autorização até o encerramento formal dos bloqueios `AL-BOOT-B01..AL-BOOT-B12`, `Bloqueio #1`–`Bloqueio #4` e `LBI-B01..LBI-B08`.
- **Documento:** `ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1` (`Normative Security Contract`)
- **Sistema / Domínio:** `ARKHE-LINUX` — `Boot Integrity, Verified Boot, Measured Boot and Recovery`
- **Travas de Status Vigentes:** `CONTRACT=SPECIFIED_DRAFT`, `KERNEL_BASELINE=NOT_FROZEN`, `BOOT_CHAIN=NOT_IMPLEMENTED`, `UKI_PROFILE=SPECIFIED_DRAFT`, `KEY_HIERARCHY=SPECIFIED_DRAFT`, `KEY_CEREMONY=NOT_EXECUTED`, `TRUST_ANCHORS=NOT_SELECTED`, `TPM_PROFILE=NOT_FROZEN`, `PCR_PROFILE=SPECIFIED_DRAFT`, `ATTESTATION=NOT_IMPLEMENTED`, `ANTI_ROLLBACK=PLATFORM_DEPENDENT`, `RECOVERY=NOT_IMPLEMENTED`, `TESTS=NOT_RUN`, `HOMOLOGATION=NOT_ESTABLISHED`, `KERNEL_CONFIG=NOT_GENERATED`, `PRODUCTION_CONFIG=NOT_GENERATED`, `ISO=NOT_GENERATED`, `INSTALLER=NOT_GENERATED`, `KERNEL_CUSTOMIZATION=NOT_AUTHORIZED`, `IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED`.
- **Critérios de Aceitação:** `BOOT-AT-001..BOOT-AT-018` (`NOT_RUN`).
- **Bloqueios da Fase de Boot:** `AL-BOOT-B01..AL-BOOT-B12` (`BLOCKED`), `Bloqueio #1`–`Bloqueio #4` (`BLOCKED`) e `LBI-B01..LBI-B08` (`BLOCKED`).
- **Guarda Consumidora (*Fail-Closed*):** qualquer remoção, truncamento, quebra de trava epistêmica, introdução de dependência de `P8 AGI.go` em `ARKHE-RECOVERY`, artefato proibido (`.config`, `.iso`, instalador) ou deriva de paridade entre este documento, `docs/contracts/ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1.md`, `docs/contracts/arkhe-linux-hardware-boot-matrix-v0.1.json`, `docs/contracts/AOS-HW-001.schema.json`, `docs/contracts/AOS-BOOT-001.schema.json`, `docs/contracts/AOS-RECOVERY-001.schema.json` e `packaging/arkhe-os/etc/systemd/system/arkhe-boot-verify.service` falha imediatamente em `tests/test_arkhe_linux_boot_integrity_contract.py` e `tests/test_arkhe_linux_boot_rim_contract.py`.
