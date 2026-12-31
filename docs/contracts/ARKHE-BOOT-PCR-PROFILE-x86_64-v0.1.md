# Perfil Normativo de Alocação de PCRs TPM 2.0 (`x86_64`) do ARKHE-LINUX — `ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1`

> **AVISO EPISTÊMICO E TRAVAS OBRIGATÓRIAS DE NÃO-AUTORIZAÇÃO (*FAIL-CLOSED* — NÃO REMOVER NEM ATENUAR)**
>
> - **Documento / Identificador:** `ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1`
> - **Tipo:** `Normative Security Contract — TPM 2.0 PCR Allocation Profile (x86_64)`
> - **Sistema:** `ARKHE-LINUX`
> - **Domínio:** `TPM 2.0 Measured Boot, TCG PC Client SHA-256 PCR Allocation, Event Log Replay Binding and Attestation Policy (x86_64)`
> - **Perfil de Hardware de Referência (`x86_64`):** `AOS-HW-REF-001` (`DIRECT_SCHEMA_MATCH`; `ARM64` permanece fora do escopo deste perfil sob `EXTENSION_PENDING_SCHEMA_V0_2`)
> - **Contrato Pai:** `docs/contracts/ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.md` (`ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1`)
> - **Manifesto de Integridade de Referência (RIM) Associado:** `docs/contracts/ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1.md` (`ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1`)
> - **JSON Schema Draft 2020-12 do RIM:** `docs/contracts/ARKHE-LINUX-BOOT-RIM-v0.1.schema.json`
> - **Matriz Estruturada Associada (*Read-Only*):** `docs/contracts/arkhe-linux-hardware-boot-matrix-v0.1.json`
> - **Política de Consumo de Schemas Canônicos:** `READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS` (`docs/contracts/AOS-HW-001.schema.json`, `docs/contracts/AOS-BOOT-001.schema.json`, `docs/contracts/AOS-RECOVERY-001.schema.json`)
> - **Substrato Oficial (`§2.4`):** `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` (`seL4` permanece apenas referência de pesquisa futura em `AOS-MICROKERNEL`, fora do escopo `v0.1`)
> - **Travas Obrigatórias de Status:** `CONTRACT=SPECIFIED_DRAFT`, `PCR_PROFILE=SPECIFIED_DRAFT`, `TPM_PROFILE=NOT_FROZEN`, `ATTESTATION=NOT_IMPLEMENTED`, `BOOT_CHAIN=NOT_IMPLEMENTED`, `KEY_CEREMONY=NOT_EXECUTED`, `TRUST_ANCHORS=NOT_SELECTED`, `TESTS=NOT_RUN`, `HOMOLOGATION=NOT_ESTABLISHED`, `IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED`
> - **Separação Arquitetural Obrigatória:** `Boot verification ≠ Measured boot ≠ Remote attestation` e `DATA_STRUCTURE ≠ CRYPTOGRAPHIC_VALIDATION ≠ SEMANTIC_VALIDATION ≠ POLICY_DECISION`
> - **Escopo desta Versão:** Especificação estritamente documental em rascunho normativo (`SPECIFIED_DRAFT`) da alocação candidata de registradores PCR TPM 2.0 no banco `SHA-256` segundo o padrão TCG PC Client para `x86_64`, localidades iniciais (`0x00^32`), regra *fail-closed* proibindo `SHA-1`, invariantes `AL-PCR-I01..AL-PCR-I06`, bloqueios `AL-PCR-B01..AL-PCR-B04` e critérios objetivos de congelamento (*freeze*). Não autoriza congelamento de perfil TPM/PCR, geração de `.config`, compilação de UKI/ISO, geração de chaves ou implementação operacional.

---

## 1. Propósito, Separação Arquitetural e Regra *Fail-Closed*

Este documento especifica em rascunho normativo (**`PCR_PROFILE=SPECIFIED_DRAFT`**) o perfil **`ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1`** de alocação candidata de registradores *Platform Configuration Registers* (PCR) do TPM 2.0 no banco **`SHA-256`** para a arquitetura **`x86_64`** (`AOS-HW-REF-001`) do sistema **`ARKHE-LINUX`** sobre **`ARKHE-OS / LINUX-KERNEL-SUBSTRATE`**, complementando diretamente `docs/contracts/ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.md` (`AL-BOOT-B03`, `AK-PD-05`, `BAS-ADR-005`), `docs/contracts/ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1.md` (`AL-RIM-B01`) e `docs/contracts/ARKHE-LINUX-BOOT-RIM-v0.1.schema.json`.

Todo consumidor, auditor ou verificador preserva sem colapso as fronteiras normativas:

```text
Boot verification ≠ Measured boot ≠ Remote attestation
DATA_STRUCTURE ≠ CRYPTOGRAPHIC_VALIDATION ≠ SEMANTIC_VALIDATION ≠ POLICY_DECISION
```

- **Medição em PCR (`Measured boot`) não substitui UEFI Secure Boot (`Boot verification`)** nem bloqueia sozinha execução de código não assinado ou prova conformidade remota (`Remote attestation`).
- **Presença deste perfil em `PCR_PROFILE=SPECIFIED_DRAFT` não congela o perfil TPM (`TPM_PROFILE=NOT_FROZEN`)**: enquanto `TPM_PROFILE=NOT_FROZEN`, `PCR_PROFILE=SPECIFIED_DRAFT` ou `FREEZE=NOT_AUTHORIZED`, nenhum avaliador pode emitir `VERIFIED_WITHIN_SCOPE`, devendo retornar obrigatoriamente **`INDETERMINATE`** (ou **`REJECTED`** / **`RECOVERY_REQUIRED`** em caso de violação explícita ou corrupção).
- **Criptografia de disco (`LUKS2`/`dm-crypt`)**, ainda que registrada informativamente em `PCR 15`, preserva obrigatoriamente `storage_encryption.proves_boot_integrity = false` e jamais substitui Verified Boot, Measured Boot ou Remote Attestation.

---

## 2. Travas Obrigatórias de Status (*FAIL-CLOSED*)

Todas as travas abaixo vigoram integralmente sobre `ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1` e não podem ser removidas, atenuadas ou promovidas antes do encerramento formal dos bloqueios `AL-PCR-B01..AL-PCR-B04`, `AL-BOOT-B03` e `AL-RIM-B01`:

| # | Trava de Status Obrigatória | Significado Normativo *Fail-Closed* |
| --- | --- | --- |
| 1 | `CONTRACT=SPECIFIED_DRAFT` | Documento publicado em rascunho normativo; sem promoção para baseline congelado. |
| 2 | `PCR_PROFILE=SPECIFIED_DRAFT` | Alocação candidata de PCRs `x86_64` especificada em rascunho normativo, sujeita a revisão e homologação em hardware; incapaz de liberar `VERIFIED_WITHIN_SCOPE`. |
| 3 | `TPM_PROFILE=NOT_FROZEN` | Perfil completo de uso do TPM 2.0 não congelado; impede obrigatoriamente qualquer transição para `VERIFIED_WITHIN_SCOPE`. |
| 4 | `ATTESTATION=NOT_IMPLEMENTED` | Verificador operacional de `Quote`, `Event Log` e cadeia de `AK` (`ARKHE-ATTESTATION-AK`) não implementado em runtime. |
| 5 | `BOOT_CHAIN=NOT_IMPLEMENTED` | Cadeia UKI (`shim` + segundo estágio + `systemd-stub`) não compilada nem homologada. |
| 6 | `KEY_CEREMONY=NOT_EXECUTED` | Nenhuma cerimônia offline de geração de chaves foi executada. |
| 7 | `TRUST_ANCHORS=NOT_SELECTED` | Nenhuma âncora de confiança concreta de produção foi selecionada. |
| 8 | `TESTS=NOT_RUN` | Critérios `BOOT-AT-001..BOOT-AT-018` (incluindo `BOOT-AT-011..BOOT-AT-014`) permanecem em `NOT_RUN`. |
| 9 | `HOMOLOGATION=NOT_ESTABLISHED` | Nenhuma plataforma `x86_64` ou imagem UKI foi homologada com este perfil. |
| 10 | `IMPLEMENTATION=NOT_AUTHORIZED` | Nenhuma implementação operacional de verificador ou build de produção está autorizada por este documento. |
| 11 | `FREEZE=NOT_AUTHORIZED` | Nenhum congelamento (*freeze*) do perfil TPM/PCR está autorizado (`AOS-I20`). |

---

## 3. Alocação Candidata TCG PC Client `SHA-256` para `x86_64` (`SPECIFIED_DRAFT`)

A alocação candidata abaixo adota o padrão **TCG PC Client Platform Firmware Profile (PFP)** exclusivamente no banco **`SHA-256`**, cobrindo a cadeia `UEFI Firmware -> First-Stage Bootloader (shim) -> Second-Stage Bootloader -> Signed Unified Kernel Image (systemd-stub) -> Linux Kernel -> Initramfs -> Root Filesystem`. A seleção permanece em **`SPECIFIED_DRAFT`** (`TPM_PROFILE=NOT_FROZEN`) até fechamento formal de `AL-PCR-B01`, `AL-BOOT-B03`, `AL-RIM-B01` e `AK-PD-05`:

| Índice PCR | Domínio Normativo | Componentes e Eventos TCG Esperados (Candidato `x86_64`) | Valor Inicial / Localidade | Política no `Quote` / RIM (Rascunho) |
| --- | --- | --- | --- | --- |
| `PCR 0` | Firmware SRTM / CRTM | Código do firmware UEFI/BIOS, CRTM, versões de firmware, volumes FV e extensões críticas de plataforma (`EV_S_CRTM_VERSION`, `EV_S_CRTM_CONTENTS`, `EV_POST_CODE`, `EV_SEPARATOR`). | `0x00^32` / `Locality 0` | `REQUIRED_IN_QUOTE` (obrigatório) |
| `PCR 1` | Configuração de Firmware | Configuração do firmware UEFI, tabelas SMBIOS/ACPI críticas, `BootOrder`, `Boot####` e variáveis de configuração da plataforma (`EV_PLATFORM_CONFIG_FLAGS`, `EV_EFI_VARIABLE_BOOT`, `EV_SEPARATOR`). | `0x00^32` / `Locality 0` | `REQUIRED_IN_QUOTE` (auditoria de plataforma) |
| `PCR 2` | Drivers UEFI e Option ROMs (Código) | Código executável de drivers UEFI externos e Option ROMs PCIe carregados antes da saída de Boot Services (`EV_EFI_BOOT_SERVICES_DRIVER`, preservando chaves OEM/Microsoft, `AL-BOOT-I04`). | `0x00^32` / `Locality 0` | `REQUIRED_IN_QUOTE` (monitorado) |
| `PCR 3` | Drivers UEFI e Option ROMs (Dados) | Dados e configurações associadas aos drivers UEFI e Option ROMs medidos em `PCR 2`. | `0x00^32` / `Locality 0` | `OPTIONAL_AUDIT_IN_DRAFT` |
| `PCR 4` | Boot Manager e Cadeia UKI | Código do Boot Manager UEFI, `First-Stage Bootloader (shim)`, `Second-Stage Bootloader`, `Signed Unified Kernel Image` (`systemd-stub` + kernel + `initramfs` + `cmdline` + metadados), `EV_EFI_BOOT_SERVICES_APPLICATION` e `EV_SEPARATOR`. | `0x00^32` / `Locality 0` | `REQUIRED_IN_QUOTE` (obrigatório contra o RIM) |
| `PCR 5` | Configuração de Boot e GPT | Tabela de partições GPT (`EV_EFI_GPT_EVENT`), configuração do carregador de boot e eventos de transição de saída de Boot Services (`EV_EFI_ACTION`). | `0x00^32` / `Locality 0` | `REQUIRED_IN_QUOTE` (quando exigido pelo RIM) |
| `PCR 6` | Eventos OEM / Retomada | Eventos específicos do fabricante (OEM) e transições de estado de energia/retomada de plataforma. | `0x00^32` / `Locality 0` | Auditado (política por plataforma) |
| `PCR 7` | Política UEFI Secure Boot | Estado de UEFI Secure Boot (`SecureBoot`), variáveis de confiança `PK`, `KEK`, `db`, `dbx` e autoridades certificadoras utilizadas na verificação da cadeia (`EV_EFI_VARIABLE_DRIVER_CONFIG`, `EV_EFI_VARIABLE_AUTHORITY`), preservando chaves OEM e certificados Microsoft. | `0x00^32` / `Locality 0` | `REQUIRED_IN_QUOTE` (obrigatório contra o RIM) |
| `PCR 9` | Artefatos Carregados pelo Kernel / `initramfs` | Medições de `initramfs` e extensões carregadas pelo EFI stub / Linux Kernel. | `0x00^32` / `Locality 0` | `PROPOSED_DRAFT` (sujeito a congelamento em `AK-PD-05`) |
| `PCR 11` | UKI e `systemd-stub` | Seções PE/COFF da *Signed Unified Kernel Image* medidas pelo `systemd-stub` (`.linux`, `.initrd`, `.cmdline`, `.osrel`, `.uname`, `.sbat`, metadados) e marcadores de fase de boot (`AL-BOOT-I06`). | `0x00^32` / `Locality 0` | `REQUIRED_IN_QUOTE` (vinculação atômica da UKI) |
| `PCR 12` | `cmdline` Efetiva e Credenciais de Boot | Linha de comando efetiva do kernel (`cmdline`) e credenciais de boot processadas pelo `systemd-stub` (`AL-BOOT-I06`). | `0x00^32` / `Locality 0` | `PROPOSED_DRAFT` (detecção de mutação de `cmdline`) |
| `PCR 14` | `shim` / MOK / SBAT | Estado e variáveis MOK (*Machine Owner Keys*) e SBAT gerenciadas pelo `shim` (`MokList`, `MokListRT`, `MokListX`, `MokSBState`, `SbatLevel`). | `0x00^32` / `Locality 0` | `REQUIRED_IN_QUOTE` (quando `shim` presente) |
| `PCR 15` | Medição de Desbloqueio de Volume (`LUKS2`) | Metadados de desbloqueio de volume criptografado (`LUKS2`/`dm-crypt`). **Informativo apenas:** mantém `storage_encryption.proves_boot_integrity = false`. | `0x00^32` / `Locality 0` | `INFORMATIONAL_ONLY` (não prova integridade de boot) |
| `PCR 16` | Depuração (*Debug*) | Registrador reinicializável de depuração. | `0x00^32` / Depuração | `OUT_OF_SCOPE_V0_1` (excluído de confiança) |
| `PCR 17–23` | DRTM / Aplicação | Localidades dinâmicas DRTM (`PCR 17–22`) e uso de aplicação (`PCR 23`). | `0xFF^32` / Dinâmico | `OUT_OF_SCOPE_V0_1` |

> **Escopo Fechado de PCRs Candidatos:** `PCR 0..7` (firmware e UEFI Secure Boot), `PCR 11` (UKI / `systemd-stub`) e `PCR 14` (`shim` / MOK) compõem o núcleo candidato obrigatório inicial para `x86_64`, com `PCR 9` e `PCR 12` em avaliação de rascunho (`PROPOSED_DRAFT`) e `PCR 15` estritamente informativo (`storage_encryption.proves_boot_integrity = false`). `PCR 16` e `PCR 17–23` permanecem fora de escopo (`OUT_OF_SCOPE_V0_1`), e qualquer extensão inesperada em registrador obrigatório durante o replay impõe tratamento *fail-closed* (`INDETERMINATE` ou `REJECTED`).

---

## 4. Localidades Iniciais (`0x00^32`) e Replay Determinístico (`SHA-256`)

### 4.1 Estado Inicial e Localidade

1. **Estado inicial padrão (`Locality 0`):** para todo registrador SRTM `p` em `PCR 0–15` (em particular `{0..7, 9, 11, 12, 14, 15}`), o valor inicial determinístico no início do replay é **`0x00^32`** (32 bytes nulos em `SHA-256`, representados textualmente por 64 dígitos `0`).
2. **Evento `EV_NO_ACTION` / `StartupLocality`:** caso o firmware registre um evento `StartupLocality` no `PCR 0` indicando inicialização em `Locality 3` (`0x03`, padrão TCG PFP para H-CRTM/DRTM), o valor inicial do `PCR 0` difere de `0x00^32` (31 bytes `0x00` seguidos de `0x03`). Tal exceção **somente** poderá ser aceita após homologação explícita por plataforma na fase de congelamento; enquanto `TPM_PROFILE=NOT_FROZEN`, qualquer divergência de localidade inicial não declarada impõe **`INDETERMINATE`** ou **`REJECTED`**.
3. **Sem reset silencioso:** localidades de reset dinâmico (`Locality 4` / DRTM em `PCR 17..22`) e `PCR 16` (depuração) estão fora do perfil `v0.1` (`OUT_OF_SCOPE_V0_1`) e não podem resetar `PCR 0..7`, `PCR 11` ou `PCR 14`.

### 4.2 Regra Determinística de Extensão (Paridade com o RIM §4.1)

Para cada entrada ordenada `e_k` (`sequence_index = 0, 1, 2, ...`, estritamente monotônico sem lacunas) do `Event Log` TCG PC Client Crypto Agile no banco **`SHA-256`**:

```text
PCR_new[p] = SHA-256(PCR_old[p] || bytes(e_k.digest_sha256))
```

Cada `digest_sha256` deve possuir exatamente 32 bytes (64 dígitos hexadecimais minúsculos em representação textual canônica). O log deve incluir eventos `EV_SEPARATOR` esperados nos registradores SRTM aplicáveis (`PCR 0–7`); qualquer lacuna de sequência, truncamento (`truncated = true`) ou digest malformado falha fechado (`INDETERMINATE` ou `REJECTED`).

---

## 5. Regra *Fail-Closed*: `SHA-1` Proibido, Vínculo com `Quote`/`nonce`/`AK` e 9 Estados

1. **Banco exclusivo `SHA-256`:** o perfil `ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1` exige obrigatoriamente `hash_bank: "SHA-256"` (`TPM_ALG_SHA256 = 0x000B`) tanto no `Event Log` quanto na seleção de PCRs assinada no `Quote` TPM 2.0 (`reject_sha1_only = true`).
2. **Proibição absoluta de `SHA-1`:** qualquer `Event Log` contendo apenas banco `SHA-1`, qualquer tentativa de downgrade de `SHA-256` para `SHA-1` ou qualquer `Quote` que selecione banco `SHA-1` como evidência normativa impõe obrigatoriamente **`REJECTED`** e **nunca** pode produzir `VERIFIED_WITHIN_SCOPE`.
3. **Bancos adicionais futuros (`SHA-384`):** embora `AOS-HW-001.schema.json` permita declarar suporte de hardware a `SHA256` e `SHA384`, este perfil `v0.1` fecha o banco normativo do RIM em `SHA-256` sem mutar `AOS-HW-001.schema.json` (`READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS`).
4. **Anti-Replay e Segregação de Chave:** todo `Quote` deve vincular `challenge_nonce` fresco de tamanho **`>= 32` bytes** (`>= 256` bits) em `qualifying_data` e ser assinado exclusivamente pela chave **`ARKHE-ATTESTATION-AK`**. Uso de `ARKHE-ROOT-RELEASE-KEY`, `ARKHE-BOOT-SIGNING-KEY`, `ARKHE-RECOVERY-SIGNING-KEY` ou `ARKHE-REPOSITORY-KEY` para assinar `Quote` impõe **`REJECTED`**.
5. **Classificação nos 9 Estados Normativos:** este perfil subordina-se integralmente aos 9 estados definidos em `ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1`: `UNVERIFIED`, `VERIFIED_BOOT_CHAIN`, `MEASURED_BOOT_AVAILABLE`, `VERIFIED_WITHIN_SCOPE`, `INDETERMINATE`, `REJECTED`, `RECOVERY_REQUIRED`, `RECOVERY_BOOTED` e `QUARANTINED`.
6. **Regra *Fail-Closed* sob `TPM_PROFILE=NOT_FROZEN`:** em paridade estrita com `ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1` e `docs/contracts/ARKHE-LINUX-BOOT-RIM-v0.1.schema.json`, enquanto `TPM_PROFILE=NOT_FROZEN`, `PCR_PROFILE=SPECIFIED_DRAFT` (`PCR_PROFILE != FROZEN`) ou `FREEZE=NOT_AUTHORIZED`, toda avaliação que de outra forma teria evidências completas **deve retornar obrigatoriamente `INDETERMINATE`** e **nunca `VERIFIED_WITHIN_SCOPE`**.

---

## 6. Invariantes do Perfil PCR (`AL-PCR-I01..AL-PCR-I06`) e Bloqueios (`AL-PCR-B01..AL-PCR-B04`)

| Invariante | Regra Normativa *Fail-Closed* | Vínculo `AL-BOOT-*` / `AL-RIM-*` / `BOOT-AT-*` |
| --- | --- | --- |
| `AL-PCR-I01` | **Exclusividade de Banco `SHA-256`:** todas as medições e replays sob este perfil usam `SHA-256` (`PCR_new[p] = SHA-256(PCR_old[p] || bytes(e_k.digest_sha256))`); bancos exclusivos de `SHA-1` impõem `REJECTED`. | `AL-BOOT-I08`, `AL-RIM-I01`, `BOOT-AT-011` (`NOT_RUN`) |
| `AL-PCR-I02` | **Cobertura Determinística de Firmware, Cadeia UKI e Secure Boot:** `PCR 0`, `PCR 4` e `PCR 7` (junto a `PCR 11`, `PCR 12` e `PCR 14` quando congelados) cobrem `UEFI Firmware`, `shim`, `boot manager`, `systemd-stub`, kernel, `initramfs`, `cmdline`, metadados e política Secure Boot sem lacunas ou truncamento. | `AL-BOOT-I03`, `AL-BOOT-I04`, `AL-BOOT-I06`, `AL-RIM-I06`, `BOOT-AT-003`, `BOOT-AT-008` (`NOT_RUN`) |
| `AL-PCR-I03` | **Separação de Garantias e Honestidade de Armazenamento:** preserva `Boot verification ≠ Measured boot ≠ Remote attestation` e `storage_encryption.proves_boot_integrity = false`, mesmo diante de medições informativas em `PCR 15`. | `AL-BOOT-I01`, `AL-RIM-I08`, `BOOT-AT-001` (`NOT_RUN`) |
| `AL-PCR-I04` | **Anti-Replay Estrito e Segregação da `AK`:** todo `Quote` exige `nonce` fresco (`>= 32` bytes) em `qualifying_data` e assinatura exclusiva por `ARKHE-ATTESTATION-AK`; divergência entre `Event Log` e `Quote` ou uso cruzado de chaves impõe `REJECTED`. | `AL-BOOT-I05`, `AL-BOOT-I09`, `AL-RIM-I02`, `AL-RIM-I03`, `AL-RIM-I05`, `BOOT-AT-013`, `BOOT-AT-014` (`NOT_RUN`) |
| `AL-PCR-I05` | **Impedimento de Promoção sob Rascunho Não Congelado:** enquanto `PCR_PROFILE=SPECIFIED_DRAFT` ou `TPM_PROFILE=NOT_FROZEN`, nenhum avaliador pode emitir `VERIFIED_WITHIN_SCOPE`, forçando `INDETERMINATE`, `REJECTED` ou `RECOVERY_REQUIRED`. | `AL-BOOT-I02`, `AL-BOOT-I08`, `AL-RIM-I04`, `BOOT-AT-002`, `BOOT-AT-012` (`NOT_RUN`) |
| `AL-PCR-I06` | **Consumo *Read-Only* e Preservação de Travas:** este perfil consome `AOS-HW-001.schema.json`, `AOS-BOOT-001.schema.json` e `AOS-RECOVERY-001.schema.json` exclusivamente em modo *read-only* (`READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS`) e preserva `IMPLEMENTATION=NOT_AUTHORIZED` e `FREEZE=NOT_AUTHORIZED`. | `AL-BOOT-I12`, `AL-RIM-I08`, `BOOT-AT-018` (`NOT_RUN`) |

### 6.1 Bloqueios Pendentes do Perfil PCR (`AL-PCR-B01..AL-PCR-B04`)

| # | Bloqueio | Condição Bloqueante Objetiva | Trava Associada | Status |
| --- | --- | --- | --- | --- |
| 1 | `AL-PCR-B01` | Revisão de segurança independente e congelamento formal da tabela de alocação de PCRs (`PCR 0..7`, `PCR 9`, `PCR 11`, `PCR 12`, `PCR 14`) e localidades iniciais (`AK-PD-05`, `BAS-ADR-005`, `AL-BOOT-B03`, `AL-RIM-B01`). | `PCR_PROFILE=SPECIFIED_DRAFT` / `TPM_PROFILE=NOT_FROZEN` | `BLOCKED` |
| 2 | `AL-PCR-B02` | Coleta e homologação empírica de `Event Log` TCG PC Client `SHA-256` em plataforma `x86_64` (`AOS-HW-REF-001`) com cadeia UKI (`shim` + `boot manager` + `systemd-stub`) compilada. | `BOOT_CHAIN=NOT_IMPLEMENTED` / `HOMOLOGATION=NOT_ESTABLISHED` | `BLOCKED` |
| 3 | `AL-PCR-B03` | Execução independente de replay de `Event Log` e verificação de `Quote` cobrindo `BOOT-AT-011..BOOT-AT-014` (`NOT_RUN`). | `ATTESTATION=NOT_IMPLEMENTED` / `TESTS=NOT_RUN` | `BLOCKED` |
| 4 | `AL-PCR-B04` | Aprovação formal de governança autorizando congelamento (*freeze*) do perfil PCR/TPM e implementação operacional (`AOS-I20`). | `IMPLEMENTATION=NOT_AUTHORIZED` / `FREEZE=NOT_AUTHORIZED` | `BLOCKED` |

---

## 7. Critérios Objetivos de Congelamento (*Freeze*)

A transição de `PCR_PROFILE=SPECIFIED_DRAFT` / `TPM_PROFILE=NOT_FROZEN` / `FREEZE=NOT_AUTHORIZED` para um perfil congelado exige o cumprimento integral e auditável de todos os critérios abaixo (encerrando `AL-PCR-B01..AL-PCR-B04`, `AL-BOOT-B03`, `AL-RIM-B01`, `AK-PD-04`, `AK-PD-05`, `BAS-ADR-005`, `KBI-ADR-004` e `LBI-B04`):

| # | Critério Objetivo de Congelamento | Evidência Exigida | Vínculo Normativo |
| --- | --- | --- | --- |
| 1 | **Homologação da cadeia UKI (`shim` + segundo estágio + `systemd-stub`)** | Cadeia compilada de forma reproduzível e validada em `x86_64` (`AOS-HW-REF-001`) preservando chaves OEM e certificados Microsoft. | `AL-BOOT-B05`, `AL-BOOT-B06`, `AL-RIM-B03`, `AL-PCR-B02` |
| 2 | **Validação empírica de `PCR 0..7`, `PCR 11` e `PCR 14` em `SHA-256`** | Captura real de `Event Log` TCG PC Client `SHA-256` e `Quote` em hardware/VM alvo confirmando estabilidade de `PCR 0..7`, `PCR 11` (UKI/`systemd-stub`) e `PCR 14` (`shim`/MOK) e localidades iniciais (`0x00^32`). | `AL-BOOT-B03`, `AL-RIM-B01`, `AL-PCR-B01`, `LBI-B04` |
| 3 | **Execução reproduzível de `BOOT-AT-011..BOOT-AT-014`** | Relatórios auditáveis comprovando replay determinístico `Event Log <-> Quote` `SHA-256`, rejeição de `SHA-1`, anti-replay via `challenge_nonce` (`>= 32` bytes) e validação de `AK` (`ARKHE-ATTESTATION-AK`). | `BOOT-AT-011`..`BOOT-AT-014`, `AL-RIM-B05`, `AL-PCR-B03` |
| 4 | **Fechamento da cerimônia de chaves e âncoras de confiança** | Conclusão de `KEY_CEREMONY` e seleção de `TRUST_ANCHORS` para as 5 chaves (`ARKHE-ROOT-RELEASE-KEY`, `ARKHE-BOOT-SIGNING-KEY`, `ARKHE-RECOVERY-SIGNING-KEY`, `ARKHE-REPOSITORY-KEY`, `ARKHE-ATTESTATION-AK`). | `AL-BOOT-B04`, `AL-RIM-B02`, `LBI-B03` |
| 5 | **Aprovação formal de governança (`Gates G1–G2` e `G11–G12`)** | Revisão independente de segurança e decisão explícita autorizando promoção de `TPM_PROFILE` e `PCR_PROFILE` conforme `AOS-I20`. | `AL-BOOT-B12`, `AL-RIM-B06`, `AL-PCR-B04`, `AOS-I20` |

---

## 8. Verificação Consumidora (*Fail-Closed*)

A existência em disco, integridade normativa, preservação das travas obrigatórias (`PCR_PROFILE=SPECIFIED_DRAFT`, `TPM_PROFILE=NOT_FROZEN`, `ATTESTATION=NOT_IMPLEMENTED`, `IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED`), alocação candidata (`PCR 0..7`, `PCR 11`, `PCR 14`, `PCR 15`), localidades iniciais (`0x00^32`), proibição de `SHA-1`, invariantes `AL-PCR-I01..AL-PCR-I06`, bloqueios `AL-PCR-B01..AL-PCR-B04` e critérios de congelamento deste documento são verificados diretamente em disco por **`tests/test_arkhe_linux_boot_integrity_contract.py`** e **`tests/test_arkhe_linux_boot_rim_contract.py`** (`test_pcr_profile_x86_64_contract_exists` e testes negativos associados).
