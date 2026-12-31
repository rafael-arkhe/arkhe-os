# Perfil Normativo de Alocação de PCRs TPM 2.0 (`x86_64`) do ARKHE-LINUX — `ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1`

> **AVISO EPISTÊMICO E TRAVAS OBRIGATÓRIAS DE NÃO-AUTORIZAÇÃO (*FAIL-CLOSED* — NÃO REMOVER NEM ATENUAR)**
>
> - **Documento / Identificador:** `ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1`
> - **Tipo:** `Normative Security Contract — TPM 2.0 PCR Allocation Profile (x86_64)`
> - **Sistema:** `ARKHE-LINUX`
> - **Domínio:** `Measured Boot TPM 2.0 PCR Profile, Event Log Replay Binding and Attestation Scope (x86_64)`
> - **Arquitetura Alvo:** `x86_64` (`AOS-HW-REF-001`, `DIRECT_SCHEMA_MATCH`; `ARM64` permanece fora do escopo deste perfil sob `EXTENSION_PENDING_SCHEMA_V0_2`)
> - **Contrato Pai:** `docs/contracts/ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.md` (`ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1`)
> - **Manifesto de Integridade de Referência (RIM) Associado:** `docs/contracts/ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1.md` (`ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1`)
> - **Matriz Estruturada Associada (*Read-Only*):** `docs/contracts/arkhe-linux-hardware-boot-matrix-v0.1.json`
> - **Política de Consumo de Schemas Canônicos:** `READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS` (`docs/contracts/AOS-HW-001.schema.json`, `docs/contracts/AOS-BOOT-001.schema.json`, `docs/contracts/AOS-RECOVERY-001.schema.json`)
> - **Substrato Oficial (`§2.4`):** `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` (`seL4` permanece apenas referência de pesquisa futura em `AOS-MICROKERNEL`, fora do escopo `v0.1`)
> - **Estado Normativo Obrigatório:** `PCR_PROFILE=SPECIFIED_DRAFT`, `TPM_PROFILE=NOT_FROZEN`, `IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED`
> - **Separação Arquitetural Obrigatória:** `Boot verification ≠ Measured boot ≠ Remote attestation` e `DATA_STRUCTURE ≠ CRYPTOGRAPHIC_VALIDATION ≠ SEMANTIC_VALIDATION ≠ POLICY_DECISION`
> - **Escopo desta Versão:** Especificação estritamente documental e contratual em rascunho normativo (*fail-closed*) do perfil de alocação de PCRs TPM 2.0 em banco `SHA-256` para plataformas `x86_64`. Não congela índices em produção, não gera `.config` de kernel, imagem ISO, instalador, chaves ou binários, e não autoriza implementação operacional nem congelamento (*freeze*).

---

## 1. Propósito, Separação Arquitetural e Semântica *Fail-Closed*

Este documento especifica em rascunho normativo (`PCR_PROFILE=SPECIFIED_DRAFT`) o perfil de alocação de registradores PCR TPM 2.0 **`ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1`** para o sistema **`ARKHE-LINUX`** sobre **`ARKHE-OS / LINUX-KERNEL-SUBSTRATE`** na arquitetura **`x86_64`** (`AOS-HW-REF-001`), endereçando a etapa de especificação referenciada por `ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1` (`AL-BOOT-B03`, `AK-PD-05`, `BAS-ADR-005`) e por `ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1` (`AL-RIM-B01`).

Seu objetivo é definir de forma auditável e determinística:

1. O banco criptográfico obrigatório (**`SHA-256`**), as localidades iniciais e a regra determinística de extensão de PCRs para replay de `Event Log` TCG PC Client em `x86_64`.
2. A alocação normativa proposta de índices PCR (`PCR 0`, `PCR 1`, `PCR 2`, `PCR 3`, `PCR 4`, `PCR 5`, `PCR 7`, `PCR 9`, `PCR 11`, `PCR 12`, `PCR 14` e `PCR 15`, com exclusão explícita de `PCR 16` e `PCR 17–23` do escopo `v0.1`) cobrindo a cadeia `UEFI Firmware` -> `First-Stage Bootloader (shim)` -> `Second-Stage Bootloader` (`boot manager`) -> `Signed Unified Kernel Image` (`systemd-stub` + kernel + `initramfs` + `cmdline` + metadados) -> `Linux Kernel` -> `Initramfs` -> `Root Filesystem`.
3. O vínculo obrigatório entre seleção de PCRs no `Quote` TPM 2.0, `nonce` anti-replay (`>= 32` bytes em `qualifying_data`), assinatura exclusiva por **`ARKHE-ATTESTATION-AK`** e classificação *fail-closed* nos **9 estados normativos**.
4. A preservação integral das travas de não-congelamento e não-autorização: enquanto `PCR_PROFILE=SPECIFIED_DRAFT` e `TPM_PROFILE=NOT_FROZEN` permanecerem ativos (e enquanto os contratos pai preservarem suas travas de linha de base até reconciliação e fechamento formal de `AL-BOOT-B03` / `AL-RIM-B01`), **nenhum** avaliador pode emitir `VERIFIED_WITHIN_SCOPE`.

### 1.1 Separação de Garantias e Planos de Validação

Todo consumidor ou auditor deste perfil preserva sem colapso:

```text
Boot verification ≠ Measured boot ≠ Remote attestation
DATA_STRUCTURE ≠ CRYPTOGRAPHIC_VALIDATION ≠ SEMANTIC_VALIDATION ≠ POLICY_DECISION
```

- **Medir um componente em um registrador PCR (`Measured boot`)** não bloqueia sozinho a execução de código não confiável (`Boot verification`) nem prova conformidade remota (`Remote attestation`).
- **Existência documental deste perfil em rascunho (`PCR_PROFILE=SPECIFIED_DRAFT`)** não equivale a congelamento (`TPM_PROFILE=NOT_FROZEN`, `FREEZE=NOT_AUTHORIZED`) nem autoriza compilação de cadeia UKI ou verificador operacional (`IMPLEMENTATION=NOT_AUTHORIZED`).
- **Criptografia de disco (`LUKS2`/`dm-crypt`)**, ainda que registrada informativamente em `PCR 15`, preserva obrigatoriamente `storage_encryption.proves_boot_integrity = false` e jamais substitui Verified Boot, Measured Boot ou Remote Attestation.

---

## 2. Travas Obrigatórias de Status (*FAIL-CLOSED*)

Todas as travas de status abaixo vigoram integralmente neste documento e não podem ser removidas, atenuadas ou promovidas para estado congelado ou autorizado antes do encerramento formal dos bloqueios `AL-PCR-B01..AL-PCR-B04`, `AL-BOOT-B03` e `AL-RIM-B01`:

| # | Trava de Status Obrigatória | Significado Normativo *Fail-Closed* |
| --- | --- | --- |
| 1 | `PCR_PROFILE=SPECIFIED_DRAFT` | Perfil `ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1` especificado em rascunho normativo; ainda não congelado e incapaz de liberar `VERIFIED_WITHIN_SCOPE`. |
| 2 | `TPM_PROFILE=NOT_FROZEN` | Perfil completo de uso do TPM 2.0 não está congelado. |
| 3 | `CONTRACT=SPECIFIED_DRAFT` | Contrato normativo em estágio de rascunho sujeito a revisão de segurança. |
| 4 | `ATTESTATION=NOT_IMPLEMENTED` | Protocolo de atestação remota (`nonce` + `Quote` + `AK`) não implementado em runtime. |
| 5 | `BOOT_CHAIN=NOT_IMPLEMENTED` | Cadeia UKI (`shim` + `boot manager` + `systemd-stub`) não compilada nem homologada. |
| 6 | `KEY_CEREMONY=NOT_EXECUTED` | Nenhuma cerimônia offline de geração de chaves foi executada. |
| 7 | `TRUST_ANCHORS=NOT_SELECTED` | Nenhuma âncora de confiança concreta de produção foi selecionada. |
| 8 | `TESTS=NOT_RUN` | Todos os critérios `BOOT-AT-001..BOOT-AT-018` permanecem em `NOT_RUN`. |
| 9 | `HOMOLOGATION=NOT_ESTABLISHED` | Nenhuma plataforma `x86_64` ou imagem UKI foi homologada. |
| 10 | `IMPLEMENTATION=NOT_AUTHORIZED` | Nenhuma implementação operacional de verificador ou build está autorizada. |
| 11 | `FREEZE=NOT_AUTHORIZED` | Nenhum congelamento (*freeze*) do perfil PCR ou do perfil TPM está autorizado. |

---

## 3. Banco Criptográfico, Localidades Iniciais e Regra de Extensão (`SHA-256`)

1. **Banco Criptográfico Obrigatório:** todas as medições de PCR e entradas de `Event Log` sob `ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1` devem utilizar exclusivamente o banco **`SHA-256`** (`TPM_ALG_SHA256 = 0x000B`, digests de 32 bytes / 64 dígitos hexadecimais minúsculos). Bancos exclusivos de `SHA-1` são rejeitados (*fail-closed* -> `REJECTED`). O suporte adicional a `SHA-384` permanece opcional em `AOS-HW-001` e nunca substitui o banco `SHA-256` nesta versão.
2. **Estado Inicial e Localidades:**
   - **PCRs estáticos SRTM (`PCR 0–15`):** inicializados em `0x00^32` (32 bytes nulos) na localidade `0` (*Static Root of Trust for Measurement*) conforme TCG PC Client Platform Firmware Profile.
   - **PCR de depuração (`PCR 16`):** inicializado em `0x00^32`, reinicializável em runtime; estritamente excluído de decisões de confiança (`OUT_OF_SCOPE_V0_1`).
   - **PCRs dinâmicos DRTM / OS (`PCR 17–23`):** inicializados em `0xFF^32` (localidades dinâmicas) ou reservados a aplicações; fora do escopo SRTM `v0.1` (`OUT_OF_SCOPE_V0_1`).
3. **Regra Determinística de Extensão (Paridade com o RIM §4.1):**

```text
PCR_new[p] = SHA-256(PCR_old[p] || bytes(e_k.digest_sha256))
```

4. **Disciplina de `Event Log`:** o log de eventos TCG PC Client Crypto Agile deve apresentar `sequence_index` estritamente monotônico (`0, 1, 2, ...`), incluir eventos `EV_SEPARATOR` esperados nos registradores SRTM aplicáveis (`PCR 0–7`) e não conter truncamento silencioso ou lacunas de medição.

---

## 4. Alocação Normativa Proposta de Índices PCR (`x86_64` — `SPECIFIED_DRAFT`)

A tabela abaixo especifica a alocação proposta para plataformas `x86_64` (`AOS-HW-REF-001`) com UEFI Secure Boot em modo `ENFORCING`, TPM 2.0 e cadeia UKI (`shim` + `boot manager` + `systemd-stub`). A seleção permanece em **`SPECIFIED_DRAFT`** (`TPM_PROFILE=NOT_FROZEN`) até fechamento de `AL-PCR-B01`, `AL-BOOT-B03`, `AL-RIM-B01` e `AK-PD-05`:

| Índice PCR | Domínio / Camada Medida | Componentes e Eventos TCG Esperados | Valor Inicial / Localidade | Política no `Quote` / RIM (Rascunho) |
| --- | --- | --- | --- | --- |
| `PCR 0` | `UEFI Firmware` (SRTM / CRTM) | Código principal de firmware UEFI, CRTM, versão de firmware, volumes FV e `EV_SEPARATOR`. | `0x00^32` / Localidade `0` | `REQUIRED_IN_QUOTE` (obrigatório) |
| `PCR 1` | Configuração de Plataforma UEFI | Configuração de firmware, tabelas SMBIOS/ACPI, `BootOrder`, `Boot####` e `EV_SEPARATOR`. | `0x00^32` / Localidade `0` | `REQUIRED_IN_QUOTE` (auditoria de plataforma) |
| `PCR 2` | Código de Drivers e Option ROMs | Código UEFI de drivers externos e Option ROMs PCIe (preservando chaves OEM/Microsoft, `AL-BOOT-I04`). | `0x00^32` / Localidade `0` | `REQUIRED_IN_QUOTE` (monitorado) |
| `PCR 3` | Configuração de Drivers e Option ROMs | Dados de configuração associados a drivers UEFI e Option ROMs. | `0x00^32` / Localidade `0` | `OPTIONAL_AUDIT_IN_DRAFT` |
| `PCR 4` | Cadeia de Carregamento e UKI | `First-Stage Bootloader (shim)`, `Second-Stage Bootloader` (`boot manager`), `Signed Unified Kernel Image` (`systemd-stub` + kernel + `initramfs` + `cmdline` + metadados), `EV_EFI_BOOT_SERVICES_APPLICATION` e `EV_SEPARATOR`. | `0x00^32` / Localidade `0` | `REQUIRED_IN_QUOTE` (obrigatório contra o RIM) |
| `PCR 5` | Configuração do Boot Manager e GPT | Eventos de configuração do carregador de boot, tabela de partições GPT e `EV_EFI_ACTION`. | `0x00^32` / Localidade `0` | `REQUIRED_IN_QUOTE` (quando exigido pelo RIM) |
| `PCR 7` | Política e Estado de UEFI Secure Boot | Variáveis `SecureBoot`, `PK`, `KEK`, `db`, `dbx`, autoridades certificadoras que validaram `shim`, `boot manager` e UKI (preservando chaves OEM e certificados Microsoft). | `0x00^32` / Localidade `0` | `REQUIRED_IN_QUOTE` (obrigatório contra o RIM) |
| `PCR 9` | Artefatos Carregados pelo Kernel / `initramfs` | Medições de `initramfs` e extensões carregadas pelo EFI stub / Linux Kernel. | `0x00^32` / Localidade `0` | `PROPOSED_DRAFT` (sujeito a congelamento em `AK-PD-05`) |
| `PCR 11` | Seções Atômicas da UKI (`systemd-stub`) | Medição individual das seções PE/COFF da UKI (`.linux`, `.initrd`, `.cmdline`, `.osrel`, `.uname`, `.sbat`) e marcadores de fase de boot (`AL-BOOT-I06`). | `0x00^32` / Localidade `0` | `PROPOSED_DRAFT` (vinculação atômica da UKI) |
| `PCR 12` | `cmdline` Efetiva e Credenciais de Boot | Linha de comando efetiva do kernel (`cmdline`) e credenciais de boot processadas pelo `systemd-stub` (`AL-BOOT-I06`). | `0x00^32` / Localidade `0` | `PROPOSED_DRAFT` (detecção de mutação de `cmdline`) |
| `PCR 14` | Política do `shim` (MOK / SBAT) | Variáveis `MokList`, `MokListRT`, `MokListX` e `SbatLevel` medidas pelo `shim`. | `0x00^32` / Localidade `0` | `REQUIRED_WHEN_SHIM_PRESENT` |
| `PCR 15` | Medição de Desbloqueio de Volume (`LUKS2`) | Metadados de desbloqueio de volume criptografado (`LUKS2`/`dm-crypt`). **Informativo apenas:** mantém `storage_encryption.proves_boot_integrity = false`. | `0x00^32` / Localidade `0` | `INFORMATIONAL_ONLY` (não prova integridade de boot) |
| `PCR 16` | Depuração (*Debug*) | Registrador reinicializável de depuração. | `0x00^32` / Depuração | `OUT_OF_SCOPE_V0_1` (excluído de confiança) |
| `PCR 17–23` | DRTM / Aplicação | Localidades dinâmicas DRTM (`PCR 17–22`) e uso de aplicação (`PCR 23`). | `0xFF^32` / Dinâmico | `OUT_OF_SCOPE_V0_1` |

---

## 5. Vínculo com `Quote`, `nonce`, `AK` e Classificação *Fail-Closed*

1. **Conjunto Mínimo de Seleção no `Quote`:** todo `Quote` TPM 2.0 emitido sob este perfil deve selecionar, no banco `SHA-256`, ao menos os registradores obrigatórios (`PCR 0`, `PCR 4` e `PCR 7`, estendidos com `PCR 11`, `PCR 12` e `PCR 14` após o congelamento formal da cadeia `shim + boot manager + systemd-stub`).
2. **Anti-Replay e Segregação de Chave:** o `Quote` deve vincular `challenge_nonce` fresco de tamanho **`>= 32` bytes** (`>= 256` bits) em `qualifying_data` e ser assinado exclusivamente pela chave **`ARKHE-ATTESTATION-AK`**. Uso de `ARKHE-ROOT-RELEASE-KEY`, `ARKHE-BOOT-SIGNING-KEY`, `ARKHE-RECOVERY-SIGNING-KEY` ou `ARKHE-REPOSITORY-KEY` para assinar `Quote` impõe **`REJECTED`**.
3. **Classificação nos 9 Estados Normativos:** este perfil subordina-se integralmente aos 9 estados definidos em `ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1`: `UNVERIFIED`, `VERIFIED_BOOT_CHAIN`, `MEASURED_BOOT_AVAILABLE`, `VERIFIED_WITHIN_SCOPE`, `INDETERMINATE`, `REJECTED`, `RECOVERY_REQUIRED`, `RECOVERY_BOOTED` e `QUARANTINED`.
4. **Regra *Fail-Closed* sob Rascunho Não Congelado:**

> Enquanto `PCR_PROFILE=SPECIFIED_DRAFT` e `TPM_PROFILE=NOT_FROZEN` permanecerem ativos, qualquer ausência, lacuna, divergência ou tentativa de avaliação completa **nunca** pode produzir `VERIFIED_WITHIN_SCOPE`, devendo resultar obrigatoriamente em **`INDETERMINATE`**, **`REJECTED`** ou **`RECOVERY_REQUIRED`**.

---

## 6. Invariantes do Perfil PCR (`AL-PCR-I01..AL-PCR-I06`) e Rastreabilidade

| Invariante | Regra Normativa *Fail-Closed* | Vínculo `AL-BOOT-*` / `AL-RIM-*` / `BOOT-AT-*` |
| --- | --- | --- |
| `AL-PCR-I01` | **Exclusividade de Banco `SHA-256`:** todas as medições e replays sob este perfil usam `SHA-256` (`PCR_new[p] = SHA-256(PCR_old[p] || bytes(e_k.digest_sha256))`); bancos exclusivos de `SHA-1` impõem `REJECTED`. | `AL-BOOT-I08`, `AL-RIM-I01`, `BOOT-AT-011` (`NOT_RUN`) |
| `AL-PCR-I02` | **Cobertura Determinística de Firmware, Cadeia UKI e Secure Boot:** `PCR 0`, `PCR 4` e `PCR 7` (junto a `PCR 11`/`PCR 12`/`PCR 14` quando congelados) cobrem `UEFI Firmware`, `shim`, `boot manager`, `systemd-stub`, kernel, `initramfs`, `cmdline`, metadados e política Secure Boot sem lacunas ou truncamento. | `AL-BOOT-I03`, `AL-BOOT-I04`, `AL-BOOT-I06`, `AL-RIM-I06`, `BOOT-AT-003`, `BOOT-AT-008` (`NOT_RUN`) |
| `AL-PCR-I03` | **Separação de Garantias e Honestidade de Armazenamento:** preserva `Boot verification ≠ Measured boot ≠ Remote attestation` e `storage_encryption.proves_boot_integrity = false`, mesmo diante de medições informativas em `PCR 15`. | `AL-BOOT-I01`, `AL-RIM-I08`, `BOOT-AT-001` (`NOT_RUN`) |
| `AL-PCR-I04` | **Anti-Replay Estrito e Segregação da `AK`:** todo `Quote` exige `nonce` fresco (`>= 32` bytes) em `qualifying_data` e assinatura exclusiva por `ARKHE-ATTESTATION-AK`; divergência entre `Event Log` e `Quote` ou uso cruzado de chaves impõe `REJECTED`. | `AL-BOOT-I05`, `AL-BOOT-I09`, `AL-RIM-I02`, `AL-RIM-I03`, `AL-RIM-I05`, `BOOT-AT-013`, `BOOT-AT-014` (`NOT_RUN`) |
| `AL-PCR-I05` | **Impedimento de Promoção sob Rascunho Não Congelado:** enquanto `PCR_PROFILE=SPECIFIED_DRAFT` ou `TPM_PROFILE=NOT_FROZEN`, nenhum avaliador pode emitir `VERIFIED_WITHIN_SCOPE`, forçando `INDETERMINATE`, `REJECTED` ou `RECOVERY_REQUIRED`. | `AL-BOOT-I02`, `AL-BOOT-I08`, `AL-RIM-I04`, `BOOT-AT-002`, `BOOT-AT-012` (`NOT_RUN`) |
| `AL-PCR-I06` | **Consumo *Read-Only* e Preservação de Travas:** este perfil consome `AOS-HW-001.schema.json`, `AOS-BOOT-001.schema.json` e `AOS-RECOVERY-001.schema.json` exclusivamente em modo *read-only* (`READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS`) e preserva `IMPLEMENTATION=NOT_AUTHORIZED` e `FREEZE=NOT_AUTHORIZED`. | `AL-BOOT-I12`, `AL-RIM-I08`, `BOOT-AT-018` (`NOT_RUN`) |

### 6.1 Rastreabilidade com Decisões Abertas e Contratos Relacionados

- **Decisões de plataforma vinculadas:** `AK-PD-04`, `AK-PD-05`, `BAS-ADR-005`, `KBI-ADR-004`.
- **Critérios de aceitação diretamente vinculados (todos em `NOT_RUN`):** `BOOT-AT-011`, `BOOT-AT-012`, `BOOT-AT-013`, `BOOT-AT-014`.

---

## 7. Bloqueios Pendentes do Perfil PCR (`AL-PCR-B01..AL-PCR-B04`)

| # | Bloqueio | Condição Bloqueante Objetiva | Trava Associada | Status |
| --- | --- | --- | --- | --- |
| 1 | `AL-PCR-B01` | Revisão de segurança independente e congelamento formal da tabela de alocação de PCRs (`PCR 0, 1, 2, 4, 5, 7, 9, 11, 12, 14`) e localidades iniciais (`AK-PD-05`, `BAS-ADR-005`, `AL-BOOT-B03`, `AL-RIM-B01`). | `PCR_PROFILE=SPECIFIED_DRAFT` / `TPM_PROFILE=NOT_FROZEN` | `BLOCKED` |
| 2 | `AL-PCR-B02` | Coleta e homologação empírica de `Event Log` TCG PC Client `SHA-256` em plataforma `x86_64` (`AOS-HW-REF-001`) com cadeia UKI (`shim` + `boot manager` + `systemd-stub`) compilada. | `BOOT_CHAIN=NOT_IMPLEMENTED` / `HOMOLOGATION=NOT_ESTABLISHED` | `BLOCKED` |
| 3 | `AL-PCR-B03` | Execução independente de replay de `Event Log` e verificação de `Quote` cobrindo `BOOT-AT-011..BOOT-AT-014` (`NOT_RUN`). | `ATTESTATION=NOT_IMPLEMENTED` / `TESTS=NOT_RUN` | `BLOCKED` |
| 4 | `AL-PCR-B04` | Aprovação formal de governança autorizando congelamento (*freeze*) do perfil PCR/TPM e implementação operacional. | `IMPLEMENTATION=NOT_AUTHORIZED` / `FREEZE=NOT_AUTHORIZED` | `BLOCKED` |

---

## 8. Verificação Consumidora (*Fail-Closed*)

A existência em disco deste perfil, suas travas obrigatórias (`PCR_PROFILE=SPECIFIED_DRAFT`, `TPM_PROFILE=NOT_FROZEN`, `IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED`), sua paridade com `docs/contracts/ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1.md` e `docs/contracts/ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.md`, bem como a rejeição *fail-closed* de alegações prematuras são guardadas diretamente por **`tests/test_arkhe_linux_boot_rim_contract.py`** (`test_pcr_profile_x86_64_contract_exists` e testes negativos associados).
