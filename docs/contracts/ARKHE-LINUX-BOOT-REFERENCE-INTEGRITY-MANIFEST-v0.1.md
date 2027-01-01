# Manifesto Normativo de Integridade de Referência de Boot do ARKHE-LINUX — `ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1`

> **AVISO EPISTÊMICO E TRAVAS OBRIGATÓRIAS DE NÃO-AUTORIZAÇÃO (*FAIL-CLOSED* — NÃO REMOVER NEM ATENUAR)**
>
> - **Documento / Identificador:** `ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1`
> - **Tipo:** `Normative Security Contract — Reference Integrity Manifest (RIM)`
> - **Sistema:** `ARKHE-LINUX`
> - **Domínio:** `Boot Integrity, Measured Boot Event Log Replay and Remote Attestation Quote Verification`
> - **Contrato Pai:** `docs/contracts/ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.md` (`ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1`)
> - **Schema JSON Normativo Associado (*Read-Only*):** `docs/contracts/ARKHE-LINUX-BOOT-RIM-v0.1.schema.json` (JSON Schema Draft 2020-12 fechado com `additionalProperties: false`)
> - **Matriz Estruturada Associada (*Read-Only*):** `docs/contracts/arkhe-linux-hardware-boot-matrix-v0.1.json`
> - **Schema JSON Fechado Associado (`SPECIFIED_DRAFT`):** `docs/contracts/ARKHE-LINUX-BOOT-RIM-v0.1.schema.json` (JSON Schema Draft 2020-12 fechado)
> - **Perfil de Cerimônia de Chaves e UKI Referenciado (`SPECIFIED_DRAFT`):** `ARKHE-LINUX-KEY-CEREMONY-AND-UKI-PROFILE-v0.1` (`docs/contracts/ARKHE-LINUX-KEY-CEREMONY-AND-UKI-PROFILE-v0.1.md`, mantendo `KEY_CEREMONY=NOT_EXECUTED`, `TRUST_ANCHORS=NOT_SELECTED` e `UKI_PROFILE=SPECIFIED_DRAFT`)
> - **Política de Consumo de Schemas Canônicos:** `READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS` (`docs/contracts/AOS-HW-001.schema.json`, `docs/contracts/AOS-BOOT-001.schema.json`, `docs/contracts/AOS-RECOVERY-001.schema.json`)
> - **Substrato Oficial (`§2.4`):** `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` (`seL4` permanece apenas referência de pesquisa futura em `AOS-MICROKERNEL`, fora do escopo `v0.1`)
> - **Estado Normativo Obrigatório:** `CONTRACT=SPECIFIED_DRAFT`, `RIM_SCHEMA=SPECIFIED_DRAFT`
> - **Separação Arquitetural Obrigatória:** `Boot verification ≠ Measured boot ≠ Remote attestation` e `DATA_STRUCTURE ≠ CRYPTOGRAPHIC_VALIDATION ≠ SEMANTIC_VALIDATION ≠ POLICY_DECISION`
> - **Perfil de PCR Referenciado:** `ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1` (`docs/contracts/ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1.md`, `PCR_PROFILE=SPECIFIED_DRAFT`, `TPM_PROFILE=NOT_FROZEN`)
> - **Escopo desta Versão:** Especificação estritamente documental e contratual em modo *fail-closed* para a estrutura do Manifesto de Integridade de Referência (RIM), replay determinístico de `Event Log` TPM 2.0 `SHA-256` e verificação de `Quote` com `nonce` de desafio e `AK`. Não gera `.config` de kernel, imagem ISO, instalador, chaves de produção nem autoriza implementação operacional ou congelamento (*freeze*).

---

## 1. Propósito, Separação Arquitetural e Semântica *Fail-Closed*

Este documento especifica a estrutura normativa do **Manifesto de Integridade de Referência (RIM)** **`ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1`** para o sistema **`ARKHE-LINUX`** sobre **`ARKHE-OS / LINUX-KERNEL-SUBSTRATE`**, complementando diretamente `docs/contracts/ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.md`.

Seu objetivo é definir de forma auditável e determinística:

1. A estrutura de dados fechada do **RIM** que descreve os valores de referência esperados para a cadeia de boot baseada em *Unified Kernel Image* (UKI): `UEFI Firmware` -> `First-Stage Bootloader (shim)` -> `Second-Stage Bootloader` (`boot manager`) -> `Signed Unified Kernel Image` (`systemd-stub` + kernel + `initramfs` + `cmdline` + metadados) -> `Linux Kernel` -> `Initramfs` -> `Root Filesystem` -> `Essential Services`.
2. O procedimento determinístico de **replay de `Event Log` TPM 2.0 em banco `SHA-256`** (`PCR_new = SHA-256(PCR_old || digest_sha256)`) para reconstrução dos valores de registradores PCR esperados a partir do registro de medições coletado na inicialização.
3. O protocolo de **verificação criptográfica de `Quote` TPM 2.0** vinculado a um **`nonce` de desafio anti-replay** (`>= 32` bytes / `>= 256` bits) e assinado pela chave de atestação **`AK`** (`ARKHE-ATTESTATION-AK`), cruzando o resumo de PCRs assinado no `Quote` com o resultado do replay do `Event Log` e com o RIM.
4. As regras *fail-closed* de classificação nos **9 estados normativos** de `ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1`, garantindo que incerteza, ausência ou inconsistência em qualquer propriedade obrigatória **nunca** produza `VERIFIED_WITHIN_SCOPE`, forçando obrigatoriamente **`INDETERMINATE`**, **`REJECTED`** ou **`RECOVERY_REQUIRED`**.

### 1.1 Separação de Garantias e Planos de Validação

Todo consumidor ou auditor deste manifesto preserva sem colapso:

```text
Boot verification ≠ Measured boot ≠ Remote attestation
DATA_STRUCTURE ≠ CRYPTOGRAPHIC_VALIDATION ≠ SEMANTIC_VALIDATION ≠ POLICY_DECISION
```

- **Presença estrutural do RIM (`DATA_STRUCTURE`)** não prova autenticidade criptográfica do manifesto nem integridade do host avaliado.
- **Assinatura válida do `Quote` pela `AK` (`CRYPTOGRAPHIC_VALIDATION`)** prova apenas que o TPM detentor da `AK` assinou aqueles valores de PCR e o `nonce`; não prova que os valores correspondem à política esperada nem substitui UEFI Secure Boot (`Boot verification`).
- **Replay coerente do `Event Log` contra o RIM (`SEMANTIC_VALIDATION`)** verifica consistência das medições `SHA-256`, mas não autoriza sozinho transição operacional fora da política (`POLICY_DECISION`).
- **Criptografia de disco (`LUKS2`/`dm-crypt`)** mantém `storage_encryption.proves_boot_integrity = false` e nunca substitui o RIM, o replay de `Event Log` ou a verificação de `Quote`.

---

## 2. Travas Obrigatórias de Status (*FAIL-CLOSED*)

Todas as travas de não-autorização herdadas de `ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1` vigoram integralmente neste documento e não podem ser removidas ou enfraquecidas:

| # | Trava de Status Obrigatória | Significado Normativo *Fail-Closed* |
| --- | --- | --- |
| 1 | `CONTRACT=SPECIFIED_DRAFT` | Contrato RIM especificado em rascunho normativo; sem congelamento. |
| 2 | `RIM_SCHEMA=SPECIFIED_DRAFT` | Estrutura normativa do RIM em rascunho; sem geração de artefatos de produção. |
| 3 | `PCR_PROFILE=SPECIFIED_DRAFT` | Perfil `ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1` (`docs/contracts/ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1.md`) especificado em rascunho normativo e não congelado (`TPM_PROFILE=NOT_FROZEN`); resulta em `INDETERMINATE` e impede promoção para `VERIFIED_WITHIN_SCOPE`. |
| 4 | `TPM_PROFILE=NOT_FROZEN` | Perfil de uso do TPM 2.0 não está congelado. |
| 5 | `ATTESTATION=NOT_IMPLEMENTED` | Protocolo de atestação remota (`nonce` + `Quote` + `AK`) não implementado em runtime. |
| 6 | `BOOT_CHAIN=NOT_IMPLEMENTED` | Cadeia UKI (`shim` + `boot manager` + `systemd-stub`) não compilada nem homologada. |
| 7 | `KEY_CEREMONY=NOT_EXECUTED` | Nenhuma cerimônia offline de geração de chaves foi executada. |
| 8 | `TRUST_ANCHORS=NOT_SELECTED` | Nenhuma âncora de confiança concreta de produção foi selecionada. |
| 9 | `TESTS=NOT_RUN` | Todos os critérios `BOOT-AT-001..BOOT-AT-018` permanecem em `NOT_RUN`. |
| 10 | `HOMOLOGATION=NOT_ESTABLISHED` | Nenhuma plataforma ou imagem foi homologada. |
| 11 | `IMPLEMENTATION=NOT_AUTHORIZED` | Nenhuma implementação operacional de verificador ou build está autorizada. |
| 12 | `FREEZE=NOT_AUTHORIZED` | Nenhum congelamento (*freeze*) do RIM ou do perfil PCR está autorizado. |

---

## 3. Estrutura Normativa do Reference Integrity Manifest (RIM)

O RIM é um objeto fechado (*unknown fields rejected* em validação estrita), formalizado em máquina em modo *read-only* pelo JSON Schema Draft 2020-12 `docs/contracts/ARKHE-LINUX-BOOT-RIM-v0.1.schema.json` (`additionalProperties: false` em todos os objetos) e alinhado ao perfil técnico de cerimônia de chaves e UKI `docs/contracts/ARKHE-LINUX-KEY-CEREMONY-AND-UKI-PROFILE-v0.1.md` (`UKI_PROFILE=SPECIFIED_DRAFT`). A ausência, nulidade ou indeterminação de qualquer campo obrigatório impede `VERIFIED_WITHIN_SCOPE`.

| # | Campo Obrigatório do RIM | Tipo / Restrição Normativa | Papel na Verificação *Fail-Closed* |
| --- | --- | --- | --- |
| 1 | `rim_schema_version` | String canônica (`arkhe.linux.boot.rim.v0.1-draft`) | Identifica a versão da estrutura do RIM; versão desconhecida impõe `INDETERMINATE`. |
| 2 | `rim_id` | Identificador único e imutável do manifesto | Vincula o manifesto à revisão de release e ao histórico de auditoria. |
| 3 | `release_identifier` | Identificador da release `ARKHE-LINUX` (base `Ubuntu 26.04 LTS`) | Correlaciona o RIM à variante de implantação e ao `security_version_number` (`SVN`). |
| 4 | `target_architecture` | `x86_64` (inicial `AOS-HW-REF-001`); `ARM64` (`EXTENSION_PENDING_SCHEMA_V0_2`) | Impede aplicação cruzada de manifestos entre arquiteturas incompatíveis. |
| 5 | `pcr_profile_ref` | Referência normativa a `ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1` (`docs/contracts/ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1.md`) e status (`SPECIFIED_DRAFT` atual) | Enquanto `PCR_PROFILE=SPECIFIED_DRAFT` ou `TPM_PROFILE=NOT_FROZEN`, nenhum avaliador pode emitir `VERIFIED_WITHIN_SCOPE` (deve retornar `INDETERMINATE`). |
| 6 | `hash_bank` | Constante obrigatória `SHA-256` | Bloqueia downgrade para `SHA-1` ou algoritmos não autorizados. |
| 7 | `uki_reference` | Objeto fechado com `systemd_stub_digest_sha256`, `kernel_digest_sha256`, `initramfs_digest_sha256`, `cmdline_digest_sha256`, `metadata_digest_sha256`, `uki_digest_sha256`, `uki_signer_key_id` e `security_version_number` | Garante integridade atômica da UKI (`systemd-stub` + kernel + `initramfs` + `cmdline` + metadados) e papel correto da chave. |
| 8 | `expected_event_log_entries` | Lista ordenada de entradas esperadas (`sequence_index`, `pcr_index`, `event_type`, `digest_sha256`, `component_role`, `required`) | Define a sequência de medições `SHA-256` esperada para o replay do `Event Log` TPM 2.0. |
| 9 | `expected_pcr_digests` | Mapa `{pcr_index -> digest_sha256}` resultante do replay completo das entradas obrigatórias | Permite conferência determinística contra o replay do `Event Log` e o `Quote`. |
| 10 | `quote_verification_policy` | Objeto com `min_nonce_bytes` (`>= 32`), `ak_key_role` (`ARKHE-ATTESTATION-AK`), `require_ak_cert_chain` (`true`), `require_event_log_quote_match` (`true`) e `reject_sha1_only` (`true`) | Impõe política anti-replay com `nonce` fresco e verificação estrita da assinatura da `AK`. |
| 11 | `anti_rollback_reference` | Objeto com `minimum_svn` (`>= 1`), `hardware_counter_required` e marcador obrigatório `NOT_ENFORCED` na ausência de contador monotônico em hardware | Preserva `AL-BOOT-I10` e `ANTI_ROLLBACK=PLATFORM_DEPENDENT`. |
| 12 | `rim_signature` | Envelope de assinatura do próprio RIM ancorado exclusivamente em `ARKHE-ROOT-RELEASE-KEY` | Garante autenticidade e integridade do manifesto de referência. |
| 13 | `validity_window` | Intervalo UTC fechado (`issued_at_utc`, `expires_at_utc`) | Rejeita manifestos expirados ou com marca temporal malformada (`INDETERMINATE` / `REJECTED`). |

### 3.1 Separação de Papéis das 5 Chaves no Ecossistema RIM

Em paridade estrita com `AL-BOOT-I05`, o RIM vincula exclusivamente cada chave ao seu papel normativo:

| # | Identificador da Chave | Uso Autorizado no RIM | Uso Proibido (*Fail-Closed* -> `REJECTED`) |
| --- | --- | --- | --- |
| 1 | `ARKHE-ROOT-RELEASE-KEY` | Ancoragem e assinatura do próprio RIM (`rim_signature`) e delegação de chaves subordinadas. | Assinar `Quote` TPM ou operar online em verificadores. |
| 2 | `ARKHE-BOOT-SIGNING-KEY` | `uki_signer_key_id` esperado para boot operacional normal (`Signed Unified Kernel Image`). | Assinar `Quote` TPM ou imagem de recuperação. |
| 3 | `ARKHE-RECOVERY-SIGNING-KEY` | `uki_signer_key_id` exclusivo para imagem/mídia `ARKHE-RECOVERY` (`RECOVERY_BOOTED`, independente de rede, `AGI.go` e `Arkhe Governance Runtime`). | Promover sistema operacional normal para `VERIFIED_WITHIN_SCOPE`. |
| 4 | `ARKHE-REPOSITORY-KEY` | Apenas metadados de repositório de pacotes em espaço de usuário. | Assinar UKI, RIM de boot ou `Quote` TPM. |
| 5 | `ARKHE-ATTESTATION-AK` | Assinatura exclusiva de `Quote` TPM 2.0 vinculando PCRs e `nonce` de desafio. | Assinar UKI, RIM, kernel ou pacotes de repositório. |

---

## 4. Algoritmo Normativo de Replay de `Event Log` TPM 2.0 (`SHA-256`)

O replay do `Event Log` TPM 2.0 é uma função determinística pura sobre a sequência ordenada de eventos medidos no banco **`SHA-256`**:

### 4.1 Regra de Extensão Determinística (`SHA-256`)

Para cada registrador `pcr_index` coberto pelo perfil de PCR aplicável:

1. **Estado inicial do registrador:** `PCR[pcr_index] = 0x00^32` (32 bytes nulos em `SHA-256`, salvo localidade inicial explicitamente especificada quando `ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1` for congelado).
2. **Ordenação monotônica obrigatória:** cada entrada `e_k` do `Event Log` possui `sequence_index` estritamente crescente (`0, 1, 2, ...`) sem lacunas, duplicações ou truncamento de cauda.
3. **Validação de formato de digest:** cada entrada deve conter `digest_sha256` válido de exatamente 32 bytes (64 dígitos hexadecimais minúsculos em representação textual canônica) no banco `SHA-256`. Entradas exclusivas de `SHA-1` são rejeitadas (`REJECTED`).
4. **Operação de extensão canônica:** para cada entrada `e_k` aplicada ao registrador `p = e_k.pcr_index`:

```text
PCR_new[p] = SHA-256(PCR_old[p] || bytes(e_k.digest_sha256))
```

5. **Conferência contra o RIM:** após processar integralmente o `Event Log`, o verificador confirma:
   - Todas as entradas obrigatórias (`required = true`) de `expected_event_log_entries` foram observadas na ordem normativa.
   - Para todo `p` presente em `expected_pcr_digests`, `PCR_replayed[p] == expected_pcr_digests[p]` em comparação de tempo constante.
   - Nenhum evento inesperado ou truncamento permanece sem tratamento explícito: qualquer evento ausente, truncado ou desconhecido em registrador obrigatório impede `VERIFIED_WITHIN_SCOPE` (forçando `INDETERMINATE` ou `REJECTED`).

---

## 5. Verificação Criptográfica de `Quote` TPM 2.0 com `nonce` e `AK`

A verificação do `Quote` TPM 2.0 executa cinco etapas sequenciais e *fail-closed*:

1. **Validação do `nonce` de desafio anti-replay (`AL-BOOT-I09`):**
   - O verificador gera um `challenge_nonce` criptograficamente aleatório, único por sessão e com tamanho mínimo obrigatório de **`>= 32` bytes** (`>= 256` bits).
   - O `nonce` presente em `qualifying_data` do `Quote` deve corresponder exatamente ao `challenge_nonce` emitido para aquela sessão.
   - Qualquer `nonce` ausente, curto (`< 32` bytes), divergente ou já consumido em sessão anterior (*replay*) impõe obrigatoriamente **`REJECTED`**.
2. **Validação de identidade e certificação da `AK` (`ARKHE-ATTESTATION-AK`):**
   - O identificador da chave assinante do `Quote` deve pertencer ao papel `ARKHE-ATTESTATION-AK` (nunca `ARKHE-BOOT-SIGNING-KEY`, `ARKHE-RECOVERY-SIGNING-KEY`, `ARKHE-REPOSITORY-KEY` ou `ARKHE-ROOT-RELEASE-KEY`).
   - A cadeia de certificação da `AK` (certificado de endosso/âncora quando homologada) deve estar presente e não revogada. Ausência de cadeia verificável impõe `INDETERMINATE`; assinatura inválida ou chave revogada impõe `REJECTED`.
3. **Verificação da assinatura do `Quote`:**
   - A assinatura criptográfica sobre a estrutura `TPMS_ATTEST` (contendo `qualifying_data` com o `nonce`, seleção de PCRs `SHA-256` e `pcr_digest` composto) deve ser validada com a chave pública da `AK`. Falha de assinatura impõe **`REJECTED`**.
4. **Cruzamento `Event Log` <-> `Quote`:**
   - O resumo composto dos PCRs reconstruídos pelo replay do `Event Log` `SHA-256` (Seção 4) deve coincidir exatamente com o resumo de PCRs assinado dentro do `Quote`.
   - Divergência entre `Event Log` e `Quote` indica adulteração ou omissão do log de eventos e impõe **`REJECTED`**.
5. **Cruzamento `Quote` <-> RIM e Estado do Perfil PCR:**
   - Os valores de PCR validados pelo `Quote` devem coincidir com `expected_pcr_digests` do RIM.
   - Se `pcr_profile_ref` estiver em `PCR_PROFILE=SPECIFIED_DRAFT` ou `TPM_PROFILE=NOT_FROZEN`, a avaliação **nunca** pode retornar `VERIFIED_WITHIN_SCOPE`, devendo retornar obrigatoriamente **`INDETERMINATE`**.

---

## 6. Classificação *Fail-Closed* nos 9 Estados Normativos

O avaliador do RIM consome os 19 campos de evidência de `ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1` e classifica o resultado estritamente em um dos **9 estados normativos**:

`UNVERIFIED`, `VERIFIED_BOOT_CHAIN`, `MEASURED_BOOT_AVAILABLE`, `VERIFIED_WITHIN_SCOPE`, `INDETERMINATE`, `REJECTED`, `RECOVERY_REQUIRED`, `RECOVERY_BOOTED`, `QUARANTINED`.

### 6.1 Regra Absoluta sob Incerteza (*Fail-Closed*)

> Incerteza, lacuna, ausência de campo obrigatório, perfil não congelado (`PCR_PROFILE=SPECIFIED_DRAFT` ou `TPM_PROFILE=NOT_FROZEN`), evidência truncada ou impossibilidade técnica de confirmar qualquer propriedade obrigatória **nunca** produz `VERIFIED_WITHIN_SCOPE`, forçando obrigatoriamente **`INDETERMINATE`**, **`REJECTED`** ou **`RECOVERY_REQUIRED`**.

| Condição Observada na Avaliação | Estado Resultante Obrigatório | Pode Produzir `VERIFIED_WITHIN_SCOPE`? |
| --- | --- | --- |
| Antes de iniciar qualquer verificação | `UNVERIFIED` | Não |
| Cadeia local verificada sem medição TPM / atestação completa | `VERIFIED_BOOT_CHAIN` | Não |
| Medições TPM `SHA-256` presentes, porém sem verificação completa de RIM/política | `MEASURED_BOOT_AVAILABLE` | Não |
| `PCR_PROFILE=SPECIFIED_DRAFT` ou `TPM_PROFILE=NOT_FROZEN`, campo obrigatório ausente/`UNKNOWN`, cadeia de `AK` indisponível ou `Event Log` incompleto | `INDETERMINATE` | **Nunca** |
| Assinatura inválida (UKI, RIM ou `Quote`), `nonce` ausente/curto/divergente/reutilizado, chave fora de papel, banco `SHA-1`, divergência `Event Log` vs `Quote`, violação de `lockdown`/módulos ou alegação de anti-rollback sem contador de hardware | `REJECTED` | **Nunca** |
| Corrupção crítica da cadeia de boot operacional, falha de integridade de `Root Filesystem` ou UKI operacional inutilizável exigindo intervenção isolada | `RECOVERY_REQUIRED` | **Nunca** |
| Inicialização autenticada por `ARKHE-RECOVERY-SIGNING-KEY` no ambiente isolado `ARKHE-RECOVERY` | `RECOVERY_BOOTED` | **Nunca** |
| Violação persistente ou comprometimento grave de integridade/atestação | `QUARANTINED` | **Nunca** |
| Todas as propriedades obrigatórias verificadas com `PCR_PROFILE` congelado, cadeia UKI íntegra, replay `Event Log` `SHA-256` exato, `Quote` + `nonce` + `AK` válidos e política satisfeita | `VERIFIED_WITHIN_SCOPE` | Sim (exclusivamente quando 100% verificado) |

---

## 7. Invariantes do RIM (`AL-RIM-I01..AL-RIM-I08`) e Rastreabilidade

| Invariante | Regra Normativa *Fail-Closed* | Vínculo `AL-BOOT-*` / `BOOT-AT-*` |
| --- | --- | --- |
| `AL-RIM-I01` | **Replay Determinístico em `SHA-256`:** o replay do `Event Log` usa exclusivamente `SHA-256` (`PCR_new = SHA-256(PCR_old || digest)`) com sequência monotônica sem lacunas; `SHA-1` é rejeitado. | `AL-BOOT-I08`, `BOOT-AT-011` (`NOT_RUN`) |
| `AL-RIM-I02` | **Vinculação Obrigatória `Event Log` <-> `Quote`:** os PCRs reconstruídos pelo replay devem coincidir exatamente com o digest assinado no `Quote`; qualquer divergência impõe `REJECTED`. | `AL-BOOT-I08`, `AL-BOOT-I09`, `BOOT-AT-011` (`NOT_RUN`) |
| `AL-RIM-I03` | **Anti-Replay Estrito via `nonce` e `AK`:** todo `Quote` exige `challenge_nonce` fresco (`>= 32` bytes) vinculado a `qualifying_data` e assinado por `ARKHE-ATTESTATION-AK`; replay ou divergência impõe `REJECTED`. | `AL-BOOT-I09`, `BOOT-AT-013`, `BOOT-AT-014` (`NOT_RUN`) |
| `AL-RIM-I04` | **Incerteza Nunca Promove para `VERIFIED_WITHIN_SCOPE`:** qualquer propriedade obrigatória ausente, desconhecida, truncada ou sob `PCR_PROFILE=SPECIFIED_DRAFT` ou `TPM_PROFILE=NOT_FROZEN` força `INDETERMINATE`, `REJECTED` ou `RECOVERY_REQUIRED`. | `AL-BOOT-I02`, `BOOT-AT-002`, `BOOT-AT-012` (`NOT_RUN`) |
| `AL-RIM-I05` | **Segregação das 5 Chaves no RIM:** `ARKHE-ROOT-RELEASE-KEY`, `ARKHE-BOOT-SIGNING-KEY`, `ARKHE-RECOVERY-SIGNING-KEY`, `ARKHE-REPOSITORY-KEY` e `ARKHE-ATTESTATION-AK` têm escopos disjuntos; uso cruzado impõe `REJECTED`. | `AL-BOOT-I05`, `BOOT-AT-006`, `BOOT-AT-007` (`NOT_RUN`) |
| `AL-RIM-I06` | **Cobertura Atômica da Cadeia UKI:** o RIM referencia explicitamente `shim`, `boot manager`, `systemd-stub`, kernel, `initramfs`, `cmdline` e metadados; mutação de qualquer componente invalida a referência. | `AL-BOOT-I03`, `AL-BOOT-I06`, `BOOT-AT-003`, `BOOT-AT-008` (`NOT_RUN`) |
| `AL-RIM-I07` | **Honestidade de Anti-Rollback e Isolamento de Recuperação:** ausência de contador monotônico em hardware permanece `NOT_ENFORCED`; `RECOVERY_BOOTED` permanece independente de rede, `AGI.go` e `Arkhe Governance Runtime`. | `AL-BOOT-I10`, `AL-BOOT-I11`, `BOOT-AT-015`, `BOOT-AT-017` (`NOT_RUN`) |
| `AL-RIM-I08` | **Preservação de Travas e Consumo *Read-Only*:** nenhuma cláusula do RIM pode mutar `AOS-HW-001.schema.json`, `AOS-BOOT-001.schema.json` ou `AOS-RECOVERY-001.schema.json`, nem remover `PCR_PROFILE=SPECIFIED_DRAFT`, `TPM_PROFILE=NOT_FROZEN`, `ATTESTATION=NOT_IMPLEMENTED`, `IMPLEMENTATION=NOT_AUTHORIZED` ou `FREEZE=NOT_AUTHORIZED`. | `AL-BOOT-I01`, `AL-BOOT-I12`, `BOOT-AT-001`, `BOOT-AT-018` (`NOT_RUN`) |

### 7.1 Rastreabilidade Completa com `AL-BOOT-I01..AL-BOOT-I12` e `BOOT-AT-001..BOOT-AT-018` (`NOT_RUN`)

- **Invariantes herdados obrigatórios:** `AL-BOOT-I01`, `AL-BOOT-I02`, `AL-BOOT-I03`, `AL-BOOT-I04`, `AL-BOOT-I05`, `AL-BOOT-I06`, `AL-BOOT-I07`, `AL-BOOT-I08`, `AL-BOOT-I09`, `AL-BOOT-I10`, `AL-BOOT-I11`, `AL-BOOT-I12`.
- **Critérios de aceitação vinculados (todos em `NOT_RUN`):** `BOOT-AT-001`, `BOOT-AT-002`, `BOOT-AT-003`, `BOOT-AT-004`, `BOOT-AT-005`, `BOOT-AT-006`, `BOOT-AT-007`, `BOOT-AT-008`, `BOOT-AT-009`, `BOOT-AT-010`, `BOOT-AT-011`, `BOOT-AT-012`, `BOOT-AT-013`, `BOOT-AT-014`, `BOOT-AT-015`, `BOOT-AT-016`, `BOOT-AT-017`, `BOOT-AT-018`.

---

## 8. Bloqueios Pendentes do RIM (`AL-RIM-B01..AL-RIM-B06`)

| # | Bloqueio | Condição Bloqueante Objetiva | Trava Associada | Status |
| --- | --- | --- | --- | --- |
| 1 | `AL-RIM-B01` | Revisão de segurança e congelamento formal de `ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1` (`docs/contracts/ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1.md`, atualmente em `SPECIFIED_DRAFT`) definindo índices de PCR e localidades iniciais. | `PCR_PROFILE=SPECIFIED_DRAFT` / `TPM_PROFILE=NOT_FROZEN` | `BLOCKED` |
| 2 | `AL-RIM-B02` | Cerimônia offline de chaves e definição de âncoras de confiança para assinatura do RIM (`ARKHE-ROOT-RELEASE-KEY`) e cadeia da `AK` (`ARKHE-ATTESTATION-AK`). | `KEY_CEREMONY=NOT_EXECUTED` / `TRUST_ANCHORS=NOT_SELECTED` | `BLOCKED` |
| 3 | `AL-RIM-B03` | Homologação da cadeia UKI (`shim` + `boot manager` + `systemd-stub`) e estabilização dos formatos de metadados de build reproduzível. | `BOOT_CHAIN=NOT_IMPLEMENTED` / `HOMOLOGATION=NOT_ESTABLISHED` | `BLOCKED` |
| 4 | `AL-RIM-B04` | Implementação e auditoria independente do parser de `Event Log` TCG PC Client `SHA-256` e verificador de `Quote` TPM 2.0. | `ATTESTATION=NOT_IMPLEMENTED` / `IMPLEMENTATION=NOT_AUTHORIZED` | `BLOCKED` |
| 5 | `AL-RIM-B05` | Execução reproduzível dos critérios `BOOT-AT-001..BOOT-AT-018` em plataforma alvo com evidência completa nos 19 campos. | `TESTS=NOT_RUN` | `BLOCKED` |
| 6 | `AL-RIM-B06` | Aprovação formal de governança autorizando promoção de schema executável e congelamento (*freeze*) do RIM. | `FREEZE=NOT_AUTHORIZED` | `BLOCKED` |

---

## 9. Verificação Consumidora (*Fail-Closed*)

A integridade documental deste manifesto, sua paridade com `docs/contracts/ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.md` e com o schema fechado `docs/contracts/ARKHE-LINUX-BOOT-RIM-v0.1.schema.json`, bem como a semântica *fail-closed* de replay de `Event Log` TPM 2.0 `SHA-256` e verificação de `Quote` (`nonce` + `AK`), são guardadas diretamente por **`tests/test_arkhe_linux_boot_rim_contract.py`** em conjunto com **`tests/test_arkhe_linux_boot_integrity_contract.py`** e **`tools/scripts/verify_arkhe_linux_contracts.py`**.
