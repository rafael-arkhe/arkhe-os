# Manifesto Normativo de Integridade de Referência de Boot do ARKHE-LINUX — `ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1`

> **AVISO EPISTÊMICO E TRAVAS OBRIGATÓRIAS DE NÃO-AUTORIZAÇÃO (*FAIL-CLOSED* — NÃO REMOVER NEM ATENUAR)**
>
> - **Documento / Identificador:** `ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1`
> - **Tipo:** `Normative Reference Integrity Manifest Specification`
> - **Sistema:** `ARKHE-LINUX`
> - **Domínio:** `Boot Reference Integrity Manifest (RIM), TPM 2.0 SHA-256 Event Log Replay and Quote Verification`
> - **Contrato Normativo Pai:** `docs/contracts/ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.md` (`ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1`)
> - **Matriz Estruturada Associada:** `docs/contracts/arkhe-linux-hardware-boot-matrix-v0.1.json`
> - **Versão:** `v0.1.0 · Normative Draft`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Substrato Oficial (`§2.4`):** `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` (`seL4` permanece apenas referência de pesquisa futura em `AOS-MICROKERNEL`, fora do escopo `v0.1`)
> - **Estado Normativo Obrigatório:** `SPECIFIED_DRAFT` (`CONTRACT=SPECIFIED_DRAFT`, `RIM_PROFILE=SPECIFIED_DRAFT`)
> - **Separação Arquitetural Obrigatória:** `Boot verification ≠ Measured boot ≠ Remote attestation`
> - **Separação Normativa de Planos:** `DATA_STRUCTURE ≠ CRYPTOGRAPHIC_VALIDATION ≠ SEMANTIC_VALIDATION ≠ POLICY_DECISION`
> - **Política de Consumo de Schemas Canônicos:** `READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS` (`docs/contracts/AOS-HW-001.schema.json`, `docs/contracts/AOS-BOOT-001.schema.json`, `docs/contracts/AOS-RECOVERY-001.schema.json`)
> - **Escopo desta Versão:** Especificação contratual em modo *fail-closed* do Manifesto de Integridade de Referência (*Reference Integrity Manifest* — RIM) e da semântica determinística de avaliação de `Event Log` TPM 2.0 (`SHA-256`) + `Quote` com `nonce` anti-replay. Não congela índices de PCR (`PCR_PROFILE=NOT_SPECIFIED`), não gera `.config` de kernel, ISO, instalador ou chaves de produção, e não autoriza implementação operacional nem congelamento (*freeze*).

---

## 1. Propósito, Vínculo Normativo e Separação Arquitetural

Este documento formaliza **`ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1`**, o próximo artefato normativo recomendado por `ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1` (bloqueio `AL-BOOT-B02`), especificando:

1. A estrutura lógica e os campos obrigatórios de um **Manifesto de Integridade de Referência (RIM)** para o `ARKHE-LINUX` sobre o substrato oficial `ARKHE-OS / LINUX-KERNEL-SUBSTRATE`.
2. O algoritmo determinístico de reconstrução (*replay*) de registradores PCR do **TPM 2.0** exclusivamente no banco **`SHA-256`** a partir do **`Event Log`** (TCG PC Client).
3. As regras *fail-closed* de verificação de **`Quote`** TPM 2.0 assinado por **`ARKHE-ATTESTATION-AK`** com vínculo criptográfico a **`nonce`** fresco anti-replay (`>= 32` bytes / `>= 256` bits).
4. O mapeamento determinístico dos resultados de avaliação para a máquina de **9 estados normativos** de `ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1` (`UNVERIFIED`, `VERIFIED_BOOT_CHAIN`, `MEASURED_BOOT_AVAILABLE`, `VERIFIED_WITHIN_SCOPE`, `INDETERMINATE`, `REJECTED`, `RECOVERY_REQUIRED`, `RECOVERY_BOOTED`, `QUARANTINED`).
5. Os invariantes normativos **`RIM-I01..RIM-I10`**, os critérios de aceitação **`RIM-AT-001..RIM-AT-012`** (todos em `NOT_RUN`) e os bloqueios **`RIM-B01..RIM-B06`** (todos em `BLOCKED`).

### 1.1 Separação Arquitetural e Epistêmica Estrita

Todo avaliador, verificador ou especificação derivada deve preservar sem colapso as três regras abaixo:

- `Boot verification ≠ Measured boot ≠ Remote attestation`
- `DATA_STRUCTURE ≠ CRYPTOGRAPHIC_VALIDATION ≠ SEMANTIC_VALIDATION ≠ POLICY_DECISION`
- `storage_encryption.proves_boot_integrity = false` (`LUKS2`/`dm-crypt` nunca prova integridade de boot nem substitui o RIM).

Um RIM bem-formado (`DATA_STRUCTURE`) não prova assinatura válida (`CRYPTOGRAPHIC_VALIDATION`); um `Quote` validamente assinado pela `AK` não prova aderência semântica ao RIM (`SEMANTIC_VALIDATION`); e uma avaliação de RIM coerente não substitui a decisão de política do sistema operacional (`POLICY_DECISION`).

---

## 2. Travas de Status Obrigatórias (`FAIL-CLOSED`)

Enquanto `PCR_PROFILE=NOT_SPECIFIED`, `TPM_PROFILE=NOT_FROZEN` e os bloqueios `AL-BOOT-B01..AL-BOOT-B12` e `RIM-B01..RIM-B06` permanecerem ativos, todas as travas abaixo são absolutas e não podem ser removidas ou atenuadas:

| # | Trava de Status Obrigatória | Significado Normativo *Fail-Closed* |
| --- | --- | --- |
| 1 | `CONTRACT=SPECIFIED_DRAFT` | Especificação em rascunho normativo; sem promoção para baseline congelado. |
| 2 | `RIM_PROFILE=SPECIFIED_DRAFT` | Perfil do Manifesto de Integridade de Referência em rascunho normativo. |
| 3 | `KERNEL_BASELINE=NOT_FROZEN` | Série LTS e perfil de kernel Linux não congelados. |
| 4 | `BOOT_CHAIN=NOT_IMPLEMENTED` | Cadeia UKI (`shim + segundo estágio`) ainda não implementada nem homologada. |
| 5 | `UKI_PROFILE=PROPOSED` | Perfil UKI proposto em nível contratual. |
| 6 | `KEY_HIERARCHY=SPECIFIED_DRAFT` | Hierarquia de 5 chaves em rascunho normativo. |
| 7 | `KEY_CEREMONY=NOT_EXECUTED` | Nenhuma cerimônia offline de geração de chaves foi executada. |
| 8 | `TRUST_ANCHORS=NOT_SELECTED` | Nenhuma âncora de confiança concreta de produção foi selecionada. |
| 9 | `TPM_PROFILE=NOT_FROZEN` | Perfil de uso do TPM 2.0 não está congelado. |
| 10 | `PCR_PROFILE=NOT_SPECIFIED` | Perfil `ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1` permanece pendente; nenhum índice de PCR está congelado em produção. |
| 11 | `ATTESTATION=NOT_IMPLEMENTED` | Serviço operacional de atestação remota ainda não implementado. |
| 12 | `ANTI_ROLLBACK=PLATFORM_DEPENDENT` | Sem contador monotônico validado em hardware/plataforma, reportar obrigatoriamente `NOT_ENFORCED`. |
| 13 | `RECOVERY=NOT_IMPLEMENTED` | Modo `ARKHE-RECOVERY` ainda não implementado nem testado. |
| 14 | `TESTS=NOT_RUN` | Critérios `BOOT-AT-001..BOOT-AT-018` e `RIM-AT-001..RIM-AT-012` permanecem em `NOT_RUN` em hardware/plataforma alvo. |
| 15 | `HOMOLOGATION=NOT_ESTABLISHED` | Nenhuma homologação de firmware, bootloader ou plataforma foi estabelecida. |
| 16 | `KERNEL_CONFIG=NOT_GENERATED` | Nenhum arquivo `.config` de kernel foi gerado. |
| 17 | `PRODUCTION_CONFIG=NOT_GENERATED` | Proibido gerar ou comitar `.config` de produção nesta etapa. |
| 18 | `ISO=NOT_GENERATED` | Nenhuma imagem `.iso` foi gerada. |
| 19 | `INSTALLER=NOT_GENERATED` | Nenhum instalador foi gerado. |
| 20 | `KERNEL_CUSTOMIZATION=NOT_AUTHORIZED` | Nenhuma customização de kernel está autorizada. |
| 21 | `IMPLEMENTATION=NOT_AUTHORIZED` | Nenhuma implementação operacional de produção está autorizada por este documento. |
| 22 | `FREEZE=NOT_AUTHORIZED` | Nenhum congelamento (*freeze*) do RIM ou do perfil PCR está autorizado. |

---

## 3. Modelo Lógico do Manifesto de Integridade de Referência (RIM)

Cada instância lógica de RIM (avaliada em memória ou futuramente serializada após fechamento dos gates) é definida pelos **12 campos obrigatórios** abaixo. A ausência, truncamento ou tipo inválido de qualquer campo impede `VERIFIED_WITHIN_SCOPE` e impõe `INDETERMINATE` ou `REJECTED`.

| # | Campo do RIM | Conteúdo Normativo | Regra *Fail-Closed* |
| --- | --- | --- | --- |
| 1 | `rim_schema_version` | Versão lógica do manifesto (`arkhe.linux.boot.rim.v0.1`). | Ausente ou incompatível -> `INDETERMINATE`. |
| 2 | `rim_id` | Identificador único e imutável do manifesto de referência. | Ausente ou vazio -> `INDETERMINATE`. |
| 3 | `contract_ref` | Referência normativa ao contrato pai (`ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1`). | Divergente -> `REJECTED`. |
| 4 | `substrate` | Substrato alvo obrigatório (`ARKHE-OS / LINUX-KERNEL-SUBSTRATE`). | Divergente -> `REJECTED`. |
| 5 | `pcr_profile_ref` | Identificador do perfil PCR vinculado (`ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1`). | Ausente -> `INDETERMINATE`. |
| 6 | `pcr_profile_status` | Estado do perfil PCR (`NOT_SPECIFIED`, `NOT_FROZEN` ou `FROZEN`). | Qualquer valor diferente de `FROZEN` impede `VERIFIED_WITHIN_SCOPE` e impõe `INDETERMINATE`. |
| 7 | `tpm_hash_bank` | Algoritmo de banco PCR exigido (`SHA-256`). | `SHA-1` ou qualquer algoritmo distinto de `SHA-256` -> `REJECTED`. |
| 8 | `expected_pcr_digests` | Mapa `{pcr_index -> digest_sha256}` com digests hexadecimais minúsculos de 64 caracteres (32 bytes) para cada PCR coberto pelo escopo. | Mapa vazio, índice fora de `0..23` ou digest malformado -> `REJECTED` / `INDETERMINATE`. |
| 9 | `allowed_event_types` | Conjunto fechado de tipos de evento TCG permitidos no `Event Log` para o escopo avaliado. | Evento desconhecido fora da lista fechada -> `REJECTED`. |
| 10 | `signer_key_id` | Chave lógica autorizada a assinar o RIM (`ARKHE-ROOT-RELEASE-KEY`, `ARKHE-BOOT-SIGNING-KEY` ou `ARKHE-RECOVERY-SIGNING-KEY`). | `ARKHE-REPOSITORY-KEY` ou `ARKHE-ATTESTATION-AK` assinando RIM/UKI -> `REJECTED`. |
| 11 | `anti_rollback_status` | Estado declarado do controle anti-rollback (`ENFORCED` apenas com contador monotônico validado em hardware; caso contrário `NOT_ENFORCED`). | `ENFORCED` sem contador monotônico validado em hardware -> `REJECTED`. |
| 12 | `expected_uki_digest_sha256` | Resumo `SHA-256` esperado da `Signed Unified Kernel Image` quando aplicável ao escopo operacional. | Divergência contra evidência coletada -> `REJECTED`. |

### 3.1 Separação Estrita das 5 Chaves Nomeadas no Fluxo RIM

Em paridade estrita com `AL-BOOT-I05`:

- `ARKHE-ROOT-RELEASE-KEY`: raiz offline que ancora delegação das chaves subordinadas de boot e recuperação.
- `ARKHE-BOOT-SIGNING-KEY`: assina exclusivamente a `Signed Unified Kernel Image` (UKI) e artefatos da cadeia de boot operacional.
- `ARKHE-RECOVERY-SIGNING-KEY`: assina exclusivamente imagens e artefatos de `ARKHE-RECOVERY` (`RECOVERY_BOOTED`), independente de rede, `AGI.go` e `Arkhe Governance Runtime`.
- `ARKHE-REPOSITORY-KEY`: restrita a metadados de repositórios de pacotes; **proibida** de assinar UKI, RIM de boot ou `Quote` TPM.
- `ARKHE-ATTESTATION-AK`: restrita à assinatura de `Quote` TPM 2.0 no protocolo de atestação; **proibida** de assinar UKI, binários ou manifestos de release.

---

## 4. Algoritmo Determinístico de Replay do `Event Log` TPM 2.0 (`SHA-256`)

A reconstrução dos registradores PCR a partir do `Event Log` TPM 2.0 deve ser estritamente determinística e *fail-closed*:

1. **Banco Obrigatório `SHA-256`:** todas as entradas do `Event Log` devem declarar `hash_bank = "SHA-256"` e `digest_sha256` com exatamente 64 dígitos hexadecimais minúsculos (32 bytes). Qualquer entrada com `SHA-1` ou outro algoritmo causa **`REJECTED`** imediato.
2. **Sequência Monotônica Sem Lacunas:** as entradas devem possuir `sequence_index` inteiro estritamente consecutivo iniciando em `0` (`0, 1, 2, ..., N-1`). `Event Log` vazio, duplicação de índice, fora de ordem ou lacuna de sequência causa **`REJECTED`**.
3. **Validação de Índice PCR e Tipo de Evento:** `pcr_index` deve pertencer ao intervalo `0 <= pcr_index <= 23`. Quando `allowed_event_types` for declarado no RIM, qualquer evento com `event_type` fora do conjunto permitido causa **`REJECTED`**.
4. **Regra de Extensão Criptográfica:** para cada PCR `p` referenciado no `Event Log`:
   - Estado inicial: `PCR[p]_0 = 0x00 * 32` (32 bytes zerados).
   - A cada evento `e` direcionado a `p` com digest de 32 bytes `d = bytes.fromhex(e.digest_sha256)`:
     ```text
     PCR[p]_{k+1} = SHA256(PCR[p]_k || d)
     ```
5. **Digest Composto de Seleção de PCR (`pcr_digest_sha256`):** dada a seleção ordenada de índices de PCR `S = sorted(pcr_selection)`:
   ```text
   pcr_digest_sha256 = SHA256(concat(PCR[p] for p in S))
   ```
   A ausência de qualquer índice `p` de `S` nos PCRs reconstruídos causa **`REJECTED`**.

---

## 5. Verificação *Fail-Closed* de `Quote` TPM 2.0 com `nonce` Anti-Replay

A verificação do `Quote` emitido pelo TPM 2.0 contra o `Event Log` reconstruído e contra o RIM exige todas as condições abaixo em sequência *fail-closed*:

1. **Entropia e Uso Único do `nonce` (`AL-BOOT-I09`):**
   - `challenge_nonce` deve ser uma sequência hexadecimal válida com comprimento mínimo de **`32` bytes (`64` caracteres hexadecimais, `>= 256` bits)**.
   - `nonce` ausente, malformado ou menor que `32` bytes -> **`REJECTED`**.
   - Se `challenge_nonce` já tiver sido consumido anteriormente (presente no registro anti-replay `seen_nonces`) -> **`REJECTED`** (bloqueio de replay).
2. **Vínculo Exato de `qualifying_data`:**
   - `quote.qualifying_data_hex` deve coincidir em tempo constante (`hmac.compare_digest`) com `challenge_nonce`. Qualquer divergência -> **`REJECTED`**.
3. **Papel Exclusivo da Chave de Atestação (`ARKHE-ATTESTATION-AK`):**
   - `quote.signer_key_id` deve ser obrigatoriamente `"ARKHE-ATTESTATION-AK"`. Uso de qualquer outra chave (ex.: `ARKHE-REPOSITORY-KEY`, `ARKHE-BOOT-SIGNING-KEY`) -> **`REJECTED`**.
4. **Verificação Criptográfica da Assinatura do `Quote`:**
   - A assinatura sobre a estrutura canônica de atestação (contendo `quote_id`, `signer_key_id`, `hash_bank`, `pcr_selection`, `pcr_digest_sha256` e `qualifying_data_hex`) deve ser validada em tempo constante. Assinatura inválida ou adulterada -> **`REJECTED`**.
5. **Coerência `Event Log <-> Quote <-> RIM`:**
   - `quote.pcr_digest_sha256` deve coincidir com o digest composto reconstruído a partir do `Event Log`. Divergência -> **`REJECTED`**.
   - Todo PCR exigido em `rim.expected_pcr_digests` deve estar coberto por `quote.pcr_selection` e coincidir exatamente com o valor reconstruído do `Event Log`. Ausência de PCR exigido -> **`INDETERMINATE`**; divergência de valor -> **`REJECTED`**.
6. **Portão Epistêmico de Perfil PCR (`AL-BOOT-I02`, `AL-BOOT-I08`):**
   - Mesmo quando `Event Log`, `Quote`, `nonce` e digests do RIM estiverem coerentes, se `rim.pcr_profile_status != "FROZEN"` (por exemplo, `PCR_PROFILE=NOT_SPECIFIED` ou `TPM_PROFILE=NOT_FROZEN`), o avaliador **nunca** pode emitir `VERIFIED_WITHIN_SCOPE`; o veredito obrigatório é **`INDETERMINATE`**.
7. **Honestidade Epistêmica de Anti-Rollback (`AL-BOOT-I10`):**
   - Se `rim.anti_rollback_status == "ENFORCED"` sem `hardware_monotonic_counter_validated == True`, o avaliador deve rejeitar imediatamente (**`REJECTED`**). Na ausência de contador monotônico validado em hardware, o estado deve ser explicitamente **`NOT_ENFORCED`**.

---

## 6. Mapeamento para os 9 Estados Normativos

| Condição de Avaliação do RIM / `Event Log` / `Quote` | Estado Normativo Resultante | Regra *Fail-Closed* |
| --- | --- | --- |
| Nenhuma evidência avaliada ainda | `UNVERIFIED` | Nunca tratado como confiável. |
| Assinatura local da UKI válida sem medição TPM/RIM | `VERIFIED_BOOT_CHAIN` | Não implica Measured Boot nem Remote Attestation. |
| `Event Log` e `Quote` coletados, pendentes de política/RIM | `MEASURED_BOOT_AVAILABLE` | Não equivale a `VERIFIED_WITHIN_SCOPE`. |
| `Event Log` `SHA-256` + `Quote` + `nonce` + RIM coerentes **e** `pcr_profile_status == FROZEN` | `VERIFIED_WITHIN_SCOPE` | Único caminho permitido; bloqueado sob qualquer lacuna. |
| `PCR_PROFILE=NOT_SPECIFIED`, `TPM_PROFILE=NOT_FROZEN` ou evidência obrigatória incompleta | `INDETERMINATE` | Impede `VERIFIED_WITHIN_SCOPE`. |
| `SHA-1`, lacuna de sequência, `nonce` curto/divergente/replayed, assinatura inválida, papel de chave indevido, divergência de PCR ou `ENFORCED` falso em anti-rollback | `REJECTED` | Rejeição imediata com códigos de falha explícitos. |
| Falha crítica impedindo boot operacional confiável | `RECOVERY_REQUIRED` | Exige transição controlada para recuperação. |
| Boot assinado por `ARKHE-RECOVERY-SIGNING-KEY` sem rede/`AGI.go`/`Arkhe Governance Runtime` | `RECOVERY_BOOTED` | Nunca equivale a `VERIFIED_WITHIN_SCOPE`. |
| Violações persistentes de integridade ou tentativas repetidas de replay/rollback | `QUARANTINED` | Isolamento até investigação forense e re-homologação. |

---

## 7. Invariantes Normativos do RIM (`RIM-I01` .. `RIM-I10`)

| Invariante | Nome Curto | Regra Normativa *Fail-Closed* |
| --- | --- | --- |
| `RIM-I01` | **Preservação das Travas Epistêmicas** | Todas as travas (`PCR_PROFILE=NOT_SPECIFIED`, `TPM_PROFILE=NOT_FROZEN`, `IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED`) permanecem ativas até fechamento dos gates. |
| `RIM-I02` | **Banco Exclusivo `SHA-256`** | Somente o banco `SHA-256` é aceito no `Event Log`, no `Quote` e no RIM; `SHA-1` ou algoritmos desconhecidos resultam em `REJECTED`. |
| `RIM-I03` | **Replay Determinístico Sem Lacunas** | O replay de PCR inicia em `0x00 * 32`, estende via `SHA256(PCR_k || digest)` e rejeita lacunas ou desordenação de `sequence_index`. |
| `RIM-I04` | **Anti-Replay Estrito por `nonce` (`>= 32` bytes)** | Todo `Quote` exige `nonce` fresco de uso único com `>= 32` bytes vinculado exatamente a `qualifying_data`; reutilização ou divergência resulta em `REJECTED`. |
| `RIM-I05` | **Exclusividade de `ARKHE-ATTESTATION-AK`** | Apenas `ARKHE-ATTESTATION-AK` pode assinar `Quote` TPM; qualquer outra chave da hierarquia de 5 chaves resulta em `REJECTED`. |
| `RIM-I06` | **Coerência Fechada `Event Log <-> Quote <-> RIM`** | O `pcr_digest_sha256` reconstruído do `Event Log` deve coincidir com o `Quote`, e cada PCR exigido no RIM deve coincidir exatamente. |
| `RIM-I07` | **Bloqueio de `VERIFIED_WITHIN_SCOPE` sob `PCR_PROFILE=NOT_SPECIFIED`** | Enquanto `pcr_profile_status` não for `FROZEN`, a avaliação nunca promove para `VERIFIED_WITHIN_SCOPE` (retorna `INDETERMINATE`). |
| `RIM-I08` | **Política Fechada de Eventos Desconhecidos** | Eventos fora de `allowed_event_types` são rejeitados (`REJECTED`) sem tolerância silenciosa. |
| `RIM-I09` | **Honestidade em Anti-Rollback** | Ausência de contador monotônico validado em hardware exige `NOT_ENFORCED`; alegar `ENFORCED` sem suporte validado resulta em `REJECTED`. |
| `RIM-I10` | **Consumo *Read-Only* dos Schemas Canônicos** | `AOS-HW-001.schema.json`, `AOS-BOOT-001.schema.json` e `AOS-RECOVERY-001.schema.json` permanecem imutáveis (`READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS`). |

---

## 8. Critérios de Aceitação do RIM (`RIM-AT-001` .. `RIM-AT-012` — Todos em `NOT_RUN`)

Os critérios de homologação em plataforma/hardware abaixo permanecem em **`NOT_RUN`** (`TESTS=NOT_RUN`) até execução independente em ambiente qualificado:

| ID | Critério de Aceitação Normativo | Invariante Alvo | Status |
| --- | --- | --- | --- |
| `RIM-AT-001` | Validar preservação de todas as travas epistêmicas e rejeição de promoção prematura de `PCR_PROFILE`. | `RIM-I01` | `NOT_RUN` |
| `RIM-AT-002` | Comprovar rejeição imediata (`REJECTED`) de `Event Log` ou `Quote` em banco `SHA-1`. | `RIM-I02` | `NOT_RUN` |
| `RIM-AT-003` | Validar reconstrução determinística de PCRs a partir de `0x00 * 32` com `SHA256(PCR_k || digest)` em hardware TPM 2.0 real. | `RIM-I03` | `NOT_RUN` |
| `RIM-AT-004` | Comprovar rejeição (`REJECTED`) diante de lacuna ou reordenação de `sequence_index` no `Event Log`. | `RIM-I03` | `NOT_RUN` |
| `RIM-AT-005` | Comprovar rejeição (`REJECTED`) diante de `nonce` ausente, menor que 32 bytes ou divergente de `qualifying_data`. | `RIM-I04` | `NOT_RUN` |
| `RIM-AT-006` | Comprovar bloqueio anti-replay (`REJECTED`) quando um `nonce` válido anterior for reapresentado. | `RIM-I04` | `NOT_RUN` |
| `RIM-AT-007` | Validar rejeição (`REJECTED`) quando chave fora de `ARKHE-ATTESTATION-AK` tentar assinar `Quote`. | `RIM-I05` | `NOT_RUN` |
| `RIM-AT-008` | Comprovar rejeição (`REJECTED`) diante de adulteração na assinatura do `Quote` ou no `pcr_digest_sha256`. | `RIM-I06` | `NOT_RUN` |
| `RIM-AT-009` | Comprovar classificação `INDETERMINATE` (nunca `VERIFIED_WITHIN_SCOPE`) enquanto `PCR_PROFILE=NOT_SPECIFIED`. | `RIM-I07` | `NOT_RUN` |
| `RIM-AT-010` | Comprovar rejeição (`REJECTED`) diante de evento desconhecido fora de `allowed_event_types`. | `RIM-I08` | `NOT_RUN` |
| `RIM-AT-011` | Comprovar rejeição (`REJECTED`) de alegação `anti_rollback_status=ENFORCED` sem contador monotônico validado em hardware. | `RIM-I09` | `NOT_RUN` |
| `RIM-AT-012` | Verificar paridade ponta a ponta entre `ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1`, `ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1` e `arkhe-linux-hardware-boot-matrix-v0.1.json` sem mutação de `AOS-*-001`. | `RIM-I10` | `NOT_RUN` |

---

## 9. Bloqueios Pendentes do RIM (`RIM-B01` .. `RIM-B06`)

| # | Bloqueio | Descrição Objetiva da Condição Bloqueante | Vínculo no Contrato Pai | Status |
| --- | --- | --- | --- | --- |
| 1 | `RIM-B01` | Revisão formal e congelamento de `ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1` definindo índices exatos de PCR em `SHA-256`. | `AL-BOOT-B03`, `PCR_PROFILE=NOT_SPECIFIED` | `BLOCKED` |
| 2 | `RIM-B02` | Cerimônia offline das 5 chaves nomeadas e definição da cadeia de certificação de `ARKHE-ATTESTATION-AK`. | `AL-BOOT-B04`, `KEY_CEREMONY=NOT_EXECUTED` | `BLOCKED` |
| 3 | `RIM-B03` | Homologação da cadeia UKI (`shim + segundo estágio`) gerando medições reproduzíveis para povoar `expected_pcr_digests`. | `AL-BOOT-B05`, `AL-BOOT-B06` | `BLOCKED` |
| 4 | `RIM-B04` | Implementação e auditoria independente do serviço operacional de atestação remota e emissão de `nonce`. | `AL-BOOT-B08`, `ATTESTATION=NOT_IMPLEMENTED` | `BLOCKED` |
| 5 | `RIM-B05` | Qualificação empírica de contador monotônico de hardware por plataforma alvo para anti-rollback. | `AL-BOOT-B09`, `ANTI_ROLLBACK=PLATFORM_DEPENDENT` | `BLOCKED` |
| 6 | `RIM-B06` | Execução reproduzível e independente de `RIM-AT-001..RIM-AT-012` em hardware alvo antes de qualquer autorização de freeze. | `AL-BOOT-B11`, `AL-BOOT-B12`, `FREEZE=NOT_AUTHORIZED` | `BLOCKED` |

---

## 10. Guarda Consumidora e Veredito Final

- **Documento:** `ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1` (`Normative Reference Integrity Manifest Specification`)
- **Guarda Consumidora (*Fail-Closed*):** `tests/test_arkhe_linux_boot_rim_contract.py` valida a integridade textual e contratual deste manifesto, sua paridade com `ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1` e `arkhe-linux-hardware-boot-matrix-v0.1.json`, e executa o avaliador *fail-closed* em memória para `Event Log` TPM 2.0 (`SHA-256`) + `Quote` com `nonce` anti-replay.
- **Estado Normativo Vigente:** `CONTRACT=SPECIFIED_DRAFT`, `RIM_PROFILE=SPECIFIED_DRAFT`, `PCR_PROFILE=NOT_SPECIFIED`, `TPM_PROFILE=NOT_FROZEN`, `ATTESTATION=NOT_IMPLEMENTED`, `TESTS=NOT_RUN`, `IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED`.
