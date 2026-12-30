# Auditoria Normativa — `ARKHE-OS-KERNEL-BOOT-ATTESTATION-JSON-SCHEMA-AUDIT-v0.1`

> **AVISO EPISTÊMICO E ESTADO NORMATIVO ESTRITO (*FAIL-CLOSED* — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-OS-KERNEL-BOOT-ATTESTATION-JSON-SCHEMA-AUDIT-v0.1`
> - **Versão:** `v0.1.0 · Normative Audit Report`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Trilha / Loop Vinculado:** `dHi93Ie89Sc` (*Arkhe-OS — Arquitetura, Trust Kernel & Homologação*)
> - **Base Auditada:** empilhada sobre o PR `#543` (`stitch/kernel-boot-attestation-json-schema-v0-1-jm1-951d0cc9-4648-45da-8494-36ba6d9092e2`) em confronto campo a campo com `docs/contracts/ARKHE-OS-KERNEL-BOOT-ATTESTATION-EVIDENCE-SCHEMA-v0.1.md` (`#534`).
> - **Invariante Epistêmico Central:** `JSON_SCHEMA_ACCEPTED != CRYPTOGRAPHICALLY_VERIFIED`
> - **Congelamento:** `FREEZE = NOT_AUTHORIZED` (`FREEZE_NOT_AUTHORIZED`)
> - **Claims Explicitamente Proibidos:** `RUNTIME_INTEGRITY` e `SYSTEM_SECURE`
> - **Taxa de Verificação das 17 Fixtures (`kernel-bjs-fixtures-verified-pct`):** **`17/17` (`100%`)** executadas e validadas em engine real JSON Schema Draft 2020-12 (`Draft202012Validator` + `FormatChecker` com política estrita `format: date-time` RFC 3339), complementadas por **8 casos de regressão** (`REG-SEMVER-001..003`, `REG-UNIQUE-001`, `REG-HEX-001`, `REG-ORACLE-SYNTAX-001`, `REG-ORACLE-SEMANTIC-001`, `REG-ORACLE-CRYPTO-001`).

---

## 1. Escopo, Artefatos Auditados e Proibições *Fail-Closed*

Esta auditoria normativa verifica a conformidade estrutural, semântica declarativa e contratual de:

1. `docs/contracts/arkhe-os-kernel-boot-attestation.schema.json` (`$id = urn:arkhe:os:kernel:boot-attestation:json-schema:0.1.0`, JSON Schema Draft 2020-12)
2. `docs/contracts/fixtures/arkhe-os-kernel-boot-attestation-fixtures-v0.1.json` (7 fixtures positivas `POS-001..POS-007`, 10 fixtures negativas `NEG-001..NEG-010` e 8 casos de regressão `audit_regression_fixtures`)

contra a especificação normativa de origem `docs/contracts/ARKHE-OS-KERNEL-BOOT-ATTESTATION-EVIDENCE-SCHEMA-v0.1.md` (`#534`).

### 1.1 Proibições Estritas Preservadas (*Fail-Closed*)

| Dimensão | Estado Obrigatório | Verificação na Auditoria |
| --- | --- | --- |
| **Equivalência estrutural vs. criptográfica** | `JSON_SCHEMA_ACCEPTED != CRYPTOGRAPHICALLY_VERIFIED` | Preservado explicitamente no schema (`x-arkhe-contract.validation_boundary`), nas fixtures (`explicit_prohibitions` e `boot_integrity_verified_rule`) e no vetor `REG-ORACLE-CRYPTO-001`. |
| **Implementação/simulação criptográfica** | `CRYPTOGRAPHIC_VALIDATION_NOT_INCLUDED` | Zero verificação de assinatura, hash real, cadeia X.509 ou cotação TPM no schema ou nos testes. |
| **Configuração `.config` de produção** | `PRODUCTION_CONFIG_NOT_AUTHORIZED` | Zero `.config` de produção gerado ou autorizado. |
| **Seleção de hardware, PCRs e trust anchors** | `HARDWARE_NOT_SELECTED`, `PCR_SELECTION_NOT_AUTHORIZED` | Campos `hardware_selected` e `pcr_selection_authorized` travados em `const: false`; `slot_reference_label` restrito a `^ABSTRACT_SLOT_[A-Z0-9_]+$`. |
| **Congelamento (Freeze)** | `FREEZE = NOT_AUTHORIZED` (`FREEZE_NOT_AUTHORIZED`) | Mantido explicitamente bloqueado no schema, nas fixtures e neste relatório. |
| **Claims fora de escopo** | Proibição de `RUNTIME_INTEGRITY` e `SYSTEM_SECURE` | Bloqueados em `enum`/`const` do schema e verificados por testes negativos fail-closed. |
| **Fronteiras de frentes paralelas** | Isolamento estrito | Nenhum arquivo exclusivo de `BOOT-INTEGRITY-CONTRACT-v0.1`, `SECURITY-BASELINE-v0.1`, `THREAT-MODEL-v0.1` ou `UNIFIED-SOURCE-TREE-v0.1` foi criado ou alterado. |

---

## 2. Invariantes Normativos da Auditoria (`BOOT-AUD-I01..BOOT-AUD-I07`)

| ID | Invariante | Critério Verificável (*Fail-Closed*) | Status |
| --- | --- | --- | --- |
| `BOOT-AUD-I01` | **Meta-schema Draft 2020-12 válido** | `docs/contracts/arkhe-os-kernel-boot-attestation.schema.json` deve declarar `$schema = https://json-schema.org/draft/2020-12/schema` e passar integralmente em `Draft202012Validator.check_schema(schema)`. | `PASS` |
| `BOOT-AUD-I02` | **Fechamento estrutural e limites determinísticos** | Todo objeto em `$defs` declara `additionalProperties: false`; strings, arrays e inteiros declaram limites explícitos (`minLength`/`maxLength`, `minItems`/`maxItems`, `minimum`/`maximum`) e arrays do tipo conjunto declaram `uniqueItems: true`. | `PASS` |
| `BOOT-AUD-I03` | **Política explícita de `format: date-time`** | Validação Draft 2020-12 exige `FormatChecker` com asserção estrita RFC 3339 para `format: date-time` (evitando a armadilha annotation-only do Draft 2020-12); em `v0.1` (`date_time_fields_in_v0_1 = 0`), timestamps usam inteiro monotônico `created_at_monotonic_ms`. | `PASS` |
| `BOOT-AUD-I04` | **Separação de planos e oracle de 5 classes** | Toda entrada e fixture é classificada sem ambiguidade nas 5 classes (`POSITIVE_STRUCTURAL`, `NEGATIVE_SYNTAX`, `NEGATIVE_SCHEMA`, `NEGATIVE_SEMANTIC`, `OUT_OF_SCOPE_CRYPTOGRAPHIC`), mantendo `JSON_SCHEMA_ACCEPTED != CRYPTOGRAPHICALLY_VERIFIED`. | `PASS` |
| `BOOT-AUD-I05` | **Higiene estrita de padrões SemVer e hex** | Todos os campos `*_version` / `schema_version` rejeitam versões zero-padded (`01.0.0`, `0.1.01`) e aceitam SemVer multi-dígito válido (`0.1.10`, `0.1.0-draft`), com regressão automatizada; `digest_hex_placeholder` exige hex de comprimento par (`^([0-9a-f]{2})+$`). | `PASS` |
| `BOOT-AUD-I06` | **Execução real 17/17 das fixtures na engine Draft 2020-12** | As 7 fixtures positivas (`POS-001..POS-007`) passam (`POSITIVE_STRUCTURAL` / `SCHEMA_PASS`) e as 10 fixtures negativas (`NEG-001..NEG-010`) falham conforme o oracle (`NEGATIVE_SCHEMA`), atingindo `kernel-bjs-fixtures-verified-pct = 100%` (`17/17`). | `PASS` |
| `BOOT-AUD-I07` | **Rastreabilidade de deltas `#534` ↔ `#543` e proibições intactas** | Todas as divergências entre `EVIDENCE-SCHEMA-v0.1.md` (`#534`) e o JSON Schema (`#543`) ficam registradas com ID (`AUD-F01..AUD-F09`), mantendo `FREEZE = NOT_AUTHORIZED`, zero criptografia, zero `.config` e bloqueio de `RUNTIME_INTEGRITY`/`SYSTEM_SECURE`. | `PASS` |

---

## 3. Conferência Campo a Campo (`EVIDENCE-SCHEMA-v0.1.md` `#534` vs. JSON Schema `#543`)

### 3.1 Mapeamento Estrutural dos 7 Objetos Principais e Estruturas Auxiliares

| Objeto em `#534` (`EVIDENCE-SCHEMA-v0.1.md`) | Definição em `#543` (`$defs`) | Campos Cobertos em `#543` | Deltas / Divergências Registradas |
| --- | --- | --- | --- |
| `AttestationRequest` (`request_id`, `schema_version`, `challenge_nonce >= 32B`, `freshness_window`, `requested_scope`, `expected_policy_ref`, `extensions`) | `AttestationVerificationRequest` | `record_type`, `schema_version`, `request_id`, `boot_session_id`, `envelope_ref`, `policy_ref`, `nonce_ref`, `requested_checks`, `structural_precheck_status`, `requests_external_crypto_verification`, `requests_external_semantic_verification` | `challenge_nonce >= 32B` e `freshness_window` representados por referência (`nonce_ref` + `BJS-SEM-005`); `extensions` bloqueadas por `additionalProperties: false` (`AUD-F04`). |
| `AttestationResponse` (`response_id`, `request_ref`, `quote_ref`, `event_log_ref`, `evidence_limitations`, `produced_at_monotonic_ns`, `references`, `extensions`) | `BootAttestationEnvelope` | `record_type`, `schema_version`, `attestation_id`, `boot_session_id`, `evidence_profile_ref`, `payload_format`, `payload_encoding`, `opaque_payload_blob`, `opaque_signature_blob`, `external_validation_required`, `created_at_monotonic_ms` | Granularidade temporal `ms` vs. `ns` monotônico; referências e limitações ainda não materializadas como subestruturas `ObjectReference`/`EvidenceLimitations` (`AUD-F04`). |
| `AttestationQuote` (`quote_id`, `qualifying_data`, `measurement_claims_abstract`, `signature_envelope_abstract`, `attestation_key_ref`, `hardware_selection_status`, `extensions`) | `AttestationQuotePlaceholder` | `record_type`, `schema_version`, `quote_id`, `boot_session_id`, `quote_format_ref`, `nonce_binding_ref`, `selected_slots_count`, `opaque_quote_bytes_b64`, `opaque_signature_bytes_b64`, `hardware_selected: false`, `pcr_selection_authorized: false` | Neutralidade de hardware/PCR preservada por `const: false`; `attestation_key_ref` delegada ao plano externo `BJS-SEM-003` (`AUD-F04`). |
| `MeasurementEventLog` (`log_id`, `log_format_abstract`, `events <= 65536`, `ordering_monotonic_index`, `unknown_event_policy`, `digest_chain_abstract`, `extensions`) | `AttestationEvidenceChain` + `BootMeasurementClaim` | `chain_id`, `chain_length`, `entries[entry_index, measurement_id, previous_entry_ref, stage_label]`, `cryptographic_chain_verified: false` + `measurement_id`, `component_role`, `stage_order`, `slot_reference_label`, `digest_algorithm_ref`, `digest_hex_placeholder`, `measurement_source_class`, `verified_cryptographically: false` | Teto conservador `maxItems: 64` (< `65536` de `#534`); acoplamento `chain_length == entries.length` delegado a `BJS-SEM-009` (`AUD-F07`); `digest_hex_placeholder` endurecido para hex par (`AUD-F08`). |
| `ReferenceValueSet` (`reference_set_id`, `policy_version`, `substrate_profile`, `expected_measurements_abstract`, `validity_window`, `provenance_refs`, `trust_anchor_selection_status`, `extensions`) | `AttestationPolicyReference` | `record_type`, `schema_version`, `policy_ref_id`, `policy_version`, `policy_scope`, `required_stages`, `allowed_verdict_states`, `allow_silent_downgrade: false`, `external_policy_engine_required: true` | `policy_version` endurecido para SemVer 2.0.0 estrito (`AUD-F01`); `required_stages` e `allowed_verdict_states` receberam `uniqueItems: true` (`AUD-F05`); `validity_window`/`provenance_refs` delegados a `BJS-SEM-010..013` (`AUD-F04`). |
| `BootIntegrityVerdict` (`verdict_id`, `request_ref`, `response_ref`, `reference_set_ref`, 17 checks `BOOT-REQ-001..BOOT-LIMIT-001`, `limitations_summary`, `overall_status`, `policy_decision_external_ref`, `extensions`) | `AttestationVerificationDecision` | `record_type`, `schema_version`, `decision_id`, `request_id`, `boot_session_id`, `structural_status`, `cryptographic_status`, `semantic_status`, `policy_status`, `final_verdict`, `reason_codes`, `boot_integrity_verified_authorized` + `allOf`/`if`/`then`/`else` | Condicional `if`/`then`/`else` impede `BOOT_INTEGRITY_VERIFIED` apenas com `SCHEMA_PASS`; `reason_codes` recebeu `uniqueItems: true` (`AUD-F05`); catálogo granular de 17 checks `BOOT-REQ-001..BOOT-LIMIT-001` registrado como delta para `v0.2` (`AUD-F04`). |
| `EvidenceLimitations` + auxiliares `ObjectReference` (`<= 256`) e `Extension` (`CRITICAL`/`NON_CRITICAL`, `<= 32`) | Não materializados como `$defs` separados em `v0.1` | Representação parcial via `reason_codes` e campos `*_ref` planos; fechamento estrito `additionalProperties: false` rejeita qualquer extensão não declarada. | Registrado em `AUD-F04` como lacuna de alinhamento conceitual para `v0.2` (mantendo comportamento fail-closed em `v0.1`, pois extensões desconhecidas são rejeitadas). |

### 3.2 Auditoria Completa de Campos de Versão / SemVer

Todos os campos de versão presentes em `docs/contracts/arkhe-os-kernel-boot-attestation.schema.json` foram auditados (e verificada a ausência de subobjetos `reference_value_reference`, `evidence_reference`, `reference_set_reference`, `policy_reference`, `extensions`, `quote_format_version`, `log_format_version`, `scope_version` e `check_version` no schema `v0.1`):

| Caminho no Schema | Definição Anterior (`#543`) | Definição Corrigida (`AUD-F01`) | Efeito na Regressão (`0.1.10` vs `01.0.0`) |
| --- | --- | --- | --- |
| `$defs.*.properties.schema_version` (todas as 7 `$defs`) | `{"type": "string", "const": "0.1.0"}` | Mantido `const: "0.1.0"` | Imune a zero-padding ou regex truncada por estar fixado exatamente em `"0.1.0"`. |
| `$defs.AttestationPolicyReference.properties.policy_version` | `pattern: "^[A-Za-z0-9._-]+$"` (permissiva — aceitava `01.0.0`, `0.1.01`, `foo`) | `minLength: 5`, `maxLength: 64`, `pattern: "^(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\\.[0-9A-Za-z-]+)*)?(\\+[0-9A-Za-z-]+(\\.[0-9A-Za-z-]+)*)?$"` | Aceita `0.1.0-draft` (`POS-005`) e `0.1.10` (`REG-SEMVER-001`); rejeita `01.0.0` (`REG-SEMVER-002`) e `0.1.01` (`REG-SEMVER-003`). |
| `x-arkhe-contract.version` | `"0.1.0"` | `"0.1.0"` | SemVer 2.0.0 válido. |

---

## 4. Matrizes Normativas de Auditoria

### 4.1 Matriz de Definições (`DEF-A01..DEF-A10`)

| ID | Alvo / Verificação | Evidência Auditada | Resultado |
| --- | --- | --- | --- |
| `DEF-A01` | `$schema` Draft 2020-12 e `$id` URN canônico | `$schema = https://json-schema.org/draft/2020-12/schema`; `$id = urn:arkhe:os:kernel:boot-attestation:json-schema:0.1.0`. | `PASS` |
| `DEF-A02` | Cardinalidade exata de `$defs` e bijeção `oneOf` na raiz | Exatamente 7 `$defs` acopladas 1-para-1 ao `oneOf` da raiz via discriminador `record_type` mutuamente exclusivo. | `PASS` |
| `DEF-A03` | `BootAttestationEnvelope` | 11 campos obrigatórios, `external_validation_required: const true`, `created_at_monotonic_ms >= 0`, `additionalProperties: false`. | `PASS` |
| `DEF-A04` | `BootMeasurementClaim` | 11 campos obrigatórios, `verified_cryptographically: const false`, `slot_reference_label` abstrato (`^ABSTRACT_SLOT_[A-Z0-9_]+$`), `digest_hex_placeholder` endurecido para hex par (`AUD-F08`). | `PASS` |
| `DEF-A05` | `AttestationQuotePlaceholder` | 11 campos obrigatórios, `hardware_selected: const false` e `pcr_selection_authorized: const false`, impedindo seleção prematura de TPM/PCR. | `PASS` |
| `DEF-A06` | `AttestationEvidenceChain` | 7 campos obrigatórios, `entries` com `minItems: 1`, `maxItems: 64`, `additionalProperties: false` também nos itens de `entries`, `cryptographic_chain_verified: const false`. | `PASS` |
| `DEF-A07` | `AttestationPolicyReference` | 9 campos obrigatórios, `policy_scope` fechado em `BOOT_ATTESTATION_ONLY`, `allow_silent_downgrade: const false`, `policy_version` endurecido para SemVer 2.0.0 (`AUD-F01`), `uniqueItems: true` (`AUD-F05`). | `PASS` |
| `DEF-A08` | `AttestationVerificationRequest` | 11 campos obrigatórios, `structural_precheck_status` fechado em `SCHEMA_PASS`, `requests_external_crypto_verification: const true`, `requests_external_semantic_verification: const true`, `uniqueItems: true` em `requested_checks` (`AUD-F05`). | `PASS` |
| `DEF-A09` | `AttestationVerificationDecision` | 12 campos obrigatórios, regra `allOf`/`if`/`then`/`else` exigindo aprovação simultânea das 4 camadas para `BOOT_INTEGRITY_VERIFIED`, `uniqueItems: true` em `reason_codes` (`AUD-F05`). | `PASS` |
| `DEF-A10` | Rastreabilidade de deltas contra `#534` | Divergências de nomenclatura e estruturas futuras (`EvidenceLimitations`, `ObjectReference`, `Extension`, 17 checks `BOOT-REQ-001..BOOT-LIMIT-001`, `challenge_nonce >= 32B`) documentadas em `AUD-F04` com `FREEZE = NOT_AUTHORIZED`. | `PASS_WITH_TRACKED_DELTA` |

### 4.2 Matriz Estrutural e de Fronteiras (`STR-A01..STR-A15`)

| ID | Controle Estrutural Auditado | Evidência / Correção Aplicada | Resultado |
| --- | --- | --- | --- |
| `STR-A01` | Meta-schema Draft 2020-12 (`check_schema`) | `Draft202012Validator.check_schema(schema)` aprovado sem erros nem advertências. | `PASS` |
| `STR-A02` | Fechamento recursivo de objetos | 100% dos nós `"type": "object"` em `$defs` (incluindo `entries.items`) declaram `"additionalProperties": false`. | `PASS` |
| `STR-A03` | Discriminação `oneOf` sem ambiguidade | Cada `$def` possui `record_type` distinto via `const`; nenhuma instância pode satisfazer duas ramificações simultaneamente. | `PASS` |
| `STR-A04` | Limites de strings (`minLength`/`maxLength`) | Todos os campos `string` sem `const`/`enum` possuem `minLength` e `maxLength` finitos (`<= 4096` para blobs, `<= 128` para IDs/digests, `<= 64` para labels/versões). | `PASS` |
| `STR-A05` | Limites de inteiros (`minimum`/`maximum`) | Todos os campos `integer` declaram `minimum` e `maximum` finitos (`created_at_monotonic_ms <= 2^53 - 1`, `stage_order <= 64`, `selected_slots_count <= 64`, `chain_length <= 64`, `entry_index <= 63`). | `PASS` |
| `STR-A06` | Limites de arrays (`minItems`/`maxItems` + `uniqueItems`) | Todos os arrays declaram `minItems`/`maxItems`; arrays de conjunto (`required_stages`, `allowed_verdict_states`, `requested_checks`, `reason_codes`) corrigidos com `uniqueItems: true` (`AUD-F05`). | `PASS` |
| `STR-A07` | Regex SemVer estrita (`policy_version` e `schema_version`) | `policy_version` corrigido de `^[A-Za-z0-9._-]+$` para SemVer 2.0.0 estrito (`AUD-F01`), aceitando `0.1.10` e `0.1.0-draft` e rejeitando `01.0.0` e `0.1.01`. | `PASS` |
| `STR-A08` | Formato hexadecimal alinhado a bytes | `digest_hex_placeholder` corrigido para `^([0-9a-f]{2})+$` (`AUD-F08`), rejeitando comprimento ímpar (`REG-HEX-001`). | `PASS` |
| `STR-A09` | Política explícita `format: date-time` | `x-arkhe-contract.format_policy` declara `STRICT_RFC3339_FORMAT_CHECKER_REQUIRED`, `draft_2020_12_annotation_trap_mitigated: true`, `date_time_fields_in_v0_1: 0`; `FormatChecker` verificado com RFC 3339 estrito (`AUD-F02`). | `PASS` |
| `STR-A10` | Regra condicional `BOOT_INTEGRITY_VERIFIED` | `if/then/else` em `AttestationVerificationDecision` bloqueia `BOOT_INTEGRITY_VERIFIED` se qualquer camada externa (`cryptographic_status`, `semantic_status`, `policy_status`) não estiver aprovada ou se `reason_codes` não estiver vazio. | `PASS` |
| `STR-A11` | Bloqueio de claims proibidos | `RUNTIME_INTEGRITY` e `SYSTEM_SECURE` ausentes de todos os `enum`/`const` permitidos e rejeitados pelo validador. | `PASS` |
| `STR-A12` | Neutralidade de hardware/PCR/trust anchor | `hardware_selected: false`, `pcr_selection_authorized: false`, `HARDWARE_NOT_SELECTED: true`, `PCR_SELECTION_NOT_AUTHORIZED: true`. | `PASS` |
| `STR-A13` | Separação estrutural vs. criptográfica | `JSON_SCHEMA_ACCEPTED != CRYPTOGRAPHICALLY_VERIFIED` e `CRYPTOGRAPHIC_VALIDATION_NOT_INCLUDED: true`; zero lógica ou simulação criptográfica. | `PASS` |
| `STR-A14` | Fronteiras externas de parser e semântica | Limites globais `16 MiB`, profundidade `32` (parser) e coerência `chain_length == len(entries)` (`BJS-SEM-009`) explicitamente documentados fora do alcance do JSON Schema (`AUD-F07`). | `PASS` |
| `STR-A15` | Bloqueio de promoção/freeze e artefatos proibidos | `FREEZE = NOT_AUTHORIZED`, `CDDL_PROTOBUF = NOT_GENERATED`, `PRODUCTION_CONFIG_NOT_AUTHORIZED: true`, `OPERATIONAL_BUILD_NOT_AUTHORIZED: true`, `IMPLEMENTATION_NOT_AUTHORIZED: true`. | `PASS` |

### 4.3 Matriz de Fixtures e Oracle (`FIX-A01..FIX-A10`)

| ID | Verificação de Fixtures / Oracle | Evidência Empírica (Draft 2020-12 + `FormatChecker`) | Resultado |
| --- | --- | --- | --- |
| `FIX-A01` | Cobertura 1-para-1 das 7 `$defs` nas 7 positivas | `POS-001..POS-007` cobrem bijetivamente todas as 7 `$defs` e passam `7/7` (`POSITIVE_STRUCTURAL` / `SCHEMA_PASS`). | `PASS` |
| `FIX-A02` | Execução das 10 fixtures negativas `NEG-001..NEG-010` | `10/10` rejeitadas pela engine Draft 2020-12 (`NEGATIVE_SCHEMA`), correspondendo ao oracle granular em cada caso. | `PASS` |
| `FIX-A03` | Métrica `kernel-bjs-fixtures-verified-pct` | **`17/17` fixtures (`100%`)** verificadas em engine real Draft 2020-12 (`jsonschema 4.26.0` + `FormatChecker`). | `PASS` |
| `FIX-A04` | Oracle completo de 5 classes | `classification_oracle.audit_oracle_5_classes` mapeia `POSITIVE_STRUCTURAL`, `NEGATIVE_SYNTAX`, `NEGATIVE_SCHEMA`, `NEGATIVE_SEMANTIC` e `OUT_OF_SCOPE_CRYPTOGRAPHIC` (`AUD-F03`). | `PASS` |
| `FIX-A05` | Regressão SemVer válida (`0.1.10`) | `REG-SEMVER-001` (`policy_version = "0.1.10"`) aceita em Draft 2020-12 (`POSITIVE_STRUCTURAL`). | `PASS` |
| `FIX-A06` | Regressão SemVer zero-padded (`01.0.0`, `0.1.01`) | `REG-SEMVER-002` e `REG-SEMVER-003` rejeitadas em Draft 2020-12 (`NEGATIVE_SCHEMA` / `SCHEMA_FORMAT_PATTERN_ERROR`). | `PASS` |
| `FIX-A07` | Regressão `uniqueItems: true` e hex alinhado a bytes | `REG-UNIQUE-001` (estágio duplicado) e `REG-HEX-001` (17 dígitos hex) rejeitadas em Draft 2020-12 (`NEGATIVE_SCHEMA`). | `PASS` |
| `FIX-A08` | Vetores de fronteira das classes externas do oracle | `REG-ORACLE-SYNTAX-001` (`NEGATIVE_SYNTAX`), `REG-ORACLE-SEMANTIC-001` (`NEGATIVE_SEMANTIC`, `BJS-SEM-009`) e `REG-ORACLE-CRYPTO-001` (`OUT_OF_SCOPE_CRYPTOGRAPHIC`, `BJS-SEM-001`) validados. | `PASS` |
| `FIX-A09` | Observação de fixtures multi-falha (`NEG-009`, `NEG-010`) | `NEG-009` aciona 2 falhas `pattern` (`slot_reference_label` + `digest_hex_placeholder`) e `NEG-010` aciona 2 falhas de limite (`maxLength` + `minItems`); ambas mapeiam de forma consistente para `NEGATIVE_SCHEMA` (`AUD-F06`). | `PASS` |
| `FIX-A10` | Ausência de claims proibidos nas fixtures | Zero ocorrência de `RUNTIME_INTEGRITY` ou `SYSTEM_SECURE` em qualquer payload de fixture positiva, negativa ou de regressão. | `PASS` |

---

## 5. Política Explícita de `format: date-time` (Draft 2020-12)

No JSON Schema Draft 2020-12, a palavra-chave `format` é tratada por padrão como **anotação** (*annotation-only*), não como asserção bloqueante, a menos que o validador habilite explicitamente a verificação de formato (`FormatChecker`). Para eliminar essa classe de falha silenciosa:

1. Toda execução da engine Draft 2020-12 sobre este contrato **DEVE** instanciar `Draft202012Validator(schema, format_checker=FormatChecker())` com verificador estrito **RFC 3339** ativo para `format: date-time` (validado empiricamente aceitando `2026-12-30T05:00:00Z` e rejeitando `2026-13-45`, `not-a-date` e `2026-12-30 05:00:00` sem separador/offset RFC 3339).
2. Na versão `v0.1.0` do schema (`date_time_fields_in_v0_1 = 0`), nenhum campo utiliza `format: date-time` de relógio de parede: o carimbo temporal em `BootAttestationEnvelope` usa `created_at_monotonic_ms` (inteiro monotônico `>= 0`), evitando dependência de RTC/NTP não confiável no *early boot*.
3. A política fica registrada de forma verificável por máquina em `x-arkhe-contract.format_policy` (no schema) e `format_policy` (nas fixtures), garantindo que qualquer campo `format: date-time` adicionado em revisões futuras seja automaticamente enforçado em modo *fail-closed*.

---

## 6. Registro Rastreável de Achados e Resoluções (`AUD-F01..AUD-F09`)

| ID | Severidade | Artefato | Evidência do Achado | Resolução Aplicada | Status |
| --- | --- | --- | --- | --- | --- |
| `AUD-F01` | `HIGH` | `arkhe-os-kernel-boot-attestation.schema.json` + fixtures | `AttestationPolicyReference.properties.policy_version` usava `pattern: "^[A-Za-z0-9._-]+$"`, aceitando versões zero-padded inválidas (`01.0.0`, `0.1.01`) e strings arbitrárias não-SemVer. | Substituído por regex SemVer 2.0.0 estrita `^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$` (`minLength: 5`); adicionadas regressões `REG-SEMVER-001` (`0.1.10`), `REG-SEMVER-002` (`01.0.0`) e `REG-SEMVER-003` (`0.1.01`). | `RESOLVED` |
| `AUD-F02` | `HIGH` | `arkhe-os-kernel-boot-attestation.schema.json` + fixtures | Ausência de política explícita de `format: date-time` para mitigar comportamento annotation-only do Draft 2020-12. | Adicionado bloco normativo `format_policy` (`STRICT_RFC3339_FORMAT_CHECKER_REQUIRED`) no schema e nas fixtures; execução real verificada com `FormatChecker` RFC 3339 estrito. | `RESOLVED` |
| `AUD-F03` | `HIGH` | `arkhe-os-kernel-boot-attestation-fixtures-v0.1.json` | Oracle definia categorias granulares (`SCHEMA_*`, `*_ERROR`), mas não mapeava as 5 classes canônicas de auditoria (`POSITIVE_STRUCTURAL`, `NEGATIVE_SYNTAX`, `NEGATIVE_SCHEMA`, `NEGATIVE_SEMANTIC`, `OUT_OF_SCOPE_CRYPTOGRAPHIC`). | Adicionado `classification_oracle.audit_oracle_5_classes` e vetores de fronteira `REG-ORACLE-SYNTAX-001`, `REG-ORACLE-SEMANTIC-001` e `REG-ORACLE-CRYPTO-001`, preservando 100% das 17 fixtures originais (`7` + `10`). | `RESOLVED` |
| `AUD-F04` | `HIGH` | `#534` vs. `#543` | Divergência estrutural/nomenclatural entre os 7 objetos conceituais + `ObjectReference` + `Extension` + 17 checks (`BOOT-REQ-001..BOOT-LIMIT-001`) de `#534` e as 7 `$defs` de `#543`. | Mapeada integralmente na Seção 3.1; mantido `FREEZE = NOT_AUTHORIZED` para reconciliação completa em `v0.2` sem quebrar a compatibilidade de `#543`. | `TRACKED_FOR_V0_2` |
| `AUD-F05` | `MEDIUM` | `arkhe-os-kernel-boot-attestation.schema.json` + fixtures | Arrays do tipo conjunto (`required_stages`, `allowed_verdict_states`, `requested_checks`, `reason_codes`) permitiam itens duplicados por ausência de `uniqueItems: true`. | Adicionado `"uniqueItems": true` nos 4 arrays no schema e caso de regressão `REG-UNIQUE-001` nas fixtures. | `RESOLVED` |
| `AUD-F06` | `MEDIUM` | `arkhe-os-kernel-boot-attestation-fixtures-v0.1.json` | `NEG-009` e `NEG-010` disparam duas violações simultâneas da mesma categoria estrutural cada uma. | Documentado na matriz `FIX-A09`; ambas preservam classificação unívoca `NEGATIVE_SCHEMA` sem ambiguidade. | `DOCUMENTED` |
| `AUD-F07` | `LOW` | `arkhe-os-kernel-boot-attestation.schema.json` + fixtures | JSON Schema Draft 2020-12 não compara campos irmãos (`chain_length == len(entries)`) nem tamanho global (`16 MiB`) ou profundidade (`32`). | Fronteira documentada em `STR-A14` e comprovada pelo vetor `REG-ORACLE-SEMANTIC-001` (`BJS-SEM-009` / `NEGATIVE_SEMANTIC`). | `DOCUMENTED` |
| `AUD-F08` | `LOW` | `arkhe-os-kernel-boot-attestation.schema.json` + fixtures | `digest_hex_placeholder` usava `^[0-9a-f]+$`, aceitando strings hexadecimais de comprimento ímpar (não alinhadas a bytes). | Endurecido para `^([0-9a-f]{2})+$` e adicionado caso de regressão `REG-HEX-001`. | `RESOLVED` |
| `AUD-F09` | `INFO` | `arkhe-os-kernel-boot-attestation.schema.json` + fixtures | Marcadores literais `JSON_SCHEMA_ACCEPTED != CRYPTOGRAPHICALLY_VERIFIED` e `FREEZE = NOT_AUTHORIZED` estavam implícitos apenas em prosa/flags booleanas. | Adicionados marcadores literais em `x-arkhe-contract.validation_boundary`, `x-arkhe-contract.prohibitions` e `explicit_prohibitions`. | `RESOLVED` |

---

## 7. Verificação Consumidora *Fail-Closed*

Esta auditoria e as correções aplicadas são protegidas pelos seguintes testes consumidores/regressão fail-closed:

- `crates/arkhe-os-core/tests/aos_terminology_and_epistemic_guard_test.rs::test_kernel_boot_attestation_json_schema_audit_v0_1_contract`
- `tests/test_boot_attestation_evidence_schema.py::test_boot_attestation_json_schema_audit_v0_1_fail_closed`
- `tests/test_boot_attestation_evidence_schema.py::test_boot_attestation_json_schema_audit_semver_regression_fail_closed`

Se este relatório de auditoria, o schema corrigido, a política `format: date-time`, o oracle de 5 classes ou a regressão SemVer (`0.1.10` aceita / `01.0.0` e `0.1.01` rejeitadas) forem removidos ou violados, os testes consumidores falham imediatamente em modo *fail-closed*.
