# Template de Relatório de Conformidade — `ARKHE-OS-CORE-CONFORMANCE-PACKAGE-v0.1`

> **AVISO EPISTÊMICO ESTRITO (NÃO REMOVER NEM ATENUAR)**
>
> - **`status`:** `GENERATED_LOCAL_NOT_INDEPENDENTLY_VERIFIED` (`COMPUTED_LOCALLY` ≠ `VERIFIED`; `VECTORS_NOT_VERIFIED` até dupla verificação independente)
> - **`cddl`:** `SPECIFIED_DRAFT_NOT_COMPILED` (`CONFORMANCE_SPECIFICATION_DRAFT`)
> - **`implementation`:** `NOT_AUTHORIZED` (`OS implementation = NOT_AUTHORIZED` / `IMPLEMENTATION_NOT_AUTHORIZED`)
> - **`freeze`:** `NOT_AUTHORIZED` (`FREEZE = NOT_AUTHORIZED` / `FREEZE_NOT_AUTHORIZED`)
> - **Microkernel (`seL4`):** mantido exclusivamente como referência futura sob o escopo `AOS-MICROKERNEL`; **não** constitui requisito de implementação nem dependência desta fase normativa.

---

## 1. Metadados do Relatório de Conformidade

| Campo | Valor Obrigatório |
| --- | --- |
| Pacote normativo | `ARKHE-OS-CORE-CONFORMANCE-PACKAGE-v0.1` |
| Contratos cobertos | `AOS-CBOR-C14N-1`, `AOS-AUTH-001`, `AOS-EFFECT-001`, `AOS-RECOVERY-001` |
| Perfil de serialização | `AOS-CBOR-C14N-1` (RFC 8949 *core deterministic encoding*, chaves inteiras ordenadas por bytes, sem `float`, sem *indefinite-length*, sem chaves duplicadas, sem campos desconhecidos) |
| Envelope criptográfico | `aos-cose-sign1` (`COSE_Sign1` sem tag externa, `unprotected = {}`, `protected` com `1: -8`, `3: "application/aos-capability+cbor"`, `4: kid`, Ed25519 puro sobre `Sig_structure` sem pré-hash SHA-256 adicional) |
| External AAD canônico | `ARKHE-AOS-AUTH-001-v1` |
| Domínio de hash chain | `AOS-EFFECT-HASH-1`: `SHA256(ASCII("ARKHE/AOS-EFFECT/RECORD/v1") \|\| 0x00 \|\| DetCBOR(R_n))` (com `28: record_digest` excluído do preimage) |
| Catálogo de fixtures adversariais | `docs/contracts/fixtures/aos-cp-fixtures-v0.1.json` (46 fixtures sob `fixture-envelope`: `AOS-AUTH-FX-001..016`, `AOS-EFFECT-FX-001..014`, `AOS-REC-FX-001..016`) |
| `status` | `GENERATED_LOCAL_NOT_INDEPENDENTLY_VERIFIED` (`VECTORS_NOT_VERIFIED`) |
| `cddl` | `SPECIFIED_DRAFT_NOT_COMPILED` (`CONFORMANCE_SPECIFICATION_DRAFT`) |
| `implementation` | `NOT_AUTHORIZED` (`IMPLEMENTATION_NOT_AUTHORIZED`) |
| `freeze` | `NOT_AUTHORIZED` (`FREEZE_NOT_AUTHORIZED`) |
| Referência futura de microkernel | `seL4` apenas como referência futura (`AOS-MICROKERNEL`) |
| Commit SHA auditado | `<PREENCHER_SHA_40_CHARS>` |
| Data UTC da execução | `<PREENCHER_YYYY-MM-DDTHH:MM:SSZ>` |
| Auditor responsável | `<PREENCHER_IDENTIDADE_AUDITOR>` |

---

## 1.1 Digests Canônicos do Pacote (`ARKHE-OS-CORE-CONFORMANCE-PACKAGE-v0.1`)

Todos os digests abaixo são referências geradas localmente (`GENERATED_LOCAL_NOT_INDEPENDENTLY_VERIFIED`) e **não** equivalem a verificação independente até o fechamento integral de `CP-AC01..AC10`:

| Artefato Canônico | Tamanho (bytes) | SHA-256 Canônico | Estado Epistêmico |
| --- | --- | --- | --- |
| `cddl_sha256` | `N/A` (gramática CDDL) | `256f2b8b2afe6ff326b3b443f5cdafdbcd544a81273b2213b8dd09fd1b924a5a` | `SPECIFIED_DRAFT_NOT_COMPILED` |
| `auth-capability-payload.cbor` | `319` | `538fbabac2cd29252d3f0e56a52139609d43c3ddb154e36661e6db041f21412c` | `GENERATED_LOCAL_NOT_INDEPENDENTLY_VERIFIED` |
| `auth-protected-header.cbor` | `47` | `f98562f7c9278504140530d1b87150b73ec872e80f25fcee6f830ea6d1187630` | `GENERATED_LOCAL_NOT_INDEPENDENTLY_VERIFIED` |
| `auth-sig-structure.cbor` | `405` | `df279b60ee3142e5af6f38b228f7a29600eed465992b1f6cfa7bf001ed11565b` | `GENERATED_LOCAL_NOT_INDEPENDENTLY_VERIFIED` |
| `auth-cose-sign1.cbor` | `439` | `246e7880cae0a9ddc2afc84aee2511f771f3546faa83d7c14c9b38b0e508c265` | `GENERATED_LOCAL_NOT_INDEPENDENTLY_VERIFIED` |
| `effect-record-001` | `N/A` (`record_digest`) | `29a0ad27143513e5c8baace9f47a591a40d295cf60e773196f831da23ed992db` | `GENERATED_LOCAL_NOT_INDEPENDENTLY_VERIFIED` |
| `effect-record-002` | `N/A` (`record_digest`) | `768ea0ae104e679a196c26e41cb853eb2813747954342195e7198f622c2fcd13` | `GENERATED_LOCAL_NOT_INDEPENDENTLY_VERIFIED` |

---

## 2. Reconciliação Explícita do External AAD (`AOS-AUTH-001`)

Esta seção registra de forma imutável a reconciliação do valor de `external_aad` aplicado à estrutura `Sig_structure` do envelope `COSE_Sign1` (`AOS-AUTH-001`):

| Atributo | Valor | Situação Normativa |
| --- | --- | --- |
| External AAD canônico vigente | `ARKHE-AOS-AUTH-001-v1` | **OBRIGATÓRIO** em todos os envelopes `aos-cose-sign1`, vetores e fixtures |
| External AAD de rascunho anterior (legado) | `AOS-AUTH-001/v1` | **OBSOLETO E EXPLICITAMENTE REJEITADO** (`DENY` — `AOS_AUTH_ERR_LEGACY_EXTERNAL_AAD`) |

Regras de reconciliação:
1. Qualquer implementação, vetor ou fixture que utilize `AOS-AUTH-001/v1` **deve** falhar de modo *fail-closed* com decisão `DENY` (coberto pela fixture `AOS-AUTH-FX-002`).
2. Nenhum mecanismo de compatibilidade retroativa, fallback silencioso ou tentativa dupla de verificação (*dual-AAD fallback*) é permitido.
3. Toda assinatura válida em `AOS-AUTH-001` deve ser verificada exclusivamente com Ed25519 puro (`alg = -8`) sobre `Sig_structure = ["Signature1", body_protected, bstr(ASCII("ARKHE-AOS-AUTH-001-v1")), payload]`, sem pré-hash SHA-256 adicional.

---

## 3. Protocolo de Dupla Verificação Independente (Obrigatório para `CP-AC01..AC10`)

Nenhum critério em `CP-AC01..AC10` pode transitar de `OPEN` / `GENERATED_LOCAL_NOT_INDEPENDENTLY_VERIFIED` para `VERIFIED` com base em execução única ou cálculo local (`COMPUTED_LOCALLY` ≠ `VERIFIED`). O fechamento exige simultaneamente:

1. **2 validadores CDDL independentes** (implementações distintas, sem compartilhamento de parser CDDL/CBOR, executados sobre a gramática `cddl_sha256 = 256f2b8b2afe6ff326b3b443f5cdafdbcd544a81273b2213b8dd09fd1b924a5a` e produzindo resultado idêntico em 100% dos casos positivos e negativos).
2. **2 bibliotecas Ed25519 independentes** (implementações criptográficas distintas conforme RFC 8032 com verificação estrita, executadas sobre a mesma `Sig_structure` com External AAD `ARKHE-AOS-AUTH-001-v1` e sem pré-hash SHA-256 adicional).

### 3.1 Registro dos 2 Validadores CDDL Independentes

| Papel | Validador CDDL | Versão / Commit SHA | Ambiente / OS | Comando Reproduzível | Digest SHA-256 do Artefato / Evidência | Status |
| --- | --- | --- | --- | --- | --- | --- |
| Validador CDDL Independente #1 | `RustAosConformanceVerifier` (`crates/arkhe-usf/src/canonical.rs`, parser RFC 8610 independente) | `arkhe-usf 0.1.0` (`Rust 1.96.0`) | `ubuntu-latest` (`.github/workflows/aos-core-conformance.yml`) | `cargo test -p arkhe-usf --test schema_f1_contracts -- --nocapture` | `cddl_sha256: 256f2b8b2afe6ff326b3b443f5cdafdbcd544a81273b2213b8dd09fd1b924a5a` (registrado em `docs/contracts/AOS-CORE-CONFORMANCE-REPORT-v0.1.md`) | `CI_CONFIGURED` |
| Validador CDDL Independente #2 | `python-independent-rfc8610-cddl-v2` (`scripts/verify_aos_core_conformance.py`, Python puro sem parser compartilhado) | `Python 3.12` (stdlib, sem `assert`) | `ubuntu-latest` (`.github/workflows/aos-core-conformance.yml`) | `python3 -O scripts/verify_aos_core_conformance.py --require-pynacl --write-report docs/contracts/AOS-CORE-CONFORMANCE-REPORT-v0.1.md` | `fixtures_sha256: 2cd91471dba3130e1db9c71c716461cb47a8847e86b1ee8d49f481e140de0838` (registrado em `docs/contracts/AOS-CORE-CONFORMANCE-REPORT-v0.1.md`) | `CI_CONFIGURED` |

### 3.2 Registro das 2 Bibliotecas Ed25519 Independentes

| Papel | Biblioteca Ed25519 | Versão / Commit SHA | Modo de Verificação | Comando Reproduzível | Digest SHA-256 do Artefato / Evidência | Status |
| --- | --- | --- | --- | --- | --- | --- |
| Biblioteca Ed25519 Independente #1 | `ed25519-dalek` (`verify_strict`) | `ed25519-dalek 3.0.0` (`Cargo.lock`) | Ed25519 puro (`alg = -8`), External AAD `ARKHE-AOS-AUTH-001-v1`, sem pré-hash SHA-256 | `cargo test -p arkhe-usf --test schema_f1_contracts -- --nocapture` | `vectors_sha256: 187753cde13f297885bfa87de151adeb5d6142018fbe849489811f43030200d5` (registrado em `docs/contracts/AOS-CORE-CONFORMANCE-REPORT-v0.1.md`) | `CI_CONFIGURED` |
| Biblioteca Ed25519 Independente #2 | `cryptography` (OpenSSL) + `PyNaCl` (libsodium) | `cryptography==46.0.7` + `pynacl==1.5.0` (pin CI) | Ed25519 puro (`alg = -8`), External AAD `ARKHE-AOS-AUTH-001-v1`, sem pré-hash SHA-256 | `python3 -O scripts/verify_aos_core_conformance.py --require-pynacl --write-report docs/contracts/AOS-CORE-CONFORMANCE-REPORT-v0.1.md` | `fixtures_sha256: 2cd91471dba3130e1db9c71c716461cb47a8847e86b1ee8d49f481e140de0838` (registrado em `docs/contracts/AOS-CORE-CONFORMANCE-REPORT-v0.1.md`) | `CI_CONFIGURED` |

### 3.3 Formato Canônico de Saída JSON/Markdown (`--write-report`)

Todo relatório reproduzível publicado em `docs/contracts/AOS-CORE-CONFORMANCE-REPORT-v0.1.md` via `scripts/verify_aos_core_conformance.py --write-report` **deve** ser determinístico (sem carimbos de tempo voláteis ou caminhos absolutos locais) e incorporar o bloco JSON canônico abaixo, delimitado pelos marcadores HTML `<!-- BEGIN: aos-core-conformance-evidence-json -->` e `<!-- END: aos-core-conformance-evidence-json -->`, auditado pelo teste consumidor `crates/arkhe-os-core/tests/aos_terminology_and_epistemic_guard_test.rs::test_aos_core_conformance_report_hash_parity`:

```json
{
  "schema_version": "aos.core.conformance.report.v0.1",
  "package_id": "ARKHE-OS-CORE-CONFORMANCE-PACKAGE-v0.1",
  "cddl_sha256": "<sha256sum docs/contracts/aos-core-v0.1.cddl>",
  "fixtures_sha256": "<sha256sum docs/contracts/fixtures/aos-cp-fixtures-v0.1.json>",
  "vectors_sha256": "<sha256sum docs/contracts/vectors/aos-cp-vectors-v0.1.json>",
  "fixtures_merkle_sha256": "<sha256 determinístico de fixture_id:subject_sha256 para todas as 46 fixtures>",
  "fixtures_total": 46,
  "json_hex_fixtures": 0,
  "det_cbor_valid_fixtures": 46,
  "cddl_rules_parsed": 24,
  "cose_sign1_ed25519_checked": 7,
  "inner_negative_cbor_checked": 5,
  "cddl_validators": [
    "rust-arkhe-usf-rfc8610-cddl-v1",
    "python-independent-rfc8610-cddl-v2"
  ],
  "ed25519_libraries": [
    "rust-ed25519-dalek-3.0.0",
    "python-cryptography-openssl",
    "python-pynacl-libsodium"
  ],
  "cp_ac_status": {
    "CP-AC01": "PASS",
    "CP-AC02": "PASS",
    "CP-AC03": "PASS",
    "CP-AC04": "PASS",
    "CP-AC05": "PASS",
    "CP-AC06": "PASS",
    "CP-AC07": "OPEN",
    "CP-AC08": "OPEN",
    "CP-AC09": "OPEN",
    "CP-AC10": "OPEN"
  },
  "open_blocking_items": {
    "CP-B07": "OPEN (BLOCKING)",
    "CP-B09": "OPEN (BLOCKING)",
    "CP-B10": "OPEN (BLOCKING)",
    "CP-B11": "OPEN (BLOCKING)",
    "CP-B12": "OPEN (BLOCKING)"
  },
  "epistemic_status": "PARTIAL_G0_CRYPTO_CDDL_CI_VERIFIED_FREEZE_NOT_AUTHORIZED",
  "freeze": "NOT_AUTHORIZED",
  "implementation": "NOT_AUTHORIZED",
  "sel4_scope": "OUT_OF_SCOPE_AOS_MICROKERNEL_ONLY"
}
```

---

## 4. Invariantes do Pacote de Conformidade (`CP-I01..I10`)

| ID | Invariante Normativo | Contratos Relacionados | Evidência / Fixture | Status |
| --- | --- | --- | --- | --- |
| `CP-I01` | Serialização determinística estrita `AOS-CBOR-C14N-1` com igualdade byte a byte na reserialização (sem `float`, sem *indefinite-length*, sem chaves duplicadas, sem *trailing bytes*, sem campos desconhecidos). | `AOS-CBOR-C14N-1` | `AOS-AUTH-FX-006..008`, `AOS-REC-FX-014` | `GENERATED_LOCAL_NOT_INDEPENDENTLY_VERIFIED` |
| `CP-I02` | Envelope `aos-cose-sign1` sem tag externa, `unprotected = {}`, `alg = -8` (Ed25519 puro sobre `Sig_structure`) e External AAD exclusivo `ARKHE-AOS-AUTH-001-v1` (rejeitando `AOS-AUTH-001/v1`). | `AOS-AUTH-001` | `AOS-AUTH-FX-001..005`, `AOS-AUTH-FX-009` | `GENERATED_LOCAL_NOT_INDEPENDENTLY_VERIFIED` |
| `CP-I03` | `EffectiveAuthority = Issuer ∩ Parent ∩ Delegation ∩ Policy ∩ Runtime`; delegação apenas restringe escopo e exige `resource-scope` com `8: scope_validation_profile_id` e `9: scope_validation_profile_version`. | `AOS-AUTH-001` | `AOS-AUTH-FX-001`, `AOS-AUTH-FX-010..011` | `GENERATED_LOCAL_NOT_INDEPENDENTLY_VERIFIED` |
| `CP-I04` | `RevocationState` estritamente monotônico em `(revocation_epoch, sequence)` com rejeição de rollback, cascata de revogação em delegação e reserva atômica local para `max_uses`. | `AOS-AUTH-001` | `AOS-AUTH-FX-012..016` | `GENERATED_LOCAL_NOT_INDEPENDENTLY_VERIFIED` |
| `CP-I05` | Encadeamento criptográfico `AOS-EFFECT-HASH-1`: `SHA256(ASCII("ARKHE/AOS-EFFECT/RECORD/v1") \|\| 0x00 \|\| DetCBOR(R_n))` com `28: record_digest` excluído do preimage, detecção de fork (`LEDGER_FORK_DETECTED`), adulteração de `prev_hash`, referência `effect-record-001` / `effect-record-002` e divergência de checkpoint externo. | `AOS-EFFECT-001` | `AOS-EFFECT-FX-001..002`, `AOS-EFFECT-FX-005..009`, `AOS-EFFECT-FX-013..014` | `GENERATED_LOCAL_NOT_INDEPENDENTLY_VERIFIED` |
| `CP-I06` | `effect-record` completo de 28 campos exige tupla `22: idempotency-scope` completa (`principal_id`, `resource_id`, `action_id`, `idempotency_key`, `recipient_or_domain_id`), proibindo auto-atestação `ACKNOWLEDGED -> COMPLETED`, coerção `PARTIAL != FAILED` e *retry* cego em `NON_IDEMPOTENT`. | `AOS-EFFECT-001` | `AOS-EFFECT-FX-003..004`, `AOS-EFFECT-FX-010..012` | `GENERATED_LOCAL_NOT_INDEPENDENTLY_VERIFIED` |
| `CP-I07` | Algoritmo determinístico de recuperação `R0–R8` com promoção `UNCONFIRMED -> COMPLETED` condicionada integralmente a `C1–C11` (ACK nunca satisfaz `C6`; `external-status-query` com `10: query_context_digest` e `external-status-response` com `14: response_context_digest` obrigatórios). | `AOS-RECOVERY-001` | `AOS-REC-FX-001..004` | `GENERATED_LOCAL_NOT_INDEPENDENTLY_VERIFIED` |
| `CP-I08` | Promoção `UNCONFIRMED -> FAILED` condicionada integralmente a `F1–F7` (*timeout* e *socket* fechado nunca satisfazem `F2–F4`); sob evidência insuficiente o efeito permanece em `UNCONFIRMED`. | `AOS-RECOVERY-001` | `AOS-REC-FX-005..008` | `GENERATED_LOCAL_NOT_INDEPENDENTLY_VERIFIED` |
| `CP-I09` | Truncamento parcial de *tail* do WAL é sempre evento auditável (nunca silencioso); corrupção no meio do WAL, rollback ou divergência levam de forma *fail-closed* a `CONTAINMENT` ou `HALTED`; a matriz de estados do OS proíbe `CONTAINMENT -> OPERATIONAL` e `HALTED -> OPERATIONAL` diretos. | `AOS-RECOVERY-001` | `AOS-REC-FX-009..016` | `GENERATED_LOCAL_NOT_INDEPENDENTLY_VERIFIED` |
| `CP-I10` | Disciplina epistêmica estrita: `COMPUTED_LOCALLY` ≠ `VERIFIED`; nenhum vetor é promovido de `GENERATED_LOCAL_NOT_INDEPENDENTLY_VERIFIED` sem 2 validadores CDDL independentes + 2 bibliotecas Ed25519 independentes e fechamento formal do Gate G0. | Governança | Template + Relatório | `GENERATED_LOCAL_NOT_INDEPENDENTLY_VERIFIED` |

---

## 5. Critérios de Aceitação de Conformidade (`CP-AC01..AC10`)

Todos os critérios iniciam em `OPEN (GENERATED_LOCAL_NOT_INDEPENDENTLY_VERIFIED)` e somente podem ser marcados como `PASS` após evidência reproduzível dos **2 validadores CDDL independentes** e das **2 bibliotecas Ed25519 independentes**.

| ID | Critério de Aceitação | Validador CDDL #1 | Validador CDDL #2 | Lib Ed25519 #1 | Lib Ed25519 #2 | Evidência / Digest | Status |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `CP-AC01` | Gramáticas CDDL (`cddl_sha256 = 256f2b8b2afe6ff326b3b443f5cdafdbcd544a81273b2213b8dd09fd1b924a5a`) de `AOS-AUTH-001`, `AOS-EFFECT-001` e `AOS-RECOVERY-001` compilam e validam sem ambiguidade em 2 validadores CDDL independentes (`SPECIFIED_DRAFT_NOT_COMPILED` -> compilado). | `PENDING` | `PENDING` | `N/A` | `N/A` | `<PENDENTE>` | `OPEN` |
| `CP-AC02` | Perfil `AOS-CBOR-C14N-1` validado em ida e volta byte a byte, rejeitando `float`, *indefinite-length*, chaves duplicadas, *trailing bytes* e campos desconhecidos. | `PENDING` | `PENDING` | `N/A` | `N/A` | `<PENDENTE>` | `OPEN` |
| `CP-AC03` | Vetores positivos e adversariais `AOS-AUTH-FX-001..016` (e artefatos `auth-capability-payload.cbor`, `auth-protected-header.cbor`, `auth-sig-structure.cbor`, `auth-cose-sign1.cbor`) verificados com 2 bibliotecas Ed25519 independentes usando exclusivamente External AAD `ARKHE-AOS-AUTH-001-v1` (rejeitando `AOS-AUTH-001/v1`). | `PENDING` | `PENDING` | `PENDING` | `PENDING` | `<PENDENTE>` | `OPEN` |
| `CP-AC04` | Vetores de `resource-scope` (`8: scope_validation_profile_id`, `9: scope_validation_profile_version`), monotonicidade `(revocation_epoch, sequence)`, cascata de delegação e `max_uses` em `AOS-AUTH-FX-010..016` reproduzidos com decisão determinística idêntica. | `PENDING` | `PENDING` | `PENDING` | `PENDING` | `<PENDENTE>` | `OPEN` |
| `CP-AC05` | Vetores `AOS-EFFECT-FX-001..014` validados para `effect-record` de 28 campos, `22: idempotency-scope`, exclusão de `28: record_digest` do preimage, `AOS-EFFECT-HASH-1`, digests `effect-record-001` / `effect-record-002`, `LEDGER_FORK_DETECTED`, auto-atestação e checkpoint externo. | `PENDING` | `PENDING` | `PENDING` | `PENDING` | `<PENDENTE>` | `OPEN` |
| `CP-AC06` | Vetores `AOS-REC-FX-001..016` validados para `external-status-query` (`10: query_context_digest`), `external-status-response` (`14: response_context_digest`), algoritmo `R0–R8`, condições `C1–C11`, condições `F1–F7`, permanência em `UNCONFIRMED`, truncamento auditável de *tail* do WAL e transições *fail-closed* `CONTAINMENT`/`HALTED`. | `PENDING` | `PENDING` | `N/A` | `N/A` | `<PENDENTE>` | `OPEN` |
| `CP-AC07` | Matriz de estados do OS verificada contra transições ilegais (`CONTAINMENT -> OPERATIONAL` direto e `HALTED -> OPERATIONAL` direto bloqueados em `AOS-REC-FX-015..016`). | `PENDING` | `PENDING` | `N/A` | `N/A` | `<PENDENTE>` | `OPEN` |
| `CP-AC08` | Paridade integral entre os 46 envelopes `fixture-envelope` (`1: fixture_id`, `2: contract`, `3: case`, `4: expected_result`, `5: subject_bytes`, `6: subject_sha256`) em `docs/contracts/fixtures/aos-cp-fixtures-v0.1.json`, o template de relatório e os testes executáveis de consumidor. | `PENDING` | `PENDING` | `PENDING` | `PENDING` | `<PENDENTE>` | `OPEN` |
| `CP-AC09` | Reprodutibilidade determinística limpa em ambiente isolado (sem acesso de rede, com checksums SHA-256 registrados para entradas, ferramentas e saídas). | `PENDING` | `PENDING` | `PENDING` | `PENDING` | `<PENDENTE>` | `OPEN` |
| `CP-AC10` | Encerramento formal auditado de todos os bloqueios `CP-B01..B12` e `AOS-CORE-B01..B12` antes de qualquer autorização de `freeze` ou `implementation` do OS. | `PENDING` | `PENDING` | `PENDING` | `PENDING` | `<PENDENTE>` | `OPEN` |

---

## 6. Bloqueios Explícitos do Pacote de Conformidade (`CP-B01..B12`)

Todos os bloqueios abaixo permanecem **explicitamente ABERTOS (`BLOCKING`)** até fechamento formal com evidência independente:

| ID | Bloqueio do Pacote de Conformidade | Condição de Remoção | Status |
| --- | --- | --- | --- |
| `CP-B01` | Ausência de execução confirmada no Validador CDDL Independente #1 sobre `cddl_sha256` (`SPECIFIED_DRAFT_NOT_COMPILED`). | Log assinado e digest SHA-256 do Validador CDDL #1 com 100% de paridade. | `OPEN (BLOCKING)` |
| `CP-B02` | Ausência de execução confirmada no Validador CDDL Independente #2 (implementação distinta). | Log assinado e digest SHA-256 do Validador CDDL #2 sem divergência vs #1. | `OPEN (BLOCKING)` |
| `CP-B03` | Ausência de verificação independente de `AOS-AUTH-FX-001..016` na Biblioteca Ed25519 Independente #1. | Execução estrita RFC 8032 / COSE_Sign1 (`alg = -8`, AAD `ARKHE-AOS-AUTH-001-v1`). | `OPEN (BLOCKING)` |
| `CP-B04` | Ausência de verificação independente de `AOS-AUTH-FX-001..016` na Biblioteca Ed25519 Independente #2. | Execução estrita independente sem divergência vs Biblioteca #1. | `OPEN (BLOCKING)` |
| `CP-B05` | Vetores binários CBOR/COSE permanecem em `GENERATED_LOCAL_NOT_INDEPENDENTLY_VERIFIED` (`COMPUTED_LOCALLY` ≠ `VERIFIED`). | Promoção auditada após `CP-B01..B04` com digests congelados. | `OPEN (BLOCKING)` |
| `CP-B06` | Teste de reserialização byte a byte `AOS-CBOR-C14N-1` ainda sem confirmação cruzada entre 2 implementações. | Evidência de igualdade byte a byte em 2 encoders/decoders CBOR determinísticos independentes. | `OPEN (BLOCKING)` |
| `CP-B07` | Validação concorrente real de reserva atômica local para `max_uses` (`AOS-AUTH-FX-015`) ainda sem harness independente. | Evidência de exclusão mútua determinística sob contenção concorrente. | `OPEN (BLOCKING)` |
| `CP-B08` | Vetores binários de `effect-record` encadeado (`AOS-EFFECT-HASH-1`, `effect-record-001` e `effect-record-002`) ainda sem validação cruzada entre 2 implementações. | Verificação independente de `AOS-EFFECT-FX-001..014` com hash `ARKHE/AOS-EFFECT/RECORD/v1`. | `OPEN (BLOCKING)` |
| `CP-B09` | Simulação determinística de falhas de crash `R0–R8` (`AOS-REC-FX-001..016`) ainda restrita ao plano de especificação/fixtures. | Execução independente cobrindo `C1–C11`, `F1–F7` e truncamento auditável de *tail* do WAL. | `OPEN (BLOCKING)` |
| `CP-B10` | Matriz de transições de estado do OS (`OPERATIONAL` / `DEGRADED` / `CONTAINMENT` / `HALTED`) sem prova formal vinculada ao relatório. | Verificação exaustiva bloqueando `CONTAINMENT -> OPERATIONAL` e `HALTED -> OPERATIONAL` diretos. | `OPEN (BLOCKING)` |
| `CP-B11` | Manifesto de reprodutibilidade (versões exatas, hashes de binários, ambiente isolado) ainda pendente de preenchimento em execução real. | Preenchimento integral das Seções 1 e 3 com checksums verificáveis. | `OPEN (BLOCKING)` |
| `CP-B12` | Aprovação formal do Gate G0 não emitida (`freeze: NOT_AUTHORIZED` / `implementation: NOT_AUTHORIZED`). | Assinatura formal de governança após fechamento integral de `CP-AC01..AC10` e `AOS-CORE-B01..B12`. | `OPEN (BLOCKING)` |

---

## 7. Bloqueios Explícitos dos Contratos Centrais (`AOS-CORE-B01..B12`)

Todos os bloqueios estruturais dos contratos centrais permanecem **explicitamente ABERTOS (`BLOCKING`)** até fechamento do Gate G0:

| ID | Bloqueio dos Contratos Centrais | Contrato Afetado | Status |
| --- | --- | --- | --- |
| `AOS-CORE-B01` | Congelamento normativo de `AOS-CBOR-C14N-1` pendente de validação cruzada dos validadores CDDL. | `AOS-CBOR-C14N-1` | `OPEN (BLOCKING)` |
| `AOS-CORE-B02` | Reconciliação final de todos os consumidores legados que ainda referenciem `AOS-AUTH-001/v1` em vez de `ARKHE-AOS-AUTH-001-v1`. | `AOS-AUTH-001` | `OPEN (BLOCKING)` |
| `AOS-CORE-B03` | Catálogo normativo fechado de perfis de validação de escopo (`8: scope_validation_profile_id` e `9: scope_validation_profile_version`). | `AOS-AUTH-001` | `OPEN (BLOCKING)` |
| `AOS-CORE-B04` | Especificação formal da âncora persistente monotônica para `RevocationState (revocation_epoch, sequence)` resistente a rollback. | `AOS-AUTH-001` | `OPEN (BLOCKING)` |
| `AOS-CORE-B05` | Semântica formal de reserva atômica local e reconciliação pós-crash para capacidades com `max_uses` limitado. | `AOS-AUTH-001` / `AOS-RECOVERY-001` | `OPEN (BLOCKING)` |
| `AOS-CORE-B06` | Fechamento definitivo dos 28 campos de `effect-record`, da tupla completa `22: idempotency-scope` e da exclusão de `28: record_digest` do preimage em CDDL verificado. | `AOS-EFFECT-001` | `OPEN (BLOCKING)` |
| `AOS-CORE-B07` | Protocolo de verificação independente de checkpoints externos assinados e resposta mandatória a `LEDGER_FORK_DETECTED`. | `AOS-EFFECT-001` | `OPEN (BLOCKING)` |
| `AOS-CORE-B08` | Fechamento do contrato de evidência externa para `external-status-query` (`10: query_context_digest`) e `external-status-response` (`14: response_context_digest`). | `AOS-EFFECT-001` / `AOS-RECOVERY-001` | `OPEN (BLOCKING)` |
| `AOS-CORE-B09` | Prova de não vacuidade e completude das condições `C1–C11` (`UNCONFIRMED -> COMPLETED`) e `F1–F7` (`UNCONFIRMED -> FAILED`). | `AOS-RECOVERY-001` | `OPEN (BLOCKING)` |
| `AOS-CORE-B10` | Especificação do evento auditável obrigatório para truncamento parcial de *tail* do WAL e classificação *fail-closed* de corrupção de segmento. | `AOS-RECOVERY-001` | `OPEN (BLOCKING)` |
| `AOS-CORE-B11` | Formalização da matriz de estados do OS e do protocolo de saída controlada de `CONTAINMENT` e `HALTED` (sem salto direto para `OPERATIONAL`). | `AOS-RECOVERY-001` | `OPEN (BLOCKING)` |
| `AOS-CORE-B12` | Delimitação de fronteira arquitetural com o futuro microkernel (`seL4` apenas como referência futura em `AOS-MICROKERNEL`, fora do escopo do Gate G0). | `AOS-MICROKERNEL` | `OPEN (BLOCKING)` |

---

## 8. Inventário das 46 Fixtures Adversariais (`docs/contracts/fixtures/aos-cp-fixtures-v0.1.json`)

Cada fixture obedece obrigatoriamente ao contrato `fixture-envelope`:
- `1: fixture_id`
- `2: contract`
- `3: case`
- `4: expected_result`
- `5: subject_bytes`
- `6: subject_sha256`

| Faixa Canônica de IDs | Quantidade | Contrato | Cobertura Normativa Obrigatória |
| --- | --- | --- | --- |
| `AOS-AUTH-FX-001..016` | 16 | `AOS-AUTH-001` | Assinatura `COSE_Sign1` EdDSA (`alg = -8`, sem tag externa, `unprotected = {}`, Ed25519 puro sem pré-hash), External AAD `ARKHE-AOS-AUTH-001-v1`, rejeição de AAD legado `AOS-AUTH-001/v1`, CBOR determinístico (`AOS-CBOR-C14N-1`), `resource-scope` com `8: scope_validation_profile_id` / `9: scope_validation_profile_version`, revogação monotônica `(revocation_epoch, sequence)`, cascata de delegação e `max_uses`. |
| `AOS-EFFECT-FX-001..014` | 14 | `AOS-EFFECT-001` | `effect-record` completo de 28 campos, `22: idempotency-scope`, `28: record_digest` excluído do preimage, hash chain `SHA256("ARKHE/AOS-EFFECT/RECORD/v1" \|\| 0x00 \|\| DetCBOR(R_n))`, digests de referência `effect-record-001` (`29a0ad27143513e5c8baace9f47a591a40d295cf60e773196f831da23ed992db`) e `effect-record-002` (`768ea0ae104e679a196c26e41cb853eb2813747954342195e7198f622c2fcd13`), fork (`LEDGER_FORK_DETECTED`), auto-atestação e checkpoint externo. |
| `AOS-REC-FX-001..016` | 16 | `AOS-RECOVERY-001` | `external-status-query` com `10: query_context_digest`, `external-status-response` com `14: response_context_digest`, algoritmo `R0–R8`, condições `C1–C11`, condições `F1–F7`, permanência `UNCONFIRMED`, truncamento auditável de WAL e matriz *fail-closed* do OS. |
| **Total** | **46** | **Núcleo AOS** | **Cobertura integral da Parte 2 de `ARKHE-OS-CORE-CONFORMANCE-PACKAGE-v0.1`** |

---

## 9. Declaração Final de Gate G0 (Bloqueada por Padrão)

- `status`: `GENERATED_LOCAL_NOT_INDEPENDENTLY_VERIFIED` (`COMPUTED_LOCALLY` ≠ `VERIFIED` / `VECTORS_NOT_VERIFIED`)
- `cddl`: `SPECIFIED_DRAFT_NOT_COMPILED` (`CONFORMANCE_SPECIFICATION_DRAFT`)
- `implementation`: `NOT_AUTHORIZED` (`OS implementation = NOT_AUTHORIZED` / `IMPLEMENTATION_NOT_AUTHORIZED`)
- `freeze`: `NOT_AUTHORIZED` (`FREEZE = NOT_AUTHORIZED` / `FREEZE_NOT_AUTHORIZED`)
- `seL4`: **Apenas referência futura (`AOS-MICROKERNEL`)**

---

## 10. Contrato de Fechamento Normativo e Geração Determinística do Relatório

O fechamento formal do Gate G0 é governado pelo artefato normativo fechado `docs/contracts/aos-core-blockers-closure-v0.1.json` e materializado no relatório reproduzível `docs/contracts/AOS-CORE-CONFORMANCE-REPORT-v0.1.md` gerado por `scripts/verify_aos_core_conformance.py`:

1. **Decisões fechadas (`AOS-CORE-B01..B12`):**
   - `B03/B04`: catálogo fechado de `scope_validation_profile_id` (`8`) e `scope_validation_profile_version` (`9`), vinculado ao chaveamento de `authority_key_id` (`protected[4]: kid-bytes`).
   - `B05/B06`: âncora persistente monotônica de `RevocationState (revocation_epoch, sequence)` com rejeição *fail-closed* de regressão, reserva atômica local de `max_uses` (`AUTHORIZED -> INTENT_DURABLE`) e fechamento dos 28 campos de `effect-record` (`22: idempotency-scope`, `28: record_digest`).
   - `B07/B08`: protocolo de verificação de `effect-checkpoint` externo (`LEDGER_FORK_DETECTED` -> `CONTAINMENT`/`HALTED`) e contrato de evidência externa (`10: query_context_digest` / `14: response_context_digest`).
   - `B09..B12`: matriz de não-vacuidade de `C1–C11` e `F1–F7`, truncamento auditável de *tail* do WAL, matriz de estados do OS sem salto direto para `OPERATIONAL`, fronteira `seL4` (`AOS-MICROKERNEL`) e regra `FREEZE = NOT_AUTHORIZED` enquanto houver qualquer item `OPEN` ou ausência de assinatura formal de governança.
2. **Regra epistêmica estrita (`PROVAR, NÃO PROMETER`):**
   - `epistemic_status` no relatório gerado só avança para `VERIFIED_IN_SCOPE` quando 10/10 `CP-AC01..AC10 = PASS` (2 validadores CDDL independentes + >=2 bibliotecas Ed25519 independentes) e 0/12 `AOS-CORE-B01..B12` abertos.
   - `FREEZE` e implementação de `M01–M10` permanecem `NOT_AUTHORIZED` mesmo após o fechamento técnico do Gate G0, exigindo assinatura formal de governança em etapa posterior.
3. **Verificação *fail-closed* em CI:**
   - A remoção de `docs/contracts/aos-core-blockers-closure-v0.1.json` ou a reintrodução de `<PENDENTE>` / `NOT_EXECUTED` / `OPEN (BLOCKING)` em `docs/contracts/AOS-CORE-CONFORMANCE-REPORT-v0.1.md` deve falhar imediatamente `test_aos_core_gate_g0_blockers_closure_and_epistemic_ceiling` e o workflow `.github/workflows/aos-core-conformance.yml`.

