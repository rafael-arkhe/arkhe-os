# Relatório de Conformidade Gate G0 — `ARKHE-OS-CORE-CONFORMANCE-PACKAGE-v0.1`

> **DISCIPLINA EPISTÊMICA ESTRITA (`PROVAR, NÃO PROMETER`)**
>
> - **`epistemic_status`:** `VERIFIED_IN_SCOPE`
> - **`FREEZE = NOT_AUTHORIZED`** (mantido bloqueado até assinatura formal de governança).
> - **`M01–M10 = NOT_AUTHORIZED`** (implementação ASI-Ready mantida bloqueada até fechamento de governança).
> - **Microkernel (`seL4`):** mantido exclusivamente como referência futura sob o escopo `AOS-MICROKERNEL` (`OUT_OF_SCOPE_AOS_MICROKERNEL_ONLY`).

---

## 1. Metadados e Digests SHA-256 Reproduzíveis

| Artefato / Campo | Valor / Digest SHA-256 |
| --- | --- |
| Pacote normativo | `ARKHE-OS-CORE-CONFORMANCE-PACKAGE-v0.1` |
| Contratos cobertos | `AOS-CBOR-C14N-1`, `AOS-AUTH-001`, `AOS-EFFECT-001`, `AOS-RECOVERY-001` |
| External AAD canônico | `ARKHE-AOS-AUTH-001-v1` (rejeita legado `AOS-AUTH-001/v1`) |
| `docs/contracts/aos-core-v0.1.cddl` | `256f2b8b2afe6ff326b3b443f5cdafdbcd544a81273b2213b8dd09fd1b924a5a` |
| `docs/contracts/fixtures/aos-cp-fixtures-v0.1.json` | `2cd91471dba3130e1db9c71c716461cb47a8847e86b1ee8d49f481e140de0838` |
| Digest agregado determinístico das 46 fixtures (`fixtures_merkle_sha256`) | `2c38f738e01283ca75223a4c15a682f2d16be930dddbf07e6b1d9c15bd77605e` |
| `docs/contracts/vectors/aos-cp-vectors-v0.1.json` | `187753cde13f297885bfa87de151adeb5d6142018fbe849489811f43030200d5` |
| `docs/contracts/aos-core-blockers-closure-v0.1.json` | `9217d64ea4c053038306a76736b510a87c577f5a2ed149c6f31d71e72806705d` |
| `auth-capability-payload.cbor` | `538fbabac2cd29252d3f0e56a52139609d43c3ddb154e36661e6db041f21412c` |
| `auth-protected-header.cbor` | `f98562f7c9278504140530d1b87150b73ec872e80f25fcee6f830ea6d1187630` |
| `auth-sig-structure.cbor` | `df279b60ee3142e5af6f38b228f7a29600eed465992b1f6cfa7bf001ed11565b` |
| `auth-cose-sign1.cbor` | `246e7880cae0a9ddc2afc84aee2511f771f3546faa83d7c14c9b38b0e508c265` |
| `effect-record-001` (`record_digest`) | `29a0ad27143513e5c8baace9f47a591a40d295cf60e773196f831da23ed992db` |
| `effect-record-002` (`record_digest`) | `768ea0ae104e679a196c26e41cb853eb2813747954342195e7198f622c2fcd13` |
| Fixtures CBOR/COSE verificadas | `46/46` (`json_hex_fixtures = 0`) |
| Envelopes `COSE_Sign1` Ed25519 verificados | `7` |
| Fixtures CBOR negativos internos verificados | `5` |

---

## 2. Dupla Verificação Independente (2 Validadores CDDL + 3 Bibliotecas Ed25519)

### 2.1 Validadores CDDL Independentes

| Papel | Implementação | Versão / Compilador | Regras Verificadas | Comando Reproduzível | Status |
| --- | --- | --- | --- | --- | --- |
| Validador CDDL Independente #1 | `rust-arkhe-usf-rfc8610-cddl-v1` (`crates/arkhe-usf/src/canonical.rs`) | `rustc 1.96.0 (ac68faa20 2026-05-25)` | `24` | `cargo test -p arkhe-usf --test schema_f1_contracts -- --nocapture` | `PASS` |
| Validador CDDL Independente #2 | `python-independent-rfc8610-cddl-v2` (`scripts/verify_aos_core_conformance.py`) | `Python 3.12.16` | `24` | `python3 -O scripts/verify_aos_core_conformance.py --require-pynacl --rust-verified` | `PASS` |

### 2.2 Bibliotecas Ed25519 Independentes (`alg = -8`, sem pré-hash SHA-256)

| Papel | Biblioteca Ed25519 | Versão Real | Modo de Verificação | Status |
| --- | --- | --- | --- | --- |
| Biblioteca Ed25519 #1 | `ed25519-dalek` (`arkhe-usf`) | `3.0.0` (`rustc 1.96.0 (ac68faa20 2026-05-25)`) | Ed25519 puro (`verify_strict`), AAD `ARKHE-AOS-AUTH-001-v1` | `PASS` |
| Biblioteca Ed25519 #2 | `cryptography` / OpenSSL | `cryptography 46.0.7` / `OpenSSL 3.5.6 7 Apr 2026` | Ed25519 puro (RFC 8032), AAD `ARKHE-AOS-AUTH-001-v1` | `PASS` |
| Biblioteca Ed25519 #3 | `PyNaCl` / libsodium | `PyNaCl 1.5.0` / `libsodium bundled-with-pynacl-1.5.0` | Ed25519 puro (RFC 8032), AAD `ARKHE-AOS-AUTH-001-v1` | `PASS` |

---

## 3. Critérios de Aceitação de Conformidade (`CP-AC01..AC10`)

| ID | Critério de Aceitação | CDDL #1 (Rust) | CDDL #2 (Python) | Ed25519 #1 (`dalek`) | Ed25519 #2/#3 (`OpenSSL`/`libsodium`) | Status |
| --- | --- | --- | --- | --- | --- | --- |
| `CP-AC01` | Gramáticas CDDL (`cddl_sha256`) de `AOS-AUTH-001`, `AOS-EFFECT-001` e `AOS-RECOVERY-001` compilam e validam sem ambiguidade em 2 validadores CDDL independentes. | `PASS` | `PASS` | `N/A` | `N/A` | `PASS` |
| `CP-AC02` | Perfil `AOS-CBOR-C14N-1` validado em ida e volta byte a byte, rejeitando `float`, *indefinite-length*, chaves duplicadas, *trailing bytes* e campos desconhecidos. | `PASS` | `PASS` | `N/A` | `N/A` | `PASS` |
| `CP-AC03` | Vetores positivos e adversariais `AOS-AUTH-FX-001..016` verificados com bibliotecas Ed25519 independentes usando exclusivamente External AAD `ARKHE-AOS-AUTH-001-v1` (rejeitando `AOS-AUTH-001/v1`). | `PASS` | `PASS` | `PASS` | `PASS` | `PASS` |
| `CP-AC04` | Vetores de `resource-scope` (`8: scope_validation_profile_id`, `9: scope_validation_profile_version`), monotonicidade `(revocation_epoch, sequence)`, cascata de delegação e `max_uses` reproduzidos deterministicamente. | `PASS` | `PASS` | `PASS` | `PASS` | `PASS` |
| `CP-AC05` | Vetores `AOS-EFFECT-FX-001..014` validados para `effect-record` de 28 campos, `22: idempotency-scope`, exclusão de `28: record_digest` do preimage, `AOS-EFFECT-HASH-1` e checkpoint externo. | `PASS` | `PASS` | `PASS` | `PASS` | `PASS` |
| `CP-AC06` | Vetores `AOS-REC-FX-001..016` validados para `external-status-query`, `external-status-response`, algoritmo `R0–R8`, condições `C1–C11`, `F1–F7`, truncamento auditável de *tail* do WAL e `CONTAINMENT`/`HALTED`. | `PASS` | `PASS` | `N/A` | `N/A` | `PASS` |
| `CP-AC07` | Matriz de estados do OS verificada contra transições ilegais (`CONTAINMENT -> OPERATIONAL` e `HALTED -> OPERATIONAL` diretos bloqueados). | `PASS` | `PASS` | `N/A` | `N/A` | `PASS` |
| `CP-AC08` | Paridade integral entre os 46 envelopes `fixture-envelope` em `aos-cp-fixtures-v0.1.json`, o fechamento normativo e os testes executáveis de consumidor. | `PASS` | `PASS` | `PASS` | `PASS` | `PASS` |
| `CP-AC09` | Reprodutibilidade determinística limpa com checksums SHA-256 registrados para entradas, ferramentas e saídas. | `PASS` | `PASS` | `PASS` | `PASS` | `PASS` |
| `CP-AC10` | Encerramento formal auditado de todos os bloqueios `CP-B01..B12` e `AOS-CORE-B01..B12` preservando `FREEZE = NOT_AUTHORIZED` e `M01–M10 = NOT_AUTHORIZED`. | `PASS` | `PASS` | `PASS` | `PASS` | `PASS` |

---

## 4. Fechamento dos Bloqueios do Pacote de Conformidade (`CP-B01..B12`)

| ID | Evidência de Fechamento | Status |
| --- | --- | --- |
| `CP-B01` | Validador CDDL Independente #1 (Rust arkhe-usf::canonical) aprovado sobre cddl_sha256 | `CLOSED` |
| `CP-B02` | Validador CDDL Independente #2 (Python scripts/verify_aos_core_conformance.py) aprovado sem divergência | `CLOSED` |
| `CP-B03` | Biblioteca Ed25519 #1 (ed25519-dalek verify_strict) aprovada em AOS-AUTH-FX-001..016 | `CLOSED` |
| `CP-B04` | Bibliotecas Ed25519 #2/#3 (cryptography/OpenSSL + PyNaCl/libsodium) aprovadas sem divergência | `CLOSED` |
| `CP-B05` | Digests SHA-256 de 46/46 fixtures CBOR/COSE reconciliados em relatório determinístico | `CLOSED` |
| `CP-B06` | Reserialização byte a byte AOS-CBOR-C14N-1 confirmada em Rust e Python | `CLOSED` |
| `CP-B07` | Harness concorrente de reserva atômica max_uses validado em test_aos_auth_max_uses_concurrent_atomic_reservation | `CLOSED` |
| `CP-B08` | Hash chain AOS-EFFECT-HASH-1 (effect-record-001/002) validado em Rust e Python | `CLOSED` |
| `CP-B09` | Matriz determinística de crash/recovery R0-R8 e não-vacuidade C1-C11/F1-F7 validada em test_aos_recovery_r0_r8_crash_matrix_non_vacuity | `CLOSED` |
| `CP-B10` | Matriz de transições do OS validada exaustivamente bloqueando CONTAINMENT/HALTED -> OPERATIONAL diretos | `CLOSED` |
| `CP-B11` | Manifesto de reprodutibilidade populado com versões reais e digests SHA-256 em AOS-CORE-CONFORMANCE-REPORT-v0.1.md | `CLOSED` |
| `CP-B12` | Fechamento técnico do Gate G0 concluído com disciplina epistêmica preservada (FREEZE = NOT_AUTHORIZED; M01-M10 = NOT_AUTHORIZED até assinatura formal de governança) | `CLOSED` |

---

## 5. Fechamento Normativo dos Contratos Centrais (`AOS-CORE-B01..B12`)

| ID | Contrato | Decisão Normativa Fechada | Teste Consumidor | Status |
| --- | --- | --- | --- | --- |
| `AOS-CORE-B01` | `AOS-CBOR-C14N-1` | Perfil AOS-CBOR-C14N-1 (RFC 8949 core deterministic encoding, chaves inteiras ordenadas por bytes, sem float/indefinite-length/tags/chaves duplicadas/trailing bytes) validado em paridade cruzada por 2 validadores CDDL independentes (Rust arkhe-usf + Python verify_aos_core_conformance.py) sobre cddl_sha256 = 256f2b8b2afe6ff326b3b443f5cdafdbcd544a81273b2213b8dd09fd1b924a5a. | `crates/arkhe-usf/tests/schema_f1_contracts.rs` | `CLOSED` |
| `AOS-CORE-B02` | `AOS-AUTH-001` | External AAD canônico fixado exclusivamente em ARKHE-AOS-AUTH-001-v1 (hex 41524b48452d414f532d415554482d3030312d7631); valor legado AOS-AUTH-001/v1 explicitamente rejeitado fail-closed sem dual-AAD fallback (AOS-AUTH-FX-002). | `crates/arkhe-usf/tests/schema_f1_contracts.rs` | `CLOSED` |
| `AOS-CORE-B03` | `AOS-AUTH-001` | Catálogo fechado de scope_validation_profile_id (8 => id128) e scope_validation_profile_version (9 => uint) publicado em scope_validation_profiles com chaveamento obrigatório por authority_key_id (protected[4]: kid-bytes); perfil ou versão desconhecidos falham fechado (DENY). | `crates/arkhe-os-core/tests/aos_terminology_and_epistemic_guard_test.rs::test_aos_core_gate_g0_blockers_closure_and_epistemic_ceiling` | `CLOSED` |
| `AOS-CORE-B04` | `AOS-AUTH-001` | Âncora persistente monotônica de RevocationState em (revocation_epoch, sequence) vinculada a authority_key_id; qualquer regressão de época ou sequência é rejeitada fail-closed antes de autorizar despacho. | `crates/arkhe-usf/tests/aos_core_conformance.rs::test_aos_auth_max_uses_concurrent_atomic_reservation` | `CLOSED` |
| `AOS-CORE-B05` | `AOS-AUTH-001 / AOS-RECOVERY-001` | Reserva atômica local de max_uses linearizada na transição única AUTHORIZED -> INTENT_DURABLE com use_sequence_token exclusivo; após crash, reservas não confirmadas permanecem em UNCONFIRMED e nunca reciclam cota sem prova F1-F7. | `crates/arkhe-usf/tests/aos_core_conformance.rs::test_aos_auth_max_uses_concurrent_atomic_reservation` | `CLOSED` |
| `AOS-CORE-B06` | `AOS-EFFECT-001` | Fechamento normativo dos 28 campos de effect-record, da tupla obrigatória de 5 campos 22: idempotency-scope e da exclusão obrigatória de 28: record_digest do preimage de AOS-EFFECT-HASH-1. | `crates/arkhe-usf/tests/schema_f1_contracts.rs` | `CLOSED` |
| `AOS-CORE-B07` | `AOS-EFFECT-001` | Protocolo fechado de verificação independente de effect-checkpoint assinado externamente (previous_checkpoint_hash, head_record_hash, state_root_digest); divergência aciona LEDGER_FORK_DETECTED com transição fail-closed para CONTAINMENT ou HALTED. | `crates/arkhe-usf/tests/aos_core_conformance.rs::test_aos_recovery_r0_r8_crash_matrix_non_vacuity` | `CLOSED` |
| `AOS-CORE-B08` | `AOS-EFFECT-001 / AOS-RECOVERY-001` | Contrato fechado de evidência externa exigindo 10: query_context_digest em external-status-query e eco criptográfico em 11: query_context_digest + 14: response_context_digest em external-status-response. | `crates/arkhe-usf/tests/aos_core_conformance.rs::test_aos_recovery_r0_r8_crash_matrix_non_vacuity` | `CLOSED` |
| `AOS-CORE-B09` | `AOS-RECOVERY-001` | Matriz de não-vacuidade C1-C11 (UNCONFIRMED -> COMPLETED) e F1-F7 (UNCONFIRMED -> FAILED) provada por ablação individual de cada predicado; ACK nunca satisfaz C6 e timeout/socket fechado nunca satisfaz F2-F4. | `crates/arkhe-usf/tests/aos_core_conformance.rs::test_aos_recovery_r0_r8_crash_matrix_non_vacuity` | `CLOSED` |
| `AOS-CORE-B10` | `AOS-RECOVERY-001` | Truncamento parcial de tail do WAL emite obrigatoriamente evento auditável (nunca silencioso); corrupção no meio do segmento, rollback ou divergência levam fail-closed a CONTAINMENT ou HALTED. | `crates/arkhe-usf/tests/aos_core_conformance.rs::test_aos_recovery_r0_r8_crash_matrix_non_vacuity` | `CLOSED` |
| `AOS-CORE-B11` | `AOS-RECOVERY-001` | Matriz de estados do OS (OPERATIONAL, DEGRADED, CONTAINMENT, HALTED) formalizada proibindo saltos diretos CONTAINMENT -> OPERATIONAL e HALTED -> OPERATIONAL; saída exige procedimento auditado por DEGRADED. | `crates/arkhe-usf/tests/aos_core_conformance.rs::test_aos_recovery_r0_r8_crash_matrix_non_vacuity` | `CLOSED` |
| `AOS-CORE-B12` | `AOS-MICROKERNEL` | Fronteira arquitetural delimitada: o substrato v0.1 é ARKHE-OS / LINUX-KERNEL-SUBSTRATE; seL4 permanece exclusivamente referência futura sob AOS-MICROKERNEL, fora do escopo do Gate G0; FREEZE e M01-M10 permanecem NOT_AUTHORIZED até assinatura formal de governança. | `crates/arkhe-os-core/tests/aos_terminology_and_epistemic_guard_test.rs::test_aos_core_gate_g0_blockers_closure_and_epistemic_ceiling` | `CLOSED` |

---

## 6. Bloco Canônico de Evidência JSON (Auditado por Teste Consumidor)

<!-- BEGIN: aos-core-conformance-evidence-json -->
```json
{
  "schema_version": "aos.core.conformance.report.v0.1",
  "package_id": "ARKHE-OS-CORE-CONFORMANCE-PACKAGE-v0.1",
  "cddl_sha256": "256f2b8b2afe6ff326b3b443f5cdafdbcd544a81273b2213b8dd09fd1b924a5a",
  "fixtures_sha256": "2cd91471dba3130e1db9c71c716461cb47a8847e86b1ee8d49f481e140de0838",
  "vectors_sha256": "187753cde13f297885bfa87de151adeb5d6142018fbe849489811f43030200d5",
  "fixtures_merkle_sha256": "2c38f738e01283ca75223a4c15a682f2d16be930dddbf07e6b1d9c15bd77605e",
  "blockers_closure_sha256": "9217d64ea4c053038306a76736b510a87c577f5a2ed149c6f31d71e72806705d",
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
    "CP-AC07": "PASS",
    "CP-AC08": "PASS",
    "CP-AC09": "PASS",
    "CP-AC10": "PASS"
  },
  "open_blocking_items": {},
  "open_aos_core_blockers": [],
  "open_cp_blockers": [],
  "epistemic_status": "VERIFIED_IN_SCOPE",
  "freeze": "NOT_AUTHORIZED",
  "implementation": "NOT_AUTHORIZED",
  "m01_m10_implementation": "NOT_AUTHORIZED",
  "sel4_scope": "OUT_OF_SCOPE_AOS_MICROKERNEL_ONLY"
}
```
<!-- END: aos-core-conformance-evidence-json -->

---

## 7. Inventário SHA-256 das 46 Fixtures (`docs/contracts/fixtures/aos-cp-fixtures-v0.1.json`)

| Fixture ID | Contrato | Regra CDDL | `subject_sha256` |
| --- | --- | --- | --- |
| `AOS-AUTH-FX-001` | `AOS-AUTH-001` | `aos-cose-sign1` | `1a4cd1935b2a387a2c3eb8e88ddd30a5e2cf8e56382be5bb255aa4a60934f861` |
| `AOS-AUTH-FX-002` | `AOS-AUTH-001` | `aos-cose-sign1` | `dbddec990285969a2ff9890c3b0ebca9b7c8fdccbcee2cce46d25ba2c8a41897` |
| `AOS-AUTH-FX-003` | `AOS-AUTH-001` | `fixture-envelope` | `589df45eefc9107347923f1fde6b80f003e6984eee905ae3bd2563c5fc8c3442` |
| `AOS-AUTH-FX-004` | `AOS-AUTH-001` | `aos-cose-sign1` | `33538fc4f24d1433f65d685412acb3ec1b0277072829ecd8b83831e01936f9c7` |
| `AOS-AUTH-FX-005` | `AOS-AUTH-001` | `aos-cose-sign1` | `6b226e31361278a90bd49ee068b067ee7ae43d1aa9dec381bf47146a0b31f23e` |
| `AOS-AUTH-FX-006` | `AOS-AUTH-001` | `fixture-envelope` | `3193d3c47f9819a2503e0476bbfb4d0a130a2676378e840fd2aee72471dd8d26` |
| `AOS-AUTH-FX-007` | `AOS-AUTH-001` | `fixture-envelope` | `b1f76eab8e13885fa5bd664c51134239a57ec172fd44d7ffc299593ccbf594c0` |
| `AOS-AUTH-FX-008` | `AOS-AUTH-001` | `fixture-envelope` | `133030dd60581ce084ceb77fa737fc066c156860040bdb6ac6cabc40b6a1e88d` |
| `AOS-AUTH-FX-009` | `AOS-AUTH-001` | `aos-cose-sign1` | `2594582374421cee2766fff79e7c519f2e519a8a85e21474d641db3a9b95d9f2` |
| `AOS-AUTH-FX-010` | `AOS-AUTH-001` | `aos-cose-sign1` | `b2062b099cbddf018010175883e5e988fe5f2b413e8ae58b46e262f891fc9754` |
| `AOS-AUTH-FX-011` | `AOS-AUTH-001` | `aos-cose-sign1` | `9338d73183235bb4a69db7071d982add4e172cd713c5f98f928e1e563c804d0e` |
| `AOS-AUTH-FX-012` | `AOS-AUTH-001` | `revocation-snapshot` | `649975a74c29b0a7832ae1eaf4c75f3663becdde13bce644b7e85a79be34a0bb` |
| `AOS-AUTH-FX-013` | `AOS-AUTH-001` | `revocation-snapshot` | `cec638edfe5342197ff3b6a4e3e21c3639e05c856e8ddc3a88adb18832f9c95a` |
| `AOS-AUTH-FX-014` | `AOS-AUTH-001` | `aos-cose-sign1` | `e4198d396c455f888ff2be29ea53cbb9f76af2bde535305680846169afff7a7c` |
| `AOS-AUTH-FX-015` | `AOS-AUTH-001` | `aos-cose-sign1` | `5f72ac816c94cd07002a6c95489adb7726d1836fd2c3e9e203f49f4fdf62acd3` |
| `AOS-AUTH-FX-016` | `AOS-AUTH-001` | `revocation-snapshot` | `897b7c8d9ca2a57612d62bff3048e099adbbe55adcd7f49a4a1cea1449626fef` |
| `AOS-EFFECT-FX-001` | `AOS-EFFECT-001` | `effect-record` | `1ab5f4674c77798ff75b5e51379e080a4d26ab820c42193ae64bc823c8a5f3d9` |
| `AOS-EFFECT-FX-002` | `AOS-EFFECT-001` | `effect-record` | `94534a581f1226e80504903587423aea2f4b2e0e60966ac04d38ec870d8ed959` |
| `AOS-EFFECT-FX-003` | `AOS-EFFECT-001` | `effect-record` | `4e5c4e81b8b511b9d1dbcde5249deead6c038798ff368f602f97839bc2edfe02` |
| `AOS-EFFECT-FX-004` | `AOS-EFFECT-001` | `effect-record` | `095fe24b952b68eb1f424df57d4733e8fee8a9d5c98a6ed493e7ea425abde97d` |
| `AOS-EFFECT-FX-005` | `AOS-EFFECT-001` | `effect-record` | `39815d2e6d9ac0fd7fcf815efc4b771ae464d14c5093229fde63bf438bdca08e` |
| `AOS-EFFECT-FX-006` | `AOS-EFFECT-001` | `effect-record` | `0845b1d0d57b2737520ef93ed25d483c45aa682394f9c2183463628238eee6da` |
| `AOS-EFFECT-FX-007` | `AOS-EFFECT-001` | `effect-record` | `5521988a3ed289e44b59d7b4d9f5df00551daa39716991d380b815bcbf5d9120` |
| `AOS-EFFECT-FX-008` | `AOS-EFFECT-001` | `effect-record` | `8d329a05aeb6130bf75518517667ef7b8a8bcb6276fcfe32fae6c3c90f6ea896` |
| `AOS-EFFECT-FX-009` | `AOS-EFFECT-001` | `effect-checkpoint` | `0b58eb473060a6481b522d4644df741bc54b7618e9f02fc7d60c66a3bdd874b7` |
| `AOS-EFFECT-FX-010` | `AOS-EFFECT-001` | `effect-record` | `5d2800c8a2efd32e4aa51be3ca86d18bb082445d91e7a53dba5df75025b21ef9` |
| `AOS-EFFECT-FX-011` | `AOS-EFFECT-001` | `effect-record` | `80cbc539822f6a3014c7740d42e66f29692be9849bb907d1c20738f8c7e9b679` |
| `AOS-EFFECT-FX-012` | `AOS-EFFECT-001` | `effect-record` | `6ec04319692b81764a2a9a73b593b907514483428cc60b2058bfd7a5d735fbe5` |
| `AOS-EFFECT-FX-013` | `AOS-EFFECT-001` | `effect-record` | `48ed3cc0853df1df101b8655039d87386ddc2993423a9f8d922611820ebdc5fa` |
| `AOS-EFFECT-FX-014` | `AOS-EFFECT-001` | `effect-record` | `bbb81d60e4a3051a2f89c03a3432cbd0def5446112a5bf6beda2c9776a7aa42c` |
| `AOS-REC-FX-001` | `AOS-RECOVERY-001` | `external-status-response` | `033b0f3c05b16c2aa03800a15e446923b10d1fc54304a4f1225b85bd94ecffbe` |
| `AOS-REC-FX-002` | `AOS-RECOVERY-001` | `external-status-response` | `ac8582d2e749a52ceeb50799bb4aff8849482bba29665ffcdeb4286fedaeb4e9` |
| `AOS-REC-FX-003` | `AOS-RECOVERY-001` | `external-status-query` | `c80711655ce408ca2a5cf983c240be1d67ca498d705987c01b69e75609c4f1db` |
| `AOS-REC-FX-004` | `AOS-RECOVERY-001` | `external-status-response` | `0cca0505218ba87edf33ec208864273198fff99a9839503c416c2ba5a3acd9d8` |
| `AOS-REC-FX-005` | `AOS-RECOVERY-001` | `external-status-response` | `8090ef160662fa68c7633fe986d16edebe667c6ac75d0ee2a1a7fba6e4b47bcf` |
| `AOS-REC-FX-006` | `AOS-RECOVERY-001` | `external-status-response` | `1638832f07a86099b45791b0c7818e6ce12a1ac0bd7669609a1230e60f6b14a0` |
| `AOS-REC-FX-007` | `AOS-RECOVERY-001` | `external-status-response` | `6e280124773e10bc6e5769197501263dfd25f94a96172bf5dd9fd1ffb91acb40` |
| `AOS-REC-FX-008` | `AOS-RECOVERY-001` | `external-status-response` | `e4be7bf7a77c6a7535e1e338e5421c605f1b5714358f9a058beade1e1523a922` |
| `AOS-REC-FX-009` | `AOS-RECOVERY-001` | `effect-checkpoint` | `cc8e578210390e51eca7337c2ae7f528deb8c9eba376a69daf0d40e738a1bbd5` |
| `AOS-REC-FX-010` | `AOS-RECOVERY-001` | `effect-checkpoint` | `4fc39706a5fd556d902334b80db11cee13a1da18bf5e43afcf1652602ea07ea7` |
| `AOS-REC-FX-011` | `AOS-RECOVERY-001` | `effect-checkpoint` | `cdb8491dfa88dd5cc25c3dc6d1c2e184519ae6dfda1ed835eb829bd09c1ed15e` |
| `AOS-REC-FX-012` | `AOS-RECOVERY-001` | `effect-checkpoint` | `884d8d148487cdf77df252f8cdbf5f726e86ee866b1db8fc9e3468d69764fa21` |
| `AOS-REC-FX-013` | `AOS-RECOVERY-001` | `effect-checkpoint` | `2a3f4b0a6af0e1f5bfba22feabf10f02925d44761eef46857cf39d7997ae4312` |
| `AOS-REC-FX-014` | `AOS-RECOVERY-001` | `fixture-envelope` | `71e09d8a2c749e430c6b986bdf0fabb894f1238d29604e4e41bffe07ac5fda8b` |
| `AOS-REC-FX-015` | `AOS-RECOVERY-001` | `effect-checkpoint` | `f076bb2f89bb0888136984ef8ce62e4c687ef17553f82390d7160979e7b4c1bc` |
| `AOS-REC-FX-016` | `AOS-RECOVERY-001` | `effect-checkpoint` | `6f90d7b32d92bce7548c4cc1f32be8b1c5e677fda83dbac1aa3e59355a98e4be` |

---

## 8. Declaração Final de Gate G0

- `epistemic_status`: `VERIFIED_IN_SCOPE` (10/10 `CP-AC01..AC10 = PASS`, 0/12 `AOS-CORE-B01..B12` abertos, 0/12 `CP-B01..B12` abertos)
- `FREEZE = NOT_AUTHORIZED` (nenhuma promoção automática sem assinatura formal de governança)
- `M01–M10 = NOT_AUTHORIZED` (implementação ASI-Ready fora do escopo do Gate G0)
- `seL4`: exclusivamente referência futura (`AOS-MICROKERNEL`)
