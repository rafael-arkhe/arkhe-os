# Relatório de Conformidade Gate G0 — `ARKHE-OS-CORE-CONFORMANCE-PACKAGE-v0.1`

> **AVISO EPISTÊMICO ESTRITO (NÃO REMOVER NEM ATENUAR)**
>
> - **Escopo verificado nesta rodada:** evidência reproduzível de CI para os critérios criptográficos e CDDL (`CP-AC01..AC06`) sob dupla verificação independente (Rust + Python).
> - **`epistemic_status`:** `PARTIAL_G0_CRYPTO_CDDL_CI_VERIFIED_FREEZE_NOT_AUTHORIZED`
> - **`implementation`:** `NOT_AUTHORIZED` (`IMPLEMENTATION_NOT_AUTHORIZED`)
> - **`freeze`:** `NOT_AUTHORIZED` (`FREEZE_NOT_AUTHORIZED`)
> - **Bloqueios abertos (`OPEN (BLOCKING)`):** `CP-B07`, `CP-B09`, `CP-B10`, `CP-B11`, `CP-B12` e `AOS-CORE-B03..B12`.
> - **Microkernel (`seL4`):** mantido exclusivamente como referência futura sob o escopo `AOS-MICROKERNEL` (`OUT_OF_SCOPE_AOS_MICROKERNEL_ONLY`).

---

## 1. Digests Canônicos Verificados

| Artefato | SHA-256 Canônico |
| --- | --- |
| `docs/contracts/aos-core-v0.1.cddl` (`cddl_sha256`) | `256f2b8b2afe6ff326b3b443f5cdafdbcd544a81273b2213b8dd09fd1b924a5a` |
| `docs/contracts/fixtures/aos-cp-fixtures-v0.1.json` (`fixtures_sha256`) | `2cd91471dba3130e1db9c71c716461cb47a8847e86b1ee8d49f481e140de0838` |
| `docs/contracts/vectors/aos-cp-vectors-v0.1.json` (`vectors_sha256`) | `187753cde13f297885bfa87de151adeb5d6142018fbe849489811f43030200d5` |
| Manifesto determinístico das 46 fixtures (`fixtures_merkle_sha256`) | `2c38f738e01283ca75223a4c15a682f2d16be930dddbf07e6b1d9c15bd77605e` |

Resumo quantitativo:
- Regras CDDL analisadas (RFC 8610): `24`
- Fixtures binárias `AOS-CBOR-C14N-1` válidas: `46/46` (`json_hex_fixtures = 0`)
- Envelopes `COSE_Sign1` verificados com Ed25519 puro (`alg = -8`, AAD `ARKHE-AOS-AUTH-001-v1`): `7`
- Vetores CBOR negativos internos rejeitados em modo *fail-closed*: `5`

---

## 2. Dupla Verificação Independente em CI (`.github/workflows/aos-core-conformance.yml`)

### 2.1 Validadores CDDL Independentes

| Papel | Validador CDDL | Versão Pinada | Comando Reproduzível | Status |
| --- | --- | --- | --- | --- |
| Validador CDDL Independente #1 | `rust-arkhe-usf-rfc8610-cddl-v1` (`RustAosConformanceVerifier`) | `Rust 1.96.0` (`arkhe-usf 0.1.0`) | `cargo test -p arkhe-usf --test schema_f1_contracts -- --nocapture` | `PASS` |
| Validador CDDL Independente #2 | `python-independent-rfc8610-cddl-v2` (`scripts/verify_aos_core_conformance.py`) | `Python 3.12` (stdlib) | `python3 -O scripts/verify_aos_core_conformance.py --require-pynacl --write-report docs/contracts/AOS-CORE-CONFORMANCE-REPORT-v0.1.md` | `PASS` |

### 2.2 Bibliotecas Ed25519 Independentes

| Papel | Biblioteca Ed25519 | Versão Pinada | Modo de Verificação | Status |
| --- | --- | --- | --- | --- |
| Biblioteca Ed25519 Independente #1 | `ed25519-dalek` (`verify_strict`) | `3.0.0` (`Cargo.lock`) | Ed25519 puro (`alg = -8`), External AAD `ARKHE-AOS-AUTH-001-v1`, sem pré-hash | `PASS` |
| Biblioteca Ed25519 Independente #2 | `cryptography` (OpenSSL) + `PyNaCl` (libsodium) | `cryptography==46.0.7` + `pynacl==1.5.0` | Ed25519 puro (`alg = -8`), External AAD `ARKHE-AOS-AUTH-001-v1`, sem pré-hash | `PASS` |

---

## 3. Critérios de Aceitação (`CP-AC01..AC10`)

| ID | Escopo | Validador CDDL #1 | Validador CDDL #2 | Lib Ed25519 #1 | Lib Ed25519 #2 | Status |
| --- | --- | --- | --- | --- | --- | --- |
| `CP-AC01` | Gramática CDDL (`cddl_sha256`) compilada/validada sem ambiguidade | `PASS` | `PASS` | `N/A` | `N/A` | `PASS` |
| `CP-AC02` | Perfil `AOS-CBOR-C14N-1` (round-trip byte a byte + rejeição de floats/tags/duplicatas) | `PASS` | `PASS` | `N/A` | `N/A` | `PASS` |
| `CP-AC03` | Vetores `AOS-AUTH-FX-001..016` e `COSE_Sign1` Ed25519 com AAD `ARKHE-AOS-AUTH-001-v1` | `PASS` | `PASS` | `PASS` | `PASS` | `PASS` |
| `CP-AC04` | `resource-scope` (`8`/`9`), revogação monotônica, delegação e `max_uses` (`AOS-AUTH-FX-010..016`) | `PASS` | `PASS` | `PASS` | `PASS` | `PASS` |
| `CP-AC05` | `effect-record` (28 campos, `22: idempotency-scope`, `AOS-EFFECT-HASH-1`, `AOS-EFFECT-FX-001..014`) | `PASS` | `PASS` | `PASS` | `PASS` | `PASS` |
| `CP-AC06` | `external-status-query` (`10`), `external-status-response` (`14`) e fixtures `AOS-REC-FX-001..016` | `PASS` | `PASS` | `N/A` | `N/A` | `PASS` |
| `CP-AC07` | Prova formal vinculada da matriz de estados do OS (`CONTAINMENT`/`HALTED`) | `PENDING` | `PENDING` | `N/A` | `N/A` | `OPEN` |
| `CP-AC08` | Fechamento integral de paridade após harnesses concorrentes/crash (`CP-B07`, `CP-B09`) | `PENDING` | `PENDING` | `PENDING` | `PENDING` | `OPEN` |
| `CP-AC09` | Auditoria limpa em ambiente totalmente isolado de rede para o conjunto completo do Gate G0 | `PENDING` | `PENDING` | `PENDING` | `PENDING` | `OPEN` |
| `CP-AC10` | Encerramento formal de todos os bloqueios `CP-B01..B12` e `AOS-CORE-B01..B12` | `PENDING` | `PENDING` | `PENDING` | `PENDING` | `OPEN` |

---

## 4. Bloqueios Explícitos Mantidos em Aberto (`OPEN (BLOCKING)`)

| ID | Motivo do Bloqueio | Status |
| --- | --- | --- |
| `CP-B07` | Harness independente de contenção concorrente para reserva atômica local de `max_uses` (`AOS-AUTH-FX-015`) pendente para próxima rodada. | `OPEN (BLOCKING)` |
| `CP-B09` | Simulação determinística de falhas de crash `R0–R8` (`C1–C11`, `F1–F7`, truncamento auditável de *tail* do WAL) pendente para próxima rodada. | `OPEN (BLOCKING)` |
| `CP-B10` | Matriz de transições de estado do OS sem prova formal vinculada ao relatório. | `OPEN (BLOCKING)` |
| `CP-B11` | Fechamento integral do manifesto de reprodutibilidade isolado para todos os critérios `CP-AC01..AC10`. | `OPEN (BLOCKING)` |
| `CP-B12` | Aprovação formal do Gate G0 não emitida (`freeze: NOT_AUTHORIZED`, `implementation: NOT_AUTHORIZED`). | `OPEN (BLOCKING)` |
| `AOS-CORE-B03..B12` | Bloqueios estruturais dos contratos centrais permanecem abertos até conclusão das próximas rodadas. | `OPEN (BLOCKING)` |

---

## 5. Bloco Canônico de Evidência JSON (Auditado por Teste Consumidor)

<!-- BEGIN: aos-core-conformance-evidence-json -->
```json
{
  "schema_version": "aos.core.conformance.report.v0.1",
  "package_id": "ARKHE-OS-CORE-CONFORMANCE-PACKAGE-v0.1",
  "cddl_sha256": "256f2b8b2afe6ff326b3b443f5cdafdbcd544a81273b2213b8dd09fd1b924a5a",
  "fixtures_sha256": "2cd91471dba3130e1db9c71c716461cb47a8847e86b1ee8d49f481e140de0838",
  "vectors_sha256": "187753cde13f297885bfa87de151adeb5d6142018fbe849489811f43030200d5",
  "fixtures_merkle_sha256": "2c38f738e01283ca75223a4c15a682f2d16be930dddbf07e6b1d9c15bd77605e",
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
<!-- END: aos-core-conformance-evidence-json -->

---

## 6. Inventário SHA-256 das 46 Fixtures (`docs/contracts/fixtures/aos-cp-fixtures-v0.1.json`)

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
