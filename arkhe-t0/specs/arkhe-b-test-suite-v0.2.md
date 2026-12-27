# Arkhe-B Test Suite v0.2 — Suíte Normativa de Falsificadores

Esta especificação define a matriz normativa de casos negativos (falsificadores) associada a `specs/arkhe-b-order-spec-v0.2.md` e `specs/AKG-META-0001-v0.2.md`, seguindo `method/falsifier-discipline.md`.

## §1 — Escopo e Princípio de Falsificação

Cada caso da suíte descreve uma perturbação concreta e um oráculo binário fail-closed. Conforme `non-claims.md`, o congelamento desta matriz em T0 documenta os critérios objetivos de refutação para implementações Arkhe-B, sem afirmar que todos os casos de runtime externo já foram executados.

## §2 — Matriz de Casos Negativos Ed25519 (Canonicalidade Total)

| ID do Falsificador | Perturbação | Oráculo Obrigatório | Referência |
| --- | --- | --- | --- |
| `non_canonical_S_rejected` | Submeter assinatura com escalar `S >= L` (não reduzido módulo `L`). | Rejeição criptográfica fail-closed. | `arkhe-b-order-spec-v0.2.md §5` |
| `non_canonical_A_rejected` | Submeter chave pública `A` com codificação não canônica (`y >= p` ou bit de sinal ambíguo). | Rejeição criptográfica fail-closed. | `arkhe-b-order-spec-v0.2.md §5` |
| `non_canonical_R_rejected` | Submeter ponto `R` com codificação não canônica. | Rejeição criptográfica fail-closed. | `arkhe-b-order-spec-v0.2.md §5` |
| `small_order_A_rejected` | Submeter chave pública `A` pertencente ao subgrupo de ordem pequena (ordem dividindo `8`). | Rejeição criptográfica fail-closed (`T0-C-002`). | `arkhe-b-order-spec-v0.2.md §5` |
| `torsion_component_R_rejected` | Injetar componente de torção no ponto `R` mantendo a equação com cofator `8` satisfeita. | Rejeição pela verificação cofactorless (`T0-C-002`). | `arkhe-b-order-spec-v0.2.md §5` |

## §3 — Matriz de Casos Negativos IntentBinding e Ordens

| ID do Falsificador | Perturbação | Oráculo Obrigatório | Referência |
| --- | --- | --- | --- |
| `amount_cents_tampered_digest_recomputed_rejected` | Alterar `amount_cents` na ordem e recalcular o digest `BLAKE3` sobre o payload adulterado. | Rejeição na comparação campo a campo (`T0-C-001`). | `AKG-META-0001-v0.2.md §2` |
| `currency_mismatch_rejected` | Alterar `currency` preservando formato ISO 4217 válido. | Rejeição na comparação campo a campo. | `AKG-META-0001-v0.2.md §2` |
| `float_amount_rejected` | Codificar valor numérico em ponto flutuante via `AKG-CBOR-v1`. | Rejeição pelo codificador determinístico. | `AKG-META-0002-v0.2.md §3` |
| `nonce_replay_rejected` | Reapresentar ordem já processada com mesmo `nonce` válido. | Rejeição anti-replay e transição para `QUARANTINE`/`FAIL_CLOSED`. | `arkhe-b-order-spec-v0.2.md §2` |

## §4 — Matriz PQC e MMR (Lastro Executável)

Os casos negativos e positivos de `ML-DSA-65`, `AKG-MMR-v2` e `AKG-CBOR-v1` estão ancorados diretamente nos vetores executáveis de `tests/vectors/akg_unified_v1.json` (indexados em `golden_vectors/manifest.json` e consumidos por `crates/arkhe-os-verify/tests/unified_golden_vectors.rs`):

- `mldsa65_tampered_signature` → `REJECT`
- `mldsa65_wrong_context` → `REJECT`
- `mldsa65_unregistered_context` → `REJECT`
- `legacy_mldsa44_rejected` → `REJECT`
- `akg_mmr_v2_invalid_root` → `REJECT`
- `akg_cbor_v1_invalid_float` → `REJECT`
