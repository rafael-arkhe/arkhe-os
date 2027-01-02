# Política Normativa Aditiva de Transição Pós-Quântica — `AOS-PQC-TRANSITION-POLICY-v0.1`

> **AVISO EPISTÊMICO ESTRITO (NÃO REMOVER NEM ATENUAR)**
>
> - **`policy_id`:** `AOS-PQC-TRANSITION-POLICY-v0.1`
> - **`version`:** `0.1.0-draft`
> - **`status`:** `SPECIFIED_DRAFT`
> - **`IMPLEMENTATION`:** `NOT_AUTHORIZED` (`IMPLEMENTATION = NOT_AUTHORIZED`)
> - **`FREEZE`:** `NOT_AUTHORIZED` (`FREEZE = NOT_AUTHORIZED`, `FREEZE_NOT_AUTHORIZED`)
> - **Alinhamento de Catálogo:** `NIST Catalog v0.1.0`
> - **Substrato Oficial (`§2.4`):** `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` (proibido denominar o substrato Linux de `"Kernel Arkhe"` ou `"Arkhe Kernel"`)
> - **Natureza Normativa:** **Política estritamente aditiva** — não altera silenciosamente nenhum contrato do Gate `G0` nem seus vetores canônicos vigentes.
> - **Schema Fechado (Draft 2020-12):** `docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json`
> - **Paridade Criptográfica Canônica:** `docs/contracts/AOS-JSON-C14N-1-PROFILE.json` (`C14N-T20`, `C14N-B08`, `C14N-B09`, `C14N-B11`)

---

## 1. Finalidade e Disciplina Epistêmica (`AOS-I20`)

Este documento formaliza a política normativa aditiva **`AOS-PQC-TRANSITION-POLICY-v0.1`** para governar a transição pós-quântica (PQC) das assinaturas criptográficas do Arkhe-OS em alinhamento ao **`NIST Catalog v0.1.0`**.

Regras inegociáveis de escopo e disciplina epistêmica:

1. **Preservação Integral do Gate `G0`:** esta política é **estritamente aditiva**. Nenhum contrato já fechado no baseline do Gate `G0` (`AOS-HW-001`..`AOS-EVIDENCE-001`, vetores `AUTH-G0-01..04`, `aos-core-v0.1.cddl`, `AOS-JSON-C14N-1-PROFILE.json`) é mutado silenciosamente por este documento. Qualquer evolução de envelope de assinatura nesses contratos exige emenda versionada explícita e revalidação de conformidade.
2. **Separação Epistêmica (`AOS-I20`):** este documento permanece em `SPECIFIED_DRAFT`, com `IMPLEMENTATION = NOT_AUTHORIZED` e `FREEZE = NOT_AUTHORIZED` (`FREEZE_NOT_AUTHORIZED`). É estritamente proibido declarar `VERIFIED_IN_SCOPE`, `IMPLEMENTATION_AUTHORIZED` ou `FREEZE_AUTHORIZED` apenas com base nesta política.
3. **Semântica *Fail-Closed*:** qualquer operação fora dos perfis autorizados, após a data de corte sem conformidade PQC, ou com verificação legada sem `legacy-provenance` verificável é rejeitada de forma imediata e *fail-closed*.

---

## 2. Janela Normativa de Transição (`NIST Catalog v0.1.0`)

A transição de assinaturas digitais segue estritamente a janela temporal do **`NIST Catalog v0.1.0`**:

| Perfil / Algoritmo | Identificador | Até `2027-12-31` (`< 2028-01-01T00:00:00Z`) | A partir de `2028-01-01` (`>= 2028-01-01T00:00:00Z`) — `sign` | A partir de `2028-01-01` (`>= 2028-01-01T00:00:00Z`) — `verify` |
| --- | --- | --- | --- | --- |
| **`ED25519` isolado** | `Ed25519` (`edwards25519`, RFC 8032) | **`deprecated`** (permitido em transição controlada; migração obrigatória) | **`disallowed`** (rejeição *fail-closed* para qualquer nova assinatura) | Permitido **exclusivamente** sob **`legacy-use`** acompanhado de **`legacy-provenance`** verificável com emissão pré-corte (`origin_signed_date < 2028-01-01`) |
| **`HYBRID_ED25519_ML_DSA_65`** | `Ed25519 + ML-DSA-65` (`edwards25519+ML-DSA-65`, RFC 8032 + FIPS 204) | **Autorizado** (perfil alvo recomendado de transição) | **Autorizado** (conjunção obrigatória *fail-closed* de ambas as assinaturas) | **Autorizado** (`BOTH_SIGNATURES_REQUIRED_FAIL_CLOSED`) |
| **`ML_DSA_65`** | `ML-DSA-65 (FIPS 204)` | **Autorizado** (perfil alvo PQC puro) | **Autorizado** | **Autorizado** |

### 2.1 Marcos Temporais Fechados

- **Fim da janela de depreciação do `Ed25519` isolado:** `2027-12-31` (`2027-12-31T23:59:59Z`) — status `deprecated`.
- **Data de corte normativa (*cutoff*):** **`2028-01-01`** (`2028-01-01T00:00:00Z`).
- **Regra de `sign` pós-corte:** qualquer tentativa de assinar (`signature_evaluation.operation == "sign"`) com `Ed25519` (`edwards25519`) isolado em `evaluated_date >= 2028-01-01` é **`disallowed`** e deve falhar fechada (`REJECT_FAIL_CLOSED`, código `ED25519_SIGN_DISALLOWED_POST_2028`).
- **Regra de `verify` pós-corte (`legacy-use` + `legacy-provenance`):** a verificação (`signature_evaluation.operation == "verify"`) de assinaturas `Ed25519` isoladas em `evaluated_date >= 2028-01-01` só é admitida (`ALLOW_LEGACY_VERIFY_ONLY`) quando:
  1. o modo de uso declara explicitamente `usage_mode == "legacy-use"`;
  2. existe um objeto `legacy_provenance` não nulo e estruturalmente fechado contendo `provenance_id`, `origin_signed_date` (`YYYY-MM-DD`) e `artifact_digest` (`sha256:`);
  3. o registro comprova emissão estritamente anterior à data de corte (`origin_signed_date < 2028-01-01`).
  - A ausência de `legacy-use` ou de `legacy-provenance` verificável rejeita a verificação de forma *fail-closed* (`ED25519_VERIFY_REQUIRES_LEGACY_PROVENANCE` / `ED25519_LEGACY_PROVENANCE_POST_CUTOFF_INVALID`).

---

## 3. Perfis Alvo Pós-Corte e Paridade com `AOS-JSON-C14N-1-PROFILE.json` (`C14N-T20`)

Os perfis alvo autorizados a partir de `2028-01-01` mantêm paridade estrita com o enum fechado `signature_profiles.closed_enum` de `docs/contracts/AOS-JSON-C14N-1-PROFILE.json` (`C14N-T20`, `C14N-B08`, `C14N-B09`, `C14N-B11`):

1. **Híbrido `Ed25519 + ML-DSA-65` (`HYBRID_ED25519_ML_DSA_65`):**
   - Conjunção obrigatória de PureEdDSA `Ed25519` (RFC 8032; chave pública `32` bytes, assinatura `64` bytes) + `ML-DSA-65 (FIPS 204)` (chave pública `1952` bytes, assinatura `3309` bytes).
   - Política de aceitação obrigatória: `BOTH_SIGNATURES_REQUIRED_FAIL_CLOSED` — falha em qualquer um dos dois componentes invalida o envelope inteiro (`C14N-T20`).
2. **PQC Puro `ML-DSA-65 (FIPS 204)` (`ML_DSA_65`):**
   - Algoritmo `ML-DSA-65 (FIPS 204)` (chave pública `1952` bytes, assinatura `3309` bytes) com separação explícita de domínio/contexto FIPS 204.
3. **Proibição de *Aliases* e Rebaixamento Silencioso:**
   - Nomes fora do enum fechado (`ED25519`, `HYBRID_ED25519_ML_DSA_65`, `ML_DSA_65`) ou tentativas de rebaixar um perfil híbrido para `Ed25519` isolado falham fechadas (`UNKNOWN_CRYPTOGRAPHIC_PROFILE`).

---

## 4. Mapeamento Explícito de Impacto Aditivo sobre os Contratos Existentes

Nenhum contrato listado abaixo é alterado silenciosamente no Gate `G0` por esta política. Cada impacto abaixo define o requisito normativo aditivo para emendas explícitas e verificação pós-corte:

| Contrato / Documento Impactado | Estado Atual no Baseline (`G0`) | Impacto Aditivo Sob `AOS-PQC-TRANSITION-POLICY-v0.1` | Preservação do Gate `G0` |
| --- | --- | --- | --- |
| **`AOS-AUTH-001`** (`docs/contracts/AOS-AUTH-001.schema.json`) | Envelope de decisão declara `EdDSA` / `ML-DSA-65`, com `DecisionSignature` em `Ed25519` e `COSE_Sign1` Ed25519 puro (`ARKHE-AOS-AUTH-001-v1`) no baseline `G0`. | Novas emissões (`sign`) de capacidades e decisões de autoridade a partir de `2028-01-01` não poderão usar `Ed25519` (`edwards25519`) isolado (`disallowed`); exigir-se-á emenda explícita para `HYBRID_ED25519_ML_DSA_65` ou `ML_DSA_65`, restringindo `Ed25519` isolado a `verify` de registros históricos sob `legacy-use` + `legacy-provenance`. | Schema `AOS-AUTH-001.schema.json` e vetores `AUTH-G0-01..04` permanecem intactos; zero mutação silenciosa. |
| **`AOS-EVIDENCE-001`** (`docs/contracts/AOS-EVIDENCE-001.schema.json`) | `export_manifest.signature_profile` fixado em `COSE_Sign1_Ed25519_PURE` no baseline v0.1 (`ATK-M11`), com trava `PREF/PEI != prova criptográfica ou garantia formal de não-vazamento`. | Exportações de evidência geradas (`sign`) a partir de `2028-01-01` deverão migrar via emenda versionada para `HYBRID_ED25519_ML_DSA_65` ou `ML_DSA_65`; verificação (`verify`) de pacotes exportados antes de `2028-01-01` permanecerá restrita a `legacy-use` acompanhado de `legacy-provenance` ancorado à raiz MMR/digest pré-corte. | Schema `AOS-EVIDENCE-001.schema.json` e fixtures `AOS-FX-035..040` permanecem intactos. |
| **`AOS-HOMOLOGATION-PACKAGE-v0.1`** (`docs/contracts/AOS-HOMOLOGATION-PACKAGE-v0.1.md` + `.schema.json`) | Consolida os 11 contratos fechados (`AOS-HW-001`..`AOS-EVIDENCE-001`), `AOS-AC01..AC20`, `HOMOLOGATION = NOT_ESTABLISHED`, `FREEZE = NOT_AUTHORIZED`. | Relatórios `HOMOLOGATION-REPORT` e evidências assinadas a partir de `2028-01-01` deverão comprovar conformidade com a janela `NIST Catalog v0.1.0` (`HYBRID_ED25519_ML_DSA_65` ou `ML_DSA_65`) e preservar a separação de identidades `G12` (`verifier_identity != executor_identity`), sem promover estados epistêmicos sem evidência independente. | Os 11 contratos, 40 fixtures e `AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json` permanecem intactos. |
| **`ARKHE-OS-WSS-INTEGRATION-CONTRACT-v0.1`** (`docs/contracts/ARKHE-OS-WSS-INTEGRATION-CONTRACT-v0.1.md`) | Estabelece **conexão segura ≠ autorização** (`WSS-I01`, `WSS-INT-I01`), `AOS-AUTH-001` (`COSE_Sign1` Ed25519 puro) na borda e bloqueio de dependências Cargo até o Gate `G0` (`WSS-INT-I08`). | Preserva integralmente `WSS-I01..WSS-I12` e `WSS-INT-I01..WSS-INT-I08` (TLS/WSS/WS-Security nunca substituem autoridade nem `AOS-AUTH-001`); estende a política da borda para que envelopes de capability assinados a partir de `2028-01-01` utilizem `HYBRID_ED25519_ML_DSA_65` ou `ML_DSA_65`, rejeitando `Ed25519` isolado em `sign`. | Contrato `ARKHE-OS-WSS-INTEGRATION-CONTRACT-v0.1.md` e registro `AOS-WSS-ENDPOINT-REGISTRY-v0.1.json` permanecem intactos. |
| **`AOS-WSS-ENDPOINT-CONFORMANCE-v0.1`** (`docs/contracts/AOS-WSS-ENDPOINT-CONFORMANCE-v0.1.md`) | Exige homologação em 3 camadas (`A + B + C`) com `COSE_Sign1` Ed25519 puro na Camada C (`layer_c_arkhe_contracts`) e rejeição de promoção parcial. | Na Camada C pós-corte (`timestamp >= 2028-01-01T00:00:00Z`), novos envelopes de capability devem empregar `HYBRID_ED25519_ML_DSA_65` ou `ML_DSA_65`, mantendo `Ed25519` isolado estritamente restrito a `verify` com `legacy-use` + `legacy-provenance` e preservando `ACK != COMPLETED` e `UNCONFIRMED`. | Contrato `AOS-WSS-ENDPOINT-CONFORMANCE-v0.1.md` e sua suíte `tests/test_juno_wss_endpoint_conformance.py` permanecem intactos. |
| **`AOS-ASI-CONTROL-CONFORMANCE-v0.1`** (`docs/contracts/AOS-ASI-CONTROL-CONFORMANCE-v0.1.md` + `.schema.json`) | Formaliza `ASI-T01..ASI-T15`, `B-ASI-01..B-ASI-12` e envelope `ConformanceResult` com `COSE_Sign1` Ed25519 puro (`cose_alg_id = -8`) e `verifier_identity != executor_identity`, preservando `m01_m10_implementation = NOT_AUTHORIZED` e `freeze = NOT_AUTHORIZED`. | Novas emissões (`sign`) de envelopes `ConformanceResult` a partir de `2028-01-01` deverão migrar via emenda versionada para `HYBRID_ED25519_ML_DSA_65` ou `ML_DSA_65`, restringindo `Ed25519` isolado pós-corte a `verify` sob `legacy-use` + `legacy-provenance` e mantendo vínculo bidirecional *read-only* no schema e em `asi-reconciliation-matrix-v0.1.json`. | Contratos centrais (`AOS-AUTH-001`, `AOS-EFFECT-001`, `AOS-RECOVERY-001`) permanecem `BASELINE_PRESERVED` e travas epistêmicas intactas. |
| **`ARKHE-EXTERNAL-RUNTIME-SUBORDINATION-CONTRACT-v0.1`** (`docs/contracts/ARKHE-EXTERNAL-RUNTIME-SUBORDINATION-CONTRACT-v0.1.schema.json`) | Subordina os 10 perfis de runtimes externos (`Lotes 1–3`) sob `AOS-AUTH-001`, `AOS-EFFECT-001`, `AOS-RECOVERY-001`, `ASFC-v0.1` e `AOS-PROVENANCE-001`, preservando `gate_g0_mutation_allowed = false`, `IMPLEMENTATION = NOT_AUTHORIZED` e `FREEZE = NOT_AUTHORIZED`. | Explicita a referência somente-leitura à `AOS-PQC-TRANSITION-POLICY-v0.1` e à data de corte `2028-01-01` em `$defs.ReadonlyContractRefs`, `$defs.ProvenanceBinding` (`AOS-PROVENANCE-001` com perfis alvo `HYBRID_ED25519_ML_DSA_65` e `ML_DSA_65`), `$defs.AdkControls` (`ToolCallIntegrityPlugin` não satisfaz política PQC), `$defs.OpenAiAgentsControls` (`EncryptedSession`) e `$defs.CrewAiControls` (`AgentCardSigningConfig` com `ML-DSA-65`). | Contratos do Gate `G0` e travas epistêmicas permanecem intactos (`gate_g0_mutation_allowed = false`); zero mutação silenciosa. |

---

## 5. Contrato Estrutural Fechado e Códigos de Violação *Fail-Closed*

O schema fechado `docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json` (JSON Schema Draft 2020-12 com `additionalProperties: false` em todos os nós de objeto) valida declarações de uso de perfil criptográfico (`signature_evaluation`) contra a janela `NIST Catalog v0.1.0`:

| Código de Rejeição *Fail-Closed* (`rejection_code`) | Condição de Disparo |
| --- | --- |
| `ED25519_SIGN_DISALLOWED_POST_2028` | `signature_profile == "ED25519"` com `operation == "sign"` em `evaluated_date >= 2028-01-01`. |
| `ED25519_VERIFY_REQUIRES_LEGACY_PROVENANCE` | `signature_profile == "ED25519"` com `operation == "verify"` em `evaluated_date >= 2028-01-01` sem `usage_mode == "legacy-use"` ou sem objeto `legacy_provenance` válido. |
| `ED25519_LEGACY_PROVENANCE_POST_CUTOFF_INVALID` | `legacy_provenance.origin_signed_date >= 2028-01-01` (não comprova assinatura pré-corte). |
| `UNKNOWN_FIELD_REJECTED` | Presença de campo desconhecido rejeitado por `additionalProperties: false` na raiz ou em qualquer subobjeto fechado do schema. |

**Regra de Linha Única e Rejeição de `\n`/`\r` (*Fail-Closed*):** os campos `policy_digest`, `signature_evaluation.evaluated_date`, `signature_evaluation.legacy_provenance.provenance_id`, `signature_evaluation.legacy_provenance.origin_signed_date` e `signature_evaluation.legacy_provenance.artifact_digest` devem ser strings estritamente em linha única; qualquer caractere de quebra de linha (`\n` / LF ou `\r` / CR), inclusive `\n` final, é rejeitado de forma *fail-closed* pelos verificadores (`\Z` em vez de `$`).

---

## 6. Guarda Executável Consumidora (*Fail-Closed*)

Esta política normativa e seu schema fechado são verificados automaticamente pela guarda executável *fail-closed*:

- **`crates/arkhe-os-core/tests/aos_terminology_and_epistemic_guard_test.rs::enforces_aos_pqc_transition_policy_v0_1_fail_closed`**

Qualquer remoção deste documento ou do schema, abertura de `additionalProperties`, ausência da data de corte `2028-01-01` ou dos marcadores `deprecated`, `disallowed`, `legacy-use`, `legacy-provenance` e `ML-DSA-65`, aceitação de `sign` com `Ed25519` isolado pós-`2028-01-01` ou aceitação de `verify` pós-corte sem `legacy-provenance` faz a suíte falhar imediatamente.
