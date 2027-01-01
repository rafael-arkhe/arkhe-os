# Contrato Normativo de Evidência e Reprodução QGEN — `ARKHE-QGEN-EVIDENCE-AND-REPRODUCTION-CONTRACT-v0.1`

> **AVISO EPISTÊMICO E TRAVAS OBRIGATÓRIAS DE NÃO-AUTORIZAÇÃO (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-QGEN-EVIDENCE-AND-REPRODUCTION-CONTRACT-v0.1`
> - **Contrato Irmão de Governança de Dados:** `docs/contracts/ARKHE-QGEN-DATA-GOVERNANCE-CONTRACT-v0.1.md`
> - **Contrato Irmão do Observatório Científico (`QG-6` — SSOT dedicado, *read-only*):** `docs/contracts/ARKHE-QGEN-SCIENTIFIC-OBSERVATORY-CONTRACT-v0.1.md`
> - **Versão:** `v0.1.0 · Normative Draft`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Estado Normativo Obrigatório:** `SPECIFIED_DRAFT` (`NORMATIVE_DRAFT`)
> - **Política de Consumo de Schemas Canônicos:** `READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS` (`docs/contracts/AOS-PROVENANCE-001.schema.json`, versão `0.4.0`, `$id`: `https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json`)
> - **Travas Obrigatórias Vigentes:**
>   - `HUMAN_GENOMIC_DATA=NOT_AUTHORIZED`
>   - `IMPLEMENTATION=NOT_AUTHORIZED`
>   - `FREEZE=NOT_AUTHORIZED`
>   - `CLINICAL_RELEASE=NOT_AUTHORIZED`
>   - `SELF_VERIFICATION=FORBIDDEN`
>   - `ACTION_GATE_BYPASS=FORBIDDEN`

---

## 1. Propósito, Escopo e Travas Epistêmicas (*Fail-Closed*)

Este documento estabelece o contrato normativo **`ARKHE-QGEN-EVIDENCE-AND-REPRODUCTION-CONTRACT-v0.1`** para rastreabilidade científica, reprodução determinística, proveniência independente e contenção de efeitos no domínio **Arkhe-QGEN**.

Ele opera em composição estrita com **`ARKHE-QGEN-DATA-GOVERNANCE-CONTRACT-v0.1`** e com o schema canônico **`docs/contracts/AOS-PROVENANCE-001.schema.json`** (`v0.4.0`) em modo **somente leitura** (`READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS`), preservando em `v0.1`:

1. **`HUMAN_GENOMIC_DATA=NOT_AUTHORIZED`:** toda cadeia de evidência e reprodução em `v0.1` opera exclusivamente sobre referências públicas abertas (`QG-5.1`), dados sintéticos (`QG-5.2`) e metadados não humanos auditáveis (`QG-5.4`/`QG-5.5`).
2. **`IMPLEMENTATION=NOT_AUTHORIZED` e `FREEZE=NOT_AUTHORIZED`:** este rascunho normativo não autoriza implantação clínica nem congelamento sem validação independente.
3. **Separação epistêmica absoluta (`QG-I03`):** hipóteses geradas por IA (`AI_HYPOTHESIS`) **nunca** substituem evidência empírica (`EXPERIMENTAL_EVIDENCE`) nem relatórios de validação independente (`VALIDATION_REPORT`).
4. **Proibição de autoverificação (`QG-I08`):** nenhum modelo, agente ou executor pode validar ou aprovar sua própria saída (`verifier_identity_ref != producer_identity_ref`).
5. **Barreira obrigatória `ActionGate` (`QG-I10`):** nenhuma liberação clínica, diagnóstica, terapêutica ou intervenção física/externa pode ocorrer sem aprovação verificada do **`ActionGate`**, sendo bloqueada em `v0.1` com veredito *fail-closed* **`INDETERMINATE`**.

---

## 2. Cadeia Canônica de Evidência e Reprodução (`Input -> Method -> Execution -> Output -> Evaluation`)

Todo artefato científico ou computacional no domínio QGEN deve manter rastreabilidade completa e verificável ao longo da cadeia sequencial imutável **`Input -> Method -> Execution -> Output -> Evaluation`**:

<!-- BEGIN: QGEN-EVIDENCE-CHAIN -->
| Estágio | Identificador Canônico | Requisitos Normativos Obrigatórios | Regra *Fail-Closed* (`INDETERMINATE`) |
| --- | --- | --- | --- |
| `1` | `Input` | Declaração explícita de `qg5_domain` (`QG-5.1`/`QG-5.2` em `v0.1`), `input_digest` (`sha256:` ou `blake3:`), origem/licença e prova de conformidade com `ARKHE-QGEN-DATA-GOVERNANCE-CONTRACT-v0.1` (sem dado genômico humano). | Falha se `input_digest` ausente/inválido, `qg5_domain == QG-5.3` ou governança de consentimento/identidade não verificada. |
| `2` | `Method` | Referência versionada e imutável `method_ref` (commit SHA, digest do código/protocolo, hiperparâmetros, hipótese falsificável e critérios de aceitação pré-registrados). | Falha se `method_ref` mutável, ausente ou sem critério falsificável declarado. |
| `3` | `Execution` | Registro determinístico do ambiente (`execution_env_digest`), sementes, timestamp UTC, identidade verificada do executor (`producer_identity_ref`) e isolamento de execução. | Falha se ambiente não reproduzível (`execution_env_digest` ausente) ou identidade do produtor não verificada. |
| `4` | `Output` | Artefato gerado com `output_digest` (`sha256:` ou `blake3:`), classificação fechada em `artifact_type` (`AI_HYPOTHESIS`, `EXPERIMENTAL_EVIDENCE` ou `VALIDATION_REPORT`) e métricas brutas sem edição silenciosa. | Falha se `output_digest` divergente, `artifact_type` inválido ou tentativa de promover `AI_HYPOTHESIS` como evidência clínica. |
| `5` | `Evaluation` | Avaliação independente conduzida por `verifier_identity_ref` estritamente distinto de `producer_identity_ref` (`QG-I08`), resumo estruturado (`evaluation_summary`), registro `AOS-PROVENANCE-001` (`v0.4.0`) com `integrity` e `trust` ortogonais e verificação da barreira `ActionGate` (`QG-I10`). | Falha com `INDETERMINATE` se `verifier_identity_ref == producer_identity_ref`, `integrity != INTACT`, `integrity_implies_trust == true` ou bypass do `ActionGate`. |
<!-- END: QGEN-EVIDENCE-CHAIN -->

---

## 3. Contratos de Artefatos (`AI_HYPOTHESIS`, `EXPERIMENTAL_EVIDENCE`, `VALIDATION_REPORT`) — 15 Campos Mínimos Obrigatórios

### 3.1 Tipologia Epistêmica Fechada

1. **`AI_HYPOTHESIS`:** proposta, ranqueamento, anotação ou predição produzida por sistema de IA ou modelo computacional. Possui caráter estritamente hipotético e exploratório; **jamais** equivale a evidência experimental e **jamais** pode acionar liberação clínica ou intervenção externa.
2. **`EXPERIMENTAL_EVIDENCE`:** registro empírico obtido por protocolo reproduzível com medições verificáveis e controles explícitos (em `v0.1` limitado a referências públicas, dados sintéticos e bancadas não humanas). Não se autoaprova e exige verificação independente.
3. **`VALIDATION_REPORT`:** relatório formal de reprodução e auditoria emitido por verificador independente (`verifier_identity_ref != producer_identity_ref`), confirmando ou refutando a cadeia `Input -> Method -> Execution -> Output -> Evaluation` sob `AOS-PROVENANCE-001` (`v0.4.0`).

### 3.2 Os 15 Campos Mínimos Obrigatórios

Todo payload pertencente a **`AI_HYPOTHESIS`**, **`EXPERIMENTAL_EVIDENCE`** ou **`VALIDATION_REPORT`** deve conter integralmente os **15 campos mínimos obrigatórios** abaixo. A ausência, nulidade ou formato inválido de qualquer um dos 15 campos impõe rejeição imediata **`INDETERMINATE`**:

<!-- BEGIN: QGEN-15-REQUIRED-FIELDS -->
| # | Campo Obrigatório (`field_name`) | Tipo / Domínio Fechado | Estágio / Papel na Cadeia | Regra de Validação *Fail-Closed* |
| --- | --- | --- | --- | --- |
| `1` | `artifact_id` | `NonEmptyString` (UUID/URN único) | Identidade do artefato | Obrigatório e não vazio; unicidade imutável. |
| `2` | `artifact_type` | `AI_HYPOTHESIS` \| `EXPERIMENTAL_EVIDENCE` \| `VALIDATION_REPORT` | Tipologia epistêmica | Conjunto fechado; qualquer outro valor resulta em `INDETERMINATE`. |
| `3` | `contract_version` | `arkhe.qgen.evidence.v0.1` | Versionamento contratual | Deve fixar explicitamente a versão normativa vigente. |
| `4` | `qg5_domain` | `QG-5.1` \| `QG-5.2` \| `QG-5.3` \| `QG-5.4` \| `QG-5.5` | `Input` (`QG-I05`/`QG-I06`) | `QG-5.3` bloqueado em `v0.1` (`HUMAN_GENOMIC_DATA=NOT_AUTHORIZED`). |
| `5` | `input_digest` | `PrefixedDigest` (`^(sha256\|blake3):[0-9a-f]{64}$`) | `Input` | Digest criptográfico verificável do conjunto de entrada. |
| `6` | `method_ref` | `NonEmptyString` (URI/commit + digest) | `Method` | Referência imutável ao método, versão e protocolo pré-registrado. |
| `7` | `execution_env_digest` | `PrefixedDigest` (`^(sha256\|blake3):[0-9a-f]{64}$`) | `Execution` | Digest criptográfico do ambiente determinístico de execução. |
| `8` | `output_digest` | `PrefixedDigest` (`^(sha256\|blake3):[0-9a-f]{64}$`) | `Output` | Digest criptográfico imutável do artefato produzido. |
| `9` | `evaluation_summary` | `NonEmptyString` (resumo falsificável) | `Evaluation` | Declaração objetiva de métricas, critérios e resultado da avaliação. |
| `10` | `producer_identity_ref` | `NonEmptyString` (identidade verificada) | `Execution` (`QG-I05`/`QG-I08`) | Identidade verificada do produtor/executor que gerou o artefato. |
| `11` | `verifier_identity_ref` | `NonEmptyString` (estritamente distinto do produtor) | `Evaluation` (`QG-I08`) | Deve satisfazer `verifier_identity_ref != producer_identity_ref`; igualdade impõe `INDETERMINATE`. |
| `12` | `provenance_record_ref` | `NonEmptyString` (ID de `AOS-PROVENANCE-001`) | `Evaluation` (Proveniência) | Referência ao registro compatível com `AOS-PROVENANCE-001.schema.json` (`v0.4.0`). |
| `13` | `integrity_status` | `INTACT` \| `ALTERED` \| `NOT_CHECKABLE` | `Evaluation` (`UCF-I35`) | Eixo ortogonal de integridade herdado *read-only* de `AOS-PROVENANCE-001`. |
| `14` | `trust_status` | `TRUSTED_ANCHOR` \| `UNTRUSTED_ANCHOR` \| `NO_ANCHOR` \| `NOT_APPLICABLE` | `Evaluation` (`UCF-I36`) | Eixo ortogonal de confiança herdado *read-only* de `AOS-PROVENANCE-001`; `INTACT` nunca implica `TRUSTED_ANCHOR`. |
| `15` | `action_gate_status` | `NOT_APPLICABLE_NON_INTERVENTION` \| `REQUIRED_NOT_PASSED` \| `BLOCKED_INDETERMINATE` \| `AUTHORIZED_BY_ACTION_GATE` | Barreira `ActionGate` (`QG-I10`) | Qualquer liberação clínica ou intervenção exige `ActionGate` independente; em `v0.1` liberação clínica permanece bloqueada (`INDETERMINATE`). |
<!-- END: QGEN-15-REQUIRED-FIELDS -->

---

## 4. Composição *Read-Only* com `AOS-PROVENANCE-001.schema.json` (`v0.4.0`) e Proibição de Autoverificação (`QG-I08`)

<!-- BEGIN: QGEN-PROVENANCE-COMPOSITION -->
Este contrato compõe exclusivamente por **referência imutável somente leitura** com o schema canônico **`docs/contracts/AOS-PROVENANCE-001.schema.json`**, sem modificá-lo nem redefinir suas semânticas:

- **Identificador `$id` imutável:** `https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json`
- **Contrato e versão fixados:** `x-aos-contract.contract_id = "AOS-PROVENANCE-001"`, `x-aos-contract.version = "0.4.0"`
- **Versão de schema de proveniência exigida:** `schema_version = "aos.ucf.provenance.v0.4"` (preservando compatibilidade de encadeamento `AOS-EFFECT-HASH-1` de `aos.ucf.provenance.v0.1`)
- **Referências imutáveis herdadas de `AOS-PROVENANCE-001`:**
  - `auth_contract_id`: `https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json`
  - `effect_contract_id`: `https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json`
  - `recovery_contract_id`: `https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json`
- **Separação ortogonal Integridade vs. Confiança (`UCF-I35` / `UCF-I36`):**
  - Eixo `integrity`: `INTACT`, `ALTERED`, `NOT_CHECKABLE`
  - Eixo `trust`: `TRUSTED_ANCHOR`, `UNTRUSTED_ANCHOR`, `NO_ANCHOR`, `NOT_APPLICABLE`
  - Invariante obrigatória: `scope_of_assertion.integrity_implies_trust = false` (um artefato `INTACT` sem âncora confiável permanece `UNTRUSTED_ANCHOR` ou `NO_ANCHOR`).
- **Proibição absoluta de autoverificação (`QG-I08` / `UCF-I04`):**
  - Em paridade com `self_verification_allowed = false` em `AOS-PROVENANCE-001.schema.json`, nenhum produtor de IA ou executor humano/automatizado pode atuar como seu próprio verificador (`verifier_identity_ref == producer_identity_ref` é proibido).
  - Qualquer tentativa de autoaprovação de `AI_HYPOTHESIS`, `EXPERIMENTAL_EVIDENCE` ou `VALIDATION_REPORT` é rejeitada imediatamente em modo *fail-closed* com veredito **`INDETERMINATE`**.
<!-- END: QGEN-PROVENANCE-COMPOSITION -->

---

## 5. Barreira Obrigatória `ActionGate` (`QG-I10`)

<!-- BEGIN: QGEN-ACTION-GATE-BARRIER -->
A barreira **`ActionGate`** constitui o único ponto normativo de contenção entre artefatos epistêmicos QGEN (`AI_HYPOTHESIS`, `EXPERIMENTAL_EVIDENCE`, `VALIDATION_REPORT`) e qualquer efeito clínico, regulatório ou físico externo:

1. **Bloqueio absoluto em `v0.1`:** enquanto vigorarem `CLINICAL_RELEASE=NOT_AUTHORIZED`, `HUMAN_GENOMIC_DATA=NOT_AUTHORIZED` e `IMPLEMENTATION=NOT_AUTHORIZED`, qualquer solicitação de liberação clínica, recomendação diagnóstica/terapêutica ou intervenção física/biológica externa resulta obrigatoriamente em **`INDETERMINATE`**.
2. **Proibição de bypass (`ACTION_GATE_BYPASS=FORBIDDEN`):** nenhum artefato — mesmo com `integrity_status = INTACT` e `trust_status = TRUSTED_ANCHOR` — pode provocar liberação clínica ou intervenção sem decisão explícita, auditada e independente do **`ActionGate`** (`action_gate_status == "AUTHORIZED_BY_ACTION_GATE"` com `action_gate_decision_ref` emitido por autoridade distinta do produtor e do verificador).
3. **Impossibilidade de autoemissão por IA:** um agente ou modelo produtor de `AI_HYPOTHESIS` jamais pode emitir, assinar ou simular aprovação do `ActionGate`; qualquer tentativa é rejeitada com **`INDETERMINATE`**.
<!-- END: QGEN-ACTION-GATE-BARRIER -->

---

## 6. Rastreabilidade de Invariantes e Bloqueios (`QER-B01..QER-B06`)

### 6.1 Matriz de Rastreabilidade aos Invariantes Canônicos de `SRQ-v0.1`

Referência direta aos invariantes globais definidos em `docs/contracts/ARKHE-QGEN-SCIENTIFIC-RESEARCH-QUESTIONS-v0.1.md`:

| Invariante Canônico (`SRQ-v0.1`) | Escopo neste Contrato | Mecanismo de Aplicação *Fail-Closed* |
| --- | --- | --- |
| **`QG-I03`** | **IA ≠ evidência experimental:** separação estrita entre `AI_HYPOTHESIS`, `EXPERIMENTAL_EVIDENCE` e `VALIDATION_REPORT`. | Rejeição `INDETERMINATE` para qualquer tentativa de promover `AI_HYPOTHESIS` como evidência experimental ou liberação clínica. |
| **`QG-I05`** | **Rastreabilidade total (`Evidence Ledger`):** cadeia `Input -> Method -> Execution -> Output -> Evaluation`, 15 campos mínimos e composição *read-only* com `AOS-PROVENANCE-001`. | Rejeição `INDETERMINATE` diante de campo obrigatório ausente, digest inválido ou quebra dos enums ortogonais de `AOS-PROVENANCE-001`. |
| **`QG-I06`** | **Consentimento e acesso em dados humanos (NIH GDS + LGPD art. 11):** restrição de entrada a `QG-5.1`/`QG-5.2` e metadados não humanos `QG-5.4`/`QG-5.5` no estágio `Input` em `v0.1`. | Rejeição `INDETERMINATE` para qualquer `QG-5.3`, dado genômico humano, consentimento ausente/incompatível ou identidade não verificada. |
| **`QG-I08`** | **IA não aprova próprios resultados:** proibição de autoverificação (`verifier_identity_ref != producer_identity_ref`). | Paridade com `self_verification_allowed = false` em `AOS-PROVENANCE-001.schema.json`. |
| **`QG-I10`** | **Barreira obrigatória `ActionGate`:** nenhuma saída autoriza automaticamente diagnóstico, tratamento ou intervenção externa. | Rejeição `INDETERMINATE` em ausência, bypass ou autoemissão de `ActionGate`. |

### 6.2 Bloqueios de Evolução (`QER-B01..QER-B06`)

| Bloqueio | Condição de Fechamento Obrigatória |
| --- | --- |
| `QER-B01` | Preservação contínua da referência imutável *read-only* a `AOS-PROVENANCE-001.schema.json` (`v0.4.0`). |
| `QER-B02` | Implementação e auditoria independente de reprodução determinística da cadeia `Input -> Method -> Execution -> Output -> Evaluation`. |
| `QER-B03` | Verificação criptográfica independente de separação entre produtor e verificador (`QG-I08`). |
| `QER-B04` | Implementação formal, auditada e isolada da barreira `ActionGate` (`QG-I10`) antes de qualquer efeito externo. |
| `QER-B05` | Encerramento prévio dos bloqueios `QDG-B01..QDG-B06` de governança de dados antes de qualquer reconsideração clínica. |
| `QER-B06` | Execução verde da suíte consumidora *fail-closed* em `.github/workflows/contracts-guard.yml`. |

> **Referência *read-only* (`QG-6`):** as regras normativas do painel do Observatório Científico, a publicação sem supressão dos 7 estados de encerramento negativo e os estágios de maturidade `QG6-S0..QG6-S6` são regidos exclusivamente pelo contrato dedicado `docs/contracts/ARKHE-QGEN-SCIENTIFIC-OBSERVATORY-CONTRACT-v0.1.md` (SSOT único de `QG-6`, sem duplicação neste documento).
