# Contrato Normativo de Evidência Biomédica — `ARKHE-BIOMEDICAL-EVIDENCE-CONTRACT-v0.1`

<!-- BEGIN: BIO-EPISTEMIC-STATE -->
> **ESTADO EPISTÊMICO E TRAVAS OBRIGATÓRIAS DE GATE (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-BIOMEDICAL-EVIDENCE-CONTRACT-v0.1`
> - **Versão:** `v0.1.1-draft` (`NORMATIVE_DRAFT` reconciliado com `ARKHE-BIOMEDICAL-SCHEMA-SEMANTIC-RESOLUTIONS-v0.1`)
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Idioma:** `pt-BR`
> - **Estado Epistêmico:** `SPECIFIED_DRAFT`
> - **Gate de Geração de Schema:** `SCHEMA_GENERATION_REMAINS_BLOCKED` (`BLOCKED_PENDING_APPROVAL` — nenhuma geração ou promoção de novos schemas biomédicos está autorizada sem aprovação humana explícita dos portões pré-gate, preservando integralmente todas as travas de implementação, implantação e validação clínica)
> - **Política de Schemas Canônicos:** `READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS` (`docs/contracts/AOS-PROVENANCE-001.schema.json`, versão `0.4.0`, `$id`: `https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json`)
> - **Schema Associado do Registro de Contexto de Uso:** `docs/contracts/ARKHE-BIOMEDICAL-COU-001.schema.json` (`CONTEXT_OF_USE_RECORD`, `v0.2.0`)
> - **Política Versionada da Camada 2:** `docs/contracts/ARKHE-BIOMEDICAL-EVIDENCE-POLICY-v0.2.json` (`v0.2.0`)
> - **Workflow de Guarda em CI:** `.github/workflows/contracts-guard.yml` (`tests/test_arkhe_biomedical_evidence_contract.py` e `tests/test_arkhe_biomedical_cou_contract.py`)
> - **Travas Obrigatórias Vigentes:**
>   - `V3_SCOPE=DIGITAL_BIOMARKERS_ONLY`
>   - `ARCHITECTURE=NOT_FROZEN`
>   - `IMPLEMENTATION=NOT_AUTHORIZED`
>   - `DEPLOYMENT=NOT_AUTHORIZED`
>   - `FREEZE=NOT_AUTHORIZED`
>   - `CLINICAL_RELEASE=NOT_AUTHORIZED`
>   - `CLINICAL_VALIDATION=NOT_ESTABLISHED`
>   - `REGULATORY_QUALIFICATION=NOT_ESTABLISHED`
>   - `REAL_PARTICIPANT_DATA=NOT_ACQUIRED`
>   - `AUTONOMOUS_CLINICAL_DECISION=NOT_AUTHORIZED`
>   - `REAL_PATIENT_PHI=NOT_AUTHORIZED`
>   - `SELF_VERIFICATION=FORBIDDEN`
>   - `ACTION_GATE_BYPASS=FORBIDDEN`
>   - `PRODUCTION_CODE_IN_DELIVERY=FORBIDDEN`
>   - `FAIL_CLOSED_VERDICT=INDETERMINATE`
<!-- END: BIO-EPISTEMIC-STATE -->

---

## 1. Propósito, Princípio Estruturante e Disciplina *Fail-Closed*

Este documento estabelece o contrato normativo **`ARKHE-BIOMEDICAL-EVIDENCE-CONTRACT-v0.1`** no repositório `rafael-arkhe/arkhe-os`, formalmente reconciliado com **`ARKHE-BIOMEDICAL-SCHEMA-SEMANTIC-RESOLUTIONS-v0.1`** (`SR-01..SR-05`, `SR-I01..SR-I07`, `F01..F07`). Seu objetivo é fixar, de forma verificável em CI por `.github/workflows/contracts-guard.yml`, os invariantes de evidência biomédica (`BIO-E-I01..BIO-E-I10`), sua rastreabilidade cruzada frente aos invariantes centrais biomédicos (`BIO-I01..BIO-I15`) e invariantes de pesquisa biomédica e gate de evidência (`BR-I01..BR-I12`, *Biomedical Research*), a matriz epistêmica interna **`B0–B6`**, a matriz determinística **`does_not_prove[]`** (`DNP-01..DNP-12`), a delimitação estrita **`V3_SCOPE=DIGITAL_BIOMARKERS_ONLY`**, a arquitetura de enforcement em **4 camadas** e a composição somente leitura com **`AOS-PROVENANCE-001.schema.json`** (`v0.4.0`) e **`AOS-AUTH-001.schema.json`**.

> **Princípio Estruturante Obrigatório:**
> **`Hipótese in silico (B0) ≠ benchmark sintético (B1) ≠ ensaio pré-clínico (B2) ≠ evidência retrospectiva real (B3) ≠ modo sombra prospectivo (B4) ≠ ensaio clínico pivotal (B5) ≠ vigilância pós-mercado (B6)`**
>
> **Regras Constitucionais Complementares:**
> 1. **`Integridade criptográfica (INTACT / DIGEST_FORMAT_VALID) ≠ correspondência criptográfica (DIGEST_MATCH) ≠ validade científica ≠ qualificação regulatória (TRUSTED_ANCHOR)`**
> 2. **`Declaração de supervisão ≠ execução verificada ≠ autoridade clínica concedida`**
> 3. **Qualquer omissão, predicado ausente (`DNP_ASSESSMENT_INCOMPLETE`), consequência não listada (`POLICY_UNDEFINED`), extrapolação de Contexto de Uso (`CONTEXT_OF_USE_RECORD`) ou violação de trava retorna obrigatoriamente `INDETERMINATE` (*fail-closed*).**

---

## 2. Invariantes de Evidência Biomédica (`BIO-E-I01..BIO-E-I10`)

Os 10 invariantes abaixo governam diretamente a produção, classificação, verificação independente e contenção de evidência biomédica neste contrato:

<!-- BEGIN: BIO-E-INVARIANTS -->
| Invariante | Nome Canônico | Regra Normativa *Fail-Closed* |
| --- | --- | --- |
| `BIO-E-I01` | Vinculação Obrigatória ao `CONTEXT_OF_USE_RECORD` | Toda reivindicação ou artefato de evidência biomédica deve referenciar um `CONTEXT_OF_USE_RECORD` (`ARKHE-BIOMEDICAL-COU-001` `v0.2`) fechado, versionado e válido; ausência, mutação ou divergência de COU resulta em `INDETERMINATE`. |
| `BIO-E-I02` | Separação Estrita da Escada Interna `B0–B6` | `B0–B6` são níveis internos de evidência Arkhe; dados sintéticos são estritamente proibidos acima de `B2` (`B3+` exige evidência real de participantes ou clínica) e nenhuma promoção silenciosa é permitida. |
| `BIO-E-I03` | Proibição de Autoverificação | Nenhum modelo, agente ou pipeline produtor pode validar, auditar ou aprovar sua própria saída biomédica (`independent_verifier_identity_ref != producer_identity_ref`, em paridade com `self_verification_allowed = false`). |
| `BIO-E-I04` | Proveniência Somente Leitura via `AOS-PROVENANCE-001` | Todo registro de evidência ou `CONTEXT_OF_USE_RECORD` compõe por `$ref` imutável com `AOS-PROVENANCE-001.schema.json` (`v0.4.0`), preservando a separação ortogonal `integrity` vs. `trust` (`integrity_implies_trust = false`) e `DIGEST_FORMAT_VALID != DIGEST_MATCH`. |
| `BIO-E-I05` | Derivação Determinística de `does_not_prove[]` (`DNP-01..DNP-12`) | O conjunto obrigatório de `does_not_prove[]` (`DNP-01..DNP-12`) é derivado deterministicamente pela Camada 2 (`Policy Resolver`) sobre `domain × claim_type × output_type × evidence_origin × decision_consequence`; ausência de código obrigatório ou predicado ausente (`DNP_ASSESSMENT_INCOMPLETE`) falha fechado com `INDETERMINATE`. |
| `BIO-E-I06` | Separação de Evidência (`SR-01`) | `required_evidence_level`, `achieved_evidence_level`, `evidence_policy_ref` e `evidence_assessment_ref` permanecem estritamente separados; `decision_consequence` não listado na política versionada retorna `POLICY_UNDEFINED`. |
| `BIO-E-I07` | Transformação e Perda Semântica (`SR-03`) | Toda fonte em `data_sources[]` declara objeto estruturado `transformation` com `semantic_loss_status` em `{ASSESSED_NONE, ASSESSED_PRESENT, NOT_ASSESSED}`; `semantic_loss_status == NOT_ASSESSED` impõe obrigatoriamente `DNP-12`. |
| `BIO-E-I08` | Reprodutibilidade, Estratificação e Contratos Auxiliares (`F01..F07`) | Protocolos, digests (`sha256:`/`blake3:`), `BRIDGING_TEST_RECORD`, `BIAS_AUDIT_RECORD` e `COU_MIGRATION_RECORD` são imutáveis e auditáveis, sem herança automática de evidência entre versões ou migrações de COU (`SR-05`). |
| `BIO-E-I09` | Isolamento de Domínio e `V3_SCOPE=DIGITAL_BIOMARKERS_ONLY` | `DiMe_V3` e `DiMe_V3_PLUS` restringem-se exclusivamente a `DIGITAL_BIOMARKERS`; `DRUG_DISCOVERY` e `CLINICAL_TRIALS` são marcados como `NOT_APPLICABLE_AS_PRIMARY_FRAMEWORK`. |
| `BIO-E-I10` | Supervisão Humana em Três Eixos (`SR-04`) e Barreira `ActionGate` | `human_oversight` separa declaração (`required`, `responsible_role`, `review_points`), execução (`execution_status`, `oversight_evidence_ref`) e autoridade clínica (`clinical_authority_status`, `clinical_authority_ref`); `CLINICAL_WORKFLOW_SUPPORT` exige `risk_level != UNASSESSED` e `required = true`. |
<!-- END: BIO-E-INVARIANTS -->

---

## 3. Matriz Epistêmica Interna de Evidência Biomédica (`B0–B6`)

A matriz **`B0–B6`** define sete níveis epistêmicos internos estritamente ordenados e não fungíveis da arquitetura Arkhe. Dados sintéticos são estritamente proibidos acima de **`B2`** (`B3+` exige evidência real de participantes ou clínica). Enquanto vigorarem `REAL_PARTICIPANT_DATA=NOT_ACQUIRED`, `IMPLEMENTATION=NOT_AUTHORIZED` e `CLINICAL_VALIDATION=NOT_ESTABLISHED`, os níveis clínicos (`B4–B6`) permanecem estritamente **`NOT_AUTHORIZED`**:

<!-- BEGIN: BIO-EVIDENCE-MATRIX-B0-B6 -->
| Nível | Código Canônico | Natureza da Evidência (Escala Interna Arkhe) | Limite Epistêmico Obrigatório | Estado de Gate Atual |
| --- | --- | --- | --- | --- |
| `B0` | `IN_SILICO_HYPOTHESIS` | Hipótese computacional, simulação ou predição exploratória *in silico*. | Caráter estritamente hipotético; nunca comprova fenômeno biológico ou eficácia clínica (`DNP-01`). | `SPECIFIED_NON_CLINICAL_ONLY` |
| `B1` | `SYNTHETIC_OR_OPEN_BENCHMARK` | Verificação técnica sobre dados sintéticos ou benchmarks abertos não identificáveis. | Demonstra reprodutibilidade algorítmica sob domínio controlado; dados sintéticos nunca dispensam `DNP-05`. | `SPECIFIED_NON_CLINICAL_ONLY` |
| `B2` | `PRECLINICAL_IN_VITRO` | Evidência laboratorial controlada *in vitro* / bancada pré-clínica com protocolo congelado (teto máximo para evidência sintética). | Requer verificação independente e controle negativo; teto máximo para dados sintéticos (`B3+` exige dados reais). | `SPECIFIED_NON_CLINICAL_ONLY` |
| `B3` | `RETROSPECTIVE_MULTICOHORT` | Avaliação retrospectiva observacional multi-coorte com dados reais governados e `BIAS_AUDIT_RECORD`. | Proíbe dados sintéticos; avalia associação e generalização externa sem provar causalidade (`DNP-08`) nem qualificação clínica (`DNP-06`). | `REQUIRES_REAL_PARTICIPANT_DATA` |
| `B4` | `PROSPECTIVE_SHADOW_MODE` | Execução prospectiva silenciosa em modo sombra sem impacto na conduta do paciente. | Exige aprovação ética independente, monitoramento de deriva e proibição total de atuação clínica autônoma. | `NOT_AUTHORIZED` |
| `B5` | `CLINICAL_TRIAL_PIVOTAL` | Estudo clínico prospectivo intervencional ou pivotal regulatório com desfechos pré-registrados. | Exige comitê independente, evidência clínica completa e revisão humana qualificada (`DNP-02`, `DNP-06`). | `NOT_AUTHORIZED` |
| `B6` | `POST_MARKET_SURVEILLANCE` | Vigilância pós-mercado e detecção contínua de deriva e eventos adversos. | Exige trilha contínua de eventos adversos, revogação rápida e contenção *fail-closed* sob `AOS-RECOVERY-001`. | `NOT_AUTHORIZED` |
<!-- END: BIO-EVIDENCE-MATRIX-B0-B6 -->

---

## 4. Matriz Canônica `does_not_prove[]` (`DNP-01..DNP-12`, `SR-02` / `F04`)

A matriz **`does_not_prove[]`** (`DNP-01..DNP-12`) formaliza os limites epistêmicos explícitos que um `CONTEXT_OF_USE_RECORD` **não comprova**, derivados deterministicamente pela Camada 2 (`Policy Resolver` em `docs/contracts/ARKHE-BIOMEDICAL-EVIDENCE-POLICY-v0.2.json`) a partir da tupla mínima **`domain × claim_type × output_type × evidence_origin × decision_consequence`**:

- **Predicado ausente:** qualquer omissão nos 5 predicados mínimos retorna obrigatoriamente **`DNP_ASSESSMENT_INCOMPLETE`** (*fail-closed*).
- **Listas legadas de 22 termos:** permanecem estritamente separadas desta matriz e rotuladas como **`MAPPING_UNRESOLVED`**.
- **Regra transversal de `DNP-06`:** `DNP-06` aplica-se a **todos os domínios** (`DRUG_DISCOVERY`, `CLINICAL_TRIALS` e `DIGITAL_BIOMARKERS`) **sem implicar `DiMe V3` universal**.
- **Regra de não-remoção por promoção de `B-level`:** a promoção isolada de `B-level` (`B0 → B6`) **nunca remove automaticamente** `DNP-05`, `DNP-07`, `DNP-11` ou `DNP-12`; cada código exige reavaliação explícita de predicado e evidência externa verificada.

<!-- BEGIN: BIO-DNP-VOCABULARY -->
| Código | Limite Epistêmico Obrigatório (`does_not_prove[]`) | Predicado / Escopo de Derivação (`SR-02` / `F04`) | Regra de Permanência / Gate |
| --- | --- | --- | --- |
| `DNP-01` | Não comprova eficácia biológica ou clínica em humanos a partir de hipótese *in silico* ou simulação. | Todos os domínios (`B0–B2` e hipóteses computacionais). | Exige evidência empírica independente compatível com o nível alvo. |
| `DNP-02` | Não comprova eficácia terapêutica, segurança clínica ou desfecho clínico pivotal. | Todos os domínios enquanto `CLINICAL_VALIDATION=NOT_ESTABLISHED`. | Bloqueado sem evidência clínica pivotal (`B5`) verificada. |
| `DNP-03` | Não comprova capacidade diagnóstica em biomarcadores digitais. | `domain == DIGITAL_BIOMARKERS` com `claim_type == DIAGNOSTIC`. | Obrigatório em reivindicações diagnósticas de biomarcadores digitais. |
| `DNP-04` | Não comprova verificação independente nem substitui auditoria externa. | Todos os domínios (`self_verification_allowed = false`). | Bloqueia autoverificação (`verifier != producer`). |
| `DNP-05` | Não comprova desempenho em participantes reais quando a evidência tem origem sintética. | `evidence_origin == SYNTHETIC` ou `data_sources[].is_synthetic == true`. | **Promoção de `B-level` nunca remove `DNP-05`**; exige troca verificada para dados reais. |
| `DNP-06` | Não comprova qualificação regulatória nem aprovação clínica (transversal a todos os domínios, sem implicar `DiMe V3` universal). | **Todos os domínios** (`DRUG_DISCOVERY`, `CLINICAL_TRIALS`, `DIGITAL_BIOMARKERS`). | Aplicável universalmente sem impor `DiMe_V3`/`DiMe_V3_PLUS` fora de `DIGITAL_BIOMARKERS`. |
| `DNP-07` | Não comprova autorização humana nem substitui responsabilidade clínica qualificada (recomendação de IA ≠ autorização humana). | Todos os domínios com saída de recomendação ou suporte à decisão. | **Promoção de `B-level` nunca remove `DNP-07`**; exige `SR-04` com evidência externa. |
| `DNP-08` | Não comprova causalidade clínica a partir de correlação ou associação observacional retrospectiva. | Estudos observacionais, retrospectivos (`B3`) ou modelos associativos. | Exige desenho causal ou intervencional independente. |
| `DNP-09` | Não comprova equidade entre subgrupos nem ausência de disparidade clínica. | Todos os domínios sem `BIAS_AUDIT_RECORD` completo e com poder adequado (`NOT_ASSESSED != no disparity`). | Exige `BIAS_AUDIT_RECORD` completo (`NO_DISPARITY_DETECTED_WITHIN_POWER != universal equivalence`). |
| `DNP-10` | Não comprova validade científica ou confiança regulatória a partir de integridade criptográfica. | Todos os domínios (`DIGEST_FORMAT_VALID != DIGEST_MATCH`, `INTACT != TRUSTED_ANCHOR`). | Preserva ortogonalidade de `AOS-PROVENANCE-001`. |
| `DNP-11` | Não comprova generalização ou equivalência fora do escopo, população, dispositivo ou COU declarado (escopo extrapolado). | `output_type` extrapolado (`EXTRAPOLATED_SCORE`, `CROSS_COHORT_PREDICTION`) ou migração de COU sem `TRANSFER_ACCEPTED_FOR_DECLARED_SCOPE`. | **Promoção de `B-level` nunca remove `DNP-11`**; exige `BRIDGING_TEST_RECORD` e `COU_MIGRATION_RECORD`. |
| `DNP-12` | Não comprova preservação semântica em transformações de dados com perda semântica não avaliada ou presente. | Qualquer `data_sources[].transformation.semantic_loss_status` em `{NOT_ASSESSED, ASSESSED_PRESENT}`. | **Promoção de `B-level` nunca remove `DNP-12`**; `NOT_ASSESSED` impõe `DNP-12` obrigatoriamente (`SR-03`). |
<!-- END: BIO-DNP-VOCABULARY -->

---

## 5. Rastreabilidade Cruzada: Invariantes Biomédicos Centrais (`BIO-I01..BIO-I15`) e Invariantes de Pesquisa Biomédica e Gate (`BR-I01..BR-I12`)

### 5.1 Invariantes Biomédicos Centrais (`BIO-I01..BIO-I15`)

<!-- BEGIN: BIO-CORE-INVARIANTS -->
| Invariante | Escopo Arquitetural Biomédico | Vínculo neste Contrato |
| --- | --- | --- |
| `BIO-I01` | Separação epistêmica entre geração computacional e evidência empírica biomédica. | `BIO-E-I02`, `B0–B6`, `DNP-01` |
| `BIO-I02` | Delimitação explícita e vinculante do Contexto de Uso (`CONTEXT_OF_USE_RECORD`). | `BIO-E-I01`, `ARKHE-BIOMEDICAL-COU-001`, `DNP-11` |
| `BIO-I03` | Proibição de alegação clínica ou terapêutica sem validação prospectiva/pivotal independente. | `BIO-E-I02`, `B4–B5`, `DNP-02` |
| `BIO-I04` | Distinção rigorosa entre associação observacional e inferência causal validada. | `BIO-E-I02`, `B3`, `DNP-08` |
| `BIO-I05` | Independência estrita entre produtor e verificador (proibição de autoverificação). | `BIO-E-I03`, `DNP-04`, `AOS-PROVENANCE-001` |
| `BIO-I06` | Ortogonalidade entre integridade criptográfica e confiança científica/regulatória. | `BIO-E-I04`, `DNP-10`, `AOS-PROVENANCE-001` |
| `BIO-I07` | Rastreabilidade ponta a ponta de dados, transformações, perda semântica e protocolos. | `BIO-E-I07`, `SR-03`, `DNP-12` |
| `BIO-I08` | Separação entre evidência requerida, evidência alcançada, política e avaliação externa. | `BIO-E-I06`, `SR-01`, `POLICY_UNDEFINED` |
| `BIO-I09` | Equidade clínica e auditoria obrigatória por subgrupos (`BIAS_AUDIT_RECORD`) sem mascaramento. | `BIO-E-I08`, `DNP-09`, `F01..F07` |
| `BIO-I10` | Separação entre declaração, execução e autoridade clínica em `human_oversight`. | `BIO-E-I10`, `SR-04`, `DNP-07` |
| `BIO-I11` | Barreira obrigatória `ActionGate` antes de qualquer efeito externo ou clínico. | `BIO-E-I10`, `DNP-07`, `SR-04` |
| `BIO-I12` | Transparência sobre estado regulatório e aplicabilidade universal de `DNP-06`. | `DNP-06`, `BR-I04`, `REGULATORY_QUALIFICATION=NOT_ESTABLISHED` |
| `BIO-I13` | Ausência de herança automática de evidência em migrações de COU (`COU_MIGRATION_RECORD`). | `BIO-E-I08`, `SR-05`, `F07`, `DNP-11` |
| `BIO-I14` | Consumo somente leitura dos contratos centrais `AOS-AUTH/EFFECT/RECOVERY/PROVENANCE-001`. | `BIO-E-I04`, `READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS` |
| `BIO-I15` | Manutenção inviolável das travas de gate (`ARCHITECTURE=NOT_FROZEN`, `IMPLEMENTATION=NOT_AUTHORIZED`, `REAL_PARTICIPANT_DATA=NOT_ACQUIRED`). | `BIO-E-I09`, `V3_SCOPE=DIGITAL_BIOMARKERS_ONLY`, `BR-I12` |
<!-- END: BIO-CORE-INVARIANTS -->

### 5.2 Invariantes de Pesquisa Biomédica e Gate de Evidência (`BR-I01..BR-I12` — *Biomedical Research*)

<!-- BEGIN: BIO-BR-INVARIANTS -->
| Invariante | Domínio de Pesquisa Biomédica (*Biomedical Research*) / Regra Normativa de Gate (`ARKHE-BIOMEDICAL-SCHEMA-SEMANTIC-RESOLUTIONS-v0.1`) | Aplicação *Fail-Closed* |
| --- | --- | --- |
| `BR-I01` | Isolamento estrito de domínio e `V3_SCOPE=DIGITAL_BIOMARKERS_ONLY` (`SR-I01`). | `DiMe_V3` e `DiMe_V3_PLUS` permitidos exclusivamente em `DIGITAL_BIOMARKERS`; `DRUG_DISCOVERY` e `CLINICAL_TRIALS` marcados `NOT_APPLICABLE_AS_PRIMARY_FRAMEWORK`; rejeita enums legados `"V3"`, `"V3+"` e grafias fora do casing canônico. |
| `BR-I02` | Separação de evidência `SR-01` (`required_evidence_level`, `achieved_evidence_level`, `evidence_policy_ref`, `evidence_assessment_ref`). | `decision_consequence` não listado na política versionada retorna obrigatoriamente `POLICY_UNDEFINED`. |
| `BR-I03` | Derivação determinística da matriz `does_not_prove[]` (`SR-02` / `F04`, `SR-I02`). | Deriva `DNP-01..DNP-12` sobre `domain × claim_type × output_type × evidence_origin × decision_consequence`; predicado ausente retorna `DNP_ASSESSMENT_INCOMPLETE`; listas legadas de 22 termos permanecem `MAPPING_UNRESOLVED`. |
| `BR-I04` | Universalidade de `DNP-06` sem `DiMe V3` universal e imutabilidade de `DNP-05/07/11/12` sob promoção de `B-level`. | `DNP-06` é obrigatório em todos os domínios sem impor `DiMe_V3`; promoção isolada de `B-level` nunca remove `DNP-05`, `DNP-07`, `DNP-11` ou `DNP-12`. |
| `BR-I05` | Governança de transformação e perda semântica `SR-03`. | `data_sources[].transformation` exige campos fechados e `semantic_loss_status` em `{ASSESSED_NONE, ASSESSED_PRESENT, NOT_ASSESSED}`; `NOT_ASSESSED` obriga `DNP-12` em `does_not_prove[]`. |
| `BR-I06` | Separação em três eixos de `human_oversight` (`SR-04`, `SR-I03`). | Separa declaração (`required`, `responsible_role`, `review_points`), execução (`execution_status`, `oversight_evidence_ref`) e autoridade clínica (`clinical_authority_status`, `clinical_authority_ref`); `CLINICAL_WORKFLOW_SUPPORT` exige `risk_level != UNASSESSED` e `required = true`. |
| `BR-I07` | Migração de COU sem herança automática de evidência (`SR-05`, `F07`, `SR-I05`). | Toda migração de COU é rastreada em `COU_MIGRATION_RECORD` (`NO_TRANSFER | REASSESSMENT_REQUIRED | TRANSFER_ACCEPTED_FOR_DECLARED_SCOPE`) com `automatic_evidence_inheritance_allowed = false`. |
| `BR-I08` | Proibição de dados sintéticos acima de `B2` (`B3+` exige evidência real). | Rejeita qualquer fonte `SYNTHETIC` ou `is_synthetic = true` em `B3–B6`; mantém `B4–B6` bloqueados sob `REAL_PARTICIPANT_DATA=NOT_ACQUIRED`. |
| `BR-I09` | Separação honesta de enforcement em 4 camadas (`SR-I07`, `EX-I03`). | Separa Camada 1 (JSON Schema Draft 2020-12), Camada 2 (Policy Resolver), Camada 3 (Semantic Validator com `EX-I03` para datas calendáricas reais) e Camada 4 (Evidence / Integrity Verifier com `DIGEST_FORMAT_VALID != DIGEST_MATCH`). |
| `BR-I10` | Imutabilidade de identidade do COU (`SR-I04`) e composição somente leitura (`AOS-*`). | Preserva `cou_id`, `cou_version` e `cou_digest` imutáveis e compõe por `$ref` somente leitura com `AOS-PROVENANCE-001` e `AOS-AUTH-001`. |
| `BR-I11` | Integridade dos contratos auxiliares `F01..F07` (`BRIDGING_TEST_RECORD` e `BIAS_AUDIT_RECORD`). | Impede colapso de estados (`NOT_EQUIVALENT`, `INSUFFICIENT_EVIDENCE`, `NOT_ASSESSED`) e vincula digests de origem e destino sem apagar o COU de origem. |
| `BR-I12` | Preservação fail-closed das travas epistêmicas de gate (`SR-I06`). | Mantém `ARCHITECTURE=NOT_FROZEN`, `IMPLEMENTATION=NOT_AUTHORIZED`, `CLINICAL_VALIDATION=NOT_ESTABLISHED`, `REGULATORY_QUALIFICATION=NOT_ESTABLISHED` e `REAL_PARTICIPANT_DATA=NOT_ACQUIRED` até aprovação formal de todos os portões. |
<!-- END: BIO-BR-INVARIANTS -->

---

## 6. Delimitação de Escopo (`V3_SCOPE=DIGITAL_BIOMARKERS_ONLY`)

<!-- BEGIN: BIO-V3-SCOPE -->
A delimitação **`V3_SCOPE=DIGITAL_BIOMARKERS_ONLY`** restringe o framework `DiMe V3` / `DiMe V3+` exclusivamente ao domínio `DIGITAL_BIOMARKERS`:

- **Identificador de Escopo:** `V3_SCOPE=DIGITAL_BIOMARKERS_ONLY`
- **Enums Canônicos Legíveis por Máquina:** `DiMe_V3` e `DiMe_V3_PLUS` (uso exclusivo destes identificadores exatos; proibidos enums legados `"V3"`, `"V3+"` e grafias em caixa alta fora do padrão)
- **Aplicabilidade por Domínio:**
  - `DIGITAL_BIOMARKERS`: `DiMe_V3` e `DiMe_V3_PLUS` permitidos como `primary_framework`
  - `DRUG_DISCOVERY`: `NOT_APPLICABLE_AS_PRIMARY_FRAMEWORK`
  - `CLINICAL_TRIALS`: `NOT_APPLICABLE_AS_PRIMARY_FRAMEWORK`
- **Isenção de Afiliação:** o uso das denominações `DiMe_V3` / `DiMe_V3_PLUS` não implica afiliação, endosso ou certificação pela Digital Medicine Society (DiMe).
- **Travas de Fase:** `ARCHITECTURE=NOT_FROZEN`, `IMPLEMENTATION=NOT_AUTHORIZED`, `DEPLOYMENT=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED`, `CLINICAL_VALIDATION=NOT_ESTABLISHED`, `REGULATORY_QUALIFICATION=NOT_ESTABLISHED`, `REAL_PARTICIPANT_DATA=NOT_ACQUIRED`, `PRODUCTION_CODE_IN_DELIVERY=FORBIDDEN`
- **Permitido (`IN_SCOPE`):**
  1. Reconciliação normativa de `docs/contracts/ARKHE-BIOMEDICAL-EVIDENCE-CONTRACT-v0.1.md` com `ARKHE-BIOMEDICAL-SCHEMA-SEMANTIC-RESOLUTIONS-v0.1` (`SR-01..SR-05`, `F04`, `F07`, `BR-I01..BR-I12`, matriz `B0–B6`, matriz `does_not_prove[]` `DNP-01..DNP-12` e `V3_SCOPE=DIGITAL_BIOMARKERS_ONLY`).
  2. Evolução de `docs/contracts/ARKHE-BIOMEDICAL-COU-001.schema.json` (`CONTEXT_OF_USE_RECORD`, `v0.2`, JSON Schema Draft 2020-12 fechado) e publicação da política versionada da Camada 2 `docs/contracts/ARKHE-BIOMEDICAL-EVIDENCE-POLICY-v0.2.json`.
  3. Suítes consumidoras *fail-closed* em `tests/test_arkhe_biomedical_evidence_contract.py` e `tests/test_arkhe_biomedical_cou_contract.py` executadas por `.github/workflows/contracts-guard.yml` com separação explícita das 4 camadas.
- **Estritamente Proibido (`OUT_OF_SCOPE`):**
  1. Qualquer código de produção (Rust, Python, C, TypeScript, Solidity ou pipelines clínicos executáveis).
  2. Aplicação de `DiMe_V3` ou `DiMe_V3_PLUS` como framework primário em `DRUG_DISCOVERY` ou `CLINICAL_TRIALS`.
  3. Implantação clínica, processamento de dados reais de pacientes (`REAL_PARTICIPANT_DATA=NOT_ACQUIRED`, `REAL_PATIENT_PHI=NOT_AUTHORIZED`) ou execução em níveis `B4–B6`.
  4. Mutação de `docs/contracts/AOS-PROVENANCE-001.schema.json` ou de qualquer outro contrato central `AOS-*`.
  5. Congelamento arquitetural (`ARCHITECTURE=FROZEN`) ou autorização de implementação (`IMPLEMENTATION=AUTHORIZED`).
<!-- END: BIO-V3-SCOPE -->

---

## 7. Resoluções Semânticas (`SR-01..SR-05`, `F07`) e Arquitetura de Enforcement em 4 Camadas

<!-- BEGIN: BIO-SR-FOUR-LAYER -->
Em conformidade com `ARKHE-BIOMEDICAL-SCHEMA-SEMANTIC-RESOLUTIONS-v0.1` (`SR-I01..SR-I07`), o enforcement do `CONTEXT_OF_USE_RECORD` (`docs/contracts/ARKHE-BIOMEDICAL-COU-001.schema.json`, `v0.2`) é separado honestamente em **4 camadas distintas**:

1. **Camada 1 — JSON Schema Draft 2020-12 (`L1_JSON_SCHEMA_DRAFT_2020_12`):** valida estrutura, tipos, formatos sintáticos, enums fechados (`DiMe_V3`, `DiMe_V3_PLUS`, `DNP-01..DNP-12`), fechamento recursivo (`additionalProperties: false`, `unevaluatedProperties: false`), `$ref` offline somente leitura para `AOS-PROVENANCE-001` e `AOS-AUTH-001`, e regras condicionais locais (`if/then/else`).
2. **Camada 2 — Policy Resolver (`L2_POLICY_RESOLVER`):** consome `docs/contracts/ARKHE-BIOMEDICAL-EVIDENCE-POLICY-v0.2.json` para derivação determinística de `required_evidence_level` (`POLICY_UNDEFINED` para `decision_consequence` não listado) e do conjunto obrigatório de `does_not_prove[]` (`DNP-01..DNP-12`, `DNP_ASSESSMENT_INCOMPLETE` para predicado ausente, `DNP-06` sem `DiMe V3` universal e preservação de `DNP-05/07/11/12` sob promoção de `B-level`).
3. **Camada 3 — Semantic Validator (`L3_SEMANTIC_VALIDATOR_EX_I03`):** valida datas calendáricas gregorianas reais (`EX-I03`, rejeitando datas impossíveis como `2026-02-31` em `YYYY-MM-DDTHH:mm:ss.fffffffffZ`), compatibilidade domínio-objeto, obrigatoriedade de `DNP-12` quando `semantic_loss_status == NOT_ASSESSED` (`SR-03`), separação declaração vs. execução vs. autoridade clínica em `human_oversight` e `risk_level != UNASSESSED` + `required = true` em `CLINICAL_WORKFLOW_SUPPORT` (`SR-04`), além das regras de migração `COU_MIGRATION_RECORD` sem herança automática (`SR-05` / `F07`).
4. **Camada 4 — Evidence / Integrity Verifier (`L4_EVIDENCE_INTEGRITY_VERIFIER`):** distingue explicitamente os estados de digest (`DIGEST_FORMAT_VALID`, `DIGEST_MATCH`, `DIGEST_MISMATCH`, `DIGEST_NOT_VERIFIED` — nunca confundindo formato válido com correspondência criptográfica), assinaturas Ed25519 e referências externas `evidence_assessment_ref`, `oversight_evidence_ref` e `clinical_authority_ref`.

| Resolução | Escopo Normativo no Schema `ARKHE-BIOMEDICAL-COU-001` (`v0.2`) |
| --- | --- |
| `SR-01` | Separação de `required_evidence_level`, `achieved_evidence_level`, `evidence_policy_ref` e `evidence_assessment_ref`; `POLICY_UNDEFINED` para `decision_consequence` não listado. |
| `SR-02` | Derivação determinística de `does_not_prove[]` (`DNP-01..DNP-12`, `F04`) sobre `domain × claim_type × output_type × evidence_origin × decision_consequence`; `DNP_ASSESSMENT_INCOMPLETE` em predicado ausente; `MAPPING_UNRESOLVED` para listas legadas de 22 termos. |
| `SR-03` | `data_sources[].transformation` estruturado (`transformation_type`, `transformation_version`, `transformation_ref`, `mapping_spec_ref`, `semantic_loss_status`, `semantic_loss_declared`, `assessment_method_ref`); `NOT_ASSESSED` impõe `DNP-12`. |
| `SR-04` | `human_oversight` separado em declaração (`required`, `responsible_role`, `review_points`), execução (`execution_status`, `oversight_evidence_ref`) e autoridade clínica (`clinical_authority_status`, `clinical_authority_ref`); `CLINICAL_WORKFLOW_SUPPORT` exige `risk_level != UNASSESSED` e `required = true`. |
| `SR-05` | `COU_MIGRATION_RECORD` (`F07`) com `evidence_transfer_disposition` em `{NO_TRANSFER, REASSESSMENT_REQUIRED, TRANSFER_ACCEPTED_FOR_DECLARED_SCOPE}` e `automatic_evidence_inheritance_allowed = false`. |
<!-- END: BIO-SR-FOUR-LAYER -->

---

## 8. Composição Somente Leitura com `AOS-PROVENANCE-001.schema.json` (`v0.4.0`)

<!-- BEGIN: BIO-PROVENANCE-COMPOSITION -->
Este contrato e o schema associado `docs/contracts/ARKHE-BIOMEDICAL-COU-001.schema.json` compõem exclusivamente em modo **somente leitura** (`READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS`) com **`docs/contracts/AOS-PROVENANCE-001.schema.json`**:

- **Schema `$id` imutável:** `https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json`
- **Contrato e versão canônicos:** `x-aos-contract.contract_id = "AOS-PROVENANCE-001"`, `x-aos-contract.version = "0.4.0"`
- **Versões de registro aceitas:** `aos.ucf.provenance.v0.1` e `aos.ucf.provenance.v0.4`
- **Separação ortogonal Integridade vs. Confiança (`UCF-I35` / `UCF-I36`):**
  - `integrity`: `INTACT` | `ALTERED` | `NOT_CHECKABLE`
  - `trust`: `TRUSTED_ANCHOR` | `UNTRUSTED_ANCHOR` | `NO_ANCHOR` | `NOT_APPLICABLE`
  - Regra imutável: `scope_of_assertion.integrity_implies_trust = false` (`DNP-10`)
- **Proibição de autoverificação (`UCF-I04` / `BIO-E-I03`):**
  - Regra imutável: `self_verification_allowed = false` e `independent_verifier_identity_ref != executor_identity_ref` (`DNP-08`)
- **Referências imutáveis aos contratos centrais herdadas:**
  - `auth_contract_id`: `https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json`
  - `effect_contract_id`: `https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json`
  - `recovery_contract_id`: `https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json`
<!-- END: BIO-PROVENANCE-COMPOSITION -->
