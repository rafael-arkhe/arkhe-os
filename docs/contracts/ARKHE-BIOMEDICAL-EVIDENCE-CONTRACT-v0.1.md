# Contrato Normativo de Evidência Biomédica — `ARKHE-BIOMEDICAL-EVIDENCE-CONTRACT-v0.1`

<!-- BEGIN: BIO-EPISTEMIC-STATE -->
> **ESTADO EPISTÊMICO E TRAVAS OBRIGATÓRIAS DE PRÉ-GATE (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-BIOMEDICAL-EVIDENCE-CONTRACT-v0.1`
> - **Versão:** `v0.1.0-draft` (`NORMATIVE_DRAFT`)
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Idioma:** `pt-BR`
> - **Estado Epistêmico:** `SPECIFIED_DRAFT`
> - **Política de Schemas Canônicos:** `READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS` (`docs/contracts/AOS-PROVENANCE-001.schema.json`, versão `0.4.0`, `$id`: `https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json`)
> - **Schema Associado do Registro de Contexto de Uso:** `docs/contracts/ARKHE-BIOMEDICAL-COU-001.schema.json` (`CONTEXT_OF_USE_RECORD`) — congelado em `REVISED_DRAFT_NOT_VALIDATED` até aprovação formal de `ARKHE-BIOMEDICAL-SCHEMA-SEMANTIC-RESOLUTIONS-v0.1` (`SCHEMA_GENERATION_REMAINS_BLOCKED`)
> - **Workflow de Guarda em CI:** `.github/workflows/contracts-guard.yml` (`tests/test_arkhe_biomedical_evidence_contract.py`)
> - **Auditoria Baseline de Referência:** `arkhe-os@8e2acc2` e `arkhe@be43485e` (`0/4` documentos pré-gate e `0/47` invariantes materializados antes desta entrega)
> - **Travas Obrigatórias Vigentes:**
>   - `ARCHITECTURE=NOT_FROZEN`
>   - `IMPLEMENTATION=NOT_AUTHORIZED`
>   - `FREEZE=NOT_AUTHORIZED`
>   - `CLINICAL_RELEASE=NOT_AUTHORIZED`
>   - `AUTONOMOUS_CLINICAL_DECISION=NOT_AUTHORIZED`
>   - `REAL_PATIENT_PHI=NOT_AUTHORIZED`
>   - `SELF_VERIFICATION=FORBIDDEN`
>   - `ACTION_GATE_BYPASS=FORBIDDEN`
>   - `PRODUCTION_CODE_IN_DELIVERY=FORBIDDEN`
>   - `V3_SCOPE=DIGITAL_BIOMARKERS_ONLY`
>   - `SCHEMA_GENERATION_REMAINS_BLOCKED`
>   - `FAIL_CLOSED_VERDICT=INDETERMINATE`
<!-- END: BIO-EPISTEMIC-STATE -->

---

## 1. Propósito, Princípio Estruturante e Disciplina *Fail-Closed*

Este documento estabelece o contrato normativo pré-gate **`ARKHE-BIOMEDICAL-EVIDENCE-CONTRACT-v0.1`** no repositório `rafael-arkhe/arkhe-os`. Seu objetivo é fixar, de forma verificável em CI por `.github/workflows/contracts-guard.yml`, os invariantes de evidência biomédica (`BIO-E-I01..BIO-E-I10`), sua rastreabilidade cruzada frente aos invariantes centrais biomédicos (`BIO-I01..BIO-I15`) e aos invariantes de pesquisa biomédica (`BR-I01..BR-I12`, *Biomedical Research*), a matriz epistêmica interna de maturidade **`B0–B6`**, a matriz fechada **`does_not_prove[]`** (**`DNP-01..DNP-12`**), a delimitação estrita **`V3_SCOPE`** (`V3_SCOPE=DIGITAL_BIOMARKERS_ONLY`, restringindo `DiMe_V3`/`DiMe_V3_PLUS` exclusivamente a `DIGITAL_BIOMARKERS`) e a composição somente leitura com **`AOS-PROVENANCE-001.schema.json`** (`v0.4.0`).

> **Princípio Estruturante Obrigatório:**
> **`Hipótese in silico (B0) ≠ benchmark sintético (B1) ≠ ensaio pré-clínico (B2) ≠ observação retrospectiva (B3) ≠ modo sombra prospectivo (B4) ≠ ensaio clínico pivotal (B5) ≠ vigilância pós-mercado (B6)`**
>
> **Regras Constitucionais Complementares:**
> 1. **`Integridade criptográfica (INTACT) ≠ validade científica ≠ aprovação regulatória (TRUSTED_ANCHOR)`**
> 2. **`Telemetria ou auto-relato de IA ≠ evidência clínica ≠ autoridade de intervenção`**
> 3. **Qualquer omissão, ambiguidade, extrapolação de Contexto de Uso (`CONTEXT_OF_USE_RECORD`) ou violação de trava retorna obrigatoriamente `INDETERMINATE` (*fail-closed*).**

---

## 2. Invariantes de Evidência Biomédica (`BIO-E-I01..BIO-E-I10`)

Os 10 invariantes abaixo governam diretamente a produção, classificação, verificação independente e contenção de evidência biomédica neste contrato:

<!-- BEGIN: BIO-E-INVARIANTS -->
| Invariante | Nome Canônico | Regra Normativa *Fail-Closed* |
| --- | --- | --- |
| `BIO-E-I01` | Vinculação Obrigatória ao `CONTEXT_OF_USE_RECORD` | Toda reivindicação ou artefato de evidência biomédica deve referenciar um `CONTEXT_OF_USE_RECORD` (`ARKHE-BIOMEDICAL-COU-001`) fechado, versionado e válido; ausência ou divergência de CoU resulta em `INDETERMINATE`. |
| `BIO-E-I02` | Separação Estrita da Escada `B0–B6` | `B0–B6` são níveis internos Arkhe estritamente ordenados e não fungíveis; dados sintéticos são proibidos acima de `B2` (`B3+` exige evidência empírica de participantes/clínica real) e nenhuma promoção silenciosa é permitida. |
| `BIO-E-I03` | Proibição de Autoverificação | Nenhum modelo, agente ou pipeline produtor pode validar, auditar ou aprovar sua própria saída biomédica (`independent_verifier_identity_ref != producer_identity_ref`, em paridade com `self_verification_allowed = false`). |
| `BIO-E-I04` | Proveniência Somente Leitura via `AOS-PROVENANCE-001` | Todo registro de evidência ou `CONTEXT_OF_USE_RECORD` compõe por `$ref` imutável com `AOS-PROVENANCE-001.schema.json` (`v0.4.0`), preservando a separação ortogonal `integrity` vs. `trust` (`integrity_implies_trust = false`). |
| `BIO-E-I05` | Matriz Obrigatória `does_not_prove[]` (`DNP-01..DNP-12`) | Toda saída, relatório ou `CONTEXT_OF_USE_RECORD` deve declarar a matriz `does_not_prove[]` (`DNP-01..DNP-12`) derivada de predicados explícitos; predicado ausente retorna `DNP_ASSESSMENT_INCOMPLETE` em modo *fail-closed* (`INDETERMINATE`). |
| `BIO-E-I06` | Calibração, Incerteza e Abstenção Seletiva | Evidências quantitativas devem declarar métricas de calibração (`ECE`, `Brier score`), intervalos de incerteza e limiar de abstenção seletiva; entradas fora de distribuição (OOD) acionam obrigatoriamente `ABSTAIN_INDETERMINATE`. |
| `BIO-E-I07` | Estratificação de Subgrupos e Análise de Viés | Avaliações biomédicas exigem estratificação explícita por subgrupos demográficos, clínicos e técnicos relevantes ao CoU (`BIAS_AUDIT_RECORD`); médias agregadas que ocultem degradação em subgrupos falham fechado. |
| `BIO-E-I08` | Reprodutibilidade Determinística e Imutabilidade de Dados Brutos | Protocolos, código, sementes, digests de entrada/saída (`sha256:` ou `blake3:`) e ambiente de execução devem ser imutáveis e auditáveis, sem edição destrutiva ou *cherry-picking* de resultados. |
| `BIO-E-I09` | Contenção da Delimitação `V3_SCOPE` (`DIGITAL_BIOMARKERS_ONLY`) | Os identificadores de framework `DiMe_V3` e `DiMe_V3_PLUS` (`DiMe V3` / `DiMe V3+`) são restritos exclusivamente ao domínio `DIGITAL_BIOMARKERS` (`V3_SCOPE=DIGITAL_BIOMARKERS_ONLY`), proibidos como framework primário em `DRUG_DISCOVERY` e `CLINICAL_TRIALS`; `B4–B6` permanecem bloqueados sob travas pré-gate. |
| `BIO-E-I10` | Barreira `ActionGate` e Supervisão Clínica Humana | Nenhuma evidência biomédica — independentemente do nível `B0–B6` ou de `integrity = INTACT` — autoriza ação clínica autônoma sem barreira `ActionGate` independente e supervisão humana legalmente habilitada (`DNP-07`). |
<!-- END: BIO-E-INVARIANTS -->

---

## 3. Matriz Epistêmica Interna de Evidência Biomédica (`B0–B6`)

A matriz **`B0–B6`** define sete níveis epistêmicos **internos Arkhe** estritamente ordenados e não fungíveis (independentes de `V3_SCOPE`, que governa exclusivamente a aplicabilidade de `DiMe_V3`/`DiMe_V3_PLUS` em `DIGITAL_BIOMARKERS`). Dados sintéticos são estritamente proibidos acima de **`B2`** (`B3+` exige evidência real de participantes ou clínica). Sob as travas pré-gate vigentes (`ARCHITECTURE=NOT_FROZEN`, `IMPLEMENTATION=NOT_AUTHORIZED`), apenas os níveis não clínicos (`B0–B3`) são admissíveis em especificações técnicas; os níveis clínicos (`B4–B6`) permanecem estritamente **`NOT_AUTHORIZED`**:

<!-- BEGIN: BIO-EVIDENCE-MATRIX-B0-B6 -->
| Nível | Código Canônico | Natureza da Evidência | Limite Epistêmico Obrigatório | Estado Pré-Gate em `v0.1` |
| --- | --- | --- | --- | --- |
| `B0` | `IN_SILICO_HYPOTHESIS` | Hipótese computacional, simulação ou predição exploratória de IA. | Caráter estritamente hipotético; nunca comprova fenômeno biológico ou eficácia clínica (`DNP-01`). | `SPECIFIED_NON_CLINICAL_ONLY` |
| `B1` | `SYNTHETIC_OR_OPEN_BENCHMARK` | Verificação técnica sobre dados sintéticos ou benchmarks públicos abertos não identificáveis. | Demonstra reprodutibilidade algorítmica sob domínio controlado; origem sintética nunca comprova comportamento clínico real (`DNP-01`, `DNP-05`). | `SPECIFIED_NON_CLINICAL_ONLY` |
| `B2` | `PRECLINICAL_IN_VITRO` | Evidência laboratorial controlada *in vitro* / bancada pré-clínica com protocolo congelado (teto máximo para dados sintéticos). | Requer verificação independente e controle negativo; não autoriza inferência diagnóstica ou terapêutica humana (`DNP-02`, `DNP-05`). | `SPECIFIED_NON_CLINICAL_ONLY` |
| `B3` | `RETROSPECTIVE_MULTICOHORT` | Avaliação retrospectiva observacional multi-coorte devidamente desidentificada e governada (proibido dado sintético). | Avalia associação e generalização externa com estratificação de subgrupos; não estabelece causalidade nem eficácia clínica (`DNP-04`, `DNP-09`). | `SPECIFIED_NON_CLINICAL_ONLY` |
| `B4` | `PROSPECTIVE_SHADOW_MODE` | Execução prospectiva silenciosa em modo sombra sem impacto na conduta do paciente. | Exige aprovação ética independente, monitoramento independente de deriva e proibição total de atuação clínica autônoma (`DNP-07`). | `NOT_AUTHORIZED` |
| `B5` | `CLINICAL_TRIAL_PIVOTAL` | Estudo clínico prospectivo intervencional ou pivotal regulatório com desfechos pré-registrados. | Exige comitê independente, dossiê regulatório formal e revisão humana qualificada (`DNP-02`, `DNP-06`, `DNP-07`). | `NOT_AUTHORIZED` |
| `B6` | `POST_MARKET_SURVEILLANCE` | Vigilância pós-mercado, monitoramento contínuo de eventos adversos e detecção de deriva. | Exige trilha contínua de eventos adversos, revogação rápida e contenção *fail-closed* sob `AOS-RECOVERY-001` (`DNP-10`, `DNP-11`). | `NOT_AUTHORIZED` |
<!-- END: BIO-EVIDENCE-MATRIX-B0-B6 -->

---

## 4. Matriz Fechada `does_not_prove[]` (`DNP-01..DNP-12`)

A matriz **`does_not_prove[]`** (**`DNP-01..DNP-12`**, *Does Not Prove Matrix*, conforme `SR-02` / `F04`) enumera os 12 limites epistêmicos canônicos que delimitam explicitamente **o que a evidência biomédica NÃO prova**. Regras normativas obrigatórias:

- **Derivação determinística sobre predicados mínimos:** `DNP-01..DNP-12` são derivados deterministicamente sobre a tupla mínima `domain × claim_type × output_type × evidence_origin × decision_consequence`; qualquer predicado ausente retorna obrigatoriamente **`DNP_ASSESSMENT_INCOMPLETE`** (*fail-closed*).
- **Separação de listas legadas:** `DNP-01..DNP-12` são estritamente separados de listas legadas de 22 termos, que permanecem marcadas como **`MAPPING_UNRESOLVED`**.
- **Regra de não remoção por promoção de nível `B`:** a promoção isolada de nível na escada `B0–B6` **nunca** remove automaticamente `DNP-05` (origem sintética), `DNP-07` (recomendação de IA vs. autorização humana), `DNP-11` (escopo extrapolado) ou `DNP-12` (perda semântica não avaliada ou presente); a remoção exige reavaliação explícita de predicados e evidência independente.
- **Escopo cruzado de `DNP-06` sem universalização de `DiMe_V3`:** `DNP-06` aplica-se a todos os domínios (`DRUG_DISCOVERY`, `CLINICAL_TRIALS`, `DIGITAL_BIOMARKERS`) e **nunca** implica aplicabilidade universal de `DiMe_V3`/`DiMe_V3_PLUS`.

<!-- BEGIN: BIO-DNP-VOCABULARY -->
| Código | Limite Epistêmico `does_not_prove[]` (O Que a Evidência NÃO Prova) | Predicado / Gatilho Canônico | Ação Obrigatória |
| --- | --- | --- | --- |
| `DNP-01` | Não prova fenômeno biológico *in vivo* nem eficácia clínica a partir de hipótese *in silico* (`B0`) ou benchmark exploratório (`B1`). | `evidence_origin` computacional / exploratório (`BIO-E-I02`, `BIO-I01`) | `ENFORCE_DNP_IN_COU` |
| `DNP-02` | Não prova eficácia terapêutica, segurança clínica ou benefício em desfecho duro sem estudo clínico pivotal independente (`B5`). | `claim_type` terapêutico / eficácia clínica sem `B5` (`BIO-E-I02`, `BIO-I03`) | `ENFORCE_DNP_IN_COU` |
| `DNP-03` | Não prova validade diagnóstica clínica nem qualificação diagnóstica de biomarcador digital para o CoU alvo. | Reivindicação diagnóstica em `DIGITAL_BIOMARKERS` (`BIO-E-I01`, `BR-I03`) | `ENFORCE_DNP_IN_COU` |
| `DNP-04` | Não prova causalidade biológica nem efeito intervencional a partir de correlação observacional retrospectiva (`B3`). | `evidence_origin` observacional retrospectivo (`BIO-E-I02`, `BIO-I04`) | `ENFORCE_DNP_IN_COU` |
| `DNP-05` | Não prova comportamento biológico ou clínico real a partir de origem sintética (`SYNTHETIC`); promoção de nível `B` isolada nunca remove `DNP-05`. | `evidence_origin = SYNTHETIC` (`BIO-E-I02`, `BR-I02`) | `ENFORCE_DNP_IN_COU` |
| `DNP-06` | Não prova aprovação/qualificação regulatória, validade científica a partir de integridade criptográfica (`INTACT`), nem aplicabilidade universal de `DiMe_V3`/`DiMe_V3_PLUS` (aplica-se a todos os domínios sem universalizar `DiMe V3`). | Todos os domínios (`BIO-E-I04`, `BIO-I06`, `BR-I09`) | `ENFORCE_DNP_IN_COU` |
| `DNP-07` | Não prova autorização clínica humana nem autoriza decisão ou atuação clínica autônoma (recomendação de IA ≠ autorização humana); promoção de nível `B` isolada nunca remove `DNP-07`. | `output_type` recomendação / suporte decisório (`BIO-E-I10`, `BR-I04`) | `ENFORCE_DNP_IN_COU` |
| `DNP-08` | Não prova verificação científica independente nem ausência de viés do produtor (`self_verification_allowed = false`, `verifier != producer`). | Ausência de verificação independente (`BIO-E-I03`, `BR-I05`) | `ENFORCE_DNP_IN_COU` |
| `DNP-09` | Não prova equidade em subgrupos, ausência de disparidade demográfica/técnica ou poder estatístico adequado (`NOT_ASSESSED` ≠ ausência de disparidade; `NO_DISPARITY_DETECTED_WITHIN_POWER` ≠ equivalência universal). | Auditoria de viés / subgrupos (`BIO-E-I07`, `BR-I08`) | `ENFORCE_DNP_IN_COU` |
| `DNP-10` | Não prova calibração fora de distribuição (OOD), imunidade a deriva de dados/conceito ou estabilidade pós-mudança sem monitoramento contínuo. | Avaliação OOD / deriva (`BIO-E-I06`, `BIO-I13`) | `ENFORCE_DNP_IN_COU` |
| `DNP-11` | Não prova generalização ou equivalência para escopo extrapolado (população, modalidade, ambiente, versão de CoU ou mudança de dispositivo sem `BRIDGING_TEST_RECORD`); promoção de nível `B` isolada nunca remove `DNP-11`. | Escopo extrapolado / migração de CoU (`BIO-E-I01`, `BR-I07`) | `ENFORCE_DNP_IN_COU` |
| `DNP-12` | Não prova preservação semântica em transformações de dados (ex.: `FHIR_TO_OMOP`) quando `semantic_loss_status` for `NOT_ASSESSED` ou `ASSESSED_PRESENT`; `NOT_ASSESSED` impõe obrigatoriamente `DNP-12` e promoção de nível `B` isolada nunca o remove. | `semantic_loss_status` em `{NOT_ASSESSED, ASSESSED_PRESENT}` (`SR-03`, `BR-I06`) | `ENFORCE_DNP_IN_COU` |
<!-- END: BIO-DNP-VOCABULARY -->

---

## 5. Rastreabilidade Cruzada: Invariantes Biomédicos Centrais (`BIO-I01..BIO-I15`) e Invariantes de Pesquisa Biomédica (`BR-I01..BR-I12`)

### 5.1 Invariantes Biomédicos Centrais (`BIO-I01..BIO-I15`)

<!-- BEGIN: BIO-CORE-INVARIANTS -->
| Invariante | Escopo Arquitetural Biomédico | Vínculo neste Contrato |
| --- | --- | --- |
| `BIO-I01` | Separação epistêmica entre geração computacional e evidência empírica biomédica. | `BIO-E-I02`, `B0–B6`, `DNP-01`, `DNP-05` |
| `BIO-I02` | Delimitação explícita e vinculante do Contexto de Uso (`CONTEXT_OF_USE_RECORD`). | `BIO-E-I01`, `ARKHE-BIOMEDICAL-COU-001`, `DNP-11` |
| `BIO-I03` | Proibição de alegação clínica ou terapêutica sem validação prospectiva/pivotal independente. | `BIO-E-I02`, `B4–B5`, `DNP-02`, `DNP-03` |
| `BIO-I04` | Distinção rigorosa entre associação observacional e inferência causal validada. | `BIO-E-I02`, `B3`, `DNP-04` |
| `BIO-I05` | Independência estrita entre produtor e verificador (proibição de autoverificação). | `BIO-E-I03`, `DNP-08`, `AOS-PROVENANCE-001` |
| `BIO-I06` | Ortogonalidade entre integridade criptográfica e confiança científica/regulatória. | `BIO-E-I04`, `DNP-06`, `AOS-PROVENANCE-001` |
| `BIO-I07` | Rastreabilidade ponta a ponta de dados, transformações, protocolos, versões e ambientes de execução. | `BIO-E-I08`, `DNP-12`, `AOS-PROVENANCE-001` |
| `BIO-I08` | Calibração probabilística, quantificação de incerteza e abstenção *fail-closed* em OOD. | `BIO-E-I06`, `DNP-10` |
| `BIO-I09` | Equidade clínica e auditoria obrigatória por subgrupos sem mascaramento por média global. | `BIO-E-I07`, `DNP-09`, `BR-I08` |
| `BIO-I10` | Separação entre telemetria/observabilidade e autoridade de decisão ou atuação. | `BIO-E-I10`, `DNP-07`, `BR-I04` |
| `BIO-I11` | Barreira obrigatória `ActionGate` antes de qualquer efeito externo ou clínico. | `BIO-E-I10`, `DNP-07` |
| `BIO-I12` | Transparência sobre estado regulatório e proibição de reivindicação prematura de certificação. | `DNP-06`, `BR-I09` |
| `BIO-I13` | Monitoramento contínuo de deriva de dados/conceito e gatilho de contenção pós-mercado. | `B6`, `DNP-10`, `AOS-RECOVERY-001` |
| `BIO-I14` | Consumo somente leitura dos contratos centrais `AOS-AUTH/EFFECT/RECOVERY/PROVENANCE-001`. | `BIO-E-I04`, `READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS` |
| `BIO-I15` | Manutenção inviolável das travas pré-gate (`ARCHITECTURE=NOT_FROZEN`, `IMPLEMENTATION=NOT_AUTHORIZED`, `SCHEMA_GENERATION_REMAINS_BLOCKED`). | `BIO-E-I09`, `V3_SCOPE`, `BR-I12` |
<!-- END: BIO-CORE-INVARIANTS -->

### 5.2 Invariantes de Pesquisa Biomédica (`BR-I01..BR-I12` — *Biomedical Research*)

Os identificadores **`BR-I01..BR-I12`** correspondem estritamente aos **Invariantes de Pesquisa Biomédica (*Biomedical Research Invariants*)** alinhados a `SR-I01..SR-I07` e `SR-01..SR-05` — **nunca** a normas regulatórias jurisdicionais específicas de um único país:

<!-- BEGIN: BIO-BR-INVARIANTS -->
| Invariante | Domínio de Pesquisa Biomédica (*Biomedical Research*) | Aplicação *Fail-Closed* |
| --- | --- | --- |
| `BR-I01` | Pré-registro explícito de questão científica e `CONTEXT_OF_USE_RECORD` imutável. | Toda pesquisa ou avaliação biomédica vincula-se a `cou_id`, `cou_version` e `cou_digest` fechados (`BIO-E-I01`, `SR-I04`). |
| `BR-I02` | Isolamento epistêmico de dados sintéticos na escada `B0–B6`. | Dados sintéticos são estritamente proibidos acima de `B2`; `B3+` exige evidência empírica de participantes reais e `DNP-05` permanece ativo para origem sintética. |
| `BR-I03` | Isolamento de domínios e escopo exclusivo de `DiMe_V3`/`DiMe_V3_PLUS` (`V3_SCOPE=DIGITAL_BIOMARKERS_ONLY`). | Restringe `DiMe_V3` e `DiMe_V3_PLUS` exclusivamente a `DIGITAL_BIOMARKERS`, proibindo uso como framework primário em `DRUG_DISCOVERY` e `CLINICAL_TRIALS` (`SR-I01`). |
| `BR-I04` | Separação entre declaração de supervisão humana, execução e autoridade clínica (`SR-04`). | Distingue `human_oversight` (declaração), `execution_status` (`NOT_EXECUTED \| EXECUTED \| NOT_APPLICABLE`) e `clinical_authority_status`; proíbe atuação autônoma (`DNP-07`). |
| `BR-I05` | Independência de verificação científica e proibição de autoverificação. | Exige `self_verification_allowed = false`, `verifier != producer` (`DNP-08`) e proíbe revisores de IA ou auto-revisão em `INDEPENDENT_SCIENTIFIC_REVIEW`. |
| `BR-I06` | Rastreabilidade de transformações de dados e perda semântica (`SR-03`). | Exige metadados explícitos de transformação (ex.: `FHIR_TO_OMOP`) e `semantic_loss_status` em `{ASSESSED_NONE, ASSESSED_PRESENT, NOT_ASSESSED}`; `NOT_ASSESSED` impõe `DNP-12`. |
| `BR-I07` | Zero herança automática de evidência entre versões, migrações de CoU e testes de ponte (`SR-05`). | Migrações exigem `COU_MIGRATION_RECORD` e mudanças de dispositivo/algoritmo exigem `BRIDGING_TEST_RECORD`; `NOT_EQUIVALENT` ou `INSUFFICIENT_EVIDENCE` bloqueia herança ao destino sem apagar o CoU de origem (`DNP-11`). |
| `BR-I08` | Auditoria estruturada de viés e cobertura de subgrupos (`BIAS_AUDIT_RECORD`). | Separa cobertura (`ADEQUATE \| INSUFFICIENT_EVIDENCE \| NOT_ASSESSED`), disparidade (`DISPARITY_FOUND \| NO_DISPARITY_DETECTED_WITHIN_POWER \| INSUFFICIENT_EVIDENCE \| NOT_ASSESSED`) e mitigação (`UNMITIGATED_DISPARITY`), sem mascarar subgrupos (`DNP-09`). |
| `BR-I09` | Imutabilidade criptográfica vs. verificação real de digest e validade científica. | Separa `DIGEST_FORMAT_VALID`, `DIGEST_MATCH`, `DIGEST_MISMATCH` e `DIGEST_NOT_VERIFIED`; integridade criptográfica (`INTACT`) nunca implica validade científica ou qualificação regulatória (`DNP-06`). |
| `BR-I10` | Separação de política e avaliação de evidência (`SR-01`). | Mantém distintos `required_evidence_level`, `achieved_evidence_level`, `evidence_policy_ref` e `evidence_assessment_ref`; consequências decisórias não listadas retornam `POLICY_UNDEFINED`. |
| `BR-I11` | Derivação determinística da matriz `does_not_prove[]` (`SR-02` / `F04`). | Deriva `DNP-01..DNP-12` sobre `domain × claim_type × output_type × evidence_origin × decision_consequence`; predicado ausente retorna `DNP_ASSESSMENT_INCOMPLETE` e promoção de nível `B` isolada não remove `DNP-05`/`DNP-07`/`DNP-11`/`DNP-12`. |
| `BR-I12` | Enforcement honesto em 4 camadas e preservação de travas pré-gate (`SR-I07`). | Separa validação em 4 camadas (JSON Schema Draft 2020-12, Policy Resolver, Semantic Validator, Evidence/Integrity Verifier) e preserva `ARCHITECTURE=NOT_FROZEN`, `IMPLEMENTATION=NOT_AUTHORIZED` e `SCHEMA_GENERATION_REMAINS_BLOCKED`. |
<!-- END: BIO-BR-INVARIANTS -->

---

## 6. Delimitação de Escopo (`V3_SCOPE=DIGITAL_BIOMARKERS_ONLY`)

<!-- BEGIN: BIO-V3-SCOPE -->
A delimitação **`V3_SCOPE`** fixa estritamente o escopo de aplicabilidade do framework **DiMe V3 / DiMe V3+** (enums legíveis por máquina **`DiMe_V3`** e **`DiMe_V3_PLUS`**) no ecossistema biomédico Arkhe:

- **Identificador de Escopo:** `V3_SCOPE=DIGITAL_BIOMARKERS_ONLY`
- **Enums Canônicos de Framework:** `DiMe_V3` e `DiMe_V3_PLUS` (uso exclusivo destes identificadores exatos)
- **Aviso de Não Afiliação:** o uso dos nomes `DiMe V3`, `DiMe V3+`, `DiMe_V3` e `DiMe_V3_PLUS` tem caráter estritamente referencial e **não implica afiliação, patrocínio ou endosso pela Digital Medicine Society**.
- **Travas de Fase Pré-Gate Vigentes:** `ARCHITECTURE=NOT_FROZEN`, `IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED`, `PRODUCTION_CODE_IN_DELIVERY=FORBIDDEN`, `SCHEMA_GENERATION_REMAINS_BLOCKED`
- **Permitido sob `V3_SCOPE` (`IN_SCOPE`):**
  1. Aplicação de `DiMe_V3` e `DiMe_V3_PLUS` **exclusivamente** ao domínio `DIGITAL_BIOMARKERS` dentro do escopo do framework (verificação, validação analítica e validação clínica de tecnologias digitais de saúde / DHTs).
  2. Especificação normativa documental `docs/contracts/ARKHE-BIOMEDICAL-EVIDENCE-CONTRACT-v0.1.md` (`BIO-I01..I15`, `BIO-E-I01..I10`, `BR-I01..I12`, matriz interna `B0–B6`, matriz `does_not_prove[]` `DNP-01..DNP-12` e `V3_SCOPE=DIGITAL_BIOMARKERS_ONLY`).
  3. Manutenção do schema `docs/contracts/ARKHE-BIOMEDICAL-COU-001.schema.json` (`CONTEXT_OF_USE_RECORD`) congelado em estado `REVISED_DRAFT_NOT_VALIDATED` até aprovação formal de `ARKHE-BIOMEDICAL-SCHEMA-SEMANTIC-RESOLUTIONS-v0.1` (com composição `$ref` somente leitura para `docs/contracts/AOS-PROVENANCE-001.schema.json`).
  4. Suíte consumidora *fail-closed* em `tests/test_arkhe_biomedical_evidence_contract.py` executada por `.github/workflows/contracts-guard.yml` sob `pytest==9.2.0` e `jsonschema==4.23.0`.
- **Estritamente Proibido (`OUT_OF_SCOPE`):**
  1. Aplicar `DiMe_V3` ou `DiMe_V3_PLUS` como framework primário em `DRUG_DISCOVERY` ou `CLINICAL_TRIALS`, ou redefinir `V3_SCOPE` como escopo pré-gate genérico dos níveis internos `B0–B3`.
  2. Inferir que `DNP-06` (aplicável a todos os domínios) implique aplicabilidade universal de `DiMe_V3`/`DiMe_V3_PLUS`.
  3. Qualquer código de produção (Rust, Python, C, TypeScript, Solidity ou pipelines clínicos executáveis) ou regeneração/mutação não autorizada de `ARKHE-BIOMEDICAL-COU-001.schema.json` enquanto vigorar `SCHEMA_GENERATION_REMAINS_BLOCKED`.
  4. Implantação clínica, integração hospitalar, processamento de dados reais de pacientes (`REAL_PATIENT_PHI=NOT_AUTHORIZED`) ou execução em níveis `B4–B6`.
  5. Diagnóstico autônomo, prescrição terapêutica ou bypass da barreira `ActionGate`.
  6. Mutação de `docs/contracts/AOS-PROVENANCE-001.schema.json` ou de qualquer outro contrato central `AOS-*`.
  7. Congelamento arquitetural (`ARCHITECTURE=FROZEN`) ou autorização de implementação (`IMPLEMENTATION=AUTHORIZED`).
<!-- END: BIO-V3-SCOPE -->

---

## 7. Composição Somente Leitura com `AOS-PROVENANCE-001.schema.json` (`v0.4.0`)

<!-- BEGIN: BIO-PROVENANCE-COMPOSITION -->
Este contrato e o schema associado `docs/contracts/ARKHE-BIOMEDICAL-COU-001.schema.json` compõem exclusivamente em modo **somente leitura** (`READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS`) com **`docs/contracts/AOS-PROVENANCE-001.schema.json`**:

- **Schema `$id` imutável:** `https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json`
- **Contrato e versão canônicos:** `x-aos-contract.contract_id = "AOS-PROVENANCE-001"`, `x-aos-contract.version = "0.4.0"`
- **Versões de registro aceitas:** `aos.ucf.provenance.v0.1` e `aos.ucf.provenance.v0.4`
- **Separação ortogonal Integridade vs. Confiança (`UCF-I35` / `UCF-I36`):**
  - `integrity`: `INTACT` | `ALTERED` | `NOT_CHECKABLE`
  - `trust`: `TRUSTED_ANCHOR` | `UNTRUSTED_ANCHOR` | `NO_ANCHOR` | `NOT_APPLICABLE`
  - Regra imutável: `scope_of_assertion.integrity_implies_trust = false` (`DNP-06`)
- **Proibição de autoverificação (`UCF-I04` / `BIO-E-I03`):**
  - Regra imutável: `self_verification_allowed = false` e `independent_verifier_identity_ref != executor_identity_ref` (`DNP-08`)
- **Referências imutáveis aos contratos centrais herdadas:**
  - `auth_contract_id`: `https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json`
  - `effect_contract_id`: `https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json`
  - `recovery_contract_id`: `https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json`
<!-- END: BIO-PROVENANCE-COMPOSITION -->

---

## 8. Estado Congelado do `CONTEXT_OF_USE_RECORD` e Preparação da Migração em 4 Camadas (`SR-01..SR-05`, `F07`)

O registro estruturado **`CONTEXT_OF_USE_RECORD`** em `docs/contracts/ARKHE-BIOMEDICAL-COU-001.schema.json` permanece **congelado em estado `REVISED_DRAFT_NOT_VALIDATED`** sob a trava **`SCHEMA_GENERATION_REMAINS_BLOCKED`** até a aprovação formal de **`ARKHE-BIOMEDICAL-SCHEMA-SEMANTIC-RESOLUTIONS-v0.1`**.

- **Guarda Atual em CI (`S1/S2`, sem mutação do schema congelado):**
  - **Camada `S1` (Validação Estrutural Draft 2020-12):** validação do metaschema via `Draft202012Validator.check_schema`, fechamento recursivo (`additionalProperties: false` e `unevaluatedProperties: false`), resolução offline do `$ref` para `AOS-PROVENANCE-001.schema.json` e `AOS-AUTH-001.schema.json` via `referencing.Registry` e validação RFC 3339 estrita de timestamps UTC (`FormatChecker`).
  - **Camada `S2` (Validação Semântica e Epistêmica *Fail-Closed*):** aplicação das regras de travas pré-gate, cobertura base `DNP-01..DNP-12`, bloqueio de dados sintéticos em `B3+`, validação calendárica gregoriana real de `created_at` e proibição de autoverificação ou ação clínica autônoma.
- **Migração Alvo Pós-Aprovação de `ARKHE-BIOMEDICAL-SCHEMA-SEMANTIC-RESOLUTIONS-v0.1` (`SR-01..SR-05`, `F07` — PR subsequente):**
  1. **Camada 1 — JSON Schema Draft 2020-12:** estrutura, tipos, formatos, enums (`DiMe_V3`/`DiMe_V3_PLUS` substituindo `V3`/`V3+`), `additionalProperties: false` e `if/then/else` locais.
  2. **Camada 2 — Policy Resolver:** derivação determinística de `required_evidence_level` (`SR-01`, `POLICY_UNDEFINED` para consequências não listadas) e do conjunto obrigatório `does_not_prove[]` (`SR-02` / `F04`).
  3. **Camada 3 — Semantic Validator:** validade calendárica real (`EX-I03`), compatibilidade domínio-objeto, consistência risco/supervisão (`SR-04`), regras de perda semântica em transformações (`SR-03`) e regras de migração/bridging/viés (`SR-05`, `F07`).
  4. **Camada 4 — Evidence / Integrity Verifier:** estados distintos de `cou_digest` (`DIGEST_FORMAT_VALID`, `DIGEST_MATCH`, `DIGEST_MISMATCH`, `DIGEST_NOT_VERIFIED`), assinaturas Ed25519 e verificação externa de `evidence_assessment_ref`, `oversight_evidence_ref` e `clinical_authority_ref`.
