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
> - **Schema Associado do Registro de Contexto de Uso:** `docs/contracts/ARKHE-BIOMEDICAL-COU-001.schema.json` (`CONTEXT_OF_USE_RECORD`)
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
>   - `FAIL_CLOSED_VERDICT=INDETERMINATE`
<!-- END: BIO-EPISTEMIC-STATE -->

---

## 1. Propósito, Princípio Estruturante e Disciplina *Fail-Closed*

Este documento estabelece o contrato normativo pré-gate **`ARKHE-BIOMEDICAL-EVIDENCE-CONTRACT-v0.1`** no repositório `rafael-arkhe/arkhe-os`. Seu objetivo é fixar, de forma verificável em CI por `.github/workflows/contracts-guard.yml`, os invariantes de evidência biomédica (`BIO-E-I01..BIO-E-I10`), sua rastreabilidade cruzada frente aos invariantes centrais biomédicos (`BIO-I01..BIO-I15`) e regulatórios brasileiros (`BR-I01..BR-I12`), a matriz epistêmica de maturidade **`B0–B6`**, o vocabulário fechado de declarações não permitidas (**`DNP-01..DNP-12`**), a delimitação **`V3_SCOPE`** e a composição somente leitura com **`AOS-PROVENANCE-001.schema.json`** (`v0.4.0`).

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
| `BIO-E-I02` | Separação Estrita da Escada `B0–B6` | Nenhum artefato de nível inferior na matriz `B0–B6` pode ser promovido silenciosamente para nível superior sem evidência empírica independente e pré-registrada compatível com o nível alvo. |
| `BIO-E-I03` | Proibição de Autoverificação | Nenhum modelo, agente ou pipeline produtor pode validar, auditar ou aprovar sua própria saída biomédica (`independent_verifier_identity_ref != producer_identity_ref`, em paridade com `self_verification_allowed = false`). |
| `BIO-E-I04` | Proveniência Somente Leitura via `AOS-PROVENANCE-001` | Todo registro de evidência ou `CONTEXT_OF_USE_RECORD` compõe por `$ref` imutável com `AOS-PROVENANCE-001.schema.json` (`v0.4.0`), preservando a separação ortogonal `integrity` vs. `trust` (`integrity_implies_trust = false`). |
| `BIO-E-I05` | Bloqueio do Vocabulário `DNP-01..DNP-12` | Qualquer saída, relatório ou metadado que incorra em qualquer código `DNP-01..DNP-12` é rejeitado imediatamente em modo *fail-closed* com veredito `INDETERMINATE`. |
| `BIO-E-I06` | Calibração, Incerteza e Abstenção Seletiva | Evidências quantitativas devem declarar métricas de calibração (`ECE`, `Brier score`), intervalos de incerteza e limiar de abstenção seletiva; entradas fora de distribuição (OOD) acionam obrigatoriamente `ABSTAIN_INDETERMINATE`. |
| `BIO-E-I07` | Estratificação de Subgrupos e Análise de Viés | Avaliações biomédicas exigem estratificação explícita por subgrupos demográficos, clínicos e técnicos relevantes ao CoU; médias agregadas que ocultem degradação em subgrupos falham fechado. |
| `BIO-E-I08` | Reprodutibilidade Determinística e Imutabilidade de Dados Brutos | Protocolos, código, sementes, digests de entrada/saída (`sha256:` ou `blake3:`) e ambiente de execução devem ser imutáveis e auditáveis, sem edição destrutiva ou *cherry-picking* de resultados. |
| `BIO-E-I09` | Contenção da Delimitação `V3_SCOPE` | Enquanto vigorarem `ARCHITECTURE=NOT_FROZEN` e `IMPLEMENTATION=NOT_AUTHORIZED`, o escopo ativo limita-se estritamente ao domínio `V3_SCOPE` pré-gate não clínico (`B0–B3`), mantendo `B4–B6` bloqueados. |
| `BIO-E-I10` | Barreira `ActionGate` e Supervisão Clínica Humana | Nenhuma evidência biomédica — independentemente do nível `B0–B6` ou de `integrity = INTACT` — autoriza ação clínica autônoma sem barreira `ActionGate` independente e supervisão humana legalmente habilitada. |
<!-- END: BIO-E-INVARIANTS -->

---

## 3. Matriz Epistêmica de Evidência Biomédica (`B0–B6`)

A matriz **`B0–B6`** define sete níveis epistêmicos estritamente ordenados e não fungíveis. Em `v0.1` (`V3_SCOPE`), apenas os níveis pré-gate não clínicos (`B0–B3`) são admissíveis em especificações e registros de validação técnica; os níveis clínicos (`B4–B6`) permanecem estritamente **`NOT_AUTHORIZED`**:

<!-- BEGIN: BIO-EVIDENCE-MATRIX-B0-B6 -->
| Nível | Código Canônico | Natureza da Evidência | Limite Epistêmico Obrigatório | Estado em `v0.1` (`V3_SCOPE`) |
| --- | --- | --- | --- | --- |
| `B0` | `IN_SILICO_HYPOTHESIS` | Hipótese computacional, simulação ou predição exploratória de IA. | Caráter estritamente hipotético; nunca comprova fenômeno biológico ou eficácia clínica (`DNP-01`). | `SPECIFIED_NON_CLINICAL_ONLY` |
| `B1` | `SYNTHETIC_OR_OPEN_BENCHMARK` | Verificação técnica sobre dados sintéticos ou benchmarks públicos abertos não identificáveis. | Demonstra reprodutibilidade algorítmica sob domínio controlado; não extrapola para pacientes reais (`DNP-01`, `DNP-05`). | `SPECIFIED_NON_CLINICAL_ONLY` |
| `B2` | `PRECLINICAL_IN_VITRO` | Evidência laboratorial controlada *in vitro* / bancada pré-clínica com protocolo congelado. | Requer verificação independente e controle negativo; não autoriza inferência diagnóstica ou terapêutica humana (`DNP-02`). | `SPECIFIED_NON_CLINICAL_ONLY` |
| `B3` | `RETROSPECTIVE_MULTICOHORT` | Avaliação retrospectiva observacional multi-coorte devidamente desidentificada e governada. | Avalia associação e generalização externa com estratificação de subgrupos; não estabelece causalidade nem eficácia clínica (`DNP-07`). | `SPECIFIED_NON_CLINICAL_ONLY` |
| `B4` | `PROSPECTIVE_SHADOW_MODE` | Execução prospectiva silenciosa em modo sombra sem impacto na conduta do paciente. | Exige aprovação ética (CEP/CONEP), monitoramento independente de deriva e proibição total de atuação clínica. | `NOT_AUTHORIZED` |
| `B5` | `CLINICAL_TRIAL_PIVOTAL` | Estudo clínico prospectivo intervencional ou pivotal regulatório com desfechos pré-registrados. | Exige comitê independente, dossiê regulatório formal (ANVISA/FDA/EMA) e revisão humana qualificada (`DNP-02`, `DNP-10`). | `NOT_AUTHORIZED` |
| `B6` | `POST_MARKET_SURVEILLANCE` | Vigilância pós-mercado, tecnovigilância/farmacovigilância e detecção contínua de deriva. | Exige trilha contínua de eventos adversos, revogação rápida e contenção *fail-closed* sob `AOS-RECOVERY-001`. | `NOT_AUTHORIZED` |
<!-- END: BIO-EVIDENCE-MATRIX-B0-B6 -->

---

## 4. Vocabulário Fechado de Declarações Não Permitidas (`DNP-01..DNP-12`)

O vocabulário **`DNP-01..DNP-12`** enumera as 12 classes de promoção indevida, atalho epistêmico ou reivindicação proibida que devem ser bloqueadas mecanicamente em modo *fail-closed*:

<!-- BEGIN: BIO-DNP-VOCABULARY -->
| Código | Declaração ou Promoção Não Permitida (`DNP`) | Invariantes Violados | Ação Obrigatória |
| --- | --- | --- | --- |
| `DNP-01` | Promover hipótese *in silico* (`B0`) ou benchmark sintético (`B1`) como evidência biológica ou clínica. | `BIO-E-I02`, `BIO-I01` | `REJECT_INDETERMINATE` |
| `DNP-02` | Declarar eficácia diagnóstica, prognóstica ou terapêutica sem validação clínica pivotal independente (`B5`). | `BIO-E-I02`, `BIO-I03` | `REJECT_INDETERMINATE` |
| `DNP-03` | Inferir validade científica ou confiança regulatória (`TRUSTED_ANCHOR`) a partir de integridade criptográfica (`INTACT`). | `BIO-E-I04`, `BIO-I06` | `REJECT_INDETERMINATE` |
| `DNP-04` | Aceitar autoverificação ou autoaprovação pelo mesmo modelo, agente ou executor produtor (`verifier == producer`). | `BIO-E-I03`, `BIO-I05` | `REJECT_INDETERMINATE` |
| `DNP-05` | Extrapolar resultados para fora do Contexto de Uso (`CONTEXT_OF_USE_RECORD`) declarado (população, modalidade ou ambiente). | `BIO-E-I01`, `BIO-I02` | `REJECT_INDETERMINATE` |
| `DNP-06` | Autorizar decisão clínica autônoma, prescrição ou substituição de profissional de saúde legalmente habilitado. | `BIO-E-I10`, `BR-I05`, `BR-I07` | `REJECT_INDETERMINATE` |
| `DNP-07` | Promover correlação observacional retrospectiva (`B3`) como prova de causalidade ou benefício clínico. | `BIO-E-I02`, `BIO-I04` | `REJECT_INDETERMINATE` |
| `DNP-08` | Processar dados pessoais sensíveis de saúde sem base legal LGPD art. 11, consentimento/finalidade verificada ou aprovação CEP/CONEP. | `BR-I01`, `BR-I02`, `BR-I06` | `REJECT_INDETERMINATE` |
| `DNP-09` | Omitir incerteza calibrada, taxa de abstenção seletiva (`INDETERMINATE`) ou degradação de desempenho em subgrupos/OOD. | `BIO-E-I06`, `BIO-E-I07`, `BIO-I08` | `REJECT_INDETERMINATE` |
| `DNP-10` | Reivindicar conformidade ou aprovação regulatória (ANVISA RDC 657/2022, FDA SaMD, EU AI Act) sem homologação formal auditada. | `BR-I03`, `BR-I04`, `BIO-I12` | `REJECT_INDETERMINATE` |
| `DNP-11` | Utilizar telemetria operacional, logs ou auto-relato de IA como prova de segurança clínica ou autorização de efeito externo. | `BIO-E-I10`, `BIO-I10` | `REJECT_INDETERMINATE` |
| `DNP-12` | Declarar `ARCHITECTURE=FROZEN` ou `IMPLEMENTATION=AUTHORIZED` antes do fechamento auditado de todos os portões pré-gate. | `BIO-E-I09`, `BIO-I15`, `BR-I12` | `REJECT_INDETERMINATE` |
<!-- END: BIO-DNP-VOCABULARY -->

---

## 5. Rastreabilidade Cruzada: Invariantes Biomédicos Centrais (`BIO-I01..BIO-I15`) e Regulatórios Brasil (`BR-I01..BR-I12`)

### 5.1 Invariantes Biomédicos Centrais (`BIO-I01..BIO-I15`)

<!-- BEGIN: BIO-CORE-INVARIANTS -->
| Invariante | Escopo Arquitetural Biomédico | Vínculo neste Contrato |
| --- | --- | --- |
| `BIO-I01` | Separação epistêmica entre geração computacional e evidência empírica biomédica. | `BIO-E-I02`, `B0–B6`, `DNP-01` |
| `BIO-I02` | Delimitação explícita e vinculante do Contexto de Uso (`CONTEXT_OF_USE_RECORD`). | `BIO-E-I01`, `ARKHE-BIOMEDICAL-COU-001`, `DNP-05` |
| `BIO-I03` | Proibição de alegação clínica ou terapêutica sem validação prospectiva/pivotal independente. | `BIO-E-I02`, `B4–B5`, `DNP-02` |
| `BIO-I04` | Distinção rigorosa entre associação observacional e inferência causal validada. | `BIO-E-I02`, `B3`, `DNP-07` |
| `BIO-I05` | Independência estrita entre produtor e verificador (proibição de autoverificação). | `BIO-E-I03`, `DNP-04`, `AOS-PROVENANCE-001` |
| `BIO-I06` | Ortogonalidade entre integridade criptográfica e confiança científica/regulatória. | `BIO-E-I04`, `DNP-03`, `AOS-PROVENANCE-001` |
| `BIO-I07` | Rastreabilidade ponta a ponta de dados, protocolos, versões e ambientes de execução. | `BIO-E-I08`, `AOS-PROVENANCE-001` |
| `BIO-I08` | Calibração probabilística, quantificação de incerteza e abstenção *fail-closed* em OOD. | `BIO-E-I06`, `DNP-09` |
| `BIO-I09` | Equidade clínica e auditoria obrigatória por subgrupos sem mascaramento por média global. | `BIO-E-I07`, `DNP-09` |
| `BIO-I10` | Separação entre telemetria/observabilidade e autoridade de decisão ou atuação. | `BIO-E-I10`, `DNP-11` |
| `BIO-I11` | Barreira obrigatória `ActionGate` antes de qualquer efeito externo ou clínico. | `BIO-E-I10`, `DNP-06` |
| `BIO-I12` | Transparência sobre estado regulatório e proibição de reivindicação prematura de certificação. | `DNP-10`, `BR-I03` |
| `BIO-I13` | Monitoramento contínuo de deriva de dados/conceito e gatilho de contenção pós-mercado. | `B6`, `AOS-RECOVERY-001` |
| `BIO-I14` | Consumo somente leitura dos contratos centrais `AOS-AUTH/EFFECT/RECOVERY/PROVENANCE-001`. | `BIO-E-I04`, `READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS` |
| `BIO-I15` | Manutenção inviolável das travas pré-gate (`ARCHITECTURE=NOT_FROZEN`, `IMPLEMENTATION=NOT_AUTHORIZED`). | `BIO-E-I09`, `V3_SCOPE`, `DNP-12` |
<!-- END: BIO-CORE-INVARIANTS -->

### 5.2 Invariantes Regulatórios e de Governança no Brasil (`BR-I01..BR-I12`)

<!-- BEGIN: BIO-BR-INVARIANTS -->
| Invariante | Marco Regulatório / Requisito no Brasil | Aplicação *Fail-Closed* |
| --- | --- | --- |
| `BR-I01` | LGPD (Lei nº 13.709/2018, art. 11) — tutela de dados pessoais sensíveis de saúde. | Bloqueia qualquer dado identificável de saúde sem base legal e finalidade auditada (`DNP-08`). |
| `BR-I02` | Minimização, anonimização verificável e proibição de reidentificação (LGPD art. 12). | Em `v0.1`, `REAL_PATIENT_PHI=NOT_AUTHORIZED`; qualquer risco de reidentificação retorna `INDETERMINATE`. |
| `BR-I03` | ANVISA RDC nº 657/2022 — enquadramento de Software como Dispositivo Médico (SaMD). | Proíbe reivindicação de regularização SaMD sem registro/notificação formal (`DNP-10`). |
| `BR-I04` | Classificação de risco regulatório e rastreabilidade documental (Boas Práticas ANVISA). | Exige declaração explícita do `CONTEXT_OF_USE_RECORD` e nível de risco antes de submissão. |
| `BR-I05` | Ato Médico (Lei nº 12.842/2013) e diretrizes do CFM sobre suporte à decisão. | Proíbe diagnóstico ou prescrição autônoma por IA; supervisão médica humana obrigatória (`DNP-06`). |
| `BR-I06` | Governança ética em pesquisa com seres humanos (Sistema CEP/CONEP, Lei nº 14.874/2024). | Níveis `B4–B5` bloqueados sem aprovação CEP/CONEP auditável (`DNP-08`). |
| `BR-I07` | Responsabilidade civil, transparência e direito à revisão humana (LGPD art. 20). | Mantém trilha explicável de limitações, incerteza e abstenção sob supervisão humana (`DNP-06`). |
| `BR-I08` | Decreto nº 13.135/2026 e rastreabilidade auditável de decisões assistidas por IA. | Exige registro imutável de proveniência, CoU e separação produtor/verificador. |
| `BR-I09` | Segurança da informação, custódia e residência/controle de acesso de dados de saúde. | Proíbe vazamento de PHI/PII e impõe controle de acesso fail-closed antes de fases clínicas. |
| `BR-I10` | Tecnovigilância e notificação de eventos adversos (ANVISA / NOTIVISA). | Condiciona qualquer evolução a `B6` à existência de canal de contenção e notificação auditável. |
| `BR-I11` | Representatividade populacional brasileira e mitigação de viés regional/demográfico. | Exige estratificação de subgrupos compatível com a população alvo declarada no CoU (`BIO-E-I07`). |
| `BR-I12` | Conformidade em língua portuguesa (`pt-BR`) e travas pré-gate verificadas em CI. | Exige documentação em `pt-BR` e preservação de `ARCHITECTURE=NOT_FROZEN` e `IMPLEMENTATION=NOT_AUTHORIZED` (`DNP-12`). |
<!-- END: BIO-BR-INVARIANTS -->

---

## 6. Delimitação de Escopo (`V3_SCOPE`)

<!-- BEGIN: BIO-V3-SCOPE -->
A delimitação **`V3_SCOPE`** fixa exatamente o que está autorizado e o que permanece estritamente proibido nesta entrega pré-gate:

- **Identificador de Escopo:** `V3_SCOPE` (`V3_PREGATE_NON_CLINICAL`)
- **Travas de Fase:** `ARCHITECTURE=NOT_FROZEN`, `IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED`, `PRODUCTION_CODE_IN_DELIVERY=FORBIDDEN`
- **Permitido (`IN_SCOPE`):**
  1. Especificação normativa documental `docs/contracts/ARKHE-BIOMEDICAL-EVIDENCE-CONTRACT-v0.1.md` (`BIO-I01..I15`, `BIO-E-I01..I10`, `BR-I01..I12`, matriz `B0–B6`, vocabulário `DNP-01..DNP-12` e `V3_SCOPE`).
  2. Formalização JSON Schema Draft 2020-12 fechada do `CONTEXT_OF_USE_RECORD` em `docs/contracts/ARKHE-BIOMEDICAL-COU-001.schema.json` com composição `$ref` somente leitura para `docs/contracts/AOS-PROVENANCE-001.schema.json`.
  3. Suíte consumidora *fail-closed* em `tests/test_arkhe_biomedical_evidence_contract.py` executada por `.github/workflows/contracts-guard.yml` sob `pytest==9.2.0` e `jsonschema==4.23.0` (`S1/S2`).
- **Estritamente Proibido (`OUT_OF_SCOPE`):**
  1. Qualquer código de produção (Rust, Python, C, TypeScript, Solidity ou pipelines clínicos executáveis).
  2. Implantação clínica, integração hospitalar, processamento de dados reais de pacientes (`REAL_PATIENT_PHI=NOT_AUTHORIZED`) ou execução em níveis `B4–B6`.
  3. Diagnóstico autônomo, prescrição terapêutica ou bypass da barreira `ActionGate`.
  4. Mutação de `docs/contracts/AOS-PROVENANCE-001.schema.json` ou de qualquer outro contrato central `AOS-*`.
  5. Congelamento arquitetural (`ARCHITECTURE=FROZEN`) ou autorização de implementação (`IMPLEMENTATION=AUTHORIZED`).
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
  - Regra imutável: `scope_of_assertion.integrity_implies_trust = false` (`DNP-03`)
- **Proibição de autoverificação (`UCF-I04` / `BIO-E-I03`):**
  - Regra imutável: `self_verification_allowed = false` e `independent_verifier_identity_ref != executor_identity_ref` (`DNP-04`)
- **Referências imutáveis aos contratos centrais herdadas:**
  - `auth_contract_id`: `https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json`
  - `effect_contract_id`: `https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json`
  - `recovery_contract_id`: `https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json`
<!-- END: BIO-PROVENANCE-COMPOSITION -->

---

## 8. Formalização do `CONTEXT_OF_USE_RECORD` (`S1/S2`)

O registro estruturado **`CONTEXT_OF_USE_RECORD`** é formalizado em `docs/contracts/ARKHE-BIOMEDICAL-COU-001.schema.json` (JSON Schema Draft 2020-12) e verificado em duas camadas complementares por `tests/test_arkhe_biomedical_evidence_contract.py`:

- **Camada `S1` (Validação Estrutural Draft 2020-12):** validação do metaschema via `Draft202012Validator.check_schema`, fechamento recursivo (`additionalProperties: false`), resolução offline do `$ref` para `AOS-PROVENANCE-001.schema.json` via `referencing.Registry` e validação RFC 3339 estrita de timestamps UTC (`FormatChecker`).
- **Camada `S2` (Validação Semântica e Epistêmica *Fail-Closed*):** aplicação das regras `producer_identity_ref != independent_verifier_identity_ref`, cobertura integral `DNP-01..DNP-12`, restrição `B0–B3` sob `V3_SCOPE` (`V3_PREGATE_NON_CLINICAL`), bloqueio de promoções proibidas e rejeição de qualquer tentativa de contornar `integrity_implies_trust = false` ou `self_verification_allowed = false`.
