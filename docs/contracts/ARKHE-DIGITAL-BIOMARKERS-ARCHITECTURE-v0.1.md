# Arquitetura Normativa de Biomarcadores Digitais — `ARKHE-DIGITAL-BIOMARKERS-ARCHITECTURE-v0.1`

<!-- BEGIN: BIO-DB-EPISTEMIC-STATE -->
> **ESTADO EPISTÊMICO E TRAVAS OBRIGATÓRIAS DE GATE (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-DIGITAL-BIOMARKERS-ARCHITECTURE-v0.1`
> - **Versão:** `v0.1.0-draft` (`SPECIFIED_DRAFT` em paridade executável com `docs/contracts/ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001.schema.json`, `ARKHE-BIOMEDICAL-EVIDENCE-CONTRACT-v0.1`, `ARKHE-BIOMEDICAL-SCHEMA-SEMANTIC-RESOLUTIONS-v0.1` — `F03` e `F06` — e `ARKHE-BIOMEDICAL-INDEPENDENT-REVIEW-PACKAGES-v0.1`)
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Idioma:** `pt-BR`
> - **Estado Epistêmico:** `SPECIFIED_DRAFT`
> - **Gate de Geração de Schema:** `SCHEMA_GENERATION_REMAINS_BLOCKED` (`BLOCKED_PENDING_APPROVAL` — nenhuma geração ou promoção de novos schemas biomédicos está autorizada sem aprovação humana explícita dos portões pré-gate)
> - **Política de Schemas Canônicos:** `READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS` (`AOS-AUTH-001`, `AOS-EFFECT-001`, `AOS-RECOVERY-001`, `AOS-PROVENANCE-001`)
> - **Escopo de Framework:** `V3_SCOPE=DIGITAL_BIOMARKERS_ONLY` (`DiMe_V3` e `DiMe_V3_PLUS` restritos exclusivamente ao domínio `DIGITAL_BIOMARKERS`, sem implicar afiliação ou endosso pela Digital Medicine Society)
> - **Perfil de Canonicalização:** `AOS-JSON-C14N-1` (`NON_NEGATIVE_SAFE_INTEGER_ONLY`, sem ponto flutuante; timestamps UTC com 9 dígitos fracionários `YYYY-MM-DDTHH:mm:ss.fffffffffZ` sob validação calendárica gregoriana real `EX-I03`)
> - **Workflow de Guarda em CI:** `.github/workflows/contracts-guard.yml` (`tests/test_arkhe_biomedical_evidence_contract.py` e `tests/test_arkhe_biomedical_digital_biomarkers_contract.py`)
> - **Travas Obrigatórias Vigentes:**
>   - `V3_SCOPE=DIGITAL_BIOMARKERS_ONLY`
>   - `ARCHITECTURE=NOT_FROZEN`
>   - `IMPLEMENTATION=NOT_AUTHORIZED`
>   - `DEPLOYMENT=NOT_AUTHORIZED`
>   - `FREEZE=NOT_AUTHORIZED`
>   - `CLINICAL_RELEASE=NOT_AUTHORIZED`
>   - `CLINICAL_VALIDATION=NOT_ESTABLISHED`
>   - `REGULATORY_QUALIFICATION=NOT_ESTABLISHED`
>   - `CLINICAL_QUALIFICATION_CLAIM=NOT_ESTABLISHED`
>   - `REAL_PARTICIPANT_DATA=NOT_ACQUIRED`
>   - `INDEPENDENT_SCIENTIFIC_REVIEW=PENDING_SUBMISSION`
>   - `AI_REVIEWER_PROHIBITED=TRUE`
>   - `AUTHOR_SELF_REVIEW_PROHIBITED=TRUE`
>   - `AUTONOMOUS_CLINICAL_DECISION=NOT_AUTHORIZED`
>   - `REAL_PATIENT_PHI=NOT_AUTHORIZED`
>   - `SELF_VERIFICATION=FORBIDDEN`
>   - `ACTION_GATE_BYPASS=FORBIDDEN`
>   - `PRODUCTION_CODE_IN_DELIVERY=FORBIDDEN`
>   - `FAIL_CLOSED_VERDICT=INDETERMINATE`
<!-- END: BIO-DB-EPISTEMIC-STATE -->

---

## 1. Propósito, Escopo e Paridade Executável

Este documento materializa o **4º e último documento normativo pré-gate** da pilha biomédica em `rafael-arkhe/arkhe-os` (`ARKHE-DIGITAL-BIOMARKERS-ARCHITECTURE-v0.1`), sob estado estrito **`SPECIFIED_DRAFT`** e em paridade executável com `docs/contracts/ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001.schema.json` (`$id: https://arkhe.computer/schemas/biomedical/v1/ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001.schema.json`).

Ele especifica:

- a separação epistêmica estrita dos **4 objetos** (`SENSOR_OBSERVATION` → `DIGITAL_MEASURE` → `CANDIDATE_DIGITAL_BIOMARKER` → `QUALIFIED_BIOMARKER_FOR_COU`);
- os **6 planos arquiteturais DHT (`DB-P1..DB-P6`)** com aplicação exclusiva de `DiMe_V3` e `DiMe_V3_PLUS` ao domínio `DIGITAL_BIOMARKERS` (`V3_SCOPE=DIGITAL_BIOMARKERS_ONLY`, sem implicar afiliação ou endosso pela *Digital Medicine Society*);
- os **12 grupos fechados de metadados** do `DHT_ACQUISITION_RECORD`, impondo `wear_time_ratio != received_data_ratio` e exclusão *fail-closed* de `quality_flag=FAIL` da análise primária;
- os **13 grupos conceituais** do `BRIDGING_TEST_RECORD` (9 classes de mudança, 5 fases, correlação ≠ concordância e bloqueio de herança ao COU de destino sem rebaixar o COU de origem);
- os **12 grupos conceituais** do `BIAS_AUDIT_RECORD` (obrigatório em `B3–B6`, tripé `eligible_count >= observed_count >= analyzed_count`, proibição absoluta de `EQUITABLE`, vocabulário de 5 estados e estratificação etária incluindo `70+`);
- os **12 invariantes normativos *fail-closed* (`DB-I01..DB-I12`)** e as **travas de campo** para pilotos AR/VR com classificação EPHPP fraca, protótipos wearables/edge e ensaios de bancada sem lavagem.

---

## 2. Separação Estrita dos 4 Objetos Epistêmicos (`DB-I01`)

Nenhum estágio pode ser colapsado, renomeado ou promovido sem evidência formal independente. Enquanto vigorar `REAL_PARTICIPANT_DATA=NOT_ACQUIRED` ou `INDEPENDENT_SCIENTIFIC_REVIEW=PENDING_SUBMISSION`, o estágio `QUALIFIED_BIOMARKER_FOR_COU` permanece estritamente bloqueado (*fail-closed*).

<!-- BEGIN: BIO-DB-FOUR-OBJECTS -->
| Objeto | Estágio Canônico | Escopo Técnico e Metrológico | Teto Pré-Gate (`B0–B6`) | Regra *Fail-Closed* |
| --- | --- | --- | --- | --- |
| `SENSOR_OBSERVATION` | *Sensor observation* | Série temporal bruta ou amostras verificadas adquiridas por tecnologia digital de saúde (DHT), registradas em `DHT_ACQUISITION_RECORD` com 12 grupos fechados de metadados. | `B0–B2` | Exige `wear_time_ratio != received_data_ratio`, codificação sem float (`AOS-JSON-C14N-1`) e timestamps UTC 9 dígitos (`F03`/`EX-I03`). |
| `DIGITAL_MEASURE` | *Digital measure* | Característica ou métrica derivada de observações de sensor após pré-processamento versionado, filtragem auditável e controle de qualidade. | `B1–B2` | Qualquer registro com `quality_flag=FAIL` é excluído da análise primária (`primary_analysis_eligible=false`, `excluded_from_primary_analysis=true`). |
| `CANDIDATE_DIGITAL_BIOMARKER` | *Candidate digital biomarker* | Medida digital associada a uma hipótese biológica ou fisiológica testável em um COU delimitado, sujeita a `BRIDGING_TEST_RECORD` e `BIAS_AUDIT_RECORD`. | `B2–B3` (`B3` exige `BIAS_AUDIT_RECORD` e dados reais) | Proibido promover sobre dados sintéticos acima de `B2` ou sem auditoria de viés em subgrupos (`DB-I08`). |
| `QUALIFIED_BIOMARKER_FOR_COU` | *Qualified biomarker for a COU* | Biomarcador digital formalmente qualificado para um *Context of Use* específico mediante validação clínica prospectiva e revisão científica/regulatória independente. | `B4–B6` (`NOT_AUTHORIZED`) | Estritamente bloqueado enquanto `REAL_PARTICIPANT_DATA=NOT_ACQUIRED`, `CLINICAL_VALIDATION=NOT_ESTABLISHED` ou `REGULATORY_QUALIFICATION=NOT_ESTABLISHED`. |
<!-- END: BIO-DB-FOUR-OBJECTS -->

---

## 3. Arquitetura em 6 Planos DHT (`DB-P1..DB-P6`)

Os 6 planos DHT especializam o domínio `B03` (`DIGITAL_BIOMARKERS`) da arquitetura `ARKHE-BIOMEDICAL-AI-ARCHITECTURE-v0.1`, preservando composição somente leitura com os contratos centrais `AOS-*` (`READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS`):

<!-- BEGIN: BIO-DB-DHT-PLANES -->
| Plano | Nome Canônico | Responsabilidade Normativa | Registros / Contratos Vinculados |
| --- | --- | --- | --- |
| `DB-P1` | Plano de Hardware de Sensor, Firmware e Aquisição Bruta | Captura amostras verificadas (`SENSOR_OBSERVATION`), ancora relógio UTC (`F03`/`EX-I03`), fixa digests de calibração/firmware e isola coortes sintéticas sob `REAL_PARTICIPANT_DATA=NOT_ACQUIRED`. | `DHT_ACQUISITION_RECORD`, `AOS-PROVENANCE-001` |
| `DB-P2` | Plano de Qualidade de Sinal, Completude e Pré-Processamento | Separa explicitamente `wear_time_ratio != received_data_ratio`, aplica exclusão determinística de `quality_flag=FAIL`, fixa digest do pipeline de filtragem e proíbe imputação silenciosa. | `DHT_ACQUISITION_RECORD`, `AOS-JSON-C14N-1` |
| `DB-P3` | Plano de Extração de Medidas Digitais e Candidatos a Biomarcador | Transforma séries verificadas em `DIGITAL_MEASURE` e `CANDIDATE_DIGITAL_BIOMARKER` sob codificação inteira sem ponto flutuante (`NON_NEGATIVE_SAFE_INTEGER_ONLY`), vedando colapso de estágios (`DB-I01`). | `ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001`, `ARKHE-BIOMEDICAL-COU-001` |
| `DB-P4` | Plano de Verificação Analítica, *Bridging* e Comparabilidade (`DiMe_V3` / `DiMe_V3_PLUS`) | Governa mudanças técnicas e de COU via `BRIDGING_TEST_RECORD` (13 grupos, 9 classes de mudança, 5 fases), exigindo concordância real (correlação ≠ concordância) e bloqueando herança ao destino sem rebaixar a origem. | `BRIDGING_TEST_RECORD`, `ARKHE-BIOMEDICAL-INDEPENDENT-REVIEW-PACKAGES-v0.1` (Pacote A) |
| `DB-P5` | Plano de Auditoria de Viés em Subgrupos e Governança de Equidade | Exige `BIAS_AUDIT_RECORD` (12 grupos) para qualquer nível `B3+`, impõe `eligible_count >= observed_count >= analyzed_count`, bloqueia o veredito `EQUITABLE`, estratifica faixas etárias incluindo `70+` e impede omissão de minorias. | `BIAS_AUDIT_RECORD`, `ARKHE-BIOMEDICAL-INDEPENDENT-REVIEW-PACKAGES-v0.1` (Pacote B) |
| `DB-P6` | Plano de Proveniência, COU, Supervisão Humana (`HITL`) e Vigilância Pós-Mercado | Vincula recibos imutáveis (`AOS-PROVENANCE-001`), media qualquer efeito externo via `ActionGate` (`AOS-AUTH-001`, `AOS-EFFECT-001`), exige adjudicação humana independente (`AI_REVIEWER_PROHIBITED=TRUE`) e aciona recuperação governada (`AOS-RECOVERY-001`). | `AOS-AUTH-001`, `AOS-EFFECT-001`, `AOS-RECOVERY-001`, `AOS-PROVENANCE-001` |
<!-- END: BIO-DB-DHT-PLANES -->

---

## 4. Os 12 Grupos Fechados de `DHT_ACQUISITION_RECORD` (`DB-I02..DB-I05`)

Todo `DHT_ACQUISITION_RECORD` exige integralmente os 12 grupos abaixo (`additionalProperties: false`, `unevaluatedProperties: false`), codificados sem ponto flutuante (`AOS-JSON-C14N-1`). Em `signal_quality_and_completeness`, **`wear_time_ratio != received_data_ratio`** é invariante obrigatório (`wear_time_and_received_data_distinct=true`), e qualquer registro com **`quality_flag=FAIL`** é excluído *fail-closed* da análise primária (`primary_analysis_eligible=false`, `excluded_from_primary_analysis=true`).

<!-- BEGIN: BIO-DB-DHT-ACQUISITION-GROUPS -->
| Grupo | Identificador Canônico no Schema | Campos-Chave e Regra *Fail-Closed* |
| --- | --- | --- |
| `sensor_hardware` | `metadata_groups.sensor_hardware` | `device_model`, `hardware_revision`, `sensor_modality`, `manufacturer_id`, `calibration_certificate_digest`. |
| `firmware_and_software` | `metadata_groups.firmware_and_software` | `firmware_version`, `sdk_version`, `os_version`, `acquisition_app_version`, `software_build_digest`. |
| `sampling_and_timing` | `metadata_groups.sampling_and_timing` | `nominal_sampling_rate_millihertz`, `observed_sampling_rate_millihertz`, `clock_sync_protocol`, `max_clock_drift_milliseconds`, `utc_anchored=true`. |
| `wear_and_placement` | `metadata_groups.wear_and_placement` | `anatomical_site`, `attachment_method`, `orientation_frame`, `wear_compliance_mode`. |
| `signal_quality_and_completeness` | `metadata_groups.signal_quality_and_completeness` | Separação obrigatória `wear_time_ratio != received_data_ratio` (`ratio_ppm` inteiro), `artifact_rate_ppm`, `quality_flag` (`PASS`/`DEGRADED`/`FAIL`); `quality_flag=FAIL` impõe `primary_analysis_eligible=false` e `excluded_from_primary_analysis=true`. |
| `preprocessing_and_filtering` | `metadata_groups.preprocessing_and_filtering` | `pipeline_id`, `pipeline_version`, `filter_spec_digest`, `resampling_policy`, `missing_data_imputation_policy` (`NONE_FAIL_CLOSED` padrão). |
| `environment_and_context` | `metadata_groups.environment_and_context` | `acquisition_setting`, `activity_context`, `ambient_interference_flags`, `battery_state_class`. |
| `participant_cohort_scope` | `metadata_groups.participant_cohort_scope` | `cohort_id`, `synthetic_or_reference_only=true`, `real_participant_data_status=NOT_ACQUIRED`, `deidentification_profile`. |
| `protocol_and_cou` | `metadata_groups.protocol_and_cou` | `protocol_id`, `protocol_version`, `context_of_use_id`, `declared_object_stage` (alinhado a `DB-I01`). |
| `calibration_and_reference` | `metadata_groups.calibration_and_reference` | `reference_standard_id`, `calibration_status`, `last_calibration_utc` (`F03`/`EX-I03`), `reference_comparator_type`. |
| `data_integrity_and_provenance` | `metadata_groups.data_integrity_and_provenance` | `raw_payload_digest`, `provenance_ref`, `capture_started_at_utc`, `capture_ended_at_utc`. |
| `governance_and_consent_boundary` | `metadata_groups.governance_and_consent_boundary` | `v3_scope=DIGITAL_BIOMARKERS_ONLY`, `independent_scientific_review_status=PENDING_SUBMISSION`, `consent_scope_verified`, `regulatory_boundary_acknowledged`. |
<!-- END: BIO-DB-DHT-ACQUISITION-GROUPS -->

---

## 5. Os 13 Grupos Conceituais de `BRIDGING_TEST_RECORD` (`DB-I06..DB-I07`, `F06`)

Toda mudança técnica ou transferência de COU exige um `BRIDGING_TEST_RECORD` completo em 13 grupos conceituais fechados, cobrindo exatamente **9 classes de mudança** (`SENSOR_HARDWARE_REVISION`, `FIRMWARE_UPDATE`, `OPERATING_SYSTEM_OR_SDK_UPDATE`, `SAMPLING_RATE_OR_RESOLUTION_CHANGE`, `PREPROCESSING_OR_FILTER_CHANGE`, `FEATURE_EXTRACTION_ALGORITHM_CHANGE`, `WEAR_LOCATION_OR_ATTACHMENT_CHANGE`, `CALIBRATION_OR_REFERENCE_SHIFT`, `POPULATION_OR_COU_TRANSFER`) e **5 fases obrigatórias** (`phase_1_change_impact_assessment`, `phase_2_bench_and_signal_verification`, `phase_3_analytical_comparability`, `phase_4_clinical_and_subgroup_sensitivity`, `phase_5_disposition_and_maturity_decision`).

Regras semânticas invioláveis:

- **Correlação ≠ Concordância:** `correlation_only=true` jamais autoriza `equivalence_verdict=EQUIVALENT` ou `EQUIVALENT_WITH_CALIBRATION_OFFSET`; equivalência exige `agreement_metric_present=true` e `correlation_only=false`.
- **Bloqueio de Herança no Destino sem Rebaixar a Origem:** diante de `NOT_EQUIVALENT`, `INSUFFICIENT_EVIDENCE`, falha de protocolo ou deriva acima de `max_allowed_drift_ppm`, o COU de destino permanece obrigatoriamente em **`destination_cou_status=NOT_ESTABLISHED`** com **`destination_inheritance_blocked=true`**, enquanto o COU de origem permanece imutável (**`source_cou_status_preserved=true`**, **`source_cou_digest_immutable=true`**, **`source_cou_downgraded=false`**).

<!-- BEGIN: BIO-DB-BRIDGING-GROUPS -->
| Grupo | Identificador Canônico no Schema | Papel Normativo *Fail-Closed* |
| --- | --- | --- |
| `record_identity` | `bridging_groups.record_identity` | `bridging_test_id`, `c14n_profile=AOS-JSON-C14N-1`, `recorded_at_utc` (`F03`/`EX-I03`). |
| `source_cou_ref` | `bridging_groups.source_cou_ref` | Vincula `cou_id`, `cou_version`, `cou_digest` e `source_maturity_level` com `source_cou_status_preserved=true` e `source_cou_digest_immutable=true`. |
| `destination_cou_ref` | `bridging_groups.destination_cou_ref` | Vincula COU de destino e `evidence_inheritance_status` (bloqueado em `NOT_EQUIVALENT` ou `INSUFFICIENT_EVIDENCE`). |
| `profile_transition` | `bridging_groups.profile_transition` | Declara `from_profile_ref`, `to_profile_ref`, `baseline_acquisition_ref` e `candidate_acquisition_ref`. |
| `change_details` | `bridging_groups.change_details` | Classifica exatamente 1 das 9 classes de mudança (`BridgingChangeClass`) e exige evidência com digest para todas as 5 fases (`BridgingPhases5`). |
| `preregistered_protocol` | `bridging_groups.preregistered_protocol` | Exige `protocol_id`, `protocol_version`, `protocol_digest` e `preregistered_at_utc` anteriores à execução. |
| `bridging_scope` | `bridging_groups.bridging_scope` | Delimita `declared_scope_summary`, `in_scope_endpoints[]` e `out_of_scope_claims[]`. |
| `comparator_and_reference` | `bridging_groups.comparator_and_reference` | Registra `comparator_id`, `reference_standard_ref` e `reference_digest`. |
| `results_and_uncertainty` | `bridging_groups.results_and_uncertainty` | Reporta `observed_drift_ppm`, `max_allowed_drift_ppm`, `drift_exceeds_threshold`, intervalos de confiança em `ppm` e trava de concordância (`correlation_only` vs `agreement_metric_present`: correlação ≠ concordância). |
| `denominators_and_coverage` | `bridging_groups.denominators_and_coverage` | Reporta `total_evaluated_units`, `paired_observations_count` (`<= total_evaluated_units`), `coverage_ratio_ppm` e `excluded_units_count`. |
| `protocol_deviations` | `bridging_groups.protocol_deviations` | Registra explicitamente `deviations_present` e `deviation_records[]` auditáveis. |
| `bridging_conclusion` | `bridging_groups.bridging_conclusion` | Consolida `equivalence_verdict`, `protocol_outcome`, `destination_inheritance_blocked`, `destination_cou_status=NOT_ESTABLISHED` sob falha/insuficiência e `source_cou_downgraded=false`. |
| `reviewer_decision` | `bridging_groups.reviewer_decision` | Adjudicação humana externa (`independent_human_reviewer=true`, `ai_reviewer_prohibited=true`, `author_self_review_prohibited=true`), vedando transferência quando o bridging falha. |
<!-- END: BIO-DB-BRIDGING-GROUPS -->

---

## 6. Os 12 Grupos Conceituais de `BIAS_AUDIT_RECORD` (`DB-I08..DB-I10`, `F06`)

`BIAS_AUDIT_RECORD` é estruturado em **12 grupos conceituais fechados** e é **estritamente obrigatório para qualquer candidatura ou operação em `B3+` (`B3`, `B4`, `B5`, `B6`)**.

Regras semânticas invioláveis:

- **Reconciliação de Denominadores:** exige unidade de análise resolvida (`unit_of_analysis` nunca `UNKNOWN`/`UNRESOLVED`/`MIXED`) e invariante aritmético **`eligible_count >= observed_count >= analyzed_count`**.
- **Proibição Absoluta de `EQUITABLE`:** tanto no veredito global quanto em subgrupos, o rótulo universal **`EQUITABLE`** é explicitamente bloqueado (`not: {const: EQUITABLE}`). O vocabulário fechado admite apenas os 5 estados: `DISPARITY_FOUND`, `NO_DISPARITY_DETECTED_WITHIN_POWER`, `INSUFFICIENT_EVIDENCE`, `NOT_ASSESSED` e `UNMITIGATED_DISPARITY`.
- **Estratificação Etária `70+` e Anti-Omissão:** exige `omitted_subgroups_count=0`, atribuição obrigatória de `INSUFFICIENT_EVIDENCE` para `sample_size < minimum_subgroup_size` e estratificação explícita de faixas etárias idosas (**`70+`**, incluindo subestratos como `70–84` e `85+`) ao lado de fototipo (`SKIN_TONE_SCALE`), sexo ao nascer e comorbidades.

<!-- BEGIN: BIO-DB-BIAS-AUDIT-GROUPS -->
| Grupo | Identificador Canônico no Schema | Papel Normativo *Fail-Closed* |
| --- | --- | --- |
| `audit_identity` | `bias_audit_groups.audit_identity` | `bias_audit_id`, `c14n_profile=AOS-JSON-C14N-1`, `recorded_at_utc`, `target_maturity_level`, `mandatory_for_b3_plus`. |
| `audit_scope` | `bias_audit_groups.audit_scope` | Vincula `cou_id`, `cou_version`, `cou_digest` e `protocol_ref`. |
| `population_profile` | `bias_audit_groups.population_profile` | Declara população-alvo, população observada, `synthetic_or_reference_only=true` e `real_participant_data_status=NOT_ACQUIRED`. |
| `stratification_subgroups` | `bias_audit_groups.stratification_subgroups` | Impõe `minimum_subgroup_size`, `omitted_subgroups_count=0`, eixos fechados (incluindo `AGE_BAND` com estrato `70+` e `SKIN_TONE_SCALE`) e `INSUFFICIENT_EVIDENCE` para subgrupos subamostrados. |
| `denominators` | `bias_audit_groups.denominators` | Exige `unit_of_analysis` resolvida e tripé obrigatório `eligible_count >= observed_count >= analyzed_count` consistente com `total_target_units` e `total_observed_units`. |
| `coverage_assessment` | `bias_audit_groups.coverage_assessment` | Avalia `coverage_status` (`ADEQUATE`, `INSUFFICIENT_EVIDENCE`, `NOT_ASSESSED`) e `coverage_ratio_ppm` vs `minimum_required_coverage_ppm`. |
| `evaluation_metrics` | `bias_audit_groups.evaluation_metrics` | Fixa `primary_metric_id`, `disparity_threshold_ppm` e `max_observed_disparity_delta_ppm` sem ponto flutuante. |
| `uncertainty_quantification` | `bias_audit_groups.uncertainty_quantification` | Declara `confidence_level_ppm`, `statistical_power_ppm`, `ci_lower_ppm <= ci_upper_ppm`. |
| `performance_summary` | `bias_audit_groups.performance_summary` | Registra `overall_error_rate_ppm`, `best_subgroup_error_rate_ppm <= worst_subgroup_error_rate_ppm`. |
| `acquisition_quality_summary` | `bias_audit_groups.acquisition_quality_summary` | Vincula `linked_dht_acquisition_refs[]`, `differential_quality_fail_rate_ppm` e `differential_wear_time_delta_ppm`. |
| `disparity_determination` | `bias_audit_groups.disparity_determination` | Usa exclusivamente os 5 estados fechados (`DISPARITY_FOUND`, `NO_DISPARITY_DETECTED_WITHIN_POWER`, `INSUFFICIENT_EVIDENCE`, `NOT_ASSESSED`, `UNMITIGATED_DISPARITY`), bloqueia `EQUITABLE`, impõe `absence_of_significance_not_equivalence=true` e `universal_equivalence_claimed=false`. |
| `mitigation_governance` | `bias_audit_groups.mitigation_governance` | Impõe `promotion_blocked_until_mitigated=true` em `DISPARITY_FOUND`, `UNMITIGATED_DISPARITY`, `INSUFFICIENT_EVIDENCE` e `NOT_ASSESSED`; exige `mitigation_actions[]` não vazio em `DISPARITY_FOUND` e `independent_review_required=true`. |
<!-- END: BIO-DB-BIAS-AUDIT-GROUPS -->

---

## 7. Doze Invariantes Normativos de Biomarcadores Digitais (`DB-I01..DB-I12`)

<!-- BEGIN: BIO-DB-INVARIANTS -->
| Invariante | Plano Primário | Regra Normativa *Fail-Closed* |
| --- | --- | --- |
| `DB-I01` | `DB-P3` | Separação estrita dos 4 objetos: `SENSOR_OBSERVATION` → `DIGITAL_MEASURE` → `CANDIDATE_DIGITAL_BIOMARKER` → `QUALIFIED_BIOMARKER_FOR_COU`; nenhum estágio pode ser colapsado ou promovido sem evidência formal. |
| `DB-I02` | `DB-P1` | `DHT_ACQUISITION_RECORD` exige os 12 grupos fechados de metadados de aquisição sem omissões. |
| `DB-I03` | `DB-P2` | Separação métrica estrita `wear_time_ratio != received_data_ratio`, ambos codificados sem floats em conformidade com `AOS-JSON-C14N-1`. |
| `DB-I04` | `DB-P2` | Qualquer registro com `quality_flag=FAIL` é excluído *fail-closed* da análise primária (`primary_analysis_eligible=false`, `excluded_from_primary_analysis=true`). |
| `DB-I05` | `DB-P2` / `DB-P3` | Proibição absoluta de ponto flutuante (`number`/`float`) em `DHT_ACQUISITION_RECORD`, `BRIDGING_TEST_RECORD` e `BIAS_AUDIT_RECORD`; apenas inteiros seguros não-negativos (`AOS-JSON-C14N-1`). |
| `DB-I06` | `DB-P4` | `BRIDGING_TEST_RECORD` é estruturado em 13 grupos conceituais fechados (`F06`), cobrindo exatamente 9 classes de mudança e 5 fases obrigatórias de comparabilidade antes de autorizar herança para o COU de destino. |
| `DB-I07` | `DB-P4` | Conclusão `NOT_EQUIVALENT` ou `INSUFFICIENT_EVIDENCE` (ou deriva acima do limite permitido) em `BRIDGING_TEST_RECORD` bloqueia *fail-closed* a herança ao COU de destino (`destination_inheritance_blocked=true`, `destination_cou_status=NOT_ESTABLISHED`) e mantém imutável o status/digest do COU de origem (`source_cou_status_preserved=true`, `source_cou_downgraded=false`). |
| `DB-I08` | `DB-P5` | `BIAS_AUDIT_RECORD` estruturado em 12 grupos conceituais (`F06`) é obrigatório para qualquer candidatura ou operação em maturidade `B3+` (`B3`, `B4`, `B5` ou `B6`). |
| `DB-I09` | `DB-P5` | Subgrupos com `sample_size` abaixo de `minimum_subgroup_size` recebem obrigatoriamente `INSUFFICIENT_EVIDENCE` e nunca podem ser omitidos (`omitted_subgroups_count=0`), distinguindo explicitamente `NO_DISPARITY_DETECTED_WITHIN_POWER` de `INSUFFICIENT_EVIDENCE` e `NOT_ASSESSED` e proibindo `EQUITABLE`. |
| `DB-I10` | `DB-P5` | Estados `DISPARITY_FOUND` e `UNMITIGATED_DISPARITY` (`disparity_flag=true`) em `BIAS_AUDIT_RECORD` bloqueiam promoção automática (`promotion_blocked_until_mitigated=true`) e `DISPARITY_FOUND` exige `mitigation_actions[]` não vazio (`minItems=1`). |
| `DB-I11` | `DB-P6` | Preservação obrigatória das travas `V3_SCOPE=DIGITAL_BIOMARKERS_ONLY`, `REAL_PARTICIPANT_DATA=NOT_ACQUIRED` e `INDEPENDENT_SCIENTIFIC_REVIEW=PENDING_SUBMISSION`. |
| `DB-I12` | `DB-P6` | `INDEPENDENT_SCIENTIFIC_REVIEW` proíbe estritamente revisores de IA (`AI_REVIEWER_PROHIBITED=TRUE`) e autores do sistema/protocolo (`AUTHOR_SELF_REVIEW_PROHIBITED=TRUE`), exigindo adjudicação humana independente sobre os Pacotes A e B. |
<!-- END: BIO-DB-INVARIANTS -->

---

## 8. Travas de Campo e Teto Epistêmico `B0–B2`

Independentemente de métricas preliminares em bancada ou demonstrações de viabilidade, as classes de evidência abaixo permanecem estritamente limitadas ao teto **`B0–B2`** (*fail-closed*, proibidas em `B3+` e incapazes de sustentar `QUALIFIED_BIOMARKER_FOR_COU`):

<!-- BEGIN: BIO-DB-FIELD-LOCKS -->
| Classe de Campo / Modalidade | Teto Epistêmico Obrigatório | Critério de Bloqueio *Fail-Closed* |
| --- | --- | --- |
| Pilotos AR/VR com classificação `EPHPP` fraca | `B0–B2` | Estudos piloto em realidade aumentada ou virtual avaliados como fracos segundo a ferramenta `EPHPP` (amostra reduzida, viés de seleção ou ausência de cegamento/controle adequado) não podem ser promovidos a evidência clínica `B3+`. |
| Protótipos wearables e dispositivos *edge* | `B0–B2` | Dispositivos vestíveis (*wearables*) e inferência *edge* sem protocolo prospectivo independente, sem `BRIDGING_TEST_RECORD` completo e sem `BIAS_AUDIT_RECORD` estratificado (incluindo fototipo e faixa etária `70+`) permanecem retidos em `B0–B2`. |
| Ensaios de biossensores de bancada sem lavagem | `B0–B2` | Ensaios *benchtop* sem etapa de lavagem (ou sem separação explícita ligado-vs-livre), sem controles de *mismatch*/não-complementaridade, sem curva de calibração (`LOD`/faixa dinâmica), ou afetados por saturação JPEG 8-bit (`255`), `n=1` entre sessões ou deriva por evaporação/fotobranqueamento ficam bloqueados em `B0–B2`. |
| Escopo exclusivo de `DiMe_V3` / `DiMe_V3_PLUS` | `V3_SCOPE=DIGITAL_BIOMARKERS_ONLY` | `DiMe_V3` e `DiMe_V3_PLUS` aplicam-se exclusivamente ao domínio `DIGITAL_BIOMARKERS` (nunca como framework primário em `DRUG_DISCOVERY` ou `CLINICAL_TRIALS`), sem implicar afiliação ou endosso pela *Digital Medicine Society*. |
<!-- END: BIO-DB-FIELD-LOCKS -->

---

## 9. Composição Somente Leitura com Contratos Centrais do Arkhe-OS

Esta arquitetura opera estritamente em modo **somente leitura** (`READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS`) sobre os contratos centrais do Arkhe-OS:

- `https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json`
- `https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json`
- `https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json`
- `https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json` (`v0.4.0`)

Conjunto completo dos **4 documentos normativos pré-gate (`100%` materializados em `SPECIFIED_DRAFT`)**:

1. `docs/contracts/ARKHE-BIOMEDICAL-AI-ARCHITECTURE-v0.1.md`
2. `docs/contracts/ARKHE-BIOMEDICAL-EVIDENCE-CONTRACT-v0.1.md`
3. `docs/contracts/ARKHE-BIOMEDICAL-THREAT-MODEL-v0.1.md`
4. `docs/contracts/ARKHE-DIGITAL-BIOMARKERS-ARCHITECTURE-v0.1.md` (este documento)
