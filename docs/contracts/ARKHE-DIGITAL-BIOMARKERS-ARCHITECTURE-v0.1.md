# Arquitetura Normativa de Biomarcadores Digitais — `ARKHE-DIGITAL-BIOMARKERS-ARCHITECTURE-v0.1`

<!-- BEGIN: BIO-DB-EPISTEMIC-STATE -->
> **ESTADO EPISTÊMICO E TRAVAS OBRIGATÓRIAS DE GATE (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-DIGITAL-BIOMARKERS-ARCHITECTURE-v0.1`
> - **Versão:** `v0.1.0-draft` (`SPECIFIED_DRAFT` em paridade estrutural com `ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001.schema.json`, `ARKHE-BIOMEDICAL-EVIDENCE-CONTRACT-v0.1` e `ARKHE-BIOMEDICAL-INDEPENDENT-REVIEW-PACKAGES-v0.1`)
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Idioma:** `pt-BR`
> - **Estado Epistêmico:** `SPECIFIED_DRAFT`
> - **Gate de Geração de Schema:** `SCHEMA_GENERATION_REMAINS_BLOCKED` (`BLOCKED_PENDING_APPROVAL` — nenhuma geração ou promoção de novos schemas biomédicos está autorizada sem aprovação humana explícita dos portões pré-gate)
> - **Política de Schemas Canônicos:** `READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS` (`AOS-AUTH-001`, `AOS-EFFECT-001`, `AOS-RECOVERY-001`, `AOS-PROVENANCE-001`)
> - **Escopo de Framework:** `V3_SCOPE=DIGITAL_BIOMARKERS_ONLY` (`DiMe_V3` e `DiMe_V3_PLUS` restritos exclusivamente ao domínio `DIGITAL_BIOMARKERS`, sem implicar afiliação ou endosso pela Digital Medicine Society)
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
>   - `REAL_PARTICIPANT_DATA=NOT_ACQUIRED`
>   - `INDEPENDENT_SCIENTIFIC_REVIEW=PENDING_SUBMISSION`
>   - `AUTONOMOUS_CLINICAL_DECISION=NOT_AUTHORIZED`
>   - `REAL_PATIENT_PHI=NOT_AUTHORIZED`
>   - `SELF_VERIFICATION=FORBIDDEN`
>   - `ACTION_GATE_BYPASS=FORBIDDEN`
>   - `PRODUCTION_CODE_IN_DELIVERY=FORBIDDEN`
>   - `FAIL_CLOSED_VERDICT=INDETERMINATE`
<!-- END: BIO-DB-EPISTEMIC-STATE -->

---

## 1. Escopo Estrutural Mínimo (`SPECIFIED_DRAFT`)

Este documento materializa a especificação mínima estritamente estrutural de **`ARKHE-DIGITAL-BIOMARKERS-ARCHITECTURE-v0.1`** no repositório `rafael-arkhe/arkhe-os`, cobrindo exclusivamente:

1. o cabeçalho epistêmico *fail-closed* (`BIO-DB-EPISTEMIC-STATE`);
2. a separação estrita dos **4 objetos** de biomarcadores digitais (`BIO-DB-FOUR-OBJECTS`);
3. os **6 planos DHT** da arquitetura de aquisição, derivação, ponte, auditoria de viés, supervisão e evidência (`BIO-DB-DHT-PLANES`);
4. a tabela normativa dos **12 invariantes** `DB-I01..DB-I12` (`BIO-DB-INVARIANTS`).

> **Escopo Adiado:** a seção de travas empíricas de campo fica explicitamente adiada para revisão posterior, preservando `ARCHITECTURE=NOT_FROZEN`, `REAL_PARTICIPANT_DATA=NOT_ACQUIRED` e `INDEPENDENT_SCIENTIFIC_REVIEW=PENDING_SUBMISSION`.

---

## 2. Separação Estrita dos 4 Objetos (`DB-I01`)

A arquitetura proíbe o colapso entre níveis epistêmicos distintos; cada promoção exige evidência formal e vínculo explícito de Contexto de Uso (`CONTEXT_OF_USE_RECORD`):

<!-- BEGIN: BIO-DB-FOUR-OBJECTS -->
| Objeto | Designação Canônica | Fronteira Epistêmica *Fail-Closed* |
| --- | --- | --- |
| `SENSOR_OBSERVATION` | *Sensor observation* | Série temporal bruta ou amostra verificada adquirida por tecnologia digital de saúde (DHT), registrada em `DHT_ACQUISITION_RECORD` com os 12 grupos obrigatórios de metadados; não constitui medida clínica nem biomarcador. |
| `DIGITAL_MEASURE` | *Digital measure* | Métrica ou característica derivada de `SENSOR_OBSERVATION` sob pré-processamento versionado e controle de qualidade (`quality_flag=FAIL` excluído da análise primária); não implica validade biológica ou clínica. |
| `CANDIDATE_DIGITAL_BIOMARKER` | *Candidate digital biomarker* | Medida digital vinculada a hipótese fisiológica ou clínica testável em um `COU` declarado, sujeita a testes de ponte (`BRIDGING_TEST_RECORD`) e auditoria de viés em subgrupos (`BIAS_AUDIT_RECORD`, obrigatória em `B3+`). |
| `QUALIFIED_BIOMARKER_FOR_COU` | *Qualified biomarker for a COU* | Biomarcador formalmente qualificado para um *Context of Use* delimitado mediante validação clínica independente e adjudicação regulatória; estritamente bloqueado enquanto `REAL_PARTICIPANT_DATA=NOT_ACQUIRED` ou `INDEPENDENT_SCIENTIFIC_REVIEW=PENDING_SUBMISSION`. |
<!-- END: BIO-DB-FOUR-OBJECTS -->

---

## 3. Seis Planos DHT (`DB-P1..DB-P6`)

Os 6 planos abaixo delimitam as responsabilidades estruturais da pilha de Tecnologias Digitais de Saúde (DHT) no domínio `DIGITAL_BIOMARKERS` (`V3_SCOPE=DIGITAL_BIOMARKERS_ONLY`, `DiMe_V3` e `DiMe_V3_PLUS` aplicáveis exclusivamente a este domínio):

<!-- BEGIN: BIO-DB-DHT-PLANES -->
| Plano | Nome Canônico | Responsabilidade Estrutural | Artefatos / Contratos Vinculados |
| --- | --- | --- | --- |
| `DB-P1` | Plano de Aquisição Sensorial e Metadados DHT | Captura `SENSOR_OBSERVATION` com ancoragem temporal UTC em 9 dígitos fracionários (`F03` / `EX-I03`), exige os 12 grupos fechados de metadados em `DHT_ACQUISITION_RECORD` e veda ponto flutuante (`AOS-JSON-C14N-1`). | `DHT_ACQUISITION_RECORD`, `DB-I02`, `DB-I05` |
| `DB-P2` | Plano de Qualidade de Sinal, Completude e Pré-Processamento | Mantém separação estrita `wear_time_ratio != received_data_ratio`, aplica controle de qualidade determinístico e exclui *fail-closed* qualquer registro `quality_flag=FAIL` da análise primária antes da derivação de `DIGITAL_MEASURE`. | `DHT_ACQUISITION_RECORD`, `DB-I03`, `DB-I04` |
| `DB-P3` | Plano de Derivação de Medidas e Candidatos a Biomarcadores | Transforma `DIGITAL_MEASURE` em `CANDIDATE_DIGITAL_BIOMARKER` dentro do `CONTEXT_OF_USE_RECORD` declarado na escala interna `B0–B6`, proibindo promoção implícita ou uso de dados sintéticos em `B3+`. | `ARKHE-BIOMEDICAL-COU-001`, `DB-I01`, `DB-I05` |
| `DB-P4` | Plano de Ponte e Comparabilidade (*Bridging*) | Governa mudanças de hardware, firmware, SDK, taxa de amostragem, filtro, algoritmo, posicionamento, calibração ou transferência de COU em 9 classes de mudança e 5 fases (`BRIDGING_TEST_RECORD`, 13 grupos), bloqueando herança ao COU de destino sem rebaixar o COU de origem. | `BRIDGING_TEST_RECORD`, `DB-I06`, `DB-I07` |
| `DB-P5` | Plano de Auditoria de Viés e Equidade em Subgrupos | Exige `BIAS_AUDIT_RECORD` (12 grupos) em toda operação ou candidatura `B3+` (`B3–B6`), proíbe omissão de subgrupos (`omitted_subgroups_count=0`), impõe vocabulário de 5 estados de disparidade e bloqueia promoção sob `DISPARITY_FOUND` ou `UNMITIGATED_DISPARITY`. | `BIAS_AUDIT_RECORD`, `DB-I08`, `DB-I09`, `DB-I10` |
| `DB-P6` | Plano de Revisão Científica Independente, Proveniência e Contenção | Preserva travas epistêmicas (`V3_SCOPE=DIGITAL_BIOMARKERS_ONLY`, `REAL_PARTICIPANT_DATA=NOT_ACQUIRED`, `INDEPENDENT_SCIENTIFIC_REVIEW=PENDING_SUBMISSION`), proíbe revisores de IA e auto-revisão por autores e compõe em modo somente leitura com `AOS-AUTH-001`, `AOS-EFFECT-001`, `AOS-RECOVERY-001` e `AOS-PROVENANCE-001`. | `ARKHE-BIOMEDICAL-INDEPENDENT-REVIEW-PACKAGES-v0.1`, `DB-I11`, `DB-I12` |
<!-- END: BIO-DB-DHT-PLANES -->

---

## 4. Tabela de Invariantes Normativos (`DB-I01..DB-I12`)

Os 12 invariantes abaixo mantêm paridade 1:1 com `docs/contracts/ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001.schema.json`:

<!-- BEGIN: BIO-DB-INVARIANTS -->
| Invariante | Plano DHT | Regra Normativa *Fail-Closed* |
| --- | --- | --- |
| `DB-I01` | `DB-P3` | Separação estrita dos 4 objetos (*Sensor observation* → *Digital measure* → *Candidate digital biomarker* → *Qualified biomarker for a COU*); nenhum estágio pode ser colapsado ou promovido sem evidência formal. |
| `DB-I02` | `DB-P1` | `DHT_ACQUISITION_RECORD` exige os 12 grupos fechados de metadados de aquisição sem omissões. |
| `DB-I03` | `DB-P2` | Separação métrica estrita `wear_time_ratio != received_data_ratio`, ambos codificados sem ponto flutuante em conformidade com `AOS-JSON-C14N-1`. |
| `DB-I04` | `DB-P2` | Qualquer registro com `quality_flag=FAIL` é excluído *fail-closed* da análise primária (`primary_analysis_eligible=false`, `excluded_from_primary_analysis=true`). |
| `DB-I05` | `DB-P1` / `DB-P3` | Proibição absoluta de ponto flutuante (`number`/`float`) em `DHT_ACQUISITION_RECORD`, `BRIDGING_TEST_RECORD` e `BIAS_AUDIT_RECORD`; apenas inteiros seguros não negativos (`AOS-JSON-C14N-1`). |
| `DB-I06` | `DB-P4` | `BRIDGING_TEST_RECORD` é estruturado em 13 grupos conceituais fechados (`F06`), cobrindo exatamente 9 classes de mudança e 5 fases obrigatórias de comparabilidade antes de autorizar herança para o COU de destino. |
| `DB-I07` | `DB-P4` | Conclusão `NOT_EQUIVALENT` ou `INSUFFICIENT_EVIDENCE` (ou deriva acima do limite permitido) em `BRIDGING_TEST_RECORD` bloqueia *fail-closed* a herança ao COU de destino (`destination_inheritance_blocked=true`) e mantém imutável o status/digest do COU de origem (`source_cou_status_preserved=true`, `source_cou_downgraded=false`). |
| `DB-I08` | `DB-P5` | `BIAS_AUDIT_RECORD` estruturado em 12 grupos conceituais (`F06`) é obrigatório para qualquer candidatura ou operação em maturidade `B3+` (`B3`, `B4`, `B5` ou `B6`). |
| `DB-I09` | `DB-P5` | Subgrupos com `sample_size` abaixo de `minimum_subgroup_size` recebem obrigatoriamente `INSUFFICIENT_EVIDENCE` e nunca podem ser omitidos (`omitted_subgroups_count=0`), distinguindo explicitamente `NO_DISPARITY_DETECTED_WITHIN_POWER` de `INSUFFICIENT_EVIDENCE` e `NOT_ASSESSED`. |
| `DB-I10` | `DB-P5` | Estados `DISPARITY_FOUND` e `UNMITIGATED_DISPARITY` (`disparity_flag=true`) em `BIAS_AUDIT_RECORD` bloqueiam promoção automática (`promotion_blocked_until_mitigated=true`) e `DISPARITY_FOUND` exige `mitigation_actions[]` não vazio (`minItems=1`). |
| `DB-I11` | `DB-P6` | Preservação obrigatória das travas `V3_SCOPE=DIGITAL_BIOMARKERS_ONLY`, `REAL_PARTICIPANT_DATA=NOT_ACQUIRED` e `INDEPENDENT_SCIENTIFIC_REVIEW=PENDING_SUBMISSION`. |
| `DB-I12` | `DB-P6` | `INDEPENDENT_SCIENTIFIC_REVIEW` proíbe estritamente revisores de IA (`AI_REVIEWER_PROHIBITED`) e autores do sistema/protocolo (`AUTHOR_SELF_REVIEW_PROHIBITED`), exigindo adjudicação humana independente sobre os Pacotes A e B. |
<!-- END: BIO-DB-INVARIANTS -->
