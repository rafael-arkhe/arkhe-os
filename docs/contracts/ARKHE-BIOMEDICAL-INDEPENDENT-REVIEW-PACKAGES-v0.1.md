# ARKHE-BIOMEDICAL-INDEPENDENT-REVIEW-PACKAGES-v0.1 — Pacotes A/B de Revisão Científica Independente (Biomarcadores Digitais)

- **document_id:** `ARKHE-BIOMEDICAL-INDEPENDENT-REVIEW-PACKAGES-v0.1`
- **architecture_ref:** `ARKHE-DIGITAL-BIOMARKERS-ARCHITECTURE-v0.1`
- **schema_ref:** `docs/contracts/ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001.schema.json`
- **repositorio_hospedeiro:** `rafael-arkhe/arkhe-os`
- **teste_consumidor:** `tests/test_arkhe_biomedical_digital_biomarkers_contract.py`
- **idioma:** `pt-BR`
- **status_epistemico:** `SPECIFIED_DRAFT`

<!-- BEGIN: ARKHE-BIOMEDICAL-EPISTEMIC-STATE -->
> **ESTADO NORMATIVO OBRIGATÓRIO (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-BIOMEDICAL-INDEPENDENT-REVIEW-PACKAGES-v0.1`
> - **Escopo v3:** `V3_SCOPE=DIGITAL_BIOMARKERS_ONLY`
> - **Dados de Participantes Reais:** `REAL_PARTICIPANT_DATA=NOT_ACQUIRED`
> - **Revisão Científica Independente:** `INDEPENDENT_SCIENTIFIC_REVIEW=PENDING_SUBMISSION`
> - **Autorização de Implementação:** `IMPLEMENTATION=NOT_AUTHORIZED`
> - **Qualificação Clínica:** `CLINICAL_QUALIFICATION_CLAIM=NOT_ESTABLISHED`
> - **Congelamento Normativo:** `FREEZE=NOT_AUTHORIZED`
<!-- END: ARKHE-BIOMEDICAL-EPISTEMIC-STATE -->

---

## 1. Bloco Normativo Legível por Máquina (Travas Epistêmicas)

```text
DOCUMENT_ID=ARKHE-BIOMEDICAL-INDEPENDENT-REVIEW-PACKAGES-v0.1
ARCHITECTURE_REF=ARKHE-DIGITAL-BIOMARKERS-ARCHITECTURE-v0.1
SCHEMA_REF=ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001
C14N_PROFILE=AOS-JSON-C14N-1
STATUS=SPECIFIED_DRAFT
V3_SCOPE=DIGITAL_BIOMARKERS_ONLY
REAL_PARTICIPANT_DATA=NOT_ACQUIRED
INDEPENDENT_SCIENTIFIC_REVIEW=PENDING_SUBMISSION
AI_REVIEWER_PROHIBITED=TRUE
AUTHOR_SELF_REVIEW_PROHIBITED=TRUE
IMPLEMENTATION=NOT_AUTHORIZED
CLINICAL_QUALIFICATION_CLAIM=NOT_ESTABLISHED
FREEZE=NOT_AUTHORIZED
```

---

## 2. Separação dos 4 Objetos e Matriz de Invariantes (`DB-I01..DB-I12`)

### 2.1 Separação Estrita dos 4 Objetos (`DB-I01`)

A arquitetura `ARKHE-DIGITAL-BIOMARKERS-ARCHITECTURE-v0.1` proíbe o colapso entre níveis epistêmicos distintos:

1. **`SENSOR_OBSERVATION` (*Sensor observation*)**: série temporal bruta ou amostras verificadas adquiridas por tecnologia digital de saúde (DHT), registradas em `DHT_ACQUISITION_RECORD` com 12 grupos de metadados.
2. **`DIGITAL_MEASURE` (*Digital measure*)**: característica ou métrica derivada de observações de sensor após pré-processamento versionado e controle de qualidade (`quality_flag: FAIL` excluído da análise primária).
3. **`CANDIDATE_DIGITAL_BIOMARKER` (*Candidate digital biomarker*)**: medida digital associada a uma hipótese biológica ou fisiológica testável, sujeita a testes de ponte (`BRIDGING_TEST_RECORD`) e auditoria de viés (`BIAS_AUDIT_RECORD`).
4. **`QUALIFIED_BIOMARKER_FOR_COU` (*Qualified biomarker for a COU*)**: biomarcador formalmente qualificado para um *Context of Use* (COU) delimitado por autoridade regulatória e revisão científica independente — **estritamente bloqueado** enquanto `REAL_PARTICIPANT_DATA=NOT_ACQUIRED` ou `INDEPENDENT_SCIENTIFIC_REVIEW=PENDING_SUBMISSION`.

### 2.2 Invariantes Normativos (`DB-I01..DB-I12`)

| Invariante | Regra Normativa *Fail-Closed* |
| --- | --- |
| `DB-I01` | Separação estrita dos 4 objetos (*Sensor observation* → *Digital measure* → *Candidate digital biomarker* → *Qualified biomarker for a COU*). |
| `DB-I02` | `DHT_ACQUISITION_RECORD` exige os 12 grupos fechados de metadados de aquisição sem omissões. |
| `DB-I03` | `wear_time_ratio != received_data_ratio` (métricas semanticamente distintas, codificadas sem float em `AOS-JSON-C14N-1`). |
| `DB-I04` | `quality_flag: FAIL` é excluído obrigatoriamente da análise primária (`primary_analysis_eligible: false`, `excluded_from_primary_analysis: true`). |
| `DB-I05` | Proibição absoluta de ponto flutuante (`float`/`number`) em todos os registros canônicos (`AOS-JSON-C14N-1`). |
| `DB-I06` | `BRIDGING_TEST_RECORD` é estruturado em 13 grupos conceituais fechados (`F06`), cobrindo exatamente 9 classes de mudança e 5 fases obrigatórias de comparabilidade. |
| `DB-I07` | Conclusão `NOT_EQUIVALENT` ou `INSUFFICIENT_EVIDENCE` (ou deriva acima do limite) em `BRIDGING_TEST_RECORD` bloqueia fail-closed a herança de evidência ao COU de destino (`destination_inheritance_blocked: true`) e mantém imutável o status/digest do COU de origem (`source_cou_status_preserved: true`, `source_cou_downgraded: false`). |
| `DB-I08` | `BIAS_AUDIT_RECORD` estruturado em 12 grupos conceituais (`F06`) é obrigatório em qualquer nível `B3+` (`B3`, `B4`, `B5` ou `B6`, escala `B0–B6`). |
| `DB-I09` | Subgrupos com `sample_size < minimum_subgroup_size` recebem obrigatoriamente `INSUFFICIENT_EVIDENCE` e nunca são omitidos (`omitted_subgroups_count: 0`), distinguindo explicitamente o vocabulário de 5 estados (`DISPARITY_FOUND`, `NO_DISPARITY_DETECTED_WITHIN_POWER`, `INSUFFICIENT_EVIDENCE`, `NOT_ASSESSED`, `UNMITIGATED_DISPARITY`) — ausência de significância ≠ ausência de diferença. |
| `DB-I10` | Estados `DISPARITY_FOUND` e `UNMITIGATED_DISPARITY` (`disparity_flag: true`) bloqueiam promoção automática até mitigação verificada (`promotion_blocked_until_mitigated: true`), e `DISPARITY_FOUND` exige `mitigation_actions[]` não vazio. |
| `DB-I11` | Preservação obrigatória de `V3_SCOPE=DIGITAL_BIOMARKERS_ONLY`, `REAL_PARTICIPANT_DATA=NOT_ACQUIRED` e `INDEPENDENT_SCIENTIFIC_REVIEW=PENDING_SUBMISSION`. |
| `DB-I12` | `INDEPENDENT_SCIENTIFIC_REVIEW` proíbe revisores de IA (`AI_REVIEWER_PROHIBITED`) e autores (`AUTHOR_SELF_REVIEW_PROHIBITED`). |

---

## 3. Pacote A — Revisão Científica Independente de Bridging e Comparabilidade (`PKG-A-Q01..PKG-A-Q10`)

O **Pacote A** submete à revisão humana externa independente as **10 questões obrigatórias** de *Bridging/Comparability* ancoradas em `DHT_ACQUISITION_RECORD` e `BRIDGING_TEST_RECORD`:

| ID | Eixo de Revisão | Questão Científica para Adjudicação Independente | Invariantes |
| --- | --- | --- | --- |
| `PKG-A-Q01` | Cobertura das 9 classes de mudança | As 9 classes fechadas de mudança (`SENSOR_HARDWARE_REVISION`, `FIRMWARE_UPDATE`, `OPERATING_SYSTEM_OR_SDK_UPDATE`, `SAMPLING_RATE_OR_RESOLUTION_CHANGE`, `PREPROCESSING_OR_FILTER_CHANGE`, `FEATURE_EXTRACTION_ALGORITHM_CHANGE`, `WEAR_LOCATION_OR_ATTACHMENT_CHANGE`, `CALIBRATION_OR_REFERENCE_SHIFT`, `POPULATION_OR_COU_TRANSFER`) são suficientes e mutuamente claras para evitar lacunas de revalidação no COU alvo? | `DB-I06` |
| `PKG-A-Q02` | Adequação das 5 fases de bridging | A sequência obrigatória de 5 fases (`phase_1_change_impact_assessment` até `phase_5_disposition_and_maturity_decision`) impede que uma mudança de firmware, filtro ou hardware seja promovida apenas por testes sintéticos de bancada sem sensibilidade em subgrupos? | `DB-I06`, `DB-I07` |
| `PKG-A-Q03` | Limites de deriva em inteiros (`ppm`) | Os limiares `max_allowed_drift_ppm` codificados sem ponto flutuante (`AOS-JSON-C14N-1`) preservam resolução metrológica suficiente para detectar deriva clinicamente relevante na modalidade alvo? | `DB-I05`, `DB-I07` |
| `PKG-A-Q04` | Bloqueio de herança ao COU de destino preservando o COU de origem | A trava automática que bloqueia a herança de evidência ao COU de destino (`destination_inheritance_blocked: true`, `evidence_inheritance_status: INHERITANCE_BLOCKED`) diante de `equivalence_verdict: NOT_EQUIVALENT`, `INSUFFICIENT_EVIDENCE` ou `drift_exceeds_threshold: true` — mantendo imutável o status/digest do COU de origem (`source_cou_status_preserved: true`, `source_cou_downgraded: false`) nos 13 grupos de `BRIDGING_TEST_RECORD` — é adequadamente conservadora para impedir transferências indevidas sem corromper evidência prévia do COU de origem? | `DB-I07` |
| `PKG-A-Q05` | Separação `wear_time_ratio` vs `received_data_ratio` | A separação obrigatória `wear_time_ratio != received_data_ratio` em `DHT_ACQUISITION_RECORD` previne de forma verificável a confusão entre baixa adesão de uso e perda de pacotes/telemetria durante estudos de comparabilidade? | `DB-I02`, `DB-I03` |
| `PKG-A-Q06` | Exclusão de `quality_flag: FAIL` | A exclusão fail-closed de registros `quality_flag: FAIL` da análise primária introduz viés de seleção não documentado caso a taxa de falha difira entre a versão baseline e a versão candidata? | `DB-I04`, `DB-I06` |
| `PKG-A-Q07` | Integridade dos 12 grupos de metadados | Os 12 grupos obrigatórios de metadados de `DHT_ACQUISITION_RECORD` capturam todas as covariáveis técnicas e ambientais necessárias para explicar discrepâncias entre séries baseline e candidatas? | `DB-I02` |
| `PKG-A-Q08` | Transferência de COU e separação dos 4 objetos | O protocolo de bridging impede que equivalência analítica em `DIGITAL_MEASURE` seja indevidamente extrapolada como qualificação de `QUALIFIED_BIOMARKER_FOR_COU` sob `POPULATION_OR_COU_TRANSFER`? | `DB-I01`, `DB-I06` |
| `PKG-A-Q09` | Calibração com offset (`EQUIVALENT_WITH_CALIBRATION_OFFSET`) | Sob quais critérios estatísticos e metrológicos uma conclusão `EQUIVALENT_WITH_CALIBRATION_OFFSET` pode ser aceita sem mascarar não-linearidade ou deriva dependente de amplitude? | `DB-I06`, `DB-I07` |
| `PKG-A-Q10` | Reprodutibilidade determinística da evidência | Os digests de evidência das 5 fases (`evidence_digest`) e a serialização canônica `AOS-JSON-C14N-1` permitem que um revisor externo independente reproduza integralmente a decisão de equivalência ou rebaixamento? | `DB-I05`, `DB-I12` |

---

## 4. Pacote B — Revisão Científica Independente de Auditoria de Viés em Subgrupos (`PKG-B-Q01..PKG-B-Q12`)

O **Pacote B** submete à revisão humana externa independente as **12 questões obrigatórias** de *Subgroup Bias Audit* ancoradas em `BIAS_AUDIT_RECORD`:

| ID | Eixo de Revisão | Questão Científica para Adjudicação Independente | Invariantes |
| --- | --- | --- | --- |
| `PKG-B-Q01` | Obrigatoriedade em `B3+` (`B3–B6`) e 12 grupos | A exigência de `BIAS_AUDIT_RECORD` estruturado em 12 grupos (`F06`) como pré-requisito estrutural para `B3`, `B4`, `B5` e `B6` (`bias_audit_record_ref` obrigatório e `mandatory_for_b3_plus: true`) na escala `B0–B6` é suficiente ou exige auditoria preliminar já na transição `B2 → B3`? | `DB-I08` |
| `PKG-B-Q02` | Completude dos eixos de estratificação | Os eixos fechados (`AGE_BAND`, `SEX_AT_BIRTH`, `SKIN_TONE_SCALE`, `COMORBIDITY_PROFILE`, `DEVICE_FORM_FACTOR`, `GEOGRAPHIC_SITE`, `BASELINE_SEVERITY`, `ACCESS_AND_CONNECTIVITY_STRATUM`) cobrem os principais determinantes de erro diferencial na modalidade DHT avaliada? | `DB-I08` |
| `PKG-B-Q03` | Viés óptico/físico por fototipo e morfologia | Para modalidades ópticas (ex.: PPG) ou inerciais, a estratificação por `SKIN_TONE_SCALE` e `DEVICE_FORM_FACTOR` captura adequadamente degradação de razão sinal-ruído em subgrupos historicamente sub-representados? | `DB-I02`, `DB-I08` |
| `PKG-B-Q04` | Escolha de `minimum_subgroup_size` e poder estatístico | O valor de `minimum_subgroup_size` é estatisticamente justificado para controlar erro tipo II na distinção entre `NO_DISPARITY_DETECTED_WITHIN_POWER` e `INSUFFICIENT_EVIDENCE` sem tornar excessivo o número de estratos subamostrados? | `DB-I09` |
| `PKG-B-Q05` | Regra anti-omissão e vocabulário de 5 estados | A imposição de `omitted_subgroups_count: 0`, atribuição obrigatória de `INSUFFICIENT_EVIDENCE` para `sample_size < minimum_subgroup_size` e separação explícita entre `DISPARITY_FOUND`, `NO_DISPARITY_DETECTED_WITHIN_POWER`, `INSUFFICIENT_EVIDENCE`, `NOT_ASSESSED` e `UNMITIGATED_DISPARITY` impede efetivamente a supressão silenciosa de minorias ou a confusão entre ausência de significância e ausência de diferença? | `DB-I09` |
| `PKG-B-Q06` | Métricas de disparidade sem float (`ppm`) | A codificação de `error_rate_ppm` e `disparity_delta_ppm` em inteiros seguros (`0..1000000`, `AOS-JSON-C14N-1`) e timestamps UTC de 9 dígitos fracionários (`F03`/`EX-I03`) preserva precisão suficiente para intervalos de confiança e limiares de disparidade pré-especificados? | `DB-I05`, `DB-I08` |
| `PKG-B-Q07` | Suficiência de `mitigation_actions[]` sob `DISPARITY_FOUND` / `UNMITIGATED_DISPARITY` | Quando `disparity_state: DISPARITY_FOUND` (`disparity_flag: true`), os campos obrigatórios de `MitigationAction` (`target_subgroups`, `owner_role`, `verification_criterion`, `status`) garantem planos verificáveis e distinguem corretamente mitigações em curso de `UNMITIGATED_DISPARITY`? | `DB-I10` |
| `PKG-B-Q08` | Bloqueio de promoção até mitigação verificada | A trava `promotion_blocked_until_mitigated: true` bloqueia de forma efetiva a promoção para `B3+` até que `status: VERIFIED_INDEPENDENTLY` seja atestado por revisor externo independente? | `DB-I10`, `DB-I12` |
| `PKG-B-Q09` | Viés diferencial de ausência de dados e qualidade | O protocolo avalia se `wear_time_ratio`, `received_data_ratio` e taxas de `quality_flag: FAIL` variam sistematicamente entre subgrupos, criando viés de exclusão antes mesmo do cálculo do biomarcador? | `DB-I03`, `DB-I04`, `DB-I08` |
| `PKG-B-Q10` | Disparidades interseccionais | Além de estratos marginais isolados, o plano de auditoria define critérios para detectar disparidades interseccionais (ex.: idade avançada × comorbidade × fototipo) sem mascaramento por médias agregadas? | `DB-I08`, `DB-I09` |
| `PKG-B-Q11` | Separação entre dados sintéticos e coortes reais | Enquanto vigorar `REAL_PARTICIPANT_DATA=NOT_ACQUIRED`, os resultados de auditoria em benchmarks sintéticos permanecem estritamente rotulados como verificação estrutural/metodológica, sem alegação de equidade clínica em populações reais? | `DB-I01`, `DB-I11` |
| `PKG-B-Q12` | Governança de reauditoria após bridging | Toda conclusão `EQUIVALENT_WITH_CALIBRATION_OFFSET` ou mudança de algoritmo/hardware em `BRIDGING_TEST_RECORD` dispara obrigatoriamente uma nova execução de `BIAS_AUDIT_RECORD` antes de manter status `B3+`? | `DB-I06`, `DB-I08`, `DB-I10` |

---

## 5. Critérios Normativos de `INDEPENDENT_SCIENTIFIC_REVIEW` (`DB-I11` / `DB-I12`)

Nenhuma transição de `INDEPENDENT_SCIENTIFIC_REVIEW=PENDING_SUBMISSION` para estado revisado ou aprovado é válida sem o cumprimento cumulativo e auditável dos critérios abaixo:

1. **Proibição absoluta de revisores de IA (`AI_REVIEWER_PROHIBITED`):** modelos de linguagem (LLMs), agentes autônomos, avaliadores automatizados ou qualquer sistema de inteligência artificial são **estritamente proibidos** de atuar como revisores científicos independentes, co-adjudicadores ou signatários de pareceres dos Pacotes A e B.
2. **Proibição absoluta de auto-revisão por autores (`AUTHOR_SELF_REVIEW_PROHIBITED`):** autores da especificação `ARKHE-DIGITAL-BIOMARKERS-ARCHITECTURE-v0.1`, desenvolvedores do pipeline/algoritmo, mantenedores diretos do repositório ou patrocinadores com conflito de interesse direto são **estritamente proibidos** de revisar ou aprovar seus próprios pacotes.
3. **Qualificação humana externa e independência institucional:** a revisão deve ser conduzida por especialistas humanos externos independentes (ex.: bioestatística, ciência de biomarcadores digitais/DHT, metrologia biomédica e ética/equidade em saúde) sem vínculo de subordinação com os autores.
4. **Declaração formal de conflito de interesses (COI):** cada revisor humano independente deve registrar declaração explícita de COI e escopo de competência antes da adjudicação.
5. **Reprodutibilidade sobre artefatos fechados:** o parecer independente deve referenciar os digests imutáveis de `ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001.schema.json` e dos registros canônicos em `AOS-JSON-C14N-1`, sem inferência implícita ou ausência de erro interpretada como aprovação.
6. **Preservação fail-closed das travas atuais:** até a conclusão formal de revisão humana externa independente e aquisição ética/regulatória de coorte real, permanecem inalteradas as travas `V3_SCOPE=DIGITAL_BIOMARKERS_ONLY`, `REAL_PARTICIPANT_DATA=NOT_ACQUIRED` e `INDEPENDENT_SCIENTIFIC_REVIEW=PENDING_SUBMISSION`.
