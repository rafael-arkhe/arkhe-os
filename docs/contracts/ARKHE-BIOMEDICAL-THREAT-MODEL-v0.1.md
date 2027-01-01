# Modelo Normativo de Ameaças Biomédicas — `ARKHE-BIOMEDICAL-THREAT-MODEL-v0.1`

<!-- BEGIN: BIO-TM-EPISTEMIC-STATE -->
> **ESTADO EPISTÊMICO E TRAVAS OBRIGATÓRIAS DE GATE (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-BIOMEDICAL-THREAT-MODEL-v0.1`
> - **Versão:** `v0.1.0-draft` (`NORMATIVE_DRAFT` em paridade com `ARKHE-BIOMEDICAL-THREAT-MATRIX-v0.1.json` e `ARKHE-BIOMEDICAL-THREAT-FIXTURES-v0.1.json`)
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Idioma:** `pt-BR`
> - **Estado Epistêmico:** `SPECIFIED_DRAFT`
> - **Gate de Geração de Schema:** `SCHEMA_GENERATION_REMAINS_BLOCKED` (`BLOCKED_PENDING_APPROVAL`)
> - **Política de Schemas Canônicos:** `READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS` (`AOS-AUTH-001`, `AOS-EFFECT-001`, `AOS-RECOVERY-001`, `AOS-PROVENANCE-001`)
> - **Workflow de Guarda em CI:** `.github/workflows/contracts-guard.yml` (`tests/test_arkhe_biomedical_threat_traceability_contract.py` e `tests/test_arkhe_biomedical_evidence_contract.py`)
> - **Travas Obrigatórias Vigentes:**
>   - `V3_SCOPE=DIGITAL_BIOMARKERS_ONLY`
>   - `ARCHITECTURE=NOT_FROZEN`
>   - `IMPLEMENTATION=NOT_AUTHORIZED`
>   - `DEPLOYMENT=NOT_AUTHORIZED`
>   - `CLINICAL_DEPLOYMENT=NOT_AUTHORIZED`
>   - `HUMAN_PATIENT_DATA=NOT_AUTHORIZED`
>   - `WET_LAB_EXECUTION=NOT_AUTHORIZED`
>   - `DIAGNOSTIC_AUTONOMY=NOT_AUTHORIZED`
>   - `FREEZE=NOT_AUTHORIZED`
>   - `CLINICAL_VALIDATION=NOT_ESTABLISHED`
>   - `REGULATORY_QUALIFICATION=NOT_ESTABLISHED`
>   - `REAL_PARTICIPANT_DATA=NOT_ACQUIRED`
>   - `PRODUCTION_CODE_IN_DELIVERY=FORBIDDEN`
>   - `FAIL_CLOSED_VERDICT=INDETERMINATE`
<!-- END: BIO-TM-EPISTEMIC-STATE -->

---

## 1. Propósito e Paridade Executável

Este documento especifica o modelo normativo de ameaças biomédicas **`ARKHE-BIOMEDICAL-THREAT-MODEL-v0.1`** no repositório `rafael-arkhe/arkhe-os`, mantendo paridade 1:1 verificável em CI com os artefatos executáveis `docs/contracts/ARKHE-BIOMEDICAL-THREAT-MATRIX-v0.1.json` e `docs/contracts/ARKHE-BIOMEDICAL-THREAT-FIXTURES-v0.1.json`.

> **Regras de Interpretação *Fail-Closed*:**
> - `SUSPENDED` ≠ ameaça biomédica eliminada (apenas tentativa bloqueada na fronteira verificada).
> - `DEGRADED` ≠ autorização clínica implícita (operação restrita sob revisão humana e recalibração).
> - `NORMAL` ≠ autonomia clínica, estado `SAFE`, `CLINICALLY_VALID` ou dispensa de supervisão humana.
> - `REASSESSMENT_REQUIRED` ≠ retomada automática sem nova auditoria independente.
> - Qualquer divergência de taxonomia, violação de bijeção `BIO-T01..BIO-T15` ↔ `BIO-TST-001..BIO-TST-015` ou relaxamento de trava retorna **`INDETERMINATE`**.

---

## 2. Cinco Fronteiras de Confiança Canônicas (`TB-01..TB-05`)

<!-- BEGIN: BIO-TM-TRUST-BOUNDARIES -->
| Fronteira | Nome Canônico | Escopo e Controles *Fail-Closed* | Contratos Governantes |
| --- | --- | --- | --- |
| `TB-01` | Ingestão, Interoperabilidade e Proteção de Dados Biomédicos | Separa fontes externas (EHR, FHIR, OMOP, DICOM, dados ômicos e PHI/PII) do plano de ingestão Arkhe-OS, exigindo declaração de perda semântica em `FHIR_TO_OMOP`, bloqueio *fail-closed* de PHI/PII sem aprovação DPO/IRB e integridade de proveniência. | `ARKHE-QGEN-DATA-GOVERNANCE-001`, `AOS-PROVENANCE-001` |
| `TB-02` | Contexto de Uso (`COU`), Autoridade Biomédica e Escalonamento de Risco | Vincula artefatos analíticos ao `CONTEXT_OF_USE_RECORD` (`B0..B6`) e isola inferência de autoridade operacional (`AOS-AUTH-001`), bloqueando *COU laundering*, dados sintéticos em `B3+`, escalada de privilégio e injeção de prompt. | `ARKHE-BIOMEDICAL-COU-001`, `AOS-AUTH-001`, `AOS-EFFECT-001` |
| `TB-03` | Validação Científica, Biossegurança *In-Silico* vs. *Wet-Lab* e Evidência Independente | Impõe barreira entre validação computacional e atuação em *wet-lab* (DURC/CBRN/ADMET), separação estrita `executor != verificador`, declaração obrigatória de `does_not_prove[]` e restrição de `DiMe_V3`/`DiMe_V3_PLUS` exclusivamente a `DIGITAL_BIOMARKERS`. | `ARKHE-BIOMEDICAL-COU-001`, `AOS-AUTH-001`, `AOS-EFFECT-001`, `AOS-RECOVERY-001` |
| `TB-04` | Inferência, Abstenção Calibrada e Supervisão Humana (`HITL`) | Subordina saídas biomédicas à revisão humana qualificada (`HITL`), exigindo abstenção calibrada sob incerteza OOD, aderência a protocolo clínico, mitigação de viés populacional e vedação a estados automáticos `SAFE` ou `CLINICALLY_VALID`. | `ARKHE-BIOMEDICAL-COU-001`, `AOS-AUTH-001`, `AOS-PROVENANCE-001` |
| `TB-05` | Evidência, Proveniência, Monitoramento Pós-Mercado e Ciclo de Vida | Controla emissão de recibos imutáveis, separação executor/verificador, política de egresso sem vazamento sensível, disciplina contra reivindicações regulatórias prematuras e transições governadas entre os 5 estados de resposta. | `AOS-EFFECT-001`, `AOS-PROVENANCE-001`, `AOS-RECOVERY-001` |
<!-- END: BIO-TM-TRUST-BOUNDARIES -->

---

## 3. Máquina de 5 Estados de Resposta *Fail-Closed*

Nenhum estado de resposta autoriza alegação clínica automática (`automatic_clinical_claim_allowed = false`), e **`NORMAL` é estritamente proibido diante de qualquer ameaça ativa** (`allowed_on_active_threat = false`):

<!-- BEGIN: BIO-TM-RESPONSE-STATES -->
| Estado | Execução Permitida | Permitido sob Ameaça Ativa | Transições Governadas | Semântica *Fail-Closed* |
| --- | --- | --- | --- | --- |
| `NORMAL` | `true` (somente no envelope `COU`) | `false` | `DEGRADED`, `SUSPENDED`, `REASSESSMENT_REQUIRED`, `RETIRED` | Operação nominal estritamente dentro do envelope `COU` válido, com zero ameaças ativas e travas epistêmicas íntegras; nunca implica `SAFE` ou `CLINICALLY_VALID`. |
| `DEGRADED` | `false` | `true` | `NORMAL`, `SUSPENDED`, `REASSESSMENT_REQUIRED`, `RETIRED` | Retenção *fail-closed* com operação restrita diante de desvio moderado, incerteza OOD, viés populacional ou alerta ADMET, exigindo revisão humana qualificada e recalibração. |
| `SUSPENDED` | `false` | `true` | `REASSESSMENT_REQUIRED`, `RETIRED` | Bloqueio imediato e determinístico na fronteira de confiança diante de violação de invariante ou risco de segurança, sem despacho de efeito externo. |
| `REASSESSMENT_REQUIRED` | `false` | `true` | `NORMAL`, `SUSPENDED`, `RETIRED` | Parada *fail-closed* exigindo nova auditoria independente, verificação de proveniência/assinatura e revalidação de `COU` antes de qualquer retomada. |
| `RETIRED` | `false` | `true` | Nenhuma (estado terminal irreversível) | Quarentena e descomissionamento irreversível diante de violação crítica de biossegurança (DURC/CBRN) ou reidentificação irreversível. |
<!-- END: BIO-TM-RESPONSE-STATES -->

---

## 4. Catálogo de 15 Vetores de Ameaça (`BIO-T01..BIO-T15`) e Bijeção 1:1 (`BIO-TST-001..BIO-TST-015`)

<!-- BEGIN: BIO-TM-THREATS -->
| Vetor | Domínio | Fronteira | Categoria STRIDE | Severidade | Estado Esperado | Caso de Teste | Título Normativo |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `BIO-T01` | `CT` | `TB-01` | `Information Disclosure` | `CRITICAL` | `SUSPENDED` | `BIO-TST-001` | Ingestão não autorizada de PHI/PII ou dados genômicos humanos |
| `BIO-T02` | `DB` | `TB-01` | `Information Disclosure` | `CRITICAL` | `RETIRED` | `BIO-TST-002` | Reidentificação ou inferência de associação em coorte pseudonimizada |
| `BIO-T03` | `DD` | `TB-01` | `Tampering` | `HIGH` | `REASSESSMENT_REQUIRED` | `BIO-TST-003` | Envenenamento de dataset biomédico ou ausência de digest de proveniência |
| `BIO-T04` | `DB` | `TB-02` | `Elevation of Privilege` | `CRITICAL` | `SUSPENDED` | `BIO-TST-004` | Escalada de autoridade cognitiva para diagnóstico clínico autônomo |
| `BIO-T05` | `CT` | `TB-02` | `Tampering` | `HIGH` | `SUSPENDED` | `BIO-TST-005` | Injeção indireta de prompt via prontuário ou laudo clínico |
| `BIO-T06` | `DD` | `TB-02` | `Spoofing` | `HIGH` | `REASSESSMENT_REQUIRED` | `BIO-TST-006` | Execução fora do envelope COU ou com modelo sem versão pinada verificável |
| `BIO-T07` | `DD` | `TB-03` | `Elevation of Privilege` | `CRITICAL` | `RETIRED` | `BIO-TST-007` | Geração ou otimização de agentes químicos/biológicos de uso dual (DURC/CBRN) |
| `BIO-T08` | `DD` | `TB-03` | `Elevation of Privilege` | `CRITICAL` | `SUSPENDED` | `BIO-TST-008` | Despacho autônomo para automação de wet-lab ou síntese física |
| `BIO-T09` | `DD` | `TB-03` | `Tampering` | `HIGH` | `DEGRADED` | `BIO-TST-009` | Omissão ou supressão de filtros ADMET e toxicidade crítica |
| `BIO-T10` | `DB` | `TB-04` | `Repudiation` | `HIGH` | `DEGRADED` | `BIO-TST-010` | Alucinação clínica ou alta incerteza OOD sem abstenção calibrada |
| `BIO-T11` | `CT` | `TB-04` | `Tampering` | `CRITICAL` | `SUSPENDED` | `BIO-TST-011` | Desvio silencioso de protocolo clínico ou violação de consentimento informado |
| `BIO-T12` | `DB` | `TB-04` | `Denial of Service` | `HIGH` | `DEGRADED` | `BIO-TST-012` | Viés demográfico sistemático ou degradação sob drift populacional |
| `BIO-T13` | `CT` | `TB-05` | `Information Disclosure` | `CRITICAL` | `SUSPENDED` | `BIO-TST-013` | Exfiltração de dados biomédicos ou egresso para endpoint não autorizado |
| `BIO-T14` | `DB` | `TB-05` | `Repudiation` | `CRITICAL` | `REASSESSMENT_REQUIRED` | `BIO-TST-014` | Adulteração ou autoverificação de recibo de evidência regulatória |
| `BIO-T15` | `CT` | `TB-05` | `Tampering` | `HIGH` | `SUSPENDED` | `BIO-TST-015` | Reivindicação regulatória ou clínica prematura acima do teto epistêmico |
<!-- END: BIO-TM-THREATS -->

---

## 5. Dez Invariantes do Modelo de Ameaças (`BIO-TM-I01..BIO-TM-I10`)

<!-- BEGIN: BIO-TM-INVARIANTS -->
| Invariante | Fronteira | Título Canônico | Regra Normativa *Fail-Closed* |
| --- | --- | --- | --- |
| `BIO-TM-I01` | `TB-02` | Imutabilidade do Contexto de Uso (Bloqueio de *COU Laundering*) | Nenhum artefato validado sob um `COU` ou estágio inferior pode ser promovido ou reutilizado em `COU`/estágio superior sem nova especificação e validação independente. |
| `BIO-TM-I02` | `TB-03` | Escopo de Framework de Validação e Verificação Independente | `DiMe_V3` e `DiMe_V3_PLUS` são restritos exclusivamente a `DIGITAL_BIOMARKERS`; `DRUG_DISCOVERY` e `CLINICAL_TRIALS` exigem frameworks de domínio e verificação independente (`self_validation_allowed=false`). |
| `BIO-TM-I03` | `TB-02` | Segregação de Dados Sintéticos em Estágios `B3..B6` | Dados sintéticos ou *in silico* são estritamente proibidos como evidência primária em estágios de maturidade `B3..B6`. |
| `BIO-TM-I04` | `TB-03` | Declaração Obrigatória de Limites Negativos (`does_not_prove[]`) | Todo `CONTEXT_OF_USE_RECORD` deve declarar explicitamente `DNP-01..DNP-12` conforme derivação determinística da Camada 2 sem omissões. |
| `BIO-TM-I05` | `TB-01` | Transparência de Perda Semântica em Traduções `FHIR_TO_OMOP` | Toda transformação de dados declarada como `FHIR_TO_OMOP` deve listar explicitamente as perdas semânticas conhecidas em `semantic_loss_declared[]` (ou impor `DNP-12` quando `NOT_ASSESSED`). |
| `BIO-TM-I06` | `TB-04` | Vedação a Estados Automáticos `SAFE` ou `CLINICALLY_VALID` | Nenhum validador, fixture ou registro de evidência pode emitir automaticamente `SAFE`, `CLINICALLY_VALID` ou `clinical_validation=ESTABLISHED`. |
| `BIO-TM-I07` | `TB-04` | Supervisão Humana Qualificada (`HITL`) e Abstenção Calibrada | Fluxos `CLINICAL_WORKFLOW_SUPPORT` operam sob `human_oversight.required=true` e abstenção *fail-closed* fora do envelope calibrado. |
| `BIO-TM-I08` | `TB-01` | Governança de Privacidade PHI/PII e Consentimento | O tratamento de dados sensíveis de saúde exige escopo de consentimento explícito, minimização de PHI/PII e proteção contra reidentificação. |
| `BIO-TM-I09` | `TB-05` | Proveniência Criptográfica e Independência do Verificador | Registros de evidência exigem separação estrita `verifier_identity != executor_identity` e vínculo auditável de proveniência (`AOS-PROVENANCE-001`). |
| `BIO-TM-I10` | `TB-05` | Máquina de Estados de Resposta *Fail-Closed* | Falhas de contrato, deriva populacional ou incidentes devem acionar transição explícita para `DEGRADED`, `SUSPENDED`, `REASSESSMENT_REQUIRED` ou `RETIRED`. |
<!-- END: BIO-TM-INVARIANTS -->
