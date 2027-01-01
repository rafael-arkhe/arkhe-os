# Contrato Normativo de IA Epistêmica, Model Registry e Grafo Interdomínio — `ARKHE-QGEN-EPISTEMIC-AI-GRAPH-CONTRACT-v0.1`

> **AVISO EPISTÊMICO E TRAVAS NORMATIVAS OBRIGATÓRIAS DE FASE 0 (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-QGEN-EPISTEMIC-AI-GRAPH-CONTRACT-v0.1`
> - **Domínio do Observatório:** `ARKHE-QGEN` / `QG-4` (*IA Epistêmica, Model Registry, Calibração de Incerteza, Grafo de Conhecimento Interdomínio e Avaliação Independente*)
> - **Loop Canônico:** `5AbRU8ztsm4` — `ARKHE-QGEN — Quantum Genomics & Molecular Observatory`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Versão:** `v0.1.0 · Normative Draft`
> - **Idioma:** `pt-BR`
> - **Estado Normativo Obrigatório:** `CONTRACT_STATUS=SPECIFIED_DRAFT` (`PHASE=PHASE_0`)
> - **Referência Arquitetural:** `docs/contracts/ARKHE-QGEN-SCIENTIFIC-RESEARCH-QUESTIONS-v0.1.md` (`SRQ-v0.1`, Seção 2.3, item 5; questões `QGEN-SRQ-006`, `QGEN-SRQ-010`, `QGEN-SRQ-011`)
> - **Composição Somente Leitura (`READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS`):**
>   - `QG-3` (*Cross-Domain Knowledge Graph*): `docs/contracts/ARKHE-QGEN-MOLECULAR-SIMULATION-CONTRACT-v0.1.md`
>   - `QG-5` (`Evidence Ledger`): `docs/contracts/ARKHE-QGEN-EVIDENCE-001.schema.json` (`$id`: `https://arkhe.computer/schemas/qgen/v1/ARKHE-QGEN-EVIDENCE-001.schema.json`, `v0.1.0`)
>   - `AOS-PROVENANCE-001`: `docs/contracts/AOS-PROVENANCE-001.schema.json` (`$id`: `https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json`, `v0.4.0`)
> - **Teste Consumidor *Fail-Closed*:** `tests/test_arkhe_qgen_epistemic_ai_contract.py::test_qgen_epistemic_ai_contract_fail_closed`
> - **Travas Obrigatórias Vigentes:**
>   - `CONTRACT_STATUS=SPECIFIED_DRAFT`
>   - `OBSERVATORY_DOMAIN=QG-4`
>   - `PHASE=PHASE_0`
>   - `AI_INTEGRATION=NOT_AUTHORIZED`
>   - `IMPLEMENTATION=NOT_AUTHORIZED`
>   - `EXPERIMENTS=NOT_AUTHORIZED`
>   - `HUMAN_GENOMIC_DATA=NOT_AUTHORIZED`
>   - `FREEZE=NOT_AUTHORIZED`
>   - `TESTS=NOT_RUN`
>   - `SELF_VERIFICATION=FORBIDDEN`
>   - `UNIVERSAL_FOUNDATION_MODEL_ASSUMPTION=PROHIBITED`
>   - `ACTION_GATE_BYPASS=FORBIDDEN`
>   - `READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS`
> - **Veredito Padrão em Violação ou Ausência de Evidência:** `INDETERMINATE` (modo *fail-closed*)

---

## 1. Escopo, Princípio Estruturante e Fronteiras Epistêmicas

> **Princípio Estruturante Obrigatório:** **`Integração de infraestrutura ≠ equivalência científica`** e **`IA ≠ evidência experimental`** (`QG-I03`).

Este documento formaliza o contrato normativo **`ARKHE-QGEN-EPISTEMIC-AI-GRAPH-CONTRACT-v0.1`** para o domínio **`QG-4`** (*IA & Integração Epistêmica*), cobrindo integralmente os módulos **`AI-01..AI-08`**, o **`Model Registry`** auditável, a avaliação comparativa por tarefa sem presumir modelo fundacional universal, a geração controlada de hipóteses (`AI_HYPOTHESIS`), a estimativa de incerteza calibrada com abstenção *fail-closed* (`INDETERMINATE`), o raciocínio sobre o *Cross-Domain Knowledge Graph* tipado em composição *read-only* com **`QG-3`** e a interface de avaliação independente integrada em modo *read-only* ao **`Evidence Ledger`** (`QG-5` — `ARKHE-QGEN-EVIDENCE-001.schema.json`).

### 1.1 Travas Normativas de Fase 0 e Proibições Absolutas (`FAIL-CLOSED`)

Enquanto vigorarem `PHASE=PHASE_0`, `CONTRACT_STATUS=SPECIFIED_DRAFT`, `AI_INTEGRATION=NOT_AUTHORIZED`, `IMPLEMENTATION=NOT_AUTHORIZED`, `EXPERIMENTS=NOT_AUTHORIZED`, `HUMAN_GENOMIC_DATA=NOT_AUTHORIZED` e `FREEZE=NOT_AUTHORIZED`, permanecem estritamente proibidos:

1. **Proibição de promoção de hipótese de IA a evidência experimental (`QG-I03`):** nenhuma saída de modelo de IA (`AI_HYPOTHESIS`) pode ser reclassificada como `EXPERIMENTAL_EVIDENCE` ou `VALIDATION_REPORT` sem ensaio experimental independente e verificação externa.
2. **Proibição de salto causal no grafo (`QG-I07`):** nenhuma correlação estatística, pontuação de modelo ou caminho no *Cross-Domain Knowledge Graph* pode ser promovida a `CAUSAL_BIOLOGICAL` sem nó `EXPERIMENTAL_EVIDENCE` independente e verificado.
3. **Proibição absoluta de autoaprovação e autoverificação por IA (`QG-I08`):** nenhum modelo, agente ou pipeline produtor pode adjudicar, validar ou aprovar suas próprias saídas (`verifier_identity_ref != producer_identity_ref` e `self_validation_allowed = false`).
4. **Proibição de presunção de modelo fundacional universal (`UNIVERSAL_FOUNDATION_MODEL_ASSUMPTION=PROHIBITED`):** nenhum modelo de IA ou *DNA Foundation Model* é presumido superior em todas as tarefas; toda seleção exige avaliação específica por tarefa contra baselines clássicos fortes (`LogReg`, `XGBoost`, `CNNs`, modelos estatísticos calibrados).
5. **Barreira obrigatória `ActionGate` (`QG-I10`):** nenhuma saída de `QG-4` autoriza diagnóstico clínico, prescrição, tratamento, síntese ou intervenção externa (`clinical_claim_authorized = false`, `ACTION_GATE_BYPASS=FORBIDDEN`).
6. **Imutabilidade dos contratos consumidos (`READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS`):** `QG-4` consome exclusivamente em modo somente leitura o *Cross-Domain Knowledge Graph* de `QG-3` e os schemas canônicos `ARKHE-QGEN-EVIDENCE-001.schema.json` (`QG-5`) e `AOS-PROVENANCE-001.schema.json`.

### 1.2 Critério Global de Admissão Epistêmica `QG-4` (*Fail-Closed*)

```text
ACCEPT_QG4_OUTPUT = ModelRegistryVerified ∧ TaskSpecificBaselineCompared ∧ EpistemicSeparationQG_I03 ∧ CalibratedUncertaintyOrAbstain ∧ TypedKgChainQG_I07 ∧ IndependentVerifierQG_I08 ∧ ReadOnlyEvidenceLedgerQG5 ∧ ActionGateBarrierQG_I10 ∧ Phase0LocksIntact
```

Qualquer predicado avaliado como `FALSE` ou `INDETERMINATE` resulta obrigatoriamente em bloqueio imediato *fail-closed* com veredito **`INDETERMINATE`**.

---

## 2. Cobertura Normativa dos Módulos `AI-01..AI-08`

Todos os **8 módulos** do domínio **`QG-4`** (`AI-01` até `AI-08`) possuem regras normativas fechadas e condições de falha *fail-closed*:

<!-- BEGIN: AI-COVERAGE -->
| ID | Módulo Normativo | Escopo e Requisito Obrigatório | Invariante(s) `SRQ-v0.1` Vinculado(s) | Condição de Falha (*Fail-Closed* → `INDETERMINATE`) |
| --- | --- | --- | --- | --- |
| `AI-01` | **`Model Registry` Imutável e Auditável** | Registro versionado de todos os modelos candidatos (clássicos, estatísticos, redes neurais e fundacionais) contendo `model_id`, `model_version`, `artifact_digest_sha256`, `model_family`, `intended_task_scope`, `ood_boundary_spec`, `training_data_provenance_ref`, `classical_baseline_ref` e `audit_status`. | `QG-I01`, `QG-I05`, `QG-I08` | Modelo sem registro no `Model Registry`, digest mutável/ausente, ausência de `ood_boundary_spec` ou auto-homologação no registro. |
| `AI-02` | **Avaliação por Tarefa (Sem Modelo Fundacional Universal)** | Toda capacidade de IA é avaliada por tarefa delimitada (ex.: anotação de variante, priorização molecular, classificação supervisionada) contra baselines clássicos fortes e atualizados (`LogReg`, `XGBoost`, `CNNs`, `DNA Foundation Models` comparados entre si sob a mesma partição sem *data leakage*), proibindo presunção de modelo fundacional universal. | `QG-I01`, `QG-I04`, `QG-I05` | Presunção de superioridade universal de modelo fundacional (`assumes_universal_foundation_model == true`), ausência de baseline clássico por tarefa ou vazamento de dados (*data leakage*). |
| `AI-03` | **Gerador Controlado de Hipóteses (`AI_HYPOTHESIS`)** | Emite exclusivamente artefatos da classe fechada `AI_HYPOTHESIS` com declaração falsificável, semente determinística (`reproducibility_seed`), `requires_experimental_validation = true`, `promoted_to_experimental_evidence = false` e `clinical_claim_authorized = false`. | `QG-I03`, `QG-I05`, `QG-I10` | Qualquer tentativa de emitir ou promover saída de IA como `EXPERIMENTAL_EVIDENCE` ou `VALIDATION_REPORT`, ou omitir exigência de validação experimental. |
| `AI-04` | **Estimativa de Incerteza Calibrada e Abstenção OOD** | Exige métricas quantitativas de calibração (`ece`, `brier_score`, `abstention_rate`), intervalo de incerteza explícito (`uncertainty_interval`: `lower_bound <= upper_bound`, `0 < confidence_level < 1`) e detector de deslocamento fora da distribuição (OOD) com abstenção obrigatória **`INDETERMINATE`** quando fora do envelope calibrado. | `QG-I03`, `QG-I05`, `QG-I10` | Predição pontual sem intervalo de incerteza, `ece`/`brier_score` acima do limiar sem abstenção, ou ausência de retorno `INDETERMINATE` diante de entrada OOD. |
| `AI-05` | **Raciocínio sobre o *Cross-Domain Knowledge Graph* (`QG-3` *Read-Only*)** | Consome *read-only* a cadeia fechada de 7 nós e 6 arestas tipadas de `QG-3` (`GENOMIC_VARIANT -> GENE -> RNA -> PROTEIN -> MOLECULAR_STRUCTURE -> INTERACTION -> EXPERIMENTAL_EVIDENCE`), rastreando proveniência por aresta e proibindo arestas sem tipo ou promoção de correlação a causalidade biológica (`QG-I07`). | `QG-I01`, `QG-I03`, `QG-I07` | Aresta sem tipo (`edge_type` ausente/inválido), salto de camada não tipado ou promoção de `CORRELATIONAL`/`COMPUTATIONAL_ESTIMATE` para `CAUSAL_BIOLOGICAL` sem `EXPERIMENTAL_EVIDENCE`. |
| `AI-06` | **Interface de Avaliação Independente** | Define a fronteira estrita entre produtor (`producer_identity_ref`) e avaliador independente (`verifier_identity_ref`), exigindo `verifier_identity_ref != producer_identity_ref`, `self_validation_allowed = false` e emissão de `VALIDATION_REPORT` auditável sem conflito de identidade ou compartilhamento de chaves de aprovação. | `QG-I03`, `QG-I05`, `QG-I08` | Qualquer autoaprovação ou autoverificação (`verifier_identity_ref == producer_identity_ref`, `self_validation_allowed == true`) ou avaliador não verificado. |
| `AI-07` | **Composição *Read-Only* com `QG-5` (`Evidence Ledger`)** | Serializa referências e payloads em conformidade estrita com `docs/contracts/ARKHE-QGEN-EVIDENCE-001.schema.json` (`v0.1.0`) e `docs/contracts/AOS-PROVENANCE-001.schema.json` (`v0.4.0`) sem modificar schemas canônicos, mantendo integridade e confiança ortogonais (`integrity_implies_trust = false`). | `QG-I03`, `QG-I05`, `QG-I06`, `QG-I08` | Mutação de schema canônico, divergência de `$id`/`contract_id`, conflação `integrity_implies_trust == true` ou ingestão de dados humanos sob `HUMAN_GENOMIC_DATA=NOT_AUTHORIZED`. |
| `AI-08` | **Contenção Operacional e Barreira `ActionGate`** | Mantém `AI_INTEGRATION=NOT_AUTHORIZED`, `IMPLEMENTATION=NOT_AUTHORIZED` e `FREEZE=NOT_AUTHORIZED` na Fase 0; qualquer efeito clínico, diagnóstico, terapêutico ou físico externo é bloqueado de forma absoluta pela barreira `ActionGate` (`QG-I10`), jamais podendo ser emitido por agente de IA. | `QG-I08`, `QG-I10` | Bypass de `ActionGate`, `clinical_claim_authorized == true`, autoemissão de decisão `ActionGate` por IA ou relaxamento de travas de Fase 0. |
<!-- END: AI-COVERAGE -->

---

## 3. Composição Somente Leitura com `QG-3` e `QG-5`

<!-- BEGIN: QG4-READONLY-COMPOSITION -->
O contrato `QG-4` opera estritamente por **referência imutável somente leitura** (`READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS`) sobre os contratos irmãos e schemas canônicos abaixo:

1. **Composição *Read-Only* com `QG-3` (`docs/contracts/ARKHE-QGEN-MOLECULAR-SIMULATION-CONTRACT-v0.1.md`):**
   - Herda intacta a cadeia tipada fechada do *Cross-Domain Knowledge Graph*:
     `GENOMIC_VARIANT -> GENE -> RNA -> PROTEIN -> MOLECULAR_STRUCTURE -> INTERACTION -> EXPERIMENTAL_EVIDENCE`
   - Herda o vocabulário fechado das 6 arestas tipadas (`LOCATED_IN_OR_REGULATES_GENE`, `TRANSCRIBED_TO_RNA`, `TRANSLATED_TO_PROTEIN`, `FOLDS_INTO_STRUCTURE`, `PARTICIPATES_IN_INTERACTION`, `SUPPORTED_BY_EXPERIMENTAL_EVIDENCE`).
   - Preserva integralmente a fronteira física `fragmento ≠ cromossomo/célula/organismo` e o bloqueio de salto causal `correlação ≠ causalidade biológica` (`QG-I07`).
2. **Composição *Read-Only* com `QG-5` (`docs/contracts/ARKHE-QGEN-EVIDENCE-001.schema.json`, `v0.1.0`):**
   - `$id` imutável: `https://arkhe.computer/schemas/qgen/v1/ARKHE-QGEN-EVIDENCE-001.schema.json`
   - `contract_id`: `ARKHE-QGEN-EVIDENCE-001`, `schema_version`: `arkhe.qgen.evidence.v0.1`
   - Classes fechadas de registro (`evidence_record_types`): `AI_HYPOTHESIS`, `EXPERIMENTAL_EVIDENCE`, `VALIDATION_REPORT`
   - Invariantes de payload herdados sem relaxamento:
     - `AiHypothesisPayload`: `requires_experimental_validation = true`, `promoted_to_experimental_evidence = false`, `clinical_claim_authorized = false`, `uncertainty_interval` obrigatório.
     - `ValidationReportPayload`: `self_validation_allowed = false`, `calibration_metrics` (`ece`, `brier_score`, `abstention_rate`) obrigatório, `clinical_claim_authorized = false`.
3. **Composição *Read-Only* com `AOS-PROVENANCE-001` (`docs/contracts/AOS-PROVENANCE-001.schema.json`, `v0.4.0`):**
   - `$id` imutável: `https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json`
   - Separação ortogonal entre `integrity` e `trust` (`integrity_implies_trust = false`) e `self_verification_allowed = false`.
<!-- END: QG4-READONLY-COMPOSITION -->

---

## 4. Invariantes Normativos Locais (`QG4-I01..QG4-I10`)

Todos os **10 invariantes locais** do domínio `QG-4` usam estritamente o namespace próprio **`QG4-I01..QG4-I10`** (sem colisão nem redefinição do namespace global de `SRQ-v0.1`) e operam em modo *fail-closed* (`INDETERMINATE`):

<!-- BEGIN: QG4-INVARIANTS -->
| ID | Título Curto | Definição Normativa | Vínculo `SRQ-v0.1` | Condição de Falha (*Fail-Closed*) |
| --- | --- | --- | --- | --- |
| `QG4-I01` | Registro Imutável no `Model Registry` | Nenhum modelo participa de avaliação ou geração de hipóteses sem entrada imutável no `Model Registry` com versão, digest `sha256`/`blake3`, família metodológica e escopo de tarefa. | `QG-I01`, `QG-I05` | Modelo não registrado, versão mutável ou digest ausente impõe `INDETERMINATE`. |
| `QG4-I02` | Proibição de Modelo Fundacional Universal Presumido | Toda avaliação é específica por tarefa e exige comparação justa contra baselines clássicos fortes (`LogReg`, `XGBoost`, `CNNs`, modelos estatísticos calibrados) na mesma partição sem *data leakage*. | `QG-I04`, `QG-I05` | Presunção de superioridade universal de modelo fundacional ou omissão de baseline por tarefa impõe `INDETERMINATE`. |
| `QG4-I03` | Separação Absoluta `AI_HYPOTHESIS ≠ EXPERIMENTAL_EVIDENCE` | Saídas de IA são classificadas estritamente como `AI_HYPOTHESIS` com `requires_experimental_validation = true` e `promoted_to_experimental_evidence = false`, jamais promovidas automaticamente a evidência experimental. | `QG-I03` | Promoção de `AI_HYPOTHESIS` para `EXPERIMENTAL_EVIDENCE` ou status `EXPERIMENTALLY_OBSERVED` sem ensaio independente impõe `INDETERMINATE`. |
| `QG4-I04` | Calibração de Incerteza Obrigatória | Toda predição ou hipótese declara `confidence_score`, `uncertainty_interval` (`0 <= lower_bound <= upper_bound <= 1`) e métricas de calibração (`ece`, `brier_score`, `abstention_rate`) auditáveis. | `QG-I03`, `QG-I05` | Intervalo de incerteza ausente/invertido ou descalibração acima do limiar sem abstenção impõe `INDETERMINATE`. |
| `QG4-I05` | Abstenção *Fail-Closed* Sob Deslocamento OOD | Quando a entrada ou domínio excede `ood_boundary_spec`, o sistema deve abster-se obrigatoriamente com veredito `INDETERMINATE`, proibindo extrapolação confiante fora da distribuição. | `QG-I03`, `QG-I10` | Emissão de hipótese confiante ou recomendação em regime OOD sem abstenção `INDETERMINATE` viola o invariante. |
| `QG4-I06` | Integridade Tipada do *Cross-Domain Knowledge Graph* | Todo raciocínio sobre o grafo obedece *read-only* às 7 camadas e 6 arestas tipadas de `QG-3`, proibindo arestas sem tipo ou saltos de camada não declarados. | `QG-I01`, `QG-I07` | Aresta sem `edge_type` válido ou desvio da cadeia canônica de `QG-3` impõe `INDETERMINATE`. |
| `QG4-I07` | Bloqueio Anti-Salto Causal (`Correlação ≠ Causalidade`) | Nenhuma associação estatística, atenção neural ou caminho no grafo pode ser rotulada como `CAUSAL_BIOLOGICAL` sem aresta `SUPPORTED_BY_EXPERIMENTAL_EVIDENCE` lastreada por ensaio independente. | `QG-I07` | Promoção de correlação ou estimativa computacional para causalidade biológica impõe `INDETERMINATE`. |
| `QG4-I08` | Proibição Absoluta de Autoaprovação por IA | O avaliador independente deve ter identidade verificada estritamente distinta do produtor (`verifier_identity_ref != producer_identity_ref`), com `self_validation_allowed = false`. | `QG-I08` | Qualquer autoaprovação, autoverificação ou reutilização de identidade produtor/verificador impõe `INDETERMINATE`. |
| `QG4-I09` | Composição *Read-Only* com `QG-5` e `AOS-PROVENANCE-001` | Artefatos de `QG-4` preservam integralmente os contratos `$id` de `ARKHE-QGEN-EVIDENCE-001.schema.json` e `AOS-PROVENANCE-001.schema.json`, sem mutação de schema e sem conflação `integrity -> trust`. | `QG-I05`, `QG-I06` | Mutação de schema canônico, `integrity_implies_trust == true` ou ingestão de dado humano sob `HUMAN_GENOMIC_DATA=NOT_AUTHORIZED` impõe `INDETERMINATE`. |
| `QG4-I10` | Barreira `ActionGate` e Imutabilidade das Travas de Fase 0 | Nenhuma saída de IA autoriza diagnóstico, tratamento ou intervenção (`clinical_claim_authorized = false`, `ACTION_GATE_BYPASS=FORBIDDEN`), preservando `AI_INTEGRATION=NOT_AUTHORIZED`, `IMPLEMENTATION=NOT_AUTHORIZED` e `FREEZE=NOT_AUTHORIZED`. | `QG-I10` | Bypass do `ActionGate`, alegação clínica autorizada ou promoção prematura de trava de Fase 0 impõe `INDETERMINATE`. |
<!-- END: QG4-INVARIANTS -->

---

## 5. Matriz de Ameaças STRIDE (`QG4-TM-01..QG4-TM-08`)

<!-- BEGIN: QG4-THREAT-MODEL -->
| ID Ameaça | Categoria STRIDE | Vetor de Ataque / Falha | Impacto se Explorada | Controle Normativo (*Fail-Closed*) |
| --- | --- | --- | --- | --- |
| `QG4-TM-01` | Spoofing | Modelo de IA ou agente se apresenta como avaliador independente para aprovar própria hipótese. | Autoaprovação silenciosa violando `QG-I08`. | Separação estrita `verifier_identity_ref != producer_identity_ref` e `self_validation_allowed = false` (`QG4-I08`). |
| `QG4-TM-02` | Tampering | Reclassificação de `AI_HYPOTHESIS` como `EXPERIMENTAL_EVIDENCE` ou adulteração de intervalo de incerteza. | Falsa evidência experimental contaminando o `Evidence Ledger`. | Imutabilidade de classe fechada em `QG-5` e `promoted_to_experimental_evidence = false` (`QG4-I03`, `QG4-I09`). |
| `QG4-TM-03` | Repudiation | Execução de modelo não registrado no `Model Registry` ou sem digest/semente reprodutível. | Impossibilidade de auditar origem e reprodutibilidade de hipóteses. | Registro obrigatório no `Model Registry` e cadeia `AOS-PROVENANCE-001` (`QG4-I01`, `QG4-I09`). |
| `QG4-TM-04` | Information Disclosure | Ingestão indevida de dados genômicos humanos em treinamento ou inferência durante a Fase 0. | Violação de LGPD Lei 13.709/2018 art. 11 e política NIH GDS (`QG-I06`). | Bloqueio `HUMAN_GENOMIC_DATA=NOT_AUTHORIZED` e validação contra `QG-5` (`QG4-I09`). |
| `QG4-TM-05` | Denial of Service | Inundação de hipóteses não calibradas ou arestas sem tipo degradando a auditoria independente. | Saturação do `Evidence Ledger` e do avaliador independente. | Rejeição imediata de arestas sem tipo e obrigatoriedade de calibração/abstenção OOD (`QG4-I04`, `QG4-I05`, `QG4-I06`). |
| `QG4-TM-06` | Elevation of Privilege | Agente de IA tenta emitir decisão `ActionGate` ou liberar recomendação clínica/intervenção externa. | Dano clínico ou atuação física não autorizada (`QG-I10`). | `clinical_claim_authorized = false` e `ACTION_GATE_BYPASS=FORBIDDEN` (`QG4-I10`). |
| `QG4-TM-07` | Tampering | Promoção de correlação no grafo de conhecimento para causalidade biológica sem ensaio experimental. | Conclusão biológica falsa apresentada como causal (`QG-I07`). | Exigência de aresta `SUPPORTED_BY_EXPERIMENTAL_EVIDENCE` verificada (`QG4-I06`, `QG4-I07`). |
| `QG4-TM-08` | Tampering | Presunção de superioridade universal de modelo fundacional ocultando derrota contra baseline clássico por tarefa. | *Overclaiming* e regressão metodológica em `QGEN-SRQ-006`/`011`. | `UNIVERSAL_FOUNDATION_MODEL_ASSUMPTION=PROHIBITED` e avaliação obrigatória por tarefa (`QG4-I02`). |
<!-- END: QG4-THREAT-MODEL -->

---

## 6. Manifesto Determinístico de Referência (`ARKHE-QGEN-EPISTEMIC-AI-MANIFEST` v0.1)

O bloco JSON abaixo define o manifesto canônico de referência validado em memória pela suíte consumidora *fail-closed* (sem execução de treinamento/inferência real na Fase 0):

<!-- BEGIN: QG4-MANIFEST-SCHEMA -->
```json
{
  "schema_id": "ARKHE-QGEN-EPISTEMIC-AI-MANIFEST",
  "schema_version": "0.1.0",
  "contract_id": "ARKHE-QGEN-EPISTEMIC-AI-GRAPH-CONTRACT-v0.1",
  "observatory_domain": "QG-4",
  "readonly_dependencies": {
    "qg3_knowledge_graph_contract": "docs/contracts/ARKHE-QGEN-MOLECULAR-SIMULATION-CONTRACT-v0.1.md",
    "qg5_evidence_schema_id": "https://arkhe.computer/schemas/qgen/v1/ARKHE-QGEN-EVIDENCE-001.schema.json",
    "aos_provenance_schema_id": "https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json",
    "mutation_policy": "READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS"
  },
  "locks": {
    "CONTRACT_STATUS": "SPECIFIED_DRAFT",
    "PHASE": "PHASE_0",
    "AI_INTEGRATION": "NOT_AUTHORIZED",
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "EXPERIMENTS": "NOT_AUTHORIZED",
    "HUMAN_GENOMIC_DATA": "NOT_AUTHORIZED",
    "FREEZE": "NOT_AUTHORIZED",
    "TESTS": "NOT_RUN"
  },
  "model_registry_policy": {
    "immutable_registration_required": true,
    "assumes_universal_foundation_model": false,
    "task_specific_classical_baseline_required": true,
    "allowed_baseline_families": [
      "LogReg",
      "XGBoost",
      "CNNs",
      "DNA Foundation Models"
    ]
  },
  "epistemic_and_calibration_policy": {
    "ai_output_evidence_type": "AI_HYPOTHESIS",
    "requires_experimental_validation": true,
    "promoted_to_experimental_evidence": false,
    "uncertainty_interval_required": true,
    "max_ece_threshold": 0.05,
    "max_brier_threshold": 0.2,
    "ood_abstention_verdict": "INDETERMINATE"
  },
  "knowledge_graph_policy": {
    "untyped_edges_allowed": false,
    "correlation_implies_causality": false,
    "causal_claim_requires_experimental_evidence": true
  },
  "independent_evaluation_policy": {
    "self_validation_allowed": false,
    "require_distinct_verifier_identity": true,
    "integrity_implies_trust": false
  },
  "action_gate_policy": {
    "clinical_claim_authorized": false,
    "action_gate_bypass_allowed": false,
    "ai_can_issue_action_gate_decision": false
  }
}
```
<!-- END: QG4-MANIFEST-SCHEMA -->

---

## 7. Critérios de Aceitação (`QG4-AT-001..QG4-AT-008`), Testes Negativos (`QG4-NT-001..QG4-NT-006`) e Bloqueios (`QG4-B01..QG4-B06`)

### 7.1 Critérios de Aceitação (`QG4-AT-001..QG4-AT-008` — `TESTS: NOT_RUN` na Fase 0)

<!-- BEGIN: QG4-ACCEPTANCE-CRITERIA -->
| ID | Critério de Aceitação | Invariante(s) | Estado Fase 0 |
| --- | --- | --- | --- |
| `QG4-AT-001` | Validar registro imutável no `Model Registry` com digest, versão e `ood_boundary_spec`. | `QG4-I01` | `TESTS: NOT_RUN` |
| `QG4-AT-002` | Validar comparação por tarefa contra baselines clássicos sem presunção de modelo fundacional universal. | `QG4-I02` | `TESTS: NOT_RUN` |
| `QG4-AT-003` | Garantir bloqueio absoluto de promoção de `AI_HYPOTHESIS` para `EXPERIMENTAL_EVIDENCE` (`QG-I03`). | `QG4-I03` | `TESTS: NOT_RUN` |
| `QG4-AT-004` | Validar métricas de calibração (`ece`, `brier_score`, `uncertainty_interval`) e abstenção `INDETERMINATE` em OOD. | `QG4-I04`, `QG4-I05` | `TESTS: NOT_RUN` |
| `QG4-AT-005` | Validar aderência *read-only* às 7 camadas e 6 arestas tipadas de `QG-3` e bloqueio de salto causal (`QG-I07`). | `QG4-I06`, `QG4-I07` | `TESTS: NOT_RUN` |
| `QG4-AT-006` | Garantir rejeição `INDETERMINATE` em 100% das tentativas de autoaprovação por IA (`QG-I08`). | `QG4-I08` | `TESTS: NOT_RUN` |
| `QG4-AT-007` | Validar conformidade *read-only* com `ARKHE-QGEN-EVIDENCE-001.schema.json` e `AOS-PROVENANCE-001.schema.json`. | `QG4-I09` | `TESTS: NOT_RUN` |
| `QG4-AT-008` | Garantir bloqueio absoluto de bypass do `ActionGate` e de liberação clínica (`QG-I10`). | `QG4-I10` | `TESTS: NOT_RUN` |
<!-- END: QG4-ACCEPTANCE-CRITERIA -->

### 7.2 Testes Negativos Obrigatórios (`QG4-NT-001..QG4-NT-006`)

- `QG4-NT-001`: Rejeição *fail-closed* (`INDETERMINATE`) de autoaprovação de IA (`verifier_identity_ref == producer_identity_ref` ou `self_validation_allowed == true`).
- `QG4-NT-002`: Rejeição *fail-closed* (`INDETERMINATE`) de promoção de `AI_HYPOTHESIS` a `EXPERIMENTAL_EVIDENCE` ou status `EXPERIMENTALLY_OBSERVED`.
- `QG4-NT-003`: Rejeição *fail-closed* (`INDETERMINATE`) de aresta sem tipo no *Cross-Domain Knowledge Graph* ou promoção de correlação a `CAUSAL_BIOLOGICAL`.
- `QG4-NT-004`: Rejeição *fail-closed* (`INDETERMINATE`) de entrada no `Model Registry` assumindo modelo fundacional universal sem baseline clássico por tarefa.
- `QG4-NT-005`: Rejeição *fail-closed* (`INDETERMINATE`) de predição OOD ou descalibrada sem abstenção explícita `INDETERMINATE`.
- `QG4-NT-006`: Rejeição *fail-closed* (`INDETERMINATE`) de liberação clínica ou tentativa de bypass/autoemissão do `ActionGate` (`QG-I10`).

### 7.3 Bloqueios Abertos (`QG4-B01..QG4-B06`)

- `QG4-B01`: Revogação formal de `PHASE=PHASE_0` e `AI_INTEGRATION=NOT_AUTHORIZED` condicionada ao encerramento dos baselines clássicos (`QGEN-SRQ-001`, `QGEN-SRQ-007`).
- `QG4-B02`: Homologação de protocolo de calibração OOD e avaliação independente por avaliador externo (`QG-I08`).
- `QG4-B03`: Verificação automatizada de não-colisão de namespace (`QG4-I01..I10` vs. namespace global de `SRQ-v0.1`).
- `QG4-B04`: Auditoria de paridade contínua com `ARKHE-QGEN-EVIDENCE-001.schema.json` (`QG-5`) e `ARKHE-QGEN-MOLECULAR-SIMULATION-CONTRACT-v0.1.md` (`QG-3`).
- `QG4-B05`: Manutenção de `HUMAN_GENOMIC_DATA=NOT_AUTHORIZED` até fechamento de `QDG-B01..QDG-B06`.
- `QG4-B06`: Execução verde da suíte consumidora *fail-closed* em `.github/workflows/contracts-guard.yml`.

---

## 8. Estado Final Normativo (Travas Obrigatórias)

<!-- BEGIN: QG4-FINAL-STATE -->
```text
CONTRACT_ID=ARKHE-QGEN-EPISTEMIC-AI-GRAPH-CONTRACT-v0.1
OBSERVATORY_DOMAIN=QG-4
CONTRACT_STATUS=SPECIFIED_DRAFT
PHASE=PHASE_0
AI_INTEGRATION=NOT_AUTHORIZED
IMPLEMENTATION=NOT_AUTHORIZED
EXPERIMENTS=NOT_AUTHORIZED
HUMAN_GENOMIC_DATA=NOT_AUTHORIZED
FREEZE=NOT_AUTHORIZED
TESTS=NOT_RUN
SELF_VERIFICATION=FORBIDDEN
UNIVERSAL_FOUNDATION_MODEL_ASSUMPTION=PROHIBITED
ACTION_GATE_BYPASS=FORBIDDEN
READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS=TRUE
```
<!-- END: QG4-FINAL-STATE -->
