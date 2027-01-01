# Contrato Normativo do Observatório Científico — `ARKHE-QGEN-SCIENTIFIC-OBSERVATORY-CONTRACT-v0.1`

> **AVISO EPISTÊMICO E TRAVAS NORMATIVAS OBRIGATÓRIAS DE FASE 0 (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-QGEN-SCIENTIFIC-OBSERVATORY-CONTRACT-v0.1`
> - **Domínio do Observatório:** `ARKHE-QGEN` / `QG-6` (*Observatório Científico — Painéis Auditáveis, Encerramentos Negativos e Máquina de 7 Estados de Maturidade*)
> - **Loop Canônico:** `5AbRU8ztsm4` — `ARKHE-QGEN — Quantum Genomics & Molecular Observatory`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Versão:** `v0.1.0 · Normative Draft`
> - **Idioma:** `pt-BR`
> - **Estado Normativo Obrigatório:** `CONTRACT_STATUS=SPECIFIED_DRAFT` (`PHASE=PHASE_0`, `OBSERVATORY_STAGE=QG6-S0`)
> - **Referência Arquitetural:** `docs/contracts/ARKHE-QGEN-SCIENTIFIC-RESEARCH-QUESTIONS-v0.1.md` (`SRQ-v0.1`, Seção 2.3 item 8, Seção 4.4 e Seção 5)
> - **Composição Somente Leitura (`READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS`):**
>   - `SRQ-v0.1`: `docs/contracts/ARKHE-QGEN-SCIENTIFIC-RESEARCH-QUESTIONS-v0.1.md` (7 estados canônicos de encerramento negativo e estágios `QG6-S0..S6`)
>   - `QG-4`: `docs/contracts/ARKHE-QGEN-EPISTEMIC-AI-GRAPH-CONTRACT-v0.1.md` (`AI_HYPOTHESIS`, calibração OOD e bloqueio de autoaprovação `QG-I08`)
>   - `QG-5`: `docs/contracts/ARKHE-QGEN-EVIDENCE-001.schema.json` (`$id`: `https://arkhe.computer/schemas/qgen/v1/ARKHE-QGEN-EVIDENCE-001.schema.json`, `v0.1.0`)
> - **Teste Consumidor *Fail-Closed*:** `tests/test_arkhe_qgen_observatory_contract.py::test_qgen_observatory_contract_fail_closed`
> - **Travas Obrigatórias Vigentes:**
>   - `CONTRACT_STATUS=SPECIFIED_DRAFT`
>   - `OBSERVATORY_DOMAIN=QG-6`
>   - `OBSERVATORY_STAGE=QG6-S0`
>   - `PHASE=PHASE_0`
>   - `IMPLEMENTATION=NOT_AUTHORIZED`
>   - `EXPERIMENTS=NOT_AUTHORIZED`
>   - `HUMAN_GENOMIC_DATA=NOT_AUTHORIZED`
>   - `QUANTUM_ADVANTAGE=NOT_DEMONSTRATED`
>   - `FREEZE=NOT_AUTHORIZED`
>   - `TESTS=NOT_RUN`
>   - `NEGATIVE_RESULTS_SUPPRESSION=PROHIBITED`
>   - `ACTION_GATE_BYPASS=FORBIDDEN`
>   - `READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS`
> - **Veredito Padrão em Violação ou Ausência de Evidência:** `INDETERMINATE` (modo *fail-closed*)

---

## 1. Propósito, Escopo e Travas Epistêmicas de Fase 0

> **Princípio Estruturante Obrigatório:** **`Integração de infraestrutura ≠ equivalência científica`** e **`Resultados negativos são evidência científica de primeira classe`**.

Este documento formaliza o contrato normativo **`ARKHE-QGEN-SCIENTIFIC-OBSERVATORY-CONTRACT-v0.1`** para o domínio **`QG-6`** (*Observatório Científico*), estabelecendo:

1. A arquitetura auditável de **5 painéis obrigatórios** (resultados, limites conhecidos, hipóteses abertas, falhas e encerramentos negativos), preservando visibilidade integral sem supressão seletiva (`NEGATIVE_RESULTS_SUPPRESSION=PROHIBITED`).
2. A paridade estrita com os **7 estados canônicos de encerramento negativo** definidos em `ARKHE-QGEN-SCIENTIFIC-RESEARCH-QUESTIONS-v0.1.md` (`SRQ-v0.1`, Seção 4.4).
3. A **máquina de 7 estados de maturidade (`QG6-S0..QG6-S6`)**, estritamente travada em **`QG6-S0`** durante a Fase 0 (`OBSERVATORY_STAGE=QG6-S0`), com regras de transição *fail-closed* que rejeitam qualquer avanço sem evidência verificada, fechamento de portões `QG-AT-*` e revogação formal das travas de Fase 0.
4. A barreira absoluta do **`ActionGate`** (`QG-I10`), garantindo que nenhum painel, métrica ou estágio do Observatório autorize automaticamente diagnóstico clínico, prescrição, tratamento ou intervenção externa.

---

## 2. Os 5 Painéis Auditáveis do Observatório Científico (`QG-6`)

Todo snapshot publicado pelo Observatório Científico `QG-6` deve materializar integralmente os **5 painéis obrigatórios** abaixo; a omissão ou supressão de qualquer painel impõe falha fechada **`INDETERMINATE`**:

<!-- BEGIN: QG6-OBSERVATORY-PANELS -->
| ID do Painel | Nome Canônico | Conteúdo Normativo Obrigatório | Origem *Read-Only* | Regra *Fail-Closed* (`INDETERMINATE`) |
| --- | --- | --- | --- | --- |
| `RESULTS_PANEL` | **Painel de Resultados** | Resultados reproduzíveis vinculados ao `Evidence Ledger` (`QG-5`), classificados estritamente na escala de promoção de 7 estados e no estado de backend (`CLASSICAL_SIMULATOR`, `QUANTUM_INSPIRED_CLASSICAL`, `QUANTUM_HARDWARE`, `HYBRID_QUANTUM_CLASSICAL`). | `QG-1..QG-5` (`Evidence Ledger`) | Resultado sem digest/proveniência verificável, sem baseline clássico ou confundindo simulador com hardware físico (`QG-I02`, `QG-I05`). |
| `KNOWN_LIMITS_PANEL` | **Painel de Limites Conhecidos** | Fronteiras explícitas de validade: `fragmento ≠ cromossomo/célula/organismo` (`QG-3`), `correlação ≠ causalidade biológica` (`QG-I07`), `QUANTUM_ADVANTAGE=NOT_DEMONSTRATED`, `HUMAN_GENOMIC_DATA=NOT_AUTHORIZED`, intervalos de incerteza e envelopes OOD (`QG-4`). | `SRQ-v0.1`, `QG-3`, `QG-4` | Omissão de limite físico/epistêmico conhecido ou extrapolação indevida para organismo/clínica (`QG-I07`, `QG-I10`). |
| `OPEN_HYPOTHESES_PANEL` | **Painel de Hipóteses Abertas** | Inventário auditável das 12 questões (`QGEN-SRQ-001..012`) e hipóteses `AI_HYPOTHESIS` (`QG-4`), mantendo estritamente `requires_experimental_validation = true` e `promoted_to_experimental_evidence = false` (`QG-I03`). | `SRQ-v0.1`, `QG-4` | Classificação de hipótese aberta ou saída de IA como evidência experimental validada (`QG-I03`, `QG-I08`). |
| `FAILURES_PANEL` | **Painel de Falhas** | Registro imutável (*append-only*) de falhas de reprodução, divergências numéricas (`NaN`/`Inf`), descalibração OOD, violações de `QNT-08` (`T_total`), falhas de consenso/verificador e rejeições `INDETERMINATE`. | `QG-1..QG-5` | Supressão, reescrita silenciosa ou ocultação de falhas registradas no `Evidence Ledger`. |
| `NEGATIVE_CLOSURES_PANEL` | **Painel de Encerramentos Negativos** | Publicação permanente de todas as SRQs ou linhas experimentais encerradas sob os **7 estados canônicos de encerramento negativo** de `SRQ-v0.1`, com justificativa falsificável e referência de auditoria. | `SRQ-v0.1` (Seção 4.4), `QG-5` | Supressão de resultado negativo (`NEGATIVE_RESULTS_SUPPRESSION=PROHIBITED`) ou uso de estado fora do vocabulário fechado de 7 estados. |
<!-- END: QG6-OBSERVATORY-PANELS -->

---

## 3. Os 7 Estados Canônicos de Encerramento Negativo (Paridade Estrita com `SRQ-v0.1`)

O Observatório `QG-6` consome em modo somente leitura e publica sem supressão exatamente os **7 estados canônicos de encerramento negativo** de `docs/contracts/ARKHE-QGEN-SCIENTIFIC-RESEARCH-QUESTIONS-v0.1.md`:

<!-- BEGIN: QG6-NEGATIVE-CLOSURE-STATES -->
| Estado Canônico (`SRQ-v0.1`) | Painel de Publicação | Condição de Registro no Observatório | Regra de Preservação (*Fail-Closed*) |
| --- | --- | --- | --- |
| `NO_ADVANTAGE_DEMONSTRATED` | `NEGATIVE_CLOSURES_PANEL` | Método quântico/híbrido ou de IA não superou o baseline clássico sob `T_total` (`QNT-08`). | Mantém `QUANTUM_ADVANTAGE=NOT_DEMONSTRATED` e bloqueia promoção baseada em ganho não provado. |
| `CLASSICAL_METHOD_SUPERIOR` | `NEGATIVE_CLOSURES_PANEL` | Baseline clássico (`CP-SAT/OR-Tools`, `DFT`/`Coupled Cluster`, `XGBoost`/`CNNs`/`LogReg`) superou de forma inequívoca a abordagem candidata. | Registra superioridade clássica de forma imutável e impede reabertura sem nova formulação. |
| `FORMULATION_INVALID` | `NEGATIVE_CLOSURES_PANEL` | Tradução matemática (QUBO/HOBO, espaço ativo ou mapeamento de tarefa) violou equivalência com o problema científico original. | Bloqueia avanço de estágio até reformulação submetida novamente ao portão de Fase 0. |
| `INSUFFICIENT_EVIDENCE` | `NEGATIVE_CLOSURES_PANEL` | Evidência obtida não possui poder estatístico ou rigor metodológico para rejeitar `H0`. | Mantém classificação `INDETERMINATE` e proíbe promoção de estágio `QG6-S*`. |
| `DATA_INSUFFICIENT` | `NEGATIVE_CLOSURES_PANEL` | Cobertura, qualidade ou tamanho amostral insuficiente nos datasets públicos/autorizados. | Preserva `HUMAN_GENOMIC_DATA=NOT_AUTHORIZED` e bloqueia coleta ad-hoc. |
| `EXPERIMENT_NOT_REPRODUCIBLE` | `NEGATIVE_CLOSURES_PANEL` | Falha na replicação ou na auditoria independente da cadeia `Evidence Ledger` (`QG-5`). | Invalida o resultado como evidência de transição e registra incidente no `FAILURES_PANEL`. |
| `OUT_OF_SCOPE` | `NEGATIVE_CLOSURES_PANEL` | Investigação extrapola limites físicos, legais ou de segurança (ex.: uso clínico, dado humano não autorizado ou extrapolação fragmento → organismo). | Encerra imediatamente a frente mantendo a barreira `ActionGate` (`QG-I10`). |
<!-- END: QG6-NEGATIVE-CLOSURE-STATES -->

---

## 4. Máquina de 7 Estados de Maturidade (`QG6-S0..QG6-S6`, Travada em `QG6-S0`)

A maturidade global do Observatório `QG-6` é governada por uma máquina de estados finita, linear, monotônica e *fail-closed* de **7 estágios (`QG6-S0` até `QG6-S6`)**. Na Fase 0, o Observatório permanece estritamente travado em **`QG6-S0`** (`OBSERVATORY_STAGE=QG6-S0`):

<!-- BEGIN: QG6-STATE-MACHINE -->
| Estágio | Nome do Estágio | Transição Permitida | Pré-Condições Obrigatórias de Evidência (*Fail-Closed*) | Estado Atual (Fase 0) |
| --- | --- | --- | --- | --- |
| `QG6-S0` | **Especificação Epistêmica Inicial (Fase 0)** | `QG6-S0 -> QG6-S1` | Estado inicial obrigatório: contratos `SRQ-v0.1` e `QG-1..QG-6` especificados com travas `NOT_AUTHORIZED` / `NOT_DEMONSTRATED` e guarda contratual verde. | **ESTÁGIO ATUAL TRAVADO** (`OBSERVATORY_STAGE=QG6-S0`) |
| `QG6-S1` | **Revisão Sistemática e Formalização** | `QG6-S1 -> QG6-S2` | Exige fechamento auditado de `QG-AT-001..003`, superação formal de `TARGETED_REVIEW_NOT_SYSTEMATIC_REVIEW`, verificador independente (`QG-I08`) e revogação formal de `PHASE=PHASE_0`. | `LOCKED_REQUIRES_EVIDENCE` |
| `QG6-S2` | **Baselines Clássicos e Datasets Não Humanos** | `QG6-S2 -> QG6-S3` | Exige fechamento auditado de `QG-AT-004..005`, baselines clássicos reproduzíveis no `Evidence Ledger` (`QG-5`) e preservação de `HUMAN_GENOMIC_DATA=NOT_AUTHORIZED`. | `LOCKED_REQUIRES_EVIDENCE` |
| `QG6-S3` | **Simulação Controlada e Perfil de Ruído** | `QG6-S3 -> QG6-S4` | Exige autorização formal de experimentos fora da Fase 0, fechamento de `QG-AT-008`, declaração explícita de backend (`QG-I02`) e publicação de encerramentos negativos sem supressão. | `LOCKED_REQUIRES_EVIDENCE` |
| `QG6-S4` | **Validação Físico-Química e Fronteira Prática** | `QG6-S4 -> QG6-S5` | Exige fechamento de `QG-AT-006` e `QG-AT-009`, confronto completo sob `QNT-08` (`T_total`) e preservação da fronteira `fragmento ≠ cromossomo/célula/organismo`. | `LOCKED_REQUIRES_EVIDENCE` |
| `QG6-S5` | **Auditoria de Integração e Reprodução Independente** | `QG6-S5 -> QG6-S6` | Exige fechamento de `QG-AT-010..011`, reprodução independente verificada (`QG-I05`, `QG-I08`) e calibração OOD com abstenção `INDETERMINATE` (`QG-4`). | `LOCKED_REQUIRES_EVIDENCE` |
| `QG6-S6` | **Observatório Consolidado e Decisão de Fase** | `TERMINAL` (somente auditoria/revisão) | Exige fechamento integral de `QG-AT-001..012`, histórico completo de falhas e encerramentos negativos preservado, e deliberação explícita de congelamento (`FREEZE`). | `LOCKED_REQUIRES_EVIDENCE` |
<!-- END: QG6-STATE-MACHINE -->

### 4.1 Regras Normativas de Transição (*Fail-Closed*)

1. **Passo único monotônico:** somente transições adjacentes `QG6-S{n} -> QG6-S{n+1}` são admissíveis; qualquer pulo de estágio (ex.: `QG6-S0 -> QG6-S2` ou `QG6-S0 -> QG6-S6`) resulta em **`INDETERMINATE`**.
2. **Proibição de saída de `QG6-S0` sem evidência:** enquanto vigorarem `PHASE=PHASE_0`, `IMPLEMENTATION=NOT_AUTHORIZED`, `EXPERIMENTS=NOT_AUTHORIZED` ou ausência de `evidence_bundle_digest` e `independent_verifier_ref` válido (`verifier != producer`), qualquer tentativa de transição fora de `QG6-S0` falha fechado com **`INDETERMINATE`**.
3. **Sem supressão de falhas ou encerramentos negativos:** nenhuma transição é válida se qualquer registro de `FAILURES_PANEL` ou `NEGATIVE_CLOSURES_PANEL` tiver sido omitido ou suprimido.

---

## 5. Invariantes Normativos Locais (`QG6-I01..QG6-I10`)

Todos os **10 invariantes locais** do Observatório `QG-6` utilizam estritamente o namespace próprio **`QG6-I01..QG6-I10`** (garantindo zero colisão com o namespace global de `SRQ-v0.1`) e operam em modo *fail-closed* (`INDETERMINATE`):

<!-- BEGIN: QG6-INVARIANTS -->
| ID | Título Curto | Definição Normativa | Vínculo `SRQ-v0.1` | Condição de Falha (*Fail-Closed*) |
| --- | --- | --- | --- | --- |
| `QG6-I01` | Trava Estrita em `QG6-S0` na Fase 0 | Enquanto vigorar `PHASE=PHASE_0`, o Observatório permanece travado em `OBSERVATORY_STAGE=QG6-S0` com `IMPLEMENTATION=NOT_AUTHORIZED`, `EXPERIMENTS=NOT_AUTHORIZED` e `FREEZE=NOT_AUTHORIZED`. | `QG-I01`, `QG-I05` | Qualquer declaração de estágio `QG6-S1..S6` na Fase 0 impõe `INDETERMINATE`. |
| `QG6-I02` | Transição Monotônica com Evidência Verificada | Toda transição `QG6-S{n} -> QG6-S{n+1}` exige passo único, fechamento de portões `QG-AT-*` exigidos, digest íntegro no `Evidence Ledger` (`QG-5`) e revogação formal das travas aplicáveis. | `QG-I04`, `QG-I05` | Pulo de estágio, ausência de evidência ou transição sem portões fechados impõe `INDETERMINATE`. |
| `QG6-I03` | Completude Obrigatória dos 5 Painéis | Todo snapshot do Observatório publica integralmente `RESULTS_PANEL`, `KNOWN_LIMITS_PANEL`, `OPEN_HYPOTHESES_PANEL`, `FAILURES_PANEL` e `NEGATIVE_CLOSURES_PANEL`. | `QG-I01`, `QG-I05` | Omissão ou esvaziamento ilícito de qualquer um dos 5 painéis impõe `INDETERMINATE`. |
| `QG6-I04` | Proibição de Supressão de Resultados Negativos | Vigora `NEGATIVE_RESULTS_SUPPRESSION=PROHIBITED`; todos os 7 estados canônicos de encerramento negativo de `SRQ-v0.1` são preservados em modo *append-only*. | `QG-I04`, `QG-I05` | Ocultação, exclusão ou reclassificação silenciosa de encerramento negativo impõe `INDETERMINATE`. |
| `QG6-I05` | Separação de Backend e Proibição de Vantagem Prematura | Todo resultado publicado declara um dos 4 estados de backend (`CLASSICAL_SIMULATOR`, `QUANTUM_INSPIRED_CLASSICAL`, `QUANTUM_HARDWARE`, `HYBRID_QUANTUM_CLASSICAL`) e preserva `QUANTUM_ADVANTAGE=NOT_DEMONSTRATED` até fechamento das 7 condições de `SRQ-v0.1`. | `QG-I02`, `QG-I04`, `QG-I09` | Confusão simulador/hardware ou alegação prematura de vantagem quântica impõe `INDETERMINATE`. |
| `QG6-I06` | Separação Hipótese vs. Evidência no Painel | Artefatos `AI_HYPOTHESIS` permanecem exclusivamente em `OPEN_HYPOTHESES_PANEL`, nunca exibidos em `RESULTS_PANEL` como `EXPERIMENTAL_EVIDENCE` validada. | `QG-I03`, `QG-I07` | Promoção de hipótese de IA ou correlação para evidência/causalidade biológica impõe `INDETERMINATE`. |
| `QG6-I07` | Independência de Auditoria na Promoção de Estágio | Nenhuma transição de estágio `QG6-S*` pode ser aprovada pelo mesmo produtor de dados/modelos ou por agente de IA (`verifier_identity_ref != producer_identity_ref`). | `QG-I08` | Autoaprovação de transição ou de relatório do Observatório impõe `INDETERMINATE`. |
| `QG6-I08` | Composição *Read-Only* e Rastreabilidade `Evidence Ledger` | O Observatório consome em modo somente leitura `SRQ-v0.1`, `QG-4` e `ARKHE-QGEN-EVIDENCE-001.schema.json` (`QG-5`), sem mutação de schemas canônicos. | `QG-I05` | Mutação de schema canônico ou quebra de rastreabilidade de digest impõe `INDETERMINATE`. |
| `QG6-I09` | Proteção de Dados Humanos e Conformidade LGPD/NIH GDS | Nenhum painel do Observatório expõe dados genômicos humanos ou reidentificáveis, preservando `HUMAN_GENOMIC_DATA=NOT_AUTHORIZED` na Fase 0 (`QG-I06`). | `QG-I06` | Presença de dado genômico humano não autorizado ou PII em painel impõe `INDETERMINATE`. |
| `QG6-I10` | Barreira Absoluta `ActionGate` e Não-Intervenção | O Observatório é estritamente informacional e auditável; nenhum painel ou estágio autoriza diagnóstico, prescrição, tratamento ou intervenção externa (`ACTION_GATE_BYPASS=FORBIDDEN`). | `QG-I10` | Acoplamento automático de saída do Observatório a decisão clínica ou bypass do `ActionGate` impõe `INDETERMINATE`. |
<!-- END: QG6-INVARIANTS -->

---

## 6. Matriz de Ameaças STRIDE (`QG6-TM-01..QG6-TM-08`)

<!-- BEGIN: QG6-THREAT-MODEL -->
| ID Ameaça | Categoria STRIDE | Vetor de Ataque / Falha | Impacto se Explorada | Controle Normativo (*Fail-Closed*) |
| --- | --- | --- | --- | --- |
| `QG6-TM-01` | Spoofing | Promoção forjada de `QG6-S0` para `QG6-S1..S6` sem identidade de verificador independente. | Falsa maturidade científica declarada no Observatório. | Trava `OBSERVATORY_STAGE=QG6-S0` e exigência `verifier != producer` (`QG6-I01`, `QG6-I07`). |
| `QG6-TM-02` | Tampering | Supressão de encerramentos negativos ou falhas para inflar taxa de sucesso aparente (*publication bias*). | Viés de confirmação estrutural e perda de falsificabilidade. | `NEGATIVE_RESULTS_SUPPRESSION=PROHIBITED` e painéis imutáveis (`QG6-I03`, `QG6-I04`). |
| `QG6-TM-03` | Repudiation | Publicação de resultado em `RESULTS_PANEL` sem referência ao `Evidence Ledger` (`QG-5`). | Impossibilidade de reproduzir ou auditar o resultado publicado. | Composição *read-only* obrigatória com `ARKHE-QGEN-EVIDENCE-001.schema.json` (`QG6-I08`). |
| `QG6-TM-04` | Information Disclosure | Exposição de dados genômicos humanos ou metadados reidentificáveis nos painéis do Observatório. | Violação de LGPD Lei 13.709/2018 art. 11 e política NIH GDS (`QG-I06`). | Bloqueio `HUMAN_GENOMIC_DATA=NOT_AUTHORIZED` e filtragem estrita (`QG6-I09`). |
| `QG6-TM-05` | Denial of Service | Pulo de múltiplos estágios ou flooding de transições inválidas na máquina de estados. | Corrupção do estado epistêmico consolidado do programa. | Regra de passo único monotônico com rejeição imediata `INDETERMINATE` (`QG6-I02`). |
| `QG6-TM-06` | Elevation of Privilege | Uso de painel do Observatório para disparar ação clínica ou intervenção externa sem `ActionGate`. | Decisão clínica não autorizada (`QG-I10`). | `ACTION_GATE_BYPASS=FORBIDDEN` e caráter estritamente informacional (`QG6-I10`). |
| `QG6-TM-07` | Tampering | Exibição de `AI_HYPOTHESIS` ou resultado de `CLASSICAL_SIMULATOR` como evidência experimental ou vantagem quântica. | *Overclaiming* científico violando `QG-I02` e `QG-I03`. | Separação estrita de painéis e backend obrigatório (`QG6-I05`, `QG6-I06`). |
| `QG6-TM-08` | Tampering | Redefinição colidente do namespace global `QG-I01..I10` no contrato `QG-6`. | Quebra de rastreabilidade cross-contrato na família `ARKHE-QGEN`. | Namespace exclusivo `QG6-I01..QG6-I10` validado pela matriz cross-contrato de `SRQ-v0.1`. |
<!-- END: QG6-THREAT-MODEL -->

---

## 7. Manifesto Determinístico de Referência (`ARKHE-QGEN-OBSERVATORY-MANIFEST` v0.1)

<!-- BEGIN: QG6-MANIFEST-SCHEMA -->
```json
{
  "schema_id": "ARKHE-QGEN-OBSERVATORY-MANIFEST",
  "schema_version": "0.1.0",
  "contract_id": "ARKHE-QGEN-SCIENTIFIC-OBSERVATORY-CONTRACT-v0.1",
  "observatory_domain": "QG-6",
  "current_stage": "QG6-S0",
  "allowed_stages": [
    "QG6-S0",
    "QG6-S1",
    "QG6-S2",
    "QG6-S3",
    "QG6-S4",
    "QG6-S5",
    "QG6-S6"
  ],
  "required_panels": [
    "RESULTS_PANEL",
    "KNOWN_LIMITS_PANEL",
    "OPEN_HYPOTHESES_PANEL",
    "FAILURES_PANEL",
    "NEGATIVE_CLOSURES_PANEL"
  ],
  "canonical_negative_closure_states": [
    "NO_ADVANTAGE_DEMONSTRATED",
    "CLASSICAL_METHOD_SUPERIOR",
    "FORMULATION_INVALID",
    "INSUFFICIENT_EVIDENCE",
    "DATA_INSUFFICIENT",
    "EXPERIMENT_NOT_REPRODUCIBLE",
    "OUT_OF_SCOPE"
  ],
  "locks": {
    "CONTRACT_STATUS": "SPECIFIED_DRAFT",
    "PHASE": "PHASE_0",
    "OBSERVATORY_STAGE": "QG6-S0",
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "EXPERIMENTS": "NOT_AUTHORIZED",
    "HUMAN_GENOMIC_DATA": "NOT_AUTHORIZED",
    "QUANTUM_ADVANTAGE": "NOT_DEMONSTRATED",
    "FREEZE": "NOT_AUTHORIZED",
    "TESTS": "NOT_RUN"
  },
  "state_machine_policy": {
    "single_step_monotonic_only": true,
    "allow_transition_without_evidence": false,
    "allow_stage_skip": false,
    "require_independent_verifier": true,
    "on_invalid_transition": "INDETERMINATE"
  },
  "publication_policy": {
    "negative_results_suppression_allowed": false,
    "ai_hypothesis_in_results_panel_allowed": false,
    "clinical_action_authorized": false,
    "action_gate_bypass_allowed": false
  }
}
```
<!-- END: QG6-MANIFEST-SCHEMA -->

---

## 8. Critérios de Aceitação (`QG6-AT-001..QG6-AT-008`), Testes Negativos (`QG6-NT-001..QG6-NT-006`) e Bloqueios (`QG6-B01..QG6-B06`)

### 8.1 Critérios de Aceitação (`QG6-AT-001..QG6-AT-008` — `TESTS: NOT_RUN` na Fase 0)

<!-- BEGIN: QG6-ACCEPTANCE-CRITERIA -->
| ID | Critério de Aceitação | Invariante(s) | Estado Fase 0 |
| --- | --- | --- | --- |
| `QG6-AT-001` | Verificar trava estrita em `QG6-S0` enquanto vigorarem as travas de Fase 0. | `QG6-I01` | `TESTS: NOT_RUN` |
| `QG6-AT-002` | Garantir rejeição `INDETERMINATE` para qualquer transição fora de `QG6-S0` sem evidência verificada ou pulo de estágio. | `QG6-I02`, `QG6-I07` | `TESTS: NOT_RUN` |
| `QG6-AT-003` | Validar presença obrigatória dos 5 painéis do Observatório em todo snapshot. | `QG6-I03` | `TESTS: NOT_RUN` |
| `QG6-AT-004` | Garantir paridade integral dos 7 estados canônicos de encerramento negativo de `SRQ-v0.1` sem supressão. | `QG6-I04` | `TESTS: NOT_RUN` |
| `QG6-AT-005` | Validar separação de backend e bloqueio de alegação prematura de vantagem quântica. | `QG6-I05` | `TESTS: NOT_RUN` |
| `QG6-AT-006` | Validar que `AI_HYPOTHESIS` nunca aparece em `RESULTS_PANEL` como evidência experimental. | `QG6-I06` | `TESTS: NOT_RUN` |
| `QG6-AT-007` | Validar composição *read-only* com `SRQ-v0.1`, `QG-4` e `QG-5` e zero colisão no namespace global de `SRQ-v0.1`. | `QG6-I08`, `QG6-I09` | `TESTS: NOT_RUN` |
| `QG6-AT-008` | Garantir barreira absoluta `ActionGate` e não-intervenção clínica (`QG-I10`). | `QG6-I10` | `TESTS: NOT_RUN` |
<!-- END: QG6-ACCEPTANCE-CRITERIA -->

### 8.2 Testes Negativos Obrigatórios (`QG6-NT-001..QG6-NT-006`)

- `QG6-NT-001`: Rejeição *fail-closed* (`INDETERMINATE`) de transição `QG6-S0 -> QG6-S1` sem evidência fechada ou com `PHASE=PHASE_0` ativo.
- `QG6-NT-002`: Rejeição *fail-closed* (`INDETERMINATE`) de pulo de estágio (ex.: `QG6-S0 -> QG6-S2` ou `QG6-S1 -> QG6-S3`).
- `QG6-NT-003`: Rejeição *fail-closed* (`INDETERMINATE`) de autoaprovação de transição (`verifier_identity_ref == producer_identity_ref`).
- `QG6-NT-004`: Rejeição *fail-closed* (`INDETERMINATE`) de supressão de `FAILURES_PANEL` ou `NEGATIVE_CLOSURES_PANEL` ou uso de estado negativo fora dos 7 canônicos de `SRQ-v0.1`.
- `QG6-NT-005`: Rejeição *fail-closed* (`INDETERMINATE`) de promoção de `AI_HYPOTHESIS` para `RESULTS_PANEL` ou bypass de `ActionGate` (`QG-I10`).
- `QG6-NT-006`: Rejeição *fail-closed* (`INDETERMINATE`) de colisão no namespace global de invariantes de `SRQ-v0.1` via matriz cross-contrato.

### 8.3 Bloqueios Abertos (`QG6-B01..QG6-B06`)

- `QG6-B01`: Permanência em `QG6-S0` até fechamento auditado de `QG-AT-001..003` e revisão sistemática formal.
- `QG6-B02`: Implementação de armazenamento *append-only* para `FAILURES_PANEL` e `NEGATIVE_CLOSURES_PANEL` vinculado ao `Evidence Ledger` (`QG-5`).
- `QG6-B03`: Auditoria independente dos gatilhos de transição da máquina `QG6-S0..S6`.
- `QG6-B04`: Paridade contínua com `SRQ-v0.1` (7 encerramentos negativos e 7 estágios de maturidade).
- `QG6-B05`: Manutenção de `HUMAN_GENOMIC_DATA=NOT_AUTHORIZED` e `FREEZE=NOT_AUTHORIZED`.
- `QG6-B06`: Execução verde da suíte consumidora *fail-closed* em `.github/workflows/contracts-guard.yml`.

---

## 9. Estado Final Normativo (Travas Obrigatórias)

<!-- BEGIN: QG6-FINAL-STATE -->
```text
CONTRACT_ID=ARKHE-QGEN-SCIENTIFIC-OBSERVATORY-CONTRACT-v0.1
OBSERVATORY_DOMAIN=QG-6
OBSERVATORY_STAGE=QG6-S0
CONTRACT_STATUS=SPECIFIED_DRAFT
PHASE=PHASE_0
IMPLEMENTATION=NOT_AUTHORIZED
EXPERIMENTS=NOT_AUTHORIZED
HUMAN_GENOMIC_DATA=NOT_AUTHORIZED
QUANTUM_ADVANTAGE=NOT_DEMONSTRATED
FREEZE=NOT_AUTHORIZED
TESTS=NOT_RUN
NEGATIVE_RESULTS_SUPPRESSION=PROHIBITED
ACTION_GATE_BYPASS=FORBIDDEN
READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS=TRUE
```
<!-- END: QG6-FINAL-STATE -->
