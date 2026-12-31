# Protocolo Normativo de Benchmark Quântico — `ARKHE-QGEN-BENCHMARK-PROTOCOL-v0.1` (Gate `QNT-08`)

> **ESTADO NORMATIVO OBRIGATÓRIO (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> `SPECIFICATION_DRAFT · QUANTUM_EXPERIMENTS=NOT_AUTHORIZED · QUANTUM_ADVANTAGE=NOT_DEMONSTRATED · BENCHMARK_RUNS=NOT_EXECUTED · IMPLEMENTATION=NOT_AUTHORIZED · FREEZE=NOT_AUTHORIZED`
>
> - **Identificador do Documento:** `ARKHE-QGEN-BENCHMARK-PROTOCOL-v0.1`
> - **Gate Normativo:** `QNT-08` (vinculado a `ARKHE-QGEN-QUANTUM-EXPERIMENT-CONTRACT-v0.1` / `QG-2`)
> - **Versão:** `0.1.0-draft`
> - **Repositório Canônico de Contratos OS:** `rafael-arkhe/arkhe-os`
> - **Schema Canônico de Envelope (*Read-Only*):** `schemas/quantum-execution-envelope.schema.json` (`rafael-arkhe/arkhe-chain`, loop `iY9itmBSEs0`)

---

## 1. Escopo e Princípio Epistêmico

Este protocolo formaliza o gate **`QNT-08`** para avaliação comparativa, auditável e falsificável de cargas de trabalho experimentais quânticas frente a baselines clássicos estado da arte.

O protocolo opera sob o princípio epistêmico estrito:

> **`SIMULATED_SPEEDUP ≠ QUANTUM_ADVANTAGE` · `QUBIT_COUNT ≠ PERFORMANCE` · `OMITTED_OVERHEAD = INVALID_BENCHMARK`**

Enquanto nenhuma execução em `QUANTUM_HARDWARE` real cumprir todos os critérios de `QNT-08` com reprodução independente, o estado normativo permanece obrigatoriamente:
- `QUANTUM_EXPERIMENTS=NOT_AUTHORIZED`
- `QUANTUM_ADVANTAGE=NOT_DEMONSTRATED`
- `FREEZE=NOT_AUTHORIZED`

---

## 2. Fórmula Obrigatória do Gate `QNT-08` (`T_total`)

Todo benchmark submetido ao gate `QNT-08` deve medir, registrar e auditar o tempo de parede *end-to-end* segundo a fórmula fechada e indivisível:

<!-- BEGIN: QNT-08-FORMULA -->
```text
T_total = T_preparação + T_codificação + T_execução + T_mitigação + T_pós-processamento
```
<!-- END: QNT-08-FORMULA -->

### 2.1 Definição Obrigatória das 5 Parcelas

<!-- BEGIN: QNT-08-TIMING-COMPONENTS -->
| # | Parcela | Escopo Obrigatório Contabilizado | Regra *Fail-Closed* |
| --- | --- | --- | --- |
| `01` | `T_preparação` | Pré-processamento clássico do problema, geração do grafo/Hamiltoniano/QUBO, compilação, transpilação para topologia do backend e validação de circuito. | Omissão ou valor `< 0` invalida o benchmark imediatamente. |
| `02` | `T_codificação` | Carregamento de dados clássicos no estado quântico (*state preparation* / *amplitude/angle/basis encoding*), serialização OpenQASM 3/QIR e envio ao provedor. | Omissão ou ocultação do custo de carregamento de dados invalida o benchmark. |
| `03` | `T_execução` | Tempo de fila efetivo, execução dos `shots` no backend (simulador ou QPU) e tempo de leitura (*readout*) em todas as iterações do algoritmo. | Proibido reportar apenas tempo de pulso/porta isolado sem contabilizar iterações e shots. |
| `04` | `T_mitigação` | Execução de circuitos extras de calibração/mitigação de erros (ex.: ZNE, PEC, REM/M3, *dynamical decoupling* overhead) e computação de correção. | Deve ser registrado explicitamente (`>= 0`); omitir o campo invalida o benchmark mesmo quando `0.0` em simulador ideal. |
| `05` | `T_pós-processamento` | Decodificação de bitstrings, agregação estatística, verificação clássica de factibilidade, otimizador clássico de laço externo (em `HYBRID_QUANTUM_CLASSICAL`) e validação final. | Omissão do custo do otimizador clássico ou da verificação de solução invalida o benchmark. |
<!-- END: QNT-08-TIMING-COMPONENTS -->

### 2.2 Invariante Aritmético do `timing_breakdown`

1. Todas as 5 parcelas (`T_preparação`, `T_codificação`, `T_execução`, `T_mitigação`, `T_pós-processamento`) e `T_total` devem estar presentes como números reais finitos e não negativos (`>= 0.0`) na mesma unidade de tempo declarada (`ms` ou `s`).
2. `T_total` deve satisfazer `abs(T_total - (T_preparação + T_codificação + T_execução + T_mitigação + T_pós-processamento)) <= 1e-6`.
3. Omissão de qualquer parcela, uso de `NaN`/`Inf`, valor negativo ou `T_total` menor que a soma das parcelas aciona rejeição *fail-closed* (`PROTOCOL_VIOLATION_REJECTED`).

---

## 3. Proibição de Usar Número de Qubits como Substituto de Desempenho (`QG2-I04`)

Em conformidade com o invariante **`QG2-I04`**:

1. **Contagem de qubits não é métrica de desempenho:** número de qubits físicos, número de qubits lógicos nominais, contagem de portas ou métricas de marketing isoladas **jamais** podem ser usados como substituto (*proxy*) de tempo *end-to-end* (`T_total`), qualidade de solução, taxa de erro efetiva ou custo computacional.
2. **Proibição de ranking por qubits:** qualquer relatório, tabela ou critério de promoção que declare ganho ou superioridade com base em "mais qubits" sem vencer o baseline clássico justo em `T_total` e qualidade de solução é rejeitado em modo *fail-closed* (`PROTOCOL_VIOLATION_REJECTED`).
3. **Qualidade de solução obrigatória:** o benchmark deve reportar a métrica de qualidade específica do domínio (ex.: gap de otimalidade, F1/AUC/erro de calibração, erro energético em kcal/mol ou mHa) junto de `T_total` e intervalo de confiança multi-semente.

---

## 4. Baselines Clássicos Obrigatórios por Família de Problema (`QG2-I07`)

Nenhum experimento comparativo pode ser aceito sem comparação justa contra baselines clássicos reconhecidos como estado da arte para sua classe de problema:

<!-- BEGIN: QNT-08-CLASSICAL-BASELINES -->
| Família de Problema | Baselines Clássicos Obrigatórios | Métricas Comparativas Obrigatórias | Condição de Justiça (*No Strawman*) |
| --- | --- | --- | --- |
| **Otimização Combinatória e Restrições** | **OR-Tools / CP-SAT** (e solucionadores MIP/heurísticas estado da arte quando aplicável) | `T_total`, valor objetivo, gap de otimalidade, taxa de factibilidade | Mesmas instâncias, mesmo limite de tempo, versão pinada, configuração padrão documentada e tuning justo. |
| **Aprendizado de Máquina / Classificação / Percepção** | **XGBoost / CNNs** | `T_total` (treino + inferência), acurácia/F1/ROC-AUC, erro de calibração (ECE/Brier) | Mesma partição treino/validação/teste, mesmas sementes, pré-processamento equivalente e hardware clássico documentado. |
| **Simulação Molecular e Química Quântica** | **DFT / Coupled Cluster** (ex.: `CCSD(T)`) | `T_total`, energia do estado fundamental, erro químico (`<= 1.6 mHa` / `1 kcal/mol`), convergência | Mesmo conjunto de bases, geometria molecular idêntica, tolerância de convergência explícita e custo de memória/CPU registrado. |
<!-- END: QNT-08-CLASSICAL-BASELINES -->

### Regras *Fail-Closed* de Baseline Clássico

1. **Omissão de baseline:** benchmark sem `classical_baseline` declarado e executado falha fechado (`PROTOCOL_VIOLATION_REJECTED`).
2. **Proibição de *strawman baseline*:** degradar artificialmente o baseline clássico (ex.: desativar heurísticas padrão do OR-Tools/CP-SAT, sub-treinar XGBoost/CNNs ou usar grade inválida em DFT/Coupled Cluster) invalida integralmente o benchmark.
3. **Separação simulado ≠ hardware (`QG2-I02`):** resultados de `CLASSICAL_SIMULATOR` ou `QUANTUM_INSPIRED_CLASSICAL` podem ser comparados com os baselines clássicos para estudo metodológico, mas **nunca** autorizam alteração de `QUANTUM_ADVANTAGE=NOT_DEMONSTRATED`.

---

## 5. Os 7 Estados Válidos de Encerramento Negativo

O protocolo `QNT-08` reconhece explicitamente que a maioria dos experimentos quânticos atuais pode não apresentar vantagem sobre métodos clássicos. Os **7 estados fechados abaixo** são desfechos cientificamente válidos, auditáveis e obrigatórios de preservação:

<!-- BEGIN: QNT-08-NEGATIVE-OUTCOMES -->
| # | Estado de Encerramento Negativo | Semântica Normativa | Efeito sobre `QUANTUM_ADVANTAGE` | Mapeamento Canônico SRQ-v0.1 |
| --- | --- | --- | --- | --- |
| `01` | `NO_ADVANTAGE_OBSERVED` | A execução cumpriu integralmente o protocolo, mas não superou o baseline clássico justo em `T_total` nem em qualidade de solução. | Mantém `QUANTUM_ADVANTAGE=NOT_DEMONSTRATED`. | `NO_ADVANTAGE_DEMONSTRATED` |
| `02` | `CLASSICAL_BASELINE_SUPERIOR` | O baseline clássico (`OR-Tools`/`CP-SAT`, `XGBoost`/`CNNs` ou `DFT`/`Coupled Cluster`) superou a abordagem quântica com significância estatística. | Mantém `QUANTUM_ADVANTAGE=NOT_DEMONSTRATED`. | `CLASSICAL_METHOD_SUPERIOR` |
| `03` | `INCONCLUSIVE_UNDER_NOISE` | Ruído físico de QPU ou modelo de ruído calibrado degradou a saída e impediu separação estatística confiável. | Mantém `QUANTUM_ADVANTAGE=NOT_DEMONSTRATED`. | `INSUFFICIENT_EVIDENCE` |
| `04` | `OVERHEAD_DOMINATED` | As parcelas `T_preparação`, `T_codificação`, `T_mitigação` e/ou `T_pós-processamento` dominaram `T_total` e anularam qualquer ganho em `T_execução`. | Mantém `QUANTUM_ADVANTAGE=NOT_DEMONSTRATED`. | `NO_ADVANTAGE_DEMONSTRATED` |
| `05` | `INSUFFICIENT_STATISTICAL_POWER` | Número de instâncias, sementes ou `shots` insuficiente para sustentar inferência estatística no nível pré-registrado. | Mantém `QUANTUM_ADVANTAGE=NOT_DEMONSTRATED`. | `INSUFFICIENT_EVIDENCE` |
| `06` | `BACKEND_UNAVAILABLE_FALLBACK_USED` | Backend quântico indisponível, fora de calibração ou acima do orçamento (`QNT-07`); o fallback clássico obrigatório (`QG2-I09`) assumiu o fluxo. | Mantém `QUANTUM_ADVANTAGE=NOT_DEMONSTRATED`. | `INSUFFICIENT_EVIDENCE` |
| `07` | `PROTOCOL_VIOLATION_REJECTED` | Submissão ou relatório rejeitado em modo *fail-closed* por violação de `QNT-01..08`, omissão de parcela de `T_total`, confusão `QG2-I02`, proxy de qubits `QG2-I04` ou omissão de baseline clássico. | Mantém `QUANTUM_ADVANTAGE=NOT_DEMONSTRATED` e bloqueia promoção. | `FORMULATION_INVALID` |
<!-- END: QNT-08-NEGATIVE-OUTCOMES -->

---

## 6. Critérios de Falsificabilidade e Bloqueio de Promoção de `QUANTUM_ADVANTAGE`

A promoção futura de `QUANTUM_ADVANTAGE=NOT_DEMONSTRATED` permanece **estritamente bloqueada** salvo quando **todas** as condições abaixo forem satisfeitas simultaneamente e auditadas por verificador independente:

1. `QUANTUM_EXPERIMENTS` formalmente autorizado por decisão de governança registrada (atualmente `QUANTUM_EXPERIMENTS=NOT_AUTHORIZED`).
2. Execução realizada em `backend_class = QUANTUM_HARDWARE` (com `execution_regime` em `ibm_quantum_qpu` ou `azure_quantum_qpu`, `noise_model_applied = true` e `calibration_timestamp` válido) — **nunca** em `CLASSICAL_SIMULATOR` ou `QUANTUM_INSPIRED_CLASSICAL`.
3. Fórmula completa de `QNT-08` (`T_total = T_preparação + T_codificação + T_execução + T_mitigação + T_pós-processamento`) integralmente contabilizada e auditada.
4. Superioridade estatisticamente significativa e reproduzida de forma independente frente ao baseline clássico justo obrigatório (`OR-Tools`/`CP-SAT`, `XGBoost`/`CNNs` ou `DFT`/`Coupled Cluster`), sem uso de contagem de qubits como substituto de desempenho (`QG2-I04`).
5. Preservação integral de `authority_eligible = false` e `classical_fallback_ref` (`QG2-I09`).

Qualquer tentativa de promover `QUANTUM_ADVANTAGE` para estado demonstrado sem o cumprimento integral das 5 condições acima é rejeitada imediatamente em modo *fail-closed*.

---

## 7. Critérios de Aceitação (`QNT08-AT-001..QNT08-AT-006`) e Testes Negativos (`QNT08-NT-001..QNT08-NT-006`)

- `QNT08-AT-001`: Presença explícita da fórmula completa `T_total = T_preparação + T_codificação + T_execução + T_mitigação + T_pós-processamento`.
- `QNT08-AT-002`: Proibição explícita de número de qubits como substituto de desempenho (`QG2-I04`).
- `QNT08-AT-003`: Presença dos 3 conjuntos obrigatórios de baselines clássicos (`OR-Tools`/`CP-SAT`, `XGBoost`/`CNNs`, `DFT`/`Coupled Cluster`).
- `QNT08-AT-004`: Catálogo fechado dos 7 estados válidos de encerramento negativo.
- `QNT08-AT-005`: Coerência com `ARKHE-QGEN-QUANTUM-EXPERIMENT-CONTRACT-v0.1` e `schemas/quantum-execution-envelope.schema.json`.
- `QNT08-AT-006`: Preservação das travas `QUANTUM_EXPERIMENTS=NOT_AUTHORIZED`, `QUANTUM_ADVANTAGE=NOT_DEMONSTRATED` e `FREEZE=NOT_AUTHORIZED`.
- `QNT08-NT-001`: Rejeição *fail-closed* de benchmark com qualquer parcela de `T_total` omitida ou inconsistente.
- `QNT08-NT-002`: Rejeição *fail-closed* de benchmark que confunda `CLASSICAL_SIMULATOR` com `QUANTUM_HARDWARE` (`QG2-I02`).
- `QNT08-NT-003`: Rejeição *fail-closed* de benchmark sem baseline clássico justo (`QG2-I07`).
- `QNT08-NT-004`: Rejeição *fail-closed* de benchmark que use contagem de qubits como métrica substituta de desempenho (`QG2-I04`).
- `QNT08-NT-005`: Rejeição *fail-closed* de tentativa de promover `QUANTUM_ADVANTAGE` sem evidência experimental reproduzida em `QUANTUM_HARDWARE`.
- `QNT08-NT-006`: Rejeição *fail-closed* de alteração não autorizada das travas de estado final.

---

## 8. Estado Final Normativo (Travas Obrigatórias)

<!-- BEGIN: QNT-08-FINAL-STATE -->
```text
DOCUMENT_ID=ARKHE-QGEN-BENCHMARK-PROTOCOL-v0.1
GATE_ID=QNT-08
EXPERIMENT_CONTRACT_REF=ARKHE-QGEN-QUANTUM-EXPERIMENT-CONTRACT-v0.1
STATUS=SPECIFICATION_DRAFT
TOTAL_TIME_FORMULA=T_preparação+T_codificação+T_execução+T_mitigação+T_pós-processamento
QUBIT_COUNT_AS_PERFORMANCE_PROXY=PROHIBITED_QG2_I04
CLASSICAL_BASELINES=OR-Tools/CP-SAT;XGBoost/CNNs;DFT/Coupled_Cluster
NEGATIVE_OUTCOME_STATES_COUNT=7
QUANTUM_EXPERIMENTS=NOT_AUTHORIZED
QUANTUM_ADVANTAGE=NOT_DEMONSTRATED
BENCHMARK_RUNS=NOT_EXECUTED
IMPLEMENTATION=NOT_AUTHORIZED
FREEZE=NOT_AUTHORIZED
```
<!-- END: QNT-08-FINAL-STATE -->
