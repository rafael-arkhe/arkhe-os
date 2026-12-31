# Contrato Normativo de Experimentos Quânticos — `ARKHE-QGEN-QUANTUM-EXPERIMENT-CONTRACT-v0.1` (`QG-2`)

> **ESTADO NORMATIVO OBRIGATÓRIO (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> `SPECIFICATION_DRAFT · QUANTUM_EXPERIMENTS=NOT_AUTHORIZED · QUANTUM_ADVANTAGE=NOT_DEMONSTRATED · IMPLEMENTATION=NOT_AUTHORIZED · HARDWARE_ACCESS=NOT_AUTHORIZED · BENCHMARK_RUNS=NOT_EXECUTED · FREEZE=NOT_AUTHORIZED`
>
> - **Identificador do Documento:** `ARKHE-QGEN-QUANTUM-EXPERIMENT-CONTRACT-v0.1`
> - **Marco Normativo:** `QG-2`
> - **Versão:** `0.1.0-draft`
> - **Repositório Canônico de Contratos OS:** `rafael-arkhe/arkhe-os`
> - **Schema Canônico Consumido (*Read-Only*):** `schemas/quantum-execution-envelope.schema.json` (`rafael-arkhe/arkhe-chain`, loop `iY9itmBSEs0`, `schema_version = 1.0.0`)
> - **Protocolo Irmão Obrigatório:** `docs/contracts/ARKHE-QGEN-BENCHMARK-PROTOCOL-v0.1.md` (gate `QNT-08`)

---

## 1. Escopo, Proibições Absolutas e Limites Epistêmicos

Este documento estabelece o contrato normativo *fail-closed* para especificação, submissão, classificação de backend, proveniência e registro de resultados de experimentos quânticos sob o marco `QG-2` no ecossistema Arkhe.

Enquanto este contrato permanecer em `SPECIFICATION_DRAFT` e não houver fechamento formal dos critérios de aceitação, vigoram as seguintes **proibições absolutas**:

1. **Proibição de execução autorizada de experimentos (`QUANTUM_EXPERIMENTS=NOT_AUTHORIZED`):** nenhuma cláusula deste documento autoriza execução em produção ou acesso a hardware quântico real (`HARDWARE_ACCESS=NOT_AUTHORIZED`).
2. **Proibição de declaração de vantagem quântica (`QUANTUM_ADVANTAGE=NOT_DEMONSTRATED`):** nenhum resultado simulado, híbrido ou preliminar pode ser promovido a vantagem quântica sem cumprir integralmente `ARKHE-QGEN-BENCHMARK-PROTOCOL-v0.1` (gate `QNT-08`).
3. **Proibição de mutação do schema canônico (`READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS`):** o mapeamento sobre `schemas/quantum-execution-envelope.schema.json` (`iY9itmBSEs0`) é estritamente *read-only*; este contrato não altera, não relaxa e não sobrescreve `schema_version = 1.0.0` nem `authority_eligible = false`.
4. **Proibição de autoridade operacional (`authority_eligible = false`):** resultados quânticos nunca concedem autoridade de decisão, não substituem provas criptográficas clássicas e não contornam `ActionGate`, `Authority Manager` ou `Containment Manager`.
5. **Proibição de congelamento prematuro (`FREEZE=NOT_AUTHORIZED`):** o contrato não está congelado nem homologado (`IMPLEMENTATION=NOT_AUTHORIZED`).

---

## 2. Invariantes Normativos (`QG2-I01..QG2-I10`)

Os 10 invariantes locais abaixo adotam o namespace dedicado `QG2-I01..QG2-I10` (em paridade com `QG1-I01..I10` e `QG3-I01..I10`), preservando a unicidade global dos invariantes canônicos `QG-I01..QG-I10` definidos em `docs/contracts/ARKHE-QGEN-SCIENTIFIC-RESEARCH-QUESTIONS-v0.1.md` (`QG-I02` Simulado ≠ Hardware, `QG-I04` Comparação clássica justa, `QG-I05` Rastreabilidade total, `QG-I09` Fallback clássico e `QG-I10` Barreira `ActionGate`).

<!-- BEGIN: QG-2-INVARIANTS -->
| ID | Nome do Invariante | Regra Normativa Obrigatória | Critério *Fail-Closed* |
| --- | --- | --- | --- |
| `QG2-I01` | **Não-Autoridade de Saídas Quânticas** (`QG-I10`) | Todo resultado quântico carrega `authority_eligible = false` e atua exclusivamente como artefato observacional/experimental, sem autorizar decisão ou intervenção via `ActionGate` (`QG-I10`). | Qualquer payload com `authority_eligible != false` ou ausente é rejeitado imediatamente. |
| `QG2-I02` | **Separação Estrita Simulado ≠ Hardware** (`QG-I02`) | Execuções em `CLASSICAL_SIMULATOR` ou `QUANTUM_INSPIRED_CLASSICAL` jamais podem ser rotuladas, agregadas ou promovidas como `QUANTUM_HARDWARE` (`QG-I02`). | Qualquer divergência entre `backend_class` e `execution_regime` (ex.: `QUANTUM_HARDWARE` com `local_aer_ideal` ou `local_aer_noisy`) dispara rejeição *fail-closed*. |
| `QG2-I03` | **Proveniência Criptográfica Completa** (`QG-I05`) | Toda execução exige IR canônico (`openqasm3` ou `qir`), `circuit_hash` SHA-256 (64 hex minúsculos), `sdk_version`, `shots >= 1` e `provenance_signature` para rastreabilidade total (`QG-I05`). | Ausência de hash, formato IR inválido ou assinatura de proveniência incompleta invalida o resultado. |
| `QG2-I04` | **Proibição de Contagem de Qubits como Substituto de Desempenho** (`QG-I04`) | Número de qubits físicos ou lógicos nunca substitui tempo end-to-end (`T_total`), qualidade de solução ou comparação contra baseline clássico justo (`QG-I04`). | Qualquer relatório que use contagem de qubits como métrica principal de desempenho é rejeitado sob `QNT-08`. |
| `QG2-I05` | **Contabilização End-to-End Obrigatória (`QNT-08`, `QG-I04`/`QG-I05`)** | Todo benchmark registra integralmente as 5 parcelas de `T_total = T_preparação + T_codificação + T_execução + T_mitigação + T_pós-processamento`, garantindo comparação justa (`QG-I04`) e rastreabilidade total (`QG-I05`). | Omissão de qualquer parcela ou divergência aritmética em `T_total` invalida o benchmark. |
| `QG2-I06` | **Qualificação Explícita de Ruído e Calibração** (`QG-I05`) | Execuções em `local_aer_noisy`, `ibm_quantum_qpu` e `azure_quantum_qpu` exigem `noise_model_applied = true` e `calibration_timestamp` RFC 3339 não nulo (`QG-I05`). | Execução ruidosa ou QPU sem `calibration_timestamp` ou com `noise_model_applied = false` é rejeitada. |
| `QG2-I07` | **Baseline Clássico Justo Obrigatório** (`QG-I04`) | Nenhum experimento comparativo é válido sem baseline clássico estado da arte executado sobre o mesmo conjunto de instâncias e orçamento documentado (`QG-I04`). | Ausência de baseline clássico ou uso de baseline artificialmente fraco impõe `PROTOCOL_VIOLATION_REJECTED`. |
| `QG2-I08` | **Falsificabilidade e Registro de Resultados Negativos** (`QG-I05`) | Encerramentos negativos são cientificamente válidos e devem ser preservados integralmente sem omissão ou edição seletiva no `Evidence Ledger` (`QG-I05`). | Supressão de execução negativa ou promoção sem reprodução independente viola o protocolo. |
| `QG2-I09` | **Fallback Clássico Obrigatório** (`QG-I09`) | Todo `QUANTUM_JOB_REQUEST` deve declarar `classical_fallback_ref` verificável e determinístico; nenhum fluxo crítico pode depender de disponibilidade quântica (`QG-I09`). | Requisição sem fallback clássico declarado e testável é rejeitada antes do agendamento. |
| `QG2-I10` | **Preservação das Travas Epistêmicas** | `QUANTUM_EXPERIMENTS=NOT_AUTHORIZED`, `QUANTUM_ADVANTAGE=NOT_DEMONSTRATED` e `FREEZE=NOT_AUTHORIZED` permanecem inalteradas até fechamento formal de evidência. | Qualquer tentativa de promover as travas sem evidência reproduzida falha nos testes consumidores. |
<!-- END: QG-2-INVARIANTS -->

---

## 3. Requisitos Normativos `QNT-01..QNT-08`

<!-- BEGIN: QG-2-QNT-REQUIREMENTS -->
| Requisito | Domínio | Especificação Normativa | Condição *Fail-Closed* |
| --- | --- | --- | --- |
| `QNT-01` | **Elegibilidade e Formulação do Problema** | Todo experimento deve declarar formalmente a família do problema, a função objetivo, a hipótese falsificável e o motivo técnico pelo qual o regime quântico está sendo testado. | Rejeitar submissões sem hipótese falsificável ou sem definição matemática verificável da instância. |
| `QNT-02` | **Classificação Estrita dos 4 Estados de Backend** | Toda requisição e todo resultado devem declarar exatamente um dos 4 estados fechados: `CLASSICAL_SIMULATOR`, `QUANTUM_INSPIRED_CLASSICAL`, `QUANTUM_HARDWARE` ou `HYBRID_QUANTUM_CLASSICAL`. | Rejeitar rótulos ambíguos, ausentes ou qualquer mistura entre simulado e hardware (`QG-I02`). |
| `QNT-03` | **Proveniência de Circuito e Ambiente** | Registrar `circuit_ir_format` (`openqasm3`/`qir`), `circuit_hash` SHA-256, `sdk_version`, `seed`, `shots`, `provider`, `backend_name` e `provenance_signature` compatíveis com `quantum-execution-envelope.schema.json`. | Rejeitar qualquer resultado com proveniência incompleta ou digest inválido. |
| `QNT-04` | **Qualificação de Ruído e Mitigação** | Declarar explicitamente `noise_model_applied`, `calibration_timestamp` (RFC 3339 quando ruidoso/QPU) e o método de mitigação de erros, contabilizando seu custo em `T_mitigação`. | Rejeitar resultados que ocultem ruído, omitam calibração em QPU/ruidoso ou excluam mitigação de `T_total`. |
| `QNT-05` | **Isolamento e Barreira de Autoridade** | Garantir `authority_eligible = false` em 100% dos envelopes e impedir que resultados quânticos influenciem decisões de segurança, autenticação ou governança sem verificação clássica independente. | Rejeitar imediatamente se `authority_eligible != false`. |
| `QNT-06` | **Fallback Clássico Obrigatório (`QG-I09`)** | Exigir referência explícita e executável de fallback clássico (`classical_fallback_ref`) e política determinística de acionamento sob indisponibilidade, timeout ou estouro de orçamento. | Rejeitar qualquer `QUANTUM_JOB_REQUEST` que omita `classical_fallback_ref`. |
| `QNT-07` | **Governança de Orçamento e Encerramento Seguro** | Impor tetos explícitos de `max_shots`, `max_wall_time_s` e `max_cost_usd` na requisição; ultrapassar qualquer teto encerra o job em modo *fail-closed* e aciona o fallback clássico. | Rejeitar requisições sem tetos explícitos ou com limites negativos/zero. |
| `QNT-08` | **Gate de Benchmark End-to-End e Falsificabilidade** | Submeter toda comparação de desempenho a `ARKHE-QGEN-BENCHMARK-PROTOCOL-v0.1`: fórmula integral `T_total`, proibição de qubits como proxy (`QG-I04`), baseline clássico obrigatório e classificação nos 7 estados negativos válidos. | Rejeitar qualquer benchmark incompleto e manter `QUANTUM_ADVANTAGE=NOT_DEMONSTRATED`. |
<!-- END: QG-2-QNT-REQUIREMENTS -->

---

## 4. Os 4 Estados Estritos de Backend e Separação Simulado ≠ Hardware (`QG-I02`)

O conjunto de estados de backend de `QG-2` é fechado em **exatamente 4 valores mutuamente exclusivos**:

<!-- BEGIN: QG-2-BACKEND-STATES -->
| # | Estado de Backend (`backend_class`) | Natureza Física | Pode Gerar Evidência de `QUANTUM_ADVANTAGE`? | Regra `QG-I02` (Simulado ≠ Hardware) |
| --- | --- | --- | --- | --- |
| `01` | `CLASSICAL_SIMULATOR` | Simulação clássica de circuitos quânticos (ideal ou com modelo de ruído, ex.: Qiskit Statevector / Aer). | **NÃO** — serve apenas para verificação funcional, depuração e análise de sensibilidade a ruído. | Proibido rotular como `QUANTUM_HARDWARE` ou associar a `ibm_quantum_qpu`/`azure_quantum_qpu`. |
| `02` | `QUANTUM_INSPIRED_CLASSICAL` | Algoritmo clássico inspirado em mecânica quântica (ex.: tensor networks, simulated bifurcation, quantum-inspired annealing em CPU/GPU). | **NÃO** — trata-se de computação clássica; compara-se como baseline ou heurística clássica. | Nunca pode emitir envelope de QPU nem ser classificado como execução quântica física. |
| `03` | `QUANTUM_HARDWARE` | Processador quântico físico real (QPU) com ruído físico nativo e calibração temporal auditável. | **SOMENTE SE** cumprir integralmente `QNT-08` com reprodução independente e superioridade estatística sobre baseline clássico justo (atualmente bloqueado: `QUANTUM_ADVANTAGE=NOT_DEMONSTRATED`). | Exige `execution_regime` em `ibm_quantum_qpu` ou `azure_quantum_qpu`, `noise_model_applied = true` e `calibration_timestamp` não nulo. |
| `04` | `HYBRID_QUANTUM_CLASSICAL` | Fluxo variacional/iterativo combinando orquestração clássica e sub-chamadas quânticas (ex.: QAOA, VQE). | **SOMENTE** para a fração efetivamente executada em QPU real sob `QNT-08`, contabilizando todo o loop clássico em `T_total` (bloqueado enquanto `QUANTUM_EXPERIMENTS=NOT_AUTHORIZED`). | Cada sub-chamada deve declarar seu `execution_regime` real; híbrido com sub-chamada simulada **não** equivale a hardware real (`QG-I02`). |
<!-- END: QG-2-BACKEND-STATES -->

---

## 5. Mapeamento *Read-Only* sobre `schemas/quantum-execution-envelope.schema.json` (`iY9itmBSEs0`)

O contrato `QG-2` consome em modo estritamente **somente leitura** o schema canônico `schemas/quantum-execution-envelope.schema.json` mantido em `rafael-arkhe/arkhe-chain` (loop `iY9itmBSEs0`, `$id: https://arkhe.dev/schemas/quantum-execution-envelope.schema.json`, `schema_version: "1.0.0"`).

### 5.1 Mapeamento Explícito `backend_class` ↔ `execution_regime`

<!-- BEGIN: QG-2-ENVELOPE-MAPPING -->
| `backend_class` (`QG-2`) | `execution_regime` (`quantum-execution-envelope.schema.json`) | `provider` Permitido no Schema v1 | `noise_model_applied` | `calibration_timestamp` | `authority_eligible` |
| --- | --- | --- | --- | --- | --- |
| `CLASSICAL_SIMULATOR` | `local_aer_ideal` | `qiskit_statevector_sampler`, `qiskit_aer_simulator` | `false` | `null` ou RFC 3339 | `false` (`const`) |
| `CLASSICAL_SIMULATOR` | `local_aer_noisy` | `qiskit_aer_simulator` | `true` | RFC 3339 obrigatório | `false` (`const`) |
| `QUANTUM_HARDWARE` | `ibm_quantum_qpu` | `ibm_quantum_runtime` | `true` | RFC 3339 obrigatório | `false` (`const`) |
| `QUANTUM_HARDWARE` | `azure_quantum_qpu` | `azure_quantum` | `true` | RFC 3339 obrigatório | `false` (`const`) |
| `QUANTUM_INSPIRED_CLASSICAL` | `N/A (fora do enum QPU/Aer v1 — execução clássica pura)` | `N/A` (não emite envelope QPU v1) | `false` | `null` | `false` |
| `HYBRID_QUANTUM_CLASSICAL` | Sub-envelopes explícitos em `local_aer_ideal`, `local_aer_noisy`, `ibm_quantum_qpu` ou `azure_quantum_qpu` | Conforme o `execution_regime` de cada sub-envelope | Conforme sub-envelope | Conforme sub-envelope | `false` (`const`) |
<!-- END: QG-2-ENVELOPE-MAPPING -->

### 5.2 Regras *Read-Only* de Compatibilidade

1. **Nenhuma mutação do schema v1:** todos os 14 campos `required` de `schemas/quantum-execution-envelope.schema.json` (`schema_version`, `execution_regime`, `provider`, `backend_name`, `sdk_version`, `circuit_ir_format`, `circuit_hash`, `seed`, `shots`, `calibration_timestamp`, `noise_model_applied`, `authority_eligible`, `provenance_signature`, `payload`) são preservados intactos.
2. **Restrições condicionais (`allOf`):** um resultado `CLASSICAL_SIMULATOR` com `execution_regime = local_aer_ideal` **nunca** pode declarar `noise_model_applied = true`, e execuções em `local_aer_noisy`, `ibm_quantum_qpu` ou `azure_quantum_qpu` **sempre** exigem `noise_model_applied = true` e `calibration_timestamp` em formato RFC 3339.
3. **Barreira de autoridade preservada:** `authority_eligible` permanece `false` em qualquer mapeamento ou composição híbrida.

---

## 6. Contrato `QUANTUM_JOB_REQUEST`

Toda solicitação experimental submetida sob `QG-2` deve conformar-se ao contrato `QUANTUM_JOB_REQUEST`:

<!-- BEGIN: QUANTUM-JOB-REQUEST-FIELDS -->
| # | Campo | Tipo | Obrigatório | Regra Normativa e Validação *Fail-Closed* |
| --- | --- | --- | --- | --- |
| `01` | `request_id` | `string` (UUID/ULID) | Sim | Identificador único e imutável da solicitação experimental. |
| `02` | `problem_family` | `string` (enum) | Sim | Família de problema (`combinatorial_optimization`, `machine_learning`, `molecular_simulation`, `other_bounded`). |
| `03` | `hypothesis_ref` | `string` | Sim | Referência à hipótese falsificável preregistrada (`QNT-01`). |
| `04` | `backend_class` | `string` (enum 4 estados) | Sim | Exatamente um de `CLASSICAL_SIMULATOR`, `QUANTUM_INSPIRED_CLASSICAL`, `QUANTUM_HARDWARE`, `HYBRID_QUANTUM_CLASSICAL` (`QNT-02`). |
| `05` | `target_execution_regime` | `string` | Sim | Regime alvo coerente com `backend_class` segundo a Seção 5.1 (`QG-I02`). |
| `06` | `circuit_ir_format` | `string` (`openqasm3` \| `qir`) | Sim (se circuito) | Representação intermediária canônica do circuito (`QNT-03`). |
| `07` | `circuit_hash` | `string` (SHA-256 hex 64) | Sim (se circuito) | Digest SHA-256 minúsculo do circuito submetido (`QNT-03`). |
| `08` | `shots` | `integer` (`>= 1`) | Sim | Número estritamente positivo de amostras solicitadas, limitado por `budget.max_shots`. |
| `09` | `seed` | `integer \| null` (`>= 0`) | Sim | Semente determinística obrigatória em simuladores; pode ser `null` apenas em QPU real. |
| `10` | `classical_fallback_ref` | `string` (não vazio) | Sim | Referência obrigatória ao algoritmo/serviço de fallback clássico determinístico (`QG-I09`, `QNT-06`). |
| `11` | `classical_baseline_ref` | `string` (não vazio) | Sim | Referência obrigatória ao baseline clássico justo (`QNT-08`, `QG2-I07` / `QG-I04`). |
| `12` | `budget` | `object` | Sim | Contém `max_shots > 0`, `max_wall_time_s > 0` e `max_cost_usd >= 0` (`QNT-07`). |
<!-- END: QUANTUM-JOB-REQUEST-FIELDS -->

---

## 7. Contrato `QUANTUM_JOB_RESULT` (15 Campos Mínimos Obrigatórios)

Todo resultado emitido sob `QG-2` deve conter, no mínimo, os **15 campos obrigatórios** abaixo. A omissão de qualquer um dos 15 campos dispara rejeição *fail-closed* imediata:

<!-- BEGIN: QUANTUM-JOB-RESULT-MIN-FIELDS -->
| # | Campo Mínimo | Tipo | Origem / Vínculo | Regra *Fail-Closed* |
| --- | --- | --- | --- | --- |
| `01` | `job_id` | `string` (não vazio) | `QG-2` | Identificador único da execução concluída ou abortada. |
| `02` | `request_hash` | `string` (SHA-256 hex 64) | `QG-2` | Digest SHA-256 canônico do `QUANTUM_JOB_REQUEST` original. |
| `03` | `backend_class` | `string` (enum 4 estados) | `QNT-02` / `QG-I02` | Um dos 4 estados fechados; jamais promove simulado a hardware. |
| `04` | `execution_regime` | `string` | `quantum-execution-envelope.schema.json` | Regime efetivamente executado, estritamente consistente com `backend_class`. |
| `05` | `provider` | `string` | `quantum-execution-envelope.schema.json` | Adaptador de provedor compatível com `execution_regime`. |
| `06` | `backend_name` | `string` (não vazio) | `quantum-execution-envelope.schema.json` | Nome explícito do backend/simulador/QPU utilizado. |
| `07` | `sdk_version` | `string` (não vazio) | `quantum-execution-envelope.schema.json` | Versão exata e fixada do SDK utilizado. |
| `08` | `circuit_ir_format` | `string` (`openqasm3` \| `qir`) | `quantum-execution-envelope.schema.json` | Formato canônico do circuito efetivamente executado. |
| `09` | `circuit_hash` | `string` (SHA-256 hex 64) | `quantum-execution-envelope.schema.json` | SHA-256 do circuito executado (deve corresponder ao envelope). |
| `10` | `shots` | `integer` (`>= 1`) | `quantum-execution-envelope.schema.json` | Quantidade real de shots executados (`<= budget.max_shots`). |
| `11` | `noise_model_applied` | `boolean` | `quantum-execution-envelope.schema.json` | `false` em `local_aer_ideal`; obrigatoriamente `true` em `local_aer_noisy`, `ibm_quantum_qpu` e `azure_quantum_qpu`. |
| `12` | `calibration_timestamp` | `string (RFC 3339) \| null` | `quantum-execution-envelope.schema.json` | Não nulo (RFC 3339) sempre que `execution_regime` for ruidoso ou QPU real. |
| `13` | `authority_eligible` | `boolean` (`const: false`) | `QG2-I01` / `QG-I10` / `quantum-execution-envelope.schema.json` | Deve ser estritamente `false`; qualquer valor diferente causa rejeição imediata. |
| `14` | `timing_breakdown` | `object` (`QNT-08`) | `ARKHE-QGEN-BENCHMARK-PROTOCOL-v0.1` | Deve conter as 5 parcelas (`T_preparação`, `T_codificação`, `T_execução`, `T_mitigação`, `T_pós-processamento`) e `T_total` igual à soma exata. |
| `15` | `provenance_signature` | `object` | `quantum-execution-envelope.schema.json` | Contém `algorithm` (`sha256-envelope-digest-v1` \| `ed25519` \| `ml-dsa-65`), `payload_sha256`, `signature_hex`, `signer_id` e `signed_at`. |
<!-- END: QUANTUM-JOB-RESULT-MIN-FIELDS -->

Campos complementares recomendados (sem substituir nenhum dos 15 campos mínimos): `seed`, `classical_fallback_used` (`boolean`), `outcome_status` (incluindo os 7 estados negativos de `ARKHE-QGEN-BENCHMARK-PROTOCOL-v0.1`) e `payload` (métricas observacionais não autoritativas).

---

## 8. Política de Fallback Clássico Obrigatório (`QG-I09`)

1. Todo serviço ou experimento que interaja com o plano `QG-2` deve manter um caminho clássico determinístico (`classical_fallback_ref`) capaz de concluir a tarefa com integridade funcional sem acesso a QPU nem a simulador quântico.
2. Diante de fila excessiva, erro de calibração, indisponibilidade de provedor, estouro de orçamento (`QNT-07`) ou violação de envelope (`QNT-03`/`QNT-04`), o orquestrador deve:
   - abortar o job quântico em modo *fail-closed*;
   - acionar imediatamente o `classical_fallback_ref`;
   - registrar o desfecho `BACKEND_UNAVAILABLE_FALLBACK_USED` no protocolo de benchmark sem ocultar o evento.
3. É estritamente proibido introduzir dependência crítica (em boot, consenso, verificação criptográfica, contenção ou governança) sobre qualquer backend quântico.

---

## 9. Critérios de Aceitação e Bloqueios Abertos

### 9.1 Critérios de Aceitação (`QG2-AT-001..QG2-AT-008`)

- `QG2-AT-001`: Cobertura completa e rastreável de `QNT-01..QNT-08`.
- `QG2-AT-002`: Definição fechada dos 4 estados de backend (`CLASSICAL_SIMULATOR`, `QUANTUM_INSPIRED_CLASSICAL`, `QUANTUM_HARDWARE`, `HYBRID_QUANTUM_CLASSICAL`).
- `QG2-AT-003`: Mapeamento *read-only* integral para `execution_regime` de `schemas/quantum-execution-envelope.schema.json` (`iY9itmBSEs0`).
- `QG2-AT-004`: Especificação de `QUANTUM_JOB_REQUEST` com fallback clássico obrigatório (`QG-I09`).
- `QG2-AT-005`: Especificação de `QUANTUM_JOB_RESULT` com exatamente 15 campos mínimos obrigatórios.
- `QG2-AT-006`: Rejeição *fail-closed* de confusão entre `CLASSICAL_SIMULATOR` e `QUANTUM_HARDWARE` (`QG-I02`).
- `QG2-AT-007`: Integração normativa direta com `ARKHE-QGEN-BENCHMARK-PROTOCOL-v0.1` para o gate `QNT-08`.
- `QG2-AT-008`: Preservação inalterada de `QUANTUM_EXPERIMENTS=NOT_AUTHORIZED`, `QUANTUM_ADVANTAGE=NOT_DEMONSTRATED` e `FREEZE=NOT_AUTHORIZED`.

### 9.2 Bloqueios Abertos (`QG2-B01..QG2-B04`)

- `QG2-B01`: Execução experimental permanece bloqueada (`QUANTUM_EXPERIMENTS=NOT_AUTHORIZED`) até aprovação formal de governança e orçamento.
- `QG2-B02`: Acesso a QPU física real permanece bloqueado (`HARDWARE_ACCESS=NOT_AUTHORIZED`).
- `QG2-B03`: Vantagem quântica permanece não demonstrada (`QUANTUM_ADVANTAGE=NOT_DEMONSTRATED`) até evidência reproduzida em hardware real sob `QNT-08`.
- `QG2-B04`: Congelamento normativo permanece bloqueado (`FREEZE=NOT_AUTHORIZED`) até conclusão da revisão integrada de todos os marcos `QG-*`.

---

## 10. Estado Final Normativo (Travas Obrigatórias)

<!-- BEGIN: QG-2-FINAL-STATE -->
```text
DOCUMENT_ID=ARKHE-QGEN-QUANTUM-EXPERIMENT-CONTRACT-v0.1
MILESTONE=QG-2
STATUS=SPECIFICATION_DRAFT
ENVELOPE_SCHEMA_REF=schemas/quantum-execution-envelope.schema.json
ENVELOPE_SCHEMA_MODE=READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS
ENVELOPE_LOOP_ID=iY9itmBSEs0
BENCHMARK_PROTOCOL_REF=ARKHE-QGEN-BENCHMARK-PROTOCOL-v0.1
AUTHORITY_ELIGIBLE=false
CLASSICAL_FALLBACK=MANDATORY_QG_I09
QUANTUM_EXPERIMENTS=NOT_AUTHORIZED
QUANTUM_ADVANTAGE=NOT_DEMONSTRATED
HARDWARE_ACCESS=NOT_AUTHORIZED
BENCHMARK_RUNS=NOT_EXECUTED
IMPLEMENTATION=NOT_AUTHORIZED
FREEZE=NOT_AUTHORIZED
```
<!-- END: QG-2-FINAL-STATE -->
