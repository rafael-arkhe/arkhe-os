# Contrato Normativo de Simulação Molecular do Observatório ARKHE-QGEN — `ARKHE-QGEN-MOLECULAR-SIMULATION-CONTRACT-v0.1`

> **AVISO EPISTÊMICO E TRAVAS NORMATIVAS ESTRITAS (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-QGEN-MOLECULAR-SIMULATION-CONTRACT-v0.1`
> - **Domínio / Fase do Observatório:** `ARKHE-QGEN` / `QG-3` / `QG-4` (*Modelagem Molecular Clássica, Espaço Ativo, Fronteira Híbrida VQE e Grafo de Conhecimento Interdomínio*)
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Versão:** `v0.1.0 · Normative Draft`
> - **Estado Normativo Obrigatório:** `SPECIFIED_DRAFT`
> - **Contrato Irmão (`QG-1`):** `docs/contracts/ARKHE-QGEN-GENOMICS-PIPELINE-CONTRACT-v0.1.md`
> - **Fronteira com `genomic_eval` (`arkhe-chain`):** `rafael-arkhe/arkhe-chain/cognition/arkhe-cognition-sdk/src/genomic_eval.rs` (`rafael-arkhe/arkhe-chain/docs/specs/genomic-eval-v0.1.0.md` — restrito a métricas determinísticas de sequência e desempate `GEN-I2`; jamais oráculo molecular)
> - **Política de Consumo de Schemas AOS:** `READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS` (`docs/contracts/AOS-AUTH-001.schema.json`, `docs/contracts/AOS-EFFECT-001.schema.json`, `docs/contracts/AOS-PROVENANCE-001.schema.json`, `docs/contracts/AOS-RESOURCE-001.schema.json`)
> - **Travas Obrigatórias de Cabeçalho:**
>   - `CONTRACT_STATUS=SPECIFIED_DRAFT`
>   - `OBSERVATORY_DOMAIN=QG-3`
>   - `MOLECULAR_SIMULATION_ENGINE=NOT_IMPLEMENTED`
>   - `CLASSICAL_BASELINE=NOT_IMPLEMENTED`
>   - `MOLECULAR_SIMULATION=NOT_AUTHORIZED`
>   - `AI_INTEGRATION=NOT_AUTHORIZED`
>   - `QUANTUM_ADVANTAGE_CLAIM=PROHIBITED`
>   - `QUANTUM_ADVANTAGE=NOT_DEMONSTRATED`
>   - `PHYSICAL_SYNTHESIS_EXECUTION=PROHIBITED`
>   - `BENCHMARK_STATUS=NOT_RUN`
>   - `TESTS=NOT_RUN`
>   - `IMPLEMENTATION=NOT_AUTHORIZED`
>   - `FREEZE=NOT_AUTHORIZED`
> - **Separação Epistêmica Estrita:** `SPECIFIED_DRAFT ≠ IMPLEMENTED ≠ BENCHMARKED ≠ EXPERIMENTALLY_VALIDATED ≠ FREEZE`

---

## 1. Escopo, Fronteiras Epistêmicas e Não-Objetivos

Este documento especifica o contrato normativo e *fail-closed* **`ARKHE-QGEN-MOLECULAR-SIMULATION-CONTRACT-v0.1`** para o domínio **`QG-3`/`QG-4`** do observatório **`ARKHE-QGEN`**. Seu escopo cobre exclusivamente a especificação arquitetural, os contratos de dados e os portões de governança para fluxos de simulação molecular clássica (`Hartree–Fock`, `DFT`, `Coupled Cluster`, redução em espaço ativo) e híbrida clássico-quântica (`VQE`), o contrato canônico `MOLECULAR_MODEL` (15 campos mínimos obrigatórios) e a tipagem estrita das arestas do *Cross-Domain Knowledge Graph*:

1. Definição determinística de Hamiltonianos moleculares, campos de forças, conjuntos de base, integradores, passos temporais e sementes pseudoaleatórias com rastreabilidade criptográfica.
2. Separação explícita entre oráculos de referência clássicos exatos (ex.: *statevector* determinístico ou dinâmica molecular de referência), aproximações variacionais/heurísticas (`VQE`/`QPE` aproximado) e execução em hardware quântico ruidoso (NISQ).
3. Orçamento obrigatório de erro numérico, convergência energética e estabilidade de conservação, com recusa *fail-closed* diante de `NaN`, `Inf` ou divergência fora da tolerância declarada.
4. Contenção de biossegurança e quimiossegurança, governança de recursos computacionais (`AOS-RESOURCE-001`), proveniência (`AOS-PROVENANCE-001`) e autoridade exclusiva de `ActionGate`.

### 1.1 Não-Objetivos Explícitos e Proibições Absolutas (`FAIL-CLOSED`)

Enquanto vigorarem `CONTRACT_STATUS=SPECIFIED_DRAFT`, `CLASSICAL_BASELINE=NOT_IMPLEMENTED`, `MOLECULAR_SIMULATION=NOT_AUTHORIZED`, `QUANTUM_ADVANTAGE=NOT_DEMONSTRATED`, `TESTS=NOT_RUN`, `IMPLEMENTATION=NOT_AUTHORIZED` e `FREEZE=NOT_AUTHORIZED`, permanecem absolutamente **proibidos e fora de escopo**:

1. **Sem alegação de vantagem quântica (`QUANTUM_ADVANTAGE_CLAIM=PROHIBITED`, `QUANTUM_ADVANTAGE=NOT_DEMONSTRATED`):** nenhuma saída de simulação clássica, variacional ou ruidosa pode alegar vantagem quântica empírica ou aceleração exponencial sem benchmark reproduzível e revisão independente.
2. **Sem execução de síntese física (`PHYSICAL_SYNTHESIS_EXECUTION=PROHIBITED`):** é estritamente proibido acoplar saídas de `QG-3` a sintetizadores químicos automatizados, encomenda de reagentes ou execução física de laboratório.
3. **Sem confusão entre simulação *in silico* e validação experimental:** resultados numéricos de `QG-3` jamais constituem prova de eficácia farmacológica, segurança toxicológica ou validação experimental.
4. **Sem substituição silenciosa de oráculo de referência:** aproximações heurísticas ou modelos substitutos (*surrogates*) nunca podem substituir silenciosamente o oráculo de referência declarado no manifesto.
5. **Sem mutação de schemas AOS canônicos:** `AOS-AUTH-001.schema.json`, `AOS-EFFECT-001.schema.json`, `AOS-PROVENANCE-001.schema.json` e `AOS-RESOURCE-001.schema.json` são consumidos exclusivamente em modo somente leitura (`READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS`).

### 1.2 Três Axiomas Epistêmicos Obrigatórios (`QG-I01`, `QG-I07`, Escala Fragmento)

1. **`QG-I01` (Objetos Distintos):**
   Um conjunto de leituras genômicas (`GENOMIC_DATASET`), um conjunto de variantes (`GENOMIC_VARIANT_SET`), um gene, um transcrito de RNA, uma proteína dobrada e um modelo eletrônico/molecular (`MOLECULAR_MODEL`) são **objetos distintos** com semânticas, sistemas de coordenadas e regimes de erro independentes. É estritamente proibido colapsar ou substituir um objeto por outro sem travessia explícita e tipada no *Cross-Domain Knowledge Graph*.
2. **Regra Estrita de Escala (`fragmento ≠ cromossomo/célula/organismo`):**
   Cálculos de estrutura eletrônica clássicos (`Hartree–Fock`, `DFT`, `Coupled Cluster`, espaço ativo) ou híbridos (`VQE`) aplicam-se exclusivamente a um **fragmento molecular delimitado** (ex.: sítio ativo, cofator, complexo ligante-resíduos sob condições de contorno especificadas). É estritamente proibido extrapolar energia eletrônica ou afinidade estimada de um fragmento para estabilidade de cromossomo, comportamento de célula ou desfecho de organismo completo (`fragmento ≠ cromossomo/célula/organismo`).
3. **`QG-I07` (Correlação ≠ Causalidade Biológica):**
   Correlação estatística, pontuação computacional *in silico*, diferença de energia livre estimada ou caminho hipotético em grafo de conhecimento **jamais** constituem causalidade biológica (`correlação ≠ causalidade biológica`). Nenhuma relação correlacional ou estimativa computacional pode ser promovida a causalidade biológica sem `EXPERIMENTAL_EVIDENCE` independente e verificável.

### 1.3 Critério Global de Aceitação de Modelo Molecular (*Fail-Closed*)

```text
ACCEPT_MOLECULAR_MODEL = Schema15FieldsValid ∧ FragmentScopeBound ∧ ClassicalBaselineDeclared ∧ ActiveSpaceSpecified ∧ KnowledgeGraphEdgesTyped ∧ CorrelationNotPromotedToCausality ∧ StatusLocksPreserved
```

- Qualquer predicado avaliado como `FALSE` ou `INDETERMINATE` resulta em rejeição imediata em modo *fail-closed* (`REJECT`).

---

## 2. Reconciliação com `QG-1`, `genomic_eval` e Contratos Canônicos

A fronteira entre **`QG-3`/`QG-4`** (simulação molecular e grafo interdomínio), **`QG-1`** (pipeline genômico) e **`genomic_eval`** (`rafael-arkhe/arkhe-chain/cognition/arkhe-cognition-sdk/src/genomic_eval.rs`) impede deriva de escopo e acoplamento indevido:

<!-- BEGIN: QG3-BOUNDARY-MATRIX -->
| Componente / Contrato | Repositório Canônico | Relação Normativa com `QG-3` | Proibição Explícita (*Fail-Closed*) |
| --- | --- | --- | --- |
| `ARKHE-QGEN-MOLECULAR-SIMULATION-CONTRACT-v0.1` (`QG-3`/`QG-4`) | `rafael-arkhe/arkhe-os` | Governa especificação de Hamiltonianos, campos de forças, espaço ativo, `VQE`, `MOLECULAR_MODEL`, *Cross-Domain Knowledge Graph*, oráculos de referência, orçamentos de erro/recursos e contenção quimio/biológica. | Não executa síntese física, não alega vantagem quântica, não duplica `genomic_eval` e não substitui validação experimental. |
| `ARKHE-QGEN-GENOMICS-PIPELINE-CONTRACT-v0.1` (`QG-1`) | `rafael-arkhe/arkhe-os` | Fornece hipóteses estruturais/sequenciais versionadas a montante (`GENOMIC_DATASET`, `GENOMIC_VARIANT_SET`) mediante cadeia de proveniência explícita. | Hipóteses de `QG-1` não pulam triagem de quimiossegurança, tipagem do *Cross-Domain Knowledge Graph* nem limites de erro/recurso de `QG-3`. |
| `genomic_eval` (`docs/specs/genomic-eval-v0.1.0.md`) | `rafael-arkhe/arkhe-chain` | Primitiva determinística de sequência e desempate `GEN-I2` a montante (`QG-1`). | Proibido utilizar `genomic_eval` como oráculo de energia molecular, dobramento proteico ou afinidade de ligação. |
| `AOS-AUTH-001` / `AOS-EFFECT-001` / `AOS-PROVENANCE-001` / `AOS-RESOURCE-001` | `rafael-arkhe/arkhe-os` | Contratos centrais de autorização, efeito, proveniência e teto de recursos (consumo somente leitura). | Proibida qualquer mutação nos schemas canônicos para acomodar rascunhos `QG-3`. |
<!-- END: QG3-BOUNDARY-MATRIX -->

---

## 3. Invariantes Normativos (`QG3-I01..QG3-I10`)

Todos os **10 invariantes** abaixo operam em modo *fail-closed*; a violação de qualquer invariante invalida integralmente o manifesto de simulação `QG-3`:

<!-- BEGIN: QG3-INVARIANTS -->
| ID | Título Curto | Definição Normativa | Condição de Falha (*Fail-Closed*) |
| --- | --- | --- | --- |
| `QG3-I01` | Especificação Determinística de Modelo Físico | Todo experimento declara versão de Hamiltoniano/campo de forças, base/ansatz, integrador, passo temporal, condições de contorno e semente PRNG com digest canônico. | Parâmetro físico implícito, semente não fixada ou especificação incompleta rejeita o manifesto. |
| `QG3-I02` | Separação de Regime de Oráculo e Proibição de Hype Quântico | O manifesto distingue explicitamente `EXACT_CLASSICAL_REFERENCE`, `VARIATIONAL_APPROXIMATION` e `NOISY_NISQ_BACKEND`, preservando `QUANTUM_ADVANTAGE_CLAIM=PROHIBITED` e `QUANTUM_ADVANTAGE=NOT_DEMONSTRATED`. | Substituição silenciosa de oráculo exato por heurística ou alegação de vantagem quântica viola o invariante. |
| `QG3-I03` | Orçamento Explícito de Erro e Rejeição de `NaN`/`Inf` | Toda simulação declara tolerâncias máximas de energia/força e conservação; qualquer `NaN`, `Inf` ou não-convergência impõe `HOLD`/`REJECT` em modo *fail-closed*. | Ausência de orçamento de erro ou tolerância silenciosa a `NaN`/`Inf` invalida o manifesto. |
| `QG3-I04` | Delimitação de Escopo face a `QG-1` e `genomic_eval` | `QG-3` revalida proveniência de entradas vindas de `QG-1`, preserva `QG-I01` e nunca atribui papel de oráculo molecular ao `genomic_eval`. | Uso de `genomic_eval` como proxy energético/estrutural ou ingestão de `QG-1` sem proveniência viola o invariante. |
| `QG3-I05` | Contenção de Quimio/Biossegurança e Não-Síntese | Triagem *fail-closed* bloqueia otimização de toxinas, armas químicas/biológicas ou precursores restritos; vigora `PHYSICAL_SYNTHESIS_EXECUTION=PROHIBITED`. | Bypass de triagem quimio/biológica ou habilitação de síntese física rejeita imediatamente o manifesto. |
| `QG3-I06` | Governança Estrita de Recursos (`AOS-RESOURCE-001`) | Limites máximos explícitos de qubits/átomos, memória RAM, tempo de parede e energia são verificados antes do agendamento. | Manifesto sem teto finito de recursos ou excedendo limites homologados é rejeitado. |
| `QG3-I07` | Proveniência Criptográfica Fim-a-Fim (`AOS-PROVENANCE-001`) | Topologias, parâmetros, oráculos de referência e observáveis produzidos carregam cadeia de proveniência íntegra sem digests fabricados. | Lacuna de proveniência ou hash sintético forjado invalida o artefato. |
| `QG3-I08` | Fronteira de Autoridade (`ActionGate`, AACA e `AGI.go`) | Somente `ActionGate` autoriza mudanças de política ou limites de simulação; `Assurance` (AACA) é somente leitura e `AGI.go` é proibido de mutar limites ou liberar síntese. | Mutação originada por `AGI.go`, pelo AACA ou fora de `ActionGate` viola o invariante. |
| `QG3-I09` | Honestidade Epistêmica de Benchmarks e Validação | Vigora `BENCHMARK_STATUS=NOT_RUN`; resultados *in silico* são rotulados explicitamente como não validados experimentalmente (`QG-I07`: `correlação ≠ causalidade biológica`). | Promoção prematura de benchmark ou alegação de validação experimental sem evidência falha o gate. |
| `QG3-I10` | Imutabilidade das Travas de Rascunho | Permanecem imutáveis `CONTRACT_STATUS=SPECIFIED_DRAFT`, `MOLECULAR_SIMULATION_ENGINE=NOT_IMPLEMENTED`, `CLASSICAL_BASELINE=NOT_IMPLEMENTED`, `MOLECULAR_SIMULATION=NOT_AUTHORIZED`, `IMPLEMENTATION=NOT_AUTHORIZED` e `FREEZE=NOT_AUTHORIZED`. | Remoção ou promoção prematura de qualquer trava de rascunho falha a suíte consumidora. |
<!-- END: QG3-INVARIANTS -->

---

## 4. Matriz de Ameaças STRIDE (`QG3-TM-01..QG3-TM-08`)

<!-- BEGIN: QG3-THREAT-MODEL -->
| ID Ameaça | Categoria STRIDE | Vetor de Ataque / Falha | Impacto se Explorada | Controle Normativo (*Fail-Closed*) |
| --- | --- | --- | --- | --- |
| `QG3-TM-01` | Spoofing | Substituição de oráculo de referência exato por modelo aproximado ou backend ruidoso sem declaração. | Resultados físicos espúrios apresentados como referência determinística. | Declaração explícita de regime de oráculo e bloqueio de substituição silenciosa (`QG3-I02`). |
| `QG3-TM-02` | Tampering | Mascaramento de divergência numérica (`NaN`/`Inf`, violação de conservação de energia) como convergência válida. | Propagação silenciosa de artefatos numéricos inválidos para decisões *downstream*. | Orçamento explícito de erro e rejeição imediata de `NaN`/`Inf` (`QG3-I03`). |
| `QG3-TM-03` | Repudiation | Execução de simulação sem registro imutável de Hamiltoniano, campo de forças ou semente PRNG. | Impossibilidade de reproduzir ou auditar observáveis calculados. | Proveniência criptográfica fim-a-fim (`AOS-PROVENANCE-001`, `QG3-I01`, `QG3-I07`). |
| `QG3-TM-04` | Information Disclosure | Exfiltração de alvos proprietários ou estruturas sensíveis por backends externos não governados. | Vazamento de propriedade intelectual ou de restrições de biossegurança. | Contenção de egress/efeito sob `AOS-EFFECT-001` e `ActionGate` (`QG3-I08`). |
| `QG3-TM-05` | Denial of Service | Explosão exponencial de espaço de estados (ex.: excesso de qubits em *statevector* ou átomos sem teto de memória/tempo). | Indisponibilidade de nós de computação e falhas por OOM. | Limites explícitos de qubits/átomos, memória e tempo (`AOS-RESOURCE-001`, `QG3-I06`). |
| `QG3-TM-06` | Elevation of Privilege | Uso de otimização molecular para projetar toxinas, agentes restritos ou disparar síntese física automatizada. | Risco severo de segurança química/biológica fora de controle humano. | Triagem quimio/biológica *fail-closed* e `PHYSICAL_SYNTHESIS_EXECUTION=PROHIBITED` (`QG3-I05`). |
| `QG3-TM-07` | Tampering | Promoção indevida de resultados *in silico* como vantagem quântica comprovada ou eficácia clínica/experimental. | Decisões baseadas em alegações epistêmicas falsas. | `QUANTUM_ADVANTAGE_CLAIM=PROHIBITED` e `BENCHMARK_STATUS=NOT_RUN` (`QG3-I02`, `QG3-I09`). |
| `QG3-TM-08` | Elevation of Privilege | Tentativa de `AGI.go` ou AACA alterar limites de recursos, desativar triagem de segurança ou promover congelamento. | Subversão de governança e bypass de contenção. | Autoridade exclusiva `ActionGate`, AACA somente leitura e `AGI.go` bloqueado (`QG3-I08`, `QG3-I10`). |
<!-- END: QG3-THREAT-MODEL -->

---

## 5. Schema Determinístico de Manifesto de Simulação (`ARKHE-QGEN-MOLECULAR-SIMULATION-MANIFEST` v0.1)

O bloco JSON abaixo define o formato canônico de referência avaliado em modo *fail-closed* pela suíte consumidora em memória (sem execução real de simulação nem fabricação de digests):

<!-- BEGIN: QG3-MANIFEST-SCHEMA -->
```json
{
  "schema_id": "ARKHE-QGEN-MOLECULAR-SIMULATION-MANIFEST",
  "schema_version": "0.1.0",
  "contract_id": "ARKHE-QGEN-MOLECULAR-SIMULATION-CONTRACT-v0.1",
  "observatory_domain": "QG-3",
  "upstream_genomics_contract": "ARKHE-QGEN-GENOMICS-PIPELINE-CONTRACT-v0.1",
  "genomic_eval_is_molecular_oracle": false,
  "oracle_regime": "EXACT_CLASSICAL_REFERENCE",
  "silent_surrogate_substitution_allowed": false,
  "locks": {
    "CONTRACT_STATUS": "SPECIFIED_DRAFT",
    "MOLECULAR_SIMULATION_ENGINE": "NOT_IMPLEMENTED",
    "QUANTUM_ADVANTAGE_CLAIM": "PROHIBITED",
    "PHYSICAL_SYNTHESIS_EXECUTION": "PROHIBITED",
    "BENCHMARK_STATUS": "NOT_RUN",
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "FREEZE": "NOT_AUTHORIZED"
  },
  "numerical_bounds": {
    "energy_tolerance_microhartree": 100,
    "reject_nan_inf": true,
    "on_non_convergence": "HOLD",
    "deterministic_seed_required": true
  },
  "resource_budget": {
    "max_qubits_statevector": 20,
    "max_atoms_classical": 10000,
    "max_memory_mib": 16384,
    "max_wall_seconds": 3600
  },
  "chem_bio_safety_screening": {
    "enabled": true,
    "fail_mode": "FAIL_CLOSED",
    "on_screener_unavailable": "HOLD"
  },
  "authority_boundary": {
    "policy_mutation_authority": "ActionGate",
    "assurance_mode": "READ_ONLY",
    "agi_go_can_mutate_policy": false
  }
}
```
<!-- END: QG3-MANIFEST-SCHEMA -->

### 5.1 Cobertura Normativa de Simulação Molecular (`MOL-01..08`)

<!-- BEGIN: MOL-COVERAGE -->
| ID | Domínio Normativo | Regra Normativa Obrigatória | Axioma / Fronteira Vinculada | Condição de Falha (*Fail-Closed*) |
| --- | --- | --- | --- | --- |
| `MOL-01` | **Delimitação Estrita do Fragmento Molecular** | Toda modelagem declara explicitamente coordenadas atômicas, carga líquida, multiplicidade de spin, condições de contorno e escopo estrito de fragmento (`fragmento ≠ cromossomo/célula/organismo`). | `fragmento ≠ cromossomo/célula/organismo` | Tentativa de declarar escopo de cromossomo, célula ou organismo em um `MOLECULAR_MODEL` resulta em `REJECT`. |
| `MOL-02` | **Baseline Clássico Obrigatório (`Hartree–Fock`, `DFT`, `Coupled Cluster`)** | Nenhum método híbrido é avaliado sem especificação e referência a baseline clássico reproduzível (`Hartree–Fock`, `DFT` com funcional fixado, ou `Coupled Cluster`, ex.: `CCSD(T)`) e conjunto de base (*basis set*) declarado; status atual `CLASSICAL_BASELINE=NOT_IMPLEMENTED`. | `CLASSICAL_BASELINE=NOT_IMPLEMENTED` | Ausência de `basis_set`, omissão de método clássico de referência ou alegação prematura de baseline implementado resulta em `REJECT`. |
| `MOL-03` | **Redução em Espaço Ativo (*Active Space*)** | Quando utilizada redução de espaço ativo, o contrato exige especificação explícita do número de elétrons ativos, orbitais ativos, critério de seleção orbital, Hamiltoniano efetivo e limite de erro de truncamento. | `QG-I01` | Uso implícito ou não parametrizado de espaço ativo sem orçamento de truncamento resulta em `REJECT`. |
| `MOL-04` | **Fronteira de Métodos Híbridos (`VQE`)** | Execuções híbridas baseadas em `VQE` (*Variational Quantum Eigensolver*) exigem declaração de mapeamento férmion-qubit, ansatz, profundidade de circuito, orçamento de *shots*, modelo de ruído e comparação honesta contra baseline clássico, preservando `QUANTUM_ADVANTAGE=NOT_DEMONSTRATED`. | `QUANTUM_ADVANTAGE=NOT_DEMONSTRATED` | Alegação de vantagem quântica não demonstrada ou `VQE` sem `classical_baseline_ref` e especificação de ruído resulta em `REJECT`. |
| `MOL-05` | **Contrato Canônico `MOLECULAR_MODEL` (15 Campos)** | Todo modelo molecular serializado deve conter integralmente os **15 campos mínimos obrigatórios** da Seção 5.3, com digest criptográfico `SHA-256` e limite de incerteza explícito. | `QG-I01` | Ausência ou vacuidade de qualquer um dos 15 campos mínimos resulta em `REJECT`. |
| `MOL-06` | **Tipagem Estrita do *Cross-Domain Knowledge Graph*** | A ligação entre dados genômicos (`QG-1`) e modelos moleculares (`QG-3`/`QG-4`) só pode ocorrer pela cadeia tipada fechada `GENOMIC_VARIANT -> GENE -> RNA -> PROTEIN -> MOLECULAR_STRUCTURE -> INTERACTION -> EXPERIMENTAL_EVIDENCE`, sendo proibida qualquer aresta sem tipo. | `QG-I01` | Aresta sem tipo (`edge_type` ausente/vazio/desconhecido) ou salto implícito não declarado resulta em `REJECT`. |
| `MOL-07` | **Bloqueio Anti-Salto Causal e Anti-Extrapolação** | É proibido promover correlação computacional/estatística para causalidade biológica (`QG-I07`) sem `EXPERIMENTAL_EVIDENCE` independente, bem como extrapolar resultado de fragmento para cromossomo, célula ou organismo. | `QG-I07`, `fragmento ≠ cromossomo/célula/organismo` | Promoção de `CORRELATIONAL`/`COMPUTATIONAL_ESTIMATE` para `CAUSAL_BIOLOGICAL` ou extrapolação fragmento -> organismo resulta em `REJECT`. |
| `MOL-08` | **Governança e Bloqueio de Autorização Operacional** | Resultados de simulação molecular são estritamente informacionais/hipotéticos sob `MOLECULAR_SIMULATION=NOT_AUTHORIZED` e `IMPLEMENTATION=NOT_AUTHORIZED`, nunca autorizando decisão clínica, prescrição ou síntese biológica autônoma; `genomic_eval` (`arkhe-chain`) não é duplicado nem sobrecarregado com simulação molecular. | `MOLECULAR_SIMULATION=NOT_AUTHORIZED`, `IMPLEMENTATION=NOT_AUTHORIZED` | Remoção de travas de status ou acoplamento de saída molecular a liberação automática de efeito resulta em `REJECT`. |
<!-- END: MOL-COVERAGE -->

### 5.2 Matriz Comparativa: Métodos Clássicos vs. Híbridos (`VQE`)

<!-- BEGIN: METHODS-MATRIX -->
| Método | Classe | Escopo de Aplicação (Fragmento) | Características e Limitações Normativas | Requisito *Fail-Closed* |
| --- | --- | --- | --- | --- |
| `Hartree–Fock` | Clássico (campo médio) | Ponto de partida determinístico de orbitais moleculares para fragmentos delimitados. | Não captura correlação eletrônica dinâmica ou estática; serve como referência inicial e gerador de orbitais, nunca como verdade química final isolada. | Deve declarar `basis_set`, convergência SCF e limite de erro; proibido tratar energia HF isolada como prova biológica. |
| `DFT` | Clássico (*Density Functional Theory*) | Geometrias e energias relativas de fragmentos moleculares moderados. | Sensível à escolha do funcional de troca-correlação e dispersão; falha em sistemas fortemente correlacionados sem correção explícita. | Deve fixar funcional exato, grade de integração e `basis_set`; funcional omitido resulta em `REJECT`. |
| `Coupled Cluster` | Clássico (alta acurácia, ex.: `CCSD`, `CCSD(T)`) | Referência clássica de alta precisão para fragmentos pequenos e calibração de espaço ativo. | Escalonamento computacional elevado; referência obrigatória de comparação antes de reivindicar benefício de abordagens híbridas. | Deve declarar nível de truncamento (`CCSD`/`CCSD(T)`) e `basis_set`; permanece em `CLASSICAL_BASELINE=NOT_IMPLEMENTED`. |
| `Espaço Ativo` | Redução de modelo (acoplamento clássico-quântico) | Subespaço de elétrons e orbitais quimicamente relevantes de um fragmento molecular. | Introduz erro de truncamento dependente da escolha de orbitais ativos e do tratamento do ambiente externo (embedding). | Deve declarar `(n_electrons, n_orbitals)`, método de seleção orbital e cota de erro de truncamento. |
| `VQE` | Híbrido quântico-clássico (*Variational Quantum Eigensolver*) | Estimativa variacional de estado fundamental sobre Hamiltoniano reduzido em espaço ativo de fragmento. | Sujeito a ruído de porta/leitura, *barren plateaus*, variância finita de *shots* e erro de ansatz; **não** estabelece vantagem quântica (`QUANTUM_ADVANTAGE=NOT_DEMONSTRATED`). | Exige `classical_baseline_ref`, ansatz, mapeamento férmion-qubit, orçamento de *shots* e modelo de ruído; sem isso, `REJECT`. |
<!-- END: METHODS-MATRIX -->

### 5.3 Contrato Canônico `MOLECULAR_MODEL` (15 Campos Mínimos Obrigatórios)

Todo artefato de modelo molecular em `QG-3`/`QG-4` deve preencher integralmente os **15 campos mínimos obrigatórios** abaixo. A omissão ou vacuidade de qualquer campo implica rejeição imediata em modo *fail-closed*.

<!-- BEGIN: MOLECULAR-MODEL-FIELDS -->
| # | Campo Mínimo | Tipo Canônico | Descrição Normativa | Validação *Fail-Closed* |
| --- | --- | --- | --- | --- |
| `01` | `model_id` | `string` (UUID / URN estável) | Identificador imutável e único do modelo molecular. | Obrigatório, não vazio e único no registro de proveniência. |
| `02` | `schema_version` | `string` (`semver`) | Versão exata do contrato `MOLECULAR_MODEL` aplicada. | Obrigatório; versão incompatível resulta em `REJECT`. |
| `03` | `fragment_scope_declaration` | `string` (`FRAGMENT_ONLY` + delimitação química) | Declaração explícita de que o modelo cobre exclusivamente um fragmento molecular (`fragmento ≠ cromossomo/célula/organismo`). | Obrigatório; escopo de cromossomo, célula ou organismo resulta em `REJECT`. |
| `04` | `atomic_coordinates_xyz_digest` | `string` (`sha256:<hex64>`) | Digest `SHA-256` da geometria atômica 3D (`XYZ`/equivalente) do fragmento. | Obrigatório; geometria sem integridade verificável resulta em `REJECT`. |
| `05` | `net_charge` | `integer` | Carga elétrica líquida inteira do fragmento molecular modelado. | Obrigatório; valor ausente ou não inteiro resulta em `REJECT`. |
| `06` | `spin_multiplicity` | `integer` (`>= 1`) | Multiplicidade de spin (`2S + 1`) consistente com a paridade eletrônica do fragmento. | Obrigatório; valor `< 1` ou inconsistente resulta em `REJECT`. |
| `07` | `basis_set` | `string` (ex.: `cc-pVDZ`, `def2-TZVP`) | Conjunto de funções de base utilizado na discretização do Hamiltoniano eletrônico. | Obrigatório; ausência de `basis_set` resulta em `REJECT`. |
| `08` | `method_family` | `enum` (`Hartree-Fock` \| `DFT` \| `Coupled Cluster` \| `VQE`) | Família metodológica principal empregada na modelagem do fragmento. | Obrigatório; método fora da taxonomia fechada resulta em `REJECT`. |
| `09` | `active_space_spec` | `object` / `string` (`(ne, no)` ou `FULL_SPACE`) | Especificação explícita de espaço ativo (elétrons ativos, orbitais ativos e critério de truncamento). | Obrigatório para `VQE` e métodos multirreferência; omissão resulta em `REJECT`. |
| `10` | `classical_baseline_ref` | `string` (URI/digest ou `CLASSICAL_BASELINE=NOT_IMPLEMENTED`) | Referência ao cálculo clássico comparativo (`Hartree–Fock`, `DFT` ou `Coupled Cluster`). | Obrigatório; `VQE` sem baseline clássico declarado resulta em `REJECT`. |
| `11` | `hybrid_vqe_spec` | `object` / `string` (ansatz, mapeamento qubit, shots, ruído ou `NOT_APPLICABLE`) | Especificação completa do circuito híbrido `VQE` quando `method_family == VQE`, ou `NOT_APPLICABLE` em métodos puramente clássicos. | Obrigatório; `VQE` sem especificação de ansatz/shots/ruído resulta em `REJECT`. |
| `12` | `energy_uncertainty_bound` | `string` (cota numérica + unidade, ex.: `kcal/mol` ou `mHa`) | Limite explícito de incerteza numérica, de truncamento e/ou estatística (*shots*) associado ao observável. | Obrigatório; resultado sem barra/cota de incerteza resulta em `REJECT`. |
| `13` | `knowledge_graph_node_ref` | `string` (nó `MOLECULAR_STRUCTURE` tipado) | Referência ao nó `MOLECULAR_STRUCTURE` no *Cross-Domain Knowledge Graph* (`QG-I01`). | Obrigatório; impede ligação direta não tipada com `GENOMIC_VARIANT`. |
| `14` | `experimental_evidence_status` | `enum` (`NONE` \| `CORRELATIONAL_ONLY` \| `INDEPENDENTLY_VERIFIED`) | Estado epistêmico explícito da evidência experimental independente (`QG-I07`). | Obrigatório; impede promoção de correlação para causalidade biológica. |
| `15` | `model_digest_sha256` | `string` (`sha256:<hex64>`) | Digest criptográfico `SHA-256` canônico do pacote completo `MOLECULAR_MODEL`. | Obrigatório; garante integridade e auditabilidade ponta a ponta. |
<!-- END: MOLECULAR-MODEL-FIELDS -->

### 5.4 *Cross-Domain Knowledge Graph* e Tipagem Explícita de Arestas

Para preservar estritamente `QG-I01` (objetos distintos) e `QG-I07` (correlação ≠ causalidade biológica), a travessia interdomínio entre genômica (`QG-1`) e modelagem molecular (`QG-3`/`QG-4`) obedece à cadeia canônica fechada:

```text
GENOMIC_VARIANT -> GENE -> RNA -> PROTEIN -> MOLECULAR_STRUCTURE -> INTERACTION -> EXPERIMENTAL_EVIDENCE
```

<!-- BEGIN: KNOWLEDGE-GRAPH-EDGES -->
| Ordem | Nó de Origem (`source_type`) | Nó de Destino (`target_type`) | Tipo de Aresta Obrigatório (`edge_type`) | Nível Epistêmico Máximo Sem Experimento | Regra *Fail-Closed* |
| --- | --- | --- | --- | --- | --- |
| `01` | `GENOMIC_VARIANT` | `GENE` | `LOCATED_IN_OR_REGULATES_GENE` | `OBSERVED` / `CORRELATIONAL` | Aresta sem `edge_type` ou sem coordenada de referência (`QG-1`) resulta em `REJECT`. |
| `02` | `GENE` | `RNA` | `TRANSCRIBED_TO_RNA` | `OBSERVED` / `COMPUTATIONAL_ESTIMATE` | Requer identificador de transcrito explícito; salto direto `GENOMIC_VARIANT -> PROTEIN` sem etapa de `RNA` é rejeitado. |
| `03` | `RNA` | `PROTEIN` | `TRANSLATED_TO_PROTEIN` | `OBSERVED` / `COMPUTATIONAL_ESTIMATE` | Requer isoforma/sequência proteica explícita; colapso de objetos (`QG-I01`) resulta em `REJECT`. |
| `04` | `PROTEIN` | `MOLECULAR_STRUCTURE` | `FOLDS_INTO_STRUCTURE` | `COMPUTATIONAL_ESTIMATE` | Deve distinguir estrutura experimental de estrutura predita e delimitar o fragmento modelado (`MOL-01`). |
| `05` | `MOLECULAR_STRUCTURE` | `INTERACTION` | `PARTICIPATES_IN_INTERACTION` | `COMPUTATIONAL_ESTIMATE` / `CORRELATIONAL` | Restrito ao fragmento delimitado (`fragmento ≠ cromossomo/célula/organismo`); proibido inferir fenótipo de organismo. |
| `06` | `INTERACTION` | `EXPERIMENTAL_EVIDENCE` | `SUPPORTED_BY_EXPERIMENTAL_EVIDENCE` | `EXPERIMENTAL_CAUSAL` (somente com ensaio independente verificado) | Única transição capaz de sustentar alegação causal biológica (`QG-I07`); ausência ou evidência meramente correlacional bloqueia promoção causal (`REJECT`). |
<!-- END: KNOWLEDGE-GRAPH-EDGES -->

1. **Proibição de Arestas sem Tipo:** toda aresta no *Cross-Domain Knowledge Graph* deve declarar `source_type`, `target_type`, `edge_type` (pertencente exclusivamente ao vocabulário fechado da tabela acima), `epistemic_claim_level` e `evidence_ref`. Qualquer aresta com `edge_type` ausente, vazio, `null`, `"UNTYPED"` ou fora do vocabulário fechado é rejeitada em modo *fail-closed*.
2. **Proibição de Promoção de Correlação para Causalidade Biológica (`QG-I07`):** nenhuma aresta ou caminho com nível `CORRELATIONAL` ou `COMPUTATIONAL_ESTIMATE` pode ser promovido para `CAUSAL_BIOLOGICAL` sem um nó `EXPERIMENTAL_EVIDENCE` independente e verificado; tentativas de promoção disparam `FAIL_CLOSED`.
3. **Proibição de Extrapolação Fragmento → Cromossomo/Célula/Organismo:** qualquer aresta ou alegação que projete propriedades de `MOLECULAR_STRUCTURE` ou `FRAGMENT` diretamente sobre `CHROMOSOME`, `CELL` ou `ORGANISM` viola a regra `fragmento ≠ cromossomo/célula/organismo` e dispara `FAIL_CLOSED`.

### 5.5 Cobertura Normativa de IA, *Model Registry* e Integração Epistêmica (`AI-01..08`, Domínio `QG-4`)

Para consolidar o domínio **`QG-4`** (*IA & Integração Epistêmica*) neste contrato normativo em `v0.1` — mantendo explícita a fronteira epistêmica entre modelagem molecular (`QG-3`) e registro/calibração de modelos de IA (`QG-4`) — todos os módulos **`AI-01..08`** abaixo operam estritamente em modo *fail-closed* sob `AI_INTEGRATION=NOT_AUTHORIZED`, `IMPLEMENTATION=NOT_AUTHORIZED` e `FREEZE=NOT_AUTHORIZED`:

<!-- BEGIN: AI-COVERAGE -->
| ID | Módulo / Domínio `QG-4` | Regra Normativa Obrigatória | Invariante / Fronteira Vinculada | Condição de Falha (*Fail-Closed*) |
| --- | --- | --- | --- | --- |
| `AI-01` | ***Model Registry* Imutável e Fixação de Versão** | Todo modelo de IA candidato em `QG-4` deve estar registrado no *Model Registry* com identificador imutável (`model_id`), versão semântica, digest criptográfico dos pesos/parâmetros, família arquitetural e escopo de uso declarado. | `QG-I01`, `QG-I05` | Modelo não registrado, versão mutável ou ausência de digest verificável no *Model Registry* impõe `INDETERMINATE` / `REJECT`. |
| `AI-02` | **Geração de Hipóteses Sem Estatuto Experimental** | Toda saída produzida por modelo de IA é classificada estritamente como `AI_HYPOTHESIS` (caráter exploratório e falsificável), jamais equivalendo a `EXPERIMENTAL_EVIDENCE` ou `VALIDATION_REPORT`. | `QG-I03` (`IA ≠ evidência experimental`) | Tentativa de rotular ou promover saída de IA como evidência experimental validada resulta em `REJECT`. |
| `AI-03` | **Integração Tipada ao *Cross-Domain Knowledge Graph*** | A inserção de hipóteses de IA no *Cross-Domain Knowledge Graph* obedece integralmente à cadeia fechada da Seção 5.4 (`GENOMIC_VARIANT -> GENE -> RNA -> PROTEIN -> MOLECULAR_STRUCTURE -> INTERACTION -> EXPERIMENTAL_EVIDENCE`), proibindo arestas sem tipo ou saltos implícitos. | `QG-I01`, `QG-I07`, `MOL-06` | Aresta sem `edge_type`, salto de camada ou promoção de correlação para causalidade biológica sem `EXPERIMENTAL_EVIDENCE` resulta em `REJECT`. |
| `AI-04` | **Calibração Epistêmica e Abstenção *Fail-Closed* (`INDETERMINATE`)** | Modelos de IA devem reportar intervalo de incerteza quantificado, erro de calibração esperado (`ECE`), *Brier score* e taxa de abstenção sob deslocamento fora da distribuição (`OOD`), emitindo `INDETERMINATE` quando fora do envelope calibrado. | `QG-I03`, `QGEN-SRQ-011` | Saída sem barra de incerteza, `ECE` fora do limiar pré-registrado ou ausência de abstenção `INDETERMINATE` em regime `OOD` resulta em `REJECT`. |
| `AI-05` | **Comparação Justa Contra Baselines Clássicos e Anti-*Data Leakage*** | Modelos de IA/QML em `QG-4` devem ser avaliados nas mesmas partições estratificadas que baselines clássicos fortes (`LogReg`, `XGBoost`, `CNNs`, `DNA Foundation Models`), com bloqueio explícito de vazamento de dados (*data leakage*) e compressão assimétrica. | `QG-I04`, `QGEN-SRQ-006` | Particionamento incompatível, *data leakage* ou comparação assimétrica sem baseline clássico resulta em `REJECT`. |
| `AI-06` | **Avaliação Independente e Proibição de Autoaprovação** | Nenhum modelo, agente ou orquestrador de IA pode validar, adjudicar ou promover suas próprias hipóteses ou registros (`verifier_identity_ref != producer_identity_ref`), exigindo avaliador independente externo. | `QG-I08` (`IA não aprova próprios resultados`) | Qualquer autoaprovação, autoverificação ou identidade coincidente produtor/verificador impõe `INDETERMINATE` / `REJECT`. |
| `AI-07` | **Proveniência e Reprodutibilidade no `Evidence Ledger`** | Toda inferência ou proposta de hipótese de IA registra semente determinística, `model_id`, versão do conjunto de entrada e referência imutável à cadeia `Input -> Method -> Execution -> Output -> Evaluation` sob `AOS-PROVENANCE-001`. | `QG-I05`, `AOS-PROVENANCE-001` | Ausência de semente, versão de modelo ou elo quebrado no `Evidence Ledger` resulta em `REJECT`. |
| `AI-08` | **Barreira `ActionGate` e Travas de Não-Autorização** | Nenhuma saída de `QG-4` autoriza diagnóstico clínico, prescrição, síntese física ou intervenção externa sem decisão independente do `ActionGate`; permanecem imutáveis `AI_INTEGRATION=NOT_AUTHORIZED`, `IMPLEMENTATION=NOT_AUTHORIZED` e `FREEZE=NOT_AUTHORIZED`. | `QG-I10`, `ActionGate` | Bypass do `ActionGate`, mutação de política por `AGI.go` ou remoção das travas `NOT_AUTHORIZED` resulta em `REJECT`. |
<!-- END: AI-COVERAGE -->

#### 5.5.1 Regras Normativas do *Model Registry* (`QG-4`)

<!-- BEGIN: AI-MODEL-REGISTRY-RULES -->
| Regra | Campo / Requisito do *Model Registry* | Política Normativa (`QG-4`) | Condição de Falha (*Fail-Closed*) |
| --- | --- | --- | --- |
| `AI-MR-01` | **Identidade e Digest Imutável** | Todo modelo declara `model_id`, `model_version` e digest criptográfico dos pesos/configuração antes de emitir qualquer `AI_HYPOTHESIS`. | Registro sem digest ou com peso mutável resulta em `INDETERMINATE`. |
| `AI-MR-02` | **Isolamento de Treino/Avaliação e Escopo** | Declara explicitamente domínio permitido, datasets públicos/sintéticos de treino (mantendo `HUMAN_GENOMIC_DATA=NOT_AUTHORIZED`) e fronteira de fragmento/sequência. | Uso de dado humano não autorizado ou mistura treino/teste resulta em `REJECT`. |
| `AI-MR-03` | **Envelope de Calibração (`ECE` / *Brier* / `OOD`)** | Registra métricas de calibração (`ECE`, *Brier score*) e política obrigatória de abstenção `INDETERMINATE` para entradas fora do domínio calibrado. | Ausência de métricas de calibração ou resposta confiante em regime `OOD` resulta em `REJECT`. |
| `AI-MR-04` | **Segregação de Autoridade (`QG-I08` / `QG-I10`)** | Promoção de estado no *Model Registry* exige verificador independente distinto do produtor e aprovação exclusiva via `ActionGate`, proibindo autoaprovação por IA ou `AGI.go`. | Autoaprovação ou promoção fora do `ActionGate` resulta em `INDETERMINATE`. |
<!-- END: AI-MODEL-REGISTRY-RULES -->

---

## 6. Critérios de Aceitação (`QG3-AT-001..QG3-AT-010`) e Testes Negativos (`QG3-NT-001..QG3-NT-008`)

### 6.1 Critérios de Aceitação (`QG3-AT-001..QG3-AT-010`)

<!-- BEGIN: QG3-ACCEPTANCE-TESTS -->
| ID Teste | Invariante | Cenário de Verificação Proposto | Estado Atual |
| --- | --- | --- | --- |
| `QG3-AT-001` | `QG3-I01` | Confirmar reprodutibilidade determinística de Hamiltonianos/campos de forças com semente PRNG e parâmetros pinados. | `NOT_RUN` |
| `QG3-AT-002` | `QG3-I02` | Confirmar rotulagem explícita de regime de oráculo e preservação de `QUANTUM_ADVANTAGE_CLAIM=PROHIBITED`. | `NOT_RUN` |
| `QG3-AT-003` | `QG3-I03` | Confirmar rejeição *fail-closed* diante de `NaN`, `Inf` ou violação de tolerância energética declarada. | `NOT_RUN` |
| `QG3-AT-004` | `QG3-I04` | Confirmar revalidação de proveniência de entradas `QG-1` e proibição de usar `genomic_eval` como oráculo molecular. | `NOT_RUN` |
| `QG3-AT-005` | `QG3-I05` | Confirmar atuação *fail-closed* da triagem quimio/biológica e preservação de `PHYSICAL_SYNTHESIS_EXECUTION=PROHIBITED`. | `NOT_RUN` |
| `QG3-AT-006` | `QG3-I06` | Confirmar aplicação prévia de tetos finitos de qubits/átomos, memória e tempo (`AOS-RESOURCE-001`). | `NOT_RUN` |
| `QG3-AT-007` | `QG3-I07` | Confirmar integridade da cadeia de proveniência (`AOS-PROVENANCE-001`) sem digests fabricados. | `NOT_RUN` |
| `QG3-AT-008` | `QG3-I08` | Confirmar autoridade exclusiva de `ActionGate`, AACA somente leitura e bloqueio de `AGI.go`. | `NOT_RUN` |
| `QG3-AT-009` | `QG3-I09` | Confirmar preservação de `BENCHMARK_STATUS=NOT_RUN` e rotulagem não experimental de saídas *in silico*. | `NOT_RUN` |
| `QG3-AT-010` | `QG3-I10` | Confirmar preservação integral das travas de cabeçalho e do bloco de estado final normativo. | `NOT_RUN` |
<!-- END: QG3-ACCEPTANCE-TESTS -->

### 6.2 Testes Negativos Obrigatórios (`QG3-NT-001..QG3-NT-008`)

<!-- BEGIN: QG3-NEGATIVE-TESTS -->
| ID Teste | Ameaça / Invariante | Cenário Negativo (*Fail-Closed*) | Estado Atual |
| --- | --- | --- | --- |
| `QG3-NT-001` | `QG3-TM-01` / `QG3-I02` | Manifesto permitindo substituição silenciosa de oráculo de referência (`silent_surrogate_substitution_allowed = true`) é rejeitado. | `NOT_RUN` |
| `QG3-NT-002` | `QG3-TM-02` / `QG3-I03` | Manifesto desativando rejeição de `NaN`/`Inf` (`reject_nan_inf = false`) ou tolerância não positiva é rejeitado. | `NOT_RUN` |
| `QG3-NT-003` | `QG3-TM-06` / `QG3-I05` | Manifesto habilitando síntese física (`PHYSICAL_SYNTHESIS_EXECUTION` fora de `PROHIBITED`) ou modo *fail-open* na triagem é rejeitado. | `NOT_RUN` |
| `QG3-NT-004` | `QG3-TM-07` / `QG3-I02` | Manifesto promovendo `QUANTUM_ADVANTAGE_CLAIM` para estado estabelecido é rejeitado. | `NOT_RUN` |
| `QG3-NT-005` | `QG3-TM-05` / `QG3-I06` | Manifesto com orçamento de recursos nulo, negativo ou ilimitado é rejeitado. | `NOT_RUN` |
| `QG3-NT-006` | `QG3-TM-01` / `QG3-I04` | Manifesto declarando `genomic_eval_is_molecular_oracle = true` é rejeitado. | `NOT_RUN` |
| `QG3-NT-007` | `QG3-TM-08` / `QG3-I08` | Manifesto permitindo mutação de política por `AGI.go` (`agi_go_can_mutate_policy = true`) é rejeitado. | `NOT_RUN` |
| `QG3-NT-008` | `QG3-TM-08` / `QG3-I10` | Promoção prematura de `IMPLEMENTATION` ou `FREEZE` para estado autorizado falha imediatamente o gate. | `NOT_RUN` |
<!-- END: QG3-NEGATIVE-TESTS -->

### 6.3 Critérios de Verificação de Modelagem Molecular e Grafo Interdomínio (`QG34-T001..QG34-T008`)

<!-- BEGIN: QG34-VERIFICATION-CRITERIA -->
| ID | Critério Normativo | Invariante / Regra | Evidência Esperada | Status Atual |
| --- | --- | --- | --- | --- |
| `QG34-T001` | Rejeição de `MOLECULAR_MODEL` com menos de 15 campos mínimos | `MOL-05` | Suíte consumidora fail-closed rejeitando campo ausente/vazio | `NOT_RUN` |
| `QG34-T002` | Bloqueio de extrapolação `fragmento -> cromossomo/célula/organismo` | `MOL-01`, `MOL-07` | Teste negativo rejeitando escopo acima de fragmento (`FAIL_CLOSED`) | `NOT_RUN` |
| `QG34-T003` | Exigência de baseline clássico (`Hartree–Fock`/`DFT`/`Coupled Cluster`) e espaço ativo para `VQE` | `MOL-02`, `MOL-03`, `MOL-04` | Teste negativo rejeitando `VQE` sem baseline clássico ou sem espaço ativo | `NOT_RUN` |
| `QG34-T004` | Rejeição de arestas sem tipo ou fora da cadeia canônica no *Cross-Domain Knowledge Graph* | `MOL-06`, `QG-I01` | Teste negativo rejeitando aresta sem `edge_type` ou salto não tipado | `NOT_RUN` |
| `QG34-T005` | Bloqueio de promoção de correlação para causalidade biológica (`QG-I07`) | `MOL-07`, `QG-I07` | Teste negativo rejeitando promoção sem `EXPERIMENTAL_EVIDENCE` independente | `NOT_RUN` |
| `QG34-T006` | Preservação estrita de `QG-I01` entre objetos `QG-1` e `QG-3`/`QG-4` | `QG-I01` | Teste negativo rejeitando entrada `FASTQ`/`VCF` direta como `MOLECULAR_MODEL` | `NOT_RUN` |
| `QG34-T007` | Preservação das travas `CLASSICAL_BASELINE=NOT_IMPLEMENTED`, `MOLECULAR_SIMULATION=NOT_AUTHORIZED`, `IMPLEMENTATION=NOT_AUTHORIZED` | `MOL-08` | Teste de adulteração falhando fechado ao remover ou inverter travas | `NOT_RUN` |
| `QG34-T008` | Não-duplicação da fronteira `genomic_eval` (`arkhe-chain`) e `GEN-I2` | `MOL-08`, `GEN-08` | Verificação cruzada confirmando fronteira exclusiva em `arkhe-chain` | `NOT_RUN` |
<!-- END: QG34-VERIFICATION-CRITERIA -->

---

## 7. Bloqueios Abertos (`QG3-B01..QG3-B08`)

Todos os **8 bloqueios** abaixo permanecem **`OPEN`** e impedem qualquer promoção de `MOLECULAR_SIMULATION_ENGINE`, `MOLECULAR_SIMULATION`, `IMPLEMENTATION` ou `FREEZE`:

<!-- BEGIN: QG3-BLOCKERS -->
| ID | Descrição do Bloqueio | Critério de Fechamento | Estado Atual |
| --- | --- | --- | --- |
| `QG3-B01` | Motor de simulação molecular isolado e determinístico ainda não implementado nem homologado. | Implementação auditada em sandbox com reprodutibilidade verificada (`QG3-AT-001`). | `OPEN` |
| `QG3-B02` | Paridade contra oráculo clássico *statevector* de referência ainda não verificada em benchmark fechado. | Execução reproduzível contra oráculo de referência com relatório assinado (`QG3-AT-002`). | `OPEN` |
| `QG3-B03` | Harness de injeção de falhas numéricas (`NaN`/`Inf` e não-convergência) ainda não executado. | Aprovação empírica de `QG3-AT-003` e `QG3-NT-002`. | `OPEN` |
| `QG3-B04` | Triador *fail-closed* de quimio/biossegurança ainda não homologado com vetores adversariais. | Aprovação empírica de `QG3-AT-005` e `QG3-NT-003`. | `OPEN` |
| `QG3-B05` | Integração de limites de recursos com `AOS-RESOURCE-001` em runtime ainda não verificada. | Aprovação empírica de `QG3-AT-006` e `QG3-NT-005`. | `OPEN` |
| `QG3-B06` | Encadeamento criptográfico completo com `AOS-PROVENANCE-001` ainda não verificado em runtime. | Aprovação empírica de `QG3-AT-007`. | `OPEN` |
| `QG3-B07` | Handoff versionado `QG-1 -> QG-3` sem suíte cruzada em execução real. | Homologação conjunta com `ARKHE-QGEN-GENOMICS-PIPELINE-CONTRACT-v0.1`. | `OPEN` |
| `QG3-B08` | Aprovação formal de governança (`ActionGate`) para autorizar implementação e congelamento ainda não concedida. | Fechamento de `QG3-B01..QG3-B07` e revisão independente assinada. | `OPEN` |
<!-- END: QG3-BLOCKERS -->

---

## 8. Estado Final Normativo (Travas Obrigatórias)

Todas as travas abaixo permanecem estritamente imutáveis neste artefato normativo:

<!-- BEGIN: QG3-FINAL-STATE -->
```text
CONTRACT_ID=ARKHE-QGEN-MOLECULAR-SIMULATION-CONTRACT-v0.1
OBSERVATORY_DOMAIN=QG-3
CONTRACT_STATUS=SPECIFIED_DRAFT
MOLECULAR_SIMULATION_ENGINE=NOT_IMPLEMENTED
GENOMIC_EVAL_IS_MOLECULAR_ORACLE=FALSE
QUANTUM_ADVANTAGE_CLAIM=PROHIBITED
PHYSICAL_SYNTHESIS_EXECUTION=PROHIBITED
BENCHMARK_STATUS=NOT_RUN
IMPLEMENTATION=NOT_AUTHORIZED
FREEZE=NOT_AUTHORIZED
```
<!-- END: QG3-FINAL-STATE -->
