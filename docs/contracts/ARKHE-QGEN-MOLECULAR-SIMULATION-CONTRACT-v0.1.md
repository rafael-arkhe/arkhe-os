# Contrato Normativo de Simulação Molecular — `ARKHE-QGEN-MOLECULAR-SIMULATION-CONTRACT-v0.1`

> **AVISO EPISTÊMICO E TRAVAS NORMATIVAS ESTRITAS (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-QGEN-MOLECULAR-SIMULATION-CONTRACT-v0.1`
> - **Fase / Escopo QGEN:** `QG-3` / `QG-4` (*Modelagem Molecular Clássica, Espaço Ativo, Fronteira Híbrida VQE e Grafo de Conhecimento Interdomínio*)
> - **Versão:** `v0.1.0 · SPECIFICATION_DRAFT`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Contrato Complementar (`QG-1`):** `docs/contracts/ARKHE-QGEN-GENOMICS-PIPELINE-CONTRACT-v0.1.md`
> - **Fronteira Reconciliada (Não-Duplicação):** `rafael-arkhe/arkhe-chain/cognition/arkhe-cognition-sdk/src/genomic_eval.rs` (`GEN-I2`)
> - **Travas Obrigatórias de Status:**
>   - `CLASSICAL_BASELINE=NOT_IMPLEMENTED`
>   - `MOLECULAR_SIMULATION=NOT_AUTHORIZED`
>   - `IMPLEMENTATION=NOT_AUTHORIZED`
>   - `QUANTUM_ADVANTAGE=NOT_ESTABLISHED`
>   - `TESTS=NOT_RUN`
>   - `FREEZE=NOT_AUTHORIZED`

---

## 1. Propósito e Axiomas Epistêmicos Inegociáveis (`QG-I01`, `QG-I07`, Escala Fragmento)

Este documento formaliza o contrato normativo e *fail-closed* para modelagem e simulação molecular (`QG-3`/`QG-4`) na trilha `ARKHE-QGEN`, disciplinando o uso de métodos de química quântica clássica (`Hartree–Fock`, `DFT`, `Coupled Cluster`, redução em espaço ativo), a fronteira de métodos híbridos quântico-clássicos (`VQE`), o contrato canônico `MOLECULAR_MODEL` (15 campos mínimos obrigatórios) e a tipagem estrita das arestas do *Cross-Domain Knowledge Graph*.

Enquanto permanecerem ativas as travas `CLASSICAL_BASELINE=NOT_IMPLEMENTED`, `MOLECULAR_SIMULATION=NOT_AUTHORIZED`, `IMPLEMENTATION=NOT_AUTHORIZED`, `QUANTUM_ADVANTAGE=NOT_ESTABLISHED`, `TESTS=NOT_RUN` e `FREEZE=NOT_AUTHORIZED`, este contrato **não autoriza** execução de simulação molecular em produção, alegação de vantagem quântica, inferência clínica/terapêutica ou síntese biológica autônoma.

### 1.1 Três Axiomas Epistêmicos Obrigatórios

1. **`QG-I01` (Objetos Distintos):**
   Um conjunto de leituras genômicas (`GENOMIC_DATASET`), um conjunto de variantes (`GENOMIC_VARIANT_SET`), um gene, um transcrito de RNA, uma proteína dobrada e um modelo eletrônico/molecular (`MOLECULAR_MODEL`) são **objetos distintos** com semânticas, sistemas de coordenadas e regimes de erro independentes. É estritamente proibido colapsar ou substituir um objeto por outro sem travessia explícita e tipada no *Cross-Domain Knowledge Graph*.
2. **Regra Estrita de Escala (`fragmento ≠ cromossomo/célula/organismo`):**
   Cálculos de estrutura eletrônica clássicos (`Hartree–Fock`, `DFT`, `Coupled Cluster`, espaço ativo) ou híbridos (`VQE`) aplicam-se exclusivamente a um **fragmento molecular delimitado** (ex.: sítio ativo, cofator, complexo ligante-resíduos sob condições de contorno especificadas). É estritamente proibido extrapolar energia eletrônica ou afinidade estimada de um fragmento para estabilidade de cromossomo, comportamento de célula ou desfecho de organismo completo (`fragmento ≠ cromossomo/célula/organismo`).
3. **`QG-I07` (Correlação ≠ Causalidade Biológica):**
   Correlação estatística, pontuação computacional *in silico*, diferença de energia livre estimada ou caminho hipotético em grafo de conhecimento **jamais** constituem causalidade biológica (`correlação ≠ causalidade biológica`). Nenhuma relação correlacional ou estimativa computacional pode ser promovida a causalidade biológica sem `EXPERIMENTAL_EVIDENCE` independente e verificável.

### 1.2 Critério Global de Aceitação de Modelo Molecular (*Fail-Closed*)

```text
ACCEPT_MOLECULAR_MODEL = Schema15FieldsValid ∧ FragmentScopeBound ∧ ClassicalBaselineDeclared ∧ ActiveSpaceSpecified ∧ KnowledgeGraphEdgesTyped ∧ CorrelationNotPromotedToCausality ∧ StatusLocksPreserved
```

- Qualquer predicado avaliado como `FALSE` ou `INDETERMINATE` resulta em rejeição imediata em modo *fail-closed* (`REJECT`).

---

## 2. Cobertura Normativa de Simulação Molecular (`MOL-01..08`)

<!-- BEGIN: MOL-COVERAGE -->
| ID | Domínio Normativo | Regra Normativa Obrigatória | Axioma / Fronteira Vinculada | Condição de Falha (*Fail-Closed*) |
| --- | --- | --- | --- | --- |
| `MOL-01` | **Delimitação Estrita do Fragmento Molecular** | Toda modelagem declara explicitamente coordenadas atômicas, carga líquida, multiplicidade de spin, condições de contorno e escopo estrito de fragmento (`fragmento ≠ cromossomo/célula/organismo`). | `fragmento ≠ cromossomo/célula/organismo` | Tentativa de declarar escopo de cromossomo, célula ou organismo em um `MOLECULAR_MODEL` resulta em `REJECT`. |
| `MOL-02` | **Baseline Clássico Obrigatório (`Hartree–Fock`, `DFT`, `Coupled Cluster`)** | Nenhum método híbrido é avaliado sem especificação e referência a baseline clássico reproduzível (`Hartree–Fock`, `DFT` com funcional fixado, ou `Coupled Cluster`, ex.: `CCSD(T)`) e conjunto de base (*basis set*) declarado; status atual `CLASSICAL_BASELINE=NOT_IMPLEMENTED`. | `CLASSICAL_BASELINE=NOT_IMPLEMENTED` | Ausência de `basis_set`, omissão de método clássico de referência ou alegação prematura de baseline implementado resulta em `REJECT`. |
| `MOL-03` | **Redução em Espaço Ativo (*Active Space*)** | Quando utilizada redução de espaço ativo, o contrato exige especificação explícita do número de elétrons ativos, orbitais ativos, critério de seleção orbital, Hamiltoniano efetivo e limite de erro de truncamento. | `QG-I01` | Uso implícito ou não parametrizado de espaço ativo sem orçamento de truncamento resulta em `REJECT`. |
| `MOL-04` | **Fronteira de Métodos Híbridos (`VQE`)** | Execuções híbridas baseadas em `VQE` (*Variational Quantum Eigensolver*) exigem declaração de mapeamento férmion-qubit, ansatz, profundidade de circuito, orçamento de *shots*, modelo de ruído e comparação honesta contra baseline clássico, preservando `QUANTUM_ADVANTAGE=NOT_ESTABLISHED`. | `QUANTUM_ADVANTAGE=NOT_ESTABLISHED` | Alegação de vantagem quântica não demonstrada ou `VQE` sem `classical_baseline_ref` e especificação de ruído resulta em `REJECT`. |
| `MOL-05` | **Contrato Canônico `MOLECULAR_MODEL` (15 Campos)** | Todo modelo molecular serializado deve conter integralmente os **15 campos mínimos obrigatórios** da Seção 4, com digest criptográfico `SHA-256` e limite de incerteza explícito. | `QG-I01` | Ausência ou vacuidade de qualquer um dos 15 campos mínimos resulta em `REJECT`. |
| `MOL-06` | **Tipagem Estrita do *Cross-Domain Knowledge Graph*** | A ligação entre dados genômicos (`QG-1`) e modelos moleculares (`QG-3`/`QG-4`) só pode ocorrer pela cadeia tipada fechada `GENOMIC_VARIANT -> GENE -> RNA -> PROTEIN -> MOLECULAR_STRUCTURE -> INTERACTION -> EXPERIMENTAL_EVIDENCE`, sendo proibida qualquer aresta sem tipo. | `QG-I01` | Aresta sem tipo (`edge_type` ausente/vazio/desconhecido) ou salto implícito não declarado resulta em `REJECT`. |
| `MOL-07` | **Bloqueio Anti-Salto Causal e Anti-Extrapolação** | É proibido promover correlação computacional/estatística para causalidade biológica (`QG-I07`) sem `EXPERIMENTAL_EVIDENCE` independente, bem como extrapolar resultado de fragmento para cromossomo, célula ou organismo. | `QG-I07`, `fragmento ≠ cromossomo/célula/organismo` | Promoção de `CORRELATIONAL`/`COMPUTATIONAL_ESTIMATE` para `CAUSAL_BIOLOGICAL` ou extrapolação fragmento -> organismo resulta em `REJECT`. |
| `MOL-08` | **Governança e Bloqueio de Autorização Operacional** | Resultados de simulação molecular são estritamente informacionais/hipotéticos sob `MOLECULAR_SIMULATION=NOT_AUTHORIZED` e `IMPLEMENTATION=NOT_AUTHORIZED`, nunca autorizando decisão clínica, prescrição ou síntese biológica autônoma; `genomic_eval` (`arkhe-chain`) não é duplicado nem sobrecarregado com simulação molecular. | `MOLECULAR_SIMULATION=NOT_AUTHORIZED`, `IMPLEMENTATION=NOT_AUTHORIZED` | Remoção de travas de status ou acoplamento de saída molecular a liberação automática de efeito resulta em `REJECT`. |
<!-- END: MOL-COVERAGE -->

---

## 3. Matriz Comparativa: Métodos Clássicos vs. Híbridos (`VQE`)

<!-- BEGIN: METHODS-MATRIX -->
| Método | Classe | Escopo de Aplicação (Fragmento) | Características e Limitações Normativas | Requisito *Fail-Closed* |
| --- | --- | --- | --- | --- |
| `Hartree–Fock` | Clássico (campo médio) | Ponto de partida determinístico de orbitais moleculares para fragmentos delimitados. | Não captura correlação eletrônica dinâmica ou estática; serve como referência inicial e gerador de orbitais, nunca como verdade química final isolada. | Deve declarar `basis_set`, convergência SCF e limite de erro; proibido tratar energia HF isolada como prova biológica. |
| `DFT` | Clássico (*Density Functional Theory*) | Geometrias e energias relativas de fragmentos moleculares moderados. | Sensível à escolha do funcional de troca-correlação e dispersão; falha em sistemas fortemente correlacionados sem correção explícita. | Deve fixar funcional exato, grade de integração e `basis_set`; funcional omitido resulta em `REJECT`. |
| `Coupled Cluster` | Clássico (alta acurácia, ex.: `CCSD`, `CCSD(T)`) | Referência clássica de alta precisão para fragmentos pequenos e calibração de espaço ativo. | Escalonamento computacional elevado; referência obrigatória de comparação antes de reivindicar benefício de abordagens híbridas. | Deve declarar nível de truncamento (`CCSD`/`CCSD(T)`) e `basis_set`; permanece em `CLASSICAL_BASELINE=NOT_IMPLEMENTED`. |
| `Espaço Ativo` | Redução de modelo (acoplamento clássico-quântico) | Subespaço de elétrons e orbitais quimicamente relevantes de um fragmento molecular. | Introduz erro de truncamento dependente da escolha de orbitais ativos e do tratamento do ambiente externo (embedding). | Deve declarar `(n_electrons, n_orbitals)`, método de seleção orbital e cota de erro de truncamento. |
| `VQE` | Híbrido quântico-clássico (*Variational Quantum Eigensolver*) | Estimativa variacional de estado fundamental sobre Hamiltoniano reduzido em espaço ativo de fragmento. | Sujeito a ruído de porta/leitura, *barren plateaus*, variância finita de *shots* e erro de ansatz; **não** estabelece vantagem quântica (`QUANTUM_ADVANTAGE=NOT_ESTABLISHED`). | Exige `classical_baseline_ref`, ansatz, mapeamento férmion-qubit, orçamento de *shots* e modelo de ruído; sem isso, `REJECT`. |
<!-- END: METHODS-MATRIX -->

---

## 4. Contrato Canônico `MOLECULAR_MODEL` (15 Campos Mínimos Obrigatórios)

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

---

## 5. *Cross-Domain Knowledge Graph* e Tipagem Explícita de Arestas

Para preservar estritamente `QG-I01` (objetos distintos) e `QG-I07` (correlação ≠ causalidade biológica), a travessia interdomínio entre genômica (`QG-1`) e modelagem molecular (`QG-3`/`QG-4`) obedece à cadeia canônica fechada:

```text
GENOMIC_VARIANT -> GENE -> RNA -> PROTEIN -> MOLECULAR_STRUCTURE -> INTERACTION -> EXPERIMENTAL_EVIDENCE
```

### 5.1 Vocabulário Fechado de Arestas Tipadas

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

### 5.2 Regras Operacionais *Fail-Closed* do Grafo Interdomínio

1. **Proibição de Arestas sem Tipo:** toda aresta no *Cross-Domain Knowledge Graph* deve declarar `source_type`, `target_type`, `edge_type` (pertencente exclusivamente ao vocabulário fechado da tabela acima), `epistemic_claim_level` e `evidence_ref`. Qualquer aresta com `edge_type` ausente, vazio, `null`, `"UNTYPED"` ou fora do vocabulário fechado é rejeitada em modo *fail-closed*.
2. **Proibição de Promoção de Correlação para Causalidade Biológica (`QG-I07`):** nenhuma aresta ou caminho com nível `CORRELATIONAL` ou `COMPUTATIONAL_ESTIMATE` pode ser promovido para `CAUSAL_BIOLOGICAL` sem um nó `EXPERIMENTAL_EVIDENCE` independente e verificado; tentativas de promoção disparam `FAIL_CLOSED`.
3. **Proibição de Extrapolação Fragmento → Cromossomo/Célula/Organismo:** qualquer aresta ou alegação que projete propriedades de `MOLECULAR_STRUCTURE` ou `FRAGMENT` diretamente sobre `CHROMOSOME`, `CELL` ou `ORGANISM` viola a regra `fragmento ≠ cromossomo/célula/organismo` e dispara `FAIL_CLOSED`.

---

## 6. Reconciliação com `QG-1` e Fronteira com `genomic_eval` (`arkhe-chain`)

- O contrato `ARKHE-QGEN-GENOMICS-PIPELINE-CONTRACT-v0.1` (`QG-1`) governa exclusivamente dados genômicos (`GENOMIC_DATASET`, `GENOMIC_VARIANT_SET`) e delega a avaliação determinística de sequência e a regra de desempate `GEN-I2` ao módulo `genomic_eval` em `rafael-arkhe/arkhe-chain/cognition/arkhe-cognition-sdk/src/genomic_eval.rs`.
- Este contrato (`QG-3`/`QG-4`) **não** duplica `genomic_eval`, **não** reutiliza `genomic_eval` como motor de simulação molecular e mantém a fronteira estrita `QG-I01` entre sequências/variantes e modelos moleculares de fragmentos.

---

## 7. Critérios de Verificação (`QG34-T001..QG34-T008`)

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
