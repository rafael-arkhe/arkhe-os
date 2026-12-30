# Contrato Normativo de Simulação Molecular do Observatório ARKHE-QGEN — `ARKHE-QGEN-MOLECULAR-SIMULATION-CONTRACT-v0.1`

> **AVISO EPISTÊMICO E TRAVAS NORMATIVAS ESTRITAS (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-QGEN-MOLECULAR-SIMULATION-CONTRACT-v0.1`
> - **Domínio do Observatório:** `ARKHE-QGEN` / `QG-3` (Simulação Molecular e Híbrida Clássico-Quântica Governada)
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Versão:** `v0.1.0 · Normative Draft`
> - **Estado Normativo Obrigatório:** `SPECIFIED_DRAFT`
> - **Contrato Irmão (`QG-1`):** `docs/contracts/ARKHE-QGEN-GENOMICS-PIPELINE-CONTRACT-v0.1.md`
> - **Fronteira com `genomic_eval` (`arkhe-chain`):** `rafael-arkhe/arkhe-chain/docs/specs/genomic-eval-v0.1.0.md` (restrito a métricas determinísticas de sequência e desempate `GEN-I2`; jamais oráculo molecular)
> - **Política de Consumo de Schemas AOS:** `READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS` (`docs/contracts/AOS-AUTH-001.schema.json`, `docs/contracts/AOS-EFFECT-001.schema.json`, `docs/contracts/AOS-PROVENANCE-001.schema.json`, `docs/contracts/AOS-RESOURCE-001.schema.json`)
> - **Travas Obrigatórias de Cabeçalho:**
>   - `CONTRACT_STATUS=SPECIFIED_DRAFT`
>   - `OBSERVATORY_DOMAIN=QG-3`
>   - `MOLECULAR_SIMULATION_ENGINE=NOT_IMPLEMENTED`
>   - `QUANTUM_ADVANTAGE_CLAIM=PROHIBITED`
>   - `PHYSICAL_SYNTHESIS_EXECUTION=PROHIBITED`
>   - `BENCHMARK_STATUS=NOT_RUN`
>   - `IMPLEMENTATION=NOT_AUTHORIZED`
>   - `FREEZE=NOT_AUTHORIZED`
> - **Separação Epistêmica Estrita:** `SPECIFIED_DRAFT ≠ IMPLEMENTED ≠ BENCHMARKED ≠ EXPERIMENTALLY_VALIDATED ≠ FREEZE`

---

## 1. Escopo, Fronteiras Epistêmicas e Não-Objetivos

Este documento especifica o contrato normativo e *fail-closed* **`ARKHE-QGEN-MOLECULAR-SIMULATION-CONTRACT-v0.1`** para o domínio **`QG-3`** do observatório **`ARKHE-QGEN`**. Seu escopo cobre exclusivamente a especificação arquitetural e os portões de governança para fluxos de simulação molecular clássica e híbrida clássico-quântica:

1. Definição determinística de Hamiltonianos moleculares, campos de forças, conjuntos de base, integradores, passos temporais e sementes pseudoaleatórias com rastreabilidade criptográfica.
2. Separação explícita entre oráculos de referência clássicos exatos (ex.: *statevector* determinístico ou dinâmica molecular de referência), aproximações variacionais/heurísticas (`VQE`/`QPE` aproximado) e execução em hardware quântico ruidoso (NISQ).
3. Orçamento obrigatório de erro numérico, convergência energética e estabilidade de conservação, com recusa *fail-closed* diante de `NaN`, `Inf` ou divergência fora da tolerância declarada.
4. Contenção de biossegurança e quimiossegurança, governança de recursos computacionais (`AOS-RESOURCE-001`), proveniência (`AOS-PROVENANCE-001`) e autoridade exclusiva de `ActionGate`.

### 1.1 Não-Objetivos Explícitos e Proibições Absolutas (`FAIL-CLOSED`)

Enquanto vigorarem `CONTRACT_STATUS=SPECIFIED_DRAFT`, `IMPLEMENTATION=NOT_AUTHORIZED` e `FREEZE=NOT_AUTHORIZED`, permanecem absolutamente **proibidos e fora de escopo**:

1. **Sem alegação de vantagem quântica (`QUANTUM_ADVANTAGE_CLAIM=PROHIBITED`):** nenhuma saída de simulação clássica, variacional ou ruidosa pode alegar vantagem quântica empírica ou aceleração exponencial sem benchmark reproduzível e revisão independente.
2. **Sem execução de síntese física (`PHYSICAL_SYNTHESIS_EXECUTION=PROHIBITED`):** é estritamente proibido acoplar saídas de `QG-3` a sintetizadores químicos automatizados, encomenda de reagentes ou execução física de laboratório.
3. **Sem confusão entre simulação *in silico* e validação experimental:** resultados numéricos de `QG-3` jamais constituem prova de eficácia farmacológica, segurança toxicológica ou validação experimental.
4. **Sem substituição silenciosa de oráculo de referência:** aproximações heurísticas ou modelos substitutos (*surrogates*) nunca podem substituir silenciosamente o oráculo de referência declarado no manifesto.
5. **Sem mutação de schemas AOS canônicos:** `AOS-AUTH-001.schema.json`, `AOS-EFFECT-001.schema.json`, `AOS-PROVENANCE-001.schema.json` e `AOS-RESOURCE-001.schema.json` são consumidos exclusivamente em modo somente leitura (`READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS`).

---

## 2. Reconciliação com `QG-1`, `genomic_eval` e Contratos Canônicos

A fronteira entre **`QG-3`** (simulação molecular), **`QG-1`** (pipeline genômico) e **`genomic_eval`** (`arkhe-chain`) impede deriva de escopo e acoplamento indevido:

<!-- BEGIN: QG3-BOUNDARY-MATRIX -->
| Componente / Contrato | Repositório Canônico | Relação Normativa com `QG-3` | Proibição Explícita (*Fail-Closed*) |
| --- | --- | --- | --- |
| `ARKHE-QGEN-MOLECULAR-SIMULATION-CONTRACT-v0.1` (`QG-3`) | `rafael-arkhe/arkhe-os` | Governa especificação de Hamiltonianos, campos de forças, oráculos de referência, orçamentos de erro/recursos e contenção quimio/biológica. | Não executa síntese física, não alega vantagem quântica e não substitui validação experimental. |
| `ARKHE-QGEN-GENOMICS-PIPELINE-CONTRACT-v0.1` (`QG-1`) | `rafael-arkhe/arkhe-os` | Fornece hipóteses estruturais/sequenciais versionadas a montante mediante cadeia de proveniência explícita. | Hipóteses de `QG-1` não pulam triagem de quimiossegurança nem limites de erro/recurso de `QG-3`. |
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
| `QG3-I02` | Separação de Regime de Oráculo e Proibição de Hype Quântico | O manifesto distingue explicitamente `EXACT_CLASSICAL_REFERENCE`, `VARIATIONAL_APPROXIMATION` e `NOISY_NISQ_BACKEND`, preservando `QUANTUM_ADVANTAGE_CLAIM=PROHIBITED`. | Substituição silenciosa de oráculo exato por heurística ou alegação de vantagem quântica viola o invariante. |
| `QG3-I03` | Orçamento Explícito de Erro e Rejeição de `NaN`/`Inf` | Toda simulação declara tolerâncias máximas de energia/força e conservação; qualquer `NaN`, `Inf` ou não-convergência impõe `HOLD`/`REJECT` em modo *fail-closed*. | Ausência de orçamento de erro ou tolerância silenciosa a `NaN`/`Inf` invalida o manifesto. |
| `QG3-I04` | Delimitação de Escopo face a `QG-1` e `genomic_eval` | `QG-3` revalida proveniência de entradas vindas de `QG-1` e nunca atribui papel de oráculo molecular ao `genomic_eval`. | Uso de `genomic_eval` como proxy energético/estrutural ou ingestão de `QG-1` sem proveniência viola o invariante. |
| `QG3-I05` | Contenção de Quimio/Biossegurança e Não-Síntese | Triagem *fail-closed* bloqueia otimização de toxinas, armas químicas/biológicas ou precursores restritos; vigora `PHYSICAL_SYNTHESIS_EXECUTION=PROHIBITED`. | Bypass de triagem quimio/biológica ou habilitação de síntese física rejeita imediatamente o manifesto. |
| `QG3-I06` | Governança Estrita de Recursos (`AOS-RESOURCE-001`) | Limites máximos explícitos de qubits/átomos, memória RAM, tempo de parede e energia são verificados antes do agendamento. | Manifesto sem teto finito de recursos ou excedendo limites homologados é rejeitado. |
| `QG3-I07` | Proveniência Criptográfica Fim-a-Fim (`AOS-PROVENANCE-001`) | Topologias, parâmetros, oráculos de referência e observáveis produzidos carregam cadeia de proveniência íntegra sem digests fabricados. | Lacuna de proveniência ou hash sintético forjado invalida o artefato. |
| `QG3-I08` | Fronteira de Autoridade (`ActionGate`, AACA e `AGI.go`) | Somente `ActionGate` autoriza mudanças de política ou limites de simulação; `Assurance` (AACA) é somente leitura e `AGI.go` é proibido de mutar limites ou liberar síntese. | Mutação originada por `AGI.go`, pelo AACA ou fora de `ActionGate` viola o invariante. |
| `QG3-I09` | Honestidade Epistêmica de Benchmarks e Validação | Vigora `BENCHMARK_STATUS=NOT_RUN`; resultados *in silico* são rotulados explicitamente como não validados experimentalmente. | Promoção prematura de benchmark ou alegação de validação experimental sem evidência falha o gate. |
| `QG3-I10` | Imutabilidade das Travas de Rascunho | Permanecem imutáveis `CONTRACT_STATUS=SPECIFIED_DRAFT`, `MOLECULAR_SIMULATION_ENGINE=NOT_IMPLEMENTED`, `IMPLEMENTATION=NOT_AUTHORIZED` e `FREEZE=NOT_AUTHORIZED`. | Remoção ou promoção prematura de qualquer trava de rascunho falha a suíte consumidora. |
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

---

## 7. Bloqueios Abertos (`QG3-B01..QG3-B08`)

Todos os **8 bloqueios** abaixo permanecem **`OPEN`** e impedem qualquer promoção de `MOLECULAR_SIMULATION_ENGINE`, `IMPLEMENTATION` ou `FREEZE`:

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
