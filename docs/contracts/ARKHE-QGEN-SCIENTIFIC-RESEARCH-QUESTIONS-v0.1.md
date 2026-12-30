# Questões Científicas de Pesquisa e Guarda Epistêmica — `ARKHE-QGEN-SCIENTIFIC-RESEARCH-QUESTIONS-v0.1`

<!-- BEGIN: ARKHE-QGEN-EPISTEMIC-STATE -->
> **ESTADO NORMATIVO OBRIGATÓRIO (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-QGEN-SCIENTIFIC-RESEARCH-QUESTIONS-v0.1`
> - **Versão:** `0.1.0-draft`
> - **Fase Atual:** `Fase 0` (Delimitação Epistêmica e Especificação de Questões de Pesquisa)
> - **Estado Arquitetural:** `ARCHITECTURE_DRAFT`
> - **Estado das Questões de Pesquisa:** `RESEARCH_QUESTIONS=SPECIFIED_DRAFT`
> - **Estado da Revisão de Literatura:** `LITERATURE_REVIEW=TARGETED_INITIAL_REVIEW`
> - **Escopo da Revisão de Literatura:** `TARGETED_REVIEW_NOT_SYSTEMATIC_REVIEW`
> - **Autorização de Implementação:** `IMPLEMENTATION=NOT_AUTHORIZED`
> - **Autorização de Experimentos:** `EXPERIMENTS=NOT_AUTHORIZED`
> - **Autorização de Dados Genômicos Humanos:** `HUMAN_GENOMIC_DATA=NOT_AUTHORIZED`
> - **Estado de Vantagem Quântica:** `QUANTUM_ADVANTAGE=NOT_DEMONSTRATED`
> - **Autorização de Congelamento Normativo:** `FREEZE=NOT_AUTHORIZED`
> - **Veredito Padrão em Caso de Violação ou Ausência de Evidência:** `INDETERMINATE` (modo *fail-closed*)
<!-- END: ARKHE-QGEN-EPISTEMIC-STATE -->

---

## 0. Proibições Absolutas e Disciplina Epistêmica da Fase 0

Enquanto este artefato permanecer em `ARCHITECTURE_DRAFT` na `Fase 0` com `FREEZE=NOT_AUTHORIZED`, aplicam-se as seguintes travas normativas em modo estritamente *fail-closed*:

1. **Sem autorização de implementação (`IMPLEMENTATION=NOT_AUTHORIZED`):** nenhum código de produção, circuito quântico operacional, pipeline de treinamento ou integrador de runtime pode ser promovido ou autorizado a partir deste rascunho.
2. **Sem autorização de experimentos (`EXPERIMENTS=NOT_AUTHORIZED`):** nenhuma execução experimental em hardware quântico real, simulador de benchmark oficial ou protocolo empírico pode ser declarada autorizada sem fechamento prévio dos critérios de aceitação da Fase 0 e protocolo pré-registrado.
3. **Proibição absoluta de dados genômicos humanos (`HUMAN_GENOMIC_DATA=NOT_AUTHORIZED`):** é vedado ingerir, referenciar como dataset operacional, processar ou acoplar dados genômicos humanos identificáveis ou pseudoanonimizados. Todo estudo futuro permanece restrito a instâncias sintéticas ou benchmarks públicos estritamente não humanos até deliberação ética, regulatória e jurídica independente fora do escopo desta versão.
4. **Vantagem quântica não demonstrada (`QUANTUM_ADVANTAGE=NOT_DEMONSTRATED`):** nenhuma formulação, revisão dirigida ou hipótese aqui registrada constitui evidência de vantagem quântica prática ou assintótica.
5. **Revisão dirigida não equivale a revisão sistemática (`TARGETED_REVIEW_NOT_SYSTEMATIC_REVIEW`):** o levantamento inicial (`LITERATURE_REVIEW=TARGETED_INITIAL_REVIEW`) serve apenas para estruturar hipóteses falsificáveis e delimitar fronteiras do problema; ele não substitui uma revisão sistemática auditável.
6. **Sem congelamento prematuro (`FREEZE=NOT_AUTHORIZED`):** qualquer tentativa de remover, atenuar ou promover qualquer trava epistêmica sem evidência verificável e revisão independente deve falhar fechado com classificação `INDETERMINATE`.

---

## 1. Catálogo das 12 Questões Científicas de Pesquisa (`QGEN-SRQ-001` até `QGEN-SRQ-012`)

As 12 questões científicas do programa Arkhe-QGEN estão organizadas em quatro grupos de prioridade e domínio:

- **`P0` (`QGEN-SRQ-001..002`):** Fundamentos epistêmicos, formulação matemática e baselines clássicos competitivos.
- **`P1` Otimização Quântica (`QGEN-SRQ-003..006`):** Codificação QUBO/Ising, métodos variacionais e *annealing* sob ruído NISQ, sensibilidade a erro e limites de escalabilidade.
- **`P1` Ciência Molecular (`QGEN-SRQ-007..009`):** Formulação em instâncias sintéticas e benchmarks públicos não humanos, fidelidade físico-química e governança de dados com barreira estrita contra dados genômicos humanos.
- **`P2` Integração (`QGEN-SRQ-010..012`):** Orquestração híbrida auditável, contenção epistêmica no Observatório `QG-6` e critérios objetivos de transição entre fases.

### 1.1 Ordem Canônica de Execução

A ordem normativa de investigação e validação preliminar segue estritamente a sequência:

`SRQ-001 -> SRQ-007 -> SRQ-004/009` (`QGEN-SRQ-001 -> QGEN-SRQ-007 -> QGEN-SRQ-004/009`)

1. **`SRQ-001` primeiro:** delimitar rigorosamente quais subproblemas possuem formulação matemática bem-posta e critério objetivo de falsificação antes de escolher qualquer algoritmo ou ansatz.
2. **`SRQ-007` em segundo:** ancorar a formulação em modelos moleculares e bioinformáticos estritamente sintéticos ou públicos não humanos, evitando modelos artificiais descolados de restrições científicas reais.
3. **`SRQ-004/009` em terceiro (em paralelo controlado):** confrontar o desempenho empírico sob ruído realista contra baselines clássicos (`SRQ-004`) simultaneamente à validação de reprodutibilidade, governança de datasets não humanos e barreira contra dados genômicos humanos (`SRQ-009`).

### 1.2 Tabela Normativa das 12 Questões (`QGEN-SRQ-001..012`)

<!-- BEGIN: ARKHE-QGEN-SRQ-CATALOG -->
| ID | Prioridade / Grupo | Questão Científica Falsificável | Critério Mínimo de Falsificação / Saída |
| --- | --- | --- | --- |
| `QGEN-SRQ-001` | `P0` | Quais subproblemas de otimização combinatória em ciência molecular admitem formulação matemática bem-posta, restrições verificáveis e critério explícito de falsificabilidade antes de qualquer implementação? | Se o subproblema não admitir função objetivo mensurável, invariantes de factibilidade e critério de refutação pré-registrado, encerrar como `FORMULATION_INVALID` ou `OUT_OF_SCOPE`. |
| `QGEN-SRQ-002` | `P0` | Quais baselines clássicos de estado da arte (solvers exatos, meta-heurísticas e métodos variacionais clássicos) estabelecem o piso mínimo obrigatório de comparação justa em tempo parede, qualidade de solução e custo computacional? | Se o baseline clássico não for reproduzível ou superar integralmente o regime alvo sem lacuna justificável, registrar `CLASSICAL_METHOD_SUPERIOR` ou `EXPERIMENT_NOT_REPRODUCIBLE`. |
| `QGEN-SRQ-003` | `P1` Otimização Quântica | Qual é o custo estrutural de codificação QUBO/Ising (número de variáveis, qubits auxiliares, coeficientes de penalidade e conectividade) e como esse overhead afeta a preservação de soluções factíveis? | Se o overhead de codificação ou a calibração de penalidades inviabilizar factibilidade nas instâncias de referência, encerrar como `FORMULATION_INVALID` ou `NO_ADVANTAGE_DEMONSTRATED`. |
| `QGEN-SRQ-004` | `P1` Otimização Quântica | Em instâncias sintéticas controladas sob modelos realistas de ruído NISQ, algoritmos variacionais (QAOA/VQE) ou *quantum annealing* atingem qualidade ou escalabilidade competitiva frente aos baselines clássicos definidos em `QGEN-SRQ-002`? | Ausência de ganho estatisticamente consistente com orçamento equivalente impõe encerramento como `NO_ADVANTAGE_DEMONSTRATED` ou `CLASSICAL_METHOD_SUPERIOR`. |
| `QGEN-SRQ-005` | `P1` Otimização Quântica | Em que envelope de tamanho de instância, profundidade de circuito e taxa de erro ocorrem *barren plateaus*, perda de sinal ou degradação irreversível mesmo com técnicas auditáveis de mitigação de erros? | Quando a variância do gradiente ou o custo de mitigação exceder o orçamento clássico comparável, registrar `NO_ADVANTAGE_DEMONSTRATED` ou `INSUFFICIENT_EVIDENCE`. |
| `QGEN-SRQ-006` | `P1` Otimização Quântica | Qual é a fronteira verificável entre hipóteses assintóticas de literatura e desempenho prático ponta a ponta incluindo pré-processamento, compilação, medição e pós-processamento clássico? | Se o custo ponta a ponta anular qualquer ganho do núcleo quântico, declarar `CLASSICAL_METHOD_SUPERIOR` ou `NO_ADVANTAGE_DEMONSTRATED`. |
| `QGEN-SRQ-007` | `P1` Ciência Molecular | Quais problemas de ciência molecular (dobramento simplificado em rede, alinhamento ou seleção de motivos, amostragem conformacional reduzida) podem ser representados fielmente em datasets estritamente sintéticos ou benchmarks públicos não humanos? | Se a redução discreta destruir relevância científica ou depender de dados proibidos, encerrar como `FORMULATION_INVALID`, `DATA_INSUFFICIENT` ou `OUT_OF_SCOPE`. |
| `QGEN-SRQ-008` | `P1` Ciência Molecular | Qual é o erro sistemático introduzido por Hamiltonianos reduzidos e discretizações moleculares quando confrontados com referenciais físico-químicos clássicos consolidados? | Se o erro de aproximação exceder a tolerância física do domínio alvo sem correção verificável, encerrar como `FORMULATION_INVALID` ou `INSUFFICIENT_EVIDENCE`. |
| `QGEN-SRQ-009` | `P1` Ciência Molecular | Quais controles de proveniência, sementes determinísticas e saneamento de datasets garantem reprodutibilidade integral e bloqueio técnico-documental contra qualquer uso de dados genômicos humanos (`HUMAN_GENOMIC_DATA=NOT_AUTHORIZED`)? | Qualquer lacuna de proveniência, não reprodutibilidade ou risco de contaminação por dados humanos impõe `DATA_INSUFFICIENT`, `EXPERIMENT_NOT_REPRODUCIBLE` ou `OUT_OF_SCOPE`. |
| `QGEN-SRQ-010` | `P2` Integração | Quais contratos de interface, telemetria e registro imutável de evidências (*evidence ledger*) são necessários para orquestração híbrida clássico-quântica auditável no ecossistema Arkhe-OS? | Se o protocolo de orquestração não preservar rastreabilidade ponta a ponta e reprodutibilidade de sementes/versões, encerrar como `EXPERIMENT_NOT_REPRODUCIBLE` ou `INSUFFICIENT_EVIDENCE`. |
| `QGEN-SRQ-011` | `P2` Integração | Como o Observatório `QG-6` deve aplicar contenção epistêmica *fail-closed* (`INDETERMINATE`), rebaixamento automático sob deriva de regime e publicação transparente de resultados negativos? | Qualquer mecanismo que oculte resultados negativos ou promova alegações sem evidência viola o contrato e impõe contenção `INDETERMINATE`. |
| `QGEN-SRQ-012` | `P2` Integração | Quais critérios quantitativos e auditáveis de custo-benefício computacional e evidência independente governam a autorização de transição entre as `Fases 0..6` sem viés de confirmação? | Na ausência de evidência reproduzível e parecer independente satisfazendo todos os critérios `QG-AT-001..012`, manter travas bloqueadas ou encerrar via estado negativo válido. |
<!-- END: ARKHE-QGEN-SRQ-CATALOG -->

---

## 2. Estados Válidos de Encerramento Negativo (7 Estados Fechados)

No Arkhe-QGEN, um resultado negativo rigorosamente documentado é um **resultado científico de primeira classe**, totalmente válido e sem penalidade de governança. O encerramento negativo impede escalada de compromisso (*sunk-cost bias*) e bloqueia alegações não sustentadas.

<!-- BEGIN: ARKHE-QGEN-NEGATIVE-CLOSURE-STATES -->
| Estado de Encerramento Negativo | Condição Normativa de Emissão | Efeito de Governança (*Fail-Closed*) |
| --- | --- | --- |
| `NO_ADVANTAGE_DEMONSTRATED` | O método quântico ou híbrido não demonstrou vantagem mensurável sobre o baseline clássico no envelope pré-registrado. | Mantém `QUANTUM_ADVANTAGE=NOT_DEMONSTRATED` e bloqueia promoção de fase baseada em ganho de desempenho. |
| `CLASSICAL_METHOD_SUPERIOR` | O baseline clássico superou de forma reproduzível a abordagem quântica/híbrida em qualidade, tempo parede ou custo total. | Encerra a frente como dominada por método clássico e preserva o benchmark como referência negativa no `QG-6`. |
| `FORMULATION_INVALID` | A formulação matemática, codificação QUBO/Ising ou aproximação molecular violou factibilidade, consistência física ou falsificabilidade. | Impede avanço para experimentação até reformulação completa sujeita a novo gate da `Fase 0`. |
| `INSUFFICIENT_EVIDENCE` | Os dados coletados, o poder estatístico ou a revisão de literatura não permitem concluir com segurança a favor ou contra a hipótese. | Classifica a alegação como `INDETERMINATE` e bloqueia qualquer promoção ou congelamento normativo. |
| `DATA_INSUFFICIENT` | Não há datasets sintéticos ou benchmarks públicos não humanos adequados, limpos ou com licença/proveniência verificável. | Bloqueia execução experimental mantendo `HUMAN_GENOMIC_DATA=NOT_AUTHORIZED`. |
| `EXPERIMENT_NOT_REPRODUCIBLE` | A execução não pôde ser reproduzida independentemente dentro das tolerâncias estatísticas, de sementes e de ambiente especificadas. | Invalida o experimento como evidência e exige correção de rastreabilidade antes de qualquer reavaliação. |
| `OUT_OF_SCOPE` | A hipótese exige recursos, dados (como dados genômicos humanos) ou premissas fora da fronteira ética, regulatória ou técnica do Arkhe-QGEN. | Encerra imediatamente a linha de investigação sem autorização de implementação ou coleta. |
<!-- END: ARKHE-QGEN-NEGATIVE-CLOSURE-STATES -->

---

## 3. Invariantes Normativos (`QG-I01` até `QG-I10`)

Todos os 10 invariantes abaixo são obrigatórios e auditados em modo *fail-closed*:

<!-- BEGIN: ARKHE-QGEN-INVARIANTS -->
| ID | Nome do Invariante | Regra Normativa Obrigatória |
| --- | --- | --- |
| `QG-I01` | **Guarda Epistêmica Fail-Closed (`INDETERMINATE`)** | Ausência de evidência, remoção de trava ou promoção sem comprovação independente resulta imediatamente em veredito `INDETERMINATE` e bloqueio de transição. |
| `QG-I02` | **Separação entre Revisão Dirigida e Revisão Sistemática** | O estado `LITERATURE_REVIEW=TARGETED_INITIAL_REVIEW` com `TARGETED_REVIEW_NOT_SYSTEMATIC_REVIEW` nunca pode ser apresentado como revisão sistemática exaustiva. |
| `QG-I03` | **Bloqueio de Implementação na Fase 0** | `IMPLEMENTATION=NOT_AUTHORIZED` permanece ativo até fechamento formal das especificações, protocolos pré-registrados e critérios de aceitação aplicáveis. |
| `QG-I04` | **Bloqueio de Experimentos Sem Protocolo Pré-Registrado** | `EXPERIMENTS=NOT_AUTHORIZED` impede execução experimental oficial antes da definição de baselines clássicos, métricas e critérios de encerramento negativo. |
| `QG-I05` | **Barreira Absoluta contra Dados Genômicos Humanos** | `HUMAN_GENOMIC_DATA=NOT_AUTHORIZED` proíbe qualquer uso, ingestão ou acoplamento de dados genômicos humanos no escopo atual. |
| `QG-I06` | **Anti-Hype de Vantagem Quântica** | `QUANTUM_ADVANTAGE=NOT_DEMONSTRATED` permanece inalterado salvo demonstração empírica reproduzível, estatisticamente separada e auditada contra baselines clássicos competitivos. |
| `QG-I07` | **Legitimidade do Encerramento Negativo** | Todos os 7 estados de encerramento negativo constituem desfechos científicos válidos, auditáveis e preservados integralmente no histórico do projeto. |
| `QG-I08` | **Precedência da Ordem Canônica de Pesquisa** | A condução da pesquisa respeita a ordem `SRQ-001 -> SRQ-007 -> SRQ-004/009`, impedindo experimentação variacional antes de formulação válida e ancoragem molecular não humana. |
| `QG-I09` | **Reprodutibilidade e Proveniência Auditável** | Toda instância sintética, semente, versão de solver, modelo de ruído e artefato de decisão deve possuir registro determinístico e verificável. |
| `QG-I10` | **Bloqueio de Congelamento Prematuro** | `FREEZE=NOT_AUTHORIZED` bloqueia congelamento normativo enquanto qualquer critério `QG-AT-001..012` ou verificação independente estiver pendente. |
<!-- END: ARKHE-QGEN-INVARIANTS -->

---

## 4. Matriz de Rastreabilidade (`QG-I01..I10 -> QG-AT-001..012 -> Fases 0..6`)

A matriz abaixo vincula integralmente os 10 invariantes (`QG-I01..I10`), os 12 critérios de aceitação e teste (`QG-AT-001..012`) e as 7 fases do ciclo de vida do programa (`Fase 0` até `Fase 6`):

- **`Fase 0`:** Delimitação Epistêmica, Questões de Pesquisa e Guarda Contratual (*atual — `ARCHITECTURE_DRAFT`*).
- **`Fase 1`:** Revisão Sistemática Auditável e Formalização Matemática (`QGEN-SRQ-001`, `QGEN-SRQ-007`).
- **`Fase 2`:** Especificação de Baselines Clássicos e Datasets Sintéticos/Não Humanos (`QGEN-SRQ-002`, `QGEN-SRQ-009`).
- **`Fase 3`:** Simulação Controlada sem Ruído e com Modelos de Ruído NISQ (`QGEN-SRQ-003..005`).
- **`Fase 4`:** Avaliação Comparativa Físico-Química e Fronteira Prática vs. Assintótica (`QGEN-SRQ-006`, `QGEN-SRQ-008`).
- **`Fase 5`:** Integração Auditável, Contenção Epistêmica e Verificação Independente (`QGEN-SRQ-010..011`).
- **`Fase 6`:** Consolidação no Observatório `QG-6`, Decisão de Transferência ou Encerramento Negativo (`QGEN-SRQ-012`).

<!-- BEGIN: ARKHE-QGEN-TRACEABILITY-MATRIX -->
| Critério de Aceitação | Invariante(s) Vinculado(s) | Questão(ões) Associada(s) | Fase(s) Aplicável(is) | Regra de Verificação (*Fail-Closed*) |
| --- | --- | --- | --- | --- |
| `QG-AT-001` | `QG-I01`, `QG-I10` | `QGEN-SRQ-001`, `QGEN-SRQ-011` | `Fase 0` | Verificar presença íntegra do bloco de estado normativo e falha imediata (`INDETERMINATE`) sob remoção ou promoção indevida de qualquer trava. |
| `QG-AT-002` | `QG-I02` | `QGEN-SRQ-001`, `QGEN-SRQ-002` | `Fase 0`, `Fase 1` | Confirmar distinção explícita entre `LITERATURE_REVIEW=TARGETED_INITIAL_REVIEW` e revisão sistemática completa (`TARGETED_REVIEW_NOT_SYSTEMATIC_REVIEW`). |
| `QG-AT-003` | `QG-I03` | `QGEN-SRQ-001`, `QGEN-SRQ-010` | `Fase 0`, `Fase 1` | Garantir manutenção de `IMPLEMENTATION=NOT_AUTHORIZED` enquanto os pré-requisitos da `Fase 0` e `Fase 1` não forem formalmente encerrados. |
| `QG-AT-004` | `QG-I04`, `QG-I08` | `QGEN-SRQ-001`, `QGEN-SRQ-004`, `QGEN-SRQ-007` | `Fase 0`, `Fase 2`, `Fase 3` | Confirmar `EXPERIMENTS=NOT_AUTHORIZED` na `Fase 0` e imposição da ordem `SRQ-001 -> SRQ-007 -> SRQ-004/009` antes de qualquer protocolo experimental. |
| `QG-AT-005` | `QG-I05` | `QGEN-SRQ-007`, `QGEN-SRQ-009` | `Fase 0`, `Fase 2`, `Fase 5` | Garantir manutenção de `HUMAN_GENOMIC_DATA=NOT_AUTHORIZED` e bloqueio automático de qualquer fonte de dados genômicos humanos. |
| `QG-AT-006` | `QG-I06` | `QGEN-SRQ-002`, `QGEN-SRQ-004`, `QGEN-SRQ-006` | `Fase 0`, `Fase 3`, `Fase 4` | Confirmar `QUANTUM_ADVANTAGE=NOT_DEMONSTRATED` e rejeição de alegações de vantagem sem superioridade reproduzível sobre baselines clássicos. |
| `QG-AT-007` | `QG-I07` | `QGEN-SRQ-001..012` | `Fase 0`, `Fase 1`, `Fase 6` | Verificar integridade fechada dos 7 estados de encerramento negativo e sua aceitação sem penalidade no fluxo de decisão. |
| `QG-AT-008` | `QG-I08`, `QG-I09` | `QGEN-SRQ-003`, `QGEN-SRQ-005` | `Fase 2`, `Fase 3` | Validar critérios de mapeamento QUBO/Ising, controle de penalidades, detecção de *barren plateaus* e registro de modelos de ruído. |
| `QG-AT-009` | `QG-I05`, `QG-I09` | `QGEN-SRQ-007`, `QGEN-SRQ-008`, `QGEN-SRQ-009` | `Fase 2`, `Fase 4` | Verificar fidelidade físico-química em modelos reduzidos e proveniência completa de datasets sintéticos ou públicos não humanos. |
| `QG-AT-010` | `QG-I01`, `QG-I09` | `QGEN-SRQ-010`, `QGEN-SRQ-011` | `Fase 5` | Auditar contratos de orquestração híbrida, *evidence ledger* determinístico e disparo de `INDETERMINATE` sob deriva de regime. |
| `QG-AT-011` | `QG-I06`, `QG-I07`, `QG-I09` | `QGEN-SRQ-011`, `QGEN-SRQ-012` | `Fase 5`, `Fase 6` | Validar reprodução independente de resultados positivos e negativos antes de qualquer atualização de maturidade do Observatório `QG-6`. |
| `QG-AT-012` | `QG-I01`, `QG-I10` | `QGEN-SRQ-012` | `Fase 0`, `Fase 6` | Confirmar `FREEZE=NOT_AUTHORIZED` enquanto houver qualquer critério `QG-AT-001..011` aberto ou parecer independente ausente. |
<!-- END: ARKHE-QGEN-TRACEABILITY-MATRIX -->

---

## 5. Estágios de Maturidade do Observatório Científico (`QG-6`)

O Observatório `QG-6` rastreia o estado epistêmico consolidado do programa Arkhe-QGEN por meio de **7 estágios fechados de maturidade (`QG6-S0` até `QG6-S6`)**, sempre em modo *fail-closed* e preservando visibilidade integral de resultados negativos. O estado atual permanece estritamente travado em `QG6-S0`.

<!-- BEGIN: ARKHE-QGEN-QG6-MATURITY-STAGES -->
| Estágio `QG-6` | Nome do Estágio | Escopo Epistêmico Permitido | Condição de Entrada / Estado Atual |
| --- | --- | --- | --- |
| `QG6-S0` | **Especificação Epistêmica Inicial (Fase 0)** | Delimitação de `QGEN-SRQ-001..012`, travas `NOT_AUTHORIZED` / `NOT_DEMONSTRATED` e guarda contratual automatizada. | **Estágio Atual** (`ARCHITECTURE_DRAFT`, `FREEZE=NOT_AUTHORIZED`). |
| `QG6-S1` | **Revisão Sistemática e Formalização** | Revisão sistemática auditável e formalização matemática verificada para `SRQ-001` e `SRQ-007`. | Bloqueado até fechamento de `QG-AT-001..003` e superação formal de `TARGETED_REVIEW_NOT_SYSTEMATIC_REVIEW`. |
| `QG6-S2` | **Baselines Clássicos e Datasets Não Humanos** | Catálogo reproduzível de baselines clássicos (`SRQ-002`) e datasets sintéticos/públicos não humanos (`SRQ-009`). | Bloqueado até fechamento de `QG-AT-004..005` mantendo `HUMAN_GENOMIC_DATA=NOT_AUTHORIZED`. |
| `QG6-S3` | **Simulação Controlada e Perfil de Ruído** | Execução pré-registrada em simuladores com modelos de ruído NISQ (`SRQ-003..005`) e registro de encerramentos negativos. | Bloqueado até autorização formal de experimentos fora da `Fase 0` e fechamento de `QG-AT-008`. |
| `QG6-S4` | **Validação Físico-Química e Fronteira Prática** | Confronto de aproximações moleculares (`SRQ-008`) e custo ponta a ponta (`SRQ-006`) contra baselines clássicos. | Bloqueado até fechamento de `QG-AT-006` e `QG-AT-009`. |
| `QG6-S5` | **Auditoria de Integração e Reprodução Independente** | Verificação independente de reprodutibilidade, telemetria e contenção `INDETERMINATE` (`SRQ-010..011`). | Bloqueado até fechamento de `QG-AT-010..011`. |
| `QG6-S6` | **Observatório Consolidado e Decisão de Fase** | Publicação de parecer consolidado (`SRQ-012`), mantendo histórico completo de resultados negativos e trilha de auditoria. | Bloqueado até fechamento integral de `QG-AT-001..012` e deliberação explícita de congelamento. |
<!-- END: ARKHE-QGEN-QG6-MATURITY-STAGES -->
