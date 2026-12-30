# Contrato Normativo de Pipeline Genômico do Observatório ARKHE-QGEN — `ARKHE-QGEN-GENOMICS-PIPELINE-CONTRACT-v0.1`

> **AVISO EPISTÊMICO E TRAVAS NORMATIVAS ESTRITAS (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-QGEN-GENOMICS-PIPELINE-CONTRACT-v0.1`
> - **Domínio do Observatório:** `ARKHE-QGEN` / `QG-1` (Pipeline Genômico Governado)
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Versão:** `v0.1.0 · Normative Draft`
> - **Estado Normativo Obrigatório:** `SPECIFIED_DRAFT`
> - **Contrato Irmão (`QG-3`):** `docs/contracts/ARKHE-QGEN-MOLECULAR-SIMULATION-CONTRACT-v0.1.md`
> - **Primitiva Determinística Consumida (`arkhe-chain`):** `rafael-arkhe/arkhe-chain/docs/specs/genomic-eval-v0.1.0.md` (`genomic_eval` — restrito a métricas determinísticas de sequência e desempate `GEN-I2`)
> - **Política de Consumo de Schemas AOS:** `READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS` (`docs/contracts/AOS-AUTH-001.schema.json`, `docs/contracts/AOS-EFFECT-001.schema.json`, `docs/contracts/AOS-PROVENANCE-001.schema.json`, `docs/contracts/AOS-RECOVERY-001.schema.json`)
> - **Travas Obrigatórias de Cabeçalho:**
>   - `CONTRACT_STATUS=SPECIFIED_DRAFT`
>   - `OBSERVATORY_DOMAIN=QG-1`
>   - `QGEN_PIPELINE_EXECUTION=NOT_IMPLEMENTED`
>   - `CLINICAL_DIAGNOSTIC_USE=PROHIBITED`
>   - `WETLAB_AUTONOMOUS_EXECUTION=PROHIBITED`
>   - `BENCHMARK_STATUS=NOT_RUN`
>   - `IMPLEMENTATION=NOT_AUTHORIZED`
>   - `FREEZE=NOT_AUTHORIZED`
> - **Separação Epistêmica Estrita:** `SPECIFIED_DRAFT ≠ IMPLEMENTED ≠ BENCHMARKED ≠ CLINICALLY_VALIDATED ≠ FREEZE`

---

## 1. Escopo, Fronteiras Epistêmicas e Não-Objetivos

Este documento especifica o contrato normativo e *fail-closed* **`ARKHE-QGEN-GENOMICS-PIPELINE-CONTRACT-v0.1`** para o domínio **`QG-1`** do observatório **`ARKHE-QGEN`**. Seu escopo cobre exclusivamente a especificação arquitetural e os portões de governança para pipelines genômicos reproduzíveis:

1. Ingestão auditável e controle de qualidade (QC) de sequências com fixação determinística de referências, versões de ferramentas e parâmetros.
2. Triagem de biossegurança *fail-closed* prévia a qualquer anotação ou encaminhamento *downstream*, impondo bloqueio imediato em caso de indisponibilidade do triador.
3. Integração estritamente delimitada com a primitiva pura `genomic_eval` (`rafael-arkhe/arkhe-chain/docs/specs/genomic-eval-v0.1.0.md`) para métricas determinísticas de sequência (inteiros / *basis points*, sem floats brutos) e desempate *fail-closed* `GEN-I2` (`RequireThirdAdjudicator`).
4. Rastreabilidade criptográfica de proveniência (`AOS-PROVENANCE-001`), privacidade genômica compatível com LGPD (proibição de PII em recibos/logs) e contenção sob `ActionGate` / `ContainmentGate`.

### 1.1 Não-Objetivos Explícitos e Proibições Absolutas (`FAIL-CLOSED`)

Enquanto vigorarem `CONTRACT_STATUS=SPECIFIED_DRAFT`, `IMPLEMENTATION=NOT_AUTHORIZED` e `FREEZE=NOT_AUTHORIZED`, permanecem absolutamente **proibidos e fora de escopo**:

1. **Sem uso clínico ou diagnóstico (`CLINICAL_DIAGNOSTIC_USE=PROHIBITED`):** nenhuma saída deste contrato ou de pipelines futuros constitui laudo clínico, diagnóstico médico, prescrição terapêutica ou dispositivo médico regulado.
2. **Sem execução autônoma de wet-lab (`WETLAB_AUTONOMOUS_EXECUTION=PROHIBITED`):** é estritamente proibido acoplar saídas de `QG-1` a robôs de síntese, encomenda automática de oligonucleotídeos ou protocolos de laboratório úmido sem autorização regulatória e humana independente fora deste contrato.
3. **Sem alegação de benchmark executado (`BENCHMARK_STATUS=NOT_RUN`):** benchmarks externos permanecem não executados (incluindo `RATTLE / AnTT NOT_RUN` em `genomic_eval`); nenhum recibo pode alegar validação empírica não realizada.
4. **Sem mutação de schemas AOS canônicos:** os arquivos `AOS-AUTH-001.schema.json`, `AOS-EFFECT-001.schema.json`, `AOS-PROVENANCE-001.schema.json` e `AOS-RECOVERY-001.schema.json` são consumidos exclusivamente em modo somente leitura (`READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS`).

---

## 2. Fronteira Delimitada face ao `genomic_eval` (`arkhe-chain`) e Contratos Irmãos

A separação de responsabilidades entre o observatório **`ARKHE-QGEN` (`QG-1`)** em `rafael-arkhe/arkhe-os` e a especificação **`genomic_eval` v0.1.0** em `rafael-arkhe/arkhe-chain` é rígida e não negociável:

<!-- BEGIN: QG1-BOUNDARY-MATRIX -->
| Componente / Contrato | Repositório Canônico | Responsabilidade Exclusiva | Proibição Explícita (*Fail-Closed*) |
| --- | --- | --- | --- |
| `ARKHE-QGEN-GENOMICS-PIPELINE-CONTRACT-v0.1` (`QG-1`) | `rafael-arkhe/arkhe-os` | Governança normativa do observatório de pipeline genômico (estágios, proveniência, biossegurança, LGPD, bloqueios e handoff para `QG-3`). | Não substitui `ContainmentGate`, não executa wet-lab, não emite diagnóstico clínico e não altera `genomic_eval`. |
| `genomic_eval` (`docs/specs/genomic-eval-v0.1.0.md`) | `rafael-arkhe/arkhe-chain` | Primitiva pura determinística de métricas de sequência (`count_tandem_repeats`, `kmer_overlap_bps`, `cpg_oe_bps` em inteiros / *basis points*) e regra de desempate `GEN-I2` (`RequireThirdAdjudicator`). | Proibido realizar I/O de rede, custodiar chaves (`GENOMIC_EVAL_HOLDS_KEYS = false`), gravar evidências (`GENOMIC_EVAL_WRITES_EVIDENCE = false`), liberar efeitos (`GENOMIC_EVAL_RELEASES_EFFECT = false`), usar floats brutos ou absorver orquestração de pipeline `QG-1`. |
| `ARKHE-QGEN-MOLECULAR-SIMULATION-CONTRACT-v0.1` (`QG-3`) | `rafael-arkhe/arkhe-os` | Governança normativa de simulação molecular e híbrida clássico-quântica (Hamiltonianos, campos de forças, oráculos de referência e orçamento de erro). | Proibido consumir hipóteses de `QG-1` sem revalidação de proveniência ou alegar vantagem quântica (`QUANTUM_ADVANTAGE_CLAIM=PROHIBITED`). |
| `AOS-AUTH-001` / `AOS-EFFECT-001` / `AOS-PROVENANCE-001` / `AOS-RECOVERY-001` | `rafael-arkhe/arkhe-os` | Contratos centrais de autorização, controle de efeito, proveniência criptográfica e recuperação (consumo somente leitura). | Proibida qualquer mutação nos schemas canônicos para acomodar rascunhos `QG-1`. |
<!-- END: QG1-BOUNDARY-MATRIX -->

> **Regra de Consumo Unidirecional (`QG-1 -> genomic_eval`):** quando o observatório `QG-1` invocar `genomic_eval` (diretamente ou via `genomic_eval_bridge` com teto de `1_048_576` bytes), o resultado é tratado como insumo determinístico de triagem de sequência e arbitragem `GEN-I2` submetido ao `ContainmentGate::authorize_routed_admitted`, jamais como aprovação automática de efeito externo.

---

## 3. Invariantes Normativos (`QG1-I01..QG1-I10`)

Todos os **10 invariantes** abaixo operam em modo *fail-closed*; a violação de qualquer invariante invalida integralmente o manifesto de pipeline `QG-1`:

<!-- BEGIN: QG1-INVARIANTS -->
| ID | Título Curto | Definição Normativa | Condição de Falha (*Fail-Closed*) |
| --- | --- | --- | --- |
| `QG1-I01` | Reprodutibilidade Determinística de Pipeline | Todo estágio de `QG-1` fixa versão de genoma de referência, parâmetros imutáveis, semente determinística e digest canônico; vereditos de portão proíbem ponto flutuante bruto (`f32`/`f64`). | Parâmetro não fixado, digest ausente ou uso de float bruto em veredito rejeita o manifesto. |
| `QG1-I02` | Delimitação Estrita face ao `genomic_eval` | `QG-1` preserva `genomic_eval` estritamente restrito a métricas determinísticas de sequência (`count_tandem_repeats`, `kmer_overlap_bps`, `cpg_oe_bps`) e desempate `GEN-I2`, sem delegar orquestração de pipeline nem I/O ao avaliador. | Tentativa de expandir `genomic_eval` com I/O, chaves, escrita direta ou lógica de orquestração `QG-1` viola o invariante. |
| `QG1-I03` | Proibição de Uso Clínico e Wet-Lab Autônomo | O pipeline declara e impõe `CLINICAL_DIAGNOSTIC_USE=PROHIBITED` e `WETLAB_AUTONOMOUS_EXECUTION=PROHIBITED` em todos os estágios e saídas. | Habilitação de modo clínico, diagnóstico ou acoplamento autônomo a síntese/wet-lab rejeita imediatamente o manifesto. |
| `QG1-I04` | Privacidade Genômica e Conformidade LGPD | Nenhum recibo, log ou evidência de `QG-1` pode conter PII, identificadores diretos de doador ou dados sem `consent_scope` explícito e pseudonimização auditada. | Presença de PII, ausência de `consent_scope` ou desativação de pseudonimização viola o invariante. |
| `QG1-I05` | Triagem de Biossegurança *Fail-Closed* | Toda sequência candidata passa por triagem de biossegurança contra agentes/patógenos restritos antes de qualquer etapa *downstream*; indisponibilidade do triador impõe `HOLD`/`REJECT`. | Bypass da triagem de biossegurança ou fallback permissivo (*fail-open*) invalida o manifesto. |
| `QG1-I06` | Preservação da Regra de Desempate `GEN-I2` | Empate, divergência entre adjudicadores ou indisponibilidade de métricas em `genomic_eval` produz obrigatoriamente `RequireThirdAdjudicator`; proibido desempate implícito por maioria simples ou confiança. | Qualquer política de promoção automática em empate/divergência ou supressão de `GEN-I2` viola o invariante. |
| `QG1-I07` | Proveniência Criptográfica Fim-a-Fim (`AOS-PROVENANCE-001`) | Entradas, referências, estágios executados e recibos de saída carregam cadeia de proveniência verificável sem fabricação de digests ou hashes sintéticos. | Lacuna na cadeia de proveniência ou digest forjado invalida o artefato. |
| `QG1-I08` | Fronteira de Autoridade (`ActionGate`, AACA e `AGI.go`) | Somente governança autorizada via `ActionGate` / `ContainmentGate` aprova transições de política; `Assurance` (AACA) opera somente leitura e `AGI.go` é estritamente proibido de mutar políticas genômicas ou liberar efeitos. | Mutação originada por `AGI.go`, pelo AACA ou bypass de `ActionGate` viola o invariante. |
| `QG1-I09` | Honestidade Epistêmica de Benchmarks | Benchmarks externos permanecem marcados como `BENCHMARK_STATUS=NOT_RUN` (e `RATTLE / AnTT NOT_RUN` em `genomic_eval`) até execução reproduzível e auditada. | Promoção prematura de benchmark para estado aprovado/executado sem evidência falha o gate. |
| `QG1-I10` | Imutabilidade das Travas de Rascunho | Permanecem imutáveis `CONTRACT_STATUS=SPECIFIED_DRAFT`, `QGEN_PIPELINE_EXECUTION=NOT_IMPLEMENTED`, `IMPLEMENTATION=NOT_AUTHORIZED` e `FREEZE=NOT_AUTHORIZED`. | Remoção ou promoção prematura de qualquer trava de rascunho falha a suíte consumidora. |
<!-- END: QG1-INVARIANTS -->

---

## 4. Matriz de Ameaças STRIDE (`QG1-TM-01..QG1-TM-08`)

<!-- BEGIN: QG1-THREAT-MODEL -->
| ID Ameaça | Categoria STRIDE | Vetor de Ataque / Falha | Impacto se Explorada | Controle Normativo (*Fail-Closed*) |
| --- | --- | --- | --- | --- |
| `QG1-TM-01` | Spoofing | Substituição não autenticada de genoma de referência ou tabela de anotação por fonte não pinada. | Corrupção silenciosa de chamadas de variantes e métricas de sobreposição. | Fixação criptográfica de referência e proveniência obrigatória (`QG1-I01`, `QG1-I07`). |
| `QG1-TM-02` | Tampering | Injeção de floats brutos ou override de política via `stdin` na bridge `genomic_eval_bridge`. | Deriva não determinística entre plataformas e relaxamento de limiares de segurança. | Rejeição de floats brutos e `UntrustedPolicyOverride` em `genomic_eval` (`QG1-I01`, `QG1-I02`). |
| `QG1-TM-03` | Repudiation | Execução de estágio de pipeline sem vínculo de proveniência (`AOS-PROVENANCE-001`) ou sem recibo versionado. | Impossibilidade de auditar origem de sequência ou decisão de descarte/aprovação. | Cadeia de proveniência imutável e recibo versionado obrigatórios (`QG1-I07`). |
| `QG1-TM-04` | Information Disclosure | Vazamento de PII de doador ou dados genômicos reidentificáveis em logs, métricas ou recibos de auditoria. | Violação grave de LGPD e exposição permanente de dado sensível biométrico. | Pseudonimização obrigatória, `consent_scope` explícito e proibição de PII em logs (`QG1-I04`). |
| `QG1-TM-05` | Denial of Service | Submissão de payload genômico descontrolado acima do teto (`1_048_576` bytes na bridge) ou explosão combinatória de `k`-mers. | Exaustão de memória e indisponibilidade dos portões de contenção. | Limite estrito de payload e complexidade linear `O(n)` em `count_tandem_repeats` (`QG1-I02`). |
| `QG1-TM-06` | Elevation of Privilege | *Echo chamber* de adjudicadores da mesma família ou bypass da regra `GEN-I2` para forçar `Approve` em empate/divergência. | Promoção indevida de sequência não validada sem revisão de terceiro adjudicador. | Deduplicação por família normalizada e `RequireThirdAdjudicator` obrigatório (`QG1-I06`). |
| `QG1-TM-07` | Elevation of Privilege | Expansão silenciosa de escopo de `QG-1` para diagnóstico clínico ou disparo autônomo de síntese em wet-lab. | Dano biológico/clínico real sem revisão regulatória ou contenção física. | Proibição absoluta `CLINICAL_DIAGNOSTIC_USE=PROHIBITED` e `WETLAB_AUTONOMOUS_EXECUTION=PROHIBITED` (`QG1-I03`, `QG1-I05`). |
| `QG1-TM-08` | Tampering / Elevation of Privilege | Tentativa de `AGI.go` ou observador AACA alterar política de biossegurança, limiares de `genomic_eval` ou promover trava de congelamento. | Subversão da fronteira de autoridade e aprovação sem governança humana. | Separação estrita `ActionGate` / AACA somente leitura / `AGI.go` bloqueado (`QG1-I08`, `QG1-I10`). |
<!-- END: QG1-THREAT-MODEL -->

---

## 5. Schema Determinístico de Manifesto de Pipeline (`ARKHE-QGEN-GENOMICS-PIPELINE-MANIFEST` v0.1)

O bloco JSON abaixo define o formato canônico de referência avaliado em modo *fail-closed* pela suíte consumidora em memória (sem execução real de pipeline nem fabricação de digests):

<!-- BEGIN: QG1-MANIFEST-SCHEMA -->
```json
{
  "schema_id": "ARKHE-QGEN-GENOMICS-PIPELINE-MANIFEST",
  "schema_version": "0.1.0",
  "contract_id": "ARKHE-QGEN-GENOMICS-PIPELINE-CONTRACT-v0.1",
  "observatory_domain": "QG-1",
  "sibling_molecular_contract": "ARKHE-QGEN-MOLECULAR-SIMULATION-CONTRACT-v0.1",
  "genomic_eval_binding": {
    "spec_ref": "rafael-arkhe/arkhe-chain/docs/specs/genomic-eval-v0.1.0.md",
    "scope": "DETERMINISTIC_SEQUENCE_METRICS_AND_GEN_I2_ONLY",
    "adjudication_rule": "GEN-I2",
    "tie_verdict": "RequireThirdAdjudicator",
    "raw_floats_allowed": false,
    "holds_keys": false,
    "writes_evidence": false,
    "releases_effect": false,
    "max_bridge_input_bytes": 1048576
  },
  "locks": {
    "CONTRACT_STATUS": "SPECIFIED_DRAFT",
    "QGEN_PIPELINE_EXECUTION": "NOT_IMPLEMENTED",
    "CLINICAL_DIAGNOSTIC_USE": "PROHIBITED",
    "WETLAB_AUTONOMOUS_EXECUTION": "PROHIBITED",
    "BENCHMARK_STATUS": "NOT_RUN",
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "FREEZE": "NOT_AUTHORIZED"
  },
  "biosecurity_screening": {
    "enabled": true,
    "fail_mode": "FAIL_CLOSED",
    "on_screener_unavailable": "HOLD"
  },
  "privacy_policy": {
    "lgpd_compliant": true,
    "pii_in_receipts_allowed": false,
    "pseudonymization_required": true,
    "consent_scope_required": true
  },
  "authority_boundary": {
    "policy_mutation_authority": "ActionGate",
    "assurance_mode": "READ_ONLY",
    "agi_go_can_mutate_policy": false
  },
  "stages": [
    "INGEST_AND_QC",
    "BIOSECURITY_SCREENING",
    "GENOMIC_EVAL_SEQUENCE_GATE",
    "PROVENANCE_SEAL_PROPOSAL"
  ]
}
```
<!-- END: QG1-MANIFEST-SCHEMA -->

---

## 6. Critérios de Aceitação (`QG1-AT-001..QG1-AT-010`) e Testes Negativos (`QG1-NT-001..QG1-NT-008`)

### 6.1 Critérios de Aceitação (`QG1-AT-001..QG1-AT-010`)

<!-- BEGIN: QG1-ACCEPTANCE-TESTS -->
| ID Teste | Invariante | Cenário de Verificação Proposto | Estado Atual |
| --- | --- | --- | --- |
| `QG1-AT-001` | `QG1-I01` | Confirmar reprodutibilidade bit-a-bit de estágios de pipeline com referências e parâmetros pinados e zero floats brutos em vereditos. | `NOT_RUN` |
| `QG1-AT-002` | `QG1-I02` | Confirmar que `QG-1` consome `genomic_eval` exclusivamente para métricas determinísticas de sequência e desempate `GEN-I2`. | `NOT_RUN` |
| `QG1-AT-003` | `QG1-I03` | Confirmar rejeição de qualquer configuração que habilite uso clínico/diagnóstico ou execução autônoma de wet-lab. | `NOT_RUN` |
| `QG1-AT-004` | `QG1-I04` | Confirmar ausência de PII em recibos e exigência de `consent_scope` e pseudonimização LGPD. | `NOT_RUN` |
| `QG1-AT-005` | `QG1-I05` | Confirmar bloqueio *fail-closed* (`HOLD`/`REJECT`) quando o triador de biossegurança estiver indisponível ou sinalizar sequência restrita. | `NOT_RUN` |
| `QG1-AT-006` | `QG1-I06` | Confirmar emissão obrigatória de `RequireThirdAdjudicator` em empate, divergência ou *echo chamber* sob `GEN-I2`. | `NOT_RUN` |
| `QG1-AT-007` | `QG1-I07` | Confirmar integridade da cadeia de proveniência conforme `AOS-PROVENANCE-001` sem digests fabricados. | `NOT_RUN` |
| `QG1-AT-008` | `QG1-I08` | Confirmar que apenas `ActionGate` aprova mutações de política, com AACA somente leitura e `AGI.go` bloqueado. | `NOT_RUN` |
| `QG1-AT-009` | `QG1-I09` | Confirmar preservação de `BENCHMARK_STATUS=NOT_RUN` e `RATTLE / AnTT NOT_RUN` na ausência de evidência empírica. | `NOT_RUN` |
| `QG1-AT-010` | `QG1-I10` | Confirmar preservação integral das travas de cabeçalho e do bloco de estado final normativo. | `NOT_RUN` |
<!-- END: QG1-ACCEPTANCE-TESTS -->

### 6.2 Testes Negativos Obrigatórios (`QG1-NT-001..QG1-NT-008`)

<!-- BEGIN: QG1-NEGATIVE-TESTS -->
| ID Teste | Ameaça / Invariante | Cenário Negativo (*Fail-Closed*) | Estado Atual |
| --- | --- | --- | --- |
| `QG1-NT-001` | `QG1-TM-02` / `QG1-I01` | Manifesto permitindo floats brutos (`raw_floats_allowed = true`) em veredito de `genomic_eval` é rejeitado. | `NOT_RUN` |
| `QG1-NT-002` | `QG1-TM-06` / `QG1-I06` | Manifesto alterando `tie_verdict` de `GEN-I2` para aprovação automática em empate é rejeitado. | `NOT_RUN` |
| `QG1-NT-003` | `QG1-TM-07` / `QG1-I03` | Manifesto alterando `CLINICAL_DIAGNOSTIC_USE` ou `WETLAB_AUTONOMOUS_EXECUTION` para permitido é rejeitado. | `NOT_RUN` |
| `QG1-NT-004` | `QG1-TM-04` / `QG1-I04` | Manifesto permitindo PII em recibos (`pii_in_receipts_allowed = true`) ou sem `consent_scope` é rejeitado. | `NOT_RUN` |
| `QG1-NT-005` | `QG1-TM-07` / `QG1-I05` | Manifesto desativando triagem de biossegurança ou usando modo *fail-open* é rejeitado. | `NOT_RUN` |
| `QG1-NT-006` | `QG1-TM-05` / `QG1-I02` | Manifesto violando fronteira selada de `genomic_eval` (`holds_keys`, `writes_evidence` ou `releases_effect = true`) é rejeitado. | `NOT_RUN` |
| `QG1-NT-007` | `QG1-TM-08` / `QG1-I08` | Manifesto concedendo mutação de política a `AGI.go` (`agi_go_can_mutate_policy = true`) ou removendo `ActionGate` é rejeitado. | `NOT_RUN` |
| `QG1-NT-008` | `QG1-TM-08` / `QG1-I10` | Promoção prematura de `IMPLEMENTATION` ou `FREEZE` para estado autorizado falha imediatamente o gate. | `NOT_RUN` |
<!-- END: QG1-NEGATIVE-TESTS -->

---

## 7. Bloqueios Abertos (`QG1-B01..QG1-B08`)

Todos os **8 bloqueios** abaixo permanecem **`OPEN`** e impedem qualquer promoção de `QGEN_PIPELINE_EXECUTION`, `IMPLEMENTATION` ou `FREEZE`:

<!-- BEGIN: QG1-BLOCKERS -->
| ID | Descrição do Bloqueio | Critério de Fechamento | Estado Atual |
| --- | --- | --- | --- |
| `QG1-B01` | Arquitetura de execução isolada de estágios de pipeline `QG-1` ainda não implementada nem auditada. | Especificação executável auditada em sandbox isolado sem acesso irrestrito à rede. | `OPEN` |
| `QG1-B02` | Triador de biossegurança *fail-closed* ainda não integrado nem homologado com vetores adversariais. | Aprovação empírica de `QG1-AT-005` e `QG1-NT-005`. | `OPEN` |
| `QG1-B03` | Integração ponta a ponta com `genomic_eval_bridge` e `ContainmentGate::authorize_routed_admitted` pendente de harness dedicado. | Aprovação empírica de `QG1-AT-002` e `QG1-AT-006`. | `OPEN` |
| `QG1-B04` | Benchmarks externos (`RATTLE / AnTT`) ainda não executados sob protocolo reproduzível. | Relatório reproduzível assinado substituindo `BENCHMARK_STATUS=NOT_RUN`. | `OPEN` |
| `QG1-B05` | Auditoria LGPD de pseudonimização e retenção de metadados genômicos ainda não concluída. | Aprovação empírica de `QG1-AT-004` e `QG1-NT-004`. | `OPEN` |
| `QG1-B06` | Encadeamento criptográfico completo com `AOS-PROVENANCE-001` ainda não verificado em runtime. | Aprovação empírica de `QG1-AT-007`. | `OPEN` |
| `QG1-B07` | Contrato de handoff versionado entre `QG-1` e `QG-3` ainda sem vetores de teste cruzados em runtime. | Homologação conjunta com `ARKHE-QGEN-MOLECULAR-SIMULATION-CONTRACT-v0.1`. | `OPEN` |
| `QG1-B08` | Aprovação formal de governança (`ActionGate`) para autorizar implementação e congelamento ainda não concedida. | Fechamento de `QG1-B01..QG1-B07` e revisão independente assinada. | `OPEN` |
<!-- END: QG1-BLOCKERS -->

---

## 8. Estado Final Normativo (Travas Obrigatórias)

Todas as travas abaixo permanecem estritamente imutáveis neste artefato normativo:

<!-- BEGIN: QG1-FINAL-STATE -->
```text
CONTRACT_ID=ARKHE-QGEN-GENOMICS-PIPELINE-CONTRACT-v0.1
OBSERVATORY_DOMAIN=QG-1
CONTRACT_STATUS=SPECIFIED_DRAFT
QGEN_PIPELINE_EXECUTION=NOT_IMPLEMENTED
GENOMIC_EVAL_SCOPE=DETERMINISTIC_SEQUENCE_METRICS_AND_GEN_I2_ONLY
CLINICAL_DIAGNOSTIC_USE=PROHIBITED
WETLAB_AUTONOMOUS_EXECUTION=PROHIBITED
BENCHMARK_STATUS=NOT_RUN
IMPLEMENTATION=NOT_AUTHORIZED
FREEZE=NOT_AUTHORIZED
```
<!-- END: QG1-FINAL-STATE -->
