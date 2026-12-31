# Contrato Normativo de Pipeline Genômico do Observatório ARKHE-QGEN — `ARKHE-QGEN-GENOMICS-PIPELINE-CONTRACT-v0.1`

> **AVISO EPISTÊMICO E TRAVAS NORMATIVAS ESTRITAS (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-QGEN-GENOMICS-PIPELINE-CONTRACT-v0.1`
> - **Domínio / Fase do Observatório:** `ARKHE-QGEN` / `QG-1` (*Pipeline Clássico Determinístico de Genômica e Interoperabilidade GA4GH*)
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Versão:** `v0.1.0 · Normative Draft`
> - **Estado Normativo Obrigatório:** `SPECIFIED_DRAFT`
> - **Contrato Irmão (`QG-3`/`QG-4`):** `docs/contracts/ARKHE-QGEN-MOLECULAR-SIMULATION-CONTRACT-v0.1.md`
> - **Primitiva Determinística Consumida e Fronteira de Não-Duplicação (`arkhe-chain`):** `rafael-arkhe/arkhe-chain/cognition/arkhe-cognition-sdk/src/genomic_eval.rs` (`rafael-arkhe/arkhe-chain/docs/specs/genomic-eval-v0.1.0.md` — restrito a métricas determinísticas de sequência e desempate `GEN-I2`)
> - **Política de Consumo de Schemas AOS:** `READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS` (`docs/contracts/AOS-AUTH-001.schema.json`, `docs/contracts/AOS-EFFECT-001.schema.json`, `docs/contracts/AOS-PROVENANCE-001.schema.json`, `docs/contracts/AOS-RECOVERY-001.schema.json`)
> - **Travas Obrigatórias de Cabeçalho:**
>   - `CONTRACT_STATUS=SPECIFIED_DRAFT`
>   - `OBSERVATORY_DOMAIN=QG-1`
>   - `QGEN_PIPELINE_EXECUTION=NOT_IMPLEMENTED`
>   - `CLASSICAL_BASELINE=NOT_IMPLEMENTED`
>   - `MOLECULAR_SIMULATION=NOT_AUTHORIZED`
>   - `CLINICAL_DIAGNOSTIC_USE=PROHIBITED`
>   - `WETLAB_AUTONOMOUS_EXECUTION=PROHIBITED`
>   - `BENCHMARK_STATUS=NOT_RUN`
>   - `BENCHMARKS=NOT_RUN`
>   - `TESTS=NOT_RUN`
>   - `IMPLEMENTATION=NOT_AUTHORIZED`
>   - `FREEZE=NOT_AUTHORIZED`
> - **Separação Epistêmica Estrita:** `SPECIFIED_DRAFT ≠ IMPLEMENTED ≠ BENCHMARKED ≠ CLINICALLY_VALIDATED ≠ FREEZE`

---

## 1. Escopo, Fronteiras Epistêmicas e Não-Objetivos

Este documento especifica o contrato normativo e *fail-closed* **`ARKHE-QGEN-GENOMICS-PIPELINE-CONTRACT-v0.1`** para o domínio **`QG-1`** do observatório **`ARKHE-QGEN`**. Seu escopo cobre exclusivamente a especificação arquitetural, os contratos de dados e os portões de governança para pipelines genômicos clássicos reproduzíveis:

1. Ingestão auditável e cobertura normativa `GEN-01..08` de controle de qualidade (QC), alinhamento, chamada/normalização de variantes e interoperabilidade `GA4GH` (`FASTA`, `FASTQ`, `SAM/BAM`, `CRAM`, `VCF/BCF`, `BED`, `GA4GH VRS v2.0`, `GA4GH Phenopackets` e referência de verdade `GIAB HG002`) com fixação determinística de referências, versões de ferramentas e parâmetros.
2. Contratos de dados canônicos `GENOMIC_DATASET` e `GENOMIC_VARIANT_SET`, cada um exigindo exatamente **15 campos mínimos obrigatórios** validados em modo *fail-closed*.
3. Triagem de biossegurança *fail-closed* prévia a qualquer anotação ou encaminhamento *downstream*, impondo bloqueio imediato em caso de indisponibilidade do triador.
4. Integração estritamente delimitada e de **não-duplicação** com a primitiva pura `genomic_eval` (`rafael-arkhe/arkhe-chain/cognition/arkhe-cognition-sdk/src/genomic_eval.rs`, especificada em `rafael-arkhe/arkhe-chain/docs/specs/genomic-eval-v0.1.0.md`) para métricas determinísticas de sequência (inteiros / *basis points*, sem floats brutos) e desempate *fail-closed* `GEN-I2` (`RequireThirdAdjudicator`).
5. Rastreabilidade criptográfica de proveniência (`AOS-PROVENANCE-001`), privacidade genômica compatível com LGPD (proibição de PII em recibos/logs) e contenção sob `ActionGate` / `ContainmentGate`.

### 1.1 Não-Objetivos Explícitos e Proibições Absolutas (`FAIL-CLOSED`)

Enquanto vigorarem `CONTRACT_STATUS=SPECIFIED_DRAFT`, `CLASSICAL_BASELINE=NOT_IMPLEMENTED`, `MOLECULAR_SIMULATION=NOT_AUTHORIZED`, `BENCHMARKS=NOT_RUN`, `TESTS=NOT_RUN`, `IMPLEMENTATION=NOT_AUTHORIZED` e `FREEZE=NOT_AUTHORIZED`, permanecem absolutamente **proibidos e fora de escopo**:

1. **Sem uso clínico ou diagnóstico (`CLINICAL_DIAGNOSTIC_USE=PROHIBITED`):** nenhuma saída deste contrato ou de pipelines futuros constitui laudo clínico, diagnóstico médico, prescrição terapêutica ou dispositivo médico regulado.
2. **Sem execução autônoma de wet-lab (`WETLAB_AUTONOMOUS_EXECUTION=PROHIBITED`):** é estritamente proibido acoplar saídas de `QG-1` a robôs de síntese, encomenda automática de oligonucleotídeos ou protocolos de laboratório úmido sem autorização regulatória e humana independente fora deste contrato.
3. **Sem alegação de benchmark executado (`BENCHMARK_STATUS=NOT_RUN`, `BENCHMARKS=NOT_RUN`):** benchmarks externos permanecem não executados (incluindo `GIAB HG002` e `RATTLE / AnTT NOT_RUN` em `genomic_eval`); nenhum recibo pode alegar validação empírica não realizada.
4. **Sem mutação de schemas AOS canônicos:** os arquivos `AOS-AUTH-001.schema.json`, `AOS-EFFECT-001.schema.json`, `AOS-PROVENANCE-001.schema.json` e `AOS-RECOVERY-001.schema.json` são consumidos exclusivamente em modo somente leitura (`READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS`).

### 1.2 Critério Global de Aceitação de Artefato Genômico (*Fail-Closed*)

```text
ACCEPT_GENOMIC_ARTIFACT = Schema15FieldsValid ∧ FormatIntegrityValid ∧ ReferenceDigestPinned ∧ Ga4ghConformanceValid ∧ PrivacyScopeBound ∧ GenomicEvalBoundaryPreserved ∧ StatusLocksPreserved
```

- Se qualquer predicado for avaliado como `FALSE` ou `INDETERMINATE`, o artefato é rejeitado imediatamente em modo *fail-closed* (`REJECT`).
- Em conformidade com `QG-I01` (objetos distintos), um `GENOMIC_DATASET` ou `GENOMIC_VARIANT_SET` **nunca** é tratado como equivalente a proteína, estrutura eletrônica ou `MOLECULAR_MODEL`.

---

## 2. Fronteira Delimitada face ao `genomic_eval` (`arkhe-chain`) e Contratos Irmãos

A separação de responsabilidades entre o observatório **`ARKHE-QGEN` (`QG-1`)** em `rafael-arkhe/arkhe-os` e a especificação **`genomic_eval` v0.1.0** em `rafael-arkhe/arkhe-chain` é rígida, sem duplicação e não negociável:

<!-- BEGIN: QG1-BOUNDARY-MATRIX -->
| Componente / Contrato | Repositório Canônico | Responsabilidade Exclusiva | Proibição Explícita (*Fail-Closed*) |
| --- | --- | --- | --- |
| `ARKHE-QGEN-GENOMICS-PIPELINE-CONTRACT-v0.1` (`QG-1`) | `rafael-arkhe/arkhe-os` | Governança normativa do observatório de pipeline genômico clássico (`GEN-01..08`, `GENOMIC_DATASET`, `GENOMIC_VARIANT_SET`, proveniência, biossegurança, LGPD, bloqueios e handoff para `QG-3`). | Não substitui `ContainmentGate`, não duplica `genomic_eval`, não executa wet-lab, não emite diagnóstico clínico e não altera `genomic_eval`. |
| `genomic_eval` (`docs/specs/genomic-eval-v0.1.0.md`) | `rafael-arkhe/arkhe-chain` | Primitiva pura determinística de métricas de sequência (`count_tandem_repeats`, `kmer_overlap_bps`, `cpg_oe_bps` em inteiros / *basis points*) e regra de desempate `GEN-I2` (`RequireThirdAdjudicator`). | Proibido realizar I/O de rede, custodiar chaves (`GENOMIC_EVAL_HOLDS_KEYS = false`), gravar evidências (`GENOMIC_EVAL_WRITES_EVIDENCE = false`), liberar efeitos (`GENOMIC_EVAL_RELEASES_EFFECT = false`), usar floats brutos ou absorver orquestração de pipeline `QG-1`. |
| `ARKHE-QGEN-MOLECULAR-SIMULATION-CONTRACT-v0.1` (`QG-3`/`QG-4`) | `rafael-arkhe/arkhe-os` | Governança normativa de simulação molecular e híbrida clássico-quântica (Hamiltonianos, campos de forças, espaço ativo, `VQE`, `MOLECULAR_MODEL`, *Cross-Domain Knowledge Graph* e orçamento de erro). | Proibido consumir hipóteses de `QG-1` sem revalidação de proveniência ou alegar vantagem quântica (`QUANTUM_ADVANTAGE_CLAIM=PROHIBITED`). |
| `AOS-AUTH-001` / `AOS-EFFECT-001` / `AOS-PROVENANCE-001` / `AOS-RECOVERY-001` | `rafael-arkhe/arkhe-os` | Contratos centrais de autorização, controle de efeito, proveniência criptográfica e recuperação (consumo somente leitura). | Proibida qualquer mutação nos schemas canônicos para acomodar rascunhos `QG-1`. |
<!-- END: QG1-BOUNDARY-MATRIX -->

### 2.1 Fronteira Explícita de Não-Duplicação com `genomic_eval` (`arkhe-chain`)

1. **Fonte Única de Verdade do Avaliador Determinístico:** o módulo `genomic_eval` em `rafael-arkhe/arkhe-chain/cognition/arkhe-cognition-sdk/src/genomic_eval.rs` (especificado em `docs/specs/genomic-eval-v0.1.0.md`) é o **único avaliador determinístico canônico de sequência e regra de desempate `GEN-I2`** (`RequireThirdAdjudicator`) do ecossistema Arkhe.
2. **Invariantes Preservados na Fronteira Selada de `genomic_eval`:**
   - `GENOMIC_EVAL_HOLDS_KEYS = false` (não detém chaves criptográficas);
   - `GENOMIC_EVAL_WRITES_EVIDENCE = false` (não grava evidências diretamente);
   - `GENOMIC_EVAL_RELEASES_EFFECT = false` (não libera efeitos operacionais);
   - Zero ponto flutuante bruto (`f32`/`f64`) em métricas, vereditos ou recibos (`receipt_schema_version = "0.3.3"`), usando exclusivamente inteiros e *basis points* (`count_tandem_repeats`, `kmer_overlap_bps` via Jaccard, `cpg_oe_bps` via Gardiner-Garden & Frommer);
   - Status honestos preservados (`GENOMIC_EVAL_SPEC_STATUS = "NOT_FROZEN"`, `GENOMIC_EVAL_BENCHMARK_STATUS = "RATTLE / AnTT NOT_RUN"`).
3. **Regra de Consumo Unidirecional (`QG-1 -> genomic_eval`) e Desempate `GEN-I2`:**
   - Deduplicação anti-*echo chamber* por `adjudicator_family`;
   - Prevalência de violação dura de métrica determinística (`GenomicEvalVerdict::Reject` -> `ReviewVerdict::AutoReject`);
   - Empate, divergência entre adjudicadores, quórum insuficiente, métrica indisponível ou `automation_approved == false` resultam obrigatoriamente em `GenomicEvalVerdict::RequireThirdAdjudicator` (`ReviewVerdict::ReviewRequired`), nunca em promoção automática;
   - Consumo via Bridge/CLI selada (`genomic-eval-bridge/v0.1.0`, teto `1_048_576` bytes, varredura estrita F0.1 contra chaves duplicadas/colisões NFC, rejeição de floats brutos e de override de política via `stdin`), convertendo o relatório em `ReviewDecision` para `ContainmentGate::authorize_routed_admitted`.
4. **Proibição Absoluta de Duplicação em `arkhe-os`:**
   - `rafael-arkhe/arkhe-os` **não** reimplementa `count_tandem_repeats`, `kmer_overlap_bps`, `cpg_oe_bps` nem a máquina de desempate `GEN-I2`;
   - O escopo de `ARKHE-QGEN-GENOMICS-PIPELINE-CONTRACT-v0.1` (`QG-1`) limita-se a especificar o pipeline clássico de dados genômicos (`FASTA`, `FASTQ`, `SAM/BAM`, `CRAM`, `VCF/BCF`, `BED`, `GA4GH VRS v2.0`, `Phenopackets`, `GIAB HG002`) e os contratos `GENOMIC_DATASET` / `GENOMIC_VARIANT_SET` que alimentam a fronteira selada de `genomic_eval` (`arkhe-chain`).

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
| `QG1-I09` | Honestidade Epistêmica de Benchmarks | Benchmarks externos permanecem marcados como `BENCHMARK_STATUS=NOT_RUN` (`BENCHMARKS=NOT_RUN`, `GIAB HG002` e `RATTLE / AnTT NOT_RUN` em `genomic_eval`) até execução reproduzível e auditada. | Promoção prematura de benchmark para estado aprovado/executado sem evidência falha o gate. |
| `QG1-I10` | Imutabilidade das Travas de Rascunho | Permanecem imutáveis `CONTRACT_STATUS=SPECIFIED_DRAFT`, `QGEN_PIPELINE_EXECUTION=NOT_IMPLEMENTED`, `CLASSICAL_BASELINE=NOT_IMPLEMENTED`, `MOLECULAR_SIMULATION=NOT_AUTHORIZED`, `IMPLEMENTATION=NOT_AUTHORIZED` e `FREEZE=NOT_AUTHORIZED`. | Remoção ou promoção prematura de qualquer trava de rascunho falha a suíte consumidora. |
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

### 5.1 Cobertura Normativa do Pipeline Genômico (`GEN-01..08`)

<!-- BEGIN: GEN-COVERAGE -->
| ID | Estágio / Domínio | Regra Normativa Obrigatória | Formatos / Padrões Vinculados | Condição de Falha (*Fail-Closed*) |
| --- | --- | --- | --- | --- |
| `GEN-01` | **Ingestão Imutável de Sequências e Leituras** | Toda sequência de referência ou leitura bruta entra no pipeline com hash criptográfico (`SHA-256`), validação estrita de alfabeto ASCII/IUPAC e registro imutável de metadados em `GENOMIC_DATASET`. | `FASTA`, `FASTQ` | Arquivo truncado, cabeçalho malformado, byte não-ASCII ou digest divergente resulta em `REJECT`. |
| `GEN-02` | **Controle de Qualidade (QC) Determinístico** | Métricas de qualidade pré-alinhamento (escore Phred, comprimento, taxa de bases ambíguas `N`, cobertura e conteúdo GC) são calculadas de forma determinística e anexadas ao `GENOMIC_DATASET` antes de qualquer alinhamento. | `FASTQ` | Ausência de sumário de qualidade ou métrica abaixo do piso de política bloqueia progressão (`REJECT`). |
| `GEN-03` | **Alinhamento Determinístico e Compactação Referenciada** | O alinhamento contra genoma de referência explicitamente fixado (`reference_genome_build` + `reference_genome_digest`) produz artefatos ordenados e indexáveis em `SAM/BAM` ou compactação referenciada `CRAM` com vinculação exata de referência. | `SAM/BAM`, `CRAM`, `FASTA` | Referência ausente, digest de referência incompatível ou arquivo `CRAM` sem sequência de referência resolúvel resulta em `REJECT`. |
| `GEN-04` | **Chamada de Variantes, Normalização e Regiões-Alvo** | Variantes são chamadas com parâmetros fixados por digest, normalizadas à esquerda com parsimônia e serializadas em `VCF/BCF`, sempre acompanhadas das regiões-alvo e máscaras de confiança em `BED`. | `VCF/BCF`, `BED` | Variante não normalizada, sistema de coordenadas ambíguo (`0-based` vs. `1-based`) ou ausência de `target_regions_bed_digest` resulta em `REJECT`. |
| `GEN-05` | **Interoperabilidade Normativa `GA4GH`** | Variantes canônicas devem ser endereçáveis via `GA4GH VRS v2.0` (identificação computacional determinística de alelos) e metadados clínicos/fenotípicos observados devem ser transportados exclusivamente via `GA4GH Phenopackets`, sem promover associação fenotípica a causalidade. | `GA4GH VRS v2.0`, `GA4GH Phenopackets` | Identificador de variante incompatível com `VRS v2.0` ou mistura de fenótipo observado com alegação causal não verificada resulta em `REJECT`. |
| `GEN-06` | **Benchmarking Reproduzível (`GIAB HG002`)** | A qualificação do baseline clássico exige avaliação reproduzível contra o conjunto de verdade `GIAB HG002` (NIST Genome in a Bottle) restrito às regiões de alta confiança em `BED` e estritamente isolado por sub-trilha (`QGEN-SRQ-001A`: `GRCh38 + GIAB v4.2.1`, ativa no Dataset Lock v0.1; `QGEN-SRQ-001B`: `T2T-HG002 v1.1 + GIAB v5.0q`, diferida para Fase 2+); enquanto não executado de forma independente, o status permanece `BENCHMARKS=NOT_RUN` e `CLASSICAL_BASELINE=NOT_IMPLEMENTED`. | `GIAB HG002`, `VCF/BCF`, `BED` | Alegação de baseline validado sem execução reproduzível sobre `GIAB HG002` ou mistura de coordenadas entre `QGEN-SRQ-001A` e `QGEN-SRQ-001B` (`FAIL_REFERENCE_ASSEMBLY_MISMATCH`) resulta em `REJECT`. |
| `GEN-07` | **Privacidade, Consentimento e Proveniência Criptográfica** | Todo artefato genômico utiliza identificador pseudonimizado (`sample_pseudonym_id`), declara `consent_and_privacy_scope` explícito e preserva cadeia de proveniência imutável (`provenance_record_uri`) sem vazamento de PII em logs ou recibos. | `GENOMIC_DATASET`, `GENOMIC_VARIANT_SET` | Presença de PII direta, ausência de escopo de consentimento ou quebra de proveniência resulta em `REJECT`. |
| `GEN-08` | **Fronteira Selada de Avaliação e Desempate `GEN-I2`** | A avaliação determinística de sequência e a agregação de votos de adjudicadores sob a regra `GEN-I2` (`RequireThirdAdjudicator`) são delegadas exclusivamente ao módulo `genomic_eval` em `rafael-arkhe/arkhe-chain`, sem reimplementação ou duplicação em `arkhe-os`. | `genomic_eval` (`arkhe-chain`), `GEN-I2` | Qualquer tentativa de duplicar `genomic_eval` em `arkhe-os` ou burlar `RequireThirdAdjudicator` em empate/divergência resulta em `REJECT`. |
<!-- END: GEN-COVERAGE -->

### 5.2 Catálogo Normativo de Formatos Genômicos e Padrões `GA4GH`

<!-- BEGIN: GENOMIC-FORMATS -->
| Formato / Padrão | Categoria | Papel no Pipeline `QG-1` | Requisitos Normativos de Integridade | Regra *Fail-Closed* |
| --- | --- | --- | --- | --- |
| `FASTA` | Sequência de referência / contigs | Fornece sequências de referência e índices (`.fai`) com digest criptográfico fixado. | Alfabeto ASCII/IUPAC válido, digest `SHA-256` registrado em `reference_genome_digest`. | Divergência de digest ou sequência corrompida bloqueia alinhamento e chamada. |
| `FASTQ` | Leituras brutas + qualidade Phred | Entrada primária de sequenciamento para controle de qualidade (`GEN-02`) e alinhamento (`GEN-03`). | Emparelhamento válido (`single-end`/`paired-end`), comprimento idêntico entre base e string Phred. | Registro truncado ou inconsistência base/qualidade resulta em `REJECT`. |
| `SAM/BAM` | Alinhamento textual / binário | Representação auditável de alinhamentos ordenados por coordenada com cabeçalho `@HD/@SQ/@RG/@PG`. | Cabeçalho completo referenciando o mesmo `reference_genome_build` e índice `.bai` consistente. | Ausência de `@SQ`/`@PG` ou desalinhamento de referência resulta em `REJECT`. |
| `CRAM` | Alinhamento compactado por referência | Armazenamento compacto de longo prazo dependente da sequência `FASTA` exata. | Vinculação obrigatória por digest de sequência de referência (`M5`/`reference_genome_digest`). | `CRAM` sem referência verificável por digest resulta em `REJECT`. |
| `VCF/BCF` | Chamada de variantes textual / binária | Serialização canônica de SNVs, indels e genótipos normalizados (`GEN-04`). | Cabeçalho com build de referência, filtros explícitos, normalização determinística e índice `.tbi`/`.csi`. | Coordenadas fora da referência, campo obrigatório ausente ou variante não normalizada resulta em `REJECT`. |
| `BED` | Intervalos genômicos (`0-based`, semiaberto) | Define regiões-alvo, máscaras de acessibilidade e regiões de alta confiança (`GIAB HG002`). | Intervalos válidos (`start < end`), sem mistura silenciosa com coordenadas `1-based` de `VCF`. | Intervalo invertido (`start >= end`) ou confusão de sistema de coordenadas resulta em `REJECT`. |
| `GA4GH VRS v2.0` | Padrão de representação de variação | Identificação computacional canônica e determinística de alelos e localizações genômicas. | Versão fixada explicitamente como `VRS v2.0` no contrato `GENOMIC_VARIANT_SET`. | Versão ausente ou representação ambígua sem normalização `VRS v2.0` resulta em `REJECT`. |
| `GA4GH Phenopackets` | Padrão de intercâmbio fenotípico | Empacotamento estruturado de observações fenotípicas e metadados de amostra desacoplados de causalidade. | Referência explícita (`phenopacket_ref`) com pseudonimização e escopo de consentimento. | Inclusão de PII direta ou promoção automática de fenótipo a causa biológica resulta em `REJECT`. |
| `GIAB HG002` | Referência de benchmark (`NIST GIAB`) | Conjunto de verdade de referência para validação futura do baseline clássico (`GEN-06`), particionado nas sub-trilhas isoladas `QGEN-SRQ-001A` (`GRCh38 + GIAB v4.2.1`) e `QGEN-SRQ-001B` (`T2T-HG002 v1.1 + GIAB v5.0q`). | Versão do truth set, montagem de referência e regiões de alta confiança `BED` fixadas sem mistura de coordenadas; status atual `BENCHMARKS=NOT_RUN`. | Alegar conformidade com `GIAB HG002` sem execução reproduzível auditada ou misturar coordenadas entre `GRCh38` e `T2T-HG002 v1.1` (`FAIL_REFERENCE_ASSEMBLY_MISMATCH`) resulta em `REJECT`. |
<!-- END: GENOMIC-FORMATS -->

#### 5.2.1 Sub-trilhas Isoladas de Benchmark `GIAB HG002` (`QGEN-SRQ-001A` vs `QGEN-SRQ-001B`)

Para garantir paridade normativa entre `ARKHE-QGEN-SCIENTIFIC-RESEARCH-QUESTIONS-v0.1`, o Dataset Lock v0.1 (`ARKHE-QGEN-GIAB-HG002-DATASET-LOCK-v0.1`) e este contrato `QG-1`, o benchmark `GIAB HG002` permanece dividido em duas sub-trilhas mutuamente exclusivas com bloqueio explícito de mistura de coordenadas:

<!-- BEGIN: QG1-SRQ001-SUBTRACKS -->
| Sub-trilha | Referência Genômica | Conjunto de Verdade (*Truth Set*) | Estado / Fase Normativa | Regra de Isolamento e Bloqueio de Coordenadas (*Fail-Closed*) |
| --- | --- | --- | --- | --- |
| `QGEN-SRQ-001A` | `GRCh38` (`GCA_000001405.15_GRCh38_no_alt_analysis_set.fna.gz`) | `GIAB v4.2.1` (`GIAB_V4.2.1`, `LEGACY_COMPATIBILITY_TRACK`) | **Ativa no Dataset Lock v0.1** (`BENCHMARKS=NOT_RUN`) | Bloqueio explícito de mistura de coordenadas: proibido combinar FASTA, índices, BAM/CRAM, VCF/BCF, regiões `BED` ou métricas com `T2T-HG002 v1.1` ou `GIAB v5.0q` (`FAIL_REFERENCE_ASSEMBLY_MISMATCH` / `REJECT`). |
| `QGEN-SRQ-001B` | `T2T-HG002 v1.1` (`T2T_HG002_V1.1`) | `GIAB v5.0q` (`GIAB HG002 v5.0q`, `GIAB_V5.0Q`) | **Diferida para Fase 2+** (exige contrato de Dataset Lock independente) | Bloqueio explícito de mistura de coordenadas: proibido combinar FASTA, índices, BAM/CRAM, VCF/BCF, regiões `BED` ou métricas com `GRCh38` ou `GIAB v4.2.1` (`FAIL_REFERENCE_ASSEMBLY_MISMATCH` / `REJECT`). |
<!-- END: QG1-SRQ001-SUBTRACKS -->

- **Regra *Fail-Closed* de Isolamento de Coordenadas:** qualquer `GENOMIC_DATASET` ou `GENOMIC_VARIANT_SET` que combine `reference_genome_build` de `GRCh38` (`QGEN-SRQ-001A`) com `GIAB v5.0q` / `T2T-HG002 v1.1` (`QGEN-SRQ-001B`), ou vice-versa, dispara rejeição imediata (`FAIL_REFERENCE_ASSEMBLY_MISMATCH` / `REJECT`).

### 5.3 Contratos de Dados Canônicos (`GENOMIC_DATASET` e `GENOMIC_VARIANT_SET` — 15 Campos Mínimos Obrigatórios)

Todo artefato produzido ou consumido em `QG-1` deve instanciar integralmente os **15 campos mínimos obrigatórios** de `GENOMIC_DATASET` ou `GENOMIC_VARIANT_SET`. A ausência, vacuidade ou nulidade indevida de qualquer um dos 15 campos dispara rejeição imediata em modo *fail-closed*.

#### 5.3.1 Contrato `GENOMIC_DATASET` (15 Campos Mínimos)

<!-- BEGIN: GENOMIC-DATASET-FIELDS -->
| # | Campo Mínimo | Tipo Canônico | Descrição Normativa | Validação *Fail-Closed* |
| --- | --- | --- | --- | --- |
| `01` | `dataset_id` | `string` (UUID / URN estável) | Identificador imutável e único do conjunto de dados genômicos. | Obrigatório, não vazio e único no registro de proveniência. |
| `02` | `schema_version` | `string` (`semver`) | Versão exata do contrato de dados `GENOMIC_DATASET` aplicada. | Obrigatório; versão incompatível ou ausente resulta em `REJECT`. |
| `03` | `sample_pseudonym_id` | `string` (opaco) | Identificador pseudonimizado da amostra biológica, sem PII direta. | Obrigatório; presença de nome/CPF/e-mail ou valor vazio resulta em `REJECT`. |
| `04` | `organism_taxon_id` | `string` (`NCBITaxon:*`) | Identificador taxonômico explícito do organismo de origem da amostra. | Obrigatório; impede mistura silenciosa entre espécies. |
| `05` | `reference_genome_build` | `string` (ex.: `GRCh38`, `T2T-CHM13`) | Identificador canônico da montagem do genoma de referência utilizado. | Obrigatório; valor genérico ou omitido resulta em `REJECT`. |
| `06` | `reference_genome_digest` | `string` (`sha256:<hex64>`) | Digest criptográfico `SHA-256` do arquivo `FASTA` de referência fixado. | Obrigatório; digest inválido ou divergente resulta em `REJECT`. |
| `07` | `data_format` | `enum` (`FASTA` \| `FASTQ` \| `SAM` \| `BAM` \| `CRAM` \| `BED`) | Formato fechado do artefato genômico transportado pelo dataset. | Obrigatório; formato fora do catálogo fechado resulta em `REJECT`. |
| `08` | `sequencing_platform` | `string` | Plataforma/tecnologia de sequenciamento (ex.: `ILLUMINA`, `PACBIO_HIFI`, `ONT`). | Obrigatório; impede interpretação sem perfil de erro da tecnologia. |
| `09` | `read_layout` | `enum` (`SINGLE_END` \| `PAIRED_END` \| `LONG_READ` \| `REFERENCE_ONLY`) | Disposição estrutural das leituras ou indicação de sequência de referência. | Obrigatório; incompatibilidade com `data_format` resulta em `REJECT`. |
| `10` | `coordinate_system` | `enum` (`ZERO_BASED_HALF_OPEN` \| `ONE_BASED_CLOSED` \| `UNALIGNED`) | Sistema de coordenadas explícito para eliminar ambiguidade entre `BED`, `SAM/BAM` e `VCF`. | Obrigatório; omissão ou sistema ambíguo resulta em `REJECT`. |
| `11` | `quality_metrics_summary` | `object` (inteiros / *basis points*) | Resumo determinístico de QC (contagem de leituras, cobertura, Phred mediano, GC em *basis points*). | Obrigatório; ausência de métricas de QC resulta em `REJECT`. |
| `12` | `content_digest_sha256` | `string` (`sha256:<hex64>`) | Digest criptográfico `SHA-256` do conteúdo integral do artefato genômico. | Obrigatório; verificação bit-a-bit antes do consumo. |
| `13` | `provenance_record_uri` | `string` (URI imutável) | Referência auditável para a cadeia de custódia e execução do pipeline gerador. | Obrigatório; quebra de rastreabilidade resulta em `REJECT`. |
| `14` | `consent_and_privacy_scope` | `string` (escopo fechado) | Escopo de consentimento, finalidade permitida e restrição de privacidade aplicável (`GEN-07`). | Obrigatório; ausência de escopo de consentimento resulta em `REJECT`. |
| `15` | `created_at_utc` | `string` (ISO-8601 UTC) | Carimbo temporal UTC de selagem do registro `GENOMIC_DATASET`. | Obrigatório; formato inválido ou sem fuso `Z`/UTC resulta em `REJECT`. |
<!-- END: GENOMIC-DATASET-FIELDS -->

#### 5.3.2 Contrato `GENOMIC_VARIANT_SET` (15 Campos Mínimos)

<!-- BEGIN: GENOMIC-VARIANT-SET-FIELDS -->
| # | Campo Mínimo | Tipo Canônico | Descrição Normativa | Validação *Fail-Closed* |
| --- | --- | --- | --- | --- |
| `01` | `variant_set_id` | `string` (UUID / URN estável) | Identificador imutável e único do conjunto de variantes chamadas. | Obrigatório, não vazio e único no registro de proveniência. |
| `02` | `schema_version` | `string` (`semver`) | Versão exata do contrato de dados `GENOMIC_VARIANT_SET`. | Obrigatório; versão incompatível resulta em `REJECT`. |
| `03` | `source_dataset_id` | `string` (FK -> `GENOMIC_DATASET.dataset_id`) | Referência criptograficamente rastreável ao `GENOMIC_DATASET` de origem. | Obrigatório; conjunto órfão sem dataset de origem resulta em `REJECT`. |
| `04` | `reference_genome_build` | `string` | Montagem do genoma de referência idêntica à do `GENOMIC_DATASET` de origem. | Obrigatório; divergência em relação ao dataset de origem resulta em `REJECT`. |
| `05` | `reference_genome_digest` | `string` (`sha256:<hex64>`) | Digest `SHA-256` exato do `FASTA` de referência usado na chamada e normalização. | Obrigatório; divergência de digest resulta em `REJECT`. |
| `06` | `serialization_format` | `enum` (`VCF` \| `BCF`) | Formato canônico de serialização das variantes (`GEN-04`). | Obrigatório; qualquer formato fora de `VCF`/`BCF` resulta em `REJECT`. |
| `07` | `ga4gh_vrs_version` | `string` (`VRS v2.0`) | Versão normativa `GA4GH VRS v2.0` utilizada na identificação computacional de alelos. | Obrigatório; deve fixar `VRS v2.0` (`GEN-05`). |
| `08` | `phenopacket_ref` | `string` (URI `GA4GH Phenopackets` ou `NONE`) | Referência estruturada ao `GA4GH Phenopackets` associado, ou `NONE` explícito quando ausente. | Obrigatório; omissão do campo ou inclusão de PII bruta resulta em `REJECT`. |
| `09` | `target_regions_bed_digest` | `string` (`sha256:<hex64>`) | Digest `SHA-256` do arquivo `BED` que delimita regiões-alvo e máscaras de confiança. | Obrigatório; chamada sem escopo espacial `BED` resulta em `REJECT`. |
| `10` | `caller_pipeline_id` | `string` (nome + versão fixada) | Identificador imutável do chamador de variantes e versão exata da toolchain. | Obrigatório; versão flutuante (`latest`) resulta em `REJECT`. |
| `11` | `caller_parameters_digest` | `string` (`sha256:<hex64>`) | Digest canônico de todos os parâmetros e limiares determinísticos do chamador. | Obrigatório; impede variação silenciosa de hiperparâmetros. |
| `12` | `normalization_policy` | `string` (ex.: `LEFT_ALIGN_PARSIMONIOUS_V1`) | Política explícita de normalização e decomposição multialélica aplicada às variantes. | Obrigatório; variantes sem política de normalização resultam em `REJECT`. |
| `13` | `giab_benchmark_reference` | `string` (ex.: `GIAB HG002 · BENCHMARKS=NOT_RUN`) | Referência explícita ao conjunto de verdade `GIAB HG002` e status honesto da avaliação. | Obrigatório; alegação de aprovação sem execução auditada resulta em `REJECT`. |
| `14` | `variant_set_digest_sha256` | `string` (`sha256:<hex64>`) | Digest criptográfico `SHA-256` do arquivo `VCF/BCF` normalizado final. | Obrigatório; garante imutabilidade ponta a ponta. |
| `15` | `genomic_eval_verdict_ref` | `string` (digest/URI de `GenomicEvalReport` ou `PENDING_GENOMIC_EVAL`) | Referência ao veredito determinístico emitido exclusivamente por `genomic_eval` (`arkhe-chain`). | Obrigatório; impede promoção sem passagem pela fronteira `GEN-I2`. |
<!-- END: GENOMIC-VARIANT-SET-FIELDS -->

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

### 6.3 Critérios de Verificação de Pipeline e Interoperabilidade (`QG1-T001..QG1-T008`)

<!-- BEGIN: QG1-VERIFICATION-CRITERIA -->
| ID | Critério Normativo | Invariante / Regra | Evidência Esperada | Status Atual |
| --- | --- | --- | --- | --- |
| `QG1-T001` | Rejeição de `FASTA`/`FASTQ` truncado, não-ASCII ou com digest divergente | `GEN-01` | Teste negativo de ingestão falhando fechado (`REJECT`) | `NOT_RUN` |
| `QG1-T002` | Determinismo das métricas de QC pré-alinhamento em inteiros/*basis points* | `GEN-02` | Repetição bit-a-bit de `quality_metrics_summary` | `NOT_RUN` |
| `QG1-T003` | Bloqueio de `SAM/BAM`/`CRAM` sem `reference_genome_digest` compatível | `GEN-03` | Teste negativo de referência divergente (`REJECT`) | `NOT_RUN` |
| `QG1-T004` | Normalização determinística de `VCF/BCF` e validação de coordenadas `BED` | `GEN-04` | Teste de paridade de normalização e rejeição de intervalo `start >= end` | `NOT_RUN` |
| `QG1-T005` | Conformidade `GA4GH VRS v2.0` e `Phenopackets` sem PII ou salto causal | `GEN-05`, `GEN-07` | Validador de schema `VRS v2.0`/`Phenopackets` + guarda anti-PII | `NOT_RUN` |
| `QG1-T006` | Benchmark reproduzível contra truth set `GIAB HG002` em regiões `BED` | `GEN-06` | Relatório independente reproduzível sobre `GIAB HG002` | `NOT_RUN` |
| `QG1-T007` | Presença obrigatória dos 15 campos mínimos em `GENOMIC_DATASET` e `GENOMIC_VARIANT_SET` | `GEN-01..07` | Suíte consumidora fail-closed rejeitando qualquer campo ausente | `NOT_RUN` |
| `QG1-T008` | Preservação da fronteira de não-duplicação com `genomic_eval` (`arkhe-chain`) e `GEN-I2` | `GEN-08`, `GEN-I2` | Verificação de delegação via `genomic-eval-bridge/v0.1.0` sem reimplementação | `NOT_RUN` |
<!-- END: QG1-VERIFICATION-CRITERIA -->

---

## 7. Bloqueios Abertos (`QG1-B01..QG1-B08`)

Todos os **8 bloqueios** abaixo permanecem **`OPEN`** e impedem qualquer promoção de `QGEN_PIPELINE_EXECUTION`, `CLASSICAL_BASELINE`, `IMPLEMENTATION` ou `FREEZE`:

<!-- BEGIN: QG1-BLOCKERS -->
| ID | Descrição do Bloqueio | Critério de Fechamento | Estado Atual |
| --- | --- | --- | --- |
| `QG1-B01` | Arquitetura de execução isolada de estágios de pipeline `QG-1` ainda não implementada nem auditada. | Especificação executável auditada em sandbox isolado sem acesso irrestrito à rede. | `OPEN` |
| `QG1-B02` | Triador de biossegurança *fail-closed* ainda não integrado nem homologado com vetores adversariais. | Aprovação empírica de `QG1-AT-005` e `QG1-NT-005`. | `OPEN` |
| `QG1-B03` | Integração ponta a ponta com `genomic_eval_bridge` e `ContainmentGate::authorize_routed_admitted` pendente de harness dedicado. | Aprovação empírica de `QG1-AT-002` e `QG1-AT-006`. | `OPEN` |
| `QG1-B04` | Benchmarks externos (`GIAB HG002` e `RATTLE / AnTT`) ainda não executados sob protocolo reproduzível. | Relatório reproduzível assinado substituindo `BENCHMARK_STATUS=NOT_RUN` e `BENCHMARKS=NOT_RUN`. | `OPEN` |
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
