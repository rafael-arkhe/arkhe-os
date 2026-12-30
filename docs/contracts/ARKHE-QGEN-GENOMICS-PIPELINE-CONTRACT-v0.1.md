# Contrato Normativo de Pipeline Genômico — `ARKHE-QGEN-GENOMICS-PIPELINE-CONTRACT-v0.1`

> **AVISO EPISTÊMICO E TRAVAS NORMATIVAS ESTRITAS (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-QGEN-GENOMICS-PIPELINE-CONTRACT-v0.1`
> - **Fase / Escopo QGEN:** `QG-1` (*Pipeline Clássico Determinístico de Genômica e Interoperabilidade GA4GH*)
> - **Versão:** `v0.1.0 · SPECIFICATION_DRAFT`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Contrato Complementar (`QG-3`/`QG-4`):** `docs/contracts/ARKHE-QGEN-MOLECULAR-SIMULATION-CONTRACT-v0.1.md`
> - **Fronteira Reconciliada (Não-Duplicação):** `rafael-arkhe/arkhe-chain/cognition/arkhe-cognition-sdk/src/genomic_eval.rs` (`docs/specs/genomic-eval-v0.1.0.md`)
> - **Travas Obrigatórias de Status:**
>   - `CLASSICAL_BASELINE=NOT_IMPLEMENTED`
>   - `MOLECULAR_SIMULATION=NOT_AUTHORIZED`
>   - `IMPLEMENTATION=NOT_AUTHORIZED`
>   - `BENCHMARKS=NOT_RUN`
>   - `TESTS=NOT_RUN`
>   - `FREEZE=NOT_AUTHORIZED`

---

## 1. Propósito, Escopo (`QG-1`) e Disciplina Epistêmica

Este documento formaliza o contrato normativo e *fail-closed* do pipeline clássico de genômica da trilha `ARKHE-QGEN` (`QG-1`), estabelecendo:

1. A cobertura normativa `GEN-01..08` da ingestão de leituras brutas até a normalização, interoperabilidade `GA4GH` e entrega auditável à fronteira de avaliação determinística;
2. O catálogo fechado de formatos genômicos (`FASTA`, `FASTQ`, `SAM/BAM`, `CRAM`, `VCF/BCF`, `BED`) e padrões `GA4GH` (`VRS v2.0`, `Phenopackets`, referência de verdade `GIAB HG002`);
3. Os contratos de dados canônicos `GENOMIC_DATASET` e `GENOMIC_VARIANT_SET`, cada um exigindo exatamente **15 campos mínimos obrigatórios** validados em modo *fail-closed*;
4. A **fronteira explícita de não-duplicação** que declara `genomic_eval` (`rafael-arkhe/arkhe-chain/cognition/arkhe-cognition-sdk/src/genomic_eval.rs`) como o único avaliador determinístico canônico de sequência e regra de desempate `GEN-I2` (`RequireThirdAdjudicator`).

Enquanto permanecerem ativas as travas `CLASSICAL_BASELINE=NOT_IMPLEMENTED`, `MOLECULAR_SIMULATION=NOT_AUTHORIZED`, `IMPLEMENTATION=NOT_AUTHORIZED`, `BENCHMARKS=NOT_RUN`, `TESTS=NOT_RUN` e `FREEZE=NOT_AUTHORIZED`, este documento **não autoriza** execução de pipeline produtivo, alegação de baseline clássico implementado, acoplamento direto com simulação molecular (`QG-3`/`QG-4`) ou uso clínico/diagnóstico.

### 1.1 Critério Global de Aceitação de Artefato Genômico (*Fail-Closed*)

```text
ACCEPT_GENOMIC_ARTIFACT = Schema15FieldsValid ∧ FormatIntegrityValid ∧ ReferenceDigestPinned ∧ Ga4ghConformanceValid ∧ PrivacyScopeBound ∧ GenomicEvalBoundaryPreserved ∧ StatusLocksPreserved
```

- Se qualquer predicado for avaliado como `FALSE` ou `INDETERMINATE`, o artefato é rejeitado imediatamente em modo *fail-closed* (`REJECT`).
- Em conformidade com `QG-I01` (objetos distintos), um `GENOMIC_DATASET` ou `GENOMIC_VARIANT_SET` **nunca** é tratado como equivalente a proteína, estrutura eletrônica ou `MOLECULAR_MODEL`.

---

## 2. Cobertura Normativa do Pipeline Genômico (`GEN-01..08`)

<!-- BEGIN: GEN-COVERAGE -->
| ID | Estágio / Domínio | Regra Normativa Obrigatória | Formatos / Padrões Vinculados | Condição de Falha (*Fail-Closed*) |
| --- | --- | --- | --- | --- |
| `GEN-01` | **Ingestão Imutável de Sequências e Leituras** | Toda sequência de referência ou leitura bruta entra no pipeline com hash criptográfico (`SHA-256`), validação estrita de alfabeto ASCII/IUPAC e registro imutável de metadados em `GENOMIC_DATASET`. | `FASTA`, `FASTQ` | Arquivo truncado, cabeçalho malformado, byte não-ASCII ou digest divergente resulta em `REJECT`. |
| `GEN-02` | **Controle de Qualidade (QC) Determinístico** | Métricas de qualidade pré-alinhamento (escore Phred, comprimento, taxa de bases ambíguas `N`, cobertura e conteúdo GC) são calculadas de forma determinística e anexadas ao `GENOMIC_DATASET` antes de qualquer alinhamento. | `FASTQ` | Ausência de sumário de qualidade ou métrica abaixo do piso de política bloqueia progressão (`REJECT`). |
| `GEN-03` | **Alinhamento Determinístico e Compactação Referenciada** | O alinhamento contra genoma de referência explicitamente fixado (`reference_genome_build` + `reference_genome_digest`) produz artefatos ordenados e indexáveis em `SAM/BAM` ou compactação referenciada `CRAM` com vinculação exata de referência. | `SAM/BAM`, `CRAM`, `FASTA` | Referência ausente, digest de referência incompatível ou arquivo `CRAM` sem sequência de referência resolúvel resulta em `REJECT`. |
| `GEN-04` | **Chamada de Variantes, Normalização e Regiões-Alvo** | Variantes são chamadas com parâmetros fixados por digest, normalizadas à esquerda com parsimônia e serializadas em `VCF/BCF`, sempre acompanhadas das regiões-alvo e máscaras de confiança em `BED`. | `VCF/BCF`, `BED` | Variante não normalizada, sistema de coordenadas ambíguo (`0-based` vs. `1-based`) ou ausência de `target_regions_bed_digest` resulta em `REJECT`. |
| `GEN-05` | **Interoperabilidade Normativa `GA4GH`** | Variantes canônicas devem ser endereçáveis via `GA4GH VRS v2.0` (identificação computacional determinística de alelos) e metadados clínicos/fenotípicos observados devem ser transportados exclusivamente via `GA4GH Phenopackets`, sem promover associação fenotípica a causalidade. | `GA4GH VRS v2.0`, `GA4GH Phenopackets` | Identificador de variante incompatível com `VRS v2.0` ou mistura de fenótipo observado com alegação causal não verificada resulta em `REJECT`. |
| `GEN-06` | **Benchmarking Reproduzível (`GIAB HG002`)** | A qualificação do baseline clássico exige avaliação reproduzível contra o conjunto de verdade `GIAB HG002` (NIST Genome in a Bottle) restrito às regiões de alta confiança em `BED`; enquanto não executado de forma independente, o status permanece `BENCHMARKS=NOT_RUN` e `CLASSICAL_BASELINE=NOT_IMPLEMENTED`. | `GIAB HG002`, `VCF/BCF`, `BED` | Alegação de baseline validado sem execução reproduzível sobre `GIAB HG002` resulta em `REJECT`. |
| `GEN-07` | **Privacidade, Consentimento e Proveniência Criptográfica** | Todo artefato genômico utiliza identificador pseudonimizado (`sample_pseudonym_id`), declara `consent_and_privacy_scope` explícito e preserva cadeia de proveniência imutável (`provenance_record_uri`) sem vazamento de PII em logs ou recibos. | `GENOMIC_DATASET`, `GENOMIC_VARIANT_SET` | Presença de PII direta, ausência de escopo de consentimento ou quebra de proveniência resulta em `REJECT`. |
| `GEN-08` | **Fronteira Selada de Avaliação e Desempate `GEN-I2`** | A avaliação determinística de sequência e a agregação de votos de adjudicadores sob a regra `GEN-I2` (`RequireThirdAdjudicator`) são delegadas exclusivamente ao módulo `genomic_eval` em `rafael-arkhe/arkhe-chain`, sem reimplementação ou duplicação em `arkhe-os`. | `genomic_eval` (`arkhe-chain`), `GEN-I2` | Qualquer tentativa de duplicar `genomic_eval` em `arkhe-os` ou burlar `RequireThirdAdjudicator` em empate/divergência resulta em `REJECT`. |
<!-- END: GEN-COVERAGE -->

---

## 3. Catálogo Normativo de Formatos Genômicos e Padrões `GA4GH`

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
| `GIAB HG002` | Referência de benchmark (`NIST GIAB`) | Conjunto de verdade de referência para validação futura do baseline clássico (`GEN-06`). | Versão do truth set e regiões de alta confiança `BED` fixadas; status atual `BENCHMARKS=NOT_RUN`. | Alegar conformidade com `GIAB HG002` sem execução reproduzível auditada resulta em `REJECT`. |
<!-- END: GENOMIC-FORMATS -->

---

## 4. Contratos de Dados Canônicos (15 Campos Mínimos Obrigatórios)

Todo artefato produzido ou consumido em `QG-1` deve instanciar integralmente os **15 campos mínimos obrigatórios** de `GENOMIC_DATASET` ou `GENOMIC_VARIANT_SET`. A ausência, vacuidade ou nulidade indevida de qualquer um dos 15 campos dispara rejeição imediata em modo *fail-closed*.

### 4.1 Contrato `GENOMIC_DATASET` (15 Campos Mínimos)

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

### 4.2 Contrato `GENOMIC_VARIANT_SET` (15 Campos Mínimos)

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

## 5. Fronteira Explícita de Não-Duplicação com `genomic_eval` (`arkhe-chain`)

A reconciliação entre `rafael-arkhe/arkhe-os` e `rafael-arkhe/arkhe-chain` estabelece uma fronteira arquitetural **estrita e sem duplicação**:

1. **Fonte Única de Verdade do Avaliador Determinístico:** o módulo `genomic_eval` em `rafael-arkhe/arkhe-chain/cognition/arkhe-cognition-sdk/src/genomic_eval.rs` (especificado em `docs/specs/genomic-eval-v0.1.0.md`) é o **único avaliador determinístico canônico de sequência e regra de desempate `GEN-I2`** (`RequireThirdAdjudicator`) do ecossistema Arkhe.
2. **Invariantes Preservados na Fronteira Selada de `genomic_eval`:**
   - `GENOMIC_EVAL_HOLDS_KEYS = false` (não detém chaves criptográficas);
   - `GENOMIC_EVAL_WRITES_EVIDENCE = false` (não grava evidências diretamente);
   - `GENOMIC_EVAL_RELEASES_EFFECT = false` (não libera efeitos operacionais);
   - Zero ponto flutuante bruto (`f32`/`f64`) em métricas, vereditos ou recibos (`receipt_schema_version = "0.3.3"`), usando exclusivamente inteiros e *basis points* (`count_tandem_repeats`, `kmer_overlap_bps` via Jaccard, `cpg_oe_bps` via Gardiner-Garden & Frommer);
   - Status honestos preservados (`GENOMIC_EVAL_SPEC_STATUS = "NOT_FROZEN"`, `GENOMIC_EVAL_BENCHMARK_STATUS = "RATTLE / AnTT NOT_RUN"`).
3. **Regra de Desempate `GEN-I2` (`RequireThirdAdjudicator`):**
   - Deduplicação anti-*echo chamber* por `adjudicator_family`;
   - Prevalência de violação dura de métrica determinística (`GenomicEvalVerdict::Reject` -> `ReviewVerdict::AutoReject`);
   - Empate, divergência entre adjudicadores, quórum insuficiente, métrica indisponível ou `automation_approved == false` resultam obrigatoriamente em `GenomicEvalVerdict::RequireThirdAdjudicator` (`ReviewVerdict::ReviewRequired`), nunca em promoção automática;
   - Consumo via Bridge/CLI selada (`genomic-eval-bridge/v0.1.0`, teto `1_048_576` bytes, varredura estrita F0.1 contra chaves duplicadas/colisões NFC, rejeição de floats brutos e de override de política via `stdin`), convertendo o relatório em `ReviewDecision` para `ContainmentGate::authorize_routed_admitted`.
4. **Proibição Absoluta de Duplicação em `arkhe-os`:**
   - `rafael-arkhe/arkhe-os` **não** reimplementa `count_tandem_repeats`, `kmer_overlap_bps`, `cpg_oe_bps` nem a máquina de desempate `GEN-I2`;
   - O escopo de `ARKHE-QGEN-GENOMICS-PIPELINE-CONTRACT-v0.1` (`QG-1`) limita-se a especificar o pipeline clássico de dados genômicos (`FASTA`, `FASTQ`, `SAM/BAM`, `CRAM`, `VCF/BCF`, `BED`, `GA4GH VRS v2.0`, `Phenopackets`, `GIAB HG002`) e os contratos `GENOMIC_DATASET` / `GENOMIC_VARIANT_SET` que alimentam a fronteira selada de `genomic_eval` (`arkhe-chain`).

---

## 6. Critérios de Verificação (`QG1-T001..QG1-T008`)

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
