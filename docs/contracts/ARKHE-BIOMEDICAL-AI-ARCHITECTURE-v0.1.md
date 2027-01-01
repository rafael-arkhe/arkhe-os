# Arquitetura Normativa de IA Biomédica — `ARKHE-BIOMEDICAL-AI-ARCHITECTURE-v0.1`

<!-- BEGIN: BIO-ARCH-EPISTEMIC-STATE -->
> **ESTADO EPISTÊMICO E TRAVAS OBRIGATÓRIAS DE GATE (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-BIOMEDICAL-AI-ARCHITECTURE-v0.1`
> - **Versão:** `v0.1.0-draft` (`NORMATIVE_DRAFT` alinhado a `ARKHE-BIOMEDICAL-EVIDENCE-CONTRACT-v0.1` e `ARKHE-BIOMEDICAL-SCHEMA-SEMANTIC-RESOLUTIONS-v0.1`)
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Idioma:** `pt-BR`
> - **Estado Epistêmico:** `SPECIFIED_DRAFT`
> - **Gate de Geração de Schema:** `SCHEMA_GENERATION_REMAINS_BLOCKED` (`BLOCKED_PENDING_APPROVAL` — nenhuma geração ou promoção de novos schemas biomédicos está autorizada sem aprovação humana explícita dos portões pré-gate)
> - **Política de Schemas Canônicos:** `READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS` (`AOS-AUTH-001`, `AOS-EFFECT-001`, `AOS-RECOVERY-001`, `AOS-PROVENANCE-001`)
> - **Workflow de Guarda em CI:** `.github/workflows/contracts-guard.yml` (`tests/test_arkhe_biomedical_evidence_contract.py`)
> - **Travas Obrigatórias Vigentes:**
>   - `V3_SCOPE=DIGITAL_BIOMARKERS_ONLY`
>   - `ARCHITECTURE=NOT_FROZEN`
>   - `IMPLEMENTATION=NOT_AUTHORIZED`
>   - `DEPLOYMENT=NOT_AUTHORIZED`
>   - `FREEZE=NOT_AUTHORIZED`
>   - `CLINICAL_RELEASE=NOT_AUTHORIZED`
>   - `CLINICAL_VALIDATION=NOT_ESTABLISHED`
>   - `REGULATORY_QUALIFICATION=NOT_ESTABLISHED`
>   - `REAL_PARTICIPANT_DATA=NOT_ACQUIRED`
>   - `AUTONOMOUS_CLINICAL_DECISION=NOT_AUTHORIZED`
>   - `REAL_PATIENT_PHI=NOT_AUTHORIZED`
>   - `SELF_VERIFICATION=FORBIDDEN`
>   - `ACTION_GATE_BYPASS=FORBIDDEN`
>   - `PRODUCTION_CODE_IN_DELIVERY=FORBIDDEN`
>   - `FAIL_CLOSED_VERDICT=INDETERMINATE`
<!-- END: BIO-ARCH-EPISTEMIC-STATE -->

---

## 1. Propósito e Escopo Pré-Gate

Este documento especifica a arquitetura normativa **`ARKHE-BIOMEDICAL-AI-ARCHITECTURE-v0.1`** no repositório `rafael-arkhe/arkhe-os` sob estado estrito **`SPECIFIED_DRAFT`**. Ele estabelece a separação estrutural em **6 planos arquiteturais (`P1..P6`) + Plano Transversal (`PT`)**, os **3 domínios biomédicos fechados (`B01–B03`)**, os **15 invariantes biomédicos centrais (`BIO-I01..BIO-I15`)** e as travas epistêmicas *fail-closed* que governam todo o pacote documental pré-gate antes de qualquer congelamento arquitetural, geração de novos schemas ou implementação em produção.

> **Princípio Arquitetural Estruturante:**
> **`Especificação arquitetural (SPECIFIED_DRAFT) ≠ implementação autorizada (IMPLEMENTATION=NOT_AUTHORIZED) ≠ implantação clínica (DEPLOYMENT=NOT_AUTHORIZED) ≠ validação clínica (CLINICAL_VALIDATION=NOT_ESTABLISHED)`**
>
> Qualquer omissão de trava, extrapolação de Contexto de Uso (`CONTEXT_OF_USE_RECORD`) ou violação de fronteira entre planos resulta obrigatoriamente em veredito **`INDETERMINATE`** (*fail-closed*).

---

## 2. Arquitetura em 6 Planos (`P1..P6`) e Plano Transversal (`PT`)

<!-- BEGIN: BIO-ARCH-PLANES -->
| Plano | Nome Canônico | Responsabilidade Normativa | Contratos / Fronteiras Vinculados |
| --- | --- | --- | --- |
| `P1` | Plano de Ingestão, Interoperabilidade e Proteção de Dados Biomédicos | Normaliza entradas externas (EHR, FHIR, OMOP, DICOM, sinais DHT e dados ômicos), exige declaração estruturada de transformação e perda semântica (`SR-03`, `semantic_loss_status`), aplica minimização de PHI/PII e bloqueia dados de pacientes reais sob `REAL_PATIENT_PHI=NOT_AUTHORIZED`. | `TB-01`, `ARKHE-QGEN-DATA-GOVERNANCE-001`, `AOS-PROVENANCE-001` |
| `P2` | Plano de Contexto de Uso (`COU`) e Governança Epistêmica | Mantém o registro imutável `CONTEXT_OF_USE_RECORD` (`cou_id`, `cou_version`, `cou_digest`), aplica a escada interna `B0–B6` (proibindo dados sintéticos em `B3+`), resolve deterministicamente `required_evidence_level` (`SR-01`) e `does_not_prove[]` (`DNP-01..DNP-12`, `SR-02`) e bloqueia herança automática em migrações (`COU_MIGRATION_RECORD`, `SR-05`). | `TB-02`, `ARKHE-BIOMEDICAL-COU-001`, `ARKHE-BIOMEDICAL-EVIDENCE-POLICY-v0.2` |
| `P3` | Plano de Modelagem, Simulação e Inferência Biomédica | Executa modelagem molecular, estratificação de coortes e inferência de biomarcadores estritamente dentro do envelope `COU` declarado, impondo barreiras de biossegurança *in silico* vs. *wet-lab* (DURC/CBRN/ADMET) e abstenção calibrada sob incerteza fora da distribuição (OOD). | `TB-02`, `TB-03`, `ARKHE-BIOMEDICAL-EVIDENCE-CONTRACT-v0.1` |
| `P4` | Plano de Validação Científica Independente e Verificação | Separa estritamente produtor e verificador (`self_verification_allowed = false`), aplica frameworks específicos por domínio (`DiMe_V3`/`DiMe_V3_PLUS` restritos exclusivamente a `DIGITAL_BIOMARKERS`), e governa `BRIDGING_TEST_RECORD` (13 grupos) e `BIAS_AUDIT_RECORD` (12 grupos, obrigatório em `B3+`). | `TB-03`, `ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001`, `ARKHE-BIOMEDICAL-INDEPENDENT-REVIEW-PACKAGES-v0.1` |
| `P5` | Plano de Decisão Assistida, Supervisão Humana (`HITL`) e Barreira `ActionGate` | Subordina qualquer recomendação ou suporte a fluxo clínico aos três eixos de `human_oversight` (`SR-04`: declaração, execução verificada e autoridade clínica externa), impõe mediação obrigatória por `ActionGate` (`AOS-AUTH-001` e `AOS-EFFECT-001`) e veda estados automáticos `SAFE` ou `CLINICALLY_VALID`. | `TB-04`, `AOS-AUTH-001`, `AOS-EFFECT-001` |
| `P6` | Plano de Evidência, Proveniência, Vigilância Pós-Mercado e Recuperação | Emite recibos imutáveis com separação ortogonal `integrity` vs. `trust` (`integrity_implies_trust = false`, `DIGEST_FORMAT_VALID != DIGEST_MATCH`), monitora deriva populacional e aciona transições governadas da máquina de estados (`NORMAL`, `DEGRADED`, `SUSPENDED`, `REASSESSMENT_REQUIRED`, `RETIRED`) sob `AOS-RECOVERY-001`. | `TB-05`, `AOS-PROVENANCE-001`, `AOS-RECOVERY-001` |
| `PT` | Plano Transversal — Governança Constitucional, Canonicalização e Contenção *Fail-Closed* | Impõe disciplina epistêmica global (`SPECIFIED_DRAFT`, `SCHEMA_GENERATION_REMAINS_BLOCKED`, `DEPLOYMENT=NOT_AUTHORIZED`), serialização determinística sem ponto flutuante (`AOS-JSON-C14N-1`), validação calendárica real (`EX-I03`), arquitetura de enforcement em 4 camadas (`L1..L4`) e consumo somente leitura dos contratos centrais `AOS-*`. | `TB-01..TB-05`, `AOS-JSON-C14N-1`, `ARKHE-BIOMEDICAL-CANONICALIZATION-v0.1` |
<!-- END: BIO-ARCH-PLANES -->

---

## 3. Domínios Biomédicos Fechados (`B01–B03`)

Os domínios biomédicos do Arkhe-OS são estritamente delimitados e isolados para impedir transferência silenciosa de frameworks ou evidências (`V3_SCOPE=DIGITAL_BIOMARKERS_ONLY`):

<!-- BEGIN: BIO-ARCH-DOMAINS -->
| Código | Domínio Canônico | Sigla | Escopo Técnico Pré-Gate | Regra de Framework (`V3_SCOPE`) |
| --- | --- | --- | --- | --- |
| `B01` | `DRUG_DISCOVERY` | `DD` | Descoberta de fármacos *in silico*, modelagem molecular, filtragem ADMET/toxicidade e contenção de uso dual (DURC/CBRN) sem acionamento autônomo de *wet-lab*. | `NOT_APPLICABLE_AS_PRIMARY_FRAMEWORK` (`DiMe_V3` e `DiMe_V3_PLUS` proibidos; utiliza frameworks próprios de domínio, ex.: `ASME_VV40`, `TRIPOD_AI`). |
| `B02` | `CLINICAL_TRIALS` | `CT` | Governança de elegibilidade, integridade de protocolo clínico, consentimento informado e proteção de coortes sem uso de dados reais de pacientes enquanto `REAL_PARTICIPANT_DATA=NOT_ACQUIRED`. | `NOT_APPLICABLE_AS_PRIMARY_FRAMEWORK` (`DiMe_V3` e `DiMe_V3_PLUS` proibidos; exige frameworks clínicos e estatísticos próprios do protocolo). |
| `B03` | `DIGITAL_BIOMARKERS` | `DB` | Aquisição via tecnologias digitais de saúde (DHT), separação estrita dos 4 objetos, testes de ponte (`BRIDGING_TEST_RECORD`) e auditoria de viés em subgrupos (`BIAS_AUDIT_RECORD`). | **Domínio exclusivo** de `DiMe_V3` e `DiMe_V3_PLUS` (`V3_SCOPE=DIGITAL_BIOMARKERS_ONLY`, sem implicar afiliação ou endosso pela Digital Medicine Society). |
<!-- END: BIO-ARCH-DOMAINS -->

---

## 4. Invariantes Biomédicos Centrais (`BIO-I01..BIO-I15`)

Os 15 invariantes abaixo definem as garantias arquiteturais invioláveis da pilha biomédica do Arkhe-OS, em paridade direta com `docs/contracts/ARKHE-BIOMEDICAL-EVIDENCE-CONTRACT-v0.1.md`:

<!-- BEGIN: BIO-ARCH-INVARIANTS -->
| Invariante | Plano Primário | Regra Arquitetural *Fail-Closed* |
| --- | --- | --- |
| `BIO-I01` | `P2` / `P3` | Separação epistêmica estrita entre geração computacional (*in silico*) e evidência empírica biomédica na escada interna `B0–B6` (`DNP-01`). |
| `BIO-I02` | `P2` | Delimitação explícita, imutável e vinculante do Contexto de Uso (`CONTEXT_OF_USE_RECORD`) para todo artefato analítico (`DNP-11`). |
| `BIO-I03` | `P3` / `P4` | Proibição absoluta de alegação clínica ou terapêutica sem validação prospectiva/pivotal independente (`B4–B5` bloqueados em `NOT_AUTHORIZED`, `DNP-02`). |
| `BIO-I04` | `P3` / `P4` | Distinção rigorosa entre associação observacional retrospectiva (`B3`) e inferência causal validada (`DNP-08`). |
| `BIO-I05` | `P4` / `P6` | Independência estrita entre produtor e verificador (`independent_verifier_identity_ref != producer_identity_ref`, `self_verification_allowed = false`, `DNP-04`). |
| `BIO-I06` | `P6` / `PT` | Ortogonalidade entre integridade criptográfica e confiança científica ou regulatória (`integrity_implies_trust = false`, `DIGEST_FORMAT_VALID != DIGEST_MATCH`, `DNP-10`). |
| `BIO-I07` | `P1` / `PT` | Rastreabilidade ponta a ponta de fontes de dados, transformações estruturadas (`SR-03`), perda semântica (`NOT_ASSESSED` impõe `DNP-12`) e protocolos congelados. |
| `BIO-I08` | `P2` | Separação explícita entre `required_evidence_level`, `achieved_evidence_level`, `evidence_policy_ref` e `evidence_assessment_ref` (`SR-01`, `POLICY_UNDEFINED` para consequência não listada). |
| `BIO-I09` | `P4` | Equidade clínica e auditoria obrigatória por subgrupos (`BIAS_AUDIT_RECORD`, 12 grupos, obrigatório em `B3+`) sem omissão de minorias nem colapso de `NOT_ASSESSED`/`INSUFFICIENT_EVIDENCE` (`DNP-09`). |
| `BIO-I10` | `P5` | Separação em três eixos de `human_oversight` (`SR-04`: declaração ≠ execução verificada ≠ autoridade clínica concedida, `DNP-07`). |
| `BIO-I11` | `P5` | Barreira obrigatória `ActionGate` (`AOS-AUTH-001` e `AOS-EFFECT-001`) antes de qualquer efeito externo, laboratorial ou clínico (`ACTION_GATE_BYPASS=FORBIDDEN`). |
| `BIO-I12` | `P2` / `P6` | Transparência sobre estado regulatório (`REGULATORY_QUALIFICATION=NOT_ESTABLISHED`) e aplicabilidade universal de `DNP-06` sem impor `DiMe_V3` fora de `DIGITAL_BIOMARKERS`. |
| `BIO-I13` | `P2` / `P4` | Ausência absoluta de herança automática de evidência em migrações de COU (`COU_MIGRATION_RECORD`, `SR-05`, `F07`, `DNP-11`). |
| `BIO-I14` | `PT` | Consumo estritamente somente leitura dos contratos centrais `AOS-AUTH-001`, `AOS-EFFECT-001`, `AOS-RECOVERY-001` e `AOS-PROVENANCE-001` (`READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS`). |
| `BIO-I15` | `PT` | Manutenção inviolável das travas pré-gate (`SCHEMA_GENERATION_REMAINS_BLOCKED`, `BLOCKED_PENDING_APPROVAL`, `ARCHITECTURE=NOT_FROZEN`, `IMPLEMENTATION=NOT_AUTHORIZED`, `DEPLOYMENT=NOT_AUTHORIZED`, `REAL_PARTICIPANT_DATA=NOT_ACQUIRED`, `V3_SCOPE=DIGITAL_BIOMARKERS_ONLY`). |
<!-- END: BIO-ARCH-INVARIANTS -->

---

## 5. Composição Somente Leitura e Conjunto Documental Pré-Gate

Esta arquitetura compõe em modo **somente leitura** (`READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS`) com os contratos centrais do Arkhe-OS:

- `https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json`
- `https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json`
- `https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json`
- `https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json` (`v0.4.0`)

O conjunto normativo pré-gate de 4 documentos (`SPECIFIED_DRAFT`) é composto por:

1. `docs/contracts/ARKHE-BIOMEDICAL-AI-ARCHITECTURE-v0.1.md` (este documento — planos `P1..P6` + `PT`, domínios `B01–B03`, invariantes `BIO-I01..BIO-I15`)
2. `docs/contracts/ARKHE-BIOMEDICAL-EVIDENCE-CONTRACT-v0.1.md` (invariantes `BIO-E-I01..I10`, `BR-I01..I12`, matriz `B0–B6`, matriz `does_not_prove[]` `DNP-01..DNP-12`, 4 camadas)
3. `docs/contracts/ARKHE-BIOMEDICAL-THREAT-MODEL-v0.1.md` (fronteiras `TB-01..TB-05`, vetores `BIO-T01..BIO-T15`, invariantes `BIO-TM-I01..BIO-TM-I10`, 5 estados de resposta)
4. `docs/contracts/ARKHE-DIGITAL-BIOMARKERS-ARCHITECTURE-v0.1.md` (4 objetos distintos, 6 planos DHT, `DiMe_V3`/`DiMe_V3_PLUS` exclusivo de `DIGITAL_BIOMARKERS`, `DB-I01..DB-I12` — materialização planejada no PR-2/2 respeitando o teto de `<= 2` arquivos novos por PR)
