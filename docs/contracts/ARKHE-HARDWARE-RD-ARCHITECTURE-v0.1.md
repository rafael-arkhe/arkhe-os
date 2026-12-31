---
document_id: ARKHE-HARDWARE-RD-ARCHITECTURE-v0.1
program: ARKHE-HARDWARE-R&D
version: 0.1.0-draft
language: pt-BR
phase: PHASE_0
artifact_status: ARCHITECTURE_DRAFT
epistemic_status: SPECIFIED_DRAFT
fail_closed_verdict: INDETERMINATE
phase0_locks:
  architecture: SPECIFIED_DRAFT
  internal_lab_capability: NOT_ESTABLISHED
  external_research_network: NOT_ESTABLISHED
  partnerships: NOT_ESTABLISHED
  facilities: NOT_INVENTORIED
  equipment: NOT_INVENTORIED
  partner_integration_contract: SPECIFIED_DRAFT
  calibration_evidence_contract: SPECIFIED_DRAFT
  digital_twin_handshake: SPECIFIED_DRAFT
  schemas: NOT_IMPLEMENTED
  implementation: NOT_AUTHORIZED
  physical_tests: NOT_AUTHORIZED
  tests: NOT_RUN
  industrial_validation: NOT_ESTABLISHED
  homologation: NOT_ESTABLISHED
  freeze: NOT_AUTHORIZED
domains:
  - H01
  - H02
  - H03
  - H04
  - H05
invariants:
  - HW-I01
  - HW-I02
  - HW-I03
  - HW-I04
  - HW-I05
  - HW-I06
  - HW-I07
  - HW-I08
  - HW-I09
  - HW-I10
  - HW-I11
  - HW-I12
  - HW-I13
  - HW-I14
  - HW-I15
  - HW-I16
  - HW-I17
  - HW-I18
  - HW-I19
  - HW-I20
threats:
  - HW-T01
  - HW-T02
  - HW-T03
  - HW-T04
  - HW-T05
  - HW-T06
  - HW-T07
  - HW-T08
  - HW-T09
  - HW-T10
  - HW-T11
  - HW-T12
  - HW-T13
  - HW-T14
  - HW-T15
  - HW-T16
  - HW-T17
  - HW-T18
  - HW-T19
  - HW-T20
  - HW-T21
  - HW-T22
contracts_family:
  total: 7
  root: ARKHE-HARDWARE-RD-ARCHITECTURE-v0.1
  children:
    - ARKHE-HARDWARE-RD-HSE-METROLOGY-CONTRACT-v0.1
    - ARKHE-HARDWARE-RD-DOMAINS-H01-H05-CONTRACT-v0.1
    - ARKHE-HARDWARE-RD-SUPPLY-CHAIN-CONTRACT-v0.1
    - ARKHE-HARDWARE-PARTNER-INTEGRATION-CONTRACT-v0.1
    - ARKHE-HARDWARE-CALIBRATION-EVIDENCE-CONTRACT-v0.1
    - ARKHE-HARDWARE-DIGITAL-TWIN-HANDSHAKE-v0.1
immutable_aos_refs:
  - AOS-HW-001
  - AOS-AUTH-001
  - AOS-EFFECT-001
  - AOS-RECOVERY-001
  - AOS-PROVENANCE-001
---

# ARKHE-HARDWARE-RD-ARCHITECTURE-v0.1 — Arquitetura Normativa de P&D de Hardware (Fase 0)

- **document_id:** `ARKHE-HARDWARE-RD-ARCHITECTURE-v0.1`
- **programa:** `ARKHE-HARDWARE-R&D`
- **repositorio_hospedeiro:** `rafael-arkhe/arkhe-os`
- **teste_consumidor:** `tests/test_arkhe_hardware_rd_architecture_contract.py::test_markdown_frontmatter_enforces_phase0_locks`
- **workflow_ci:** `.github/workflows/contracts-guard.yml`
- **idioma:** `pt-BR`
- **fase_epistemica:** `PHASE_0` (Fase 0 — Especificação Normativa e Travas Epistêmicas *Fail-Closed*)
- **proximo_contrato_recomendado:** `ARKHE-HARDWARE-RD-HSE-METROLOGY-CONTRACT-v0.1`

<!-- BEGIN: HW-EPISTEMIC-STATE -->
> **ESTADO NORMATIVO OBRIGATÓRIO (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-HARDWARE-RD-ARCHITECTURE-v0.1`
> - **Programa:** `ARKHE-HARDWARE-R&D`
> - **Versão:** `0.1.0-draft`
> - **Fase Atual:** `PHASE_0` (Especificação Arquitetural e Travas Epistêmicas)
> - **Estado do Artefato:** `ARCHITECTURE_DRAFT`
> - **Estado Epistêmico:** `SPECIFIED_DRAFT`
> - **Travas de Fase 0 Obrigatórias:**
>   - `ARCHITECTURE=SPECIFIED_DRAFT`
>   - `INTERNAL_LAB_CAPABILITY=NOT_ESTABLISHED`
>   - `EXTERNAL_RESEARCH_NETWORK=NOT_ESTABLISHED`
>   - `PARTNERSHIPS=NOT_ESTABLISHED`
>   - `FACILITIES=NOT_INVENTORIED`
>   - `EQUIPMENT=NOT_INVENTORIED`
>   - `PARTNER_INTEGRATION_CONTRACT=SPECIFIED_DRAFT`
>   - `CALIBRATION_EVIDENCE_CONTRACT=SPECIFIED_DRAFT`
>   - `DIGITAL_TWIN_HANDSHAKE=SPECIFIED_DRAFT`
>   - `SCHEMAS=NOT_IMPLEMENTED`
>   - `IMPLEMENTATION=NOT_AUTHORIZED`
>   - `PHYSICAL_TESTS=NOT_AUTHORIZED`
>   - `TESTS=NOT_RUN`
>   - `INDUSTRIAL_VALIDATION=NOT_ESTABLISHED`
>   - `HOMOLOGATION=NOT_ESTABLISHED`
>   - `FREEZE=NOT_AUTHORIZED`
> - **Veredito Padrão em Caso de Violação ou Ausência de Evidência:** `INDETERMINATE` (modo *fail-closed*)
<!-- END: HW-EPISTEMIC-STATE -->

---

## 1. Princípio Estruturante, Decisão de Formato e Travas de Fase 0

> **Princípio Estruturante Obrigatório:** **`Simulação ≠ bancada ≠ protótipo fabricado ≠ hardware homologado`**
>
> **Regra Constitucional Complementar:** **`Telemetria ≠ autoridade`** e **`Proposta de IA ≠ aprovação de HSE ou fabricação`**

A coexistência de modelos analíticos, simulações eletromagnéticas/térmicas/RTL, ensaios em bancada e protótipos físicos no programa `ARKHE-HARDWARE-R&D` **não** estabelece equivalência epistêmica entre camadas, **não** autoriza fabricação, compra de componentes controlados ou energização de bancada, e **não** dispensa governança independente de Saúde, Segurança e Meio Ambiente (HSE), metrologia rastreável e cadeia de suprimentos.

### 1.1 Decisão de Formato e Trade-offs Explícitos

Esta especificação adota **Markdown normativo com bloco YAML frontmatter** validado por parser *fail-closed* em `tests/test_arkhe_hardware_rd_architecture_contract.py`:

- **Benefício:** leitura humana imediata para revisão executiva, jurídica, regulatória e de engenharia sem necessidade de inspecionar JSON Schema bruto.
- **Limitação explícita (trade-off registrado):** este formato não provê validação estrutural nativa via `jsonschema==4.23.0` nem referência `$ref` direta para os contratos filhos (HSE/metrologia, domínios `H01–H05` e cadeia de suprimentos). A paridade estrutural entre o frontmatter YAML e as tabelas normativas do corpo é imposta de forma determinística e *fail-closed* pela suíte consumidora em `.github/workflows/contracts-guard.yml`.

### 1.2 Bloco Normativo de Travas de Fase 0

Qualquer remoção, atenuação ou promoção prematura de uma trava abaixo — no frontmatter YAML ou no corpo normativo — obriga o verificador a falhar fechado com veredito **`INDETERMINATE`**:

```text
DOCUMENT_ID=ARKHE-HARDWARE-RD-ARCHITECTURE-v0.1
PROGRAM=ARKHE-HARDWARE-R&D
PHASE=PHASE_0
ARTIFACT_STATUS=ARCHITECTURE_DRAFT
EPISTEMIC_STATUS=SPECIFIED_DRAFT
ARCHITECTURE=SPECIFIED_DRAFT
INTERNAL_LAB_CAPABILITY=NOT_ESTABLISHED
EXTERNAL_RESEARCH_NETWORK=NOT_ESTABLISHED
PARTNERSHIPS=NOT_ESTABLISHED
FACILITIES=NOT_INVENTORIED
EQUIPMENT=NOT_INVENTORIED
PARTNER_INTEGRATION_CONTRACT=SPECIFIED_DRAFT
CALIBRATION_EVIDENCE_CONTRACT=SPECIFIED_DRAFT
DIGITAL_TWIN_HANDSHAKE=SPECIFIED_DRAFT
SCHEMAS=NOT_IMPLEMENTED
IMPLEMENTATION=NOT_AUTHORIZED
PHYSICAL_TESTS=NOT_AUTHORIZED
TESTS=NOT_RUN
INDUSTRIAL_VALIDATION=NOT_ESTABLISHED
HOMOLOGATION=NOT_ESTABLISHED
FREEZE=NOT_AUTHORIZED
FAIL_CLOSED_VERDICT=INDETERMINATE
```

### 1.3 Auditoria de Baseline (Rodada 1)

A auditoria de baseline da Rodada 1 nos cinco repositórios do ecossistema (`arkhe-os@f52b8eb`, `arkhe@7fec5dcb`, `arkhe-chain@63ca9af6a`, `quadratic-agi@2cf6740f`, `rbb-arkhe@2eaf742`) confirmou **0/4 contratos**, **0/12 invariantes (`HW-I01..I12`)**, **0/15 ameaças (`HW-T01..T15`)** e ausência das travas epistêmicas de Fase 0 para `ARKHE-HARDWARE-R&D`, com o workflow `.github/workflows/contracts-guard.yml` já disponível em `arkhe-os`. Este documento estabelece o contrato-raiz da família (`1/4`) sob disciplina estrita de Fase 0.

---

## 2. Família de 7 Contratos (`ARKHE-HARDWARE-R&D`)

<!-- BEGIN: HW-CONTRACTS-FAMILY -->
| Ordem | Contrato | Papel Normativo | Estado na Fase 0 |
| --- | --- | --- | --- |
| `1/7` | `ARKHE-HARDWARE-RD-ARCHITECTURE-v0.1` | Contrato-raiz consolidado da arquitetura de P&D de hardware (este documento): 16 travas de Fase 0, domínios `H01–H05`, invariantes `HW-I01..I20`, ameaças `HW-T01..T22`, subcontratos fechados (`PARTNER_INTEGRATION_CONTRACT`, `CALIBRATION_EVIDENCE_CONTRACT`, `DIGITAL_TWIN_HANDSHAKE`), fases `F0–F6` e bloqueios `HW-B01..B10`. | `SPECIFIED_DRAFT` |
| `2/7` | `ARKHE-HARDWARE-RD-HSE-METROLOGY-CONTRACT-v0.1` | Contrato filho de HSE, segurança laboratorial (elétrica, térmica, óptica/laser, química, criogênica), intertravamentos físicos (*interlocks*), calibração rastreável SI/ISO-IEC 17025 e incerteza metrológica (GUM). | `SPECIFIED_DRAFT` |
| `3/7` | `ARKHE-HARDWARE-RD-DOMAINS-H01-H05-CONTRACT-v0.1` | Contrato filho de especificação técnica dos domínios `H01–H05`, critérios de prontidão tecnológica (TRL), separação estrita entre simulação e protótipo físico e protocolos de bancada. | `SPECIFIED_DRAFT` |
| `4/7` | `ARKHE-HARDWARE-RD-SUPPLY-CHAIN-CONTRACT-v0.1` | Contrato filho de cadeia de suprimentos de hardware, *Hardware Bill of Materials* (HBOM), triagem antifalsificação, rastreabilidade de lotes/substratos, controle de exportação/duplo uso e proveniência criptográfica. | `SPECIFIED_DRAFT` |
| `5/7` | `ARKHE-HARDWARE-PARTNER-INTEGRATION-CONTRACT-v0.1` | Contrato autônomo de integração com parceiros externos (foundries, OSAT, laboratórios, OEMs), fronteira de independência, proteção prévia de PI/NDA/exportação e suíte `PI-T001..PI-T010`. | `SPECIFIED_DRAFT` |
| `6/7` | `ARKHE-HARDWARE-CALIBRATION-EVIDENCE-CONTRACT-v0.1` | Contrato autônomo de evidência de calibração rastreável SI/ISO-IEC 17025/NMI, orçamento de incerteza GUM, imutabilidade de dados brutos e suíte `CAL-T001..CAL-T010`. | `SPECIFIED_DRAFT` |
| `7/7` | `ARKHE-HARDWARE-DIGITAL-TWIN-HANDSHAKE-v0.1` | Contrato autônomo de *handshake* de Gêmeo Digital (*Digital Twin*), separação epistêmica, guarda *fail-closed* de deriva/*lease* sem atuação física e suíte `DT-T001..DT-T012`. | `SPECIFIED_DRAFT` |
<!-- END: HW-CONTRACTS-FAMILY -->

---

## 3. Os 5 Domínios de P&D de Hardware (`H01–H05`) e Fronteiras de Não-Duplicação

<!-- BEGIN: HW-DOMAINS -->
| Domínio | Nome Canônico | Escopo de P&D | Fronteira de Não-Duplicação (Somente Leitura) |
| --- | --- | --- | --- |
| `H01` | Computação, Silício e Aceleradores Seguros | Arquitetura de CPUs, SoCs, FPGAs, ASICs, raízes de confiança de hardware (RoT/TPM/HSM), isolamento de memória e verificadores em hardware. | Compõe em modo somente leitura com `AOS-HW-001` sem redefinir o perfil `AOS-HW-REF-001`. |
| `H02` | Fotônica Integrada, Interconexões Ópticas e Substratos Quânticos | Guias de onda, fotônica coempacotada (CPO), transdutores ópticos e substratos nanofotônicos/quânticos experimentais. | Não duplica `ARKHE-EXP-QNP-EVIDENCE-CONTRACT-v0.1` nem os contratos de fotônica CPO ou computação quântica. |
| `H03` | Eletrônica de Potência, Gestão Térmica e Materiais Eletromagnéticos | Conversores de potência, dissipação térmica, materiais eletromagnéticos (EMW/THz/PCM) e empacotamento avançado. | Compõe em modo somente leitura com a família `ARKHE-EMW-*` (`ARKHE-EMW-MULTISCALE-ABSORBER-v0.1`, `ARKHE-EMW-THZ-PCM-AIST-v0.1`, `ARKHE-EMW-SPINTRONICS-MAGNONICS-v0.1`, `ARKHE-EMW-KABAND-MTM-ANTENNA-v0.1` e `ARKHE-EMW-CORRELATED-PHASES-v0.1`). |
| `H04` | Robótica, Atuadores, Sensores e Hardware de Borda (*Edge*) | Sensores físicos, atuadores eletromecânicos, controladores embarcados, sistemas aéreos e plataformas robóticas com *fail-safe* físico obrigatório. | Não duplica `aerial-fpv-labs`, políticas de segurança de robótica humanoide nem variantes `ARKHE-LINUX EDGE`. |
| `H05` | Instrumentação Científica, Bancadas de Teste e Metrologia | Bancadas de caracterização, osciloscópios, analisadores vetoriais (VNA), câmaras ambientais, calibração rastreável SI e captura imutável de dados brutos. | Compõe em modo somente leitura com `AOS-PROVENANCE-001` para custódia criptográfica das medições. |
<!-- END: HW-DOMAINS -->

---

## 4. Os 20 Invariantes Normativos Consolidados (`HW-I01..HW-I20`)

<!-- BEGIN: HW-INVARIANTS -->
| Invariante | Regra Normativa *Fail-Closed* |
| --- | --- |
| `HW-I01` | **Separação epistêmica estrita:** modelos analíticos, simulações (FEM/SPICE/RTL), ensaios em substrato de teste e protótipos fabricados são níveis distintos e nunca promovíveis silenciosamente. |
| `HW-I02` | **Travas de Fase 0 invioláveis:** qualquer ausência de evidência, remoção ou relaxamento de trava de Fase 0 bloqueia promoção e retorna obrigatoriamente `INDETERMINATE`. |
| `HW-I03` | **Segurança física e HSE não-contornáveis:** aprovação HSE, limites elétricos/térmicos/ópticos/químicos, intertravamentos físicos (*hardware interlocks*) e parada de emergência (*E-stop*) precedem qualquer energização ou ensaio. |
| `HW-I04` | **Metrologia rastreável e incerteza quantificada:** toda medição física válida exige calibração rastreável SI/ISO-IEC 17025 vigente, orçamento de incerteza explícito e preservação do dado bruto sem edição destrutiva. |
| `HW-I05` | **Proveniência criptográfica ponta a ponta:** arquivos de projeto (esquemáticos, CAD, gerbers, RTL, firmwares), lotes físicos e registros de bancada devem ser vinculados por digests `SHA-256` em composição somente leitura com `AOS-PROVENANCE-001`. |
| `HW-I06` | **Telemetria e sensores não concedem autoridade:** leituras de sensores, alertas de bancada ou recomendações de IA nunca acionam atuadores físicos nem energização sem mediação explícita via `AOS-AUTH-001` e `AOS-EFFECT-001`. |
| `HW-I07` | **Integridade da cadeia de suprimentos e HBOM verificável:** todo componente, substrato, lote e firmware exige *Hardware Bill of Materials* (HBOM) auditável, triagem antifalsificação e conformidade regulatória/exportação antes da integração. |
| `HW-I08` | **Isolamento de atuação e *fail-safe* por hardware:** falha de software, perda de comunicação ou ausência de autorização deve conduzir o hardware a estado fisicamente seguro (*fail-safe* / desenergizado) por mecanismo físico independente. |
| `HW-I09` | **Reprodutibilidade independente de bancada:** reivindicações de desempenho, eficiência ou confiabilidade só avançam mediante reprodução independente com protocolo congelado, condições ambientais registradas e dados brutos preservados. |
| `HW-I10` | **Não-autoaprovação por IA em P&D de hardware:** agentes de IA podem auxiliar em modelagem, análise e documentação, mas nunca aprovar revisões HSE, liberação para fabricação (*tape-out*/fab), qualificação metrológica ou homologação. |
| `HW-I11` | **Independência operacional frente à AGI:** o hardware, os intertravamentos de segurança física e os procedimentos de recuperação (`AOS-RECOVERY-001`) devem operar e entrar em modo seguro sem dependência de runtime AGI/ASI. |
| `HW-I12` | **Não-duplicação de contratos canônicos:** `ARKHE-HARDWARE-R&D` referencia em modo somente leitura e nunca redefine `AOS-HW-001`, `AOS-AUTH-001`, `AOS-EFFECT-001`, `AOS-RECOVERY-001`, `AOS-PROVENANCE-001`, `ARKHE-EXP-QNP-EVIDENCE-CONTRACT-v0.1` e `ARKHE-EMW-*`. |
| `HW-I13` | **Separação tripartite de decisões (`DATA_ACCEPTED ≠ H4_ELIGIBILITY ≠ MODEL_VALIDATION`):** aceitação de dados brutos (`DATA_ACCEPTED`) nunca promove automaticamente elegibilidade `H4` nem validação de modelo (`MODEL_VALIDATED`). |
| `HW-I14` | **Proibição de autovalidação unilateral pelo parceiro:** sob `PARTNER_INTEGRATION_CONTRACT`, parceiros externos podem submeter artefatos e medições, mas nunca emitir aceitação final, elegibilidade `H4` ou validação de modelo sem revisão independente. |
| `HW-I15` | **Classificação metrológica fechada sob ISO/IEC 17025:2017 + VIM:** `CALIBRATION_EVIDENCE_CONTRACT` classifica toda evidência entre `CALIBRATION_COMPLETE`, `CALIBRATION_PARTIAL`, `CALIBRATION_EXPIRED`, `CALIBRATION_OUT_OF_TOLERANCE` e `CALIBRATION_INVALID`, falhando fechado para qualquer estado diferente de `CALIBRATION_COMPLETE`. |
| `HW-I16` | **Cadeia de digests imutável do Digital Twin Handshake (ASME V&V 40):** `DIGITAL_TWIN_HANDSHAKE` exige encadeamento criptográfico contínuo de `MODEL_PACKAGE_DIGEST` até `EVIDENCE_LEDGER_EVENT`, sem lacunas ou reescrita retroativa. |
| `HW-I17` | **Pré-registro imutável antes do ensaio físico:** predições do gêmeo digital e limiares ASME V&V 40 devem ser congelados por digest antes da execução em bancada, bloqueando ajuste *post-hoc*. |
| `HW-I18` | **Preservação de `H4 — EXPERIMENTALLY_TESTED` diante de contradição do modelo:** quando um experimento válido e calibrado contradiz o gêmeo digital, o resultado experimental mantém `H4 — EXPERIMENTALLY_TESTED`, enquanto o modelo recebe `MODEL_CONTRADICTED` sem supressão do dado físico. |
| `HW-I19` | **Isolamento de fronteira e revogação *fail-closed* de parceiros:** integrações de parceiros operam com segregação de custódia, declaração de conflito de interesse e revogação imediata diante de violação de integridade. |
| `HW-I20` | **Disciplina epistêmica das matrizes de teste planejadas (`PI-T001..010`, `CAL-T001..010`, `DT-T001..012`):** na Fase 0, todas as matrizes de verificação dos 3 subcontratos permanecem estritamente em `TESTS=NOT_RUN` e `SCHEMAS=NOT_IMPLEMENTED`. |
<!-- END: HW-INVARIANTS -->

---

## 5. Modelo de Ameaças Consolidado (`HW-T01..HW-T22`)

<!-- BEGIN: HW-THREATS -->
| Vetor | Ameaça / Falha Crítica | Invariantes Mitigadores |
| --- | --- | --- |
| `HW-T01` | Promoção silenciosa de simulação (FEM/SPICE/RTL) como medição física de hardware fabricado. | `HW-I01`, `HW-I09` |
| `HW-T02` | Remoção, adulteração ou promoção prematura das travas epistêmicas de Fase 0 no frontmatter YAML ou no corpo do contrato. | `HW-I02` |
| `HW-T03` | Energização de bancada ou execução experimental sem liberação HSE ou com intertravamento físico (*interlock*) contornado. | `HW-I03`, `HW-I08` |
| `HW-T04` | Uso de instrumentos fora da janela de calibração ou sem rastreabilidade metrológica SI/ISO-IEC 17025. | `HW-I04` |
| `HW-T05` | Supressão ou seleção enviesada (*cherry-picking*) de medições brutas, falhas de lote ou anomalias térmicas/elétricas. | `HW-I04`, `HW-I05`, `HW-I09` |
| `HW-T06` | Introdução de componentes falsificados, adulterados ou sem rastreabilidade de origem na cadeia de suprimentos (HBOM comprometida). | `HW-I07`, `HW-I05` |
| `HW-T07` | Implante de hardware (*hardware trojan*) ou adulteração de bitstream/firmware entre projeto, fabricação e bancada. | `HW-I05`, `HW-I07` |
| `HW-T08` | Acionamento não autorizado de atuadores físicos ou fontes de potência diretamente a partir de telemetria ou saída de IA. | `HW-I06`, `HW-I10` |
| `HW-T09` | Falha de software ou perda de enlace levando atuador, laser ou fonte de alta potência a estado fisicamente inseguro. | `HW-I08`, `HW-I11` |
| `HW-T10` | Divergência entre artefatos versionados (esquemático/RTL/CAD/gerber) e o pacote efetivamente enviado para fabricação. | `HW-I05` |
| `HW-T11` | Autoaprovação por agente de IA em revisão de segurança HSE, liberação de fabricação (*tape-out*/fab) ou homologação. | `HW-I10`, `HW-I02` |
| `HW-T12` | Não conformidade regulatória, ambiental (RoHS/REACH), de segurança elétrica/laser ou de controle de exportação/duplo uso. | `HW-I03`, `HW-I07` |
| `HW-T13` | Vazamento de propriedade intelectual sensível, chaves de aprovisionamento ou segredos de fábrica em artefatos de P&D. | `HW-I05`, `HW-I07` |
| `HW-T14` | Reivindicação de confiabilidade ou vida útil sem ensaios ambientais, envelhecimento controlado ou reprodução independente. | `HW-I01`, `HW-I09` |
| `HW-T15` | Divergência normativa por duplicação ou redefinição conflitante de `AOS-HW-001`, `AOS-PROVENANCE-001` ou contratos `ARKHE-EXP-*`. | `HW-I12` |
| `HW-T16` | Promoção automática indevida de `DATA_ACCEPTED` para `H4_ELIGIBILITY` ou `MODEL_VALIDATED`, colapsando a separação tripartite de decisões. | `HW-I13`, `HW-I18` |
| `HW-T17` | Autovalidação unilateral por parceiro externo ou emissão de veredito final sem independência organizacional em `PARTNER_INTEGRATION_CONTRACT`. | `HW-I14`, `HW-I19`, `HW-I10` |
| `HW-T18` | Aceitação de dados de bancada sob calibração parcial, vencida, fora de tolerância ou inválida (`CALIBRATION_PARTIAL`..`CALIBRATION_INVALID`). | `HW-I15`, `HW-I04` |
| `HW-T19` | Quebra ou substituição retroativa na cadeia de digests do Digital Twin Handshake (`MODEL_PACKAGE_DIGEST → ... → EVIDENCE_LEDGER_EVENT`). | `HW-I16`, `HW-I05` |
| `HW-T20` | Ajuste *post-hoc* de predições ou limiares ASME V&V 40 após a observação dos resultados experimentais. | `HW-I17`, `HW-I01` |
| `HW-T21` | Supressão de resultado experimental válido ou rebaixamento indevido de `H4 — EXPERIMENTALLY_TESTED` quando o experimento contradiz o modelo. | `HW-I18`, `HW-I13`, `HW-I09` |
| `HW-T22` | Reivindicação prematura de execução ou aprovação das matrizes `PI-T001..010`, `CAL-T001..010` ou `DT-T001..012` enquanto `TESTS=NOT_RUN`. | `HW-I20`, `HW-I02` |
<!-- END: HW-THREATS -->

---

## 5.1 Subcontratos Normativos Embutidos (Delta Consolidado v0.1)

Os três subcontratos abaixo são formalizados como `$defs` fechados (`additionalProperties: false`) em `docs/contracts/ARKHE-HARDWARE-RD-ARCHITECTURE-v0.1.schema.json`:

1. **`PARTNER_INTEGRATION_CONTRACT`:** governa fronteiras de parceiros externos, proíbe autovalidação unilateral (`unilateral_partner_self_validation_allowed=false`), impede concessão unilateral de `H4` ou validação de modelo pelo parceiro e declara a matriz planejada `PI-T001..010` com `TESTS=NOT_RUN`.
2. **`CALIBRATION_EVIDENCE_CONTRACT` (ISO/IEC 17025:2017 + VIM):** impõe rastreabilidade SI/VIM e classificação fechada (`CALIBRATION_COMPLETE`, `CALIBRATION_PARTIAL`, `CALIBRATION_EXPIRED`, `CALIBRATION_OUT_OF_TOLERANCE`, `CALIBRATION_INVALID`), bloqueando aceitação de dados e elegibilidade `H4` para qualquer classificação diferente de `CALIBRATION_COMPLETE`, com matriz planejada `CAL-T001..010` em `TESTS=NOT_RUN`.
3. **`DIGITAL_TWIN_HANDSHAKE` (ASME V&V 40):** impõe pré-registro antes do ensaio físico, cadeia imutável de digests (`MODEL_PACKAGE_DIGEST → PRE_TEST_PREDICTION_DIGEST → TEST_PROTOCOL_DIGEST → CALIBRATION_EVIDENCE_DIGEST → RAW_MEASUREMENT_DIGEST → EVIDENCE_LEDGER_EVENT`), separação tripartite `DATA_ACCEPTED ≠ H4_ELIGIBILITY ≠ MODEL_VALIDATION` (preservando `H4 — EXPERIMENTALLY_TESTED` quando experimento válido contradiz o modelo) e matriz planejada `DT-T001..012` em `TESTS=NOT_RUN`.

<!-- BEGIN: HW-SSOT-PRECEDENCE -->
> **Nota de Precedência SSOT (Contratos Modulares):** em caso de divergência semântica ou estrutural entre os `$defs` consolidados embutidos em `docs/contracts/ARKHE-HARDWARE-RD-ARCHITECTURE-v0.1.schema.json` e os contratos modulares dedicados em `docs/contracts/`, prevalecem como fonte única de verdade (SSOT) os contratos modulares correspondentes (`ARKHE-HARDWARE-PARTNER-INTEGRATION-CONTRACT-v0.1.schema.json`, `ARKHE-HARDWARE-CALIBRATION-EVIDENCE-CONTRACT-v0.1.schema.json`, `ARKHE-HARDWARE-DIGITAL-TWIN-HANDSHAKE-v0.1.schema.json`, `ARKHE-HARDWARE-RD-DOMAINS-MATURITY-v0.1.schema.json`, `ARKHE-HARDWARE-RD-METROLOGY-HSE-EVIDENCE-v0.1.schema.json`, `ARKHE-HARDWARE-RD-SUPPLY-CHAIN-BOUNDARY-v0.1.schema.json`, `ARKHE-HARDWARE-DOMAIN-PROFILES-INGESTION-v0.1.schema.json`, `ARKHE-HARDWARE-CALIBRATION-DOMAIN-PROFILES-v0.1.schema.json`, `ARKHE-HARDWARE-INGESTION-STATE-MACHINE-v0.1.schema.json`, `ARKHE-HARDWARE-DIGITAL-TWIN-VALIDATION-PROTOCOL-v0.1.schema.json`, `ARKHE-HARDWARE-SEMANTIC-VALIDATION-CONTRACT-v0.1.schema.json` e `ARKHE-HARDWARE-SIGNATURE-AND-ATTESTATION-CONTRACT-v0.1.schema.json`). Tanto os contratos modulares quanto os `$defs` embutidos são preservados sem remoção nesta etapa.
<!-- END: HW-SSOT-PRECEDENCE -->

---

## 6. Fases de Maturidade (`F0–F6`) e Bloqueios Explícitos (`HW-B01..HW-B10`)

### 6.1 Fases de Maturidade (`F0–F6`)

<!-- BEGIN: HW-PHASES -->
| Fase | Nome | Pré-Condição de Entrada | Estado Atual |
| --- | --- | --- | --- |
| `F0` | Especificação Arquitetural e Travas Epistêmicas | Contrato-raiz publicado com frontmatter YAML validado em modo *fail-closed* (`contracts-guard.yml`). | `ACTIVE_DRAFT` |
| `F1` | Contratos Filhos (HSE/Metrologia, Domínios `H01–H05`, Cadeia de Suprimentos) | Publicação e validação cruzada dos 4/4 contratos da família `ARKHE-HARDWARE-R&D`. | `BLOCKED` |
| `F2` | Modelagem Analítica e Simulação Verificada (VVUQ) | Protocolos de simulação congelados com separação epistêmica (`HW-I01`) e proveniência (`HW-I05`). | `BLOCKED` |
| `F3` | Qualificação HSE, Calibração Metrológica e Bancada Segura | Liberação HSE independente (`HW-I03`), calibração SI vigente (`HW-I04`) e *fail-safe* físico testado (`HW-I08`). | `BLOCKED` |
| `F4` | Aquisição Controlada e Prototipagem Física | HBOM verificada (`HW-I07`), triagem antifalsificação e aprovação humana não delegável (`HW-I10`). | `BLOCKED` |
| `F5` | Caracterização Experimental e Reprodução Independente | Dados brutos íntegros (`HW-I05`) e reprodução independente concluída (`HW-I09`). | `BLOCKED` |
| `F6` | Homologação, Congelamento (`FREEZE`) e Integração de Produção | Fechamento integral de `HW-B01..HW-B10` e conformidade com `AOS-HW-001` e `AOS-RECOVERY-001`. | `BLOCKED` |
<!-- END: HW-PHASES -->

### 6.2 Bloqueios Explícitos (`HW-B01..HW-B10`)

Todos os bloqueios abaixo permanecem estritamente em **`BLOCKED`** durante a Fase 0:

<!-- BEGIN: HW-BLOCKERS -->
| Bloqueio | Descrição do Bloqueio | Condição de Fechamento | Status |
| --- | --- | --- | --- |
| `HW-B01` | Contratos filhos da família (`2/4` a `4/4`) ainda não publicados. | Publicar e validar `HSE-METROLOGY`, `DOMAINS-H01-H05` e `SUPPLY-CHAIN`. | `BLOCKED` |
| `HW-B02` | Aprovação independente de HSE e matriz de intertravamentos físicos ausentes. | Emitir pacote de liberação HSE assinado por responsável habilitado. | `BLOCKED` |
| `HW-B03` | Certificados de calibração rastreável SI/ISO-IEC 17025 não verificados. | Anexar certificados vigentes e orçamento de incerteza metrológica (GUM). | `BLOCKED` |
| `HW-B04` | Fluxo de custódia criptográfica de dados brutos de bancada (`AOS-PROVENANCE-001`) não validado em execução. | Executar verificação ponta a ponta de digests `SHA-256` em bancada de teste. | `BLOCKED` |
| `HW-B05` | Política de HBOM, triagem antifalsificação e controle de exportação/duplo uso não qualificados. | Fechar `ARKHE-HARDWARE-RD-SUPPLY-CHAIN-CONTRACT-v0.1` e auditoria de fornecedores. | `BLOCKED` |
| `HW-B06` | Testes de *fail-safe* físico e *E-stop* sem dependência de software/AGI não executados. | Demonstrar desenergização segura sob falha induzida de enlace e software. | `BLOCKED` |
| `HW-B07` | Integração somente leitura de descoberta/conformidade com `AOS-HW-001` não verificada em hardware alvo. | Executar fixtures de conformidade `AOS-HW-001` em plataforma física. | `BLOCKED` |
| `HW-B08` | Protocolo de reprodução independente de bancada não executado. | Concluir reprodução independente com dados brutos arquivados e imutáveis. | `BLOCKED` |
| `HW-B09` | Revisão regulatória (RoHS/REACH, segurança elétrica/laser e licenciamento) não concluída. | Registrar parecer regulatório formal por domínio `H01–H05` aplicável. | `BLOCKED` |
| `HW-B10` | Portão de homologação final e congelamento normativo (`FREEZE`) não autorizado. | Fechar `HW-B01..HW-B09` e emitir relatório formal de homologação. | `BLOCKED` |
<!-- END: HW-BLOCKERS -->

---

## 7. Referências Normativas Imutáveis (Composição Somente Leitura)

- `docs/contracts/AOS-HW-001.schema.json` — Descoberta e conformidade de hardware (`AOS-HW-001`).
- `docs/contracts/AOS-AUTH-001.schema.json` — Autoridade e emissão/delegação de capacidades (`AOS-AUTH-001`).
- `docs/contracts/AOS-EFFECT-001.schema.json` — Mediação e registro verificável de efeitos externos (`AOS-EFFECT-001`).
- `docs/contracts/AOS-RECOVERY-001.schema.json` — Recuperação segura e reconciliação de estado (`AOS-RECOVERY-001`).
- `docs/contracts/AOS-PROVENANCE-001.schema.json` — Cadeia de custódia e proveniência criptográfica (`AOS-PROVENANCE-001`).
