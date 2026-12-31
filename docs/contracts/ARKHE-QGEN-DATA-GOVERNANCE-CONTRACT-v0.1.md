# Contrato Normativo de Governança de Dados QGEN — `ARKHE-QGEN-DATA-GOVERNANCE-CONTRACT-v0.1`

> **AVISO EPISTÊMICO E TRAVAS OBRIGATÓRIAS DE NÃO-AUTORIZAÇÃO (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-QGEN-DATA-GOVERNANCE-CONTRACT-v0.1`
> - **Contrato Irmão de Evidência e Reprodução:** `docs/contracts/ARKHE-QGEN-EVIDENCE-AND-REPRODUCTION-CONTRACT-v0.1.md`
> - **Versão:** `v0.1.0 · Normative Draft`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Estado Normativo Obrigatório:** `SPECIFIED_DRAFT` (`NORMATIVE_DRAFT`)
> - **Política de Consumo de Schemas Canônicos:** `READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS` (`docs/contracts/AOS-PROVENANCE-001.schema.json`, `docs/contracts/AOS-AUTH-001.schema.json`, `docs/contracts/AOS-EFFECT-001.schema.json`, `docs/contracts/AOS-RECOVERY-001.schema.json`, `docs/contracts/AOS-IDENTITY-BINDING-001.schema.json`)
> - **Travas Obrigatórias Vigentes:**
>   - `HUMAN_GENOMIC_DATA=NOT_AUTHORIZED`
>   - `IMPLEMENTATION=NOT_AUTHORIZED`
>   - `FREEZE=NOT_AUTHORIZED`
>   - `CLINICAL_DECISION=NOT_AUTHORIZED`
>   - `AUTONOMOUS_INTERVENTION=NOT_AUTHORIZED`
>   - `CONTROLLED_ACCESS_INGESTION=NOT_AUTHORIZED`
>   - `TESTS=NOT_RUN`

---

## 1. Propósito, Escopo v0.1 e Travas Epistêmicas (*Fail-Closed*)

Este documento estabelece o contrato normativo **`ARKHE-QGEN-DATA-GOVERNANCE-CONTRACT-v0.1`** para governança, classificação, segregação de domínios, consentimento, finalidade e controle de acesso de dados no domínio **Arkhe-QGEN** sobre o ecossistema **Arkhe-OS**.

Em **`v0.1`**, vigora de forma absoluta a trava **`HUMAN_GENOMIC_DATA=NOT_AUTHORIZED`**:

1. **Apenas referências públicas abertas** (por exemplo, genomas de referência públicos como `GRCh38`/`T2T-CHM13`, ontologias científicas abertas e anotações curadas de domínio público sem dados pessoais identificáveis) e **dados sintéticos** (gerados artificialmente *in silico*, sem qualquer vínculo direto ou indireto com titulares naturais) são permitidos para experimentação contratual em `v0.1`.
2. **Qualquer dado genômico humano real** — seja identificável, codificado ou pseudonimizado — permanece estritamente **bloqueado** em `v0.1`, independentemente de alegação de consentimento ou interesse científico.
3. **Qualquer decisão clínica, diagnóstica, terapêutica ou intervenção física/biológica externa** permanece bloqueada (`CLINICAL_DECISION=NOT_AUTHORIZED`, `AUTONOMOUS_INTERVENTION=NOT_AUTHORIZED`) e sujeita à barreira obrigatória **`ActionGate`** (`QG-I10`).

### 1.1 Travas Obrigatórias Vigentes e Proibições Absolutas (`FAIL-CLOSED`)

| Trava / Dimensão | Estado Obrigatório (`v0.1`) | Regra *Fail-Closed* |
| --- | --- | --- |
| **Dados genômicos humanos** | `HUMAN_GENOMIC_DATA=NOT_AUTHORIZED` | Proibido ingerir, armazenar, indexar, treinar ou inferir sobre dados genômicos humanos reais em `v0.1`; apenas referências públicas abertas e dados sintéticos são permitidos (`QG-I06`). |
| **Implementação executável** | `IMPLEMENTATION=NOT_AUTHORIZED` | Este contrato especifica fronteiras normativas e políticas; proibido implantar pipelines de ingestão genômica humana em produção a partir deste rascunho. |
| **Congelamento (Freeze)** | `FREEZE=NOT_AUTHORIZED` | Proibido congelar ou promover este contrato para uso operacional sem fechamento formal dos bloqueios `QDG-B01..QDG-B06` e auditoria independente. |
| **Decisão clínica** | `CLINICAL_DECISION=NOT_AUTHORIZED` | Saídas do domínio QGEN jamais constituem laudo, prescrição ou recomendação clínica em `v0.1`. |
| **Intervenção autônoma** | `AUTONOMOUS_INTERVENTION=NOT_AUTHORIZED` | Proibido acionar síntese biológica, equipamento laboratorial ou liberação clínica sem travessia verificada do `ActionGate` (`QG-I10`). |
| **Ingestão de acesso controlado** | `CONTROLLED_ACCESS_INGESTION=NOT_AUTHORIZED` | Repositórios de acesso controlado (como `dbGaP` sob política NIH GDS) permanecem bloqueados para ingestão em `v0.1`. |
| **Testes operacionais / clínicos** | `TESTS=NOT_RUN` | Os testes de contrato validam exclusivamente conformidade documental, estrutural e rejeição *fail-closed*; nenhuma operação clínica foi homologada. |

---

## 2. Segregação Estrita dos 5 Domínios de Dados (`QG-5`, `QG-I05`, `QG-I06`)

Todo dado, artefato ou metadado manipulado no escopo QGEN deve ser classificado em exatamente **um** dos **5 domínios de `QG-5`**. A mistura de domínios em um mesmo pacote, banco, cache ou vetor de entrada é proibida e aciona rejeição imediata **`INDETERMINATE`**.

<!-- BEGIN: QGEN-5-DOMAINS-MATRIX -->
| Domínio (`qg5_domain`) | Classificação Canônica | Conteúdo Permitido / Escopo | Status em `v0.1` | Política de Isolamento e Trava |
| --- | --- | --- | --- | --- |
| `QG-5.1` | `PUBLIC_REFERENCE_DATA` | Genomas de referência públicos abertos (`GRCh38`, `T2T-CHM13`), ontologias abertas e bases públicas curadas sem PII/PHI. | `ALLOWED_READ_ONLY_V0_1` | Armazenamento somente leitura com digest criptográfico (`sha256:`/`blake3:`) e verificação de origem aberta. |
| `QG-5.2` | `SYNTHETIC_AND_SIMULATED_DATA` | Sequências sintéticas, cenários simulados *in silico* e vetores de teste gerados artificialmente sem vínculo com indivíduos reais. | `ALLOWED_SANDBOX_V0_1` | Exige marcação explícita `synthetic=true` e `no_human_subject_link=true`; proibido derivar de coorte humana real em `v0.1`. |
| `QG-5.3` | `HUMAN_GENOMIC_CONTROLLED_DATA` | Dados genômicos humanos individuais, identificáveis, codificados ou pseudonimizados (dados pessoais sensíveis — LGPD art. 11 / NIH GDS *Controlled-Access*). | `BLOCKED_V0_1` (`HUMAN_GENOMIC_DATA=NOT_AUTHORIZED`) | Bloqueio absoluto em `v0.1`. Em versões futuras exige segregação criptográfica dedicada, aprovação DAC/CEP, consentimento específico e identidade verificada. |
| `QG-5.4` | `EXPERIMENTAL_WETLAB_AND_INSTRUMENT_DATA` | Protocolos experimentais, medições físicas de bancada não humanas, controles sintéticos e telemetria de instrumentos laboratoriais. | `RESTRICTED_NON_HUMAN_V0_1` | Segregado de `QG-5.3`; proibido conter amostras humanas identificáveis em `v0.1`; sujeito à cadeia de evidência e à barreira `ActionGate` para efeitos externos. |
| `QG-5.5` | `GOVERNANCE_AUDIT_AND_PROVENANCE_METADATA` | Registros de consentimento, políticas de finalidade, identidades verificadas, recibos `AOS-PROVENANCE-001` e decisões do `ActionGate`. | `ALLOWED_APPEND_ONLY_V0_1` | Trilha imutável (*append-only*) sem payload genômico bruto; proibido vazar dados sensíveis em logs de auditoria. |
<!-- END: QGEN-5-DOMAINS-MATRIX -->

### 2.1 Regras de Isolamento entre Domínios (`QG-I05`, `QG-I06`)

1. **Unicidade de domínio:** todo payload deve declarar explicitamente `qg5_domain` pertencente ao conjunto fechado `{"QG-5.1", "QG-5.2", "QG-5.3", "QG-5.4", "QG-5.5"}`. Domínio ausente ou desconhecido resolve para **`INDETERMINATE`**.
2. **Barreira de v0.1 contra `QG-5.3`:** qualquer payload com `qg5_domain == "QG-5.3"` ou indicador `contains_human_genomic_data == true` é rejeitado imediatamente com veredito **`INDETERMINATE`** enquanto vigorar `HUMAN_GENOMIC_DATA=NOT_AUTHORIZED`.
3. **Proibição de contaminação cruzada e reidentificação:** é vedado cruzar registros de `QG-5.1`, `QG-5.2`, `QG-5.4` ou `QG-5.5` com fontes externas para inferir identidade de titulares naturais ou reintroduzir dados de `QG-5.3` disfarçados de dados sintéticos.

---

## 3. Matriz de Consentimento, Finalidade e Acesso Controlado (NIH GDS + LGPD Lei 13.709/2018 art. 11, `QG-I06`)

Para preservar conformidade regulatória desde a arquitetura base (`v0.1`) e preparar a fronteira normativa para eventuais fases futuras autorizadas, o contrato adota cumulativamente:

- **LGPD — Lei nº 13.709/2018, art. 11 (Dados Pessoais Sensíveis):** dados genéticos e biométricos são dados pessoais sensíveis. Seu tratamento exige consentimento **específico e destacado** do titular (ou responsável legal) para **finalidades específicas** (art. 11, I), ou enquadramento estrito nas hipóteses legais do art. 11, II (com observância de minimização, anonimização sempre que possível, vedação de desvio de finalidade e revogabilidade auditável).
- **NIH Genomic Data Sharing (GDS) Policy (*Controlled-Access*):** exige vinculação explícita a *Data Use Limitations* (`DUL`), aprovação formal de *Data Access Committee* (`DAC`), *Data Use Certification* (`DUC`) vigente, verificação institucional de identidade do pesquisador/sistema solicitante e proibição estrita de tentativa de reidentificação ou redistribuição não autorizada.

<!-- BEGIN: QGEN-CONSENT-NIH-LGPD-MATRIX -->
| Dimensão de Controle | Requisito LGPD (Lei 13.709/2018 art. 11) | Requisito NIH GDS (*Controlled-Access*) | Estados Aceitos em `v0.1` (Sem Dado Humano) | Condição de Rejeição *Fail-Closed* (`INDETERMINATE`) |
| --- | --- | --- | --- | --- |
| **Consentimento (`consent_status`)** | Art. 11, I — consentimento específico, destacado, verificável e revogável para finalidade determinada. | Consentimento informado compatível com `DUL` e escopo aprovado pelo `DAC`. | `NOT_APPLICABLE_PUBLIC_SYNTHETIC` (apenas `QG-5.1`/`QG-5.2`/`QG-5.5` sem dado humano). | `MISSING`, `EXPIRED`, `REVOKED`, `SCOPE_MISMATCH`, nulo ou qualquer solicitação de `QG-5.3` em `v0.1`. |
| **Finalidade (`declared_purpose` vs `authorized_purpose_scope`)** | Princípio da finalidade e adequação (art. 6º e art. 11): vedação absoluta de desvio de finalidade. | Aderência estrita às *Data Use Limitations* (`DUL`) e escopo do projeto aprovado (`DUC`). | `declared_purpose` explicitamente contido em `authorized_purpose_scope` de pesquisa/validação não clínica. | Finalidade ausente, genérica, clínica em `v0.1` ou fora de `authorized_purpose_scope`. |
| **Acesso Controlado (`access_tier`)** | Segregação técnica, controle de acesso por mínimo privilégio e rastreabilidade de tratamento sensível. | Separação entre *Unrestricted Access* e *Controlled-Access* (`dbGaP`/DAC). | `OPEN_PUBLIC_REFERENCE` (`QG-5.1`), `SYNTHETIC_SANDBOX` (`QG-5.2`), `AUDIT_APPEND_ONLY` (`QG-5.5`). | `CONTROLLED_ACCESS` (`QG-5.3`) bloqueado em `v0.1`; tier ausente ou incompatível com `qg5_domain`. |
| **Identidade (`identity_verification_status`)** | Responsabilização e prestação de contas do controlador/operador (identidade verificável). | Identidade institucional verificada e vinculada ao `DUC` (alinhada a `AOS-IDENTITY-BINDING-001`). | `VERIFIED_INSTITUTIONAL` (`identity_verified = true`, `producer_identity_ref` não vazio). | `UNVERIFIED`, `REVOKED`, `MISSING`, `identity_verified != true` ou identidade anônima. |
| **Base Legal e Retenção (`legal_basis_ref`)** | Registro auditável da base legal (art. 11, I/II) e eliminação após término ou revogação. | Vigência temporal da certificação `DUC` e destruição/revogação ao fim do prazo. | `PUBLIC_DOMAIN_OPEN`, `SYNTHETIC_NON_PERSONAL`, `GOVERNANCE_AUDIT_RECORD`. | Base legal ausente, vencida ou alegação de `LGPD_ART_11_I` / `NIH_GDS_CONTROLLED` para liberar `QG-5.3` em `v0.1`. |
<!-- END: QGEN-CONSENT-NIH-LGPD-MATRIX -->

---

## 4. Regra *Fail-Closed* `INDETERMINATE` (`QG-I05`, `QG-I06`)

Toda avaliação de governança de dados no domínio QGEN opera sob semântica **estritamente *fail-closed***:

<!-- BEGIN: QGEN-FAIL-CLOSED-RULES -->
1. **Veredito padrão de falha (`INDETERMINATE`):** diante de qualquer dúvida, dado incompleto, metadado corrompido, schema incompatível, consentimento ausente/expirado/revogado/incompatível, finalidade divergente ou identidade não verificada, o avaliador **nunca** pode retornar `ALLOW`, `APPROVED` ou `PERMIT`; deve retornar obrigatoriamente **`INDETERMINATE`** e bloquear a operação.
2. **Consentimento ausente ou incompatível:** se `consent_status` estiver ausente, vazio ou em `{"MISSING", "EXPIRED", "REVOKED", "SCOPE_MISMATCH"}`, ou se `declared_purpose` não pertencer a `authorized_purpose_scope`, o resultado obrigatório é **`INDETERMINATE`**.
3. **Identidade não verificada:** se `identity_verified != true` ou `identity_verification_status != "VERIFIED_INSTITUTIONAL"`, o resultado obrigatório é **`INDETERMINATE`**.
4. **Violação da trava v0.1 (`HUMAN_GENOMIC_DATA=NOT_AUTHORIZED`):** se `qg5_domain == "QG-5.3"` ou `contains_human_genomic_data == true`, o resultado obrigatório é **`INDETERMINATE`** mesmo que consentimento e identidade sejam fornecidos.
5. **Autoverificação de IA (`QG-I08`) e bypass de `ActionGate` (`QG-I10`):** qualquer tentativa de autoaprovação (`verifier_identity_ref == producer_identity_ref`) ou liberação clínica/intervenção sem `ActionGate` resulta obrigatoriamente em **`INDETERMINATE`**, em paridade integral com `ARKHE-QGEN-EVIDENCE-AND-REPRODUCTION-CONTRACT-v0.1`.
<!-- END: QGEN-FAIL-CLOSED-RULES -->

---

## 5. Rastreabilidade aos Invariantes Canônicos de `SRQ-v0.1` (`QG-I03`, `QG-I05`, `QG-I06`, `QG-I08`, `QG-I10`)

Esta tabela referencia os invariantes globais definidos canonicamente em `docs/contracts/ARKHE-QGEN-SCIENTIFIC-RESEARCH-QUESTIONS-v0.1.md` (sem redefinir o namespace reservado `QG-I01..QG-I10`):

| Invariante Canônico (`SRQ-v0.1`) | Semântica Canônica | Aplicação Verificável neste Contrato |
| --- | --- | --- |
| **`QG-I03`** | IA ≠ evidência experimental | Predições ou hipóteses geradas por IA (`AI_HYPOTHESIS`) nunca equivalem a evidência experimental validada e não autorizam ingestão de dados humanos nem liberação clínica. |
| **`QG-I05`** | Rastreabilidade total (`Evidence Ledger`) | Todo dado pertence a exatamente um dos 5 domínios de `QG-5` (`QG-5.1..QG-5.5`), com digests criptográficos verificáveis, metadados *append-only* (`QG-5.5`) e cadeia `Input -> Method -> Execution -> Output -> Evaluation` sob `AOS-PROVENANCE-001`. |
| **`QG-I06`** | Consentimento e acesso em dados humanos (NIH GDS + LGPD art. 11) | Bloqueia absolutamente `QG-5.3` e `contains_human_genomic_data=true` em `v0.1` (`HUMAN_GENOMIC_DATA=NOT_AUTHORIZED`), impõe matriz de consentimento/finalidade/acesso/identidade verificada e retorna `INDETERMINATE` em modo *fail-closed* diante de qualquer lacuna ou violação. |
| **`QG-I08`** | IA não aprova próprios resultados | Proibição de autoverificação alinhada a `AOS-PROVENANCE-001` (`UCF-I04`, `self_verification_allowed = false`): `verifier_identity_ref` deve ser estritamente distinto de `producer_identity_ref`. |
| **`QG-I10`** | Barreira obrigatória `ActionGate` | Nenhuma saída autoriza automaticamente diagnóstico, tratamento ou intervenção externa sem aprovação independente pelo `ActionGate` (e permanece bloqueada em `v0.1`). |

---

## 6. Composição *Read-Only* com Schemas Canônicos e Bloqueios (`QDG-B01..QDG-B06`)

Este contrato consome em modo **estritamente somente leitura** (`READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS`) as referências imutáveis do núcleo Arkhe-OS:

- `AOS-PROVENANCE-001` (`docs/contracts/AOS-PROVENANCE-001.schema.json`, `$id`: `https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json`, versão `0.4.0`)
- `AOS-AUTH-001` (`https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json`)
- `AOS-EFFECT-001` (`https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json`)
- `AOS-RECOVERY-001` (`https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json`)
- `AOS-IDENTITY-BINDING-001` (`https://arkhe.computer/schemas/aos/v1/AOS-IDENTITY-BINDING-001.schema.json`)

### 6.1 Bloqueios de Evolução (`QDG-B01..QDG-B06`)

| Bloqueio | Condição de Fechamento Obrigatória (Antes de qualquer `v0.2+`) |
| --- | --- |
| `QDG-B01` | Auditoria jurídica e ética independente (LGPD art. 11 + CEP/CONEP + NIH GDS) antes de reconsiderar `HUMAN_GENOMIC_DATA=NOT_AUTHORIZED`. |
| `QDG-B02` | Isolamento criptográfico e ambiente confidencial homologado para qualquer domínio `QG-5.3`. |
| `QDG-B03` | Integração formal do provedor de identidade institucional com `AOS-IDENTITY-BINDING-001` e revogação em tempo real. |
| `QDG-B04` | Verificação independente do motor de consentimento e revogação (*Data Use Limitations* / LGPD art. 11). |
| `QDG-B05` | Fechamento do contrato de evidência e reprodução (`ARKHE-QGEN-EVIDENCE-AND-REPRODUCTION-CONTRACT-v0.1`) e da barreira `ActionGate` (`QG-I10`). |
| `QDG-B06` | Validação contínua em CI (`contracts-guard.yml`) com suíte consumidora *fail-closed* aprovada sem regressões. |
