# Contrato Normativo do Modelo de Evidência de Atestação de Boot — `ARKHE-OS-KERNEL-BOOT-ATTESTATION-EVIDENCE-SCHEMA-v0.1`

> **AVISO EPISTÊMICO E ESTADO NORMATIVO ESTRITO (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-OS-KERNEL-BOOT-ATTESTATION-EVIDENCE-SCHEMA-v0.1`
> - **Versão:** `v0.1.0 · Normative Draft`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Trilha / Loop Vinculado:** `dHi93Ie89Sc` (*Arkhe-OS — Arquitetura, Trust Kernel & Homologação*)
> - **Substrato Oficial (`§2.4`):** `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` (`seL4` permanece apenas referência de pesquisa futura em `AOS-MICROKERNEL`, fora do escopo `v0.1`)
> - **Estado Normativo Obrigatório:** `BOOT_ATTESTATION_EVIDENCE_MODEL_SPECIFIED_DRAFT`
> - **Separação Normativa Obrigatória:** `DATA_STRUCTURE ≠ CRYPTOGRAPHIC_VALIDATION ≠ SEMANTIC_VALIDATION ≠ POLICY_DECISION`
> - **Próximo Artefato (Etapa Posterior Bloqueada):** `ARKHE-OS-KERNEL-BOOT-ATTESTATION-JSON-SCHEMA-v0.1` (somente após resolução dos 3 pontos de revisão pré-schema, das 12 ADRs pendentes `BAS-ADR-001..012` e dos 10 bloqueios `BAS-B01..B10`)

---

## 1. Propósito, Escopo e Proibições Absolutas (*Fail-Closed*)

Este documento especifica o **modelo conceitual normativo de evidência de atestação de boot** (`ARKHE-OS-KERNEL-BOOT-ATTESTATION-EVIDENCE-SCHEMA-v0.1`) para o `ARKHE-OS / LINUX-KERNEL-SUBSTRATE`. Ele define a estrutura lógica dos objetos de evidência, as estruturas auxiliares, os 17 checks do veredito de integridade de boot, os 10 invariantes (`BAS-I01..BAS-I10`), os limites iniciais determinísticos, os 25 testes documentais (`BAS-TC-001..025`), as 12 decisões arquiteturais pendentes (`BAS-ADR-001..012`), os 10 bloqueios (`BAS-B01..B10`), os 3 pontos de revisão pré-schema e a reconciliação cruzada com `ARKHE-OS-KERNEL-BOOT-INTEGRITY-CONTRACT-v0.1` (`BIC-*` / `KBI-*`) e os contratos existentes em `rafael-arkhe/arkhe-os`.

### 1.1 Separação Normativa de Planos

Toda implementação futura, schema executável ou verificador consumidor deve preservar estritamente a separação entre os quatro planos disjuntos:

```text
DATA_STRUCTURE ≠ CRYPTOGRAPHIC_VALIDATION ≠ SEMANTIC_VALIDATION ≠ POLICY_DECISION
```

1. **`DATA_STRUCTURE` (Estrutura de Dados):** conformidade sintática, presença de campos obrigatórios, limites estruturais (`16 MiB`, profundidade `32`, contagens máximas) e integridade referencial interna. Um objeto bem-formado **não** prova autenticidade criptográfica nem integridade do boot.
2. **`CRYPTOGRAPHIC_VALIDATION` (Validação Criptográfica):** verificação de assinatura, cadeia de confiança, vinculação de `qualifying_data` ao `challenge_nonce` e integridade criptográfica do *event log*. Uma assinatura válida **não** prova que os valores medidos atendem à política esperada.
3. **`SEMANTIC_VALIDATION` (Validação Semântica):** reconstrução determinística das medições a partir de `MeasurementEventLog`, comparação contra `ReferenceValueSet` e avaliação explícita de `EvidenceLimitations`. Uma correspondência semântica **não** executa sozinha a transição de estado do sistema operacional.
4. **`POLICY_DECISION` (Decisão de Política):** decisão normativa externa (consumida pelo `System Manager` / `Boot Verifier` / `AOS-BOOT-001`) sobre permitir inicialização, degradar, entrar em recuperação ou impor `BOOT_BLOCKED`. Este modelo **não** substitui a decisão de política nem a autoridade de `AOS-AUTH-001`.

### 1.2 Proibições Absolutas Vigentes (`FAIL-CLOSED`)

Enquanto o estado normativo permanecer `BOOT_ATTESTATION_EVIDENCE_MODEL_SPECIFIED_DRAFT`, vigoram sem exceção as seguintes proibições absolutas:

| Controle / Dimensão | Estado Obrigatório | Regra *Fail-Closed* |
| --- | --- | --- |
| **JSON Schema executável** | `JSON_SCHEMA_NOT_GENERATED` | **NÃO** gerar JSON Schema executável nesta etapa; o próximo artefato será `ARKHE-OS-KERNEL-BOOT-ATTESTATION-JSON-SCHEMA-v0.1` em etapa posterior. |
| **CDDL** | `CDDL_NOT_GENERATED` | **NÃO** gerar especificação CDDL para evidência de atestação de boot nesta etapa. |
| **Protobuf** | `PROTOBUF_NOT_GENERATED` | **NÃO** gerar definições `.proto` / Protobuf para evidência de atestação de boot nesta etapa. |
| **Fixtures** | `FIXTURES_NOT_GENERATED` | **NÃO** gerar fixtures ou vetores executáveis de atestação de boot nesta etapa. |
| **Hardware, TPM, PCRs, hash banks e trust anchors** | `NOT_SELECTED` | **NÃO** selecionar hardware real, modelo de TPM, índices de PCR, hash banks ou trust anchors concretos nesta etapa. |
| **Configuração `.config` de produção** | `PRODUCTION_CONFIG_NOT_AUTHORIZED` | **NÃO** gerar nem autorizar `.config` de kernel de produção a partir deste modelo. |
| **Build operacional** | `OPERATIONAL_BUILD_NOT_AUTHORIZED` | **NÃO** autorizar build operacional de imagem ou kernel. |
| **Implementação de runtime/parsers** | `IMPLEMENTATION_NOT_AUTHORIZED` | **NÃO** autorizar implementação de parsers, serializadores ou verificadores operacionais de produção. |
| **Congelamento (Freeze)** | `FREEZE_NOT_AUTHORIZED` | **NÃO** autorizar congelamento do contrato ou promoção para `VERIFIED_IN_SCOPE`. |

---

## 2. Modelo Conceitual: 7 Objetos Principais

O modelo conceitual define exatamente **7 objetos principais** (`AttestationRequest`, `AttestationResponse`, `AttestationQuote`, `MeasurementEventLog`, `ReferenceValueSet`, `BootIntegrityVerdict`, `EvidenceLimitations`). Todos os objetos assumem modelo fechado (*unknown fields rejected* em etapa de schema) exceto pontos explicitamente declarados via `Extension`.

### 2.1 `AttestationRequest`

Solicitação formal de evidência de atestação de boot emitida pelo verificador para uma sessão de inicialização específica.

- **`request_id`**: identificador único e imutável da solicitação.
- **`schema_version`**: identificador de versão lógica do modelo conceitual.
- **`challenge_nonce`**: sequência opaca de bytes aleatórios com entropia/tamanho mínimo obrigatório **`>= 32` bytes** (`>= 256` bits) para prevenção de *replay* (`BAS-I03`).
- **`freshness_window`**: janela temporal monotônica ou limitada de validade da solicitação.
- **`requested_scope`**: escopo abstrato das evidências solicitadas (fases A–F de `ARKHE-OS-KERNEL-BOOT-INTEGRITY-CONTRACT-v0.1`), sem fixar PCRs concretos (`NOT_SELECTED`).
- **`expected_policy_ref`**: `ObjectReference` apontando para a política ou conjunto de referência esperado.
- **`extensions`**: lista opcional de `Extension` (máximo `32`).

### 2.2 `AttestationResponse`

Envelope estruturado retornado pelo ambiente atestado em resposta a uma `AttestationRequest`.

- **`response_id`**: identificador único da resposta.
- **`request_ref`**: `ObjectReference` obrigatório correlacionando a resposta à `AttestationRequest` de origem.
- **`quote_ref`**: `ObjectReference` para o objeto `AttestationQuote` correspondente.
- **`event_log_ref`**: `ObjectReference` para o objeto `MeasurementEventLog` correspondente.
- **`evidence_limitations`**: lista explícita de `EvidenceLimitations` conhecidas pelo produtor (máximo `256`).
- **`produced_at_monotonic_ns`**: marca monotônica de emissão da resposta.
- **`references`**: lista auxiliar de `ObjectReference` declarados no envelope (máximo `256` no total).
- **`extensions`**: lista opcional de `Extension` (máximo `32`).

### 2.3 `AttestationQuote`

Declaração estruturada e assinável de estado de medição de boot, mantida deliberadamente **agnóstica de hardware, TPM, PCRs, hash banks e trust anchors** (`NOT_SELECTED`).

- **`quote_id`**: identificador único da citação.
- **`qualifying_data`**: dados qualificadores canônicos que vinculam o `challenge_nonce` e o contexto da solicitação (sujeito ao Ponto de Revisão Pré-Schema #1).
- **`measurement_claims_abstract`**: representação abstrata das medições declaradas (sem seleção de índices de PCR ou bancos de hash reais: `NOT_SELECTED`).
- **`signature_envelope_abstract`**: envelope abstrato de assinatura criptográfica (sem fixação de algoritmo ou trust anchor concreto: `NOT_SELECTED`).
- **`attestation_key_ref`**: `ObjectReference` abstrato para a identidade de chave de atestação.
- **`hardware_selection_status`**: fixado normativamente como `NOT_SELECTED` nesta versão.
- **`extensions`**: lista opcional de `Extension` (máximo `32`).

### 2.4 `MeasurementEventLog`

Registro sequencial e ordenado de eventos de medição produzidos ao longo das fases de boot (A–F).

- **`log_id`**: identificador único do log de medição.
- **`log_format_abstract`**: identificador abstrato do formato do log (sem seleção de formato específico de firmware/TPM: `NOT_SELECTED`).
- **`events`**: sequência ordenada de entradas de medição, estritamente limitada a **`65.536` (`65536`)** eventos.
- **`ordering_monotonic_index`**: índice sequencial monotônico sem lacunas silenciosas.
- **`unknown_event_policy`**: declaração explícita do tratamento de eventos desconhecidos (sujeito ao Ponto de Revisão Pré-Schema #2).
- **`digest_chain_abstract`**: referência abstrata ao encadeamento de resumos (*digests*), sem fixar hash bank concreto (`NOT_SELECTED`).
- **`extensions`**: lista opcional de `Extension` (máximo `32`).

### 2.5 `ReferenceValueSet`

Conjunto versionado de valores de referência esperados para avaliação semântica das medições reconstruídas.

- **`reference_set_id`**: identificador único do conjunto de referência.
- **`policy_version`**: versão da política de integridade de boot vinculada.
- **`substrate_profile`**: identificador do perfil de substrato (`ARKHE-OS / LINUX-KERNEL-SUBSTRATE`).
- **`expected_measurements_abstract`**: valores esperados abstratos por fase (A–F), sem seleção de PCRs ou hash banks concretos (`NOT_SELECTED`).
- **`validity_window`**: janela de vigência normativa do conjunto de referência.
- **`provenance_refs`**: lista de `ObjectReference` de proveniência e assinatura do conjunto (limitada ao teto de `256` referências).
- **`trust_anchor_selection_status`**: fixado normativamente como `NOT_SELECTED` nesta versão.
- **`extensions`**: lista opcional de `Extension` (máximo `32`).

### 2.6 `BootIntegrityVerdict` (incluindo os 17 Checks `BOOT-REQ-001` até `BOOT-LIMIT-001`)

Resultado estruturado e auditável da avaliação de evidências de boot. Preserva a separação `DATA_STRUCTURE ≠ CRYPTOGRAPHIC_VALIDATION ≠ SEMANTIC_VALIDATION ≠ POLICY_DECISION`: o veredito consolida evidências e checks, mas **não** substitui a decisão de política externa nem emite autorização operacional.

- **`verdict_id`**: identificador único do veredito.
- **`request_ref`**, **`response_ref`**, **`reference_set_ref`**: `ObjectReference` obrigatórios para os objetos avaliados.
- **`checks`**: coleção obrigatória dos **17 checks normativos** abaixo (`BOOT-REQ-001` até `BOOT-LIMIT-001`), cada um com resultado explícito (`PASS`, `FAIL`, `INDETERMINATE`, `NOT_EVALUATED`) e justificativa rastreável.
- **`limitations_summary`**: consolidação de todos os itens de `EvidenceLimitations` aplicáveis (máximo `256`).
- **`overall_status`**: síntese conservadora (*fail-closed*): qualquer `FAIL` ou limitação bloqueante impede síntese positiva.
- **`policy_decision_external_ref`**: referência opcional para a decisão de política externa (`AOS-BOOT-001`), mantendo estritamente disjunta a fronteira `SEMANTIC_VALIDATION ≠ POLICY_DECISION`.
- **`extensions`**: lista opcional de `Extension` (máximo `32`).

#### Catálogo dos 17 Checks Obrigatórios em `BootIntegrityVerdict`

| # | Check ID | Plano Avaliado | Regra Normativa e Comportamento *Fail-Closed* |
| --- | --- | --- | --- |
| 1 | `BOOT-REQ-001` | `DATA_STRUCTURE` | Valida estrutura, completude e versão de `AttestationRequest`; falha fechada em campo ausente ou malformado. |
| 2 | `BOOT-REQ-002` | `DATA_STRUCTURE` / `CRYPTOGRAPHIC_VALIDATION` | Verifica `challenge_nonce >= 32` bytes (`>= 256` bits) e unicidade anti-replay; falha fechada se entropia/tamanho for insuficiente. |
| 3 | `BOOT-REQ-003` | `SEMANTIC_VALIDATION` | Verifica validade da `freshness_window` e integridade de `expected_policy_ref`; expiração falha fechada. |
| 4 | `BOOT-RESP-001` | `DATA_STRUCTURE` | Verifica integridade estrutural de `AttestationResponse`, correlação com `request_ref`, tamanho máximo `16 MiB` e profundidade `<= 32`. |
| 5 | `BOOT-RESP-002` | `DATA_STRUCTURE` | Verifica consistência referencial de todos os `ObjectReference` (`<= 256`), rejeitando ciclos, órfãos ou duplicatas conflitantes. |
| 6 | `BOOT-RESP-003` | `DATA_STRUCTURE` | Verifica limites de `Extension` (`<= 32`) e impõe rejeição imediata *fail-closed* para qualquer extensão `CRITICAL` desconhecida. |
| 7 | `BOOT-QUOTE-001` | `DATA_STRUCTURE` | Verifica presença e integridade estrutural de `AttestationQuote`, mantendo hardware/TPM/PCRs/trust anchors como `NOT_SELECTED`. |
| 8 | `BOOT-QUOTE-002` | `CRYPTOGRAPHIC_VALIDATION` | Verifica vinculação determinística de `qualifying_data` ao `challenge_nonce` e contexto canônico da requisição. |
| 9 | `BOOT-QUOTE-003` | `CRYPTOGRAPHIC_VALIDATION` | Verifica validade criptográfica abstrata da assinatura e cadeia de confiança da citação (sem fixar algoritmo/trust anchor concreto em `v0.1`). |
| 10 | `BOOT-LOG-001` | `DATA_STRUCTURE` | Verifica validade estrutural, ordenação monotônica e teto de `65.536` (`65536`) eventos em `MeasurementEventLog`. |
| 11 | `BOOT-LOG-002` | `CRYPTOGRAPHIC_VALIDATION` / `SEMANTIC_VALIDATION` | Verifica reconstrução determinística das medições do `MeasurementEventLog` contra as declarações da `AttestationQuote`. |
| 12 | `BOOT-LOG-003` | `SEMANTIC_VALIDATION` | Avalia eventos desconhecidos ou não suportados no `MeasurementEventLog` conforme política *fail-closed* e registro obrigatório em `EvidenceLimitations`. |
| 13 | `BOOT-REF-001` | `DATA_STRUCTURE` / `CRYPTOGRAPHIC_VALIDATION` | Verifica integridade estrutural, proveniência e janela de vigência de `ReferenceValueSet`. |
| 14 | `BOOT-REF-002` | `SEMANTIC_VALIDATION` | Verifica compatibilidade de perfil (`ARKHE-OS / LINUX-KERNEL-SUBSTRATE`) e versão de política entre `ReferenceValueSet` e `AttestationResponse`. |
| 15 | `BOOT-SEM-001` | `SEMANTIC_VALIDATION` | Compara medições reconstruídas com `ReferenceValueSet` por fase A–F; qualquer divergência falha fechada. |
| 16 | `BOOT-SEM-002` | `SEMANTIC_VALIDATION` | Verifica preservação explícita da separação `DATA_STRUCTURE ≠ CRYPTOGRAPHIC_VALIDATION ≠ SEMANTIC_VALIDATION ≠ POLICY_DECISION`, vedando salto implícito para decisão de política. |
| 17 | `BOOT-LIMIT-001` | `SEMANTIC_VALIDATION` | Avalia todas as entradas de `EvidenceLimitations` (`<= 256`) e impõe bloqueio *fail-closed* diante de qualquer limitação bloqueante ou violação de limites estruturais. |

### 2.7 `EvidenceLimitations`

Objeto normativo de transparência epistêmica que registra toda lacuna, degradação, evento desconhecido, extensão `NON_CRITICAL` ignorada ou ausência de prova detectada durante a coleta ou avaliação.

- **`limitation_id`**: identificador único da limitação.
- **`limitation_code`**: código padronizado da classe de limitação (ex.: evento desconhecido, cobertura parcial de fase, extensão `NON_CRITICAL` desconhecida, prova indisponível).
- **`severity`**: severidade normativa (`BLOCKING`, `DEGRADING`, `INFORMATIONAL`).
- **`affected_objects`**: lista de `ObjectReference` afetados.
- **`blocking_impact`**: indicação explícita de bloqueio *fail-closed* sobre `BOOT-LIMIT-001` (sujeito ao Ponto de Revisão Pré-Schema #3).
- **`remediation_required`**: descrição objetiva do critério necessário para sanar a lacuna.
- **`extensions`**: lista opcional de `Extension` (máximo `32`).

---

## 3. Estruturas Auxiliares Obrigatórias

### 3.1 `ObjectReference`

Estrutura auxiliar fechada utilizada para referenciar objetos internos ou artefatos de evidência sem acoplamento implícito nem resolução externa arbitrária:

- **`target_type`**: tipo normativo do objeto referenciado (ex.: `AttestationRequest`, `AttestationResponse`, `AttestationQuote`, `MeasurementEventLog`, `ReferenceValueSet`, `BootIntegrityVerdict`, `EvidenceLimitations`).
- **`target_id`**: identificador único do objeto alvo.
- **`digest_abstract`**: resumo de integridade abstrato (sem fixar algoritmo de hash concreto nesta etapa: `NOT_SELECTED`).
- **`relation_role`**: papel semântico da referência (`REQUEST_ORIGIN`, `QUOTE_SOURCE`, `EVENT_LOG_SOURCE`, `REFERENCE_SET`, `LIMITATION_TARGET`, `PROVENANCE`).
- **`required`**: booleano indicando se ausência do alvo dispara falha imediata.
- **Regras *fail-closed*:** máximo de **`256`** referências por envelope/objeto referenciador; proibição de ciclos referenciais, referências órfãs ou busca remota implícita.

### 3.2 `Extension` (`CRITICAL` / `NON_CRITICAL`)

Estrutura auxiliar controlada para evolução futura sem mutação silenciosa dos objetos centrais:

- **`extension_id`**: identificador único e versionado da extensão.
- **`namespace`**: domínio administrativo explícito da extensão.
- **`version`**: versão semântica da extensão.
- **`criticality`**: enumeração fechada com exatamente dois valores permitidos:
  - **`CRITICAL`**: extensão obrigatória para interpretação segura da evidência.
  - **`NON_CRITICAL`**: extensão informativa/auxiliar cuja ausência de suporte não invalida a semântica base.
- **`payload_abstract`**: carga estruturada limitada ao teto global de tamanho (`16 MiB`) e profundidade (`32`).
- **Regra *fail-closed* obrigatória para extensões `CRITICAL` desconhecidas:** qualquer verificador que encontre uma `Extension` marcada como `CRITICAL` cujo `extension_id`/versão seja desconhecido ou não suportado **DEVE rejeitar imediatamente o envelope em modo *fail-closed*** (`BOOT-RESP-003` = `FAIL`), sem degradação silenciosa nem tentativa de interpretação parcial. Extensões `NON_CRITICAL` desconhecidas devem ser registradas explicitamente em `EvidenceLimitations`. Limite máximo: **`32`** extensões por objeto.

---

## 4. Invariantes Normativos (`BAS-I01..BAS-I10`)

| ID | Invariante | Regra Verificável (*Fail-Closed*) |
| --- | --- | --- |
| `BAS-I01` | **Separação de planos** | `DATA_STRUCTURE ≠ CRYPTOGRAPHIC_VALIDATION ≠ SEMANTIC_VALIDATION ≠ POLICY_DECISION`; validação em um plano nunca implica aprovação no plano subsequente. |
| `BAS-I02` | **Neutralidade de hardware e criptografia (`NOT_SELECTED`)** | Hardware, TPM, índices de PCR, hash banks e trust anchors permanecem explicitamente `NOT_SELECTED` neste estágio normativo. |
| `BAS-I03` | **Frescor e vinculação anti-replay** | Toda `AttestationRequest` exige `challenge_nonce >= 32` bytes (`>= 256` bits), vinculado de forma determinística a `qualifying_data` em `AttestationQuote`. |
| `BAS-I04` | **Integridade referencial fechada** | Todo `ObjectReference` respeita o limite de `256`, proíbe ciclos e referências órfãs e veda resolução externa implícita. |
| `BAS-I05` | **Extensibilidade *fail-closed*** | Toda `Extension` declara `CRITICAL` ou `NON_CRITICAL` (limite `32`); extensão `CRITICAL` desconhecida causa rejeição imediata *fail-closed*. |
| `BAS-I06` | **Limites determinísticos de recursos** | Envelopes excedendo `16 MiB`, profundidade `32`, `65.536` (`65536`) eventos, `256` referências/limitações ou `32` extensões são rejeitados antes da validação semântica. |
| `BAS-I07` | **Transparência obrigatória de lacunas** | Toda lacuna, evento desconhecido ou extensão `NON_CRITICAL` ignorada é registrada em `EvidenceLimitations`; nenhuma limitação bloqueante pode ser mascarada em veredito positivo (`BOOT-LIMIT-001`). |
| `BAS-I08` | **Coerência Quote ↔ Event Log ↔ ReferenceValueSet** | `MeasurementEventLog` deve reconstruir de forma determinística as medições declaradas em `AttestationQuote` e confrontá-las com `ReferenceValueSet` sem truncamento silencioso. |
| `BAS-I09` | **Honestidade epistêmica e bloqueio de artefatos prematuros** | O documento permanece `BOOT_ATTESTATION_EVIDENCE_MODEL_SPECIFIED_DRAFT` com todas as proibições ativas (`JSON_SCHEMA_NOT_GENERATED`, `CDDL_NOT_GENERATED`, `PROTOBUF_NOT_GENERATED`, `FIXTURES_NOT_GENERATED`, `PRODUCTION_CONFIG_NOT_AUTHORIZED`, `OPERATIONAL_BUILD_NOT_AUTHORIZED`, `IMPLEMENTATION_NOT_AUTHORIZED`, `FREEZE_NOT_AUTHORIZED`). |
| `BAS-I10` | **Reconciliação estrita com `BIC-*` / `KBI-*` e `AOS-BOOT-001`** | Evidência de atestação complementa — e nunca substitui — Verified Boot, assinatura de artefatos ou políticas de `AOS-BOOT-001` e `ARKHE-OS-KERNEL-BOOT-INTEGRITY-CONTRACT-v0.1`; criptografia de disco nunca prova integridade de boot. |

---

## 5. Limites Iniciais Obrigatórios

Os limites abaixo constituem guardas anti-DoS e de determinismo obrigatórios para todos os objetos do modelo conceitual:

| Parâmetro | Limite Obrigatório | Regra de Violação (*Fail-Closed*) |
| --- | --- | --- |
| Tamanho máximo de envelope / payload | **`16 MiB`** (`16.777.216` bytes) | Rejeição imediata em `BOOT-RESP-001` / `BOOT-LIMIT-001`. |
| Profundidade máxima de aninhamento | **`32`** níveis | Rejeição imediata em `BOOT-RESP-001` / `BOOT-LIMIT-001`. |
| Máximo de eventos no Event Log (`MeasurementEventLog`) | **`65.536`** (`65536`) eventos | Rejeição imediata em `BOOT-LOG-001` / `BOOT-LIMIT-001`. |
| Máximo de referências (`ObjectReference`) | **`256`** referências | Rejeição imediata em `BOOT-RESP-002` / `BOOT-LIMIT-001`. |
| Máximo de limitações (`EvidenceLimitations`) | **`256`** limitações | Rejeição imediata em `BOOT-LIMIT-001`. |
| Máximo de extensões (`Extension`) | **`32`** extensões | Rejeição imediata em `BOOT-RESP-003` / `BOOT-LIMIT-001`. |
| Entropia / tamanho mínimo de `challenge_nonce` | **`>= 32` bytes** (`>= 256` bits) | Rejeição imediata em `BOOT-REQ-002`. |

---

## 6. Testes Documentais (`BAS-TC-001..BAS-TC-025`)

Todos os 25 testes abaixo são **testes documentais de especificação** com status explícito **`NOT_RUN`** (nenhuma execução operacional é declarada ou simulada nesta etapa).

| ID | Objeto / Foco | Critério de Aceitação Normativo | Status |
| --- | --- | --- | --- |
| `BAS-TC-001` | `AttestationRequest` | Rejeita solicitação sem `request_id`, `schema_version` ou `expected_policy_ref` (`BOOT-REQ-001`). | `NOT_RUN` |
| `BAS-TC-002` | `challenge_nonce` | Rejeita `challenge_nonce` com tamanho `< 32` bytes (`BOOT-REQ-002`, `BAS-I03`). | `NOT_RUN` |
| `BAS-TC-003` | Anti-replay | Rejeita reutilização de `challenge_nonce` em sessões distintas (`BOOT-REQ-002`). | `NOT_RUN` |
| `BAS-TC-004` | `freshness_window` | Rejeita evidência recebida fora da janela de frescor declarada (`BOOT-REQ-003`). | `NOT_RUN` |
| `BAS-TC-005` | `AttestationResponse` | Rejeita resposta sem correlação válida com `request_ref` (`BOOT-RESP-001`). | `NOT_RUN` |
| `BAS-TC-006` | Limite `16 MiB` | Rejeita envelope/payload com tamanho superior a `16 MiB` (`BAS-I06`). | `NOT_RUN` |
| `BAS-TC-007` | Profundidade `32` | Rejeita estrutura com profundidade de aninhamento superior a `32` (`BAS-I06`). | `NOT_RUN` |
| `BAS-TC-008` | `ObjectReference` órfã | Rejeita `ObjectReference` obrigatório cujo `target_id` não existe no escopo (`BOOT-RESP-002`, `BAS-I04`). | `NOT_RUN` |
| `BAS-TC-009` | `ObjectReference` cíclica | Rejeita grafo de `ObjectReference` contendo ciclo direto ou indireto (`BAS-I04`). | `NOT_RUN` |
| `BAS-TC-010` | Limite `256` referências | Rejeita envelope contendo mais de `256` entradas em `ObjectReference` (`BAS-I06`). | `NOT_RUN` |
| `BAS-TC-011` | `Extension` `CRITICAL` desconhecida | Rejeita imediatamente (*fail-closed*) qualquer extensão `CRITICAL` desconhecida (`BOOT-RESP-003`, `BAS-I05`). | `NOT_RUN` |
| `BAS-TC-012` | `Extension` `NON_CRITICAL` desconhecida | Ignora payload desconhecido `NON_CRITICAL` e exige registro correspondente em `EvidenceLimitations` (`BAS-I05`, `BAS-I07`). | `NOT_RUN` |
| `BAS-TC-013` | Limite `32` extensões | Rejeita objeto contendo mais de `32` entradas em `Extension` (`BAS-I06`). | `NOT_RUN` |
| `BAS-TC-014` | `AttestationQuote` neutra | Rejeita seleção prematura de hardware/TPM/PCRs/hash banks/trust anchors fora de `NOT_SELECTED` (`BAS-I02`, `BOOT-QUOTE-001`). | `NOT_RUN` |
| `BAS-TC-015` | `qualifying_data` | Rejeita `AttestationQuote` cujo `qualifying_data` não vincula deterministicamente o `challenge_nonce` (`BOOT-QUOTE-002`). | `NOT_RUN` |
| `BAS-TC-016` | Assinatura abstrata | Rejeita promoção semântica quando `BOOT-QUOTE-003` resulta em `FAIL` ou `INDETERMINATE` (`BAS-I01`). | `NOT_RUN` |
| `BAS-TC-017` | Limite `65.536` eventos | Rejeita `MeasurementEventLog` com mais de `65.536` (`65536`) eventos (`BOOT-LOG-001`, `BAS-I06`). | `NOT_RUN` |
| `BAS-TC-018` | Ordenação do Event Log | Rejeita `MeasurementEventLog` com `ordering_monotonic_index` fora de ordem ou truncado silenciosamente (`BOOT-LOG-001`, `BAS-I08`). | `NOT_RUN` |
| `BAS-TC-019` | Reconstrução Quote ↔ Log | Rejeita divergência entre medições reconstruídas do `MeasurementEventLog` e declarações de `AttestationQuote` (`BOOT-LOG-002`, `BAS-I08`). | `NOT_RUN` |
| `BAS-TC-020` | Eventos desconhecidos | Aplica política *fail-closed* e exige registro explícito em `EvidenceLimitations` para eventos desconhecidos (`BOOT-LOG-003`). | `NOT_RUN` |
| `BAS-TC-021` | `ReferenceValueSet` vencido | Rejeita `ReferenceValueSet` fora da `validity_window` ou sem proveniência válida (`BOOT-REF-001`). | `NOT_RUN` |
| `BAS-TC-022` | Divergência semântica | Rejeita divergência entre medições reconstruídas e `ReferenceValueSet` (`BOOT-REF-002`, `BOOT-SEM-001`). | `NOT_RUN` |
| `BAS-TC-023` | Separação de 4 planos | Bloqueia qualquer tentativa de equiparar `DATA_STRUCTURE` válida a `CRYPTOGRAPHIC_VALIDATION`, `SEMANTIC_VALIDATION` ou `POLICY_DECISION` (`BOOT-SEM-002`, `BAS-I01`). | `NOT_RUN` |
| `BAS-TC-024` | Limitações bloqueantes e teto `256` | Bloqueia síntese positiva diante de limitação `BLOCKING` ou excesso de `256` entradas em `EvidenceLimitations` (`BOOT-LIMIT-001`, `BAS-I07`). | `NOT_RUN` |
| `BAS-TC-025` | Proibições de estágio | Falha fechado se houver artefato proibido (`JSON_SCHEMA_NOT_GENERATED`, `CDDL_NOT_GENERATED`, `PROTOBUF_NOT_GENERATED`, `FIXTURES_NOT_GENERATED`, `.config` de produção) ou autorização indevida (`BAS-I09`). | `NOT_RUN` |

---

## 7. Decisões Arquiteturais Pendentes (`BAS-ADR-001..BAS-ADR-012`)

Todas as 12 ADRs abaixo permanecem em estado **`PENDING`** e bloqueiam a geração de schema executável e qualquer implementação:

| ID | Título / Tema Arquitetural | Decisão Pendente | Status |
| --- | --- | --- | --- |
| `BAS-ADR-001` | Canonicalização de `qualifying_data` | Definir algoritmo canônico, domínio de separação e binding entre `challenge_nonce` e contexto de requisição. | `PENDING` |
| `BAS-ADR-002` | Perfil de serialização primário | Decidir relação entre `ARKHE-OS-KERNEL-BOOT-ATTESTATION-JSON-SCHEMA-v0.1` (`AOS-JSON-C14N-1`) e eventual perfil CBOR/CDDL (`AOS-CBOR-C14N-1`). | `PENDING` |
| `BAS-ADR-003` | Política de eventos desconhecidos no Event Log | Definir taxonomia normativa de eventos desconhecidos e critérios exatos de `FAIL` vs `INDETERMINATE` vs `EvidenceLimitations`. | `PENDING` |
| `BAS-ADR-004` | Matriz formal de bloqueio por `EvidenceLimitations` | Estabelecer regras determinísticas que mapeiam códigos de limitação para `BOOT-LIMIT-001` e `AOS-BOOT-001`. | `PENDING` |
| `BAS-ADR-005` | Seleção futura de hardware e raízes de medição | Selecionar perfil de hardware/TPM/PCRs (atualmente `NOT_SELECTED`) em coordenação com `KBI-ADR-*` e `AOS-HW-001`. | `PENDING` |
| `BAS-ADR-006` | Seleção futura de hash banks e algoritmos de assinatura | Definir suítes criptográficas e transição PQC (`FIPS 204`) mantendo `NOT_SELECTED` nesta fase. | `PENDING` |
| `BAS-ADR-007` | Custódia e distribuição de trust anchors | Definir governança de trust anchors, revogação e rotação para `AttestationQuote` e `ReferenceValueSet`. | `PENDING` |
| `BAS-ADR-008` | Governança e assinatura de `ReferenceValueSet` | Definir cadeia de proveniência, emissão e janela de validade de valores de referência por release. | `PENDING` |
| `BAS-ADR-009` | Governança de namespaces de `Extension` | Definir registro controlado de `namespace` e processo de promoção de extensões `CRITICAL` e `NON_CRITICAL`. | `PENDING` |
| `BAS-ADR-010` | Estratégia de calibração dos limites iniciais | Validar se `16 MiB`, profundidade `32`, `65.536` eventos, `256` referências/limitações e `32` extensões exigem ajuste antes do freeze. | `PENDING` |
| `BAS-ADR-011` | Integração normativa com `AOS-BOOT-001` | Formalizar o mapeamento entre `BootIntegrityVerdict` (`BOOT-REQ-001..BOOT-LIMIT-001`) e o veredito resumido de `AOS-BOOT-001`. | `PENDING` |
| `BAS-ADR-012` | Protocolo de reprodução independente e fixtures | Definir critérios de geração e validação independente de fixtures após liberação do schema executável. | `PENDING` |

---

## 8. Bloqueios Normativos (`BAS-B01..BAS-B10`)

Os 10 bloqueios abaixo permanecem em estado **`BLOCKED`** e impedem avanço para `ARKHE-OS-KERNEL-BOOT-ATTESTATION-JSON-SCHEMA-v0.1`, implementação operacional ou congelamento (`FREEZE_NOT_AUTHORIZED`):

| ID | Bloqueio | Critério Objetivo de Destravamento | Status |
| --- | --- | --- | --- |
| `BAS-B01` | Revisão pré-schema de `qualifying_data` e canonicalização aberta | Aprovação formal do Ponto de Revisão Pré-Schema #1 e fechamento de `BAS-ADR-001`. | `BLOCKED` |
| `BAS-B02` | Política de eventos desconhecidos no Event Log indefinida | Aprovação formal do Ponto de Revisão Pré-Schema #2 e fechamento de `BAS-ADR-003`. | `BLOCKED` |
| `BAS-B03` | Regras formais de bloqueio por `EvidenceLimitations` indefinidas | Aprovação formal do Ponto de Revisão Pré-Schema #3 e fechamento de `BAS-ADR-004`. | `BLOCKED` |
| `BAS-B04` | Geração de JSON Schema executável bloqueada (`JSON_SCHEMA_NOT_GENERATED`) | Fechamento de `BAS-B01..BAS-B03` para autorizar `ARKHE-OS-KERNEL-BOOT-ATTESTATION-JSON-SCHEMA-v0.1`. | `BLOCKED` |
| `BAS-B05` | Geração de CDDL, Protobuf e fixtures bloqueada (`CDDL_NOT_GENERATED`, `PROTOBUF_NOT_GENERATED`, `FIXTURES_NOT_GENERATED`) | Schema executável aprovado e fechamento de `BAS-ADR-002` e `BAS-ADR-012`. | `BLOCKED` |
| `BAS-B06` | Hardware, TPM, PCRs, hash banks e trust anchors permanecem `NOT_SELECTED` | Fechamento coordenado de `BAS-ADR-005`, `BAS-ADR-006`, `BAS-ADR-007` e `KBI-ADR-001..015`. | `BLOCKED` |
| `BAS-B07` | Reconciliação executável com `ARKHE-OS-KERNEL-BOOT-INTEGRITY-CONTRACT-v0.1` pendente | Aprovação conjunta de `KBI-B01..B15` e `BAS-ADR-011`. | `BLOCKED` |
| `BAS-B08` | Configuração `.config` de produção e build operacional proibidos (`PRODUCTION_CONFIG_NOT_AUTHORIZED`, `OPERATIONAL_BUILD_NOT_AUTHORIZED`) | Aprovação dos Gates `G1–G2` e baseline de segurança do substrato. | `BLOCKED` |
| `BAS-B09` | Implementação de runtime/parsers proibida (`IMPLEMENTATION_NOT_AUTHORIZED`) | Schema executável fechado, fixtures aprovadas e revisão de segurança concluída. | `BLOCKED` |
| `BAS-B10` | Congelamento proibido (`FREEZE_NOT_AUTHORIZED`) | Execução reproduzível dos 25 testes `BAS-TC-001..025` e relatório independente de homologação (`AOS-I20`). | `BLOCKED` |

---

## 9. 3 Pontos de Revisão Pré-Schema Obrigatórios

Antes de autorizar a criação de `ARKHE-OS-KERNEL-BOOT-ATTESTATION-JSON-SCHEMA-v0.1`, os três pontos abaixo exigem revisão formal explícita e registro em ADR:

1. **Ponto Pré-Schema 1 — `qualifying_data` / canonicalização:** definir exatamente quais campos da `AttestationRequest` (além de `challenge_nonce >= 32` bytes) entram no cálculo de `qualifying_data`, qual perfil de canonicalização (`AOS-JSON-C14N-1` vs representação binária determinística) elimina ambiguidade de serialização e qual separador de domínio impede ataques de confusão de contexto entre sessões de boot.
2. **Ponto Pré-Schema 2 — Tratamento de eventos desconhecidos no Event Log:** definir o limite exato entre rejeição imediata *fail-closed* (`BOOT-LOG-003 = FAIL`) e registro conservador como limitação (`EvidenceLimitations` com severidade `BLOCKING` ou `DEGRADING`) quando `MeasurementEventLog` contiver tipos de evento desconhecidos, extensões de firmware não mapeadas ou registros fora da tabela conhecida.
3. **Ponto Pré-Schema 3 — Regras formais de bloqueio por limitações (`EvidenceLimitations`):** especificar a matriz determinística que determina quais códigos e combinações de `EvidenceLimitations` forçam `BOOT-LIMIT-001 = FAIL` e impedem qualquer veredito favorável, garantindo que a fronteira `SEMANTIC_VALIDATION ≠ POLICY_DECISION` nunca permita rebaixamento silencioso de lacunas críticas.

---

## 10. Reconciliação Cruzada (`BIC-*` / `KBI-*` e Contratos Existentes em `rafael-arkhe/arkhe-os`)

### 10.1 Reconciliação com `ARKHE-OS-KERNEL-BOOT-INTEGRITY-CONTRACT-v0.1` (`BIC-*` / `KBI-*`)

Este modelo conceitual alinha-se diretamente ao contrato irmão **`ARKHE-OS-KERNEL-BOOT-INTEGRITY-CONTRACT-v0.1`** (`BIC-*` / `KBI-*`), sem editar arquivos exclusivos de frentes paralelas:

| Dimensão em `ARKHE-OS-KERNEL-BOOT-INTEGRITY-CONTRACT-v0.1` | Mapeamento em `ARKHE-OS-KERNEL-BOOT-ATTESTATION-EVIDENCE-SCHEMA-v0.1` | Regra de Reconciliação |
| --- | --- | --- |
| **Invariantes `KBI-I01..KBI-I10` (escopo `BIC-*`)** | `BAS-I01..BAS-I10` e `BOOT-REQ-001..BOOT-LIMIT-001` | Os invariantes `KBI-I01..KBI-I10` governam a integridade da cadeia de boot; `BAS-I01..BAS-I10` garantem que a evidência dessa cadeia seja representada, verificada e limitada sem saltos epistêmicos. |
| **Fases A–F do Boot** | `AttestationRequest.requested_scope`, `MeasurementEventLog.events`, `ReferenceValueSet.expected_measurements_abstract` | As fases **A–F** (A: Pré-boot/Firmware; B: Bootloader; C: Kernel; D: Initramfs/Early Userspace; E: Rootfs/Montagem e Integridade; F: Handover/Atestação para Trust Layer) são cobertas por medições abstratas sem fixar PCRs concretos (`NOT_SELECTED`). |
| **Testes `KBI-TC-001..020` (`KBI-TC-001..KBI-TC-020`)** | `BAS-TC-001..BAS-TC-025` (`NOT_RUN`) | `BAS-TC-001..025` complementam `KBI-TC-001..020` validando especificamente a estrutura, os limites, as extensões, as limitações e a separação de planos das evidências de atestação. |
| **ADRs `KBI-ADR-001..015` (`KBI-ADR-001..KBI-ADR-015`)** | `BAS-ADR-001..BAS-ADR-012` (`PENDING`) | Decisões de hardware, TPM, PCRs e política de boot em `KBI-ADR-001..015` são pré-requisitos explícitos para destravar `BAS-ADR-005..008` e `BAS-ADR-011`. |
| **Bloqueios `KBI-B01..B15` (`KBI-B01..KBI-B15`)** | `BAS-B01..BAS-B10` (`BLOCKED`) | Nenhum bloqueio `BAS-B07..B10` pode ser encerrado enquanto persistirem bloqueios incompatíveis em `KBI-B01..B15`. |

### 10.2 Reconciliação com Contratos Existentes em `rafael-arkhe/arkhe-os`

| Contrato Existente | Relação Normativa | Fronteira *Fail-Closed* |
| --- | --- | --- |
| `AOS-BOOT-001` (`docs/contracts/AOS-BOOT-001.schema.json`) | Consumidor de alto nível do veredito de boot entre `Boot Verifier` e `System Manager`. | `BootIntegrityVerdict` alimenta a política de `AOS-BOOT-001`, mas `SEMANTIC_VALIDATION ≠ POLICY_DECISION`; criptografia de disco (`LUKS2`) nunca prova integridade de boot. |
| `AOS-HW-001` (`docs/contracts/AOS-HW-001.schema.json`) | Contrato de descoberta de hardware do perfil de referência. | Este modelo mantém hardware/TPM/PCRs/hash banks/trust anchors como `NOT_SELECTED` até fechamento de `BAS-ADR-005` e `BAS-B06`. |
| `AOS-AUTH-001` (`docs/contracts/AOS-AUTH-001.schema.json`) | Contrato de autoridade por capability (`COSE_Sign1` Ed25519). | Evidência de atestação de boot **nunca** concede capability operacional nem substitui `AOS-AUTH-001`. |
| `AOS-EFFECT-001` / `AOS-RECOVERY-001` | Contratos de ledger de efeitos e reconciliação pós-falha. | Atestação de boot não promove efeitos `UNCONFIRMED` nem substitui recuperação `R0–R8`. |
| `AOS-JSON-C14N-1` (`docs/contracts/AOS-JSON-C14N-1-PROFILE.json`) | Perfil canônico JSON do Arkhe-OS. | Referência candidata para a revisão pré-schema de `qualifying_data` / canonicalização (`BAS-ADR-001`, `BAS-ADR-002`). |
| `ARKHE-OS-V0.1-BASELINE.md` | Baseline arquitetural e guarda epistêmica `AOS-I20`. | Preserva denominação `ARKHE-OS / LINUX-KERNEL-SUBSTRATE`, disciplina `AOS-I20` e bloqueio de freeze (`FREEZE_NOT_AUTHORIZED`). |

---

## 11. Verificação Consumidora *Fail-Closed*

Este contrato normativo é protegido pela suíte consumidora executável em:

- `tests/test_boot_attestation_evidence_schema.py::test_boot_attestation_evidence_schema_contract_fail_closed`

Se este documento for removido, se qualquer um dos 7 objetos principais, das estruturas auxiliares (`ObjectReference`, `Extension` `CRITICAL`/`NON_CRITICAL`), dos 17 checks (`BOOT-REQ-001..BOOT-LIMIT-001`), dos 10 invariantes (`BAS-I01..BAS-I10`), dos limites iniciais (`16 MiB`, `32`, `65.536`/`65536`, `256`, `32`, `>= 32` bytes), dos 25 testes (`BAS-TC-001..025`), das 12 ADRs (`BAS-ADR-001..012`), dos 10 bloqueios (`BAS-B01..B10`), dos 3 pontos de revisão pré-schema, do estado `BOOT_ATTESTATION_EVIDENCE_MODEL_SPECIFIED_DRAFT`, da separação `DATA_STRUCTURE ≠ CRYPTOGRAPHIC_VALIDATION ≠ SEMANTIC_VALIDATION ≠ POLICY_DECISION`, da reconciliação `BIC-*`/`KBI-*` ou das proibições absolutas for omitido ou adulterado — ou se qualquer artefato proibido (JSON Schema, CDDL, Protobuf, fixtures de atestação de boot ou `.config` de produção) existir no repositório — o teste consumidor falha imediatamente.
