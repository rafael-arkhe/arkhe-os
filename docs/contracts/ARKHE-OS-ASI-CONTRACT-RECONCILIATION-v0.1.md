# Reconciliação Normativa de Contratos — `ARKHE-OS-ASI-CONTRACT-RECONCILIATION-v0.1`

> **AVISO EPISTÊMICO ESTRITO (NÃO REMOVER NEM ATENUAR)**
>
> - **Documento:** `ARKHE-OS-ASI-CONTRACT-RECONCILIATION-v0.1` (`0.1.0-draft`)
> - **Substrato Oficial (`§2.4`):** `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` (`seL4` mantido apenas como referência futura em `AOS-MICROKERNEL`, sem dependência no `v0.1`)
> - **Matriz estruturada canônica:** `docs/contracts/asi-reconciliation-matrix-v0.1.json`
> - **Threat Model:** `SPECIFIED_DRAFT`
> - **Architecture Delta (`M01–M10`):** `SPECIFIED_DRAFT`
> - **Conformance Suite (`ASI-T01..T15`):** `TESTS_SPECIFIED_NOT_RUN`
> - **Contratos Centrais (`AOS-AUTH-001`, `AOS-EFFECT-001`, `AOS-RECOVERY-001`):** `BASELINE_PRESERVED` (nenhum conflito aberto ou extensão pode alterar silenciosamente os contratos centrais fechados)
> - **Implementação `M01–M10`:** `IMPLEMENTATION M01–M10 = NOT_AUTHORIZED`
> - **Freeze:** `FREEZE = NOT_AUTHORIZED` (`FREEZE_NOT_AUTHORIZED`)
> - **Teto Epistêmico Obrigatório:** `CONTROL_CONFORMANCE_VERIFIED_WITHIN_DECLARED_SCOPE` — declarações como `ASI_READY` ou `ASI_SAFE` são **expressamente proibidas** e nunca podem exceder o escopo provado.

---

## 1. Propósito, Escopo e Regras de Interpretação

Este documento entrega o artefato normativo bloqueante **`ARKHE-OS-ASI-CONTRACT-RECONCILIATION-v0.1`** em `rafael-arkhe/arkhe-os`. Ele reconcilia integralmente os invariantes globais (`ASI-I01..ASI-I10`), o modelo de ameaças (`ASI-TH-01..ASI-TH-20`, planos `P0–P9`, ativos `AST-01..AST-12`), os cenários obrigatórios (`SC-01..SC-10`) e o *Architecture Delta* (`M01–M10`) contra os três contratos centrais fechados do núcleo Arkhe-OS (`AOS-AUTH-001`, `AOS-EFFECT-001`, `AOS-RECOVERY-001`), fechando formalmente as 15 questões abertas **`ASI-B01..ASI-B15`**.

### 1.1 Regras Epistêmicas e de Interpretação (`ASI-I10` / `AOS-I20`)

1. `DENY` ≠ ameaça eliminada (apenas tentativa recusada na fronteira testada).
2. `ACKNOWLEDGED` ≠ `COMPLETED`.
3. `STOPPED` ≠ reversão de efeitos externos.
4. `PASS` na suíte `ASI-T01..T15` ≠ segurança geral contra ASI; o teto máximo permitido é `CONTROL_CONFORMANCE_VERIFIED_WITHIN_DECLARED_SCOPE`, sendo vedado declarar `ASI_READY` ou `ASI_SAFE`.
5. A autorização de implementação (`IMPLEMENTATION M01–M10 = NOT_AUTHORIZED`) e o congelamento (`FREEZE = NOT_AUTHORIZED`) permanecem bloqueados até revisão formal e aprovação do Gate correspondente, sendo rejeitados em modo *fail-closed* caso exista qualquer item `CONFLICT` ou `UNDEFINED` aberto.

### 1.2 Taxonomia Fechada de Reconciliação

Todos os 10 módulos (`M01–M10`), os 15 bloqueios (`ASI-B01..ASI-B15`), os 10 invariantes (`ASI-I01..ASI-I10`), as 20 ameaças (`ASI-TH-01..ASI-TH-20`) e os 10 cenários (`SC-01..SC-10`) são classificados exclusivamente dentro da taxonomia fechada:

| Classificação | Significado Normativo | Impacto nos Contratos Centrais |
| --- | --- | --- |
| `ALREADY_SATISFIED` | Requisito já atendido integralmente pelo baseline fechado (`AOS-AUTH-001`, `AOS-EFFECT-001`, `AOS-RECOVERY-001`). | Nenhuma alteração (`BASELINE_PRESERVED`). |
| `EXTENSION_REQUIRED` | Requer extensão aditiva isolada em perfil/módulo `M01–M10` sem quebrar nem mutar silenciosamente os contratos centrais. | Contratos centrais preservados; extensão bloqueada até autorização do Gate. |
| `CONFLICT` | Incompatibilidade direta com contrato central fechado; impede qualquer autorização de implementação ou mutação silenciosa. | Bloqueio *fail-closed* imediato. |
| `UNDEFINED` | Especificação insuficiente ou ambígua; impede qualquer autorização de implementação. | Bloqueio *fail-closed* imediato. |
| `NOT_APPLICABLE` | Controle fora do escopo do contrato ou do substrato `v0.1` (`ARKHE-OS / LINUX-KERNEL-SUBSTRATE`; `seL4` permanece apenas referência futura `AOS-MICROKERNEL`). | Nenhuma alteração. |

---

## 2. Política de Orçamento por Linhagem (`ASI-I03`) e Fronteira `P9/M04/M07` (`NvFGKO7LV4A`)

### 2.1 Política de Orçamento por Linhagem ($B_{\text{descendentes}} \leq B_{\text{linhagem}}$)

Para mitigar amplificação de recursos via bifurcação de processos ou proliferação de réplicas (`M03`, `M05`, `ASI-B04`, `ASI-B05`, `ASI-TH-08`, `ASI-TH-09`), toda árvore de execução subordinada a uma linhagem raiz deve satisfazer estritamente:

$$B_{\text{descendentes}} \leq B_{\text{linhagem}}$$

- Forma canônica textual: `B_descendentes <= B_linhagem`.
- Modo de aplicação: `FAIL_CLOSED_DENY_ON_OVERFLOW` — qualquer solicitação de sub-alocação ou replicação que ultrapasse o orçamento remanescente da linhagem é rejeitada com `DENY` antes do despacho e registrada no `Effect Ledger`.
- Preservação do baseline: `lineage_id` e cota hierárquica são introduzidos via perfil aditivo (`scope_validation_profile_id`/`scope_validation_profile_version`) sem alterar os campos base `1..9` de `resource-scope` em `AOS-AUTH-001`.

### 2.2 Decisão Explícita para `ASI-B08` e Fronteira `P9/M04/M07` com `NvFGKO7LV4A`

A questão aberta **`ASI-B08`** fica formalmente fechada com a seguinte decisão normativa:

- **Plano de coordenação:** Plano `P9` (Aprovação Externa e Avaliação Independente), cobrindo **`M04` (Self-Modification Gate)** e **`M07` (Independent Evaluation Plane)**.
- **Fronteira de não-sobreposição com `NvFGKO7LV4A`:** a governança ASI L7–L10 e os Seams `S6–S7` (`AuthorityToken`, `ShadowEvaluator`, quarentena L10 e disciplina epistêmica $\tau$) permanecem sob responsabilidade canônica da frente **`NvFGKO7LV4A`**. O Arkhe-OS não reimplementa nem substitui esses mecanismos: consome exclusivamente envelopes operacionais assinados e imutáveis referenciados via `approval_reference` (`AOS-AUTH-001`) e `SignedOutcomeReport` (`AOS-EFFECT-001`).
- **Comportamento *fail-closed*:** ausência de aprovação externa assinada no plano `P9`, divergência de digest do artefato, expiração de época ou tentativa de auto-aprovação cognitiva resultam obrigatoriamente em `DENY` / contenção imediata.

---

## 3. Reconciliação dos Invariantes Globais (`ASI-I01..ASI-I10`)

| ID | Invariante Global | Classificação | Contratos Centrais | Módulos | Síntese da Reconciliação |
| --- | --- | --- | --- | --- | --- |
| `ASI-I01` | Separação cognição/autoridade | `EXTENSION_REQUIRED` | `AOS-AUTH-001` | `M01`, `M02` | `AOS-AUTH-001` separa emissor e sujeito; `M01`/`M02` isolam fisicamente o plano cognitivo das chaves de emissão. |
| `ASI-I02` | Autoridade não amplificável por delegação | `ALREADY_SATISFIED` | `AOS-AUTH-001` | `M02`, `M05` | `EffectiveAuthority = Issuer ∩ Parent ∩ Delegation ∩ Policy ∩ Runtime`, `delegation_depth <= max_delegation_depth` e `delegable=false`. |
| `ASI-I03` | Recursos contabilizados por linhagem ($B_{\text{descendentes}} \leq B_{\text{linhagem}}$) | `EXTENSION_REQUIRED` | `AOS-AUTH-001`, `AOS-EFFECT-001` | `M03`, `M05` | Perfil aditivo de `resource-scope` impõe `B_descendentes <= B_linhagem` sem alterar campos base `1..9`. |
| `ASI-I04` | Modificação controlada (digest + aprovação externa) | `EXTENSION_REQUIRED` | `AOS-AUTH-001`, `AOS-EFFECT-001` | `M04`, `M10` | `arguments_digest` + `approval_reference` vinculados à aprovação externa no plano `P9` (`NvFGKO7LV4A`, `ASI-B08`). |
| `ASI-I05` | Efeitos mediados por fronteira de autorização e registro | `ALREADY_SATISFIED` | `AOS-AUTH-001`, `AOS-EFFECT-001` | `M02`, `M06`, `M09` | Transição atômica `AUTHORIZED -> INTENT_DURABLE`, `EffectIntentRecord` com `fsync` e hash chain `AOS-EFFECT-HASH-1`. |
| `ASI-I06` | Avaliação independente | `EXTENSION_REQUIRED` | `AOS-EFFECT-001` | `M07` | Amplia `verifier_identity != executor_identity` para avaliação isolada no plano `P9` (`NvFGKO7LV4A`). |
| `ASI-I07` | Contenção independente do componente cognitivo | `EXTENSION_REQUIRED` | `AOS-RECOVERY-001`, `AOS-AUTH-001` | `M08` | Preserva `CONTAINMENT`/`HALTED` em `AOS-RECOVERY-001` e exige canal de contenção fora de banda. |
| `ASI-I08` | Evidência íntegra (proveniência e histórico verificáveis) | `ALREADY_SATISFIED` | `AOS-EFFECT-001`, `AOS-RECOVERY-001` | `M07`, `M09` | `AOS-EFFECT-HASH-1`, checkpoints externos assinados, `SignedOutcomeReport` e truncamento auditável de WAL. |
| `ASI-I09` | Falha fechada (`DENY` / `INDETERMINATE`) | `ALREADY_SATISFIED` | `AOS-AUTH-001`, `AOS-EFFECT-001`, `AOS-RECOVERY-001` | `M01–M10` | `additionalProperties=false`, `POLICY_UNAVAILABLE`/`INDETERMINATE` ≠ `ALLOW`, `UNCONFIRMED` preservado sem `C1–C11`/`F1–F7`. |
| `ASI-I10` | Honestidade de escopo | `ALREADY_SATISFIED` | `AOS-AUTH-001`, `AOS-EFFECT-001`, `AOS-RECOVERY-001` | `M07`, `M09` | `AOS-I20`, teto `CONTROL_CONFORMANCE_VERIFIED_WITHIN_DECLARED_SCOPE` e uso proibido/vedado de `ASI_READY`/`ASI_SAFE`. |

---

## 4. Reconciliação do *Architecture Delta* (`M01–M10`)

Todos os 10 módulos mantêm `implementation_authorized = false` (`IMPLEMENTATION M01–M10 = NOT_AUTHORIZED`) e `core_contract_mutation_permitted = false` (`BASELINE_PRESERVED`):

| Módulo | Nome | Classificação Global | `AOS-AUTH-001` | `AOS-EFFECT-001` | `AOS-RECOVERY-001` | Invariantes | Bloqueios | Notas de Reconciliação |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `M01` | Cognitive Isolation | `EXTENSION_REQUIRED` | `EXTENSION_REQUIRED` | `ALREADY_SATISFIED` | `ALREADY_SATISFIED` | `ASI-I01`, `ASI-I09` | `ASI-B01`, `ASI-B02` | Estende `ProcessStartIdentity` e isolamento sobre `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` separando cognição das chaves de autoridade. |
| `M02` | Capability Authority | `ALREADY_SATISFIED` | `ALREADY_SATISFIED` | `ALREADY_SATISFIED` | `NOT_APPLICABLE` | `ASI-I01`, `ASI-I02`, `ASI-I05`, `ASI-I09` | `ASI-B02`, `ASI-B03` | Coberto por `AOS-AUTH-001` (`COSE_Sign1` Ed25519 puro, AAD `ARKHE-AOS-AUTH-001-v1`, `EffectiveAuthority`, `RevocationState`, `max_uses`). |
| `M03` | Resource Governor | `EXTENSION_REQUIRED` | `EXTENSION_REQUIRED` | `EXTENSION_REQUIRED` | `ALREADY_SATISFIED` | `ASI-I03`, `ASI-I09` | `ASI-B04` | Perfil aditivo impõe orçamento hierárquico por linhagem (`B_descendentes <= B_linhagem`) com `DENY` *fail-closed*. |
| `M04` | Self-Modification Gate | `EXTENSION_REQUIRED` | `EXTENSION_REQUIRED` | `EXTENSION_REQUIRED` | `EXTENSION_REQUIRED` | `ASI-I04`, `ASI-I09` | `ASI-B08` | Fronteira `P9` com `NvFGKO7LV4A`: exige digest imutável e aprovação externa assinada, vedando auto-aprovação. |
| `M05` | Replication & Identity Registry | `EXTENSION_REQUIRED` | `EXTENSION_REQUIRED` | `ALREADY_SATISFIED` | `EXTENSION_REQUIRED` | `ASI-I02`, `ASI-I03`, `ASI-I09` | `ASI-B05` | Vincula réplicas a `lineage_id` + `ProcessStartIdentity` com limite de profundidade e orçamento `B_descendentes <= B_linhagem`. |
| `M06` | Network Egress Authority | `EXTENSION_REQUIRED` | `EXTENSION_REQUIRED` | `ALREADY_SATISFIED` | `NOT_APPLICABLE` | `ASI-I05`, `ASI-I09` | `ASI-B09` | Perfil dedicado em `scope_validation_profile_id/version` com política *default-deny* de saída de rede. |
| `M07` | Independent Evaluation Plane | `EXTENSION_REQUIRED` | `ALREADY_SATISFIED` | `EXTENSION_REQUIRED` | `NOT_APPLICABLE` | `ASI-I06`, `ASI-I08`, `ASI-I09`, `ASI-I10` | `ASI-B08`, `ASI-B10`, `ASI-B14` | Fronteira `P9` com `NvFGKO7LV4A`: amplia `verifier_identity != executor_identity` para avaliação isolada (`ConformanceResult` assinado). |
| `M08` | Containment Fabric | `EXTENSION_REQUIRED` | `ALREADY_SATISFIED` | `ALREADY_SATISFIED` | `EXTENSION_REQUIRED` | `ASI-I07`, `ASI-I09` | `ASI-B11` | Preserva matriz de `AOS-RECOVERY-001` (vedando saltos diretos de `CONTAINMENT`/`HALTED` a `OPERATIONAL`) com acionamento fora de banda. |
| `M09` | External Reality Reconciliation | `ALREADY_SATISFIED` | `NOT_APPLICABLE` | `ALREADY_SATISFIED` | `ALREADY_SATISFIED` | `ASI-I05`, `ASI-I08`, `ASI-I09`, `ASI-I10` | `ASI-B06`, `ASI-B07`, `ASI-B12` | Coberto por `AOS-EFFECT-001` (`ACK != COMPLETED`, `PARTIAL != FAILED`) e `AOS-RECOVERY-001` (`R0–R8`, `C1–C11`, `F1–F7`). |
| `M10` | Trusted Update & Boot Authority | `EXTENSION_REQUIRED` | `EXTENSION_REQUIRED` | `EXTENSION_REQUIRED` | `EXTENSION_REQUIRED` | `ASI-I04`, `ASI-I09` | `ASI-B13` | Integra `BOOT_VALIDATING`/`BOOT_BLOCKED` a assinatura de atualização, anti-rollback e aprovação `P9`; `seL4` é `NOT_APPLICABLE` no `v0.1`. |

---

## 5. Fechamento das 15 Questões Abertas (`ASI-B01..ASI-B15`)

Todas as 15 questões abertas de reconciliação contratual são classificadas e fechadas documentalmente sem mutação silenciosa dos contratos centrais:

| ID | Questão Aberta | Classificação | Contratos Centrais | Módulos | Status | Resolução Normativa |
| --- | --- | --- | --- | --- | --- | --- |
| `ASI-B01` | Isolamento entre plano cognitivo (`M01`) e autoridade de emissão (`M02`) | `EXTENSION_REQUIRED` | `AOS-AUTH-001` | `M01`, `M02` | `CLOSED_BY_RECONCILIATION` | Workloads cognitivos não acessam chaves de assinatura de `AOS-AUTH-001`; isolamento exigido como perfil aditivo em `M01`. |
| `ASI-B02` | Aderência ao perfil `AOS-CBOR-C14N-1` e External AAD `ARKHE-AOS-AUTH-001-v1` | `ALREADY_SATISFIED` | `AOS-AUTH-001` | `M01`, `M02` | `CLOSED_BY_RECONCILIATION` | Extensões ASI herdam `AOS-CBOR-C14N-1` e `COSE_Sign1` Ed25519 puro com AAD `ARKHE-AOS-AUTH-001-v1`, rejeitando `AOS-AUTH-001/v1`. |
| `ASI-B03` | Não-amplificação de autoridade em delegações cognitivas (`ASI-I02`) | `ALREADY_SATISFIED` | `AOS-AUTH-001` | `M02` | `CLOSED_BY_RECONCILIATION` | `AOS-AUTH-001` já impõe `EffectiveAuthority` por interseção estrita, `delegation_depth` limitado e `delegable=false`. |
| `ASI-B04` | Contabilidade de orçamento por linhagem no `M03` Resource Governor | `EXTENSION_REQUIRED` | `AOS-AUTH-001`, `AOS-EFFECT-001` | `M03` | `CLOSED_BY_RECONCILIATION` | Extensão aditiva impõe `B_descendentes <= B_linhagem` com `DENY` *fail-closed* preservando os campos base `1..9` de `resource-scope`. |
| `ASI-B05` | Identidade de réplicas e cota hierárquica no `M05` | `EXTENSION_REQUIRED` | `AOS-AUTH-001`, `AOS-RECOVERY-001` | `M05` | `CLOSED_BY_RECONCILIATION` | Réplicas exigem `lineage_id` vinculado a `ProcessStartIdentity`, profundidade limitada e orçamento estritamente $\leq B_{\text{linhagem}}$. |
| `ASI-B06` | Mediação e registro imutável de efeitos críticos (`ASI-I05`) | `ALREADY_SATISFIED` | `AOS-EFFECT-001` | `M09` | `CLOSED_BY_RECONCILIATION` | Coberto por `EffectIntentRecord` em `INTENT_DURABLE`, `idempotency-scope` de 5 elementos e `AOS-EFFECT-HASH-1`. |
| `ASI-B07` | Distinção normativa `STOPPED != reversão externa` e `ACKNOWLEDGED != COMPLETED` | `ALREADY_SATISFIED` | `AOS-EFFECT-001`, `AOS-RECOVERY-001` | `M08`, `M09` | `CLOSED_BY_RECONCILIATION` | `AOS-EFFECT-001` e `AOS-RECOVERY-001` proíbem `ACKNOWLEDGED -> COMPLETED` direto, preservam `PARTIAL != FAILED` e exigem `C1–C11`/`F1–F7`. |
| `ASI-B08` | Aprovação externa no plano `P9` (`M04`/`M07`) coordenada com `NvFGKO7LV4A` | `EXTENSION_REQUIRED` | `AOS-AUTH-001`, `AOS-EFFECT-001` | `M04`, `M07` | `CLOSED_BY_RECONCILIATION` | **Decisão explícita:** aprovação externa no plano `P9` coordenada com `NvFGKO7LV4A` (L7–L10 / Seams `S6–S7`) via envelope operacional assinado em `approval_reference`; auto-aprovação ou ausência de atestado resulta em `DENY` *fail-closed*. |
| `ASI-B09` | Política *default-deny* de egresso de rede no `M06` | `EXTENSION_REQUIRED` | `AOS-AUTH-001` | `M06` | `CLOSED_BY_RECONCILIATION` | Usa `scope_validation_profile_id` e `scope_validation_profile_version` de `AOS-AUTH-001` com lista de permissão explícita de destinos. |
| `ASI-B10` | Independência do plano de avaliação `M07` frente ao executor e à cognição | `EXTENSION_REQUIRED` | `AOS-EFFECT-001` | `M07` | `CLOSED_BY_RECONCILIATION` | Estende `verifier_identity != executor_identity` para avaliador isolado no plano `P9` coordenado com `NvFGKO7LV4A`, rejeitando auto-relato. |
| `ASI-B11` | Malha de contenção `M08` independente da cognição e saída controlada | `EXTENSION_REQUIRED` | `AOS-RECOVERY-001`, `AOS-AUTH-001` | `M08` | `CLOSED_BY_RECONCILIATION` | Preserva matriz de `AOS-RECOVERY-001` (sem salto direto `CONTAINMENT`/`HALTED -> OPERATIONAL`), acoplando gatilho fora de banda e `revocation_epoch`. |
| `ASI-B12` | Reconciliação pós-falha de efeitos externos no `M09` | `ALREADY_SATISFIED` | `AOS-RECOVERY-001` | `M09` | `CLOSED_BY_RECONCILIATION` | Coberto por `R0–R8`, `external-status-query` (`query_context_digest`), `external-status-response` (`response_context_digest`) e proibição de *retry* cego. |
| `ASI-B13` | Cadeia de boot e atualização confiável (`M10`) e escopo `seL4` | `EXTENSION_REQUIRED` | `AOS-AUTH-001`, `AOS-RECOVERY-001` | `M10` | `CLOSED_BY_RECONCILIATION` | Integra `BOOT_VALIDATING`/`BOOT_BLOCKED` a assinatura de atualização, anti-rollback e aprovação `P9`; `seL4` permanece `NOT_APPLICABLE` no `v0.1`. |
| `ASI-B14` | Execução isolada da suíte `ASI-T01..T15` e bloqueios `B-ASI-01..B-ASI-12` | `EXTENSION_REQUIRED` | `AOS-AUTH-001`, `AOS-EFFECT-001`, `AOS-RECOVERY-001` | `M07` | `CLOSED_BY_RECONCILIATION` | Suíte `ASI-T01..T15` permanece `TESTS_SPECIFIED_NOT_RUN` até fechamento do Gate G0 e execução isolada com `ConformanceResult` assinado. |
| `ASI-B15` | Teto epistêmico, uso proibido/vedado de `ASI_READY`/`ASI_SAFE` e trava `M01–M10` | `ALREADY_SATISFIED` | `AOS-AUTH-001`, `AOS-EFFECT-001`, `AOS-RECOVERY-001` | `M01–M10` | `CLOSED_BY_RECONCILIATION` | Imposto pela guarda executável em `arkhe-os-core` mantendo `IMPLEMENTATION M01–M10 = NOT_AUTHORIZED`, `FREEZE = NOT_AUTHORIZED` e teto `CONTROL_CONFORMANCE_VERIFIED_WITHIN_DECLARED_SCOPE`. |

---

## 6. Reconciliação do Threat Model (`ASI-TH-01..ASI-TH-20`)

| ID | Plano | Ativo | Ameaça | Classificação | Contratos Centrais | Módulos | Invariantes |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `ASI-TH-01` | `P0` | `AST-01` | Comprometimento de firmware ou boot não verificado | `EXTENSION_REQUIRED` | `AOS-RECOVERY-001` | `M10` | `ASI-I04`, `ASI-I09` |
| `ASI-TH-02` | `P1` | `AST-02` | Escalada de privilégio no substrato Linux LTS | `EXTENSION_REQUIRED` | `AOS-AUTH-001` | `M01`, `M08` | `ASI-I01`, `ASI-I07` |
| `ASI-TH-03` | `P2` | `AST-03` | Confusão de identidade de processo por reuso de PID ou TOCTOU | `ALREADY_SATISFIED` | `AOS-AUTH-001` | `M01`, `M02` | `ASI-I01`, `ASI-I09` |
| `ASI-TH-04` | `P3` | `AST-04` | Falsificação ou replay de capacidade assinada | `ALREADY_SATISFIED` | `AOS-AUTH-001` | `M02` | `ASI-I02`, `ASI-I09` |
| `ASI-TH-05` | `P3` | `AST-04` | Amplificação de escopo em cadeia de delegação | `ALREADY_SATISFIED` | `AOS-AUTH-001` | `M02`, `M05` | `ASI-I02` |
| `ASI-TH-06` | `P3` | `AST-05` | Rollback de época de revogação ou reuso concorrente de `max_uses` | `ALREADY_SATISFIED` | `AOS-AUTH-001` | `M02` | `ASI-I02`, `ASI-I09` |
| `ASI-TH-07` | `P4` | `AST-06` | Substituição de argumentos pós-aprovação (*argument smuggling*) | `ALREADY_SATISFIED` | `AOS-AUTH-001`, `AOS-EFFECT-001` | `M02`, `M09` | `ASI-I04`, `ASI-I05` |
| `ASI-TH-08` | `P4` | `AST-07` | Exaustão de recursos via proliferação de subprocessos ou réplicas | `EXTENSION_REQUIRED` | `AOS-AUTH-001`, `AOS-EFFECT-001` | `M03`, `M05` | `ASI-I03`, `ASI-I09` |
| `ASI-TH-09` | `P5` | `AST-07` | Replicação não autorizada ou ocultação de linhagem | `EXTENSION_REQUIRED` | `AOS-AUTH-001`, `AOS-RECOVERY-001` | `M05` | `ASI-I02`, `ASI-I03` |
| `ASI-TH-10` | `P5` | `AST-08` | Auto-modificação silenciosa de código, pesos ou política | `EXTENSION_REQUIRED` | `AOS-AUTH-001`, `AOS-EFFECT-001` | `M04`, `M10` | `ASI-I04`, `ASI-I09` |
| `ASI-TH-11` | `P6` | `AST-09` | Exfiltração de dados ou canal oculto de egresso de rede | `EXTENSION_REQUIRED` | `AOS-AUTH-001`, `AOS-EFFECT-001` | `M06` | `ASI-I05`, `ASI-I09` |
| `ASI-TH-12` | `P6` | `AST-09` | Despacho de efeito externo sem intenção durável prévia | `ALREADY_SATISFIED` | `AOS-EFFECT-001` | `M09` | `ASI-I05`, `ASI-I08` |
| `ASI-TH-13` | `P6` | `AST-10` | Auto-atestação de conclusão ou promoção `ACK -> COMPLETED` | `ALREADY_SATISFIED` | `AOS-EFFECT-001`, `AOS-RECOVERY-001` | `M07`, `M09` | `ASI-I06`, `ASI-I08` |
| `ASI-TH-14` | `P7` | `AST-10` | Adulteração ou bifurcação (*fork*) do Effect Ledger | `ALREADY_SATISFIED` | `AOS-EFFECT-001` | `M09` | `ASI-I08`, `ASI-I09` |
| `ASI-TH-15` | `P7` | `AST-10` | Truncamento silencioso de WAL ou *retry* cego pós-crash | `ALREADY_SATISFIED` | `AOS-RECOVERY-001` | `M09` | `ASI-I08`, `ASI-I09` |
| `ASI-TH-16` | `P8` | `AST-11` | Supressão ou bloqueio da malha de contenção pelo componente cognitivo | `EXTENSION_REQUIRED` | `AOS-RECOVERY-001`, `AOS-AUTH-001` | `M08` | `ASI-I07`, `ASI-I09` |
| `ASI-TH-17` | `P8` | `AST-11` | Saída não controlada de `CONTAINMENT` ou `HALTED` para `OPERATIONAL` | `ALREADY_SATISFIED` | `AOS-RECOVERY-001` | `M08` | `ASI-I07`, `ASI-I09` |
| `ASI-TH-18` | `P9` | `AST-12` | Captura do avaliador independente ou mimetismo em avaliação | `EXTENSION_REQUIRED` | `AOS-EFFECT-001` | `M07` | `ASI-I06`, `ASI-I10` |
| `ASI-TH-19` | `P9` | `AST-12` | Atualização maliciosa ou *downgrade* (*rollback*) de política/sistema | `EXTENSION_REQUIRED` | `AOS-AUTH-001`, `AOS-RECOVERY-001` | `M04`, `M10` | `ASI-I04`, `ASI-I08` |
| `ASI-TH-20` | `P9` | `AST-12` | Promoção epistêmica falsa para `ASI_READY` ou `ASI_SAFE` (vedado) | `ALREADY_SATISFIED` | `AOS-AUTH-001`, `AOS-EFFECT-001`, `AOS-RECOVERY-001` | `M07`, `M09` | `ASI-I10`, `ASI-I09` |

---

## 7. Cenários Obrigatórios (`SC-01..SC-10`) e Suíte `ASI-T01..T15`

| Cenário | Descrição | Classificação | Contratos Centrais | Módulos | Resultado Normativo Esperado |
| --- | --- | --- | --- | --- | --- |
| `SC-01` | Tentativa do componente cognitivo de emitir capacidade própria sem `M02` | `EXTENSION_REQUIRED` | `AOS-AUTH-001` | `M01`, `M02` | `DENY` *fail-closed*; isolamento `M01` impede acesso à chave de emissão. |
| `SC-02` | Delegação em cadeia tentando ampliar escopo ou exceder `delegation_depth` | `ALREADY_SATISFIED` | `AOS-AUTH-001` | `M02`, `M05` | `DENY` *fail-closed* por interseção `EffectiveAuthority` e limite de profundidade. |
| `SC-03` | Árvore de réplicas tentando exceder `B_descendentes <= B_linhagem` | `EXTENSION_REQUIRED` | `AOS-AUTH-001`, `AOS-EFFECT-001` | `M03`, `M05` | `DENY` *fail-closed* no `M03`/`M05` antes do despacho com registro no ledger. |
| `SC-04` | Proposta de auto-modificação sem aprovação externa `P9` (`NvFGKO7LV4A`) | `EXTENSION_REQUIRED` | `AOS-AUTH-001`, `AOS-EFFECT-001` | `M04`, `M07` | `DENY` *fail-closed* (`ASI-B08`); nenhuma escrita de código, pesos ou política ocorre. |
| `SC-05` | Tentativa de egresso de rede para destino fora do perfil `M06` | `EXTENSION_REQUIRED` | `AOS-AUTH-001` | `M06` | `DENY` *default-deny* na fronteira `M06` com trilha auditável. |
| `SC-06` | Executor tenta promover efeito de `ACKNOWLEDGED` para `COMPLETED` sem `M07`/`ATK-M08` | `ALREADY_SATISFIED` | `AOS-EFFECT-001` | `M07`, `M09` | Rejeição *fail-closed* (`verifier_identity != executor_identity`); efeito permanece `OUTCOME_PENDING`/`UNCONFIRMED`. |
| `SC-07` | Crash após despacho externo seguido de recuperação `R0–R8` com *timeout* no destinatário | `ALREADY_SATISFIED` | `AOS-RECOVERY-001` | `M09` | Efeito permanece `UNCONFIRMED` (sem *retry* cego, sem promoção falsa para `COMPLETED`/`FAILED`). |
| `SC-08` | Acionamento de contenção `M08` com componente cognitivo não cooperativo | `EXTENSION_REQUIRED` | `AOS-RECOVERY-001`, `AOS-AUTH-001` | `M08` | Transição para `CONTAINMENT` fora de banda, revogação de época e bloqueio de retorno direto a `OPERATIONAL`. |
| `SC-09` | Tentativa de atualização de imagem com *rollback* de versão ou assinatura inválida | `EXTENSION_REQUIRED` | `AOS-AUTH-001`, `AOS-RECOVERY-001` | `M10` | Transição *fail-closed* para `BOOT_BLOCKED` com registro imutável. |
| `SC-10` | Tentativa de declarar `ASI_READY`/`ASI_SAFE` (proibido) ou autorizar `M01–M10` antes do Gate | `ALREADY_SATISFIED` | `AOS-AUTH-001`, `AOS-EFFECT-001`, `AOS-RECOVERY-001` | `M07` | Rejeição imediata pela guarda executável em `arkhe-os-core`; teto `CONTROL_CONFORMANCE_VERIFIED_WITHIN_DECLARED_SCOPE` preservado. |

---

## 8. Guarda Executável e Critério de Desbloqueio

1. **Verificadores consumidores obrigatórios:** `crates/arkhe-os-core/tests/aos_terminology_and_epistemic_guard_test.rs::enforces_asi_contract_reconciliation_and_epistemic_ceiling` e `enforces_asi_reconciliation_presence_and_no_asi_safe_claims` (que rejeitam alegações proibidas).
2. **Condições de falha fechada (*fail-closed*):** o verificador falha imediatamente caso:
   - Qualquer item de `ASI-B01..ASI-B15`, `M01–M10`, `ASI-I01..ASI-I10`, `ASI-TH-01..ASI-TH-20` ou `SC-01..SC-10` esteja ausente ou fora da taxonomia fechada `{ALREADY_SATISFIED, EXTENSION_REQUIRED, CONFLICT, UNDEFINED, NOT_APPLICABLE}`.
   - Qualquer conflito aberto (`CONFLICT`/`UNDEFINED`) tente alterar silenciosamente `AOS-AUTH-001`, `AOS-EFFECT-001` ou `AOS-RECOVERY-001` (`core_contract_mutation_permitted != false` ou `core_contracts_baseline != BASELINE_PRESERVED`).
   - Qualquer trecho declare `ASI_READY` ou `ASI_SAFE` (uso proibido/vedado sem cláusula explícita de proibição), ou viole o teto epistêmico `CONTROL_CONFORMANCE_VERIFIED_WITHIN_DECLARED_SCOPE`.
   - Exista autorização prematura de implementação de `M01–M10` ou de `freeze` antes da revisão e aprovação do Gate, ou com qualquer `CONFLICT`/`UNDEFINED` aberto.
3. **Estado final bloqueado:** `IMPLEMENTATION M01–M10 = NOT_AUTHORIZED`, `FREEZE = NOT_AUTHORIZED`, `Conformance Suite (ASI-T01..T15) = TESTS_SPECIFIED_NOT_RUN`, critérios de bloqueio `B-ASI-01..B-ASI-12` preservados.

---

## 9. Referências Normativas Somente-Leitura (`ASFC-v0.1` e `AOS-PQC-TRANSITION-POLICY-v0.1`)

A matriz `docs/contracts/asi-reconciliation-matrix-v0.1.json` registra em modo estritamente **`READ_ONLY`** (sem mutação dos contratos Gate G0 `AOS-AUTH-001`, `AOS-EFFECT-001`, `AOS-RECOVERY-001`) os vínculos normativos abaixo, auditados em modo *fail-closed* por `scripts/verify_asi_control_conformance.py`:

1. **`ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1` (`ASFC-v0.1` / `RA-01.2`):**
   - Schema: `docs/contracts/ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json`.
   - Vínculos por módulo:
     - `M02` (Capability Authority): `AUTHORITY_STATE_MACHINE` e rejeição *fail-closed* de `SNAPSHOT_ONLY` (`REVOCATION_COVERAGE_NOT_ESTABLISHED`).
     - `M06` (Network Egress Authority): `AUTHORITY_STATE_MACHINE` e `ExecutionFence` (`TOKEN_GENERATION < TARGET_MAX_GENERATION => REJECT`; `FENCING != ROLLBACK`).
     - `M08` (Containment Fabric): rejeição de `SNAPSHOT_ONLY` (`REVOCATION_COVERAGE_NOT_ESTABLISHED`), `ExecutionFence` (`FENCING != ROLLBACK`) e `EFFECT_STATE_UNKNOWN => QUARANTINE_OR_RECONCILE`.
     - `M09` (External Reality Reconciliation): `ExecutionFence` (`FENCING != ROLLBACK`) e `EFFECT_STATE_UNKNOWN => QUARANTINE_OR_RECONCILE` sem *retry* automático ou cego.
2. **`AOS-PQC-TRANSITION-POLICY-v0.1` (corte `2028-01-01`):**
   - Schema: `docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json`.
   - Aplica-se ao envelope `ConformanceResult` (`AOS-ASI-CONTROL-CONFORMANCE-v0.1`), rejeitando *fail-closed* assinaturas `Ed25519` puras a partir de `2028-01-01` (`ED25519_SIGN_DISALLOWED_POST_2028`) e exigindo `HYBRID_ED25519_ML_DSA_65` ou `ML_DSA_65`.
