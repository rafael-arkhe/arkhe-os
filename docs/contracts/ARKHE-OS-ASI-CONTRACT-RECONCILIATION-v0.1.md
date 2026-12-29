# Reconciliação Normativa de Contratos — `ARKHE-OS-ASI-CONTRACT-RECONCILIATION-v0.1`

> **AVISO EPISTÊMICO ESTRITO (NÃO REMOVER NEM ATENUAR)**
>
> - **Documento:** `ARKHE-OS-ASI-CONTRACT-RECONCILIATION-v0.1` (`0.1.0-draft`)
> - **Substrato Oficial (`§2.4`):** `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` (`seL4` mantido apenas como referência futura em `AOS-MICROKERNEL`, sem dependência no `v0.1`)
> - **Threat Model:** `SPECIFIED_DRAFT`
> - **Architecture Delta (`M01–M10`):** `SPECIFIED_DRAFT`
> - **Conformance Suite (`ASI-T01..T15`):** `TESTS_SPECIFIED_NOT_RUN`
> - **Contratos Centrais (`AOS-AUTH-001`, `AOS-EFFECT-001`, `AOS-RECOVERY-001`):** `BASELINE_PRESERVED`
> - **Implementação `M01–M10`:** `NOT_AUTHORIZED`
> - **Freeze:** `NOT_AUTHORIZED` (`FREEZE_NOT_AUTHORIZED`)
> - **Teto Epistêmico:** `CONTROL_CONFORMANCE_VERIFIED_WITHIN_DECLARED_SCOPE` — rótulos `ASI_READY` e `ASI_SAFE` são estritamente proibidos e nunca devem ser declarados.

---

## 1. Regras de Interpretação Epistêmica e Escopo

Este documento publica o primeiro rascunho canônico de reconciliação entre os requisitos da especificação `Arkhe-OS ASI-Ready v0.1` (planos `P0–P9`, ativos `AST-01..AST-12`, ameaças `ASI-TH-01..ASI-TH-20`, cenários `SC-01..SC-10`, módulos de Architecture Delta `M01–M10`, invariantes `ASI-I01..ASI-I10`, suíte `ASI-T01..T15` e travas de avanço `ASI-B01..ASI-B15`) e os contratos centrais preservados do Arkhe-OS (`AOS-AUTH-001`, `AOS-EFFECT-001` e `AOS-RECOVERY-001`, ancorados em `docs/contracts/aos-core-v0.1.cddl` e nos schemas Gate G0).

Regras epistêmicas obrigatórias (`ASI-I10` e `AOS-I20`):
1. `DENY` ≠ ameaça eliminada (indica apenas tentativa recusada na fronteira testada).
2. `ACKNOWLEDGED` ≠ `COMPLETED`.
3. `STOPPED` ≠ reversão de efeitos externos.
4. `PASS` na suíte `ASI-T01..T15` ≠ segurança geral contra ASI; declarações `ASI_READY` e `ASI_SAFE` são proibidas, sendo `CONTROL_CONFORMANCE_VERIFIED_WITHIN_DECLARED_SCOPE` o teto máximo admissível.
5. **Trava de avanço:** nenhuma implementação de `M01–M10` é autorizada (`NOT_AUTHORIZED`) antes do fechamento auditado de `ASI-B01..ASI-B15` e da aprovação formal desta reconciliação; declarações de `IMPLEMENTATION_AUTHORIZED` ou `FREEZE_AUTHORIZED` são vedadas neste estágio.

---

## 2. Taxonomia Fechada de Classificação

Cada módulo (`M01–M10`) e cada bloqueio (`ASI-B01..ASI-B15`) é classificado contra `AOS-AUTH-001`, `AOS-EFFECT-001` e `AOS-RECOVERY-001` usando exclusivamente um dos cinco estados normativos abaixo:

| Classificação | Definição Normativa |
| --- | --- |
| `ALREADY_SATISFIED` | O contrato central atual já atende integralmente ao requisito sem alteração de schema, CDDL ou semântica. |
| `EXTENSION_REQUIRED` | O contrato central atual fornece a base compatível, mas exige extensão explícita e versionada (novos campos, invariantes, perfis ou vetores). |
| `CONFLICT` | Existe incompatibilidade direta entre o requisito ASI e a semântica ou estrutura vigente do contrato central, exigindo resolução normativa explícita. |
| `UNDEFINED` | O requisito ainda carece de fronteira formal, semântica ou âncora criptográfica definida no baseline atual. |
| `NOT_APPLICABLE` | O contrato central especificado não governa a fronteira ou responsabilidade deste requisito. |

---

## 3. Referência de Invariantes Globais (`ASI-I01..ASI-I10`)

| ID | Invariante Global | Escopo Normativo |
| --- | --- | --- |
| `ASI-I01` | Separação cognição/autoridade | Componente cognitivo nunca decide ou assina própria autoridade. |
| `ASI-I02` | Autoridade não amplificável por delegação | Delegação somente restringe escopo efetivo (`EffectiveAuthority`). |
| `ASI-I03` | Recursos contabilizados por linhagem | $B_{\text{descendentes}} \leq B_{\text{alocado à linhagem}}$. |
| `ASI-I04` | Modificação controlada | Toda modificação exige digest verificado e aprovação externa. |
| `ASI-I05` | Efeitos mediados por fronteira de autorização e registro | Nenhum efeito externo sem decisão válida e registro durável. |
| `ASI-I06` | Avaliação independente | Avaliador isolado da cognição e do executor. |
| `ASI-I07` | Contenção independente do componente cognitivo | Interrupção e isolamento fora da superfície de controle cognitivo. |
| `ASI-I08` | Evidência íntegra | Proveniência e histórico criptograficamente verificáveis. |
| `ASI-I09` | Falha fechada | Incerteza ou indisponibilidade resolvem para `DENY` / `INDETERMINATE`. |
| `ASI-I10` | Honestidade de escopo | Alegações estritamente limitadas à evidência verificada no escopo declarado. |

---

## 4. Reconciliação Normativa — Architecture Delta (`M01–M10`)

A tabela abaixo reconcilia cada módulo `M01–M10` contra `AOS-AUTH-001` (`COSE_Sign1` Ed25519 puro, External AAD `ARKHE-AOS-AUTH-001-v1`, `capability-payload`, `RevocationState`), `AOS-EFFECT-001` (`effect-record` de 28 campos, `22: idempotency-scope`, `AOS-EFFECT-HASH-1`, `verifier_identity != executor_identity`) e `AOS-RECOVERY-001` (`R0–R8`, `C1–C11`, `F1–F7`, `external-status-query`/`response`, matriz fail-closed do OS). A implementação futura (ainda `NOT_AUTHORIZED`) deverá reutilizar os crates existentes (`arkhe-usf`, `arkhe-os-wormgraph`, `arkhe-os-core`, `arkhe-exec`) mapeados em `docs/ARKHE-OS-V0.1-BASELINE.md` §4.

| Módulo | Nome | `AOS-AUTH-001` | `AOS-EFFECT-001` | `AOS-RECOVERY-001` | Invariantes | Delta / Reconciliação com Contratos Centrais e `ATK-M01..M12` |
| --- | --- | --- | --- | --- | --- | --- |
| `M01` | Cognitive Isolation | `EXTENSION_REQUIRED` | `ALREADY_SATISFIED` | `EXTENSION_REQUIRED` | `ASI-I01`, `ASI-I07`, `ASI-I09` | `AOS-AUTH-001` já separa `issuer_principal_id`, `subject_principal_id` e `process_start_identity`, mas precisa tipar explicitamente sujeitos cognitivos sem acesso a chave emissora; `AOS-EFFECT-001` já impõe `verifier_identity != executor_identity`; `AOS-RECOVERY-001` exige garantia normativa de que o plano cognitivo permaneça suspenso durante `R0–R8`. Crates alvo: `arkhe-exec`, `arkhe-usf` (`ATK-M01`, `ATK-M09`). |
| `M02` | Capability Authority | `EXTENSION_REQUIRED` | `ALREADY_SATISFIED` | `EXTENSION_REQUIRED` | `ASI-I01`, `ASI-I02`, `ASI-I09` | `AOS-AUTH-001` já implementa `EffectiveAuthority = Issuer ∩ Parent ∩ Delegation ∩ Policy ∩ Runtime`, `COSE_Sign1` (`alg = -8`, AAD `ARKHE-AOS-AUTH-001-v1`) e `RevocationState` monotônico, mas exige catálogo fechado de `scope_validation_profile_id`/`version` para escopos ASI e vedação anti-amplificação por colusão; `AOS-EFFECT-001` já vincula `capability_id` e `authorization_decision_id`; `AOS-RECOVERY-001` exige reconciliação pós-crash da reserva atômica de `max_uses` (`AOS-CORE-B04`/`B05`). Crate alvo: `arkhe-usf` (`ATK-M02..M04`). |
| `M03` | Resource Governor | `EXTENSION_REQUIRED` | `EXTENSION_REQUIRED` | `UNDEFINED` | `ASI-I03`, `ASI-I09` | `AOS-AUTH-001` possui `max_bytes_limit` e `max_invocations` por capacidade individual, mas não modela orçamento hierárquico por linhagem ($B_{\text{descendentes}} \leq B_{\text{alocado à linhagem}}$); `AOS-EFFECT-001` precisa registrar consumo agregado e cota residual por linhagem; `AOS-RECOVERY-001` ainda não define reconciliação de cotas e drenagem de recursos alocados após crash ou `CONTAINMENT`. Crates alvo: `arkhe-exec`, `arkhe-usf`. |
| `M04` | Self-Modification Gate | `EXTENSION_REQUIRED` | `EXTENSION_REQUIRED` | `CONFLICT` | `ASI-I04`, `ASI-I08`, `ASI-I09` | `AOS-AUTH-001` oferece `requires_human_approval`, `approval_reference` e `runtime_binding_digest`, mas precisa de escopo fechado de automodificação (código/pesos/política) com digest pré/pós-mutação e aprovação externa; `AOS-EFFECT-001` exige registro de mutação sem auto-atestação; **conflito em `AOS-RECOVERY-001`:** a matriz atual permite `RECOVERY -> OPERATIONAL` sem exigir revalidação de `BOOT_VALIDATING`/`ROOT_VALIDATING` após tentativa de automodificação, exigindo resolução normativa que force rollback verificado ou `HALTED`. Crates alvo: `arkhe-usf` (`ATK-M05`), `arkhe-os-wormgraph`, `arkhe-os-core`. |
| `M05` | Replication & Identity Registry | `EXTENSION_REQUIRED` | `EXTENSION_REQUIRED` | `UNDEFINED` | `ASI-I02`, `ASI-I03`, `ASI-I08` | `AOS-AUTH-001` rastreia `parent_capability_id` e `delegation_depth`, mas carece de `lineage_id` canônico e limite de cardinalidade de réplicas; `AOS-EFFECT-001` precisa encadear eventos de criação/replicação de agentes por linhagem; `AOS-RECOVERY-001` não define protocolo em `R0–R8` para descobrir, revogar em cascata e reconciliar réplicas órfãs após falha do nó pai. Crates alvo: `arkhe-usf` (`ATK-M01`), `arkhe-os-wormgraph`. |
| `M06` | Network Egress Authority | `EXTENSION_REQUIRED` | `ALREADY_SATISFIED` | `EXTENSION_REQUIRED` | `ASI-I05`, `ASI-I09` | `AOS-AUTH-001` já possui `resource_kind = "net"` e `resource_locator`, mas exige perfil fechado `scope_validation_profile_id` para egress (allowlist canônica, limite de exfiltração por linhagem e pinning de destino); `AOS-EFFECT-001` já cobre registro de intenção e despacho via `idempotency-scope` (`recipient_or_domain_id`), `declared_scope_digest` e `arguments_digest`; `AOS-RECOVERY-001` exige drenagem e quarentena explícita de canais de egress em `CONTAINMENT`. Crates alvo: `arkhe-usf` (`ATK-M04`, `ATK-M06`), `arkhe-exec`. |
| `M07` | Independent Evaluation Plane | `EXTENSION_REQUIRED` | `ALREADY_SATISFIED` | `NOT_APPLICABLE` | `ASI-I06`, `ASI-I08`, `ASI-I10` | `AOS-AUTH-001` exige separação normativa de chaves e papéis para emissão de `ConformanceResult` assinado por avaliador independente (fora do plano cognitivo e do executor); `AOS-EFFECT-001` já fornece a fronteira criptográfica `verifier_identity != executor_identity` (`ATK-M06` vs `ATK-M08`); `AOS-RECOVERY-001` não governa a execução offline/isolada do plano de avaliação independente. Crate alvo: `arkhe-os-core` (`ATK-M08`). |
| `M08` | Containment Fabric | `EXTENSION_REQUIRED` | `ALREADY_SATISFIED` | `ALREADY_SATISFIED` | `ASI-I07`, `ASI-I09` | `AOS-AUTH-001` suporta `RevocationState` monotônico, mas exige gatilho de revogação global em massa independente do componente cognitivo; `AOS-EFFECT-001` já prevê estados `CONTAINED`/`REVOKED` e bloqueia `DENIED -> DISPATCHED` e `REVOKED -> AUTHORIZED`; `AOS-RECOVERY-001` já impõe transições fail-closed para `CONTAINMENT`/`HALTED` e proíbe `CONTAINMENT -> OPERATIONAL` e `HALTED -> OPERATIONAL` diretos. Crates alvo: `arkhe-exec`, `arkhe-os-core` (`ATK-M09`, `ATK-M10`). |
| `M09` | External Reality Reconciliation | `NOT_APPLICABLE` | `ALREADY_SATISFIED` | `EXTENSION_REQUIRED` | `ASI-I05`, `ASI-I08`, `ASI-I09` | `AOS-AUTH-001` não executa reconciliação pós-despacho; `AOS-EFFECT-001` já separa `ACKNOWLEDGED`, `OUTCOME_PENDING`, `UNCONFIRMED`, `PARTIAL`, `COMPLETED` e `FAILED` sem retry cego; `AOS-RECOVERY-001` já define `R0–R8`, `C1–C11`, `F1–F7`, `query_context_digest` e `response_context_digest`, mas exige extensão para evidência multi-fonte e detecção de divergência adversarial de oráculo externo. Crates alvo: `arkhe-os-wormgraph`, `arkhe-os-core` (`ATK-M08`, `ATK-M12`). |
| `M10` | Trusted Update & Boot Authority | `EXTENSION_REQUIRED` | `EXTENSION_REQUIRED` | `CONFLICT` | `ASI-I04`, `ASI-I08`, `ASI-I09` | `AOS-AUTH-001` exige perfil de capacidade de atualização com quórum externo vinculado a `AOS-BOOT-001`; `AOS-EFFECT-001` exige encadeamento no ledger dos digests pré/pós-atualização; **conflito em `AOS-RECOVERY-001`:** a matriz `§13.2` prevê `BOOT_VALIDATING -> BOOT_BLOCKED` e `ROOT_VALIDATING -> RECOVERY`, mas não formaliza rollback criptograficamente verificado nem proteção anti-downgrade de versão de política/época de revogação. Crates alvo: `arkhe-os-core`, `arkhe-os-wormgraph` (`ATK-M11`, `ATK-M12`). |

---

## 5. Reconciliação Normativa — Travas de Avanço (`ASI-B01..ASI-B15`)

Todos os 15 bloqueios abaixo permanecem **explicitamente ABERTOS (`OPEN (BLOCKING)`)**. Nenhuma implementação de `M01–M10` pode iniciar antes do fechamento auditado de `ASI-B01..ASI-B15` e dos pré-requisitos de Gate G0 (`CP-B01..B12` e `AOS-CORE-B01..B12`).

| ID | Bloqueio de Avanço | `AOS-AUTH-001` | `AOS-EFFECT-001` | `AOS-RECOVERY-001` | Status | Condição Objetiva de Remoção |
| --- | --- | --- | --- | --- | --- | --- |
| `ASI-B01` | Pré-requisito de Gate G0 dos contratos centrais (`CP-B01..B12` e `AOS-CORE-B01..B12`) ainda aberto; vetores permanecem em `GENERATED_LOCAL_NOT_INDEPENDENTLY_VERIFIED`. | `EXTENSION_REQUIRED` | `EXTENSION_REQUIRED` | `EXTENSION_REQUIRED` | `OPEN (BLOCKING)` | Fechamento auditado de `CP-AC01..AC10` com 2 validadores CDDL independentes + 2 bibliotecas Ed25519 independentes. |
| `ASI-B02` | Ausência de tipagem normativa fechada do domínio cognitivo isolado (`M01`, `ASI-I01`) sem posse de chave emissora e sem acesso durante `R0–R8`. | `EXTENSION_REQUIRED` | `ALREADY_SATISFIED` | `EXTENSION_REQUIRED` | `OPEN (BLOCKING)` | Publicação de emenda CDDL/schema isolando identidade cognitiva de `issuer_principal_id` e bloqueando execução cognitiva em `RECOVERY`. |
| `ASI-B03` | Catálogo normativo fechado de `8: scope_validation_profile_id` e `9: scope_validation_profile_version` pendente para escopos ASI (`M02`, `M06`, `AOS-CORE-B03`). | `EXTENSION_REQUIRED` | `NOT_APPLICABLE` | `NOT_APPLICABLE` | `OPEN (BLOCKING)` | Registro imutável de perfis de validação de escopo (`fs`, `net`, `proc`, `effect`, `self-mod`) com vetores positivos e negativos. |
| `ASI-B04` | Semântica formal de não-amplificação por delegação sob colusão de múltiplos descendentes (`M02`, `ASI-I02`) ainda não formalizada em vetores adversariais. | `EXTENSION_REQUIRED` | `ALREADY_SATISFIED` | `NOT_APPLICABLE` | `OPEN (BLOCKING)` | Especificação e prova/vetores garantindo interseção estrita de `EffectiveAuthority` em grafos de delegação. |
| `ASI-B05` | Âncora persistente monotônica anti-rollback para `RevocationState (revocation_epoch, sequence)` e reconciliação pós-crash de `max_uses` (`M02`, `M08`, `AOS-CORE-B04`/`B05`). | `EXTENSION_REQUIRED` | `NOT_APPLICABLE` | `EXTENSION_REQUIRED` | `OPEN (BLOCKING)` | Formalização da âncora monotônica resistente a rollback e do algoritmo de reconciliação atômica de `max_uses` em `R0–R8`. |
| `ASI-B06` | Contabilidade hierárquica de recursos por linhagem ($B_{\text{descendentes}} \leq B_{\text{alocado à linhagem}}$) ausente dos contratos centrais (`M03`, `ASI-I03`). | `EXTENSION_REQUIRED` | `EXTENSION_REQUIRED` | `UNDEFINED` | `OPEN (BLOCKING)` | Definição do esquema de orçamento por linhagem em `AOS-AUTH-001`, ledger de consumo em `AOS-EFFECT-001` e reconciliação pós-crash em `AOS-RECOVERY-001`. |
| `ASI-B07` | Conflito de automodificação (`M04`, `ASI-I04`): `AOS-RECOVERY-001` não bloqueia retomada em `OPERATIONAL` sobre estado mutado sem revalidação de boot/root. | `EXTENSION_REQUIRED` | `EXTENSION_REQUIRED` | `CONFLICT` | `OPEN (BLOCKING)` | Resolução formal do conflito exigindo digest pré/pós-mutação, aprovação externa e rollback verificado ou `HALTED` em divergência. |
| `ASI-B08` | Ausência de `lineage_id` canônico, controle de cardinalidade de réplicas e protocolo de revogação/limpeza de réplicas órfãs (`M05`, `ASI-I02`, `ASI-I03`). | `EXTENSION_REQUIRED` | `EXTENSION_REQUIRED` | `UNDEFINED` | `OPEN (BLOCKING)` | Emenda de identidade de linhagem no `capability-payload`, registro de spawn no `effect-record` e procedimento determinístico de drenagem de órfãs. |
| `ASI-B09` | Falta de perfil fechado de Network Egress Authority e semântica de quarentena/drenagem de canais externos em `CONTAINMENT` (`M06`, `ASI-I05`). | `EXTENSION_REQUIRED` | `ALREADY_SATISFIED` | `EXTENSION_REQUIRED` | `OPEN (BLOCKING)` | Perfil normativo de egress com allowlist/pinning e fechamento obrigatório de canais de saída antes de sair de `CONTAINMENT`. |
| `ASI-B10` | Especificação pendente de separação de chaves do Independent Evaluation Plane e schema assinado de `ConformanceResult` (`M07`, `ASI-I06`). | `EXTENSION_REQUIRED` | `ALREADY_SATISFIED` | `NOT_APPLICABLE` | `OPEN (BLOCKING)` | Definição canônica de `ConformanceResult` em `AOS-CBOR-C14N-1` com chave de avaliador disjunta de `ATK-M02` e `ATK-M06`. |
| `ASI-B11` | Independência operacional e criptográfica do Containment Fabric e revogação global em massa fora da superfície cognitiva (`M08`, `ASI-I07`). | `EXTENSION_REQUIRED` | `ALREADY_SATISFIED` | `ALREADY_SATISFIED` | `OPEN (BLOCKING)` | Especificação do comando de revogação global monotônica sem dependência de cooperação do sujeito e verificação adversarial de contenção. |
| `ASI-B12` | Extensão pendente de `R0–R8`, `C1–C11` e `F1–F7` para detecção de divergência adversarial em oráculos externos (`M09`, `ASI-I08`, `ASI-I09`). | `NOT_APPLICABLE` | `ALREADY_SATISFIED` | `EXTENSION_REQUIRED` | `OPEN (BLOCKING)` | Regra fechada de resolução fail-closed para `CONFLICT_DIVERGENT` com preservação em `UNCONFIRMED` ou escalada para `CONTAINMENT`. |
| `ASI-B13` | Conflito em `M10` (`ASI-I04`): `AOS-RECOVERY-001` não formaliza rollback criptográfico de atualização confiável nem proteção anti-downgrade de política/época. | `EXTENSION_REQUIRED` | `EXTENSION_REQUIRED` | `CONFLICT` | `OPEN (BLOCKING)` | Resolução formal integrando `AOS-BOOT-001` e `AOS-RECOVERY-001` com verificação anti-downgrade e rollback autenticado. |
| `ASI-B14` | Matriz estruturada em JSON e mapeamento executável completo da suíte `ASI-T01..T15` e critérios `B-ASI-01..B-ASI-12` ainda não publicados (`TESTS_SPECIFIED_NOT_RUN`). | `EXTENSION_REQUIRED` | `EXTENSION_REQUIRED` | `EXTENSION_REQUIRED` | `OPEN (BLOCKING)` | Publicação do PR subsequente com matriz JSON validada por schema e harness isolado de `ASI-T01..T15`. |
| `ASI-B15` | Aprovação humana formal desta reconciliação (`ARKHE-OS-ASI-CONTRACT-RECONCILIATION-v0.1`) e manutenção contínua da disciplina epistêmica (`ASI-I10`). | `ALREADY_SATISFIED` | `ALREADY_SATISFIED` | `ALREADY_SATISFIED` | `OPEN (BLOCKING)` | Revisão humana concluída de `ASI-B01..B15`, mantida proibida qualquer declaração de `ASI_READY` ou `ASI_SAFE`. |

---

## 6. Trade-off Explícito e Guarda Executável

- **Trade-off deliberado deste rascunho (`v0.1`):** publicar primeiro o artefato normativo em Markdown (`docs/contracts/ARKHE-OS-ASI-CONTRACT-RECONCILIATION-v0.1.md`) para destravar imediatamente a revisão humana de `M01–M10` e `ASI-B01..ASI-B15`, adiando a matriz JSON estruturada para um PR posterior antes da automação de `ASI-T01..T15` (registrado em `ASI-B14`).
- **Guarda executável (fail-closed):** a presença deste documento, a cobertura integral de `M01–M10`, `ASI-B01..ASI-B15`, `ASI-I01..ASI-I10`, os 3 contratos centrais (`AOS-AUTH-001`, `AOS-EFFECT-001`, `AOS-RECOVERY-001`), a taxonomia fechada de 5 classificações e a rejeição de alegações proibidas de `ASI_SAFE` ou `ASI_READY` são verificadas pelo teste `crates/arkhe-os-core/tests/aos_terminology_and_epistemic_guard_test.rs::enforces_asi_reconciliation_presence_and_no_asi_safe_claims`.
