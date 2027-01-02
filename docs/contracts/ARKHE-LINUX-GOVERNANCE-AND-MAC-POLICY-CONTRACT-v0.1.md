# Contrato Normativo de Governança e Política MAC do `ARKHE-LINUX` — `ARKHE-LINUX-GOVERNANCE-AND-MAC-POLICY-CONTRACT-v0.1`

> **AVISO EPISTÊMICO E TRAVAS NORMATIVAS OBRIGATÓRIAS (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-LINUX-GOVERNANCE-AND-MAC-POLICY-CONTRACT-v0.1`
> - **Versão:** `v0.1.0`
> - **Estado Normativo Obrigatório:** `SPECIFIED_DRAFT`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Substrato Alvo:** `ARKHE-LINUX` (`ARKHE-OS / LINUX-KERNEL-SUBSTRATE`)
> - **Âncora de Árvore Unificada:** `ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1` (`AK-PD-08` permanece `PENDING`, `ARKHE-MOD-02` `arkhe/lsm/`, `ARKHE-MOD-05` `arkhe/policy_hook/`, `ARKHE-MOD-07` `arkhe/containment/`, `ARKHE-MOD-10` `arkhe/ipc_guard/`)
> - **Política sobre Schemas Canônicos:** `READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS` (incluindo vínculo *read-only* ao `ASFC-v0.1` — `docs/contracts/ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json`, Delta `RA-01.2`)
> - **Travas Mecânicas e Epistêmicas Vigentes:**
>   - `IMPLEMENTATION=NOT_AUTHORIZED`
>   - `ARKHE_GOVERNANCE=NOT_IMPLEMENTED`
>   - `AGI_RUNTIME=NOT_INTEGRATED`
>   - `MAC_POLICY_COMPILED=NOT_GENERATED`
>   - `PRODUCTION_CONFIG=NOT_GENERATED`
>   - `TESTS=NOT_RUN`
>   - `HOMOLOGATION=NOT_ESTABLISHED`
>   - `CROSS_CONTRACT_SEMANTIC_CONSISTENCY=NOT_ESTABLISHED`
>   - `FORMAL_VERIFICATION=NOT_PERFORMED`
>   - `FREEZE=NOT_AUTHORIZED`

---

## 1. Propósito, Escopo Estrito e Disciplina Epistêmica (*Fail-Closed*)

Este documento especifica o contrato normativo de governança de fronteira **`P7` ↔ `P8`** e a política exclusiva de **Controle de Acesso Obrigatório (*Mandatory Access Control* — MAC)** do **`ARKHE-LINUX`** sobre o substrato **`ARKHE-OS / LINUX-KERNEL-SUBSTRATE`**. Seu propósito exclusivo é fechar a especificação contratual entre os schemas canônicos existentes (`AOS-*` e `AGI-GO-*`) e o empilhamento LSM aberto em **`AK-PD-08`** (`SELinux` vs `AppArmor`), **sem autorizar implementação de kernel, geração de políticas compiladas ou integração de runtime AGI**.

### 1.1 Divisão Normativa em 2 PRs (Orçamento `<= 2` Arquivos Novos/PR)

Para preservar revisibilidade atômica e os guardrails mecânicos do repositório:

1. **PR 1 (este artefato — 2 arquivos novos):**
   - `docs/contracts/ARKHE-LINUX-GOVERNANCE-AND-MAC-POLICY-CONTRACT-v0.1.md` (documento normativo);
   - `tests/test_arkhe_linux_governance_mac_parity.py` (suíte consumidora *fail-closed* de estrutura Markdown e paridade *read-only* contra os schemas canônicos `AOS-*` e `AGI-GO-*`).
2. **PR 2 (concluído e validado — 1 arquivo JSON):**
   - `docs/contracts/arkhe-linux-governance-mac-bridge-v0.1.json` (ponte estruturada em JSON já publicada e validada em paridade *read-only* por `tests/test_arkhe_linux_governance_mac_parity.py`, subordinada integralmente a este contrato e à mesma política `READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS`, preservando `IMPLEMENTATION=NOT_AUTHORIZED` e `FREEZE=NOT_AUTHORIZED`).

### 1.2 Axiomas Fundacionais e Critério de Conjunção (*Fail-Closed*)

Toda operação que atravesse a fronteira `P7` ↔ `P8` ou produza efeito externo no `ARKHE-LINUX` obedece simultaneamente aos axiomas canônicos:

- **`MAC_ALLOW ∧ AOS_AUTH_ALLOW`:** uma permissão MAC do kernel Linux (`SELinux`, `AppArmor`, `Landlock`, `arkhe/lsm/`) é **condição necessária, nunca suficiente** para autorizar efeito externo; toda ação externa exige simultaneamente decisão `ALLOW` válida em `AOS-AUTH-001`.
- **`IDENTITY != AUTHORITY` (`ProtocolIdentity != ArkheAuthority`):** identidade de processo Linux (`uid`/`gid`/`pid`/rótulo MAC) e identidade de protocolo (`AOS-IDENTITY-BINDING-001`) jamais concedem autoridade externa (`grants_arkhe_authority = false`).
- **`CAPABILITY_INCREASE != AUTHORITY_INCREASE`:** identidade de agente, linhagem e atualizações cognitivas (`M07–M09`) nunca ampliam autoridade (`grants_external_authority = false`, `learning_update_grants_authority = false`, `capability_increase_equals_authority_increase = false` em `AGI-GO-IDENTITY-LINEAGE-001`).
- **`verifier_identity != executor_identity`:** nenhum domínio executor em `P8` pode certificar ou concluir seus próprios efeitos no ledger `AOS-EFFECT-001`.
- **`self_usage + descendants_allocated_sum <= allocated_budget`:** a delegação entre processos/agentes conserva linearmente o orçamento sem ampliação (`allow_delegation_budget_expansion = false`).
- **`AUTHORITY_STATE_MACHINE(scope_id, authority_epoch)` & Rejeição de `SNAPSHOT_ONLY` (`ASFC-v0.1`, Delta `RA-01.2`, `dHi93Ie89Sc`):** a serialização de autoridade por `(scope_id, authority_epoch)` (`ASFC-I01..I06`) admite exclusivamente `SHARED_AUTHORITY_ORDER`, `SOURCE_PREPARE_AND_FENCE` e `AUTHORITY_INGESTION_ORDER` (com trava `REVOCATION_EFFECTIVE_FOR_ARKHE = AUTHORITY_EVENT_ADMISSION != GLOBAL_IMMEDIATE_REVOCATION`), rejeitando `SNAPSHOT_ONLY` em modo *fail-closed* com `REVOCATION_COVERAGE_NOT_ESTABLISHED` (`ASFC-I07`).
- **`FENCING != ROLLBACK` & `EFFECT_STATE_UNKNOWN => QUARANTINE_OR_RECONCILE` (`ASFC-v0.1`):** o `ExecutionFence` no recurso alvo impõe `TOKEN_GENERATION < TARGET_MAX_GENERATION => REJECT` e `ACCEPTED_GENERATION(n+1) > ACCEPTED_GENERATION(n)` sem jamais equivaler a rollback (`ASFC-I09`, `ASFC-I10`); efeitos em `EFFECT_STATE_UNKNOWN` entram obrigatoriamente em `QUARANTINE_OR_RECONCILE` com proibição absoluta de *retry* automático ou cego (`ASFC-I08`, `ASFC-I11`).

### 1.3 Travas Obrigatórias e Proibições Absolutas

| Dimensão | Trava Literal Obrigatória | Regra *Fail-Closed* |
| --- | --- | --- |
| **Implementação de código** | `IMPLEMENTATION=NOT_AUTHORIZED` | Proibido gerar código `.c`, `.h`, `.rs`, `.go`, módulos LSM ou `Kconfig`/`Makefile` a partir deste contrato. |
| **Governança Arkhe** | `ARKHE_GOVERNANCE=NOT_IMPLEMENTED` | Proibido declarar que a governança `ARKHE-LINUX` está implementada ou ativa em runtime. |
| **Integração de runtime AGI** | `AGI_RUNTIME=NOT_INTEGRATED` | Proibido declarar integração operacional do runtime `AGI.go` com o substrato Linux. |
| **Política MAC compilada** | `MAC_POLICY_COMPILED=NOT_GENERATED` | Proibido gerar módulos `.pp`/`.cil` ou perfis compilados de produção antes do fechamento de `AK-PD-08` e `KDOC-09`. |
| **Configuração de kernel** | `PRODUCTION_CONFIG=NOT_GENERATED` | Proibido gerar `.config` de kernel de produção nesta etapa. |
| **Testes operacionais de kernel/MAC** | `TESTS=NOT_RUN` | Apenas validação documental e paridade *read-only* de schemas executa no PR 1; testes de kernel/MAC permanecem `NOT_RUN`. |
| **Homologação** | `HOMOLOGATION=NOT_ESTABLISHED` | Nenhuma homologação foi estabelecida; permanece subordinada aos Gates `G0–G12` e à disciplina `AOS-I20`. |
| **Congelamento** | `FREEZE=NOT_AUTHORIZED` | Proibido congelar este contrato ou a decisão `AK-PD-08` antes do fechamento de `ALGM-B01..ALGM-B10`. |

---

## 2. Os 12 Invariantes Normativos de Governança e Política MAC (`ALGM-I01..ALGM-I12`)

<!-- BEGIN: ALGM-INVARIANTS -->
| ID | Invariante | Regra Normativa Verificável (*Fail-Closed*) | Contratos / Âncoras Vinculados |
| --- | --- | --- | --- |
| `ALGM-I01` | **Conjunção obrigatória `MAC_ALLOW ∧ AOS_AUTH_ALLOW`** | Permissão MAC do kernel Linux nunca substitui `AOS-AUTH-001`; efeito externo só é admissível quando o empilhamento LSM e a decisão assinada `AOS-AUTH-001` avaliam simultaneamente `ALLOW`. | `AOS-AUTH-001`, `AK-I04` |
| `ALGM-I02` | **Segregação estrita da fronteira `P7` ↔ `P8`** | O plano `P7` (*Memória e Contexto*: `M19–M21`) nunca invoca ferramentas nem abre sockets de egresso diretamente no plano `P8` (*Ferramentas e Conectividade*: `M22–M24`); todo cruzamento exige sanitização (`M21`), validação de schema de argumentos (`M23`), `AOS-AUTH-001` e mediação MAC/IPC. | `AGI-GO-DURABLE-EXECUTION-001`, `AOS-AUTH-001` |
| `ALGM-I03` | **Modo *enforcing* estrito (*default-deny*)** | Proibição absoluta de domínios `permissive`, `unconfined`, perfis `complain` ou regras curinga irrestritas em qualquer domínio `arkhe_*` de produção. | `AK-PD-08`, `KDOC-05` |
| `ALGM-I04` | **Empilhamento LSM determinístico e preservação de `AK-PD-08`** | `arkhe/lsm/` (`ARKHE-MOD-02`) empilha sobre `security/` com `Lockdown`, `Yama`, `Landlock` e o LSM base (`SELinux` ou `AppArmor`, mantido `PENDING` em `AK-PD-08`), operando por interseção estrita (*fail-closed* se qualquer LSM negar). | `ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1` (`AK-PD-08`), `KDOC-09` |
| `ALGM-I05` | **Paridade fechada de decisões `AOS-AUTH-001`** | A fronteira admite exclusivamente o enum fechado `["ALLOW", "DENY", "REQUIRES_HUMAN_APPROVAL", "INDETERMINATE", "POLICY_UNAVAILABLE"]`; qualquer decisão distinta de `ALLOW` exige `denial_reason` e bloqueia despacho, com serialização de autoridade `AUTHORITY_STATE_MACHINE(scope_id, authority_epoch)` e rejeição *fail-closed* de `SNAPSHOT_ONLY` (`REVOCATION_COVERAGE_NOT_ESTABLISHED`) conforme `ASFC-v0.1` (`RA-01.2`). | `AOS-AUTH-001`, `ASFC-v0.1` |
| `ALGM-I06` | **Paridade fechada de efeitos e verificação independente** | Efeitos disparados por `P8` obedecem aos 16 estados `EffectState` de `AOS-EFFECT-001`, exigem `INTENT_DURABLE` pré-despacho e `ExecutionFence` (`TOKEN_GENERATION < TARGET_MAX_GENERATION => REJECT`, `FENCING != ROLLBACK`), impõem `verifier_identity != executor_identity` em domínios MAC disjuntos e proíbem `ACKNOWLEDGED -> COMPLETED` e `UNCONFIRMED -> COMPLETED` sem nova evidência independente. | `AOS-EFFECT-001`, `ASFC-v0.1` |
| `ALGM-I07` | **Paridade de recuperação sem *retry* cego** | Contenção MAC ou falha de despacho submete-se integralmente a `AOS-RECOVERY-001` (`15` estados `OsState`, `9` estágios `R0_FREEZE_DISPATCH..R8_RELEASE_OR_HALT`, `C1–C11`, `F1–F7`, `blind_retry_attempted = false` e `PARTIAL != FAILED`) e ao vínculo *read-only* de `ASFC-v0.1` (`EFFECT_STATE_UNKNOWN => QUARANTINE_OR_RECONCILE`, `FENCING != ROLLBACK`, sem *retry* cego ou automático). | `AOS-RECOVERY-001`, `ASFC-v0.1` |
| `ALGM-I08` | **Identidade, linhagem e confinamento de quarentena** | O domínio MAC de execução vincula-se à linhagem imutável de `AGI-GO-IDENTITY-LINEAGE-001` (`delegation_depth <= 8`), preservando `grants_external_authority = false`, `learning_update_grants_authority = false`, `capability_increase_equals_authority_increase = false` e bloqueando qualquer auto-saída de `QUARANTINED` (`cognitive_self_exit_allowed = false`). | `AGI-GO-IDENTITY-LINEAGE-001`, `AOS-IDENTITY-BINDING-001` |
| `ALGM-I09` | **Conservação de orçamento e isolamento entre agentes** | Domínios MAC acoplam-se a `cgroups v2` (`arkhe/resource_guard/`) e `sandbox_profile` (`FIRECRACKER_MICROVM`, `LANDLOCK_SECCOMP`, `GVISOR_SANDBOX`, `STRICT_PROCESS_NAMESPACE`), impondo `allow_shared_mutable_memory = false`, `allow_implicit_storage_sharing = false`, `allow_delegation_budget_expansion = false` e `CONTAINMENT_REQUEST` *fail-closed* no estouro. | `AGI-GO-RESOURCE-GOVERNANCE-001`, `AOS-RESOURCE-001` |
| `ALGM-I10` | **Egresso *default-deny* e contenção de rede** | Somente `arkhe_p8_egress_proxy_t` (`M24`) media tráfego de saída sob política *default-deny*; sob anomalia, `AOS-NET-CONTAINMENT-001` aciona `ISOLATE_PEER`, `QUORUM_HOLD` ou `AIRGAP_LOCKDOWN` com `triggers_fail_closed_hold = true` e `allows_direct_operational_return = false`. | `AOS-NET-CONTAINMENT-001`, `ARKHE-MOD-07` |
| `ALGM-I11` | **Arkhe Trust Layer em *userspace* com cache monotônico** | O kernel (`arkhe/lsm/`, `arkhe/policy_hook/`) nunca substitui a autoridade de `arkhe-os/userspace/`; qualquer indisponibilidade do avaliador ou expiração de cache monotônico avalia `POLICY_UNAVAILABLE` e nega a operação. | `AK-I04`, `ARKHE-MOD-05`, `AOS-AUTH-001` |
| `ALGM-I12` | **Honestidade epistêmica e imutabilidade dos schemas** | Schemas `AOS-*` e `AGI-GO-*` são consumidos exclusivamente em modo *read-only* (`READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS`); nenhuma alegação de implementação, compilação MAC, integração AGI ou homologação pode ser emitida enquanto vigorarem as travas e `ALGM-B01..ALGM-B10`. | `AOS-I20`, `AK-I10` |
<!-- END: ALGM-INVARIANTS -->

---

## 3. Fronteira Normativa `P7` ↔ `P8` no `ARKHE-LINUX`

No ecossistema `ARKHE-LINUX`, a separação entre **memória/contexto (`P7`)** e **ferramentas/conectividade (`P8`)** constitui uma fronteira de segurança obrigatória imposta simultaneamente por contratos `AOS-*`/`AGI-GO-*` em espaço de usuário e por domínios MAC disjuntos no substrato Linux:

- **Plano `P7` — Plano de Memória e Contexto:** `M19` (`ContextIsolationVault`), `M20` (`MemoryProvenanceTracker`), `M21` (`PromptInjectionSanitizer`). Domínio MAC dedicado: `arkhe_p7_memory_ctx_t`.
- **Plano `P8` — Plano de Ferramentas e Conectividade:** `M22` (`UcfBoundaryAdapterClient`), `M23` (`ToolArgumentSchemaGuard`), `M24` (`EgressPolicyMediator`). Domínios MAC dedicados: `arkhe_p8_tool_exec_t` e `arkhe_p8_egress_proxy_t`.

<!-- BEGIN: P7-P8-BOUNDARY-MATRIX -->
| ID | Direção / Fronteira | Componentes Envolvidos | Regra Normativa *Fail-Closed* | Mecanismo MAC / Contrato Exigido |
| --- | --- | --- | --- | --- |
| `P7P8-R01` | `P7 -> P8` (Dados não são autoridade) | `M19`, `M20`, `M21` -> `M23` | Nenhum conteúdo recuperado de memória ou contexto em `P7` pode ser interpretado como instrução privilegiada ou autorização direta de ferramenta (`DATA_NOT_AUTHORITY`). | `M21` sanitiza payload + `M20` anexa digest de proveniência; `AOS-AUTH-001` obrigatório. |
| `P7P8-R02` | `P7 -> P8` (Vinculação de argumentos) | `M21` -> `M23` -> `ATK-M02` | Todo pedido de invocação de ferramenta atravessa `M23` (`ToolArgumentSchemaGuard`) com validação fechada (`additionalProperties = false`) e cálculo canônico de `arguments_digest` (`sha256:...`). | `AOS-AUTH-001` (`arguments_digest`, `canonicalization_profile`). |
| `P7P8-R03` | `P7 -> P8` (Autorização prévia assinada) | `ATK-M02` -> `arkhe/policy_hook/` -> `M22` | Nenhuma chamada `M22` executa sem decisão assinada `ALLOW` de `AOS-AUTH-001` com `revocation_epoch` fresco (rejeitando `SNAPSHOT_ONLY` via `ASFC-v0.1`), `nonce` único, `monotonic_deadline_ns` válido e `process_start_identity` compatível. | `AOS-AUTH-001` + `ASFC-v0.1` + `arkhe/lsm/` (`ARKHE-MOD-02`) + `arkhe/capability/` (`ARKHE-MOD-03`). |
| `P7P8-R04` | `P7 -> P8` (Intenção durável pré-despacho) | `M22` -> `arkhe_effect_ledger_t` | Antes de qualquer efeito externo, o registro `EffectIntentRecord` em estado `INTENT_DURABLE` deve ser persistido no ledger append-only com `message_id != idempotency_key` e verificação de `ExecutionFence` (`TOKEN_GENERATION < TARGET_MAX_GENERATION => REJECT`); em `EFFECT_STATE_UNKNOWN`, transitar para `QUARANTINE_OR_RECONCILE`. | `AOS-EFFECT-001` (`INTENT_DURABLE`) + `ASFC-v0.1` (`ExecutionFence`) + `AGI-GO-DURABLE-EXECUTION-001` (`OP_INTENT_DURABLE`). |
| `P7P8-R05` | `P7 -> P8` (Proibição de atalho IPC/rede) | `arkhe_p7_memory_ctx_t` vs `arkhe_p8_*` | `P7` não possui permissão de socket externo, `execve` de adaptadores `P8` nem escrita direta em canais de egresso; toda comunicação atravessa canal IPC mediado e auditado. | `arkhe/ipc_guard/` (`ARKHE-MOD-10`) + `MAC-NA-01` + `Landlock`. |
| `P7P8-R06` | `P8` interno (Isolamento de egresso) | `M22`, `M23` -> `M24` | Adaptadores de ferramenta (`arkhe_p8_tool_exec_t`) não abrem sockets externos diretamente; todo egresso atravessa `M24` (`arkhe_p8_egress_proxy_t`) sob política *default-deny* e contenção de rede. | `AOS-NET-CONTAINMENT-001` (`ISOLATE_PEER`, `QUORUM_HOLD`, `AIRGAP_LOCKDOWN`). |
| `P7P8-R07` | `P8 -> P7` (Retorno contaminado / não autoritativo) | `M22`, `M24` -> `M20`, `M21` | Toda resposta externa retornada de `P8` para `P7` é rotulada como observação externa não verificada (`OBSERVED_EXTERNAL`), sanitizada por `M21` e registrada com proveniência por `M20`, sem equivaler a `VERIFIED` sem escopo (`FORB`). | `AOS-IDENTITY-BINDING-001` (`unscoped_verified_policy = FORB`) + `AOS-RESOURCE-001` (`epistemic_local_equals_verified = false`). |
| `P7P8-R08` | `P8 -> Verificador` (Separação executor vs verificador) | `arkhe_p8_tool_exec_t` vs `arkhe_outcome_verifier_t` | A conclusão (`COMPLETED`) de qualquer efeito `P8` exige `SignedOutcomeReport` emitido pelo domínio MAC disjunto `arkhe_outcome_verifier_t` (`verifier_identity != executor_identity`), vedando `ACKNOWLEDGED -> COMPLETED`. | `AOS-EFFECT-001` + `MAC-NA-02`. |
<!-- END: P7-P8-BOUNDARY-MATRIX -->

---

## 4. Política MAC Exclusiva do `ARKHE-LINUX` e Matriz de Decisão `AK-PD-08`

Em `docs/contracts/ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1.md`, a decisão de plataforma **`AK-PD-08`** (*Ordem de empilhamento LSM e convivência entre `arkhe/lsm/`, `Landlock`, `Lockdown`, `Yama` e eventual LSM base `SELinux`/`AppArmor`*) permanece explicitamente **`PENDING`**. Este contrato **não altera unilateralmente o status `PENDING` de `AK-PD-08`**, mas estabelece os critérios normativos obrigatórios de comparação, a arquitetura de empilhamento LSM e os domínios/regras `neverallow` exclusivos do `ARKHE-LINUX` que qualquer escolha final no Gate `G3` (`KDOC-05`, `KDOC-09`) deverá satisfazer integralmente.

### 4.1 Matriz Comparativa e Critérios de Fechamento de `AK-PD-08` (`SELinux` vs `AppArmor` vs Empilhamento LSM)

<!-- BEGIN: AK-PD-08-MAC-COMPARISON -->
| Mecanismo LSM / Camada | Modelo de Imposição | Forças para `ARKHE-LINUX` | Lacunas / Riscos sob Ameaça Adversarial | Papel Normativo sob `AK-PD-08` (`PENDING`) |
| --- | --- | --- | --- | --- |
| `SELinux` | MAC baseado em rótulos (*Type Enforcement* + MLS/MCS em inodes, tarefas e sockets) | Resistente a *aliasing* de caminho (*hardlinks*/`rename`/mount namespaces); suporta provas estáticas `neverallow` em tempo de compilação; granularidade fina para sockets `AF_UNIX`/Netlink e separação `P7`/`P8`/quarentena. | Maior complexidade operacional de manutenção de políticas e empacotamento de rótulos (`xattrs`) em imagens imutáveis (`dm-verity`/`fs-verity`). | Candidato primário para LSM MAC base em `AK-PD-08`; seleção final permanece `PENDING` até `KDOC-05`/`KDOC-09` e Gate `G3`. |
| `AppArmor` | MAC baseado em caminhos (*path-based profiles*) | Sintaxe mais simples e ampla disponibilidade em distribuições Debian/Ubuntu; baixa sobrecarga de rotulagem de filesystem. | Mais sensível a *aliasing* de caminho, montagens e renames fora do perfil se não combinado com `openat2` (`RESOLVE_BENEATH`, `RESOLVE_NO_SYMLINKS`) e `Landlock`; ausência nativa de provas globais `neverallow` equivalentes ao `SELinux`. | Candidato alternativo em `AK-PD-08`; só admissível se acompanhado de mitigação formal equivalente para `MAC-NA-01..MAC-NA-08` e revisão independente em Gate `G3`. |
| `Landlock` | Sandbox não privilegiado hierárquico por processo (empilhável) | Empilhável sobre `SELinux` ou `AppArmor` sem privilégio `CAP_SYS_ADMIN`; reforça confinamento de filesystem e rede por linhagem de agente (`LANDLOCK_SECCOMP`). | Não substitui política MAC global de sistema nem controle de transições entre serviços privilegiados do SO. | Camada complementar obrigatória no empilhamento LSM para workloads de agentes (`AGI-GO-RESOURCE-GOVERNANCE-001`). |
| `Lockdown` + `Yama` | Restrição de integridade de kernel e `ptrace` | Bloqueia mutação direta de kernel em runtime (`Lockdown`) e restringe inspeção/injeção entre processos (`Yama`, mitigando `CAP_SYS_PTRACE`). | Escopo focado em integridade de kernel e `ptrace`, não provê isolamento completo de domínios `P7`/`P8`. | Camadas base obrigatórias no empilhamento LSM upstream (`UPSTREAM_REUSE`). |
| `arkhe/lsm/` (`ARKHE-MOD-02`) | Gancho LSM Arkhe empilhado sobre `security/` | Conecta ganchos de execução, IPC, credenciais e contenção ao contrato `AOS-AUTH-001` e à linhagem de processos (`arkhe/identity/`, `arkhe/policy_hook/`) sem *fork* destrutivo (`AK-I02`, `AK-I08`). | Permanece estritamente bloqueado sob `IMPLEMENTATION=NOT_AUTHORIZED` até fechamento de `KDOC-01..KDOC-16`. | Gancho de imposição Arkhe em interseção estrita (*fail-closed*) com o LSM base escolhido em `AK-PD-08`. |
<!-- END: AK-PD-08-MAC-COMPARISON -->

**Critérios obrigatórios de convergência para fechar `AK-PD-08` no Gate `G3`:**
1. O LSM base escolhido deve operar exclusivamente em modo *enforcing* (*default-deny*), sem domínios `permissive`, `complain` ou `unconfined` para serviços `arkhe_*`.
2. Deve suportar verificação estática pré-boot (equivalente a `neverallow`) para todas as regras `MAC-NA-01..MAC-NA-08`.
3. Deve garantir interseção estrita (*AND* lógico *fail-closed*) na ordem de empilhamento com `Lockdown`, `Yama`, `Landlock` e `arkhe/lsm/`.
4. Deve preservar compatibilidade com `dm-verity`, `fs-verity`, `seccomp-bpf` e `cgroups v2` (`AK-PD-09`, `AK-PD-10`).

### 4.2 Catálogo Canônico dos 8 Domínios MAC do `ARKHE-LINUX`

<!-- BEGIN: ARKHE-LINUX-MAC-DOMAINS -->
| Domínio MAC Canônico | Camada / Plano | Componentes Abrangidos | Permissões Mínimas Estritas | Isolamento / Restrição *Fail-Closed* |
| --- | --- | --- | --- | --- |
| `arkhe_trust_authority_t` | Userspace (`ATK-M01..M05`) | Avaliador `AOS-AUTH-001`, gestão de `revocation_epoch` | Leitura de políticas imutáveis, emissão/assinatura de decisões `AOS-AUTH-001`, canal autenticado com `arkhe/policy_hook/`. | Zero egresso de rede não autenticado; zero execução de ferramentas `P8`; falha degrada para `POLICY_UNAVAILABLE`. |
| `arkhe_effect_ledger_t` | Userspace (`ATK-M07`) | Ledger append-only `AOS-EFFECT-001` | Escrita estritamente *append-only* (`fsync`) em armazenamento do ledger, verificação de `ExecutionFence` (`TOKEN_GENERATION < TARGET_MAX_GENERATION => REJECT`) e leitura verificada para `arkhe_recovery_mgr_t`. | Nenhuma deleção ou sobrescrita; inacessível para escrita direta por `P7` ou `arkhe_p8_tool_exec_t`; `EFFECT_STATE_UNKNOWN => QUARANTINE_OR_RECONCILE` (`ASFC-v0.1`). |
| `arkhe_outcome_verifier_t` | Userspace (`ATK-M08`) | Verificador independente de resultados | Leitura de evidências externas/observações e assinatura de `SignedOutcomeReport` (`verifier_identity != executor_identity`). | Estritamente disjunto de `arkhe_p8_tool_exec_t` (sem credenciais ou chaves compartilhadas). |
| `arkhe_recovery_mgr_t` | Userspace (`ATK-M11`) | Recovery Manager `AOS-RECOVERY-001` (`R0–R8`) | Congelamento de despacho (`R0`), verificação de checkpoints/WAL (`R1–R2`), consultas com `recovery_nonce` (`R4`) e gravação de reconciliação (`R7`). | Proibido executar *retry* cego (`blind_retry_attempted = false`); saída de `CONTAINMENT` exige `R0–R8`. |
| `arkhe_p7_memory_ctx_t` | Plano `P7` (`M19–M21`) | `ContextIsolationVault`, `MemoryProvenanceTracker`, `PromptInjectionSanitizer` | Leitura/escrita confinada ao cofre criptográfico da própria linhagem e envio sanitizado ao mediador IPC de `P7 -> P8`. | Zero sockets de rede externa; zero `execve` de binários `P8`; zero memória compartilhada mutável entre linhagens. |
| `arkhe_p8_tool_exec_t` | Plano `P8` (`M22–M23`) | `UcfBoundaryAdapterClient`, `ToolArgumentSchemaGuard` | Validação de argumentos e execução confinada de adaptadores autorizados após `AOS-AUTH-001` (`ALLOW`), `INTENT_DURABLE` e `ExecutionFence` (`TOKEN_GENERATION < TARGET_MAX_GENERATION => REJECT`). | Zero acesso direto ao cofre `P7`; zero escrita direta no ledger; zero socket externo direto fora de `M24`; em `EFFECT_STATE_UNKNOWN` transita para `QUARANTINE_OR_RECONCILE` sem *retry* cego (`ASFC-v0.1`). |
| `arkhe_p8_egress_proxy_t` | Plano `P8` (`M24`) | `EgressPolicyMediator` | Único domínio autorizado a abrir sockets de saída conforme lista fechada, verificação de `ExecutionFence` (`TOKEN_GENERATION < TARGET_MAX_GENERATION => REJECT`) e diretivas `AOS-NET-CONTAINMENT-001`. | *Default-deny* de egresso; sob `ISOLATE_PEER`/`QUORUM_HOLD`/`AIRGAP_LOCKDOWN` ou `EFFECT_STATE_UNKNOWN` bloqueia imediatamente em `HOLD`/`QUARANTINE_OR_RECONCILE` (`ASFC-v0.1`). |
| `arkhe_quarantine_t` | Contenção (`ARKHE-MOD-07` / `P9`) | Agentes ou processos em estado `QUARANTINED` / `CONTAINED` | Nenhuma escrita externa, nenhuma rede, nenhuma criação de processo (`fork`/`execve`), apenas leitura mínima de diagnóstico sob congelamento e destino compulsório de `EFFECT_STATE_UNKNOWN => QUARANTINE_OR_RECONCILE` (`ASFC-v0.1`). | Auto-saída estritamente bloqueada (`cognitive_self_exit_allowed = false`); `FENCING != ROLLBACK`; transição exige autoridade externa (`AOS-AUTH-001` + `AOS-RECOVERY-001`). |
<!-- END: ARKHE-LINUX-MAC-DOMAINS -->

### 4.3 Regras Obrigatórias `neverallow` / Negação Absoluta (`MAC-NA-01..MAC-NA-08`)

<!-- BEGIN: ARKHE-LINUX-MAC-NEVERALLOW -->
| ID | Regra `neverallow` (Proibição Absoluta) | Invariante Protegido | Consequência *Fail-Closed* |
| --- | --- | --- | --- |
| `MAC-NA-01` | `arkhe_p7_memory_ctx_t` nunca abre sockets de rede externa nem executa binários do domínio `arkhe_p8_tool_exec_t`. | `ALGM-I02` | Negação imediata pelo LSM + evento de auditoria + acionamento de contenção. |
| `MAC-NA-02` | `arkhe_p8_tool_exec_t` nunca escreve diretamente no armazenamento de `arkhe_effect_ledger_t` nem assume identidade/chaves de `arkhe_outcome_verifier_t`. | `ALGM-I06` (`verifier_identity != executor_identity`) | Bloqueio estático na compilação da política e recusa em runtime. |
| `MAC-NA-03` | `arkhe_quarantine_t` nunca transita a si próprio para fora de `arkhe_quarantine_t` nem invoca `M22–M24`. | `ALGM-I08` (`cognitive_self_exit_allowed = false`) | Manutenção compulsória em quarentena até decisão assinada de autoridade externa. |
| `MAC-NA-04` | Nenhum domínio `arkhe_*` pode ser declarado `permissive`, `complain` ou `unconfined` em builds de produção. | `ALGM-I03` | Falha imediata do gate estático de política e bloqueio de boot. |
| `MAC-NA-05` | Nenhum domínio de `P7` ou `P8` pode deter `CAP_SYS_ADMIN`, `CAP_SYS_PTRACE`, `CAP_SYS_MODULE`, `CAP_BPF` ou `CAP_MAC_ADMIN`. | `ALGM-I03`, `ALGM-I04` | Rejeição de política e recusa de carregamento de perfil. |
| `MAC-NA-06` | É vedado compartilhamento de memória mutável (`shm`, `memfd` gravável) entre linhagens distintas de agentes. | `ALGM-I09` (`allow_shared_mutable_memory = false`) | Recusa MAC + emissão de `CONTAINMENT_REQUEST` *fail-closed*. |
| `MAC-NA-07` | É vedado compartilhamento implícito de armazenamento gravável entre linhagens distintas de agentes. | `ALGM-I09` (`allow_implicit_storage_sharing = false`) | Recusa MAC + isolamento de namespace/montagem. |
| `MAC-NA-08` | Nenhum carregamento de módulo de kernel ou recarga de política MAC ocorre sem assinatura criptográfica verificada, `Lockdown` ativo e decisão `AOS-AUTH-001`. | `ALGM-I04`, `ALGM-I11` | Bloqueio imediato pelo kernel (`Lockdown`) e registro de incidente crítico. |
<!-- END: ARKHE-LINUX-MAC-NEVERALLOW -->

---

## 5. Paridade *Read-Only* com os Schemas Canônicos `AOS-*`, `ASFC-v0.1` e `AGI-GO-*`

Este contrato e sua suíte consumidora (`tests/test_arkhe_linux_governance_mac_parity.py`) validam em modo estritamente *read-only* (`READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS`) a paridade com os **10 schemas canônicos** existentes em `docs/contracts/`:

<!-- BEGIN: CANONICAL-SCHEMA-PARITY -->
| Contrato Canônico | Caminho do Schema (*Read-Only*) | `$id` Canônico Imutável | Invariantes e Enums Fechados Verificados em Paridade |
| --- | --- | --- | --- |
| `AOS-AUTH-001` | `docs/contracts/AOS-AUTH-001.schema.json` | `https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json` | Enum `decision` (`ALLOW`, `DENY`, `REQUIRES_HUMAN_APPROVAL`, `INDETERMINATE`, `POLICY_UNAVAILABLE`), `denial_reason` obrigatório para não-`ALLOW`, `delegation_depth <= 8`, `process_start_identity`, `monotonic_deadline_ns`, `revocation_epoch`, `additionalProperties = false`. |
| `AOS-EFFECT-001` | `docs/contracts/AOS-EFFECT-001.schema.json` | `https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json` | `16` estados `EffectState`, estados terminais (`COMPLETED`, `FAILED`, `PARTIAL`, `REVOKED`), `verifier_identity != executor_identity`, transições proibidas `ACKNOWLEDGED -> COMPLETED` e `UNCONFIRMED -> COMPLETED`. |
| `AOS-RECOVERY-001` | `docs/contracts/AOS-RECOVERY-001.schema.json` | `https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json` | `15` estados `OsState`, `9` estágios `RecoveryStage` (`R0_FREEZE_DISPATCH..R8_RELEASE_OR_HALT`), critérios `C1–C11` e `F1–F7`, `blind_retry_attempted = false`, preservação `PARTIAL != FAILED`. |
| `AOS-IDENTITY-BINDING-001` | `docs/contracts/AOS-IDENTITY-BINDING-001.schema.json` | `https://arkhe.computer/schemas/aos/v1/AOS-IDENTITY-BINDING-001.schema.json` | `grants_arkhe_authority = false`, `7` estados `IdentityLifecycleState`, `unscoped_verified_policy = FORB`, `on_revocation_unreachable = FAIL_CLOSED_HOLD`. |
| `AOS-RESOURCE-001` | `docs/contracts/AOS-RESOURCE-001.schema.json` | `https://arkhe.computer/schemas/aos/v1/AOS-RESOURCE-001.schema.json` | `allow_delegation_budget_expansion = false`, `epistemic_local_equals_verified = false`, `implementation_lock = IMPLEMENTATION_NOT_AUTHORIZED`, `freeze_lock = FREEZE_NOT_AUTHORIZED`. |
| `AOS-NET-CONTAINMENT-001` | `docs/contracts/AOS-NET-CONTAINMENT-001.schema.json` | `https://arkhe.computer/schemas/aos/v1/AOS-NET-CONTAINMENT-001.schema.json` | Modos `ISOLATE_PEER`, `QUORUM_HOLD`, `AIRGAP_LOCKDOWN`; `triggers_fail_closed_hold = true`; `allows_direct_operational_return = false`. |
| `AGI-GO-IDENTITY-LINEAGE-001` | `docs/contracts/AGI-GO-IDENTITY-LINEAGE-001.schema.json` | `https://arkhe.computer/schemas/aos/v1/AGI-GO-IDENTITY-LINEAGE-001.schema.json` | `12` estados de ciclo de vida (`DECLARED..RETIRED`), `grants_external_authority = false`, `learning_update_grants_authority = false`, `capability_increase_equals_authority_increase = false`, `QUARANTINED` com `cognitive_self_exit_allowed = false`, `delegation_depth <= 8`. |
| `AGI-GO-RESOURCE-GOVERNANCE-001` | `docs/contracts/AGI-GO-RESOURCE-GOVERNANCE-001.schema.json` | `https://arkhe.computer/schemas/aos/v1/AGI-GO-RESOURCE-GOVERNANCE-001.schema.json` | `self_usage + descendants_allocated_sum <= allocated_budget`, `4` perfis `sandbox_profile` (`FIRECRACKER_MICROVM`, `LANDLOCK_SECCOMP`, `GVISOR_SANDBOX`, `STRICT_PROCESS_NAMESPACE`), `allow_shared_mutable_memory = false`, `allow_implicit_storage_sharing = false`, `on_budget_exceeded` (`CONTAINMENT_REQUEST`, `fail_closed = true`). |
| `AGI-GO-DURABLE-EXECUTION-001` | `docs/contracts/AGI-GO-DURABLE-EXECUTION-001.schema.json` | `https://arkhe.computer/schemas/aos/v1/AGI-GO-DURABLE-EXECUTION-001.schema.json` | `18` contratos lógicos canônicos (`AGENT_CREATE..REPRODUCTION_PACKAGE`), envelope de `14` campos (`transport_independent = true`), `10` estados de falha, `10` estados de tarefa, `13` estados externos mapeados aos `16` `EffectState` de `AOS-EFFECT-001`, `epistemic_status = SPECIFIED`, `implementation_lock = NOT_AUTHORIZED`. |
| `ASFC-v0.1` | `docs/contracts/ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json` | `https://arkhe.computer/schemas/aos/v0.1/ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json` | Contrato `ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1` (Delta `RA-01.2`), `AUTHORITY_STATE_MACHINE(scope_id, authority_epoch)` (`ASFC-I01..I11`), modelos aceitos (`SHARED_AUTHORITY_ORDER`, `SOURCE_PREPARE_AND_FENCE`, `AUTHORITY_INGESTION_ORDER`), rejeição *fail-closed* de `SNAPSHOT_ONLY` (`REVOCATION_COVERAGE_NOT_ESTABLISHED`), `ExecutionFence` (`TOKEN_GENERATION < TARGET_MAX_GENERATION => REJECT`, `ACCEPTED_GENERATION(n+1) > ACCEPTED_GENERATION(n)`, `FENCING != ROLLBACK`), `EFFECT_STATE_UNKNOWN => QUARANTINE_OR_RECONCILE` sem *retry* automático/cego (`ASFC-I08`, `ASFC-I11`), `epistemic_status = SPECIFIED_DRAFT`, travas `CROSS_CONTRACT_SEMANTIC_CONSISTENCY=NOT_ESTABLISHED`, `FORMAL_VERIFICATION=NOT_PERFORMED`, `IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED`. |
<!-- END: CANONICAL-SCHEMA-PARITY -->

### 5.1 Vínculo *Read-Only* ao `ASFC-v0.1` (Delta `RA-01.2` de `dHi93Ie89Sc`)

O `ARKHE-LINUX` consome em modo estritamente *read-only* o contrato fechado **`ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1`** (`ASFC-v0.1`, Delta `RA-01.2`) publicado em `dHi93Ie89Sc` (`docs/contracts/ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json`), **sem duplicar nem mutar o schema canônico de `dHi93Ie89Sc`**. Esse vínculo normativo subordina os invariantes `AL-I04`, `AL-I05` e `AL-I06` e os domínios SELinux de despacho e quarentena (`arkhe_effect_ledger_t`, `arkhe_p8_tool_exec_t`, `arkhe_p8_egress_proxy_t` e `arkhe_quarantine_t`) às seguintes regras *fail-closed*:

- **Máquina de estados de autoridade:** toda emissão e consumo de autoridade segue `AUTHORITY_STATE_MACHINE(scope_id, authority_epoch)` com `CONSUMED_COUNT <= 1`, `REVOCATION < AUTHORIZATION_COMMIT => NO_GRANT` e `MANDATORY_CONDITION_UNKNOWN => NO_GRANT`.
- **Cobertura de revogação:** apenas `SHARED_AUTHORITY_ORDER`, `SOURCE_PREPARE_AND_FENCE` e `AUTHORITY_INGESTION_ORDER` (`REVOCATION_EFFECTIVE_FOR_ARKHE = AUTHORITY_EVENT_ADMISSION != GLOBAL_IMMEDIATE_REVOCATION`) são admitidos; `SNAPSHOT_ONLY` é rejeitado *fail-closed* com `REVOCATION_COVERAGE_NOT_ESTABLISHED` (`SNAPSHOT_ONLY == REVOCATION_COVERAGE_ESTABLISHED` é equivalência proibida).
- **Cerca de execução (`ExecutionFence`):** os domínios de despacho impõem `TOKEN_GENERATION < TARGET_MAX_GENERATION => REJECT` e `ACCEPTED_GENERATION(n+1) > ACCEPTED_GENERATION(n)`, preservando `FENCING != ROLLBACK` (`FENCING == ROLLBACK` é equivalência proibida).
- **Quarentena em efeito desconhecido:** diante de `EFFECT_STATE_UNKNOWN`, o sistema transita obrigatoriamente para `QUARANTINE_OR_RECONCILE` (`arkhe_quarantine_t` / `arkhe_recovery_mgr_t`), vedando *retry* cego ou automático (`EFFECT_STATE_UNKNOWN == SAFE_BLIND_RETRY` é equivalência proibida).
- **Preservação integral das travas epistêmicas:** este vínculo *read-only* não autoriza código, integração nem congelamento, preservando literalmente `IMPLEMENTATION=NOT_AUTHORIZED`, `ARKHE_GOVERNANCE=NOT_IMPLEMENTED`, `AGI_RUNTIME=NOT_INTEGRATED` e `FREEZE=NOT_AUTHORIZED`.

---

## 6. Bloqueios de Promoção (`ALGM-B01..ALGM-B10`), Critérios de Verificação (`ALGM-T01..ALGM-T12`) e Verificação Consumidora

### 6.1 Bloqueios Explícitos para Promoção (`ALGM-B01..ALGM-B10`)

<!-- BEGIN: ALGM-BLOCKERS -->
| ID | Bloqueio de Promoção | Critério Objetivo de Fechamento | Status |
| --- | --- | --- | --- |
| `ALGM-B01` | Decisão `AK-PD-08` (`SELinux` vs `AppArmor`) ainda `PENDING` em `ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1.md` | Fechamento formal de `AK-PD-08` com prova de atendimento a `MAC-NA-01..MAC-NA-08` no Gate `G3`. | `BLOCKED` |
| `ALGM-B02` | Contrato `KDOC-05` (`docs/contracts/ARKHE-OS-KERNEL-SECURITY-BASELINE-v0.1.md`) publicado em `docs/contracts/` (`SPECIFIED_DRAFT`); revisão adversarial e fechamento de `AK-PD-08` ainda pendentes | Conclusão da revisão adversarial do baseline de segurança de kernel e fechamento formal de `AK-PD-08`. | `BLOCKED` |
| `ALGM-B03` | Especificação `KDOC-09` (`docs/contracts/ARKHE-OS-KERNEL-LSM-HOOK-INTERFACE-v0.1.md`) publicada em `docs/contracts/` (`SPECIFIED_DRAFT`); revisão adversarial e fechamento de `AK-PD-08` ainda pendentes | Conclusão da revisão adversarial dos pontos de acoplamento de `arkhe/lsm/` e `arkhe/policy_hook/` e fechamento formal de `AK-PD-08`. | `BLOCKED` |
| `ALGM-B04` | Especificação `KDOC-10` (`docs/contracts/ARKHE-OS-KERNEL-CAPABILITY-IDENTITY-BRIDGE-v0.1.md`) publicada em `docs/contracts/` (`SPECIFIED_DRAFT`); revisão adversarial e fechamento de `AK-PD-08` ainda pendentes | Conclusão da revisão adversarial do vínculo entre `arkhe/capability/`, `arkhe/identity/` e `AOS-AUTH-001` e fechamento formal de `AK-PD-08`. | `BLOCKED` |
| `ALGM-B05` | Especificação `KDOC-13` (`docs/contracts/ARKHE-OS-KERNEL-SYSCALL-RESOURCE-PROFILE-v0.1.md`) publicada em `docs/contracts/` (`SPECIFIED_DRAFT`); revisão adversarial e fechamento de `AK-PD-08` ainda pendentes | Conclusão da revisão adversarial dos perfis `seccomp-bpf`, `Landlock` e tetos `cgroups v2` por linhagem e fechamento formal de `AK-PD-08`. | `BLOCKED` |
| `ALGM-B06` | Ponte JSON programática (PR 2: `docs/contracts/arkhe-linux-governance-mac-bridge-v0.1.json`) publicada e validada em paridade *read-only* | Publicação do PR 2 concluída e validada em modo *fail-closed* por `tests/test_arkhe_linux_governance_mac_parity.py` (sem flexibilizar `IMPLEMENTATION=NOT_AUTHORIZED` nem `FREEZE=NOT_AUTHORIZED`). | `RESOLVED` |
| `ALGM-B07` | Verificação estática de política MAC (`neverallow` / equivalente) não executada | Execução reproduzível do compilador/verificador estático sem domínios `permissive`/`unconfined`. | `BLOCKED` |
| `ALGM-B08` | Implementação de `ARKHE_GOVERNANCE` não autorizada (`IMPLEMENTATION=NOT_AUTHORIZED`, `ARKHE_GOVERNANCE=NOT_IMPLEMENTED`) | Autorização explícita pós-Gate `G0–G3` com rastreabilidade completa. | `BLOCKED` |
| `ALGM-B09` | Integração de `AGI_RUNTIME` não autorizada (`AGI_RUNTIME=NOT_INTEGRATED`) | Fechamento das emendas `AGI-GO-*` e testes de contenção `P7` ↔ `P8` sob `AOS-AUTH-001`. | `BLOCKED` |
| `ALGM-B10` | Reprodução independente e homologação não estabelecidas (`HOMOLOGATION=NOT_ESTABLISHED`, `FREEZE=NOT_AUTHORIZED`) | Relatório de verificação independente com evidências reproduzíveis conforme `AOS-I20`. | `BLOCKED` |
<!-- END: ALGM-BLOCKERS -->

### 6.2 Critérios de Verificação Operacional (`ALGM-T01..ALGM-T12`, todos `NOT_RUN`)

<!-- BEGIN: ALGM-VERIFICATION-CRITERIA -->
| ID | Critério de Verificação Futura (Pós-Autorização) | Alvo / Invariante | Status |
| --- | --- | --- | --- |
| `ALGM-T01` | Recusa *fail-closed* quando `MAC_ALLOW = true` mas `AOS-AUTH-001` retorna `DENY`, `INDETERMINATE` ou `POLICY_UNAVAILABLE` | `ALGM-I01`, `ALGM-I05` | `NOT_RUN` |
| `ALGM-T02` | Bloqueio pelo LSM de tentativa de socket externo ou `execve` de `P8` a partir de `arkhe_p7_memory_ctx_t` | `ALGM-I02`, `MAC-NA-01` | `NOT_RUN` |
| `ALGM-T03` | Verificação estática de zero domínios `permissive`, `complain` ou `unconfined` na política compilada | `ALGM-I03`, `MAC-NA-04` | `NOT_RUN` |
| `ALGM-T04` | Prova de interseção *fail-closed* no empilhamento `Lockdown` + `Yama` + `Landlock` + LSM base + `arkhe/lsm/` | `ALGM-I04`, `AK-PD-08` | `NOT_RUN` |
| `ALGM-T05` | Bloqueio de escrita direta de `arkhe_p8_tool_exec_t` no armazenamento de `arkhe_effect_ledger_t` e na chave de `arkhe_outcome_verifier_t` | `ALGM-I06`, `MAC-NA-02` | `NOT_RUN` |
| `ALGM-T06` | Rejeição de promoção `ACKNOWLEDGED -> COMPLETED` e `UNCONFIRMED -> COMPLETED` sem `SignedOutcomeReport` independente | `ALGM-I06` | `NOT_RUN` |
| `ALGM-T07` | Verificação de recuperação `R0–R8` sob contenção MAC com `blind_retry_attempted = false` e `PARTIAL != FAILED` | `ALGM-I07` | `NOT_RUN` |
| `ALGM-T08` | Bloqueio de auto-saída de `arkhe_quarantine_t` por processo em estado `QUARANTINED` (`COGNITIVE_MODULE_M07_M09`) | `ALGM-I08`, `MAC-NA-03` | `NOT_RUN` |
| `ALGM-T09` | Recusa de memória mutável compartilhada (`shm`/`memfd`) e armazenamento implícito entre linhagens distintas | `ALGM-I09`, `MAC-NA-06`, `MAC-NA-07` | `NOT_RUN` |
| `ALGM-T10` | Acionamento de `CONTAINMENT_REQUEST` e transição para `QUARANTINED`/`SUSPENDED` ao exceder orçamento de linhagem | `ALGM-I09` | `NOT_RUN` |
| `ALGM-T11` | Bloqueio imediato de egresso em `arkhe_p8_egress_proxy_t` sob `ISOLATE_PEER`, `QUORUM_HOLD` e `AIRGAP_LOCKDOWN` | `ALGM-I10` | `NOT_RUN` |
| `ALGM-T12` | Degradação imediata para `POLICY_UNAVAILABLE` quando o avaliador `arkhe_trust_authority_t` fica indisponível ou o cache monotônico expira | `ALGM-I11` | `NOT_RUN` |
<!-- END: ALGM-VERIFICATION-CRITERIA -->

### 6.3 Verificação Consumidora *Fail-Closed* (PR 1)

Este contrato normativo e sua paridade *read-only* com os 10 schemas canônicos `AOS-*`, `ASFC-v0.1` e `AGI-GO-*` são protegidos pela suíte executável:

- `tests/test_arkhe_linux_governance_mac_parity.py::test_arkhe_linux_governance_mac_contract_and_schema_parity`
- `tests/test_arkhe_linux_governance_mac_parity.py::test_governance_mac_bridge_binds_asfc_v0_1_read_only`
- `tests/test_arkhe_linux_governance_mac_parity.py::test_governance_mac_contract_references_asfc_fencing_and_quarantine`

Qualquer remoção, truncamento, adulteração de travas (`IMPLEMENTATION=NOT_AUTHORIZED`, `ARKHE_GOVERNANCE=NOT_IMPLEMENTED`, `AGI_RUNTIME=NOT_INTEGRATED`), alegação prematura de autorização/homologação, quebra das tabelas delimitadas ou deriva frente aos schemas canônicos no disco faz a suíte falhar imediatamente em modo *fail-closed*.
