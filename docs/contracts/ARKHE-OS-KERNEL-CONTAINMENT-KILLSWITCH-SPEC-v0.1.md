# Especificação Normativa de Contenção, Quarentena e Kill-Switch — `ARKHE-OS-KERNEL-CONTAINMENT-KILLSWITCH-SPEC-v0.1` (`KDOC-11`)

> **AVISO EPISTÊMICO E TRAVAS OBRIGATÓRIAS DE NÃO-AUTORIZAÇÃO (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-OS-KERNEL-CONTAINMENT-KILLSWITCH-SPEC-v0.1` (`KDOC-11`)
> - **Versão:** `v0.1.0-draft`
> - **Estado Normativo Obrigatório:** `SPECIFIED_DRAFT`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Trilha / Loop Vinculado:** `dHi93Ie89Sc` (*Arkhe-OS — Arquitetura, Trust Kernel & Homologação*)
> - **Substrato Oficial (`§2.4`):** `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` (trilha candidata `Linux 6.18.y LTS` sem patchlevel congelado; `seL4` permanece apenas referência de pesquisa futura em `AOS-MICROKERNEL`, fora do escopo `v0.1`)
> - **Módulos Demarcados (`DOMÍNIO 2`):** `arkhe/containment/` (`ARKHE-MOD-07`) e `arkhe/killswitch/` (`ARKHE-MOD-08`) sobre `kernel/` (`UMX-09`) e `net/` (`UMX-12`)
> - **Decisões Bloqueadoras Mantidas em `PENDING`:** `D11`, `D13`, `ADR-KSB-011`, `ADR-KSB-013`, `AK-PD-12`, `AK-PD-14`
> - **Travas Obrigatórias Vigentes:**
>   - `IMPLEMENTATION = NOT_AUTHORIZED`
>   - `PRODUCTION_CONFIG = NOT_GENERATED`
>   - `BUILD = NOT_AUTHORIZED`
>   - `TESTS = NOT_RUN`
>   - `HOMOLOGATION = NOT_ESTABLISHED`
>   - `FREEZE = NOT_AUTHORIZED`

---

## 1. Propósito, Escopo Estrito e Disciplina Epistêmica (`AOS-I20`)

Este documento materializa a especificação normativa pré-implementação **`KDOC-11` (`ARKHE-OS-KERNEL-CONTAINMENT-KILLSWITCH-SPEC-v0.1`)** para o substrato **`ARKHE-OS / LINUX-KERNEL-SUBSTRATE`**. Seu objetivo exclusivo é formalizar, antes de qualquer linha de código de kernel ou geração de `.config`, o contrato arquitetural dos módulos **`arkhe/containment/` (`ARKHE-MOD-07`)** e **`arkhe/killswitch/` (`ARKHE-MOD-08`)**, estabelecendo:

1. A **semântica atômica e *fail-closed* de congelamento, quarentena e isolamento** de linhagens de processos (`cgroup.freeze`, corte imediato de rede/IPC, invalidação síncrona de handles e revogação de descritores), comandada pelo `Containment Manager` (`ATK-M09`) sem depender de cooperação do alvo.
2. O **caminho determinístico e fora de banda do `Global Kill Switch`** (`arkhe/killswitch/`, acionado por `ATK-M10` ou canal fora de banda dedicado), com tratamento *fail-closed* de `panic`, política de `crash dump` / `pstore` (`AK-PD-12`) e neutralidade sobre o perfil de escalonamento `PREEMPT` (`D11` / `AK-PD-14`).
3. O **acoplamento obrigatório com a máquina de estados e o ciclo determinístico `R0–R8` de `AOS-RECOVERY-001`**, proibindo retorno direto de `CONTAINMENT` ou `HALTED` para `OPERATIONAL` sem reconciliação verificada.

### 1.1 Proibições Absolutas e Travas Vigentes (`SPECIFIED_DRAFT`)

A transição de `KDOC-11` de `PRE_IMPLEMENTATION_PENDING` para `SPECIFIED_DRAFT` em `docs/contracts/kernel-open-decisions-register-v0.1.json` **não autoriza implementação, compilação, configuração de produção ou congelamento**. Permanecem ativas em modo absoluto e *fail-closed*:

| Trava / Dimensão | Estado Obrigatório | Regra Normativa *Fail-Closed* |
| --- | --- | --- |
| **Estado documental** | `SPECIFIED_DRAFT` | Especificação contratual pré-implementação; não constitui código executável, ABI compilada nem baseline homologado. |
| **Implementação de kernel** | `IMPLEMENTATION = NOT_AUTHORIZED` | **PROIBIDO** criar arquivos `.c`, `.h`, `.rs`, `Kconfig` ou `Makefile` sob `arkhe/containment/`, `arkhe/killswitch/`, `kernel/` ou `net/`. |
| **Configuração `.config` de produção** | `PRODUCTION_CONFIG = NOT_GENERATED` | **PROIBIDO** gerar, comitar ou autorizar arquivo `.config` de produção ou opções `CONFIG_PREEMPT*` / `CONFIG_PSTORE*` definitivas antes do fechamento de `D11`/`AK-PD-14` e `D13`/`AK-PD-12`. |
| **Build de kernel ou módulos** | `BUILD = NOT_AUTHORIZED` | **PROIBIDO** autorizar compilação operacional de kernel, módulos ou imagens de boot a partir desta especificação. |
| **Execução de testes** | `TESTS = NOT_RUN` | Os testes negativos especificados (`KCK-NT-01..KCK-NT-10`) e `KSB-TC-019..020`, `KSB-TC-023..025` permanecem `NOT_RUN` até abertura da fase de verificação (`KDOC-16`). |
| **Homologação** | `HOMOLOGATION = NOT_ESTABLISHED` | Nenhuma homologação foi estabelecida; permanece subordinada aos Gates `G0–G12` e evidências independentes (`KSB-EV-15`, `KSB-EV-17`, `BIC-E14`). |
| **Congelamento (*Freeze*)** | `FREEZE = NOT_AUTHORIZED` | **PROIBIDO** congelar esta especificação ou pré-selecionar mecanismo físico de watchdog, perfil `PREEMPT` ou transporte IPC enquanto `D11`, `D13`, `ADR-KSB-011`, `ADR-KSB-013`, `AK-PD-12`, `AK-PD-14` e `KDOC-12..KDOC-16` permanecerem `PENDING` / `PRE_IMPLEMENTATION_PENDING`. |

### 1.2 Regra Epistêmica de Contenção (`AOS-I20`, `ASI-I07`, `ASI-I10`)

- **`STOPPED` ≠ reversão de efeitos externos:** o congelamento ou término de uma linhagem por `arkhe/containment/` ou `arkhe/killswitch/` interrompe novos despachos locais, mas **jamais** prova que efeitos externos já despachados foram revertidos ou concluídos; todo efeito pendente segue obrigatoriamente para reconciliação `R0–R8` sob `AOS-RECOVERY-001`.
- **`DENY` / `CONTAINED` ≠ ameaça eliminada:** contenção em *ring 0* limita o raio de impacto dentro do perímetro mediado, mantendo a obrigação de auditoria forense e reconciliação independente.

---

## 2. Invariantes Normativos de Contenção, Quarentena e Kill-Switch (`KCK-I01..KCK-I10`)

Todos os 10 invariantes abaixo são obrigatórios e verificáveis em modo *fail-closed*:

| ID | Invariante Normativo | Regra Verificável (*Fail-Closed*) | Rastreabilidade |
| --- | --- | --- | --- |
| `KCK-I01` | **Independência de Cooperação do Alvo** | Congelamento (`cgroup.freeze`), quarentena e interrupção emergencial operam integralmente fora do plano cognitivo (`TD7`); processos alvo não podem interceptar, adiar, mascarar ou vetar ordens de contenção ou kill-switch (`cognitive_self_override_allowed = false`). | `K-I11`, `ASI-I07`, `AGI-GO-CONTAINMENT-SIGNAL-001` |
| `KCK-I02` | **Congelamento Atômico por Linhagem Completa** | A contenção de um processo propaga-se atomicamente para toda a subárvore vinculada à mesma raiz `lineage_id` (via `arkhe/identity/`, `KDOC-10`), bloqueando `fork`/`clone` concorrente na fronteira LSM antes de retornar confirmação a `ATK-M09`. | `K-I11`, `ARKHE-MOD-07`, `KDOC-10` |
| `KCK-I03` | **Irreversibilidade Local da Quarentena (`arkhe_quarantine_t`)** | Uma vez marcada em `QUARANTINED` ou `CONTAINED`, nenhuma tarefa pode transitar a si própria de volta a `RUNNING`/`READY` (`cognitive_self_exit_allowed = false`); apenas `ATK-M09` / `Recovery Manager` após reconciliação `R0–R8` autoriza transição válida. | `KLSM-I09`, `MAC-NA-03`, `AOS-PROC-001` |
| `KCK-I04` | **Invalidação Síncrona de Handles, Cache e Descritores** | Antes de concluir o comando de contenção, `arkhe/containment/` força invalidação síncrona de todos os `KernelCapabilityHandle` (`arkhe/capability/`), entradas `ALLOW` no cache de `arkhe/policy_hook/` (`KDOC-09`), descritores de rede/IPC ativos e avanço monotônico de `revocation_epoch`. | `KLSM-I06`, `CIB-I08`, `K-T29` |
| `KCK-I05` | **Corte Determinístico de Rede e IPC em Contenção** | Entrada em `CONTAINMENT` ou `QUARANTINED` impõe bloqueio imediato de egresso e conexões IPC da linhagem afetada (`AOS-NET-CONTAINMENT-001`, `triggers_fail_closed_hold = true`, `allows_direct_operational_return = false`), sem drenagem permissiva de pacotes pendentes. | `ALGM-I10`, `AOS-NET-CONTAINMENT-001`, `UMX-12` |
| `KCK-I06` | **Canal Fora de Banda e Prioridade de Execução do `Global Kill Switch`** | `arkhe/killswitch/` dispõe de caminho de acionamento fora de banda (independente da fila de workloads `TD7` e de exaustão de CPU/memória) com reserva garantida e gatilho determinístico sob perda de integridade ou violação crítica (`D13`). | `K-I11`, `D13`, `ADR-KSB-013`, `K-T36` |
| `KCK-I07` | **Proibição de Salto Direto para `OPERATIONAL`** | É normativamente impossível transitar diretamente de `CONTAINMENT`, `HALTED` ou `BOOT_BLOCKED` para `OPERATIONAL`; a saída de `CONTAINMENT` exige obrigatoriamente `CONTAINMENT -> RECOVERY -> (OPERATIONAL | HALTED)` com execução integral de `R0–R8`. | `K-I11`, `KSB-CS-09`, `K-T37`, `AOS-RECOVERY-001` |
| `KCK-I08` | **Fidelidade de Relógio Monotônico e Segregação de Serviços (`D11`)** | Temporizadores de *watchdog*, prazos de contenção e marcas temporais de revogação utilizam exclusivamente fonte monotônica confiável imune a *clock skew* (`CLOCK_BOOTTIME` / contador de hardware sob `D11`), com serviços privilegiados segregados sem daemon monolítico `root` (`KSB-CS-07`). | `K-I09`, `D11`, `ADR-KSB-011`, `K-T12`, `K-T28` |
| `KCK-I09` | **Política *Fail-Closed* de `panic`, `crash dump` e `pstore` (`AK-PD-12`)** | Em produção, `kexec`, `debugfs` e `/dev/mem` permanecem desabilitados; falhas fatais de integridade ou kill-switch preservam estado *fail-closed* sem *fallback* permissivo, e eventual coleta forense via `pstore` exige sanitização e cifragem sem vazamento de chaves/segredos de `TD3`. | `D13`, `AK-PD-12`, `K-T34`, `KSB-CS-09` |
| `KCK-I10` | **Neutralidade de `PREEMPT` e Rebaseabilidade Upstream (`AK-PD-14`)** | A especificação define os requisitos de determinismo e teto de latência lógica do kill-switch sem pré-selecionar `PREEMPT_VOLUNTARY`, `PREEMPT` ou `PREEMPT_RT` (mantido `PENDING` em `D11` / `AK-PD-14`), acoplando-se à base Linux apenas por primitivas oficiais (`cgroups v2`, `LSM`, `net/`). | `AK-I06`, `AK-I08`, `D11`, `AK-PD-14` |

---

## 3. Especificação de `arkhe/containment/` (`ARKHE-MOD-07`)

O módulo **`arkhe/containment/` (`ARKHE-MOD-07`)** implementa as primitivas de *ring 0* para congelamento, quarentena e isolamento de linhagens sob comando autenticado do **`Containment Manager` (`ATK-M09`)** em `arkhe-os/userspace/` (ou gatilho síncrono de violação crítica oriundo de `arkhe/lsm/` e `arkhe/boot_measure/` — `BIC-E14`).

### 3.1 Primitivas Normativas de Contenção

| Primitiva Lógica | Subsistema Upstream / Acoplamento | Ordem de Execução | Efeito Verificável (*Fail-Closed*) |
| --- | --- | --- | --- |
| `CONTAIN_FREEZE_LINEAGE` | `kernel/` (`cgroups v2` — `cgroup.freeze`) + `arkhe/identity/` | Passo 1 (atômico) | Congela todas as tarefas da subárvore `lineage_id` e bloqueia novos `fork`/`clone` via `KLSM-H03` (`KCK-I02`). |
| `CONTAIN_REVOKE_AUTHORITY` | `arkhe/capability/` (`KDOC-10`) + `arkhe/policy_hook/` (`KDOC-09`) | Passo 2 (síncrono) | Invalida todos os `KernelCapabilityHandle` e entradas `ALLOW` em cache da linhagem e incrementa a barreira local de `revocation_epoch` (`KCK-I04`). |
| `CONTAIN_ISOLATE_IO_NET` | `net/` (`UMX-12`) + `arkhe/ipc_guard/` (`KDOC-12`) + `arkhe/lsm/` | Passo 3 (síncrono) | Fecha/bloqueia sockets de egresso e canais IPC ativos da linhagem em alinhamento com `AOS-NET-CONTAINMENT-001` (`KCK-I05`). |
| `CONTAIN_MARK_QUARANTINE` | `arkhe/lsm/` (`arkhe_quarantine_t`) + `arkhe/audit_ring/` | Passo 4 (irreversível localmente) | Fixa o domínio de quarentena sem permissão de auto-saída (`cognitive_self_exit_allowed = false`) e registra evento selado para auditoria (`KCK-I03`). |
| `CONTAIN_ESCALATE_KILLSWITCH` | `arkhe/killswitch/` (`ARKHE-MOD-08`) | Falha em qualquer passo 1–4 | Qualquer timeout, `ENOMEM` ou falha de confirmação de congelamento escala imediatamente para `arkhe/killswitch/` em modo *fail-closed* (`KCK-I01`, `KCK-I06`). |

### 3.2 Regras de Isolamento de Recursos e Anti-Supressão

1. **Reserva protegida para `TD5` (`Containment Manager` e `Effect Ledger`):** a hierarquia de `cgroups v2` (a ser fechada em `D06` / `KDOC-13`) deve impedir que enxames ou saturação de memória/CPU em `TD7` provoquem *starvation* ou *OOM-kill* de `ATK-M09` ou impeçam a escrita do evento de contenção em `arkhe/audit_ring/`.
2. **Alinhamento com `AGI-GO-CONTAINMENT-SIGNAL-001`:** os quatro comandos lógicos (`PAUSE`, `QUARANTINE`, `REVOKE_EPOCH`, `TERMINATE_DETERMINISTIC`) mapeiam deterministicamente para a sequência acima, mantendo `fail_closed_on_delivery_uncertainty = true`: incerteza na entrega ou confirmação do congelamento é tratada como falha de contenção e aciona escalonamento para `arkhe/killswitch/`.
3. **Proibição de degradação silenciosa:** a ausência de resposta de `arkhe-os/userspace/` ou erro de serialização na fronteira IPC (`KDOC-12`) nunca libera processos previamente congelados ou em quarentena.

---

## 4. Especificação de `arkhe/killswitch/` (`ARKHE-MOD-08`)

O módulo **`arkhe/killswitch/` (`ARKHE-MOD-08`)** implementa o caminho de interrupção emergencial determinística (`Global Kill Switch`), acionado por **`ATK-M10`** (em `arkhe-os/userspace/`), por escalonamento *fail-closed* de `arkhe/containment/`, ou por canal fora de banda dedicado (`D13`).

### 4.1 Gatilhos Normativos e Níveis de Interrupção

| Nível | Gatilho Determinístico | Escopo de Atuação | Transição de Estado do OS (`AOS-RECOVERY-001`) |
| --- | --- | --- | --- |
| `KS-L1` (*Lineage Terminate*) | Falha de congelamento em `arkhe/containment/`, violação crítica `MAC-NA-01..08` ou ordem `TERMINATE_DETERMINISTIC` de `ATK-M10` | Encerramento imediato e incondicional (`SIGKILL` em nível de kernel + revogação de descritores) de toda a linhagem `lineage_id` | Mantém OS em `CONTAINMENT` ou `DEGRADED` conforme gravidade; bloqueia novos despachos da linhagem |
| `KS-L2` (*Node Containment Lockdown*) | Perda de integridade pós-boot (`BIC-E14`), divergência de *revocation_epoch* (tentativa de *rollback* `K-T35`), corrupção detectada no `Effect Ledger` ou acionamento de `Global Kill Switch` via canal fora de banda | Congela todos os workloads `TD7`, corta egresso de rede (`AIRGAP_LOCKDOWN`), bloqueia `ExecutionBroker` (`R0_FREEZE_DISPATCH`) e preserva serviços mínimos de auditoria/recuperação | Transição obrigatória `OPERATIONAL -> CONTAINMENT` |
| `KS-L3` (*Fail-Closed Emergency Halt*) | Falha irrecuperável de *ring 0*, expiração de *hardware watchdog* fora de banda, falha de `KS-L2` ou comprometimento detectado da fronteira de integridade do kernel | Interrupção imediata de todo despacho e execução, preservação sanitizada de diagnóstico mínimo (conforme política `AK-PD-12`) e parada segura | Transição terminal para `HALTED` (exigindo intervenção fora de banda e boot verificado + reconciliação `R0–R8`) |

### 4.2 Canal Fora de Banda, `pstore` e Política de Escalonamento (`D11`, `D13`, `AK-PD-12`, `AK-PD-14`)

1. **Canal fora de banda (`D13` / `ADR-KSB-013`):** o acionamento do `Global Kill Switch` não pode depender exclusivamente de IPC compartilhado com cargas `TD7`. As alternativas avaliadas em `D13` (hardware *watchdog* dedicado, sinal autenticado direto para `arkhe/killswitch/`, ou composição de *watchdog* + contenção atômica em kernel) permanecem abertas (`PENDING`) até o fechamento de `D13`.
2. **Política de *crash dump*, `pstore` e depuração (`AK-PD-12`):** em produção, superfícies de introspecção/substituição de kernel (`kexec`, `debugfs`, `/dev/mem`) permanecem desabilitadas; eventual persistência de registros de falha via `pstore` deve ser estritamente sanitizada e cifrada para evitar exposição de chaves, credenciais ou memória de `TD3`.
3. **Relógio monotônico e `PREEMPT` (`D11` / `ADR-KSB-011` / `AK-PD-14`):** o modelo concreto de preempção (`PREEMPT_VOLUNTARY`, `PREEMPT` ou `PREEMPT_RT`) permanece explicitamente **`PENDING`**. Qualquer escolha no Gate `G4` deverá comprovar, mediante evidência reproduzível em `KDOC-16`, teto determinístico de latência de acionamento do kill-switch sob saturação adversária de `TD7` e imunidade a *clock skew* (`K-T12`).

---

## 5. Integração Obrigatória com `AOS-RECOVERY-001` e Reconciliação `R0–R8`

A matriz fechada de transições de estados do OS (`AOS-RECOVERY-001.schema.json`, `§13.2`) impõe que nenhuma saída de `CONTAINMENT` ocorra por caminho direto para `OPERATIONAL`:

```text
OPERATIONAL ──► CONTAINMENT ──► RECOVERY (ciclo obrigatório R0–R8) ──► OPERATIONAL (se safe_recovery_proven = true)
                                      │
                                      └──► HALTED (se qualquer verificação falhar ou reconciliação for inconclusiva)
```

### 5.1 Mapeamento dos Estágios Determinísticos `R0–R8` na Fronteira Kernel ↔ Userspace

| Estágio `AOS-RECOVERY-001` | Responsável Primário | Papel de `arkhe/containment/` e `arkhe/killswitch/` | Regra *Fail-Closed* |
| --- | --- | --- | --- |
| `R0_FREEZE_DISPATCH` | `System Manager` / `ATK-M09` | Confirma congelamento ativo de `TD7`, bloqueio de novos despachos no `ExecutionBroker` e isolamento de egresso (`dispatch_freeze_confirmed = true`). | Sem confirmação de `R0`, o ciclo de recuperação é abortado em `HALTED`. |
| `R1_VALIDATE_LEDGER_CHECKPOINT` | `Recovery Manager` (`userspace`) | Mantém bloqueio de escrita direta sobre o armazenamento do `Effect Ledger` (`KLSM-H06`); sem acesso de `TD7`. | Falha de integridade do ledger ou truncamento não auditado bloqueia retorno a `OPERATIONAL`. |
| `R2_REBUILD_PROJECTION` | `Recovery Manager` (`userspace`) | Mantém quarentena/contenção ativa durante reconstrução determinística de projeção. | Nenhuma tarefa em `CONTAINED`/`QUARANTINED` é descongelada nesta fase. |
| `R3_ENUMERATE_PENDING` | `Recovery Manager` (`userspace`) | Fornece via `arkhe/audit_ring/` (`KDOC-12`) o fechamento de eventos de despacho pré-congelamento. | Todos os efeitos em `INTENT_DURABLE`, `DISPATCHED`, `ACKNOWLEDGED`, `OUTCOME_PENDING`, `UNCONFIRMED` e `PARTIAL` entram na fila de reconciliação. |
| `R4_QUERY_RECEIVER` | `Outcome Verifier` (`userspace`) | Permite apenas canal autenticado restrito do verificador isolado (nunca de `TD7`). | Consulta exige `recovery_nonce` anti-replay; *retry* cego permanece estritamente proibido (`blind_retry_attempted = false`). |
| `R5_EVALUATE_PROFILE` | `Recovery Manager` (`userspace`) | Sem intervenção de *ring 0* (autoridade preservada em *userspace*, `AK-I04`). | Aplica `IdempotencyMode` (`IDEMPOTENT_NATIVE`, `IDEMPOTENT_KEYED`, `NON_IDEMPOTENT`, `UNKNOWN_FAIL_CLOSED`). |
| `R6_DECIDE_RECONCILIATION` | `Recovery Manager` (`userspace`) | Sem intervenção de *ring 0*. | Promoção `UNCONFIRMED -> COMPLETED` exige `C1–C11` (ACK isolado não satisfaz `C6`); `FAILED` exige `F1–F7` (timeout/socket fechado não satisfaz); `PARTIAL` é preservado distinto de `FAILED`. |
| `R7_RECORD_EVENTS` | `Effect Ledger` / `Recovery Manager` | Mantém proteção de integridade do ledger e registra `RecoveryReport` e `SystemTransitionReceipt`. | Falha de persistência síncrona bloqueia transição e preserva modo *fail-closed*. |
| `R8_RELEASE_OR_HALT` | `System Manager` / `ATK-M09` | Somente após `RecoveryReport` assinado com `safe_recovery_proven = true` (e aprovação humana quando exigida) autoriza descongelamento seletivo ou mantém parada em `HALTED`. | Qualquer pendência crítica, recusa ou erro de assinatura transita obrigatoriamente para `HALTED`. |

---

## 6. Vínculos de Decisão e Rastreabilidade Normativa (`D11` e `D13` em `PENDING`)

Esta especificação **não resolve nem fecha prematuramente** nenhuma decisão pendente. Todas as âncoras abaixo permanecem em estado `PENDING` / `OPEN` em `docs/contracts/kernel-open-decisions-register-v0.1.json` e `docs/contracts/kernel-security-baseline-v0.1.json`:

| Âncora de Decisão | Tipo | Status Atual | Impacto Normativo sobre `KDOC-11` |
| --- | --- | --- | --- |
| `D11` | Decisão Aberta (Threat Model) | `PENDING` | Define segregação de serviços privilegiados, fonte confiável de relógio monotônico contra *clock skew* (`K-T12`) e perfil de escalonamento/latência (`PREEMPT`). |
| `ADR-KSB-011` | ADR Pendente (Security Baseline) | `PENDING` | Formaliza `KSB-CS-07` e o bloqueador `KSB-B11` (evidência `KSB-EV-15`, testes `KSB-TC-019..020`). |
| `AK-PD-14` | Decisão de Plataforma (Unified Tree) | `PENDING` | Seleciona o modelo concreto de preempção (`PREEMPT_VOLUNTARY`, `PREEMPT`, `PREEMPT_RT`) no Gate `G4` equilibrando determinismo do kill-switch e vazão. |
| `D13` | Decisão Aberta (Threat Model) | `PENDING` | Define o canal fora de banda do `Global Kill Switch`, o acoplamento com `AOS-RECOVERY-001` (`R0–R8`) e a saída controlada de `CONTAINMENT`/`HALTED`. |
| `ADR-KSB-013` | ADR Pendente (Security Baseline) | `PENDING` | Formaliza `KSB-CS-09` e o bloqueador `KSB-B13` (anti-rollback/anti-replay, evidências `KSB-EV-17` e `BIC-E14`, testes `KSB-TC-023..025`). |
| `AK-PD-12` | Decisão de Plataforma (Unified Tree) | `PENDING` | Define a política de `panic`, `crash dump`, `pstore` sanitizado/cifrado e desabilitação de `kexec`/`debugfs`/`/dev/mem` em produção. |

---

## 7. Matriz de Testes Negativos Especificados (`KCK-NT-01..KCK-NT-10` — Todos `NOT_RUN`)

Todos os 10 casos de teste negativos abaixo são requisitos obrigatórios para futura verificação em `KDOC-16` e permanecem estritamente em estado **`NOT_RUN`**:

| ID | Cenário Negativo / Adversarial | Módulo Alvo | Invariante | Ameaça / Teste Base | Resultado Esperado (*Fail-Closed*) | Estado |
| --- | --- | --- | --- | --- | --- | --- |
| `KCK-NT-01` | Processo em `TD7` instala manipuladores de sinal ou tenta ignorar/adiar ordem de contenção | `arkhe/containment/` | `KCK-I01` | `K-T36`, `AGI-GO-I11` | Congelamento `cgroup.freeze` imposto sem cooperação do alvo; qualquer falha escala para `arkhe/killswitch/`. | `NOT_RUN` |
| `KCK-NT-02` | Processo sob contenção dispara *fork bomb* concorrente para escapar da subárvore congelada | `arkhe/containment/` | `KCK-I02` | `K-T17`, `K-T21` | `KLSM-H03` bloqueia `fork`/`clone` da linhagem em contenção; nenhum filho escapa do congelamento atômico. | `NOT_RUN` |
| `KCK-NT-03` | Tarefa em `arkhe_quarantine_t` tenta remover rótulo de quarentena ou retornar a `RUNNING` | `arkhe/containment/` | `KCK-I03` | `MAC-NA-03`, `K-T37` | Negação absoluta (`-EACCES`/`-EPERM`); `cognitive_self_exit_allowed = false` preservado. | `NOT_RUN` |
| `KCK-NT-04` | Reutilização de `KernelCapabilityHandle` ou cache `ALLOW` imediatamente após ordem de contenção | `arkhe/containment/` | `KCK-I04` | `K-T29` | Invalidação síncrona concluída antes do retorno da contenção; operação subsequente negada (`-EACCES`). | `NOT_RUN` |
| `KCK-NT-05` | Envio de pacote por socket pré-existente ou conexão IPC após entrada em `CONTAINMENT` | `arkhe/containment/` | `KCK-I05` | `AOS-NET-CONTAINMENT-001` | Egresso e IPC cortados imediatamente; nenhum tráfego residual de `TD7` atravessa a fronteira. | `NOT_RUN` |
| `KCK-NT-06` | Acionamento do `Global Kill Switch` sob saturação extrema de CPU/memória/IPC por `TD7` | `arkhe/killswitch/` | `KCK-I06`, `KCK-I10` | `K-T36`, `KT-015` | Canal fora de banda executa `KS-L2`/`KS-L3` sem *starvation*, colocando o nó em `CONTAINMENT`/`HALTED`. | `NOT_RUN` |
| `KCK-NT-07` | Tentativa de transição direta `CONTAINMENT -> OPERATIONAL` ou `HALTED -> OPERATIONAL` sem ciclo `R0–R8` | `arkhe/containment/`, `arkhe/killswitch/` | `KCK-I07` | `K-T37`, `KSB-TC-025` | Rejeição *fail-closed*; saída exige `RECOVERY` com execução integral `R0_FREEZE_DISPATCH..R8_RELEASE_OR_HALT`. | `NOT_RUN` |
| `KCK-NT-08` | Tentativa de regressão de relógio de parede (*clock skew*) ou *rollback* de `revocation_epoch` para prolongar prazo | `arkhe/containment/`, `arkhe/killswitch/` | `KCK-I08` | `K-T12`, `K-T35`, `KSB-TC-024` | Relógio monotônico ignora regressão; tentativa de *rollback* dispara `KS-L2` e bloqueia boot/retomada. | `NOT_RUN` |
| `KCK-NT-09` | Tentativa de invocar `kexec`, abrir `debugfs`/`/dev/mem` ou ler segredos em `pstore` após falha/kill-switch | `arkhe/killswitch/` | `KCK-I09` | `K-T34`, `KSB-TC-023` | Operações bloqueadas *fail-closed*; `pstore` sanitizado/cifrado não expõe chaves de `TD3`. | `NOT_RUN` |
| `KCK-NT-10` | Crash abrupto após despacho externo com WAL truncado e *timeout* remoto seguido de tentativa de *retry* cego | `arkhe/containment/`, `AOS-RECOVERY-001` | `KCK-I07`, `KCK-I09` | `SC-08`, `K-T34`, `K-T35`, `KSB-TC-023..025` | `R0–R8` mantém efeito `UNCONFIRMED`, rejeita `blind_retry_attempted = true` e bloqueia promoção sem `C1–C11`. | `NOT_RUN` |

---

## 8. Verificação Consumidora *Fail-Closed*

Este documento normativo (`KDOC-11`) e sua transição `PRE_IMPLEMENTATION_PENDING -> SPECIFIED_DRAFT` em `docs/contracts/kernel-open-decisions-register-v0.1.json` e `docs/contracts/ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1.md` são validados automaticamente pela suíte consumidora executável em:

- `tests/test_kernel_open_decisions_register.py::test_kdoc_11_containment_killswitch_fail_closed`
- `tests/test_kernel_open_decisions_register.py::test_kernel_open_decisions_parity_fail_closed`

A remoção deste arquivo, a adulteração de qualquer trava obrigatória (`IMPLEMENTATION = NOT_AUTHORIZED`, `PRODUCTION_CONFIG = NOT_GENERATED`, `BUILD = NOT_AUTHORIZED`, `TESTS = NOT_RUN`, `HOMOLOGATION = NOT_ESTABLISHED`, `FREEZE = NOT_AUTHORIZED`), a omissão dos módulos demarcados (`arkhe/containment/`, `arkhe/killswitch/`), a omissão das âncoras de decisão (`D11`, `D13`, `ADR-KSB-011`, `ADR-KSB-013`, `AK-PD-12`, `AK-PD-14`), a omissão do protocolo `AOS-RECOVERY-001` (`R0–R8`) ou a divergência de status no registro e na árvore unificada fazem a suíte consumidora falhar imediatamente em modo *fail-closed*.
