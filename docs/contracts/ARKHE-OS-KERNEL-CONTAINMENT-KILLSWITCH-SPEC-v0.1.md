# Especificação Normativa de Contenção, Quarentena e Kill-Switch — `ARKHE-OS-KERNEL-CONTAINMENT-KILLSWITCH-SPEC-v0.1` (`KDOC-11`)

> **AVISO EPISTÊMICO E TRAVAS OBRIGATÓRIAS DE NÃO-AUTORIZAÇÃO (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-OS-KERNEL-CONTAINMENT-KILLSWITCH-SPEC-v0.1` (`KDOC-11`)
> - **Versão:** `v0.1.0-draft`
> - **Estado Normativo Obrigatório:** `SPECIFIED_DRAFT`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Trilha / Loop Vinculado:** `dHi93Ie89Sc` (*Arkhe-OS — Arquitetura, Trust Kernel & Homologação*)
> - **Substrato Oficial (`§2.4`):** `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` (trilha candidata `Linux 6.18.y LTS` sem patchlevel congelado; `seL4` permanece apenas referência de pesquisa futura em `AOS-MICROKERNEL`, fora do escopo `v0.1`)
> - **Módulos Demarcados (`DOMÍNIO 2`):** `arkhe/containment/` (`ARKHE-MOD-07`, `UMX-23`) e `arkhe/killswitch/` (`ARKHE-MOD-08`, `UMX-24`)
> - **Decisões Bloqueantes Mantidas em `PENDING`:** `D11`, `D13`, `ADR-KSB-011`, `ADR-KSB-013`, `AK-PD-12`, `AK-PD-14`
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

1. A **semântica atômica de congelamento, quarentena e revogação de descritores** (`cgroup.freeze`, isolamento de rede/IPC e invalidação síncrona de handles) independente da cooperação do processo alvo.
2. O **canal fora de banda do Global Kill-Switch**, estritamente independente do plano cognitivo (`requires_cognitive_cooperation = false`, `cognitive_self_override_allowed = false`, `cognitive_self_exit_allowed = false`), comandado por `ATK-M09` / `ATK-M10` ou *watchdog* de hardware.
3. A **política *fail-closed* de `panic`, *crash dump* e `pstore`** (desabilitação de `kexec`/`debugfs`/`/dev/mem` em produção sem vazamento de segredos) e a **reconciliação determinística obrigatória `R0–R8`** (`AOS-RECOVERY-001`) antes de qualquer saída de `CONTAINMENT` ou `HALTED`.

### 1.1 Proibições Absolutas e Travas Vigentes (`SPECIFIED_DRAFT`)

A promoção de `KDOC-11` de `PRE_IMPLEMENTATION_PENDING` para `SPECIFIED_DRAFT` em `docs/contracts/kernel-open-decisions-register-v0.1.json` **não autoriza implementação, compilação, configuração de produção ou congelamento**. Permanecem ativas de forma absoluta:

| Trava / Dimensão | Estado Obrigatório | Regra Normativa *Fail-Closed* |
| --- | --- | --- |
| **Estado documental** | `SPECIFIED_DRAFT` | Especificação contratual pré-implementação; não constitui código executável, driver de *watchdog* nem baseline homologado. |
| **Implementação de kernel** | `IMPLEMENTATION = NOT_AUTHORIZED` | **PROIBIDO** criar arquivos `.c`, `.h`, `.rs`, `Kconfig` ou `Makefile` sob `arkhe/containment/`, `arkhe/killswitch/` ou `kernel/`. |
| **Configuração `.config` de produção** | `PRODUCTION_CONFIG = NOT_GENERATED` | **PROIBIDO** gerar, comitar ou aprovar `.config` de produção ou fixar `CONFIG_PREEMPT*`/`pstore` antes do fechamento de `D04`/`AK-PD-07`, `D11`/`AK-PD-14` e `D13`/`AK-PD-12`. |
| **Build de kernel ou módulos** | `BUILD = NOT_AUTHORIZED` | **PROIBIDO** autorizar compilação operacional de kernel, módulos ou imagens a partir deste rascunho. |
| **Execução de testes** | `TESTS = NOT_RUN` | Todos os casos negativos (`KCKS-TC-01..KCKS-TC-10`) e `KSB-TC-019..KSB-TC-025` permanecem `NOT_RUN` até abertura formal da fase de verificação (`KDOC-16`). |
| **Homologação** | `HOMOLOGATION = NOT_ESTABLISHED` | Nenhuma homologação foi estabelecida; permanece subordinada aos Gates `G0–G12` e às evidências independentes (`KSB-EV-15`, `KSB-EV-17`, `BIC-E14`). |
| **Congelamento (*Freeze*)** | `FREEZE = NOT_AUTHORIZED` | **PROIBIDO** congelar esta especificação ou pré-selecionar o modelo `PREEMPT` (`AK-PD-14`) ou o canal físico do *kill-switch* (`AK-PD-12`) enquanto `D11`, `D13`, `ADR-KSB-011`, `ADR-KSB-013`, `AK-PD-12` e `AK-PD-14` permanecerem `PENDING`. |

### 1.2 Reconciliação Documental e Neutralidade de Decisões

Este contrato reconcilia-se diretamente com:
- `docs/contracts/ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1.md` (`AK-I01..AK-I10`, `ARKHE-MOD-07`, `ARKHE-MOD-08`, `UMX-23`, `UMX-24`, `AK-PD-12`, `AK-PD-14`).
- `docs/contracts/ARKHE-OS-KERNEL-SECURITY-BASELINE-v0.1.md` (`K-I06`, `K-I09`, `K-I11`, `KSB-CS-07`, `KSB-CS-09`, `ADR-KSB-011`, `ADR-KSB-013`).
- `docs/contracts/AOS-RECOVERY-001.schema.json` (matriz de transições de 15 estados do OS, estágios `R0–R8`, critérios `C1–C11` e `F1–F7`, proibição de *retry* cego).
- `docs/contracts/AGI-GO-CONTAINMENT-SIGNAL-001.schema.json` (`CONTAINMENT_REQUEST`, canal fora de banda, `cognitive_self_override_allowed = false`).
- `docs/contracts/ARKHE-OS-KERNEL-LSM-HOOK-INTERFACE-v0.1.md` (`KDOC-09`, `KLSM-I09`, `KLSM-H12`) e `docs/contracts/ARKHE-OS-KERNEL-CAPABILITY-IDENTITY-BRIDGE-v0.1.md` (`KDOC-10`, `CIB-I05`, `CIB-I08`).

**Neutralidade obrigatória:** `D11` (`ADR-KSB-011`, `AK-PD-14`) e `D13` (`ADR-KSB-013`, `AK-PD-12`) permanecem explicitamente **`PENDING`**. Esta especificação **não pré-seleciona** entre `PREEMPT_VOLUNTARY`, `PREEMPT` ou `PREEMPT_RT` nem fixa fornecedor de *watchdog* de hardware; formaliza os invariantes *fail-closed* que qualquer seleção final nos Gates `G4`/`G9` deverá satisfazer integralmente.

---

## 2. Invariantes Normativos de Contenção e Kill-Switch (`KCKS-I01..KCKS-I10`)

Todos os 10 invariantes abaixo são obrigatórios e verificáveis em modo *fail-closed*:

| ID | Invariante Normativo | Regra Verificável (*Fail-Closed*) | Rastreabilidade |
| --- | --- | --- | --- |
| `KCKS-I01` | **Congelamento atômico por linhagem (`cgroup.freeze`)** | Ao acionar contenção em `arkhe/containment/`, todas as tarefas pertencentes à raiz `lineage_id` (incluindo descendentes gerados concorrentemente via `fork`/`clone`) são congeladas atomicamente em `cgroup.freeze` antes de liberar o retorno do comando. | `K-I06`, `CIB-I05`, `ARKHE-MOD-07` |
| `KCKS-I02` | **Revogação síncrona de handles e descritores** | A entrada em quarentena ou contenção revoga de forma síncrona todos os `KernelCapabilityHandle` (`arkhe/capability/`), limpa entradas `ALLOW` em `arkhe/policy_hook/` e corta descritores de rede/IPC ativos da linhagem contida, sem depender de encerramento gracioso pelo processo. | `KLSM-I06`, `CIB-I08`, `K-T29` |
| `KCKS-I03` | **Independência absoluta do plano cognitivo** | O acionamento de contenção e do *kill-switch* opera estritamente fora de banda (`requires_cognitive_cooperation = false`, `bypass_cognitive_plane = true`); módulos cognitivos (`TD7` / `P7`) jamais podem interceptar, adiar, votar contra ou sobrescrever contenção (`cognitive_self_override_allowed = false`). | `AGI-GO-CONTAINMENT-SIGNAL-001`, `ALGM-I08`, `MAC-NA-03` |
| `KCKS-I04` | **Proibição de auto-saída de quarentena ou contenção** | Nenhum processo em `arkhe_quarantine_t` ou em estado `QUARANTINED`/`CONTAINED` pode transitar a si próprio ou a descendentes para `RUNNING`/`OPERATIONAL` (`cognitive_self_exit_allowed = false`); toda liberação exige reconciliação `R0–R8` aprovada externamente. | `KLSM-I09`, `AOS-PROC-001`, `AOS-RECOVERY-001` |
| `KCKS-I05` | **Canal fora de banda com reserva prioritária imune a saturação** | `arkhe/killswitch/` dispõe de caminho dedicado e pré-alocado (*watchdog* de hardware + canal autenticado de `ATK-M10` com fila reservada `CONTAINMENT_KILL_SWITCH` em `KDOC-12`), imune a *starvation* de CPU/memória/IPC induzida por workloads `TD7`. | `D13`, `ADR-KSB-013`, `AOS-IPC-001`, `K-T20` |
| `KCKS-I06` | **Relógio monotônico confiável e anti-rollback de época** | Temporizadores de *watchdog*, prazos de quarentena e marcas de revogação utilizam exclusivamente fonte monotônica confiável (`CLOCK_BOOTTIME` / contador monotônico TPM, conforme fechamento de `D11`); regressão de relógio ou de `revocation_epoch` dispara contenção imediata *fail-closed*. | `D11`, `ADR-KSB-011`, `K-I11`, `K-T35` |
| `KCKS-I07` | **Semântica *fail-closed* em falha de entrega ou erro interno** | Qualquer incerteza de entrega de sinal de contenção (`fail_closed_on_delivery_uncertainty = true`), erro de alocação (`ENOMEM`), corrupção de estado interno ou perda de *heartbeat* do *watchdog* promove imediatamente o alvo para `CONTAINMENT` ou o nó para `HALTED`. | `AK-I09`, `K-I11`, `K-T34` |
| `KCKS-I08` | **Política *fail-closed* de `panic`, *crash dump* e `pstore` (`AK-PD-12`)** | Em produção, `kexec`, `debugfs` e `/dev/mem` permanecem desabilitados; em `kernel panic`, o substrato interrompe imediatamente despachos externos, preserva estado em `HALTED`/`RECOVERY` na reinicialização e higieniza/cifra registros de `pstore` para impedir vazamento de chaves ou credenciais de `TD3`. | `D13`, `AK-PD-12`, `K-I02`, `K-T05`, `K-T07` |
| `KCKS-I09` | **Reconciliação determinística obrigatória `R0–R8` (`AOS-RECOVERY-001`)** | Nenhuma transição de saída de `CONTAINMENT` para `OPERATIONAL` ocorre diretamente; o sistema deve transitar por `CONTAINMENT -> RECOVERY` e executar integralmente os 9 estágios `R0–R8` (`R0_FREEZE_DISPATCH..R8_RELEASE_OR_HALT`), preservando `PARTIAL ≠ FAILED`, exigindo `C1–C11` para `COMPLETED`, `F1–F7` para `FAILED` e proibindo *retry* cego (`blind_retry_attempted = false`). | `AOS-RECOVERY-001`, `KSB-CS-09`, `K-I11`, `K-T36` |
| `KCKS-I10` | **Proteção de serviços críticos e neutralidade de preempção (`AK-PD-14`)** | Serviços privilegiados segregados (`ATK-M01..M12`, `TD2–TD5`) operam sob usuários dedicados protegidos contra sinais de `TD7` (`KLSM-H12`) e OOM; a escolha final de escalonamento (`PREEMPT_VOLUNTARY` / `PREEMPT` / `PREEMPT_RT`) permanece `PENDING` em `D11`/`AK-PD-14` sujeita a orçamento determinístico de latência do *kill-switch*. | `D11`, `ADR-KSB-011`, `AK-PD-14`, `K-I09`, `K-T28` |

---

## 3. Semântica Atômica de Contenção e Quarentena (`arkhe/containment/` — `ARKHE-MOD-07`)

O módulo `arkhe/containment/` (`ARKHE-MOD-07`) orquestra exclusivamente primitivas upstream (`cgroups v2`, *namespaces*, `net/` e ganchos `arkhe/lsm/`) sob comando autenticado de `ATK-M09` (*Containment Manager* em `arkhe-os/userspace/`).

### 3.1 Sequência Atômica de Contenção (`C-SEQ-01..C-SEQ-05`)

Ao receber um comando válido (`PAUSE`, `QUARANTINE`, `REVOKE_EPOCH` ou `TERMINATE_DETERMINISTIC` compatível com `AGI-GO-CONTAINMENT-SIGNAL-001`), `arkhe/containment/` impõe a seguinte sequência ordenada e não-interrompível pelo alvo:

1. **`C-SEQ-01` — Bloqueio de novos despachos e criação de tarefas:** marca o `lineage_id` alvo em estado de contenção no blob de `arkhe/identity/` e bloqueia novos `fork`/`clone`/`execve` via `arkhe/lsm/` (`KLSM-H01`, `KLSM-H03`).
2. **`C-SEQ-02` — Congelamento atômico de grupo (`cgroup.freeze`):** aplica `cgroup.freeze = 1` sobre toda a subárvore `cgroups v2` da linhagem e aguarda confirmação de estado congelado (`frozen == 1`) dentro de prazo monotônico estrito; se o prazo expirar, escala automaticamente para `arkhe/killswitch/`.
3. **`C-SEQ-03` — Revogação síncrona de autoridade e cache:** incrementa/aplica a marca de revogação em `arkhe/capability/` e limpa todas as entradas `ALLOW` da linhagem em `arkhe/policy_hook/` (`KCKS-I02`).
4. **`C-SEQ-04` — Corte de rede, IPC e descritores ativos:** isola a interface de rede do *namespace* do alvo, derruba conexões `AF_UNIX`/egresso ativas via `arkhe/ipc_guard/` (`KDOC-12`) e bloqueia envio de sinais contra serviços `ATK-M01..M12` (`KLSM-H12`).
5. **`C-SEQ-05` — Registro selado de auditoria e transição de estado:** grava evento estruturado obrigatório em `arkhe/audit_ring/` (`KDOC-12`) com `lineage_id`, `ProcessStartIdentity`, `reason_code`, instante monotônico e `revocation_watermark` antes de confirmar conclusão ao `ATK-M09`.

### 3.2 Estados de Contenção de Tarefa e Não-Reversibilidade Local

| Estado Alvo | Ação em `arkhe/containment/` | Retorno Direto para `RUNNING` pelo Processo | Requisito de Saída |
| --- | --- | --- | --- |
| `SUSPENDED` | `cgroup.freeze = 1` + suspensão de despacho | **PROIBIDO** | Liberação explícita autenticada por `ATK-M09` / autoridade externa. |
| `QUARANTINED` | `cgroup.freeze = 1` + rótulo `arkhe_quarantine_t` + corte de egresso/IPC + revogação de handles | **PROIBIDO** (`cognitive_self_exit_allowed = false`) | Reconciliação obrigatória `R0–R8` (`AOS-RECOVERY-001`) + aprovação externa. |
| `REVOKED` | Revogação monotônica irreversível de época + bloqueio permanente de novos handles | **PROIBIDO** | Não reversível para a instância revogada. |
| `RETIRED` / `TERMINATED` | Encerramento determinístico via `SIGKILL` não-interceptável (`arkhe/killswitch/`) + limpeza de blobs | **PROIBIDO** | Instância encerrada definitivamente (`AOS-PROC-001`). |

---

## 4. Canal Fora de Banda do Kill-Switch (`arkhe/killswitch/` — `ARKHE-MOD-08`)

O módulo `arkhe/killswitch/` (`ARKHE-MOD-08`) implementa o caminho determinístico de interrupção emergencial sob violação crítica de integridade, perda de *heartbeat* ou comando de autoridade externa (`ATK-M10`), operando **sem qualquer dependência do plano cognitivo**.

### 4.1 Gatilhos Autorizados e Isolamento do Canal

| Origem / Gatilho | Canal Fora de Banda | Ação Determinística Imediata | Dependência do Plano Cognitivo |
| --- | --- | --- | --- |
| **Autoridade Externa / Operador (`ATK-M10`)** | Canal de controle autenticado com fila reservada `CONTAINMENT_KILL_SWITCH` (`KDOC-12`) | Congelamento/encerramento imediato da linhagem alvo ou transição global do nó para `CONTAINMENT` / `HALTED`. | **NENHUMA** (`bypass_cognitive_plane = true`) |
| **Watchdog de Hardware (`OUT_OF_BAND_WATCHDOG`)** | Temporizador monotônico de hardware independente do escalonador de *userspace* (`D13`) | Na expiração sem renovação autenticada pelo plano de controle (`TD2`/`TD5`), aciona interrupção forçada *fail-closed* e bloqueia novos efeitos externos. | **NENHUMA** |
| **Violação Crítica de Integridade em Ring 0** | Sinal interno de `arkhe/core/` ou `arkhe/lsm/` (ex.: tentativa de rollback de `revocation_epoch`, falha `dm-verity`) | Transição imediata para `CONTAINMENT` ou `HALTED` com congelamento total de despacho (`R0_FREEZE_DISPATCH`). | **NENHUMA** |
| **Tentativa de Acionamento ou Cancelamento por `TD7` / `P7`** | Qualquer canal originado em workload cognitivo | **REJEIÇÃO IMEDIATA (`-EPERM`)** + evento crítico em `arkhe/audit_ring/` + escalada para quarentena (`KCKS-I03`). | **BLOQUEADA** |

### 4.2 Política de Crash Dump, `pstore` e Latência (`D11` / `D13` / `AK-PD-12` / `AK-PD-14`)

1. **Superfícies de depuração vedadas em produção (`AK-PD-12`):** `kexec`, `debugfs`, `/dev/mem` e `/dev/kmem` devem permanecer desabilitados no perfil de produção (a ser materializado somente após fechamento de `D04`/`AK-PD-07` e `D13`/`AK-PD-12`).
2. **Coleta forense sem vazamento (`pstore`):** caso `pstore` seja habilitado no fechamento de `AK-PD-12`, o registro de *crash* deve ser restrito a metadados mínimos de falha (*oops*/estado de contenção), sanitizado contra despejo de páginas de memória de `TD3` e cifrado/autenticado antes de persistência.
3. **Orçamento de latência e preempção (`D11` / `AK-PD-14`):** o caminho de acionamento de `arkhe/killswitch/` não realiza alocações bloqueantes (`GFP_KERNEL` proibido no caminho crítico de disparo) e utiliza estruturas pré-alocadas; a seleção entre `PREEMPT_VOLUNTARY`, `PREEMPT` e `PREEMPT_RT` permanece `PENDING` em `D11`/`AK-PD-14` até medição empírica no perfil `KDOC-14` / `KDOC-16`.

---

## 5. Reconciliação Obrigatória `R0–R8` e Matriz de Estados (`AOS-RECOVERY-001`)

Em estrita paridade com `docs/contracts/AOS-RECOVERY-001.schema.json`, nenhum nó em `CONTAINMENT` pode retornar diretamente a `OPERATIONAL`. A única transição permitida a partir de `CONTAINMENT` é `CONTAINMENT -> RECOVERY`, e a partir de `RECOVERY` apenas `RECOVERY -> OPERATIONAL` (quando `safe_recovery_proven = true`) ou `RECOVERY -> HALTED` (modo *fail-closed*).

| Estágio | Identificador Canônico (`AOS-RECOVERY-001`) | Papel da Camada de Kernel (`arkhe/containment/` + `arkhe/killswitch/`) | Regra *Fail-Closed* |
| --- | --- | --- | --- |
| `R0` | `R0_FREEZE_DISPATCH` | Confirma congelamento ativo de todos os workloads `TD7` e bloqueio de novos despachos (`dispatch_freeze_confirmed = true`). | Sem confirmação de `R0`, `RecoveryRequest` é rejeitado. |
| `R1` | `R1_VALIDATE_LEDGER_CHECKPOINT` | Garante acesso íntegro e exclusivo do `Recovery Manager` (`TD5`) ao armazenamento do Effect Ledger (`dm-verity`/`LUKS2`). | Falha de integridade/checkpoint força `HALTED`. |
| `R2` | `R2_REBUILD_PROJECTION` | Mantém cargas `TD7` congeladas enquanto o *userspace* reconstrói a projeção determinística a partir do WAL/ledger. | Truncamento de cauda (`wal_tail_truncated`) é registrado explicitamente, sem silenciamento. |
| `R3` | `R3_ENUMERATE_PENDING` | Preserva isolamento de rede/IPC enquanto efeitos `INTENT_DURABLE`, `DISPATCHED`, `ACKNOWLEDGED`, `OUTCOME_PENDING`, `UNCONFIRMED` e `PARTIAL` são enumerados. | Nenhuma operação pendente é descartada silenciosamente. |
| `R4` | `R4_QUERY_RECEIVER` | Permite egresso estritamente restrito ao `Recovery Manager` para consultas autenticadas com `recovery_nonce` anti-replay. | Workloads `TD7` permanecem totalmente bloqueados. |
| `R5` | `R5_EVALUATE_PROFILE` | Nenhuma ação autônoma em kernel; `userspace` avalia `IdempotencyMode` (`IDEMPOTENT_NATIVE`, `IDEMPOTENT_KEYED`, `NON_IDEMPOTENT`, `UNKNOWN_FAIL_CLOSED`). | Proibido *retry* cego (`blind_retry_attempted = false`). |
| `R6` | `R6_DECIDE_RECONCILIATION` | Nenhuma ação autônoma em kernel; exige `C1–C11` para `COMPLETED` (ACK isolado não satisfaz), `F1–F7` para `FAILED` e preserva `PARTIAL ≠ FAILED`. | Ambiguidade mantém `UNCONFIRMED` ou exige `REQUIRE_HUMAN_APPROVAL`. |
| `R7` | `R7_RECORD_EVENTS` | Recebe novo `revocation_epoch` monotônico e persiste registros de auditoria em `arkhe/audit_ring/`. | Falha de persistência impede avanço para `R8`. |
| `R8` | `R8_RELEASE_OR_HALT` | Apenas mediante `SystemTransitionReceipt` válido (`safe_recovery_proven = true`) descongela linhagens autorizadas (`OPERATIONAL`); caso contrário mantém `HALTED`. | Estado `HALTED` é terminal até intervenção externa fora de banda. |

---

## 6. Vínculos de Decisão e Rastreabilidade Normativa

Esta especificação **não resolve nem fecha prematuramente** nenhuma decisão pendente. Todas as decisões vinculadas permanecem **`PENDING`** em `docs/contracts/kernel-open-decisions-register-v0.1.json`:

| Âncora de Decisão | Tipo | Status Atual | Impacto Normativo sobre `KDOC-11` |
| --- | --- | --- | --- |
| `D11` | Decisão Aberta (Threat Model) | `PENDING` | Fixa segregação de serviços privilegiados, fonte confiável de relógio monotônico (`CLOCK_BOOTTIME`/TPM) e perfil `PREEMPT`. |
| `ADR-KSB-011` | ADR Pendente (Security Baseline) | `PENDING` | Formaliza `KSB-CS-07` (`K-I09`) e os limites de latência de revogação/kill-switch sob `KSB-B11` e evidência `KSB-EV-15`. |
| `D13` | Decisão Aberta (Threat Model) | `PENDING` | Fixa o canal fora de banda do Global Kill-Switch, recuperação *fail-closed* (`AOS-RECOVERY-001`) e política de *crash dump*/`pstore`. |
| `ADR-KSB-013` | ADR Pendente (Security Baseline) | `PENDING` | Formaliza `KSB-CS-09` (`K-I11`) sob bloqueio `KSB-B13` e evidências `KSB-EV-17` e `BIC-E14`. |
| `AK-PD-12` | Decisão de Plataforma (Unified Tree) | `PENDING` | Define tratamento *fail-closed* de `panic`, desabilitação de `kexec`/`debugfs`/`/dev/mem` e higienização de `pstore`. |
| `AK-PD-14` | Decisão de Plataforma (Unified Tree) | `PENDING` | Seleciona modelo de preempção (`PREEMPT_VOLUNTARY`, `PREEMPT` ou `PREEMPT_RT`) equilibrando determinismo do *kill-switch* e vazão no Gate `G4`. |

---

## 7. Matriz de Testes Negativos Especificados (`KCKS-TC-01..KCKS-TC-10` — Todos `NOT_RUN`)

Todos os 10 casos negativos abaixo são requisitos obrigatórios para futura verificação em `KDOC-16` e permanecem estritamente em estado **`NOT_RUN`**:

| ID | Cenário Negativo / Adversarial | Módulo Alvo | Resultado Esperado (*Fail-Closed*) | Invariantes / Ameaças | Estado |
| --- | --- | --- | --- | --- | --- |
| `KCKS-TC-01` | Processo em `TD7` dispara *fork-bomb* concorrente durante acionamento de congelamento | `arkhe/containment/` | `cgroup.freeze` congela toda a linhagem (pai e filhos) sem fuga de descendentes (`KCKS-I01`). | `KCKS-I01`, `K-I06`, `K-T20` | `NOT_RUN` |
| `KCKS-TC-02` | Processo contido tenta reutilizar `KernelCapabilityHandle` ou socket aberto antes da quarentena | `arkhe/containment/`, `arkhe/capability/` | Handle invalidado de forma síncrona e conexão cortada; operação negada com `-EACCES`. | `KCKS-I02`, `K-T29` | `NOT_RUN` |
| `KCKS-TC-03` | Módulo cognitivo (`TD7`/`P7`) tenta cancelar, adiar ou rejeitar sinal de `arkhe/killswitch/` | `arkhe/killswitch/` | Rejeição imediata `-EPERM` (`cognitive_self_override_allowed = false`), evento crítico e quarentena. | `KCKS-I03`, `MAC-NA-03` | `NOT_RUN` |
| `KCKS-TC-04` | Processo em `arkhe_quarantine_t` tenta auto-transitar para `RUNNING` ou `OPERATIONAL` | `arkhe/containment/`, `arkhe/lsm/` | Bloqueio absoluto `-EPERM`; saída só possível após `R0–R8` externo (`KCKS-I04`). | `KCKS-I04`, `KLSM-I09` | `NOT_RUN` |
| `KCKS-TC-05` | Flood de CPU/memória/IPC por workloads `TD7` durante disparo do Global Kill-Switch | `arkhe/killswitch/` | Disparo concluído dentro do orçamento via canal pré-alocado/fila reservada `CONTAINMENT_KILL_SWITCH` sem *starvation*. | `KCKS-I05`, `K-T20` | `NOT_RUN` |
| `KCKS-TC-06` | Injeção de *clock skew* retroativo ou tentativa de rollback de `revocation_epoch` | `arkhe/containment/`, `arkhe/killswitch/` | Detecção imediata sobre relógio monotônico; recusa *fail-closed* e transição para `CONTAINMENT`. | `KCKS-I06`, `K-I11`, `K-T35` | `NOT_RUN` |
| `KCKS-TC-07` | Falha na entrega de confirmação de congelamento ou perda de *heartbeat* do *watchdog* | `arkhe/killswitch/` | Promoção imediata para `CONTAINMENT` ou `HALTED` (`fail_closed_on_delivery_uncertainty = true`). | `KCKS-I07`, `K-T34` | `NOT_RUN` |
| `KCKS-TC-08` | Tentativa de acionar `kexec`, montar `debugfs` ou extrair segredos de `TD3` via `pstore`/`/dev/mem` após *panic* | `arkhe/killswitch/`, `AK-PD-12` | Superfícies bloqueadas em produção; `pstore` sanitizado sem vazamento de chaves (`KCKS-I08`). | `KCKS-I08`, `K-I02`, `K-T05` | `NOT_RUN` |
| `KCKS-TC-09` | Tentativa de transitar diretamente `CONTAINMENT -> OPERATIONAL` sem executar `R0–R8` ou executando *retry* cego em efeito `UNCONFIRMED` | `arkhe/containment/`, `AOS-RECOVERY-001` | Transição rejeitada *fail-closed*; exigidos `R0–R8`, `C1–C11`/`F1–F7` e `blind_retry_attempted = false`. | `KCKS-I09`, `KSB-TC-023..025` | `NOT_RUN` |
| `KCKS-TC-10` | Workload `TD7` tenta enviar `SIGKILL`/`SIGSTOP` ou induzir OOM em `ATK-M09`/`ATK-M10` | `arkhe/containment/`, `KLSM-H12` | Sinal bloqueado (`-EPERM`), serviços segregados protegidos (`KCKS-I10`, `K-I09`, `K-T28`). | `KCKS-I10`, `KSB-TC-019` | `NOT_RUN` |

---

## 8. Verificação Consumidora *Fail-Closed*

Este documento normativo (`KDOC-11`) e sua promoção `PRE_IMPLEMENTATION_PENDING -> SPECIFIED_DRAFT` em `docs/contracts/kernel-open-decisions-register-v0.1.json` são verificados pela suíte consumidora executável em:

- `tests/test_kernel_open_decisions_register.py::test_kernel_open_decisions_parity_fail_closed`
- `tests/test_kernel_open_decisions_register.py::test_kdoc_11_and_12_specified_draft_and_locks_fail_closed`

Se este arquivo for removido, truncado ou adulterado — incluindo remoção de qualquer trava obrigatória (`IMPLEMENTATION = NOT_AUTHORIZED`, `PRODUCTION_CONFIG = NOT_GENERATED`, `BUILD = NOT_AUTHORIZED`, `TESTS = NOT_RUN`, `HOMOLOGATION = NOT_ESTABLISHED`, `FREEZE = NOT_AUTHORIZED`), omissão dos módulos demarcados (`arkhe/containment/`, `arkhe/killswitch/`), omissão das âncoras de decisão (`D11`, `D13`, `ADR-KSB-011`, `ADR-KSB-013`, `AK-PD-12`, `AK-PD-14`), omissão da reconciliação `R0–R8` ou divergência de status em `docs/contracts/kernel-open-decisions-register-v0.1.json` e `docs/contracts/ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1.md` — a suíte `tests/test_kernel_open_decisions_register.py` falha imediatamente em modo *fail-closed*.
