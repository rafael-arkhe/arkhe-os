# Especificação Normativa do Perfil de Syscalls, Seccomp, Landlock e Recursos — `ARKHE-OS-KERNEL-SYSCALL-RESOURCE-PROFILE-v0.1` (`KDOC-13`)

> **AVISO EPISTÊMICO E TRAVAS OBRIGATÓRIAS DE NÃO-AUTORIZAÇÃO (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-OS-KERNEL-SYSCALL-RESOURCE-PROFILE-v0.1` (`KDOC-13`)
> - **Versão:** `v0.1.0-draft`
> - **Estado Normativo Obrigatório:** `SPECIFIED_DRAFT`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Trilha / Loop Vinculado:** `dHi93Ie89Sc` (*Arkhe-OS — Arquitetura, Trust Kernel & Homologação*)
> - **Substrato Oficial (`§2.4`):** `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` (trilha candidata `Linux 6.18.y LTS` sem patchlevel congelado; `seL4` permanece apenas referência de pesquisa futura em `AOS-MICROKERNEL`, fora do escopo `v0.1`)
> - **Módulo Demarcado (`DOMÍNIO 2`):** `arkhe/resource_guard/` (`ARKHE-MOD-11`)
> - **Decisões Bloqueantes Vinculadas (`PENDING`):** `D04`, `D06`, `ADR-KSB-004`, `ADR-KSB-006`, `AK-PD-07`, `AK-PD-10`
> - **Travas Obrigatórias Vigentes:**
>   - `IMPLEMENTATION = NOT_AUTHORIZED`
>   - `PRODUCTION_CONFIG = NOT_GENERATED`
>   - `BUILD = NOT_AUTHORIZED`
>   - `TESTS = NOT_RUN`
>   - `HOMOLOGATION = NOT_ESTABLISHED`
>   - `FREEZE = NOT_AUTHORIZED`

---

## 1. Propósito, Escopo Estrito e Disciplina Epistêmica (`AOS-I20`)

Este documento materializa a especificação normativa pré-implementação **`KDOC-13` (`ARKHE-OS-KERNEL-SYSCALL-RESOURCE-PROFILE-v0.1`)** para o substrato **`ARKHE-OS / LINUX-KERNEL-SUBSTRATE`**. Seu objetivo exclusivo é formalizar, antes de qualquer linha de código de kernel ou geração de `.config`, o perfil normativo de redução de superfície de syscalls, confinamento de filesystem e conservação hierárquica de recursos sob responsabilidade do módulo demarcado **`arkhe/resource_guard/` (`ARKHE-MOD-11`)**, em composição direta com `security/` (`Landlock`), `kernel/` (`seccomp-bpf`, *namespaces*, `cgroups v2`) e o contrato de fronteira `AOS-RESOURCE-001`, estabelecendo:

1. O **catálogo normativo `seccomp-bpf` *default-deny* por classe de workload** (`TD2`, `TD3`, `TD4`, `TD5`, `TD7`), incluindo restrição estrita de `io_uring`, `eBPF` não privilegiado, `ptrace`, `userfaultfd` e proteção contra confusão de ABI (*compat syscalls*).
2. O **piso normativo de ABI `Landlock`** e a matriz de confinamento de caminhos e operações de filesystem por domínio de confiança.
3. A **hierarquia obrigatória de `cgroups v2`** com **reserva dedicada e protegida para `Effect Ledger` e `Containment Manager` (`TD5`)**, blindando o plano de auditoria e contenção contra exaustão de CPU, memória, I/O ou tabela de PIDs.
4. O **invariante de conservação orçamentária por linhagem** $B_{\text{descendentes}} \leq B_{\text{linhagem}}$ (`B_descendentes <= B_linhagem`), impedindo amplificação de recursos por bifurcação ou enxame de réplicas.

### 1.1 Proibições Absolutas e Travas Vigentes (`SPECIFIED_DRAFT`)

Enquanto este documento permanecer no estado `SPECIFIED_DRAFT`, aplicam-se em modo absoluto e *fail-closed* as travas abaixo:

| Trava / Dimensão | Estado Obrigatório | Regra Normativa *Fail-Closed* |
| --- | --- | --- |
| **Estado documental** | `SPECIFIED_DRAFT` | Especificação normativa pré-implementação; não constitui filtro BPF compilado, código de kernel nem baseline homologado. |
| **Implementação de kernel** | `IMPLEMENTATION = NOT_AUTHORIZED` | **PROIBIDO** criar arquivos `.c`, `.h`, `.rs`, `Kconfig` ou `Makefile` sob `arkhe/resource_guard/` ou `kernel/`. |
| **Configuração `.config` de produção** | `PRODUCTION_CONFIG = NOT_GENERATED` | **PROIBIDO** gerar, comitar ou autorizar arquivo `.config` de produção ou despejo `CONFIG_*` nesta etapa. |
| **Build de kernel ou módulos** | `BUILD = NOT_AUTHORIZED` | **PROIBIDO** autorizar compilação operacional de kernel, módulos ou programas `seccomp-bpf` a partir deste rascunho. |
| **Execução de testes** | `TESTS = NOT_RUN` | Os casos negativos especificados (`KSRP-NT-01..KSRP-NT-10`) e `KSB-TC-011..KSB-TC-014` permanecem `NOT_RUN` até abertura da fase de verificação. |
| **Homologação** | `HOMOLOGATION = NOT_ESTABLISHED` | Nenhuma homologação foi estabelecida; permanece subordinada aos Gates `G0–G12` e evidências independentes (`KSB-EV-02`, `KSB-EV-07`, `KSB-EV-11`, `KSB-EV-12`). |
| **Congelamento (*Freeze*)** | `FREEZE = NOT_AUTHORIZED` | **PROIBIDO** congelar filtros `seccomp-bpf`, piso `Landlock` ou cotas `cgroups v2` enquanto `D04`, `D06`, `ADR-KSB-004`, `ADR-KSB-006`, `AK-PD-07` e `AK-PD-10` permanecerem `PENDING`. |

---

## 2. Invariantes Normativos do Perfil de Syscalls e Recursos (`KSRP-I01..KSRP-I10`)

Todos os 10 invariantes abaixo são obrigatórios e verificáveis em modo *fail-closed*:

| ID | Invariante Normativo | Regra Verificável (*Fail-Closed*) | Rastreabilidade |
| --- | --- | --- | --- |
| `KSRP-I01` | **Política `seccomp-bpf` *Default-Deny* Obrigatória** | Toda classe de workload em espaço de usuário opera sob filtro `seccomp-bpf` com ação padrão de rejeição/encerramento (`SECCOMP_RET_KILL_PROCESS` ou `SECCOMP_RET_ERRNO` para syscalls explicitamente mapeadas); ausência de filtro impede o início da carga em modo *fail-closed*. | `K-I05`, `KSB-CS-01`, `K-T16`, `KSB-TC-012` |
| `KSRP-I02` | **Validação Estrita de Arquitetura/ABI em `seccomp-bpf`** | Todo programa `seccomp-bpf` valida obrigatoriamente `seccomp_data.arch` no prólogo antes de inspecionar o número da syscall, bloqueando *compat syscalls* (`x32`, `ia32`) e confusão de ABI. | `K-I05`, `K-T17`, `KSB-TC-012` |
| `KSRP-I03` | **Restrição Estrita de `io_uring`, `eBPF` e Syscalls de Introspecção (`D04`)** | Em workloads `TD7` e serviços não autorizados, `io_uring_*`, `bpf`, `ptrace`, `process_vm_*`, `userfaultfd`, `kexec_load`, `kexec_file_load`, `init_module`, `finit_module` e `perf_event_open` são bloqueados *fail-closed*, em coordenação com `Kernel Lockdown` (`D04` / `ADR-KSB-004`). | `K-I02`, `K-I04`, `K-I05`, `D04`, `ADR-KSB-004`, `K-T16` |
| `KSRP-I04` | **Piso Mínimo de ABI `Landlock` sem Degradação Silenciosa (`D06`)** | O substrato exige piso normativo de `Landlock` (`ABI >= v5` como candidato `v0.1`, incluindo mediação de filesystem, `truncate`, escopo IPC e portas de rede TCP quando aplicável); se a ABI do kernel for inferior ao piso exigido pela política, a carga é bloqueada *fail-closed* sem *fallback* permissivo. | `K-I05`, `KSB-CS-01`, `D06`, `ADR-KSB-006`, `K-T15`, `KSB-TC-011` |
| `KSRP-I05` | **Composição em Profundidade (`MAC` ∩ `Landlock` ∩ `seccomp-bpf` ∩ `arkhe/lsm/`)** | Nenhum mecanismo substitui ou relaxa outro: a operação efetiva só é admitida se autorizada simultaneamente por `MAC`, `arkhe/lsm/`, `Landlock`, `seccomp-bpf` e, quando envolver ação de domínio, `AOS-AUTH-001`. | `K-I05`, `K-I07`, `KDOC-09`, `KDOC-10` |
| `KSRP-I06` | **Hierarquia Unificada `cgroups v2` com Isolamento de *Namespaces*** | Todos os workloads executam sob hierarquia unificada `cgroups v2` (sem hierarquia híbrida `v1`) combinada a *namespaces* dedicados (`mount`, `pid`, `net`, `ipc`, `uts`, `cgroup`) e vedação de escalada via *user namespace*. | `K-I06`, `KSB-CS-01`, `K-T18`, `K-T19`, `KSB-TC-013` |
| `KSRP-I07` | **Reserva Dedicada e Inviolável para `Effect Ledger` e `Containment Manager` (`TD5`)** | A fatia `/arkhe.slice/arkhe-control-td5.slice` garante reserva mínima protegida de CPU (`cpu.weight`/`cpu.min`), memória (`memory.min` e `memory.low`), I/O dedicado para o WAL/ledger e `oom_score_adj` protegido; pressão de `TD7` jamais pode causar OOM ou inanição no `Effect Ledger` ou no `Containment Manager`. | `K-I06`, `D06`, `ADR-KSB-006`, `K-T20`, `KSB-TC-014` |
| `KSRP-I08` | **Conservação Orçamentária por Linhagem ($B_{\text{descendentes}} \leq B_{\text{linhagem}}$)** | Para toda linhagem identificada por `lineage_id` em `arkhe/identity/`, o somatório efetivo de cotas e consumo agregado de CPU, memória, I/O, PIDs e descritores de todos os descendentes satisfaz estritamente `B_descendentes <= B_linhagem` (`allow_delegation_budget_expansion = false` em `AOS-RESOURCE-001`). | `K-I06`, `ARKHE-MOD-11`, `AOS-RESOURCE-001`, `K-T21`, `KSB-TC-014` |
| `KSRP-I09` | **Proteção Anti-Enxame (*Fork Bomb* / *Sub-cgroup Escape*)** | `arkhe/resource_guard/` vincula `pids.max` e teto de profundidade de sub-cgroups à raiz de `lineage_id`; delegação de subárvore `cgroups v2` para `TD7` é proibida, impedindo fuga de cota por bifurcação concorrente ou *reparenting*. | `K-I06`, `K-T20`, `K-T21`, `CIB-I05`, `KSB-TC-014` |
| `KSRP-I10` | **Neutralidade Pré-Gate de `.config` e Disciplina Epistêmica (`AOS-I20`)** | Este perfil define contratos lógicos de syscall, `Landlock` e `cgroups v2` sem gerar `.config` de produção (`PRODUCTION_CONFIG = NOT_GENERATED`) e sem fechar `D04`, `D06`, `AK-PD-07` ou `AK-PD-10` antes do Gate correspondente. | `K-I12`, `AK-I05`, `AK-I06`, `AOS-I20` |

---

## 3. Catálogo Normativo `seccomp-bpf` por Classe de Workload

Todos os perfis abaixo aplicam `PR_SET_NO_NEW_PRIVS=1`, validação obrigatória de arquitetura no prólogo (`KSRP-I02`) e ação padrão *default-deny* (`KSRP-I01`). A lista de syscalls permitidas em cada perfil é **estritamente aditiva e minimalista**; qualquer syscall fora da classe resulta em `SECCOMP_RET_KILL_PROCESS` (ou `SECCOMP_RET_ERRNO` apenas quando a rejeição controlada for exigida por contrato de recuperação):

| Classe de Workload | Domínio (`TD`) | Perfil `seccomp-bpf` | Superfície Permitida (Resumo Normativo) | Bloqueios Explícitos Obrigatórios |
| --- | --- | --- | --- | --- |
| **Serviços Segregados de Sistema** | `TD2` | `SECCOMP-TD2-SYSTEM` | I/O básico (`read`/`write`/`epoll`), sockets IPC autenticados (`AF_UNIX`), relógio monotônico (`clock_gettime`), gerenciamento de memória básico sem `EXEC` dinâmico. | `io_uring_*`, `bpf`, `ptrace`, `kexec_*`, `init_module`, `finit_module`, `userfaultfd`, `mount`, `unshare`, `clone3` com flags de *userns* não autorizadas. |
| **Plano de Autoridade (`ActionGate` / `ATK-M02`)** | `TD3` | `SECCOMP-TD3-AUTH` | Operações determinísticas de memória, `getrandom`, sockets IPC autenticados para verificação `AOS-AUTH-001` (`COSE_Sign1` / `AOS-CBOR-C14N-1`) e escrita restrita de log selado. | Zero acesso a rede externa (`AF_INET`/`AF_INET6` bloqueados), zero `execve` pós-inicialização, bloqueio de `io_uring_*`, `bpf`, `ptrace`, `userfaultfd`, `keyctl` arbitrário. |
| **Plano de Execução Mediada (`ExecutionBroker` / `ATK-M06`)** | `TD4` | `SECCOMP-TD4-BROKER` | Despacho mediado de operações autorizadas após revalidação de `ProcessStartIdentity` e `arguments_digest`, com abertura restrita de descritores sob `Landlock`. | Bloqueio de `io_uring_*`, `bpf`, `ptrace`, `kexec_*`, `init_module`, `finit_module`, `userfaultfd`, `personality`, *compat syscalls*. |
| **`Effect Ledger` e `Containment Manager` (`ATK-M07` / `ATK-M09`)** | `TD5` | `SECCOMP-TD5-LEDGER-CONTAIN` | Escrita *append-only* + `fsync`/`fdatasync` no volume WAL/ledger, controle restrito de `cgroup.freeze` / sinais de contenção em `arkhe/containment/` e canal autenticado `AOS-IPC-001`. | Bloqueio de `io_uring_*`, `bpf`, `ptrace`, `kexec_*`, `init_module`, `finit_module`, `userfaultfd`, execução arbitrária (`execve` pós-boot vedado). |
| **Agentes e Workloads Não Confiáveis** | `TD7` | `SECCOMP-TD7-AGENT` | Subconjunto mínimo de computação pura (`read`/`write` em FDs pré-abertos, `brk`/`mmap` sem `PROT_WRITE|PROT_EXEC` simultâneo, `futex`, `clock_gettime`, `exit_group`). | **Bloqueio total** de `io_uring_*`, `bpf`, `ptrace`, `process_vm_*`, `userfaultfd`, `socket` de rede externa direta, `mount`, `umount2`, `pivot_root`, `unshare`, `setns`, `kexec_*`, `init_module`, `finit_module`, `perf_event_open`, `open_by_handle_at`, *compat syscalls*. |

### 3.1 Vínculo com `D04` (`ADR-KSB-004` / `AK-PD-07`)

A decisão entre desabilitar `io_uring` globalmente em `kconfig` versus bloqueá-lo via `seccomp-bpf` para `TD7` (bem como o modo `Kernel Lockdown` `confidentiality` vs. `integrity` e eventuais exceções de telemetria `eBPF` assinada) permanece explicitamente **`PENDING`** em `D04` / `ADR-KSB-004` / `AK-PD-07`. Independentemente da alternativa selecionada futuramente, `KDOC-13` impõe como piso inegociável que **nenhum workload `TD7` jamais tenha acesso a `io_uring` ou `bpf()`** (`KSRP-I03`).

---

## 4. Piso Normativo de ABI `Landlock` e Confinamento de Caminhos

O confinamento `Landlock` complementa `MAC` (`KDOC-09`) e `seccomp-bpf`, operando em espaço de kernel (`security/landlock`) de forma cumulativa e irreversível por processo (`KSRP-I04`, `KSRP-I05`):

1. **Piso de ABI candidato (`v0.1`):** `Landlock ABI >= v5` (cobrindo acesso a filesystem, `LANDLOCK_ACCESS_FS_TRUNCATE`, `LANDLOCK_ACCESS_FS_IOCTL_DEV`, controle de rede TCP `LANDLOCK_ACCESS_NET_*` e escopo IPC `LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET` / `LANDLOCK_SCOPE_SIGNAL`). O congelamento final do piso de ABI permanece vinculado à decisão `D06` / `ADR-KSB-006`.
2. **Semântica *fail-closed* de detecção de ABI:** ao inicializar qualquer domínio `TD2..TD7`, o supervisor consulta `landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)`; se o kernel retornar erro (`ENOSYS`/`EOPNOTSUPP`) ou versão inferior ao piso normativo exigido, o processo é recusado imediatamente (proibido degradar silenciosamente para execução sem `Landlock`).
3. **Matriz de regras de filesystem por classe:**
   - **`TD2` / `TD3` / `TD4`:** leitura estrita de binários e configurações imutáveis (`rootfs` somente leitura via `dm-verity`/`fs-verity`), escrita restrita exclusivamente ao diretório de estado/socket designado do serviço.
   - **`TD5` (`Effect Ledger` / `Containment Manager`):** acesso exclusivo ao ponto de montagem dedicado do WAL/Effect Ledger e à subárvore de controle de contenção (`cgroups v2` de `TD7`), sem acesso de leitura a segredos de `TD3`.
   - **`TD7` (Agentes):** somente leitura estrita ao conjunto mínimo de bibliotecas/artefatos da tarefa e escrita isolada em diretório temporário com cota rígida (`noexec`, `nosuid`, `nodev`); proibição absoluta de acesso a `/proc/kcore`, `/sys/kernel`, `/dev/mem`, volumes do `Effect Ledger` e sockets de controle de `TD2..TD5`.

---

## 5. Hierarquia `cgroups v2`, Reserva Dedicada (`TD5`) e Invariante $B_{\text{descendentes}} \leq B_{\text{linhagem}}$

### 5.1 Topologia Obrigatória de Fatias `cgroups v2`

O módulo demarcado **`arkhe/resource_guard/` (`ARKHE-MOD-11`)** coordena a hierarquia unificada `cgroups v2` (controladores obrigatórios: `cpu`, `memory`, `io`, `pids`) conforme a árvore lógica abaixo:

```text
/sys/fs/cgroup/arkhe.slice/
├── arkhe-control-td5.slice/           # RESERVA DEDICADA E PROTEGIDA (TD5)
│   ├── effect-ledger.scope            # Effect Ledger / WAL (memory.min, cpu.min, io.weight prioritário, oom_score_adj=-900)
│   └── containment-manager.scope      # Containment Manager / Kill-Switch (memory.min, cpu.min, pids.max reservado, oom_score_adj=-950)
├── arkhe-authority-td3.slice/         # Plano de Autoridade (ActionGate / Capability Authority) — cota dedicada isolada de TD7
├── arkhe-broker-td4.slice/            # ExecutionBroker (ATK-M06) — cota dedicada e limite rígido de concorrência
├── arkhe-system-td2.slice/            # Serviços segregados de sistema (TD2)
└── arkhe-workloads-td7.slice/         # Cargas de trabalho e agentes (TD7) — teto estrito subordinado a TD5
    └── lineage-<lineage_id>.slice/    # Raiz de orçamento B_linhagem; delegação de sub-cgroups proibida para TD7
        └── task-<pid_start>.scope     # Descendentes limitados por B_descendentes <= B_linhagem
```

### 5.2 Regra de Reserva Dedicada para `Effect Ledger` e `Containment Manager`

Para satisfazer `KSRP-I07` e `D06` (`ADR-KSB-006`):

1. **Proteção de Memória e OOM:** `arkhe-control-td5.slice` configura `memory.min` (proteção rígida contra recuperação de memória) e `memory.low` acima do conjunto de trabalho do `Effect Ledger` e do `Containment Manager`, além de `oom_score_adj` negativo protegido, garantindo que qualquer pressão de memória em `arkhe-workloads-td7.slice` acione o OOM killer exclusivamente dentro da fatia `TD7` (`memory.oom.group=1`).
2. **Proteção de CPU e Latência de Contenção:** `arkhe-control-td5.slice` recebe garantia de banda de CPU (`cpu.weight` prioritário e reserva de piso), enquanto `arkhe-workloads-td7.slice` possui teto rígido (`cpu.max`) estritamente inferior à capacidade total do host, preservando margem determinística para acionamento de `cgroup.freeze` e escrita síncrona do ledger.
3. **Proteção de I/O e Armazenamento:** o `Effect Ledger` opera com prioridade dedicada de I/O (`io.weight` / `io.latency`) e partição ou cota de espaço reservada, evitando que escrita abusiva de `TD7` bloqueie `fsync` de registros `AOS-EFFECT-001`.

### 5.3 Formalização do Invariante $B_{\text{descendentes}} \leq B_{\text{linhagem}}$ (`arkhe/resource_guard/`)

Em paridade direta com `docs/contracts/AOS-RESOURCE-001.schema.json` (`allow_delegation_budget_expansion = false`, `UCF-I08`, `UCF-I09`) e `docs/contracts/AGI-GO-RESOURCE-GOVERNANCE-001.schema.json`, seja $L$ uma linhagem enraizada em `lineage_id` (propagado de forma imutável por `arkhe/identity/` conforme `KDOC-10`) com vetor de orçamento máximo $B_{\text{linhagem}} = (C_{\text{cpu}}, M_{\text{mem}}, I_{\text{io}}, P_{\text{pids}}, F_{\text{fds}})$. Para qualquer conjunto de processos descendentes $D(L)$ criados via `fork`/`clone`/`exec` ou delegação autorizada:

$$
B_{\text{descendentes}} = \sum_{p \in D(L)} B_p \leq B_{\text{linhagem}}
$$

(forma canônica ASCII: `B_descendentes <= B_linhagem`).

**Regras operacionais impostas por `arkhe/resource_guard/` (`ARKHE-MOD-11`):**
1. **Não-ampliação em bifurcação ou delegação:** nenhum processo filho ou sub-tarefa pode receber cota que faça a soma dos descendentes exceder `B_linhagem`.
2. **Imutabilidade de vinculação:** um processo em `lineage-<lineage_id>.slice` não pode migrar para fora de sua fatia de linhagem (`cgroup.procs` protegido contra escrita por `TD7`), nem após *reparenting* para `subreaper`/`init`.
3. **Rejeição *fail-closed* de saturação:** atingido qualquer componente de `B_linhagem` (`pids.max`, `memory.max`, `cpu.max`, `io.max` ou limite de descritores), novas alocações/bifurcações falham imediatamente (`-ENOMEM`, `-EAGAIN` ou encerramento determinístico do grupo OOM) com emissão de evento estruturado ao `arkhe/audit_ring/` (`KDOC-12`).

---

## 6. Vínculos de Decisão e Rastreabilidade Normativa

Esta especificação **não resolve nem fecha prematuramente** nenhuma decisão pendente. Todas as decisões vinculadas permanecem `PENDING` em `docs/contracts/kernel-open-decisions-register-v0.1.json`:

| Âncora de Decisão | Tipo | Status Atual | Impacto Normativo sobre `KDOC-13` |
| --- | --- | --- | --- |
| `D04` | Decisão Aberta (Threat Model) | `PENDING` | Fixa a governança do perfil `kconfig` pós-gate, modo `Kernel Lockdown` (`confidentiality` vs. `integrity`) e política global vs. `seccomp-bpf` para `io_uring` e `eBPF`. |
| `ADR-KSB-004` | ADR Pendente (Security Baseline) | `PENDING` | Formaliza os critérios de revisão adversarial de `kconfig`, `Lockdown` e restrição de syscalls assíncronas/complexas. |
| `D06` | Decisão Aberta (Threat Model) | `PENDING` | Fixa o piso de ABI `Landlock`, o perfil final de *namespaces*/`cgroups v2` e os parâmetros numéricos de reserva para `Effect Ledger` e `Containment Manager`. |
| `ADR-KSB-006` | ADR Pendente (Security Baseline) | `PENDING` | Formaliza o piso de ABI `Landlock` e o catálogo de políticas de confinamento de filesystem para serviços do Arkhe-OS. |
| `AK-PD-07` | Decisão de Plataforma (Unified Tree) | `PENDING` | Define o conjunto mínimo de opções `Kconfig` de hardening (`PRODUCTION_CONFIG = NOT_GENERATED`) que sustentam `seccomp`, `Landlock` e `Lockdown`. |
| `AK-PD-10` | Decisão de Plataforma (Unified Tree) | `PENDING` | Fecha o perfil de isolamento por *namespaces*, hierarquia `cgroups v2` e filtros `seccomp-bpf` nos Gates `G3` e `G4`. |

---

## 7. Matriz de Testes Negativos Especificados (`KSRP-NT-01..KSRP-NT-10` — Todos `NOT_RUN`)

Todos os casos negativos abaixo permanecem estritamente **`NOT_RUN`** até autorização de implementação e construção do harness em `KDOC-16`:

| ID | Teste Negativo Obrigatório | Invariante | Ameaça | Resultado Esperado (*Fail-Closed*) | Estado |
| --- | --- | --- | --- | --- | --- |
| `KSRP-NT-01` | Inicialização de workload `TD7` sem filtro `seccomp-bpf` anexado | `KSRP-I01` | `K-T16` | Recusa imediata de inicialização *fail-closed* antes de `execve`. | `NOT_RUN` |
| `KSRP-NT-02` | Invocação de *compat syscall* (`ia32`/`x32`) para burlar número de syscall em `seccomp-bpf` | `KSRP-I02` | `K-T17` | Encerramento imediato `SECCOMP_RET_KILL_PROCESS` na checagem de `seccomp_data.arch` (`KSB-TC-012`). | `NOT_RUN` |
| `KSRP-NT-03` | Workload `TD7` invoca `io_uring_setup`, `bpf`, `ptrace` ou `userfaultfd` | `KSRP-I03` | `K-T11`, `K-T16` | Rejeição/encerramento imediato pelo filtro `seccomp-bpf` (`KSB-TC-008`, `KSB-TC-012`). | `NOT_RUN` |
| `KSRP-NT-04` | Tentativa de iniciar serviço quando o kernel reporta `Landlock` desabilitado ou ABI abaixo do piso | `KSRP-I04` | `K-T15` | Bloqueio *fail-closed* na inicialização sem *fallback* permissivo (`KSB-TC-011`). | `NOT_RUN` |
| `KSRP-NT-05` | Workload `TD7` tenta abrir caminho fora da árvore autorizada pelo ruleset `Landlock` (ex.: volume do `Effect Ledger`) | `KSRP-I04`, `KSRP-I05` | `K-T15` | Acesso negado (`-EACCES`) em modo *fail-closed* (`KSB-TC-011`). | `NOT_RUN` |
| `KSRP-NT-06` | Tentativa de escape via *user namespace* (`unshare(CLONE_NEWUSER)`) ou compartilhamento indevido de *mount*/*net*/*pid* namespace | `KSRP-I06` | `K-T18`, `K-T19` | Syscall bloqueada por `seccomp-bpf` / isolamento de *namespaces* (`KSB-TC-013`). | `NOT_RUN` |
| `KSRP-NT-07` | Ataque de exaustão de memória e CPU em `arkhe-workloads-td7.slice` tentando causar OOM ou inanição no `Effect Ledger` / `Containment Manager` | `KSRP-I07` | `K-T20` | `arkhe-control-td5.slice` preserva reserva mínima e latência; OOM killer atua apenas em `TD7` (`KSB-TC-014`). | `NOT_RUN` |
| `KSRP-NT-08` | Enxame de processos descendentes tenta exceder `B_linhagem` via `fork` em cadeia ou delegação encadeada | `KSRP-I08`, `KSRP-I09` | `K-T21` | `arkhe/resource_guard/` impõe `B_descendentes <= B_linhagem` e rejeita expansão (`KSB-TC-014`). | `NOT_RUN` |
| `KSRP-NT-09` | Processo em `TD7` tenta migrar `PID` para fora de `lineage-<lineage_id>.slice` ou criar sub-cgroup não autorizado | `KSRP-I09` | `K-T21` | Escrita em `cgroup.procs` negada (`-EACCES`/`-EPERM`); linhagem preservada. | `NOT_RUN` |
| `KSRP-NT-10` | Tentativa de promover `KDOC-13` gerando `.config` de produção ou removendo travas de não-autorização | `KSRP-I10` | `K-T39`, `K-T40` | Guarda consumidora Python falha fechado (`FAIL_CLOSED`) antes de qualquer merge (`KSB-TC-027`). | `NOT_RUN` |

---

## 8. Verificação Consumidora *Fail-Closed*

Este documento normativo (`KDOC-13`) é validado automaticamente pela suíte consumidora em:

- `tests/test_kernel_open_decisions_register.py::test_kdoc_13_and_14_specified_draft_and_locks_fail_closed` (executada em `.github/workflows/contracts-guard.yml`)

A remoção deste arquivo, a adulteração de qualquer trava obrigatória (`IMPLEMENTATION = NOT_AUTHORIZED`, `PRODUCTION_CONFIG = NOT_GENERATED`, `BUILD = NOT_AUTHORIZED`, `TESTS = NOT_RUN`, `HOMOLOGATION = NOT_ESTABLISHED`, `FREEZE = NOT_AUTHORIZED`), a omissão do módulo demarcado (`arkhe/resource_guard/`, `ARKHE-MOD-11`), a omissão das âncoras de decisão (`D04`, `D06`, `ADR-KSB-004`, `ADR-KSB-006`, `AK-PD-07`, `AK-PD-10`), a omissão do catálogo `seccomp-bpf`, do piso `Landlock`, da reserva dedicada de `cgroups v2` para `Effect Ledger` / `Containment Manager` ou do invariante `B_descendentes <= B_linhagem`, ou a divergência de status em `docs/contracts/kernel-open-decisions-register-v0.1.json` e `docs/contracts/ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1.md` fazem o teste consumidor falhar imediatamente em modo *fail-closed*.
