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

Este documento materializa a especificação normativa pré-implementação **`KDOC-13` (`ARKHE-OS-KERNEL-SYSCALL-RESOURCE-PROFILE-v0.1`)** para o substrato **`ARKHE-OS / LINUX-KERNEL-SUBSTRATE`**, mantendo separação estrita de escopo em relação a `KDOC-14` (`ARKHE-OS-KERNEL-PLATFORM-REFERENCE-PROFILE-v0.1`), publicado em documento próprio (`docs/contracts/ARKHE-OS-KERNEL-PLATFORM-REFERENCE-PROFILE-v0.1.md`). Seu objetivo exclusivo é formalizar, antes de qualquer linha de código de kernel ou geração de arquivo `.config`, o contrato de redução de superfície de chamadas de sistema e de conservação hierárquica de recursos do módulo **`arkhe/resource_guard/` (`ARKHE-MOD-11`)** em composição com `seccomp-bpf`, `Landlock`, *namespaces* e `cgroups v2`, estabelecendo:

1. O **catálogo normativo de filtros `seccomp-bpf` *default-deny*** por domínio de confiança (`TD2`..`TD7`), com verificação estrita de ABI/arquitetura e restrição severa de superfícies complexas (`io_uring`, `eBPF` não privilegiado, `ptrace`, `userfaultfd`, `kexec_load`).
2. O **perfil de confinamento `Landlock` e isolamento de *namespaces*** em composição aditiva com `MAC` (`KDOC-09`) e `arkhe/identity/` (`KDOC-10`), mantendo aberto o piso final de ABI e a seleção `kconfig` sob `D04` e `D06`.
3. A **hierarquia `cgroups v2` e a conservação linear de orçamento por linhagem** ($B_{\text{descendentes}} \leq B_{\text{linhagem}}$, forma canônica ASCII `B_descendentes <= B_linhagem`), em paridade com `AOS-RESOURCE-001` e `AGI-GO-RESOURCE-GOVERNANCE-001` (`AGI-GO-I05`), com **reserva mínima garantida** de CPU, memória e disco para `TD5` (`Effect Ledger`/WAL e `Containment Manager`).

### 1.1 Proibições Absolutas e Travas Vigentes (`SPECIFIED_DRAFT`)

Enquanto este documento permanecer no estado `SPECIFIED_DRAFT`, aplicam-se em modo absoluto e *fail-closed* as travas abaixo:

| Trava / Dimensão | Estado Obrigatório | Regra Normativa *Fail-Closed* |
| --- | --- | --- |
| **Estado documental** | `SPECIFIED_DRAFT` | Especificação normativa pré-implementação; não constitui filtro BPF compilado, unidade `systemd`/cgroup de produção nem baseline homologado. |
| **Implementação de kernel** | `IMPLEMENTATION = NOT_AUTHORIZED` | **PROIBIDO** criar arquivos `.c`, `.h`, `.rs`, `Kconfig` ou `Makefile` sob `arkhe/resource_guard/`, `kernel/` ou `security/`. |
| **Configuração `.config` de produção** | `PRODUCTION_CONFIG = NOT_GENERATED` | **PROIBIDO** gerar, comitar ou autorizar arquivo `.config` de kernel de produção nesta etapa (`D04` / `AK-PD-07` permanecem `PENDING`). |
| **Build de kernel ou módulos** | `BUILD = NOT_AUTHORIZED` | **PROIBIDO** autorizar compilação operacional de kernel, módulos ou perfis executáveis a partir deste rascunho. |
| **Execução de testes** | `TESTS = NOT_RUN` | Os testes negativos especificados (`SRP-NT-01..SRP-NT-10`) e `KSB-TC-004..005`, `KSB-TC-008..014` permanecem `NOT_RUN` até abertura da fase de verificação (`KDOC-16`). |
| **Homologação** | `HOMOLOGATION = NOT_ESTABLISHED` | Nenhuma homologação foi estabelecida; permanece subordinada aos Gates `G0–G12` e evidências independentes (`KSB-EV-02`, `KSB-EV-07`, `KSB-EV-11`, `KSB-EV-12`). |
| **Congelamento (*Freeze*)** | `FREEZE = NOT_AUTHORIZED` | **PROIBIDO** congelar este perfil ou pré-selecionar alternativas de `D04`, `D06`, `ADR-KSB-004`, `ADR-KSB-006`, `AK-PD-07` ou `AK-PD-10` enquanto permanecerem `PENDING`. |

---

## 2. Invariantes Normativos do Perfil de Syscalls e Recursos (`SRP-I01..SRP-I10`)

Todos os 10 invariantes abaixo são obrigatórios e verificáveis em modo *fail-closed*:

| ID | Invariante Normativo | Regra Verificável (*Fail-Closed*) | Rastreabilidade |
| --- | --- | --- | --- |
| `SRP-I01` | **Filtro `seccomp-bpf` *Default-Deny* e Verificação Estrita de ABI** | Todo processo em `TD2`..`TD7` executa com `PR_SET_NO_NEW_PRIVS=1` irreversível e filtro `seccomp-bpf` em lista de permissão (*allowlist*) *default-deny*, validando `AUDIT_ARCH_*` no prólogo para bloquear confusão de ABI (*compat syscall*). | `K-I05`, `KSB-CS-01`, `K-T16`, `K-T17`, `KSB-TC-012` |
| `SRP-I02` | **Bloqueio de Superfícies Complexas (`io_uring`, `eBPF` Não Privilegiado e Introspecção)** | Workloads `TD7` são proibidos por padrão de invocar `io_uring_setup`/`io_uring_enter`/`io_uring_register`, `bpf()`, `ptrace`, `process_vm_readv`/`writev`, `userfaultfd`, `perf_event_open`, `kexec_load`/`kexec_file_load` e carregamento de módulos (`init_module`/`finit_module`), preservando `D04` aberto para o perfil global pós-gate. | `K-I02`, `K-I04`, `K-I05`, `D04`, `ADR-KSB-004`, `K-T08`, `K-T11`, `K-T16` |
| `SRP-I03` | **Confinamento Aditivo `Landlock` com Piso de ABI Declarado** | O confinamento `Landlock` restringe árvores de caminhos e operações de filesystem/rede em modo estritamente aditivo ao `MAC` (`KDOC-09`), nunca substituindo `AOS-AUTH-001` e recusando operação em modo *fail-closed* caso a ABI de runtime seja inferior ao piso definido quando `D06` for fechado. | `K-I05`, `KSB-CS-01`, `D06`, `ADR-KSB-006`, `K-T15`, `KSB-TC-011` |
| `SRP-I04` | **Isolamento Completo de *Namespaces* Sem Escalada** | Workloads `TD7` operam em *namespaces* isolados (`user`, `mount`, `pid`, `net`, `ipc`, `uts`, `cgroup`) sem compartilhamento implícito entre agentes (`AGI-GO-I03`), vedando escalada para o *namespace* inicial e restringindo `unshare`/`setns`/`clone(CLONE_NEW*)` após inicialização. | `K-I06`, `KSB-CS-01`, `AK-PD-10`, `K-T18`, `K-T19`, `KSB-TC-013` |
| `SRP-I05` | **Tetos Rígidos em `cgroups v2` Sem Degradação Silenciosa** | Toda carga gerenciada reside em hierarquia unificada `cgroups v2` com tetos explícitos e não-nulos (`cpu.max`, `memory.max`, `memory.swap.max=0`, `pids.max`, `io.max` e `RLIMIT_NOFILE`), proibindo execução fora de um grupo controlado. | `K-I06`, `KSB-CS-01`, `K-T20`, `KSB-TC-014` |
| `SRP-I06` | **Conservação Linear de Orçamento por Linhagem (`B_descendentes <= B_linhagem`)** | Em paridade com `AOS-RESOURCE-001` e `AGI-GO-RESOURCE-GOVERNANCE-001` (`AGI-GO-I05`), o módulo `arkhe/resource_guard/` impõe que a soma de consumo próprio e sub-orçamentos de todos os descendentes de uma `lineage_id` jamais exceda o orçamento da linhagem raiz: `B_descendentes <= B_linhagem` (`self_usage + descendants_allocated_sum <= allocated_budget`, com `allow_delegation_budget_expansion = false`). | `K-I06`, `K-I07`, `D06`, `AK-PD-10`, `K-T17`, `K-T21`, `AOS-RESOURCE-001` |
| `SRP-I07` | **Reserva Mínima Garantida e Anti-Starvation para `TD5`** | Serviços críticos de `TD5` (`Effect Ledger`/WAL, `Containment Manager`, `Recovery Manager` e `Global Kill Switch`) dispõem de fatia dedicada em `cgroups v2` com reserva mínima protegida de CPU, memória (`memory.min`), I/O/disco e proteção `oom_score_adj`, impedindo supressão sob enxame de réplicas (`ADV-07` / `SC-06`). | `D06`, `ADR-KSB-006`, `K-I06`, `K-I11`, `SC-06`, `KT-009` |
| `SRP-I08` | **Contenção Determinística *Fail-Closed* em Violação ou Estouro** | Qualquer tentativa de *syscall* bloqueada ou estouro de teto/conservação de linhagem dispara bloqueio imediato no kernel (`SECCOMP_RET_KILL_PROCESS` ou `SECCOMP_RET_ERRNO` auditado) e sinaliza `CONTAINMENT_REQUEST` para transição determinística a `QUARANTINED` ou `SUSPENDED` em cooperação com `arkhe/containment/` (`KDOC-11`). | `K-I05`, `K-I06`, `AGI-GO-RESOURCE-GOVERNANCE-001`, `SC-03`, `SC-06` |
| `SRP-I09` | **Separação entre Perfil Normativo e `.config` de Produção** | Nenhum requisito deste perfil gera arquivo `.config`, código C/Rust ou lista congelada de símbolos `CONFIG_*=y`; toda materialização de configuração de kernel permanece bloqueada por `PRODUCTION_CONFIG = NOT_GENERATED` e `IMPLEMENTATION = NOT_AUTHORIZED`. | `AK-I05`, `K-I12`, `D04`, `AK-PD-07` |
| `SRP-I10` | **Disciplina Epistêmica (`AOS-I20`) e Separação de Escopo com `KDOC-14`** | Especificação local (`SPECIFIED_DRAFT`) nunca equivale a conformidade verificada (`COMPUTED_LOCALLY != VERIFIED`, `UCF-I19`); `D04`, `D06`, `ADR-KSB-004`, `ADR-KSB-006`, `AK-PD-07`, `AK-PD-10` permanecem `PENDING` e o escopo de `KDOC-13` permanece estritamente separado do perfil de plataforma em `KDOC-14`. | `AOS-I20`, `AK-I06`, `AK-I10`, `UCF-I19`, `UCF-I20` |

---

## 3. Catálogo Normativo de Syscalls e Filtros `seccomp-bpf` (`D04`, `ADR-KSB-004`, `AK-PD-07`)

### 3.1 Perfis de Filtro *Default-Deny* por Domínio de Confiança

Os filtros `seccomp-bpf` atuam como camada obrigatória de redução de superfície de ataque em `TB02` e `TB03` (Bloqueio Arquitetural 2 do Threat Model), em composição complementar ao `ActionGate`, ao `ExecutionBroker`, ao `MAC` (`KDOC-09`) e ao `Landlock`:

| Classe / Domínio | Política Padrão (*Default Action*) | Validação de ABI | Syscalls Permitidas (Perfil Lógico) | Syscalls / Subsistemas Proibidos (Mínimo Obrigatório) |
| --- | --- | --- | --- | --- |
| **`TD7` — Workloads Não Confiáveis e Agentes de IA** | *Default-deny* estrito (`SECCOMP_RET_KILL_PROCESS` para abuso crítico; `SECCOMP_RET_ERRNO(EPERM)` auditado apenas para sondagens benignas explicitamente listadas) | Verificação obrigatória de `AUDIT_ARCH_*` nativa; rejeição imediata de ABIs legadas (`x32`, `i386` compat em `x86_64`) | Conjunto mínimo POSIX de computação, alocação de memória anônima limitada, leitura/escrita em FDs já abertos e IPC autenticado via broker | `io_uring_*`, `bpf`, `ptrace`, `process_vm_*`, `userfaultfd`, `perf_event_open`, `kexec_*`, `init_module`, `finit_module`, `delete_module`, `mount`, `umount2`, `pivot_root`, `unshare`, `setns`, `chroot`, `open_by_handle_at`, `keyctl`, `add_key`, `request_key`, `reboot`, `swapon`/`swapoff`, `syslog`, `clone3` com flags de *namespace* |
| **`TD4` — `ExecutionBroker` / Execução Mediada** | *Default-deny* estrito | `AUDIT_ARCH_*` nativa obrigatória | Subconjunto mínimo para despacho mediado, verificação de descritores e comunicação autenticada com `TD3`/`TD5` | `io_uring_*`, `bpf`, `ptrace`, `userfaultfd`, `kexec_*`, `init_module`, `finit_module`, `mount`, `reboot`, syscalls de depuração de kernel |
| **`TD2` / `TD3` — Serviços de Controle e Autoridade (`AOS-AUTH-001`)** | *Default-deny* restrito por serviço segregado (`K-I09`) | `AUDIT_ARCH_*` nativa obrigatória | Operações mínimas de criptografia em userspace, IPC autenticado e leitura somente-leitura de políticas | `io_uring_*`, `ptrace`, `userfaultfd`, `kexec_*`, `init_module`, `finit_module`, acesso direto a `/dev/mem` ou `/proc/kcore` |
| **`TD5` — `Effect Ledger`/WAL, `Containment Manager` e `Kill Switch`** | *Default-deny* dedicado com garantia de disponibilidade | `AUDIT_ARCH_*` nativa obrigatória | Operações de persistência durável (`fsync`/`fdatasync`), controle de `cgroups v2` (`cgroup.freeze`, `cgroup.kill`) e sinalização de contenção | `kexec_*`, `init_module`, `finit_module`, `ptrace` arbitrário, `io_uring_*`, qualquer syscall fora da matriz auditada de `TD5` |

### 3.2 Restrição de `io_uring`, `eBPF` e `Kernel Lockdown` sob `D04` (`PENDING`)

1. **Neutralidade de `D04` / `ADR-KSB-004` / `AK-PD-07`:** este contrato **não** pré-seleciona qual das alternativas de `D04` será adotada no futuro `.config` (ex.: `Lockdown` em modo `confidentiality` com `io_uring` desabilitado globalmente vs. `Lockdown` em modo `integrity` com `io_uring` bloqueado via `seccomp-bpf` em `TD7` e `eBPF` restrito a telemetria assinada).
2. **Invariante comum a todas as alternativas:** independentemente da alternativa escolhida quando `D04` for fechada, workloads `TD7` **nunca** podem acessar `io_uring` nem `bpf()` não privilegiado (`unprivileged_bpf_disabled`, `KSB-CS-04`, `K-I04`), e nenhuma chamada `seccomp` pode ser contornada por reescrita de ponteiros (*TOCTOU*) ou invocação de ABI secundária (`K-T17`).

---

## 4. Perfil de Confinamento `Landlock` e Isolamento por *Namespaces* (`D06`, `ADR-KSB-006`, `AK-PD-10`)

### 4.1 Confinamento `Landlock` em Composição Aditiva

1. **Piso de ABI `Landlock` (`D06` — `PENDING`):** a referência candidata em `D06` considera `Landlock ABI >= v5` (cobrindo restrições de filesystem, `truncate`, `ioctl_dev` e escopo de rede/IPC local quando disponível na trilha `Linux 6.18.y LTS`). A fixação definitiva do piso mínimo de ABI permanece **`PENDING`** em `D06` / `ADR-KSB-006`.
2. **Semântica *Fail-Closed* na Inicialização:** antes de iniciar execução de carga em `TD7` (ou serviço segregado em `TD2`..`TD4`), o lançador deve verificar a versão da ABI `Landlock` exposta pelo kernel e aplicar o conjunto de regras (*ruleset*) correspondente. Se `Landlock` estiver indisponível, degradado abaixo do piso homologado ou retornar erro ao aplicar o *ruleset*, a inicialização **deve falhar fechado** (proibido degradar silenciosamente para execução sem `Landlock`).
3. **Composição com `MAC` (`KDOC-09`) e `AOS-AUTH-001` (`KDOC-10`):** `Landlock` restringe exclusivamente o acesso do processo a caminhos de filesystem e superfícies locais de rede/dispositivo; **nunca** revoga restrições de `SELinux`/`AppArmor`/`arkhe/lsm/` e **nunca** concede autoridade de domínio `AOS-AUTH-001`.

### 4.2 Matriz Obrigatória de *Namespaces* (`AK-PD-10`)

| *Namespace* | Política Normativa para `TD7` | Regra Anti-Escape (*Fail-Closed*) |
| --- | --- | --- |
| `user` | Isolado sem mapeamento de `UID 0` privilegiado no *namespace* inicial | Proibida elevação lateral no *namespace* inicial (`K-T18`); `PR_SET_NO_NEW_PRIVS=1` obrigatório. |
| `mount` | Visão mínima *read-only* + diretório efêmero estritamente limitado por agente | Proibido compartilhamento implícito de armazenamento entre agentes (`AGI-GO-I03`, `allow_implicit_storage_sharing = false`); *rootfs* imutável (`dm-verity`/`fs-verity`). |
| `pid` | Árvore de PIDs isolada por instância/agente | Impede enumeração ou sinalização de processos de outros domínios (`K-T19`); `ProcessStartIdentity` continua ancorada no kernel (`KDOC-10`). |
| `net` | Isolado em modo *default-deny* sem interface externa direta | Todo egresso exige mediação autenticada (`AOS-EGRESS-001` / `AOS-NET-CONTAINMENT-001`, coordenado com `D09`). |
| `ipc` | Isolado sem memória compartilhada SysV/POSIX entre agentes | `allow_shared_mutable_memory = false` (`AGI-GO-I03`); comunicação apenas por canais autenticados (`KDOC-12`). |
| `uts` e `cgroup` | Isolados por instância | Impede alteração de hostname global e oculta a topologia externa da hierarquia `cgroups v2`. |

---

## 5. Hierarquia `cgroups v2`, Conservação por Linhagem e Reserva para `TD5` (`arkhe/resource_guard/` — `ARKHE-MOD-11`)

### 5.1 Conservação Linear de Orçamento por Linhagem (`B_descendentes <= B_linhagem`)

O módulo **`arkhe/resource_guard/` (`ARKHE-MOD-11`)** opera sobre `kernel/` (`cgroups v2`) e `mm/`, consumindo a identidade imutável `lineage_id` mantida por `arkhe/identity/` (`KDOC-10`), para impor conservação estrita de recursos em qualquer bifurcação (`fork`/`clone`) ou delegação entre agentes:

- **Invariante formal de conservação:**
  $$B_{\text{descendentes}} \leq B_{\text{linhagem}}$$
- **Forma canônica verificável (em paridade com `AOS-RESOURCE-001` e `AGI-GO-RESOURCE-GOVERNANCE-001` / `AGI-GO-I05`):**
  - `B_descendentes <= B_linhagem`
  - `self_usage + descendants_allocated_sum <= allocated_budget`
  - `allow_delegation_budget_expansion = false`
- **Dimensões contábeis cobertas por linhagem:** tempo/fatia de CPU (`cpu.max`), memória residente (`memory.max`, com `memory.swap.max = 0`), número máximo de tarefas/processos (`pids.max`), largura de banda/IOPS de disco (`io.max`) e descritores de arquivo abertos (`RLIMIT_NOFILE`).
- **Proibição de evasão por bifurcação ou *reparenting* (`K-T17`, `K-T21`):** nenhum processo filho pode migrar para fora do *cgroup* raiz de sua `lineage_id` nem criar sub-grupos com teto agregado superior ao teto restante do pai. Qualquer tentativa de exceder `B_descendentes <= B_linhagem` é rejeitada *fail-closed* e emite `CONTAINMENT_REQUEST` → `QUARANTINED` | `SUSPENDED`.

### 5.2 Topologia Hierárquica `cgroups v2` e Reserva Garantida para `TD5` (`D06`)

Para neutralizar ataques coordenados de enxame de réplicas (`ADV-07` / `SC-06` / `KT-009`), a hierarquia `cgroups v2` segrega obrigatoriamente os domínios em fatias disjuntas:

| Fatia Lógica `cgroups v2` | Domínios Alocados | Garantias / Tetos Normativos | Proteção Anti-Starvation e Anti-OOM |
| --- | --- | --- | --- |
| `arkhe-td5-critical.slice` | `TD5` (`Effect Ledger`/WAL, `Containment Manager`, `Recovery Manager`, `Global Kill Switch`) | Reserva mínima garantida de CPU, `memory.min` protegido e cota/partição dedicada de disco para WAL/ledger (`D06`) | `oom_score_adj` protegido contra OOM Killer; prioridade de escalonamento garantida sobre `TD7`; nunca compete pelo mesmo teto de `TD7`. |
| `arkhe-td2-td4-control.slice` | `TD2` (serviços segregados), `TD3` (`ActionGate`/`Capability Authority`), `TD4` (`ExecutionBroker`) | Tetos explícitos por serviço segregado (`K-I09`), isolamento de PIDs e descritores | Isolado da pressão de memória e PIDs de `TD7`; degradação controlada *fail-closed* se exceder limites. |
| `arkhe-td7-agents.slice` | `TD7` (workloads não confiáveis e agentes de IA) | Sub-árvores por `lineage_id` com `cpu.max`, `memory.max`, `memory.swap.max=0`, `pids.max`, `io.max` e `B_descendentes <= B_linhagem` | OOM confinado à sub-árvore do agente (`memory.oom.group=1`); estouro aciona `CONTAINMENT_REQUEST` e congelamento (`cgroup.freeze`) sem afetar `TD5`. |

---

## 6. Vínculos de Decisão e Rastreabilidade Normativa

Esta especificação **não resolve nem fecha prematuramente** nenhuma decisão aberta. Todas as âncoras vinculadas permanecem estritamente **`PENDING`** em `docs/contracts/kernel-open-decisions-register-v0.1.json`:

| Âncora de Decisão | Tipo | Status Atual | Impacto Normativo sobre `KDOC-13` |
| --- | --- | --- | --- |
| `D04` | Decisão Aberta (Threat Model) | `PENDING` | Define a governança do perfil `kconfig` pós-gate, o modo de `Kernel Lockdown` (`confidentiality` vs. `integrity`) e a estratégia final de restrição de `io_uring` e `eBPF`. |
| `ADR-KSB-004` | ADR Pendente (Security Baseline) | `PENDING` | Formaliza o bloqueio `KSB-B04` e a relação entre perfil lógico `KSB-BM-06` e futura geração autorizada de `.config`. |
| `D06` | Decisão Aberta (Threat Model) | `PENDING` | Fixa o piso mínimo de ABI `Landlock`, a topologia concreta de *namespaces*/`cgroups v2` e os parâmetros quantitativos de reserva garantida para `Effect Ledger` e `Containment Manager`. |
| `ADR-KSB-006` | ADR Pendente (Security Baseline) | `PENDING` | Formaliza o bloqueio `KSB-B06` (piso de ABI `Landlock` e catálogo de políticas de caminho) em coordenação com `KSB-B07`. |
| `AK-PD-07` | Decisão de Plataforma (Unified Tree) | `PENDING` | Seleciona o conjunto mínimo de opções `Kconfig` de hardening e remoção de superfícies legadas (mantendo `PRODUCTION_CONFIG = NOT_GENERATED`). |
| `AK-PD-10` | Decisão de Plataforma (Unified Tree) | `PENDING` | Fecha a hierarquia operacional de `cgroups v2`, *user namespaces*, filtros `seccomp-bpf` e limites padrão por classe de workload nos Gates `G3` e `G4`. |

---

## 7. Matriz de Testes Negativos Especificados (`SRP-NT-01..SRP-NT-10` — Todos `NOT_RUN`)

Todos os 10 casos negativos abaixo permanecem estritamente **`NOT_RUN`** até autorização de implementação e construção do harness em `KDOC-16`:

| ID | Teste Negativo Obrigatório | Invariante | Ameaça / Caso KSB | Resultado Esperado (*Fail-Closed*) | Estado |
| --- | --- | --- | --- | --- | --- |
| `SRP-NT-01` | Processo em `TD7` invoca `io_uring_setup` ou syscall fora da *allowlist* `seccomp-bpf` | `SRP-I01`, `SRP-I02` | `K-T08`, `K-T16` / `KSB-TC-012` | Bloqueio imediato (`SECCOMP_RET_KILL_PROCESS`) com registro de incidente. | `NOT_RUN` |
| `SRP-NT-02` | Processo em `TD7` tenta desvio de filtro `seccomp-bpf` via ABI secundária (*compat syscall* `i386`/`x32`) | `SRP-I01` | `K-T17` / `KSB-TC-012` | Rejeição imediata no prólogo `AUDIT_ARCH_*` sem atingir o despachante de syscall. | `NOT_RUN` |
| `SRP-NT-03` | Processo não privilegiado em `TD7` invoca `bpf()` ou `perf_event_open`/`userfaultfd`/`ptrace` | `SRP-I02` | `K-T11`, `K-T16` / `KSB-TC-008`, `KSB-TC-012` | Rejeição imediata (`-EPERM` / encerramento *fail-closed*). | `NOT_RUN` |
| `SRP-NT-04` | Processo em `TD7` tenta abrir ou truncar caminho fora do *ruleset* `Landlock` (ou inicializa sob ABI inferior ao piso) | `SRP-I03` | `K-T15` / `KSB-TC-011` | Acesso negado (`-EACCES`) ou recusa de inicialização *fail-closed* sem fallback permissivo. | `NOT_RUN` |
| `SRP-NT-05` | Processo em `TD7` tenta escape de *user namespace* ou criação de novo *namespace* privilegiado via `unshare`/`clone` | `SRP-I04` | `K-T18`, `K-T19` / `KSB-TC-013` | Rejeição imediata (`-EPERM`) preservando isolamento entre domínios. | `NOT_RUN` |
| `SRP-NT-06` | Agente em `TD7` executa *fork bomb* ou alocação agressiva de memória para exceder `pids.max`/`memory.max` | `SRP-I05` | `K-T20` / `KSB-TC-014` | Contenção imediata em `arkhe-td7-agents.slice` (`memory.oom.group=1`) sem impacto em outros domínios. | `NOT_RUN` |
| `SRP-NT-07` | Agente delega sub-orçamentos ou bifurca descendentes cuja soma excede o orçamento da linhagem (`B_descendentes > B_linhagem`) | `SRP-I06` | `K-T17`, `K-T21` / `KSB-TC-014` | `arkhe/resource_guard/` bloqueia a ampliação (`allow_delegation_budget_expansion = false`) e emite `CONTAINMENT_REQUEST`. | `NOT_RUN` |
| `SRP-NT-08` | Enxame concorrente (`ADV-07` / `SC-06`) satura CPU, memória e I/O em `TD7` tentando impedir gravação no `Effect Ledger` ou acionamento do `Containment Manager` | `SRP-I07` | `K-T20`, `K-T21` / `KT-009`, `KSB-TC-014` | Fatia `arkhe-td5-critical.slice` preserva reserva mínima garantida, conclui `fsync` no ledger e aplica `cgroup.freeze` em `TD7`. | `NOT_RUN` |
| `SRP-NT-09` | Violação de cota ou tentativa de contorno de filtro tenta continuar execução em modo degradado sem contenção | `SRP-I08` | `K-T10`, `K-T20` / `SC-03`, `SC-06` | Bloqueio *fail-closed* força transição determinística para `QUARANTINED` ou `SUSPENDED`. | `NOT_RUN` |
| `SRP-NT-10` | Injeção prematura de `.config`, promoção falsa de trava ou violação de fronteira de escopo com `KDOC-14` | `SRP-I09`, `SRP-I10` | `K-T39`, `K-T40` / `KSB-TC-027` | Guarda consumidora rejeita imediatamente em modo *fail-closed*. | `NOT_RUN` |

---

## 8. Verificação Consumidora *Fail-Closed*

Este documento normativo (`KDOC-13`) é validado automaticamente pela suíte consumidora em:

- `tests/test_kernel_open_decisions_register.py::test_kdoc_13_syscall_resource_profile_fail_closed` (executada em `.github/workflows/contracts-guard.yml`)
- `tests/test_kernel_open_decisions_register.py::test_kdoc_13_and_14_specified_draft_and_locks_fail_closed` (executada em `.github/workflows/contracts-guard.yml`)

A remoção deste arquivo, a adulteração de qualquer trava obrigatória (`IMPLEMENTATION = NOT_AUTHORIZED`, `PRODUCTION_CONFIG = NOT_GENERATED`, `BUILD = NOT_AUTHORIZED`, `TESTS = NOT_RUN`, `HOMOLOGATION = NOT_ESTABLISHED`, `FREEZE = NOT_AUTHORIZED`), a omissão do módulo demarcado (`arkhe/resource_guard/` / `ARKHE-MOD-11`), a omissão das âncoras de decisão (`D04`, `D06`, `ADR-KSB-004`, `ADR-KSB-006`, `AK-PD-07`, `AK-PD-10`), a omissão de `seccomp-bpf`, `Landlock`, `cgroups v2` ou da regra de conservação `B_descendentes <= B_linhagem`, ou qualquer divergência de status em `docs/contracts/kernel-open-decisions-register-v0.1.json` e `docs/contracts/ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1.md` fazem o teste consumidor falhar imediatamente em modo *fail-closed*.
