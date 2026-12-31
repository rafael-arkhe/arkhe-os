# Especificação da Interface LSM e Hooks Arkhe — `ARKHE-OS-KERNEL-LSM-HOOK-INTERFACE-v0.1` (`KDOC-09`)

> **AVISO EPISTÊMICO E TRAVAS OBRIGATÓRIAS DE NÃO-AUTORIZAÇÃO (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-OS-KERNEL-LSM-HOOK-INTERFACE-v0.1` (`KDOC-09`)
> - **Versão:** `v0.1.0`
> - **Estado Normativo Obrigatório:** `SPECIFIED_DRAFT`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Trilha / Loop Vinculado:** `dHi93Ie89Sc` (*Arkhe-OS — Arquitetura, Trust Kernel & Homologação*)
> - **Substrato Oficial (`§2.4`):** `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` (`seL4` permanece apenas referência de pesquisa futura em `AOS-MICROKERNEL`, fora do escopo `v0.1`)
> - **Módulos Arkhe Cobertos:** `arkhe/lsm/` (`ARKHE-MOD-02`) e `arkhe/policy_hook/` (`ARKHE-MOD-05`) sobre `security/` (`UMX-13`, `UMX-18`, `UMX-21`)
> - **Decisões Bloqueadoras Mantidas em `PENDING`:** `D03` (`ADR-KSB-003`), `D05` (`ADR-KSB-005`) e `AK-PD-08`
> - **Travas Obrigatórias Vigentes:**
>   - `IMPLEMENTATION = NOT_AUTHORIZED`
>   - `PRODUCTION_CONFIG = NOT_GENERATED`
>   - `BUILD = NOT_AUTHORIZED`
>   - `TESTS = NOT_RUN`
>   - `HOMOLOGATION = NOT_ESTABLISHED`
>   - `FREEZE = NOT_AUTHORIZED`

---

## 1. Propósito, Escopo Estrito e Proibições Absolutas (*Fail-Closed*)

Este documento materializa a especificação pré-implementação **`KDOC-09`** (**`ARKHE-OS-KERNEL-LSM-HOOK-INTERFACE-v0.1`**) para o substrato **`ARKHE-OS / LINUX-KERNEL-SUBSTRATE`**. Seu objetivo exclusivo é formalizar, antes de qualquer linha de código de kernel ou geração de `.config`, os pontos de acoplamento empilhados de **`arkhe/lsm/` (`ARKHE-MOD-02`)** e **`arkhe/policy_hook/` (`ARKHE-MOD-05`)** sobre o framework upstream **`security/`**, garantindo semântica estritamente *fail-closed*, interseção determinística com os demais LSMs empilhados, preservação da autoridade em espaço de usuário (`AOS-AUTH-001`) e matriz de testes negativos documentados (`KLSM-TC-01..KLSM-TC-12`).

### 1.1 Proibições Absolutas Vigentes (`SPECIFIED_DRAFT`)

A transição de `KDOC-09` de `PRE_IMPLEMENTATION_PENDING` para `SPECIFIED_DRAFT` em `docs/contracts/kernel-open-decisions-register-v0.1.json` **não autoriza implementação, compilação, configuração de produção ou congelamento**. Permanecem ativas de forma absoluta:

| Trava / Dimensão | Estado Obrigatório | Regra *Fail-Closed* |
| --- | --- | --- |
| **Estado do documento** | `SPECIFIED_DRAFT` | Especificação contratual pré-implementação; não constitui código executável, módulo carregável nem baseline congelado. |
| **Implementação de kernel** | `IMPLEMENTATION = NOT_AUTHORIZED` | **PROIBIDO** criar arquivos `.c`, `.h`, `.rs`, `Kconfig` ou `Makefile` sob `arkhe/lsm/`, `arkhe/policy_hook/` ou `security/`. |
| **Configuração `.config` de produção** | `PRODUCTION_CONFIG = NOT_GENERATED` | **PROIBIDO** gerar, comitar ou aprovar `.config` de produção ou opções `CONFIG_LSM` definitivas antes do fechamento de `D04`/`AK-PD-07` e `D05`/`AK-PD-08`. |
| **Build de kernel ou imagem** | `BUILD = NOT_AUTHORIZED` | **PROIBIDO** autorizar compilação operacional de kernel, módulos ou imagens a partir desta especificação. |
| **Execução de testes de kernel** | `TESTS = NOT_RUN` | Todos os casos `KLSM-TC-01..KLSM-TC-12` e `KSB-TC-010..KSB-TC-016` permanecem `NOT_RUN` até abertura formal da fase de verificação (`KDOC-16`). |
| **Homologação** | `HOMOLOGATION = NOT_ESTABLISHED` | Nenhuma homologação foi estabelecida; permanece subordinada aos Gates `G0–G12` e à disciplina `AOS-I20`. |
| **Congelamento (Freeze)** | `FREEZE = NOT_AUTHORIZED` | **PROIBIDO** congelar a interface LSM antes do fechamento coordenado de `D03`, `D05`, `AK-PD-08`, `KDOC-10..KDOC-16` e revisão adversarial independente. |

### 1.2 Preservação de Decisões Abertas e Reconciliação Documental

Este contrato reconcilia-se diretamente com:
- `docs/contracts/ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1.md` (`AK-I01..AK-I10`, `UMX-13`, `UMX-18`, `UMX-21`, `AK-PD-08`).
- `docs/contracts/ARKHE-OS-KERNEL-SECURITY-BASELINE-v0.1.md` (`K-I02..K-I07`, `KSB-CS-01..KSB-CS-04`, `ADR-KSB-003`, `ADR-KSB-005`).
- `docs/ARKHE-OS-KERNEL-THREAT-MODEL-v0.1.md` (Bloqueio Arquitetural 1, Bloqueio Arquitetural 2, `K-T06..K-T32`, `D03`, `D05`).
- `docs/contracts/ARKHE-LINUX-GOVERNANCE-AND-MAC-POLICY-CONTRACT-v0.1.md` (`ALGM-I01..ALGM-I11`, `MAC-NA-01..MAC-NA-08`, `ALGM-B03`).
- `docs/contracts/AOS-AUTH-001.schema.json` (enum fechado de decisões, `denial_reason`, `revocation_epoch`, `monotonic_deadline_ns`, `process_start_identity`).

**Neutralidade obrigatória:** `D03` (`ADR-KSB-003`), `D05` (`ADR-KSB-005`) e `AK-PD-08` permanecem explicitamente **`PENDING`**. Esta especificação **não pré-seleciona** `SELinux` nem `AppArmor` como motor MAC base; define a interface de empilhamento LSM que qualquer seleção final no Gate `G3` deverá satisfazer integralmente.

---

## 2. Invariantes Normativos da Interface LSM (`KLSM-I01..KLSM-I10`)

Todos os 10 invariantes abaixo são obrigatórios e verificáveis em modo *fail-closed*:

| ID | Invariante | Regra Normativa Verificável (*Fail-Closed*) | Âncoras Vinculadas |
| --- | --- | --- | --- |
| `KLSM-I01` | **Interseção estrita no empilhamento LSM** | O resultado efetivo de qualquer hook empilhado sobre `security/` é a conjunção lógica `MAC_ALLOW ∧ ARKHE_LSM_ALLOW ∧ LANDLOCK_ALLOW ∧ AOS_AUTH_ALLOW`; qualquer recusa em qualquer camada encerra a operação em `-EACCES`/`-EPERM`, sem sobreposição permissiva. | `ALGM-I01`, `ALGM-I04`, `AK-I02` |
| `KLSM-I02` | **Autoridade preservada em espaço de usuário** | `arkhe/lsm/` e `arkhe/policy_hook/` atuam estritamente como pontos de imposição e consulta de cache em *ring 0*; jamais substituem o avaliador `AOS-AUTH-001` (`arkhe-os/userspace/`, `ATK-M02..M04`) nem emitem aprovações autônomas silenciosas. | `AK-I04`, `ALGM-I11`, `AOS-AUTH-001` |
| `KLSM-I03` | **Separação estrita `CAP_*` vs. `AOS-AUTH-001`** | Possuir *capabilities* POSIX/Linux (`CAP_*`) jamais concede ou amplifica autoridade `AOS-AUTH-001`; inversamente, uma decisão `ALLOW` de `AOS-AUTH-001` jamais concede `CAP_*` nem contorna `Lockdown`, `Yama`, `Landlock`, `seccomp` ou o LSM MAC base. | `K-I07`, `KSB-CS-02`, `K-T22`, `K-T23` |
| `KLSM-I04` | **Semântica *fail-closed* universal** | Indisponibilidade do avaliador (`POLICY_UNAVAILABLE`), *cache miss* sem resolução válida, erro de alocação (`ENOMEM`), timeout, payload malformado, versão de ABI incompatível ou expiração de `monotonic_deadline_ns` resultam obrigatoriamente em negação (`-EACCES`), nunca em `ALLOW`. | `ALGM-I05`, `ALGM-I11`, `AK-I09` |
| `KLSM-I05` | **Proibição de modo permissivo ou não confinado** | `arkhe/lsm/` não possui modo `permissive`, `complain`, `audit-only` ou *bypass* por parâmetro de boot (`cmdline`) em produção; qualquer tentativa de desabilitação silenciosa viola `MAC-NA-04` e aciona bloqueio *fail-closed*. | `ALGM-I03`, `MAC-NA-04`, `K-T06`, `K-T14` |
| `KLSM-I06` | **Fidelidade monotônica de `revocation_epoch` e prazo** | Toda entrada em cache de `arkhe/policy_hook/` é vinculada a `(revocation_epoch, monotonic_deadline_ns)` sobre relógio monotônico de kernel; avanço de `revocation_epoch` ou expiração do prazo invalida imediatamente a entrada antes de qualquer reutilização. | `AOS-AUTH-001`, `K-T29`, `ALGM-I11` |
| `KLSM-I07` | **Sem bloqueio em contexto atômico (*no-sleep*)** | Hooks invocados em contexto atômico (*softirq*, *spinlock*, RCU read-side) jamais dormem aguardando IPC com *userspace*; se o cache determinístico não contiver decisão vigente e válida, o hook nega imediatamente em modo *fail-closed* e registra evento em `arkhe/audit_ring/`. | `AK-I09`, `ARKHE-MOD-05`, `ARKHE-MOD-06` |
| `KLSM-I08` | **Rebaseabilidade mínima sobre `security/`** | `arkhe/lsm/` acopla-se exclusivamente pela infraestrutura oficial de empilhamento LSM (`DEFINE_LSM`, `security_add_hooks`, *security blobs* por tarefa/cred/inode/file/ipc), sem *fork* destrutivo ou alteração invasiva em `mm/`, `fs/` ou `net/`. | `AK-I01`, `AK-I02`, `AK-I08` |
| `KLSM-I09` | **Imposição de fronteiras `P7` ↔ `P8` e quarentena** | Os hooks de execução, arquivo e socket impõem de forma obrigatória a segregação `P7` ↔ `P8` (`MAC-NA-01..MAC-NA-08`) e bloqueiam qualquer auto-saída de processos marcados em quarentena (`arkhe_quarantine_t`, `cognitive_self_exit_allowed = false`). | `ALGM-I02`, `ALGM-I08`, `MAC-NA-01..MAC-NA-08` |
| `KLSM-I10` | **Proteção anti-TOCTOU e anti-DoS na mediação** | A mediação ocorre sobre objetos internos já resolvidos pelo kernel (`struct file`, `struct inode`, `struct linux_binprm`, `struct sock`, credenciais imutáveis), nunca por re-leitura de ponteiros de *userspace*, e aplica limites rígidos de fila, taxa e memória sob *backpressure* *fail-closed*. | `K-T17`, `AK-I09`, Bloqueio Arquitetural 2 |

---

## 3. Arquitetura de Empilhamento LSM sobre `security/` (Preservando `AK-PD-08 = PENDING`)

O subsistema `security/` (`UMX-13`, `UPSTREAM_EXTENSION`) compõe uma pilha ordenada de LSMs sob semântica estritamente restritiva (*AND* lógico). A seleção do LSM MAC base (`SELinux` vs. `AppArmor`) permanece **`PENDING`** em `D05` (`ADR-KSB-005`) e `AK-PD-08`.

### 3.1 Ordem Lógica de Composição na Pilha LSM

```text
Chamada de Sistema / Operação de Kernel
  │
  ├─► [Camada 0] seccomp-bpf (filtro default-deny de syscalls antes do despacho, KDOC-13)
  │
  ├─► [Camada 1] Kernel Lockdown (integridade/confidencialidade de ring 0 — UPSTREAM_REUSE)
  │
  ├─► [Camada 2] Yama (restrição de ptrace/inspeção entre processos — UPSTREAM_REUSE)
  │
  ├─► [Camada 3] LSM MAC Base (SELinux ou AppArmor — AK-PD-08 PENDING, modo enforcing)
  │
  ├─► [Camada 4] Landlock (confinamento hierárquico de filesystem/rede por linhagem — UPSTREAM_REUSE)
  │
  └─► [Camada 5] arkhe/lsm/ (ARKHE-MOD-02) ──► arkhe/policy_hook/ (ARKHE-MOD-05)
                     │                              │
                     │                              ├─► Cache monotônico (revocation_epoch + deadline)
                     │                              └─► Canal autenticado (KDOC-12) ──► AOS-AUTH-001 (userspace)
                     │
                     └─► Evento estruturado ──► arkhe/audit_ring/ (ARKHE-MOD-06)
```

### 3.2 Regras Normativas de Composição

1. **Curto-circuito *fail-closed*:** qualquer camada que retorne erro negativo (`-EACCES`, `-EPERM`, `-ENOMEM`, `-EKEYREVOKED`) interrompe imediatamente a operação; `arkhe/lsm/` nunca reverte uma negação emitida por `Lockdown`, `Yama`, LSM MAC base ou `Landlock`.
2. **Não-redundância destrutiva:** `arkhe/lsm/` não reimplementa controle de rótulos de arquivo do LSM MAC base nem regras de árvore de diretórios do `Landlock`; concentra-se na vinculação de identidade/linhagem (`arkhe/identity/`, `KDOC-10`), fronteira `AOS-AUTH-001` (`arkhe/policy_hook/`), isolamento `P7` ↔ `P8` e estado de quarentena/contenção (`arkhe/containment/`, `KDOC-11`).
3. **Imutabilidade pós-boot:** o registro da pilha LSM ocorre exclusivamente durante a inicialização inicial do kernel (`__init`); registro dinâmico tardio ou desregistro em runtime são estritamente proibidos (`K-I03`, `K-T10`, `MAC-NA-08`).
4. **Enforcement duplo (Bloqueio Arquitetural 2):** a aprovação em `ActionGate` / `AOS-AUTH-001` é condição necessária, porém insuficiente; o `ExecutionBroker` (`ATK-M06`) e a pilha `seccomp` + `LSM` + `Landlock` + `cgroups v2` executam verificação independente antes do efeito.

---

## 4. Catálogo Normativo de Hooks LSM (`arkhe/lsm/` — `KLSM-H01..KLSM-H12`)

A tabela abaixo especifica de forma declarativa (sem código C/Rust/Kconfig) os 12 grupos de hooks LSM requeridos por `ARKHE-MOD-02` (`arkhe/lsm/`):

| ID | Hook Upstream (`security/`) | Domínio / Operação Mediada | Contexto de Execução | Consulta `arkhe/policy_hook/` | Semântica *Fail-Closed* e Invariantes Protegidos |
| --- | --- | --- | --- | --- | --- |
| `KLSM-H01` | `bprm_check_security` | Validação de execução (`execve`/`execveat`) sobre `struct linux_binprm` | Bloqueante (processo) | Obrigatória (com digest/inode resolvido) | Bloqueia execução de binários `P8` a partir de `P7` (`MAC-NA-01`), execução por processo em quarentena (`MAC-NA-03`) ou execução sem autorização vigente (`KLSM-I01`, `KLSM-I09`). |
| `KLSM-H02` | `bprm_creds_for_exec` | Transição de credenciais e propagação de identidade em `execve` | Bloqueante (processo) | Verificação de transição autorizada | Impede retenção de `CAP_AMBIENT`/SUID indevidos (`K-T15`, `K-T24`), preserva linhagem imutável com `arkhe/identity/` (`KDOC-10`) e impede auto-saída de `arkhe_quarantine_t`. |
| `KLSM-H03` | `task_alloc` / `cred_prepare` | Herança imutável de *security blob* de tarefa e credencial em `fork`/`clone` | Bloqueante ou `GFP_ATOMIC` conforme flags | Sem IPC; herança determinística local | Propaga obrigatoriamente `lineage_id`, domínio e estado de contenção ao filho; se alocação falhar (`ENOMEM`), bloqueia criação da tarefa (*fail-closed*, `KLSM-I04`, `K-T21`). |
| `KLSM-H04` | `task_fix_setuid` | Mutação de UID/GID e privilégios de credencial | Bloqueante (processo) | Consulta local de regra de segregação | Impede escalada de privilégio de serviço segregado para `root` ou descarte indevido de marcação de domínio (`K-I09`, `K-T28`, `MAC-NA-05`). |
| `KLSM-H05` | `ptrace_access_check` | Inspeção de memória/registradores e *attach* entre processos | Pode ser atômico | Cache somente (sem dormir) | Nega `ptrace` cruzado entre domínios ou contra serviços `ATK-M01..M12` e domínios `arkhe_*`, reforçando `Yama` (`KLSM-I07`, `MAC-NA-05`). |
| `KLSM-H06` | `file_open` | Abertura de arquivo sobre `struct file` já resolvido | Bloqueante (processo) | Obrigatória para caminhos/inodes governados | Bloqueia escrita direta de `arkhe_p8_tool_exec_t` no `arkhe_effect_ledger_t` (`MAC-NA-02`), acesso de `P7` a segredos de `TD3` (`K-T27`) e compartilhamento implícito de armazenamento (`MAC-NA-07`). |
| `KLSM-H07` | `inode_permission` | Verificação de acesso a inode (leitura/escrita/execução) | Pode ocorrer em RCU-walk (`MAY_NOT_BLOCK`) | Somente cache em RCU-walk; `ECHILD` para fallback bloqueante | Em modo `MAY_NOT_BLOCK` sem entrada válida no cache, retorna `-ECHILD` para refazer em modo bloqueante ou nega *fail-closed* se persistir falha (`KLSM-I07`, `KLSM-I10`). |
| `KLSM-H08` | `mmap_file` | Mapeamento de memória compartilhada/executável (`MAP_SHARED`, `PROT_EXEC`) | Bloqueante (processo) | Obrigatória para regiões compartilhadas/executáveis | Bloqueia memória compartilhada mutável entre linhagens distintas (`MAC-NA-06`, `ALGM-I09`) e mapeamento executável de memória gravável não autorizada (`W^X`). |
| `KLSM-H09` | `unix_stream_connect` | Conexão IPC sobre sockets `AF_UNIX` (fronteira `P7` ↔ `P8` e serviços) | Bloqueante (processo) | Obrigatória (coordenado com `arkhe/ipc_guard/`) | Exige identidade de processo autenticada e política de fronteira explícita; bloqueia atalhos IPC não mediados (`P7P8-R05`, `K-T29`, `KDOC-12`). |
| `KLSM-H10` | `socket_connect` / `socket_sendmsg` | Abertura de conexão de rede e envio de pacotes de egresso | `socket_connect` bloqueante; `socket_sendmsg` pode ser restrito | Cache + consulta para `connect`; somente cache em caminho crítico | Impõe egresso *default-deny*: apenas `arkhe_p8_egress_proxy_t` (`M24`) pode abrir egresso autorizado; bloqueia `P7` e `arkhe_quarantine_t` imediatamente (`ALGM-I10`, `MAC-NA-01`). |
| `KLSM-H11` | `kernel_module_request` / `locked_down` | Carga de módulo de kernel e operações restritas de integridade de ring 0 | Bloqueante (processo) | Verificação local estrita de trava | Reforça `MODULE_LOADING_DISABLED_AFTER_BOOT` (`K-I03`, `K-T08`, `K-T09`) e modo `Lockdown` (`K-I02`, `K-T05..K-T07`, `MAC-NA-08`) sem exceção permissiva. |
| `KLSM-H12` | `task_kill` | Envio de sinais entre processos e proteção de serviços críticos | Pode ser atômico (interrupção/RCU) | Somente cache / estado local de contenção | Impede que workloads em `TD7` ou `arkhe_quarantine_t` enviem sinais de término/interrupção a serviços `ATK-M01..M12`, permitindo apenas sinais autorizados de contenção/kill-switch (`KDOC-11`). |

---

## 5. Especificação de `arkhe/policy_hook/` (`ARKHE-MOD-05`)

O módulo `arkhe/policy_hook/` (`ARKHE-MOD-05`) fornece a interface determinística entre os hooks de `arkhe/lsm/` e o avaliador de autoridade `AOS-AUTH-001` em `arkhe-os/userspace/` (transporte detalhado em `KDOC-12`).

### 5.1 Chave Canônica de Consulta e Entrada de Cache

Cada consulta de política no kernel é identificada por uma tupla imutável de campos tipados (sem *floats*, sem ponteiros crus de *userspace*, sem strings não delimitadas):

1. `process_start_identity`: identificador imutável de instância de processo (derivado de `arkhe/identity/`, mitigando reuso de PID — `K-T13`, `D05`).
2. `lineage_id`: identificador imutável de linhagem do agente/serviço (`AGI-GO-IDENTITY-LINEAGE-001`, `delegation_depth <= 8`).
3. `subject_domain_id`: domínio lógico/MAC da tarefa solicitante (ex.: `arkhe_p7_memory_ctx_t`, `arkhe_p8_tool_exec_t`, `arkhe_quarantine_t`).
4. `hook_id`: identificador fechado do hook (`KLSM-H01..KLSM-H12`).
5. `target_object_ref`: referência resolvida pelo kernel (par `(dev, ino)` / digest de objeto / par de domínios IPC / tupla de endpoint de rede).
6. `requested_mask`: máscara fechada de operação solicitada.
7. `revocation_epoch`: época monotônica ativa conhecida pelo kernel no instante da consulta.

Cada entrada armazenada no cache em memória de `arkhe/policy_hook/` contém obrigatoriamente:
- `decision`: valor do enum fechado de `AOS-AUTH-001`.
- `denial_reason`: código fechado obrigatório sempre que `decision != ALLOW`.
- `bound_revocation_epoch`: época exata para a qual a decisão foi emitida.
- `monotonic_deadline_ns`: instante limite sobre relógio monotônico do kernel (`CLOCK_MONOTONIC` / `CLOCK_BOOTTIME`, conforme fechamento futuro de `D11`).
- `decision_digest`: digest de 32 bytes da decisão assinada validada na fronteira de *userspace* para correlação em `arkhe/audit_ring/`.

### 5.2 Mapeamento Fechado do Enum `AOS-AUTH-001` para Imposição de Kernel

A fronteira `arkhe/policy_hook/` admite exclusivamente o conjunto fechado de 5 decisões de `AOS-AUTH-001` (`ALGM-I05`). Qualquer valor fora do conjunto é tratado como erro de protocolo e convertido em negação imediata:

| Decisão `AOS-AUTH-001` | Ação em `arkhe/lsm/` | Código de Retorno | Registro em `arkhe/audit_ring/` |
| --- | --- | --- | --- |
| `ALLOW` (com `bound_revocation_epoch == current_epoch` e `now_ns < monotonic_deadline_ns`) | Prosseguir na pilha LSM | `0` | Opcional / conforme nível de auditoria do hook |
| `DENY` | Negar imediatamente | `-EACCES` | Obrigatório (com `denial_reason`) |
| `REQUIRES_HUMAN_APPROVAL` | Negar imediatamente no kernel (aprovação ocorre exclusivamente em *userspace*) | `-EACCES` | Obrigatório (com `denial_reason`) |
| `INDETERMINATE` | Negar imediatamente (*fail-closed*) | `-EACCES` | Obrigatório (com `denial_reason`) |
| `POLICY_UNAVAILABLE` | Negar imediatamente (*fail-closed*) | `-EACCES` | Obrigatório + sinal de degradação de plano de controle |
| Qualquer outro valor / expiração / *epoch* defasado / timeout / erro interno | Negar imediatamente (*fail-closed*) | `-EACCES` | Obrigatório + alerta de violação de contrato |

### 5.3 Invalidação Monotônica, Contexto Atômico e Proteção Anti-DoS

1. **Invalidação por avanço de `revocation_epoch`:** qualquer incremento monotônico de `revocation_epoch` comunicado por `arkhe_trust_authority_t` invalida imediatamente todas as entradas de cache com `bound_revocation_epoch < new_epoch`. Tentativas de regressão (`new_epoch < current_epoch`) são rejeitadas *fail-closed* e geram evento crítico de anti-rollback (`K-T29`, `K-I11`).
2. **Invalidação por contenção/quarentena:** a marcação de uma tarefa ou linhagem em estado `QUARANTINED`/`CONTAINED` (`KDOC-11`) limpa de forma síncrona todas as entradas `ALLOW` daquela linhagem antes de liberar o retorno do comando de contenção.
3. **Execução em contexto não-bloqueante:** sob *spinlock*, *softirq* ou RCU (`KLSM-I07`), `arkhe/policy_hook/` consulta exclusivamente o cache *lock-free*/RCU; em *cache miss*, não enfileira espera bloqueante e retorna `-EACCES` (ou `-ECHILD` em `inode_permission` quando `MAY_NOT_BLOCK` permite repetição bloqueante pelo VFS).
4. **Limites rígidos anti-DoS e *backpressure* *fail-closed*:** o cache e a fila de consultas pendentes para *userspace* possuem capacidade máxima fixa (alocação limitada, sem crescimento irrestrito por workload `TD7`), timeout estrito por consulta e política de descarte que **nunca converte saturação em `ALLOW`** — requisições excedentes falham fechado em `-EACCES` com contabilização em `arkhe/audit_ring/`.

---

## 6. Matriz de Testes Negativos Documentados (`KLSM-TC-01..KLSM-TC-12` — Todos `NOT_RUN`)

Todos os 12 casos de teste negativos abaixo são requisitos obrigatórios para futura verificação em `KDOC-16` e permanecem estritamente em estado **`NOT_RUN`**:

| ID | Cenário Negativo / Adversarial | Hook / Módulo Alvo | Resultado Esperado (*Fail-Closed*) | Invariantes / Ameaças | Estado |
| --- | --- | --- | --- | --- | --- |
| `KLSM-TC-01` | Avaliador `AOS-AUTH-001` indisponível ou desconectado durante consulta com *cache miss* | `arkhe/policy_hook/` | Retorno `-EACCES` (`POLICY_UNAVAILABLE`), zero degradação para `ALLOW`, evento registrado em `arkhe/audit_ring/`. | `KLSM-I04`, `ALGM-I11` | `NOT_RUN` |
| `KLSM-TC-02` | Reutilização de entrada em cache após expiração de `monotonic_deadline_ns` | `arkhe/policy_hook/` | Entrada rejeitada imediatamente; nova consulta obrigatória ou `-EACCES` se indisponível. | `KLSM-I06`, `AOS-AUTH-001` | `NOT_RUN` |
| `KLSM-TC-03` | Avanço de `revocation_epoch` seguido de nova operação com decisão antiga, ou tentativa de rollback de `revocation_epoch` | `arkhe/policy_hook/` | Entradas antigas invalidadas de imediato; tentativa de rollback rejeitada *fail-closed* com alerta crítico. | `KLSM-I06`, `K-T29` | `NOT_RUN` |
| `KLSM-TC-04` | *Cache miss* em hook executado em contexto atômico (*softirq*/RCU sem permissão de dormir) | `KLSM-H05`, `KLSM-H12`, `arkhe/policy_hook/` | Negação imediata (`-EACCES`) sem chamada bloqueante nem *deadlock*. | `KLSM-I07`, `KLSM-I04` | `NOT_RUN` |
| `KLSM-TC-05` | Processo portando `CAP_*` POSIX tenta executar operação protegida sem decisão `ALLOW` de `AOS-AUTH-001` | `KLSM-H01`, `KLSM-H06` | Negação `-EACCES` na fronteira Arkhe (prova de não-equivalência `CAP_*` ≠ `AOS-AUTH-001`). | `KLSM-I03`, `K-I07`, `K-T22` | `NOT_RUN` |
| `KLSM-TC-06` | Portador de decisão `ALLOW` de `AOS-AUTH-001` tenta obter `CAP_SYS_ADMIN` ou contornar negação do LSM MAC base / `Landlock` | `KLSM-H04`, pilha LSM | Negação preservada pelo empilhamento por interseção estrita (`KLSM-I01`, `KLSM-I03`). | `KLSM-I01`, `KLSM-I03`, `K-T23` | `NOT_RUN` |
| `KLSM-TC-07` | Processo em domínio `arkhe_p7_memory_ctx_t` tenta abrir socket externo ou executar binário de `arkhe_p8_tool_exec_t` | `KLSM-H01`, `KLSM-H10` | Bloqueio imediato `-EACCES`, evento de auditoria e solicitação de contenção (`MAC-NA-01`). | `KLSM-I09`, `ALGM-I02`, `MAC-NA-01` | `NOT_RUN` |
| `KLSM-TC-08` | Processo em `arkhe_quarantine_t` tenta transitar a si próprio para fora da quarentena ou invocar `execve`/socket/sinal contra serviço crítico | `KLSM-H01`, `KLSM-H02`, `KLSM-H12` | Negação absoluta `-EACCES`/`-EPERM`; permanência compulsória em quarentena (`MAC-NA-03`). | `KLSM-I09`, `ALGM-I08`, `MAC-NA-03` | `NOT_RUN` |
| `KLSM-TC-09` | Tentativa de habilitar modo permissivo, desabilitar `arkhe/lsm/` via `cmdline` ou desregistrar hook após inicialização | `arkhe/lsm/`, `KLSM-H11` | Rejeição *fail-closed* / bloqueio de boot (`MAC-NA-04`, `K-T06`, `K-T10`). | `KLSM-I05`, `K-T06`, `K-T10` | `NOT_RUN` |
| `KLSM-TC-10` | Tentativa de carregar módulo de kernel não assinado ou após `MODULE_LOADING_DISABLED_AFTER_BOOT` | `KLSM-H11` | Recusa absoluta pelo kernel (`Lockdown` + `arkhe/lsm/`, `MAC-NA-08`). | `K-I03`, `K-T08`, `K-T09`, `MAC-NA-08` | `NOT_RUN` |
| `KLSM-TC-11` | Ataque de *TOCTOU* trocando symlink/caminho ou mutando buffer de argumentos em *userspace* concorrentemente durante `file_open`/`execve` | `KLSM-H01`, `KLSM-H06`, `KLSM-H08` | Decisão vinculada exclusivamente ao objeto resolvido pelo kernel (`inode`/`file`/`bprm`); bypass bloqueado. | `KLSM-I10`, `K-T17` | `NOT_RUN` |
| `KLSM-TC-12` | Saturação deliberada da fila de consultas de `arkhe/policy_hook/` (flood de *cache misses* por workload `TD7`) | `arkhe/policy_hook/` | *Backpressure* *fail-closed* nega excesso com `-EACCES`, protege memória do kernel e impede *starvation* de serviços `TD2–TD5`. | `KLSM-I04`, `KLSM-I10`, `K-T20` | `NOT_RUN` |

---

## 7. Bloqueios de Promoção e Verificação Consumidora *Fail-Closed*

### 7.1 Bloqueios que Permanecem Abertos

A publicação deste documento em estado `SPECIFIED_DRAFT` valida o padrão de transição `PRE_IMPLEMENTATION_PENDING -> SPECIFIED_DRAFT` para `KDOC-09`, porém **não desbloqueia**:
- **`D03` / `ADR-KSB-003`** (`PENDING`): política da série `Linux 6.18.y LTS` e combinação normativa `MAC + Landlock + seccomp`.
- **`D05` / `ADR-KSB-005` / `AK-PD-08`** (`PENDING`): seleção definitiva do motor MAC base (`SELinux` vs. `AppArmor`) e ordem concreta de empilhamento LSM no Gate `G3`.
- **`KDOC-10..KDOC-16`** (`PRE_IMPLEMENTATION_PENDING`): contratos irmãos de ponte de capability/identidade, contenção/kill-switch, canal kernel ↔ userspace, perfil de syscalls/recursos, plataforma de referência, build reproduzível e plano de homologação.
- **`IMPLEMENTATION = NOT_AUTHORIZED`, `PRODUCTION_CONFIG = NOT_GENERATED`, `BUILD = NOT_AUTHORIZED`, `TESTS = NOT_RUN`, `HOMOLOGATION = NOT_ESTABLISHED`, `FREEZE = NOT_AUTHORIZED`**.

### 7.2 Verificação Consumidora *Fail-Closed*

Este contrato e sua transição `PRE_IMPLEMENTATION_PENDING -> SPECIFIED_DRAFT` em `docs/contracts/kernel-open-decisions-register-v0.1.json` são verificados pela suíte consumidora executável em:

- `tests/test_kernel_open_decisions_register.py::test_kernel_open_decisions_parity_fail_closed`
- `tests/test_kernel_open_decisions_register.py::test_kernel_open_decisions_fails_closed_when_specified_draft_artifact_removed`

Se este arquivo for removido, truncado ou adulterado — incluindo remoção de qualquer trava obrigatória de não-autorização, inserção de alegação proibida ou divergência em relação a `docs/contracts/kernel-open-decisions-register-v0.1.json` — a suíte `tests/test_kernel_open_decisions_register.py` falha imediatamente em modo *fail-closed*.
