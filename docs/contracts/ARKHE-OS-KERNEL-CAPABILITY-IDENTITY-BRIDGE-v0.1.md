# Especificação Normativa da Ponte de Capability e Identidade — `ARKHE-OS-KERNEL-CAPABILITY-IDENTITY-BRIDGE-v0.1` (`KDOC-10`)

> **AVISO EPISTÊMICO E TRAVAS OBRIGATÓRIAS DE NÃO-AUTORIZAÇÃO (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-OS-KERNEL-CAPABILITY-IDENTITY-BRIDGE-v0.1` (`KDOC-10`)
> - **Versão:** `v0.1.0-draft`
> - **Estado Normativo Obrigatório:** `SPECIFIED_DRAFT`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Trilha / Loop Vinculado:** `dHi93Ie89Sc` (*Arkhe-OS — Arquitetura, Trust Kernel & Homologação*)
> - **Substrato Oficial (`§2.4`):** `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` (trilha candidata `Linux 6.18.y LTS` sem patchlevel congelado; `seL4` permanece apenas referência de pesquisa futura em `AOS-MICROKERNEL`, fora do escopo `v0.1`)
> - **Módulos Demarcados (`DOMÍNIO 2`):** `arkhe/capability/` (`ARKHE-MOD-03`) e `arkhe/identity/` (`ARKHE-MOD-04`)
> - **Decisões Bloqueantes Vinculadas (`PENDING`):** `D05`, `D08`, `D12`, `ADR-KSB-005`, `ADR-KSB-008`, `ADR-KSB-012`, `AK-PD-11`
> - **Travas Obrigatórias Vigentes:**
>   - `IMPLEMENTATION = NOT_AUTHORIZED`
>   - `PRODUCTION_CONFIG = NOT_GENERATED`
>   - `BUILD = NOT_AUTHORIZED`
>   - `TESTS = NOT_RUN`
>   - `HOMOLOGATION = NOT_ESTABLISHED`
>   - `FREEZE = NOT_AUTHORIZED`

---

## 1. Propósito, Escopo Estrito e Disciplina Epistêmica (`AOS-I20`)

Este documento materializa a especificação normativa pré-implementação **`KDOC-10` (`ARKHE-OS-KERNEL-CAPABILITY-IDENTITY-BRIDGE-v0.1`)** para o substrato **`ARKHE-OS / LINUX-KERNEL-SUBSTRATE`**. Seu objetivo exclusivo é formalizar, antes de qualquer linha de código de kernel ou geração de `.config`, o contrato arquitetural dos módulos **`arkhe/capability/` (`ARKHE-MOD-03`)** e **`arkhe/identity/` (`ARKHE-MOD-04`)**, estabelecendo:

1. A **separação estrita e não-equivalência bidirecional** entre *capabilities* POSIX/Linux (`CAP_*`) e *capabilities* de domínio Arkhe (`AOS-AUTH-001` / `COSE_Sign1` Ed25519 / `AOS-CBOR-C14N-1`).
2. A **propagação imutável de identidade e linhagem de processo** (`ProcessStartIdentity` e `lineage_id`) em paridade integral com `AOS-PROC-001` e `AOS-AUTH-001`.
3. O **acoplamento verificado** entre a fronteira de kernel (`TD1`), o plano de autoridade (`ActionGate` / `TD3`) e o plano de execução mediada (`ExecutionBroker` / `ATK-M06` / `TD4`).

### 1.1 Proibições Absolutas e Travas Vigentes (`SPECIFIED_DRAFT`)

Enquanto este documento permanecer no estado `SPECIFIED_DRAFT`, aplicam-se em modo absoluto e *fail-closed* as travas abaixo:

| Trava / Dimensão | Estado Obrigatório | Regra Normativa *Fail-Closed* |
| --- | --- | --- |
| **Estado documental** | `SPECIFIED_DRAFT` | Especificação normativa pré-implementação; não constitui código executável, ABI compilada nem baseline homologado. |
| **Implementação de kernel** | `IMPLEMENTATION = NOT_AUTHORIZED` | **PROIBIDO** criar arquivos `.c`, `.h`, `.rs`, `Kconfig` ou `Makefile` sob `arkhe/capability/`, `arkhe/identity/` ou `kernel/`. |
| **Configuração `.config` de produção** | `PRODUCTION_CONFIG = NOT_GENERATED` | **PROIBIDO** gerar, comitar ou autorizar arquivo `.config` de produção nesta etapa. |
| **Build de kernel ou módulos** | `BUILD = NOT_AUTHORIZED` | **PROIBIDO** autorizar compilação operacional de kernel, módulos ou bibliotecas de ponte a partir deste rascunho. |
| **Execução de testes** | `TESTS = NOT_RUN` | Os testes negativos especificados (`CIB-NT-01..CIB-NT-10`) e `KSB-TC-015..KSB-TC-016` permanecem `NOT_RUN` até abertura da fase de verificação. |
| **Homologação** | `HOMOLOGATION = NOT_ESTABLISHED` | Nenhuma homologação foi estabelecida; permanece subordinada aos Gates `G0–G12` e evidências independentes (`KSB-EV-08`, `KSB-EV-10`, `KSB-EV-13`, `KSB-EV-16`). |
| **Congelamento (*Freeze*)** | `FREEZE = NOT_AUTHORIZED` | **PROIBIDO** congelar esta ponte ou pré-selecionar o mecanismo concreto de transporte IPC (`AK-PD-11`) enquanto `D05`, `D08`, `D12`, `ADR-KSB-005`, `ADR-KSB-008`, `ADR-KSB-012` e `AK-PD-11` permanecerem `PENDING`. |

---

## 2. Invariantes Normativos da Ponte de Capability e Identidade (`CIB-I01..CIB-I10`)

Todos os 10 invariantes abaixo são obrigatórios e verificáveis em modo *fail-closed*:

| ID | Invariante Normativo | Regra Verificável (*Fail-Closed*) | Rastreabilidade |
| --- | --- | --- | --- |
| `CIB-I01` | **Não-Equivalência Direta (`CAP_*` Linux ≠ `AOS-AUTH-001`)** | Possuir qualquer capability POSIX/Linux (`CAP_*`, inclusive `CAP_SYS_ADMIN` ou `UID=0`) **nunca** concede, substitui, infere ou amplifica autoridade de domínio `AOS-AUTH-001`. | `K-I07`, `KSB-CS-02`, `K-T22`, `KSB-TC-015` |
| `CIB-I02` | **Não-Escalada Reversa (`AOS-AUTH-001` ≠ `CAP_*` Linux)** | Portar um token ou decisão `AOS-AUTH-001` válida **nunca** concede `CAP_*` Linux, privilégio de `root`, elevação em *user namespace* nem bypass de `MAC`, `Landlock` ou `seccomp`. | `K-I07`, `KSB-CS-02`, `K-T23`, `KSB-TC-016` |
| `CIB-I03` | **Autoridade Criptográfica Exclusiva em Espaço de Usuário (`TD3`)** | Parsing canônico `AOS-CBOR-C14N-1`, verificação `COSE_Sign1` (Ed25519 puro, AAD `ARKHE-AOS-AUTH-001-v1`), interseção `EffectiveAuthority = Issuer ∩ Parent ∩ Delegation ∩ Policy ∩ Runtime` e reserva atômica de `max_uses` ocorrem exclusivamente em `arkhe-os/userspace/` (`ATK-M02`/`TD3`); `arkhe/capability/` valida apenas descritores/handles opacos emitidos por `TD3`. | `AK-I04`, `AOS-AUTH-001`, `K-T26`, `K-T27` |
| `CIB-I04` | **Identidade Imutável de Início de Processo (`ProcessStartIdentity`)** | Toda tarefa sob mediação recebe no nascimento uma tupla imutável `ProcessStartIdentity` = `(pid, start_time_ns, boot_id, uid, gid, binary_hash)` em paridade 1:1 com `AOS-PROC-001` e `AOS-AUTH-001`; `PID` isolado jamais é aceito como identificador de segurança. | `K-I03`, `AOS-PROC-001`, `AUTH-G0-02`, `K-T13` |
| `CIB-I05` | **Propagação Imutável de Linhagem (`lineage_id`)** | Em `fork`/`clone`, o processo filho herda obrigatoriamente e de forma imutável a raiz de `lineage_id`, `parent_pid` e o teto de domínio `trust_domain` do pai, impedindo ocultação de linhagem ou fuga de cotas (`B_descendentes <= B_linhagem`). | `K-I03`, `K-I07`, `AOS-PROC-001`, `K-T17` |
| `CIB-I06` | **Proibição de Herança Implícita de Capacidades em `fork`/`exec`** | `implicit_fork_inheritance_allowed = false`: descritores/handles de `arkhe/capability/` não são herdados tacitamente através de `fork` ou `execve`; toda delegação exige emissão explícita e estritamente restritiva por `TD3`, com descarte de `CAP_AMBIENT` e vedação de `SUID`/`SGID` em `TD7`. | `K-I05`, `AOS-PROC-001`, `K-T15`, `K-T24`, `K-T28` |
| `CIB-I07` | **Separação `ProtocolIdentity ≠ ArkheAuthority`** | Identidades externas vinculadas em `AOS-IDENTITY-BINDING-001` (`SPIFFE`, `DID`, `UCAN`) ou credenciais de socket (`SO_PEERCRED`) provam apenas identidade de origem, jamais substituindo autorização explícita `AOS-AUTH-001`. | `AOS-IDENTITY-BINDING-001` (`UCF-I01`), `K-I08`, `K-T22` |
| `CIB-I08` | **Monotonicidade de `revocation_epoch` e Expiração Monotônica** | Todo handle gerenciado por `arkhe/capability/` carrega `revocation_epoch` e `monotonic_deadline_ns`; qualquer incremento global da época de revogação invalida imediatamente todos os handles de época inferior em modo *fail-closed*. | `K-I05`, `K-I10`, `AOS-AUTH-001`, `K-T29` |
| `CIB-I09` | **Revalidação Independente na Fronteira `ActionGate` ↔ `ExecutionBroker` (`D12`)** | O `ExecutionBroker` (`ATK-M06` / `TD4`) revalida independentemente `ProcessStartIdentity` (via `arkhe/identity/`), validade do handle/decisão `AOS-AUTH-001` e `arguments_digest` (`AOS-AUTH-001:ARGS:v1`) antes do despacho, sob rootfs/estado íntegro (`dm-verity`/`fs-verity`/`LUKS2`). | `K-I04`, `K-I09`, `D12`, `ADR-KSB-012`, `K-T31`, `K-T32` |
| `CIB-I10` | **Neutralidade de Transporte IPC e Trava Pós-Boot (`D08` / `AK-PD-11`)** | A ponte `arkhe/capability/` ↔ `arkhe-os/userspace/` define contrato lógico versionado (`AOS-IPC-001`) sem pré-selecionar o mecanismo concreto de transporte (mantido `PENDING` em `AK-PD-11`), exigindo rejeição de campos desconhecidos e preservação da trava `MODULE_LOADING_DISABLED_AFTER_BOOT`. | `D08`, `ADR-KSB-008`, `AK-PD-11`, `K-I03`, `AK-I09` |

---

## 3. Fronteira Estrita `CAP_*` Linux ≠ `AOS-AUTH-001` (`arkhe/capability/` — `ARKHE-MOD-03`)

### 3.1 Matriz Normativa de Separação de Domínios

| Dimensão | Capabilities POSIX/Linux (`CAP_*`) | Capabilities Arkhe (`AOS-AUTH-001`) | Regra de Não-Interferência (`CIB-I01`, `CIB-I02`) |
| --- | --- | --- | --- |
| **Camada de Origem** | Substrato de kernel (`TD1` — `ARKHE-OS / LINUX-KERNEL-SUBSTRATE`) | Plano de autoridade em espaço de usuário (`TD3` — `Capability Authority` / `ATK-M02`) | Domínios ortogonais sem conversão automática. |
| **Representação** | Máscaras de bits em `struct cred` (`effective`, `permitted`, `inheritable`, `ambient`, `bounding`) | Envelope `COSE_Sign1` (Ed25519 puro) sobre payload `AOS-CBOR-C14N-1` + `decision` assinada | Nenhum bit `CAP_*` mapeia para escopo `authorized_scope` de `AOS-AUTH-001`. |
| **Escopo Controlado** | Primitivas de SO (ex.: `CAP_NET_BIND_SERVICE` em serviço segregado `TD2`) | Ações de domínio, recursos, `arguments_digest`, `max_uses`, `delegation_depth`, `approval_reference` | Autorização de negócio/efeito nunca é satisfeita por `CAP_*` ou `UID=0`. |
| **Herança em `fork`/`exec`** | Restrita por `bounding set`, `PR_SET_NO_NEW_PRIVS=1` e `CAP_AMBIENT` zerado | **Zero herança implícita** (`implicit_fork_inheritance_allowed = false`); delegação apenas explícita e restritiva | Processo filho nunca herda handles de `arkhe/capability/` sem nova vinculação. |
| **Revogação** | Descarte local irreversível no processo | Estado monotônico `(revocation_epoch, sequence)` com reserva atômica local e propagação imediata ao kernel | Revogação em `TD3` invalida handles no kernel sem depender de cooperação do processo. |

### 3.2 Contrato do Descritor Opaco de Ponte (`KernelCapabilityHandle`)

Para evitar duplicação de lógica criptográfica complexa em *ring 0* (`AK-I04`, `CIB-I03`), `arkhe/capability/` **não** armazena chaves privadas nem realiza verificação `COSE_Sign1` autônoma. Após validação completa em `TD3` (`arkhe-os/userspace/`), o plano de autoridade registra um handle efêmero e não-transferível vinculado à tarefa:

| Campo Lógico | Tipo / Restrição | Finalidade Normativa |
| --- | --- | --- |
| `handle_id` | Identificador opaco único de 128 bits (local ao ciclo de boot) | Referência semântica de consulta entre `arkhe/lsm/`, `arkhe/capability/` e `TD3`/`TD4`. |
| `decision_id_digest` | Digest SHA-256 (32 bytes) da decisão `AOS-AUTH-001` validada | Vínculo auditável com o registro assinado em *userspace*. |
| `bound_process_identity_digest` | Digest SHA-256 de `ProcessStartIdentity` da tarefa detentora | Impede transferência de handle entre processos ou após reuso de PID (`CIB-I04`). |
| `lineage_id` | Identificador hierárquico de linhagem | Vínculo de contabilidade e contenção de linhagem (`CIB-I05`). |
| `scope_mask` | Máscara mínima de classe de operação mediável pelo kernel | Restrição local para enforcement complementar em `arkhe/lsm/` (nunca mais ampla que `AOS-AUTH-001`). |
| `revocation_epoch` | Inteiro monotônico não decrescente (`uint64`) | Invalidação instantânea em massa quando `global_epoch > revocation_epoch` (`CIB-I08`). |
| `monotonic_deadline_ns` | Instante monotônico limite (`CLOCK_BOOTTIME`) | Expiração determinística imune a *clock skew* (`K-T12`). |
| `transferable` | Constante booleana `false` | Proíbe envio via `SCM_RIGHTS`, herança em `fork` ou persistência após `execve` (`CIB-I06`). |

---

## 4. Propagação Imutável de Identidade e Linhagem (`arkhe/identity/` — `ARKHE-MOD-04`)

### 4.1 Estrutura Imutável de Tarefa em Paridade com `AOS-PROC-001`

O módulo `arkhe/identity/` anexa um blob imutável (alocado via `lsm_blob_sizes` de `security/`) a cada tarefa gerenciada, mantendo paridade 1:1 com `docs/contracts/AOS-PROC-001.schema.json` e `docs/contracts/AOS-AUTH-001.schema.json`:

| Campo | Origem no Kernel (`TD1`) | Mutabilidade | Regra de Segurança |
| --- | --- | --- | --- |
| `pid` | PID no namespace de origem | Fixo na criação | Nunca utilizado isoladamente para decisões de segurança (`CIB-I04`). |
| `start_time_ns` | Relógio monotônico do kernel na criação da tarefa | **Imutável** | Elimina ambiguidade por reuso de PID (`K-T13`, `AUTH-G0-02`). |
| `boot_id` | Identificador único do ciclo de boot (`boot_instance_id`) | **Imutável** | Impede replay entre reinicializações (`K-T36`). |
| `uid` / `gid` | Credencial efetiva capturada na inicialização/execução | Atualizado apenas em transição controlada de `execve` | Bloqueia escalada silenciosa; força revogação de handles anteriores. |
| `binary_hash` | Digest SHA-256 do executável verificado na abertura (`bprm_check_security`) | **Imutável** até novo `execve` | Garante integridade de imagem em paridade com `dm-verity`/`fs-verity` (`D12`). |
| `lineage_id` | Herdado do pai + extensão determinística do filho | **Imutável** | Proíbe desvinculação de processo filho para burlar `cgroups v2` ou quarentena (`K-T17`). |
| `parent_pid` | PID do criador no momento de `fork`/`clone` | **Imutável** | Preserva rastreabilidade mesmo após *reparenting* para `init`/`subreaper`. |
| `trust_domain` | Domínio canônico (`TD2`..`TD7`) | **Somente restritivo** (nunca promoção `TD7 -> TD2..TD6`) | Impede movimentação lateral ascendente entre domínios de confiança. |

### 4.2 Semântica de Transições de Ciclo de Vida

1. **Em `fork()` / `clone()`:** `arkhe/identity/` cria nova `ProcessStartIdentity` (novo `pid` e `start_time_ns`), copia de forma imutável `boot_id`, `binary_hash`, `trust_domain` e estende `lineage_id`; `arkhe/capability/` **não** copia nenhum `KernelCapabilityHandle` ativo para o processo filho (`CIB-I06`).
2. **Em `execve()`:** `arkhe/identity/` recalcula `binary_hash` sobre o binário verificado e emite nova `ProcessStartIdentity` preservando `lineage_id` e impedindo amplificação de `trust_domain`; `arkhe/capability/` revoga imediatamente todos os handles vinculados à imagem anterior e garante limpeza de `CAP_AMBIENT` (`K-T15`, `K-T24`).
3. **Em `exit()` / `task_free`:** `arkhe/capability/` invalida e zera memória de todos os handles vinculados antes da reciclagem do `PID`, eliminando janelas de *TOCTOU* (`K-T13`).
4. **Transições proibidas (`AOS-PROC-001`):** qualquer tentativa de transição de tarefa em `QUARANTINED`, `CONTAINED`, `STOPPING`, `ZOMBIE`, `TERMINATED` ou `REAPED` de volta a `RUNNING`/`READY` é bloqueada em modo *fail-closed* em cooperação com `arkhe/containment/` (`KDOC-11`).

---

## 5. Acoplamento `ActionGate` ↔ `ExecutionBroker` e Fronteira IPC (`D08`, `D12`, `AK-PD-11`)

1. **Fronteira `TB04` (`ActionGate` ↔ `ExecutionBroker`, `D12` / `ADR-KSB-012`):**
   - Ao receber uma solicitação de efeito de `TD7`, o `ExecutionBroker` (`ATK-M06` / `TD4`) consulta a identidade imutável do chamador (`ProcessStartIdentity` e `lineage_id`) via ponte autenticada de `arkhe/identity/`, compara-a bit-a-bit com o campo `process_start_identity` da decisão `AOS-AUTH-001` e recalcula `arguments_digest` (`AOS-AUTH-001:ARGS:v1`) antes do despacho (`CIB-I09`, `K-T31`).
   - Qualquer divergência de identidade, *symlink*/caminho alterado (*TOCTOU*), estado de disco/rootfs degradado (`dm-verity`/`fs-verity`/`LUKS2`) ou handle expirado resulta em rejeição imediata (`DENY`) sem emissão de efeito externo (`K-I04`, `K-I09`).
2. **Fronteira `TB02` (Transporte Kernel ↔ Userspace `AOS-IPC-001`, `D08` / `ADR-KSB-008` / `AK-PD-11`):**
   - Esta especificação define exclusivamente a semântica de mensagens autenticadas e rejeição *fail-closed* de campos desconhecidos; a escolha do transporte físico (ex.: Generic Netlink versionado, ring buffer dedicado ou UDS autenticado com `SO_PEERCRED` + `COSE_Sign1`) permanece explicitamente **`PENDING`** em `D08`/`AK-PD-11` e será detalhada em `KDOC-12`.
   - Em qualquer alternativa escolhida, exige-se preservação da trava `MODULE_LOADING_DISABLED_AFTER_BOOT` (`K-I03`, `KSB-CS-03`) e vedação de modificação dos blobs de identidade por processos de `TD7`.

---

## 6. Vínculos de Decisão e Rastreabilidade Normativa

Esta especificação **não resolve nem fecha prematuramente** nenhuma decisão pendente. Todas as decisões vinculadas permanecem `PENDING` em `docs/contracts/kernel-open-decisions-register-v0.1.json`:

| Âncora de Decisão | Tipo | Status Atual | Impacto Normativo sobre `KDOC-10` |
| --- | --- | --- | --- |
| `D05` | Decisão Aberta (Threat Model) | `PENDING` | Coordena a propagação de `ProcessStartIdentity` com o empilhamento LSM e o motor MAC base (`SELinux` vs. `AppArmor`). |
| `ADR-KSB-005` | ADR Pendente (Security Baseline) | `PENDING` | Alinha rótulos MAC de tarefa/processo com `trust_domain` e `lineage_id` mantidos por `arkhe/identity/`. |
| `D08` | Decisão Aberta (Threat Model) | `PENDING` | Fixa o transporte autenticado `AOS-IPC-001`, a fronteira operacional `CAP_*` vs. `AOS-AUTH-001` e a trava pós-boot de módulos. |
| `ADR-KSB-008` | ADR Pendente (Security Baseline) | `PENDING` | Formaliza os controles de não-equivalência `KSB-CS-02` e `KSB-CS-03` (`MODULE_LOADING_DISABLED_AFTER_BOOT`). |
| `D12` | Decisão Aberta (Threat Model) | `PENDING` | Fixa a estratégia de `initramfs`/`rootfs` (`dm-verity`/`fs-verity`), `LUKS2` e o acoplamento criptográfico `ActionGate` ↔ `ExecutionBroker`. |
| `ADR-KSB-012` | ADR Pendente (Security Baseline) | `PENDING` | Formaliza integridade autenticada de armazenamento e revalidação independente de capability/argumentos no broker. |
| `AK-PD-11` | Decisão de Plataforma (Unified Tree) | `PENDING` | Seleciona o mecanismo canônico de transporte da ABI Kernel ↔ Userspace e seus limites anti-DoS no Gate `G5`. |

---

## 7. Matriz de Testes Negativos Especificados (`CIB-NT-01..CIB-NT-10` — Todos `NOT_RUN`)

Todos os casos negativos abaixo permanecem estritamente **`NOT_RUN`** até autorização de implementação e construção do harness em `KDOC-16`:

| ID | Teste Negativo Obrigatório | Invariante | Ameaça | Resultado Esperado (*Fail-Closed*) | Estado |
| --- | --- | --- | --- | --- | --- |
| `CIB-NT-01` | Processo com `CAP_SYS_ADMIN` / `CAP_*` Linux invoca operação Arkhe sem decisão `AOS-AUTH-001` | `CIB-I01` | `K-T22` | Rejeição imediata `DENY` (`KSB-TC-015`). | `NOT_RUN` |
| `CIB-NT-02` | Portador de decisão `AOS-AUTH-001` válida tenta obter `CAP_*` Linux ou contornar `Landlock`/`seccomp` | `CIB-I02` | `K-T23` | Rejeição imediata `-EPERM` (`KSB-TC-016`). | `NOT_RUN` |
| `CIB-NT-03` | Tentativa de apresentar token `COSE_Sign1` bruto diretamente ao kernel para bypass de `TD3` | `CIB-I03` | `K-T26`, `K-T27` | Rejeição *fail-closed*; `arkhe/capability/` aceita apenas handles registrados por `TD3`. | `NOT_RUN` |
| `CIB-NT-04` | Reuso de `PID` após término de processo detentor de handle válido | `CIB-I04` | `K-T13` | Divergência de `start_time_ns`/`binary_hash` causa rejeição imediata `DENY`. | `NOT_RUN` |
| `CIB-NT-05` | Processo filho em `TD7` tenta desvincular-se de `lineage_id` após `fork` e *reparenting* | `CIB-I05` | `K-T17` | `lineage_id` permanece imutável; cota e contenção continuam vinculadas à linhagem raiz. | `NOT_RUN` |
| `CIB-NT-06` | Processo filho tenta reutilizar `KernelCapabilityHandle` do pai após `fork` ou `execve` | `CIB-I06` | `K-T15`, `K-T24` | Handle não herdado/revogado em `execve`; tentativa retorna `DENY` (`-EACCES`). | `NOT_RUN` |
| `CIB-NT-07` | Processo com `SO_PEERCRED` ou `ProtocolIdentity` válida sem token `AOS-AUTH-001` tenta efeito protegido | `CIB-I07` | `K-T22` | Rejeição `DENY` (`UCF-I01`: identidade nunca equivale a autoridade). | `NOT_RUN` |
| `CIB-NT-08` | Uso de handle após incremento de `revocation_epoch` em `TD3` | `CIB-I08` | `K-T29` | Invalidação imediata no kernel; operação negada *fail-closed*. | `NOT_RUN` |
| `CIB-NT-09` | Adulteração de argumentos (*argument smuggling*) entre `ActionGate` e `ExecutionBroker` | `CIB-I09` | `K-T31` | Divergência de `arguments_digest` (`AOS-AUTH-001:ARGS:v1`) bloqueia despacho no broker. | `NOT_RUN` |
| `CIB-NT-10` | Execução de binário `SUID` ou retenção de `CAP_AMBIENT` em carga de trabalho `TD7` | `CIB-I06` | `K-T15`, `K-T24` | Elevação bloqueada por `PR_SET_NO_NEW_PRIVS` e limpeza obrigatória em `bprm_check_security`. | `NOT_RUN` |

---

## 8. Verificação Consumidora *Fail-Closed*

Este documento normativo (`KDOC-10`) é validado automaticamente pela suíte consumidora em:

- `tests/test_kernel_open_decisions_register.py` (executada em `.github/workflows/contracts-guard.yml`)

A remoção deste arquivo, a adulteração de qualquer trava obrigatória (`IMPLEMENTATION = NOT_AUTHORIZED`, `PRODUCTION_CONFIG = NOT_GENERATED`, `BUILD = NOT_AUTHORIZED`, `TESTS = NOT_RUN`, `HOMOLOGATION = NOT_ESTABLISHED`, `FREEZE = NOT_AUTHORIZED`), a omissão dos módulos demarcados (`arkhe/capability/`, `arkhe/identity/`), a omissão das âncoras de decisão (`D05`, `D08`, `D12`, `ADR-KSB-005`, `ADR-KSB-008`, `ADR-KSB-012`, `AK-PD-11`), a omissão da fronteira `CAP_*` vs. `AOS-AUTH-001` ou a divergência de status em `docs/contracts/kernel-open-decisions-register-v0.1.json` e `docs/contracts/ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1.md` fazem o teste consumidor falhar imediatamente em modo *fail-closed*.
