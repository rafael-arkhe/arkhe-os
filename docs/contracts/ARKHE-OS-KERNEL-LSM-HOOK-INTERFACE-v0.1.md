# Especificação Normativa da Interface LSM e Hooks Arkhe — `ARKHE-OS-KERNEL-LSM-HOOK-INTERFACE-v0.1` (`KDOC-09`)

> **AVISO EPISTÊMICO E TRAVAS OBRIGATÓRIAS DE NÃO-AUTORIZAÇÃO (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-OS-KERNEL-LSM-HOOK-INTERFACE-v0.1` (`KDOC-09`)
> - **Versão:** `v0.1.0-draft`
> - **Estado Normativo Obrigatório:** `SPECIFIED_DRAFT`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Trilha / Loop Vinculado:** `dHi93Ie89Sc` (*Arkhe-OS — Arquitetura, Trust Kernel & Homologação*)
> - **Substrato Oficial (`§2.4`):** `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` (trilha candidata `Linux 6.18.y LTS` sem patchlevel congelado; `seL4` permanece apenas referência de pesquisa futura em `AOS-MICROKERNEL`, fora do escopo `v0.1`)
> - **Módulos Demarcados (`DOMÍNIO 2`):** `arkhe/lsm/` (`ARKHE-MOD-02`) e `arkhe/policy_hook/` (`ARKHE-MOD-05`)
> - **Decisões Bloqueantes Vinculadas (`PENDING`):** `D03`, `D05`, `ADR-KSB-003`, `ADR-KSB-005`, `AK-PD-08`
> - **Travas Obrigatórias Vigentes:**
>   - `IMPLEMENTATION = NOT_AUTHORIZED`
>   - `PRODUCTION_CONFIG = NOT_GENERATED`
>   - `BUILD = NOT_AUTHORIZED`
>   - `TESTS = NOT_RUN`
>   - `HOMOLOGATION = NOT_ESTABLISHED`
>   - `FREEZE = NOT_AUTHORIZED`

---

## 1. Propósito, Escopo Estrito e Disciplina Epistêmica (`AOS-I20`)

Este documento materializa a especificação normativa pré-implementação **`KDOC-09` (`ARKHE-OS-KERNEL-LSM-HOOK-INTERFACE-v0.1`)** para o substrato **`ARKHE-OS / LINUX-KERNEL-SUBSTRATE`**. Seu objetivo exclusivo é formalizar, antes de qualquer linha de código de kernel ou geração de `.config`, a interface de acoplamento dos módulos **`arkhe/lsm/` (`ARKHE-MOD-02`)** e **`arkhe/policy_hook/` (`ARKHE-MOD-05`)** sobre o subsistema Linux upstream **`security/`**, preservando semântica estritamente *fail-closed*, empilhamento determinístico de LSM (*LSM stacking*) e subordinação integral ao plano de autoridade em espaço de usuário (`arkhe-os/userspace/`).

### 1.1 Proibições Absolutas e Travas Vigentes (`SPECIFIED_DRAFT`)

Enquanto este documento permanecer no estado `SPECIFIED_DRAFT`, vigoram em modo absoluto e *fail-closed* as seguintes travas:

| Trava / Dimensão | Estado Obrigatório | Regra Normativa *Fail-Closed* |
| --- | --- | --- |
| **Estado documental** | `SPECIFIED_DRAFT` | Especificação normativa pré-implementação; não equivale a código executável, política compilada nem baseline homologado. |
| **Implementação de kernel** | `IMPLEMENTATION = NOT_AUTHORIZED` | **PROIBIDO** criar arquivos `.c`, `.h`, `.rs`, `Kconfig` ou `Makefile` sob `arkhe/lsm/`, `arkhe/policy_hook/` ou `security/`. |
| **Configuração `.config` de produção** | `PRODUCTION_CONFIG = NOT_GENERATED` | **PROIBIDO** gerar, comitar ou autorizar `.config` de produção ou perfis `CONFIG_LSM=...` finais antes do fechamento de `D03`, `D04` e `D05`. |
| **Build de kernel ou módulos** | `BUILD = NOT_AUTHORIZED` | **PROIBIDO** autorizar compilação operacional de kernel, módulos LSM ou políticas MAC compiladas a partir deste rascunho. |
| **Execução de testes** | `TESTS = NOT_RUN` | Os testes negativos especificados (`LHI-NT-01..LHI-NT-10`) e `KSB-TC-010..KSB-TC-012` permanecem `NOT_RUN` até abertura da fase de verificação. |
| **Homologação** | `HOMOLOGATION = NOT_ESTABLISHED` | Nenhuma homologação foi estabelecida; permanece condicionada aos Gates `G0–G12` e evidências independentes (`KSB-EV-10`). |
| **Congelamento (*Freeze*)** | `FREEZE = NOT_AUTHORIZED` | **PROIBIDO** congelar a interface LSM ou pré-selecionar unilateralmente o motor MAC (`SELinux` vs. `AppArmor`) enquanto `D05`/`ADR-KSB-005`/`AK-PD-08` permanecerem `PENDING`. |

### 1.2 Separação Estrutural e Bloqueios Arquiteturais

1. **Base Linux upstream não destrutiva (`AK-I01`, `AK-I08`):** `arkhe/lsm/` e `arkhe/policy_hook/` acoplam-se exclusivamente às interfaces oficiais do framework LSM em `security/` (`security_add_hooks`, `lsm_blob_sizes`, `DEFINE_LSM`), sem *fork* destrutivo nem modificação invasiva de `fs/`, `net/`, `mm/` ou `kernel/`.
2. **Preservação do Arkhe Trust Layer em espaço de usuário (`AK-I03`, `AK-I04`):** `arkhe/lsm/` e `arkhe/policy_hook/` atuam exclusivamente como pontos mínimos de mediação e cache de decisão em *ring 0*; a lógica criptográfica, a avaliação completa de política e a autoridade canônica (`AOS-AUTH-001`, `ATK-M01..M12`) permanecem em `arkhe-os/userspace/`.
3. **Bloqueio Arquitetural 2 (Enforcement Duplo):** a aprovação no `ActionGate` em espaço de usuário não constitui barreira única; `arkhe/lsm/` compõe o enforcement complementar obrigatório na fronteira do kernel juntamente com `ExecutionBroker` (`ATK-M06`), `Landlock`, `seccomp`, *namespaces* e `cgroups v2` (`K-I04`, `K-T32`).
4. **Bloqueio Arquitetural 1 (Limite de Confiança de `TD1`):** o comprometimento do substrato de kernel (`TD1`) invalida garantias locais de `arkhe/lsm/`; garantias pós-comprometimento dependem de raiz externa (`TD0`) e atestação independente (`KDOC-06`, `KDOC-07`).

---

## 2. Invariantes Normativos da Interface LSM (`LHI-I01..LHI-I10`)

Todos os 10 invariantes abaixo são obrigatórios para qualquer futura implementação após o levantamento das travas de autorização:

| ID | Invariante Normativo | Regra Verificável (*Fail-Closed*) | Rastreabilidade |
| --- | --- | --- | --- |
| `LHI-I01` | **Empilhamento por Interseção Estrita** | Toda decisão na pilha `security/` é avaliada por conjunção lógica (*AND*): basta um único módulo LSM (`SELinux`/`AppArmor`, `Lockdown`, `Yama`, `Landlock` ou `arkhe/lsm/`) retornar erro negativo (`-EACCES`/`-EPERM`) para a operação ser negada sem possibilidade de sobrescrita. | `K-I05`, `AK-PD-08`, `ALGM-I04` |
| `LHI-I02` | **Proibição de Bypass ou Sobrescrita Permissiva** | `arkhe/lsm/` **nunca** pode converter uma negação de LSM anterior, `DAC`, `Landlock` ou `seccomp` em permissão (`ALLOW`), nem relaxar restrições impostas por `Kernel Lockdown`. | `K-I02`, `K-I05`, `K-T10` |
| `LHI-I03` | **Sem Modo Permissivo Silencioso em Produção** | É vedado alternar `arkhe/lsm/` ou o LSM MAC base para modo permissivo (*permissive*) ou desabilitar hooks em runtime após a fase de inicialização controlada; qualquer tentativa de desativação falha fechado (`-EPERM`) e registra alerta crítico. | `K-I05`, `K-T06`, `K-T10`, `K-T14` |
| `LHI-I04` | **Falha Fechada em Erro Interno ou Indisponibilidade (`arkhe/policy_hook/`)** | Qualquer *cache miss* sem resposta válida do plano de autoridade em *userspace* (`ATK-M03`/`ATK-M04`), *timeout*, erro de alocação, falha de serialização ou corrupção de estado em `arkhe/policy_hook/` resulta obrigatoriamente em `DENY` (`-EACCES`), nunca em `ALLOW`. | `K-I10`, `K-T30`, `AK-I09` |
| `LHI-I05` | **Expiração Monotônica e Invalidação por Época no Cache** | Toda entrada em cache de `arkhe/policy_hook/` vincula-se a um instante de expiração monotônico (`CLOCK_BOOTTIME` / `monotonic_deadline_ns`) e à `revocation_epoch` vigente; qualquer avanço de `revocation_epoch` invalida imediatamente todas as entradas de época inferior. | `K-I05`, `K-I10`, `K-T12`, `K-T29` |
| `LHI-I06` | **Separação de Blobs e Isolamento de Memória LSM** | Metadados de `arkhe/lsm/` em `task_struct`, `cred`, `inode`, `file` e `sock` são alocados exclusivamente via infraestrutura oficial `lsm_blob_sizes` de `security/`, sem modificar layouts privados de outros LSMs nem expor ponteiros crus ao espaço de usuário. | `AK-I01`, `AK-I02`, `K-I02` |
| `LHI-I07` | **Neutralidade de Motor MAC (`D05` / `ADR-KSB-005` / `AK-PD-08`)** | A interface de `arkhe/lsm/` é agnóstica à escolha final entre `SELinux` e `AppArmor`; nenhum contrato de hook pode assumir símbolos internos exclusivos de um motor MAC enquanto `D05`, `ADR-KSB-005` e `AK-PD-08` permanecerem `PENDING`. | `D05`, `ADR-KSB-005`, `AK-PD-08`, `AK-I06` |
| `LHI-I08` | **Paridade com Identidade Imutável e Ponte de Capability (`KDOC-10`)** | Todo hook de mediação de `arkhe/lsm/` consome o vínculo imutável `ProcessStartIdentity` e `lineage_id` provido por `arkhe/identity/` (`ARKHE-MOD-04`) e consulta apenas descritores validados por `arkhe/capability/` (`ARKHE-MOD-03`), nunca confiando em `PID` nu nem em `CAP_*` Linux como autoridade Arkhe. | `K-I03`, `K-I07`, `KDOC-10` |
| `LHI-I09` | **Contrapressão de Auditoria *Fail-Closed*** | Todo evento de negação (`DENY`), violação de integridade ou transição de política mediado por `arkhe/lsm/` emite registro estruturado para `arkhe/audit_ring/` (`ARKHE-MOD-06`); sob saturação do anel de auditoria para operações sensíveis de `TD7`, a operação é negada *fail-closed* (sem descarte silencioso). | `K-I10`, `K-I12`, `K-T33`, `KDOC-12` |
| `LHI-I10` | **Rebaseabilidade na Série `Linux 6.18.y LTS` (`D03` / `ADR-KSB-003`)** | A superfície de acoplamento sobre `security/` limita-se a hooks estáveis da série candidata `Linux 6.18.y LTS` (sem patchlevel congelado), garantindo absorção contínua de correções de segurança (CVEs) sem divergência estrutural irreversível. | `D03`, `ADR-KSB-003`, `AK-I08` |

---

## 3. Arquitetura de Empilhamento LSM sobre `security/` (`arkhe/lsm/`)

### 3.1 Posição Normativa na Pilha `security/` (Sem Pré-Seleção de `AK-PD-08`)

Em conformidade com `D05`, `ADR-KSB-005` e `AK-PD-08` (mantidos `PENDING`), o substrato `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` adota empilhamento oficial de LSMs sobre `security/` por **interseção estrita** (*fail-closed*):

```text
[Chamada de Sistema / Operação de Kernel]
   │
   ├─► 1. Filtro seccomp-bpf (default-deny de syscalls — KDOC-13)
   ├─► 2. Verificação DAC / Capabilities POSIX Linux (CAP_* — apenas substrato SO)
   └─► 3. Pilha LSM em security/ (interseção estrita: qualquer erro -> DENY)
          ├── Kernel Lockdown (integridade/confidencialidade de ring 0 — D04)
          ├── Yama (restrição de ptrace entre processos)
          ├── Motor MAC Base (SELinux OU AppArmor — PENDING em D05 / ADR-KSB-005 / AK-PD-08)
          ├── Landlock (confinamento hierárquico de caminhos/objetos — D06 / KDOC-13)
          └── arkhe/lsm/ (ARKHE-MOD-02 — mediação de domínio, linhagem e policy_hook)
                 └── consulta determinística em arkhe/policy_hook/ (ARKHE-MOD-05)
                        └── cache local (TTL monotônico + revocation_epoch)
                            ou consulta síncrona controlada a arkhe-os/userspace/ (ATK-M03/M04)
```

### 3.2 Regras Normativas de Ordem e Convivência

1. **Ordem de avaliação *fail-closed*:** qualquer negação em estágio anterior (`seccomp`, `DAC`, `Lockdown`, `Yama`, MAC base ou `Landlock`) encerra a operação imediatamente com código negativo; `arkhe/lsm/` não é invocado para reverter negações.
2. **Proibição de desabilitação via `cmdline`:** parâmetros de inicialização que tentem remover `arkhe` ou o LSM MAC base da lista `lsm=` constituem violação de integridade de boot (`K-I01`, `K-T06`), sendo detectados pela cadeia de medição (`KDOC-06`) com transição para `BOOT_BLOCKED`.
3. **Semântica de inicialização:** durante o *early boot* anterior à prontidão do plano de autoridade em *userspace*, `arkhe/lsm/` aplica perfil mínimo estritamente restrito aos domínios `TD2`/`TD5` definidos em manifesto de boot verificado; nenhum workload não confiável (`TD7`) pode ser iniciado antes da ativação integral de `arkhe/policy_hook/` e da trava `MODULE_LOADING_DISABLED_AFTER_BOOT` (`K-I03`).

---

## 4. Catálogo Normativo de Hooks LSM (`arkhe/lsm/` — `ARKHE-MOD-02`)

A tabela abaixo fixa o conjunto mínimo e suficiente de pontos de acoplamento sobre `security/` necessários para cumprir `K-I02..K-I10`, mantendo superfície mínima de ataque e rebaseabilidade (`D03`/`ADR-KSB-003`):

| Grupo | Hook LSM (`security/`) | Responsabilidade Normativa em `arkhe/lsm/` | Regra *Fail-Closed* | Ameaças Mitigadas |
| --- | --- | --- | --- | --- |
| **Ciclo de Vida e Identidade** | `task_alloc` / `task_free` | Delegar alocação e liberação do blob de identidade (`ProcessStartIdentity`, `lineage_id`, `trust_domain`) a `arkhe/identity/` (`KDOC-10`), garantindo herança imutável de linhagem. | Falha de alocação bloqueia criação da tarefa (`-ENOMEM`); sem tarefa "sem identidade". | `K-T13`, `K-T17` |
| **Ciclo de Vida e Identidade** | `cred_prepare` / `cred_transfer` | Impedir amplificação silenciosa de credenciais e sinalizar transição de credencial para invalidação de handles em `arkhe/capability/`. | Negação (`-EPERM`) se tentativa de transição violar política de segregação (`K-I09`). | `K-T15`, `K-T24`, `K-T28` |
| **Execução de Binários** | `bprm_check_security` / `bprm_committing_creds` | Verificar integridade/identidade do executável (`binary_hash`), acionar renovação de `ProcessStartIdentity`, limpar herança implícita de capabilities Arkhe e bloquear `SUID`/`SGID`/`CAP_AMBIENT` não autorizados em `TD7`. | Qualquer falha de cálculo de digest, política ausente ou binário fora de montagem íntegra resulta em `-EACCES`. | `K-T13`, `K-T15`, `K-T19`, `K-T24` |
| **Inspeção e Depuração** | `ptrace_access_check` / `ptrace_traceme` | Bloquear anexação `ptrace` de `TD7` para qualquer domínio privilegiado (`TD2–TD6`) ou entre linhagens distintas, complementando `Yama`. | Negação padrão (`-EPERM`) fora de política explícita de diagnóstico isolado (desabilitada em produção). | `K-T14`, `K-T16`, `K-T27` |
| **Sistema de Arquivos e VFS** | `file_open` / `inode_permission` / `mmap_file` | Mediar acesso a arquivos sensíveis, sockets UDS no VFS, dispositivos e mapeamentos executáveis (`PROT_EXEC`), consultando `arkhe/policy_hook/` para fronteiras críticas e prevenindo *TOCTOU* sobre descritores/caminhos. | *Cache miss* sem aprovação válida ou tentativa de `mmap` executável em área gravável de `TD7` resulta em `-EACCES`. | `K-T15`, `K-T19`, `K-T30`, `K-T32` |
| **Sistema de Arquivos e VFS** | `sb_mount` / `sb_remount` / `sb_umount` | Impedir remontagem gravável de `rootfs` protegido (`dm-verity`/`fs-verity`) e bloquear montagens arbitrárias em `TD7`. | Negação (`-EPERM`) para qualquer montagem/remontagem não autorizada. | `K-T14`, `K-T19`, `K-T21` |
| **Rede, Sockets e IPC** | `socket_create` / `socket_connect` / `socket_sendmsg` | Impor política *default-deny* de egresso e bloquear criação de *raw sockets* ou protocolos não autorizados por `TD7`, em cooperação com `arkhe/ipc_guard/` (`KDOC-12`). | Ausência de permissão explícita na política resulta em `-EACCES`; sem fallback permissivo. | `K-T22`, `K-T24`, `K-T32` |
| **Rede, Sockets e IPC** | `unix_stream_connect` / `unix_may_send` | Validar fronteira de domínios (`TD7` ↔ `TD2–TD6`) em sockets `AF_UNIX`, exigindo paridade com identidade imutável de origem e destino. | Conexão ou envio entre domínios não autorizados retorna `-EACCES` e gera evento de auditoria. | `K-T22`, `K-T23`, `K-T29` |
| **Integridade do Kernel** | `locked_down` / `kernel_load_data` / `kernel_module_request` / `bpf` | Reforçar restrições de `Kernel Lockdown`, bloquear carga tardia de módulos após `MODULE_LOADING_DISABLED_AFTER_BOOT` e impedir carga `BPF` não autorizada. | Qualquer carga não assinada, pós-trava ou `bpf()` de `TD7` retorna `-EPERM`. | `K-T06`, `K-T08`, `K-T09`, `K-T11`, `K-T13` |

---

## 5. Contrato de Consulta e Cache Determinístico (`arkhe/policy_hook/` — `ARKHE-MOD-05`)

O módulo `arkhe/policy_hook/` fornece a interface interna de decisão consumida por `arkhe/lsm/`, respeitando rigorosamente a fronteira `TB02` (`TD1` ↔ `TD3`) e o contrato de transporte a ser fechado em `KDOC-12` (`AK-PD-11`):

### 5.1 Estrutura Lógica da Consulta (`PolicyHookQuery`) e Resposta (`PolicyHookDecision`)

| Objeto | Campos Obrigatórios (Contrato Lógico) | Regra Normativa |
| --- | --- | --- |
| **`PolicyHookQuery`** | `abi_version`, `hook_id`, `process_start_identity` (`pid`, `start_time_ns`, `boot_id`, `uid`, `gid`, `binary_hash`), `lineage_id`, `trust_domain`, `object_class`, `object_id_digest`, `requested_mask`, `capability_handle_ref` (opcional), `monotonic_ts_ns` | Campos desconhecidos ou versões de ABI incompatíveis são rejeitados *fail-closed* (`AK-I09`). |
| **`PolicyHookDecision`** | `abi_version`, `verdict` (`ALLOW` \| `DENY` \| `CONTAIN`), `denial_reason_code`, `revocation_epoch`, `monotonic_deadline_ns`, `policy_version`, `audit_required`, `decision_digest` | Apenas `verdict == ALLOW` com `revocation_epoch >= current_epoch` e `now_ns < monotonic_deadline_ns` autoriza prosseguimento; qualquer outro valor nega a operação. |

### 5.2 Regras Determinísticas de Cache, Expiração e Contrapressão

1. **Chave canônica do cache:** indexada estritamente pela tupla `(process_start_identity_digest, lineage_id, hook_id, object_id_digest, requested_mask, policy_version, revocation_epoch)`. O `PID` isolado **jamais** compõe chave de cache (`K-I03`, `K-T13`).
2. **TTL estrito e relógio monotônico:** cada entrada possui `monotonic_deadline_ns` limitado por teto configurável pós-gate (`KDOC-13`/`KDOC-14`) medido exclusivamente em relógio monotônico do kernel (`CLOCK_BOOTTIME`), imune a regressão de relógio de parede (`K-T12`).
3. **Invalidação atômica por revogação e contenção:** qualquer incremento de `revocation_epoch` ou sinal de `arkhe/containment/` / `arkhe/killswitch/` (`KDOC-11`) invalida imediatamente todas as entradas de cache afetadas antes do retorno do comando de contenção.
4. **Semântica de *miss* e indisponibilidade (*fail-closed*):** em caso de *cache miss*, `arkhe/policy_hook/` pode encaminhar consulta limitada por cota e *timeout* estrito ao plano de autoridade em `arkhe-os/userspace/` (`ATK-M03`/`ATK-M04`) exclusivamente para contextos bloqueáveis (*sleepable hooks*); em contextos atômicos (*non-sleepable*) ou diante de *timeout*, fila cheia, canal desconectado ou erro de parser, a decisão imediata é **`DENY` (`-EACCES`)** (`LHI-I04`, `K-I10`, `K-T30`).
5. **Proteção anti-DoS:** filas de consulta pendentes possuem limites rígidos por `lineage_id` para impedir que enxames de réplicas em `TD7` esgotem memória do kernel ou bloqueiem o plano de autoridade (`K-I07`, `K-T16`, `K-T23`).

---

## 6. Vínculos de Decisão e Rastreabilidade Normativa

Esta especificação **não resolve nem fecha prematuramente** nenhuma decisão pendente. Todas as decisões vinculadas permanecem `PENDING` em `docs/contracts/kernel-open-decisions-register-v0.1.json`:

| Âncora de Decisão | Tipo | Status Atual | Impacto Normativo sobre `KDOC-09` |
| --- | --- | --- | --- |
| `D03` | Decisão Aberta (Threat Model) | `PENDING` | Fixa a política da série `Linux 6.18.y LTS`, rebase de CVEs e critério de congelamento de patchlevel que condicionam a estabilidade da ABI de hooks LSM. |
| `ADR-KSB-003` | ADR Pendente (Security Baseline) | `PENDING` | Formaliza os critérios de espelho de código-fonte, patchset mínimo e rebaseabilidade dos patches em `security/` (`AK-I08`, `LHI-I10`). |
| `D05` | Decisão Aberta (Threat Model) | `PENDING` | Seleciona o motor MAC base (`SELinux` vs. `AppArmor`), a ordem de empilhamento LSM e a integração com propagação de `ProcessStartIdentity`. |
| `ADR-KSB-005` | ADR Pendente (Security Baseline) | `PENDING` | Formaliza o modelo de política obrigatória e as regras `neverallow` do motor MAC empilhado com `arkhe/lsm/`. |
| `AK-PD-08` | Decisão de Plataforma (Unified Tree) | `PENDING` | Define a ordem final de empilhamento entre `arkhe/lsm/`, `Landlock`, `Lockdown`, `Yama` e eventual LSM base no Gate `G3`. |

---

## 7. Matriz de Testes Negativos Especificados (`LHI-NT-01..LHI-NT-10` — Todos `NOT_RUN`)

Todos os casos negativos abaixo permanecem estritamente **`NOT_RUN`** até autorização de implementação e construção do harness em `KDOC-16`:

| ID | Teste Negativo Obrigatório | Invariante | Ameaça | Resultado Esperado (*Fail-Closed*) | Estado |
| --- | --- | --- | --- | --- | --- |
| `LHI-NT-01` | LSM base (`SELinux`/`AppArmor`) ou `Landlock` nega operação enquanto cache local conteria `ALLOW` | `LHI-I01`, `LHI-I02` | `K-T14`, `K-T15` | Operação negada (`-EACCES`); `arkhe/lsm/` nunca sobrescreve negação anterior. | `NOT_RUN` |
| `LHI-NT-02` | Tentativa de desativar `arkhe/lsm/` ou alternar para modo permissivo em runtime | `LHI-I03` | `K-T10`, `K-T14` | Operação rejeitada (`-EPERM`) com evento crítico no `audit_ring`. | `NOT_RUN` |
| `LHI-NT-03` | Indisponibilidade ou *timeout* do plano de autoridade em *userspace* durante *cache miss* | `LHI-I04` | `K-T30` | Retorno imediato `DENY` (`-EACCES`), sem *fallback* permissivo. | `NOT_RUN` |
| `LHI-NT-04` | Avanço de `revocation_epoch` com entrada antiga ainda dentro do TTL no cache | `LHI-I05` | `K-T29` | Entrada invalidada imediatamente; nova avaliação obrigatória ou `DENY`. | `NOT_RUN` |
| `LHI-NT-05` | Regressão simulada de relógio de parede (`CLOCK_REALTIME`) durante validade de cache | `LHI-I05` | `K-T12` | Expiração baseada exclusivamente em `CLOCK_BOOTTIME` permanece imutável. | `NOT_RUN` |
| `LHI-NT-06` | Reuso de `PID` por novo processo tentando aproveitar entrada de cache da tarefa encerrada | `LHI-I08` | `K-T13` | *Cache miss* garantido por divergência de `ProcessStartIdentity` (`start_time_ns`/`binary_hash`). | `NOT_RUN` |
| `LHI-NT-07` | Saturação intencional de `arkhe/audit_ring/` por enxame em `TD7` durante operação sensível | `LHI-I09` | `K-T16`, `K-T33` | Operação sensível negada *fail-closed* (`-EACCES`), impedindo execução sem auditoria. | `NOT_RUN` |
| `LHI-NT-08` | Workload em `TD7` tenta `socket_connect` direto contornando `ActionGate` e `ExecutionBroker` | `LHI-I01`, `LHI-I04` | `K-T24`, `K-T32` | Bloqueio imediato na fronteira LSM (`-EACCES`) em cumprimento ao Bloqueio Arquitetural 2. | `NOT_RUN` |
| `LHI-NT-09` | Tentativa de `ptrace` de processo `TD7` contra processo de `TD3`/`TD4`/`TD5` | `LHI-I01`, `LHI-I02` | `K-T16`, `K-T27` | Bloqueio imediato (`-EPERM`) por `ptrace_access_check` empilhado com `Yama`. | `NOT_RUN` |
| `LHI-NT-10` | Mensagem de resposta em `arkhe/policy_hook/` com `abi_version` inválida ou campo desconhecido | `LHI-I04` | `K-T26`, `K-T30` | Descarte *fail-closed* da resposta e retorno `DENY` (`-EACCES`). | `NOT_RUN` |

---

## 8. Verificação Consumidora *Fail-Closed*

Este documento normativo (`KDOC-09`) é validado automaticamente pela suíte consumidora em:

- `tests/test_kernel_open_decisions_register.py` (executada em `.github/workflows/contracts-guard.yml`)

A remoção deste arquivo, a adulteração de qualquer trava obrigatória (`IMPLEMENTATION = NOT_AUTHORIZED`, `PRODUCTION_CONFIG = NOT_GENERATED`, `BUILD = NOT_AUTHORIZED`, `TESTS = NOT_RUN`, `HOMOLOGATION = NOT_ESTABLISHED`, `FREEZE = NOT_AUTHORIZED`), a omissão dos módulos demarcados (`arkhe/lsm/`, `arkhe/policy_hook/`), a omissão das âncoras de decisão (`D03`, `D05`, `ADR-KSB-003`, `ADR-KSB-005`, `AK-PD-08`) ou a divergência de status em `docs/contracts/kernel-open-decisions-register-v0.1.json` e `docs/contracts/ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1.md` fazem o teste consumidor falhar imediatamente em modo *fail-closed*.
