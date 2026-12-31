# Especificação Normativa do Canal Kernel ↔ Userspace e Auditoria — `ARKHE-OS-KERNEL-USERSPACE-ABI-AUDIT-v0.1` (`KDOC-12`)

> **AVISO EPISTÊMICO E TRAVAS OBRIGATÓRIAS DE NÃO-AUTORIZAÇÃO (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-OS-KERNEL-USERSPACE-ABI-AUDIT-v0.1` (`KDOC-12`)
> - **Versão:** `v0.1.0-draft`
> - **Estado Normativo Obrigatório:** `SPECIFIED_DRAFT`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Trilha / Loop Vinculado:** `dHi93Ie89Sc` (*Arkhe-OS — Arquitetura, Trust Kernel & Homologação*)
> - **Substrato Oficial (`§2.4`):** `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` (trilha candidata `Linux 6.18.y LTS` sem patchlevel congelado; `seL4` permanece apenas referência de pesquisa futura em `AOS-MICROKERNEL`, fora do escopo `v0.1`)
> - **Módulos Demarcados (`DOMÍNIO 2`):** `arkhe/audit_ring/` (`ARKHE-MOD-06`, `UMX-22`) e `arkhe/ipc_guard/` (`ARKHE-MOD-10`, `UMX-26`)
> - **Decisões Bloqueantes Mantidas em `PENDING`:** `D08`, `D09`, `ADR-KSB-008`, `ADR-KSB-009`, `AK-PD-11` (com referência cruzada a `AK-PD-05`)
> - **Travas Obrigatórias Vigentes:**
>   - `IMPLEMENTATION = NOT_AUTHORIZED`
>   - `PRODUCTION_CONFIG = NOT_GENERATED`
>   - `BUILD = NOT_AUTHORIZED`
>   - `TESTS = NOT_RUN`
>   - `HOMOLOGATION = NOT_ESTABLISHED`
>   - `FREEZE = NOT_AUTHORIZED`

---

## 1. Propósito, Escopo Estrito e Disciplina Epistêmica (`AOS-I20`)

Este documento materializa a especificação normativa pré-implementação **`KDOC-12` (`ARKHE-OS-KERNEL-USERSPACE-ABI-AUDIT-v0.1`)** para o substrato **`ARKHE-OS / LINUX-KERNEL-SUBSTRATE`**. Seu objetivo exclusivo é formalizar, antes de qualquer linha de código de kernel ou geração de `.config`, o contrato arquitetural dos módulos **`arkhe/audit_ring/` (`ARKHE-MOD-06`)** e **`arkhe/ipc_guard/` (`ARKHE-MOD-10`)**, estabelecendo:

1. A **ABI versionada de transporte Kernel ↔ Userspace** em alinhamento estrito com **`AOS-IPC-001`** (`aos.ipc.authenticated.v1`), sem pré-selecionar o mecanismo físico concreto mantido `PENDING` em `D08`/`AK-PD-11`.
2. Os **limites rígidos anti-DoS e *backpressure fail-closed*** (`FAIL_CLOSED_REJECT`), com reserva prioritária dedicada para sinais de contenção, *kill-switch* e revogação (`containment_queue_reserved = true`).
3. A **auditoria estruturada selada em *ring buffer*** (`arkhe/audit_ring/`), o **enforcement *default-deny* de egresso e restrição BPF** (`arkhe/ipc_guard/`, `D09`/`ADR-KSB-009`) e a preservação da trava pós-boot de módulos (`MODULE_LOADING_DISABLED_AFTER_BOOT`).

### 1.1 Proibições Absolutas e Travas Vigentes (`SPECIFIED_DRAFT`)

A promoção de `KDOC-12` de `PRE_IMPLEMENTATION_PENDING` para `SPECIFIED_DRAFT` em `docs/contracts/kernel-open-decisions-register-v0.1.json` **não autoriza implementação, compilação, configuração de produção ou congelamento**. Permanecem ativas de forma absoluta:

| Trava / Dimensão | Estado Obrigatório | Regra Normativa *Fail-Closed* |
| --- | --- | --- |
| **Estado documental** | `SPECIFIED_DRAFT` | Especificação contratual pré-implementação; não constitui código executável, família Netlink compilada nem baseline homologado. |
| **Implementação de kernel** | `IMPLEMENTATION = NOT_AUTHORIZED` | **PROIBIDO** criar arquivos `.c`, `.h`, `.rs`, `Kconfig` ou `Makefile` sob `arkhe/audit_ring/`, `arkhe/ipc_guard/`, `net/` ou `ipc/`. |
| **Configuração `.config` de produção** | `PRODUCTION_CONFIG = NOT_GENERATED` | **PROIBIDO** gerar, comitar ou aprovar `.config` de produção ou parâmetros definitivos de `BPF`/`netfilter` antes do fechamento de `D04`/`AK-PD-07`, `D08`/`AK-PD-11` e `D09`. |
| **Build de kernel ou módulos** | `BUILD = NOT_AUTHORIZED` | **PROIBIDO** autorizar compilação operacional de kernel, módulos ou bibliotecas UAPI a partir deste rascunho. |
| **Execução de testes** | `TESTS = NOT_RUN` | Todos os casos negativos (`KABI-TC-01..KABI-TC-10`), `AOS-FX-017..022` e `KSB-TC-006..KSB-TC-009` permanecem `NOT_RUN` até abertura formal da fase de verificação (`KDOC-16`). |
| **Homologação** | `HOMOLOGATION = NOT_ESTABLISHED` | Nenhuma homologação foi estabelecida; permanece subordinada aos Gates `G0–G12` e às evidências independentes (`KSB-EV-08`, `KSB-EV-09`, `KSB-EV-13`, `BIC-E09`). |
| **Congelamento (*Freeze*)** | `FREEZE = NOT_AUTHORIZED` | **PROIBIDO** congelar esta ABI ou pré-selecionar transporte físico (`AK-PD-11`), política BPF ou alocação de PCRs/*hash banks* (`AK-PD-05`) enquanto `D08`, `D09`, `ADR-KSB-008`, `ADR-KSB-009` e `AK-PD-11` permanecerem `PENDING`. |

### 1.2 Reconciliação Documental e Neutralidade de Decisões

Este contrato reconcilia-se diretamente com:
- `docs/contracts/ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1.md` (`AK-I01..AK-I10`, `ARKHE-MOD-06`, `ARKHE-MOD-10`, `UMX-22`, `UMX-26`, `AK-PD-11`).
- `docs/contracts/ARKHE-OS-KERNEL-SECURITY-BASELINE-v0.1.md` (`K-I03`, `K-I04`, `K-I07`, `KSB-CS-02`, `KSB-CS-03`, `KSB-CS-04`, `ADR-KSB-008`, `ADR-KSB-009`).
- `docs/contracts/AOS-IPC-001.schema.json` (`aos.ipc.authenticated.v1`, `AOS-IPC-I01..I06`, `AOS-FX-017..022`, `AOS-I17`, `AOS-I18`, `AOS-I20`).
- `docs/contracts/ARKHE-OS-KERNEL-LSM-HOOK-INTERFACE-v0.1.md` (`KDOC-09`, `KLSM-H09`, `KLSM-H10`, `KLSM-I10`) e `docs/contracts/ARKHE-OS-KERNEL-CAPABILITY-IDENTITY-BRIDGE-v0.1.md` (`KDOC-10`, `CIB-I04`, `CIB-I07`, `CIB-I10`).

**Neutralidade obrigatória:** `D08` (`ADR-KSB-008`, `AK-PD-11`) e `D09` (`ADR-KSB-009`, `AK-PD-05`) permanecem explicitamente **`PENDING`**. Esta especificação **não pré-seleciona** entre Generic Netlink versionado, dispositivo `/dev/arkhe*` ou separação dual *ring buffer* + UDS autenticado, nem seleciona PCRs ou *hash banks* (mantidos `NOT_SELECTED`); formaliza o contrato lógico versionado que qualquer seleção no Gate `G5` deverá cumprir integralmente.

---

## 2. Invariantes Normativos da ABI Kernel ↔ Userspace e Auditoria (`KABI-I01..KABI-I10`)

Todos os 10 invariantes abaixo são obrigatórios e verificáveis em modo *fail-closed*:

| ID | Invariante Normativo | Regra Verificável (*Fail-Closed*) | Rastreabilidade |
| --- | --- | --- | --- |
| `KABI-I01` | **Versionamento estrito e rejeição de campos desconhecidos** | Toda mensagem na fronteira Kernel ↔ Userspace declara versão fechada de ABI (`aos.ipc.authenticated.v1`), rejeita campos desconhecidos (`additionalProperties = false`), versões incompatíveis ou serialização não canônica (`AOS-CBOR-C14N-1` / `AOS-JSON-C14N-1`) com `CANONICAL_PARSING_FAILED`. | `AK-I09`, `AOS-IPC-I02`, `AOS-IPC-001` |
| `KABI-I02` | **Autenticação dupla de par (`SO_PEERCRED` + `ProcessStartIdentity` + `AOS-AUTH-001`)** | Todo canal de controle mediado por `arkhe/ipc_guard/` valida credenciais de kernel (`SO_PEERCRED`/`SCM_CREDENTIALS`), vinculação a `ProcessStartIdentity` (`pid`, `start_time_ns`, `boot_id`, `uid`, `gid`, `binary_hash`) e autorização `AOS-AUTH-001` (`COSE_Sign1` com External AAD único `ARKHE-AOS-AUTH-001-v1`, `legacy_aad_fallback_allowed = false`). | `AOS-IPC-I01`, `AOS-IPC-I02`, `CIB-I04`, `CIB-I07`, `K-T22` |
| `KABI-I03` | **Separação `CAP_*` vs. `AOS-AUTH-001` e trava pós-boot de módulos** | Nenhuma capability POSIX (`CAP_*`) concede acesso a canais privilegiados de `arkhe/ipc_guard/` sem `AOS-AUTH-001`, e o transporte preserva integralmente `MODULE_LOADING_DISABLED_AFTER_BOOT` (`KSB-CS-03`, `K-I03`) sem interface de carga dinâmica em runtime. | `D08`, `ADR-KSB-008`, `K-I03`, `K-I07`, `KSB-CS-02` |
| `KABI-I04` | **Limites rígidos anti-DoS de payload, taxa e fila** | Todo canal impõe teto estrito de payload (`max_payload_bytes <= 1048576`), `queue_capacity` fixa pré-alocada e cotas por linhagem (`B_descendentes <= B_linhagem`), impedindo alocação irrestrita de memória de kernel por workloads `TD7`. | `AOS-IPC-I04`, `KLSM-I10`, `K-T20`, `AK-PD-11` |
| `KABI-I05` | ***Backpressure fail-closed* sem degradação para `ALLOW`** | Sob saturação de fila ou de `arkhe/audit_ring/`, a política obrigatória é `FAIL_CLOSED_REJECT` (`RATE_LIMITED` / `DENIED` com `QUEUE_BACKPRESSURE_REJECTED`); saturação jamais converte negação em `ALLOW` nem descarta silenciosamente eventos críticos de segurança. | `AOS-IPC-I04`, `AK-I09`, `ARKHE-MOD-06`, `K-T23` |
| `KABI-I06` | **Reserva prioritária dedicada para contenção e revogação** | `containment_queue_reserved = true`: as classes `CONTAINMENT_KILL_SWITCH` e `REVOCATION_CONTROL` possuem capacidade dedicada e isolada, jamais bloqueadas ou atrasadas por tráfego `SYSTEM_SERVICE` ou `WORKLOAD_DATA` (`KDOC-11`). | `AOS-IPC-I03`, `KCKS-I05`, `K-T23` |
| `KABI-I07` | **Integridade monotônica e drenagem somente-leitura de `arkhe/audit_ring/`** | `arkhe/audit_ring/` emite registros estruturados com sequência monotônica contínua, instante monotônico (`observed_at_monotonic_ns`) e `evidence_digest` (`sha256`), drenados por canal somente-leitura (`AUDIT_RING_BUFFER_RO`) para `ATK-M07`/`ATK-M11` sem possibilidade de reescrita por `TD7`. | `ARKHE-MOD-06`, `AOS-I17`, `AOS-I18` |
| `KABI-I08` | **Semântica de ACK nunca equivale a efeito `COMPLETED`** | `ack_implies_completed = false`: a confirmação de entrega ou enfileiramento na ABI Kernel ↔ Userspace comprova apenas recepção de transporte, jamais promovendo efeito externo para `COMPLETED` (`AOS-EFFECT-001`, `AOS-RECOVERY-001`). | `AOS-IPC-I06`, `AOS-RECOVERY-001` |
| `KABI-I09` | **Enforcement *default-deny* de egresso e proibição de *raw sockets*** | `arkhe/ipc_guard/` impõe `default_deny_enforced = true`, `raw_socket_forbidden = true` e `mtls_required_for_external_bridge = true`, restringindo egresso autorizado exclusivamente ao proxy dedicado (`arkhe_p8_egress_proxy_t`) e bloqueando bypass de rede por `TD7`/`P7`. | `D09`, `ADR-KSB-009`, `AOS-IPC-I05`, `KLSM-H10`, `K-T24`, `K-T25` |
| `KABI-I10` | **Restrição estrita de BPF e neutralidade de PCRs/*hash banks*** | Em alinhamento com `D09`/`ADR-KSB-009` e `KSB-CS-04` (`K-I04`), `unprivileged_bpf_disabled`, `bpf_jit_harden` e restrição de `CAP_BPF` vedam programas BPF não autorizados em `TD7`, enquanto a alocação de PCRs e *hash banks* permanece explicitamente `NOT_SELECTED` (`AK-PD-05 = PENDING`). | `D09`, `ADR-KSB-009`, `K-I04`, `KSB-CS-04`, `AK-PD-05` |

---

## 3. Contrato de Transporte Versionado e Mediação IPC (`arkhe/ipc_guard/` — `ARKHE-MOD-10`)

O módulo `arkhe/ipc_guard/` (`ARKHE-MOD-10`) media fronteiras IPC sobre `net/` e `ipc/` (`UMX-08`, `UMX-12`, `UMX-26`) em estrita conformidade com `docs/contracts/AOS-IPC-001.schema.json`.

### 3.1 Perfis de Transporte Admitidos (`AK-PD-11 = PENDING`)

A seleção do transporte físico canônico permanece **`PENDING`** em `D08`/`AK-PD-11`. Qualquer combinação escolhida no Gate `G5` deve pertencer exclusivamente ao conjunto fechado de `AOS-IPC-001`:

| `transport_kind` (`AOS-IPC-001`) | Uso Normativo na Fronteira Kernel ↔ Userspace | Requisitos Obrigatórios (*Fail-Closed*) |
| --- | --- | --- |
| `AF_UNIX_SEQPACKET` | Controle autenticado com preservação de fronteira de mensagem entre serviços `TD2–TD5` e daemons | `SO_PEERCRED` + `ProcessStartIdentity` + `AOS-AUTH-001` (`COSE_Sign1`) + `max_payload_bytes <= 1048576`. |
| `AF_UNIX_STREAM` | Fluxos autenticados com enquadramento explícito e parsing canônico determinístico | Rejeição de quadros truncados/excedentes + vedação de `SCM_RIGHTS` para handles não transferíveis (`CIB-I06`). |
| `GENERIC_NETLINK_VERSIONED` | Mensagens estruturadas versionadas entre `arkhe/*` e `arkhe-os/userspace/` | Versão de família fechada, atributos desconhecidos rejeitados, fila limitada com `FAIL_CLOSED_REJECT`. |
| `AUDIT_RING_BUFFER_RO` | Drenagem unidirecional somente-leitura de eventos de `arkhe/audit_ring/` para `ATK-M07`/`ATK-M11` | Sem escrita por *userspace*, sequência monotônica contínua e detecção de lacuna/*overrun* em modo *fail-closed*. |

### 3.2 Classes de Prioridade, Governança de Fila e Códigos de Negação

Em paridade 1:1 com `AOS-IPC-001`, toda avaliação de mensagem IPC classifica o tráfego em cinco níveis fechados e produz veredito determinístico (`DELIVERED`, `DENIED`, `RATE_LIMITED` ou `QUARANTINED`):

1. **`CONTAINMENT_KILL_SWITCH`** (fila reservada dedicada, nunca sujeita a `RATE_LIMITED` por saturação de workloads; entregue prioritariamente a `arkhe/containment/` e `arkhe/killswitch/`).
2. **`REVOCATION_CONTROL`** (fila reservada dedicada para avanço monotônico de `revocation_epoch` em `arkhe/capability/` e `arkhe/policy_hook/`).
3. **`ACTION_GATE_DECISION`** (consultas e respostas autenticadas de `arkhe/policy_hook/` ↔ `AOS-AUTH-001`).
4. **`SYSTEM_SERVICE`** (telemetria e coordenação entre serviços segregados `TD2–TD5`).
5. **`WORKLOAD_DATA`** (tráfego oriundo de `TD7`; primeiro alvo de `FAIL_CLOSED_REJECT` sob pressão).

Sempre que `verdict != DELIVERED`, `arkhe/ipc_guard/` deve emitir ao menos um código fechado de `denial_reason_codes` (`PEER_CRED_MISMATCH`, `PID_REUSE_DETECTED`, `CAPABILITY_TOKEN_INVALID`, `CANONICAL_PARSING_FAILED`, `QUEUE_BACKPRESSURE_REJECTED`, `CONTAINMENT_RESERVE_MISSING`, `EGRESS_DEFAULT_DENY_VIOLATION`, `PAYLOAD_LIMIT_EXCEEDED`, `TRUST_DOMAIN_BOUNDARY_DENIED`) e registrar o evento em `arkhe/audit_ring/`.

---

## 4. Ring Buffer de Auditoria Selada e *Backpressure Fail-Closed* (`arkhe/audit_ring/` — `ARKHE-MOD-06`)

O módulo `arkhe/audit_ring/` (`ARKHE-MOD-06`) complementa `kernel/audit` fornecendo coleta determinística e limitada de eventos de segurança de `arkhe/lsm/`, `arkhe/policy_hook/`, `arkhe/capability/`, `arkhe/containment/`, `arkhe/killswitch/` e `arkhe/ipc_guard/`.

### 4.1 Envelope Estruturado de Evento de Auditoria

| Campo Lógico | Tipo / Restrição | Finalidade Normativa |
| --- | --- | --- |
| `abi_version` | Constante fechada (`v1`) | Garante compatibilidade estrita com o consumidor `ATK-M07`/`ATK-M11`. |
| `sequence_number` | Inteiro monotônico estritamente crescente (`uint64`) | Detecta qualquer lacuna, reordenação ou perda de registro no dreno. |
| `observed_at_monotonic_ns` | Inteiro monotônico (`uint64`) | Marcação temporal imune a *clock skew* (`D11`). |
| `source_module_id` | Enum fechado (`ARKHE-MOD-01..ARKHE-MOD-12`) | Identifica univocamente o módulo emissor em `arkhe/`. |
| `process_start_identity_digest` | Digest `sha256` (32 bytes) | Vincula o evento à tupla imutável `ProcessStartIdentity` (`KDOC-10`). |
| `lineage_id` | Identificador hierárquico de linhagem | Correlação forense e atribuição de cota/contenção. |
| `event_class` | Enum fechado (`POLICY_DENY`, `CONTAINMENT`, `KILLSWITCH`, `IPC_DENY`, `EGRESS_DENY`, `BACKPRESSURE`, `ANTI_ROLLBACK`) | Classificação determinística sem strings livres não validadas. |
| `denial_reason_code` | Código fechado (`AOS-IPC-001` / `AOS-AUTH-001`) | Explicita a causa exata de negação (`AOS-I18`). |
| `evidence_digest` | `sha256:[0-9a-f]{64}` (ou 32 bytes em CBOR canônico) | Cadeia de integridade para correlação com o Effect Ledger (`ATK-M07`). |

### 4.2 Política de *Backpressure Fail-Closed* do Ring Buffer

1. **Alocação fixa pré-inicializada:** `arkhe/audit_ring/` opera sobre memória de tamanho fixo alocada na inicialização; nunca expande dinamicamente sob carga adversária de `TD7`.
2. **Marca d'água alta e bloqueio *fail-closed*:** quando a ocupação do anel atinge a marca d'água crítica de saturação (por falha ou lentidão do consumidor em *userspace*), novas operações de workloads `TD7` que exigem auditoria obrigatória são **imediatamente negadas (`-EACCES`, `QUEUE_BACKPRESSURE_REJECTED`)** — nunca autorizadas sem registro (`KABI-I05`).
3. **Preservação de eventos críticos:** uma fração reservada do anel permanece exclusiva para registros de `CONTAINMENT`, `KILLSWITCH` e `ANTI_ROLLBACK`; se até a reserva crítica saturar por indisponibilidade persistente do coletor, `arkhe/audit_ring/` sinaliza degradação grave para `arkhe/containment/` / `arkhe/killswitch/` (`CONTAINMENT` ou `HALTED`).

---

## 5. Vínculos de Decisão e Rastreabilidade Normativa

Esta especificação **não resolve nem fecha prematuramente** nenhuma decisão pendente. Todas as decisões vinculadas permanecem **`PENDING`** em `docs/contracts/kernel-open-decisions-register-v0.1.json`:

| Âncora de Decisão | Tipo | Status Atual | Impacto Normativo sobre `KDOC-12` |
| --- | --- | --- | --- |
| `D08` | Decisão Aberta (Threat Model) | `PENDING` | Fixa o transporte autenticado `AOS-IPC-001`, a fronteira `CAP_*` vs. `AOS-AUTH-001` e a trava pós-boot de módulos (`KSB-EV-08`, `KSB-EV-13`). |
| `ADR-KSB-008` | ADR Pendente (Security Baseline) | `PENDING` | Formaliza os controles `KSB-CS-02` (`K-I07`) e `KSB-CS-03` (`K-I03`, `MODULE_LOADING_DISABLED_AFTER_BOOT`) sob bloqueio `KSB-B08`. |
| `D09` | Decisão Aberta (Threat Model) | `PENDING` | Fixa a política de restrição BPF, enforcement de egresso *default-deny* e alocação normativa de PCRs e *hash banks* (`KSB-EV-09`, `BIC-E09`). |
| `ADR-KSB-009` | ADR Pendente (Security Baseline) | `PENDING` | Formaliza `KSB-CS-04` (`K-I04`: `unprivileged_bpf_disabled`, `bpf_jit_harden`, `CAP_BPF` restrito) sob bloqueio `KSB-B09`. |
| `AK-PD-11` | Decisão de Plataforma (Unified Tree) | `PENDING` | Seleciona o mecanismo físico canônico da ABI Kernel ↔ Userspace e seus limites anti-DoS no Gate `G5`. |
| `AK-PD-05` | Decisão de Plataforma (Referência cruzada `D09`) | `PENDING` | Mantém alocação de PCRs e *hash banks* como `NOT_SELECTED` até fechamento coordenado de `D09`/`KBI-ADR-004`. |

---

## 6. Matriz de Testes Negativos Especificados (`KABI-TC-01..KABI-TC-10` — Todos `NOT_RUN`)

Todos os 10 casos negativos abaixo são requisitos obrigatórios para futura verificação em `KDOC-16` (alinhados a `AOS-FX-017..022`) e permanecem estritamente em estado **`NOT_RUN`**:

| ID | Cenário Negativo / Adversarial | Módulo Alvo | Resultado Esperado (*Fail-Closed*) | Invariantes / Ameaças | Estado |
| --- | --- | --- | --- | --- | --- |
| `KABI-TC-01` | Mensagem na ABI com versão desconhecida, campo extra não declarado ou CBOR/JSON não canônico | `arkhe/ipc_guard/` | Rejeição imediata `DENIED` (`CANONICAL_PARSING_FAILED`), zero processamento parcial. | `KABI-I01`, `AOS-IPC-I02` | `NOT_RUN` |
| `KABI-TC-02` | Remetente com `SO_PEERCRED` divergente, *PID reuse* ou External AAD legado em `COSE_Sign1` | `arkhe/ipc_guard/` | Rejeição imediata `DENIED` (`PEER_CRED_MISMATCH` / `PID_REUSE_DETECTED` / `CAPABILITY_TOKEN_INVALID`). | `KABI-I02`, `AOS-IPC-I01`, `K-T22` | `NOT_RUN` |
| `KABI-TC-03` | Processo com `CAP_NET_ADMIN`/`CAP_SYS_ADMIN` tenta injetar comando privilegiado na ABI ou carregar módulo pós-boot | `arkhe/ipc_guard/` | Negação `DENIED` sem `AOS-AUTH-001`; carga de módulo bloqueada por `MODULE_LOADING_DISABLED_AFTER_BOOT`. | `KABI-I03`, `KSB-TC-006`, `KSB-TC-015` | `NOT_RUN` |
| `KABI-TC-04` | Envio de payload acima de `max_payload_bytes` (`> 1048576` bytes) por workload `TD7` | `arkhe/ipc_guard/` | Recusa antes de alocação em kernel com `DENIED` (`PAYLOAD_LIMIT_EXCEEDED`). | `KABI-I04`, `K-T20` | `NOT_RUN` |
| `KABI-TC-05` | Flood deliberado de mensagens `WORKLOAD_DATA` para saturar filas IPC ou `arkhe/audit_ring/` | `arkhe/ipc_guard/`, `arkhe/audit_ring/` | *Backpressure* `FAIL_CLOSED_REJECT` (`RATE_LIMITED`, `QUEUE_BACKPRESSURE_REJECTED`); zero degradação para `ALLOW`. | `KABI-I05`, `K-T23` | `NOT_RUN` |
| `KABI-TC-06` | Disparo de `CONTAINMENT_KILL_SWITCH` ou `REVOCATION_CONTROL` sob saturação total de `WORKLOAD_DATA` | `arkhe/ipc_guard/` | Entrega garantida via reserva dedicada (`containment_queue_reserved = true`) sem `RATE_LIMITED`. | `KABI-I06`, `AOS-IPC-I03`, `K-T23` | `NOT_RUN` |
| `KABI-TC-07` | Tentativa de processo em `TD7` escrever, truncar ou forjar `sequence_number` em `arkhe/audit_ring/` | `arkhe/audit_ring/` | Recusa `-EPERM` (`AUDIT_RING_BUFFER_RO`); integridade monotônica preservada. | `KABI-I07`, `AOS-I17` | `NOT_RUN` |
| `KABI-TC-08` | Tentativa de promover efeito externo para `COMPLETED` usando apenas ACK de entrega da ABI IPC | `arkhe/ipc_guard/`, `AOS-IPC-001` | Promoção bloqueada (`ack_implies_completed = false`); efeito permanece sujeito a `C1–C11`. | `KABI-I08`, `AOS-IPC-I06` | `NOT_RUN` |
| `KABI-TC-09` | Workload `TD7` tenta abrir *raw socket* ou conexão de egresso direto sem passar pelo proxy autorizado | `arkhe/ipc_guard/` | Bloqueio imediato `DENIED` (`EGRESS_DEFAULT_DENY_VIOLATION`, `raw_socket_forbidden = true`). | `KABI-I09`, `AOS-IPC-I05`, `K-T24` | `NOT_RUN` |
| `KABI-TC-10` | Workload `TD7` tenta carregar programa BPF não privilegiado ou explorar `bpf_jit` para evasão | `arkhe/ipc_guard/`, `D09` | Recusa absoluta pelo kernel (`KSB-CS-04`, `K-I04`, `KSB-TC-008`, `KSB-TC-009`). | `KABI-I10`, `K-I04`, `K-T11..K-T13` | `NOT_RUN` |

---

## 7. Verificação Consumidora *Fail-Closed*

Este documento normativo (`KDOC-12`) e sua promoção `PRE_IMPLEMENTATION_PENDING -> SPECIFIED_DRAFT` em `docs/contracts/kernel-open-decisions-register-v0.1.json` são verificados pela suíte consumidora executável em:

- `tests/test_kernel_open_decisions_register.py::test_kernel_open_decisions_parity_fail_closed`
- `tests/test_kernel_open_decisions_register.py::test_kdoc_11_and_12_specified_draft_and_locks_fail_closed`

Se este arquivo for removido, truncado ou adulterado — incluindo remoção de qualquer trava obrigatória (`IMPLEMENTATION = NOT_AUTHORIZED`, `PRODUCTION_CONFIG = NOT_GENERATED`, `BUILD = NOT_AUTHORIZED`, `TESTS = NOT_RUN`, `HOMOLOGATION = NOT_ESTABLISHED`, `FREEZE = NOT_AUTHORIZED`), omissão dos módulos demarcados (`arkhe/audit_ring/`, `arkhe/ipc_guard/`), omissão das âncoras de decisão (`D08`, `D09`, `ADR-KSB-008`, `ADR-KSB-009`, `AK-PD-11`), omissão do alinhamento a `AOS-IPC-001` ou divergência de status em `docs/contracts/kernel-open-decisions-register-v0.1.json` e `docs/contracts/ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1.md` — a suíte `tests/test_kernel_open_decisions_register.py` falha imediatamente em modo *fail-closed*.
