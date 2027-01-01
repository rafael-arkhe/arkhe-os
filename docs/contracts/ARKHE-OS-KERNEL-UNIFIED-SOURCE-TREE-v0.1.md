# Inventário Arquitetural da Árvore Unificada e Matriz de Mapeamento Upstream — `ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1`

> **AVISO EPISTÊMICO E TRAVAS OBRIGATÓRIAS DE NÃO-AUTORIZAÇÃO (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1`
> - **Matriz Integrada:** `ARKHE-OS-KERNEL-UPSTREAM-MAPPING-MATRIX-v0.1`
> - **Versão:** `v0.1.0`
> - **Estado Normativo Obrigatório:** `ARCHITECTURE_PROPOSAL`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Trilha / Loop Vinculado:** `dHi93Ie89Sc` (*Arkhe-OS — Arquitetura, Trust Kernel & Homologação*)
> - **Substrato Oficial (`§2.4`):** `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` (`seL4` permanece apenas referência de pesquisa futura em `AOS-MICROKERNEL`, fora do escopo `v0.1`)
> - **Travas Obrigatórias Vigentes:**
>   - `IMPLEMENTATION = NOT_AUTHORIZED`
>   - `PRODUCTION_CONFIG = NOT_GENERATED`
>   - `BUILD = NOT_AUTHORIZED`
>   - `TESTS = NOT_RUN`
>   - `HOMOLOGATION = NOT_ESTABLISHED`
>   - `FREEZE = NOT_AUTHORIZED`

---

## 1. Propósito, Escopo Estrito e Proibições Absolutas (*Fail-Closed*)

Este documento materializa o inventário arquitetural **`ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1`** e a matriz normativa **`ARKHE-OS-KERNEL-UPSTREAM-MAPPING-MATRIX-v0.1`** para o substrato **`ARKHE-OS / LINUX-KERNEL-SUBSTRATE`**. Seu objetivo exclusivo é estabelecer, antes de qualquer linha de código ou configuração de kernel, a topologia proposta da árvore de fontes unificada, os 10 invariantes arquiteturais (`AK-I01..AK-I10`), a separação estrutural estrita entre a **base Linux upstream**, os **12 módulos Arkhe em `arkhe/`** e as camadas fora do kernel em **`arkhe-os/{userspace,protocols,contracts}/`**, o catálogo dos **16 documentos pré-implementação** (`KDOC-01..KDOC-16`), as **15 decisões de plataforma pendentes** (`AK-PD-01..AK-PD-15`) e a classificação canônica de todos os subsistemas na matriz `ARKHE-OS-KERNEL-UPSTREAM-MAPPING-MATRIX-v0.1`.

### 1.1 Proibições Absolutas Vigentes (`ARCHITECTURE_PROPOSAL`)

Enquanto o estado deste documento permanecer `ARCHITECTURE_PROPOSAL`, aplicam-se de forma absoluta e *fail-closed* as seguintes travas:

| Trava / Dimensão | Estado Obrigatório | Regra *Fail-Closed* |
| --- | --- | --- |
| **Estado do artefato** | `ARCHITECTURE_PROPOSAL` | Proposta arquitetural pré-implementação; não constitui código executável, release nem baseline congelado. |
| **Implementação de kernel** | `IMPLEMENTATION = NOT_AUTHORIZED` | **PROIBIDO** gerar arquivos `.c`, `.h`, `.rs`, `Kconfig` ou `Makefile` de kernel (inclusive stubs ou esqueletos) na árvore alvo proposta. |
| **Configuração `.config` de produção** | `PRODUCTION_CONFIG = NOT_GENERATED` | **PROIBIDO** gerar, comitar ou autorizar arquivo `.config` de kernel de produção nesta etapa. |
| **Build de kernel ou imagem** | `BUILD = NOT_AUTHORIZED` | **PROIBIDO** autorizar compilação operacional de kernel, módulos ou imagens de boot a partir desta proposta. |
| **Execução de testes de kernel** | `TESTS = NOT_RUN` | Nenhuma suíte de testes de kernel ou boot operacional foi executada; proibido simular ou declarar aprovação operacional. |
| **Homologação** | `HOMOLOGATION = NOT_ESTABLISHED` | Nenhuma homologação foi estabelecida; permanece subordinada aos Gates `G0–G12` e à disciplina `AOS-I20`. |
| **Congelamento (Freeze)** | `FREEZE = NOT_AUTHORIZED` | **PROIBIDO** congelar a topologia, a matriz ou o contrato antes do fechamento dos 16 documentos pré-implementação e das 15 decisões pendentes. |

### 1.2 Regra Terminológica e Epistêmica (`§2.4` e `AOS-I20`)

- O substrato oficial `v0.1` é o **kernel Linux LTS modular**, denominado obrigatoriamente **`ARKHE-OS / LINUX-KERNEL-SUBSTRATE`**.
- É vedado caracterizar o substrato Linux como implementação proprietária substituta do Linux ou atribuir status de implementação, build ou homologação a propostas documentais (`AOS-I20`).
- O **Arkhe Trust Layer** (`ATK-M01..M12`) permanece em **espaço de usuário** (`arkhe-os/userspace/`), reutilizando os crates existentes em `rafael-arkhe/arkhe-os` (`arkhe-usf`, `arkhe-os-wormgraph`, `arkhe-os-core`, `arkhe-exec`).

---

## 2. Invariantes Arquiteturais (`AK-I01..AK-I10`)

Todos os 10 invariantes abaixo são obrigatórios e verificáveis em modo *fail-closed* sobre a topologia proposta e a matriz de mapeamento:

| ID | Invariante | Regra Arquitetural Verificável (*Fail-Closed*) |
| --- | --- | --- |
| `AK-I01` | **Base Linux LTS upstream não destrutiva** | O substrato `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` deriva de uma base Linux LTS upstream modular; proíbe-se *fork* destrutivo ou reescrita invasiva de subsistemas centrais (`mm/`, `kernel/`, `fs/`, `net/`, `drivers/`). |
| `AK-I02` | **Isolamento estrito dos 12 módulos `arkhe/`** | Toda extensão proposta específica do Arkhe em *kernel-space* deve residir exclusivamente sob `arkhe/` (os 12 módulos `ARKHE-MOD-01..ARKHE-MOD-12`), acoplando-se à base Linux apenas por ganchos oficiais (`LSM`, `tracepoints`, `netlink`/ABI versionada) e mantendo `IMPLEMENTATION = NOT_AUTHORIZED`. |
| `AK-I03` | **Separação rigorosa fora do kernel (`arkhe-os/{userspace,protocols,contracts}/`)** | Componentes de espaço de usuário (`arkhe-os/userspace/`), protocolos de fio/serialização (`arkhe-os/protocols/`) e contratos normativos (`arkhe-os/contracts/`) permanecem estritamente fora da árvore de *kernel-space*, sem dependência circular ou estado privilegiado implícito. |
| `AK-I04` | **Preservação do Arkhe Trust Layer em espaço de usuário** | A camada de autoridade e governança (`ATK-M01..M12` sobre `arkhe-usf`, `arkhe-os-wormgraph`, `arkhe-os-core`, `arkhe-exec`) executa em espaço de usuário (`USERSPACE_COMPONENT`); os módulos `arkhe/` em *kernel-space* atuam apenas como pontos de imposição/telemetria mínima (*enforcement hooks*), nunca substituindo a autoridade de `AOS-AUTH-001`. |
| `AK-I05` | **Proibição de código e `.config` prematuros** | Enquanto `IMPLEMENTATION = NOT_AUTHORIZED` e `PRODUCTION_CONFIG = NOT_GENERATED` vigorarem, nenhum arquivo `.c`, `.h`, `.rs`, `Kconfig`, `Makefile` de kernel ou `.config` pode existir na árvore alvo proposta (`arkhe/`, `arkhe-os/`) nem `.config` na raiz do repositório. |
| `AK-I06` | **Neutralidade de plataforma, hardware, PCRs e chaves** | Nenhuma decisão entre `AK-PD-01..AK-PD-15` pode ser pré-selecionada silenciosamente; hardware concreto, TPM, índices de PCR, *hash banks*, chaves criptográficas e `.config` permanecem abertos (`PENDING` / `NOT_SELECTED`). |
| `AK-I07` | **Taxonomia fechada na matriz de mapeamento** | Todo componente listado em `ARKHE-OS-KERNEL-UPSTREAM-MAPPING-MATRIX-v0.1` deve receber exatamente uma classificação do conjunto fechado `{UPSTREAM_REUSE, UPSTREAM_EXTENSION, ARKHE_NEW, USERSPACE_COMPONENT, CONTRACT_ONLY, PLATFORM_DEPENDENT, DEFERRED}`; qualquer rótulo fora do conjunto falha fechado. |
| `AK-I08` | **Rebaseabilidade e rastreabilidade upstream** | Toda `UPSTREAM_EXTENSION` deve manter patch mínimo, isolado e auditável em relação à série LTS upstream, permitindo atualização contínua de correções de segurança (CVEs) sem divergência estrutural irreversível. |
| `AK-I09` | **Governança *fail-closed* de fronteiras e contratos** | Toda fronteira entre `arkhe/` (*kernel-space*) e `arkhe-os/userspace/` exige contrato versionado em `arkhe-os/contracts/` e protocolo determinístico em `arkhe-os/protocols/`, rejeitando campos desconhecidos, versões incompatíveis ou degradação silenciosa. |
| `AK-I10` | **Honestidade epistêmica e reconciliação documental (`AOS-I20`)** | Este inventário reconcilia-se explicitamente com os 16 documentos pré-implementação (`KDOC-01..KDOC-16`) e a família `ARKHE-OS-KERNEL-*`, mantendo `TESTS = NOT_RUN`, `HOMOLOGATION = NOT_ESTABLISHED` e `FREEZE = NOT_AUTHORIZED` até evidência empírica reproduzível. |

---

## 3. Separação Estrutural da Árvore de Fontes Unificada (`ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1`)

A árvore unificada proposta impõe uma fronteira física e normativa em **três domínios disjuntos**:

```text
<unified-source-tree-proposal>/                # PROPOSTA ARQUITETURAL — IMPLEMENTATION = NOT_AUTHORIZED
├── [DOMÍNIO 1: BASE LINUX UPSTREAM — LTS MODULAR, SEM FORK DESTRUTIVO]
│   ├── arch/                                  # Suporte de arquitetura (PLATFORM_DEPENDENT / UPSTREAM_REUSE)
│   ├── block/                                 # Camada de blocos e dm-verity/dm-crypt (UPSTREAM_REUSE)
│   ├── crypto/                                # Primitivas criptográficas do kernel (UPSTREAM_REUSE)
│   ├── drivers/                               # Drivers de dispositivos e TPM/IOMMU (UPSTREAM_REUSE / PLATFORM_DEPENDENT)
│   ├── fs/                                    # VFS, fs-verity, overlayfs, procfs, sysfs (UPSTREAM_REUSE)
│   ├── include/                               # Cabeçalhos públicos e UAPI upstream (UPSTREAM_REUSE / UPSTREAM_EXTENSION)
│   ├── init/                                  # Inicialização inicial do kernel (UPSTREAM_REUSE)
│   ├── ipc/                                   # IPC clássico POSIX/System V (UPSTREAM_REUSE)
│   ├── kernel/                                # Escalonador, namespaces, cgroups, seccomp, audit (UPSTREAM_REUSE / UPSTREAM_EXTENSION)
│   ├── lib/                                   # Bibliotecas utilitárias do kernel (UPSTREAM_REUSE)
│   ├── mm/                                    # Gerenciamento de memória e hardening de heap/stack (UPSTREAM_REUSE)
│   ├── net/                                   # Pilha de rede, Netfilter, Netlink, AF_UNIX, XDP (UPSTREAM_REUSE / UPSTREAM_EXTENSION)
│   ├── security/                              # Framework LSM, Landlock, IMA/EVM, Lockdown, Integrity (UPSTREAM_REUSE / UPSTREAM_EXTENSION)
│   ├── tools/                                 # Ferramentas upstream (perf, bpftool, selftests) (UPSTREAM_REUSE)
│   ├── usr/                                   # Geração de initramfs upstream (UPSTREAM_REUSE)
│   └── virt/                                  # Infraestrutura KVM/virtualização (UPSTREAM_REUSE / DEFERRED)
│
├── [DOMÍNIO 2: 12 MÓDULOS ARKHE EM KERNEL-SPACE — PROPOSTA DEMARCADA]
│   └── arkhe/                                 # ZERO arquivos .c/.h/.rs/Kconfig/Makefile/.config nesta fase
│       ├── core/                              # ARKHE-MOD-01: Núcleo de registro, versionamento e modo fail-closed
│       ├── lsm/                               # ARKHE-MOD-02: Gancho LSM Arkhe empilhado sobre security/
│       ├── capability/                        # ARKHE-MOD-03: Ponte de verificação de capability de kernel
│       ├── identity/                          # ARKHE-MOD-04: Vínculo imutável de identidade/linhagem de processo
│       ├── policy_hook/                       # ARKHE-MOD-05: Ponto de consulta/cache determinístico de política
│       ├── audit_ring/                        # ARKHE-MOD-06: Ring buffer de auditoria estruturada e selada
│       ├── containment/                       # ARKHE-MOD-07: Primitivas de congelamento, isolamento e quarentena
│       ├── killswitch/                        # ARKHE-MOD-08: Interrupção emergencial determinística fail-closed
│       ├── boot_measure/                      # ARKHE-MOD-09: Coleta de medições de boot (fases C–F, hardware NOT_SELECTED)
│       ├── ipc_guard/                         # ARKHE-MOD-10: Mediação de fronteiras IPC/UDS/Netlink
│       ├── resource_guard/                    # ARKHE-MOD-11: Contabilidade e teto de recursos por linhagem (cgroups v2)
│       └── attestation_bridge/                # ARKHE-MOD-12: Canal somente-leitura de evidência de atestação para userspace
│
└── [DOMÍNIO 3: CAMADAS FORA DO KERNEL — ESTRITAMENTE SEPARADAS]
    └── arkhe-os/                              # Fora do kernel-space; sem compilação dentro da imagem Linux
        ├── userspace/                         # Arkhe Trust Layer (ATK-M01..M12), daemons, verificadores, CLI
        ├── protocols/                         # Perfis de serialização/fio (AOS-CBOR-C14N-1, AOS-JSON-C14N-1, COSE_Sign1, ARKHEIPC, WSS)
        └── contracts/                         # Contratos normativos e schemas (AOS-*-001, ARKHE-OS-KERNEL-*, ARKHE-OS-ASI-*)
```

### 3.1 Domínio 1 — Base Linux Upstream (Substrato Modular)

A base Linux upstream provê o núcleo de execução de *ring 0* (memória virtual, escalonamento, VFS, pilha de rede, *namespaces*, `cgroups v2`, `seccomp-bpf`, `Landlock`, `LSM`, `dm-verity`, `fs-verity`, `IMA/EVM` e `Lockdown`). Nenhuma funcionalidade já madura no Linux LTS deve ser reimplementada do zero (`AK-I01`, `AK-I08`).

### 3.2 Domínio 2 — Catálogo dos 12 Módulos Arkhe em `arkhe/` (`ARKHE-MOD-01..ARKHE-MOD-12`)

Todos os 12 módulos abaixo são **propostas arquiteturais estritamente demarcadas** com status `IMPLEMENTATION = NOT_AUTHORIZED`, `BUILD = NOT_AUTHORIZED` e `TESTS = NOT_RUN`:

| ID | Caminho Proposto | Nome do Módulo | Responsabilidade Arquitetural Demarcada | Fronteira com Upstream / Userspace |
| --- | --- | --- | --- | --- |
| `ARKHE-MOD-01` | `arkhe/core/` | Núcleo de Registro e Modo *Fail-Closed* | Inicialização, versionamento de ABI interna, estado global *fail-closed* e registro dos demais módulos `arkhe/`. | Consome `kernel/` e `include/`; expõe estado de saúde a `arkhe-os/userspace/`. |
| `ARKHE-MOD-02` | `arkhe/lsm/` | Gancho LSM Arkhe | Módulo LSM empilhado sobre `security/` para mediação obrigatória de execução, arquivos, sockets e credenciais. | Extensão sobre `security/`; não substitui `Landlock` nem `seccomp`. |
| `ARKHE-MOD-03` | `arkhe/capability/` | Ponte de Capability de Kernel | Verificação mínima de tokens/descritores de capability vinculados a processos sem duplicar lógica criptográfica complexa de `AOS-AUTH-001`. | Interage com `arkhe-os/userspace/` (`ATK-M02`) via contrato `AOS-AUTH-001`. |
| `ARKHE-MOD-04` | `arkhe/identity/` | Vínculo de Identidade e Linhagem | Propagação imutável de identificadores de identidade/linhagem em `fork`/`exec` e credenciais de tarefa. | Estende metadados de `kernel/` (`task_struct`/cred); alimenta `AOS-PROC-001` e `ATK-M01`. |
| `ARKHE-MOD-05` | `arkhe/policy_hook/` | Ponto de Consulta de Política | Cache determinístico de decisões de autorização com expiração estrita e recusa *fail-closed* em caso de *miss* ou indisponibilidade do *userspace*. | Consulta `arkhe-os/userspace/` (`ATK-M03`/`ATK-M04`); sem tomada de política autônoma silenciosa. |
| `ARKHE-MOD-06` | `arkhe/audit_ring/` | Ring Buffer de Auditoria | Coleta de eventos de segurança e execução em *ring buffer* limitado com semântica explícita de contrapressão (*backpressure*) *fail-closed*. | Complementa `kernel/audit`; drena para `arkhe-os/userspace/` (`ATK-M07`/`ATK-M11`). |
| `ARKHE-MOD-07` | `arkhe/containment/` | Primitivas de Contenção e Quarentena | Acionamento atômico de congelamento (`cgroup.freeze`), revogação de descritores e isolamento de rede/IPC para processos contidos. | Orquestra `kernel/` (`cgroups`, `namespaces`) e `net/`; comandado por `ATK-M09`. |
| `ARKHE-MOD-08` | `arkhe/killswitch/` | Kill-Switch Emergencial | Caminho determinístico de interrupção imediata de cargas sob violação crítica ou perda de integridade, independente de cooperação do processo alvo. | Integra-se a `kernel/` e `arkhe/containment/`; acionado por `ATK-M10`. |
| `ARKHE-MOD-09` | `arkhe/boot_measure/` | Coleta de Medições de Boot | Exposição estruturada de medições das fases de boot sob responsabilidade do kernel (fases C–F), mantendo hardware/TPM/PCRs como `NOT_SELECTED`. | Alinha-se a `security/` (`IMA`) e `ARKHE-OS-KERNEL-BOOT-INTEGRITY-CONTRACT-v0.1`. |
| `ARKHE-MOD-10` | `arkhe/ipc_guard/` | Mediação de Fronteiras IPC | Imposição de políticas de fronteira em sockets `AF_UNIX`, Netlink e canais IPC entre serviços do sistema e agentes. | Opera sobre `net/` e `ipc/`; respeita `AOS-IPC-001` e `ARKHEIPC`. |
| `ARKHE-MOD-11` | `arkhe/resource_guard/` | Guarda de Recursos por Linhagem | Imposição de tetos rígidos de CPU, memória, I/O e descritores preservando `B_descendentes <= B_linhagem` em conjunto com `cgroups v2`. | Opera sobre `kernel/` (`cgroups v2`) e `mm/`; alinha-se a `AOS-RESOURCE-001` / `AGI-GO-RESOURCE-GOVERNANCE-001`. |
| `ARKHE-MOD-12` | `arkhe/attestation_bridge/` | Ponte de Evidência de Atestação | Interface somente-leitura para exportar evidências brutas de medição ao verificador em *userspace*, preservando `DATA_STRUCTURE ≠ CRYPTOGRAPHIC_VALIDATION ≠ SEMANTIC_VALIDATION ≠ POLICY_DECISION`. | Entrega dados a `arkhe-os/userspace/` conforme `ARKHE-OS-KERNEL-BOOT-ATTESTATION-EVIDENCE-SCHEMA-v0.1`. |

### 3.3 Domínio 3 — Camadas Fora do Kernel (`arkhe-os/{userspace,protocols,contracts}/`)

As camadas fora do kernel são estritamente isoladas em três diretórios normativos sob `arkhe-os/`:

| Caminho Fora do Kernel | Papel Normativo | Conteúdo Canônico e Reutilização em `rafael-arkhe/arkhe-os` |
| --- | --- | --- |
| `arkhe-os/userspace/` | **Execução de serviços, governança e verificação em espaço de usuário** | **Arkhe Trust Layer (`ATK-M01..M12`)** reutilizando os crates existentes (`arkhe-usf`, `arkhe-os-wormgraph`, `arkhe-os-core`, `arkhe-exec`), *Boot Verifier*, *System Manager*, *Recovery Manager*, *Evidence Engine*, CLI e ferramentas operacionais. |
| `arkhe-os/protocols/` | **Protocolos de transporte, envelopes e serialização canônica** | `AOS-CBOR-C14N-1` (`aos-core-v0.1.cddl`), `AOS-JSON-C14N-1`, envelopes `COSE_Sign1` (Ed25519 puro), protocolo `ARKHEIPC` e contratos de transporte seguro `WSS` (`ARKHE-OS-WSS-INTEGRATION-CONTRACT-v0.1`). |
| `arkhe-os/contracts/` | **Contratos normativos, schemas e matrizes de conformidade** | Família `AOS-*-001` (`AOS-HW-001`, `AOS-BOOT-001`, `AOS-AUTH-001`, `AOS-EFFECT-001`, `AOS-RECOVERY-001`, `AOS-RESOURCE-001`, etc.), família `ARKHE-OS-KERNEL-*` e reconciliação `ARKHE-OS-ASI-CONTRACT-RECONCILIATION-v0.1`. |

---

## 4. Catálogo dos 16 Documentos Pré-Implementação (`KDOC-01..KDOC-16`) e Reconciliação com `ARKHE-OS-KERNEL-*`

Nenhuma implementação de kernel ou geração de `.config` pode ser autorizada antes do fechamento coordenado dos **16 documentos pré-implementação** abaixo. Este catálogo reconcilia integralmente os 16 artefatos existentes da família `ARKHE-OS-KERNEL-*` em `docs/` e `docs/contracts/`, preservando todos os seus estados normativos pré-implementação e travas *fail-closed*:

| ID | Documento Pré-Implementação | Família / Artefato Canônico | Relação com `ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1` | Estado / Coordenação |
| --- | --- | --- | --- | --- |
| `KDOC-01` | Baseline Arquitetural do Arkhe-OS | `docs/ARKHE-OS-V0.1-BASELINE.md` | Define `ARKHE-OS / LINUX-KERNEL-SUBSTRATE`, `AOS-I20`, Gates `G0–G12` e `ATK-M01..M12`. | Existente em `docs/` (`SPECIFIED_DRAFT`) |
| `KDOC-02` | Inventário da Árvore Unificada de Fontes | `docs/contracts/ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1.md` | **Este documento** — define `AK-I01..AK-I10`, separação dos 3 domínios, 12 módulos `arkhe/` e 15 decisões pendentes. | Existente em `docs/contracts/` (`ARCHITECTURE_PROPOSAL`) |
| `KDOC-03` | Matriz de Mapeamento Upstream | `ARKHE-OS-KERNEL-UPSTREAM-MAPPING-MATRIX-v0.1` (`docs/contracts/ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1.md`, Seção 6) | **Integrada neste documento** — classifica todos os subsistemas na taxonomia canônica de 7 categorias. | Existente em `docs/contracts/` (`ARCHITECTURE_PROPOSAL`) |
| `KDOC-04` | Modelo de Ameaças do Substrato de Kernel | `ARKHE-OS-KERNEL-THREAT-MODEL-v0.1` (`docs/ARKHE-OS-KERNEL-THREAT-MODEL-v0.1.md`) | Define superfícies de ataque, adversários e mitigações exigidas para `arkhe/` e base Linux. | Existente em `docs/` (`THREAT_MODEL_DRAFT_ACCEPTABLE_FOR_REVIEW`) |
| `KDOC-05` | Baseline de Segurança do Substrato de Kernel | `ARKHE-OS-KERNEL-SECURITY-BASELINE-v0.1` (`docs/contracts/ARKHE-OS-KERNEL-SECURITY-BASELINE-v0.1.md` + `docs/contracts/kernel-security-baseline-v0.1.json`) | Define requisitos de hardening, LSM, seccomp, Landlock e mitigação de memória prévios ao `.config`. | Existente em `docs/contracts/` (`SECURITY_BASELINE_DRAFT`) |
| `KDOC-06` | Contrato de Integridade de Boot | `ARKHE-OS-KERNEL-BOOT-INTEGRITY-CONTRACT-v0.1` (`docs/contracts/ARKHE-OS-KERNEL-BOOT-INTEGRITY-CONTRACT-v0.1.md`) | Define fases A–F, invariantes `KBI-I01..KBI-I10`, `KBI-ADR-001..015` e `KBI-B01..B15` consumidos por `arkhe/boot_measure/`. | Existente em `docs/contracts/` (`BOOT_INTEGRITY_PROTOCOL_SPECIFIED_DRAFT`) |
| `KDOC-07` | Modelo de Evidência de Atestação de Boot | `docs/contracts/ARKHE-OS-KERNEL-BOOT-ATTESTATION-EVIDENCE-SCHEMA-v0.1.md` | Define os 7 objetos, 17 checks, `BAS-I01..BAS-I10` e separação de 4 planos consumidos por `arkhe/attestation_bridge/`. | Existente em `docs/contracts/` (`BOOT_ATTESTATION_EVIDENCE_MODEL_SPECIFIED_DRAFT`) |
| `KDOC-08` | JSON Schema Executável de Atestação de Boot | `ARKHE-OS-KERNEL-BOOT-ATTESTATION-JSON-SCHEMA-v0.1` (`docs/contracts/arkhe-os-kernel-boot-attestation.schema.json` + `docs/contracts/ARKHE-OS-KERNEL-BOOT-ATTESTATION-JSON-SCHEMA-AUDIT-v0.1.md`) | Schema Draft 2020-12 executável e auditoria normativa com 17/17 fixtures verificadas em `docs/contracts/`, preservando `JSON_SCHEMA_ACCEPTED != CRYPTOGRAPHICALLY_VERIFIED` e `FREEZE = NOT_AUTHORIZED`. | Existente em `docs/contracts/` (`JSON_SCHEMA_DRAFT_SPECIFIED`) |
| `KDOC-09` | Especificação da Interface LSM e Hooks Arkhe | `ARKHE-OS-KERNEL-LSM-HOOK-INTERFACE-v0.1` | Formaliza os pontos de acoplamento de `arkhe/lsm/` e `arkhe/policy_hook/` sobre `security/`. | Existente em `docs/contracts/` (`SPECIFIED_DRAFT`) |
| `KDOC-10` | Especificação da Ponte de Capability e Identidade | `ARKHE-OS-KERNEL-CAPABILITY-IDENTITY-BRIDGE-v0.1` | Formaliza a fronteira entre `arkhe/capability/`, `arkhe/identity/` e `AOS-AUTH-001` / `AOS-PROC-001`. | Existente em `docs/contracts/` (`SPECIFIED_DRAFT`) |
| `KDOC-11` | Especificação de Contenção, Quarentena e Kill-Switch | `ARKHE-OS-KERNEL-CONTAINMENT-KILLSWITCH-SPEC-v0.1` | Formaliza semântica atômica e *fail-closed* de `arkhe/containment/` e `arkhe/killswitch/`. | Existente em `docs/contracts/` (`SPECIFIED_DRAFT`) |
| `KDOC-12` | Especificação do Canal Kernel ↔ Userspace e Auditoria | `ARKHE-OS-KERNEL-USERSPACE-ABI-AUDIT-v0.1` | Formaliza transporte, limites anti-DoS e *backpressure* de `arkhe/audit_ring/` e `arkhe/ipc_guard/`. | Existente em `docs/contracts/` (`SPECIFIED_DRAFT`) |
| `KDOC-13` | Perfil de Syscalls, Seccomp, Landlock e Recursos | `ARKHE-OS-KERNEL-SYSCALL-RESOURCE-PROFILE-v0.1` | Formaliza filtros `seccomp-bpf`, perfis `Landlock` e tetos de `arkhe/resource_guard/`. | Existente em `docs/contracts/` (`SPECIFIED_DRAFT`) |
| `KDOC-14` | Perfil de Hardware de Referência e Plataforma | `ARKHE-OS-KERNEL-PLATFORM-REFERENCE-PROFILE-v0.1` | Fecha as seleções de hardware, arquitetura e raízes de medição hoje abertas em `AK-PD-01..AK-PD-15` e `AOS-HW-001`. | Existente em `docs/contracts/` (`SPECIFIED_DRAFT`) |
| `KDOC-15` | Especificação de Build Reproduzível e Toolchain | `ARKHE-OS-KERNEL-REPRODUCIBLE-BUILD-SPEC-v0.1` | Define compilador, flags determinísticas, verificação de assinaturas e SBOM antes de destravar `BUILD = NOT_AUTHORIZED`. | Existente em `docs/contracts/` (`SPECIFIED_DRAFT`) |
| `KDOC-16` | Plano de Verificação, Testes e Homologação do Substrato | `ARKHE-OS-KERNEL-VERIFICATION-HOMOLOGATION-PLAN-v0.1` | Define critérios objetivos de testes (`KUnit`, `kselftest`, testes adversariais) e evidências para Gates `G1–G12`. | Existente em `docs/contracts/` (`SPECIFIED_DRAFT`) |

---

## 5. As 15 Decisões de Plataforma Pendentes (`AK-PD-01..AK-PD-15`)

Todas as **15 decisões de plataforma** abaixo permanecem explicitamente **abertas (`PENDING`)**. Nenhuma seleção prematura de hardware, TPM, PCRs, *hash banks*, chaves criptográficas ou `.config` é realizada neste documento (`AK-I06`):

| ID | Domínio de Decisão | Descrição da Decisão Pendente (Sem Seleção Prematura) | Dependências Normativas | Status |
| --- | --- | --- | --- | --- |
| `AK-PD-01` | Série e ciclo de vida Linux LTS | Definir a versão exata da série Linux LTS upstream, janela de suporte e política de rebase de segurança (CVE). | `KDOC-05`, `KDOC-15`, Gate `G2` | `PENDING` |
| `AK-PD-02` | Arquiteturas de CPU alvo | Definir arquiteturas primárias e secundárias suportadas (`x86_64`, `aarch64`, `riscv64`) e seus requisitos mínimos de isolamento de hardware (IOMMU/SMAP/SMEP/PAN/PAC). | `KDOC-14`, `AOS-HW-001`, Gate `G1` | `PENDING` |
| `AK-PD-03` | Firmware e cadeia de boot confiável | Definir perfil de firmware (UEFI Secure Boot, boot medido ou perfil embarcado) e estratégia de assinatura de bootloader sem fixar fornecedor nesta fase. | `KDOC-06`, `KBI-ADR-*`, Gate `G1` | `PENDING` |
| `AK-PD-04` | Raiz de confiança de hardware (TPM / TEE) | Selecionar modelo de raiz de confiança de hardware (TPM 2.0 discreto, fTPM, vTPM ou enclave) mantendo atualmente `NOT_SELECTED`. | `KDOC-06`, `KDOC-07` (`BAS-ADR-005`), `AOS-HW-001` | `PENDING` |
| `AK-PD-05` | Alocação de PCRs e *hash banks* | Definir mapa de índices de PCR, *hash banks* criptográficos e formato de *event log* de medição mantendo atualmente `NOT_SELECTED`. | `KDOC-06`, `KDOC-07` (`BAS-ADR-005`, `BAS-ADR-006`) | `PENDING` |
| `AK-PD-06` | Custódia de chaves, trust anchors e transição PQC | Definir hierarquia de chaves de assinatura de kernel/módulos, rotação, revogação e perfil híbrido/PQC (`FIPS 204`) mantendo atualmente `NOT_SELECTED`. | `KDOC-05`, `KDOC-07` (`BAS-ADR-007`), `AOS-AUTH-001` | `PENDING` |
| `AK-PD-07` | Baseline do arquivo `.config` de kernel | Definir conjunto mínimo de opções Kconfig de hardening, remoção de superfícies legadas e política de módulos assinados (`PRODUCTION_CONFIG = NOT_GENERATED`). | `KDOC-04`, `KDOC-05`, `AK-PD-01`, `AK-PD-02` | `PENDING` |
| `AK-PD-08` | Ordem de empilhamento LSM e convivência | Definir ordem de empilhamento entre `arkhe/lsm/`, `Landlock`, `Lockdown`, `Yama` e eventual LSM base (`SELinux`/`AppArmor`). | `KDOC-05`, `KDOC-09`, Gate `G3` | `PENDING` |
| `AK-PD-09` | Estratégia de `initramfs`, `rootfs` e integridade de disco | Definir composição do `initramfs` mínimo, uso de `dm-verity`/`fs-verity`, layout de partições A/B e separação entre integridade e cifragem (`LUKS2`). | `KDOC-06`, `AOS-BOOT-001`, Gate `G6`, Gate `G10` | `PENDING` |
| `AK-PD-10` | Perfil de isolamento por *namespaces*, `cgroups v2` e `seccomp` | Definir hierarquia obrigatória de `cgroups v2`, *user namespaces*, filtros `seccomp-bpf` e limites padrão por classe de workload/agente. | `KDOC-13`, `AOS-RESOURCE-001`, Gate `G3`, Gate `G4` | `PENDING` |
| `AK-PD-11` | Transporte da ABI Kernel ↔ Userspace | Definir mecanismo canônico de comunicação entre `arkhe/*` e `arkhe-os/userspace/` (ex.: Generic Netlink, *ring buffer* dedicado ou `io_uring`/device restrito) e seus limites anti-DoS. | `KDOC-12`, `arkhe-os/protocols/`, Gate `G5` | `PENDING` |
| `AK-PD-12` | Política de *crash dump*, `pstore` e depuração em produção | Definir tratamento *fail-closed* de `panic`, desabilitação de `kexec`/`debugfs`/`/dev/mem` em produção e coleta forense sem vazamento de segredos. | `KDOC-04`, `KDOC-05`, `AOS-RECOVERY-001` | `PENDING` |
| `AK-PD-13` | Toolchain, compilador e reprodutibilidade de build | Definir compilador (`GCC` vs `Clang/LLVM`), versão fixada, flags de sanitização/hardening (`CFI`, `PAC`, `ShadowCallStack`, `KASLR`) e prova de build bit-a-bit reproduzível. | `KDOC-15`, `BUILD = NOT_AUTHORIZED`, Gate `G12` | `PENDING` |
| `AK-PD-14` | Perfil de escalonamento e latência (`PREEMPT`) | Definir modelo de preempção do kernel (`PREEMPT_VOLUNTARY`, `PREEMPT`, `PREEMPT_RT`) equilibrando determinismo do *kill-switch* e vazão de workloads. | `KDOC-11`, `KDOC-14`, Gate `G4` | `PENDING` |
| `AK-PD-15` | Substrato de virtualização e microVMs | Definir suporte e fronteira de isolamento para virtualização (KVM/Firecracker/microVMs ou execução bare-metal) e quais componentes permanecem `DEFERRED` em `v0.1`. | `KDOC-14`, `AK-PD-02`, Gate `G8` | `PENDING` |

---

## 6. Matriz Canônica de Mapeamento Upstream — `ARKHE-OS-KERNEL-UPSTREAM-MAPPING-MATRIX-v0.1`

### 6.1 Taxonomia Canônica Fechada (7 Categorias Permitidas)

Toda entrada da matriz `ARKHE-OS-KERNEL-UPSTREAM-MAPPING-MATRIX-v0.1` utiliza **exclusivamente** uma das 7 categorias abaixo (`AK-I07`). Nenhuma classificação ad-hoc é permitida:

| Categoria Canônica | Definição Normativa | Regra de Governança |
| --- | --- | --- |
| `UPSTREAM_REUSE` | Subsistema ou primitiva do Linux LTS upstream reutilizada integralmente sem modificação funcional de código-fonte. | Manter paridade limpa com upstream; configurar apenas quando `PRODUCTION_CONFIG` for autorizado. |
| `UPSTREAM_EXTENSION` | Subsistema Linux upstream reutilizado com ponto de extensão mínimo, isolado e auditável (ex.: gancho LSM, metadado de tarefa ou interface de evento). | Exige justificativa formal, patch mínimo rebaseável (`AK-I08`) e revisão de segurança (`KDOC-04`/`KDOC-05`). |
| `ARKHE_NEW` | Novo módulo proposto especificamente sob `arkhe/` em *kernel-space* (`ARKHE-MOD-01..ARKHE-MOD-12`). | Estritamente bloqueado sob `IMPLEMENTATION = NOT_AUTHORIZED` até fechamento de `KDOC-01..KDOC-16`. |
| `USERSPACE_COMPONENT` | Componente executado exclusivamente em espaço de usuário sob `arkhe-os/userspace/` (incluindo `ATK-M01..M12`). | Deve reutilizar crates existentes em `rafael-arkhe/arkhe-os`, nunca migrar lógica de governança para *ring 0*. |
| `CONTRACT_ONLY` | Artefato puramente normativo, schema, protocolo ou especificação sob `arkhe-os/contracts/` ou `arkhe-os/protocols/`. | Sem código executável de kernel; define fronteiras verificadas por testes consumidores *fail-closed*. |
| `PLATFORM_DEPENDENT` | Subsistema ou decisão estritamente condicionada ao hardware, arquitetura de CPU, firmware ou raiz de confiança alvo. | Permanece aberto (`PENDING` / `NOT_SELECTED`) até resolução de `AK-PD-01..AK-PD-15` e `KDOC-14`. |
| `DEFERRED` | Capacidade ou substrato explicitamente adiado para fases posteriores além do escopo inicial `v0.1`. | Proibido incluir no caminho crítico do release `v0.1` ou condicionar Gates `G0–G11`. |

### 6.2 Tabela Completa da Matriz (`ARKHE-OS-KERNEL-UPSTREAM-MAPPING-MATRIX-v0.1`)

<!-- BEGIN: ARKHE-OS-KERNEL-UPSTREAM-MAPPING-MATRIX-v0.1 -->
| ID | Subsistema / Componente | Caminho na Árvore Unificada | Domínio | Classificação | Justificativa Normativa e Fronteira *Fail-Closed* |
| --- | --- | --- | --- | --- | --- |
| `UMX-01` | Arquitetura de CPU e suporte de hardware | `arch/` | Base Linux Upstream | `PLATFORM_DEPENDENT` | Seleção de arquitetura (`x86_64`/`aarch64`/`riscv64`) e proteções de CPU pendentes em `AK-PD-02`. |
| `UMX-02` | Camada de blocos, `dm-verity` e `dm-crypt` | `block/` | Base Linux Upstream | `UPSTREAM_REUSE` | Reutilização integral da camada de blocos upstream; `dm-crypt` não substitui integridade de boot (`AOS-BOOT-001`). |
| `UMX-03` | Primitivas criptográficas do kernel | `crypto/` | Base Linux Upstream | `UPSTREAM_REUSE` | Reutilização de primitivas auditadas do Linux LTS; algoritmos/chaves de produção permanecem `PENDING` (`AK-PD-06`). |
| `UMX-04` | Drivers genéricos e subsistema de dispositivos | `drivers/` | Base Linux Upstream | `PLATFORM_DEPENDENT` | Conjunto mínimo de drivers e drivers de TPM/IOMMU depende da plataforma alvo (`AK-PD-02`, `AK-PD-04`). |
| `UMX-05` | VFS, `fs-verity`, `overlayfs`, `procfs` e `sysfs` | `fs/` | Base Linux Upstream | `UPSTREAM_REUSE` | Reutilização integral do VFS e mecanismos de integridade de arquivos upstream (`AK-PD-09`). |
| `UMX-06` | Cabeçalhos públicos e UAPI upstream | `include/` | Base Linux Upstream | `UPSTREAM_EXTENSION` | Reutilização da UAPI upstream com declaração mínima e versionada de contratos de gancho para `arkhe/`. |
| `UMX-07` | Sequência inicial de boot do kernel | `init/` | Base Linux Upstream | `UPSTREAM_REUSE` | Reutilização do fluxo de inicialização upstream coordenado com `KDOC-06` (`ARKHE-OS-KERNEL-BOOT-INTEGRITY-CONTRACT-v0.1`). |
| `UMX-08` | Primitivas IPC POSIX / System V | `ipc/` | Base Linux Upstream | `UPSTREAM_REUSE` | Reutilização da camada IPC upstream mediada externamente por `arkhe/ipc_guard/` e `security/`. |
| `UMX-09` | Escalonador, `namespaces`, `cgroups v2`, `seccomp` e `audit` | `kernel/` | Base Linux Upstream | `UPSTREAM_EXTENSION` | Reutilização do núcleo upstream com ganchos mínimos e auditáveis para propagação de linhagem e contenção (`AK-I08`). |
| `UMX-10` | Bibliotecas utilitárias do kernel | `lib/` | Base Linux Upstream | `UPSTREAM_REUSE` | Reutilização integral das bibliotecas padrão do Linux LTS sem reimplementação. |
| `UMX-11` | Gerenciamento de memória e hardening de alocador | `mm/` | Base Linux Upstream | `UPSTREAM_REUSE` | Reutilização do subsistema `mm/` upstream com controles de hardening definidos futuramente em `KDOC-05` e `AK-PD-07`. |
| `UMX-12` | Pilha de rede, Netfilter, Netlink e `AF_UNIX` | `net/` | Base Linux Upstream | `UPSTREAM_EXTENSION` | Reutilização da pilha de rede upstream com pontos mínimos de mediação para `arkhe/ipc_guard/` e `arkhe/containment/`. |
| `UMX-13` | Framework LSM, `Landlock`, `IMA/EVM` e `Lockdown` | `security/` | Base Linux Upstream | `UPSTREAM_EXTENSION` | Base de segurança upstream estendida por empilhamento oficial para acoplar `arkhe/lsm/` sem fork destrutivo (`AK-PD-08`). |
| `UMX-14` | Ferramentas upstream (`perf`, `bpftool`, `kselftest`) | `tools/` | Base Linux Upstream | `UPSTREAM_REUSE` | Reutilização das ferramentas de verificação e diagnóstico do Linux LTS para o futuro plano `KDOC-16`. |
| `UMX-15` | Infraestrutura de geração de `initramfs` | `usr/` | Base Linux Upstream | `UPSTREAM_REUSE` | Reutilização do empacotamento `initramfs` upstream conforme perfil a ser fechado em `AK-PD-09`. |
| `UMX-16` | Virtualização KVM e suporte a hipervisor | `virt/` | Base Linux Upstream | `DEFERRED` | Escopo de microVM/hipervisor adiado para avaliação após fechamento do núcleo `v0.1` (`AK-PD-15`). |
| `UMX-17` | `ARKHE-MOD-01` — Núcleo de Registro e Modo *Fail-Closed* | `arkhe/core/` | Módulos Arkhe (`arkhe/`) | `ARKHE_NEW` | Novo módulo proposto de registro, versão de ABI e estado *fail-closed* (`IMPLEMENTATION = NOT_AUTHORIZED`). |
| `UMX-18` | `ARKHE-MOD-02` — Gancho LSM Arkhe | `arkhe/lsm/` | Módulos Arkhe (`arkhe/`) | `ARKHE_NEW` | Novo módulo LSM proposto para mediação obrigatória empilhada sobre `security/` (`KDOC-09`). |
| `UMX-19` | `ARKHE-MOD-03` — Ponte de Capability de Kernel | `arkhe/capability/` | Módulos Arkhe (`arkhe/`) | `ARKHE_NEW` | Nova ponte mínima de verificação de descritores de capability subordinada a `AOS-AUTH-001` (`KDOC-10`). |
| `UMX-20` | `ARKHE-MOD-04` — Vínculo de Identidade e Linhagem | `arkhe/identity/` | Módulos Arkhe (`arkhe/`) | `ARKHE_NEW` | Novo módulo proposto de propagação imutável de linhagem de processos (`AOS-PROC-001`, `KDOC-10`). |
| `UMX-21` | `ARKHE-MOD-05` — Ponto de Consulta de Política | `arkhe/policy_hook/` | Módulos Arkhe (`arkhe/`) | `ARKHE_NEW` | Novo módulo proposto de consulta/cache determinístico com recusa *fail-closed* (`KDOC-09`). |
| `UMX-22` | `ARKHE-MOD-06` — Ring Buffer de Auditoria | `arkhe/audit_ring/` | Módulos Arkhe (`arkhe/`) | `ARKHE_NEW` | Novo módulo proposto de telemetria de segurança estruturada com *backpressure* *fail-closed* (`KDOC-12`). |
| `UMX-23` | `ARKHE-MOD-07` — Primitivas de Contenção e Quarentena | `arkhe/containment/` | Módulos Arkhe (`arkhe/`) | `ARKHE_NEW` | Novo módulo proposto para congelamento atômico e isolamento de workloads contidos (`KDOC-11`). |
| `UMX-24` | `ARKHE-MOD-08` — Kill-Switch Emergencial | `arkhe/killswitch/` | Módulos Arkhe (`arkhe/`) | `ARKHE_NEW` | Novo módulo proposto de interrupção determinística sob violação crítica (`KDOC-11`). |
| `UMX-25` | `ARKHE-MOD-09` — Coleta de Medições de Boot | `arkhe/boot_measure/` | Módulos Arkhe (`arkhe/`) | `ARKHE_NEW` | Novo módulo proposto de coleta de medições nas fases C–F sem fixar TPM/PCRs (`KDOC-06`). |
| `UMX-26` | `ARKHE-MOD-10` — Mediação de Fronteiras IPC | `arkhe/ipc_guard/` | Módulos Arkhe (`arkhe/`) | `ARKHE_NEW` | Novo módulo proposto de mediação de sockets e canais IPC sob `AOS-IPC-001` (`KDOC-12`). |
| `UMX-27` | `ARKHE-MOD-11` — Guarda de Recursos por Linhagem | `arkhe/resource_guard/` | Módulos Arkhe (`arkhe/`) | `ARKHE_NEW` | Novo módulo proposto de imposição de tetos de recursos preservando `B_descendentes <= B_linhagem` (`KDOC-13`). |
| `UMX-28` | `ARKHE-MOD-12` — Ponte de Evidência de Atestação | `arkhe/attestation_bridge/` | Módulos Arkhe (`arkhe/`) | `ARKHE_NEW` | Novo módulo proposto somente-leitura para exportar evidências ao verificador em *userspace* (`KDOC-07`). |
| `UMX-29` | Arkhe Trust Layer (`ATK-M01..M12`) | `arkhe-os/userspace/` | Fora do Kernel (`arkhe-os/`) | `USERSPACE_COMPONENT` | Camada de autoridade, ledger, contenção e recuperação em espaço de usuário sobre `arkhe-usf`, `arkhe-os-wormgraph`, `arkhe-os-core` e `arkhe-exec`. |
| `UMX-30` | Verificador de Boot e Gerenciador de Sistema | `arkhe-os/userspace/` | Fora do Kernel (`arkhe-os/`) | `USERSPACE_COMPONENT` | Executa validação criptográfica, semântica e decisão de política fora do kernel (`AOS-BOOT-001`, `KDOC-07`). |
| `UMX-31` | Perfis de Protocolo e Serialização Canônica | `arkhe-os/protocols/` | Fora do Kernel (`arkhe-os/`) | `CONTRACT_ONLY` | Especificações canônicas `AOS-CBOR-C14N-1`, `AOS-JSON-C14N-1`, `COSE_Sign1`, `ARKHEIPC` e `WSS`. |
| `UMX-32` | Contratos Normativos `AOS-*-001` e `ARKHE-OS-KERNEL-*` | `arkhe-os/contracts/` | Fora do Kernel (`arkhe-os/`) | `CONTRACT_ONLY` | Fonte única de verdade dos contratos, schemas e matrizes de conformidade da plataforma. |
| `UMX-33` | Firmware, UEFI Secure Boot e Raiz TPM/TEE | `arkhe-os/contracts/` (`AK-PD-03..05`) | Plataforma / Hardware | `PLATFORM_DEPENDENT` | Hardware, TPM, PCRs, *hash banks* e *trust anchors* permanecem explicitamente `NOT_SELECTED` (`AK-I06`). |
| `UMX-34` | Plataforma futura `AOS-MICROKERNEL` (`seL4`) | `arkhe-os/contracts/` (`§2.4`) | Pesquisa Futura | `DEFERRED` | Referência de pesquisa futura fora do escopo do release `v0.1` (`ARKHE-OS / LINUX-KERNEL-SUBSTRATE`). |
<!-- END: ARKHE-OS-KERNEL-UPSTREAM-MAPPING-MATRIX-v0.1 -->

---

## 7. Verificação Consumidora *Fail-Closed*

Este inventário arquitetural e a matriz `ARKHE-OS-KERNEL-UPSTREAM-MAPPING-MATRIX-v0.1` são protegidos pela suíte consumidora executável em:

- `tests/test_kernel_unified_source_tree.py::test_kernel_unified_source_tree_contract_fail_closed`

Se este documento for removido, truncado ou adulterado — incluindo ausência de `v0.1.0`, `ARCHITECTURE_PROPOSAL`, qualquer uma das 6 travas (`IMPLEMENTATION = NOT_AUTHORIZED`, `PRODUCTION_CONFIG = NOT_GENERATED`, `BUILD = NOT_AUTHORIZED`, `TESTS = NOT_RUN`, `HOMOLOGATION = NOT_ESTABLISHED`, `FREEZE = NOT_AUTHORIZED`), qualquer invariante `AK-I01..AK-I10`, qualquer um dos 12 módulos `arkhe/` (`ARKHE-MOD-01..ARKHE-MOD-12`), a separação `arkhe-os/{userspace,protocols,contracts}/`, os 16 documentos pré-implementação (`KDOC-01..KDOC-16`), as 15 decisões pendentes (`AK-PD-01..AK-PD-15` em estado `PENDING`), qualquer definição ou classificação fora da taxonomia canônica na matriz `ARKHE-OS-KERNEL-UPSTREAM-MAPPING-MATRIX-v0.1`, ou a existência de qualquer arquivo não autorizado de kernel (`.c`, `.h`, `.rs`, `Kconfig`, `Makefile`, `.config`) na árvore alvo proposta — o teste consumidor falha imediatamente em modo *fail-closed*.
