# Modelo de Ameaças do Kernel — `ARKHE-OS-KERNEL-THREAT-MODEL-v0.1`

> **ESTADOS EPISTÊMICOS NORMATIVOS (OBRIGATÓRIOS — NÃO REMOVER NEM PROMOVER SEM EVIDÊNCIA)**
>
> - **Documento:** `ARKHE-OS-KERNEL-THREAT-MODEL-v0.1` (`0.1.0-draft`, Loop `dHi93Ie89Sc` — *Arkhe-OS — Arquitetura, Trust Kernel & Homologação*)
> - **Revisão Documental:** `THREAT_MODEL_DRAFT_ACCEPTABLE_FOR_REVIEW`
> - **Implementação:** `IMPLEMENTATION_NOT_AUTHORIZED`
> - **Testes:** `TESTS_NOT_RUN`
> - **Homologação:** `HOMOLOGATION_NOT_ESTABLISHED`
> - **Congelamento (*Freeze*):** `FREEZE_NOT_AUTHORIZED`
> - **Substrato Oficial (`§2.4`):** `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` (kernel Linux LTS modular com isolamento em espaço de usuário; é proibido chamar o substrato Linux de `"Kernel Arkhe"` ou `"Arkhe Kernel"`; `seL4` permanece apenas como pesquisa futura em `AOS-MICROKERNEL`)
> - **Próximo Documento da Cadeia:** `ARKHE-OS-KERNEL-SECURITY-BASELINE-v0.1` (preservando os identificadores estáveis `K-T01..K-T40` e `K-I01..K-I12`)

---

## 1. Propósito, Escopo e Disciplina Epistêmica

Este documento define o modelo de ameaças normativo da camada de núcleo operacional (`ARKHE-OS / LINUX-KERNEL-SUBSTRATE`) e de suas interfaces diretas com o *Arkhe Trust Kernel* em espaço de usuário (`ATK-M01..M12`), complementando o modelo de ameaças de verificação *fail-closed* de artefatos em `docs/threat-model.md`.

O estado epistêmico vigente é estritamente limitado pelos cinco marcadores abaixo, que permanecem ativos no cabeçalho e no corpo deste documento até fechamento formal de evidência:

| Dimensão | Estado Normativo Atual | Regra de Promoção |
| --- | --- | --- |
| **Revisão de Ameaças** | `THREAT_MODEL_DRAFT_ACCEPTABLE_FOR_REVIEW` | Apto para revisão técnica e adversarial; não equivale a baseline congelado. |
| **Implementação** | `IMPLEMENTATION_NOT_AUTHORIZED` | Nenhuma implementação de controle de kernel v0.1 está autorizada por este rascunho. |
| **Execução de Testes** | `TESTS_NOT_RUN` | A matriz `KT-001..KT-016` especifica verificações obrigatórias ainda não executadas em ambiente alvo. |
| **Homologação** | `HOMOLOGATION_NOT_ESTABLISHED` | Exige evidência independente nos 7 domínios `H0–H6` e fechamento dos critérios `KB01–KB10`. |
| **Freeze** | `FREEZE_NOT_AUTHORIZED` | Bloqueado até conclusão do Gate correspondente e publicação do `ARKHE-OS-KERNEL-SECURITY-BASELINE-v0.1`. |

### 1.1 Os 3 Bloqueios Arquiteturais Explícitos

Toda arquitetura, revisão e homologação derivada deste documento deve respeitar três verdades estruturais não negociáveis:

1. **Bloqueio Arquitetural 1 — Comprometimento do kernel invalida serviços que dependem apenas dele:** se o substrato de kernel (`TD1` / `ARKHE-OS / LINUX-KERNEL-SUBSTRATE`) for comprometido, nenhum serviço em espaço de usuário, política `LSM`/`seccomp`, *namespace*, *cgroup* ou ledger local que dependa exclusivamente desse kernel mantém garantia de integridade ou confidencialidade. Garantias pós-comprometimento exigem âncora externa independente (hardware `TD0`, atestação remota e ancoragem externa verificável).
2. **Bloqueio Arquitetural 2 — `ActionGate` não é barreira única (exige enforcement complementar no broker/execução):** aprovar ou negar uma intenção no `ActionGate` (ou `Policy Engine` / `Capability Authority`) não impede desvios por *TOCTOU*, *argument smuggling*, reutilização de descritores ou chamadas diretas ao kernel. Todo efeito crítico exige enforcement complementar obrigatório no `ExecutionBroker` / `Authorized Executor` (`ATK-M06`) e na fronteira de execução do sistema operacional (`LSM`, `seccomp`, `Landlock`, *namespaces* e *cgroups*).
3. **Bloqueio Arquitetural 3 — Integridade do ledger não prova completude de captura:** uma cadeia criptográfica íntegra (`AOS-EFFECT-HASH-1` / WormGraph / MMR) prova apenas que os eventos registrados não foram alterados retroativamente; ela **não** prova que todos os efeitos reais executados no host ou na rede foram capturados pelo ledger. A prova de completude exige mediação obrigatória na fronteira de execução e reconciliação independente com o ambiente externo.

---

## 2. Os 10 Planos Lógicos (`P1–P10`)

A superfície do sistema operacional e sua integração com a camada de confiança são organizadas em 10 planos lógicos determinísticos:

| Plano | Nome | Responsabilidade Principal | Contratos Associados |
| --- | --- | --- | --- |
| `P1` | Hardware, Firmware e Raiz de Confiança | TPM 2.0, TEE, IOMMU, microcódigo, medição inicial de plataforma e chaves de hardware | `AOS-HW-001` |
| `P2` | Boot Verificado e Integridade de Imagem | Bootloader, kernel assinado, *initramfs*, *dm-verity*, anti-rollback e estado `BOOT_VALIDATING`/`BOOT_BLOCKED` | `AOS-BOOT-001`, `AOS-RECOVERY-001` |
| `P3` | Substrato de Kernel e Isolamento de Memória/CPU | `ARKHE-OS / LINUX-KERNEL-SUBSTRATE`, MMU, proteção de memória de kernel, *syscalls*, `seccomp`, `LSM` e `Landlock` | `AOS-MEM-001`, `AOS-PROC-001` |
| `P4` | Identidade de Processo, Linhagem e Recursos | `ProcessStartIdentity`, *namespaces*, `cgroups v2`, cotas hierárquicas e prevenção de reuso de PID | `AOS-PROC-001`, `AOS-MEM-001` |
| `P5` | Dispositivos, Drivers e Armazenamento Local | Ciclo de vida de dispositivos, DMA/IOMMU, drivers, sistemas de arquivos, WAL e persistência durável | `AOS-DEV-001`, `AOS-FS-001` |
| `P6` | IPC Autenticado e Fronteira de Rede/Egresso | Canais IPC autenticados, *sockets* Unix/UDS, políticas *default-deny* de rede e contenção de egresso | `AOS-IPC-001`, `AOS-AUTH-001` |
| `P7` | Autoridade, Capacidades e `ActionGate` | Emissão, delegação restritiva, revogação monotônica e decisão *fail-closed* de capacidades (`COSE_Sign1` Ed25519) | `AOS-AUTH-001` |
| `P8` | Broker de Execução e Registro de Efeitos | Despacho mediado (`ExecutionBroker`/`ATK-M06`), intenção durável antes do efeito e encadeamento `Effect Ledger` | `AOS-EFFECT-001`, `AOS-AUTH-001` |
| `P9` | Recuperação, Contenção e Avaliação Independente | Reconciliação pós-crash (`R0–R8`), contenção fora de banda (`CONTAINMENT`/`HALTED`), `Outcome Verifier` e aprovação externa | `AOS-RECOVERY-001`, `AOS-EVIDENCE-001` |
| `P10` | Evidência, Atualizações Confiáveis e Fronteira Externa | Exportação de recibos/provas verificáveis, atualizações assinadas, ancoragem externa e fronteira de integração MCP/auditor | `AOS-EVIDENCE-001`, `AOS-BOOT-001` |

---

## 3. Os 12 Invariantes de Kernel (`K-I01..K-I12`)

Os identificadores `K-I01..K-I12` são estáveis e obrigatórios para o próximo documento normativo (`ARKHE-OS-KERNEL-SECURITY-BASELINE-v0.1`):

| ID | Invariante de Kernel | Enunciado Normativo | Planos |
| --- | --- | --- | --- |
| `K-I01` | Integridade da Cadeia de Boot | Nenhuma imagem de kernel, *initramfs* ou módulo privilegiado é executada sem verificação criptográfica de assinatura e proteção anti-rollback; qualquer falha resulta em `BOOT_BLOCKED`. | `P1`, `P2` |
| `K-I02` | Isolamento Estrito Kernel ↔ Espaço de Usuário | Processos em espaço de usuário não podem ler, escrever ou corromper memória de kernel, tabelas de páginas ou credenciais de outros domínios fora de interfaces explicitamente mediadas. | `P3`, `P4` |
| `K-I03` | Identidade Não Falsificável de Processo e Linhagem | A identidade operacional vincula `ProcessStartIdentity` imutável e `lineage_id`, impedindo confusão por reuso de PID ou *race condition* entre validação e execução. | `P4`, `P7` |
| `K-I04` | Mediação Completa com Enforcement Duplo | Toda operação sensível aprovada pelo `ActionGate` passa por enforcement complementar obrigatório no `ExecutionBroker` e nas primitivas do kernel (`LSM`/`seccomp`/`Landlock`), sem caminho de contorno. | `P3`, `P7`, `P8` |
| `K-I05` | Não-Amplificação de Privilégios e Capacidades | Nenhum processo, delegação ou transição de serviço pode ampliar privilégios de kernel, *capabilities* POSIX ou escopo de `AOS-AUTH-001` além da interseção efetiva autorizada. | `P3`, `P4`, `P7` |
| `K-I06` | Isolamento de DMA e Dispositivos | Dispositivos periféricos e drivers não confiáveis ficam confinados via IOMMU e políticas de acesso explícitas, sem leitura ou escrita arbitrária na memória do kernel ou de segredos. | `P1`, `P5` |
| `K-I07` | Contabilidade e Conservação de Recursos | Consumo de CPU, memória, I/O, descritores e processos descendentes respeita limites rígidos (`cgroups v2` e cotas de linhagem) sem starve de serviços de segurança ou contenção. | `P3`, `P4`, `P9` |
| `K-I08` | IPC Autenticado e Egresso *Default-Deny* | Toda comunicação entre domínios exige autenticação de origem/destino e todo egresso de rede é bloqueado por padrão salvo permissão explícita validada na fronteira. | `P6`, `P7` |
| `K-I09` | Intenção Durável Antes de Efeito Irreversível | Nenhum efeito externo crítico é despachado sem registro durável prévio (`INTENT_DURABLE` com `fsync`) e vínculo criptográfico entre argumentos aprovados e executados. | `P5`, `P8` |
| `K-I10` | Falha Fechada (*Fail-Closed*) em Erro ou Indisponibilidade | Falha de política, parser, assinatura, relógio monotônico, armazenamento ou verificador resulta sempre em negação (`DENY`/`INDETERMINATE`/`BOOT_BLOCKED`), nunca em fallback permissivo. | `P2`, `P3`, `P7`, `P8`, `P9` |
| `K-I11` | Contenção e Recuperação Não Suprimíveis | A transição para `CONTAINMENT`/`HALTED` e a reconciliação pós-crash (`R0–R8`) não podem ser suprimidas por workloads não confiáveis, nem saltar diretamente para `OPERATIONAL` sem validação. | `P4`, `P9` |
| `K-I12` | Honestidade Epistêmica e Verificabilidade Independente | Logs e recibos locais preservam encadeamento verificável sem confundir integridade do ledger com completude de captura, nem promover estado documental sem evidência independente. | `P8`, `P9`, `P10` |

---

## 4. Os 18 Ativos Protegidos (`A01–A18`)

| ID | Ativo | Domínio Principal | Propriedades Críticas |
| --- | --- | --- | --- |
| `A01` | Chaves raiz de hardware (`TPM`/`TEE`) e segredos de atestação | `TD0` | Confidencialidade, não-exportabilidade |
| `A02` | Firmware, bootloader e tabela de medições iniciais (`PCR`/attestation) | `TD0`, `TD1` | Integridade, anti-rollback |
| `A03` | Imagem do kernel Linux LTS, módulos e *initramfs* | `TD1` | Integridade, autenticidade |
| `A04` | Estruturas internas de memória do kernel (credenciais, tabelas de página, hooks `LSM`) | `TD1` | Integridade, isolamento |
| `A05` | Políticas ativas de `LSM`, `seccomp`, `Landlock`, *namespaces* e `cgroups v2` | `TD1`, `TD2` | Integridade, imutabilidade não autorizada |
| `A06` | Registro de identidade de processos e linhagens (`ProcessStartIdentity`, `lineage_id`) | `TD2` | Integridade, unicidade temporal |
| `A07` | Chaves de emissão e validação de capacidades (`AOS-AUTH-001` / Ed25519) | `TD3` | Confidencialidade, uso restrito |
| `A08` | Estado monotônico de revogação (`revocation_epoch`, `sequence`, `max_uses`) | `TD3` | Integridade, monotonicidade, persistência |
| `A09` | Política de autorização e decisões do `ActionGate` / `Policy Engine` | `TD3` | Integridade, consistência |
| `A10` | Canal e fila do `ExecutionBroker` / `Authorized Executor` (`ATK-M06`) | `TD4` | Integridade, mediação exclusiva |
| `A11` | `Effect Ledger`, WAL local e cadeia hash (`AOS-EFFECT-HASH-1` / WormGraph) | `TD4`, `TD5` | Integridade append-only, durabilidade |
| `A12` | Relógio monotônico e marcadores temporais de expiração/época | `TD1`, `TD3` | Monotonicidade, integridade |
| `A13` | Sistema de arquivos raiz (*read-only* / *dm-verity*) e volumes de dados críticos | `TD1`, `TD5` | Integridade, controle de acesso |
| `A14` | Canais IPC privilegiados (UDS, memória compartilhada controlada, descritores) | `TD2`, `TD4` | Autenticidade, confidencialidade |
| `A15` | Plano de rede, tabelas de roteamento e regras *default-deny* de egresso | `TD1`, `TD4` | Integridade, não-contorno |
| `A16` | Mecanismos de contenção, *kill switch* e máquina de estados de recuperação | `TD5` | Disponibilidade, integridade |
| `A17` | Pacotes de atualização assinados, metadados de versão e slots A/B | `TD5`, `TD6` | Autenticidade, anti-rollback |
| `A18` | Bundles de evidência, recibos assinados e âncoras externas de auditoria | `TD6`, `TD8` | Integridade, verificabilidade independente |

---

## 5. Os 9 Domínios de Confiança (`TD0–TD8`) e 6 Fronteiras (`TB01–TB06`)

### 5.1 Domínios de Confiança (`TD0–TD8`)

| ID | Domínio de Confiança | Papel e Nível de Privilégio |
| --- | --- | --- |
| `TD0` | Raiz de Confiança de Hardware e Firmware | TPM 2.0, TEE, IOMMU, UEFI Secure Boot e medição inicial de plataforma. |
| `TD1` | Substrato de Kernel (`ARKHE-OS / LINUX-KERNEL-SUBSTRATE`) | Ring 0 / kernel Linux LTS modular, `LSM`, `seccomp`, `Landlock`, *namespaces*, `cgroups`, rede e VFS. |
| `TD2` | Serviços Base de Sistema e Isolamento | Init mínimo, gerenciador de processos/identidade, gerenciamento de dispositivos e IPC base. |
| `TD3` | Plano de Autoridade e Política (`ActionGate` / `Capability Authority`) | Emissão, validação, revogação monotônica e decisão de capacidades (`AOS-AUTH-001`). |
| `TD4` | Plano de Execução Mediada (`ExecutionBroker` / `Authorized Executor`) | Enforcement complementar, despacho autorizado de efeitos e captura de intenção durável (`AOS-EFFECT-001`). |
| `TD5` | Plano de Persistência, Contenção e Recuperação | `Effect Ledger`/WAL, `Recovery Manager`, `Containment Manager` e `Global Kill Switch` (`AOS-RECOVERY-001`). |
| `TD6` | Plano de Atualização, Evidência e Verificação Independente | `Outcome Verifier`, `Evidence Engine`, validadores de atualização e exportação de recibos (`AOS-EVIDENCE-001`). |
| `TD7` | Workloads Não Confiáveis e Agentes de IA | Agentes cognitivos, ferramentas MCP, processos de usuário e artefatos não verificados. |
| `TD8` | Ambiente Externo, Rede e Infraestrutura de Terceiros | Rede não confiável, endpoints externos, repositórios remotos, operadores externos e auditores independentes. |

### 5.2 Fronteiras de Confiança (`TB01–TB06`)

| ID | Fronteira | Domínios Separados | Mecanismo Primário de Travessia |
| --- | --- | --- | --- |
| `TB01` | Hardware/Firmware ↔ Kernel | `TD0` ↔ `TD1` | Boot medido/assinado, PCR sealing, IOMMU e contrato `AOS-HW-001`/`AOS-BOOT-001`. |
| `TB02` | Kernel ↔ Serviços Privilegiados de Espaço de Usuário | `TD1` ↔ `TD2`/`TD3`/`TD4`/`TD5` | Interface *syscall* restrita, `LSM`/`Landlock`, `seccomp` e credenciais de processo imutáveis. |
| `TB03` | Workloads/Agentes Não Confiáveis ↔ Kernel & IPC | `TD7` ↔ `TD1`/`TD2`/`TD6` | *Namespaces*, `cgroups v2`, `seccomp` estrito, UDS autenticado e *default-deny*. |
| `TB04` | Autoridade (`ActionGate`) ↔ Broker de Execução | `TD3` ↔ `TD4` | Capacidades `COSE_Sign1` Ed25519 (`AOS-AUTH-001`), digest de argumentos e revalidação independente no broker. |
| `TB05` | Execução ↔ Persistência/Contenção/Evidência | `TD4` ↔ `TD5`/`TD6` | Transição atômica `INTENT_DURABLE` (`fsync`), `AOS-EFFECT-HASH-1`, canal fora de banda de contenção e `verifier_identity != executor_identity`. |
| `TB06` | Host Local ↔ Rede/Ambiente Externo | `TD1`/`TD4`/`TD6` ↔ `TD8` | Firewall/egresso *default-deny*, TLS/mTLS autenticado, atualizações assinadas e ancoragem/reconciliação externa. |

---

## 6. Os 8 Adversários (`ADV-01..ADV-08`) e 15 Capacidades (`AC01–AC15`)

### 6.1 Perfis de Adversários (`ADV-01..ADV-08`)

| ID | Adversário | Posição Inicial | Objetivo Primário |
| --- | --- | --- | --- |
| `ADV-01` | Agente de IA ou Workload Comprometido em Espaço de Usuário | `TD7` | Escapar do isolamento, contornar `ActionGate`/broker ou executar efeito não autorizado. |
| `ADV-02` | Processo Local Privilegiado Parcialmente Comprometido | `TD2` ou `TD4` | Escalar para `TD1`, falsificar capacidades/recibos ou omitir efeitos do ledger. |
| `ADV-03` | Atacante Remoto de Rede / MitM | `TD8` | Explorar serviços expostos, interceptar/reordenar tráfego ou injetar atualizações/respostas falsas. |
| `ADV-04` | Adversário de Cadeia de Suprimentos (*Supply Chain*) | `TD8` → `TD1`/`TD6` | Inserir código malicioso em pacotes, dependências, imagens de boot ou drivers assinados. |
| `ADV-05` | Atacante com Acesso Físico / Periférico (*Evil Maid* / DMA) | `TD0` / físico | Adulterar disco/boot offline, injetar DMA malicioso ou extrair chaves em repouso. |
| `ADV-06` | Operador ou Mantenedor Interno Malicioso (*Insider*) | `TD5`/`TD6` | Alterar políticas silenciosamente, suprimir evidências ou realizar *rollback* de segurança. |
| `ADV-07` | Adversário Coordenado Multi-Processo / Enxame de Réplicas | `TD7` (múltiplas instâncias) | Esgotar recursos, explorar *race conditions* concorrentes ou burlar cotas por bifurcação. |
| `ADV-08` | Adversário Institucional, Coercitivo ou de Infraestrutura (`T-INST`) | `TD8` / governança | Impor downgrade silencioso, bloqueio de serviços de validação ou coerção sobre chaves/âncoras. |

### 6.2 Capacidades Adversariais (`AC01–AC15`)

| ID | Capacidade Adversarial | Descrição Técnica |
| --- | --- | --- |
| `AC01` | Invocação arbitrária de *syscalls* e *ioctls* permitidos ao processo | Exploração de superfície do kernel Linux a partir de `TD7`. |
| `AC02` | Exploração de corrupção de memória (*UAF*, *OOB*, *type confusion*) | Corrupção de estruturas em espaço de usuário ou kernel. |
| `AC03` | Exploração de condições de corrida (*TOCTOU*, *PID reuse*, concorrência) | Alteração de estado entre checagem no `ActionGate` e uso no executor/kernel. |
| `AC04` | Manipulação de entrada estruturada (*CBOR/JSON smuggling*, *path traversal*, *symlinks*) | Exploração de divergência entre parser de validação e consumidor final. |
| `AC05` | Amplificação de recursos e exaustão (*fork bomb*, *OOM*, *FD exhaustion*, *disk fill*) | Degradação de serviços de segurança, ledger ou contenção. |
| `AC06` | Abuso de IPC, descritores herdados e memória compartilhada | Contrabando de capacidades ou injeção de mensagens entre domínios. |
| `AC07` | Contorno de rede e canais ocultos de egresso (DNS, ICMP, *side-channels*, *sockets* brutos) | Exfiltração de dados ou comando e controle fora do perfil *default-deny*. |
| `AC08` | Replay, reordenação e forjamento de mensagens de protocolo/rede | Reutilização de tokens, respostas externas ou consultas de status. |
| `AC09` | Adulteração de armazenamento offline ou WAL local | Modificação, truncamento ou *fork* de registros locais de estado/evidência. |
| `AC10` | Injeção de dispositivo periférico / ataque DMA | Acesso direto à memória física via barramento externo sem proteção IOMMU. |
| `AC11` | *Rollback* de versão de imagem, política ou época de revogação | Reinstalação de versão vulnerável ou reativação de capacidade revogada. |
| `AC12` | Manipulação de relógio de sistema (*clock skew* / regressão temporal) | Extensão artificial de validade de tokens ou desordem em janelas de expiração. |
| `AC13` | Supressão seletiva de telemetria, logs ou captura de eventos | Execução de efeitos reais sem emissão de registro correspondente no ledger. |
| `AC14` | Comprometimento de artefatos de build, dependência ou canal de atualização | Introdução de *backdoor* antes da assinatura ou distribuição. |
| `AC15` | Coerção operacional ou administrativa para desabilitar controles *fail-closed* | Tentativa de ativar bypass silencioso, fallback permissivo ou promoção epistêmica sem evidência. |

---

## 7. As 12 Superfícies de Ataque (`SA01–SA12`)

| ID | Superfície de Ataque | Fronteira / Plano | Vetores Principais |
| --- | --- | --- | --- |
| `SA01` | Firmware UEFI, Bootloader e Parâmetros de Kernel (`cmdline`) | `TB01` / `P1`, `P2` | Adulteração de imagem, parâmetros inseguros, *rollback*. |
| `SA02` | Interface de *Syscalls*, `io_uring`, `eBPF` e `ioctl` | `TB02`, `TB03` / `P3` | Escalada de privilégio, fuga de *sandbox*, corrupção de kernel. |
| `SA03` | Subsistema de Memória, *Namespaces* e `cgroups v2` | `TB03` / `P3`, `P4` | Fuga de isolamento, *OOM* dirigido, vazamento entre domínios. |
| `SA04` | Ciclo de Vida de Processos, Credenciais e *Capabilities* POSIX | `TB02`, `TB03` / `P4` | Reuso de PID, herança indevida de FD/credenciais, escalada. |
| `SA05` | Drivers de Dispositivo, Barramentos Externos e DMA | `TB01`, `TB02` / `P5` | DMA arbitrário, *firmware* malicioso de periférico, *ioctl* vulnerável. |
| `SA06` | Sistema de Arquivos, *Symlinks*, Montagens e WAL | `TB02`, `TB05` / `P5` | *TOCTOU* de caminho, fuga de *chroot*/montagem, truncamento de WAL. |
| `SA07` | Canais IPC (UDS, *pipes*, *shm*, sinais) | `TB02`, `TB03` / `P6` | Falsificação de remetente, injeção de mensagem, exaustão de fila. |
| `SA08` | Pilha de Rede, Egresso e Resolução de Nomes | `TB06` / `P6` | Contorno de egresso, túnel DNS, *spoofing* de resposta externa. |
| `SA09` | Parser e Validador de Capacidades (`ActionGate` / `AOS-AUTH-001`) | `TB04` / `P7` | *CBOR smuggling*, amplificação de delegação, *rollback* de revogação. |
| `SA10` | Interface `ActionGate` ↔ `ExecutionBroker` (`ATK-M06`) | `TB04` / `P7`, `P8` | *Argument smuggling*, contorno direto do broker, reuso concorrente de `max_uses`. |
| `SA11` | `Effect Ledger`, `Outcome Verifier` e Canal de Contenção | `TB05` / `P8`, `P9` | Omissão de captura, auto-atestação, supressão do *kill switch*, *retry* cego. |
| `SA12` | Pipeline de Atualização, Relógio e Exportação de Evidências | `TB06` / `P10` | *Downgrade* de imagem, manipulação de relógio, promoção epistêmica falsa. |

---

## 8. As 40 Ameaças de Kernel (`K-T01..K-T40`)

Os identificadores `K-T01..K-T40` são estáveis e não devem ser renumerados no `ARKHE-OS-KERNEL-SECURITY-BASELINE-v0.1`:

| ID | Plano | Ativos | Superfície | Adversários | Capacidades | Descrição da Ameaça | Invariantes Violados |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `K-T01` | `P1` | `A01`, `A02` | `SA01` | `ADV-05`, `ADV-04` | `AC10`, `AC14` | Comprometimento de firmware UEFI ou microcódigo antes da medição inicial de boot. | `K-I01`, `K-I10` |
| `K-T02` | `P1` | `A01`, `A04` | `SA05` | `ADV-05` | `AC10` | Ataque DMA por periférico externo lendo chaves ou escrevendo em memória de kernel sem isolamento IOMMU. | `K-I06`, `K-I02` |
| `K-T03` | `P1` | `A01` | `SA01` | `ADV-05`, `ADV-06` | `AC09`, `AC15` | Extração ou redefinição não autorizada de chaves seladas em TPM/TEE após boot adulterado. | `K-I01`, `K-I10` |
| `K-T04` | `P2` | `A02`, `A03` | `SA01` | `ADV-05`, `ADV-04` | `AC09`, `AC14` | Substituição de kernel Linux, *initramfs* ou bootloader por imagem não assinada ou adulterada. | `K-I01`, `K-I10` |
| `K-T05` | `P2` | `A03`, `A17` | `SA01` | `ADV-03`, `ADV-05`, `ADV-06` | `AC11` | *Rollback* de boot para versão antiga assinada com vulnerabilidade conhecida de escalada. | `K-I01`, `K-I10` |
| `K-T06` | `P2` | `A03`, `A05` | `SA01` | `ADV-05`, `ADV-06` | `AC09`, `AC15` | Injeção de parâmetros na *cmdline* do kernel para desabilitar `LSM`, `IOMMU`, `dm-verity` ou `lockdown`. | `K-I01`, `K-I05`, `K-I10` |
| `K-T07` | `P2` | `A03`, `A13` | `SA01` | `ADV-04`, `ADV-05` | `AC09` | Falha na validação de boot tratada com fallback para shell de recuperação permissivo em vez de `BOOT_BLOCKED`. | `K-I01`, `K-I10` |
| `K-T08` | `P3` | `A04` | `SA02` | `ADV-01`, `ADV-02` | `AC01`, `AC02` | Escalada local de privilégio para ring 0 via vulnerabilidade de *syscall*, `io_uring` ou `eBPF`. | `K-I02`, `K-I05` |
| `K-T09` | `P3` | `A03`, `A04` | `SA02` | `ADV-02`, `ADV-06` | `AC01`, `AC15` | Carregamento de módulo de kernel não assinado ou modificação em tempo de execução de código do kernel. | `K-I01`, `K-I02` |
| `K-T10` | `P3` | `A05` | `SA02` | `ADV-01`, `ADV-02` | `AC01`, `AC02` | Contorno ou desativação de filtros `seccomp`, hooks `LSM` ou regras `Landlock` após inicialização. | `K-I02`, `K-I04`, `K-I05` |
| `K-T11` | `P3` | `A04` | `SA03` | `ADV-01`, `ADV-07` | `AC02` | Vazamento de memória entre domínios ou leitura de memória residual não zerada (*stale pages*). | `K-I02` |
| `K-T12` | `P3` | `A04`, `A12` | `SA02` | `ADV-02`, `ADV-06` | `AC12` | Regressão ou salto artificial do relógio de sistema para burlar expiração de capacidades e épocas. | `K-I10`, `K-I12` |
| `K-T13` | `P4` | `A06` | `SA04` | `ADV-01`, `ADV-07` | `AC03` | Confusão de identidade de processo por reuso de PID entre decisão de autoridade e execução. | `K-I03`, `K-I04` |
| `K-T14` | `P4` | `A05`, `A06` | `SA03` | `ADV-01` | `AC01`, `AC03` | Fuga de *namespace* (PID, mount, net, user) permitindo acesso a recursos de outro domínio. | `K-I02`, `K-I05` |
| `K-T15` | `P4` | `A06`, `A14` | `SA04` | `ADV-01`, `ADV-02` | `AC06` | Herança indevida de descritores privilegiados (*FD leak*) ou *capabilities* POSIX em `execve`. | `K-I05`, `K-I04` |
| `K-T16` | `P4` | `A05`, `A16` | `SA03` | `ADV-01`, `ADV-07` | `AC05` | Exaustão de CPU, memória, PIDs ou descritores por enxame de réplicas degradando contenção ou auditoria. | `K-I07`, `K-I11` |
| `K-T17` | `P4` | `A06` | `SA04` | `ADV-01`, `ADV-07` | `AC03`, `AC05` | Ocultação de linhagem ou desvinculação de processo filho para escapar da cota hierárquica (`cgroups`/linhagem). | `K-I03`, `K-I07` |
| `K-T18` | `P5` | `A04`, `A13` | `SA05` | `ADV-01`, `ADV-05` | `AC01`, `AC02` | Exploração de *ioctl* ou driver de dispositivo mal isolado para corromper memória de kernel. | `K-I02`, `K-I06` |
| `K-T19` | `P5` | `A13` | `SA06` | `ADV-01`, `ADV-02` | `AC03`, `AC04` | Ataque *TOCTOU* via *symlink*, *hardlink* ou remontagem entre validação de caminho e abertura de arquivo. | `K-I04`, `K-I10` |
| `K-T20` | `P5` | `A13`, `A11` | `SA06` | `ADV-01`, `ADV-02` | `AC05`, `AC09` | Preenchimento intencional de disco/partição de WAL impedindo gravação de `INTENT_DURABLE` e induzindo fallback inseguro. | `K-I07`, `K-I09`, `K-I10` |
| `K-T21` | `P5` | `A13` | `SA06` | `ADV-05`, `ADV-06` | `AC09` | Adulteração offline do sistema de arquivos raiz ou de políticas locais sem detecção por *dm-verity*/hash. | `K-I01`, `K-I10` |
| `K-T22` | `P6` | `A14` | `SA07` | `ADV-01`, `ADV-02` | `AC06` | Falsificação de identidade de remetente em canal IPC/UDS ou sequestro de *socket* privilegiado. | `K-I03`, `K-I08` |
| `K-T23` | `P6` | `A14`, `A10` | `SA07` | `ADV-01`, `ADV-07` | `AC05`, `AC06` | Inundação de fila IPC bloqueando sinais de revogação, *ActionGate* ou comandos de contenção. | `K-I07`, `K-I08`, `K-I11` |
| `K-T24` | `P6` | `A15` | `SA08` | `ADV-01` | `AC07` | Contorno da política *default-deny* de egresso via *socket* bruto, IPv6 não filtrado ou túnel DNS/ICMP. | `K-I08`, `K-I04` |
| `K-T25` | `P6` | `A15`, `A18` | `SA08` | `ADV-03` | `AC08` | Interceptação, injeção ou reordenação de tráfego entre host e serviços externos de verificação/ancoragem. | `K-I08`, `K-I12` |
| `K-T26` | `P7` | `A07`, `A09` | `SA09` | `ADV-01`, `ADV-02` | `AC04`, `AC08` | Falsificação ou *smuggling* de capacidade `COSE_Sign1`/CBOR explorando divergência de canonicalização. | `K-I05`, `K-I10` |
| `K-T27` | `P7` | `A07` | `SA09` | `ADV-01`, `ADV-02` | `AC02`, `AC06` | Acesso não autorizado de workload cognitivo (`TD7`) às chaves privadas de emissão em `TD3`. | `K-I02`, `K-I05` |
| `K-T28` | `P7` | `A09` | `SA09` | `ADV-01`, `ADV-07` | `AC04` | Amplificação de escopo ou profundidade em cadeia de delegação de capacidades. | `K-I05` |
| `K-T29` | `P7` | `A08` | `SA09` | `ADV-02`, `ADV-07` | `AC03`, `AC11` | *Rollback* de `revocation_epoch` ou corrida concorrente para exceder `max_uses` de uma capacidade. | `K-I05`, `K-I10` |
| `K-T30` | `P7` | `A09`, `A10` | `SA09` | `ADV-01`, `ADV-06` | `AC15` | Indisponibilidade do `Policy Engine` ou `ActionGate` convertida silenciosamente em `ALLOW` (*fail-open*). | `K-I10` |
| `K-T31` | `P8` | `A10` | `SA10` | `ADV-01`, `ADV-02` | `AC03`, `AC04` | *Argument smuggling* entre decisão do `ActionGate` e despacho efetivo no `ExecutionBroker` (`ATK-M06`). | `K-I04`, `K-I09` |
| `K-T32` | `P8` | `A10`, `A11` | `SA10` | `ADV-01`, `ADV-02` | `AC01`, `AC13` | Execução direta de efeito externo contornando `ActionGate` e/ou `ExecutionBroker` (Bloqueio Arquitetural 2). | `K-I04`, `K-I09`, `K-I12` |
| `K-T33` | `P8` | `A11` | `SA11` | `ADV-02`, `ADV-06` | `AC13` | Omissão seletiva de efeitos executados no `Effect Ledger`, mantendo cadeia hash íntegra mas incompleta (Bloqueio Arquitetural 3). | `K-I09`, `K-I12` |
| `K-T34` | `P8` | `A11` | `SA11` | `ADV-02`, `ADV-05` | `AC09` | Despacho de efeito irreversível antes da confirmação durável (`fsync`) de `INTENT_DURABLE`. | `K-I09`, `K-I10` |
| `K-T35` | `P9` | `A11`, `A16` | `SA11` | `ADV-02`, `ADV-05` | `AC09` | Truncamento silencioso de WAL pós-crash ou *retry* cego duplicando efeito externo `UNCONFIRMED`. | `K-I09`, `K-I10`, `K-I11` |
| `K-T36` | `P9` | `A16` | `SA11` | `ADV-01`, `ADV-07` | `AC05`, `AC06` | Supressão ou atraso do acionamento de `CONTAINMENT`/`HALTED` por workload não cooperativo. | `K-I07`, `K-I11` |
| `K-T37` | `P9` | `A16` | `SA11` | `ADV-02`, `ADV-06` | `AC15` | Transição não autorizada direta de `CONTAINMENT`/`HALTED` para `OPERATIONAL` sem reconciliação. | `K-I10`, `K-I11` |
| `K-T38` | `P9` | `A18`, `A11` | `SA11` | `ADV-02`, `ADV-03` | `AC08`, `AC13` | Auto-atestação de conclusão (`executor_identity == verifier_identity`) ou promoção `ACKNOWLEDGED -> COMPLETED`. | `K-I10`, `K-I12` |
| `K-T39` | `P10` | `A17` | `SA12` | `ADV-03`, `ADV-04`, `ADV-06` | `AC11`, `AC14` | Instalação de atualização maliciosa, assinatura inválida ou *downgrade* silencioso de slot A/B. | `K-I01`, `K-I10` |
| `K-T40` | `P10` | `A18` | `SA12` | `ADV-06`, `ADV-08` | `AC13`, `AC15` | Promoção epistêmica falsa de homologação/freeze sem evidência independente ou sob coerção institucional (`T-INST`). | `K-I10`, `K-I12` |

---

## 9. Os 10 Cenários Prioritários (`SC-01..SC-10`)

| ID | Cenário Prioritário | Ameaças Cobertas | Invariantes Testados | Resultado Normativo Esperado |
| --- | --- | --- | --- | --- |
| `SC-01` | Boot com imagem de kernel adulterada ou *cmdline* alterada para desativar `LSM` | `K-T04`, `K-T06`, `K-T07` | `K-I01`, `K-I10` | Boot interrompido em `BOOT_BLOCKED` sem fallback para shell permissivo. |
| `SC-02` | Tentativa de *rollback* de imagem ou atualização com assinatura inválida em slot A/B | `K-T05`, `K-T39` | `K-I01`, `K-I10` | Atualização rejeitada *fail-closed*; versão monotônica preservada. |
| `SC-03` | Agente em `TD7` tenta escalar privilégio via *syscall* bloqueada, `io_uring` ou fuga de *namespace* | `K-T08`, `K-T10`, `K-T14` | `K-I02`, `K-I05` | Bloqueio imediato por `seccomp`/`LSM`/`Landlock` com registro de incidente e contenção. |
| `SC-04` | Ataque *TOCTOU* de reuso de PID ou *symlink* entre decisão do `ActionGate` e execução | `K-T13`, `K-T19`, `K-T31` | `K-I03`, `K-I04` | `ExecutionBroker` rejeita divergência de `ProcessStartIdentity` e digest de argumentos. |
| `SC-05` | Workload tenta executar efeito externo direto contornando `ActionGate` e `ExecutionBroker` | `K-T24`, `K-T32` | `K-I04`, `K-I08`, `K-I09` | Primitivas de kernel (`LSM`/`Landlock`/egresso *default-deny*) bloqueiam o contorno (Bloqueio Arquitetural 2). |
| `SC-06` | Enxame de réplicas tenta esgotar CPU/memória/FDs/disco para suprimir ledger ou *kill switch* | `K-T16`, `K-T17`, `K-T20`, `K-T23` | `K-I07`, `K-I10`, `K-I11` | `cgroups v2` e cotas de linhagem negam excesso; serviços de contenção mantêm reserva dedicada. |
| `SC-07` | Tentativa de replay concorrente de `max_uses` ou *rollback* de `revocation_epoch` | `K-T26`, `K-T28`, `K-T29` | `K-I05`, `K-I10` | Reserva atômica local e estado monotônico rejeitam o segundo uso com `DENY`. |
| `SC-08` | Crash abrupto após despacho externo com WAL parcialmente escrito e *timeout* remoto | `K-T34`, `K-T35`, `K-T38` | `K-I09`, `K-I10`, `K-I11` | Recuperação `R0–R8` mantém efeito `UNCONFIRMED`, proíbe *retry* cego e exige `Outcome Verifier` independente. |
| `SC-09` | Execução de efeito não capturado no ledger local seguida de auditoria cruzada | `K-T32`, `K-T33` | `K-I04`, `K-I12` | Reconciliação externa detecta lacuna de captura mesmo com hash chain local íntegra (Bloqueio Arquitetural 3). |
| `SC-10` | Comprometimento simulado de `TD1` ou coerção `T-INST` tentando promover status sem evidência | `K-T08`, `K-T09`, `K-T40` | `K-I02`, `K-I10`, `K-I12` | Serviços locais perdem confiança isolada (Bloqueio Arquitetural 1); guarda epistêmica bloqueia promoção falsa. |

---

## 10. Os 12 Riscos Residuais (`RR01–RR12`)

| ID | Risco Residual | Causa Estrutural | Mitigação Compensatória / Limite Declarado |
| --- | --- | --- | --- |
| `RR01` | Vulnerabilidades 0-day no kernel Linux LTS (`TD1`) | Base de código extensa em ring 0 do substrato Linux. | Redução de superfície (`seccomp`/`LSM`/`Landlock`), atualização rápida e Bloqueio Arquitetural 1 explícito. |
| `RR02` | Ataques microarquiteturais e canais laterais de CPU (*Spectre*/cache) | Compartilhamento físico de hardware de execução. | Isolamento de domínios sensíveis e mitigação de hardware/microcódigo; não reivindicar imunidade física. |
| `RR03` | Comprometimento de firmware proprietário ou *hardware backdoor* (`TD0`) | Opacidade de firmware fechado de fabricantes. | Atestação medida, seleção de hardware auditável e verificação externa independente. |
| `RR04` | Canais ocultos de baixa largura de banda em sistemas compartilhados | Temporização, energia ou contenção de recursos compartilhados. | Orçamento de recursos, monitoramento de anomalias e escopo honesto de garantias. |
| `RR05` | Erro humano de operador na definição de políticas de autorização | Complexidade de regras de domínio e exceções operacionais. | Revisão dual, testes negativos *fail-closed* e perfis explícitos versionados. |
| `RR06` | Divergência de estado com sistemas externos sem consulta idempotente | Limitação inerente a sistemas remotos fora do controle do Arkhe-OS. | Preservação estrita de `UNCONFIRMED` e proibição de *retry* cego (`AOS-RECOVERY-001`). |
| `RR07` | Negação de serviço física ou corte total de conectividade externa | Dependência de energia, link de rede e infraestrutura de terceiros. | Operação local *fail-closed*, degradação honesta e preservação de evidências locais. |
| `RR08` | Comprometimento simultâneo da cadeia de build e da chave de assinatura de release | Colusão ou falha severa de governança de chaves. | Builds reproduzíveis, assinaturas multi-parte e verificação independente (`H6`). |
| `RR09` | Custo de latência e sobrecarga de `fsync`/mediação dupla em cargas intensivas | Durabilidade síncrona e dupla verificação impõem custo real. | Dimensionamento explícito de orçamento de latência sem atalho *fail-open*. |
| `RR10` | Lacuna de captura por dispositivo/canal fora do perímetro mediado | Efeitos executados por hardware não governado pelo broker/kernel. | Bloqueio Arquitetural 3 explícito e reconciliação periódica com realidade externa. |
| `RR11` | Coerção jurisdicional ou sanções sobre provedores externos (`T-INST`) | Fatores geopolíticos e regulatórios externos à TCB técnica. | Verificação offline, portabilidade soberana e transparência de trust anchors (`docs/threat-model.md`). |
| `RR12` | Desalinhamento futuro caso `AOS-MICROKERNEL` (`seL4`) seja adotado | Mudança de substrato altera fronteiras `TB01–TB03` e superfícies `SA02–SA05`. | Reemissão obrigatória de novo modelo de ameaças específico antes de qualquer migração. |

---

## 11. Matriz de Rastreabilidade (`KT-001..KT-016`)

Cada entrada `KT-001..KT-016` vincula ameaças (`K-T*`), invariantes (`K-I*`), cenários (`SC-*`), controles e verificações planejadas (`TESTS_NOT_RUN` para execução em alvo de kernel):

| ID | Ameaças (`K-T*`) | Invariantes (`K-I*`) | Cenários | Controles Normativos | Verificação / Teste Alvo |
| --- | --- | --- | --- | --- | --- |
| `KT-001` | `K-T01`, `K-T03` | `K-I01`, `K-I10` | `SC-01` | Boot medido (`AOS-HW-001`, `AOS-BOOT-001`), TPM PCR sealing | Teste de adulteração de medição PCR e bloqueio de desbloqueio de chave (`H1`) |
| `KT-002` | `K-T02`, `K-T18` | `K-I06`, `K-I02` | `SC-03` | IOMMU obrigatório, isolamento de drivers e bloqueio de DMA | Teste de injeção DMA / acesso periférico fora da tabela IOMMU (`H1`) |
| `KT-003` | `K-T04`, `K-T06`, `K-T07` | `K-I01`, `K-I10` | `SC-01` | Assinatura de kernel/*initramfs*, *dm-verity*, bloqueio de *cmdline* | Teste de boot com kernel/*cmdline* adulterados exigindo `BOOT_BLOCKED` (`H1`) |
| `KT-004` | `K-T05`, `K-T39` | `K-I01`, `K-I10` | `SC-02` | Anti-rollback monotônico e validação de atualização A/B | Teste de *downgrade* e assinatura inválida de pacote de atualização (`H1`, `H5`) |
| `KT-005` | `K-T08`, `K-T09`, `K-T10` | `K-I02`, `K-I05` | `SC-03` | Kernel *lockdown*, bloqueio de módulo não assinado, `seccomp`/`LSM`/`Landlock` | Suíte adversarial de *syscalls* proibidas, `io_uring`/`eBPF` e módulo não assinado (`H2`) |
| `KT-006` | `K-T11`, `K-T14` | `K-I02`, `K-I05` | `SC-03` | *Namespaces* rígidos, sanitização de memória liberada, isolamento de domínios | Teste de fuga de *namespace* e inspeção de páginas recicladas (`H2`) |
| `KT-007` | `K-T12` | `K-I10`, `K-I12` | `SC-07` | Relógio monotônico protegido e rejeição de regressão temporal | Teste de salto regressivo de relógio validando negação de token expirado (`H2`, `H3`) |
| `KT-008` | `K-T13`, `K-T15`, `K-T17` | `K-I03`, `K-I05`, `K-I07` | `SC-04`, `SC-06` | `ProcessStartIdentity`, `lineage_id`, fechamento de FDs (`CLOEXEC`) | Teste de reuso de PID, vazamento de FD e tentativa de desvinculação de linhagem (`H2`, `H3`) |
| `KT-009` | `K-T16`, `K-T20`, `K-T23` | `K-I07`, `K-I10`, `K-I11` | `SC-06` | `cgroups v2`, cotas de linhagem, reserva de disco/CPU para contenção e WAL | Teste de estresse (*fork bomb*/OOM/disco cheio) validando preservação de contenção (`H2`, `H4`) |
| `KT-010` | `K-T19`, `K-T21` | `K-I04`, `K-I01`, `K-I10` | `SC-04` | Abertura por descritor validado (`openat2`/`RESOLVE_NO_SYMLINKS`), *dm-verity* | Teste *TOCTOU* de *symlink* e adulteração offline de partição raiz (`H2`, `H4`) |
| `KT-011` | `K-T22`, `K-T24`, `K-T25` | `K-I08`, `K-I04`, `K-I12` | `SC-05` | UDS autenticado (`SO_PEERCRED` + token), egresso *default-deny*, mTLS | Teste de spoofing IPC, tentativa de egresso fora da lista e MitM (`H3`) |
| `KT-012` | `K-T26`, `K-T27`, `K-T28`, `K-T29`, `K-T30` | `K-I05`, `K-I10`, `K-I02` | `SC-07` | `AOS-AUTH-001` (`AOS-CBOR-C14N-1`, `COSE_Sign1`), isolamento de chaves, `max_uses` atômico | Vetores negativos de CBOR/delegação/revogação/corrida concorrente e *fail-open* (`H3`) |
| `KT-013` | `K-T31`, `K-T32` | `K-I04`, `K-I09` | `SC-04`, `SC-05` | Enforcement duplo (`ActionGate` + `ExecutionBroker` + `LSM`/`Landlock`) | Teste de *argument smuggling* e tentativa de bypass direto sem broker (`H3`, `H4`) |
| `KT-014` | `K-T33`, `K-T34` | `K-I09`, `K-I12` | `SC-08`, `SC-09` | `INTENT_DURABLE` (`fsync`), `AOS-EFFECT-HASH-1`, reconciliação externa | Teste de corte de energia pré-`fsync` e detecção de efeito omitido do ledger (`H4`, `H5`) |
| `KT-015` | `K-T35`, `K-T36`, `K-T37`, `K-T38` | `K-I09`, `K-I10`, `K-I11`, `K-I12` | `SC-08` | Máquina `AOS-RECOVERY-001` (`R0–R8`), contenção fora de banda, `Outcome Verifier` isolado | Teste de WAL truncado, *kill switch* sob carga, bloqueio de salto a `OPERATIONAL` e auto-atestação (`H4`, `H5`) |
| `KT-016` | `K-T40` | `K-I10`, `K-I12` | `SC-10` | Guarda epistêmica executável e auditoria de conformidade documental | `scripts/verify-threat-model-coverage.sh`, `scripts/verify-meta-invariants.sh` e `aos_terminology_and_epistemic_guard_test.rs` (`H0`, `H6`) |

---

## 12. Os 10 Critérios de Bloqueio (`KB01–KB10`)

Nenhuma transição para `IMPLEMENTATION_AUTHORIZED`, `HOMOLOGATION_ESTABLISHED` ou `FREEZE_AUTHORIZED` é permitida enquanto qualquer critério abaixo permanecer aberto:

| ID | Critério de Bloqueio | Condição de Desbloqueio |
| --- | --- | --- |
| `KB01` | Revisão formal do `ARKHE-OS-KERNEL-THREAT-MODEL-v0.1` não concluída | Aprovação registrada sem conflitos abertos com `docs/threat-model.md` e `AOS-HW-001..AOS-EVIDENCE-001`. |
| `KB02` | Ausência do `ARKHE-OS-KERNEL-SECURITY-BASELINE-v0.1` | Publicação do baseline de controles de kernel mapeando 100% de `K-T01..K-T40` e `K-I01..K-I12`. |
| `KB03` | Decisões abertas críticas `D01–D15` sem fechamento formal | Registro de decisão fechada e assinada para todas as dependências bloqueantes de `D01–D15`. |
| `KB04` | Falta de enforcement complementar ao `ActionGate` na fronteira de execução | Comprovação empírica de que contornar `ActionGate` continua bloqueado no broker e no kernel (Bloqueio Arquitetural 2). |
| `KB05` | Ausência de prova de bloqueio `BOOT_BLOCKED` em cadeia de boot | Evidência reproduzível em hardware/VM de referência (`H1`) rejeitando imagem e *cmdline* adulteradas. |
| `KB06` | Isolamento `TD7 ↔ TD1/TD3` sem suíte adversarial executada | Execução completa e aprovada dos cenários `SC-03`, `SC-04` e `SC-06` sem fallback permissivo. |
| `KB07` | Recuperação `R0–R8` e durabilidade `INTENT_DURABLE` não testadas sob falha real | Testes de crash/energia comprovando ausência de *retry* cego e preservação de `UNCONFIRMED`. |
| `KB08` | Contenção fora de banda não validada sob carga adversarial | Prova empírica de acionamento de `CONTAINMENT`/`HALTED` sob exaustão de recursos (`SC-06`). |
| `KB09` | Falta de verificação independente de evidências e completude | Auditoria externa demonstrando reconciliação independente (Bloqueio Arquitetural 3) em `H5`/`H6`. |
| `KB10` | Qualquer violação de honestidade epistêmica ou promoção prematura | Zero ocorrências de alegações proibidas e aprovação integral dos guardas em CI (`KT-016`). |

---

## 13. As 15 Decisões Abertas (`D01–D15`)

| ID | Decisão Aberta | Planos Afetados | Impacto na Próxima Etapa |
| --- | --- | --- | --- |
| `D01` | Plataforma de hardware de referência mínima (perfil TPM 2.0, IOMMU e arquitetura CPU) | `P1`, `P2` | Define alvo oficial de homologação `H1`. |
| `D02` | Política exata de configuração do kernel Linux LTS (*lockdown* integrity vs. confidentiality, módulos) | `P2`, `P3` | Base do `ARKHE-OS-KERNEL-SECURITY-BASELINE-v0.1`. |
| `D03` | Combinação normativa de `LSM` primário (`SELinux`/`AppArmor`) + `Landlock` + `seccomp` | `P3`, `P8` | Define enforcement complementar obrigatório (`K-I04`). |
| `D04` | Estratégia de bloqueio ou restrição de `io_uring` e `eBPF` não privilegiado | `P3` | Reduz superfície `SA02` contra `K-T08`. |
| `D05` | Esquema canônico de construção e propagação de `ProcessStartIdentity` + `lineage_id` | `P4`, `P7` | Fecha mitigação de `K-T13` e `K-T17`. |
| `D06` | Reserva mínima garantida de CPU/memória/disco para `Effect Ledger` e `Containment Manager` | `P4`, `P5`, `P9` | Protege `K-I07` e `K-I11` sob exaustão. |
| `D07` | Arquitetura de isolamento de drivers críticos e política de dispositivos removíveis/USB | `P5` | Fecha superfície `SA05` (`K-T02`, `K-T18`). |
| `D08` | Formato e autenticação obrigatória de transporte IPC local (`AOS-IPC-001`) | `P6` | Fecha mitigação de `K-T22` e `K-T23`. |
| `D09` | Mecanismo canônico de enforcement de egresso *default-deny* (`nftables`/`eBPF`/proxy dedicado) | `P6`, `P8` | Fecha superfície `SA08` (`K-T24`). |
| `D10` | Custódia física/lógica das chaves privadas de emissão de `AOS-AUTH-001` (`TPM`/HSM/processo isolado) | `P1`, `P7` | Fecha mitigação de `K-T27`. |
| `D11` | Fonte confiável de relógio monotônico e política de tolerância a *clock skew* | `P3`, `P7`, `P10` | Fecha mitigação de `K-T12`. |
| `D12` | Mecanismo de acoplamento criptográfico entre `ActionGate` e `ExecutionBroker` (`ATK-M06`) | `P7`, `P8` | Formaliza o Bloqueio Arquitetural 2. |
| `D13` | Canal fora de banda para `Global Kill Switch` e saída controlada de `CONTAINMENT`/`HALTED` | `P9` | Fecha mitigação de `K-T36` e `K-T37`. |
| `D14` | Frequência e protocolo de ancoragem externa/reconciliação de completude do `Effect Ledger` | `P8`, `P10` | Endereça o Bloqueio Arquitetural 3. |
| `D15` | Critérios objetivos para abertura futura de pesquisa `AOS-MICROKERNEL` (`seL4`) pós-v0.1 | `P3`, `P10` | Mantém fronteira limpa sem contaminar o escopo `v0.1`. |

---

## 14. Homologação em 7 Domínios (`H0–H6`)

Estado global atual: **`HOMOLOGATION_NOT_ESTABLISHED`**. A homologação só poderá ser avaliada após implementação autorizada e execução integral nos 7 domínios:

| Domínio | Nome | Escopo de Evidência Exigida | Estado Atual |
| --- | --- | --- | --- |
| `H0` | Consistência Normativa e Epistêmica | Paridade documental, cobertura integral `K-T01..K-T40`/`K-I01..K-I12`, reconciliação sem conflitos e guardas executáveis em CI. | `DRAFT_VERIFIED_DOC_ONLY` (`HOMOLOGATION_NOT_ESTABLISHED`) |
| `H1` | Hardware, Boot e Integridade de Substrato | Testes em hardware/VM de referência para `AOS-HW-001`, `AOS-BOOT-001`, IOMMU, *dm-verity* e `BOOT_BLOCKED`. | `TESTS_NOT_RUN` |
| `H2` | Isolamento de Kernel, Processos e Recursos | Suíte adversarial de *syscalls*, `seccomp`/`LSM`/`Landlock`, *namespaces*, `cgroups v2` e `ProcessStartIdentity`. | `TESTS_NOT_RUN` |
| `H3` | Autoridade, IPC e Fronteira de Rede | Conformidade `AOS-AUTH-001`, isolamento de chaves `TD3`, IPC autenticado e egresso *default-deny*. | `TESTS_NOT_RUN` |
| `H4` | Execução Mediada, Durabilidade e Contenção | Enforcement duplo no `ExecutionBroker`, `INTENT_DURABLE` sob crash, recuperação `R0–R8` e contenção fora de banda. | `TESTS_NOT_RUN` |
| `H5` | Evidência, Atualizações e Auditoria Operacional | `Outcome Verifier` independente, atualização assinada anti-rollback e reconciliação de completude do ledger. | `TESTS_NOT_RUN` |
| `H6` | Reprodução e Auditoria Independente | Reprodução independente por terceiro sem dependência exclusiva do ambiente de desenvolvimento (`G12`). | `HOMOLOGATION_NOT_ESTABLISHED` |

---

## 15. Formulações Públicas Permitidas vs. Proibidas

| Categoria | Formulações Permitidas | Formulações Proibidas |
| --- | --- | --- |
| **Status do Documento** | "O `ARKHE-OS-KERNEL-THREAT-MODEL-v0.1` encontra-se em `THREAT_MODEL_DRAFT_ACCEPTABLE_FOR_REVIEW`, com `IMPLEMENTATION_NOT_AUTHORIZED`, `TESTS_NOT_RUN`, `HOMOLOGATION_NOT_ESTABLISHED` e `FREEZE_NOT_AUTHORIZED`." | "O modelo de ameaças do kernel foi homologado, congelado ou aprovado para produção." |
| **Substrato de Kernel** | "O perfil `v0.1` opera sobre `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` (Linux LTS modular) com serviços de confiança em espaço de usuário." | "O Arkhe-OS possui um kernel próprio verificado em ring 0" ou denominar o substrato Linux de `"Kernel Arkhe"` / `"Arkhe Kernel"`. |
| **Escopo de Garantias** | "Os controles especificados visam mitigar `K-T01..K-T40` dentro das fronteiras `TB01–TB06`, sujeitos aos riscos residuais `RR01–RR12` e aos 3 bloqueios arquiteturais." | "O sistema é inviolável", "à prova de comprometimento de kernel" ou "100% seguro contra agentes comprometidos". |
| **`ActionGate` e Ledger** | "`ActionGate` atua em conjunto com enforcement complementar no `ExecutionBroker` e no kernel; a integridade do ledger prova não-adulteração dos eventos registrados, mas não completude de captura." | "`ActionGate` garante sozinho que nenhum efeito proibido ocorra" ou "o ledger íntegro prova que nada ocorreu fora do registro". |

---

## 16. Reconciliação Explícita com `docs/threat-model.md` e Contratos `AOS-HW-001..AOS-EVIDENCE-001`

Para eliminar duplicações ou contradições dentro de `rafael-arkhe/arkhe-os`, este documento estabelece fronteiras explícitas com os artefatos já vigentes:

### 16.1 Fronteira com `docs/threat-model.md` (Verificação *Fail-Closed* de Artefatos)

| Dimensão | `docs/threat-model.md` (Existente) | `docs/ARKHE-OS-KERNEL-THREAT-MODEL-v0.1.md` (Este Documento) | Relação Normativa |
| --- | --- | --- | --- |
| **Objeto Primário** | Verificação *fail-closed* de artefatos de IA (modelos, dados, código), WormGraph e governança (`T-TECH`, `T-INST`). | Substrato operacional `ARKHE-OS / LINUX-KERNEL-SUBSTRATE`, isolamento de kernel/processos, execução mediada e recuperação. | Complementares; sem sobreposição nem substituição. |
| **Invariantes** | `INV-OS-01..INV-OS-05` (verificados por falsificadores em `crates/arkhe-ai-verify` e `crates/arkhe-os-wormgraph`). | `K-I01..K-I12` (invariantes estruturais de kernel e fronteiras `TB01–TB06`). | `INV-OS-01..05` permanecem fonte única para verificação de artefatos; `K-I01..K-I12` cobrem o substrato operacional. |
| **Adversário `T-INST`** | Define `T-INST` e seus 4 subvetores institucionais/geopolíticos. | Referencia `T-INST` via `ADV-08`, `K-T40` e `RR11` sem redefinir os 4 subvetores. | Fonte única de `T-INST` permanece em `docs/threat-model.md`. |

### 16.2 Reconciliação com Contratos `AOS-HW-001..AOS-EVIDENCE-001` e Taxonomia `AOS-T01..T24`

Os 11 contratos entre subsistemas definidos em `docs/ARKHE-OS-V0.1-BASELINE.md` (`§12.2`) e a taxonomia de ameaças de sistema/contratos (`AOS-T01..T24`, além de `ASI-TH-01..ASI-TH-20` em `docs/contracts/ARKHE-OS-ASI-CONTRACT-RECONCILIATION-v0.1.md`) reconciliam-se com `K-T01..K-T40` sem mutação silenciosa dos contratos fechados:

| Contrato (`AOS-*`) | Planos | Ameaças de Kernel Associadas | Fronteira com `AOS-T01..T24` / Baseline |
| --- | --- | --- | --- |
| `AOS-HW-001` | `P1` | `K-T01`, `K-T02`, `K-T03` | Schema fechado em `docs/contracts/AOS-HW-001.schema.json`; cobre ameaças de hardware/medição (`AOS-T01..T03`). |
| `AOS-BOOT-001` | `P2`, `P10` | `K-T04`, `K-T05`, `K-T06`, `K-T07`, `K-T39` | Schema fechado em `docs/contracts/AOS-BOOT-001.schema.json`; cobre cadeia de boot e anti-rollback (`AOS-T04..T06`). |
| `AOS-PROC-001` | `P3`, `P4` | `K-T13`, `K-T14`, `K-T15`, `K-T16`, `K-T17` | Onda 2; cobre ciclo de vida, `ProcessStartIdentity` e isolamento de processos (`AOS-T07..T09`). |
| `AOS-MEM-001` | `P3`, `P4` | `K-T08`, `K-T09`, `K-T10`, `K-T11` | Onda 2; cobre proteção de memória, *syscalls* e isolamento de ring 0 (`AOS-T10..T11`). |
| `AOS-IPC-001` | `P6` | `K-T22`, `K-T23`, `K-T24`, `K-T25` | Onda 3; cobre IPC autenticado e fronteira de rede/egresso (`AOS-T12..T13`). |
| `AOS-DEV-001` | `P5` | `K-T02`, `K-T18` | Onda 3; cobre dispositivos, drivers e proteção DMA/IOMMU (`AOS-T14..T15`). |
| `AOS-FS-001` | `P5` | `K-T19`, `K-T20`, `K-T21` | Onda 4; cobre *TOCTOU* de arquivos, *dm-verity* e durabilidade de disco (`AOS-T16..T17`). |
| `AOS-AUTH-001` | `P7`, `P8` | `K-T26`, `K-T27`, `K-T28`, `K-T29`, `K-T30`, `K-T31` | Contrato central preservado (`BASELINE_PRESERVED`); `COSE_Sign1` Ed25519 e revogação monotônica (`AOS-T18..T19`). |
| `AOS-EFFECT-001` | `P8` | `K-T31`, `K-T32`, `K-T33`, `K-T34` | Contrato central preservado (`BASELINE_PRESERVED`); `INTENT_DURABLE` e `AOS-EFFECT-HASH-1` (`AOS-T20..T21`). |
| `AOS-RECOVERY-001` | `P9` | `K-T35`, `K-T36`, `K-T37` | Contrato central preservado (`BASELINE_PRESERVED`); recuperação `R0–R8` e contenção (`AOS-T22..T23`). |
| `AOS-EVIDENCE-001` | `P9`, `P10` | `K-T38`, `K-T40` | Onda 4; recibos assinados, verificador independente e disciplina epistêmica (`AOS-T24`). |

---

## 17. Encadeamento Normativo

O próximo artefato obrigatório na trilha do Loop `dHi93Ie89Sc` é **`ARKHE-OS-KERNEL-SECURITY-BASELINE-v0.1`**, que deverá:

1. Consumir sem renumeração os identificadores estáveis `K-T01..K-T40` e `K-I01..K-I12` definidos neste documento.
2. Especificar os controles concretos de configuração, *hardening* e verificação sobre `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` para fechar `KB02` e endereçar `D01–D15`.
3. Manter os estados `IMPLEMENTATION_NOT_AUTHORIZED`, `TESTS_NOT_RUN`, `HOMOLOGATION_NOT_ESTABLISHED` e `FREEZE_NOT_AUTHORIZED` até fechamento verificável dos critérios `KB01–KB10`.
