# Arquitetura da Distribuição Arkhe Linux — `ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1`

> **AVISO EPISTÊMICO E TRAVAS OBRIGATÓRIAS DE NÃO-AUTORIZAÇÃO (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1`
> - **Versão:** `v0.1.0`
> - **Classificação Arquitetural:** `PROPOSED DISTRIBUTION ARCHITECTURE`
> - **Estado Normativo Obrigatório:** `ARCHITECTURE_DRAFT`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Substrato Oficial de Kernel:** `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` (conforme `ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1`)
> - **Manifesto Estruturado de Referência (Fase `F0`):** `docs/contracts/arkhe-linux-baseline-status-v0.1.json`
> - **Loop Vinculado:** `DF6bLBQPcZw`
> - **Próximo Documento Recomendado (após fechar arquitetura e matriz de hardware):** `ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1`
> - **Travas Obrigatórias de Não-Autorização:**
>   - `ARCHITECTURE=SPECIFIED_DRAFT`
>   - `BASE_DISTRIBUTION=PROPOSED`
>   - `KERNEL_BASELINE=NOT_FROZEN`
>   - `BOOT_CHAIN=NOT_IMPLEMENTED`
>   - `ARKHE_GOVERNANCE=NOT_IMPLEMENTED`
>   - `AGI_RUNTIME=NOT_INTEGRATED`
>   - `BUILD_PIPELINE=NOT_IMPLEMENTED`
>   - `REPRODUCIBLE_BUILD=NOT_VERIFIED`
>   - `SBOM=NOT_GENERATED`
>   - `SECURITY_HOMOLOGATION=NOT_ESTABLISHED`
>   - `IMPLEMENTATION=NOT_AUTHORIZED`
>   - `FREEZE=NOT_AUTHORIZED`

---

## 1. Propósito, Classificação e Princípios Constitucionais

Este documento estabelece a especificação arquitetural proposta **`ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1`**, classificada explicitamente como **`PROPOSED DISTRIBUTION ARCHITECTURE`** e em estado **`ARCHITECTURE_DRAFT`**, para a futura distribuição **Arkhe Linux** no ecossistema `rafael-arkhe/arkhe-os`.

Seu escopo é estritamente documental e pré-implementação: consolidar a base tecnológica proposta, as 5 variantes oficiais, os 10 planos arquiteturais (`P1`..`P10`), os 10 subsistemas, o caminho obrigatório de autorização e efeito, os 12 invariantes normativos (`AL-I01`..`AL-I12`), o modelo de ameaças com 14 vetores (`AL-T01`..`AL-T14`), a política de construção reproduzível, as fases `F0–F6`, os 10 bloqueios explícitos (`AL-B01`..`AL-B10`), as 12 travas de não-autorização e a reconciliação da auditoria baseline em `rafael-arkhe/arkhe-os@be35fb4`. Nenhuma linha de código de sistema operacional, arquivo `.config`, imagem ISO, instalador, script de build ou kernel customizado é gerado ou autorizado por este documento.

### 1.1 Princípios Constitucionais Fundamentais

Toda decisão arquitetural, política de segurança, interface de usuário, unidade de serviço e futuro contrato derivado da distribuição Arkhe Linux preserva integralmente os três princípios constitucionais abaixo:

1. **`Capacidade ≠ autoridade`** — Capacidade computacional, cognitiva, técnica ou de acesso a recursos locais nunca confere autoridade operacional para produzir efeitos no sistema operacional ou no ambiente externo.
2. **`Identidade ≠ privilégio`** — Autenticar ou identificar um principal (usuário humano, daemon, contêiner, agente ou serviço) nunca concede privilégio implícito; toda permissão exige concessão explícita, restritiva e verificável.
3. **`Execução ≠ autorização`** — O fato de um binário, serviço ou runtime estar em execução ou possuir canal técnico aberto não implica autorização válida para executar uma ação com efeito colateral.

### 1.2 Regra Explícita de Independência Operacional da AGI

- **O sistema operacional não depende da AGI para permanecer seguro, inicializar ou se recuperar.**
- A cadeia de boot, a imposição de políticas do kernel, a autenticação de identidade, a avaliação de autoridade, o portão de ações, a contenção, o registro de evidências, as atualizações assinadas e o modo de recuperação operam integralmente sem `AGI.go Runtime`.
- Se `AGI.go Runtime` estiver ausente, desabilitado, isolado em quarentena ou encerrado em modo *fail-closed*, o Arkhe Linux continua inicializando, impondo políticas de segurança, registrando evidências e executando recuperação completa sem degradação das garantias constitucionais.

---

## 2. Base Tecnológica Proposta e Fronteiras de Compatibilidade

A tabela abaixo fixa a base tecnológica **proposta** (`BASE_DISTRIBUTION=PROPOSED`, `KERNEL_BASELINE=NOT_FROZEN`), ainda sujeita a homologação técnica e fechamento dos bloqueios `AL-B01`..`AL-B10`:

| Dimensão Tecnológica | Decisão Proposta | Condições Normativas e Fronteiras (*Fail-Closed*) |
| --- | --- | --- |
| **Distribuição base proposta** | `Ubuntu 26.04 LTS` | Base de longo prazo proposta para herdar ciclo de segurança upstream, cadeia de pacotes madura e ecossistema de drivers sem reinventar a distribuição do zero. |
| **Empacotamento** | Pacotes `.deb` (`APT/DPKG`) | Formato primário de empacotamento, resolução de dependências, assinatura de metadados e verificação de integridade para as variantes baseadas em Debian/Ubuntu. |
| **Arquiteturas alvo** | Inicial `x86_64`; futura `ARM64`; pesquisa `RISC-V` | `x86_64` constitui o alvo inicial de referência; `ARM64` é previsto como expansão futura após fechamento da matriz de hardware; `RISC-V` permanece estritamente em trilha de pesquisa. |
| **Kernel** | Kernel suportado pela distribuição de base, sem fork inicial | Reutilização do kernel Linux mantido e atualizado pela distribuição base (`Ubuntu 26.04 LTS`), **sem fork inicial**, garantindo absorção contínua de correções de segurança (CVEs) e evitando divergência prematura. |
| **Init e gerenciamento de serviços** | `systemd` | Gerenciador padrão de inicialização, ciclo de vida de serviços, isolamento declarativo de unidades e integração com `cgroups v2` nas variantes principais. |
| **Política MAC única** | `SELinux enforcing` | Política de controle de acesso obrigatório (MAC) única em modo **`SELinux enforcing`**, condicionada à homologação formal da política antes de qualquer ativação em produção, **sem ativar AppArmor em paralelo** (vedada convivência simultânea AppArmor + SELinux). |
| **Repositório proposto** | `packages.arkhe.computer` | Repositório oficial proposto para distribuição de pacotes `.deb` assinados, índices verificáveis e metadados de proveniência da família Arkhe. |
| **Cadeia de suprimentos** | SBOM (`SPDX`/`CycloneDX`) e proveniência assinada | Todo artefato publicável exigirá geração de SBOM nos formatos `SPDX` e `CycloneDX`, assinatura criptográfica verificável e atestação de proveniência (`SBOM=NOT_GENERATED` na fase atual). |
| **Exceção de build embarcado** | `Yocto/OpenEmbedded` exclusivo para `ARKHE-LINUX EDGE` | O sistema de build `Yocto/OpenEmbedded` é reservado **exclusivamente** para a variante `ARKHE-LINUX EDGE`, não substituindo `.deb` (`APT/DPKG`) em `DESKTOP`, `SERVER` ou `WSL`. |

### 2.1 Nota Explícita de Fronteira — Baseline WSL `Ubuntu 24.04.5 LTS`

- A baseline WSL existente baseada em **`Ubuntu 24.04.5 LTS`** permanece **independente e não é substituída** por esta proposta arquitetural (`Ubuntu 26.04 LTS` permanece `BASE_DISTRIBUTION=PROPOSED`).
- Nenhum fluxo operacional, ambiente de desenvolvimento ou verificação existente na baseline WSL `Ubuntu 24.04.5 LTS` deve ser migrado, alterado ou invalidado antes de homologação formal e autorização explícita nas fases futuras.

---

## 3. As 5 Variantes Oficiais da Distribuição e Fronteira Android

A distribuição Arkhe Linux organiza-se em exatamente **5 variantes oficiais**, todas subordinadas aos mesmos princípios constitucionais, ao caminho obrigatório de autorização e aos invariantes `AL-I01`..`AL-I12`:

| Variante Oficial | Perfil Operacional | Base / Empacotamento | Restrições Normativas Específicas |
| --- | --- | --- | --- |
| `ARKHE-LINUX DESKTOP` | Estação de trabalho interativa para operadores, desenvolvedores e auditoria local | `Ubuntu 26.04 LTS`, `.deb` (`APT/DPKG`), `systemd`, `SELinux enforcing` | Interfaces gráficas e sessão de usuário sem privilégio implícito; ações privilegiadas passam obrigatoriamente por `Arkhe ActionGate` e geram `Effect Receipt`. |
| `ARKHE-LINUX SERVER` | Servidor endurecido para serviços Arkhe, nós de infraestrutura e execução contida | `Ubuntu 26.04 LTS`, `.deb` (`APT/DPKG`), `systemd`, `SELinux enforcing` | Superfície mínima sem pilha gráfica; endurecimento estrito de rede, isolamento de cargas em `Arkhe Containment` e auditoria contínua em `Arkhe Evidence`. |
| `ARKHE-LINUX WSL` | Ambiente integrado ao Windows Subsystem for Linux para desenvolvimento e operação controlada | `Ubuntu 26.04 LTS`, `.deb` (`APT/DPKG`), `systemd` (quando suportado pelo host WSL) | Reconhece explicitamente a fronteira do kernel e do host WSL; **não substitui** a baseline independente `Ubuntu 24.04.5 LTS` e não reivindica garantias de boot físico ausentes sob WSL. |
| `ARKHE-LINUX EDGE` | Dispositivos de borda, gateways e appliances com restrição de recursos | `Yocto/OpenEmbedded` (reservado exclusivamente a esta variante) | Imagem mínima reproduzível, atualização atômica com rollback obrigatório e imposição *fail-closed* mesmo em operação desconectada. |
| `ARKHE-RECOVERY` | Ambiente mínimo e independente de recuperação, diagnóstico forense e restauração | Ambiente mínimo verificado e isolado, sem dependência de `AGI.go Runtime` | Inicializa mesmo diante de corrupção do sistema principal, falha de atualização ou quarentena total de agentes; preserva acesso auditável a `Arkhe Recovery` e `Arkhe Evidence`. |

### 3.1 Fronteira Explícita — Projeto Android Separado

- **Android permanece como projeto de integração separado**, explicitamente **fora das 5 variantes desta distribuição** Arkhe Linux.
- A integração com Android (AOSP 17) segue sua arquitetura e trilha contratual próprias em `docs/contracts/ARKHE-ANDROID-ARKHE-AGI-ASI-ARCHITECTURE-v0.1.md`, sem fundir empacotamento, ciclo de boot, OTA ou políticas de distribuição entre Android e Arkhe Linux.

---

## 4. Os 10 Planos Arquiteturais (`P1`..`P10`)

A arquitetura da distribuição é estruturada em **10 planos arquiteturais** numerados de `P1` a `P10`, com separação estrita de responsabilidades e acoplamento governado por contratos *fail-closed*:

| Plano | Nome do Plano | Escopo e Responsabilidade Arquitetural | Subsistemas Principais Associados |
| --- | --- | --- | --- |
| `P1` | `P1 Hardware` | Raiz de confiança física (TPM/enclave quando disponível na matriz de hardware), isolamento de memória/DMA (IOMMU), proteções de CPU (`x86_64`, futura `ARM64`, pesquisa `RISC-V`) e inventário verificável de plataforma. | `Arkhe Boot`, `Arkhe Evidence` |
| `P2` | `P2 Integridade de boot` | Verificação criptográfica e medição encadeada do firmware até o kernel, `initramfs` e raiz do sistema (`dm-verity`), falhando fechado diante de adulteração ou regressão de cadeia de boot. | `Arkhe Boot`, `Arkhe Recovery` |
| `P3` | `P3 Kernel e políticas de acesso` | Kernel suportado pela distribuição base (`Ubuntu 26.04 LTS`) sem fork inicial, imposição de política MAC única em `SELinux enforcing` (sem AppArmor em paralelo), `seccomp`, `Landlock`, `namespaces` e `cgroups v2`. | `Arkhe Kernel Policy`, `Arkhe Containment` |
| `P4` | `P4 Sistema base e gerenciamento de serviços` | Espaço de usuário mínimo, empacotamento `.deb` (`APT/DPKG`) ou `Yocto/OpenEmbedded` (exclusivo de `ARKHE-LINUX EDGE`), unidades `systemd` endurecidas e separação entre estado imutável e dados mutáveis. | `Arkhe Update`, `Arkhe Recovery` |
| `P5` | `P5 Identidade e autoridade` | Identificação forte de principais humanos, serviços e agentes (`Identidade ≠ privilégio`), emissão e validação de capabilities mínimas, delegação estritamente restritiva e revogação monotônica (`AOS-AUTH-001`). | `Arkhe Identity`, `Arkhe Authority` |
| `P6` | `P6 Mediação de ações e contenção` | Interposição obrigatória de toda ação com efeito colateral (`Execução ≠ autorização`), avaliação de política, isolamento de execução, quarentena determinística e interrupção imediata *fail-closed*. | `Arkhe ActionGate`, `Arkhe Containment` |
| `P7` | `P7 Evidência, auditoria e cadeia de suprimentos` | Geração de `Effect Receipt` encadeado (`AOS-EFFECT-001`), trilha de auditoria à prova de adulteração, proveniência assinada, SBOM (`SPDX`/`CycloneDX`) e verificação de artefatos de `packages.arkhe.computer`. | `Arkhe Evidence`, `Arkhe Update` |
| `P8` | `P8 Atualização e recuperação` | Atualizações assinadas, verificáveis e atômicas com proteção contra *downgrade*, além de restauração determinística e ambiente independente `ARKHE-RECOVERY` (`AOS-RECOVERY-001`). | `Arkhe Update`, `Arkhe Recovery` |
| `P9` | `P9 Execução cognitiva isolada (AGI.go Runtime)` | Camada opcional e estritamente desacoplada de execução cognitiva (`AGI.go Runtime`), sem privilégio implícito, sem acesso direto a efeitos do SO e completamente dispensável para boot, segurança e recuperação. | `AGI.go Runtime`, `Arkhe Containment` |
| `P10` | `P10 Experiência e interfaces` | Interfaces de linha de comando (CLI), TUI, ambiente gráfico (`ARKHE-LINUX DESKTOP`), integração `ARKHE-LINUX WSL`, painéis de auditoria e fluxos de aprovação humana sem qualquer atalho fora do caminho de autorização. | `Arkhe Identity`, `Arkhe ActionGate`, `Arkhe Evidence` |

---

## 5. Os 10 Subsistemas e o Caminho Obrigatório de Execução

### 5.1 Catálogo dos 10 Subsistemas

| # | Subsistema | Plano(s) | Responsabilidade Normativa |
| --- | --- | --- | --- |
| 1 | `Arkhe Boot` | `P1`, `P2` | Medição e verificação da cadeia de inicialização até o espaço de usuário, preparando o terreno para `ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1` (`BOOT_CHAIN=NOT_IMPLEMENTED`). |
| 2 | `Arkhe Kernel Policy` | `P3` | Perfil de segurança do kernel suportado pela base e política MAC única `SELinux enforcing` (sem AppArmor paralelo), `seccomp`, `Landlock` e parâmetros `sysctl` endurecidos. |
| 3 | `Arkhe Identity` | `P5`, `P10` | Emissão, vínculo e verificação de identidade de principais (usuários, processos, serviços e agentes) mantendo estritamente `Identidade ≠ privilégio`. |
| 4 | `Arkhe Authority` | `P5` | Resolução determinística de capabilities, delegações restritivas, janelas temporais e revogações alinhadas a `AOS-AUTH-001`, mantendo `Capacidade ≠ autoridade`. |
| 5 | `Arkhe ActionGate` | `P6`, `P10` | Ponto único e obrigatório de mediação *fail-closed* antes de qualquer efeito colateral no sistema operacional ou externo, mantendo `Execução ≠ autorização`. |
| 6 | `Arkhe Containment` | `P3`, `P6`, `P9` | Isolamento de processos, *sandboxing*, tetos de recursos, quarentena e interrupção emergencial determinística para workloads comuns e agentes cognitivos. |
| 7 | `Arkhe Evidence` | `P1`, `P7`, `P10` | Registro estruturado e encadeado de decisões, execuções e `Effect Receipt` (`AOS-EFFECT-001`), além da verificação de proveniência e SBOM. |
| 8 | `Arkhe Update` | `P4`, `P7`, `P8` | Aquisição, verificação criptográfica, validação de proveniência/SBOM e aplicação atômica de atualizações a partir de `packages.arkhe.computer` ou imagens `ARKHE-LINUX EDGE`. |
| 9 | `Arkhe Recovery` | `P2`, `P4`, `P8` | Fluxo independente de diagnóstico, rollback verificado e restauração do sistema operacional via `ARKHE-RECOVERY`, sem dependência de `AGI.go Runtime`. |
| 10 | `AGI.go Runtime` | `P9` | Runtime cognitivo opcional, isolado em contenção e estritamente subordinado ao caminho obrigatório de autorização (`AGI_RUNTIME=NOT_INTEGRATED`). |

### 5.2 Caminho Obrigatório de Autorização e Efeito

Toda ação com efeito colateral no sistema operacional, na rede, no armazenamento persistente ou em recursos externos **deve** atravessar integralmente, sem saltos ou atalhos implícitos, o caminho canônico abaixo:

```text
Principal → Capability → Policy → ActionGate → Containment → Executor → Effect Receipt
```

- **Regra *fail-closed*:** qualquer ausência, expiração, revogação, ambiguidade ou falha de verificação em `Principal`, `Capability`, `Policy`, `ActionGate` ou `Containment` interrompe o fluxo antes de atingir o `Executor`, registrando a recusa em `Arkhe Evidence`.
- **Regra de não-bypass:** nem `AGI.go Runtime`, nem interfaces de `P10`, nem serviços administrativos em `P4` podem invocar um `Executor` contornando `Arkhe ActionGate` ou omitindo a emissão de `Effect Receipt`.

---

## 6. Os 12 Invariantes Normativos (`AL-I01`..`AL-I12`)

Todos os 12 invariantes abaixo são obrigatórios e verificáveis em modo *fail-closed*:

| ID | Nome do Invariante | Regra Normativa Verificável (*Fail-Closed*) |
| --- | --- | --- |
| `AL-I01` | **Independência operacional da AGI** | O sistema operacional não depende de `AGI.go Runtime` para inicializar, permanecer seguro, impor políticas, atualizar ou se recuperar; ausência ou falha da AGI jamais degrada o estado de segurança do SO. |
| `AL-I02` | **Separação constitucional absoluta** | Preserva literalmente `Capacidade ≠ autoridade`, `Identidade ≠ privilégio` e `Execução ≠ autorização` em todos os planos `P1`..`P10` e em todas as 5 variantes oficiais. |
| `AL-I03` | **Caminho obrigatório sem bypass** | Todo efeito colateral atravessa integralmente `Principal → Capability → Policy → ActionGate → Containment → Executor → Effect Receipt`; qualquer tentativa de atalho falha fechado. |
| `AL-I04` | **Política MAC única (`SELinux enforcing`)** | A distribuição adota `SELinux enforcing` como política MAC única (condicionada à homologação prévia da política), sendo estritamente proibido ativar AppArmor em paralelo. |
| `AL-I05` | **Kernel suportado sem fork inicial** | A distribuição utiliza o kernel suportado pela base proposta (`Ubuntu 26.04 LTS`) sem fork inicial, preservando rebaseabilidade e absorção contínua de correções de segurança upstream. |
| `AL-I06` | **Integridade verificável de boot** | A transição de `P1 Hardware` e `P2 Integridade de boot` até o espaço de usuário exige verificação explícita e recusa *fail-closed* diante de adulteração, ficando especificada no próximo contrato `ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1`. |
| `AL-I07` | **Contenção obrigatória de executores e agentes** | Nenhum executor privilegiado ou instância de `AGI.go Runtime` opera fora de `Arkhe Containment` com limites explícitos de isolamento, privilégio mínimo e capacidade determinística de quarentena. |
| `AL-I08` | **Evidência encadeada e não-repúdio de efeito** | Toda decisão relevante de `Arkhe ActionGate` e toda execução efetivada gera registro verificável e `Effect Receipt` persistido em `Arkhe Evidence`; falha de registro bloqueia operações que exijam comprovação. |
| `AL-I09` | **Atualizações assinadas e recuperação independente** | `Arkhe Update` aceita exclusivamente artefatos com assinatura válida, proteção contra *downgrade* e rollback garantido; `ARKHE-RECOVERY` permanece funcional mesmo com falha completa do sistema principal ou da AGI. |
| `AL-I10` | **Reprodutibilidade e cadeia de suprimentos verificável** | Nenhuma imagem ou pacote de produção pode ser promovido sem build reproduzível verificado, SBOM (`SPDX`/`CycloneDX`) completo e proveniência criptograficamente assinada em `packages.arkhe.computer` (ou pipeline equivalente de `ARKHE-LINUX EDGE`). |
| `AL-I11` | **Fronteiras estritas de variantes, WSL e Android** | As 5 variantes oficiais permanecem delimitadas (`Yocto/OpenEmbedded` exclusivo para `ARKHE-LINUX EDGE`), a baseline WSL `Ubuntu 24.04.5 LTS` permanece independente e não substituída, e Android permanece como projeto de integração separado. |
| `AL-I12` | **Honestidade epistêmica e travas de não-autorização** | Enquanto os bloqueios `AL-B01`..`AL-B10` permanecerem abertos, todas as 12 travas de não-autorização (`ARCHITECTURE=SPECIFIED_DRAFT` até `FREEZE=NOT_AUTHORIZED`) permanecem ativas, vedando alegações prematuras de implementação, build, SBOM, homologação ou freeze. |

---

## 7. Modelo de Ameaças (14 Vetores — `AL-T01`..`AL-T14`)

A tabela abaixo enumera os **14 vetores de ameaça** priorizados para a distribuição Arkhe Linux e suas mitigações arquiteturais obrigatórias:

| ID | Vetor de Ameaça | Superfície / Alvo | Mitigação Arquitetural Obrigatória |
| --- | --- | --- | --- |
| `AL-T01` | **Adulteração da cadeia de boot (*bootkit* / kernel / `initramfs` modificado)** | `P1`, `P2` (`Arkhe Boot`) | Verificação criptográfica e medição contínua especificadas em `ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1`, recusa *fail-closed* e fallback controlado para `ARKHE-RECOVERY`. |
| `AL-T02` | **Conflito ou enfraquecimento de MAC (AppArmor paralelo ou SELinux permissivo silencioso)** | `P3` (`Arkhe Kernel Policy`) | Imposição de `SELinux enforcing` como política MAC única (após homologação), proibição estrita de AppArmor em paralelo e verificação contínua de modo ativo (`AL-I04`). |
| `AL-T03` | **Escalação de privilégio a partir de identidade autenticada** | `P5` (`Arkhe Identity`, `Arkhe Authority`) | Aplicação estrita de `Identidade ≠ privilégio`, capabilities mínimas com escopo fechado, delegação somente restritiva e revogação monotônica (`AOS-AUTH-001`). |
| `AL-T04` | **Bypass do `Arkhe ActionGate` por serviço local ou interface administrativa** | `P4`, `P6`, `P10` | Interposição obrigatória do caminho `Principal → Capability → Policy → ActionGate → Containment → Executor → Effect Receipt`, bloqueando acesso direto a executores por `SELinux enforcing` e isolamento IPC. |
| `AL-T05` | **Abuso de capacidade cognitiva ou sequestro de `AGI.go Runtime`** | `P9` (`AGI.go Runtime`, `Arkhe Containment`) | Separação `Capacidade ≠ autoridade`, execução estritamente contida sem privilégio implícito, mediação obrigatória no `ActionGate` e independência total do SO frente à AGI (`AL-I01`). |
| `AL-T06` | **Escape de contenção ou movimento lateral entre workloads** | `P3`, `P6` (`Arkhe Containment`) | Defesa em profundidade combinando `SELinux enforcing`, `namespaces`, `cgroups v2`, `seccomp`, `Landlock` e políticas restritivas de rede/IPC. |
| `AL-T07` | **Comprometimento da cadeia de suprimentos de pacotes `.deb` ou imagens** | `P4`, `P7` (`packages.arkhe.computer`, `Arkhe Update`) | Assinatura criptográfica obrigatória de pacotes e metadados, SBOM (`SPDX`/`CycloneDX`), proveniência assinada e build reproduzível verificado antes de promoção (`AL-I10`). |
| `AL-T08` | **Ataque de *downgrade* ou atualização parcial corrompida** | `P8` (`Arkhe Update`) | Verificação monotônica de versão/época, aplicação atômica com verificação prévia de integridade e rollback automático em falha de inicialização. |
| `AL-T09` | **Adulteração, truncamento ou supressão de evidências e recibos** | `P7` (`Arkhe Evidence`) | Encadeamento criptográfico de `Effect Receipt` (`AOS-EFFECT-001`), proteção de armazenamento de auditoria por política MAC e comportamento *fail-closed* sob falha de registro (`AL-I08`). |
| `AL-T10` | **Indisponibilidade ou sabotagem do ambiente de recuperação** | `P2`, `P8` (`Arkhe Recovery`, `ARKHE-RECOVERY`) | Isolamento físico/lógico da variante `ARKHE-RECOVERY`, independência completa de `AGI.go Runtime` e verificação de integridade própria antes da execução. |
| `AL-T11` | **Confusão de fronteira de confiança sob WSL** | `P4`, `P10` (`ARKHE-LINUX WSL`) | Declaração explícita de limitações do host WSL, proibição de reivindicar atestação de boot físico sob WSL e preservação independente da baseline `Ubuntu 24.04.5 LTS` (`AL-I11`). |
| `AL-T12` | **Divergência não governada de builds embarcados (`Yocto/OpenEmbedded`)** | `P4`, `P7` (`ARKHE-LINUX EDGE`) | Restrição de `Yocto/OpenEmbedded` exclusivamente à variante `ARKHE-LINUX EDGE`, exigência de receitas fixadas por hash, SBOM completo e paridade de invariantes `AL-I01`..`AL-I12`. |
| `AL-T13` | **Exaustão de recursos (DoS) visando forçar degradação *fail-open*** | `P3`, `P4`, `P6` (`systemd`, `Arkhe Containment`) | Cotas rígidas de CPU, memória, I/O e descritores via `cgroups v2` e `systemd`, contrapressão controlada e recusa *fail-closed* sob sobrecarga crítica. |
| `AL-T14` | **Falsa homologação ou implementação prematura sem evidência empírica** | Governança (`P7`, `P10`) | Manutenção das 12 travas de não-autorização, bloqueios `AL-B01`..`AL-B10` e testes consumidores automatizados *fail-closed* que rejeitam qualquer promoção sem evidência (`AL-I12`). |

---

## 8. Política de Construção Reproduzível e Cadeia de Suprimentos

A política de construção da distribuição Arkhe Linux estabelece requisitos rigorosos que **devem** ser satisfeitos antes que `BUILD_PIPELINE`, `REPRODUCIBLE_BUILD` ou `SBOM` possam mudar de estado:

1. **Determinismo e reprodutibilidade verificável:** todo pacote `.deb` publicado em `packages.arkhe.computer` e toda imagem gerada para `ARKHE-LINUX EDGE` via `Yocto/OpenEmbedded` devem ser construídos em ambiente isolado com entradas fixadas por digest criptográfico, *timestamps* normalizados (`SOURCE_DATE_EPOCH`) e verificação independente de reprodutibilidade bit-a-bit (ou diff estrutural formalmente justificado e assinado quando aplicável).
2. **SBOM obrigatório (`SPDX` e `CycloneDX`):** toda entrega compilada deve emitir inventário completo de componentes, dependências transitivas, versões e licenças nos formatos padronizados **`SPDX`** e **`CycloneDX`**.
3. **Assinaturas e proveniência verificável:** artefatos, índices de repositório `APT/DPKG`, imagens `ARKHE-LINUX EDGE` e metadados de build exigem assinatura criptográfica verificável com chaves sob custódia formal e registro de proveniência auditável vinculando código-fonte, toolchain, parâmetros de build e resultado.
4. **Estado atual estrito (*fail-closed*):** nenhum pipeline de build, imagem ISO, instalador, `.config` ou SBOM foi construído nesta fase; vigoram integralmente `BUILD_PIPELINE=NOT_IMPLEMENTED`, `REPRODUCIBLE_BUILD=NOT_VERIFIED` e `SBOM=NOT_GENERATED`.

---

## 9. Fases `F0–F6` e Próximo Documento Recomendado

A evolução da distribuição Arkhe Linux obedece a **7 fases sequenciais (`F0` até `F6`)** com portões *fail-closed* entre cada transição:

| Fase | Nome da Fase | Escopo Objetivo | Critério de Saída (Portão *Fail-Closed*) |
| --- | --- | --- | --- |
| `F0` | **Arquitetura e fronteiras normativas** | Especificação da arquitetura da distribuição (`ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1`), matriz de hardware inicial (`x86_64`, futura `ARM64`, pesquisa `RISC-V`) e delimitação de variantes. | Revisão formal da arquitetura e fechamento da matriz de hardware alvo. |
| `F1` | **Contratos de integridade de boot e política MAC** | Especificação de `ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1`, especificação da política única `SELinux enforcing` (sem AppArmor) e contratos de fronteira com `AOS-AUTH-001` / `AOS-EFFECT-001`. | Contratos aprovados com testes consumidores *fail-closed* e ausência de lacunas de ameaça críticas. |
| `F2` | **Pipeline reproduzível, empacotamento e cadeia de suprimentos** | Definição e validação de infraestrutura `.deb` (`APT/DPKG`), repositório `packages.arkhe.computer`, geração automatizada de SBOM (`SPDX`/`CycloneDX`) e proveniência assinada. | Evidência independente de build reproduzível e verificação completa de assinaturas e SBOM. |
| `F3` | **Núcleo de governança Arkhe no espaço de usuário** | Integração controlada de `Arkhe Identity`, `Arkhe Authority`, `Arkhe ActionGate`, `Arkhe Containment` e `Arkhe Evidence` sobre o sistema base `Ubuntu 26.04 LTS` + `systemd`. | Validação integral do caminho `Principal → Capability → Policy → ActionGate → Containment → Executor → Effect Receipt` sem bypass. |
| `F4` | **Atualização atômica, recuperação e variantes** | Implementação e teste de `Arkhe Update`, `Arkhe Recovery`, `ARKHE-RECOVERY` e materialização controlada das variantes (`DESKTOP`, `SERVER`, `WSL`, `EDGE` com `Yocto/OpenEmbedded`). | Testes adversariais de atualização, rollback e recuperação sem dependência da AGI aprovados. |
| `F5` | **Integração isolada do `AGI.go Runtime`** | Integração opcional e estritamente contida do plano `P9` (`AGI.go Runtime`), provando que a remoção ou quarentena da AGI não afeta boot, segurança ou recuperação. | Evidência empírica de contenção *fail-closed* e preservação de `AL-I01`..`AL-I12`. |
| `F6` | **Homologação de segurança e freeze controlado** | Auditoria independente de segurança, verificação completa dos 14 vetores `AL-T01`..`AL-T14`, fechamento de todos os bloqueios `AL-B01`..`AL-B10` e decisão formal de freeze. | Emissão de relatório de homologação verificável autorizando a remoção controlada das travas de não-autorização. |

### 9.1 Próximo Documento Recomendado

- Após fechar esta arquitetura (`ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1`) e a matriz de hardware alvo, o **próximo documento recomendado** é obrigatoriamente **`ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1`**, responsável por formalizar a cadeia de inicialização, medições, verificação de integridade e critérios *fail-closed* dos planos `P1` e `P2`.

---

## 10. Os 10 Bloqueios Explícitos (`AL-B01`..`AL-B10`)

Enquanto qualquer um dos **10 bloqueios explícitos** abaixo permanecer aberto, é estritamente proibido autorizar implementação operacional (`IMPLEMENTATION=NOT_AUTHORIZED`) ou congelamento de baseline (`FREEZE=NOT_AUTHORIZED`):

| ID | Bloqueio Explícito | Condição Objetiva de Fechamento |
| --- | --- | --- |
| `AL-B01` | **Matriz de hardware e arquiteturas não fechada** | Formalizar requisitos mínimos de hardware para `x86_64`, trilha futura `ARM64` e critérios de pesquisa `RISC-V` (TPM, IOMMU, UEFI). |
| `AL-B02` | **Contrato de integridade de boot não especificado** | Publicar e aprovar `ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1` cobrindo `P1`, `P2` e transição verificável para `ARKHE-RECOVERY`. |
| `AL-B03` | **Base `Ubuntu 26.04 LTS` e linha de kernel não congeladas** | Congelar formalmente versão exata, política de suporte e ciclo de atualizações do kernel suportado pela base sem fork inicial (`KERNEL_BASELINE=NOT_FROZEN`). |
| `AL-B04` | **Política MAC `SELinux enforcing` não homologada** | Especificar, testar e homologar integralmente a política única `SELinux enforcing` garantindo desativação completa do AppArmor sem regressão funcional. |
| `AL-B05` | **Contratos de governança Arkhe no SO não implementados** | Fechar contratos e provas de integração de `Arkhe Identity`, `Arkhe Authority`, `Arkhe ActionGate`, `Arkhe Containment` e `Arkhe Evidence` (`ARKHE_GOVERNANCE=NOT_IMPLEMENTED`). |
| `AL-B06` | **Pipeline de build reproduzível e repositório não implementados** | Implantar e validar pipeline reproduzível `.deb` (`APT/DPKG`), infraestrutura `packages.arkhe.computer` e trilha `Yocto/OpenEmbedded` exclusiva para `ARKHE-LINUX EDGE` (`BUILD_PIPELINE=NOT_IMPLEMENTED`). |
| `AL-B07` | **SBOM (`SPDX`/`CycloneDX`) e proveniência assinada não verificados** | Gerar e verificar independentemente SBOM completo nos dois formatos e assinaturas de proveniência ponta a ponta (`SBOM=NOT_GENERATED`, `REPRODUCIBLE_BUILD=NOT_VERIFIED`). |
| `AL-B08` | **Mecanismo de atualização atômica e `ARKHE-RECOVERY` não validados** | Demonstrar atualização assinada, proteção contra *downgrade*, rollback automático e recuperação completa sem dependência da AGI. |
| `AL-B09` | **Isolamento e não-dependência do `AGI.go Runtime` não verificados empiricamente** | Executar testes adversariais demonstrando que o SO inicializa, opera com segurança e se recupera com `AGI.go Runtime` ausente ou em quarentena (`AGI_RUNTIME=NOT_INTEGRATED`). |
| `AL-B10` | **Homologação independente de segurança não estabelecida** | Concluir auditoria de segurança sobre os 14 vetores `AL-T01`..`AL-T14` e validação completa dos 12 invariantes `AL-I01`..`AL-I12` (`SECURITY_HOMOLOGATION=NOT_ESTABLISHED`). |

---

## 11. Quadro Consolidado das 12 Travas Obrigatórias de Não-Autorização

Todas as 12 travas abaixo permanecem ativas e literais neste documento (`ARCHITECTURE_DRAFT`):

| # | Trava Literal Obrigatória | Semântica *Fail-Closed* |
| --- | --- | --- |
| 1 | `ARCHITECTURE=SPECIFIED_DRAFT` | Arquitetura especificada em rascunho normativo, sujeita a revisão e fechamento de fase `F0`. |
| 2 | `BASE_DISTRIBUTION=PROPOSED` | `Ubuntu 26.04 LTS` permanece proposta arquitetural, sem substituir a baseline WSL `Ubuntu 24.04.5 LTS`. |
| 3 | `KERNEL_BASELINE=NOT_FROZEN` | Linha de kernel suportada pela base ainda não está congelada para produção. |
| 4 | `BOOT_CHAIN=NOT_IMPLEMENTED` | Cadeia de boot (`Arkhe Boot`) ainda não foi implementada; aguarda `ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1`. |
| 5 | `ARKHE_GOVERNANCE=NOT_IMPLEMENTED` | Subsistemas de governança (`Identity`, `Authority`, `ActionGate`, `Containment`, `Evidence`) ainda não integrados à distribuição. |
| 6 | `AGI_RUNTIME=NOT_INTEGRATED` | `AGI.go Runtime` não está integrado à distribuição e permanece dispensável para segurança, boot e recuperação. |
| 7 | `BUILD_PIPELINE=NOT_IMPLEMENTED` | Nenhum script de build, ISO, instalador, `.config` ou repositório ativo foi implementado. |
| 8 | `REPRODUCIBLE_BUILD=NOT_VERIFIED` | Nenhuma verificação independente de build reproduzível foi executada. |
| 9 | `SBOM=NOT_GENERATED` | Nenhum artefato SBOM (`SPDX`/`CycloneDX`) de distribuição foi gerado nesta fase. |
| 10 | `SECURITY_HOMOLOGATION=NOT_ESTABLISHED` | Nenhuma homologação de segurança foi concluída ou emitida. |
| 11 | `IMPLEMENTATION=NOT_AUTHORIZED` | Implementação operacional da distribuição permanece formalmente não autorizada. |
| 12 | `FREEZE=NOT_AUTHORIZED` | Congelamento de especificação, base ou release permanece formalmente não autorizado. |

---

## 12. Auditoria Baseline (`rafael-arkhe/arkhe-os@be35fb4`) e Reconciliação com Artefatos Existentes

A auditoria baseline registrada em `rafael-arkhe/arkhe-os@be35fb4` (e refletida no manifesto auxiliar `docs/contracts/arkhe-linux-baseline-status-v0.1.json`) documenta divergências legadas que devem ser reconciliadas explicitamente nas fases subsequentes sem flexibilizar nenhuma trava de não-autorização:

1. **Divergência com `docs/rfcs/RFC-0001-ArkheOS-Distro.md`:**
   - A `RFC-0001` (em rascunho) declarava `Debian 13 (Trixie)` em `ADR-0003` e nomenclatura divergente para o substrato de kernel, conflitando com o substrato oficial `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` (`ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1`) e com o estado não congelado da base (`BASE_DISTRIBUTION=PROPOSED`, `KERNEL_BASELINE=NOT_FROZEN`).
   - O perfil federado `Bridge` da `RFC-0001` (dependente de 7 operadores reais) permanece fora das 5 variantes oficiais desta especificação.
2. **Divergência com `docs/PC_INSTALLATION.md` (§3) frente a `crates/arkhe-iso/src/builder.rs`:**
   - `docs/PC_INSTALLATION.md` (§3) descrevia geração de mídia ISO bootável bare-metal (Limine/Ventoy/QEMU), mas `crates/arkhe-iso/src/builder.rs` produz apenas um volume ISO 9660 mínimo de 21 setores explicitamente não bootável (sem bootloader, kernel, initramfs ou rootfs).
   - Nenhuma imagem ISO bootável foi gerada ou autorizada nesta fase (`BUILD_PIPELINE=NOT_IMPLEMENTED`, `BOOT_CHAIN=NOT_IMPLEMENTED`, `IMPLEMENTATION=NOT_AUTHORIZED`).
