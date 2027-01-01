# Arquitetura da Distribuição Arkhe Linux — `ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1`

> **AVISO EPISTÊMICO E TRAVAS OBRIGATÓRIAS DE NÃO-AUTORIZAÇÃO (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1`
> - **Versão:** `v0.1.0 · Normative Draft`
> - **Classificação Arquitetural:** `PROPOSED DISTRIBUTION ARCHITECTURE`
> - **Estado Normativo Obrigatório:** `ARCHITECTURE_DRAFT` / `ARCHITECTURE_PROPOSAL`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Substrato Oficial (`§2.4`):** `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` (conforme `ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1`)
> - **Princípio Epistêmico (`AOS-I20`):** provar, não prometer — nenhuma propriedade de distribuição, build, boot ou imagem ISO é promovida de especificada para implementada ou homologada sem evidência reproduzível.
> - **Manifesto Estruturado de Referência (Fase `F0`):** `docs/contracts/arkhe-linux-baseline-status-v0.1.json`
> - **Loop Vinculado:** `DF6bLBQPcZw`
> - **Estado dos Contratos F0 e Próxima Etapa (`§9.1` / `§12`):** `ADR-ARKHE-LINUX-BASE-DISTRIBUTION-001`, `ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1`, `ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1`, `ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1` e `ARKHE-LINUX-KEY-CEREMONY-AND-UKI-PROFILE-v0.1` já materializados em rascunho normativo (`SPECIFIED_DRAFT`) e indexados na Seção 12 (próxima etapa: fechamento F0/F1 de `HARDWARE_TARGET=NOT_SELECTED`, `KDOC-01..KDOC-16` e `AL-B01..AL-B10`; `IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED`).
> - **Travas Obrigatórias de Não-Autorização (`AL-L01..AL-L12` + travas de rascunho arquitetural):**
>   - `ARTIFACT_STATUS=ARCHITECTURE_PROPOSAL`
>   - `ARCHITECTURE=SPECIFIED_DRAFT`
>   - `BASE_DISTRIBUTION=PROPOSED`
>   - `KERNEL_BASELINE=NOT_FROZEN`
>   - `KERNEL_CONFIG=NOT_GENERATED`
>   - `BOOT_CHAIN=NOT_IMPLEMENTED`
>   - `BOOTABLE_ISO=NOT_IMPLEMENTED`
>   - `ARKHE_GOVERNANCE=NOT_IMPLEMENTED`
>   - `AGI_RUNTIME=NOT_INTEGRATED`
>   - `BUILD_PIPELINE=NOT_IMPLEMENTED`
>   - `IMAGE_BUILD=NOT_AUTHORIZED`
>   - `PACKAGE_REPO=NOT_PROVISIONED`
>   - `HARDWARE_TARGET=NOT_SELECTED`
>   - `REPRODUCIBLE_BUILD=NOT_VERIFIED`
>   - `SBOM=NOT_GENERATED`
>   - `TESTS=NOT_RUN`
>   - `HOMOLOGATION=NOT_ESTABLISHED`
>   - `SECURITY_HOMOLOGATION=NOT_ESTABLISHED`
>   - `IMPLEMENTATION=NOT_AUTHORIZED`
>   - `PRODUCTION_RELEASE=NOT_AUTHORIZED`
>   - `FREEZE=NOT_AUTHORIZED`

---

## 1. Propósito, Classificação, Princípios Constitucionais e Travas de Não-Autorização (*Fail-Closed*)

Este documento materializa o contrato normativo pré-implementação **`ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1`**, classificado explicitamente como **`PROPOSED DISTRIBUTION ARCHITECTURE`** e em estado **`ARCHITECTURE_DRAFT`** / **`ARCHITECTURE_PROPOSAL`**, para a futura distribuição **Arkhe Linux** (`ARKHE-LINUX`) no repositório `rafael-arkhe/arkhe-os`.

Seu escopo é estritamente documental e pré-implementação: estabelecer, antes de qualquer pipeline de build, geração de `.config`, empacotamento, instalador, script de build, kernel customizado ou construção de ISO bootável, a base tecnológica proposta, as **5 variantes oficiais** (`DESKTOP`, `SERVER`, `WSL`, `EDGE`, `ARKHE-RECOVERY`), os **10 planos arquiteturais (`P1–P10`)**, os **10 subsistemas (`AL-SUB-01..AL-SUB-10`)**, o caminho obrigatório de autorização e efeito, os **12 invariantes normativos (`AL-I01..AL-I12`)**, o modelo de ameaças com **14 vetores (`AL-T01..AL-T14`)**, a política de construção reproduzível, as **fases `F0–F6`**, os **10 bloqueios explícitos (`AL-B01..AL-B10`)**, as **travas obrigatórias de não-autorização (`AL-L01..AL-L12` e travas de rascunho)**, a **separação estrita da baseline WSL `Ubuntu 24.04.5 LTS` (`NXocXGO8Ww4`)** e a **reconciliação formal** com `docs/rfcs/RFC-0001-ArkheOS-Distro.md`, `docs/PC_INSTALLATION.md` e a auditoria baseline em `rafael-arkhe/arkhe-os@be35fb4`.

### 1.1 Princípios Constitucionais Fundamentais

Toda decisão arquitetural, política de segurança, interface de usuário, unidade de serviço e futuro contrato derivado da distribuição Arkhe Linux preserva integralmente os três princípios constitucionais abaixo:

1. **`Capacidade ≠ autoridade`** — Capacidade computacional, cognitiva, técnica ou de acesso a recursos locais nunca confere autoridade operacional para produzir efeitos no sistema operacional ou no ambiente externo.
2. **`Identidade ≠ privilégio`** — Autenticar ou identificar um principal (usuário humano, daemon, contêiner, agente ou serviço) nunca concede privilégio implícito; toda permissão exige concessão explícita, restritiva e verificável.
3. **`Execução ≠ autorização`** — O fato de um binário, serviço ou runtime estar em execução ou possuir canal técnico aberto não implica autorização válida para executar uma ação com efeito colateral.

### 1.2 Regra Explícita de Independência Operacional da AGI

- **O sistema operacional não depende da AGI para permanecer seguro, inicializar ou se recuperar.**
- A cadeia de boot, a imposição de políticas do kernel, a autenticação de identidade, a avaliação de autoridade, o portão de ações, a contenção, o registro de evidências, as atualizações assinadas e o modo de recuperação operam integralmente sem `AGI.go Runtime`.
- Se `AGI.go Runtime` estiver ausente, desabilitado, isolado em quarentena ou encerrado em modo *fail-closed*, o Arkhe Linux continua inicializando, impondo políticas de segurança, registrando evidências e executando recuperação completa sem degradação das garantias constitucionais.

### 1.3 Quadro Normativo das 12 Travas de Não-Autorização (`AL-L01..AL-L12`)

Enquanto o artefato permanecer em `ARTIFACT_STATUS=ARCHITECTURE_PROPOSAL`, vigoram de forma absoluta e *fail-closed* as 12 travas abaixo:

<!-- BEGIN: AL-LOCKS -->
| ID | Trava Literal Obrigatória | Dimensão Bloqueada | Regra *Fail-Closed* |
| --- | --- | --- | --- |
| `AL-L01` | `ARTIFACT_STATUS=ARCHITECTURE_PROPOSAL` | Estado documental | Proposta arquitetural pré-implementação; não constitui release, imagem nem baseline congelado. |
| `AL-L02` | `IMPLEMENTATION=NOT_AUTHORIZED` | Implementação de distribuição | Proibido implementar scripts de build de distro, receitas de imagem, pacotes ou integradores de boot a partir deste rascunho. |
| `AL-L03` | `BUILD_PIPELINE=NOT_IMPLEMENTED` | Pipeline de build de distribuição | Nenhum pipeline de construção reproduzível de sistema operacional ou imagem de distro está implementado em `rafael-arkhe/arkhe-os`. |
| `AL-L04` | `KERNEL_CONFIG=NOT_GENERATED` | Configuração `.config` do kernel | Proibido gerar, versionar ou autorizar `.config` de kernel de produção antes do fechamento de `KDOC-01..KDOC-16`. |
| `AL-L05` | `BOOTABLE_ISO=NOT_IMPLEMENTED` | Mídia ISO inicializável | `crates/arkhe-iso/src/builder.rs` gera exclusivamente um volume ISO 9660 mínimo **não-bootável** (sem bootloader, kernel, initramfs ou rootfs). |
| `AL-L06` | `IMAGE_BUILD=NOT_AUTHORIZED` | Geração de imagens de sistema | Proibido construir ou publicar imagens `DESKTOP`, `SERVER`, `WSL`, `EDGE` ou `ARKHE-RECOVERY` a partir desta especificação. |
| `AL-L07` | `PACKAGE_REPO=NOT_PROVISIONED` | Repositório de pacotes | Nenhum repositório assinado de pacotes `ARKHE-LINUX` foi provisionado ou operado. |
| `AL-L08` | `HARDWARE_TARGET=NOT_SELECTED` | Hardware, firmware e TPM/PCRs | Hardware de referência, arquitetura alvo final, TPM/TEE e mapa de PCRs permanecem abertos (`PENDING` / `NOT_SELECTED`). |
| `AL-L09` | `TESTS=NOT_RUN` | Testes operacionais de distribuição | Nenhuma suíte operacional de boot, atualização A/B, rollback ou homologação de distro foi executada. |
| `AL-L10` | `HOMOLOGATION=NOT_ESTABLISHED` | Homologação institucional | Nenhuma homologação foi estabelecida; permanece subordinada aos Gates `G0–G12` e à disciplina `AOS-I20`. |
| `AL-L11` | `PRODUCTION_RELEASE=NOT_AUTHORIZED` | Publicação em produção | Proibido declarar prontidão operacional, release de produção ou suporte bare-metal/VM para `ARKHE-LINUX`. |
| `AL-L12` | `FREEZE=NOT_AUTHORIZED` | Congelamento de especificação | Proibido congelar esta arquitetura ou promover qualquer variante antes do fechamento formal dos bloqueios `AL-B01..AL-B10`. |
<!-- END: AL-LOCKS -->

### 1.4 Quadro Consolidado das 12 Travas Literais de Rascunho Arquitetural (`ARCHITECTURE_DRAFT`)

Todas as 12 travas abaixo permanecem igualmente ativas e literais neste documento (`ARCHITECTURE_DRAFT`):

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

## 2. Base Tecnológica Proposta e Separação Estrita da Baseline WSL (`NXocXGO8Ww4`)

A tabela abaixo fixa a base tecnológica **proposta** (`BASE_DISTRIBUTION=PROPOSED`, `KERNEL_BASELINE=NOT_FROZEN`, `HARDWARE_TARGET=NOT_SELECTED`), ainda sujeita a ADR formal, homologação técnica e fechamento dos bloqueios `AL-B01..AL-B10`:

| Dimensão Tecnológica | Decisão Proposta | Condições Normativas e Fronteiras (*Fail-Closed*) |
| --- | --- | --- |
| **Distribuição base proposta** | `Ubuntu 26.04 LTS` | Base de longo prazo proposta para herdar ciclo de segurança upstream, cadeia de pacotes madura e ecossistema de drivers sem reinventar a distribuição do zero (`BASE_DISTRIBUTION=PROPOSED`). |
| **Empacotamento** | Pacotes `.deb` (`APT/DPKG`) | Formato primário de empacotamento, resolução de dependências, assinatura de metadados e verificação de integridade para as variantes baseadas em Debian/Ubuntu. |
| **Arquiteturas alvo** | Inicial `x86_64`; futura `ARM64`; pesquisa `RISC-V` | `x86_64` constitui o alvo inicial de referência; `ARM64` é previsto como expansão futura após fechamento da matriz de hardware; `RISC-V` permanece estritamente em trilha de pesquisa (`HARDWARE_TARGET=NOT_SELECTED`). |
| **Kernel** | Kernel suportado pela distribuição de base, sem fork inicial | Reutilização do kernel Linux LTS mantido e atualizado pela distribuição base (`Ubuntu 26.04 LTS`) sobre o substrato oficial `ARKHE-OS / LINUX-KERNEL-SUBSTRATE`, **sem fork inicial**, garantindo absorção contínua de correções de segurança (CVEs). |
| **Init e gerenciamento de serviços** | `systemd` | Gerenciador padrão de inicialização, ciclo de vida de serviços, isolamento declarativo de unidades e integração com `cgroups v2` nas variantes principais. |
| **Política MAC única** | `SELinux enforcing` | Política de controle de acesso obrigatório (MAC) única em modo **`SELinux enforcing`**, condicionada à homologação formal da política antes de qualquer ativação em produção, **sem ativar AppArmor em paralelo** (vedada convivência simultânea AppArmor + SELinux). |
| **Repositório proposto** | `packages.arkhe.computer` | Repositório oficial proposto para distribuição de pacotes `.deb` assinados, índices verificáveis e metadados de proveniência da família Arkhe (`PACKAGE_REPO=NOT_PROVISIONED`). |
| **Cadeia de suprimentos** | SBOM (`SPDX`/`CycloneDX`) e proveniência assinada | Todo artefato publicável exigirá geração de SBOM nos formatos `SPDX` e `CycloneDX`, assinatura criptográfica verificável e atestação de proveniência (`SBOM=NOT_GENERATED` na fase atual). |
| **Exceção de build embarcado** | `Yocto/OpenEmbedded` exclusivo para `ARKHE-LINUX EDGE` | O sistema de build `Yocto/OpenEmbedded` é reservado **exclusivamente** para a variante `ARKHE-LINUX EDGE`, não substituindo `.deb` (`APT/DPKG`) em `DESKTOP`, `SERVER` ou `WSL`. |

### 2.1 Registro Decisório da Base Upstream: `Ubuntu 26.04 LTS` (Superação de `RFC-0001` / `ADR-0003`)

Esta subseção consolida, diretamente no contrato raiz em sincronia com o ADR dedicado `docs/contracts/ADR-ARKHE-LINUX-BASE-DISTRIBUTION-001.md`, o registro decisório que fundamenta a proposta da distribuição base **`Ubuntu 26.04 LTS`** sobre o substrato oficial **`ARKHE-OS / LINUX-KERNEL-SUBSTRATE`**, superando formalmente o rascunho histórico `docs/rfcs/RFC-0001-ArkheOS-Distro.md` (`ADR-0003: Debian 13 (Trixie)`).

- **Estado decisório e travas (*fail-closed*):** `BASE_DISTRIBUTION=PROPOSED`, `KERNEL_BASELINE=NOT_FROZEN`, `HARDWARE_TARGET=NOT_SELECTED`, `IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED`.
- **Forma de registro e *trade-off* explícito:** a decisão é resumida inline nesta subseção `§2.1` e formalizada no artefato ADR versionado `docs/contracts/ADR-ARKHE-LINUX-BASE-DISTRIBUTION-001.md` (indexado na Seção 12 e em `docs/contracts/arkhe-linux-baseline-status-v0.1.json`). Em conformidade com `AOS-I20`, o bloqueio **`AL-B01`** permanece **`BLOCKED`** até o fechamento da matriz de hardware (`x86_64`, futura `ARM64`, pesquisa `RISC-V`, TPM, IOMMU, UEFI) e dos critérios objetivos de congelamento (`AL-B01..AL-B10`).
- **Contexto e superação formal de `RFC-0001` (`ADR-0003`):** o rascunho histórico `docs/rfcs/RFC-0001-ArkheOS-Distro.md` (`ADR-0003`) previa `Debian 13 (Trixie)` como base fechada. Com a consolidação da arquitetura em 5 variantes oficiais e 10 planos (`P1–P10`), a escolha histórica de `RFC-0001` foi formalmente superada (`SUPERSEDED`) pela proposta `Ubuntu 26.04 LTS` sem fork inicial de kernel.

| Alternativa Avaliada | Classificação | Avaliação Técnica e Motivação (*Fail-Closed*) |
| --- | --- | --- |
| **`Ubuntu 26.04 LTS`** | **Proposta (`BASE_DISTRIBUTION=PROPOSED`)** | Janela LTS longa de correções de segurança upstream, ecossistema `.deb` (`APT/DPKG`) maduro, kernel Linux LTS mantido pela distribuição base **sem fork inicial**, `systemd` nativo, amplo suporte de drivers para `x86_64` (com trilha futura `ARM64`) e viabilidade de política MAC única `SELinux enforcing` (com AppArmor desativado) + cadeia de suprimentos verificável (`packages.arkhe.computer`, SBOM `SPDX`/`CycloneDX`). |
| **`Debian 13 (Trixie)` (`RFC-0001` / `ADR-0003`)** | **Superada (`SUPERSEDED`)** | Mantém ecossistema `.deb`, mas fica formalmente superada por `Ubuntu 26.04 LTS` em função da janela LTS padronizada e do alinhamento de suporte upstream para o ciclo operacional alvo do `ARKHE-LINUX`. |
| **`Alpine` / `NixOS` / `Fedora Silverblue`** | **Descartadas como base principal** | Descartadas para as variantes `DESKTOP`, `SERVER` e `WSL` por divergirem do requisito de empacotamento `.deb` (`APT/DPKG`), `systemd` padrão e ecossistema de drivers/manutenção sem fork inicial de kernel. |
| **`Yocto/OpenEmbedded`** | **Exceção exclusiva (`ARKHE-LINUX EDGE`)** | Reservado **exclusivamente** para a variante embarcada `ARKHE-LINUX EDGE`, sem substituir `.deb` (`APT/DPKG`) em `DESKTOP`, `SERVER` ou `WSL`. |

- **Consequências e fronteiras obrigatórias:**
  1. **Absorção contínua de CVEs sem fork inicial:** o kernel permanece alinhado à linha LTS suportada por `Ubuntu 26.04 LTS` sobre `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` (`KERNEL_BASELINE=NOT_FROZEN`).
  2. **Política MAC única (`SELinux enforcing` sem AppArmor):** a adoção de `Ubuntu 26.04 LTS` impõe a desativação integral de AppArmor (perfil padrão upstream) e a homologação formal prévia de `SELinux enforcing` antes de qualquer uso em produção (`AL-I07`, `AL-B04`), sendo vedada a convivência paralela AppArmor + SELinux.
  3. **Preservação da baseline WSL `Ubuntu 24.04.5 LTS` (`NXocXGO8Ww4`):** esta decisão não substitui, não altera e não invalida o ambiente fechado `ARKHE-WIN11-WSL2-E1-001`, detalhado na subseção `§2.2`.

### 2.2 Separação Estrita da Baseline WSL `Ubuntu 24.04.5 LTS` (`NXocXGO8Ww4`)

Para preservar a disciplina de Fonte Única da Verdade (SSOT) e evitar colisão entre trilhas paralelas em `rafael-arkhe/arkhe-os`:

1. **Baseline Operacional Fechada (`NXocXGO8Ww4`):** o loop `NXocXGO8Ww4` (documentado em `docs/contracts/ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1.md`) especifica o ambiente alvo fechado **`ARKHE-WIN11-WSL2-E1-001`** sobre **Windows 11 + WSL2** utilizando a imagem guest **`Ubuntu 24.04.5 LTS` (Noble Numbat)**.
2. **Preservação Independente:** a baseline WSL existente baseada em **`Ubuntu 24.04.5 LTS`** permanece **independente e não é substituída** por esta proposta arquitetural (`Ubuntu 26.04 LTS` permanece `BASE_DISTRIBUTION=PROPOSED`).
3. **Variante Futura `ARKHE-LINUX WSL` (`WSL`):** a variante `WSL` definida na Seção 3 deste documento é uma **proposta arquitetural futura** (`IMPLEMENTATION=NOT_AUTHORIZED`, `IMAGE_BUILD=NOT_AUTHORIZED`) e **não substitui, não altera e não invalida** a baseline `Ubuntu 24.04.5 LTS` de `NXocXGO8Ww4` (`ARKHE-WIN11-WSL2-E1-001`).
4. **Limite Epistêmico Compartilhado:** em ambas as frentes, **`WSL2` não é sandbox adversarial** contra workloads maliciosos ou código hostil; qualquer política de contenção deve assumir esse limite explicitamente (`AL-I06`, `AL-I11`).

---

## 3. As 5 Variantes Oficiais (`DESKTOP`, `SERVER`, `WSL`, `EDGE`, `ARKHE-RECOVERY`) e Fronteira Android

Toda futura composição da distribuição Arkhe Linux (`ARKHE-LINUX`) deve pertencer exclusivamente a uma das **5 variantes oficiais** abaixo. Variantes alteram apenas o perfil de implantação e a superfície de serviços habilitados — **nunca** enfraquecem os princípios constitucionais, o caminho obrigatório de autorização ou os invariantes `AL-I01..AL-I12`:

<!-- BEGIN: AL-VARIANTS -->
| Código | Variante Oficial | Perfil Operacional | Base / Empacotamento | Restrição Normativa (*Fail-Closed*) | Estado Atual |
| --- | --- | --- | --- | --- | --- |
| `DESKTOP` | `ARKHE-LINUX DESKTOP` | Estação de trabalho interativa verificável para operadores, desenvolvedores e auditoria local | `Ubuntu 26.04 LTS`, `.deb` (`APT/DPKG`), `systemd`, `SELinux enforcing` | Interfaces gráficas e sessão de usuário sem privilégio implícito (`AL-I02`); ações privilegiadas passam obrigatoriamente por `Arkhe ActionGate` e geram `Effect Receipt`. | `IMAGE_BUILD=NOT_AUTHORIZED` |
| `SERVER` | `ARKHE-LINUX SERVER` | Servidor *headless* endurecido para serviços Arkhe, nós de infraestrutura e execução contida | `Ubuntu 26.04 LTS`, `.deb` (`APT/DPKG`), `systemd`, `SELinux enforcing` | Superfície mínima sem pilha gráfica; zero serviços de rede não autorizados; contenção estrita de egresso e auditoria contínua em `Arkhe Evidence`. | `IMAGE_BUILD=NOT_AUTHORIZED` |
| `WSL` | `ARKHE-LINUX WSL` | Variante futura integrada ao Windows Subsystem for Linux (WSL2) para operação controlada | `Ubuntu 26.04 LTS`, `.deb` (`APT/DPKG`), `systemd` (quando suportado pelo host WSL) | Estritamente separada da baseline fechada `Ubuntu 24.04.5 LTS` (`NXocXGO8Ww4`); `WSL2` nunca é declarado sandbox adversarial e não reivindica garantias de boot físico ausentes sob WSL. | `IMAGE_BUILD=NOT_AUTHORIZED` |
| `EDGE` | `ARKHE-LINUX EDGE` | Dispositivos de borda, gateways e appliances com restrição de recursos | `Yocto/OpenEmbedded` (reservado exclusivamente a esta variante) | Imagem mínima reproduzível, atualização atômica com rollback obrigatório e imposição *fail-closed* mesmo em operação desconectada; proibido remover verificação de integridade para reduzir imagem. | `IMAGE_BUILD=NOT_AUTHORIZED` |
| `ARKHE-RECOVERY` | `ARKHE-RECOVERY` | Ambiente mínimo e independente de recuperação, diagnóstico forense e restauração | Ambiente mínimo somente-leitura verificado e isolado, sem dependência de `AGI.go Runtime` | Inicializa mesmo diante de corrupção do sistema principal, falha de atualização ou quarentena total de agentes; preserva acesso auditável a `Arkhe Recovery` (`AOS-RECOVERY-001`) e `Arkhe Evidence`. | `IMAGE_BUILD=NOT_AUTHORIZED` |
<!-- END: AL-VARIANTS -->

### 3.1 Fronteira Explícita — Projeto Android Separado

- **Android permanece como projeto de integração separado**, explicitamente **fora das 5 variantes desta distribuição** Arkhe Linux.
- A integração com Android (AOSP 17) segue sua arquitetura e trilha contratual próprias em `docs/contracts/ARKHE-ANDROID-ARKHE-AGI-ASI-ARCHITECTURE-v0.1.md`, sem fundir empacotamento, ciclo de boot, OTA ou políticas de distribuição entre Android e Arkhe Linux.

### 3.2 Casos de Uso Normativos de Referência para IoT/Edge (`ARKHE-LINUX EDGE`) e Regra `telemetria ≠ autoridade`

A variante **`ARKHE-LINUX EDGE`** (construída exclusivamente via `Yocto/OpenEmbedded`, preservando `IMPLEMENTATION=NOT_AUTHORIZED` e `IMAGE_BUILD=NOT_AUTHORIZED`) referencia quatro casos de uso normativos de borda/IoT governados em modo *fail-closed* pela regra constitucional **`telemetria ≠ autoridade`**: leituras de sensores, eventos de rede local ou fluxos de monitoramento são estritamente observações de entrada e **jamais** conferem autoridade implícita para acionar atuadores, alterar políticas de energia ou executar comandos físicos sem atravessar integralmente `Principal → Capability → Policy → ActionGate → Containment → Executor → Effect Receipt`.

<!-- BEGIN: AL-EDGE-USE-CASES -->
| ID | Caso de Uso IoT/Edge | Perfil Operacional em `ARKHE-LINUX EDGE` | Fronteira Constitucional (*Fail-Closed*) | Estado Atual |
| --- | --- | --- | --- | --- |
| `AL-EDGE-UC01` | *Wi-Fi home automation* | Gateway residencial isolado para automação local sobre Wi-Fi com contenção de egresso e atualização atômica | `telemetria ≠ autoridade`: eventos de sensores ou dispositivos Wi-Fi não acionam efeitos privilegiados sem `Arkhe ActionGate` e `Effect Receipt`. | `IMAGE_BUILD=NOT_AUTHORIZED` |
| `AL-EDGE-UC02` | *IoT weather station* | Estação meteorológica de borda operando com conectividade intermitente e coleta assinada de séries ambientais | `telemetria ≠ autoridade`: medições ambientais permanecem dados de observação verificáveis sem concessão de privilégio operacional ou reconfiguração automática não autorizada. | `IMAGE_BUILD=NOT_AUTHORIZED` |
| `AL-EDGE-UC03` | *Smart energy monitoring* | Monitoramento inteligente de energia e consumo em borda com registro *append-only* de leituras e anomalias | `telemetria ≠ autoridade`: métricas de consumo ou pico elétrico apenas informam políticas; qualquer corte, comutação ou atuação exige decisão explícita em `Arkhe ActionGate`. | `IMAGE_BUILD=NOT_AUTHORIZED` |
| `AL-EDGE-UC04` | *Real-time industrial monitoring* | Monitoramento industrial em tempo real com operação *fail-closed* mesmo desconectado e trilha auditável de incidentes | `telemetria ≠ autoridade`: sinais de telemetria industrial em tempo real jamais disparam atuação direta em planta ou controlador sem capability explícita, contenção e `Effect Receipt`. | `IMAGE_BUILD=NOT_AUTHORIZED` |
<!-- END: AL-EDGE-USE-CASES -->

---

## 4. Os 10 Planos Arquiteturais (`P1–P10`)

A arquitetura da distribuição `ARKHE-LINUX` é estruturada em **10 planos arquiteturais estritamente estratificados (`P1` a `P10`)**, com separação de responsabilidades e acoplamento governado por contratos *fail-closed*. Nenhuma camada superior pode contornar controles ou contratos das camadas inferiores:

<!-- BEGIN: AL-PLANES -->
| Plano | Nome do Plano | Escopo e Responsabilidade Arquitetural | Subsistemas e Contratos Vinculados |
| --- | --- | --- | --- |
| `P1` | `P1 Hardware` | Raiz de confiança física (TPM/enclave quando disponível na matriz de hardware), isolamento de memória/DMA (IOMMU), proteções de CPU (`x86_64`, futura `ARM64`, pesquisa `RISC-V`) e inventário verificável (`HARDWARE_TARGET=NOT_SELECTED`). | `Arkhe Boot`, `Arkhe Evidence`, `AOS-HW-001`, `ARKHE-OS-KERNEL-BOOT-ATTESTATION-EVIDENCE-SCHEMA-v0.1` |
| `P2` | `P2 Boot e plataforma` | Verificação criptográfica e medição encadeada do firmware até o kernel, `initramfs` e raiz do sistema (`dm-verity`), manifesto RIM, anti-rollback monotônico e ambiente isolado `ARKHE-RECOVERY`, falhando fechado diante de adulteração ou regressão de cadeia de boot. | `Arkhe Boot`, `Arkhe Recovery`, `AOS-BOOT-001`, `ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1`, `ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1` |
| `P3` | `P3 Linux Kernel` | Substrato oficial `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` sobre kernel suportado pela distribuição base (`Ubuntu 26.04 LTS`) sem fork inicial, `Lockdown`, `Yama`, módulos assinados e ganchos LSM (`ARKHE-MOD-01..10`). | `Arkhe Kernel Policy`, `ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1` (`KDOC-01..KDOC-16`) |
| `P4` | `P4 Isolamento e segurança` | Imposição de política MAC única em `SELinux enforcing` (sem AppArmor em paralelo), `seccomp`, `Landlock`, `namespaces`, `cgroups v2`, contenção de rede/egresso por padrão (*default-deny*) e isolamento estrito de workloads. | `Arkhe Kernel Policy`, `Arkhe Containment`, `AOS-NET-001`, `AOS-EGRESS-001`, `AOS-NET-CONTAINMENT-001` |
| `P5` | `P5 Serviços do sistema` | Raiz imutável somente-leitura, empacotamento `.deb` (`APT/DPKG`) ou `Yocto/OpenEmbedded` (exclusivo de `ARKHE-LINUX EDGE`), unidades `systemd` endurecidas, atualizações atômicas assinadas (`packages.arkhe.computer`) e serviços essenciais de sistema e recuperação. | `Arkhe Update`, `Arkhe Recovery`, `AOS-FS-001`, `AOS-PROC-001`, `AOS-IPC-001`, `AOS-RECOVERY-001` |
| `P6` | `P6 Evidence & Assurance` | Geração de `Effect Receipt` encadeado (`AOS-EFFECT-001`), ledger *append-only* (`arkhe-os-wormgraph`, WAL + MMR), verificação independente (`verifier_identity != executor_identity`), proveniência assinada, SBOM (`SPDX`/`CycloneDX`) e reprodutibilidade bit-a-bit. | `Arkhe Evidence`, `Arkhe Update`, `AOS-PROVENANCE-001`, `AOS-EVIDENCE-001`, `AOS-EFFECT-001` |
| `P7` | `P7 Arkhe Governance Layer` | Camada soberana de governança em espaço de usuário (`Arkhe Trust Layer`): identificação forte (`Identidade ≠ privilégio`), emissão e validação de capabilities/decisões `AOS-AUTH-001` (`Capacidade ≠ autoridade`), mediação obrigatória no `Arkhe ActionGate` (`Execução ≠ autorização`), revogação monotônica por `revocation_epoch` (`ATK-M01..M12`) e reconciliação `AOS-RECOVERY-001`. | `Arkhe Identity`, `Arkhe Authority`, `Arkhe ActionGate`, `Arkhe Containment`, `AOS-AUTH-001`, `AOS-IDENTITY-BINDING-001` |
| `P8` | `P8 AGI.go e sociedade de agentes` | Camada opcional e estritamente desacoplada de execução cognitiva (`AGI.go Runtime`) e sociedade de agentes, consumidora não soberana subordinada à fronteira `P7`, sem auto-concessão de autoridade, sem acesso direto a efeitos do SO e completamente dispensável para boot, segurança e recuperação (`AGI_RUNTIME=NOT_INTEGRATED`). | `AGI.go Runtime`, `Arkhe Containment`, `AGI-GO-IDENTITY-LINEAGE-001`, `AGI-GO-RESOURCE-GOVERNANCE-001` |
| `P9` | `P9 Aplicações e workloads` | Execução contida de aplicações de usuário, workloads de servidor/borda e adaptadores externos, todos submetidos a `SELinux enforcing`, `cgroups v2` e ao caminho obrigatório de autorização sem bypass. | `Arkhe Containment`, `Arkhe ActionGate`, `AOS-RESOURCE-001` |
| `P10` | `P10 Experiência e interfaces` | Interfaces de linha de comando (CLI), TUI, ambiente gráfico (`ARKHE-LINUX DESKTOP`), integração `ARKHE-LINUX WSL`, painéis de auditoria e fluxos de aprovação humana sem qualquer atalho fora do caminho de autorização. | `Arkhe Identity`, `Arkhe ActionGate`, `Arkhe Evidence`, `AOS-EVENT-001`, `AOS-I20` |
<!-- END: AL-PLANES -->

---

## 5. Os 10 Subsistemas Normativos (`AL-SUB-01..AL-SUB-10`) e o Caminho Obrigatório de Execução

### 5.1 Catálogo dos 10 Subsistemas

Os 10 planos concretizam-se arquiteturalmente em **10 subsistemas disjuntos e auditáveis (`AL-SUB-01..AL-SUB-10`)**, todos com status pré-implementação (`IMPLEMENTATION=NOT_AUTHORIZED`):

<!-- BEGIN: AL-SUBSYSTEMS -->
| ID | # | Subsistema | Plano(s) | Responsabilidade Normativa | Estado Atual |
| --- | --- | --- | --- | --- | --- |
| `AL-SUB-01` | 1 | `Arkhe Boot` | `P1`, `P2` | Medição e verificação da cadeia de inicialização até o espaço de usuário, preparando o terreno para `ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1` (`BOOT_CHAIN=NOT_IMPLEMENTED`). | `NOT_AUTHORIZED` |
| `AL-SUB-02` | 2 | `Arkhe Kernel Policy` | `P3`, `P4` | Perfil de segurança do kernel suportado pela base (`ARKHE-OS / LINUX-KERNEL-SUBSTRATE`) e política MAC única `SELinux enforcing` (sem AppArmor paralelo), `seccomp`, `Landlock` e parâmetros `sysctl` endurecidos. | `NOT_AUTHORIZED` |
| `AL-SUB-03` | 3 | `Arkhe Identity` | `P7`, `P10` | Emissão, vínculo e verificação de identidade de principais (usuários, processos, serviços e agentes) mantendo estritamente `Identidade ≠ privilégio`. | `NOT_AUTHORIZED` |
| `AL-SUB-04` | 4 | `Arkhe Authority` | `P7` | Resolução determinística de capabilities, delegações restritivas, janelas temporais e revogações alinhadas a `AOS-AUTH-001`, mantendo `Capacidade ≠ autoridade`. | `NOT_AUTHORIZED` |
| `AL-SUB-05` | 5 | `Arkhe ActionGate` | `P7`, `P9`, `P10` | Ponto único e obrigatório de mediação *fail-closed* antes de qualquer efeito colateral no sistema operacional ou externo, mantendo `Execução ≠ autorização`. | `NOT_AUTHORIZED` |
| `AL-SUB-06` | 6 | `Arkhe Containment` | `P4`, `P7`, `P8`, `P9` | Isolamento de processos, *sandboxing*, contenção de rede/egresso por padrão, tetos de recursos, quarentena e interrupção emergencial determinística para workloads comuns e agentes cognitivos. | `NOT_AUTHORIZED` |
| `AL-SUB-07` | 7 | `Arkhe Evidence` | `P1`, `P6`, `P10` | Registro estruturado e encadeado de decisões, execuções e `Effect Receipt` (`AOS-EFFECT-001`, `arkhe-os-wormgraph`), além da verificação de proveniência e SBOM. | `NOT_AUTHORIZED` |
| `AL-SUB-08` | 8 | `Arkhe Update` | `P5`, `P6` | Aquisição, verificação criptográfica, validação de proveniência/SBOM e aplicação atômica A/B de atualizações a partir de `packages.arkhe.computer` ou imagens `ARKHE-LINUX EDGE`. | `NOT_IMPLEMENTED` |
| `AL-SUB-09` | 9 | `Arkhe Recovery` | `P2`, `P5`, `P7` | Fluxo independente de diagnóstico, rollback verificado e restauração do sistema operacional via `ARKHE-RECOVERY` (`AOS-RECOVERY-001`), sem dependência de `P8 AGI.go` (`AGI.go Runtime`). | `NOT_AUTHORIZED` |
| `AL-SUB-10` | 10 | `AGI.go Runtime` | `P8` | Runtime cognitivo opcional, isolado em contenção e estritamente subordinado à fronteira `P7` e ao caminho obrigatório de autorização (`AGI_RUNTIME=NOT_INTEGRATED`). | `NOT_AUTHORIZED` |
<!-- END: AL-SUBSYSTEMS -->

### 5.2 Caminho Obrigatório de Autorização e Efeito

Toda ação com efeito colateral no sistema operacional, na rede, no armazenamento persistente ou em recursos externos **deve** atravessar integralmente, sem saltos ou atalhos implícitos, o caminho canônico abaixo:

```text
Principal → Capability → Policy → ActionGate → Containment → Executor → Effect Receipt
```

- **Regra *fail-closed*:** qualquer ausência, expiração, revogação, ambiguidade ou falha de verificação em `Principal`, `Capability`, `Policy`, `ActionGate` ou `Containment` interrompe o fluxo antes de atingir o `Executor`, registrando a recusa em `Arkhe Evidence`.
- **Regra de não-bypass:** nem `AGI.go Runtime` (`P8`), nem aplicações em `P9`, nem interfaces de `P10`, nem serviços administrativos em `P5` podem invocar um `Executor` contornando `Arkhe ActionGate` ou omitindo a emissão de `Effect Receipt`.

---

## 6. Os 12 Invariantes Normativos (`AL-I01..AL-I12`)

Todos os **12 invariantes** abaixo são obrigatórios e verificáveis em modo *fail-closed* sobre a arquitetura da distribuição `ARKHE-LINUX`, constituindo o conjunto canônico fechado consumido por Boot, Governança/MAC e Empacotamento:

<!-- BEGIN: AL-INVARIANTS -->
| ID | Nome do Invariante | Regra Normativa Verificável (*Fail-Closed*) |
| --- | --- | --- |
| `AL-I01` | **Cadeia de boot verificada e *fail-closed*** | Toda inicialização sob `AOS-BOOT-001` e `ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1` parte de `BOOT_VALIDATING` sobre o substrato oficial `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` (kernel LTS suportado pela base `Ubuntu 26.04 LTS` sem fork inicial) e nunca converte falha de UEFI Secure Boot, assinatura de bootloader/kernel, integridade de initramfs/rootfs ou TPM obrigatório em inicialização normal silenciosa; falhas obrigatórias impõem `BOOT_BLOCKED`. |
| `AL-I02` | **Separação estrita entre identidade e autoridade** | Preserva literalmente `Identidade ≠ privilégio` (`ProtocolIdentity != ArkheAuthority`, `grants_arkhe_authority=false` e `grants_external_authority=false`) em todos os planos `P1–P10`; interfaces gráficas, CLI ou TUI (`P10`) apenas apresentam decisões do núcleo e nunca concedem autoridade operacional implícita. |
| `AL-I03` | **Proibição de auto-concessão de autoridade por `P8 AGI.go`** | Preserva literalmente `Capacidade ≠ autoridade`: o runtime `P8 AGI.go` (`AGI.go Runtime`) é consumidor não soberano subordinado à fronteira `P7`; nunca pode emitir decisões `AOS-AUTH-001`, ampliar autoridade por atualização de aprendizado (`M07–M09`), sair de `QUARANTINED` nem aprovar promoção de modelo por iniciativa cognitiva própria. |
| `AL-I04` | **Caminho obrigatório de efeito protegido** | Preserva literalmente `Execução ≠ autorização`: todo efeito protegido no `ARKHE-LINUX` atravessa obrigatoriamente `Principal → Capability → Policy → ActionGate → Containment → Executor → Effect Receipt` (com persistência `INTENT_DURABLE` antes de despacho) sem bypass, sobre raiz imutável somente-leitura verificada. |
| `AL-I05` | **Vereditos *fail-closed* alinhados a `AOS-AUTH-001`** | O `Arkhe ActionGate` adota exatamente o enum fechado de `AOS-AUTH-001` (`ALLOW`, `DENY`, `REQUIRES_HUMAN_APPROVAL`, `INDETERMINATE`, `POLICY_UNAVAILABLE`), exigindo `denial_reason` não vazio e bloqueio imediato de despacho para qualquer decisão distinta de `ALLOW` em todas as 5 variantes oficiais. |
| `AL-I06` | **Revogação efetiva por `revocation_epoch`** | Toda decisão `AOS-AUTH-001` e vinculação `AOS-IDENTITY-BINDING-001` carrega época monotônica de revogação (`revocation_epoch >= 1` / `binding_revocation_epoch >= 1`); o estado `REVOKED` é terminal em `AOS-EFFECT-001`, impede reutilização sem nova autorização distinta e mantém a variante futura `ARKHE-LINUX WSL` segregada da baseline fechada `Ubuntu 24.04.5 LTS` (`ARKHE-WIN11-WSL2-E1-001`, `NXocXGO8Ww4`), preservando que `WSL2` não é sandbox adversarial. |
| `AL-I07` | **Política MAC única `SELinux enforcing` e contenção de workloads** | No perfil `ARKHE-LINUX`, `SELinux enforcing` é a única política MAC ativa (condicionada à homologação prévia da política), sendo estritamente proibido ativar AppArmor em paralelo; workloads e agentes operam sob `Arkhe Containment` com conservação de orçamento `B_descendentes <= B_linhagem` e proibição de artefatos prematuros (`.config`, pipeline ou ISO bootável) enquanto `IMPLEMENTATION=NOT_AUTHORIZED` e `KERNEL_CONFIG=NOT_GENERATED`. |
| `AL-I08` | **Empacotamento `.deb` autenticado e integridade de repositório** | Todo pacote distribuído para `Ubuntu 26.04 LTS` (`x86_64`) usa formato `.deb` (`APT/DPKG`) obtido exclusivamente de repositório autenticado (`packages.arkhe.computer`) com assinatura criptográfica de índices (`InRelease` / `Release.gpg`), chaveiro dedicado via `Signed-By` e verificação de integridade, mantendo `Yocto/OpenEmbedded` exclusivo para `ARKHE-LINUX EDGE` e Android como projeto de integração separado. |
| `AL-I09` | **SBOM obrigatório, proveniência assinada e build reproduzível bit-a-bit** | Toda release e pacote publicado é acompanhado obrigatoriamente de SBOM (`SPDX` ou `CycloneDX`), proveniência criptograficamente assinada e verificação independente bit-a-bit de build reproduzível, preservando neutralidade de hardware/base (`HARDWARE_TARGET=NOT_SELECTED`, `BASE_DISTRIBUTION=PROPOSED`) e a superação formal de `RFC-0001`. |
| `AL-I10` | **Recuperação independente de `P8 AGI.go`** | O ambiente mínimo `ARKHE-RECOVERY` e o plano de recuperação (`P2`/`P5`/`P7`) operam de forma estritamente independente de `P8 AGI.go` (`AGI.go Runtime`), rede e `Arkhe Governance Runtime`; a indisponibilidade, falha ou quarentena de `P8 AGI.go` jamais impede o boot, a autenticação ou a restauração determinística sob `AOS-RECOVERY-001`. |
| `AL-I11` | **Evidência verificável independente e recuperação *fail-closed*** | A conclusão de efeito em `Arkhe Evidence` (`P6`) exige `verifier_identity != executor_identity`, `Effect Receipt` encadeado (`AOS-EFFECT-001`), critérios `C1–C11` para `COMPLETED`, `F1–F7` para `FAILED`, `blind_retry_attempted=false`, preservação estrita de `PARTIAL != FAILED` e honestidade epistêmica (`AOS-I20`) sobre `crates/arkhe-iso/src/builder.rs` como gerador apenas de volume ISO 9660 mínimo não-bootável. |
| `AL-I12` | **Anti-rollback monotônico, governança de chaves e travas *fail-closed*** | Toda rotação de chaves, cadeia de boot (`dbx`/SBAT/contador TPM NV) e atualização autenticada (`Valid-Until` e monotonicidade de versão/epoch) impõe proteção anti-rollback contra downgrade/replay/freeze; nenhuma das 12 travas de não-autorização (`AL-L01..AL-L12` nem `ARCHITECTURE=SPECIFIED_DRAFT`..`FREEZE=NOT_AUTHORIZED`) pode ser removida ou relaxada sem o fechamento formal dos 10 bloqueios (`AL-B01..AL-B10`). |
<!-- END: AL-INVARIANTS -->

---

## 7. Modelo de Ameaças — 14 Vetores (`AL-T01..AL-T14`)

A tabela abaixo enumera os **14 vetores de ameaça** priorizados para a distribuição `ARKHE-LINUX` segundo STRIDE e suas mitigações arquiteturais obrigatórias:

<!-- BEGIN: AL-THREATS -->
| ID | Categoria STRIDE | Vetor de Ameaça | Superfície / Planos | Mitigação Arquitetural Obrigatória (*Fail-Closed*) |
| --- | --- | --- | --- | --- |
| `AL-T01` | Tampering | **Adulteração da cadeia de boot (*bootkit* / kernel / `initramfs` modificado)** | `P1`, `P2` (`Arkhe Boot`) | Verificação criptográfica e medição contínua especificadas em `ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1` (`AOS-BOOT-001`), recusa *fail-closed* (`AL-I01`) e fallback controlado para `ARKHE-RECOVERY`. |
| `AL-T02` | Tampering | **Conflito de MAC (AppArmor paralelo / SELinux permissivo) ou adulteração da raiz** | `P3`, `P4` (`Arkhe Kernel Policy`) | Imposição de `SELinux enforcing` como política MAC única (após homologação), proibição estrita de AppArmor em paralelo e raiz imutável somente-leitura verificada (`AL-I04`, `AL-I07`). |
| `AL-T03` | Elevation of Privilege | **Escalação de privilégio a partir de identidade autenticada** | `P7` (`Arkhe Identity`, `Arkhe Authority`) | Aplicação estrita de `Identidade ≠ privilégio`, capabilities mínimas com escopo fechado, delegação somente restritiva e revogação monotônica por `revocation_epoch` (`AOS-AUTH-001`, `AL-I02`, `AL-I06`). |
| `AL-T04` | Spoofing / Bypass | **Bypass do `Arkhe ActionGate` ou uso enganoso de `arkhe-iso` como mídia bootável** | `P5`, `P6`, `P7`, `P10` | Interposição obrigatória do caminho `Principal → Capability → Policy → ActionGate → Containment → Executor → Effect Receipt` (`AL-I04`, `AL-I05`) e correção epistêmica de `docs/PC_INSTALLATION.md` com `BOOTABLE_ISO=NOT_IMPLEMENTED` (`AL-I11`). |
| `AL-T05` | Elevation of Privilege | **Abuso de capacidade cognitiva, sequestro de `AGI.go Runtime` ou privilégio implícito de UI** | `P7`, `P8`, `P10` (`AGI.go Runtime`, `Arkhe Containment`) | Separação `Capacidade ≠ autoridade`, execução estritamente contida em `P8` sem auto-concessão de autoridade, separação entre apresentação (`P10`) e autoridade (`P7`), e independência total do SO frente à AGI (`AL-I02`, `AL-I03`, `AL-I10`). |
| `AL-T06` | Elevation of Privilege | **Escape de contenção, abuso de IPC ou movimento lateral entre workloads** | `P3`, `P4`, `P7`, `P9` (`Arkhe Containment`) | Defesa em profundidade combinando `SELinux enforcing`, `namespaces`, `cgroups v2`, `seccomp`, `Landlock` e mediação de rede/IPC (`AOS-IPC-001`, `AOS-EGRESS-001`, `AL-I07`). |
| `AL-T07` | Spoofing / Tampering | **Comprometimento da cadeia de suprimentos de pacotes `.deb` ou imagens** | `P5`, `P6` (`packages.arkhe.computer`, `Arkhe Update`) | Assinatura criptográfica obrigatória de pacotes e metadados (`AL-I08`), SBOM (`SPDX`/`CycloneDX`), proveniência assinada e build reproduzível verificado bit-a-bit antes de promoção (`AL-I09`). |
| `AL-T08` | Tampering / Repudiation | **Ataque de *downgrade* ou atualização parcial corrompida** | `P1`, `P2`, `P5` (`Arkhe Update`) | Verificação monotônica de versão/época, aplicação atômica A/B com verificação prévia de integridade, anti-rollback e rollback automático em falha de inicialização (`AL-I12`). |
| `AL-T09` | Repudiation / Tampering | **Adulteração, truncamento ou supressão de evidências e recibos** | `P6` (`Arkhe Evidence`) | Ledger *append-only* (`arkhe-os-wormgraph`, MMR) com encadeamento criptográfico de `Effect Receipt` (`AOS-EFFECT-001`), verificação independente (`verifier_identity != executor_identity`), proteção por política MAC e recusa *fail-closed* sob falha de registro (`AL-I11`). |
| `AL-T10` | Denial of Service | **Indisponibilidade ou sabotagem do ambiente de recuperação (`ARKHE-RECOVERY`)** | `P2`, `P5`, `P7` (`Arkhe Recovery`, `ARKHE-RECOVERY`) | Isolamento estrutural da variante `ARKHE-RECOVERY`, independência completa de `P8 AGI.go` (`AGI.go Runtime`) e verificação de integridade própria antes da execução (`AL-I10`). |
| `AL-T11` | Elevation of Privilege | **Confusão de fronteira de confiança sob WSL ou contaminação de `NXocXGO8Ww4`** | `P4`, `P9`, `P10` (`ARKHE-LINUX WSL`) | Declaração explícita de que `WSL2` não é sandbox adversarial, proibição de reivindicar atestação de boot físico sob WSL e segregação total da baseline `Ubuntu 24.04.5 LTS` (`ARKHE-WIN11-WSL2-E1-001`, `AL-I06`). |
| `AL-T12` | Tampering | **Divergência não governada entre variantes ou builds embarcados (`Yocto/OpenEmbedded`)** | `P5`, `P6` (`ARKHE-LINUX EDGE`) | Restrição de `Yocto/OpenEmbedded` exclusivamente à variante `ARKHE-LINUX EDGE`, receitas fixadas por hash, SBOM completo e paridade estrita dos invariantes `AL-I01..AL-I12` entre as 5 variantes (`AL-I08`, `AL-I09`). |
| `AL-T13` | Denial of Service / Tampering | **Exaustão de recursos (DoS) ou congelamento prematuro de base/hardware (`RFC-0001`)** | `P1`, `P3`, `P4`, `P5`, `P7` (`systemd`, `Arkhe Containment`) | Cotas rígidas via `cgroups v2` e `systemd` com recusa *fail-closed* (`AL-I07`), superação formal de `RFC-0001` e manutenção de `HARDWARE_TARGET=NOT_SELECTED` (`AL-I09`). |
| `AL-T14` | Repudiation | **Falsa homologação, remoção silenciosa de travas ou implementação prematura** | Governança (`P6`, `P7`, `P10`) | Manutenção literal das travas de não-autorização (`AL-L01..AL-L12`), bloqueios `AL-B01..AL-B10` e testes consumidores automatizados *fail-closed* que rejeitam promoção sem evidência (`AL-I12`). |
<!-- END: AL-THREATS -->

---

## 8. Política de Construção Reproduzível e Cadeia de Suprimentos

A política de construção da distribuição Arkhe Linux estabelece requisitos rigorosos que **devem** ser satisfeitos antes que `BUILD_PIPELINE`, `REPRODUCIBLE_BUILD` ou `SBOM` possam mudar de estado:

1. **Determinismo e reprodutibilidade verificável:** todo pacote `.deb` publicado em `packages.arkhe.computer` e toda imagem gerada para `ARKHE-LINUX EDGE` via `Yocto/OpenEmbedded` devem ser construídos em ambiente isolado com entradas fixadas por digest criptográfico, *timestamps* normalizados (`SOURCE_DATE_EPOCH`) e verificação independente de reprodutibilidade bit-a-bit (ou diff estrutural formalmente justificado e assinado quando aplicável).
2. **SBOM obrigatório (`SPDX` e `CycloneDX`):** toda entrega compilada deve emitir inventário completo de componentes, dependências transitivas, versões e licenças nos formatos padronizados **`SPDX`** e **`CycloneDX`**.
3. **Assinaturas e proveniência verificável:** artefatos, índices de repositório `APT/DPKG`, imagens `ARKHE-LINUX EDGE` e metadados de build exigem assinatura criptográfica verificável com chaves sob custódia formal e registro de proveniência auditável vinculando código-fonte, toolchain, parâmetros de build e resultado.
4. **Estado atual estrito (*fail-closed*):** nenhum pipeline de build, imagem ISO, instalador, `.config` ou SBOM foi construído nesta fase; vigoram integralmente `BUILD_PIPELINE=NOT_IMPLEMENTED`, `REPRODUCIBLE_BUILD=NOT_VERIFIED`, `SBOM=NOT_GENERATED`, `KERNEL_CONFIG=NOT_GENERATED` e `BOOTABLE_ISO=NOT_IMPLEMENTED`.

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
| `F5` | **Integração isolada do `AGI.go Runtime`** | Integração opcional e estritamente contida do plano `P8` (`AGI.go Runtime`), provando que a remoção ou quarentena da AGI não afeta boot, segurança ou recuperação. | Evidência empírica de contenção *fail-closed* e preservação de `AL-I01..AL-I12`. |
| `F6` | **Homologação de segurança e freeze controlado** | Auditoria independente de segurança, verificação completa dos 14 vetores `AL-T01..AL-T14`, fechamento de todos os bloqueios `AL-B01..AL-B10` e decisão formal de freeze. | Emissão de relatório de homologação verificável autorizando a remoção controlada das travas de não-autorização. |

### 9.1 Estado dos Contratos F0 Materializados e Próximos Passos Recomendados

- O documento **`ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1`** — inicialmente previsto como próximo passo após o rascunho desta arquitetura — **já se encontra materializado em rascunho normativo (`SPECIFIED_DRAFT`) e indexado na Seção 12**, juntamente com **`ADR-ARKHE-LINUX-BASE-DISTRIBUTION-001`**, os artefatos complementares de Boot e Segurança **`ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1`**, **`ARKHE-LINUX-BOOT-RIM-v0.1.schema.json`**, **`ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1`**, **`ARKHE-LINUX-KEY-CEREMONY-AND-UKI-PROFILE-v0.1`**, os **5 contratos DNS + 3 schemas Draft 2020-12**, **`ARKHE-LINUX-GOVERNANCE-AND-MAC-POLICY-CONTRACT-v0.1`**, **`ARKHE-LINUX-PACKAGING-AND-SUPPLY-CHAIN-CONTRACT-v0.1`**, **`ARKHE-LINUX-UPDATE-AND-RECOVERY-CONTRACT-v0.1`** e **`ARKHE-LINUX-VARIANTS-EDGE-WSL-CONTRACT-v0.1`** (todos preservando `IMPLEMENTATION=NOT_AUTHORIZED` e `FREEZE=NOT_AUTHORIZED`).
- Os **próximos passos recomendados** para fechamento das Fases `F0`/`F1` (antes de qualquer destravamento de implementação ou congelamento) são: fechar formalmente a matriz de hardware alvo (`HARDWARE_TARGET=NOT_SELECTED`, `AL-B01`, com o registro decisório `Ubuntu 26.04 LTS` consolidado em `§2.1` e em `ADR-ARKHE-LINUX-BASE-DISTRIBUTION-001`), concluir os documentos pré-implementação do kernel (`KDOC-01..KDOC-16`, `AL-B02`), congelar o perfil TPM/PCR `x86_64` (`AL-B03`) e homologar a política MAC única `SELinux enforcing` (`AL-B04`), preservando `BASE_DISTRIBUTION=PROPOSED`, `KERNEL_BASELINE=NOT_FROZEN`, `IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED` e o espelho atualizado em `docs/contracts/arkhe-linux-baseline-status-v0.1.json`.

---

## 10. Os 10 Bloqueios Explícitos para Promoção (`AL-B01..AL-B10`)

Enquanto qualquer um dos **10 bloqueios explícitos** abaixo permanecer aberto (`BLOCKED`), é estritamente proibido autorizar implementação operacional (`IMPLEMENTATION=NOT_AUTHORIZED`) ou congelamento de baseline (`FREEZE=NOT_AUTHORIZED`):

<!-- BEGIN: AL-BLOCKERS -->
| ID | Bloqueio para Promoção | Critério Objetivo de Fechamento | Dependências | Status |
| --- | --- | --- | --- | --- |
| `AL-B01` | **Matriz de hardware, arquiteturas e ADR da base upstream não fechados** | Formalizar requisitos mínimos de hardware (`x86_64`, futura `ARM64`, pesquisa `RISC-V`, TPM, IOMMU, UEFI) e encerrar critérios formais de congelamento da base `Ubuntu 26.04 LTS` (registro decisório consolidado em `§2.1` e formalizado no ADR versionado `docs/contracts/ADR-ARKHE-LINUX-BASE-DISTRIBUTION-001.md` superando `RFC-0001` / `ADR-0003`). | `AL-I09`, `KDOC-01` | `BLOCKED` |
| `AL-B02` | **Contrato de integridade de boot e documentos pré-implementação do kernel não concluídos** | Aprovar `ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1` cobrindo `P1`, `P2` e transição para `ARKHE-RECOVERY`, e concluir `KDOC-01..KDOC-16` / `AK-PD-01..AK-PD-15`. | `P1`, `P2`, `AL-I01` | `BLOCKED` |
| `AL-B03` | **Base `Ubuntu 26.04 LTS`, linha de kernel e raiz de confiança não congeladas** | Congelar formalmente versão exata, política de suporte do kernel sem fork inicial (`KERNEL_BASELINE=NOT_FROZEN`) e perfil de firmware/medição (`AOS-HW-001`, `AOS-BOOT-001`). | `P1`, `P3`, `AL-L08` | `BLOCKED` |
| `AL-B04` | **Política MAC `SELinux enforcing` e pipeline de build reproduzível não homologados** | Homologar integralmente a política única `SELinux enforcing` (com AppArmor desativado) e validar toolchain fixada, `SOURCE_DATE_EPOCH` e build reproduzível bit-a-bit antes de destravar `BUILD_PIPELINE=NOT_IMPLEMENTED`. | `P4`, `P6`, `AL-I07`, `AL-I09` | `BLOCKED` |
| `AL-B05` | **Governança Arkhe no SO e construtor real de mídia ISO/imagem bootável não validados** | Fechar contratos e integração de `Arkhe Identity`, `Arkhe Authority`, `Arkhe ActionGate`, `Arkhe Containment` e `Arkhe Evidence` (`ARKHE_GOVERNANCE=NOT_IMPLEMENTED`) e especificar geração real de imagem bootável separada do volume ISO 9660 mínimo de `crates/arkhe-iso/src/builder.rs`. | `P6`, `P7`, `AL-L05`, `AL-I04`, `AL-I11` | `BLOCKED` |
| `AL-B06` | **Repositório `packages.arkhe.computer`, chaves de assinatura e trilha `EDGE` não implantados** | Fechar hierarquia de chaves, rotação/revogação, infraestrutura `.deb` (`APT/DPKG`) e trilha `Yocto/OpenEmbedded` exclusiva para `ARKHE-LINUX EDGE` (`PACKAGE_REPO=NOT_PROVISIONED`). | `P5`, `P6`, `AL-I08`, `AOS-AUTH-001` | `BLOCKED` |
| `AL-B07` | **SBOM (`SPDX`/`CycloneDX`), proveniência assinada e paridade das 5 variantes não verificados** | Gerar e verificar independentemente SBOM completo nos dois formatos, assinaturas de proveniência (`SBOM=NOT_GENERATED`, `REPRODUCIBLE_BUILD=NOT_VERIFIED`) e testes de paridade para `DESKTOP`, `SERVER`, `WSL`, `EDGE` e `ARKHE-RECOVERY`. | `P6`, `P9`, `AL-I08`, `AL-I09` | `BLOCKED` |
| `AL-B08` | **Fronteira da variante `WSL` (`NXocXGO8Ww4`) e mecanismo de atualização/recovery não validados** | Formalizar isolamento entre `ARKHE-LINUX WSL` e a baseline `Ubuntu 24.04.5 LTS` (`ARKHE-WIN11-WSL2-E1-001`) e demonstrar atualização assinada, anti-downgrade, rollback automático e `ARKHE-RECOVERY` sem dependência da AGI. | `P5`, `P8`, `AL-I06`, `AL-I10`, `AL-I12` | `BLOCKED` |
| `AL-B09` | **Isolamento de `AGI.go Runtime` e máquina de estados A/B não verificados empiricamente** | Executar testes adversariais comprovando operação segura e recuperação com `AGI.go Runtime` ausente ou em quarentena (`AGI_RUNTIME=NOT_INTEGRATED`) e validação da máquina de estados A/B sob `AOS-RECOVERY-001`. | `P4`, `P7`, `P8`, `AL-I03`, `AL-I10` | `BLOCKED` |
| `AL-B10` | **Homologação independente de segurança e reprodução (`G11–G12`) não estabelecidas** | Concluir auditoria independente sobre os 14 vetores `AL-T01..AL-T14`, validação completa dos 12 invariantes `AL-I01..AL-I12` e relatório reproduzível sob `AOS-I20` (`SECURITY_HOMOLOGATION=NOT_ESTABLISHED`, `HOMOLOGATION=NOT_ESTABLISHED`). | `AL-B01..AL-B09`, Gates `G0–G12` | `BLOCKED` |
<!-- END: AL-BLOCKERS -->

---

## 11. Reconciliação Documental Obrigatória (`RFC-0001`, `PC_INSTALLATION.md` e Auditoria Baseline `rafael-arkhe/arkhe-os@be35fb4`)

A auditoria baseline registrada em `rafael-arkhe/arkhe-os@be35fb4` (e refletida no manifesto auxiliar `docs/contracts/arkhe-linux-baseline-status-v0.1.json`) identificou duas divergências documentais que ficam formalmente reconciliadas por este contrato sem flexibilizar nenhuma trava de não-autorização:

1. **Superação de `docs/rfcs/RFC-0001-ArkheOS-Distro.md`:** o documento `RFC-0001-ArkheOS-Distro.md` passa a ser tratado como **rascunho histórico superado** por `docs/contracts/ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1.md`. Suas escolhas preliminares (incluindo a adoção de `Debian 13 (Trixie)` em `ADR-0003`, o cronograma de ISO bootável, o perfil federado `Bridge` e a denominação divergente de camadas de kernel frente a `ARKHE-OS / LINUX-KERNEL-SUBSTRATE`) **não** constituem decisão congelada nem autorização de implementação (`AL-I09`, `BASE_DISTRIBUTION=PROPOSED`, `KERNEL_BASELINE=NOT_FROZEN`, `IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED`).
2. **Correção Epistêmica da Seção 3 de `docs/PC_INSTALLATION.md` frente a `crates/arkhe-iso/src/builder.rs`:** conforme verificado diretamente em `crates/arkhe-iso/src/builder.rs`, `IsoBuilder::build()` grava apenas um **volume ISO 9660 mínimo não-bootável** (21 setores com PVD, terminador, diretório raiz e tabelas de caminho, sem bootloader Limine/GRUB, sem kernel, sem initramfs e sem rootfs). Portanto, a Seção 3 de `docs/PC_INSTALLATION.md` explicita que `arkhe-iso` gera um volume ISO 9660 **não-bootável** e que `BUILD_PIPELINE=NOT_IMPLEMENTED`, `BOOT_CHAIN=NOT_IMPLEMENTED`, `BOOTABLE_ISO=NOT_IMPLEMENTED` e `IMPLEMENTATION=NOT_AUTHORIZED` permanecem vigentes (`AL-I11`).

---

## 12. Índice Normativo dos Contratos Filhos e ADR (`ARKHE-LINUX` — ADR da Base, Boot + RIM + PCR Profile + Cerimônia de Chaves/UKI, 5 DNS + 3 Schemas, Governança/MAC, Empacotamento, Atualização/Recovery e Variantes `EDGE`/`WSL`)

Este documento atua como especificação-raiz da distribuição `ARKHE-LINUX` na Fase `F0` (incluindo o registro decisório da base `Ubuntu 26.04 LTS` em `§2.1` e o ADR dedicado `ADR-ARKHE-LINUX-BASE-DISTRIBUTION-001`), subordinando e indexando o ADR da distribuição base e os contratos filhos normativos abaixo em sincronia com `docs/contracts/arkhe-linux-baseline-status-v0.1.json` (todos preservando `IMPLEMENTATION=NOT_AUTHORIZED` e `FREEZE=NOT_AUTHORIZED` até fechamento dos respectivos bloqueios):

<!-- BEGIN: AL-CHILD-CONTRACTS -->
| Domínio | Identificador do Contrato Filho | Caminho Canônico | Artefato JSON / Vínculo Associado |
| --- | --- | --- | --- |
| **ADR — Distribuição Base (`F0`, `AL-B01`)** | `ADR-ARKHE-LINUX-BASE-DISTRIBUTION-001` | `docs/contracts/ADR-ARKHE-LINUX-BASE-DISTRIBUTION-001.md` | `docs/contracts/arkhe-linux-baseline-status-v0.1.json`; supera `ADR-0003` em `docs/rfcs/RFC-0001-ArkheOS-Distro.md`; `tests/test_arkhe_linux_distribution_architecture.py` |
| **Boot e Hardware (`P1`, `P2`)** | `ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1` | `docs/contracts/ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.md` | `docs/contracts/arkhe-linux-hardware-boot-matrix-v0.1.json`; `docs/contracts/ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1.md`; `docs/contracts/ARKHE-LINUX-BOOT-RIM-v0.1.schema.json`; `docs/contracts/ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1.md` |
| **Boot RIM — Manifesto de Referência (`P1`, `P2`, `P6`)** | `ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1` | `docs/contracts/ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1.md` | `docs/contracts/ARKHE-LINUX-BOOT-RIM-v0.1.schema.json`; `tests/test_arkhe_linux_boot_rim_contract.py` |
| **Cerimônia de Chaves e Perfil UKI (`P1`, `P2`, `P6`)** | `ARKHE-LINUX-KEY-CEREMONY-AND-UKI-PROFILE-v0.1` | `docs/contracts/ARKHE-LINUX-KEY-CEREMONY-AND-UKI-PROFILE-v0.1.md` | `docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.md` (*read-only*); `docs/contracts/ARKHE-LINUX-BOOT-RIM-v0.1.schema.json`; `tests/test_arkhe_linux_boot_integrity_contract.py` |
| **DNS 1/5 — Protocolos e Resolvedor (`P4`, `P5`)** | `ARKHE-LINUX-DNS-PROTOCOL-CATALOG-AND-SECURE-RESOLVER-v0.1` | `docs/contracts/ARKHE-LINUX-DNS-PROTOCOL-CATALOG-AND-SECURE-RESOLVER-v0.1.md` | `tests/test_arkhe_linux_dns_protocol_catalog_and_secure_resolver.py` |
| **DNS 2/5 — Política de Egresso (`P4`, `P5`)** | `ARKHE-LINUX-DNS-EGRESS-POLICY-v0.1` | `docs/contracts/ARKHE-LINUX-DNS-EGRESS-POLICY-v0.1.md` | `docs/contracts/ARKHE-LINUX-DNS-EGRESS-POLICY-PROPOSAL-v0.1.schema.json`; `tests/test_arkhe_linux_dns_egress_policy.py` |
| **DNS 3/5 — Inventário de Rede do Host (`P4`, `P5`)** | `ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1` | `docs/contracts/ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1.md` | `docs/contracts/ARKHE-LINUX-DNS-HOST-NETWORK-INVENTORY-v0.1.schema.json`; `tests/test_arkhe_linux_dns_host_network_inventory.py` |
| **DNS 4/5 — Perfil de Implementação (`P4`, `P5`)** | `ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1` | `docs/contracts/ARKHE-LINUX-DNS-IMPLEMENTATION-PROFILE-v0.1.md` | `tests/test_arkhe_linux_dns_implementation_profile.py` |
| **DNS 5/5 — Plano de Validação em VM (`P4`, `P6`)** | `ARKHE-LINUX-DNS-VALIDATION-PLAN-v0.1` | `docs/contracts/ARKHE-LINUX-DNS-VALIDATION-PLAN-v0.1.md` | `docs/contracts/ARKHE-LINUX-DNS-VALIDATION-MANIFEST-v0.1.schema.json`; `tests/test_arkhe_linux_dns_validation_plan.py` |
| **Governança `P7`/`P8` e Política MAC (`P3`, `P4`, `P7`, `P8`)** | `ARKHE-LINUX-GOVERNANCE-AND-MAC-POLICY-CONTRACT-v0.1` | `docs/contracts/ARKHE-LINUX-GOVERNANCE-AND-MAC-POLICY-CONTRACT-v0.1.md` | `docs/contracts/arkhe-linux-governance-mac-bridge-v0.1.json` |
| **Empacotamento, Repositório APT e Supply Chain (`P5`, `P6`)** | `ARKHE-LINUX-PACKAGING-AND-SUPPLY-CHAIN-CONTRACT-v0.1` | `docs/contracts/ARKHE-LINUX-PACKAGING-AND-SUPPLY-CHAIN-CONTRACT-v0.1.md` | Consolida `#562`/`#566`; `tests/test_arkhe_linux_packaging_supply_chain_contract.py` |
| **Atualização Atômica A/B e Recuperação Independente (`P2`, `P5`, `P6`, `P7`)** | `ARKHE-LINUX-UPDATE-AND-RECOVERY-CONTRACT-v0.1` | `docs/contracts/ARKHE-LINUX-UPDATE-AND-RECOVERY-CONTRACT-v0.1.md` | `docs/contracts/AOS-RECOVERY-001.schema.json` (*read-only*); cobre `AL-B08`/`AL-B09`; `tests/test_arkhe_linux_update_recovery_contract.py` |
| **Isolamento das Variantes `EDGE` e `WSL` (`P4`, `P5`, `P6`, `P7`, `P8`, `P9`, `P10`)** | `ARKHE-LINUX-VARIANTS-EDGE-WSL-CONTRACT-v0.1` | `docs/contracts/ARKHE-LINUX-VARIANTS-EDGE-WSL-CONTRACT-v0.1.md` | Paridade cruzada com `ARKHE-LINUX-UPDATE-AND-RECOVERY-CONTRACT-v0.1.md`; cobre `AL-B06`/`AL-B07`/`AL-B08`/`AL-B09`; `tests/test_arkhe_linux_variants_edge_wsl_contract.py` |
<!-- END: AL-CHILD-CONTRACTS -->

### 12.1 Artefatos Normativos de Boot (`P1`, `P2`) em Rascunho (`SPECIFIED_DRAFT`)

| Identificador | Caminho Canônico | Papel Normativo | Estado / Travas Vigentes |
| --- | --- | --- | --- |
| `ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1` | `docs/contracts/ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1.md` | Manifesto de Integridade de Referência (RIM) para cadeia UKI, replay `Event Log` TPM 2.0 `SHA-256` e verificação de `Quote` (`nonce` + `AK`). | `SPECIFIED_DRAFT`, `TPM_PROFILE=NOT_FROZEN`, `IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED` |
| `ARKHE-LINUX-BOOT-RIM-v0.1.schema.json` | `docs/contracts/ARKHE-LINUX-BOOT-RIM-v0.1.schema.json` | JSON Schema Draft 2020-12 fechado (`additionalProperties: false`) do Boot RIM e dos 19 campos de evidência (`SHA-256`, 5 chaves, 9 estados). | `SPECIFIED_DRAFT`, `TPM_PROFILE=NOT_FROZEN`, `IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED` |
| `ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1` | `docs/contracts/ARKHE-BOOT-PCR-PROFILE-x86_64-v0.1.md` | Perfil normativo candidato TCG PC Client `SHA-256` para `x86_64` (`PCR 0..7`, `PCR 11`, `PCR 14`, localidades `0x00^32`, proibição de `SHA-1` e critérios de congelamento). | `PCR_PROFILE=SPECIFIED_DRAFT`, `TPM_PROFILE=NOT_FROZEN`, `ATTESTATION=NOT_IMPLEMENTED`, `IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED` |
| `ARKHE-LINUX-KEY-CEREMONY-AND-UKI-PROFILE-v0.1` | `docs/contracts/ARKHE-LINUX-KEY-CEREMONY-AND-UKI-PROFILE-v0.1.md` | Perfil normativo de cerimônia offline/HSM, custódia, quórum, rotação e revogação (`dbx`/SBAT) das 5 chaves alinhado *read-only* a `AOS-PQC-TRANSITION-POLICY-v0.1` e perfil técnico PE/COFF da UKI vinculado a `ARKHE-LINUX-BOOT-RIM-v0.1.schema.json`. | `KEY_CEREMONY=NOT_EXECUTED`, `TRUST_ANCHORS=NOT_SELECTED`, `UKI_PROFILE=SPECIFIED_DRAFT`, `KERNEL_CONFIG=NOT_GENERATED`, `ISO=NOT_GENERATED`, `IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED` |

---

## 13. Crosswalk de Planos e Invariantes F0

Para eliminar ambiguidade interpretativa entre a taxonomia canônica unificada da distribuição (`P1–P10` e conjunto fechado `AL-I01..AL-I12`) e as convenções específicas dos contratos filhos indexados na Seção 12 (preservando integralmente `IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED` e o status somente leitura dos contratos derivados), as tabelas abaixo estabelecem o *crosswalk* normativo F0, espelhado em `docs/contracts/arkhe-linux-baseline-status-v0.1.json` (`f0_taxonomy_crosswalk`).

### 13.1 Crosswalk de Planos (`P7`, `P8`, `P9`)

<!-- BEGIN: AL-PLANE-CROSSWALK -->
| Plano Raiz (Canônico) | Nome na Arquitetura Raiz | `ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.md` | `arkhe-linux-governance-mac-bridge-v0.1.json` | `ARKHE-LINUX-GOVERNANCE-AND-MAC-POLICY-CONTRACT-v0.1.md` | Regra Normativa de Equivalência |
| --- | --- | --- | --- | --- | --- |
| `P7` | `P7 Arkhe Governance Layer` | Evidência de boot vinculada a `AOS-BOOT-001`, `AOS-HW-001` e `P6`/`P7`. | `P7_ARKHE_TRUST_LAYER` (agrega governança/confiança: `Arkhe Identity`, `Arkhe Authority`, `Arkhe ActionGate`, `Arkhe Effect Ledger`, `Arkhe Containment`, `Arkhe Recovery Manager` e `Arkhe Evidence`, abrangendo `P4`, `P5`, `P6` e `P7` da raiz). | `P7` interno = *Plano de Memória e Contexto* (`M19–M21`, domínio `arkhe_p7_memory_ctx_t`, fronteira cognitiva subordinada a `P7`/`P8` na raiz). | Na leitura entre contratos F0, `P7_ARKHE_TRUST_LAYER` no bridge mapeia para `P7 Arkhe Governance Layer` (com vínculos em `P4–P6`); `P7` (`M19–M21`) no contrato MAC designa o domínio interno de memória/contexto, sempre subordinado a `P7 Arkhe Governance Layer`. |
| `P8` | `P8 AGI.go e sociedade de agentes` | `P8 AGI.go` designa o runtime cognitivo opcional `AGI.go Runtime` (`ARKHE-RECOVERY` permanece independente de `P8 AGI.go`). | `P8_AGI_GO_RUNTIME` / `P8 AGI.go` (`AL-SUB-10`) designa o runtime cognitivo opcional `AGI.go Runtime`, estritamente subordinado a `P7_ARKHE_TRUST_LAYER`. | `P8` interno = *Plano de Ferramentas e Conectividade* (`M22–M24`, domínios `arkhe_p8_tool_exec_t` e `arkhe_p8_egress_proxy_t`, subordinado a `P7`/`P4` na raiz). | Toda ocorrência de `P8 AGI.go` ou `P8_AGI_GO_RUNTIME` nos contratos filhos de Boot e Bridge está alinhada 1-para-1 com **`P8`** (`P8 AGI.go e sociedade de agentes`); no contrato MAC, `P8` (`M22–M24`) designa a fronteira de ferramentas e egresso mediada por `P7`/`P4`. |
| `P9` | `P9 Aplicações e workloads` | Sem renumeração; workloads de usuário permanecem isolados da cadeia de boot (`P1`/`P2`). | Workloads e aplicações permanecem fora da fronteira de autoridade `P7_ARKHE_TRUST_LAYER`. | `P9` interno = *Contenção* (`arkhe_quarantine_t` / `ARKHE-MOD-07`), que na arquitetura raiz integra `Arkhe Containment` (`P4` e `P3`). | `P9` na arquitetura raiz designa `P9 Aplicações e workloads`; referências a `P9` como domínio de quarentena (`arkhe_quarantine_t`) no contrato MAC mapeiam para `Arkhe Containment` (`P4`/`P3`) na raiz. |
<!-- END: AL-PLANE-CROSSWALK -->

### 13.2 Crosswalk de Invariantes (`AL-I01..AL-I12` + Locais de Empacotamento `AL-PKG-I01`, `AL-PKG-I02`)

<!-- BEGIN: AL-INVARIANT-CROSSWALK -->
| ID | Título na Arquitetura Raiz | Vínculo nos Contratos Filhos F0 | Equivalente Canônico na Arquitetura Raiz | Status de Reconciliação |
| --- | --- | --- | --- | --- |
| `AL-I01` | Cadeia de boot verificada e fail-closed | `ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.md` (§6.3): *Cadeia de boot verificada e fail-closed*. | `AL-I01` | `UNIFIED_ALIGNED` |
| `AL-I02` | Separação estrita entre identidade e autoridade | `arkhe-linux-governance-mac-bridge-v0.1.json`: *Separação estrita entre identidade e autoridade*. | `AL-I02` | `UNIFIED_ALIGNED` |
| `AL-I03` | Proibição de auto-concessão de autoridade por P8 AGI.go | `arkhe-linux-governance-mac-bridge-v0.1.json`: *Proibição de auto-concessão de autoridade por P8 AGI.go*. | `AL-I03` | `UNIFIED_ALIGNED` |
| `AL-I04` | Caminho obrigatório de efeito protegido | `arkhe-linux-governance-mac-bridge-v0.1.json`: *Caminho obrigatório de efeito protegido*. | `AL-I04` | `UNIFIED_ALIGNED` |
| `AL-I05` | Vereditos fail-closed alinhados a AOS-AUTH-001 | `arkhe-linux-governance-mac-bridge-v0.1.json`: *Vereditos fail-closed alinhados a AOS-AUTH-001*. | `AL-I05` | `UNIFIED_ALIGNED` |
| `AL-I06` | Revogação efetiva por revocation_epoch | `arkhe-linux-governance-mac-bridge-v0.1.json`: *Revogação efetiva por revocation_epoch*. | `AL-I06` | `UNIFIED_ALIGNED` |
| `AL-I07` | Política MAC única SELinux enforcing e contenção de workloads | `arkhe-linux-governance-mac-bridge-v0.1.json`: *Política MAC única SELinux enforcing e contenção de workloads*. | `AL-I07` | `UNIFIED_ALIGNED` |
| `AL-I08` | Empacotamento .deb autenticado e integridade de repositório | `ARKHE-LINUX-PACKAGING-AND-SUPPLY-CHAIN-CONTRACT-v0.1.md`: *Pacotes `.deb` (`APT/DPKG`) de repositório autenticado `packages.arkhe.computer`*. | `AL-I08` | `UNIFIED_ALIGNED` |
| `AL-I09` | SBOM obrigatório, proveniência assinada e build reproduzível bit-a-bit | `ARKHE-LINUX-PACKAGING-AND-SUPPLY-CHAIN-CONTRACT-v0.1.md`: *SBOM (`SPDX`/`CycloneDX`), proveniência assinada e build reproduzível bit-a-bit*. | `AL-I09` | `UNIFIED_ALIGNED` |
| `AL-I10` | Recuperação independente de P8 AGI.go | `ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.md` (§6.3): *Recuperação independente de `P8 AGI.go`*. | `AL-I10` | `UNIFIED_ALIGNED` |
| `AL-I11` | Evidência verificável independente e recuperação fail-closed | `arkhe-linux-governance-mac-bridge-v0.1.json`: *Evidência verificável independente e recuperação fail-closed*. | `AL-I11` | `UNIFIED_ALIGNED` |
| `AL-I12` | Anti-rollback monotônico, governança de chaves e travas fail-closed | `ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.md` (§6.3): *Anti-rollback monotônico e governança de chaves*; `ARKHE-LINUX-PACKAGING-AND-SUPPLY-CHAIN-CONTRACT-v0.1.md`: *Atualizações autenticadas e bloqueio de downgrade/replay/freeze*. | `AL-I12` | `UNIFIED_ALIGNED` |
| `AL-PKG-I01` | *Invariante local de empacotamento (conjunto raiz `AL-I01..AL-I12` fechado)* | `ARKHE-LINUX-PACKAGING-AND-SUPPLY-CHAIN-CONTRACT-v0.1.md` (`Bloqueio #9`): *Fronteiras disjuntas das 5 variantes e independência estrita da baseline WSL `Ubuntu 24.04.5 LTS` (`NXocXGO8Ww4`)*. | `AL-I08`, `AL-I09`, `AL-I10` | `LOCAL_PACKAGING_MAPPED` |
| `AL-PKG-I02` | *Invariante local de empacotamento (conjunto raiz `AL-I01..AL-I12` fechado)* | `ARKHE-LINUX-PACKAGING-AND-SUPPLY-CHAIN-CONTRACT-v0.1.md` (`Bloqueio #10`): *Homologação independente e travas de não-autorização antes de liberar variante, repositório ou pipeline*. | `AL-I08`, `AL-I09`, `AL-I10`, `AL-I12` | `LOCAL_PACKAGING_MAPPED` |
<!-- END: AL-INVARIANT-CROSSWALK -->
