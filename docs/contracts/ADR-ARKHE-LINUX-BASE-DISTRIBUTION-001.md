# ADR-ARKHE-LINUX-BASE-DISTRIBUTION-001: Adoção Proposta de `Ubuntu 26.04 LTS` como Distribuição Base do Arkhe Linux e Superação de `ADR-0003` (`Debian 13 Trixie`)

> **DISCIPLINA EPISTÊMICA ESTRITA (`PROVAR, NÃO PROMETER` / `AOS-I20`)**
>
> - **Identificador do ADR:** `ADR-ARKHE-LINUX-BASE-DISTRIBUTION-001`
> - **Status do ADR:** Proposto (`SPECIFIED_DRAFT` / `BASE_DISTRIBUTION=PROPOSED`; rascunho normativo de Fase `F0`, sujeito a congelamento formal)
> - **Supera explicitamente:** `ADR-0003` (`Debian 13 (Trixie)`) em `docs/rfcs/RFC-0001-ArkheOS-Distro.md` (`SUPERSEDED`)
> - **Data:** 2027-01-01
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Substrato Oficial:** `ARKHE-OS / LINUX-KERNEL-SUBSTRATE`
> - **Loop Vinculado:** `DF6bLBQPcZw`
> - **Bloqueio Endereçado Parcialmente:** `AL-B01` (permanece `BLOCKED` até o fechamento da matriz de hardware e congelamento formal da base upstream)
> - **Travas Obrigatórias de Não-Autorização (*Fail-Closed* — NÃO REMOVER NEM ATENUAR):**
>   - `BASE_DISTRIBUTION=PROPOSED`
>   - `KERNEL_BASELINE=NOT_FROZEN`
>   - `KERNEL_CONFIG=NOT_GENERATED`
>   - `HARDWARE_TARGET=NOT_SELECTED`
>   - `BUILD_PIPELINE=NOT_IMPLEMENTED`
>   - `BOOTABLE_ISO=NOT_IMPLEMENTED`
>   - `IMAGE_BUILD=NOT_AUTHORIZED`
>   - `PACKAGE_REPO=NOT_PROVISIONED`
>   - `IMPLEMENTATION=NOT_AUTHORIZED`
>   - `PRODUCTION_RELEASE=NOT_AUTHORIZED`
>   - `FREEZE=NOT_AUTHORIZED`
> - **Escopo e Artefatos Vinculados:**
>   - `docs/contracts/ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1.md` (arquitetura raiz `F0`)
>   - `docs/contracts/arkhe-linux-baseline-status-v0.1.json` (manifesto estruturado de rastreabilidade `F0`)
>   - `docs/rfcs/RFC-0001-ArkheOS-Distro.md` (rascunho histórico superado — `ADR-0003` marcado como `SUPERSEDED`)
>   - `docs/contracts/ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1.md` (baseline WSL independente `Ubuntu 24.04.5 LTS` / `NXocXGO8Ww4`)
>   - `tests/test_arkhe_linux_distribution_architecture.py` e `tools/scripts/verify_arkhe_linux_contracts.py` (guardrails executáveis *fail-closed*)

---

## 1. Contexto

A especificação raiz **`ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1`** (`docs/contracts/ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1.md`) estabelece a arquitetura proposta de Fase `F0` da distribuição **Arkhe Linux** (`ARKHE-LINUX`) sobre o substrato oficial `ARKHE-OS / LINUX-KERNEL-SUBSTRATE`, preservando os princípios constitucionais **`Capacidade ≠ autoridade`**, **`Identidade ≠ privilégio`** e **`Execução ≠ autorização`**, bem como a independência operacional do sistema operacional frente ao `AGI.go Runtime` (`P8`).

Sem um Registro de Decisão Arquitetural (ADR) versionado dedicado à distribuição base, duas lacunas normativas permaneciam abertas em `rafael-arkhe/arkhe-os`:

1. **Requisito explícito do bloqueio `AL-B01` e do invariante `AL-I09`:** `AL-B01` exige a publicação de um ADR versionado formalizando a escolha proposta de **`Ubuntu 26.04 LTS`** e superando definitivamente as decisões preliminares históricas de `docs/rfcs/RFC-0001-ArkheOS-Distro.md`, em especial **`ADR-0003` (`Debian 13 (Trixie)`)**.
2. **Fronteira estrita frente à baseline WSL `Ubuntu 24.04.5 LTS` (`NXocXGO8Ww4`):** a existência de uma baseline operacional fechada sobre Windows 11 + WSL2 (`ARKHE-WIN11-WSL2-E1-001`, utilizando `Ubuntu 24.04.5 LTS`) exige declaração normativa explícita de independência total entre a proposta futura do Arkhe Linux (`Ubuntu 26.04 LTS`, `BASE_DISTRIBUTION=PROPOSED`) e a baseline WSL vigente, impedindo contaminação de escopo ou falsa equiparação de fronteira de confiança.

---

## 2. Decisões Normativas

### Decisão 1 — Adoção Proposta de `Ubuntu 26.04 LTS` e Base Tecnológica Canônica

Registra-se formalmente a decisão **proposta** (`BASE_DISTRIBUTION=PROPOSED`, `KERNEL_BASELINE=NOT_FROZEN`, `IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED`) de adotar **`Ubuntu 26.04 LTS`** como distribuição base upstream das variantes primárias do Arkhe Linux (`DESKTOP`, `SERVER` e futura `WSL`), sob as condições normativas fechadas abaixo:

| Dimensão Tecnológica | Decisão Proposta (`ADR-ARKHE-LINUX-BASE-DISTRIBUTION-001`) | Fronteira Normativa (*Fail-Closed*) |
| :--- | :--- | :--- |
| **Distribuição base proposta** | **`Ubuntu 26.04 LTS`** | Base LTS upstream proposta para absorver ciclo de manutenção de segurança, correções de CVEs e ecossistema de hardware sem manter uma distribuição do zero (`BASE_DISTRIBUTION=PROPOSED`). |
| **Empacotamento primário** | **`.deb` (`APT/DPKG`)** | Formato canônico de empacotamento, resolução determinística de dependências e assinatura de metadados (`InRelease` / `Release.gpg` com chaveiro dedicado `Signed-By`) para `DESKTOP`, `SERVER` e `WSL`. |
| **Repositório oficial proposto** | **`packages.arkhe.computer`** | Repositório autenticado proposto para pacotes `.deb` e metadados de proveniência da família Arkhe (`PACKAGE_REPO=NOT_PROVISIONED`). |
| **Arquiteturas alvo** | **Inicial `x86_64`; futura `ARM64`; pesquisa `RISC-V`** | `x86_64` é o alvo inicial de referência; `ARM64` é planejada como expansão futura após fechamento da matriz de hardware; `RISC-V` permanece estritamente em trilha de pesquisa (`HARDWARE_TARGET=NOT_SELECTED`). |
| **Kernel Linux** | **Kernel LTS suportado pela distribuição base, sem fork inicial** | Operação sobre o substrato `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` sem fork inicial de kernel, preservando absorção contínua de patches de segurança upstream (`KERNEL_BASELINE=NOT_FROZEN`, `KERNEL_CONFIG=NOT_GENERATED`). |
| **Init e gerenciamento de serviços** | **`systemd`** | Gerenciador padrão de inicialização, isolamento declarativo de unidades e contenção via `cgroups v2` nas variantes principais. |
| **Política MAC única** | **`SELinux enforcing` (sem ativar AppArmor em paralelo)** | Política de controle de acesso obrigatório (MAC) única em modo `SELinux enforcing`, condicionada à homologação prévia da política; é estritamente proibida a ativação simultânea de AppArmor em paralelo (`AL-I07`). |
| **Exceção de build embarcado** | **`Yocto/OpenEmbedded` reservado exclusivamente para `ARKHE-LINUX EDGE` (`EDGE`)** | O sistema de build `Yocto/OpenEmbedded` destina-se exclusivamente à variante `EDGE` (dispositivos de borda/IoT sob `telemetria ≠ autoridade`), não substituindo `.deb` (`APT/DPKG`) em `DESKTOP`, `SERVER` ou `WSL`. |
| **Fronteira de variantes e Android** | **5 variantes oficiais (`DESKTOP`, `SERVER`, `WSL`, `EDGE`, `ARKHE-RECOVERY`)** | Android (AOSP 17) permanece projeto de integração separado em `docs/contracts/ARKHE-ANDROID-ARKHE-AGI-ASI-ARCHITECTURE-v0.1.md`, explicitamente fora das 5 variantes desta distribuição. |
| **Cadeia de suprimentos** | **SBOM (`SPDX`/`CycloneDX`), proveniência assinada e build reproduzível bit-a-bit** | Requisitos obrigatórios (`AL-I08`, `AL-I09`) antes de qualquer promoção de pipeline ou publicação (`BUILD_PIPELINE=NOT_IMPLEMENTED`, `REPRODUCIBLE_BUILD=NOT_VERIFIED`, `SBOM=NOT_GENERATED`). |

### Decisão 2 — Superação Explícita de `ADR-0003` (`Debian 13 Trixie`) em `docs/rfcs/RFC-0001-ArkheOS-Distro.md`

Este ADR **supera explicitamente (`SUPERSEDED`)** a decisão histórica **`ADR-0003: Debian 13 (Trixie) como Base`** registrada em `docs/rfcs/RFC-0001-ArkheOS-Distro.md`:

| Atributo | Decisão Histórica Superada (`RFC-0001` / `ADR-0003`) | Decisão Vigente Proposta (`ADR-ARKHE-LINUX-BASE-DISTRIBUTION-001`) |
| :--- | :--- | :--- |
| **Status normativo** | **`SUPERSEDED`** (rascunho histórico sem autoridade normativa) | **`PROPOSED` (`SPECIFIED_DRAFT`)** — alinhado a `ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1` |
| **Distribuição base** | `Debian 13 (Trixie)` | **`Ubuntu 26.04 LTS`** (`BASE_DISTRIBUTION=PROPOSED`) |
| **Empacotamento e borda** | Base única sem delimitação formal de variantes oficiais | `.deb` (`APT/DPKG`) nas variantes principais + **`Yocto/OpenEmbedded` exclusivo para `ARKHE-LINUX EDGE`** |
| **Política MAC** | Não consolidava exclusividade `SELinux enforcing` sem AppArmor | **`SELinux enforcing`** como política MAC única, **sem ativar AppArmor em paralelo** |
| **Autorização de implementação** | Cronograma preliminar de ISO bootável (revogado) | `IMPLEMENTATION=NOT_AUTHORIZED`, `BUILD_PIPELINE=NOT_IMPLEMENTED`, `BOOTABLE_ISO=NOT_IMPLEMENTED`, `FREEZE=NOT_AUTHORIZED` |

**Critérios objetivos da substituição:**
- `Ubuntu 26.04 LTS` preserva integralmente o ecossistema `.deb` (`APT/DPKG`) e `systemd` já contemplado na linhagem Debian, oferecendo ciclo LTS previsível com suporte amplo de hardware `x86_64` e futura trilha `ARM64` sem exigir fork inicial de kernel.
- A delimitação explícita de `Yocto/OpenEmbedded` exclusivamente para `ARKHE-LINUX EDGE` evita distorcer a base `.deb` para atender dispositivos embarcados restritos.
- Nenhuma escolha preliminar de `RFC-0001-ArkheOS-Distro.md` (`ADR-0003`, cronograma de ISO ou taxonomia antiga de 7 camadas) possui vigência operacional ou autorização de implementação.

### Decisão 3 — Independência Estrita frente à Baseline WSL `Ubuntu 24.04.5 LTS` (`NXocXGO8Ww4`)

Para preservar o isolamento de responsabilidades (SSOT) entre loops e contratos de `rafael-arkhe/arkhe-os`:

1. **Preservação integral de `NXocXGO8Ww4`:** a baseline operacional fechada **`ARKHE-WIN11-WSL2-E1-001`** (`docs/contracts/ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1.md`), baseada em Windows 11 + WSL2 com guest **`Ubuntu 24.04.5 LTS`**, permanece **estritamente independente e não é substituída, alterada ou invalidada** por este ADR.
2. **Segregação da variante futura `ARKHE-LINUX WSL`:** a variante `WSL` sobre `Ubuntu 26.04 LTS` permanece proposta futura (`BASE_DISTRIBUTION=PROPOSED`, `IMAGE_BUILD=NOT_AUTHORIZED`, `IMPLEMENTATION=NOT_AUTHORIZED`) e não interfere no catálogo ou nos testes de qualificação de `NXocXGO8Ww4`.
3. **Limite de segurança compartilhado:** sob qualquer baseline ou variante futura, **`WSL2` não é sandbox adversarial** contra código hostil ou workloads maliciosos (`AL-I06`, `AL-I11`).

### Decisão 4 — Preservação *Fail-Closed* das Travas e Estado de `AL-B01`

1. **Cumprimento parcial de `AL-B01` sem desbloqueio prematuro:** a publicação deste ADR atende ao requisito documental de existência de ADR versionado sobre `Ubuntu 26.04 LTS` superando `ADR-0003` (`RFC-0001`), porém **`AL-B01` permanece `BLOCKED`** até o fechamento formal da matriz de hardware alvo (`HARDWARE_TARGET=NOT_SELECTED`) e revisão de congelamento.
2. **Invariância das travas de não-autorização:** este ADR não autoriza escrita de scripts de build, geração de `.config`, construção de imagens, provisionamento de `packages.arkhe.computer` nem congelamento de base. Permanecem literais e obrigatórias todas as travas: `BASE_DISTRIBUTION=PROPOSED`, `KERNEL_BASELINE=NOT_FROZEN`, `IMPLEMENTATION=NOT_AUTHORIZED` e `FREEZE=NOT_AUTHORIZED`.

---

## 3. Consequências e Guardrails Mecânicos

- **Positivas:** elimina a lacuna documental de ADR versionado apontada em `AL-B01`; consolida a superação formal de `ADR-0003` (`Debian 13 Trixie`) em um artefato canônico indexado em `§12` de `ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1.md` e em `docs/contracts/arkhe-linux-baseline-status-v0.1.json`; explicita a fronteira entre `Ubuntu 26.04 LTS` (`PROPOSED`) e a baseline WSL `Ubuntu 24.04.5 LTS` (`NXocXGO8Ww4`).
- **Restrições operacionais:** qualquer alteração futura na distribuição base proposta, na arquitetura alvo ou na política MAC exige revisão formal deste ADR e atualização sincronizada dos contratos `F0`, do manifesto `arkhe-linux-baseline-status-v0.1.json` e dos testes consumidores.
- **Guardrails executáveis (*fail-closed*):**
  - `tests/test_arkhe_linux_distribution_architecture.py` valida a presença e integridade deste ADR, exige marcação explícita de `ADR-0003` como `SUPERSEDED`, verifica independência da baseline WSL `Ubuntu 24.04.5 LTS` (`NXocXGO8Ww4`) e falha imediatamente caso o arquivo seja removido ou qualquer trava seja promovida prematuramente.
  - `tools/scripts/verify_arkhe_linux_contracts.py --self-test --check-locks` inclui `docs/contracts/ADR-ARKHE-LINUX-BASE-DISTRIBUTION-001.md` em `ARKHE_LINUX_LOCK_CONTRACTS`, exigindo `BASE_DISTRIBUTION=PROPOSED`, `KERNEL_BASELINE=NOT_FROZEN`, `IMPLEMENTATION=NOT_AUTHORIZED` e `FREEZE=NOT_AUTHORIZED` sob `python3 -O`.
