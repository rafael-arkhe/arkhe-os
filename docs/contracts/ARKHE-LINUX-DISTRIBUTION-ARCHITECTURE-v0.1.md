# Arquitetura de Distribuição ARKHE-LINUX (Fase F0) — `ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1`

> **AVISO EPISTÊMICO E TRAVAS OBRIGATÓRIAS DE NÃO-AUTORIZAÇÃO (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1`
> - **Manifesto Estruturado Vinculado:** `docs/contracts/arkhe-linux-baseline-status-v0.1.json`
> - **Versão:** `0.1.0`
> - **Fase:** `F0` (*Baseline Arquitetural e Contratos Pré-Implementação*)
> - **Status Normativo:** `ARCHITECTURE_DRAFT_NOT_AUTHORIZED`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Substrato Oficial de Kernel:** `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` (conforme `ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1`)
> - **Commit de Auditoria Baseline:** `rafael-arkhe/arkhe-os@be35fb4`
> - **Escopo deste PR (PR 1 de 2):** Materialização exclusiva do documento normativo `F0` e do manifesto JSON de baseline (`<= 2` arquivos novos; interface/contrato antes do teste consumidor).
> - **Escopo Diferido (PR 2 de 2 — `DEFERRED_TO_PR2`):** Suíte consumidora de paridade `tests/test_arkhe_linux_distribution_architecture.py` e notas de superação em `docs/rfcs/RFC-0001-ArkheOS-Distro.md` e `docs/PC_INSTALLATION.md`.
> - **Travas Críticas Obrigatórias:**
>   - `IMPLEMENTATION=NOT_AUTHORIZED`
>   - `FREEZE=NOT_AUTHORIZED`

---

## 1. Propósito, Escopo da Fase `F0` e Disciplina Epistêmica

Este documento estabelece a arquitetura normativa inicial (**Fase `F0`**) da distribuição **ARKHE-LINUX** no repositório `rafael-arkhe/arkhe-os`, em paridade estrutural estrita com o manifesto `docs/contracts/arkhe-linux-baseline-status-v0.1.json`.

A Fase `F0` tem escopo **estritamente contratual e pré-implementação**. Ela define:
1. Os **12 estados de trava** *fail-closed* que governam todo o ciclo de vida da distribuição;
2. Os **12 invariantes normativos** (`AL-I01..AL-I12`) que vinculam a camada de distribuição ao substrato `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` e aos contratos centrais `AOS-AUTH-001`, `AOS-EFFECT-001` e `AOS-RECOVERY-001`;
3. As **5 variantes operacionais** (`AL-VAR-01..AL-VAR-05`) propostas sob disciplina de superfície mínima;
4. Os **10 bloqueios formais de baseline** (`AL-B01..AL-B10`) que impedem qualquer declaração prematura de build, ISO bootável, implementação ou homologação;
5. A **reconciliação objetiva da auditoria baseline** em `rafael-arkhe/arkhe-os@be35fb4`, registrando as divergências diretas em `docs/rfcs/RFC-0001-ArkheOS-Distro.md` e `docs/PC_INSTALLATION.md`.

### 1.1 Regra Epistêmica *Fail-Closed*

- **Especificação não é implementação.** A existência deste documento e do manifesto JSON comprova apenas especificação arquitetural (`ARCHITECTURE_DRAFT_NOT_AUTHORIZED`), nunca código compilado, imagem construída, ISO bootável ou conformidade em runtime.
- **Nenhuma trava pode ser relaxada implicitamente.** A transição de qualquer uma das 12 travas exige evidência empírica reproduzível, fechamento auditável dos bloqueios correspondentes em `AL-B01..AL-B10` e validação independente.
- **Neutralidade de base na Fase `F0`.** Nenhuma distribuição Linux upstream (como Debian 13, Alpine, NixOS ou Fedora/Silverblue) encontra-se formalmente selecionada ou congelada na Fase `F0` (`BASE_DISTRO_SELECTION=NOT_SELECTED`).

---

## 2. Matriz dos 12 Estados de Trava (*Fail-Closed*)

Os **12 estados de trava** abaixo são obrigatórios e mantêm paridade 1:1 com o objeto `lock_states` de `docs/contracts/arkhe-linux-baseline-status-v0.1.json`. Qualquer divergência entre o documento e o manifesto JSON deve falhar fechado na suíte consumidora do PR 2.

<!-- BEGIN: AL-LOCK-STATES -->
| # | Chave de Trava | Estado Obrigatório | Regra *Fail-Closed* |
| --- | --- | --- | --- |
| 01 | `PHASE_F0_STATUS` | `SPECIFIED_DRAFT` | Fase `F0` restrita a contrato arquitetural e manifesto JSON; nenhuma entrega binária ou de imagem faz parte desta fase. |
| 02 | `IMPLEMENTATION` | `NOT_AUTHORIZED` | Proibido gerar scripts de imagem, empacotamento de distro, receitas de build de rootfs ou código de instalação operacional nesta fase. |
| 03 | `FREEZE` | `NOT_AUTHORIZED` | Proibido congelar a arquitetura `ARKHE-LINUX`, o manifesto de baseline ou o conjunto de variantes antes do fechamento de `AL-B01..AL-B10`. |
| 04 | `BUILD` | `NOT_AUTHORIZED` | Nenhum pipeline de compilação de distribuição ou geração de rootfs está autorizado ou validado. |
| 05 | `ISO_GENERATION` | `NOT_AUTHORIZED` | Nenhuma geração de imagem ISO bootável está autorizada; `crates/arkhe-iso/src/builder.rs` produz apenas volume ISO 9660 mínimo não bootável. |
| 06 | `BOOTABLE_IMAGE` | `NOT_BUILT` | Nenhuma imagem bootável (UEFI/UKI/dm-verity/initramfs) existe ou foi testada em QEMU ou hardware real. |
| 07 | `BASE_DISTRO_SELECTION` | `NOT_SELECTED` | Seleção de base Linux upstream permanece aberta; a escolha prematura de Debian 13 em `RFC-0001` está formalmente contestada até fechamento de `AL-B03`. |
| 08 | `HARDWARE_TARGET` | `NOT_SELECTED` | Nenhum hardware de referência, plataforma TPM/TEE específica ou perfil OEM foi selecionado ou homologado. |
| 09 | `PACKAGE_REPO` | `NOT_GENERATED` | Nenhum repositório de pacotes assinado, índice de metadados ou gerenciador de pacotes fiduciário (`arkhe-pkg`) foi gerado. |
| 10 | `SIGNING_KEYS` | `NOT_GENERATED` | Nenhuma chave de assinatura de produção (Secure Boot, UKI, ostree/composefs, Sigstore ou PQC) foi gerada ou custodiada. |
| 11 | `TESTS` | `NOT_RUN` | Nenhuma suíte operacional de boot, atualização A/B, contenção ou reprodutibilidade de imagem foi executada; a suíte de paridade documental está diferida para o PR 2. |
| 12 | `HOMOLOGATION` | `NOT_ESTABLISHED` | Nenhuma homologação independente da distribuição foi estabelecida; permanece bloqueada até encerramento integral de `AL-B01..AL-B10`. |
<!-- END: AL-LOCK-STATES -->

---

## 3. Arquitetura em Camadas e Fronteiras de Confiança (`F0`)

A distribuição **ARKHE-LINUX** organiza-se em fronteiras estritamente desacopladas sobre o substrato oficial **`ARKHE-OS / LINUX-KERNEL-SUBSTRATE`**, preservando a separação definida em `ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1`:

1. **Camada de Firmware e Cadeia de Boot Verificada (`Boot & Measured Chain`):**
   - Responsável pela integridade de inicialização até a montagem do rootfs somente leitura (UEFI Secure Boot, UKI, medição em TPM/TEE quando aplicável e `dm-verity`), permanecendo agnóstica de fabricante (`HARDWARE_TARGET=NOT_SELECTED`, `BOOTABLE_IMAGE=NOT_BUILT`).
2. **Substrato de Kernel (`ARKHE-OS / LINUX-KERNEL-SUBSTRATE`):**
   - Kernel Linux LTS upstream modular sem *fork* destrutivo, fornecendo memória virtual, escalonamento, *namespaces*, `cgroups v2`, `seccomp-bpf`, `Landlock`, `LSM`, `dm-verity` e `fs-verity`.
   - Proíbe-se renomear ou apresentar o kernel Linux como implementação proprietária substituta.
3. **Base Imutável e Atualização Atômica (`Immutable Rootfs & A/B Rollback`):**
   - Rootfs somente leitura verificado criptograficamente, atualizações atômicas A/B com *rollback* determinístico e separação rígida entre sistema imutável e estado persistente auditável.
4. **Camada de Confiança em Espaço de Usuário (`Arkhe Trust Layer — Userspace`):**
   - Executa em espaço de usuário sobre os contratos centrais `AOS-CBOR-C14N-1`, `AOS-AUTH-001`, `AOS-EFFECT-001` e `AOS-RECOVERY-001`, consumindo os crates canônicos do workspace (`arkhe-os-core`, `arkhe-usf`, `arkhe-os-wormgraph`, `arkhe-exec`) sem contornar o portão *fail-closed*.
5. **Superfície de Distribuição, Empacotamento e Verificação (`Distribution & Verification Plane`):**
   - Repositório assinado, verificação de proveniência reproduzível (`SOURCE_DATE_EPOCH`, SBOM/SLSA, assinaturas verificáveis offline) e perfis de variante `AL-VAR-01..AL-VAR-05`.

---

## 4. Os 12 Invariantes Normativos (`AL-I01..AL-I12`)

Todos os **12 invariantes** abaixo possuem status **`SPECIFIED_ONLY`** na Fase `F0` e estão espelhados 1:1 no array `invariants` de `docs/contracts/arkhe-linux-baseline-status-v0.1.json`:

<!-- BEGIN: AL-INVARIANTS -->
| ID | Título | Status | Regra Normativa Verificável (*Fail-Closed*) | Bloqueios Relacionados |
| --- | --- | --- | --- | --- |
| `AL-I01` | **Honestidade epistêmica e travas de ciclo de vida** | `SPECIFIED_ONLY` | Nenhum artefato documental ou manifesto pode declarar build, ISO bootável, implementação ou homologação enquanto as 12 travas *fail-closed* (incluindo `IMPLEMENTATION=NOT_AUTHORIZED` e `FREEZE=NOT_AUTHORIZED`) estiverem ativas. | `AL-B01`, `AL-B02`, `AL-B10` |
| `AL-I02` | **Fidelidade da mídia ISO ao código real** | `SPECIFIED_ONLY` | A documentação de instalação e distribuição não pode alegar ISO bootável (Limine/Ventoy/QEMU) enquanto `crates/arkhe-iso/src/builder.rs` gerar apenas um volume ISO 9660 mínimo não bootável. | `AL-B02` |
| `AL-I03` | **Neutralidade de distribuição base na Fase F0** | `SPECIFIED_ONLY` | A escolha da base Linux upstream permanece em `BASE_DISTRO_SELECTION=NOT_SELECTED` até avaliação comparativa auditável (reprodutibilidade, ciclo LTS, superfície de ataque e licença), vedando lock-in prematuro à `Debian 13` da `RFC-0001`. | `AL-B01`, `AL-B03` |
| `AL-I04` | **Preservação do substrato oficial Linux LTS** | `SPECIFIED_ONLY` | A distribuição utiliza o substrato oficial `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` conforme `ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1`, mantendo separação estrita entre base Linux upstream, ganchos propostos e espaço de usuário Arkhe. | `AL-B03`, `AL-B08`, `AL-B09` |
| `AL-I05` | **Cadeia de boot verificada e falha fechada** | `SPECIFIED_ONLY` | Qualquer divergência de assinatura de bootloader/UKI, falha de `dm-verity` ou ausência de âncora de confiança deve impedir boot normal e falhar fechado para modo restrito/recuperação, sem fallback permissivo. | `AL-B05` |
| `AL-I06` | **Rootfs imutável e rollback atômico A/B** | `SPECIFIED_ONLY` | A partição de sistema deve permanecer somente leitura em runtime, com atualizações atômicas A/B e rollback determinístico que nunca seja bloqueado por falhas de serviços Arkhe em espaço de usuário. | `AL-B06` |
| `AL-I07` | **Reprodutibilidade bit-a-bit e proveniência verificável** | `SPECIFIED_ONLY` | Toda imagem e pacote futuro da distribuição exige build reproduzível determinístico (`SOURCE_DATE_EPOCH`), manifesto SBOM e proveniência verificável offline por terceiros independentes. | `AL-B04` |
| `AL-I08` | **Cadeia de assinatura e confiança de pacotes** | `SPECIFIED_ONLY` | Nenhum pacote, atualização ou binário de sistema pode ser instalado ou executado sem verificação criptográfica de digest, assinatura válida e checagem de revogação em modo *fail-closed*. | `AL-B07` |
| `AL-I09` | **Contenção mínima por processo e endurecimento systemd/LSM** | `SPECIFIED_ONLY` | Serviços de sistema e daemons executam sob menor privilégio com `Landlock`, `seccomp-bpf`, `cgroups v2` e unidades `systemd` endurecidas (`ProtectSystem=strict`, `NoNewPrivileges`, `PrivateTmp`), sem modos permissivos silenciosos. | `AL-B08` |
| `AL-I10` | **Fronteira de autoridade AOS em espaço de usuário** | `SPECIFIED_ONLY` | Toda decisão de autoridade, efeito externo e recuperação atravessa exclusivamente os contratos `AOS-AUTH-001`, `AOS-EFFECT-001` e `AOS-RECOVERY-001` em espaço de usuário, preservando `OBSERVED_STATE != VERIFIED_STATE`. | `AL-B09` |
| `AL-I11` | **Variantes regidas por políticas de segurança, não cosmética** | `SPECIFIED_ONLY` | As 5 variantes (`AL-VAR-01..AL-VAR-05`) diferem estritamente por superfície de ataque, capacidades permitidas e políticas de contenção; nenhuma variante pode enfraquecer invariantes obrigatórios do núcleo. | `AL-B08`, `AL-B09` |
| `AL-I12` | **Paridade documento <-> manifesto JSON e verificação independente** | `SPECIFIED_ONLY` | O documento normativo e `docs/contracts/arkhe-linux-baseline-status-v0.1.json` devem manter paridade 1:1 verificável por suíte consumidora automatizada (PR 2), e qualquer promoção de homologação exige verificador independente. | `AL-B01`, `AL-B10` |
<!-- END: AL-INVARIANTS -->

---

## 5. Catálogo das 5 Variantes de Distribuição (`AL-VAR-01..AL-VAR-05`)

As **5 variantes** abaixo consolidam a taxonomia de implantação proposta para **ARKHE-LINUX** na Fase `F0`. Todas permanecem em estado **`SPECIFIED_DRAFT_NOT_BUILT`** e são espelhadas 1:1 no array `variants` de `docs/contracts/arkhe-linux-baseline-status-v0.1.json`.

> **Nota sobre `Bridge` da `RFC-0001`:** o perfil federado `Bridge` listado na `RFC-0001` (dependente de 7 operadores reais, atualmente `0/7`) permanece **fora do escopo da Fase `F0`** e não é promovido a variante ativa até existência de governança federada verificável.

<!-- BEGIN: AL-VARIANTS -->
| ID | Slug Canônico | Status | Perfil Alvo / Caso de Uso | Superfície e Restrições Normativas | Reconciliação com `RFC-0001` |
| --- | --- | --- | --- | --- | --- |
| `AL-VAR-01` | `arkhe-linux-core-minimal` | `SPECIFIED_DRAFT_NOT_BUILT` | Base mínima *headless* para nós embarcados, VMs e substrato comum das demais variantes. | Sem interface gráfica, sem compiladores, rede desabilitada por padrão até política explícita, rootfs imutável somente leitura. | Nova base mínima unificada que sustenta os perfis operacionais da `RFC-0001`. |
| `AL-VAR-02` | `arkhe-linux-server-node` | `SPECIFIED_DRAFT_NOT_BUILT` | Nó servidor de produção para execução de serviços Arkhe-OS e registro encadeado no `WormGraph`. | Escrita restrita ao journal/ledger via `AOS-EFFECT-001`, sem instalação ad-hoc de pacotes em runtime, unidades `systemd` confinadas. | Reconcilia e substitui o perfil `Writer` da `RFC-0001` §5. |
| `AL-VAR-03` | `arkhe-linux-verifier-observer` | `SPECIFIED_DRAFT_NOT_BUILT` | Estação ou mídia somente leitura dedicada a verificação offline, auditoria regulatória e conferência de provas. | Operação estritamente somente leitura, modo *air-gapped*/offline suportado, zero capacidade de mutação de estado ou efeito externo. | Reconcilia e substitui o perfil `Observer` da `RFC-0001` §5. |
| `AL-VAR-04` | `arkhe-linux-workstation-dev` | `SPECIFIED_DRAFT_NOT_BUILT` | Ambiente controlado para desenvolvimento, validação de pacotes, testes de reprodutibilidade e CI/CD. | Permite ferramentas de verificação e build controlado sob sandbox `Landlock`/`cgroups v2`, sem privilégios de assinatura de produção. | Reconcilia e substitui o perfil `Validator` da `RFC-0001` §5. |
| `AL-VAR-05` | `arkhe-linux-custody-hardened` | `SPECIFIED_DRAFT_NOT_BUILT` | Perfil endurecido de custódia de chaves e operações críticas com isolamento de hardware (HSM/TPM). | Superfície mínima extrema, política de rede restrita, exigência de aprovação multi-assinatura e quarentena *fail-closed* imediata em violação. | Reconcilia e substitui o perfil `Custody` da `RFC-0001` §5. |
<!-- END: AL-VARIANTS -->

---

## 6. Os 10 Bloqueios de Baseline (`AL-B01..AL-B10`)

Todos os **10 bloqueios** abaixo encontram-se em estado **`OPEN`** na Fase `F0` e estão espelhados 1:1 no array `blockers` de `docs/contracts/arkhe-linux-baseline-status-v0.1.json`. Enquanto qualquer bloqueio permanecer `OPEN`, as travas `IMPLEMENTATION=NOT_AUTHORIZED` e `FREEZE=NOT_AUTHORIZED` não podem ser levantadas.

<!-- BEGIN: AL-BLOCKERS -->
| ID | Título do Bloqueio | Status | Invariantes | Critério Verificável de Fechamento |
| --- | --- | --- | --- | --- |
| `AL-B01` | **Reconciliação normativa com `RFC-0001` e suíte de paridade (PR 2)** | `OPEN` | `AL-I01`, `AL-I03`, `AL-I12` | Publicação no PR 2 de `tests/test_arkhe_linux_distribution_architecture.py` validando paridade 1:1 documento <-> JSON e inserção de nota de superação em `docs/rfcs/RFC-0001-ArkheOS-Distro.md`. |
| `AL-B02` | **Correção de divergência de ISO bootável em `PC_INSTALLATION.md`** | `OPEN` | `AL-I01`, `AL-I02` | Inserção no PR 2 de nota explícita em `docs/PC_INSTALLATION.md` reconciliando a seção §3 com o fato verificável em `crates/arkhe-iso/src/builder.rs` (volume ISO 9660 mínimo não bootável). |
| `AL-B03` | **Decisão formal de distribuição base Linux upstream** | `OPEN` | `AL-I03`, `AL-I04` | Estudo comparativo auditável (reprodutibilidade, ciclo LTS, licenciamento e manutenção) e ADR formal de seleção antes de alterar `BASE_DISTRO_SELECTION=NOT_SELECTED`. |
| `AL-B04` | **Contrato de build reproduzível, SBOM e proveniência offline** | `OPEN` | `AL-I07` | Especificação fechada e validação em dois builders independentes com `SOURCE_DATE_EPOCH`, `diffoscope` limpo, SBOM e proveniência verificável offline. |
| `AL-B05` | **Contrato de cadeia de boot verificada (UEFI/UKI/dm-verity/TPM)** | `OPEN` | `AL-I05` | Especificação fechada da cadeia de boot e testes negativos em ambiente controlado comprovando falha fechada sob kernel/rootfs adulterado ou âncora ausente. |
| `AL-B06` | **Arquitetura de rootfs imutável e atualização atômica A/B com rollback** | `OPEN` | `AL-I06` | Especificação fechada de particionamento A/B e evidência reproduzível de rollback determinístico sem bloqueio induzido por serviços Arkhe. |
| `AL-B07` | **Arquitetura de assinatura, custódia de chaves e repositório de pacotes** | `OPEN` | `AL-I08` | Definição da política de chaves, revogação e verificação de pacotes antes de gerar qualquer chave (`SIGNING_KEYS=NOT_GENERATED`) ou repositório (`PACKAGE_REPO=NOT_GENERATED`). |
| `AL-B08` | **Perfis de contenção `Landlock`, `seccomp`, `LSM` e unidades `systemd`** | `OPEN` | `AL-I04`, `AL-I09`, `AL-I11` | Especificação dos perfis de contenção por variante `AL-VAR-01..AL-VAR-05` e validação de isolamento sem regras permissivas. |
| `AL-B09` | **Integração da camada de confiança `AOS-AUTH`/`EFFECT`/`RECOVERY` em userspace** | `OPEN` | `AL-I04`, `AL-I10`, `AL-I11` | Vinculação verificável entre os serviços da distribuição e os contratos centrais `AOS-AUTH-001`, `AOS-EFFECT-001` e `AOS-RECOVERY-001` sem bypass de autoridade. |
| `AL-B10` | **Portão de verificação independente e homologação da distribuição** | `OPEN` | `AL-I01`, `AL-I12` | Relatório reproduzível emitido por verificador independente cobrindo todas as variantes e testes negativos antes de alterar `HOMOLOGATION=NOT_ESTABLISHED` ou `FREEZE=NOT_AUTHORIZED`. |
<!-- END: AL-BLOCKERS -->

---

## 7. Auditoria Baseline (`rafael-arkhe/arkhe-os@be35fb4`) e Conflitos Registrados

A auditoria realizada sobre `rafael-arkhe/arkhe-os@be35fb4` confirmou:
1. **Ausência prévia da Fase `F0`:** `0` ocorrências anteriores de `ARKHE-LINUX` e `AL-I01..AL-I12` na árvore versionada.
2. **Conflito direto com `docs/rfcs/RFC-0001-ArkheOS-Distro.md`:**
   - A `RFC-0001` (status `DRAFT para revisão`) declara `Debian 13 (Trixie)` como base aceita em `ADR-0003` e adota nomenclatura divergente para o substrato de kernel, conflitando com a neutralidade obrigatória da Fase `F0` (`BASE_DISTRO_SELECTION=NOT_SELECTED`) e com o substrato oficial `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` definido em `ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1.md`.
   - **Ação programada (PR 2):** Inserir nota explícita de superação parcial no cabeçalho de `docs/rfcs/RFC-0001-ArkheOS-Distro.md` apontando para `docs/contracts/ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1.md` e `docs/contracts/arkhe-linux-baseline-status-v0.1.json`.
3. **Conflito direto com `docs/PC_INSTALLATION.md` (§3) frente a `crates/arkhe-iso/src/builder.rs`:**
   - `docs/PC_INSTALLATION.md` (§3 — *Criação de Mídia Bootável (ISO / Ventoy)*) afirma que `cargo run -p arkhe-iso -- build` gera uma imagem ISO inicializável bare-metal com Limine/Ventoy pronta para USB e QEMU (`qemu-system-x86_64 -cdrom target/arkhe.iso`).
   - Entretanto, o código real em `crates/arkhe-iso/src/builder.rs` declara explicitamente `/// Writes a minimal ISO 9660 volume. It is not a bootable Arkhe image.` e gera apenas um volume ISO 9660 mínimo de 21 setores (43.008 bytes) sem bootloader, kernel, initramfs ou rootfs.
   - **Ação programada (PR 2):** Inserir nota explícita de advertência/superação na seção §3 de `docs/PC_INSTALLATION.md` alinhando a documentação à realidade do código (`ISO_GENERATION=NOT_AUTHORIZED`, `BOOTABLE_IMAGE=NOT_BUILT`).

---

## 8. Divisão Encadeada em 2 PRs e Guardrails Mecânicos

Para respeitar o limite de `<= 2` arquivos novos por PR e a precedência de interface/contrato antes do teste consumidor:

| Etapa | Escopo de Arquivos | Status Atual |
| --- | --- | --- |
| **PR 1 (este PR)** | 2 arquivos novos: `docs/contracts/ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1.md` e `docs/contracts/arkhe-linux-baseline-status-v0.1.json`. | `IN_SCOPE_PR1` |
| **PR 2 (encadeado)** | 1 arquivo novo + 2 edições: `tests/test_arkhe_linux_distribution_architecture.py` (validação *fail-closed* de paridade documento <-> JSON) e notas de superação em `docs/rfcs/RFC-0001-ArkheOS-Distro.md` e `docs/PC_INSTALLATION.md`. | `DEFERRED_TO_PR2` |
