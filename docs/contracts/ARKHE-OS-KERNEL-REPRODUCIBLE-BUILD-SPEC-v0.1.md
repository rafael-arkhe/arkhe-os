# Especificação Normativa de Build Reproduzível e Toolchain — `ARKHE-OS-KERNEL-REPRODUCIBLE-BUILD-SPEC-v0.1` (`KDOC-15`)

> **AVISO EPISTÊMICO E TRAVAS OBRIGATÓRIAS DE NÃO-AUTORIZAÇÃO (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-OS-KERNEL-REPRODUCIBLE-BUILD-SPEC-v0.1` (`KDOC-15`)
> - **Versão:** `v0.1.0-draft`
> - **Estado Normativo Obrigatório:** `SPECIFIED_DRAFT`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Trilha / Loop Vinculado:** `dHi93Ie89Sc` (*Arkhe-OS — Arquitetura, Trust Kernel & Homologação*)
> - **Substrato Oficial (`§2.4`):** `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` (trilha candidata `Linux 6.18.y LTS` sem congelamento prematuro de patchlevel; `seL4` permanece apenas referência de pesquisa futura em `AOS-MICROKERNEL`, fora do escopo `v0.1`)
> - **Módulo Demarcado (`DOMÍNIO 2`):** `arkhe/core/` (`ARKHE-MOD-01`)
> - **Decisões e Bloqueios Vinculados (`PENDING` / `BLOCKED`):** `D03`, `D14`, `ADR-KSB-003`, `ADR-KSB-014`, `AK-PD-01`, `AK-PD-13`, `KBI-ADR-008`, `KBI-B08`
> - **Seleções Explicitamente Abertas (Obrigatório):**
>   - `TOOLCHAIN_COMPILER = NOT_SELECTED` (`GCC` vs `Clang/LLVM` sem pré-seleção prematura)
>   - `HARDWARE/PCR/TRUST_ANCHORS = NOT_SELECTED`
> - **Travas Obrigatórias Vigentes:**
>   - `IMPLEMENTATION = NOT_AUTHORIZED`
>   - `PRODUCTION_CONFIG = NOT_GENERATED`
>   - `BUILD = NOT_AUTHORIZED`
>   - `TESTS = NOT_RUN`
>   - `HOMOLOGATION = NOT_ESTABLISHED`
>   - `FREEZE = NOT_AUTHORIZED`

---

## 1. Propósito, Escopo Estrito e Disciplina Epistêmica (`AOS-I20`)

Este documento materializa a especificação normativa pré-implementação **`KDOC-15` (`ARKHE-OS-KERNEL-REPRODUCIBLE-BUILD-SPEC-v0.1`)** para o substrato **`ARKHE-OS / LINUX-KERNEL-SUBSTRATE`**. Seu objetivo exclusivo é estabelecer, antes de qualquer autorização de compilação (`BUILD = NOT_AUTHORIZED`) ou geração de configuração de produção (`PRODUCTION_CONFIG = NOT_GENERATED`), os requisitos verificáveis de:

1. **Build hermético e reproduzível bit-a-bit** (controle determinístico de ambiente, `SOURCE_DATE_EPOCH`, normalização de caminhos, ordenação determinística de entradas e verificação de divergência por digest `SHA-256`).
2. **Governança neutra de toolchain e compilador fixado** (`GCC` vs `Clang/LLVM` mantidos sem pré-seleção prematura enquanto `D14`, `ADR-KSB-014` e `AK-PD-13` permanecerem `PENDING`), além do catálogo lógico de **flags de hardening** (`CFI`, `PAC`, `ShadowCallStack`, `KASLR`) sem materializar arquivo `.config`.
3. **Assinatura de artefatos, proveniência de cadeia de suprimentos (`SLSA`/`in-toto`), SBOM `SPDX` e identidade de build** em paridade com os 12 campos do manifesto de build (`K-I12` em `ARKHE-OS-KERNEL-SECURITY-BASELINE-v0.1`).
4. **Governança, assinatura e janela de validade de `ReferenceValueSet`** (`KBI-ADR-008` e `KBI-B08` em `ARKHE-OS-KERNEL-BOOT-INTEGRITY-CONTRACT-v0.1` e `BAS-ADR-008` em `KDOC-07`), assegurando que nenhum artefato não reproduzível ou sem proveniência auditável alimente a verificação de boot.

### 1.1 Proibições Absolutas e Travas Vigentes (`SPECIFIED_DRAFT`)

Enquanto este documento permanecer no estado `SPECIFIED_DRAFT`, aplicam-se em modo absoluto e *fail-closed* as travas abaixo:

| Trava / Dimensão | Estado Obrigatório | Regra Normativa *Fail-Closed* |
| --- | --- | --- |
| **Estado documental** | `SPECIFIED_DRAFT` | Especificação normativa pré-implementação de build e toolchain; não constitui script executável de build operacional nem baseline homologado. |
| **Implementação de kernel** | `IMPLEMENTATION = NOT_AUTHORIZED` | **PROIBIDO** criar arquivos `.c`, `.h`, `.rs`, `Kconfig` ou `Makefile` sob `arkhe/core/` ou na base Linux alvo. |
| **Configuração `.config` de produção** | `PRODUCTION_CONFIG = NOT_GENERATED` | **PROIBIDO** gerar, comitar ou autorizar arquivo `.config` de produção ou congelar símbolos `CONFIG_*=y` nesta etapa. |
| **Build de kernel ou imagem** | `BUILD = NOT_AUTHORIZED` | **PROIBIDO** autorizar compilação operacional de kernel, UKI, `initramfs` ou módulos a partir deste rascunho. |
| **Execução de testes** | `TESTS = NOT_RUN` | Os casos negativos especificados (`RBS-NT-01..RBS-NT-10`) e `KSB-TC-026..027` permanecem `NOT_RUN` até abertura do plano `KDOC-16`. |
| **Homologação** | `HOMOLOGATION = NOT_ESTABLISHED` | Nenhuma homologação foi estabelecida; permanece condicionada aos Gates `G1–G12` e evidências independentes (`KSB-EV-01`, `KSB-EV-03`, `KSB-EV-05`). |
| **Congelamento (*Freeze*)** | `FREEZE = NOT_AUTHORIZED` | **PROIBIDO** congelar patchlevel da série `Linux 6.18.y LTS`, fixar compilador (`GCC` vs `Clang/LLVM`) ou fechar `D03`/`D14`/`KBI-ADR-008` enquanto permanecerem `PENDING`. |

---

## 2. Invariantes Normativos de Build Reproduzível e Toolchain (`RBS-I01..RBS-I10`)

Todos os 10 invariantes abaixo são obrigatórios e verificáveis em modo *fail-closed*:

| ID | Invariante Normativo | Regra Verificável (*Fail-Closed*) | Rastreabilidade |
| --- | --- | --- | --- |
| `RBS-I01` | **Reprodutibilidade Bit-a-Bit Obrigatória** | Duas execuções independentes da mesma árvore de fontes, patchset, configuração autorizada e toolchain fixada em ambientes herméticos distintos devem produzir digests `SHA-256` idênticos para `vmlinux`/imagem, módulos e metadados selados; qualquer divergência falha fechado. | `D14`, `ADR-KSB-014`, `AK-PD-13`, `K-I12` |
| `RBS-I02` | **Hermeticidade Estrita e `SOURCE_DATE_EPOCH`** | O ambiente de compilação opera sem acesso à rede (*network-disabled*), com sistema de arquivos somente leitura para fontes, `SOURCE_DATE_EPOCH` fixado de forma determinística, `LC_ALL=C`, `TZ=UTC`, `KBUILD_BUILD_TIMESTAMP`, `KBUILD_BUILD_USER`, `KBUILD_BUILD_HOST` normalizados e remapeamento de prefixo de caminho (`-fdebug-prefix-map` / `-ffile-prefix-map`). | `D14`, `AK-PD-13`, `K-T38`, `KSB-TC-026` |
| `RBS-I03` | **Neutralidade de Compilador (`GCC` vs `Clang/LLVM`) até Fechamento de `D14`/`AK-PD-13`** | Tanto a trilha `GCC` quanto a trilha `Clang/LLVM` são especificadas com requisitos equivalentes de fixação por digest criptográfico de binários/container; nenhuma pré-seleção silenciosa é permitida antes da deliberação formal de `D14` / `AK-PD-13`. | `D14`, `ADR-KSB-014`, `AK-PD-13`, `AK-I06` |
| `RBS-I04` | **Política da Série Linux LTS Sem Congelamento Prematuro (`D03`/`AK-PD-01`)** | A árvore alvo acompanha a trilha `Linux 6.18.y LTS` com rastreabilidade integral de commits e CVEs; é proibido congelar patchlevel de produção antes do fechamento de `D03` / `ADR-KSB-003` / `AK-PD-01`. | `D03`, `ADR-KSB-003`, `AK-PD-01`, `K-I12`, `K-T39` |
| `RBS-I05` | **Catálogo Lógico de Hardening (`CFI`, `PAC`, `ShadowCallStack`, `KASLR`) Sem `.config`** | Os controles de hardening de compilação e execução (`CFI`, `PAC`, `ShadowCallStack`, `KASLR`, proteção de pilha e inicialização determinística de variáveis locais) são definidos como requisitos lógicos verificáveis sem gerar `.config` prematuro (`PRODUCTION_CONFIG = NOT_GENERATED`). | `AK-PD-13`, `AK-PD-07`, `K-I03`, `AK-I05` |
| `RBS-I06` | **Assinatura Criptográfica de Artefatos e Proveniência Verificável** | Todo artefato de saída elegível a estágio futuro de release exige assinatura criptográfica auditável, atestação de proveniência (`SLSA`/`in-toto`) e separação estrita entre chaves de laboratório e chaves de produção (mantendo `TRUST_ANCHORS = NOT_SELECTED` em `v0.1`). | `D10`, `D14`, `AK-PD-06`, `K-I01`, `KSB-EV-04` |
| `RBS-I07` | **SBOM `SPDX` e Manifesto de Build de 12 Campos (`K-I12`)** | Todo build futuro autorizado deve emitir SBOM em formato canônico `SPDX` acompanhado dos 12 campos obrigatórios de identidade de build (`K-I12`), vinculando código-fonte upstream, patches isolados (`UPSTREAM_EXTENSION`), módulos `arkhe/` e digests da toolchain. | `K-I12`, `AK-I08`, `KSB-EV-01`, `KSB-EV-05` |
| `RBS-I08` | **Governança *Fail-Closed* de `ReferenceValueSet` (`KBI-ADR-008`, `KBI-B08`)** | Nenhum `ReferenceValueSet` pode ser publicado ou aceito pela verificação de boot sem derivação de build reproduzível bit-a-bit, proveniência assinada, janela explícita de validade (`validity_window`) e versão monotônica anti-rollback; `KBI-B08` permanece bloqueado até o fechamento de `KBI-ADR-008`. | `KBI-ADR-008`, `KBI-B08`, `BAS-ADR-008`, `KDOC-06`, `KDOC-07` |
| `RBS-I09` | **Acoplamento Mínimo e Auditável em `arkhe/core/` (`ARKHE-MOD-01`)** | O módulo demarcado `arkhe/core/` expõe exclusivamente metadados imutáveis de identidade/versão de ABI do build em modo somente leitura para `arkhe-os/userspace/`, sem embutir segredos, chaves privadas ou lógica de compilação em ring 0. | `AK-I02`, `AK-I04`, `ARKHE-MOD-01` |
| `RBS-I10` | **Disciplina Epistêmica (`AOS-I20`) e Preservação das 6 Travas** | A existência desta especificação (`SPECIFIED_DRAFT`) jamais autoriza compilação, geração de `.config`, execução de testes de kernel ou congelamento (`COMPUTED_LOCALLY != VERIFIED`); todas as 6 travas permanecem intactas. | `AOS-I20`, `AK-I10`, `K-I12`, `K-T40` |

---

## 3. Requisitos de Build Hermético Bit-a-Bit (`D14`, `AK-PD-13`)

Para satisfazer `RBS-I01` e `RBS-I02`, qualquer pipeline de build futuro (após destravamento formal de `BUILD = NOT_AUTHORIZED`) deverá cumprir todos os controles determinísticos abaixo:

| Dimensão Determinística | Requisito Normativo Obrigatório | Critério de Falha *Fail-Closed* |
| --- | --- | --- |
| **Relógio e Timestamps** | Fixar `SOURCE_DATE_EPOCH` derivado do commit canônico do release; definir `TZ=UTC`, `LC_ALL=C`, `KBUILD_BUILD_TIMESTAMP`, `KBUILD_BUILD_USER=arkhe-build` e `KBUILD_BUILD_HOST=arkhe-hermetic`. | Ausência de `SOURCE_DATE_EPOCH` ou incorporação de relógio de parede/fuso local invalida o build. |
| **Isolamento Hermético** | Execução em container/sandbox imutável fixado por digest `SHA-256`, sem acesso à rede durante a compilação, sem downloads dinâmicos e com todas as entradas declaradas por hash. | Qualquer tentativa de acesso de rede ou dependência não fixada por digest aborta o build. |
| **Normalização de Caminhos** | Aplicar `-ffile-prefix-map` / `-fdebug-prefix-map` / `-fmacro-prefix-map` e normalização de diretório de trabalho (`O=/build/out`) para eliminar caminhos absolutos do host nos binários e símbolos. | Presença de caminho local de máquina/usuário nos artefatos falha a verificação de reprodutibilidade. |
| **Ordenação e Paralelismo** | Ordenação determinística de listas de arquivos, arquivos `tar`/`cpio` (`--sort=name`, `--mtime=@$SOURCE_DATE_EPOCH`, `--owner=0 --group=0 --numeric-owner`) e independência em relação ao fator `-j` (paralelismo). | Divergência de hash entre builds com valores distintos de `-j` (ex.: `-j1` vs `-jN`) rejeita o artefato. |
| **Prova de Build Duplo Independente** | Reconstrução por dois executores independentes (`builder_A != builder_B`, em máquinas/ambientes distintos) com comparação byte-a-byte de todos os digests `SHA-256`. | Qualquer diferença de 1 bit nos artefatos bloqueia assinatura e publicação de `ReferenceValueSet`. |

---

## 4. Comparação Neutra de Toolchain (`GCC` vs `Clang/LLVM`) e Flags de Hardening

Em cumprimento estrito a `AK-I06` e `RBS-I03`, **nenhum compilador é pré-selecionado nesta especificação**. A tabela abaixo formaliza os critérios objetivos para a deliberação futura de `D14` / `ADR-KSB-014` / `AK-PD-13`:

| Critério Técnico | Trilha Candidata `GCC` (Fixado por Digest) | Trilha Candidata `Clang/LLVM` (Fixado por Digest) | Estado de Decisão |
| --- | --- | --- | --- |
| **Fixação de Versão** | Versão exata de `gcc`, `binutils`, `ld` e plugins fixada por digest `SHA-256` em imagem hermética. | Versão exata de `clang`, `lld`, `llvm-objcopy` e `llvm-ar` (`LLVM=1`) fixada por digest `SHA-256` em imagem hermética. | `PENDING` (`D14`, `AK-PD-13`) |
| **Integridade de Fluxo de Controle (`CFI`)** | Proteções de pilha/fluxo disponíveis na arquitetura alvo + plugins de hardening auditados. | Suporte nativo a *Kernel Control Flow Integrity* (`kCFI` / `CFI`) integrado ao `Clang/LLVM`. | `PENDING` (`D14`, `AK-PD-13`) |
| **Autenticação de Ponteiros (`PAC`)** | Suporte dependente da arquitetura (`aarch64` pós-v0.1, `EXTENSION_PENDING_SCHEMA_V0_2`). | Suporte nativo a `PAC` quando aplicável à arquitetura alvo (`aarch64` pós-v0.1). | `PENDING` (`D01`, `AK-PD-02`, `AK-PD-13`) |
| **Pilha Sombra (`ShadowCallStack`)** | Dependente de suporte de arquitetura/compilador; alternativas de proteção de retorno avaliadas em `D14`. | Suporte nativo a `ShadowCallStack` (`SCS`) nas arquiteturas suportadas. | `PENDING` (`D14`, `AK-PD-13`) |
| **Randomização de Espaço do Kernel (`KASLR`)** | Obrigatório no perfil lógico de hardening (`KASLR` + `FG-KASLR` quando suportado pela série LTS). | Obrigatório no perfil lógico de hardening (`KASLR` + `kCFI` em composição). | `PENDING` (`D04`, `AK-PD-07`, `AK-PD-13`) |
| **Verificação Cruzada** | Exige validação de reprodutibilidade bit-a-bit e compatibilidade com `KUnit`/`kselftest` (`KDOC-16`). | Exige validação de reprodutibilidade bit-a-bit e compatibilidade com `KUnit`/`kselftest` (`KDOC-16`). | `PENDING` (`D14`, `KDOC-16`) |

> **Regra *Fail-Closed*:** a listagem lógica de `CFI`, `PAC`, `ShadowCallStack` e `KASLR` acima **não gera `.config`**, **não autoriza build** e **não pré-seleciona `GCC` nem `Clang/LLVM`**.

---

## 5. Assinatura de Artefatos, SBOM `SPDX` e Governança de `ReferenceValueSet` (`KBI-ADR-008`, `KBI-B08`)

### 5.1 Assinatura, Proveniência e SBOM `SPDX`

1. **Manifesto de Build de 12 Campos (`K-I12`):** todo build futuro autorizado registra os 12 campos canônicos de identidade de build (versão base `Linux 6.18.y LTS`, hash do tree upstream, lista ordenada de patches `UPSTREAM_EXTENSION`, hash dos módulos `arkhe/`, digest do `.config` autorizado, versão/digest do compilador e linker, `SOURCE_DATE_EPOCH`, flags de hardening, arquitetura alvo, digest dos artefatos de saída, identificador do ambiente hermético e referência à assinatura/proveniência).
2. **SBOM `SPDX` Obrigatório:** todo pacote de artefatos de kernel gera SBOM em formato `SPDX` (`SPDX-2.3` ou superior) em serialização determinística, enumerando a árvore Linux upstream, patches isolados, módulos `arkhe/` e componentes de toolchain.
3. **Assinatura e Proveniência (`SLSA`/`in-toto`):** os digests `SHA-256` dos artefatos, do manifesto de build e do SBOM `SPDX` são vinculados por atestação `in-toto`/`SLSA` assinada. A custódia das chaves raiz, o esquema de assinatura de módulos/UKI e a trilha PQC (`FIPS 204`) permanecem abertos (`TRUST_ANCHORS = NOT_SELECTED`, `D10` / `AK-PD-06`).

### 5.2 Governança de `ReferenceValueSet` (`KBI-ADR-008` / `KBI-B08`)

Em coordenação direta com `ARKHE-OS-KERNEL-BOOT-INTEGRITY-CONTRACT-v0.1` (`KDOC-06`) e `ARKHE-OS-KERNEL-BOOT-ATTESTATION-EVIDENCE-SCHEMA-v0.1` (`KDOC-07`), o objeto `ReferenceValueSet` que alimenta a verificação de integridade de boot sujeita-se às seguintes regras *fail-closed*:

1. **Derivação Exclusiva de Build Reproduzível:** nenhum digest esperado pode ingressar em `ReferenceValueSet` sem correspondência bit-a-bit confirmada entre dois builds herméticos independentes e SBOM `SPDX` válido.
2. **Proveniência e Assinatura Obrigatórias:** cada `ReferenceValueSet` referencia explicitamente o manifesto de build (`provenance_refs`), a versão da política (`policy_version` em SemVer 2.0.0 estrito) e o perfil do substrato (`ARKHE-OS / LINUX-KERNEL-SUBSTRATE`).
3. **Janela de Validade e Anti-Rollback:** todo `ReferenceValueSet` declara janela explícita de validade (`validity_window`) e versão monotônica; conjuntos expirados, revogados ou sem proveniência são rejeitados em modo *fail-closed* (`KBI-TC-008`).
4. **Neutralidade de Hardware e PCRs:** enquanto `KBI-ADR-008`, `KBI-B08`, `D01` e `AK-PD-05` permanecerem abertos, `ReferenceValueSet` mantém `HARDWARE/PCR/TRUST_ANCHORS = NOT_SELECTED` e não fixa valores concretos de PCR.

---

## 6. Vínculos de Decisão e Rastreabilidade Normativa

Esta especificação **não resolve nem fecha prematuramente** nenhuma decisão aberta. Todas as âncoras permanecem `PENDING` ou `BLOCKED`:

| Âncora de Decisão / Bloqueio | Tipo | Status Atual | Impacto Normativo sobre `KDOC-15` |
| --- | --- | --- | --- |
| `D03` | Decisão Aberta (Threat Model) | `PENDING` | Define política da série `Linux 6.18.y LTS`, janela de rebase de CVEs e critério de congelamento de patchlevel. |
| `ADR-KSB-003` | ADR Pendente (Security Baseline) | `PENDING` | Formaliza o bloqueio `KSB-B03` e evidências `KSB-EV-01` / `KSB-EV-02` para ciclo de vida LTS. |
| `AK-PD-01` | Decisão de Plataforma (Unified Tree) | `PENDING` | Fecha a série Linux LTS upstream e a política de atualização de segurança no Gate `G2`. |
| `D14` | Decisão Aberta (Threat Model) | `PENDING` | Fixa a seleção de toolchain (`GCC` vs `Clang/LLVM`), build reproduzível bit-a-bit e protocolo de ancoragem do `Effect Ledger`. |
| `ADR-KSB-014` | ADR Pendente (Security Baseline) | `PENDING` | Formaliza o bloqueio `KSB-B14` e evidências `KSB-EV-03` / `KSB-EV-05` de build hermético. |
| `AK-PD-13` | Decisão de Plataforma (Unified Tree) | `PENDING` | Fecha compilador (`GCC` vs `Clang/LLVM`), versão fixada, flags (`CFI`, `PAC`, `ShadowCallStack`, `KASLR`) e prova bit-a-bit no Gate `G12`. |
| `KBI-ADR-008` | ADR Pendente (Boot Integrity) | `PENDING` | Formaliza governança, assinatura e janela de validade de `ReferenceValueSet` por release (`BAS-ADR-008`). |
| `KBI-B08` | Bloqueio Normativo (Boot Integrity) | `BLOCKED` | Bloqueia confiança em `ReferenceValueSet` até estabelecimento de proveniência e governança assinada em `KDOC-15`. |

---

## 7. Matriz de Testes Negativos Especificados (`RBS-NT-01..RBS-NT-10` — Todos `NOT_RUN`)

Todos os 10 casos negativos abaixo permanecem estritamente **`NOT_RUN`** até autorização formal de implementação/build e execução sob o plano `KDOC-16`:

| ID | Teste Negativo Obrigatório | Invariante | Ameaça / Caso Relacionado | Resultado Esperado (*Fail-Closed*) | Estado |
| --- | --- | --- | --- | --- | --- |
| `RBS-NT-01` | Build executado sem `SOURCE_DATE_EPOCH` ou com timestamp/hostname local embutido no binário | `RBS-I01`, `RBS-I02` | `K-T38` / `KSB-TC-026` | Rejeição imediata *fail-closed* por não-determinismo temporal ou de metadados. | `NOT_RUN` |
| `RBS-NT-02` | Divergência de 1 bit no digest `SHA-256` entre dois builds herméticos independentes (`builder_A` vs `builder_B`) | `RBS-I01` | `K-T38` / `KSB-TC-026` | Bloqueio imediato de assinatura, publicação e geração de `ReferenceValueSet`. | `NOT_RUN` |
| `RBS-NT-03` | Tentativa de acesso de rede ou download de dependência não fixada por digest durante o build hermético | `RBS-I02` | `K-T38` | Abortamento imediato da execução no sandbox *network-disabled*. | `NOT_RUN` |
| `RBS-NT-04` | Variação de caminho absoluto do host ou fator de paralelismo (`-j1` vs `-jN`) altera o digest do artefato | `RBS-I01`, `RBS-I02` | `K-T38` | Rejeição *fail-closed* por falha de normalização (`-ffile-prefix-map`) ou ordenação não determinística. | `NOT_RUN` |
| `RBS-NT-05` | Compilador ou container de toolchain alterado sem digest `SHA-256` correspondente ou com pré-seleção não autorizada de `GCC`/`Clang/LLVM` | `RBS-I03` | `K-T38`, `K-T39` | Rejeição imediata por quebra de fixação de toolchain ou violação de `AK-PD-13` (`PENDING`). | `NOT_RUN` |
| `RBS-NT-06` | Artefato compilado sem flags lógicas obrigatórias de hardening (`CFI`/`KASLR`/`ShadowCallStack` quando aplicáveis) | `RBS-I05` | `K-T08`, `K-T38` | Rejeição *fail-closed* na verificação pós-build do perfil de hardening. | `NOT_RUN` |
| `RBS-NT-07` | Artefato de kernel/módulo entregue sem assinatura válida, sem proveniência `SLSA`/`in-toto` ou assinado com chave de laboratório para produção | `RBS-I06` | `K-T01`, `K-T02`, `K-T38` | Rejeição imediata *fail-closed* na verificação de assinatura e cadeia de custódia. | `NOT_RUN` |
| `RBS-NT-08` | SBOM `SPDX` ausente, não determinístico ou divergente dos 12 campos do manifesto de build (`K-I12`) | `RBS-I07` | `K-T38`, `K-T39` | Rejeição *fail-closed* por incompletude de rastreabilidade de cadeia de suprimentos. | `NOT_RUN` |
| `RBS-NT-09` | Publicação de `ReferenceValueSet` sem build reproduzível verificado, sem `validity_window` válida ou com `KBI-B08` ainda aberto | `RBS-I08` | `KBI-T05` / `KBI-TC-008` | Rejeição imediata *fail-closed* no consumidor de integridade de boot. | `NOT_RUN` |
| `RBS-NT-10` | Presença de arquivo `.config` de produção, congelamento prematuro de patchlevel LTS ou relaxamento de `BUILD = NOT_AUTHORIZED` | `RBS-I04`, `RBS-I10` | `K-T39`, `K-T40` / `KSB-TC-027` | Falha imediata na suíte consumidora *fail-closed* (`AOS-I20`). | `NOT_RUN` |

---

## 8. Verificação Consumidora *Fail-Closed*

Este documento normativo (`KDOC-15`) é validado automaticamente pela suíte consumidora em:

- `tests/test_kernel_open_decisions_register.py::test_kdoc_15_and_16_complete_track_and_locks_fail_closed` (executada em `.github/workflows/contracts-guard.yml`)

A remoção deste arquivo, a adulteração de qualquer trava obrigatória (`IMPLEMENTATION = NOT_AUTHORIZED`, `PRODUCTION_CONFIG = NOT_GENERATED`, `BUILD = NOT_AUTHORIZED`, `TESTS = NOT_RUN`, `HOMOLOGATION = NOT_ESTABLISHED`, `FREEZE = NOT_AUTHORIZED`), a omissão do módulo demarcado (`arkhe/core/`, `ARKHE-MOD-01`), a omissão das âncoras de decisão/bloqueio (`D03`, `D14`, `ADR-KSB-003`, `ADR-KSB-014`, `AK-PD-01`, `AK-PD-13`, `KBI-ADR-008`, `KBI-B08`), a omissão dos requisitos normativos (`SOURCE_DATE_EPOCH`, `GCC`, `Clang/LLVM`, `CFI`, `PAC`, `ShadowCallStack`, `KASLR`, `SPDX`, `ReferenceValueSet`, `RBS-I01..RBS-I10`, `RBS-NT-01..RBS-NT-10`), a existência de `.config` ou código C/Rust em `arkhe/`, ou a divergência de status em `docs/contracts/kernel-open-decisions-register-v0.1.json` e `docs/contracts/ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1.md` fazem o teste consumidor falhar imediatamente em modo *fail-closed*.
