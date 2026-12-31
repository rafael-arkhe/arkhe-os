# Especificação Normativa de Build Reproduzível e Toolchain — `ARKHE-OS-KERNEL-REPRODUCIBLE-BUILD-SPEC-v0.1` (`KDOC-15`)

> **AVISO EPISTÊMICO E TRAVAS OBRIGATÓRIAS DE NÃO-AUTORIZAÇÃO (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-OS-KERNEL-REPRODUCIBLE-BUILD-SPEC-v0.1` (`KDOC-15`)
> - **Versão:** `v0.1.0-draft`
> - **Estado Normativo Obrigatório:** `SPECIFIED_DRAFT`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Trilha / Loop Vinculado:** `dHi93Ie89Sc` (*Arkhe-OS — Arquitetura, Trust Kernel & Homologação*)
> - **Substrato Oficial (`§2.4`):** `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` (trilha candidata `Linux 6.18.y LTS` sem patchlevel congelado; `seL4` permanece apenas referência de pesquisa futura em `AOS-MICROKERNEL`, fora do escopo `v0.1`)
> - **Módulo Demarcado (`DOMÍNIO 2`):** `arkhe/core/` (`ARKHE-MOD-01`)
> - **Decisões, ADRs e Bloqueios Vinculados (`PENDING` / `BLOCKED`):** `D03`, `D14`, `ADR-KSB-003`, `ADR-KSB-014`, `AK-PD-01`, `AK-PD-13`, `KBI-ADR-008`, `KBI-B08`
> - **Seleções Explicitamente Abertas (Obrigatório):**
>   - `TOOLCHAIN_COMPILER = NOT_SELECTED` (`GCC` vs `Clang/LLVM` permanece aberto em `D14` / `AK-PD-13`)
>   - `PATCHLEVEL = UNFROZEN_CANDIDATE_TRACK` (`D03` / `AK-PD-01`)
>   - `SIGNING_KEYS/TRUST_ANCHORS = NOT_SELECTED` (`D10` / `AK-PD-06`)
> - **Travas Obrigatórias Vigentes:**
>   - `IMPLEMENTATION = NOT_AUTHORIZED`
>   - `PRODUCTION_CONFIG = NOT_GENERATED`
>   - `BUILD = NOT_AUTHORIZED`
>   - `TESTS = NOT_RUN`
>   - `HOMOLOGATION = NOT_ESTABLISHED`
>   - `FREEZE = NOT_AUTHORIZED`

---

## 1. Propósito, Escopo Estrito e Proibições Absolutas (*Fail-Closed*)

Este documento materializa a especificação normativa pré-implementação **`KDOC-15` (`ARKHE-OS-KERNEL-REPRODUCIBLE-BUILD-SPEC-v0.1`)** para o substrato **`ARKHE-OS / LINUX-KERNEL-SUBSTRATE`**. Seu objetivo exclusivo é definir, antes de qualquer autorização de build operacional ou geração de `.config`, os requisitos normativos de **build reproduzível bit-a-bit**, **ambiente hermético** (`SOURCE_DATE_EPOCH`), **critérios objetivos de decisão entre `GCC` e `Clang/LLVM`**, **controles de hardening de compilação e ligação** (`CFI`, `PAC`, `ShadowCallStack`, `KASLR`), **SBOM `SPDX` e atestação de cadeia de suprimentos (`SLSA`/`in-toto`)** e a **cadeia de proveniência de `ReferenceValueSet`** (`KBI-ADR-008`, `KBI-B08`, `BAS-ADR-008`) em paridade 1:1 com o manifesto de identidade de build `KSB-BM-01..KSB-BM-12` (`docs/contracts/kernel-security-baseline-v0.1.json`).

### 1.1 Proibições Absolutas e Travas Vigentes (`SPECIFIED_DRAFT`)

Enquanto este documento permanecer no estado `SPECIFIED_DRAFT`, aplicam-se de forma absoluta e *fail-closed* as travas abaixo:

| Trava / Dimensão | Estado Obrigatório | Regra Normativa *Fail-Closed* |
| --- | --- | --- |
| **Estado documental** | `SPECIFIED_DRAFT` | Especificação normativa pré-implementação de toolchain, reprodutibilidade e cadeia de suprimentos; não constitui pipeline ativo nem release homologado. |
| **Implementação de kernel** | `IMPLEMENTATION = NOT_AUTHORIZED` | **PROIBIDO** criar arquivos `.c`, `.h`, `.rs`, `Kconfig` ou `Makefile` sob `arkhe/core/` ou na árvore proposta de kernel. |
| **Configuração `.config` de produção** | `PRODUCTION_CONFIG = NOT_GENERATED` | **PROIBIDO** gerar, comitar ou autorizar arquivo `.config` de produção nesta etapa. |
| **Build operacional de kernel ou imagem** | `BUILD = NOT_AUTHORIZED` | **PROIBIDO** autorizar compilação operacional de kernel, módulos ou imagens UKI a partir deste rascunho. |
| **Execução de testes** | `TESTS = NOT_RUN` | Os casos negativos (`RBS-NT-01..RBS-NT-10`) e os testes de baseline (`KSB-TC-026`, `KSB-TC-027`, `KBI-TC-007`, `KBI-TC-008`) permanecem estritamente `NOT_RUN`. |
| **Homologação** | `HOMOLOGATION = NOT_ESTABLISHED` | Nenhuma homologação foi estabelecida; permanece subordinada aos Gates `G0–G12`, a `KDOC-16` e às evidências independentes (`KSB-EV-01`, `KSB-EV-02`, `KSB-EV-03`, `KSB-EV-05`). |
| **Congelamento (*Freeze*)** | `FREEZE = NOT_AUTHORIZED` | **PROIBIDO** congelar versão de compilador, patchlevel LTS ou chaves de assinatura enquanto `D03`, `D14`, `AK-PD-01`, `AK-PD-13` e `KBI-ADR-008` permanecerem `PENDING`. |

---

## 2. Invariantes Normativos de Build Reproduzível e Toolchain (`RBS-I01..RBS-I10`)

Todos os 10 invariantes abaixo são obrigatórios e verificáveis em modo *fail-closed*:

| ID | Invariante Normativo | Regra Verificável (*Fail-Closed*) | Rastreabilidade |
| --- | --- | --- | --- |
| `RBS-I01` | **Reprodutibilidade Bit-a-Bit Obrigatória** | Duas compilações independentes em ambientes herméticos distintos, partindo dos mesmos insumos fixados (`KSB-BM-01..KSB-BM-09`), devem produzir exatamente o mesmo digest criptográfico `SHA-256` (e `SHA-384` quando exigido) para a imagem de kernel, módulos e UKI (`KSB-BM-11`); qualquer divergência de 1 bit falha fechado e bloqueia promoção. | `K-I12`, `D14`, `ADR-KSB-014`, `AK-PD-13`, `KSB-EV-03` |
| `RBS-I02` | **Ambiente Hermético e `SOURCE_DATE_EPOCH` Determinístico** | O ambiente de construção deve operar sem acesso à rede, com sistema de arquivos de entrada somente leitura, relógio fixado via `SOURCE_DATE_EPOCH` e variáveis determinísticas (`KBUILD_BUILD_TIMESTAMP`, `KBUILD_BUILD_USER`, `KBUILD_BUILD_HOST`, `TZ=UTC`, `LC_ALL=C`); ausência de `SOURCE_DATE_EPOCH` ou acesso externo de rede aborta o build. | `K-I12`, `KSB-BM-09`, `D14`, `AK-PD-13` |
| `RBS-I03` | **Neutralidade Pré-Decisão entre `GCC` e `Clang/LLVM`** | `KDOC-15` estabelece critérios objetivos e falsificáveis para seleção entre `GCC` e `Clang/LLVM`, mas **não pré-seleciona** compilador nem versão concreta antes do fechamento formal de `D14` (`ADR-KSB-014`) e `AK-PD-13`. | `AK-I06`, `D14`, `ADR-KSB-014`, `AK-PD-13` |
| `RBS-I04` | **Hardening Obrigatório de Compilação e Ligação (`CFI`, `PAC`, `ShadowCallStack`, `KASLR`)** | O perfil de compilação pós-gate deve impor mitigações de integridade de fluxo de controle e memória compatíveis com a arquitetura alvo (`CFI`, `KASLR`, `STACKPROTECTOR_STRONG`, `FORTIFY_SOURCE`, `INIT_STACK_ALL_ZERO` em `x86_64`; `PAC` e `ShadowCallStack` aplicáveis quando `aarch64` for avaliada em fase pós-v0.1), vedando desabilitação silenciosa de flags de segurança. | `K-I02`, `K-I12`, `AK-PD-13`, `KSB-CS-05` |
| `RBS-I05` | **Paridade 1:1 com `KSB-BM-01..KSB-BM-12` e Política LTS (`D03` / `AK-PD-01`)** | Todo artefato compilado após autorização futura de `BUILD` exige preenchimento integral e auditável dos 12 campos do manifesto de identidade de build (`KSB-BM-01..KSB-BM-12`), preservando `Linux 6.18.y LTS` como trilha candidata sem congelamento prematuro de patchlevel (`D03`, `AK-PD-01`). | `D03`, `ADR-KSB-003`, `AK-PD-01`, `KSB-BM-01..12` |
| `RBS-I06` | **Verificação Criptográfica de Fontes, Patchsets e Toolchain** | Tarballs upstream, árvores Git, séries de patches `UPSTREAM_EXTENSION` (`AK-I08`) e binários da toolchain (`KSB-BM-07`) devem ser verificados por assinatura criptográfica e digest fixado antes do início do build; insumos sem assinatura válida falham fechado. | `K-I12`, `KSB-BM-04`, `KSB-BM-05`, `KSB-BM-07`, `K-T38` |
| `RBS-I07` | **SBOM `SPDX` Completo e Atestação `SLSA` / `in-toto`** | Cada build candidato deve emitir SBOM em formato `SPDX` canônico e predicado de proveniência `SLSA` / `in-toto` (`KSB-BM-12`, `KSB-EV-05`) vinculando fontes, patches, compilador, flags, `SOURCE_DATE_EPOCH` e digests de saída; ausência ou inconsistência de SBOM bloqueia emissão de evidência. | `D14`, `KSB-BM-12`, `KSB-EV-05`, `K-T38`, `K-T39` |
| `RBS-I08` | **Proveniência Verificável de `ReferenceValueSet` (`KBI-ADR-008` / `KBI-B08`)** | Todo `ReferenceValueSet` consumido por `ARKHE-OS-KERNEL-BOOT-INTEGRITY-CONTRACT-v0.1` (`KDOC-06`) e `KDOC-07`/`KDOC-08` deve derivar exclusivamente de artefatos com reprodutibilidade bit-a-bit comprovada, portando assinatura verificável, digest do manifesto de build e `validity_window` explícita; `ReferenceValueSet` sem proveniência ou vencido é rejeitado *fail-closed*. | `KBI-I08`, `KBI-T05`, `KBI-ADR-008`, `KBI-B08`, `BAS-ADR-008` |
| `RBS-I09` | **Acoplamento Somente-Metadados com `arkhe/core/` (`ARKHE-MOD-01`)** | `arkhe/core/` (`ARKHE-MOD-01`) consome exclusivamente metadados imutáveis de identidade de build e versão de ABI gerados no processo reproduzível (sem embutir segredos, timestamps não determinísticos ou caminhos de host), mantendo `IMPLEMENTATION = NOT_AUTHORIZED`. | `AK-I02`, `AK-I05`, `ARKHE-MOD-01`, `arkhe/core/` |
| `RBS-I10` | **Disciplina Epistêmica e Vedação de Promoção Prematura (`AOS-I20`)** | `KDOC-15` não autoriza `BUILD`, `PRODUCTION_CONFIG`, `IMPLEMENTATION` nem `FREEZE`, e proíbe reivindicar reprodutibilidade comprovada ou conformidade de cadeia de suprimentos antes da execução real do harness definido em `KDOC-16` (`TESTS = NOT_RUN`). | `K-I12`, `AOS-I20`, `K-T40`, `KSB-TC-027` |

---

## 3. Requisitos de Build Reproduzível Bit-a-Bit e Ambiente Hermético (`SOURCE_DATE_EPOCH`)

Para eliminar fontes de não-determinismo na compilação do substrato `ARKHE-OS / LINUX-KERNEL-SUBSTRATE`, o ambiente hermético futuro (condicionado à autorização posterior de `BUILD`) deve impor todos os controles abaixo:

| Dimensão de Determinismo | Requisito Normativo Obrigatório | Regra *Fail-Closed* em Caso de Violação |
| --- | --- | --- |
| **Relógio e Timestamp (`SOURCE_DATE_EPOCH`)** | Definir `SOURCE_DATE_EPOCH` a partir do timestamp canônico do commit/release fixado e propagá-lo para `KBUILD_BUILD_TIMESTAMP`, arquivos `cpio`/initramfs, metadados PE/UKI e cabeçalhos `utsrelease` (`KSB-BM-09`). | Ausência de `SOURCE_DATE_EPOCH` ou uso de relógio de parede local aborta o build imediatamente. |
| **Identidade de Host e Usuário** | Fixar `KBUILD_BUILD_USER=arkhe-builder`, `KBUILD_BUILD_HOST=arkhe-hermetic`, `KBUILD_BUILD_VERSION=1`, `LC_ALL=C`, `LANG=C` e `TZ=UTC`. | Vazamento de hostname, UID/GID local ou fuso horário no binário falha o teste de reprodutibilidade dupla. |
| **Normalização de Caminhos e Debuginfo** | Impor remapeamento determinístico de caminhos (`-ffile-prefix-map`, `-fdebug-prefix-map`, `-fmacro-prefix-map`) e ordenação determinística de entradas em arquivos/tarballs (`--sort=name`, `--numeric-owner`). | Presença de caminhos absolutos do host de build em símbolos, strings ou DWARF reprova `KSB-EV-03`. |
| **Isolamento Hermético de Rede e Entradas** | Execução em contêiner/sandbox sem interface de rede ativa, com imagem de toolchain fixada por digest imutável (`KSB-BM-07`) e árvore de fontes montada somente leitura (`KSB-BM-04`). | Tentativa de resolução DNS, download implícito ou modificação não registrada da árvore de fontes aborta o build. |
| **Verificação de Dupla Construção Independente** | Repetir a compilação em dois executores independentes variando intencionalmente diretório de trabalho, hostname, fuso horário do host e ordem de sistema de arquivos (`reprotest`/construção dual) e comparar digests `SHA-256` bit-a-bit (`KSB-EV-03`). | Diferença de qualquer byte entre construção A e construção B impõe falha bloqueante (`BUILD_NON_REPRODUCIBLE`). |
| **Separação de Assinatura e Determinismo** | A assinatura criptográfica do kernel/módulos/UKI ocorre em estágio segregado após a verificação bit-a-bit do binário não assinado, preservando chaves privadas fora do ambiente de compilação (`D10`, `KSB-BM-10`). | Presença de chave privada de produção dentro do ambiente hermético de build viola `K-I12` e falha fechado. |

---

## 4. Critérios Objetivos para Seleção de Toolchain (`GCC` vs `Clang/LLVM`) e Hardening

Em observância estrita a `AK-I06`, `D14` e `AK-PD-13`, esta seção **não seleciona** `GCC` nem `Clang/LLVM`; ela estabelece a matriz objetiva de avaliação que sustentará a futura ADR de decisão (`ADR-KSB-014` / `AK-PD-13`):

### 4.1 Matriz Comparativa Objetiva (`GCC` vs `Clang/LLVM`)

| Critério Objetivo | `Clang/LLVM` (Candidato A) | `GCC` (Candidato B) | Critério de Decisão Verificável (`D14` / `AK-PD-13`) |
| --- | --- | --- | --- |
| **Integridade de Fluxo de Controle (`CFI`)** | Suporte nativo a `CONFIG_CFI_CLANG` (kCFI) para chamadas indiretas no Linux LTS. | Sem kCFI nativo equivalente; depende de plugins GCC específicos e mitigações complementares (`IBT`/CET em hardware). | Avaliar cobertura efetiva de chamadas indiretas no perfil `AOS-HW-REF-001` (`x86_64`) sem regressão de estabilidade. |
| **Proteção de Pilha (`ShadowCallStack` / `PAC`)** | Suporte integrado a `ShadowCallStack` e `PAC` (`aarch64`, fora do escopo v0.1; relevante para portabilidade pós-v0.1). | Suporte a `PAC` (`aarch64`) e `STACKPROTECTOR_STRONG` + plugins de limpeza de pilha (`structleak`/`stackleak`). | Registrar compatibilidade com o perfil inicial `x86_64` (`AOS-HW-REF-001`) e trilha futura `aarch64` (`KDOC-14`). |
| **Reprodutibilidade Bit-a-Bit e Hermetismo** | Toolchain unificada (`clang`, `lld`, `llvm-objcopy`, `llvm-ar`) com menor superfície de variação entre utilitários. | Ecossistema maduro (`gcc` + `binutils`) com histórico amplo de builds reproduzíveis no kernel Linux LTS. | Exigir `0 bytes` de divergência em construção dupla independente (`KSB-EV-03`) antes de aprovar qualquer candidato. |
| **Plugins de Hardening e `RANDSTRUCT`** | Suporte a `CONFIG_INIT_STACK_ALL_ZERO`, `FORTIFY_SOURCE` e LTO fino/completo com verificação de compatibilidade LTS. | Suporte amplo a `GCC_PLUGINS` (`RANDSTRUCT`, `LATENT_ENTROPY`, `STACKLEAK`), exigindo cuidado adicional com determinismo de sementes. | Qualquer uso de `RANDSTRUCT` exige semente determinística controlada ou exclusão explícita documentada em `ADR-KSB-014`. |
| **Integração com `Linux 6.18.y LTS` e Rebase CVE (`D03`)** | Exige validação contínua contra a matriz de versões suportadas pelo `Linux 6.18.y LTS` a cada patchlevel. | Compilador de referência primário do upstream Linux LTS com menor risco de regressão em backports de CVE. | A seleção final em `D14` deve demonstrar compatibilidade contínua com a política de rebase definida em `D03` / `AK-PD-01`. |

### 4.2 Perfil Normativo de Hardening de Compilação e Ligação

Independentemente do compilador escolhido em `D14` / `AK-PD-13`, o perfil de compilação pós-gate (sem gerar `.config` nesta fase — `PRODUCTION_CONFIG = NOT_GENERATED`) deve especificar e verificar objetivamente:

1. **`CFI` (Control Flow Integrity):** proteção de fluxo de controle em chamadas indiretas (`kCFI` / suporte de hardware CET-IBT quando disponível no perfil `AOS-HW-REF-001`).
2. **`KASLR` (Kernel Address Space Layout Randomization):** randomização obrigatória do layout de endereço do kernel em tempo de boot (sem afetar a reprodutibilidade bit-a-bit da imagem estática em disco).
3. **`PAC` e `ShadowCallStack`:** requisitos obrigatórios mapeados para a extensão futura `aarch64` (`EXTENSION_PENDING_SCHEMA_V0_2` em `KDOC-14`), mantidos explícitos na especificação de toolchain para impedir regressão arquitetural multi-plataforma; em `x86_64` v0.1, complementados por `STACKPROTECTOR_STRONG`, `INIT_STACK_ALL_ZERO`, `FORTIFY_SOURCE`, `STRICT_KERNEL_RWX` e `STRICT_MODULE_RWX`.
4. **Proibição de Depuração Insegura em Produção:** flags de depuração que exponham símbolos/interfaces privilegiadas (`kexec`, `debugfs`, `/dev/mem`, módulos não assinados) permanecem bloqueadas em alinhamento com `D04`, `D13` e `AK-PD-12`.

---

## 5. Cadeia de Suprimentos, SBOM `SPDX` e Proveniência de `ReferenceValueSet`

### 5.1 SBOM `SPDX` e Atestação de Proveniência (`KSB-BM-12` / `KSB-EV-05`)

Todo artefato produzido após futura autorização de `BUILD` deve ser acompanhado por um pacote de cadeia de suprimentos verificável contendo:

1. **Manifesto de Identidade de Build (`KSB-BM-01..KSB-BM-12`):** registro canônico contendo série LTS (`KSB-BM-01`), política de patchlevel (`KSB-BM-02`), URI/espelho upstream (`KSB-BM-03`), digest `SHA-256` da árvore de fontes (`KSB-BM-04`), manifesto e assinaturas do patchset (`KSB-BM-05`), identificador do perfil Kconfig (`KSB-BM-06`), identidade e digests da toolchain (`KSB-BM-07`), arquitetura alvo `AOS-HW-REF-001` (`KSB-BM-08`), `SOURCE_DATE_EPOCH` e variáveis herméticas (`KSB-BM-09`), referência de chave/âncora de assinatura (`KSB-BM-10`), digests de saída (`KSB-BM-11`) e referência de proveniência/SBOM (`KSB-BM-12`).
2. **SBOM em formato `SPDX`:** inventário completo de todos os componentes de entrada (kernel upstream, patches `UPSTREAM_EXTENSION`, módulos `arkhe/` quando autorizados, compilador, linker, bibliotecas de build e gerador de `initramfs`), com licenças, versões exatas e digests criptográficos.
3. **Atestação `SLSA` / `in-toto`:** declaração assinada vinculando o comando de build hermético, os insumos fixados e os digests de saída, verificável de forma independente sem confiança implícita no executor de CI (`KSB-EV-05`).

### 5.2 Proveniência e Governança de `ReferenceValueSet` (`KBI-ADR-008` / `KBI-B08`)

Para desbloquear futuramente `KBI-B08` e subsidiar o fechamento de `KBI-ADR-008` (e `BAS-ADR-008` em `KDOC-07`), a emissão de todo `ReferenceValueSet` deve obedecer ao fluxo normativo *fail-closed* abaixo:

1. **Origem Exclusiva em Build Reproduzível Comprovado:** um `ReferenceValueSet` só pode ser gerado a partir de artefatos cuja construção dupla independente confirmou igualdade bit-a-bit (`RBS-I01`, `KSB-EV-03`).
2. **Vínculo Criptográfico de Proveniência:** cada `ReferenceValueSet` referencia explicitamente o digest do manifesto `KSB-BM-01..12`, o SBOM `SPDX`, a atestação `SLSA`/`in-toto` e o identificador de release, preservando a neutralidade de PCRs concretos (`PCR = NOT_SELECTED` até `AK-PD-05`).
3. **Assinatura e Janela de Validade (`validity_window`):** o conjunto de referência deve portar assinatura criptográfica verificável sob custódia de chaves definida em `D10` / `AK-PD-06` (`TRUST_ANCHORS = NOT_SELECTED`) e janela temporal explícita (`validity_window`) com suporte a revogação monotônica.
4. **Regra *Fail-Closed* no Verificador de Boot:** qualquer `ReferenceValueSet` expirado, sem assinatura válida, sem vínculo a build reproduzível ou com divergência de digest é rejeitado imediatamente com veredito `BOOT_INTEGRITY_UNTRUSTED` ou `BOOT_INTEGRITY_INDETERMINATE` (`KBI-I08`, `KBI-T05`, `BAS-TC-021`, `BAS-TC-022`).

---

## 6. Vínculos de Decisão e Rastreabilidade Normativa

Esta especificação **não resolve nem fecha prematuramente** nenhuma decisão pendente. Todas as âncoras abaixo permanecem `PENDING` ou `BLOCKED` até deliberação formal e evidência empírica em `KDOC-16`:

| Âncora de Decisão / Bloqueio | Origem | Status Atual | Impacto Normativo sobre `KDOC-15` |
| --- | --- | --- | --- |
| `D03` | Threat Model (`KDOC-04`) | `PENDING` | Fixa a política da série `Linux 6.18.y LTS`, critério de congelamento de patchlevel e janela de absorção de CVEs. |
| `ADR-KSB-003` | Security Baseline (`KDOC-05`) | `PENDING` | Formaliza a trilha LTS, manifesto `KSB-BM-01..07` e evidências `KSB-EV-01` / `KSB-EV-02` / `KSB-EV-03`. |
| `AK-PD-01` | Unified Source Tree (`KDOC-02`) | `PENDING` | Define versão exata da série Linux LTS upstream, janela de suporte e política de rebase de segurança (Gate `G2`). |
| `D14` | Threat Model (`KDOC-04`) | `PENDING` | Fixa a toolchain, prova de build reproduzível bit-a-bit, harness `KSB-TC-001..027` e ancoragem externa do `Effect Ledger`. |
| `ADR-KSB-014` | Security Baseline (`KDOC-05`) | `PENDING` | Formaliza a decisão `GCC` vs `Clang/LLVM`, ambiente hermético (`KSB-BM-09`), SBOM `SPDX` e `SLSA`/`in-toto` (`KSB-EV-03`, `KSB-EV-05`). |
| `AK-PD-13` | Unified Source Tree (`KDOC-02`) | `PENDING` | Define compilador fixado, flags de hardening (`CFI`, `PAC`, `ShadowCallStack`, `KASLR`) e prova bit-a-bit no Gate `G12`. |
| `KBI-ADR-008` | Boot Integrity Contract (`KDOC-06`) | `PENDING` | Define governança, assinatura e janela de validade de `ReferenceValueSet` por release (`BAS-ADR-008`). |
| `KBI-B08` | Boot Integrity Contract (`KDOC-06`) | `BLOCKED` | Bloqueio de proveniência de `ReferenceValueSet`; só pode ser fechado após aprovação de `KBI-ADR-008` e execução das evidências de `KDOC-15` / `KDOC-16`. |

---

## 7. Matriz de Testes Negativos Especificados (`RBS-NT-01..RBS-NT-10` — Todos `NOT_RUN`)

Todos os 10 casos negativos abaixo permanecem estritamente **`NOT_RUN`** até autorização futura de implementação/build e construção do harness em `KDOC-16`:

| ID | Teste Negativo Obrigatório | Invariante | Ameaça | Resultado Esperado (*Fail-Closed*) | Estado |
| --- | --- | --- | --- | --- | --- |
| `RBS-NT-01` | Duas compilações independentes produzem divergência de 1 bit no digest `SHA-256` da imagem de kernel | `RBS-I01` | `K-T38`, `K-T39` | Build reprovado imediatamente (`BUILD_NON_REPRODUCIBLE`); bloqueia emissão de `KSB-EV-03` e `ReferenceValueSet` (`KSB-TC-026`). | `NOT_RUN` |
| `RBS-NT-02` | Execução de build hermético sem `SOURCE_DATE_EPOCH` definido ou com relógio de parede local | `RBS-I02` | `K-T38` | Abortamento imediato *fail-closed* antes da invocação do compilador (`KSB-BM-09`). | `NOT_RUN` |
| `RBS-NT-03` | Tentativa de acesso à rede ou download implícito de dependência durante o build hermético | `RBS-I02`, `RBS-I06` | `K-T38` | Bloqueio de rede no sandbox hermético e falha imediata da compilação. | `NOT_RUN` |
| `RBS-NT-04` | Árvore de fontes upstream ou patchset `UPSTREAM_EXTENSION` com assinatura ausente, revogada ou digest divergente | `RBS-I06` | `K-T38`, `K-T39` | Rejeição imediata dos insumos (`KSB-BM-04`, `KSB-BM-05`) sem iniciar compilação (`KSB-TC-026`). | `NOT_RUN` |
| `RBS-NT-05` | Build candidato tenta desabilitar silenciosamente `CFI`, `KASLR`, `STACKPROTECTOR_STRONG` ou `PAC`/`ShadowCallStack` (quando aplicável) | `RBS-I04` | `K-T39` | Auditoria de flags/binário falha fechado e bloqueia promoção do artefato. | `NOT_RUN` |
| `RBS-NT-06` | Pacote de entrega emitido sem SBOM `SPDX` canônico ou sem atestação `SLSA`/`in-toto` vinculada a `KSB-BM-12` | `RBS-I07` | `K-T38`, `K-T39` | Rejeição imediata na verificação de cadeia de suprimentos (`KSB-EV-05`). | `NOT_RUN` |
| `RBS-NT-07` | Emissão de `ReferenceValueSet` a partir de build não reproduzível, sem assinatura válida ou com `validity_window` vencida | `RBS-I08` | `KBI-T05`, `K-T39` | Rejeição *fail-closed* pelo verificador com `BOOT_INTEGRITY_UNTRUSTED` / `BOOT_INTEGRITY_INDETERMINATE` (`KBI-TC-008`, `BAS-TC-021`). | `NOT_RUN` |
| `RBS-NT-08` | Tentativa de pré-selecionar silenciosamente `GCC` ou `Clang/LLVM` ou congelar patchlevel LTS antes do fechamento de `D03`/`D14`/`AK-PD-01`/`AK-PD-13` | `RBS-I03`, `RBS-I05` | `K-T40` | Falha na guarda consumidora por violação de estado `PENDING` em `kernel-open-decisions-register-v0.1.json`. | `NOT_RUN` |
| `RBS-NT-09` | Presença de arquivo `.config` de produção ou código-fonte em `arkhe/core/` enquanto vigorarem `PRODUCTION_CONFIG = NOT_GENERATED` e `IMPLEMENTATION = NOT_AUTHORIZED` | `RBS-I09`, `RBS-I10` | `K-T40` | Falha imediata *fail-closed* nas suítes consumidoras (`test_kernel_unified_source_tree.py` e `test_kernel_open_decisions_register.py`). | `NOT_RUN` |
| `RBS-NT-10` | Alegação prematura de autorização de build operacional, aprovação de testes ou homologação sem execução empírica do harness `KDOC-16` | `RBS-I10` | `K-T40` | Rejeição imediata *fail-closed* por violação de disciplina epistêmica `AOS-I20` (`KSB-TC-027`). | `NOT_RUN` |

---

## 8. Verificação Consumidora *Fail-Closed*

Este documento normativo (`KDOC-15`) é validado automaticamente pela suíte consumidora em:

- `tests/test_kernel_open_decisions_register.py::test_kdoc_15_reproducible_build_spec_fail_closed` (executada em `.github/workflows/contracts-guard.yml`)

A remoção deste arquivo, a adulteração de qualquer uma das 6 travas obrigatórias (`IMPLEMENTATION = NOT_AUTHORIZED`, `PRODUCTION_CONFIG = NOT_GENERATED`, `BUILD = NOT_AUTHORIZED`, `TESTS = NOT_RUN`, `HOMOLOGATION = NOT_ESTABLISHED`, `FREEZE = NOT_AUTHORIZED`), a omissão do módulo demarcado (`arkhe/core/`, `ARKHE-MOD-01`), a omissão das âncoras normativas (`D03`, `D14`, `ADR-KSB-003`, `ADR-KSB-014`, `AK-PD-01`, `AK-PD-13`, `KBI-ADR-008`, `KBI-B08`), a omissão dos requisitos de domínio (`SOURCE_DATE_EPOCH`, `GCC`, `Clang/LLVM`, `CFI`, `PAC`, `ShadowCallStack`, `KASLR`, `SPDX`, `ReferenceValueSet`, `RBS-I01..RBS-I10`, `RBS-NT-01..RBS-NT-10`), ou a divergência de status em `docs/contracts/kernel-open-decisions-register-v0.1.json` e `docs/contracts/ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1.md` fazem o teste consumidor falhar imediatamente em modo *fail-closed*.
