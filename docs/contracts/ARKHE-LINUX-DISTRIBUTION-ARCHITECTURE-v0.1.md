# Arquitetura da Distribuição Linux Arkhe — `ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1`

> **AVISO EPISTÊMICO E TRAVAS OBRIGATÓRIAS DE NÃO-AUTORIZAÇÃO (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1`
> - **Versão:** `v0.1.0 · Normative Draft`
> - **Estado Normativo Obrigatório:** `ARCHITECTURE_PROPOSAL`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Substrato Oficial (`§2.4`):** `ARKHE-OS / LINUX-KERNEL-SUBSTRATE`
> - **Princípio Epistêmico (`AOS-I20`):** provar, não prometer — nenhuma propriedade de distribuição, build, boot ou imagem ISO é promovida de especificada para implementada ou homologada sem evidência reproduzível.
> - **Travas Obrigatórias de Não-Autorização (12 travas vigentes):**
>   - `ARTIFACT_STATUS=ARCHITECTURE_PROPOSAL`
>   - `IMPLEMENTATION=NOT_AUTHORIZED`
>   - `BUILD_PIPELINE=NOT_IMPLEMENTED`
>   - `KERNEL_CONFIG=NOT_GENERATED`
>   - `BOOTABLE_ISO=NOT_IMPLEMENTED`
>   - `IMAGE_BUILD=NOT_AUTHORIZED`
>   - `PACKAGE_REPO=NOT_PROVISIONED`
>   - `HARDWARE_TARGET=NOT_SELECTED`
>   - `TESTS=NOT_RUN`
>   - `HOMOLOGATION=NOT_ESTABLISHED`
>   - `PRODUCTION_RELEASE=NOT_AUTHORIZED`
>   - `FREEZE=NOT_AUTHORIZED`

---

## 1. Propósito, Escopo Estrito e Quadro das 12 Travas de Não-Autorização (*Fail-Closed*)

Este documento materializa o contrato normativo pré-implementação **`ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1`** para a arquitetura da distribuição **`ARKHE-LINUX`** no repositório `rafael-arkhe/arkhe-os`. Seu objetivo exclusivo é estabelecer, antes de qualquer pipeline de build, geração de `.config`, empacotamento ou construção de ISO bootável, os **10 planos arquiteturais (`P1–P10`)**, os **10 subsistemas (`AL-SUB-01..AL-SUB-10`)**, as **5 variantes (`DESKTOP`, `SERVER`, `WSL`, `EDGE`, `ARKHE-RECOVERY`)**, os **12 invariantes (`AL-I01..AL-I12`)**, as **14 ameaças (`AL-T01..AL-T14`)**, os **10 bloqueios (`AL-B01..AL-B10`)**, as **12 travas obrigatórias de não-autorização**, a **separação estrita da baseline WSL `Ubuntu 24.04.5 LTS` (`NXocXGO8Ww4`)** e a **reconciliação formal** com `docs/rfcs/RFC-0001-ArkheOS-Distro.md` e `docs/PC_INSTALLATION.md`.

### 1.1 Quadro Normativo das 12 Travas de Não-Autorização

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

---

## 2. Os 10 Planos Arquiteturais (`P1–P10`)

A distribuição `ARKHE-LINUX` organiza-se em **10 planos estritamente estratificados (`P1` na base de hardware/boot até `P10` nas interfaces de operação e auditoria)**. Nenhuma camada superior pode contornar controles ou contratos das camadas inferiores:

<!-- BEGIN: AL-PLANES -->
| Plano | Nome do Plano | Responsabilidade Normativa | Contratos / Referências Vinculadas |
| --- | --- | --- | --- |
| `P1` | **Hardware Trust Root & Boot Integrity** | Cadeia de inicialização verificada, medição de firmware/bootloader e interface neutra com raiz de confiança de hardware (`HARDWARE_TARGET=NOT_SELECTED`). | `AOS-HW-001`, `AOS-BOOT-001`, `ARKHE-OS-KERNEL-BOOT-ATTESTATION-EVIDENCE-SCHEMA-v0.1` |
| `P2` | **Linux Kernel Substrate** | Substrato oficial `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` baseado em Linux LTS modular com `LSM`, `Landlock`, `seccomp`, *namespaces* e `cgroups v2`, sem fork destrutivo. | `ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1` (`KDOC-01..KDOC-16`) |
| `P3` | **Immutable Base & Filesystem Layer** | Sistema raiz somente-leitura verificado por integridade, separação estrita entre base imutável e dados persistentes, e atualizações atômicas com suporte a rollback. | `AOS-FS-001`, `AOS-BOOT-001` |
| `P4` | **System Services, Init & Isolation Plane** | Supervisão de serviços do sistema com sandboxing estrito, isolamento de processos, mediação de IPC e contenção de rede/egresso por padrão. | `AOS-PROC-001`, `AOS-IPC-001`, `AOS-NET-001`, `AOS-EGRESS-001` |
| `P5` | **Arkhe Trust Layer & Authority Plane** | Camada de autoridade, capacidades, validação de escopo e decisão de política em espaço de usuário (`ATK-M01..M12`), reutilizando `arkhe-usf`, `arkhe-os-core` e `arkhe-exec`. | `AOS-AUTH-001`, `AOS-IDENTITY-BINDING-001`, `docs/ARKHE-OS-V0.1-BASELINE.md` |
| `P6` | **Ledger, Provenance & Evidence Plane** | Registro *append-only* de intenções, efeitos, proveniência e recibos verificáveis offline sobre `arkhe-os-wormgraph` (WAL + MMR). | `AOS-EFFECT-001`, `AOS-PROVENANCE-001`, `AOS-EVIDENCE-001` |
| `P7` | **Package, Supply Chain & Reproducible Build Plane** | Governança de fontes, builds reproduzíveis bit-a-bit, SBOM, assinaturas criptográficas e transparência de artefatos (`BUILD_PIPELINE=NOT_IMPLEMENTED`). | `AL-B04`, `AL-B05`, `AL-B06` |
| `P8` | **Recovery, Rollback & Containment Plane** | Contenção emergencial, kill-switch independente, reconciliação pós-falha, rollback atômico e modo de recuperação preservado (`ARKHE-RECOVERY`). | `AOS-RECOVERY-001`, `AOS-NET-CONTAINMENT-001` |
| `P9` | **Runtime Variants & Deployment Profiles Plane** | Composição controlada das 5 variantes oficiais (`DESKTOP`, `SERVER`, `WSL`, `EDGE`, `ARKHE-RECOVERY`) preservando paridade de núcleo e sem colisão com `NXocXGO8Ww4`. | `AL-I05`, `AL-I06`, `AL-B07`, `AL-B08` |
| `P10` | **User Interfaces, Administration & Audit Plane** | Interfaces CLI, TUI, diagnóstico local e exportação de auditoria que exibem o estado decidido pelo núcleo de confiança sem jamais conceder autoridade implícita. | `AOS-EVENT-001`, `AOS-I20` |
<!-- END: AL-PLANES -->

---

## 3. Os 10 Subsistemas Normativos (`AL-SUB-01..AL-SUB-10`)

Os 10 planos acima se concretizam arquiteturalmente em **10 subsistemas disjuntos e auditáveis**, cada um com fronteira explícita e status `IMPLEMENTATION=NOT_AUTHORIZED`:

<!-- BEGIN: AL-SUBSYSTEMS -->
| ID | Subsistema | Plano Primário | Escopo Funcional Demarcado | Estado Atual |
| --- | --- | --- | --- | --- |
| `AL-SUB-01` | **Boot & Measurement Subsystem** | `P1` | Coordena cadeia de boot medida, verificação pré-montagem e entrega de evidências brutas ao verificador em espaço de usuário. | `NOT_AUTHORIZED` |
| `AL-SUB-02` | **Kernel Substrate & Enforcement Hooks Subsystem** | `P2` | Gerencia integração não destrutiva com Linux LTS upstream e pontos de imposição (`LSM`, `Landlock`, `seccomp`, `cgroups v2`). | `NOT_AUTHORIZED` |
| `AL-SUB-03` | **Immutable Rootfs & Storage Integrity Subsystem** | `P3` | Mantém sistema de arquivos raiz imutável, verificação de blocos/arquivos, partições A/B e separação de estado persistente. | `NOT_AUTHORIZED` |
| `AL-SUB-04` | **Service Supervision & Sandbox Subsystem** | `P4` | Controla ciclo de vida de serviços do sistema sob privilégio mínimo, isolamento de namespaces e fronteiras IPC autenticadas. | `NOT_AUTHORIZED` |
| `AL-SUB-05` | **Trust Authority & Policy Engine Subsystem** | `P5` | Executa autoridade de capacidades, validação de escopo e decisão *fail-closed* em espaço de usuário (`ATK-M01..M06`). | `NOT_AUTHORIZED` |
| `AL-SUB-06` | **Evidence Ledger & Provenance Subsystem** | `P6` | Persiste intenções, resultados e provas de inclusão verificáveis offline via `arkhe-os-wormgraph` (`ATK-M07`, `ATK-M08`, `ATK-M11`). | `NOT_AUTHORIZED` |
| `AL-SUB-07` | **Packaging, Signing & Reproducibility Subsystem** | `P7` | Governa empacotamento verificável, geração de SBOM, assinatura criptográfica e validação de reprodutibilidade de artefatos. | `NOT_IMPLEMENTED` |
| `AL-SUB-08` | **Recovery, Rollback & Quarantine Subsystem** | `P8` | Opera quarentena, interrupção determinística, reconciliação pós-falha (`ATK-M09`, `ATK-M10`, `ATK-M12`) e rollback seguro. | `NOT_AUTHORIZED` |
| `AL-SUB-09` | **Network & Egress Containment Subsystem** | `P4` | Impõe políticas restritivas de rede, filtro de egresso por padrão e isolamento de tráfego por perfil e variante. | `NOT_AUTHORIZED` |
| `AL-SUB-10` | **Operator CLI, Diagnostics & Epistemic Telemetry Subsystem** | `P10` | Fornece ferramentas de administração, inspeção forense e exposição honesta de estados (`OBSERVED`, `VERIFIED`, `INDETERMINATE`). | `NOT_AUTHORIZED` |
<!-- END: AL-SUBSYSTEMS -->

---

## 4. As 5 Variantes Oficiais (`DESKTOP`, `SERVER`, `WSL`, `EDGE`, `ARKHE-RECOVERY`)

Toda futura composição da distribuição `ARKHE-LINUX` deve pertencer exclusivamente a uma das **5 variantes fechadas** abaixo. Variantes alteram apenas o perfil de implantação e a superfície de serviços habilitados — **nunca** enfraquecem os invariantes do núcleo (`AL-I05`):

<!-- BEGIN: AL-VARIANTS -->
| Variante | Perfil de Implantação | Superfície e Capacidades Previstas | Restrição Normativa (*Fail-Closed*) | Estado Atual |
| --- | --- | --- | --- | --- |
| `DESKTOP` | Estação de trabalho verificável | Ambiente gráfico isolado, ferramentas CLI/TUI, verificação local de artefatos e transparência epistêmica para operadores humanos. | UI não possui autoridade operacional própria (`AL-I02`); sessão gráfica isolada do plano `P5`/`P6`. | `IMAGE_BUILD=NOT_AUTHORIZED` |
| `SERVER` | Nó de servidor *headless* endurecido | Execução de serviços verificáveis sem pilha gráfica, contenção estrita de rede/egresso (`AL-SUB-09`) e auditoria contínua em `P6`. | Zero serviços de rede não autorizados; atualizações exclusivamente atômicas com rollback verificado. | `IMAGE_BUILD=NOT_AUTHORIZED` |
| `WSL` | Variante futura para Windows Subsystem for Linux | Integração Linux controlada sobre WSL2 alinhada aos contratos `ARKHE-LINUX` sem assumir contenção adversarial do hipervisor guest. | Estritamente separada da baseline fechada `Ubuntu 24.04.5 LTS` (`NXocXGO8Ww4`); `WSL2` nunca é declarado sandbox adversarial (`AL-I06`). | `IMAGE_BUILD=NOT_AUTHORIZED` |
| `EDGE` | Perfil compacto para dispositivos de borda | Pegada reduzida de memória/disco, conjunto mínimo de serviços, verificação offline de integridade e atualização atômica tolerante a quedas. | Proibido remover verificação de integridade ou fallback de recuperação para reduzir tamanho de imagem. | `IMAGE_BUILD=NOT_AUTHORIZED` |
| `ARKHE-RECOVERY` | Ambiente mínimo de recuperação e auditoria | Modo mínimo somente-leitura para diagnóstico, verificação offline de recibos, restauração de slot anterior e reconciliação `AOS-RECOVERY-001`. | Deve permanecer inicializável e funcional mesmo diante de falha dos planos `P5–P10` (`AL-I10`). | `IMAGE_BUILD=NOT_AUTHORIZED` |
<!-- END: AL-VARIANTS -->

---

## 5. Os 12 Invariantes Arquiteturais (`AL-I01..AL-I12`)

Todos os **12 invariantes** abaixo são obrigatórios e verificáveis em modo *fail-closed* sobre a arquitetura da distribuição `ARKHE-LINUX`:

<!-- BEGIN: AL-INVARIANTS -->
| ID | Nome do Invariante | Regra Normativa Verificável (*Fail-Closed*) |
| --- | --- | --- |
| `AL-I01` | **Substrato Linux LTS oficial não destrutivo** | A distribuição adota exclusivamente `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` sobre base Linux LTS modular sem fork destrutivo, respeitando `ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1` e a regra terminológica `§2.4`. |
| `AL-I02` | **Autoridade em espaço de usuário sem privilégio implícito de UI** | O Arkhe Trust Layer (`ATK-M01..M12`) permanece em espaço de usuário (`P5`); interfaces gráficas, CLI, TUI ou perfis de variante apenas apresentam decisões do núcleo e nunca concedem autoridade operacional implícita. |
| `AL-I03` | **Imutabilidade e integridade verificada da base** | A raiz do sistema operacional é somente-leitura e verificada por integridade (`P3`), com separação estrita entre base imutável, configuração e estado persistente, exigindo atualizações atômicas reversíveis. |
| `AL-I04` | **Operação *fail-closed* universal** | Qualquer falha de integridade de boot, verificação de pacote, política ausente, revogação expirada ou estado `INDETERMINATE` bloqueia a execução de efeitos ou transita para `ARKHE-RECOVERY`. |
| `AL-I05` | **Paridade de núcleo entre as 5 variantes** | As variantes `DESKTOP`, `SERVER`, `WSL`, `EDGE` e `ARKHE-RECOVERY` compartilham os mesmos invariantes de confiança, autoridade e evidência; nenhuma variante pode desabilitar verificações centrais silenciosamente. |
| `AL-I06` | **Separação estrita da baseline WSL `Ubuntu 24.04.5 LTS` (`NXocXGO8Ww4`)** | A variante futura `ARKHE-LINUX` `WSL` permanece completamente segregada da baseline operacional fechada `ARKHE-WIN11-WSL2-E1-001` (`Ubuntu 24.04.5 LTS`, loop `NXocXGO8Ww4`) e preserva a declaração de que `WSL2` não é sandbox adversarial. |
| `AL-I07` | **Proibição de artefatos de build, `.config` ou ISO prematuros** | Enquanto vigorarem `IMPLEMENTATION=NOT_AUTHORIZED`, `BUILD_PIPELINE=NOT_IMPLEMENTED`, `KERNEL_CONFIG=NOT_GENERATED` e `BOOTABLE_ISO=NOT_IMPLEMENTED`, é proibido introduzir pipeline de build de distro, `.config` de kernel ou reivindicar geração de ISO bootável. |
| `AL-I08` | **Cadeia de suprimentos verificável e builds reproduzíveis** | Toda futura imagem ou pacote exige código-fonte rastreável, dependências fixadas, SBOM verificável, assinatura criptográfica e reprodutibilidade bit-a-bit antes de qualquer promoção. |
| `AL-I09` | **Neutralidade de plataforma, hardware e base upstream** | Hardware concreto, TPM/TEE, índices de PCR, chaves de produção e escolha definitiva da base upstream permanecem abertos (`HARDWARE_TARGET=NOT_SELECTED`); decisões históricas de `RFC-0001` (como Debian 13) não estão congeladas. |
| `AL-I10` | **Preservação absoluta de recuperação e rollback** | O plano `P8` e a variante `ARKHE-RECOVERY` devem permanecer alcançáveis e íntegros para rollback atômico e reconciliação `AOS-RECOVERY-001`, sem dependência de serviços dos planos superiores. |
| `AL-I11` | **Honestidade epistêmica e veracidade de `arkhe-iso` (`AOS-I20`)** | Toda documentação operacional e arquitetural deve refletir o estado real do repositório: `crates/arkhe-iso/src/builder.rs` escreve apenas um volume ISO 9660 mínimo não-bootável, sendo proibida qualquer alegação contrária. |
| `AL-I12` | **Governança *fail-closed* das 12 travas e 10 bloqueios** | Nenhuma das 12 travas de não-autorização (`AL-L01..AL-L12`) pode ser removida ou relaxada sem o fechamento formal e auditável dos 10 bloqueios (`AL-B01..AL-B10`) e atualização sincronizada dos testes consumidores. |
<!-- END: AL-INVARIANTS -->

---

## 6. Modelo de Ameaças — As 14 Ameaças (`AL-T01..AL-T14`)

O modelo de ameaças abaixo mapeia as **14 ameaças primárias** sobre a superfície da distribuição `ARKHE-LINUX` segundo STRIDE:

<!-- BEGIN: AL-THREATS -->
| ID | Categoria STRIDE | Vetor de Ataque / Ameaça | Planos Afetados | Mitigação Normativa e Controle *Fail-Closed* |
| --- | --- | --- | --- | --- |
| `AL-T01` | Tampering | Adulteração da cadeia de boot, bootloader, kernel ou `initramfs` antes da montagem do sistema raiz. | `P1`, `P2` | Medição e verificação de boot em `P1` (`AOS-BOOT-001`) com bloqueio ou entrada em `ARKHE-RECOVERY` (`AL-I04`, `AL-I10`). |
| `AL-T02` | Tampering | Modificação persistente do sistema de arquivos raiz (`/usr` ou binários base) em disco ou em tempo de execução. | `P3` | Raiz imutável somente-leitura com verificação criptográfica de integridade (`AL-I03`, `AL-SUB-03`). |
| `AL-T03` | Spoofing / Tampering | Injeção de pacote adulterado, dependência não fixada ou artefato sem procedência na cadeia de build. | `P7` | Builds reproduzíveis, SBOM, assinaturas verificadas e política de origem estrita (`AL-I08`, `AL-B04`, `AL-B06`). |
| `AL-T04` | Spoofing | Uso indevido ou engano operacional tratando o volume ISO 9660 não-bootável de `arkhe-iso` como mídia oficial inicializável. | `P7`, `P10` | Correção epistêmica explícita em `docs/PC_INSTALLATION.md`, trava `BOOTABLE_ISO=NOT_IMPLEMENTED` e validação em teste consumidor (`AL-I11`). |
| `AL-T05` | Elevation of Privilege | Escalação de privilégio a partir de componente de UI (`DESKTOP`/CLI/TUI) para autoridade operacional sem decisão de `P5`. | `P5`, `P10` | Separação estrita entre apresentação (`P10`) e autoridade (`P5`), exigindo decisão explícita `AOS-AUTH-001` (`AL-I02`). |
| `AL-T06` | Elevation of Privilege | Falsa premissa de isolamento adversarial na variante `WSL` ou contaminação cruzada com a baseline `Ubuntu 24.04.5 LTS` (`NXocXGO8Ww4`). | `P9` | Segregação explícita entre `ARKHE-LINUX` `WSL` e `ARKHE-WIN11-WSL2-E1-001`, mantendo que `WSL2` não é sandbox adversarial (`AL-I06`). |
| `AL-T07` | Tampering / Repudiation | Ataque de downgrade (rollback malicioso) forçando o sistema a inicializar versão antiga com vulnerabilidades conhecidas. | `P1`, `P3`, `P8` | Controle de versão monotônica e validação de metadados assinados de atualização A/B antes da ativação (`AL-I03`, `AL-B09`). |
| `AL-T08` | Denial of Service | Corrupção ou bloqueio do ambiente de recuperação (`ARKHE-RECOVERY`), impedindo diagnóstico ou restauração após falha. | `P8`, `P9` | Isolamento estrutural da variante `ARKHE-RECOVERY` sem dependência de serviços de `P5–P10` (`AL-I10`). |
| `AL-T09` | Information Disclosure | Exfiltração de dados ou comunicação não autorizada a partir de serviços em variantes `SERVER` ou `EDGE`. | `P4`, `P9` | Política de rede e egresso negado por padrão em `AL-SUB-09` (`AOS-NET-001`, `AOS-EGRESS-001`). |
| `AL-T10` | Elevation of Privilege | Escape de serviço sandboxed ou abuso de canal IPC não autenticado entre daemons do sistema. | `P2`, `P4` | Sandboxing de unidades, `seccomp`, `Landlock`, *namespaces* e mediação de IPC (`AOS-IPC-001`, `AL-SUB-04`). |
| `AL-T11` | Repudiation / Tampering | Adulteração ou truncamento do ledger de evidências e proveniência (`P6`) para ocultar efeitos executados. | `P6` | Ledger *append-only* com provas MMR e verificação offline sobre `arkhe-os-wormgraph` (`AOS-EFFECT-001`, `AOS-EVIDENCE-001`). |
| `AL-T12` | Tampering | Drift de configuração entre variantes (`DESKTOP`, `SERVER`, `WSL`, `EDGE`, `ARKHE-RECOVERY`) enfraquecendo controles de núcleo. | `P9` | Matriz fechada de variantes com paridade obrigatória de invariantes de núcleo (`AL-I05`, `AL-B07`). |
| `AL-T13` | Spoofing / Tampering | Congelamento prematuro de base upstream ou hardware (`RFC-0001` / Debian 13) sem fechamento de pré-requisitos formais. | `P1`, `P2`, `P7` | Superação explícita de `RFC-0001`, neutralidade de plataforma (`AL-I09`) e trava `HARDWARE_TARGET=NOT_SELECTED`. |
| `AL-T14` | Repudiation | Remoção silenciosa de travas epistêmicas (`IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED`) ou alegação prematura de homologação. | `P10` | Teste consumidor *fail-closed* validando literalmente as 12 travas, os 10 bloqueios e proibindo alegações prematuras (`AL-I12`). |
<!-- END: AL-THREATS -->

---

## 7. Os 10 Bloqueios Explícitos para Promoção (`AL-B01..AL-B10`)

Nenhuma trava de não-autorização (`AL-L01..AL-L12`) pode ser levantada antes do fechamento auditável e verificável de todos os **10 bloqueios** abaixo:

<!-- BEGIN: AL-BLOCKERS -->
| ID | Bloqueio para Promoção | Critério Objetivo de Fechamento | Dependências | Status |
| --- | --- | --- | --- | --- |
| `AL-B01` | Seleção e ADR formal da base upstream da distribuição | Publicar ADR versionado selecionando base upstream e política de ciclo de vida/CVE, superando definitivamente escolhas históricas de `RFC-0001`. | `AL-I09`, `KDOC-01` | `BLOCKED` |
| `AL-B02` | Fechamento dos 16 documentos pré-implementação do substrato de kernel | Concluir e aprovar `KDOC-01..KDOC-16` e decisões `AK-PD-01..AK-PD-15` em `ARKHE-OS-KERNEL-UNIFIED-SOURCE-TREE-v0.1`. | `P2`, `AL-I01` | `BLOCKED` |
| `AL-B03` | Especificação fechada de boot, hardware de referência e raiz de confiança | Definir perfil de firmware, hardware alvo e protocolo de medição sem violar `AOS-HW-001` e `AOS-BOOT-001`. | `P1`, `AL-L08` | `BLOCKED` |
| `AL-B04` | Especificação e validação do pipeline de build reproduzível | Definir toolchain fixada, `SOURCE_DATE_EPOCH`, geração de SBOM e verificação bit-a-bit antes de destravar `BUILD_PIPELINE=NOT_IMPLEMENTED`. | `P7`, `AL-I08` | `BLOCKED` |
| `AL-B05` | Especificação e validação do construtor de mídia ISO/imagem bootável | Definir arquitetura real de geração de imagem bootável separada do volume ISO 9660 mínimo de `crates/arkhe-iso/src/builder.rs`. | `P7`, `AL-L05`, `AL-I11` | `BLOCKED` |
| `AL-B06` | Política de assinatura de pacotes, chaves e transparência | Fechar hierarquia de chaves, rotação, revogação e verificação offline de pacotes e metadados antes de `PACKAGE_REPO`. | `P7`, `AOS-AUTH-001` | `BLOCKED` |
| `AL-B07` | Perfis de endurecimento e testes de paridade das 5 variantes | Especificar matriz de serviços permitidos/proibidos e testes negativos para `DESKTOP`, `SERVER`, `WSL`, `EDGE` e `ARKHE-RECOVERY`. | `P9`, `AL-I05` | `BLOCKED` |
| `AL-B08` | Contrato de fronteira da variante `WSL` e não-colisão com `NXocXGO8Ww4` | Formalizar isolamento entre a futura variante `ARKHE-LINUX` `WSL` e a baseline operacional fechada `Ubuntu 24.04.5 LTS` (`ARKHE-WIN11-WSL2-E1-001`). | `P9`, `AL-I06` | `BLOCKED` |
| `AL-B09` | Especificação de atualização atômica A/B, anti-downgrade e `ARKHE-RECOVERY` | Validar máquina de estados de atualização, rollback determinístico e recuperabilidade offline sob `AOS-RECOVERY-001`. | `P3`, `P8`, `AL-I10` | `BLOCKED` |
| `AL-B10` | Suíte de homologação e reprodução independente (`G11–G12`) | Executar testes operacionais completos com evidência reproduzível e relatório independente sob disciplina `AOS-I20`. | `AL-B01..AL-B09`, Gates `G0–G12` | `BLOCKED` |
<!-- END: AL-BLOCKERS -->

---

## 8. Separação Estrita da Baseline WSL `Ubuntu 24.04.5 LTS` (`NXocXGO8Ww4`)

Para preservar a disciplina de Fonte Única da Verdade (SSOT) e evitar colisão entre trilhas paralelas em `rafael-arkhe/arkhe-os`:

1. **Baseline Operacional Fechada (`NXocXGO8Ww4`):** o loop `NXocXGO8Ww4` (documentado em `docs/contracts/ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1.md`) especifica o ambiente alvo fechado **`ARKHE-WIN11-WSL2-E1-001`** sobre **Windows 11 + WSL2** utilizando a imagem guest **`Ubuntu 24.04.5 LTS` (Noble Numbat)**.
2. **Variante Futura `ARKHE-LINUX` (`WSL`):** a variante `WSL` definida na Seção 4 deste documento é uma **proposta arquitetural futura** (`IMPLEMENTATION=NOT_AUTHORIZED`, `IMAGE_BUILD=NOT_AUTHORIZED`) para empacotamento da distribuição `ARKHE-LINUX` em ambiente WSL2.
3. **Regra de Não-Colisão:** este documento **não substitui, não altera e não invalida** a baseline `Ubuntu 24.04.5 LTS` de `NXocXGO8Ww4` (`ARKHE-WIN11-WSL2-E1-001`), nem permite misturar artefatos, manifestos de binários ou políticas entre as duas frentes.
4. **Limite Epistêmico Compartilhado:** em ambas as frentes, **`WSL2` não é sandbox adversarial** contra workloads maliciosos ou código hostil; qualquer política de contenção deve assumir esse limite explicitamente (`AL-I06`).

---

## 9. Reconciliação Documental Obrigatória (`RFC-0001` e `PC_INSTALLATION.md`)

A auditoria baseline em `rafael-arkhe/arkhe-os` identificou duas divergências documentais que ficam formalmente reconciliadas por este contrato:

1. **Superação de `docs/rfcs/RFC-0001-ArkheOS-Distro.md`:** o documento `RFC-0001-ArkheOS-Distro.md` passa a ser tratado como **rascunho histórico superado** por `docs/contracts/ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1.md`. Suas escolhas preliminares (incluindo a adoção de `Debian 13 (Trixie)` como base fechada, o cronograma de ISO bootável e a denominação de camadas de kernel) **não** constituem decisão congelada nem autorização de implementação (`AL-I09`, `IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED`).
2. **Correção Epistêmica da Seção 3 de `docs/PC_INSTALLATION.md`:** conforme verificado diretamente em `crates/arkhe-iso/src/builder.rs`, `IsoBuilder::build()` grava apenas um **volume ISO 9660 mínimo não-bootável** (21 setores com PVD, terminador, diretório raiz e tabelas de caminho, sem bootloader Limine/GRUB, sem kernel, sem initramfs e sem rootfs). Portanto, a Seção 3 de `docs/PC_INSTALLATION.md` deve explicitar que `arkhe-iso` gera um volume ISO 9660 **não-bootável** e que `BUILD_PIPELINE=NOT_IMPLEMENTED` e `BOOTABLE_ISO=NOT_IMPLEMENTED` permanecem vigentes (`AL-I11`).
