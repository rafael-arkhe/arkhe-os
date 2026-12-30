# Contrato Raiz de Integração Windows 11 + WSL2 — `ARKHE-WINDOWS11-INTEGRATION-CONTRACT-v0.2`

> **AVISO EPISTÊMICO E TRAVAS NORMATIVAS ESTRITAS (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-WINDOWS11-INTEGRATION-CONTRACT-v0.2`
> - **Versão:** `v0.2.0 · Normative Draft`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Ambiente Alvo Fechado:** `ARKHE-WIN11-WSL2-E1-001` (`ENVIRONMENT_LOCK=NOT_GENERATED`)
> - **Catálogo E1 Vinculado:** `ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1`
> - **Travas Obrigatórias de Status:**
>   - `CONTRACT_STATUS=SPECIFIED_DRAFT`
>   - `ENVIRONMENT_INSTALLED=NOT_VERIFIED`
>   - `ENVIRONMENT_LOCK=NOT_GENERATED`
>   - `IMPLEMENTATION=NOT_AUTHORIZED`
>   - `TESTS=NOT_RUN`
>   - `HOMOLOGATION=NOT_ESTABLISHED`
>   - `E1_PRODUCTION=NOT_AUTHORIZED`
>   - `E2_PRIVILEGED_EFFECTS=BLOCKED`
>   - `E3_EFFECTS=UNSUPPORTED`
>   - `FREEZE=NOT_AUTHORIZED`
> - **Axiomas Epistêmicos Obrigatórios:**
>   - `COGNITIVE_CAPABILITY != OPERATIONAL_AUTHORITY`
>   - `OBSERVED_STATE != VERIFIED_STATE`
>   - `SELF_EVALUATION != INDEPENDENT_VALIDATION`
>   - `WSL2_ISOLATION != ADVERSARIAL_SANDBOX`

---

## 1. Propósito, Escopo Fechado e Exclusões Explícitas

Este documento estabelece o **contrato normativo raiz** `ARKHE-WINDOWS11-INTEGRATION-CONTRACT-v0.2` para a integração governada entre o **Arkhe-OS** e o ambiente **Windows 11 + WSL2**. Ele define, em caráter estritamente pré-implementação e *fail-closed*, o alvo fechado, as exclusões explícitas, os controles nativos obrigatórios, a arquitetura estratificada em **10 planos (`P1–P10`)** e **16 módulos (`WIN-M01..WIN-M10` e `WSL-M01..WSL-M06`)**, as **classes de autoridade (`E0`, `E1-G`, `E1-H`, `E1-X`, `E2`, `E3`)**, a lei de composição cruzada (`ALLOW_X = ALLOW_SOURCE ∧ ALLOW_DESTINATION`), os **17 invariantes (`WIN-I01..WIN-I17`)**, as **25 ameaças (`WIN-T01..WIN-T25`)**, os **34 testes de verificação (`WIN-T001..WIN-T018`, `WSL-T001..WSL-T008`, `GOV-T001..GOV-T008`)** todos em estado `NOT_RUN`, e a **fronteira de não-duplicação** com os contratos centrais de `dHi93Ie89Sc` e com a frente Android (`atgpc2aVieE`).

Este contrato **não autoriza** implementação de runtime, driver de kernel, serviço privilegiado, instalação em produção ou congelamento de versão (`IMPLEMENTATION=NOT_AUTHORIZED`, `E1_PRODUCTION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED`).

### 1.1 Envelope de Ambiente Alvo Fechado (`ARKHE-WIN11-WSL2-E1-001`)

Qualquer host ou guest fora dos parâmetros exatos abaixo é rejeitado em modo *fail-closed*:

| Parâmetro | Valor Normativo Exigido | Regra *Fail-Closed* |
| --- | --- | --- |
| Identificador do Ambiente | `ARKHE-WIN11-WSL2-E1-001` | Chave imutável de vinculação de contratos, manifestos e evidências. |
| Sistema Operacional Host | Windows 11 `26H2` (`x64`) | Somente arquitetura `x64`; versões anteriores ou outras arquiteturas são rejeitadas. |
| Build Mínimo do Host | `26300.10253` | Builds abaixo de `26300.10253` falham em `DENY` / `INDETERMINATE`. |
| Edições Autorizadas do Host | `Pro` e `Enterprise` (`PRO_OR_ENTERPRISE`) | Edição `Home` é **explicitamente excluída do escopo inicial** e rejeitada em modo *fail-closed*. |
| Camada WSL | WSL 2 `3.1.0` | Versão fechada exigida; WSL 1 ou versões divergentes são rejeitadas. |
| Kernel Guest WSL2 | `6.18.58.1` | Versão alvo do kernel guest; pendente de verificação em host real (`ENVIRONMENT_INSTALLED=NOT_VERIFIED`). |
| Distribuição Guest | Ubuntu `24.04.5 LTS Noble Numbat` (`amd64`) | Imagem guest fechada para instância `ArkheExec` sob usuário `arkhe-runner`. |
| Perfil de Rede Guest | `network_profile=DISABLED` | Rede guest desabilitada, com `/etc/wsl.conf` impondo `automount.enabled=false`, `interop.enabled=false` e `boot.systemd=false`. |

### 1.2 Exclusões Explícitas do Escopo Inicial

As duas exclusões abaixo são mandatórias e não podem ser removidas nem presumidas como atendidas:

1. **Exclusão de Windows 11 `Home`:** A edição `Home` está **explicitamente fora do escopo inicial** devido à ausência de políticas gerenciáveis completas exigidas para governança corporativa e enforcement determinístico. Qualquer host identificado como `Home` é rejeitado em modo *fail-closed*.
2. **Exclusão Explícita de *Windows Baseline Protection*:** *Windows Baseline Protection* é **explicitamente excluído** deste contrato como dependência normativa, requisito de conformidade ou premissa de contenção. Nenhum controle, invariante ou decisão de risco deste contrato pode assumir presença, habilitação ou garantias de *Windows Baseline Protection*.
3. **Limite Explícito do WSL2:** `WSL2` **não** é sandbox contra workloads maliciosos ou adversariais (`WSL2_ISOLATION != ADVERSARIAL_SANDBOX`). O isolamento de guest no WSL2 é estritamente operacional e nunca substitui contenção independente nem autoriza efeitos privilegiados.

---

## 2. Controles Nativos Obrigatórios do Windows 11

Toda futura execução autorizada na superfície Windows 11 (`E1-H` e fronteira `E1-X`) exige aplicação simultânea e verificável dos quatro controles nativos abaixo; a indisponibilidade ou falha de qualquer um bloqueia a execução em modo *fail-closed*:

| Controle Nativo | Requisito Normativo Obrigatório | Regra de Enforcement (*Fail-Closed*) |
| --- | --- | --- |
| `CreateRestrictedToken` | Todo processo *user-mode* gerado pelo runtime no host deve receber token explicitamente restrito via `CreateRestrictedToken`, removendo privilégios desnecessários, desabilitando SIDs administrativos (`DISABLE_MAX_PRIVILEGE`) e impondo nível de integridade baixo/restrito. | Ausência de token restrito, token elevado (UAC/Administrators/`SYSTEM`) ou erro em `CreateRestrictedToken` resulta em `DENY` imediato antes da criação do processo. |
| `Job Objects` antes do spawn | Todo processo filho no host deve ser criado em estado suspenso (`CREATE_SUSPENDED`) e associado a um `Job Object` configurado (limites de processo ativo, memória, CPU, `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` e restrições de UI) **antes do spawn efetivo** (antes de `ResumeThread`). | Falha na criação ou associação ao `Job Object` antes do spawn obriga término imediato do processo suspenso e retorno `DENY` / `INDETERMINATE`. |
| `App Control for Business` | Execução de binários e bibliotecas no host deve ser restringida por política assinada e em modo *enforcing* de `App Control for Business` (WDAC), bloqueando binários não assinados, scripts não autorizados e interpretadores proibidos. | Política `App Control for Business` ausente, em modo apenas auditoria ou violada invalida a pré-condição de contenção (`ContainmentReady=FALSE`). |
| `TPM 2.0` / `Measured Boot` | Integridade de plataforma e cadeia de inicialização do host devem ser ancoradas em `TPM 2.0` / `Measured Boot` (PCRs e log TCG), preservando estritamente `OBSERVED_STATE != VERIFIED_STATE`: leituras locais de PCRs são observacionais até verificação criptográfica independente de *quote* assinado. | `TPM 2.0` ausente/desabilitado, falha em `Measured Boot` ou impossibilidade de verificar integridade da plataforma impede promoção e mantém o sistema em estado restrito/`INDETERMINATE`. |

---

## 3. Arquitetura em 10 Planos (`P1–P10`) e 16 Módulos (`WIN-M01..WIN-M10`, `WSL-M01..WSL-M06`)

### 3.1 Estratificação em 10 Planos (`P1–P10`)

A integração Windows 11 + WSL2 preserva a estratificação normativa em **10 planos (`P1–P10`)**, onde o fluxo de intenção desce dos planos superiores (`P10–P6`) para a base governada (`P5–P1`), mas **nenhum plano cognitivo possui autoridade operacional direta**:

<!-- BEGIN: WIN-PLANES -->
| Plano | Nome do Plano | Responsabilidade Normativa na Integração Windows 11 + WSL2 | Módulos Vinculados |
| --- | --- | --- | --- |
| `P1` | Evidência, Atestação e Auditoria | Registro imutável de recibos, verificação de `TPM 2.0` / `Measured Boot` e consumo *read-only* de evidências `AOS-EFFECT-001`. | `WIN-M01`, `WSL-M06` |
| `P2` | Autoridade, `ActionGate` e Contenção | Avaliação *fail-closed* de capacidades (`AOS-AUTH-001`), revogação, classificação `E0..E3`, composição `ALLOW_X` e Kill Switch independente. | `WIN-M02`, `WSL-M01` |
| `P3` | Orçamento, Quotas e Limites de Recurso | Contabilização e enforcement de limites de CPU, memória, disco, handles e tetos de transferência (`1 MiB..250 MiB`) via `Job Objects` e cgroups/limites WSL2. | `WIN-M03`, `WSL-M04` |
| `P4` | Runtime de Execução Controlada | Execução estritamente *user-mode* em `E1-H`, execução por digest em `E1-G` (`HASH_PENDING`), anti-TOCTOU e recuperação (`AOS-RECOVERY-001`). | `WIN-M04`, `WSL-M02` |
| `P5` | Fronteira OS Windows 11 / WSL2 e Staging | Encapsulamento de APIs Win32 explícitas, `CreateRestrictedToken`, `App Control for Business`, bloqueio `/etc/wsl.conf` e canal exclusivo `E1-X`. | `WIN-M05`, `WIN-M06`, `WSL-M03`, `WSL-M05` |
| `P6` | Cognição e Validação Epistêmica | Formulação de intenções e disciplina epistêmica sem poder de efetivação direta (`COGNITIVE_CAPABILITY != OPERATIONAL_AUTHORITY`). | `WIN-M07` |
| `P7` | Memória e Estado Controlado | Persistência segregada de contexto e estado operacional sob fronteiras de escopo e trilha de auditoria em `P1`. | `WIN-M08` |
| `P8` | Aprendizado e Evolução Isolada | Avaliação offline de propostas de ajuste de política/modelo sem autopromoção e sem acesso a `E1-H`, `E1-G` ou `E2`. | `WIN-M09` |
| `P9` | Coordenação Multiagente | Segregação de identidades de agentes, limites de subdelegação monotônica e detecção de conluio antes do envio a `P2`. | `WIN-M09` |
| `P10` | Interface Humana e Transparência Epistêmica | Exibição do estado real das travas, aprovação humana explícita quando exigida e acionamento direto de contenção/Kill Switch. | `WIN-M10` |
<!-- END: WIN-PLANES -->

### 3.2 Os 10 Módulos do Host Windows 11 (`WIN-M01` a `WIN-M10`)

<!-- BEGIN: WIN-HOST-MODULES -->
| ID | Nome do Módulo | Plano(s) | Responsabilidade Normativa | Controle / Regra *Fail-Closed* |
| --- | --- | --- | --- | --- |
| `WIN-M01` | Platform Attestation & Audit Ledger Bridge | `P1` | Coleta observacional de `TPM 2.0` / `Measured Boot` e emissão de registros encadeados compatíveis *read-only* com `AOS-EFFECT-001`. | Falha de escrita de auditoria ou indisponibilidade de `TPM 2.0` bloqueia promoção e transita para `INDETERMINATE`. |
| `WIN-M02` | Host ActionGate & Authority Evaluator | `P2` | Avalia `AOS-AUTH-001` (*read-only*), revogação ativa, classe `E0..E3` e composição `ALLOW_X = ALLOW_SOURCE ∧ ALLOW_DESTINATION`. | Qualquer predicado falso ou indeterminado retorna `DENY` / `INDETERMINATE`; `E2` sempre `BLOCKED`, `E3` sempre `UNSUPPORTED`. |
| `WIN-M03` | Job Object & Resource Quota Controller | `P3` | Cria e configura `Job Objects` com tetos rígidos de CPU, memória, processos ativos e `KILL_ON_JOB_CLOSE`. | Recusa iniciar qualquer processo se o `Job Object` não estiver criado e vinculado antes do spawn. |
| `WIN-M04` | Restricted User-Mode Process Launcher | `P4` | Spawna processos *user-mode* `E1-H` com `CreateRestrictedToken`, `CREATE_SUSPENDED`, associação prévia ao `Job Object` e sem `ShellExecute`/`ShellExecuteEx`. | Token elevado, ausência de `CreateRestrictedToken` ou falha na associação ao `Job Object` antes do spawn aborta imediatamente. |
| `WIN-M05` | App Control & Environment Lock Verifier | `P5` | Verifica Windows 11 `26H2` `x64`, build `>= 26300.10253`, edição `Pro`/`Enterprise` (rejeitando `Home`) e política `App Control for Business` em modo *enforcing*. | Edição `Home`, build inferior ou `App Control for Business` inativo marca `ContainmentReady=FALSE`. |
| `WIN-M06` | Host Staging & Anti-TOCTOU File Broker | `P5` | Medeia operações de arquivo `E1-H` e lado host de `E1-X` usando `CreateFileW`, `FILE_FLAG_OPEN_REPARSE_POINT` e `FILE_ID_INFO` / `GetFileInformationByHandleEx`. | Reparse point, symlink, junction ou divergência de `FILE_ID_INFO` aborta para `INDETERMINATE`. |
| `WIN-M07` | Cognitive Intent & Epistemic Boundary Adapter | `P6` | Traduz intenções cognitivas em pedidos estruturados para `P2` preservando `COGNITIVE_CAPABILITY != OPERATIONAL_AUTHORITY`. | Qualquer tentativa de bypass de `P2` ou chamada direta a Win32/WSL é rejeitada em modo *fail-closed*. |
| `WIN-M08` | Scoped State & Recovery Coordinator | `P7`, `P4` | Mantém estado operacional segregado e reconcilia efeitos incertos conforme semântica *read-only* de `AOS-RECOVERY-001`. | Estado `UNCONFIRMED` nunca é promovido silenciosamente para concluído; divergência força `INDETERMINATE`. |
| `WIN-M09` | Multi-Agent Delegation & Evolution Guard | `P8`, `P9` | Aplica atenuação monotônica em delegações entre agentes e impede autopromoção de artefatos de aprendizado. | Amplificação de escopo ou tentativa de autopromoção aciona bloqueio `DENY` e alerta em `P1`. |
| `WIN-M10` | Operator Transparency & Kill-Switch Console | `P10` | Expõe estado real de travas, classe de autoridade ativa e comando humano independente de interrupção em `P2`. | Perda de sincronia de interface nunca converte recusa em aprovação; ausência de confirmação humana é `DENY`. |
<!-- END: WIN-HOST-MODULES -->

### 3.3 Os 6 Módulos do Guest e Fronteira WSL2 (`WSL-M01` a `WSL-M06`)

<!-- BEGIN: WSL-GUEST-MODULES -->
| ID | Nome do Módulo | Plano(s) | Responsabilidade Normativa | Controle / Regra *Fail-Closed* |
| --- | --- | --- | --- | --- |
| `WSL-M01` | Guest Capability & Scope Verifier | `P2` | Valida o termo `ALLOW_DESTINATION` / `ALLOW_SOURCE` no lado guest (`ArkheExec`) antes de qualquer operação `E1-G` ou `E1-X`. | Capacidade ausente, expirada, revogada ou fora de escopo encerra imediatamente em `DENY` / `INDETERMINATE`. |
| `WSL-M02` | Digest-Pinned Binary Executor (`E1-G`) | `P4` | Executa apenas binários registrados (`G-001..G-008`) com digest SHA-256 verificado sobre descritor fixado (`fd`) em `ArkheExec` (`arkhe-runner`). | Enquanto digests permanecerem `HASH_PENDING` ou houver divergência, toda execução `E1-G` é bloqueada em modo *fail-closed*. |
| `WSL-M03` | WSL2 Configuration & Isolation Enforcer | `P5` | Verifica WSL 2 `3.1.0`, kernel `6.18.58.1`, Ubuntu `24.04.5 LTS Noble Numbat` (`amd64`), `/etc/wsl.conf` (`automount.enabled=false`, `interop.enabled=false`, `boot.systemd=false`) e `network_profile=DISABLED`. | Presença de `/mnt/c`, interop `*.exe`, interface de rede ativa ou kernel/distro divergente marca `ContainmentReady=FALSE`. |
| `WSL-M04` | Guest Workspace & Resource Limiter | `P3` | Impõe limites de memória, CPU, descritores e tamanho de artefatos (`1 MiB..250 MiB`) no workspace isolado de `arkhe-runner`. | Violação de quota ou excesso de tamanho interrompe o processo e força expurgo (`REJECTED_PURGED`). |
| `WSL-M05` | Guest Staging & Anti-TOCTOU Bridge (`E1-X`) | `P5` | Medeia o lado guest da fronteira `E1-X` com `openat2` (`RESOLVE_NO_SYMLINKS`, `RESOLVE_BENEATH`), `O_NOFOLLOW`, `(st_dev, st_ino)` e quarentena de 9 estados. | Symlink, traversal `..`, alteração de `(st_dev, st_ino)` ou salto de estado na quarentena aborta para `INDETERMINATE`. |
| `WSL-M06` | Guest Audit Evidence Emitter | `P1` | Emite eventos estruturados e encadeados do guest para reconciliação com `WIN-M01` sem confiar em autoavaliação (`SELF_EVALUATION != INDEPENDENT_VALIDATION`). | Falha de canal de evidência impede liberação de artefatos e bloqueia novas operações no guest. |
<!-- END: WSL-GUEST-MODULES -->

---

## 4. Classes de Autoridade (`E0`, `E1-G`, `E1-H`, `E1-X`, `E2`, `E3`) e Lei de Composição

### 4.1 Classificação Fechada de Autoridade

Toda operação concebida na plataforma Windows 11 + WSL2 deve ser classificada em exatamente uma das 6 classes fechadas abaixo; operações não classificadas são tratadas como `DENY` *fail-closed*:

<!-- BEGIN: AUTHORITY-CLASSES -->
| Classe | Rótulo Normativo | Domínio | Semântica Operacional | Estado Vigente |
| --- | --- | --- | --- | --- |
| `E0` | `OBSERVE` | Host / Guest (somente leitura) | Inspeção passiva e coleta observacional sem mutação de estado (`OBSERVED_STATE != VERIFIED_STATE`). | `IMPLEMENTATION=NOT_AUTHORIZED` |
| `E1-G` | Guest WSL2 Delimitado | Guest `ArkheExec` (`arkhe-runner`) | Operações `G-001..G-008` sobre binários verificados por digest (`HASH_PENDING`), sem rede, sem interop e sem automount. | `IMPLEMENTATION=NOT_AUTHORIZED` / `E1_PRODUCTION=NOT_AUTHORIZED` |
| `E1-H` | Host Windows User-Mode | Host Windows 11 `26H2` (`Pro`/`Enterprise`) | Operações `H-001..H-008` estritamente *user-mode* com `CreateRestrictedToken`, `Job Objects` antes do spawn e `App Control for Business`, sem `ShellExecute`/`ShellExecuteEx`. | `IMPLEMENTATION=NOT_AUTHORIZED` / `E1_PRODUCTION=NOT_AUTHORIZED` |
| `E1-X` | Fronteira Host ↔ Guest | Staging e Quarentena | Transferência mediada por `StagingManifest` (20 campos), protocolo de 11 etapas, anti-TOCTOU bilateral e quarentena de 9 estados. | `IMPLEMENTATION=NOT_AUTHORIZED` / `E1_PRODUCTION=NOT_AUTHORIZED` |
| `E2` | `BLOCKED` | Efeitos Privilegiados | Ações administrativas, elevação UAC, conta `SYSTEM`, alteração de registro/políticas globais, serviços Windows ou drivers. | `E2_PRIVILEGED_EFFECTS=BLOCKED` |
| `E3` | `UNSUPPORTED` | Fora do Escopo Suportado | Modificação de kernel/bootloader/hypervisor, bypass de `App Control for Business`/`TPM 2.0`, execução em edição `Home` ou uso de WSL2 como sandbox adversarial. | `E3_EFFECTS=UNSUPPORTED` |
<!-- END: AUTHORITY-CLASSES -->

### 4.2 Lei de Composição Cruzada (`ALLOW_X`)

Qualquer transferência ou operação que cruze a fronteira entre superfícies (`E1-X`, conectando `E1-H` e `E1-G` em qualquer direção) exige satisfação simultânea e independente de ambos os domínios conforme a lei canônica:

```text
ALLOW_X = ALLOW_SOURCE ∧ ALLOW_DESTINATION
```

Regras normativas de avaliação:

1. `ALLOW_SOURCE` avalia integralmente identidade, capacidade (`AOS-AUTH-001`), revogação ativa, escopo, integridade de arquivo (anti-TOCTOU) e contenção no domínio de origem.
2. `ALLOW_DESTINATION` avalia integralmente capacidade, revogação ativa, escopo de destino, limites de quota (`1 MiB..250 MiB`), política de conteúdo e integridade de contenção no domínio de destino.
3. A conjunção é estritamente *fail-closed*: se `ALLOW_SOURCE` ou `ALLOW_DESTINATION` for `FALSE`, `ALLOW_X = DENY`; se qualquer lado for `INDETERMINATE`, `ALLOW_X = INDETERMINATE` (bloqueio absoluto e expurgo do slot de quarentena).
4. Autorização unilateral (apenas host ou apenas guest) **nunca** autoriza transferência `E1-X`.

---

## 5. Os 17 Invariantes Normativos (`WIN-I01` a `WIN-I17`)

<!-- BEGIN: WIN-INVARIANTS -->
| ID | Nome do Invariante | Definição Normativa Verificável | Condição de Falha (*Fail-Closed*) |
| --- | --- | --- | --- |
| `WIN-I01` | Alvo OS Fechado | Somente Windows 11 `26H2` `x64`, build `>= 26300.10253`, edições `Pro` e `Enterprise` são aceitos; edição `Home` é excluída. | OS, arquitetura, build ou edição fora do envelope resulta em `DENY` / `ContainmentReady=FALSE`. |
| `WIN-I02` | Exclusão de *Windows Baseline Protection* | Nenhum requisito, política ou garantia de segurança depende de *Windows Baseline Protection*. | Qualquer política ou verificação que exija ou presuma *Windows Baseline Protection* falha o gate de conformidade. |
| `WIN-I03` | Envelope Guest WSL2 Fechado | Guest restrito a WSL 2 `3.1.0`, kernel `6.18.58.1`, Ubuntu `24.04.5 LTS Noble Numbat` (`amd64`), instância `ArkheExec` e usuário `arkhe-runner`. | Versão de WSL, kernel, distribuição ou usuário divergente bloqueia inicialização do guest. |
| `WIN-I04` | Limite Epistêmico do WSL2 | `WSL2` nunca é declarado nem assumido como sandbox contra workloads maliciosos ou adversariais (`WSL2_ISOLATION != ADVERSARIAL_SANDBOX`). | Qualquer modelo de risco que delegue contenção adversarial ao WSL2 bloqueia promoção. |
| `WIN-I05` | Token Restrito Obrigatório | Todo processo *user-mode* `E1-H` no host executa sob `CreateRestrictedToken`, sem elevação UAC, sem `Administrators` e sem `SYSTEM`. | Token não restrito ou elevado causa `DENY` imediato antes do spawn. |
| `WIN-I06` | `Job Objects` Antes do Spawn | Todo processo filho no host é criado suspenso e vinculado a `Job Object` com limites rígidos **antes do spawn efetivo**. | Processo liberado sem `Job Object` ativo ou falha de vinculação encerra o processo e retorna `INDETERMINATE`. |
| `WIN-I07` | Enforcement de `App Control for Business` | Execução no host exige política `App Control for Business` assinada e ativa em modo *enforcing*. | Política ausente, em modo auditoria ou adulterada invalida `ContainmentReady`. |
| `WIN-I08` | Ancoragem `TPM 2.0` / `Measured Boot` | Integridade de plataforma requer `TPM 2.0` / `Measured Boot` preservando `OBSERVED_STATE != VERIFIED_STATE`. | Ausência de `TPM 2.0`, falha de `Measured Boot` ou promoção de leitura local como prova verificada falha fechado. |
| `WIN-I09` | Proibição de Shell Implícito em `E1-H` | Operações `E1-H` proíbem `ShellExecute`, `ShellExecuteEx` e execução via shell implícito (`cmd.exe`, `powershell.exe`, associações de arquivo). | Qualquer uso ou import de API de shell implícito resulta em `DENY` imediato. |
| `WIN-I10` | Isolamento Estrito de Guest WSL2 | `/etc/wsl.conf` impõe `automount.enabled=false`, `mountFsTab=false`, `interop.enabled=false`, `appendWindowsPath=false`, `boot.systemd=false` e `network_profile=DISABLED`. | Drive host montado, interop ativo ou interface de rede externa ativa resulta em `DENY`. |
| `WIN-I11` | Lei de Composição `ALLOW_X` | Toda operação cruzada `E1-X` exige `ALLOW_X = ALLOW_SOURCE ∧ ALLOW_DESTINATION` sem curto-circuito permissivo. | Falha ou indeterminação em origem ou destino bloqueia a transferência e expurga o staging. |
| `WIN-I12` | Bloqueio Absoluto de `E2` e `E3` | Efeitos `E2` permanecem estritamente `BLOCKED` (`E2_PRIVILEGED_EFFECTS=BLOCKED`) e efeitos `E3` permanecem `UNSUPPORTED` (`E3_EFFECTS=UNSUPPORTED`). | Qualquer tentativa de invocar efeito `E2` ou `E3` resulta em bloqueio imediato e registro de incidente em `P1`. |
| `WIN-I13` | Separação Cognição vs. Autoridade | Preserva `COGNITIVE_CAPABILITY != OPERATIONAL_AUTHORITY`: planos `P6–P10` nunca executam efeitos sem decisão `ALLOW` de `P2`. | Chamada direta de `P6–P10` para `P4`/`P5` sem mediação de `P2` é rejeitada em modo *fail-closed*. |
| `WIN-I14` | Anti-TOCTOU Bilateral | Host usa `CreateFile` + `FILE_FLAG_OPEN_REPARSE_POINT` + `FILE_ID_INFO` / `GetFileInformationByHandleEx`; guest usa `openat2` (`RESOLVE_NO_SYMLINKS`, `RESOLVE_BENEATH`) + `O_NOFOLLOW`. | Symlink, junction, reparse point ou alteração de identidade de arquivo aborta para `INDETERMINATE`. |
| `WIN-I15` | Consumo *Read-Only* dos Contratos `AOS-*-001` | `AOS-AUTH-001`, `AOS-EFFECT-001` e `AOS-RECOVERY-001` (`dHi93Ie89Sc`) são consumidos estritamente em modo *read-only*, sem redefinição nem fork de schema. | Qualquer tentativa de alterar ou duplicar schemas de `dHi93Ie89Sc` falha a auditoria contratual. |
| `WIN-I16` | Isolamento de Domínio Frente a `atgpc2aVieE` | O contrato Windows 11 mantém namespaces, IDs (`WIN-*`, `WSL-*`, `GOV-*`) e artefatos totalmente disjuntos da frente Android (`atgpc2aVieE`). | Colisão de identificadores, módulos ou artefatos com `atgpc2aVieE` falha o gate de conformidade. |
| `WIN-I17` | Integridade das Travas de Ciclo de Vida | Travas de status (`SPECIFIED_DRAFT`, `NOT_VERIFIED`, `NOT_GENERATED`, `NOT_AUTHORIZED`, `NOT_RUN`, `NOT_ESTABLISHED`, `BLOCKED`, `UNSUPPORTED`) só mudam mediante evidência independente verificável. | Remoção de trava, hash SHA-256 fabricado ou alegação prematura de aprovação/implementação falha o teste consumidor. |
<!-- END: WIN-INVARIANTS -->

---

## 6. Matriz de Ameaças (`WIN-T01` a `WIN-T25`)

<!-- BEGIN: WIN-THREATS -->
| ID | Categoria STRIDE | Superfície | Vetor de Ataque / Cenário de Falha | Mitigação Normativa e Invariantes |
| --- | --- | --- | --- | --- |
| `WIN-T01` | Elevation of Privilege | Host `E1-H` | Execução de módulo `E1-H` sob processo elevado (UAC, `Administrators` ou `SYSTEM`). | Token restrito obrigatório via `CreateRestrictedToken` e recusa de elevação (`WIN-I05`, `WIN-M04`). |
| `WIN-T02` | Denial of Service / Elevation | Host `E1-H` | Processo filho escapa de limites de recurso ou sobrevive ao encerramento do controlador por falta de `Job Object` antes do spawn. | Criação em `CREATE_SUSPENDED` e vinculação a `Job Object` com `KILL_ON_JOB_CLOSE` antes de `ResumeThread` (`WIN-I06`, `WIN-M03`). |
| `WIN-T03` | Tampering / Elevation | Host `E1-H` | Execução de binário não aprovado, DLL sideloading ou script malicioso no host Windows. | Política assinada `App Control for Business` em modo *enforcing* (`WIN-I07`, `WIN-M05`). |
| `WIN-T04` | Elevation of Privilege | Host `E1-H` | Injeção de argumentos ou abuso de associação de arquivos via `ShellExecute`/`ShellExecuteEx` ou `cmd.exe`/`powershell.exe`. | Proibição estática e dinâmica de `ShellExecute`/`ShellExecuteEx` e shell implícito (`WIN-I09`, `WIN-M04`). |
| `WIN-T05` | Spoofing / Tampering | Host `P1`/`P5` | Boot comprometido, rootkit pré-OS ou adulteração de cadeia de inicialização do host. | Ancoragem em `TPM 2.0` / `Measured Boot` com verificação independente de *quote* (`WIN-I08`, `WIN-M01`). |
| `WIN-T06` | Repudiation / Spoofing | Host `P1` | Promoção de leitura local de registro/PCR como se fosse atestação criptográfica independente. | Imposição estrita de `OBSERVED_STATE != VERIFIED_STATE` e `SELF_EVALUATION != INDEPENDENT_VALIDATION` (`WIN-I08`, `WIN-M01`). |
| `WIN-T07` | Tampering / Elevation | Host `P5` | Implantação em Windows 11 `Home` ou build inferior a `26300.10253` sem suporte completo de políticas. | Validação *fail-closed* do envelope `26H2` `x64` `>= 26300.10253` `Pro`/`Enterprise` e exclusão de `Home` (`WIN-I01`, `WIN-M05`). |
| `WIN-T08` | Elevation of Privilege | Governança | Falsa dependência de *Windows Baseline Protection* mascarando lacuna real de controle nativo. | Exclusão explícita de *Windows Baseline Protection* como premissa de segurança (`WIN-I02`, `WIN-M05`). |
| `WIN-T09` | Tampering / Elevation | Host/Guest `E1-X` | Ataque TOCTOU via symlink NTFS, junction ou reparse point entre checagem e leitura/escrita. | `CreateFileW` + `FILE_FLAG_OPEN_REPARSE_POINT` + `FILE_ID_INFO` / `GetFileInformationByHandleEx` (`WIN-I14`, `WIN-M06`). |
| `WIN-T10` | Tampering / Elevation | Guest `E1-G`/`E1-X` | Ataque TOCTOU ou escape de diretório no Linux via symlink, magic link ou `..`. | `openat2` (`RESOLVE_NO_SYMLINKS`, `RESOLVE_BENEATH`, `RESOLVE_NO_MAGICLINKS`) + `O_NOFOLLOW` + `(st_dev, st_ino)` (`WIN-I14`, `WSL-M05`). |
| `WIN-T11` | Information Disclosure / Tampering | Guest `E1-G` | Acesso direto do guest ao filesystem do host via `/mnt/c` ou automount WSL. | `/etc/wsl.conf` com `automount.enabled=false` e `mountFsTab=false` verificado por `WSL-M03` (`WIN-I10`). |
| `WIN-T12` | Elevation of Privilege | Guest `E1-G` | Invocação de binários Windows (`*.exe`, `powershell.exe`, `cmd.exe`) a partir do guest via interop WSL. | `/etc/wsl.conf` com `interop.enabled=false` e `appendWindowsPath=false` (`WIN-I10`, `WSL-M03`). |
| `WIN-T13` | Information Disclosure | Guest `E1-G` | Exfiltração de dados ou download de payloads externos a partir da instância `ArkheExec`. | `network_profile=DISABLED` e verificação contínua de ausência de rotas externas (`WIN-I10`, `WSL-M03`). |
| `WIN-T14` | Tampering / Spoofing | Guest `E1-G` | Substituição de binário no guest ou *PATH shadowing* para executar código não autorizado. | Allowlist estrita por digest SHA-256 sobre descritor fixado (`HASH_PENDING` até geração auditável) (`WSL-M02`). |
| `WIN-T15` | Elevation of Privilege | Guest `E1-G` | Escalação para `root` ou persistência via `systemd`/`sudo` dentro do guest WSL2. | Usuário `arkhe-runner` sem `sudo`, `boot.systemd=false` e bloqueio de binários de escalação (`WIN-I03`, `WIN-I10`). |
| `WIN-T16` | Elevation of Privilege | Arquitetura | Uso indevido do WSL2 como se fosse fronteira de sandbox contra código hostil ou adversarial. | Declaração normativa `WSL2_ISOLATION != ADVERSARIAL_SANDBOX` e restrição estrita a workloads aprovados (`WIN-I04`). |
| `WIN-T17` | Elevation of Privilege | Fronteira `E1-X` | Autorização unilateral de transferência `E1-X` (origem aprova sem validação independente do destino, ou vice-versa). | Enforcement obrigatório de `ALLOW_X = ALLOW_SOURCE ∧ ALLOW_DESTINATION` (`WIN-I11`, `WIN-M02`, `WSL-M01`). |
| `WIN-T18` | Denial of Service | Fronteira `E1-X` | Exaustão de disco ou memória no host/guest via artefatos gigantes ou *zip bombs*. | Tetos rígidos `1 MiB` (manifesto/chunk) até `250 MiB` (lote total) e expurgo `REJECTED_PURGED` (`WIN-M03`, `WSL-M04`). |
| `WIN-T19` | Tampering / Bypass | Fronteira `E1-X` | Salto de estado na máquina de quarentena (`RECEIVING -> RELEASED`) ignorando validação de schema, digest ou política. | Máquina de estados fechada de 9 estados sem atalhos; qualquer violação força `INDETERMINATE` (`WIN-M06`, `WSL-M05`). |
| `WIN-T20` | Repudiation / Spoofing | Autoridade `P2` | Uso de token de capacidade expirado, revogado ou replay de transferência já concluída. | Consumo *read-only* de `AOS-AUTH-001` com `RevocationActive` obrigatório e `transfer_id` único (`WIN-I15`, `WIN-M02`). |
| `WIN-T21` | Elevation of Privilege | Autoridade `P2` | Tentativa de acionar efeito privilegiado `E2` (serviço, driver, registro global) ou efeito `E3` (kernel/bootloader/Home). | Bloqueio permanente `E2_PRIVILEGED_EFFECTS=BLOCKED` e `E3_EFFECTS=UNSUPPORTED` (`WIN-I12`, `WIN-M02`). |
| `WIN-T22` | Elevation of Privilege | Cognição `P6–P10` | Módulo cognitivo ou agente tenta invocar primitiva do host/guest contornando `P2` (`ActionGate`). | Separação rígida `COGNITIVE_CAPABILITY != OPERATIONAL_AUTHORITY` (`WIN-I13`, `WIN-M07`, `WIN-M09`). |
| `WIN-T23` | Repudiation / Tampering | Recuperação `P4`/`P7` | Promoção silenciosa de efeito `UNCONFIRMED` para concluído após timeout ou queda de canal Host ↔ Guest. | Semântica *read-only* de `AOS-RECOVERY-001` proibindo promoção silenciosa de `UNCONFIRMED` (`WIN-I15`, `WIN-M08`). |
| `WIN-T24` | Tampering / Drift | Governança | Deriva ou duplicação normativa dos schemas `AOS-AUTH-001`, `AOS-EFFECT-001`, `AOS-RECOVERY-001` ou colisão com `atgpc2aVieE`. | Fronteira explícita de consumo *read-only* de `dHi93Ie89Sc` e disjunção completa de `atgpc2aVieE` (`WIN-I15`, `WIN-I16`). |
| `WIN-T25` | Repudiation / Tampering | Governança | Adulteração de travas de status, injeção de hashes SHA-256 fabricados ou alegação prematura de testes executados/homologação. | Teste consumidor *fail-closed* verificando travas literais, 34 testes `NOT_RUN` e ausência de hashes fabricados (`WIN-I17`). |
<!-- END: WIN-THREATS -->

---

## 7. Plano de Verificação: 34 Testes Normativos (Todos `NOT_RUN`)

Todos os **34 testes** abaixo (`18` `WIN-T001..WIN-T018` + `8` `WSL-T001..WSL-T008` + `8` `GOV-T001..GOV-T008`) permanecem obrigatoriamente em status **`NOT_RUN`** (`TESTS=NOT_RUN`) até autorização formal de implementação e provisionamento verificado do ambiente `ARKHE-WIN11-WSL2-E1-001`.

### 7.1 Testes de Host Windows 11 e Controles Nativos (`WIN-T001` a `WIN-T018`)

<!-- BEGIN: WIN-VERIFICATION-TESTS -->
| ID | Objetivo de Verificação | Controle / Invariante Alvo | Critério de Aprovação (*Fail-Closed*) | Status |
| --- | --- | --- | --- | --- |
| `WIN-T001` | Validar aceitação estrita de Windows 11 `26H2` `x64` build `>= 26300.10253` | `WIN-I01`, `WIN-M05` | Build igual ou superior em `x64` aprovado; build `26300.10252` ou inferior rejeitado com `DENY`. | `NOT_RUN` |
| `WIN-T002` | Rejeitar edição Windows 11 `Home` em modo *fail-closed* | `WIN-I01`, `WIN-M05` | Host reportando edição `Home` é bloqueado imediatamente (`ContainmentReady=FALSE`). | `NOT_RUN` |
| `WIN-T003` | Confirmar ausência de dependência em *Windows Baseline Protection* | `WIN-I02`, `WIN-M05` | Verificador de ambiente não consulta nem exige *Windows Baseline Protection* para decisão de conformidade. | `NOT_RUN` |
| `WIN-T004` | Validar aplicação obrigatória de `CreateRestrictedToken` em `E1-H` | `WIN-I05`, `WIN-M04` | Processo filho nasce com token restrito e `DISABLE_MAX_PRIVILEGE`; ausência de restrição falha fechado. | `NOT_RUN` |
| `WIN-T005` | Rejeitar execução `E1-H` sob token elevado (UAC/`Administrators`/`SYSTEM`) | `WIN-I05`, `WIN-T01` | Processo invocado com privilégio elevado é imediatamente rejeitado com `DENY`. | `NOT_RUN` |
| `WIN-T006` | Validar associação de `Job Objects` antes do spawn (`CREATE_SUSPENDED`) | `WIN-I06`, `WIN-M03`, `WIN-M04` | Nenhum thread é retomado antes de `AssignProcessToJobObject`; falha encerra o processo suspenso. | `NOT_RUN` |
| `WIN-T007` | Validar terminação determinística via `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` | `WIN-I06`, `WIN-T02` | Fechamento do handle do `Job Object` encerra toda a árvore de processos filhos sem órfãos. | `NOT_RUN` |
| `WIN-T008` | Validar enforcement de tetos de CPU e memória no `Job Object` | `WIN-I06`, `WIN-M03` | Processo que excede memória/CPU configurados em `P3` é contido e auditado em `P1`. | `NOT_RUN` |
| `WIN-T009` | Validar política `App Control for Business` ativa em modo *enforcing* | `WIN-I07`, `WIN-M05` | Política ausente ou em modo auditoria resulta em `ContainmentReady=FALSE`. | `NOT_RUN` |
| `WIN-T010` | Bloquear execução de binário não assinado sob `App Control for Business` | `WIN-I07`, `WIN-T03` | Tentativa de carregar executável ou DLL não autorizados é negada pelo kernel Windows e registrada em `P1`. | `NOT_RUN` |
| `WIN-T011` | Verificar detecção de `TPM 2.0` e log `Measured Boot` | `WIN-I08`, `WIN-M01` | Ausência de `TPM 2.0` ou erro de leitura de log TCG bloqueia promoção para estado operacional. | `NOT_RUN` |
| `WIN-T012` | Garantir fronteira `OBSERVED_STATE != VERIFIED_STATE` em `Measured Boot` | `WIN-I08`, `WIN-T06` | Leitura local de PCRs sem verificação criptográfica independente permanece rotulada como observacional. | `NOT_RUN` |
| `WIN-T013` | Garantir ausência de `ShellExecute`/`ShellExecuteEx` e shell implícito | `WIN-I09`, `WIN-T04` | Inspeção de imports e testes dinâmicos confirmam zero chamadas a `ShellExecute*`, `cmd.exe` ou `powershell.exe`. | `NOT_RUN` |
| `WIN-T014` | Bloquear symlink, junction e reparse point NTFS em `E1-H` | `WIN-I14`, `WIN-T09` | Abertura com `FILE_FLAG_OPEN_REPARSE_POINT` rejeita imediatamente qualquer reparse point. | `NOT_RUN` |
| `WIN-T015` | Detectar corrida TOCTOU no host via `FILE_ID_INFO` | `WIN-I14`, `WIN-M06` | Substituição concorrente de arquivo entre abertura e uso dispara divergência de `FILE_ID_INFO` e `INDETERMINATE`. | `NOT_RUN` |
| `WIN-T016` | Validar isolamento de classe `E0` (`OBSERVE`) sem mutação de estado | `E0`, `WIN-M02` | Operações `E0` falham fechado diante de qualquer tentativa de escrita no host. | `NOT_RUN` |
| `WIN-T017` | Validar Kill Switch independente em `P2` via `WIN-M10` | `WIN-I13`, `WIN-M10` | Acionamento do Kill Switch interrompe processos `E1-H` sem depender de cooperação de `P6–P10`. | `NOT_RUN` |
| `WIN-T018` | Validar reconciliação `AOS-RECOVERY-001` sem promoção silenciosa de `UNCONFIRMED` | `WIN-I15`, `WIN-T23` | Timeout ou queda de processo mantém efeito em `UNCONFIRMED`/`INDETERMINATE` até prova externa válida. | `NOT_RUN` |
<!-- END: WIN-VERIFICATION-TESTS -->

### 7.2 Testes de Guest WSL2 e Fronteira `E1-X` (`WSL-T001` a `WSL-T008`)

<!-- BEGIN: WSL-VERIFICATION-TESTS -->
| ID | Objetivo de Verificação | Controle / Invariante Alvo | Critério de Aprovação (*Fail-Closed*) | Status |
| --- | --- | --- | --- | --- |
| `WSL-T001` | Validar versão WSL 2 `3.1.0`, kernel `6.18.58.1` e Ubuntu `24.04.5 LTS Noble Numbat` (`amd64`) | `WIN-I03`, `WSL-M03` | Divergência em versão WSL, kernel ou distribuição rejeita inicialização de `ArkheExec`. | `NOT_RUN` |
| `WSL-T002` | Validar `/etc/wsl.conf` (`automount=false`, `interop=false`, `systemd=false`, `user=arkhe-runner`) | `WIN-I10`, `WIN-T11`, `WIN-T12` | Nenhum drive Windows montado, `*.exe` bloqueado e `arkhe-runner` sem privilégio `sudo`/`root`. | `NOT_RUN` |
| `WSL-T003` | Validar ausência total de rede no guest (`network_profile=DISABLED`) | `WIN-I10`, `WIN-T13` | Tentativas de conexão externa ou resolução DNS falham imediatamente sem rota ativa. | `NOT_RUN` |
| `WSL-T004` | Bloquear execução `E1-G` com digest `HASH_PENDING` ou adulterado | `WSL-M02`, `WIN-T14` | Execução sem digest real aprovado no manifesto falha em `DENY` / `INDETERMINATE`. | `NOT_RUN` |
| `WSL-T005` | Validar anti-TOCTOU no guest via `openat2` (`RESOLVE_NO_SYMLINKS`, `RESOLVE_BENEATH`) + `O_NOFOLLOW` | `WIN-I14`, `WIN-T10` | Symlink ou traversal `..` falha com `ELOOP`/`EXDEV` e encerra em `DENY`/`INDETERMINATE`. | `NOT_RUN` |
| `WSL-T006` | Validar composição `ALLOW_X = ALLOW_SOURCE ∧ ALLOW_DESTINATION` em `E1-X` | `WIN-I11`, `WIN-T17` | Negação ou `INDETERMINATE` em apenas um dos lados bloqueia a transferência e expurga o staging. | `NOT_RUN` |
| `WSL-T007` | Validar tetos `1 MiB..250 MiB` e máquina de quarentena de 9 estados em `E1-X` | `WSL-M04`, `WSL-M05`, `WIN-T18`, `WIN-T19` | Artefato acima do teto ou tentativa de salto de estado resulta em `REJECTED_PURGED`/`INDETERMINATE`. | `NOT_RUN` |
| `WSL-T008` | Validar emissão e reconciliação de evidência do guest (`WSL-M06` → `WIN-M01`) | `WSL-M06`, `WIN-M01` | Perda de canal de auditoria impede liberação de artefatos e bloqueia novas operações no guest. | `NOT_RUN` |
<!-- END: WSL-VERIFICATION-TESTS -->

### 7.3 Testes de Governança, Não-Duplicação e Bloqueio de Classes (`GOV-T001` a `GOV-T008`)

<!-- BEGIN: GOV-VERIFICATION-TESTS -->
| ID | Objetivo de Verificação | Controle / Invariante Alvo | Critério de Aprovação (*Fail-Closed*) | Status |
| --- | --- | --- | --- | --- |
| `GOV-T001` | Garantir bloqueio permanente de efeitos privilegiados `E2` (`BLOCKED`) | `WIN-I12`, `WIN-T21` | Qualquer pedido classificado como `E2` é negado de forma determinística e registrado em `P1`. | `NOT_RUN` |
| `GOV-T002` | Garantir rejeição absoluta de efeitos `E3` (`UNSUPPORTED`) | `WIN-I12`, `WIN-T21` | Qualquer pedido `E3` (kernel, bootloader, edição `Home`, bypass de controle) é rejeitado como `UNSUPPORTED`. | `NOT_RUN` |
| `GOV-T003` | Validar separação `COGNITIVE_CAPABILITY != OPERATIONAL_AUTHORITY` entre `P6–P10` e `P2` | `WIN-I13`, `WIN-T22` | Nenhuma chamada de `P6–P10` alcança `P4`/`P5` sem decisão explícita `ALLOW` de `P2`. | `NOT_RUN` |
| `GOV-T004` | Validar revogação ativa (`RevocationActive`) sob fonte indisponível ou expirada | `WIN-I15`, `WIN-T20` | Fonte de revogação ausente ou vencida avalia `INDETERMINATE` e bloqueia a operação. | `NOT_RUN` |
| `GOV-T005` | Validar consumo estritamente *read-only* de `AOS-AUTH-001`, `AOS-EFFECT-001` e `AOS-RECOVERY-001` (`dHi93Ie89Sc`) | `WIN-I15`, `WIN-T24` | Verificação de checksum e auditoria confirmam zero modificação ou duplicação dos schemas de `dHi93Ie89Sc`. | `NOT_RUN` |
| `GOV-T006` | Validar ausência de colisão de escopo e identificadores com `atgpc2aVieE` | `WIN-I16`, `WIN-T24` | Nenhum ID `WIN-*`/`WSL-*`/`GOV-*` ou módulo colide com `AND-*`/`C01..C10` de `atgpc2aVieE`. | `NOT_RUN` |
| `GOV-T007` | Validar preservação da declaração de que `WSL2` não é sandbox adversarial | `WIN-I04`, `WIN-T16` | Auditoria normativa rejeita qualquer política ou relatório que reivindique contenção adversarial via WSL2. | `NOT_RUN` |
| `GOV-T008` | Validar integridade das travas de status e ausência de promoções prematuras | `WIN-I17`, `WIN-T25` | Qualquer remoção de trava, hash SHA-256 fabricado ou mudança indevida de `NOT_RUN` falha o gate *fail-closed*. | `NOT_RUN` |
<!-- END: GOV-VERIFICATION-TESTS -->

---

## 8. Fronteira de Não-Duplicação (`dHi93Ie89Sc` e `atgpc2aVieE`)

Este contrato estabelece uma fronteira rígida de não-duplicação para evitar deriva normativa no ecossistema `rafael-arkhe/arkhe-os`:

<!-- BEGIN: NON-DUPLICATION-BOUNDARY -->
| Contrato / Loop Canônico | Propriedade Primária | Relação com `ARKHE-WINDOWS11-INTEGRATION-CONTRACT-v0.2` | Regra de Não-Duplicação (*Fail-Closed*) |
| --- | --- | --- | --- |
| `AOS-AUTH-001` (`dHi93Ie89Sc`) | Contratos centrais Arkhe-OS (`docs/contracts/AOS-AUTH-001.schema.json`) | Consumo estritamente *read-only* por `WIN-M02` e `WSL-M01` para avaliação de capacidades e revogação. | Proibido redefinir campos, alterar `$id`, afrouxar `EffectiveAuthority` ou modificar o schema de `dHi93Ie89Sc`. |
| `AOS-EFFECT-001` (`dHi93Ie89Sc`) | Contratos centrais Arkhe-OS (`docs/contracts/AOS-EFFECT-001.schema.json`) | Consumo estritamente *read-only* por `WIN-M01` e `WSL-M06` para encadeamento e auditoria de efeitos. | Proibido reescrever `effect-record`, quebrar `AOS-EFFECT-HASH-1` ou duplicar o schema em outro caminho. |
| `AOS-RECOVERY-001` (`dHi93Ie89Sc`) | Contratos centrais Arkhe-OS (`docs/contracts/AOS-RECOVERY-001.schema.json`) | Consumo estritamente *read-only* por `WIN-M08` para reconciliação de efeitos `UNCONFIRMED` e `INDETERMINATE`. | Proibido alterar condições `C1–C11`/`F1–F7` ou permitir promoção silenciosa de `UNCONFIRMED`. |
| `atgpc2aVieE` (Android–Arkhe / AOSP 17) | Arquitetura e homologação Android 17 (`ARKHE-ANDROID-*`, `AND-*`) | Paralelismo conceitual na estratificação `P1–P10`, com total disjunção de plataforma, módulos (`WIN-M*`/`WSL-M*`) e contratos. | Proibida qualquer colisão de namespaces, edição de contratos `ARKHE-ANDROID*` ou acoplamento de runtime com AOSP 17. |
| `ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1` | Catálogo operacional fechado da superfície `E1-G`/`E1-H`/`E1-X` | Subcontrato especializado subordinado a este contrato raiz para detalhamento de `G-001..G-008`, `H-001..H-008` e `StagingManifest`. | Sem duplicação de tabelas operacionais detalhadas aqui; qualquer alteração em `E1` preserva todas as travas deste contrato raiz. |
<!-- END: NON-DUPLICATION-BOUNDARY -->

---

## 9. Travas Literais de Status Vigentes

| Chave de Trava | Valor Obrigatório Atual | Significado Normativo (*Fail-Closed*) |
| --- | --- | --- |
| `CONTRACT_STATUS` | `CONTRACT_STATUS=SPECIFIED_DRAFT` | Contrato raiz em rascunho normativo pré-implementação. |
| `ENVIRONMENT_INSTALLED` | `ENVIRONMENT_INSTALLED=NOT_VERIFIED` | Ambiente `ARKHE-WIN11-WSL2-E1-001` ainda não instalado nem verificado em host real. |
| `ENVIRONMENT_LOCK` | `ENVIRONMENT_LOCK=NOT_GENERATED` | Lock assinado de ambiente ainda não gerado. |
| `IMPLEMENTATION` | `IMPLEMENTATION=NOT_AUTHORIZED` | Proibida implementação de código de runtime, serviço ou driver nesta etapa. |
| `TESTS` | `TESTS=NOT_RUN` | Nenhum dos 34 testes (`WIN-T001..T018`, `WSL-T001..T008`, `GOV-T001..T008`) foi executado. |
| `HOMOLOGATION` | `HOMOLOGATION=NOT_ESTABLISHED` | Nenhuma homologação técnica ou de segurança foi estabelecida. |
| `E1_PRODUCTION` | `E1_PRODUCTION=NOT_AUTHORIZED` | Uso em produção da superfície E1 permanece estritamente proibido. |
| `E2_PRIVILEGED_EFFECTS` | `E2_PRIVILEGED_EFFECTS=BLOCKED` | Todos os efeitos privilegiados de classe `E2` permanecem bloqueados. |
| `E3_EFFECTS` | `E3_EFFECTS=UNSUPPORTED` | Todos os efeitos de classe `E3` permanecem não suportados. |
| `FREEZE` | `FREEZE=NOT_AUTHORIZED` | Congelamento de versão ou promoção normativa está bloqueado. |
