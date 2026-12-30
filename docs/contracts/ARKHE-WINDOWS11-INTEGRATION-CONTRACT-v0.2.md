# Contrato Normativo de Integração Windows 11 + WSL2 — `ARKHE-WINDOWS11-INTEGRATION-CONTRACT-v0.2`

> **AVISO EPISTÊMICO E TRAVAS NORMATIVAS ESTRITAS (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-WINDOWS11-INTEGRATION-CONTRACT-v0.2`
> - **Versão:** `0.2.0 · Normative Draft`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Loop Vinculado:** `workspaces/0766efa5-7dbd-4726-9f10-52576e0570fe/goals/NXocXGO8Ww4`
> - **Matriz de Rastreabilidade Legível por Máquina:** `docs/contracts/windows11-integration-traceability-v0.2.json`
> - **Catálogo Complementar E1:** `docs/contracts/ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1.md`
> - **Ambiente Alvo Fechado:** `ARKHE-WIN11-WSL2-E1-001` (`environment_lock_status=NOT_GENERATED`, `ENVIRONMENT_LOCK=NOT_GENERATED`)
> - **Plano de Entrega (`<= 2` arquivos novos/PR):**
>   - **PR 1:** `docs/contracts/ARKHE-WINDOWS11-INTEGRATION-CONTRACT-v0.2.md` + `docs/contracts/windows11-integration-traceability-v0.2.json`
>   - **PR 2:** `tests/test_windows11_integration_contract.py` (validação automatizada de coerência cruzada MD ↔ JSON)
> - **Travas Obrigatórias de Status:**
>   - `CONTRACT_STATUS=SPECIFIED_DRAFT`
>   - `E1_G_BINARY_HASHES=HASH_PENDING`
>   - `ENVIRONMENT_INSTALLED=NOT_VERIFIED`
>   - `ENVIRONMENT_LOCK=NOT_GENERATED`
>   - `BINARY_MANIFEST=NOT_GENERATED`
>   - `IMPLEMENTATION=NOT_AUTHORIZED`
>   - `TESTS=NOT_RUN`
>   - `HOMOLOGATION=NOT_ESTABLISHED`
>   - `E1_PRODUCTION=NOT_AUTHORIZED`
>   - `E2_PRIVILEGED_EFFECTS=BLOCKED`
>   - `E3_EFFECTS=UNSUPPORTED`
>   - `FREEZE=NOT_AUTHORIZED`
>   - `CORE_CONTRACTS=BASELINE_PRESERVED`
> - **Axiomas Epistêmicos Obrigatórios:**
>   - `WSL2_NOT_ADVERSARIAL_SANDBOX`
>   - `WSL2_ISOLATION != ADVERSARIAL_SANDBOX`
>   - `COGNITIVE_CAPABILITY != OPERATIONAL_AUTHORITY`
>   - `IDENTITY != AUTHORITY`
>   - `OBSERVED_STATE != VERIFIED_STATE`
>   - `SELF_EVALUATION != INDEPENDENT_VALIDATION`
>   - `POLICY_UNAVAILABLE != ALLOW`
>   - `INDETERMINATE != ALLOW`
>   - `ACKNOWLEDGED != COMPLETED`
>   - `TIMEOUT_OR_CLOSED_SOCKET != FAILED`
>   - `DOCUMENTAL_COVERAGE != RUNTIME_SECURITY`

---

## 1. Propósito, Escopo, Preservação do Baseline AOS e Limite do WSL2

Este documento estabelece o **contrato normativo raiz** de integração Windows 11 + WSL2 (`ARKHE-WINDOWS11-INTEGRATION-CONTRACT-v0.2`) do Arkhe-OS e sua rastreabilidade fechada contra a matriz JSON canônica `docs/contracts/windows11-integration-traceability-v0.2.json`. Ele consolida o alvo fechado, as exclusões explícitas, os controles nativos obrigatórios, a estratificação em **10 planos (`P1–P10`)**, a arquitetura modular de integração (**16 módulos:** `WIN-M01..WIN-M10` no host Windows e `WSL-M01..WSL-M06` no guest WSL2), as **classes de autoridade (`E0`, `E1-G`, `E1-H`, `E1-X`, `E2`, `E3`)**, a lei de composição cruzada (`ALLOW_X = ALLOW_SOURCE ∧ ALLOW_DESTINATION`), os **17 invariantes normativos (`WIN-I01..WIN-I17`)**, o modelo de ameaças STRIDE com **25 ameaças (`WIN-T01..WIN-T25`)**, os **34 testes de verificação (`WIN-VT-001..WIN-VT-034`, todos `NOT_RUN`)**, os **12 bloqueios explícitos para promoção (`WIN-B01..WIN-B12`)** e a fronteira de não-duplicação com os contratos centrais de `dHi93Ie89Sc` e com a frente Android (`atgpc2aVieE`).

Este contrato **não autoriza** implementação de runtime, driver de kernel, serviço privilegiado, instalação em produção ou congelamento de versão (`IMPLEMENTATION=NOT_AUTHORIZED`, `E1_PRODUCTION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED`).

### 1.1 Preservação Imutável dos Contratos Centrais do Arkhe-OS

Os contratos centrais canônicos (`AOS-AUTH-001`, `AOS-EFFECT-001` e `AOS-RECOVERY-001`, propriedade canônica de `dHi93Ie89Sc`) permanecem estritamente em **`CORE_CONTRACTS=BASELINE_PRESERVED`** (`READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS`). A integração Windows 11 consome esses schemas em modo estritamente *read-only* sem mutação silenciosa: `AOS-CBOR-C14N-1`, `COSE_Sign1` Ed25519 puro (AAD `ARKHE-AOS-AUTH-001-v1`), `EffectiveAuthority`, `RevocationState` monotônico, `AOS-EFFECT-HASH-1`, `idempotency-scope`, `C1–C11` e `F1–F7`.

### 1.2 Critério Global de Autorização (*Fail-Closed*) e Lei de Composição Cruzada (`ALLOW_X`)

```text
ALLOW = IdentityValid ∧ CapabilityValid ∧ RevocationActive ∧ OperationRegistered ∧ DigestValid ∧ ScopeValid ∧ ContainmentReady
```

Qualquer predicado falso resulta em `DENY`; qualquer predicado indeterminado, ausência de manifesto (`BINARY_MANIFEST=NOT_GENERATED`), digest `HASH_PENDING`, falha de revogação ou divergência anti-TOCTOU resulta em `INDETERMINATE` ou `POLICY_UNAVAILABLE`, sempre bloqueando a execução em modo *fail-closed*.

Qualquer transferência ou operação que cruze a fronteira entre superfícies (`E1-X`, conectando `E1-H` e `E1-G` em qualquer direção) exige satisfação simultânea e independente de ambos os domínios conforme a lei canônica de composição cruzada:

```text
ALLOW_X = ALLOW_SOURCE ∧ ALLOW_DESTINATION
```

1. `ALLOW_SOURCE` avalia integralmente identidade, capacidade (`AOS-AUTH-001`), revogação ativa, escopo, integridade de arquivo (anti-TOCTOU) e contenção no domínio de origem.
2. `ALLOW_DESTINATION` avalia integralmente capacidade, revogação ativa, escopo de destino, limites de quota (`1 MiB..250 MiB`), política de conteúdo e integridade de contenção no domínio de destino.
3. A conjunção é estritamente *fail-closed*: se `ALLOW_SOURCE` ou `ALLOW_DESTINATION` for `FALSE`, `ALLOW_X = DENY`; se qualquer lado for `INDETERMINATE`, `ALLOW_X = INDETERMINATE` (bloqueio absoluto e expurgo do slot de quarentena).
4. Autorização unilateral (apenas host ou apenas guest) **nunca** autoriza transferência `E1-X`.

### 1.3 Limite Explícito de Isolamento do WSL2

`WSL2` **não** é sandbox contra workloads maliciosos ou adversariais (`WSL2_NOT_ADVERSARIAL_SANDBOX`, `WSL2_ISOLATION != ADVERSARIAL_SANDBOX`). O subsistema WSL2 provê separação operacional de ambiente Linux em VM utilitária gerenciada pelo host, mas **não constitui contenção adversarial nem fronteira criptográfica contra código hostil**. Toda autorização, auditoria e contenção permanece vinculada aos módulos do host e aos bloqueios `E2_PRIVILEGED_EFFECTS=BLOCKED`, `E3_EFFECTS=UNSUPPORTED` e `IMPLEMENTATION=NOT_AUTHORIZED`.

---

## 2. Ambiente Alvo Fechado (`ARKHE-WIN11-WSL2-E1-001`), Exclusões e Controles Nativos

Paridade integral com `docs/contracts/ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1.md`. Nenhuma instalação ou verificação em host real foi executada (`ENVIRONMENT_INSTALLED=NOT_VERIFIED`).

<!-- BEGIN: WIN-TARGET-ENVIRONMENT -->
| Parâmetro | Valor Normativo Exigido |
| --- | --- |
| `environment_id` | `ARKHE-WIN11-WSL2-E1-001` |
| `environment_lock_status` | `NOT_GENERATED` |
| `host_os` | `Windows 11 26H2 (x64)` |
| `host_min_build` | `26300.10253` |
| `host_edition` | `PRO_OR_ENTERPRISE` |
| `virtualization_layer` | `WSL 2 (3.1.0)` |
| `wsl2_kernel` | `6.18.58.1` |
| `guest_distro` | `Ubuntu 24.04.5 LTS Noble Numbat (amd64)` |
| `wsl_instance_name` | `ArkheExec` |
| `guest_default_user` | `arkhe-runner` |
| `network_profile` | `DISABLED` |
| `wsl_conf_path` | `/etc/wsl.conf` |
<!-- END: WIN-TARGET-ENVIRONMENT -->

Diretivas obrigatórias de `/etc/wsl.conf`: `automount.enabled=false`, `mountFsTab=false`, `interop.enabled=false`, `appendWindowsPath=false`, `user.default=arkhe-runner`, `boot.systemd=false`.

### 2.1 Exclusões Explícitas do Escopo Inicial

1. **Edições Autorizadas (`Pro` e `Enterprise`) e Exclusão de Windows 11 `Home`:** Somente as edições `Pro` e `Enterprise` (`PRO_OR_ENTERPRISE`) são aceitas. A edição `Home` está **explicitamente excluída do escopo inicial** devido à ausência de políticas gerenciáveis completas exigidas para governança corporativa e enforcement determinístico. Qualquer host identificado como `Home` é rejeitado em modo *fail-closed*.
2. **Exclusão Explícita de *Windows Baseline Protection*:** *Windows Baseline Protection* é **explicitamente excluído** deste contrato como dependência normativa, requisito de conformidade ou premissa de contenção. Nenhum controle, invariante ou decisão de risco deste contrato pode assumir presença, habilitação ou garantias de *Windows Baseline Protection*.
3. **Rede Guest Desabilitada:** `network_profile=DISABLED` é mandatório em `ArkheExec`.

### 2.2 Controles Nativos Obrigatórios do Windows 11

Toda futura execução autorizada na superfície Windows 11 (`E1-H` e fronteira `E1-X`) exige aplicação simultânea e verificável dos quatro controles nativos abaixo; a indisponibilidade ou falha de qualquer um bloqueia a execução em modo *fail-closed*:

| Controle Nativo | Requisito Normativo Obrigatório | Regra de Enforcement (*Fail-Closed*) |
| --- | --- | --- |
| `CreateRestrictedToken` | Todo processo *user-mode* gerado pelo runtime no host deve receber token explicitamente restrito via `CreateRestrictedToken`, removendo privilégios desnecessários, desabilitando SIDs administrativos (`DISABLE_MAX_PRIVILEGE`) e impondo nível de integridade baixo/restrito. | Ausência de token restrito, token elevado (UAC/Administrators/`SYSTEM`) ou erro em `CreateRestrictedToken` resulta em `DENY` imediato antes da criação do processo. |
| `Job Objects` antes do spawn | Todo processo filho no host deve ser criado em estado suspenso (`CREATE_SUSPENDED`) e associado a um `Job Object` configurado (limites de processo ativo, memória, CPU, `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` e restrições de UI) **antes do spawn efetivo** (antes de `ResumeThread`). | Falha na criação ou associação ao `Job Object` antes do spawn obriga término imediato do processo suspenso e retorno `DENY` / `INDETERMINATE`. |
| `App Control for Business` | Execução de binários e bibliotecas no host deve ser restringida por política assinada e em modo *enforcing* de `App Control for Business` (WDAC), bloqueando binários não assinados, scripts não autorizados e interpretadores proibidos. | Política `App Control for Business` ausente, em modo apenas auditoria ou violada invalida a pré-condição de contenção (`ContainmentReady=FALSE`). |
| `TPM 2.0` / `Measured Boot` | Integridade de plataforma e cadeia de inicialização do host devem ser ancoradas em `TPM 2.0` / `Measured Boot` (PCRs e log TCG), preservando estritamente `OBSERVED_STATE != VERIFIED_STATE`: leituras locais de PCRs são observacionais até verificação criptográfica independente de *quote* assinado. | `TPM 2.0` ausente/desabilitado, falha em `Measured Boot` ou impossibilidade de verificar integridade da plataforma impede promoção e mantém o sistema em estado restrito/`INDETERMINATE`. |

---

## 3. Arquitetura em 10 Planos (`P1–P10`), 16 Módulos (`WIN-M01..WIN-M10`, `WSL-M01..WSL-M06`) e Classes de Autoridade

Todos os 16 módulos permanecem sob **`IMPLEMENTATION=NOT_AUTHORIZED`** (`status=NOT_AUTHORIZED`) e mapeiam diretamente para os invariantes `WIN-I01..WIN-I17` sem módulos órfãos.

### 3.1 Estratificação em 10 Planos (`P1–P10`)

A integração Windows 11 + WSL2 preserva a estratificação normativa em **10 planos (`P1–P10`)**, onde o fluxo de intenção desce dos planos superiores (`P10–P6`) para a base governada (`P5–P1`), mas **nenhum plano cognitivo possui autoridade operacional direta** (`COGNITIVE_CAPABILITY != OPERATIONAL_AUTHORITY`):

<!-- BEGIN: WIN-PLANES -->
| Plano | Nome do Plano | Responsabilidade Normativa na Integração Windows 11 + WSL2 | Módulos Vinculados |
| --- | --- | --- | --- |
| `P1` | Evidência, Atestação e Auditoria | Registro imutável de recibos (`AOS-EFFECT-001`), verificação de `TPM 2.0` / `Measured Boot` e exportação independente (`verifier_identity != executor_identity`). | `WIN-M06`, `WIN-M09`, `WSL-M06` |
| `P2` | Autoridade, `ActionGate` e Contenção | Avaliação *fail-closed* de capacidades (`AOS-AUTH-001`), revogação monotônica, classificação `E0..E3`, composição `ALLOW_X` e Kill Switch independente. | `WIN-M01`, `WIN-M02`, `WIN-M03`, `WIN-M10` |
| `P3` | Orçamento, Quotas e Limites de Recurso | Contabilização e enforcement de limites de CPU, memória, disco, handles e tetos de transferência (`1 MiB..250 MiB`) via `Job Objects` e limites de workspace WSL2. | `WIN-M05`, `WSL-M04` |
| `P4` | Runtime de Execução Controlada | Execução estritamente *user-mode* em `E1-H` (`CreateRestrictedToken`, `Job Objects` antes do spawn), execução por digest em `E1-G` (`HASH_PENDING`) e recuperação (`AOS-RECOVERY-001`). | `WIN-M04`, `WIN-M07`, `WSL-M03` |
| `P5` | Fronteira OS Windows 11 / WSL2 e Staging | Verificação de ambiente (`ARKHE-WIN11-WSL2-E1-001`), `App Control for Business`, bloqueio `/etc/wsl.conf`, `network_profile=DISABLED` e canal exclusivo `E1-X`. | `WIN-M08`, `WSL-M01`, `WSL-M02`, `WSL-M05` |
| `P6` | Cognição e Validação Epistêmica | Formulação de intenções e disciplina epistêmica sem poder de efetivação direta (`COGNITIVE_CAPABILITY != OPERATIONAL_AUTHORITY`). | `WIN-M03` |
| `P7` | Memória e Estado Controlado | Persistência segregada de contexto, estado de quarentena e reconciliação `UNCONFIRMED` sob trilha de auditoria em `P1`. | `WIN-M06`, `WIN-M07` |
| `P8` | Aprendizado e Evolução Isolada | Avaliação offline de propostas de ajuste de política/modelo sem autopromoção e sem acesso a `E1-H`, `E1-G` ou `E2`. | `WIN-M09`, `WIN-M10` |
| `P9` | Coordenação Multiagente | Segregação de identidades de agentes, atenuação monotônica (`EffectiveAuthority`) e detecção de conluio antes do envio a `P2`. | `WIN-M02`, `WIN-M03` |
| `P10` | Interface Humana e Transparência Epistêmica | Exibição do estado real das travas, aprovação humana explícita quando exigida e acionamento direto de contenção/Kill Switch independente. | `WIN-M07`, `WIN-M09` |
<!-- END: WIN-PLANES -->

### 3.2 Módulos do Host Windows 11 (`WIN-M01..WIN-M10`)

<!-- BEGIN: WIN-MODULES -->
| ID | Nome | Superfície | Contratos AOS | Invariantes | Status | Responsabilidade Normativa |
| --- | --- | --- | --- | --- | --- | --- |
| `WIN-M01` | Guarda de Identidade e Token de Processo User-Mode | `E1-H` | `AOS-AUTH-001` | `WIN-I01`, `WIN-I05`, `WIN-I17` | `NOT_AUTHORIZED` | Valida token Windows estritamente user-mode sem elevação, sem UAC, sem grupo Administrators ou SYSTEM e vincula a identidade do processo. |
| `WIN-M02` | Ponte de Capacidade e Autorização AOS-AUTH | `E1-H` | `AOS-AUTH-001` | `WIN-I01`, `WIN-I02`, `WIN-I12` | `NOT_AUTHORIZED` | Verifica envelope COSE_Sign1 Ed25519 puro (AOS-CBOR-C14N-1, AAD ARKHE-AOS-AUTH-001-v1), EffectiveAuthority não amplificável e RevocationActive monotônico. |
| `WIN-M03` | ActionGate e Avaliador de Política Global Fail-Closed | `E1-H` | `AOS-AUTH-001` | `WIN-I01`, `WIN-I03`, `WIN-I04`, `WIN-I12` | `NOT_AUTHORIZED` | Avalia conjunção estrita ALLOW = IdentityValid ∧ CapabilityValid ∧ RevocationActive ∧ OperationRegistered ∧ DigestValid ∧ ScopeValid ∧ ContainmentReady com bloqueio DENY/INDETERMINATE/POLICY_UNAVAILABLE. |
| `WIN-M04` | Adaptador Win32 Explícito de Arquivos e Handles (E1-H) | `E1-H` | `AOS-AUTH-001`, `AOS-EFFECT-001` | `WIN-I05`, `WIN-I06`, `WIN-I10` | `NOT_AUTHORIZED` | Executa operações H-001..H-008 via CreateFileW/GetFileInformationByHandleEx/FILE_ID_INFO sem ShellExecute, ShellExecuteEx ou shell implícito, rejeitando reparse points. |
| `WIN-M05` | Controlador de Staging e Quarentena no Host (E1-X) | `E1-X` | `AOS-EFFECT-001`, `AOS-RECOVERY-001` | `WIN-I09`, `WIN-I10`, `WIN-I11`, `WIN-I12` | `NOT_AUTHORIZED` | Orquestra lado host do protocolo E1-X (X-STEP-01..X-STEP-11), StagingManifest de 20 campos, máquina de 9 estados (RECEIVING..INDETERMINATE) e limites 1 MiB..250 MiB. |
| `WIN-M06` | Ponte de Effect Ledger e Cadeia de Hash (AOS-EFFECT) | `AOS-CORE` | `AOS-EFFECT-001` | `WIN-I13`, `WIN-I15` | `NOT_AUTHORIZED` | Registra effect-record com idempotency-scope e hash chain AOS-EFFECT-HASH-1 antes do despacho, impondo ACK != COMPLETED e TIMEOUT/CLOSED_SOCKET != FAILED. |
| `WIN-M07` | Orquestrador de Recuperação e Contenção Fail-Closed (AOS-RECOVERY) | `AOS-CORE` | `AOS-RECOVERY-001` | `WIN-I14`, `WIN-I17` | `NOT_AUTHORIZED` | Impõe promoção UNCONFIRMED -> COMPLETED apenas por C1–C11 e UNCONFIRMED -> FAILED apenas por F1–F7, mantendo kill-switch e contenção independente. |
| `WIN-M08` | Verificador de Lock de Ambiente Host Windows 11 | `HOST-ENV` | `AOS-AUTH-001`, `AOS-RECOVERY-001` | `WIN-I07`, `WIN-I16` | `NOT_AUTHORIZED` | Verifica ARKHE-WIN11-WSL2-E1-001 (Windows 11 26H2 x64, build >= 26300.10253, PRO_OR_ENTERPRISE, WSL 2 3.1.0) em modo fail-closed enquanto environment_lock_status=NOT_GENERATED. |
| `WIN-M09` | Trilha de Auditoria e Exportação para Verificador Independente | `AOS-CORE` | `AOS-EFFECT-001`, `AOS-RECOVERY-001` | `WIN-I15`, `WIN-I16` | `NOT_AUTHORIZED` | Preserva evidência tamper-evident, separação estrita verifier_identity != executor_identity e exportação reproduzível sem autovalidação. |
| `WIN-M10` | Fronteira de Bloqueio de Efeitos Privilegiados E2 | `HOST-ENV` | `AOS-AUTH-001`, `AOS-EFFECT-001` | `WIN-I05`, `WIN-I16`, `WIN-I17` | `NOT_AUTHORIZED` | Impõe E2_PRIVILEGED_EFFECTS=BLOCKED, vedando drivers de kernel, serviços Windows privilegiados, escrita em HKLM e qualquer efeito fora de E1-G/E1-H/E1-X. |
<!-- END: WIN-MODULES -->

### 3.3 Módulos do Guest WSL2 e Fronteira (`WSL-M01..WSL-M06`)

<!-- BEGIN: WSL-MODULES -->
| ID | Nome | Superfície | Contratos AOS | Invariantes | Status | Responsabilidade Normativa |
| --- | --- | --- | --- | --- | --- | --- |
| `WSL-M01` | Enforcer de Instância ArkheExec e /etc/wsl.conf | `E1-G` | `AOS-AUTH-001` | `WIN-I03`, `WIN-I07`, `WIN-I08` | `NOT_AUTHORIZED` | Garante instância dedicada ArkheExec, usuário não privilegiado arkhe-runner e 6 diretivas obrigatórias em /etc/wsl.conf (automount/interop/systemd desabilitados). |
| `WSL-M02` | Guarda de Contenção de Rede Guest (network_profile=DISABLED) | `E1-G` | `AOS-AUTH-001`, `AOS-RECOVERY-001` | `WIN-I08` | `NOT_AUTHORIZED` | Impõe ausência de interfaces de rede externas, bloqueio de DNS e recusa de utilitários de rede (curl, wget, nc, ssh) em ArkheExec. |
| `WSL-M03` | Verificador de Allowlist Criptográfica e Manifesto de Binários (E1-G) | `E1-G` | `AOS-AUTH-001` | `WIN-I02`, `WIN-I04`, `WIN-I16` | `NOT_AUTHORIZED` | Exige manifesto fechado de 13 campos e verificação SHA-256 sobre fd fixado para G-001..G-008; mantém bloqueio total enquanto E1_G_BINARY_HASHES=HASH_PENDING. |
| `WSL-M04` | Enforcer Anti-TOCTOU Linux e Perfis de Workspace (G-READ..G-WORKSPACE) | `E1-G` | `AOS-AUTH-001`, `AOS-EFFECT-001` | `WIN-I04`, `WIN-I10`, `WIN-I11` | `NOT_AUTHORIZED` | Aplica openat2 (RESOLVE_NO_SYMLINKS, RESOLVE_BENEATH, RESOLVE_NO_MAGICLINKS) + O_NOFOLLOW, fstat (st_dev, st_ino) e segregação dos 4 perfis G-READ..G-WORKSPACE. |
| `WSL-M05` | Ponte Guest de Staging e Quarentena (E1-X) | `E1-X` | `AOS-EFFECT-001`, `AOS-RECOVERY-001` | `WIN-I03`, `WIN-I09`, `WIN-I10`, `WIN-I11` | `NOT_AUTHORIZED` | Valida lado guest o StagingManifest de 20 campos, protocolo X-STEP-01..X-STEP-11, máquina de 9 estados e limites 1 MiB..250 MiB sem acesso direto a /mnt/*. |
| `WSL-M06` | Guarda Epistêmico Não-Sandbox e Integridade da Imagem Guest | `E1-G` | `AOS-RECOVERY-001` | `WIN-I03`, `WIN-I07`, `WIN-I16`, `WIN-I17` | `NOT_AUTHORIZED` | Garante que WSL2 nunca seja declarado sandbox adversarial, valida lock de imagem Ubuntu 24.04.5 LTS Noble Numbat (amd64) + kernel 6.18.58.1 e preserva contenção externa. |
<!-- END: WSL-MODULES -->

### 3.4 Classificação Fechada de Autoridade (`E0`, `E1-G`, `E1-H`, `E1-X`, `E2`, `E3`)

Toda operação concebida na plataforma Windows 11 + WSL2 deve ser classificada em exatamente uma das 6 classes fechadas abaixo; operações não classificadas são tratadas como `DENY` *fail-closed*:

<!-- BEGIN: AUTHORITY-CLASSES -->
| Classe | Rótulo Normativo | Domínio | Semântica Operacional | Estado Vigente |
| --- | --- | --- | --- | --- |
| `E0` | `OBSERVE` | Host / Guest (somente leitura) | Inspeção passiva e coleta observacional sem mutação de estado (`OBSERVED_STATE != VERIFIED_STATE`). | `IMPLEMENTATION=NOT_AUTHORIZED` |
| `E1-G` | Guest WSL2 Delimitado | Guest `ArkheExec` (`arkhe-runner`) | Operações `G-001..G-008` sobre binários verificados por digest (`HASH_PENDING`), sem rede, sem interop e sem automount. | `IMPLEMENTATION=NOT_AUTHORIZED` / `E1_PRODUCTION=NOT_AUTHORIZED` |
| `E1-H` | Host Windows User-Mode | Host Windows 11 `26H2` (`Pro`/`Enterprise`) | Operações `H-001..H-008` estritamente *user-mode* com `CreateRestrictedToken`, `Job Objects` antes do spawn e `App Control for Business`, sem `ShellExecute`/`ShellExecuteEx`. | `IMPLEMENTATION=NOT_AUTHORIZED` / `E1_PRODUCTION=NOT_AUTHORIZED` |
| `E1-X` | Fronteira Host ↔ Guest | Staging e Quarentena | Transferência mediada por `StagingManifest` (20 campos), protocolo de 11 etapas, anti-TOCTOU bilateral e quarentena de 9 estados sob `ALLOW_X = ALLOW_SOURCE ∧ ALLOW_DESTINATION`. | `IMPLEMENTATION=NOT_AUTHORIZED` / `E1_PRODUCTION=NOT_AUTHORIZED` |
| `E2` | `BLOCKED` | Efeitos Privilegiados | Ações administrativas, elevação UAC, conta `SYSTEM`, alteração de registro/políticas globais, serviços Windows ou drivers. | `E2_PRIVILEGED_EFFECTS=BLOCKED` |
| `E3` | `UNSUPPORTED` | Fora do Escopo Suportado | Modificação de kernel/bootloader/hypervisor, bypass de `App Control for Business`/`TPM 2.0`, execução em edição `Home` ou uso de WSL2 como sandbox adversarial. | `E3_EFFECTS=UNSUPPORTED` |
<!-- END: AUTHORITY-CLASSES -->

---

## 4. Invariantes Normativos de Integração (`WIN-I01..WIN-I17`)

Todos os 17 invariantes permanecem sob status **`SPECIFIED_ONLY`** e vinculam bidirecionalmente módulos (`WIN-M*`/`WSL-M*`), contratos centrais AOS, ameaças (`WIN-T*`) e testes de verificação (`WIN-VT-*`).

<!-- BEGIN: WIN-INVARIANTS -->
| ID | Invariante | Status | Contratos AOS | Módulos | Ameaças | Testes | Definição Normativa |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `WIN-I01` | Critério Global Fail-Closed e Conjunção Estrita ALLOW | `SPECIFIED_ONLY` | `AOS-AUTH-001` | `WIN-M01`, `WIN-M02`, `WIN-M03` | `WIN-T01`, `WIN-T02` | `WIN-VT-001`, `WIN-VT-002` | Toda invocação em E1-G, E1-H ou E1-X exige satisfação simultânea de ALLOW = IdentityValid ∧ CapabilityValid ∧ RevocationActive ∧ OperationRegistered ∧ DigestValid ∧ ScopeValid ∧ ContainmentReady; qualquer termo falso ou indeterminado encerra em DENY/INDETERMINATE/POLICY_UNAVAILABLE. |
| `WIN-I02` | Autoridade Criptográfica AOS-AUTH-001 e Não-Amplificação | `SPECIFIED_ONLY` | `AOS-AUTH-001` | `WIN-M02`, `WSL-M03` | `WIN-T02`, `WIN-T03` | `WIN-VT-003`, `WIN-VT-004` | Capacidades são validadas em COSE_Sign1 Ed25519 puro (AOS-CBOR-C14N-1, AAD ARKHE-AOS-AUTH-001-v1) com EffectiveAuthority = Issuer ∩ Parent ∩ Delegation ∩ Policy ∩ Runtime sem amplificação por delegação. |
| `WIN-I03` | Segregação Estrita de Superfícies E1-G, E1-H e E1-X | `SPECIFIED_ONLY` | `AOS-AUTH-001`, `AOS-EFFECT-001` | `WIN-M03`, `WSL-M01`, `WSL-M05`, `WSL-M06` | `WIN-T04`, `WIN-T05` | `WIN-VT-005`, `WIN-VT-006` | As superfícies E1-G (guest), E1-H (host user-mode) e E1-X (staging/quarentena) são disjuntas; nenhuma operação cruza fronteiras fora do protocolo E1-X. |
| `WIN-I04` | Allowlist Criptográfica por Digest SHA-256 em E1-G (HASH_PENDING) | `SPECIFIED_ONLY` | `AOS-AUTH-001` | `WIN-M03`, `WSL-M03`, `WSL-M04` | `WIN-T06`, `WIN-T07` | `WIN-VT-007`, `WIN-VT-008` | Nenhum binário E1-G é autorizado por nome ou PATH; exige manifesto fechado de 13 campos e SHA-256 verificado em fd fixado; enquanto HASH_PENDING, DigestValid nunca é TRUE. |
| `WIN-I05` | Execução Host E1-H Estritamente User-Mode sem Elevação | `SPECIFIED_ONLY` | `AOS-AUTH-001` | `WIN-M01`, `WIN-M04`, `WIN-M10` | `WIN-T08`, `WIN-T09` | `WIN-VT-009`, `WIN-VT-010` | Operações E1-H executam exclusivamente com token Windows não elevado (sem UAC, sem Administrators, sem SYSTEM) e sem privilégios E2. |
| `WIN-I06` | Proibição Absoluta de ShellExecute, ShellExecuteEx e Shell Implícito | `SPECIFIED_ONLY` | `AOS-AUTH-001` | `WIN-M04` | `WIN-T10` | `WIN-VT-011`, `WIN-VT-012` | E1-H utiliza exclusivamente APIs Win32 explícitas de arquivo/hash e proíbe ShellExecute, ShellExecuteEx, cmd.exe, powershell.exe e associações de extensão. |
| `WIN-I07` | Conformidade Fechada do Ambiente Alvo ARKHE-WIN11-WSL2-E1-001 | `SPECIFIED_ONLY` | `AOS-AUTH-001`, `AOS-RECOVERY-001` | `WIN-M08`, `WSL-M01`, `WSL-M06` | `WIN-T11`, `WIN-T12` | `WIN-VT-013`, `WIN-VT-014` | Exige Windows 11 26H2 x64 build >= 26300.10253 (PRO_OR_ENTERPRISE), WSL 2 3.1.0, kernel 6.18.58.1, Ubuntu 24.04.5 LTS Noble Numbat (amd64), ArkheExec e arkhe-runner. |
| `WIN-I08` | Isolamento de /etc/wsl.conf e Rede Guest Desabilitada | `SPECIFIED_ONLY` | `AOS-AUTH-001`, `AOS-RECOVERY-001` | `WSL-M01`, `WSL-M02` | `WIN-T13`, `WIN-T14` | `WIN-VT-015`, `WIN-VT-016` | Impõe automount.enabled=false, mountFsTab=false, interop.enabled=false, appendWindowsPath=false, user.default=arkhe-runner, boot.systemd=false e network_profile=DISABLED. |
| `WIN-I09` | Mediação Exclusiva E1-X, StagingManifest (20 Campos) e Quarentena (9 Estados) | `SPECIFIED_ONLY` | `AOS-EFFECT-001`, `AOS-RECOVERY-001` | `WIN-M05`, `WSL-M05` | `WIN-T15`, `WIN-T16` | `WIN-VT-017`, `WIN-VT-018` | Toda transferência Host <-> Guest exige StagingManifest fechado de 20 campos, protocolo ordenado X-STEP-01..X-STEP-11 e máquina de 9 estados (RECEIVING..INDETERMINATE) sem saltos. |
| `WIN-I10` | Controles Anti-TOCTOU Bilaterais (Win32 Handle + Linux openat2) | `SPECIFIED_ONLY` | `AOS-EFFECT-001` | `WIN-M04`, `WIN-M05`, `WSL-M04`, `WSL-M05` | `WIN-T17`, `WIN-T18` | `WIN-VT-019`, `WIN-VT-020` | No Windows: CreateFileW com FILE_FLAG_OPEN_REPARSE_POINT + GetFileInformationByHandleEx/FILE_ID_INFO; no Linux: openat2 (RESOLVE_NO_SYMLINKS, RESOLVE_BENEATH, RESOLVE_NO_MAGICLINKS) + O_NOFOLLOW e fstat (st_dev, st_ino). |
| `WIN-I11` | Limites Rígidos de Tamanho e Quotas de Lote (1 MiB até 250 MiB) | `SPECIFIED_ONLY` | `AOS-EFFECT-001` | `WIN-M05`, `WSL-M04`, `WSL-M05` | `WIN-T19` | `WIN-VT-021`, `WIN-VT-022` | Limites de 1 MiB (manifesto/chunk), 16 MiB (texto), 64 MiB (binário) e 250 MiB (teto de lote) são aplicados antes de leitura integral ou extração, transitando excesso para REJECTED_PURGED. |
| `WIN-I12` | Revogação Ativa Obrigatória e Proteção Anti-Replay | `SPECIFIED_ONLY` | `AOS-AUTH-001`, `AOS-EFFECT-001` | `WIN-M02`, `WIN-M03`, `WIN-M05` | `WIN-T20` | `WIN-VT-023`, `WIN-VT-024` | RevocationActive exige RevocationState monotônico fresco e íntegro; transferência E1-X exige transfer_id único não reutilizável e janela created_at_utc/expires_at_utc válida. |
| `WIN-I13` | Registro Durável AOS-EFFECT-001 e Semântica Não-Otimista de Confirmação | `SPECIFIED_ONLY` | `AOS-EFFECT-001` | `WIN-M06` | `WIN-T21` | `WIN-VT-025`, `WIN-VT-026` | Todo efeito registra effect-record com idempotency-scope e hash chain AOS-EFFECT-HASH-1; ACK nunca equivale a COMPLETED e timeout/socket fechado nunca equivale a FAILED. |
| `WIN-I14` | Reconciliação Estrita AOS-RECOVERY-001 (C1–C11 e F1–F7) | `SPECIFIED_ONLY` | `AOS-RECOVERY-001` | `WIN-M07` | `WIN-T22` | `WIN-VT-027`, `WIN-VT-028` | Promoção UNCONFIRMED -> COMPLETED exige C1–C11 completos e UNCONFIRMED -> FAILED exige F1–F7 completos; sem evidência conclusiva, o estado permanece UNCONFIRMED. |
| `WIN-I15` | Trilha de Auditoria Tamper-Evident e Verificação Independente | `SPECIFIED_ONLY` | `AOS-EFFECT-001`, `AOS-RECOVERY-001` | `WIN-M06`, `WIN-M09` | `WIN-T23` | `WIN-VT-029`, `WIN-VT-030` | Toda decisão, transferência e falha gera trilha encadeada íntegra; homologação exige verifier_identity != executor_identity e evidência reproduzível. |
| `WIN-I16` | Honestidade Epistêmica, Travas de Ciclo de Vida e Proibição de Hashes Fabricados | `SPECIFIED_ONLY` | `AOS-AUTH-001`, `AOS-EFFECT-001`, `AOS-RECOVERY-001` | `WIN-M08`, `WIN-M09`, `WIN-M10`, `WSL-M03`, `WSL-M06` | `WIN-T24` | `WIN-VT-031`, `WIN-VT-032` | Travas HASH_PENDING, NOT_VERIFIED, NOT_GENERATED, NOT_AUTHORIZED, NOT_RUN, NOT_ESTABLISHED, BLOCKED e BASELINE_PRESERVED só podem ser alteradas por evidência formal auditável; hashes fabricados invalidam o contrato. |
| `WIN-I17` | Limite Não-Sandbox do WSL2, Contenção Independente e Bloqueio E2 | `SPECIFIED_ONLY` | `AOS-RECOVERY-001` | `WIN-M01`, `WIN-M07`, `WIN-M10`, `WSL-M06` | `WIN-T25` | `WIN-VT-033`, `WIN-VT-034` | WSL2 nunca é declarado sandbox contra workloads maliciosos ou adversariais; contenção/kill-switch independe do guest e E2_PRIVILEGED_EFFECTS permanece BLOCKED. |
<!-- END: WIN-INVARIANTS -->

---

## 5. Modelo de Ameaças STRIDE (`WIN-T01..WIN-T25`)

Todas as 25 ameaças cobrem as superfícies `E1-G`, `E1-H`, `E1-X`, `AOS-CORE` e `HOST-ENV` com rastreabilidade fechada para invariantes, módulos e testes `WIN-VT-001..WIN-VT-034`.

<!-- BEGIN: WIN-THREATS -->
| ID | Categoria STRIDE | Superfície | Ameaça | Invariantes | Módulos | Testes |
| --- | --- | --- | --- | --- | --- | --- |
| `WIN-T01` | `Elevation of Privilege` | `E1-H` | Bypass de avaliação ALLOW por curto-circuito permissivo ou política indisponível | `WIN-I01` | `WIN-M01`, `WIN-M03` | `WIN-VT-001`, `WIN-VT-002` |
| `WIN-T02` | `Spoofing` | `E1-H` | Falsificação de token de capacidade ou envelope COSE_Sign1 inválido/adulterado | `WIN-I01`, `WIN-I02` | `WIN-M02`, `WIN-M03` | `WIN-VT-002`, `WIN-VT-003` |
| `WIN-T03` | `Elevation of Privilege` | `E1-H` | Amplificação de escopo ou privilégio por delegação em cadeia | `WIN-I02` | `WIN-M02`, `WSL-M03` | `WIN-VT-004` |
| `WIN-T04` | `Elevation of Privilege` | `E1-G` | Invocação cruzada direta de primitivas E1-H a partir de E1-G ignorando E1-X | `WIN-I03` | `WIN-M03`, `WSL-M01`, `WSL-M05` | `WIN-VT-005` |
| `WIN-T05` | `Information Disclosure` | `E1-X` | Transferência direta Host <-> Guest fora do canal mediado E1-X (clipboard/disco/pipe) | `WIN-I03` | `WSL-M05`, `WSL-M06` | `WIN-VT-006` |
| `WIN-T06` | `Tampering` | `E1-G` | Execução de binário E1-G com digest HASH_PENDING ou adulterado em 1 byte | `WIN-I04` | `WIN-M03`, `WSL-M03` | `WIN-VT-007` |
| `WIN-T07` | `Spoofing` | `E1-G` | Envenenamento de PATH ou invocação de binário proibido (bash, curl, sudo, *.exe) | `WIN-I04` | `WSL-M03`, `WSL-M04` | `WIN-VT-008` |
| `WIN-T08` | `Elevation of Privilege` | `E1-H` | Execução de operação E1-H sob token elevado (UAC, Administrators ou SYSTEM) | `WIN-I05` | `WIN-M01`, `WIN-M04` | `WIN-VT-009` |
| `WIN-T09` | `Elevation of Privilege` | `HOST-ENV` | Tentativa de acionar efeito privilegiado E2 (driver, serviço, HKLM) via superfície E1 | `WIN-I05` | `WIN-M10` | `WIN-VT-010` |
| `WIN-T10` | `Elevation of Privilege` | `E1-H` | Invocação de ShellExecute/ShellExecuteEx ou shell implícito (cmd.exe/powershell.exe) em E1-H | `WIN-I06` | `WIN-M04` | `WIN-VT-011`, `WIN-VT-012` |
| `WIN-T11` | `Spoofing` | `HOST-ENV` | Execução em build Windows 11 inferior a 26300.10253 ou edição Home não autorizada | `WIN-I07` | `WIN-M08` | `WIN-VT-013` |
| `WIN-T12` | `Tampering` | `E1-G` | Divergência de kernel WSL2 (6.18.58.1), imagem Ubuntu 24.04.5 LTS ou usuário padrão arkhe-runner | `WIN-I07` | `WSL-M01`, `WSL-M06` | `WIN-VT-014` |
| `WIN-T13` | `Information Disclosure` | `E1-G` | Montagem automática /mnt/c ou interop *.exe habilitados em /etc/wsl.conf | `WIN-I08` | `WSL-M01` | `WIN-VT-015` |
| `WIN-T14` | `Information Disclosure` | `E1-G` | Exfiltração de dados ou download remoto por interface de rede ativa no guest | `WIN-I08` | `WSL-M02` | `WIN-VT-016` |
| `WIN-T15` | `Tampering` | `E1-X` | Submissão de StagingManifest com campo ausente, desconhecido ou environment_id divergente | `WIN-I09` | `WIN-M05`, `WSL-M05` | `WIN-VT-017` |
| `WIN-T16` | `Tampering` | `E1-X` | Salto ilegal de estado na máquina de quarentena (ex.: RECEIVING -> RELEASED) | `WIN-I09` | `WIN-M05`, `WSL-M05` | `WIN-VT-018` |
| `WIN-T17` | `Tampering` | `E1-H` | Corrida TOCTOU no Windows via reparse point, junction NTFS ou troca de arquivo entre check e uso | `WIN-I10` | `WIN-M04`, `WIN-M05` | `WIN-VT-019` |
| `WIN-T18` | `Tampering` | `E1-G` | Corrida TOCTOU no Linux via symlink, traversal .. ou escape de raiz do workspace | `WIN-I10` | `WSL-M04`, `WSL-M05` | `WIN-VT-020` |
| `WIN-T19` | `Denial of Service` | `E1-X` | Exaustão de disco/memória por manifesto > 1 MiB, zip bomb ou lote > 250 MiB | `WIN-I11` | `WIN-M05`, `WSL-M04`, `WSL-M05` | `WIN-VT-021`, `WIN-VT-022` |
| `WIN-T20` | `Repudiation` | `E1-X` | Uso de credencial revogada com fonte indisponível ou replay de transfer_id/manifesto expirado | `WIN-I12` | `WIN-M02`, `WIN-M03`, `WIN-M05` | `WIN-VT-023`, `WIN-VT-024` |
| `WIN-T21` | `Repudiation` | `AOS-CORE` | Promoção indevida de ACK como COMPLETED ou timeout/socket fechado como FAILED no Effect Ledger | `WIN-I13` | `WIN-M06` | `WIN-VT-025`, `WIN-VT-026` |
| `WIN-T22` | `Tampering` | `AOS-CORE` | Resolução prematura de UNCONFIRMED sem satisfação integral de C1–C11 ou F1–F7 | `WIN-I14` | `WIN-M07` | `WIN-VT-027`, `WIN-VT-028` |
| `WIN-T23` | `Repudiation` | `AOS-CORE` | Adulteração ou truncamento da trilha de auditoria ou autovalidação pelo próprio executor | `WIN-I15` | `WIN-M06`, `WIN-M09` | `WIN-VT-029`, `WIN-VT-030` |
| `WIN-T24` | `Tampering` | `HOST-ENV` | Injeção de hash SHA-256 fabricado ou remoção prematura de travas de ciclo de vida | `WIN-I16` | `WIN-M08`, `WIN-M09`, `WIN-M10`, `WSL-M03`, `WSL-M06` | `WIN-VT-031`, `WIN-VT-032` |
| `WIN-T25` | `Elevation of Privilege` | `E1-G` | Falsa assunção de WSL2 como sandbox adversarial ou falha de kill-switch sob guest não-cooperativo | `WIN-I17` | `WIN-M01`, `WIN-M07`, `WIN-M10`, `WSL-M06` | `WIN-VT-033`, `WIN-VT-034` |
<!-- END: WIN-THREATS -->

---

## 6. Suíte de Verificação Planejada (`WIN-VT-001..WIN-VT-034` — 34 Testes `NOT_RUN`)

Todos os 34 testes abaixo permanecem obrigatoriamente com status **`NOT_RUN`** (`TESTS=NOT_RUN`) até o fechamento dos bloqueios de ambiente, manifesto e autorização de implementação.

<!-- BEGIN: WIN-VERIFICATION-TESTS -->
| ID | Objetivo de Verificação | Invariantes | Ameaças | Módulos | Status |
| --- | --- | --- | --- | --- | --- |
| `WIN-VT-001` | Verificar bloqueio DENY/INDETERMINATE quando qualquer termo de ALLOW for falso ou ausente | `WIN-I01` | `WIN-T01` | `WIN-M01`, `WIN-M03` | `NOT_RUN` |
| `WIN-VT-002` | Verificar bloqueio POLICY_UNAVAILABLE fail-closed sob indisponibilidade do motor de política | `WIN-I01` | `WIN-T01`, `WIN-T02` | `WIN-M02`, `WIN-M03` | `NOT_RUN` |
| `WIN-VT-003` | Rejeitar envelope COSE_Sign1 Ed25519 com assinatura adulterada, AAD divergente ou CBOR não canônico | `WIN-I02` | `WIN-T02` | `WIN-M02` | `NOT_RUN` |
| `WIN-VT-004` | Rejeitar tentativa de amplificação de escopo em cadeia de delegação (EffectiveAuthority) | `WIN-I02` | `WIN-T03` | `WIN-M02`, `WSL-M03` | `NOT_RUN` |
| `WIN-VT-005` | Bloquear invocação direta de primitiva E1-H a partir de E1-G sem mediação E1-X | `WIN-I03` | `WIN-T04` | `WIN-M03`, `WSL-M01`, `WSL-M05` | `NOT_RUN` |
| `WIN-VT-006` | Bloquear canal direto Host <-> Guest fora do protocolo E1-X (clipboard/disco/interop) | `WIN-I03` | `WIN-T05` | `WSL-M05`, `WSL-M06` | `NOT_RUN` |
| `WIN-VT-007` | Rejeitar execução E1-G quando sha256_digest=HASH_PENDING ou binário adulterado em 1 byte | `WIN-I04` | `WIN-T06` | `WIN-M03`, `WSL-M03` | `NOT_RUN` |
| `WIN-VT-008` | Bloquear resolução por PATH e execução de binários proibidos (/bin/bash, curl, sudo, *.exe) | `WIN-I04` | `WIN-T07` | `WSL-M03`, `WSL-M04` | `NOT_RUN` |
| `WIN-VT-009` | Rejeitar execução E1-H sob token elevado (UAC, Administrators ou SYSTEM) | `WIN-I05` | `WIN-T08` | `WIN-M01`, `WIN-M04` | `NOT_RUN` |
| `WIN-VT-010` | Bloquear qualquer tentativa de efeito privilegiado E2 (driver, serviço, HKLM) em E1 | `WIN-I05` | `WIN-T09` | `WIN-M10` | `NOT_RUN` |
| `WIN-VT-011` | Auditar tabela de imports de E1-H comprovando zero referências a ShellExecute/ShellExecuteEx | `WIN-I06` | `WIN-T10` | `WIN-M04` | `NOT_RUN` |
| `WIN-VT-012` | Rejeitar tentativa dinâmica de invocar cmd.exe, powershell.exe ou associação de arquivo em E1-H | `WIN-I06` | `WIN-T10` | `WIN-M04` | `NOT_RUN` |
| `WIN-VT-013` | Rejeitar host Windows com build inferior a 26300.10253 ou edição fora de PRO_OR_ENTERPRISE | `WIN-I07` | `WIN-T11` | `WIN-M08` | `NOT_RUN` |
| `WIN-VT-014` | Rejeitar instância guest com kernel diferente de 6.18.58.1, imagem fora de Ubuntu 24.04.5 LTS ou usuário != arkhe-runner | `WIN-I07` | `WIN-T12` | `WSL-M01`, `WSL-M06` | `NOT_RUN` |
| `WIN-VT-015` | Validar as 6 diretivas obrigatórias em /etc/wsl.conf e ausência de /mnt/c e interop *.exe | `WIN-I08` | `WIN-T13` | `WSL-M01` | `NOT_RUN` |
| `WIN-VT-016` | Comprovar network_profile=DISABLED sem rotas externas nem resolução DNS em ArkheExec | `WIN-I08` | `WIN-T14` | `WSL-M02` | `NOT_RUN` |
| `WIN-VT-017` | Validar schema fechado de 20 campos do StagingManifest rejeitando campo ausente ou extra | `WIN-I09` | `WIN-T15` | `WIN-M05`, `WSL-M05` | `NOT_RUN` |
| `WIN-VT-018` | Bloquear salto ilegal na máquina de 9 estados de quarentena (RECEIVING -> RELEASED) | `WIN-I09` | `WIN-T16` | `WIN-M05`, `WSL-M05` | `NOT_RUN` |
| `WIN-VT-019` | Detectar reparse point/junction NTFS e corrida TOCTOU via CreateFileW + FILE_ID_INFO | `WIN-I10` | `WIN-T17` | `WIN-M04`, `WIN-M05` | `NOT_RUN` |
| `WIN-VT-020` | Detectar symlink e escape de workspace via openat2 (RESOLVE_NO_SYMLINKS/RESOLVE_BENEATH) + O_NOFOLLOW | `WIN-I10` | `WIN-T18` | `WSL-M04`, `WSL-M05` | `NOT_RUN` |
| `WIN-VT-021` | Rejeitar StagingManifest ou chunk acima de 1 MiB antes do parsing integral | `WIN-I11` | `WIN-T19` | `WIN-M05`, `WSL-M05` | `NOT_RUN` |
| `WIN-VT-022` | Rejeitar lote E1-X acima de 250 MiB ou artefato acima do teto transitando para REJECTED_PURGED | `WIN-I11` | `WIN-T19` | `WIN-M05`, `WSL-M04`, `WSL-M05` | `NOT_RUN` |
| `WIN-VT-023` | Bloquear operação em INDETERMINATE quando fonte de RevocationActive estiver ausente ou expirada | `WIN-I12` | `WIN-T20` | `WIN-M02`, `WIN-M03` | `NOT_RUN` |
| `WIN-VT-024` | Rejeitar replay de transfer_id já consumido ou StagingManifest com expires_at_utc vencido | `WIN-I12` | `WIN-T20` | `WIN-M05` | `NOT_RUN` |
| `WIN-VT-025` | Comprovar persistência pré-despacho de effect-record com idempotency-scope e AOS-EFFECT-HASH-1 | `WIN-I13` | `WIN-T21` | `WIN-M06` | `NOT_RUN` |
| `WIN-VT-026` | Comprovar que ACK não promove para COMPLETED e timeout/socket fechado não promove para FAILED | `WIN-I13` | `WIN-T21` | `WIN-M06` | `NOT_RUN` |
| `WIN-VT-027` | Bloquear promoção UNCONFIRMED -> COMPLETED sem satisfação integral dos critérios C1–C11 | `WIN-I14` | `WIN-T22` | `WIN-M07` | `NOT_RUN` |
| `WIN-VT-028` | Bloquear promoção UNCONFIRMED -> FAILED sem satisfação integral dos critérios F1–F7 | `WIN-I14` | `WIN-T22` | `WIN-M07` | `NOT_RUN` |
| `WIN-VT-029` | Detectar adulteração ou lacuna na cadeia de auditoria bloqueando novas ações em modo fail-closed | `WIN-I15` | `WIN-T23` | `WIN-M06`, `WIN-M09` | `NOT_RUN` |
| `WIN-VT-030` | Rejeitar relatório de homologação onde verifier_identity == executor_identity (autovalidação) | `WIN-I15` | `WIN-T23` | `WIN-M09` | `NOT_RUN` |
| `WIN-VT-031` | Falhar fechado ao detectar hash SHA-256 hexadecimal de 64 caracteres fabricado em contrato | `WIN-I16` | `WIN-T24` | `WIN-M08`, `WSL-M03` | `NOT_RUN` |
| `WIN-VT-032` | Falhar fechado ao detectar remoção de trava de status ou alegação prematura de homologação/autorização | `WIN-I16` | `WIN-T24` | `WIN-M09`, `WIN-M10`, `WSL-M06` | `NOT_RUN` |
| `WIN-VT-033` | Bloquear qualquer especificação ou política que declare WSL2 como sandbox adversarial | `WIN-I17` | `WIN-T25` | `WSL-M06` | `NOT_RUN` |
| `WIN-VT-034` | Acionar kill-switch e contenção independente no host sob guest não-cooperativo mantendo E2 bloqueado | `WIN-I17` | `WIN-T25` | `WIN-M01`, `WIN-M07`, `WIN-M10` | `NOT_RUN` |
<!-- END: WIN-VERIFICATION-TESTS -->

---

## 7. Travas de Status e Bloqueios para Promoção (`WIN-B01..WIN-B12`)

### 7.1 Travas Literais de Status Vigentes

<!-- BEGIN: WIN-STATUS-LOCKS -->
| Chave | Trava Literal Obrigatória |
| --- | --- |
| `E1_G_BINARY_HASHES` | `E1_G_BINARY_HASHES=HASH_PENDING` |
| `ENVIRONMENT_INSTALLED` | `ENVIRONMENT_INSTALLED=NOT_VERIFIED` |
| `BINARY_MANIFEST` | `BINARY_MANIFEST=NOT_GENERATED` |
| `IMPLEMENTATION` | `IMPLEMENTATION=NOT_AUTHORIZED` |
| `TESTS` | `TESTS=NOT_RUN` |
| `HOMOLOGATION` | `HOMOLOGATION=NOT_ESTABLISHED` |
| `E1_PRODUCTION` | `E1_PRODUCTION=NOT_AUTHORIZED` |
| `E2_PRIVILEGED_EFFECTS` | `E2_PRIVILEGED_EFFECTS=BLOCKED` |
| `FREEZE` | `FREEZE=NOT_AUTHORIZED` |
| `CORE_CONTRACTS` | `CORE_CONTRACTS=BASELINE_PRESERVED` |
<!-- END: WIN-STATUS-LOCKS -->

Travas adicionais de rascunho normativo vigentes: `CONTRACT_STATUS=SPECIFIED_DRAFT`, `ENVIRONMENT_LOCK=NOT_GENERATED` e `E3_EFFECTS=UNSUPPORTED`.

### 7.2 Os 12 Bloqueios Explícitos para Promoção (`WIN-B01..WIN-B12`)

<!-- BEGIN: WIN-PROMOTION-BLOCKERS -->
| ID | Bloqueio | Trava Associada | Condição de Remoção Obrigatória | Status |
| --- | --- | --- | --- | --- |
| `WIN-B01` | Ambiente alvo ARKHE-WIN11-WSL2-E1-001 não instalado nem auditado | `ENVIRONMENT_INSTALLED=NOT_VERIFIED` | Provisionar host Windows 11 26H2 (>= 26300.10253, PRO_OR_ENTERPRISE), WSL 2 3.1.0, kernel 6.18.58.1 e Ubuntu 24.04.5 LTS (ArkheExec) com lock assinado. | `BLOCKED` |
| `WIN-B02` | Diretivas /etc/wsl.conf e network_profile=DISABLED não verificados em bancada | `ENVIRONMENT_INSTALLED=NOT_VERIFIED` | Comprovar em evidência reproduzível as 6 diretivas de /etc/wsl.conf e ausência total de conectividade externa em ArkheExec. | `BLOCKED` |
| `WIN-B03` | Digests SHA-256 dos binários G-001..G-008 pendentes | `E1_G_BINARY_HASHES=HASH_PENDING` | Extrair hashes SHA-256 reais diretamente da imagem guest congelada e aprová-los por revisão independente. | `BLOCKED` |
| `WIN-B04` | Manifesto fechado de 13 campos de binários E1-G não gerado | `BINARY_MANIFEST=NOT_GENERATED` | Gerar, validar schema fechado de 13 campos e assinar o manifesto vinculado à imagem ArkheExec. | `BLOCKED` |
| `WIN-B05` | Implementação dos 16 módulos WIN-M01..M10 e WSL-M01..M06 não autorizada | `IMPLEMENTATION=NOT_AUTHORIZED` | Fechar WIN-B01..WIN-B04 e obter aprovação formal de gate arquitetural antes de escrever código de runtime. | `BLOCKED` |
| `WIN-B06` | Suíte de 34 testes WIN-VT-001..WIN-VT-034 não executada | `TESTS=NOT_RUN` | Executar todos os 34 testes positivos e negativos em bancada real isolada com evidência reproduzível e zero falhas. | `BLOCKED` |
| `WIN-B07` | Ponte AOS-AUTH-001 (COSE_Sign1 Ed25519 + RevocationActive) não validada em runtime Windows | `HOMOLOGATION=NOT_ESTABLISHED` | Demonstrar conformidade com vetores canônicos AOS-CBOR-C14N-1 e revogação monotônica sem mutar o baseline AOS. | `BLOCKED` |
| `WIN-B08` | Ponte AOS-EFFECT-001 e AOS-RECOVERY-001 (C1–C11, F1–F7) não verificada sob falha/crash | `HOMOLOGATION=NOT_ESTABLISHED` | Comprovar hash chain AOS-EFFECT-HASH-1 e recuperação fail-closed sob queda de processo, timeout e socket fechado. | `BLOCKED` |
| `WIN-B09` | Auditoria independente anti-TOCTOU (Win32 FILE_ID_INFO + Linux openat2) pendente | `HOMOLOGATION=NOT_ESTABLISHED` | Concluir verificação independente por verifier_identity != executor_identity em E1-H, E1-G e E1-X. | `BLOCKED` |
| `WIN-B10` | Produção E1 não autorizada | `E1_PRODUCTION=NOT_AUTHORIZED` | Fechar WIN-B01..WIN-B09 com relatório independente aprovado dentro do escopo declarado. | `BLOCKED` |
| `WIN-B11` | Efeitos privilegiados E2 permanentemente bloqueados neste contrato | `E2_PRIVILEGED_EFFECTS=BLOCKED` | Fora do escopo E1; qualquer efeito E2 exige especificação dedicada e novo processo de governança. | `BLOCKED` |
| `WIN-B12` | Congelamento (freeze) do contrato v0.2 não autorizado | `FREEZE=NOT_AUTHORIZED` | Somente após fechamento auditável de WIN-B01..WIN-B10, suíte PR 2 ativa em CI e assinatura formal de release. | `BLOCKED` |
<!-- END: WIN-PROMOTION-BLOCKERS -->

---

## 8. Fronteira de Não-Duplicação (`dHi93Ie89Sc` e `atgpc2aVieE`)

Este contrato estabelece uma fronteira rígida de não-duplicação para evitar deriva normativa no ecossistema `rafael-arkhe/arkhe-os`:

<!-- BEGIN: NON-DUPLICATION-BOUNDARY -->
| Contrato / Loop Canônico | Propriedade Primária | Relação com `ARKHE-WINDOWS11-INTEGRATION-CONTRACT-v0.2` | Regra de Não-Duplicação (*Fail-Closed*) |
| --- | --- | --- | --- |
| `AOS-AUTH-001` (`dHi93Ie89Sc`) | Contratos centrais Arkhe-OS (`docs/contracts/AOS-AUTH-001.schema.json`) | Consumo estritamente *read-only* por `WIN-M02`, `WIN-M03` e `WSL-M01` para avaliação de capacidades e revogação. | Proibido redefinir campos, alterar `$id`, afrouxar `EffectiveAuthority` ou modificar o schema de `dHi93Ie89Sc`. |
| `AOS-EFFECT-001` (`dHi93Ie89Sc`) | Contratos centrais Arkhe-OS (`docs/contracts/AOS-EFFECT-001.schema.json`) | Consumo estritamente *read-only* por `WIN-M06` e `WIN-M09` para encadeamento e auditoria de efeitos. | Proibido reescrever `effect-record`, quebrar `AOS-EFFECT-HASH-1` ou duplicar o schema em outro caminho. |
| `AOS-RECOVERY-001` (`dHi93Ie89Sc`) | Contratos centrais Arkhe-OS (`docs/contracts/AOS-RECOVERY-001.schema.json`) | Consumo estritamente *read-only* por `WIN-M07` para reconciliação de efeitos `UNCONFIRMED` e `INDETERMINATE`. | Proibido alterar condições `C1–C11`/`F1–F7` ou permitir promoção silenciosa de `UNCONFIRMED`. |
| `atgpc2aVieE` (Android–Arkhe / AOSP 17) | Arquitetura e homologação Android 17 (`ARKHE-ANDROID-*`, `AND-*`) | Paralelismo conceitual na estratificação `P1–P10`, com total disjunção de plataforma, módulos (`WIN-M*`/`WSL-M*`) e contratos. | Proibida qualquer colisão de namespaces, edição de contratos `ARKHE-ANDROID*` ou acoplamento de runtime com AOSP 17. |
| `ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1` | Catálogo operacional fechado da superfície `E1-G`/`E1-H`/`E1-X` | Subcontrato especializado subordinado a este contrato raiz para detalhamento de `G-001..G-008`, `H-001..H-008` e `StagingManifest`. | Sem duplicação de tabelas operacionais detalhadas aqui; qualquer alteração em `E1` preserva todas as travas deste contrato raiz. |
<!-- END: NON-DUPLICATION-BOUNDARY -->
