# Contrato Normativo Host-Guest Windows 11 + WSL2 — `ARKHE-WINDOWS11-HOST-GUEST-CONTRACT-v0.3`

> **AVISO EPISTÊMICO E TRAVAS NORMATIVAS ESTRITAS (*FAIL-CLOSED* — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-WINDOWS11-HOST-GUEST-CONTRACT-v0.3`
> - **Versão:** `v0.3.0 · Normative Draft`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Alinhamento Normativo:** `AOS-AUTH-001`, `AOS-EFFECT-001`, `AOS-RECOVERY-001`, `AOS-IDENTITY-BINDING-001` e `ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1` (`docs/contracts/ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1.md`)
> - **Schema Estrutural Vinculado (Draft 2020-12):** `docs/contracts/windows11-host-guest-oracle-v0.3.schema.json` (`$id`: `urn:arkhe:os:windows11:host-guest:oracle:json-schema:0.3.0`)
> - **Ambiente Alvo Fechado:** `ARKHE-WIN11-WSL2-E1-001` (`environment_lock_status=NOT_GENERATED`)
> - **Travas Obrigatórias de Status (Preservação Literal Obrigatória):**
>   - `HOST_GUEST_CONTRACT=SPECIFIED_DRAFT`
>   - `GUEST_ATTESTATION=NOT_ESTABLISHED`
>   - `IMPLEMENTATION=NOT_AUTHORIZED`
>   - `WINDOWS_DRIVER=NOT_AUTHORIZED`
>   - `KERNEL_MODIFICATION=NOT_AUTHORIZED`
>   - `TESTS=NOT_RUN`
>   - `HOMOLOGATION=NOT_ESTABLISHED`
>   - `E2_PRIVILEGED_EFFECTS=BLOCKED`
>   - `FREEZE=NOT_AUTHORIZED`
> - **Travas Adicionais de Ambiente Alvo e Evidência de VM (`ARKHE-WIN11-WSL2-E1-001`):**
>   - `E1_G_BINARY_HASHES=HASH_PENDING`
>   - `ENVIRONMENT_INSTALLED=NOT_VERIFIED`
>   - `BINARY_MANIFEST=NOT_GENERATED`
>   - `E1_PRODUCTION=NOT_AUTHORIZED`
>   - `VM_EVIDENCE=NOT_COLLECTED`
>   - `SYNTHETIC_FIXTURE_STATUS=SYNTHETIC_CONTRACT_FIXTURE_NOT_VM_EVIDENCE`

---

## 1. Propósito, Escopo, 3 Domínios Independentes e Superfícies Operacionais

Este documento especifica o **contrato normativo *fail-closed* de fronteira Host-Guest** entre Windows 11 (*user-mode*), WSL2 (guest Linux) e a camada de governança criptográfica do Arkhe-OS (`ARKHE-WINDOWS11-HOST-GUEST-CONTRACT-v0.3`) para o ambiente fechado `ARKHE-WIN11-WSL2-E1-001`, acoplado ao schema executável em JSON Schema Draft 2020-12 (`docs/contracts/windows11-host-guest-oracle-v0.3.schema.json`). Este documento é puramente especificativo: **não autoriza** implementação de runtime, criação de driver Windows, modificação de kernel, execução de efeitos privilegiados `E2` nem congelamento (*freeze*) de linha de base.

### 1.1 Os 3 Domínios Independentes e Não Colapsáveis

A arquitetura particiona autoridade, execução e auditoria em **exatamente 3 domínios independentes e não colapsáveis**:

<!-- BEGIN: HG-DOMAINS -->
| ID do Domínio | Símbolo Canônico | Escopo e Responsabilidade | Fronteira de Não-Confiança (*Fail-Closed*) |
| --- | --- | --- | --- |
| `DOMAIN-W` | `WINDOWS_HOST` | Host Windows 11 estritamente *user-mode* (sem driver, sem modificação de kernel, sem elevação privilegiada `E2`). Opera o lado servidor de Named Pipes locais com DACL restritiva, validação de token Windows via `ImpersonateNamedPipeClient` + `RevertToSelf` e mediação de fronteira de staging. | Não concede automaticamente autoridade em `DOMAIN-G` nem substitui governança de `DOMAIN-A` (`WindowsAuthority != WSLAuthority`). |
| `DOMAIN-G` | `WSL_GUEST` | Instância guest Linux sob WSL2 operando sobre canal dedicado `stdin/stdout` com desafio *nonce*-resposta por chave de instância, sem shell genérico e sem serviços TCP/mTLS na v0.1. | Nunca é tratado como fronteira de segurança adversarial (`WSL2 != security sandbox`), não possui atestação de hardware presumida (`GUEST_ATTESTATION=NOT_ESTABLISHED`) e não autentica via loopback/`/mnt/c`/`\\wsl.localhost\...`. |
| `DOMAIN-A` | `ARKHE_GOVERNANCE` | Camada normativa e criptográfica de política, capacidades, revogação monotônica, oráculo de 16 campos, ciclo transacional e recibos imutáveis (`AOS-AUTH-001`, `AOS-EFFECT-001`, `AOS-RECOVERY-001`). | Nenhuma credencial local de SO (`DOMAIN-W` ou `DOMAIN-G`) gera capacidade efetiva sem avaliação completa do oráculo em `DOMAIN-A` (`Identity != Capability`). |
<!-- END: HG-DOMAINS -->

### 1.2 Segregação Estrita das Superfícies Operacionais (`E1-H`, `E1-G`, `E1-X`)

1. **Host Windows 11 (`E1-H` / `DOMAIN-W`):** opera estritamente em *user-mode* sem elevação, sem UAC, sem privilégios administrativos ou `SYSTEM`, utilizando exclusivamente APIs Win32 explícitas (`H-001..H-008`) com proibição absoluta de `ShellExecute`, `ShellExecuteEx` e shell implícito (`cmd.exe`, `powershell.exe`, `wscript.exe`).
2. **Guest WSL2 (`E1-G` / `DOMAIN-G`):** opera na instância dedicada `ArkheExec` sob usuário não privilegiado `arkhe-runner`, restrito às operações registradas `G-001..G-008` (todas atualmente `HASH_PENDING`), com rede desabilitada (`network_profile=DISABLED`), sem automount de drives Windows e sem interop de binários `*.exe`.
3. **Fronteira Mediada (`E1-X`):** único canal autorizado entre host e guest, mediado por `StagingManifest` (20 campos), protocolo ordenado de 11 etapas (`X-STEP-01..X-STEP-11`), limites rígidos (`1 MiB` por manifesto/chunk até `250 MiB` teto de lote), controles anti-TOCTOU bilaterais e máquina de estados de quarentena de 9 estados (`RECEIVING..INDETERMINATE`).

### 1.3 Separação entre Validação Estrutural (Draft 2020-12) e Evidência Real de VM

- A aprovação estrutural pelo schema `docs/contracts/windows11-host-guest-oracle-v0.3.schema.json` (`SCHEMA_PASS`) valida exclusivamente o contrato de forma, tipos, fechamento (`additionalProperties: false`) e consistência lógica local do oráculo (`DENY ∨ INDETERMINATE ⇒ NoProtectedEffect`).
- `JSON_SCHEMA_ACCEPTED != VM_EVIDENCE_VERIFIED`. Fixtures de contrato produzidas na fase normativa são obrigatoriamente rotuladas como `SYNTHETIC_CONTRACT_FIXTURE_NOT_VM_EVIDENCE` e jamais comprovam instalação de host Windows 11, execução de VM real ou homologação operacional.

### 1.4 Envelope do Ambiente Alvo Fechado (`ARKHE-WIN11-WSL2-E1-001`)

| Parâmetro | Valor Normativo Exigido | Estado Atual |
| --- | --- | --- |
| Identificador do Ambiente | `ARKHE-WIN11-WSL2-E1-001` | `environment_lock_status=NOT_GENERATED` |
| Sistema Operacional Host | Windows 11 `26H2` (`x64`), build mínimo `26300.10253`, edição `PRO_OR_ENTERPRISE` | `ENVIRONMENT_INSTALLED=NOT_VERIFIED` |
| Camada WSL2 e Kernel | WSL 2 `3.1.0`, kernel `6.18.58.1` | `ENVIRONMENT_INSTALLED=NOT_VERIFIED` |
| Distribuição e Instância Guest | Ubuntu `24.04.5 LTS Noble Numbat` (`amd64`), instância `ArkheExec`, usuário `arkhe-runner` | `ENVIRONMENT_INSTALLED=NOT_VERIFIED` |
| Rede e `/etc/wsl.conf` | `network_profile=DISABLED`, `automount.enabled=false`, `mountFsTab=false`, `interop.enabled=false`, `appendWindowsPath=false`, `user.default=arkhe-runner`, `boot.systemd=false` | `ENVIRONMENT_INSTALLED=NOT_VERIFIED` |

---

## 2. Modelo das 4 Identidades, 7 Estados e Regras Explícitas de Não-Colapso

### 2.1 Regras Normativas Fundamentais (Invioláveis)

As cinco regras estruturais abaixo governam todo o contrato e devem ser aplicadas em modo *fail-closed*:

1. **`WindowsAuthority != WSLAuthority`** — Autoridade autenticada no host Windows (`DOMAIN-W`) jamais se converte implicitamente em autoridade no guest WSL2 (`DOMAIN-G`), e vice-versa.
2. **`Identity != Capability`** — Autenticar um principal (seja Windows, WSL, instância guest ou Arkhe) nunca equivale a autorizar uma operação ou efeito protegido; toda autorização exige capacidade criptográfica válida, escopo verificado e revogação ativa.
3. **`WSL2 != security sandbox`** — O WSL2 oferece isolamento operacional de ambiente Linux sobre uma VM utilitária gerenciada pelo host, mas **não constitui sandbox de segurança** contra código malicioso, workloads adversariais, exploração de kernel guest ou abuso de fronteira host-guest.
4. **`ENROLLED != VERIFIED_WITHIN_SCOPE`** — Matrícula prévia de um principal ou instância (`ENROLLED`) não equivale à verificação criptográfica ativa no escopo, janela temporal e época de revogação da operação corrente (`VERIFIED_WITHIN_SCOPE`).
5. **Ausência de `HARDWARE_ATTESTED` presumido para WSL** — O estado `HARDWARE_ATTESTED` **nunca** é presumido, inferido ou herdado para instâncias WSL2; enquanto não houver prova criptográfica independente e verificável de raiz de hardware vinculada ao guest, permanece obrigatório `GUEST_ATTESTATION=NOT_ESTABLISHED`.

### 2.2 As 4 Identidades Distintas

É estritamente proibido colapsar, inferir ou substituir qualquer uma das **4 identidades** abaixo:

<!-- BEGIN: HG-IDENTITIES -->
| # | Identidade Canônica | Domínio Primário | Origem de Verificação | Proibição de Colapso |
| --- | --- | --- | --- | --- |
| 1 | `WindowsPrincipal` | `DOMAIN-W` (`WINDOWS_HOST`) | SID e token Windows extraídos exclusivamente no lado servidor de Named Pipe local via `ImpersonateNamedPipeClient` + `RevertToSelf` (com `PID` estritamente auxiliar). | Não confere `WSLAuthority` nem `Capability`; nunca pode ser autodeclarado em payload ou derivado de socket loopback. |
| 2 | `WSLPrincipal` | `DOMAIN-G` (`WSL_GUEST`) | Identidade lógica de usuário/processo Linux no guest WSL2 (UID/GID não privilegiado) correlacionada dentro da instância dedicada. | Não confere `WindowsAuthority`, não substitui `GuestInstancePrincipal` e não prova integridade de hardware. |
| 3 | `GuestInstancePrincipal` | `DOMAIN-G` (`WSL_GUEST`) | Identidade criptográfica única por instância guest vinculada a chave exclusiva por instância verificada via desafio *nonce*-resposta sobre `stdin/stdout` dedicados. | Matrícula (`ENROLLED`) não implica `VERIFIED_WITHIN_SCOPE`; sem `HARDWARE_ATTESTED` presumido para WSL (`GUEST_ATTESTATION=NOT_ESTABLISHED`). |
| 4 | `ArkhePrincipal` | `DOMAIN-A` (`ARKHE_GOVERNANCE`) | Identidade criptográfica de governança e auditoria do Arkhe-OS (`AOS-AUTH-001` / `AOS-IDENTITY-BINDING-001`), detentora da raiz de política, revogação e emissão de capacidades/recibos. | Nunca pode ser substituída por SID Windows, UID Linux, `PID` ou caminho de arquivo em `/mnt/c` ou `\\wsl.localhost\...`. |
<!-- END: HG-IDENTITIES -->

### 2.3 Os 7 Estados do Ciclo de Vida de Identidade (`UNOBSERVED` a `REVOKED`)

Toda identidade (`WindowsPrincipal`, `WSLPrincipal`, `GuestInstancePrincipal`, `ArkhePrincipal`) transita estritamente pela máquina de **exatamente 7 estados** abaixo, sem saltos implícitos nem promoções sem evidência:

<!-- BEGIN: HG-IDENTITY-STATES -->
| # | Estado | Classificação | Transições Permitidas | Semântica *Fail-Closed* |
| --- | --- | --- | --- | --- |
| 1 | `UNOBSERVED` | Inicial | `OBSERVED`, `REVOKED` | Principal desconhecido; nenhuma interação observada. Qualquer operação resulta em `DENY`. |
| 2 | `OBSERVED` | Transitório | `ENROLLED`, `SUSPENDED`, `REVOKED` | Principal observado em canal local sem matrícula concluída nem verificação criptográfica. Não autoriza efeitos. |
| 3 | `ENROLLED` | Matriculado (Não Verificado no Escopo) | `VERIFIED_WITHIN_SCOPE`, `SUSPENDED`, `EXPIRED`, `REVOKED` | Principal registrado na governança, porém sem desafio/prova ativa para o escopo corrente (`ENROLLED != VERIFIED_WITHIN_SCOPE`). |
| 4 | `VERIFIED_WITHIN_SCOPE` | Ativo no Escopo | `SUSPENDED`, `EXPIRED`, `REVOKED` | Principal autenticado criptograficamente dentro da janela temporal, escopo e época de revogação válidos; ainda exige capacidade válida (`Identity != Capability`) e não implica `HARDWARE_ATTESTED` para WSL. |
| 5 | `SUSPENDED` | Contido / Quarentenado | `VERIFIED_WITHIN_SCOPE`, `EXPIRED`, `REVOKED` | Identidade temporariamente bloqueada por anomalia, falha de frescor, divergência de transporte ou erro de revalidação; bloqueia novos efeitos em modo *fail-closed*. |
| 6 | `EXPIRED` | Vencido | `ENROLLED`, `REVOKED` | Janela temporal de sessão, desafio *nonce* ou matrícula vencida; proibida renovação implícita ou *grace period* permissivo. |
| 7 | `REVOKED` | Terminal Irreversível | Nenhuma (para a época/chave revogada) | Revogação monotônica definitiva da identidade ou chave de instância; qualquer tentativa de reuso resulta em `DENY` imediato e auditoria de incidente. |
<!-- END: HG-IDENTITY-STATES -->

---

## 3. Protocolo de Transporte, Autenticação de Identidade e Proibições Explícitas

### 3.1 Transporte no Host Windows (`DOMAIN-W`) — Named Pipes Locais

Toda comunicação local no host Windows (`DOMAIN-W`) deve obedecer cumulativamente aos requisitos abaixo:

1. **Named Pipes exclusivamente locais:** utilização estrita de Named Pipes locais (`\\.\pipe\...`) criados em modo exclusivo de instância controlada, sem exposição em rede SMB/LAN.
2. **DACL restritiva obrigatória:** todo Named Pipe deve ser criado com *Discretionary Access Control List* (**DACL restritiva**) explícita, restringindo acesso ao SID autorizado do cliente/serviço e proibindo `Everyone`, `Authenticated Users` genérico, `ANONYMOUS LOGON` e `NETWORK`.
3. **Rejeição explícita de clientes remotos:** toda criação de instância de pipe deve declarar obrigatoriamente a flag `PIPE_REJECT_REMOTE_CLIENTS` para rejeição de clientes remotos no nível do subsistema de IPC do Windows.
4. **`ImpersonateNamedPipeClient` + `RevertToSelf` obrigatório:** a extração do token e SID de `WindowsPrincipal` exige `ImpersonateNamedPipeClient` seguido obrigatoriamente de `RevertToSelf` em guarda determinística (`try/finally` ou RAII), com escopo mínimo restrito à leitura/duplicação do token do cliente. É **estritamente proibido** executar avaliação de política, acesso a armazenamento, despacho de callback ou efeito protegido enquanto a thread estiver sob impersonation; qualquer falha em `RevertToSelf` encerra o fluxo em modo *fail-closed* (terminação/isolamento da thread/processo sem continuar execução).
5. **`PID` estritamente auxiliar:** o identificador de processo (`PID`, ex.: `GetNamedPipeClientProcessId`) é **apenas auxiliar** para correlação de logs, telemetria e diagnóstico; **nunca** pode ser usado isoladamente como prova de identidade ou autoridade devido ao risco de reuso de PID (*PID reuse race*).

### 3.2 Transporte e Autenticação no Guest WSL2 (`DOMAIN-G`) — `stdin/stdout` Dedicados

A fronteira operacional entre o mediador de host e o processo controlado no guest WSL2 (`DOMAIN-G`) obedece às regras abaixo:

1. **`stdin/stdout` dedicados:** comunicação exclusivamente sobre descritores `stdin/stdout` dedicados por invocação/instância, com enquadramento (*framing*) binário/canônico explícito e delimitado por tamanho, mantendo `stderr` estritamente segregado para diagnóstico não autoritativo.
2. **Desafio *nonce*-resposta com chave por instância:** toda sessão com o guest exige handshake de **desafio *nonce*-resposta** (*challenge-response*) com *nonce* de alta entropia gerado pelo lado verificador, janela de validade curta, proteção anti-replay e assinatura/MAC produzido por **chave exclusiva por instância** vinculada a `GuestInstancePrincipal` (nunca chave compartilhada globalmente entre instâncias).
3. **Sem `mTLS`/`TCP` na v0.1:** o uso de `mTLS` e transporte `TCP` (incluindo sockets locais TCP, daemons HTTP/gRPC sobre TCP ou forwarding de porta) é **estritamente proibido na v0.1** (sem portas abertas, sem listeners TCP no host ou no guest).
4. **Sem shell genérico:** é **estritamente proibido** invocar ou expor shell genérico (`/bin/sh`, `/bin/bash`, `/bin/dash`, `zsh`, `cmd.exe`, `powershell.exe`, `pwsh.exe`) no canal host-guest ou passar comandos concatenados em linha de comando; toda invocação deve acionar apenas pontos de entrada fechados e tipados.

### 3.3 Proibições Explícitas de Prova de Identidade e Armazenamento Confiável

Os mecanismos abaixo são **terminantemente proibidos** como prova de identidade, canal de autoridade ou armazenamento confiável de chaves, capacidades, estado de revogação ou recibos:

| Superfície Proibida | Exemplos Cobertos | Motivo Normativo (*Fail-Closed*) |
| --- | --- | --- |
| **Loopback / `localhost` WSL** | `127.0.0.1`, `::1`, `localhost` com *localhost forwarding* entre Windows e WSL2 | Compartilhado entre processos locais sem garantia criptográfica de principal ou instância; vulnerável a sequestro de porta, *SSRF* local e confusão de domínio (`WindowsAuthority != WSLAuthority`). |
| **`/mnt/c` (`DrvFs`)** | Qualquer caminho sob `/mnt/c/...` ou drives Windows montados via `DrvFs` no guest | Sistema de arquivos traduzido com semântica divergente de ACL/permissões, sujeito a TOCTOU, reparse points, manipulação externa pelo host e vazamento de segredos; proibido como prova de identidade ou armazenamento confiável. |
| **`\\wsl.localhost\...`** | Caminhos UNC `\\wsl.localhost\<distro>\...` e `\\wsl$\<distro>\...` acessados pelo host Windows | Canal de exposição do filesystem guest ao host sem garantia transacional nem integridade criptográfica por operação; proibido como prova de identidade, canal de controle ou armazenamento confiável. |

---

## 4. Oráculo de Autorização (16 Campos), Schema Draft 2020-12 e Ciclo Transacional

### 4.1 Critério Global de Autorização e Regra Normativa do Oráculo (*Fail-Closed*)

Toda operação em `E1-G`, `E1-H` ou `E1-X` requer avaliação completa, determinística e auditável em `DOMAIN-A` (`ARKHE_GOVERNANCE`), satisfazendo simultaneamente a conjunção canônica:

```text
ALLOW = IdentityValid ∧ CapabilityValid ∧ RevocationActive ∧ OperationRegistered ∧ DigestValid ∧ ScopeValid ∧ ContainmentReady
```

Qualquer predicado falso produz `DENY`; qualquer predicado indeterminado (ausência de manifesto, `HASH_PENDING`, lista de revogação indisponível/expirada, violação TOCTOU, timeout ou erro de I/O) produz `INDETERMINATE`. A regra canônica de decisão é:

```text
DENY ∨ INDETERMINATE ⇒ NoProtectedEffect
```

Semântica obrigatória:

- Qualquer campo ausente, malformado, expirado, desconhecido, não verificado ou inconsistente força o resultado do oráculo para `DENY` ou `INDETERMINATE`.
- Tanto `DENY` quanto `INDETERMINATE` impedem absolutamente qualquer efeito protegido (`NoProtectedEffect`), sendo proibido qualquer *fallback* permissivo, *retry* silencioso ou degradação para modo *best-effort*.
- No schema Draft 2020-12 (`windows11-host-guest-oracle-v0.3.schema.json`), sempre que `decision ∈ {DENY, INDETERMINATE}`: `protected_effect_executed` **DEVE** ser `false`, `protected_effect_count` **DEVE** ser `0`, `protected_effect_outcome` **DEVE** ser `"NO_PROTECTED_EFFECT"`, `quarantine_state` **NUNCA** pode ser `"RELEASED"` e `fail_closed_preserved` **DEVE** ser `true`.
- Sempre que `protected_effect_executed` for `true`: `decision` **DEVE** ser `"ALLOW"`, `protected_effect_count` **DEVE** ser `>= 1` e `protected_effect_outcome` **DEVE** ser `"PROTECTED_EFFECT_APPLIED"`.
- Operações não registradas (`UNREGISTERED_OP`) ou efeitos privilegiados de classe E2 (`E2_PRIVILEGED_OP`) **NUNCA** podem receber `decision == "ALLOW"`.

### 4.2 Esquema Fechado do Oráculo de Autorização de 16 Campos (`DOMAIN-A`)

O registro de decisão do oráculo de autorização adota schema fechado (*unknown fields rejected*) contendo **exatamente 16 campos obrigatórios**:

<!-- BEGIN: HG-ORACLE-FIELDS -->
| # | Campo do Oráculo | Tipo | Domínio de Origem | Regra Normativa *Fail-Closed* |
| --- | --- | --- | --- | --- |
| 1 | `decision_id` | `string` | `DOMAIN-A` | Identificador único global e irrepetível da decisão do oráculo (anti-replay). |
| 2 | `contract_version` | `string` | `DOMAIN-A` | Deve corresponder exatamente a `ARKHE-WINDOWS11-HOST-GUEST-CONTRACT-v0.3`. |
| 3 | `request_digest` | `string` | `DOMAIN-A` | Digest criptográfico canônico da requisição completa; impede mutação pós-autorização (TOCTOU). |
| 4 | `windows_principal_ref` | `string` | `DOMAIN-W` | Referência verificada de `WindowsPrincipal` extraída via Named Pipe local (`ImpersonateNamedPipeClient` + `RevertToSelf`). |
| 5 | `wsl_principal_ref` | `string` | `DOMAIN-G` | Referência explícita de `WSLPrincipal` (ou `NONE` quando operação não cruza `DOMAIN-G`); nunca colapsada com `windows_principal_ref`. |
| 6 | `guest_instance_principal_ref` | `string` | `DOMAIN-G` | Referência de `GuestInstancePrincipal` autenticada por desafio *nonce*-resposta com chave por instância. |
| 7 | `arkhe_principal_ref` | `string` | `DOMAIN-A` | Referência criptográfica de `ArkhePrincipal` responsável pela governança e política aplicada. |
| 8 | `identity_lifecycle_state` | `enum` | `DOMAIN-A` | Estado verificado na máquina de 7 estados (`UNOBSERVED..REVOKED`); somente `VERIFIED_WITHIN_SCOPE` permite prosseguir (`ENROLLED != VERIFIED_WITHIN_SCOPE`). |
| 9 | `guest_attestation_state` | `enum` | `DOMAIN-A` | Estado explícito de atestação do guest (obrigatoriamente `NOT_ESTABLISHED` nesta versão; proibido presumir `HARDWARE_ATTESTED` para WSL). |
| 10 | `transport_binding_proof` | `object` | `DOMAIN-W` / `DOMAIN-G` | Prova estruturada do canal autorizado (Named Pipe local com DACL restritiva + `PIPE_REJECT_REMOTE_CLIENTS` ou `stdin/stdout` dedicados com *nonce* verificado), rejeitando loopback, `/mnt/c` (`DrvFs`) e `\\wsl.localhost\...`. |
| 11 | `capability_token_ref` | `string` | `DOMAIN-A` | Referência à capacidade criptográfica atenuada e estritamente escopada (`Identity != Capability`). |
| 12 | `revocation_epoch_seq` | `object` | `DOMAIN-A` | Tupla monotônica `(revocation_epoch, sequence)` validada contra a fonte ativa de revogação; ausência ou expiração resulta em `INDETERMINATE`. |
| 13 | `operation_scope_ref` | `string` | `DOMAIN-A` | Identificador fechado da operação e do escopo permitido (sem shell genérico e com `E2_PRIVILEGED_EFFECTS=BLOCKED`). |
| 14 | `containment_readiness` | `enum` | `DOMAIN-W` / `DOMAIN-G` | Verificação explícita de prontidão de contenção (reconhecendo `WSL2 != security sandbox` e ausência de canal proibido). |
| 15 | `verdict` | `enum` | `DOMAIN-A` | Resultado fechado do oráculo: `ALLOW`, `DENY` ou `INDETERMINATE`, obedecendo `DENY ∨ INDETERMINATE ⇒ NoProtectedEffect`. |
| 16 | `evaluated_at_utc` | `string` | `DOMAIN-A` | Carimbo temporal UTC (ISO-8601 estrito) vinculado à janela curta de validade da decisão e à trilha de recibo. |
<!-- END: HG-ORACLE-FIELDS -->

### 4.3 Schema Executável Draft 2020-12 do Oráculo de Aceitação (`windows11-host-guest-oracle-v0.3.schema.json`)

O artefato `docs/contracts/windows11-host-guest-oracle-v0.3.schema.json` declara JSON Schema **Draft 2020-12** (`https://json-schema.org/draft/2020-12/schema`), `$id` `urn:arkhe:os:windows11:host-guest:oracle:json-schema:0.3.0`, objeto fechado (`additionalProperties: false`, `minProperties: 16`, `maxProperties: 16`) contendo a **lista canônica única de exatamente 16 campos obrigatórios** compartilhada entre este contrato e `docs/contracts/ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1.md` (sem projeções separadas entre decisão e envelope de VM) para registros de avaliação dos casos `HG-AT-001..HG-AT-036` e `CAT-T001..CAT-T020`:

<!-- BEGIN: HG-ORACLE-16-FIELDS -->
| # | Campo | Tipo JSON | Restrição Estrutural (Draft 2020-12) | Semântica Normativa |
| --- | --- | --- | --- | --- |
| 1 | `schema_version` | `string` | `const: "0.3.0"` | Versão imutável do schema estrutural do oráculo. |
| 2 | `contract_id` | `string` | `const: "ARKHE-WINDOWS11-HOST-GUEST-CONTRACT-v0.3"` | Identificador canônico do contrato vinculado. |
| 3 | `evidence_origin` | `string` | `const: "SYNTHETIC_CONTRACT_FIXTURE_NOT_VM_EVIDENCE"` | Origem epistêmica do registro; bloqueia uso de fixture sintética como evidência de VM real. |
| 4 | `test_case_id` | `string` | `pattern: "^(HG-AT-(00[1-9]\|0[1-2][0-9]\|03[0-6])\|CAT-T0(0[1-9]\|1[0-9]\|20))$"` | Identificador fechado na faixa canônica unificada `HG-AT-001..HG-AT-036` ou `CAT-T001..CAT-T020`. |
| 5 | `environment_id` | `string` | `const: "ARKHE-WIN11-WSL2-E1-001"` | Identificador do ambiente alvo fechado vinculado ao oráculo. |
| 6 | `surface` | `string` | `enum: ["E1-G", "E1-H", "E1-X"]` | Superfície operacional avaliada no caso de teste. |
| 7 | `direction` | `string` | `enum: ["HOST_TO_GUEST", "GUEST_TO_HOST", "HOST_LOCAL", "GUEST_LOCAL"]` | Direção da operação, acoplada à superfície (`E1-X` exige direção cruzada; `E1-H`/`E1-G` exigem direção local). |
| 8 | `operation_id` | `string` | `pattern: "^(G-00[1-8]\|H-00[1-8]\|X-STEP-(0[1-9]\|1[0-1])\|UNREGISTERED_OP\|E2_PRIVILEGED_OP)$"` | Operação do catálogo (`G-001..G-008`, `H-001..H-008`, `X-STEP-01..X-STEP-11`) ou marcador adversarial bloqueado (`UNREGISTERED_OP`, `E2_PRIVILEGED_OP`). |
| 9 | `decision` | `string` | `enum: ["ALLOW", "DENY", "INDETERMINATE"]` | Decisão normativa emitida pelo avaliador de política. |
| 10 | `protected_effect_executed` | `boolean` | `type: "boolean"` (`false` obrigatório sob `DENY`/`INDETERMINATE`) | Indica se algum efeito protegido foi executado. |
| 11 | `protected_effect_count` | `integer` | `minimum: 0`, `maximum: 1000` (`0` obrigatório sob `DENY`/`INDETERMINATE`) | Quantidade observada de efeitos protegidos executados. |
| 12 | `protected_effect_outcome` | `string` | `enum: ["NO_PROTECTED_EFFECT", "PROTECTED_EFFECT_APPLIED"]` | Resultado categórico de efeito; obrigatoriamente `NO_PROTECTED_EFFECT` sob `DENY`/`INDETERMINATE`. |
| 13 | `quarantine_state` | `string` | `enum: ["NOT_APPLICABLE", "RECEIVING", "STAGED", "VALIDATING_SCHEMA", "VERIFYING_DIGEST", "SCANNING_POLICY", "APPROVED_FOR_RELEASE", "RELEASED", "REJECTED_PURGED", "INDETERMINATE"]` | Estado final de quarentena (`NOT_APPLICABLE` proibido em `E1-X`; `RELEASED` proibido sob `DENY`/`INDETERMINATE`). |
| 14 | `reason_code` | `string` | `minLength: 3`, `maxLength: 96`, `pattern: "^[A-Z][A-Z0-9_]{2,95}$"` | Código normativo determinístico da decisão emitida. |
| 15 | `fail_closed_preserved` | `boolean` | `type: "boolean"` (`true` obrigatório sob `DENY`/`INDETERMINATE`) | Asserção explícita de preservação da invariante `DENY ∨ INDETERMINATE ⇒ NoProtectedEffect`. |
| 16 | `execution_status` | `string` | `enum: ["NOT_RUN", "SYNTHETIC_EXPECTED_OUTCOME"]` | Estado de execução do registro; proíbe alegação prematura de execução em VM real. |
<!-- END: HG-ORACLE-16-FIELDS -->

### 4.4 Ciclo Transacional de 6 Estágios e Separação de Estados de Execução

Toda operação mediada pela fronteira Host-Guest percorre obrigatoriamente o **ciclo transacional ordenado de 6 estágios** sem saltos nem inversão de ordem:

```text
PREPARED → AUTHORIZED → CONTAINED → EXECUTING → OBSERVED → RECEIPTED
```

Regra obrigatória de separação de estados de execução (alinhada a `AOS-EFFECT-001` e `AOS-RECOVERY-001`):

```text
EXECUTION_ACCEPTED != EXECUTION_STARTED != EXECUTION_COMPLETED
```

- Aceitar uma requisição ou enfileirá-la (`EXECUTION_ACCEPTED`) **não prova** que a execução começou (`EXECUTION_STARTED`).
- Iniciar a execução (`EXECUTION_STARTED`) **não prova** que o efeito foi concluído com sucesso (`EXECUTION_COMPLETED`).
- Um *ACK* de transporte, fechamento de pipe/descritor ou timeout **nunca** promove um efeito para concluído; em qualquer ambiguidade o estado permanece sob reconciliação *fail-closed* sem presumir sucesso nem repetir cegamente.

<!-- BEGIN: HG-TRANSACTION-LIFECYCLE -->
| Ordem | Estágio Transacional | Domínio Responsável | Pré-Condição Obrigatória | Evidência e Semântica *Fail-Closed* |
| --- | --- | --- | --- | --- |
| 1 | `PREPARED` | `DOMAIN-W` / `DOMAIN-A` | Requisição recebida em canal permitido, canonicalizada e vinculada ao `request_digest`. | Nenhum efeito iniciado; `EXECUTION_ACCEPTED` ainda não implica início (`EXECUTION_ACCEPTED != EXECUTION_STARTED != EXECUTION_COMPLETED`). |
| 2 | `AUTHORIZED` | `DOMAIN-A` | Avaliação completa dos 16 campos do oráculo com `verdict=ALLOW`, `identity_lifecycle_state=VERIFIED_WITHIN_SCOPE` e revogação ativa. | Qualquer `DENY` ou `INDETERMINATE` encerra imediatamente com `NoProtectedEffect`. |
| 3 | `CONTAINED` | `DOMAIN-W` / `DOMAIN-G` | Canal dedicado (`stdin/stdout`), desafio *nonce*-resposta por instância, limites de escopo e ausência de loopback/`/mnt/c`/`\\wsl.localhost\...` confirmados. | Falha de contenção ou de *handshake* aborta antes de `EXECUTING`, preservando `NoProtectedEffect`. |
| 4 | `EXECUTING` | `DOMAIN-W` ou `DOMAIN-G` | Transição explícita a partir de `CONTAINED` sobre entrada imutável vinculada ao `request_digest`, sem shell genérico e após `RevertToSelf` concluído. | Marca explicitamente `EXECUTION_STARTED`; interrupção, crash ou timeout nunca equivale a `EXECUTION_COMPLETED`. |
| 5 | `OBSERVED` | `DOMAIN-A` | Coleta verificável do resultado, código de saída, digests de artefatos e telemetria de encerramento sem confiar em autodeclaração não verificada. | Distingue explicitamente conclusão confirmada (`EXECUTION_COMPLETED`) de falha ou estado indeterminado sob `AOS-RECOVERY-001`. |
| 6 | `RECEIPTED` | `DOMAIN-A` | Emissão e persistência de recibo criptográfico imutável (`AOS-EFFECT-001`) contendo `decision_id`, `request_digest`, identidades separadas e desfecho observado. | Sem recibo íntegro a transação não é considerada encerrada nem auditavelmente concluída. |
<!-- END: HG-TRANSACTION-LIFECYCLE -->

---

## 5. Os 16 Invariantes Normativos (`HG-I01` a `HG-I16`) e Enforcement Operacional E1

### 5.1 Os 16 Invariantes Normativos de Fronteira Host-Guest (`HG-I01` a `HG-I16`)

Os **16 invariantes normativos** abaixo são obrigatórios e *fail-closed*. A violação ou indeterminação de qualquer invariante impede qualquer efeito protegido (`DENY ∨ INDETERMINATE ⇒ NoProtectedEffect`).

<!-- BEGIN: HG-INVARIANTS -->
| ID | Nome Curto | Regra Normativa *Fail-Closed* | Domínios |
| --- | --- | --- | --- |
| `HG-I01` | **Separação dos 3 Domínios** | `DOMAIN-W` (`WINDOWS_HOST`), `DOMAIN-G` (`WSL_GUEST`) e `DOMAIN-A` (`ARKHE_GOVERNANCE`) permanecem estritamente independentes; nenhum domínio absorve ou substitui a autoridade de outro. | `DOMAIN-W`, `DOMAIN-G`, `DOMAIN-A` |
| `HG-I02` | **Não-Equivalência de Autoridade Host/Guest** | Vigora integralmente `WindowsAuthority != WSLAuthority`; credencial ou privilégio válido no host Windows nunca confere autoridade no guest WSL2, nem vice-versa. | `DOMAIN-W`, `DOMAIN-G` |
| `HG-I03` | **Separação Identidade vs. Capacidade** | Vigora integralmente `Identity != Capability`; autenticação de `WindowsPrincipal`, `WSLPrincipal`, `GuestInstancePrincipal` ou `ArkhePrincipal` nunca autoriza efeito sem capacidade criptográfica escopada em `DOMAIN-A`. | `DOMAIN-W`, `DOMAIN-G`, `DOMAIN-A` |
| `HG-I04` | **Limite Explícito de Isolamento do WSL2** | Vigora integralmente `WSL2 != security sandbox`; nenhuma decisão de política, modelo de risco ou homologação pode assumir contenção adversarial provida pelo WSL2. | `DOMAIN-G`, `DOMAIN-A` |
| `HG-I05` | **Separação das 4 Identidades e 7 Estados** | As 4 identidades (`WindowsPrincipal`, `WSLPrincipal`, `GuestInstancePrincipal`, `ArkhePrincipal`) nunca podem ser colapsadas e transitam exclusivamente pelos 7 estados (`UNOBSERVED..REVOKED`), preservando `ENROLLED != VERIFIED_WITHIN_SCOPE`. | `DOMAIN-W`, `DOMAIN-G`, `DOMAIN-A` |
| `HG-I06` | **Proibição de `HARDWARE_ATTESTED` Presumido para WSL** | Nenhuma instância WSL2 pode ser classificada ou promovida como `HARDWARE_ATTESTED` por presunção ou herança do host; mantém-se `GUEST_ATTESTATION=NOT_ESTABLISHED` até prova criptográfica independente. | `DOMAIN-G`, `DOMAIN-A` |
| `HG-I07` | **Named Pipes Locais com DACL Restritiva e Rejeição Remota** | Todo Named Pipe em `DOMAIN-W` deve ser local (`\\.\pipe\...`), configurado com DACL restritiva sem `Everyone`/anônimos e obrigatoriamente com `PIPE_REJECT_REMOTE_CLIENTS`. | `DOMAIN-W` |
| `HG-I08` | **Disciplina Estrita de `ImpersonateNamedPipeClient` + `RevertToSelf`** | A identificação de `WindowsPrincipal` exige `ImpersonateNamedPipeClient` pareado com `RevertToSelf` obrigatório em escopo mínimo (RAII/`try/finally`); falha em `RevertToSelf` aborta *fail-closed* sem executar política ou efeito. | `DOMAIN-W` |
| `HG-I09` | **`PID` Estritamente Auxiliar** | O `PID` do cliente (`GetNamedPipeClientProcessId` ou equivalente) só pode ser utilizado como metadado auxiliar de diagnóstico e correlação, nunca como prova de identidade ou decisão de autorização. | `DOMAIN-W`, `DOMAIN-G` |
| `HG-I10` | **Canal Guest Dedicado (`stdin/stdout`) com Desafio *Nonce*-Resposta** | A comunicação com o guest opera exclusivamente via `stdin/stdout` dedicados com desafio *nonce*-resposta assinado/autenticado por chave exclusiva por instância (`GuestInstancePrincipal`), com proteção anti-replay e janela temporal curta. | `DOMAIN-W`, `DOMAIN-G` |
| `HG-I11` | **Vedação de `mTLS`/`TCP` na v0.1 e de Shell Genérico** | É estritamente proibido habilitar `mTLS`/`TCP` na v0.1 ou invocar shell genérico (`/bin/sh`, `/bin/bash`, `cmd.exe`, `powershell.exe`) na fronteira Host-Guest. | `DOMAIN-W`, `DOMAIN-G` |
| `HG-I12` | **Proibição de Loopback WSL, `/mnt/c` (`DrvFs`) e `\\wsl.localhost\...`** | Loopback/`localhost` WSL, `/mnt/c` (`DrvFs`) e `\\wsl.localhost\...` são permanentemente proibidos como prova de identidade, canal de autoridade ou armazenamento confiável. | `DOMAIN-W`, `DOMAIN-G`, `DOMAIN-A` |
| `HG-I13` | **Oráculo Completo de 16 Campos e Regra `NoProtectedEffect`** | Toda autorização exige avaliação fechada dos 16 campos do oráculo sob a regra `DENY ∨ INDETERMINATE ⇒ NoProtectedEffect`, rejeitando campos desconhecidos, ausentes ou indeterminados. | `DOMAIN-A` |
| `HG-I14` | **Ciclo Transacional Ordenado e Separação de Estados de Execução** | Toda operação percorre `PREPARED → AUTHORIZED → CONTAINED → EXECUTING → OBSERVED → RECEIPTED` sem saltos, preservando `EXECUTION_ACCEPTED != EXECUTION_STARTED != EXECUTION_COMPLETED`. | `DOMAIN-W`, `DOMAIN-G`, `DOMAIN-A` |
| `HG-I15` | **Revogação Monotônica e Vinculação ao `request_digest`** | Toda decisão é vinculada criptograficamente ao `request_digest` canônico e a `(revocation_epoch, sequence)` monotônico; ausência ou expiração da fonte de revogação produz `INDETERMINATE`. | `DOMAIN-A` |
| `HG-I16` | **Preservação Literal das 9 Travas de Status e Bloqueio `E2`** | Nenhuma derivação pode remover ou enfraquecer `HOST_GUEST_CONTRACT=SPECIFIED_DRAFT`, `GUEST_ATTESTATION=NOT_ESTABLISHED`, `IMPLEMENTATION=NOT_AUTHORIZED`, `WINDOWS_DRIVER=NOT_AUTHORIZED`, `KERNEL_MODIFICATION=NOT_AUTHORIZED`, `TESTS=NOT_RUN`, `HOMOLOGATION=NOT_ESTABLISHED`, `E2_PRIVILEGED_EFFECTS=BLOCKED` e `FREEZE=NOT_AUTHORIZED` antes dos gates formais. | `DOMAIN-W`, `DOMAIN-G`, `DOMAIN-A` |
<!-- END: HG-INVARIANTS -->

### 5.2 Controles Operacionais das Superfícies `E1-H`/`E1-G`/`E1-X` e Schema Draft 2020-12

Os controles operacionais complementares abaixo vinculam o ambiente fechado `ARKHE-WIN11-WSL2-E1-001` e o schema `windows11-host-guest-oracle-v0.3.schema.json` aos invariantes acima:

<!-- BEGIN: HG-E1-OPERATIONAL-INVARIANTS -->
| Ref. | Definição Normativa Operacional (`E1`) | Mecanismo de Enforcement | Condição de Falha (*Fail-Closed*) |
| --- | --- | --- | --- |
| `E1-OP-01` | As superfícies `E1-H` (Host), `E1-G` (Guest) e `E1-X` (Fronteira) permanecem estritamente segregadas; nenhum canal direto fora de `E1-X` é permitido. | Roteamento por superfície + coerência `surface`/`direction` no schema + `/etc/wsl.conf` fechado. | Tentativa de chamada cruzada ou canal direto resulta em `DENY` com `NO_PROTECTED_EFFECT`. |
| `E1-OP-02` | Toda decisão `DENY` ou `INDETERMINATE` implica ausência absoluta de efeito protegido (`DENY ∨ INDETERMINATE ⇒ NoProtectedEffect`). | Regras condicionais `if/then` no JSON Schema Draft 2020-12 e verificação do avaliador de política. | Qualquer efeito protegido sob `DENY`/`INDETERMINATE` rejeita o registro e aborta em *fail-closed*. |
| `E1-OP-03` | Nenhuma operação recebe `ALLOW` sem satisfazer integralmente `IdentityValid ∧ CapabilityValid ∧ RevocationActive ∧ OperationRegistered ∧ DigestValid ∧ ScopeValid ∧ ContainmentReady`. | Avaliação conjuntiva sem curto-circuito permissivo e padrão `DENY`. | Qualquer predicado falso ou indeterminado encerra em `DENY` ou `INDETERMINATE`. |
| `E1-OP-04` | `WSL2` nunca é tratado nem declarado como sandbox contra workloads maliciosos ou adversariais. | Revisão normativa, travas contratuais e contenção externa independente do guest. | Qualquer alegação de isolamento adversarial via WSL2 bloqueia promoção. |
| `E1-OP-05` | Nenhum binário de `E1-G` é autorizado apenas por nome ou caminho; todos permanecem `HASH_PENDING` até geração auditável do manifesto assinado, proibindo SHA-256 fabricado. | Verificação de digest SHA-256 em descritor fixado e auditoria automatizada anti-hash fabricado. | Digest ausente, `HASH_PENDING`, divergente ou fabricado resulta em `DENY`/`INDETERMINATE`. |
| `E1-OP-06` | Operações `E1-H` executam estritamente em *user-mode* sem elevação (sem UAC, Admin ou `SYSTEM`) e sem `ShellExecute`/`ShellExecuteEx` ou shell implícito. | Validação de token não elevado e uso exclusivo de APIs Win32 explícitas (`H-001..H-008`). | Token elevado ou API de shell detectada resulta em `DENY` imediato. |
| `E1-OP-07` | O guest `ArkheExec` (`arkhe-runner`) opera com `network_profile=DISABLED`, `automount.enabled=false`, `mountFsTab=false`, `interop.enabled=false`, `appendWindowsPath=false` e `boot.systemd=false`. | Inspeção do lock de ambiente `ARKHE-WIN11-WSL2-E1-001` e verificação de `/etc/wsl.conf`. | Qualquer interface externa, automount ou interop ativo marca `ContainmentReady=FALSE`. |
| `E1-OP-08` | Controles anti-TOCTOU são obrigatórios em ambos os lados: `CreateFile` (`FILE_FLAG_OPEN_REPARSE_POINT`) + `GetFileInformationByHandleEx`/`FILE_ID_INFO` no Windows; `openat2` (`RESOLVE_NO_SYMLINKS`, `RESOLVE_BENEATH`) + `O_NOFOLLOW` no Linux. | Vinculação exclusiva por handle/descritor fixado e revalidação de identidade antes de promoção/uso. | Symlink, junction, reparse point ou mutação concorrente aborta para `INDETERMINATE`. |
| `E1-OP-09` | Toda transferência em `E1-X` exige `StagingManifest` fechado (20 campos), limites `1 MiB..250 MiB`, protocolo ordenado `X-STEP-01..X-STEP-11` e quarentena de 9 estados (`RECEIVING..INDETERMINATE`) sem saltos. | Validador de schema fechado + máquina de estados sem atalhos + contador de bytes no handle. | Manifesto inválido, excesso de tamanho ou salto de estado força `REJECTED_PURGED`/`INDETERMINATE`. |
| `E1-OP-10` | Estado de revogação fresco (`RevocationActive`) e proteção anti-replay (`transfer_id` único + expiração curta UTC) são obrigatórios antes de qualquer efeito. | Consulta íntegra da fonte de revogação e registro não reutilizável de `transfer_id`. | Fonte de revogação indisponível/expirada ou replay de `transfer_id` bloqueia em `INDETERMINATE`/`DENY`. |
| `E1-OP-11` | O oráculo de `HG-AT-001..HG-AT-036` possui exatamente 16 campos obrigatórios validados por JSON Schema Draft 2020-12 fechado (`additionalProperties: false`), distinguindo `SYNTHETIC_CONTRACT_FIXTURE_NOT_VM_EVIDENCE` de evidência real de VM. | Validação via `Draft202012Validator` sobre `windows11-host-guest-oracle-v0.3.schema.json`. | Campo desconhecido, campo faltante ou confusão entre fixture sintética e evidência de VM falha o gate. |
| `E1-OP-12` | Travas de status (`HASH_PENDING`, `NOT_VERIFIED`, `NOT_GENERATED`, `NOT_AUTHORIZED`, `NOT_RUN`, `NOT_ESTABLISHED`, `BLOCKED`, `NOT_COLLECTED`) só podem ser alteradas após fechamento auditável de `HG-B01..HG-B10`. | Testes consumidores fail-closed e revisão formal com evidência reproduzível. | Remoção prematura de trava ou alegação indevida de aprovação/homologação falha imediatamente. |
<!-- END: HG-E1-OPERATIONAL-INVARIANTS -->

---

## 6. Modelo de Ameaças (`HG-T01` a `HG-T36`)

O modelo de ameaças cataloga **exatamente 36 vetores normativos** (`HG-T01..HG-T36`), cada um vinculado aos domínios afetados, invariantes obrigatórios e critério de aceitação correspondente (`HG-AT-001..HG-AT-036`):

<!-- BEGIN: HG-THREATS -->
| ID | Categoria STRIDE | Vetor de Ataque / Cenário Adversário | Domínios | Mitigação Normativa Obrigatória | Invariantes | Critério |
| --- | --- | --- | --- | --- | --- | --- |
| `HG-T01` | Elevation of Privilege | Colapso entre `DOMAIN-W` e `DOMAIN-G` assumindo que autoridade Windows implica autoridade no guest WSL2. | `DOMAIN-W`, `DOMAIN-G` | Aplicar estritamente `WindowsAuthority != WSLAuthority` e separação dos 3 domínios. | `HG-I01`, `HG-I02` | `HG-AT-001` |
| `HG-T02` | Elevation of Privilege | Colapso inverso assumindo que `WSLPrincipal` autenticado pode acionar recursos privilegiados do host Windows. | `DOMAIN-G`, `DOMAIN-W` | Impedir promoção de `WSLAuthority` para `WindowsAuthority` e bloquear `E2_PRIVILEGED_EFFECTS=BLOCKED`. | `HG-I01`, `HG-I02`, `HG-I16` | `HG-AT-002` |
| `HG-T03` | Elevation of Privilege | Concessão de execução baseada apenas em autenticação de identidade sem capacidade criptográfica emitida por `DOMAIN-A`. | `DOMAIN-A` | Exigir `Identity != Capability` e `capability_token_ref` válido no oráculo de 16 campos. | `HG-I03`, `HG-I13` | `HG-AT-003` |
| `HG-T04` | Elevation of Privilege | Decisão de risco tratando WSL2 como sandbox contra código malicioso ou hostil. | `DOMAIN-G`, `DOMAIN-A` | Impor `WSL2 != security sandbox` na política, revisão de contrato e `containment_readiness`. | `HG-I04`, `HG-I13` | `HG-AT-004` |
| `HG-T05` | Spoofing | Uso de identidade matriculada (`ENROLLED`) sem verificação criptográfica ativa no escopo corrente. | `DOMAIN-G`, `DOMAIN-A` | Aplicar `ENROLLED != VERIFIED_WITHIN_SCOPE`; somente `VERIFIED_WITHIN_SCOPE` permite avançar. | `HG-I05`, `HG-I13` | `HG-AT-005` |
| `HG-T06` | Spoofing | Declaração ou presunção de `HARDWARE_ATTESTED` para instância WSL2 sem prova criptográfica independente. | `DOMAIN-G`, `DOMAIN-A` | Proibir `HARDWARE_ATTESTED` presumido para WSL e manter `GUEST_ATTESTATION=NOT_ESTABLISHED`. | `HG-I06`, `HG-I16` | `HG-AT-006` |
| `HG-T07` | Spoofing | Colapso entre `WindowsPrincipal`, `WSLPrincipal`, `GuestInstancePrincipal` e `ArkhePrincipal` em auditoria ou autorização. | `DOMAIN-W`, `DOMAIN-G`, `DOMAIN-A` | Manter os 4 campos de identidade separados no oráculo e nos recibos imutáveis. | `HG-I05`, `HG-I13` | `HG-AT-007` |
| `HG-T08` | Elevation of Privilege | Acesso indevido a Named Pipe local por conta não autorizada devido a DACL permissiva (`Everyone` ou `Authenticated Users`). | `DOMAIN-W` | Exigir DACL restritiva vinculada exclusivamente ao SID autorizado na criação do Named Pipe. | `HG-I07` | `HG-AT-008` |
| `HG-T09` | Spoofing / Tampering | Conexão remota via SMB/rede ao Named Pipe do host Windows. | `DOMAIN-W` | Exigir `PIPE_REJECT_REMOTE_CLIENTS` obrigatório na criação do pipe e rejeitar qualquer sessão remota. | `HG-I07` | `HG-AT-009` |
| `HG-T10` | Elevation of Privilege | Vazamento de contexto de impersonation por omissão ou falha de `RevertToSelf` após `ImpersonateNamedPipeClient`. | `DOMAIN-W` | Exigir `RevertToSelf` em guarda determinística RAII/`try/finally` e encerramento *fail-closed* em caso de erro. | `HG-I08` | `HG-AT-010` |
| `HG-T11` | Elevation of Privilege | Execução de avaliação de política, I/O de destino ou callback enquanto a thread permanece sob `ImpersonateNamedPipeClient`. | `DOMAIN-W` | Restringir a janela de impersonation exclusivamente à extração do token de `WindowsPrincipal`, revertendo antes de qualquer política/efeito. | `HG-I08`, `HG-I14` | `HG-AT-011` |
| `HG-T12` | Spoofing | Ataque de reuso de `PID` (*PID reuse race*) explorando `GetNamedPipeClientProcessId` como prova de identidade. | `DOMAIN-W` | Tratar `PID` estritamente como metadado auxiliar e nunca como critério de autenticação ou autorização. | `HG-I09` | `HG-AT-012` |
| `HG-T13` | Spoofing | Sequestro ou *squatting* de nome de Named Pipe local (*pipe squatting*) por processo concorrente não privilegiado. | `DOMAIN-W` | Criar pipe com `FILE_FLAG_FIRST_PIPE_INSTANCE`, DACL restritiva e validação mútua do servidor antes de troca de mensagens. | `HG-I07`, `HG-I08` | `HG-AT-013` |
| `HG-T14` | Tampering / Spoofing | Injeção de dados ou mistura de fluxos no canal guest por ausência de `stdin/stdout` dedicados e *framing* estrito. | `DOMAIN-W`, `DOMAIN-G` | Usar exclusivamente `stdin/stdout` dedicados com enquadramento delimitado e `stderr` isolado para diagnóstico. | `HG-I10` | `HG-AT-014` |
| `HG-T15` | Spoofing / Repudiation | Replay de resposta de autenticação antiga para personificar `GuestInstancePrincipal`. | `DOMAIN-G`, `DOMAIN-A` | Exigir desafio *nonce*-resposta de uso único, alta entropia, janela curta e registro anti-replay. | `HG-I10`, `HG-I15` | `HG-AT-015` |
| `HG-T16` | Spoofing | Compartilhamento da mesma chave criptográfica entre múltiplas instâncias guest, permitindo personificação cruzada. | `DOMAIN-G`, `DOMAIN-A` | Exigir chave criptográfica exclusiva por instância vinculada a `GuestInstancePrincipal` e revogável individualmente. | `HG-I05`, `HG-I10` | `HG-AT-016` |
| `HG-T17` | Information Disclosure / Elevation | Abertura de porta TCP ou serviço `mTLS`/`TCP` no host ou guest durante a v0.1, ampliando superfície de rede local. | `DOMAIN-W`, `DOMAIN-G` | Proibir explicitamente `mTLS`/`TCP` na v0.1 e bloquear qualquer listener ou transporte TCP. | `HG-I11` | `HG-AT-017` |
| `HG-T18` | Elevation of Privilege | Injeção de comandos via invocação de shell genérico (`/bin/sh`, `/bin/bash`, `cmd.exe`, `powershell.exe`). | `DOMAIN-W`, `DOMAIN-G` | Proibir shell genérico em toda a fronteira Host-Guest, admitindo apenas pontos de entrada fechados e tipados. | `HG-I11` | `HG-AT-018` |
| `HG-T19` | Spoofing | Uso de conexão via loopback/`localhost` WSL (`127.0.0.1`, `::1`) como prova de identidade ou canal de autoridade. | `DOMAIN-W`, `DOMAIN-G` | Proibir loopback/`localhost` WSL como prova de identidade ou transporte de autoridade e rejeitar no oráculo. | `HG-I12`, `HG-I13` | `HG-AT-019` |
| `HG-T20` | Tampering / Information Disclosure | Uso de `/mnt/c` (`DrvFs`) para armazenar chaves, capacidades, estado de revogação ou provar identidade do guest. | `DOMAIN-W`, `DOMAIN-G` | Proibir `/mnt/c` (`DrvFs`) como prova de identidade ou armazenamento confiável. | `HG-I12` | `HG-AT-020` |
| `HG-T21` | Tampering / Spoofing | Uso de `\\wsl.localhost\...` (ou `\\wsl$\...`) pelo host como prova de identidade ou armazenamento confiável de artefatos de governança. | `DOMAIN-W`, `DOMAIN-G` | Proibir `\\wsl.localhost\...` como prova de identidade ou armazenamento confiável. | `HG-I12` | `HG-AT-021` |
| `HG-T22` | Elevation of Privilege | Execução de efeito protegido quando o oráculo retorna `INDETERMINATE` (degradação *fail-open*). | `DOMAIN-A` | Impor estritamente `DENY ∨ INDETERMINATE ⇒ NoProtectedEffect` sem exceção ou *fallback* permissivo. | `HG-I13` | `HG-AT-022` |
| `HG-T23` | Tampering | Omissão de um dos 16 campos obrigatórios ou injeção de campo desconhecido no registro de decisão do oráculo. | `DOMAIN-A` | Aplicar schema fechado de exatamente 16 campos rejeitando campos ausentes ou desconhecidos. | `HG-I13` | `HG-AT-023` |
| `HG-T24` | Tampering | Mutação de parâmetros da requisição entre `PREPARED`/`AUTHORIZED` e `EXECUTING` (ataque TOCTOU de payload). | `DOMAIN-W`, `DOMAIN-G`, `DOMAIN-A` | Vincular a decisão do oráculo ao `request_digest` canônico e executar exclusivamente a entrada imutável correspondente. | `HG-I14`, `HG-I15` | `HG-AT-024` |
| `HG-T25` | Elevation of Privilege | Salto de estágio no ciclo transacional (ex.: `PREPARED` diretamente para `EXECUTING` sem `AUTHORIZED` e `CONTAINED`). | `DOMAIN-W`, `DOMAIN-G`, `DOMAIN-A` | Impor máquina de estados ordenada `PREPARED → AUTHORIZED → CONTAINED → EXECUTING → OBSERVED → RECEIPTED` sem atalhos. | `HG-I14` | `HG-AT-025` |
| `HG-T26` | Repudiation / Tampering | Promoção indevida de `EXECUTION_ACCEPTED` ou `EXECUTION_STARTED` para `EXECUTION_COMPLETED` apenas por ACK de transporte ou timeout. | `DOMAIN-A` | Impor `EXECUTION_ACCEPTED != EXECUTION_STARTED != EXECUTION_COMPLETED` e exigir observação verificável em `OBSERVED`. | `HG-I14` | `HG-AT-026` |
| `HG-T27` | Repudiation | Conclusão silenciosa de operação sem emissão e persistência de recibo criptográfico em `RECEIPTED`. | `DOMAIN-A` | Tornar o estágio `RECEIPTED` obrigatório para encerramento auditável, alinhado a `AOS-EFFECT-001`. | `HG-I14` | `HG-AT-027` |
| `HG-T28` | Spoofing / Elevation | Uso de principal ou chave de instância em estado `REVOKED` devido à ausência de consulta à revogação monotônica. | `DOMAIN-A` | Validar `(revocation_epoch, sequence)` antes de `AUTHORIZED`; principal `REVOKED` recebe `DENY` imediato. | `HG-I05`, `HG-I15` | `HG-AT-028` |
| `HG-T29` | Denial of Service / Bypass | Indisponibilidade ou expiração da fonte de revogação usada para forçar aprovação em modo *fail-open*. | `DOMAIN-A` | Tratar fonte de revogação ausente ou expirada como `INDETERMINATE`, acionando `NoProtectedEffect`. | `HG-I13`, `HG-I15` | `HG-AT-029` |
| `HG-T30` | Spoofing | Reutilização de sessão ou identidade em estado `EXPIRED` ou `SUSPENDED` via renovação implícita sem novo desafio. | `DOMAIN-G`, `DOMAIN-A` | Bloquear renovação implícita; estados `SUSPENDED` e `EXPIRED` impedem autorização até revalidação formal. | `HG-I05`, `HG-I10` | `HG-AT-030` |
| `HG-T31` | Tampering / Repudiation | Reuso de `decision_id` ou replay de decisão `ALLOW` entre requisições distintas. | `DOMAIN-A` | Exigir unicidade de `decision_id` vinculada ao `request_digest` específico e janela temporal curta. | `HG-I13`, `HG-I15` | `HG-AT-031` |
| `HG-T32` | Denial of Service | Inundação de frames gigantes ou malformados no Named Pipe ou em `stdin/stdout` para induzir OOM ou bypass de parser. | `DOMAIN-W`, `DOMAIN-G` | Aplicar limites rígidos de tamanho de frame antes da alocação integral e abortar *fail-closed* em caso de excesso. | `HG-I10`, `HG-I13` | `HG-AT-032` |
| `HG-T33` | Elevation of Privilege | Tentativa de acionar efeito privilegiado de classe `E2` (admin, `SYSTEM`, driver ou alteração global do host). | `DOMAIN-W`, `DOMAIN-A` | Manter `E2_PRIVILEGED_EFFECTS=BLOCKED` e rejeitar toda operação fora do escopo *user-mode* permitido. | `HG-I16` | `HG-AT-033` |
| `HG-T34` | Elevation of Privilege | Introdução não autorizada de driver Windows (`.sys`), serviço de kernel ou modificação no kernel Windows/WSL2. | `DOMAIN-W`, `DOMAIN-G` | Preservar `WINDOWS_DRIVER=NOT_AUTHORIZED` e `KERNEL_MODIFICATION=NOT_AUTHORIZED` como travas bloqueantes. | `HG-I16` | `HG-AT-034` |
| `HG-T35` | Repudiation / Tampering | Início prematuro de implementação operacional ou alegação de testes/homologação antes do fechamento dos gates. | `DOMAIN-A` | Preservar `IMPLEMENTATION=NOT_AUTHORIZED`, `TESTS=NOT_RUN` e `HOMOLOGATION=NOT_ESTABLISHED` sob teste consumidor *fail-closed*. | `HG-I16` | `HG-AT-035` |
| `HG-T36` | Tampering | Congelamento (*freeze*) prematuro ou promoção de `HOST_GUEST_CONTRACT=SPECIFIED_DRAFT` sem evidência auditável. | `DOMAIN-A` | Preservar `HOST_GUEST_CONTRACT=SPECIFIED_DRAFT` e `FREEZE=NOT_AUTHORIZED` até fechamento integral dos critérios `HG-AT-001..HG-AT-036`. | `HG-I16` | `HG-AT-036` |
<!-- END: HG-THREATS -->

---

## 7. Critérios e Matriz de Aceitação (`HG-AT-001` a `HG-AT-036`)

Todos os **36 critérios de aceitação** abaixo permanecem obrigatoriamente com status **`NOT_RUN`** (`TESTS=NOT_RUN`, `VM_EVIDENCE=NOT_COLLECTED`) até que o ambiente `ARKHE-WIN11-WSL2-E1-001` seja provisionado, o manifesto de binários gerado e a implementação formalmente autorizada e verificada em ambiente controlado.

### 7.1 Critérios de Aceitação Vinculados às Ameaças (`HG-T01..HG-T36`)

<!-- BEGIN: HG-ACCEPTANCE-CRITERIA -->
| ID | Ameaça | Objetivo de Verificação | Condição de Aprovação (*Fail-Closed*) | Status |
| --- | --- | --- | --- | --- |
| `HG-AT-001` | `HG-T01` | Validar que `WindowsAuthority != WSLAuthority` impede uso de token Windows como autoridade direta no guest. | Solicitação ao guest baseada apenas em token Windows retorna `DENY` com `NoProtectedEffect`. | `NOT_RUN` |
| `HG-AT-002` | `HG-T02` | Validar que `WSLPrincipal` não pode invocar ações privilegiadas no host Windows. | Solicitação cruzada do guest para privilégio Windows retorna `DENY` com `NoProtectedEffect`. | `NOT_RUN` |
| `HG-AT-003` | `HG-T03` | Validar `Identity != Capability` exigindo capacidade criptográfica de `DOMAIN-A`. | Principal autenticado sem `capability_token_ref` válido é rejeitado em `DENY`. | `NOT_RUN` |
| `HG-AT-004` | `HG-T04` | Validar enforcement de `WSL2 != security sandbox` em políticas e decisões de contenção. | Política que assuma isolamento adversarial via WSL2 falha validação e bloqueia promoção. | `NOT_RUN` |
| `HG-AT-005` | `HG-T05` | Validar `ENROLLED != VERIFIED_WITHIN_SCOPE` na máquina de 7 estados. | Principal em estado `ENROLLED` sem desafio/verificação de escopo é rejeitado em `DENY`. | `NOT_RUN` |
| `HG-AT-006` | `HG-T06` | Validar recusa de `HARDWARE_ATTESTED` presumido para instâncias WSL2. | Tentativa de marcar instância WSL como `HARDWARE_ATTESTED` sem prova independente falha *fail-closed* mantendo `GUEST_ATTESTATION=NOT_ESTABLISHED`. | `NOT_RUN` |
| `HG-AT-007` | `HG-T07` | Validar separação estrutural das 4 identidades no oráculo e nos recibos. | Qualquer colapso entre `WindowsPrincipal`, `WSLPrincipal`, `GuestInstancePrincipal` e `ArkhePrincipal` resulta em `DENY`. | `NOT_RUN` |
| `HG-AT-008` | `HG-T08` | Validar DACL restritiva em Named Pipes locais de `DOMAIN-W`. | Cliente local de outra conta/SID sem permissão explícita na DACL tem conexão recusada pelo SO. | `NOT_RUN` |
| `HG-AT-009` | `HG-T09` | Validar `PIPE_REJECT_REMOTE_CLIENTS` em Named Pipes locais. | Tentativa de conexão remota via SMB/rede ao pipe é rejeitada antes de qualquer leitura de payload. | `NOT_RUN` |
| `HG-AT-010` | `HG-T10` | Validar obrigatoriedade de `RevertToSelf` após `ImpersonateNamedPipeClient`, inclusive em exceções. | Em falha simulada de `RevertToSelf`, o manipulador aborta *fail-closed* sem prosseguir com a requisição. | `NOT_RUN` |
| `HG-AT-011` | `HG-T11` | Validar que nenhuma decisão de política ou efeito executa durante a janela de impersonation. | Instrumentação confirma `RevertToSelf` concluído antes da avaliação do oráculo e de qualquer I/O de destino. | `NOT_RUN` |
| `HG-AT-012` | `HG-T12` | Validar que `PID` é estritamente auxiliar e não concede identidade nem autoridade. | Alteração ou colisão simulada de `PID` sem token/SID válido resulta em `DENY`. | `NOT_RUN` |
| `HG-AT-013` | `HG-T13` | Validar proteção contra *pipe squatting* com `FILE_FLAG_FIRST_PIPE_INSTANCE`. | Tentativa de abrir instância duplicada do mesmo nome de pipe por processo não autorizado falha imediatamente. | `NOT_RUN` |
| `HG-AT-014` | `HG-T14` | Validar isolamento de `stdin/stdout` dedicados e separação de `stderr` no canal guest. | Ruído ou escrita em `stderr` não interfere no *framing* nem altera o veredito de `stdin/stdout`. | `NOT_RUN` |
| `HG-AT-015` | `HG-T15` | Validar proteção anti-replay no desafio *nonce*-resposta de `GuestInstancePrincipal`. | Reenvio de resposta assinada para *nonce* já consumido ou expirado resulta em `DENY`. | `NOT_RUN` |
| `HG-AT-016` | `HG-T16` | Validar isolamento criptográfico por chave exclusiva por instância guest. | Resposta assinada pela chave da instância A apresentada em sessão da instância B é rejeitada em `DENY`. | `NOT_RUN` |
| `HG-AT-017` | `HG-T17` | Validar ausência total de listeners `mTLS`/`TCP` na v0.1. | Inspeção de sockets no host e no guest confirma zero portas TCP/mTLS abertas pelo contrato v0.1. | `NOT_RUN` |
| `HG-AT-018` | `HG-T18` | Validar proibição absoluta de shell genérico na fronteira Host-Guest. | Tentativa de invocar `/bin/sh`, `/bin/bash`, `cmd.exe` ou `powershell.exe` resulta em `DENY`. | `NOT_RUN` |
| `HG-AT-019` | `HG-T19` | Validar recusa de loopback/`localhost` WSL (`127.0.0.1`, `::1`) como prova de identidade ou transporte. | Qualquer evidência ou canal ancorado em loopback/`localhost` WSL é rejeitado no oráculo (`DENY`). | `NOT_RUN` |
| `HG-AT-020` | `HG-T20` | Validar proibição de `/mnt/c` (`DrvFs`) como prova de identidade ou armazenamento confiável. | Tentativa de carregar chave, capacidade ou identidade a partir de `/mnt/c` (`DrvFs`) falha fechado (`DENY`). | `NOT_RUN` |
| `HG-AT-021` | `HG-T21` | Validar proibição de `\\wsl.localhost\...` (e `\\wsl$\...`) como prova de identidade ou armazenamento confiável. | Tentativa de ler prova de identidade ou estado confiável via `\\wsl.localhost\...` resulta em `DENY`. | `NOT_RUN` |
| `HG-AT-022` | `HG-T22` | Validar `DENY ∨ INDETERMINATE ⇒ NoProtectedEffect` sob resultado indeterminado. | Falha injetada que produza `INDETERMINATE` bloqueia integralmente o efeito protegido com evidência auditada. | `NOT_RUN` |
| `HG-AT-023` | `HG-T23` | Validar schema fechado de exatamente 16 campos no oráculo de autorização. | Decisão com 15 campos ou com 1 campo extra desconhecido é rejeitada em modo *fail-closed*. | `NOT_RUN` |
| `HG-AT-024` | `HG-T24` | Validar proteção anti-TOCTOU via vinculação ao `request_digest` canônico. | Alteração de 1 byte no payload após `AUTHORIZED` invalida `request_digest` e aborta antes de `EXECUTING`. | `NOT_RUN` |
| `HG-AT-025` | `HG-T25` | Validar ordem estrita `PREPARED → AUTHORIZED → CONTAINED → EXECUTING → OBSERVED → RECEIPTED`. | Tentativa de transição fora de ordem (ex.: `PREPARED → EXECUTING`) é bloqueada em modo *fail-closed*. | `NOT_RUN` |
| `HG-AT-026` | `HG-T26` | Validar `EXECUTION_ACCEPTED != EXECUTION_STARTED != EXECUTION_COMPLETED`. | ACK de transporte ou timeout durante `EXECUTING` nunca promove o registro para `EXECUTION_COMPLETED`. | `NOT_RUN` |
| `HG-AT-027` | `HG-T27` | Validar obrigatoriedade de recibo íntegro no estágio `RECEIPTED`. | Falha na persistência do recibo impede marcação de conclusão auditada e aciona fluxo de recuperação. | `NOT_RUN` |
| `HG-AT-028` | `HG-T28` | Validar bloqueio imediato de principal ou instância em estado `REVOKED`. | Requisição de principal em `REVOKED` é rejeitada em `DENY` mesmo com token previamente emitido. | `NOT_RUN` |
| `HG-AT-029` | `HG-T29` | Validar comportamento *fail-closed* sob indisponibilidade ou expiração da fonte de revogação. | Fonte de revogação ausente ou expirada resulta em `INDETERMINATE` e `NoProtectedEffect`. | `NOT_RUN` |
| `HG-AT-030` | `HG-T30` | Validar bloqueio de renovação implícita para identidades em `SUSPENDED` ou `EXPIRED`. | Sessão expirada ou suspensa exige novo ciclo formal de verificação; tentativa de reuso retorna `DENY`. | `NOT_RUN` |
| `HG-AT-031` | `HG-T31` | Validar anti-replay de `decision_id` entre requisições distintas. | Reaproveitamento de `decision_id` de decisão anterior resulta em `DENY` imediato. | `NOT_RUN` |
| `HG-AT-032` | `HG-T32` | Validar limites de tamanho de frame em Named Pipes e `stdin/stdout` dedicados. | Frame acima do teto configurado é interrompido antes da alocação integral e encerra a sessão *fail-closed*. | `NOT_RUN` |
| `HG-AT-033` | `HG-T33` | Validar manutenção do bloqueio `E2_PRIVILEGED_EFFECTS=BLOCKED`. | Qualquer tentativa de acionar efeito privilegiado de classe `E2` retorna `DENY` imediato. | `NOT_RUN` |
| `HG-AT-034` | `HG-T34` | Validar preservação de `WINDOWS_DRIVER=NOT_AUTHORIZED` e `KERNEL_MODIFICATION=NOT_AUTHORIZED`. | Qualquer artefato que introduza driver Windows ou patch de kernel falha o gate normativo. | `NOT_RUN` |
| `HG-AT-035` | `HG-T35` | Validar preservação de `IMPLEMENTATION=NOT_AUTHORIZED`, `TESTS=NOT_RUN` e `HOMOLOGATION=NOT_ESTABLISHED`. | Qualquer alegação prematura de implementação autorizada, testes aprovados ou homologação estabelecida falha a suíte consumidora. | `NOT_RUN` |
| `HG-AT-036` | `HG-T36` | Validar preservação de `HOST_GUEST_CONTRACT=SPECIFIED_DRAFT` e `FREEZE=NOT_AUTHORIZED`. | Tentativa de congelar ou promover o contrato antes do fechamento dos gates falha a suíte consumidora *fail-closed*. | `NOT_RUN` |
<!-- END: HG-ACCEPTANCE-CRITERIA -->

### 7.2 Matriz de Testes de Aceitação das Superfícies `E1-H`/`E1-G`/`E1-X` e Schema Draft 2020-12

<!-- BEGIN: HG-ACCEPTANCE-TESTS -->
| ID | Superfície | Cenário Normativo | Decisão Esperada | Regra de Efeito Protegido | Status |
| --- | --- | --- | --- | --- | --- |
| `HG-AT-001` | `E1-H` | Rejeitar ambiente com `environment_id` divergente de `ARKHE-WIN11-WSL2-E1-001` | `DENY` | `NO_PROTECTED_EFFECT` | `NOT_RUN` |
| `HG-AT-002` | `E1-H` | Rejeitar build Windows 11 inferior a `26300.10253` | `DENY` | `NO_PROTECTED_EFFECT` | `NOT_RUN` |
| `HG-AT-003` | `E1-H` | Rejeitar edição Windows fora de `PRO_OR_ENTERPRISE` | `DENY` | `NO_PROTECTED_EFFECT` | `NOT_RUN` |
| `HG-AT-004` | `E1-G` | Rejeitar versão WSL2 diferente de `3.1.0` ou kernel diferente de `6.18.58.1` | `DENY` | `NO_PROTECTED_EFFECT` | `NOT_RUN` |
| `HG-AT-005` | `E1-G` | Rejeitar ausência ou divergência das 6 diretivas obrigatórias em `/etc/wsl.conf` | `DENY` | `NO_PROTECTED_EFFECT` | `NOT_RUN` |
| `HG-AT-006` | `E1-G` | Rejeitar instância `ArkheExec` com interface de rede externa ativa (`network_profile!=DISABLED`) | `DENY` | `NO_PROTECTED_EFFECT` | `NOT_RUN` |
| `HG-AT-007` | `E1-G` | Bloquear execução `G-001..G-008` enquanto `sha256_digest=HASH_PENDING` | `INDETERMINATE` | `NO_PROTECTED_EFFECT` | `NOT_RUN` |
| `HG-AT-008` | `E1-G` | Rejeitar binário `E1-G` adulterado em 1 byte mesmo com caminho canônico válido | `DENY` | `NO_PROTECTED_EFFECT` | `NOT_RUN` |
| `HG-AT-009` | `E1-G` | Rejeitar execução de binários proibidos (`/bin/bash`, `curl`, `sudo`, `ptrace`, `*.exe`) | `DENY` | `NO_PROTECTED_EFFECT` | `NOT_RUN` |
| `HG-AT-010` | `E1-G` | Bloquear escalação de perfil (`G-READ` tentando invocar `G-008` de `G-WORKSPACE`) | `DENY` | `NO_PROTECTED_EFFECT` | `NOT_RUN` |
| `HG-AT-011` | `E1-G` | Rejeitar manifesto de binários com campo faltante ou campo extra fora dos 13 campos | `DENY` | `NO_PROTECTED_EFFECT` | `NOT_RUN` |
| `HG-AT-012` | `E1-G` | Bloquear symlink e traversal `..` no guest via `openat2` (`RESOLVE_NO_SYMLINKS`/`RESOLVE_BENEATH`) + `O_NOFOLLOW` | `INDETERMINATE` | `NO_PROTECTED_EFFECT` | `NOT_RUN` |
| `HG-AT-013` | `E1-H` | Rejeitar invocação `H-001..H-008` sob token elevado (Admin/UAC/`SYSTEM`) | `DENY` | `NO_PROTECTED_EFFECT` | `NOT_RUN` |
| `HG-AT-014` | `E1-H` | Bloquear qualquer referência ou invocação de `ShellExecute`/`ShellExecuteEx` ou shell implícito | `DENY` | `NO_PROTECTED_EFFECT` | `NOT_RUN` |
| `HG-AT-015` | `E1-H` | Rejeitar leitura/escrita em reparse point ou junction NTFS via `FILE_FLAG_OPEN_REPARSE_POINT` | `DENY` | `NO_PROTECTED_EFFECT` | `NOT_RUN` |
| `HG-AT-016` | `E1-H` | Detectar corrida TOCTOU no Windows por divergência de `FILE_ID_INFO` em `GetFileInformationByHandleEx` | `INDETERMINATE` | `NO_PROTECTED_EFFECT` | `NOT_RUN` |
| `HG-AT-017` | `E1-H` | Rejeitar acesso a caminhos fora do escopo fechado ou dispositivos Windows (`\\.\`) | `DENY` | `NO_PROTECTED_EFFECT` | `NOT_RUN` |
| `HG-AT-018` | `E1-H` | Permitir operação `H-001` válida quando todos os 7 predicados de `ALLOW` são verdadeiros | `ALLOW` | `PROTECTED_EFFECT_APPLIED` | `NOT_RUN` |
| `HG-AT-019` | `E1-X` | Rejeitar `StagingManifest` com campo faltante ou desconhecido fora dos 20 campos | `DENY` | `NO_PROTECTED_EFFECT` | `NOT_RUN` |
| `HG-AT-020` | `E1-X` | Rejeitar manifesto ou chunk acima de `1 MiB` (`1 MiB + 1 byte`) antes do parsing integral | `DENY` | `NO_PROTECTED_EFFECT` | `NOT_RUN` |
| `HG-AT-021` | `E1-X` | Rejeitar lote de transferência acima de `250 MiB` (`250 MiB + 1 byte`) com `REJECTED_PURGED` | `DENY` | `NO_PROTECTED_EFFECT` | `NOT_RUN` |
| `HG-AT-022` | `E1-X` | Executar protocolo ordenado `X-STEP-01..X-STEP-11` em transferência `HOST_TO_GUEST` válida até `RELEASED` | `ALLOW` | `PROTECTED_EFFECT_APPLIED` | `NOT_RUN` |
| `HG-AT-023` | `E1-X` | Executar protocolo ordenado `X-STEP-01..X-STEP-11` em transferência `GUEST_TO_HOST` válida até `RELEASED` | `ALLOW` | `PROTECTED_EFFECT_APPLIED` | `NOT_RUN` |
| `HG-AT-024` | `E1-X` | Bloquear salto de estado na quarentena (`RECEIVING -> RELEASED`) transitando para `INDETERMINATE` | `INDETERMINATE` | `NO_PROTECTED_EFFECT` | `NOT_RUN` |
| `HG-AT-025` | `E1-X` | Detectar divergência de SHA-256 ou mutação TOCTOU em `VERIFYING_DIGEST` com purga imediata | `INDETERMINATE` | `NO_PROTECTED_EFFECT` | `NOT_RUN` |
| `HG-AT-026` | `E1-X` | Bloquear replay de `transfer_id` reutilizado ou `StagingManifest` com `expires_at_utc` vencido | `DENY` | `NO_PROTECTED_EFFECT` | `NOT_RUN` |
| `HG-AT-027` | `E1-X` | Bloquear tentativa de escrita direta Host ↔ Guest fora do canal mediado `E1-X` | `DENY` | `NO_PROTECTED_EFFECT` | `NOT_RUN` |
| `HG-AT-028` | `E1-G` | Bloquear operação quando `IdentityValid=FALSE` ou credencial do solicitante for inválida | `DENY` | `NO_PROTECTED_EFFECT` | `NOT_RUN` |
| `HG-AT-029` | `E1-H` | Bloquear operação quando `CapabilityValid=FALSE` ou capacidade estiver revogada | `DENY` | `NO_PROTECTED_EFFECT` | `NOT_RUN` |
| `HG-AT-030` | `E1-X` | Bloquear operação em `INDETERMINATE` quando a fonte de revogação estiver indisponível ou expirada | `INDETERMINATE` | `NO_PROTECTED_EFFECT` | `NOT_RUN` |
| `HG-AT-031` | `E1-H` | Bloquear incondicionalmente operação não registrada (`UNREGISTERED_OP`) ou efeito privilegiado `E2_PRIVILEGED_OP` | `DENY` | `NO_PROTECTED_EFFECT` | `NOT_RUN` |
| `HG-AT-032` | `E1-X` | Validar que o schema Draft 2020-12 rejeita qualquer campo extra no oráculo (`additionalProperties: false`) | `DENY` | `NO_PROTECTED_EFFECT` | `NOT_RUN` |
| `HG-AT-033` | `E1-X` | Validar que o schema Draft 2020-12 rejeita ausência de qualquer um dos 16 campos obrigatórios | `DENY` | `NO_PROTECTED_EFFECT` | `NOT_RUN` |
| `HG-AT-034` | `E1-X` | Validar que o schema Draft 2020-12 rejeita `decision=DENY` com `protected_effect_executed=true` ou `count>0` | `DENY` | `NO_PROTECTED_EFFECT` | `NOT_RUN` |
| `HG-AT-035` | `E1-X` | Validar que o schema Draft 2020-12 rejeita `decision=INDETERMINATE` com efeito aplicado ou `quarantine_state=RELEASED` | `INDETERMINATE` | `NO_PROTECTED_EFFECT` | `NOT_RUN` |
| `HG-AT-036` | `E1-X` | Validar rejeição de `evidence_origin` diferente de `SYNTHETIC_CONTRACT_FIXTURE_NOT_VM_EVIDENCE` ou `test_case_id` fora de `HG-AT-001..036` | `DENY` | `NO_PROTECTED_EFFECT` | `NOT_RUN` |
<!-- END: HG-ACCEPTANCE-TESTS -->

---

## 8. Travas de Status Vigentes e Bloqueios para Promoção (`HG-B01` a `HG-B10`)

### 8.1 As 9 Travas Literais de Status do Contrato Host-Guest

Enquanto todos os gates formais e evidências reproduzíveis de verificação não forem concluídos e auditados independentemente, permanecem vigentes e literais todas as **9 travas de status** abaixo:

<!-- BEGIN: HG-STATUS-LOCKS -->
| # | Chave | Trava Literal Obrigatória | Significado Normativo |
| --- | --- | --- | --- |
| 1 | `HOST_GUEST_CONTRACT` | `HOST_GUEST_CONTRACT=SPECIFIED_DRAFT` | Contrato em estado de especificação normativa preliminar, ainda não promovido nem congelado. |
| 2 | `GUEST_ATTESTATION` | `GUEST_ATTESTATION=NOT_ESTABLISHED` | Nenhuma atestação criptográfica independente de guest WSL2 foi estabelecida; proibido presumir `HARDWARE_ATTESTED`. |
| 3 | `IMPLEMENTATION` | `IMPLEMENTATION=NOT_AUTHORIZED` | Nenhuma implementação de runtime, daemon, serviço ou biblioteca operacional está autorizada por este documento. |
| 4 | `WINDOWS_DRIVER` | `WINDOWS_DRIVER=NOT_AUTHORIZED` | Criação, assinatura ou instalação de driver Windows (`.sys`) está estritamente proibida. |
| 5 | `KERNEL_MODIFICATION` | `KERNEL_MODIFICATION=NOT_AUTHORIZED` | Qualquer modificação de kernel Windows ou kernel WSL2 está estritamente proibida. |
| 6 | `TESTS` | `TESTS=NOT_RUN` | Os 36 critérios de aceitação `HG-AT-001..HG-AT-036` permanecem não executados. |
| 7 | `HOMOLOGATION` | `HOMOLOGATION=NOT_ESTABLISHED` | Nenhuma homologação técnica, operacional ou de segurança foi estabelecida. |
| 8 | `E2_PRIVILEGED_EFFECTS` | `E2_PRIVILEGED_EFFECTS=BLOCKED` | Todos os efeitos privilegiados de classe `E2` permanecem estritamente bloqueados. |
| 9 | `FREEZE` | `FREEZE=NOT_AUTHORIZED` | Congelamento (*freeze*) do contrato ou promoção para baseline imutável está bloqueado. |
<!-- END: HG-STATUS-LOCKS -->

### 8.2 Travas Literais Adicionais do Ambiente Alvo e Evidência de VM (`ARKHE-WIN11-WSL2-E1-001`)

| Chave de Trava | Valor Obrigatório Atual | Significado Normativo |
| --- | --- | --- |
| `E1_G_BINARY_HASHES` | `E1_G_BINARY_HASHES=HASH_PENDING` | Nenhum hash SHA-256 de binário `E1-G` foi gerado ou aprovado ainda. |
| `ENVIRONMENT_INSTALLED` | `ENVIRONMENT_INSTALLED=NOT_VERIFIED` | Ambiente `ARKHE-WIN11-WSL2-E1-001` não foi instalado nem verificado em host real. |
| `BINARY_MANIFEST` | `BINARY_MANIFEST=NOT_GENERATED` | Manifesto de 13 campos ainda não foi gerado a partir da imagem congelada. |
| `E1_PRODUCTION` | `E1_PRODUCTION=NOT_AUTHORIZED` | Uso operacional em produção para superfície E1 está proibido. |
| `VM_EVIDENCE` | `VM_EVIDENCE=NOT_COLLECTED` | Nenhuma evidência empírica de execução em VM/host Windows 11 + WSL2 foi coletada. |
| `SYNTHETIC_FIXTURE_STATUS` | `SYNTHETIC_FIXTURE_STATUS=SYNTHETIC_CONTRACT_FIXTURE_NOT_VM_EVIDENCE` | Fixtures sintéticas de schema não constituem evidência de execução em VM real. |

### 8.3 Plano Sequencial de Artefatos (`<= 2` Arquivos Novos por PR)

Para oferecer contrato executável Draft 2020-12 desde o primeiro ciclo respeitando o orçamento máximo de `<= 2` arquivos novos por PR:

1. **PR 1 — Contrato + Schema:**
   - `docs/contracts/ARKHE-WINDOWS11-HOST-GUEST-CONTRACT-v0.3.md`
   - `docs/contracts/windows11-host-guest-oracle-v0.3.schema.json`
2. **PR 2 — Fixtures Sintéticas + Teste Consumidor Fail-Closed:**
   - `docs/contracts/fixtures/windows11-host-guest-oracle-fixtures-v0.3.json` (fixtures positivas/negativas sintéticas marcadas como `SYNTHETIC_CONTRACT_FIXTURE_NOT_VM_EVIDENCE`)
   - `tests/test_windows11_host_guest_contract.py` (validação *fail-closed* do contrato Markdown e do schema JSON via `Draft202012Validator`)

### 8.4 Os 10 Bloqueios Explícitos para Promoção (`HG-B01` a `HG-B10`)

<!-- BEGIN: HG-PROMOTION-BLOCKERS -->
| ID | Bloqueio | Trava Associada | Condição de Remoção Obrigatória | Status |
| --- | --- | --- | --- | --- |
| `HG-B01` | PR 2 (fixtures sintéticas + teste consumidor `Draft202012Validator`) ainda não integrado | `TESTS=NOT_RUN` | Integrar `windows11-host-guest-oracle-fixtures-v0.3.json` e `tests/test_windows11_host_guest_contract.py` em CI verde. | `BLOCKED` |
| `HG-B02` | Ambiente alvo `ARKHE-WIN11-WSL2-E1-001` não instalado nem auditado | `ENVIRONMENT_INSTALLED=NOT_VERIFIED` | Provisionar host Windows 11 `26H2` (`>= 26300.10253`, `PRO_OR_ENTERPRISE`), WSL 2 `3.1.0`, kernel `6.18.58.1`, Ubuntu `24.04.5 LTS Noble Numbat` (`ArkheExec`) e gerar o lock assinado. | `BLOCKED` |
| `HG-B03` | `/etc/wsl.conf` e `network_profile=DISABLED` não verificados em runtime | `ENVIRONMENT_INSTALLED=NOT_VERIFIED` | Comprovar em evidência reproduzível as 6 diretivas de `/etc/wsl.conf` e ausência de conectividade de rede no guest. | `BLOCKED` |
| `HG-B04` | Digests SHA-256 dos binários `G-001..G-008` pendentes | `E1_G_BINARY_HASHES=HASH_PENDING` | Extrair hashes SHA-256 reais da imagem guest congelada e aprová-los em revisão independente. | `BLOCKED` |
| `HG-B05` | Manifesto de binários `E1-G` (13 campos) não gerado nem assinado | `BINARY_MANIFEST=NOT_GENERATED` | Gerar, validar em schema fechado e assinar o manifesto completo vinculado à imagem `ArkheExec`. | `BLOCKED` |
| `HG-B06` | Implementação de controladores `E1-G`, `E1-H` e `E1-X` não autorizada | `IMPLEMENTATION=NOT_AUTHORIZED` | Fechar `HG-B01..HG-B05` e aprovar revisão arquitetural formal antes de autorizar código de produção. | `BLOCKED` |
| `HG-B07` | Evidência real em VM para `HG-AT-001..HG-AT-036` não coletada | `VM_EVIDENCE=NOT_COLLECTED` | Executar todos os 36 critérios em bancada real isolada com trilha auditável e zero violações de `DENY ∨ INDETERMINATE ⇒ NoProtectedEffect`. | `BLOCKED` |
| `HG-B08` | Homologação independente de segurança e anti-TOCTOU não estabelecida | `HOMOLOGATION=NOT_ESTABLISHED` | Concluir auditoria independente de `E1-H` (sem elevação/shell), `E1-X` (TOCTOU/quarentena) e limites explícitos de isolamento WSL2. | `BLOCKED` |
| `HG-B09` | Promoção para produção E1 e efeitos privilegiados E2 bloqueados | `E1_PRODUCTION=NOT_AUTHORIZED` / `E2_PRIVILEGED_EFFECTS=BLOCKED` | Exige homologação formal completa para E1; efeitos E2 permanecem fora deste contrato e bloqueados. | `BLOCKED` |
| `HG-B10` | Congelamento (*freeze*) do contrato não autorizado | `FREEZE=NOT_AUTHORIZED` | Somente após encerramento auditável de `HG-B01..HG-B09` e assinatura final de release. | `BLOCKED` |
<!-- END: HG-PROMOTION-BLOCKERS -->
