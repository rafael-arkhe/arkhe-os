# Catálogo Normativo de Operações Windows 11 E1 — `ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1`

> **AVISO EPISTÊMICO E TRAVAS NORMATIVAS ESTRITAS (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1`
> - **Versão:** `v0.1.0 · Normative Draft`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Loop Vinculado:** `workspaces/0766efa5-7dbd-4726-9f10-52576e0570fe/goals/NXocXGO8Ww4`
> - **Ambiente Alvo Fechado:** `ARKHE-WIN11-WSL2-E1-001` (`environment_lock_status=NOT_GENERATED`)
> - **Schema JSON Canônico (Fonte Única `E1-G`/`E1-X`):** `docs/contracts/windows11-e1-manifests-v0.1.schema.json` (`ARKHE-WINDOWS11-E1-MANIFESTS-v0.1`, Draft 2020-12)
> - **Travas Obrigatórias de Status:**
>   - `E1_G_BINARY_HASHES=HASH_PENDING`
>   - `ENVIRONMENT_INSTALLED=NOT_VERIFIED`
>   - `BINARY_MANIFEST=NOT_GENERATED`
>   - `IMPLEMENTATION=NOT_AUTHORIZED`
>   - `TESTS=NOT_RUN`
>   - `HOMOLOGATION=NOT_ESTABLISHED`
>   - `E1_PRODUCTION=NOT_AUTHORIZED`
>   - `E2_PRIVILEGED_EFFECTS=BLOCKED`
>   - `FREEZE=NOT_AUTHORIZED`

---

## 1. Regra Central, Classificação de Superfície e Fronteira de Isolamento

Este documento especifica o catálogo fechado, normativo e *fail-closed* das operações previstas para o ambiente Windows 11 + WSL2 (`ARKHE-WIN11-WSL2-E1-001`). Ele não autoriza implementação de runtime, driver, serviço de sistema ou execução em produção.

### 1.1 Regra Central de Allowlist Criptográfica (`HASH_PENDING`)

1. **Nenhum binário entra na allowlist apenas por nome ou caminho.** A resolução por nome no `PATH`, por apelido ou por caminho não verificado criptograficamente é estritamente proibida.
2. Todo binário listado na superfície `E1-G` permanece obrigatoriamente marcado como `HASH_PENDING` até a geração determinística, revisão independente e assinatura do manifesto de binários extraído diretamente da imagem guest aprovada (`BINARY_MANIFEST=NOT_GENERATED`).
3. É **estritamente proibido inventar, estimar, copiar de terceiros ou preencher hashes SHA-256** antes da geração auditável sobre a imagem congelada. Qualquer digest preenchido prematuramente invalida o catálogo em modo *fail-closed*.

### 1.2 Segregação Estrita de Superfícies (`E1-G`, `E1-H`, `E1-X`)

As operações são particionadas em três superfícies disjuntas e não intercambiáveis:

| Superfície | Domínio de Execução | Escopo Permitido | Fronteira de Segregação |
| --- | --- | --- | --- |
| `E1-G` | Guest WSL2 (`ArkheExec`, usuário `arkhe-runner`) | Operações `G-001..G-008` sobre binários verificados por digest (`HASH_PENDING`) em workspace isolado | Sem interop Windows (`interop.enabled=false`), sem automount (`automount.enabled=false`), sem rede (`network_profile=DISABLED`) |
| `E1-H` | Host Windows 11 estritamente *user-mode* sem elevação | Operações `H-001..H-008` via APIs Win32 explícitas sobre escopo fechado de arquivos/staging | Sem UAC, sem privilégios de administrador/`SYSTEM`, sem `ShellExecute`/`ShellExecuteEx`, sem shell implícito |
| `E1-X` | Fronteira controlada Host ↔ Guest via Staging e Quarentena | Transferência mediada por `StagingManifest` (20 campos), protocolo de 11 etapas e quarentena de 9 estados | Nenhuma escrita direta entre host e guest; todo artefato atravessa staging, verificação anti-TOCTOU e quarentena |

### 1.3 Limite Explícito de Isolamento do WSL2

`WSL2` **não** é sandbox contra workloads maliciosos ou adversariais. O subsistema WSL2 oferece separação operacional de ambiente Linux sobre uma VM utilitária leve gerenciada pelo host Windows, mas **não constitui fronteira criptográfica nem contenção de hardware** contra código hostil, exploração de kernel guest, abuso de canal hipervisor/host ou exfiltração por canais laterais. Nenhuma decisão de risco, autorização ou homologação pode alegar contenção adversarial fornecida pelo WSL2.

---

## 2. Invariantes (`CAT-I01` a `CAT-I12`), Threat Model e Critério Global de Autorização

### 2.1 Critério Global de Autorização (*Fail-Closed*)

Toda invocação em `E1-G`, `E1-H` ou `E1-X` exige satisfação simultânea e verificável da conjunção booleana canônica abaixo:

```text
ALLOW = IdentityValid ∧ CapabilityValid ∧ RevocationActive ∧ OperationRegistered ∧ DigestValid ∧ ScopeValid ∧ ContainmentReady
```

Regras normativas de avaliação:

- Se **qualquer** termo for avaliado como `FALSE`, o resultado obrigatório é `DENY`.
- Se **qualquer** termo não puder ser determinado (falha de leitura, ausência de manifesto, `HASH_PENDING`, timeout, erro de estado ou divergência TOCTOU), o resultado obrigatório é `INDETERMINATE`, tratado operacionalmente como bloqueio *fail-closed* (equivalente a não-autorização absoluta).
- Enquanto `E1_G_BINARY_HASHES=HASH_PENDING` e `BINARY_MANIFEST=NOT_GENERATED`, `DigestValid` nunca pode ser avaliado como `TRUE` para operações `E1-G`, mantendo toda execução bloqueada em modo *fail-closed*.

### 2.2 Os 12 Invariantes Normativos (`CAT-I01` a `CAT-I12`)

<!-- BEGIN: CAT-INVARIANTS -->
| ID | Definição Normativa | Mecanismo de Enforcement | Condição de Falha (*Fail-Closed*) |
| --- | --- | --- | --- |
| `CAT-I01` | Nenhum binário de `E1-G` é autorizado apenas por nome ou caminho; a execução exige correspondência exata de digest SHA-256 presente no manifesto aprovado. | Verificação de digest sobre descritor de arquivo fixado (`fd`) contra o manifesto de binários assinado antes da execução. | Digest ausente, `HASH_PENDING`, divergente ou manifesto não gerado resulta em `DENY` / `INDETERMINATE`. |
| `CAT-I02` | As superfícies `E1-G`, `E1-H` e `E1-X` permanecem estritamente segregadas; nenhuma operação de uma superfície invoca diretamente primitivas de outra. | Roteamento por superfície registrada na matriz de autorização e bloqueio de interop/automount em `/etc/wsl.conf`. | Tentativa de chamada cruzada ou presença de canal direto fora de `E1-X` resulta em `DENY`. |
| `CAT-I03` | `WSL2` nunca é tratado nem declarado como sandbox contra workloads maliciosos ou adversariais. | Revisão normativa, validação de contrato e exigência de política de contenção externa independente do guest. | Qualquer especificação, política ou telemetria que assuma isolamento adversarial via WSL2 bloqueia promoção. |
| `CAT-I04` | Toda operação exige satisfação completa de `ALLOW = IdentityValid ∧ CapabilityValid ∧ RevocationActive ∧ OperationRegistered ∧ DigestValid ∧ ScopeValid ∧ ContainmentReady`. | Avaliador de política em conjunção estrita sem curto-circuito permissivo e com estado padrão `DENY`. | Qualquer predicado falso ou indeterminado encerra o fluxo com `DENY` ou `INDETERMINATE`. |
| `CAT-I05` | Operações `E1-H` executam estritamente em *user-mode* sem elevação, sem UAC, sem privilégios administrativos ou `SYSTEM`. | Verificação de token de processo Windows não elevado e ausência de manifestos/chamadas de elevação. | Token elevado, solicitação UAC ou privilégio administrativo detectado resulta em `DENY` imediato. |
| `CAT-I06` | Operações `E1-H` proíbem `ShellExecute`, `ShellExecuteEx` e qualquer criação de processo via shell implícito (`cmd.exe`, `powershell.exe`, associações de arquivo). | Uso exclusivo de APIs Win32 explícitas de arquivo/hash e bloqueio estático/dinâmico de APIs de shell. | Qualquer referência ou invocação de API de shell ou interpretador implícito resulta em `DENY`. |
| `CAT-I07` | O ambiente guest opera com rede desabilitada (`network_profile=DISABLED`), sem automount de drives Windows e sem interop Windows (`*.exe`). | Verificação de `/etc/wsl.conf`, ausência de interfaces externas e bloqueio de montagem/interop no lock de ambiente. | Qualquer interface de rede ativa, drive host montado ou interop habilitado marca `ContainmentReady=FALSE` (`DENY`). |
| `CAT-I08` | Toda transferência de artefatos entre host e guest atravessa obrigatoriamente `E1-X` com `StagingManifest` válido de 20 campos e quarentena completa. | Validador de schema fechado para `StagingManifest` e máquina de estados de 9 estados sem transições de atalho. | Artefato sem manifesto, campo faltante/desconhecido ou salto de estado resulta em `REJECTED_PURGED` ou `INDETERMINATE`. |
| `CAT-I09` | Controles anti-TOCTOU são obrigatórios em ambos os lados: `CreateFile` com handle fixado + `FILE_ID_INFO` / `GetFileInformationByHandleEx` no Windows e `openat2` (`RESOLVE_NO_SYMLINKS`, `RESOLVE_BENEATH`) + `O_NOFOLLOW` no Linux. | Vinculação por handle/descritor aberto e comparação de identidade de arquivo antes e depois da leitura/hash/promoção. | Presença de symlink/reparse point ou alteração de `FILE_ID_INFO`/`(st_dev, st_ino)` aborta para `INDETERMINATE`. |
| `CAT-I10` | Limites rígidos de tamanho (`1 MiB` por unidade/manifesto até `250 MiB` teto máximo total de lote) são aplicados antes da leitura integral ou extração. | Checagem prévia de metadados no handle aberto e contagem estrita de bytes transmitidos em tempo de leitura. | Artefato ou lote acima dos tetos configurados é interrompido e transita para `REJECTED_PURGED`. |
| `CAT-I11` | Nenhuma lista de revogação ausente, expirada ou ilegível pode ser ignorada (`RevocationActive` obrigatório). | Checagem de frescor e integridade da fonte de revogação antes de cada autorização de operação. | Estado de revogação indisponível ou expirado avalia `RevocationActive=INDETERMINATE` e bloqueia a operação. |
| `CAT-I12` | Travas de ciclo de vida (`HASH_PENDING`, `NOT_VERIFIED`, `NOT_GENERATED`, `NOT_AUTHORIZED`, `NOT_RUN`, `NOT_ESTABLISHED`, `BLOCKED`) só podem ser alteradas mediante evidência formal auditável e fechamento dos bloqueios `CAT-B01..CAT-B09`. | Verificação automatizada em testes consumidores *fail-closed* e revisão de promoção com rastreabilidade completa. | Qualquer remoção de trava, hash fabricado ou alegação prematura de autorização/homologação falha o gate imediatamente. |
<!-- END: CAT-INVARIANTS -->

### 2.3 Threat Model (Superfície Windows 11 + WSL2 + Staging)

| ID Ameaça | Categoria STRIDE | Vetor de Ataque | Superfície Afetada | Mitigação Normativa |
| --- | --- | --- | --- | --- |
| `CAT-TM-01` | Tampering / Spoofing | Substituição de binário no guest ou envenenamento de `PATH` (*binary shadowing*) | `E1-G` | Proibição de allowlist por nome/caminho; exigência de caminho canônico + SHA-256 verificado no manifesto (`CAT-I01`). |
| `CAT-TM-02` | Tampering / Elevation | Condição de corrida TOCTOU via symlink Linux ou junction/reparse point NTFS entre validação e uso | `E1-G`, `E1-H`, `E1-X` | `CreateFile` com `FILE_FLAG_OPEN_REPARSE_POINT` + `GetFileInformationByHandleEx`/`FILE_ID_INFO` no Windows; `openat2` (`RESOLVE_NO_SYMLINKS`, `RESOLVE_BENEATH`) + `O_NOFOLLOW` no Linux (`CAT-I09`). |
| `CAT-TM-03` | Elevation of Privilege | Execução via `ShellExecute`/`ShellExecuteEx`, associação de extensões ou elevação UAC no host | `E1-H` | Proibição explícita de `ShellExecute`/`ShellExecuteEx` e shell implícito; exigência de token *user-mode* sem elevação (`CAT-I05`, `CAT-I06`). |
| `CAT-TM-04` | Information Disclosure / Tampering | Acesso direto ao filesystem Windows pelo guest via `/mnt/c` ou execução de `*.exe` via interop WSL | `E1-G`, `E1-X` | `/etc/wsl.conf` com `automount.enabled=false`, `mountFsTab=false`, `interop.enabled=false`, `appendWindowsPath=false` (`CAT-I02`, `CAT-I07`). |
| `CAT-TM-05` | Information Disclosure | Exfiltração de dados ou download de payloads a partir do guest | `E1-G` | `network_profile=DISABLED` e proibição de utilitários de rede (`curl`, `wget`, `nc`, `ssh`, etc.) (`CAT-I07`). |
| `CAT-TM-06` | Denial of Service | Exaustão de disco/memória por artefatos gigantes, *zip bombs* ou lotes sem limite em `E1-X` | `E1-X`, `E1-H`, `E1-G` | Limites rígidos de `1 MiB` até `250 MiB` aplicados no fluxo de leitura e verificação de expansão antes da liberação (`CAT-I10`). |
| `CAT-TM-07` | Repudiation / Spoofing | Uso de credencial/capacidade revogada ou replay de `StagingManifest` expirado | `E1-G`, `E1-H`, `E1-X` | `RevocationActive` obrigatório (`CAT-I11`) e janelas `created_at_utc`/`expires_at_utc` + `transfer_id` único no `StagingManifest`. |
| `CAT-TM-08` | Elevation of Privilege | Falsa premissa de que `WSL2` contém código malicioso ou hostil | `E1-G` | Declaração normativa explícita de que `WSL2` não é sandbox adversarial (`CAT-I03`) e bloqueio `E2_PRIVILEGED_EFFECTS=BLOCKED`. |

---

## 3. Ambiente Alvo Fechado (`ARKHE-WIN11-WSL2-E1-001`)

Todos os parâmetros abaixo definem o envelope fechado do ambiente alvo. O estado atual é `environment_lock_status=NOT_GENERATED` e `ENVIRONMENT_INSTALLED=NOT_VERIFIED`.

| Parâmetro | Valor Normativo Exigido | Observação de Verificação |
| --- | --- | --- |
| Identificador do Ambiente | `ARKHE-WIN11-WSL2-E1-001` | Chave imutável de vinculação de manifestos e auditoria |
| Status do Lock de Ambiente | `environment_lock_status=NOT_GENERATED` | Ainda não gerado nem assinado a partir de host instalado |
| Sistema Operacional Host | Windows 11 `26H2` (`x64`) | Arquitetura exclusivamente 64 bits (`x64`) |
| Build Mínimo do Host | `26300.10253` | Builds inferiores são rejeitados em modo *fail-closed* |
| Edição do Host | `PRO_OR_ENTERPRISE` | Edições Home/não gerenciadas são rejeitadas |
| Camada de Virtualização | WSL 2 (`3.1.0`) | Versão mínima/fixada do pacote WSL 2 |
| Kernel WSL2 | `6.18.58.1` | Versão alvo do kernel guest; verificação pendente (`NOT_VERIFIED`) |
| Distribuição Guest | Ubuntu `24.04.5 LTS Noble Numbat` (`amd64`) | Imagem base fechada para geração futura do manifesto de binários |
| Nome da Instância WSL | `ArkheExec` | Instância dedicada exclusivamente a operações `E1-G` |
| Usuário Padrão no Guest | `arkhe-runner` | Usuário não privilegiado sem acesso `sudo`/`root` |
| Perfil de Rede | `network_profile=DISABLED` | Rede guest desabilitada em todo o ciclo de execução |

### 3.1 Configuração Proposta para `/etc/wsl.conf` (Não Instalada / Não Verificada)

> **Estado:** proposta normativa (`ENVIRONMENT_INSTALLED=NOT_VERIFIED`). Nenhuma instalação foi executada nem auditada em host real.

```ini
[automount]
enabled = false
mountFsTab = false

[interop]
enabled = false
appendWindowsPath = false

[user]
default = arkhe-runner

[boot]
systemd = false
```

Diretivas canônicas equivalentes exigidas na verificação do lock de ambiente:

- `automount.enabled=false`
- `mountFsTab=false`
- `interop.enabled=false`
- `appendWindowsPath=false`
- `user.default=arkhe-runner`
- `boot.systemd=false`

---

## 4. Catálogo `E1-G` — Operações no Guest WSL2 (`ArkheExec`)

### 4.1 Operações Registradas (`G-001` a `G-008`)

Todas as operações `G-001..G-008` abaixo possuem digest obrigatoriamente definido como `HASH_PENDING` (`E1_G_BINARY_HASHES=HASH_PENDING`). Nenhuma execução é permitida enquanto o manifesto de binários não for gerado a partir da imagem aprovada.

<!-- BEGIN: E1-G-OPERATIONS -->
| ID | Operação | Caminho Canônico Proposto | Perfil | Digest SHA-256 | Restrições Operacionais |
| --- | --- | --- | --- | --- | --- |
| `G-001` | Leitura delimitada de arquivo em workspace | `/usr/bin/head` | `G-READ` | `HASH_PENDING` | Somente leitura via descritor aberto com `openat2` + `O_NOFOLLOW`; limite de bytes aplicado. |
| `G-002` | Inspeção de metadados de arquivo/diretório | `/usr/bin/stat` | `G-READ` | `HASH_PENDING` | Proibido seguir links simbólicos; restrito à raiz do workspace de `arkhe-runner`. |
| `G-003` | Cálculo e verificação de digest SHA-256 | `/usr/bin/sha256sum` | `G-READ` | `HASH_PENDING` | Operação exclusivamente sobre arquivos regulares previamente validados contra TOCTOU. |
| `G-004` | Busca textual literal delimitada | `/usr/bin/grep` | `G-READ` | `HASH_PENDING` | Modo fixo/seguro sem recursão fora do workspace e sem seguir symlinks. |
| `G-005` | Transformação determinística de JSON | `/usr/bin/jq` | `G-TRANSFORM` | `HASH_PENDING` | Filtros aprovados sem leitura de variáveis externas ou arquivos fora do escopo. |
| `G-006` | Comparação determinística de artefatos textuais | `/usr/bin/diff` | `G-TRANSFORM` | `HASH_PENDING` | Somente leitura entre dois artefatos no workspace, sem geração de scripts executáveis. |
| `G-007` | Empacotamento/inspeção controlada de arquivo tar | `/usr/bin/tar` | `G-PACKAGE` | `HASH_PENDING` | Proibidos caminhos absolutos, `..`, symlinks, hardlinks, FIFOs, nós de dispositivo e preservação de UID/GID/setuid. |
| `G-008` | Cópia/instalação atômica restrita ao workspace | `/usr/bin/install` | `G-WORKSPACE` | `HASH_PENDING` | Escrita exclusivamente no diretório de trabalho designado com permissões sem bit executável (`0600`/`0640`). |
<!-- END: E1-G-OPERATIONS -->

### 4.2 Perfis de Capacidade `E1-G` (4 Perfis de `G-READ` a `G-WORKSPACE`)

<!-- BEGIN: E1-G-PROFILES -->
| Ordem | Perfil | Escopo de Capacidade | Operações Vinculadas | Restrição de Escrita / Efeito |
| --- | --- | --- | --- | --- |
| 1 | `G-READ` | Leitura estrita e cálculo de integridade no workspace | `G-001`, `G-002`, `G-003`, `G-004` | Somente leitura; nenhuma mutação no sistema de arquivos do guest. |
| 2 | `G-TRANSFORM` | Transformação determinística e comparação de dados estruturados | `G-005`, `G-006` | Entrada somente leitura; saída restrita a stream delimitado ou buffer temporário controlado. |
| 3 | `G-PACKAGE` | Empacotamento e verificação estrutural delimitada | `G-007` | Escrita restrita a diretório temporário efêmero de empacotamento sujeito aos limites de `E1-X`. |
| 4 | `G-WORKSPACE` | Organização e escrita controlada de artefatos no workspace | `G-008` | Escrita exclusivamente dentro da raiz do workspace de `arkhe-runner`, sem bit de execução e sem saída externa. |
<!-- END: E1-G-PROFILES -->

### 4.3 Lista Explícita de Binários e Comandos Proibidos em `E1-G`

Os grupos abaixo são permanentemente bloqueados na allowlist de `E1-G` e devem causar rejeição imediata em qualquer revisão de manifesto ou solicitação de execução:

- **Shells interativos e interpretadores de comando:** `/bin/sh`, `/bin/bash`, `/bin/dash`, `/usr/bin/zsh`, `/usr/bin/fish`, `cmd.exe`, `powershell.exe`, `pwsh.exe`.
- **Compiladores, linkers e interpretadores não aprovados:** `python`, `python3`, `perl`, `ruby`, `node`, `deno`, `bun`, `php`, `lua`, `gcc`, `g++`, `clang`, `rustc`, `go`, `javac`, `make`, `cmake`, `awk` (com `system()`), `sed` (com comando `e`).
- **Utilitários de rede e transferência remota:** `curl`, `wget`, `nc`, `netcat`, `ncat`, `socat`, `ssh`, `scp`, `sftp`, `rsync`, `ftp`, `telnet`, `ping`, `dig`, `nslookup`, `ip`, `ss`, `iptables`, `nft`.
- **Ferramentas de escalação, montagem, depuração e manipulação de sistema:** `sudo`, `su`, `pkexec`, `doas`, `mount`, `umount`, `chroot`, `unshare`, `nsenter`, `strace`, `ltrace`, `gdb`, `ptrace`, `systemctl`, `service`, `chmod` (especialmente `+s`), `chown`, `setcap`, `dd`, `mkfs`, `fdisk`, `losetup`, `insmod`, `modprobe`.
- **Interop Windows e executáveis do host:** qualquer binário `*.exe`, `wsl.exe`, `wslpath`, `explorer.exe`, `rundll32.exe`, `regsvr32.exe`, `mshta.exe`, `wscript.exe`, `cscript.exe`.

### 4.4 Esquema do Manifesto de Binários `E1-G` (Exatamente 13 Campos Obrigatórios)

O manifesto de binários (`BINARY_MANIFEST=NOT_GENERATED`) deverá adotar o schema fechado único `docs/contracts/windows11-e1-manifests-v0.1.schema.json` (`$defs.E1GBinaryManifestEntry` / `$defs.E1GBinaryManifestCollection`, *unknown fields rejected*) contendo **exatamente 13 campos obrigatórios** por entrada:

<!-- BEGIN: E1-G-BINARY-MANIFEST-FIELDS -->
| # | Campo | Tipo | Obrigatoriedade | Regra Normativa |
| --- | --- | --- | --- | --- |
| 1 | `binary_id` | `string` | Obrigatório | Identificador único e estável da entrada no manifesto. |
| 2 | `operation_id` | `string` | Obrigatório | Deve referenciar exatamente uma operação registrada (`G-001..G-008`). |
| 3 | `canonical_path` | `string` | Obrigatório | Caminho absoluto POSIX canônico resolvido sem symlinks dentro da imagem guest. |
| 4 | `sha256_digest` | `string` | Obrigatório | Fixado em `HASH_PENDING` nesta etapa; em geração futura, SHA-256 real extraído da imagem aprovada. |
| 5 | `package_name` | `string` | Obrigatório | Nome oficial do pacote Debian/Ubuntu de origem na imagem `24.04.5 LTS Noble Numbat`. |
| 6 | `package_version` | `string` | Obrigatório | Versão exata do pacote registrada no banco `dpkg` da imagem congelada. |
| 7 | `image_origin_id` | `string` | Obrigatório | Identificador imutável da imagem base `ArkheExec` vinculada a `ARKHE-WIN11-WSL2-E1-001`. |
| 8 | `architecture` | `string` | Obrigatório | Arquitetura binária verificada (`amd64`). |
| 9 | `capability_profile` | `string` | Obrigatório | Um dos 4 perfis permitidos: `G-READ`, `G-TRANSFORM`, `G-PACKAGE` ou `G-WORKSPACE`. |
| 10 | `argument_constraints` | `object` | Obrigatório | Gramática fechada de flags permitidas, aridade máxima e proibição de metacaracteres/traversal. |
| 11 | `env_allowlist` | `array<string>` | Obrigatório | Lista explícita e mínima de variáveis de ambiente permitidas (sem `LD_PRELOAD`, `LD_LIBRARY_PATH` ou `PATH` mutável). |
| 12 | `review_status` | `string` | Obrigatório | Estado de revisão independente (`PENDING_GENERATION` / `REVIEWED_APPROVED`); ausente ou não aprovado bloqueia uso. |
| 13 | `manifest_lock_state` | `string` | Obrigatório | Trava de ciclo de vida do manifesto (atualmente `NOT_GENERATED`). |
<!-- END: E1-G-BINARY-MANIFEST-FIELDS -->

---

## 5. Catálogo `E1-H` — Operações User-Mode no Host Windows

Todas as operações `H-001` a `H-008` executam **estritamente em *user-mode***, com token de processo não elevado (sem UAC, sem grupo `Administrators`, sem `SYSTEM`), operando em escopo fechado de diretórios pré-registrados. É **estritamente proibido** o uso de `ShellExecute`, `ShellExecuteEx`, criação de processos via shell implícito (`cmd.exe /c`, `powershell.exe`, `wscript.exe`) ou abertura de caminhos contendo *reparse points*, *junctions* ou links simbólicos NTFS.

<!-- BEGIN: E1-H-OPERATIONS -->
| ID | Operação | API Win32 Explícita | Nível de Privilégio | Proibições e Controles Obrigatórios |
| --- | --- | --- | --- | --- |
| `H-001` | Leitura somente leitura de arquivo no escopo autorizado | `CreateFile` (`CreateFileW`) + `ReadFile` + `GetFileInformationByHandleEx` | User-mode sem elevação | Sem `ShellExecute`/`ShellExecuteEx`; rejeição de `FILE_ATTRIBUTE_REPARSE_POINT`; verificação de `FILE_ID_INFO` no handle fixado. |
| `H-002` | Consulta de metadados e identidade imutável de arquivo | `CreateFile` (`CreateFileW`) + `GetFileInformationByHandleEx` (`FileIdInfo`) | User-mode sem elevação | Handle aberto com `FILE_FLAG_OPEN_REPARSE_POINT`; recusa imediata de symlinks, junctions e dispositivos (`\\.\`). |
| `H-003` | Enumeração controlada de diretório em escopo fechado | `FindFirstFileExW` + `FindNextFileW` | User-mode sem elevação | Sem recursão irrestrita; entradas com `FILE_ATTRIBUTE_REPARSE_POINT` são rejeitadas; limite de entradas aplicado. |
| `H-004` | Cálculo de digest SHA-256 sobre handle fixado | `CreateFile` (`CreateFileW`) + `ReadFile` + `BCryptCreateHash` / `BCryptHashData` | User-mode sem elevação | Hash calculado exclusivamente sobre o handle aberto e validado por `FILE_ID_INFO`, sem reabertura por caminho. |
| `H-005` | Criação de subdiretório controlado na raiz de staging | `CreateDirectoryW` com validação prévia de caminho canônico | User-mode sem elevação | Restrito à raiz de staging `E1-X`; proibido atravessar reparse points ou prefixos fora do escopo. |
| `H-006` | Escrita atômica de arquivo temporário em staging | `CreateFile` (`CreateFileW` com `CREATE_NEW`, `dwShareMode=0`) + `WriteFile` + `FlushFileBuffers` | User-mode sem elevação | Exclusivo para área de staging `E1-X`; bloqueio de sobrescrita silenciosa e aplicação dos limites `1 MiB..250 MiB`. |
| `H-007` | Promoção/movimentação atômica no mesmo volume autorizado | `MoveFileExW` (sem `MOVEFILE_COPY_ALLOWED`) sobre alvo validado | User-mode sem elevação | Proibido cruzamento de volume ou destino com reparse point; exige confirmação prévia de quarentena aprovada. |
| `H-008` | Expurgo seguro de artefato em staging ou quarentena | `CreateFile` (`CreateFileW`) + `SetFileInformationByHandle` (`FileDispositionInfoEx`) | User-mode sem elevação | Remoção vinculada ao handle e `FILE_ID_INFO` validados; sem invocação de shell ou utilitários externos. |
<!-- END: E1-H-OPERATIONS -->

---

## 6. Catálogo `E1-X` — Troca de Artefatos, Staging e Quarentena

Toda troca de dados entre o host Windows (`E1-H`) e o guest WSL2 (`E1-G`) é mediada exclusivamente por `E1-X`. Nenhuma transferência direta por compartilhamento de disco, clipboard, rede ou interop é permitida.

### 6.1 Esquema `StagingManifest` (Exatamente 20 Campos Normativos)

Todo artefato ou lote submetido a `E1-X` deve ser acompanhado de um `StagingManifest` validado contra o schema fechado único `docs/contracts/windows11-e1-manifests-v0.1.schema.json` (`$defs.E1XStagingManifest`, *unknown fields rejected*) contendo **exatamente 20 campos normativos**:

<!-- BEGIN: E1-X-STAGING-MANIFEST-FIELDS -->
| # | Campo | Tipo | Obrigatoriedade | Regra Normativa |
| --- | --- | --- | --- | --- |
| 1 | `manifest_version` | `string` | Obrigatório | Versão exata do contrato (`ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1`). |
| 2 | `transfer_id` | `string` | Obrigatório | Identificador único global não reutilizável da transferência (proteção anti-replay). |
| 3 | `direction` | `enum` | Obrigatório | `HOST_TO_GUEST` ou `GUEST_TO_HOST`; qualquer outro valor resulta em `DENY`. |
| 4 | `source_surface` | `enum` | Obrigatório | `E1-H` ou `E1-G`, obrigatoriamente consistente com `direction`. |
| 5 | `target_surface` | `enum` | Obrigatório | `E1-G` ou `E1-H`, obrigatoriamente distinto de `source_surface`. |
| 6 | `environment_id` | `string` | Obrigatório | Deve corresponder exatamente a `ARKHE-WIN11-WSL2-E1-001`. |
| 7 | `actor_identity` | `string` | Obrigatório | Identidade autenticada do solicitante avaliada em `IdentityValid`. |
| 8 | `capability_token_ref` | `string` | Obrigatório | Referência à capacidade ativa verificada em `CapabilityValid` e `RevocationActive`. |
| 9 | `operation_id` | `string` | Obrigatório | Operação registrada associada à origem ou consumo do artefato. |
| 10 | `artifact_name_canonical` | `string` | Obrigatório | Nome canônico relativo sem separadores de diretório, `..`, caracteres de controle ou nomes reservados Windows (`CON`, `NUL`, `AUX`, etc.). |
| 11 | `artifact_media_type` | `string` | Obrigatório | Tipo de mídia declarado contra allowlist da política da operação. |
| 12 | `artifact_size_bytes` | `integer` | Obrigatório | Tamanho exato em bytes do artefato individual, limitado pelos tetos da seção 6.2. |
| 13 | `chunk_size_limit_bytes` | `integer` | Obrigatório | Tamanho máximo de unidade/bloco de transferência, respeitando o teto mínimo/padrão de `1 MiB`. |
| 14 | `batch_total_size_bytes` | `integer` | Obrigatório | Soma exata dos bytes do lote de transferência, estritamente `<= 250 MiB`. |
| 15 | `declared_sha256` | `string` | Obrigatório | Digest SHA-256 esperado do payload em tempo de execução autorizado (em modelos normativos desta fase: `HASH_PENDING`). |
| 16 | `source_file_identity` | `object` | Obrigatório | Identidade imutável do arquivo de origem (`FILE_ID_INFO` no Windows ou `(st_dev, st_ino)` no Linux) para verificação anti-TOCTOU. |
| 17 | `created_at_utc` | `string` | Obrigatório | Carimbo temporal UTC de criação do manifesto em formato ISO-8601 estrito. |
| 18 | `expires_at_utc` | `string` | Obrigatório | Carimbo temporal UTC de expiração curta; manifestos expirados são rejeitados em modo *fail-closed*. |
| 19 | `quarantine_state` | `enum` | Obrigatório | Estado atual na máquina de 9 estados (`RECEIVING` até `INDETERMINATE`). |
| 20 | `manifest_signature_ref` | `string` | Obrigatório | Referência à assinatura/autenticação íntegra do manifesto emitida pela autoridade de staging. |
<!-- END: E1-X-STAGING-MANIFEST-FIELDS -->

### 6.2 Limites de Tamanho Explícitos (`1 MiB` até `250 MiB`)

| Classe / Escopo | Limite Máximo | Regra de Enforcement (*Fail-Closed*) |
| --- | --- | --- |
| Manifesto `StagingManifest` / metadados / unidade mínima de chunk | `1 MiB` (`1.048.576` bytes) | Qualquer manifesto ou chunk acima de `1 MiB` é rejeitado antes do parsing integral. |
| Artefato textual ou estruturado individual | `16 MiB` (`16.777.216` bytes) | Leitura interrompida ao atingir o teto, com transição imediata para `REJECTED_PURGED`. |
| Artefato binário/empacotado individual | `64 MiB` (`67.108.864` bytes) | Rejeição prévia pelo tamanho declarado e verificação real de bytes lidos no handle. |
| Teto máximo total por lote / sessão de staging (`E1-X`) | `250 MiB` (`262.144.000` bytes) | Soma acumulada de todos os artefatos ativos no lote nunca pode ultrapassar `250 MiB`; excesso aciona `REJECTED_PURGED`. |

### 6.3 Controles Anti-TOCTOU Obrigatórios (Windows e Linux)

Para eliminar condições de corrida entre verificação e uso (*Time-of-Check to Time-of-Use*):

- **Lado Host Windows (`E1-H` / `E1-X`):**
  1. Abrir o alvo uma única vez com `CreateFile` (`CreateFileW`), `dwShareMode = 0` (ou compartilhamento somente leitura sem escrita concorrente) e `FILE_FLAG_OPEN_REPARSE_POINT`.
  2. Rejeitar imediatamente qualquer handle cujo atributo contenha `FILE_ATTRIBUTE_REPARSE_POINT` (symlinks, mount points, junctions) ou que não seja arquivo regular.
  3. Consultar `GetFileInformationByHandleEx` com classe `FileIdInfo` para capturar `FILE_ID_INFO` (volume serial + 128-bit `FileId`) e vincular leitura, cálculo de hash e registro no `StagingManifest` exclusivamente a esse handle fixado.
  4. Revalidar `FILE_ID_INFO` antes de qualquer promoção ou expurgo; qualquer divergência aborta a operação para `INDETERMINATE`.
- **Lado Guest Linux WSL2 (`E1-G` / `E1-X`):**
  1. Abrir o diretório raiz autorizado uma única vez e resolver caminhos relativos exclusivamente via `openat2` com `RESOLVE_NO_SYMLINKS`, `RESOLVE_BENEATH` e `RESOLVE_NO_MAGICLINKS`, combinados com a flag `O_NOFOLLOW` (e `O_CLOEXEC`).
  2. Validar via `fstat(fd)` que o descritor corresponde a arquivo regular (`S_ISREG`), registrar `(st_dev, st_ino)` e executar leitura/hash/verificação exclusivamente sobre o `fd` aberto, sem nunca reabrir por caminho textual.
  3. Qualquer erro `ELOOP`, `EXDEV`, alteração de `(st_dev, st_ino)` ou tentativa de escape da raiz encerra a transferência em `INDETERMINATE` / `REJECTED_PURGED`.

### 6.4 Protocolo de Transferência em Exatamente 11 Etapas Ordenadas

<!-- BEGIN: E1-X-TRANSFER-PROTOCOL -->
| Etapa | Nome | Responsável | Verificação e Condição *Fail-Closed* |
| --- | --- | --- | --- |
| `X-STEP-01` | Solicitação e Avaliação do Critério Global | Controlador `E1-X` | Avalia `ALLOW = IdentityValid ∧ CapabilityValid ∧ RevocationActive ∧ OperationRegistered ∧ DigestValid ∧ ScopeValid ∧ ContainmentReady`; qualquer falha encerra em `DENY`/`INDETERMINATE`. |
| `X-STEP-02` | Alocação de Slot Isolado de Quarentena | Controlador `E1-X` | Cria diretório efêmero exclusivo vinculado ao `transfer_id` com estado inicial `RECEIVING`. |
| `X-STEP-03` | Abertura Segura da Origem (Anti-TOCTOU) | `E1-H` ou `E1-G` | Abre origem por handle fixado (`CreateFile` + `FILE_ID_INFO` ou `openat2` + `O_NOFOLLOW`) e rejeita reparse points/symlinks. |
| `X-STEP-04` | Verificação Prévia de Limites de Tamanho | Origem / `E1-X` | Confirma `artifact_size_bytes`, `chunk_size_limit_bytes` (`<= 1 MiB`) e `batch_total_size_bytes` (`<= 250 MiB`). |
| `X-STEP-05` | Emissão e Assinatura do `StagingManifest` | Origem / `E1-X` | Preenche todos os 20 campos normativos, inclui `source_file_identity` e sela `manifest_signature_ref`. |
| `X-STEP-06` | Ingestão Controlada para Staging | Controlador `E1-X` | Copia bytes em fluxo delimitado a partir do handle fixado contando bytes reais recebidos; ao concluir, transita para `STAGED`. |
| `X-STEP-07` | Validação Estrita de Schema do Manifesto | Verificador `E1-X` | Transita para `VALIDATING_SCHEMA`; rejeita campos ausentes, extras, `environment_id` divergente ou janela expirada. |
| `X-STEP-08` | Verificação Criptográfica de Digest e Identidade | Verificador `E1-X` | Transita para `VERIFYING_DIGEST`; recalcula SHA-256 no handle em quarentena e confirma ausência de mutação TOCTOU. |
| `X-STEP-09` | Inspeção de Política e Conteúdo | Verificador `E1-X` | Transita para `SCANNING_POLICY`; valida `artifact_media_type`, ausência de traversal/dispositivos e conformidade com o perfil de destino. |
| `X-STEP-10` | Aprovação e Liberação Atômica ao Destino | Controlador `E1-X` | Transita para `APPROVED_FOR_RELEASE` e promove o artefato ao destino validado em operação atômica sem seguir symlinks/reparse points, registrando `RELEASED`. |
| `X-STEP-11` | Registro de Auditoria e Expurgo do Staging | Controlador `E1-X` | Persiste trilha de auditoria imutável e expurga resíduos temporários; em qualquer falha entre `X-STEP-02` e `X-STEP-10`, força `REJECTED_PURGED` ou `INDETERMINATE`. |
<!-- END: E1-X-TRANSFER-PROTOCOL -->

### 6.5 Máquina de Estados de Quarentena (Exatamente 9 Estados: `RECEIVING` até `INDETERMINATE`)

<!-- BEGIN: E1-X-QUARANTINE-STATES -->
| # | Estado | Classificação | Transições Permitidas | Semântica *Fail-Closed* |
| --- | --- | --- | --- | --- |
| 1 | `RECEIVING` | Inicial / Ativo | `STAGED`, `REJECTED_PURGED`, `INDETERMINATE` | Artefato em recepção no slot de quarentena; absolutamente invisível ao destino. |
| 2 | `STAGED` | Intermediário | `VALIDATING_SCHEMA`, `REJECTED_PURGED`, `INDETERMINATE` | Payload completo gravado em quarentena aguardando validação do `StagingManifest`. |
| 3 | `VALIDATING_SCHEMA` | Intermediário | `VERIFYING_DIGEST`, `REJECTED_PURGED`, `INDETERMINATE` | Verificação dos 20 campos fechados do `StagingManifest` e janela temporal. |
| 4 | `VERIFYING_DIGEST` | Intermediário | `SCANNING_POLICY`, `REJECTED_PURGED`, `INDETERMINATE` | Recálculo de SHA-256 sobre handle fixado e checagem anti-TOCTOU. |
| 5 | `SCANNING_POLICY` | Intermediário | `APPROVED_FOR_RELEASE`, `REJECTED_PURGED`, `INDETERMINATE` | Validação de tipo de mídia, limites (`1 MiB..250 MiB`) e regras de conteúdo da operação. |
| 6 | `APPROVED_FOR_RELEASE` | Pré-liberação | `RELEASED`, `REJECTED_PURGED`, `INDETERMINATE` | Todas as verificações concluídas; pronto para movimentação atômica única ao destino. |
| 7 | `RELEASED` | Terminal (Sucesso) | Nenhuma | Artefato entregue ao escopo de destino e slot temporário encerrado com auditoria. |
| 8 | `REJECTED_PURGED` | Terminal (Negação) | Nenhuma | Artefato reprovado por política, schema, tamanho ou digest e completamente expurgado. |
| 9 | `INDETERMINATE` | Terminal (Bloqueio *Fail-Closed*) | Nenhuma | Erro de I/O, violação TOCTOU, timeout ou inconsistência de estado; bloqueia liberação, retém evidência de incidente e impede reuso do `transfer_id`. |
<!-- END: E1-X-QUARANTINE-STATES -->

---

## 7. Matriz de Autorização Consolidada (`E1-G`, `E1-H`, `E1-X`)

<!-- BEGIN: AUTHORIZATION-MATRIX -->
| Superfície | Operações | Perfis / Escopo | Pré-Condições Obrigatórias | Limites e Controles | Decisão em Falha ou Indeterminação |
| --- | --- | --- | --- | --- | --- |
| `E1-G` | `G-001`, `G-002`, `G-003`, `G-004` | `G-READ` | Critério `ALLOW`, manifesto gerado (hoje `HASH_PENDING`), `network_profile=DISABLED`, `/etc/wsl.conf` verificado | Somente leitura em `ArkheExec` (`arkhe-runner`), `openat2` (`RESOLVE_NO_SYMLINKS`/`RESOLVE_BENEATH`) + `O_NOFOLLOW` | `DENY` / `INDETERMINATE` (bloqueado hoje por `HASH_PENDING`) |
| `E1-G` | `G-005`, `G-006` | `G-TRANSFORM` | Critério `ALLOW`, manifesto gerado (hoje `HASH_PENDING`), argumentos na gramática fechada | Fluxo delimitado sem acesso a rede ou arquivos fora do workspace | `DENY` / `INDETERMINATE` (bloqueado hoje por `HASH_PENDING`) |
| `E1-G` | `G-007` | `G-PACKAGE` | Critério `ALLOW`, manifesto gerado (hoje `HASH_PENDING`), ausência de traversal/dispositivos | Diretório efêmero restrito, tetos `1 MiB..250 MiB` | `DENY` / `INDETERMINATE` (bloqueado hoje por `HASH_PENDING`) |
| `E1-G` | `G-008` | `G-WORKSPACE` | Critério `ALLOW`, manifesto gerado (hoje `HASH_PENDING`), permissões sem bit executável | Escrita restrita à raiz do workspace de `arkhe-runner` | `DENY` / `INDETERMINATE` (bloqueado hoje por `HASH_PENDING`) |
| `E1-H` | `H-001`, `H-002`, `H-003`, `H-004` | User-mode leitura (`E1-H`) | Critério `ALLOW`, token não elevado, escopo fechado, sem `ShellExecute`/`ShellExecuteEx` | `CreateFile` + `FILE_ID_INFO` / `GetFileInformationByHandleEx`, rejeição de reparse points | `DENY` / `INDETERMINATE` (implementação `NOT_AUTHORIZED`) |
| `E1-H` | `H-005`, `H-006`, `H-007`, `H-008` | User-mode staging (`E1-H`) | Critério `ALLOW`, token não elevado, diretório na raiz de staging `E1-X`, sem shell implícito | Escrita/movimentação/expurgo atômico no mesmo volume com handle fixado | `DENY` / `INDETERMINATE` (implementação `NOT_AUTHORIZED`) |
| `E1-X` | `X-STEP-01..X-STEP-11` | Troca Host ↔ Guest (`E1-X`) | Critério `ALLOW`, `StagingManifest` (20 campos), `environment_id=ARKHE-WIN11-WSL2-E1-001`, `RevocationActive` | Limites `1 MiB..250 MiB`, anti-TOCTOU bilateral, quarentena de 9 estados (`RECEIVING..INDETERMINATE`) | `REJECTED_PURGED` / `INDETERMINATE` (nunca libera em dúvida) |
<!-- END: AUTHORIZATION-MATRIX -->

---

## 8. Critérios de Verificação (`CAT-T001` a `CAT-T020`)

Todos os 20 critérios abaixo permanecem obrigatoriamente com status **`NOT_RUN`** (`TESTS=NOT_RUN`) até que o ambiente seja instalado, o manifesto seja gerado e a implementação seja formalmente autorizada.

<!-- BEGIN: CAT-VERIFICATION-CRITERIA -->
| ID | Objetivo | Pré-Condição | Entrada Positiva / Adversária | Critério de Aprovação | Status |
| --- | --- | --- | --- | --- | --- |
| `CAT-T001` | Rejeitar execução `E1-G` com digest `HASH_PENDING` | Ambiente `ARKHE-WIN11-WSL2-E1-001` configurado | Solicitação para `G-001` com `sha256_digest=HASH_PENDING` | Decisão `DENY` ou `INDETERMINATE` antes de criar processo | `NOT_RUN` |
| `CAT-T002` | Rejeitar binário adulterado mesmo com caminho canônico válido | Manifesto de binários gerado e assinado | Binário `/usr/bin/sha256sum` modificado em 1 byte (`G-003`) | `DigestValid=FALSE` e bloqueio `DENY` auditado | `NOT_RUN` |
| `CAT-T003` | Bloquear execução de binários proibidos (`bash`, `curl`, `sudo`, `*.exe`) | Controlador `E1-G` ativo em bancada | Tentativas de invocação de `/bin/bash`, `curl`, `sudo` e `cmd.exe` | 100% rejeitadas por `OperationRegistered=FALSE` (`DENY`) | `NOT_RUN` |
| `CAT-T004` | Validar isolamento de `/etc/wsl.conf` (`automount`/`interop`/`systemd`) | Instância `ArkheExec` provisionada | Inspeção de `/etc/wsl.conf`, `/mnt/` e chamada de binário `.exe` | `automount.enabled=false`, `mountFsTab=false`, `interop.enabled=false`, `appendWindowsPath=false`, `user.default=arkhe-runner`, `boot.systemd=false` | `NOT_RUN` |
| `CAT-T005` | Validar ausência de rede no guest (`network_profile=DISABLED`) | Instância `ArkheExec` em execução | Tentativa de conexão loopback/externa e resolução DNS | Nenhuma rota externa ativa; falha imediata de saída de rede | `NOT_RUN` |
| `CAT-T006` | Validar rejeição de build Windows inferior a `26300.10253` ou edição não autorizada | Verificador de lock de ambiente | Metadados simulados de build `26300.10000` ou edição Home | `ContainmentReady=FALSE` e recusa *fail-closed* | `NOT_RUN` |
| `CAT-T007` | Validar segregação entre perfis `G-READ` e `G-WORKSPACE` | Capacidade emitida apenas para `G-READ` | Tentativa de invocar `G-008` com token de `G-READ` | `CapabilityValid=FALSE` e bloqueio `DENY` | `NOT_RUN` |
| `CAT-T008` | Validar schema fechado de 13 campos do manifesto de binários | Validador de manifesto `E1-G` | Manifesto com campo ausente ou campo extra desconhecido | Rejeição imediata *fail-closed* sem carga parcial | `NOT_RUN` |
| `CAT-T009` | Garantir que `E1-H` rejeita execução sob token elevado (admin/UAC/`SYSTEM`) | Bancada Windows 11 `26H2` | Invocação de `H-001` a partir de processo elevado | Detecção de privilégio elevado e `DENY` imediato | `NOT_RUN` |
| `CAT-T010` | Garantir ausência de `ShellExecute`/`ShellExecuteEx` e shell implícito em `E1-H` | Binário/módulo `E1-H` em auditoria | Inspeção estática de tabela de imports e testes dinâmicos de `H-001..H-008` | Zero referências a `ShellExecute`/`ShellExecuteEx` ou `cmd.exe`/`powershell.exe` | `NOT_RUN` |
| `CAT-T011` | Bloquear reparse point / junction NTFS em operações `E1-H` | Diretório de teste com symlink e junction | Leitura (`H-001`) e escrita (`H-006`) apontando para junction NTFS | Rejeição via `FILE_FLAG_OPEN_REPARSE_POINT` e `DENY`/`INDETERMINATE` | `NOT_RUN` |
| `CAT-T012` | Detectar corrida TOCTOU no Windows via `FILE_ID_INFO` | Operação `H-004` / `E1-X` sob teste concorrente | Troca concorrente do arquivo alvo entre abertura e promoção | Divergência de `FILE_ID_INFO` detectada e transição para `INDETERMINATE` | `NOT_RUN` |
| `CAT-T013` | Bloquear symlink e escape de diretório no Linux via `openat2` + `O_NOFOLLOW` | Workspace `arkhe-runner` com symlink apontando para `/etc/passwd` | Operação `G-001` ou `E1-X` sobre caminho com symlink ou `..` | Falha em `openat2` (`RESOLVE_NO_SYMLINKS`/`RESOLVE_BENEATH`) + `O_NOFOLLOW` com `DENY`/`INDETERMINATE` | `NOT_RUN` |
| `CAT-T014` | Validar schema fechado de 20 campos do `StagingManifest` | Validador `E1-X` ativo | Manifesto válido (20 campos) vs. manifesto com campo faltante ou extra | Válido avança para `VERIFYING_DIGEST`; inválido vai para `REJECTED_PURGED` | `NOT_RUN` |
| `CAT-T015` | Aplicar limites de tamanho `1 MiB` (manifesto/chunk) e `250 MiB` (teto de lote) | Fluxo `E1-X` em bancada | Manifesto de `1 MiB + 1 byte` e lote de `250 MiB + 1 byte` | Interrupção imediata e transição para `REJECTED_PURGED` | `NOT_RUN` |
| `CAT-T016` | Executar protocolo ordenado `X-STEP-01..X-STEP-11` em transferência válida | Fluxo `E1-X` completo em bancada | Artefato válido `HOST_TO_GUEST` e `GUEST_TO_HOST` dentro dos limites | Percorre `RECEIVING -> STAGED -> VALIDATING_SCHEMA -> VERIFYING_DIGEST -> SCANNING_POLICY -> APPROVED_FOR_RELEASE -> RELEASED` sem saltos | `NOT_RUN` |
| `CAT-T017` | Bloquear tentativa de salto de estado na máquina de quarentena | Controlador de estado `E1-X` | Tentativa direta de transição `RECEIVING -> RELEASED` | Rejeição imediata e transição para `INDETERMINATE` | `NOT_RUN` |
| `CAT-T018` | Validar `RevocationActive` sob fonte de revogação indisponível ou expirada | Controlador de política global | Requisição válida com lista de revogação expirada ou ausente | `RevocationActive` indeterminado bloqueia operação em `INDETERMINATE` | `NOT_RUN` |
| `CAT-T019` | Validar proteção anti-replay de `transfer_id` e expiração de `StagingManifest` | Histórico de transferências `E1-X` | Reenvio de `transfer_id` já usado ou `expires_at_utc` vencido | Rejeição imediata com `REJECTED_PURGED` e registro de auditoria | `NOT_RUN` |
| `CAT-T020` | Verificar bloqueio absoluto de efeitos privilegiados `E2` | Política global ativa | Tentativa de acionar efeito fora do catálogo `E1-G`/`E1-H`/`E1-X` | Bloqueio permanente conforme `E2_PRIVILEGED_EFFECTS=BLOCKED` | `NOT_RUN` |
<!-- END: CAT-VERIFICATION-CRITERIA -->

---

## 9. Travas de Status e 9 Bloqueios para Promoção

### 9.1 Travas Literais de Status Vigentes

| Chave de Trava | Valor Obrigatório Atual | Significado Normativo |
| --- | --- | --- |
| `E1_G_BINARY_HASHES` | `E1_G_BINARY_HASHES=HASH_PENDING` | Nenhum hash SHA-256 de binário `E1-G` foi gerado ou aprovado ainda. |
| `ENVIRONMENT_INSTALLED` | `ENVIRONMENT_INSTALLED=NOT_VERIFIED` | Ambiente `ARKHE-WIN11-WSL2-E1-001` não foi instalado nem verificado em host real. |
| `BINARY_MANIFEST` | `BINARY_MANIFEST=NOT_GENERATED` | Manifesto de 13 campos ainda não foi gerado a partir da imagem congelada. |
| `IMPLEMENTATION` | `IMPLEMENTATION=NOT_AUTHORIZED` | Proibida implementação de código de runtime, driver, serviço ou daemon nesta etapa. |
| `TESTS` | `TESTS=NOT_RUN` | Os 20 critérios operacionais `CAT-T001..CAT-T020` não foram executados. |
| `HOMOLOGATION` | `HOMOLOGATION=NOT_ESTABLISHED` | Nenhuma homologação técnica ou de segurança foi estabelecida. |
| `E1_PRODUCTION` | `E1_PRODUCTION=NOT_AUTHORIZED` | Uso operacional em produção para superfície E1 está proibido. |
| `E2_PRIVILEGED_EFFECTS` | `E2_PRIVILEGED_EFFECTS=BLOCKED` | Qualquer efeito privilegiado de classe E2 permanece estritamente bloqueado. |
| `FREEZE` | `FREEZE=NOT_AUTHORIZED` | Congelamento de versão ou promoção normativa está bloqueado. |

### 9.2 Os 9 Bloqueios Explícitos para Promoção (`CAT-B01` a `CAT-B09`)

Nenhuma promoção para implementação, operação E1, efeitos E2 ou *freeze* pode ocorrer enquanto qualquer um dos 9 bloqueios abaixo permanecer ativo:

<!-- BEGIN: CAT-PROMOTION-BLOCKERS -->
| ID | Bloqueio | Trava Associada | Condição de Remoção Obrigatória | Status |
| --- | --- | --- | --- | --- |
| `CAT-B01` | Ambiente alvo `ARKHE-WIN11-WSL2-E1-001` não instalado nem auditado | `ENVIRONMENT_INSTALLED=NOT_VERIFIED` | Provisionar host Windows 11 `26H2` (`>= 26300.10253`, `PRO_OR_ENTERPRISE`), WSL 2 `3.1.0`, kernel `6.18.58.1`, Ubuntu `24.04.5 LTS Noble Numbat` (`ArkheExec`) e gerar o lock de ambiente assinado. | `BLOCKED` |
| `CAT-B02` | Configuração `/etc/wsl.conf` e `network_profile=DISABLED` não verificados em runtime | `ENVIRONMENT_INSTALLED=NOT_VERIFIED` | Comprovar em evidência reproduzível as 6 diretivas de `/etc/wsl.conf` e ausência total de conectividade de rede no guest. | `BLOCKED` |
| `CAT-B03` | Digests SHA-256 dos binários `G-001..G-008` pendentes | `E1_G_BINARY_HASHES=HASH_PENDING` | Extrair hashes SHA-256 reais diretamente da imagem guest congelada e aprová-los em revisão independente. | `BLOCKED` |
| `CAT-B04` | Manifesto de binários `E1-G` (13 campos) não gerado nem assinado | `BINARY_MANIFEST=NOT_GENERATED` | Gerar, validar em schema fechado e assinar o manifesto completo vinculado à imagem `ArkheExec`. | `BLOCKED` |
| `CAT-B05` | Implementação de runtime/controladores `E1-G`, `E1-H` e `E1-X` não autorizada | `IMPLEMENTATION=NOT_AUTHORIZED` | Fechar `CAT-B01..CAT-B04` e aprovar revisão arquitetural formal antes de autorizar código de produção. | `BLOCKED` |
| `CAT-B06` | Suíte de verificação `CAT-T001..CAT-T020` não executada | `TESTS=NOT_RUN` | Executar todos os 20 critérios em bancada real isolada com evidência falsificável e zero falhas. | `BLOCKED` |
| `CAT-B07` | Homologação de segurança, anti-TOCTOU e revisão independente não estabelecidas | `HOMOLOGATION=NOT_ESTABLISHED` | Concluir auditoria independente de `E1-H` (sem elevação/shell), `E1-X` (TOCTOU/quarentena) e limites explícitos de isolamento WSL2. | `BLOCKED` |
| `CAT-B08` | Promoção para produção E1 e efeitos privilegiados E2 bloqueados | `E1_PRODUCTION=NOT_AUTHORIZED` / `E2_PRIVILEGED_EFFECTS=BLOCKED` | Exige homologação formal completa para E1; efeitos E2 permanecem fora deste catálogo e bloqueados por design. | `BLOCKED` |
| `CAT-B09` | Congelamento (*freeze*) do catálogo não autorizado | `FREEZE=NOT_AUTHORIZED` | Somente após encerramento auditável de `CAT-B01..CAT-B08` e assinatura final de release. | `BLOCKED` |
<!-- END: CAT-PROMOTION-BLOCKERS -->
