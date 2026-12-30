# Protocolo Normativo de Resolução de Bloqueios Windows 11 E1 — `ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1`

> **AVISO EPISTÊMICO E TRAVAS NORMATIVAS ESTRITAS (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1`
> - **Versão:** `v0.1.0 · Normative Protocol`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Contrato Base Referenciado:** `ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1` (`docs/contracts/ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1.md`)
> - **Ambiente Descartável Alvo:** `ARKHE-WIN11-WSL2-E1-001` (`environment_lock_status=NOT_GENERATED`)
> - **Travas Obrigatórias Preservadas:**
>   - `ENVIRONMENT_INSTALLED=NOT_VERIFIED`
>   - `E1_G_BINARY_HASHES=HASH_PENDING`
>   - `BINARY_MANIFEST=NOT_GENERATED`
>   - `IMPLEMENTATION=NOT_AUTHORIZED`
>   - `TESTS=NOT_RUN`
>   - `HOMOLOGATION=NOT_ESTABLISHED`
>   - `E1_PRODUCTION=NOT_AUTHORIZED`
>   - `E2_PRIVILEGED_EFFECTS=BLOCKED`
>   - `FREEZE=NOT_AUTHORIZED`

---

## 1. Propósito, Disciplina *Fail-Closed* e Escopo em VM Descartável

Este documento estabelece o protocolo normativo, fechado e *fail-closed* para o encerramento verificável dos **9 bloqueios de promoção** do ambiente Windows 11 + WSL2 (`ARKHE-WIN11-WSL2-E1-001`) em **VM descartável isolada**. Ele complementa diretamente `ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1` e não autoriza implementação de runtime, execução em produção ou congelamento de versão.

### 1.1 Regras Epistêmicas Invioláveis

1. **Execução estritamente em VM descartável:** toda coleta de inventário, extração de digests SHA-256, auditoria de dependências dinâmicas, validação de limites de recursos e execução das suítes `CAT-T001..T020` e `HG-AT-001..036` deve ocorrer exclusivamente em máquina virtual descartável efêmera, sem reutilização de estado entre rodadas e sem conexão com ambientes de produção.
2. **Proibição absoluta de hashes fabricados:** nenhum digest SHA-256 de 64 caracteres hexadecimais pode ser preenchido, estimado, copiado de terceiros ou injetado neste documento ou em manifestos antes da coleta real, determinística e reproduzível na VM descartável aprovada. Até a coleta real auditada, todos os digests dos binários `G-001..G-008` permanecem estritamente em `HASH_PENDING`.
3. **Limite explícito de isolamento do WSL2:** `WSL2` **não** é sandbox contra workloads maliciosos ou adversariais. Nenhuma evidência ou encerramento de bloqueio pode presumir contenção adversarial fornecida pelo subsistema WSL2; qualquer relatório que faça essa alegação invalida o encerramento em modo *fail-closed*.
4. **Sem atalhos nem aprovação implícita:** a ausência de qualquer artefato de evidência, erro de I/O, divergência de metadados, timeout ou campo faltante resulta em `INDETERMINATE` (tratado como bloqueio *fail-closed*). Nenhum bloqueio pode ser encerrado por declaração verbal, log parcial ou aprovação agregada.

---

## 2. Ambiente Descartável Alvo (`ARKHE-WIN11-WSL2-E1-001`)

Todos os parâmetros abaixo definem o envelope fechado exigido na VM descartável. O estado vigente permanece `environment_lock_status=NOT_GENERATED` e `ENVIRONMENT_INSTALLED=NOT_VERIFIED`.

| Parâmetro | Valor Normativo Obrigatório | Regra de Verificação *Fail-Closed* |
| --- | --- | --- |
| Identificador do Ambiente | `ARKHE-WIN11-WSL2-E1-001` | Chave imutável vinculada a todas as evidências e ao oráculo de 16 campos |
| Status do Lock de Ambiente | `environment_lock_status=NOT_GENERATED` | Somente gerado após verificação integral na VM descartável |
| Sistema Operacional Host | Windows 11 `26H2` (`x64`) | Arquitetura estritamente `x64`; versões divergentes são rejeitadas |
| Build Mínimo do Host | `>= 26300.10253` (`26300.10253`) | Builds inferiores a `26300.10253` falham fechado |
| Edição do Host | `Pro` / `Enterprise` (`PRO_OR_ENTERPRISE`) | Edições Home ou não gerenciadas são rejeitadas imediatamente |
| Camada WSL | WSL 2 `3.1.0` | Versão exata/mínima validada via `wsl --version` na VM descartável |
| Kernel WSL2 | `6.18.58.1` | Versão de kernel verificada no host e dentro da distro guest |
| Distribuição Guest | Ubuntu `24.04.5 LTS Noble Numbat` (`amd64`) | Imagem oficial verificada por assinatura e SHA-256 oficial |
| Nome da Distro WSL | `ArkheExec` | Instância dedicada exclusivamente às operações `E1-G` |
| Usuário Padrão Guest | `arkhe-runner` | Usuário sem privilégios administrativos (`sudo`/`root` proibidos) |
| Perfil de Rede | `network_profile=DISABLED` | Rede guest desabilitada durante toda a operação e validação |
| Configuração Guest | `/etc/wsl.conf` fechado | Todas as 6 diretivas obrigatórias aplicadas e comprovadas em runtime |

### 2.1 Configuração Fechada Obrigatória de `/etc/wsl.conf`

> **Estado Atual:** especificação normativa não instalada (`ENVIRONMENT_INSTALLED=NOT_VERIFIED`).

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

Diretivas literais exigidas na validação do lock de ambiente:

- `automount.enabled=false`
- `mountFsTab=false`
- `interop.enabled=false`
- `appendWindowsPath=false`
- `user.default=arkhe-runner`
- `boot.systemd=false`

---

## 3. Matriz dos 9 Bloqueios de Promoção (`W11-BR-01` a `W11-BR-09`)

Nenhuma trava de status pode avançar enquanto qualquer um dos **9 bloqueios** abaixo permanecer aberto. Todos os bloqueios permanecem obrigatoriamente com status **`BLOCKED`** até a conclusão integral das evidências em VM descartável e revisão independente.

<!-- BEGIN: W11-BLOCKER-RESOLUTION-MATRIX -->
| ID | Bloqueio | Mapeamento Catálogo | Critério Objetivo de Fechamento | Evidência Verificável Obrigatória | Status |
| --- | --- | --- | --- | --- | --- |
| `W11-BR-01` | Imagem oficial Ubuntu `24.04.5 LTS` WSL + SHA-256 verificado | `CAT-B01` | Obter a imagem oficial Ubuntu `24.04.5 LTS Noble Numbat` (`amd64`) de canal canônico Canonical, validar assinatura criptográfica oficial e confirmar SHA-256 real na VM descartável (sem preencher hash prematuramente no contrato). | Registro assinado de origem oficial, prova de verificação de assinatura GPG/checksum oficial e relatório de integridade coletado na VM descartável (mantendo `HASH_PENDING` até coleta real). | `BLOCKED` |
| `W11-BR-02` | Instalação descartável + inventário real de pacotes | `CAT-B01`, `CAT-B02` | Provisionar `ArkheExec` com usuário `arkhe-runner` em Windows 11 `26H2` x64 `>= 26300.10253` (`Pro`/`Enterprise`), WSL 2 `3.1.0`, kernel `6.18.58.1`, aplicar `/etc/wsl.conf` fechado e `network_profile=DISABLED`, e extrair inventário completo real de pacotes instalados. | Lock de ambiente `ARKHE-WIN11-WSL2-E1-001`, prova das 6 diretivas de `/etc/wsl.conf`, prova de ausência de rede externa e dump completo de `dpkg-query` com pacote, versão e arquitetura `amd64`. | `BLOCKED` |
| `W11-BR-03` | Manifesto de 13 campos de hashes dos binários `G-001..G-008` | `CAT-B03`, `CAT-B04` | Gerar o manifesto fechado de exatamente 13 campos para cada binário `G-001..G-008` diretamente a partir da imagem `ArkheExec` congelada, preservando `HASH_PENDING` até coleta real e proibindo estritamente qualquer hash fabricado. | Manifesto de 13 campos validado em schema fechado (*unknown fields rejected*), hashes SHA-256 extraídos diretamente do guest congelado e ata de conferência independente. | `BLOCKED` |
| `W11-BR-04` | Auditoria de dependências dinâmicas/plugins | `CAT-B03`, `CAT-B04` | Inspecionar todas as bibliotecas compartilhadas (`DT_NEEDED`, `ldd`, `readelf -d`), `RPATH`/`RUNPATH`, carregadores dinâmicos e plugins (`dlopen`) dos binários `G-001..G-008`, garantindo ausência de `LD_PRELOAD`/`LD_LIBRARY_PATH` e inexistência de plugins não auditados. | Relatório reproduzível de `readelf`/`ldd` para cada binário `G-001..G-008`, inventário de bibliotecas vinculadas ao `dpkg` e verificação negativa de variáveis dinâmicas proibidas. | `BLOCKED` |
| `W11-BR-05` | Enforcement real de limites de recursos (`Job Objects` / `cgroups`) | `CAT-B05`, `CAT-B07` | Comprovar aplicação efetiva de limites rígidos de CPU, memória, PIDs, tempo de parede e I/O via `Job Objects` no host Windows e `cgroups` (v2) / `rlimits` no guest Linux, com terminação determinística em excesso. | Evidência empírica de testes de carga negativa demonstrando corte automático por `Job Objects` e `cgroups`, sem vazamento de processos filhos nem degradação do host. | `BLOCKED` |
| `W11-BR-06` | Validação das APIs `E1-H` user-mode sem elevação nem `ShellExecute` | `CAT-B05`, `CAT-B07` | Verificar estaticamente e dinamicamente que todas as operações `E1-H` (`H-001..H-008`) executam exclusivamente em *user-mode* com token não elevado (sem UAC, sem `Administrators`/`SYSTEM`) e zero uso de `ShellExecute`, `ShellExecuteEx` ou shell implícito. | Auditoria da tabela de imports Win32 (zero `ShellExecute`/`ShellExecuteEx`), relatório de token de processo não elevado e testes negativos rejeitando execução elevada e shell implícito. | `BLOCKED` |
| `W11-BR-07` | Staging e quarentena `E1-X` com handles estáveis e 9 estados | `CAT-B05`, `CAT-B07` | Validar o fluxo completo `E1-X` com handles estáveis anti-TOCTOU (`CreateFile`/`FILE_ID_INFO`/`GetFileInformationByHandleEx` no Windows e `openat2`/`RESOLVE_NO_SYMLINKS`/`RESOLVE_BENEATH`/`O_NOFOLLOW` no Linux), `StagingManifest` de 20 campos, limites `1 MiB..250 MiB` e os 9 estados (`RECEIVING..INDETERMINATE`). | Evidência de testes positivos e adversariais (symlink, junction/reparse point, corrida TOCTOU, salto de estado e estouro de tamanho) cobrindo os 9 estados `RECEIVING..INDETERMINATE`. | `BLOCKED` |
| `W11-BR-08` | Execução completa de `CAT-T001..T020` e `HG-AT-001..036` com oráculo de 16 campos | `CAT-B06` | Executar integralmente os 20 critérios `CAT-T001..CAT-T020` e os 36 testes adversariais `HG-AT-001..HG-AT-036` na VM descartável, emitindo para cada caso um registro completo no oráculo fechado de 16 campos com zero falhas e zero casos ignorados. | Pacote de evidências contendo 56 registros completos (20 `CAT-T001..T020` + 36 `HG-AT-001..036`) validados contra o schema fechado do oráculo de 16 campos (estado atual: `TESTS=NOT_RUN`). | `BLOCKED` |
| `W11-BR-09` | Revisão e aprovação separada e explícita de `E1-G`, `E1-H` e `E1-X` | `CAT-B07`, `CAT-B08`, `CAT-B09` | Conduzir revisão independente e emitir três atos de aprovação separados, nominais e assinados para `E1-G`, `E1-H` e `E1-X`, vedada aprovação combinada ou implícita, mantendo `E2_PRIVILEGED_EFFECTS=BLOCKED`. | Três termos de aprovação independentes (`E1-G`, `E1-H` e `E1-X`) vinculados às evidências de `W11-BR-01..W11-BR-08`, com rastreabilidade completa de revisores. | `BLOCKED` |
<!-- END: W11-BLOCKER-RESOLUTION-MATRIX -->

---

## 4. Especificação Operacional dos Controles e Oráculos de Fechamento

### 4.1 Bloqueios `W11-BR-01` a `W11-BR-04` — Cadeia de Origem, Inventário, Manifesto de 13 Campos e Dependências

1. **`W11-BR-01` (Imagem Oficial Ubuntu `24.04.5 LTS` WSL):**
   - A obtenção da imagem deve registrar URL oficial, versão exata (`24.04.5 LTS Noble Numbat`, `amd64`), verificação criptográfica contra a chave oficial de assinatura e cálculo local do SHA-256 no host da VM descartável.
   - Qualquer divergência de checksum ou ausência de assinatura válida bloqueia o provisionamento em `INDETERMINATE`.
2. **`W11-BR-02` (Instalação Descartável + Inventário Real):**
   - A VM descartável deve comprovar Windows 11 `26H2` x64 `>= 26300.10253` (`Pro`/`Enterprise`), WSL 2 `3.1.0`, kernel `6.18.58.1`, instância `ArkheExec`, usuário padrão `arkhe-runner`, `network_profile=DISABLED` e `/etc/wsl.conf` com `automount.enabled=false`, `mountFsTab=false`, `interop.enabled=false`, `appendWindowsPath=false`, `user.default=arkhe-runner` e `boot.systemd=false`.
   - O inventário real de pacotes (`dpkg-query -W`) deve ser exportado de forma determinística e imutável antes de qualquer coleta de binários.
3. **`W11-BR-03` (Manifesto de 13 Campos de `G-001..G-008`):**
   - O manifesto deve cobrir exatamente as 8 operações registradas `G-001`, `G-002`, `G-003`, `G-004`, `G-005`, `G-006`, `G-007` e `G-008` usando os **13 campos obrigatórios** definidos em `ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1` (`binary_id`, `operation_id`, `canonical_path`, `sha256_digest`, `package_name`, `package_version`, `image_origin_id`, `architecture`, `capability_profile`, `argument_constraints`, `env_allowlist`, `review_status`, `manifest_lock_state`).
   - É estritamente proibido fabricar hashes SHA-256; enquanto a coleta real em VM descartável não for executada e auditada, permanece `E1_G_BINARY_HASHES=HASH_PENDING` e `BINARY_MANIFEST=NOT_GENERATED`.
4. **`W11-BR-04` (Dependências Dinâmicas e Plugins):**
   - Cada binário `G-001..G-008` deve ter suas entradas ELF (`DT_NEEDED`, `DT_RPATH`, `DT_RUNPATH`, interpretador `PT_INTERP`) e mapa de bibliotecas (`ldd`) auditados contra o inventário real de pacotes de `W11-BR-02`.
   - Qualquer plugin carregável dinamicamente (`dlopen`), biblioteca fora do inventário `dpkg`, `RPATH`/`RUNPATH` gravável ou herança de `LD_PRELOAD`/`LD_LIBRARY_PATH` causa rejeição *fail-closed*.

### 4.2 Bloqueios `W11-BR-05` e `W11-BR-06` — Limites de Recursos e Superfície User-Mode `E1-H`

1. **`W11-BR-05` (`Job Objects` no Host e `cgroups` no Guest):**
   - No host Windows, toda execução mediada deve estar vinculada a `Job Objects` com limites ativos de memória (`JOB_OBJECT_LIMIT_PROCESS_MEMORY` / `JOB_OBJECT_LIMIT_JOB_MEMORY`), contagem de processos (`JOB_OBJECT_LIMIT_ACTIVE_PROCESS`), taxa de CPU e `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
   - No guest Linux (`ArkheExec`), cada execução deve estar submetida a `cgroups` (v2) e limites POSIX (`memory.max`, `pids.max`, `cpu.max`, `RLIMIT_AS`, `RLIMIT_FSIZE`, `RLIMIT_NOFILE`), com validação empírica de que tentativas de exaustão são interrompidas de forma determinística.
2. **`W11-BR-06` (APIs `E1-H` User-Mode sem Elevação nem `ShellExecute`):**
   - Todas as operações `H-001..H-008` devem operar exclusivamente com token de processo *user-mode* sem elevação (sem UAC, sem privilégio administrativo, sem `SYSTEM`).
   - A inspeção estática de imports e a instrumentação dinâmica devem comprovar ausência absoluta de `ShellExecute`, `ShellExecuteEx`, `WinExec` e invocação implícita de `cmd.exe`, `powershell.exe` ou `wscript.exe`.

### 4.3 Bloqueio `W11-BR-07` — Staging e Quarentena `E1-X` (Handles Estáveis e 9 Estados)

A validação de `E1-X` exige comprovação empírica bilateral de:

- **Handles estáveis anti-TOCTOU no Windows:** abertura via `CreateFile` (`CreateFileW`) com `FILE_FLAG_OPEN_REPARSE_POINT`, rejeição de `FILE_ATTRIBUTE_REPARSE_POINT` e verificação de identidade imutável via `GetFileInformationByHandleEx` / `FILE_ID_INFO` antes da leitura, hash e promoção.
- **Handles estáveis anti-TOCTOU no Linux:** resolução estrita via `openat2` (`RESOLVE_NO_SYMLINKS`, `RESOLVE_BENEATH`, `RESOLVE_NO_MAGICLINKS`) combinada com `O_NOFOLLOW`, validação de `fstat(fd)` (`S_ISREG`) e vinculação de `(st_dev, st_ino)` sem reabertura por caminho.
- **Envelope e limites:** `StagingManifest` fechado de 20 campos, protocolo ordenado em 11 etapas (`X-STEP-01..X-STEP-11`) e tetos rígidos de `1 MiB` (manifesto/chunk) até `250 MiB` (lote total).
- **Máquina de estados fechada de exatamente 9 estados (`RECEIVING` até `INDETERMINATE`):**

<!-- BEGIN: W11-QUARANTINE-STATES -->
| # | Estado | Classe | Condição de Validação em `W11-BR-07` |
| --- | --- | --- | --- |
| 1 | `RECEIVING` | Inicial | Comprovar isolamento do slot de entrada e invisibilidade total ao destino. |
| 2 | `STAGED` | Intermediário | Comprovar fechamento de escrita em handle fixado antes da validação de schema. |
| 3 | `VALIDATING_SCHEMA` | Intermediário | Comprovar rejeição de campo ausente, campo extra ou janela temporal expirada no `StagingManifest`. |
| 4 | `VERIFYING_DIGEST` | Intermediário | Comprovar recálculo de SHA-256 sobre handle fixado e detecção de adulteração/TOCTOU. |
| 5 | `SCANNING_POLICY` | Intermediário | Comprovar enforcement de allowlist de mídia e limites `1 MiB..250 MiB`. |
| 6 | `APPROVED_FOR_RELEASE` | Pré-liberação | Comprovar que nenhum artefato alcança este estado sem passar pelas etapas anteriores em ordem. |
| 7 | `RELEASED` | Terminal (Sucesso) | Comprovar movimentação atômica única no escopo de destino e registro de auditoria. |
| 8 | `REJECTED_PURGED` | Terminal (Negação) | Comprovar expurgo completo do payload reprovado sem resíduos em staging. |
| 9 | `INDETERMINATE` | Terminal (*Fail-Closed*) | Comprovar bloqueio imediato sob corrida TOCTOU, salto de estado, erro de I/O ou timeout. |
<!-- END: W11-QUARANTINE-STATES -->

### 4.4 Bloqueio `W11-BR-08` — Suítes `CAT-T001..T020`, `HG-AT-001..036` e Oráculo de 16 Campos

O encerramento de `W11-BR-08` exige execução completa, sem omissões e com zero falhas, de:

- **20 critérios do catálogo de operações:** `CAT-T001..T020` (`CAT-T001..CAT-T020`, atualmente `NOT_RUN`).
- **36 testes adversariais de homologação e endurecimento (*Hardening Gate*):** `HG-AT-001..036` (`HG-AT-001..HG-AT-036`, atualmente `NOT_RUN`), cobrindo escape de workspace, symlinks/junctions NTFS, corrida TOCTOU, abuso de `PATH`/interop, tentativa de elevação `E1-H`, exaustão de recursos (`Job Objects`/`cgroups`), bypass de quarentena `E1-X`, replay de `transfer_id` e revogação indisponível.

Cada execução individual dentre os 56 casos (`CAT-T001..T020` + `HG-AT-001..036`) deve produzir um registro de evidência validado pelo schema fechado único `docs/contracts/windows11-host-guest-oracle-v0.3.schema.json` (JSON Schema **Draft 2020-12**, em paridade exata com `HG-ORACLE-16-FIELDS` de `ARKHE-WINDOWS11-HOST-GUEST-CONTRACT-v0.3.md`, sem projeções separadas) contendo **exatamente 16 campos obrigatórios** no oráculo:

<!-- BEGIN: W11-ORACLE-16-FIELDS -->
| # | Campo do Oráculo | Tipo JSON | Obrigatoriedade | Regra Normativa (Paridade Draft 2020-12) |
| --- | --- | --- | --- | --- |
| 1 | `schema_version` | `string` | Obrigatório | `const: "0.3.0"` — versão imutável do schema estrutural canônico do oráculo. |
| 2 | `contract_id` | `string` | Obrigatório | `const: "ARKHE-WINDOWS11-HOST-GUEST-CONTRACT-v0.3"` — identificador canônico do contrato vinculado. |
| 3 | `evidence_origin` | `string` | Obrigatório | `const: "SYNTHETIC_CONTRACT_FIXTURE_NOT_VM_EVIDENCE"` — marcador epistêmico que impede confusão entre fixture sintética e evidência real de VM. |
| 4 | `test_case_id` | `string` | Obrigatório | `pattern: "^(HG-AT-(00[1-9]\|0[1-2][0-9]\|03[0-6])\|CAT-T0(0[1-9]\|1[0-9]\|20))$"` — código fechado na faixa unificada `HG-AT-001..HG-AT-036` ou `CAT-T001..CAT-T020`. |
| 5 | `environment_id` | `string` | Obrigatório | `const: "ARKHE-WIN11-WSL2-E1-001"` — identificador imutável do ambiente alvo descartável fechado. |
| 6 | `surface` | `string` | Obrigatório | `enum: ["E1-G", "E1-H", "E1-X"]` — superfície operacional segregada avaliada no caso de teste. |
| 7 | `direction` | `string` | Obrigatório | `enum: ["HOST_TO_GUEST", "GUEST_TO_HOST", "HOST_LOCAL", "GUEST_LOCAL"]` — direção da operação acoplada à superfície (`E1-X` cruzada; `E1-H`/`E1-G` local). |
| 8 | `operation_id` | `string` | Obrigatório | `pattern: "^(G-00[1-8]\|H-00[1-8]\|X-STEP-(0[1-9]\|1[0-1])\|UNREGISTERED_OP\|E2_PRIVILEGED_OP)$"` — operação registrada do catálogo E1 ou marcador bloqueado (`UNREGISTERED_OP`/`E2_PRIVILEGED_OP`). |
| 9 | `decision` | `string` | Obrigatório | `enum: ["ALLOW", "DENY", "INDETERMINATE"]` — decisão normativa emitida pelo avaliador de política (`DENY ∨ INDETERMINATE ⇒ NoProtectedEffect`). |
| 10 | `protected_effect_executed` | `boolean` | Obrigatório | Indica se algum efeito protegido foi executado (`false` obrigatório sob `DENY` ou `INDETERMINATE`). |
| 11 | `protected_effect_count` | `integer` | Obrigatório | Inteiro em `0..1000` (`0` obrigatório sob `DENY`/`INDETERMINATE`; `>= 1` quando `protected_effect_executed=true`). |
| 12 | `protected_effect_outcome` | `string` | Obrigatório | `enum: ["NO_PROTECTED_EFFECT", "PROTECTED_EFFECT_APPLIED"]` — obrigatoriamente `NO_PROTECTED_EFFECT` sob `DENY`/`INDETERMINATE`. |
| 13 | `quarantine_state` | `string` | Obrigatório | `enum: ["NOT_APPLICABLE", "RECEIVING", "STAGED", "VALIDATING_SCHEMA", "VERIFYING_DIGEST", "SCANNING_POLICY", "APPROVED_FOR_RELEASE", "RELEASED", "REJECTED_PURGED", "INDETERMINATE"]` (`NOT_APPLICABLE` proibido em `E1-X`; `RELEASED` proibido sob `DENY`/`INDETERMINATE`). |
| 14 | `reason_code` | `string` | Obrigatório | `minLength: 3`, `maxLength: 96`, `pattern: "^[A-Z][A-Z0-9_]{2,95}$"` — código normativo determinístico que fundamenta a decisão. |
| 15 | `fail_closed_preserved` | `boolean` | Obrigatório | Asserção explícita de preservação da invariante `DENY ∨ INDETERMINATE ⇒ NoProtectedEffect` (`true` obrigatório sob `DENY`/`INDETERMINATE`). |
| 16 | `execution_status` | `string` | Obrigatório | `enum: ["NOT_RUN", "SYNTHETIC_EXPECTED_OUTCOME"]` — estado de execução do registro; bloqueia alegação prematura de execução em VM real. |
<!-- END: W11-ORACLE-16-FIELDS -->

#### 4.4.1 Nota Normativa de Reconciliação das Três Projeções Complementares de 16 Campos

As três tabelas/schemas de **16 campos** definidos na linha normativa Windows 11 E1 constituem **projeções complementares e não substituíveis** de camadas distintas — nenhuma delas substitui, colapsa ou dispensa as demais, mantendo integralmente `TESTS=NOT_RUN`, `VM_EVIDENCE=NOT_COLLECTED`, `IMPLEMENTATION=NOT_AUTHORIZED`, `E2_PRIVILEGED_EFFECTS=BLOCKED` e `FREEZE=NOT_AUTHORIZED`:

<!-- BEGIN: W11-ORACLE-PROJECTIONS-RECONCILIATION -->
| Projeção de 16 Campos | Artefato Canônico e Bloco | Camada / Finalidade Normativa | Limite Epistêmico (*Fail-Closed*) |
| --- | --- | --- | --- |
| **1. Oráculo de Decisão (`DOMAIN-A`)** | `docs/contracts/ARKHE-WINDOWS11-HOST-GUEST-CONTRACT-v0.3.md` (`HG-ORACLE-FIELDS`: `decision_id` .. `evaluated_at_utc`) | Registro de decisão de autorização em tempo de política na governança `DOMAIN-A`, vinculando as 4 identidades separadas, `identity_lifecycle_state`, `guest_attestation_state`, `transport_binding_proof`, `capability_token_ref` e `revocation_epoch_seq`. | Define a decisão normativa de política em `DOMAIN-A`; não substitui validação estrutural do caso de aceitação nem comprova execução real em VM descartável (`VM_EVIDENCE=NOT_COLLECTED`). |
| **2. Registro Estrutural de Aceitação (`windows11-host-guest-oracle-v0.3.schema.json`)** | `docs/contracts/windows11-host-guest-oracle-v0.3.schema.json` (`HG-ORACLE-16-FIELDS`: `schema_version` .. `execution_status`) + `docs/contracts/fixtures/windows11-host-guest-oracle-fixtures-v0.3.json` | Schema executável JSON Schema Draft 2020-12 fechado (`additionalProperties: false`, 7 cláusulas `allOf`) que impõe estruturalmente `DENY ∨ INDETERMINATE ⇒ NoProtectedEffect` e segregação de superfícies (`E1-G`, `E1-H`, `E1-X`) sobre fixtures sintéticas. | Restrito à conformidade estrutural de fixtures marcadas com `SYNTHETIC_CONTRACT_FIXTURE_NOT_VM_EVIDENCE` (`JSON_SCHEMA_ACCEPTED != VM_EVIDENCE_VERIFIED`; `TESTS=NOT_RUN`, `VM_EVIDENCE=NOT_COLLECTED`). |
| **3. Envelope de Execução da VM Descartável (`W11-BR-08`)** | `docs/contracts/ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1.md` (`W11-ORACLE-16-FIELDS`: `schema_version` .. `execution_status`, consolidado em paridade 1-para-1 com `HG-ORACLE-16-FIELDS` e `windows11-host-guest-oracle-v0.3.schema.json`) | Envelope de auditoria estrutural consolidado para a rodada na VM descartável `ARKHE-WIN11-WSL2-E1-001` cobrindo os 56 casos (`CAT-T001..T020` + `HG-AT-001..036`), mantendo a lista canônica única de 16 campos sem projeção divergente. | Somente pode transitar de evidência sintética para coleta real após provisionamento e verificação independente na VM descartável; permanece estritamente em `TESTS=NOT_RUN` e `VM_EVIDENCE=NOT_COLLECTED`. |
<!-- END: W11-ORACLE-PROJECTIONS-RECONCILIATION -->

### 4.5 Bloqueio `W11-BR-09` — Revisão e Aprovação Separada de `E1-G`, `E1-H` e `E1-X`

A aprovação das três superfícies **não pode ser combinada em ato único**. Cada superfície possui fronteira de risco distinta e exige revisão independente e assinatura explícita própria:

<!-- BEGIN: W11-SEPARATE-SURFACE-APPROVALS -->
| Superfície | Escopo de Revisão Independente | Bloqueios Pré-Requisito | Regra de Segregação | Status Atual |
| --- | --- | --- | --- | --- |
| `E1-G` | Guest WSL2 (`ArkheExec`, `arkhe-runner`), imagem Ubuntu `24.04.5 LTS`, manifesto de 13 campos (`G-001..G-008`), dependências dinâmicas e `cgroups` | `W11-BR-01`, `W11-BR-02`, `W11-BR-03`, `W11-BR-04`, `W11-BR-05`, `W11-BR-08` | Aprovação de `E1-G` nunca autoriza `E1-H`, `E1-X` nem declara `WSL2` como sandbox adversarial. | `NOT_APPROVED` |
| `E1-H` | Host Windows 11 `26H2` *user-mode* sem elevação, `H-001..H-008`, `Job Objects` e ausência de `ShellExecute`/`ShellExecuteEx` | `W11-BR-02`, `W11-BR-05`, `W11-BR-06`, `W11-BR-08` | Aprovação de `E1-H` exige auditoria independente de privilégios e nunca autoriza elevação UAC nem efeitos `E2`. | `NOT_APPROVED` |
| `E1-X` | Staging/quarentena Host ↔ Guest, `StagingManifest` (20 campos), anti-TOCTOU (`CreateFile`/`FILE_ID_INFO` e `openat2`/`O_NOFOLLOW`), limites `1 MiB..250 MiB` e 9 estados (`RECEIVING..INDETERMINATE`) | `W11-BR-02`, `W11-BR-07`, `W11-BR-08` | Aprovação de `E1-X` depende de evidência adversarial anti-TOCTOU e nunca substitui as aprovações separadas de `E1-G` e `E1-H`. | `NOT_APPROVED` |
<!-- END: W11-SEPARATE-SURFACE-APPROVALS -->

---

## 5. Travas de Status Preservadas e Regra de Promoção

Todas as 9 travas literais abaixo permanecem ativas e inalteradas nesta versão do protocolo:

| Trava | Valor Obrigatório Preservado | Condição para Transição Futura |
| --- | --- | --- |
| `ENVIRONMENT_INSTALLED` | `ENVIRONMENT_INSTALLED=NOT_VERIFIED` | Fechamento auditado de `W11-BR-01` e `W11-BR-02` em VM descartável. |
| `E1_G_BINARY_HASHES` | `E1_G_BINARY_HASHES=HASH_PENDING` | Coleta real e verificação independente em `W11-BR-03` e `W11-BR-04`. |
| `BINARY_MANIFEST` | `BINARY_MANIFEST=NOT_GENERATED` | Geração e assinatura do manifesto fechado de 13 campos em `W11-BR-03`. |
| `IMPLEMENTATION` | `IMPLEMENTATION=NOT_AUTHORIZED` | Fechamento integral de `W11-BR-01..W11-BR-04` + autorização formal. |
| `TESTS` | `TESTS=NOT_RUN` | Execução integral de `CAT-T001..T020` e `HG-AT-001..036` com oráculo de 16 campos (`W11-BR-08`). |
| `HOMOLOGATION` | `HOMOLOGATION=NOT_ESTABLISHED` | Fechamento integral de `W11-BR-01..W11-BR-09` com aprovações separadas de `E1-G`, `E1-H` e `E1-X`. |
| `E1_PRODUCTION` | `E1_PRODUCTION=NOT_AUTHORIZED` | Homologação formal estabelecida e decisão explícita de promoção E1. |
| `E2_PRIVILEGED_EFFECTS` | `E2_PRIVILEGED_EFFECTS=BLOCKED` | Fora do escopo deste protocolo; permanece bloqueado permanentemente. |
| `FREEZE` | `FREEZE=NOT_AUTHORIZED` | Somente após fechamento completo de `W11-BR-01..W11-BR-09` e assinatura final de release. |
