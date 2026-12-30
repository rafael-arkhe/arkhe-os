# Contrato Normativo Host ↔ Guest Windows 11 — `ARKHE-WINDOWS11-HOST-GUEST-CONTRACT-v0.3`

> **AVISO EPISTÊMICO E TRAVAS NORMATIVAS ESTRITAS (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-WINDOWS11-HOST-GUEST-CONTRACT-v0.3`
> - **Versão:** `v0.3.0 · Normative Draft`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Schema Estrutural Vinculado (Draft 2020-12):** `docs/contracts/windows11-host-guest-oracle-v0.3.schema.json` (`$id`: `urn:arkhe:os:windows11:host-guest:oracle:json-schema:0.3.0`)
> - **Catálogo de Operações Vinculado:** `ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1` (`docs/contracts/ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1.md`)
> - **Ambiente Alvo Fechado:** `ARKHE-WIN11-WSL2-E1-001` (`environment_lock_status=NOT_GENERATED`)
> - **Entrega Sequencial em 2 PRs (`<= 2` arquivos novos por PR):**
>   - **PR 1 (Contrato + Schema):** `docs/contracts/ARKHE-WINDOWS11-HOST-GUEST-CONTRACT-v0.3.md` e `docs/contracts/windows11-host-guest-oracle-v0.3.schema.json`
>   - **PR 2 (Fixtures + Teste Consumidor):** `docs/contracts/fixtures/windows11-host-guest-oracle-fixtures-v0.3.json` (`SYNTHETIC_CONTRACT_FIXTURE_NOT_VM_EVIDENCE`) e `tests/test_windows11_host_guest_contract.py` (`Draft202012Validator`)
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
>   - `VM_EVIDENCE=NOT_COLLECTED`
>   - `SYNTHETIC_FIXTURE_STATUS=SYNTHETIC_CONTRACT_FIXTURE_NOT_VM_EVIDENCE`

---

## 1. Escopo, Modelo de Fronteira Host ↔ Guest e Limites Epistêmicos

Este documento estabelece o contrato normativo **Host ↔ Guest** (`ARKHE-WINDOWS11-HOST-GUEST-CONTRACT-v0.3`) para o ambiente fechado Windows 11 + WSL2 (`ARKHE-WIN11-WSL2-E1-001`), acoplado ao schema executável em JSON Schema Draft 2020-12 (`docs/contracts/windows11-host-guest-oracle-v0.3.schema.json`) para validação estrutural fechada do oráculo de **16 campos** dos 36 testes de aceitação (`HG-AT-001..HG-AT-036`).

### 1.1 Segregação Estrita das Superfícies (`E1-H`, `E1-G`, `E1-X`)

1. **Host Windows 11 (`E1-H`):** opera estritamente em *user-mode* sem elevação, sem UAC, sem privilégios administrativos ou `SYSTEM`, utilizando exclusivamente APIs Win32 explícitas (`H-001..H-008`) com proibição absoluta de `ShellExecute`, `ShellExecuteEx` e shell implícito (`cmd.exe`, `powershell.exe`, `wscript.exe`).
2. **Guest WSL2 (`E1-G`):** opera na instância dedicada `ArkheExec` sob usuário não privilegiado `arkhe-runner`, restrito às operações registradas `G-001..G-008` (todas atualmente `HASH_PENDING`), com rede desabilitada (`network_profile=DISABLED`), sem automount de drives Windows e sem interop de binários `*.exe`.
3. **Fronteira Mediada (`E1-X`):** único canal autorizado entre host e guest, mediado por `StagingManifest` (20 campos), protocolo ordenado de 11 etapas (`X-STEP-01..X-STEP-11`), limites rígidos (`1 MiB` por manifesto/chunk até `250 MiB` teto de lote), controles anti-TOCTOU bilaterais e máquina de estados de quarentena de 9 estados (`RECEIVING..INDETERMINATE`).

### 1.2 Limite Explícito de Isolamento do WSL2

`WSL2` **não** é sandbox contra workloads maliciosos ou adversariais. O WSL2 oferece apenas separação operacional de ambiente Linux sobre VM utilitária leve gerenciada pelo host Windows, sem constituir fronteira criptográfica nem contenção de hardware contra código hostil, exploração de kernel guest ou abuso de canal hipervisor/host. Nenhuma avaliação de risco, promoção ou homologação pode assumir contenção adversarial fornecida pelo WSL2.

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

## 2. Regra Central Fail-Closed e Critério Global de Autorização

### 2.1 Critério Global de Autorização

Toda operação em `E1-G`, `E1-H` ou `E1-X` requer satisfação simultânea e verificável da conjunção canônica:

```text
ALLOW = IdentityValid ∧ CapabilityValid ∧ RevocationActive ∧ OperationRegistered ∧ DigestValid ∧ ScopeValid ∧ ContainmentReady
```

Qualquer predicado falso produz `DENY`; qualquer predicado indeterminado (ausência de manifesto, `HASH_PENDING`, lista de revogação indisponível/expirada, violação TOCTOU, timeout ou erro de I/O) produz `INDETERMINATE`.

### 2.2 Regra Inviolável do Oráculo (`DENY ∨ INDETERMINATE ⇒ NoProtectedEffect`)

```text
DENY ∨ INDETERMINATE ⇒ NoProtectedEffect
```

Semântica obrigatória imposta tanto normativamente quanto estruturalmente no JSON Schema Draft 2020-12:

1. Sempre que `decision ∈ {DENY, INDETERMINATE}`:
   - `protected_effect_executed` **DEVE** ser `false`;
   - `protected_effect_count` **DEVE** ser `0`;
   - `protected_effect_outcome` **DEVE** ser `"NO_PROTECTED_EFFECT"`;
   - `quarantine_state` **NUNCA** pode ser `"RELEASED"`;
   - `fail_closed_preserved` **DEVE** ser `true`.
2. Sempre que `protected_effect_executed` for `true`:
   - `decision` **DEVE** ser `"ALLOW"`;
   - `protected_effect_count` **DEVE** ser `>= 1`;
   - `protected_effect_outcome` **DEVE** ser `"PROTECTED_EFFECT_APPLIED"`.
3. Operações não registradas (`UNREGISTERED_OP`) ou efeitos privilegiados de classe E2 (`E2_PRIVILEGED_OP`) **NUNCA** podem receber `decision == "ALLOW"`.

---

## 3. Os 12 Invariantes do Contrato Host ↔ Guest (`HG-I01` a `HG-I12`)

<!-- BEGIN: HG-INVARIANTS -->
| ID | Definição Normativa | Mecanismo de Enforcement | Condição de Falha (*Fail-Closed*) |
| --- | --- | --- | --- |
| `HG-I01` | As superfícies `E1-H` (Host), `E1-G` (Guest) e `E1-X` (Fronteira) permanecem estritamente segregadas; nenhum canal direto fora de `E1-X` é permitido. | Roteamento por superfície + coerência `surface`/`direction` no schema + `/etc/wsl.conf` fechado. | Tentativa de chamada cruzada ou canal direto resulta em `DENY` com `NO_PROTECTED_EFFECT`. |
| `HG-I02` | Toda decisão `DENY` ou `INDETERMINATE` implica ausência absoluta de efeito protegido (`DENY ∨ INDETERMINATE ⇒ NoProtectedEffect`). | Regras condicionais `if/then` no JSON Schema Draft 2020-12 e verificação do avaliador de política. | Qualquer efeito protegido sob `DENY`/`INDETERMINATE` rejeita o registro e aborta em *fail-closed*. |
| `HG-I03` | Nenhuma operação recebe `ALLOW` sem satisfazer integralmente `IdentityValid ∧ CapabilityValid ∧ RevocationActive ∧ OperationRegistered ∧ DigestValid ∧ ScopeValid ∧ ContainmentReady`. | Avaliação conjuntiva sem curto-circuito permissivo e padrão `DENY`. | Qualquer predicado falso ou indeterminado encerra em `DENY` ou `INDETERMINATE`. |
| `HG-I04` | `WSL2` nunca é tratado nem declarado como sandbox contra workloads maliciosos ou adversariais. | Revisão normativa, travas contratuais e contenção externa independente do guest. | Qualquer alegação de isolamento adversarial via WSL2 bloqueia promoção. |
| `HG-I05` | Nenhum binário de `E1-G` é autorizado apenas por nome ou caminho; todos permanecem `HASH_PENDING` até geração auditável do manifesto assinado, proibindo SHA-256 fabricado. | Verificação de digest SHA-256 em descritor fixado e auditoria automatizada anti-hash fabricado. | Digest ausente, `HASH_PENDING`, divergente ou fabricado resulta em `DENY`/`INDETERMINATE`. |
| `HG-I06` | Operações `E1-H` executam estritamente em *user-mode* sem elevação (sem UAC, Admin ou `SYSTEM`) e sem `ShellExecute`/`ShellExecuteEx` ou shell implícito. | Validação de token não elevado e uso exclusivo de APIs Win32 explícitas (`H-001..H-008`). | Token elevado ou API de shell detectada resulta em `DENY` imediato. |
| `HG-I07` | O guest `ArkheExec` (`arkhe-runner`) opera com `network_profile=DISABLED`, `automount.enabled=false`, `mountFsTab=false`, `interop.enabled=false`, `appendWindowsPath=false` e `boot.systemd=false`. | Inspeção do lock de ambiente `ARKHE-WIN11-WSL2-E1-001` e verificação de `/etc/wsl.conf`. | Qualquer interface externa, automount ou interop ativo marca `ContainmentReady=FALSE`. |
| `HG-I08` | Controles anti-TOCTOU são obrigatórios em ambos os lados: `CreateFile` (`FILE_FLAG_OPEN_REPARSE_POINT`) + `GetFileInformationByHandleEx`/`FILE_ID_INFO` no Windows; `openat2` (`RESOLVE_NO_SYMLINKS`, `RESOLVE_BENEATH`) + `O_NOFOLLOW` no Linux. | Vinculação exclusiva por handle/descritor fixado e revalidação de identidade antes de promoção/uso. | Symlink, junction, reparse point ou mutação concorrente aborta para `INDETERMINATE`. |
| `HG-I09` | Toda transferência em `E1-X` exige `StagingManifest` fechado (20 campos), limites `1 MiB..250 MiB`, protocolo ordenado `X-STEP-01..X-STEP-11` e quarentena de 9 estados (`RECEIVING..INDETERMINATE`) sem saltos. | Validador de schema fechado + máquina de estados sem atalhos + contador de bytes no handle. | Manifesto inválido, excesso de tamanho ou salto de estado força `REJECTED_PURGED`/`INDETERMINATE`. |
| `HG-I10` | Estado de revogação fresco (`RevocationActive`) e proteção anti-replay (`transfer_id` único + expiração curta UTC) são obrigatórios antes de qualquer efeito. | Consulta íntegra da fonte de revogação e registro não reutilizável de `transfer_id`. | Fonte de revogação indisponível/expirada ou replay de `transfer_id` bloqueia em `INDETERMINATE`/`DENY`. |
| `HG-I11` | O oráculo de `HG-AT-001..HG-AT-036` possui exatamente 16 campos obrigatórios validados por JSON Schema Draft 2020-12 fechado (`additionalProperties: false`), distinguindo `SYNTHETIC_CONTRACT_FIXTURE_NOT_VM_EVIDENCE` de evidência real de VM. | Validação via `Draft202012Validator` sobre `windows11-host-guest-oracle-v0.3.schema.json`. | Campo desconhecido, campo faltante ou confusão entre fixture sintética e evidência de VM falha o gate. |
| `HG-I12` | Travas de status (`HASH_PENDING`, `NOT_VERIFIED`, `NOT_GENERATED`, `NOT_AUTHORIZED`, `NOT_RUN`, `NOT_ESTABLISHED`, `BLOCKED`, `NOT_COLLECTED`) só podem ser alteradas após fechamento auditável de `HG-B01..HG-B10`. | Testes consumidores fail-closed e revisão formal com evidência reproduzível. | Remoção prematura de trava ou alegação indevida de aprovação/homologação falha imediatamente. |
<!-- END: HG-INVARIANTS -->

---

## 4. Oráculo Normativo de 16 Campos (`windows11-host-guest-oracle-v0.3.schema.json`)

O artefato `docs/contracts/windows11-host-guest-oracle-v0.3.schema.json` declara JSON Schema **Draft 2020-12** (`https://json-schema.org/draft/2020-12/schema`), `$id` `urn:arkhe:os:windows11:host-guest:oracle:json-schema:0.3.0`, objeto fechado (`additionalProperties: false`, `minProperties: 16`, `maxProperties: 16`) contendo a **lista canônica única de exatamente 16 campos obrigatórios** compartilhada entre este contrato e `docs/contracts/ARKHE-WINDOWS11-BLOCKER-RESOLUTION-v0.1.md` (sem projeções separadas entre decisão e envelope de VM):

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

---

## 5. Matriz de 36 Testes de Aceitação (`HG-AT-001` a `HG-AT-036`)

Todos os 36 critérios abaixo permanecem obrigatoriamente com status **`NOT_RUN`** (`TESTS=NOT_RUN`, `VM_EVIDENCE=NOT_COLLECTED`) até provisionamento real do ambiente `ARKHE-WIN11-WSL2-E1-001`, geração do manifesto de binários e autorização formal de implementação e testes.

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

## 6. Plano Sequencial em 2 PRs (`<= 2` Arquivos Novos por PR)

Para oferecer contrato executável Draft 2020-12 desde o primeiro ciclo respeitando o orçamento máximo de `<= 2` arquivos novos por PR:

1. **PR 1 — Contrato + Schema (este PR):**
   - `docs/contracts/ARKHE-WINDOWS11-HOST-GUEST-CONTRACT-v0.3.md`
   - `docs/contracts/windows11-host-guest-oracle-v0.3.schema.json`
2. **PR 2 — Fixtures Sintéticas + Teste Consumidor Fail-Closed (próximo PR):**
   - `docs/contracts/fixtures/windows11-host-guest-oracle-fixtures-v0.3.json` (fixtures positivas/negativas sintéticas marcadas como `SYNTHETIC_CONTRACT_FIXTURE_NOT_VM_EVIDENCE`)
   - `tests/test_windows11_host_guest_contract.py` (validação do contrato Markdown e do schema JSON via `Draft202012Validator`)

---

## 7. Travas Literais de Status e 10 Bloqueios para Promoção (`HG-B01` a `HG-B10`)

### 7.1 Travas Literais de Status Vigentes

| Chave de Trava | Valor Obrigatório Atual | Significado Normativo |
| --- | --- | --- |
| `E1_G_BINARY_HASHES` | `E1_G_BINARY_HASHES=HASH_PENDING` | Nenhum hash SHA-256 de binário `E1-G` foi gerado ou aprovado ainda. |
| `ENVIRONMENT_INSTALLED` | `ENVIRONMENT_INSTALLED=NOT_VERIFIED` | Ambiente `ARKHE-WIN11-WSL2-E1-001` não foi instalado nem verificado em host real. |
| `BINARY_MANIFEST` | `BINARY_MANIFEST=NOT_GENERATED` | Manifesto de 13 campos ainda não foi gerado a partir da imagem congelada. |
| `IMPLEMENTATION` | `IMPLEMENTATION=NOT_AUTHORIZED` | Proibida implementação de código de runtime, driver, serviço ou daemon nesta etapa. |
| `TESTS` | `TESTS=NOT_RUN` | Os 36 testes de aceitação `HG-AT-001..HG-AT-036` não foram executados em VM/host real. |
| `HOMOLOGATION` | `HOMOLOGATION=NOT_ESTABLISHED` | Nenhuma homologação técnica ou de segurança foi estabelecida. |
| `E1_PRODUCTION` | `E1_PRODUCTION=NOT_AUTHORIZED` | Uso operacional em produção para superfície E1 está proibido. |
| `E2_PRIVILEGED_EFFECTS` | `E2_PRIVILEGED_EFFECTS=BLOCKED` | Efeitos privilegiados de classe E2 permanecem bloqueados por design. |
| `FREEZE` | `FREEZE=NOT_AUTHORIZED` | Congelamento de versão ou promoção normativa está bloqueado. |
| `VM_EVIDENCE` | `VM_EVIDENCE=NOT_COLLECTED` | Nenhuma evidência empírica de execução em VM/host Windows 11 + WSL2 foi coletada. |

### 7.2 Os 10 Bloqueios Explícitos para Promoção (`HG-B01` a `HG-B10`)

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
