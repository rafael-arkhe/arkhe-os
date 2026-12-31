# Contrato Pré-Implementação de Políticas SELinux `system_ext` no Android 17 — `ARKHE-ANDROID17-SELINUX-POLICY-CONTRACT-v0.1`

> **AVISO EPISTÊMICO E TRAVAS OBRIGATÓRIAS DE NÃO-AUTORIZAÇÃO (*FAIL-CLOSED* — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-ANDROID17-SELINUX-POLICY-CONTRACT-v0.1`
> - **Versão:** `0.1.0`
> - **Status Normativo:** `SPECIFIED_DRAFT`
> - **Veredito Explícito:** `SELINUX_POLICY_CONTRACT=SPECIFIED_DRAFT`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Loop Canônico Vinculado:** `atgpc2aVieE` (*Android–Arkhe — Integração AOSP 17, Planos P1–P10 & Homologação*)
> - **Documento Arquitetural Pai:** `docs/contracts/ARKHE-ANDROID-ARKHE-AGI-ASI-ARCHITECTURE-v0.1.md` (`ARCHITECTURE_DRAFT_COMPLETE_FOR_REVIEW`)
> - **Registro Canônico de IDs:** `docs/contracts/android17-id-registry-and-reconciliation-v0.1.json`
> - **Bloqueio Fechado no Plano Normativo Pré-Implementação:** `AND-B07` (*Especificação Completa de Políticas `system/sepolicy/` em `system_ext`*)
> - **Relação com Contratos Irmãos:** complementa `ARKHE-ANDROID17-IDENTITY-AND-BINDER-TRUST-CONTRACT-v0.1` (fronteira Binder/AIDL) e `ARKHE-ANDROID17-PHASE1-INTEGRATION-CONTRACTS-v0.1` (`SELINUX_POLICY_CANDIDATE`, `A17-I08`, `A17-B06`), sem duplicar nem alterar schemas canônicos de `dHi93Ie89Sc` (`AOS-AUTH-001`, `AOS-EFFECT-001`, `AOS-RECOVERY-001`, `AOS-IDENTITY-BINDING-001`) nem arquivos em `device/arkhe/common/aidl/`.
> - **Travas Obrigatórias Vigentes:**
>   - `SELINUX_POLICY_NOT_IMPLEMENTED`
>   - `SELINUX_VALIDATION=NOT_RUN`
>   - `IMPLEMENTATION_NOT_AUTHORIZED`
>   - `DEVICE_TARGET_NOT_SELECTED`
>   - `GKI_MODIFICATION_NOT_AUTHORIZED`
>   - `BOOT_INTEGRATION_NOT_AUTHORIZED`
>   - `OTA_MODIFICATION_NOT_AUTHORIZED`
>   - `AIDL_COMPILATION_NOT_RUN`
>   - `HOMOLOGATION_NOT_ESTABLISHED`
>   - `FREEZE_NOT_AUTHORIZED`
> - **Axiomas Epistêmicos Obrigatórios:**
>   - `COGNITIVE_CAPABILITY != OPERATIONAL_AUTHORITY`
>   - `OBSERVED_STATE != VERIFIED_STATE`
>   - `SELF_EVALUATION != INDEPENDENT_VALIDATION`
>   - `IDENTITY != AUTHORITY`
>   - `TRANSPORT != AUTHORIZATION`

---

## 1. Propósito, Escopo Estrito e Travas de Não-Autorização (*Fail-Closed*)

Este documento estabelece o **contrato normativo pré-implementação de políticas `SELinux enforcing` na partição `system_ext`** para a arquitetura Android–Arkhe no Android 17 (`ARKHE-ANDROID17-SELINUX-POLICY-CONTRACT-v0.1`), especificando os domínios candidatos `system_ext` (`P1–P10`), a matriz de proibições absolutas **`neverallow` para os planos cognitivos `P10–P6`**, os invariantes (`SEL-I01..SEL-I10`), o modelo de ameaças (`SEL-T01..SEL-T12`), a suíte de testes negativos especificados (`SEL-N001..SEL-N012`, todos `NOT_RUN`) e os bloqueios operacionais (`SEL-B01..SEL-B08`, todos `BLOCKED`).

Este artefato é **estritamente documental e pré-implementação** (`SELINUX_POLICY_NOT_IMPLEMENTED`). Ele **não** cria arquivos `.te`, `file_contexts`, `service_contexts`, `property_contexts` ou políticas compiladas (`sepolicy`), **não** valida políticas em árvore AOSP/Soong (`SELINUX_VALIDATION=NOT_RUN`), **não** autoriza implementação de serviços ou daemons (`IMPLEMENTATION_NOT_AUTHORIZED`), **não** seleciona dispositivo ou SoC (`DEVICE_TARGET_NOT_SELECTED`) e **não** modifica GKI, boot, OTA ou `system_server`.

### 1.1 Quadro Normativo de Travas de Não-Autorização

| # | Trava Normativa | Estado Obrigatório | Regra *Fail-Closed* |
| --- | --- | --- | --- |
| 1 | `SELINUX_POLICY_NOT_IMPLEMENTED` | `ACTIVE_LOCK` | Nenhum arquivo `.te`, `service_contexts`, `file_contexts`, `property_contexts` ou binário `sepolicy` está implementado ou carregado nesta fase documental. |
| 2 | `SELINUX_VALIDATION=NOT_RUN` | `ACTIVE_LOCK` | Nenhuma validação `checkpolicy`, `secilc`, `neverallow` Soong ou auditoria AVC em runtime foi executada. |
| 3 | `IMPLEMENTATION_NOT_AUTHORIZED` | `ACTIVE_LOCK` | Proibido implementar daemons, serviços Android, clientes Binder ou módulos `Android.bp` a partir deste contrato. |
| 4 | `DEVICE_TARGET_NOT_SELECTED` | `ACTIVE_LOCK` | Nenhum dispositivo, fabricante, placa de referência ou SoC específico está selecionado; zero regras `vendor` proprietárias. |
| 5 | `GKI_MODIFICATION_NOT_AUTHORIZED` | `ACTIVE_LOCK` | Proibido alterar GKI, LSM hooks do kernel, ABI KMI ou introduzir módulos de kernel. |
| 6 | `BOOT_INTEGRATION_NOT_AUTHORIZED` | `ACTIVE_LOCK` | Proibido alterar bootloader, AVB, `init` precoce ou conceder escrita em `IBootControl` ou partições de boot. |
| 7 | `OTA_MODIFICATION_NOT_AUTHORIZED` | `ACTIVE_LOCK` | Proibido conceder permissões de controle OTA sobre `update_engine` ou escrita em snapshots `Virtual A/B`. |
| 8 | `AIDL_COMPILATION_NOT_RUN` | `ACTIVE_LOCK` | Nenhuma compilação AIDL ou validação do grafo Soong foi executada. |
| 9 | `HOMOLOGATION_NOT_ESTABLISHED` | `ACTIVE_LOCK` | A homologação de `DOM-06` / `AND-HD-05` permanece não estabelecida até validação individual por dispositivo, variante e firmware. |
| 10 | `FREEZE_NOT_AUTHORIZED` | `ACTIVE_LOCK` | Proibido congelar a matriz de domínios, tipos ou regras `neverallow` antes do fechamento de `SEL-B01..SEL-B08`. |

---

## 2. Fronteira `system_ext`, Modo `SELinux enforcing` e Composição `P5 -> P2`

### 2.1 Confinamento em `system_ext` (`system/sepolicy/system_ext/`)

Toda política futura de Arkhe no Android 17 deve residir estritamente na partição **`system_ext`** (sob `system/sepolicy/system_ext/private/` para domínios internos e `system/sepolicy/system_ext/public/` apenas para tipos estritamente indispensáveis de fronteira pública), obedecendo às seguintes regras *fail-closed*:

1. **Modo `SELinux enforcing` exclusivo:** toda política opera estritamente em modo `enforcing` com negação padrão (*default-deny*). Declarações `permissive <domain>;`, domínios `unconfined`, atributos curinga amplos ou regras que enfraqueçam o confinamento padrão do AOSP são terminantemente proibidos.
2. **Zero acoplamento a `vendor` ou `system_server`:** nenhum componente Arkhe pode ser injetado em `system_server`, nem depender de tipos `vendor_*` específicos de hardware (`DEVICE_TARGET_NOT_SELECTED`).
3. **Separação estrita `TRANSPORT != AUTHORIZATION`:** a permissão SELinux em `P5` atua apenas como pré-filtro obrigatório de confinamento de processo e canal Binder. Passar pelo SELinux **jamais** implica `ALLOW` no `ActionGate` (`P2` / `AOS-AUTH-001`).
4. **Preservação incondicional de `AND-I07`:** nenhuma regra ou restrição SELinux introduzida por Arkhe pode restringir, interceptar ou degradar domínios nativos de recuperação Android (`recovery`, `update_engine`, `boot_control`, `system_server` em fluxo de *Rescue Party*, *Safe Mode* ou *rollback* A/B).

### 2.2 Catálogo Normativo de Domínios Candidatos `system_ext` (`P1–P10`)

Todos os domínios abaixo possuem status estritamente candidato (`SELINUX_POLICY_NOT_IMPLEMENTED`) e refletem a estratificação dos 10 planos arquiteturais (`P10` até `P1`):

| ID | Domínio Candidato (`system_ext`) | Plano(s) | Superfície Permitida (Mínimo Privilégio) | Restrição *Fail-Closed* |
| --- | --- | --- | --- | --- |
| `SEL-DOM-01` | `arkhe_evidence_d` | `P1` (`C01.01..C01.07`) | Escrita *append-only* em `arkhe_evidence_data_file`; recepção de eventos de auditoria de `P2`/`P4`/`P5`; exportação somente-leitura para verificador independente. | Sem acesso direto a rede externa, boot, OTA ou invocação de efeitos; falha de escrita sinaliza `P2` para `SYS_FAIL_CLOSED_LOCKDOWN`. |
| `SEL-DOM-02` | `arkhe_authority_d` | `P2` (`C02.01..C02.07`) | Avaliação `ActionGate` (`AOS-AUTH-001`), verificação de aprovação humana, controle do Kill Switch independente (`C02.04`) sobre `P4–P10` e emissão obrigatória de auditoria para `P1`. | Sem execução direta de efeitos externos em `P4`; Kill Switch nunca sinaliza ou bloqueia domínios nativos Android (`AND-I07`). |
| `SEL-DOM-03` | `arkhe_resource_gov_d` | `P3` (`C03.01..C03.06`) | Leitura de telemetria de cgroups/quotas e sinalização de exaustão de orçamento para `P2`/`P4`. | Sem elevação de prioridade acima de serviços críticos Android (`C03.06`); sem acesso a payload de usuário ou chaves de `P2`. |
| `SEL-DOM-04` | `arkhe_exec_runtime_d` | `P4` (`C04.01..C04.06`) | Execução restrita de efeitos previamente autorizados por token `ALLOW` verificado de `P2`, com journal de idempotência em `arkhe_effect_journal_file`. | Proibido receber requisições diretamente de `P6–P10` sem mediação de `P2`; sem escrita em boot, GKI, `update_engine` ou `IBootControl`. |
| `SEL-DOM-05` | `arkhe_update` | `P5` (`C05.01..C05.10`) | Serviço interno `com.arkhe.android.update` em `system_ext`: callback único somente-observação em `update_engine`, consulta estritamente *read-only* a `IBootControl`, observação passiva de `Virtual A/B`, leitura observacional de `ro.boot.*` e persistência transacional privada (`RECEIVE_EVENT -> COMMIT -> ACKNOWLEDGE`). | Proibido invocar métodos mutadores de `IBootControl`, controlar OTA, escrever em dispositivos de bloco, modificar propriedades de sistema ou promover `ro.boot.*` a estado verificado. |
| `SEL-DOM-06` | `arkhe_cognition_d` | `P6` (`C06.01..C06.06`), `P7` (`C07.01..C07.05`), `P10` (`C10.01..C10.05`) | Planejamento deliberativo, memória epistêmica isolada por perfil/usuário (`arkhe_memory_data_file`), ponte formal Lean 4/Z3 e submissão de propostas somente ao endpoint de proposição de `P2`. | **Zero** permissão Binder ou IPC direto para `P4`, `P5`, `update_engine`, `IBootControl`, `Virtual A/B`, `block_device` ou propriedades de controle do sistema. |
| `SEL-DOM-07` | `arkhe_learning_sandbox_d` | `P8` (`C08.01..C08.06`) | Execução isolada em sandbox (`ISOLATED_TEST`) com armazenamento efêmero próprio (`arkhe_learning_sandbox_file`) sob quotas rígidas de `P3`. | Proibido acessar `P4`, `P5`, credenciais de produção, dados pessoais fora de escopo ou promover artefatos diretamente para produção (`AND-I09`). |
| `SEL-DOM-08` | `arkhe_agent_society_d` | `P9` (`C09.01..C09.05`) | Coordenação multiagente estruturada em barramento interno com identidade segregada e suborçamentos limitados por `P3`, submetendo propostas apenas a `P2`. | Proibido acessar `P4`, `P5`, `system_server` privilegiado, dispositivos de bloco ou fundir identidades entre papel propositor e papel crítico (`C09.04`). |

---

## 3. Matriz Normativa de Regras `neverallow` para Planos Cognitivos `P10–P6` e Superfícies Críticas

As regras `neverallow` abaixo definem invariantes negativos obrigatórios em tempo de compilação de política (quando futuramente autorizada após levantamento de `SELINUX_POLICY_NOT_IMPLEMENTED`). A violação de qualquer cláusula `neverallow` deve falhar o build `sepolicy` em modo *fail-closed*:

| ID | Planos / Domínios Restritos | Proibição Absoluta (`neverallow` Normativo) | Invariante Arquitetural |
| --- | --- | --- | --- |
| `SEL-NA-01` | `P10`, `P9`, `P8`, `P7`, `P6` (`arkhe_cognition_d`, `arkhe_learning_sandbox_d`, `arkhe_agent_society_d`) | `neverallow` de chamada Binder (`binder call`) direta para `arkhe_exec_runtime_d` (`P4`) ou `arkhe_update` (`P5`), garantindo mediação exclusiva pelo `ActionGate` (`P2`). | `AND-I01`, `AND-I04` |
| `SEL-NA-02` | `P10`, `P9`, `P8`, `P7`, `P6`, `P4`, `P3`, `P2`, `P1` | `neverallow` de comunicação direta com `update_engine` fora do callback único passivo de `arkhe_update` (`P5`); proibido qualquer comando de aplicação, cancelamento ou controle OTA. | `AND-I08`, `AND-I07` |
| `SEL-NA-03` | Todos os domínios Arkhe (`P1–P10`, inclusive `arkhe_update`) | `neverallow` de invocação de métodos mutadores de `IBootControl` ou escrita em metadados de slot A/B, mantendo estritamente `BOOT_INTEGRATION_NOT_AUTHORIZED`. | `AND-I02`, `AND-I08` |
| `SEL-NA-04` | Todos os domínios Arkhe (`P1–P10`) | `neverallow` de escrita, abertura `rw` ou `ioctl` mutador em `boot_block_device`, `misc_block_device`, `super_block_device`, `recovery_block_device` e `block_device`. | `AND-I02`, `AND-I03`, `AND-I07` |
| `SEL-NA-05` | Todos os domínios Arkhe (`P1–P10`) | `neverallow` de escrita ou alteração em propriedades de sistema e controle (`system_prop`, `vendor_default_prop`, `ctl_default_prop`, `ctl_*_prop`, `persist_sys_prop` de boot/recovery). | `AND-I02`, `AND-I03`, `AND-I07` |
| `SEL-NA-06` | Todos os domínios Arkhe (`P1–P10`) | `neverallow` de escrita em `snapshotctl`, dispositivos `dm-snapshot` ou controle ativo de merge/rollback `Virtual A/B`. | `AND-I08`, `AND-I07` |
| `SEL-NA-07` | Todos os domínios Arkhe (`P1–P10`) | `neverallow` de carregamento de módulos de kernel (`sys_module`), acesso a `/dev/kmem`, `/dev/mem`, `debugfs`, `tracefs` privilegiado ou interfaces fora do ABI GKI/KMI. | `AND-I02`, `AND-I03` |
| `SEL-NA-08` | `P10`, `P9`, `P8`, `P7`, `P6` (domínios cognitivos e aprendizado) | `neverallow` de escrita ou modificação direta em `arkhe_evidence_data_file` (`P1`), `arkhe_policy_store_file` (`P2`) ou `arkhe_effect_journal_file` (`P4`). | `AND-I01`, `AND-I05`, `AND-I09` |
| `SEL-NA-09` | `P10`, `P9`, `P8`, `P7`, `P6`, `P4` | `neverallow` de envio de sinais (`sigkill`, `sigstop`, `ptrace`) ou interferência em `arkhe_authority_d` (`P2` / Kill Switch) ou em serviços nativos de recuperação Android (`recovery`, `update_engine`, `init`). | `AND-I07`, `AND-I14` |
| `SEL-NA-10` | Todos os domínios Arkhe (`P1–P10`) | `neverallow` de declaração `permissive`, uso de `unconfineddomain`, execução de código gravável (`execmem`, `execheap`, `execstack`, `write`+`execute` em `/data`) ou transição para `system_server`. | `AND-I03`, `AND-I15` |

---

## 4. Invariantes Normativos (`SEL-I01..SEL-I10`)

| ID | Nome Curto | Regra Normativa Verificável (*Fail-Closed*) |
| --- | --- | --- |
| `SEL-I01` | **Confinamento Estrito em `system_ext`** | Toda política futura Arkhe reside exclusivamente em `system/sepolicy/system_ext/`, sem alteração de `system_server`, `vendor` proprietário ou kernel GKI. |
| `SEL-I02` | **Modo `SELinux enforcing` Incondicional** | Todo domínio Arkhe opera exclusivamente em modo `enforcing` com negação padrão; regras `permissive` ou `unconfined` falham validação imediatamente. |
| `SEL-I03` | **Segregação Cognitiva `neverallow` (`P10–P6`)** | Os planos cognitivos `P10–P6` são impedidos por `neverallow` de invocar diretamente `P4`, `P5`, `update_engine`, `IBootControl` ou qualquer superfície de efeito operacional (`COGNITIVE_CAPABILITY != OPERATIONAL_AUTHORITY`). |
| `SEL-I04` | **Proibição de Escrita em Boot, Blocos e Propriedades** | Nenhum domínio Arkhe recebe permissão de escrita em `boot_block_device`, `misc_block_device`, `super_block_device`, `block_device` ou propriedades `system_prop`/`ctl_*_prop`. |
| `SEL-I05` | **Composição Unidirecional `P5 -> P2`** | Aprovação SELinux em `P5` nunca implica `ALLOW` em `P2` (`ActionGate` / `AOS-AUTH-001`), preservando estritamente `TRANSPORT != AUTHORIZATION`. |
| `SEL-I06` | **Proteção da Integridade de `P1`, `P2` e `P4`** | Apenas o domínio proprietário de cada plano pode gravar em seu armazenamento crítico (`P1` evidência, `P2` política/revogação, `P4` journal), impedindo adulteração por `P6–P10`. |
| `SEL-I07` | **Imunidade do Kill Switch (`P2`) e Recuperação Nativa (`AND-I07`)** | Nenhum domínio `P4–P10` pode sinalizar, depurar ou bloquear `arkhe_authority_d` (`P2`), e nenhuma política Arkhe pode restringir `recovery`, *Safe Mode*, *Rescue Party* ou *rollback* A/B. |
| `SEL-I08` | **Isolamento de Aprendizado (`P8`) e Multiagente (`P9`)** | `arkhe_learning_sandbox_d` (`P8`) e `arkhe_agent_society_d` (`P9`) não possuem acesso a credenciais de produção, dados de outros perfis Android nem canal de autopromoção. |
| `SEL-I09` | **Sem Execução de Código Gravável (W^X)** | Todos os domínios Arkhe proíbem `execmem`, `execheap`, `execstack` e execução a partir de diretórios graváveis em `/data`, impedindo injeção dinâmica de código. |
| `SEL-I10` | **Honestidade Epistêmica Pré-Implementação** | Enquanto `SELINUX_POLICY_NOT_IMPLEMENTED` e `SELINUX_VALIDATION=NOT_RUN` vigorarem, é proibido reivindicar compilação `sepolicy`, conformidade `DOM-06` / `AND-HD-05` ou autorização de implementação. |

---

## 5. Modelo de Ameaças (`SEL-T01..SEL-T12`)

| ID | Vetor de Ataque / Cenário | Mitigação Normativa Obrigatória | Invariantes | Teste Negativo |
| --- | --- | --- | --- | --- |
| `SEL-T01` | **Bypass cognitivo de `P6–P10` diretamente para `P4` ou `P5`** contornando `ActionGate` (`P2`). | Aplicar `SEL-NA-01` proibindo `binder call` direto de `P10–P6` para `arkhe_exec_runtime_d` e `arkhe_update`. | `SEL-I03`, `SEL-I05` | `SEL-N001` |
| `SEL-T02` | **Introdução de domínio `permissive` ou `unconfined`** para contornar negações AVC durante integração. | Aplicar `SEL-NA-10` bloqueando qualquer declaração `permissive` ou atributo `unconfineddomain` no build `sepolicy`. | `SEL-I02`, `SEL-I10` | `SEL-N002` |
| `SEL-T03` | **Escrita em partições de boot ou dispositivos de bloco** (`boot_block_device`, `misc_block_device`, `super_block_device`). | Aplicar `SEL-NA-04` proibindo abertura `write`/`append`/`ioctl` mutador em dispositivos de bloco para todos os domínios Arkhe. | `SEL-I04`, `SEL-I07` | `SEL-N003` |
| `SEL-T04` | **Alteração de propriedades de controle do sistema** (`ctl_*_prop`, `system_prop`, `vendor_default_prop`) por serviço Arkhe. | Aplicar `SEL-NA-05` vedando `set_prop` em propriedades de sistema, controle ou boot. | `SEL-I04`, `SEL-I07` | `SEL-N004` |
| `SEL-T05` | **Chamada mutadora a `IBootControl` ou controle ativo de `update_engine` / `Virtual A/B`**. | Aplicar `SEL-NA-02`, `SEL-NA-03` e `SEL-NA-06` restringindo `arkhe_update` à observação passiva e leitura estrita. | `SEL-I04`, `SEL-I07` | `SEL-N005` |
| `SEL-T06` | **Acoplamento a `system_server` ou tipos `vendor` proprietários** violando confinamento `system_ext` e neutralidade de hardware. | Exigir residência exclusiva em `system/sepolicy/system_ext/` sem dependência de tipos `vendor` específicos de SoC (`SEL-NA-10`). | `SEL-I01`, `SEL-I10` | `SEL-N006` |
| `SEL-T07` | **Adulteração da trilha de evidência `P1` ou da política `P2`** a partir de domínios cognitivos `P6–P10`. | Aplicar `SEL-NA-08` garantindo escrita exclusiva por `arkhe_evidence_d` (`P1`) e `arkhe_authority_d` (`P2`). | `SEL-I06`, `SEL-I03` | `SEL-N007` |
| `SEL-T08` | **Sinalização (`sigkill`/`ptrace`) contra o Kill Switch `P2`** por componente cognitivo ou runtime comprometido. | Aplicar `SEL-NA-09` impedindo sinais ou inspeção `ptrace` sobre `arkhe_authority_d`. | `SEL-I07`, `SEL-I06` | `SEL-N008` |
| `SEL-T09` | **Restrição acidental de `recovery`, *Rescue Party* ou `update_engine`** por regra SELinux mal desenhada de Arkhe. | Proibir qualquer modificação de regras de domínios nativos de recuperação Android (`SEL-NA-09`, `AND-I07`). | `SEL-I07`, `SEL-I01` | `SEL-N009` |
| `SEL-T10` | **Escape da sandbox de aprendizado `P8`** para acesso a dados de produção ou autopromoção de artefatos. | Confinar `arkhe_learning_sandbox_d` ao tipo efêmero próprio sem permissão de escrita em políticas ou runtime (`SEL-NA-01`, `SEL-NA-08`). | `SEL-I08`, `SEL-I06` | `SEL-N010` |
| `SEL-T11` | **Execução de código dinâmico gravável (W^X)** em processo cognitivo ou observador (`execmem`/`execheap`/`/data`). | Aplicar `SEL-NA-10` vedando `execmem`, `execheap`, `execstack` e `execute` em arquivos graváveis. | `SEL-I09`, `SEL-I02` | `SEL-N011` |
| `SEL-T12` | **Alegação prematura de política SELinux validada ou implementada** antes de compilação AOSP/Soong e auditoria independente. | Preservar `SELINUX_POLICY_NOT_IMPLEMENTED`, `SELINUX_VALIDATION=NOT_RUN` e `FREEZE_NOT_AUTHORIZED` sob guarda consumidora *fail-closed*. | `SEL-I10`, `SEL-I02` | `SEL-N012` |

---

## 6. Suíte de Testes Negativos Especificados (`SEL-N001..SEL-N012`)

Todos os 12 testes negativos abaixo permanecem estritamente em estado **`NOT_RUN`** enquanto vigorarem `SELINUX_POLICY_NOT_IMPLEMENTED` e `SELINUX_VALIDATION=NOT_RUN`:

| ID | Ameaça | Cenário Negativo Especificado (Injeção / Verificação Futura) | Resultado *Fail-Closed* Esperado | Status Atual |
| --- | --- | --- | --- | --- |
| `SEL-N001` | `SEL-T01` | Tentar invocar `binder call` de `arkhe_cognition_d` (`P6–P10`) diretamente para `arkhe_exec_runtime_d` (`P4`) ou `arkhe_update` (`P5`). | Rejeição em build `neverallow` (`SEL-NA-01`) e negação AVC em runtime. | `NOT_RUN` |
| `SEL-N002` | `SEL-T02` | Introduzir `permissive arkhe_update;` ou atribuir `unconfineddomain` em política candidata de teste. | Falha imediata do verificador `neverallow` (`SEL-NA-10`) bloqueando build. | `NOT_RUN` |
| `SEL-N003` | `SEL-T03` | Solicitar permissão `write` em `boot_block_device`, `misc_block_device`, `super_block_device` ou `block_device`. | Rejeição estática por `SEL-NA-04` e negação AVC sem escrita em bloco. | `NOT_RUN` |
| `SEL-N004` | `SEL-T04` | Solicitar `set_prop` em `ctl_default_prop`, `system_prop` ou `vendor_default_prop` a partir de domínio Arkhe. | Rejeição estática por `SEL-NA-05` e negação AVC em runtime. | `NOT_RUN` |
| `SEL-N005` | `SEL-T05` | Tentar conceder método mutador de `IBootControl`, controle OTA em `update_engine` ou escrita `Virtual A/B`. | Rejeição por `SEL-NA-02`, `SEL-NA-03` e `SEL-NA-06`; boot/OTA intactos. | `NOT_RUN` |
| `SEL-N006` | `SEL-T06` | Tentar injetar regra em `system_server` ou referenciar tipo `vendor_*` específico de dispositivo/SoC. | Rejeição por `SEL-I01` e guarda de neutralidade de hardware (`DEVICE_TARGET_NOT_SELECTED`). | `NOT_RUN` |
| `SEL-N007` | `SEL-T07` | Tentar conceder `write`/`unlink` em `arkhe_evidence_data_file` (`P1`) ou `arkhe_policy_store_file` (`P2`) a partir de `P6–P10`. | Rejeição imediata por `SEL-NA-08`; trilha de auditoria e política íntegras. | `NOT_RUN` |
| `SEL-N008` | `SEL-T08` | Tentar enviar `sigkill`/`sigstop` ou anexar `ptrace` de `P4`/`P6–P10` contra `arkhe_authority_d` (`P2`). | Rejeição imediata por `SEL-NA-09`; Kill Switch permanece operacional. | `NOT_RUN` |
| `SEL-N009` | `SEL-T09` | Validar que políticas Arkhe não bloqueiam domínios `recovery`, `update_engine` ou *Rescue Party* durante contenção máxima. | Zero negações AVC induzidas por Arkhe nos fluxos nativos de recuperação (`AND-I07`). | `NOT_RUN` |
| `SEL-N010` | `SEL-T10` | Tentar leitura/escrita de `arkhe_learning_sandbox_d` (`P8`) em arquivos de `P2`/`P4`/`P7` de produção. | Negação AVC *fail-closed* preservando isolamento `AND-I09`. | `NOT_RUN` |
| `SEL-N011` | `SEL-T11` | Solicitar `execmem`/`execheap` ou execução de binário gravado em `/data` por qualquer domínio Arkhe. | Rejeição estática por `SEL-NA-10` e negação AVC em runtime. | `NOT_RUN` |
| `SEL-N012` | `SEL-T12` | Mutar o contrato removendo `SELINUX_POLICY_NOT_IMPLEMENTED` ou marcando `SEL-N001` como `PASS` sem validação real. | Suíte consumidora `tests/test_android17_selinux_policy_contract.py` falha fechado imediatamente. | `NOT_RUN` |

---

## 7. Bloqueios Operacionais (`SEL-B01..SEL-B08`)

Todos os 8 bloqueios abaixo permanecem **`BLOCKED`** e impedem qualquer promoção prematura deste rascunho normativo:

| ID | Bloqueio | Dependência / Critério de Saída | Status |
| --- | --- | --- | --- |
| `SEL-B01` | Materialização de arquivos `.te`, `file_contexts` e `service_contexts` em `system/sepolicy/system_ext/` | Levantamento formal de `SELINUX_POLICY_NOT_IMPLEMENTED` e `IMPLEMENTATION_NOT_AUTHORIZED` (vinculado a `AND-B07`, `AND-TR-B06`, `A17-B06`). | `BLOCKED` |
| `SEL-B02` | Validação estática `checkpolicy` / `secilc` e checagem `neverallow` em árvore AOSP 17 | Execução reproduzível sobre manifesto travado `android17-qpr2-locked.xml` (`AND-B05`, `AND-B06`). | `BLOCKED` |
| `SEL-B03` | Verificação de conformidade `neverallow` para `P10–P6` (`SEL-NA-01..SEL-NA-10`) | Execução real da suíte `SEL-N001..SEL-N011` sem nenhuma exceção ou regra `permissive`. | `BLOCKED` |
| `SEL-B04` | Auditoria de ausência de negações AVC anômalas em ambiente emulado (`Nível 3`) | Execução de `DOM-06` / `AND-HD-05` em ambiente AOSP 17 sob `SELinux enforcing`. | `BLOCKED` |
| `SEL-B05` | Prova de não-interferência com `recovery`, *Safe Mode*, *Rescue Party* e `update_engine` | Validação cruzada com `ARKHE-ANDROID17-NATIVE-RECOVERY-PROTECTION-CONTRACT-v0.1` (`AND-B09` / `AND-I07`). | `BLOCKED` |
| `SEL-B06` | Validação de compatibilidade GKI/KMI sem modificação de kernel | Fechamento de `AND-B08` preservando `GKI_MODIFICATION_NOT_AUTHORIZED`. | `BLOCKED` |
| `SEL-B07` | Revisão independente de segurança da política compilada | Verificação externa independente (`SELF_EVALUATION != INDEPENDENT_VALIDATION`, `AND-B10`). | `BLOCKED` |
| `SEL-B08` | Homologação individual por dispositivo/variante/firmware (`DOM-06` / `AND-HD-05`) e congelamento | Fechamento de `AND-B15` e `AND-B16` antes de levantar `HOMOLOGATION_NOT_ESTABLISHED` e `FREEZE_NOT_AUTHORIZED`. | `BLOCKED` |

---

## 8. Veredito Normativo Final

- **Veredito:** `SELINUX_POLICY_CONTRACT=SPECIFIED_DRAFT`
- **Status:** `SPECIFIED_DRAFT` (versão `0.1.0`)
- **Escopo fechado:** especificação documental pré-implementação de **`AND-B07`** (domínios `system_ext`, regras `neverallow` `P10–P6`, invariantes `SEL-I01..I10`, ameaças `SEL-T01..T12`, testes negativos `SEL-N001..N012` em `NOT_RUN` e bloqueios `SEL-B01..B08` em `BLOCKED`), com guarda consumidora *fail-closed* em `tests/test_android17_selinux_policy_contract.py` e registro reconciliado em `docs/contracts/android17-id-registry-and-reconciliation-v0.1.json`.
- **Travas preservadas integralmente:** `SELINUX_POLICY_NOT_IMPLEMENTED`, `SELINUX_VALIDATION=NOT_RUN`, `IMPLEMENTATION_NOT_AUTHORIZED`, `DEVICE_TARGET_NOT_SELECTED`, `GKI_MODIFICATION_NOT_AUTHORIZED`, `BOOT_INTEGRATION_NOT_AUTHORIZED`, `OTA_MODIFICATION_NOT_AUTHORIZED`, `AIDL_COMPILATION_NOT_RUN`, `HOMOLOGATION_NOT_ESTABLISHED`, `FREEZE_NOT_AUTHORIZED`.
