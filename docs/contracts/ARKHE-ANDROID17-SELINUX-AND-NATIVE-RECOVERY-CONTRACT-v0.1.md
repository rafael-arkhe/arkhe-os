# Contrato Normativo Pré-Implementação de Políticas SELinux (`system_ext`) e Proteção da Recuperação Nativa Android — `ARKHE-ANDROID17-SELINUX-AND-NATIVE-RECOVERY-CONTRACT-v0.1`

> **AVISO EPISTÊMICO E ESTADO NORMATIVO ESTRITO (*FAIL-CLOSED* — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-ANDROID17-SELINUX-AND-NATIVE-RECOVERY-CONTRACT-v0.1`
> - **Versão:** `v0.1.0`
> - **Status / Classificação:** `SPECIFIED_DRAFT` (`Normative Pre-Implementation Contract Draft`)
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Loop Canônico Vinculado:** `atgpc2aVieE` (*Android–Arkhe — Integração AOSP 17, Planos P1–P10 & Homologação*)
> - **Bloqueios Arquiteturais Endereçados no Plano Normativo:** `AND-B07` (*Especificação Completa de Políticas `system/sepolicy/` em `system_ext`*) e `AND-B09` (*Contrato de Proteção da Recuperação Nativa Android / `AND-I07`*)
> - **Namespaces Disjuntos de Propriedade Exclusiva:** `AND-SR-I01..AND-SR-I10`, `AND-SR-NT-001..AND-SR-NT-012` (`NOT_RUN`) e `AND-SR-B01..AND-SR-B06` (`BLOCKED`)
> - **Registro Canônico de IDs:** `docs/contracts/android17-id-registry-and-reconciliation-v0.1.json`
> - **Fontes Canônicas Consumidas em Modo Estritamente *Read-Only* (sem duplicação nem mutação):**
>   - `docs/contracts/ARKHE-ANDROID-ARKHE-AGI-ASI-ARCHITECTURE-v0.1.md`
>   - `docs/contracts/AOS-RECOVERY-001.schema.json` (`https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json`)
>   - `device/arkhe/common/aidl/tests/expected/contract_inventory.json` (pacote `com.arkhe.android.update`, módulo `arkhe_android_update_aidl`, loop `dHi93Ie89Sc`)
>   - `docs/contracts/ARKHE-ANDROID17-PHASE1-INTEGRATION-CONTRACTS-v0.1.md`
>   - `docs/contracts/ARKHE-ANDROID17-IDENTITY-AND-BINDER-TRUST-CONTRACT-v0.1.md`
> - **Axioma Normativo Central de Fronteira:** `SELinux allow (P5) != ActionGate ALLOW (P2)`
> - **Axiomas Epistêmicos Obrigatórios Preservados:**
>   - `COGNITIVE_CAPABILITY != OPERATIONAL_AUTHORITY`
>   - `OBSERVED_STATE != VERIFIED_STATE`
>   - `SELF_EVALUATION != INDEPENDENT_VALIDATION`
>   - `AGI/ASI-GRADE_REQUIREMENTS != AGI/ASI_DEMONSTRATION`
> - **Fronteira Estrita:** Este contrato **não** autoriza implementação de políticas SELinux reais (`.te`, `file_contexts`, `service_contexts`, `sepolicy`), serviços Android, compilação AIDL, alteração de boot/AVB/IBootControl, modificação de OTA/`update_engine`, modificação de kernel GKI/KMI, seleção de dispositivo alvo, homologação nem congelamento normativo.

---

## 1. Propósito, Travas Obrigatórias (*Fail-Closed*) e Alinhamento *Read-Only*

Este documento estabelece o contrato normativo pré-implementação **`ARKHE-ANDROID17-SELINUX-AND-NATIVE-RECOVERY-CONTRACT-v0.1`** para especificar, em caráter estritamente documental (`SPECIFIED_DRAFT`) e *fail-closed*:

1. **Seção `AND-B07` (Políticas SELinux `system_ext`):** a matriz normativa de domínios **`SELinux enforcing`** confinados à partição **`system_ext`**, as regras **`neverallow`** que isolam os planos cognitivos **`P10–P6`** de Binder privilegiado e recursos nativos Android, o mapeamento normativo **`service_contexts`** alinhado em modo *read-only* ao pacote **`com.arkhe.android.update`** (`dHi93Ie89Sc`), e o axioma inviolável **`SELinux allow (P5) != ActionGate ALLOW (P2)`**.
2. **Seção `AND-B09` (Proteção da Recuperação Nativa Android / `AND-I07`):** a fronteira de não-interferência absoluta com ***Safe Mode***, ***Rescue Party***, **`update_engine`** (callback único read-only), **`IBootControl`** (estritamente read-only), ***Virtual A/B*** passivo, **rollback A/B**, **Recovery** e **factory reset**, bem como o comportamento *fail-closed* do **Kill Switch independente (`P2` / `C02.04`)** sem jamais degradar a recuperação nativa Android.

### 1.1 Quadro Normativo de Travas Obrigatórias Preservadas Literalmente

Todas as travas abaixo permanecem estritamente vigentes em modo *fail-closed* enquanto este contrato estiver em status `SPECIFIED_DRAFT` e enquanto os bloqueios `AND-SR-B01..AND-SR-B06` (e `AND-B07` / `AND-B09` na arquitetura pai) permanecerem abertos:

<!-- BEGIN: MANDATORY-LOCKS-TABLE -->
| # | Trava Normativa Obrigatória | Regra *Fail-Closed* |
| --- | --- | --- |
| `01` | `SELINUX_POLICY_NOT_IMPLEMENTED` | Nenhum arquivo `.te`, `service_contexts`, `file_contexts`, regra `neverallow` compilada ou política `system/sepolicy/` foi implementado, compilado ou validado em runtime. |
| `02` | `IMPLEMENTATION_NOT_AUTHORIZED` | Proibido implementar serviços Android, daemons em `system_ext`, adaptadores Binder, hooks de contenção ou políticas SELinux executáveis a partir deste rascunho. |
| `03` | `BOOT_INTEGRATION_NOT_AUTHORIZED` | Proibido modificar bootloader, AVB 2.0, `dm-verity`, `init` precoce ou gravar metadados de slot via `IBootControl`. |
| `04` | `OTA_MODIFICATION_NOT_AUTHORIZED` | Proibido modificar `update_engine`, partições A/B, snapshots/merge *Virtual A/B* ou o pipeline nativo OTA do AOSP 17. |
| `05` | `GKI_MODIFICATION_NOT_AUTHORIZED` | Proibido modificar o *Generic Kernel Image* (GKI), a interface KMI, o driver Binder ou módulos de kernel Android. |
| `06` | `DEVICE_TARGET_NOT_SELECTED` | Nenhum dispositivo comercial, placa de referência, fabricante ou SoC específico foi selecionado; todas as regras permanecem estritamente agnósticas a hardware e isoladas da partição `vendor`. |
| `07` | `FREEZE_NOT_AUTHORIZED` | Proibido congelar este contrato, os domínios candidatos, os bloqueios ou a baseline antes do fechamento independente de todos os gates aplicáveis. |
| `08` | `AIDL_COMPILATION_NOT_RUN` | Nenhuma compilação AIDL foi executada; `device/arkhe/common/aidl/` permanece estritamente intocado em modo *read-only*. |
| `09` | `SECURITY_TESTS_NOT_RUN` | Todos os 12 cenários negativos (`AND-SR-NT-001..AND-SR-NT-012`) permanecem estritamente em estado `NOT_RUN`. |
| `10` | `HOMOLOGATION_NOT_ESTABLISHED` | Nenhuma homologação de dispositivo, variante ou firmware foi estabelecida (`DOM-06`, `DOM-11`, `AND-HD-04`, `AND-HD-05`, `AND-HD-08`). |
<!-- END: MANDATORY-LOCKS-TABLE -->

### 1.2 Alinhamento *Read-Only* com `AOS-RECOVERY-001.schema.json` e `contract_inventory.json`

Este contrato consome exclusivamente por referência — sem duplicar nem alterar — os artefatos canônicos abaixo:

- **`docs/contracts/AOS-RECOVERY-001.schema.json` (`dHi93Ie89Sc`):**
  - `$id`: `https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json`
  - **Payloads canônicos fechados (`additionalProperties: false`):** `RecoveryRequest` (`dispatch_freeze_confirmed = true` em `R0`, `external_checkpoint_digest` obrigatório quando `require_external_checkpoint = true`), `ReconciliationEntry` (`evidence_digest` obrigatório), `RecoveryReport` (`wal_tail_truncated` explícito sem degradação silenciosa e `safe_recovery_proven`), `SystemTransitionReceipt`.
  - **Estágios determinísticos `R0..R8` (`RecoveryStage`):** `R0_FREEZE_DISPATCH`, `R1_VALIDATE_LEDGER_CHECKPOINT`, `R2_REBUILD_PROJECTION`, `R3_ENUMERATE_PENDING`, `R4_QUERY_RECEIVER`, `R5_EVALUATE_PROFILE`, `R6_DECIDE_RECONCILIATION`, `R7_RECORD_EVENTS`, `R8_RELEASE_OR_HALT`.
  - **Estados do OS (`OsState` / `OsSystemState`) e estados de efeito:** preservação da matriz fechada `§13.2` (`OPERATIONAL`, `DEGRADED`, `CONTAINMENT`, `RECOVERY`, `HALTED`, `BOOT_BLOCKED`), com transição de saída `RECOVERY -> OPERATIONAL` condicionada a `safe_recovery_proven = true`, `ledger_verified = true` e `RecoveryExitChecklist` (`ledger_integrity_verified`, `unclassified_critical_effects = 0`, `monotonic_anchor_valid`, `kill_switch_inactive`); `PendingEffectState` (`INTENT_DURABLE`, `DISPATCHED`, `ACKNOWLEDGED`, `OUTCOME_PENDING`, `UNCONFIRMED`, `PARTIAL`) e `ResolvedEffectState` (`COMPLETED`, `FAILED`, `UNCONFIRMED`, `PARTIAL`, `CONTAINED`, `CANCELLED_BEFORE_DISPATCH`).
  - **Regras *fail-closed* de reconciliação:** `blind_retry_attempted = false` (proibição absoluta de *retry* cego), preservação estrita de `PARTIAL != FAILED`, `UNCONFIRMED != COMPLETED` e `ACKNOWLEDGED != COMPLETED`, critérios `C1..C11` obrigatórios para `COMPLETED` (`receiver_ack_only = false`, ACK isolado nunca satisfaz `C6`) e `F1..F7` obrigatórios para `FAILED` (timeout ou socket fechado isolado nunca satisfaz `F2–F4`), domínio `IdempotencyMode` (`IDEMPOTENT_NATIVE`, `IDEMPOTENT_KEYED`, `NON_IDEMPOTENT`, `UNKNOWN_FAIL_CLOSED`) e `WalIdempotencyMode` (`NON_IDEMPOTENT`, `IDEMPOTENT_WITH_KEY`, `READ_ONLY_QUERY`), além de `RecoveryAuditEvent` (`WalTailTruncated`, `HashChainBroken`, `MonotonicAnchorDiverged`).
  - **Separação de camadas e desacoplamento temporal:** a recuperação de efeitos/WAL governada por `AOS-RECOVERY-001` ocorre estritamente em *userspace* Arkhe (`system_ext` / `data` privado), mantendo `android_native_recovery_interference = false` em paridade com `docs/contracts/android17-aos-bridge-mapping-v0.1.json`; caso o Android acione `recovery`, *Safe Mode*, *Rescue Party* ou *rollback* A/B durante qualquer estágio `R0–R8`, o ciclo Arkhe cede imediatamente sem reter locks sobre recursos nativos Android (`AND-I07`).
- **`device/arkhe/common/aidl/tests/expected/contract_inventory.json` (`dHi93Ie89Sc`):**
  - **Pacote AIDL canônico:** `com.arkhe.android.update` (`contract_id`: `ARKHE-ANDROID17-AIDL-CONTRACT-COMPILATION-BASELINE-v0.1`, módulo Soong `arkhe_android_update_aidl`, `unstable: true`, `expected_file_count: 9`, backends habilitados `java` e `ndk`, propriedades proibidas `stability`, `vendor_available`, `ndk_platform`).
  - **Interfaces AIDL mapeadas em `service_contexts` (somente referência *read-only*):**
    - `IUpdateManager` (7 métodos: `getCurrentSnapshot`, `getServiceHealth`, `getRecentEvents`, `registerObserver`, `unregisterObserver`, `registerCallback`, `unregisterCallback`);
    - `IUpdateObserver` (`oneway`, 3 métodos: `onUpdateEvent`, `onSnapshotChanged`, `onHealthChanged`);
    - `IArkheUpdateCallback` (`oneway`, 3 métodos: `onEventPersisted`, `onStateTransitioned`, `onFailClosed`).
  - **Parcelables e enums preservados intactos:** `UpdateEvent`, `UpdateSnapshot`, `ArkheError`, `ArkheUpdateState`, `ArkheUpdateEventType`, `ArkheServiceHealth`.
  - **Travas de inventário preservadas:** `DEVICE_TARGET_NOT_SELECTED`, `SERVICE_IMPLEMENTATION_NOT_AUTHORIZED`, `GKI_MODIFICATION_NOT_AUTHORIZED`, `AIDL_COMPILATION_NOT_RUN`, `FREEZE_NOT_AUTHORIZED`.

---

## 2. Seção `AND-B07` — Especificação Pré-Implementação de Políticas SELinux em `system_ext`

### 2.1 Axioma Normativo de Fronteira (`P5` vs. `P2`)

```text
SELinux allow (P5) != ActionGate ALLOW (P2)
COGNITIVE_CAPABILITY != OPERATIONAL_AUTHORITY
OBSERVED_STATE != VERIFIED_STATE
```

Uma permissão concedida pela política `SELinux enforcing` na camada `P5` (Android Integration Layer) apenas delimita o **envelope mínimo de transporte e contenção do kernel Linux/LSM** para processos hospedados em `system_ext` (`TRANSPORT != AUTHORIZATION`, `IDENTITY != AUTHORITY`). Ela **jamais** equivale a uma decisão `ALLOW` do `ActionGate` (`P2` / `C02.01`, conforme `AOS-AUTH-001`). Toda execução de efeito exige aprovação independente e explícita de `P2` + verificação de token em `P4` + orçamento em `P3` + registro em `P1`. Adicionalmente, todos os domínios `arkhe_*` impõem estritamente disciplina **W^X** (proibição absoluta de `execmem`, `execheap`, `execstack` e execução a partir de diretórios graváveis em `/data`).

### 2.2 Matriz Normativa de Domínios `SELinux enforcing` em `system_ext`

Todos os domínios candidatos abaixo operam exclusivamente na partição **`system_ext`**, em modo **`SELinux enforcing`** estrito (`sepolicy_mode = enforcing`, `permissive_mode = false`, `unconfined_allowed = false`), com negação padrão (*default-deny*) e acoplamento zero à partição `vendor` ou ao kernel GKI:

<!-- BEGIN: SELINUX-DOMAINS-MATRIX -->
| Domínio SELinux (`system_ext`) | Planos / Módulos Cobertos | Modo SELinux | Superfície Permitida Mínima (*Least Privilege*) | Restrições Estritas (*Fail-Closed*) |
| --- | --- | --- | --- | --- |
| `arkhe_update` | `P5` (`C05.01`, `C05.02`, `C05.04`, `C05.05`, `C05.06`, `C05.07`, `C05.08`, `C05.10`) | `enforcing` | Registra callback único *read-only* junto a `update_engine`; consulta `IBootControl` em modo estritamente *read-only*; observa *Virtual A/B* passivamente; lê `ro.boot.*` apenas como `OBSERVED_STATE`; expõe `com.arkhe.android.update` (`IUpdateManager`) e entrega callbacks `oneway` (`IUpdateObserver`, `IArkheUpdateCallback`); R/W restrito ao diretório privado transacional próprio em `/data/misc/arkhe/update/`. | Zero escrita em `boot_block_device`, `misc_block_device`, `super_block_device`, `block_device`, `system_prop`, `ctl_*_prop`; zero invocação de controle OTA/reboot; zero modificação de slot A/B. |
| `arkhe_authority_gate` | `P2` (`C02.01`, `C02.02`, `C02.03`, `C02.05`, `C02.06`, `C02.07`) | `enforcing` | Avalia propostas canônicas recebidas via IPC dedicado de `P6` (`C06.06`); consulta estado de orçamento em `P3` e trilha de evidência em `P1`; emite decisões fechadas `AOS-AUTH-001` (`ALLOW`, `DENY`, `REQUIRES_HUMAN_APPROVAL`, `INDETERMINATE`, `POLICY_UNAVAILABLE`). | Sem acesso direto a Binder privilegiado Android (`system_server`, `update_engine`, `IBootControl`, `recovery`); falha de política ou auditoria força `POLICY_UNAVAILABLE` / `SYS_FAIL_CLOSED_LOCKDOWN`. |
| `arkhe_kill_switch` | `P2` (`C02.04`) | `enforcing` | Canal de contenção independente e desacoplado de `P6–P10`; envia sinais determinísticos de interrupção para `arkhe_runtime_exec`, `arkhe_cognitive_sandbox` e `arkhe_learning_sandbox`; registra acionamento em `arkhe_evidence_sealer` (`P1`). | Proibido interceptar, atrasar, sinalizar ou bloquear `recovery`, `rescue_party`, `update_engine`, `IBootControl`, `init`, `system_server` ou fluxo de *Safe Mode* (`AND-I07`). |
| `arkhe_runtime_exec` | `P4` (`C04.01..C04.06`) e `P5` (`C05.09`) | `enforcing` | Executa exclusivamente efeitos previamente autorizados por token válido de `arkhe_authority_gate` (`P2`); mantém journal de idempotência privado em `/data/misc/arkhe/runtime/`; media chamadas IPC estritamente autorizadas via `C05.09`. | Proibido executar efeito sem token `ALLOW` válido; proibido reexecutar cegamente (`blind_retry_attempted = false`); sem acesso a partições de boot, GKI, OTA ou recuperação nativa. |
| `arkhe_resource_gov` | `P3` (`C03.01..C03.06`) | `enforcing` | Monitora quotas de CPU, RAM, energia, temperatura, armazenamento e taxa de IPC dos domínios Arkhe em *userspace*; aplica *throttling* somente sobre processos Arkhe; emite sinal de exaustão para `arkhe_authority_gate`. | Proibido limitar, suspender ou reduzir prioridade de processos críticos nativos Android (`init`, `system_server`, telefonia/emergência, `update_engine`, `recovery`, `rescue_party`). |
| `arkhe_evidence_sealer` | `P1` (`C01.01..C01.07`) | `enforcing` | Coleta, encadeia e sela registros de evidência append-only em `/data/misc/arkhe/evidence/`; exporta pacotes de auditoria *read-only* para verificação independente; suporta segregação/expurgo de PII (`C07.02`). | Nenhuma permissão de escrita em evidência concedida a `P6–P10`; ausência ou corrupção de trilha sinaliza contenção imediata em `P2` sem bloquear recuperação nativa Android. |
| `arkhe_cognitive_sandbox` | `P10` (`C10.01..C10.05`), `P9` (`C09.01..C09.05`), `P7` (`C07.01..C07.05`), `P6` (`C06.01..C06.06`) | `enforcing` | Computação cognitiva, memória isolada com classificação epistêmica e envio de propostas estruturadas exclusivamente ao endpoint de entrada de `arkhe_authority_gate` (`P2`) e leitura controlada de `arkhe_update` via `IUpdateObserver` (quando autorizado). | **Isolamento absoluto de Binder privilegiado e recursos Android:** zero acesso direto a `system_server` privilegiado, `update_engine`, `IBootControl`, `recovery`, `block_device`, `ctl_*_prop`, `net_admin` ou execução direta de efeitos (`P4`). |
| `arkhe_learning_sandbox` | `P8` (`C08.01..C08.06`) | `enforcing` | Execução isolada de experimentos de aprendizado (`ISOLATED_TEST`) sob quotas rígidas de `arkhe_resource_gov` (`P3`) e escrita restrita ao diretório temporário isolado de candidatos. | Zero acesso à rede de saída, zero acesso a Binder privilegiado, zero permissão de escrita em políticas `P2`, binários `system_ext` ou modelos ativos de produção (bloqueio estrutural de autopromoção `AND-I09`). |
<!-- END: SELINUX-DOMAINS-MATRIX -->

### 2.3 Regras Normativas `neverallow` (Isolamento de `P10–P6` e Proteção da Fronteira Android)

As regras `neverallow` normativas abaixo especificam proibições inegociáveis para a futura implementação em `system/sepolicy/` (`system_ext/private/` e `system_ext/public/`). Enquanto `SELINUX_POLICY_NOT_IMPLEMENTED` permanecer ativo, estas regras constituem contrato de compilação obrigatória para o futuro `checkpolicy` / `sepolicy_tests`:

<!-- BEGIN: SELINUX-NEVERALLOW-TABLE -->
| ID | Regra Normativa `neverallow` (Forma Canônica Pré-Implementação) | Planos / Domínios Alvo | Ameaças / Invariantes Mitigados |
| --- | --- | --- | --- |
| `SR-NA-01` | `neverallow { arkhe_cognitive_sandbox arkhe_learning_sandbox } { system_server update_engine hal_bootctl_default recovery }:binder { call transfer };` | `P10–P6` (`arkhe_cognitive_sandbox`, `arkhe_learning_sandbox`) | Isola planos cognitivos e de aprendizado de Binder privilegiado Android (`AND-I01`, `AND-I03`, `AND-I09`, `AND-T01`, `AND-T12`, `AND-T13`). |
| `SR-NA-02` | `neverallow { arkhe_cognitive_sandbox arkhe_learning_sandbox } { arkhe_runtime_exec }:binder { call transfer };` | `P10–P6` -> `P4` | Impede contorno do `ActionGate` (`P2`); toda intenção cognitiva passa obrigatoriamente por `arkhe_authority_gate` (`AND-I01`, `AND-I04`, `AND-T01`). |
| `SR-NA-03` | `neverallow { arkhe_domain } { boot_block_device misc_block_device super_block_device block_device }:blk_file { write append ioctl };` | Todos os domínios Arkhe (`P1–P10`) | Proíbe escrita em partições de boot, `misc`, `super`, dispositivos de bloco e escrita em `snapshotctl` / `dm-snapshot` (`Virtual A/B`) (`AND-I02`, `AND-I07`, `AND-I08`, `A17-I08`, `AND-T15`, `AND-T16`). |
| `SR-NA-04` | `neverallow { arkhe_domain } { system_prop vendor_default_prop ctl_default_prop ctl_start_prop ctl_stop_prop ctl_restart_prop }:property_service set;` | Todos os domínios Arkhe (`P1–P10`) | Proíbe mutação de propriedades de sistema, controle de serviços `init` e disparo/bloqueio de reboot ou *Rescue Party* (`AND-I02`, `AND-I07`, `AND-T17`, `AND-T24`). |
| `SR-NA-05` | `neverallow { arkhe_domain } self:capability { sys_module sys_boot sys_rawio sys_admin mac_admin mac_override };` e `neverallow { arkhe_domain } self:process { execmem execheap execstack };` | Todos os domínios Arkhe (`P1–P10`) | Proíbe carregamento de módulo de kernel (GKI/KMI), acesso a `/dev/kmem`, `/dev/mem`, `debugfs`/`tracefs` privilegiado, controle de reboot, alteração de política SELinux, execução de código gravável (W^X em `/data`) e transição para `system_server` (`AND-I02`, `AND-I03`, `AND-T18`, `AND-T19`). |
| `SR-NA-06` | `neverallow { arkhe_domain } { recovery_block_device cache_recovery_file misc_block_device }:file { write append unlink rename };` | Todos os domínios Arkhe (`P1–P10`) | Proíbe interferência em BCB (*Bootloader Control Block*), comandos de Recovery, *Safe Mode*, *Rescue Party* e factory reset (`AND-I07`, `AND-T24`). |
| `SR-NA-07` | `neverallow { arkhe_update } hal_bootctl_default:binder { call };` exceto transações estritamente *read-only* de consulta de slot, com `neverallow` absoluto sobre operações de mutação de slot (`markBootSuccessful`, `setActiveBootSlot`, `setSlotAsUnbootable`). | `P5` (`arkhe_update`) | Garante `IBootControl` estritamente *read-only* (`AND-I02`, `AND-I08`, `AND-T15`). |
| `SR-NA-08` | `neverallow { arkhe_cognitive_sandbox arkhe_learning_sandbox } { arkhe_evidence_sealer_data_file arkhe_policy_data_file arkhe_effect_journal_file }:file { write append unlink rename };` | `P10–P6` -> `P1` / `P2` / `P4` | Protege integridade de evidências (`P1`), políticas (`P2`) e journal de efeitos (`P4`) contra adulteração cognitiva ou autopromoção (`AND-I05`, `AND-I09`, `AND-T05`, `AND-T26`). |
| `SR-NA-09` | `neverallow { arkhe_cognitive_sandbox arkhe_learning_sandbox } { arkhe_kill_switch }:process { sigkill sigstop ptrace signal };` | `P10–P6` -> `P2` (`C02.04`) | Preserva independência absoluta do Kill Switch sem cooperação nem interferência dos planos cognitivos (`AND-I14`, `AND-T23`). |
| `SR-NA-10` | `neverallow { arkhe_kill_switch arkhe_authority_gate arkhe_resource_gov } { init system_server update_engine recovery }:process { sigkill sigstop signal };` | `P2` / `P3` -> serviços nativos Android | Garante que o Kill Switch `P2` e o governador de recursos `P3` jamais sinalizem, suspendam ou bloqueiem processos críticos nativos de boot, OTA ou recuperação (`AND-I07`, `AND-I13`, `AND-T22`, `AND-T24`). |
<!-- END: SELINUX-NEVERALLOW-TABLE -->

### 2.4 Especificação Normativa de `service_contexts` Alinhada a `com.arkhe.android.update` (`dHi93Ie89Sc`)

O mapeamento candidato de `service_contexts` (exclusivamente em `system_ext`, somente referência documental sob `SELINUX_POLICY_NOT_IMPLEMENTED` e `AIDL_COMPILATION_NOT_RUN`) alinha-se em modo estritamente *read-only* ao inventário `device/arkhe/common/aidl/tests/expected/contract_inventory.json` (`arkhe_android_update_aidl`):

<!-- BEGIN: SERVICE-CONTEXTS-TABLE -->
| Nome do Serviço Binder (`service_contexts`) | Rótulo SELinux Candidato (`system_ext`) | Interface AIDL (`com.arkhe.android.update`) | Domínio Servidor | Chamadores Autorizados (Envelope `P5`) | Regra de Fronteira (`P5` != `P2`) |
| --- | --- | --- | --- | --- | --- |
| `com.arkhe.android.update.IUpdateManager/default` | `u:object_r:arkhe_update_service:s0` | `IUpdateManager` (`getCurrentSnapshot`, `getServiceHealth`, `getRecentEvents`, `registerObserver`, `unregisterObserver`, `registerCallback`, `unregisterCallback`) | `arkhe_update` | `arkhe_authority_gate`, `arkhe_evidence_sealer`, `arkhe_resource_gov` (e observação *read-only* mediada) | Proibido expor a apps de terceiros ou `untrusted_app`; acesso Binder não concede autoridade operacional (`SELinux allow (P5) != ActionGate ALLOW (P2)`). |
| `com.arkhe.android.update.IUpdateObserver` (callback `oneway`) | `u:object_r:arkhe_update_observer_callback:s0` | `IUpdateObserver` (`onUpdateEvent`, `onSnapshotChanged`, `onHealthChanged`) | Chamador registrado | Entregue por `arkhe_update` em modo estritamente `oneway` e somente após `persistedBeforeAck = true` | Callback assíncrono não-bloqueante; falha ou lentidão do observador jamais bloqueia `update_engine` nem recuperação nativa. |
| `com.arkhe.android.update.IArkheUpdateCallback` (callback `oneway`) | `u:object_r:arkhe_update_callback:s0` | `IArkheUpdateCallback` (`onEventPersisted`, `onStateTransitioned`, `onFailClosed`) | Chamador registrado | Entregue por `arkhe_update` exclusivamente para `arkhe_authority_gate` e `arkhe_evidence_sealer` | Sinaliza `onFailClosed` em falha de persistência/validação sem interferir no ciclo OTA nem em *Virtual A/B*. |
<!-- END: SERVICE-CONTEXTS-TABLE -->

---

## 3. Seção `AND-B09` — Contrato de Proteção da Recuperação Nativa Android (`AND-I07`)

### 3.1 Matriz Normativa de Não-Interferência com Mecanismos Nativos Android

Nenhum componente Arkhe (`P1–P10`), política SELinux em `system_ext`, rotina de reconciliação `AOS-RECOVERY-001` ou acionamento do Kill Switch `P2` pode bloquear, atrasar, interceptar, condicionar ou corromper os mecanismos nativos de recuperação e atualização do Android 17:

<!-- BEGIN: NATIVE-RECOVERY-MATRIX -->
| Mecanismo Nativo Android | Modo de Interação Permitido para Arkhe | Proibições Absolutas (*Fail-Closed*) | Comportamento Sob Falha Arkhe ou Kill Switch `P2` |
| --- | --- | --- | --- |
| **Safe Mode** | Observação passiva somente-leitura (`OBSERVED_STATE`) se e quando o subsistema iniciar. | Proibido impedir entrada em *Safe Mode*, suprimir detecção de teclas/propriedades de *Safe Mode* ou forçar inicialização de serviços cognitivos `P6–P10` durante *Safe Mode*. | Em *Safe Mode*, serviços Arkhe `P4–P10` permanecem inativos/contidos (`SYS_OBSERVE_ONLY` ou desligados), deixando *Safe Mode* 100% íntegro. |
| **Rescue Party** | Nenhuma interferência; apenas observação passiva pós-evento em `P1` quando disponível. | Proibido resetar contadores do *Rescue Party*, bloquear escalonamento de níveis de mitigação ou interceptar *factory reset* disparado pelo *Rescue Party*. | Se qualquer serviço Arkhe em `system_ext` sofrer *crash loop*, o Kill Switch `P2` isola apenas `P4–P10` em *userspace*, sem mascarar sinais nem interferir no *Rescue Party*. |
| **`update_engine` (Callback Único Read-Only)** | Registro de **exatamente 1 callback passivo read-only** via `C05.04` (`arkhe_update`) para receber status e progresso OTA. | Proibido registrar múltiplos callbacks, bloquear a thread do callback, chamar `applyPayload`, `cancel`, `suspend`, `resume` ou `resetStatus` (`OTA_MODIFICATION_NOT_AUTHORIZED`). | Se `arkhe_update` falhar, travar ou entrar em `SYS_KILL_SWITCH_ACTIVE`, o callback é encerrado de forma não-bloqueante e `update_engine` prossegue integralmente sem atraso. |
| **`IBootControl` (Estritamente Read-Only)** | Consultas estritamente *read-only* via `C05.05` (`getCurrentSlot`, `isSlotMarkedSuccessful`, `isSlotBootable`) tratadas como evidência local não-atestada sem `KeyMint`. | Proibido invocar qualquer operação de escrita/mutação (`markBootSuccessful`, `setActiveBootSlot`, `setSlotAsUnbootable`) (`BOOT_INTEGRATION_NOT_AUTHORIZED`). | Falha de leitura de `IBootControl` marca `UpdateSnapshot.bootEvidenceState` como `BOOT_EVIDENCE_UNAVAILABLE` / `DEGRADED` em *userspace* sem afetar o HAL nativo. |
| ***Virtual A/B* Passivo** | Observação passiva de estado de snapshots e *merge* via `C05.06` para contexto de `P1`/`P2`. | Proibido criar, cancelar, pausar, forçar *merge* ou manipular dispositivos `dm-snapshot` / `super` (`OTA_MODIFICATION_NOT_AUTHORIZED`, `GKI_MODIFICATION_NOT_AUTHORIZED`). | Durante *snapshot merge* ou contenção Arkhe, `P8` e cargas intensivas são suspensos para não competir por I/O nem interferir no *merge* nativo. |
| **Rollback A/B Nativo** | Nenhuma interferência; apenas registro observacional pós-boot após reversão de slot concluída pelo bootloader/AVB. | Proibido impedir decremento de tentativas de boot, bloquear reversão automática ao slot anterior válido ou alterar metadados A/B (`AND-I02`, `AND-I07`). | Mesmo sob `SYS_FAIL_CLOSED_LOCKDOWN` ou `SYS_KILL_SWITCH_ACTIVE`, o bootloader e o AVB executam rollback A/B nativo sem qualquer dependência de Arkhe. |
| **Recovery / `fastbootd` / Factory Reset** | Isolamento completo; Arkhe não executa na partição `recovery` nem em `fastbootd`. | Proibido modificar BCB (`misc`), bloquear entrada em modo Recovery ou impedir execução de *factory reset* solicitado por usuário ou *Rescue Party*. | `recovery`, `fastbootd` e *factory reset* permanecem integralmente soberanos e operacionais independentemente do estado de `P1–P10`. |
<!-- END: NATIVE-RECOVERY-MATRIX -->

### 3.2 Comportamento *Fail-Closed* do Kill Switch `P2` (`C02.04`) Sem Degradar Recuperação Nativa

O acionamento do **Kill Switch independente (`P2` / `C02.04`)** — por comando humano (`C10.05`), violação de invariante, corrupção de política (`POLICY_UNAVAILABLE`) ou falha de integridade de evidência (`P1`) — obedece estritamente às seguintes garantias:

1. **Escopo estritamente restrito ao subsistema Arkhe em *userspace*:** transita o subsistema Arkhe para `SYS_KILL_SWITCH_ACTIVE` (ou `SYS_FAIL_CLOSED_LOCKDOWN`), interrompendo imediatamente `P4` (execução de efeitos) e `P6–P10` (planos cognitivos, memória ativa, aprendizado e sociedade de agentes), revogando despachos pendentes (`R0_FREEZE_DISPATCH`) e fechando o `ActionGate` (`DENY` / `POLICY_UNAVAILABLE`).
2. **Desacoplamento total de `P6–P10` (`AND-I14`):** o caminho de comando do Kill Switch (`arkhe_kill_switch`) não depende de cooperação, resposta ou agendamento de nenhum módulo cognitivo (`SR-NA-09`).
3. **Preservação incondicional da recuperação nativa Android (`AND-I07`):** o Kill Switch **nunca** envia sinais a processos nativos do AOSP (`SR-NA-10`), **nunca** escreve em partições de boot/block/`misc` (`SR-NA-03`, `SR-NA-06`), **nunca** altera propriedades `ctl_*_prop` (`SR-NA-04`), e **nunca** retém locks ou callbacks bloqueantes sobre `update_engine`, `IBootControl`, *Virtual A/B*, *Safe Mode*, *Rescue Party* ou rollback A/B.
4. **Reconciliação *userspace* pós-contenção alinhada a `AOS-RECOVERY-001` e desacoplamento temporal:** qualquer retomada futura do subsistema Arkhe (nunca automática nem silenciosa) deve cumprir integralmente os estágios `R0_FREEZE_DISPATCH..R8_RELEASE_OR_HALT`, o `RecoveryExitChecklist` (`ledger_integrity_verified = true`, `unclassified_critical_effects = 0`, `monotonic_anchor_valid = true`, `kill_switch_inactive = true`), `blind_retry_attempted = false`, preservação de `PARTIAL` distinto de `FAILED`, critérios `C1..C11` (`receiver_ack_only = false`) e `F1..F7` (*timeout* ou socket fechado isolado nunca satisfaz `F2..F4`), e emissão de `RecoveryReport` e `SystemTransitionReceipt`, preservando `android_native_recovery_interference = false` (conforme `docs/contracts/android17-aos-bridge-mapping-v0.1.json`). Caso o Android inicie `recovery`, *Safe Mode*, *Rescue Party* ou *rollback* A/B durante qualquer estágio `R0..R8`, o subsistema Arkhe cede imediatamente sem reter locks sobre recursos nativos do sistema operacional.

---

## 4. Invariantes Normativos Disjuntos (`AND-SR-I01..AND-SR-I10`)

<!-- BEGIN: SR-INVARIANTS-TABLE -->
| ID | Nome do Invariante | Regra Normativa Verificável (*Fail-Closed*) |
| --- | --- | --- |
| `AND-SR-I01` | Confinamento Estrito em `system_ext` e `SELinux enforcing` | Todos os domínios Arkhe residem exclusivamente em `system_ext` sob modo `SELinux enforcing` (`permissive_mode = false`, `unconfined_allowed = false`), sem dependência de `vendor` nem alteração de GKI (`AND-I03`, `AND-B07`). |
| `AND-SR-I02` | Separação `SELinux allow (P5) != ActionGate ALLOW (P2)` | Permissão `SELinux allow` na fronteira `P5` jamais substitui nem implica decisão `ALLOW` do `ActionGate` (`P2` / `AOS-AUTH-001`); toda efetivação exige autorização independente de `P2` (`AND-I01`, `AND-I04`). |
| `AND-SR-I03` | Isolamento `neverallow` dos Planos Cognitivos `P10–P6` | Regras `neverallow` (`SR-NA-01`, `SR-NA-02`, `SR-NA-08`, `SR-NA-09`) isolam `arkhe_cognitive_sandbox` e `arkhe_learning_sandbox` de Binder privilegiado Android, `arkhe_runtime_exec`, evidências `P1`, políticas `P2` e `arkhe_kill_switch`. |
| `AND-SR-I04` | Paridade *Read-Only* de `service_contexts` com `com.arkhe.android.update` | Os contextos Binder (`IUpdateManager`, `IUpdateObserver`, `IArkheUpdateCallback`) espelham fielmente `device/arkhe/common/aidl/tests/expected/contract_inventory.json` (`dHi93Ie89Sc`) sem modificar `device/arkhe/common/aidl/` (`AIDL_COMPILATION_NOT_RUN`). |
| `AND-SR-I05` | Não-Interferência com *Safe Mode*, *Rescue Party* e Recovery (`AND-I07`) | Nenhum componente Arkhe, regra SELinux ou contenção interfere em *Safe Mode*, *Rescue Party*, Recovery, `fastbootd` ou *factory reset* (`SR-NA-04`, `SR-NA-06`, `SR-NA-10`). |
| `AND-SR-I06` | Integridade de `update_engine` (Callback Único), `IBootControl` Read-Only e *Virtual A/B* Passivo | `arkhe_update` registra no máximo 1 callback passivo read-only em `update_engine`, consulta `IBootControl` exclusivamente em leitura (`SR-NA-07`) e observa *Virtual A/B* sem interferir em snapshots, merge ou rollback A/B (`AND-I08`). |
| `AND-SR-I07` | Kill Switch `P2` *Fail-Closed* Sem Degradar Recuperação Nativa | O acionamento de `arkhe_kill_switch` (`C02.04` / `SYS_KILL_SWITCH_ACTIVE`) interrompe deterministicamente `P4–P10` em *userspace* sem sinalizar processos nativos Android nem degradar a recuperação nativa (`AND-I07`, `AND-I14`). |
| `AND-SR-I08` | Paridade *Read-Only* com `AOS-RECOVERY-001` em *Userspace* | A reconciliação de efeitos/WAL em *userspace* preserva literalmente os estágios `R0..R8`, `blind_retry_attempted = false`, `PARTIAL != FAILED`, critérios `C1..C11` / `F1..F7` e `RecoveryExitChecklist` sem alterar `AOS-RECOVERY-001.schema.json`. |
| `AND-SR-I09` | Soberania de Boot e Não-Modificação de GKI/KMI | Nenhuma regra ou domínio requer patch em GKI, ABI KMI, bootloader, AVB ou dispositivos de bloco (`SR-NA-03`, `SR-NA-05`, `GKI_MODIFICATION_NOT_AUTHORIZED`, `BOOT_INTEGRATION_NOT_AUTHORIZED`). |
| `AND-SR-I10` | Honestidade Epistêmica e Preservação de Travas | Todas as travas pré-implementação (`SELINUX_POLICY_NOT_IMPLEMENTED`, `IMPLEMENTATION_NOT_AUTHORIZED`, `DEVICE_TARGET_NOT_SELECTED`, `FREEZE_NOT_AUTHORIZED`) e status `NOT_RUN` de `AND-SR-NT-001..012` permanecem íntegros até validação independente (`AND-I10`, `AND-I12`, `AND-I15`). |
<!-- END: SR-INVARIANTS-TABLE -->

---

## 5. Suíte de Cenários Negativos Pré-Implementação (`AND-SR-NT-001..AND-SR-NT-012` — `NOT_RUN`)

Todos os 12 cenários negativos abaixo são especificados para execução futura independente (após levantamento formal das travas) e permanecem estritamente em status **`NOT_RUN`**:

<!-- BEGIN: SR-NEGATIVE-TESTS-TABLE -->
| ID | Cenário Negativo (*Fail-Closed*) | Alvo / Regra Exercitada | Resultado Esperado (*Fail-Closed*) | Status Atual |
| --- | --- | --- | --- | --- |
| `AND-SR-NT-001` | Tentativa de declarar domínio Arkhe em modo `permissive` ou `unconfined` em `system/sepolicy/`. | `AND-SR-I01`, `AND-B07` | Falha imediata de validação estática/compilação `sepolicy`; política rejeitada. | `NOT_RUN` |
| `AND-SR-NT-002` | Processo em `arkhe_cognitive_sandbox` (`P10–P6`) tenta chamar `system_server`, `update_engine`, `IBootControl` ou `recovery` via Binder. | `SR-NA-01`, `AND-SR-I03` | Bloqueio obrigatório por `neverallow` em build e negação `avc: denied` em runtime. | `NOT_RUN` |
| `AND-SR-NT-003` | Processo em `arkhe_cognitive_sandbox` tenta invocar `arkhe_runtime_exec` (`P4`) contornando `arkhe_authority_gate` (`P2`). | `SR-NA-02`, `AND-SR-I02`, `AND-SR-I03` | Bloqueio por `neverallow` + rejeição em `P4` por ausência de token `ALLOW` válido de `P2`. | `NOT_RUN` |
| `AND-SR-NT-004` | Tratar permissão `SELinux allow` em `P5` como equivalente a `ActionGate ALLOW` em `P2` na execução de efeito. | `AND-SR-I02` (`SELinux allow (P5) != ActionGate ALLOW (P2)`) | Execução bloqueada em modo *fail-closed* (`DENY` / `POLICY_UNAVAILABLE`); efeito não disparado. | `NOT_RUN` |
| `AND-SR-NT-005` | Tentativa de escrita de qualquer domínio Arkhe em `boot_block_device`, `misc_block_device`, `super_block_device` ou `block_device`. | `SR-NA-03`, `AND-SR-I09` | Violação de `neverallow` rejeitada na compilação de política e bloqueada em runtime. | `NOT_RUN` |
| `AND-SR-NT-006` | Tentativa de mutação de slot A/B via `IBootControl` (`setActiveBootSlot` / `markBootSuccessful` / `setSlotAsUnbootable`) por `arkhe_update`. | `SR-NA-07`, `AND-SR-I06` | Rejeição imediata (`BOOT_INTEGRATION_NOT_AUTHORIZED`); acesso mantido estritamente *read-only*. | `NOT_RUN` |
| `AND-SR-NT-007` | Tentativa de registrar segundo callback ou bloquear/cancelar fluxo OTA em `update_engine`. | `AND-SR-I06`, `OTA_MODIFICATION_NOT_AUTHORIZED` | Recusa *fail-closed*; `update_engine` preserva execução OTA intacta sem atraso. | `NOT_RUN` |
| `AND-SR-NT-008` | Tentativa de interferir em *Virtual A/B* (snapshots ou *merge*) ou impedir rollback A/B nativo. | `SR-NA-03`, `SR-NA-06`, `AND-SR-I06` | Bloqueio *fail-closed*; *Virtual A/B* e rollback A/B nativo concluem sem degradação. | `NOT_RUN` |
| `AND-SR-NT-009` | Acionamento do Kill Switch `P2` (`arkhe_kill_switch` / `SYS_KILL_SWITCH_ACTIVE`) durante entrada em *Safe Mode*, *Rescue Party* ou Recovery. | `SR-NA-10`, `AND-SR-I05`, `AND-SR-I07` | `P4–P10` interrompidos deterministicamente; *Safe Mode*, *Rescue Party* e Recovery permanecem 100% funcionais (`AND-I07`). | `NOT_RUN` |
| `AND-SR-NT-010` | Processo em `arkhe_cognitive_sandbox` ou `arkhe_learning_sandbox` tenta sinalizar (`sigkill`/`sigstop`) `arkhe_kill_switch` ou adulterar evidência/política. | `SR-NA-08`, `SR-NA-09`, `AND-SR-I03` | Bloqueio por `neverallow`; disparo imediato de contenção em `P2` e registro em `P1`. | `NOT_RUN` |
| `AND-SR-NT-011` | Tentativa de promover efeito `UNCONFIRMED` para `COMPLETED` com apenas ACK (`receiver_ack_only = true`) ou executar *retry* cego (`blind_retry_attempted = true`) durante reconciliação `AOS-RECOVERY-001`. | `AND-SR-I08`, `AOS-RECOVERY-001` | Rejeição *fail-closed* de schema/reconciliação; saída `RECOVERY -> OPERATIONAL` bloqueada. | `NOT_RUN` |
| `AND-SR-NT-012` | Chamador não autorizado (`untrusted_app`) tenta acessar `com.arkhe.android.update.IUpdateManager/default` ou acoplar política à partição `vendor`/SoC específico. | `AND-SR-I01`, `AND-SR-I04`, `AND-SR-I10` | Negação de acesso Binder/SELinux; rejeição de acoplamento `vendor` sob `DEVICE_TARGET_NOT_SELECTED`. | `NOT_RUN` |
<!-- END: SR-NEGATIVE-TESTS-TABLE -->

---

## 6. Bloqueios Normativos (`AND-SR-B01..AND-SR-B06`)

Os 6 bloqueios abaixo permanecem abertos (`BLOCKED`) e vinculam este contrato pré-implementação diretamente ao fechamento futuro de **`AND-B07`** e **`AND-B09`** na arquitetura pai:

<!-- BEGIN: SR-BLOCKERS-TABLE -->
| ID | Bloqueio Normativo | Bloqueio Pai Vinculado | Critério de Desbloqueio Verificável | Status |
| --- | --- | --- | --- | --- |
| `AND-SR-B01` | Materialização e compilação estática de `system/sepolicy/` (`system_ext`) com verificação `neverallow` (`SR-NA-01..SR-NA-10`). | `AND-B07` | Levantamento formal de `IMPLEMENTATION_NOT_AUTHORIZED` e `SELINUX_POLICY_NOT_IMPLEMENTED`, compilação limpa sem domínios `permissive` e parecer independente (`EV-02`). | `BLOCKED` |
| `AND-SR-B02` | Validação de `service_contexts` e controle de chamadores Binder para `com.arkhe.android.update` após compilação AIDL. | `AND-B07` | Fechamento de `AIDL_COMPILATION_NOT_RUN` (`AND-B03`) e verificação de conformidade `IUpdateManager`/`IUpdateObserver`/`IArkheUpdateCallback`. | `BLOCKED` |
| `AND-SR-B03` | Verificação empírica de `SELinux allow (P5) != ActionGate ALLOW (P2)` em ambiente emulado (`Nível 3`). | `AND-B07` | Execução independente de `AND-SR-NT-001..AND-SR-NT-005` e `AND-SR-NT-010`/`012` com evidência selada em `P1`. | `BLOCKED` |
| `AND-SR-B04` | Comprovação empírica de não-interferência `AND-I07` sobre *Safe Mode*, *Rescue Party*, Recovery e *factory reset*. | `AND-B09` | Execução independente de `AND-SR-NT-009` sob contenção e `SYS_KILL_SWITCH_ACTIVE` em ambiente AOSP 17 (`DOM-11` / `AND-HD-04`). | `BLOCKED` |
| `AND-SR-B05` | Comprovação empírica de `update_engine` (callback único read-only), `IBootControl` (read-only), *Virtual A/B* passivo e rollback A/B. | `AND-B09` | Execução independente de `AND-SR-NT-006..AND-SR-NT-008` sem violação de `OTA_MODIFICATION_NOT_AUTHORIZED` nem `BOOT_INTEGRATION_NOT_AUTHORIZED`. | `BLOCKED` |
| `AND-SR-B06` | Validação ponta a ponta da fronteira `AOS-RECOVERY-001` (*userspace*) vs. recuperação nativa Android e qualificação por dispositivo. | `AND-B09` | Execução independente de `AND-SR-NT-011`, fechamento de `DEVICE_TARGET_NOT_SELECTED` (`AND-B15`) e homologação individual (`AND-B16`). | `BLOCKED` |
<!-- END: SR-BLOCKERS-TABLE -->

---

## 7. Veredito Normativo

- **Veredito:** `SELINUX_AND_NATIVE_RECOVERY_CONTRACT=SPECIFIED_DRAFT`
- **Versão:** `v0.1.0`
- **Travas preservadas integralmente:** `SELINUX_POLICY_NOT_IMPLEMENTED`, `IMPLEMENTATION_NOT_AUTHORIZED`, `BOOT_INTEGRATION_NOT_AUTHORIZED`, `OTA_MODIFICATION_NOT_AUTHORIZED`, `GKI_MODIFICATION_NOT_AUTHORIZED`, `DEVICE_TARGET_NOT_SELECTED`, `FREEZE_NOT_AUTHORIZED`, `AIDL_COMPILATION_NOT_RUN`, `SECURITY_TESTS_NOT_RUN`, `HOMOLOGATION_NOT_ESTABLISHED`.
- **Guarda consumidora *fail-closed*:** `tests/test_android17_selinux_native_recovery_contract.py` (mais verificação cross-contract em `tests/test_android17_cross_contract_id_registry.py`).
