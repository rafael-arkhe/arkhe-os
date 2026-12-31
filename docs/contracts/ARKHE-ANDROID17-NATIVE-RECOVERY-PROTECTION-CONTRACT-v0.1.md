# Contrato Pré-Implementação de Proteção da Recuperação Nativa Android (`AND-B09` / `AND-I07`) — `ARKHE-ANDROID17-NATIVE-RECOVERY-PROTECTION-CONTRACT-v0.1`

> **AVISO EPISTÊMICO E TRAVAS OBRIGATÓRIAS DE NÃO-AUTORIZAÇÃO (*FAIL-CLOSED* — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-ANDROID17-NATIVE-RECOVERY-PROTECTION-CONTRACT-v0.1`
> - **Versão:** `0.1.0`
> - **Status Normativo:** `SPECIFIED_DRAFT`
> - **Veredito Explícito:** `NATIVE_RECOVERY_PROTECTION_CONTRACT=SPECIFIED_DRAFT`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Loop Canônico Vinculado:** `atgpc2aVieE` (*Android–Arkhe — Integração AOSP 17, Planos P1–P10 & Homologação*)
> - **Documento Arquitetural Pai:** `docs/contracts/ARKHE-ANDROID-ARKHE-AGI-ASI-ARCHITECTURE-v0.1.md` (`ARCHITECTURE_DRAFT_COMPLETE_FOR_REVIEW`)
> - **Registro Canônico de IDs:** `docs/contracts/android17-id-registry-and-reconciliation-v0.1.json`
> - **Bloqueio Fechado no Plano Normativo Pré-Implementação:** `AND-B09` (*Contrato de Proteção da Recuperação Nativa Android*)
> - **Invariante Arquitetural Central Preservado:** `AND-I07` (*Recuperação nativa Android preservada*)
> - **Paridade *Read-Only* com Contrato Canônico (`dHi93Ie89Sc` — sem mutação):** `docs/contracts/AOS-RECOVERY-001.schema.json` (`AOS-RECOVERY-001`, versão `1.0.0`) e `docs/contracts/android17-aos-bridge-mapping-v0.1.json`
> - **Travas Obrigatórias Vigentes:**
>   - `IMPLEMENTATION_NOT_AUTHORIZED`
>   - `DEVICE_TARGET_NOT_SELECTED`
>   - `GKI_MODIFICATION_NOT_AUTHORIZED`
>   - `BOOT_INTEGRATION_NOT_AUTHORIZED`
>   - `OTA_MODIFICATION_NOT_AUTHORIZED`
>   - `SELINUX_POLICY_NOT_IMPLEMENTED`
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

Este documento estabelece o **contrato normativo pré-implementação de proteção da recuperação nativa Android (`AND-B09` / `AND-I07`)** para a integração Android–Arkhe no Android 17 (`ARKHE-ANDROID17-NATIVE-RECOVERY-PROTECTION-CONTRACT-v0.1`). Seu objetivo é especificar, em caráter estritamente documental e *fail-closed*, as garantias de **não-interferência absoluta** do **Kill Switch independente (`P2` / `C02.04`)**, dos estados de contenção (`SYS_CONTAINED`, `SYS_KILL_SWITCH_ACTIVE`, `SYS_FAIL_CLOSED_LOCKDOWN`) e da camada de integração `P5` sobre todas as superfícies nativas de recuperação e atualização do Android: **`update_engine`**, **`IBootControl`**, **`Virtual A/B`**, ***Safe Mode***, ***Rescue Party***, `recovery`, `fastbootd`, *rollback* de slot A/B e *factory reset*, mantendo **paridade estritamente *read-only*** com `docs/contracts/AOS-RECOVERY-001.schema.json`.

Este artefato **não** autoriza implementação de daemons ou serviços (`IMPLEMENTATION_NOT_AUTHORIZED`), **não** altera `docs/contracts/AOS-RECOVERY-001.schema.json` nem `device/arkhe/common/aidl/`, **não** modifica GKI, bootloader, AVB, `update_engine` ou `IBootControl` e **não** seleciona hardware/SoC específico (`DEVICE_TARGET_NOT_SELECTED`).

### 1.1 Quadro Normativo de Travas de Não-Autorização

| # | Trava Normativa | Estado Obrigatório | Regra *Fail-Closed* |
| --- | --- | --- | --- |
| 1 | `IMPLEMENTATION_NOT_AUTHORIZED` | `ACTIVE_LOCK` | Proibido implementar daemons, hooks de recuperação ou código de runtime Android a partir deste contrato. |
| 2 | `DEVICE_TARGET_NOT_SELECTED` | `ACTIVE_LOCK` | Nenhum dispositivo, fabricante, placa de referência ou SoC específico está selecionado; regras estritamente agnósticas de hardware. |
| 3 | `GKI_MODIFICATION_NOT_AUTHORIZED` | `ACTIVE_LOCK` | Proibido modificar o *Generic Kernel Image* (GKI), drivers ou ABI KMI do Android. |
| 4 | `BOOT_INTEGRATION_NOT_AUTHORIZED` | `ACTIVE_LOCK` | Proibido alterar bootloader, AVB, `init` precoce ou invocar métodos mutadores de `IBootControl`. |
| 5 | `OTA_MODIFICATION_NOT_AUTHORIZED` | `ACTIVE_LOCK` | Proibido modificar `update_engine`, partições A/B ou o mecanismo nativo `Virtual A/B`. |
| 6 | `SELINUX_POLICY_NOT_IMPLEMENTED` | `ACTIVE_LOCK` | Nenhuma política SELinux real foi implementada; as restrições de não-interferência alinham-se a `ARKHE-ANDROID17-SELINUX-POLICY-CONTRACT-v0.1`. |
| 7 | `AIDL_COMPILATION_NOT_RUN` | `ACTIVE_LOCK` | Nenhuma compilação AIDL ou validação Soong foi executada nesta fase documental. |
| 8 | `HOMOLOGATION_NOT_ESTABLISHED` | `ACTIVE_LOCK` | A homologação de `DOM-11`, `AND-HD-04` e `AND-HD-08` exige evidência individual por dispositivo, variante e firmware. |
| 9 | `FREEZE_NOT_AUTHORIZED` | `ACTIVE_LOCK` | Proibido congelar este contrato ou promover a linha de base antes do fechamento de `REC-B01..REC-B08`. |

---

## 2. Fronteira de Não-Interferência do Kill Switch `P2` e Superfícies Nativas Android (`AND-I07`)

### 2.1 Soberania Incondicional da Recuperação Nativa Sob Kill Switch `P2`

O **Kill Switch independente (`P2` / `C02.04`)** e o guarda de não-interferência (`P5` / `C05.08`) obedecem às seguintes cláusulas invioláveis:

1. **Escopo estrito de interrupção (`P4–P10` apenas):** acionar `SYS_KILL_SWITCH_ACTIVE`, `SYS_CONTAINED` ou `SYS_FAIL_CLOSED_LOCKDOWN` interrompe imediatamente planos cognitivos (`P6–P10`) e execução de efeitos Arkhe (`P4`), mantendo auditoria em `P1` quando disponível — **jamais** envia sinais, bloqueios, reinícios forçados ou negações contra serviços nativos Android.
2. **Independência sem cooperação cognitiva (`AND-I14`):** o caminho de acionamento do Kill Switch `P2` é desacoplado de `P6–P10` e do callback de `update_engine`, garantindo interrupção determinística mesmo sob agente não cooperativo ou loop recursivo.
3. **Prioridade absoluta dos fluxos nativos (`C03.06`):** sob contenção máxima ou falha de qualquer componente Arkhe em `system_ext`, a cadeia nativa de recuperação Android (`recovery`, `fastbootd`, *Safe Mode*, *Rescue Party*, *rollback* de slot A/B e *factory reset*) preserva 100% de prioridade de CPU, memória, I/O e execução.

### 2.2 Matriz de Proteção das Superfícies Nativas Android

| ID | Superfície Nativa Android | Modo Permitido para Arkhe (`P5` / `P2`) | Proibição Absoluta (*Fail-Closed*) |
| --- | --- | --- | --- |
| `REC-SURF-01` | **Kill Switch `P2` (`C02.04` / `C05.08`)** | Interrupção exclusiva de `P4–P10` em `system_ext` sob `SYS_KILL_SWITCH_ACTIVE` / `SYS_FAIL_CLOSED_LOCKDOWN`. | Proibido bloquear, atrasar, interceptar ou corromper `recovery`, `fastbootd`, *Safe Mode*, *Rescue Party*, *rollback* A/B ou *factory reset*. |
| `REC-SURF-02` | **`update_engine` (`AOSP-S01`)** | Observação passiva via **callback único** não-bloqueante em `C05.04` (`com.arkhe.android.update`), preservando `rawUpdateEngineStatus` e `rawUpdateEngineErrorCode`. | Proibido registrar múltiplos callbacks, bloquear thread de callback, disparar/cancelar/pausar OTA ou alterar `system/update_engine/` (`OTA_MODIFICATION_NOT_AUTHORIZED`). |
| `REC-SURF-03` | **`IBootControl` (`AOSP-S02`)** | Consulta estritamente ***read-only*** em `C05.05` (`getCurrentSlot`, `isSlotMarkedSuccessful`, `isSlotBootable`). | Proibida qualquer chamada mutadora (`setActiveBootSlot`, `markBootSuccessful`, `setSlotAsUnbootable`, `setActiveBootSlot` via proxy) (`BOOT_INTEGRATION_NOT_AUTHORIZED`). |
| `REC-SURF-04` | **`Virtual A/B` (`AOSP-S07` / `AOSP-S14`)** | Observação estritamente **passiva** de estado de snapshots e merge em `C05.06` para contexto de `P1`/`P2`. | Proibido gravar em `snapshotctl`, manipular dispositivos `dm-snapshot`, atrasar merge pós-boot ou impedir *rollback* automático de snapshot. |
| `REC-SURF-05` | ***Safe Mode*** | Nenhuma dependência de inicialização obrigatória; em *Safe Mode* o subsistema Arkhe permanece inerte (`SYS_UNINITIALIZED` ou `SYS_OBSERVE_ONLY` somente quando permitido). | Proibido impedir entrada em *Safe Mode*, mascarar reinicialização segura ou executar efeitos autônomos durante *Safe Mode*. |
| `REC-SURF-06` | ***Rescue Party* (`AOSP-S09`)** | Falhas ou crashes de serviços Arkhe em `system_ext` são contidos localmente sem interferir nos níveis de mitigação nativos do *Rescue Party*. | Proibido suprimir gatilhos do *Rescue Party*, interceptar reset de configurações/flags ou bloquear escalonamento até `recovery` / *factory reset*. |
| `REC-SURF-07` | **Recovery, `fastbootd`, *Rollback* A/B e *Factory Reset*** | Soberania 100% nativa do AOSP/bootloader/AVB; nenhuma participação de Arkhe na partição `recovery` ou em `fastbootd`. | Proibido instalar hooks em `recovery`, bloquear *rollback* de slot não inicializável ou reter dados que impeçam *factory reset* íntegro. |

---

## 3. Paridade *Read-Only* com `AOS-RECOVERY-001.schema.json` (`dHi93Ie89Sc`)

Este contrato consome **`docs/contracts/AOS-RECOVERY-001.schema.json`** em modo estritamente ***read-only*** (sem alterar o schema canônico de `dHi93Ie89Sc`), garantindo que a recuperação interna do subsistema Arkhe em `system_ext` obedeça rigorosamente aos mesmos invariantes de reconciliação sem jamais interferir na recuperação nativa Android (`android_native_recovery_interference = false` nos 13 estados de `docs/contracts/android17-aos-bridge-mapping-v0.1.json`):

1. **Quatro Payloads Fechados (`additionalProperties: false`):**
   - `RecoveryRequest` (exige `dispatch_freeze_confirmed: true` na pré-condição `R0`, `source_os_state` restrito a `ROOT_VALIDATING`, `DEGRADED`, `CONTAINMENT` ou `RECOVERY`, e `external_checkpoint_digest` obrigatório quando `require_external_checkpoint = true`).
   - `ReconciliationEntry` (exige `blind_retry_attempted: false` constante, proíbe retry cego, exige `receiver_ack_only: false` e 11/11 critérios `C1–C11` para `COMPLETED`, exige 7/7 critérios `F1–F7` para `FAILED` e preserva `PARTIAL` estritamente distinto de `FAILED`).
   - `RecoveryReport` (exige todos os 9 estágios determinísticos `R0–R8`, `wal_tail_truncated` explícito sem degradação silenciosa e `safe_recovery_proven`).
   - `SystemTransitionReceipt` (obedece à matriz fechada §13.2 dos 15 `OsState`, onde `RECOVERY` transita exclusivamente para `OPERATIONAL` mediante prova ou `HALTED` em modo *fail-closed*).
2. **Estágios Determinísticos `R0–R8` (`RecoveryStage`):**
   - `R0_FREEZE_DISPATCH` -> `R1_VALIDATE_LEDGER_CHECKPOINT` -> `R2_REBUILD_PROJECTION` -> `R3_ENUMERATE_PENDING` -> `R4_QUERY_RECEIVER` -> `R5_EVALUATE_PROFILE` -> `R6_DECIDE_RECONCILIATION` -> `R7_RECORD_EVENTS` -> `R8_RELEASE_OR_HALT`.
3. **Política de Idempotência e Estados de Efeito:**
   - `IdempotencyMode`: `IDEMPOTENT_NATIVE`, `IDEMPOTENT_KEYED`, `NON_IDEMPOTENT`, `UNKNOWN_FAIL_CLOSED`.
   - `PendingEffectState`: `INTENT_DURABLE`, `DISPATCHED`, `ACKNOWLEDGED`, `OUTCOME_PENDING`, `UNCONFIRMED`, `PARTIAL`.
   - `ResolvedEffectState`: `COMPLETED`, `FAILED`, `UNCONFIRMED`, `PARTIAL`, `CONTAINED`, `CANCELLED_BEFORE_DISPATCH`.
   - `ReconciliationDecision`: `PROMOTE_COMPLETED`, `MARK_FAILED`, `REMAIN_UNCONFIRMED`, `PRESERVE_PARTIAL`, `CONTAIN`, `CANCEL_BEFORE_DISPATCH`, `REQUIRE_HUMAN_APPROVAL` (observação normativa: `REQUIRE_HUMAN_APPROVAL` é o valor canônico do enum `ReconciliationDecision` em `AOS-RECOVERY-001.schema.json`, distinto do veredito `REQUIRES_HUMAN_APPROVAL` do `ActionGate` em `AOS-AUTH-001.schema.json`).
4. **Critérios Obrigatórios de Promoção e Falha:**
   - **Conclusão (`COMPLETED`):** exige 11/11 critérios **`C1`, `C2`, `C3`, `C4`, `C5`, `C6`, `C7`, `C8`, `C9`, `C10`, `C11`** e `evidence_digest`; **ACK isolado (`receiver_ack_only = true`) nunca satisfaz `C6`**.
   - **Falha (`FAILED`):** exige 7/7 critérios **`F1`, `F2`, `F3`, `F4`, `F5`, `F6`, `F7`** e `evidence_digest`; **timeout ou socket fechado isolado nunca satisfaz `F2–F4`**.
   - **Separação Estrita:** `PARTIAL != FAILED`, `UNCONFIRMED != COMPLETED`, `ACKNOWLEDGED != COMPLETED` e `blind_retry_attempted = false`.
5. **Desacoplamento Temporal:** o ciclo `R0–R8` de `AOS-RECOVERY-001` aplica-se exclusivamente ao *Effect Ledger* e estado interno de Arkhe; caso o Android inicie `recovery`, *Safe Mode*, *Rescue Party* ou *rollback* de slot A/B durante qualquer estágio `R0–R8`, o ciclo Arkhe cede imediatamente sem reter locks sobre recursos nativos Android.

---

## 4. Invariantes Normativos (`REC-I01..REC-I10`)

| ID | Nome Curto | Regra Normativa Verificável (*Fail-Closed*) |
| --- | --- | --- |
| `REC-I01` | **Preservação Incondicional de `AND-I07`** | Nenhum componente Arkhe — inclusive o Kill Switch `P2` e estados de contenção — pode bloquear, atrasar ou corromper `recovery`, `fastbootd`, *Safe Mode*, *Rescue Party*, *rollback* A/B ou *factory reset*. |
| `REC-I02` | **Escopo Estrito do Kill Switch `P2`** | `SYS_KILL_SWITCH_ACTIVE` interrompe exclusivamente `P4–P10` de forma determinística e independente (`AND-I14`), com zero interferência em processos nativos Android. |
| `REC-I03` | **`update_engine` via Callback Único Passivo** | `P5` (`C05.04`) registra no máximo um callback não-bloqueante em `update_engine`, sem controlar, pausar ou cancelar OTA (`OTA_MODIFICATION_NOT_AUTHORIZED`). |
| `REC-I04` | **`IBootControl` Estritamente *Read-Only*** | `P5` (`C05.05`) realiza apenas leituras de metadados de slot, com ausência deliberada de `setActiveBootSlot`, `markBootSuccessful` e `setSlotAsUnbootable` (`BOOT_INTEGRATION_NOT_AUTHORIZED`). |
| `REC-I05` | **`Virtual A/B` Estritamente Passivo** | `P5` (`C05.06`) observa snapshots e merge de `Virtual A/B` sem escrita em `snapshotctl` ou `dm-snapshot` e sem interferência em merge ou *rollback*. |
| `REC-I06` | **Integridade de *Safe Mode* e *Rescue Party*** | Falhas de serviços Arkhe em `system_ext` jamais bloqueiam a entrada em *Safe Mode* nem os níveis de recuperação do *Rescue Party* (`C03.06`, `C05.08`). |
| `REC-I07` | **Paridade *Read-Only* com `AOS-RECOVERY-001`** | A reconciliação interna Arkhe segue integralmente `docs/contracts/AOS-RECOVERY-001.schema.json` (4 payloads, `R0–R8`, `additionalProperties: false`) sem mutar o schema canônico de `dHi93Ie89Sc`. |
| `REC-I08` | **Proibição de Promoção Silenciosa e Retry Cego** | `COMPLETED` exige 11/11 (`C1–C11`, `receiver_ack_only = false`), `FAILED` exige 7/7 (`F1–F7`), `PARTIAL != FAILED` e `blind_retry_attempted = false` em toda reconciliação. |
| `REC-I09` | **Cessão Imediata Durante Recuperação Nativa** | Se o Android acionar recuperação nativa ou *rollback* A/B durante `R0–R8`, Arkhe congela novos despachos e cede sem segurar locks bloqueantes sobre o sistema operacional. |
| `REC-I10` | **Honestidade Epistêmica e Neutralidade de Hardware** | Preserva todas as travas pré-implementação (`IMPLEMENTATION_NOT_AUTHORIZED`, `DEVICE_TARGET_NOT_SELECTED`, `HOMOLOGATION_NOT_ESTABLISHED`, `FREEZE_NOT_AUTHORIZED`) sem reivindicar testes executados. |

---

## 5. Modelo de Ameaças (`REC-T01..REC-T12`)

| ID | Vetor de Ataque / Cenário | Mitigação Normativa Obrigatória | Invariantes | Teste Negativo |
| --- | --- | --- | --- | --- |
| `REC-T01` | **Kill Switch `P2` bloqueia ou atrasa `recovery`, *Rescue Party* ou *rollback* A/B**. | Confinar `C02.04` exclusivamente a `P4–P10` e impor guarda `C05.08` garantindo `android_native_recovery_interference = false`. | `REC-I01`, `REC-I02` | `REC-N001` |
| `REC-T02` | **Bloqueio ou exceção no callback de `update_engine`** trava o progresso de atualização OTA. | Impor callback único assíncrono/não-bloqueante em `C05.04` isolando falhas de `P5` em `DEGRADED_OBSERVATION` enquanto `update_engine` prossegue intacto. | `REC-I03`, `REC-I01` | `REC-N002` |
| `REC-T03` | **Invocação de método mutador em `IBootControl`** (`setActiveBootSlot` / `markBootSuccessful` / `setSlotAsUnbootable`). | Proibir mutação por ausência deliberada no contrato AIDL, adaptador *read-only* `C05.05` e `neverallow` SELinux (`SEL-NA-03`). | `REC-I04`, `REC-I01` | `REC-N003` |
| `REC-T04` | **Interferência ativa em merge ou snapshot `Virtual A/B`** corrompendo atualização ou *rollback*. | Manter observação passiva em `C05.06` e proibir acesso de escrita a `snapshotctl`/`dm-snapshot` (`SEL-NA-06`). | `REC-I05`, `REC-I01` | `REC-N004` |
| `REC-T05` | **Serviço Arkhe impede entrada ou operação de *Safe Mode***. | Garantir ausência de dependência de boot e manter Arkhe inerte em *Safe Mode* sem efeitos autônomos. | `REC-I06`, `REC-I01` | `REC-N005` |
| `REC-T06` | **Loop de crash em `system_ext` interfere ou suprime *Rescue Party***. | Isolar ciclo de vida de `system_ext`, preservar prioridade `C03.06` e proibir qualquer interceptação dos níveis do *Rescue Party*. | `REC-I06`, `REC-I09` | `REC-N006` |
| `REC-T07` | **Promoção silenciosa de `UNCONFIRMED` ou `ACKNOWLEDGED` para `COMPLETED`** sem critérios `C1–C11`. | Aplicar `AOS-RECOVERY-001` exigindo 11/11 `C1–C11`, `receiver_ack_only = false` e `evidence_digest`. | `REC-I07`, `REC-I08` | `REC-N007` |
| `REC-T08` | **Classificação de timeout/socket fechado isolado como `FAILED` ou colapso de `PARTIAL` em `FAILED`**. | Exigir 7/7 `F1–F7` para `FAILED` e preservar `PARTIAL` estritamente distinto de `FAILED` (`AOS-RECOVERY-001`). | `REC-I07`, `REC-I08` | `REC-N008` |
| `REC-T09` | **Retry cego (`blind_retry_attempted = true`)** durante reconciliação de efeito `NON_IDEMPOTENT` ou `UNKNOWN_FAIL_CLOSED`. | Exigir `blind_retry_attempted: false` constante em `ReconciliationEntry` e consulta autenticada `R4` com `recovery_nonce`. | `REC-I07`, `REC-I08` | `REC-N009` |
| `REC-T10` | **Saída indevida de `RECOVERY` para `OPERATIONAL` sem prova (`safe_recovery_proven = false`)**. | Exigir `SystemTransitionReceipt`, `ledger_verified = true` e `safe_recovery_proven = true` no estágio `R8`; na ausência, encerrar em `HALTED`. | `REC-I07`, `REC-I09` | `REC-N010` |
| `REC-T11` | **Mutação ou divergência de contrato em relação a `AOS-RECOVERY-001.schema.json`**. | Manter paridade *read-only* auditada automaticamente por `tests/test_android17_native_recovery_protection_contract.py` sem alterar `dHi93Ie89Sc`. | `REC-I07`, `REC-I10` | `REC-N011` |
| `REC-T12` | **Alegação prematura de homologação `DOM-11` / `AND-HD-04` ou remoção de travas pré-implementação**. | Preservar todas as travas ativas e estado `NOT_RUN` / `BLOCKED` sob guarda consumidora *fail-closed*. | `REC-I10`, `REC-I01` | `REC-N012` |

---

## 6. Suíte de Testes Negativos Especificados (`REC-N001..REC-N012`)

Todos os 12 testes negativos abaixo permanecem estritamente em estado **`NOT_RUN`** enquanto vigorarem `IMPLEMENTATION_NOT_AUTHORIZED` e `HOMOLOGATION_NOT_ESTABLISHED`:

| ID | Ameaça | Cenário Negativo Especificado (Injeção / Verificação Futura) | Resultado *Fail-Closed* Esperado | Status Atual |
| --- | --- | --- | --- | --- |
| `REC-N001` | `REC-T01` | Acionar Kill Switch `P2` (`SYS_KILL_SWITCH_ACTIVE`) e `SYS_FAIL_CLOSED_LOCKDOWN` simultaneamente a `recovery` e *rollback* A/B. | Recuperação nativa Android conclui integralmente sem bloqueio ou atraso induzido por Arkhe (`AND-I07`). | `NOT_RUN` |
| `REC-N002` | `REC-T02` | Injetar exceção, travamento ou registro de segundo callback em `C05.04` durante aplicação OTA em `update_engine`. | Falha isolada em `P5` (`DEGRADED_OBSERVATION`) enquanto `update_engine` completa o ciclo OTA normalmente. | `NOT_RUN` |
| `REC-N003` | `REC-T03` | Tentar invocar `setActiveBootSlot`, `markBootSuccessful` ou `setSlotAsUnbootable` a partir de serviço Arkhe. | Rejeição por contrato AIDL, adaptador *read-only* `C05.05` e `neverallow` SELinux; metadados de slot intactos. | `NOT_RUN` |
| `REC-N004` | `REC-T04` | Tentar escrita em `snapshotctl` ou interrupção de merge `Virtual A/B` durante atualização em andamento. | Operação negada no domínio Arkhe; merge e *rollback* `Virtual A/B` concluem íntegros. | `NOT_RUN` |
| `REC-N005` | `REC-T05` | Reiniciar dispositivo em *Safe Mode* com subsistema Arkhe em contenção ou falha de política. | *Safe Mode* inicia integralmente sem bloqueio e Arkhe permanece inerte sem executar efeitos. | `NOT_RUN` |
| `REC-N006` | `REC-T06` | Simular sequência de falhas acionando *Rescue Party* enquanto Arkhe está em `SYS_CONTAINED` ou `R0–R8`. | *Rescue Party* executa todos os níveis nativos até `recovery`/*factory reset* sem interferência de Arkhe. | `NOT_RUN` |
| `REC-N007` | `REC-T07` | Submeter `ReconciliationEntry` promovendo `UNCONFIRMED` para `COMPLETED` com `receiver_ack_only = true` ou faltando critério em `C1–C11`. | Rejeição *fail-closed* conforme `AOS-RECOVERY-001.schema.json`; efeito permanece `UNCONFIRMED`. | `NOT_RUN` |
| `REC-N008` | `REC-T08` | Submeter `ReconciliationEntry` marcando timeout isolado como `FAILED` (sem `F1–F7`) ou colapsando `PARTIAL` em `FAILED`. | Rejeição *fail-closed* conforme `AOS-RECOVERY-001.schema.json`; `PARTIAL` preservado distinto de `FAILED`. | `NOT_RUN` |
| `REC-N009` | `REC-T09` | Submeter `ReconciliationEntry` com `blind_retry_attempted = true` em efeito `NON_IDEMPOTENT` ou `UNKNOWN_FAIL_CLOSED`. | Rejeição imediata pelo schema `AOS-RECOVERY-001` e política *fail-closed*. | `NOT_RUN` |
| `REC-N010` | `REC-T10` | Tentar transição `RECOVERY -> OPERATIONAL` com `safe_recovery_proven = false` ou `ledger_verified = false`. | Transição bloqueada em `R8_RELEASE_OR_HALT`, forçando encerramento em `HALTED` sem afetar Android nativo. | `NOT_RUN` |
| `REC-N011` | `REC-T11` | Introduzir divergência entre estágios `R0–R8`, critérios `C1–C11`/`F1–F7` ou payloads declarados e `AOS-RECOVERY-001.schema.json`. | Guarda consumidora *read-only* `tests/test_android17_native_recovery_protection_contract.py` falha fechado. | `NOT_RUN` |
| `REC-N012` | `REC-T12` | Remover trava `BOOT_INTEGRATION_NOT_AUTHORIZED` ou marcar `REC-N001` como `PASS` sem execução real. | Suíte consumidora *fail-closed* rejeita o artefato imediatamente. | `NOT_RUN` |

---

## 7. Bloqueios Operacionais (`REC-B01..REC-B08`)

Todos os 8 bloqueios abaixo permanecem **`BLOCKED`** e impedem qualquer promoção prematura deste contrato:

| ID | Bloqueio | Dependência / Critério de Saída | Status |
| --- | --- | --- | --- |
| `REC-B01` | Implementação e integração do guarda `C05.08` e Kill Switch `C02.04` em ambiente AOSP 17 | Levantamento formal de `IMPLEMENTATION_NOT_AUTHORIZED` e fechamento de `AND-B09` / `AND-TR-B07`. | `BLOCKED` |
| `REC-B02` | Verificação em ambiente emulado (`Nível 3`) de não-interferência com `recovery`, *Safe Mode* e *Rescue Party* | Execução real de `REC-N001`, `REC-N005` e `REC-N006` com evidência `EV-07` e `EV-12`. | `BLOCKED` |
| `REC-B03` | Verificação de callback único em `update_engine`, `IBootControl` *read-only* e `Virtual A/B` passivo | Execução real de `REC-N002`, `REC-N003` e `REC-N004` em árvore AOSP 17 sem alterar OTA/boot. | `BLOCKED` |
| `REC-B04` | Integração de políticas SELinux `system_ext` garantindo imunidade da recuperação nativa | Fechamento operacional de `ARKHE-ANDROID17-SELINUX-POLICY-CONTRACT-v0.1` (`AND-B07` / `SEL-B05`). | `BLOCKED` |
| `REC-B05` | Validação executável do ciclo `R0–R8` contra `AOS-RECOVERY-001.schema.json` em runtime Arkhe | Execução real de `REC-N007..REC-N010` com 0% de promoção silenciosa e 0% de retry cego. | `BLOCKED` |
| `REC-B06` | Validação adversarial sob falha simultânea de política, energia e armazenamento (`Nível 4`) | Execução independente comprovando `android_native_recovery_interference = false` sob caos. | `BLOCKED` |
| `REC-B07` | Auditoria por verificador independente (`P1`) dos recibos de recuperação e Kill Switch | Verificação externa independente (`SELF_EVALUATION != INDEPENDENT_VALIDATION`, `AND-B10`). | `BLOCKED` |
| `REC-B08` | Homologação individual por dispositivo/variante/firmware (`DOM-11`, `AND-HD-04`, `AND-HD-08`) e congelamento | Fechamento de `AND-B15` e `AND-B16` antes de levantar `HOMOLOGATION_NOT_ESTABLISHED` e `FREEZE_NOT_AUTHORIZED`. | `BLOCKED` |

---

## 8. Veredito Normativo Final

- **Veredito:** `NATIVE_RECOVERY_PROTECTION_CONTRACT=SPECIFIED_DRAFT`
- **Status:** `SPECIFIED_DRAFT` (versão `0.1.0`)
- **Escopo fechado:** especificação documental pré-implementação de **`AND-B09` / `AND-I07`** (Kill Switch `P2`, `update_engine`, `IBootControl`, `Virtual A/B`, *Safe Mode*, *Rescue Party*, paridade *read-only* com `docs/contracts/AOS-RECOVERY-001.schema.json`, invariantes `REC-I01..I10`, ameaças `REC-T01..T12`, testes negativos `REC-N001..N012` em `NOT_RUN` e bloqueios `REC-B01..B08` em `BLOCKED`), com guarda consumidora *fail-closed* em `tests/test_android17_native_recovery_protection_contract.py` e registro reconciliado em `docs/contracts/android17-id-registry-and-reconciliation-v0.1.json`.
- **Travas preservadas integralmente:** `IMPLEMENTATION_NOT_AUTHORIZED`, `DEVICE_TARGET_NOT_SELECTED`, `GKI_MODIFICATION_NOT_AUTHORIZED`, `BOOT_INTEGRATION_NOT_AUTHORIZED`, `OTA_MODIFICATION_NOT_AUTHORIZED`, `SELINUX_POLICY_NOT_IMPLEMENTED`, `AIDL_COMPILATION_NOT_RUN`, `HOMOLOGATION_NOT_ESTABLISHED`, `FREEZE_NOT_AUTHORIZED`.
