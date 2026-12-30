# Contratos de Integração Fase 1 Android 17 QPR2 + GKI — `ARKHE-ANDROID17-PHASE1-INTEGRATION-CONTRACTS-v0.1`

> **AVISO EPISTÊMICO E ESTADO NORMATIVO ESTRITO (*FAIL-CLOSED* — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-ANDROID17-PHASE1-INTEGRATION-CONTRACTS-v0.1`
> - **Versão:** `v0.1.0 · Normative Draft`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Trilha / Loop Vinculado:** `dHi93Ie89Sc` (*Arkhe-OS — Arquitetura, Trust Kernel & Homologação*)
> - **Alvo Arquitetural de Fase 1:** Integração estritamente em *userspace* sobre Android 17 QPR2 + GKI (*Generic Kernel Image*), sem modificação de kernel/GKI e sem seleção de hardware alvo
> - **Documento Irmão (Baseline AIDL):** `docs/contracts/ARKHE-ANDROID17-AIDL-CONTRACT-COMPILATION-BASELINE-v0.1.md`
> - **Travas de Não-Autorização Vigentes:**
>   - `DEVICE_TARGET_NOT_SELECTED`
>   - `SERVICE_IMPLEMENTATION_NOT_AUTHORIZED`
>   - `GKI_MODIFICATION_NOT_AUTHORIZED`
>   - `AIDL_COMPILATION_NOT_RUN`
>   - `FREEZE_NOT_AUTHORIZED`

---

## 1. Propósito, Escopo e Travas Obrigatórias de Não-Autorização (*Fail-Closed*)

Este documento estabelece os contratos normativos da **Fase 1** de integração *userspace* do Arkhe-OS sobre Android 17 QPR2 + GKI. Seu escopo limita-se à definição de invariantes (`A17-I01..A17-I10`), contratos AIDL do pacote `com.arkhe.android.update`, máquina de 18 estados (`IDLE..QUARANTINED`), mapeamento de eventos nativos do `update_engine`, protocolo de persistência transacional antes do `ACK`, política SELinux candidata (`SELINUX_POLICY_CANDIDATE`), contrato de evidência de boot (`BootEvidence`), suíte de verificação (`E1..E5`) e matriz de bloqueios (`A17-B01..B12`).

| Trava de Não-Autorização | Estado Obrigatório | Regra *Fail-Closed* |
| --- | --- | --- |
| `DEVICE_TARGET_NOT_SELECTED` | `ACTIVE_LOCK` | Nenhuma referência funcional ou dependência de dispositivo, SoC ou HAL proprietário é permitida nos contratos AIDL ou no `Android.bp` (termos proibidos em validação negativa: `Pixel`, `Tensor`, `Snapdragon`, `MediaTek` e HALs proprietários). |
| `SERVICE_IMPLEMENTATION_NOT_AUTHORIZED` | `ACTIVE_LOCK` | **NÃO** implementar daemon em C++, Rust ou Java nem registrar serviço Binder operacional nesta fase. |
| `GKI_MODIFICATION_NOT_AUTHORIZED` | `ACTIVE_LOCK` | **NÃO** modificar `kernel/`, `system/update_engine/`, ABI ou KMI do GKI. |
| `AIDL_COMPILATION_NOT_RUN` | `ACTIVE_LOCK` | **NÃO** alegar execução de compilação Soong; neste repositório ocorre apenas validação estática determinística, permanecendo a compilação Soong pendente em árvore AOSP. |
| `FREEZE_NOT_AUTHORIZED` | `ACTIVE_LOCK` | **NÃO** congelar versões de API AIDL; manter `unstable: true` no `Android.bp` sem `stability: "vintf"` nem `vendor_available`. |

---

## 2. Invariantes Normativos (`A17-I01..A17-I10`)

| ID | Invariante | Critério de Verificação | Comportamento *Fail-Closed* |
| --- | --- | --- | --- |
| `A17-I01` | Separação estrita *userspace* vs GKI: nenhum contrato ou artefato da Fase 1 modifica `kernel/`, `system/update_engine/`, ABI ou KMI. | Inspeção estática da árvore e ausência de alterações/referências de modificação GKI (`GKI_MODIFICATION_NOT_AUTHORIZED`). | Rejeição imediata do artefato e bloqueio de promoção (`A17-B03`). |
| `A17-I02` | Agnosticismo de hardware e SoC: os contratos AIDL e o `Android.bp` não dependem de dispositivo alvo nem de HAL proprietário. | Varredura negativa por nomes de dispositivos/SoCs e ausência de `vendor_available` (`DEVICE_TARGET_NOT_SELECTED`). | Falha estática imediata em validação negativa (`AIDL-N002`). |
| `A17-I03` | Superfície somente-observação: as interfaces `IUpdateManager`, `IUpdateObserver` e `IArkheUpdateCallback` não expõem métodos de escrita/mutação de boot, slot ou OTA. | Inspeção sintática das assinaturas AIDL contra lista de verbos de mutação proibidos. | Rejeição do contrato AIDL e bloqueio de build (`A17-B02`). |
| `A17-I04` | Determinismo da máquina de 18 estados: todo estado público pertence exclusivamente ao conjunto fechado `ArkheUpdateState` (`IDLE = 0` .. `QUARANTINED = 17`). | Verificação de enumeração contígua, sem IDs duplicados e com transição explícita. | Transição desconhecida ou fora do grafo força `FAIL_CLOSED_HALT` ou `QUARANTINED`. |
| `A17-I05` | Preservação sem perda de códigos nativos: todo `UpdateEvent` e `UpdateSnapshot` preserva `rawUpdateEngineStatus` e `rawUpdateEngineErrorCode`. | Verificação de presença e defaults explícitos (`-1`) nos parcelables AIDL. | Descarte ou sobrescrita silenciosa invalida o evento e dispara `OBSERVATION_DEGRADED`. |
| `A17-I06` | Semântica estrita de `PAYLOAD_APPLICATION_COMPLETE`: tratado exclusivamente como evento interno em `ArkheUpdateEventType`, nunca como estado público universal AOSP em `ArkheUpdateState`. | Verificação estática garantindo ausência em `ArkheUpdateState` e presença em `ArkheUpdateEventType`. | Falha de contrato imediata caso apareça em `ArkheUpdateState`. |
| `A17-I07` | Persistência transacional antes do `ACK`: nenhum evento observado pode ser confirmado antes do commit durável (`RECEIVE_EVENT -> COMMIT -> ACKNOWLEDGE`). | Verificação de ordem transacional e flag `persistedBeforeAck` no contrato `UpdateEvent`. | Falha de `COMMIT` impede `ACKNOWLEDGE` e transiciona para `PERSISTENCE_FAILED`. |
| `A17-I08` | Isolamento SELinux em `system_ext`: a política candidata `arkhe_update` (`SELINUX_POLICY_CANDIDATE`) proíbe qualquer permissão de escrita em partições de boot, dispositivos de bloco ou propriedades de sistema. | Revisão normativa da política candidata e bloqueio de implementação prematura (`A17-B06`). | Qualquer regra `write`/`append`/`set` em boot/block/props invalida a política. |
| `A17-I09` | Separação epistêmica em `BootEvidence`: observação local, `IBootControl` somente-leitura e atestação `KeyMint` (`RootOfTrust` + `challenge`) nunca são equivalentes nem intercambiáveis. | Classificação explícita de fonte e estado `BOOT_EVIDENCE_VALID..UNAVAILABLE`. | Ausência de atestação criptográfica impede promover estado para `BOOT_EVIDENCE_VALID` com `keyMintAttested = true`. |
| `A17-I10` | Não-congelamento e honestidade de compilação: `unstable: true` permanece obrigatório (`FREEZE_NOT_AUTHORIZED`) e compilação Soong não executada permanece declarada (`AIDL_COMPILATION_NOT_RUN`). | Validação estática do `Android.bp` e dos documentos normativos em `tests/`. | Qualquer alegação de freeze ou compilação Soong executada falha imediatamente. |

---

## 3. Pacote `com.arkhe.android.update` e Contratos de Tipos e Interfaces

Todos os contratos AIDL residem no pacote `com.arkhe.android.update` sob `device/arkhe/common/aidl/aidl/com/arkhe/android/update/`.

| Tipo / Interface | Categoria | Papel Normativo | Restrição *Fail-Closed* |
| --- | --- | --- | --- |
| `ArkheError` | `enum` (`@Backing(type="int")`) | Códigos de erro determinísticos (`NONE = 0` .. `QUARANTINED = 10`). | Valores explícitos, sem IDs duplicados. |
| `ArkheUpdateState` | `enum` (`@Backing(type="int")`) | Máquina de 18 estados (`IDLE = 0` .. `QUARANTINED = 17`). | Proibido conter `PAYLOAD_APPLICATION_COMPLETE`. |
| `ArkheUpdateEventType` | `enum` (`@Backing(type="int")`) | Classificação de eventos internos (`UNKNOWN = 0` .. `QUARANTINE_ENTERED = 8`). | Contém `PAYLOAD_APPLICATION_COMPLETE = 2` como evento interno. |
| `ArkheServiceHealth` | `enum` (`@Backing(type="int")`) | Saúde do plano de observação (`HEALTH_UNKNOWN = 0` .. `HEALTH_QUARANTINED = 4`). | Default seguro `HEALTH_UNKNOWN`. |
| `UpdateEvent` | `parcelable` | Evento normalizado contendo `rawUpdateEngineStatus`, `rawUpdateEngineErrorCode`, `persistedBeforeAck`, estados anterior/atual e `correlationId`. | Todos os 12 campos possuem default explícito. |
| `UpdateSnapshot` | `parcelable` | Fotografia somente-leitura do estado atual, saúde, códigos brutos do `update_engine` e resumo de `BootEvidence`. | Todos os 12 campos possuem default explícito. |
| `IUpdateObserver` | `oneway interface` | Recepção assíncrona somente-leitura de eventos, snapshots e mudanças de saúde (`onUpdateEvent`, `onSnapshotChanged`, `onHealthChanged`). | Sem métodos de escrita/mutação de boot ou OTA. |
| `IArkheUpdateCallback` | `oneway interface` | Callback assíncrono `oneway` para confirmação pós-commit e transições fail-closed (`onEventPersisted`, `onStateTransitioned`, `onFailClosed`). | Estritamente `oneway`; sem mutação de boot ou OTA. |
| `IUpdateManager` | `interface` | Consulta somente-leitura (`getCurrentSnapshot`, `getServiceHealth`, `getRecentEvents`) e registro/remoção de observadores e callbacks (`registerObserver`, `unregisterObserver`, `registerCallback`, `unregisterCallback`). | Nenhum método de aplicação de payload, controle de OTA, reboot ou mutação de slot. |

---

## 4. Máquina de 18 Estados (`IDLE..QUARANTINED`) e Transições *Fail-Closed*

A máquina de estados `ArkheUpdateState` possui exatamente **18 estados** numerados de `0` a `17`, divididos entre os estados públicos espelhados do ciclo de vida do `update_engine` (`0..11`) e os estados de governança e contenção *fail-closed* do Arkhe-OS (`12..17`).

| Código | Estado (`ArkheUpdateState`) | Classe | Transições Permitidas |
| --- | --- | --- | --- |
| `0` | `IDLE` | Ciclo AOSP | `CHECKING_FOR_UPDATE`, `DISABLED`, `BOOT_EVIDENCE_PENDING`, `DEGRADED_OBSERVATION`, `PERSISTENCE_FAILED`, `FAIL_CLOSED_HALT` |
| `1` | `CHECKING_FOR_UPDATE` | Ciclo AOSP | `IDLE`, `UPDATE_AVAILABLE`, `NEED_PERMISSION_TO_UPDATE`, `REPORTING_ERROR_EVENT`, `PERSISTENCE_FAILED`, `FAIL_CLOSED_HALT` |
| `2` | `UPDATE_AVAILABLE` | Ciclo AOSP | `DOWNLOADING`, `NEED_PERMISSION_TO_UPDATE`, `REPORTING_ERROR_EVENT`, `IDLE`, `PERSISTENCE_FAILED`, `FAIL_CLOSED_HALT` |
| `3` | `DOWNLOADING` | Ciclo AOSP | `VERIFYING`, `REPORTING_ERROR_EVENT`, `IDLE`, `DEGRADED_OBSERVATION`, `PERSISTENCE_FAILED`, `FAIL_CLOSED_HALT` |
| `4` | `VERIFYING` | Ciclo AOSP | `FINALIZING`, `REPORTING_ERROR_EVENT`, `PERSISTENCE_FAILED`, `FAIL_CLOSED_HALT` |
| `5` | `FINALIZING` | Ciclo AOSP | `UPDATED_NEED_REBOOT`, `REPORTING_ERROR_EVENT`, `PERSISTENCE_FAILED`, `FAIL_CLOSED_HALT` |
| `6` | `UPDATED_NEED_REBOOT` | Ciclo AOSP | `BOOT_EVIDENCE_PENDING`, `CLEANUP_PREVIOUS_UPDATE`, `ATTEMPTING_ROLLBACK`, `REPORTING_ERROR_EVENT`, `PERSISTENCE_FAILED`, `FAIL_CLOSED_HALT` |
| `7` | `REPORTING_ERROR_EVENT` | Ciclo AOSP | `IDLE`, `ATTEMPTING_ROLLBACK`, `DEGRADED_OBSERVATION`, `PERSISTENCE_FAILED`, `FAIL_CLOSED_HALT`, `QUARANTINED` |
| `8` | `ATTEMPTING_ROLLBACK` | Ciclo AOSP | `IDLE`, `UPDATED_NEED_REBOOT`, `REPORTING_ERROR_EVENT`, `PERSISTENCE_FAILED`, `FAIL_CLOSED_HALT`, `QUARANTINED` |
| `9` | `DISABLED` | Ciclo AOSP | `IDLE`, `DEGRADED_OBSERVATION`, `FAIL_CLOSED_HALT` |
| `10` | `NEED_PERMISSION_TO_UPDATE` | Ciclo AOSP | `CHECKING_FOR_UPDATE`, `DOWNLOADING`, `IDLE`, `REPORTING_ERROR_EVENT`, `PERSISTENCE_FAILED`, `FAIL_CLOSED_HALT` |
| `11` | `CLEANUP_PREVIOUS_UPDATE` | Ciclo AOSP | `IDLE`, `BOOT_EVIDENCE_PENDING`, `REPORTING_ERROR_EVENT`, `PERSISTENCE_FAILED`, `FAIL_CLOSED_HALT` |
| `12` | `BOOT_EVIDENCE_PENDING` | Governança Arkhe | `BOOT_VERIFIED`, `DEGRADED_OBSERVATION`, `PERSISTENCE_FAILED`, `FAIL_CLOSED_HALT`, `QUARANTINED` |
| `13` | `BOOT_VERIFIED` | Governança Arkhe | `IDLE`, `DEGRADED_OBSERVATION`, `PERSISTENCE_FAILED`, `FAIL_CLOSED_HALT` |
| `14` | `PERSISTENCE_FAILED` | Contenção *Fail-Closed* | `FAIL_CLOSED_HALT`, `QUARANTINED` |
| `15` | `DEGRADED_OBSERVATION` | Contenção *Fail-Closed* | `BOOT_EVIDENCE_PENDING`, `IDLE`, `PERSISTENCE_FAILED`, `FAIL_CLOSED_HALT`, `QUARANTINED` |
| `16` | `FAIL_CLOSED_HALT` | Contenção *Fail-Closed* | `QUARANTINED` (saída operacional somente após reinicialização verificada e revalidação de `BootEvidence`) |
| `17` | `QUARANTINED` | Contenção Terminal | Terminal na sessão corrente; exige intervenção externa auditada fora do escopo da Fase 1 |

**Regra *Fail-Closed* de Transição:** qualquer transição não listada na tabela acima produz `ArkheError.INVALID_STATE_TRANSITION`, rejeita o avanço do estado nominal e promove imediatamente o estado para `FAIL_CLOSED_HALT` (ou `QUARANTINED` em caso de violação reincidente ou corrupção de sequência).

---

## 5. Mapeamento de Eventos Nativos do `update_engine`

A observação do `update_engine` ocorre sem modificação de `system/update_engine/` (`GKI_MODIFICATION_NOT_AUTHORIZED`) e preserva integralmente os códigos nativos recebidos:

1. **`rawUpdateEngineStatus`**: inteiro bruto reportado pelo callback de status do `update_engine` (default `-1` quando ausente ou não aplicável).
2. **`rawUpdateEngineErrorCode`**: inteiro bruto reportado pelo callback de conclusão/erro do `update_engine` (default `-1` quando ausente ou não aplicável).
3. **`PAYLOAD_APPLICATION_COMPLETE` (Evento Interno Estrito):**
   - No AOSP, `onPayloadApplicationComplete(error_code)` é um **callback de evento** de término de aplicação de payload e **não** um estado público universal da máquina de estados do `update_engine`.
   - Portanto, `PAYLOAD_APPLICATION_COMPLETE` é modelado exclusivamente em `ArkheUpdateEventType.PAYLOAD_APPLICATION_COMPLETE = 2` e é **proibido** em `ArkheUpdateState`.
   - Ao receber `onPayloadApplicationComplete(error_code)`, o observador registra `eventType = ArkheUpdateEventType.PAYLOAD_APPLICATION_COMPLETE`, preserva `rawUpdateEngineErrorCode = error_code` e, após o `COMMIT`, mantém o estado consistente (`UPDATED_NEED_REBOOT` quando `error_code == 0` ou `REPORTING_ERROR_EVENT` / `FAIL_CLOSED_HALT` quando `error_code != 0`).

---

## 6. Persistência Transacional Obrigatória Antes do `ACK`

Todo evento recebido do plano de observação deve obedecer estritamente à sequência atômica:

```text
RECEIVE_EVENT -> COMMIT -> ACKNOWLEDGE
```

1. **`RECEIVE_EVENT`**: recepção do evento nativo, validação de monotonia de `sequenceNumber`, preenchimento de `rawUpdateEngineStatus` e `rawUpdateEngineErrorCode`, e verificação da transição permitida na máquina de 18 estados.
2. **`COMMIT`**: gravação transacional durável (com barreira de durabilidade antes da confirmação) no registro local de auditoria/estado. Enquanto o `COMMIT` não concluir com sucesso, `persistedBeforeAck` permanece `false`.
3. **`ACKNOWLEDGE`**: somente após a confirmação durável do `COMMIT` o evento recebe `persistedBeforeAck = true`, atualiza o `UpdateSnapshot` visível e dispara `IArkheUpdateCallback.onEventPersisted` / `IUpdateObserver.onUpdateEvent`.
4. **Falha no `COMMIT` (*Fail-Closed*):** nenhum `ACK` é emitido; o erro `ArkheError.PERSISTENCE_COMMIT_FAILED` é sinalizado, o estado transiciona para `PERSISTENCE_FAILED` (escalando para `FAIL_CLOSED_HALT` ou `QUARANTINED`) e os callbacks recebem `onFailClosed`.

---

## 7. Política SELinux Candidata (`arkhe_update` — `SELINUX_POLICY_CANDIDATE`)

- **Estado Normativo:** `SELINUX_POLICY_CANDIDATE` (especificação documental somente; nenhum arquivo `.te` ou política compilada é autorizado nesta fase — `SERVICE_IMPLEMENTATION_NOT_AUTHORIZED`).
- **Domínio Proposto:** `arkhe_update` alocado na partição **`system_ext`** (sem acoplamento à partição `vendor`, em conformidade com `DEVICE_TARGET_NOT_SELECTED`).
- **Privilégios Permitidos na Candidatura:**
  - Comunicação Binder estritamente delimitada para observação somente-leitura e entrega de callbacks `oneway`.
  - Acesso de leitura/gravação restrito ao diretório privado de dados transacionais do próprio domínio em `data` para suportar `RECEIVE_EVENT -> COMMIT -> ACKNOWLEDGE`.
  - Consulta somente-leitura a serviços de evidência (`IBootControl` read-only e interface de atestação `KeyMint`, quando presentes em fase futura).
- **Proibições Absolutas (`neverallow` normativo):**
  - **Nenhuma** permissão de escrita em partições ou dispositivos de boot (`boot_block_device`, `misc_block_device`, `super_block_device`).
  - **Nenhuma** permissão de escrita em dispositivos de bloco (`block_device`).
  - **Nenhuma** permissão de escrita em propriedades de sistema ou controle (`system_prop`, `vendor_default_prop`, `ctl_*_prop`).
  - **Nenhuma** permissão de carregamento de módulo de kernel, acesso direto a `/dev/kmem` ou invocação de controle de reboot/OTA.

---

## 8. Contrato `BootEvidence`

O contrato `BootEvidence` separa explicitamente três níveis de evidência de inicialização, proibindo confundir telemetria local com atestação criptográfica:

| Fonte / Camada | Natureza da Garantia | Permissão de Acesso | Limite Epistêmico |
| --- | --- | --- | --- |
| **Observação Local (*Userspace*)** | Heurística / telemetria local (`boot_id`, propriedades somente-leitura) | Somente-leitura | Não-criptográfica; jamais suficiente sozinha para `BOOT_EVIDENCE_VALID` com `keyMintAttested = true`. |
| **`IBootControl` (Read-Only)** | Metadados de slot A/B (`getCurrentSlot`, `isSlotMarkedSuccessful`, `isSlotBootable`) | Somente-leitura (proibida qualquer mutação de slot) | Confirma estado de slot reportado pelo HAL, mas não fornece prova criptográfica vinculada a `challenge`. |
| **`KeyMint` (`RootOfTrust` + `challenge`)** | Atestação criptográfica ancorada em hardware/TEE contendo `RootOfTrust` (chave de boot verificado, estado de bloqueio, estado de *Verified Boot*) vinculada a `challenge` fresco | Consulta de atestação | Única fonte apta a fundamentar `keyMintAttested = true` em `BOOT_EVIDENCE_VALID`. |

### Estados Normativos de `BootEvidence` (`BOOT_EVIDENCE_VALID..UNAVAILABLE`)

1. **`BOOT_EVIDENCE_VALID`**: `KeyMint` (`RootOfTrust` + `challenge` fresco verificado) e `IBootControl` read-only consistentes com a observação local.
2. **`BOOT_EVIDENCE_DEGRADED`**: observação local e/ou `IBootControl` read-only disponíveis, mas sem atestação `KeyMint` válida (`keyMintAttested = false`); impede promoção para plena confiança.
3. **`BOOT_EVIDENCE_STALE`**: evidência anterior fora da janela de frescor ou `challenge` expirado/não correspondente à sessão atual.
4. **`BOOT_EVIDENCE_INVALID`**: divergência entre `RootOfTrust`, estado de slot ou cadeia criptográfica inválida; aciona transição *fail-closed* (`FAIL_CLOSED_HALT` / `QUARANTINED`).
5. **`BOOT_EVIDENCE_UNAVAILABLE`**: nenhuma fonte verificável acessível (valor default seguro em `UpdateSnapshot.bootEvidenceState`).

---

## 9. Suíte de Verificação (`E1..E5`)

| ID | Escopo da Verificação | Critério de Aprovação | Status Atual |
| --- | --- | --- | --- |
| `E1` | Integridade estrutural dos contratos AIDL e `Android.bp` (`AIDL-C001..C010`) | 9 arquivos `.aidl` conformes ao inventário, `unstable: true`, sem métodos de escrita nem referências a SoC/GKI | `STATIC_VALIDATION_ONLY` (Soong: `AIDL_COMPILATION_NOT_RUN`) |
| `E2` | Conformidade da máquina de 18 estados e mapeamento `update_engine` | 18 estados `IDLE..QUARANTINED`, preservação de `rawUpdateEngineStatus`/`rawUpdateEngineErrorCode`, `PAYLOAD_APPLICATION_COMPLETE` apenas evento interno | `NOT_RUN` (runtime não autorizado — `SERVICE_IMPLEMENTATION_NOT_AUTHORIZED`) |
| `E3` | Prova de ordem transacional `RECEIVE_EVENT -> COMMIT -> ACKNOWLEDGE` | Injeção de falha de disco/commit comprova zero `ACK` antes do `COMMIT` e transição para `PERSISTENCE_FAILED` | `NOT_RUN` (`SERVICE_IMPLEMENTATION_NOT_AUTHORIZED`) |
| `E4` | Auditoria da política SELinux candidata `arkhe_update` em `system_ext` | Verificação `neverallow` confirmando zero escrita em boot, block devices e props | `NOT_RUN` (`SELINUX_POLICY_CANDIDATE`) |
| `E5` | Verificação de `BootEvidence` (Local vs `IBootControl` read-only vs `KeyMint`) | Separação estrita dos 5 estados `BOOT_EVIDENCE_VALID..UNAVAILABLE` e rejeição de `challenge` reutilizado | `NOT_RUN` (`DEVICE_TARGET_NOT_SELECTED`) |

---

## 10. Matriz de Bloqueios (`A17-B01..B12`)

| ID | Bloqueio | Dependência / Pré-Condição | Status |
| --- | --- | --- | --- |
| `A17-B01` | Seleção de dispositivo alvo e perfil de hardware | Decisão formal removendo `DEVICE_TARGET_NOT_SELECTED` | `BLOCKED` |
| `A17-B02` | Compilação Soong do módulo `arkhe_android_update_aidl` | Execução em árvore AOSP `android17-qpr2-release` removendo `AIDL_COMPILATION_NOT_RUN` | `BLOCKED` |
| `A17-B03` | Verificação de não-interferência GKI/KMI em build completo | Confirmação de build userspace sem diff em `kernel/` ou `system/update_engine/` | `BLOCKED` |
| `A17-B04` | Autorização para implementação do serviço Binder userspace | Aprovação explícita removendo `SERVICE_IMPLEMENTATION_NOT_AUTHORIZED` | `BLOCKED` |
| `A17-B05` | Homologação do mecanismo de persistência transacional durável | Execução de `E3` com prova de `RECEIVE_EVENT -> COMMIT -> ACKNOWLEDGE` | `BLOCKED` |
| `A17-B06` | Promoção da política SELinux `arkhe_update` de candidata para aplicada | Validação `sepolicy` em `system_ext` e verificação `E4` | `BLOCKED` |
| `A17-B07` | Integração somente-leitura com `IBootControl` | Ambiente de teste AOSP/Cuttlefish ou dispositivo homologado | `BLOCKED` |
| `A17-B08` | Integração e verificação de atestação `KeyMint` (`RootOfTrust` + `challenge`) | Provedor `KeyMint` verificável e execução de `E5` | `BLOCKED` |
| `A17-B09` | Geração de manifesto travado `android17-qpr2-locked.xml` + SHA-256 | Execução de `repo manifest -r -o android17-qpr2-locked.xml` em árvore AOSP | `BLOCKED` |
| `A17-B10` | Execução dos testes de compilação e ABI AIDL (`AIDL-C011..C018`, `AIDL-N003..N006`) | Ambiente Soong operacional sobre `android17-qpr2-release` | `BLOCKED` |
| `A17-B11` | Revisão de segurança e modelo de ameaças Binder/IPC de Fase 2 | Conclusão de `A17-B04` e `A17-B06` | `BLOCKED` |
| `A17-B12` | Congelamento de API AIDL (remoção de `unstable: true`) | Aprovação explícita removendo `FREEZE_NOT_AUTHORIZED` após estabilização completa | `BLOCKED` |
