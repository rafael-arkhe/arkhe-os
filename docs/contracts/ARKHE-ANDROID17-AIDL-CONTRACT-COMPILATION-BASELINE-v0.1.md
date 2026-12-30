# Baseline de Compilação de Contratos AIDL Android 17 QPR2 — `ARKHE-ANDROID17-AIDL-CONTRACT-COMPILATION-BASELINE-v0.1`

> **AVISO EPISTÊMICO E ESTADO NORMATIVO ESTRITO (*FAIL-CLOSED* — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-ANDROID17-AIDL-CONTRACT-COMPILATION-BASELINE-v0.1`
> - **Versão:** `v0.1.0 · Normative Draft`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Trilha / Loop Vinculado:** `dHi93Ie89Sc` (*Arkhe-OS — Arquitetura, Trust Kernel & Homologação*)
> - **Documento Irmão (Integração Fase 1):** `docs/contracts/ARKHE-ANDROID17-PHASE1-INTEGRATION-CONTRACTS-v0.1.md`
> - **Estado de Compilação Soong:** `AIDL_COMPILATION_NOT_RUN` (somente validação estática executada neste repositório; compilação Soong pendente em árvore AOSP)
> - **Separação dos 3 Resultados Independentes de Validação (Estado Exato Pendente):**
>   - Grafo Soong (`m nothing`): `SOONG_GRAPH = NOT_VALIDATED` (não comprova compilação dos backends)
>   - Backend Java (`m arkhe_android_update_aidl-java`): `JAVA_BACKEND = NOT_COMPILED` (executar sem `-k` na primeira rodada)
>   - Backend NDK (`m arkhe_android_update_aidl-ndk`): `NDK_BACKEND = NOT_COMPILED` (usar backend `ndk`; proibido `ndk_platform` em Android 13+/17; executar sem `-k` na primeira rodada)
> - **Pré-Condição de Reprodutibilidade:** `FULL_REPOSITORY_REVISION_LOCK_PENDING` (`repo manifest -r -o android17-qpr2-locked.xml` + `sha256sum android17-qpr2-locked.xml`; seleção de produto de build apenas para inicializar o Soong mantendo `DEVICE_TARGET_NOT_SELECTED`)
> - **Travas de Não-Autorização Vigentes:**
>   - `DEVICE_TARGET_NOT_SELECTED`
>   - `SERVICE_IMPLEMENTATION_NOT_AUTHORIZED`
>   - `GKI_MODIFICATION_NOT_AUTHORIZED`
>   - `AIDL_COMPILATION_NOT_RUN`
>   - `FREEZE_NOT_AUTHORIZED`

---

## 1. Baseline AOSP Fixada (`android17-qpr2-release`)

A linha de base de referência para futura compilação Soong dos contratos AIDL da Fase 1 é fixada nos metadados imutáveis abaixo:

| Atributo da Baseline | Valor Fixado | Observação Normativa |
| --- | --- | --- |
| **Branch / Release AOSP** | `android17-qpr2-release` | Referência oficial de Fase 1 (*userspace* + GKI sem modificações). |
| **Manifest Repo Commit** | `ca5ae5d0d9caa5c93c6af2c1770b698ebe58b821` | SHA-1 imutável do repositório de manifesto. |
| **Data do Manifesto** | `2026-12-01` | Data canônica do commit fixado. |
| **Tree Hash** | `c8e0a5f29d507a128fc51a16dba09ed9c6fa7bb3` | Hash da árvore do manifesto. |
| **Manifesto Travado (`locked.xml`)** | `FULL_REPOSITORY_REVISION_LOCK_PENDING` | Pré-condição de reprodutibilidade pendente: executar `repo manifest -r -o android17-qpr2-locked.xml` e `sha256sum android17-qpr2-locked.xml` para registrar o digest `SHA-256` (bloqueio `A17-B09`). |
| **Grafo Soong (`m nothing`)** | `SOONG_GRAPH = NOT_VALIDATED` | Pendente em árvore AOSP; não comprova compilação dos backends. |
| **Backend Java (`m arkhe_android_update_aidl-java`)** | `JAVA_BACKEND = NOT_COMPILED` | Pendente em árvore AOSP; executar sem `-k` na primeira rodada. |
| **Backend NDK (`m arkhe_android_update_aidl-ndk`)** | `NDK_BACKEND = NOT_COMPILED` | Pendente em árvore AOSP; usar backend `ndk` (proibido `ndk_platform` em Android 13+/17); executar sem `-k` na primeira rodada. |
| **Compilação Soong (Agregado)** | `AIDL_COMPILATION_NOT_RUN` | Nenhuma compilação Soong foi executada neste ambiente; apenas validação estática via `pytest`. |

### 1.1 Pré-Condição de Reprodutibilidade e Inicialização do Soong

Antes de qualquer execução dos comandos de validação Soong/AIDL em árvore AOSP `android17-qpr2-release`, o operador deve cumprir integralmente a pré-condição de reprodutibilidade (atualmente em estado `FULL_REPOSITORY_REVISION_LOCK_PENDING`):

1. Gerar o manifesto travado com todas as revisões exatas dos repositórios sincronizados:
   ```bash
   repo manifest -r -o android17-qpr2-locked.xml
   sha256sum android17-qpr2-locked.xml
   ```
2. Selecionar um produto de build genérico (via `source build/envsetup.sh` + `lunch`) **exclusivamente para inicializar o Soong**, preservando estritamente a trava `DEVICE_TARGET_NOT_SELECTED` (nenhum dispositivo físico, SoC ou placa de destino é selecionado ou autorizado nesta fase).

---

## 2. Invariantes de Baseline AIDL (`AIDL-I01..AIDL-I07`)

| ID | Invariante | Critério de Validação |
| --- | --- | --- |
| `AIDL-I01` | Inventário fechado de exatamente 9 arquivos `.aidl` sob `device/arkhe/common/aidl/aidl/com/arkhe/android/update/`, espelhado em `device/arkhe/common/aidl/tests/expected/contract_inventory.json`. | Falha imediata se qualquer arquivo for adicionado, removido ou renomeado fora do inventário. |
| `AIDL-I02` | Declaração uniforme de pacote `package com.arkhe.android.update;` em todos os 9 arquivos `.aidl`. | Verificação sintática obrigatória em todos os arquivos. |
| `AIDL-I03` | Enums tipados (`@Backing(type="int")`) com valores inteiros explícitos, sem IDs duplicados; `ArkheUpdateState` com exatamente 18 estados (`IDLE = 0` .. `QUARANTINED = 17`) e sem `PAYLOAD_APPLICATION_COMPLETE`. | Parser estático de enums em `tests/test_android17_phase1_aidl_contracts.py`. |
| `AIDL-I04` | Parcelables estruturados (`UpdateEvent` e `UpdateSnapshot`) com valores default explícitos em **todos** os campos, preservando `rawUpdateEngineStatus` e `rawUpdateEngineErrorCode`. | Parser estático de parcelables rejeitando qualquer campo sem atribuição `= <default>`. |
| `AIDL-I05` | Interfaces estritamente de observação/leitura/registro: zero métodos de escrita/mutação de boot, slot ou OTA; `IArkheUpdateCallback` declarada como `oneway interface`. | Verificação de assinaturas de métodos contra lista de verbos/operações de mutação proibidos. |
| `AIDL-I06` | Módulo Soong `arkhe_android_update_aidl` em `Android.bp` com `unstable: true` (`FREEZE_NOT_AUTHORIZED`), backends `java` e `ndk` habilitados, e ausência absoluta de `stability: "vintf"`, `vendor_available` e `ndk_platform` (proibido em Android 13+/17). | Validação estática do `Android.bp` contra propriedades obrigatórias e proibidas. |
| `AIDL-I07` | Isolamento contra GKI, hardware alvo e implementação prematura: zero referências a `kernel/`, `system/update_engine/` ou dispositivos/SoCs (`Pixel`, `Tensor`, `Snapdragon`, `MediaTek`) nos arquivos `.aidl` e `Android.bp`, e zero código de daemon/serviço sob `device/arkhe/`. | Varredura estática negativa e testes de adulteração fail-closed. |

---

## 3. Estrutura de Diretório `device/arkhe/common/aidl/`

```text
device/arkhe/common/aidl/
├── Android.bp
├── aidl/
│   └── com/
│       └── arkhe/
│           └── android/
│               └── update/
│                   ├── ArkheError.aidl
│                   ├── ArkheUpdateState.aidl
│                   ├── ArkheUpdateEventType.aidl
│                   ├── ArkheServiceHealth.aidl
│                   ├── UpdateEvent.aidl
│                   ├── UpdateSnapshot.aidl
│                   ├── IUpdateObserver.aidl
│                   ├── IArkheUpdateCallback.aidl
│                   └── IUpdateManager.aidl
└── tests/
    └── expected/
        └── contract_inventory.json
```

Nenhum arquivo de implementação de serviço (`.cpp`, `.cc`, `.h`, `.rs`, `.java`, `.kt`) nem política SELinux compilável (`.te`) é permitido nesta árvore enquanto `SERVICE_IMPLEMENTATION_NOT_AUTHORIZED` permanecer ativo.

---

## 4. Especificação dos 9 Arquivos `.aidl`

| # | Arquivo | Tipo AIDL | Declaração Principal | Requisitos Estruturais |
| --- | --- | --- | --- | --- |
| 1 | `ArkheError.aidl` | `enum` | `ArkheError` | `@Backing(type="int")`, 11 valores explícitos (`NONE = 0` .. `QUARANTINED = 10`). |
| 2 | `ArkheUpdateState.aidl` | `enum` | `ArkheUpdateState` | `@Backing(type="int")`, exatamente 18 estados (`IDLE = 0` .. `QUARANTINED = 17`), proibida inclusão de `PAYLOAD_APPLICATION_COMPLETE`. |
| 3 | `ArkheUpdateEventType.aidl` | `enum` | `ArkheUpdateEventType` | `@Backing(type="int")`, 9 valores explícitos incluindo `PAYLOAD_APPLICATION_COMPLETE = 2` como evento interno. |
| 4 | `ArkheServiceHealth.aidl` | `enum` | `ArkheServiceHealth` | `@Backing(type="int")`, 5 valores explícitos (`HEALTH_UNKNOWN = 0` .. `HEALTH_QUARANTINED = 4`). |
| 5 | `UpdateEvent.aidl` | `parcelable` | `UpdateEvent` | 12 campos, todos com default explícito, incluindo `rawUpdateEngineStatus = -1`, `rawUpdateEngineErrorCode = -1` e `persistedBeforeAck = false`. |
| 6 | `UpdateSnapshot.aidl` | `parcelable` | `UpdateSnapshot` | 12 campos, todos com default explícito, incluindo `bootEvidenceState = "BOOT_EVIDENCE_UNAVAILABLE"` e `keyMintAttested = false`. |
| 7 | `IUpdateObserver.aidl` | `oneway interface` | `IUpdateObserver` | 3 métodos de notificação somente-leitura (`onUpdateEvent`, `onSnapshotChanged`, `onHealthChanged`). |
| 8 | `IArkheUpdateCallback.aidl` | `oneway interface` | `IArkheUpdateCallback` | 3 métodos `oneway` (`onEventPersisted`, `onStateTransitioned`, `onFailClosed`). |
| 9 | `IUpdateManager.aidl` | `interface` | `IUpdateManager` | 7 métodos somente-leitura/registro (`getCurrentSnapshot`, `getServiceHealth`, `getRecentEvents`, `registerObserver`, `unregisterObserver`, `registerCallback`, `unregisterCallback`). |

---

## 5. Especificação do `Android.bp`

O arquivo `device/arkhe/common/aidl/Android.bp` define um único módulo `aidl_interface`:

- **`name`:** `"arkhe_android_update_aidl"`
- **`owner`:** `"arkhe"`
- **`local_include_dir`:** `"aidl"`
- **`srcs`:** lista explícita dos 9 arquivos `.aidl` em `aidl/com/arkhe/android/update/`
- **`unstable`:** `true` (obrigatório enquanto `FREEZE_NOT_AUTHORIZED`)
- **`backend`:**
  - `java: { enabled: true }`
  - `ndk: { enabled: true }`
  - `cpp: { enabled: false }`
  - `rust: { enabled: false }`
- **Propriedades Proibidas:**
  - `stability: "vintf"` (proibido — contrato userspace instável sem fronteira VINTF/vendor)
  - `vendor_available` (proibido — `DEVICE_TARGET_NOT_SELECTED`)
  - `ndk_platform` (proibido em Android 13+/17 — usar exclusivamente o backend `ndk`, validado também estaticamente no `Android.bp`)

---

## 6. Separação dos 3 Resultados Independentes de Validação e Estado Pendente

Para impedir falsa equivalência entre análise de grafo de build e compilação efetiva de código gerado, o baseline exige a separação estrita dos **3 resultados independentes de validação**, todos atualmente pendentes em árvore AOSP:

| # | Resultado Independente | Comando Canônico (AOSP) | Estado Exato Atual | Regras Normativas de Execução |
| --- | --- | --- | --- | --- |
| 1 | **Grafo Soong** | `m nothing` | `SOONG_GRAPH = NOT_VALIDATED` | Valida exclusivamente a análise do grafo Soong (`Android.bp` e resolução de módulos); **não comprova compilação dos backends** Java ou NDK. |
| 2 | **Backend Java** | `m arkhe_android_update_aidl-java` | `JAVA_BACKEND = NOT_COMPILED` | Compila os stubs e proxies Java do módulo `arkhe_android_update_aidl`; deve ser executado **sem `-k` na primeira rodada** (*fail-fast*). |
| 3 | **Backend NDK** | `m arkhe_android_update_aidl-ndk` | `NDK_BACKEND = NOT_COMPILED` | Compila cabeçalhos e biblioteca NDK usando exclusivamente o backend `ndk` (**proibido `ndk_platform` em Android 13+/17**, com verificação estática obrigatória no `Android.bp`); deve ser executado **sem `-k` na primeira rodada** (*fail-fast*). |

> **Regra Fail-Closed de Promoção de Estado:** `SOONG_GRAPH = VALIDATED` nunca autoriza marcar `JAVA_BACKEND` ou `NDK_BACKEND` como compilados. Cada resultado só pode mudar de estado mediante apresentação integral das evidências obrigatórias listadas na Seção 7.

---

## 7. Evidências Obrigatórias para Auditoria

Qualquer rodada futura de compilação Soong em árvore AOSP `android17-qpr2-release` só é aceita para auditoria se entregar o pacote completo de evidências abaixo:

1. **Manifesto travado e digest criptográfico:** arquivo `android17-qpr2-locked.xml` gerado via `repo manifest -r -o android17-qpr2-locked.xml` acompanhado do respectivo digest `SHA-256` obtido via `sha256sum android17-qpr2-locked.xml` (encerrando `FULL_REPOSITORY_REVISION_LOCK_PENDING`).
2. **Saída integral e exit code de `m nothing`:** captura completa de `stdout`/`stderr` e código de saída (`exit code`) da validação do grafo Soong.
3. **Saída integral e exit code de `m arkhe_android_update_aidl-java`:** captura completa de `stdout`/`stderr` e código de saída (`exit code`) da primeira rodada executada sem `-k`.
4. **Saída integral e exit code de `m arkhe_android_update_aidl-ndk`:** captura completa de `stdout`/`stderr` e código de saída (`exit code`) da primeira rodada executada sem `-k` com backend `ndk` (sem `ndk_platform`).
5. **Inventário dos módulos Soong gerados:** listagem dos alvos/módulos Soong efetivamente produzidos para `arkhe_android_update_aidl` (confirmando backend `java` e backend `ndk`, ausência de `ndk_platform` e ausência de artefatos de freeze `aidl_api/`).
6. **Revisão Git de `Android.bp` e `.aidl`:** commit SHA e árvore Git exatos de `device/arkhe/common/aidl/Android.bp` e dos 9 arquivos `.aidl` compilados.
7. **Comparação de enums/parcelables com o contrato:** evidência de conferência entre enums (`@Backing(type="int")`, 18 estados em `ArkheUpdateState`) e parcelables (`UpdateEvent`, `UpdateSnapshot`) gerados nos backends Java/NDK frente ao contrato normativo (`ARKHE-ANDROID17-PHASE1-INTEGRATION-CONTRACTS-v0.1.md` e `contract_inventory.json`).

---

## 8. Plano de Testes (`AIDL-C001..C018`) e Testes Negativos (`AIDL-N001..N006`)

> **Declaração Explícita de Execução:** `AIDL_COMPILATION_NOT_RUN`.
> Os testes `AIDL-C001..C010` e `AIDL-N001..N002` correspondem à **validação estática no repositório** (executada via `pytest tests/test_android17_phase1_aidl_contracts.py`).
> Os testes `AIDL-C011..C018` e `AIDL-N003..N006` correspondem à **compilação Soong/AIDL em árvore AOSP** e permanecem estritamente com status `NOT_RUN`.

### 8.1 Casos de Teste Positivos (`AIDL-C001..C018`)

| ID | Descrição | Camada de Execução | Status |
| --- | --- | --- | --- |
| `AIDL-C001` | Inventário exato dos 9 arquivos `.aidl` contra `contract_inventory.json` | Validação estática (`pytest`) | `STATIC_VALIDATION_ACTIVE` |
| `AIDL-C002` | Declaração `package com.arkhe.android.update;` em todos os 9 `.aidl` | Validação estática (`pytest`) | `STATIC_VALIDATION_ACTIVE` |
| `AIDL-C003` | Enums com `@Backing(type="int")`, valores explícitos e sem IDs duplicados | Validação estática (`pytest`) | `STATIC_VALIDATION_ACTIVE` |
| `AIDL-C004` | `ArkheUpdateState` com exatamente 18 estados (`IDLE..QUARANTINED`) e sem `PAYLOAD_APPLICATION_COMPLETE` | Validação estática (`pytest`) | `STATIC_VALIDATION_ACTIVE` |
| `AIDL-C005` | `ArkheUpdateEventType` contendo `PAYLOAD_APPLICATION_COMPLETE` como evento interno | Validação estática (`pytest`) | `STATIC_VALIDATION_ACTIVE` |
| `AIDL-C006` | `UpdateEvent` e `UpdateSnapshot` com defaults explícitos em todos os campos e preservação de `rawUpdateEngineStatus`/`rawUpdateEngineErrorCode` | Validação estática (`pytest`) | `STATIC_VALIDATION_ACTIVE` |
| `AIDL-C007` | Interfaces `IUpdateObserver`, `IArkheUpdateCallback` (`oneway`) e `IUpdateManager` sem métodos de escrita/mutação de boot ou OTA | Validação estática (`pytest`) | `STATIC_VALIDATION_ACTIVE` |
| `AIDL-C008` | `Android.bp` com `arkhe_android_update_aidl`, `unstable: true`, Java+NDK habilitados, sem `stability: "vintf"`, sem `vendor_available` e sem `ndk_platform` | Validação estática (`pytest`) | `STATIC_VALIDATION_ACTIVE` |
| `AIDL-C009` | Ausência de referências a GKI (`kernel/`, `system/update_engine/`) e dispositivos/SoCs nos `.aidl` e `Android.bp`, e ausência de código de serviço sob `device/arkhe/` | Validação estática (`pytest`) | `STATIC_VALIDATION_ACTIVE` |
| `AIDL-C010` | Presença das 5 travas de não-autorização, separação dos 3 resultados independentes (`SOONG_GRAPH`, `JAVA_BACKEND`, `NDK_BACKEND`), pré-condição de reprodutibilidade e evidências obrigatórias nos documentos em `docs/contracts/` | Validação estática (`pytest`) | `STATIC_VALIDATION_ACTIVE` |
| `AIDL-C011` | Parsing completo pelo compilador `aidl` / grafo Soong (`m nothing` -> `SOONG_GRAPH = NOT_VALIDATED`) no AOSP `android17-qpr2-release` | Compilação Soong (AOSP) | `NOT_RUN` (`AIDL_COMPILATION_NOT_RUN`) |
| `AIDL-C012` | Geração de stubs e proxies do backend `java` (`m arkhe_android_update_aidl-java` -> `JAVA_BACKEND = NOT_COMPILED`, sem `-k` na primeira rodada) | Compilação Soong (AOSP) | `NOT_RUN` (`AIDL_COMPILATION_NOT_RUN`) |
| `AIDL-C013` | Geração de cabeçalhos e biblioteca do backend `ndk` (`m arkhe_android_update_aidl-ndk` -> `NDK_BACKEND = NOT_COMPILED`, sem `-k` na primeira rodada e sem `ndk_platform`) | Compilação Soong (AOSP) | `NOT_RUN` (`AIDL_COMPILATION_NOT_RUN`) |
| `AIDL-C014` | Verificação de serialização/desserialização *round-trip* de `UpdateEvent` em Java e NDK | Compilação Soong (AOSP) | `NOT_RUN` (`AIDL_COMPILATION_NOT_RUN`) |
| `AIDL-C015` | Verificação de serialização/desserialização *round-trip* de `UpdateSnapshot` em Java e NDK | Compilação Soong (AOSP) | `NOT_RUN` (`AIDL_COMPILATION_NOT_RUN`) |
| `AIDL-C016` | Verificação de paridade de constantes de enum entre stubs Java e cabeçalhos NDK | Compilação Soong (AOSP) | `NOT_RUN` (`AIDL_COMPILATION_NOT_RUN`) |
| `AIDL-C017` | Verificação de ausência de artefatos de freeze (`aidl_api/`) enquanto `unstable: true` | Compilação Soong (AOSP) | `NOT_RUN` (`AIDL_COMPILATION_NOT_RUN`) |
| `AIDL-C018` | Geração reproduzível de `android17-qpr2-locked.xml` + `SHA-256` (`sha256sum android17-qpr2-locked.xml`) em árvore AOSP limpa | Compilação Soong (AOSP) | `NOT_RUN` (`AIDL_COMPILATION_NOT_RUN`) |

### 8.2 Testes Negativos (`AIDL-N001..N006`)

| ID | Cenário Negativo (*Fail-Closed*) | Camada de Execução | Status |
| --- | --- | --- | --- |
| `AIDL-N001` | Remoção de arquivo `.aidl`, ID duplicado em enum ou campo de parcelable sem default explícito deve falhar imediatamente | Validação estática (`pytest`) | `STATIC_VALIDATION_ACTIVE` |
| `AIDL-N002` | Inserção de `stability: "vintf"`, `vendor_available`, `ndk_platform`, método de escrita de boot/OTA ou referência a SoC/dispositivo/GKI deve falhar imediatamente | Validação estática (`pytest`) | `STATIC_VALIDATION_ACTIVE` |
| `AIDL-N003` | Tentativa de executar `m arkhe_android_update_aidl-freeze-api` sem remoção formal de `FREEZE_NOT_AUTHORIZED` deve ser rejeitada pelo portão de governança | Compilação Soong (AOSP) | `NOT_RUN` (`AIDL_COMPILATION_NOT_RUN`) |
| `AIDL-N004` | Tentativa de vincular módulo `vendor` ao `arkhe_android_update_aidl` deve falhar no Soong por ausência de `vendor_available` | Compilação Soong (AOSP) | `NOT_RUN` (`AIDL_COMPILATION_NOT_RUN`) |
| `AIDL-N005` | Quebra incompatível de assinatura entre stubs Java e NDK durante compilação cruzada deve falhar no build | Compilação Soong (AOSP) | `NOT_RUN` (`AIDL_COMPILATION_NOT_RUN`) |
| `AIDL-N006` | Divergência de commit/tree do manifesto AOSP em relação a `ca5ae5d0d9caa5c93c6af2c1770b698ebe58b821` deve falhar no portão de reprodutibilidade | Compilação Soong (AOSP) | `NOT_RUN` (`AIDL_COMPILATION_NOT_RUN`) |
