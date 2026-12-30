# Baseline Documental de Fábrica, Kernel/GKI/KMI e Adaptação Binder (`GM45K`) — `ARKHE-GM45K-FACTORY-KERNEL-AND-BINDER-BASELINE-v0.1`

> **AVISO EPISTÊMICO E TRAVAS OBRIGATÓRIAS DE NÃO-AUTORIZAÇÃO (*FAIL-CLOSED* — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-GM45K-FACTORY-KERNEL-AND-BINDER-BASELINE-v0.1`
> - **Versão:** `v0.1.0` (*Normative Draft*)
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Dispositivo de Referência:**
>   - `PRODUCT=GOOGLE_PIXEL_11_PRO`
>   - `MODEL=GM45K`
>   - `CODENAME=GRIZZLY`
>   - `SOC_PLATFORM=MALIBU`
>   - `ANDROID=17`
>   - `API_LEVEL=37`
>   - `REGULATORY_JURISDICTION=BR`
> - **Travas de Implementação e Governança Vigentes:**
>   - `FACTORY_INVENTORY=PARTIALLY_DOCUMENTED`
>   - `DEVICE_INVENTORY=NOT_COLLECTED_DIRECTLY`
>   - `KERNEL_RECONCILIATION=BLOCKED`
>   - `GKI_RECONCILIATION=PARTIAL`
>   - `KMI_RECONCILIATION=BLOCKED`
>   - `BINDER_ADAPTATION=SPECIFIED_DRAFT`
>   - `AIDL_IMPLEMENTATION=NOT_AUTHORIZED`
>   - `GKI_MODIFICATION=NOT_AUTHORIZED`
>   - `FIRMWARE_MODIFICATION=NOT_AUTHORIZED`
>   - `TESTS=NOT_RUN`
>   - `HOMOLOGATION=NOT_ESTABLISHED`
>   - `FREEZE=NOT_AUTHORIZED`
> - **Preservação dos Contratos Genéricos da Fase 1:** Todos os contratos genéricos da Fase 1 do Arkhe-OS permanecem estritamente em `DEVICE_TARGET_NOT_SELECTED`. Este documento estabelece exclusivamente o baseline documental de referência para `MODEL=GM45K` sem alterar, sobrescrever ou selecionar dispositivo nos contratos genéricos da Fase 1.

---

## 1. Propósito, Escopo Estrito e Disciplina Epistêmica

Este documento normativo especifica o baseline documental de fábrica, a fronteira de reconciliação de kernel/GKI/KMI, o protocolo de coleta estritamente somente leitura via ADB/Fastboot e o perfil de adaptação Binder para o dispositivo de referência **`PRODUCT=GOOGLE_PIXEL_11_PRO`**, **`MODEL=GM45K`**, **`CODENAME=GRIZZLY`**, **`SOC_PLATFORM=MALIBU`**, **`ANDROID=17`**, **`API_LEVEL=37`**, **`REGULATORY_JURISDICTION=BR`**.

Seu escopo é estritamente documental e pré-implementação:

1. Separar de forma auditável e *fail-closed* o que possui evidência documental/comunitária daquilo que exige verificação direta em hardware físico e artefatos oficiais assinados.
2. Preservar integralmente as travas de não-autorização (`AIDL_IMPLEMENTATION=NOT_AUTHORIZED`, `GKI_MODIFICATION=NOT_AUTHORIZED`, `FIRMWARE_MODIFICATION=NOT_AUTHORIZED`, `TESTS=NOT_RUN`, `HOMOLOGATION=NOT_ESTABLISHED`, `FREEZE=NOT_AUTHORIZED`) e manter os contratos genéricos da Fase 1 em `DEVICE_TARGET_NOT_SELECTED`.
3. Definir a matriz de reconciliação de 9 componentes (`AOSP`, `Kernel ACK`, `Kernel Pixel`, `GKI`, `KMI`, `Vendor modules`, `Kleaf`, `Device tree`, `AVB`), o protocolo de coleta somente leitura (ADB/Fastboot), as regras de adaptação Binder, o modelo de ameaças (*threat model*), a verificação necessária e os critérios objetivos de fechamento.

---

## 2. Separação Estrita entre Evidência Documental/Comunitária e Verificação Direta

Nenhuma inferência informal ou relato comunitário pode ser promovido a fato verificado sem coleta direta e validação criptográfica/estrutural. Os 15 marcadores abaixo são obrigatórios e imutáveis nesta revisão:

| Dimensão / Artefato | Status Obrigatório | Classificação Epistêmica e Restrição *Fail-Closed* |
| --- | --- | --- |
| Imagens oficiais de fábrica | `OFFICIAL_FACTORY_IMAGES=AVAILABLE` | Disponibilidade documental de imagens oficiais de fábrica reconhecida; não substitui inventário direto do aparelho alvo nem autoriza gravação. |
| Codinome do dispositivo | `DEVICE_CODENAME=DOCUMENTED` | `CODENAME=GRIZZLY` associado documentalmente ao `PRODUCT=GOOGLE_PIXEL_11_PRO` / `MODEL=GM45K`. |
| Revisão de hardware | `HARDWARE_REVISION=COMMUNITY_OBSERVED` | Observado apenas em fontes comunitárias; requer confirmação via leitura direta (`ro.boot.hardware.revision` / `fastboot getvar`). |
| Build de fábrica | `FACTORY_BUILD=COMMUNITY_OBSERVED` | Identificador de build de fábrica observado apenas em registros comunitários; requer leitura direta (`ro.build.fingerprint`, `ro.build.id`). |
| Versão do kernel | `KERNEL_VERSION=COMMUNITY_OBSERVED` | Kernel `6.12.69` observado em registros comunitários; não confirmado por coleta direta em dispositivo físico `GM45K`. |
| Família GKI | `GKI_FAMILY=COMMUNITY_OBSERVED` | Família GKI `6.12` observada em registros comunitários; reconciliação completa pendente de inspeção direta da imagem de boot. |
| Branch KMI | `KMI_BRANCH=INDICATED_NOT_RECONCILED` | O kernel observado `6.12.69` aponta para `android16-6.12`; é **estritamente proibido deduzir `android17-6.12`** sem reconciliação direta contra manifesto, commit e lista de símbolos KMI reais. |
| Commit do kernel | `KERNEL_COMMIT=NOT_VERIFIED` | Hash de commit do kernel não verificado em dispositivo físico nem reconciliado com repositório oficial. |
| Manifesto do kernel | `KERNEL_MANIFEST=NOT_VERIFIED` | Manifesto de build/repositório (`default.xml` / Kleaf manifest) não obtido nem verificado diretamente. |
| Lista de símbolos KMI | `KMI_SYMBOL_LIST=NOT_VERIFIED` | Lista de símbolos ABI/KMI (`abi_gki_aarch64_*`) não extraída nem reconciliada. |
| Device Tree (DTB/DTBO) | `DEVICE_TREE=NOT_VERIFIED` | Árvore de dispositivos (`dtb` / `dtbo`) para `SOC_PLATFORM=MALIBU` / `GRIZZLY` não extraída nem verificada. |
| Cadeia AVB (*Android Verified Boot*) | `AVB_CHAIN=PARTIALLY_OBSERVED` | Metadados parciais observados em documentação/comunidade; cadeia completa de descritores `vbmeta`, chaves públicas e rollback indices não verificada diretamente. |
| Atestação KeyMint | `KEYMINT_ATTESTATION=NOT_VERIFIED` | Cadeia de certificados KeyMint / StrongBox, estado de boot verificado e root of trust não verificados diretamente no aparelho. |
| Controle de boot (A/B) | `BOOT_CONTROL=NOT_VERIFIED` | Interface HAL `boot_control`, slots A/B, contadores de tentativa e estado de rollback não coletados diretamente. |
| Homologação regulatória ANATEL | `ANATEL=NOT_VERIFIED` | Conformidade e certificado de homologação ANATEL para `MODEL=GM45K` em `REGULATORY_JURISDICTION=BR` não verificados documentalmente na base oficial. |

### 2.1 Regra Explícita de Não-Dedução de Branch KMI

O valor observado `6.12.69` para o kernel aponta para a linha `android16-6.12`. Apesar de o sistema alvo declarar `ANDROID=17` e `API_LEVEL=37`, é **estritamente proibido deduzir `android17-6.12`** por extrapolação da versão do Android. Enquanto não houver coleta direta de `/proc/version`, manifesto oficial de build e reconciliação de ABI/KMI, o estado obrigatório permanece `KMI_BRANCH=INDICATED_NOT_RECONCILED` e `KMI_RECONCILIATION=BLOCKED`.

---

## 3. Estado de Implementação e Travas Preservadas

Todas as 12 travas de estado abaixo permanecem vigentes em modo *fail-closed* até o cumprimento integral dos critérios de fechamento da Seção 8:

| Dimensão | Estado Obrigatório | Significado Normativo |
| --- | --- | --- |
| Inventário de fábrica | `FACTORY_INVENTORY=PARTIALLY_DOCUMENTED` | Apenas metadados públicos/comunitários parciais foram catalogados. |
| Inventário direto do dispositivo | `DEVICE_INVENTORY=NOT_COLLECTED_DIRECTLY` | Nenhuma coleta ADB/Fastboot somente leitura foi executada em unidade física `GM45K`. |
| Reconciliação de kernel | `KERNEL_RECONCILIATION=BLOCKED` | Bloqueada por ausência de commit, manifesto e coleta direta do kernel em execução. |
| Reconciliação GKI | `GKI_RECONCILIATION=PARTIAL` | Indicação comunitária da família `6.12`, sem validação direta de imagem e assinatura. |
| Reconciliação KMI | `KMI_RECONCILIATION=BLOCKED` | Bloqueada por ausência de confirmação da branch KMI (`android16-6.12` vs. eventual branch reconciliada) e da lista de símbolos KMI. |
| Adaptação Binder | `BINDER_ADAPTATION=SPECIFIED_DRAFT` | Requisitos de identidade, delegação e revogação especificados apenas em rascunho normativo. |
| Implementação AIDL | `AIDL_IMPLEMENTATION=NOT_AUTHORIZED` | Proibido criar ou modificar interfaces AIDL ou serviços executáveis a partir deste baseline. |
| Modificação de GKI | `GKI_MODIFICATION=NOT_AUTHORIZED` | Proibido aplicar patches, recompilar ou substituir a imagem GKI de fábrica. |
| Modificação de firmware | `FIRMWARE_MODIFICATION=NOT_AUTHORIZED` | Proibido modificar bootloader, firmware de rádio/modem, trustzone ou partições de fábrica. |
| Execução de testes em hardware | `TESTS=NOT_RUN` | Nenhum teste em dispositivo físico ou imagem alvo foi executado. |
| Homologação | `HOMOLOGATION=NOT_ESTABLISHED` | Nenhuma homologação técnica ou regulatória (`ANATEL=NOT_VERIFIED`) foi estabelecida. |
| Congelamento (*Freeze*) | `FREEZE=NOT_AUTHORIZED` | Proibido congelar este baseline enquanto persistirem bloqueios `BLOCKED` ou itens `NOT_VERIFIED`. |

> **Preservação Estrita da Fase 1:** Os contratos genéricos da Fase 1 do Arkhe-OS permanecem inalterados em `DEVICE_TARGET_NOT_SELECTED`. A existência deste baseline específico para `MODEL=GM45K` não promove `GM45K` a alvo selecionado nos contratos genéricos nem autoriza alterações em `device/arkhe/common/aidl/` ou nos demais contratos Android 17 em andamento.

---

## 4. Os 12 Invariantes Obrigatórios (`GM-I01` até `GM-I12`)

Todos os 12 invariantes abaixo são verificáveis em modo *fail-closed*:

| ID | Invariante | Regra Normativa Verificável (*Fail-Closed*) |
| --- | --- | --- |
| `GM-I01` | **Fronteira evidência documental/comunitária vs. verificação direta** | Todo dado derivado de documentação pública ou relato comunitário (`DOCUMENTED`, `COMMUNITY_OBSERVED`, `PARTIALLY_OBSERVED`) deve permanecer explicitamente separado de verificação direta em hardware; é proibido promover qualquer campo a verificado sem evidência coletada diretamente e assinada. |
| `GM-I02` | **Proibição de dedução de branch KMI** | O kernel observado `6.12.69` indica `android16-6.12`; é estritamente proibido deduzir `android17-6.12` com base apenas em `ANDROID=17` / `API_LEVEL=37` sem reconciliação direta de commit, manifesto e símbolo KMI (`KMI_BRANCH=INDICATED_NOT_RECONCILED`). |
| `GM-I03` | **Proibição absoluta de mutação de fábrica, bootloader, GKI e firmware** | Enquanto vigorarem `GKI_MODIFICATION=NOT_AUTHORIZED` e `FIRMWARE_MODIFICATION=NOT_AUTHORIZED`, nenhuma imagem de fábrica, bootloader, GKI, módulo vendor ou firmware pode ser alterado, gravado ou desbloqueado. |
| `GM-I04` | **Coleta estritamente somente leitura** | Todo procedimento de inventário via ADB ou Fastboot deve utilizar exclusivamente comandos somente leitura; operações como `fastboot flashing unlock`, `flash`, `erase` e `set_active` são estritamente proibidas. |
| `GM-I05` | **Preservação das travas da Fase 1 e não-colisão** | Os contratos genéricos da Fase 1 permanecem em `DEVICE_TARGET_NOT_SELECTED`, mantendo `AIDL_IMPLEMENTATION=NOT_AUTHORIZED`, `TESTS=NOT_RUN`, `HOMOLOGATION=NOT_ESTABLISHED` e `FREEZE=NOT_AUTHORIZED`, sem colisão com `device/arkhe/common/aidl/` ou demais contratos Android 17. |
| `GM-I06` | **Âncora obrigatória em `getCallingUid()` no kernel** | Toda decisão de autenticação de chamador na fronteira Binder deve ancorar-se obrigatoriamente em `getCallingUid()` fornecido pelo kernel Linux/Binder como fonte autoritativa de identidade de processo chamador. |
| `GM-I07` | **Caráter estritamente auxiliar/opcional de `getCallingPid()`** | `getCallingPid()` é estritamente auxiliar/opcional e nunca pode ser requisito único de autorização, reconhecendo-se explicitamente que `getCallingPid()` pode retornar `0` em transações `oneway`. |
| `GM-I08` | **Rejeição obrigatória de `producerId` autodeclarado** | Qualquer campo `producerId` autodeclarado no payload de chamada Binder deve ser rejeitado como fonte de autoridade ou identidade confiável, sendo aceito no máximo como metadado não confiável sujeito a descarte ou correlação secundária contra `getCallingUid()`. |
| `GM-I09` | **Verificação hop-by-hop da cadeia de delegação e recálculo de `delegation_depth`** | Toda delegação recebida via Binder deve ser verificada salto a salto (*hop-by-hop*), recalculando-se obrigatoriamente `delegation_depth` a partir da cadeia verificada e rejeitando qualquer valor pré-calculado ou divergente enviado pelo chamador. |
| `GM-I10` | **Revogação síncrona na próxima chamada com resultado *fail-closed* `INDETERMINATE`** | O estado de revogação deve ser consultado de forma síncrona na próxima chamada Binder antes de autorizar qualquer ação; se o estado ou serviço de revogação estiver indisponível, expirado ou ilegível, o resultado obrigatório é *fail-closed* `INDETERMINATE` (nunca concessão silenciosa). |
| `GM-I11` | **Uso disciplinado de `clearCallingIdentity()` / `restoreCallingIdentity()`** | `clearCallingIdentity()` e `restoreCallingIdentity()` devem ser restritos a trechos mínimos, em bloco `try`/`finally`, estritamente após a validação completa da identidade e permissões do chamador real, sendo proibido usá-los para contornar checagens de permissão. |
| `GM-I12` | **Auditabilidade de bloqueios e saída controlada de `BLOCKED`/`NOT_VERIFIED`** | Nenhum componente da matriz de reconciliação pode sair de `BLOCKED` ou `NOT_VERIFIED` sem o respectivo artefato verificável listado na Seção 5 e sem evidência reproduzível anexada aos critérios de fechamento da Seção 8. |

---

## 5. Matriz de Reconciliação (`AOSP`, `Kernel ACK`, `Kernel Pixel`, `GKI`, `KMI`, `Vendor modules`, `Kleaf`, `Device tree`, `AVB`)

A matriz abaixo consolida o estado de evidência, os bloqueadores vigentes e o artefato mínimo necessário para reconciliação direta dos 9 componentes obrigatórios:

<!-- BEGIN: ARKHE-GM45K-RECONCILIATION-MATRIX-v0.1 -->
| Componente | Status de Evidência | Bloqueadores Vigentes | Artefato Necessário para Reconciliação Direta |
| --- | --- | --- | --- |
| `AOSP` | `PARTIALLY_DOCUMENTED` | Ausência de build fingerprint coletado diretamente do aparelho `GM45K` (`DEVICE_INVENTORY=NOT_COLLECTED_DIRECTLY`) e de vínculo confirmado com tag pública `ANDROID=17` / `API_LEVEL=37`. | Saída somente leitura de `ro.build.fingerprint`, `ro.build.id`, `ro.build.version.sdk` e manifesto de release AOSP correspondente. |
| `Kernel ACK` | `BLOCKED` | `KERNEL_COMMIT=NOT_VERIFIED` e `KERNEL_MANIFEST=NOT_VERIFIED`; kernel comunitário `6.12.69` aponta para `android16-6.12` sem prova direta do commit ACK base. | String completa de `/proc/version`, `uname -a` e commit SHA/manifesto oficial do *Android Common Kernel* (ACK). |
| `Kernel Pixel` | `BLOCKED` | `KERNEL_RECONCILIATION=BLOCKED` e ausência de manifesto público conciliado para `CODENAME=GRIZZLY` / `SOC_PLATFORM=MALIBU`. | Manifesto oficial do kernel Pixel (`repo` / Bazel) e comparação de hashes dos binários extraídos da imagem oficial de fábrica. |
| `GKI` | `PARTIAL` | `GKI_FAMILY=COMMUNITY_OBSERVED` e `GKI_RECONCILIATION=PARTIAL`; falta validação direta da imagem `boot.img` / `init_boot.img` e de seu cabeçalho/assinatura. | Metadados somente leitura do boot image (`ro.boot.gki.*`, cabeçalho AVB da imagem oficial de fábrica e digest SHA-256). |
| `KMI` | `BLOCKED` | `KMI_BRANCH=INDICATED_NOT_RECONCILED`, `KMI_RECONCILIATION=BLOCKED` e `KMI_SYMBOL_LIST=NOT_VERIFIED`; proibido deduzir `android17-6.12` a partir de `6.12.69`. | Versão exata da branch KMI extraída do kernel em execução e arquivo oficial `abi_gki_aarch64_*` / lista de símbolos KMI reconciliada. |
| `Vendor modules` | `NOT_VERIFIED` | Ausência de inventário direto de módulos `.ko` em `/vendor/lib/modules` e `/vendor_dlkm/lib/modules` e de verificação de assinatura/versmagic contra o KMI. | Listagem somente leitura de módulos carregados (`lsmod` / `vendor_dlkm`), `vermagic` e metadados de assinatura dos módulos vendor. |
| `Kleaf` | `NOT_VERIFIED` | `KERNEL_MANIFEST=NOT_VERIFIED`; ausência de confirmação da árvore de build Bazel/Kleaf e dos alvos exatos utilizados na compilação do kernel `GRIZZLY`/`MALIBU`. | Manifesto Kleaf (`BUILD.bazel`, `WORKSPACE`/`MODULE.bazel` e tag de build oficial) reconciliado com o commit do kernel. |
| `Device tree` | `NOT_VERIFIED` | `DEVICE_TREE=NOT_VERIFIED`; ausência de extração e inspeção de `dtb`/`dtbo` e propriedades de hardware para `SOC_PLATFORM=MALIBU`. | Dump somente leitura de metadados de `dtbo`/device-tree e comparação com os blobs `dtb`/`dtbo` da imagem oficial de fábrica. |
| `AVB` | `PARTIALLY_OBSERVED` | `AVB_CHAIN=PARTIALLY_OBSERVED`, `KEYMINT_ATTESTATION=NOT_VERIFIED` e `BOOT_CONTROL=NOT_VERIFIED`; cadeia completa de descritores `vbmeta`, rollback indices e estado de bloqueio do bootloader não verificados diretamente. | Saída somente leitura de `avbtool info_image` sobre imagens oficiais de fábrica, propriedades `ro.boot.vbmeta.*` / `ro.boot.verifiedbootstate` e atestação KeyMint verificada. |
<!-- END: ARKHE-GM45K-RECONCILIATION-MATRIX-v0.1 -->

---

## 6. Protocolo de Coleta Somente Leitura (ADB / Fastboot)

A coleta direta de inventário em dispositivo físico `MODEL=GM45K` deve seguir rigorosamente o princípio de **somente leitura** (`GM-I04`), preservando o bootloader bloqueado, o estado verificado de fábrica e a integridade das partições.

### 6.1 Comandos Permitidos (Estritamente Somente Leitura)

1. **Identidade de dispositivo, build e propriedades de boot via ADB (`adb shell`, leitura apenas):**
   - `adb devices -l`
   - `adb shell getprop ro.product.model`
   - `adb shell getprop ro.product.device`
   - `adb shell getprop ro.product.board`
   - `adb shell getprop ro.hardware`
   - `adb shell getprop ro.boot.hardware.revision`
   - `adb shell getprop ro.build.fingerprint`
   - `adb shell getprop ro.build.id`
   - `adb shell getprop ro.build.version.release`
   - `adb shell getprop ro.build.version.sdk`
   - `adb shell getprop ro.boot.verifiedbootstate`
   - `adb shell getprop ro.boot.vbmeta.digest`
   - `adb shell getprop ro.boot.slot_suffix`
2. **Kernel, GKI e módulos carregados via ADB (leitura apenas):**
   - `adb shell uname -a`
   - `adb shell cat /proc/version`
   - `adb shell cat /proc/cmdline` (sanitizando eventuais identificadores sensíveis antes de persistir)
   - `adb shell lsmod` (quando acessível sem privilégio destrutivo)
3. **Variáveis de bootloader via Fastboot (somente leitura):**
   - `fastboot getvar all`
   - `fastboot getvar product`
   - `fastboot getvar current-slot`
   - `fastboot getvar unlocked`
   - `fastboot getvar secure`
   - `fastboot getvar version-bootloader`
   - `fastboot getvar version-baseband`

### 6.2 Operações Estritamente Proibidas (*Fail-Closed*)

É **terminantemente proibido** executar qualquer comando destrutivo, mutativo ou de desbloqueio de bootloader durante a fase de inventário e baseline, incluindo explicitamente:

- `fastboot flashing unlock` (ou qualquer variante de desbloqueio de bootloader/OEM unlock);
- `flash` (ex.: `fastboot flash`, `fastboot flashall`, gravação de `boot`, `init_boot`, `vbmeta`, `dtbo`, `vendor_boot` ou firmware);
- `erase` (ex.: `fastboot erase`, limpeza ou formatação de partições);
- `set_active` (ex.: `fastboot set_active`, alteração manual de slot A/B ativo);
- Qualquer operação de gravação em partições, modificação de GKI (`GKI_MODIFICATION=NOT_AUTHORIZED`), alteração de firmware (`FIRMWARE_MODIFICATION=NOT_AUTHORIZED`) ou desativação de AVB (`--disable-verity` / `--disable-verification`).

---

## 7. Perfil Normativo de Adaptação Binder (`BINDER_ADAPTATION=SPECIFIED_DRAFT`)

A adaptação da fronteira IPC/Binder para futuros serviços Arkhe sobre Android 17 (`API_LEVEL=37`) é regida pelas 6 regras obrigatórias abaixo, mantendo `AIDL_IMPLEMENTATION=NOT_AUTHORIZED` nesta fase:

1. **Âncora obrigatória em `getCallingUid()` no kernel (`GM-I06`):**
   - Toda verificação de identidade de chamador na borda Binder deve consultar obrigatoriamente `Binder.getCallingUid()` (ou equivalente nativo do driver Binder no kernel), mapeando o UID autenticado pelo kernel para a política de confiança e pacote/assinatura correspondente.
2. **`getCallingPid()` estritamente auxiliar/opcional e ciência de `0` em `oneway` (`GM-I07`):**
   - `Binder.getCallingPid()` deve ser tratado apenas como dado auxiliar/opcional de telemetria ou diagnóstico, nunca como fonte primária de autorização. O contrato reconhece explicitamente que `getCallingPid()` pode ser `0` em chamadas `oneway` (assíncronas), razão pela qual nenhuma lógica de segurança pode assumir `PID > 0`.
3. **Rejeição obrigatória de `producerId` autodeclarado no payload (`GM-I08`):**
   - Qualquer identificador `producerId` autodeclarado no payload da requisição Binder deve ser rejeitado como fonte de autoridade. A identidade do produtor/chamador é derivada exclusivamente da credencial autenticada pelo kernel (`getCallingUid()`) e dos vínculos criptográficos verificados, jamais de campos fornecidos pelo cliente no payload.
4. **Cadeia de delegação verificada por salto (*hop-by-hop*) com recálculo obrigatório de `delegation_depth` (`GM-I09`):**
   - Quando uma operação envolver delegação entre múltiplos componentes, cada salto da cadeia deve ser verificado individualmente (*hop-by-hop*: emissor, destinatário, escopo, validade temporal e assinatura/vínculo de identidade). O campo `delegation_depth` deve ser recalculado obrigatoriamente pelo receptor a partir do número de saltos validados na cadeia — qualquer valor autodeclarado que divirja do recálculo ou exceda o teto permitido deve ser rejeitado em modo *fail-closed*.
5. **Revogação síncrona na próxima chamada com resultado *fail-closed* `INDETERMINATE` (`GM-I10`):**
   - A verificação de revogação de credenciais, sessões ou delegações deve ocorrer de forma síncrona na próxima chamada Binder antes da execução do efeito. Caso o estado ou serviço de revogação esteja indisponível, corrompido, sem resposta ou fora da janela de frescor, o resultado obrigatório é `INDETERMINATE` em modo *fail-closed*, bloqueando a autorização até restabelecimento verificável.
6. **Uso disciplinado de `clearCallingIdentity()` / `restoreCallingIdentity()` (`GM-I11`):**
   - O par `clearCallingIdentity()` / `restoreCallingIdentity()` só pode ser utilizado em trechos mínimos e estritamente delimitados (`try { ... } finally { restoreCallingIdentity(token); }`), **sempre após** a validação completa da identidade e autorização do chamador original via `getCallingUid()`. É estritamente proibido invocar `clearCallingIdentity()` antes da checagem de permissão ou como atalho para executar chamadas privilegiadas em nome de chamador não autorizado (prevenção de *confused deputy*).

---

## 8. Modelo de Ameaças (*Threat Model*), Verificação Necessária e Critérios de Fechamento

### 8.1 Modelo de Ameaças (*Threat Model* — STRIDE)

| ID | Categoria STRIDE | Vetor de Ameaça | Controle Normativo Obrigatório (*Fail-Closed*) |
| --- | --- | --- | --- |
| `GM-TM-01` | *Spoofing* | Chamador malicioso declara `producerId` forjado no payload Binder para personificar serviço privilegiado. | Rejeição obrigatória de `producerId` como fonte de autoridade (`GM-I08`); ancoragem exclusiva em `getCallingUid()` (`GM-I06`). |
| `GM-TM-02` | *Spoofing* / *Bypass* | Chamada `oneway` entrega `getCallingPid() == 0`, causando erro de validação ou *fallback* permissivo. | `getCallingPid()` restrito a papel auxiliar/opcional, com tratamento explícito de `0` em `oneway` (`GM-I07`). |
| `GM-TM-03` | *Tampering* | Promoção prematura de suposição `android17-6.12` a partir de `6.12.69`, gerando incompatibilidade silenciosa de ABI/KMI. | Trava `KMI_BRANCH=INDICATED_NOT_RECONCILED` e `KMI_RECONCILIATION=BLOCKED` até reconciliação direta (`GM-I02`). |
| `GM-TM-04` | *Tampering* / *Elevation of Privilege* | Desbloqueio de bootloader ou gravação de imagem durante inventário destrói cadeia AVB e estado de fábrica. | Proibição absoluta de `fastboot flashing unlock`, `flash`, `erase`, `set_active`, `GKI_MODIFICATION=NOT_AUTHORIZED` e `FIRMWARE_MODIFICATION=NOT_AUTHORIZED` (`GM-I03`, `GM-I04`). |
| `GM-TM-05` | *Elevation of Privilege* | Uso indevido de `clearCallingIdentity()` antes da checagem de permissão (*confused deputy*) ou manipulação de `delegation_depth`. | Disciplina mínima de `clearCallingIdentity()`/`restoreCallingIdentity()` pós-validação (`GM-I11`) e verificação *hop-by-hop* com recálculo de `delegation_depth` (`GM-I09`). |
| `GM-TM-06` | *Denial of Service* / *Fail-Open* | Indisponibilidade ou saturação do serviço de revogação induz aceitação de credencial revogada. | Revogação síncrona na próxima chamada com retorno *fail-closed* `INDETERMINATE` em caso de indisponibilidade (`GM-I10`). |
| `GM-TM-07` | *Repudiation* | Relatos comunitários ou inventário incompleto são tratados como homologação ou conformidade regulatória (`ANATEL`). | Separação epistêmica estrita (`GM-I01`), `TESTS=NOT_RUN`, `HOMOLOGATION=NOT_ESTABLISHED` e `ANATEL=NOT_VERIFIED` (`GM-I12`). |

### 8.2 Verificação Necessária

Antes de qualquer transição de estado fora do rascunho documental, são obrigatórias as seguintes verificações independentes:

1. **Verificação documental e de contrato (executável em CI):**
   - Validação *fail-closed* via `tests/test_gm45k_factory_kernel_binder_baseline.py` garantindo presença dos campos do dispositivo, 15 marcadores de separação evidência/verificação, 12 travas preservadas + `DEVICE_TARGET_NOT_SELECTED`, 12 invariantes `GM-I01..GM-I12`, 9 linhas da matriz de reconciliação, proibições Fastboot e 6 regras Binder.
2. **Verificação direta em hardware (bloqueada até coleta física somente leitura):**
   - Execução do protocolo somente leitura da Seção 6 em unidade física `MODEL=GM45K` com bootloader bloqueado, gerando pacote de evidências com hashes SHA-256 e carimbo temporal.
3. **Verificação de cadeia criptográfica e regulatória:**
   - Extração e validação offline de `vbmeta` / `avbtool` sobre imagens oficiais de fábrica; verificação de atestação KeyMint/StrongBox e `boot_control`; conferência do registro oficial de homologação ANATEL para `MODEL=GM45K` em `REGULATORY_JURISDICTION=BR`.
4. **Verificação de adaptação Binder (etapa futura após autorização de AIDL):**
   - Testes unitários e adversariais cobrindo `getCallingUid()`, chamadas `oneway` com `getCallingPid() == 0`, rejeição de `producerId` autodeclarado, recálculo de `delegation_depth`, indisponibilidade do serviço de revogação retornando `INDETERMINATE` e restauração garantida por `restoreCallingIdentity()`.

### 8.3 Critérios Objetivos de Fechamento

A saída dos estados `BLOCKED`, `NOT_VERIFIED` e `NOT_AUTHORIZED` é condicionada estritamente aos seguintes critérios objetivos:

| Critério | Condição Objetiva de Fechamento | Estado Destravado (Apenas Após Evidência) |
| --- | --- | --- |
| `GM-CLOSE-01` | Coleta somente leitura completa (Seção 6.1) executada em unidade física `GM45K` com bootloader bloqueado (`unlocked=no`) e evidências com digest SHA-256 arquivadas. | `DEVICE_INVENTORY` sai de `NOT_COLLECTED_DIRECTLY`; `HARDWARE_REVISION`, `FACTORY_BUILD`, `KERNEL_VERSION` e `GKI_FAMILY` podem ser promovidos mediante prova direta. |
| `GM-CLOSE-02` | Reconciliação verificada de `/proc/version`, commit do kernel, manifesto oficial, Kleaf e lista de símbolos KMI (`abi_gki_aarch64_*`), confirmando objetivamente a branch KMI real (sem dedução). | `KERNEL_COMMIT`, `KERNEL_MANIFEST`, `KMI_SYMBOL_LIST` saem de `NOT_VERIFIED`; `KMI_BRANCH`, `KERNEL_RECONCILIATION` e `KMI_RECONCILIATION` saem de `BLOCKED`. |
| `GM-CLOSE-03` | Inspeção completa de `dtb`/`dtbo`, módulos vendor (`vermagic`/assinaturas), cadeia AVB (`vbmeta`), atestação KeyMint e HAL `boot_control`. | `DEVICE_TREE`, `AVB_CHAIN`, `KEYMINT_ATTESTATION` e `BOOT_CONTROL` reconciliados. |
| `GM-CLOSE-04` | Consulta e arquivamento do certificado oficial ANATEL para `MODEL=GM45K` (`REGULATORY_JURISDICTION=BR`). | `ANATEL` sai de `NOT_VERIFIED` (pré-requisito para qualquer trilha de `HOMOLOGATION`). |
| `GM-CLOSE-05` | Fechamento explícito dos contratos da Fase 1 e revisão formal do perfil Binder (`GM-I06..GM-I11`) com suíte de testes negativos aprovada. | Autorização explícita em PR dedicado para revisão de `AIDL_IMPLEMENTATION`, `TESTS` e eventual `FREEZE`; nunca por inferência implícita. |
