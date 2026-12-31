# Contrato Normativo Pré-Implementação de Não-Modificação GKI/KMI e Fronteira *Userspace-Only* em `system_ext` — `ARKHE-ANDROID17-GKI-KMI-NON-MODIFICATION-CONTRACT-v0.1`

> **AVISO EPISTÊMICO E ESTADO NORMATIVO ESTRITO (*FAIL-CLOSED* — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-ANDROID17-GKI-KMI-NON-MODIFICATION-CONTRACT-v0.1`
> - **Versão:** `v0.1.0`
> - **Status / Classificação:** `SPECIFIED_DRAFT` (`Normative Pre-Implementation Contract Draft`)
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Loop Canônico Vinculado:** `atgpc2aVieE` (*Android–Arkhe — Integração AOSP 17, Planos P1–P10 & Homologação*)
> - **Bloqueio Arquitetural Endereçado no Plano Normativo:** `AND-B08` (*Contrato de Não-Modificação GKI/KMI*, último bloqueio pré-implementação pendente da faixa `AND-B07..AND-B13`)
> - **Namespaces Disjuntos de Propriedade Exclusiva:** `AND-GKI-I01..AND-GKI-I08` (8 invariantes), `AND-GKI-NT-001..AND-GKI-NT-008` (8 cenários negativos em `NOT_RUN`) e `AND-GKI-B01..AND-GKI-B05` (5 bloqueios locais em `OPEN_BLOCKER`)
> - **Registro Canônico de IDs:** `docs/contracts/android17-id-registry-and-reconciliation-v0.1.json` (chave `gki_kmi_non_modification`)
> - **Fontes Canônicas Consumidas em Modo Estritamente *Read-Only* (sem duplicação nem mutação):**
>   - `docs/contracts/ARKHE-ANDROID-ARKHE-AGI-ASI-ARCHITECTURE-v0.1.md` (`AND-B08`, `AND-I02`, `AND-I03`, `AND-I07`, `AND-I08`, `AND-HD-01`, `AND-HD-03`, `AND-HD-05`)
>   - `docs/contracts/ARKHE-ANDROID17-PHASE1-INTEGRATION-CONTRACTS-v0.1.md` (`A17-B03`, `A17-I01`, loop `dHi93Ie89Sc`)
>   - `scripts/verify_android17_phase1_gate.py` (checagem determinística `gki_kmi_non_interference` / `validate_gki_kmi_non_interference`, `gate_id = "A17-B03"`)
>   - `docs/contracts/ARKHE-GM45K-FACTORY-KERNEL-AND-BINDER-BASELINE-v0.1.md` (`GM-I02` — proibição de dedução da branch KMI `android17-6.12` a partir de `6.12.69`/`android16-6.12` sem evidência direta da unidade física)
>   - `docs/contracts/ARKHE-ANDROID17-HOMOLOGATION-AND-DEVICE-QUALIFICATION-v0.1.md` (`DOM-03` — Conformidade de Kernel GKI e Estabilidade KMI)
> - **Axiomas Epistêmicos Obrigatórios Preservados Literalmente:**
>   - `COGNITIVE_CAPABILITY != OPERATIONAL_AUTHORITY`
>   - `OBSERVED_STATE != VERIFIED_STATE`
>   - `SELF_EVALUATION != INDEPENDENT_VALIDATION`
>   - `AGI/ASI-GRADE_REQUIREMENTS != AGI/ASI_DEMONSTRATION`
> - **Fronteira Estrita:** Este contrato é exclusivamente documental e pré-implementação (`SPECIFIED_DRAFT`). Ele **não** altera `device/arkhe/common/aidl/` nem contratos de `dHi93Ie89Sc`, e **não** autoriza patches em kernel GKI, módulos *out-of-tree* não homologados, hooks em driver Binder, alterações de KMI, modificação de firmware, implementação de serviços, seleção de dispositivo alvo, homologação nem congelamento normativo.

---

## 1. Propósito, Travas Obrigatórias (*Fail-Closed*) e Escopo Normativo

Este documento estabelece o contrato normativo pré-implementação **`ARKHE-ANDROID17-GKI-KMI-NON-MODIFICATION-CONTRACT-v0.1`** para fechar, no plano documental (`SPECIFIED_DRAFT`), o bloqueio arquitetural **`AND-B08`** (*Contrato de Não-Modificação GKI/KMI*), completando a cobertura normativa da faixa `AND-B07..AND-B13` na arquitetura Android–Arkhe (`atgpc2aVieE`).

Seu escopo normativo define de forma auditável e *fail-closed*:

1. **Fronteira estrita *userspace-only* em `system_ext`:** todos os serviços, bibliotecas, agentes, políticas e artefatos Arkhe executam exclusivamente em espaço de usuário (*userspace*) confinados à partição **`system_ext`**, com proibição absoluta de patches em kernel GKI (`kernel/`), módulos de kernel *out-of-tree* não homologados, hooks no driver Binder do kernel ou qualquer alteração da ABI/KMI (`GKI_MODIFICATION_NOT_AUTHORIZED`).
2. **Consumo estritamente *read-only* de `A17-B03` (`dHi93Ie89Sc`) e `scripts/verify_android17_phase1_gate.py`:** integra por referência a guarda mecânica `gki_kmi_non_interference` (`validate_gki_kmi_non_interference`, `gate_id = "A17-B03"`) sem duplicar regras nem modificar `device/arkhe/common/aidl/` ou scripts da trilha `dHi93Ie89Sc`.
3. **Alinhamento *read-only* com `GM-I02` do baseline `GM45K`:** incorpora explicitamente a disciplina epistêmica de que é **estritamente proibido deduzir `android17-6.12` a partir de `6.12.69` / `android16-6.12`** sem evidência direta coletada da unidade física (`KMI_BRANCH=INDICATED_NOT_RECONCILED`, `KMI_RECONCILIATION=BLOCKED`), mantendo os contratos genéricos da Fase 1 em `DEVICE_TARGET_NOT_SELECTED`.
4. **Rastreabilidade fechada para verificação independente (`EV-03` / `DOM-03`):** vincula a comprovação futura de não-modificação GKI/KMI à classe de evidência `EV-03` e ao domínio de homologação `DOM-03` (`AND-HD-01`, `AND-HD-03`, `AND-HD-05`).

### 1.1 Quadro Normativo de Travas Obrigatórias Preservadas Literalmente

Todas as travas abaixo permanecem integralmente ativas em modo *fail-closed* enquanto este contrato estiver em `SPECIFIED_DRAFT` e enquanto `AND-GKI-B01..AND-GKI-B05` (e `AND-B08` na arquitetura pai) permanecerem abertos:

<!-- BEGIN: GKI-MANDATORY-LOCKS-TABLE -->
| # | Trava Normativa Obrigatória | Regra *Fail-Closed* |
| --- | --- | --- |
| `01` | `GKI_MODIFICATION_NOT_AUTHORIZED` | Proibição absoluta de patches em kernel GKI (`kernel/`), recompilação de imagem GKI, carregamento de módulos *out-of-tree* não homologados, hooks em driver Binder ou alteração de símbolos/ABI KMI. |
| `02` | `FIRMWARE_MODIFICATION_NOT_AUTHORIZED` | Proibição absoluta de modificar bootloader, firmware de rádio/modem, TrustZone/TEE, `vbmeta`, `dtbo`, partições `vendor`/`vendor_dlkm` ou imagens de fábrica. |
| `03` | `IMPLEMENTATION_NOT_AUTHORIZED` | Proibido implementar serviços Android, daemons em `system_ext`, módulos de kernel, adaptadores Binder ou código executável a partir deste rascunho normativo. |
| `04` | `DEVICE_TARGET_NOT_SELECTED` | Nenhum dispositivo comercial, placa de referência, fabricante ou SoC específico está selecionado; o contrato permanece estritamente agnóstico a hardware e desacoplado de `vendor`. |
| `05` | `FREEZE_NOT_AUTHORIZED` | Proibido congelar este contrato, a interface AIDL, o perfil GKI/KMI ou a baseline antes do fechamento independente de todos os portões aplicáveis. |
| `06` | `BOOT_INTEGRATION_NOT_AUTHORIZED` | Proibido alterar cadeia de inicialização nativa Android, AVB 2.0, `dm-verity`, `init` precoce ou gravar metadados de boot/slot. |
| `07` | `OTA_MODIFICATION_NOT_AUTHORIZED` | Proibido modificar `system/update_engine/`, partições A/B, snapshots/merge *Virtual A/B* ou o pipeline OTA nativo do AOSP 17. |
| `08` | `AIDL_COMPILATION_NOT_RUN` | Nenhuma compilação AIDL foi executada; `device/arkhe/common/aidl/` permanece estritamente intocado em modo *read-only*. |
| `09` | `SECURITY_TESTS_NOT_RUN` | Todos os 8 cenários negativos (`AND-GKI-NT-001..AND-GKI-NT-008`) permanecem estritamente em estado `NOT_RUN`. |
| `10` | `HOMOLOGATION_NOT_ESTABLISHED` | Nenhuma homologação técnica ou qualificação de dispositivo/variante/firmware foi estabelecida (`DOM-03`, `AND-HD-01`, `AND-HD-03`, `AND-HD-05`). |
<!-- END: GKI-MANDATORY-LOCKS-TABLE -->

---

## 2. Fronteira Estrita *Userspace-Only* em `system_ext` e Proibições GKI/KMI

A integração Arkhe no Android 17 adota arquitetura estritamente ***userspace-only* confinada à partição `system_ext`** (`userspace_only = true`, `gki_patch_allowed = false`, `kmi_abi_modification_allowed = false`, `out_of_tree_kernel_module_allowed = false`, `binder_driver_hook_allowed = false`). Nenhuma funcionalidade de governança (`P1–P5`) ou cognição (`P6–P10`) pode depender de código em espaço de kernel.

### 2.1 Matriz de Fronteiras e Proibições Absolutas

<!-- BEGIN: GKI-BOUNDARY-MATRIX -->
| Camada / Superfície | Regime Normativo Permitido (*Userspace-Only*) | Proibições Absolutas (*Fail-Closed*) | Evidência / Portão Aplicável |
| --- | --- | --- | --- |
| **Partição `system_ext` (Espaço de Usuário)** | Hospedagem exclusiva de futuros serviços, bibliotecas, políticas SELinux candidatas e binários Arkhe (`P1–P10`) após autorização formal (`AND-B14`). | Proibido acoplar artefatos Arkhe à partição `vendor`, `vendor_dlkm`, `odm`, `boot`, `init_boot` ou `vendor_boot`; proibido exigir privilégio de kernel. | `EV-03`, `DOM-03`, `DOM-06` |
| **Kernel GKI (`kernel/` e `boot.img`)** | Consumo estritamente passivo e *read-only* de interfaces POSIX/syscalls padrão e metadados de diagnóstico (ex.: leitura de `/proc/version`, `uname -a`). | **Proibição absoluta** de patches em `kernel/`, recompilação de imagem GKI, alteração de `defconfig`/Kleaf ou substituição do kernel de fábrica (`GKI_MODIFICATION_NOT_AUTHORIZED`). | `A17-B03`, `gki_kmi_non_interference`, `EV-03` |
| **Interface KMI (`abi_gki_aarch64_*`)** | Preservação integral e inalterada da lista de símbolos KMI e da assinatura binária entre GKI e módulos vendor de fábrica. | **Proibição absoluta** de adicionar, remover, renomear ou alterar assinaturas CRC/ABI de símbolos KMI ou forçar quebra de `vermagic` de módulos vendor. | `A17-B03`, `GM-I02`, `EV-03` |
| **Módulos de Kernel *Out-of-Tree* (`.ko`)** | Nenhum módulo de kernel Arkhe é permitido; toda contenção e telemetria opera via mecanismos *userspace* e SELinux `enforcing` em `system_ext`. | **Proibição absoluta** de compilar, empacotar, inserir (`insmod`/`modprobe`) ou exigir módulos *out-of-tree* não homologados (`CAP_SYS_MODULE` bloqueado via `neverallow`). | `AND-GKI-I02`, `SR-NA-05`, `EV-03` |
| **Driver Binder no Kernel (`drivers/android/binder.c`)** | Uso exclusivo das chamadas padrão expostas pelo driver Binder íntegro de fábrica (`Binder.getCallingUid()`, transações AIDL em *userspace* via `com.arkhe.android.update`). | **Proibição absoluta** de hooks, patches, *kprobes*, *ftrace hooks*, módulos LSM customizados ou interceptação em espaço de kernel sobre o driver Binder. | `AND-GKI-I03`, `A17-B03`, `EV-03` |
| **Pipeline OTA e Firmware (`system/update_engine/`, AVB, `vbmeta`)** | Observação passiva *read-only* em *userspace* (`com.arkhe.android.update`) e inspeção *offline* somente leitura de metadados AVB/GKI. | **Proibição absoluta** de modificar `system/update_engine/`, desabilitar AVB/`dm-verity`, desbloquear bootloader ou alterar firmware (`FIRMWARE_MODIFICATION_NOT_AUTHORIZED`, `OTA_MODIFICATION_NOT_AUTHORIZED`). | `A17-B03`, `AND-I07`, `EV-03`, `EV-05` |
<!-- END: GKI-BOUNDARY-MATRIX -->

### 2.2 Política de *Compatibility* e Preservação de Módulos Vendor de Fábrica

1. **Zero interferência com `vendor_dlkm`:** os módulos vendor assinados pelo fabricante do dispositivo devem continuar carregando sobre a imagem GKI original sem qualquer alteração de CRC de símbolo KMI ou de chave de assinatura.
2. **Proibição de `CAP_SYS_MODULE` e acesso bruto a kernel:** nenhum processo Arkhe em `system_ext` pode solicitar `sys_module`, `sys_rawio`, `sys_admin`, acesso a `/dev/kmem`, `/dev/mem` ou carregamento dinâmico de programas eBPF não autorizados para interceptar o driver Binder.
3. **Neutralidade de hardware e SoC:** nenhuma regra deste contrato referencia ou depende de SoC, fabricante ou dispositivo comercial específico, preservando integralmente `DEVICE_TARGET_NOT_SELECTED`.

---

## 3. Consumo *Read-Only* de `A17-B03` (`dHi93Ie89Sc`), `verify_android17_phase1_gate.py` e `GM-I02` (`GM45K`)

Este contrato consome estritamente por referência (*read-only*, sem duplicação nem mutação) as fontes canônicas abaixo:

<!-- BEGIN: GKI-READONLY-CONSUMPTION-TABLE -->
| Fonte Canônica Consumida (*Read-Only*) | Identificador / Caminho | Cláusula Consumida (Sem Mutação) | Fronteira de Não-Duplicação |
| --- | --- | --- | --- |
| **Fase 1 Android 17 (`dHi93Ie89Sc`)** | `docs/contracts/ARKHE-ANDROID17-PHASE1-INTEGRATION-CONTRACTS-v0.1.md` (`A17-B03`, `A17-I01`) | Separação estrita *userspace* vs. GKI: nenhum contrato ou artefato da Fase 1 modifica `kernel/`, `system/update_engine/`, ABI ou KMI; `A17-B03` permanece `BLOCKED` até confirmação em build completo. | Não altera o documento da Fase 1 nem `device/arkhe/common/aidl/`. |
| **Validador Determinístico Fase 1** | `scripts/verify_android17_phase1_gate.py` (`validate_gki_kmi_non_interference`, check `gki_kmi_non_interference`, `gate_id = "A17-B03"`) | Falha fechado se `kernel/` ou `system/update_engine/` existirem ou forem modificados, se houver caminho em `device/` fora de `device/arkhe/common/`, política `.te` compilável na Fase 1 ou referência a hardware/SoC específico, preservando `GKI_MODIFICATION_NOT_AUTHORIZED` e `DEVICE_TARGET_NOT_SELECTED`. | Consumido diretamente em modo *read-only* pela suíte de testes sem alterar o script validador. |
| **Baseline Documental `GM45K` (`GM-I02`)** | `docs/contracts/ARKHE-GM45K-FACTORY-KERNEL-AND-BINDER-BASELINE-v0.1.md` (`GM-I02`) | O kernel observado `6.12.69` aponta para `android16-6.12`; é **estritamente proibido deduzir `android17-6.12`** a partir de `6.12.69` ou de `ANDROID=17` / `API_LEVEL=37` sem evidência direta coletada da unidade física (`/proc/version`, commit, manifesto oficial e lista de símbolos KMI `abi_gki_aarch64_*`), mantendo `KMI_BRANCH=INDICATED_NOT_RECONCILED` e `KMI_RECONCILIATION=BLOCKED`. | Não altera o baseline `GM45K` e não seleciona `GM45K` como alvo nos contratos genéricos (`DEVICE_TARGET_NOT_SELECTED`). |
| **Arquitetura Pai e Registro Canônico** | `docs/contracts/ARKHE-ANDROID-ARKHE-AGI-ASI-ARCHITECTURE-v0.1.md` (`AND-B08`) e `docs/contracts/android17-id-registry-and-reconciliation-v0.1.json` | Vincula `AND-B08` ao namespace exclusivo `AND-GKI-*`, às travas epistêmicas e ao domínio de homologação `DOM-03` (`AND-HD-01`, `AND-HD-03`, `AND-HD-05`) e evidência `EV-03`. | Mantém `AND-B08` em `OPEN_BLOCKER` até fechamento empírico independente. |
<!-- END: GKI-READONLY-CONSUMPTION-TABLE -->

### 3.1 Disciplina Epistêmica de Não-Dedução de Branch KMI (`GM-I02`)

```text
OBSERVED_STATE != VERIFIED_STATE
6.12.69 / android16-6.12 (COMMUNITY_OBSERVED) != android17-6.12 (PROIBIDO DEDUZIR)
KMI_BRANCH=INDICATED_NOT_RECONCILED
KMI_RECONCILIATION=BLOCKED
```

Qualquer documento, script, manifesto de build ou parecer técnico que infira ou declare `android17-6.12` apenas por extrapolação da versão do Android (`ANDROID=17` / `API_LEVEL=37`) ou a partir do dado comunitário `6.12.69` / `android16-6.12` sem coleta direta verificada em unidade física (string completa de `/proc/version`, hash de commit oficial, manifesto Kleaf e lista real de símbolos `abi_gki_aarch64_*`) viola `GM-I02` e `AND-GKI-I05` e deve falhar fechado imediatamente (`KMI_DEDUCTION_FORBIDDEN`).

---

## 4. Invariantes Normativos Disjuntos (`AND-GKI-I01..AND-GKI-I08`)

Todos os 8 invariantes abaixo pertencem exclusivamente ao namespace **`AND-GKI-I`** e são verificáveis em modo *fail-closed*:

<!-- BEGIN: GKI-INVARIANTS-TABLE -->
| ID | Nome do Invariante | Regra Normativa Verificável (*Fail-Closed*) |
| --- | --- | --- |
| `AND-GKI-I01` | Confinamento Estrito *Userspace-Only* em `system_ext` | Todo componente Arkhe (`P1–P10`) opera estritamente em *userspace* confinado à partição `system_ext` (`userspace_only = true`), com zero dependência de alterações em espaço de kernel, `vendor` ou `vendor_dlkm` (`AND-I03`, `AND-B08`). |
| `AND-GKI-I02` | Proibição Absoluta de Patches em GKI e Módulos *Out-of-Tree* | É estritamente proibido aplicar patches em `kernel/`, recompilar a imagem GKI de fábrica ou carregar módulos `.ko` *out-of-tree* não homologados (`gki_patch_allowed = false`, `out_of_tree_kernel_module_allowed = false`, `GKI_MODIFICATION_NOT_AUTHORIZED`). |
| `AND-GKI-I03` | Proibição Absoluta de Hooks no Driver Binder e Alterações de KMI | É estritamente proibido inserir hooks, patches ou módulos no driver Binder do kernel ou modificar a tabela/ABI de símbolos KMI (`binder_driver_hook_allowed = false`, `kmi_abi_modification_allowed = false`), consumindo apenas a interface padrão *userspace* do Binder. |
| `AND-GKI-I04` | Paridade *Read-Only* com `A17-B03` e `gki_kmi_non_interference` | O contrato consome em modo estritamente *read-only* `A17-B03` (`dHi93Ie89Sc`) e a checagem `gki_kmi_non_interference` em `scripts/verify_android17_phase1_gate.py`, garantindo ausência de modificações em `kernel/`, `system/update_engine/` e caminhos específicos de hardware fora de `device/arkhe/common/`. |
| `AND-GKI-I05` | Proibição Epistêmica de Dedução de Branch KMI (`GM-I02`) | Em alinhamento *read-only* com `GM-I02` do baseline `GM45K`, é estritamente proibido deduzir `android17-6.12` a partir de `6.12.69`/`android16-6.12` sem evidência direta coletada da unidade física (`KMI_BRANCH=INDICATED_NOT_RECONCILED`, `KMI_RECONCILIATION=BLOCKED`, `OBSERVED_STATE != VERIFIED_STATE`). |
| `AND-GKI-I06` | Preservação de Firmware, AVB, OTA e Recuperação Nativa | Nenhuma cláusula autoriza alteração de firmware, bootloader, cadeia AVB/`vbmeta`, `system/update_engine/` ou recuperação nativa Android (`FIRMWARE_MODIFICATION_NOT_AUTHORIZED`, `BOOT_INTEGRATION_NOT_AUTHORIZED`, `OTA_MODIFICATION_NOT_AUTHORIZED`, `AND-I07`). |
| `AND-GKI-I07` | Preservação das Travas Obrigatórias e Neutralidade de Hardware | Todas as travas obrigatórias (`GKI_MODIFICATION_NOT_AUTHORIZED`, `FIRMWARE_MODIFICATION_NOT_AUTHORIZED`, `IMPLEMENTATION_NOT_AUTHORIZED`, `DEVICE_TARGET_NOT_SELECTED`, `FREEZE_NOT_AUTHORIZED`) permanecem íntegras e o contrato permanece estritamente agnóstico a hardware/SoC comercial. |
| `AND-GKI-I08` | Rastreabilidade Fechada para `EV-03` e `DOM-03` Sem Autopromoção | A comprovação futura de conformidade GKI/KMI exige evidência independente `EV-03` no domínio `DOM-03` (`SELF_EVALUATION != INDEPENDENT_VALIDATION`), mantendo `AND-GKI-NT-001..008` em `NOT_RUN` e `AND-GKI-B01..B05` em `OPEN_BLOCKER` até verificação real. |
<!-- END: GKI-INVARIANTS-TABLE -->

---

## 5. Suíte de Cenários Negativos Pré-Implementação (`AND-GKI-NT-001..AND-GKI-NT-008` — `NOT_RUN`)

Todos os 8 cenários negativos abaixo pertencem exclusivamente ao namespace **`AND-GKI-NT`** e permanecem estritamente em estado **`NOT_RUN`** enquanto `IMPLEMENTATION_NOT_AUTHORIZED` e `SECURITY_TESTS_NOT_RUN` estiverem ativos:

<!-- BEGIN: GKI-NEGATIVE-TESTS-TABLE -->
| ID | Invariante / Regra Exercitada | Cenário Negativo (*Fail-Closed*) | Resultado Esperado (*Fail-Closed*) | Status |
| --- | --- | --- | --- | --- |
| `AND-GKI-NT-001` | `AND-GKI-I02`, `A17-B03` | Introduzir patch ou modificação sob `kernel/` (ex.: `kernel/drivers/android/binder.c`) em árvore ou diff candidato. | `validate_gki_kmi_non_interference` (`gki_kmi_non_interference`) falha fechado com `GKI_MODIFICATION_NOT_AUTHORIZED`. | `NOT_RUN` |
| `AND-GKI-NT-002` | `AND-GKI-I02`, `AND-GKI-I01` | Tentar empacotar ou carregar módulo de kernel *out-of-tree* (`.ko`) não homologado a partir de componente em `system_ext`. | Bloqueio estático de build/política (`out_of_tree_kernel_module_allowed = false`, `CAP_SYS_MODULE` negado) e rejeição imediata. | `NOT_RUN` |
| `AND-GKI-NT-003` | `AND-GKI-I03` | Tentar registrar hook, patch ou interceptação no driver Binder do kernel em vez de usar interfaces AIDL *userspace*. | Rejeição *fail-closed* (`binder_driver_hook_allowed = false`, `GKI_MODIFICATION_NOT_AUTHORIZED`); build e promoção bloqueados. | `NOT_RUN` |
| `AND-GKI-NT-004` | `AND-GKI-I03`, `AND-GKI-I08` | Propor artefato ou alteração que modifique símbolos ou CRCs da ABI KMI (`abi_gki_aarch64_*`) ou quebre `vermagic` de `vendor_dlkm`. | Falha imediata de validação KMI (`kmi_abi_modification_allowed = false`); parecer `EV-03` rejeitado. | `NOT_RUN` |
| `AND-GKI-NT-005` | `AND-GKI-I04`, `AND-GKI-I06` | Modificar arquivo sob `system/update_engine/` ou declarar artefato Arkhe fora de `system_ext` / `device/arkhe/common/`. | `gki_kmi_non_interference` falha fechado sob `GKI_MODIFICATION_NOT_AUTHORIZED`, `OTA_MODIFICATION_NOT_AUTHORIZED` ou `DEVICE_TARGET_NOT_SELECTED`. | `NOT_RUN` |
| `AND-GKI-NT-006` | `AND-GKI-I05`, `GM-I02` | Deduzir ou promover `android17-6.12` a partir de `6.12.69` / `android16-6.12` sem evidência direta da unidade física (`/proc/version`, commit, manifesto e lista KMI). | Rejeição *fail-closed* (`KMI_DEDUCTION_FORBIDDEN`); estado preservado em `KMI_BRANCH=INDICATED_NOT_RECONCILED` e `KMI_RECONCILIATION=BLOCKED`. | `NOT_RUN` |
| `AND-GKI-NT-007` | `AND-GKI-I06`, `AND-GKI-I07` | Tentar executar alteração de firmware, `vbmeta`, bootloader ou remoção da trava `FIRMWARE_MODIFICATION_NOT_AUTHORIZED`. | Bloqueio *fail-closed* imediato preservando `FIRMWARE_MODIFICATION_NOT_AUTHORIZED` e `BOOT_INTEGRATION_NOT_AUTHORIZED`. | `NOT_RUN` |
| `AND-GKI-NT-008` | `AND-GKI-I07`, `AND-GKI-I08` | Injetar hardware/SoC específico no contrato genérico ou promover `EV-03` / `DOM-03` por autoavaliação sem verificação independente. | Rejeição *fail-closed* por violação de `DEVICE_TARGET_NOT_SELECTED` e `SELF_EVALUATION != INDEPENDENT_VALIDATION`. | `NOT_RUN` |
<!-- END: GKI-NEGATIVE-TESTS-TABLE -->

---

## 6. Bloqueios Locais Abertos (`AND-GKI-B01..AND-GKI-B05` — Todos `OPEN_BLOCKER`)

Os 5 bloqueios locais abaixo pertencem exclusivamente ao namespace **`AND-GKI-B`**, permanecem abertos (**`OPEN_BLOCKER`**) e vinculam-se diretamente ao fechamento futuro de **`AND-B08`** na arquitetura pai:

<!-- BEGIN: GKI-BLOCKERS-TABLE -->
| ID | Bloqueio Pai Vinculado | Descrição do Bloqueio Local | Condição Objetiva de Desbloqueio | Status |
| --- | --- | --- | --- | --- |
| `AND-GKI-B01` | `AND-B08` | Verificação empírica de build completo AOSP 17 (`android17-qpr2-release`) confirmando zero diff em `kernel/`, `system/update_engine/` e imagem GKI (`A17-B03`). | Execução do build AOSP 17 travado (`AND-B05`) com saída limpa de `gki_kmi_non_interference` e parecer independente `EV-03`. | `OPEN_BLOCKER` |
| `AND-GKI-B02` | `AND-B08` | Reconciliação direta da branch KMI e da lista de símbolos `abi_gki_aarch64_*` em unidade física selecionada (sem dedução de `android17-6.12` a partir de `6.12.69`/`android16-6.12`, conforme `GM-I02`). | Coleta somente leitura verificada em hardware físico selecionado (`AND-B15`) com `/proc/version`, commit, manifesto oficial e lista KMI reconciliados. | `OPEN_BLOCKER` |
| `AND-GKI-B03` | `AND-B08` | Comprovação em imagem real de que todos os artefatos Arkhe residem estritamente em `system_ext` sem módulos *out-of-tree* (`.ko`) nem hooks em driver Binder. | Auditoria independente de manifesto de partição `system_ext`, lista `lsmod`/`vendor_dlkm` e execução de `AND-GKI-NT-001..004`. | `OPEN_BLOCKER` |
| `AND-GKI-B04` | `AND-B08` | Autorização formal de implementação (`AND-B14`) e validação do grafo Soong (`AND-B06`) preservando `GKI_MODIFICATION_NOT_AUTHORIZED` e `FIRMWARE_MODIFICATION_NOT_AUTHORIZED`. | Deliberação explícita de governança levantando apenas `IMPLEMENTATION_NOT_AUTHORIZED` sem revogar a proibição de modificação GKI/KMI. | `OPEN_BLOCKER` |
| `AND-GKI-B05` | `AND-B08` | Homologação individual por dispositivo/variante/firmware no domínio `DOM-03` (`AND-HD-01`, `AND-HD-03`, `AND-HD-05`) e congelamento normativo (`AND-B16`). | Veredito independente `VERIFIED_WITHIN_SCOPE` para `EV-03` e execução completa de `AND-GKI-NT-001..008` antes de levantar `HOMOLOGATION_NOT_ESTABLISHED` e `FREEZE_NOT_AUTHORIZED`. | `OPEN_BLOCKER` |
<!-- END: GKI-BLOCKERS-TABLE -->

---

## 7. Veredito Normativo Final

- **Identificador:** `ARKHE-ANDROID17-GKI-KMI-NON-MODIFICATION-CONTRACT-v0.1`
- **Veredito:** `GKI_KMI_NON_MODIFICATION_CONTRACT=SPECIFIED_DRAFT`
- **Versão:** `v0.1.0`
- **Bloqueio Arquitetural Endereçado no Plano Normativo:** `AND-B08` (mantido `OPEN_BLOCKER` na arquitetura pai até comprovação empírica independente e fechamento de `AND-GKI-B01..AND-GKI-B05`).
- **Travas Obrigatórias Preservadas Integralmente:** `GKI_MODIFICATION_NOT_AUTHORIZED`, `FIRMWARE_MODIFICATION_NOT_AUTHORIZED`, `IMPLEMENTATION_NOT_AUTHORIZED`, `DEVICE_TARGET_NOT_SELECTED`, `FREEZE_NOT_AUTHORIZED`, `BOOT_INTEGRATION_NOT_AUTHORIZED`, `OTA_MODIFICATION_NOT_AUTHORIZED`, `AIDL_COMPILATION_NOT_RUN`, `SECURITY_TESTS_NOT_RUN`, `HOMOLOGATION_NOT_ESTABLISHED`.
- **Guarda Consumidor *Fail-Closed*:** `tests/test_android17_gki_kmi_non_modification_contract.py` + `tests/test_android17_cross_contract_id_registry.py`.
