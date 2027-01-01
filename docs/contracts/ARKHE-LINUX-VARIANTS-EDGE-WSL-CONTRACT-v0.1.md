# Contrato Normativo de Isolamento das Variantes `EDGE` e `WSL` — `ARKHE-LINUX-VARIANTS-EDGE-WSL-CONTRACT-v0.1`

> **AVISO EPISTÊMICO E TRAVAS NORMATIVAS ESTRITAS (*FAIL-CLOSED* — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-LINUX-VARIANTS-EDGE-WSL-CONTRACT-v0.1`
> - **Versão:** `v0.1.0 · Normative Draft`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Domínio:** `Variant Isolation Contracts — ARKHE-LINUX EDGE (Yocto/OpenEmbedded) & ARKHE-LINUX WSL (NXocXGO8Ww4 Separation)`
> - **Planos Canônicos:** `P1–P10` (`P4 Isolamento e segurança`, `P5 Serviços do sistema`, `P6 Evidence & Assurance`, `P7 Arkhe Governance Layer`, `P8 AGI.go e sociedade de agentes`, `P9 Aplicações e workloads`, `P10 Experiência e interfaces`)
> - **Fronteira das 5 Variantes Oficiais:** `DESKTOP`, `SERVER`, `WSL`, `EDGE`, `ARKHE-RECOVERY` (**Android permanece como projeto de integração separado**, explicitamente **fora das 5 variantes desta distribuição**)
> - **Referências Normativas (*Read-Only*):**
>   - `docs/contracts/ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1.md` (`ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1`)
>   - `docs/contracts/ARKHE-LINUX-UPDATE-AND-RECOVERY-CONTRACT-v0.1.md` (`ARKHE-LINUX-UPDATE-AND-RECOVERY-CONTRACT-v0.1` — contrato irmão obrigatório de convergência A/B e recuperação)
>   - `docs/contracts/ARKHE-LINUX-PACKAGING-AND-SUPPLY-CHAIN-CONTRACT-v0.1.md` (`ARKHE-LINUX-PACKAGING-AND-SUPPLY-CHAIN-CONTRACT-v0.1`)
>   - `docs/contracts/ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.md` (`ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1`)
>   - `docs/contracts/ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1.md` (`ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1`, loop `NXocXGO8Ww4`, baseline `ARKHE-WIN11-WSL2-E1-001` / `Ubuntu 24.04.5 LTS`)
>   - `docs/contracts/AOS-RECOVERY-001.schema.json` (`AOS-RECOVERY-001`)
> - **Travas Obrigatórias de Status (*Fail-Closed*):**
>   - `CONTRACT=SPECIFIED_DRAFT`
>   - `EDGE_YOCTO_LAYERS=NOT_IMPLEMENTED`
>   - `WSL_VARIANT_IMAGE=NOT_IMPLEMENTED`
>   - `BUILD_PIPELINE=NOT_IMPLEMENTED`
>   - `IMAGE_BUILD=NOT_AUTHORIZED`
>   - `REPRODUCIBLE_BUILD=NOT_VERIFIED`
>   - `SBOM=NOT_GENERATED`
>   - `TESTS=NOT_RUN`
>   - `HOMOLOGATION=NOT_ESTABLISHED`
>   - `SECURITY_HOMOLOGATION=NOT_ESTABLISHED`
>   - `IMPLEMENTATION=NOT_AUTHORIZED`
>   - `FREEZE=NOT_AUTHORIZED`

---

## 1. Propósito, Escopo, Fronteira das 5 Variantes e Convergência com Update/Recovery

Este documento estabelece o contrato normativo dedicado e *fail-closed* **`ARKHE-LINUX-VARIANTS-EDGE-WSL-CONTRACT-v0.1`** para duas variantes de fronteira especializada da distribuição **Arkhe Linux** (`ARKHE-LINUX`), cobrindo integralmente os requisitos de isolamento de variantes dos bloqueios **`AL-B06`**, **`AL-B07`**, **`AL-B08`**, **`AL-B09`** e **`AL-B10`**:

1. **`ARKHE-LINUX EDGE` (`EDGE`):** variante embarcada/borda construída **exclusivamente** via **`Yocto/OpenEmbedded`**, com imagem imutável somente-leitura (`dm-verity`), atualização atômica A/B e detalhamento normativo dos **4 perfis IoT/Edge** (`AL-EDGE-UC01..AL-EDGE-UC04`) sob a regra constitucional **`telemetria ≠ autoridade`**.
2. **`ARKHE-LINUX WSL` (`WSL`):** variante futura sobre `Ubuntu 26.04 LTS` hospedada em **Windows Subsystem for Linux (WSL2)**, estritamente separada da baseline fechada **`Ubuntu 24.04.5 LTS`** (`ARKHE-WIN11-WSL2-E1-001`, loop `NXocXGO8Ww4`) e sujeita à declaração epistêmica obrigatória de que **`WSL2` não é sandbox adversarial**.

Este contrato **não autoriza** criação de camadas `Yocto/OpenEmbedded`, geração de receitas BitBake, construção de imagens `EDGE` ou `WSL`, geração de `.config`, construção de ISO bootável nem congelamento (*freeze*) enquanto vigorarem `EDGE_YOCTO_LAYERS=NOT_IMPLEMENTED`, `WSL_VARIANT_IMAGE=NOT_IMPLEMENTED`, `BUILD_PIPELINE=NOT_IMPLEMENTED`, `IMAGE_BUILD=NOT_AUTHORIZED`, `TESTS=NOT_RUN`, `IMPLEMENTATION=NOT_AUTHORIZED` e `FREEZE=NOT_AUTHORIZED`.

### 1.1 Princípios Constitucionais e Regra de Convergência com `UPDATE-AND-RECOVERY`

1. **`Capacidade ≠ autoridade`**, **`Identidade ≠ privilégio`**, **`Execução ≠ autorização`** e **`telemetria ≠ autoridade`** vigoram integralmente em `EDGE` e `WSL`.
2. Todo efeito colateral atravessa obrigatoriamente o caminho canônico:

```text
Principal → Capability → Policy → ActionGate → Containment → Executor → Effect Receipt
```

3. **Mitigação Estrutural contra Divergência (`EDGE` ↔ `UPDATE-AND-RECOVERY`):** para eliminar o risco de divergência decorrente da separação em dois contratos independentes, os requisitos de imagem imutável `dm-verity`, partições simétricas `SLOT_A`/`SLOT_B`, limite `max_boot_attempts <= 3`, anti-rollback monotônico (`Valid-Until`, `SVN`/TPM NV) e recuperação independente `ARKHE-RECOVERY` sem `AGI.go` (`AOS-RECOVERY-001`) da variante `ARKHE-LINUX EDGE` são **vinculados normativamente e auditados por teste de paridade cruzada** contra `docs/contracts/ARKHE-LINUX-UPDATE-AND-RECOVERY-CONTRACT-v0.1.md`.
4. **Fronteira Android Preservada:** **Android permanece como projeto de integração separado**, explicitamente **fora das 5 variantes desta distribuição** (`DESKTOP`, `SERVER`, `WSL`, `EDGE`, `ARKHE-RECOVERY`).

---

## 2. Critério Global de Conformidade de Variante, Invariantes e Threat Model

### 2.1 Critério Global de Conformidade de Variante (*Fail-Closed*)

Nenhuma definição de imagem, camada `Yocto/OpenEmbedded` ou perfil `WSL` pode ser aceita ou promovida sem satisfação simultânea e verificável da conjunção booleana abaixo:

```text
ACCEPT_VARIANT_PROFILE = VariantBoundaryValid ∧ ImmutableOrHostBoundaryDeclared ∧ UpdateRecoveryAligned ∧ SupplyChainSbomValid ∧ TelemetryNotAuthorityEnforced ∧ NoBaselineContamination
```

- Se **qualquer** predicado for avaliado como `FALSE` ou `INDETERMINATE`, a variante é rejeitada em modo *fail-closed* (`REJECT`), preservando `IMAGE_BUILD=NOT_AUTHORIZED`.

### 2.2 Tabela de Invariantes Normativos

> **Fechamento Taxonômico F0:** o conjunto raiz `AL-I01..AL-I12` é estritamente fechado (vedada qualquer criação de identificadores fora de `AL-I01..AL-I12`). Invariantes locais específicos deste contrato de variantes utilizam exclusivamente o prefixo **`AL-EW-I*`** (`AL-EW-I01..AL-EW-I05`), mapeados aos invariantes canônicos raiz.

<!-- BEGIN: AL-EW-INVARIANTS -->
| ID | Vínculo Canônico F0 | Definição Normativa | Mecanismo de Enforcement | Condição de Falha (*Fail-Closed*) |
| --- | --- | --- | --- | --- |
| `AL-EW-I01` | `AL-I08`, `AL-I09` | **Exclusividade `Yocto/OpenEmbedded` para `EDGE`:** `ARKHE-LINUX EDGE` é construído exclusivamente via camadas `Yocto/OpenEmbedded` fixadas por digest criptográfico, `SOURCE_DATE_EPOCH`, SBOM (`SPDX`/`CycloneDX`) e proveniência assinada; é proibido promover pacotes `.deb` genéricos de `DESKTOP`/`SERVER` como imagem `EDGE`. | Portão de composição de variante e verificação de manifesto de build/SBOM por perfil. | Uso de `.deb` genérico em `EDGE` ou receita sem digest fixado resulta em `REJECT`. |
| `AL-EW-I02` | `AL-I01`, `AL-I07`, `AL-I10`, `AL-I12` | **Imutabilidade e convergência A/B em `EDGE`:** toda imagem `ARKHE-LINUX EDGE` impõe `rootfs` somente-leitura (`dm-verity`), `SELinux enforcing` (sem AppArmor em paralelo), atualização atômica `SLOT_A`/`SLOT_B` com `max_boot_attempts <= 3`, anti-rollback monotônico e `ARKHE-RECOVERY` sem `AGI.go` (`AOS-RECOVERY-001`), em paridade fechada com `ARKHE-LINUX-UPDATE-AND-RECOVERY-CONTRACT-v0.1`. | Verificação cruzada automatizada entre os contratos `EDGE/WSL` e `UPDATE-AND-RECOVERY` + verificação de boot. | Remoção de `dm-verity`, divergência de política A/B ou inclusão de `AGI.go` em `ARKHE-RECOVERY` resulta em `REJECT`. |
| `AL-EW-I03` | `AL-I02`, `AL-I03`, `AL-I04`, `AL-I05` | **Regra constitucional `telemetria ≠ autoridade` nos 4 perfis IoT/Edge:** nos perfis `AL-EDGE-UC01..AL-EDGE-UC04`, leituras de sensores, eventos Wi-Fi, medições meteorológicas, consumo elétrico ou sinais industriais jamais conferem autoridade implícita para atuação física ou reconfiguração sem atravessar `Arkhe ActionGate` e emitir `Effect Receipt`. | Separação de domínios MAC entre coleta de telemetria e executores de atuação + mediação obrigatória no `ActionGate`. | Qualquer atalho direto de telemetria para atuador ou comando privilegiado resulta em `DENY` / `REJECT`. |
| `AL-EW-I04` | `AL-I06`, `AL-I08`, `AL-I11` | **Separação estrita entre `ARKHE-LINUX WSL` (`Ubuntu 26.04 LTS`) e a baseline `Ubuntu 24.04.5 LTS` (`NXocXGO8Ww4`):** a variante futura `WSL` não substitui, não altera e não invalida `ARKHE-WIN11-WSL2-E1-001` (`ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1.md`), e declara explicitamente que `WSL2` não é sandbox adversarial. | Segregação de manifestos, repositórios e suíte consumidora de fronteira WSL. | Acoplamento à baseline `24.04.5 LTS` ou alegação de sandbox adversarial sob `WSL2` resulta em `REJECT`. |
| `AL-EW-I05` | `AL-I01`, `AL-I11`, `AL-I12` | **Honestidade epistêmica de boot e contenção em `WSL`:** sob `WSL2` (onde firmware UEFI e TPM 2.0 bare-metal são delegados ao host Windows), `ARKHE-LINUX WSL` nunca reivindica `BOOT_VERIFIED` bare-metal nem atestação física de TPM, restringindo vereditos a `{BOOT_BLOCKED, BOOT_DEGRADED, RECOVERY_LIMITED}` e impondo `interop.enabled=false` e `automount.enabled=false` em perfis endurecidos. | Checagem de `/etc/wsl.conf`, validação de vereditos `AOS-BOOT-001` e guarda de contrato *fail-closed*. | Alegação de Secure Boot/TPM bare-metal sob `WSL2` ou habilitação silenciosa de interop/automount resulta em `REJECT`. |
<!-- END: AL-EW-INVARIANTS -->

### 2.3 Threat Model STRIDE (Variantes `EDGE` e `WSL`)

<!-- BEGIN: AL-EW-THREATS -->
| ID | Categoria STRIDE | Vetor de Ataque | Superfície / Variante | Mitigação Normativa (*Fail-Closed*) |
| --- | --- | --- | --- | --- |
| `AL-EW-TM-01` | Elevation of Privilege | Spoofing de leitura de sensor ou pico artificial de telemetria tentando acionar atuador residencial, elétrico ou industrial diretamente | `ARKHE-LINUX EDGE` (`AL-EDGE-UC01..04`) | Imposição estrita de `telemetria ≠ autoridade` e mediação obrigatória em `Arkhe ActionGate` com `Effect Receipt` (`AL-EW-I03`). |
| `AL-EW-TM-02` | Tampering | Adulteração física/offline de imagem embarcada ou remoção de verificação de integridade para caber em flash restrita | `ARKHE-LINUX EDGE` (`Yocto/OpenEmbedded`) | `rootfs` somente-leitura `dm-verity`, UEFI Secure Boot `ENFORCING`, TPM 2.0 e proibição de remover verificações para reduzir imagem (`AL-EW-I02`). |
| `AL-EW-TM-03` | Tampering / Integrity | Divergência entre a política A/B de `UPDATE-AND-RECOVERY` e as camadas `Yocto/OpenEmbedded` da variante `EDGE` | `ARKHE-LINUX EDGE` | Vínculo normativo direto e teste automatizado de paridade cruzada com `ARKHE-LINUX-UPDATE-AND-RECOVERY-CONTRACT-v0.1.md` (`AL-EW-I02`). |
| `AL-EW-TM-04` | Elevation of Privilege | Contaminação ou migração silenciosa da baseline fechada `Ubuntu 24.04.5 LTS` (`NXocXGO8Ww4` / `ARKHE-WIN11-WSL2-E1-001`) pela proposta `Ubuntu 26.04 LTS` | `ARKHE-LINUX WSL` | Segregação estrita de ciclo de vida, manifestos e políticas sem acoplamento cruzado (`AL-EW-I04`). |
| `AL-EW-TM-05` | Elevation of Privilege / Spoofing | Tratamento indevido de `WSL2` como sandbox adversarial ou abuso de `interop` (`*.exe`) e `automount` (`/mnt/c`) para escapar para o host Windows | `ARKHE-LINUX WSL` | Declaração explícita de que `WSL2` não é sandbox adversarial, `interop.enabled=false`, `automount.enabled=false` em perfis endurecidos e contenção externa independente (`AL-EW-I04`, `AL-EW-I05`). |
| `AL-EW-TM-06` | Spoofing / Repudiation | Falsa alegação de `BOOT_VERIFIED` bare-metal ou atestação TPM física a partir de uma instância guest `WSL2` | `ARKHE-LINUX WSL` | Vereditos `AOS-BOOT-001` limitados a `{BOOT_BLOCKED, BOOT_DEGRADED, RECOVERY_LIMITED}` e marcação explícita `UNAVAILABLE`/`SKIPPED_BY_POLICY` para TPM bare-metal (`AL-EW-I05`). |
<!-- END: AL-EW-THREATS -->

---

## 3. Contrato Normativo da Variante `ARKHE-LINUX EDGE` (`Yocto/OpenEmbedded` + 4 Perfis IoT/Edge)

### 3.1 Requisitos Normativos da Imagem Imutável `Yocto/OpenEmbedded`

1. **Sistema de Build Exclusivo:** `Yocto/OpenEmbedded` é reservado **exclusivamente** para `ARKHE-LINUX EDGE`, mantendo `.deb` (`APT/DPKG`) para `DESKTOP`, `SERVER` e `WSL`. É proibido promover pacotes `.deb` genéricos de `DESKTOP`/`SERVER` como imagem `EDGE`.
2. **Imutabilidade, MAC e Cadeia de Suprimentos:**
   - Sistema de arquivos raiz (`rootfs`) estritamente somente-leitura com verificação criptográfica por bloco (`dm-verity`) ancorada na cadeia de boot verificada (`UEFI Secure Boot ENFORCING` e `TPM 2.0`).
   - Política MAC única em **`SELinux enforcing`** (sem ativar AppArmor em paralelo), `seccomp`, `Landlock` e contenção de egresso *default-deny*.
   - Receitas e camadas `Yocto/OpenEmbedded` fixadas por digest criptográfico imutável, compilação hermética com `SOURCE_DATE_EPOCH`, geração obrigatória de SBOM (`SPDX` e `CycloneDX`) e proveniência assinada (`AL-I08`, `AL-I09`).
3. **Alinhamento Estrito de Atualização A/B e Recuperação (`AL-EW-I02`):**
   - Toda imagem `ARKHE-LINUX EDGE` adota integralmente a topologia **`SLOT_A` / `SLOT_B`**, a máquina de estados A/B, o limite **`max_boot_attempts <= 3`**, o anti-rollback monotônico (`Valid-Until`, `SVN`/TPM NV) e o modo isolado **`ARKHE-RECOVERY`** sem `AGI.go` (`AOS-RECOVERY-001`) definidos em `docs/contracts/ARKHE-LINUX-UPDATE-AND-RECOVERY-CONTRACT-v0.1.md`.
   - Em operação desconectada (*air-gapped* ou conectividade intermitente), o dispositivo preserva operação *fail-closed*, recusa comandos não autorizados, registra evidências localmente em buffer *append-only* (`Arkhe Evidence`) e bloqueia atualizações sem assinatura ou com `Valid-Until` expirado.
4. **Arquiteturas Alvo:** `x86_64` (`AOS-HW-REF-001`) como alvo inicial v0.1; `ARM64` (`aarch64`, `EXTENSION_PENDING_SCHEMA_V0_2`) como alvo futuro após extensão formal de `AOS-HW-001`; `RISC-V` estritamente em pesquisa (`HARDWARE_TARGET=NOT_SELECTED`).

### 3.2 Especificação Normativa dos 4 Perfis IoT/Edge (`AL-EDGE-UC01..AL-EDGE-UC04`)

Os quatro casos de uso IoT/Edge referenciados em `ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1.md` passam a obedecer integralmente aos requisitos normativos abaixo, sob a regra inviolável **`telemetria ≠ autoridade`**:

<!-- BEGIN: AL-EW-EDGE-PROFILES -->
| ID | Perfil IoT/Edge | Superfície e Isolamento de Rede/MAC | Regra `telemetria ≠ autoridade` e Mediação de Atuação | Política de Operação Desconectada e A/B | Status |
| --- | --- | --- | --- | --- | --- |
| `AL-EDGE-UC01` | *Wi-Fi home automation* | Gateway residencial com segmentação de rede local Wi-Fi, egresso *default-deny* e domínios `SELinux enforcing` separados entre ingestão Wi-Fi e atuadores | `telemetria ≠ autoridade`: eventos de sensores ou dispositivos Wi-Fi são observações não privilegiadas; qualquer acionamento exige `Principal → Capability → Policy → ActionGate → Containment → Executor → Effect Receipt`. | Continua impondo políticas locais em modo *fail-closed* sem nuvem; atualizações apenas via `SLOT_A`/`SLOT_B` assinadas (`max_boot_attempts <= 3`). | `IMAGE_BUILD=NOT_AUTHORIZED` |
| `AL-EDGE-UC02` | *IoT weather station* | Estação meteorológica de borda com conectividade intermitente, coleta somente-leitura de sensores ambientais e janela controlada de sincronização de egresso | `telemetria ≠ autoridade`: leituras meteorológicas assinadas em `Arkhe Evidence` nunca conferem autoridade para alterar políticas de rede, firmware ou parâmetros operacionais fora de `Arkhe ActionGate`. | Armazenamento local *append-only* de séries ambientais durante desconexão; rollback automático A/B e `ARKHE-RECOVERY` sem `AGI.go` em falha de atualização. | `IMAGE_BUILD=NOT_AUTHORIZED` |
| `AL-EDGE-UC03` | *Smart energy monitoring* | Monitoramento inteligente de energia com isolamento estrito entre barramento de medição elétrica e qualquer relé/comutador de carga | `telemetria ≠ autoridade`: medições de consumo, tensão ou pico elétrico apenas alimentam auditoria e avaliação; qualquer corte, religamento ou comutação exige capability explícita, aprovação/política em `Arkhe ActionGate` e `Effect Receipt`. | Preserva integridade de medições e estado seguro de relés (*fail-safe*/*fail-closed*) sem dependência de rede externa ou `P8 AGI.go`. | `IMAGE_BUILD=NOT_AUTHORIZED` |
| `AL-EDGE-UC04` | *Real-time industrial monitoring* | Monitoramento industrial em tempo real com barramento de sensores isolado (`read-only` para observação), contenção rígida de egresso e `cgroups v2` determinístico | `telemetria ≠ autoridade`: sinais industriais em tempo real jamais disparam atuação direta em CLP/planta sem atravessar integralmente `Arkhe ActionGate`, `Arkhe Containment` e registro em `Arkhe Evidence`. | Opera 100% *fail-closed* em ambiente desconectado/*air-gapped*; atualização A/B somente em janela de manutenção autenticada com `dm-verity` e `ARKHE-RECOVERY` offline. | `IMAGE_BUILD=NOT_AUTHORIZED` |
<!-- END: AL-EW-EDGE-PROFILES -->

---

## 4. Contrato Normativo da Variante `ARKHE-LINUX WSL` e Separação de `NXocXGO8Ww4`

### 4.1 Independência Estrita frente à Baseline `Ubuntu 24.04.5 LTS` (`ARKHE-WIN11-WSL2-E1-001`)

Para preservar a disciplina de Fonte Única da Verdade (SSOT) entre trilhas paralelas em `rafael-arkhe/arkhe-os`:

1. A baseline operacional fechada do loop **`NXocXGO8Ww4`** (`docs/contracts/ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1.md`, ambiente alvo **`ARKHE-WIN11-WSL2-E1-001`**) utiliza a imagem guest **`Ubuntu 24.04.5 LTS`** (Noble Numbat) com catálogo próprio `E1-G`/`E1-H`/`E1-X`.
2. A variante futura **`ARKHE-LINUX WSL`** proposta sobre **`Ubuntu 26.04 LTS`** (`.deb` / `APT/DPKG` via `packages.arkhe.computer`) **não substitui, não altera e não invalida** a baseline `Ubuntu 24.04.5 LTS` de `NXocXGO8Ww4`.
3. É estritamente proibido acoplar pacotes, manifestos de binários (`E1-G` / `HASH_PENDING`), scripts de provisionamento ou repositórios entre `ARKHE-LINUX WSL` (`Ubuntu 26.04 LTS`) e `ARKHE-WIN11-WSL2-E1-001` (`Ubuntu 24.04.5 LTS`).

### 4.2 Limites Epistêmicos e Fronteiras de Isolamento de `ARKHE-LINUX WSL`

<!-- BEGIN: AL-EW-WSL-BOUNDARIES -->
| Dimensão | Fronteira Normativa em `ARKHE-LINUX WSL` | Regra *Fail-Closed* |
| --- | --- | --- |
| **Isolamento de Sandbox** | **`WSL2` não é sandbox adversarial** contra workloads maliciosos, código hostil ou agentes não confiáveis (`AL-I06`, `AL-I11`, `CAT-I03`). | Proibido aprovar contenção adversarial baseada apenas em `WSL2`; exigir fronteira externa independente. |
| **Segregação `NXocXGO8Ww4`** | `ARKHE-LINUX WSL` (`Ubuntu 26.04 LTS`) permanece totalmente desacoplado de `ARKHE-WIN11-WSL2-E1-001` (`Ubuntu 24.04.5 LTS`). | Qualquer acoplamento cruzado de imagem, repositório ou manifesto bloqueia promoção (`REJECT`). |
| **Boot e Hardware (`AOS-BOOT-001`)** | Firmware UEFI, kernel WSL2 e TPM 2.0 bare-metal são delegados ao host Windows (`UNAVAILABLE` ou `SKIPPED_BY_POLICY`). | Nunca reivindica `BOOT_VERIFIED` bare-metal; vereditos restritos a `{BOOT_BLOCKED, BOOT_DEGRADED, RECOVERY_LIMITED}`. |
| **Fronteira Host ↔ Guest (`/etc/wsl.conf`)** | Perfis endurecidos impõem `interop.enabled=false` (sem invocação de `*.exe` do host) e `automount.enabled=false` (sem montagem automática de drives Windows). | Habilitação silenciosa de interop ou automount invalida `ContainmentReady` e impõe `DENY`. |
| **Empacotamento e Atualização** | Pacotes `.deb` (`APT/DPKG`) assinados de `packages.arkhe.computer` (`Signed-By`, `Valid-Until`, anti-downgrade `AL-I12`), sem reivindicar partição A/B bare-metal inexistente sob WSL2. | Índice sem assinatura, expirado ou downgrade vulnerável resulta em `REJECT`. |
| **Recuperação (`AOS-RECOVERY-001`)** | Reconciliação de estado de userspace e ledger *append-only* sob `AOS-RECOVERY-001` (`R0–R8`, `blind_retry_attempted = false`, `PARTIAL != FAILED`) sem dependência de `P8 AGI.go`. | Falha de integridade do guest exige recriação verificada da imagem guest e preserva trilha de evidências sem retry cego. |
<!-- END: AL-EW-WSL-BOUNDARIES -->

---

## 5. Critérios de Verificação (`AL-EW-T001..AL-EW-T012`), Bloqueios e Referências *Read-Only*

### 5.1 Matriz de Critérios de Verificação (Todos Obrigatoriamente `NOT_RUN`)

Todos os critérios abaixo permanecem obrigatoriamente em **`NOT_RUN`** enquanto `TESTS=NOT_RUN` e `IMPLEMENTATION=NOT_AUTHORIZED` vigorarem:

<!-- BEGIN: AL-EW-VERIFICATION-CRITERIA -->
| ID | Variante / Categoria | Critério Normativo de Verificação (*Fail-Closed*) | Evidência Exigida | Status |
| --- | --- | --- | --- | --- |
| `AL-EW-T001` | `EDGE` (`AL-EW-I01`) | Bloquear tentativa de promover pacote `.deb` genérico de `DESKTOP`/`SERVER` como imagem `ARKHE-LINUX EDGE` | Log de rejeição *fail-closed* exigindo camada `Yocto/OpenEmbedded` | `NOT_RUN` |
| `AL-EW-T002` | `EDGE` (`AL-EW-I01`) | Validar SBOM (`SPDX`/`CycloneDX`), proveniência assinada e `SOURCE_DATE_EPOCH` em build reproduzível `Yocto/OpenEmbedded` | Relatório de validador SBOM + igualdade bit-a-bit de dois builds independentes | `NOT_RUN` |
| `AL-EW-T003` | `EDGE` (`AL-EW-I02`) | Verificar `rootfs` somente-leitura (`dm-verity`) e `SELinux enforcing` (sem AppArmor) na imagem `EDGE` | Saída de verificação de montagem/MAC e falha forçada sob corrupção de 1 bit | `NOT_RUN` |
| `AL-EW-T004` | `EDGE` (`AL-EW-I02`) | Executar atualização A/B (`SLOT_A`/`SLOT_B`) e rollback automático após `max_boot_attempts <= 3` em alvo `EDGE` conforme `ARKHE-LINUX-UPDATE-AND-RECOVERY-CONTRACT-v0.1` | Trilha de estados A/B e `Effect Receipt` de rollback sem dependência de `P8 AGI.go` | `NOT_RUN` |
| `AL-EW-T005` | `EDGE` (`AL-EDGE-UC01`) | Injetar evento forjado de sensor Wi-Fi em *Wi-Fi home automation* e confirmar que não há atuação sem `Arkhe ActionGate` (`telemetria ≠ autoridade`) | Log de recusa `DENY` em `Arkhe Evidence` sem efeito no atuador | `NOT_RUN` |
| `AL-EW-T006` | `EDGE` (`AL-EDGE-UC02`) | Simular desconexão prolongada em *IoT weather station* e validar coleta assinada *append-only* sem reconfiguração não autorizada | Auditoria de ledger local e ausência de mutação de política | `NOT_RUN` |
| `AL-EW-T007` | `EDGE` (`AL-EDGE-UC03`) | Simular pico sintético em *Smart energy monitoring* e confirmar bloqueio de comutação/corte sem capability explícita em `Arkhe ActionGate` | Registro `DENY` / `REQUIRES_HUMAN_APPROVAL` em `Arkhe Evidence` | `NOT_RUN` |
| `AL-EW-T008` | `EDGE` (`AL-EDGE-UC04`) | Simular operação *air-gapped* em *Real-time industrial monitoring* com `P8 AGI.go` ausente e validar `telemetria ≠ autoridade` + `ARKHE-RECOVERY` offline | Evidência de operação *fail-closed* e recuperação offline sem `AGI.go` | `NOT_RUN` |
| `AL-EW-T009` | `WSL` (`AL-EW-I04`) | Auditar manifestos de `ARKHE-LINUX WSL` (`Ubuntu 26.04 LTS`) confirmando zero acoplamento com a baseline `Ubuntu 24.04.5 LTS` (`ARKHE-WIN11-WSL2-E1-001` / `NXocXGO8Ww4`) | Relatório de auditoria de dependências e manifestos sem sobreposição | `NOT_RUN` |
| `AL-EW-T010` | `WSL` (`AL-EW-I04`) | Confirmar recusa *fail-closed* de qualquer política ou manifesto que declare `WSL2` como sandbox adversarial | Saída negativa do validador de conformidade de variante | `NOT_RUN` |
| `AL-EW-T011` | `WSL` (`AL-EW-I05`) | Confirmar `interop.enabled=false`, `automount.enabled=false` em perfil endurecido e bloqueio de alegação `BOOT_VERIFIED` bare-metal sob `WSL2` | Inspeção de `/etc/wsl.conf` e veredito `AOS-BOOT-001` em `{BOOT_BLOCKED, BOOT_DEGRADED, RECOVERY_LIMITED}` | `NOT_RUN` |
| `AL-EW-T012` | Fronteira (`AL-I08`) | Confirmar que `Android` permanece excluído das 5 variantes oficiais e que `ARKHE-RECOVERY` permanece livre de pacotes `AGI.go` | Auditoria fechada da matriz das 5 variantes | `NOT_RUN` |
<!-- END: AL-EW-VERIFICATION-CRITERIA -->

### 5.2 Bloqueios Vinculados (Todos Obrigatoriamente `BLOCKED`)

<!-- BEGIN: AL-EW-BLOCKERS -->
| ID Bloqueio | Escopo Normativo | Travas Vinculadas | Critério Objetivo de Fechamento | Status |
| --- | --- | --- | --- | --- |
| `AL-B06` | Trilha `Yocto/OpenEmbedded` exclusiva para `ARKHE-LINUX EDGE` e infraestrutura de assinatura | `EDGE_YOCTO_LAYERS=NOT_IMPLEMENTED`, `BUILD_PIPELINE=NOT_IMPLEMENTED` | Implementar camadas `Yocto/OpenEmbedded` assinadas e aprovar `AL-EW-T001..AL-EW-T004`. | `BLOCKED` |
| `AL-B07` | SBOM (`SPDX`/`CycloneDX`), proveniência assinada e paridade das 5 variantes | `SBOM=NOT_GENERATED`, `REPRODUCIBLE_BUILD=NOT_VERIFIED`, `IMAGE_BUILD=NOT_AUTHORIZED` | Verificar SBOM, reprodutibilidade e matriz fechada das 5 variantes (`AL-EW-T002`, `AL-EW-T012`). | `BLOCKED` |
| `AL-B08` | Fronteira da variante `WSL` (`NXocXGO8Ww4`) e convergência com atualização/recovery | `WSL_VARIANT_IMAGE=NOT_IMPLEMENTED`, `TESTS=NOT_RUN`, `IMPLEMENTATION=NOT_AUTHORIZED` | Validar `AL-EW-T009..AL-EW-T011` e paridade cruzada com `ARKHE-LINUX-UPDATE-AND-RECOVERY-CONTRACT-v0.1`. | `BLOCKED` |
| `AL-B09` | Isolamento de `AGI.go Runtime` e validação empírica da máquina A/B em `EDGE` | `TESTS=NOT_RUN`, `IMPLEMENTATION=NOT_AUTHORIZED` | Comprovar `AL-EW-T004..AL-EW-T008` com `P8 AGI.go` ausente ou em quarentena. | `BLOCKED` |
| `AL-B10` | Homologação independente de segurança e reprodução (`G11–G12`) | `SECURITY_HOMOLOGATION=NOT_ESTABLISHED`, `HOMOLOGATION=NOT_ESTABLISHED`, `FREEZE=NOT_AUTHORIZED` | Obter relatório independente offline conforme `AOS-HOMOLOGATION-PACKAGE-v0.1` (`AL-B10`). | `BLOCKED` |
<!-- END: AL-EW-BLOCKERS -->

### 5.3 Referências Normativas *Read-Only*

| Identificador | Caminho Canônico (*Read-Only*) | Papel Normativo neste Contrato | Trava Preservada |
| --- | --- | --- | --- |
| `ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1` | `docs/contracts/ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1.md` | Arquitetura raiz, 5 variantes oficiais, fronteira Android, `AL-EDGE-UC01..04` e `AL-I01..AL-I12`. | `IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED` |
| `ARKHE-LINUX-UPDATE-AND-RECOVERY-CONTRACT-v0.1` | `docs/contracts/ARKHE-LINUX-UPDATE-AND-RECOVERY-CONTRACT-v0.1.md` | Contrato irmão canônico de máquina A/B (`SLOT_A`/`SLOT_B`, `max_boot_attempts <= 3`, `dm-verity`, anti-rollback) e `ARKHE-RECOVERY` (`AOS-RECOVERY-001`). | `UPDATE_PIPELINE=NOT_IMPLEMENTED`, `RECOVERY=NOT_IMPLEMENTED` |
| `ARKHE-LINUX-PACKAGING-AND-SUPPLY-CHAIN-CONTRACT-v0.1` | `docs/contracts/ARKHE-LINUX-PACKAGING-AND-SUPPLY-CHAIN-CONTRACT-v0.1.md` | Reserva de `Yocto/OpenEmbedded` para `EDGE`, `.deb` via `packages.arkhe.computer`, SBOM (`SPDX`/`CycloneDX`) e build reproduzível. | `BUILD_PIPELINE=NOT_IMPLEMENTED`, `SBOM=NOT_GENERATED` |
| `ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1` | `docs/contracts/ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.md` | Matriz de boot por variante (`EDGE` com Secure Boot/TPM 2.0 e `WSL` restrito a `{BOOT_BLOCKED, BOOT_DEGRADED, RECOVERY_LIMITED}`). | `BOOT_CHAIN=NOT_IMPLEMENTED`, `HOMOLOGATION=NOT_ESTABLISHED` |
| `ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1` | `docs/contracts/ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1.md` | Baseline operacional fechada `ARKHE-WIN11-WSL2-E1-001` (`Ubuntu 24.04.5 LTS`, loop `NXocXGO8Ww4`) preservada intacta e separada. | `IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED` |
| `AOS-RECOVERY-001` | `docs/contracts/AOS-RECOVERY-001.schema.json` | Schema fechado Draft 2020-12 de recuperação (`R0–R8`, `blind_retry_attempted = false`, `PARTIAL != FAILED`). | `READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS` |
