# Contrato Normativo de Atualização A/B, Recuperação e Variantes Linux — `ARKHE-LINUX-UPDATE-RECOVERY-AND-VARIANTS-CONTRACT-v0.1`

> **AVISO EPISTÊMICO E TRAVAS NORMATIVAS ESTRITAS (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-LINUX-UPDATE-RECOVERY-AND-VARIANTS-CONTRACT-v0.1`
> - **Versão:** `v0.1.0 · Normative Draft`
> - **Estado Normativo Obrigatório:** `SPECIFIED_DRAFT`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Bloqueios Cobertos (permanecem `BLOCKED`):** `AL-B08`, `AL-B09`
> - **Subsistemas Vinculados:** `AL-SUB-08` (`Arkhe Update` · `P5`, `P6`), `AL-SUB-09` (`Arkhe Recovery` · `P2`, `P5`, `P7`) e fronteiras das variantes `ARKHE-LINUX EDGE` (`Yocto/OpenEmbedded`), `ARKHE-LINUX WSL` e `ARKHE-RECOVERY`
> - **Referências Normativas (*Read-Only*):**
>   - `docs/contracts/AOS-RECOVERY-001.schema.json` (`AOS-RECOVERY-001`, consumo estritamente *read-only*)
>   - `docs/contracts/ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1.md` (`ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1`)
>   - `docs/contracts/ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.md` (`ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1`)
>   - `docs/contracts/ARKHE-LINUX-PACKAGING-AND-SUPPLY-CHAIN-CONTRACT-v0.1.md` (`ARKHE-LINUX-PACKAGING-AND-SUPPLY-CHAIN-CONTRACT-v0.1`)
>   - `docs/contracts/ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1.md` (`NXocXGO8Ww4` / `ARKHE-WIN11-WSL2-E1-001`)
> - **Travas Obrigatórias de Não-Autorização (`FAIL-CLOSED`):**
>   - `CONTRACT=SPECIFIED_DRAFT`
>   - `UPDATE_ENGINE=NOT_IMPLEMENTED`
>   - `RECOVERY=NOT_IMPLEMENTED`
>   - `IMAGE_BUILD=NOT_AUTHORIZED`
>   - `AGI_RUNTIME=NOT_INTEGRATED`
>   - `TESTS=NOT_RUN`
>   - `IMPLEMENTATION=NOT_AUTHORIZED`
>   - `FREEZE=NOT_AUTHORIZED`

---

## 1. Propósito, Escopo (`AL-B08`, `AL-B09`) e Princípios *Fail-Closed*

Este documento estabelece o contrato normativo consolidado pré-implementação **`ARKHE-LINUX-UPDATE-RECOVERY-AND-VARIANTS-CONTRACT-v0.1`** em estado **`SPECIFIED_DRAFT`** para a distribuição **Arkhe Linux** (`ARKHE-LINUX`) em `rafael-arkhe/arkhe-os`. Ele fecha a lacuna documental identificada nos bloqueios **`AL-B08`** e **`AL-B09`** ao formalizar, em um único Artefato Canônico (SSOT):

1. A máquina de estados atômica A/B de **`Arkhe Update`** (`AL-SUB-08`, `AL-I08`, `AL-I12`), com verificação criptográfica de assinatura e proveniência **antes** de qualquer comutação de partição, política anti-downgrade monotônica (`SVN`) e *fallback* automático para o slot íntegro em falha de inicialização;
2. O ambiente e protocolo de recuperação **`ARKHE-RECOVERY`** (`AL-SUB-09`, `AL-I10`, `AL-I11`), estritamente **independente de `P8 AGI.go` (`AGI.go Runtime`) e de rede**, consumidor *read-only* de `docs/contracts/AOS-RECOVERY-001.schema.json` (estágios `R0–R8`, `blind_retry_attempted = false`, `PARTIAL != FAILED`) e assinado exclusivamente por **`ARKHE-RECOVERY-SIGNING-KEY`**;
3. A modelagem normativa da variante **`ARKHE-LINUX EDGE`** (exclusiva sobre **`Yocto/OpenEmbedded`**), explicitando os **4 perfis IoT/Edge** (*Wi-Fi home automation system*, *IoT weather station*, *Smart energy monitoring system*, *Real-time industrial monitoring system*) sob a regra constitucional **`telemetria ≠ autoridade`** e atuação física exclusivamente via **`ActionGate`** (`Arkhe ActionGate`);
4. A formalização da variante **`ARKHE-LINUX WSL`** e sua independência estrita frente à baseline fechada **`Ubuntu 24.04.5 LTS`** (`NXocXGO8Ww4` / `ARKHE-WIN11-WSL2-E1-001`), proibindo acoplamento de pacotes ou migração silenciosa.

Este contrato **não autoriza** implementação de motor de atualização, geração de imagens, provisionamento de repositório, alteração da baseline WSL `24.04.5 LTS` nem congelamento de especificação enquanto permanecerem ativas `RECOVERY=NOT_IMPLEMENTED`, `IMPLEMENTATION=NOT_AUTHORIZED` e `FREEZE=NOT_AUTHORIZED`.

---

## 2. `Arkhe Update` & Máquina de Estados A/B (`AL-I08`, `AL-I12`, `AL-SUB-08`)

> **Travas Vigentes:** `UPDATE_ENGINE=NOT_IMPLEMENTED` · `RECOVERY=NOT_IMPLEMENTED` · `IMPLEMENTATION=NOT_AUTHORIZED` · `FREEZE=NOT_AUTHORIZED`.

### 2.1 Critério Global de Comutação de Slot A/B (*Fail-Closed*)

Nenhuma atualização de sistema ou imagem de partição A/B pode promover o slot inativo (`SLOT_INACTIVE`) para próximo alvo de inicialização sem satisfazer simultaneamente todos os predicados abaixo:

```text
ALLOW_AB_SWITCH = SignatureValid ∧ ProvenanceVerified ∧ SbomValid ∧ DigestMatchesManifest ∧ FreshnessValid ∧ MonotonicSvnValid ∧ InactiveSlotWrittenAndVerified
```

- Se qualquer predicado for `FALSE` ou `INDETERMINATE`, a atualização é abortada imediatamente em modo *fail-closed* (`REJECTED_ABORTED`), o slot ativo corrente (`SLOT_ACTIVE`) permanece intacto e a recusa é registrada em `Arkhe Evidence` (`P6`).
- A verificação criptográfica de assinatura e proveniência ocorre **obrigatoriamente antes** da gravação definitiva e **antes** de qualquer comutação de ponteiro de boot entre `SLOT_A` e `SLOT_B`.

### 2.2 Máquina de Estados Atômica A/B (`AL-AB-S0..AL-AB-S8`)

O subsistema `Arkhe Update` (`AL-SUB-08`) opera com duas partições de sistema imutáveis somente-leitura (`SLOT_A` e `SLOT_B`, verificadas via `dm-verity`) e metadados de controle atômicos persistidos em armazenamento protegido. A tabela abaixo define a máquina de estados fechada:

<!-- BEGIN: AL-AB-STATE-MACHINE -->
| Estado | Nome Normativo | Pré-condições Obrigatórias (*Fail-Closed*) | Transições Permitidas | Garantia de Integridade / Fallback |
| --- | --- | --- | --- | --- |
| `AL-AB-S0` | `IDLE` | Slot ativo (`SLOT_A` ou `SLOT_B`) em estado `COMMITTED` e `OPERATIONAL`. | `STAGING` | Sistema estável com último slot íntegro conhecido (`LAST_KNOWN_GOOD`). |
| `AL-AB-S1` | `STAGING` | Artefato de atualização baixado para área isolada fora do slot ativo; `SLOT_ACTIVE` nunca é modificado in-place. | `VERIFYING_SIGNATURE_AND_PROVENANCE`, `REJECTED_ABORTED` | Falha de I/O, truncamento ou falta de espaço descarta staging e retorna a `IDLE`. |
| `AL-AB-S2` | `VERIFYING_SIGNATURE_AND_PROVENANCE` | Verificação offline de assinatura (`InRelease`/`Release.gpg` ou manifesto UKI/EDGE), chave dedicada (`Signed-By` / `ARKHE-REPOSITORY-KEY` / `ARKHE-BOOT-SIGNING-KEY`), proveniência assinada, SBOM (`SPDX`/`CycloneDX`) e digest `SHA-256`/`SHA-512` **antes** da comutação. | `ANTI_DOWNGRADE_CHECK`, `REJECTED_ABORTED` | Assinatura inválida, chave revogada ou proveniência/SBOM ausente impõe `REJECTED_ABORTED` sem tocar na partição inativa. |
| `AL-AB-S3` | `ANTI_DOWNGRADE_CHECK` | Verificação de janela temporal (`Valid-Until` não expirado) e monotonicidade estrita do `security_version_number` (`SVN_candidato >= SVN_piso_atual`, `SVN >= 1`, versão monotônica sem regressão). | `APPLYING_INACTIVE_SLOT`, `REJECTED_ABORTED` | Qualquer tentativa de downgrade (`SVN_candidato < SVN_piso_atual`), replay ou índice expirado impõe `REJECTED_ABORTED` (`AL-I12`). |
| `AL-AB-S4` | `APPLYING_INACTIVE_SLOT` | Gravação atômica exclusiva no slot inativo (`SLOT_INACTIVE`), seguida de verificação completa bit-a-bit da imagem e da árvore `dm-verity` gravada. | `PENDING_REBOOT`, `REJECTED_ABORTED` | Divergência pós-escrita invalida `SLOT_INACTIVE` e preserva `SLOT_ACTIVE` inalterado. |
| `AL-AB-S5` | `PENDING_REBOOT` | Atualização atômica do metadado de boot marcando `SLOT_INACTIVE` como candidato de teste (`TRIAL_PENDING`) com contador limitado de tentativas (`max_boot_attempts <= 3`), preservando `LAST_KNOWN_GOOD`. | `TRIAL_BOOT`, `REJECTED_ABORTED` | `SVN` em hardware/TPM **não** é avançado nesta etapa (`LBI-TM-07`). |
| `AL-AB-S6` | `TRIAL_BOOT` | Inicialização do novo slot sob cadeia de boot verificada (`AOS-BOOT-001`), montagem `dm-verity` íntegra, `SELinux enforcing` e sondas determinísticas de saúde do núcleo (`Arkhe Evidence`, `Arkhe ActionGate` quando aplicável). | `COMMITTED`, `ROLLBACK_FALLBACK` | Falha de boot, kernel panic, corrupção `dm-verity`, timeout de watchdog ou esgotamento de `max_boot_attempts` dispara `ROLLBACK_FALLBACK` automático. |
| `AL-AB-S7` | `COMMITTED` | Novo slot promovido atomicamente a `LAST_KNOWN_GOOD`; somente após atingir `OPERATIONAL` verificado o piso monotônico de `SVN` é avançado. | `IDLE` | Avanço de `SVN` pós-confirmação impede bricking por atualização defeituosa e bloqueia downgrade futuro (`AL-I12`). |
| `AL-AB-S8` | `ROLLBACK_FALLBACK` | Comutação automática e determinística de volta para o slot íntegro anterior (`LAST_KNOWN_GOOD`) sem perda do estado persistente válido; se ambos os slots falharem, escala obrigatoriamente para `ARKHE-RECOVERY` (`RECOVERY_REQUIRED`). | `IDLE`, `RECOVERY` | Registra evento auditável de rollback em `Arkhe Evidence` e preserva o sistema operacional recuperável sem depender de `P8 AGI.go`. |
<!-- END: AL-AB-STATE-MACHINE -->

### 2.3 Política Anti-Downgrade Monotônica (`SVN`) e Fallback Automático (`AL-I08`, `AL-I12`)

1. **Monotonicidade Estrita de `SVN`:** toda atualização autenticada carrega `security_version_number` (`SVN >= 1`) coberto pela assinatura do manifesto e da UKI (`ARKHE-LINUX-KEY-CEREMONY-AND-UKI-PROFILE-v0.1`). É estritamente proibido aceitar `SVN_candidato < SVN_piso_atual` no fluxo automático de atualização (`AL-I12`).
2. **Promoção Tardia do Piso `SVN` (Anti-Bricking):** em alinhamento estrito com `LBI-TM-07` (`ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1`), o piso monotônico de `SVN` (contador TPM NV / eFuse quando disponível na matriz de hardware) **somente** pode ser avançado após o slot candidato concluir `TRIAL_BOOT` com sucesso e alcançar `OPERATIONAL` (`AL-AB-S7`). Na ausência de contador monotônico de hardware validado, o estado permanece honestamente `NOT_ENFORCED` (`AL-BOOT-I10`).
3. **Fallback Automático em Falha de Boot:** se o slot candidato falhar na inicialização (falha de assinatura UKI, `dm-verity`, kernel panic, watchdog ou falha nas sondas obrigatórias antes do commit), o bootloader/gerenciador A/B decrementa o contador de tentativas e executa **fallback automático** para o slot íntegro anterior (`LAST_KNOWN_GOOD`), registrando a falha sem avançar o `SVN`.
4. **Proibição de Mutações In-Place e Fontes Não Autenticadas:** em `DESKTOP` e `SERVER`, pacotes `.deb` (`APT/DPKG`) permanecem restritos ao repositório autenticado `packages.arkhe.computer` (`AL-I08`); em `EDGE`, atualizações aplicam imagens atômicas A/B assinadas construídas via `Yocto/OpenEmbedded`.

---

## 3. `ARKHE-RECOVERY` Independente da AGI (`AL-I10`, `AL-I11`, `AL-SUB-09`)

> **Trava Vigente:** `RECOVERY=NOT_IMPLEMENTED` · `AGI_RUNTIME=NOT_INTEGRATED` · `IMPLEMENTATION=NOT_AUTHORIZED` · `FREEZE=NOT_AUTHORIZED`.

### 3.1 Independência Absoluta de `P8 AGI.go` e de Rede (`AL-I10`)

O ambiente mínimo de recuperação **`ARKHE-RECOVERY`** e o subsistema **`Arkhe Recovery`** (`AL-SUB-09`) obedecem às seguintes fronteiras absolutas *fail-closed*:

1. **Zero Dependência de `P8 AGI.go` (`AGI.go Runtime`):** `ARKHE-RECOVERY` não contém, não carrega, não invoca e não depende de nenhum binário, biblioteca, modelo, socket ou serviço de `P8 AGI.go` (`AGI.go Runtime`). Mesmo que `P8 AGI.go` esteja ausente, desabilitado, corrompido ou em `QUARANTINED`, a inicialização e a execução completa da recuperação operam sem degradação (`AL-I10`).
2. **Zero Dependência de Rede e de `Arkhe Governance Runtime`:** o diagnóstico de integridade, a validação do WAL/ledger, a reconciliação offline e o rollback de slot A/B em `ARKHE-RECOVERY` funcionam 100% offline (sem interfaces de rede ativas por padrão) e sem depender da disponibilidade do `Arkhe Governance Runtime` principal.
3. **Assinatura Exclusiva por `ARKHE-RECOVERY-SIGNING-KEY`:** toda imagem e mídia inicializável de `ARKHE-RECOVERY` é assinada **exclusivamente** pela chave isolada **`ARKHE-RECOVERY-SIGNING-KEY`** (HSM/custódia segregada de `ARKHE-BOOT-SIGNING-KEY`, `ARKHE-REPOSITORY-KEY`, `ARKHE-ATTESTATION-AK` e `ARKHE-ROOT-RELEASE-KEY`).
4. **Regra de Não-Promoção (`RECOVERY_BOOTED != VERIFIED_WITHIN_SCOPE`):** uma inicialização autenticada por `ARKHE-RECOVERY-SIGNING-KEY` produz obrigatoriamente o estado **`RECOVERY_BOOTED`** e **nunca** pode promover o sistema operacional para `VERIFIED_WITHIN_SCOPE` (em paridade estrita com `ARKHE-LINUX-BOOT-REFERENCE-INTEGRITY-MANIFEST-v0.1` e `verify_arkhe_linux_contracts.py`).

### 3.2 Paridade Estritamente *Read-Only* com `docs/contracts/AOS-RECOVERY-001.schema.json`

`ARKHE-RECOVERY` consome de forma estritamente ***read-only*** (sem alterar nem bifurcar o schema canônico) o contrato **`docs/contracts/AOS-RECOVERY-001.schema.json`** (`contract_id = "AOS-RECOVERY-001"`, `schema_version = "1.0.0"`), preservando integralmente:

1. **Payloads Canônicos Fechados (`additionalProperties: false`):** `RecoveryRequest`, `ReconciliationEntry`, `RecoveryReport` e `SystemTransitionReceipt`, além de `RecoveryExitChecklist` e `RecoveryAuditEvent`.
2. **Ciclo Determinístico de 9 Estágios (`R0–R8`):** toda execução de recuperação percorre em ordem estrita todos os 9 estágios definidos em `$defs.RecoveryStage` de `AOS-RECOVERY-001.schema.json`:

<!-- BEGIN: AL-RECOVERY-STAGES -->
| Estágio | Identificador Canônico (`AOS-RECOVERY-001.schema.json`) | Semântica Normativa em `ARKHE-RECOVERY` (*Offline / Sem `P8 AGI.go`*) |
| --- | --- | --- |
| `R0` | `R0_FREEZE_DISPATCH` | Congela imediatamente qualquer novo despacho de efeitos (`dispatch_freeze_confirmed = true`) antes de inspecionar o estado. |
| `R1` | `R1_VALIDATE_LEDGER_CHECKPOINT` | Valida cadeia de hashes do ledger/WAL e âncora monotônica/checkpoint offline; truncamento de cauda emite `WalTailTruncated` (sem degradação silenciosa). |
| `R2` | `R2_REBUILD_PROJECTION` | Reconstrói projeção determinística local a partir do ledger validado sem depender de memória volátil nem de `P8 AGI.go`. |
| `R3` | `R3_ENUMERATE_PENDING` | Enumera todos os efeitos não terminais (`INTENT_DURABLE`, `DISPATCHED`, `ACKNOWLEDGED`, `OUTCOME_PENDING`, `UNCONFIRMED`, `PARTIAL`). |
| `R4` | `R4_QUERY_RECEIVER` | Quando aplicável fora do modo air-gapped, consulta destinatário com `recovery_nonce` anti-replay; em modo offline estrito preserva estado incerto sem inventar conclusão. |
| `R5` | `R5_EVALUATE_PROFILE` | Avalia `IdempotencyMode` (`IDEMPOTENT_NATIVE`, `IDEMPOTENT_KEYED`, `NON_IDEMPOTENT`, `UNKNOWN_FAIL_CLOSED`) proibindo qualquer retry cego. |
| `R6` | `R6_DECIDE_RECONCILIATION` | Aplica critérios `C1–C11` para `COMPLETED` (`receiver_ack_only = false`) e `F1–F7` para `FAILED`, preservando estritamente `PARTIAL != FAILED`. |
| `R7` | `R7_RECORD_EVENTS` | Persiste `ReconciliationEntry` e `RecoveryReport` encadeados com `blind_retry_attempted = false` e digests verificáveis. |
| `R8` | `R8_RELEASE_OR_HALT` | Avalia `RecoveryExitChecklist` (`ledger_integrity_verified`, `unclassified_critical_effects == 0`, `monotonic_anchor_valid`, `kill_switch_inactive`) e emite `SystemTransitionReceipt` para `OPERATIONAL` (com prova) ou `HALTED` (*fail-closed*). |
<!-- END: AL-RECOVERY-STAGES -->

3. **Proibição Absoluta de Retry Cego (`blind_retry_attempted = false`):** conforme `$defs.ReconciliationEntry.properties.blind_retry_attempted` (`const: false`), é normativamente proibido reexecutar efeitos sem prova de idempotência e sem reconciliação prévia.
4. **Preservação Estrita de `PARTIAL != FAILED`:** efeitos parcialmente aplicados permanecem explicitamente em `PARTIAL` (`PRESERVE_PARTIAL` ou `REQUIRE_HUMAN_APPROVAL`) e **jamais** são colapsados em `FAILED` ou `COMPLETED`; promoção a `COMPLETED` exige simultaneamente os 11 critérios **`C1–C11`** (`receiver_ack_only = false`) e declaração de `FAILED` exige os 7 critérios **`F1–F7`**.
5. **Matriz Fechada de Transições do OS (`x-os-transition-matrix`):** a entrada em `RECOVERY` ocorre exclusivamente a partir de `ROOT_VALIDATING`, `DEGRADED` ou `CONTAINMENT`, e a saída de `RECOVERY` ocorre exclusivamente para `OPERATIONAL` (com `safe_recovery_proven = true`, `ledger_verified = true` e `mandatory_checks_passed = true` no `SystemTransitionReceipt`) ou `HALTED` (*fail-closed*).

---

## 4. Variante `ARKHE-LINUX EDGE` (`Yocto/OpenEmbedded`) e os 4 Perfis IoT/Edge

> **Travas Vigentes:** `IMAGE_BUILD=NOT_AUTHORIZED` · `IMPLEMENTATION=NOT_AUTHORIZED` · `FREEZE=NOT_AUTHORIZED`.

A variante **`ARKHE-LINUX EDGE`** é reservada **exclusivamente** ao sistema de build **`Yocto/OpenEmbedded`** (proibindo a reutilização de pacotes `.deb` genéricos de `DESKTOP`/`SERVER` como imagem embarcada sem contrato de camada dedicado). Toda imagem `EDGE` herda integralmente a máquina de estados A/B da Seção 2, a recuperação independente `ARKHE-RECOVERY` da Seção 3, SBOM (`SPDX`/`CycloneDX`), proveniência assinada e operação *fail-closed* mesmo em conectividade intermitente ou totalmente desconectada.

### 4.1 Regra Constitucional `telemetria ≠ autoridade` e Atuação Exclusiva via `ActionGate`

Em todos os 4 perfis normativos de `ARKHE-LINUX EDGE`:

- **`telemetria ≠ autoridade`:** leituras de sensores, medições ambientais, sinais de rede local Wi-Fi/MQTT/Modbus ou fluxos de monitoramento industrial são estritamente dados de observação e **nunca** conferem autoridade implícita para alterar estado físico, acionar relés/atuadores, reconfigurar energia ou modificar políticas de segurança.
- **Atuação Física Exclusivamente via `ActionGate`:** qualquer comando que produza efeito físico, elétrico ou de controle no dispositivo ou no ambiente externo deve atravessar obrigatoriamente o caminho canônico completo sem bypass:

```text
Principal → Capability → Policy → ActionGate → Containment → Executor → Effect Receipt
```

- **Vereditos *Fail-Closed* (`AOS-AUTH-001`):** `ActionGate` (`Arkhe ActionGate`) aceita somente o conjunto fechado `ALLOW`, `DENY`, `REQUIRES_HUMAN_APPROVAL`, `INDETERMINATE`, `POLICY_UNAVAILABLE`; qualquer decisão diferente de `ALLOW` bloqueia imediatamente a atuação física e registra a recusa em `Arkhe Evidence`.

### 4.2 Modelagem Normativa dos 4 Perfis IoT/Edge (`AL-EDGE-UC01..AL-EDGE-UC04`)

<!-- BEGIN: AL-EDGE-PROFILES -->
| ID | Perfil IoT/Edge (`ARKHE-LINUX EDGE`) | Construção & Atualização | Fronteira `telemetria ≠ autoridade` | Regra de Atuação Física (`ActionGate`) | Estado Atual |
| --- | --- | --- | --- | --- | --- |
| `AL-EDGE-UC01` | *Wi-Fi home automation system* | Imagem mínima `Yocto/OpenEmbedded` somente-leitura com partições A/B assinadas e contenção *default-deny* de egresso Wi-Fi. | Eventos de sensores residenciais, presença ou quadros Wi-Fi são telemetria pura (`telemetria ≠ autoridade`) e nunca disparam acionamento direto. | Acionamento de fechaduras, relés ou cargas residenciais ocorre exclusivamente via `ActionGate` com `Capability` explícita e emissão de `Effect Receipt`. | `IMAGE_BUILD=NOT_AUTHORIZED` |
| `AL-EDGE-UC02` | *IoT weather station* | Imagem embarcada `Yocto/OpenEmbedded` tolerante a operação desconectada com buffer local *append-only* e atualização atômica A/B com rollback. | Leituras meteorológicas (temperatura, pressão, vento, precipitação) são observações assinadas (`telemetria ≠ autoridade`) sem privilégio de reconfiguração automática. | Qualquer atuação física (calibração motorizada, aquecedor de sensor ou mudança de rádio/energia) exige passagem obrigatória por `ActionGate` e `Effect Receipt`. | `IMAGE_BUILD=NOT_AUTHORIZED` |
| `AL-EDGE-UC03` | *Smart energy monitoring system* | Imagem endurecida `Yocto/OpenEmbedded` com integridade `dm-verity`, atualização A/B anti-downgrade (`SVN`) e trilha forense *append-only*. | Medições de corrente, tensão, demanda ou picos de consumo apenas informam políticas (`telemetria ≠ autoridade`) e jamais autorizam corte implícito. | Corte de carga, comutação de disjuntor inteligente ou despacho de energia ocorre exclusivamente via `ActionGate`, `Containment` e `Effect Receipt`. | `IMAGE_BUILD=NOT_AUTHORIZED` |
| `AL-EDGE-UC04` | *Real-time industrial monitoring system* | Imagem determinística `Yocto/OpenEmbedded` com operação *fail-closed* offline, watchdog de boot A/B e recuperação `ARKHE-RECOVERY` sem `P8 AGI.go`. | Sinais de sensores industriais em tempo real, PLC ou telemetria de linha são estritamente observacionais (`telemetria ≠ autoridade`) e nunca acionam planta diretamente. | Qualquer intertravamento, parada controlada ou comando a atuador industrial exige autorização explícita em `ActionGate`, contenção verificada e `Effect Receipt` encadeado. | `IMAGE_BUILD=NOT_AUTHORIZED` |
<!-- END: AL-EDGE-PROFILES -->

---

## 5. Variante `ARKHE-LINUX WSL` e Independência Estrita da Baseline `Ubuntu 24.04.5 LTS`

> **Travas Vigentes:** `IMAGE_BUILD=NOT_AUTHORIZED` · `IMPLEMENTATION=NOT_AUTHORIZED` · `FREEZE=NOT_AUTHORIZED`.

Para preservar a Fonte Única da Verdade (SSOT) entre a trilha futura `ARKHE-LINUX` e a qualificação operacional fechada do Windows 11 + WSL2:

1. **Preservação Intacta da Baseline `Ubuntu 24.04.5 LTS` (`NXocXGO8Ww4` / `ARKHE-WIN11-WSL2-E1-001`):** o ambiente alvo fechado **`ARKHE-WIN11-WSL2-E1-001`** (documentado em `docs/contracts/ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1.md`, loop **`NXocXGO8Ww4`**) utiliza exclusivamente a imagem guest **`Ubuntu 24.04.5 LTS`** (*Noble Numbat*, `amd64`) e permanece **totalmente independente** deste contrato.
2. **Proibição de Acoplamento e de Migração Silenciosa:** a variante futura **`ARKHE-LINUX WSL`** (proposta sobre `Ubuntu 26.04 LTS`, `IMAGE_BUILD=NOT_AUTHORIZED`) **não substitui, não altera, não acopla pacotes/repositórios APT e não promove migração silenciosa** da baseline `Ubuntu 24.04.5 LTS` de `NXocXGO8Ww4` (`ARKHE-WIN11-WSL2-E1-001`). Qualquer transição futura entre baselines exige ADR formal, revisão independente e autorização explícita fora deste contrato.
3. **Fronteira de Atualização e Recuperação sob WSL2:** sob WSL2, o kernel guest e o ciclo de inicialização são mediados pelo host Windows; portanto, `ARKHE-LINUX WSL` **não reivindica** garantias de UEFI Secure Boot físico, TPM bare-metal nem partições físicas A/B de disco, aplicando estritamente verificação criptográfica de pacotes/artefatos em espaço de usuário e reconciliação de ledger `AOS-RECOVERY-001` em modo offline.
4. **Limite Epistêmico Compartilhado (`AL-I06`, `AL-I11`):** **`WSL2` não é sandbox adversarial** contra código hostil ou workloads não confiáveis; qualquer política de contenção sob `ARKHE-LINUX WSL` declara explicitamente esse limite.

---

## 6. Invariantes, Ameaças, Critérios de Verificação (`NOT_RUN`), Bloqueios (`AL-B08`, `AL-B09`) e Referências *Read-Only*

### 6.1 Matriz de Invariantes Normativos (`AL-I06`, `AL-I08`, `AL-I10`, `AL-I11`, `AL-I12` + Locais `AL-URV-I01..AL-URV-I04`)

> **Fechamento Taxonômico F0:** o conjunto canônico raiz `AL-I01..AL-I12` é estritamente fechado (nenhum identificador fora de `AL-I01..AL-I12` é introduzido na raiz). Regras locais deste contrato usam o prefixo `AL-URV-I*` vinculadas explicitamente aos invariantes canônicos.

<!-- BEGIN: AL-URV-INVARIANTS -->
| ID | Bloqueio / Raiz Vinculada | Regra Normativa Verificável (*Fail-Closed*) |
| --- | --- | --- |
| `AL-I06` | `AL-B08` | Mantém `ARKHE-LINUX WSL` estritamente independente da baseline `Ubuntu 24.04.5 LTS` (`NXocXGO8Ww4` / `ARKHE-WIN11-WSL2-E1-001`), proibindo acoplamento ou migração silenciosa e declarando que `WSL2` não é sandbox adversarial. |
| `AL-I08` | `AL-B08` | Exige assinatura criptográfica, proveniência e verificação de integridade antes da comutação de slot A/B, reservando `Yocto/OpenEmbedded` exclusivamente para `ARKHE-LINUX EDGE` e `.deb` autenticado (`packages.arkhe.computer`) para `DESKTOP`/`SERVER`. |
| `AL-I10` | `AL-B08`, `AL-B09` | Garante que `ARKHE-RECOVERY` e `Arkhe Recovery` operam 100% independentes de `P8 AGI.go` (`AGI.go Runtime`), de rede e de `Arkhe Governance Runtime`, sob assinatura exclusiva de `ARKHE-RECOVERY-SIGNING-KEY`. |
| `AL-I11` | `AL-B09` | Preserva paridade *read-only* com `docs/contracts/AOS-RECOVERY-001.schema.json`: estágios `R0–R8`, `blind_retry_attempted = false`, `PARTIAL != FAILED`, `C1–C11` para `COMPLETED` (`receiver_ack_only = false`) e `F1–F7` para `FAILED`. |
| `AL-I12` | `AL-B08`, `AL-B09` | Impõe anti-downgrade monotônico (`SVN` avançado somente após `OPERATIONAL`), fallback automático para slot íntegro em falha de boot e preservação literal de `RECOVERY=NOT_IMPLEMENTED`, `IMPLEMENTATION=NOT_AUTHORIZED` e `FREEZE=NOT_AUTHORIZED`. |
| `AL-URV-I01` | Local (`AL-I08`, `AL-I12`) | Nenhuma comutação de ponteiro A/B ocorre antes de verificação completa de assinatura, proveniência, SBOM e `SVN`; falha de boot no slot candidato executa fallback automático para `LAST_KNOWN_GOOD`. |
| `AL-URV-I02` | Local (`AL-I10`, `AL-I11`) | `ARKHE-RECOVERY` nunca inclui pacotes/serviços de `P8 AGI.go`, nunca exige rede e sua inicialização por `ARKHE-RECOVERY-SIGNING-KEY` permanece em `RECOVERY_BOOTED` (nunca `VERIFIED_WITHIN_SCOPE`). |
| `AL-URV-I03` | Local (`AL-I04`, `AL-I08`) | Os 4 perfis IoT/Edge de `ARKHE-LINUX EDGE` (`Yocto/OpenEmbedded`) impõem `telemetria ≠ autoridade` e restringem toda atuação física ao caminho obrigatório via `ActionGate` + `Effect Receipt`. |
| `AL-URV-I04` | Local (`AL-I06`, `AL-I12`) | A variante `ARKHE-LINUX WSL` preserva isolamento absoluto frente à baseline `Ubuntu 24.04.5 LTS` (`NXocXGO8Ww4` / `ARKHE-WIN11-WSL2-E1-001`), vedando acoplamento de fontes APT ou migração silenciosa. |
<!-- END: AL-URV-INVARIANTS -->

### 6.2 Modelo de Ameaças (Atualização A/B, Recuperação e Variantes `EDGE`/`WSL`)

| ID Ameaça | Categoria STRIDE | Vetor de Ataque | Mitigação Normativa (*Fail-Closed*) |
| --- | --- | --- | --- |
| `AL-URV-TM-01` | Tampering | Comutação para slot inativo com imagem adulterada ou não assinada | Verificação de assinatura, proveniência, SBOM e digest **antes** da comutação (`AL-AB-S2`, `AL-I08`). |
| `AL-URV-TM-02` | Tampering / DoS | Ataque de downgrade (`SVN` menor) ou bricking por avanço prematuro de `SVN` | Bloqueio de `SVN_candidato < SVN_piso_atual` e avanço do piso `SVN` somente após `OPERATIONAL` em `AL-AB-S7` com fallback automático em `AL-AB-S8` (`AL-I12`). |
| `AL-URV-TM-03` | Denial of Service / EoP | Quarentena ou falha de `P8 AGI.go` ou queda de rede impedindo recuperação | Independência absoluta de `ARKHE-RECOVERY` frente a `P8 AGI.go` e rede, assinatura exclusiva por `ARKHE-RECOVERY-SIGNING-KEY` e ciclo `R0–R8` offline (`AL-I10`, `AL-I11`). |
| `AL-URV-TM-04` | Repudiation / Integrity | Retry cego pós-crash ou colapso silencioso de `PARTIAL` em `FAILED`/`COMPLETED` | Paridade *read-only* com `AOS-RECOVERY-001.schema.json` impondo `blind_retry_attempted = false`, `PARTIAL != FAILED`, `C1–C11` e `F1–F7` (`AL-I11`). |
| `AL-URV-TM-05` | Elevation of Privilege | Telemetria falsificada em dispositivo `EDGE` disparando atuador físico sem autorização | Regra `telemetria ≠ autoridade` nos 4 perfis IoT/Edge e atuação física exclusivamente via `ActionGate` + `Effect Receipt` (`AL-URV-I03`). |
| `AL-URV-TM-06` | Tampering / Elevation | Migração silenciosa ou acoplamento entre `ARKHE-LINUX WSL` (`26.04 LTS`) e baseline `Ubuntu 24.04.5 LTS` (`NXocXGO8Ww4`) | Separação estrita de repositórios/manifestos e declaração de que `WSL2` não é sandbox adversarial (`AL-I06`, `AL-URV-I04`). |

### 6.3 Critérios de Verificação Operacional (`AL-URV-T01..AL-URV-T08` — Todos `NOT_RUN`)

<!-- BEGIN: AL-URV-VERIFICATION-CRITERIA -->
| ID | Escopo | Critério Normativo de Verificação (*Fail-Closed*) | Status |
| --- | --- | --- | --- |
| `AL-URV-T01` | `Arkhe Update` (`AL-I08`) | Rejeitar atualização com assinatura/proveniência inválida antes de alterar o slot inativo ou ponteiro de boot. | `NOT_RUN` |
| `AL-URV-T02` | Anti-Downgrade (`AL-I12`) | Bloquear atualização com `SVN` inferior ao piso atual e confirmar que o `SVN` não avança antes de `OPERATIONAL`. | `NOT_RUN` |
| `AL-URV-T03` | Fallback A/B (`AL-I12`) | Simular falha de boot no slot candidato em `TRIAL_BOOT` e comprovar fallback automático para `LAST_KNOWN_GOOD`. | `NOT_RUN` |
| `AL-URV-T04` | `ARKHE-RECOVERY` (`AL-I10`) | Inicializar `ARKHE-RECOVERY` assinado por `ARKHE-RECOVERY-SIGNING-KEY` com `P8 AGI.go` ausente/quarentenado e sem rede (`RECOVERY_BOOTED`). | `NOT_RUN` |
| `AL-URV-T05` | `AOS-RECOVERY-001` (`AL-I11`) | Executar reconciliação `R0–R8` validando `blind_retry_attempted = false`, preservação de `PARTIAL != FAILED`, `C1–C11` e `F1–F7`. | `NOT_RUN` |
| `AL-URV-T06` | `ARKHE-LINUX EDGE` | Confirmar que nos 4 perfis IoT/Edge (`Yocto/OpenEmbedded`) eventos de telemetria nunca acionam atuador sem `ActionGate` e `Effect Receipt`. | `NOT_RUN` |
| `AL-URV-T07` | `ARKHE-LINUX WSL` (`AL-I06`) | Auditar ausência de acoplamento ou migração silenciosa sobre a baseline `Ubuntu 24.04.5 LTS` (`NXocXGO8Ww4` / `ARKHE-WIN11-WSL2-E1-001`). | `NOT_RUN` |
| `AL-URV-T08` | Travas F0 (`AL-I12`) | Confirmar preservação integral de `RECOVERY=NOT_IMPLEMENTED`, `IMPLEMENTATION=NOT_AUTHORIZED` e `FREEZE=NOT_AUTHORIZED` sob `verify_arkhe_linux_contracts.py --check-locks`. | `NOT_RUN` |
<!-- END: AL-URV-VERIFICATION-CRITERIA -->

### 6.4 Registro de Bloqueios Cobertos (`AL-B08`, `AL-B09` — Permanecem `BLOCKED`)

<!-- BEGIN: AL-URV-BLOCKERS -->
| ID | Bloqueio Canônico | Escopo Coberto por Este Contrato | Travas Vinculadas | Status |
| --- | --- | --- | --- | --- |
| `AL-B08` | **Fronteira da variante `WSL` (`NXocXGO8Ww4`) e mecanismo de atualização/recovery não validados** | Formaliza isolamento `ARKHE-LINUX WSL` vs `Ubuntu 24.04.5 LTS` (`ARKHE-WIN11-WSL2-E1-001`), atualização assinada A/B, anti-downgrade `SVN`, fallback automático e `ARKHE-RECOVERY` sem dependência da AGI. | `RECOVERY=NOT_IMPLEMENTED`, `IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED` | `BLOCKED` |
| `AL-B09` | **Isolamento de `AGI.go Runtime` e máquina de estados A/B não verificados empiricamente** | Formaliza operação segura e recuperação sob `AOS-RECOVERY-001` (`R0–R8`, `blind_retry_attempted = false`, `PARTIAL != FAILED`) com `P8 AGI.go` ausente ou em quarentena e máquina de estados A/B (`AL-AB-S0..AL-AB-S8`). | `AGI_RUNTIME=NOT_INTEGRATED`, `RECOVERY=NOT_IMPLEMENTED`, `IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED` | `BLOCKED` |
<!-- END: AL-URV-BLOCKERS -->

### 6.5 Referências Normativas *Read-Only*

| Identificador | Caminho Canônico (*Read-Only*) | Papel Normativo neste Contrato |
| --- | --- | --- |
| `AOS-RECOVERY-001` | `docs/contracts/AOS-RECOVERY-001.schema.json` | Schema JSON Draft 2020-12 fechado consumido estritamente em modo *read-only* para estágios `R0–R8`, `blind_retry_attempted = false`, `PARTIAL != FAILED`, `C1–C11`, `F1–F7` e matriz de transições do OS. |
| `ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1` | `docs/contracts/ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1.md` | Especificação-raiz `F0` indexando este contrato na Seção `§12` (`AL-CHILD-CONTRACTS`) e definindo `P1–P10`, `AL-I01..AL-I12` e `AL-B01..AL-B10`. |
| `ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1` | `docs/contracts/ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.md` | Cadeia de boot verificada (`AOS-BOOT-001`), política anti-rollback `SVN` (`LBI-TM-07`), `ARKHE-RECOVERY-SIGNING-KEY` e `RECOVERY_BOOTED`. |
| `ARKHE-LINUX-PACKAGING-AND-SUPPLY-CHAIN-CONTRACT-v0.1` | `docs/contracts/ARKHE-LINUX-PACKAGING-AND-SUPPLY-CHAIN-CONTRACT-v0.1.md` | Repositório `.deb` autenticado `packages.arkhe.computer`, SBOM (`SPDX`/`CycloneDX`), proveniência assinada e fronteiras das 5 variantes. |
| `ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1` | `docs/contracts/ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1.md` | Baseline operacional fechada `Ubuntu 24.04.5 LTS` (`NXocXGO8Ww4` / `ARKHE-WIN11-WSL2-E1-001`) mantida estritamente independente de `ARKHE-LINUX WSL`. |
