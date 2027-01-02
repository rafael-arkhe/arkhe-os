# Contrato Normativo de Atualização Atômica A/B e Recuperação Independente — `ARKHE-LINUX-UPDATE-AND-RECOVERY-CONTRACT-v0.1`

> **AVISO EPISTÊMICO E TRAVAS NORMATIVAS ESTRITAS (*FAIL-CLOSED* — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-LINUX-UPDATE-AND-RECOVERY-CONTRACT-v0.1`
> - **Versão:** `v0.1.0 · Normative Draft`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Domínio:** `Atomic A/B Update, Anti-Rollback and AGI-Independent Recovery (AL-SUB-08, AL-SUB-09, AL-B08, AL-B09)`
> - **Planos Canônicos:** `P2 Boot e plataforma`, `P5 Serviços do sistema`, `P6 Evidence & Assurance`, `P7 Arkhe Governance Layer` (estritamente independente de `P8 AGI.go e sociedade de agentes`)
> - **Política de Consumo de Schemas Canônicos:** `READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS` (`docs/contracts/AOS-RECOVERY-001.schema.json`, `schema_version = "1.0.0"`)
> - **Referências Normativas (*Read-Only*):**
>   - `docs/contracts/ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1.md` (`ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1`)
>   - `docs/contracts/AOS-RECOVERY-001.schema.json` (`AOS-RECOVERY-001`)
>   - `docs/contracts/ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.md` (`ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1`)
>   - `docs/contracts/ARKHE-LINUX-PACKAGING-AND-SUPPLY-CHAIN-CONTRACT-v0.1.md` (`ARKHE-LINUX-PACKAGING-AND-SUPPLY-CHAIN-CONTRACT-v0.1`)
>   - `docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.md` (`AOS-PQC-TRANSITION-POLICY-v0.1`, *read-only*)
>   - `docs/contracts/ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json` (`ASFC-v0.1`, Delta `RA-01.2`, *read-only* — `EFFECT_STATE_UNKNOWN => QUARANTINE_OR_RECONCILE` e `FENCING != ROLLBACK`)
> - **Vínculo Normativo de Convergência com Variantes (`EDGE`/`WSL`):** `docs/contracts/ARKHE-LINUX-VARIANTS-EDGE-WSL-CONTRACT-v0.1.md` (`ARKHE-LINUX-VARIANTS-EDGE-WSL-CONTRACT-v0.1`, garantindo paridade entre a política A/B/anti-rollback deste contrato e os requisitos de imagem imutável `dm-verity` da variante `EDGE` via `Yocto/OpenEmbedded`)
> - **Travas Obrigatórias de Status (*Fail-Closed*):**
>   - `CONTRACT=SPECIFIED_DRAFT`
>   - `UPDATE_PIPELINE=NOT_IMPLEMENTED`
>   - `AB_STATE_MACHINE=SPECIFIED_DRAFT`
>   - `RECOVERY=NOT_IMPLEMENTED`
>   - `BUILD_PIPELINE=NOT_IMPLEMENTED`
>   - `IMAGE_BUILD=NOT_AUTHORIZED`
>   - `PACKAGE_REPO=NOT_PROVISIONED`
>   - `ANTI_ROLLBACK=PLATFORM_DEPENDENT`
>   - `TESTS=NOT_RUN`
>   - `HOMOLOGATION=NOT_ESTABLISHED`
>   - `SECURITY_HOMOLOGATION=NOT_ESTABLISHED`
>   - `CROSS_CONTRACT_SEMANTIC_CONSISTENCY=NOT_ESTABLISHED`
>   - `FORMAL_VERIFICATION=NOT_PERFORMED`
>   - `IMPLEMENTATION=NOT_AUTHORIZED`
>   - `FREEZE=NOT_AUTHORIZED`

---

## 1. Propósito, Escopo, Princípios Constitucionais e Independência de `P8 AGI.go`

Este documento estabelece o contrato normativo dedicado e *fail-closed* **`ARKHE-LINUX-UPDATE-AND-RECOVERY-CONTRACT-v0.1`** para os subsistemas **`AL-SUB-08` (`Arkhe Update`)** e **`AL-SUB-09` (`Arkhe Recovery`)**, endereçando diretamente os requisitos normativos de atualização atômica A/B, proteção anti-rollback monotônica e recuperação independente da AGI associados aos bloqueios **`AL-B08`**, **`AL-B09`** e **`AL-B10`** da distribuição **Arkhe Linux** (`ARKHE-LINUX`).

Seu escopo é estritamente documental e pré-implementação: este contrato **não autoriza** implementação de daemons de atualização, gerenciadores de partição A/B, scripts de build, geração de `.config`, construção de imagem ISO bootável, provisionamento de `packages.arkhe.computer` nem congelamento (*freeze*) de especificação enquanto permanecerem ativas as travas `UPDATE_PIPELINE=NOT_IMPLEMENTED`, `RECOVERY=NOT_IMPLEMENTED`, `BUILD_PIPELINE=NOT_IMPLEMENTED`, `IMAGE_BUILD=NOT_AUTHORIZED`, `TESTS=NOT_RUN`, `IMPLEMENTATION=NOT_AUTHORIZED` e `FREEZE=NOT_AUTHORIZED`.

### 1.1 Princípios Constitucionais Preservados

1. **`Capacidade ≠ autoridade`** — Nenhum componente cognitivo (`P8 AGI.go`), agente ou processo local adquire autoridade para baixar, promover, aplicar ou reverter atualizações ou acionar recuperação fora de `AOS-AUTH-001`.
2. **`Identidade ≠ privilégio`** — Credenciais de serviço, host ou operador não conferem privilégio implícito de escrita em slots A/B, variáveis de boot ou imagem `ARKHE-RECOVERY`.
3. **`Execução ≠ autorização`** — Toda mutação de estado de sistema operacional ou slot de atualização atravessa obrigatoriamente o caminho canônico:

```text
Principal → Capability → Policy → ActionGate → Containment → Executor → Effect Receipt
```

### 1.2 Regra Estrita de Independência Operacional da AGI (`AL-I10`, `AL-B08`, `AL-B09`)

- **O sistema operacional não depende da AGI para atualizar com segurança, executar rollback ou se recuperar.**
- Tanto o fluxo de rollback automático A/B quanto o ambiente isolado **`ARKHE-RECOVERY`** operam com **zero dependência de `P8 AGI.go` (`AGI.go Runtime`)**, de conectividade de rede externa ou do runtime completo de governança (`Arkhe Governance Runtime`).
- A ausência, falha, corrupção ou quarentena total de `P8 AGI.go` jamais impede a verificação de integridade do slot ativo, o fallback determinístico para o slot saudável anterior ou a inicialização e conclusão do ciclo `R0–R8` de `AOS-RECOVERY-001` em `ARKHE-RECOVERY`.
- É **estritamente proibido** empacotar qualquer binário, biblioteca ou dependência transitiva de `AGI.go` na variante `ARKHE-RECOVERY` (`AL-I10`, `AL-PKG-I01`).

---

## 2. Critério Global de Aceitação de Atualização, Invariantes e Threat Model

### 2.1 Critério Global de Aceitação de Atualização (*Fail-Closed*)

Nenhuma atualização de sistema operacional, imagem A/B ou conjunto de pacotes `.deb`/imagem `EDGE` pode ser promovida para `PENDING_REBOOT_TRIAL` ou `COMMITTED_ACTIVE` sem satisfação simultânea e verificável da conjunção booleana abaixo:

```text
ACCEPT_UPDATE = SignatureValid ∧ DigestMatchesManifest ∧ FreshnessValid ∧ MonotonicVersion ∧ AntiRollbackCounterValid ∧ TargetSlotVerified ∧ SbomAndProvenanceValid ∧ RecoveryPathIntact
```

Regras normativas de avaliação:

- Se **qualquer** predicado for avaliado como `FALSE`, a transição obrigatória é **`UPDATE_BLOCKED`** (recusa imediata sem alternar o slot ativo).
- Se **qualquer** predicado não puder ser determinado (chave revogada/ausente, manifesto expirado, divergência de hash, falha de leitura de contador anti-rollback ou imagem `ARKHE-RECOVERY` indisponível/corrompida), o resultado obrigatório é **`INDETERMINATE`**, tratado operacionalmente como **`UPDATE_BLOCKED`** (*fail-closed*).
- Enquanto `UPDATE_PIPELINE=NOT_IMPLEMENTED`, `BUILD_PIPELINE=NOT_IMPLEMENTED` e `IMPLEMENTATION=NOT_AUTHORIZED` vigorarem, nenhum artefato operacional satisfaz `ACCEPT_UPDATE`.

### 2.2 Tabela de Invariantes Normativos

> **Fechamento Taxonômico F0:** o conjunto raiz `AL-I01..AL-I12` é estritamente fechado (vedada qualquer criação de identificadores fora de `AL-I01..AL-I12`). Invariantes locais específicos deste contrato de atualização e recuperação utilizam exclusivamente o prefixo **`AL-UPD-I*`** (`AL-UPD-I01..AL-UPD-I04`), vinculados aos invariantes canônicos raiz.

<!-- BEGIN: AL-UPD-INVARIANTS -->
| ID | Vínculo Canônico F0 | Definição Normativa | Mecanismo de Enforcement | Condição de Falha (*Fail-Closed*) |
| --- | --- | --- | --- | --- |
| `AL-I01` | `AL-I01` | Toda inicialização pós-atualização em `SLOT_A` ou `SLOT_B` parte de `BOOT_VALIDATING` (`AOS-BOOT-001`) e impõe `BOOT_BLOCKED` diante de falha de assinatura ou integridade. | Verificação criptográfica da cadeia UKI e `dm-verity` antes de montar o sistema de arquivos raiz. | Falha de verificação em slot candidato dispara `ROLLBACK_TRIGGERED` ou `BOOT_BLOCKED`. |
| `AL-I04` | `AL-I04` | Toda solicitação de staging, ativação ou rollback administrativo atravessa `Principal → Capability → Policy → ActionGate → Containment → Executor → Effect Receipt` sobre raiz imutável somente-leitura. | Mediação obrigatória em `Arkhe ActionGate` e persistência de `Effect Receipt` em `Arkhe Evidence` (`AOS-EFFECT-001`). | Qualquer tentativa de escrita direta em slot ou bypass de `ActionGate` resulta em `UPDATE_BLOCKED`. |
| `AL-I10` | `AL-I10` | `ARKHE-RECOVERY` e `Arkhe Recovery` (`AL-SUB-09`) operam de forma estritamente independente de `P8 AGI.go` (`AGI.go Runtime`), rede e `Arkhe Governance Runtime`. | Imagem somente-leitura assinada por `ARKHE-RECOVERY-SIGNING-KEY` com exclusão absoluta de pacotes `AGI.go`. | Presença de dependência `AGI.go` ou indisponibilidade de `ARKHE-RECOVERY` bloqueia promoção de atualização. |
| `AL-I11` | `AL-I11` | Reconciliação sob `AOS-RECOVERY-001` e `ASFC-v0.1` preserva `PARTIAL != FAILED`, `blind_retry_attempted = false`, `EFFECT_STATE_UNKNOWN => QUARANTINE_OR_RECONCILE`, `FENCING != ROLLBACK`, `C1–C11` para `COMPLETED` (`receiver_ack_only = false`), `F1–F7` para `FAILED` e `verifier_identity != executor_identity`. | Validação estrita dos 4 payloads de `AOS-RECOVERY-001.schema.json`, vínculo *read-only* ao `ASFC-v0.1` e registro *append-only* em `Arkhe Evidence`. | Retry cego, promoção por ACK isolado, tratamento de fencing como rollback ou colapso `PARTIAL -> FAILED` resulta em `HALTED` / recusa *fail-closed*. |
| `AL-I12` | `AL-I12` | Atualizações e recuperações impõem anti-rollback monotônico (`Valid-Until`, `SVN`/`epoch` e contador TPM NV quando suportado) e preservam todas as travas de não-autorização. | Comparação monotônica contra versão instalada e piso de segurança antes de `PENDING_REBOOT_TRIAL`; avanço do piso somente após `COMMITTED_ACTIVE`. | Índice expirado, downgrade vulnerável ou avanço prematuro de contador resulta em `UPDATE_BLOCKED`. |
| `AL-UPD-I01` | `AL-I01`, `AL-I08`, `AL-I12` | **Atomicidade A/B e integridade pré-ativação:** toda gravação ocorre exclusivamente no slot inativo (`SLOT_A` ou `SLOT_B`) com verificação integral de digest e `dm-verity` antes de alternar o ponteiro de boot. | Verificação completa em `STAGING_VERIFIED` antes de escrever metadados de boot para `PENDING_REBOOT_TRIAL`. | Interrupção de energia ou corrupção em escrita preserva intacto o slot ativo anterior sem mutação parcial. |
| `AL-UPD-I02` | `AL-I01`, `AL-I10`, `AL-I12` | **Rollback automático determinístico sob limite de tentativas (`max_boot_attempts <= 3`):** falha de boot ou de verificação de saúde em `BOOT_TRIAL_ACTIVE` reverte automaticamente para o último slot `COMMITTED_ACTIVE` ou para `ARKHE-RECOVERY`. | Contador determinístico de tentativas no gerenciador de boot + verificação pós-boot de integridade antes de confirmar `COMMITTED_ACTIVE`. | Esgotamento de tentativas (`max_boot_attempts <= 3`) sem confirmação saudável aciona `ROLLBACK_TRIGGERED` ou `RECOVERY_FALLBACK`. |
| `AL-UPD-I03` | `AL-I08`, `AL-I09`, `AL-I12` | **Convergência obrigatória com a variante `EDGE` (`Yocto/OpenEmbedded`):** a máquina de estados A/B, `dm-verity`, `max_boot_attempts <= 3` e anti-rollback deste contrato regem integralmente as imagens imutáveis da variante `EDGE` em `ARKHE-LINUX-VARIANTS-EDGE-WSL-CONTRACT-v0.1`. | Paridade normativa e validação cruzada automatizada entre `ARKHE-LINUX-UPDATE-AND-RECOVERY-CONTRACT-v0.1` e `ARKHE-LINUX-VARIANTS-EDGE-WSL-CONTRACT-v0.1`. | Divergência de política A/B, remoção de `dm-verity` ou enfraquecimento de anti-rollback na trilha `EDGE` falha o portão contratual. |
| `AL-UPD-I04` | `AL-I10`, `AL-I11`, `AL-I12` | **Paridade *read-only* com `AOS-RECOVERY-001.schema.json` e `ASFC-v0.1`:** o ciclo de recuperação de `ARKHE-LINUX` consome integralmente os estágios `R0–R8`, os 4 payloads, a matriz de 15 estados de `AOS-RECOVERY-001` e as travas `EFFECT_STATE_UNKNOWN => QUARANTINE_OR_RECONCILE` e `FENCING != ROLLBACK` de `ASFC-v0.1` sem mutar nenhum schema canônico. | Validação automatizada de paridade entre este contrato, `docs/contracts/AOS-RECOVERY-001.schema.json` (`schema_version = "1.0.0"`) e `docs/contracts/ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json` (`ASFC-v0.1`). | Mutação não autorizada de schema canônico, omissão de estágio `R0–R8` ou violação de `EFFECT_STATE_UNKNOWN => QUARANTINE_OR_RECONCILE` / `FENCING != ROLLBACK` falha o portão em modo *fail-closed*. |
<!-- END: AL-UPD-INVARIANTS -->

### 2.3 Threat Model STRIDE (Atualização A/B e Recuperação)

<!-- BEGIN: AL-UPD-THREATS -->
| ID | Categoria STRIDE | Vetor de Ataque | Superfície / Planos | Mitigação Normativa (*Fail-Closed*) |
| --- | --- | --- | --- | --- |
| `AL-UPD-TM-01` | Tampering / Repudiation | Ataque de *downgrade*, *freeze* ou *replay* servindo atualização antiga legitimamente assinada contendo vulnerabilidade conhecida | `P5`, `P6` (`Arkhe Update`, `packages.arkhe.computer`) | Cabeçalho `Valid-Until` obrigatório (`<= 14 dias` `stable`, `<= 7 dias` `stable-security`), monotonicidade `v_nova >= v_instalada` e piso `SVN` anti-rollback (`AL-I12`). |
| `AL-UPD-TM-02` | Denial of Service / Tampering | Queda de energia ou corrupção durante a gravação da atualização deixando o sistema ininicializável (*bricking*) | `P2`, `P5` (`SLOT_A`, `SLOT_B`) | Escrita exclusiva no slot inativo, verificação integral antes de `PENDING_REBOOT_TRIAL` e rollback automático após `max_boot_attempts <= 3` (`AL-UPD-I01`, `AL-UPD-I02`). |
| `AL-UPD-TM-03` | Tampering / Elevation | Adulteração da partição/imagem inativa entre a verificação em staging e o boot seguinte (TOCTOU de armazenamento) | `P2`, `P5` (`dm-verity`, UKI) | Raiz imutável somente-leitura com árvore de hashes `dm-verity` ancorada na UKI assinada verificada em `BOOT_VALIDATING` (`AL-I01`). |
| `AL-UPD-TM-04` | Denial of Service / Elevation | Sabotagem de `ARKHE-RECOVERY` ou injeção de dependência `P8 AGI.go` para impedir recuperação após comprometimento cognitivo | `P2`, `P5`, `P8` (`ARKHE-RECOVERY`) | Imagem `ARKHE-RECOVERY` somente-leitura assinada por `ARKHE-RECOVERY-SIGNING-KEY`, `recovery_key_off_volume = true` e exclusão absoluta de `AGI.go` (`AL-I10`). |
| `AL-UPD-TM-05` | Repudiation / Tampering | Retry cego pós-falha, confusão entre rollback A/B e fencing de efeitos ou promoção prematura de efeito `UNCONFIRMED`/`EFFECT_STATE_UNKNOWN` para `COMPLETED` usando apenas ACK de transporte | `P6`, `P7` (`AOS-RECOVERY-001`, `ASFC-v0.1`, `Arkhe Evidence`) | Proibição absoluta de retry cego (`blind_retry_attempted = false`), imposição de `EFFECT_STATE_UNKNOWN => QUARANTINE_OR_RECONCILE` e `FENCING != ROLLBACK` (`ASFC-v0.1`), exigência de `C1–C11` com `receiver_ack_only = false`, `F1–F7` para `FAILED` e preservação de `PARTIAL != FAILED` (`AL-I11`). |
| `AL-UPD-TM-06` | Tampering / Integrity | Divergência silenciosa entre a política A/B principal e as imagens embarcadas `Yocto/OpenEmbedded` da variante `EDGE` | `P5`, `P6` (`ARKHE-LINUX EDGE`) | Vinculação normativa obrigatória e suíte de paridade cruzada com `ARKHE-LINUX-VARIANTS-EDGE-WSL-CONTRACT-v0.1.md` (`AL-UPD-I03`). |
<!-- END: AL-UPD-THREATS -->

---

## 3. Máquina de Estados Atômica A/B (`AL-SUB-08`, `AL-B09`) e Política Anti-Rollback (`AL-I12`)

### 3.1 Topologia de Slots e Separação de Partições

A arquitetura de atualização atômica do `ARKHE-LINUX` particiona o armazenamento do sistema em três domínios logicamente e criptograficamente segregados:

1. **`SLOT_A` e `SLOT_B` (Slots Simétricos Imutáveis):** contêm a imagem completa do sistema (UKI assinada + `rootfs` somente-leitura protegido por `dm-verity`). Em qualquer instante, exatamente um slot é o slot ativo em execução e o outro é o slot inativo elegível para staging.
2. **`ARKHE-RECOVERY` (Domínio Isolado de Recuperação):** imagem ou partição somente-leitura separada dos slots `SLOT_A`/`SLOT_B`, assinada exclusivamente por **`ARKHE-RECOVERY-SIGNING-KEY`**, preservando `recovery_key_off_volume = true` e zero pacotes `AGI.go`. Nenhuma operação de atualização de `SLOT_A`/`SLOT_B` pode sobrescrever `ARKHE-RECOVERY` no mesmo passo atômico.
3. **Dados Persistentes e Evidência (`LUKS2` + `Arkhe Evidence`):** partição de estado persistente cifrada (`storage_encryption.proves_boot_integrity = false`) com ledger *append-only* (`arkhe-os-wormgraph`, WAL + MMR), preservando trilha de auditoria intacta através de transições A/B e rollbacks.

### 3.2 Máquina de Estados Fechada de Atualização A/B

<!-- BEGIN: AL-UPD-AB-STATES -->
| Estado A/B | Significado Normativo | Transições Permitidas | Regra *Fail-Closed* |
| --- | --- | --- | --- |
| `IDLE_VERIFIED` | Sistema operando em slot ativo íntegro (`SLOT_A` ou `SLOT_B`) com `ARKHE-RECOVERY` íntegro | `STAGING_DOWNLOAD`, `RECOVERY_FALLBACK` | Nenhuma mutação de slot permitida sem decisão `ALLOW` em `Arkhe ActionGate`. |
| `STAGING_DOWNLOAD` | Aquisição autenticada de artefatos (`.deb` de `packages.arkhe.computer` ou imagem `Yocto/OpenEmbedded` `EDGE`) para área temporária isolada | `STAGING_VERIFIED`, `UPDATE_BLOCKED`, `IDLE_VERIFIED` | Falha de TLS, `Valid-Until` expirado ou erro de transporte aborta sem tocar no slot ativo. |
| `STAGING_VERIFIED` | Assinatura, digest, monotonicidade, SBOM (`SPDX`/`CycloneDX`), proveniência e escrita integral no slot inativo verificados (`ACCEPT_UPDATE = TRUE`) | `PENDING_REBOOT_TRIAL`, `UPDATE_BLOCKED` | Qualquer divergência de 1 bit ou falha de `dm-verity` invalida o slot inativo e impõe `UPDATE_BLOCKED`. |
| `PENDING_REBOOT_TRIAL` | Ponteiro de boot configurado para tentativa controlada no slot candidato com contador inicializado (`max_boot_attempts <= 3`) | `BOOT_TRIAL_ACTIVE`, `ROLLBACK_TRIGGERED`, `RECOVERY_FALLBACK` | Piso anti-rollback (`SVN` / TPM NV) **não** é avançado neste estado para preservar rollback seguro. |
| `BOOT_TRIAL_ACTIVE` | Primeira inicialização do slot candidato sob `BOOT_VALIDATING` e bateria obrigatória de verificações de saúde (`systemd`, `SELinux enforcing`, `Arkhe Evidence`, conectividade/integridade) | `COMMITTED_ACTIVE`, `ROLLBACK_TRIGGERED`, `RECOVERY_FALLBACK` | Falha de boot, crash ou falha de saúde decrementa tentativas; ao atingir `max_boot_attempts <= 3`, força `ROLLBACK_TRIGGERED`. |
| `COMMITTED_ACTIVE` | Slot candidato confirmado como saudável e promovido a novo slot ativo estável; emissão de `Effect Receipt` concluída | `IDLE_VERIFIED`, `RECOVERY_FALLBACK` | Somente após confirmação estável o piso anti-rollback monotônico pode ser avançado conforme política assinada. |
| `ROLLBACK_TRIGGERED` | Reversão automática determinística para o último slot `COMMITTED_ACTIVE` saudável após falha em `BOOT_TRIAL_ACTIVE` | `IDLE_VERIFIED`, `RECOVERY_FALLBACK` | Registra incidente obrigatório em `Arkhe Evidence`; se o slot anterior também falhar, transita para `RECOVERY_FALLBACK`. |
| `RECOVERY_FALLBACK` | Entrada isolada em `ARKHE-RECOVERY` independente de `P8 AGI.go` para executar reconciliação `AOS-RECOVERY-001` (`R0–R8`) | `IDLE_VERIFIED`, `UPDATE_BLOCKED` | Mapeia para estado `RECOVERY` de `AOS-RECOVERY-001`; falha crítica impõe `HALTED`. |
| `UPDATE_BLOCKED` | Estado *fail-closed* de recusa de atualização por violação de assinatura, downgrade, expiração, corrupção ou política | `IDLE_VERIFIED`, `RECOVERY_FALLBACK` | Mantém sistema no último slot íntegro verificado; exige novo artefato autenticado ou intervenção auditada. |
<!-- END: AL-UPD-AB-STATES -->

### 3.3 Política Anti-Rollback, Custódia de Chaves e Convergência com `EDGE`

1. **Validade Temporal e Monotonicidade (`AL-I12`):**
   - Índices `InRelease` / manifestos de atualização devem respeitar `Valid-Until` (`<= 14 dias` para `stable` e `<= 7 dias` para `stable-security`), bloqueando ataques de *freeze* e *replay*.
   - A versão candidata deve satisfazer monotonicidade estrita (`v_nova >= v_instalada` e `svn_novo >= svn_piso`).
   - O piso anti-rollback (`SVN` em TPM NV quando disponível; `ANTI_ROLLBACK=PLATFORM_DEPENDENT`) **somente** pode ser incrementado após transição confirmada para `COMMITTED_ACTIVE`, evitando inutilizar o slot anterior durante `BOOT_TRIAL_ACTIVE`.
2. **Vínculo *Read-Only* à Transição Pós-Quântica (`AOS-PQC-TRANSITION-POLICY-v0.1`):**
   - As chaves `ARKHE-REPOSITORY-KEY` (atualizações/repositório) e `ARKHE-RECOVERY-SIGNING-KEY` (mídia e partição `ARKHE-RECOVERY`) vinculam-se em modo *read-only* a `docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.md`, preservando `KEY_CEREMONY=NOT_EXECUTED`, `IMPLEMENTATION=NOT_AUTHORIZED` e `FREEZE=NOT_AUTHORIZED`.
3. **Convergência Obrigatória com a Variante `EDGE` (`Yocto/OpenEmbedded`):**
   - Embora as variantes `DESKTOP` e `SERVER` utilizem `Ubuntu 26.04 LTS` com `.deb` (`APT/DPKG`) via `packages.arkhe.computer` e a variante `EDGE` utilize exclusivamente imagens imutáveis construídas via **`Yocto/OpenEmbedded`**, **ambas as trilhas obedecem integralmente à mesma máquina de estados A/B (`SLOT_A`/`SLOT_B`), ao teto `max_boot_attempts <= 3`, à exigência de `dm-verity`, ao anti-rollback monotônico e à independência de `ARKHE-RECOVERY` sem `AGI.go`** definidos neste contrato (`AL-UPD-I03`).
   - A variante futura `WSL` (`ARKHE-LINUX WSL`) não possui partições A/B bare-metal gerenciadas por firmware UEFI e segue as fronteiras de atualização em userspace delimitadas em `ARKHE-LINUX-VARIANTS-EDGE-WSL-CONTRACT-v0.1.md`.

---

## 4. Recuperação Independente de `P8 AGI.go` e Paridade *Read-Only* com `AOS-RECOVERY-001` (`AL-SUB-09`, `AL-B08`, `AL-B09`)

Este contrato consome em modo estritamente *read-only* (`READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS`) o schema fechado **`docs/contracts/AOS-RECOVERY-001.schema.json`** (`contract_id = "AOS-RECOVERY-001"`, `schema_version = "1.0.0"`).

### 4.1 Payloads Canônicos, Estados do OS e Regras de Reconciliação

1. **Os 4 Payloads Fechados (`additionalProperties: false`):**
   - `RecoveryRequest` (exige `dispatch_freeze_confirmed = true` como pré-condição `R0`, `recovery_nonce` anti-replay de no mínimo 16 bytes em hex e `source_os_state` exclusivamente em `{ROOT_VALIDATING, DEGRADED, CONTAINMENT, RECOVERY}`).
   - `ReconciliationEntry` (exige `blind_retry_attempted = false`, `idempotency_mode` em `{IDEMPOTENT_NATIVE, IDEMPOTENT_KEYED, NON_IDEMPOTENT, UNKNOWN_FAIL_CLOSED}`, `completion_criteria_met` e `failure_criteria_met`).
   - `RecoveryReport` (exige execução completa dos 9 estágios `R0–R8`, registro explícito de `wal_tail_truncated` sem degradação silenciosa e `safe_recovery_proven`).
   - `SystemTransitionReceipt` (registra transições válidas na matriz fechada dos 15 estados do OS: `POWERED_OFF`, `FIRMWARE_INITIALIZING`, `BOOT_VALIDATING`, `BOOT_BLOCKED`, `KERNEL_INITIALIZING`, `INITRAMFS_ACTIVE`, `ROOT_VALIDATING`, `TRUST_INITIALIZING`, `SYSTEM_STARTING`, `OPERATIONAL`, `DEGRADED`, `CONTAINMENT`, `RECOVERY`, `SHUTTING_DOWN`, `HALTED`).
2. **Arestas Fechadas de Entrada e Saída de `RECOVERY` (`§13.2`):**
   - Entradas permitidas para `RECOVERY`: exclusivamente a partir de `ROOT_VALIDATING`, `DEGRADED` ou `CONTAINMENT`.
   - Saídas permitidas a partir de `RECOVERY`: exclusivamente para `OPERATIONAL` (quando `safe_recovery_proven = true` e integridade restaurada) ou `HALTED` (modo *fail-closed* quando a recuperação segura não pode ser provada).
3. **Disciplina Epistêmica de Efeitos Pendentes (`AL-I11`):**
   - **Proibição de Retry Cego:** `blind_retry_attempted = false` é invariante absoluto. Operações `NON_IDEMPOTENT` ou `UNKNOWN_FAIL_CLOSED` nunca são reexecutadas automaticamente.
   - **Promoção para `COMPLETED`:** exige satisfação simultânea de todos os **11 critérios `C1–C11`**, `evidence_digest` verificável e **`receiver_ack_only = false`** (`ACKNOWLEDGED != COMPLETED`).
   - **Declaração de `FAILED`:** exige satisfação simultânea de todos os **7 critérios `F1–F7`** e `evidence_digest` verificável (timeout de rede ou socket fechado isolado não satisfaz `F2–F4`).
   - **Preservação de `PARTIAL`:** `PARTIAL != FAILED` é preservado integralmente (`PRESERVE_PARTIAL` ou `REQUIRE_HUMAN_APPROVAL`), nunca colapsado silenciosamente para falha limpa.

### 4.2 Ciclo Determinístico `R0–R8` Executado em `ARKHE-RECOVERY`

<!-- BEGIN: AL-UPD-RECOVERY-STAGES -->
| Estágio | Identificador Canônico (`AOS-RECOVERY-001`) | Responsabilidade Normativa em `ARKHE-LINUX` | Dependência de `P8 AGI.go` |
| --- | --- | --- | --- |
| `R0` | `R0_FREEZE_DISPATCH` | Congelar imediatamente novos despachos de efeitos e atualizações (`dispatch_freeze_confirmed = true`) antes de inspecionar o ledger ou slots A/B. | Nenhuma (`0%`) |
| `R1` | `R1_VALIDATE_LEDGER_CHECKPOINT` | Validar integridade criptográfica do ledger *append-only* (`arkhe-os-wormgraph`, WAL/MMR), checkpoint externo quando exigido e assinatura da mídia/partição `ARKHE-RECOVERY`. | Nenhuma (`0%`) |
| `R2` | `R2_REBUILD_PROJECTION` | Reconstruir projeção determinística de estado do sistema e registrar explicitamente eventual truncamento de cauda do WAL (`wal_tail_truncated`, sem silenciamento). | Nenhuma (`0%`) |
| `R3` | `R3_ENUMERATE_PENDING` | Enumerar todas as operações em estados incertos (`INTENT_DURABLE`, `DISPATCHED`, `ACKNOWLEDGED`, `OUTCOME_PENDING`, `UNCONFIRMED`, `PARTIAL`) e pendências de slot A/B. | Nenhuma (`0%`) |
| `R4` | `R4_QUERY_RECEIVER` | Consultar destinatários externos (quando aplicável e autorizado) com `recovery_nonce` anti-replay; em operação offline, preservar pendências como `UNCONFIRMED` sem retry cego. | Nenhuma (`0%`) |
| `R5` | `R5_EVALUATE_PROFILE` | Avaliar `IdempotencyMode` (`IDEMPOTENT_NATIVE`, `IDEMPOTENT_KEYED`, `NON_IDEMPOTENT`, `UNKNOWN_FAIL_CLOSED`), critérios `C1–C11` e `F1–F7`, e revalidar autoridade/revogação. | Nenhuma (`0%`) |
| `R6` | `R6_DECIDE_RECONCILIATION` | Emitir decisão determinística (`PROMOTE_COMPLETED`, `MARK_FAILED`, `REMAIN_UNCONFIRMED`, `PRESERVE_PARTIAL`, `CONTAIN`, `CANCEL_BEFORE_DISPATCH`, `REQUIRE_HUMAN_APPROVAL`). | Nenhuma (`0%`) |
| `R7` | `R7_RECORD_EVENTS` | Registrar cada `ReconciliationEntry` e o `RecoveryReport` encadeados em `Arkhe Evidence` com `verifier_identity != executor_identity`. | Nenhuma (`0%`) |
| `R8` | `R8_RELEASE_OR_HALT` | Emitir `SystemTransitionReceipt` liberando retorno para `OPERATIONAL` no último slot íntegro ou encerrando em `HALTED` se `safe_recovery_proven = false`. | Nenhuma (`0%`) |
<!-- END: AL-UPD-RECOVERY-STAGES -->

### 4.3 Vínculo *Read-Only* com `ASFC-v0.1` (`EFFECT_STATE_UNKNOWN => QUARANTINE_OR_RECONCILE` e `FENCING != ROLLBACK`)

Em complemento estritamente *read-only* (`READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS`, `gate_g0_mutation_allowed = false`) ao contrato fechado **`ASFC-v0.1`** (`docs/contracts/ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json`, `$id`: `https://arkhe.computer/schemas/aos/v0.1/ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json`, Delta `RA-01.2`), a recuperação e a máquina de estados A/B de `ARKHE-LINUX` impõem:

1. **Quarentena e Reconciliação em Efeito Desconhecido (`ASFC-I08`, `ASFC-I11`):**
   - A regra literal **`EFFECT_STATE_UNKNOWN => QUARANTINE_OR_RECONCILE`** vigora em todo o ciclo `R0–R8` e em falhas de atualização ou reboot: qualquer efeito externo em estado `EFFECT_STATE_UNKNOWN` entra obrigatoriamente em `QUARANTINE_OR_RECONCILE`, mantendo `automatic_retry_allowed = false` e `blind_retry_prohibited = true` (em paridade com `blind_retry_attempted = false` em `AOS-RECOVERY-001`).
2. **Separação Estrita entre Fencing de Efeitos e Rollback A/B (`ASFC-I09`, `ASFC-I10`):**
   - A trava semântica literal **`FENCING != ROLLBACK`** (`fencing_is_rollback = false`) distingue sem ambiguidade o rollback de imagem A/B do sistema operacional (`ROLLBACK_TRIGGERED` entre `SLOT_A`/`SLOT_B` após falha de boot ou saúde) do `ExecutionFence` no recurso alvo (`TOKEN_GENERATION < TARGET_MAX_GENERATION => REJECT` e `ACCEPTED_GENERATION(n+1) > ACCEPTED_GENERATION(n)`).
   - O rollback A/B reverte exclusivamente o `rootfs`/slot de sistema operacional e **não** desfaz efeitos externos já despachados ou em `EFFECT_STATE_UNKNOWN`; reciprocamente, o `ExecutionFence` bloqueia tokens de geração obsoleta no recurso alvo sem jamais constituir rollback transacional de efeitos confirmados ou desconhecidos.
3. **Preservação das Travas Epistêmicas de `ASFC-v0.1`:**
   - Este vínculo *read-only* preserva integralmente `epistemic_status = SPECIFIED_DRAFT`, `CROSS_CONTRACT_SEMANTIC_CONSISTENCY=NOT_ESTABLISHED`, `FORMAL_VERIFICATION=NOT_PERFORMED`, `IMPLEMENTATION=NOT_AUTHORIZED` e `FREEZE=NOT_AUTHORIZED`, sem alterar `AOS-RECOVERY-001.schema.json` nem `ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json`.

---

## 5. Critérios de Verificação (`AL-UPD-T001..AL-UPD-T012`), Bloqueios e Referências *Read-Only*

### 5.1 Matriz de Critérios de Verificação (Todos Obrigatoriamente `NOT_RUN`)

Todos os critérios abaixo permanecem obrigatoriamente em **`NOT_RUN`** enquanto `TESTS=NOT_RUN` e `IMPLEMENTATION=NOT_AUTHORIZED` vigorarem:

<!-- BEGIN: AL-UPD-VERIFICATION-CRITERIA -->
| ID | Categoria | Critério Normativo de Verificação (*Fail-Closed*) | Evidência Exigida | Status |
| --- | --- | --- | --- | --- |
| `AL-UPD-T001` | Assinatura (`AL-I08`) | Rejeitar artefato ou manifesto de atualização sem assinatura válida ou assinado por chave revogada | Log de transição para `UPDATE_BLOCKED` sem alteração do slot ativo | `NOT_RUN` |
| `AL-UPD-T002` | Anti-Freeze (`AL-I12`) | Rejeitar manifesto de atualização com `Valid-Until` expirado (`> 14 dias` `stable` ou `> 7 dias` `stable-security`) | Evidência de recusa determinística (`UPDATE_BLOCKED`) | `NOT_RUN` |
| `AL-UPD-T003` | Anti-Downgrade (`AL-I12`) | Bloquear atualização com `v_nova < v_instalada` ou `svn_novo < svn_piso` antes de `PENDING_REBOOT_TRIAL` | Log de bloqueio *fail-closed* mantendo piso e slot ativo inalterados | `NOT_RUN` |
| `AL-UPD-T004` | Atomicidade A/B (`AL-UPD-I01`) | Simular corte abrupto de energia durante gravação no slot inativo e confirmar boot íntegro no slot ativo anterior | Registro de boot íntegro no slot ativo + `dm-verity` válido | `NOT_RUN` |
| `AL-UPD-T005` | Integridade `dm-verity` (`AL-I01`) | Corromper 1 bit no `rootfs` do slot candidato e confirmar bloqueio em `BOOT_VALIDATING` com `ROLLBACK_TRIGGERED` | Log de falha de hash `dm-verity` e reversão ao slot saudável | `NOT_RUN` |
| `AL-UPD-T006` | Rollback Automático (`AL-UPD-I02`) | Induzir falha de saúde em `BOOT_TRIAL_ACTIVE` por `max_boot_attempts <= 3` e confirmar retorno automático ao último `COMMITTED_ACTIVE` | Trilha de tentativas e `Effect Receipt` de rollback | `NOT_RUN` |
| `AL-UPD-T007` | Piso Anti-Rollback (`AL-I12`) | Confirmar que o contador anti-rollback não avança em `PENDING_REBOOT_TRIAL` nem em `BOOT_TRIAL_ACTIVE`, avançando apenas após `COMMITTED_ACTIVE` | Leitura comparativa de contador/SVN antes e depois de confirmação | `NOT_RUN` |
| `AL-UPD-T008` | Independência AGI (`AL-I10`) | Remover ou colocar em quarentena `P8 AGI.go` (`AGI.go Runtime`) e executar boot de `ARKHE-RECOVERY` + ciclo `R0–R8` completo | `RecoveryReport` válido conforme `AOS-RECOVERY-001.schema.json` sem `AGI.go` | `NOT_RUN` |
| `AL-UPD-T009` | Zero Retry Cego (`AL-I11`) | Injetar efeito pendente `NON_IDEMPOTENT` e `UNKNOWN_FAIL_CLOSED` durante recuperação e validar `blind_retry_attempted = false` | `ReconciliationEntry` validado contra `AOS-RECOVERY-001.schema.json` | `NOT_RUN` |
| `AL-UPD-T010` | Critérios `C1–C11` e `F1–F7` (`AL-I11`) | Rejeitar promoção `UNCONFIRMED -> COMPLETED` com `receiver_ack_only = true` e rejeitar `FAILED` apenas por timeout | Validação negativa contra `AOS-RECOVERY-001.schema.json` e preservação de `PARTIAL != FAILED` | `NOT_RUN` |
| `AL-UPD-T011` | Transições de Estado (`AL-UPD-I04`) | Rejeitar transição ilegal para `RECOVERY` a partir de estado não permitido e validar `RECOVERY -> {OPERATIONAL, HALTED}` | `SystemTransitionReceipt` testado contra matriz `§13.2` | `NOT_RUN` |
| `AL-UPD-T012` | Convergência `EDGE` (`AL-UPD-I03`) | Confirmar que imagem imutável `Yocto/OpenEmbedded` da variante `EDGE` cumpre integralmente a máquina A/B, `dm-verity` e rollback deste contrato | Relatório de paridade cruzada com `ARKHE-LINUX-VARIANTS-EDGE-WSL-CONTRACT-v0.1` | `NOT_RUN` |
<!-- END: AL-UPD-VERIFICATION-CRITERIA -->

### 5.2 Bloqueios Vinculados (Todos Obrigatoriamente `BLOCKED`)

<!-- BEGIN: AL-UPD-BLOCKERS -->
| ID Bloqueio | Escopo Normativo | Travas Vinculadas | Critério Objetivo de Fechamento | Status |
| --- | --- | --- | --- | --- |
| `AL-B08` | Mecanismo de atualização assinada, anti-downgrade, rollback automático e `ARKHE-RECOVERY` sem dependência da AGI (além da fronteira `WSL` em contrato dedicado) | `UPDATE_PIPELINE=NOT_IMPLEMENTED`, `RECOVERY=NOT_IMPLEMENTED`, `IMPLEMENTATION=NOT_AUTHORIZED` | Demonstrar `AL-UPD-T001..AL-UPD-T008` com evidência reproduzível e fechar fronteira `WSL`. | `BLOCKED` |
| `AL-B09` | Isolamento de `AGI.go Runtime` e máquina de estados A/B verificados empiricamente sob `AOS-RECOVERY-001` | `AB_STATE_MACHINE=SPECIFIED_DRAFT`, `TESTS=NOT_RUN`, `IMPLEMENTATION=NOT_AUTHORIZED` | Executar testes adversariais comprovando `AL-UPD-T004..AL-UPD-T012` com `P8 AGI.go` ausente ou em quarentena. | `BLOCKED` |
| `AL-B10` | Homologação independente de segurança e reprodução (`G11–G12`) | `SECURITY_HOMOLOGATION=NOT_ESTABLISHED`, `HOMOLOGATION=NOT_ESTABLISHED`, `FREEZE=NOT_AUTHORIZED` | Concluir auditoria independente com `verifier_identity != executor_identity` e relatório offline conforme `AOS-HOMOLOGATION-PACKAGE-v0.1`. | `BLOCKED` |
<!-- END: AL-UPD-BLOCKERS -->

### 5.3 Referências Normativas *Read-Only*

| Identificador | Caminho Canônico (*Read-Only*) | Papel Normativo neste Contrato | Trava Preservada |
| --- | --- | --- | --- |
| `ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1` | `docs/contracts/ARKHE-LINUX-DISTRIBUTION-ARCHITECTURE-v0.1.md` | Arquitetura raiz (`P1–P10`, `AL-SUB-08`, `AL-SUB-09`, `AL-I01..AL-I12`, `AL-B08..AL-B10`). | `IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED` |
| `AOS-RECOVERY-001` | `docs/contracts/AOS-RECOVERY-001.schema.json` | Schema fechado Draft 2020-12 dos 4 payloads, estágios `R0–R8`, `IdempotencyMode`, `C1–C11`, `F1–F7` e matriz de 15 estados do OS. | `READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS` |
| `ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1` | `docs/contracts/ARKHE-LINUX-BOOT-INTEGRITY-CONTRACT-v0.1.md` | Cadeia UKI, `BOOT_VALIDATING`/`BOOT_BLOCKED`, `ARKHE-RECOVERY-SIGNING-KEY` e `recovery_key_off_volume = true`. | `BOOT_CHAIN=NOT_IMPLEMENTED`, `RECOVERY=NOT_IMPLEMENTED` |
| `ARKHE-LINUX-PACKAGING-AND-SUPPLY-CHAIN-CONTRACT-v0.1` | `docs/contracts/ARKHE-LINUX-PACKAGING-AND-SUPPLY-CHAIN-CONTRACT-v0.1.md` | Empacotamento `.deb` (`APT/DPKG`), `packages.arkhe.computer`, `Valid-Until`, SBOM (`SPDX`/`CycloneDX`) e proveniência assinada. | `BUILD_PIPELINE=NOT_IMPLEMENTED`, `SBOM=NOT_GENERATED` |
| `AOS-PQC-TRANSITION-POLICY-v0.1` | `docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.md` | Política pós-quântica *read-only* aplicada a `ARKHE-REPOSITORY-KEY` e `ARKHE-RECOVERY-SIGNING-KEY`. | `KEY_CEREMONY=NOT_EXECUTED`, `FREEZE=NOT_AUTHORIZED` |
| `ASFC-v0.1` | `docs/contracts/ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json` | Contrato fechado *read-only* (Delta `RA-01.2`) impondo `EFFECT_STATE_UNKNOWN => QUARANTINE_OR_RECONCILE` sem retry automático/cego e `FENCING != ROLLBACK` (`ExecutionFence` distinto de rollback A/B). | `CROSS_CONTRACT_SEMANTIC_CONSISTENCY=NOT_ESTABLISHED`, `FORMAL_VERIFICATION=NOT_PERFORMED`, `IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED` |
