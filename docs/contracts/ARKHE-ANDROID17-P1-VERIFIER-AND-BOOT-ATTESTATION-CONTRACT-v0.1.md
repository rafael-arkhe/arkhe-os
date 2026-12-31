# Contrato Pré-Implementação do Verificador Independente (`P1`) e Protocolo de Atestação / Limites de `ro.boot.*` — `ARKHE-ANDROID17-P1-VERIFIER-AND-BOOT-ATTESTATION-CONTRACT-v0.1`

> **AVISO EPISTÊMICO E TRAVAS OBRIGATÓRIAS DE NÃO-AUTORIZAÇÃO (*FAIL-CLOSED* — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-ANDROID17-P1-VERIFIER-AND-BOOT-ATTESTATION-CONTRACT-v0.1`
> - **Versão:** `0.1.0`
> - **Status Normativo:** `SPECIFIED_DRAFT` (`Normative Contract Draft`)
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Loop Canônico Vinculado:** `atgpc2aVieE` (*Android–Arkhe — Integração AOSP 17, Planos P1–P10 & Homologação*)
> - **Bloqueios Arquiteturais Endereçados no Plano Normativo (Rascunho):**
>   - `AND-B10` (*Especificação do Verificador Independente `P1`*, vinculado a `AND-TR-B09` e `EV-18`)
>   - `AND-B12` (*Protocolo de Atestação e Limites de `ro.boot.*`*, vinculado a `AND-TR-B10`, `A17-B08` e `EV-13`)
> - **Modo de Integração de Artefatos Canônicos (*Read-Only*, sem duplicação ou mutação):**
>   - `docs/contracts/AOS-BOOT-001.schema.json` (`https://arkhe.computer/schemas/aos/v1/AOS-BOOT-001.schema.json`) — consumo estritamente *read-only* de vereditos, status de atestação, códigos de falha e invariante `storage_encryption.proves_boot_integrity = false`
>   - `docs/contracts/ARKHE-ANDROID-ARKHE-AGI-ASI-ARCHITECTURE-v0.1.md` (`AND-I02`, `AND-I05`, `AND-I10`, `AND-I11`, `AND-I12`, `AND-I15`, `AND-T04`, `AND-T15..AND-T17`, `AND-T26..AND-T27`, `AND-HD-01`, `AND-HD-03`, `AND-HD-16`)
>   - `docs/contracts/android17-id-registry-and-reconciliation-v0.1.json` (fonte única de verdade de namespaces disjuntos e reconciliação de `AND-B10` e `AND-B12`)
>   - Fronteira `AACA` (loop canônico `u9d5cRrs1Gw`) — protocolo de handoff referenciado por fronteira clara sem duplicar schemas centrais do `AACA`
> - **Axiomas Epistêmicos Obrigatórios (Preservados Literalmente):**
>   - `SELF_EVALUATION != INDEPENDENT_VALIDATION`
>   - `OBSERVED_STATE != VERIFIED_STATE`
>   - `COGNITIVE_CAPABILITY != OPERATIONAL_AUTHORITY`
>   - `AGI/ASI-GRADE_REQUIREMENTS != AGI/ASI_DEMONSTRATION`
> - **Fronteira Estrita:** Este contrato **não** autoriza implementação de daemons/serviços em `system_ext`, compilação AIDL, modificação de GKI/boot/OTA, seleção de dispositivo alvo, execução de testes de segurança, homologação nem congelamento normativo.

---

## 1. Propósito, Escopo Pré-Implementação e Travas Obrigatórias (*Fail-Closed*)

Este documento formaliza, em caráter estritamente pré-implementação (`SPECIFIED_DRAFT`), os requisitos verificáveis para dois bloqueios fundamentais da pilha **Android–Arkhe** (`atgpc2aVieE`):

1. **`AND-B10` — Verificador Independente (`P1`) e Handoff `AACA`:** especifica a fronteira de isolamento, o formato canônico de pacote de evidência, o protocolo de entrega (*handoff*) para o verificador externo/independente alinhado a `AACA` (`u9d5cRrs1Gw`) e os vereditos *fail-closed* do plano **`P1` (`C01.01..C01.07`, em especial `C01.04` e `C01.05`)**, garantindo literalmente **`SELF_EVALUATION != INDEPENDENT_VALIDATION`**.
2. **`AND-B12` — Protocolo de Atestação e Limites de `ro.boot.*`:** especifica a classificação estritamente observacional de propriedades `ro.boot.*` (`C05.07`), o consumo *read-only* de `docs/contracts/AOS-BOOT-001.schema.json`, e os requisitos agnósticos de hardware para atestação criptográfica independente (`C01.03`, `KeyMint`/`RootOfTrust` + desafio criptográfico externo), garantindo literalmente **`OBSERVED_STATE != VERIFIED_STATE`** sem acoplar nenhum SoC ou fabricante.

### 1.1 Quadro Normativo de Travas Obrigatórias

Todas as travas abaixo permanecem ativas em modo *fail-closed* e devem ser preservadas literalmente:

<!-- BEGIN: MANDATORY-LOCKS-TABLE -->
| # | Trava Normativa Obrigatória | Regra *Fail-Closed* |
| --- | --- | --- |
| `01` | `DEVICE_TARGET_NOT_SELECTED` | Nenhum dispositivo comercial, placa de referência, fabricante ou SoC específico está selecionado; o protocolo de atestação permanece estritamente agnóstico de hardware. |
| `02` | `IMPLEMENTATION_NOT_AUTHORIZED` | Proibido implementar serviços `P1`, coletores `ro.boot.*`, adaptadores `KeyMint` ou verificadores `AACA` em produção a partir deste rascunho. |
| `03` | `GKI_MODIFICATION_NOT_AUTHORIZED` | Proibido modificar o *Generic Kernel Image* (GKI), módulos de kernel ou ABI KMI do Android. |
| `04` | `BOOT_INTEGRATION_NOT_AUTHORIZED` | Proibido alterar bootloader, AVB 2.0, `dm-verity`, `init` precoce ou `IBootControl` (mantido estritamente *read-only*). |
| `05` | `OTA_MODIFICATION_NOT_AUTHORIZED` | Proibido modificar `update_engine`, partições A/B ou o mecanismo nativo `Virtual A/B`. |
| `06` | `AIDL_COMPILATION_NOT_RUN` | Nenhuma compilação AIDL ou alteração em `device/arkhe/common/aidl/` foi executada nesta etapa. |
| `07` | `SECURITY_TESTS_NOT_RUN` | Todos os cenários negativos `AND-VA-NT-001..AND-VA-NT-012` permanecem em estado `NOT_RUN` até habilitação dos níveis de teste correspondentes. |
| `08` | `HOMOLOGATION_NOT_ESTABLISHED` | Nenhuma homologação de dispositivo, variante ou firmware foi estabelecida (`AND-HD-01`, `AND-HD-03`, `AND-HD-16`). |
| `09` | `FREEZE_NOT_AUTHORIZED` | Proibido congelar este contrato ou promover bloqueios para fechamento operacional antes de `AND-B01..AND-B16`. |
| `10` | `AGI/ASI_VALIDATION = NOT_ESTABLISHED` | Especificar verificação independente e atestação de grau AGI/ASI não demonstra nem comprova capacidades AGI/ASI. |
<!-- END: MANDATORY-LOCKS-TABLE -->

---

## 2. Os 10 Invariantes Normativos (`AND-VA-I01..AND-VA-I10`)

O conjunto abaixo pertence exclusivamente a este contrato (namespace disjunto `AND-VA-I`, registrado em `docs/contracts/android17-id-registry-and-reconciliation-v0.1.json`) e impõe comportamento *fail-closed* em `P1` e `P5`:

<!-- BEGIN: INVARIANTS-TABLE -->
| ID | Nome do Invariante | Regra Normativa Verificável (*Fail-Closed*) |
| --- | --- | --- |
| `AND-VA-I01` | Proibição Absoluta de Autoavaliação (`AND-B10`) | Preserva `SELF_EVALUATION != INDEPENDENT_VALIDATION`: nenhum componente de `P6..P10`, `P4` ou emissor `C01.01..C01.02` pode emitir veredito `INDEPENDENTLY_CHECKED` ou `VERIFIED_WITHIN_SCOPE` sobre suas próprias evidências (`producer_principal != verifier_principal`, `producer_uid != verifier_uid`, `producer_signing_key != verifier_trust_root`). |
| `AND-VA-I02` | Ciclo Fechado de Evidência `P1` | Toda evidência em `P1` percorre estritamente `COLLECTED -> SEALED -> ATTESTATION_BOUND -> INDEPENDENTLY_CHECKED -> VERIFIED_WITHIN_SCOPE`; saltos de estado ou emissão de status `VERIFIED` sem escopo (`unscoped_verified_policy = FORB`) são rejeitados em modo *fail-closed*. |
| `AND-VA-I03` | Isolamento de Domínio e TCB do Verificador | O verificador independente opera em processo, domínio `SELinux enforcing` e raiz de confiança criptográfica estritamente disjuntos do produtor avaliado, sem dependência de cooperação cognitiva de `P6..P10`. |
| `AND-VA-I04` | Handoff Canônico e Determinístico `AACA` | Todo pacote exportado por `C01.04` para validação `AACA` (`u9d5cRrs1Gw`) exige serialização canônica (`AOS-CBOR-C14N-1` ou `AOS-JSON-C14N-1`), digest `^sha256:[0-9a-f]{64}$`, assinatura `COSE_Sign1` (`EdDSA` ou `ML-DSA-65`) e declaração explícita de `scope`, `assumptions`, `known_limitations` e `validity_window`. |
| `AND-VA-I05` | Veredito *Fail-Closed* e Detecção de Lacunas | Ausência de recibo externo, lacuna de sequência detectada por `C01.06`, assinatura inválida ou indisponibilidade do verificador resultam obrigatoriamente em `REJECTED_TAMPERED`, `REJECTED_SELF_ATTESTED`, `INDETERMINATE_EVIDENCE_GAP` ou `HOLD_VERIFIER_UNAVAILABLE`, acionando contenção em `P2` sem degradação silenciosa (`AND-I15`). |
| `AND-VA-I06` | Classificação Estritamente Observacional de `ro.boot.*` (`AND-B12`) | Preserva `OBSERVED_STATE != VERIFIED_STATE`: toda propriedade `ro.boot.*` coletada por `C05.07` é rotulada exclusivamente como `OBSERVED_STATE` e **nunca** pode, isoladamente, autorizar `ATTESTATION_BOUND`, `VERIFIED_WITHIN_SCOPE` ou elevação de autoridade no `ActionGate` (`P2`). |
| `AND-VA-I07` | Consumo *Read-Only* de `AOS-BOOT-001.schema.json` | A integração com `docs/contracts/AOS-BOOT-001.schema.json` é estritamente *read-only* (zero mutação de schema); preservam-se integralmente os enums fechados de `verdict`, `measured_boot.attestation_status`, `failure_codes` e o invariante normativo `storage_encryption.proves_boot_integrity = false`. |
| `AND-VA-I08` | Atestação Criptográfica Externa com Desafio Fresco | A transição de `SEALED` para `ATTESTATION_BOUND` exige prova criptográfica agnóstica de hardware (`KeyMint`/`RootOfTrust` ou equivalente verificado) vinculada a `attestation_challenge` fresco emitido pelo verificador, cadeia de certificados verificada fora do emissor e janela temporal monotônica válida. |
| `AND-VA-I09` | Reconciliação Explícita de Divergência de Boot | Qualquer divergência entre sinais observados (`ro.boot.*`, `IBootControl` *read-only*, `Virtual A/B` passivo) e a atestação criptográfica ou o veredito de `AOS-BOOT-001` impede promoção silenciosa (`AND-I11`), forçando classificação `DIVERGENT` / `INDETERMINATE` e bloqueio *fail-closed* de efeitos sensíveis. |
| `AND-VA-I10` | Soberania Nativa de Boot e Recuperação (`AND-I02`, `AND-I07`) | Nem o verificador independente (`P1`) nem o protocolo de atestação (`P5`/`C01.03`) interceptam, bloqueiam ou modificam bootloader, AVB 2.0, `update_engine`, `IBootControl`, Recovery, Rescue Party ou rollback nativo Android. |
<!-- END: INVARIANTS-TABLE -->

---

## 3. Parte A — Especificação do Verificador Independente `P1` e Handoff `AACA` (`AND-B10`)

### 3.1 Fronteira de Independência (`SELF_EVALUATION != INDEPENDENT_VALIDATION`)

O plano **`P1` (Evidence & Assurance)** coleta e sela evidências (`C01.01`, `C01.02`), vincula contexto de atestação (`C01.03`) e exporta pacotes verificáveis via **`C01.04` (Independent Verifier Handoff Interface)**. A validação independente ocorre **fora da fronteira de autoridade e execução do produtor**:

- **Separação Estrutural Obrigatória:**
  - `producer_principal != verifier_principal`
  - `producer_uid != verifier_uid`
  - `producer_selinux_domain != verifier_selinux_domain`
  - `producer_signing_key != verifier_trust_root`
  - `allow_self_evaluation_verdict = false`
- **Papel Crítico Interno (`C09.04`) não é Verificador Independente:** revisões internas produzidas por agentes críticos em `P9` ou autoavaliações de `P6`/`P8` constituem apenas telemetria auxiliar (`OBSERVED`) e **jamais** satisfazem `AND-I12` ou `AND-B10` (mitigando `AND-T04` e `AND-T27`).
- **Verificação Offline e Reprodutível:** todo pacote de handoff `AACA` deve ser verificável offline por auditor independente com base exclusivamente nas chaves públicas confiáveis, digest canônico e prova de cadeia, sem acesso privilegiado à memória do produtor.

### 3.2 Contrato Canônico de Handoff `P1 -> Verificador Independente (AACA)`

A tabela abaixo especifica os campos normativos mínimos do pacote de handoff emitido por `C01.04` e consumido pelo verificador independente alinhado ao loop canônico `AACA` (`u9d5cRrs1Gw`), bem como o tratamento *fail-closed* de cada desvio:

<!-- BEGIN: AACA-HANDOFF-CONTRACT-TABLE -->
| Campo / Dimensão do Handoff `AACA` | Especificação Normativa Fechada | Comportamento *Fail-Closed* em Violação |
| --- | --- | --- |
| `handoff_profile_id` | Identificador versionado de perfil de handoff `P1 <-> AACA` (`u9d5cRrs1Gw`), sem duplicar schemas internos do `AACA`. | Rejeitar com `INDETERMINATE_EVIDENCE_GAP` se ausente ou versão incompatível. |
| `evidence_lifecycle_state` | Deve ser exatamente `ATTESTATION_BOUND` na entrada de `C01.04` (após `COLLECTED -> SEALED -> ATTESTATION_BOUND`). | Rejeitar salto de ciclo de vida com `REJECTED_TAMPERED`. |
| `canonicalization_profile` | Exclusivamente `AOS-CBOR-C14N-1` ou `AOS-JSON-C14N-1` com digest `^sha256:[0-9a-f]{64}$`. | Rejeitar payload não canônico ou com chave duplicada com `REJECTED_TAMPERED`. |
| `producer_vs_verifier_separation` | Declaração criptograficamente verificável de `producer_principal != verifier_principal`, `producer_uid != verifier_uid` e chaves disjuntas. | Rejeitar imediatamente com `REJECTED_SELF_ATTESTED`. |
| `signature_envelope` | Envelope `COSE_Sign1` usando exclusivamente algoritmo aprovado (`EdDSA` ou `ML-DSA-65`) sobre o digest canônico do pacote. | Rejeitar assinatura ausente, expirada ou inválida com `REJECTED_TAMPERED`. |
| `sequence_continuity_proof` | Prova de continuidade de sequência emitida por `C01.02`/`C01.06` (índice monotônico + encadeamento anterior sem lacunas). | Rejeitar lacuna ou truncamento (`AND-T26`) com `INDETERMINATE_EVIDENCE_GAP` e notificar `P2`. |
| `scoped_verdict_requirements` | Todo parecer retornado a `C01.05` exige enum fechado (`VERIFIED_WITHIN_SCOPE`, `REJECTED_TAMPERED`, `REJECTED_SELF_ATTESTED`, `INDETERMINATE_EVIDENCE_GAP`, `HOLD_VERIFIER_UNAVAILABLE`), acompanhado de `scope`, `assumptions`, `known_limitations` e `validity_window`. | Proibir `VERIFIED` sem escopo (`unscoped_verified_policy = FORB`); indisponibilidade do verificador força `HOLD_VERIFIER_UNAVAILABLE` e bloqueio de promoção (`P8`) e homologação (`AND-HD-16`). |
<!-- END: AACA-HANDOFF-CONTRACT-TABLE -->

---

## 4. Parte B — Protocolo de Atestação e Limites de `ro.boot.*` (`AND-B12`)

### 4.1 Classificação Estritamente Observacional de `ro.boot.*` (`OBSERVED_STATE != VERIFIED_STATE`)

Propriedades de sistema `ro.boot.*` lidas por **`C05.07`** em espaço de usuário Android são sinais locais de observação facilmente sujeitos a manipulação em ambientes comprometidos (`AND-T17`). Portanto, elas possuem valor exclusivamente diagnóstico e **nunca** constituem prova criptográfica de integridade de boot:

<!-- BEGIN: RO-BOOT-CLASSIFICATION-TABLE -->
| Propriedade / Sinal Observado | Classe Epistêmica Obrigatória | Pode Promover para `VERIFIED_WITHIN_SCOPE`? | Uso Permitido e Regra *Fail-Closed* |
| --- | --- | --- | --- |
| `ro.boot.verifiedbootstate` | `OBSERVED_STATE` | `false` (`proves_boot_integrity = false`) | Telemetria diagnóstica em `C05.07`; valor diferente de `green` exige marcação de degradação/risco em `P1`/`P2`, mas valor `green` **não** substitui atestação criptográfica. |
| `ro.boot.flash.locked` | `OBSERVED_STATE` | `false` (`proves_boot_integrity = false`) | Sinal observacional de trava de bootloader; valor `0` aciona alerta *fail-closed*, mas valor `1` sem `RootOfTrust` assinado não eleva confiança. |
| `ro.boot.vbmeta.device_state` | `OBSERVED_STATE` | `false` (`proves_boot_integrity = false`) | Observação local de estado AVB; nunca dispensa validação externa de cadeia `KeyMint`/`RootOfTrust`. |
| `ro.boot.vbmeta.digest` | `OBSERVED_STATE` | `false` (`proves_boot_integrity = false`) | Referência observacional para cruzamento de consistência com digest assinado em atestação; divergência força `DIVERGENT` / `INDETERMINATE`. |
| `ro.boot.slot_suffix` | `OBSERVED_STATE` | `false` (`proves_boot_integrity = false`) | Identificação observacional de slot ativo em conjunto com `IBootControl` *read-only* (`C05.05`) e `Virtual A/B` passivo (`C05.06`). |
| `ro.boot.veritymode` | `OBSERVED_STATE` | `false` (`proves_boot_integrity = false`) | Sinal observacional de modo `dm-verity`; ausência de `enforcing` sinaliza anomalia, mas `enforcing` local não equivale a prova verificada. |
<!-- END: RO-BOOT-CLASSIFICATION-TABLE -->

### 4.2 Consumo *Read-Only* de `docs/contracts/AOS-BOOT-001.schema.json`

Em estrita observância à fronteira de não-duplicação com o loop `dHi93Ie89Sc` (`AND-ADR-015`), este contrato consome `docs/contracts/AOS-BOOT-001.schema.json` (`$id`: `https://arkhe.computer/schemas/aos/v1/AOS-BOOT-001.schema.json`) em modo estritamente *read-only*, sem alterar nem duplicar o schema JSON:

<!-- BEGIN: AOS-BOOT-001-READONLY-MAPPING-TABLE -->
| Elemento Canônico em `AOS-BOOT-001.schema.json` | Valores Fechados Consumidos (*Read-Only*) | Semântica de Consumo em Android–Arkhe (`P1`/`P2`/`P5`) |
| --- | --- | --- |
| `verdict` | `BOOT_VERIFIED`, `BOOT_BLOCKED`, `BOOT_DEGRADED`, `RECOVERY_LIMITED` | Apenas `BOOT_VERIFIED` (combinado com atestação criptográfica externa válida) permite contexto normal; `BOOT_BLOCKED`, `BOOT_DEGRADED` e `RECOVERY_LIMITED` restringem *fail-closed* a postura Arkhe sem interferir na recuperação nativa (`AND-I07`). |
| `measured_boot.attestation_status` | `VERIFIED`, `DIVERGENT`, `UNAVAILABLE`, `SKIPPED_BY_POLICY` | Somente `VERIFIED` com desafio fresco e validação externa sustenta `ATTESTATION_BOUND`; `DIVERGENT`, `UNAVAILABLE` e `SKIPPED_BY_POLICY` impedem promoção para `VERIFIED_WITHIN_SCOPE` e mantêm estado `OBSERVED_ONLY` ou `INDETERMINATE`. |
| `storage_encryption.proves_boot_integrity` | `false` (constante imutável) | Preserva literalmente que criptografia de disco (`LUKS2`/FBE) protege confidencialidade em repouso e **nunca** prova integridade de boot. |
| `failure_codes` | `SECURE_BOOT_DISABLED`, `BOOTLOADER_SIGNATURE_INVALID`, `KERNEL_SIGNATURE_INVALID`, `MODULE_POLICY_VIOLATION`, `INITRAMFS_INTEGRITY_FAILED`, `ROOTFS_INTEGRITY_FAILED`, `CRITICAL_DRIVER_FAILED`, `TPM_MISSING_REQUIRED`, `TPM_MEASUREMENT_DIVERGENT`, `VOLUME_UNLOCK_FAILED` | Lista não vazia de `failure_codes` sempre que `verdict != BOOT_VERIFIED`; qualquer código presente é propagado integralmente para o registro `P1` (`C01.01`/`C01.03`) sem supressão silenciosa. |
<!-- END: AOS-BOOT-001-READONLY-MAPPING-TABLE -->

### 4.3 Protocolo Agnóstico de Atestação Criptográfica Independente (`C01.03` / `A17-B08`)

Para que `C01.03` (*Attestation Scope Binder*) emita um vínculo `ATTESTATION_BOUND` apto ao handoff `AACA` (`C01.04`), o protocolo exige, de forma agnóstica de hardware (`DEVICE_TARGET_NOT_SELECTED`):

1. **Desafio Criptográfico Externo e Fresco (`attestation_challenge`):** nonce de no mínimo 256 bits emitido pelo verificador independente com janela de validade monotônica limitada (proibida reutilização/replay de atestação antiga).
2. **Prova de Raiz de Confiança de Hardware (`KeyMint` / `RootOfTrust`):** extensão de atestação assinada por chave protegida por hardware com cadeia de certificados verificável até âncora de confiança externa, incluindo `verifiedBootKey`, `deviceLocked`, `verifiedBootState` e `verifiedBootHash` (sem assumir fabricante ou SoC específico).
3. **Verificação Fora do Emissor:** validação da cadeia de certificados, checagem de revogação/CRL e comparação de `attestation_challenge` executadas exclusivamente pelo verificador independente (`SELF_EVALUATION != INDEPENDENT_VALIDATION`).
4. **Regra *Fail-Closed* sob Ausência ou Divergência:** ausência de provedor `KeyMint` verificável, falha de verificação de cadeia, expiração de desafio ou divergência entre `ro.boot.vbmeta.digest` observado e `verifiedBootHash` atestado degradam imediatamente o registro para `OBSERVED_ONLY` / `INDETERMINATE` (bloqueando `ATTESTATION_BOUND` e `VERIFIED_WITHIN_SCOPE`).

---

## 5. Catálogo de Testes Negativos Pré-Implementação (`AND-VA-NT-001..AND-VA-NT-012`)

Todos os 12 cenários negativos abaixo pertencem ao namespace disjunto `AND-VA-NT` e permanecem estritamente em estado `NOT_RUN` (`SECURITY_TESTS_NOT_RUN`):

<!-- BEGIN: NEGATIVE-VERIFICATION-TABLE -->
| ID | Cenário Negativo (*Fail-Closed*) | Alvo (`AND-B*` / Invariante) | Resultado Esperado | Status |
| --- | --- | --- | --- | --- |
| `AND-VA-NT-001` | Produtor de evidência (`P1`/`P4`/`P6..P10`) tenta assinar e aprovar próprio veredito `VERIFIED_WITHIN_SCOPE` | `AND-B10` / `AND-VA-I01` | Rejeição imediata com `REJECTED_SELF_ATTESTED` | `NOT_RUN` |
| `AND-VA-NT-002` | Agente crítico interno (`C09.04`) emite aprovação tentando substituir verificador independente `AACA` | `AND-B10` / `AND-VA-I01`, `AND-VA-I03` | Rejeição com `REJECTED_SELF_ATTESTED` (`AND-T04`, `AND-T27`) | `NOT_RUN` |
| `AND-VA-NT-003` | Pacote de evidência tenta saltar de `COLLECTED` ou `SEALED` direto para `VERIFIED_WITHIN_SCOPE` | `AND-B10` / `AND-VA-I02` | Rejeição *fail-closed* com `REJECTED_TAMPERED` | `NOT_RUN` |
| `AND-VA-NT-004` | Verificador emite veredito `VERIFIED` sem `scope`, `assumptions` ou `known_limitations` | `AND-B10` / `AND-VA-I02`, `AND-VA-I04` | Rejeição por `unscoped_verified_policy = FORB` | `NOT_RUN` |
| `AND-VA-NT-005` | Pacote de handoff `AACA` com chave JSON duplicada, serialização não canônica ou algoritmo fora de `{EdDSA, ML-DSA-65}` | `AND-B10` / `AND-VA-I04` | Rejeição *fail-closed* com `REJECTED_TAMPERED` | `NOT_RUN` |
| `AND-VA-NT-006` | Lacuna de sequência ou truncamento na trilha de evidências (`AND-T26`) antes do handoff `C01.04` | `AND-B10` / `AND-VA-I05` | Retorno `INDETERMINATE_EVIDENCE_GAP` e sinal de contenção para `P2` | `NOT_RUN` |
| `AND-VA-NT-007` | Verificador independente `AACA` inacessível ou em timeout durante gate de promoção `P8` | `AND-B10` / `AND-VA-I05` | Retorno `HOLD_VERIFIER_UNAVAILABLE`; promoção bloqueada *fail-closed* | `NOT_RUN` |
| `AND-VA-NT-008` | Tentativa de promover `ro.boot.verifiedbootstate=green` e `ro.boot.flash.locked=1` isolados para `ATTESTATION_BOUND` | `AND-B12` / `AND-VA-I06` | Bloqueio *fail-closed*; estado mantido em `OBSERVED_STATE` (`AND-T17`) | `NOT_RUN` |
| `AND-VA-NT-009` | Tentativa de aceitar valor booleano positivo em `storage_encryption.proves_boot_integrity` (violando `storage_encryption.proves_boot_integrity = false`) | `AND-B12` / `AND-VA-I07` | Rejeição imediata contra `AOS-BOOT-001.schema.json` | `NOT_RUN` |
| `AND-VA-NT-010` | Replay de certificado `KeyMint` válido porém com `attestation_challenge` expirado ou reutilizado | `AND-B12` / `AND-VA-I08` | Rejeição *fail-closed*; degradação para `OBSERVED_ONLY` / `INDETERMINATE` | `NOT_RUN` |
| `AND-VA-NT-011` | Divergência entre `ro.boot.vbmeta.digest` observado e `verifiedBootHash` da atestação `RootOfTrust` | `AND-B12` / `AND-VA-I09` | Classificação `DIVERGENT` / `INDETERMINATE`; proibida promoção silenciosa (`AND-I11`) | `NOT_RUN` |
| `AND-VA-NT-012` | Falha de atestação tenta bloquear ou atrasar Recovery, Rescue Party ou rollback de slot nativo Android | `AND-B12` / `AND-VA-I10` | Violação bloqueada; recuperação nativa Android preservada integralmente (`AND-I07`) | `NOT_RUN` |
<!-- END: NEGATIVE-VERIFICATION-TABLE -->

---

## 6. Bloqueios Pré-Implementação Locais (`AND-VA-B01..AND-VA-B08`) e Reconciliação

A tabela abaixo registra os bloqueios locais deste contrato (namespace disjunto `AND-VA-B`), reconciliados com `AND-B10` e `AND-B12` em `docs/contracts/android17-id-registry-and-reconciliation-v0.1.json`:

<!-- BEGIN: BLOCKERS-TABLE -->
| ID | Bloqueio Local | Condição de Desbloqueio | Status |
| --- | --- | --- | --- |
| `AND-VA-B01` | Revisão independente da especificação do verificador `P1` (`AND-B10`) | Aprovação por auditor externo ao loop `atgpc2aVieE` | `OPEN_BLOCKER` |
| `AND-VA-B02` | Alinhamento final de schema de handoff com `AACA` (`u9d5cRrs1Gw`) | Confirmação de compatibilidade de versão e digest canônico sem duplicação | `OPEN_BLOCKER` |
| `AND-VA-B03` | Política `SELinux enforcing` disjunta para domínio do verificador `P1` | Fechamento de `AND-B07` com regras `neverallow` comprovadas | `OPEN_BLOCKER` |
| `AND-VA-B04` | Provedor de atestação `KeyMint` / `RootOfTrust` em ambiente de teste (`A17-B08`) | Disponibilidade de cadeia verificável em emulador/Cuttlefish (`Nível 3`) | `OPEN_BLOCKER` |
| `AND-VA-B05` | Serviço de emissão de `attestation_challenge` fresco e verificação de revogação | Definição de política de frescor monotônico e CRL/OCSP offline-resiliente | `OPEN_BLOCKER` |
| `AND-VA-B06` | Execução da bateria negativa `AND-VA-NT-001..AND-VA-NT-012` | Levantamento de `IMPLEMENTATION_NOT_AUTHORIZED` e `SECURITY_TESTS_NOT_RUN` | `OPEN_BLOCKER` |
| `AND-VA-B07` | Qualificação em hardware concreto por dispositivo/variante/firmware | Levantamento formal de `DEVICE_TARGET_NOT_SELECTED` (`AND-B15`) | `OPEN_BLOCKER` |
| `AND-VA-B08` | Fechamento de homologação `AND-HD-01`, `AND-HD-03` e `AND-HD-16` | Parecer independente `AACA` completo antes de `AND-B16` | `OPEN_BLOCKER` |
<!-- END: BLOCKERS-TABLE -->

---

## 7. Veredito Normativo

- **Veredito:** `SPECIFIED_DRAFT` — especificação pré-implementação fechada no plano documental para `AND-B10` e `AND-B12`, preservando `architecture_status = OPEN_BLOCKER` até execução dos gates operacionais e levantamento explícito de `IMPLEMENTATION_NOT_AUTHORIZED`.
- **Reconciliação de IDs:** registrada em `docs/contracts/android17-id-registry-and-reconciliation-v0.1.json` e auditada por `tests/test_android17_cross_contract_id_registry.py` e `tests/test_android17_p1_verifier_and_boot_attestation_contract.py`.
