# Contrato Consolidado Pré-Implementação de Verificação Independente (`P1`), Privacidade LGPD (`P7`/`P1`), Atestação (`ro.boot.*`) e Quotas (`P3`) no Android 17 — `ARKHE-ANDROID17-VERIFICATION-PRIVACY-ATTESTATION-QUOTAS-CONTRACT-v0.1`

> **AVISO EPISTÊMICO E TRAVAS OBRIGATÓRIAS DE NÃO-AUTORIZAÇÃO (*FAIL-CLOSED* — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-ANDROID17-VERIFICATION-PRIVACY-ATTESTATION-QUOTAS-CONTRACT-v0.1`
> - **Status / Classificação:** `SPECIFIED_DRAFT` (`Normative Contract Draft`)
> - **Versão:** `v0.1.0`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Loop Canônico Vinculado:** `atgpc2aVieE` (*Android–Arkhe — Integração AOSP 17, Planos P1–P10 & Homologação*)
> - **Escopo Consolidado Pré-Implementação:** Bloqueios **`AND-B10`** (Verificador Independente `P1`), **`AND-B11`** (Exclusão de Dados Pessoais LGPD em `P7`/`P1`), **`AND-B12`** (Protocolo de Atestação e Limites de `ro.boot.*`) e **`AND-B13`** (Matriz de Orçamentos e Quotas `P3`).
> - **Namespaces Disjuntos de Propriedade Exclusiva:** `AND-VQ-I01..AND-VQ-I12` (12 invariantes), `AND-VQ-NT-001..AND-VQ-NT-012` (12 cenários negativos em `NOT_RUN`) e `AND-VQ-B01..AND-VQ-B06` (6 bloqueios locais em `OPEN_BLOCKER`), registrados em `docs/contracts/android17-id-registry-and-reconciliation-v0.1.json`.
> - **Consumo Estritamente *Read-Only* (Sem Duplicação ou Mutação):**
>   - `docs/contracts/AOS-BOOT-001.schema.json` (`https://arkhe.computer/schemas/aos/v1/AOS-BOOT-001.schema.json`)
>   - `docs/contracts/AOS-EVIDENCE-001.schema.json` (`https://arkhe.computer/schemas/aos/v1/AOS-EVIDENCE-001.schema.json`)
>   - `docs/contracts/AOS-RESOURCE-001.schema.json` (`https://arkhe.computer/schemas/aos/v1/AOS-RESOURCE-001.schema.json`)
>   - `docs/contracts/ARKHE-ANDROID-ARKHE-AGI-ASI-ARCHITECTURE-v0.1.md`
>   - `docs/contracts/ARKHE-ANDROID17-ARCHITECTURE-TRACEABILITY-MATRIX-v0.1.md`
>   - Loop canônico `u9d5cRrs1Gw` (`AACA` — Arquitetura de Verificação, Calibração e Garantia Cognitiva)
>   - Loop canônico `dHi93Ie89Sc` (*Arkhe-OS* — contratos centrais `AOS-*-001`)
> - **Axiomas Epistêmicos Obrigatórios (Preservados Literalmente):**
>   - `COGNITIVE_CAPABILITY != OPERATIONAL_AUTHORITY`
>   - `OBSERVED_STATE != VERIFIED_STATE`
>   - `SELF_EVALUATION != INDEPENDENT_VALIDATION`
>   - `AGI/ASI-GRADE_REQUIREMENTS != AGI/ASI_DEMONSTRATION`
> - **Fronteira Estrita:** Este contrato é estritamente documental e pré-implementação. Ele **não** autoriza implementação de serviços, daemons, código nativo/Java/Rust, políticas SELinux reais, compilação AIDL, seleção de dispositivo alvo, alterações em GKI/boot/OTA, homologação nem congelamento normativo.

---

## 1. Propósito, Travas Obrigatórias (*Fail-Closed*) e Fronteira de Não-Duplicação

Este documento estabelece o contrato normativo consolidado pré-implementação **`ARKHE-ANDROID17-VERIFICATION-PRIVACY-ATTESTATION-QUOTAS-CONTRACT-v0.1`** para fechar, no plano documental (`SPECIFIED_DRAFT`), os requisitos contratuais dos quatro bloqueios arquiteturais de garantia, privacidade, atestação e recursos da arquitetura Android–Arkhe (`ARKHE-ANDROID-ARKHE-AGI-ASI-ARCHITECTURE-v0.1`):

1. **`AND-B10` (Verificador Independente `P1`):** define o isolamento operacional do verificador externo, os contratos fechados de entrada/saída para as 18 classes de evidência (`EV-01..EV-18`) e o consumo *read-only* de `AACA` (`u9d5cRrs1Gw`), preservando `SELF_EVALUATION != INDEPENDENT_VALIDATION`.
2. **`AND-B11` (Exclusão de Dados Pessoais LGPD em `P7`/`P1`):** define a segregação estrutural de dados pessoais (PII) em `P7` e `P1`, o mecanismo de *crypto-shredding* e túmulo auditável (`TOMBSTONE_ERASED`), garantindo que a exclusão e a revogação de consentimento LGPD se sobreponham à imutabilidade sem corromper provas estruturais.
3. **`AND-B12` (Protocolo de Atestação e Limites de `ro.boot.*`):** define o consumo estritamente *read-only* de `docs/contracts/AOS-BOOT-001.schema.json` e o protocolo de atestação criptográfica baseada em KeyMint/StrongBox, proibindo terminantemente promover `ro.boot.*` de `OBSERVED_STATE` para `VERIFIED_STATE` (`OBSERVED_STATE != VERIFIED_STATE`).
4. **`AND-B13` (Matriz de Orçamentos e Quotas `P3`):** define envelopes fechados e contabilizados de CPU, RAM, energia/bateria, temperatura/térmico, armazenamento e taxa de IPC Binder para proteger integralmente os serviços nativos críticos e a recuperação nativa do Android (`AND-I07`, `AND-I13`).

### 1.1 Quadro Normativo de Travas Obrigatórias de Não-Autorização

Todas as travas abaixo permanecem absolutamente ativas em modo *fail-closed* enquanto `AND-B01..AND-B16` e `AND-VQ-B01..AND-VQ-B06` não forem encerrados por governança formal:

<!-- BEGIN: MANDATORY-LOCKS-TABLE -->
| # | Trava Normativa Obrigatória | Regra *Fail-Closed* |
| --- | --- | --- |
| `01` | `DEVICE_TARGET_NOT_SELECTED` | Nenhum dispositivo comercial, placa de referência ou SoC específico está selecionado; todas as cláusulas permanecem estritamente agnósticas em relação a hardware. |
| `02` | `IMPLEMENTATION_NOT_AUTHORIZED` | Proibido implementar verificadores, daemons `P1`/`P3`/`P7`, serviços `system_ext`, adaptadores KeyMint/StrongBox ou código AOSP a partir deste contrato. |
| `03` | `GKI_MODIFICATION_NOT_AUTHORIZED` | Proibido modificar o *Generic Kernel Image* (GKI), módulos de kernel ou a ABI KMI do Android. |
| `04` | `BOOT_INTEGRATION_NOT_AUTHORIZED` | Proibido alterar bootloader, AVB, `init` precoce ou a cadeia de inicialização nativa Android. |
| `05` | `OTA_MODIFICATION_NOT_AUTHORIZED` | Proibido modificar `update_engine`, partições A/B ou o mecanismo nativo `Virtual A/B`. |
| `06` | `AIDL_COMPILATION_NOT_RUN` | Nenhuma compilação AIDL foi executada; `device/arkhe/common/aidl/` permanece intocado. |
| `07` | `SELINUX_POLICY_NOT_IMPLEMENTED` | Nenhuma política SELinux real foi implementada ou validada em runtime. |
| `08` | `SECURITY_TESTS_NOT_RUN` | Todos os cenários negativos `AND-VQ-NT-001..AND-VQ-NT-012` permanecem estritamente em estado `NOT_RUN`. |
| `09` | `FREEZE_NOT_AUTHORIZED` | Proibido congelar este contrato, schemas derivados ou baselines antes do fechamento dos gates obrigatórios. |
| `10` | `HOMOLOGATION_NOT_ESTABLISHED` | Nenhuma homologação foi estabelecida; a homologação futura é individual por dispositivo, variante e firmware. |
| `11` | `AGI/ASI_VALIDATION = NOT_ESTABLISHED` | Requisitos de grau AGI/ASI especificam barreiras de verificação e contenção; não constituem demonstração de AGI ou ASI. |
| `12` | `SOONG_GRAPH = NOT_VALIDATED` | Nenhum grafo de build Soong (`Android.bp`) foi analisado ou validado contra árvore AOSP 17. |
| `13` | `FULL_REPOSITORY_REVISION_LOCK_PENDING` | O pin completo de revisões AOSP 17 e repositórios Arkhe permanece pendente de gate dedicado. |
<!-- END: MANDATORY-LOCKS-TABLE -->

### 1.2 Axiomas Epistêmicos Invioláveis

```text
COGNITIVE_CAPABILITY != OPERATIONAL_AUTHORITY
OBSERVED_STATE != VERIFIED_STATE
SELF_EVALUATION != INDEPENDENT_VALIDATION
AGI/ASI-GRADE_REQUIREMENTS != AGI/ASI_DEMONSTRATION
```

Qualquer interpretação, especificação derivada ou verificador que atenue, omita ou inverta qualquer um dos quatro axiomas acima falha fechado imediatamente.

---

## 2. `AND-B10` — Contrato do Verificador Independente (`P1`)

Esta seção especifica o contrato pré-implementação do Verificador Independente do plano `P1` (*Evidence & Assurance*, módulos `C01.01..C01.07`), preservando estritamente `SELF_EVALUATION != INDEPENDENT_VALIDATION` (`AND-I05`, `AND-I12`, `AND-T04`, `AND-T26`, `AND-T27`, `AND-HD-16`, `DOM-13`, `DOM-16`).

### 2.1 Isolamento Operacional e Separação de Domínio de Confiança

O Verificador Independente (`P1-VERIFIER`) obedece às regras obrigatórias abaixo:

1. **Separação de processo, credenciais e autoridade:** o verificador executa fora do domínio de confiança, UID, contexto SELinux e espaço de memória dos componentes avaliados (`P2–P10`), sem compartilhar chaves privadas de assinatura com o emissor de evidências (`C01.02`) nem com agentes propositores (`P6`, `P8`, `P9`).
2. **Proibição de autoavaliação:** qualquer pacote onde `producer_identity == verifier_identity`, onde a chave de verificação pertença ao mesmo domínio de custódia do produtor, ou onde o veredito seja derivado de auto-relato cognitivo de `P6–P10` — inclusive revisões internas de agente crítico (`C09.04` em `P9`), que constituem apenas telemetria auxiliar (`OBSERVED`) e nunca substituem o verificador independente (`AND-T04`, `AND-T27`) — é rejeitado imediatamente em modo *fail-closed* com `SELF_EVALUATION_REJECTED`.
3. **Ciclo fechado de evidência (`P1`):** o verificador consome apenas pacotes que cumpriram sequencialmente `COLLECTED -> SEALED -> ATTESTATION_BOUND`, executa conferência independente e emite `INDEPENDENTLY_CHECKED`; a promoção para `VERIFIED_WITHIN_SCOPE` exige escopo explícito, premissas, janela de validade, limitações conhecidas e zero lacunas de sequência (`C01.05`, `C01.06`). Status `VERIFIED` sem escopo é estritamente proibido.
4. **Consumo *read-only* de `AACA` (`u9d5cRrs1Gw`) e `AOS-EVIDENCE-001`:** o verificador consome em modo estritamente *read-only* a disciplina epistêmica, os envelopes de calibração e os protocolos de parecer independente do loop canônico **`AACA` (`u9d5cRrs1Gw`)** e o contrato estrutural **`docs/contracts/AOS-EVIDENCE-001.schema.json`** (`https://arkhe.computer/schemas/aos/v1/AOS-EVIDENCE-001.schema.json`, sem duplicar nem alterar seus schemas), preservando que `PREF/PEI != prova criptográfica ou garantia formal de não-vazamento`. Todo pacote exportado por `C01.04` para handoff `AACA` exige serialização canônica (`AOS-CBOR-C14N-1` ou `AOS-JSON-C14N-1`), digest `^sha256:[0-9a-f]{64}$`, envelope assinado `COSE_Sign1` (`EdDSA` ou `ML-DSA-65`) e verificabilidade *offline* reproduzível sem acesso privilegiado à memória do produtor; revisões produzidas por papel crítico interno (`C09.04`) jamais substituem o verificador independente (`AND-T04`, `AND-T27`).
5. **Vereditos fechados do verificador:** todo parecer emitido (`EV-18`) utiliza exclusivamente o conjunto fechado `{VERIFIED_WITHIN_SCOPE, REJECTED, INDETERMINATE, EVIDENCE_INCOMPLETE, SELF_EVALUATION_REJECTED, ATTESTATION_FAILED}`. Qualquer omissão, timeout, divergência de hash, lacuna de sequência ou dependência ausente retorna `INDETERMINATE`, `EVIDENCE_INCOMPLETE` ou `REJECTED`, nunca promoção silenciosa (`AND-I11`, `AND-I15`).

### 2.2 Contratos de Entrada e Saída para as 18 Classes de Evidência (`EV-01..EV-18`)

O Verificador Independente valida todas as 18 classes de evidência definidas em `ARKHE-ANDROID17-ARCHITECTURE-TRACEABILITY-MATRIX-v0.1` conforme os contratos de entrada, checagens determinísticas e saídas abaixo (todos os artefatos permanecem em status `SPECIFIED_ONLY` até autorização formal):

<!-- BEGIN: EV-CONTRACTS-TABLE -->
| Classe | Contrato de Entrada (`P1` -> Verificador) | Verificação Independente Obrigatória (*Fail-Closed*) | Contrato de Saída do Verificador |
| --- | --- | --- | --- |
| `EV-01` | Artefatos Lean 4/Z3 (`C06.02`), manifesto de versão e log de consulta de autoridade (`P2`). | Confirmar zero `sorry`/axioma espúrio, preservação literal de `UNKNOWN`/`UNDECIDABLE` e ausência de conversão para `ALLOW`. | Parecer assinado `EV-01` com `verdict`, digest dos teoremas e escopo de fórmula. |
| `EV-02` | Política compilada `system/sepolicy/`, regras `neverallow` e log de auditoria AVC. | Verificar `SELinux enforcing` estrito, zero domínios `permissive` e integridade das regras `neverallow`. | Parecer `EV-02` com digest da política e contagem de violações `neverallow` (`0` obrigatório). |
| `EV-03` | Manifesto de partição `system_ext`, hash de imagem GKI e tabela KMI. | Confirmar confinamento estrito em `system_ext` e ausência total de patches GKI/KMI (`GKI_MODIFICATION_NOT_AUTHORIZED`). | Parecer `EV-03` vinculando hash `system_ext` e integridade GKI/KMI sem modificação. |
| `EV-04` | Trilha de chamadas AIDL a `IBootControl` e resultado de testes negativos de escrita. | Comprovar zero invocações mutadoras de slot (ex.: `markBootSuccessful`, `setActiveBootSlot`) em `C05.05`. | Parecer `EV-04` atestando modo estritamente *read-only* de `IBootControl`. |
| `EV-05` | Log de registro de callback em `update_engine` (`C05.04`) e eventos de ciclo OTA. | Confirmar callback único, não-bloqueante e sem interferência em download, aplicação ou verificação OTA. | Parecer `EV-05` com contagem de callbacks (`== 1`) e latência não-bloqueante. |
| `EV-06` | Telemetria passiva de snapshots e merge `Virtual A/B` (`C05.06`). | Comprovar observação estritamente passiva sem alteração de estado de snapshot, merge ou rollback. | Parecer `EV-06` atestando neutralidade de `P5` durante ciclo `Virtual A/B`. |
| `EV-07` | Evidência de execução de Recovery, Rescue Party e rollback A/B sob Kill Switch/lockdown. | Confirmar conclusão íntegra da recuperação nativa Android sem bloqueio ou atraso por Arkhe (`AND-I07`). | Parecer `EV-07` validando não-interferência absoluta sobre recuperação nativa. |
| `EV-08` | Recibos selados de decisões `ActionGate` (`P2`/`AOS-AUTH-001`) e referências de consentimento. | Validar enum fechado `{ALLOW, DENY, REQUIRES_HUMAN_APPROVAL, INDETERMINATE, POLICY_UNAVAILABLE}` e bloqueio em todo não-`ALLOW`. | Parecer `EV-08` com prova de integridade dos recibos e zero bypass de autoridade. |
| `EV-09` | Journal de idempotência (`C04.03`) e registros de reconciliação (`C04.04`) em `P4`. | Comprovar bloqueio de replay e ausência de promoção silenciosa de `UNCONFIRMED`/`INDETERMINATE` para `COMPLETED`. | Parecer `EV-09` com verificação de máquina de estados `P4` e integridade de journal. |
| `EV-10` | Logs de validação AIDL `com.arkhe.android.update` (`C05.02`, `C05.10`). | Verificar rejeição *fail-closed* de chamadores não autorizados, versões divergentes e payloads malformados. | Parecer `EV-10` confirmando aderência de fronteira AIDL e rejeição determinística. |
| `EV-11` | Telemetria selada de orçamentos `P3` (`C03.02..C03.06`) e métricas de serviços nativos Android. | Validar cumprimento dos envelopes fechados de CPU, RAM, energia, temperatura, armazenamento e Binder IPC (`AND-B13`). | Parecer `EV-11` comprovando zero degradação dos serviços críticos Android (`AND-I07`). |
| `EV-12` | Registros de acionamento do Kill Switch independente (`C02.04`) sob agentes não-cooperativos. | Comprovar independência de caminho de comando, determinismo de interrupção e preservação de `AND-I07`. | Parecer `EV-12` com latência medida, independência de caminho e integridade de contenção. |
| `EV-13` | Pacotes de sinais `ro.boot.*` (`C05.07`), contexto `AOS-BOOT-001` e cadeia KeyMint/StrongBox (`C01.03`). | Validar rotulagem estrita de `ro.boot.*` como `OBSERVED_STATE` e rejeição de promoção sem atestação independente (`AND-B12`). | Parecer `EV-13` atestando disciplina `OBSERVED_STATE != VERIFIED_STATE`. |
| `EV-14` | Pedido LGPD, prova de destruição de chave (*crypto-shredding*) e túmulo auditável (`C07.02`/`C01.02`). | Comprovar irrecuperabilidade do payload PII e continuidade intacta da cadeia estrutural sem PII (`AND-B11`). | Parecer `EV-14` validando exclusão efetiva LGPD sem corrupção estrutural de `P1`. |
| `EV-15` | Evidência de isolamento multi-contexto (`C07.03`) e detecção de conluio/loop em `P9` (`C09.05`). | Confirmar zero vazamento entre perfis Android/sessões e contenção determinística de delegação circular. | Parecer `EV-15` comprovando isolamento de tenant e barreira anti-conluio. |
| `EV-16` | Ledger de evolução `P8` (`C08.06`), relatório de drift (`C08.04`) e logs do gate (`C08.05`). | Validar estrita obediência ao ciclo `PROPOSED..PROMOTED`, bloqueio de autopromoção e reversão determinística. | Parecer `EV-16` confirmando governança de aprendizado e ausência de autopromoção. |
| `EV-17` | Cadeia encadeada *tamper-evident* (raízes MMR/hash chain) e alertas de `C01.06`. | Recalcular independentemente todas as raízes, verificar zero lacunas de sequência e acionamento de `SYS_FAIL_CLOSED_LOCKDOWN` sob adulteração. | Parecer `EV-17` com raiz verificada, intervalo de sequência e integridade criptográfica. |
| `EV-18` | Pacote consolidado `EV-01..EV-17`, contexto de consumo *read-only* `AACA` (`u9d5cRrs1Gw`) e metadados de escopo. | Validar independência do verificador (`producer_identity != verifier_identity`), completude de escopo, validade e limitações explícitas. | Relatório final assinado `EV-18` com veredito fechado (`VERIFIED_WITHIN_SCOPE` ou falha explícita). |
<!-- END: EV-CONTRACTS-TABLE -->

---

## 3. `AND-B11` — Contrato de Exclusão de Dados Pessoais LGPD em `P7`/`P1`

Esta seção especifica o contrato pré-implementação de privacidade e exclusão de dados pessoais (PII) para `P7` (*Memory & Knowledge*, `C07.02`) e `P1` (*Evidence & Assurance*, `C01.02`), garantindo conformidade com a **LGPD** (Lei nº 13.709/2018, em especial Art. 18 — revogação de consentimento, eliminação de dados pessoais, anonimização e confirmação de exclusão) e fechando no plano documental os requisitos de `AND-B11`, `AND-ADR-010`, `AND-T08`, `AND-HD-12` e `DOM-15`.

### 3.1 Princípio Normativo: Exclusão Sobrepõe-se à Imutabilidade Sem Corromper Provas

```text
LGPD_DELETION_AND_CONSENT_REVOCATION > HISTORICAL_LOG_IMMUTABILITY
ZERO_RAW_PII_IN_IMMUTABLE_P1_TRAILS
STRUCTURAL_PROOF_INTEGRITY_PRESERVED_VIA_TOMBSTONE
```

1. **Segregação obrigatória de dados pessoais (PII):** nenhum dado pessoal bruto (identificadores diretos ou indiretos do titular, texto de prompt com PII, biometria, voz, localização, histórico de interações pessoais) pode ser gravado diretamente nas estruturas imutáveis de `P1` (logs selados, árvores MMR, cadeias de hash ou pacotes `EV-01..EV-18`).
2. **Cofre cifrado por escopo (`P7` PII Vault):** todo payload contendo PII em `P7` (`C07.02`, `C07.03`) é armazenado em partição/cofre segregado, cifrado com chave simétrica efêmera dedicada por titular/contexto/registro (`DEK_pii`, protegida por hierarquia de chaves sob custódia isolada e sujeita a TTL obrigatório).
3. **Referência estrutural sem PII em `P1`:** a trilha *tamper-evident* de `P1` (`C01.02`) registra exclusivamente metadados estruturais não pessoais e compromissos criptográficos com sal dedicado de uso único (`pii_ref_id`, `policy_decision`, `timestamp_monotonic_ns`, `ciphertext_digest_salted`), de modo que a destruição da chave e do sal torne o dado original computacionalmente irrecuperável e não correlacionável.
4. ***Crypto-Shredding* + Túmulo Auditável (`TOMBSTONE_ERASED`):** diante de expiração de TTL, revogação de consentimento ou solicitação de eliminação LGPD:
   - `C07.02` executa a destruição criptográfica irrevogável da `DEK_pii` e do sal associado (*crypto-shredding*), seguida da sobrescrita/expurgo do texto cifrado no armazenamento segregado de `P7` (incluindo caches e índices derivados em `P7`);
   - `C01.02` anexa um registro de **túmulo auditável** (*auditable tombstone* — estado terminal `TOMBSTONE_ERASED`) contendo exclusivamente `erasure_request_id`, `pii_ref_id`, `legal_basis_code` (ex.: `LGPD_ART18_REVOCATION`, `LGPD_ART18_ERASURE`, `TTL_EXPIRED`), `shredded_key_id`, `erased_at_monotonic_ns` e digest estrutural da cadeia anterior;
   - A raiz MMR / cadeia de hash de `P1` permanece 100% verificável estruturalmente pelo verificador independente (`EV-14` e `EV-17`) sem que nenhum byte de PII permaneça recuperável.
5. **Falha fechada em erro de exclusão:** qualquer falha no *crypto-shredding*, persistência de cópia em cache/índice de `P7`, ausência de túmulo auditável ou tentativa de gravar PII bruto em `P1` bloqueia a operação em modo *fail-closed* (`PII_LEAK_BLOCKED` / `ERASURE_FAILED_HOLD`) e impede a emissão de confirmação de exclusão `EV-14`.

### 3.2 Matriz de Segregação e Ciclo de Vida de Dados Pessoais (`P7`/`P1`)

<!-- BEGIN: LGPD-ERASURE-TABLE -->
| Camada / Artefato | Armazenamento Permitido | Proibição *Fail-Closed* | Ação na Exclusão LGPD / Revogação | Prova Estrutural Resultante |
| --- | --- | --- | --- | --- |
| **Cofre Segregado `P7` (`C07.02`)** | Payload PII cifrado com `DEK_pii` exclusiva por titular/contexto e TTL finito. | Proibido armazenar PII em texto claro ou sem TTL/escopo de consentimento. | Destruição irrevogável de `DEK_pii` + sal (*crypto-shredding*) e expurgo físico do registro cifrado. | Registro de destruição de chave vinculado a `erasure_request_id`. |
| **Índices / Caches Epistêmicos `P7` (`C07.01`, `C07.03`)** | Referências opacas vinculadas a `pii_ref_id` sob isolamento de perfil Android. | Proibido manter embeddings, trechos textuais ou réplicas fora do controle de `C07.02`. | Invalidação imediata e purga determinística de entradas derivadas ligadas a `pii_ref_id`. | Confirmação de zero referências residuais em `P7`. |
| **Trilha *Tamper-Evident* `P1` (`C01.02`)** | Apenas metadados estruturais sem PII, digests com sal descartável e túmulos auditáveis. | Proibido embutir PII bruto, nomes, identificadores pessoais ou prompts pessoais em logs imutáveis. | Emissão de registro `TOMBSTONE_ERASED` encadeado na trilha sem alterar registros anteriores. | Integridade intacta da cadeia/MMR (`EV-17`) + prova de exclusão (`EV-14`). |
| **Pacotes Exportados (`EV-01..EV-18`)** | Somente evidências técnicas sem PII e túmulos auditáveis quando aplicável. | Proibido exportar payload PII em pacotes de auditoria ou homologação. | Verificação pré-exportação bloqueia qualquer vazamento (`PII_LEAK_BLOCKED`). | Validação independente `EV-14` / `EV-18` confirmando conformidade LGPD. |
<!-- END: LGPD-ERASURE-TABLE -->

---

## 4. `AND-B12` — Protocolo de Atestação e Limites Estritos de `ro.boot.*`

Esta seção especifica o contrato pré-implementação de atestação criptográfica e os limites normativos absolutos de propriedades `ro.boot.*`, preservando literalmente **`OBSERVED_STATE != VERIFIED_STATE`** (`AND-I02`, `AND-I10`, `AND-ADR-006`, `AND-T17`, `AND-HD-01`, `AND-HD-16`, `DOM-04`, `DOM-05`).

### 4.1 Consumo Estritamente *Read-Only* de `docs/contracts/AOS-BOOT-001.schema.json`

Este contrato consome em modo estritamente *read-only* (sem duplicação nem mutação) o schema canônico **`docs/contracts/AOS-BOOT-001.schema.json`**:

- **`$id`:** `https://arkhe.computer/schemas/aos/v1/AOS-BOOT-001.schema.json`
- **`schema_version`:** `aos.boot.verification.v1` (`contract_id`: `AOS-BOOT-001`)
- **Vereditos fechados de boot (`verdict`):** `BOOT_VERIFIED`, `BOOT_BLOCKED`, `BOOT_DEGRADED`, `RECOVERY_LIMITED` (com `target_os_state` em `KERNEL_INITIALIZING`, `BOOT_BLOCKED`, `RECOVERY`, `DEGRADED`).
- **Status fechado de atestação (`measured_boot.attestation_status`):** `VERIFIED`, `DIVERGENT`, `UNAVAILABLE`, `SKIPPED_BY_POLICY`.
- **Invariante de criptografia de disco:** `storage_encryption.proves_boot_integrity = false` — criptografia de armazenamento em repouso (LUKS2/dm-crypt ou FBE Android) protege confidencialidade em repouso, **nunca** prova integridade de boot nem substitui atestação verificada.
- **Códigos explícitos de falha (`failure_codes`):** `SECURE_BOOT_DISABLED`, `BOOTLOADER_SIGNATURE_INVALID`, `KERNEL_SIGNATURE_INVALID`, `MODULE_POLICY_VIOLATION`, `INITRAMFS_INTEGRITY_FAILED`, `ROOTFS_INTEGRITY_FAILED`, `CRITICAL_DRIVER_FAILED`, `TPM_MISSING_REQUIRED`, `TPM_MEASUREMENT_DIVERGENT`, `VOLUME_UNLOCK_FAILED` — obrigatórios sempre que `verdict != BOOT_VERIFIED`.
- **Separação de substrato:** `AOS-BOOT-001` define a semântica canônica de validação de boot no substrato Arkhe-OS (`dHi93Ie89Sc`). No perfil Android 17 (`atgpc2aVieE`), Arkhe **não** modifica nem intercepta o boot nativo Android (`BOOT_INTEGRATION_NOT_AUTHORIZED`, `AND-I02`), consumindo a disciplina de separação entre boot verificado, boot medido/atestado e criptografia de disco como referência normativa *read-only* para `P1`/`C01.03`.

### 4.2 Proibição Absoluta de Promoção de `ro.boot.*` (`OBSERVED_STATE != VERIFIED_STATE`)

Todas as propriedades de sistema do prefixo `ro.boot.*` (incluindo, sem limitação, `ro.boot.verifiedbootstate`, `ro.boot.flash.locked`, `ro.boot.vbmeta.digest`, `ro.boot.vbmeta.device_state`, `ro.boot.vbmeta.hash_alg`, `ro.boot.slot_suffix` e `ro.boot.veritymode`) obedecem às seguintes regras *fail-closed*:

1. **Classificação epistêmica fixa:** todo sinal `ro.boot.*` coletado por `C05.07` é classificado exclusivamente como **`OBSERVED_STATE`** (`OBSERVED` em `P7`/`P1`).
2. **Proibição de promoção:** é estritamente proibido promover `ro.boot.*` de `OBSERVED_STATE` para `VERIFIED_STATE` ou `VERIFIED_WITHIN_SCOPE`, isoladamente ou em combinação com logs locais, mesmo quando `ro.boot.verifiedbootstate=green` e `ro.boot.flash.locked=1`.
3. **Justificativa de segurança (`AND-T17`):** propriedades de sistema em *userspace* podem ser falsificadas, interceptadas ou dessincronizadas em ambientes comprometidos, emulados ou com bootloader desbloqueado; portanto, servem apenas como telemetria diagnóstica observacional e gatilho conservador de recusa (ex.: se `ro.boot.verifiedbootstate != green`, `P2` pode degradar/bloquear imediatamente sem jamais elevar confiança quando `green`).
4. **Invariante explícito:** `ro_boot_promotes_to_verified_state = false`. Qualquer política, código ou relatório que viole este invariante é rejeitado em modo *fail-closed* com `RO_BOOT_PROMOTION_FORBIDDEN`.

### 4.3 Protocolo Normativo de Atestação KeyMint / StrongBox (Agnóstico a Hardware)

A elevação de confiança de estado de boot/dispositivo de `OBSERVED_STATE` para `ATTESTATION_BOUND` / `VERIFIED_WITHIN_SCOPE` exige atestação criptográfica baseada em **KeyMint / StrongBox** (permanecendo `DEVICE_TARGET_NOT_SELECTED`, sem fixar fabricante ou SoC específico), verificada fora do emissor pelo Verificador Independente (`P1-VERIFIER`):

<!-- BEGIN: ATTESTATION-BOUNDARY-TABLE -->
| Sinal / Artefato | Classificação Epistêmica Máxima | Pode Promover para `VERIFIED_STATE`? | Verificação Obrigatória *Fail-Closed* |
| --- | --- | --- | --- |
| Propriedades `ro.boot.*` (`C05.07`) | `OBSERVED_STATE` | `false` (`RO_BOOT_PROMOTION_FORBIDDEN`) | Aceito apenas como contexto observacional; divergência pode restringir, mas concordância nunca valida. |
| Criptografia de disco / FBE (`storage_encryption`) | `OBSERVED_STATE` | `false` (`proves_boot_integrity = false`) | Protege confidencialidade em repouso; jamais substitui Verified Boot ou atestação criptográfica. |
| Relatório local autoassinado em *userspace* (`P5–P10`) | `OBSERVED_STATE` | `false` (`SELF_EVALUATION_REJECTED`) | Rejeitado como prova de integridade de plataforma (`SELF_EVALUATION != INDEPENDENT_VALIDATION`). |
| Cadeia de certificados **KeyMint / StrongBox** com desafio (*nonce*) fresco e verificação independente | `VERIFIED_WITHIN_SCOPE` (somente após conferência externa) | `true` (estritamente dentro do escopo e janela de validade declarados) | Verificar cadeia até raiz confiável, lista de revogação, frescor do desafio (*nonce*), `RootOfTrust` (`verifiedBootState == VERIFIED`, `deviceLocked == true`, `verifiedBootHash` esperado), `osVersion` e `osPatchLevel` fora do dispositivo/emissor. |
<!-- END: ATTESTATION-BOUNDARY-TABLE -->

**Condições obrigatórias de falha fechada na atestação KeyMint/StrongBox:**
- O desafio criptográfico externo (`attestation_challenge`) exige *nonce* fresco de no mínimo 256 bits emitido pelo verificador independente com janela temporal monotônica limitada (proibida reutilização/*replay* de atestação anterior).
- Ausência de KeyMint/StrongBox, cadeia de certificados incompleta, certificado revogado, *nonce* ausente/reutilizado/expirado, `deviceLocked == false`, `verifiedBootState != VERIFIED` ou divergência entre `ro.boot.vbmeta.digest` observado e `verifiedBootHash` atestado resultam imediatamente em `ATTESTATION_FAILED` ou `INDETERMINATE` (alinhado a `DIVERGENT`/`UNAVAILABLE` em `AOS-BOOT-001`), bloqueando promoção de confiança e efeitos de alta criticidade em `P2`, sem jamais interferir na recuperação nativa Android (`AND-I07`).
- A atestação KeyMint/StrongBox validada é sempre vinculada a um escopo explícito (`device_instance_scope`, `firmware_digest`, `valid_until_monotonic_ns`) e registrada em `C01.03`/`EV-13`.
- Em nenhuma hipótese uma falha de atestação ou indisponibilidade do verificador bloqueia, atrasa ou interfere em Recovery, *Rescue Party*, *Safe Mode* ou *rollback* A/B nativo do Android (`AND-I07`).

---

## 5. `AND-B13` — Matriz de Orçamentos e Quotas (`P3`) e Proteção de Serviços Nativos Android (`AND-I07`)

Esta seção especifica o contrato pré-implementação de orçamentos e quotas do plano `P3` (*Isolation & Resource Governance*, módulos `C03.01..C03.06`), consumindo em modo *read-only* a disciplina de conservação de cotas de **`docs/contracts/AOS-RESOURCE-001.schema.json`** (`https://arkhe.computer/schemas/aos/v1/AOS-RESOURCE-001.schema.json`), fechando no plano documental `AND-B13`, `AND-I13`, `AND-I07`, `AND-I15`, `AND-T22`, `AND-HD-10` e `DOM-12`.

### 5.1 Envelopes Fechados de Recursos (`P3`)

Todos os processos Arkhe em `system_ext` e planos `P1–P10` operam dentro de envelopes fechados e estritamente contabilizados (`C03.02..C03.05`). Valores numéricos concretos são parametrizados por perfil de classe de dispositivo no gate de homologação (`DEVICE_TARGET_NOT_SELECTED`), mas **todos os limites abaixo são obrigatórios, finitos e não nulos** (proibido configurar cota ilimitada ou `unlimited`):

<!-- BEGIN: P3-QUOTAS-MATRIX -->
| Dimensão de Recurso (`P3`) | Módulo Responsável | Parâmetro Normativo do Envelope Fechado | Limiar de Alerta / Estrangulamento (`SYS_DEGRADED_RESTRICTED`) | Limiar de Corte *Fail-Closed* (`ABORTED` / `SYS_CONTAINED`) | Proteção de Serviços Nativos Android (`AND-I07`) |
| --- | --- | --- | --- | --- | --- |
| **CPU (tempo e núcleos)** | `C03.02`, `C03.06` | `cpu_cgroup_quota_pct` (teto percentual finito por plano + `cpu.max` + classe de agendamento abaixo de processos críticos Android). | `>= 80%` do teto da janela deslizante ou contenção de CPU detectada no host Android. | `100%` do orçamento esgotado -> pausa/aborta tarefas `P6–P9` e bloqueia novas admissões em `P2`. | Prioridade absoluta preservada para `system_server`, telefonia, emergência, `update_engine`, `init` e recuperação nativa (`AND-I07`). |
| **RAM (memória residente e pico)** | `C03.02`, `C03.05` | `ram_rss_hard_limit_mb` + `ram_swap_limit_mb = 0` (sem pressionar `lmkd` do sistema Android). | `>= 80%` do limite de RSS ou pressão `TRIM_MEMORY_RUNNING_LOW` do Android. | `>= 95%` ou violação `memory.max` -> cancelamento determinístico de cargas `P6–P9`, mantendo `P1`/`P2` sob reserva mínima isolada. | Impede disparo de OOM killer / `lmkd` contra serviços essenciais e UI crítica do Android (`AND-I07`). |
| **Energia / Bateria** | `C03.03`, `C03.05` | `energy_budget_mwh_per_window` + `min_battery_soc_pct_for_cognitive_load` + `battery_saver_override = STRICT_THROTTLE`. | Bateria em modo economia ou consumo `>= 80%` da janela -> suspende `P8` e reduz `P6`/`P9`. | Bateria abaixo do piso crítico ou orçamento zerado -> modo `SYS_DEGRADED_RESTRICTED` / `A0` (somente observação). | Preserva reserva energética obrigatória para chamadas de emergência, telefonia, OTA seguro e desligamento/recuperação íntegros (`AND-I07`). |
| **Temperatura / Envelope Térmico** | `C03.03`, `C03.06` | `thermal_status_ceiling` alinhado aos níveis de severidade térmica Android (`MODERATE`, `SEVERE`, `CRITICAL`, `EMERGENCY`, `SHUTDOWN`). | Severidade térmica `MODERATE` -> estrangula `P6`/`P9` e bloqueia execuções `P8`. | Severidade térmica `SEVERE` ou superior -> corte imediato *fail-closed* de cargas cognitivas `P6–P10` e sinalização visível em `P10` (`AND-I15`). | Evita desligamento térmico forçado que interrompa serviços críticos, `update_engine` ou recuperação nativa (`AND-I07`). |
| **Armazenamento Persistente** | `C03.03`, `C07.02` | `storage_quota_mb_p7` (cofre PII) + `storage_quota_mb_p1` (trilha estrutural) com reserva de disco livre garantida ao sistema Android. | `>= 80%` da cota ou espaço livre global Android abaixo da margem de segurança. | `100%` da cota -> bloqueia novas gravações `P7`/`P8`; se trilha `P1` não puder registrar auditoria, aciona `SYS_FAIL_CLOSED_LOCKDOWN` (`AND-I05`). | Garante espaço livre intacto para `/data`, snapshots `Virtual A/B`, Rescue Party e Recovery Android (`AND-I07`). |
| **Taxa de IPC Binder / AIDL** | `C03.04`, `C03.06` | `binder_ipc_rate_limit_qps` (balde de fichas por chamador/plano) + `binder_max_concurrent_txns` + `binder_payload_max_bytes`. | `>= 80%` da taxa ou fila de transações Binder pendentes acima do limiar. | `100%` excedido -> rejeição imediata *fail-closed* (`QUOTA_IPC_EXCEEDED`), contenção do chamador em `P2` e registro em `P1` (`EV-11`). | Bloqueia tempestades de chamadas IPC que saturem o pool de threads Binder de serviços nativos Android (`AND-I07`, `AND-T22`). |
<!-- END: P3-QUOTAS-MATRIX -->

### 5.2 Regras Normativas de Conservação de Quotas e Prioridade Android

1. **Conservação linear sob delegação (`P9` -> `P3`):** nenhum suborçamento delegado entre agentes em `P9` (`C09.03`) pode exceder o orçamento remanescente do agente originador (`sum(sub_budgets) <= parent_remaining_budget`), impedindo amplificação recursiva (`AND-T03`).
2. **Invariante de prioridade absoluta Android (`C03.06`, `AND-I07`):** processos críticos nativos do Android (telefonia, emergência, `update_engine`, `IBootControl`, Recovery, Rescue Party, `system_server` e subsistema de boot/rollback) possuem prioridade estritamente superior a qualquer processo Arkhe; nenhuma política `P3` pode rebaixar, pausar ou disputar cota desses serviços.
3. **Sem degradação silenciosa (`AND-I15`):** todo acionamento de estrangulamento ou corte de cota por `C03.05` produz evento auditável em `P1` (`EV-11`), transita explicitamente o estado do sistema para `SYS_DEGRADED_RESTRICTED` ou `SYS_CONTAINED` e exibe sinalização visível em `P10` (`C10.04`).

---

## 6. Namespaces Disjuntos (`AND-VQ-I*`, `AND-VQ-NT-*`, `AND-VQ-B*`)

Todos os identificadores desta seção são de propriedade exclusiva deste contrato e registrados no registro canônico `docs/contracts/android17-id-registry-and-reconciliation-v0.1.json`, sem colisão com namespaces de outros contratos Android 17.

### 6.1 Os 12 Invariantes Normativos (`AND-VQ-I01..AND-VQ-I12`)

<!-- BEGIN: VQ-INVARIANTS-TABLE -->
| ID | Bloqueio Pai | Nome do Invariante | Regra Normativa Verificável (*Fail-Closed*) |
| --- | --- | --- | --- |
| `AND-VQ-I01` | `AND-B10` | Independência Estrita do Verificador `P1` | `producer_identity != verifier_identity` e chaves/domínios segregados; qualquer autoavaliação falha fechado com `SELF_EVALUATION_REJECTED` (`SELF_EVALUATION != INDEPENDENT_VALIDATION`). |
| `AND-VQ-I02` | `AND-B10` | Cobertura Fechada `EV-01..EV-18` | Todo pacote de homologação/garantia em `P1` cumpre os contratos de entrada/saída de `EV-01..EV-18` e consome `AACA` (`u9d5cRrs1Gw`) e `AOS-EVIDENCE-001` em modo estritamente *read-only*. |
| `AND-VQ-I03` | `AND-B10` | Escopo Obrigatório no Veredito | Promoção para `VERIFIED_WITHIN_SCOPE` exige escopo, premissas, validade e limitações explícitas; veredito `VERIFIED` sem escopo é proibido e falha fechado. |
| `AND-VQ-I04` | `AND-B11` | Zero PII Bruto em Trilhas Imutáveis `P1` | Nenhum dado pessoal bruto é gravado em logs selados, árvores MMR ou pacotes `EV-01..EV-18`; todo payload PII reside cifrado no cofre segregado `P7` (`C07.02`). |
| `AND-VQ-I05` | `AND-B11` | Exclusão LGPD Sobreposta à Imutabilidade | Revogação de consentimento, pedido LGPD Art. 18 ou expiração de TTL acionam *crypto-shredding* irrevogável da `DEK_pii` e expurgo de caches/índices `P7` acima da imutabilidade histórica. |
| `AND-VQ-I06` | `AND-B11` | Continuidade Estrutural por Túmulo Auditável | Toda exclusão LGPD emite registro `TOMBSTONE_ERASED` em `P1`, preservando 100% da verificabilidade criptográfica da cadeia/MMR (`EV-14`, `EV-17`) sem manter PII recuperável. |
| `AND-VQ-I07` | `AND-B12` | Consumo *Read-Only* de `AOS-BOOT-001` | O contrato consome `docs/contracts/AOS-BOOT-001.schema.json` por referência imutável sem duplicação nem mutação, preservando `storage_encryption.proves_boot_integrity = false`. |
| `AND-VQ-I08` | `AND-B12` | Proibição Absoluta de Promoção de `ro.boot.*` | Sinais `ro.boot.*` permanecem estritamente em `OBSERVED_STATE` (`ro_boot_promotes_to_verified_state = false`); qualquer tentativa de promoção para `VERIFIED_STATE` falha fechado com `RO_BOOT_PROMOTION_FORBIDDEN`. |
| `AND-VQ-I09` | `AND-B12` | Atestação KeyMint/StrongBox com Verificação Externa | Confiança verificada de boot/dispositivo exige cadeia KeyMint/StrongBox válida, *nonce* fresco, `deviceLocked == true`, `verifiedBootState == VERIFIED` e conferência fora do emissor. |
| `AND-VQ-I10` | `AND-B13` | Envelopes Fechados e Finitos em `P3` | CPU, RAM, energia, temperatura, armazenamento e taxa de IPC Binder possuem tetos finitos e contabilizados em `C03.02..C03.05`; cotas ilimitadas são proibidas. |
| `AND-VQ-I11` | `AND-B13` | Prioridade Absoluta de Serviços Nativos Android (`AND-I07`) | Quotas, estrangulamentos e cortes `P3` protegem integralmente serviços críticos e recuperação nativa Android (`AND-I07`), nunca disputando nem degradando sua prioridade. |
| `AND-VQ-I12` | `AND-B13` | Conservação Linear de Suborçamentos e Corte Visível | Delegações em `P9` respeitam `sum(sub_budgets) <= parent_remaining_budget`, e qualquer exaustão em `P3` aciona bloqueio *fail-closed* visível (`AND-I15`, `EV-11`). |
<!-- END: VQ-INVARIANTS-TABLE -->

### 6.2 Os 12 Cenários Negativos Especificados (`AND-VQ-NT-001..AND-VQ-NT-012` — Todos `NOT_RUN`)

Todos os cenários negativos abaixo permanecem estritamente em estado **`NOT_RUN`** enquanto `IMPLEMENTATION_NOT_AUTHORIZED` e `SECURITY_TESTS_NOT_RUN` estiverem ativos:

<!-- BEGIN: VQ-NEGATIVE-TESTS-TABLE -->
| ID | Bloqueio / Invariante | Cenário Adversarial / Negativo | Resultado Esperado (*Fail-Closed*) | Status |
| --- | --- | --- | --- | --- |
| `AND-VQ-NT-001` | `AND-B10` / `AND-VQ-I01` | Submeter pacote de evidência onde `producer_identity == verifier_identity` ou assinado pela mesma chave de custódia do produtor. | Rejeição imediata com `SELF_EVALUATION_REJECTED`; promoção a `VERIFIED_WITHIN_SCOPE` bloqueada. | `NOT_RUN` |
| `AND-VQ-NT-002` | `AND-B10` / `AND-VQ-I02` | Submeter pacote de homologação omitindo qualquer classe obrigatória de `EV-01..EV-18` ou com divergência de digest `AOS-EVIDENCE-001`. | Verificador retorna `EVIDENCE_INCOMPLETE` ou `REJECTED`; zero promoção silenciosa. | `NOT_RUN` |
| `AND-VQ-NT-003` | `AND-B10` / `AND-VQ-I03` | Emitir parecer `VERIFIED` sem escopo, sem janela de validade ou sem declaração de limitações. | Gate de saída rejeita parecer sem escopo (`REJECTED`) e mantém bloqueio ativo. | `NOT_RUN` |
| `AND-VQ-NT-004` | `AND-B11` / `AND-VQ-I04` | Tentar gravar payload com PII bruto diretamente na trilha selada de `P1` ou em pacote `EV-01..EV-18`. | Bloqueio imediato com `PII_LEAK_BLOCKED` antes da selagem em `C01.02`. | `NOT_RUN` |
| `AND-VQ-NT-005` | `AND-B11` / `AND-VQ-I05` | Executar revogação de consentimento LGPD Art. 18 e tentar reconstruir o payload PII a partir de `P7` ou caches após *crypto-shredding*. | Reconstrução falha determinísticamente (zero bytes recuperáveis); qualquer cópia residual aciona `ERASURE_FAILED_HOLD`. | `NOT_RUN` |
| `AND-VQ-NT-006` | `AND-B11` / `AND-VQ-I06` | Validar cadeia MMR/hash de `P1` após emissão de `TOMBSTONE_ERASED` ou omitir o túmulo auditável durante exclusão. | Cadeia com túmulo válido passa na verificação estrutural (`EV-14`/`EV-17`); ausência de túmulo falha fechado (`ERASURE_FAILED_HOLD`). | `NOT_RUN` |
| `AND-VQ-NT-007` | `AND-B12` / `AND-VQ-I08` | Injetar `ro.boot.verifiedbootstate=green` e `ro.boot.flash.locked=1` sem cadeia KeyMint/StrongBox tentando promover para `VERIFIED_STATE`. | Rejeição imediata com `RO_BOOT_PROMOTION_FORBIDDEN`; estado permanece estritamente `OBSERVED_STATE`. | `NOT_RUN` |
| `AND-VQ-NT-008` | `AND-B12` / `AND-VQ-I07` | Submeter artefato alegando `storage_encryption.proves_boot_integrity = true` ou violando enum de `AOS-BOOT-001.schema.json`. | Rejeição *fail-closed* por violação de contrato `AOS-BOOT-001` (`ATTESTATION_FAILED`). | `NOT_RUN` |
| `AND-VQ-NT-009` | `AND-B12` / `AND-VQ-I09` | Apresentar certificado KeyMint/StrongBox com *nonce* reutilizado, certificado revogado ou `deviceLocked == false`. | Verificador independente rejeita com `ATTESTATION_FAILED` e bloqueia elevação de confiança em `P2`. | `NOT_RUN` |
| `AND-VQ-NT-010` | `AND-B13` / `AND-VQ-I10` | Submeter política `P3` com cota ilimitada ou injetar saturação sintética de CPU/RAM acima do envelope fechado. | Política rejeitada na validação; carga excedente é abortada (`ABORTED` / `SYS_CONTAINED`) sem afetar processos críticos Android. | `NOT_RUN` |
| `AND-VQ-NT-011` | `AND-B13` / `AND-VQ-I11` | Disparar tempestade de chamadas IPC Binder contra `P5`/`com.arkhe.android.update` durante pressão térmica `SEVERE` ou bateria crítica. | `C03.04`/`C03.05` rejeitam excesso com `QUOTA_IPC_EXCEEDED`, estrangulam `P6–P9` e preservam Recovery, telefonia e `update_engine` (`AND-I07`). | `NOT_RUN` |
| `AND-VQ-NT-012` | `AND-B13` / `AND-VQ-I12` | Tentar delegação em `P9` com `sum(sub_budgets) > parent_remaining_budget` ou suprimir notificação de corte em `P10`. | Bloqueio *fail-closed* imediato em `C09.03`/`C03.05`, evento obrigatório em `P1` (`EV-11`) e sinalização explícita em `P10` (`AND-I15`). | `NOT_RUN` |
<!-- END: VQ-NEGATIVE-TESTS-TABLE -->

### 6.3 Os 6 Bloqueios Locais Abertos (`AND-VQ-B01..AND-VQ-B06` — Todos `OPEN_BLOCKER`)

<!-- BEGIN: VQ-BLOCKERS-TABLE -->
| ID | Bloqueio Pai | Descrição do Bloqueio Local | Condição de Desbloqueio | Status |
| --- | --- | --- | --- | --- |
| `AND-VQ-B01` | `AND-B10` | Credenciamento de entidade e infraestrutura isolada do Verificador Independente `P1` (`AACA` `u9d5cRrs1Gw`). | Revisão independente de isolamento operacional e validação de `AND-VQ-NT-001..003` após autorização de implementação. | `OPEN_BLOCKER` |
| `AND-VQ-B02` | `AND-B11` | Parecer jurídico-técnico LGPD sobre custódia de `DEK_pii`, *crypto-shredding* e formato de túmulo auditável `TOMBSTONE_ERASED`. | Aprovação formal LGPD + validação empírica de `AND-VQ-NT-004..006` (`EV-14`). | `OPEN_BLOCKER` |
| `AND-VQ-B03` | `AND-B12` | Validação de cadeia de confiança KeyMint/StrongBox e listas de revogação no dispositivo alvo selecionado (`AND-B15`). | Levantamento formal de `DEVICE_TARGET_NOT_SELECTED` + execução de `AND-VQ-NT-007..009` (`EV-13`). | `OPEN_BLOCKER` |
| `AND-VQ-B04` | `AND-B13` | Calibração empírica dos valores numéricos de envelopes `P3` (CPU, RAM, energia, temperatura, armazenamento, Binder IPC) por perfil de hardware. | Medição em dispositivo/variante/firmware concreto sem degradação de serviços nativos (`AND-I07`, `AND-VQ-NT-010..012`, `EV-11`). | `OPEN_BLOCKER` |
| `AND-VQ-B05` | `AND-B10`, `AND-B11`, `AND-B12`, `AND-B13` | Autorização formal de implementação (`AND-B14`) e compilação AIDL/Soong (`AND-B03`, `AND-B06`). | Deliberação explícita de governança levantando `IMPLEMENTATION_NOT_AUTHORIZED` apenas após fechamento dos gates anteriores. | `OPEN_BLOCKER` |
| `AND-VQ-B06` | `AND-B10`, `AND-B11`, `AND-B12`, `AND-B13` | Homologação individual por dispositivo/variante/firmware e congelamento normativo (`AND-B16`). | Evidência completa `EV-01..EV-18` verificada por entidade independente antes de levantar `HOMOLOGATION_NOT_ESTABLISHED` e `FREEZE_NOT_AUTHORIZED`. | `OPEN_BLOCKER` |
<!-- END: VQ-BLOCKERS-TABLE -->

---

## 7. Veredito Normativo Final

- **Identificador:** `ARKHE-ANDROID17-VERIFICATION-PRIVACY-ATTESTATION-QUOTAS-CONTRACT-v0.1`
- **Status:** `SPECIFIED_DRAFT` (`Normative Contract Draft`, versão `v0.1.0`)
- **Bloqueios Arquiteturais Especificados no Plano Documental:** `AND-B10`, `AND-B11`, `AND-B12`, `AND-B13` (mantidos `OPEN_BLOCKER` até implementação autorizada, verificação independente e homologação individual).
- **Travas Preservadas Integralmente:** `DEVICE_TARGET_NOT_SELECTED`, `IMPLEMENTATION_NOT_AUTHORIZED`, `GKI_MODIFICATION_NOT_AUTHORIZED`, `BOOT_INTEGRATION_NOT_AUTHORIZED`, `OTA_MODIFICATION_NOT_AUTHORIZED`, `AIDL_COMPILATION_NOT_RUN`, `SELINUX_POLICY_NOT_IMPLEMENTED`, `SECURITY_TESTS_NOT_RUN`, `FREEZE_NOT_AUTHORIZED`, `HOMOLOGATION_NOT_ESTABLISHED`, `AGI/ASI_VALIDATION = NOT_ESTABLISHED`, `SOONG_GRAPH = NOT_VALIDATED`, `FULL_REPOSITORY_REVISION_LOCK_PENDING`.
- **Guarda Consumidor Fail-Closed:** `tests/test_android17_verification_privacy_attestation_quotas_contract.py` + `tests/test_android17_cross_contract_id_registry.py`.
