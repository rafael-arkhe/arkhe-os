# Contrato Normativo de Emissão de Autoridade e Capacidades no Android 17 — `ARKHE-ANDROID17-AUTHORITY-AND-CAPABILITY-ISSUANCE-CONTRACT-v0.1`

> **AVISO EPISTÊMICO E ESTADO NORMATIVO ESTRITO (*FAIL-CLOSED* — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-ANDROID17-AUTHORITY-AND-CAPABILITY-ISSUANCE-CONTRACT-v0.1`
> - **Status / Classificação:** `Normative Contract Draft`
> - **Versão:** `v0.1.0`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Loop Vinculado:** `atgpc2aVieE`
> - **Modo de Integração de Schemas Canônicos (*Read-Only*, sem duplicação):**
>   - `docs/contracts/AOS-AUTH-001.schema.json` (`https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json`)
>   - `docs/contracts/AOS-IDENTITY-BINDING-001.schema.json` (`https://arkhe.computer/schemas/aos/v1/AOS-IDENTITY-BINDING-001.schema.json`)
> - **Decisão Arquitetural Formal (`B03`):** `SPT_TXN_ARCHITECTURE_DECISION=SIGNED_SELF_CONTAINED_WITH_SYNC_REVOCATION` (*Token assinado autocontido com consulta autoritativa síncrona de revogação*)
> - **Escopo Normativo Fechado no Plano Documental:** Decisão formal `SPT-Txn` (`B03`), catálogo determinístico `ArkheIdentityResolver` (`B02`), perfil canônico de `request_digest` (`AND-ID-B03`), assinatura salto a salto de `DelegationEntry` e envelope de delegação atenuada (`B05`, `AND-ID-B04`), tabela normativa de `max_delegation_depth` (`B04`) e autoridade de revogação síncrona com preservação de `AND-I07` (`B06`).
> - **Fronteira Estrita:** Este contrato **não** autoriza implementação de serviços, políticas SELinux reais, compilação AIDL, execução de testes de segurança, seleção de dispositivo alvo, modificação de GKI, homologação nem congelamento normativo.

---

## 1. Propósito, Travas Obrigatórias (*Fail-Closed*) e Alinhamento *Read-Only*

Este contrato fecha no plano documental normativo a decisão arquitetural pendente sobre **`SPT-Txn` (`B03`)** (originada em `ARKHE-ANDROID17-BINDER-IDENTITY-DELEGATION-AND-REVOCATION-CONTRACT-v0.1`) e especifica integralmente os critérios normativos de **`B02`**, **`B03`**, **`B04`**, **`B05`**, **`B06`**, **`AND-ID-B03`** e **`AND-ID-B04`**, operando em modo estritamente *read-only* sobre `docs/contracts/AOS-AUTH-001.schema.json` e `docs/contracts/AOS-IDENTITY-BINDING-001.schema.json` sem duplicar ou alterar seus schemas JSON.

### 1.1 Matriz de Travas Obrigatórias Preservadas Literalmente

Todas as 8 travas normativas abaixo permanecem estritamente ativas e devem ser preservadas literalmente em qualquer revisão deste rascunho:

<!-- BEGIN: MANDATORY-LOCKS-TABLE -->
| # | Trava Normativa Obrigatória | Regra *Fail-Closed* |
| --- | --- | --- |
| `01` | `IMPLEMENTATION_NOT_AUTHORIZED` | Nenhuma implementação de serviço Binder, daemon nativo, emissor `SPT-Txn`, `ArkheIdentityResolver` ou autoridade de revogação está autorizada por este contrato. |
| `02` | `AIDL_COMPILATION_NOT_RUN` | Nenhuma compilação AIDL (`aidl`, `aidl-cpp`, `aidl-rust`) foi executada; `device/arkhe/common/aidl/` permanece intocado. |
| `03` | `SELINUX_POLICY_NOT_IMPLEMENTED` | Nenhuma política SELinux (`.te`, `sepolicy`, `neverallow`, `service_contexts`) foi implementada ou validada em runtime. |
| `04` | `SECURITY_TESTS_NOT_RUN` | Todos os cenários negativos e de segurança permanecem estritamente em estado `NOT_RUN`. |
| `05` | `DEVICE_TARGET_NOT_SELECTED` | Nenhum dispositivo alvo Android 17, fabricante, placa de referência ou SoC específico foi selecionado (neutralidade estrita de hardware). |
| `06` | `GKI_MODIFICATION_NOT_AUTHORIZED` | Nenhuma modificação no *Generic Kernel Image* (GKI), no driver Binder do kernel ou em módulos de kernel está autorizada. |
| `07` | `HOMOLOGATION_NOT_ESTABLISHED` | Nenhuma homologação de segurança, conformidade ou plataforma foi estabelecida. |
| `08` | `FREEZE_NOT_AUTHORIZED` | Nenhum congelamento (*freeze*) de contrato, schema, assinatura AIDL ou promoção para linha de base imutável está autorizado. |
<!-- END: MANDATORY-LOCKS-TABLE -->

### 1.2 Alinhamento *Read-Only* com `AOS-AUTH-001` e `AOS-IDENTITY-BINDING-001`

Este contrato consome exclusivamente por referência os contratos centrais de `rafael-arkhe/arkhe-os` sem duplicação:

- **`AOS-AUTH-001` (`docs/contracts/AOS-AUTH-001.schema.json`):**
  - `$id`: `https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json`
  - **Enum fechado de decisões (`decision`):** `ALLOW`, `DENY`, `REQUIRES_HUMAN_APPROVAL`, `INDETERMINATE`, `POLICY_UNAVAILABLE`. `INDETERMINATE` e `POLICY_UNAVAILABLE` **nunca** equivalem a `ALLOW`; `denial_reason` é obrigatório sempre que `decision != ALLOW`.
  - **Equação canônica de autoridade efetiva:** `EffectiveAuthority = Issuer ∩ Parent ∩ Delegation ∩ Policy ∩ Runtime`.
  - **Separadores de domínio canônicos:** `AOS-AUTH-001:ARGS:v1`, `AOS-AUTH-001:DECISION:v1`, `AOS-AUTH-001:APPROVAL:v1`, `AOS-AUTH-001:DELEGATION:v1`, `AOS-AUTH-001:EC:v1`.
  - **Perfil canônico de argumentos:** `RFC8785-JCS:AOS-AUTH-001:ARGS:v1` com `arguments_digest` em formato `^sha256:[0-9a-f]{64}$`.
  - **Limites e controles obrigatórios:** `delegation_depth` no intervalo fechado `0..8` (teto absoluto do schema `8`), `parent_capability_id` não nulo quando `delegation_depth >= 1` e `null` quando `delegation_depth == 0`, `delegable` booleano explícito, `max_uses >= 1` com reserva atômica (`AUTHORIZED->INTENT_DURABLE` e `use_sequence_token`), `process_start_identity` (`pid`, `start_time_ns`, `boot_id`), `monotonic_deadline_ns`, `revocation_epoch`, `nonce` e algoritmos de assinatura `EdDSA` e `ML-DSA-65`.
- **`AOS-IDENTITY-BINDING-001` (`docs/contracts/AOS-IDENTITY-BINDING-001.schema.json`):**
  - `$id`: `https://arkhe.computer/schemas/aos/v1/AOS-IDENTITY-BINDING-001.schema.json`
  - **Separação inviolável de fronteira:** `grants_arkhe_authority = false` (`ProtocolIdentity != ArkheAuthority`, `ArkhePrincipal != Authority`, `IDENTITY != AUTHORITY`, `TRANSPORT != AUTHORIZATION`).
  - **Ciclo de vida fechado (`IdentityLifecycleState`):** `DECLARED`, `OBSERVED`, `AUTHENTICATED`, `BOUND`, `VERIFIED_IN_SCOPE`, `REVOKED`, `UNKNOWN`.
  - **Política anti-alegação sem escopo:** status `VERIFIED` sem escopo é proibido (`unscoped_verified_policy = FORB`).
  - **Política *fail-closed* sob partição e omissão:** `on_revocation_unreachable = FAIL_CLOSED_HOLD`, `allow_stale_revocation_under_partition = false`, `omission_policy = DENY_BY_OMISSION`.

---

## 2. Decisão Arquitetural Formal `SPT-Txn` (`B03`)

### 2.1 Matriz Comparativa Objetiva

A tabela abaixo consolida a avaliação objetiva entre as duas alternativas arquiteturais registradas no bloqueio `B03`:

<!-- BEGIN: SPT-TXN-DECISION-MATRIX -->
| Critério Arquitetural | Opção A: Token assinado autocontido com consulta autoritativa síncrona de revogação | Opção B: Identificador opaco |
| --- | --- | --- |
| **Validação estrutural e criptográfica local (anti-DoS)** | O serviço receptor verifica localmente assinatura (`COSE_Sign1` / Ed25519 ou `ML-DSA-65`), vínculo com `ArkhePrincipal`, `request_digest`, expiração monotônica e `DelegationChain` antes de acionar a autoridade de revogação, descartando requisições inválidas sem amplificação de carga. | Exige consulta remota/IPC centralizada mesmo para tokens malformados, expirados ou pertencentes a outro principal, ampliando superfície de exaustão (DoS) na autoridade central. |
| **Verificação independente em cada receptor (`ID-I05`)** | Cada serviço receptor valida de forma independente o escopo, o `binding_proof` e a cadeia de delegação sem confiar transitivamente em intermediários ou no canal de lookup interno. | Desloca a interpretação de escopo e delegação para um ponto central opaco; serviços receptores não conseguem auditar criptograficamente o objeto recebido de forma autônoma. |
| **Paridade direta com `AOS-AUTH-001` e auditoria não-repudiável** | Mapeamento 1:1 com decisões assinadas de `AOS-AUTH-001` (`signature`, `key_id`, `arguments_digest`, `revocation_epoch`, `monotonic_deadline_ns`) e `AOS-CBOR-C14N-1` / `COSE_Sign1`. | Requer protocolo proprietário extra de introspecção de handle opaco e gera dependência de estado mutável para reconstruir evidência de autorização. |
| **Imediatismo de revogação e falha fechada (`ID-I06`)** | Mantém consulta autoritativa síncrona obrigatória por `revocation_handle` / `(revocation_epoch, sequence)` antes de qualquer `ALLOW`; falha fechado em `AUTHORIZATION_INDETERMINATE` / `POLICY_UNAVAILABLE` sob indisponibilidade ou timeout. | Combina resolução e revogação em uma única consulta síncrona; igualmente falha fechado sob indisponibilidade, porém com payload maior de estado centralizado por chamada. |
| **Superfície de exposição em memória / Binder `Parcel`** | Carrega metadados assinados não-secretos (escopo, `bound_principal_id`, `revocation_handle`, assinatura); proibido embutir segredos ou credenciais brutas. | Minimiza metadados visíveis no `Parcel` (*steelman* principal da Opção B), porém exige estado central de alta disponibilidade para decodificar qualquer campo. |
| **Isolamento de `AND-I07` (recuperação nativa Android)** | Falha da autoridade de revogação bloqueia apenas ações protegidas do Arkhe-OS (`AUTHORIZATION_INDETERMINATE`) sem acoplar caminhos nativos de recuperação Android. | Maior acoplamento operacional de caminhos IPC a um serviço central de introspecção de estado. |
<!-- END: SPT-TXN-DECISION-MATRIX -->

### 2.2 Escolha Normativa Definitiva (`SPT_TXN_ARCHITECTURE_DECISION`)

- **Decisão Normativa Formal (`B03`):** **`SPT_TXN_ARCHITECTURE_DECISION=SIGNED_SELF_CONTAINED_WITH_SYNC_REVOCATION`** — **Opção A: Token assinado autocontido com consulta autoritativa síncrona de revogação**.
- **Justificativa *Steelman* da Alternativa Descartada (Opção B — Identificador opaco):** A Opção B oferece menor exposição de metadados no `Parcel` Binder e revogação natural por eliminação do registro central. Contudo, ela é formalmente descartada porque: (1) concentra toda a carga de validação estrutural e de delegação em um ponto único vulnerável a amplificação de DoS; (2) impede a verificação criptográfica independente por cada serviço receptor exigida por `ID-I05`; e (3) rompe a paridade direta com decisões autocontidas assinadas de `AOS-AUTH-001` (`COSE_Sign1` Ed25519 / `ML-DSA-65`).

### 2.3 Critérios Normativos de Emissão e Rejeição *Fail-Closed* do `SPT-Txn`

Todo `SPT-Txn` emitido e verificado na fronteira Android 17 deve cumprir a ordem estrita de validação abaixo (qualquer falha interrompe imediatamente em modo *fail-closed*):

1. **Presença obrigatória:** ausência de `SPT-Txn` em chamada protegida falha fechado com `SPT_TXN_MISSING` (mapeado a `DENY` em `AOS-AUTH-001`).
2. **Envelope canônico e assinatura:** codificação determinística `AOS-CBOR-C14N-1` encapsulada em `COSE_Sign1` (`protected = {1: -8, 3: "application/aos-capability+cbor", 4: kid}`, `unprotected = {}`, External AAD `ARKHE-AOS-AUTH-001-v1`, separador `AOS-AUTH-001:DECISION:v1`; suporte normativo a `EdDSA` e `ML-DSA-65` conforme `AOS-AUTH-001`). Assinatura inválida, `kid` desconhecido ou campos desconhecidos falham fechado com `SPT_TXN_INVALID_BINDING`.
3. **Vínculo estrito de principal e processo:** `bound_principal_id` deve coincidir exatamente com o `ArkhePrincipal` resolvido em estado `RESOLVED` (ou com o último `delegate_principal` de uma `DelegationChain` válida), e `process_start_identity` (`pid`, `start_time_ns`, `boot_id`) deve coincidir com o processo chamador; divergência falha fechado com `SPT_TXN_INVALID_BINDING` / `BINDER_IDENTITY_SPOOFING_DETECTED`.
4. **Validade temporal monotônica e anti-replay:** rejeitar com `SPT_TXN_EXPIRED` se `now_monotonic_ns > expires_at_monotonic_ns` (ou `monotonic_deadline_ns`); exigir `nonce` único e reserva atômica de `max_uses` (`AUTHORIZED->INTENT_DURABLE`).
5. **Vínculo criptográfico a `request_digest`:** o `arguments_digest` / `request_digest` vinculado no `SPT-Txn` deve corresponder byte-a-byte ao digest recalculado no serviço receptor a partir da requisição imutável normalizada (anti-TOCTOU).
6. **Consulta autoritativa síncrona de revogação obrigatória:** mesmo após aprovação local dos passos 1 a 5, o serviço receptor **deve** executar consulta autoritativa síncrona de revogação para o `ArkhePrincipal`, o `SPT-Txn` (`revocation_handle`) e todos os saltos da `DelegationChain`. Revogação ativa retorna `REVOCATION_ACTIVE` (`DENY`); indisponibilidade, timeout, resposta malformada, prova vencida ou regressão de época retorna obrigatoriamente **`AUTHORIZATION_INDETERMINATE`** (mapeado a **`INDETERMINATE`** ou **`POLICY_UNAVAILABLE`** em `AOS-AUTH-001`), **nunca** `ALLOW`.

---

## 3. Catálogo de Resolução `ArkheIdentityResolver` (`B02`)

O `ArkheIdentityResolver` converte exclusivamente a identidade fornecida pelo kernel Binder (`Binder.getCallingUid()`, decomposta em `(userId, appId)` para isolamento multiusuário, acompanhada de contexto SELinux do peer e `process_start_identity`) em um `ArkhePrincipal` vinculado conforme `AOS-IDENTITY-BINDING-001` (`grants_arkhe_authority = false`). Apenas o estado **`RESOLVED`** prossegue para avaliação de `SPT-Txn`.

### 3.1 Política Determinística de Resolução por Categoria de UID

<!-- BEGIN: IDENTITY-RESOLVER-CATALOG -->
| Categoria de Origem Binder (`Binder.getCallingUid()`) | Critério Determinístico de Classificação | Estado / Código Obrigatório | `grants_arkhe_authority` | Regra *Fail-Closed* |
| --- | --- | --- | --- | --- |
| **UID mapeado exclusivo (`appId` único + `userId` + SELinux peer válido)** | Existe entrada única e ativa no catálogo de vinculação (`AOS-IDENTITY-BINDING-001` em estado `VERIFIED_IN_SCOPE` ou `BOUND`) com correspondência exata de `(userId, appId)`, contexto SELinux e `process_start_identity`. | `RESOLVED` | `false` | Único estado que prossegue para verificação de `SPT-Txn`; `ArkhePrincipal != Authority`. |
| **UID privilegiado de plataforma (`AID_ROOT`, `AID_SYSTEM`, `system_ext`) mapeado** | UID de sistema/plataforma explicitamente catalogado com domínio SELinux esperado e registro imutável de vinculação. | `RESOLVED` | `false` | Privilégio Linux/Android (`P5`) **jamais** concede `ALLOW` (`P2`); exige `SPT-Txn` válido e veda *confused deputy*. |
| **UID não mapeado (ausente do catálogo ou processo isolado efêmero não registrado)** | `Binder.getCallingUid()` não possui entrada ativa no catálogo autoritativo de `ArkheIdentityResolver`. | `IDENTITY_UNMAPPED_UID` | `false` | Rejeição imediata *fail-closed*; proibido principal padrão (*default/guest*) ou fallback permissivo. |
| **UID compartilhado (`android:sharedUserId` ou múltiplos pacotes no mesmo UID)** | Mais de um pacote ou identidade lógica compartilha o mesmo UID Linux sem desambiguação determinística autenticada pelo kernel. | `IDENTITY_AMBIGUOUS_SHARED_UID` | `false` | Rejeição imediata *fail-closed*; estritamente proibido desambiguar usando `packageName`, `producerId` ou campos do payload AIDL. |
| **Falha estrutural / catálogo corrompido / contexto SELinux ausente** | Erro interno do resolvedor, catálogo expirado/inconsistente, `binding_lifecycle_state` em `REVOKED`/`UNKNOWN` ou contexto SELinux do peer ausente/malformado. | `IDENTITY_RESOLUTION_FAILED` | `false` | Interrupção imediata *fail-closed* com emissão de `BinderAuditRecord`. |
| **Divergência entre identidade do payload e canal Binder** | Qualquer campo declarado no payload (`producerId`, UID, PID, package name) diverge do `ArkhePrincipal` derivado de `Binder.getCallingUid()`. | `IDENTITY_DECLARATION_MISMATCH` / `BINDER_IDENTITY_SPOOFING_DETECTED` | `false` | Rejeição imediata *fail-closed* vinculada a `AND-NT-001` e auditoria obrigatória. |
<!-- END: IDENTITY-RESOLVER-CATALOG -->

### 3.2 Regras Adicionais para Multiusuário e UIDs Compartilhados (`B02`)

1. **Isolamento multiusuário obrigatório:** a chave de resolução é sempre o par completo `(userId, appId)` derivado de `Binder.getCallingUid()` (`userId = uid / PER_USER_RANGE`, `appId = uid % PER_USER_RANGE`); um mapeamento autorizado no `userId = 0` jamais se propaga automaticamente para perfis secundários ou de trabalho.
2. **Proibição de desambiguação por payload:** sob `IDENTITY_AMBIGUOUS_SHARED_UID`, nenhuma heurística baseada em `package_name`, `producerId` ou leitura assíncrona de `/proc/<pid>` pode promover o chamador para `RESOLVED`. A única mitigação aceita é migração para UID exclusivo por serviço/pacote ou isolamento dedicado em contexto SELinux distinto explicitamente auditado.
3. **Sem promoção de `P5` para `P2`:** mesmo quando `ArkheIdentityResolver` retorna `RESOLVED`, o registro produzido preserva `grants_arkhe_authority = false` (`AOS-IDENTITY-BINDING-001`), exigindo autorização explícita via `AOS-AUTH-001`.

---

## 4. Emissão, Atenuação e `max_delegation_depth` (`B04`, `B05`, `AND-ID-B03`, `AND-ID-B04`)

### 4.1 Perfil Canônico de `request_digest` (`AND-ID-B03`)

Para eliminar ambiguidade de serialização, downgrade de algoritmo e ataques TOCTOU entre validação e execução, o cálculo de `request_digest` (equivalente normativo a `arguments_digest` em `AOS-AUTH-001`) adota dois perfis canônicos determinísticos e estritamente *fail-closed*:

- **Perfil Primário Binário IPC (`AOS-CBOR-C14N-1`):**
  - CBOR RFC 8949 *core deterministic encoding* com chaves de mapa inteiras numéricas ordenadas por bytes codificados.
  - Proibidos `float` em campos de autoridade/estado/evidência, codificações *indefinite-length*, chaves duplicadas e campos desconhecidos (`additionalProperties = false`).
  - Identificadores (`id128`) e digests (`digest256`) em `bstr`; exigida igualdade byte-a-byte na reserialização canônica.
- **Perfil de Interoperabilidade e Auditoria JSON (`AOS-JSON-C14N-1`):**
  - Alinhado a `docs/contracts/AOS-JSON-C14N-1-PROFILE.json` (`RFC 8785` JCS + `RFC 7493` I-JSON + Unicode `18.0.0` NFC estrito) e ao perfil `RFC8785-JCS:AOS-AUTH-001:ARGS:v1` definido em `AOS-AUTH-001.schema.json`.
  - Strings não-NFC são rejeitadas em modo *fail-closed* (`REJECTED_NON_NFC_STRING`); é **proibido** auto-normalizar silenciosamente entradas não-NFC.
- **Fórmula Canônica de Digest:**

```text
request_digest = "sha256:" || hex_lower(SHA-256(ASCII("AOS-AUTH-001:ARGS:v1") || 0x00 || CanonicalBytes(RequestEnvelope)))
```

Onde `RequestEnvelope` inclui de forma fechada e imutável: `interface_id`, `method_id`, `target_resource`, `action`, `normalized_arguments`, `caller_principal_id`, `delegated_subject_id` (ou `null`), `nonce` e `revocation_epoch`. Qualquer campo desconhecido, duplicado, algoritmo diferente de SHA-256 ou mutação pós-validação falha fechado (`DENY`).

### 4.2 Formato Criptográfico Salto a Salto de `DelegationEntry` (`B05`, `AND-ID-B04`)

Cada salto `DelegationEntry[k]` (`hop_index = 1..N`) de uma `DelegationChain` deve ser serializado em `AOS-CBOR-C14N-1` e assinado individualmente pelo `delegator_principal` do salto:

1. **Envelope de assinatura salto a salto (`hop_signature`):**
   - **Padrão canônico:** `COSE_Sign1` sem tag externa, `unprotected = {}`, `protected = {1: -8, 3: "application/aos-capability+cbor", 4: kid}` (Ed25519 puro sobre `Sig_structure`, sem pré-hash SHA-256 adicional), External AAD `ARKHE-AOS-AUTH-001-v1`, separador de domínio **`AOS-AUTH-001:DELEGATION:v1`**.
   - **Caminho PQC alinhado a `AOS-AUTH-001`:** suporte normativo aos algoritmos `EdDSA` e `ML-DSA-65` (conforme enum fechado `signature.algorithm` de `AOS-AUTH-001.schema.json`), com `key_id` (`kid`) obrigatório.
2. **Encadeamento criptográfico (`parent_entry_digest` e `delegation_chain_digest`):**
   - Para `hop_index = 1`: `parent_entry_digest` vincula o `capability_digest` / `spt_txn_id` da capacidade raiz (`parent_capability_id` não nulo na entrada delegada, exigindo `delegable = true` no pai).
   - Para `hop_index = k > 1`: `parent_entry_digest = SHA-256(ASCII("AOS-AUTH-001:DELEGATION:v1") || 0x00 || DetCBOR(DelegationEntry[k-1]))`.
   - O digest agregado da cadeia completa corresponde a `delegation_chain_digest` (`^sha256:[0-9a-f]{64}$`) em `AOS-AUTH-001.schema.json`.
3. **Atenuação monotônica obrigatória (`EffectiveAuthority`):**
   - `EffectiveAuthority = Issuer ∩ Parent ∩ Delegation ∩ Policy ∩ Runtime`.
   - A cada salto: `attenuated_scope[k] ⊆ attenuated_scope[k-1]`, `allowed_actions[k] ⊆ allowed_actions[k-1]`, `target[k] ⊆ target[k-1]`, `expires_at_monotonic_ns[k] <= expires_at_monotonic_ns[k-1]` e `max_uses[k] <= max_uses[k-1]`.
   - Violação de atenuação -> `DELEGATION_ATTENUATION_VIOLATED`; assinatura inválida -> `DELEGATION_CHAIN_SIGNATURE_INVALID`; ciclo ou repetição de principal -> `DELEGATION_CYCLE_DETECTED`; cadeia truncada/malformada -> `DELEGATION_CHAIN_MALFORMED`.
4. **Verificação independente e recálculo de profundidade:**
   - Todo serviço receptor verifica independentemente a cadeia completa do `root_principal_id` até o `ArkhePrincipal` chamador atual.
   - `calculated_delegation_depth` é sempre recalculado independentemente e validado contra `calculated_delegation_depth <= max_delegation_depth`; divergência com profundidade autodeclarada falha fechado com `DELEGATION_DEPTH_DECLARATION_MISMATCH`.

### 4.3 Tabela Normativa de `max_delegation_depth` por Domínio / Perfil Operacional (`B04`)

O parâmetro `max_delegation_depth` permanece `MAX_DELEGATION_DEPTH=SPECIFIED_AS_POLICY_PARAMETER` e **nunca** pode ultrapassar o teto rígido **`8`** imposto por `delegation_depth.maximum` em `docs/contracts/AOS-AUTH-001.schema.json`. Ausência de política configurada para o domínio falha fechado com **`POLICY_PARAMETER_UNCONFIGURED`**; profundidade acima do teto do domínio falha fechado com **`DELEGATION_DEPTH_EXCEEDED`**.

<!-- BEGIN: MAX-DELEGATION-DEPTH-TABLE -->
| Domínio / Perfil Operacional | Faixa de Risco (`AOS-IDENTITY-BINDING-001`) | `max_delegation_depth` Normativo | `delegable` Padrão | Política *Fail-Closed* |
| --- | --- | --- | --- | --- |
| **Fronteira de Recuperação, Boot, OTA e Custódia de Chaves (`AND-I07` / Crítico)** | `R4` | `0` | `false` | Delegação estritamente proibida; apenas chamada direta do principal raiz autorizado. |
| **Serviços Privilegiados `system_ext` e Operações de Alto Impacto (`ActionGate P2`)** | `R3` / `R4` | `1` | `false` (exceto autorização explícita de 1 salto) | Permite no máximo 1 salto atenuado e auditado com consulta síncrona de revogação. |
| **Serviços Binder Protegidos Padrão (inter-processo de domínio único)** | `R2` | `2` | `true` (com atenuação estrita) | Até 2 saltos com verificação independente da cadeia completa em cada receptor. |
| **Orquestração Multi-serviço / Fluxo de Agentes Controlados** | `R1` | `4` | `true` (com atenuação estrita) | Até 4 saltos, todos sujeitos a `EffectiveAuthority` e revogação síncrona. |
| **Teto Normativo Absoluto de Federação Multi-camada (alinhado a `AOS-AUTH-001`)** | `R0` / `R1` (exige aprovação explícita de política) | `8` | `true` (com atenuação estrita) | Limite máximo absoluto idêntico a `AOS-AUTH-001.schema.json` (`delegation_depth <= 8`); valores `> 8` são estruturalmente inválidos. |
<!-- END: MAX-DELEGATION-DEPTH-TABLE -->

---

## 5. Autoridade de Revogação Síncrona (`B06`) e Preservação de `AND-I07`

### 5.1 SLAs de Latência, Janela de Frescor Monotônica `(revocation_epoch, sequence)` e Timeouts

A autoridade de revogação síncrona opera sob contrato estritamente determinístico e monotônico:

<!-- BEGIN: REVOCATION-SLA-TABLE -->
| Parâmetro Normativo de Revogação (`B06`) | Valor / Regra Normativa | Comportamento *Fail-Closed* em Violação |
| --- | --- | --- |
| **Estado monotônico autoritativo** | Tupla estritamente crescente `(revocation_epoch, sequence)` com persistência resistente a retrocesso (*rollback-resistant*). | Qualquer regressão (`epoch_obs < epoch_local` ou `(epoch_obs == epoch_local && seq_obs < seq_local)`) falha fechado com `AUTHORIZATION_INDETERMINATE` e emite alerta de auditoria. |
| **Orçamento de latência (consulta síncrona local Binder/IPC)** | `p50 <= 1 ms`, `p95 <= 3 ms`, `p99 <= 5 ms`; **timeout rígido `<= 25 ms`**. | Estouro de timeout interrompe a chamada imediatamente com `AUTHORIZATION_INDETERMINATE` (`INDETERMINATE` / `POLICY_UNAVAILABLE`), sem retry permissivo e sem fallback em cache. |
| **Orçamento de latência (consulta síncrona entre processos / autoridade federada)** | `p50 <= 15 ms`, `p95 <= 35 ms`, `p99 <= 50 ms`; **timeout rígido `<= 150 ms`**. | Estouro de timeout falha fechado com `AUTHORIZATION_INDETERMINATE` (`POLICY_UNAVAILABLE`). |
| **Janela máxima de frescor (`revocation_freshness_max_age_ms`)** | Alinhada a `PartitionRevocationPolicy` de `AOS-IDENTITY-BINDING-001`: prova assinada de estado de revogação com idade máxima `<= 1000 ms` para `R2` e `<= 250 ms` para `R3`/`R4` (exigindo consulta síncrona na chamada protegida). | Prova vencida ou ausente aciona `on_revocation_unreachable = FAIL_CLOSED_HOLD` / `DENY_BY_OMISSION` -> `AUTHORIZATION_INDETERMINATE`; `allow_stale_revocation_under_partition = false`. |
| **Prevalência sobre sessões ativas e caches locais** | Revogação publicada prevalece imediatamente sobre conexões Binder persistentes, tokens previamente validados e qualquer cache local. | Chamada bloqueada imediatamente com `REVOCATION_ACTIVE` (`DENY` em `AOS-AUTH-001`). |
| **Failover, partição e split-brain** | Failover só é válido se o nó secundário apresentar prova assinada com `(revocation_epoch, sequence)` monotônico `>=` marca d'água local e dentro da janela de frescor; para `R4` exige quórum (`quorum_required = true`, `min_quorum_size >= 2`). | Partição, split-brain ou ausência de quórum falha fechado com `AUTHORIZATION_INDETERMINATE` (`POLICY_UNAVAILABLE`), jamais concedendo `ALLOW`. |
<!-- END: REVOCATION-SLA-TABLE -->

### 5.2 Preservação Explícita de `AND-I07` (Recuperação Nativa Android)

Em estrita conformidade com o invariante **`AND-I07`**:

1. **Não-interferência na recuperação nativa Android:** indisponibilidade da autoridade de revogação síncrona, tempestades de failover, respostas `AUTHORIZATION_INDETERMINATE`, `POLICY_UNAVAILABLE` ou bloqueios *fail-closed* do `ActionGate` **jamais** podem bloquear, interceptar, atrasar destrutivamente ou corromper os mecanismos nativos de recuperação do Android (*Safe Mode*, *Rescue Party*, recuperação de sistema e retorno seguro de partição).
2. **Isolamento de plano de controle:** a autoridade de revogação síncrona e o `ActionGate` não podem se inserir em caminhos críticos de boot nativo ou recuperação de emergência da plataforma (`BOOT_INTEGRATION_NOT_AUTHORIZED`, `GKI_MODIFICATION_NOT_AUTHORIZED`, `OTA_MODIFICATION_NOT_AUTHORIZED`).
3. **Proibição absoluta de escalação em modo de recuperação:** preservar `AND-I07` significa não interferir na recuperação nativa Android; isso **nunca** autoriza relaxar `AOS-AUTH-001`, ignorar revogação ou conceder `ALLOW` a operações protegidas do Arkhe-OS durante estado degradado ou de recuperação (todas as operações protegidas do Arkhe-OS permanecem bloqueadas em `DENY` / `AUTHORIZATION_INDETERMINATE`).

---

## 6. Matriz de Fechamento Normativo (`B02..B06`, `AND-ID-B03..B04`) e Critérios de Verificação (`NOT_RUN`)

### 6.1 Rastreabilidade de Fechamento Documental (Sem Autorizar Implementação ou Congelamento)

<!-- BEGIN: CLOSURE-TRACEABILITY-TABLE -->
| ID de Bloqueio | Contrato de Origem | Critério Normativo Fechado Neste Documento | Trava Mantida Até Gates Posteriores | Estado Documental |
| --- | --- | --- | --- | --- |
| `B02` | `ARKHE-ANDROID17-BINDER-IDENTITY-DELEGATION-AND-REVOCATION-CONTRACT-v0.1` | Catálogo determinístico `ArkheIdentityResolver` para UIDs mapeados (`RESOLVED`), não mapeados (`IDENTITY_UNMAPPED_UID`) e compartilhados (`IDENTITY_AMBIGUOUS_SHARED_UID`), com isolamento multiusuário e `grants_arkhe_authority = false`. | `IMPLEMENTATION_NOT_AUTHORIZED` | `SPECIFIED_IN_DRAFT` |
| `B03` | `ARKHE-ANDROID17-BINDER-IDENTITY-DELEGATION-AND-REVOCATION-CONTRACT-v0.1` | Decisão arquitetural formal `SPT_TXN_ARCHITECTURE_DECISION=SIGNED_SELF_CONTAINED_WITH_SYNC_REVOCATION` com matriz comparativa objetiva, justificativa *steelman* e critérios *fail-closed* preservando `AUTHORIZATION_INDETERMINATE` / `POLICY_UNAVAILABLE`. | `IMPLEMENTATION_NOT_AUTHORIZED`, `FREEZE_NOT_AUTHORIZED` | `DECIDED_IN_DRAFT` |
| `B04` | `ARKHE-ANDROID17-BINDER-IDENTITY-DELEGATION-AND-REVOCATION-CONTRACT-v0.1` | Tabela normativa de `max_delegation_depth` por domínio/perfil operacional (`0`, `1`, `2`, `4`, teto `8` alinhado a `AOS-AUTH-001.schema.json`) e rejeição `POLICY_PARAMETER_UNCONFIGURED`. | `IMPLEMENTATION_NOT_AUTHORIZED` | `SPECIFIED_IN_DRAFT` |
| `B05` | `ARKHE-ANDROID17-BINDER-IDENTITY-DELEGATION-AND-REVOCATION-CONTRACT-v0.1` | Formato criptográfico salto a salto de `DelegationEntry` (`AOS-CBOR-C14N-1` + `COSE_Sign1` Ed25519 / `ML-DSA-65`, `AOS-AUTH-001:DELEGATION:v1`, `parent_entry_digest`, atenuação monotônica). | `IMPLEMENTATION_NOT_AUTHORIZED`, `FREEZE_NOT_AUTHORIZED` | `SPECIFIED_IN_DRAFT` |
| `B06` | `ARKHE-ANDROID17-BINDER-IDENTITY-DELEGATION-AND-REVOCATION-CONTRACT-v0.1` | SLAs de latência, janela monotônica `(revocation_epoch, sequence)`, comportamento *fail-closed* sob timeout/failover/partição e preservação explícita de `AND-I07`. | `IMPLEMENTATION_NOT_AUTHORIZED`, `HOMOLOGATION_NOT_ESTABLISHED` | `SPECIFIED_IN_DRAFT` |
| `AND-ID-B03` | `ARKHE-ANDROID17-IDENTITY-AND-BINDER-TRUST-CONTRACT-v0.1` | Perfil canônico determinístico de `request_digest` (`AOS-CBOR-C14N-1` primário e `AOS-JSON-C14N-1` / `RFC8785-JCS:AOS-AUTH-001:ARGS:v1`, `REJECTED_NON_NFC_STRING`, anti-TOCTOU). | `IMPLEMENTATION_NOT_AUTHORIZED` | `SPECIFIED_IN_DRAFT` |
| `AND-ID-B04` | `ARKHE-ANDROID17-IDENTITY-AND-BINDER-TRUST-CONTRACT-v0.1` | Envelope criptográfico de delegação atenuada e protocolo de revogação monotônica alinhados integralmente a `AOS-AUTH-001` e `AOS-IDENTITY-BINDING-001`. | `IMPLEMENTATION_NOT_AUTHORIZED` | `SPECIFIED_IN_DRAFT` |
<!-- END: CLOSURE-TRACEABILITY-TABLE -->

### 6.2 Cenários Negativos Especificados para Futura Execução (`SECURITY_TESTS_NOT_RUN`)

Todos os cenários abaixo permanecem estritamente em estado **`NOT_RUN`** enquanto `SECURITY_TESTS_NOT_RUN` e `IMPLEMENTATION_NOT_AUTHORIZED` estiverem ativos:

<!-- BEGIN: NEGATIVE-VERIFICATION-TABLE -->
| ID | Bloqueio Associado | Cenário Negativo Especificado (*Fail-Closed*) | Resultado Esperado | Status |
| --- | --- | --- | --- | --- |
| `AND-ISS-N001` | `B03` | `SPT-Txn` válido localmente é apresentado enquanto a autoridade de revogação síncrona excede timeout ou está indisponível. | `AUTHORIZATION_INDETERMINATE` (`POLICY_UNAVAILABLE` / `INDETERMINATE`); nunca `ALLOW`. | `NOT_RUN` |
| `AND-ISS-N002` | `B02` | Chamador com UID sem mapeamento ou UID compartilhado (`android:sharedUserId`) tenta desambiguar via `packageName` / `producerId` no payload. | `IDENTITY_UNMAPPED_UID` ou `IDENTITY_AMBIGUOUS_SHARED_UID`; `grants_arkhe_authority = false`. | `NOT_RUN` |
| `AND-ISS-N003` | `AND-ID-B03` | Requisição apresenta string não-NFC, campo desconhecido ou divergência de `request_digest` pós-validação. | `REJECTED_NON_NFC_STRING` / `DENY` (anti-TOCTOU). | `NOT_RUN` |
| `AND-ISS-N004` | `B05`, `AND-ID-B04` | `DelegationEntry` intermediária tenta ampliar escopo/TTL, altera `parent_entry_digest` ou usa assinatura inválida. | `DELEGATION_ATTENUATION_VIOLATED` ou `DELEGATION_CHAIN_SIGNATURE_INVALID`. | `NOT_RUN` |
| `AND-ISS-N005` | `B04` | Cadeia excede `max_delegation_depth` do domínio, tenta configurar profundidade `> 8` ou omite parâmetro de política. | `DELEGATION_DEPTH_EXCEEDED` ou `POLICY_PARAMETER_UNCONFIGURED`. | `NOT_RUN` |
| `AND-ISS-N006` | `B06` | Autoridade de revogação retorna `(revocation_epoch, sequence)` regressivo ou prova acima de `revocation_freshness_max_age_ms` sob partição, ou falha tenta bloquear recuperação nativa Android (`AND-I07`). | `AUTHORIZATION_INDETERMINATE` (`FAIL_CLOSED_HOLD`) para operações Arkhe e preservação integral de `AND-I07`. | `NOT_RUN` |
<!-- END: NEGATIVE-VERIFICATION-TABLE -->
