# Contrato Normativo de Emissão de Autoridade e Capacidades no Android 17 — `ARKHE-ANDROID17-AUTHORITY-AND-CAPABILITY-ISSUANCE-CONTRACT-v0.1`

> **AVISO EPISTÊMICO E ESTADO NORMATIVO ESTRITO (*FAIL-CLOSED* — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-ANDROID17-AUTHORITY-AND-CAPABILITY-ISSUANCE-CONTRACT-v0.1`
> - **Status / Classificação:** `SPECIFIED_DRAFT` (`Normative Contract Draft`)
> - **Versão:** `v0.1.0`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Loop Vinculado:** `atgpc2aVieE` (*Android 17 — Identidade, Autoridade, Emissão de Capacidades e Revogação Fail-Closed*)
> - **Schema Estrutural Acompanhante (Draft 2020-12):** `docs/contracts/android17-spt-txn-issuance-v0.1.schema.json`
> - **Verificador CLI Offline (*Fail-Closed*, compatível com `python3 -O`):** `scripts/verify_android17_spt_txn_and_bridge.py` (`python3 -O scripts/verify_android17_spt_txn_and_bridge.py --self-test --json` e `python3 -O scripts/verify_android17_spt_txn_and_bridge.py --payload <arquivo> --json`), preservando `DEVICE_TARGET_NOT_SELECTED`, `HOMOLOGATION_NOT_ESTABLISHED`, `IMPLEMENTATION_NOT_AUTHORIZED` e `FREEZE_NOT_AUTHORIZED`.
> - **Modo de Integração de Schemas Canônicos (*Read-Only*, sem duplicação ou mutação):**
>   - `docs/contracts/AOS-AUTH-001.schema.json` (`https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json`)
>   - `docs/contracts/AOS-IDENTITY-BINDING-001.schema.json` (`https://arkhe.computer/schemas/aos/v1/AOS-IDENTITY-BINDING-001.schema.json`)
>   - `docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json` (`https://arkhe.computer/schemas/aos/v1/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json`, política aditiva `AOS-PQC-TRANSITION-POLICY-v0.1` de `dHi93Ie89Sc`)
>   - `docs/contracts/ARKHE-ANDROID17-BINDER-IDENTITY-DELEGATION-AND-REVOCATION-CONTRACT-v0.1.md` (Seções 4.2–4.3, Bloqueio `B03`)
>   - `docs/contracts/ARKHE-ANDROID17-IDENTITY-AND-BINDER-TRUST-CONTRACT-v0.1.md`
>   - `docs/contracts/android17-aos-bridge-mapping-v0.1.json`
> - **Decisão Arquitetural Formal em Rascunho (`B03`):** `SPT_TXN_ARCHITECTURE_DECISION=SIGNED_SELF_CONTAINED_WITH_SYNC_REVOCATION` (*Token assinado autocontido com consulta autoritativa síncrona de revogação*; mantendo `SPT_TXN_BINDING=PROPOSED` no schema acompanhante até congelamento formal de governança)
> - **Escopo Normativo Fechado no Plano Documental:** Decisão formal `SPT-Txn` (`B03`), invariantes de emissão `AUT-I01..AUT-I10`, catálogo determinístico `ArkheIdentityResolver` (`B02`), perfil canônico de `request_digest` (`AND-ID-B03`), assinatura salto a salto de `DelegationEntry` e envelope de delegação atenuada (`B05`, `AND-ID-B04`), tabela normativa de `max_delegation_depth` (`B04`), autoridade de revogação síncrona com preservação de `AND-I07` (`B06`) e alinhamento estrutural fechado ao JSON Schema Draft 2020-12 `docs/contracts/android17-spt-txn-issuance-v0.1.schema.json`.
> - **Fronteira Estrita:** Este contrato **não** autoriza implementação de serviços, políticas SELinux reais, compilação AIDL, execução de testes de segurança, seleção de dispositivo alvo, alterações em `update_engine`, Boot HAL ou GKI, homologação nem congelamento normativo.

---

## 1. Propósito, Travas Obrigatórias (*Fail-Closed*) e Alinhamento *Read-Only*

Este contrato especifica, no plano documental normativo (`SPECIFIED_DRAFT`), a emissão de autoridade e capacidades vinculadas a transações **`SPT-Txn`** (*Scoped Principal Transaction Token / Handle*) na fronteira Android 17 ↔ Arkhe-OS (`P2 ActionGate / Capability Authority` -> `P4 Execution Runtime`). Ele fecha no plano de rascunho normativo a decisão arquitetural **`SPT-Txn` (`B03`)** (originada em `ARKHE-ANDROID17-BINDER-IDENTITY-DELEGATION-AND-REVOCATION-CONTRACT-v0.1`), formaliza sua estrutura acompanhante em `docs/contracts/android17-spt-txn-issuance-v0.1.schema.json` e especifica integralmente os critérios normativos de **`B02`**, **`B03`**, **`B04`**, **`B05`**, **`B06`**, **`AND-ID-B03`** e **`AND-ID-B04`**, operando em modo estritamente *read-only* sobre `docs/contracts/AOS-AUTH-001.schema.json` e `docs/contracts/AOS-IDENTITY-BINDING-001.schema.json` sem duplicar ou alterar seus schemas JSON.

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

Complementarmente, todas as 12 declarações de estado e travas sincronizadas com `docs/contracts/android17-spt-txn-issuance-v0.1.schema.json` permanecem preservadas literalmente enquanto os bloqueios `AUT-B01..AUT-B08` (e `B01..B12` upstream) não forem encerrados:

<!-- BEGIN: MANDATORY-STATE-LOCKS -->
| Dimensão / Trava | Estado Literal Obrigatório | Regra *Fail-Closed* |
| --- | --- | --- |
| Contrato de emissão de autoridade | `AUTHORITY_ISSUANCE_CONTRACT=SPECIFIED_DRAFT` | Especificação normativa e schema Draft 2020-12 em estágio de rascunho fechado, sem autorização de implementação. |
| Vinculação de `SPT-Txn` | `SPT_TXN_BINDING=PROPOSED` | Ambas as representações candidatas do Bloqueio `B03` permanecem modeladas no schema sem congelamento prematuro, com escolha recomendada em rascunho para `SIGNED_SELF_CONTAINED_WITH_SYNC_REVOCATION`. |
| Profundidade máxima de delegação | `MAX_DELEGATION_DEPTH=SPECIFIED_AS_POLICY_PARAMETER` | `max_delegation_depth` definido por política ativa dentro do teto canônico `0..8` de `AOS-AUTH-001`. |
| Autorização de implementação | `IMPLEMENTATION_NOT_AUTHORIZED` | **NÃO** implementar serviços emissores, daemons `system_ext`, adaptadores Binder ou políticas SELinux a partir deste rascunho. |
| Compilação AIDL | `AIDL_COMPILATION_NOT_RUN` | Nenhuma compilação AIDL foi executada; `device/arkhe/common/aidl/` permanece intocado. |
| Testes de segurança | `SECURITY_TESTS_NOT_RUN` | Todos os cenários negativos (`AND-ISS-N001..AND-ISS-N006` e `AUT-NT-001..AUT-NT-012`) permanecem estritamente em estado `NOT_RUN`. |
| Homologação | `HOMOLOGATION_NOT_ESTABLISHED` | Nenhuma homologação de segurança, dispositivo ou conformidade operacional foi estabelecida. |
| Seleção de dispositivo alvo | `DEVICE_TARGET_NOT_SELECTED` | Nenhum dispositivo Android 17, SoC ou build AOSP/GKI de referência foi selecionado. |
| Modificação de GKI | `GKI_MODIFICATION_NOT_AUTHORIZED` | Nenhuma modificação no *Generic Kernel Image* (GKI) ou no driver Binder está autorizada. |
| Integração de boot | `BOOT_INTEGRATION_NOT_AUTHORIZED` | Nenhuma alteração em cadeia de boot, AVB ou Boot HAL está autorizada. |
| Modificação de OTA | `OTA_MODIFICATION_NOT_AUTHORIZED` | Nenhuma modificação em `update_engine` ou pipeline OTA nativo está autorizada. |
| Congelamento do contrato | `FREEZE_NOT_AUTHORIZED` | Congelamento normativo e promoção de versão permanecem estritamente bloqueados. |
<!-- END: MANDATORY-STATE-LOCKS -->

### 1.2 Alinhamento *Read-Only* com `AOS-AUTH-001`, `AOS-IDENTITY-BINDING-001` e `android17-spt-txn-issuance-v0.1.schema.json`

Este contrato é estritamente aditivo e consome exclusivamente por referência os contratos centrais de `rafael-arkhe/arkhe-os` sem duplicação ou mutação:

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
- **`AOS-PQC-TRANSITION-POLICY-v0.1` (`docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.md` e `docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json`, loop `dHi93Ie89Sc`, consumo estritamente *read-only*):**
  - `$id`: `https://arkhe.computer/schemas/aos/v1/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json`
  - **Janela normativa de transição para assinatura de `SPT-Txn`:** `Ed25519` (`EdDSA`) permanece em estado **`deprecated`** até **`2027-12-31`** (preservando a validação atual de `SPT-Txn` durante a janela de transição controlada) e torna-se **`disallowed`** para operação `sign` (novas emissões de `SPT-Txn`) a partir da data de corte **`2028-01-01`** (`REJECT_FAIL_CLOSED`, código `ED25519_SIGN_DISALLOWED_POST_2028`).
  - **Verificação pós-corte (`verify`):** a partir de `2028-01-01`, a verificação de assinaturas `Ed25519` isoladas permanece admitida exclusivamente sob **`legacy-use`** acompanhado de **`legacy-provenance`** verificável com emissão pré-corte (`origin_signed_date < 2028-01-01`).
  - **Perfis alvo pós-corte:** `Ed25519 + ML-DSA-65` (`HYBRID_ED25519_ML_DSA_65`, conjunção `BOTH_SIGNATURES_REQUIRED_FAIL_CLOSED`) e `ML-DSA-65` (`ML_DSA_65`, FIPS 204), sem duplicar nem mutar os artefatos de `dHi93Ie89Sc` e mantendo `SPT_TXN_BINDING=PROPOSED` e todas as travas epistêmicas intactas.
- **Paridade Estrutural com `docs/contracts/android17-spt-txn-issuance-v0.1.schema.json`:**
  - `decision` (`$defs/AosAuthDecision`) -> paridade 1:1 com `AOS-AUTH-001.schema.json#/properties/decision/enum`;
  - `binding_proof.algorithm` (`$defs/AosAuthSignatureAlgorithm`) -> paridade 1:1 com `AOS-AUTH-001.schema.json#/properties/signature/properties/algorithm/enum` (`EdDSA`, `ML-DSA-65`), com referência *read-only* a `AOS-PQC-TRANSITION-POLICY-v0.1.schema.json` e metadado opcional fechado `binding_proof.pqc_transition_compliance` (`$defs/PqcTransitionCompliance`);
  - `ttl_ns` limitado a `1..86400000000000` ns (máximo 24h), `max_uses` limitado a `1..1024` com `atomic_reservation_required = true`, `revocation_binding.revocation_check_mode = "SYNCHRONOUS_AUTHORITATIVE"`, `cache_override_permitted = false` e `additionalProperties: false` em todos os objetos;
  - **Verificador CLI offline *fail-closed*:** `scripts/verify_android17_spt_txn_and_bridge.py`, executável via `python3 -O scripts/verify_android17_spt_txn_and_bridge.py --self-test --json` e `python3 -O scripts/verify_android17_spt_txn_and_bridge.py --payload <arquivo> --json`, auditando o schema SPT-Txn, o corte PQC `2028-01-01` e a paridade com `docs/contracts/android17-aos-bridge-mapping-v0.1.json`.

### 1.3 Princípios Formais e 10 Invariantes de Emissão (`AUT-I01..AUT-I10`)

A emissão de qualquer capacidade ou `SPT-Txn` no Android 17 obedece aos axiomas epistêmicos invioláveis:

```text
ArkhePrincipal != Authority
IDENTITY != AUTHORITY
TRANSPORT != AUTHORIZATION
EffectiveAuthority = Issuer ∩ Parent ∩ Delegation ∩ Policy ∩ Runtime
DENY ∨ REQUIRES_HUMAN_APPROVAL ∨ INDETERMINATE ∨ POLICY_UNAVAILABLE ⇒ NoProtectedEffect
```

<!-- BEGIN: INVARIANTS-TABLE -->
| ID | Nome do Invariante | Regra Normativa (*Fail-Closed*) |
| --- | --- | --- |
| `AUT-I01` | Separação Estrita Principal vs. Autoridade | Um `ArkhePrincipal` resolvido via `Binder.getCallingUid()` + `ArkheIdentityResolver` jamais concede autoridade operacional por si só (`ArkhePrincipal != Authority`); toda ação protegida exige emissão explícita e válida de `SPT-Txn` vinculado a `AOS-AUTH-001`. |
| `AUT-I02` | Veredito Canônico Fechado (`AOS-AUTH-001`) | O campo `decision` utiliza exclusivamente o enum fechado de `AOS-AUTH-001.schema.json` (`ALLOW`, `DENY`, `REQUIRES_HUMAN_APPROVAL`, `INDETERMINATE`, `POLICY_UNAVAILABLE`). Qualquer alias legado fora desse enum (como variante singular sem o `S` em `REQUIRES_HUMAN_APPROVAL` ou `PERMIT`) é rejeitado; `POLICY_UNAVAILABLE` e `INDETERMINATE` nunca equivalem a `ALLOW`; toda decisão `!= ALLOW` exige `denial_reason` não vazio. |
| `AUT-I03` | Escopo Estritamente Limitado (*Bounded Authority Scope*) | Todo `SPT-Txn` exige `authority_scope` fechado com `resource_scope` concreto (proibidos curingas `*`, `**`, `all`, `any` ou strings vazias), lista não vazia e finita de `permitted_actions` sem curingas, além de `scope_validation_profile_id` e `scope_validation_profile_version` obrigatórios. |
| `AUT-I04` | Janela Temporal Monotônica Limitada (*Bounded Monotonic TTL*) | Toda emissão exige relógio monotônico explícito (`issued_at_monotonic_ns`, `monotonic_deadline_ns`, `ttl_ns`) com teto superior finito (`1 <= ttl_ns <= 86400000000000` ns, equivalente a no máximo 24h por política); tokens sem expiração, com TTL zero/negativo ou TTL ilimitado são rejeitados em modo *fail-closed*. |
| `AUT-I05` | Orçamento de Uso Limitado e Reserva Atômica (*Bounded Uses*) | Toda emissão exige `max_uses` inteiro estritamente limitado (`1 <= max_uses <= 1024`) e `atomic_reservation_required = true`, garantindo reserva atômica antes da transição `AUTHORIZED -> INTENT_DURABLE`. |
| `AUT-I06` | Profundidade de Delegação Limitada e Atenuação Monotônica | `delegation_depth` é restrito ao intervalo `0..8` (alinhado a `AOS-AUTH-001`), `max_delegation_depth` é fornecido como parâmetro de política (`0..8`), `parent_capability_id` deve ser `null` quando `delegation_depth == 0` e não vazio quando `delegation_depth >= 1`, e nenhum salto pode ampliar autoridade (`EffectiveAuthority = Issuer ∩ Parent ∩ Delegation ∩ Policy ∩ Runtime`). |
| `AUT-I07` | Vinculação Obrigatória de Revogação Síncrona Autoritativa | Todo `SPT-Txn` exige `revocation_binding` com `revocation_handle` não vazio, `revocation_epoch >= 1`, `revocation_check_mode = "SYNCHRONOUS_AUTHORITATIVE"` e `cache_override_permitted = false`. Indisponibilidade, timeout ou inconclusividade da autoridade de revogação falha fechado com `AUTHORIZATION_INDETERMINATE` ou `POLICY_UNAVAILABLE`. |
| `AUT-I08` | Vinculação Criptográfica Anti-Replay e Anti-PID-Reuse | Toda emissão vincula criptograficamente `bound_principal_id`, `process_start_identity` (`pid`, `start_time_ns`, `boot_id`), `arguments_digest` (`^sha256:[0-9a-f]{64}$`), `nonce` (`^[0-9a-f]{32,128}$`) e, no modo autocontido, `binding_proof` com `algorithm` restrito ao enum fechado de `AOS-AUTH-001` (`EdDSA`, `ML-DSA-65`). |
| `AUT-I09` | Aprovação Humana Vinculada quando Exigida | Quando a política exige aprovação humana (`REQUIRES_HUMAN_APPROVAL`), nenhum `ALLOW` pode ser emitido sem `approval_reference` criptograficamente vinculada a `bound_arguments_digest` e `bound_capability_id`. |
| `AUT-I10` | Esquema Fechado e Não-Interferência Nativa Android (`AND-I07`) | O schema `android17-spt-txn-issuance-v0.1.schema.json` impõe `additionalProperties: false` em todos os objetos (rejeitando qualquer campo desconhecido). Emissão, contenção ou revogação Arkhe operam estritamente em *userspace* e jamais interferem em AVB, `update_engine`, Rescue Party ou recuperação nativa Android (`AND-I07`). |
<!-- END: INVARIANTS-TABLE -->

---

## 2. Decisão Arquitetural Formal `SPT-Txn` (`B03`)

### 2.1 Matriz Comparativa Objetiva

A tabela abaixo consolida a avaliação objetiva entre as duas alternativas arquiteturais registradas no bloqueio `B03` (ambas modeladas estruturalmente sob `representation_mode` em `android17-spt-txn-issuance-v0.1.schema.json` enquanto `SPT_TXN_BINDING=PROPOSED` e `FREEZE_NOT_AUTHORIZED` permanecerem ativos):

<!-- BEGIN: SPT-TXN-DECISION-MATRIX -->
| Critério Arquitetural | Opção A: Token assinado autocontido com consulta autoritativa síncrona de revogação (`SIGNED_SELF_CONTAINED_WITH_SYNC_REVOCATION`) | Opção B: Identificador opaco (`OPAQUE_AUTHORITY_HANDLE`) |
| --- | --- | --- |
| **Validação estrutural e criptográfica local (anti-DoS)** | O serviço receptor verifica localmente assinatura (`COSE_Sign1` / Ed25519 ou `ML-DSA-65`), vínculo com `ArkhePrincipal`, `request_digest`, expiração monotônica e `DelegationChain` antes de acionar a autoridade de revogação, descartando requisições inválidas sem amplificação de carga. | Exige consulta remota/IPC centralizada mesmo para tokens malformados, expirados ou pertencentes a outro principal, ampliando superfície de exaustão (DoS) na autoridade central. |
| **Verificação independente em cada receptor (`ID-I05`)** | Cada serviço receptor valida de forma independente o escopo, o `binding_proof` e a cadeia de delegação sem confiar transitivamente em intermediários ou no canal de lookup interno. | Desloca a interpretação de escopo e delegação para um ponto central opaco; serviços receptores não conseguem auditar criptograficamente o objeto recebido de forma autônoma. |
| **Paridade direta com `AOS-AUTH-001` e auditoria não-repudiável** | Mapeamento 1:1 com decisões assinadas de `AOS-AUTH-001` (`signature`, `key_id`, `arguments_digest`, `revocation_epoch`, `monotonic_deadline_ns`) e `AOS-CBOR-C14N-1` / `COSE_Sign1`. | Requer protocolo proprietário extra de introspecção de handle opaco e gera dependência de estado mutável para reconstruir evidência de autorização. |
| **Imediatismo de revogação e falha fechada (`ID-I06`)** | Mantém consulta autoritativa síncrona obrigatória por `revocation_handle` / `(revocation_epoch, sequence)` antes de qualquer `ALLOW`; falha fechado em `AUTHORIZATION_INDETERMINATE` / `POLICY_UNAVAILABLE` sob indisponibilidade ou timeout. | Combina resolução e revogação em uma única consulta síncrona; igualmente falha fechado sob indisponibilidade, porém com payload maior de estado centralizado por chamada. |
| **Superfície de exposição em memória / Binder `Parcel`** | Carrega metadados assinados não-secretos (escopo, `bound_principal_id`, `revocation_handle`, assinatura); proibido embutir segredos ou credenciais brutas. | Minimiza metadados visíveis no `Parcel` (*steelman* principal da Opção B), porém exige estado central de alta disponibilidade para decodificar qualquer campo. |
| **Isolamento de `AND-I07` (recuperação nativa Android)** | Falha da autoridade de revogação bloqueia apenas ações protegidas do Arkhe-OS (`AUTHORIZATION_INDETERMINATE`) sem acoplar caminhos nativos de recuperação Android. | Maior acoplamento operacional de caminhos IPC a um serviço central de introspecção de estado. |
<!-- END: SPT-TXN-DECISION-MATRIX -->

### 2.2 Escolha Normativa Definitiva (`SPT_TXN_ARCHITECTURE_DECISION`)

- **Decisão Normativa Formal em Rascunho (`B03`):** **`SPT_TXN_ARCHITECTURE_DECISION=SIGNED_SELF_CONTAINED_WITH_SYNC_REVOCATION`** — **Opção A: Token assinado autocontido com consulta autoritativa síncrona de revogação**.
- **Justificativa *Steelman* da Alternativa Descartada (Opção B — Identificador opaco / `OPAQUE_AUTHORITY_HANDLE`):** A Opção B oferece menor exposição de metadados no `Parcel` Binder e revogação natural por eliminação do registro central. Contudo, ela é formalmente descartada como modo canônico porque: (1) concentra toda a carga de validação estrutural e de delegação em um ponto único vulnerável a amplificação de DoS; (2) impede a verificação criptográfica independente por cada serviço receptor exigida por `ID-I05`; e (3) rompe a paridade direta com decisões autocontidas assinadas de `AOS-AUTH-001` (`COSE_Sign1` Ed25519 / `ML-DSA-65`).
- **Coerência com `android17-spt-txn-issuance-v0.1.schema.json`:** enquanto `FREEZE_NOT_AUTHORIZED` e `SPT_TXN_BINDING=PROPOSED` permanecerem ativos até a assinatura de governança, o schema acompanhante mantém regras condicionais fechadas para ambos os modos de `representation_mode` (exigindo `binding_proof` não nulo e `opaque_handle_ref: null` em `SIGNED_SELF_CONTAINED_WITH_SYNC_REVOCATION`, e `opaque_handle_ref` fechado em `OPAQUE_AUTHORITY_HANDLE`), sem abrir brechas de escopo, TTL, usos ou revogação.

### 2.3 Critérios Normativos de Emissão e Rejeição *Fail-Closed* do `SPT-Txn`

Todo `SPT-Txn` emitido e verificado na fronteira Android 17 deve cumprir a ordem estrita de validação abaixo (qualquer falha interrompe imediatamente em modo *fail-closed*):

1. **Presença obrigatória:** ausência de `SPT-Txn` em chamada protegida falha fechado com `SPT_TXN_MISSING` (mapeado a `DENY` em `AOS-AUTH-001`).
2. **Envelope canônico, assinatura e cláusula normativa de transição PQC (`AOS-PQC-TRANSITION-POLICY-v0.1`):** codificação determinística `AOS-CBOR-C14N-1` encapsulada em `COSE_Sign1` (`protected = {1: -8, 3: "application/aos-capability+cbor", 4: kid}`, `unprotected = {}`, External AAD `ARKHE-AOS-AUTH-001-v1`, separador `AOS-AUTH-001:DECISION:v1`; suporte normativo a `EdDSA` e `ML-DSA-65` conforme `AOS-AUTH-001`). Em consumo *read-only* de `AOS-PQC-TRANSITION-POLICY-v0.1` (`dHi93Ie89Sc`), a assinatura de `SPT-Txn` com `Ed25519` (`EdDSA`) permanece em estado `deprecated` até `2027-12-31` e torna-se `disallowed` para novas emissões (`sign`) a partir de `2028-01-01` (`REJECT_FAIL_CLOSED`), exigindo transição para `Ed25519 + ML-DSA-65` (`HYBRID_ED25519_ML_DSA_65`) ou `ML-DSA-65` (`ML_DSA_65`); a verificação (`verify`) de assinaturas `Ed25519` isoladas a partir de `2028-01-01` é restrita exclusivamente a `legacy-use` com `legacy-provenance` pré-corte. Assinatura inválida, `kid` desconhecido ou campos desconhecidos falham fechado com `SPT_TXN_INVALID_BINDING`.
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

## 6. Matriz de Fechamento Normativo (`B02..B06`, `AND-ID-B03..B04`), Cenários Negativos (`NOT_RUN`) e Catálogo de Bloqueios (`AUT-B01..AUT-B08`)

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

### 6.3 Matriz de 12 Casos Negativos de Rejeição Estrutural do Schema (`AUT-NT-001..AUT-NT-012`, `NOT_RUN`)

<!-- BEGIN: NEGATIVE-TESTS-TABLE -->
| ID do Teste | Cenário Negativo (*Unbounded* / *Unrevoked* / *Drift*) | Invariante Protegido | Resultado Esperado no Schema | Status |
| --- | --- | --- | --- | --- |
| `AUT-NT-001` | `authority_scope.resource_scope` ou `permitted_actions` com curinga irrestrito (`*`, `**`, `all`, `any`) ou lista vazia | `AUT-I03` | Rejeição estrutural (*fail-closed*) pelo padrão fechado de escopo | `NOT_RUN` |
| `AUT-NT-002` | Emissão sem expiração (`ttl_ns` ou `monotonic_deadline_ns` ausente), `ttl_ns <= 0` ou `ttl_ns > 86400000000000` | `AUT-I04` | Rejeição estrutural (*fail-closed*) de janela temporal ilimitada | `NOT_RUN` |
| `AUT-NT-003` | Orçamento de uso ilimitado (`max_uses` ausente, `<= 0` ou `> 1024`) ou `atomic_reservation_required: false` | `AUT-I05` | Rejeição estrutural (*fail-closed*) de uso sem limite ou sem reserva atômica | `NOT_RUN` |
| `AUT-NT-004` | `delegation_depth > 8`, `max_delegation_depth > 8` ou `delegation_depth >= 1` com `parent_capability_id: null` | `AUT-I06` | Rejeição estrutural (*fail-closed*) de delegação ilimitada ou órfã | `NOT_RUN` |
| `AUT-NT-005` | `revocation_binding` ausente, `revocation_handle` vazio/ausente, `revocation_epoch < 1` ou `revocation_check_mode != "SYNCHRONOUS_AUTHORITATIVE"` | `AUT-I07` | Rejeição estrutural (*fail-closed*) de capacidade sem revogação síncrona | `NOT_RUN` |
| `AUT-NT-006` | Tentativa de habilitar sobreposição por cache local (`revocation_binding.cache_override_permitted: true`) | `AUT-I07` | Rejeição estrutural (*fail-closed*) pela constante `cache_override_permitted: false` | `NOT_RUN` |
| `AUT-NT-007` | Valor de `decision` fora do enum canônico de `AOS-AUTH-001` (ex.: alias legado singular sem o `S` ou `PERMIT`) | `AUT-I02` | Rejeição estrutural (*fail-closed*) contra deriva de enum | `NOT_RUN` |
| `AUT-NT-008` | Decisão `DENY`, `REQUIRES_HUMAN_APPROVAL`, `INDETERMINATE` ou `POLICY_UNAVAILABLE` com `denial_reason: null` ou vazio | `AUT-I02` | Rejeição estrutural (*fail-closed*) exigindo `denial_reason` não vazio | `NOT_RUN` |
| `AUT-NT-009` | `binding_proof.algorithm` fora do enum fechado de `AOS-AUTH-001` (`EdDSA`, `ML-DSA-65`) | `AUT-I08` | Rejeição estrutural (*fail-closed*) de algoritmo não autorizado | `NOT_RUN` |
| `AUT-NT-010` | Injeção de propriedade desconhecida na raiz ou em qualquer subobjeto do payload | `AUT-I10` | Rejeição estrutural (*fail-closed*) por `additionalProperties: false` | `NOT_RUN` |
| `AUT-NT-011` | Ausência de `process_start_identity`, `arguments_digest` malformado ou `nonce` fora do padrão hexadecimal anti-replay | `AUT-I08` | Rejeição estrutural (*fail-closed*) contra PID-reuse, TOCTOU e replay | `NOT_RUN` |
| `AUT-NT-012` | Modo `SIGNED_SELF_CONTAINED_WITH_SYNC_REVOCATION` com `binding_proof: null` ou modo `OPAQUE_AUTHORITY_HANDLE` com `opaque_handle_ref: null` | `AUT-I08` | Rejeição estrutural (*fail-closed*) da regra condicional do modo `B03` | `NOT_RUN` |
<!-- END: NEGATIVE-TESTS-TABLE -->

### 6.4 Catálogo de 8 Bloqueios de Governança (`AUT-B01..AUT-B08`)

Os 8 bloqueios abaixo mantêm todas as travas de não-autorização (`IMPLEMENTATION_NOT_AUTHORIZED`, `AIDL_COMPILATION_NOT_RUN`, `SELINUX_POLICY_NOT_IMPLEMENTED`, `SECURITY_TESTS_NOT_RUN`, `HOMOLOGATION_NOT_ESTABLISHED`, `DEVICE_TARGET_NOT_SELECTED`, `FREEZE_NOT_AUTHORIZED`):

<!-- BEGIN: BLOCKERS-TABLE -->
| ID | Bloqueio | Vínculo Upstream | Impacto / Trava Mantida | Status |
| --- | --- | --- | --- | --- |
| `AUT-B01` | Congelamento de governança da decisão `SPT-Txn` (`SIGNED_SELF_CONTAINED_WITH_SYNC_REVOCATION` vs. `OPAQUE_AUTHORITY_HANDLE`) pendente | `B03` | Mantém `SPT_TXN_BINDING=PROPOSED`, `IMPLEMENTATION_NOT_AUTHORIZED` e `FREEZE_NOT_AUTHORIZED` | `BLOCKED` |
| `AUT-B02` | Assinatura operacional de política por domínio para valores concretos de `max_delegation_depth`, teto de `ttl_ns` e teto de `max_uses` pendente | `B04` | Mantém `MAX_DELEGATION_DEPTH=SPECIFIED_AS_POLICY_PARAMETER` e `IMPLEMENTATION_NOT_AUTHORIZED` | `BLOCKED` |
| `AUT-B03` | Homologação de custódia de chaves (`kid`, rotação) sobre `AOS-CBOR-C14N-1` / `COSE_Sign1` / `RFC8785-JCS` para `binding_proof` pendente | `B05` | Mantém `IMPLEMENTATION_NOT_AUTHORIZED` e `FREEZE_NOT_AUTHORIZED` | `BLOCKED` |
| `AUT-B04` | Congelamento operacional de protocolo, SLA de latência e failover da autoridade de revogação síncrona (`revocation_handle` / `revocation_epoch`) pendente | `B06` | Mantém `IMPLEMENTATION_NOT_AUTHORIZED` e `HOMOLOGATION_NOT_ESTABLISHED` | `BLOCKED` |
| `AUT-B05` | Expansão da suíte consumidora Python em `tests/test_android17_authority_capability_issuance_contract.py` para validação de payloads inline do schema Draft 2020-12 | `PR 2` | Validação estrutural consumidora do schema fechada em CI; mantém `IMPLEMENTATION_NOT_AUTHORIZED`, `SECURITY_TESTS_NOT_RUN` (harness runtime), `DEVICE_TARGET_NOT_SELECTED` e `FREEZE_NOT_AUTHORIZED` | `CLOSED_IN_SCHEMA_TESTS` |
| `AUT-B06` | Interfaces AIDL em `device/arkhe/common/aidl/` fora de escopo nesta fase; transporte IPC concreto não compilado | `B07` | Mantém `AIDL_COMPILATION_NOT_RUN` e `IMPLEMENTATION_NOT_AUTHORIZED` | `BLOCKED` |
| `AUT-B07` | Seleção de dispositivo alvo Android 17, build AOSP/GKI de referência e políticas SELinux correspondentes pendentes | `B10` | Mantém `DEVICE_TARGET_NOT_SELECTED`, `GKI_MODIFICATION_NOT_AUTHORIZED`, `SELINUX_POLICY_NOT_IMPLEMENTED` e `IMPLEMENTATION_NOT_AUTHORIZED` | `BLOCKED` |
| `AUT-B08` | Revisão cruzada de segurança, execução em harness real para `AND-ISS-N001..AND-ISS-N006` / `AUT-NT-001..AUT-NT-012` e assinatura de governança para congelamento pendentes | `B11`, `B12` | Mantém `SECURITY_TESTS_NOT_RUN`, `HOMOLOGATION_NOT_ESTABLISHED` e `FREEZE_NOT_AUTHORIZED` | `BLOCKED` |
<!-- END: BLOCKERS-TABLE -->
