# Contrato Normativo de Emissão de Autoridade e Capacidades no Android 17 — `ARKHE-ANDROID17-AUTHORITY-AND-CAPABILITY-ISSUANCE-CONTRACT-v0.1`

> **AVISO EPISTÊMICO E ESTADO NORMATIVO ESTRITO (*FAIL-CLOSED* — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-ANDROID17-AUTHORITY-AND-CAPABILITY-ISSUANCE-CONTRACT-v0.1`
> - **Status / Classificação:** `SPECIFIED_DRAFT` (`Normative Contract Draft`)
> - **Versão:** `v0.1.0`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Loop Vinculado:** `atgpc2aVieE` (*Android 17 — Identidade, Autoridade, Emissão de Capacidades e Revogação Fail-Closed*)
> - **Schema Estrutural Acompanhante (Draft 2020-12):** `docs/contracts/android17-spt-txn-issuance-v0.1.schema.json`
> - **Contratos Canônicos Referenciados (Somente-Leitura, Sem Mutação):**
>   - `docs/contracts/AOS-AUTH-001.schema.json` (`AOS-AUTH-001`, `$id: https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json`)
>   - `docs/contracts/AOS-IDENTITY-BINDING-001.schema.json` (`AOS-IDENTITY-BINDING-001`)
>   - `docs/contracts/ARKHE-ANDROID17-BINDER-IDENTITY-DELEGATION-AND-REVOCATION-CONTRACT-v0.1.md` (Seções 4.2–4.3, Bloqueio `B03`)
>   - `docs/contracts/ARKHE-ANDROID17-IDENTITY-AND-BINDER-TRUST-CONTRACT-v0.1.md`
>   - `docs/contracts/android17-aos-bridge-mapping-v0.1.json`
> - **Escopo Estrito (PR 1 de 2 — Interface antes da Implementação):** Especificação documental normativa e JSON Schema Draft 2020-12 fechado (`additionalProperties: false`) para emissão de autoridade e capacidades (`SPT-Txn`) no Android 17, impondo limites estritos de escopo, janela temporal monotônica, orçamento de usos, profundidade de delegação e vinculação obrigatória de revogação síncrona autoritativa. Este documento **não** autoriza implementação de serviços, políticas SELinux reais, compilação AIDL, alterações em `update_engine`, Boot HAL ou GKI, nem congelamento normativo.

---

## 1. Propósito, Travas Obrigatórias e Regra de Não-Colisão (*Fail-Closed*)

Este documento especifica o contrato normativo em estágio `SPECIFIED_DRAFT` para emissão de autoridade e capacidades vinculadas a transações `SPT-Txn` (*Scoped Principal Transaction Token / Handle*) na fronteira Android 17 ↔ Arkhe-OS (`P2 ActionGate / Capability Authority` -> `P4 Execution Runtime`). Ele detalha a estrutura normativa proposta em `ARKHE-ANDROID17-BINDER-IDENTITY-DELEGATION-AND-REVOCATION-CONTRACT-v0.1.md` (§4.2–§4.3, Bloqueio `B03`) e a formaliza no schema fechado `docs/contracts/android17-spt-txn-issuance-v0.1.schema.json`, sem modificar `docs/contracts/AOS-AUTH-001.schema.json` nem qualquer contrato pré-existente.

### 1.1 Plano de Entrega em 2 PRs Sequenciais (`<= 2` Arquivos Novos por PR)

Para manter o orçamento mínimo de revisão e respeitar a disciplina **Interface antes da implementação**:

- **PR 1 (Contrato + Schema — este artefato):** adiciona exclusivamente `docs/contracts/ARKHE-ANDROID17-AUTHORITY-AND-CAPABILITY-ISSUANCE-CONTRACT-v0.1.md` e `docs/contracts/android17-spt-txn-issuance-v0.1.schema.json` (2 arquivos novos, 0 mutações em contratos existentes).
- **PR 2 (Validação Consumidora — subsequente):** adicionará `tests/test_android17_authority_capability_issuance_contract.py` (1 arquivo novo), incluindo o teste consumidor fail-closed `tests/test_android17_authority_capability_issuance_contract.py::test_spt_txn_schema_rejects_unbounded_or_unrevoked_payloads` validando contrato, schema e payloads positivos/negativos inline contra `docs/contracts/AOS-AUTH-001.schema.json`.

### 1.2 Matriz de Estados e Travas Obrigatórias Preservadas Literalmente

Todas as 12 travas e declarações de estado abaixo são normativas e devem permanecer preservadas literalmente enquanto os bloqueios `AUT-B01..AUT-B08` (e `B01..B12` upstream) não forem fechados:

<!-- BEGIN: MANDATORY-STATE-LOCKS -->
| Dimensão / Trava | Estado Literal Obrigatório | Regra *Fail-Closed* |
| --- | --- | --- |
| Contrato de emissão de autoridade | `AUTHORITY_ISSUANCE_CONTRACT=SPECIFIED_DRAFT` | Especificação normativa e schema Draft 2020-12 em estágio de rascunho fechado, sem autorização de implementação. |
| Vinculação de `SPT-Txn` | `SPT_TXN_BINDING=PROPOSED` | Ambas as representações candidatas do Bloqueio `B03` permanecem modeladas no schema sem congelamento prematuro. |
| Profundidade máxima de delegação | `MAX_DELEGATION_DEPTH=SPECIFIED_AS_POLICY_PARAMETER` | `max_delegation_depth` definido por política ativa dentro do teto canônico `0..8` de `AOS-AUTH-001`. |
| Autorização de implementação | `IMPLEMENTATION_NOT_AUTHORIZED` | **NÃO** implementar serviços emissores, daemons `system_ext`, adaptadores Binder ou políticas SELinux a partir deste rascunho. |
| Compilação AIDL | `AIDL_COMPILATION_NOT_RUN` | Nenhuma compilação AIDL foi executada; `device/arkhe/common/aidl/` permanece intocado. |
| Testes de segurança | `SECURITY_TESTS_NOT_RUN` | Todos os 12 cenários negativos (`AUT-NT-001..AUT-NT-012`) permanecem estritamente em estado `NOT_RUN`. |
| Homologação | `HOMOLOGATION_NOT_ESTABLISHED` | Nenhuma homologação de segurança, dispositivo ou conformidade operacional foi estabelecida. |
| Seleção de dispositivo alvo | `DEVICE_TARGET_NOT_SELECTED` | Nenhum dispositivo Android 17, SoC ou build AOSP/GKI de referência foi selecionado. |
| Modificação de GKI | `GKI_MODIFICATION_NOT_AUTHORIZED` | Nenhuma modificação no *Generic Kernel Image* (GKI) ou no driver Binder está autorizada. |
| Integração de boot | `BOOT_INTEGRATION_NOT_AUTHORIZED` | Nenhuma alteração em cadeia de boot, AVB ou Boot HAL está autorizada. |
| Modificação de OTA | `OTA_MODIFICATION_NOT_AUTHORIZED` | Nenhuma modificação em `update_engine` ou pipeline OTA nativo está autorizada. |
| Congelamento do contrato | `FREEZE_NOT_AUTHORIZED` | Congelamento normativo e promoção de versão permanecem estritamente bloqueados. |
<!-- END: MANDATORY-STATE-LOCKS -->

### 1.3 Regra de Não-Colisão e Política Somente-Leitura

Este contrato é estritamente aditivo. Ele **não** modifica, duplica nem substitui:

- `docs/contracts/AOS-AUTH-001.schema.json` (fonte canônica somente-leitura para os enums `decision` e `signature.algorithm`, bem como para o teto `delegation_depth <= 8` e formatos de `arguments_digest`, `nonce`, `process_start_identity` e `approval_reference`);
- `docs/contracts/ARKHE-ANDROID17-BINDER-IDENTITY-DELEGATION-AND-REVOCATION-CONTRACT-v0.1.md`;
- `docs/contracts/ARKHE-ANDROID17-IDENTITY-AND-BINDER-TRUST-CONTRACT-v0.1.md`;
- `docs/contracts/android17-aos-bridge-mapping-v0.1.json`;
- `device/arkhe/common/aidl/` ou quaisquer testes existentes no repositório.

---

## 2. Princípios Formais e 10 Invariantes de Emissão (`AUT-I01..AUT-I10`)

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
| `AUT-I02` | Veredito Canônico Fechado (`AOS-AUTH-001`) | O campo `decision` utiliza exclusivamente o enum fechado de `AOS-AUTH-001.schema.json` (`ALLOW`, `DENY`, `REQUIRES_HUMAN_APPROVAL`, `INDETERMINATE`, `POLICY_UNAVAILABLE`). O alias legado `REQUIRE_HUMAN_APPROVAL` é rejeitado; `POLICY_UNAVAILABLE` e `INDETERMINATE` nunca equivalem a `ALLOW`; toda decisão `!= ALLOW` exige `denial_reason` não vazio. |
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

## 3. Modelo de Emissão de `SPT-Txn` e Cobertura Estrutural do Bloqueio `B03`

Conforme `ARKHE-ANDROID17-BINDER-IDENTITY-DELEGATION-AND-REVOCATION-CONTRACT-v0.1.md` (§4.3, Bloqueio `B03`), a escolha definitiva entre as duas representações arquiteturais de `SPT-Txn` permanece aberta (`SPT_TXN_BINDING=PROPOSED`) até decisão formal de governança. Para evitar congelamento prematuro sem abrir brechas estruturais, o schema `android17-spt-txn-issuance-v0.1.schema.json` modela explicitamente ambos os modos sob o campo discriminador fechado `representation_mode`, impondo a ambos todos os limites de escopo, TTL, usos, delegação e revogação síncrona:

| Modo (`representation_mode`) | Semântica Normativa | Requisitos Estruturais no Schema |
| --- | --- | --- |
| `SIGNED_SELF_CONTAINED_WITH_SYNC_REVOCATION` | Token assinado autocontido com verificação criptográfica local de escopo, principal e argumentos, mantendo **obrigatoriamente** a consulta autoritativa síncrona de revogação antes de autorizar a chamada protegida. | Exige `binding_proof` não nulo (`algorithm ∈ {"EdDSA", "ML-DSA-65"}`, `key_id`, `value`) e `opaque_handle_ref: null`, além de `revocation_binding` completo (`SYNCHRONOUS_AUTHORITATIVE`, `cache_override_permitted: false`). |
| `OPAQUE_AUTHORITY_HANDLE` | Identificador opaco sem estado decodificável pelo chamador, resolvido integralmente contra a autoridade central a cada chamada protegida (combinando resolução de escopo e checagem síncrona de revogação). | Exige `opaque_handle_ref` não vazio (`^[0-9a-f]{32,128}$` ou prefixo `spt-opaque:` validado pelo schema) e mantém obrigatórios `revocation_binding`, `authority_scope`, `ttl_ns`, `max_uses`, `delegation_depth` e `process_start_identity` no envelope de emissão da autoridade. |

> **Preservação do Bloqueio `B03`:** A existência de um schema fechado para ambos os modos **não** fecha `B03` nem autoriza implementação (`IMPLEMENTATION_NOT_AUTHORIZED`). O fechamento de `B03` exigirá seleção formal de um modo canônico (ou perfil explícito de coexistência) e encerramento dos bloqueios `AUT-B01..AUT-B08`.

---

## 4. Alinhamento Somente-Leitura com `AOS-AUTH-001.schema.json`

O schema `docs/contracts/android17-spt-txn-issuance-v0.1.schema.json` consome em modo **somente-leitura** as definições normativas de `docs/contracts/AOS-AUTH-001.schema.json` sem introduzir mutação nem deriva de enums:

| Elemento em `android17-spt-txn-issuance-v0.1.schema.json` | Referência Canônica em `AOS-AUTH-001.schema.json` | Regra de Paridade (*Fail-Closed*) |
| --- | --- | --- |
| `decision` (`$defs/AosAuthDecision`) | `#/properties/decision/enum` | Paridade exata 1:1: `["ALLOW", "DENY", "REQUIRES_HUMAN_APPROVAL", "INDETERMINATE", "POLICY_UNAVAILABLE"]`. |
| `binding_proof.algorithm` (`$defs/AosAuthSignatureAlgorithm`) | `#/properties/signature/properties/algorithm/enum` | Paridade exata 1:1: `["EdDSA", "ML-DSA-65"]`. |
| `denial_reason` | `#/properties/denial_reason` + `#/allOf/2` | Obrigatório como string não vazia sempre que `decision != "ALLOW"`. |
| `delegation_depth` & `parent_capability_id` | `#/properties/delegation_depth` (`0..8`) + `#/allOf/0..1` | `delegation_depth == 0 ⇒ parent_capability_id == null`; `delegation_depth >= 1 ⇒ parent_capability_id` string não vazia. |
| `revocation_binding.revocation_epoch` | `#/properties/revocation_epoch` (`minimum: 1`) | Inteiro monotônico `>= 1` vinculado à época autoritativa de revogação. |
| `max_uses` | `#/properties/max_uses` (`minimum: 1`) | Restrito adicionalmente no contrato Android 17 para `1 <= max_uses <= 1024` (rejeita orçamento ilimitado). |
| `arguments_digest` | `#/properties/arguments_digest` (`^sha256:[0-9a-f]{64}$`) | Digest SHA-256 canônico obrigatório anti-substituição pós-aprovação. |
| `nonce` | `#/properties/nonce` (`^[0-9a-f]{32,128}$`) | Nonce hexadecimal anti-replay de uso único. |
| `process_start_identity` | `#/properties/process_start_identity` | Tupla fechada (`pid`, `start_time_ns`, `boot_id`) anti-PID-reuse. |
| `approval_reference` | `#/properties/approval_reference` | Objeto vinculado (`approval_id`, `approver_principal_id`, `bound_arguments_digest`, `bound_capability_id`, `approved_at_ns`, `signature`) ou `null`. |
| `immutable_contract_refs.auth` | `$id` de `AOS-AUTH-001.schema.json` | Constante imutável `"https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json"`. |

---

## 5. Matriz de 12 Casos Negativos de Rejeição Estrutural (`AUT-NT-001..AUT-NT-012`)

Todos os 12 cenários negativos abaixo permanecem estritamente em estado `NOT_RUN` (`SECURITY_TESTS_NOT_RUN`) nesta fase documental. A validação estrutural automatizada do schema sobre payloads positivos e negativos inline será entregue no **PR 2** em `tests/test_android17_authority_capability_issuance_contract.py::test_spt_txn_schema_rejects_unbounded_or_unrevoked_payloads`.

<!-- BEGIN: NEGATIVE-TESTS-TABLE -->
| ID do Teste | Cenário Negativo (*Unbounded* / *Unrevoked* / *Drift*) | Invariante Protegido | Resultado Esperado no Schema | Status |
| --- | --- | --- | --- | --- |
| `AUT-NT-001` | `authority_scope.resource_scope` ou `permitted_actions` com curinga irrestrito (`*`, `**`, `all`, `any`) ou lista vazia | `AUT-I03` | Rejeição estrutural (*fail-closed*) pelo padrão fechado de escopo | `NOT_RUN` |
| `AUT-NT-002` | Emissão sem expiração (`ttl_ns` ou `monotonic_deadline_ns` ausente), `ttl_ns <= 0` ou `ttl_ns > 86400000000000` | `AUT-I04` | Rejeição estrutural (*fail-closed*) de janela temporal ilimitada | `NOT_RUN` |
| `AUT-NT-003` | Orçamento de uso ilimitado (`max_uses` ausente, `<= 0` ou `> 1024`) ou `atomic_reservation_required: false` | `AUT-I05` | Rejeição estrutural (*fail-closed*) de uso sem limite ou sem reserva atômica | `NOT_RUN` |
| `AUT-NT-004` | `delegation_depth > 8`, `max_delegation_depth > 8` ou `delegation_depth >= 1` com `parent_capability_id: null` | `AUT-I06` | Rejeição estrutural (*fail-closed*) de delegação ilimitada ou órfã | `NOT_RUN` |
| `AUT-NT-005` | `revocation_binding` ausente, `revocation_handle` vazio/ausente, `revocation_epoch < 1` ou `revocation_check_mode != "SYNCHRONOUS_AUTHORITATIVE"` | `AUT-I07` | Rejeição estrutural (*fail-closed*) de capacidade sem revogação síncrona | `NOT_RUN` |
| `AUT-NT-006` | Tentativa de habilitar sobreposição por cache local (`revocation_binding.cache_override_permitted: true`) | `AUT-I07` | Rejeição estrutural (*fail-closed*) pela constante `cache_override_permitted: false` | `NOT_RUN` |
| `AUT-NT-007` | Valor de `decision` fora do enum canônico de `AOS-AUTH-001` (ex.: alias legado `REQUIRE_HUMAN_APPROVAL` ou `PERMIT`) | `AUT-I02` | Rejeição estrutural (*fail-closed*) contra deriva de enum | `NOT_RUN` |
| `AUT-NT-008` | Decisão `DENY`, `REQUIRES_HUMAN_APPROVAL`, `INDETERMINATE` ou `POLICY_UNAVAILABLE` com `denial_reason: null` ou vazio | `AUT-I02` | Rejeição estrutural (*fail-closed*) exigindo `denial_reason` não vazio | `NOT_RUN` |
| `AUT-NT-009` | `binding_proof.algorithm` fora do enum fechado de `AOS-AUTH-001` (`EdDSA`, `ML-DSA-65`) | `AUT-I08` | Rejeição estrutural (*fail-closed*) de algoritmo não autorizado | `NOT_RUN` |
| `AUT-NT-010` | Injeção de propriedade desconhecida na raiz ou em qualquer subobjeto do payload | `AUT-I10` | Rejeição estrutural (*fail-closed*) por `additionalProperties: false` | `NOT_RUN` |
| `AUT-NT-011` | Ausência de `process_start_identity`, `arguments_digest` malformado ou `nonce` fora do padrão hexadecimal anti-replay | `AUT-I08` | Rejeição estrutural (*fail-closed*) contra PID-reuse, TOCTOU e replay | `NOT_RUN` |
| `AUT-NT-012` | Modo `SIGNED_SELF_CONTAINED_WITH_SYNC_REVOCATION` com `binding_proof: null` ou modo `OPAQUE_AUTHORITY_HANDLE` com `opaque_handle_ref: null` | `AUT-I08` | Rejeição estrutural (*fail-closed*) da regra condicional do modo `B03` | `NOT_RUN` |
<!-- END: NEGATIVE-TESTS-TABLE -->

---

## 6. Catálogo de 8 Bloqueios (`AUT-B01..AUT-B08`)

Os 8 bloqueios abaixo mantêm todas as travas de não-autorização (`IMPLEMENTATION_NOT_AUTHORIZED`, `AIDL_COMPILATION_NOT_RUN`, `SECURITY_TESTS_NOT_RUN`, `HOMOLOGATION_NOT_ESTABLISHED`, `DEVICE_TARGET_NOT_SELECTED`, `FREEZE_NOT_AUTHORIZED`):

<!-- BEGIN: BLOCKERS-TABLE -->
| ID | Bloqueio | Vínculo Upstream | Impacto / Trava Mantida | Status |
| --- | --- | --- | --- | --- |
| `AUT-B01` | Decisão arquitetural definitiva de `SPT-Txn` entre `SIGNED_SELF_CONTAINED_WITH_SYNC_REVOCATION` e `OPAQUE_AUTHORITY_HANDLE` pendente | `B03` | Mantém `SPT_TXN_BINDING=PROPOSED`, `IMPLEMENTATION_NOT_AUTHORIZED` e `FREEZE_NOT_AUTHORIZED` | `BLOCKED` |
| `AUT-B02` | Política formal por domínio definindo valores concretos de `max_delegation_depth`, teto de `ttl_ns` e teto de `max_uses` pendente | `B04` | Mantém `MAX_DELEGATION_DEPTH=SPECIFIED_AS_POLICY_PARAMETER` e `IMPLEMENTATION_NOT_AUTHORIZED` | `BLOCKED` |
| `AUT-B03` | Especificação criptográfica canônica de serialização (`AOS-CBOR-C14N-1` / `COSE_Sign1` / `RFC8785-JCS`) e custódia de chaves (`kid`, rotação) para `binding_proof` pendente | `B05` | Mantém `IMPLEMENTATION_NOT_AUTHORIZED` e `FREEZE_NOT_AUTHORIZED` | `BLOCKED` |
| `AUT-B04` | Protocolo, SLA de latência e failover da autoridade de revogação síncrona (`revocation_handle` / `revocation_epoch`) não congelados | `B06` | Mantém `IMPLEMENTATION_NOT_AUTHORIZED` e `HOMOLOGATION_NOT_ESTABLISHED` | `BLOCKED` |
| `AUT-B05` | Suíte consumidora Python do PR 2 (`tests/test_android17_authority_capability_issuance_contract.py`) ainda pendente de entrega sequencial | PR 2 | Mantém validação de contrato pendente de fechamento no PR 2 | `BLOCKED` |
| `AUT-B06` | Interfaces AIDL em `device/arkhe/common/aidl/` fora de escopo nesta fase; transporte IPC concreto não compilado | `B07` | Mantém `AIDL_COMPILATION_NOT_RUN` e `IMPLEMENTATION_NOT_AUTHORIZED` | `BLOCKED` |
| `AUT-B07` | Seleção de dispositivo alvo Android 17, build AOSP/GKI de referência e políticas SELinux correspondentes pendentes | `B10` | Mantém `DEVICE_TARGET_NOT_SELECTED`, `GKI_MODIFICATION_NOT_AUTHORIZED` e `IMPLEMENTATION_NOT_AUTHORIZED` | `BLOCKED` |
| `AUT-B08` | Revisão cruzada de segurança, execução em harness real para `AUT-NT-001..AUT-NT-012` e assinatura de governança para congelamento pendentes | `B11`, `B12` | Mantém `SECURITY_TESTS_NOT_RUN`, `HOMOLOGATION_NOT_ESTABLISHED` e `FREEZE_NOT_AUTHORIZED` | `BLOCKED` |
<!-- END: BLOCKERS-TABLE -->
