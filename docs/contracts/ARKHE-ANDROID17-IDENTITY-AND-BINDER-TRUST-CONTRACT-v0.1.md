# Contrato Normativo de Identidade e Confiança Binder no Android 17 — `ARKHE-ANDROID17-IDENTITY-AND-BINDER-TRUST-CONTRACT-v0.1`

> **AVISO EPISTÊMICO E TRAVAS NORMATIVAS ESTRITAS (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-ANDROID17-IDENTITY-AND-BINDER-TRUST-CONTRACT-v0.1`
> - **Versão:** `v0.1.0 · Normative Draft`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Bloqueio Fechado no Plano Normativo:** `AND-B07` (*Identidade de chamador e fronteira de confiança Binder / AIDL no Android 17*)
> - **Invariante de Recuperação Preservado:** `AND-I07` (*Preservação integral da recuperação nativa Android*)
> - **Contratos Canônicos Referenciados (sem duplicação):** `docs/contracts/AOS-AUTH-001.schema.json` (`AOS-AUTH-001`) e `docs/contracts/AOS-IDENTITY-BINDING-001.schema.json` (`AOS-IDENTITY-BINDING-001`)
> - **Separação Normativa Obrigatória:** `IDENTITY != AUTHORITY` e `TRANSPORT != AUTHORIZATION`
> - **Equação Canônica de Delegação Atenuada:** `EffectiveAuthority = Issuer ∩ Parent ∩ Delegation ∩ Policy ∩ Runtime`

---

## 1. Propósito, Escopo e Travas Obrigatórias (*Fail-Closed*)

Este documento estabelece o contrato normativo de identidade de chamador, fronteira de transporte IPC Binder/AIDL, composição de planos de segurança, chamadas entre serviços internos (`system_ext`), delegação estritamente atenuada e revogação monotônica para o perfil futuro **Arkhe-OS sobre Android 17**.

A materialização deste contrato fecha exclusivamente o bloqueio documental **`AND-B07`** no plano normativo. Ele **não** autoriza código de serviço Binder, definição `.aidl`, arquivos `Android.bp`/`Android.mk`, seleção de dispositivo/SoC, modificação de GKI, integração de boot, alteração de OTA ou congelamento de especificação.

### 1.1 Travas Obrigatórias Vigentes (`FAIL-CLOSED`)

Enquanto este contrato permanecer em estado `v0.1.0 · Normative Draft`, vigoram sem exceção as seis travas obrigatórias abaixo:

| Controle / Dimensão | Trava Obrigatória | Regra *Fail-Closed* |
| --- | --- | --- |
| **Seleção de hardware / dispositivo / SoC** | `DEVICE_TARGET_NOT_SELECTED` | Nenhum dispositivo, placa de referência, família de silício ou SoC concreto está selecionado nesta etapa. |
| **Implementação de serviço Binder / AIDL** | `IMPLEMENTATION_NOT_AUTHORIZED` | Nenhuma implementação de serviço Binder, interface `.aidl`, daemon `system_ext` ou binding nativo está autorizada neste contrato. |
| **Generic Kernel Image (GKI)** | `GKI_MODIFICATION_NOT_AUTHORIZED` | Nenhuma modificação no kernel GKI, módulos de kernel ou driver Binder upstream está autorizada. |
| **Integração de Boot / Verified Boot** | `BOOT_INTEGRATION_NOT_AUTHORIZED` | Nenhuma integração em cadeia de boot, `init`, `avb` ou partições de inicialização está autorizada. |
| **Sistema de Atualização OTA** | `OTA_MODIFICATION_NOT_AUTHORIZED` | Nenhuma modificação no pipeline OTA, `update_engine` ou metadados de atualização está autorizada. |
| **Congelamento (Freeze)** | `FREEZE_NOT_AUTHORIZED` | O congelamento deste contrato e a promoção para implementação ou homologação permanecem bloqueados. |

---

## 2. Modelo de Identidade Binder e Separação de Payload AIDL

### 2.1 Princípios Invioláveis

```text
IDENTITY != AUTHORITY
TRANSPORT != AUTHORIZATION
```

1. **`IDENTITY != AUTHORITY`:** identificar criptograficamente ou via kernel quem invocou uma transação Binder **jamais** concede autoridade para executar uma ação protegida. Toda ação protegida exige decisão assinada `ALLOW` conforme `AOS-AUTH-001` (`docs/contracts/AOS-AUTH-001.schema.json`).
2. **`TRANSPORT != AUTHORIZATION`:** conseguir localizar um serviço no `servicemanager`, estabelecer uma sessão Binder, passar pela política SELinux ou possuir uma permissão Android (`android.permission.*`) indica apenas elegibilidade de transporte/canal — **nunca** autorização efetiva.

### 2.2 Atributos de Identidade Derivados Exclusivamente do Kernel / Transporte Binder

Na fronteira de recepção Binder, a identidade observada do chamador (`BinderCallerIdentity`) deve ser derivada **exclusivamente** de metadados fornecidos pelo kernel/driver Binder no contexto da transação corrente:

- **`callingUid`**: UID efetivo do processo chamador entregue pelo driver Binder (ex.: `IPCThreadState::getCallingUid()`), distinguindo `appId` e `userId` em perfis multiusuário.
- **`callingPid`**: PID do processo chamador entregue pelo driver Binder (ex.: `IPCThreadState::getCallingPid()`), **insuficiente isoladamente** contra reutilização de PID (*PID reuse*).
- **Contexto SELinux do peer**: rótulo de segurança SELinux autenticado pelo kernel para o chamador da transação Binder (ex.: `getCallingSid()` / contexto SELinux do peer entregue pelo transporte), rejeitado em modo *fail-closed* se ausente, vazio ou malformado.
- **Vinculação anti-PID-reuse (`process_start_identity`)**: alinhado ao contrato canônico `AOS-AUTH-001` (`AOS-FX-006`), qualquer vinculação de sessão ou capacidade ao chamador deve associar `callingPid` à tupla imutável `process_start_identity` (`pid`, `start_time_ns`, `boot_id`). Se `callingPid` não corresponder ao `start_time_ns` e `boot_id` registrados, a requisição é rejeitada imediatamente (`DENY`).

### 2.3 Separação Estrita de Campos Declarados em Payload AIDL

Campos presentes no payload AIDL (como `claimed_uid`, `claimed_pid`, `package_name`, `principal_id`, `role`, `caller_context`, `is_system`, `delegated_by`) são tratados como **entrada não confiável do cliente**:

1. Campos de payload AIDL **nunca** podem substituir, sobrescrever ou complementar a ausência de `callingUid`, `callingPid` ou contexto SELinux do peer.
2. Qualquer divergência entre um identificador autodeclarado no payload AIDL e a identidade verificada pelo kernel/transporte Binder deve resultar em rejeição imediata *fail-closed* (`DENY`) e registro auditável do evento de *spoofing*.
3. Os argumentos efetivos da chamada AIDL devem ser vinculados por resumo criptográfico canônico (`arguments_digest`, conforme `AOS-AUTH-001`), impedindo substituição pós-avaliação (*TOCTOU* de argumentos).

---

## 3. Composição `SELinux/Android Permission (P5)` -> `ActionGate / AOS-AUTH-001 (P2)`

A arquitetura de decisão no Android 17 impõe uma composição estritamente unidirecional e não-amplificadora entre o plano de plataforma (`P5`) e o plano normativo de autoridade (`P2`):

```text
SELinux/Android Permission (P5)  ──[pré-filtro de canal]──>  ActionGate / AOS-AUTH-001 (P2)
         (NUNCA implica ALLOW)                                (único ponto que decide ALLOW)
```

### 3.1 Regras Normativas de Composição

1. **`P5` é condição necessária de isolamento, nunca suficiente de autorização:** uma política SELinux permissiva ao domínio chamador, uma permissão Android (`signature`, `privileged`, `runtime` ou `normal`) ou o sucesso de uma conexão Binder **jamais** implica `ALLOW`.
2. **Nenhuma promoção implícita de `P5` para `P2`:** nenhum serviço receptor pode converter a presença de uma permissão Android ou de um `callingUid` privilegiado em decisão `ALLOW` sem consulta e verificação criptográfica de uma decisão válida de `ActionGate / AOS-AUTH-001 (P2)`.
3. **Alinhamento estrito a `AOS-AUTH-001` (sem duplicação de schema):** o conjunto fechado de vereditos consumidos de `P2` segue exclusivamente `docs/contracts/AOS-AUTH-001.schema.json`:
   - `ALLOW`: único veredito que autoriza o despacho da ação, estritamente limitado a `target_resource`, `action`, `authorized_scope`, `arguments_digest`, `nonce`, `max_uses`, `monotonic_deadline_ns` e `revocation_epoch`.
   - `DENY`: bloqueio imediato e determinístico.
   - `REQUIRES_HUMAN_APPROVAL`: bloqueio até apresentação de `approval_reference` criptograficamente vinculada (`bound_arguments_digest` e `bound_capability_id`).
   - `INDETERMINATE`: falha fechada obrigatória — **nunca** equivale a `ALLOW`.
   - `POLICY_UNAVAILABLE`: falha fechada obrigatória — **nunca** equivale a `ALLOW`.
4. **Vinculação de identidade sem concessão de autoridade:** toda tradução de `BinderCallerIdentity` para `canonical_agent_id` / `principal_id` segue `docs/contracts/AOS-IDENTITY-BINDING-001.schema.json`, mantendo `grants_arkhe_authority = false`.

---

## 4. Serviços Internos (`system_ext`), Delegação Estritamente Atenuada e Revogação Monotônica

### 4.1 Regras de Chamadas entre Serviços Internos (`system_ext`)

Serviços internos eventualmente hospedados na partição `system_ext` (quando e se autorizados em etapa futura após remoção de `IMPLEMENTATION_NOT_AUTHORIZED`) estão sujeitos às mesmas fronteiras *Zero-Trust* que clientes externos:

1. **Vedação a *Confused Deputy*:** um serviço intermediário em `system_ext` **não** pode usar sua própria identidade Binder (`callingUid` / contexto SELinux de serviço) para executar uma ação em nome de um chamador menos privilegiado sem propagar uma cadeia de delegação explicitamente verificável em `ActionGate / AOS-AUTH-001`.
2. **Restrição a `clearCallingIdentity()`:** qualquer uso de `clearCallingIdentity()` / `restoreCallingIdentity()` para operações técnicas de plataforma **nunca** pode eliminar a identidade original do principal nem substituir a verificação de `EffectiveAuthority` no `ActionGate / AOS-AUTH-001`.
3. **Sem confiança implícita intra-partição:** residir em `system_ext` ou compartilhar grupo/assinatura de partição não concede isenção de `AOS-AUTH-001` nem promove `TRANSPORT` para `AUTHORIZATION`.

### 4.2 Delegação Estritamente Atenuada

Toda delegação entre chamador original e serviço intermediário deve obedecer à equação normativa de interseção estrita:

```text
EffectiveAuthority = Issuer ∩ Parent ∩ Delegation ∩ Policy ∩ Runtime
```

Regras obrigatórias de atenuação (alinhadas a `AOS-AUTH-001` e `AOS-FX-005`):

1. **Interseção monotônica:** o conjunto de recursos, ações, prazos (`monotonic_deadline_ns`) e usos (`max_uses`) derivados deve ser sempre um subconjunto igual ou mais restrito que o da capacidade pai (`Parent`).
2. **Proibição de delegação amplificadora:** qualquer tentativa de expandir escopo, adicionar ações fora de `permitted_actions`, estender prazo monotônico ou contornar restrições de `Policy` ou `Runtime` é rejeitada imediatamente (`DENY`).
3. **Cadeia limitada e rastreável:** toda capacidade delegada exige `parent_capability_id` não nulo, capacidade pai com `delegable = true` e `delegation_depth` estritamente limitado ao intervalo `0..8` definido em `AOS-AUTH-001`.

### 4.3 Revogação Monotônica e Preservação da Recuperação Nativa Android (`AND-I07`)

1. **Estado monotônico de revogação:** o verificador mantém estado monotônico `(revocation_epoch, sequence)` com persistência resistente a retrocesso. Qualquer capacidade cuja `revocation_epoch` seja inferior à época local vigente ou cujo estado de revogação não possa ser confirmado falha fechada (`DENY` / `POLICY_UNAVAILABLE`).
2. **Reserva atômica antes do despacho:** capacidades com `max_uses` limitado devem realizar reserva atômica local antes de acionar qualquer efeito colateral, bloqueando *replay* concorrente (`AOS-FX-037`).
3. **Preservação obrigatória de `AND-I07` (Recuperação Nativa Android):** mecanismos de revogação monotônica, bloqueio *fail-closed* do `ActionGate` ou indisponibilidade do avaliador de políticas **jamais** podem bloquear, corromper, interceptar ou degradar destrutivamente os fluxos de recuperação nativa do Android (como *Safe Mode*, *Rescue Party*, recuperação de sistema e retorno seguro de partição).
4. **Não-escalação sob recuperação:** preservar `AND-I07` significa não interferir na recuperação nativa da plataforma; isso **nunca** autoriza elevar privilégios ou conceder `ALLOW` a operações protegidas do Arkhe-OS durante estado degradado ou de recuperação.

---

## 5. Matriz de Cenários Negativos Mínimos (`BND-N001..N010`)

A tabela abaixo define os **10 cenários negativos obrigatórios** que devem ser verificados em qualquer implementação ou homologação futura. Todos os cenários permanecem em estado documental `NOT_RUN` enquanto `IMPLEMENTATION_NOT_AUTHORIZED` estiver vigente.

| ID | Categoria de Ameaça | Cenário Negativo (Entrada / Condição Adversarial) | Comportamento Obrigatório (*Fail-Closed*) | Status |
| --- | --- | --- | --- | --- |
| `BND-N001` | Spoofing de payload AIDL | Cliente envia `claimed_uid`, `claimed_pid` ou `package_name` no payload AIDL divergente de `callingUid`, `callingPid` ou contexto SELinux do peer entregues pelo kernel Binder. | Rejeição imediata (`DENY`); identidade do payload ignorada; `IDENTITY != AUTHORITY` preservado e incidente auditado. | `NOT_RUN` |
| `BND-N002` | Reutilização de PID (*PID reuse*) | Novo processo assume `callingPid` anteriormente autorizado, mas com `start_time_ns` ou `boot_id` divergente da `process_start_identity` vinculada em `AOS-AUTH-001`. | Rejeição imediata (`DENY`); bloqueio de confusão de processo (`AOS-FX-006`). | `NOT_RUN` |
| `BND-N003` | Escalação via serviço intermediário (`system_ext`) | Serviço interno em `system_ext` invoca operação privilegiada após `clearCallingIdentity()` ou usando sua própria identidade Binder sem cadeia de delegação válida do chamador original (*confused deputy*). | Rejeição imediata (`DENY`); proibida escalação via serviço intermediário em `system_ext`. | `NOT_RUN` |
| `BND-N004` | Delegação amplificadora | Serviço ou cliente apresenta capacidade derivada tentando expandir escopo, ações ou prazo além de `EffectiveAuthority = Issuer ∩ Parent ∩ Delegation ∩ Policy ∩ Runtime`, ou delegando com `delegable = false` / `delegation_depth > 8`. | Rejeição imediata (`DENY`); delegação amplificadora bloqueada em modo *fail-closed*. | `NOT_RUN` |
| `BND-N005` | Promoção implícita de `P5` para `P2` | Chamador possui permissão Android válida (`SELinux/Android Permission (P5)`) e conexão Binder ativa, mas não apresenta decisão assinada `ALLOW` de `ActionGate / AOS-AUTH-001 (P2)`. | Rejeição imediata (`DENY`); `TRANSPORT != AUTHORIZATION` garantido; permissão Android jamais implica `ALLOW`. | `NOT_RUN` |
| `BND-N006` | Contexto SELinux do peer ausente ou inválido | Transação Binder chega com contexto SELinux do peer ausente, vazio, malformado ou fora do domínio esperado pelo canal `P5`. | Rejeição imediata (`DENY` / `INDETERMINATE`); nunca promove para `ALLOW`. | `NOT_RUN` |
| `BND-N007` | Replay e adulteração de argumentos (`arguments_digest`) | Cliente reutiliza `nonce` já consumido, excede `max_uses` ou altera campos do payload AIDL após emissão da autorização, causando divergência em `arguments_digest`. | Rejeição imediata (`DENY`); bloqueio anti-replay e anti-TOCTOU de argumentos. | `NOT_RUN` |
| `BND-N008` | Regressão ou defasagem de revogação monotônica | Chamador apresenta capacidade revogada ou com `revocation_epoch` anterior ao estado monotônico local `(revocation_epoch, sequence)`, ou com consulta de revogação indisponível. | Rejeição imediata (`DENY` / `POLICY_UNAVAILABLE`); vedado aceitar época regressiva. | `NOT_RUN` |
| `BND-N009` | Falha ou indisponibilidade do avaliador (`P2`) | Avaliador `ActionGate / AOS-AUTH-001 (P2)` falha, expira por timeout ou retorna `POLICY_UNAVAILABLE` ou `INDETERMINATE` durante transação Binder válida em `P5`. | Bloqueio *fail-closed* imediato; `POLICY_UNAVAILABLE` e `INDETERMINATE` jamais fazem fallback para `ALLOW`. | `NOT_RUN` |
| `BND-N010` | Interferência na recuperação nativa Android (`AND-I07`) | Evento de revogação monotônica ou falha do avaliador `P2` tenta bloquear, interceptar ou corromper o caminho de recuperação nativa Android (`AND-I07`), ou tenta usar o estado de recuperação para conceder `ALLOW` a ações Arkhe. | Preservação estrita de `AND-I07` (recuperação nativa não bloqueada) e manutenção de `DENY` para todas as ações protegidas do Arkhe-OS. | `NOT_RUN` |

---

## 6. Reconciliação de Bloqueio (`AND-B07`) e Critérios de Avanço

- **Estado de `AND-B07`:** **FECHADO NO PLANO NORMATIVO** pela publicação deste contrato e de sua suíte consumidora fail-closed (`tests/test_android17_binder_trust_contract.py`).
- **Condições para etapas futuras:** nenhuma das travas `DEVICE_TARGET_NOT_SELECTED`, `IMPLEMENTATION_NOT_AUTHORIZED`, `GKI_MODIFICATION_NOT_AUTHORIZED`, `BOOT_INTEGRATION_NOT_AUTHORIZED`, `OTA_MODIFICATION_NOT_AUTHORIZED` ou `FREEZE_NOT_AUTHORIZED` é levantada por este documento. Qualquer código de serviço Binder, definição `.aidl` ou receita `Android.bp`/`Android.mk` permanece proibido até deliberação explícita de portão posterior.
