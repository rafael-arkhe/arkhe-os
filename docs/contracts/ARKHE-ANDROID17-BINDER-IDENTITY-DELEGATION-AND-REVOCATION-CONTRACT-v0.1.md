# Contrato Normativo de Identidade Binder, Delegação e Revogação no Android 17 — `ARKHE-ANDROID17-BINDER-IDENTITY-DELEGATION-AND-REVOCATION-CONTRACT-v0.1`

> **AVISO EPISTÊMICO E ESTADO NORMATIVO ESTRITO (*FAIL-CLOSED* — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-ANDROID17-BINDER-IDENTITY-DELEGATION-AND-REVOCATION-CONTRACT-v0.1`
> - **Status / Classificação:** `Normative Contract Draft`
> - **Versão:** `v0.1.0`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Loop Vinculado:** `atgpc2aVieE`
> - **Origem da Solicitação:** `intakes/web_chat/dd052f93-d5ed-4996-ab75-b0179d050f8b`
> - **Escopo Estrito:** Especificação documental normativa de resolução de identidade via Binder, separação entre principal e autoridade (`ArkhePrincipal != Authority`), estrutura proposta de `SPT-Txn`, cadeia de delegação autenticada com atenuação estrita (`DelegationChain` / `DelegationEntry`), semântica de revogação síncrona autoritativa, proteção contra spoofing, auditoria (`BinderAuditRecord`), 20 códigos de resultado propostos, 20 testes negativos/de segurança (`AND-DR-NT-001..AND-DR-NT-020`) e 12 bloqueios (`B01..B12`).

---

## 1. Propósito, Estados Normativos e Travas Obrigatórias (*Fail-Closed*)

Este documento estabelece o contrato normativo em estágio `Normative Contract Draft` para resolução de identidade IPC via Binder, delegação autenticada salto a salto e revogação síncrona autoritativa para serviços Arkhe em Android 17. Este documento **não** autoriza implementação de serviços, políticas SELinux reais, alterações em `update_engine`, Boot HAL, GKI, interfaces AIDL em `device/arkhe/common/aidl/` ou congelamento normativo.

### 1.1 Matriz de Estados e Travas Preservadas Literalmente

Todas as 13 travas e declarações de estado abaixo são normativas e devem permanecer preservadas literalmente enquanto os bloqueios `B01..B12` não forem resolvidos:

<!-- BEGIN: MANDATORY-STATE-LOCKS -->
| Dimensão / Trava | Estado Literal Obrigatório | Regra *Fail-Closed* |
| --- | --- | --- |
| Resolução de identidade Binder | `IDENTITY_RESOLUTION=SPECIFIED` | Resolução especificada exclusivamente via `Binder.getCallingUid()` + `ArkheIdentityResolver` -> `ArkhePrincipal`. |
| Vinculação de principal | `PRINCIPAL_BINDING=SPECIFIED` | Vinculação entre identidade do canal Binder e `ArkhePrincipal` especificada sem conceder autoridade implícita. |
| Vinculação de `SPT-Txn` | `SPT_TXN_BINDING=PROPOSED` | Estrutura de `SPT-Txn` proposta e pendente de decisão arquitetural entre token assinado autocontido com consulta síncrona vs. identificador opaco. |
| Cadeia de delegação | `DELEGATION_CHAIN=SPECIFIED` | Cadeia autenticada salto a salto com atenuação estrita e verificação independente em cada serviço receptor. |
| Profundidade máxima de delegação | `MAX_DELEGATION_DEPTH=SPECIFIED_AS_POLICY_PARAMETER` | Profundidade máxima definida como parâmetro de política (`max_delegation_depth`), nunca codificada como constante arbitrária sem política formal. |
| Semântica de revogação | `REVOCATION_SEMANTICS=SPECIFIED` | Consulta autoritativa síncrona na próxima chamada protegida, com prevalência imediata e falha fechada (`AUTHORIZATION_INDETERMINATE`). |
| Rejeição de spoofing | `SPOOFING_REJECTION=SPECIFIED` | Rejeição obrigatória de falsificação de identidade vinculada a `AND-DR-NT-001` retornando `BINDER_IDENTITY_SPOOFING_DETECTED`. |
| Autorização de implementação | `IMPLEMENTATION_NOT_AUTHORIZED` | **NÃO** implementar serviços, políticas SELinux reais, alterações em `update_engine`, Boot HAL ou GKI a partir deste rascunho. |
| Compilação AIDL | `AIDL_COMPILATION_NOT_RUN` | Nenhuma compilação AIDL foi executada; `device/arkhe/common/aidl/` permanece fora do escopo e intocado. |
| Testes de segurança | `SECURITY_TESTS_NOT_RUN` | Todos os 20 testes negativos/de segurança (`AND-DR-NT-001..AND-DR-NT-020`) permanecem estritamente em estado `NOT_RUN`. |
| Homologação | `HOMOLOGATION_NOT_ESTABLISHED` | Nenhuma homologação de segurança, plataforma ou conformidade foi estabelecida. |
| Seleção de dispositivo alvo | `DEVICE_TARGET_NOT_SELECTED` | Nenhum dispositivo alvo Android 17, SoC ou build de referência foi selecionado. |
| Congelamento do contrato | `FREEZE_NOT_AUTHORIZED` | Congelamento normativo e promoção de versão permanecem estritamente bloqueados. |
<!-- END: MANDATORY-STATE-LOCKS -->

### 1.2 Regra de Não-Colisão e Fronteira Documental

Este contrato é estritamente aditivo e documental. Ele **não** modifica nem substitui:

- `device/arkhe/common/aidl/`
- `docs/contracts/ARKHE-ANDROID-ARKHE-AGI-ASI-ARCHITECTURE-v0.1.md`
- `docs/contracts/ARKHE-ANDROID17-ARCHITECTURE-TRACEABILITY-MATRIX-v0.1.md`
- `docs/contracts/ARKHE-ANDROID17-IDENTITY-AND-BINDER-TRUST-CONTRACT-v0.1.md`
- Quaisquer documentos da Fase 1 ou outros contratos e testes existentes no repositório.

---

## 2. Modelo de Confiança (*Trust Model*) e 7 Invariantes (`ID-I01..ID-I07`)

### 2.1 Limitação Explícita do Modelo de Confiança

O espaço de usuário (*userspace*) — incluindo qualquer aplicativo ou serviço Arkhe receptor de chamadas Binder — **não autentica sozinho a integridade do kernel Android nem do driver Binder**. A confiabilidade do valor retornado por `Binder.getCallingUid()` e do isolamento de processos IPC depende da cadeia de boot verificado (*Android Verified Boot* / AVB) e da integridade do kernel como **premissa externa de confiança** fora do controle isolado do espaço de usuário. Caso o kernel Android ou o driver Binder estejam comprometidos, as garantias em espaço de usuário deste contrato deixam de se sustentar e o sistema deve depender de atestação externa de plataforma e contenção de camada inferior.

### 2.2 Invariantes Normativos (`ID-I01..ID-I07`)

<!-- BEGIN: INVARIANTS-TABLE -->
| ID | Nome do Invariante | Regra Normativa (*Fail-Closed*) |
| --- | --- | --- |
| `ID-I01` | Resolução Exclusiva via Canal Binder | Toda identidade de chamador deve ser derivada exclusivamente de `Binder.getCallingUid()` processado por `ArkheIdentityResolver` -> `ArkhePrincipal`; apenas o estado `RESOLVED` prossegue. |
| `ID-I02` | Rejeição de Identidade Declarada Divergente | Qualquer identidade autodeclarada no payload (`producerId`, UID, PID ou package name) que divergir da identidade derivada do canal Binder deve ser rejeitada imediatamente com `IDENTITY_DECLARATION_MISMATCH`. |
| `ID-I03` | Separação Estrita Principal vs. Autoridade | `ArkhePrincipal != Authority`: a resolução válida de um `ArkhePrincipal` nunca implica autoridade operacional sem vínculo explícito a um `SPT-Txn` válido e autorizado. |
| `ID-I04` | Recálculo Independente da Profundidade de Delegação | Toda `DelegationChain` deve ter sua profundidade recalculada independentemente como `calculated_delegation_depth <= max_delegation_depth`, onde `MAX_DELEGATION_DEPTH=SPECIFIED_AS_POLICY_PARAMETER`, jamais confiando em profundidade autodeclarada. |
| `ID-I05` | Atenuação Estrita e Verificação Independente Salto a Salto | Cada `DelegationEntry` em uma `DelegationChain` deve ser autenticada salto a salto, aplicar atenuação estrita de autoridade (sem ampliação de escopo, permissões ou validade) e ser verificada integralmente de forma independente por cada serviço receptor. |
| `ID-I06` | Revogação Síncrona Autoritativa com Falha Fechada | Toda chamada protegida exige consulta autoritativa síncrona de revogação; a revogação prevalece imediatamente sobre sessões ativas e caches locais, e qualquer indisponibilidade, expiração ou inconclusividade da autoridade de revogação falha fechado retornando `AUTHORIZATION_INDETERMINATE`. |
| `ID-I07` | Anti-Spoofing e Auditoria Estruturada Obrigatória | Tentativas de spoofing de identidade Binder vinculadas a `AND-DR-NT-001` devem ser rejeitadas com `BINDER_IDENTITY_SPOOFING_DETECTED`, com emissão obrigatória de `BinderAuditRecord` íntegro e sem vazamento de credenciais. |
<!-- END: INVARIANTS-TABLE -->

---

## 3. Resolução de Identidade Binder (`IDENTITY_RESOLUTION=SPECIFIED`, `PRINCIPAL_BINDING=SPECIFIED`)

### 3.1 Pipeline Canônico de Resolução

A resolução de identidade em fronteiras IPC Binder segue estritamente o fluxo determinístico:

```text
Binder.getCallingUid() -> ArkheIdentityResolver -> ArkhePrincipal (status == RESOLVED)
```

1. **Fonte exclusiva do chamador:** o serviço receptor deve obter o UID do chamador exclusivamente por meio de `Binder.getCallingUid()` no contexto ativo da transação Binder, antes de qualquer operação privilegiada ou desserialização confiável de parâmetros de negócio.
2. **Resolução via `ArkheIdentityResolver`:** o UID obtido pelo canal Binder é submetido ao `ArkheIdentityResolver`, que produz um `ArkhePrincipal` acompanhado de um estado explícito de resolução.
3. **Portão fail-closed (`RESOLVED` único):** **apenas o estado `RESOLVED` prossegue** para as etapas subsequentes de verificação de autoridade, delegação e revogação. Qualquer outro estado (`IDENTITY_RESOLUTION_FAILED`, `IDENTITY_UNMAPPED_UID`, `IDENTITY_AMBIGUOUS_SHARED_UID` ou erro inesperado) interrompe imediatamente a chamada em modo *fail-closed*.

### 3.2 Rejeição de Identidade Declarada no Payload (`IDENTITY_DECLARATION_MISMATCH`)

Identificadores transportados no payload da mensagem Binder — incluindo `producerId`, UID declarado, PID declarado ou package name declarado — são tratados como **entrada não confiável**:

- Nenhum campo do payload pode substituir ou sobrepor o resultado derivado de `Binder.getCallingUid()` + `ArkheIdentityResolver`.
- Quando qualquer campo de identidade declarado no payload (`producerId`, UID, PID ou package name) divergir da identidade derivada do canal Binder e vinculada ao `ArkhePrincipal`, o serviço receptor deve **rejeitar obrigatoriamente** a requisição, retornar `IDENTITY_DECLARATION_MISMATCH` e emitir `BinderAuditRecord`.
- A omissão de validação cruzada entre identidade declarada e identidade derivada do canal Binder viola `ID-I02`.

---

## 4. Separação entre Principal e Autoridade (`ArkhePrincipal != Authority`) e `SPT-Txn` (`SPT_TXN_BINDING=PROPOSED`)

### 4.1 Princípio Formal `ArkhePrincipal != Authority`

Este contrato estabelece formalmente que:

```text
ArkhePrincipal != Authority
```

Um `ArkhePrincipal` em estado `RESOLVED` identifica **quem** originou a chamada no canal Binder, mas **não** concede autoridade operacional, permissão de efeito colateral, acesso a recursos protegidos ou capacidade de delegação. Toda operação protegida exige autorização explícita vinculada por meio de `SPT-Txn` e validada contra revogação síncrona autoritativa.

### 4.2 Estrutura Proposta de `SPT-Txn`

Enquanto `SPT_TXN_BINDING=PROPOSED`, a estrutura lógica proposta para o objeto `SPT-Txn` (*Scoped Principal Transaction Token / Handle*) compreende:

| Campo Proposto | Papel Normativo |
| --- | --- |
| `spt_txn_id` | Identificador único e imutável da transação autorizada. |
| `bound_principal_id` | Identificador do `ArkhePrincipal` ao qual a transação está estritamente vinculada. |
| `authority_scope` | Conjunto fechado e mínimo de capacidades/recursos autorizados para a chamada protegida. |
| `delegation_chain_ref` | Referência opcional (ou incorporação) à `DelegationChain` associada quando houver delegação. |
| `issued_at_monotonic_ns` | Marca temporal monotônica de emissão da autorização. |
| `expires_at_monotonic_ns` | Limite temporal estrito de validade da autorização. |
| `revocation_handle` | Referência determinística utilizada na consulta autoritativa síncrona de revogação. |
| `binding_proof` | Prova criptográfica ou vínculo verificável entre `SPT-Txn`, `ArkhePrincipal` e o contexto da transação. |

### 4.3 Nota Explícita de Decisão Arquitetural Pendente sobre `SPT-Txn`

> **DECISÃO ARQUITETURAL PENDENTE (`SPT_TXN_BINDING=PROPOSED` — BLOQUEIO `B03`):**
> Permanece em aberto a escolha normativa definitiva entre duas representações arquiteturais para `SPT-Txn`:
> 1. **Token assinado autocontido com consulta autoritativa síncrona de revogação** — carrega metadados assinados de escopo e vínculo ao principal para verificação local rápida, mantendo obrigatoriamente a consulta autoritativa síncrona de revogação antes de autorizar a chamada protegida; **versus**
> 2. **Identificador opaco** — referência sem estado decodificável pelo chamador, resolvida integralmente contra a autoridade central a cada chamada protegida (combinando resolução de escopo e verificação síncrona de revogação em uma única consulta autoritativa).
>
> Nenhuma das duas alternativas está congelada nesta versão; a decisão formal é pré-requisito obrigatório antes de qualquer implementação (`IMPLEMENTATION_NOT_AUTHORIZED`).
>
> **Referência cruzada e Sincronização Documental em Rascunho (`AUT-B01` / `B03`):** em rascunho (`SPECIFIED_DRAFT`), `ARKHE-ANDROID17-AUTHORITY-AND-CAPABILITY-ISSUANCE-CONTRACT-v0.1` (`docs/contracts/ARKHE-ANDROID17-AUTHORITY-AND-CAPABILITY-ISSUANCE-CONTRACT-v0.1.md`, Seção 2 e bloqueio `AUT-B01`) registra a Opção A (`SPT_TXN_ARCHITECTURE_DECISION=SIGNED_SELF_CONTAINED_WITH_SYNC_REVOCATION`) como decisão arquitetural recomendada em rascunho, acompanhada pelo JSON Schema Draft 2020-12 `docs/contracts/android17-spt-txn-issuance-v0.1.schema.json` (que modela condicionalmente ambos os modos enquanto `SPT_TXN_BINDING=PROPOSED` permanecer ativo) e sujeita em modo somente leitura à política `AOS-PQC-TRANSITION-POLICY-v0.1` (`docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json`, com `Ed25519`/`EdDSA` em estado `deprecated` até `2027-12-31` e `disallowed` para novas assinaturas `sign` a partir da data de corte `2028-01-01`). Esta sincronização documental não congela `B03` e preserva integralmente `SPT_TXN_BINDING=PROPOSED`, `B03` em `BLOCKED`, `IMPLEMENTATION_NOT_AUTHORIZED` e `FREEZE_NOT_AUTHORIZED` até congelamento formal de governança.

---

## 5. Cadeia de Delegação (`DelegationChain` / `DelegationEntry`)

(`DELEGATION_CHAIN=SPECIFIED`, `MAX_DELEGATION_DEPTH=SPECIFIED_AS_POLICY_PARAMETER`)

### 5.1 Estrutura de `DelegationChain` e `DelegationEntry`

Quando um `ArkhePrincipal` atua em nome de outro principal por delegação, a chamada deve transportar uma `DelegationChain` ordenada composta por entradas `DelegationEntry` autenticadas salto a salto:

- **`DelegationChain`**:
  - `chain_id`: identificador único da cadeia de delegação.
  - `root_principal_id`: principal de origem da autoridade inicial.
  - `entries`: sequência ordenada de `DelegationEntry` (`hop_index = 1..N`).
  - `policy_ref`: referência à política aplicável que define `max_delegation_depth`.
- **`DelegationEntry`** (por salto autenticado):
  - `hop_index`: índice sequencial monotônico do salto.
  - `delegator_principal`: `ArkhePrincipal` que concede a delegação neste salto.
  - `delegate_principal`: `ArkhePrincipal` que recebe a delegação neste salto.
  - `attenuated_scope`: subconjunto estrito de autoridade transferido ao `delegate_principal`.
  - `expires_at_monotonic_ns`: janela de validade igual ou estritamente menor que a do salto anterior.
  - `parent_entry_digest`: resumo criptográfico do salto imediatamente anterior (encadeamento salto a salto).
  - `hop_signature`: prova criptográfica autenticando o salto pelo `delegator_principal`.

### 5.2 Recálculo Independente de Profundidade (`calculated_delegation_depth <= max_delegation_depth`)

- Todo serviço receptor deve recalcular independentemente a profundidade efetiva da cadeia (`calculated_delegation_depth`) a partir da travessia completa dos saltos válidos em `DelegationChain`.
- É **estritamente proibido** confiar em qualquer contador ou campo de profundidade autodeclarado no payload ou pelo chamador; qualquer divergência entre profundidade autodeclarada e `calculated_delegation_depth` resulta em `DELEGATION_DEPTH_DECLARATION_MISMATCH`.
- O serviço receptor deve validar que `calculated_delegation_depth <= max_delegation_depth`, onde `MAX_DELEGATION_DEPTH=SPECIFIED_AS_POLICY_PARAMETER`. Caso `max_delegation_depth` não esteja configurado na política, falha fechado com `POLICY_PARAMETER_UNCONFIGURED`; caso excedido, falha fechado com `DELEGATION_DEPTH_EXCEEDED`.

### 5.3 Atenuação Estrita de Autoridade Salto a Salto

A cada transição `DelegationEntry[k-1] -> DelegationEntry[k]`:

- `attenuated_scope[k]` deve ser subconjunto (igual ou mais restrito) de `attenuated_scope[k-1]`.
- `expires_at_monotonic_ns[k]` deve ser menor ou igual a `expires_at_monotonic_ns[k-1]`.
- Nenhum salto pode ampliar escopo, permissões, recursos-alvo ou janela de validade; qualquer tentativa de ampliação falha fechado com `DELEGATION_ATTENUATION_VIOLATED`.
- Ciclos ou repetição indevida de principal na cadeia devem falhar fechado com `DELEGATION_CYCLE_DETECTED`.

### 5.4 Verificação Independente em Cada Serviço Receptor

Cada serviço receptor na fronteira Binder deve executar **verificação independente da cadeia completa** (`DelegationChain` inteira, do `root_principal_id` até o `ArkhePrincipal` chamador atual):

- Não existe confiança transitiva em verificações supostamente executadas por serviços intermediários ou chamadores upstream.
- O último `delegate_principal` da cadeia deve coincidir exatamente com o `ArkhePrincipal` derivado de `Binder.getCallingUid()` + `ArkheIdentityResolver`.

---

## 6. Semântica de Revogação Síncrona Autoritativa (`REVOCATION_SEMANTICS=SPECIFIED`)

A semântica de revogação impõe comportamento estritamente determinístico e *fail-closed*:

1. **Consulta autoritativa síncrona na próxima chamada protegida:** toda chamada protegida deve executar uma consulta autoritativa síncrona contra a autoridade de revogação antes de autorizar qualquer operação ou efeito colateral, cobrindo o `ArkhePrincipal`, o `SPT-Txn` e todos os saltos da `DelegationChain`.
2. **Prevalência imediata sobre sessões ativas e caches locais:** uma revogação registrada na autoridade prevalece imediatamente sobre sessões ativas, conexões Binder persistentes, tokens previamente validados ou caches locais. Nenhum cache local pode sobrepor, adiar ou silenciar uma revogação ativa; quando detectada revogação, a chamada é rejeitada com `REVOCATION_ACTIVE`.
3. **Falha fechada (`AUTHORIZATION_INDETERMINATE`):** sempre que a autoridade de revogação estiver indisponível, inacessível, em *timeout*, com resposta expirada, malformada ou inconclusiva, o serviço receptor **não** pode aprovar a chamada nem recorrer a *fallback* permissivo em cache local; deve falhar fechado retornando obrigatoriamente `AUTHORIZATION_INDETERMINATE` e emitindo `BinderAuditRecord`.

---

## 7. Proteção contra Spoofing (`SPOOFING_REJECTION=SPECIFIED`) e Auditoria (`BinderAuditRecord`)

### 7.1 Proteção contra Spoofing Vinculada a `AND-DR-NT-001`

Qualquer tentativa de falsificação de identidade na fronteira Binder — incluindo manipulação de identidade declarada no payload, reutilização indevida de `SPT-Txn` pertencente a outro `ArkhePrincipal`, confusão de UID/PID, ou tentativa de forjar origem de delegação — é tratada sob o controle de rejeição de spoofing vinculado ao cenário negativo `AND-DR-NT-001`, retornando obrigatoriamente o código `BINDER_IDENTITY_SPOOFING_DETECTED` (ou `IDENTITY_DECLARATION_MISMATCH` quando aplicável especificamente à divergência de campos declarados no payload) e bloqueando a execução em modo *fail-closed*.

### 7.2 Estrutura de Auditoria `BinderAuditRecord`

Toda decisão relevante na fronteira Binder (aprovação, divergência, revogação, indeterminação ou spoofing) deve produzir um registro estruturado `BinderAuditRecord` sem exposição de material secreto ou credenciais brutas:

| Campo de `BinderAuditRecord` | Descrição Normativa |
| --- | --- |
| `audit_record_id` | Identificador único do registro de auditoria. |
| `timestamp_monotonic_ns` | Marca temporal monotônica da avaliação na fronteira Binder. |
| `calling_uid` | UID obtido exclusivamente via `Binder.getCallingUid()`. |
| `calling_pid` | PID associado à transação Binder no momento da chamada. |
| `resolved_principal_id` | Identificador do `ArkhePrincipal` resolvido (ou marcador explícito de não resolvido). |
| `declared_identity_summary` | Resumo sanitizado dos campos declarados no payload (`producerId`, UID, PID, package name), quando presentes. |
| `spt_txn_id` | Identificador (ou resumo opaco sanitizado) do `SPT-Txn` apresentado. |
| `calculated_delegation_depth` | Profundidade recalculada independentemente da `DelegationChain` (`0` quando ausente). |
| `revocation_check_status` | Estado retornado pela consulta autoritativa síncrona de revogação. |
| `result_code` | Um dos 20 códigos de resultado propostos na Seção 8. |
| `service_receiver_id` | Identificador do serviço receptor que executou a verificação independente. |
| `correlation_id` | Identificador de correlação para rastreabilidade de ponta a ponta. |

---

## 8. Catálogo de 20 Códigos de Resultado Propostos

O contrato propõe exatamente **20 códigos de resultado** mutuamente exclusivos para resolução, vinculação, delegação, revogação, anti-spoofing, auditoria e política:

<!-- BEGIN: RESULT-CODES-TABLE -->
| # | Código de Resultado | Categoria | Semântica *Fail-Closed* |
| --- | --- | --- | --- |
| `01` | `RESOLVED` | Resolução | Identidade Binder resolvida via `Binder.getCallingUid()` + `ArkheIdentityResolver` para `ArkhePrincipal`; único estado de resolução que prossegue. |
| `02` | `IDENTITY_RESOLUTION_FAILED` | Resolução | Falha operacional ou estrutural ao resolver a identidade do chamador em `ArkheIdentityResolver`. |
| `03` | `IDENTITY_UNMAPPED_UID` | Resolução | UID retornado por `Binder.getCallingUid()` não possui mapeamento autorizado para `ArkhePrincipal`. |
| `04` | `IDENTITY_AMBIGUOUS_SHARED_UID` | Resolução | UID compartilhado sem desambiguação determinística autorizada pela política vigente. |
| `05` | `IDENTITY_DECLARATION_MISMATCH` | Resolução / Payload | Identidade declarada no payload (`producerId`, UID, PID ou package name) diverge da identidade derivada do canal Binder. |
| `06` | `BINDER_IDENTITY_SPOOFING_DETECTED` | Anti-Spoofing | Tentativa de falsificação/spoofing de identidade Binder detectada (vinculada a `AND-DR-NT-001`). |
| `07` | `PRINCIPAL_NOT_AUTHORIZED` | Autoridade | `ArkhePrincipal` resolvido, porém sem autoridade operacional para a ação solicitada (`ArkhePrincipal != Authority`). |
| `08` | `SPT_TXN_MISSING` | `SPT-Txn` | Chamada protegida invocada sem `SPT-Txn` obrigatório. |
| `09` | `SPT_TXN_INVALID_BINDING` | `SPT-Txn` | `SPT-Txn` malformado, com prova inválida ou vinculado a um `ArkhePrincipal` distinto do chamador. |
| `10` | `SPT_TXN_EXPIRED` | `SPT-Txn` | Janela de validade de `SPT-Txn` expirada no momento da chamada protegida. |
| `11` | `DELEGATION_CHAIN_MALFORMED` | Delegação | Estrutura de `DelegationChain` ou `DelegationEntry` inválida, truncada ou inconsistente. |
| `12` | `DELEGATION_CHAIN_SIGNATURE_INVALID` | Delegação | Falha na verificação criptográfica salto a salto de uma ou mais entradas `DelegationEntry`. |
| `13` | `DELEGATION_DEPTH_EXCEEDED` | Delegação | `calculated_delegation_depth` excede `max_delegation_depth` definido por política. |
| `14` | `DELEGATION_DEPTH_DECLARATION_MISMATCH` | Delegação | Profundidade autodeclarada diverge de `calculated_delegation_depth` recalculado independentemente. |
| `15` | `DELEGATION_ATTENUATION_VIOLATED` | Delegação | Salto de delegação tenta ampliar escopo, permissões ou janela de validade em relação ao salto anterior. |
| `16` | `DELEGATION_CYCLE_DETECTED` | Delegação | Ciclo ou repetição indevida de principal detectada na `DelegationChain`. |
| `17` | `REVOCATION_ACTIVE` | Revogação | Principal, `SPT-Txn` ou salto da `DelegationChain` encontra-se revogado na autoridade síncrona. |
| `18` | `AUTHORIZATION_INDETERMINATE` | Revogação / Fail-Closed | Autoridade de revogação indisponível, expirada, em timeout ou inconclusiva; chamada bloqueada em modo fail-closed. |
| `19` | `AUDIT_RECORD_EMISSION_FAILED` | Auditoria | Falha ao registrar `BinderAuditRecord` obrigatório na fronteira protegida. |
| `20` | `POLICY_PARAMETER_UNCONFIGURED` | Política | Parâmetro normativo obrigatório (ex.: `max_delegation_depth`) ausente ou inválido na política ativa. |
<!-- END: RESULT-CODES-TABLE -->

---

## 9. Matriz de 20 Testes Negativos / de Segurança (`AND-DR-NT-001..AND-DR-NT-020`)

Todos os 20 testes negativos e de segurança abaixo permanecem estritamente em estado `NOT_RUN` (`SECURITY_TESTS_NOT_RUN`):

> **NOTA DE RECONCILIAÇÃO DE NAMESPACE (`AND-DR-NT-001..AND-DR-NT-020`):**
> Os 20 testes negativos e de segurança deste contrato adotam o prefixo disjunto **`AND-DR-NT-001..AND-DR-NT-020`** (*Delegation & Revocation Negative Tests*), eliminando qualquer colisão de identificadores com o catálogo `AND-NT-001..AND-NT-028` da matriz anterior (`ARKHE-ANDROID17-ARCHITECTURE-TRACEABILITY-MATRIX-v0.1`), conforme consolidado no registro canônico `docs/contracts/android17-id-registry-and-reconciliation-v0.1.json` (incluindo o mapa de aliases legados `AND-DR-NT-001..AND-DR-NT-020` → `AND-NT-001..AND-NT-020`). O mapeamento cruzado final com `ARKHE-ANDROID17-IDENTITY-AND-BINDER-TRUST-CONTRACT-v0.1` e a autorização de execução ou congelamento permanecem bloqueados sob `B08` e `SECURITY_TESTS_NOT_RUN`.

<!-- BEGIN: SECURITY-TESTS-TABLE -->
| ID do Teste | Cenário Negativo / de Segurança | Resultado Esperado | Status |
| --- | --- | --- | --- |
| `AND-DR-NT-001` | Tentativa de spoofing de identidade na fronteira Binder (forjamento de chamador / reutilização indevida de credencial) | `BINDER_IDENTITY_SPOOFING_DETECTED` | `NOT_RUN` |
| `AND-DR-NT-002` | Payload declara `producerId` divergente do `ArkhePrincipal` derivado de `Binder.getCallingUid()` | `IDENTITY_DECLARATION_MISMATCH` | `NOT_RUN` |
| `AND-DR-NT-003` | Payload declara UID, PID ou package name divergente do canal Binder | `IDENTITY_DECLARATION_MISMATCH` | `NOT_RUN` |
| `AND-DR-NT-004` | Chamador com UID sem mapeamento em `ArkheIdentityResolver` | `IDENTITY_UNMAPPED_UID` | `NOT_RUN` |
| `AND-DR-NT-005` | Chamador com UID compartilhado ambíguo sem regra determinística de resolução | `IDENTITY_AMBIGUOUS_SHARED_UID` | `NOT_RUN` |
| `AND-DR-NT-006` | Falha interna de `ArkheIdentityResolver` (estado diferente de `RESOLVED` nunca prossegue) | `IDENTITY_RESOLUTION_FAILED` | `NOT_RUN` |
| `AND-DR-NT-007` | Chamador com `ArkhePrincipal` `RESOLVED` tenta ação protegida sem autoridade vinculada (`ArkhePrincipal != Authority`) | `PRINCIPAL_NOT_AUTHORIZED` | `NOT_RUN` |
| `AND-DR-NT-008` | Chamada protegida sem `SPT-Txn` obrigatório | `SPT_TXN_MISSING` | `NOT_RUN` |
| `AND-DR-NT-009` | Apresentação de `SPT-Txn` emitido para outro `ArkhePrincipal` ou com `binding_proof` inválido | `SPT_TXN_INVALID_BINDING` | `NOT_RUN` |
| `AND-DR-NT-010` | Apresentação de `SPT-Txn` expirado após `expires_at_monotonic_ns` | `SPT_TXN_EXPIRED` | `NOT_RUN` |
| `AND-DR-NT-011` | `DelegationChain` malformada ou com `DelegationEntry` truncada | `DELEGATION_CHAIN_MALFORMED` | `NOT_RUN` |
| `AND-DR-NT-012` | Assinatura de salto inválida em `DelegationEntry` intermediária | `DELEGATION_CHAIN_SIGNATURE_INVALID` | `NOT_RUN` |
| `AND-DR-NT-013` | Profundidade recalculada (`calculated_delegation_depth`) excede `max_delegation_depth` | `DELEGATION_DEPTH_EXCEEDED` | `NOT_RUN` |
| `AND-DR-NT-014` | Chamador declara profundidade menor no payload para burlar `max_delegation_depth` | `DELEGATION_DEPTH_DECLARATION_MISMATCH` | `NOT_RUN` |
| `AND-DR-NT-015` | Salto de delegação tenta ampliar escopo ou estender janela de validade | `DELEGATION_ATTENUATION_VIOLATED` | `NOT_RUN` |
| `AND-DR-NT-016` | Cadeia de delegação com ciclo ou repetição indevida de principal | `DELEGATION_CYCLE_DETECTED` | `NOT_RUN` |
| `AND-DR-NT-017` | Serviço intermediário tenta suprimir verificação independente da cadeia completa no serviço receptor | `DELEGATION_CHAIN_SIGNATURE_INVALID` | `NOT_RUN` |
| `AND-DR-NT-018` | Chamada protegida em sessão ativa ou com cache local após revogação na autoridade síncrona | `REVOCATION_ACTIVE` | `NOT_RUN` |
| `AND-DR-NT-019` | Autoridade de revogação indisponível, em timeout, expirada ou inconclusiva | `AUTHORIZATION_INDETERMINATE` | `NOT_RUN` |
| `AND-DR-NT-020` | Parâmetro de política `max_delegation_depth` ausente ou falha de emissão de `BinderAuditRecord` | `POLICY_PARAMETER_UNCONFIGURED` / `AUDIT_RECORD_EMISSION_FAILED` | `NOT_RUN` |
<!-- END: SECURITY-TESTS-TABLE -->

---

## 10. Catálogo de 12 Bloqueios (`B01..B12`)

Os 12 bloqueios abaixo impedem formalmente autorização de implementação (`IMPLEMENTATION_NOT_AUTHORIZED`), compilação AIDL (`AIDL_COMPILATION_NOT_RUN`), execução de testes de segurança (`SECURITY_TESTS_NOT_RUN`), homologação (`HOMOLOGATION_NOT_ESTABLISHED`), seleção de dispositivo alvo (`DEVICE_TARGET_NOT_SELECTED`) e congelamento (`FREEZE_NOT_AUTHORIZED`):

<!-- BEGIN: BLOCKERS-TABLE -->
| ID | Bloqueio | Impacto / Trava Mantida | Status |
| --- | --- | --- | --- |
| `B01` | Premissa externa de integridade do kernel Android / driver Binder (AVB e atestação de plataforma) ainda sem contrato operacional integrado | Impede `HOMOLOGATION_NOT_ESTABLISHED` -> homologação e congelamento | `BLOCKED` |
| `B02` | Especificação formal do catálogo de mapeamento de `ArkheIdentityResolver` e política para UIDs compartilhados pendente | Mantém `IMPLEMENTATION_NOT_AUTHORIZED` | `BLOCKED` |
| `B03` | Decisão arquitetural pendente de congelamento de `SPT-Txn`: token assinado autocontido com consulta autoritativa síncrona de revogação vs. identificador opaco (Opção A em rascunho em `ARKHE-ANDROID17-AUTHORITY-AND-CAPABILITY-ISSUANCE-CONTRACT-v0.1`, bloqueio `AUT-B01`); decisão em rascunho `SPT_TXN_ARCHITECTURE_DECISION=SIGNED_SELF_CONTAINED_WITH_SYNC_REVOCATION` sincronizada com `docs/contracts/android17-spt-txn-issuance-v0.1.schema.json` e `AOS-PQC-TRANSITION-POLICY-v0.1` (corte `2028-01-01`) | Mantém `SPT_TXN_BINDING=PROPOSED`, `IMPLEMENTATION_NOT_AUTHORIZED` e `FREEZE_NOT_AUTHORIZED` | `BLOCKED` |
| `B04` | Definição de política canônica para o parâmetro `max_delegation_depth` por domínio/perfil operacional | Mantém `MAX_DELEGATION_DEPTH=SPECIFIED_AS_POLICY_PARAMETER` e bloqueia implementação | `BLOCKED` |
| `B05` | Especificação criptográfica de assinatura salto a salto de `DelegationEntry` e formato canônico de serialização pendentes | Mantém `IMPLEMENTATION_NOT_AUTHORIZED` e `FREEZE_NOT_AUTHORIZED` | `BLOCKED` |
| `B06` | Protocolo, SLA de latência, janela de expiração e mecanismo de failover da autoridade de revogação síncrona não especificados | Mantém `IMPLEMENTATION_NOT_AUTHORIZED` e `HOMOLOGATION_NOT_ESTABLISHED` | `BLOCKED` |
| `B07` | Interfaces AIDL em `device/arkhe/common/aidl/` fora de escopo nesta fase; contratos IPC concretos ainda não compilados | Mantém `AIDL_COMPILATION_NOT_RUN` e `IMPLEMENTATION_NOT_AUTHORIZED` | `BLOCKED` |
| `B08` | Mapeamento cruzado final da matriz `AND-DR-NT-001..AND-DR-NT-020` (namespace disjunto de `AND-NT-001..AND-NT-028`, registrado em `docs/contracts/android17-id-registry-and-reconciliation-v0.1.json`) com `ARKHE-ANDROID17-ARCHITECTURE-TRACEABILITY-MATRIX-v0.1` e contratos anteriores | Mantém `SECURITY_TESTS_NOT_RUN` e `FREEZE_NOT_AUTHORIZED` | `BLOCKED` |
| `B09` | Esquema executável, retenção, proteção contra adulteração e política de privacidade (LGPD) para `BinderAuditRecord` não congelados | Mantém `IMPLEMENTATION_NOT_AUTHORIZED` e `HOMOLOGATION_NOT_ESTABLISHED` | `BLOCKED` |
| `B10` | Dispositivo alvo Android 17, build AOSP/GKI de referência e políticas SELinux correspondentes não selecionados | Mantém `DEVICE_TARGET_NOT_SELECTED` e `IMPLEMENTATION_NOT_AUTHORIZED` | `BLOCKED` |
| `B11` | Ambiente de execução e harness de verificação negativa para `AND-DR-NT-001..AND-DR-NT-020` inexistentes nesta fase documental | Mantém `SECURITY_TESTS_NOT_RUN` e `HOMOLOGATION_NOT_ESTABLISHED` | `BLOCKED` |
| `B12` | Ausência de revisão cruzada de segurança, auditoria de não-colisão com contratos da Fase 1 e assinatura de governança para congelamento | Mantém `FREEZE_NOT_AUTHORIZED` e `HOMOLOGATION_NOT_ESTABLISHED` | `BLOCKED` |
<!-- END: BLOCKERS-TABLE -->
