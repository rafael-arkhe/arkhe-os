# Contrato Normativo de Identidade e Fronteira de Confiança Binder no Android 17 — `ARKHE-ANDROID17-IDENTITY-AND-BINDER-TRUST-CONTRACT-v0.1`

> **AVISO EPISTÊMICO E ESTADO NORMATIVO ESTRITO (*FAIL-CLOSED* — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-ANDROID17-IDENTITY-AND-BINDER-TRUST-CONTRACT-v0.1`
> - **Versão:** `v0.1.0 · Normative Draft`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Trilha / Loop Vinculado:** `atgpc2aVieE` (*Android 17 — Identidade, Fronteira Binder e Confiança Fail-Closed*)
> - **Veredito Inicial Obrigatório:** `IDENTITY_CONTRACT=SPECIFIED_DRAFT`
> - **Bloqueio Fechado no Plano Normativo:** `AND-B07` (*Identidade de chamador e fronteira de confiança Binder / AIDL no Android 17*)
> - **Invariante de Recuperação Preservado:** `AND-I07` (*Preservação integral da recuperação nativa Android*)
> - **Contratos Canônicos Referenciados (sem duplicação):** `docs/contracts/AOS-AUTH-001.schema.json` (`AOS-AUTH-001`) e `docs/contracts/AOS-IDENTITY-BINDING-001.schema.json` (`AOS-IDENTITY-BINDING-001`)
> - **Separação Normativa Obrigatória:** `CALLER_BINDER_IDENTITY ≠ RECEIVER_SERVICE_IDENTITY ≠ DELEGATED_SUBJECT_IDENTITY ≠ POLICY_AUDIT_AUTHORITY_IDENTITY` · `IDENTITY != AUTHORITY` · `TRANSPORT != AUTHORIZATION`
> - **Equação Canônica de Delegação Atenuada:** `EffectiveAuthority = Issuer ∩ Parent ∩ Delegation ∩ Policy ∩ Runtime`
> - **Escopo desta Versão:** Especificação documental normativa pura, sem implementação de serviços, sem compilação AIDL, sem políticas SELinux operacionais, sem alterações em `update_engine`, Boot HAL ou GKI, e sem seleção de dispositivo ou plataforma de hardware específica.

---

## 1. Propósito, Escopo e Travas de Não-Autorização (*Fail-Closed*)

Este documento estabelece o **contrato normativo de identidade, delegação atenuada, composição de planos de segurança (`SELinux/Android Permission (P5)` -> `ActionGate / AOS-AUTH-001 (P2)`), pipeline de autorização vinculado a `request_digest`, serviços internos (`system_ext`), revogação monotônica (`AND-I07`) e fronteira de confiança Binder** para a integração do Arkhe-OS sobre Android 17 (`ARKHE-ANDROID17-IDENTITY-AND-BINDER-TRUST-CONTRACT-v0.1`).

A materialização deste contrato fecha exclusivamente o bloqueio documental **`AND-B07`** no plano normativo. Este contrato **não** reivindica nem autoriza implementação de código operacional ou serviço Binder, compilação de interfaces `.aidl`, validação ou carregamento de políticas SELinux, execução de testes de segurança, seleção de dispositivo/SoC, modificação de GKI, integração de boot, alteração de OTA nem homologação de dispositivo. Toda promoção de estado depende do fechamento verificável dos 15 bloqueios normativos (`AND-ID-B01..B15`) e da execução independente das suítes de verificação (`AND-ID-P001..P010`, `AND-ID-N001..N018` e `BND-N001..N010`).

### 1.1 Travas Obrigatórias de Não-Autorização (`FAIL-CLOSED`)

Enquanto o veredito do contrato permanecer `IDENTITY_CONTRACT=SPECIFIED_DRAFT` (`v0.1.0 · Normative Draft`), vigoram integralmente e sem exceção todas as travas de não-autorização abaixo (englobando as 8 travas de `atgpc2aVieE` e as 6 travas de `AND-B07`):

| # | Trava Normativa (`atgpc2aVieE` / `AND-B07`) | Regra *Fail-Closed* |
| --- | --- | --- |
| 1 | `IMPLEMENTATION=NOT_AUTHORIZED` / `IMPLEMENTATION_NOT_AUTHORIZED` | Nenhuma implementação de serviço Android, daemon nativo `system_ext`, cliente Binder, `update_engine` ou Boot HAL está autorizada por este documento. |
| 2 | `AIDL_COMPILATION=NOT_RUN` | Nenhuma compilação AIDL (`aidl`, `aidl-cpp`, `aidl-rust` ou geração de stubs/proxies) foi executada nem reivindicada. |
| 3 | `SELINUX_VALIDATION=NOT_RUN` | Nenhuma política SELinux (`.te`, `sepolicy`, `neverallow`, `service_contexts`) foi escrita, compilada ou validada em runtime. |
| 4 | `SECURITY_TESTING=NOT_RUN` | Nenhum teste dinâmico, fuzzing Binder, teste de penetração ou verificação de segurança em dispositivo/emulador foi executado. |
| 5 | `DEVICE_HOMOLOGATION=NOT_ESTABLISHED` | Nenhuma homologação de dispositivo, imagem de sistema, cadeia de boot ou certificação de campo foi estabelecida. |
| 6 | `DEVICE_TARGET_NOT_SELECTED` | Nenhum dispositivo, fabricante, placa de referência ou SoC específico foi selecionado; o contrato permanece estritamente agnóstico de hardware alvo. |
| 7 | `GKI_MODIFICATION_NOT_AUTHORIZED` | Nenhuma modificação no *Generic Kernel Image* (GKI), no driver Binder do kernel ou em módulos de kernel está autorizada. |
| 8 | `BOOT_INTEGRATION_NOT_AUTHORIZED` | Nenhuma integração em cadeia de boot, `init`, `avb` ou partições de inicialização está autorizada. |
| 9 | `OTA_MODIFICATION_NOT_AUTHORIZED` | Nenhuma modificação no pipeline OTA, `update_engine` ou metadados de atualização está autorizada. |
| 10 | `FREEZE=NOT_AUTHORIZED` / `FREEZE_NOT_AUTHORIZED` | Nenhum congelamento (*freeze*) de contrato, assinatura AIDL, schema ou promoção para linha de base imutável está autorizado. |

---

## 2. Modelo das 4 Identidades Distintas, Identidade Binder do Kernel e Separação de Payload AIDL

### 2.1 Princípios Invioláveis

```text
CALLER_BINDER_IDENTITY ≠ RECEIVER_SERVICE_IDENTITY ≠ DELEGATED_SUBJECT_IDENTITY ≠ POLICY_AUDIT_AUTHORITY_IDENTITY
IDENTITY != AUTHORITY
TRANSPORT != AUTHORIZATION
```

1. **`IDENTITY != AUTHORITY`:** identificar criptograficamente ou via kernel quem invocou uma transação Binder **jamais** concede autoridade para executar uma ação protegida. Toda ação protegida exige decisão assinada `ALLOW` conforme `AOS-AUTH-001` (`docs/contracts/AOS-AUTH-001.schema.json`).
2. **`TRANSPORT != AUTHORIZATION`:** conseguir localizar um serviço no `servicemanager`, estabelecer uma sessão Binder, passar pela política SELinux ou possuir uma permissão Android (`android.permission.*`) indica apenas elegibilidade de transporte/canal — **nunca** autorização efetiva.

Toda operação que atravesse ou interaja com a fronteira Binder no Android 17 deve distinguir, preservar e auditar explicitamente **4 identidades disjuntas**. É terminantemente proibido colapsar, inferir implicitamente ou substituir uma identidade por outra:

| # | Identidade Canônica | Símbolo Normativo | Origem de Confiança | Proibição de Colapso |
| --- | --- | --- | --- | --- |
| 1 | **Identidade do Chamador / Originador Binder** | `CallerIdentity` (`CALLER_BINDER_IDENTITY`) | Extraída exclusivamente do kernel Binder via `callingUid` (`getCallingUid`), com `callingPid` (`getCallingPid`) estritamente auxiliar vinculado a `process_start_identity`, e contexto SELinux do peer associado ao processo chamador. | Nunca pode ser sobrescrita por campos autodeclarados no payload AIDL nem confundida com a identidade do serviço receptor. |
| 2 | **Identidade do Processo / Serviço Receptor** | `ReceiverServiceIdentity` (`RECEIVER_SERVICE_IDENTITY`) | Identidade de execução (UID, domínio SELinux e escopo operacional) do serviço receptor que atende a transação Binder (incluindo serviços internos em `system_ext`). | Nunca pode ser usada para autorizar a requisição do chamador (vedação absoluta a *confused deputy* e vazamento pós-`clearCallingIdentity`). |
| 3 | **Identidade Delegada / Sujeito Efetivo sob Procuração** | `DelegatedSubjectIdentity` (`DELEGATED_SUBJECT_IDENTITY`) | Sujeito efetivo representado por uma cadeia de delegação criptograficamente verificável e estritamente atenuada. | Nunca substitui a autenticação do `CallerIdentity` nem amplia privilégios do chamador, do receptor ou da política vigente. |
| 4 | **Identidade / Autoridade de Política e Auditoria Criptográfica** | `PolicyAuditAuthorityIdentity` (`POLICY_AUDIT_AUTHORITY_IDENTITY`) | Identidade criptográfica da autoridade de política/capacidade (`AOS-AUTH-001`, `AOS-IDENTITY-BINDING-001`) e da trilha de auditoria/efeito (`AOS-EFFECT-001`). | Nunca pode ser derivada apenas de UID/PID local IPC nem confundida com credenciais efêmeras de processo Binder. |

### 2.2 Atributos Derivados do Kernel, Anti-PID-Reuse e Separação de Payload AIDL

- **Atributos exclusivos do kernel/driver Binder (`BinderCallerIdentity`):**
  - **`callingUid`** (`IPCThreadState::getCallingUid()`): UID efetivo do processo chamador entregue pelo driver Binder, distinguindo `appId` e `userId` em perfis multiusuário.
  - **`callingPid`** (`IPCThreadState::getCallingPid()`): PID do processo chamador entregue pelo driver Binder, **estritamente auxiliar** e insuficiente isoladamente contra reutilização de PID (*PID reuse*).
  - **Contexto SELinux do peer:** rótulo de segurança SELinux autenticado pelo kernel para o chamador da transação Binder (ex.: `getCallingSid()`), rejeitado em modo *fail-closed* se ausente, vazio ou malformado.
  - **Vinculação anti-PID-reuse (`process_start_identity`):** alinhado a `AOS-AUTH-001` (`AOS-FX-006`), qualquer vinculação de sessão ou capacidade ao chamador deve associar `callingPid` à tupla imutável `process_start_identity` (`pid`, `start_time_ns`, `boot_id`). Divergência em `start_time_ns` ou `boot_id` implica rejeição imediata (`DENY`).
- **Separação estrita de payload AIDL:** campos declarados em payload AIDL (`claimed_uid`, `claimed_pid`, `package_name`, `principal_id`, `role`, `caller_context`, `is_system`, `delegated_by`) são entrada não confiável do cliente — payload AIDL nunca pode substituir, sobrescrever ou complementar a ausência de `callingUid`, `callingPid` ou contexto SELinux do peer. Qualquer divergência implica `DENY` imediato e registro auditável do evento de *spoofing*. Os argumentos efetivos devem ser vinculados por `arguments_digest` / `request_digest` canônico.
- **Regra de não-colapso:** quando não houver delegação explícita, `DelegatedSubjectIdentity` deve permanecer explicitamente ausente (`NONE`), nunca sendo preenchida silenciosamente com `ReceiverServiceIdentity`. Toda decisão registra as 4 identidades aplicáveis de forma separada.

### 2.3 Composição `SELinux/Android Permission (P5)` -> `ActionGate / AOS-AUTH-001 (P2)`

A arquitetura de decisão no Android 17 impõe uma composição estritamente unidirecional e não-amplificadora entre o plano de plataforma (`P5`) e o plano normativo de autoridade (`P2`):

```text
SELinux/Android Permission (P5)  ──[pré-filtro de canal]──>  ActionGate / AOS-AUTH-001 (P2)
         (NUNCA implica ALLOW)                                (único ponto que decide ALLOW)
```

1. **`P5` é condição necessária de isolamento, nunca suficiente de autorização:** uma política SELinux permissiva ao domínio chamador, uma permissão Android (`signature`, `privileged`, `runtime` ou `normal`) ou o sucesso de uma conexão Binder **jamais** implica `ALLOW`.
2. **Nenhuma promoção implícita de `P5` para `P2`:** nenhum serviço receptor pode converter permissão Android ou `callingUid` privilegiado em `ALLOW` sem verificação criptográfica de uma decisão válida de `ActionGate / AOS-AUTH-001 (P2)`.
3. **Alinhamento estrito a `AOS-AUTH-001` (sem duplicação de schema):** os vereditos consumidos de `P2` seguem exclusivamente `docs/contracts/AOS-AUTH-001.schema.json`: `ALLOW`, `DENY`, `REQUIRES_HUMAN_APPROVAL`, `INDETERMINATE` e `POLICY_UNAVAILABLE`. `POLICY_UNAVAILABLE` e `INDETERMINATE` **nunca** equivalem a `ALLOW` (falha fechada obrigatória).
4. **Vinculação sem concessão de autoridade:** toda tradução de `BinderCallerIdentity` para `canonical_agent_id` / `principal_id` segue `docs/contracts/AOS-IDENTITY-BINDING-001.schema.json`, mantendo `grants_arkhe_authority = false`.

---

## 3. Invariantes Normativos (`AND-ID-I01` .. `AND-ID-I12`)

Os **12 invariantes normativos** abaixo são obrigatórios e fail-closed. A violação ou indeterminação de qualquer invariante deve resultar em negação imediata (`DENY` / `FAIL_CLOSED`).

| Invariante | Nome Curto | Regra Normativa *Fail-Closed* |
| --- | --- | --- |
| `AND-ID-I01` | **Separação das 4 Identidades** | `CallerIdentity`, `ReceiverServiceIdentity`, `DelegatedSubjectIdentity` e `PolicyAuditAuthorityIdentity` devem permanecer estruturalmente separadas em toda a transação e auditoria; qualquer colapso ou substituição implícita falha fechado. |
| `AND-ID-I02` | **Autoridade Exclusiva do Kernel Binder para o Chamador** | A identidade do chamador deve ser obtida exclusivamente do kernel Binder via `getCallingUid`; UID, PID, nome de pacote ou rótulo autodeclarado no payload jamais conferem autoridade. |
| `AND-ID-I03` | **`getCallingPid` Estritamente Auxiliar** | `getCallingPid` só pode ser usado como metadado auxiliar de correlação, diagnóstico e detecção de chamada local/*in-process*; nunca pode ser usado isoladamente como prova de autoridade devido ao risco de reuso de PID (*PID reuse race*). |
| `AND-ID-I04` | **Disciplina Simétrica de `clearCallingIdentity` / `restoreCallingIdentity`** | O uso de `clearCallingIdentity` exige pareamento estrito e garantido com `restoreCallingIdentity` via `try/finally` ou guarda RAII, em escopo mínimo pós-autorização, sendo proibido executar validação de política ou callbacks externos durante a janela limpa. |
| `AND-ID-I05` | **Decisão *Fail-Closed* em Indeterminação de Identidade ou SELinux** | Ausência, corrupção, indeterminação ou ambiguidade de `CallerIdentity`, contexto SELinux ou metadados obrigatórios de delegação resulta obrigatoriamente em rejeição imediata, sem fallback permissivo. |
| `AND-ID-I06` | **Atenuação Monotônica Estrita de Delegação** | Toda delegação só pode estreitar (nunca ampliar) escopo, duração/TTL, capacidades e alvo segundo `EffectiveAuthority = Issuer ∩ Parent ∩ Delegation ∩ Policy ∩ Runtime`, com cadeia verificável e verificação de revogação. |
| `AND-ID-I07` | **Vinculação Criptográfica ao `request_digest` Canônico** | Toda decisão de autorização deve ser criptograficamente vinculada ao `request_digest` canônico da requisição específica; é proibido reaproveitar autorização entre requisições distintas ou executar parâmetros não cobertos pelo digest (anti-TOCTOU). |
| `AND-ID-I08` | **Ordem Imutável do Pipeline de Autorização** | O pipeline ordenado de 6 estágios (extração kernel/Binder -> validação de contexto/SELinux -> verificação de delegação/atenuação -> cálculo e vinculação de `request_digest` -> decisão de política fail-closed -> registro de auditoria) não admite atalhos nem reordenação. |
| `AND-ID-I09` | **Paridade de Segurança em Transações `oneway`** | Transações Binder `oneway` estão sujeitas ao mesmo pipeline completo de autenticação, SELinux, delegação e `request_digest`; é proibido relaxar controles ou expor/retornar segredos ou estado sensível via efeitos assíncronos. |
| `AND-ID-I10` | **Proteção Explícita em Chamadas Locais / *In-Process*** | Quando chamador e receptor compartilham o mesmo processo, a chamada local/*in-process* deve ser detectada explicitamente e submetida a política explícita de origem local, impedindo bypass implícito baseado no retorno de `getCallingUid` com o UID do próprio serviço. |
| `AND-ID-I11` | **Auditoria Criptográfica e Não-Repúdio** | Toda decisão (permitida ou negada) deve produzir registro de auditoria contendo as 4 identidades aplicáveis, `request_digest`, referência de delegação, veredito e motivo, sem vazar segredos, chaves ou tokens brutos. |
| `AND-ID-I12` | **Preservação das Travas e Neutralidade de Hardware** | Nenhuma derivação deste contrato pode remover as travas de não-autorização (`IMPLEMENTATION=NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED`, `DEVICE_TARGET_NOT_SELECTED`, `GKI_MODIFICATION_NOT_AUTHORIZED`, `BOOT_INTEGRATION_NOT_AUTHORIZED`, `OTA_MODIFICATION_NOT_AUTHORIZED`, etc.) ou introduzir dependência de dispositivo/SoC específico antes dos gates formais. |

---

## 4. Modelo de Ameaças (`AND-ID-T01` .. `AND-ID-T18`)

O modelo de ameaças cataloga **18 vetores normativos** (`AND-ID-T01..T18`), cada um mapeado aos invariantes aplicáveis (`AND-ID-I01..I12`) e ao respectivo teste negativo especificado (`AND-ID-N001..N018`).

| Ameaça | Vetor de Ataque / Cenário | Mitigação Normativa Obrigatória | Invariantes | Teste Negativo |
| --- | --- | --- | --- | --- |
| `AND-ID-T01` | **Spoofing de UID/PID via payload Binder/AIDL** (cliente informa UID/PID falsos em argumentos). | Ignorar autoridade autodeclarada; extrair `CallerIdentity` exclusivamente via `getCallingUid` do kernel Binder e rejeitar divergência com metadados declarados. | `AND-ID-I02`, `AND-ID-I05` | `AND-ID-N001` |
| `AND-ID-T02` | **Reuso de PID (*PID reuse race*)** explorando `getCallingPid` como autoridade isolada. | Tratar `getCallingPid` estritamente como dado auxiliar vinculado a `process_start_identity`; nunca tomar decisão de acesso baseada apenas em PID ou em leitura assíncrona de `/proc/<pid>`. | `AND-ID-I02`, `AND-ID-I03` | `AND-ID-N002` |
| `AND-ID-T03` | ***Confused Deputy* entre chamador e serviço receptor** (serviço executa ação privilegiada em nome de chamador não autorizado). | Separar estritamente `CallerIdentity` e `ReceiverServiceIdentity`; concluir decisão de política para o chamador antes de qualquer operação com privilégio do receptor. | `AND-ID-I01`, `AND-ID-I08` | `AND-ID-N003` |
| `AND-ID-T04` | **Vazamento de identidade após `clearCallingIdentity`** sem `restoreCallingIdentity` em caminho de erro/exceção. | Exigir restauração determinística via `try/finally` ou RAII e encerrar em modo *fail-closed* caso o token de identidade não seja restaurado. | `AND-ID-I04`, `AND-ID-I05` | `AND-ID-N004` |
| `AND-ID-T05` | **Validação ou callback externo durante janela de `clearCallingIdentity`** (código não confiável herda identidade privilegiada do receptor). | Proibir qualquer checagem de autorização, despacho de callback de cliente ou chamada externa enquanto `clearCallingIdentity` estiver ativo. | `AND-ID-I01`, `AND-ID-I04` | `AND-ID-N005` |
| `AND-ID-T06` | **Colapso entre `DelegatedSubjectIdentity` e `CallerIdentity`** (ocultação do originador real da chamada Binder). | Exigir autenticação independente de `CallerIdentity` e registro separado de `DelegatedSubjectIdentity` na avaliação e na auditoria. | `AND-ID-I01`, `AND-ID-I11` | `AND-ID-N006` |
| `AND-ID-T07` | **Escalonamento de privilégios em delegação** (ampliação de escopo, capacidades ou alvo na cadeia). | Aplicar interseção monotônica obrigatória em cada salto da cadeia; qualquer capacidade, escopo ou alvo fora do pai resulta em rejeição imediata. | `AND-ID-I06`, `AND-ID-I05` | `AND-ID-N007` |
| `AND-ID-T08` | **Extensão de TTL ou uso de delegação expirada/revogada** (reuso de procuração vencida ou revogada). | Impor `TTL_filho <= TTL_pai`, limite máximo de profundidade e verificação monotônica de revogação/época (`revocation_epoch`) antes da decisão. | `AND-ID-I06`, `AND-ID-I05` | `AND-ID-N008` |
| `AND-ID-T09` | **Replay ou reaproveitamento de autorização** entre requisições distintas (reuso de veredito/token para outro método ou payload). | Vincular cada decisão ao `request_digest` canônico único (incluindo método, alvo, parâmetros, identidades e contexto anti-replay). | `AND-ID-I07`, `AND-ID-I08` | `AND-ID-N009` |
| `AND-ID-T10` | **Ataque TOCTOU pós-validação** (mutação de argumentos ou alvo entre a etapa de autorização e a execução efetiva). | Executar exclusivamente a representação imutável e já normalizada cujo hash coincide com o `request_digest` validado. | `AND-ID-I07`, `AND-ID-I08` | `AND-ID-N010` |
| `AND-ID-T11` | **Downgrade ou ambiguidade de canonicalização no `request_digest`** (colisão de representação ou campos desconhecidos). | Exigir serialização canônica determinística (alinhada a `AOS-CBOR-C14N-1` / `AOS-JSON-C14N-1`), rejeitando campos desconhecidos, duplicados ou algoritmos fracos. | `AND-ID-I07`, `AND-ID-I05` | `AND-ID-N011` |
| `AND-ID-T12` | **Abuso de transações `oneway`** para relaxar autenticação/autorização ou vazar estado sensível via efeitos observáveis. | Submeter toda transação `oneway` ao pipeline completo de 6 estágios e vedar qualquer retorno ou exposição colateral de segredos ou estado sensível. | `AND-ID-I08`, `AND-ID-I09` | `AND-ID-N012` |
| `AND-ID-T13` | **Bypass implícito de `getCallingUid` em chamadas locais / *in-process*** (chamador no mesmo processo assume UID privilegiado do receptor). | Detectar explicitamente execução *in-process* (`getCallingPid == myPid` / caminho de proxy local) e exigir contexto explícito de origem local sem auto-autorização implícita. | `AND-ID-I01`, `AND-ID-I10` | `AND-ID-N013` |
| `AND-ID-T14` | **Bypass de contexto SELinux ou domínio ausente/desconhecido/permissivo** na fronteira Binder. | Exigir validação explícita de contexto SELinux do peer no Estágio 2; qualquer domínio ausente, desconhecido ou inconsistente falha fechado. | `AND-ID-I05`, `AND-ID-I08` | `AND-ID-N014` |
| `AND-ID-T15` | **Forjamento ou confusão de `PolicyAuditAuthorityIdentity`** com identidade IPC local de processo. | Validar `PolicyAuditAuthorityIdentity` por material criptográfico próprio (`AOS-AUTH-001` / `AOS-IDENTITY-BINDING-001`), nunca aceitando UID local como substituto. | `AND-ID-I01`, `AND-ID-I11` | `AND-ID-N015` |
| `AND-ID-T16` | **Inundação de transações `oneway` / exaustão de buffer Binder** induzindo degradação *fail-open*. | Impor cotas, limites de fila e backpressure *fail-closed*; sob saturação ou erro de enfileiramento, rejeitar explicitamente sem pular validação nem auditoria. | `AND-ID-I05`, `AND-ID-I09` | `AND-ID-N016` |
| `AND-ID-T17` | **Congelamento prematuro de assinatura AIDL ou desvio de contrato** sem fechamento de bloqueios. | Preservar `FREEZE=NOT_AUTHORIZED` e `AIDL_COMPILATION=NOT_RUN`; rejeitar qualquer tentativa de promover ou congelar interface antes do encerramento de `AND-ID-B01..B15`. | `AND-ID-I12` | `AND-ID-N017` |
| `AND-ID-T18` | **Adulteração, truncamento ou omissão de trilha de auditoria** (repúdio de decisão de acesso ou delegação). | Tornar o Estágio 6 obrigatório antes da conclusão da decisão autorizada, registrando as 4 identidades e o `request_digest` com integridade verificável (alinhada a `AOS-EFFECT-001`). | `AND-ID-I08`, `AND-ID-I11` | `AND-ID-N018` |

---

## 5. Atenuação de Delegação (*Delegation Attenuation*), Serviços `system_ext` e Revogação Monotônica (`AND-I07`)

Qualquer operação executada por procuração (*delegation*) sobre a fronteira Binder no Android 17 deve obedecer às regras estritas de **atenuação monotônica** (alinhadas a `AOS-AUTH-001` e `AOS-FX-005`):

```text
EffectiveAuthority = Issuer ∩ Parent ∩ Delegation ∩ Policy ∩ Runtime
```

### 5.1 Regras Normativas de Atenuação

1. **Estreitamento estrito de escopo:** `scope(filho) ⊆ scope(pai)`. Nenhum salto de delegação pode introduzir recursos, namespaces ou domínios não autorizados no elo anterior.
2. **Estreitamento estrito de duração / TTL:** `not_before(filho) >= not_before(pai)` e `expires_at(filho) <= expires_at(pai)` (respeitando `monotonic_deadline_ns` e `max_uses`). É proibida qualquer extensão de validade temporal ou renovação unilateral pelo delegado.
3. **Estreitamento estrito de capacidades:** `capabilities(filho) ⊆ capabilities(pai)`. Capacidades ausentes no emissor ou no elo pai são rejeitadas em modo *fail-closed* (proibida delegação amplificadora).
4. **Estreitamento estrito de alvo (*target*):** `target(filho) ⊆ target(pai)`. Uma delegação emitida para um serviço, interface AIDL ou objeto específico não pode ser redirecionada para outro alvo.
5. **Cadeia verificável e profundidade limitada:** toda delegação exige `parent_capability_id` não nulo, capacidade pai com `delegable = true`, `delegation_depth` limitado a `0..8` (`AOS-AUTH-001`) e cadeia completa e criptograficamente verificável até a `PolicyAuditAuthorityIdentity`, sem ciclos nem elos órfãos.
6. **Revogação monotônica e *fail-closed*:** estado monotônico `(revocation_epoch, sequence)` com persistência resistente a retrocesso; estado indisponível, obsoleto ou regressivo, ou qualquer elo expirado/revogado/malformado, invalida imediatamente toda a cadeia (`DENY` / `POLICY_UNAVAILABLE`). Capacidades com `max_uses` limitado realizam reserva atômica antes do despacho (`AOS-FX-037`).
7. **Não-transferência implícita do `CallerIdentity`:** mesmo com delegação válida, o `CallerIdentity` Binder que apresenta a delegação deve estar explicitamente autorizado como apresentador (*presenter/holder*) na cadeia.

### 5.2 Serviços Internos (`system_ext`) e Preservação da Recuperação Nativa Android (`AND-I07`)

1. **Sem confiança implícita em `system_ext`:** serviços internos eventualmente hospedados em `system_ext` (somente se autorizados em etapa futura após levantamento de `IMPLEMENTATION_NOT_AUTHORIZED`) não recebem isenção de `AOS-AUTH-001` e não podem usar sua própria identidade Binder (`ReceiverServiceIdentity`) para executar ações em nome de chamadores menos privilegiados (*confused deputy*).
2. **Preservação obrigatória de `AND-I07`:** mecanismos de revogação monotônica, bloqueio *fail-closed* do `ActionGate` ou indisponibilidade do avaliador de políticas **jamais** podem bloquear, corromper, interceptar ou degradar destrutivamente a recuperação nativa Android (*Safe Mode*, *Rescue Party*, recuperação de sistema e retorno seguro de partição).
3. **Não-escalação sob recuperação:** preservar `AND-I07` significa não interferir na recuperação nativa da plataforma; isso **nunca** autoriza elevar privilégios ou conceder `ALLOW` a operações protegidas do Arkhe-OS durante estado degradado ou de recuperação.

---

## 6. Pipeline Obrigatório de Autorização Vinculado a `request_digest`

Toda transação Binder protegida por este contrato (síncrona, `oneway` ou local/*in-process*) deve percorrer **exatamente os 6 estágios ordenados** abaixo, sem atalhos, sem reordenação e com comportamento *fail-closed* em qualquer falha:

| Estágio | Etapa Obrigatória | Entradas / Verificações Normativas | Regra *Fail-Closed* |
| --- | --- | --- | --- |
| **Estágio 1** | **Extração da identidade do kernel/Binder** | Capturar `getCallingUid` (autoridade primária), `getCallingPid` (auxiliar vinculado a `process_start_identity`), detectar explicitamente chamada local/*in-process* e materializar `CallerIdentity` separada de `ReceiverServiceIdentity`. | Falha ou indeterminação na extração encerra imediatamente com `DENY`. |
| **Estágio 2** | **Validação de contexto / SELinux** | Verificar o contexto SELinux do peer chamador e a integridade da fronteira Binder/serviço em `P5` (domínio esperado, ausência de contexto desconhecido ou ambíguo). | Contexto ausente, malformado ou não autorizado resulta em `DENY` imediato (`SELINUX_VALIDATION=NOT_RUN` nesta fase documental). |
| **Estágio 3** | **Verificação de delegação e atenuação** | Quando houver `DelegatedSubjectIdentity`, validar assinatura, cadeia completa, atenuação monotônica (escopo, TTL, capacidades, alvo), autorização do apresentador (`CallerIdentity`) e revogação monotônica (`revocation_epoch`). | Qualquer ampliação, expiração, ciclo, revogação ou ambiguidade resulta em `DENY`. |
| **Estágio 4** | **Cálculo e vinculação criptográfica ao `request_digest` canônico** | Canonicalizar de forma determinística o envelope da requisição (interface, método, alvo, parâmetros normalizados imutáveis / `arguments_digest`, `CallerIdentity`, `DelegatedSubjectIdentity` e contexto anti-replay) e computar `request_digest`. | Campos desconhecidos, duplicados, não-canônicos ou mutáveis impedem o cálculo e falham fechado. |
| **Estágio 5** | **Decisão de política *fail-closed*** | Avaliar a política em `ActionGate / AOS-AUTH-001 (P2)` vinculada exclusivamente ao `request_digest` calculado no Estágio 4, sob `PolicyAuditAuthorityIdentity`, emitindo veredito explícito vinculado ao digest. | Qualquer erro, timeout, `POLICY_UNAVAILABLE`, `INDETERMINATE` ou divergência de `request_digest` resulta em bloqueio *fail-closed* (`DENY`). Proibido TOCTOU e proibido reaproveitar veredito entre requisições distintas. |
| **Estágio 6** | **Registro de auditoria criptográfica** | Registrar de forma íntegra e não-repudiável as 4 identidades aplicáveis, `request_digest`, referência da cadeia de delegação, veredito e código de motivo, sem registrar segredos em texto claro. | Falha em persistir ou emitir o registro obrigatório para operações sensíveis bloqueia a execução (*fail-closed*). |

### 6.1 Garantia Anti-TOCTOU e Anti-Reaproveitamento

- A camada de execução do serviço **nunca** pode re-ler o `Parcel` bruto após o Estágio 4; ela deve consumir exclusivamente a estrutura imutável cujo `request_digest` foi vinculado no Estágio 4 e aprovado no Estágio 5.
- Um veredito de autorização emitido para `request_digest_A` é matematicamente inválido para qualquer `request_digest_B != request_digest_A`, bloqueando replay, substituição de parâmetros e reaproveitamento entre transações.

---

## 7. Regras Binder Obrigatórias

### 7.1 Disciplina de `getCallingUid` e `getCallingPid`

- **`getCallingUid`:** única fonte primária aceita do kernel Binder para identificar o originador IPC (`CallerIdentity`).
- **`getCallingPid`:** uso **estritamente auxiliar** (correlação de log, diagnóstico, detecção de chamada local/*in-process* e vinculação a `process_start_identity`). É **proibido** usar `getCallingPid` como autoridade isolada de controle de acesso devido à condição de corrida de reuso de PID.
- Nenhum argumento transportado em `Parcel` (UID declarado, PID declarado, nome de pacote ou rótulo de usuário) pode elevar privilégio ou substituir `getCallingUid`.

### 7.2 Disciplina Estrita e Simétrica de `clearCallingIdentity` / `restoreCallingIdentity`

- `clearCallingIdentity` **só pode** ser invocado após a conclusão bem-sucedida dos Estágios 1 a 5 do pipeline de autorização (ou em operação interna estritamente posterior que exija a identidade do serviço receptor).
- Toda chamada a `clearCallingIdentity` **deve** ser pareada de forma simétrica e garantida com `restoreCallingIdentity` por meio de bloco `try/finally` (Java/Kotlin) ou guarda RAII (C++/Rust), assegurando restauração inclusive sob exceções ou retornos antecipados.
- É **estritamente proibido**:
  - executar validação de permissão, checagem SELinux ou verificação de delegação enquanto a identidade do chamador estiver limpa;
  - invocar callbacks fornecidos pelo chamador ou código externo não confiável durante a janela de `clearCallingIdentity`;
  - vazar `ReceiverServiceIdentity` como se fosse `CallerIdentity`.

### 7.3 Regras para Transações `oneway`

- Transações `oneway` **não** podem relaxar nenhuma etapa de autenticação, validação SELinux, verificação de delegação, vinculação a `request_digest` ou auditoria.
- Por não possuírem canal síncrono de resposta, transações `oneway` **não** podem retornar segredos nem induzir vazamento de estado sensível por meio de efeitos colaterais observáveis ou callbacks não autenticados.
- Serviços que expõem métodos `oneway` devem aplicar limites determinísticos de taxa/fila e falhar fechado sob saturação de buffer Binder, jamais descartando verificações de segurança.

### 7.4 Regras para Chamadas Locais / *In-Process*

- Quando chamador e receptor residem no mesmo processo, `Binder.getCallingUid()` retorna o UID do próprio processo receptor, criando risco clássico de bypass implícito se tratado como IPC externo confiável.
- Todo serviço deve detectar explicitamente chamadas locais/*in-process* (por exemplo, verificando correspondência de processo local / caminho direto *in-process* sem transação remota) e **não** conceder autorização implícita apenas porque `getCallingUid` coincide com o UID do receptor.
- Chamadas locais/*in-process* devem fornecer contexto explícito de origem e sujeito efetivo, percorrer integralmente o pipeline de 6 estágios vinculado a `request_digest` e preservar a separação entre `CallerIdentity` e `ReceiverServiceIdentity`.

---

## 8. Integração Declarativa AIDL Sem Congelar Assinaturas

Esta seção define **exclusivamente de forma declarativa** como contratos AIDL da Fase 1 do ecossistema Android 17 (por exemplo, `com.arkhe.android.update` em `device/arkhe/common/aidl/` e futuras interfaces Binder do Arkhe-OS) devem consumir as garantias deste contrato, **sem alterar arquivos `.aidl`** e **sem congelar assinaturas** (`FREEZE=NOT_AUTHORIZED`, `AIDL_COMPILATION=NOT_RUN`).

| Aspecto Declarativo AIDL | Contrato Consumido | Garantia Exigida | Estado Atual |
| --- | --- | --- | --- |
| **Namespace exemplificativo** | `com.arkhe.android.update` (e interfaces irmãs da Fase 1) | Nenhuma assinatura `.aidl` é alterada ou congelada por este documento. | `FREEZE=NOT_AUTHORIZED` |
| **Identidade do originador** | `CallerIdentity` via `getCallingUid` | Interfaces AIDL não devem depender de UID/PID passados como parâmetros de método para autoridade. | `AIDL_COMPILATION=NOT_RUN` |
| **Delegação explícita** | `DelegatedSubjectIdentity` atenuada | Quando um método AIDL aceitar procuração/delegação, o envelope de delegação será validado no Estágio 3 antes de qualquer efeito. | `IMPLEMENTATION=NOT_AUTHORIZED` |
| **Vinculação a `request_digest`** | Estágios 4 e 5 do pipeline | Toda operação sensível declarada em AIDL deve ter mapeamento canônico determinístico para `request_digest` antes da decisão de política. | `IMPLEMENTATION=NOT_AUTHORIZED` |
| **Métodos `oneway` em AIDL** | Seção 7.3 e `AND-ID-I09` | Métodos `oneway` declarados em AIDL herdam integralmente o pipeline de 6 estágios e a proibição de vazamento de estado sensível. | `SECURITY_TESTING=NOT_RUN` |
| **Callbacks / `IBinder` passados por clientes** | Seção 7.2 e `AND-ID-I04` | Callbacks passados em chamadas AIDL nunca podem ser invocados durante janela de `clearCallingIdentity`. | `SECURITY_TESTING=NOT_RUN` |

---

## 9. Suíte de Verificação Especificada (`NOT_RUN`)

Todos os casos de teste abaixo são **especificações normativas de verificação** e permanecem explicitamente marcados como **`NOT_RUN`** enquanto `SECURITY_TESTING=NOT_RUN`, `AIDL_COMPILATION=NOT_RUN`, `SELINUX_VALIDATION=NOT_RUN` e `IMPLEMENTATION=NOT_AUTHORIZED` (`IMPLEMENTATION_NOT_AUTHORIZED`). É terminantemente proibido promover qualquer item abaixo para `PASS` ou `PASSED` sem execução real, independente e auditável.

### 9.1 Testes Positivos Especificados (`AND-ID-P001` .. `AND-ID-P010`)

| ID do Teste | Cenário Positivo Especificado | Critério de Aceitação Futuro | Status |
| --- | --- | --- | --- |
| `AND-ID-P001` | Extração legítima de `CallerIdentity` via `getCallingUid` em transação Binder inter-processo autorizada. | Identidade extraída do kernel Binder, separada de `ReceiverServiceIdentity`, com registro auditável completo. | `NOT_RUN` |
| `AND-ID-P002` | Preservação explícita das 4 identidades distintas em fluxo completo com delegação válida. | As 4 identidades permanecem disjuntas em memória, na decisão de política e no registro de auditoria. | `NOT_RUN` |
| `AND-ID-P003` | Uso simétrico de `clearCallingIdentity` / `restoreCallingIdentity` via `try/finally` ou RAII após autorização. | Identidade original restaurada integralmente em caminho normal e excepcional, sem vazamento para validação. | `NOT_RUN` |
| `AND-ID-P004` | Delegação atenuada válida com estreitamento de escopo, TTL, capacidades e alvo. | Interseção monotônica aprovada no Estágio 3 com cadeia verificável até `PolicyAuditAuthorityIdentity`. | `NOT_RUN` |
| `AND-ID-P005` | Execução ordenada completa dos 6 estágios do pipeline vinculados ao `request_digest` canônico. | Decisão emitida exclusivamente para o `request_digest` validado e consumida sem releitura de `Parcel`. | `NOT_RUN` |
| `AND-ID-P006` | Transação `oneway` legítima passando integralmente pelos 6 estágios sem retorno de segredos. | Autenticação, SELinux, `request_digest` e auditoria executados com paridade total e sem vazamento de estado. | `NOT_RUN` |
| `AND-ID-P007` | Chamada local / *in-process* legítima com contexto explícito de origem local e política dedicada. | Detecção *in-process* ativa, sem auto-autorização implícita por UID do receptor, com pipeline completo. | `NOT_RUN` |
| `AND-ID-P008` | Validação de contexto SELinux autorizado na fronteira Binder no Estágio 2. | Contexto SELinux esperado aceito de forma determinística e correlacionado ao `CallerIdentity`. | `NOT_RUN` |
| `AND-ID-P009` | Emissão de registro de auditoria criptográfica no Estágio 6 sem exposição de segredos. | Registro íntegro contendo as 4 identidades, `request_digest`, veredito e motivo, sem tokens/chaves em texto claro. | `NOT_RUN` |
| `AND-ID-P010` | Consumo declarativo compatível com interface AIDL (`com.arkhe.android.update`) sem freeze prematuro. | Mapeamento declarativo preservado com `FREEZE=NOT_AUTHORIZED` e sem alteração de assinaturas `.aidl`. | `NOT_RUN` |

### 9.2 Testes Negativos Especificados (`AND-ID-N001` .. `AND-ID-N018`)

| ID do Teste | Ameaça Alvo | Cenário Negativo Especificado (*Fail-Closed*) | Comportamento Esperado | Status |
| --- | --- | --- | --- | --- |
| `AND-ID-N001` | `AND-ID-T01` | Cliente envia UID/PID falsos no payload Binder/AIDL tentando spoofing de identidade. | Rejeição imediata (`DENY`); apenas `getCallingUid` do kernel é considerado. | `NOT_RUN` |
| `AND-ID-N002` | `AND-ID-T02` | Tentativa de autorizar operação usando `getCallingPid` isolado sob cenário de reuso de PID. | Rejeição imediata (`DENY`); `getCallingPid` não confere autoridade isolada. | `NOT_RUN` |
| `AND-ID-N003` | `AND-ID-T03` | Chamador não autorizado tenta induzir *confused deputy* explorando privilégios de `ReceiverServiceIdentity`. | Rejeição imediata (`DENY`) antes de qualquer operação privilegiada do receptor. | `NOT_RUN` |
| `AND-ID-N004` | `AND-ID-T04` | Exceção ocorre após `clearCallingIdentity` tentando vazar identidade limpa para chamadas subsequentes. | `restoreCallingIdentity` garantido em `finally`/RAII e falha fechada em caso de violação. | `NOT_RUN` |
| `AND-ID-N005` | `AND-ID-T05` | Validação de política ou invocação de callback externo tentada durante janela ativa de `clearCallingIdentity`. | Bloqueio imediato (`DENY` / violação de guarda de identidade). | `NOT_RUN` |
| `AND-ID-N006` | `AND-ID-T06` | Tentativa de colapsar `DelegatedSubjectIdentity` com `CallerIdentity` omitindo o originador Binder. | Rejeição imediata (`DENY`); separação das 4 identidades exigida. | `NOT_RUN` |
| `AND-ID-N007` | `AND-ID-T07` | Cadeia de delegação tenta ampliar escopo, capacidades ou alvo em relação ao elo pai. | Rejeição imediata (`DENY`) por violação de atenuação monotônica. | `NOT_RUN` |
| `AND-ID-N008` | `AND-ID-T08` | Delegação com TTL superior ao pai, expirada ou revogada apresentada na fronteira Binder. | Rejeição imediata (`DENY`) no Estágio 3. | `NOT_RUN` |
| `AND-ID-N009` | `AND-ID-T09` | Reaproveitamento/replay de decisão autorizada para `request_digest_A` em requisição `request_digest_B`. | Rejeição imediata (`DENY`) por divergência de `request_digest`. | `NOT_RUN` |
| `AND-ID-N010` | `AND-ID-T10` | Mutação TOCTOU de parâmetros entre o Estágio 4/5 e a execução efetiva do serviço. | Rejeição imediata (`DENY`); execução vinculada exclusivamente ao objeto imutável do digest. | `NOT_RUN` |
| `AND-ID-N011` | `AND-ID-T11` | Tentativa de downgrade de hash ou envio de payload não-canônico/campos desconhecidos para `request_digest`. | Rejeição imediata (`DENY`) no Estágio 4. | `NOT_RUN` |
| `AND-ID-N012` | `AND-ID-T12` | Transação `oneway` sem credencial válida ou tentando provocar vazamento de estado sensível. | Rejeição imediata (`DENY`) sem exposição de segredos ou relaxamento de controles. | `NOT_RUN` |
| `AND-ID-N013` | `AND-ID-T13` | Chamada local / *in-process* tenta obter aprovação implícita explorando `getCallingUid == myUid`. | Rejeição imediata (`DENY`) por ausência de contexto explícito de origem local autorizado. | `NOT_RUN` |
| `AND-ID-N014` | `AND-ID-T14` | Transação com contexto SELinux ausente, desconhecido ou fora do domínio permitido. | Rejeição imediata (`DENY`) no Estágio 2. | `NOT_RUN` |
| `AND-ID-N015` | `AND-ID-T15` | Tentativa de apresentar UID local IPC como substituto de `PolicyAuditAuthorityIdentity` criptográfica. | Rejeição imediata (`DENY`) por separação de identidade criptográfica. | `NOT_RUN` |
| `AND-ID-N016` | `AND-ID-T16` | Rajada de transações `oneway` saturando fila/buffer Binder para forçar falha aberta (*fail-open*). | Rejeição *fail-closed* com backpressure sem pular pipeline ou auditoria. | `NOT_RUN` |
| `AND-ID-N017` | `AND-ID-T17` | Tentativa de marcar assinatura AIDL como congelada ou compilada sem fechar `AND-ID-B01..B15`. | Rejeição imediata (`DENY` / violação de trava `FREEZE=NOT_AUTHORIZED`). | `NOT_RUN` |
| `AND-ID-N018` | `AND-ID-T18` | Falha induzida no canal de auditoria no Estágio 6 durante operação sensível. | Bloqueio *fail-closed* impedindo conclusão silenciosa sem trilha auditável. | `NOT_RUN` |

### 9.3 Matriz de Cenários Negativos Mínimos de Fronteira `P5 -> P2` e `AND-B07` (`BND-N001..N010`)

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

## 10. Bloqueios Normativos (`AND-ID-B01` .. `AND-ID-B15`)

Os **15 bloqueios objetivos** abaixo impedem qualquer avanço para implementação operacional, compilação AIDL autorizada, validação SELinux, congelamento de contrato ou homologação de dispositivo enquanto permanecerem no estado `BLOCKED`:

| Bloqueio | Descrição Objetiva da Condição Bloqueante | Trava Associada | Status |
| --- | --- | --- | --- |
| `AND-ID-B01` | Aprovação formal da especificação das 4 identidades e dos 12 invariantes `AND-ID-I01..I12` em revisão arquitetural. | `IMPLEMENTATION=NOT_AUTHORIZED` | `BLOCKED` |
| `AND-ID-B02` | Fechamento do mapeamento normativo completo das 18 ameaças `AND-ID-T01..T18` com revisão de segurança independente. | `SECURITY_TESTING=NOT_RUN` | `BLOCKED` |
| `AND-ID-B03` | Formalização do perfil canônico determinístico de cálculo do `request_digest` (alinhado a `AOS-CBOR-C14N-1` / `AOS-JSON-C14N-1`). | `IMPLEMENTATION=NOT_AUTHORIZED` | `BLOCKED` |
| `AND-ID-B04` | Especificação formal do envelope criptográfico de delegação atenuada e protocolo de revogação monotônica com `AOS-AUTH-001`. | `IMPLEMENTATION=NOT_AUTHORIZED` | `BLOCKED` |
| `AND-ID-B05` | Alinhamento formal dos contratos AIDL da Fase 1 (incluindo `com.arkhe.android.update`) sem quebra de não-colisão antes de autorizar compilação. | `AIDL_COMPILATION=NOT_RUN` | `BLOCKED` |
| `AND-ID-B06` | Definição e revisão independente de política SELinux alvo (domínios, `service_contexts` e regras `neverallow`) sem modo permissivo. | `SELINUX_VALIDATION=NOT_RUN` | `BLOCKED` |
| `AND-ID-B07` | Especificação do mecanismo verificável de detecção e política explícita para chamadas locais / *in-process* sem bypass de `getCallingUid`. | `IMPLEMENTATION=NOT_AUTHORIZED` | `BLOCKED` |
| `AND-ID-B08` | Verificação estática e de design da guarda RAII / `try/finally` para `clearCallingIdentity` / `restoreCallingIdentity` e proibição de callbacks na janela limpa. | `SECURITY_TESTING=NOT_RUN` | `BLOCKED` |
| `AND-ID-B09` | Especificação de cotas, backpressure *fail-closed* e ausência de vazamento lateral para transações `oneway`. | `SECURITY_TESTING=NOT_RUN` | `BLOCKED` |
| `AND-ID-B10` | Integração verificável do Estágio 6 com o registro de auditoria e trilha de efeitos (`AOS-EFFECT-001`) sem vazamento de segredos. | `IMPLEMENTATION=NOT_AUTHORIZED` | `BLOCKED` |
| `AND-ID-B11` | Execução real e independente da suíte positiva `AND-ID-P001..P010` com evidência reproduzível. | `SECURITY_TESTING=NOT_RUN` | `BLOCKED` |
| `AND-ID-B12` | Execução real e independente da suíte negativa `AND-ID-N001..N018` e `BND-N001..N010` comprovando rejeição *fail-closed*. | `SECURITY_TESTING=NOT_RUN` | `BLOCKED` |
| `AND-ID-B13` | Validação de compatibilidade com GKI sem qualquer modificação não autorizada do kernel ou do driver Binder. | `GKI_MODIFICATION_NOT_AUTHORIZED` | `BLOCKED` |
| `AND-ID-B14` | Seleção formal e posterior de plataforma de referência em gate próprio (atualmente vedada por neutralidade de hardware). | `DEVICE_TARGET_NOT_SELECTED` / `DEVICE_HOMOLOGATION=NOT_ESTABLISHED` | `BLOCKED` |
| `AND-ID-B15` | Decisão explícita de governança autorizando o congelamento (*freeze*) do contrato e das assinaturas AIDL após fechamento de `AND-ID-B01..B14`. | `FREEZE=NOT_AUTHORIZED` | `BLOCKED` |

---

## 11. Reconciliação com Contratos Existentes de `rafael-arkhe/arkhe-os`

Este contrato mantém compatibilidade documental com os contratos centrais do repositório sem modificá-los ou duplicá-los:

- **`AOS-AUTH-001` (`docs/contracts/AOS-AUTH-001.schema.json`):** compatibilidade com interseção monotônica de autoridade (`EffectiveAuthority = Issuer ∩ Parent ∩ Delegation ∩ Policy ∩ Runtime`), conjunto fechado de vereditos (`ALLOW`, `DENY`, `REQUIRES_HUMAN_APPROVAL`, `INDETERMINATE`, `POLICY_UNAVAILABLE`) e revogação monotônica.
- **`AOS-IDENTITY-BINDING-001` (`docs/contracts/AOS-IDENTITY-BINDING-001.schema.json`):** vinculação criptográfica da `PolicyAuditAuthorityIdentity` distinta de UID/PID IPC local, preservando `grants_arkhe_authority = false`.
- **`AOS-EFFECT-001`:** integridade da trilha de auditoria e não-repúdio do Estágio 6.
- **`AOS-CBOR-C14N-1` / `AOS-JSON-C14N-1`:** determinismo canônico para o cálculo de `request_digest` no Estágio 4.

---

## 12. Veredito Final desta Versão

- **Veredito do Contrato:** `IDENTITY_CONTRACT=SPECIFIED_DRAFT`
- **Estado de `AND-B07`:** **FECHADO NO PLANO NORMATIVO** pelas suítes consumidoras fail-closed (`tests/test_android17_identity_binder_trust_contract.py` e `tests/test_android17_binder_trust_contract.py`), preservando todas as travas de não-autorização.
- **Travas Vigentes:** `IMPLEMENTATION=NOT_AUTHORIZED`, `IMPLEMENTATION_NOT_AUTHORIZED`, `AIDL_COMPILATION=NOT_RUN`, `SELINUX_VALIDATION=NOT_RUN`, `SECURITY_TESTING=NOT_RUN`, `DEVICE_HOMOLOGATION=NOT_ESTABLISHED`, `DEVICE_TARGET_NOT_SELECTED`, `GKI_MODIFICATION_NOT_AUTHORIZED`, `BOOT_INTEGRATION_NOT_AUTHORIZED`, `OTA_MODIFICATION_NOT_AUTHORIZED`, `FREEZE=NOT_AUTHORIZED`, `FREEZE_NOT_AUTHORIZED`.
- **Estado das Suítes de Verificação:** `AND-ID-P001..P010` (`NOT_RUN`), `AND-ID-N001..N018` (`NOT_RUN`) e `BND-N001..N010` (`NOT_RUN`).
- **Estado dos Bloqueios:** `AND-ID-B01..B15` (`BLOCKED`).
