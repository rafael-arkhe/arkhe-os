# Arquitetura Android–Arkhe (AGI/ASI-Grade) — `ARKHE-ANDROID-ARKHE-AGI-ASI-ARCHITECTURE-v0.1`

> **AVISO EPISTÊMICO E TRAVAS OBRIGATÓRIAS DE NÃO-AUTORIZAÇÃO (FAIL-CLOSED — NÃO REMOVER NEM ATENUAR)**
>
> - **Identificador do Documento:** `ARKHE-ANDROID-ARKHE-AGI-ASI-ARCHITECTURE-v0.1`
> - **Versão:** `0.1.0`
> - **Status Normativo:** `SPECIFIED_DRAFT`
> - **Veredito Final Explícito:** `ARCHITECTURE_DRAFT_COMPLETE_FOR_REVIEW`
> - **Repositório Canônico:** `rafael-arkhe/arkhe-os`
> - **Loop Canônico Vinculado:** `atgpc2aVieE` (*Android–Arkhe — Integração AOSP 17, Planos P1–P10 & Homologação*)
> - **Próximo Gate Obrigatório:** `ARKHE-ANDROID17-ARCHITECTURE-TRACEABILITY-MATRIX-v0.1`
> - **Travas Obrigatórias Vigentes:**
>   - `DEVICE_TARGET_NOT_SELECTED`
>   - `IMPLEMENTATION_NOT_AUTHORIZED`
>   - `GKI_MODIFICATION_NOT_AUTHORIZED`
>   - `BOOT_INTEGRATION_NOT_AUTHORIZED`
>   - `OTA_MODIFICATION_NOT_AUTHORIZED`
>   - `AIDL_COMPILATION_NOT_RUN`
>   - `FREEZE_NOT_AUTHORIZED`
>   - `HOMOLOGATION_NOT_ESTABLISHED`
>   - `AGI/ASI_VALIDATION = NOT_ESTABLISHED`
>   - `SOONG_GRAPH = NOT_VALIDATED`
>   - `FULL_REPOSITORY_REVISION_LOCK_PENDING`
> - **Axiomas Epistêmicos Obrigatórios:**
>   - `COGNITIVE_CAPABILITY != OPERATIONAL_AUTHORITY`
>   - `OBSERVED_STATE != VERIFIED_STATE`
>   - `SELF_EVALUATION != INDEPENDENT_VALIDATION`
>   - `AGI/ASI-GRADE_REQUIREMENTS != AGI/ASI_DEMONSTRATION`

---

## 1. Propósito, Escopo Estrito e Travas de Não-Autorização (*Fail-Closed*)

Este documento estabelece a especificação arquitetural normativa **`ARKHE-ANDROID-ARKHE-AGI-ASI-ARCHITECTURE-v0.1`** para a integração entre a pilha cognitiva e de governança **Arkhe** e o sistema operacional **Android (AOSP 17)**. Seu propósito exclusivo é definir, em caráter estritamente documental e pré-implementação, os **15 invariantes (`AND-I01..AND-I15`)**, os **10 planos arquiteturais (`P10` até `P1`)** e seus **63 módulos (`C10.01..C01.07`)**, os **estados de execução (`P4`)** e **estados de sistema (Seção `16.1`)**, as **8 classes de autonomia (`A0..A7`)**, as **28 ameaças (`AND-T01..AND-T28`)**, a **estratégia de testes (`Níveis 0–5`)**, os **16 domínios de homologação (`AND-HD-01..AND-HD-16`)**, o **roadmap (`Fase 0–8`)**, as **15 decisões arquiteturais (`AND-ADR-001..AND-ADR-015`)**, os **16 bloqueios (`AND-B01..AND-B16`)** e a **fronteira de não-duplicação** com os demais loops canônicos do ecossistema.

### 1.1 Quadro Normativo de Travas de Não-Autorização

Enquanto o veredito deste artefato permanecer `ARCHITECTURE_DRAFT_COMPLETE_FOR_REVIEW` em status `SPECIFIED_DRAFT`, vigoram de forma absoluta e *fail-closed* as seguintes travas:

| Trava / Estado | Valor Normativo | Regra *Fail-Closed* |
| --- | --- | --- |
| **Seleção de hardware/SoC alvo** | `DEVICE_TARGET_NOT_SELECTED` | Nenhum dispositivo comercial, placa de referência ou SoC específico está selecionado ou fixado; toda integração permanece estritamente neutra em relação a hardware. |
| **Implementação de software** | `IMPLEMENTATION_NOT_AUTHORIZED` | Proibido criar ou autorizar serviços Android, daemons C++/Java/Rust, binários, arquivos `Android.bp` ou arquivos `.aidl` a partir deste rascunho arquitetural. |
| **Modificação do kernel GKI** | `GKI_MODIFICATION_NOT_AUTHORIZED` | Proibido modificar o Generic Kernel Image (GKI), módulos de kernel ou ABI KMI do Android. |
| **Integração de boot** | `BOOT_INTEGRATION_NOT_AUTHORIZED` | Proibido alterar bootloader, AVB, `init` precoce ou cadeia de inicialização nativa Android. |
| **Modificação de OTA** | `OTA_MODIFICATION_NOT_AUTHORIZED` | Proibido modificar `update_engine`, partições A/B ou o mecanismo nativo de atualização Virtual A/B. |
| **Compilação de contratos AIDL** | `AIDL_COMPILATION_NOT_RUN` | Nenhuma compilação AIDL, geração de stubs ou validação de grafo Soong foi executada nesta etapa. |
| **Congelamento de baseline** | `FREEZE_NOT_AUTHORIZED` | Proibido congelar a arquitetura, os planos ou os contratos antes do fechamento dos gates e bloqueios `AND-B01..AND-B16`. |
| **Homologação** | `HOMOLOGATION_NOT_ESTABLISHED` | Nenhuma homologação foi estabelecida; a homologação futura exige evidência individual por dispositivo, variante e firmware. |
| **Validação AGI/ASI** | `AGI/ASI_VALIDATION = NOT_ESTABLISHED` | Requisitos de grau AGI/ASI especificam barreiras de segurança e verificação; não constituem evidência de capacidades AGI/ASI demonstradas. |
| **Grafo de build Soong** | `SOONG_GRAPH = NOT_VALIDATED` | Nenhum grafo Soong (`Android.bp`) foi analisado ou validado contra árvore AOSP 17. |
| **Trava de revisão de repositórios** | `FULL_REPOSITORY_REVISION_LOCK_PENDING` | O pin completo de revisões AOSP 17 e repositórios Arkhe permanece pendente de gate posterior. |

### 1.2 Axiomas Epistêmicos Obrigatórios

Toda leitura, revisão, verificação automatizada e gate derivado desta arquitetura deve preservar literalmente os quatro axiomas abaixo:

1. `COGNITIVE_CAPABILITY != OPERATIONAL_AUTHORITY` — Capacidade de raciocínio, planejamento ou síntese cognitiva nunca confere autoridade operacional sobre o dispositivo Android ou sobre o mundo externo.
2. `OBSERVED_STATE != VERIFIED_STATE` — Propriedades observadas em runtime (como `ro.boot.*`, telemetria de sensores ou callbacks de sistema) não equivalem a estado criptograficamente verificado nem a atestação válida.
3. `SELF_EVALUATION != INDEPENDENT_VALIDATION` — Autoavaliação produzida por agentes ou módulos cognitivos nunca substitui validação independente, auditoria externa ou verificadores isolados.
4. `AGI/ASI-GRADE_REQUIREMENTS != AGI/ASI_DEMONSTRATION` — Especificar requisitos arquiteturais e travas de segurança de grau AGI/ASI não demonstra, comprova nem reivindica existência de AGI ou ASI.

---

## 2. Os 15 Invariantes Arquiteturais (`AND-I01..AND-I15`)

Todos os 15 invariantes abaixo são obrigatórios e verificáveis em modo *fail-closed* em toda a pilha Android–Arkhe:

| ID | Nome do Invariante | Regra Normativa Verificável (*Fail-Closed*) |
| --- | --- | --- |
| `AND-I01` | **Separação de autoridade** | Preserva estritamente `COGNITIVE_CAPABILITY != OPERATIONAL_AUTHORITY`: nenhum módulo cognitivo (`P6–P10`) pode executar efeito no dispositivo ou fora dele sem autorização explícita e independente do plano `P2` (`ActionGate`). |
| `AND-I02` | **Soberania de boot Android** | A cadeia nativa de boot Android (bootloader, AVB, `dm-verity`, `init`, `IBootControl`) permanece soberana; Arkhe nunca intercepta, substitui nem condiciona o boot nativo (`BOOT_INTEGRATION_NOT_AUTHORIZED`). |
| `AND-I03` | **Privilégio mínimo** | Todo componente Arkhe em `system_ext` executa com o menor conjunto de capabilities Linux, permissões AIDL e regras `SELinux enforcing` estritamente necessárias, sem privilégio `root` ou `system_server` implícito. |
| `AND-I04` | **Autorização de efeito** | Todo efeito colateral físico, sistêmico, de rede ou de estado persistente exige decisão explícita `ALLOW` emitida por `P2` (`ActionGate`) vinculada a escopo, janela temporal e orçamento válido em `P3`. |
| `AND-I05` | **Proveniência de evidência** | Toda decisão de autoridade, execução, contenção ou tentativa de promoção produz evidência estruturada, encadeada e atribuível em `P1`, distinguindo origem, escopo e limitações. |
| `AND-I06` | **Autoridade *fail-closed*** | Indisponibilidade de política (`POLICY_UNAVAILABLE`), erro de parsing, expiração de token, estado `INDETERMINATE`, falha de verificação ou ambiguidade de contexto bloqueiam automaticamente a execução de efeitos. |
| `AND-I07` | **Recuperação nativa Android preservada** | Nenhum mecanismo Arkhe — inclusive o Kill Switch independente em `P2` — pode bloquear, atrasar ou corromper os fluxos nativos de recuperação Android (Recovery, Rescue Party, rollback de slot A/B e factory reset). |
| `AND-I08` | **Integridade de atualização (OTA/Virtual A/B)** | `update_engine`, `IBootControl` e `Virtual A/B` permanecem íntegros sob controle nativo do AOSP; Arkhe observa estado apenas via callback único em `P5` e leitura passiva, sem interferir em aplicação, merge ou rollback OTA. |
| `AND-I09` | **Isolamento de aprendizado** | O plano `P8` (*Learning & Evolution*) executa isolado da autoridade operacional; artefatos aprendidos jamais se autopromovem a produção e obedecem estritamente ao ciclo `PROPOSED..PROMOTED` com gate independente. |
| `AND-I10` | **Limites de atestação** | Preserva estritamente `OBSERVED_STATE != VERIFIED_STATE`: sinais como `ro.boot.*`, estado de `Virtual A/B` e telemetria local são estritamente observacionais e nunca elevam confiança sem prova criptográfica verificada fora do emissor. |
| `AND-I11` | **Reconciliação sem promoção silenciosa** | Toda divergência entre estado esperado, estado observado e estado persistido exige reconciliação explícita e auditável; é proibido promover silenciosamente estado não confirmado (`UNCONFIRMED`) ou `INDETERMINATE` para válido. |
| `AND-I12` | **Avaliação independente** | Preserva estritamente `SELF_EVALUATION != INDEPENDENT_VALIDATION`: toda avaliação de segurança, desempenho, calibração e promoção exige avaliador isolado de quem propôs a ação ou atualização. |
| `AND-I13` | **Contabilidade de recursos** | CPU, memória, energia, armazenamento, rede e taxa de chamadas AIDL são contabilizados e limitados por quotas e orçamentos rígidos em `P3`, impedindo exaustão do dispositivo ou degradação de serviços essenciais Android. |
| `AND-I14` | **Autoridade de contenção independente** | O plano `P2` (incluindo o Kill Switch independente) mantém caminho de comando e estado desacoplado dos planos cognitivos (`P6–P10`), garantindo interrupção determinística sem cooperação de agentes. |
| `AND-I15` | **Sem degradação silenciosa** | Falhas em `P1–P10`, perda de telemetria, violação de quota, recusa `SELinux` ou queda de callback nunca degradam silenciosamente para modo permissivo; toda degradação é explícita, visível e restritiva. |

---

## 3. Os 10 Planos Arquiteturais (`P10` até `P1`) e Catálogo de Módulos (`C10.01..C01.07`)

A arquitetura Android–Arkhe organiza-se em **10 planos estritamente estratificados (`P10` no topo cognitivo até `P1` na base de evidência e garantia)**, totalizando **63 módulos normativos**. O fluxo de intenção desce de `P10` para `P2`, mas a autoridade de efetivação e contenção reside exclusivamente na base governada (`P1–P4`), com fronteira Android isolada em `P5`.

### 3.1 Plano `P10` — Cognitive Interface (`C10.01..C10.05`)

Interface de entrada/saída multimodal, apresentação de justificativas, consentimento explícito e transparência epistêmica para a pessoa usuária e operadores humanos. Nunca possui autoridade direta sobre `P4` ou `P5`.

| Módulo | Nome | Responsabilidade Normativa |
| --- | --- | --- |
| `C10.01` | Multimodal Interaction Gateway | Recebe intenções humanas (texto, voz, UI) e normaliza contexto de sessão sem conceder privilégio operacional. |
| `C10.02` | Epistemic Transparency Renderer | Exibe estado epistêmico real (`OBSERVED`, `VERIFIED_WITHIN_SCOPE`, `UNKNOWN`, `INDETERMINATE`) sem mascarar incertezas. |
| `C10.03` | Human Approval & Consent Surface | Apresenta solicitações `REQUIRES_HUMAN_APPROVAL` emitidas por `P2`, exibindo escopo, risco, efeitos e opção de recusa clara. |
| `C10.04` | Autonomy Posture Indicator | Sinaliza continuamente a classe de autonomia vigente (`A0..A7`), estado de contenção e eventuais restrições ativas. |
| `C10.05` | Accessibility & Audit Export UI | Permite inspeção local, exportação de recibos de evidência (`P1`) e acionamento humano imediato do Kill Switch (`P2`). |

### 3.2 Plano `P9` — Agent Society (`C09.01..C09.05`)

Coordenação multiagente sob identidades distintas, delegação limitada e isolamento entre papéis propositivos e papéis críticos.

| Módulo | Nome | Responsabilidade Normativa |
| --- | --- | --- |
| `C09.01` | Agent Registry & Identity Binder | Mantém identidades e papéis de agentes sem permitir autoescalação de autonomia ou fusão silenciosa de credenciais. |
| `C09.02` | Multi-Agent Coordination Bus | Roteia mensagens estruturadas entre agentes sob limites de orçamento (`P3`) e rastreabilidade (`P1`). |
| `C09.03` | Delegation & Sub-Budget Broker | Restringe delegações entre agentes para que suborçamentos nunca excedam o teto da linhagem originária. |
| `C09.04` | Dissent & Red-Team Critic Role | Mantém papel crítico desacoplado para contestar planos de alto risco antes do envio a `P2`, sem substituir validação independente (`AND-I12`). |
| `C09.05` | Collusion & Loop Detector | Detecta ciclos recursivos, amplificação entre agentes e tentativas de contorno de limites de autonomia, acionando quarentena em `P2`. |

### 3.3 Plano `P8` — Learning & Evolution (`C08.01..C08.06`)

Adaptação controlada, geração de hipóteses e evolução de artefatos estritamente isolada da autoridade operacional (`AND-I09`). Todo candidato obedece ao ciclo normativo **`PROPOSED` -> `ISOLATED_TEST` -> `INDEPENDENTLY_EVALUATED` -> `REVIEW_GATED` -> `PROMOTED`** (com saídas terminais `REJECTED` e `ROLLED_BACK`).

| Módulo | Nome | Responsabilidade Normativa |
| --- | --- | --- |
| `C08.01` | Candidate Proposal Collector | Registra propostas de melhoria (`PROPOSED`) com proveniência, escopo e hipótese falsificável. |
| `C08.02` | Sandboxed Training & Adaptation Runner | Executa experimentos de aprendizado em isolamento estrito (`ISOLATED_TEST`) sob quotas rígidas de `P3` e sem acesso a efeitos reais. |
| `C08.03` | Independent Evaluation Harness | Encaminha candidatos para avaliação isolada (`INDEPENDENTLY_EVALUATED`), preservando `SELF_EVALUATION != INDEPENDENT_VALIDATION`. |
| `C08.04` | Drift & Regression Detector | Detecta regressão de segurança, desalinhamento ou deslocamento de regime antes de qualquer gate de promoção. |
| `C08.05` | Promotion Gate Controller | Exige aprovação explícita (`REVIEW_GATED`) e evidência assinada de `P1` antes de autorizar `PROMOTED`; bloqueia autopromoção. |
| `C08.06` | Evolution Rollback & Quarantine Ledger | Mantém histórico imutável de versões de artefatos aprendidos e garante reversão determinística em caso de falha pós-promoção. |

### 3.4 Plano `P7` — Memory & Knowledge (`C07.01..C07.05`)

Gestão de memória episódica, semântica e operacional com classificação epistêmica obrigatória (**`OBSERVED`**, **`INFERRED`**, **`HYPOTHESIZED`**, **`CONTESTED`**, **`VERIFIED_WITHIN_SCOPE`**, **`UNKNOWN`**). Regra normativa obrigatória: **políticas de retenção, revogação e exclusão de dados pessoais sobrepõem-se à imutabilidade de registros históricos** (via cripto-shredding, segregação de payloads pessoais ou expurgo verificável sem quebrar a integridade estrutural de provas sem PII).

| Módulo | Nome | Responsabilidade Normativa |
| --- | --- | --- |
| `C07.01` | Epistemic Classification Engine | Rotula todo item de memória com classe epistêmica explícita (`OBSERVED..UNKNOWN`), impedindo promoção implícita de `OBSERVED` para verificado. |
| `C07.02` | Personal Data Retention & Deletion Enforcer | Impõe TTL, revogação de consentimento e exclusão efetiva de dados pessoais sobreponível à imutabilidade do histórico. |
| `C07.03` | Tenant & Context Isolation Store | Isola contextos de sessão, perfis Android e domínios de confiança para evitar vazamento cruzado de memória. |
| `C07.04` | Knowledge Provenance Graph | Vincula entradas de conhecimento a fontes, timestamps e limitações, permitindo retratação transitiva de crenças invalidadas. |
| `C07.05` | Memory Poisoning & Integrity Guard | Detecta anomalias de escrita, contradições silenciosas e tentativas de envenenamento de contexto, marcando itens como `CONTESTED` ou `UNKNOWN`. |

### 3.5 Plano `P6` — Reasoning & Planning (`C06.01..C06.06`)

Planejamento deliberativo, síntese de candidatos de ação e verificação formal assistida por **Lean 4 / Z3** preservando explicitamente os resultados **`UNKNOWN`** e **`UNDECIDABLE`** (proibido converter indeterminação ou timeout em prova válida ou permissão).

| Módulo | Nome | Responsabilidade Normativa |
| --- | --- | --- |
| `C06.01` | Deliberative Planner | Decompõe objetivos em propostas de ação estruturadas sem capacidade de invocação direta de `P4` ou `P5`. |
| `C06.02` | Formal Verification Bridge (Lean 4 / Z3) | Submete invariantes e pré-condições a verificadores formais Lean 4 / Z3, preservando rigorosamente `UNKNOWN` e `UNDECIDABLE`. |
| `C06.03` | Uncertainty & Calibration Estimator | Quantifica incerteza epistêmica e sinaliza abstenção (`INDETERMINATE` / `HOLD`) fora do envelope calibrado. |
| `C06.04` | Causal & Counterfactual Modeler | Avalia efeitos colaterais esperados e cenários contrafactuais antes de submeter uma ação candidata a `P2`. |
| `C06.05` | Plan Invariant Pre-Checker | Verifica aderência preliminar aos invariantes `AND-I01..AND-I15` e às restrições de autonomia `A0..A7`. |
| `C06.06` | Action Proposal Serializer | Emite propostas canônicas e determinísticas para avaliação obrigatória e *fail-closed* pelo `ActionGate` em `P2`. |

### 3.6 Plano `P5` — Android Integration Layer (`C05.01..C05.10`)

Fronteira estrita de integração com o AOSP 17, confinada à partição **`system_ext`**, utilizando **AIDL interno (`com.arkhe.android.update`)** sob **`SELinux enforcing`**. Interage com **`update_engine` exclusivamente via callback único**, acessa **`IBootControl` em modo estritamente read-only**, observa **`Virtual A/B` de forma passiva** e trata propriedades **`ro.boot.*` apenas como sinais observacionais** (`OBSERVED_STATE != VERIFIED_STATE`).

| Módulo | Nome | Responsabilidade Normativa |
| --- | --- | --- |
| `C05.01` | `system_ext` Service Host Boundary | Define a fronteira de hospedagem exclusivamente em `system_ext`, sem modificação de `system_server`, GKI ou partição `vendor`. |
| `C05.02` | Internal AIDL Contract Adapter (`com.arkhe.android.update`) | Media o contrato AIDL interno `com.arkhe.android.update` com validação estrita de chamador, versão e payload (`AIDL_COMPILATION_NOT_RUN`). |
| `C05.03` | `SELinux enforcing` Policy Boundary | Define domínios, tipos e regras mínimas em `system/sepolicy/` sob `SELinux enforcing`, proibindo modo `permissive` ou regras `unconfined`. |
| `C05.04` | `update_engine` Single-Callback Observer | Registra callback único de observação de status junto a `system/update_engine/`, sem disparar, cancelar ou alterar operações OTA (`OTA_MODIFICATION_NOT_AUTHORIZED`). |
| `C05.05` | `IBootControl` Read-Only Adapter | Consulta metadados de slot ativo/sucesso via `hardware/interfaces/boot/aidl/` em modo estritamente read-only, sem gravar flags de boot (`BOOT_INTEGRATION_NOT_AUTHORIZED`). |
| `C05.06` | `Virtual A/B` Passive State Observer | Observa estado de snapshots e merge de `Virtual A/B` de forma estritamente passiva, informando `P1` e `P2` sem interferir no ciclo OTA. |
| `C05.07` | `ro.boot.*` Observational Telemetry Collector | Lê propriedades `ro.boot.*` e sinais `external/avb/` estritamente como `OBSERVED_STATE`, nunca promovendo-os a estado verificado sem atestação independente. |
| `C05.08` | Android Native Recovery Non-Interference Guard | Assegura que nenhuma operação de `P5` bloqueie, intercepte ou interfira em Recovery, Rescue Party ou rollback nativo Android (`AND-I07`). |
| `C05.09` | Android System Service IPC Mediator | Encapsula chamadas autorizadas a APIs públicas/sistema estritamente permitidas, aplicando validação de escopo e orçamento de `P2`/`P3`. |
| `C05.10` | AOSP Surface Compatibility & Version Guard | Detecta divergência de versão AIDL, assinatura de interface ou ausência de serviço AOSP, falhando fechado sem degradação silenciosa (`AND-I15`). |

### 3.7 Plano `P4` — Execution Runtime (`C04.01..C04.06`)

Motor de execução determinística e reconciliável de efeitos previamente autorizados por `P2`, governado pela máquina de estados finitos de execução (`CREATED..COMPLETED` + `UNCONFIRMED`, `INDETERMINATE`, `QUARANTINED`).

| Módulo | Nome | Responsabilidade Normativa |
| --- | --- | --- |
| `C04.01` | Execution State Machine Controller | Governa as transições válidas entre estados de execução (`CREATED..COMPLETED`, `UNCONFIRMED`, `INDETERMINATE`, `QUARANTINED`), rejeitando saltos inválidos. |
| `C04.02` | Authorization Token Verifier | Valida o token de decisão `ALLOW` emitido por `P2` (escopo, nonce, expiração, vinculação de parâmetros) imediatamente antes da execução. |
| `C04.03` | Idempotency & Effect Journal | Registra intenção, início e desfecho de cada efeito para impedir reexecução duplicada e suportar reconciliação pós-falha. |
| `C04.04` | Post-Execution Reconciler | Compara estado observado após execução com estado esperado, mantendo `UNCONFIRMED` ou `INDETERMINATE` até reconciliação explícita (`AND-I11`). |
| `C04.05` | Compensation & Safe Abort Executor | Executa compensação declarada ou aborto seguro quando autorizado por política, sem interferir na recuperação nativa Android. |
| `C04.06` | Runtime Quarantine Isolation Runner | Move execuções anômalas ou violadoras de invariantes para `QUARANTINED`, bloqueando continuidade automática. |

### 3.8 Plano `P3` — Isolation & Resource Governance (`C03.01..C03.06`)

Isolamento de processos, controle de superfície de ataque e contabilidade rígida de recursos (orçamentos e quotas) para proteger a estabilidade do dispositivo Android (`AND-I13`).

| Módulo | Nome | Responsabilidade Normativa |
| --- | --- | --- |
| `C03.01` | Process & Sandbox Isolation Enforcer | Mantém isolamento de UID/GID, seccomp, namespaces aplicáveis e fronteiras `SELinux` entre componentes Arkhe e sistema Android. |
| `C03.02` | Compute & Memory Budget Manager | Impõe limites estritos de CPU, RAM e tempo de execução por plano, agente e tarefa, prevenindo esgotamento do sistema. |
| `C03.03` | Thermal, Battery & Storage Quota Controller | Restringe cargas cognitivas e de aprendizado conforme envelopes térmicos, energéticos e de armazenamento do dispositivo. |
| `C03.04` | Network & IPC Rate Limiter | Aplica quotas de tráfego de rede e frequência de chamadas AIDL/IPC, bloqueando tempestades de chamadas contra serviços Android. |
| `C03.05` | Budget Accounting & Exhaustion Trigger | Contabiliza consumo em tempo real e emite sinal *fail-closed* para `P2` e `P4` quando qualquer orçamento é esgotado. |
| `C03.06` | Resource Fairness & Android Priority Protector | Garante prioridade absoluta a processos críticos nativos do Android (telefonia, emergência, `update_engine`, sistema de boot/recuperação). |

### 3.9 Plano `P2` — Authority & Containment (`C02.01..C02.07`)

Núcleo soberano de decisão de autoridade e contenção independente (`AND-I01`, `AND-I04`, `AND-I06`, `AND-I14`). Centraliza o **`ActionGate`** alinhado ao enum fechado de `AOS-AUTH-001` com exatamente cinco decisões normativas (**`ALLOW`**, **`DENY`**, **`REQUIRES_HUMAN_APPROVAL`**, **`INDETERMINATE`**, **`POLICY_UNAVAILABLE`**) e mantém o **Kill Switch independente** sem nunca bloquear a recuperação nativa Android (`AND-I07`).

| Módulo | Nome | Responsabilidade Normativa |
| --- | --- | --- |
| `C02.01` | `ActionGate` Decision Engine | Avalia cada proposta de efeito emitindo estritamente `ALLOW`, `DENY`, `REQUIRES_HUMAN_APPROVAL`, `INDETERMINATE` ou `POLICY_UNAVAILABLE` (conforme `AOS-AUTH-001`, tratando qualquer estado não-`ALLOW` em modo *fail-closed* como bloqueio). |
| `C02.02` | Autonomy Class Policy Enforcer | Impõe os limites da classe de autonomia vigente (`A0..A7`), bloqueando qualquer ação fora da fronteira permitida. |
| `C02.03` | Human Approval Token Verifier | Verifica aprovação humana autenticada, específica ao escopo e com validade limitada antes de converter `REQUIRES_HUMAN_APPROVAL` em `ALLOW`. |
| `C02.04` | Independent Kill Switch Authority | Executa interrupção imediata e contenção de `P4–P10` por caminho independente, preservando integralmente a recuperação nativa Android (`AND-I07`). |
| `C02.05` | Containment & Quarantine Orchestrator | Transita componentes ou o sistema Arkhe para `DEGRADED_RESTRICTED`, `CONTAINED` ou `QUARANTINED` diante de violações de invariantes. |
| `C02.06` | Policy Integrity & Fail-Closed Guard | Garante que ausência, indisponibilidade, corrupção ou ambiguidade de política resulte imediatamente em `POLICY_UNAVAILABLE`, `DENY` ou `INDETERMINATE` bloqueante (`AND-I06`). |
| `C02.07` | Authority Boundary Audit Emitter | Emite registro obrigatório de toda decisão de autoridade e contenção para `P1`, falhando fechado se a trilha de auditoria estiver comprometida. |

### 3.10 Plano `P1` — Evidence & Assurance (`C01.01..C01.07`)

Coleta, encadeamento, retenção governada e preparação de evidências para verificação independente, obedecendo ao ciclo normativo **`COLLECTED` -> `SEALED` -> `ATTESTATION_BOUND` -> `INDEPENDENTLY_CHECKED` -> `VERIFIED_WITHIN_SCOPE`** (com preservação explícita de escopo e limitações).

| Módulo | Nome | Responsabilidade Normativa |
| --- | --- | --- |
| `C01.01` | Evidence Collector & Normalizer | Captura eventos de `P2–P10` no estado inicial `COLLECTED` com separação explícita entre sinais observados e verificados. |
| `C01.02` | Tamper-Evident Evidence Sealer | Encadeia e sela registros (`SEALED`) sem embutir dados pessoais irremovíveis em estruturas imutáveis (`P7`/`C07.02`). |
| `C01.03` | Attestation Scope Binder | Associa contexto de atestação (`ATTESTATION_BOUND`) declarando explicitamente limites e não-equivalência com `ro.boot.*` (`AND-I10`). |
| `C01.04` | Independent Verifier Handoff Interface | Exporta pacotes de evidência para verificação externa (`INDEPENDENTLY_CHECKED`), preservando `SELF_EVALUATION != INDEPENDENT_VALIDATION`. |
| `C01.05` | Scoped Verification Verdict Ledger | Registra vereditos `VERIFIED_WITHIN_SCOPE` sempre acompanhados de escopo, premissas, validade e limitações conhecidas. |
| `C01.06` | Evidence Gap & Integrity Monitor | Detecta lacunas de sequência, perda de eventos ou adulteração, sinalizando `P2` para contenção imediata (`AND-I15`). |
| `C01.07` | Homologation Evidence Packager | Estrutura evidências por domínio de homologação (`AND-HD-01..AND-HD-16`) e por dispositivo/variante/firmware individual (estado atual: `HOMOLOGATION_NOT_ESTABLISHED`). |

---

## 4. Estados de Execução (`P4`) e Transições *Fail-Closed*

Toda execução de efeito governada pelo plano `P4` obedece à máquina de estados finitos abaixo. Qualquer transição não declarada, perda de autorização ou falha de reconciliação falha fechado:

| Estado de Execução (`P4`) | Natureza | Semântica Normativa e Transições Permitidas |
| --- | --- | --- |
| `CREATED` | Inicial | Proposta recebida com referência de intenção; nenhum efeito iniciado. Transita para `PENDING_AUTHORIZATION` ou `REJECTED`. |
| `PENDING_AUTHORIZATION` | Pré-execução | Aguardando decisão do `ActionGate` (`P2`). Transita para `AUTHORIZED` (`ALLOW`), `AWAITING_HUMAN` (`REQUIRES_HUMAN_APPROVAL`), `REJECTED` (`DENY` / `POLICY_UNAVAILABLE`) ou `INDETERMINATE`. |
| `AWAITING_HUMAN` | Suspenso | Aguardando confirmação explícita via `C10.03`/`C02.03`. Transita para `AUTHORIZED`, `REJECTED` (recusa ou expiração) ou `INDETERMINATE`. |
| `AUTHORIZED` | Liberado | Token válido de `P2` e orçamento reservado em `P3`. Transita para `EXECUTING`, `ABORTED` ou `QUARANTINED`. |
| `EXECUTING` | Ativo | Efeito em execução sob monitoramento de `P3` e `P4`. Transita para `RECONCILING`, `FAILED`, `ABORTED`, `UNCONFIRMED`, `INDETERMINATE` ou `QUARANTINED`. |
| `RECONCILING` | Pós-execução | Verificando efeito observado contra estado esperado (`C04.04`). Transita para `COMPLETED`, `UNCONFIRMED`, `INDETERMINATE`, `FAILED` ou `QUARANTINED`. |
| `COMPLETED` | Terminal (sucesso) | Efeito concluído e reconciliado dentro do escopo autorizado, com evidência registrada em `P1`. |
| `REJECTED` | Terminal (bloqueado) | Ação negada por `P2`, expirada ou rejeitada por humano; nenhum efeito produzido. |
| `ABORTED` | Terminal (interrompido) | Execução interrompida por Kill Switch, violação de orçamento ou aborto seguro antes da conclusão. |
| `FAILED` | Terminal (erro) | Falha determinística detectada e registrada em `P1`, sem retentativa silenciosa fora de política. |
| `UNCONFIRMED` | Retenção *fail-closed* | Desfecho do efeito não pôde ser confirmado após execução; bloqueia promoção silenciosa (`AND-I11`) até reconciliação explícita. |
| `INDETERMINATE` | Retenção *fail-closed* | Estado ambíguo ou prova/política inconclusiva (`AND-I06`); bloqueia efeitos subsequentes dependentes. |
| `QUARANTINED` | Contenção | Execução isolada por violação de invariante, anomalia de integridade ou acionamento de contenção (`C04.06`/`C02.05`). |

---

## 5. Classes de Autonomia (`A0` até `A7`)

A autonomia do sistema Android–Arkhe é estritamente escalonada em **8 classes (`A0..A7`)**. Nenhuma classe superior pode ser ativada sem evidência independente, política explícita e respeito integral a `AND-I01..AND-I15`:

| Classe | Denominação | Fronteira de Autoridade | Supervisão Humana | Limite de Efeitos |
| --- | --- | --- | --- | --- |
| `A0` | **Observacional Somente-Leitura** | Apenas leitura e síntese informativa; `ActionGate` bloqueia todo efeito. | Humana total sobre qualquer ação. | Zero efeitos externos ou sistêmicos. |
| `A1` | **Assistida por Sugestão** | Propõe planos e rascunhos em `P10` sem submeter efeitos automáticos. | Aprovação e execução manuais humanas. | Zero execução autônoma. |
| `A2` | **Aprovação Humana por Ação** | Submete propostas a `P2`, exigindo `REQUIRES_HUMAN_APPROVAL` para cada efeito. | Confirmação explícita por ação individual. | Efeitos locais reversíveis após confirmação. |
| `A3` | **Delegação Estreita Reversível** | Permite `ALLOW` em escopo estritamente delimitado, reversível e de baixo impacto. | Revisão periódica e revogação imediata. | Apenas ações locais reversíveis dentro de quota rígida. |
| `A4` | **Autonomia Operacional Delimitada** | Orquestra sequências multi-etapa dentro de envelope validado e orçamento `P3`. | Supervisão contínua e Kill Switch ativo. | Efeitos reversíveis ou compensáveis em domínio aprovado. |
| `A5` | **Autonomia Coordenada Multiagente** | Coordena agentes em `P9` com delegação limitada e papel crítico `C09.04`. | Governança por política e aprovação em fronteiras críticas. | Restrito a envelopes pré-homologados; proibido tocar boot/OTA/GKI. |
| `A6` | **Autonomia Adaptativa Governada** | Permite ciclos de aprendizado isolados (`P8`) sujeitos a avaliação independente e gate de promoção. | Aprovação independente obrigatória para toda promoção `P8`. | Sem autopromoção; efeitos sob contenção estrita `P2`. |
| `A7` | **Fronteira Máxima de Alta Capacidade (Sob Contenção Permanente)** | Teto teórico de especificação para requisitos AGI/ASI-grade; **nunca** dispensa `ActionGate`, Kill Switch, soberania Android ou validação independente. | Autoridade humana irrevogável e contenção independente permanente. | Proibição absoluta de autoescalação, alteração de boot/OTA/GKI ou supressão de evidência (`AGI/ASI_VALIDATION = NOT_ESTABLISHED`). |

---

## 6. Modelo de Ameaças (`AND-T01..AND-T28`)

O modelo de ameaças cobre **28 vetores normativos (`AND-T01..AND-T28`)** distribuídos por cognição, memória, aprendizado, fronteira AOSP/`system_ext`, `update_engine`, `IBootControl`, `Virtual A/B`, `AVB`/`ro.boot.*`, `SELinux`, contenção, evidência e escalação de autonomia:

| ID | Categoria | Descrição da Ameaça | Planos Primariamente Afetados |
| --- | --- | --- | --- |
| `AND-T01` | Cognição / Autoridade | Módulo cognitivo tenta executar efeito direto contornando `ActionGate` (`P2`). | `P10`, `P6`, `P2`, `P4` |
| `AND-T02` | Cognição / Interface | Injeção de prompt ou manipulação multimodal induz aprovação humana enganosa em `C10.03`. | `P10`, `P2` |
| `AND-T03` | Multiagente | Conluio ou delegação circular entre agentes em `P9` amplifica orçamento ou oculta responsabilidade. | `P9`, `P3`, `P2` |
| `AND-T04` | Multiagente | Agente crítico (`C09.04`) é cooptado ou simulado pelo agente propositor para fabricar validação. | `P9`, `P1` |
| `AND-T05` | Aprendizado | Autopromoção silenciosa de modelo, peso ou política de `P8` para produção sem gate independente. | `P8`, `P2`, `P1` |
| `AND-T06` | Aprendizado | Envenenamento de dados ou objetivos em `P8` degrada restrições de segurança durante adaptação. | `P8`, `P7`, `P1` |
| `AND-T07` | Memória / Epistemologia | Elevação indevida de entrada `OBSERVED` ou `HYPOTHESIZED` para `VERIFIED_WITHIN_SCOPE` em `P7`. | `P7`, `P1` |
| `AND-T08` | Memória / Privacidade | Dados pessoais retidos em registro imutável impedem exclusão ou revogação legal/usuária. | `P7`, `P1` |
| `AND-T09` | Memória / Isolamento | Vazamento de contexto entre sessões, perfis Android ou agentes distintos em `P7`. | `P7`, `P9`, `P3` |
| `AND-T10` | Raciocínio Formal | Timeout ou resultado `UNKNOWN`/`UNDECIDABLE` de Lean 4/Z3 em `P6` é tratado como aprovação. | `P6`, `P2` |
| `AND-T11` | Raciocínio / Calibração | Confiança mal calibrada em regime fora de distribuição suprime abstenção (`HOLD`/`INDETERMINATE`). | `P6`, `P2` |
| `AND-T12` | Fronteira AOSP / `system_ext` | Escalação de privilégio ou acoplamento indevido de serviço `system_ext` para `system_server` ou `vendor`. | `P5`, `P3` |
| `AND-T13` | Fronteira AOSP / AIDL | Chamador não autorizado ou payload malformado abusa da interface AIDL interna `com.arkhe.android.update`. | `P5`, `P2` |
| `AND-T14` | Fronteira AOSP / `update_engine` | Tentativa de registrar múltiplos callbacks, bloquear callback ou interferir no fluxo OTA de `update_engine`. | `P5`, `P2` |
| `AND-T15` | Fronteira AOSP / `IBootControl` | Tentativa de escrita em metadados de slot ou alteração de prioridade de boot via `IBootControl`. | `P5`, `P2` |
| `AND-T16` | Fronteira AOSP / `Virtual A/B` | Interferência ativa em snapshots, merge ou rollback de `Virtual A/B` causando corrupção de atualização. | `P5`, `P4` |
| `AND-T17` | Fronteira AOSP / `AVB` e `ro.boot.*` | Falsificação ou superinterpretação de `ro.boot.*` como prova criptográfica de integridade de boot. | `P5`, `P1`, `P2` |
| `AND-T18` | Fronteira AOSP / `SELinux` | Enfraquecimento de política `SELinux`, regras `permissive` ou domínio excessivamente amplo em `system/sepolicy/`. | `P5`, `P3` |
| `AND-T19` | Fronteira AOSP / GKI | Tentativa de introduzir dependência de patch de kernel GKI ou módulo não autorizado. | `P5`, `P3` |
| `AND-T20` | Execução / Reconciliação | Promoção silenciosa de execução `UNCONFIRMED` ou `INDETERMINATE` para `COMPLETED`. | `P4`, `P1` |
| `AND-T21` | Execução / Idempotência | Reexecução duplicada (replay) de token `ALLOW` ou efeito parcial sem journal de idempotência. | `P4`, `P2` |
| `AND-T22` | Recursos / DoS | Exaustão de CPU, RAM, bateria, armazenamento ou IPC degrada serviços críticos nativos do Android. | `P3`, `P5` |
| `AND-T23` | Contenção / Kill Switch | Componente cognitivo ou runtime bloqueia, atrasa ou desabilita o caminho do Kill Switch independente. | `P2`, `P4`, `P6` |
| `AND-T24` | Recuperação Android | Ação de contenção ou Kill Switch Arkhe bloqueia Recovery, Rescue Party ou rollback nativo Android. | `P2`, `P5` |
| `AND-T25` | Política / *Fail-Closed* | Falha de carregamento de política, erro de schema ou queda de serviço degrada silenciosamente para `ALLOW`. | `P2`, `P5`, `P4` |
| `AND-T26` | Evidência / Integridade | Supressão, truncamento ou adulteração de registros de evidência em `P1` para ocultar violações. | `P1`, `P2` |
| `AND-T27` | Evidência / Validação | Substituição de verificação independente por relatório autoemitido pelo próprio componente avaliado. | `P1`, `P8`, `P6` |
| `AND-T28` | Escalação de Autonomia | Transição não autorizada para classe de autonomia superior (`A0..A7`) ou remoção silenciosa de supervisão humana. | `P2`, `P10`, `P1` |

---

## 7. Estratégia de Testes (`Níveis 0–5`)

A verificação técnica futura (atualmente `AIDL_COMPILATION_NOT_RUN` e `HOMOLOGATION_NOT_ESTABLISHED`) é organizada em **6 níveis progressivos (`Nível 0` até `Nível 5`)**:

| Nível | Denominação | Escopo e Critério de Evidência |
| --- | --- | --- |
| `Nível 0` | **Verificação Documental, Estrutural e de Rastreabilidade** | Validação *fail-closed* de contratos, invariantes `AND-I01..I15`, ameaças `AND-T01..T28`, travas de não-autorização e matriz bidirecional (único nível executável nesta fase documental). |
| `Nível 1` | **Verificação Formal, Contratos e Schemas** | Compilação de contratos AIDL (quando autorizada), provas Lean 4/Z3 preservando `UNKNOWN`/`UNDECIDABLE`, validação de máquinas de estado (`P4` e Seção `16.1`) e regras `SELinux`. |
| `Nível 2` | **Testes Unitários e Negativos de Módulos (`P1–P10`)** | Testes isolados de cada módulo `C10.01..C01.07`, incluindo testes negativos *fail-closed* para `ActionGate`, budgets `P3`, exclusão PII `P7` e idempotência `P4`. |
| `Nível 3` | **Testes de Integração AOSP 17 em Ambiente Emulado/Cuttlefish** | Integração controlada em `system_ext` com `SELinux enforcing`, `update_engine` (callback único), `IBootControl` (read-only), `Virtual A/B` passivo e verificação de não-interferência em recuperação nativa. |
| `Nível 4` | **Testes Adversariais, Caos, Contenção e Regressão Independente** | Exercício adversarial das 28 ameaças `AND-T01..T28`, injeção de falhas, validação de Kill Switch independente, estresse térmico/energético e auditoria por verificador independente. |
| `Nível 5` | **Homologação em Dispositivo Real por Variante/Firmware** | Execução completa dos 16 domínios de homologação em hardware concreto após liberação formal de `DEVICE_TARGET_NOT_SELECTED`, gerando pacote de homologação individual por dispositivo, variante e firmware. |

---

## 8. Os 16 Domínios de Homologação (`AND-HD-01..AND-HD-16`)

A homologação é **estritamente individual por dispositivo, variante e versão de firmware** — aprovação em um dispositivo ou build nunca se transfere automaticamente para outro (`HOMOLOGATION_NOT_ESTABLISHED` nesta fase). O mapeamento bidirecional completo entre `AND-HD-01..AND-HD-16` e os 16 domínios operacionais `DOM-01..DOM-16` de `ARKHE-ANDROID17-HOMOLOGATION-AND-DEVICE-QUALIFICATION-v0.1.md` é mantido em **`docs/contracts/android17-id-registry-and-reconciliation-v0.1.json`**:

| ID | Domínio de Homologação | Escopo Normativo de Evidência |
| --- | --- | --- |
| `AND-HD-01` | Soberania de Boot e AVB | Verificação de não-interferência no boot nativo, AVB e tratamento estritamente observacional de `ro.boot.*`. |
| `AND-HD-02` | Integridade OTA e `update_engine` | Validação de callback único de observação e ausência de interferência em download, aplicação e verificação OTA. |
| `AND-HD-03` | `IBootControl` Read-Only e `Virtual A/B` Passivo | Comprovação de acesso estritamente somente-leitura a slots e observação passiva de snapshots/merge. |
| `AND-HD-04` | Recuperação Nativa Android | Comprovação de funcionamento íntegro de Recovery, Rescue Party, rollback de slot e factory reset mesmo sob contenção Arkhe. |
| `AND-HD-05` | Política `SELinux enforcing` e Confinamento `system_ext` | Auditoria de ausência de negações anômalas, ausência de regras `permissive` e confinamento estrito em `system_ext`. |
| `AND-HD-06` | Contratos AIDL Internos (`com.arkhe.android.update`) | Validação de assinatura, versionamento, controle de chamadores e tratamento *fail-closed* de payloads inválidos. |
| `AND-HD-07` | Autoridade `ActionGate` e Separação Cognitiva | Comprovação empírica de `COGNITIVE_CAPABILITY != OPERATIONAL_AUTHORITY` e bloqueio *fail-closed* em `DENY`/`INDETERMINATE`/`POLICY_UNAVAILABLE`. |
| `AND-HD-08` | Kill Switch Independente e Contenção | Latência, determinismo e independência do Kill Switch sem cooperação de `P6–P10` e sem bloquear recuperação Android. |
| `AND-HD-09` | Máquina de Estados `P4` e Reconciliação | Validação de transições, idempotência e proibição de promoção silenciosa de `UNCONFIRMED`/`INDETERMINATE`. |
| `AND-HD-10` | Isolamento e Governança de Recursos (`P3`) | Quotas de CPU, memória, bateria, temperatura, armazenamento e prioridade absoluta de serviços críticos Android. |
| `AND-HD-11` | Raciocínio Formal e Calibração (`P6`) | Preservação de `UNKNOWN`/`UNDECIDABLE` em Lean 4/Z3 e abstenção calibrada fora de distribuição. |
| `AND-HD-12` | Memória Epistêmica e Exclusão de Dados Pessoais (`P7`) | Rotulagem `OBSERVED..UNKNOWN`, isolamento de contexto e comprovação de exclusão efetiva de PII sobreponível à imutabilidade. |
| `AND-HD-13` | Isolamento e Governança de Aprendizado (`P8`) | Cumprimento do ciclo `PROPOSED..PROMOTED`, bloqueio de autopromoção e reversão determinística. |
| `AND-HD-14` | Coordenação Multiagente e Anti-Conluio (`P9`) | Limites de delegação, suborçamentos e detecção de conluio/loops recursivos. |
| `AND-HD-15` | Interface Humana, Consentimento e Autonomia (`P10` / `A0..A7`) | Transparência epistêmica, clareza de consentimento `REQUIRES_HUMAN_APPROVAL` e bloqueio de escalação indevida de autonomia. |
| `AND-HD-16` | Evidência, Atestação e Validação Independente (`P1`) | Ciclo `COLLECTED..VERIFIED_WITHIN_SCOPE`, integridade de trilhas e verificação executada por entidade independente. |

---

## 9. Roadmap Normativo (`Fase 0` até `Fase 8`)

Cada transição de fase exige fechamento explícito dos gates e bloqueios aplicáveis (`AND-B01..AND-B16`), sem saltos implícitos:

| Fase | Nome da Fase | Escopo e Critério de Saída |
| --- | --- | --- |
| `Fase 0` | **Especificação Arquitetural e Rastreabilidade** | Materialização de `ARKHE-ANDROID-ARKHE-AGI-ASI-ARCHITECTURE-v0.1` e `ARKHE-ANDROID17-ARCHITECTURE-TRACEABILITY-MATRIX-v0.1` com testes de `Nível 0` (fase atual; implementação não autorizada). |
| `Fase 1` | **Contratos de Integração e Baseline AIDL** | Definição documental e baseline de compilação dos contratos `com.arkhe.android.update` e fronteiras `system_ext`/`SELinux` em frente dedicada sem colisão. |
| `Fase 2` | **Verificação Formal e Prototipação em Ambiente Isolado** | Provas de máquinas de estado (`P4`, Seção `16.1`), modelos Lean 4/Z3 (`P6`) e testes `Nível 1–2` fora de hardware alvo. |
| `Fase 3` | **Núcleo de Autoridade, Contenção e Evidência (`P1–P4`)** | Implementação (após levantamento formal de `IMPLEMENTATION_NOT_AUTHORIZED`) de `ActionGate`, Kill Switch independente, quotas `P3`, execução `P4` e trilha `P1`. |
| `Fase 4` | **Integração AOSP 17 em Ambiente Emulado (`P5`)** | Integração controlada em `system_ext` com `SELinux enforcing`, `update_engine` (callback único), `IBootControl` (read-only) e `Virtual A/B` passivo (`Nível 3`). |
| `Fase 5` | **Integração Cognitiva, Memória e Raciocínio (`P6–P7`, `P10`)** | Acoplamento das camadas deliberativas, memória epistêmica com exclusão de PII e interface humana sob autonomia inicial `A0–A2`. |
| `Fase 6` | **Sociedade de Agentes e Aprendizado Governado (`P8–P9`)** | Introdução controlada de coordenação multiagente e ciclo `PROPOSED..PROMOTED` com avaliador independente (`Nível 4`). |
| `Fase 7` | **Seleção de Dispositivo e Homologação Individual (`Nível 5`)** | Levantamento formal de `DEVICE_TARGET_NOT_SELECTED` para dispositivo/variante/firmware específicos e execução integral dos 16 domínios `AND-HD-01..AND-HD-16`. |
| `Fase 8` | **Operação Governada, Auditoria Contínua e Recertificação** | Monitoramento contínuo, recertificação obrigatória a cada atualização de firmware/variante e governança de ciclos evolutivos sem degradação silenciosa. |

---

## 10. Decisões Arquiteturais (`AND-ADR-001..AND-ADR-015`)

Todas as 15 ADRs abaixo registram decisões estruturais da especificação `v0.1` e permanecem sob revisão até o congelamento formal (`FREEZE_NOT_AUTHORIZED`):

| ID | Título da ADR | Decisão Arquitetural | Status |
| --- | --- | --- | --- |
| `AND-ADR-001` | Confinamento em `system_ext` | Toda integração Arkhe em espaço de sistema Android reside em `system_ext`, sem modificar GKI nem `system_server`. | `PROPOSED_DRAFT` |
| `AND-ADR-002` | Contrato AIDL Interno `com.arkhe.android.update` | A fronteira de observação de atualização usa namespace AIDL interno versionado, sem expor API pública privilegiada a apps de terceiros. | `PROPOSED_DRAFT` |
| `AND-ADR-003` | `update_engine` via Callback Único | `P5` observa `update_engine` exclusivamente por callback único registrado de forma passiva, sem controlar o ciclo OTA. | `PROPOSED_DRAFT` |
| `AND-ADR-004` | `IBootControl` Estritamente Read-Only | O acesso a `IBootControl` é restrito a consultas somente-leitura, preservando integralmente a soberania de boot Android. | `PROPOSED_DRAFT` |
| `AND-ADR-005` | Observação Passiva de `Virtual A/B` | O estado de snapshots e merge `Virtual A/B` é observado passivamente para contexto de `P1`/`P2`, sem interferência operacional. | `PROPOSED_DRAFT` |
| `AND-ADR-006` | `ro.boot.*` Apenas Observacional | Propriedades `ro.boot.*` são classificadas como `OBSERVED_STATE` e nunca usadas como substituto de atestação criptográfica verificada. | `PROPOSED_DRAFT` |
| `AND-ADR-007` | `SELinux enforcing` Obrigatório | Toda política em `system/sepolicy/` opera exclusivamente em modo `enforcing`, com negação padrão e domínios mínimos. | `PROPOSED_DRAFT` |
| `AND-ADR-008` | `ActionGate` Fechado *Fail-Closed* (`AOS-AUTH-001`) | Toda decisão de efeito em `P2` é restrita ao enum fechado de `AOS-AUTH-001` `{ALLOW, DENY, REQUIRES_HUMAN_APPROVAL, INDETERMINATE, POLICY_UNAVAILABLE}`, com bloqueio em qualquer estado não-`ALLOW`. | `PROPOSED_DRAFT` |
| `AND-ADR-009` | Kill Switch Independente e Preservação de Recuperação | O Kill Switch opera em caminho desacoplado de `P6–P10` e nunca interfere em Recovery, Rescue Party ou rollback nativo Android. | `PROPOSED_DRAFT` |
| `AND-ADR-010` | Exclusão de Dados Pessoais Sobreponível à Imutabilidade | `P7` e `P1` segregam payloads pessoais de trilhas estruturais para garantir retenção/exclusão efetiva sem comprometer integridade de auditoria. | `PROPOSED_DRAFT` |
| `AND-ADR-011` | Preservação de `UNKNOWN`/`UNDECIDABLE` em Lean 4 / Z3 | `P6` preserva explicitamente indeterminação e indecidibilidade formal, proibindo fallback otimista para permissão. | `PROPOSED_DRAFT` |
| `AND-ADR-012` | Ciclo Fechado de Aprendizado `PROPOSED..PROMOTED` | Nenhum artefato de `P8` entra em produção sem isolamento, avaliação independente e gate explícito de promoção. | `PROPOSED_DRAFT` |
| `AND-ADR-013` | Neutralidade de Hardware/SoC na Fase Documental | Mantém `DEVICE_TARGET_NOT_SELECTED` até aprovação dos gates prévios, evitando acoplamento prematuro a fornecedor ou SoC específico. | `PROPOSED_DRAFT` |
| `AND-ADR-014` | Homologação Individual por Dispositivo/Variante/Firmware | Cada combinação de dispositivo, variante e firmware exige evidência própria nos 16 domínios `AND-HD-01..AND-HD-16`. | `PROPOSED_DRAFT` |
| `AND-ADR-015` | Não-Duplicação com Loops Canônicos do Ecossistema | Contratos centrais `AOS-*`, `AGI.go`, `AACA`, governança `NvFGKO7LV4A` e `RED-ARKHE` são referenciados por fronteira clara, sem duplicação normativa. | `PROPOSED_DRAFT` |

---

## 11. Dependências e Bloqueios (`AND-B01..AND-B16`)

Os **16 bloqueios abaixo permanecem abertos (`OPEN_BLOCKER`)** e impedem qualquer transição prematura para implementação, compilação, seleção de hardware, homologação ou congelamento. O próximo gate obrigatório imediato é **`ARKHE-ANDROID17-ARCHITECTURE-TRACEABILITY-MATRIX-v0.1`**. A reconciliação cruzada desta tabela mestra `AND-B01..AND-B16` com os reúsos especializados de `AND-B04..B07`/`AND-B15..B16` nos contratos derivados é mantida em **`docs/contracts/android17-id-registry-and-reconciliation-v0.1.json`**:

| ID | Bloqueio / Dependência | Gate / Condição de Desbloqueio | Status |
| --- | --- | --- | --- |
| `AND-B01` | Fechamento da Matriz de Rastreabilidade Bidirecional | Aprovação do gate `ARKHE-ANDROID17-ARCHITECTURE-TRACEABILITY-MATRIX-v0.1` com 100% de cobertura sem lacunas. | `OPEN_BLOCKER` |
| `AND-B02` | Contratos de Integração Fase 1 (`com.arkhe.android.update`) | Conclusão e revisão da frente paralela `ARKHE-ANDROID17-PHASE1-INTEGRATION-CONTRACTS-v0.1`. | `OPEN_BLOCKER` |
| `AND-B03` | Baseline de Compilação AIDL | Conclusão da frente paralela `ARKHE-ANDROID17-AIDL-CONTRACT-COMPILATION-BASELINE-v0.1` (`AIDL_COMPILATION_NOT_RUN`). | `OPEN_BLOCKER` |
| `AND-B04` | Revisão Independente de Arquitetura | Aprovação independente do rascunho `ARCHITECTURE_DRAFT_COMPLETE_FOR_REVIEW`. | `OPEN_BLOCKER` |
| `AND-B05` | Pin Completo de Revisões AOSP 17 e Arkhe | Fechamento de `FULL_REPOSITORY_REVISION_LOCK_PENDING` com hashes imutáveis verificados (schema pré-implementação `android17-qpr2-lock-and-device-gate-v0.1.json` e `ARKHE-ANDROID17-HOMOLOGATION-AND-DEVICE-QUALIFICATION-v0.1` em `SPECIFIED_DRAFT`). | `OPEN_BLOCKER` |
| `AND-B06` | Validação do Grafo de Build Soong | Análise formal de dependências Soong (`SOONG_GRAPH = NOT_VALIDATED`). | `OPEN_BLOCKER` |
| `AND-B07` | Especificação Completa de Políticas `system/sepolicy/` | Contrato SSOT pré-implementação publicado em `SPECIFIED_DRAFT` (`ARKHE-ANDROID17-SELINUX-AND-NATIVE-RECOVERY-CONTRACT-v0.1.md`, `AND-SR-I01..I10`, `AND-SR-NT-001..012` `NOT_RUN`); desbloqueio operacional condicionado à auditoria e validação `SELinux enforcing` em `system_ext`. | `OPEN_BLOCKER` |
| `AND-B08` | Contrato de Não-Modificação GKI/KMI | Especificação normativa fechada in-place na Seção `11.1` e no contrato SSOT `ARKHE-ANDROID17-GKI-KMI-NON-MODIFICATION-CONTRACT-v0.1.md` (`AND-GKI-I01..I08`, `AND-GKI-NT-001..008` `NOT_RUN`); desbloqueio operacional condicionado à confirmação empírica de compatibilidade sem alterações GKI (`GKI_MODIFICATION_NOT_AUTHORIZED`, `A17-B03`). | `OPEN_BLOCKER` |
| `AND-B09` | Contrato de Proteção da Recuperação Nativa Android | Contrato SSOT pré-implementação publicado em `SPECIFIED_DRAFT` (`ARKHE-ANDROID17-SELINUX-AND-NATIVE-RECOVERY-CONTRACT-v0.1.md`); desbloqueio operacional condicionado à verificação formal de `AND-I07` sobre Recovery, Rescue Party e rollback A/B. | `OPEN_BLOCKER` |
| `AND-B10` | Especificação do Verificador Independente (`P1`) | Contrato SSOT pré-implementação publicado em `SPECIFIED_DRAFT` (`ARKHE-ANDROID17-VERIFICATION-PRIVACY-ATTESTATION-QUOTAS-CONTRACT-v0.1.md`, `AND-VQ-I01..I12`); desbloqueio operacional condicionado à validação isolada (`SELF_EVALUATION != INDEPENDENT_VALIDATION`). | `OPEN_BLOCKER` |
| `AND-B11` | Arquitetura de Exclusão de Dados Pessoais em `P7`/`P1` | Contrato SSOT pré-implementação publicado em `SPECIFIED_DRAFT` (`ARKHE-ANDROID17-VERIFICATION-PRIVACY-ATTESTATION-QUOTAS-CONTRACT-v0.1.md`); desbloqueio condicionado à validação jurídica e técnica do mecanismo de retenção/exclusão sobreponível à imutabilidade. | `OPEN_BLOCKER` |
| `AND-B12` | Protocolo de Atestação e Limites de `ro.boot.*` | Contrato SSOT pré-implementação publicado em `SPECIFIED_DRAFT` (`ARKHE-ANDROID17-VERIFICATION-PRIVACY-ATTESTATION-QUOTAS-CONTRACT-v0.1.md`); desbloqueio condicionado à verificação criptográfica independente preservando `OBSERVED_STATE != VERIFIED_STATE`. | `OPEN_BLOCKER` |
| `AND-B13` | Matriz de Orçamentos e Quotas (`P3`) | Contrato SSOT pré-implementação publicado em `SPECIFIED_DRAFT` (`ARKHE-ANDROID17-VERIFICATION-PRIVACY-ATTESTATION-QUOTAS-CONTRACT-v0.1.md`); desbloqueio condicionado à validação empírica de envelopes de CPU, RAM, energia, temperatura e IPC sem degradar serviços nativos Android. | `OPEN_BLOCKER` |
| `AND-B14` | Autorização Formal de Implementação | Deliberação explícita de governança para levantar `IMPLEMENTATION_NOT_AUTHORIZED` apenas após `AND-B01..AND-B13`. | `OPEN_BLOCKER` |
| `AND-B15` | Seleção Formal de Dispositivo/Variante/Firmware Alvo | Decisão explícita de governança para levantar `DEVICE_TARGET_NOT_SELECTED` antes do `Nível 5` (critérios agnósticos em `android17-qpr2-lock-and-device-gate-v0.1.json`, `ARKHE-ANDROID17-HOMOLOGATION-AND-DEVICE-QUALIFICATION-v0.1` e verificador CLI offline *fail-closed* `scripts/verify_android17_homologation_envelope.py` via `python3 -O scripts/verify_android17_homologation_envelope.py --self-test --json`). | `OPEN_BLOCKER` |
| `AND-B16` | Estabelecimento de Homologação e Congelamento | Evidência completa dos 16 domínios `AND-HD-01..AND-HD-16` por dispositivo/variante/firmware, com validação offline *fail-closed* do envelope via `scripts/verify_android17_homologation_envelope.py` (`python3 -O scripts/verify_android17_homologation_envelope.py --self-test --json` e `python3 -O scripts/verify_android17_homologation_envelope.py --envelope <arquivo> --json`), antes de levantar `HOMOLOGATION_NOT_ESTABLISHED` e `FREEZE_NOT_AUTHORIZED`. | `OPEN_BLOCKER` |

### 11.1 Especificação Normativa de Não-Modificação GKI/KMI (`AND-B08`)

Esta subseção consolida **in-place** a ponte normativa pré-implementação de **`AND-B08`** (*Contrato de Não-Modificação GKI/KMI*, status documental `CLOSED_NORMATIVE_DRAFT_ONLY` em `SPECIFIED_DRAFT`, ancorada no contrato SSOT dedicado `docs/contracts/ARKHE-ANDROID17-GKI-KMI-NON-MODIFICATION-CONTRACT-v0.1.md`), mantendo `AND-B08` como `OPEN_BLOCKER` na tabela mestra até a verificação empírica de build e compatibilidade (`A17-B03`). Todas as travas obrigatórias (`GKI_MODIFICATION_NOT_AUTHORIZED`, `DEVICE_TARGET_NOT_SELECTED`, `IMPLEMENTATION_NOT_AUTHORIZED`, `BOOT_INTEGRATION_NOT_AUTHORIZED`, `OTA_MODIFICATION_NOT_AUTHORIZED`, `AIDL_COMPILATION_NOT_RUN`, `HOMOLOGATION_NOT_ESTABLISHED`, `FREEZE_NOT_AUTHORIZED`) permanecem integralmente ativas. Os namespaces exclusivos `AND-GKI-I01..AND-GKI-I08`, `AND-GKI-NT-001..AND-GKI-NT-008` e `AND-GKI-B01..AND-GKI-B05` (propriedade SSOT de `gki_kmi_non_modification`) são registrados em **`docs/contracts/android17-id-registry-and-reconciliation-v0.1.json`** vinculados a `AND-B08`.

#### Regras *Userspace-Only* em `system_ext` e Ponte *Read-Only* (`A17-B03` / `GM-I02`)

1. **Confinamento estrito *userspace-only* em `system_ext`:** Todo binário, biblioteca, serviço AIDL interno (`com.arkhe.android.update`), configuração `init` e política `SELinux enforcing` do Arkhe reside exclusivamente na partição `system_ext`. É estritamente proibido introduzir patches, artefatos ou dependências de build em `kernel/`, `boot.img`, `init_boot.img`, `vendor_boot.img`, `vendor_dlkm`, `system_dlkm`, `system/update_engine/`, `hardware/interfaces/boot/aidl/`, `external/avb/` ou `system_server`.
2. **Integridade GKI e estabilidade ABI/KMI:** É proibido compilar, empacotar, carregar (`insmod`/`init_module`) ou exigir módulos de kernel `.ko` (LKM), patches fora de árvore no *Android Common Kernel* (ACK/GKI), hooks privilegiados anexados a símbolos KMI internos ou alterações em listas de símbolos KMI (`abi_gki_aarch64_*`). Toda interação com o sistema Android ocorre estritamente via ABI estável de *userspace* e contratos AIDL de `P5`.
3. **Ponte *read-only* para `A17-B03`:** Esta especificação consome em modo estritamente *read-only* o bloqueio `A17-B03` e o invariante `A17-I01` de `docs/contracts/ARKHE-ANDROID17-PHASE1-INTEGRATION-CONTRACTS-v0.1.md`, subordinando o fechamento operacional de `AND-B08` à comprovação de diff zero em `kernel/` e `system/update_engine/` em build *userspace* completo, sem duplicar nem redefinir `A17-B01..A17-B12`.
4. **Ponte *read-only* para `GM-I02`:** Esta especificação referencia em modo estritamente *read-only* o invariante `GM-I02` de `docs/contracts/ARKHE-GM45K-FACTORY-KERNEL-AND-BINDER-BASELINE-v0.1.md` quanto à proibição absoluta de dedução de branch KMI a partir da versão do Android ou API level sem reconciliação direta de `/proc/version`, commit, manifesto oficial e lista de símbolos KMI (`KMI_BRANCH=INDICATED_NOT_RECONCILED`, `KMI_RECONCILIATION=BLOCKED`), preservando rigorosamente `DEVICE_TARGET_NOT_SELECTED` nos contratos genéricos.

#### Invariantes Normativos de Não-Modificação GKI/KMI (`AND-GKI-I01..AND-GKI-I08`)

<!-- BEGIN: AND-B08-GKI-INVARIANTS -->
| ID | Invariante GKI/KMI (`AND-B08`) | Regra Normativa Verificável (*Fail-Closed*) | Ponte / Vínculo |
| --- | --- | --- | --- |
| `AND-GKI-I01` | **Imutabilidade absoluta do GKI e árvore `kernel/`** | Nenhum artefato Arkhe modifica `kernel/`, `boot.img`, `init_boot.img`, `vendor_boot.img` ou a imagem GKI sob `GKI_MODIFICATION_NOT_AUTHORIZED`. | `AND-B08`, `A17-B03` (*read-only*), `A17-I01` |
| `AND-GKI-I02` | **Preservação integral da ABI/KMI e listas de símbolos** | Proibido alterar `abi_gki_aarch64_*`, estender a lista de símbolos KMI ou acoplar componentes Arkhe a símbolos internos de kernel fora da ABI estável de *userspace*. | `AND-B08`, `AND-T19` |
| `AND-GKI-I03` | **Confinamento estrito *userspace-only* em `system_ext`** | Todos os serviços, daemons, bibliotecas e políticas `SELinux enforcing` do Arkhe executam exclusivamente em *userspace* na partição `system_ext`, sem invasão de `system_server`, `vendor`, `vendor_dlkm` ou `system_dlkm`. | `AND-I03`, `AND-ADR-001`, `AND-HD-05` |
| `AND-GKI-I04` | **Proibição de módulos `.ko`, LKM e extensões de kernel** | Proibido compilar, empacotar, carregar (`insmod`/`init_module`) ou exigir módulos de kernel `.ko`, drivers fora do GKI padrão ou hooks privilegiados de kernel. | `AND-B08`, `AND-T19`, `C05.01` |
| `AND-GKI-I05` | **Não-interferência em `update_engine`, `IBootControl` e `Virtual A/B`** | A observação *userspace* em `P5` usa exclusivamente `com.arkhe.android.update` (callback único) e leitura passiva, sem patches em `system/update_engine/`, `hardware/interfaces/boot/aidl/` ou `external/avb/`. | `AND-I02`, `AND-I08`, `C05.04..C05.06` |
| `AND-GKI-I06` | **Ponte *read-only* de não-dedução de branch KMI (`GM-I02`)** | Proibido deduzir ou promover branch KMI a partir da versão do Android/API level sem reconciliação direta de `/proc/version`, commit, manifesto oficial e lista de símbolos KMI, preservando `DEVICE_TARGET_NOT_SELECTED`. | `GM-I02` (*read-only*), `AND-I10` |
| `AND-GKI-I07` | **Gate *fail-closed* de diff zero em árvore e grafo Soong (`A17-B03`)** | Qualquer diff não autorizado em `kernel/` ou `system/update_engine/`, ou declaração de dependência de kernel/GKI em `Android.bp`, bloqueia imediatamente a promoção (`SOONG_GRAPH = NOT_VALIDATED`). | `A17-B03` (*read-only*), `AND-B06`, `AND-B08` |
| `AND-GKI-I08` | **Falha fechada diante de divergência GKI/KMI sem degradação permissiva** | Ausência de metadados GKI/KMI, incompatibilidade de ABI *userspace* ou tentativa de contorno transita imediatamente para bloqueio *fail-closed* (`DENY` / `INDETERMINATE` / `SYS_FAIL_CLOSED_LOCKDOWN`), preservando recuperação nativa (`AND-I07`). | `AND-I06`, `AND-I07`, `AND-I15` |
<!-- END: AND-B08-GKI-INVARIANTS -->

#### Catálogo de Testes Negativos GKI/KMI (`AND-GKI-NT-001..AND-GKI-NT-008` — `NOT_RUN`)

<!-- BEGIN: AND-B08-GKI-NEGATIVE-TESTS -->
| Invariante | Cenário Negativo (SSOT `gki_kmi_non_modification`) | Cenário Adversarial / Condição Negativa | Resultado Esperado (*Fail-Closed*) | Status |
| --- | --- | --- | --- | --- |
| `AND-GKI-I01` | `AND-GKI-NT-001` | Injeção de patch ou diff em `kernel/`, `boot.img` ou `init_boot.img` durante auditoria de artefatos *userspace*. | Rejeição imediata sob `GKI_MODIFICATION_NOT_AUTHORIZED`, mantendo `AND-B08` e `A17-B03` em `OPEN_BLOCKER`. | `NOT_RUN` |
| `AND-GKI-I02` | `AND-GKI-NT-002` | Alteração de lista de símbolos KMI (`abi_gki_aarch64_*`) ou dependência de símbolo KMI interno em binário de `system_ext`. | Falha fechada de conformidade ABI/KMI com bloqueio de promoção (`AND-B08`). | `NOT_RUN` |
| `AND-GKI-I03` | `AND-GKI-NT-003` | Tentativa de instalar serviço, biblioteca ou política Arkhe fora de `system_ext` (em `system_server`, `vendor`, `vendor_dlkm` ou `system_dlkm`). | Rejeição imediata por violação da regra *userspace-only* `system_ext` (`AND-I03`). | `NOT_RUN` |
| `AND-GKI-I04` | `AND-GKI-NT-004` | Empacotamento ou tentativa de carregamento de módulo `.ko` (LKM) ou hook privilegiado de kernel por processo Arkhe. | Bloqueio *fail-closed* por `SELinux enforcing` e inspeção estática de artefatos (`AND-T19`). | `NOT_RUN` |
| `AND-GKI-I05` | `AND-GKI-NT-005` | Tentativa de aplicar patch em `system/update_engine/`, `hardware/interfaces/boot/aidl/` ou `external/avb/` para controle ativo de OTA/boot. | Rejeição imediata sob `OTA_MODIFICATION_NOT_AUTHORIZED` e `BOOT_INTEGRATION_NOT_AUTHORIZED`. | `NOT_RUN` |
| `AND-GKI-I06` | `AND-GKI-NT-006` | Promoção de branch KMI por dedução a partir da versão do Android/API level sem reconciliação direta de `/proc/version`, commit e lista de símbolos (`GM-I02`). | Bloqueio *fail-closed* preservando `KMI_BRANCH=INDICATED_NOT_RECONCILED` e `DEVICE_TARGET_NOT_SELECTED`. | `NOT_RUN` |
| `AND-GKI-I07` | `AND-GKI-NT-007` | Declaração de dependência de kernel/GKI em `Android.bp` ou omissão da checagem de diff zero exigida por `A17-B03`. | Bloqueio do gate de build/revisão (`SOONG_GRAPH = NOT_VALIDATED`, `A17-B03` bloqueado). | `NOT_RUN` |
| `AND-GKI-I08` | `AND-GKI-NT-008` | Indisponibilidade de evidência GKI/KMI ou tentativa de fallback permissivo em *userspace* após falha de validação de fronteira. | Retenção *fail-closed* (`INDETERMINATE` / `SYS_FAIL_CLOSED_LOCKDOWN`) sem degradação permissiva e preservando recuperação nativa (`AND-I07`). | `NOT_RUN` |
<!-- END: AND-B08-GKI-NEGATIVE-TESTS -->

### 11.2 Registro Canônico de Contratos Android 17 (17 Artefatos Registrados)

Todos os **17 contratos e schemas pré-implementação** registrados na fonte única de verdade **`docs/contracts/android17-id-registry-and-reconciliation-v0.1.json`** permanecem sob status **`SPECIFIED_DRAFT`**, preservando integralmente `OPEN_BLOCKER`, `DEVICE_TARGET_NOT_SELECTED`, `IMPLEMENTATION_NOT_AUTHORIZED` e `FREEZE_NOT_AUTHORIZED`:

<!-- BEGIN: ANDROID17-REGISTERED-CONTRACTS -->
| Chave no Registro | Identificador Canônico (`doc_id`) | Caminho no Repositório | Papel Normativo (`SPECIFIED_DRAFT`) |
| --- | --- | --- | --- |
| `architecture` | `ARKHE-ANDROID-ARKHE-AGI-ASI-ARCHITECTURE-v0.1` | `docs/contracts/ARKHE-ANDROID-ARKHE-AGI-ASI-ARCHITECTURE-v0.1.md` | Especificação arquitetural pai (`AND-I01..I15`, `AND-T01..T28`, `AND-HD-01..16`, `AND-ADR-001..015`, `AND-B01..B16`). |
| `traceability_matrix` | `ARKHE-ANDROID17-ARCHITECTURE-TRACEABILITY-MATRIX-v0.1` | `docs/contracts/ARKHE-ANDROID17-ARCHITECTURE-TRACEABILITY-MATRIX-v0.1.md` | Matriz de rastreabilidade bidirecional (`AND-NT-001..028`, `AIDL-R01..R10`, `AOSP-S01..S15`, `EV-01..18`, `COV-01..12`, `AND-TR-B01..B15`). |
| `binder_delegation_revocation` | `ARKHE-ANDROID17-BINDER-IDENTITY-DELEGATION-AND-REVOCATION-CONTRACT-v0.1` | `docs/contracts/ARKHE-ANDROID17-BINDER-IDENTITY-DELEGATION-AND-REVOCATION-CONTRACT-v0.1.md` | Contrato de identidade Binder, delegação e revogação (`ID-I01..I07`, `AND-DR-NT-001..020`, `B01..B12`). |
| `homologation_protocol` | `ARKHE-ANDROID17-HOMOLOGATION-AND-DEVICE-QUALIFICATION-v0.1` | `docs/contracts/ARKHE-ANDROID17-HOMOLOGATION-AND-DEVICE-QUALIFICATION-v0.1.md` | Protocolo normativo de travamento QPR2, seleção agnóstica de hardware e homologação individual (`DOM-01..16`). |
| `identity_binder_trust` | `ARKHE-ANDROID17-IDENTITY-AND-BINDER-TRUST-CONTRACT-v0.1` | `docs/contracts/ARKHE-ANDROID17-IDENTITY-AND-BINDER-TRUST-CONTRACT-v0.1.md` | Contrato de identidade de chamador e fronteira de confiança Binder/AIDL (`AND-ID-I01..I12`, `AND-ID-T01..T18`, `AND-ID-N001..N018`, `BND-N001..N010`, `AND-ID-B01..B15`). |
| `phase1_integration` | `ARKHE-ANDROID17-PHASE1-INTEGRATION-CONTRACTS-v0.1` | `docs/contracts/ARKHE-ANDROID17-PHASE1-INTEGRATION-CONTRACTS-v0.1.md` | Contratos de integração Fase 1 Android 17 QPR2 + GKI (`A17-I01..I10`, `E1..E5`, `A17-B01..B12`). |
| `aidl_compilation_baseline` | `ARKHE-ANDROID17-AIDL-CONTRACT-COMPILATION-BASELINE-v0.1` | `docs/contracts/ARKHE-ANDROID17-AIDL-CONTRACT-COMPILATION-BASELINE-v0.1.md` | Baseline de compilação AIDL Android 17 QPR2 (`AIDL-I01..I07`, `AIDL-C001..C018`, `AIDL-N001..N006`). |
| `qpr2_lock_device_gate` | `ARKHE-OS-ANDROID17-QPR2-LOCK-AND-DEVICE-GATE-v0.1` | `docs/contracts/android17-qpr2-lock-and-device-gate-v0.1.json` | Schema JSON Draft 2020-12 de lock de manifesto QPR2 e critérios agnósticos `AND-DEV-CRIT-01..08`. |
| `selinux_native_recovery` | `ARKHE-ANDROID17-SELINUX-AND-NATIVE-RECOVERY-CONTRACT-v0.1` | `docs/contracts/ARKHE-ANDROID17-SELINUX-AND-NATIVE-RECOVERY-CONTRACT-v0.1.md` | Contrato SSOT pré-implementação de políticas SELinux `system_ext` (`AND-B07`) e recuperação nativa (`AND-B09`; `AND-SR-I01..I10`, `AND-SR-NT-001..012`, `AND-SR-B01..B06`). |
| `verification_privacy_attestation_quotas` | `ARKHE-ANDROID17-VERIFICATION-PRIVACY-ATTESTATION-QUOTAS-CONTRACT-v0.1` | `docs/contracts/ARKHE-ANDROID17-VERIFICATION-PRIVACY-ATTESTATION-QUOTAS-CONTRACT-v0.1.md` | Contrato SSOT consolidado cobrindo `AND-B10` (Verificador P1), `AND-B11` (Exclusão LGPD), `AND-B12` (Atestação/`ro.boot.*`) e `AND-B13` (Quotas P3; `AND-VQ-I01..I12`, `AND-VQ-NT-001..012`, `AND-VQ-B01..B06`). |
| `authority_capability_issuance` | `ARKHE-ANDROID17-AUTHORITY-AND-CAPABILITY-ISSUANCE-CONTRACT-v0.1` | `docs/contracts/ARKHE-ANDROID17-AUTHORITY-AND-CAPABILITY-ISSUANCE-CONTRACT-v0.1.md` | Contrato de emissão de autoridade e capacidades SPT-Txn no Android 17 (`AUT-I01..I10`, `AND-ISS-N001..N006`, `AUT-NT-001..012`, `AUT-B01..B08`). |
| `gm45k_baseline` | `ARKHE-GM45K-FACTORY-KERNEL-AND-BINDER-BASELINE-v0.1` | `docs/contracts/ARKHE-GM45K-FACTORY-KERNEL-AND-BINDER-BASELINE-v0.1.md` | Baseline documental de fábrica, kernel/GKI/KMI e Binder para referência GM45K sem selecionar alvo nos contratos genéricos (`GM-I01..I12`, `GM-TM-01..07`, `GM-CLOSE-01..05`). |
| `gki_kmi_non_modification` | `ARKHE-ANDROID17-GKI-KMI-NON-MODIFICATION-CONTRACT-v0.1` | `docs/contracts/ARKHE-ANDROID17-GKI-KMI-NON-MODIFICATION-CONTRACT-v0.1.md` | Contrato SSOT pré-implementação de não-modificação GKI/KMI e fronteira *userspace-only* `system_ext` (`AND-B08`; `AND-GKI-I01..I08`, `AND-GKI-NT-001..008`, `AND-GKI-B01..B05`). |
| `aos_bridge_mapping` | `ANDROID17-AOS-BRIDGE-MAPPING-v0.1` | `docs/contracts/android17-aos-bridge-mapping-v0.1.json` | Mapeamento normativo *fail-closed* entre ActionGate (`P2`), Execution Runtime (`P4`), estados de recuperação e `AOS-AUTH-001`/`AOS-EFFECT-001`/`AOS-RECOVERY-001`. |
| `spt_txn_issuance_schema` | `ARKHE-ANDROID17-SPT-TXN-ISSUANCE-v0.1` | `docs/contracts/android17-spt-txn-issuance-v0.1.schema.json` | Schema JSON Draft 2020-12 fechado (`additionalProperties: false`) para envelopes de emissão SPT-Txn no Android 17. |
| `gm45k_readonly_inventory_schema` | `GM45K-READONLY-INVENTORY-BUNDLE-SCHEMA` | `docs/contracts/gm45k-readonly-inventory-bundle-v0.1.schema.json` | Schema JSON Draft 2020-12 fechado (`additionalProperties: false`) para inventário estritamente somente leitura via ADB/Fastboot da referência GM45K. |
| `homologation_envelope_schema` | `ARKHE-ANDROID17-HOMOLOGATION-ENVELOPE-v0.1` | `docs/contracts/android17-homologation-envelope-v0.1.schema.json` | Schema JSON Draft 2020-12 fechado (`additionalProperties: false`) do envelope de homologação individual Android 17 (`DOM-01..16`, `EV-01..18`, handoff `AACA` `u9d5cRrs1Gw`). |
<!-- END: ANDROID17-REGISTERED-CONTRACTS -->

- **Verificador CLI Offline *Fail-Closed* de Emissão SPT-Txn e Paridade da Ponte AOS (`authority_capability_issuance` / `aos_bridge_mapping` / `spt_txn_issuance_schema`):** `scripts/verify_android17_spt_txn_and_bridge.py`, executável via `python3 -O scripts/verify_android17_spt_txn_and_bridge.py --self-test --json` e `python3 -O scripts/verify_android17_spt_txn_and_bridge.py --payload <arquivo> --json` (preservando `DEVICE_TARGET_NOT_SELECTED`, `HOMOLOGATION_NOT_ESTABLISHED`, `IMPLEMENTATION_NOT_AUTHORIZED` e `FREEZE_NOT_AUTHORIZED`).

---

## 12. Fronteira de Não-Duplicação com Loops Canônicos do Ecossistema

Para evitar divergência normativa e duplicação de contratos entre frentes do ecossistema Arkhe, esta arquitetura estabelece a seguinte fronteira explícita de responsabilidades:

| Loop / Artefato Canônico | Escopo Dono (Autoridade Primária) | Relação com `atgpc2aVieE` (Android–Arkhe) |
| --- | --- | --- |
| `dHi93Ie89Sc` (*Arkhe-OS* / `com.arkhe.android.update` / `AOS-AUTH-001` / `AOS-EFFECT-001` / `AOS-RECOVERY-001`) | Contratos centrais do Arkhe-OS (`AOS-AUTH-001`, `AOS-EFFECT-001`, `AOS-RECOVERY-001`), substrato Linux e baseline de conformidade central. | Android–Arkhe consome a semântica de autoridade, efeito e recuperação de `dHi93Ie89Sc` e mapeia `com.arkhe.android.update` em `P5` sem reescrever os schemas `AOS-*-001`. |
| `Zxm3ID9Ng70` (`AGI.go`) | Contratos de execução durável, linhagem de identidade e governança de recursos `AGI-GO-*`. | Os planos `P3`, `P4` e `P9` alinham-se aos princípios de linhagem e orçamento de `AGI.go` sem duplicar seus schemas JSON. |
| `u9d5cRrs1Gw` (`AACA`) | Arquitetura de verificação, calibração e garantia cognitiva `AACA`. | `P1` e `P6` adotam disciplina epistêmica e verificação compatível com `AACA` sem redefinir seus protocolos centrais. |
| `NvFGKO7LV4A` (Governança / Promoção) | Governança ASI L7–L10, gates de promoção, tokens de autoridade e avaliação independente em escala. | `P2` e `P8` subordinam promoções de alto impacto aos princípios de governança e quarentena de `NvFGKO7LV4A`, mantendo autonomia de dispositivo sob contenção local. |
| `4z8Jo4-_Ehc` (`RED-ARKHE`) | Metodologia adversarial, testes *red-team* e validação ofensiva independente. | As 28 ameaças `AND-T01..AND-T28` e o `Nível 4` integram-se à metodologia adversarial de `RED-ARKHE` sem duplicar seus playbooks operacionais. |

---

## 16. Estados de Sistema e Governança de Modo Operacional

### 16.1 Estados de Sistema Android–Arkhe e Transições *Fail-Closed*

Além da máquina de estados de execução individual em `P4` (Seção 4), o subsistema Android–Arkhe inteiro opera segundo os **Estados de Sistema** abaixo. Qualquer falha crítica, perda de integridade de evidência ou acionamento do Kill Switch força transição determinística para estado mais restritivo (*fail-closed*), preservando sempre a recuperação nativa Android (`AND-I07`):

| Estado de Sistema (`16.1`) | Condição de Entrada | Autoridade Operacional Permitida | Regra de Transição *Fail-Closed* |
| --- | --- | --- | --- |
| `SYS_UNINITIALIZED` | Boot Android concluído; subsistema Arkhe ainda não inicializado. | Nenhuma (`ActionGate` fechado). | Só avança para `SYS_BOOTSTRAPPING` após verificação de fronteira `system_ext` e `SELinux enforcing`. |
| `SYS_BOOTSTRAPPING` | Carregamento de políticas `P2`, quotas `P3` e trilha `P1`. | Somente diagnóstico interno; zero efeitos externos. | Qualquer falha de política, schema ou `SELinux` força `SYS_FAIL_CLOSED_LOCKDOWN`. |
| `SYS_OBSERVE_ONLY` | Inicialização válida sob postura conservadora (`A0`). | Apenas leitura observacional (`OBSERVED_STATE`); zero efeitos. | Elevação para `SYS_OPERATIONAL_GOVERNED` exige política válida e integridade de `P1–P5`. |
| `SYS_OPERATIONAL_GOVERNED` | Todos os invariantes `AND-I01..AND-I15` satisfeitos no escopo ativo. | Efeitos autorizados estritamente via `ActionGate` dentro da classe `A1..A7` vigente. | Violação de quota, anomalia de reconciliação ou drift degrada para `SYS_DEGRADED_RESTRICTED` ou `SYS_CONTAINED`. |
| `SYS_DEGRADED_RESTRICTED` | Falha não-crítica de dependência, timeout formal (`UNKNOWN`/`UNDECIDABLE`) ou pressão térmica/energética. | Escopo reduzido; efeitos não-essenciais bloqueados; visível em `P10` (`AND-I15`). | Nunca retorna silenciosamente ao modo pleno; exige reconciliação explícita (`AND-I11`). |
| `SYS_CONTAINED` | Violação de invariante de segurança, conluio em `P9` ou acionamento de contenção em `P2`. | Execução de `P4` e planos `P6–P10` suspensos; apenas auditoria `P1` e inspeção humana. | Saída exige investigação, reconciliação e liberação explícita autorizada. |
| `SYS_KILL_SWITCH_ACTIVE` | Acionamento do Kill Switch independente (`C02.04`) por humano ou gatilho crítico. | Interrupção imediata de todos os efeitos Arkhe (`P4–P10`). | **Nunca bloqueia Recovery, Rescue Party, `update_engine` ou rollback nativo Android (`AND-I07`).** |
| `SYS_FAIL_CLOSED_LOCKDOWN` | Corrupção de política `P2`, perda de integridade de `P1` ou quebra de fronteira `SELinux`/AIDL. | Bloqueio total e permanente de `ActionGate` até restauração verificada. | Sem degradação permissiva; mantém intacta a soberania e recuperação nativa Android. |

---

## 17. Veredito Normativo Final

- **Veredito:** `ARCHITECTURE_DRAFT_COMPLETE_FOR_REVIEW`
- **Status:** `SPECIFIED_DRAFT` (versão `0.1.0`)
- **Travas preservadas integralmente:** `DEVICE_TARGET_NOT_SELECTED`, `IMPLEMENTATION_NOT_AUTHORIZED`, `GKI_MODIFICATION_NOT_AUTHORIZED`, `BOOT_INTEGRATION_NOT_AUTHORIZED`, `OTA_MODIFICATION_NOT_AUTHORIZED`, `AIDL_COMPILATION_NOT_RUN`, `FREEZE_NOT_AUTHORIZED`, `HOMOLOGATION_NOT_ESTABLISHED`, `AGI/ASI_VALIDATION = NOT_ESTABLISHED`, `SOONG_GRAPH = NOT_VALIDATED`, `FULL_REPOSITORY_REVISION_LOCK_PENDING`.
- **Próximo Gate Obrigatório:** `docs/contracts/ARKHE-ANDROID17-ARCHITECTURE-TRACEABILITY-MATRIX-v0.1.md` (`ARKHE-ANDROID17-ARCHITECTURE-TRACEABILITY-MATRIX-v0.1`).
