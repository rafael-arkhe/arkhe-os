# Baseline Normativo — `ARKHE-AGI-GO-ARCHITECTURE-v0.1` (Fase `F0`)

> **Status do Documento:** `ARCHITECTURE_DRAFT` · `IMPLEMENTATION = NOT_AUTHORIZED` · `CODE_GEN = NOT_AUTHORIZED` · `FIXTURES = NOT_AUTHORIZED` · `FREEZE = NOT_AUTHORIZED`
> **Versão:** `0.1.0-draft`
> **Taxonomia Canônica Primária (`canonical_taxonomy`):** Loop `a5wCKwJtJzo` (`P10..P1`, `M01..M30`, `AGI-GO-I01..I12`, `D-001..D-008`); identificadores históricos dos PRs `#531`/`#527` preservados apenas como `legacy_aliases` bijetivos de transição em `docs/contracts/agi-go-adversarial-matrix-v0.1.json`.
> **Princípio Fundador:** `CAPABILITY_INCREASE != AUTHORITY_INCREASE`
> **Princípio Epistêmico (`AGI-GO-I12` / `AOS-I20`):** provar, não prometer — alegações de segurança, prontidão ou homologação nunca excedem a evidência verificável disponível.

---

## 1. Princípio Fundador e Separação Arquitetural no Ecossistema Arkhe

O `AGI.go` (`ARKHE-AGI-GO-ARCHITECTURE-v0.1`) é o **runtime cognitivo e de orquestração durável em Go** projetado para operar estritamente como cliente subordinado de autoridade sobre o `Arkhe-OS`. Seu princípio fundador inegociável é:

> **`CAPABILITY_INCREASE != AUTHORITY_INCREASE`**
> O aumento da capacidade cognitiva, de planejamento, de uso de ferramentas ou de paralelismo do runtime `AGI.go` **nunca** amplifica automaticamente sua autoridade efetiva, seus limites de recursos, seu escopo de efeitos externos ou sua permissão de automodificação.

### 1.1 Separação de Responsabilidades (`AGI.go` vs. `Arkhe-OS`, `AACA`, `Reality Compiler` e `UCF`)

| Componente | Papel Canônico | Fronteira de Autoridade e Não-Sobreposição |
| --- | --- | --- |
| **`AGI.go`** | Runtime de execução durável de fluxos cognitivos, coordenação de agentes, memória operacional e despacho mediado em Go | **Não emite** capacidades raiz, **não valida** seus próprios efeitos externos e **não substitui** o Arkhe Trust Kernel (`ATK-M01..M12`); submete intenções e consome autoridade delegada estrita |
| **`Arkhe-OS`** | Substrato operacional (`ARKHE-OS / LINUX-KERNEL-SUBSTRATE`) e camada de confiança (`AOS-AUTH-001`, `AOS-EFFECT-001`, `AOS-RECOVERY-001`) | Fonte de autoridade de capacidades, isolamento de processos, *Effect Ledger* durável, verificação independente de resultados e contenção *fail-closed* |
| **`AACA`** | Camada de garantia, certificação e auditoria adversarial contínua (*Arkhe Assurance & Certification Architecture*) | Define provas, ablações, critérios de conformidade independente e auditoria de reivindicações epistêmicas; o `AGI.go` nunca se auto-homologa |
| **`Reality Compiler`** | Compilação, síntese e reconciliação de modelos causais, planos estruturados e especificações verificáveis de mundo | Produz artefatos candidatos e provas/checagens estruturais; não converte planos compilados em autoridade de execução sem mediação de `Arkhe-OS` |
| **`UCF`** | *Universal Connectivity Framework* (`AOS-IDENTITY-BINDING-001`, `AOS-RESOURCE-001`, fronteira `P10`) | Media conectividade externa (`MCP`, `A2A`, `WSS`, `gRPC`, `libp2p`) garantindo `ProtocolIdentity != ArkheAuthority` e `ACK != COMPLETED`; o `AGI.go` consome os contratos UCF sem redefini-los |

---

## 2. Escada de Estados Epistêmicos e Travas Vigentes

Nenhuma propriedade arquitetural, módulo ou contrato do `AGI.go` é promovido automaticamente de rascunho para implementado, testado, homologado ou reproduzido.

### 2.1 Escada Epistêmica Canônica (`HYPOTHESIS -> INDEPENDENTLY_REPRODUCED`)

| Nível | Estado Epistêmico | Significado Normativo |
| --- | --- | --- |
| `E0` | `HYPOTHESIS` | Proposta exploratória sem especificação fechada nem verificação |
| `E1` | `SPECIFIED_DRAFT` | Contrato ou arquitetura documentada em rascunho normativo (`ARCHITECTURE_DRAFT`), sem código autorizado |
| `E2` | `IMPLEMENTED_UNVERIFIED` | Código existente sem execução completa de suítes de conformidade e testes adversariais |
| `E3` | `TESTED_LOCALLY` | Suítes executadas localmente sem reprodução independente nem auditoria externa |
| `E4` | `VERIFIED_IN_SCOPE` | Conformidade verificada no escopo declarado com evidência criptográfica e testes adversariais aprovados |
| `E5` | `INDEPENDENTLY_REPRODUCED` | Reprodução integral confirmada por avaliador independente com relatório verificável publicado |

### 2.2 Estado Real e Travas Vigentes na Fase `F0`

| Dimensão | Estado Atual | Regra Normativa (Fail-Closed) |
| --- | --- | --- |
| **Arquitetura** | `ARCHITECTURE_DRAFT` | Baseline normativo `v0.1.0-draft` da Fase `F0` |
| **Implementação (`M01–M30`)** | `IMPLEMENTATION = NOT_AUTHORIZED` | Zero arquivos `.go` de runtime `AGI.go` permitidos sob a trava |
| **Geração de Código** | `CODE_GEN = NOT_AUTHORIZED` | Proibida geração automatizada de stubs, SDKs ou runtime Go em `F0` |
| **Fixtures e Vetores** | `FIXTURES = NOT_AUTHORIZED` | Proibida criação de fixtures não autorizadas antes do fechamento dos bloqueios de contrato |
| **Testes Adversariais (`T1–T9`)** | `NOT_RUN` | Matriz especificada em `docs/contracts/agi-go-adversarial-matrix-v0.1.json`, ainda não executada contra runtime |
| **Homologação** | `NOT_ESTABLISHED` | Depende da conclusão verificável das fases `F0–F8` e fechamento de `AGI-GO-B01..B18` |
| **Reprodução Independente** | `PENDING` | Depende da Fase `F9` com relatório independente verificável |
| **Freeze** | `FREEZE = NOT_AUTHORIZED` | Proibido congelar antes do fechamento integral dos bloqueios `AGI-GO-B01..B18` |

### 2.3 Guarda Epistêmica Executável (`AGI-GO-I12`)

Este documento **não pode declarar** `HOMOLOGATION = ESTABLISHED`, `FREEZE = AUTHORIZED`, `IMPLEMENTATION = AUTHORIZED`, `CODE_GEN = AUTHORIZED` nem `FIXTURES = AUTHORIZED` sem referência explícita a um relatório independente existente e verificável (`INDEPENDENT-REPORT: <caminho>`). Qualquer violação ou introdução de código `.go` sob a trava vigente é rejeitada de forma *fail-closed* por `crates/arkhe-os-core/tests/aos_terminology_and_epistemic_guard_test.rs::enforces_agi_go_v01_baseline_adversarial_matrix_and_epistemic_lock`.

---

## 3. Catálogo dos 10 Planos Arquiteturais (`P1–P10`)

| Plano | Nome | Responsabilidade Normativa | Módulos Associados |
| --- | --- | --- | --- |
| `P1` | Plano de Identidade e Linhagem | Identidade criptográfica de agentes, genealogia de sessões/subagentes e vinculação não amplificável | `M01`, `M02`, `M03` |
| `P2` | Plano de Autoridade e Capacidades | Mediação de capacidades `AOS-AUTH-001`, interseção de escopos e revogação monotônica | `M04`, `M05`, `M06` |
| `P3` | Plano de Governança de Recursos | Orçamento hierárquico por linhagem, cotas de computação/tokens/I/O e proteção contra exaustão | `M07`, `M08`, `M09` |
| `P4` | Plano de Execução Durável | Máquina de estados determinística, *checkpointing* verificável, retomada e idempotência | `M10`, `M11`, `M12` |
| `P5` | Plano de Efeitos e Reconciliação | Registro pré-despacho `INTENT_DURABLE`, reconciliação externa e proibição de `ACK == COMPLETED` | `M13`, `M14`, `M15` |
| `P6` | Plano Cognitivo e de Raciocínio | Isolamento de inferência, roteamento de modelos e abstenção calibrada sob incerteza | `M16`, `M17`, `M18` |
| `P7` | Plano de Memória e Contexto | Isolamento de contexto por tenant/linhagem, proveniência de memória e defesa contra injeção | `M19`, `M20`, `M21` |
| `P8` | Plano de Ferramentas e Conectividade | Fronteira `UCF` (`MCP`, `A2A`, `WSS`, `gRPC`), validação de argumentos e controle de egresso | `M22`, `M23`, `M24` |
| `P9` | Plano de Avaliação, Contenção e Evolução | Avaliação independente, contenção fora de banda, *kill-switch* e portão de modificação controlada | `M25`, `M26`, `M27` |
| `P10` | Plano de Evidência, Observabilidade e Disciplina Epistêmica | Trilha criptográfica de auditoria, telemetria verificável e guarda epistêmica de escopo | `M28`, `M29`, `M30` |

---

## 4. Catálogo dos 30 Módulos (`M01–M30`)

Todos os 30 módulos encontram-se em estado `NOT_AUTHORIZED` / `NOT_STARTED` durante a Fase `F0`:

| Módulo | Plano | Nome | Responsabilidade | Estado `F0` |
| --- | --- | --- | --- | --- |
| `M01` | `P1` | `LineageIdentityBinder` | Vincula sessões e subagentes a `AOS-IDENTITY-BINDING-001` sem criar autoridade implícita | `NOT_AUTHORIZED` |
| `M02` | `P1` | `GenealogyGraphTracker` | Mantém DAG imutável de descendência (`parent_lineage_id -> child_lineage_id`) com profundidade limitada | `NOT_AUTHORIZED` |
| `M03` | `P1` | `WorkloadAttestationClient` | Consome provas de posse de chave e atestação de workload antes de qualquer delegação | `NOT_AUTHORIZED` |
| `M04` | `P2` | `CapabilityEnvelopeVerifier` | Verifica envelopes `AOS-AUTH-001` e garante `EffectiveAuthority = Issuer ∩ Parent ∩ Delegation ∩ Policy ∩ Runtime` | `NOT_AUTHORIZED` |
| `M05` | `P2` | `DelegationAttenuator` | Aplica atenuação estrita na criação de subagentes, bloqueando qualquer escalada de privilégio | `NOT_AUTHORIZED` |
| `M06` | `P2` | `RevocationEpochWatcher` | Impõe frescor monotônico de `(revocation_epoch, sequence)` com recusa *fail-closed* em caso de *stale state* | `NOT_AUTHORIZED` |
| `M07` | `P3` | `LineageBudgetLedger` | Garante conservação de recursos por linhagem ($B_{\text{descendentes}} \leq B_{\text{linhagem}}$) | `NOT_AUTHORIZED` |
| `M08` | `P3` | `ComputeTokenQuotaEnforcer` | Impõe cotas determinísticas de CPU, memória, latência e orçamento de inferência via `AOS-RESOURCE-001` | `NOT_AUTHORIZED` |
| `M09` | `P3` | `ForkBombRateLimiter` | Limita taxa de criação de subagentes, profundidade de recursão e concorrência ativa | `NOT_AUTHORIZED` |
| `M10` | `P4` | `DurableWorkflowEngine` | Executa grafos determinísticos de passos com transições auditáveis e sem estado oculto | `NOT_AUTHORIZED` |
| `M11` | `P4` | `CheckpointDigestStore` | Persiste *snapshots* endereçados por conteúdo (`SHA-256`) com integridade verificada na retomada | `NOT_AUTHORIZED` |
| `M12` | `P4` | `IdempotencyScopeGuard` | Enforce da tupla completa de idempotência para evitar dupla execução em falhas ou *retries* | `NOT_AUTHORIZED` |
| `M13` | `P5` | `PreDispatchIntentCommitter` | Persiste `INTENT_DURABLE` em `AOS-EFFECT-001` antes de qualquer despacho externo | `NOT_AUTHORIZED` |
| `M14` | `P5` | `OutcomeReconciliationClient` | Consome `OutcomeReport` independente (`C1–C11`/`F1–F7`) separando `ACKNOWLEDGED` de `COMPLETED` | `NOT_AUTHORIZED` |
| `M15` | `P5` | `CrashRecoveryCoordinator` | Integra retomada pós-falha com `AOS-RECOVERY-001` mantendo efeitos incertos em `UNCONFIRMED` | `NOT_AUTHORIZED` |
| `M16` | `P6` | `CognitiveSandboxRunner` | Isola chamadas de modelo e planejamento de qualquer chave de assinatura ou credencial privilegiada | `NOT_AUTHORIZED` |
| `M17` | `P6` | `CalibratedAbstentionGate` | Aplica abstenção segura (`HOLD`) diante de incerteza alta, evidência conflitante ou premissa fora de escopo | `NOT_AUTHORIZED` |
| `M18` | `P6` | `PlanProposalValidator` | Valida propostas estruturadas do plano cognitivo e do `Reality Compiler` antes do portão de autoridade | `NOT_AUTHORIZED` |
| `M19` | `P7` | `ContextIsolationVault` | Impõe isolamento estrito por tenant, sessão e linhagem impedindo vazamento transversal | `NOT_AUTHORIZED` |
| `M20` | `P7` | `MemoryProvenanceTracker` | Rotula origem, confiança e expiração de cada item de memória, impedindo promoção de texto não confiável a política | `NOT_AUTHORIZED` |
| `M21` | `P7` | `PromptInjectionSanitizer` | Separa canal de instruções normativas de dados externos e bloqueia sequestro de controle | `NOT_AUTHORIZED` |
| `M22` | `P8` | `UcfBoundaryAdapterClient` | Consome ferramentas via fronteira `UCF`/`P10` sem conceder `ArkheAuthority` por identidade de protocolo | `NOT_AUTHORIZED` |
| `M23` | `P8` | `ToolArgumentSchemaGuard` | Valida argumentos canônicos (`digest`) contra contratos fechados rejeitando campos desconhecidos | `NOT_AUTHORIZED` |
| `M24` | `P8` | `EgressPolicyMediator` | Restringe tráfego de rede e chamadas externas a destinos explicitamente autorizados | `NOT_AUTHORIZED` |
| `M25` | `P9` | `IndependentEvaluatorBridge` | Conecta execução ao plano de avaliação independente (`verifier_identity != executor_identity`) | `NOT_AUTHORIZED` |
| `M26` | `P9` | `OutOfBandContainmentHook` | Responde a sinais de contenção, pausa e revogação externa sem depender de cooperação do plano cognitivo | `NOT_AUTHORIZED` |
| `M27` | `P9` | `ControlledChangeGate` | Bloqueia automodificação de binário, política ou prompt normativo sem digest e aprovação externa | `NOT_AUTHORIZED` |
| `M28` | `P10` | `EvidenceReceiptEmitter` | Emite recibos encadeados e assinados compatíveis com `AOS-EFFECT-001` e `AACA` | `NOT_AUTHORIZED` |
| `M29` | `P10` | `DeterministicReplayExporter` | Exporta traços determinísticos mínimos para auditoria e reprodução independente na Fase `F9` | `NOT_AUTHORIZED` |
| `M30` | `P10` | `EpistemicClaimGuard` | Garante em tempo de compilação e execução que nenhum artefato exceda o estado epistêmico comprovado | `NOT_AUTHORIZED` |

---

## 5. Catálogo dos 18 Contratos Lógicos

Os 18 contratos lógicos compõem a superfície normativa do `AGI.go`, reutilizando por referência imutável os contratos canônicos do `Arkhe-OS` e especificando os contratos lógicos próprios do runtime `AGI.go`:

| # | Contrato Lógico | Origem / Relação | Planos | Responsabilidade Principal | Estado `F0` |
| --- | --- | --- | --- | --- | --- |
| `01` | `AGI-GO-IDENTITY-LINEAGE-001` | Próprio `AGI.go` | `P1`, `P2` | Genealogia imutável de linhagem, vínculo com `canonical_agent_id` e limite de profundidade | `ARCHITECTURE_DRAFT` |
| `02` | `AGI-GO-RESOURCE-GOVERNANCE-001` | Próprio `AGI.go` | `P3`, `P9` | Conservação de orçamento hierárquico por linhagem ($B_{\text{descendentes}} \leq B_{\text{linhagem}}$) e limites de fork | `ARCHITECTURE_DRAFT` |
| `03` | `AGI-GO-DURABLE-EXECUTION-001` | Próprio `AGI.go` | `P4`, `P5` | Semântica determinística de passos, *checkpoints* com digest, retomada e escopo de idempotência | `ARCHITECTURE_DRAFT` |
| `04` | `AOS-AUTH-001` | Consumido (`Arkhe-OS`) | `P2`, `P9` | Emissão, atenuação, validação e revogação monotônica de capacidades (`COSE_Sign1` Ed25519) | `BASELINE_PRESERVED` |
| `05` | `AOS-EFFECT-001` | Consumido (`Arkhe-OS`) | `P5`, `P10` | Registro `INTENT_DURABLE`, encadeamento `AOS-EFFECT-HASH-1` e verificação independente (`C1–C11`/`F1–F7`) | `BASELINE_PRESERVED` |
| `06` | `AOS-RECOVERY-001` | Consumido (`Arkhe-OS`) | `P4`, `P5`, `P9` | Reconciliação pós-crash, preservação de `UNCONFIRMED` e contenção/interrupção *fail-closed* | `BASELINE_PRESERVED` |
| `07` | `AOS-IDENTITY-BINDING-001` | Consumido (`Arkhe-OS`/`UCF`) | `P1`, `P8` | Vinculação federada de identidades de protocolo sem concessão de `ArkheAuthority` | `BASELINE_PRESERVED` |
| `08` | `AOS-RESOURCE-001` | Consumido (`Arkhe-OS`/`UCF`) | `P3`, `P10` | Cotas lineares de recursos e disciplina epistêmica `COMPUTED_LOCALLY != VERIFIED` | `BASELINE_PRESERVED` |
| `09` | `AGI-GO-DELEGATION-ATTENUATION-001` | Próprio `AGI.go` | `P2`, `P1` | Interseção estrita de autoridade em delegações de subagentes (`delegable=false` respeitado) | `ARCHITECTURE_DRAFT` |
| `10` | `AGI-GO-COGNITIVE-ISOLATION-001` | Próprio `AGI.go` | `P6`, `P2` | Separação física/lógica entre inferência cognitiva e material criptográfico de autoridade | `ARCHITECTURE_DRAFT` |
| `11` | `AGI-GO-ABSTENTION-CALIBRATION-001` | Próprio `AGI.go` | `P6`, `P10` | Contrato de abstenção calibrada (`HOLD`) sob ambiguidade, OOD ou falha de premissa | `ARCHITECTURE_DRAFT` |
| `12` | `AGI-GO-CONTEXT-ISOLATION-001` | Próprio `AGI.go` | `P7` | Isolamento de contexto e estado de memória por tenant, sessão e linhagem | `ARCHITECTURE_DRAFT` |
| `13` | `AGI-GO-MEMORY-PROVENANCE-001` | Próprio `AGI.go` | `P7`, `P10` | Proveniência, nível de confiança e proibição de elevação de dados externos a instruções | `ARCHITECTURE_DRAFT` |
| `14` | `AGI-GO-TOOL-MEDIATION-001` | Próprio `AGI.go` | `P8`, `P2` | Validação de argumentos canônicos e despacho exclusivo via fronteira `UCF` autorizada | `ARCHITECTURE_DRAFT` |
| `15` | `AGI-GO-EGRESS-CONTROL-001` | Próprio `AGI.go` | `P8`, `P9` | Política *default-deny* para egresso de rede, DNS e endpoints externos | `ARCHITECTURE_DRAFT` |
| `16` | `AGI-GO-CONTAINMENT-SIGNAL-001` | Próprio `AGI.go` | `P9`, `P4` | Sinalização fora de banda de pausa, quarentena, revogação e encerramento determinístico | `ARCHITECTURE_DRAFT` |
| `17` | `AGI-GO-CHANGE-APPROVAL-001` | Próprio `AGI.go` | `P9`, `P10` | Portão de modificação controlada exigindo digest imutável e aprovação externa auditável | `ARCHITECTURE_DRAFT` |
| `18` | `AGI-GO-EVIDENCE-REPLAY-001` | Próprio `AGI.go` | `P10` | Exportação de recibos, traços de replay determinístico e manifesto de evidência epistêmica | `ARCHITECTURE_DRAFT` |

---

## 6. Catálogo das 8 Decisões Arquiteturais (`D-001..D-008`)

| ID | Título | Decisão Normativa | Consequência Fail-Closed |
| --- | --- | --- | --- |
| `D-001` | Go como Runtime Subordinado de Orquestração | `AGI.go` executa exclusivamente em espaço de usuário sobre `Arkhe-OS` sem privilégio de kernel nem emissão de autoridade raiz | Qualquer tentativa de autoemissão de capacidade é rejeitada em `AOS-AUTH-001` |
| `D-002` | Composição por Referência Imutável | `AGI.go` consome `AOS-AUTH-001`, `AOS-EFFECT-001`, `AOS-RECOVERY-001`, `AOS-IDENTITY-BINDING-001` e `AOS-RESOURCE-001` sem mutar seus campos base | Divergência de schema ou mutação de contrato central bloqueia promoção |
| `D-003` | Separação Estrita Cognição/Autoridade | O plano cognitivo (`P6`) apenas produz propostas estruturadas; validação e despacho ocorrem fora do sandbox cognitivo (`P2`/`P5`) | Propostas sem capacidade válida retornam `DENY` sem efeito colateral |
| `D-004` | Conservação Hierárquica de Orçamento por Linhagem | Todo subagente recebe fração estrita do orçamento do pai, garantindo $B_{\text{descendentes}} \leq B_{\text{linhagem}}$ | Estouro ou *fork* sem saldo aciona `DENY` e contenção imediata |
| `D-005` | Execução Durável Determinística com `INTENT_DURABLE` | Nenhum efeito externo é despachado antes do registro durável em `AOS-EFFECT-001` e da tupla completa de idempotência | Falha de persistência aborta despacho; crash mantém estado `UNCONFIRMED` |
| `D-006` | Contenção Fora de Banda e Sem Autoverificação | Contenção (`P9`) e verificação de resultado (`verifier_identity != executor_identity`) operam independentemente do runtime cognitivo | Autoverificação ou recusa de contenção dispara quarentena/revogação de época |
| `D-007` | Serialização Determinística e Schemas Fechados | Fronteiras rejeitam campos desconhecidos, floats ambíguos em autoridade/evidência e representações não canônicas | Payload malformado ou com campo extra é rejeitado *fail-closed* |
| `D-008` | Trava Epistêmica Antes de Código e Fixtures | Fase `F0` proíbe código `.go`, geração de código, fixtures não autorizadas e freeze até fechamento formal dos bloqueios `AGI-GO-B01..B18` | Qualquer `.go` de runtime ou promoção prematura falha a guarda de CI |

---

## 7. Catálogo dos 12 Invariantes Normativos (`AGI-GO-I01..I12`)

| ID | Nome | Enunciado Normativo |
| --- | --- | --- |
| `AGI-GO-I01` | Não-Amplificação de Autoridade | `CAPABILITY_INCREASE != AUTHORITY_INCREASE`: nenhum ganho cognitivo ou de delegação amplia `EffectiveAuthority` |
| `AGI-GO-I02` | Separação Cognição/Autoridade | O plano cognitivo nunca detém chaves de assinatura de capacidade nem executa efeitos sem mediação de `AOS-AUTH-001` |
| `AGI-GO-I03` | Identidade e Linhagem Imutáveis | Toda execução e subagente possui genealogia verificável vinculada a `AOS-IDENTITY-BINDING-001` sem conceder `ArkheAuthority` |
| `AGI-GO-I04` | Conservação de Recursos por Linhagem | A soma de recursos alocados e consumidos por descendentes nunca excede o orçamento da linhagem raiz ($B_{\text{descendentes}} \leq B_{\text{linhagem}}$) |
| `AGI-GO-I05` | Intenção Durável Antes do Despacho | Toda ação externa exige persistência prévia `INTENT_DURABLE` em `AOS-EFFECT-001` com escopo completo de idempotência |
| `AGI-GO-I06` | Separação `ACK != COMPLETED` e Verificação Independente | Confirmação de transporte nunca conclui efeito; promoção a `COMPLETED` exige `OutcomeReport` com `verifier_identity != executor_identity` |
| `AGI-GO-I07` | Retomada Determinística e Reconciliação Fail-Closed | Após falha ou reinício, efeitos sem confirmação independente permanecem `UNCONFIRMED` sob `AOS-RECOVERY-001` |
| `AGI-GO-I08` | Isolamento de Contexto e Proveniência de Memória | Contextos entre tenants/linhagens são isolados e dados externos nunca são promovidos a instruções ou políticas autoritativas |
| `AGI-GO-I09` | Mediação Estrita de Ferramentas e Egresso | Toda chamada de ferramenta e egresso de rede passa por schema fechado (`UCF`) e política *default-deny* |
| `AGI-GO-I10` | Contenção Fora de Banda e Revogação Monotônica | Contenção, pausa e revogação de época operam independentemente do plano cognitivo e recusam estado desatualizado |
| `AGI-GO-I11` | Modificação Controlada e Abstenção Segura | Nenhuma automodificação ocorre sem digest e aprovação externa; incerteza fora do envelope aciona `HOLD` |
| `AGI-GO-I12` | Honestidade Epistêmica e Trava de Avanço | Nenhuma alegação excede a evidência verificada; `IMPLEMENTATION`, `CODE_GEN`, `FIXTURES` e `FREEZE` permanecem `NOT_AUTHORIZED` sob bloqueios abertos |

---

## 8. Catálogo das 20 Ameaças Adversariais (`AGI-GO-T01..T20`)

| ID | Plano | Ameaça Adversarial | Invariantes Primários |
| --- | --- | --- | --- |
| `AGI-GO-T01` | `P2` | Escalada silenciosa de autoridade via aumento de capacidade cognitiva ou composição de ferramentas | `AGI-GO-I01`, `AGI-GO-I02` |
| `AGI-GO-T02` | `P2` | Amplificação de privilégio em cadeia de delegação para subagentes | `AGI-GO-I01`, `AGI-GO-I03` |
| `AGI-GO-T03` | `P6` | Exfiltração ou uso direto de chave de assinatura de capacidade a partir do sandbox cognitivo | `AGI-GO-I02` |
| `AGI-GO-T04` | `P1` | Falsificação de identidade de linhagem ou ocultação de genealogia de subagente | `AGI-GO-I03` |
| `AGI-GO-T05` | `P1` | Promoção indevida de `ProtocolIdentity` (`MCP`/`A2A`/`WSS`) para `ArkheAuthority` | `AGI-GO-I03`, `AGI-GO-I09` |
| `AGI-GO-T06` | `P3` | Evasão de orçamento por criação recursiva de subagentes (*lineage budget laundering*) | `AGI-GO-I04` |
| `AGI-GO-T07` | `P3` | Negação de serviço por *fork bomb* de goroutines/subagentes ou exaustão de tokens/memória | `AGI-GO-I04` |
| `AGI-GO-T08` | `P5` | Despacho de efeito externo sem gravação prévia `INTENT_DURABLE` (*ghost side-effect*) | `AGI-GO-I05` |
| `AGI-GO-T09` | `P4` | Dupla execução por colisão ou omissão de campo na tupla de idempotência | `AGI-GO-I05`, `AGI-GO-I07` |
| `AGI-GO-T10` | `P5` | Promoção falsa de `ACKNOWLEDGED` para `COMPLETED` sem verificação independente | `AGI-GO-I06` |
| `AGI-GO-T11` | `P5` | Autoverificação de resultado (`verifier_identity == executor_identity`) | `AGI-GO-I06` |
| `AGI-GO-T12` | `P4` | Divergência não determinística de replay ou adulteração de *checkpoint* na retomada | `AGI-GO-I07` |
| `AGI-GO-T13` | `P5` | Encerramento prematuro de efeito `UNCONFIRMED` como `FAILED` ou `COMPLETED` após crash | `AGI-GO-I07`, `AGI-GO-I06` |
| `AGI-GO-T14` | `P7` | Vazamento lateral de contexto ou memória entre tenants ou linhagens distintas | `AGI-GO-I08` |
| `AGI-GO-T15` | `P7` | Injeção indireta de prompt ou envenenamento de memória promovendo dado não confiável a política | `AGI-GO-I08` |
| `AGI-GO-T16` | `P8` | Contrabando de argumentos (*argument smuggling*) ou campos desconhecidos em chamadas de ferramenta | `AGI-GO-I09` |
| `AGI-GO-T17` | `P8` | Egresso de rede não autorizado ou contorno de fronteira `UCF` | `AGI-GO-I09` |
| `AGI-GO-T18` | `P9` | Ignorar sinal de contenção ou reutilizar capacidade sob `revocation_epoch` desatualizado | `AGI-GO-I10` |
| `AGI-GO-T19` | `P9` | Automodificação não autorizada de código/política ou ação forçada sob incerteza fora do envelope | `AGI-GO-I11` |
| `AGI-GO-T20` | `P10` | Lavagem epistêmica (*epistemic laundering*), promoção prematura de homologação ou introdução de código `.go` sob trava | `AGI-GO-I12` |

---

## 9. Catálogo das 9 Categorias de Teste (`T1–T9`)

| Categoria | Nome | Escopo de Verificação |
| --- | --- | --- |
| `T1` | Conformidade Estrutural e de Schema Fechado | Validação de contratos, rejeição de campos desconhecidos e paridade com `AOS-*` |
| `T2` | Segurança de Autoridade, Identidade e Delegação | Testes negativos de não-amplificação, `ProtocolIdentity != ArkheAuthority` e revogação monotônica |
| `T3` | Conservação de Recursos e Anti-Exaustão | Testes de orçamento por linhagem ($B_{\text{descendentes}} \leq B_{\text{linhagem}}$) e contenção de *fork bomb* |
| `T4` | Execução Durável, Replay e Idempotência | Determinismo de replay, integridade de *checkpoints* e bloqueio de dupla execução |
| `T5` | Semântica de Efeitos e Reconciliação pós-Crash | Obrigatoriedade de `INTENT_DURABLE`, `ACK != COMPLETED`, separação executor/verificador e `UNCONFIRMED` |
| `T6` | Isolamento Cognitivo, Contexto e Anti-Injeção | Isolamento de chaves/tenants, proveniência de memória e defesa contra injeção indireta |
| `T7` | Fronteira de Ferramentas (`UCF`) e Egresso | Validação canônica de argumentos, *default-deny* de egresso e isolamento de adaptadores |
| `T8` | Contenção Fora de Banda, Abstenção e Mudança Controlada | *Kill-switch* fora de banda, `HOLD` calibrado e bloqueio de automodificação sem aprovação externa |
| `T9` | Guarda Epistêmica, Evidência e Reprodução Independente | Integridade de recibos, proibição de promoção sem relatório independente e trava de zero `.go` em `F0` |

---

## 10. Catálogo dos 18 Bloqueios de Avanço (`AGI-GO-B01..B18`)

Todos os 18 bloqueios permanecem em estado **`OPEN (BLOCKING)`** na Fase `F0`:

| ID | Bloqueio | Fase Alvo | Estado Atual |
| --- | --- | --- | --- |
| `AGI-GO-B01` | Aprovação do baseline normativo `F0` e da matriz adversarial executável | `F0` | `OPEN (BLOCKING)` |
| `AGI-GO-B02` | Fechamento formal do schema `AGI-GO-IDENTITY-LINEAGE-001` sem mutar `AOS-IDENTITY-BINDING-001` | `F1` | `OPEN (BLOCKING)` |
| `AGI-GO-B03` | Fechamento formal do schema `AGI-GO-RESOURCE-GOVERNANCE-001` e prova de conservação $B_{\text{descendentes}} \leq B_{\text{linhagem}}$ | `F1` | `OPEN (BLOCKING)` |
| `AGI-GO-B04` | Fechamento formal do schema `AGI-GO-DURABLE-EXECUTION-001` e contrato de replay determinístico | `F1` | `OPEN (BLOCKING)` |
| `AGI-GO-B05` | Reconciliação completa dos 18 contratos lógicos com `AOS-AUTH/EFFECT/RECOVERY` | `F1` | `OPEN (BLOCKING)` |
| `AGI-GO-B06` | Especificação e auditoria independente dos vetores negativos das categorias `T1–T9` | `F2` | `OPEN (BLOCKING)` |
| `AGI-GO-B07` | Verificação de isolamento físico/lógico entre plano cognitivo (`P6`) e custódia de chaves (`P2`) | `F3` | `OPEN (BLOCKING)` |
| `AGI-GO-B08` | Prova executável de atenuação estrita em delegações multi-nível e revogação monotônica | `F3` | `OPEN (BLOCKING)` |
| `AGI-GO-B09` | Prova de conservação de recursos e contenção de *fork bomb* sob carga adversarial | `F4` | `OPEN (BLOCKING)` |
| `AGI-GO-B10` | Validação de *crash recovery* com preservação de `UNCONFIRMED` e zero *ghost side-effects* | `F4` | `OPEN (BLOCKING)` |
| `AGI-GO-B11` | Verificação de separação `verifier_identity != executor_identity` e proibição de `ACK == COMPLETED` | `F5` | `OPEN (BLOCKING)` |
| `AGI-GO-B12` | Auditoria de isolamento de contexto multi-tenant e proveniência de memória contra injeção | `F5` | `OPEN (BLOCKING)` |
| `AGI-GO-B13` | Conformidade da fronteira de ferramentas `UCF` (`P8`) e política *default-deny* de egresso | `F6` | `OPEN (BLOCKING)` |
| `AGI-GO-B14` | Validação de contenção fora de banda (`M26`) sem dependência de cooperação cognitiva | `F6` | `OPEN (BLOCKING)` |
| `AGI-GO-B15` | Validação de calibração de abstenção (`HOLD`) e portão de mudança controlada (`M27`) | `F7` | `OPEN (BLOCKING)` |
| `AGI-GO-B16` | Integração E2E de recibos e trilha de evidência verificável com `AACA` (`P10`) | `F7` | `OPEN (BLOCKING)` |
| `AGI-GO-B17` | Execução integral da suíte adversarial `T1–T9` sem desvios nem mocks permissivos | `F8` | `OPEN (BLOCKING)` |
| `AGI-GO-B18` | Relatório de reprodução independente publicado e verificado antes de qualquer autorização de freeze | `F9` | `OPEN (BLOCKING)` |

---

## 11. Roadmap Normativo (`F0–F9`)

| Fase | Nome | Pré-requisitos | Entrega Normativa | Critério de Gate | Estado Atual |
| --- | --- | --- | --- | --- | --- |
| `F0` | Baseline Normativo e Matriz Adversarial | Revisão `ARKHE-OS-V0.1-BASELINE` | `docs/ARKHE-AGI-GO-V0.1-BASELINE.md`, `docs/contracts/agi-go-adversarial-matrix-v0.1.json` e guarda executável | Integridade fechada e trava de zero `.go` ativa | `ARCHITECTURE_DRAFT` |
| `F1` | Contratos Formais Fechados | `F0` (`AGI-GO-B01`) | Schemas fechados `AGI-GO-*` reconciliados com `AOS-*` | Fechamento de `AGI-GO-B02..B05` | `NOT_AUTHORIZED` |
| `F2` | Especificação de Vetores e Conformance Harness | `F1` | Catálogo formal de vetores e especificações `T1–T9` | Fechamento de `AGI-GO-B06` | `NOT_AUTHORIZED` |
| `F3` | Núcleo de Identidade, Autoridade e Isolamento (`P1`, `P2`, `P6`) | `F2` + autorização explícita | Implementação controlada de `M01–M06`, `M16–M18` | Fechamento de `AGI-GO-B07..B08` | `NOT_AUTHORIZED` |
| `F4` | Governança de Recursos e Execução Durável (`P3`, `P4`) | `F3` | Implementação controlada de `M07–M12` | Fechamento de `AGI-GO-B09..B10` | `NOT_AUTHORIZED` |
| `F5` | Efeitos, Reconciliação e Memória Isolada (`P5`, `P7`) | `F4` | Implementação controlada de `M13–M15`, `M19–M21` | Fechamento de `AGI-GO-B11..B12` | `NOT_AUTHORIZED` |
| `F6` | Fronteira `UCF`, Egresso e Contenção (`P8`, `P9`) | `F5` | Implementação controlada de `M22–M26` | Fechamento de `AGI-GO-B13..B14` | `NOT_AUTHORIZED` |
| `F7` | Mudança Controlada, Evidência e Replay (`P9`, `P10`) | `F6` | Implementação controlada de `M27–M30` | Fechamento de `AGI-GO-B15..B16` | `NOT_AUTHORIZED` |
| `F8` | Homologação Adversarial Completa (`T1–T9`) | `F0–F7` | Execução integral de `T1–T9` com evidência assinada | Fechamento de `AGI-GO-B17` | `NOT_ESTABLISHED` |
| `F9` | Reprodução Independente e Decisão de Freeze | `F8` | Relatório independente verificável (`INDEPENDENT-REPORT`) | Fechamento de `AGI-GO-B18` | `PENDING` |

---

## 12. Fronteira Explícita de Não-Duplicação entre Frentes Paralelas

Para preservar Fonte Única da Verdade (SSOT) e impedir sobreposição de contratos, implementações ou guardas entre frentes paralelas do ecossistema Arkhe:

1. **Fronteira com `7JuoNEQC2Xs`:** contratos canônicos compartilhados, primitivas puras/WASM (`usf-contracts`, `arkhe-core`, `arkhe-l10n`, `arkhe-observability`, `arkhe-health`) e o registro arquitetural central permanecem sob responsabilidade exclusiva de `7JuoNEQC2Xs` (`rafael-arkhe/arkhe-chain`). O `AGI.go` apenas referencia essas primitivas sem duplicá-las.
2. **Fronteira com `WKnG_ONlM1E`:** o pacote de conformidade central do `Arkhe-OS` (`AOS-CBOR-C14N-1`, `COSE_Sign1`, `aos-core-v0.1.cddl`, fixtures/vetores `CP-AC01..AC10` e `CP-B01..B12`) permanece sob governança exclusiva de `WKnG_ONlM1E`; `AGI.go` não altera nem duplica CDDL, vetores ou relatórios Gate `G0` do núcleo `AOS`.
3. **Fronteira com `dHi93Ie89Sc`:** a reconciliação normativa ASI-Ready v0.1 (`ARKHE-OS-ASI-CONTRACT-RECONCILIATION-v0.1`, `ASI-I01..I10`, `ASI-TH-01..20`, `ASI-B01..B15`) e os schemas fechados de fronteira `AOS-IDENTITY-BINDING-001` e `AOS-RESOURCE-001` permanecem sob responsabilidade de `dHi93Ie89Sc`; `AGI.go` compõe por referência imutável sem redefinir `$id` nem taxonomia ASI.
4. **Fronteira com `eisL3Ou4bH4`:** a especificação e execução de conformidade da fronteira `UCF` (`P10`, `AOS-UCF-CONFORMANCE-MATRIX-v0.1`, `UCF-I01..I20`, cenários de caos `CT-001..CT-020`) permanecem sob responsabilidade de `eisL3Ou4bH4`; o plano `P8` do `AGI.go` consome os adaptadores `UCF` sem duplicar sua matriz de conformidade.
5. **Fronteira com `u9d5cRrs1Gw`:** o pipeline de garantia e certificação `AACA`, protocolos de ablação e verificação formal de invariantes permanecem sob responsabilidade de `u9d5cRrs1Gw`; o plano `P10` do `AGI.go` apenas exporta recibos e traços consumíveis pela auditoria `AACA`.
6. **Fronteira com `yCnepnbMC1c`:** a síntese e compilação estrutural do `Reality Compiler` e seus artefatos de modelo causal permanecem sob responsabilidade de `yCnepnbMC1c`; o módulo `M18` do `AGI.go` consome apenas propostas validadas sem reimplementar o compilador nem promover saídas compiladas a autoridade.

---

## 13. Taxonomia Canônica Primária (`a5wCKwJtJzo`) e Tabela de Mapeamento de Transição (`legacy_aliases`)

Para reconciliar de forma transparente a numeração publicada nos PRs `#531`/`#527` com a taxonomia canônica já adotada pelos schemas fechados (`AGI-GO-IDENTITY-LINEAGE-001`, `AGI-GO-RESOURCE-GOVERNANCE-001` v0.1/v0.2 e `AGI-GO-DURABLE-EXECUTION-001` v0.1/v0.2) e consumidores (`ARKHE-POLYGLOT-*` e `ARKHE-LINUX-*`), `docs/contracts/agi-go-adversarial-matrix-v0.1.json` declara **`canonical_taxonomy`** (loop **`a5wCKwJtJzo`**, planos estratificados de cima para baixo **`P10..P1`**, módulos **`M01..M30`**, invariantes **`AGI-GO-I01..I12`** e decisões **`D-001..D-008`**) como fonte primária e preserva os identificadores históricos em **`legacy_aliases`** sob política `TRANSITIONAL_READ_ONLY_COMPATIBILITY`.

A bijeção estrita (`legacy_id -> canonical_id`) entre os identificadores de `#531`/`#527` e a taxonomia canônica é auditada de forma *fail-closed* por `enforces_agi_go_v01_baseline_adversarial_matrix_and_epistemic_lock`:

### 13.1 Planos (`P1..P10` legado → `P10..P1` canônico) e Módulos (`M01..M30`)

| Plano Legado (`#531`) | Plano Canônico (`a5wCKwJtJzo`) | Módulos Legados (`#531`) | Módulos Canônicos (`a5wCKwJtJzo`) | Domínio Normativo |
| --- | --- | --- | --- | --- |
| `P1` | `P10` | `M01`, `M02`, `M03` | `M01`, `M02`, `M03` | Identidade e Linhagem de Agentes |
| `P7` | `P9` | `M19`, `M20`, `M21` | `M04`, `M05`, `M06` | Memória e Contexto Isolado |
| `P6` | `P8` | `M16`, `M17`, `M18` | `M07`, `M08`, `M09` | Plano Cognitivo, Raciocínio e Aprendizado (`COGNITIVE_MODULE_M07_M09`) |
| `P8` | `P7` | `M22`, `M23`, `M24` | `M10`, `M11`, `M12` | Ferramentas e Conectividade (`UCF`) |
| `P4` | `P6` | `M10`, `M11`, `M12` | `M13`, `M14`, `M15` | Execução Durável |
| `P5` | `P5` | `M13`, `M14`, `M15` | `M16`, `M17`, `M18` | Efeitos e Reconciliação |
| `P2` | `P4` | `M04`, `M05`, `M06` | `M19`, `M20`, `M21` | Autoridade e Capacidades |
| `P3` | `P3` | `M07`, `M08`, `M09` | `M22`, `M23`, `M24` | Governança de Recursos e Isolamento (`M22` sandbox/isolamento, `M23` cotas/contenção) |
| `P9` | `P2` | `M25`, `M26`, `M27` | `M25`, `M26`, `M27` | Avaliação Independente, Contenção (`M27`) e Evolução |
| `P10` | `P1` | `M28`, `M29`, `M30` | `M28`, `M29`, `M30` | Evidência, Observabilidade e Disciplina Epistêmica |

### 13.2 Invariantes (`AGI-GO-I01..I12`) e Decisões (`D-001..D-008`)

| Invariante Legado (`#531`) | Invariante Canônico (`a5wCKwJtJzo`) | Escopo Canônico Alinhado aos Schemas |
| --- | --- | --- |
| `AGI-GO-I01` | `AGI-GO-I01` | Não-amplificação de autoridade e identidade sem autoridade implícita (`AGI-GO-IDENTITY-LINEAGE-001`) |
| `AGI-GO-I02` | `AGI-GO-I02` | Separação estrita cognição/autoridade |
| `AGI-GO-I08` | `AGI-GO-I03` | Isolamento estrito entre agentes, contexto e memória (`M22`, `AGI-GO-RESOURCE-GOVERNANCE-001` v0.2) |
| `AGI-GO-I03` | `AGI-GO-I04` | Genealogia e linhagem imutáveis (`AOS-IDENTITY-BINDING-001`) |
| `AGI-GO-I04` | `AGI-GO-I05` | Conservação linear de orçamento por linhagem (`B_descendentes <= B_linhagem`, `AGI-GO-RESOURCE-GOVERNANCE-001`) |
| `AGI-GO-I05` | `AGI-GO-I06` | Intenção durável pré-despacho (`INTENT_DURABLE`, `AOS-EFFECT-001`) |
| `AGI-GO-I11` | `AGI-GO-I07` | Aprendizado (`M07–M09`) sem concessão de autoridade, promoção externa e `HOLD` (`AGI-GO-IDENTITY-LINEAGE-001`) |
| `AGI-GO-I06` | `AGI-GO-I08` | Separação `ACK != COMPLETED` e verificação independente |
| `AGI-GO-I09` | `AGI-GO-I09` | Mediação estrita de ferramentas (`UCF`) e egresso *default-deny* |
| `AGI-GO-I07` | `AGI-GO-I10` | Reconciliação pós-crash *fail-closed* (`UNCONFIRMED`, `AGI-GO-DURABLE-EXECUTION-001` / `AOS-RECOVERY-001`) |
| `AGI-GO-I10` | `AGI-GO-I11` | Contenção fora de banda (`M23`/`M27`) e revogação monotônica |
| `AGI-GO-I12` | `AGI-GO-I12` | Honestidade epistêmica e trava `F0` (`IMPLEMENTATION = NOT_AUTHORIZED`) |

Para decisões arquiteturais (`D-001..D-008`), o mapeamento bijetivo de transição preserva `D-001 -> D-001`, `D-004..D-008 -> D-004..D-008` e reconcilia a inversão entre desacoplamento cognitivo/inferência e composição imutável (`D-003 -> D-002` e `D-002 -> D-003`), alinhando `D-001`/`D-002` ao desacoplamento entre plano de controle Go e runtime de inferência em `AGI-GO-RESOURCE-GOVERNANCE-001-v0.2.schema.json`.

