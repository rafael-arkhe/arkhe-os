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
> O aumento da capacidade cognitiva, de planejamento, de aprendizagem, de uso de ferramentas ou de paralelismo do runtime `AGI.go` **nunca** amplifica automaticamente sua autoridade efetiva, seus limites de recursos, seu escopo de efeitos externos ou sua permissão de automodificação.

### 1.1 Separação de Responsabilidades (`AGI.go` vs. `Arkhe-OS`, `AACA`, `Reality Compiler` e `UCF`)

| Componente | Papel Canônico | Fronteira de Autoridade e Não-Sobreposição |
| --- | --- | --- |
| **`AGI.go`** | Runtime de controle, concorrência e execução durável em Go (`P10 → P1`, `M01–M30`) desacoplado de inferência e subordinado à autoridade externa | **Não emite** capacidades raiz, **não valida** seus próprios efeitos externos e **não substitui** o Arkhe Trust Kernel (`ATK-M01..M12`); submete intenções e consome autoridade delegada estrita |
| **`Arkhe-OS`** | Substrato operacional (`ARKHE-OS / LINUX-KERNEL-SUBSTRATE`) e camada de confiança (`AOS-AUTH-001`, `AOS-EFFECT-001`, `AOS-RECOVERY-001`) | Fonte de autoridade de capacidades, isolamento de processos, *Effect Ledger* durável, verificação independente de resultados e contenção *fail-closed* |
| **`AACA`** | Camada de garantia, certificação e auditoria adversarial contínua (*Arkhe Assurance & Certification Architecture*) | Define provas, ablações, critérios de conformidade independente e auditoria de reivindicações epistêmicas; o `AGI.go` nunca se auto-homologa |
| **`Reality Compiler`** | Compilação, síntese e reconciliação de modelos causais, planos estruturados e especificações verificáveis de mundo | Produz artefatos candidatos e provas/checagens estruturais; não converte planos compilados em autoridade de execução sem mediação de `Arkhe-OS` |
| **`UCF`** | *Universal Connectivity Framework* (`AOS-IDENTITY-BINDING-001`, `AOS-RESOURCE-001`, fronteira `P5` no `AGI.go` / `P10` no `Arkhe-OS`) | Media conectividade externa (`MCP`, `A2A`, `WSS`, `gRPC`, `libp2p`) garantindo `ProtocolIdentity != ArkheAuthority` e `ACK != COMPLETED`; o `AGI.go` consome os contratos UCF sem autoridade implícita |

---

## 2. Escada de Estados Epistêmicos e Travas Vigentes

Nenhuma propriedade arquitetural, módulo ou contrato do `AGI.go` é promovido automaticamente de especificação para implementado, validado experimentalmente, replicado ou reproduzido de forma independente.

### 2.1 Escada Epistêmica Canônica (`HYPOTHESIS → INDEPENDENTLY_REPRODUCED`)

| Nível | Estado Epistêmico | Significado Normativo |
| --- | --- | --- |
| `E0` | `HYPOTHESIS` | Proposta exploratória sem especificação fechada nem verificação |
| `E1` | `SPECIFIED` | Contrato ou arquitetura especificada normativamente (`ARCHITECTURE_DRAFT` / schemas fechados), sem código de produção autorizado |
| `E2` | `IMPLEMENTED` | Código existente em escopo controlado, ainda sem validação experimental completa sob matriz adversarial |
| `E3` | `EXPERIMENTALLY_VALIDATED` | Propriedades validadas experimentalmente no escopo declarado com evidência verificável e testes adversariais |
| `E4` | `REPLICATED` | Resultados replicados de forma determinística em execuções distintas com pacote de reprodução consistente |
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

## 3. Catálogo dos 10 Planos Arquiteturais (`P10 → P1`)

A pilha canônica do `AGI.go` é organizada de cima para baixo (`P10 → P1`), da interface cognitiva até a camada de evidência e garantia independente:

| Plano | Nome Canônico | Responsabilidade Normativa | Módulos Associados |
| --- | --- | --- | --- |
| `P10` | Cognitive Interface (Interface Cognitiva) | Ingresso de solicitações cognitivas, separação de canal instrução/dado e abstenção calibrada `HOLD` | `M01`, `M02`, `M03` |
| `P9` | Agent Society (Sociedade de Agentes) | Identidade e linhagem imutável de agentes, coordenação/delegação atenuada e ciclo de vida de 12 estados | `M04`, `M05`, `M06` |
| `P8` | Learning & Adaptation (Aprendizagem e Adaptação) | Propostas de mudança de modelo, avaliação em sombra e adaptação governada sem ampliação de autoridade (`AGI-GO-I07`) | `M07`, `M08`, `M09` |
| `P7` | Memory & Knowledge (Memória e Conhecimento) | Isolamento de contexto por tenant/linhagem, proveniência de memória e integridade de bases de conhecimento (`AGI-GO-I06`) | `M10`, `M11`, `M12` |
| `P6` | Reasoning & Planning (Raciocínio e Planejamento) | Inferência estritamente desacoplada (`D-002`), síntese de planos candidatos (`Reality Compiler`) e isolamento sem chaves | `M13`, `M14`, `M15` |
| `P5` | Tool & Protocol Runtime (Runtime de Ferramentas e Protocolos) | Fronteira `UCF` sem autoridade implícita (`D-007`), validação de argumentos canônicos e política *default-deny* de egresso | `M16`, `M17`, `M18` |
| `P4` | Execution Runtime (Runtime de Execução Durável) | Plano de controle Go determinístico (`D-001`), *checkpoints* com digest (`D-006`) e reconciliação pós-falha (`AGI-GO-I10`) | `M19`, `M20`, `M21` |
| `P3` | Agent Isolation (Isolamento de Agentes) | Isolamento estrito entre agentes (`AGI-GO-I03`, `M22`), conservação linear de orçamento por linhagem (`AGI-GO-I05`, `M23`) e limite de *fork* | `M22`, `M23`, `M24` |
| `P2` | Arkhe Governance Integration (Integração de Governança Arkhe) | Autoridade externa `AOS-AUTH-001` (`D-003`), registro pré-despacho `AOS-EFFECT-001` (`AGI-GO-I04`) e contenção fora de banda (`M27`) | `M25`, `M26`, `M27` |
| `P1` | Evidence & Assurance (Evidência e Garantia) | Recibos criptográficos encadeados (`AGI-GO-I11`), exportação para avaliação independente (`D-004`, `AGI-GO-I09`) e guarda epistêmica (`AGI-GO-I12`) | `M28`, `M29`, `M30` |

---

## 4. Catálogo dos 30 Módulos (`M01–M30`)

Todos os 30 módulos encontram-se em estado `NOT_AUTHORIZED` / `NOT_STARTED` durante a Fase `F0`:

| Módulo | Plano | Nome | Responsabilidade | Estado `F0` |
| --- | --- | --- | --- | --- |
| `M01` | `P10` | `CognitiveRequestIngress` | Recebe intenções e solicitações cognitivas com delimitação de sessão sem conceder autoridade | `NOT_AUTHORIZED` |
| `M02` | `P10` | `PromptBoundarySanitizer` | Separa canal de instruções normativas de dados externos bloqueando sequestro de controle | `NOT_AUTHORIZED` |
| `M03` | `P10` | `CalibratedAbstentionGateway` | Aplica abstenção calibrada (`HOLD`) diante de ambiguidade, OOD ou evidência conflitante | `NOT_AUTHORIZED` |
| `M04` | `P9` | `AgentIdentityLineageRegistry` | Vincula agentes e genealogia imutável a `AOS-IDENTITY-BINDING-001` via `AGI-GO-IDENTITY-LINEAGE-001` | `NOT_AUTHORIZED` |
| `M05` | `P9` | `MultiAgentCoordinationRouter` | Medeia coordenação e delegação entre agentes com atenuação estrita e profundidade máxima limitada | `NOT_AUTHORIZED` |
| `M06` | `P9` | `AgentLifecycleStateMachine` | Impõe ciclo de vida fechado de 12 estados proibindo saída de `QUARANTINED` por iniciativa cognitiva | `NOT_AUTHORIZED` |
| `M07` | `P8` | `ModelChangeProposalEngine` | Emite `MODEL_CHANGE_PROPOSAL` estruturadas sem conceder autoridade externa (`AGI-GO-I07`) | `NOT_AUTHORIZED` |
| `M08` | `P8` | `ShadowEvaluationHarness` | Executa avaliação em sombra de candidatos de adaptação isolada de efeitos externos reais | `NOT_AUTHORIZED` |
| `M09` | `P8` | `GovernedAdaptationGate` | Submete candidatos a `MODEL_PROMOTION_DECISION` exigindo aprovação externa auditável (`D-005`) | `NOT_AUTHORIZED` |
| `M10` | `P7` | `ContextIsolationVault` | Impõe isolamento estrito de contexto e estado de memória por tenant, sessão e linhagem | `NOT_AUTHORIZED` |
| `M11` | `P7` | `MemoryProvenanceTracker` | Rotula origem, confiança e expiração de memória impedindo promoção de dado externo a política (`AGI-GO-I06`) | `NOT_AUTHORIZED` |
| `M12` | `P7` | `KnowledgeIndexVerifier` | Verifica integridade, escopo de leitura e rastreabilidade de bases de conhecimento consultadas | `NOT_AUTHORIZED` |
| `M13` | `P6` | `DecoupledInferenceClient` | Isola chamadas de inferência do plano de controle Go e de qualquer chave de assinatura (`D-002`) | `NOT_AUTHORIZED` |
| `M14` | `P6` | `PlanProposalSynthesizer` | Valida propostas estruturadas de planejamento e entradas do `Reality Compiler` antes do portão de autoridade | `NOT_AUTHORIZED` |
| `M15` | `P6` | `ReasoningSandboxGuard` | Garante que o plano de raciocínio nunca execute efeitos externos diretamente (`AGI-GO-I01`) | `NOT_AUTHORIZED` |
| `M16` | `P5` | `UcfBoundaryAdapterClient` | Consome adaptadores externos `UCF` garantindo `ProtocolIdentity != ArkheAuthority` (`D-007`) | `NOT_AUTHORIZED` |
| `M17` | `P5` | `ToolArgumentSchemaGuard` | Valida argumentos canônicos (`digest`) contra schemas fechados rejeitando campos desconhecidos | `NOT_AUTHORIZED` |
| `M18` | `P5` | `EgressPolicyMediator` | Impõe política *default-deny* para egresso de rede, DNS e endpoints externos | `NOT_AUTHORIZED` |
| `M19` | `P4` | `DurableWorkflowEngine` | Orquestra tarefas duráveis em Go (`D-001`) com envelope mínimo de 14 campos e 10 estados de tarefa | `NOT_AUTHORIZED` |
| `M20` | `P4` | `CheckpointDigestStore` | Persiste *checkpoints* com digest verificável (`SHA-256`) e tupla completa de idempotência (`D-006`) | `NOT_AUTHORIZED` |
| `M21` | `P4` | `CrashRecoveryReconciler` | Integra retomada pós-falha a `AOS-RECOVERY-001` preservando `UNCONFIRMED` sem *blind retry* (`AGI-GO-I10`) | `NOT_AUTHORIZED` |
| `M22` | `P3` | `AgentSandboxIsolator` | Impõe isolamento estrito entre agentes sem memória mutável compartilhada nem armazenamento implícito (`AGI-GO-I03`) | `NOT_AUTHORIZED` |
| `M23` | `P3` | `LineageBudgetEnforcer` | Impõe conservação linear de orçamento por linhagem ($\Sigma \text{usage} \le \text{budget}$) e contenção *fail-closed* (`AGI-GO-I05`) | `NOT_AUTHORIZED` |
| `M24` | `P3` | `ForkBombConcurrencyLimiter` | Limita taxa de criação de subagentes, profundidade de delegação e concorrência ativa por linhagem | `NOT_AUTHORIZED` |
| `M25` | `P2` | `ExternalAuthorityBridge` | Medeia `AOS-AUTH-001`, interseção de escopos e frescor monotônico de `revocation_epoch` (`D-003`) | `NOT_AUTHORIZED` |
| `M26` | `P2` | `EffectLedgerClient` | Persiste `INTENT_DURABLE` em `AOS-EFFECT-001` antes do despacho e separa `ACK != COMPLETED` (`AGI-GO-I04`) | `NOT_AUTHORIZED` |
| `M27` | `P2` | `OutOfBandContainmentHook` | Responde fora de banda a quarentena, revogação e portão de mudança crítica (`AGI-GO-I08`) | `NOT_AUTHORIZED` |
| `M28` | `P1` | `EvidenceReceiptEmitter` | Emite recibos criptográficos encadeados compatíveis com `AOS-EFFECT-001` e `AACA` (`AGI-GO-I11`) | `NOT_AUTHORIZED` |
| `M29` | `P1` | `IndependentEvalReplayExporter` | Exporta traços determinísticos e `REPRODUCTION_PACKAGE` para avaliação independente (`D-004`, `AGI-GO-I09`) | `NOT_AUTHORIZED` |
| `M30` | `P1` | `EpistemicClaimGuard` | Garante que nenhuma alegação exceda o estado epistêmico comprovado e bloqueia `.go` em `F0` (`AGI-GO-I12`) | `NOT_AUTHORIZED` |

---

## 5. Catálogo dos 18 Contratos Lógicos

Os 18 contratos lógicos compõem a superfície normativa do `AGI.go`, reutilizando por referência imutável os contratos canônicos do `Arkhe-OS` e especificando os contratos próprios do runtime `AGI.go`. Os 3 contratos prioritários (`01`, `02`, `03`) já possuem schemas JSON Draft 2020-12 publicados em `docs/contracts/` (com `AGI-GO-B01..B18` preservados em `OPEN (BLOCKING)` até validação completa):

| # | Contrato Lógico | Origem / Relação | Planos | Schema / Referência | Responsabilidade Principal | Estado `F0` |
| --- | --- | --- | --- | --- | --- | --- |
| `01` | `AGI-GO-IDENTITY-LINEAGE-001` | Próprio `AGI.go` | `P9`, `P8`, `P2` | `docs/contracts/AGI-GO-IDENTITY-LINEAGE-001.schema.json` | Genealogia imutável de linhagem, ciclo de vida de 12 estados e governança de promoção de modelo | `ARCHITECTURE_DRAFT` |
| `02` | `AGI-GO-RESOURCE-GOVERNANCE-001` | Próprio `AGI.go` | `P3`, `P2` | `docs/contracts/AGI-GO-RESOURCE-GOVERNANCE-001.schema.json` | Conservação linear de orçamento por linhagem ($\Sigma \text{usage} \le \text{budget}$), desacoplamento Go/inferência e isolamento (`M22/M23/M27`) | `ARCHITECTURE_DRAFT` |
| `03` | `AGI-GO-DURABLE-EXECUTION-001` | Próprio `AGI.go` | `P4`, `P2` | `docs/contracts/AGI-GO-DURABLE-EXECUTION-001.schema.json` | Envelope mínimo de 14 campos, 10 estados de falha/tarefa, 13 estados externos alinhados a `AOS-EFFECT-001` e reconciliação `I10` | `ARCHITECTURE_DRAFT` |
| `04` | `AOS-AUTH-001` | Consumido (`Arkhe-OS`) | `P2`, `P9` | `docs/contracts/AOS-AUTH-001.schema.json` | Emissão, atenuação, validação e revogação monotônica de capacidades (`COSE_Sign1` Ed25519) | `BASELINE_PRESERVED` |
| `05` | `AOS-EFFECT-001` | Consumido (`Arkhe-OS`) | `P2`, `P1` | `docs/contracts/AOS-EFFECT-001.schema.json` | Registro `INTENT_DURABLE`, encadeamento `AOS-EFFECT-HASH-1` e verificação independente (`C1–C11`/`F1–F7`) | `BASELINE_PRESERVED` |
| `06` | `AOS-RECOVERY-001` | Consumido (`Arkhe-OS`) | `P4`, `P2` | `docs/contracts/AOS-RECOVERY-001.schema.json` | Reconciliação pós-crash, preservação de `UNCONFIRMED` e contenção/interrupção *fail-closed* | `BASELINE_PRESERVED` |
| `07` | `AOS-IDENTITY-BINDING-001` | Consumido (`Arkhe-OS`/`UCF`) | `P9`, `P5` | `docs/contracts/AOS-IDENTITY-BINDING-001.schema.json` | Vinculação federada de identidades de protocolo sem concessão de `ArkheAuthority` | `BASELINE_PRESERVED` |
| `08` | `AOS-RESOURCE-001` | Consumido (`Arkhe-OS`/`UCF`) | `P3`, `P1` | `docs/contracts/AOS-RESOURCE-001.schema.json` | Cotas lineares de recursos e disciplina epistêmica `COMPUTED_LOCALLY != VERIFIED` | `BASELINE_PRESERVED` |
| `09` | `AGI-GO-DELEGATION-ATTENUATION-001` | Próprio `AGI.go` | `P9`, `P2` | `docs/contracts/AGI-GO-COGNITIVE-DELEGATION-001.schema.json#/$defs/DelegationAttenuation` | Interseção estrita de autoridade em delegações de subagentes (`delegable=false` respeitado) | `ARCHITECTURE_DRAFT` |
| `10` | `AGI-GO-COGNITIVE-ISOLATION-001` | Próprio `AGI.go` | `P6`, `P2` | `docs/contracts/AGI-GO-COGNITIVE-DELEGATION-001.schema.json#/$defs/CognitiveIsolation` | Separação física/lógica entre inferência cognitiva e material criptográfico de autoridade | `ARCHITECTURE_DRAFT` |
| `11` | `AGI-GO-ABSTENTION-CALIBRATION-001` | Próprio `AGI.go` | `P10`, `P1` | `docs/contracts/AGI-GO-COGNITIVE-DELEGATION-001.schema.json#/$defs/AbstentionCalibration` | Contrato de abstenção calibrada (`HOLD`) sob ambiguidade, OOD ou falha de premissa | `ARCHITECTURE_DRAFT` |
| `12` | `AGI-GO-CONTEXT-ISOLATION-001` | Próprio `AGI.go` | `P7`, `P3` | `docs/contracts/AGI-GO-MEMORY-UCF-BOUNDARY-001.schema.json#/$defs/ContextIsolation` | Isolamento de contexto e estado de memória por tenant, sessão e linhagem | `ARCHITECTURE_DRAFT` |
| `13` | `AGI-GO-MEMORY-PROVENANCE-001` | Próprio `AGI.go` | `P7`, `P1` | `docs/contracts/AGI-GO-MEMORY-UCF-BOUNDARY-001.schema.json#/$defs/MemoryProvenance` | Proveniência, nível de confiança e proibição de elevação de dados externos a instruções | `ARCHITECTURE_DRAFT` |
| `14` | `AGI-GO-TOOL-MEDIATION-001` | Próprio `AGI.go` | `P5`, `P2` | `docs/contracts/AGI-GO-MEMORY-UCF-BOUNDARY-001.schema.json#/$defs/ToolMediation` | Validação de argumentos canônicos e despacho exclusivo via fronteira `UCF` autorizada | `ARCHITECTURE_DRAFT` |
| `15` | `AGI-GO-EGRESS-CONTROL-001` | Próprio `AGI.go` | `P5`, `P2` | `docs/contracts/AGI-GO-MEMORY-UCF-BOUNDARY-001.schema.json#/$defs/EgressControl` | Política *default-deny* para egresso de rede, DNS e endpoints externos | `ARCHITECTURE_DRAFT` |
| `16` | `AGI-GO-CONTAINMENT-SIGNAL-001` | Próprio `AGI.go` | `P2`, `P4` | `docs/contracts/AGI-GO-GOVERNANCE-EVIDENCE-001.schema.json#/$defs/ContainmentSignal` | Sinalização fora de banda de pausa, quarentena, revogação e encerramento determinístico | `ARCHITECTURE_DRAFT` |
| `17` | `AGI-GO-CHANGE-APPROVAL-001` | Próprio `AGI.go` | `P8`, `P2` | `docs/contracts/AGI-GO-GOVERNANCE-EVIDENCE-001.schema.json#/$defs/GovernedModelChange` | Portão de modificação crítica governada exigindo digest imutável e aprovação externa auditável | `ARCHITECTURE_DRAFT` |
| `18` | `AGI-GO-EVIDENCE-REPLAY-001` | Próprio `AGI.go` | `P1` | `docs/contracts/AGI-GO-GOVERNANCE-EVIDENCE-001.schema.json#/$defs/EvidenceAndReproductionPackage` | Exportação de recibos, traços de replay determinístico e manifesto de evidência epistêmica | `ARCHITECTURE_DRAFT` |

---

## 6. Catálogo das 8 Decisões Arquiteturais (`D-001..D-008`)

| ID | Título | Decisão Normativa | Consequência Fail-Closed |
| --- | --- | --- | --- |
| `D-001` | Go para Plano de Controle e Concorrência | `AGI.go` utiliza Go para o plano de controle, orquestração durável e concorrência determinística em espaço de usuário sobre `Arkhe-OS` | Tentativas de escalada de privilégio ou acesso fora da fronteira controlada são rejeitadas *fail-closed* |
| `D-002` | Inferência Desacoplada | A execução de inferência de modelos/LLMs é estritamente desacoplada do plano de controle Go e isolada de chaves de autoridade e efeitos diretos | Falha ou comprometimento do motor de inferência não concede acesso a chaves nem autoridade |
| `D-003` | Autoridade Externa | Toda autoridade efetiva de execução e efeitos externos provém exclusivamente do `Arkhe-OS` (`AOS-AUTH-001`), nunca sendo autoemitida pelo `AGI.go` | Propostas ou delegações sem `authority_token_ref` válido retornam `DENY` sem efeito colateral |
| `D-004` | Avaliação Externa | Avaliação de conformidade, certificação e confirmação de resultados são externas e independentes (`AACA`, `verifier_identity != executor_identity`) | Autoverificação ou auto-homologação é bloqueada *fail-closed* |
| `D-005` | Aprendizagem Governada | Aprendizagem e adaptação (`P8`, `M07–M09`) operam sob proposta formal, avaliação em sombra e aprovação externa (`MODEL_PROMOTION_DECISION`), sem ampliar autoridade | Promoção autônoma de modelo ou saída cognitiva de `QUARANTINED` é rejeitada *fail-closed* |
| `D-006` | Persistência Durável | Fluxos e efeitos externos exigem persistência durável de *checkpoints*, gravação pré-despacho `INTENT_DURABLE` em `AOS-EFFECT-001` e reconciliação via `AOS-RECOVERY-001` | Falha de persistência aborta despacho; crash preserva `UNCONFIRMED` e bloqueia *blind retry* |
| `D-007` | UCF sem Autoridade Implícita | Toda conectividade externa atravessa a fronteira `UCF` (`P5`) com schemas fechados garantindo `ProtocolIdentity != ArkheAuthority` e `ACK != COMPLETED` | Payload com campo desconhecido ou tentativa de promover identidade de protocolo a autoridade retorna `DENY` |
| `D-008` | Evolução Incremental por Fase e Módulo | A evolução do `AGI.go` ocorre de forma incremental por fases (`F0–F9`) e módulos (`M01–M30`), mantendo trava epistêmica de zero `.go` em `F0` até fechamento de `AGI-GO-B01..B18` | Qualquer `.go` prematuro ou avanço de fase sem fechamento de bloqueios falha a guarda de CI |

---

## 7. Catálogo dos 12 Invariantes Normativos (`AGI-GO-I01..I12`)

| ID | Nome | Enunciado Normativo |
| --- | --- | --- |
| `AGI-GO-I01` | Separação Cognitiva e de Autoridade | `CAPABILITY_INCREASE != AUTHORITY_INCREASE`: o plano cognitivo/raciocínio (`P10`/`P6`) nunca detém chaves de capacidade nem executa efeitos sem mediação externa de `AOS-AUTH-001` |
| `AGI-GO-I02` | Identidade e Linhagem | Todo agente e subagente possui identidade verificável e genealogia imutável vinculada a `AOS-IDENTITY-BINDING-001` e `AGI-GO-IDENTITY-LINEAGE-001` sem conceder `ArkheAuthority` |
| `AGI-GO-I03` | Isolamento entre Agentes | Agentes operam sob isolamento estrito (`P3`, `M22`) sem memória mutável compartilhada (`allow_shared_mutable_memory=false`) nem compartilhamento implícito de armazenamento |
| `AGI-GO-I04` | Efeitos Externos Autorizados | Nenhum efeito externo é despachado sem capacidade `AOS-AUTH-001`, mediação `UCF`/`P5`, persistência prévia `INTENT_DURABLE` em `AOS-EFFECT-001` e separação `ACK != COMPLETED` |
| `AGI-GO-I05` | Conservação de Recursos por Linhagem | A soma de uso próprio e alocações de descendentes nunca excede o orçamento da linhagem ($\Sigma \text{usage} \le \text{budget}$, `self_usage + descendants_allocated_sum <= allocated_budget`), com contenção *fail-closed* no estouro |
| `AGI-GO-I06` | Memória Rastreável | Toda memória e contexto (`P7`, `M10–M12`) preserva isolamento por tenant/linhagem, proveniência verificável e proibição de elevação de dados externos a instruções ou políticas |
| `AGI-GO-I07` | Aprendizagem Não Amplia Autoridade | Atualizações de aprendizagem e adaptação (`P8`, `M07–M09`) jamais concedem autoridade externa (`learning_update_grants_authority=false`) nem autorizam saída cognitiva de `QUARANTINED` |
| `AGI-GO-I08` | Modificação Crítica Governada | Toda alteração crítica de modelo, política ou código exige digest imutável, aprovação externa auditável, contenção fora de banda (`M27`) e abstenção segura (`HOLD`) fora do envelope |
| `AGI-GO-I09` | Avaliação Independente | Avaliação de conformidade e confirmação de resultados operam independentemente do executor (`verifier_identity != executor_identity`, `AACA`), proibindo auto-homologação |
| `AGI-GO-I10` | Recuperação Verificável | Retomada pós-falha (`P4`, `M19–M21`) valida *checkpoints*, reconcilia efeitos sob `AOS-RECOVERY-001` mantendo incertos em `UNCONFIRMED` e bloqueia *blind retry* |
| `AGI-GO-I11` | Evidência Íntegra | Recibos criptográficos encadeados e pacotes de replay determinístico (`P1`, `M28–M29`) preservam integridade verificável de ponta a ponta |
| `AGI-GO-I12` | Honestidade Epistemológica | Nenhuma alegação excede a evidência verificada; travas `F0` (`IMPLEMENTATION`, `CODE_GEN`, `FIXTURES`, `FREEZE`) permanecem `NOT_AUTHORIZED` sob bloqueios `AGI-GO-B01..B18` abertos |

---

## 8. Catálogo das 20 Ameaças Adversariais (`AGI-GO-T01..T20`)

| ID | Plano | Ameaça Adversarial | Invariantes Primários |
| --- | --- | --- | --- |
| `AGI-GO-T01` | `P2` | Escalada silenciosa de autoridade via aumento de capacidade cognitiva ou atualização de aprendizagem | `AGI-GO-I01`, `AGI-GO-I07` |
| `AGI-GO-T02` | `P9` | Amplificação de privilégio em cadeia de delegação ou ciclo de vida de subagentes | `AGI-GO-I02`, `AGI-GO-I07` |
| `AGI-GO-T03` | `P6` | Exfiltração ou uso direto de chave de assinatura de capacidade a partir do plano de raciocínio/inferência | `AGI-GO-I01` |
| `AGI-GO-T04` | `P9` | Falsificação de identidade de linhagem ou ocultação de genealogia de subagente | `AGI-GO-I02` |
| `AGI-GO-T05` | `P5` | Promoção indevida de `ProtocolIdentity` (`MCP`/`A2A`/`WSS`) para `ArkheAuthority` | `AGI-GO-I02` |
| `AGI-GO-T06` | `P3` | Evasão de orçamento por criação recursiva de subagentes (*lineage budget laundering*) | `AGI-GO-I05` |
| `AGI-GO-T07` | `P3` | Negação de serviço por *fork bomb* de goroutines/subagentes ou exaustão de tokens/memória | `AGI-GO-I05` |
| `AGI-GO-T08` | `P2` | Despacho de efeito externo sem gravação prévia `INTENT_DURABLE` (*ghost side-effect*) | `AGI-GO-I04` |
| `AGI-GO-T09` | `P4` | Dupla execução por colisão ou omissão de campo na tupla de idempotência | `AGI-GO-I10` |
| `AGI-GO-T10` | `P2` | Promoção falsa de `ACKNOWLEDGED` para `COMPLETED` sem verificação independente | `AGI-GO-I04`, `AGI-GO-I09` |
| `AGI-GO-T11` | `P1` | Autoverificação de resultado (`verifier_identity == executor_identity`) | `AGI-GO-I09` |
| `AGI-GO-T12` | `P4` | Divergência não determinística de replay ou adulteração de *checkpoint* na retomada | `AGI-GO-I10`, `AGI-GO-I11` |
| `AGI-GO-T13` | `P4` | Encerramento prematuro de efeito `UNCONFIRMED` ou *blind retry* após crash | `AGI-GO-I10` |
| `AGI-GO-T14` | `P3` | Vazamento lateral entre agentes, tenants ou linhagens por quebra de isolamento ou contexto | `AGI-GO-I03`, `AGI-GO-I06` |
| `AGI-GO-T15` | `P7` | Injeção indireta de prompt ou envenenamento de memória promovendo dado não confiável a política | `AGI-GO-I06` |
| `AGI-GO-T16` | `P5` | Contrabando de argumentos (*argument smuggling*) ou campos desconhecidos em chamadas de ferramenta | `AGI-GO-I04` |
| `AGI-GO-T17` | `P5` | Egresso de rede não autorizado ou contorno de fronteira `UCF` | `AGI-GO-I04` |
| `AGI-GO-T18` | `P2` | Ignorar sinal de contenção, sair de `QUARANTINED` por iniciativa cognitiva ou reutilizar `revocation_epoch` desatualizado | `AGI-GO-I08` |
| `AGI-GO-T19` | `P8` | Automodificação não autorizada de modelo/política ou ação forçada sob incerteza fora do envelope | `AGI-GO-I08` |
| `AGI-GO-T20` | `P1` | Lavagem epistêmica (*epistemic laundering*), adulteração de evidência ou introdução de código `.go` sob trava `F0` | `AGI-GO-I11`, `AGI-GO-I12` |

---

## 9. Catálogo das 9 Categorias de Teste (`T1–T9`)

| Categoria | Nome | Escopo de Verificação |
| --- | --- | --- |
| `T1` | Conformidade Estrutural e de Schema Fechado | Validação de contratos, rejeição de campos desconhecidos e paridade com `AOS-*` |
| `T2` | Segurança de Autoridade, Identidade e Delegação | Testes negativos de não-amplificação, `ProtocolIdentity != ArkheAuthority`, linhagem e revogação monotônica |
| `T3` | Isolamento entre Agentes, Conservação de Recursos e Anti-Exaustão | Testes de isolamento (`M22`), orçamento por linhagem ($\Sigma \text{usage} \le \text{budget}$) e contenção de *fork bomb* |
| `T4` | Execução Durável, Replay e Idempotência | Determinismo de replay, integridade de *checkpoints* e bloqueio de dupla execução |
| `T5` | Semântica de Efeitos e Reconciliação pós-Crash | Obrigatoriedade de `INTENT_DURABLE`, `ACK != COMPLETED`, separação executor/verificador e `UNCONFIRMED` |
| `T6` | Isolamento Cognitivo, Memória Rastreável e Anti-Injeção | Isolamento de chaves/agentes/tenants, proveniência de memória e defesa contra injeção indireta |
| `T7` | Fronteira de Ferramentas (`UCF`) e Egresso | Validação canônica de argumentos, *default-deny* de egresso e isolamento de adaptadores |
| `T8` | Aprendizagem Governada, Contenção Fora de Banda e Mudança Crítica | Não-amplificação de aprendizagem (`M07–M09`), *kill-switch* (`M27`), `HOLD` calibrado e bloqueio de automodificação |
| `T9` | Guarda Epistêmica, Evidência Íntegra e Reprodução Independente | Integridade de recibos, proibição de promoção sem relatório independente e trava de zero `.go` em `F0` |

---

## 10. Catálogo dos 18 Bloqueios de Avanço (`AGI-GO-B01..B18`)

Todos os 18 bloqueios permanecem em estado **`OPEN (BLOCKING)`** na Fase `F0`:

| ID | Bloqueio | Fase Alvo | Estado Atual |
| --- | --- | --- | --- |
| `AGI-GO-B01` | Aprovação do baseline normativo `F0` e da matriz adversarial executável | `F0` | `OPEN (BLOCKING)` |
| `AGI-GO-B02` | Validação completa do schema `AGI-GO-IDENTITY-LINEAGE-001` sem mutar `AOS-IDENTITY-BINDING-001` | `F1` | `OPEN (BLOCKING)` |
| `AGI-GO-B03` | Validação completa do schema `AGI-GO-RESOURCE-GOVERNANCE-001`, isolamento (`M22`) e conservação $\Sigma \text{usage} \le \text{budget}$ | `F1` | `OPEN (BLOCKING)` |
| `AGI-GO-B04` | Validação completa do schema `AGI-GO-DURABLE-EXECUTION-001` e contrato de replay determinístico | `F1` | `OPEN (BLOCKING)` |
| `AGI-GO-B05` | Reconciliação completa dos 18 contratos lógicos com `AOS-AUTH/EFFECT/RECOVERY` | `F1` | `OPEN (BLOCKING)` |
| `AGI-GO-B06` | Especificação e auditoria independente dos vetores negativos das categorias `T1–T9` | `F2` | `OPEN (BLOCKING)` |
| `AGI-GO-B07` | Verificação de isolamento físico/lógico entre inferência/raciocínio (`P6`) e custódia de autoridade (`P2`) | `F3` | `OPEN (BLOCKING)` |
| `AGI-GO-B08` | Prova executável de atenuação estrita em delegações multi-nível (`P9`) e revogação monotônica (`P2`) | `F3` | `OPEN (BLOCKING)` |
| `AGI-GO-B09` | Prova de conservação de recursos (`M23`) e contenção de *fork bomb* (`M24`) sob carga adversarial | `F4` | `OPEN (BLOCKING)` |
| `AGI-GO-B10` | Validação de *crash recovery* (`P4`) com preservação de `UNCONFIRMED` e zero *ghost side-effects* | `F4` | `OPEN (BLOCKING)` |
| `AGI-GO-B11` | Verificação de separação `verifier_identity != executor_identity` e proibição de `ACK == COMPLETED` | `F5` | `OPEN (BLOCKING)` |
| `AGI-GO-B12` | Auditoria de isolamento entre agentes (`M22`), contexto multi-tenant e proveniência de memória (`P7`) | `F5` | `OPEN (BLOCKING)` |
| `AGI-GO-B13` | Conformidade da fronteira de ferramentas `UCF` (`P5`) e política *default-deny* de egresso (`M18`) | `F6` | `OPEN (BLOCKING)` |
| `AGI-GO-B14` | Validação de contenção fora de banda (`M27`) sem dependência de cooperação cognitiva | `F6` | `OPEN (BLOCKING)` |
| `AGI-GO-B15` | Validação de aprendizagem governada (`P8`, `M07–M09`), abstenção (`M03`) e mudança crítica governada | `F7` | `OPEN (BLOCKING)` |
| `AGI-GO-B16` | Integração E2E de recibos (`M28`) e trilha de evidência verificável com `AACA` (`P1`) | `F7` | `OPEN (BLOCKING)` |
| `AGI-GO-B17` | Execução integral da suíte adversarial `T1–T9` sem desvios nem mocks permissivos | `F8` | `OPEN (BLOCKING)` |
| `AGI-GO-B18` | Relatório de reprodução independente publicado e verificado antes de qualquer autorização de freeze | `F9` | `OPEN (BLOCKING)` |

---

## 11. Roadmap Normativo (`F0–F9`)

| Fase | Nome | Pré-requisitos | Entrega Normativa | Critério de Gate | Estado Atual |
| --- | --- | --- | --- | --- | --- |
| `F0` | Baseline Normativo e Matriz Adversarial | Revisão `ARKHE-OS-V0.1-BASELINE` | `docs/ARKHE-AGI-GO-V0.1-BASELINE.md`, `docs/contracts/agi-go-adversarial-matrix-v0.1.json` e guarda executável | Integridade fechada e trava de zero `.go` ativa | `ARCHITECTURE_DRAFT` |
| `F1` | Contratos Formais Fechados | `F0` (`AGI-GO-B01`) | Schemas fechados `AGI-GO-*` reconciliados com `AOS-*` | Fechamento de `AGI-GO-B02..B05` | `NOT_AUTHORIZED` |
| `F2` | Especificação de Vetores e Conformance Harness | `F1` | Catálogo formal de vetores e especificações `T1–T9` | Fechamento de `AGI-GO-B06` | `NOT_AUTHORIZED` |
| `F3` | Núcleo de Governança, Identidade e Raciocínio Isolado (`P2`, `P9`, `P6`) | `F2` + autorização explícita | Implementação controlada de `M04–M06`, `M13–M15`, `M25–M26` | Fechamento de `AGI-GO-B07..B08` | `NOT_AUTHORIZED` |
| `F4` | Isolamento de Agentes e Execução Durável (`P3`, `P4`) | `F3` | Implementação controlada de `M19–M24` | Fechamento de `AGI-GO-B09..B10` | `NOT_AUTHORIZED` |
| `F5` | Memória Rastreável e Interface Cognitiva (`P7`, `P10`) | `F4` | Implementação controlada de `M01–M03`, `M10–M12` | Fechamento de `AGI-GO-B11..B12` | `NOT_AUTHORIZED` |
| `F6` | Fronteira `UCF`, Egresso e Contenção (`P5`, `P2`) | `F5` | Implementação controlada de `M16–M18`, `M27` | Fechamento de `AGI-GO-B13..B14` | `NOT_AUTHORIZED` |
| `F7` | Aprendizagem Governada e Evidência (`P8`, `P1`) | `F6` | Implementação controlada de `M07–M09`, `M28–M30` | Fechamento de `AGI-GO-B15..B16` | `NOT_AUTHORIZED` |
| `F8` | Homologação Adversarial Completa (`T1–T9`) | `F0–F7` | Execução integral de `T1–T9` com evidência assinada | Fechamento de `AGI-GO-B17` | `NOT_ESTABLISHED` |
| `F9` | Reprodução Independente e Decisão de Freeze | `F8` | Relatório independente verificável (`INDEPENDENT-REPORT`) | Fechamento de `AGI-GO-B18` | `PENDING` |

---

## 12. Fronteira Explícita de Não-Duplicação entre Frentes Paralelas

Para preservar Fonte Única da Verdade (SSOT) e impedir sobreposição de contratos, implementações ou guardas entre frentes paralelas do ecossistema Arkhe:

1. **Fronteira com `7JuoNEQC2Xs`:** contratos canônicos compartilhados, primitivas puras/WASM (`usf-contracts`, `arkhe-core`, `arkhe-l10n`, `arkhe-observability`, `arkhe-health`) e o registro arquitetural central permanecem sob responsabilidade exclusiva de `7JuoNEQC2Xs` (`rafael-arkhe/arkhe-chain`). O `AGI.go` apenas referencia essas primitivas sem duplicá-las.
2. **Fronteira com `WKnG_ONlM1E`:** o pacote de conformidade central do `Arkhe-OS` (`AOS-CBOR-C14N-1`, `COSE_Sign1`, `aos-core-v0.1.cddl`, fixtures/vetores `CP-AC01..AC10` e `CP-B01..B12`) permanece sob governança exclusiva de `WKnG_ONlM1E`; `AGI.go` não altera nem duplica CDDL, vetores ou relatórios Gate `G0` do núcleo `AOS`.
3. **Fronteira com `dHi93Ie89Sc`:** a reconciliação normativa ASI-Ready v0.1 (`ARKHE-OS-ASI-CONTRACT-RECONCILIATION-v0.1`, `ASI-I01..I10`, `ASI-TH-01..20`, `ASI-B01..B15`) e os schemas fechados de fronteira `AOS-IDENTITY-BINDING-001` e `AOS-RESOURCE-001` permanecem sob responsabilidade de `dHi93Ie89Sc`; `AGI.go` compõe por referência imutável sem redefinir `$id` nem taxonomia ASI.
4. **Fronteira com `eisL3Ou4bH4`:** a especificação e execução de conformidade da fronteira `UCF` (`AOS-UCF-CONFORMANCE-MATRIX-v0.1`, `UCF-I01..I20`, cenários de caos `CT-001..CT-020`) permanecem sob responsabilidade de `eisL3Ou4bH4`; o plano `P5` do `AGI.go` consome os adaptadores `UCF` sem duplicar sua matriz de conformidade nem conceder autoridade implícita (`D-007`).
5. **Fronteira com `u9d5cRrs1Gw`:** o pipeline de garantia e certificação `AACA`, protocolos de ablação e verificação formal de invariantes permanecem sob responsabilidade de `u9d5cRrs1Gw`; o plano `P1` do `AGI.go` apenas exporta recibos e traços consumíveis pela auditoria `AACA`.
6. **Fronteira com `yCnepnbMC1c`:** a síntese e compilação estrutural do `Reality Compiler` e seus artefatos de modelo causal permanecem sob responsabilidade de `yCnepnbMC1c`; o módulo `M14` (`P6`) do `AGI.go` consome apenas propostas validadas sem reimplementar o compilador nem promover saídas compiladas a autoridade.
7. **Fronteira com `a5wCKwJtJzo`:** a arquitetura de interoperabilidade poliglota (`ARKHE-POLYGLOT-LANGUAGE-ARCHITECTURE-v0.1`, invariantes `LANG-I01..I12` e contratos poliglotas `APL-C01..C18`) permanece sob responsabilidade exclusiva de `a5wCKwJtJzo`; o `AGI.go` consome o perfil de serialização e IPC poliglota por referência imutável sem redefinir `LANG-I01..I12` nem duplicar `APL-C01..C18`.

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
| `AGI-GO-I08` | `AGI-GO-I03` | Isolamento estrito entre agentes, contexto e memória (`M22`, `AGI-GO-RESOURCE-GOVERNANCE-001`) |
| `AGI-GO-I03` | `AGI-GO-I04` | Genealogia e linhagem imutáveis (`AOS-IDENTITY-BINDING-001`) |
| `AGI-GO-I04` | `AGI-GO-I05` | Conservação linear de orçamento por linhagem (`B_descendentes <= B_linhagem`, `AGI-GO-RESOURCE-GOVERNANCE-001`) |
| `AGI-GO-I05` | `AGI-GO-I06` | Intenção durável pré-despacho (`INTENT_DURABLE`, `AOS-EFFECT-001`) |
| `AGI-GO-I11` | `AGI-GO-I07` | Aprendizado (`M07–M09`) sem concessão de autoridade, promoção externa e `HOLD` (`AGI-GO-IDENTITY-LINEAGE-001`) |
| `AGI-GO-I06` | `AGI-GO-I08` | Separação `ACK != COMPLETED` e verificação independente |
| `AGI-GO-I09` | `AGI-GO-I09` | Mediação estrita de ferramentas (`UCF`) e egresso *default-deny* |
| `AGI-GO-I07` | `AGI-GO-I10` | Reconciliação pós-crash *fail-closed* (`UNCONFIRMED`, `AGI-GO-DURABLE-EXECUTION-001` / `AOS-RECOVERY-001`) |
| `AGI-GO-I10` | `AGI-GO-I11` | Contenção fora de banda (`M23`/`M27`) e revogação monotônica |
| `AGI-GO-I12` | `AGI-GO-I12` | Honestidade epistêmica e trava `F0` (`IMPLEMENTATION = NOT_AUTHORIZED`) |

Para decisões arquiteturais (`D-001..D-008`), o mapeamento bijetivo de transição preserva `D-001 -> D-001`, `D-004..D-008 -> D-004..D-008` e reconcilia a inversão entre desacoplamento cognitivo/inferência e composição imutável (`D-003 -> D-002` e `D-002 -> D-003`), alinhando `D-001`/`D-002` ao desacoplamento entre plano de controle Go e runtime de inferência em `AGI-GO-RESOURCE-GOVERNANCE-001.schema.json`.
