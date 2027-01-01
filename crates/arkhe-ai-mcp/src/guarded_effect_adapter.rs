//! Contrato de adaptação *fail-closed* para despacho guardado de efeitos externos
//! em `arkhe-ai-mcp` via [`ExecutionBroker::dispatch_external_effect_guarded`].
//!
//! Este módulo acopla a fronteira MCP (`P10`) ao ponto único de verificação
//! transversal `P9 (HumanBoundary / ApprovalReference) -> P8 (AosIdentityBindingRecord)
//! -> P7-HLC (AosCausalityRecord) -> P6 (AosIntentRecord + generation fencing)` da
//! `arkhe-usf` antes da emissão de requisições RPC ao `arkhe-runtime`.
//!
//! **Limitação explícita:** mantém `FREEZE = NOT_AUTHORIZED` nos Elos 3–5 até que o
//! `arkhe-broker-daemon` também verifique o [`AgiProtocolDispatchEnvelope`] no lado
//! servidor contra chamadas fora do MCP.

use std::fmt;
use std::sync::Arc;

use arkhe_runtime_client::WorkIntentType;
use arkhe_usf::contracts::{AgiProtocolDispatchEnvelope, UsfError, USF_FREEZE_GATE_CODE};
use arkhe_usf::execution_broker::{
    AosAuthDecision, AosDispatchRequest, ExecutionBroker, ExecutionOutcome,
    IntentDurableReservation, ProcessStartIdentity,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Código de erro estruturado publicado no catálogo canônico MCP quando o despacho
/// guardado via `ExecutionBroker::dispatch_external_effect_guarded` falha fechado.
pub const ERROR_CODE_USF_GUARDED_DISPATCH_DENIED: &str = "ARKHE_USF_GUARDED_DISPATCH_DENIED";

/// Classificação fechada (*fail-closed*) de proteção de efeito na fronteira `arkhe-ai-mcp`.
///
/// Separa explicitamente chamadas estritamente observacionais sem escrita externa
/// ([`EffectProtectionClass::ReadOnlyObservational`], allowlist fechada) de qualquer
/// efeito externo protegido ([`EffectProtectionClass::ProtectedExternalEffect`], padrão
/// *fail-closed*), proibindo por tipo qualquer despacho protegido sem
/// [`AgiProtocolDispatchEnvelope`] real.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EffectProtectionClass {
    /// Chamada estritamente observacional sem escrita externa (allowlist fechada:
    /// `DraftDocument`, `Simulate`, `QueryKnowledgeBase`, `TriageReport`).
    /// Trafega sem envelope sintético e explicitamente marcada como não-efeito.
    ReadOnlyObservational,
    /// Efeito externo protegido (padrão *fail-closed* para qualquer intenção fora da
    /// allowlist fechada). Exige obrigatoriamente `guarded_effect` com
    /// [`AgiProtocolDispatchEnvelope`] autêntico.
    ProtectedExternalEffect,
}

impl EffectProtectionClass {
    /// Representação textual canônica da classe de proteção de efeito.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnlyObservational => "READ_ONLY_OBSERVATIONAL",
            Self::ProtectedExternalEffect => "PROTECTED_EXTERNAL_EFFECT",
        }
    }

    /// Retorna `true` quando a classe exige obrigatoriamente `guarded_effect` e
    /// [`AgiProtocolDispatchEnvelope`] autêntico antes de qualquer despacho RPC.
    #[must_use]
    pub const fn requires_authentic_envelope(self) -> bool {
        matches!(self, Self::ProtectedExternalEffect)
    }

    /// Retorna `true` quando a classe representa caminho estritamente observacional
    /// marcado como não-efeito.
    #[must_use]
    pub const fn is_non_effect(self) -> bool {
        matches!(self, Self::ReadOnlyObservational)
    }

    /// Classifica um [`WorkIntentType`] usando allowlist fechada (*fail-closed* por padrão).
    #[must_use]
    pub const fn from_work_intent_type(intent_type: WorkIntentType) -> Self {
        match intent_type {
            WorkIntentType::DraftDocument
            | WorkIntentType::Simulate
            | WorkIntentType::QueryKnowledgeBase
            | WorkIntentType::TriageReport => Self::ReadOnlyObservational,
            WorkIntentType::Publish
            | WorkIntentType::ApproveExpense
            | WorkIntentType::Hire
            | WorkIntentType::Fire
            | WorkIntentType::SignContract
            | WorkIntentType::ReleaseSoftware
            | WorkIntentType::AgentRegistration
            | WorkIntentType::CommunityJoin
            | WorkIntentType::CommunityPost
            | WorkIntentType::Implement => Self::ProtectedExternalEffect,
        }
    }

    /// Classifica um nome textual de `intent_type` em modo *fail-closed*: apenas
    /// intenções estritamente observacionais da allowlist fechada retornam
    /// [`EffectProtectionClass::ReadOnlyObservational`].
    #[must_use]
    pub fn from_intent_type_str(raw: &str) -> Self {
        match raw.trim() {
            "DraftDocument"
            | "draft_document"
            | "Simulate"
            | "simulate"
            | "QueryKnowledgeBase"
            | "query_knowledge_base"
            | "TriageReport"
            | "triage_report" => Self::ReadOnlyObservational,
            _ => Self::ProtectedExternalEffect,
        }
    }

    /// Classifica o campo `capability` de uma submissão por `prompt` em modo *fail-closed*:
    /// ausência de `capability` ou qualquer valor fora da allowlist fechada resulta em
    /// [`EffectProtectionClass::ProtectedExternalEffect`].
    #[must_use]
    pub fn classify_capability(capability: Option<&str>) -> Self {
        let Some(raw) = capability else {
            return Self::ProtectedExternalEffect;
        };
        match raw.trim().to_ascii_lowercase().as_str() {
            "text_generation"
            | "draft_document"
            | "draft"
            | "simulate"
            | "query"
            | "query_knowledge_base"
            | "triage"
            | "triage_report" => Self::ReadOnlyObservational,
            _ => Self::ProtectedExternalEffect,
        }
    }

    /// Classifica um payload JSON (`proposed_work` ou `intent`) a partir de
    /// `/intent/intent_type` em modo *fail-closed*: ausência ou valor fora da allowlist
    /// resulta em [`EffectProtectionClass::ProtectedExternalEffect`].
    #[must_use]
    pub fn classify_payload(payload: &Value) -> Self {
        payload
            .pointer("/intent/intent_type")
            .and_then(Value::as_str)
            .map(Self::from_intent_type_str)
            .unwrap_or(Self::ProtectedExternalEffect)
    }
}

impl fmt::Display for EffectProtectionClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Requisição tipada de efeito externo protegido que exige em tempo de compilação
/// um [`AgiProtocolDispatchEnvelope`] real (não-`Option`) vinculado ao pacote
/// `P9 -> P8 -> P7-HLC -> P6`.
#[derive(Debug, Clone, Copy)]
pub struct ProtectedExternalEffectRequest<'a> {
    pub decision: &'a AosAuthDecision,
    pub dispatch: &'a AosDispatchRequest,
    pub observed_process: &'a ProcessStartIdentity,
    pub envelope: &'a AgiProtocolDispatchEnvelope,
}

/// Plano de despacho segregado por [`EffectProtectionClass`].
///
/// Proíbe por tipo a construção de um despacho
/// [`ClassifiedEffectDispatch::ProtectedExternalEffect`] sem
/// [`AgiProtocolDispatchEnvelope`] real.
#[derive(Debug, Clone, Copy)]
pub enum ClassifiedEffectDispatch<'a> {
    /// Caminho estritamente observacional (allowlist fechada), explicitamente marcado
    /// como não-efeito e sem envelope sintético.
    ReadOnlyObservational,
    /// Efeito externo protegido acoplado por tipo a [`ProtectedExternalEffectRequest`]
    /// contendo [`AgiProtocolDispatchEnvelope`] autêntico.
    ProtectedExternalEffect(ProtectedExternalEffectRequest<'a>),
}

impl<'a> ClassifiedEffectDispatch<'a> {
    /// Constrói o plano de despacho em modo *fail-closed* a partir da classe de proteção
    /// e do pacote opcional `guarded_effect`.
    ///
    /// Para [`EffectProtectionClass::ProtectedExternalEffect`], falha fechado com
    /// [`GuardedExternalEffectError::MissingEnvelope`] sempre que `guarded_effect` ou
    /// seu [`AgiProtocolDispatchEnvelope`] estiverem ausentes.
    pub fn try_from_class(
        class: EffectProtectionClass,
        guarded_effect: Option<&'a GuardedExternalEffectBundle>,
    ) -> Result<Self, GuardedExternalEffectError> {
        match (class, guarded_effect) {
            (EffectProtectionClass::ReadOnlyObservational, None) => Ok(Self::ReadOnlyObservational),
            (EffectProtectionClass::ReadOnlyObservational, Some(bundle)) => {
                let envelope = bundle.envelope.as_ref().ok_or_else(|| {
                    GuardedExternalEffectError::MissingEnvelope {
                        detail: "pacote `guarded_effect` fornecido sem `AgiProtocolDispatchEnvelope` autêntico (P9->P8->P7-HLC->P6)".to_string(),
                    }
                })?;
                Ok(Self::ProtectedExternalEffect(
                    ProtectedExternalEffectRequest {
                        decision: &bundle.decision,
                        dispatch: &bundle.dispatch,
                        observed_process: &bundle.observed_process,
                        envelope,
                    },
                ))
            }
            (EffectProtectionClass::ProtectedExternalEffect, None) => Err(
                GuardedExternalEffectError::MissingEnvelope {
                    detail: "efeito externo protegido rejeitado fail-closed: pacote `guarded_effect` com `AgiProtocolDispatchEnvelope` autêntico (P9->P8->P7-HLC->P6) ausente".to_string(),
                },
            ),
            (EffectProtectionClass::ProtectedExternalEffect, Some(bundle)) => {
                let envelope = bundle.envelope.as_ref().ok_or_else(|| {
                    GuardedExternalEffectError::MissingEnvelope {
                        detail: "efeito externo protegido rejeitado fail-closed: `AgiProtocolDispatchEnvelope` autêntico (P9->P8->P7-HLC->P6) ausente no pacote `guarded_effect`".to_string(),
                    }
                })?;
                Ok(Self::ProtectedExternalEffect(
                    ProtectedExternalEffectRequest {
                        decision: &bundle.decision,
                        dispatch: &bundle.dispatch,
                        observed_process: &bundle.observed_process,
                        envelope,
                    },
                ))
            }
        }
    }
}

/// Pacote completo de efeito externo protegido (`P9 -> P8 -> P7-HLC -> P6`) recebido na
/// fronteira `arkhe-ai-mcp` e submetido obrigatoriamente ao
/// [`GuardedExternalEffectAdapter`] antes da emissão da requisição RPC ao `arkhe-runtime`.
///
/// Preserva `FREEZE = NOT_AUTHORIZED` nos Elos 3–5 até que o `arkhe-broker-daemon`
/// também valide o envelope no lado servidor contra chamadas fora do MCP.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardedExternalEffectBundle {
    pub decision: AosAuthDecision,
    pub dispatch: AosDispatchRequest,
    pub observed_process: ProcessStartIdentity,
    #[serde(default)]
    pub envelope: Option<AgiProtocolDispatchEnvelope>,
}

/// Comprovante determinístico emitido pelo [`GuardedExternalEffectAdapter`] após
/// linearização atômica `AUTHORIZED -> INTENT_DURABLE` e verificação composta
/// `P9 -> P8 -> P7-HLC -> P6` via [`ExecutionBroker::dispatch_external_effect_guarded`].
#[derive(Debug, Clone)]
pub struct GuardedDispatchOutcome {
    pub reservation: IntentDurableReservation,
    pub outcome: ExecutionOutcome,
}

/// Erro *fail-closed* retornado pelo [`GuardedExternalEffectAdapter`] impedindo que
/// a requisição RPC alcance o `arkhe-runtime`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuardedExternalEffectError {
    /// Pacote `GuardedExternalEffectBundle` / `AgiProtocolDispatchEnvelope` ausente
    /// quando o adaptador exige despacho guardado obrigatório.
    MissingEnvelope { detail: String },
    /// Rejeição *fail-closed* pelo `ExecutionBroker::dispatch_external_effect_guarded`
    /// (P9 HumanBoundary, P8 IdentityBinding, P7-HLC Causality, P6 Intent/Outbox/Fencing
    /// ou violação de `FREEZE = NOT_AUTHORIZED`).
    BrokerDenied { detail: String },
}

impl GuardedExternalEffectError {
    /// Código de erro estruturado publicado no catálogo canônico MCP.
    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        ERROR_CODE_USF_GUARDED_DISPATCH_DENIED
    }

    /// Código granular de política *fail-closed* para auditoria.
    #[must_use]
    pub const fn policy_code(&self) -> &'static str {
        match self {
            Self::MissingEnvelope { .. } => "USF_GUARDED_ENVELOPE_MISSING",
            Self::BrokerDenied { .. } => "USF_EXECUTION_BROKER_DENIED",
        }
    }

    /// Retorna o selo normativo de trava `FREEZE = NOT_AUTHORIZED`.
    #[must_use]
    pub const fn freeze_gate(&self) -> &'static str {
        USF_FREEZE_GATE_CODE
    }
}

impl fmt::Display for GuardedExternalEffectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingEnvelope { detail } => {
                write!(f, "FAIL_CLOSED (USF P9->P8->P7-HLC->P6): {detail}")
            }
            Self::BrokerDenied { detail } => write!(
                f,
                "FAIL_CLOSED (ExecutionBroker::dispatch_external_effect_guarded): {detail}"
            ),
        }
    }
}

impl std::error::Error for GuardedExternalEffectError {}

impl From<UsfError> for GuardedExternalEffectError {
    fn from(err: UsfError) -> Self {
        Self::BrokerDenied {
            detail: err.to_string(),
        }
    }
}

/// Contrato canônico em `arkhe-ai-mcp` para despachar efeitos externos protegidos
/// obrigatoriamente através de [`ExecutionBroker::dispatch_external_effect_guarded`]
/// recebendo [`AgiProtocolDispatchEnvelope`] antes de emitir a requisição RPC ao
/// `arkhe-runtime`.
///
/// **Limitação explícita:** mantém `FREEZE = NOT_AUTHORIZED` nos Elos 3–5 até que o
/// `arkhe-broker-daemon` também verifique o envelope no lado servidor contra chamadas
/// fora do MCP.
pub trait GuardedExternalEffectAdapter: Send + Sync + fmt::Debug {
    /// Valida e reserva atomicamente o efeito externo protegido (`P9 -> P8 -> P7-HLC -> P6`)
    /// delegando ao [`ExecutionBroker::dispatch_external_effect_guarded`].
    ///
    /// Caso qualquer invariante falhe ou `envelope` seja `None`, retorna `Err` em modo
    /// *fail-closed* antes de qualquer emissão RPC ao `arkhe-runtime`.
    fn dispatch_external_effect(
        &self,
        decision: &AosAuthDecision,
        dispatch: &AosDispatchRequest,
        observed_process: &ProcessStartIdentity,
        envelope: Option<&AgiProtocolDispatchEnvelope>,
        payload_bytes: &[u8],
    ) -> Result<GuardedDispatchOutcome, GuardedExternalEffectError>;

    /// Despacha um efeito externo protegido exigindo por tipo um
    /// [`ProtectedExternalEffectRequest`] com [`AgiProtocolDispatchEnvelope`] real
    /// (não-`Option`), proibindo em tempo de compilação qualquer despacho protegido
    /// sem envelope autêntico.
    fn dispatch_protected_external_effect(
        &self,
        request: ProtectedExternalEffectRequest<'_>,
        payload_bytes: &[u8],
    ) -> Result<GuardedDispatchOutcome, GuardedExternalEffectError> {
        self.dispatch_external_effect(
            request.decision,
            request.dispatch,
            request.observed_process,
            Some(request.envelope),
            payload_bytes,
        )
    }

    /// Indica se este adaptador exige obrigatoriamente um [`GuardedExternalEffectBundle`]
    /// em toda submissão `arkhe_submit_work`, falhando fechado quando ausente.
    fn requires_guarded_envelope(&self) -> bool {
        true
    }

    /// Indica se a classe de proteção informada exige obrigatoriamente envelope
    /// [`AgiProtocolDispatchEnvelope`] autêntico neste adaptador.
    fn requires_guarded_envelope_for(&self, class: EffectProtectionClass) -> bool {
        class.requires_authentic_envelope() && self.requires_guarded_envelope()
    }
}

/// Implementação canônica de [`GuardedExternalEffectAdapter`] apoiada diretamente no
/// [`ExecutionBroker`] da `arkhe-usf`.
#[derive(Debug, Clone)]
pub struct ExecutionBrokerEffectAdapter {
    broker: Arc<ExecutionBroker>,
    require_envelope_always: bool,
}

impl ExecutionBrokerEffectAdapter {
    /// Constrói um adaptador estrito (*fail-closed*) que obriga todas as submissões
    /// protegidas a passarem por [`ExecutionBroker::dispatch_external_effect_guarded`]
    /// com [`AgiProtocolDispatchEnvelope`] válido.
    #[must_use]
    pub fn new(broker: Arc<ExecutionBroker>) -> Self {
        Self {
            broker,
            require_envelope_always: true,
        }
    }

    /// Constrói o adaptador padrão do `RuntimeHttpClient` em modo estrito (*fail-closed*):
    /// mantém `require_envelope_always: true`, exigindo obrigatoriamente `guarded_effect`
    /// com [`AgiProtocolDispatchEnvelope`] autêntico para todo
    /// [`EffectProtectionClass::ProtectedExternalEffect`], enquanto chamadas da allowlist
    /// fechada [`EffectProtectionClass::ReadOnlyObservational`] trafegam sem envelope
    /// sintético e explicitamente marcadas como não-efeito.
    #[must_use]
    pub fn new_default_fail_closed_on_envelope() -> Self {
        let broker = Arc::new(ExecutionBroker::new(
            "broker.arkhe-ai-mcp.default",
            "arkhe-ai-mcp-default-fail-closed-broker-seed",
        ));
        Self::new(broker)
    }

    /// Retorna referência ao [`ExecutionBroker`] subjacente.
    #[must_use]
    pub fn broker(&self) -> &Arc<ExecutionBroker> {
        &self.broker
    }
}

impl Default for ExecutionBrokerEffectAdapter {
    fn default() -> Self {
        Self::new_default_fail_closed_on_envelope()
    }
}

impl GuardedExternalEffectAdapter for ExecutionBrokerEffectAdapter {
    fn dispatch_external_effect(
        &self,
        decision: &AosAuthDecision,
        dispatch: &AosDispatchRequest,
        observed_process: &ProcessStartIdentity,
        envelope: Option<&AgiProtocolDispatchEnvelope>,
        payload_bytes: &[u8],
    ) -> Result<GuardedDispatchOutcome, GuardedExternalEffectError> {
        let bytes = payload_bytes.to_vec();
        let (reservation, outcome) = self.broker.dispatch_external_effect_guarded(
            decision,
            dispatch,
            observed_process,
            envelope,
            move || Ok(bytes),
        )?;
        Ok(GuardedDispatchOutcome {
            reservation,
            outcome,
        })
    }

    fn requires_guarded_envelope(&self) -> bool {
        self.require_envelope_always
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};

    use arkhe_usf::canonical::sha256_digest;
    use arkhe_usf::contracts::{
        compute_aos_intent_k_idem, AosCausalityRecord, AosIdentityBindingRecord, AosIntentRecord,
        AosRiskTier, AuthTokenReference, CausalFrontierRef, CausalOrderBasis, EffectLedgerRef,
        GenerationFencingGuard, HybridLogicalClock, IdempotencyKeyDerivation, IdentityBindingScope,
        IdentityBindingScopeKind, IdentityLifecycleState, ImmutableCoreContractRefs, OutboxStatus,
        ProtocolIdentityClaim, ProtocolIdentityType, TraceCorrelation, TransactionalOutboxRecord,
        AOS_CAUSALITY_CONTRACT_ID, AOS_CAUSALITY_SCHEMA_VERSION, AOS_CORE_AUTH_CONTRACT_ID,
        AOS_CORE_EFFECT_CONTRACT_ID, AOS_IDENTITY_BINDING_CONTRACT_ID,
        AOS_IDENTITY_BINDING_SCHEMA_VERSION, AOS_INTENT_CONTRACT_ID,
        AOS_INTENT_K_IDEM_DOMAIN_SEPARATOR, AOS_INTENT_SCHEMA_VERSION,
    };
    use arkhe_usf::execution_broker::{
        compute_arguments_digest, compute_capability_digest, compute_delegation_chain_digest,
        sign_approval_reference, ArkheCapability, DeterministicClock,
    };
    use axum::{extract::Json, http::StatusCode, routing::post, Router};
    use ed25519_dalek::SigningKey;
    use serde_json::json;
    use tokio::net::TcpListener;

    use super::*;
    use crate::rpc::SubmitWorkArgs;
    use crate::rpc_runtime_client::{RuntimeHttpClient, SubmitWorkDispatchError};

    const BASE_PHYSICAL_MS: u64 = 1_767_000_000_000;
    const TARGET_RESOURCE: &str = "mcp:arkhe-runtime:/v1/work";
    const ACTION_NAME: &str = "arkhe_submit_work";

    pub(crate) struct TestGuardedBrokerFixture {
        broker: Arc<ExecutionBroker>,
        approver_key: SigningKey,
        seq: AtomicU64,
    }

    impl TestGuardedBrokerFixture {
        pub(crate) fn new() -> Self {
            let clock = Arc::new(DeterministicClock::with_physical_ms(
                1_000,
                BASE_PHYSICAL_MS,
            ));
            let broker_key = SigningKey::from_bytes(&[0x51; 32]);
            let approver_key = SigningKey::from_bytes(&[0x62; 32]);
            let mut broker = ExecutionBroker::with_signing_key(
                "broker.arkhe-ai-mcp.unit.test",
                "broker-ed25519-mcp-unit-k01",
                broker_key,
                1,
                clock,
            );
            broker.register_approver_key("human-approver-mcp-k01", approver_key.verifying_key());

            let mut cap = ArkheCapability {
                capability_id: "cap-mcp-guarded-work".to_string(),
                capability_digest: String::new(),
                issuer_id: "issuer.arkhe-os.p9".to_string(),
                subject_id: "agent.mcp.executor".to_string(),
                target_resource: TARGET_RESOURCE.to_string(),
                allowed_actions: vec![ACTION_NAME.to_string()],
                max_uses: 64,
                revocation_epoch: 1,
                monotonic_deadline_ns: 10_000_000_000,
                wall_clock_expires_at: "2099-01-01T00:00:00Z".to_string(),
                max_wall_clock_skew_ns: 5_000_000_000,
                parent_capability_id: None,
                delegation_depth: 0,
                max_delegation_depth: 2,
                delegation_chain_digest: String::new(),
            };
            let cap_digest = compute_capability_digest(&cap).expect("digest da capacidade");
            cap.capability_digest = cap_digest.clone();
            cap.delegation_chain_digest = compute_delegation_chain_digest(None, &cap_digest);
            broker
                .register_capability(cap)
                .expect("registrar capacidade no ExecutionBroker");

            Self {
                broker: Arc::new(broker),
                approver_key,
                seq: AtomicU64::new(1),
            }
        }

        pub(crate) fn broker(&self) -> Arc<ExecutionBroker> {
            Arc::clone(&self.broker)
        }

        pub(crate) fn make_bundle(&self, tag: &str) -> GuardedExternalEffectBundle {
            let n = self.seq.fetch_add(1, Ordering::SeqCst);
            let hlc_ms = BASE_PHYSICAL_MS + n;
            let proc_id = ProcessStartIdentity {
                pid: 9042,
                start_time_ns: 1_200_000_000,
                boot_id: "boot-arkhe-mcp-unit-01".to_string(),
                uid: 1000,
                gid: 1000,
                binary_hash: sha256_digest(b"/opt/arkhe/bin/arkhe-mcp"),
            };
            let request_id = format!("req-mcp-{tag}-{n}");
            let decision_id = format!("dec-mcp-{tag}-{n}");
            let nonce = format!("nonce-mcp-{tag}-{n}");
            let dispatch_args = json!({
                "action": ACTION_NAME,
                "target": TARGET_RESOURCE,
                "tag": tag,
                "seq": n
            });
            let args_digest =
                compute_arguments_digest(&dispatch_args).expect("digest dos argumentos");
            let approval = Some(
                sign_approval_reference(
                    &request_id,
                    args_digest,
                    TARGET_RESOURCE,
                    ACTION_NAME,
                    10_000_000_000,
                    "human.operator.p9.mcp",
                    "human-approver-mcp-k01",
                    &self.approver_key,
                )
                .expect("assinar aprovação humana P9"),
            );
            let decision = self
                .broker
                .issue_auth_decision(
                    "cap-mcp-guarded-work",
                    &decision_id,
                    &request_id,
                    ACTION_NAME,
                    &dispatch_args,
                    &nonce,
                    proc_id.clone(),
                    true,
                    approval.clone(),
                )
                .expect("emitir AosAuthDecision");
            let dispatch = AosDispatchRequest {
                contract_version: decision.contract_version.clone(),
                request_id: decision.request_id.clone(),
                decision_id: decision.decision_id.clone(),
                capability_id: decision.capability_id.clone(),
                capability_digest: decision.capability_digest.clone(),
                revocation_epoch: decision.revocation_epoch,
                action: decision.action.clone(),
                target_resource: decision.target_resource.clone(),
                nonce: decision.nonce.clone(),
                arguments: dispatch_args,
                process_start_identity: proc_id.clone(),
                approval_reference: approval,
            };

            let binding_id = format!("bind-p8-mcp-{tag}-{n}");
            let causality_record_id = format!("caus-p7-mcp-{hlc_ms}-{n}");
            let intent_id = format!("intent-p6-mcp-{tag}-{n}");
            let lineage_id = "lineage:arkhe-ai-mcp:unit-test".to_string();
            let destination_id = format!("dest:arkhe-runtime:{TARGET_RESOURCE}");
            let k_idem_digest = compute_aos_intent_k_idem(
                &intent_id,
                &lineage_id,
                TARGET_RESOURCE,
                ACTION_NAME,
                &destination_id,
            )
            .expect("derivar K_idem");

            let envelope = Some(AgiProtocolDispatchEnvelope {
                freeze_gate: USF_FREEZE_GATE_CODE.to_string(),
                require_human_boundary: true,
                observed_physical_ms: hlc_ms,
                identity_binding: AosIdentityBindingRecord {
                    schema_version: AOS_IDENTITY_BINDING_SCHEMA_VERSION.to_string(),
                    contract_id: AOS_IDENTITY_BINDING_CONTRACT_ID.to_string(),
                    binding_id: binding_id.clone(),
                    canonical_agent_id: "agent.mcp.executor".to_string(),
                    protocol_identities: vec![ProtocolIdentityClaim {
                        identity_type: ProtocolIdentityType::SpiffeX509Svid,
                        identity_value: "spiffe://arkhe.prod/ns/mcp/sa/executor".to_string(),
                        verification_method: "SPIRE_X509_BUNDLE_VERIFY".to_string(),
                        claim_issuer: "spiffe://arkhe.prod/spire-server".to_string(),
                        trust_domain: "arkhe.prod".to_string(),
                        validity_not_before_utc: "2026-01-01T00:00:00Z".to_string(),
                        validity_not_after_utc: "2028-01-01T00:00:00Z".to_string(),
                        artifact_digest: Some(sha256_digest(b"mcp-svid-unit-test")),
                    }],
                    binding_lifecycle_state: IdentityLifecycleState::VerifiedInScope,
                    grants_arkhe_authority: false,
                    authority_token_ref: Some(AuthTokenReference {
                        auth_contract_id: AOS_CORE_AUTH_CONTRACT_ID.to_string(),
                        auth_decision_id: decision_id.clone(),
                        auth_capability_id: "cap-mcp-guarded-work".to_string(),
                        auth_decision_digest: sha256_digest(decision_id.as_bytes()),
                    }),
                    workload_attestation_ref: Some("rats://verifier/mcp-unit".to_string()),
                    device_attestation_ref: None,
                    key_possession_proof_ref: format!("proof:ed25519:{binding_id}"),
                    binding_policy_id: "ucf-binding-policy-mcp-v1".to_string(),
                    binding_policy_version: "1.0.0".to_string(),
                    binding_revocation_epoch: 1,
                    issued_at_utc: "2026-01-01T00:00:00Z".to_string(),
                    expires_at_utc: "2028-01-01T00:00:00Z".to_string(),
                    binding_scope: Some(IdentityBindingScope {
                        scope_kind: IdentityBindingScopeKind::Scoped,
                        scope_id: "scope:mcp:unit-test".to_string(),
                        allowed_target_resources: vec![TARGET_RESOURCE.to_string()],
                    }),
                    immutable_contract_refs: ImmutableCoreContractRefs::canonical(),
                },
                causality: AosCausalityRecord {
                    schema_version: AOS_CAUSALITY_SCHEMA_VERSION.to_string(),
                    contract_id: AOS_CAUSALITY_CONTRACT_ID.to_string(),
                    causality_record_id: causality_record_id.clone(),
                    event_ref: format!("evt-p7-mcp-{hlc_ms}-{n}"),
                    consistency_domain: "domain.arkhe.mcp.unit".to_string(),
                    hlc: HybridLogicalClock {
                        hlc_physical_ms: hlc_ms,
                        hlc_logical_counter: n,
                        hlc_node_id: "node-p7-mcp-unit".to_string(),
                        max_physical_drift_ms: 60_000,
                    },
                    causal_frontier_ref: CausalFrontierRef {
                        frontier_id: "frontier-mcp-unit".to_string(),
                        frontier_digest: sha256_digest(format!("frontier:{tag}:{n}").as_bytes()),
                        replica_count: 1,
                    },
                    causal_parent_event_ids: vec!["evt-p7-parent-unit".to_string()],
                    causal_order_basis: CausalOrderBasis::HlcAndParents,
                    trace_correlation: TraceCorrelation {
                        correlation_id: format!("corr-p7-mcp-{hlc_ms}-{n}"),
                        trace_id: "0123456789abcdef0123456789abcdef".to_string(),
                        span_id: "0123456789abcdef".to_string(),
                    },
                    trace_correlation_implies_causal_order: false,
                    observed_wall_time_utc: None,
                    immutable_contract_refs: ImmutableCoreContractRefs::canonical(),
                },
                intent: AosIntentRecord {
                    schema_version: AOS_INTENT_SCHEMA_VERSION.to_string(),
                    contract_id: AOS_INTENT_CONTRACT_ID.to_string(),
                    intent_id: intent_id.clone(),
                    lineage_id: lineage_id.clone(),
                    destination_id: destination_id.clone(),
                    risk_tier: AosRiskTier::R2,
                    k_idem: IdempotencyKeyDerivation {
                        domain_separator: AOS_INTENT_K_IDEM_DOMAIN_SEPARATOR.to_string(),
                        intent_id,
                        lineage_id,
                        target_resource_id: TARGET_RESOURCE.to_string(),
                        target_action_id: ACTION_NAME.to_string(),
                        destination_id,
                        k_idem_digest,
                    },
                    outbox_record: TransactionalOutboxRecord {
                        outbox_id: format!("outbox-p6-mcp-{tag}-{n}"),
                        local_tx_id: format!("tx-local-p6-mcp-{tag}-{n}"),
                        outbox_status: OutboxStatus::HandoffReady,
                        atomic_with_local_state: true,
                        durable_fsync_confirmed: true,
                        committed_at_utc: "2026-12-29T12:00:02Z".to_string(),
                    },
                    identity_binding_ref: binding_id,
                    causality_record_ref: causality_record_id,
                    auth_decision_ref: decision_id,
                    effect_ledger_ref: EffectLedgerRef {
                        effect_contract_id: AOS_CORE_EFFECT_CONTRACT_ID.to_string(),
                        effect_intent_ref: format!("eff-intent-p6-mcp-{tag}-{n}"),
                    },
                    redefines_effect_states: false,
                    fencing_guard: GenerationFencingGuard {
                        generation_epoch: 1,
                        fencing_token_id: "fence-token-mcp-gen-1".to_string(),
                        fencing_scope_resource_id: TARGET_RESOURCE.to_string(),
                        allow_stale_generation: false,
                    },
                    immutable_contract_refs: ImmutableCoreContractRefs::canonical(),
                },
            });

            GuardedExternalEffectBundle {
                decision,
                dispatch,
                observed_process: proc_id,
                envelope,
            }
        }
    }

    #[tokio::test]
    async fn default_adapter_rejects_unwrapped_protected_effect() {
        let adapter = ExecutionBrokerEffectAdapter::new_default_fail_closed_on_envelope();
        assert!(
            adapter.requires_guarded_envelope(),
            "adaptador padrão deve exigir require_envelope_always=true sem fallback permissivo"
        );
        assert!(
            ExecutionBrokerEffectAdapter::default().requires_guarded_envelope(),
            "Default::default() deve exigir require_envelope_always=true"
        );

        let fixture = TestGuardedBrokerFixture::new();
        let valid_envelope = fixture
            .make_bundle("unwrapped-check")
            .envelope
            .expect("fixture deve gerar envelope válido");

        // Mesmo fornecendo `agi_protocol_envelope` válido, omitir `guarded_effect`
        // NÃO pode contornar `ExecutionBroker::dispatch_external_effect_guarded` nem
        // `FREEZE = NOT_AUTHORIZED` no cliente padrão.
        let client =
            RuntimeHttpClient::try_new("http://127.0.0.1:9", Some("test-token".into())).unwrap();
        assert!(
            client.guarded_effect_adapter().requires_guarded_envelope(),
            "RuntimeHttpClient padrão deve manter requires_guarded_envelope() == true"
        );

        let raw_args = json!({
            "prompt": "efeito externo protegido sem guarded_effect no adaptador padrão",
            "capability": "publish",
            "tau_epistemic_label": "REPORTADO",
            "agi_protocol_envelope": valid_envelope
        });
        let parsed: SubmitWorkArgs = serde_json::from_value(raw_args.clone()).unwrap();
        let err = client
            .submit_work_from_parsed(&parsed, &raw_args)
            .await
            .expect_err("submissão sem guarded_effect deve falhar fechado no adaptador padrão");

        match err {
            SubmitWorkDispatchError::GuardedDispatchDenied(
                GuardedExternalEffectError::MissingEnvelope { .. },
            ) => {}
            other => panic!(
                "esperado GuardedDispatchDenied(MissingEnvelope) no adaptador padrão, obtido: {other:?}"
            ),
        }
    }

    #[tokio::test]
    async fn protected_intent_without_envelope_is_rejected_while_readonly_simulation_succeeds() {
        // 1. O adaptador padrão deve operar com `require_envelope_always: true`.
        let default_adapter = ExecutionBrokerEffectAdapter::new_default_fail_closed_on_envelope();
        assert!(
            default_adapter.requires_guarded_envelope(),
            "adaptador padrão deve exigir envelope autêntico para efeitos protegidos"
        );
        assert!(
            default_adapter
                .requires_guarded_envelope_for(EffectProtectionClass::ProtectedExternalEffect),
            "ProtectedExternalEffect deve exigir envelope autêntico"
        );
        assert!(
            !default_adapter
                .requires_guarded_envelope_for(EffectProtectionClass::ReadOnlyObservational),
            "ReadOnlyObservational não deve exigir envelope fabricado"
        );

        // 2. Proibição por tipo: ProtectedExternalEffect sem envelope falha fechado.
        let missing = ClassifiedEffectDispatch::try_from_class(
            EffectProtectionClass::ProtectedExternalEffect,
            None,
        )
        .expect_err("ProtectedExternalEffect sem guarded_effect deve falhar fechado por tipo");
        assert_eq!(missing.policy_code(), "USF_GUARDED_ENVELOPE_MISSING");

        // 3. Sobe mock loopback de POST /v1/work para verificar que nenhum efeito protegido
        //    sem envelope atinge o runtime, enquanto a simulação somente leitura sucede.
        let captured_bodies: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_for_rt = Arc::clone(&captured_bodies);
        let mock_rt = Router::new().route(
            "/v1/work",
            post(move |Json(body): Json<Value>| {
                let captured = Arc::clone(&captured_for_rt);
                async move {
                    captured.lock().unwrap().push(body);
                    (
                        StatusCode::OK,
                        Json(json!({
                            "ok": true,
                            "effect_state": "ACKNOWLEDGED",
                            "formal_verdict": "HOLD",
                            "completed": false
                        })),
                    )
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind mock loopback runtime");
        let addr = listener.local_addr().expect("endereço loopback");
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, mock_rt).await;
        });

        let client = RuntimeHttpClient::try_new(format!("http://{addr}"), Some("test-tok".into()))
            .expect("cliente runtime padrão");

        // 3a. Intenções protegidas (`Publish` via capability, `Publish` via proposed_work e
        //     `intent` sem `intent_type` — default fail-closed) devem falhar fechado sem HTTP.
        let protected_cases = vec![
            (
                "capability_publish",
                json!({
                    "prompt": "publicar artefato externo sem envelope",
                    "capability": "publish",
                    "tau_epistemic_label": "HIPÓTESE"
                }),
            ),
            (
                "proposed_work_publish",
                json!({
                    "tau_epistemic_label": "REPORTADO",
                    "proposed_work": {
                        "intent": {
                            "requested_by": "mcp-caller",
                            "intent_type": "Publish"
                        }
                    }
                }),
            ),
            (
                "intent_sem_intent_type_fail_closed",
                json!({
                    "tau_epistemic_label": "DERIVADO",
                    "intent": {
                        "requested_by": "mcp-caller"
                    }
                }),
            ),
        ];

        for (case_name, args) in protected_cases {
            let err = client
                .submit_work_from_args(&args)
                .await
                .expect_err(&format!(
                    "caso protegido `{case_name}` sem envelope deve falhar fechado antes do HTTP"
                ));
            assert!(
                err.contains("FAIL_CLOSED"),
                "caso protegido `{case_name}` deve retornar FAIL_CLOSED, obtido: {err}"
            );
        }

        assert!(
            captured_bodies.lock().unwrap().is_empty(),
            "nenhuma intenção protegida sem envelope pode alcançar POST /v1/work"
        );

        // 3b. Simulação somente leitura (`Simulate`) e rascunho (`DraftDocument`) devem
        //     suceder sem fabricar envelope sintético nem forjar `VerifiedInScope`,
        //     explicitamente marcados como não-efeito.
        let sim_resp = client
            .submit_work_from_args(&json!({
                "tau_epistemic_label": "HIPÓTESE",
                "proposed_work": {
                    "intent": {
                        "requested_by": "mcp-observer",
                        "intent_type": "Simulate"
                    }
                }
            }))
            .await
            .expect("simulação observacional `Simulate` deve suceder sem envelope fabricado");
        assert_eq!(sim_resp["ok"], json!(true));

        let draft_resp = client
            .submit_work_from_args(&json!({
                "prompt": "simular resposta observacional sem efeitos externos",
                "capability": "simulate",
                "tau_epistemic_label": "REPORTADO"
            }))
            .await
            .expect("prompt com capability `simulate` deve suceder sem envelope fabricado");
        assert_eq!(draft_resp["ok"], json!(true));

        let recorded = captured_bodies.lock().unwrap().clone();
        assert_eq!(
            recorded.len(),
            2,
            "apenas as 2 chamadas observacionais devem ter atingido POST /v1/work: {recorded:?}"
        );
        for body in &recorded {
            assert!(
                body.get("agi_protocol_envelope").is_none(),
                "caminho ReadOnlyObservational não pode fabricar agi_protocol_envelope: {body}"
            );
            assert!(
                !body.to_string().contains("VERIFIED_IN_SCOPE")
                    && !body.to_string().contains("VerifiedInScope"),
                "caminho ReadOnlyObservational não pode forjar VerifiedInScope: {body}"
            );
            assert_eq!(
                body["effect_protection_class"],
                json!("READ_ONLY_OBSERVATIONAL")
            );
            assert_eq!(body["non_effect"], json!(true));
        }

        server.abort();
    }
}
