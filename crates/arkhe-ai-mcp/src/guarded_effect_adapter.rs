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

    /// Constrói o adaptador padrão do `RuntimeHttpClient`: mantém compatibilidade com
    /// chamadas sem pacote `guarded_effect` explícito, mas impõe validação *fail-closed*
    /// obrigatória via [`ExecutionBroker::dispatch_external_effect_guarded`] sempre que
    /// um `guarded_effect` / [`AgiProtocolDispatchEnvelope`] for fornecido.
    #[must_use]
    pub fn new_default_fail_closed_on_envelope() -> Self {
        let broker = Arc::new(ExecutionBroker::new(
            "broker.arkhe-ai-mcp.default",
            "arkhe-ai-mcp-default-fail-closed-broker-seed",
        ));
        Self {
            broker,
            require_envelope_always: false,
        }
    }

    /// Retorna referência ao [`ExecutionBroker`] subjacente.
    #[must_use]
    pub fn broker(&self) -> &Arc<ExecutionBroker> {
        &self.broker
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
