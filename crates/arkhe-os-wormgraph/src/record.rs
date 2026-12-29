use std::fmt;

use arkhe_os_core::types::ArkheHash;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Record {
    pub id: u64,
    pub payload: Vec<u8>,
    pub record_hash: ArkheHash,
}

/// Estados canônicos da máquina de estados do efeito (`AOS-EFFECT-001`, §10.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EffectState {
    /// Pedido recebido.
    Requested,
    /// Identidade, capacidade e política em avaliação.
    Validating,
    /// Pedido negado.
    Denied,
    /// Autorização concedida.
    Authorized,
    /// Autorização ou capacidade revogada.
    Revoked,
    /// Intenção persistida duravelmente no ledger.
    IntentDurable,
    /// Operação enviada ao destinatário.
    Dispatched,
    /// Destinatário confirmou recebimento (ACK não equivale a conclusão).
    Acknowledged,
    /// Resultado ainda não comprovado por verificador independente.
    OutcomePending,
    /// Efeito verificado por evidência independente.
    Completed,
    /// Falha verificada.
    Failed,
    /// Resultado incerto.
    Unconfirmed,
    /// Operação ou contexto contido.
    Contained,
    /// Cancelado antes do despacho.
    CancelledBeforeDispatch,
}

impl EffectState {
    /// Lista exaustiva de estados canônicos na ordem definida pelo schema `AOS-EFFECT-001`.
    pub const ALL: [EffectState; 14] = [
        EffectState::Requested,
        EffectState::Validating,
        EffectState::Denied,
        EffectState::Authorized,
        EffectState::Revoked,
        EffectState::IntentDurable,
        EffectState::Dispatched,
        EffectState::Acknowledged,
        EffectState::OutcomePending,
        EffectState::Completed,
        EffectState::Failed,
        EffectState::Unconfirmed,
        EffectState::Contained,
        EffectState::CancelledBeforeDispatch,
    ];

    /// Retorna a representação canônica `SCREAMING_SNAKE_CASE` do estado.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Requested => "REQUESTED",
            Self::Validating => "VALIDATING",
            Self::Denied => "DENIED",
            Self::Authorized => "AUTHORIZED",
            Self::Revoked => "REVOKED",
            Self::IntentDurable => "INTENT_DURABLE",
            Self::Dispatched => "DISPATCHED",
            Self::Acknowledged => "ACKNOWLEDGED",
            Self::OutcomePending => "OUTCOME_PENDING",
            Self::Completed => "COMPLETED",
            Self::Failed => "FAILED",
            Self::Unconfirmed => "UNCONFIRMED",
            Self::Contained => "CONTAINED",
            Self::CancelledBeforeDispatch => "CANCELLED_BEFORE_DISPATCH",
        }
    }
}

impl fmt::Display for EffectState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Contrato de resultado verificado (`AOS-EFFECT-001`, §12.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutcomeReport {
    pub operation_id: String,
    pub executor_identity: String,
    pub verifier_identity: String,
    pub receiver_identity: String,
    pub receiver_status: String,
    pub observed_effect: String,
    pub evidence_reference: String,
    pub verification_method: String,
    pub verified_at: u64,
    pub outcome_state: EffectState,
}

/// Evento mínimo do Effect Ledger (`AOS-EFFECT-001`, §10.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectRecord {
    pub schema_version: String,
    pub effect_id: String,
    pub operation_id: String,
    pub principal_id: String,
    pub agent_id: String,
    pub capability_id: String,
    pub resource_id: String,
    pub action: String,
    pub declared_scope: String,
    pub policy_decision: String,
    pub approval_reference: Option<String>,
    pub intent_timestamp: u64,
    pub dispatch_timestamp: Option<u64>,
    pub receiver_ack: Option<String>,
    pub outcome: Option<OutcomeReport>,
    pub evidence_digest: String,
    pub previous_record_digest: String,
    pub record_signature: String,
    pub executor_identity: String,
    pub state: EffectState,
}

/// Contexto fornecido para avaliação pura de uma transição em `AOS-EFFECT-001`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EffectTransitionContext {
    /// Identidade do executor associado ao efeito.
    pub executor_identity: String,
    /// Relatório de resultado emitido por verificador independente (§12.5).
    pub outcome_report: Option<OutcomeReport>,
    /// Indica se foi apresentada nova evidência para reconciliar `UNCONFIRMED`.
    pub has_new_evidence: bool,
    /// Identificador da autorização revogada (quando aplicável).
    pub revoked_authorization_id: Option<String>,
    /// Identificador de nova autorização válida emitida após revogação.
    pub new_authorization_id: Option<String>,
}

/// Erros *fail-closed* da máquina de estados `AOS-EFFECT-001`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EffectTransitionError {
    /// Transição não permitida pela máquina de estados (`from -> to`).
    ForbiddenTransition {
        from: EffectState,
        to: EffectState,
        reason: &'static str,
    },
    /// Identidade obrigatória vazia ou composta apenas por espaços.
    EmptyIdentity { field: &'static str },
    /// Violação da regra `verifier_identity != executor_identity` (§12.5).
    SelfVerificationForbidden { identity: String },
    /// Divergência entre o `executor_identity` do contexto e o do `OutcomeReport`.
    ExecutorIdentityMismatch {
        context_executor: String,
        report_executor: String,
    },
    /// `OutcomeReport` obrigatório ausente ou incompleto para conclusão/falha verificada.
    MissingVerificationEvidence {
        from: EffectState,
        to: EffectState,
        reason: &'static str,
    },
    /// `OutcomeReport.outcome_state` não corresponde ao estado de destino solicitado.
    OutcomeStateMismatch {
        expected: EffectState,
        actual: EffectState,
    },
    /// Tentativa de reativar `REVOKED -> AUTHORIZED` sem nova autorização válida distinta.
    MissingNewValidAuthorization,
}

impl fmt::Display for EffectTransitionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ForbiddenTransition { from, to, reason } => {
                write!(f, "transição proibida {from} -> {to}: {reason}")
            }
            Self::EmptyIdentity { field } => {
                write!(f, "identidade obrigatória vazia em '{field}'")
            }
            Self::SelfVerificationForbidden { identity } => write!(
                f,
                "autoverificação proibida (AOS-EFFECT-001 §12.5): verifier_identity deve diferir de executor_identity ('{identity}')"
            ),
            Self::ExecutorIdentityMismatch {
                context_executor,
                report_executor,
            } => write!(
                f,
                "divergência de executor_identity entre contexto ('{context_executor}') e OutcomeReport ('{report_executor}')"
            ),
            Self::MissingVerificationEvidence { from, to, reason } => write!(
                f,
                "evidência de verificação ausente ou insuficiente para {from} -> {to}: {reason}"
            ),
            Self::OutcomeStateMismatch { expected, actual } => write!(
                f,
                "estado do OutcomeReport divergente: esperado {expected}, recebido {actual}"
            ),
            Self::MissingNewValidAuthorization => write!(
                f,
                "transição REVOKED -> AUTHORIZED proibida sem nova autorização válida distinta (AOS-I09)"
            ),
        }
    }
}

impl std::error::Error for EffectTransitionError {}
