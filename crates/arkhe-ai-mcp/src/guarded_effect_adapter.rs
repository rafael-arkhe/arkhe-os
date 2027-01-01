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

use arkhe_usf::contracts::{AgiProtocolDispatchEnvelope, UsfError, USF_FREEZE_GATE_CODE};
use arkhe_usf::execution_broker::{
    AosAuthDecision, AosDispatchRequest, ExecutionBroker, ExecutionOutcome,
    IntentDurableReservation, ProcessStartIdentity,
};
use serde::{Deserialize, Serialize};

/// Código de erro estruturado publicado no catálogo canônico MCP quando o despacho
/// guardado via `ExecutionBroker::dispatch_external_effect_guarded` falha fechado.
pub const ERROR_CODE_USF_GUARDED_DISPATCH_DENIED: &str = "ARKHE_USF_GUARDED_DISPATCH_DENIED";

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

    /// Indica se este adaptador exige obrigatoriamente um [`GuardedExternalEffectBundle`]
    /// em toda submissão `arkhe_submit_work`, falhando fechado quando ausente.
    fn requires_guarded_envelope(&self) -> bool {
        true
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

    /// Constrói o adaptador padrão estrito (*fail-closed*) do `RuntimeHttpClient`:
    /// exige obrigatoriamente `guarded_effect` com [`AgiProtocolDispatchEnvelope`]
    /// autenticado (`P9 -> P8 -> P7-HLC -> P6`) via
    /// [`ExecutionBroker::dispatch_external_effect_guarded`], sem fallback permissivo
    /// e preservando `FREEZE = NOT_AUTHORIZED`.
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
