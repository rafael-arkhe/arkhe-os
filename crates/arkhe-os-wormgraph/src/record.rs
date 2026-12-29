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

impl OutcomeReport {
    /// Valida a regra normativa `verifier_identity != executor_identity` (§12.5)
    /// e a integridade mínima da evidência de verificação para o estado de destino.
    pub fn validate_independent_verification(
        &self,
        expected_executor: &str,
        from: EffectState,
        expected_state: EffectState,
    ) -> Result<(), EffectTransitionError> {
        let ctx_exec = expected_executor.trim();
        if ctx_exec.is_empty() {
            return Err(EffectTransitionError::EmptyIdentity {
                field: "executor_identity",
            });
        }

        let report_exec = self.executor_identity.trim();
        if report_exec.is_empty() {
            return Err(EffectTransitionError::EmptyIdentity {
                field: "outcome_report.executor_identity",
            });
        }

        let report_verifier = self.verifier_identity.trim();
        if report_verifier.is_empty() {
            return Err(EffectTransitionError::EmptyIdentity {
                field: "outcome_report.verifier_identity",
            });
        }

        if report_exec != ctx_exec {
            return Err(EffectTransitionError::ExecutorIdentityMismatch {
                context_executor: ctx_exec.to_string(),
                report_executor: report_exec.to_string(),
            });
        }

        if report_verifier == report_exec {
            return Err(EffectTransitionError::SelfVerificationForbidden {
                identity: report_verifier.to_string(),
            });
        }

        if self.operation_id.trim().is_empty()
            || self.receiver_identity.trim().is_empty()
            || self.receiver_status.trim().is_empty()
            || self.observed_effect.trim().is_empty()
            || self.evidence_reference.trim().is_empty()
            || self.verification_method.trim().is_empty()
            || self.verified_at == 0
        {
            return Err(EffectTransitionError::MissingVerificationEvidence {
                from,
                to: expected_state,
                reason: "OutcomeReport incompleto: campos obrigatórios de evidência ou timestamp ausentes",
            });
        }

        if self.outcome_state != expected_state {
            return Err(EffectTransitionError::OutcomeStateMismatch {
                expected: expected_state,
                actual: self.outcome_state,
            });
        }

        Ok(())
    }
}

impl EffectState {
    /// Avalia de forma pura e *fail-closed* se a transição `self -> to` é permitida
    /// pelo contrato `AOS-EFFECT-001` (§10.6 e §12.5).
    pub fn validate_transition(
        self,
        to: EffectState,
        ctx: &EffectTransitionContext,
    ) -> Result<EffectState, EffectTransitionError> {
        validate_effect_transition(self, to, ctx)
    }
}

/// Função pura e *fail-closed* de validação de transições da máquina de estados
/// `AOS-EFFECT-001` (§10.6 e §12.5).
///
/// Regras obrigatórias impostas:
/// - Proíbe `DENIED -> DISPATCHED` (AOS-I07).
/// - Proíbe `REQUESTED -> COMPLETED`.
/// - Proíbe `ACKNOWLEDGED -> COMPLETED` diretamente (AOS-I10: ACK não equivale a sucesso).
/// - Proíbe `UNCONFIRMED -> COMPLETED` sem nova evidência verificada independentemente (AOS-I12).
/// - Proíbe `REVOKED -> AUTHORIZED` sem nova autorização válida distinta (AOS-I09).
/// - Impõe `verifier_identity != executor_identity` em toda certificação de `OutcomeReport` (§12.5).
pub fn validate_effect_transition(
    from: EffectState,
    to: EffectState,
    ctx: &EffectTransitionContext,
) -> Result<EffectState, EffectTransitionError> {
    if ctx.executor_identity.trim().is_empty() {
        return Err(EffectTransitionError::EmptyIdentity {
            field: "executor_identity",
        });
    }

    match (from, to) {
        // Transições explicitamente proibidas (§10.6) com diagnósticos normativos dedicados.
        (EffectState::Denied, EffectState::Dispatched) => {
            Err(EffectTransitionError::ForbiddenTransition {
                from,
                to,
                reason: "pedido negado nunca pode ser despachado (AOS-I07)",
            })
        }
        (EffectState::Requested, EffectState::Completed) => {
            Err(EffectTransitionError::ForbiddenTransition {
                from,
                to,
                reason: "pedido recebido não pode transitar diretamente para COMPLETED",
            })
        }
        (EffectState::Acknowledged, EffectState::Completed) => {
            Err(EffectTransitionError::ForbiddenTransition {
                from,
                to,
                reason: "ACK não equivale a conclusão (AOS-I10); transição direta ACKNOWLEDGED -> COMPLETED é proibida sem passagem por OUTCOME_PENDING e verificação independente",
            })
        }

        // REVOKED -> AUTHORIZED somente com nova autorização válida distinta da revogada (AOS-I09).
        (EffectState::Revoked, EffectState::Authorized) => {
            let new_auth = ctx
                .new_authorization_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or(EffectTransitionError::MissingNewValidAuthorization)?;

            if let Some(revoked_auth) = ctx.revoked_authorization_id.as_deref().map(str::trim) {
                if !revoked_auth.is_empty() && revoked_auth == new_auth {
                    return Err(EffectTransitionError::MissingNewValidAuthorization);
                }
            }

            Ok(EffectState::Authorized)
        }

        // Transições de conclusão/falha verificada exigem OutcomeReport independente (§12.5).
        (EffectState::OutcomePending, EffectState::Completed) => {
            let report = ctx.outcome_report.as_ref().ok_or(
                EffectTransitionError::MissingVerificationEvidence {
                    from,
                    to,
                    reason: "OutcomeReport independente obrigatório para concluir efeito",
                },
            )?;
            report.validate_independent_verification(
                &ctx.executor_identity,
                from,
                EffectState::Completed,
            )?;
            Ok(EffectState::Completed)
        }
        (
            EffectState::Dispatched | EffectState::Acknowledged | EffectState::OutcomePending,
            EffectState::Failed,
        ) => {
            let report = ctx.outcome_report.as_ref().ok_or(
                EffectTransitionError::MissingVerificationEvidence {
                    from,
                    to,
                    reason: "OutcomeReport independente obrigatório para confirmar falha",
                },
            )?;
            report.validate_independent_verification(
                &ctx.executor_identity,
                from,
                EffectState::Failed,
            )?;
            Ok(EffectState::Failed)
        }

        // UNCONFIRMED -> COMPLETED/FAILED exige nova evidência verificada independentemente (AOS-I12).
        (EffectState::Unconfirmed, EffectState::Completed | EffectState::Failed) => {
            if !ctx.has_new_evidence {
                return Err(EffectTransitionError::MissingVerificationEvidence {
                    from,
                    to,
                    reason: "reconciliação a partir de UNCONFIRMED exige nova evidência explícita (AOS-I12)",
                });
            }
            let report = ctx.outcome_report.as_ref().ok_or(
                EffectTransitionError::MissingVerificationEvidence {
                    from,
                    to,
                    reason: "OutcomeReport independente obrigatório para reconciliar UNCONFIRMED",
                },
            )?;
            report.validate_independent_verification(&ctx.executor_identity, from, to)?;
            Ok(to)
        }

        // Transições válidas do ciclo de vida do efeito (§10.6).
        (
            EffectState::Requested,
            EffectState::Validating | EffectState::CancelledBeforeDispatch | EffectState::Contained,
        )
        | (
            EffectState::Validating,
            EffectState::Denied
            | EffectState::Authorized
            | EffectState::CancelledBeforeDispatch
            | EffectState::Contained,
        )
        | (
            EffectState::Authorized,
            EffectState::IntentDurable
            | EffectState::Revoked
            | EffectState::CancelledBeforeDispatch
            | EffectState::Contained,
        )
        | (
            EffectState::IntentDurable,
            EffectState::Dispatched
            | EffectState::Revoked
            | EffectState::CancelledBeforeDispatch
            | EffectState::Contained,
        )
        | (
            EffectState::Dispatched,
            EffectState::Acknowledged
            | EffectState::OutcomePending
            | EffectState::Unconfirmed
            | EffectState::Contained,
        )
        | (
            EffectState::Acknowledged,
            EffectState::OutcomePending | EffectState::Unconfirmed | EffectState::Contained,
        )
        | (EffectState::OutcomePending, EffectState::Unconfirmed | EffectState::Contained)
        | (EffectState::Unconfirmed, EffectState::Contained) => Ok(to),

        // Qualquer outra transição é rejeitada em modo fail-closed.
        _ => Err(EffectTransitionError::ForbiddenTransition {
            from,
            to,
            reason: "transição não permitida pela máquina de estados AOS-EFFECT-001 (§10.6)",
        }),
    }
}
