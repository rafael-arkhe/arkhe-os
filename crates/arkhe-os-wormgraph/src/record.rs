use std::fmt;

use arkhe_os_core::pqc::{
    sign_with_profile, verify_with_policy, PqcPolicyMode, PqcSignatureBundle, PqcSignatureProfile,
};
use arkhe_os_core::types::ArkheHash;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Identificador normativo do contrato de ledger *append-only* de efeitos.
pub const AOS_EFFECT_CONTRACT_ID: &str = "AOS-EFFECT-001";

/// Versão normativa do contrato `AOS-EFFECT-001`.
pub const AOS_EFFECT_CONTRACT_VERSION: &str = "0.1.0-rc1";

const INTENT_DIGEST_DOMAIN: &[u8] = b"ARKHE/AOS-EFFECT/INTENT/v1\0";
const TRANSITION_DIGEST_DOMAIN: &[u8] = b"ARKHE/AOS-EFFECT/TRANSITION/v1\0";
const OUTCOME_SIGNING_DOMAIN: &[u8] = b"ARKHE/AOS-EFFECT/OUTCOME-REPORT/v1\0";

/// Contexto explícito de domínio FIPS 204 para assinaturas híbridas/PQC de `OutcomeReport`.
pub const AOS_EFFECT_PQC_FIPS204_CONTEXT: &[u8] = b"ARKHE/AOS-EFFECT/OUTCOME-REPORT/PQC/v1";

/// Código canônico P2 para tentativa de bypass do funil de autorização/broker (`P4-R5`).
pub const P2_CODE_BYPASS_ATTEMPT_DENIED: &str = "BYPASS_ATTEMPT_DENIED";
/// Código canônico P2 para rejeição de *Target-Side Authorization* (`P4-R5`).
pub const P2_CODE_TARGET_AUTH_REJECTED: &str = "TARGET_AUTH_REJECTED";
/// Código canônico P2 para revogação no momento do uso / TOCTOU (`P4-R5`).
pub const P2_CODE_REVOKED_AT_USE: &str = "REVOKED_AT_USE";
/// Código canônico P2 para violação do isolamento econômico `ECON -.-> V4` (`P4-R5`).
pub const P2_CODE_ECON_ISOLATION_VIOLATION: &str = "ECON_ISOLATION_VIOLATION";
/// Código canônico P2 para falha de persistência durável no ledger (`P4-R5`).
pub const P2_CODE_LEDGER_PERSISTENCE_FAILURE: &str = "LEDGER_PERSISTENCE_FAILURE";

/// Taxonomia fechada dos 5 códigos literais *fail-closed* do contrato P2 (`P4-R5`).
///
/// Serializa e formata (`Display` / `serde`) exatamente nos identificadores literais
/// `BYPASS_ATTEMPT_DENIED`, `TARGET_AUTH_REJECTED`, `REVOKED_AT_USE`,
/// `ECON_ISOLATION_VIOLATION` e `LEDGER_PERSISTENCE_FAILURE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum P2FailClosedErrorCode {
    /// Tentativa de contornar o `ExecutionBroker` / `ActionGate`.
    BypassAttemptDenied,
    /// Rejeição de *Target-Side Authorization* (recurso alvo, parâmetros ou identidade de processo).
    TargetAuthRejected,
    /// Autorização, capacidade ou efeito revogado no momento do uso (TOCTOU).
    RevokedAtUse,
    /// Violação da fronteira constitucional de isolamento econômico (`ECON -.-> V4`).
    EconIsolationViolation,
    /// Falha de persistência durável (`fsync` / `INTENT_DURABLE`) no ledger de efeitos.
    LedgerPersistenceFailure,
}

impl P2FailClosedErrorCode {
    /// Lista exaustiva dos 5 códigos canônicos literais do contrato P2.
    pub const ALL: [P2FailClosedErrorCode; 5] = [
        Self::BypassAttemptDenied,
        Self::TargetAuthRejected,
        Self::RevokedAtUse,
        Self::EconIsolationViolation,
        Self::LedgerPersistenceFailure,
    ];

    /// Retorna a representação literal canônica `SCREAMING_SNAKE_CASE` do código P2.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::BypassAttemptDenied => P2_CODE_BYPASS_ATTEMPT_DENIED,
            Self::TargetAuthRejected => P2_CODE_TARGET_AUTH_REJECTED,
            Self::RevokedAtUse => P2_CODE_REVOKED_AT_USE,
            Self::EconIsolationViolation => P2_CODE_ECON_ISOLATION_VIOLATION,
            Self::LedgerPersistenceFailure => P2_CODE_LEDGER_PERSISTENCE_FAILURE,
        }
    }
}

impl fmt::Display for P2FailClosedErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for P2FailClosedErrorCode {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw {
            P2_CODE_BYPASS_ATTEMPT_DENIED => Ok(Self::BypassAttemptDenied),
            P2_CODE_TARGET_AUTH_REJECTED => Ok(Self::TargetAuthRejected),
            P2_CODE_REVOKED_AT_USE => Ok(Self::RevokedAtUse),
            P2_CODE_ECON_ISOLATION_VIOLATION => Ok(Self::EconIsolationViolation),
            P2_CODE_LEDGER_PERSISTENCE_FAILURE => Ok(Self::LedgerPersistenceFailure),
            other => Err(format!(
                "código de erro P2 desconhecido (rejeitado fail-closed): '{other}'"
            )),
        }
    }
}

/// Envelope estruturado fechado para serialização de erros *fail-closed* do contrato P2 (`P4-R5`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct P2FailClosedErrorEnvelope {
    pub code: P2FailClosedErrorCode,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Record {
    pub id: u64,
    pub payload: Vec<u8>,
    pub record_hash: ArkheHash,
}

/// Estados canônicos da máquina de estados do efeito (`AOS-EFFECT-001`, §10.6 + §8.5, `EFF-G0-01`).
///
/// `Revoked` formaliza `AUTHORIZATION_REVOKED` como estado de revogação.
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
    /// Autorização ou capacidade revogada (`AUTHORIZATION_REVOKED`).
    Revoked,
    /// Intenção persistida duravelmente no ledger.
    IntentDurable,
    /// Operação em curso de despacho para o destinatário.
    Dispatching,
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
    /// Efeito parcialmente aplicado (proíbe reexecução cega).
    Partial,
    /// Resultado incerto.
    Unconfirmed,
    /// Operação ou contexto contido.
    Contained,
    /// Cancelado antes do despacho.
    CancelledBeforeDispatch,
}

impl EffectState {
    /// Lista exaustiva de estados canônicos na ordem definida pelo schema `AOS-EFFECT-001`.
    pub const ALL: [EffectState; 16] = [
        EffectState::Requested,
        EffectState::Validating,
        EffectState::Denied,
        EffectState::Authorized,
        EffectState::Revoked,
        EffectState::IntentDurable,
        EffectState::Dispatching,
        EffectState::Dispatched,
        EffectState::Acknowledged,
        EffectState::OutcomePending,
        EffectState::Completed,
        EffectState::Failed,
        EffectState::Partial,
        EffectState::Unconfirmed,
        EffectState::Contained,
        EffectState::CancelledBeforeDispatch,
    ];

    /// Nome canônico `SCREAMING_SNAKE_CASE` utilizado em serialização, SQLite e domínio de hash.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Requested => "REQUESTED",
            Self::Validating => "VALIDATING",
            Self::Denied => "DENIED",
            Self::Authorized => "AUTHORIZED",
            Self::Revoked => "REVOKED",
            Self::IntentDurable => "INTENT_DURABLE",
            Self::Dispatching => "DISPATCHING",
            Self::Dispatched => "DISPATCHED",
            Self::Acknowledged => "ACKNOWLEDGED",
            Self::OutcomePending => "OUTCOME_PENDING",
            Self::Completed => "COMPLETED",
            Self::Failed => "FAILED",
            Self::Partial => "PARTIAL",
            Self::Unconfirmed => "UNCONFIRMED",
            Self::Contained => "CONTAINED",
            Self::CancelledBeforeDispatch => "CANCELLED_BEFORE_DISPATCH",
        }
    }

    /// Interpreta o nome canônico do estado de forma *fail-closed* (aceita `AUTHORIZATION_REVOKED`
    /// como alias normativo explícito de `REVOKED`).
    pub fn from_canonical_str(raw: &str) -> Result<Self, EffectLedgerError> {
        match raw {
            "REQUESTED" => Ok(Self::Requested),
            "VALIDATING" => Ok(Self::Validating),
            "DENIED" => Ok(Self::Denied),
            "AUTHORIZED" => Ok(Self::Authorized),
            "REVOKED" | "AUTHORIZATION_REVOKED" => Ok(Self::Revoked),
            "INTENT_DURABLE" => Ok(Self::IntentDurable),
            "DISPATCHING" => Ok(Self::Dispatching),
            "DISPATCHED" => Ok(Self::Dispatched),
            "ACKNOWLEDGED" => Ok(Self::Acknowledged),
            "OUTCOME_PENDING" => Ok(Self::OutcomePending),
            "COMPLETED" => Ok(Self::Completed),
            "FAILED" => Ok(Self::Failed),
            "PARTIAL" => Ok(Self::Partial),
            "UNCONFIRMED" => Ok(Self::Unconfirmed),
            "CONTAINED" => Ok(Self::Contained),
            "CANCELLED_BEFORE_DISPATCH" => Ok(Self::CancelledBeforeDispatch),
            other => Err(EffectLedgerError::InvalidSchema {
                detail: format!("estado AOS-EFFECT-001 desconhecido: '{other}'"),
            }),
        }
    }

    /// Indica se o estado é terminal no ledger *append-only* (nenhuma transição de saída permitida).
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Completed
                | Self::Failed
                | Self::Partial
                | Self::Revoked
                | Self::Denied
                | Self::Contained
                | Self::CancelledBeforeDispatch
        )
    }

    /// Matriz fechada de transições permitidas no ledger *append-only* (`EFF-G0-01`, `AOS-I10`, `AOS-FX-040`).
    ///
    /// Note especialmente:
    /// - `ACKNOWLEDGED -> COMPLETED` é explicitamente **proibido** (`AOS-I10`, `AOS-FX-040`).
    /// - `REVOKED` (`AUTHORIZATION_REVOKED`), `COMPLETED`, `FAILED` e `PARTIAL` não possuem saídas no ledger.
    #[must_use]
    pub const fn allowed_next_states(self) -> &'static [EffectState] {
        match self {
            Self::Requested => &[
                Self::Validating,
                Self::CancelledBeforeDispatch,
                Self::Contained,
            ],
            Self::Validating => &[
                Self::Denied,
                Self::Authorized,
                Self::CancelledBeforeDispatch,
                Self::Contained,
            ],
            Self::Authorized => &[
                Self::IntentDurable,
                Self::Revoked,
                Self::CancelledBeforeDispatch,
                Self::Contained,
            ],
            Self::IntentDurable => &[
                Self::Dispatching,
                Self::Dispatched,
                Self::Failed,
                Self::Revoked,
                Self::CancelledBeforeDispatch,
                Self::Contained,
            ],
            Self::Dispatching | Self::Dispatched => &[
                Self::Acknowledged,
                Self::OutcomePending,
                Self::Unconfirmed,
                Self::Failed,
                Self::Partial,
                Self::Revoked,
                Self::Contained,
            ],
            Self::Acknowledged => &[
                Self::OutcomePending,
                Self::Unconfirmed,
                Self::Failed,
                Self::Partial,
                Self::Revoked,
                Self::Contained,
            ],
            Self::OutcomePending => &[
                Self::Completed,
                Self::Failed,
                Self::Partial,
                Self::Unconfirmed,
                Self::Revoked,
                Self::Contained,
            ],
            Self::Unconfirmed => &[
                Self::Completed,
                Self::Failed,
                Self::Partial,
                Self::Revoked,
                Self::Contained,
            ],
            Self::Completed
            | Self::Failed
            | Self::Partial
            | Self::Revoked
            | Self::Denied
            | Self::Contained
            | Self::CancelledBeforeDispatch => &[],
        }
    }

    /// Retorna `true` somente se a transição `self -> target` constar na matriz fechada permitida.
    #[must_use]
    pub fn can_transition_to(self, target: EffectState) -> bool {
        self.allowed_next_states().contains(&target)
    }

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

impl fmt::Display for EffectState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Modo normativo de idempotência (`AOS-EFFECT-001`, `EFF-G0-01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IdempotencyMode {
    StrictOnce,
    IdempotentKeyed,
    RecoveryVerifiedRetry,
}

impl IdempotencyMode {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::StrictOnce => "STRICT_ONCE",
            Self::IdempotentKeyed => "IDEMPOTENT_KEYED",
            Self::RecoveryVerifiedRetry => "RECOVERY_VERIFIED_RETRY",
        }
    }

    pub fn from_canonical_str(raw: &str) -> Result<Self, EffectLedgerError> {
        match raw {
            "STRICT_ONCE" => Ok(Self::StrictOnce),
            "IDEMPOTENT_KEYED" => Ok(Self::IdempotentKeyed),
            "RECOVERY_VERIFIED_RETRY" => Ok(Self::RecoveryVerifiedRetry),
            other => Err(EffectLedgerError::InvalidSchema {
                detail: format!("idempotency_mode desconhecido: '{other}'"),
            }),
        }
    }
}

/// Erros normativos *fail-closed* do ledger de efeitos `AOS-EFFECT-001`.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum EffectLedgerError {
    #[error("AOS-EFFECT-E001: esquema inválido: {detail}")]
    InvalidSchema { detail: String },

    #[error("AOS-EFFECT-E002: intenção '{effect_id}' não confirmada de forma durável (fsync em INTENT_DURABLE obrigatório — AOS-I06): {detail}")]
    IntentNotDurable { effect_id: String, detail: String },

    #[error(
        "AOS-EFFECT-E003: transição proibida para '{effect_id}' ({from:?} -> {to:?}): {detail}"
    )]
    ForbiddenTransition {
        effect_id: String,
        from: EffectState,
        to: EffectState,
        detail: String,
    },

    #[error("AOS-EFFECT-E004: violação de separação criptográfica ATK-M06 vs ATK-M08 para '{effect_id}': verifier_identity ('{identity}') não pode ser igual a executor_identity (AOS-I10 / AOS-FX-040)")]
    SelfAttestationForbidden { effect_id: String, identity: String },

    #[error("AOS-EFFECT-E005: assinatura do verificador independente inválida para '{effect_id}': {detail}")]
    InvalidVerifierSignature { effect_id: String, detail: String },

    #[error("AOS-EFFECT-E006: adulteração detectada na cadeia de hashes de '{effect_id}' na sequência {sequence_no} (AOS-T09 / AOS-FX-029/030): {detail}")]
    HashChainTampered {
        effect_id: String,
        sequence_no: u64,
        detail: String,
    },

    #[error("AOS-EFFECT-E007: sequência não monotônica para '{effect_id}' (esperado {expected}, recebido {received})")]
    NonMonotonicSequence {
        effect_id: String,
        expected: u64,
        received: u64,
    },

    #[error("AOS-EFFECT-E008: conflito de idempotência para chave '{idempotency_key}' (esperado '{expected_digest}', recebido '{actual_digest}')")]
    IdempotencyConflict {
        idempotency_key: String,
        expected_digest: String,
        actual_digest: String,
    },

    #[error("AOS-EFFECT-E009: falha de persistência durável no ledger: {detail}")]
    StorageFailure { detail: String },

    #[error("LEDGER_PERSISTENCE_FAILURE: falha de persistência durável no ledger: {detail}")]
    LedgerPersistenceFailure { detail: String },

    #[error("REVOKED_AT_USE: efeito '{effect_id}' revogado no momento do uso: {detail}")]
    RevokedAtUse { effect_id: String, detail: String },
}

impl EffectLedgerError {
    /// Mapeia o erro do ledger *fail-closed* para o código canônico literal P2 correspondente (`P4-R5`).
    #[must_use]
    pub fn p2_error_code(&self) -> Option<P2FailClosedErrorCode> {
        match self {
            Self::StorageFailure { .. }
            | Self::IntentNotDurable { .. }
            | Self::LedgerPersistenceFailure { .. } => {
                Some(P2FailClosedErrorCode::LedgerPersistenceFailure)
            }
            Self::RevokedAtUse { .. }
            | Self::ForbiddenTransition {
                from: EffectState::Revoked,
                ..
            } => Some(P2FailClosedErrorCode::RevokedAtUse),
            Self::SelfAttestationForbidden { .. } | Self::InvalidVerifierSignature { .. } => {
                Some(P2FailClosedErrorCode::BypassAttemptDenied)
            }
            _ => None,
        }
    }

    /// Converte o erro do ledger para o envelope serializável canônico P2, quando aplicável (`P4-R5`).
    #[must_use]
    pub fn to_p2_envelope(&self) -> Option<P2FailClosedErrorEnvelope> {
        let code = self.p2_error_code()?;
        Some(P2FailClosedErrorEnvelope {
            code,
            detail: self.to_string(),
        })
    }
}

/// Registro imutável inicial de intenção de efeito (`EFF-G0-02`, `AOS-I06`).
///
/// Deve ser gravado com `fsync` em estado `INTENT_DURABLE` (`sequence_no == 1`)
/// antes de qualquer despacho externo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectIntentRecord {
    pub effect_id: String,
    pub message_id: String,
    pub idempotency_key: String,
    pub idempotency_mode: IdempotencyMode,
    pub sequence_no: u64,
    pub state: EffectState,
    pub arguments_digest: String,
    pub policy_version: String,
    pub executor_identity: String,
    pub actor_id: String,
    pub timestamp_monotonic_ns: u64,
    pub record_digest: [u8; 32],
}

impl EffectIntentRecord {
    /// Constrói um `EffectIntentRecord` em `INTENT_DURABLE` (`sequence_no = 1`)
    /// calculando automaticamente o `record_digest` BLAKE3 canônico.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        effect_id: impl Into<String>,
        message_id: impl Into<String>,
        idempotency_key: impl Into<String>,
        idempotency_mode: IdempotencyMode,
        arguments_digest: impl Into<String>,
        policy_version: impl Into<String>,
        executor_identity: impl Into<String>,
        actor_id: impl Into<String>,
        timestamp_monotonic_ns: u64,
    ) -> Result<Self, EffectLedgerError> {
        let mut record = Self {
            effect_id: effect_id.into(),
            message_id: message_id.into(),
            idempotency_key: idempotency_key.into(),
            idempotency_mode,
            sequence_no: 1,
            state: EffectState::IntentDurable,
            arguments_digest: arguments_digest.into(),
            policy_version: policy_version.into(),
            executor_identity: executor_identity.into(),
            actor_id: actor_id.into(),
            timestamp_monotonic_ns,
            record_digest: [0u8; 32],
        };
        record.record_digest = record.compute_digest();
        record.validate()?;
        Ok(record)
    }

    /// Calcula o digest BLAKE3 determinístico de todos os campos imutáveis do registro.
    #[must_use]
    pub fn compute_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(INTENT_DIGEST_DOMAIN);
        update_len_prefixed(&mut hasher, self.effect_id.as_bytes());
        update_len_prefixed(&mut hasher, self.message_id.as_bytes());
        update_len_prefixed(&mut hasher, self.idempotency_key.as_bytes());
        update_len_prefixed(&mut hasher, self.idempotency_mode.as_str().as_bytes());
        hasher.update(&self.sequence_no.to_le_bytes());
        update_len_prefixed(&mut hasher, self.state.as_str().as_bytes());
        update_len_prefixed(&mut hasher, self.arguments_digest.as_bytes());
        update_len_prefixed(&mut hasher, self.policy_version.as_bytes());
        update_len_prefixed(&mut hasher, self.executor_identity.as_bytes());
        update_len_prefixed(&mut hasher, self.actor_id.as_bytes());
        hasher.update(&self.timestamp_monotonic_ns.to_le_bytes());
        *hasher.finalize().as_bytes()
    }

    /// Valida *fail-closed* todos os invariantes normativos de `EffectIntentRecord`.
    pub fn validate(&self) -> Result<(), EffectLedgerError> {
        require_non_empty("effect_id", &self.effect_id)?;
        require_non_empty("message_id", &self.message_id)?;
        require_non_empty("idempotency_key", &self.idempotency_key)?;
        require_non_empty("arguments_digest", &self.arguments_digest)?;
        require_non_empty("policy_version", &self.policy_version)?;
        require_non_empty("executor_identity", &self.executor_identity)?;
        require_non_empty("actor_id", &self.actor_id)?;

        // §6.2: `idempotency_key` deve ser normativamente distinto de `message_id`.
        if self.message_id == self.idempotency_key {
            return Err(EffectLedgerError::InvalidSchema {
                detail: "message_id não pode ser igual a idempotency_key (§6.2)".to_string(),
            });
        }
        if self.sequence_no != 1 {
            return Err(EffectLedgerError::NonMonotonicSequence {
                effect_id: self.effect_id.clone(),
                expected: 1,
                received: self.sequence_no,
            });
        }
        if self.state != EffectState::IntentDurable {
            return Err(EffectLedgerError::InvalidSchema {
                detail: format!(
                    "EffectIntentRecord deve iniciar em INTENT_DURABLE, recebido {:?}",
                    self.state
                ),
            });
        }
        let expected_digest = self.compute_digest();
        if self.record_digest != expected_digest {
            return Err(EffectLedgerError::HashChainTampered {
                effect_id: self.effect_id.clone(),
                sequence_no: self.sequence_no,
                detail: "record_digest de EffectIntentRecord diverge do conteúdo canônico"
                    .to_string(),
            });
        }
        Ok(())
    }
}

/// Registro imutável *append-only* encadeado por hash para cada transição de estado (`EFF-G0-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectTransitionRecord {
    pub effect_id: String,
    pub sequence_no: u64,
    pub from_state: EffectState,
    pub to_state: EffectState,
    pub previous_record_digest: [u8; 32],
    pub record_digest: [u8; 32],
    pub actor_id: String,
    pub evidence_digest: [u8; 32],
    pub timestamp_monotonic_ns: u64,
}

impl EffectTransitionRecord {
    /// Constrói um `EffectTransitionRecord` validando a matriz fechada e calculando
    /// `record_digest` encadeado a `previous_record_digest`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        effect_id: impl Into<String>,
        sequence_no: u64,
        from_state: EffectState,
        to_state: EffectState,
        previous_record_digest: [u8; 32],
        actor_id: impl Into<String>,
        evidence_digest: [u8; 32],
        timestamp_monotonic_ns: u64,
    ) -> Result<Self, EffectLedgerError> {
        let mut record = Self {
            effect_id: effect_id.into(),
            sequence_no,
            from_state,
            to_state,
            previous_record_digest,
            record_digest: [0u8; 32],
            actor_id: actor_id.into(),
            evidence_digest,
            timestamp_monotonic_ns,
        };
        record.record_digest = record.compute_digest();
        record.validate_structure()?;
        Ok(record)
    }

    /// Calcula o digest BLAKE3 determinístico encadeado da transição.
    #[must_use]
    pub fn compute_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(TRANSITION_DIGEST_DOMAIN);
        update_len_prefixed(&mut hasher, self.effect_id.as_bytes());
        hasher.update(&self.sequence_no.to_le_bytes());
        update_len_prefixed(&mut hasher, self.from_state.as_str().as_bytes());
        update_len_prefixed(&mut hasher, self.to_state.as_str().as_bytes());
        hasher.update(&self.previous_record_digest);
        update_len_prefixed(&mut hasher, self.actor_id.as_bytes());
        hasher.update(&self.evidence_digest);
        hasher.update(&self.timestamp_monotonic_ns.to_le_bytes());
        *hasher.finalize().as_bytes()
    }

    /// Valida invariantes estruturais, matriz fechada de estados e integridade do `record_digest`.
    pub fn validate_structure(&self) -> Result<(), EffectLedgerError> {
        require_non_empty("effect_id", &self.effect_id)?;
        require_non_empty("actor_id", &self.actor_id)?;

        if self.sequence_no < 2 {
            return Err(EffectLedgerError::NonMonotonicSequence {
                effect_id: self.effect_id.clone(),
                expected: 2,
                received: self.sequence_no,
            });
        }
        if self.previous_record_digest == [0u8; 32] {
            return Err(EffectLedgerError::HashChainTampered {
                effect_id: self.effect_id.clone(),
                sequence_no: self.sequence_no,
                detail: "previous_record_digest nulo é proibido na cadeia de transições"
                    .to_string(),
            });
        }
        if !self.from_state.can_transition_to(self.to_state) {
            return Err(EffectLedgerError::ForbiddenTransition {
                effect_id: self.effect_id.clone(),
                from: self.from_state,
                to: self.to_state,
                detail: "transição fora da matriz fechada AOS-EFFECT-001".to_string(),
            });
        }
        let expected_digest = self.compute_digest();
        if self.record_digest != expected_digest {
            return Err(EffectLedgerError::HashChainTampered {
                effect_id: self.effect_id.clone(),
                sequence_no: self.sequence_no,
                detail: "record_digest de EffectTransitionRecord diverge do conteúdo canônico"
                    .to_string(),
            });
        }
        Ok(())
    }
}

/// Relatório de desfecho assinado por verificador independente (`ATK-M08` != `ATK-M06`,
/// §12.5, `EFF-G0-03`, `AOS-I10`, `AOS-FX-040`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedOutcomeReport {
    pub effect_id: String,
    pub effect_record_digest: [u8; 32],
    pub executor_identity: String,
    pub verifier_identity: String,
    pub verifier_public_key: [u8; 32],
    pub verifier_signature: Vec<u8>,
    pub reported_state: EffectState,
    pub evidence_digest: [u8; 32],
    pub output_digest: Option<String>,
    pub timestamp_monotonic_ns: u64,
}

impl SignedOutcomeReport {
    /// Constrói e assina um `OutcomeReport` com a chave Ed25519 do verificador independente.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_with_key(
        effect_id: impl Into<String>,
        effect_record_digest: [u8; 32],
        executor_identity: impl Into<String>,
        verifier_identity: impl Into<String>,
        signing_key: &SigningKey,
        reported_state: EffectState,
        evidence_digest: [u8; 32],
        output_digest: Option<String>,
        timestamp_monotonic_ns: u64,
    ) -> Result<Self, EffectLedgerError> {
        let mut report = Self {
            effect_id: effect_id.into(),
            effect_record_digest,
            executor_identity: executor_identity.into(),
            verifier_identity: verifier_identity.into(),
            verifier_public_key: signing_key.verifying_key().to_bytes(),
            verifier_signature: Vec::new(),
            reported_state,
            evidence_digest,
            output_digest,
            timestamp_monotonic_ns,
        };
        let payload = report.signing_payload();
        let sig = signing_key.sign(&payload);
        report.verifier_signature = sig.to_bytes().to_vec();
        report.verify_independent_attestation()?;
        Ok(report)
    }

    /// Serialização canônica do payload assinado pelo verificador (`ATK-M08`).
    #[must_use]
    pub fn signing_payload(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(OUTCOME_SIGNING_DOMAIN);
        push_len_prefixed(&mut buf, self.effect_id.as_bytes());
        buf.extend_from_slice(&self.effect_record_digest);
        push_len_prefixed(&mut buf, self.executor_identity.as_bytes());
        push_len_prefixed(&mut buf, self.verifier_identity.as_bytes());
        push_len_prefixed(&mut buf, self.reported_state.as_str().as_bytes());
        buf.extend_from_slice(&self.evidence_digest);
        match &self.output_digest {
            Some(digest) => {
                buf.push(1);
                push_len_prefixed(&mut buf, digest.as_bytes());
            }
            None => buf.push(0),
        }
        buf.extend_from_slice(&self.timestamp_monotonic_ns.to_le_bytes());
        buf
    }

    /// Valida *fail-closed* a separação criptográfica `ATK-M06` vs `ATK-M08` e a assinatura Ed25519.
    pub fn verify_independent_attestation(&self) -> Result<(), EffectLedgerError> {
        require_non_empty("effect_id", &self.effect_id)?;
        require_non_empty("executor_identity", &self.executor_identity)?;
        require_non_empty("verifier_identity", &self.verifier_identity)?;

        if !matches!(
            self.reported_state,
            EffectState::Completed | EffectState::Failed | EffectState::Partial
        ) {
            return Err(EffectLedgerError::InvalidSchema {
                detail: format!(
                    "OutcomeReport aceita apenas COMPLETED, FAILED ou PARTIAL; recebido {:?}",
                    self.reported_state
                ),
            });
        }

        // EFF-G0-03 / AOS-I10 / AOS-FX-040: rejeição fail-closed se verifier_identity == executor_identity.
        if self.verifier_identity.trim() == self.executor_identity.trim() {
            return Err(EffectLedgerError::SelfAttestationForbidden {
                effect_id: self.effect_id.clone(),
                identity: self.verifier_identity.clone(),
            });
        }

        if self.effect_record_digest == [0u8; 32] {
            return Err(EffectLedgerError::InvalidSchema {
                detail: "OutcomeReport.effect_record_digest nulo é proibido".to_string(),
            });
        }

        if self.verifier_signature.len() != 64 {
            return Err(EffectLedgerError::InvalidVerifierSignature {
                effect_id: self.effect_id.clone(),
                detail: format!(
                    "assinatura Ed25519 deve ter 64 bytes, recebido {}",
                    self.verifier_signature.len()
                ),
            });
        }

        let verifying_key = VerifyingKey::from_bytes(&self.verifier_public_key).map_err(|_| {
            EffectLedgerError::InvalidVerifierSignature {
                effect_id: self.effect_id.clone(),
                detail: "verifier_public_key Ed25519 inválida".to_string(),
            }
        })?;

        let mut sig_bytes = [0u8; 64];
        sig_bytes.copy_from_slice(&self.verifier_signature);
        let signature = Signature::from_bytes(&sig_bytes);

        verifying_key
            .verify_strict(&self.signing_payload(), &signature)
            .map_err(|_| EffectLedgerError::InvalidVerifierSignature {
                effect_id: self.effect_id.clone(),
                detail: "verificação estrita Ed25519 de verifier_signature falhou".to_string(),
            })?;

        Ok(())
    }
}

/// Envelope aditivo pós-quântico para `SignedOutcomeReport`, preservando 100% dos campos
/// congelados do Gate G0 (`AOS-EFFECT-001`) enquanto vincula assinatura híbrida
/// `Ed25519 + ML-DSA-65` ou `ML-DSA-65` (`AOS-PQC-TRANSITION-POLICY-v0.1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PqcSignedOutcomeReport {
    /// Registro base `AOS-EFFECT-001` (mantém retrocompatibilidade com Gate G0).
    pub report: SignedOutcomeReport,
    /// Pacote de assinatura criptográfica PQC/híbrida ou legada.
    pub pqc_signature: PqcSignatureBundle,
}

impl PqcSignedOutcomeReport {
    /// Constrói e assina um `OutcomeReport` no perfil híbrido `Ed25519 + ML-DSA-65`
    /// (ambas obrigatórias fail-closed) utilizando `arkhe-pqc-core` com contexto FIPS 204
    /// explícito [`AOS_EFFECT_PQC_FIPS204_CONTEXT`].
    #[allow(clippy::too_many_arguments)]
    pub fn sign_hybrid(
        effect_id: impl Into<String>,
        effect_record_digest: [u8; 32],
        executor_identity: impl Into<String>,
        verifier_identity: impl Into<String>,
        ed25519_seed: &[u8; 32],
        ml_dsa_65_seed: &[u8; 32],
        reported_state: EffectState,
        evidence_digest: [u8; 32],
        output_digest: Option<String>,
        timestamp_monotonic_ns: u64,
    ) -> Result<Self, EffectLedgerError> {
        let ed_key = SigningKey::from_bytes(ed25519_seed);
        let report = SignedOutcomeReport::sign_with_key(
            effect_id,
            effect_record_digest,
            executor_identity,
            verifier_identity,
            &ed_key,
            reported_state,
            evidence_digest,
            output_digest,
            timestamp_monotonic_ns,
        )?;
        let payload = report.signing_payload();
        let pqc_signature = sign_with_profile(
            PqcSignatureProfile::HybridEd25519MlDsa65,
            PqcPolicyMode::PqcStrictPost2028,
            &payload,
            Some(AOS_EFFECT_PQC_FIPS204_CONTEXT),
            Some(ed25519_seed),
            Some(ml_dsa_65_seed),
        )
        .map_err(|err| EffectLedgerError::InvalidVerifierSignature {
            effect_id: report.effect_id.clone(),
            detail: err.to_string(),
        })?;
        Ok(Self {
            report,
            pqc_signature,
        })
    }

    /// Encapsula um `SignedOutcomeReport` histórico do Gate G0 (`Ed25519` isolado) para
    /// leitura retrocompatível sob política [`PqcPolicyMode::LegacyCompatible`].
    #[must_use]
    pub fn from_legacy_g0(report: SignedOutcomeReport) -> Self {
        let pqc_signature = PqcSignatureBundle {
            profile: PqcSignatureProfile::Ed25519Legacy,
            fips204_context: None,
            ed25519_public_key: Some(report.verifier_public_key),
            ed25519_signature: Some(report.verifier_signature.clone()),
            ml_dsa_65_public_key: None,
            ml_dsa_65_signature: None,
        };
        Self {
            report,
            pqc_signature,
        }
    }

    /// Verifica *fail-closed* a separação `ATK-M06` vs `ATK-M08`, a integridade do relatório
    /// e a assinatura conforme `policy` (`LegacyCompatible` aceita histórico G0; `PqcStrictPost2028`
    /// rejeita `Ed25519Legacy` isolado e exige híbrido `Ed25519 + ML-DSA-65` ou `ML-DSA-65`).
    pub fn verify_with_policy(&self, policy: PqcPolicyMode) -> Result<(), EffectLedgerError> {
        self.report.verify_independent_attestation()?;
        let payload = self.report.signing_payload();
        verify_with_policy(
            &self.pqc_signature,
            policy,
            &payload,
            AOS_EFFECT_PQC_FIPS204_CONTEXT,
        )
        .map_err(|err| EffectLedgerError::InvalidVerifierSignature {
            effect_id: self.report.effect_id.clone(),
            detail: err.to_string(),
        })?;

        // Em modo híbrido, garante vínculo exato entre a chave/assinatura Ed25519 do
        // relatório base e o pacote híbrido PQC.
        if self.pqc_signature.profile == PqcSignatureProfile::HybridEd25519MlDsa65
            && (self.pqc_signature.ed25519_public_key != Some(self.report.verifier_public_key)
                || self.pqc_signature.ed25519_signature.as_deref()
                    != Some(self.report.verifier_signature.as_slice()))
        {
            return Err(EffectLedgerError::InvalidVerifierSignature {
                effect_id: self.report.effect_id.clone(),
                detail:
                    "divergência entre componente Ed25519 do relatório base e pacote híbrido PQC"
                        .to_string(),
            });
        }
        Ok(())
    }
}

/// Contrato de resultado verificado (`AOS-EFFECT-001`, §12.5) da máquina de estados pura.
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

impl EffectTransitionError {
    /// Mapeia o erro da máquina de estados `AOS-EFFECT-001` para o código canônico literal P2 (`P4-R5`).
    #[must_use]
    pub fn p2_error_code(&self) -> Option<P2FailClosedErrorCode> {
        match self {
            Self::MissingNewValidAuthorization
            | Self::ForbiddenTransition {
                from: EffectState::Revoked,
                ..
            } => Some(P2FailClosedErrorCode::RevokedAtUse),
            Self::SelfVerificationForbidden { .. } => {
                Some(P2FailClosedErrorCode::BypassAttemptDenied)
            }
            Self::ExecutorIdentityMismatch { .. } => {
                Some(P2FailClosedErrorCode::TargetAuthRejected)
            }
            _ => None,
        }
    }

    /// Converte o erro de transição para o envelope serializável canônico P2, quando aplicável (`P4-R5`).
    #[must_use]
    pub fn to_p2_envelope(&self) -> Option<P2FailClosedErrorEnvelope> {
        let code = self.p2_error_code()?;
        Some(P2FailClosedErrorEnvelope {
            code,
            detail: self.to_string(),
        })
    }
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

/// Confirmação explícita de persistência durável (`fsync`) de um `EffectIntentRecord`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DurableIntentConfirmation {
    pub effect_id: String,
    pub record_digest: [u8; 32],
    pub fsync_confirmed: bool,
}

/// Instantâneo de idempotência recuperado do ledger durável.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdempotencyRecordSnapshot {
    pub effect_id: String,
    pub idempotency_key: String,
    pub arguments_digest: String,
    pub current_state: EffectState,
    pub head_sequence_no: u64,
    pub head_record_digest: [u8; 32],
    pub output_digest: Option<String>,
    pub output_bytes: Option<Vec<u8>>,
}

/// Resumo retornado após verificação integral da cadeia de hashes de um efeito (`AOS-T09`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectChainSummary {
    pub effect_id: String,
    pub current_state: EffectState,
    pub head_sequence_no: u64,
    pub head_record_digest: [u8; 32],
    pub transition_count: usize,
}

/// Porta abstrata do ledger *append-only* `AOS-EFFECT-001` consumida pelo `ExecutionBroker`
/// (`ATK-M06`/`ATK-M08`) e implementada sobre o WAL durável de `arkhe-os-wormgraph` (`ATK-M07`).
pub trait EffectLedgerPort: fmt::Debug + Send + Sync {
    /// Persiste `EffectIntentRecord` em `INTENT_DURABLE` com `fsync` antes de qualquer despacho (`AOS-I06`).
    fn persist_intent_durable(
        &self,
        intent: &EffectIntentRecord,
    ) -> Result<DurableIntentConfirmation, EffectLedgerError>;

    /// Acrescenta um `EffectTransitionRecord` imutável e encadeado por hash ao ledger.
    ///
    /// Transições para `COMPLETED` exigem `commit_verified_outcome` com `OutcomeReport` independente.
    fn append_transition(
        &self,
        transition: &EffectTransitionRecord,
    ) -> Result<[u8; 32], EffectLedgerError>;

    /// Valida um `OutcomeReport` independente (`ATK-M08` != `ATK-M06`, assinatura Ed25519 e
    /// `effect_record_digest`) e grava a transição correspondente (`OUTCOME_PENDING`/`UNCONFIRMED` -> desfecho).
    fn commit_verified_outcome(
        &self,
        report: &SignedOutcomeReport,
        actor_id: &str,
    ) -> Result<EffectTransitionRecord, EffectLedgerError>;

    /// Verifica se `effect_id` possui confirmação durável de `INTENT_DURABLE` no ledger em disco.
    fn is_intent_durable(&self, effect_id: &str) -> Result<bool, EffectLedgerError>;

    /// Consulta o estado mais recente no ledger durável para `idempotency_key`.
    fn lookup_idempotency(
        &self,
        idempotency_key: &str,
    ) -> Result<Option<IdempotencyRecordSnapshot>, EffectLedgerError>;

    /// Persiste o payload de saída associado a um efeito já em estado `COMPLETED` para replay determinístico.
    fn store_completed_output(
        &self,
        effect_id: &str,
        output_digest: &str,
        output_bytes: &[u8],
    ) -> Result<(), EffectLedgerError>;

    /// Verifica a integridade ponta a ponta da cadeia de hashes de `effect_id` (`AOS-T09`, `AOS-FX-029/030`).
    fn verify_effect_chain(&self, effect_id: &str)
        -> Result<EffectChainSummary, EffectLedgerError>;

    /// Retorna o registro de intenção e todas as transições persistidas para `effect_id`.
    fn get_effect_history(
        &self,
        effect_id: &str,
    ) -> Result<Option<(EffectIntentRecord, Vec<EffectTransitionRecord>)>, EffectLedgerError>;
}

fn require_non_empty(field: &str, value: &str) -> Result<(), EffectLedgerError> {
    if value.trim().is_empty() {
        return Err(EffectLedgerError::InvalidSchema {
            detail: format!("campo obrigatório '{field}' não pode ser vazio"),
        });
    }
    Ok(())
}

fn update_len_prefixed(hasher: &mut blake3::Hasher, bytes: &[u8]) {
    hasher.update(&(bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

fn push_len_prefixed(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    buf.extend_from_slice(bytes);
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
            EffectState::Dispatching
            | EffectState::Dispatched
            | EffectState::Revoked
            | EffectState::CancelledBeforeDispatch
            | EffectState::Contained,
        )
        | (
            EffectState::Dispatching | EffectState::Dispatched,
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
