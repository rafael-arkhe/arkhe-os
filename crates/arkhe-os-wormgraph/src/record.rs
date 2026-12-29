use std::fmt;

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

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Record {
    pub id: u64,
    pub payload: Vec<u8>,
    pub record_hash: ArkheHash,
}

/// Estados normativos fechados da máquina de estados `AOS-EFFECT-001` (§10.6 + §8.5, `EFF-G0-01`).
///
/// `Revoked` formaliza `AUTHORIZATION_REVOKED` como estado terminal absoluto.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EffectState {
    IntentDurable,
    Dispatching,
    Acknowledged,
    OutcomePending,
    Unconfirmed,
    Completed,
    Failed,
    Partial,
    Revoked,
}

impl EffectState {
    /// Nome canônico `SCREAMING_SNAKE_CASE` utilizado em serialização, SQLite e domínio de hash.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IntentDurable => "INTENT_DURABLE",
            Self::Dispatching => "DISPATCHING",
            Self::Acknowledged => "ACKNOWLEDGED",
            Self::OutcomePending => "OUTCOME_PENDING",
            Self::Unconfirmed => "UNCONFIRMED",
            Self::Completed => "COMPLETED",
            Self::Failed => "FAILED",
            Self::Partial => "PARTIAL",
            Self::Revoked => "REVOKED",
        }
    }

    /// Interpreta o nome canônico do estado de forma *fail-closed* (aceita `AUTHORIZATION_REVOKED`
    /// como alias normativo explícito de `REVOKED`).
    pub fn from_canonical_str(raw: &str) -> Result<Self, EffectLedgerError> {
        match raw {
            "INTENT_DURABLE" => Ok(Self::IntentDurable),
            "DISPATCHING" => Ok(Self::Dispatching),
            "ACKNOWLEDGED" => Ok(Self::Acknowledged),
            "OUTCOME_PENDING" => Ok(Self::OutcomePending),
            "UNCONFIRMED" => Ok(Self::Unconfirmed),
            "COMPLETED" => Ok(Self::Completed),
            "FAILED" => Ok(Self::Failed),
            "PARTIAL" => Ok(Self::Partial),
            "REVOKED" | "AUTHORIZATION_REVOKED" => Ok(Self::Revoked),
            other => Err(EffectLedgerError::InvalidSchema {
                detail: format!("estado AOS-EFFECT-001 desconhecido: '{other}'"),
            }),
        }
    }

    /// Indica se o estado é terminal (nenhuma transição de saída permitida).
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Completed | Self::Failed | Self::Partial | Self::Revoked
        )
    }

    /// Matriz fechada de transições permitidas (`EFF-G0-01`, `AOS-I10`, `AOS-FX-040`).
    ///
    /// Note especialmente:
    /// - `ACKNOWLEDGED -> COMPLETED` é explicitamente **proibido** (`AOS-I10`, `AOS-FX-040`).
    /// - `REVOKED` (`AUTHORIZATION_REVOKED`), `COMPLETED`, `FAILED` e `PARTIAL` não possuem saídas.
    #[must_use]
    pub const fn allowed_next_states(self) -> &'static [EffectState] {
        match self {
            Self::IntentDurable => &[Self::Dispatching, Self::Failed, Self::Revoked],
            Self::Dispatching => &[
                Self::Acknowledged,
                Self::OutcomePending,
                Self::Unconfirmed,
                Self::Failed,
                Self::Partial,
                Self::Revoked,
            ],
            Self::Acknowledged => &[
                Self::OutcomePending,
                Self::Unconfirmed,
                Self::Failed,
                Self::Partial,
                Self::Revoked,
            ],
            Self::OutcomePending => &[
                Self::Completed,
                Self::Failed,
                Self::Partial,
                Self::Unconfirmed,
                Self::Revoked,
            ],
            Self::Unconfirmed => &[Self::Completed, Self::Failed, Self::Partial, Self::Revoked],
            Self::Completed | Self::Failed | Self::Partial | Self::Revoked => &[],
        }
    }

    /// Retorna `true` somente se a transição `self -> target` constar na matriz fechada permitida.
    #[must_use]
    pub fn can_transition_to(self, target: EffectState) -> bool {
        self.allowed_next_states().contains(&target)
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
pub struct OutcomeReport {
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

impl OutcomeReport {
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
        report: &OutcomeReport,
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
