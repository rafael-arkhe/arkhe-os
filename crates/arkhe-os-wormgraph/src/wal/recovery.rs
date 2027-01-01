use std::fmt;
use std::fs::OpenOptions;
use std::io::{BufReader, Seek};
use std::path::Path;

use arkhe_os_core::pqc::{
    sign_with_profile, verify_with_policy, PqcPolicyMode, PqcSignatureBundle, PqcSignatureProfile,
};
use ed25519_dalek::{Signature as EdSignature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use tracing::{error, warn};

use super::entry::WalEntry;

/// Versão normativa fixa do contrato `AOS-RECOVERY-001`.
pub const AOS_RECOVERY_CONTRACT_VERSION: &str = "0.1.0-rc1";

const GENESIS_DOMAIN: &[u8] = b"ARKHE/AOS-RECOVERY/GENESIS/v1\0";
const ENTRY_DOMAIN: &[u8] = b"ARKHE/AOS-RECOVERY/ENTRY/v1\0";
const SIGNATURE_DOMAIN: &[u8] = b"AOS-RECOVERY-001/v0.1.0-rc1\0";

/// Contexto explícito de domínio FIPS 204 para assinaturas híbridas/PQC de artefatos `AOS-RECOVERY-001`.
pub const AOS_RECOVERY_PQC_FIPS204_CONTEXT: &[u8] = b"ARKHE/AOS-RECOVERY/v1/PQC";

/// Domínio obrigatório de idempotência para `DispatchRequest` e `EffectIntentRecord`
/// (`REC-G0-03`, `AOS-I12`, `AOS-T10`, `AOS-FX-039`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IdempotencyMode {
    /// Nunca pode ser reexecutado automaticamente após crash pós-`DISPATCHED`.
    NonIdempotent,
    /// Só pode ser retentado preservando exatamente a mesma `idempotency_key`.
    IdempotentWithKey,
    /// Consulta somente leitura segura para reexecução determinística.
    ReadOnlyQuery,
}

/// Matriz fechada de estados operacionais do Arkhe-OS (`§13.2`, `REC-G0-02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OsSystemState {
    BootBlocked,
    Recovery,
    Operational,
    Degraded,
    Containment,
    Halted,
}

/// Estado de ciclo de vida de um efeito persistido no ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EffectStatus {
    Intended,
    Dispatched,
    Unconfirmed,
    Completed,
    Failed,
    Partial,
}

/// Ação determinística produzida pela reconciliação pós-crash de um efeito.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReconciliationAction {
    MarkUnconfirmedAndEscalate,
    RetryWithPreservedKey,
    SafeReexecuteReadOnly,
    NoOpAlreadyFinal,
}

/// Requisição formal de despacho com domínio obrigatório de `idempotency_mode` (`REC-G0-03`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DispatchRequest {
    pub contract_version: String,
    pub effect_id: String,
    pub idempotency_mode: IdempotencyMode,
    pub idempotency_key: Option<String>,
    pub payload_digest: String,
    pub critical: bool,
}

impl DispatchRequest {
    /// Valida as regras normativas do `DispatchRequest` em modo fail-closed.
    pub fn validate(&self) -> Result<(), RecoveryError> {
        if self.contract_version != AOS_RECOVERY_CONTRACT_VERSION {
            return Err(RecoveryError::InvalidContractVersion {
                expected: AOS_RECOVERY_CONTRACT_VERSION.to_string(),
                observed: self.contract_version.clone(),
            });
        }
        if self.effect_id.trim().is_empty() {
            return Err(RecoveryError::InvalidDispatchRequest {
                reason: "effect_id não pode ser vazio".to_string(),
            });
        }
        if self.idempotency_mode == IdempotencyMode::IdempotentWithKey {
            match &self.idempotency_key {
                Some(key) if !key.trim().is_empty() => {}
                _ => {
                    return Err(RecoveryError::MissingIdempotencyKey {
                        effect_id: self.effect_id.clone(),
                    });
                }
            }
        }
        Ok(())
    }
}

/// Registro persistido de intenção/despacho de efeito no ledger (`REC-G0-03`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectIntentRecord {
    pub contract_version: String,
    pub effect_id: String,
    pub idempotency_mode: IdempotencyMode,
    pub idempotency_key: Option<String>,
    pub status: EffectStatus,
    pub critical: bool,
    pub dispatched_at_seq: Option<u64>,
}

/// Checklist explícito obrigatório para saída `RECOVERY -> OPERATIONAL` (`§13.2`, `REC-G0-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryExitChecklist {
    pub ledger_integrity_verified: bool,
    pub unclassified_critical_effects: usize,
    pub monotonic_anchor_valid: bool,
    pub kill_switch_inactive: bool,
}

impl RecoveryExitChecklist {
    /// Verifica se todos os critérios obrigatórios de saída `RECOVERY -> OPERATIONAL` foram cumpridos.
    pub fn validate(&self) -> Result<(), RecoveryError> {
        if !self.ledger_integrity_verified {
            return Err(RecoveryError::ExitChecklistFailed {
                reason: "integridade do ledger não verificada".to_string(),
            });
        }
        if self.unclassified_critical_effects > 0 {
            return Err(RecoveryError::ExitChecklistFailed {
                reason: format!(
                    "existem {} efeitos críticos não classificados",
                    self.unclassified_critical_effects
                ),
            });
        }
        if !self.monotonic_anchor_valid {
            return Err(RecoveryError::ExitChecklistFailed {
                reason: "âncora monotônica/TPM inválida ou divergente".to_string(),
            });
        }
        if !self.kill_switch_inactive {
            return Err(RecoveryError::ExitChecklistFailed {
                reason: "kill switch permanece ativo".to_string(),
            });
        }
        Ok(())
    }
}

/// Eventos auditáveis emitidos durante a recuperação determinística de WAL (`REC-G0-04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event_type")]
pub enum RecoveryAuditEvent {
    WalTailTruncated {
        valid_offset: u64,
        discarded_bytes: u64,
        marked_unconfirmed_effects: Vec<String>,
        reason: String,
    },
    HashChainBroken {
        at_sequence: u64,
        expected_digest: String,
        observed_digest: String,
        target_state: OsSystemState,
    },
    MonotonicAnchorDiverged {
        expected_anchor_digest: String,
        ledger_head_digest: String,
        target_state: OsSystemState,
    },
}

/// Payload formal assinado de solicitação de recuperação (`§12`, `REC-G0-01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryRequest {
    pub contract_version: String,
    pub boot_id: String,
    pub ledger_head_digest: String,
    pub expected_anchor_digest: String,
    pub current_state: OsSystemState,
    pub requested_at_seq: u64,
    pub signature: String,
}

impl RecoveryRequest {
    /// Constrói e assina um `RecoveryRequest` canônico na versão `0.1.0-rc1`.
    pub fn new_signed(
        boot_id: impl Into<String>,
        ledger_head_digest: impl Into<String>,
        expected_anchor_digest: impl Into<String>,
        current_state: OsSystemState,
        requested_at_seq: u64,
        signing_key_seed: Option<[u8; 32]>,
    ) -> Self {
        let boot_id = boot_id.into();
        let ledger_head_digest = ledger_head_digest.into();
        let expected_anchor_digest = expected_anchor_digest.into();
        let signing_key = resolve_signing_key(&boot_id, signing_key_seed);
        let signature = sign_fields(
            &signing_key,
            "RecoveryRequest",
            &[
                AOS_RECOVERY_CONTRACT_VERSION,
                &boot_id,
                &ledger_head_digest,
                &expected_anchor_digest,
                &format!("{current_state:?}"),
                &requested_at_seq.to_string(),
            ],
        );
        Self {
            contract_version: AOS_RECOVERY_CONTRACT_VERSION.to_string(),
            boot_id,
            ledger_head_digest,
            expected_anchor_digest,
            current_state,
            requested_at_seq,
            signature,
        }
    }
}

/// Entrada formal assinada de reconciliação de efeito pós-crash (`§12`, `REC-G0-01`, `REC-G0-03`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconciliationEntry {
    pub contract_version: String,
    pub boot_id: String,
    pub effect_id: String,
    pub idempotency_mode: IdempotencyMode,
    pub idempotency_key: Option<String>,
    pub previous_status: EffectStatus,
    pub reconciled_status: EffectStatus,
    pub action: ReconciliationAction,
    pub ledger_head_digest: String,
    pub expected_anchor_digest: String,
    pub requires_external_probe: bool,
    pub signature: String,
}

/// Relatório formal assinado de recuperação do WAL (`§12`, `REC-G0-01`, `REC-G0-04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryReport {
    pub contract_version: String,
    pub boot_id: String,
    pub ledger_head_digest: String,
    pub expected_anchor_digest: String,
    pub resulting_state: OsSystemState,
    pub valid_entries_count: usize,
    pub valid_offset: u64,
    pub audit_events: Vec<RecoveryAuditEvent>,
    pub reconciliations: Vec<ReconciliationEntry>,
    pub exit_checklist: RecoveryExitChecklist,
    pub signature: String,
}

/// Recibo formal assinado de transição de estado do OS (`§12`, `§13.2`, `REC-G0-01`, `REC-G0-02`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemTransitionReceipt {
    pub contract_version: String,
    pub boot_id: String,
    pub from_state: OsSystemState,
    pub to_state: OsSystemState,
    pub ledger_head_digest: String,
    pub expected_anchor_digest: String,
    pub evidence_digest: Option<String>,
    pub exit_checklist: Option<RecoveryExitChecklist>,
    pub signature: String,
}

/// Envelope aditivo pós-quântico para artefatos assinados de recuperação (`RecoveryReport`,
/// `RecoveryRequest`, `ReconciliationEntry`, `SystemTransitionReceipt`), preservando os
/// contratos congelados do Gate G0 (`AOS-RECOVERY-001`) e habilitando verificação híbrida
/// `Ed25519 + ML-DSA-65` ou `ML-DSA-65` sob política pós-2028.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PqcSignedRecoveryArtifact<T> {
    /// Artefato base `AOS-RECOVERY-001` inalterado.
    pub artifact: T,
    /// Pacote de assinatura PQC/híbrida ou legada associado ao digest canônico do artefato.
    pub pqc_signature: PqcSignatureBundle,
}

/// Resultado estruturado de recuperação de WAL que substitui o retorno silencioso legado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalRecoveryOutcome {
    pub payloads: Vec<Vec<u8>>,
    pub report: RecoveryReport,
}

/// Contexto de entrada para a recuperação auditável de WAL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryContext {
    pub boot_id: String,
    pub expected_anchor_digest: Option<String>,
    pub pending_effects: Vec<EffectIntentRecord>,
    pub kill_switch_active: bool,
    pub signing_key_seed: Option<[u8; 32]>,
}

impl Default for RecoveryContext {
    fn default() -> Self {
        Self {
            boot_id: "boot-default".to_string(),
            expected_anchor_digest: None,
            pending_effects: Vec::new(),
            kill_switch_active: false,
            signing_key_seed: None,
        }
    }
}

/// Erros fail-closed de validação do contrato `AOS-RECOVERY-001`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryError {
    ForbiddenTransition {
        from: OsSystemState,
        to: OsSystemState,
        reason: String,
    },
    MissingTransitionEvidence {
        from: OsSystemState,
        to: OsSystemState,
    },
    ExitChecklistFailed {
        reason: String,
    },
    InvalidContractVersion {
        expected: String,
        observed: String,
    },
    MissingIdempotencyKey {
        effect_id: String,
    },
    InvalidDispatchRequest {
        reason: String,
    },
    PqcVerificationFailed {
        detail: String,
    },
}

impl fmt::Display for RecoveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ForbiddenTransition { from, to, reason } => {
                write!(f, "transição proibida {from:?} -> {to:?}: {reason}")
            }
            Self::MissingTransitionEvidence { from, to } => {
                write!(
                    f,
                    "transição {from:?} -> {to:?} exige evidence_digest válido"
                )
            }
            Self::ExitChecklistFailed { reason } => {
                write!(
                    f,
                    "checklist de saída RECOVERY -> OPERATIONAL falhou: {reason}"
                )
            }
            Self::InvalidContractVersion { expected, observed } => {
                write!(
                    f,
                    "versão de contrato inválida: esperado '{expected}', observado '{observed}'"
                )
            }
            Self::MissingIdempotencyKey { effect_id } => {
                write!(
                    f,
                    "efeito '{effect_id}' com IDEMPOTENT_WITH_KEY exige idempotency_key não vazia"
                )
            }
            Self::InvalidDispatchRequest { reason } => {
                write!(f, "DispatchRequest inválido: {reason}")
            }
            Self::PqcVerificationFailed { detail } => {
                write!(f, "falha na verificação PQC de recuperação: {detail}")
            }
        }
    }
}

impl std::error::Error for RecoveryError {}

impl OsSystemState {
    /// Executa a matriz fechada de transições do Arkhe-OS (`§13.2`, `REC-G0-02`) em modo fail-closed,
    /// emitindo um `SystemTransitionReceipt` assinado em caso de sucesso.
    #[allow(clippy::too_many_arguments)]
    pub fn transition(
        self,
        to: OsSystemState,
        boot_id: impl Into<String>,
        ledger_head_digest: impl Into<String>,
        expected_anchor_digest: impl Into<String>,
        evidence_digest: Option<String>,
        exit_checklist: Option<RecoveryExitChecklist>,
        signing_key_seed: Option<[u8; 32]>,
    ) -> Result<SystemTransitionReceipt, RecoveryError> {
        let boot_id = boot_id.into();
        let ledger_head_digest = ledger_head_digest.into();
        let expected_anchor_digest = expected_anchor_digest.into();

        match (self, to) {
            // Proibições explícitas da matriz fechada (§13.2 / REC-G0-02).
            (OsSystemState::BootBlocked, OsSystemState::Operational) => {
                return Err(RecoveryError::ForbiddenTransition {
                    from: self,
                    to,
                    reason: "BOOT_BLOCKED -> OPERATIONAL é explicitamente proibido (§13.2)"
                        .to_string(),
                });
            }
            (OsSystemState::Containment, OsSystemState::Operational) => {
                return Err(RecoveryError::ForbiddenTransition {
                    from: self,
                    to,
                    reason: "CONTAINMENT -> OPERATIONAL sem passar por RECOVERY é proibido (§13.2)"
                        .to_string(),
                });
            }
            (OsSystemState::Halted, OsSystemState::Operational) => {
                return Err(RecoveryError::ForbiddenTransition {
                    from: self,
                    to,
                    reason: "HALTED -> OPERATIONAL direto é proibido (§13.2)".to_string(),
                });
            }
            // DEGRADED -> OPERATIONAL exige evidência explícita não vazia.
            (OsSystemState::Degraded, OsSystemState::Operational) => {
                let valid_evidence = evidence_digest
                    .as_deref()
                    .map(|digest| !digest.trim().is_empty())
                    .unwrap_or(false);
                if !valid_evidence {
                    return Err(RecoveryError::MissingTransitionEvidence { from: self, to });
                }
            }
            // RECOVERY -> OPERATIONAL exige checklist completo de saída.
            (OsSystemState::Recovery, OsSystemState::Operational) => {
                let checklist =
                    exit_checklist
                        .as_ref()
                        .ok_or_else(|| RecoveryError::ExitChecklistFailed {
                            reason: "exit_checklist ausente para saída RECOVERY -> OPERATIONAL"
                                .to_string(),
                        })?;
                checklist.validate()?;
            }
            // Demais transições válidas da matriz fechada.
            (
                OsSystemState::BootBlocked,
                OsSystemState::Recovery | OsSystemState::Containment | OsSystemState::Halted,
            )
            | (
                OsSystemState::Recovery,
                OsSystemState::BootBlocked
                | OsSystemState::Degraded
                | OsSystemState::Containment
                | OsSystemState::Halted,
            )
            | (
                OsSystemState::Operational,
                OsSystemState::Degraded
                | OsSystemState::Recovery
                | OsSystemState::Containment
                | OsSystemState::Halted,
            )
            | (
                OsSystemState::Degraded,
                OsSystemState::Recovery | OsSystemState::Containment | OsSystemState::Halted,
            )
            | (OsSystemState::Containment, OsSystemState::Recovery | OsSystemState::Halted)
            | (OsSystemState::Halted, OsSystemState::Recovery) => {}
            // Qualquer outra transição não enumerada (incluindo auto-transições) é negada fail-closed.
            _ => {
                return Err(RecoveryError::ForbiddenTransition {
                    from: self,
                    to,
                    reason: "transição fora da matriz fechada de estados do OS (§13.2)".to_string(),
                });
            }
        }

        let signing_key = resolve_signing_key(&boot_id, signing_key_seed);
        let evidence_tag = evidence_digest.as_deref().unwrap_or("");
        let checklist_tag = exit_checklist
            .as_ref()
            .map(|c| {
                format!(
                    "{}:{}:{}:{}",
                    c.ledger_integrity_verified,
                    c.unclassified_critical_effects,
                    c.monotonic_anchor_valid,
                    c.kill_switch_inactive
                )
            })
            .unwrap_or_default();

        let signature = sign_fields(
            &signing_key,
            "SystemTransitionReceipt",
            &[
                AOS_RECOVERY_CONTRACT_VERSION,
                &boot_id,
                &format!("{self:?}"),
                &format!("{to:?}"),
                &ledger_head_digest,
                &expected_anchor_digest,
                evidence_tag,
                &checklist_tag,
            ],
        );

        Ok(SystemTransitionReceipt {
            contract_version: AOS_RECOVERY_CONTRACT_VERSION.to_string(),
            boot_id,
            from_state: self,
            to_state: to,
            ledger_head_digest,
            expected_anchor_digest,
            evidence_digest,
            exit_checklist,
            signature,
        })
    }
}

/// Verifica determinística e fail-closed se um efeito pós-crash pode ser reexecutado automaticamente
/// (`REC-G0-03`, `AOS-I12`, `AOS-T10`, `AOS-FX-039`).
pub fn can_auto_replay_after_crash(
    intent: &EffectIntentRecord,
    proposed_key: Option<&str>,
) -> bool {
    match intent.idempotency_mode {
        IdempotencyMode::NonIdempotent => false,
        IdempotencyMode::IdempotentWithKey => matches!(
            (&intent.idempotency_key, proposed_key),
            (Some(original), Some(proposed)) if !original.trim().is_empty() && original == proposed
        ),
        IdempotencyMode::ReadOnlyQuery => true,
    }
}

/// Reconcilia um efeito em aberto após crash conforme o domínio obrigatório `IdempotencyMode`
/// (`REC-G0-03`, `AOS-I12`, `AOS-T10`, `AOS-FX-039`).
pub fn reconcile_effect_after_crash(
    intent: &EffectIntentRecord,
    boot_id: &str,
    ledger_head_digest: &str,
    expected_anchor_digest: &str,
    signing_key: &SigningKey,
) -> ReconciliationEntry {
    let (reconciled_status, action, preserved_key, requires_external_probe) = match intent.status {
        EffectStatus::Completed | EffectStatus::Failed => (
            intent.status,
            ReconciliationAction::NoOpAlreadyFinal,
            intent.idempotency_key.clone(),
            false,
        ),
        EffectStatus::Intended
        | EffectStatus::Dispatched
        | EffectStatus::Unconfirmed
        | EffectStatus::Partial => match intent.idempotency_mode {
            IdempotencyMode::NonIdempotent => (
                EffectStatus::Unconfirmed,
                ReconciliationAction::MarkUnconfirmedAndEscalate,
                None,
                true,
            ),
            IdempotencyMode::IdempotentWithKey => match &intent.idempotency_key {
                Some(key) if !key.trim().is_empty() => (
                    EffectStatus::Unconfirmed,
                    ReconciliationAction::RetryWithPreservedKey,
                    Some(key.clone()),
                    false,
                ),
                _ => (
                    EffectStatus::Unconfirmed,
                    ReconciliationAction::MarkUnconfirmedAndEscalate,
                    None,
                    true,
                ),
            },
            IdempotencyMode::ReadOnlyQuery => (
                EffectStatus::Intended,
                ReconciliationAction::SafeReexecuteReadOnly,
                intent.idempotency_key.clone(),
                false,
            ),
        },
    };

    let signature = sign_fields(
        signing_key,
        "ReconciliationEntry",
        &[
            AOS_RECOVERY_CONTRACT_VERSION,
            boot_id,
            &intent.effect_id,
            &format!("{:?}", intent.idempotency_mode),
            preserved_key.as_deref().unwrap_or(""),
            &format!("{:?}", intent.status),
            &format!("{reconciled_status:?}"),
            &format!("{action:?}"),
            ledger_head_digest,
            expected_anchor_digest,
            &requires_external_probe.to_string(),
        ],
    );

    ReconciliationEntry {
        contract_version: AOS_RECOVERY_CONTRACT_VERSION.to_string(),
        boot_id: boot_id.to_string(),
        effect_id: intent.effect_id.clone(),
        idempotency_mode: intent.idempotency_mode,
        idempotency_key: preserved_key,
        previous_status: intent.status,
        reconciled_status,
        action,
        ledger_head_digest: ledger_head_digest.to_string(),
        expected_anchor_digest: expected_anchor_digest.to_string(),
        requires_external_probe,
        signature,
    }
}

/// Calcula o digest encadeado BLAKE3 (`ledger_head_digest`) sobre uma sequência de payloads WAL.
pub fn compute_ledger_head_digest(payloads: &[Vec<u8>]) -> String {
    let mut head = *blake3::hash(GENESIS_DOMAIN).as_bytes();
    for payload in payloads {
        let mut hasher = blake3::Hasher::new();
        hasher.update(ENTRY_DOMAIN);
        hasher.update(&head);
        hasher.update(&(payload.len() as u64).to_le_bytes());
        hasher.update(payload);
        head = *hasher.finalize().as_bytes();
    }
    hex::encode(head)
}

/// Recupera um arquivo WAL legado com contexto padrão e retorno estruturado `WalRecoveryOutcome`.
pub fn recover(path: &Path) -> std::io::Result<WalRecoveryOutcome> {
    recover_with_context(path, RecoveryContext::default())
}

/// Recupera um arquivo WAL de forma auditável e determinística conforme `AOS-RECOVERY-001` (`REC-G0-04`):
/// - Em `UnexpectedEof` no último frame parcial: trunca a cauda parcial emitindo obrigatoriamente
///   `RecoveryAuditEvent::WalTailTruncated` e marcando efeitos em aberto como `UNCONFIRMED`.
/// - Em corrupção de checksum/cadeia (`InvalidData`): não trunca o arquivo, registra `HashChainBroken`
///   e transita fail-closed para `OsSystemState::Halted`.
/// - Em divergência contra `expected_anchor_digest` (âncora monotônica/TPM): registra
///   `MonotonicAnchorDiverged` e transita fail-closed para `OsSystemState::Containment` (ou `Halted`).
pub fn recover_with_context(
    path: &Path,
    ctx: RecoveryContext,
) -> std::io::Result<WalRecoveryOutcome> {
    let mut valid_payloads = Vec::new();
    let mut valid_offset = 0u64;
    let mut audit_events = Vec::new();
    let mut ledger_integrity_verified = true;
    let mut tail_truncated_discarded_bytes: Option<u64> = None;
    let mut tail_truncation_reason: Option<String> = None;

    if path.exists() {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .truncate(false)
            .open(path)?;
        let original_file_len = file.metadata()?.len();
        let mut reader = BufReader::new(file);
        let mut seq: u64 = 0;

        loop {
            match WalEntry::deserialize(&mut reader) {
                Ok(Some(entry)) => {
                    valid_payloads.push(entry.payload);
                    valid_offset = reader.stream_position()?;
                    seq += 1;
                }
                Ok(None) => break,
                Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => {
                    let discarded = original_file_len.saturating_sub(valid_offset);
                    tail_truncated_discarded_bytes = Some(discarded.max(1));
                    tail_truncation_reason = Some(format!(
                        "UnexpectedEof no último frame parcial do WAL na sequência {seq}: {err}"
                    ));
                    break;
                }
                Err(err) if err.kind() == std::io::ErrorKind::InvalidData => {
                    let expected_digest = compute_ledger_head_digest(&valid_payloads);
                    let observed_digest = hex::encode(
                        blake3::hash(format!("corrupt-wal-seq:{seq}:{err}").as_bytes()).as_bytes(),
                    );
                    ledger_integrity_verified = false;
                    error!(
                        boot_id = %ctx.boot_id,
                        sequence = seq,
                        error = %err,
                        "quebra de integridade/hash chain detectada no WAL; transitando fail-closed para HALTED sem truncar arquivo"
                    );
                    audit_events.push(RecoveryAuditEvent::HashChainBroken {
                        at_sequence: seq,
                        expected_digest,
                        observed_digest,
                        target_state: OsSystemState::Halted,
                    });
                    break;
                }
                Err(err) => return Err(err),
            }
        }

        if tail_truncated_discarded_bytes.is_some() {
            let target_file = reader.into_inner();
            target_file.set_len(valid_offset)?;
            target_file.sync_all()?;
        }
    }

    let ledger_head_digest = compute_ledger_head_digest(&valid_payloads);
    let expected_anchor_digest = ctx
        .expected_anchor_digest
        .clone()
        .unwrap_or_else(|| ledger_head_digest.clone());
    let monotonic_anchor_valid = expected_anchor_digest == ledger_head_digest;

    if !monotonic_anchor_valid {
        let target_state = if ledger_integrity_verified {
            OsSystemState::Containment
        } else {
            OsSystemState::Halted
        };
        error!(
            boot_id = %ctx.boot_id,
            expected_anchor_digest = %expected_anchor_digest,
            ledger_head_digest = %ledger_head_digest,
            ?target_state,
            "divergência entre ledger_head_digest e âncora monotônica/TPM detectada; transitando fail-closed"
        );
        audit_events.push(RecoveryAuditEvent::MonotonicAnchorDiverged {
            expected_anchor_digest: expected_anchor_digest.clone(),
            ledger_head_digest: ledger_head_digest.clone(),
            target_state,
        });
    }

    let signing_key = resolve_signing_key(&ctx.boot_id, ctx.signing_key_seed);
    let mut reconciliations = Vec::with_capacity(ctx.pending_effects.len());
    let mut marked_unconfirmed_effects = Vec::new();
    let mut unclassified_critical_effects = 0usize;

    for intent in &ctx.pending_effects {
        let entry = reconcile_effect_after_crash(
            intent,
            &ctx.boot_id,
            &ledger_head_digest,
            &expected_anchor_digest,
            &signing_key,
        );
        if entry.reconciled_status == EffectStatus::Unconfirmed {
            marked_unconfirmed_effects.push(entry.effect_id.clone());
            if intent.critical {
                unclassified_critical_effects += 1;
            }
        }
        reconciliations.push(entry);
    }

    if let Some(discarded_bytes) = tail_truncated_discarded_bytes {
        let reason = tail_truncation_reason
            .unwrap_or_else(|| "UnexpectedEof no último frame parcial do WAL".to_string());
        warn!(
            boot_id = %ctx.boot_id,
            valid_offset,
            discarded_bytes,
            unconfirmed_effects = marked_unconfirmed_effects.len(),
            reason = %reason,
            "cauda parcial do WAL truncada com evento auditável WalTailTruncated"
        );
        audit_events.push(RecoveryAuditEvent::WalTailTruncated {
            valid_offset,
            discarded_bytes,
            marked_unconfirmed_effects,
            reason,
        });
    }

    let exit_checklist = RecoveryExitChecklist {
        ledger_integrity_verified,
        unclassified_critical_effects,
        monotonic_anchor_valid,
        kill_switch_inactive: !ctx.kill_switch_active,
    };

    let resulting_state = if !ledger_integrity_verified {
        OsSystemState::Halted
    } else if !monotonic_anchor_valid || ctx.kill_switch_active {
        OsSystemState::Containment
    } else if !audit_events.is_empty() || unclassified_critical_effects > 0 {
        OsSystemState::Recovery
    } else {
        OsSystemState::Operational
    };

    let signature = sign_fields(
        &signing_key,
        "RecoveryReport",
        &[
            AOS_RECOVERY_CONTRACT_VERSION,
            &ctx.boot_id,
            &ledger_head_digest,
            &expected_anchor_digest,
            &format!("{resulting_state:?}"),
            &valid_payloads.len().to_string(),
            &valid_offset.to_string(),
            &audit_events.len().to_string(),
            &reconciliations.len().to_string(),
        ],
    );

    let report = RecoveryReport {
        contract_version: AOS_RECOVERY_CONTRACT_VERSION.to_string(),
        boot_id: ctx.boot_id,
        ledger_head_digest,
        expected_anchor_digest,
        resulting_state,
        valid_entries_count: valid_payloads.len(),
        valid_offset,
        audit_events,
        reconciliations,
        exit_checklist,
        signature,
    };

    Ok(WalRecoveryOutcome {
        payloads: valid_payloads,
        report,
    })
}

fn resolve_signing_key(boot_id: &str, seed: Option<[u8; 32]>) -> SigningKey {
    let key_bytes = seed.unwrap_or_else(|| {
        let mut hasher = blake3::Hasher::new();
        hasher.update(SIGNATURE_DOMAIN);
        hasher.update(b"ephemeral-boot-key\0");
        hasher.update(boot_id.as_bytes());
        *hasher.finalize().as_bytes()
    });
    SigningKey::from_bytes(&key_bytes)
}

fn sign_fields(signing_key: &SigningKey, kind: &str, fields: &[&str]) -> String {
    let digest = hash_fields(kind, fields);
    let sig = signing_key.sign(&digest);
    hex::encode(sig.to_bytes())
}

fn hash_fields(kind: &str, fields: &[&str]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(SIGNATURE_DOMAIN);
    hasher.update(kind.as_bytes());
    hasher.update(b"\0");
    for field in fields {
        hasher.update(&(field.len() as u64).to_le_bytes());
        hasher.update(field.as_bytes());
    }
    *hasher.finalize().as_bytes()
}

/// Calcula o digest canônico de assinatura de um [`RecoveryReport`] (`AOS-RECOVERY-001`).
#[must_use]
pub fn recovery_report_signing_digest(report: &RecoveryReport) -> [u8; 32] {
    let resulting_state = format!("{:?}", report.resulting_state);
    let valid_entries = report.valid_entries_count.to_string();
    let valid_offset = report.valid_offset.to_string();
    let audit_events = report.audit_events.len().to_string();
    let reconciliations = report.reconciliations.len().to_string();
    hash_fields(
        "RecoveryReport",
        &[
            &report.contract_version,
            &report.boot_id,
            &report.ledger_head_digest,
            &report.expected_anchor_digest,
            &resulting_state,
            &valid_entries,
            &valid_offset,
            &audit_events,
            &reconciliations,
        ],
    )
}

/// Assina um [`RecoveryReport`] com o perfil PQC solicitado (`HybridEd25519MlDsa65`, `MlDsa65`
/// ou `Ed25519Legacy` em modo compatível) usando contexto FIPS 204 explícito
/// [`AOS_RECOVERY_PQC_FIPS204_CONTEXT`].
pub fn sign_recovery_report_pqc(
    report: RecoveryReport,
    profile: PqcSignatureProfile,
    policy: PqcPolicyMode,
    ed25519_seed: Option<&[u8; 32]>,
    ml_dsa_65_seed: Option<&[u8; 32]>,
) -> Result<PqcSignedRecoveryArtifact<RecoveryReport>, RecoveryError> {
    let digest = recovery_report_signing_digest(&report);
    let pqc_signature = sign_with_profile(
        profile,
        policy,
        &digest,
        Some(AOS_RECOVERY_PQC_FIPS204_CONTEXT),
        ed25519_seed,
        ml_dsa_65_seed,
    )
    .map_err(|err| RecoveryError::PqcVerificationFailed {
        detail: err.to_string(),
    })?;
    Ok(PqcSignedRecoveryArtifact {
        artifact: report,
        pqc_signature,
    })
}

/// Verifica *fail-closed* um [`PqcSignedRecoveryArtifact<RecoveryReport>`] sob `policy`.
pub fn verify_recovery_report_pqc(
    signed: &PqcSignedRecoveryArtifact<RecoveryReport>,
    policy: PqcPolicyMode,
) -> Result<(), RecoveryError> {
    let digest = recovery_report_signing_digest(&signed.artifact);
    verify_with_policy(
        &signed.pqc_signature,
        policy,
        &digest,
        AOS_RECOVERY_PQC_FIPS204_CONTEXT,
    )
    .map_err(|err| RecoveryError::PqcVerificationFailed {
        detail: err.to_string(),
    })
}

/// Verifica um [`RecoveryReport`] histórico do Gate G0 (`Ed25519` isolado) respeitando `policy`:
/// aceita em [`PqcPolicyMode::LegacyCompatible`] e rejeita *fail-closed* em
/// [`PqcPolicyMode::PqcStrictPost2028`].
pub fn verify_legacy_recovery_report_with_policy(
    report: &RecoveryReport,
    ed25519_public_key: &[u8; 32],
    policy: PqcPolicyMode,
) -> Result<(), RecoveryError> {
    if matches!(policy, PqcPolicyMode::PqcStrictPost2028) {
        return Err(RecoveryError::PqcVerificationFailed {
            detail: "ED25519_SIGN_DISALLOWED_POST_2028: RecoveryReport Ed25519 legado rejeitado em modo pqc_strict pós-2028".to_string(),
        });
    }
    let sig_bytes =
        hex::decode(&report.signature).map_err(|err| RecoveryError::PqcVerificationFailed {
            detail: format!("assinatura hexadecimal inválida em RecoveryReport legado: {err}"),
        })?;
    let sig_arr: [u8; 64] =
        sig_bytes
            .try_into()
            .map_err(|_| RecoveryError::PqcVerificationFailed {
                detail: "assinatura Ed25519 em RecoveryReport legado deve ter 64 bytes".to_string(),
            })?;
    let vk = VerifyingKey::from_bytes(ed25519_public_key).map_err(|err| {
        RecoveryError::PqcVerificationFailed {
            detail: format!("chave pública Ed25519 inválida: {err}"),
        }
    })?;
    let digest = recovery_report_signing_digest(report);
    let sig = EdSignature::from_bytes(&sig_arr);
    vk.verify_strict(&digest, &sig)
        .map_err(|err| RecoveryError::PqcVerificationFailed {
            detail: format!("verificação estrita Ed25519 de RecoveryReport legado falhou: {err}"),
        })
}
