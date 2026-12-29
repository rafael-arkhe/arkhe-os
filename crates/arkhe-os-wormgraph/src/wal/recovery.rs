use std::fmt;
use std::fs::OpenOptions;
use std::io::{BufReader, Seek};
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::entry::WalEntry;

/// Versão normativa fixa do contrato `AOS-RECOVERY-001`.
pub const AOS_RECOVERY_CONTRACT_VERSION: &str = "0.1.0-rc1";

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
        }
    }
}

impl std::error::Error for RecoveryError {}

pub fn recover(path: &Path) -> std::io::Result<Vec<Vec<u8>>> {
    let mut valid_payloads = Vec::new();
    if !path.exists() {
        return Ok(valid_payloads);
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .truncate(false)
        .open(path)?;
    let mut reader = BufReader::new(file);
    let mut valid_offset = 0u64;
    let mut needs_truncate = false;

    loop {
        match WalEntry::deserialize(&mut reader) {
            Ok(Some(entry)) => {
                valid_payloads.push(entry.payload);
                valid_offset = reader.stream_position()?;
            }
            Ok(None) => break,
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => {
                needs_truncate = true;
                break;
            }
            Err(err) => return Err(err),
        }
    }

    if needs_truncate {
        let target_file = reader.into_inner();
        target_file.set_len(valid_offset)?;
        target_file.sync_all()?;
    }
    Ok(valid_payloads)
}
