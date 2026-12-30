//! Contrato e harness de conformidade Gate G0 (`CP-B07` e `CP-B09`) para `arkhe-usf`.
//!
//! Cobre:
//! - `CP-B07` / `AOS-CORE-B04..B05`: linearização atômica concorrente de `max_uses`,
//!   monotonicidade de `RevocationState (revocation_epoch, sequence)` e reconciliação pós-crash.
//! - `CP-B09` / `AOS-CORE-B07..B11`: matriz determinística de crash/recovery `R0–R8`,
//!   não-vacuidade individual de `C1–C11` (`UNCONFIRMED -> COMPLETED`) e `F1–F7`
//!   (`UNCONFIRMED -> FAILED`), truncamento auditável de *tail* do WAL, detecção de fork
//!   (`LEDGER_FORK_DETECTED`) e matriz de estados do OS proibindo saltos diretos de
//!   `CONTAINMENT`/`HALTED` para `OPERATIONAL`.

#![allow(dead_code)]

use std::collections::BTreeSet;

/// Resultado agregado da disputa concorrente pela reserva atômica `max_uses` (`CP-B07`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaxUsesReservationReport {
    pub max_uses: u64,
    pub contending_threads: usize,
    pub granted_sequence_tokens: BTreeSet<u64>,
    pub rejected_count: usize,
    pub revocation_regression_rejected: bool,
    pub post_crash_unconfirmed_quota_preserved: bool,
}

/// Contrato de harness concorrente para reserva atômica de `max_uses` (`CP-B07`).
pub trait MaxUsesReservationContract {
    fn execute_concurrent_contention(
        &self,
        max_uses: u64,
        contending_threads: usize,
    ) -> MaxUsesReservationReport;
}

/// Estágios determinísticos de crash/recovery `R0–R8` (`AOS-RECOVERY-001` / `CP-B09`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RecoveryStage {
    R0PreIntentCrash,
    R1IntentDurablePreDispatch,
    R2DispatchedBeforeAck,
    R3AckOnlyWithoutCompletionProof,
    R4TimeoutOrClosedSocket,
    R5CompletedWithFullC1C11,
    R6FailedWithFullF1F7,
    R7WalTailPartialTruncation,
    R8WalMidCorruptionOrLedgerFork,
}

/// Estados do ciclo de vida de efeito (`AOS-EFFECT-001`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectLifecycleState {
    IntentRecorded,
    Dispatched,
    Unconfirmed,
    Completed,
    Failed,
    Compensated,
}

/// Estados operacionais do sistema (`AOS-RECOVERY-001` / `AOS-CORE-B11`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OsOperationalState {
    Operational,
    Degraded,
    Containment,
    Halted,
}

/// Predicados `C1–C11` exigidos integralmente para `UNCONFIRMED -> COMPLETED`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompletionProofC1C11 {
    pub c1_effect_and_operation_match: bool,
    pub c2_idempotency_scope_exact_match: bool,
    pub c3_query_context_digest_valid: bool,
    pub c4_response_echo_and_context_digest_valid: bool,
    pub c5_observed_status_confirmed_completed: bool,
    pub c6_verifiable_external_effect_not_ack_only: bool,
    pub c7_verifier_signature_valid: bool,
    pub c8_effect_hash_chain_no_fork: bool,
    pub c9_temporal_window_coherent: bool,
    pub c10_evidence_digest_persisted_fsync: bool,
    pub c11_os_state_allows_audited_transition: bool,
}

/// Predicados `F1–F7` exigidos integralmente para `UNCONFIRMED -> FAILED`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FailureProofF1F7 {
    pub f1_effect_and_idempotency_scope_match: bool,
    pub f2_observed_status_confirmed_failed_not_timeout: bool,
    pub f3_no_side_effect_confirmed_not_socket_eof: bool,
    pub f4_not_partial_state: bool,
    pub f5_response_echo_and_context_digest_valid: bool,
    pub f6_verifier_authenticity_and_evidence_digest_valid: bool,
    pub f7_failure_record_persisted_fsync: bool,
}

/// Evento auditável de integridade de WAL / checkpoint externo (`AOS-CORE-B07` / `B10`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalIntegrityEvent {
    Clean,
    TailTruncatedAudited,
    MidSegmentCorrupted,
    LedgerForkDetected,
}

/// Resultado determinístico da avaliação de um cenário `R0–R8`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryEvaluation {
    pub stage: RecoveryStage,
    pub resulting_effect_state: EffectLifecycleState,
    pub resulting_os_state: OsOperationalState,
    pub audit_event_emitted: bool,
    pub wal_event: WalIntegrityEvent,
}

/// Contrato do avaliador determinístico de recuperação `R0–R8` (`CP-B09`).
pub trait RecoveryTransitionContract {
    fn promote_to_completed(&self, proof: &CompletionProofC1C11) -> EffectLifecycleState;
    fn promote_to_failed(&self, proof: &FailureProofF1F7) -> EffectLifecycleState;
    fn allow_os_state_transition(
        &self,
        from: OsOperationalState,
        to: OsOperationalState,
    ) -> Result<(), &'static str>;
    fn evaluate_stage(&self, stage: RecoveryStage) -> RecoveryEvaluation;
}
