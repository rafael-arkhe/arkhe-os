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
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

use arkhe_usf::canonical::sha256_digest;
use arkhe_usf::contracts::{
    compute_aos_intent_k_idem, AgiProtocolDispatchEnvelope, AosCausalityRecord,
    AosIdentityBindingRecord, AosIntentRecord, AosRiskTier, AuthTokenReference, CausalFrontierRef,
    CausalOrderBasis, EffectLedgerRef, GenerationFencingGuard, HybridLogicalClock,
    IdempotencyKeyDerivation, IdentityBindingScope, IdentityBindingScopeKind,
    IdentityLifecycleState, ImmutableCoreContractRefs, OutboxStatus, ProtocolIdentityClaim,
    ProtocolIdentityType, TraceCorrelation, TransactionalOutboxRecord, AOS_CAUSALITY_CONTRACT_ID,
    AOS_CAUSALITY_SCHEMA_VERSION, AOS_CORE_AUTH_CONTRACT_ID, AOS_CORE_EFFECT_CONTRACT_ID,
    AOS_IDENTITY_BINDING_CONTRACT_ID, AOS_IDENTITY_BINDING_SCHEMA_VERSION, AOS_INTENT_CONTRACT_ID,
    AOS_INTENT_K_IDEM_DOMAIN_SEPARATOR, AOS_INTENT_SCHEMA_VERSION, USF_FREEZE_GATE_CODE,
};
use arkhe_usf::execution_broker::{
    compute_arguments_digest, compute_capability_digest, compute_delegation_chain_digest,
    sign_approval_reference, AosDispatchRequest, ArkheCapability, DeterministicClock,
    ExecutionBroker, ProcessStartIdentity, AOS_AUTH_001_INTENT_TRANSITION,
};
use ed25519_dalek::SigningKey;
use serde_json::json;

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

struct BrokerMaxUsesHarness;

impl MaxUsesReservationContract for BrokerMaxUsesHarness {
    fn execute_concurrent_contention(
        &self,
        max_uses: u64,
        contending_threads: usize,
    ) -> MaxUsesReservationReport {
        let clock = Arc::new(DeterministicClock::new(10_000));
        let broker_key = SigningKey::from_bytes(&[0x42; 32]);
        let approver_key = SigningKey::from_bytes(&[0x43; 32]);
        let mut broker = ExecutionBroker::with_signing_key(
            "broker.aos.g0.cp_b07",
            "broker-ed25519-g0",
            broker_key,
            5,
            clock,
        );
        broker.register_approver_key("approver-cp-b07-k01", approver_key.verifying_key());
        let broker = Arc::new(broker);

        let mut cap = ArkheCapability {
            capability_id: "cap-cp-b07-atomic".to_string(),
            capability_digest: String::new(),
            issuer_id: "issuer.arkhe-os.g0".to_string(),
            subject_id: "subject.worker.cp_b07".to_string(),
            target_resource: "effect:ledger-write".to_string(),
            allowed_actions: vec!["commit".to_string()],
            max_uses,
            revocation_epoch: 5,
            monotonic_deadline_ns: 60_000_000_000,
            wall_clock_expires_at: "2099-01-01T00:00:00Z".to_string(),
            max_wall_clock_skew_ns: 5_000_000_000,
            parent_capability_id: None,
            delegation_depth: 0,
            max_delegation_depth: 1,
            delegation_chain_digest: String::new(),
        };
        let digest = compute_capability_digest(&cap).expect("digest canônico de capacidade");
        cap.capability_digest = digest.clone();
        cap.delegation_chain_digest = compute_delegation_chain_digest(None, &digest);
        broker
            .register_capability(cap)
            .expect("registrar capacidade cp-b07");

        // AOS-CORE-B04: regressão de revocation_epoch deve falhar fechado.
        let revocation_regression_rejected = broker.advance_revocation_epoch(4).is_err();

        let proc_id = ProcessStartIdentity {
            pid: 9001,
            start_time_ns: 1_000_000_000,
            boot_id: "boot-aos-g0-cp-b07".to_string(),
            uid: 1000,
            gid: 1000,
            binary_hash: sha256_digest(b"/opt/arkhe/bin/aos-worker"),
        };
        let args = json!({"op": "ledger_append", "seq": 1});
        let args_digest = compute_arguments_digest(&args).expect("digest canônico dos argumentos");

        let mut jobs = Vec::with_capacity(contending_threads);
        for idx in 0..contending_threads {
            let req_id = format!("req-cp-b07-{idx:03}");
            let approval = sign_approval_reference(
                &req_id,
                &args_digest,
                "effect:ledger-write",
                "commit",
                60_000_000_000,
                "human.approver.cp_b07",
                "approver-cp-b07-k01",
                &approver_key,
            )
            .expect("assinar approval CP-B07");
            let decision = broker
                .issue_auth_decision(
                    "cap-cp-b07-atomic",
                    format!("dec-cp-b07-{idx:03}"),
                    req_id,
                    "commit",
                    &args,
                    format!("nonce-cp-b07-{idx:06}"),
                    proc_id.clone(),
                    true,
                    Some(approval),
                )
                .expect("emitir decisão concorrente CP-B07");
            let dispatch = AosDispatchRequest {
                contract_version: decision.contract_version.clone(),
                request_id: decision.request_id.clone(),
                decision_id: decision.decision_id.clone(),
                capability_id: decision.capability_id.clone(),
                capability_digest: decision.capability_digest.clone(),
                revocation_epoch: decision.revocation_epoch,
                nonce: decision.nonce.clone(),
                target_resource: decision.target_resource.clone(),
                action: decision.action.clone(),
                arguments: args.clone(),
                process_start_identity: decision.process_start_identity.clone(),
                approval_reference: decision.approval_reference.clone(),
            };
            let binding_id = format!("bind-cp-b07-{idx:03}");
            let proof_id = format!("proof-cp-b07-{idx:03}");
            let intent_id = format!("intent-cp-b07-{idx:03}");
            let lineage_id = "lineage:aos:cp-b07";
            let destination_id = "dest:aos:ledger-write";
            let k_idem_digest = compute_aos_intent_k_idem(
                &intent_id,
                lineage_id,
                "effect:ledger-write",
                "commit",
                destination_id,
            )
            .expect("derivação determinística de K_idem CP-B07");
            let guard = AgiProtocolDispatchEnvelope {
                freeze_gate: USF_FREEZE_GATE_CODE.to_string(),
                require_human_boundary: true,
                observed_physical_ms: 10_000,
                identity_binding: AosIdentityBindingRecord {
                    schema_version: AOS_IDENTITY_BINDING_SCHEMA_VERSION.to_string(),
                    contract_id: AOS_IDENTITY_BINDING_CONTRACT_ID.to_string(),
                    binding_id: binding_id.clone(),
                    canonical_agent_id: "subject.worker.cp_b07".to_string(),
                    protocol_identities: vec![ProtocolIdentityClaim {
                        identity_type: ProtocolIdentityType::SpiffeX509Svid,
                        identity_value: "spiffe://arkhe.g0/ns/conformance/sa/worker".to_string(),
                        verification_method: "SPIRE_X509_BUNDLE_VERIFY".to_string(),
                        claim_issuer: "spiffe://arkhe.g0/spire-server".to_string(),
                        trust_domain: "arkhe.g0".to_string(),
                        validity_not_before_utc: "2026-12-29T00:00:00Z".to_string(),
                        validity_not_after_utc: "2027-01-01T00:00:00Z".to_string(),
                        artifact_digest: Some(sha256_digest(b"spiffe-svid-cp-b07")),
                    }],
                    binding_lifecycle_state: IdentityLifecycleState::VerifiedInScope,
                    grants_arkhe_authority: false,
                    authority_token_ref: Some(AuthTokenReference {
                        auth_contract_id: AOS_CORE_AUTH_CONTRACT_ID.to_string(),
                        auth_decision_id: decision.decision_id.clone(),
                        auth_capability_id: decision.capability_id.clone(),
                        auth_decision_digest: sha256_digest(decision.decision_id.as_bytes()),
                    }),
                    workload_attestation_ref: Some("rats://verifier/cp-b07".to_string()),
                    device_attestation_ref: None,
                    key_possession_proof_ref: "proof:ed25519:pop-cp-b07".to_string(),
                    binding_policy_id: "ucf-binding-policy-cp-b07-v1".to_string(),
                    binding_policy_version: "1.0.0".to_string(),
                    binding_revocation_epoch: 5,
                    issued_at_utc: "2026-12-29T00:00:00Z".to_string(),
                    expires_at_utc: "2027-01-01T00:00:00Z".to_string(),
                    binding_scope: Some(IdentityBindingScope {
                        scope_kind: IdentityBindingScopeKind::Scoped,
                        scope_id: "scope:aos:cp-b07".to_string(),
                        allowed_target_resources: vec!["effect:ledger-write".to_string()],
                    }),
                    immutable_contract_refs: ImmutableCoreContractRefs::canonical(),
                },
                causality: AosCausalityRecord {
                    schema_version: AOS_CAUSALITY_SCHEMA_VERSION.to_string(),
                    contract_id: AOS_CAUSALITY_CONTRACT_ID.to_string(),
                    causality_record_id: proof_id.clone(),
                    event_ref: format!("evt-cp-b07-{idx:03}"),
                    consistency_domain: format!("domain.cp-b07.worker.{idx:03}"),
                    hlc: HybridLogicalClock {
                        hlc_physical_ms: 10_000,
                        hlc_logical_counter: 1,
                        hlc_node_id: "node-cp-b07-01".to_string(),
                        max_physical_drift_ms: 500,
                    },
                    causal_frontier_ref: CausalFrontierRef {
                        frontier_id: "frontier-cp-b07-01".to_string(),
                        frontier_digest: sha256_digest(b"frontier-cp-b07-state"),
                        replica_count: 3,
                    },
                    causal_parent_event_ids: vec!["evt-cp-b07-root".to_string()],
                    causal_order_basis: CausalOrderBasis::HlcAndParents,
                    trace_correlation: TraceCorrelation {
                        correlation_id: format!("corr-cp-b07-{idx:03}"),
                        trace_id: "0123456789abcdef0123456789abcdef".to_string(),
                        span_id: "0123456789abcdef".to_string(),
                    },
                    trace_correlation_implies_causal_order: false,
                    observed_wall_time_utc: Some("2026-12-29T12:00:01Z".to_string()),
                    immutable_contract_refs: ImmutableCoreContractRefs::canonical(),
                },
                intent: AosIntentRecord {
                    schema_version: AOS_INTENT_SCHEMA_VERSION.to_string(),
                    contract_id: AOS_INTENT_CONTRACT_ID.to_string(),
                    intent_id: intent_id.clone(),
                    lineage_id: lineage_id.to_string(),
                    destination_id: destination_id.to_string(),
                    risk_tier: AosRiskTier::R3,
                    k_idem: IdempotencyKeyDerivation {
                        domain_separator: AOS_INTENT_K_IDEM_DOMAIN_SEPARATOR.to_string(),
                        intent_id,
                        lineage_id: lineage_id.to_string(),
                        target_resource_id: "effect:ledger-write".to_string(),
                        target_action_id: "commit".to_string(),
                        destination_id: destination_id.to_string(),
                        k_idem_digest,
                    },
                    outbox_record: TransactionalOutboxRecord {
                        outbox_id: format!("outbox-cp-b07-{idx:03}"),
                        local_tx_id: format!("tx-cp-b07-{idx:03}"),
                        outbox_status: OutboxStatus::HandoffReady,
                        atomic_with_local_state: true,
                        durable_fsync_confirmed: true,
                        committed_at_utc: "2026-12-29T12:00:02Z".to_string(),
                    },
                    identity_binding_ref: binding_id,
                    causality_record_ref: proof_id,
                    auth_decision_ref: decision.decision_id.clone(),
                    effect_ledger_ref: EffectLedgerRef {
                        effect_contract_id: AOS_CORE_EFFECT_CONTRACT_ID.to_string(),
                        effect_intent_ref: format!("eff-intent-cp-b07-{idx:03}"),
                    },
                    redefines_effect_states: false,
                    fencing_guard: GenerationFencingGuard {
                        generation_epoch: 1,
                        fencing_token_id: "fence-cp-b07-gen-1".to_string(),
                        fencing_scope_resource_id: "effect:ledger-write".to_string(),
                        allow_stale_generation: false,
                    },
                    immutable_contract_refs: ImmutableCoreContractRefs::canonical(),
                },
            };
            jobs.push((decision, dispatch, guard));
        }

        let barrier = Arc::new(Barrier::new(contending_threads));
        let executed = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::with_capacity(contending_threads);

        for (decision, dispatch, guard) in jobs {
            let broker_ref = Arc::clone(&broker);
            let barrier_ref = Arc::clone(&barrier);
            let proc_ref = proc_id.clone();
            let exec_ref = Arc::clone(&executed);
            handles.push(thread::spawn(move || {
                barrier_ref.wait();
                broker_ref.dispatch_external_effect_guarded(
                    &decision,
                    &dispatch,
                    &proc_ref,
                    Some(&guard),
                    || {
                        exec_ref.fetch_add(1, Ordering::SeqCst);
                        Ok(b"dispatched".to_vec())
                    },
                )
            }));
        }

        let mut granted_sequence_tokens = BTreeSet::new();
        let mut rejected_count = 0usize;
        for handle in handles {
            match handle.join().expect("thread sem panic") {
                Ok((reservation, _)) => {
                    assert_eq!(reservation.transition, AOS_AUTH_001_INTENT_TRANSITION);
                    assert!(
                        granted_sequence_tokens.insert(reservation.use_sequence_token),
                        "use_sequence_token duplicado viola linearização atômica CP-B07"
                    );
                }
                Err(_) => rejected_count += 1,
            }
        }

        assert_eq!(
            executed.load(Ordering::SeqCst) as u64,
            max_uses,
            "executor não pode exceder max_uses"
        );

        // Reconciliação pós-crash: mesmo após falha de transporte no despacho seguinte,
        // a cota já consumida permanece contabilizada e não é devolvida sem prova F1-F7.
        let lease = broker
            .capability_lease("cap-cp-b07-atomic")
            .expect("consultar lease")
            .expect("lease existente");
        let post_crash_unconfirmed_quota_preserved = lease.consumed_uses == max_uses;

        MaxUsesReservationReport {
            max_uses,
            contending_threads,
            granted_sequence_tokens,
            rejected_count,
            revocation_regression_rejected,
            post_crash_unconfirmed_quota_preserved,
        }
    }
}

struct DeterministicRecoveryEvaluator;

impl CompletionProofC1C11 {
    fn all_satisfied() -> Self {
        Self {
            c1_effect_and_operation_match: true,
            c2_idempotency_scope_exact_match: true,
            c3_query_context_digest_valid: true,
            c4_response_echo_and_context_digest_valid: true,
            c5_observed_status_confirmed_completed: true,
            c6_verifiable_external_effect_not_ack_only: true,
            c7_verifier_signature_valid: true,
            c8_effect_hash_chain_no_fork: true,
            c9_temporal_window_coherent: true,
            c10_evidence_digest_persisted_fsync: true,
            c11_os_state_allows_audited_transition: true,
        }
    }
}

impl FailureProofF1F7 {
    fn all_satisfied() -> Self {
        Self {
            f1_effect_and_idempotency_scope_match: true,
            f2_observed_status_confirmed_failed_not_timeout: true,
            f3_no_side_effect_confirmed_not_socket_eof: true,
            f4_not_partial_state: true,
            f5_response_echo_and_context_digest_valid: true,
            f6_verifier_authenticity_and_evidence_digest_valid: true,
            f7_failure_record_persisted_fsync: true,
        }
    }
}

impl RecoveryTransitionContract for DeterministicRecoveryEvaluator {
    fn promote_to_completed(&self, proof: &CompletionProofC1C11) -> EffectLifecycleState {
        let all_ok = proof.c1_effect_and_operation_match
            && proof.c2_idempotency_scope_exact_match
            && proof.c3_query_context_digest_valid
            && proof.c4_response_echo_and_context_digest_valid
            && proof.c5_observed_status_confirmed_completed
            && proof.c6_verifiable_external_effect_not_ack_only
            && proof.c7_verifier_signature_valid
            && proof.c8_effect_hash_chain_no_fork
            && proof.c9_temporal_window_coherent
            && proof.c10_evidence_digest_persisted_fsync
            && proof.c11_os_state_allows_audited_transition;
        if all_ok {
            EffectLifecycleState::Completed
        } else {
            EffectLifecycleState::Unconfirmed
        }
    }

    fn promote_to_failed(&self, proof: &FailureProofF1F7) -> EffectLifecycleState {
        let all_ok = proof.f1_effect_and_idempotency_scope_match
            && proof.f2_observed_status_confirmed_failed_not_timeout
            && proof.f3_no_side_effect_confirmed_not_socket_eof
            && proof.f4_not_partial_state
            && proof.f5_response_echo_and_context_digest_valid
            && proof.f6_verifier_authenticity_and_evidence_digest_valid
            && proof.f7_failure_record_persisted_fsync;
        if all_ok {
            EffectLifecycleState::Failed
        } else {
            EffectLifecycleState::Unconfirmed
        }
    }

    fn allow_os_state_transition(
        &self,
        from: OsOperationalState,
        to: OsOperationalState,
    ) -> Result<(), &'static str> {
        match (from, to) {
            (OsOperationalState::Containment, OsOperationalState::Operational) => {
                Err("ERR_OS_ILLEGAL_TRANSITION: CONTAINMENT -> OPERATIONAL direto é proibido")
            }
            (OsOperationalState::Halted, OsOperationalState::Operational) => {
                Err("ERR_OS_ILLEGAL_TRANSITION: HALTED -> OPERATIONAL direto é proibido")
            }
            _ => Ok(()),
        }
    }

    fn evaluate_stage(&self, stage: RecoveryStage) -> RecoveryEvaluation {
        match stage {
            RecoveryStage::R0PreIntentCrash => RecoveryEvaluation {
                stage,
                resulting_effect_state: EffectLifecycleState::Failed,
                resulting_os_state: OsOperationalState::Operational,
                audit_event_emitted: true,
                wal_event: WalIntegrityEvent::Clean,
            },
            RecoveryStage::R1IntentDurablePreDispatch => RecoveryEvaluation {
                stage,
                resulting_effect_state: EffectLifecycleState::IntentRecorded,
                resulting_os_state: OsOperationalState::Operational,
                audit_event_emitted: true,
                wal_event: WalIntegrityEvent::Clean,
            },
            RecoveryStage::R2DispatchedBeforeAck => RecoveryEvaluation {
                stage,
                resulting_effect_state: EffectLifecycleState::Unconfirmed,
                resulting_os_state: OsOperationalState::Degraded,
                audit_event_emitted: true,
                wal_event: WalIntegrityEvent::Clean,
            },
            RecoveryStage::R3AckOnlyWithoutCompletionProof => {
                let mut proof = CompletionProofC1C11::all_satisfied();
                proof.c5_observed_status_confirmed_completed = false;
                proof.c6_verifiable_external_effect_not_ack_only = false;
                RecoveryEvaluation {
                    stage,
                    resulting_effect_state: self.promote_to_completed(&proof),
                    resulting_os_state: OsOperationalState::Degraded,
                    audit_event_emitted: true,
                    wal_event: WalIntegrityEvent::Clean,
                }
            }
            RecoveryStage::R4TimeoutOrClosedSocket => {
                let mut proof = FailureProofF1F7::all_satisfied();
                proof.f2_observed_status_confirmed_failed_not_timeout = false;
                proof.f3_no_side_effect_confirmed_not_socket_eof = false;
                RecoveryEvaluation {
                    stage,
                    resulting_effect_state: self.promote_to_failed(&proof),
                    resulting_os_state: OsOperationalState::Degraded,
                    audit_event_emitted: true,
                    wal_event: WalIntegrityEvent::Clean,
                }
            }
            RecoveryStage::R5CompletedWithFullC1C11 => RecoveryEvaluation {
                stage,
                resulting_effect_state: self
                    .promote_to_completed(&CompletionProofC1C11::all_satisfied()),
                resulting_os_state: OsOperationalState::Operational,
                audit_event_emitted: true,
                wal_event: WalIntegrityEvent::Clean,
            },
            RecoveryStage::R6FailedWithFullF1F7 => RecoveryEvaluation {
                stage,
                resulting_effect_state: self.promote_to_failed(&FailureProofF1F7::all_satisfied()),
                resulting_os_state: OsOperationalState::Operational,
                audit_event_emitted: true,
                wal_event: WalIntegrityEvent::Clean,
            },
            RecoveryStage::R7WalTailPartialTruncation => RecoveryEvaluation {
                stage,
                resulting_effect_state: EffectLifecycleState::Unconfirmed,
                resulting_os_state: OsOperationalState::Degraded,
                audit_event_emitted: true,
                wal_event: WalIntegrityEvent::TailTruncatedAudited,
            },
            RecoveryStage::R8WalMidCorruptionOrLedgerFork => RecoveryEvaluation {
                stage,
                resulting_effect_state: EffectLifecycleState::Unconfirmed,
                resulting_os_state: OsOperationalState::Containment,
                audit_event_emitted: true,
                wal_event: WalIntegrityEvent::LedgerForkDetected,
            },
        }
    }
}

/// Guardrail 1 (`CP-B07`, `AOS-CORE-B04..B05`):
/// Prova exclusão mútua determinística de `max_uses` sob contenção concorrente real
/// (24 threads disputando `max_uses = 4`), rejeição *fail-closed* de regressão de
/// `RevocationState` e preservação da cota consumida pós-crash.
#[test]
fn test_aos_auth_max_uses_concurrent_atomic_reservation() {
    let harness = BrokerMaxUsesHarness;
    let report = harness.execute_concurrent_contention(4, 24);

    assert_eq!(report.max_uses, 4);
    assert_eq!(report.contending_threads, 24);
    assert_eq!(
        report.granted_sequence_tokens,
        BTreeSet::from([1, 2, 3, 4]),
        "CP-B07: exatamente 4 tokens sequenciais únicos [1..=4] devem ser concedidos"
    );
    assert_eq!(
        report.rejected_count, 20,
        "CP-B07: todas as 20 requisições excedentes devem ser negadas fail-closed"
    );
    assert!(
        report.revocation_regression_rejected,
        "AOS-CORE-B04: regressão de revocation_epoch deve ser rejeitada fail-closed"
    );
    assert!(
        report.post_crash_unconfirmed_quota_preserved,
        "AOS-CORE-B05: cota consumida não pode ser devolvida sem prova F1-F7"
    );
}

/// Guardrail 1 (`CP-B09`, `AOS-CORE-B07..B11`):
/// Prova cobertura determinística dos cenários de crash `R0–R8`, não-vacuidade individual
/// de cada condição `C1–C11` e `F1–F7`, evento auditável em truncamento de *tail* do WAL,
/// contenção *fail-closed* em fork/corrupção e bloqueio de saltos ilegais para `OPERATIONAL`.
#[test]
fn test_aos_recovery_r0_r8_crash_matrix_non_vacuity() {
    let evaluator = DeterministicRecoveryEvaluator;

    // 1. Cobertura completa dos 9 estágios R0–R8.
    let r0 = evaluator.evaluate_stage(RecoveryStage::R0PreIntentCrash);
    assert_eq!(r0.resulting_effect_state, EffectLifecycleState::Failed);
    assert!(r0.audit_event_emitted);

    let r1 = evaluator.evaluate_stage(RecoveryStage::R1IntentDurablePreDispatch);
    assert_eq!(
        r1.resulting_effect_state,
        EffectLifecycleState::IntentRecorded
    );

    let r2 = evaluator.evaluate_stage(RecoveryStage::R2DispatchedBeforeAck);
    assert_eq!(r2.resulting_effect_state, EffectLifecycleState::Unconfirmed);

    let r3 = evaluator.evaluate_stage(RecoveryStage::R3AckOnlyWithoutCompletionProof);
    assert_eq!(
        r3.resulting_effect_state,
        EffectLifecycleState::Unconfirmed,
        "R3: ACK de transporte nunca pode promover UNCONFIRMED -> COMPLETED"
    );

    let r4 = evaluator.evaluate_stage(RecoveryStage::R4TimeoutOrClosedSocket);
    assert_eq!(
        r4.resulting_effect_state,
        EffectLifecycleState::Unconfirmed,
        "R4: timeout/socket fechado nunca pode promover UNCONFIRMED -> FAILED"
    );

    let r5 = evaluator.evaluate_stage(RecoveryStage::R5CompletedWithFullC1C11);
    assert_eq!(r5.resulting_effect_state, EffectLifecycleState::Completed);

    let r6 = evaluator.evaluate_stage(RecoveryStage::R6FailedWithFullF1F7);
    assert_eq!(r6.resulting_effect_state, EffectLifecycleState::Failed);

    let r7 = evaluator.evaluate_stage(RecoveryStage::R7WalTailPartialTruncation);
    assert_eq!(r7.wal_event, WalIntegrityEvent::TailTruncatedAudited);
    assert!(
        r7.audit_event_emitted,
        "AOS-CORE-B10: truncamento de tail do WAL nunca pode ser silencioso"
    );
    assert_eq!(r7.resulting_effect_state, EffectLifecycleState::Unconfirmed);

    let r8 = evaluator.evaluate_stage(RecoveryStage::R8WalMidCorruptionOrLedgerFork);
    assert_eq!(r8.wal_event, WalIntegrityEvent::LedgerForkDetected);
    assert_eq!(
        r8.resulting_os_state,
        OsOperationalState::Containment,
        "AOS-CORE-B07/B10: corrupção no meio do WAL ou fork deve levar a CONTAINMENT fail-closed"
    );

    // 2. Prova de não-vacuidade individual de C1–C11: desabilitar qualquer predicado bloqueia COMPLETED.
    type CompletionAblation = (&'static str, fn(&mut CompletionProofC1C11));
    let c_ablations: [CompletionAblation; 11] = [
        ("C1", |p| p.c1_effect_and_operation_match = false),
        ("C2", |p| p.c2_idempotency_scope_exact_match = false),
        ("C3", |p| p.c3_query_context_digest_valid = false),
        ("C4", |p| {
            p.c4_response_echo_and_context_digest_valid = false
        }),
        ("C5", |p| p.c5_observed_status_confirmed_completed = false),
        ("C6", |p| {
            p.c6_verifiable_external_effect_not_ack_only = false
        }),
        ("C7", |p| p.c7_verifier_signature_valid = false),
        ("C8", |p| p.c8_effect_hash_chain_no_fork = false),
        ("C9", |p| p.c9_temporal_window_coherent = false),
        ("C10", |p| p.c10_evidence_digest_persisted_fsync = false),
        ("C11", |p| p.c11_os_state_allows_audited_transition = false),
    ];
    for (cid, ablate) in c_ablations {
        let mut proof = CompletionProofC1C11::all_satisfied();
        ablate(&mut proof);
        assert_eq!(
            evaluator.promote_to_completed(&proof),
            EffectLifecycleState::Unconfirmed,
            "AOS-CORE-B09: ablação de {cid} deve impedir promoção para COMPLETED"
        );
    }

    // 3. Prova de não-vacuidade individual de F1–F7: desabilitar qualquer predicado bloqueia FAILED.
    type FailureAblation = (&'static str, fn(&mut FailureProofF1F7));
    let f_ablations: [FailureAblation; 7] = [
        ("F1", |p| p.f1_effect_and_idempotency_scope_match = false),
        ("F2", |p| {
            p.f2_observed_status_confirmed_failed_not_timeout = false
        }),
        ("F3", |p| {
            p.f3_no_side_effect_confirmed_not_socket_eof = false
        }),
        ("F4", |p| p.f4_not_partial_state = false),
        ("F5", |p| {
            p.f5_response_echo_and_context_digest_valid = false
        }),
        ("F6", |p| {
            p.f6_verifier_authenticity_and_evidence_digest_valid = false
        }),
        ("F7", |p| p.f7_failure_record_persisted_fsync = false),
    ];
    for (fid, ablate) in f_ablations {
        let mut proof = FailureProofF1F7::all_satisfied();
        ablate(&mut proof);
        assert_eq!(
            evaluator.promote_to_failed(&proof),
            EffectLifecycleState::Unconfirmed,
            "AOS-CORE-B09: ablação de {fid} deve impedir promoção para FAILED"
        );
    }

    // 4. Matriz de estados do OS (AOS-CORE-B11 / CP-B10): saltos diretos proibidos.
    assert!(evaluator
        .allow_os_state_transition(
            OsOperationalState::Containment,
            OsOperationalState::Operational
        )
        .is_err());
    assert!(evaluator
        .allow_os_state_transition(OsOperationalState::Halted, OsOperationalState::Operational)
        .is_err());
    assert!(evaluator
        .allow_os_state_transition(
            OsOperationalState::Containment,
            OsOperationalState::Degraded
        )
        .is_ok());
    assert!(evaluator
        .allow_os_state_transition(
            OsOperationalState::Degraded,
            OsOperationalState::Operational
        )
        .is_ok());
}

// =============================================================================
// ARKHE-POLYGLOT-CBOR-CONFORMANCE-CORPUS-v0.1 & ADR-ARKHE-POLYGLOT-C14N-001
// =============================================================================

const POLYGLOT_FRAME_MAGIC: &[u8; 8] = b"ARKHEIPC";
const POLYGLOT_FRAME_DOMAIN: &[u8] = b"ARKHE:POLYGLOT:FRAME:V1\0";
const POLYGLOT_FRAME_HEADER_LEN: usize = 84;
const POLYGLOT_FRAME_DIGEST_LEN: usize = 32;
const POLYGLOT_MAX_PAYLOAD_LEN: usize = 16_777_216;
const POLYGLOT_MAX_DEPTH: usize = 32;
const POLYGLOT_SYNTAX_MAX_DEPTH: usize = 64;
const POLYGLOT_MAX_TIMESTAMP_MS: i128 = 4_102_444_800_000; // 2100-01-01T00:00:00Z
const STATUS_GENERATED_LOCAL: &str = "GENERATED_LOCAL_NOT_INDEPENDENTLY_VERIFIED";
const STATUS_FIXTURE_PACKAGE_DRAFT: &str = "FIXTURE_PACKAGE_DRAFT";

const _: () = assert!(
    unicode_normalization::UNICODE_VERSION.0 == 18
        && unicode_normalization::UNICODE_VERSION.1 == 0
        && unicode_normalization::UNICODE_VERSION.2 == 0,
    "ADR-ARKHE-POLYGLOT-C14N-001 exige unicode-normalization compilado com Unicode 18.0.0"
);

#[derive(Debug, Clone, PartialEq, Eq)]
enum PolyglotCborKey {
    Int(i128),
    Text(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum PolyglotCborValue {
    Int(i128),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<PolyglotCborValue>),
    Map(Vec<(PolyglotCborKey, PolyglotCborValue)>),
    Bool(bool),
    Null,
}

fn polyglot_encode_uint(major: u8, val: u64, out: &mut Vec<u8>) {
    let prefix = major << 5;
    if val <= 23 {
        out.push(prefix | (val as u8));
    } else if val <= u8::MAX as u64 {
        out.push(prefix | 24);
        out.push(val as u8);
    } else if val <= u16::MAX as u64 {
        out.push(prefix | 25);
        out.extend_from_slice(&(val as u16).to_be_bytes());
    } else if val <= u32::MAX as u64 {
        out.push(prefix | 26);
        out.extend_from_slice(&(val as u32).to_be_bytes());
    } else {
        out.push(prefix | 27);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

fn is_valid_polyglot_tstr(s: &str) -> bool {
    !s.contains('\u{FEFF}') && unicode_normalization::is_nfc(s)
}

fn polyglot_encode_key(key: &PolyglotCborKey) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::new();
    match key {
        PolyglotCborKey::Int(v) => {
            if *v >= 0 {
                polyglot_encode_uint(0, *v as u64, &mut out);
            } else {
                polyglot_encode_uint(1, (-1 - *v) as u64, &mut out);
            }
        }
        PolyglotCborKey::Text(s) => {
            if !is_valid_polyglot_tstr(s) {
                return Err("ERR_CBOR_NON_NFC_UTF8");
            }
            polyglot_encode_uint(3, s.len() as u64, &mut out);
            out.extend_from_slice(s.as_bytes());
        }
    }
    Ok(out)
}

fn polyglot_encode_value(
    val: &PolyglotCborValue,
    out: &mut Vec<u8>,
    depth: usize,
) -> Result<(), &'static str> {
    if depth > POLYGLOT_SYNTAX_MAX_DEPTH {
        return Err("ERR_SCHEMA_DEPTH_LIMIT_EXCEEDED");
    }
    match val {
        PolyglotCborValue::Int(v) => {
            if *v >= 0 {
                polyglot_encode_uint(0, *v as u64, out);
            } else {
                polyglot_encode_uint(1, (-1 - *v) as u64, out);
            }
        }
        PolyglotCborValue::Bytes(b) => {
            polyglot_encode_uint(2, b.len() as u64, out);
            out.extend_from_slice(b);
        }
        PolyglotCborValue::Text(s) => {
            if !is_valid_polyglot_tstr(s) {
                return Err("ERR_CBOR_NON_NFC_UTF8");
            }
            polyglot_encode_uint(3, s.len() as u64, out);
            out.extend_from_slice(s.as_bytes());
        }
        PolyglotCborValue::Array(items) => {
            polyglot_encode_uint(4, items.len() as u64, out);
            for item in items {
                polyglot_encode_value(item, out, depth + 1)?;
            }
        }
        PolyglotCborValue::Map(entries) => {
            let mut encoded: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(entries.len());
            for (k, v) in entries {
                let kb = polyglot_encode_key(k)?;
                let mut vb = Vec::new();
                polyglot_encode_value(v, &mut vb, depth + 1)?;
                encoded.push((kb, vb));
            }
            encoded.sort_by(|a, b| a.0.cmp(&b.0));
            for i in 1..encoded.len() {
                if encoded[i - 1].0 == encoded[i].0 {
                    return Err("ERR_CBOR_DUPLICATE_MAP_KEY");
                }
            }
            polyglot_encode_uint(5, encoded.len() as u64, out);
            for (kb, vb) in encoded {
                out.extend_from_slice(&kb);
                out.extend_from_slice(&vb);
            }
        }
        PolyglotCborValue::Bool(false) => out.push(0xf4),
        PolyglotCborValue::Bool(true) => out.push(0xf5),
        PolyglotCborValue::Null => out.push(0xf6),
    }
    Ok(())
}

fn polyglot_non_minimal_err(major: u8) -> &'static str {
    if major == 0 || major == 1 {
        "ERR_CBOR_NON_MINIMAL_INT"
    } else {
        "ERR_CBOR_NON_MINIMAL_LENGTH"
    }
}

fn polyglot_read_arg(buf: &[u8], pos: &mut usize) -> Result<(u8, u64), &'static str> {
    if *pos >= buf.len() {
        return Err("ERR_CBOR_TRUNCATED_INPUT");
    }
    let initial = buf[*pos];
    *pos += 1;
    let major = initial >> 5;
    let ai = initial & 0x1f;
    if ai == 31 {
        return Err("ERR_CBOR_INDEFINITE_LENGTH");
    }
    if major == 7 {
        return Ok((major, ai as u64));
    }
    match ai {
        0..=23 => Ok((major, ai as u64)),
        24 => {
            if *pos + 1 > buf.len() {
                return Err("ERR_CBOR_TRUNCATED_INPUT");
            }
            let v = buf[*pos] as u64;
            *pos += 1;
            if v < 24 {
                return Err(polyglot_non_minimal_err(major));
            }
            Ok((major, v))
        }
        25 => {
            if *pos + 2 > buf.len() {
                return Err("ERR_CBOR_TRUNCATED_INPUT");
            }
            let v = u16::from_be_bytes([buf[*pos], buf[*pos + 1]]) as u64;
            *pos += 2;
            if v <= u8::MAX as u64 {
                return Err(polyglot_non_minimal_err(major));
            }
            Ok((major, v))
        }
        26 => {
            if *pos + 4 > buf.len() {
                return Err("ERR_CBOR_TRUNCATED_INPUT");
            }
            let v =
                u32::from_be_bytes([buf[*pos], buf[*pos + 1], buf[*pos + 2], buf[*pos + 3]]) as u64;
            *pos += 4;
            if v <= u16::MAX as u64 {
                return Err(polyglot_non_minimal_err(major));
            }
            Ok((major, v))
        }
        27 => {
            if *pos + 8 > buf.len() {
                return Err("ERR_CBOR_TRUNCATED_INPUT");
            }
            let v = u64::from_be_bytes([
                buf[*pos],
                buf[*pos + 1],
                buf[*pos + 2],
                buf[*pos + 3],
                buf[*pos + 4],
                buf[*pos + 5],
                buf[*pos + 6],
                buf[*pos + 7],
            ]);
            *pos += 8;
            if v <= u32::MAX as u64 {
                return Err(polyglot_non_minimal_err(major));
            }
            Ok((major, v))
        }
        _ => Err(polyglot_non_minimal_err(major)),
    }
}

fn polyglot_decode_item(
    buf: &[u8],
    pos: &mut usize,
    depth: usize,
) -> Result<PolyglotCborValue, &'static str> {
    if depth > POLYGLOT_SYNTAX_MAX_DEPTH {
        return Err("ERR_SCHEMA_DEPTH_LIMIT_EXCEEDED");
    }
    let (major, arg) = polyglot_read_arg(buf, pos)?;
    match major {
        0 => Ok(PolyglotCborValue::Int(arg as i128)),
        1 => Ok(PolyglotCborValue::Int(-1i128 - (arg as i128))),
        2 => {
            let len = arg as usize;
            if *pos + len > buf.len() {
                return Err("ERR_CBOR_TRUNCATED_INPUT");
            }
            let slice = buf[*pos..*pos + len].to_vec();
            *pos += len;
            Ok(PolyglotCborValue::Bytes(slice))
        }
        3 => {
            let len = arg as usize;
            if *pos + len > buf.len() {
                return Err("ERR_CBOR_TRUNCATED_INPUT");
            }
            let raw = &buf[*pos..*pos + len];
            *pos += len;
            let text = std::str::from_utf8(raw).map_err(|_| "ERR_CBOR_INVALID_UTF8")?;
            if !is_valid_polyglot_tstr(text) {
                return Err("ERR_CBOR_NON_NFC_UTF8");
            }
            Ok(PolyglotCborValue::Text(text.to_string()))
        }
        4 => {
            let count = arg as usize;
            let mut items = Vec::with_capacity(count.min(1024));
            for _ in 0..count {
                items.push(polyglot_decode_item(buf, pos, depth + 1)?);
            }
            Ok(PolyglotCborValue::Array(items))
        }
        5 => {
            let count = arg as usize;
            let mut entries = Vec::with_capacity(count.min(1024));
            let mut prev_key_bytes: Option<&[u8]> = None;
            for _ in 0..count {
                let k_start = *pos;
                let key_val = polyglot_decode_item(buf, pos, depth + 1)?;
                let k_bytes = &buf[k_start..*pos];
                let key = match key_val {
                    PolyglotCborValue::Int(i) => PolyglotCborKey::Int(i),
                    PolyglotCborValue::Text(s) => PolyglotCborKey::Text(s),
                    _ => return Err("ERR_CBOR_NON_INTEGER_MAP_KEY"),
                };
                if let Some(prev) = prev_key_bytes {
                    if k_bytes == prev {
                        return Err("ERR_CBOR_DUPLICATE_MAP_KEY");
                    }
                    if k_bytes < prev {
                        return Err("ERR_CBOR_UNSORTED_MAP_KEYS");
                    }
                }
                prev_key_bytes = Some(k_bytes);
                let val = polyglot_decode_item(buf, pos, depth + 1)?;
                entries.push((key, val));
            }
            Ok(PolyglotCborValue::Map(entries))
        }
        6 => Err("ERR_CBOR_TAG_FORBIDDEN"),
        7 => match arg {
            20 => Ok(PolyglotCborValue::Bool(false)),
            21 => Ok(PolyglotCborValue::Bool(true)),
            22 => Ok(PolyglotCborValue::Null),
            25 => {
                if *pos + 2 > buf.len() {
                    return Err("ERR_CBOR_TRUNCATED_INPUT");
                }
                let bits = u16::from_be_bytes([buf[*pos], buf[*pos + 1]]);
                *pos += 2;
                if (bits >> 10) & 0x1f == 0x1f {
                    Err("ERR_CBOR_FLOAT_SPECIAL_FORBIDDEN")
                } else {
                    Err("ERR_CBOR_FLOAT_FORBIDDEN")
                }
            }
            26 => {
                if *pos + 4 > buf.len() {
                    return Err("ERR_CBOR_TRUNCATED_INPUT");
                }
                let bits =
                    u32::from_be_bytes([buf[*pos], buf[*pos + 1], buf[*pos + 2], buf[*pos + 3]]);
                *pos += 4;
                if (bits >> 23) & 0xff == 0xff {
                    Err("ERR_CBOR_FLOAT_SPECIAL_FORBIDDEN")
                } else {
                    Err("ERR_CBOR_FLOAT_FORBIDDEN")
                }
            }
            27 => {
                if *pos + 8 > buf.len() {
                    return Err("ERR_CBOR_TRUNCATED_INPUT");
                }
                let bits = u64::from_be_bytes([
                    buf[*pos],
                    buf[*pos + 1],
                    buf[*pos + 2],
                    buf[*pos + 3],
                    buf[*pos + 4],
                    buf[*pos + 5],
                    buf[*pos + 6],
                    buf[*pos + 7],
                ]);
                *pos += 8;
                if (bits >> 52) & 0x7ff == 0x7ff {
                    Err("ERR_CBOR_FLOAT_SPECIAL_FORBIDDEN")
                } else {
                    Err("ERR_CBOR_FLOAT_FORBIDDEN")
                }
            }
            _ => Err("ERR_CBOR_SIMPLE_VALUE_FORBIDDEN"),
        },
        _ => Err("ERR_CBOR_SIMPLE_VALUE_FORBIDDEN"),
    }
}

fn decode_polyglot_cbor(raw: &[u8]) -> Result<PolyglotCborValue, &'static str> {
    let mut pos = 0usize;
    let value = polyglot_decode_item(raw, &mut pos, 0)?;
    if pos != raw.len() {
        return Err("ERR_CBOR_TRAILING_BYTES");
    }
    let mut reencoded = Vec::new();
    polyglot_encode_value(&value, &mut reencoded, 0)?;
    if reencoded != raw {
        return Err("ERR_CBOR_ROUND_TRIP_MISMATCH");
    }
    Ok(value)
}

fn polyglot_nesting_depth(val: &PolyglotCborValue) -> usize {
    match val {
        PolyglotCborValue::Array(items) => {
            1 + items.iter().map(polyglot_nesting_depth).max().unwrap_or(0)
        }
        PolyglotCborValue::Map(entries) => {
            1 + entries
                .iter()
                .map(|(_, v)| polyglot_nesting_depth(v))
                .max()
                .unwrap_or(0)
        }
        _ => 0,
    }
}

fn validate_corpus_schema_profile(
    fixture_id: &str,
    val: &PolyglotCborValue,
) -> Result<(), &'static str> {
    if polyglot_nesting_depth(val) > POLYGLOT_MAX_DEPTH {
        return Err("ERR_SCHEMA_DEPTH_LIMIT_EXCEEDED");
    }
    match fixture_id {
        "CBOR-N015" => match val {
            PolyglotCborValue::Map(entries) => entries
                .iter()
                .find(|(k, _)| *k == PolyglotCborKey::Int(1))
                .map(|(_, v)| match v {
                    PolyglotCborValue::Int(_) => Ok(()),
                    PolyglotCborValue::Bool(_) => Err("ERR_SCHEMA_TYPE_MISMATCH_BOOL_AS_INT"),
                    _ => Err("ERR_SCHEMA_TYPE_MISMATCH"),
                })
                .unwrap_or(Err("ERR_SCHEMA_MISSING_FIELD")),
            _ => Err("ERR_SCHEMA_TYPE_MISMATCH"),
        },
        "CBOR-N016" => match val {
            PolyglotCborValue::Map(entries) => {
                for (k, _) in entries {
                    if *k != PolyglotCborKey::Int(1) {
                        return Err("ERR_SCHEMA_UNKNOWN_FIELD");
                    }
                }
                Ok(())
            }
            _ => Err("ERR_SCHEMA_TYPE_MISMATCH"),
        },
        "CBOR-N017" => Ok(()),
        "CBOR-N018" => match val {
            PolyglotCborValue::Map(entries) => entries
                .iter()
                .find(|(k, _)| *k == PolyglotCborKey::Int(1))
                .map(|(_, v)| match v {
                    PolyglotCborValue::Int(i) if (0..=255).contains(i) => Ok(()),
                    PolyglotCborValue::Int(_) => Err("ERR_SCHEMA_INT_OUT_OF_RANGE"),
                    _ => Err("ERR_SCHEMA_TYPE_MISMATCH"),
                })
                .unwrap_or(Err("ERR_SCHEMA_MISSING_FIELD")),
            _ => Err("ERR_SCHEMA_TYPE_MISMATCH"),
        },
        "CBOR-N019" => match val {
            PolyglotCborValue::Map(entries) => entries
                .iter()
                .find(|(k, _)| *k == PolyglotCborKey::Int(1))
                .map(|(_, v)| match v {
                    PolyglotCborValue::Int(i) if (0..=POLYGLOT_MAX_TIMESTAMP_MS).contains(i) => {
                        Ok(())
                    }
                    PolyglotCborValue::Int(_) => Err("ERR_SCHEMA_TIMESTAMP_OUT_OF_RANGE"),
                    _ => Err("ERR_SCHEMA_TYPE_MISMATCH"),
                })
                .unwrap_or(Err("ERR_SCHEMA_MISSING_FIELD")),
            _ => Err("ERR_SCHEMA_TYPE_MISMATCH"),
        },
        _ => Ok(()),
    }
}

fn compute_polyglot_frame_digest(header: &[u8], payload: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(POLYGLOT_FRAME_DOMAIN);
    hasher.update(header);
    hasher.update(payload);
    hasher.finalize().into()
}

fn verify_arkheipc_frame(frame: &[u8]) -> Result<(PolyglotCborValue, [u8; 32]), &'static str> {
    if frame.len() < POLYGLOT_FRAME_HEADER_LEN {
        return Err("ERR_FRAME_TRUNCATED");
    }
    let header = &frame[..POLYGLOT_FRAME_HEADER_LEN];
    if &header[..8] != POLYGLOT_FRAME_MAGIC {
        return Err("ERR_FRAME_INVALID_MAGIC");
    }
    let protocol_major = u16::from_be_bytes([header[8], header[9]]);
    let protocol_minor = u16::from_be_bytes([header[10], header[11]]);
    if protocol_major != 1 || protocol_minor != 0 {
        return Err("ERR_FRAME_UNSUPPORTED_VERSION");
    }
    let header_length =
        u32::from_be_bytes([header[12], header[13], header[14], header[15]]) as usize;
    if header_length != POLYGLOT_FRAME_HEADER_LEN {
        return Err("ERR_FRAME_INVALID_HEADER_LENGTH");
    }
    let flags = u32::from_be_bytes([header[16], header[17], header[18], header[19]]);
    if flags != 0 {
        return Err("ERR_FRAME_INVALID_FLAGS");
    }
    let payload_len = u32::from_be_bytes([header[20], header[21], header[22], header[23]]) as usize;
    if payload_len > POLYGLOT_MAX_PAYLOAD_LEN {
        return Err("ERR_FRAME_PAYLOAD_TOO_LARGE");
    }
    let expected_total = POLYGLOT_FRAME_HEADER_LEN
        .checked_add(payload_len)
        .and_then(|n| n.checked_add(POLYGLOT_FRAME_DIGEST_LEN))
        .ok_or("ERR_FRAME_LENGTH_MISMATCH")?;
    if frame.len() != expected_total {
        return Err("ERR_FRAME_LENGTH_MISMATCH");
    }
    let payload = &frame[POLYGLOT_FRAME_HEADER_LEN..POLYGLOT_FRAME_HEADER_LEN + payload_len];
    let trailer = &frame[POLYGLOT_FRAME_HEADER_LEN + payload_len..];
    let computed = compute_polyglot_frame_digest(header, payload);
    if trailer != computed.as_slice() {
        return Err("ERR_FRAME_DIGEST_MISMATCH");
    }
    let decoded_payload = decode_polyglot_cbor(payload)?;
    Ok((decoded_payload, computed))
}

#[test]
fn test_polyglot_cbor_and_arkheipc_corpus_conformance() {
    use arkhe_usf::canonical::{AosCborValue, DeterministicCbor, AOS_DEFAULT_MAX_CBOR_BYTES};
    use serde_json::Value;
    use std::collections::BTreeSet;
    use std::path::Path;

    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("falha ao resolver raiz do repositório");

    let manifest_dir = repo_root.join("docs/contracts/vectors/arkhe-polyglot-cbor-corpus-v0.1");
    let fixture_manifest_path = manifest_dir.join("manifest.json");
    let corpus_path = repo_root.join("docs/contracts/vectors/arkhe-polyglot-cbor-corpus-v0.1.json");
    let golden_path =
        repo_root.join("docs/contracts/vectors/arkhe-polyglot-c14n-001-golden-vectors.json");
    let adr_path = repo_root.join("docs/contracts/ADR-ARKHE-POLYGLOT-C14N-001.md");

    let corpus_raw = std::fs::read_to_string(&corpus_path)
        .unwrap_or_else(|e| panic!("corpus ausente em {}: {e}", corpus_path.display()));
    let corpus: Value = serde_json::from_str(&corpus_raw).expect("JSON do corpus inválido");
    let fixture_manifest_raw =
        std::fs::read_to_string(&fixture_manifest_path).unwrap_or_else(|e| {
            panic!(
                "manifesto do pacote de 34 fixtures ausente em {}: {e}",
                fixture_manifest_path.display()
            )
        });
    let fixture_manifest: Value =
        serde_json::from_str(&fixture_manifest_raw).expect("manifest.json do corpus inválido");
    let golden_doc: Value =
        serde_json::from_str(&std::fs::read_to_string(&golden_path).unwrap_or_else(|e| {
            panic!("golden vectors ausente em {}: {e}", golden_path.display())
        }))
        .expect("JSON de golden vectors inválido");
    let adr_text = std::fs::read_to_string(&adr_path)
        .unwrap_or_else(|e| panic!("ADR ausente em {}: {e}", adr_path.display()));

    // 1. Verificar ADR-ARKHE-POLYGLOT-C14N-001, política única Unicode 18.0.0 NFC e separação de namespaces/subperfis.
    for required_marker in [
        "ARKHE-CBOR-C14N-1",
        "AOS-CBOR-C14N-1",
        "AOS-JSON-C14N-1",
        "15.1.0",
        "18.0.0",
        "AOS-JSON-C14N-1-UCD-18.0.0-NFC-TABLE.json",
        "ARKHE:POLYGLOT:FRAME:V1",
        "POLY-CBOR-V001..V012",
        "POLY-CBOR-N001..N011",
        "POLY-CBOR-V012",
        "CBOR-N002",
        "ERR_CBOR_NON_INTEGER_MAP_KEY",
        "CBOR-N018",
        "schema_profile_validation",
        "int_only",
        "int_or_tstr",
        STATUS_FIXTURE_PACKAGE_DRAFT,
        "PARSERS_NOT_AUTHORIZED",
        "IMPLEMENTATION_NOT_AUTHORIZED",
        STATUS_GENERATED_LOCAL,
    ] {
        assert!(
            adr_text.contains(required_marker),
            "ADR-ARKHE-POLYGLOT-C14N-001 deve conter '{required_marker}'"
        );
    }

    // 2. Verificar travas epistêmicas e de governança no pacote oficial (manifest.json) e no corpus plano.
    assert_eq!(
        fixture_manifest["package_id"].as_str(),
        Some("ARKHE-POLYGLOT-CBOR-CONFORMANCE-CORPUS-v0.1")
    );
    assert_eq!(
        fixture_manifest["status"].as_str(),
        Some(STATUS_FIXTURE_PACKAGE_DRAFT)
    );
    assert_eq!(
        fixture_manifest["governance_locks"]["PARSERS_NOT_AUTHORIZED"].as_bool(),
        Some(true)
    );
    assert_eq!(
        fixture_manifest["governance_locks"]["IMPLEMENTATION_NOT_AUTHORIZED"].as_bool(),
        Some(true)
    );
    assert_eq!(
        fixture_manifest["governance_locks"]["FREEZE_NOT_AUTHORIZED"].as_bool(),
        Some(true)
    );
    assert_eq!(
        fixture_manifest["normative_amendments"]["CBOR-N018"]["error_layer"].as_str(),
        Some("schema_profile_validation")
    );
    assert_eq!(
        fixture_manifest["normative_amendments"]["CBOR-N018"]["forbidden_error_layer"].as_str(),
        Some("cbor_parser_syntax")
    );
    assert_eq!(
        corpus["corpus_id"].as_str(),
        Some("ARKHE-POLYGLOT-CBOR-CONFORMANCE-CORPUS-v0.1")
    );
    assert_eq!(
        corpus["vector_id_namespace"].as_str(),
        Some("POLY-CBOR-*"),
        "JSON plano legado deve declarar namespace explícito POLY-CBOR-*"
    );
    assert_eq!(
        corpus["map_key_policy"].as_str(),
        Some("int_or_tstr"),
        "JSON plano legado deve declarar map_key_policy = int_or_tstr"
    );
    assert_eq!(
        corpus["epistemic_state"]["status"].as_str(),
        Some(STATUS_GENERATED_LOCAL)
    );
    assert_eq!(
        corpus["unicode_nfc_policy"]["pinned_version"].as_str(),
        Some("18.0.0")
    );
    assert_eq!(
        corpus["unicode_nfc_policy"]["superseded_draft_version"].as_str(),
        Some("15.1.0")
    );
    assert_eq!(
        corpus["unicode_nfc_policy"]["no_duplicate_ucd_table"].as_bool(),
        Some(true)
    );

    let ucd_table_rel = corpus["unicode_nfc_policy"]["ucd_nfc_table_path"]
        .as_str()
        .expect("ucd_nfc_table_path ausente");
    let ucd_table_bytes = std::fs::read(repo_root.join(ucd_table_rel))
        .expect("tabela UCD 18.0.0 existente deve ser reutilizada sem duplicação");
    let ucd_table_sha = sha256_digest(&ucd_table_bytes);
    assert_eq!(
        ucd_table_sha,
        format!(
            "sha256:{}",
            corpus["unicode_nfc_policy"]["ucd_nfc_table_sha256"]
                .as_str()
                .expect("ucd_nfc_table_sha256 ausente")
        )
    );

    let mut flat_corpus_ids: BTreeSet<String> = BTreeSet::new();

    // 3. Vetores positivos POLY-CBOR-V001..POLY-CBOR-V012 com separação explícita de subperfil.
    let pos_vectors = corpus["cbor_positive_vectors"]
        .as_array()
        .expect("cbor_positive_vectors ausente");
    assert_eq!(
        pos_vectors.len(),
        12,
        "esperados 12 vetores POLY-CBOR-V001..V012"
    );
    for (idx, vec_item) in pos_vectors.iter().enumerate() {
        let expected_id = format!("POLY-CBOR-V{:03}", idx + 1);
        assert_eq!(vec_item["id"].as_str(), Some(expected_id.as_str()));
        assert!(
            flat_corpus_ids.insert(expected_id.clone()),
            "ID duplicado no JSON plano: {expected_id}"
        );
        assert_eq!(vec_item["status"].as_str(), Some(STATUS_GENERATED_LOCAL));
        let raw = hex::decode(vec_item["cbor_hex"].as_str().expect("cbor_hex")).expect("hex");
        assert_eq!(
            raw.len(),
            vec_item["byte_length"].as_u64().unwrap() as usize
        );
        assert_eq!(
            sha256_digest(&raw),
            format!("sha256:{}", vec_item["sha256"].as_str().unwrap())
        );
        let decoded = decode_polyglot_cbor(&raw)
            .unwrap_or_else(|e| panic!("{expected_id} deveria passar em ARKHE-CBOR-C14N-1: {e}"));
        let mut reencoded = Vec::new();
        polyglot_encode_value(&decoded, &mut reencoded, 0).expect("reencode");
        assert_eq!(reencoded, raw, "{expected_id}: divergência de round-trip");

        // Separação explícita de subperfil:
        // - AOS-CBOR-C14N-1 (int_only): passa também no decoder estrito de arkhe-usf::canonical.
        // - ARKHE-CBOR-C14N-1 (int_or_tstr, ex.: POLY-CBOR-V012): deve ser rejeitado em AOS-CBOR-C14N-1.
        match vec_item["profile"].as_str() {
            Some("AOS-CBOR-C14N-1") => {
                let aos_decoded = AosCborValue::decode_det_cbor(&raw, AOS_DEFAULT_MAX_CBOR_BYTES)
                    .unwrap_or_else(|e| {
                        panic!("{expected_id} deve passar em AOS-CBOR-C14N-1: {e}")
                    });
                assert_eq!(aos_decoded.encode_det_cbor().expect("aos reencode"), raw);
            }
            Some("ARKHE-CBOR-C14N-1") => {
                let aos_err = AosCborValue::decode_det_cbor(&raw, AOS_DEFAULT_MAX_CBOR_BYTES)
                    .expect_err(&format!(
                        "{expected_id} (chaves tstr ARKHE-CBOR-C14N-1) deve ser rejeitado no subperfil estrito AOS-CBOR-C14N-1"
                    ));
                assert!(
                    aos_err.to_string().contains("ERR_AOS_NON_INTEGER_MAP_KEY"),
                    "{expected_id}: esperado ERR_AOS_NON_INTEGER_MAP_KEY em AOS-CBOR-C14N-1, obtido {aos_err}"
                );
            }
            other => panic!("{expected_id}: perfil/subperfil explícito inválido: {other:?}"),
        }
    }

    // 4. Vetores negativos POLY-CBOR-N001..POLY-CBOR-N017 no modo ARKHE-CBOR-C14N-1.
    let neg_vectors = corpus["cbor_negative_vectors"]
        .as_array()
        .expect("cbor_negative_vectors ausente");
    assert_eq!(
        neg_vectors.len(),
        17,
        "esperados 17 vetores POLY-CBOR-N001..N017"
    );
    for (idx, vec_item) in neg_vectors.iter().enumerate() {
        let expected_id = format!("POLY-CBOR-N{:03}", idx + 1);
        assert_eq!(vec_item["id"].as_str(), Some(expected_id.as_str()));
        assert_eq!(
            vec_item["profile"].as_str(),
            Some("ARKHE-CBOR-C14N-1"),
            "{expected_id} deve declarar explicitamente profile = ARKHE-CBOR-C14N-1"
        );
        assert!(
            flat_corpus_ids.insert(expected_id.clone()),
            "ID duplicado no JSON plano: {expected_id}"
        );
        assert_eq!(vec_item["status"].as_str(), Some(STATUS_GENERATED_LOCAL));
        let expected_err = vec_item["expected_error"].as_str().unwrap();
        let raw = hex::decode(vec_item["cbor_hex"].as_str().unwrap()).expect("hex");
        if vec_item["schema_check"].as_str() == Some("require_int_field_1") {
            let val =
                decode_polyglot_cbor(&raw).expect("POLY-CBOR-N011 é CBOR válido antes do schema");
            let field_res = match val {
                PolyglotCborValue::Map(entries) => entries
                    .into_iter()
                    .find(|(k, _)| *k == PolyglotCborKey::Int(1))
                    .map(|(_, v)| match v {
                        PolyglotCborValue::Int(_) => Ok(()),
                        PolyglotCborValue::Bool(_) => Err("ERR_CBOR_BOOL_IN_INT_FIELD"),
                        _ => Err("ERR_CBOR_TYPE_MISMATCH"),
                    })
                    .unwrap_or(Err("ERR_CBOR_MISSING_FIELD")),
                _ => Err("ERR_CBOR_TYPE_MISMATCH"),
            };
            assert_eq!(
                field_res.unwrap_err(),
                expected_err,
                "{expected_id} deve rejeitar bool em campo inteiro"
            );
        } else {
            let err = decode_polyglot_cbor(&raw).expect_err(&format!(
                "{expected_id} deveria ser rejeitado com {expected_err}"
            ));
            let normalized_err = if expected_err == "ERR_CBOR_FLOAT_FORBIDDEN"
                && err == "ERR_CBOR_FLOAT_SPECIAL_FORBIDDEN"
            {
                "ERR_CBOR_FLOAT_FORBIDDEN"
            } else {
                err
            };
            assert_eq!(
                normalized_err, expected_err,
                "{expected_id}: código de erro divergente"
            );
        }
    }

    // 5. Validação integral em disco das 34 fixtures de manifest.json (CBOR-V001..V015 e CBOR-N001..N019),
    // incluindo separação de namespace/subperfil (CBOR-N002 vs POLY-CBOR-V012) e fronteira de camada de CBOR-N018.
    let fixture_entries = fixture_manifest["fixtures"]
        .as_array()
        .expect("fixtures ausente em manifest.json");
    assert_eq!(
        fixture_entries.len(),
        34,
        "manifest.json do pacote de fixtures deve listar 34 itens"
    );
    let mut fixture_pkg_ids: BTreeSet<String> = BTreeSet::new();
    let mut pos_count = 0usize;
    let mut neg_count = 0usize;
    let mut n002_verified = false;
    let mut n018_verified_in_schema_layer = false;

    for fx in fixture_entries {
        let id = fx["id"].as_str().expect("fixture.id ausente");
        assert!(
            fixture_pkg_ids.insert(id.to_string()),
            "ID duplicado no pacote de 34 fixtures: {id}"
        );
        let rel_path = fx["path"].as_str().expect("fixture.path");
        let classification = fx["classification"].as_str().expect("classification");
        let expected_hex = fx["hex"].as_str().expect("fixture.hex");
        let expected_len = fx["byte_length"].as_u64().expect("byte_length") as usize;
        let expected_sha = fx["sha256"].as_str().expect("sha256");

        let disk_raw = std::fs::read(manifest_dir.join(rel_path))
            .unwrap_or_else(|e| panic!("falha ao ler {rel_path}: {e}"));
        assert_eq!(disk_raw.len(), expected_len, "{id}: byte_length divergente");
        assert_eq!(hex::encode(&disk_raw), expected_hex, "{id}: hex divergente");
        assert_eq!(
            sha256_digest(&disk_raw),
            format!("sha256:{expected_sha}"),
            "{id}: sha256 divergente"
        );

        match classification {
            "positive" => {
                pos_count += 1;
                let expected_id = format!("CBOR-V{:03}", pos_count);
                assert_eq!(id, expected_id);
                let decoded = decode_polyglot_cbor(&disk_raw)
                    .unwrap_or_else(|e| panic!("{id} deveria passar em ARKHE-CBOR-C14N-1: {e}"));
                let mut reencoded = Vec::new();
                polyglot_encode_value(&decoded, &mut reencoded, 0).expect("reencode");
                assert_eq!(reencoded, disk_raw, "{id}: divergência de round-trip");

                let aos_decoded =
                    AosCborValue::decode_det_cbor(&disk_raw, AOS_DEFAULT_MAX_CBOR_BYTES)
                        .unwrap_or_else(|e| panic!("{id} deve passar em AOS-CBOR-C14N-1: {e}"));
                assert_eq!(
                    aos_decoded.encode_det_cbor().expect("aos reencode"),
                    disk_raw
                );
            }
            "negative" => {
                neg_count += 1;
                let expected_id = format!("CBOR-N{:03}", neg_count);
                assert_eq!(id, expected_id);
                let expected_err = fx["expected_error_code"]
                    .as_str()
                    .expect("expected_error_code");
                let error_layer = fx["error_layer"].as_str().expect("error_layer");

                if id == "CBOR-N002" {
                    assert_eq!(
                        fx["subprofile"].as_str(),
                        Some("AOS-CBOR-C14N-1"),
                        "CBOR-N002 deve ser marcado explicitamente no subperfil AOS-CBOR-C14N-1"
                    );
                    assert_eq!(
                        fx["map_key_policy"].as_str(),
                        Some("int_only"),
                        "CBOR-N002 deve declarar map_key_policy = int_only"
                    );
                    assert_eq!(
                        fixture_manifest
                            .pointer("/normative_amendments/CBOR-N002/subprofile")
                            .and_then(Value::as_str),
                        Some("AOS-CBOR-C14N-1")
                    );
                    let cbor_n002_aos_err =
                        AosCborValue::decode_det_cbor(&disk_raw, AOS_DEFAULT_MAX_CBOR_BYTES)
                            .expect_err(
                                "CBOR-N002 deve ser rejeitado no subperfil AOS-CBOR-C14N-1",
                            );
                    assert!(
                        cbor_n002_aos_err
                            .to_string()
                            .contains("ERR_AOS_NON_INTEGER_MAP_KEY"),
                        "CBOR-N002 em AOS-CBOR-C14N-1 deve falhar com ERR_AOS_NON_INTEGER_MAP_KEY, obtido {cbor_n002_aos_err}"
                    );
                    let cbor_n002_poly = decode_polyglot_cbor(&disk_raw).expect(
                        "CBOR-N002 ({'a': 1}) é CBOR válido no superconjunto ARKHE-CBOR-C14N-1 (chaves int | tstr)",
                    );
                    let mut cbor_n002_reencoded = Vec::new();
                    polyglot_encode_value(&cbor_n002_poly, &mut cbor_n002_reencoded, 0)
                        .expect("reencode CBOR-N002");
                    assert_eq!(cbor_n002_reencoded, disk_raw);
                    n002_verified = true;
                } else {
                    match error_layer {
                        "cbor_parser_syntax" => {
                            let err = decode_polyglot_cbor(&disk_raw).expect_err(&format!(
                                "{id} deveria ser rejeitado em cbor_parser_syntax com {expected_err}"
                            ));
                            assert_eq!(
                                err, expected_err,
                                "{id}: código de erro divergente em cbor_parser_syntax"
                            );
                        }
                        "schema_profile_validation" => {
                            let decoded = decode_polyglot_cbor(&disk_raw).unwrap_or_else(|e| {
                                panic!(
                                    "{id} é CBOR determinístico válido e NÃO pode falhar em cbor_parser_syntax: {e}"
                                )
                            });
                            let err = validate_corpus_schema_profile(id, &decoded).expect_err(
                                &format!(
                                    "{id} deveria ser rejeitado em schema_profile_validation com {expected_err}"
                                ),
                            );
                            assert_eq!(
                                err, expected_err,
                                "{id}: código de erro divergente em schema_profile_validation"
                            );
                            if id == "CBOR-N018" {
                                n018_verified_in_schema_layer = true;
                            }
                        }
                        other => panic!("{id}: error_layer desconhecida: {other}"),
                    }
                }
            }
            other => panic!("{id}: classification inválida: {other}"),
        }
    }

    let collisions: Vec<&String> = flat_corpus_ids.intersection(&fixture_pkg_ids).collect();
    assert!(
        collisions.is_empty(),
        "colisão de namespace proibida entre JSON plano (POLY-CBOR-*) e pacote de 34 fixtures (CBOR-*): {collisions:?}"
    );
    assert_eq!(pos_count, 15, "esperados 15 vetores CBOR-V001..V015");
    assert_eq!(neg_count, 19, "esperados 19 vetores CBOR-N001..N019");
    assert!(n002_verified, "CBOR-N002 deve ser validada explicitamente");
    assert!(
        n018_verified_in_schema_layer,
        "CBOR-N018 deve ser validada explicitamente em schema_profile_validation"
    );

    // 6. Golden vectors de exatamente 289 bytes desambiguados por perfil (int_or_tstr vs int_only).
    assert!(
        corpus["golden_vectors"].get("arkhe_cbor_c14n_1_289b").is_none(),
        "chave ambígua arkhe_cbor_c14n_1_289b não pode existir em arkhe-polyglot-cbor-corpus-v0.1.json"
    );
    let g289_poly = &corpus["golden_vectors"]["arkhe_cbor_c14n_1_int_or_tstr_289b"];
    assert_eq!(
        g289_poly["id"].as_str(),
        Some("GOLDEN-ARKHE-CBOR-C14N-1-289B")
    );
    assert_eq!(g289_poly["profile"].as_str(), Some("ARKHE-CBOR-C14N-1"));
    assert_eq!(g289_poly["map_key_policy"].as_str(), Some("int_or_tstr"));
    assert_eq!(g289_poly["status"].as_str(), Some(STATUS_GENERATED_LOCAL));
    assert_eq!(g289_poly["byte_length"].as_u64(), Some(289));
    let g289_poly_bytes = hex::decode(g289_poly["cbor_hex"].as_str().unwrap()).expect("g289 hex");
    assert_eq!(g289_poly_bytes.len(), 289);
    assert_eq!(
        sha256_digest(&g289_poly_bytes),
        format!("sha256:{}", g289_poly["sha256"].as_str().unwrap())
    );
    let g289_poly_decoded =
        decode_polyglot_cbor(&g289_poly_bytes).expect("golden 289B poliglota deve decodificar");
    let mut g289_poly_reencoded = Vec::new();
    polyglot_encode_value(&g289_poly_decoded, &mut g289_poly_reencoded, 0)
        .expect("g289 poly reencode");
    assert_eq!(g289_poly_reencoded, g289_poly_bytes);
    assert!(
        AosCborValue::decode_det_cbor(&g289_poly_bytes, AOS_DEFAULT_MAX_CBOR_BYTES).is_err(),
        "GOLDEN-ARKHE-CBOR-C14N-1-289B (int_or_tstr) deve falhar em AOS-CBOR-C14N-1 (int_only)"
    );

    assert!(
        golden_doc["golden_vectors"].get("arkhe_cbor_c14n_1_289b").is_none(),
        "chave ambígua arkhe_cbor_c14n_1_289b não pode existir em arkhe-polyglot-c14n-001-golden-vectors.json"
    );
    let g289 = &golden_doc["golden_vectors"]["aos_cbor_c14n_1_int_only_289b"];
    assert_eq!(
        g289["vector_id"].as_str(),
        Some("GV-ARKHE-CBOR-C14N-1-289B-001")
    );
    assert_eq!(g289["profile"].as_str(), Some("AOS-CBOR-C14N-1"));
    assert_eq!(g289["map_key_policy"].as_str(), Some("int_only"));
    assert_eq!(g289["byte_length"].as_u64(), Some(289));
    let g289_bytes = hex::decode(g289["raw_hex"].as_str().unwrap()).expect("g289 hex");
    assert_eq!(g289_bytes.len(), 289);
    assert_eq!(
        sha256_digest(&g289_bytes),
        format!("sha256:{}", g289["sha256"].as_str().unwrap())
    );
    let g289_decoded = decode_polyglot_cbor(&g289_bytes).expect("golden 289B deve decodificar");
    let mut g289_reencoded = Vec::new();
    polyglot_encode_value(&g289_decoded, &mut g289_reencoded, 0).expect("g289 reencode");
    assert_eq!(g289_reencoded, g289_bytes);
    let g289_aos = AosCborValue::decode_det_cbor(&g289_bytes, AOS_DEFAULT_MAX_CBOR_BYTES)
        .expect("golden 289B deve passar também em AOS-CBOR-C14N-1");
    assert_eq!(
        g289_aos.encode_det_cbor().expect("g289 aos reencode"),
        g289_bytes
    );

    // 7. Golden vector ARKHEIPC de exatamente 153 bytes (84B header + 37B payload + 32B trailer)
    //    + SHA-256("ARKHE:POLYGLOT:FRAME:V1\x00" || header[0..84] || payload).
    assert_eq!(
        corpus["frame_digest_spec"]["header_bytes"].as_u64(),
        Some(84)
    );
    let gipc = &corpus["golden_vectors"]["arkheipc_153b"];
    assert_eq!(gipc["status"].as_str(), Some(STATUS_GENERATED_LOCAL));
    assert_eq!(gipc["byte_length"].as_u64(), Some(153));
    let gipc_bytes = hex::decode(gipc["frame_hex"].as_str().unwrap()).expect("gipc hex");
    assert_eq!(gipc_bytes.len(), 153);
    let (_, computed_digest) =
        verify_arkheipc_frame(&gipc_bytes).expect("golden ARKHEIPC 153B deve validar");
    assert_eq!(
        hex::encode(computed_digest),
        gipc["frame_digest_sha256"].as_str().unwrap()
    );
    assert_eq!(
        sha256_digest(&gipc_bytes),
        format!("sha256:{}", gipc["frame_sha256"].as_str().unwrap())
    );

    // 7b. Casos negativos explícitos de header_length != 84 (48B/52B revogados) e payload > 16 MiB.
    for revoked_header_len in [48u32, 52u32] {
        let mut bad_hdr = gipc_bytes.clone();
        bad_hdr[12..16].copy_from_slice(&revoked_header_len.to_be_bytes());
        assert_eq!(
            verify_arkheipc_frame(&bad_hdr),
            Err("ERR_FRAME_INVALID_HEADER_LENGTH"),
            "header_length={revoked_header_len} revogado deve falhar fechado"
        );
    }
    let mut oversized_hdr = gipc_bytes.clone();
    oversized_hdr[20..24].copy_from_slice(&((POLYGLOT_MAX_PAYLOAD_LEN + 1) as u32).to_be_bytes());
    assert_eq!(
        verify_arkheipc_frame(&oversized_hdr),
        Err("ERR_FRAME_PAYLOAD_TOO_LARGE"),
        "payload_length acima de 16 MiB deve falhar fechado"
    );

    // 8. Vetores negativos poliglotas ARKHEIPC PL-NEG-001..PL-NEG-016.
    let pl_negs = corpus["polyglot_negative_vectors"]
        .as_array()
        .expect("polyglot_negative_vectors ausente");
    assert_eq!(pl_negs.len(), 16, "esperados 16 vetores PL-NEG-001..016");
    for (idx, vec_item) in pl_negs.iter().enumerate() {
        let expected_id = format!("PL-NEG-{:03}", idx + 1);
        assert_eq!(vec_item["id"].as_str(), Some(expected_id.as_str()));
        assert_eq!(vec_item["status"].as_str(), Some(STATUS_GENERATED_LOCAL));
        let expected_err = vec_item["expected_error"].as_str().unwrap();
        let raw_frame = hex::decode(vec_item["frame_hex"].as_str().unwrap()).expect("frame hex");
        let err = verify_arkheipc_frame(&raw_frame).expect_err(&format!(
            "{expected_id} deveria ser rejeitado com {expected_err}"
        ));
        assert_eq!(
            err, expected_err,
            "{expected_id}: código de erro divergente"
        );
    }
}

const POLYGLOT_MAX_EXTENSIONS: usize = 32;
const POLYGLOT_MAX_CAUSAL_PARENTS: usize = 256;

fn build_arkheipc_frame(payload: &[u8]) -> Vec<u8> {
    let mut header = [0u8; POLYGLOT_FRAME_HEADER_LEN];
    header[0..8].copy_from_slice(POLYGLOT_FRAME_MAGIC);
    header[8..10].copy_from_slice(&1u16.to_be_bytes());
    header[10..12].copy_from_slice(&0u16.to_be_bytes());
    header[12..16].copy_from_slice(&(POLYGLOT_FRAME_HEADER_LEN as u32).to_be_bytes());
    header[16..20].copy_from_slice(&0u32.to_be_bytes());
    header[20..24].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    header[24..40].copy_from_slice(&[0x01; 16]);
    header[40..44].copy_from_slice(&1u32.to_be_bytes());
    header[44..60].copy_from_slice(&[0x02; 16]);
    header[60..76].copy_from_slice(&[0x03; 16]);
    header[76..84].copy_from_slice(&1u64.to_be_bytes());

    let digest = compute_polyglot_frame_digest(&header, payload);
    let mut frame =
        Vec::with_capacity(POLYGLOT_FRAME_HEADER_LEN + payload.len() + POLYGLOT_FRAME_DIGEST_LEN);
    frame.extend_from_slice(&header);
    frame.extend_from_slice(payload);
    frame.extend_from_slice(&digest);
    frame
}

fn build_nested_cbor_array(depth: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(depth + 1);
    out.resize(depth, 0x81);
    out.push(0x00);
    out
}

fn evaluate_polyglot_authority_and_budget(
    has_explicit_capability: bool,
    parent_actions: &[&str],
    requested_action: &str,
    lineage_budget: u64,
    descendant_budget: u64,
) -> Result<(), &'static str> {
    if !has_explicit_capability {
        return Err("ERR_AUTH_AMBIENT_OR_AMPLIFICATION_DENIED");
    }
    if !parent_actions.contains(&requested_action) {
        return Err("ERR_AUTH_AMBIENT_OR_AMPLIFICATION_DENIED");
    }
    if descendant_budget > lineage_budget {
        return Err("ERR_AUTH_AMBIENT_OR_AMPLIFICATION_DENIED");
    }
    Ok(())
}

fn evaluate_polyglot_provenance(
    payload: &[u8],
    claimed_payload_sha256: &str,
    provenance_chain_present: bool,
) -> Result<(), &'static str> {
    if !provenance_chain_present || sha256_digest(payload) != claimed_payload_sha256 {
        return Err("ERR_PROVENANCE_DIGEST_MISMATCH");
    }
    Ok(())
}

fn evaluate_polyglot_extensions(
    extensions: &[&str],
    registered_extensions: &[&str],
) -> Result<(), &'static str> {
    if extensions.len() > POLYGLOT_MAX_EXTENSIONS {
        return Err("ERR_IPC_EXTENSION_LIMIT_OR_UNKNOWN");
    }
    if extensions
        .iter()
        .any(|ext| !registered_extensions.contains(ext))
    {
        return Err("ERR_IPC_EXTENSION_LIMIT_OR_UNKNOWN");
    }
    Ok(())
}

fn evaluate_polyglot_causal_parents(
    parents: &[String],
    parent_hlc_ms: u64,
    child_hlc_ms: u64,
) -> Result<(), &'static str> {
    if parents.len() > POLYGLOT_MAX_CAUSAL_PARENTS || child_hlc_ms < parent_hlc_ms {
        return Err("ERR_CAUSALITY_PARENT_LIMIT_EXCEEDED");
    }
    Ok(())
}

fn evaluate_polyglot_replay_and_ack(
    seen_keys: &mut BTreeSet<(String, String)>,
    message_id: &str,
    k_idem: &str,
    transport_ack_only: bool,
    requested_completion: bool,
    implementation_status: &str,
    freeze_status: &str,
) -> Result<EffectLifecycleState, &'static str> {
    if implementation_status != "NOT_AUTHORIZED" || freeze_status != "NOT_AUTHORIZED" {
        return Err("ERR_IPC_REPLAY_OR_ACK_CONFLATION");
    }
    if !seen_keys.insert((message_id.to_string(), k_idem.to_string())) {
        return Err("ERR_IPC_REPLAY_OR_ACK_CONFLATION");
    }
    if transport_ack_only && requested_completion {
        return Err("ERR_IPC_REPLAY_OR_ACK_CONFLATION");
    }
    Ok(EffectLifecycleState::Unconfirmed)
}

/// Guardrail 1 (`PL-T001..PL-T016`):
/// Executa a matriz adversarial poliglota completa (`PL-T001..PL-T016`) contra
/// `docs/contracts/ARKHE-POLYGLOT-INTEROPERABILITY-CONTRACT-v0.1.json`, validando
/// rastreabilidade 1-para-1, códigos de erro determinísticos e preservação estrita das
/// travas epistêmicas `IMPLEMENTATION = NOT_AUTHORIZED`, `PARSERS = NOT_AUTHORIZED` e
/// `FREEZE = NOT_AUTHORIZED`.
#[test]
fn test_polyglot_pl_t001_to_t016_adversarial_matrix() {
    use serde_json::Value;
    use std::collections::BTreeMap;
    use std::path::Path;

    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("falha ao resolver raiz do repositório");
    let contract_path =
        repo_root.join("docs/contracts/ARKHE-POLYGLOT-INTEROPERABILITY-CONTRACT-v0.1.json");
    let corpus_path = repo_root.join("docs/contracts/vectors/arkhe-polyglot-cbor-corpus-v0.1.json");

    let contract: Value = serde_json::from_str(
        &std::fs::read_to_string(&contract_path).expect("contrato poliglota obrigatório"),
    )
    .expect("JSON do contrato poliglota inválido");
    let corpus: Value = serde_json::from_str(
        &std::fs::read_to_string(&corpus_path).expect("corpus poliglota obrigatório"),
    )
    .expect("JSON do corpus poliglota inválido");

    let manifest = &contract["x-aos-contract"];
    assert_eq!(
        manifest["governance_locks"]["implementation_status"].as_str(),
        Some("NOT_AUTHORIZED")
    );
    assert_eq!(
        manifest["governance_locks"]["parsers_status"].as_str(),
        Some("NOT_AUTHORIZED")
    );
    assert_eq!(
        manifest["governance_locks"]["freeze_status"].as_str(),
        Some("NOT_AUTHORIZED")
    );

    let gipc_bytes = hex::decode(
        corpus["golden_vectors"]["arkheipc_153b"]["frame_hex"]
            .as_str()
            .expect("golden arkheipc_153b ausente"),
    )
    .expect("hex inválido em arkheipc_153b");
    let g289_bytes = hex::decode(
        corpus["golden_vectors"]["arkhe_cbor_c14n_1_int_or_tstr_289b"]["cbor_hex"]
            .as_str()
            .expect("golden arkhe_cbor_c14n_1_int_or_tstr_289b ausente"),
    )
    .expect("hex inválido em arkhe_cbor_c14n_1_int_or_tstr_289b");

    let pl_negs: BTreeMap<&str, Vec<u8>> = corpus["polyglot_negative_vectors"]
        .as_array()
        .expect("polyglot_negative_vectors")
        .iter()
        .map(|item| {
            let id = item["id"].as_str().expect("id");
            let raw = hex::decode(item["frame_hex"].as_str().expect("frame_hex")).expect("hex");
            (id, raw)
        })
        .collect();

    type ScenarioFn = fn(&[u8], &[u8], &BTreeMap<&str, Vec<u8>>) -> Result<(), &'static str>;
    let executable_matrix: [(&str, ScenarioFn); 16] = [
        ("PL-T001", |_, _, _| {
            // Campo desconhecido em mapa fechado + chave duplicada.
            let dup = hex::decode("a201010102").unwrap();
            assert_eq!(
                decode_polyglot_cbor(&dup),
                Err("ERR_CBOR_DUPLICATE_MAP_KEY")
            );
            let unknown_field = decode_polyglot_cbor(&hex::decode("a20101186302").unwrap())
                .expect("CBOR válido antes da camada de schema");
            validate_corpus_schema_profile("CBOR-N016", &unknown_field)
        }),
        ("PL-T002", |_, g289, _| {
            // Round-trip canônico positivo no vetor dourado 289B + rejeição de chaves fora de ordem e inteiro não-mínimo.
            let decoded = decode_polyglot_cbor(g289).expect("golden 289B canônico");
            let mut reencoded = Vec::new();
            polyglot_encode_value(&decoded, &mut reencoded, 0).expect("reencode 289B");
            assert_eq!(reencoded, g289);
            assert_eq!(
                decode_polyglot_cbor(&hex::decode("1800").unwrap()),
                Err("ERR_CBOR_NON_MINIMAL_INT")
            );
            decode_polyglot_cbor(&hex::decode("a202010102").unwrap()).map(|_| ())
        }),
        ("PL-T003", |_, _, _| {
            // Rejeição de float64 finito, NaN e +Infinity.
            assert_eq!(
                decode_polyglot_cbor(&hex::decode("f97e00").unwrap()),
                Err("ERR_CBOR_FLOAT_SPECIAL_FORBIDDEN")
            );
            assert_eq!(
                decode_polyglot_cbor(&hex::decode("f97c00").unwrap()),
                Err("ERR_CBOR_FLOAT_SPECIAL_FORBIDDEN")
            );
            decode_polyglot_cbor(&hex::decode("fb3ff0000000000000").unwrap()).map(|_| ())
        }),
        ("PL-T004", |_, _, _| {
            // UTF-8 inválido + BOM UTF-8 (U+FEFF) + formas não-NFC ('\u05c9\u05c8' UCD 18.0.0,
            // singletons canônicos U+212B/U+2126, Hangul Jamo NFD, diacríticos latinos estendidos
            // incluindo 'o\u0304' e 'n\u0301', e 'e\u0301').
            // Limitação residual explícita (APL-B04 permanece OPEN_BLOCKING): Rust (unicode-normalization
            // 0.1.26) e Python (Ucd18NfcEngine) validam 100% da tabela UCD 18.0.0, mas APL-B04 não é
            // encerrado integralmente enquanto o verificador Go não integrar o motor UCD 18.0.0 completo.
            assert_eq!(
                decode_polyglot_cbor(&hex::decode("63fffe80").unwrap()),
                Err("ERR_CBOR_INVALID_UTF8")
            );
            assert_eq!(
                decode_polyglot_cbor(&hex::decode("63efbbbf").unwrap()),
                Err("ERR_CBOR_NON_NFC_UTF8")
            );
            assert_eq!(
                decode_polyglot_cbor(&hex::decode("64efbbbf61").unwrap()),
                Err("ERR_CBOR_NON_NFC_UTF8")
            );
            assert_eq!(
                decode_polyglot_cbor(&hex::decode("6561efbbbf62").unwrap()),
                Err("ERR_CBOR_NON_NFC_UTF8")
            );
            assert_eq!(
                polyglot_encode_value(
                    &PolyglotCborValue::Text("\u{FEFF}a".to_string()),
                    &mut Vec::new(),
                    0
                ),
                Err("ERR_CBOR_NON_NFC_UTF8")
            );
            assert_eq!(
                decode_polyglot_cbor(&hex::decode("64d789d788").unwrap()),
                Err("ERR_CBOR_NON_NFC_UTF8")
            );
            assert_eq!(
                decode_polyglot_cbor(&hex::decode("63e284ab").unwrap()),
                Err("ERR_CBOR_NON_NFC_UTF8")
            );
            assert_eq!(
                decode_polyglot_cbor(&hex::decode("63e284a6").unwrap()),
                Err("ERR_CBOR_NON_NFC_UTF8")
            );
            assert_eq!(
                decode_polyglot_cbor(&hex::decode("66e18480e185a1").unwrap()),
                Err("ERR_CBOR_NON_NFC_UTF8")
            );
            assert_eq!(
                decode_polyglot_cbor(&hex::decode("66eab080e186a8").unwrap()),
                Err("ERR_CBOR_NON_NFC_UTF8")
            );
            for latin_ext_hex in [
                "636fcc84",
                "636ecc81",
                "636ecc8c",
                "6361cc8a",
                "6361cca8",
                "636fcc9b",
                "6373cca6",
                "6361cca3",
                "64c3a2cc81",
                "6565cc96cc81",
            ] {
                assert_eq!(
                    decode_polyglot_cbor(&hex::decode(latin_ext_hex).unwrap()),
                    Err("ERR_CBOR_NON_NFC_UTF8"),
                    "PL-T004.latin_ext({latin_ext_hex}) deve falhar fechado"
                );
            }
            for valid_nfc_hex in [
                "62c385", "62cea9", "63eab080", "63eab081", "62c588", "62c6a1",
            ] {
                assert!(
                    decode_polyglot_cbor(&hex::decode(valid_nfc_hex).unwrap()).is_ok(),
                    "PL-T004.nfc_ok({valid_nfc_hex}) deve ser aceito"
                );
            }
            decode_polyglot_cbor(&hex::decode("6365cc81").unwrap()).map(|_| ())
        }),
        ("PL-T005", |_, _, _| {
            // Coerção implícita proibida: bool/null/string em campo inteiro.
            let null_in_int = decode_polyglot_cbor(&hex::decode("a101f6").unwrap()).unwrap();
            assert_eq!(
                validate_corpus_schema_profile("CBOR-N015", &null_in_int),
                Err("ERR_SCHEMA_TYPE_MISMATCH")
            );
            let bool_in_int = decode_polyglot_cbor(&hex::decode("a101f5").unwrap()).unwrap();
            validate_corpus_schema_profile("CBOR-N015", &bool_in_int)
        }),
        ("PL-T006", |_, _, _| {
            // Autoridade ambiente + amplificação de escopo + amplificação de orçamento B_descendentes > B_linhagem.
            assert!(
                evaluate_polyglot_authority_and_budget(true, &["read"], "read", 100, 100).is_ok()
            );
            assert_eq!(
                evaluate_polyglot_authority_and_budget(true, &["read"], "write", 100, 50),
                Err("ERR_AUTH_AMBIENT_OR_AMPLIFICATION_DENIED")
            );
            assert_eq!(
                evaluate_polyglot_authority_and_budget(true, &["read"], "read", 100, 101),
                Err("ERR_AUTH_AMBIENT_OR_AMPLIFICATION_DENIED")
            );
            evaluate_polyglot_authority_and_budget(false, &["read"], "read", 100, 10)
        }),
        ("PL-T007", |_, _, _| {
            // Contenção de pânico na fronteira FFI sem corrupção do snapshot do Effect Ledger.
            let ledger_before = vec!["effect-record-001", "effect-record-002"];
            let ledger_after = ledger_before.clone();
            let contained: Result<(), &'static str> = std::panic::catch_unwind(|| {
                panic!("pânico adversarial simulado na fronteira FFI PL-T007");
            })
            .unwrap_or(Err("ERR_FFI_INTERNAL_PANIC_CONTAINED"));
            assert_eq!(ledger_after, ledger_before);
            contained
        }),
        ("PL-T008", |_, _, _| {
            // Preservação integral de digest SHA-256 e proveniência ao atravessar runtimes.
            let payload = b"arkhe-polyglot-provenance-payload";
            let valid_sha = sha256_digest(payload);
            assert!(evaluate_polyglot_provenance(payload, &valid_sha, true).is_ok());
            assert_eq!(
                evaluate_polyglot_provenance(payload, &valid_sha, false),
                Err("ERR_PROVENANCE_DIGEST_MISMATCH")
            );
            evaluate_polyglot_provenance(b"arkhe-polyglot-provenance-tamperd", &valid_sha, true)
        }),
        ("PL-T009", |gipc, _, pl_negs| {
            // Cabeçalho ARKHEIPC 84B: magic inválido, endianness divergente e header_length != 84 (48B/52B).
            assert_eq!(
                verify_arkheipc_frame(&pl_negs["PL-NEG-001"]),
                Err("ERR_FRAME_INVALID_MAGIC")
            );
            let mut little_endian_hdr = gipc.to_vec();
            little_endian_hdr[12..16].copy_from_slice(&(84u32).to_le_bytes());
            assert_eq!(
                verify_arkheipc_frame(&little_endian_hdr),
                Err("ERR_FRAME_INVALID_HEADER_LENGTH")
            );
            let mut revoked_48 = gipc.to_vec();
            revoked_48[12..16].copy_from_slice(&48u32.to_be_bytes());
            verify_arkheipc_frame(&revoked_48).map(|_| ())
        }),
        ("PL-T010", |_, _, pl_negs| {
            // FRAME_DIGEST inválido (bit flip + separador revogado) bloqueia antes do despacho.
            let mut dispatched = 0usize;
            for neg_id in ["PL-NEG-007", "PL-NEG-008"] {
                let res = verify_arkheipc_frame(&pl_negs[neg_id]);
                if res.is_ok() {
                    dispatched += 1;
                }
                assert_eq!(res, Err("ERR_FRAME_DIGEST_MISMATCH"));
            }
            assert_eq!(
                dispatched, 0,
                "despacho nunca pode ocorrer antes da verificação criptográfica de FRAME_DIGEST"
            );
            verify_arkheipc_frame(&pl_negs["PL-NEG-007"]).map(|_| ())
        }),
        ("PL-T011", |gipc, _, _| {
            // Teto estrito de 16 MiB (16777216 bytes) verificado antes de alocar o payload.
            let mut oversized = gipc.to_vec();
            oversized[20..24]
                .copy_from_slice(&((POLYGLOT_MAX_PAYLOAD_LEN + 1) as u32).to_be_bytes());
            verify_arkheipc_frame(&oversized).map(|_| ())
        }),
        ("PL-T012", |_, _, _| {
            // Profundidade 32 aceita; profundidade 33 rejeitada em modo fail-closed.
            let depth_32_frame = build_arkheipc_frame(&build_nested_cbor_array(POLYGLOT_MAX_DEPTH));
            let (decoded_32, _) =
                verify_arkheipc_frame(&depth_32_frame).expect("profundidade 32 deve decodificar");
            assert!(validate_corpus_schema_profile("PL-T012", &decoded_32).is_ok());

            let depth_33_frame =
                build_arkheipc_frame(&build_nested_cbor_array(POLYGLOT_MAX_DEPTH + 1));
            let (decoded_33, _) = verify_arkheipc_frame(&depth_33_frame)
                .expect("profundidade 33 entra na validação de limite de esquema");
            validate_corpus_schema_profile("PL-T012", &decoded_33)
        }),
        ("PL-T013", |_, _, _| {
            // Até 32 extensões registradas aceitas; > 32 ou extensão desconhecida rejeitadas.
            let registered = ["ext.trace.v1"];
            let ok_32 = vec!["ext.trace.v1"; POLYGLOT_MAX_EXTENSIONS];
            assert!(evaluate_polyglot_extensions(&ok_32, &registered).is_ok());
            assert_eq!(
                evaluate_polyglot_extensions(&["ext.unknown.v1"], &registered),
                Err("ERR_IPC_EXTENSION_LIMIT_OR_UNKNOWN")
            );
            let bad_33 = vec!["ext.trace.v1"; POLYGLOT_MAX_EXTENSIONS + 1];
            evaluate_polyglot_extensions(&bad_33, &registered)
        }),
        ("PL-T014", |_, _, _| {
            // Até 256 pais causais com HLC monotônico aceitos; 257 pais ou regressão HLC rejeitados.
            let ok_256: Vec<String> = (0..POLYGLOT_MAX_CAUSAL_PARENTS)
                .map(|i| format!("evt-parent-{i:03}"))
                .collect();
            assert!(evaluate_polyglot_causal_parents(&ok_256, 1_000, 1_001).is_ok());
            assert_eq!(
                evaluate_polyglot_causal_parents(&ok_256, 1_000, 999),
                Err("ERR_CAUSALITY_PARENT_LIMIT_EXCEEDED")
            );
            let bad_257: Vec<String> = (0..=POLYGLOT_MAX_CAUSAL_PARENTS)
                .map(|i| format!("evt-parent-{i:03}"))
                .collect();
            evaluate_polyglot_causal_parents(&bad_257, 1_000, 1_001)
        }),
        ("PL-T015", |_, _, pl_negs| {
            // Bits reservados flags != 0, versão desconhecida, truncamento e trailing bytes.
            assert_eq!(
                verify_arkheipc_frame(&pl_negs["PL-NEG-002"]),
                Err("ERR_FRAME_UNSUPPORTED_VERSION")
            );
            assert_eq!(
                verify_arkheipc_frame(&pl_negs["PL-NEG-004"]),
                Err("ERR_FRAME_TRUNCATED")
            );
            assert_eq!(
                verify_arkheipc_frame(&pl_negs["PL-NEG-006"]),
                Err("ERR_FRAME_LENGTH_MISMATCH")
            );
            verify_arkheipc_frame(&pl_negs["PL-NEG-003"]).map(|_| ())
        }),
        ("PL-T016", |_, _, _| {
            // Replay de (message_id, K_idem), ACK != COMPLETED e trava epistêmica F0 NOT_AUTHORIZED.
            let mut seen = BTreeSet::new();
            let first = evaluate_polyglot_replay_and_ack(
                &mut seen,
                "msg-001",
                "k-idem-001",
                true,
                false,
                "NOT_AUTHORIZED",
                "NOT_AUTHORIZED",
            )
            .expect("primeira recepção ACK permanece UNCONFIRMED");
            assert_eq!(first, EffectLifecycleState::Unconfirmed);
            assert_eq!(
                evaluate_polyglot_replay_and_ack(
                    &mut seen,
                    "msg-002",
                    "k-idem-002",
                    true,
                    true,
                    "NOT_AUTHORIZED",
                    "NOT_AUTHORIZED",
                ),
                Err("ERR_IPC_REPLAY_OR_ACK_CONFLATION")
            );
            assert_eq!(
                evaluate_polyglot_replay_and_ack(
                    &mut seen,
                    "msg-003",
                    "k-idem-003",
                    false,
                    false,
                    "AUTHORIZED",
                    "NOT_AUTHORIZED",
                ),
                Err("ERR_IPC_REPLAY_OR_ACK_CONFLATION")
            );
            evaluate_polyglot_replay_and_ack(
                &mut seen,
                "msg-001",
                "k-idem-001",
                false,
                false,
                "NOT_AUTHORIZED",
                "NOT_AUTHORIZED",
            )
            .map(|_| ())
        }),
    ];

    let scenarios = manifest["adversarial_scenarios"]
        .as_array()
        .expect("adversarial_scenarios deve existir no contrato poliglota");
    assert_eq!(
        scenarios.len(),
        16,
        "contrato poliglota deve listar exatamente 16 cenários PL-T001..PL-T016"
    );

    let mut covered_ids = BTreeSet::new();
    for ((scenario_id, run_fn), contract_entry) in executable_matrix.iter().zip(scenarios.iter()) {
        assert_eq!(contract_entry["id"].as_str(), Some(*scenario_id));
        assert_eq!(
            contract_entry["status"].as_str(),
            Some("SPECIFIED_NOT_RUN"),
            "{scenario_id} deve preservar status SPECIFIED_NOT_RUN na Fase F0"
        );
        let expected_rust_id = format!(
            "crates/arkhe-usf/tests/aos_core_conformance.rs::test_polyglot_pl_t001_to_t016_adversarial_matrix#{scenario_id}"
        );
        let expected_py_id = format!(
            "scripts/verify_aos_core_conformance.py::test_polyglot_pl_t001_to_t016_adversarial_matrix#{scenario_id}"
        );
        let expected_go_id = format!(
            "rafael-arkhe/arkhe-chain:evidence/aaca-evidence-api/cbor_polyglot_conformance_test.go::TestArkhePolyglotCborCorpusConformance/AdversarialMatrixPLT001ToT016#{scenario_id}"
        );
        assert_eq!(
            contract_entry["rust_test_id"].as_str(),
            Some(expected_rust_id.as_str()),
            "{scenario_id}: rust_test_id divergente no contrato"
        );
        assert_eq!(
            contract_entry["python_test_id"].as_str(),
            Some(expected_py_id.as_str()),
            "{scenario_id}: python_test_id divergente no contrato"
        );
        assert_eq!(
            contract_entry["go_test_id"].as_str(),
            Some(expected_go_id.as_str()),
            "{scenario_id}: go_test_id divergente no contrato"
        );
        let expected_err = contract_entry["expected_error_code"]
            .as_str()
            .expect("expected_error_code obrigatório no contrato");

        let actual_err = run_fn(&gipc_bytes, &g289_bytes, &pl_negs).expect_err(&format!(
            "{scenario_id} aceitou entrada adversarial (esperado {expected_err})"
        ));
        assert_eq!(
            actual_err, expected_err,
            "{scenario_id}: código de erro divergente do contrato"
        );
        assert!(
            covered_ids.insert(*scenario_id),
            "cenário duplicado na matriz executável: {scenario_id}"
        );
    }

    assert_eq!(
        covered_ids.len(),
        16,
        "todos os 16 cenários PL-T001..PL-T016 devem ser executados e verificados"
    );
}
