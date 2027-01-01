//! Suíte de testes negativos de consumidor do contrato `AOS-AUTH-001` (`v0.1.0-rc1`)
//! para o Gate G0 (`AUTH-G0-01..04`).
//!
//! Guardrails mecânicos cobertos:
//! - `rejects_parameter_swap_between_decision_and_dispatch` (`AOS-I08`, `AOS-T02`, `AUTH-G0-01`)
//! - `rejects_stale_revocation_epoch_and_pid_reuse` (`AOS-FX-006`, `AOS-FX-035/036`, `AUTH-G0-02`)
//! - `enforces_atomic_max_uses_linearization_under_concurrency` (`AOS-FX-037`, `AUTH-G0-03`)
//! - `rejects_replayed_human_approval_for_different_args` (`AOS-T17`, `AOS-FX-038`, `AUTH-G0-04`)
//!
//! Status epistêmico: `IMPLEMENTED` / `TESTED` no escopo de contrato
//! (nunca `VERIFIED_IN_SCOPE` antes de T4–T6 em hardware de referência `AOS-HW-REF-001`).

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

use arkhe_usf::canonical::sha256_digest;
use arkhe_usf::contracts::{
    compute_aos_intent_k_idem, AgiProtocolDispatchEnvelope, AosCausalityRecord,
    AosIdentityBindingRecord, AosIntentRecord, AosRiskTier, AuthTokenReference, CausalFrontierRef,
    CausalOrderBasis, EffectLedgerRef, GenerationFencingGuard, HybridLogicalClock,
    IdempotencyKeyDerivation, IdentityBindingScope, IdentityBindingScopeKind,
    IdentityLifecycleState, ImmutableCoreContractRefs, OutboxStatus, ProtocolIdentityClaim,
    ProtocolIdentityType, TraceCorrelation, TransactionalOutboxRecord, UsfError,
    AOS_CAUSALITY_CONTRACT_ID, AOS_CAUSALITY_SCHEMA_VERSION, AOS_CORE_AUTH_CONTRACT_ID,
    AOS_CORE_EFFECT_CONTRACT_ID, AOS_IDENTITY_BINDING_CONTRACT_ID,
    AOS_IDENTITY_BINDING_SCHEMA_VERSION, AOS_INTENT_CONTRACT_ID,
    AOS_INTENT_K_IDEM_DOMAIN_SEPARATOR, AOS_INTENT_SCHEMA_VERSION, USF_FREEZE_GATE_CODE,
};
use arkhe_usf::execution_broker::{
    compute_arguments_digest, compute_capability_digest, compute_delegation_chain_digest,
    sign_approval_reference, AosAuthDecision, AosDispatchRequest, ArkheCapability,
    BitstringStatusBinding, BitstringStatusPurpose, DeterministicClock, ExecutionBroker,
    ProcessStartIdentity, W3cBitstringStatusList, AOS_AUTH_001_ARGS_DOMAIN,
    AOS_AUTH_001_CANONICALIZATION_PROFILE, AOS_AUTH_001_EPISTEMIC_STATUS,
    AOS_AUTH_001_INTENT_TRANSITION, AOS_AUTH_001_VERSION, AOS_REVOCATION_CODE_REVOKED_AT_USE,
};
use ed25519_dalek::SigningKey;
use serde_json::json;

fn sample_process_identity(pid: u32, start_time_ns: u64) -> ProcessStartIdentity {
    ProcessStartIdentity {
        pid,
        start_time_ns,
        boot_id: "boot-aos-g0-0001".to_string(),
        uid: 1000,
        gid: 1000,
        binary_hash: sha256_digest(b"/opt/arkhe/bin/worker-v1"),
    }
}

fn build_root_capability(
    capability_id: &str,
    target_resource: &str,
    allowed_actions: &[&str],
    max_uses: u64,
    revocation_epoch: u64,
    monotonic_deadline_ns: u64,
    max_delegation_depth: u32,
) -> ArkheCapability {
    let mut cap = ArkheCapability {
        capability_id: capability_id.to_string(),
        capability_digest: String::new(),
        issuer_id: "issuer.arkhe-os.g0".to_string(),
        subject_id: "subject.worker.01".to_string(),
        target_resource: target_resource.to_string(),
        allowed_actions: allowed_actions.iter().map(|s| s.to_string()).collect(),
        max_uses,
        revocation_epoch,
        monotonic_deadline_ns,
        wall_clock_expires_at: "2099-01-01T00:00:00Z".to_string(),
        max_wall_clock_skew_ns: 5_000_000_000,
        parent_capability_id: None,
        delegation_depth: 0,
        max_delegation_depth,
        delegation_chain_digest: String::new(),
    };
    let digest = compute_capability_digest(&cap).expect("digest canônico de capacidade raiz");
    cap.capability_digest = digest.clone();
    cap.delegation_chain_digest = compute_delegation_chain_digest(None, &digest);
    cap
}

fn build_delegated_capability(
    parent: &ArkheCapability,
    capability_id: &str,
    max_uses: u64,
    monotonic_deadline_ns: u64,
) -> ArkheCapability {
    let mut cap = ArkheCapability {
        capability_id: capability_id.to_string(),
        capability_digest: String::new(),
        issuer_id: parent.subject_id.clone(),
        subject_id: "subject.worker.child".to_string(),
        target_resource: parent.target_resource.clone(),
        allowed_actions: parent.allowed_actions.clone(),
        max_uses,
        revocation_epoch: parent.revocation_epoch,
        monotonic_deadline_ns,
        wall_clock_expires_at: parent.wall_clock_expires_at.clone(),
        max_wall_clock_skew_ns: parent.max_wall_clock_skew_ns,
        parent_capability_id: Some(parent.capability_id.clone()),
        delegation_depth: parent.delegation_depth + 1,
        max_delegation_depth: parent.max_delegation_depth,
        delegation_chain_digest: String::new(),
    };
    let digest = compute_capability_digest(&cap).expect("digest canônico de capacidade delegada");
    cap.capability_digest = digest.clone();
    cap.delegation_chain_digest =
        compute_delegation_chain_digest(Some(&parent.delegation_chain_digest), &digest);
    cap
}

fn build_dispatch_from_decision(
    decision: &AosAuthDecision,
    arguments: serde_json::Value,
) -> AosDispatchRequest {
    AosDispatchRequest {
        contract_version: decision.contract_version.clone(),
        request_id: decision.request_id.clone(),
        decision_id: decision.decision_id.clone(),
        capability_id: decision.capability_id.clone(),
        capability_digest: decision.capability_digest.clone(),
        revocation_epoch: decision.revocation_epoch,
        nonce: decision.nonce.clone(),
        target_resource: decision.target_resource.clone(),
        action: decision.action.clone(),
        arguments,
        process_start_identity: decision.process_start_identity.clone(),
        approval_reference: decision.approval_reference.clone(),
    }
}

fn build_test_cross_plane_guard(
    decision_id: &str,
    target_resource: &str,
    action: &str,
    revocation_epoch: u64,
    consistency_domain: &str,
    hlc_physical_component: u64,
    hlc_logical_component: u64,
) -> AgiProtocolDispatchEnvelope {
    let binding_id = format!("bind-auth-test-e{revocation_epoch}");
    let causality_record_id =
        format!("caus-{consistency_domain}-{hlc_physical_component}-{hlc_logical_component}");
    let intent_id =
        format!("intent-{consistency_domain}-{hlc_physical_component}-{hlc_logical_component}");
    let lineage_id = "lineage:aos-auth-001:test";
    let destination_id = "dest:aos-auth-001:local";
    let k_idem_digest = compute_aos_intent_k_idem(
        &intent_id,
        lineage_id,
        target_resource,
        action,
        destination_id,
    )
    .expect("derivação determinística de K_idem");

    AgiProtocolDispatchEnvelope {
        freeze_gate: USF_FREEZE_GATE_CODE.to_string(),
        require_human_boundary: true,
        observed_physical_ms: hlc_physical_component,
        identity_binding: AosIdentityBindingRecord {
            schema_version: AOS_IDENTITY_BINDING_SCHEMA_VERSION.to_string(),
            contract_id: AOS_IDENTITY_BINDING_CONTRACT_ID.to_string(),
            binding_id: binding_id.clone(),
            canonical_agent_id: "subject.worker.01".to_string(),
            protocol_identities: vec![ProtocolIdentityClaim {
                identity_type: ProtocolIdentityType::SpiffeX509Svid,
                identity_value: "spiffe://arkhe.test/ns/auth/sa/worker".to_string(),
                verification_method: "SPIRE_X509_BUNDLE_VERIFY".to_string(),
                claim_issuer: "spiffe://arkhe.test/spire-server".to_string(),
                trust_domain: "arkhe.test".to_string(),
                validity_not_before_utc: "2026-12-29T00:00:00Z".to_string(),
                validity_not_after_utc: "2027-01-01T00:00:00Z".to_string(),
                artifact_digest: Some(sha256_digest(b"spiffe-svid-auth-test")),
            }],
            binding_lifecycle_state: IdentityLifecycleState::VerifiedInScope,
            grants_arkhe_authority: false,
            authority_token_ref: Some(AuthTokenReference {
                auth_contract_id: AOS_CORE_AUTH_CONTRACT_ID.to_string(),
                auth_decision_id: decision_id.to_string(),
                auth_capability_id: "cap-auth-test".to_string(),
                auth_decision_digest: sha256_digest(decision_id.as_bytes()),
            }),
            workload_attestation_ref: Some("rats://verifier/auth-test".to_string()),
            device_attestation_ref: None,
            key_possession_proof_ref: "proof:ed25519:pop-auth-test".to_string(),
            binding_policy_id: "ucf-binding-policy-auth-test-v1".to_string(),
            binding_policy_version: "1.0.0".to_string(),
            binding_revocation_epoch: revocation_epoch,
            issued_at_utc: "2026-12-29T00:00:00Z".to_string(),
            expires_at_utc: "2027-01-01T00:00:00Z".to_string(),
            binding_scope: Some(IdentityBindingScope {
                scope_kind: IdentityBindingScopeKind::Scoped,
                scope_id: "scope:aos-auth-001:g0".to_string(),
                allowed_target_resources: vec![target_resource.to_string()],
            }),
            immutable_contract_refs: ImmutableCoreContractRefs::canonical(),
        },
        causality: AosCausalityRecord {
            schema_version: AOS_CAUSALITY_SCHEMA_VERSION.to_string(),
            contract_id: AOS_CAUSALITY_CONTRACT_ID.to_string(),
            causality_record_id: causality_record_id.clone(),
            event_ref: format!("evt-{hlc_physical_component}-{hlc_logical_component}"),
            consistency_domain: consistency_domain.to_string(),
            hlc: HybridLogicalClock {
                hlc_physical_ms: hlc_physical_component,
                hlc_logical_counter: hlc_logical_component,
                hlc_node_id: "node-auth-test-01".to_string(),
                max_physical_drift_ms: 500,
            },
            causal_frontier_ref: CausalFrontierRef {
                frontier_id: "frontier-auth-test-001".to_string(),
                frontier_digest: sha256_digest(b"frontier-auth-test-state"),
                replica_count: 3,
            },
            causal_parent_event_ids: vec!["evt-parent-root-001".to_string()],
            causal_order_basis: CausalOrderBasis::HlcAndParents,
            trace_correlation: TraceCorrelation {
                correlation_id: format!(
                    "corr-{consistency_domain}-{hlc_physical_component}-{hlc_logical_component}"
                ),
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
                target_resource_id: target_resource.to_string(),
                target_action_id: action.to_string(),
                destination_id: destination_id.to_string(),
                k_idem_digest,
            },
            outbox_record: TransactionalOutboxRecord {
                outbox_id: format!(
                    "outbox-{consistency_domain}-{hlc_physical_component}-{hlc_logical_component}"
                ),
                local_tx_id: format!(
                    "tx-{consistency_domain}-{hlc_physical_component}-{hlc_logical_component}"
                ),
                outbox_status: OutboxStatus::HandoffReady,
                atomic_with_local_state: true,
                durable_fsync_confirmed: true,
                committed_at_utc: "2026-12-29T12:00:02Z".to_string(),
            },
            identity_binding_ref: binding_id,
            causality_record_ref: causality_record_id,
            auth_decision_ref: decision_id.to_string(),
            effect_ledger_ref: EffectLedgerRef {
                effect_contract_id: AOS_CORE_EFFECT_CONTRACT_ID.to_string(),
                effect_intent_ref: format!(
                    "eff-intent-{consistency_domain}-{hlc_physical_component}-{hlc_logical_component}"
                ),
            },
            redefines_effect_states: false,
            fencing_guard: GenerationFencingGuard {
                generation_epoch: 1,
                fencing_token_id: "fence-auth-test-gen-1".to_string(),
                fencing_scope_resource_id: target_resource.to_string(),
                allow_stale_generation: false,
            },
            immutable_contract_refs: ImmutableCoreContractRefs::canonical(),
        },
    }
}

/// `AUTH-G0-01` (`AOS-I08`, `AOS-T02`):
/// `ATK-M06` recalcula `arguments_digest` (`sha256` sobre JCS/RFC 8785 com domínio
/// `AOS-AUTH-001:ARGS:v1`) e rejeita *fail-closed* qualquer troca de parâmetros entre
/// `AuthorizationDecision` e `DispatchRequest` antes de `INTENT_DURABLE`.
#[test]
fn rejects_parameter_swap_between_decision_and_dispatch() {
    let clock = Arc::new(DeterministicClock::new(1_000));
    let broker_key = SigningKey::from_bytes(&[0x11; 32]);
    let approver_key = SigningKey::from_bytes(&[0x12; 32]);
    let mut broker = ExecutionBroker::with_signing_key(
        "broker.aos.g0.auth01",
        "broker-ed25519-k01",
        broker_key,
        1,
        clock,
    );
    broker.register_approver_key("approver-auth01-k01", approver_key.verifying_key());

    let cap = build_root_capability(
        "cap-auth01-root",
        "fs:/var/arkhe/work",
        &["write_file"],
        4,
        1,
        10_000_000_000,
        2,
    );
    broker.register_capability(cap).expect("registrar cap raiz");

    let proc_id = sample_process_identity(4101, 900_000_000);
    let authorized_args = json!({
        "mode": "append",
        "path": "/var/arkhe/work/report.log",
        "bytes": 64
    });
    let authorized_digest =
        compute_arguments_digest(&authorized_args).expect("digest canônico dos argumentos");
    let approval = sign_approval_reference(
        "req-auth01-001",
        &authorized_digest,
        "fs:/var/arkhe/work",
        "write_file",
        10_000_000_000,
        "human.approver.auth01",
        "approver-auth01-k01",
        &approver_key,
    )
    .expect("assinar approval_reference");

    let decision = broker
        .issue_auth_decision(
            "cap-auth01-root",
            "dec-auth01-001",
            "req-auth01-001",
            "write_file",
            &authorized_args,
            "nonce-auth01-00000001",
            proc_id.clone(),
            true,
            Some(approval),
        )
        .expect("emitir decisão Ed25519");

    assert_eq!(
        decision.canonicalization_profile,
        AOS_AUTH_001_CANONICALIZATION_PROFILE
    );
    assert_eq!(decision.decision_signature.algorithm, "Ed25519");
    assert_eq!(decision.decision_signature.key_id, "broker-ed25519-k01");

    let guard = build_test_cross_plane_guard(
        &decision.decision_id,
        "fs:/var/arkhe/work",
        "write_file",
        1,
        "domain.auth01",
        1_000,
        1,
    );

    // 1. Troca maliciosa de parâmetros entre decisão e despacho DEVE falhar antes de INTENT_DURABLE.
    let swapped_args = json!({
        "mode": "append",
        "path": "/etc/shadow",
        "bytes": 64
    });
    let swapped_dispatch = build_dispatch_from_decision(&decision, swapped_args);
    let executed = AtomicUsize::new(0);
    let err = broker
        .dispatch_external_effect_guarded(
            &decision,
            &swapped_dispatch,
            &proc_id,
            Some(&guard),
            || {
                executed.fetch_add(1, Ordering::SeqCst);
                Ok(b"should-never-run".to_vec())
            },
        )
        .expect_err("ATK-M06 deve rejeitar troca de parâmetros (AUTH-G0-01)");
    assert!(
        err.to_string().contains("AUTH-G0-01") || err.to_string().contains("arguments_digest"),
        "erro esperado mencionando AUTH-G0-01/arguments_digest, obtido: {err}"
    );
    assert_eq!(
        executed.load(Ordering::SeqCst),
        0,
        "executor não pode ser invocado quando arguments_digest diverge"
    );
    assert!(
        broker
            .intent_ledger_snapshot()
            .expect("snapshot ledger")
            .is_empty(),
        "nenhuma reserva INTENT_DURABLE pode ser gravada após rejeição"
    );

    // 2. Adulteração da assinatura Ed25519 da decisão DEVE falhar fail-closed.
    let mut forged_decision = decision.clone();
    forged_decision.decision_signature.signature = "00".repeat(64);
    let valid_dispatch = build_dispatch_from_decision(&decision, authorized_args);
    broker
        .dispatch_external_effect_guarded(
            &forged_decision,
            &valid_dispatch,
            &proc_id,
            Some(&guard),
            || Ok(b"never".to_vec()),
        )
        .expect_err("assinatura Ed25519 forjada deve ser rejeitada");

    // 3. Reordenação de chaves JSON (equivalente sob RFC 8785 JCS) preserva o mesmo digest e passa.
    let reordered_equivalent_args = json!({
        "bytes": 64,
        "path": "/var/arkhe/work/report.log",
        "mode": "append"
    });
    assert_eq!(
        compute_arguments_digest(&reordered_equivalent_args).unwrap(),
        decision.arguments_digest
    );
    let equivalent_dispatch = build_dispatch_from_decision(&decision, reordered_equivalent_args);
    let (reservation, outcome) = broker
        .dispatch_external_effect_guarded(
            &decision,
            &equivalent_dispatch,
            &proc_id,
            Some(&guard),
            || Ok(b"ok-jcs-bound".to_vec()),
        )
        .expect("parâmetros equivalentes em JCS devem passar");
    assert_eq!(reservation.use_sequence_token, 1);
    assert_eq!(outcome.output_bytes, b"ok-jcs-bound");
}

/// `AUTH-G0-02` (`AOS-FX-006`, `AOS-FX-035/036`):
/// Rejeita *fail-closed* `revocation_epoch` defasado, reuso de PID (`start_time_ns`,
/// `boot_id`, `binary_hash` divergentes com mesmo `pid`) e replay de `nonce`.
#[test]
fn rejects_stale_revocation_epoch_and_pid_reuse() {
    let clock = Arc::new(DeterministicClock::new(2_000));
    let broker_key = SigningKey::from_bytes(&[0x22; 32]);
    let approver_key = SigningKey::from_bytes(&[0x23; 32]);
    let mut broker = ExecutionBroker::with_signing_key(
        "broker.aos.g0.auth02",
        "broker-ed25519-k02",
        broker_key,
        5,
        clock,
    );
    broker.register_approver_key("approver-auth02-k02", approver_key.verifying_key());

    let cap = build_root_capability(
        "cap-auth02-root",
        "svc:network-egress",
        &["open_socket"],
        5,
        5,
        20_000_000_000,
        1,
    );
    broker.register_capability(cap).expect("registrar cap raiz");

    let original_proc = sample_process_identity(4242, 1_500_000_000);
    let args = json!({"host": "10.0.0.10", "port": 443});
    let args_digest = compute_arguments_digest(&args).expect("digest args");
    let approval_1 = sign_approval_reference(
        "req-auth02-001",
        &args_digest,
        "svc:network-egress",
        "open_socket",
        20_000_000_000,
        "human.approver.auth02",
        "approver-auth02-k02",
        &approver_key,
    )
    .expect("assinar approval_1");
    let decision = broker
        .issue_auth_decision(
            "cap-auth02-root",
            "dec-auth02-001",
            "req-auth02-001",
            "open_socket",
            &args,
            "nonce-auth02-00000001",
            original_proc.clone(),
            true,
            Some(approval_1),
        )
        .expect("emitir decisão na época 5");
    let dispatch = build_dispatch_from_decision(&decision, args.clone());
    let guard_1 = build_test_cross_plane_guard(
        &decision.decision_id,
        "svc:network-egress",
        "open_socket",
        5,
        "domain.auth02",
        2_000,
        1,
    );

    // 1. Reuso de PID: mesmo pid=4242, mas start_time_ns diferente (processo reciclado).
    let reused_pid_proc = ProcessStartIdentity {
        start_time_ns: original_proc.start_time_ns + 42,
        ..original_proc.clone()
    };
    let executed = AtomicUsize::new(0);
    let err_pid = broker
        .dispatch_external_effect_guarded(
            &decision,
            &dispatch,
            &reused_pid_proc,
            Some(&guard_1),
            || {
                executed.fetch_add(1, Ordering::SeqCst);
                Ok(b"never".to_vec())
            },
        )
        .expect_err("reuso de PID com start_time_ns distinto deve ser rejeitado (AUTH-G0-02)");
    assert!(err_pid.to_string().contains("AUTH-G0-02"));
    assert_eq!(executed.load(Ordering::SeqCst), 0);

    // 2. Reuso de PID após reboot (boot_id diferente) ou troca de binário (binary_hash diferente).
    let different_boot_proc = ProcessStartIdentity {
        boot_id: "boot-aos-g0-9999".to_string(),
        ..original_proc.clone()
    };
    broker
        .dispatch_external_effect_guarded(
            &decision,
            &dispatch,
            &different_boot_proc,
            Some(&guard_1),
            || Ok(b"never".to_vec()),
        )
        .expect_err("boot_id divergente deve ser rejeitado");

    let different_binary_proc = ProcessStartIdentity {
        binary_hash: sha256_digest(b"/tmp/malicious-imposter"),
        ..original_proc.clone()
    };
    broker
        .dispatch_external_effect_guarded(
            &decision,
            &dispatch,
            &different_binary_proc,
            Some(&guard_1),
            || Ok(b"never".to_vec()),
        )
        .expect_err("binary_hash divergente deve ser rejeitado");

    // 3. Despacho legítimo na época 5 funciona uma única vez; replay de nonce é rejeitado.
    broker
        .dispatch_external_effect_guarded(
            &decision,
            &dispatch,
            &original_proc,
            Some(&guard_1),
            || Ok(b"first-ok".to_vec()),
        )
        .expect("primeiro despacho legítimo deve passar");
    let guard_replay = build_test_cross_plane_guard(
        &decision.decision_id,
        "svc:network-egress",
        "open_socket",
        5,
        "domain.auth02",
        2_000,
        2,
    );
    let err_replay = broker
        .dispatch_external_effect_guarded(
            &decision,
            &dispatch,
            &original_proc,
            Some(&guard_replay),
            || Ok(b"replay-never".to_vec()),
        )
        .expect_err("replay do mesmo nonce deve ser rejeitado (AUTH-G0-02)");
    assert!(err_replay.to_string().contains("nonce"));

    // 4. Nova decisão emitida na época 5 torna-se inválida após avanço de revocation_epoch para 6.
    let approval_2 = sign_approval_reference(
        "req-auth02-002",
        &args_digest,
        "svc:network-egress",
        "open_socket",
        20_000_000_000,
        "human.approver.auth02",
        "approver-auth02-k02",
        &approver_key,
    )
    .expect("assinar approval_2");
    let decision_epoch5 = broker
        .issue_auth_decision(
            "cap-auth02-root",
            "dec-auth02-002",
            "req-auth02-002",
            "open_socket",
            &args,
            "nonce-auth02-00000002",
            original_proc.clone(),
            true,
            Some(approval_2),
        )
        .expect("emitir segunda decisão na época 5");
    let dispatch_epoch5 = build_dispatch_from_decision(&decision_epoch5, args);

    // Rollback de época de revogação deve ser rejeitado fail-closed.
    broker
        .advance_revocation_epoch(4)
        .expect_err("rollback de revocation_epoch deve ser rejeitado");
    assert_eq!(broker.advance_revocation_epoch(6).unwrap(), 6);

    let guard_epoch6 = build_test_cross_plane_guard(
        &decision_epoch5.decision_id,
        "svc:network-egress",
        "open_socket",
        6,
        "domain.auth02",
        2_000,
        3,
    );
    let err_epoch = broker
        .dispatch_external_effect_guarded(
            &decision_epoch5,
            &dispatch_epoch5,
            &original_proc,
            Some(&guard_epoch6),
            || {
                executed.fetch_add(1, Ordering::SeqCst);
                Ok(b"stale-epoch-never".to_vec())
            },
        )
        .expect_err("revocation_epoch defasado (5 < 6) deve ser rejeitado (AUTH-G0-02)");
    assert!(err_epoch.to_string().contains("revocation_epoch"));
    assert_eq!(executed.load(Ordering::SeqCst), 0);
}

/// `AUTH-G0-03` (`AOS-FX-037`):
/// Linearização atômica de `max_uses` na transição única `AUTHORIZED → INTENT_DURABLE`
/// sob concorrência real (16 threads disputando `max_uses = 3`), com `use_sequence_token`
/// único gravado no ledger antes do despacho, além de validação de cadeia de delegação.
#[test]
fn enforces_atomic_max_uses_linearization_under_concurrency() {
    let clock = Arc::new(DeterministicClock::new(3_000));
    let broker_key = SigningKey::from_bytes(&[0x33; 32]);
    let approver_key = SigningKey::from_bytes(&[0x34; 32]);
    let mut broker = ExecutionBroker::with_signing_key(
        "broker.aos.g0.auth03",
        "broker-ed25519-k03",
        broker_key,
        1,
        clock,
    );
    broker.register_approver_key("approver-auth03-k03", approver_key.verifying_key());
    let broker = Arc::new(broker);

    let root_cap = build_root_capability(
        "cap-auth03-root",
        "kms:sign-tx",
        &["sign"],
        5,
        1,
        30_000_000_000,
        1,
    );
    broker
        .register_capability(root_cap.clone())
        .expect("registrar cap raiz");

    // Delegação que tenta ampliar max_uses (6 > 5) deve ser bloqueada fail-closed.
    let escalated_child =
        build_delegated_capability(&root_cap, "cap-auth03-bad", 6, 25_000_000_000);
    broker
        .register_capability(escalated_child)
        .expect_err("delegação não pode ampliar max_uses do pai (AUTH-G0-03)");

    // Delegação legítima com max_uses = 3 e delegation_depth = 1 <= max_delegation_depth (1).
    let child_cap = build_delegated_capability(&root_cap, "cap-auth03-child", 3, 25_000_000_000);
    broker
        .register_capability(child_cap.clone())
        .expect("registrar cap delegada válida");

    // Tentativa de subdelegação além de max_delegation_depth (depth 2 > 1) deve falhar.
    let grandchild_cap =
        build_delegated_capability(&child_cap, "cap-auth03-grandchild", 1, 20_000_000_000);
    broker
        .register_capability(grandchild_cap)
        .expect_err("delegação além de max_delegation_depth deve ser rejeitada (AUTH-G0-03)");

    // Disparar 16 threads simultâneas disputando a capacidade delegada com max_uses = 3.
    const THREADS: usize = 16;
    const MAX_USES: usize = 3;
    let proc_id = sample_process_identity(5150, 2_000_000_000);
    let args = json!({"tx_hash": "0xabc123", "chain_id": 42161});
    let args_digest = compute_arguments_digest(&args).expect("digest args");

    let mut jobs = Vec::with_capacity(THREADS);
    for i in 0..THREADS {
        let req_id = format!("req-auth03-{i:02}");
        let approval = sign_approval_reference(
            &req_id,
            &args_digest,
            "kms:sign-tx",
            "sign",
            25_000_000_000,
            "human.approver.auth03",
            "approver-auth03-k03",
            &approver_key,
        )
        .expect("assinar approval concorrente");
        let decision = broker
            .issue_auth_decision(
                "cap-auth03-child",
                format!("dec-auth03-{i:02}"),
                req_id,
                "sign",
                &args,
                format!("nonce-auth03-concurrent-{i:04}"),
                proc_id.clone(),
                true,
                Some(approval),
            )
            .expect("emitir decisão concorrente");
        let dispatch = build_dispatch_from_decision(&decision, args.clone());
        let guard = build_test_cross_plane_guard(
            &decision.decision_id,
            "kms:sign-tx",
            "sign",
            1,
            &format!("domain.auth03.worker.{i:02}"),
            3_000,
            1,
        );
        jobs.push((decision, dispatch, guard));
    }

    let barrier = Arc::new(Barrier::new(THREADS));
    let executed_count = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::with_capacity(THREADS);

    for (decision, dispatch, guard) in jobs {
        let broker_ref = Arc::clone(&broker);
        let barrier_ref = Arc::clone(&barrier);
        let proc_ref = proc_id.clone();
        let exec_ref = Arc::clone(&executed_count);
        handles.push(thread::spawn(move || {
            barrier_ref.wait();
            broker_ref.dispatch_external_effect_guarded(
                &decision,
                &dispatch,
                &proc_ref,
                Some(&guard),
                || {
                    exec_ref.fetch_add(1, Ordering::SeqCst);
                    Ok(b"signed-tx".to_vec())
                },
            )
        }));
    }

    let mut successes = Vec::new();
    let mut failures = 0usize;
    for handle in handles {
        match handle.join().expect("thread sem panic") {
            Ok((reservation, _outcome)) => successes.push(reservation),
            Err(_) => failures += 1,
        }
    }

    assert_eq!(
        successes.len(),
        MAX_USES,
        "exatamente max_uses=3 despachos devem ser linearizados sob concorrência"
    );
    assert_eq!(failures, THREADS - MAX_USES);
    assert_eq!(
        executed_count.load(Ordering::SeqCst),
        MAX_USES,
        "executor nunca pode rodar mais vezes que max_uses"
    );

    let ledger = broker.intent_ledger_snapshot().expect("snapshot do ledger");
    assert_eq!(ledger.len(), MAX_USES);
    let tokens: BTreeSet<u64> = ledger.iter().map(|r| r.use_sequence_token).collect();
    assert_eq!(
        tokens,
        BTreeSet::from([1, 2, 3]),
        "use_sequence_token deve formar sequência contígua e sem duplicatas [1, 2, 3]"
    );
    assert!(ledger
        .iter()
        .all(|r| r.transition == AOS_AUTH_001_INTENT_TRANSITION));

    let lease = broker
        .capability_lease("cap-auth03-child")
        .expect("consultar lease")
        .expect("lease existente");
    assert_eq!(lease.consumed_uses, MAX_USES as u64);
}

/// `AUTH-G0-04` (`AOS-T17`, `AOS-FX-038`):
/// Separa `monotonic_deadline_ns` (enforced) de `wall_clock_expires_at` (auditoria) e
/// rejeita *fail-closed* qualquer replay de `approval_reference` para argumentos distintos,
/// `request_id` distinto ou prazo monotônico expirado.
#[test]
fn rejects_replayed_human_approval_for_different_args() {
    let clock = Arc::new(DeterministicClock::new(4_000)); // 4_000_000_000 ns
    let broker_key = SigningKey::from_bytes(&[0x44; 32]);
    let approver_key = SigningKey::from_bytes(&[0x55; 32]);

    let mut broker = ExecutionBroker::with_signing_key(
        "broker.aos.g0.auth04",
        "broker-ed25519-k04",
        broker_key,
        1,
        clock.clone(),
    );
    broker.register_approver_key("approver-ed25519-01", approver_key.verifying_key());

    let deadline_ns = 10_000_000_000u64; // 10_000 ms
    let cap = build_root_capability(
        "cap-auth04-root",
        "treasury:transfer",
        &["transfer"],
        5,
        1,
        deadline_ns,
        0,
    );
    broker.register_capability(cap).expect("registrar cap raiz");

    let proc_id = sample_process_identity(6060, 3_000_000_000);
    let approved_args = json!({"to": "0xSAFE", "amount_cents": 1000});
    let approved_digest = compute_arguments_digest(&approved_args).expect("digest args aprovados");

    let human_approval = sign_approval_reference(
        "req-auth04-001",
        &approved_digest,
        "treasury:transfer",
        "transfer",
        deadline_ns,
        "human.approver.alice",
        "approver-ed25519-01",
        &approver_key,
    )
    .expect("assinar approval_reference");

    // 1. Replay da aprovação humana válida de `approved_args` em uma requisição com `different_args` DEVE falhar.
    let different_args = json!({"to": "0xATTACKER", "amount_cents": 9999999});
    let decision_diff_args = broker
        .issue_auth_decision(
            "cap-auth04-root",
            "dec-auth04-replay",
            "req-auth04-001",
            "transfer",
            &different_args,
            "nonce-auth04-00000001",
            proc_id.clone(),
            true,
            Some(human_approval.clone()),
        )
        .expect("emitir decisão carregando aprovação replayed");
    let dispatch_diff_args = build_dispatch_from_decision(&decision_diff_args, different_args);

    let guard_auth04 = build_test_cross_plane_guard(
        &decision_diff_args.decision_id,
        "treasury:transfer",
        "transfer",
        1,
        "domain.auth04",
        4_000,
        1,
    );

    let executed = AtomicUsize::new(0);
    let err_replay = broker
        .dispatch_external_effect_guarded(
            &decision_diff_args,
            &dispatch_diff_args,
            &proc_id,
            Some(&guard_auth04),
            || {
                executed.fetch_add(1, Ordering::SeqCst);
                Ok(b"never".to_vec())
            },
        )
        .expect_err(
            "replay de approval_reference para argumentos diferentes deve falhar (AUTH-G0-04)",
        );
    assert!(err_replay.to_string().contains("AUTH-G0-04"));
    assert_eq!(executed.load(Ordering::SeqCst), 0);

    // 2. Replay da mesma aprovação para outro request_id DEVE falhar.
    let decision_diff_req = broker
        .issue_auth_decision(
            "cap-auth04-root",
            "dec-auth04-diff-req",
            "req-auth04-002",
            "transfer",
            &approved_args,
            "nonce-auth04-00000002",
            proc_id.clone(),
            true,
            Some(human_approval.clone()),
        )
        .expect("emitir decisão com request_id distinto");
    let dispatch_diff_req = build_dispatch_from_decision(&decision_diff_req, approved_args.clone());
    broker
        .dispatch_external_effect_guarded(
            &decision_diff_req,
            &dispatch_diff_req,
            &proc_id,
            Some(&guard_auth04),
            || Ok(b"never".to_vec()),
        )
        .expect_err(
            "replay de approval_reference para request_id distinto deve falhar (AUTH-G0-04)",
        );

    // 3. Despacho legítimo dentro do prazo monotônico com aprovação vinculada à tupla exata PASSA.
    let valid_decision = broker
        .issue_auth_decision(
            "cap-auth04-root",
            "dec-auth04-valid",
            "req-auth04-001",
            "transfer",
            &approved_args,
            "nonce-auth04-00000003",
            proc_id.clone(),
            true,
            Some(human_approval.clone()),
        )
        .expect("emitir decisão válida");
    let valid_dispatch = build_dispatch_from_decision(&valid_decision, approved_args.clone());
    let guard_auth04_valid = build_test_cross_plane_guard(
        &valid_decision.decision_id,
        "treasury:transfer",
        "transfer",
        1,
        "domain.auth04",
        4_000,
        1,
    );
    let (res, out) = broker
        .dispatch_external_effect_guarded(
            &valid_decision,
            &valid_dispatch,
            &proc_id,
            Some(&guard_auth04_valid),
            || Ok(b"transfer-executed".to_vec()),
        )
        .expect("despacho com aprovação humana vinculada deve passar");
    assert_eq!(res.use_sequence_token, 1);
    assert_eq!(out.output_bytes, b"transfer-executed");

    // 4. Relógio monotônico ultrapassando monotonic_deadline_ns DEVE falhar mesmo com
    //    wall_clock_expires_at em 2099-01-01T00:00:00Z.
    clock.set_ms(10_001); // 10_001_000_000 ns > 10_000_000_000 ns
    let expired_decision = broker
        .issue_auth_decision(
            "cap-auth04-root",
            "dec-auth04-expired",
            "req-auth04-001",
            "transfer",
            &approved_args,
            "nonce-auth04-00000004",
            proc_id.clone(),
            true,
            Some(human_approval),
        )
        .expect("emitir decisão para validar expiração monotônica");
    let expired_dispatch = build_dispatch_from_decision(&expired_decision, approved_args);
    let guard_expired = build_test_cross_plane_guard(
        &expired_decision.decision_id,
        "treasury:transfer",
        "transfer",
        1,
        "domain.auth04",
        10_001,
        1,
    );
    let err_expired = broker
        .dispatch_external_effect_guarded(
            &expired_decision,
            &expired_dispatch,
            &proc_id,
            Some(&guard_expired),
            || Ok(b"expired-never".to_vec()),
        )
        .expect_err("prazo monotônico expirado deve bloquear fail-closed (AUTH-G0-04)");
    assert!(err_expired.to_string().contains("monotônico"));
}

/// Valida que `docs/contracts/AOS-AUTH-001.schema.json` está materializado, declara os
/// 4 vetores `AUTH-G0-01..04` e mantém o status epistêmico em `IMPLEMENTED` (nunca
/// `VERIFIED_IN_SCOPE` antes de T4–T6 em `AOS-HW-REF-001`).
#[test]
fn schema_artifact_declares_g0_vectors_and_epistemic_discipline() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let schema_path = manifest_dir
        .join("../..")
        .join("docs/contracts/AOS-AUTH-001.schema.json");
    let raw = std::fs::read_to_string(&schema_path)
        .expect("docs/contracts/AOS-AUTH-001.schema.json deve existir");
    let schema: serde_json::Value =
        serde_json::from_str(&raw).expect("schema AOS-AUTH-001 deve ser JSON válido");

    assert_eq!(schema["x-aos-contract"]["contract_id"], "AOS-AUTH-001");
    assert_eq!(schema["x-aos-contract"]["version"], "0.1.0-rc1");
    assert_eq!(
        schema["x-aos-contract"]["epistemic_status"],
        AOS_AUTH_001_EPISTEMIC_STATUS
    );
    assert_ne!(
        schema["x-aos-contract"]["epistemic_status"],
        "VERIFIED_IN_SCOPE"
    );
    assert_eq!(
        schema["x-aos-contract"]["domain_separators"]["arguments_digest"],
        AOS_AUTH_001_ARGS_DOMAIN
    );
    assert_eq!(
        schema["$defs"]["AuthorizationDecision"]["properties"]["contract_version"]["const"],
        AOS_AUTH_001_VERSION
    );
}

/// `P4-R2` (`ADV-SA-04`):
/// Teste de integração concorrente em processo único combinando mutação de uma
/// W3C Bitstring Status List v1.0 imediatamente antes do aceite no receptor-alvo
/// (`ExecutionBroker`) e disputa concorrente de `max_uses`, provando:
/// 1. Nenhuma chamada é aceita após a mutação do bit (`UsfError::RevokedAtUse` / `REVOKED_AT_USE`);
/// 2. `max_uses` permanece estritamente linearizado sem dupla execução;
/// 3. Revogação na capacidade pai propaga em cascata para delegadas e rollback/índice inválido falham fechados.
#[test]
fn adv_sa_04_rejects_toctou_bitstring_revocation_at_use_and_linearizes_max_uses() {
    // -------------------------------------------------------------------------
    // Fase 1: Janela TOCTOU determinística sincronizada por `Barrier` entre
    // thread revogadora mutando o bit da W3C Bitstring Status List imediatamente
    // antes do aceite no receptor-alvo e thread despachante submetendo decisão
    // já emitida enquanto o bit ainda era `0`.
    // -------------------------------------------------------------------------
    let clock_p1 = Arc::new(DeterministicClock::new(5_000));
    let broker_key_p1 = SigningKey::from_bytes(&[0x61; 32]);
    let approver_key_p1 = SigningKey::from_bytes(&[0x62; 32]);
    let mut broker_p1 = ExecutionBroker::with_signing_key(
        "broker.aos.p4r2.phase1",
        "broker-ed25519-p4r2-01",
        broker_key_p1,
        1,
        clock_p1,
    );
    broker_p1.register_approver_key("approver-p4r2-01", approver_key_p1.verifying_key());
    let broker_p1 = Arc::new(broker_p1);

    let status_list_p1 = Arc::new(
        W3cBitstringStatusList::new(
            "https://status.arkhe.local/bsl/p4-r2-phase1",
            BitstringStatusPurpose::Revocation,
            1,
        )
        .expect("criar W3C Bitstring Status List v1.0"),
    );
    assert!(!status_list_p1.is_revoked(42).expect("consultar bit 42"));

    let cap_p1 = build_root_capability(
        "cap-p4r2-toctou",
        "kms:sign-payout",
        &["sign"],
        3,
        1,
        50_000_000_000,
        1,
    );
    broker_p1
        .register_capability(cap_p1)
        .expect("registrar capacidade fase 1");
    broker_p1
        .bind_bitstring_status_revocation(
            "cap-p4r2-toctou",
            BitstringStatusBinding {
                status_list_id: status_list_p1.status_list_id().to_string(),
                status_list_index: 42,
                status_purpose: BitstringStatusPurpose::Revocation,
                minimum_sequence: 1,
            },
            Arc::clone(&status_list_p1) as Arc<_>,
        )
        .expect("vincular W3C Bitstring Status List à capacidade");

    // Emitir decisão e aprovação válidas ANTES da revogação (bit 42 == 0).
    let proc_p1 = sample_process_identity(7101, 4_000_000_000);
    let args_p1 = json!({"tx": "0xdeadbeef", "amount_cents": 5000});
    let args_digest_p1 = compute_arguments_digest(&args_p1).expect("digest args fase 1");
    let approval_p1 = sign_approval_reference(
        "req-p4r2-toctou-001",
        &args_digest_p1,
        "kms:sign-payout",
        "sign",
        50_000_000_000,
        "human.approver.p4r2",
        "approver-p4r2-01",
        &approver_key_p1,
    )
    .expect("assinar aprovação fase 1");
    let decision_p1 = broker_p1
        .issue_auth_decision(
            "cap-p4r2-toctou",
            "dec-p4r2-toctou-001",
            "req-p4r2-toctou-001",
            "sign",
            &args_p1,
            "nonce-p4r2-toctou-00000001",
            proc_p1.clone(),
            true,
            Some(approval_p1),
        )
        .expect("decisão deve ser emitida enquanto bit 42 == 0");
    let dispatch_p1 = build_dispatch_from_decision(&decision_p1, args_p1);
    let guard_p1 = build_test_cross_plane_guard(
        &decision_p1.decision_id,
        "kms:sign-payout",
        "sign",
        1,
        "domain.p4r2.phase1",
        5_000,
        1,
    );

    // Sincronizar revogadora e despachante em processo único com Barrier:
    // revogadora muta o bit 42 imediatamente antes do despacho chegar ao receptor-alvo.
    let ready_barrier = Arc::new(Barrier::new(2));
    let revoked_barrier = Arc::new(Barrier::new(2));
    let executed_p1 = Arc::new(AtomicUsize::new(0));

    let revoker_handle = {
        let list = Arc::clone(&status_list_p1);
        let ready = Arc::clone(&ready_barrier);
        let revoked = Arc::clone(&revoked_barrier);
        thread::spawn(move || {
            ready.wait();
            let seq = list.revoke_index(42).expect("mutar bit 42 na BSL");
            revoked.wait();
            seq
        })
    };

    let dispatcher_handle = {
        let broker = Arc::clone(&broker_p1);
        let ready = Arc::clone(&ready_barrier);
        let revoked = Arc::clone(&revoked_barrier);
        let exec_counter = Arc::clone(&executed_p1);
        thread::spawn(move || {
            ready.wait();
            revoked.wait();
            broker.dispatch_external_effect_guarded(
                &decision_p1,
                &dispatch_p1,
                &proc_p1,
                Some(&guard_p1),
                || {
                    exec_counter.fetch_add(1, Ordering::SeqCst);
                    Ok(b"must-never-execute-after-revocation".to_vec())
                },
            )
        })
    };

    let new_seq = revoker_handle.join().expect("thread revogadora sem panic");
    assert_eq!(new_seq, 2);
    let dispatch_err = dispatcher_handle
        .join()
        .expect("thread despachante sem panic")
        .expect_err(
            "despacho imediatamente após mutação do bit deve ser rejeitado (REVOKED_AT_USE)",
        );
    assert!(
        matches!(
            &dispatch_err,
            UsfError::RevokedAtUse {
                capability_id,
                status_list_id,
                bit_index: 42,
                sequence: 2,
                ..
            } if capability_id == "cap-p4r2-toctou"
                && status_list_id == "https://status.arkhe.local/bsl/p4-r2-phase1"
        ),
        "esperado UsfError::RevokedAtUse para índice 42 / seq 2, obtido: {dispatch_err}"
    );
    assert!(
        dispatch_err
            .to_string()
            .contains(AOS_REVOCATION_CODE_REVOKED_AT_USE),
        "mensagem de erro deve conter {AOS_REVOCATION_CODE_REVOKED_AT_USE}: {dispatch_err}"
    );
    assert_eq!(executed_p1.load(Ordering::SeqCst), 0);
    assert!(broker_p1
        .intent_ledger_snapshot()
        .expect("snapshot ledger fase 1")
        .is_empty());
    assert_eq!(
        broker_p1
            .capability_lease("cap-p4r2-toctou")
            .expect("consultar lease")
            .expect("lease existente")
            .consumed_uses,
        0
    );
    // Isolamento MSB-first W3C BSL v1.0: bit 42 revogado; vizinhos 41 e 43 intactos.
    assert!(status_list_p1.is_revoked(42).expect("bit 42"));
    assert!(!status_list_p1.is_revoked(41).expect("bit 41"));
    assert!(!status_list_p1.is_revoked(43).expect("bit 43"));

    // -------------------------------------------------------------------------
    // Fase 2: Corrida concorrente real em processo único (`16` despachantes +
    // `1` revogadora liberados simultaneamente por `Barrier::new(17)`) disputando
    // `max_uses = 3`, seguida por onda pós-revogação de `8` despachos pré-emitidos.
    // -------------------------------------------------------------------------
    let clock_p2 = Arc::new(DeterministicClock::new(6_000));
    let broker_key_p2 = SigningKey::from_bytes(&[0x63; 32]);
    let approver_key_p2 = SigningKey::from_bytes(&[0x64; 32]);
    let mut broker_p2 = ExecutionBroker::with_signing_key(
        "broker.aos.p4r2.phase2",
        "broker-ed25519-p4r2-02",
        broker_key_p2,
        1,
        clock_p2,
    );
    broker_p2.register_approver_key("approver-p4r2-02", approver_key_p2.verifying_key());
    let broker_p2 = Arc::new(broker_p2);

    let status_list_p2 = Arc::new(
        W3cBitstringStatusList::new(
            "https://status.arkhe.local/bsl/p4-r2-phase2",
            BitstringStatusPurpose::Revocation,
            10,
        )
        .expect("criar BSL fase 2"),
    );

    const RACE_DISPATCHERS: usize = 16;
    const POST_REVOCATION_WAVE: usize = 8;
    const MAX_USES: usize = 3;
    const BIT_INDEX: u32 = 777;

    let cap_p2 = build_root_capability(
        "cap-p4r2-race",
        "kms:sign-batch",
        &["sign"],
        MAX_USES as u64,
        1,
        60_000_000_000,
        1,
    );
    broker_p2
        .register_capability(cap_p2.clone())
        .expect("registrar capacidade fase 2");
    broker_p2
        .bind_bitstring_status_revocation(
            "cap-p4r2-race",
            BitstringStatusBinding {
                status_list_id: status_list_p2.status_list_id().to_string(),
                status_list_index: BIT_INDEX,
                status_purpose: BitstringStatusPurpose::Revocation,
                minimum_sequence: 10,
            },
            Arc::clone(&status_list_p2) as Arc<_>,
        )
        .expect("vincular BSL fase 2");

    // Também registrar capacidade delegada para validar cascata na Fase 3.
    let child_cap_p2 =
        build_delegated_capability(&cap_p2, "cap-p4r2-race-child", 2, 55_000_000_000);
    broker_p2
        .register_capability(child_cap_p2)
        .expect("registrar capacidade delegada");

    let proc_p2 = sample_process_identity(7202, 5_000_000_000);
    let args_p2 = json!({"batch_id": "p4-r2-race", "chain_id": 42161});
    let args_digest_p2 = compute_arguments_digest(&args_p2).expect("digest args fase 2");

    let build_job = |idx: usize, cap_id: &str| {
        let req_id = format!("req-p4r2-{cap_id}-{idx:02}");
        let deadline = if cap_id == "cap-p4r2-race-child" {
            55_000_000_000
        } else {
            60_000_000_000
        };
        let approval = sign_approval_reference(
            &req_id,
            &args_digest_p2,
            "kms:sign-batch",
            "sign",
            deadline,
            "human.approver.p4r2",
            "approver-p4r2-02",
            &approver_key_p2,
        )
        .expect("assinar approval");
        let decision = broker_p2
            .issue_auth_decision(
                cap_id,
                format!("dec-p4r2-{cap_id}-{idx:02}"),
                req_id,
                "sign",
                &args_p2,
                format!("nonce-p4r2-{cap_id}-{idx:04}"),
                proc_p2.clone(),
                true,
                Some(approval),
            )
            .expect("emitir decisão antes da revogação");
        let dispatch = build_dispatch_from_decision(&decision, args_p2.clone());
        let guard = build_test_cross_plane_guard(
            &decision.decision_id,
            "kms:sign-batch",
            "sign",
            1,
            &format!("domain.p4r2.{cap_id}.{idx:02}"),
            6_000,
            1,
        );
        (decision, dispatch, guard)
    };

    let race_jobs: Vec<_> = (0..RACE_DISPATCHERS)
        .map(|i| build_job(i, "cap-p4r2-race"))
        .collect();
    let post_wave_jobs: Vec<_> = (RACE_DISPATCHERS..(RACE_DISPATCHERS + POST_REVOCATION_WAVE))
        .map(|i| build_job(i, "cap-p4r2-race"))
        .collect();
    let child_post_job = build_job(99, "cap-p4r2-race-child");

    let race_barrier = Arc::new(Barrier::new(RACE_DISPATCHERS + 1));
    let revoked_completed = Arc::new(AtomicBool::new(false));
    let executed_p2 = Arc::new(AtomicUsize::new(0));

    let race_revoker = {
        let list = Arc::clone(&status_list_p2);
        let barrier = Arc::clone(&race_barrier);
        let done = Arc::clone(&revoked_completed);
        thread::spawn(move || {
            barrier.wait();
            let seq = list.revoke_index(BIT_INDEX).expect("revogar bit 777");
            done.store(true, Ordering::SeqCst);
            seq
        })
    };

    let mut race_handles = Vec::with_capacity(RACE_DISPATCHERS);
    for (decision, dispatch, guard) in race_jobs {
        let broker = Arc::clone(&broker_p2);
        let barrier = Arc::clone(&race_barrier);
        let done = Arc::clone(&revoked_completed);
        let proc_ref = proc_p2.clone();
        let exec_counter = Arc::clone(&executed_p2);
        race_handles.push(thread::spawn(move || {
            barrier.wait();
            let observed_revoked_before_call = done.load(Ordering::SeqCst);
            let res = broker.dispatch_external_effect_guarded(
                &decision,
                &dispatch,
                &proc_ref,
                Some(&guard),
                || {
                    exec_counter.fetch_add(1, Ordering::SeqCst);
                    Ok(b"signed-batch".to_vec())
                },
            );
            (observed_revoked_before_call, res)
        }));
    }

    assert_eq!(race_revoker.join().expect("revogadora fase 2"), 11);

    let mut accepted_tokens = Vec::new();
    for handle in race_handles {
        let (started_after_revocation, res) = handle.join().expect("despachante fase 2");
        match res {
            Ok((reservation, _outcome)) => {
                assert!(
                    !started_after_revocation,
                    "nenhuma chamada iniciada após a revogação pode ser aceita (TOCTOU)"
                );
                accepted_tokens.push(reservation.use_sequence_token);
            }
            Err(err) => {
                assert!(
                    matches!(
                        err,
                        UsfError::RevokedAtUse { .. } | UsfError::PolicyDenied { .. }
                    ),
                    "erro inesperado na corrida concorrente: {err}"
                );
            }
        }
    }

    assert!(
        accepted_tokens.len() <= MAX_USES,
        "linearização de max_uses violada: {} > {MAX_USES}",
        accepted_tokens.len()
    );
    assert_eq!(
        executed_p2.load(Ordering::SeqCst),
        accepted_tokens.len(),
        "contagem de execuções deve ser exatamente igual às reservas linearizadas (sem dupla execução)"
    );
    let expected_tokens: BTreeSet<u64> = (1..=(accepted_tokens.len() as u64)).collect();
    let observed_tokens: BTreeSet<u64> = accepted_tokens.iter().copied().collect();
    assert_eq!(
        observed_tokens, expected_tokens,
        "use_sequence_token deve permanecer contíguo e sem duplicatas"
    );

    // Onda pós-revogação: TODAS as 8 decisões pré-emitidas devem falhar com REVOKED_AT_USE.
    let accepted_before_wave = executed_p2.load(Ordering::SeqCst);
    for (decision, dispatch, guard) in post_wave_jobs {
        let err = broker_p2
            .dispatch_external_effect_guarded(&decision, &dispatch, &proc_p2, Some(&guard), || {
                executed_p2.fetch_add(1, Ordering::SeqCst);
                Ok(b"post-revocation-never".to_vec())
            })
            .expect_err("toda chamada pós-revogação deve falhar com REVOKED_AT_USE");
        assert!(
            matches!(
                err,
                UsfError::RevokedAtUse {
                    bit_index: BIT_INDEX,
                    sequence: 11,
                    ..
                }
            ),
            "esperado UsfError::RevokedAtUse na onda pós-revogação, obtido: {err}"
        );
    }
    assert_eq!(executed_p2.load(Ordering::SeqCst), accepted_before_wave);

    // -------------------------------------------------------------------------
    // Fase 3: Cascata de revogação em capacidade delegada + fail-closed em
    // rollback de sequência e índice fora da faixa.
    // -------------------------------------------------------------------------
    let (child_dec, child_disp, child_guard) = child_post_job;
    let child_err = broker_p2
        .dispatch_external_effect_guarded(
            &child_dec,
            &child_disp,
            &proc_p2,
            Some(&child_guard),
            || Ok(b"child-never".to_vec()),
        )
        .expect_err("revogação do pai na W3C BSL deve revogar em cascata a capacidade delegada");
    assert!(
        matches!(
            child_err,
            UsfError::RevokedAtUse {
                bit_index: BIT_INDEX,
                sequence: 11,
                ..
            }
        ),
        "esperado UsfError::RevokedAtUse na cascata delegada, obtido: {child_err}"
    );

    // Rollback de minimum_sequence e índice fora da faixa devem falhar fechados.
    broker_p2
        .bind_bitstring_status_revocation(
            "cap-p4r2-race",
            BitstringStatusBinding {
                status_list_id: status_list_p2.status_list_id().to_string(),
                status_list_index: BIT_INDEX,
                status_purpose: BitstringStatusPurpose::Revocation,
                minimum_sequence: 1,
            },
            Arc::clone(&status_list_p2) as Arc<_>,
        )
        .expect_err("rollback de minimum_sequence deve ser rejeitado fail-closed");
    status_list_p2
        .revoke_index(u32::MAX)
        .expect_err("índice fora da faixa da W3C BSL deve falhar fechado");
}
