//! Suíte E2E e de testes negativos de consumidor para a cadeia transversal
//! `P9 (HumanBoundary / ApprovalReference) → P8 (IdentityBindingRecordV04)
//! → P7/HLC (CausalProofHlcV01) → P6 (AosIntentV04 com generation fencing)`
//! no `ExecutionBroker`, preservando `FREEZE = NOT_AUTHORIZED`.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use arkhe_usf::canonical::sha256_digest;
use arkhe_usf::contracts::{
    compute_aos_intent_k_idem, AosIntentV04, CausalFrontierRef, CausalOrderBasis,
    CausalProofHlcV01, CrossPlaneDispatchGuard, IdentityBindingRecordV04, IdentityBindingScopeKind,
    IdentityBindingVerificationState, IntentOutboxStatus, UsfError, SCHEMA_AOS_INTENT_V04,
    SCHEMA_CAUSAL_PROOF_HLC_V01, SCHEMA_CROSS_PLANE_DISPATCH_GUARD_V1, SCHEMA_IDENTITY_BINDING_V04,
    USF_FREEZE_GATE_CODE,
};
use arkhe_usf::execution_broker::{
    compute_arguments_digest, compute_capability_digest, compute_delegation_chain_digest,
    sign_approval_reference, AosAuthDecision, AosDispatchRequest, ApprovalReference,
    ArkheCapability, DeterministicClock, ExecutionBroker, ProcessStartIdentity,
};
use ed25519_dalek::SigningKey;
use serde_json::json;

const TARGET_RESOURCE: &str = "ext:payment-gateway:ledger-prod";
const ACTION_NAME: &str = "commit_settlement";
const CONSISTENCY_DOMAIN: &str = "domain.arkhe.settlement.p7";

fn sample_process_identity() -> ProcessStartIdentity {
    ProcessStartIdentity {
        pid: 7042,
        start_time_ns: 1_200_000_000,
        boot_id: "boot-arkhe-chain-e2e-01".to_string(),
        uid: 1000,
        gid: 1000,
        binary_hash: sha256_digest(b"/opt/arkhe/bin/usf-broker-v04"),
    }
}

fn build_broker_with_capability_at(
    observed_physical_ms: u64,
) -> (ExecutionBroker, SigningKey, ArkheCapability) {
    let clock = Arc::new(DeterministicClock::with_physical_ms(
        1_000,
        observed_physical_ms,
    ));
    let broker_key = SigningKey::from_bytes(&[0x31; 32]);
    let approver_key = SigningKey::from_bytes(&[0x42; 32]);

    let mut broker = ExecutionBroker::with_signing_key(
        "broker.arkhe.cross-plane.e2e",
        "broker-ed25519-k01",
        broker_key,
        1,
        clock,
    );
    broker.register_approver_key("human-approver-p9-k01", approver_key.verifying_key());

    let mut cap = ArkheCapability {
        capability_id: "cap-cross-plane-root".to_string(),
        capability_digest: String::new(),
        issuer_id: "issuer.arkhe-os.p9".to_string(),
        subject_id: "agent.settlement.executor".to_string(),
        target_resource: TARGET_RESOURCE.to_string(),
        allowed_actions: vec![ACTION_NAME.to_string()],
        max_uses: 16,
        revocation_epoch: 1,
        monotonic_deadline_ns: 10_000_000_000,
        wall_clock_expires_at: "2099-01-01T00:00:00Z".to_string(),
        max_wall_clock_skew_ns: 5_000_000_000,
        parent_capability_id: None,
        delegation_depth: 0,
        max_delegation_depth: 2,
        delegation_chain_digest: String::new(),
    };
    let digest = compute_capability_digest(&cap).expect("digest canônico de capacidade");
    cap.capability_digest = digest.clone();
    cap.delegation_chain_digest = compute_delegation_chain_digest(None, &digest);
    broker
        .register_capability(cap.clone())
        .expect("registrar capacidade no broker");

    (broker, approver_key, cap)
}

fn build_broker_with_capability() -> (ExecutionBroker, SigningKey, ArkheCapability) {
    build_broker_with_capability_at(1_798_500_000_000)
}

fn build_signed_decision_and_dispatch(
    broker: &ExecutionBroker,
    approver_key: &SigningKey,
    request_id: &str,
    decision_id: &str,
    nonce: &str,
    include_approval: bool,
) -> (AosAuthDecision, AosDispatchRequest, ProcessStartIdentity) {
    let proc_id = sample_process_identity();
    let args = json!({
        "amount_cents": 25000,
        "currency": "BRL",
        "destination": "acct-beneficiary-01"
    });
    let args_digest = compute_arguments_digest(&args).expect("digest canônico dos argumentos");

    let approval: Option<ApprovalReference> = if include_approval {
        Some(
            sign_approval_reference(
                request_id,
                args_digest,
                TARGET_RESOURCE,
                ACTION_NAME,
                10_000_000_000,
                "human.operator.p9.01",
                "human-approver-p9-k01",
                approver_key,
            )
            .expect("assinar aprovação humana P9"),
        )
    } else {
        None
    };

    let decision = broker
        .issue_auth_decision(
            "cap-cross-plane-root",
            decision_id,
            request_id,
            ACTION_NAME,
            &args,
            nonce,
            proc_id.clone(),
            true,
            approval.clone(),
        )
        .expect("emitir decisão de autorização");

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
        arguments: args,
        process_start_identity: proc_id.clone(),
        approval_reference: approval,
    };

    (decision, dispatch, proc_id)
}

fn build_valid_cross_plane_guard(
    hlc_physical_component: u64,
    hlc_logical_component: u64,
    generation_epoch: u64,
) -> CrossPlaneDispatchGuard {
    let binding_id = "bind-p8-scoped-0001".to_string();
    let proof_id = format!("proof-p7-hlc-{hlc_physical_component}-{hlc_logical_component}");

    CrossPlaneDispatchGuard {
        schema_version: SCHEMA_CROSS_PLANE_DISPATCH_GUARD_V1.to_string(),
        freeze_gate: USF_FREEZE_GATE_CODE.to_string(),
        require_human_boundary: true,
        identity_binding: IdentityBindingRecordV04 {
            schema_version: SCHEMA_IDENTITY_BINDING_V04.to_string(),
            binding_id: binding_id.clone(),
            canonical_agent_id: "agent.settlement.executor".to_string(),
            protocol_identity: "spiffe://arkhe.prod/ns/settlement/sa/executor".to_string(),
            trust_domain: "arkhe.prod".to_string(),
            scope_kind: IdentityBindingScopeKind::Scoped,
            scope_id: "scope:settlement:br-east-1".to_string(),
            allowed_target_resources: vec![TARGET_RESOURCE.to_string()],
            verification_state: IdentityBindingVerificationState::VerifiedInScope,
            grants_arkhe_authority: false,
            key_possession_proof_ref: "proof:ed25519:pop-0001".to_string(),
            binding_revocation_epoch: 1,
            issued_at_utc: "2026-12-29T00:00:00Z".to_string(),
            expires_at_utc: "2027-01-01T00:00:00Z".to_string(),
        },
        causal_proof: CausalProofHlcV01 {
            schema_version: SCHEMA_CAUSAL_PROOF_HLC_V01.to_string(),
            proof_id: proof_id.clone(),
            event_ref: format!("evt-p7-{hlc_physical_component}-{hlc_logical_component}"),
            consistency_domain: CONSISTENCY_DOMAIN.to_string(),
            hlc_physical_component,
            hlc_logical_component,
            hlc_node_id: "node-p7-quorum-01".to_string(),
            max_physical_drift_ms: 500,
            causal_parent_event_ids: vec!["evt-p7-parent-root-001".to_string()],
            causal_frontier_ref: CausalFrontierRef {
                frontier_id: "frontier-settlement-001".to_string(),
                frontier_digest: sha256_digest(b"frontier-settlement-state-v1"),
                replica_count: 3,
            },
            causal_order_basis: CausalOrderBasis::HlcAndParents,
            trace_correlation_implies_causal_order: false,
        },
        intent: {
            let intent_id = format!("intent-p6-gen-{generation_epoch}");
            let lineage_id = "lineage:arkhe:settlement:001";
            let destination_id = "dest:bacen-settlement-bridge";
            let k_idem_digest = compute_aos_intent_k_idem(
                &intent_id,
                lineage_id,
                TARGET_RESOURCE,
                ACTION_NAME,
                destination_id,
            )
            .expect("derivação determinística de K_idem");
            AosIntentV04 {
                schema_version: SCHEMA_AOS_INTENT_V04.to_string(),
                intent_id,
                lineage_id: lineage_id.to_string(),
                target_resource: TARGET_RESOURCE.to_string(),
                action: ACTION_NAME.to_string(),
                destination_id: destination_id.to_string(),
                k_idem_digest,
                generation_epoch,
                fencing_token_id: format!("fence-token-gen-{generation_epoch}"),
                outbox_status: IntentOutboxStatus::HandoffReady,
                durable_fsync_confirmed: true,
                identity_binding_ref: binding_id,
                causality_proof_ref: proof_id,
                redefines_effect_states: false,
            }
        },
    }
}

/// Teste consumidor/integração obrigatório (Guardrail Mecânico #1):
/// falha imediatamente se qualquer uma das guardas P9 (`ApprovalReference` / `HumanBoundary`),
/// P8 (`IdentityBindingRecordV04` `VERIFIED_IN_SCOPE` sem vínculo universal),
/// P7/HLC (`CausalProofHlcV01`) ou P6 (`AosIntentV04` com *generation fencing*) for removida.
#[test]
fn execution_broker_rejects_external_effect_without_p8_binding_p7_hlc_proof_or_human_approval() {
    let (broker, approver_key, _cap) = build_broker_with_capability();
    let invocations = Arc::new(AtomicUsize::new(0));

    // 1. Sem CrossPlaneDispatchGuard -> rejeitado fail-closed, executor nunca roda.
    {
        let (decision, dispatch, proc_id) = build_signed_decision_and_dispatch(
            &broker,
            &approver_key,
            "req-e2e-no-guard",
            "dec-e2e-no-guard",
            "nonce-e2e-no-guard-0001",
            true,
        );
        let inv = Arc::clone(&invocations);
        let err = broker
            .dispatch_external_effect_guarded(&decision, &dispatch, &proc_id, None, move || {
                inv.fetch_add(1, Ordering::SeqCst);
                Ok(b"must-not-run".to_vec())
            })
            .expect_err("despacho sem CrossPlaneDispatchGuard deve falhar fail-closed");
        assert!(matches!(err, UsfError::PolicyDenied { .. }));
    }

    // 2. Sem ApprovalReference (HumanBoundary / P9) -> rejeitado fail-closed.
    {
        let (decision, dispatch, proc_id) = build_signed_decision_and_dispatch(
            &broker,
            &approver_key,
            "req-e2e-no-human",
            "dec-e2e-no-human",
            "nonce-e2e-no-human-0001",
            false,
        );
        let guard = build_valid_cross_plane_guard(1_798_500_000_001, 1, 1);
        let inv = Arc::clone(&invocations);
        let err = broker
            .dispatch_external_effect_guarded(
                &decision,
                &dispatch,
                &proc_id,
                Some(&guard),
                move || {
                    inv.fetch_add(1, Ordering::SeqCst);
                    Ok(b"must-not-run".to_vec())
                },
            )
            .expect_err("despacho sem ApprovalReference (P9) deve falhar fail-closed");
        assert!(matches!(err, UsfError::PolicyDenied { .. }));
    }

    // 3. P8 sem VERIFIED_IN_SCOPE -> rejeitado fail-closed.
    {
        let (decision, dispatch, proc_id) = build_signed_decision_and_dispatch(
            &broker,
            &approver_key,
            "req-e2e-p8-unverified",
            "dec-e2e-p8-unverified",
            "nonce-e2e-p8-unverified-0001",
            true,
        );
        let mut guard = build_valid_cross_plane_guard(1_798_500_000_002, 1, 1);
        guard.identity_binding.verification_state = IdentityBindingVerificationState::Authenticated;
        let inv = Arc::clone(&invocations);
        let err = broker
            .dispatch_external_effect_guarded(
                &decision,
                &dispatch,
                &proc_id,
                Some(&guard),
                move || {
                    inv.fetch_add(1, Ordering::SeqCst);
                    Ok(b"must-not-run".to_vec())
                },
            )
            .expect_err("P8 fora de VERIFIED_IN_SCOPE deve falhar fail-closed");
        assert!(matches!(err, UsfError::PolicyDenied { .. }));
    }

    // 4. P7/HLC com causal_parent_event_ids vazio -> rejeitado fail-closed.
    {
        let (decision, dispatch, proc_id) = build_signed_decision_and_dispatch(
            &broker,
            &approver_key,
            "req-e2e-p7-empty-parents",
            "dec-e2e-p7-empty-parents",
            "nonce-e2e-p7-empty-parents-01",
            true,
        );
        let mut guard = build_valid_cross_plane_guard(1_798_500_000_003, 1, 1);
        guard.causal_proof.causal_parent_event_ids.clear();
        let inv = Arc::clone(&invocations);
        let err = broker
            .dispatch_external_effect_guarded(
                &decision,
                &dispatch,
                &proc_id,
                Some(&guard),
                move || {
                    inv.fetch_add(1, Ordering::SeqCst);
                    Ok(b"must-not-run".to_vec())
                },
            )
            .expect_err("P7 com causal_parent_event_ids vazio deve falhar fail-closed");
        assert!(matches!(err, UsfError::SchemaValidation { .. }));
    }

    // 5. P6 com geração obsoleta (generation fencing) -> rejeitado fail-closed.
    broker
        .advance_fencing_generation(TARGET_RESOURCE, 5)
        .expect("avançar piso de generation fencing para 5");
    {
        let (decision, dispatch, proc_id) = build_signed_decision_and_dispatch(
            &broker,
            &approver_key,
            "req-e2e-p6-stale-gen",
            "dec-e2e-p6-stale-gen",
            "nonce-e2e-p6-stale-gen-0001",
            true,
        );
        let guard = build_valid_cross_plane_guard(1_798_500_000_004, 1, 4);
        let inv = Arc::clone(&invocations);
        let err = broker
            .dispatch_external_effect_guarded(
                &decision,
                &dispatch,
                &proc_id,
                Some(&guard),
                move || {
                    inv.fetch_add(1, Ordering::SeqCst);
                    Ok(b"must-not-run".to_vec())
                },
            )
            .expect_err("P6 com geração obsoleta (4 < 5) deve falhar fail-closed");
        assert!(matches!(err, UsfError::PolicyDenied { .. }));
    }

    // Nenhuma execução externa nem consumo de orçamento ocorreu durante as 5 rejeições.
    assert_eq!(invocations.load(Ordering::SeqCst), 0);
    assert_eq!(
        broker
            .capability_lease("cap-cross-plane-root")
            .unwrap()
            .unwrap()
            .consumed_uses,
        0
    );

    // 6. Cadeia completa válida P9 -> P8 -> P7/HLC -> P6 -> sucesso e executor roda 1 vez.
    {
        let (decision, dispatch, proc_id) = build_signed_decision_and_dispatch(
            &broker,
            &approver_key,
            "req-e2e-valid-001",
            "dec-e2e-valid-001",
            "nonce-e2e-valid-000001",
            true,
        );
        let guard = build_valid_cross_plane_guard(1_798_500_000_010, 2, 5);
        assert_eq!(guard.freeze_gate, USF_FREEZE_GATE_CODE);

        let inv = Arc::clone(&invocations);
        let (reservation, outcome) = broker
            .dispatch_external_effect_guarded(
                &decision,
                &dispatch,
                &proc_id,
                Some(&guard),
                move || {
                    inv.fetch_add(1, Ordering::SeqCst);
                    Ok(b"settlement-committed-ok".to_vec())
                },
            )
            .expect("cadeia P9->P8->P7/HLC->P6 completa deve autorizar despacho");

        assert_eq!(reservation.use_sequence_token, 1);
        assert_eq!(outcome.output_bytes, b"settlement-committed-ok");
        assert_eq!(invocations.load(Ordering::SeqCst), 1);
        assert_eq!(
            broker.last_causal_hlc(CONSISTENCY_DOMAIN).unwrap(),
            Some((1_798_500_000_010, 2))
        );
        assert_eq!(
            broker.current_fencing_generation(TARGET_RESOURCE).unwrap(),
            5
        );
    }

    // 7. Despacho subsequente com HLC regressivo -> rejeitado fail-closed.
    {
        let (decision, dispatch, proc_id) = build_signed_decision_and_dispatch(
            &broker,
            &approver_key,
            "req-e2e-regressive-hlc",
            "dec-e2e-regressive-hlc",
            "nonce-e2e-regressive-hlc-01",
            true,
        );
        let guard = build_valid_cross_plane_guard(1_798_500_000_010, 1, 5);
        let inv = Arc::clone(&invocations);
        let err = broker
            .dispatch_external_effect_guarded(
                &decision,
                &dispatch,
                &proc_id,
                Some(&guard),
                move || {
                    inv.fetch_add(1, Ordering::SeqCst);
                    Ok(b"must-not-run".to_vec())
                },
            )
            .expect_err("HLC regressivo deve falhar fail-closed");
        assert!(matches!(err, UsfError::NonMonotonicSequence { .. }));
        assert_eq!(invocations.load(Ordering::SeqCst), 1);
    }
}

/// Negativo P8: vínculo universal proibido (`scope_kind=UNIVERSAL`, `scope_id="*"`,
/// `allowed_target_resources=["*"]`, ou `grants_arkhe_authority=true`).
#[test]
fn rejects_p8_universal_binding_and_non_verified_in_scope() {
    let (broker, approver_key, _cap) = build_broker_with_capability();

    type GuardMutation = (&'static str, fn(&mut CrossPlaneDispatchGuard));
    let mutations: [GuardMutation; 6] = [
        ("scope_kind=UNIVERSAL", |g| {
            g.identity_binding.scope_kind = IdentityBindingScopeKind::Universal;
        }),
        ("scope_id curinga '*'", |g| {
            g.identity_binding.scope_id = "*".to_string();
        }),
        ("scope_id 'universal'", |g| {
            g.identity_binding.scope_id = "universal".to_string();
        }),
        ("recurso curinga 'ext:*'", |g| {
            g.identity_binding.allowed_target_resources = vec!["ext:*".to_string()];
        }),
        ("grants_arkhe_authority=true (UCF-I01)", |g| {
            g.identity_binding.grants_arkhe_authority = true;
        }),
        ("estado REVOKED em vez de VERIFIED_IN_SCOPE", |g| {
            g.identity_binding.verification_state = IdentityBindingVerificationState::Revoked;
        }),
    ];

    for (idx, (label, mutate)) in mutations.into_iter().enumerate() {
        let (decision, dispatch, proc_id) = build_signed_decision_and_dispatch(
            &broker,
            &approver_key,
            &format!("req-p8-neg-{idx}"),
            &format!("dec-p8-neg-{idx}"),
            &format!("nonce-p8-neg-000000{idx}"),
            true,
        );
        let mut guard = build_valid_cross_plane_guard(1_798_500_000_100 + idx as u64, 0, 1);
        mutate(&mut guard);

        let err = broker
            .dispatch_external_effect_guarded(&decision, &dispatch, &proc_id, Some(&guard), || {
                panic!("executor não pode ser invocado para violação P8: {label}");
            })
            .expect_err(&format!("violação P8 ({label}) deveria ser rejeitada"));
        assert!(
            matches!(err, UsfError::PolicyDenied { .. }),
            "esperado PolicyDenied para {label}, obtido {err:?}"
        );
    }
}

/// Negativo P7/HLC: HLC regressivo (físico ou lógico), HLC estagnado,
/// `causal_parent_event_ids` vazio e `causal_frontier_ref` inválido.
#[test]
fn rejects_p7_regressive_hlc_and_empty_causal_parent_event_ids() {
    let (broker, approver_key, _cap) = build_broker_with_capability_at(1_798_500_001_000);

    // Avança o HLC de referência no domínio para (1_798_500_001_000, 5).
    let (d0, req0, p0) = build_signed_decision_and_dispatch(
        &broker,
        &approver_key,
        "req-p7-seed",
        "dec-p7-seed",
        "nonce-p7-seed-00000001",
        true,
    );
    let g0 = build_valid_cross_plane_guard(1_798_500_001_000, 5, 1);
    broker
        .dispatch_external_effect_guarded(&d0, &req0, &p0, Some(&g0), || Ok(b"seed-ok".to_vec()))
        .expect("despacho inicial P7/HLC válido");

    // HLC físico regressivo (1_798_500_000_999, 99).
    let (d1, req1, p1) = build_signed_decision_and_dispatch(
        &broker,
        &approver_key,
        "req-p7-phys-back",
        "dec-p7-phys-back",
        "nonce-p7-phys-back-001",
        true,
    );
    let g1 = build_valid_cross_plane_guard(1_798_500_000_999, 99, 1);
    let err1 = broker
        .dispatch_external_effect_guarded(&d1, &req1, &p1, Some(&g1), || {
            panic!("HLC físico regressivo não pode executar");
        })
        .expect_err("HLC físico regressivo deve ser rejeitado");
    assert!(matches!(err1, UsfError::NonMonotonicSequence { .. }));

    // HLC lógico regressivo no mesmo instante físico (1_798_500_001_000, 4).
    let (d2, req2, p2) = build_signed_decision_and_dispatch(
        &broker,
        &approver_key,
        "req-p7-log-back",
        "dec-p7-log-back",
        "nonce-p7-log-back-0001",
        true,
    );
    let g2 = build_valid_cross_plane_guard(1_798_500_001_000, 4, 1);
    let err2 = broker
        .dispatch_external_effect_guarded(&d2, &req2, &p2, Some(&g2), || {
            panic!("HLC lógico regressivo não pode executar");
        })
        .expect_err("HLC lógico regressivo deve ser rejeitado");
    assert!(matches!(err2, UsfError::NonMonotonicSequence { .. }));

    // HLC duplicado / estagnado (1_798_500_001_000, 5).
    let (d3, req3, p3) = build_signed_decision_and_dispatch(
        &broker,
        &approver_key,
        "req-p7-dup",
        "dec-p7-dup",
        "nonce-p7-dup-000000001",
        true,
    );
    let g3 = build_valid_cross_plane_guard(1_798_500_001_000, 5, 1);
    let err3 = broker
        .dispatch_external_effect_guarded(&d3, &req3, &p3, Some(&g3), || {
            panic!("HLC estagnado não pode executar");
        })
        .expect_err("HLC estagnado deve ser rejeitado");
    assert!(matches!(err3, UsfError::NonMonotonicSequence { .. }));

    // causal_parent_event_ids vazio mesmo com HLC futuro.
    let (d4, req4, p4) = build_signed_decision_and_dispatch(
        &broker,
        &approver_key,
        "req-p7-empty-parents",
        "dec-p7-empty-parents",
        "nonce-p7-empty-parents-1",
        true,
    );
    let mut g4 = build_valid_cross_plane_guard(1_798_500_001_200, 0, 1);
    g4.causal_proof.causal_parent_event_ids.clear();
    let err4 = broker
        .dispatch_external_effect_guarded(&d4, &req4, &p4, Some(&g4), || {
            panic!("causal_parent_event_ids vazio não pode executar");
        })
        .expect_err("causal_parent_event_ids vazio deve ser rejeitado");
    assert!(matches!(err4, UsfError::SchemaValidation { .. }));

    // causal_frontier_ref com digest inválido.
    let (d5, req5, p5) = build_signed_decision_and_dispatch(
        &broker,
        &approver_key,
        "req-p7-bad-frontier",
        "dec-p7-bad-frontier",
        "nonce-p7-bad-frontier-01",
        true,
    );
    let mut g5 = build_valid_cross_plane_guard(1_798_500_001_201, 0, 1);
    g5.causal_proof.causal_frontier_ref.frontier_digest = "not-a-sha256".to_string();
    let err5 = broker
        .dispatch_external_effect_guarded(&d5, &req5, &p5, Some(&g5), || {
            panic!("causal_frontier_ref inválido não pode executar");
        })
        .expect_err("causal_frontier_ref inválido deve ser rejeitado");
    assert!(matches!(err5, UsfError::SchemaValidation { .. }));
}

/// Negativo P6: geração obsoleta (*generation fencing*), tentativa de rollback de geração
/// e outbox sem confirmação durável de `fsync`.
#[test]
fn rejects_p6_obsolete_generation_fencing_and_unconfirmed_outbox() {
    let (broker, approver_key, _cap) = build_broker_with_capability_at(1_798_500_010_000);

    // Executa com geração 7, elevando o piso de fencing do recurso para 7.
    let (d0, req0, p0) = build_signed_decision_and_dispatch(
        &broker,
        &approver_key,
        "req-p6-gen7",
        "dec-p6-gen7",
        "nonce-p6-gen7-00000001",
        true,
    );
    let g0 = build_valid_cross_plane_guard(1_798_500_010_000, 1, 7);
    broker
        .dispatch_external_effect_guarded(&d0, &req0, &p0, Some(&g0), || Ok(b"gen7-ok".to_vec()))
        .expect("geração 7 válida deve suceder");
    assert_eq!(
        broker.current_fencing_generation(TARGET_RESOURCE).unwrap(),
        7
    );

    // Tentativa de rollback explícito do piso de fencing (6 < 7) falha fail-closed.
    let rollback_err = broker
        .advance_fencing_generation(TARGET_RESOURCE, 6)
        .expect_err("rollback de generation fencing deve falhar fail-closed");
    assert!(matches!(rollback_err, UsfError::PolicyDenied { .. }));

    // Intenção com geração obsoleta (6 < 7) é rejeitada antes do executor.
    let (d1, req1, p1) = build_signed_decision_and_dispatch(
        &broker,
        &approver_key,
        "req-p6-gen6-stale",
        "dec-p6-gen6-stale",
        "nonce-p6-gen6-stale-001",
        true,
    );
    let g1 = build_valid_cross_plane_guard(1_798_500_010_001, 1, 6);
    let err1 = broker
        .dispatch_external_effect_guarded(&d1, &req1, &p1, Some(&g1), || {
            panic!("geração obsoleta não pode executar");
        })
        .expect_err("geração obsoleta deve ser rejeitada");
    assert!(matches!(err1, UsfError::PolicyDenied { .. }));

    // Outbox sem fsync confirmado falha fail-closed mesmo com geração válida (7).
    let (d2, req2, p2) = build_signed_decision_and_dispatch(
        &broker,
        &approver_key,
        "req-p6-no-fsync",
        "dec-p6-no-fsync",
        "nonce-p6-no-fsync-0001",
        true,
    );
    let mut g2 = build_valid_cross_plane_guard(1_798_500_010_002, 1, 7);
    g2.intent.durable_fsync_confirmed = false;
    let err2 = broker
        .dispatch_external_effect_guarded(&d2, &req2, &p2, Some(&g2), || {
            panic!("outbox sem fsync não pode executar");
        })
        .expect_err("outbox sem fsync deve ser rejeitado");
    assert!(matches!(err2, UsfError::PolicyDenied { .. }));
}

/// Negativo P9 (`HumanBoundary`): rejeita ausência de `ApprovalReference`,
/// tentativa de desabilitar `require_human_boundary`, e decisão sem `requires_human_approval`.
#[test]
fn rejects_missing_p9_human_boundary_or_disabled_flag() {
    let (broker, approver_key, _cap) = build_broker_with_capability_at(1_798_500_020_000);

    // Tentativa de contornar HumanBoundary desabilitando guard.require_human_boundary.
    let (d1, req1, p1) = build_signed_decision_and_dispatch(
        &broker,
        &approver_key,
        "req-p9-disable-guard",
        "dec-p9-disable-guard",
        "nonce-p9-disable-guard-1",
        true,
    );
    let mut g1 = build_valid_cross_plane_guard(1_798_500_020_000, 1, 1);
    g1.require_human_boundary = false;
    let err1 = broker
        .dispatch_external_effect_guarded(&d1, &req1, &p1, Some(&g1), || {
            panic!("require_human_boundary=false não pode executar");
        })
        .expect_err("desabilitar require_human_boundary deve falhar fail-closed");
    assert!(matches!(err1, UsfError::PolicyDenied { .. }));

    // Tentativa de contornar HumanBoundary emitindo decisão com requires_human_approval=false.
    let proc_id = sample_process_identity();
    let args = json!({"amount_cents": 100});
    let decision_no_human = broker
        .issue_auth_decision(
            "cap-cross-plane-root",
            "dec-p9-bypass-flag",
            "req-p9-bypass-flag",
            ACTION_NAME,
            &args,
            "nonce-p9-bypass-flag-01",
            proc_id.clone(),
            false,
            None,
        )
        .expect("emitir decisão sem aprovação humana");
    let dispatch_no_human = AosDispatchRequest {
        contract_version: decision_no_human.contract_version.clone(),
        request_id: decision_no_human.request_id.clone(),
        decision_id: decision_no_human.decision_id.clone(),
        capability_id: decision_no_human.capability_id.clone(),
        capability_digest: decision_no_human.capability_digest.clone(),
        revocation_epoch: decision_no_human.revocation_epoch,
        nonce: decision_no_human.nonce.clone(),
        target_resource: decision_no_human.target_resource.clone(),
        action: decision_no_human.action.clone(),
        arguments: args,
        process_start_identity: proc_id.clone(),
        approval_reference: None,
    };
    let g2 = build_valid_cross_plane_guard(1_798_500_020_001, 1, 1);
    let err2 = broker
        .dispatch_external_effect_guarded(
            &decision_no_human,
            &dispatch_no_human,
            &proc_id,
            Some(&g2),
            || panic!("decisão sem HumanBoundary não pode executar"),
        )
        .expect_err("decisão sem requires_human_approval deve falhar fail-closed");
    assert!(matches!(err2, UsfError::PolicyDenied { .. }));
}

/// Preservação da trava normativa `FREEZE = NOT_AUTHORIZED` e fechamento estrito
/// (`#[serde(deny_unknown_fields)]`) dos 3 contratos transversais e da guarda.
#[test]
fn preserves_freeze_not_authorized_and_rejects_unknown_contract_fields() {
    let (broker, approver_key, _cap) = build_broker_with_capability_at(1_798_500_030_000);
    let (decision, dispatch, proc_id) = build_signed_decision_and_dispatch(
        &broker,
        &approver_key,
        "req-freeze-check",
        "dec-freeze-check",
        "nonce-freeze-check-0001",
        true,
    );

    let mut guard = build_valid_cross_plane_guard(1_798_500_030_000, 1, 1);
    guard.freeze_gate = "AUTHORIZED".to_string();
    let err = broker
        .dispatch_external_effect_guarded(&decision, &dispatch, &proc_id, Some(&guard), || {
            panic!("FREEZE != NOT_AUTHORIZED não pode executar");
        })
        .expect_err("alteração de FREEZE = NOT_AUTHORIZED deve falhar fail-closed");
    assert!(matches!(err, UsfError::EpistemicViolation { .. }));

    // Contratos fechados rejeitam campos extras na desserialização JSON.
    let valid_guard = build_valid_cross_plane_guard(1_798_500_030_001, 1, 1);
    let mut binding_json = serde_json::to_value(&valid_guard.identity_binding).unwrap();
    binding_json["unexpected_field"] = json!("forged");
    assert!(serde_json::from_value::<IdentityBindingRecordV04>(binding_json).is_err());

    let mut hlc_json = serde_json::to_value(&valid_guard.causal_proof).unwrap();
    hlc_json["unexpected_field"] = json!(true);
    assert!(serde_json::from_value::<CausalProofHlcV01>(hlc_json).is_err());

    let mut intent_json = serde_json::to_value(&valid_guard.intent).unwrap();
    intent_json["unexpected_field"] = json!(42);
    assert!(serde_json::from_value::<AosIntentV04>(intent_json).is_err());
}

/// Teste consumidor obrigatório (Guardrail #1):
/// valida que a fonte única da verdade em `contracts.rs` + `ExecutionBroker::dispatch_external_effect_guarded`
/// rejeita *fail-closed* `k_idem_digest` não derivado deterministicamente e deriva física HLC
/// acima de `max_physical_drift_ms`, falhando imediatamente caso a consolidação seja revertida.
#[test]
fn agi_protocols_single_source_of_truth_enforces_k_idem_and_hlc_drift_in_broker_dispatch() {
    let observed_physical_ms = 1_798_500_040_000_u64;
    let (broker, approver_key, _cap) = build_broker_with_capability_at(observed_physical_ms);
    let invocations = Arc::new(AtomicUsize::new(0));

    // 1. k_idem_digest sintaticamente válido (sha256:<64 hex>), mas NÃO derivado deterministicamente.
    {
        let (decision, dispatch, proc_id) = build_signed_decision_and_dispatch(
            &broker,
            &approver_key,
            "req-ssot-forged-kidem",
            "dec-ssot-forged-kidem",
            "nonce-ssot-forged-kidem-01",
            true,
        );
        let mut guard = build_valid_cross_plane_guard(observed_physical_ms, 1, 1);
        guard.intent.k_idem_digest = sha256_digest(b"forged-non-deterministic-k-idem");
        let inv = Arc::clone(&invocations);
        let err = broker
            .dispatch_external_effect_guarded(
                &decision,
                &dispatch,
                &proc_id,
                Some(&guard),
                move || {
                    inv.fetch_add(1, Ordering::SeqCst);
                    Ok(b"must-never-run".to_vec())
                },
            )
            .expect_err("k_idem_digest não derivado deterministicamente deve falhar fail-closed");
        assert!(
            matches!(err, UsfError::PolicyDenied { .. }),
            "esperado PolicyDenied para k_idem_digest divergente, obtido {err:?}"
        );
    }

    // 2. Deriva física HLC positiva acima de max_physical_drift_ms (+501ms > 500ms).
    {
        let (decision, dispatch, proc_id) = build_signed_decision_and_dispatch(
            &broker,
            &approver_key,
            "req-ssot-hlc-drift-pos",
            "dec-ssot-hlc-drift-pos",
            "nonce-ssot-hlc-drift-pos-1",
            true,
        );
        let guard = build_valid_cross_plane_guard(observed_physical_ms + 501, 1, 1);
        let inv = Arc::clone(&invocations);
        let err = broker
            .dispatch_external_effect_guarded(
                &decision,
                &dispatch,
                &proc_id,
                Some(&guard),
                move || {
                    inv.fetch_add(1, Ordering::SeqCst);
                    Ok(b"must-never-run".to_vec())
                },
            )
            .expect_err("deriva física HLC positiva acima de max_physical_drift_ms deve falhar");
        assert!(
            matches!(err, UsfError::PolicyDenied { .. }),
            "esperado PolicyDenied para deriva física HLC positiva, obtido {err:?}"
        );
    }

    // 3. Deriva física HLC negativa acima de max_physical_drift_ms (-501ms > 500ms).
    {
        let (decision, dispatch, proc_id) = build_signed_decision_and_dispatch(
            &broker,
            &approver_key,
            "req-ssot-hlc-drift-neg",
            "dec-ssot-hlc-drift-neg",
            "nonce-ssot-hlc-drift-neg-1",
            true,
        );
        let guard = build_valid_cross_plane_guard(observed_physical_ms - 501, 1, 1);
        let inv = Arc::clone(&invocations);
        let err = broker
            .dispatch_external_effect_guarded(
                &decision,
                &dispatch,
                &proc_id,
                Some(&guard),
                move || {
                    inv.fetch_add(1, Ordering::SeqCst);
                    Ok(b"must-never-run".to_vec())
                },
            )
            .expect_err("deriva física HLC negativa acima de max_physical_drift_ms deve falhar");
        assert!(
            matches!(err, UsfError::PolicyDenied { .. }),
            "esperado PolicyDenied para deriva física HLC negativa, obtido {err:?}"
        );
    }

    assert_eq!(
        invocations.load(Ordering::SeqCst),
        0,
        "nenhum executor pode rodar quando K_idem ou deriva física HLC falham"
    );

    // 4. Fronteira exata (deriva == max_physical_drift_ms) + K_idem determinístico -> aceito.
    {
        let (decision, dispatch, proc_id) = build_signed_decision_and_dispatch(
            &broker,
            &approver_key,
            "req-ssot-valid-boundary",
            "dec-ssot-valid-boundary",
            "nonce-ssot-valid-boundary",
            true,
        );
        let guard = build_valid_cross_plane_guard(observed_physical_ms + 500, 1, 1);
        let inv = Arc::clone(&invocations);
        let (_res, outcome) = broker
            .dispatch_external_effect_guarded(
                &decision,
                &dispatch,
                &proc_id,
                Some(&guard),
                move || {
                    inv.fetch_add(1, Ordering::SeqCst);
                    Ok(b"ssot-boundary-ok".to_vec())
                },
            )
            .expect("K_idem determinístico e deriva HLC no limite exato devem passar");
        assert_eq!(outcome.output_bytes, b"ssot-boundary-ok");
        assert_eq!(invocations.load(Ordering::SeqCst), 1);
    }
}

/// Teste consumidor obrigatório (Guardrail #1):
/// garante que nenhum caminho público do `ExecutionBroker` dispara `executor` sem
/// `CrossPlaneDispatchGuard` válido + `ApprovalReference` (`HumanBoundary / P9`).
#[test]
fn agi_protocols_rejects_external_effect_without_cross_plane_guard() {
    let observed_physical_ms = 1_798_500_050_000_u64;
    let (broker, approver_key, _cap) = build_broker_with_capability_at(observed_physical_ms);
    let invocations = Arc::new(AtomicUsize::new(0));

    // 1. Sem CrossPlaneDispatchGuard -> rejeitado fail-closed sem executar nem consumir cota.
    {
        let (decision, dispatch, proc_id) = build_signed_decision_and_dispatch(
            &broker,
            &approver_key,
            "req-no-guard-01",
            "dec-no-guard-01",
            "nonce-no-guard-00000001",
            true,
        );
        let inv = Arc::clone(&invocations);
        let err = broker
            .dispatch_external_effect_guarded(&decision, &dispatch, &proc_id, None, move || {
                inv.fetch_add(1, Ordering::SeqCst);
                Ok(b"must-never-run".to_vec())
            })
            .expect_err("despacho externo sem CrossPlaneDispatchGuard deve falhar fail-closed");
        assert!(matches!(err, UsfError::PolicyDenied { .. }));
    }

    // 2. Com CrossPlaneDispatchGuard válido, mas sem ApprovalReference (P9) -> rejeitado fail-closed.
    {
        let (decision, dispatch, proc_id) = build_signed_decision_and_dispatch(
            &broker,
            &approver_key,
            "req-no-approval-01",
            "dec-no-approval-01",
            "nonce-no-approval-00001",
            false,
        );
        let guard = build_valid_cross_plane_guard(observed_physical_ms, 1, 1);
        let inv = Arc::clone(&invocations);
        let err = broker
            .dispatch_external_effect_guarded(
                &decision,
                &dispatch,
                &proc_id,
                Some(&guard),
                move || {
                    inv.fetch_add(1, Ordering::SeqCst);
                    Ok(b"must-never-run".to_vec())
                },
            )
            .expect_err("despacho externo sem ApprovalReference deve falhar fail-closed");
        assert!(matches!(err, UsfError::PolicyDenied { .. }));
    }

    assert_eq!(invocations.load(Ordering::SeqCst), 0);
    assert_eq!(
        broker
            .capability_lease("cap-cross-plane-root")
            .unwrap()
            .unwrap()
            .consumed_uses,
        0
    );

    // 3. Somente com CrossPlaneDispatchGuard válido + ApprovalReference válida o executor roda.
    {
        let (decision, dispatch, proc_id) = build_signed_decision_and_dispatch(
            &broker,
            &approver_key,
            "req-guarded-ok-01",
            "dec-guarded-ok-01",
            "nonce-guarded-ok-000001",
            true,
        );
        let guard = build_valid_cross_plane_guard(observed_physical_ms, 2, 1);
        let inv = Arc::clone(&invocations);
        let (reservation, outcome) = broker
            .dispatch_external_effect_guarded(
                &decision,
                &dispatch,
                &proc_id,
                Some(&guard),
                move || {
                    inv.fetch_add(1, Ordering::SeqCst);
                    Ok(b"guarded-dispatch-ok".to_vec())
                },
            )
            .expect("despacho com CrossPlaneDispatchGuard + ApprovalReference deve suceder");
        assert_eq!(reservation.use_sequence_token, 1);
        assert_eq!(outcome.output_bytes, b"guarded-dispatch-ok");
        assert_eq!(invocations.load(Ordering::SeqCst), 1);
    }
}
