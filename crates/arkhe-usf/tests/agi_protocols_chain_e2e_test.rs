//! Suíte E2E e de testes negativos de consumidor para a cadeia transversal canônica
//! `P9 (HumanBoundary / ApprovalReference) → P8 (AosIdentityBindingRecord VERIFIED_IN_SCOPE)
//! → P7-HLC (AosCausalityRecord) → P6 (AosIntentRecord com generation fencing)`
//! exigida via `AgiProtocolVerifier::verify_agi_protocol_envelope` no `ExecutionBroker`,
//! preservando `FREEZE = NOT_AUTHORIZED`.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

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

fn build_valid_protocol_envelope(
    decision_id: &str,
    hlc_physical_ms: u64,
    hlc_logical_counter: u64,
    generation_epoch: u64,
) -> AgiProtocolDispatchEnvelope {
    let binding_id = "bind-p8-scoped-0001".to_string();
    let causality_record_id = format!("caus-p7-hlc-{hlc_physical_ms}-{hlc_logical_counter}");
    let intent_id =
        format!("intent-p6-gen-{generation_epoch}-{hlc_physical_ms}-{hlc_logical_counter}");
    let lineage_id = "lineage:arkhe:settlement:001".to_string();
    let destination_id = "dest:bacen-settlement-bridge".to_string();
    let k_idem_digest = compute_aos_intent_k_idem(
        &intent_id,
        &lineage_id,
        TARGET_RESOURCE,
        ACTION_NAME,
        &destination_id,
    )
    .expect("calcular K_idem determinístico");

    AgiProtocolDispatchEnvelope {
        freeze_gate: USF_FREEZE_GATE_CODE.to_string(),
        require_human_boundary: true,
        observed_physical_ms: hlc_physical_ms,
        identity_binding: AosIdentityBindingRecord {
            schema_version: AOS_IDENTITY_BINDING_SCHEMA_VERSION.to_string(),
            contract_id: AOS_IDENTITY_BINDING_CONTRACT_ID.to_string(),
            binding_id: binding_id.clone(),
            canonical_agent_id: "agent.settlement.executor".to_string(),
            protocol_identities: vec![ProtocolIdentityClaim {
                identity_type: ProtocolIdentityType::SpiffeX509Svid,
                identity_value: "spiffe://arkhe.prod/ns/settlement/sa/executor".to_string(),
                verification_method: "SPIRE_X509_BUNDLE_VERIFY".to_string(),
                claim_issuer: "spiffe://arkhe.prod/spire-server".to_string(),
                trust_domain: "arkhe.prod".to_string(),
                validity_not_before_utc: "2026-12-29T00:00:00Z".to_string(),
                validity_not_after_utc: "2027-01-01T00:00:00Z".to_string(),
                artifact_digest: Some(sha256_digest(b"spiffe-svid-settlement-executor")),
            }],
            binding_lifecycle_state: IdentityLifecycleState::VerifiedInScope,
            grants_arkhe_authority: false,
            authority_token_ref: Some(AuthTokenReference {
                auth_contract_id: AOS_CORE_AUTH_CONTRACT_ID.to_string(),
                auth_decision_id: decision_id.to_string(),
                auth_capability_id: "cap-cross-plane-root".to_string(),
                auth_decision_digest: sha256_digest(decision_id.as_bytes()),
            }),
            workload_attestation_ref: Some("rats://verifier/settlement-01".to_string()),
            device_attestation_ref: None,
            key_possession_proof_ref: "proof:ed25519:pop-0001".to_string(),
            binding_policy_id: "ucf-binding-policy-settlement-v1".to_string(),
            binding_policy_version: "1.0.0".to_string(),
            binding_revocation_epoch: 1,
            issued_at_utc: "2026-12-29T00:00:00Z".to_string(),
            expires_at_utc: "2027-01-01T00:00:00Z".to_string(),
            binding_scope: Some(IdentityBindingScope {
                scope_kind: IdentityBindingScopeKind::Scoped,
                scope_id: "scope:settlement:br-east-1".to_string(),
                allowed_target_resources: vec![TARGET_RESOURCE.to_string()],
            }),
            immutable_contract_refs: ImmutableCoreContractRefs::canonical(),
        },
        causality: AosCausalityRecord {
            schema_version: AOS_CAUSALITY_SCHEMA_VERSION.to_string(),
            contract_id: AOS_CAUSALITY_CONTRACT_ID.to_string(),
            causality_record_id: causality_record_id.clone(),
            event_ref: format!("evt-p7-{hlc_physical_ms}-{hlc_logical_counter}"),
            consistency_domain: CONSISTENCY_DOMAIN.to_string(),
            hlc: HybridLogicalClock {
                hlc_physical_ms,
                hlc_logical_counter,
                hlc_node_id: "node-p7-quorum-01".to_string(),
                max_physical_drift_ms: 500,
            },
            causal_frontier_ref: CausalFrontierRef {
                frontier_id: "frontier-settlement-001".to_string(),
                frontier_digest: sha256_digest(b"frontier-settlement-state-v1"),
                replica_count: 3,
            },
            causal_parent_event_ids: vec!["evt-p7-parent-root-001".to_string()],
            causal_order_basis: CausalOrderBasis::HlcAndParents,
            trace_correlation: TraceCorrelation {
                correlation_id: format!("corr-p7-{hlc_physical_ms}-{hlc_logical_counter}"),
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
            lineage_id: lineage_id.clone(),
            destination_id: destination_id.clone(),
            risk_tier: AosRiskTier::R3,
            k_idem: IdempotencyKeyDerivation {
                domain_separator: AOS_INTENT_K_IDEM_DOMAIN_SEPARATOR.to_string(),
                intent_id,
                lineage_id,
                target_resource_id: TARGET_RESOURCE.to_string(),
                target_action_id: ACTION_NAME.to_string(),
                destination_id,
                k_idem_digest,
            },
            outbox_record: TransactionalOutboxRecord {
                outbox_id: format!("outbox-p6-{hlc_physical_ms}-{hlc_logical_counter}"),
                local_tx_id: format!("tx-local-p6-{hlc_physical_ms}-{hlc_logical_counter}"),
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
                effect_intent_ref: format!("eff-intent-p6-gen-{generation_epoch}"),
            },
            redefines_effect_states: false,
            fencing_guard: GenerationFencingGuard {
                generation_epoch,
                fencing_token_id: format!("fence-token-gen-{generation_epoch}"),
                fencing_scope_resource_id: TARGET_RESOURCE.to_string(),
                allow_stale_generation: false,
            },
            immutable_contract_refs: ImmutableCoreContractRefs::canonical(),
        },
    }
}

/// Teste consumidor/integração obrigatório (Guardrail Mecânico #1):
/// falha imediatamente se qualquer uma das guardas P9 (`ApprovalReference` / `HumanBoundary`),
/// P8 (`AosIdentityBindingRecord` `VERIFIED_IN_SCOPE` sem vínculo universal),
/// P7-HLC (`AosCausalityRecord`) ou P6 (`AosIntentRecord` com *generation fencing*) for removida
/// do despacho via `AgiProtocolVerifier::verify_agi_protocol_envelope`.
#[test]
fn execution_broker_rejects_external_effect_without_p8_binding_p7_hlc_proof_or_human_approval() {
    let (broker, approver_key, _cap) = build_broker_with_capability();
    let invocations = Arc::new(AtomicUsize::new(0));

    // 1. Sem AgiProtocolDispatchEnvelope -> rejeitado fail-closed, executor nunca roda.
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
            .expect_err("despacho sem AgiProtocolDispatchEnvelope deve falhar fail-closed");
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
        let env = build_valid_protocol_envelope(&decision.decision_id, 1_798_500_000_001, 1, 1);
        let inv = Arc::clone(&invocations);
        let err = broker
            .dispatch_external_effect_guarded(
                &decision,
                &dispatch,
                &proc_id,
                Some(&env),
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
        let mut env = build_valid_protocol_envelope(&decision.decision_id, 1_798_500_000_002, 1, 1);
        env.identity_binding.binding_lifecycle_state = IdentityLifecycleState::Authenticated;
        let inv = Arc::clone(&invocations);
        let err = broker
            .dispatch_external_effect_guarded(
                &decision,
                &dispatch,
                &proc_id,
                Some(&env),
                move || {
                    inv.fetch_add(1, Ordering::SeqCst);
                    Ok(b"must-not-run".to_vec())
                },
            )
            .expect_err("P8 fora de VERIFIED_IN_SCOPE deve falhar fail-closed");
        assert!(matches!(err, UsfError::PolicyDenied { .. }));
    }

    // 4. P7-HLC com causal_parent_event_ids vazio -> rejeitado fail-closed.
    {
        let (decision, dispatch, proc_id) = build_signed_decision_and_dispatch(
            &broker,
            &approver_key,
            "req-e2e-p7-empty-parents",
            "dec-e2e-p7-empty-parents",
            "nonce-e2e-p7-empty-parents-01",
            true,
        );
        let mut env = build_valid_protocol_envelope(&decision.decision_id, 1_798_500_000_003, 1, 1);
        env.causality.causal_parent_event_ids.clear();
        let inv = Arc::clone(&invocations);
        let err = broker
            .dispatch_external_effect_guarded(
                &decision,
                &dispatch,
                &proc_id,
                Some(&env),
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
        let env = build_valid_protocol_envelope(&decision.decision_id, 1_798_500_000_004, 1, 4);
        let inv = Arc::clone(&invocations);
        let err = broker
            .dispatch_external_effect_guarded(
                &decision,
                &dispatch,
                &proc_id,
                Some(&env),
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

    // 6. Cadeia completa válida P9 -> P8 -> P7-HLC -> P6 -> sucesso e executor roda 1 vez.
    {
        let (decision, dispatch, proc_id) = build_signed_decision_and_dispatch(
            &broker,
            &approver_key,
            "req-e2e-valid-001",
            "dec-e2e-valid-001",
            "nonce-e2e-valid-000001",
            true,
        );
        let env = build_valid_protocol_envelope(&decision.decision_id, 1_798_500_000_010, 2, 5);
        assert_eq!(env.freeze_gate, USF_FREEZE_GATE_CODE);

        let inv = Arc::clone(&invocations);
        let (reservation, outcome) = broker
            .dispatch_external_effect_guarded(
                &decision,
                &dispatch,
                &proc_id,
                Some(&env),
                move || {
                    inv.fetch_add(1, Ordering::SeqCst);
                    Ok(b"settlement-committed-ok".to_vec())
                },
            )
            .expect("cadeia P9->P8->P7-HLC->P6 completa deve autorizar despacho");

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
        let env = build_valid_protocol_envelope(&decision.decision_id, 1_798_500_000_010, 1, 5);
        let inv = Arc::clone(&invocations);
        let err = broker
            .dispatch_external_effect_guarded(
                &decision,
                &dispatch,
                &proc_id,
                Some(&env),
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
/// `allowed_target_resources=["ext:*"]`, `grants_arkhe_authority=true` ou estado != `VERIFIED_IN_SCOPE`).
#[test]
fn rejects_p8_universal_binding_and_non_verified_in_scope() {
    let (broker, approver_key, _cap) = build_broker_with_capability();

    type EnvelopeMutation = (&'static str, fn(&mut AgiProtocolDispatchEnvelope));
    let mutations: [EnvelopeMutation; 7] = [
        ("scope_kind=UNIVERSAL", |e| {
            e.identity_binding
                .binding_scope
                .as_mut()
                .unwrap()
                .scope_kind = IdentityBindingScopeKind::Universal;
        }),
        ("scope_id curinga '*'", |e| {
            e.identity_binding.binding_scope.as_mut().unwrap().scope_id = "*".to_string();
        }),
        ("scope_id 'universal'", |e| {
            e.identity_binding.binding_scope.as_mut().unwrap().scope_id = "universal".to_string();
        }),
        ("recurso curinga 'ext:*'", |e| {
            e.identity_binding
                .binding_scope
                .as_mut()
                .unwrap()
                .allowed_target_resources = vec!["ext:*".to_string()];
        }),
        ("grants_arkhe_authority=true (UCF-I01)", |e| {
            e.identity_binding.grants_arkhe_authority = true;
        }),
        ("estado BOUND sem VERIFIED_IN_SCOPE", |e| {
            e.identity_binding.binding_lifecycle_state = IdentityLifecycleState::Bound;
        }),
        ("estado REVOKED em vez de VERIFIED_IN_SCOPE", |e| {
            e.identity_binding.binding_lifecycle_state = IdentityLifecycleState::Revoked;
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
        let mut env = build_valid_protocol_envelope(
            &decision.decision_id,
            1_798_500_000_100 + idx as u64,
            0,
            1,
        );
        mutate(&mut env);

        let err = broker
            .dispatch_external_effect_guarded(&decision, &dispatch, &proc_id, Some(&env), || {
                panic!("executor não pode ser invocado para violação P8: {label}");
            })
            .expect_err(&format!("violação P8 ({label}) deveria ser rejeitada"));
        assert!(
            matches!(err, UsfError::PolicyDenied { .. }),
            "esperado PolicyDenied para {label}, obtido {err:?}"
        );
    }
}

/// Negativo P7-HLC: HLC regressivo (físico ou lógico), HLC estagnado,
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
    let g0 = build_valid_protocol_envelope(&d0.decision_id, 1_798_500_001_000, 5, 1);
    broker
        .dispatch_external_effect_guarded(&d0, &req0, &p0, Some(&g0), || Ok(b"seed-ok".to_vec()))
        .expect("despacho inicial P7-HLC válido");

    // HLC físico regressivo (1_798_500_000_999, 99).
    let (d1, req1, p1) = build_signed_decision_and_dispatch(
        &broker,
        &approver_key,
        "req-p7-phys-back",
        "dec-p7-phys-back",
        "nonce-p7-phys-back-001",
        true,
    );
    let g1 = build_valid_protocol_envelope(&d1.decision_id, 1_798_500_000_999, 99, 1);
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
    let g2 = build_valid_protocol_envelope(&d2.decision_id, 1_798_500_001_000, 4, 1);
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
    let g3 = build_valid_protocol_envelope(&d3.decision_id, 1_798_500_001_000, 5, 1);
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
    let mut g4 = build_valid_protocol_envelope(&d4.decision_id, 1_798_500_001_200, 0, 1);
    g4.causality.causal_parent_event_ids.clear();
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
    let mut g5 = build_valid_protocol_envelope(&d5.decision_id, 1_798_500_001_201, 0, 1);
    g5.causality.causal_frontier_ref.frontier_digest = "not-a-sha256".to_string();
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
    let g0 = build_valid_protocol_envelope(&d0.decision_id, 1_798_500_010_000, 1, 7);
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
    let g1 = build_valid_protocol_envelope(&d1.decision_id, 1_798_500_010_001, 1, 6);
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
    let mut g2 = build_valid_protocol_envelope(&d2.decision_id, 1_798_500_010_002, 1, 7);
    g2.intent.outbox_record.durable_fsync_confirmed = false;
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

    // Tentativa de contornar HumanBoundary desabilitando envelope.require_human_boundary.
    let (d1, req1, p1) = build_signed_decision_and_dispatch(
        &broker,
        &approver_key,
        "req-p9-disable-guard",
        "dec-p9-disable-guard",
        "nonce-p9-disable-guard-1",
        true,
    );
    let mut g1 = build_valid_protocol_envelope(&d1.decision_id, 1_798_500_020_000, 1, 1);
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
    let g2 = build_valid_protocol_envelope(&decision_no_human.decision_id, 1_798_500_020_001, 1, 1);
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
/// (`#[serde(deny_unknown_fields)]`) dos 3 contratos canônicos e do envelope de despacho.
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

    let mut env = build_valid_protocol_envelope(&decision.decision_id, 1_798_500_030_000, 1, 1);
    env.freeze_gate = "AUTHORIZED".to_string();
    let err = broker
        .dispatch_external_effect_guarded(&decision, &dispatch, &proc_id, Some(&env), || {
            panic!("FREEZE != NOT_AUTHORIZED não pode executar");
        })
        .expect_err("alteração de FREEZE = NOT_AUTHORIZED deve falhar fail-closed");
    assert!(matches!(err, UsfError::EpistemicViolation { .. }));

    // Contratos canônicos fechados rejeitam campos extras na desserialização JSON.
    let valid_env = build_valid_protocol_envelope(&decision.decision_id, 1_798_500_030_001, 1, 1);
    let mut binding_json = serde_json::to_value(&valid_env.identity_binding).unwrap();
    binding_json["unexpected_field"] = json!("forged");
    assert!(serde_json::from_value::<AosIdentityBindingRecord>(binding_json).is_err());

    let mut hlc_json = serde_json::to_value(&valid_env.causality).unwrap();
    hlc_json["unexpected_field"] = json!(true);
    assert!(serde_json::from_value::<AosCausalityRecord>(hlc_json).is_err());

    let mut intent_json = serde_json::to_value(&valid_env.intent).unwrap();
    intent_json["unexpected_field"] = json!(42);
    assert!(serde_json::from_value::<AosIntentRecord>(intent_json).is_err());

    let mut env_json = serde_json::to_value(&valid_env).unwrap();
    env_json["unexpected_field"] = json!("extra");
    assert!(serde_json::from_value::<AgiProtocolDispatchEnvelope>(env_json).is_err());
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
        let mut guard =
            build_valid_protocol_envelope(&decision.decision_id, observed_physical_ms, 1, 1);
        guard.intent.k_idem.k_idem_digest = sha256_digest(b"forged-non-deterministic-k-idem");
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
        let guard =
            build_valid_protocol_envelope(&decision.decision_id, observed_physical_ms + 501, 1, 1);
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
        let guard =
            build_valid_protocol_envelope(&decision.decision_id, observed_physical_ms - 501, 1, 1);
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
        let guard =
            build_valid_protocol_envelope(&decision.decision_id, observed_physical_ms + 500, 1, 1);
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
        let guard =
            build_valid_protocol_envelope(&decision.decision_id, observed_physical_ms, 1, 1);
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
        let guard =
            build_valid_protocol_envelope(&decision.decision_id, observed_physical_ms, 2, 1);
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
