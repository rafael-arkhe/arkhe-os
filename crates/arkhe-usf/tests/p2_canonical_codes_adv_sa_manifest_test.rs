//! Testes reais de consumidor/integração para `P4-R5`:
//! 1. Verificam que os caminhos *fail-closed* reais do runtime (`ExecutionBroker`,
//!    `StrictEconomicIsolationGate`, `WormgraphEffectLedger` / `EffectState`) emitem e serializam
//!    exatamente os 5 códigos canônicos literais do contrato P2:
//!    - `BYPASS_ATTEMPT_DENIED`
//!    - `TARGET_AUTH_REJECTED`
//!    - `REVOKED_AT_USE`
//!    - `ECON_ISOLATION_VIOLATION`
//!    - `LEDGER_PERSISTENCE_FAILURE`
//! 2. Executam o agregador/verificador do manifesto `ADV-SA-01..ADV-SA-14` contra os arquivos de
//!    teste reais do repositório e validam rejeição *fail-closed* diante de qualquer lacuna.

use std::collections::BTreeSet;
use std::str::FromStr;
use std::sync::Arc;

use arkhe_os_wormgraph::{
    dispatch_after_durable_intent, DurableIntentConfirmation, EffectChainSummary,
    EffectIntentRecord, EffectLedgerError, EffectLedgerPort, EffectState, EffectTransitionContext,
    EffectTransitionRecord, IdempotencyMode, IdempotencyRecordSnapshot, SignedOutcomeReport,
};
use arkhe_usf::canonical::sha256_digest;
use arkhe_usf::contracts::{
    EventEnvelope, ExecutionScope, LifecycleRecord, NetworkEgress, ResourceBudget, TrustZone,
    UsfError, SCHEMA_EVENT_V1,
};
use arkhe_usf::execution_broker::{
    compute_capability_digest, compute_delegation_chain_digest, AosAuthContract,
    AosDispatchRequest, ArkheCapability, ExecutionBroker, ProcessStartIdentity,
    AOS_AUTH_001_VERSION,
};
use arkhe_usf::governance::{PolicyEngine, PolicyRequest, PolicyRule};
use arkhe_usf::labs::Lab06ExprCompiler;
use arkhe_usf::{
    default_repo_root, verify_adv_sa_manifest_at, AdvSaCoverageStatus, AdvSaManifest, AdvSaTestRef,
    EconomicIsolationGate, EconomicPayload, EconomicPayloadDomain, GovernanceTargetSurface,
    P2FailClosedErrorCode, P2FailClosedErrorEnvelope, StrictEconomicIsolationGate,
    ADV_SA_MANIFEST_RELATIVE_PATH, ECON_BILLING_LOOP_ID, P2_CODE_BYPASS_ATTEMPT_DENIED,
    P2_CODE_ECON_ISOLATION_VIOLATION, P2_CODE_LEDGER_PERSISTENCE_FAILURE, P2_CODE_REVOKED_AT_USE,
    P2_CODE_TARGET_AUTH_REJECTED, RESOURCE_PROVISIONING_ONLY, SCHEMA_ADV_SA_MANIFEST_V0_1,
};
use serde_json::json;

#[derive(Debug)]
struct FailingFsyncLedger;

impl EffectLedgerPort for FailingFsyncLedger {
    fn persist_intent_durable(
        &self,
        intent: &EffectIntentRecord,
    ) -> Result<DurableIntentConfirmation, EffectLedgerError> {
        Err(EffectLedgerError::IntentNotDurable {
            effect_id: intent.effect_id.clone(),
            detail: "simulação de falha de fsync em INTENT_DURABLE".to_string(),
        })
    }

    fn append_transition(
        &self,
        transition: &EffectTransitionRecord,
    ) -> Result<[u8; 32], EffectLedgerError> {
        Err(EffectLedgerError::StorageFailure {
            detail: format!("falha de escrita durável em {}", transition.effect_id),
        })
    }

    fn commit_verified_outcome(
        &self,
        report: &SignedOutcomeReport,
        _actor_id: &str,
    ) -> Result<EffectTransitionRecord, EffectLedgerError> {
        Err(EffectLedgerError::StorageFailure {
            detail: format!("falha ao gravar outcome para {}", report.effect_id),
        })
    }

    fn is_intent_durable(&self, _effect_id: &str) -> Result<bool, EffectLedgerError> {
        Ok(false)
    }

    fn lookup_idempotency(
        &self,
        _idempotency_key: &str,
    ) -> Result<Option<IdempotencyRecordSnapshot>, EffectLedgerError> {
        Ok(None)
    }

    fn store_completed_output(
        &self,
        effect_id: &str,
        _output_digest: &str,
        _output_bytes: &[u8],
    ) -> Result<(), EffectLedgerError> {
        Err(EffectLedgerError::StorageFailure {
            detail: format!("falha ao persistir saída para {effect_id}"),
        })
    }

    fn verify_effect_chain(
        &self,
        effect_id: &str,
    ) -> Result<EffectChainSummary, EffectLedgerError> {
        Err(EffectLedgerError::StorageFailure {
            detail: format!("cadeia indisponível para {effect_id}"),
        })
    }

    fn get_effect_history(
        &self,
        _effect_id: &str,
    ) -> Result<Option<(EffectIntentRecord, Vec<EffectTransitionRecord>)>, EffectLedgerError> {
        Ok(None)
    }
}

fn sample_process_identity(pid: u32, start_time_ns: u64) -> ProcessStartIdentity {
    ProcessStartIdentity {
        pid,
        start_time_ns,
        boot_id: "boot-p4-r5-0001".to_string(),
        uid: 1000,
        gid: 1000,
        binary_hash: sha256_digest(b"arkhe-usf-worker-bin-v1"),
    }
}

fn build_capability(
    capability_id: &str,
    target_resource: &str,
    revocation_epoch: u64,
) -> ArkheCapability {
    let mut cap = ArkheCapability {
        capability_id: capability_id.to_string(),
        capability_digest: String::new(),
        issuer_id: "issuer.arkhe-os".to_string(),
        subject_id: "agent.p4-r5".to_string(),
        target_resource: target_resource.to_string(),
        allowed_actions: vec!["effect.dispatch".to_string()],
        max_uses: 2,
        revocation_epoch,
        monotonic_deadline_ns: 1_000_000_000_000,
        wall_clock_expires_at: "2028-01-01T00:00:00Z".to_string(),
        max_wall_clock_skew_ns: 60_000_000_000,
        parent_capability_id: None,
        delegation_depth: 0,
        max_delegation_depth: 2,
        delegation_chain_digest: String::new(),
    };
    cap.capability_digest = compute_capability_digest(&cap).expect("digest de capacidade válido");
    cap.delegation_chain_digest = compute_delegation_chain_digest(None, &cap.capability_digest);
    cap
}

fn assert_canonical_p2_serialization(
    err: UsfError,
    expected_code: P2FailClosedErrorCode,
    expected_literal: &str,
) {
    assert_eq!(expected_code.as_str(), expected_literal);
    assert_eq!(expected_code.to_string(), expected_literal);
    assert_eq!(
        P2FailClosedErrorCode::from_str(expected_literal).expect("parse literal P2"),
        expected_code
    );
    assert_eq!(
        serde_json::to_string(&expected_code).expect("serialização JSON literal P2"),
        format!("\"{expected_literal}\"")
    );

    assert_eq!(
        err.p2_error_code(),
        Some(expected_code),
        "erro de runtime '{err}' deve mapear exatamente para {expected_literal}"
    );
    let envelope = err
        .to_p2_envelope()
        .expect("erro de runtime deve produzir P2FailClosedErrorEnvelope");
    assert_eq!(envelope.code, expected_code);
    let json_envelope = serde_json::to_string(&envelope).expect("serialização de envelope P2");
    let decoded: P2FailClosedErrorEnvelope =
        serde_json::from_str(&json_envelope).expect("desserialização de envelope P2");
    assert_eq!(decoded.code, expected_code);
    assert!(
        json_envelope.contains(&format!("\"code\":\"{expected_literal}\"")),
        "envelope JSON deve conter código literal exato {expected_literal}: {json_envelope}"
    );

    let canonical_err = err.into_p2_canonical();
    assert!(
        canonical_err
            .to_string()
            .starts_with(&format!("{expected_literal}: ")),
        "variante canônica de UsfError deve iniciar com '{expected_literal}: ', obtido '{canonical_err}'"
    );
}

/// Teste consumidor principal (`P4-R5`): exercita os 5 caminhos *fail-closed* reais do runtime
/// (`ExecutionBroker`, `StrictEconomicIsolationGate`, `WormgraphEffectLedger` / `EffectState`) e
/// comprova a emissão e serialização literal exata dos 5 códigos canônicos P2.
#[test]
fn runtime_emits_all_five_canonical_p2_error_codes_literally() {
    // Fixture comum de broker/policy para EC
    let art = sha256_digest(b"comp.p4-r5.consumer");
    let ucc = Lab06ExprCompiler::ucc(art.clone());
    let lc = LifecycleRecord::new(&ucc.component_id, &art);
    let mut policy = PolicyEngine::new();
    policy.add_rule(PolicyRule {
        identity: "runner".to_string(),
        lab_id: "LAB-06".to_string(),
        trust_zone: TrustZone::Z2,
        max_scope: ExecutionScope::Lab,
        allowed_permissions: BTreeSet::from(["artifact.write".to_string()]),
        allowed_ports: BTreeSet::from(["bytecode_out".to_string()]),
    });
    let decision = policy
        .evaluate(&PolicyRequest {
            identity: "runner".to_string(),
            lab_id: "LAB-06".to_string(),
            trust_zone: TrustZone::Z2,
            requested_permissions: vec!["artifact.write".to_string()],
            target_ports: vec!["bytecode_out".to_string()],
            scope: ExecutionScope::Lab,
        })
        .expect("decisão de política válida");
    let budget = ResourceBudget {
        cpu_millicores: 200,
        memory_mib: 64,
        disk_mib: 16,
        network_egress: NetworkEgress::Deny,
    };

    let mut broker = ExecutionBroker::new("broker-p4-r5", "secret-p4-r5");
    let mut ec = broker
        .issue_execution_contract(
            &ucc,
            &lc,
            &policy,
            &decision,
            TrustZone::Z2,
            "idem-p4-r5-bypass",
            budget.clone(),
            500,
        )
        .expect("emissão válida de EC");

    // 1. BYPASS_ATTEMPT_DENIED: tentativa de executar/verificar EC sem atestação do broker.
    ec.broker_attestation = None;
    let bypass_err = broker
        .verify_execution_contract(&ec)
        .expect_err("EC sem atestação deve ser bloqueado como BYPASS_ATTEMPT_DENIED");
    assert_canonical_p2_serialization(
        bypass_err,
        P2FailClosedErrorCode::BypassAttemptDenied,
        P2_CODE_BYPASS_ATTEMPT_DENIED,
    );

    // 2. TARGET_AUTH_REJECTED: troca de argumentos / divergência de processo em ATK-M06.
    let process = sample_process_identity(4242, 10_000);
    let cap = build_capability("cap-p4-r5-01", "resource://vault/ledger", 1);
    broker
        .register_capability(cap.clone())
        .expect("registro de capacidade");
    let auth_decision = broker
        .issue_auth_decision(
            &cap.capability_id,
            "dec-p4-r5-01",
            "req-p4-r5-01",
            "effect.dispatch",
            &json!({ "amount": 10 }),
            "nonce-p4-r5-00000001",
            process.clone(),
            false,
            None,
        )
        .expect("emissão de decisão AOS-AUTH-001");
    let tampered_dispatch = AosDispatchRequest {
        contract_version: AOS_AUTH_001_VERSION.to_string(),
        request_id: auth_decision.request_id.clone(),
        decision_id: auth_decision.decision_id.clone(),
        capability_id: auth_decision.capability_id.clone(),
        capability_digest: auth_decision.capability_digest.clone(),
        revocation_epoch: auth_decision.revocation_epoch,
        nonce: auth_decision.nonce.clone(),
        target_resource: auth_decision.target_resource.clone(),
        action: auth_decision.action.clone(),
        arguments: json!({ "amount": 9999 }),
        process_start_identity: process.clone(),
        approval_reference: None,
    };
    let target_auth_err = broker
        .verify_and_reserve_intent(&auth_decision, &tampered_dispatch, &process)
        .expect_err("adulteração de argumentos deve ser rejeitada como TARGET_AUTH_REJECTED");
    assert_canonical_p2_serialization(
        target_auth_err,
        P2FailClosedErrorCode::TargetAuthRejected,
        P2_CODE_TARGET_AUTH_REJECTED,
    );

    // 3. REVOKED_AT_USE: avanço de revocation_epoch entre decisão e uso (TOCTOU) + FSM REVOKED.
    broker
        .advance_revocation_epoch(2)
        .expect("avanço monotônico de revocation_epoch");
    let valid_dispatch = AosDispatchRequest {
        arguments: json!({ "amount": 10 }),
        ..tampered_dispatch
    };
    let revoked_err = broker
        .verify_and_reserve_intent(&auth_decision, &valid_dispatch, &process)
        .expect_err("revocation_epoch defasado deve ser bloqueado como REVOKED_AT_USE");
    assert_canonical_p2_serialization(
        revoked_err,
        P2FailClosedErrorCode::RevokedAtUse,
        P2_CODE_REVOKED_AT_USE,
    );

    let fsm_ctx = EffectTransitionContext {
        executor_identity: "atk-m06".to_string(),
        outcome_report: None,
        has_new_evidence: false,
        revoked_authorization_id: Some("auth-revoked-p4-r5".to_string()),
        new_authorization_id: None,
    };
    let fsm_err = EffectState::Revoked
        .validate_transition(EffectState::Authorized, &fsm_ctx)
        .expect_err("REVOKED -> AUTHORIZED sem nova autorização deve falhar");
    assert_eq!(
        fsm_err.p2_error_code(),
        Some(P2FailClosedErrorCode::RevokedAtUse)
    );
    assert_eq!(
        fsm_err
            .to_p2_envelope()
            .expect("envelope FSM REVOKED_AT_USE")
            .code
            .as_str(),
        P2_CODE_REVOKED_AT_USE
    );

    // 4. ECON_ISOLATION_VIOLATION: violação da fronteira ECON -.-> V4 (vote_weight > 0).
    let econ_gate = StrictEconomicIsolationGate::new();
    let bad_econ_payload = EconomicPayload {
        payload_id: "econ-p4-r5-01".to_string(),
        source_loop_id: ECON_BILLING_LOOP_ID.to_string(),
        domain: EconomicPayloadDomain::Billing,
        isolation_tag: Some(RESOURCE_PROVISIONING_ONLY.to_string()),
        vote_weight: 1,
        target_surface: GovernanceTargetSurface::GovernanceVote,
        resource_units: 100,
    };
    let econ_err: UsfError = econ_gate
        .enforce_economic_isolation(&bad_econ_payload)
        .expect_err(
            "payload econômico com vote_weight > 0 deve falhar com ECON_ISOLATION_VIOLATION",
        )
        .into();
    assert_canonical_p2_serialization(
        econ_err,
        P2FailClosedErrorCode::EconIsolationViolation,
        P2_CODE_ECON_ISOLATION_VIOLATION,
    );

    // 5. LEDGER_PERSISTENCE_FAILURE: falha de fsync / INTENT_DURABLE no wormgraph e no broker.
    let failing_ledger = Arc::new(FailingFsyncLedger);
    let intent = EffectIntentRecord::new(
        "eff-p4-r5-01",
        "msg-p4-r5-01",
        "idem-p4-r5-01",
        IdempotencyMode::StrictOnce,
        sha256_digest(b"args"),
        "policy-v1",
        "atk-m06",
        "actor-p4-r5",
        10_000,
    )
    .expect("EffectIntentRecord válido");
    let ledger_err = dispatch_after_durable_intent(failing_ledger.as_ref(), &intent, || {
        Ok::<Vec<u8>, String>(b"never-runs".to_vec())
    })
    .expect_err("sem INTENT_DURABLE confirmado o despacho deve falhar");
    assert_eq!(
        ledger_err.p2_error_code(),
        Some(P2FailClosedErrorCode::LedgerPersistenceFailure)
    );
    assert_eq!(
        ledger_err
            .to_p2_envelope()
            .expect("envelope LEDGER_PERSISTENCE_FAILURE")
            .code
            .as_str(),
        P2_CODE_LEDGER_PERSISTENCE_FAILURE
    );

    let mut failing_broker = ExecutionBroker::with_effect_ledger(
        "broker-p4-r5-ledger-fail",
        "secret-p4-r5-ledger-fail",
        failing_ledger,
    );
    let ec_ledger = failing_broker
        .issue_execution_contract(
            &ucc,
            &lc,
            &policy,
            &decision,
            TrustZone::Z2,
            "idem-p4-r5-ledger-fail",
            budget,
            500,
        )
        .expect("EC válido para teste de falha de ledger");
    let event = EventEnvelope {
        schema_version: SCHEMA_EVENT_V1.to_string(),
        event_id: "evt-p4-r5-ledger-fail".to_string(),
        idempotency_key: "idem-p4-r5-ledger-fail".to_string(),
        sequence_no: 1,
        causation_id: "cause-p4-r5".to_string(),
        producer_identity: "producer.p4-r5".to_string(),
        occurred_at_utc: "2027-01-01T00:00:00Z".to_string(),
        payload_digest: sha256_digest(b"payload-p4-r5"),
    };
    let broker_ledger_err = failing_broker
        .execute(&ec_ledger, &lc, &event, || Ok(b"never-runs".to_vec()))
        .expect_err("broker deve falhar com LEDGER_PERSISTENCE_FAILURE quando fsync falha");
    assert_canonical_p2_serialization(
        broker_ledger_err,
        P2FailClosedErrorCode::LedgerPersistenceFailure,
        P2_CODE_LEDGER_PERSISTENCE_FAILURE,
    );
}

/// Teste consumidor principal do agregador (`P4-R5`): valida o manifesto real
/// `docs/contracts/arkhe-standalone-adv-sa-manifest-v0.1.json` contra a árvore do repositório,
/// comprovando cobertura de `ADV-SA-01..ADV-SA-14`, dos 5 códigos P2 e da existência real dos
/// testes referenciados.
#[test]
fn adv_sa_manifest_aggregates_and_verifies_real_tests_in_repo() {
    let repo_root = default_repo_root();
    let report = verify_adv_sa_manifest_at(&repo_root)
        .expect("manifesto ADV-SA-01..ADV-SA-14 deve passar integralmente no agregador executável");

    assert_eq!(report.schema_version, SCHEMA_ADV_SA_MANIFEST_V0_1);
    assert_eq!(report.remediation_id, "P4-R5");
    assert_eq!(report.total_scenarios, 14);
    assert_eq!(report.covered_local_count, 9);
    assert_eq!(report.external_repo_count, 5);
    assert!(
        report.verified_test_refs_count >= 14,
        "esperado >= 14 referências de testes reais verificadas em disco, obtido {}",
        report.verified_test_refs_count
    );

    let covered: BTreeSet<P2FailClosedErrorCode> =
        report.p2_codes_covered.iter().copied().collect();
    for code in P2FailClosedErrorCode::ALL {
        assert!(
            covered.contains(&code),
            "código canônico P2 '{}' deve estar coberto no relatório do manifesto",
            code.as_str()
        );
    }
}

/// Testes negativos *fail-closed* do agregador `ADV-SA-01..ADV-SA-14`: garante que qualquer
/// remoção de cenário, referência a teste fantasma, path traversal ou omissão de código P2 falha.
#[test]
fn adv_sa_manifest_verifier_fails_closed_on_missing_id_fake_test_or_missing_p2_code() {
    let repo_root = default_repo_root();
    let manifest_path = repo_root.join(ADV_SA_MANIFEST_RELATIVE_PATH);
    let baseline = AdvSaManifest::load_from_path(&manifest_path).expect("manifesto base válido");

    // 1. Cenário ADV-SA ausente -> rejeição fail-closed.
    let mut missing_scenario = baseline.clone();
    missing_scenario.scenarios.pop();
    let err = missing_scenario
        .verify_against_repo_root(&repo_root)
        .expect_err("manifesto com menos de 14 cenários deve falhar");
    assert!(matches!(err, UsfError::SchemaValidation { .. }));

    // 2. Referência a teste inexistente em arquivo real -> rejeição fail-closed.
    let mut fake_test = baseline.clone();
    fake_test.scenarios[0].test_refs.push(AdvSaTestRef {
        crate_name: "arkhe-usf".to_string(),
        test_file: "crates/arkhe-usf/tests/adversarial_f5.rs".to_string(),
        test_name: "nonexistent_fabricated_test_fn".to_string(),
    });
    let err = fake_test
        .verify_against_repo_root(&repo_root)
        .expect_err("manifesto com teste fantasma deve falhar");
    assert!(err.to_string().contains("nonexistent_fabricated_test_fn"));

    // 3. Path traversal em test_file -> rejeição fail-closed.
    let mut traversal = baseline.clone();
    traversal.scenarios[0].test_refs[0].test_file = "../README.md".to_string();
    let err = traversal
        .verify_against_repo_root(&repo_root)
        .expect_err("path traversal em test_file deve ser rejeitado fail-closed");
    assert!(err.to_string().contains("inseguro"));

    // 4. Omissão de código P2 obrigatório em cenário local -> rejeição fail-closed.
    let mut missing_p2 = baseline.clone();
    missing_p2.scenarios[0].p2_error_code = None;
    let err = missing_p2
        .verify_against_repo_root(&repo_root)
        .expect_err("omissão de BYPASS_ATTEMPT_DENIED deve falhar");
    assert!(err.to_string().contains(P2_CODE_BYPASS_ATTEMPT_DENIED));

    // 5. Cenário local sem test_refs -> rejeição fail-closed.
    let mut empty_refs = baseline;
    empty_refs.scenarios[4].coverage_status = AdvSaCoverageStatus::CoveredLocal;
    empty_refs.scenarios[4].test_refs.clear();
    let err = empty_refs
        .verify_against_repo_root(&repo_root)
        .expect_err("COVERED_LOCAL sem test_refs deve falhar");
    assert!(matches!(err, UsfError::SchemaValidation { .. }));
}
