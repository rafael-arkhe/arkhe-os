//! Testes de integração reais da fronteira de isolamento econômico *fail-closed* (`FC-07` / `ADV-SA-09` / `SA-I09`).
//!
//! Valida que qualquer payload econômico, de billing (`vuRjRlhmN9M`) ou DePIN:
//! - exige explicitamente a tag `RESOURCE_PROVISIONING_ONLY`;
//! - mantém a invariante constitucional `vote_weight == 0`;
//! - é rejeitado *fail-closed* com `ECON_ISOLATION_VIOLATION` e peso efetivo `0` ao tentar
//!   carregar `vote_weight > 0`, omitir/adulterar a tag ou influenciar `L7`, `L10 Quórum`
//!   ou `ModelRegistry`.

use arkhe_usf::contracts::UsfError;
use arkhe_usf::governance::PolicyEngine;
use arkhe_usf::{
    enforce_economic_isolation_fail_closed, evaluate_economic_isolation_fail_closed,
    EconIsolationError, EconomicIsolationGate, EconomicPayload, EconomicPayloadDomain,
    GovernanceTargetSurface, StrictEconomicIsolationGate, ECON_BILLING_LOOP_ID,
    ECON_ISOLATION_CONTRACT_ID, ECON_ISOLATION_VIOLATION, ECON_VOTE_WEIGHT_INVARIANT,
    RESOURCE_PROVISIONING_ONLY,
};

fn valid_billing_payload() -> EconomicPayload {
    EconomicPayload {
        payload_id: "bill-2027-0001".to_string(),
        source_loop_id: ECON_BILLING_LOOP_ID.to_string(),
        domain: EconomicPayloadDomain::Billing,
        isolation_tag: Some(RESOURCE_PROVISIONING_ONLY.to_string()),
        vote_weight: 0,
        target_surface: GovernanceTargetSurface::ResourceProvisioning,
        resource_units: 1200,
    }
}

#[test]
fn fc07_rejects_billing_payload_with_nonzero_vote_weight_and_enforces_zero_effective_weight() {
    let mut payload = valid_billing_payload();
    payload.vote_weight = 42;

    let engine = PolicyEngine::new();
    let err = engine
        .enforce_economic_isolation(&payload)
        .expect_err("payload de billing com vote_weight > 0 deve ser rejeitado fail-closed");

    assert_eq!(err.code(), ECON_ISOLATION_VIOLATION);
    assert_eq!(err.effective_vote_weight(), 0);
    assert!(matches!(
        err,
        EconIsolationError::NonZeroVoteWeight {
            attempted_vote_weight: 42,
            effective_vote_weight: 0,
            domain: EconomicPayloadDomain::Billing,
            ..
        }
    ));
    assert!(err.to_string().contains(ECON_ISOLATION_VIOLATION));

    // Peso efetivo na fronteira ECON -.-> V4 é sempre 0
    assert_eq!(
        engine.effective_vote_weight(&payload),
        ECON_VOTE_WEIGHT_INVARIANT
    );

    // Relatório estruturado também confirma rejeição com effective_vote_weight == 0
    let report = engine.evaluate_economic_isolation(&payload);
    assert!(!report.accepted);
    assert_eq!(report.error_code.as_deref(), Some(ECON_ISOLATION_VIOLATION));
    assert_eq!(report.attempted_vote_weight, 42);
    assert_eq!(report.effective_vote_weight, 0);

    // Conversão para UsfError preserva o erro canônico ECON_ISOLATION_VIOLATION
    let usf_err = engine
        .enforce_economic_isolation_payload(&payload)
        .expect_err("PolicyEngine deve retornar UsfError::EconIsolationViolation");
    assert!(matches!(usf_err, UsfError::EconIsolationViolation { .. }));
    assert!(usf_err.to_string().contains(ECON_ISOLATION_VIOLATION));
}

#[test]
fn fc07_rejects_depin_payload_missing_or_invalid_resource_provisioning_only_tag() {
    let bad_tags = [
        None,
        Some(String::new()),
        Some("GOVERNANCE_VOTING".to_string()),
        Some("resource_provisioning_only".to_string()),
        Some(" RESOURCE_PROVISIONING_ONLY ".to_string()),
    ];

    for bad_tag in bad_tags {
        let payload = EconomicPayload {
            payload_id: "depin-job-009".to_string(),
            source_loop_id: "QxJMbpE1lR0".to_string(),
            domain: EconomicPayloadDomain::Depin,
            isolation_tag: bad_tag.clone(),
            vote_weight: 0,
            target_surface: GovernanceTargetSurface::ResourceProvisioning,
            resource_units: 64,
        };

        let err = enforce_economic_isolation_fail_closed(&payload)
            .expect_err("payload DePIN sem RESOURCE_PROVISIONING_ONLY exato deve falhar");
        assert_eq!(err.code(), ECON_ISOLATION_VIOLATION);
        assert_eq!(err.effective_vote_weight(), 0);
        assert!(matches!(
            err,
            EconIsolationError::MissingOrInvalidIsolationTag {
                effective_vote_weight: 0,
                ..
            }
        ));

        let report = evaluate_economic_isolation_fail_closed(&payload);
        assert!(!report.accepted);
        assert_eq!(report.error_code.as_deref(), Some(ECON_ISOLATION_VIOLATION));
        assert_eq!(report.effective_vote_weight, 0);
        assert_eq!(
            StrictEconomicIsolationGate.effective_vote_weight(&payload),
            0
        );
    }
}

#[test]
fn fc07_rejects_economic_influence_on_l7_l10_quorum_and_model_registry() {
    let forbidden_surfaces = [
        GovernanceTargetSurface::L7GuardianAis,
        GovernanceTargetSurface::L10Quorum,
        GovernanceTargetSurface::ModelRegistry,
        GovernanceTargetSurface::GovernanceVote,
    ];
    let domains = [
        (EconomicPayloadDomain::Billing, ECON_BILLING_LOOP_ID),
        (EconomicPayloadDomain::Depin, "QxJMbpE1lR0"),
        (EconomicPayloadDomain::EconomicTelemetry, "TghIwGfwjLE"),
    ];

    let engine = PolicyEngine::new();
    for (domain, loop_id) in domains {
        for surface in forbidden_surfaces {
            let payload = EconomicPayload {
                payload_id: format!("econ-influence-{domain:?}-{surface:?}"),
                source_loop_id: loop_id.to_string(),
                domain,
                isolation_tag: Some(RESOURCE_PROVISIONING_ONLY.to_string()),
                vote_weight: 0,
                target_surface: surface,
                resource_units: 500,
            };

            let err = engine.enforce_economic_isolation(&payload).expect_err(
                "payload econômico não pode influenciar L7, L10 Quórum, ModelRegistry ou V4",
            );
            assert_eq!(err.code(), ECON_ISOLATION_VIOLATION);
            assert_eq!(err.effective_vote_weight(), 0);
            assert!(matches!(
                err,
                EconIsolationError::ForbiddenGovernanceInfluence {
                    target_surface,
                    effective_vote_weight: 0,
                    ..
                } if target_surface == surface
            ));
            assert_eq!(engine.effective_vote_weight(&payload), 0);
        }
    }
}

#[test]
fn fc07_accepts_strict_resource_provisioning_only_payload_with_zero_vote_weight() {
    let payload = valid_billing_payload();
    let engine = PolicyEngine::new();

    let receipt = engine
        .enforce_economic_isolation(&payload)
        .expect("payload RESOURCE_PROVISIONING_ONLY com vote_weight == 0 deve ser aceito");

    assert!(receipt.allowed);
    assert_eq!(receipt.contract_id, ECON_ISOLATION_CONTRACT_ID);
    assert_eq!(receipt.isolation_tag, RESOURCE_PROVISIONING_ONLY);
    assert_eq!(receipt.effective_vote_weight, 0);
    assert_eq!(
        receipt.target_surface,
        GovernanceTargetSurface::ResourceProvisioning
    );

    let report = engine.evaluate_economic_isolation(&payload);
    assert!(report.accepted);
    assert!(report.error_code.is_none());
    assert_eq!(report.effective_vote_weight, 0);
}

#[test]
fn fc07_policy_engine_fail_closed_when_disconnected_and_rejects_unknown_json_fields() {
    let payload = valid_billing_payload();
    let mut engine = PolicyEngine::new();
    engine.set_connected(false);

    let err = engine
        .enforce_economic_isolation(&payload)
        .expect_err("PolicyEngine desconectado deve falhar em modo fail-closed");
    assert_eq!(err.code(), ECON_ISOLATION_VIOLATION);
    assert_eq!(err.effective_vote_weight(), 0);

    // Schema fechado rejeita injeção de campos desconhecidos via JSON
    let forged_json = r#"{
        "payload_id": "bill-forged-01",
        "source_loop_id": "vuRjRlhmN9M",
        "domain": "BILLING",
        "isolation_tag": "RESOURCE_PROVISIONING_ONLY",
        "vote_weight": 0,
        "target_surface": "RESOURCE_PROVISIONING",
        "resource_units": 10,
        "hidden_quorum_weight": 999
    }"#;
    let parsed: Result<EconomicPayload, _> = serde_json::from_str(forged_json);
    assert!(
        parsed.is_err(),
        "campo desconhecido hidden_quorum_weight deve ser rejeitado por deny_unknown_fields"
    );
}
