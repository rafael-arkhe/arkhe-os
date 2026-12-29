use std::path::PathBuf;

use arkhe_os_wormgraph::{
    validate_effect_transition, EffectRecord, EffectState, EffectTransitionContext,
    EffectTransitionError, OutcomeReport,
};

fn sample_outcome_report(
    executor_identity: &str,
    verifier_identity: &str,
    outcome_state: EffectState,
) -> OutcomeReport {
    OutcomeReport {
        operation_id: "op-aos-001".to_string(),
        executor_identity: executor_identity.to_string(),
        verifier_identity: verifier_identity.to_string(),
        receiver_identity: "receiver.external.service".to_string(),
        receiver_status: "200_OK".to_string(),
        observed_effect: "estado externo reconciliado e assinado".to_string(),
        evidence_reference:
            "blake3:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
        verification_method: "independent_state_probe_v1".to_string(),
        verified_at: 1_767_000_000_000,
        outcome_state,
    }
}

fn base_ctx(executor_identity: &str) -> EffectTransitionContext {
    EffectTransitionContext {
        executor_identity: executor_identity.to_string(),
        ..EffectTransitionContext::default()
    }
}

#[test]
fn forbids_acknowledged_to_completed_and_revoked_to_authorized() {
    // 1. ACKNOWLEDGED -> COMPLETED sem verificação deve falhar fechado (AOS-I10).
    let ctx_no_report = base_ctx("executor.worker.01");
    let err_ack_direct = validate_effect_transition(
        EffectState::Acknowledged,
        EffectState::Completed,
        &ctx_no_report,
    )
    .expect_err("ACKNOWLEDGED -> COMPLETED sem verificação deve ser proibido");
    assert!(matches!(
        err_ack_direct,
        EffectTransitionError::ForbiddenTransition {
            from: EffectState::Acknowledged,
            to: EffectState::Completed,
            ..
        }
    ));

    // Mesmo com OutcomeReport anexado, pular OUTCOME_PENDING diretamente de ACKNOWLEDGED -> COMPLETED é proibido.
    let mut ctx_with_report = base_ctx("executor.worker.01");
    ctx_with_report.outcome_report = Some(sample_outcome_report(
        "executor.worker.01",
        "verifier.independent.01",
        EffectState::Completed,
    ));
    let err_ack_skip = validate_effect_transition(
        EffectState::Acknowledged,
        EffectState::Completed,
        &ctx_with_report,
    )
    .expect_err("ACKNOWLEDGED -> COMPLETED direto deve exigir passagem por OUTCOME_PENDING");
    assert!(matches!(
        err_ack_skip,
        EffectTransitionError::ForbiddenTransition {
            from: EffectState::Acknowledged,
            to: EffectState::Completed,
            ..
        }
    ));

    // 2. REVOKED -> AUTHORIZED sem nova autorização válida deve falhar fechado (AOS-I09).
    let err_revoked_no_auth = validate_effect_transition(
        EffectState::Revoked,
        EffectState::Authorized,
        &ctx_no_report,
    )
    .expect_err("REVOKED -> AUTHORIZED sem nova autorização deve ser proibido");
    assert_eq!(
        err_revoked_no_auth,
        EffectTransitionError::MissingNewValidAuthorization
    );

    // Reutilizar a mesma autorização revogada ou enviar string em branco também falha fechado.
    let mut ctx_same_auth = base_ctx("executor.worker.01");
    ctx_same_auth.revoked_authorization_id = Some("auth-dec-42".to_string());
    ctx_same_auth.new_authorization_id = Some("auth-dec-42".to_string());
    assert_eq!(
        validate_effect_transition(
            EffectState::Revoked,
            EffectState::Authorized,
            &ctx_same_auth
        ),
        Err(EffectTransitionError::MissingNewValidAuthorization)
    );

    let mut ctx_blank_auth = base_ctx("executor.worker.01");
    ctx_blank_auth.new_authorization_id = Some("   ".to_string());
    assert_eq!(
        validate_effect_transition(
            EffectState::Revoked,
            EffectState::Authorized,
            &ctx_blank_auth
        ),
        Err(EffectTransitionError::MissingNewValidAuthorization)
    );
}

#[test]
fn forbids_denied_to_dispatched_requested_to_completed_and_unconfirmed_without_evidence() {
    let ctx = base_ctx("executor.worker.01");

    // DENIED -> DISPATCHED (AOS-I07)
    let err_denied = validate_effect_transition(EffectState::Denied, EffectState::Dispatched, &ctx)
        .expect_err("DENIED -> DISPATCHED deve ser proibido");
    assert!(matches!(
        err_denied,
        EffectTransitionError::ForbiddenTransition {
            from: EffectState::Denied,
            to: EffectState::Dispatched,
            ..
        }
    ));

    // REQUESTED -> COMPLETED
    let err_requested =
        validate_effect_transition(EffectState::Requested, EffectState::Completed, &ctx)
            .expect_err("REQUESTED -> COMPLETED deve ser proibido");
    assert!(matches!(
        err_requested,
        EffectTransitionError::ForbiddenTransition {
            from: EffectState::Requested,
            to: EffectState::Completed,
            ..
        }
    ));

    // UNCONFIRMED -> COMPLETED sem nova evidência (AOS-I12)
    let mut ctx_no_new_evidence = base_ctx("executor.worker.01");
    ctx_no_new_evidence.has_new_evidence = false;
    ctx_no_new_evidence.outcome_report = Some(sample_outcome_report(
        "executor.worker.01",
        "verifier.independent.01",
        EffectState::Completed,
    ));
    let err_unconfirmed = validate_effect_transition(
        EffectState::Unconfirmed,
        EffectState::Completed,
        &ctx_no_new_evidence,
    )
    .expect_err("UNCONFIRMED -> COMPLETED sem has_new_evidence=true deve falhar fechado");
    assert!(matches!(
        err_unconfirmed,
        EffectTransitionError::MissingVerificationEvidence {
            from: EffectState::Unconfirmed,
            to: EffectState::Completed,
            ..
        }
    ));

    // REVOKED -> DISPATCHED também é proibido
    assert!(matches!(
        validate_effect_transition(EffectState::Revoked, EffectState::Dispatched, &ctx),
        Err(EffectTransitionError::ForbiddenTransition {
            from: EffectState::Revoked,
            to: EffectState::Dispatched,
            ..
        })
    ));
}

#[test]
fn enforces_independent_verifier_identity_distinct_from_executor() {
    // Regra §12.5: verifier_identity != executor_identity (inclusive após trim).
    let mut ctx_self_verify = base_ctx("executor.worker.01");
    ctx_self_verify.outcome_report = Some(sample_outcome_report(
        "executor.worker.01",
        " executor.worker.01 ",
        EffectState::Completed,
    ));
    let err = validate_effect_transition(
        EffectState::OutcomePending,
        EffectState::Completed,
        &ctx_self_verify,
    )
    .expect_err("autoverificação pelo próprio executor deve ser rejeitada");
    assert_eq!(
        err,
        EffectTransitionError::SelfVerificationForbidden {
            identity: "executor.worker.01".to_string()
        }
    );

    // Identidade de verificador vazia falha fechado.
    let mut ctx_empty_verifier = base_ctx("executor.worker.01");
    ctx_empty_verifier.outcome_report = Some(sample_outcome_report(
        "executor.worker.01",
        "   ",
        EffectState::Completed,
    ));
    assert_eq!(
        validate_effect_transition(
            EffectState::OutcomePending,
            EffectState::Completed,
            &ctx_empty_verifier
        ),
        Err(EffectTransitionError::EmptyIdentity {
            field: "outcome_report.verifier_identity"
        })
    );

    // Identidade de executor vazia no contexto falha fechado em qualquer transição.
    let ctx_empty_exec = base_ctx("   ");
    assert_eq!(
        validate_effect_transition(
            EffectState::Requested,
            EffectState::Validating,
            &ctx_empty_exec
        ),
        Err(EffectTransitionError::EmptyIdentity {
            field: "executor_identity"
        })
    );

    // Divergência entre executor do contexto e executor do OutcomeReport falha fechado.
    let mut ctx_mismatch = base_ctx("executor.worker.01");
    ctx_mismatch.outcome_report = Some(sample_outcome_report(
        "executor.worker.99",
        "verifier.independent.01",
        EffectState::Completed,
    ));
    assert_eq!(
        validate_effect_transition(
            EffectState::OutcomePending,
            EffectState::Completed,
            &ctx_mismatch
        ),
        Err(EffectTransitionError::ExecutorIdentityMismatch {
            context_executor: "executor.worker.01".to_string(),
            report_executor: "executor.worker.99".to_string(),
        })
    );

    // OutcomeReport com outcome_state divergente do estado de destino falha fechado.
    let mut ctx_wrong_outcome = base_ctx("executor.worker.01");
    ctx_wrong_outcome.outcome_report = Some(sample_outcome_report(
        "executor.worker.01",
        "verifier.independent.01",
        EffectState::Failed,
    ));
    assert_eq!(
        validate_effect_transition(
            EffectState::OutcomePending,
            EffectState::Completed,
            &ctx_wrong_outcome
        ),
        Err(EffectTransitionError::OutcomeStateMismatch {
            expected: EffectState::Completed,
            actual: EffectState::Failed,
        })
    );
}

#[test]
fn allows_canonical_happy_path_verified_recovery_and_reauthorization() {
    let ctx = base_ctx("executor.worker.01");

    // Fluxo canônico até OUTCOME_PENDING
    let chain = [
        (EffectState::Requested, EffectState::Validating),
        (EffectState::Validating, EffectState::Authorized),
        (EffectState::Authorized, EffectState::IntentDurable),
        (EffectState::IntentDurable, EffectState::Dispatched),
        (EffectState::Dispatched, EffectState::Acknowledged),
        (EffectState::Acknowledged, EffectState::OutcomePending),
    ];
    for (from, to) in chain {
        assert_eq!(from.validate_transition(to, &ctx), Ok(to));
    }

    // Conclusão via verificador independente (verifier_identity != executor_identity)
    let mut verified_ctx = base_ctx("executor.worker.01");
    verified_ctx.outcome_report = Some(sample_outcome_report(
        "executor.worker.01",
        "verifier.independent.01",
        EffectState::Completed,
    ));
    assert_eq!(
        EffectState::OutcomePending.validate_transition(EffectState::Completed, &verified_ctx),
        Ok(EffectState::Completed)
    );

    // Reconciliação de UNCONFIRMED -> COMPLETED com nova evidência independente
    verified_ctx.has_new_evidence = true;
    assert_eq!(
        EffectState::Unconfirmed.validate_transition(EffectState::Completed, &verified_ctx),
        Ok(EffectState::Completed)
    );

    // Reautorização explícita após REVOKED com nova autorização distinta
    let mut reauth_ctx = base_ctx("executor.worker.01");
    reauth_ctx.revoked_authorization_id = Some("auth-dec-42".to_string());
    reauth_ctx.new_authorization_id = Some("auth-dec-99".to_string());
    assert_eq!(
        EffectState::Revoked.validate_transition(EffectState::Authorized, &reauth_ctx),
        Ok(EffectState::Authorized)
    );
}

#[test]
fn schema_json_matches_rust_effect_state_enum_and_fail_closed_rules() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let schema_path = manifest_dir.join("../../docs/contracts/AOS-EFFECT-001.schema.json");
    let raw = std::fs::read_to_string(&schema_path)
        .expect("schema docs/contracts/AOS-EFFECT-001.schema.json deve existir");
    let schema: serde_json::Value =
        serde_json::from_str(&raw).expect("schema AOS-EFFECT-001 deve ser JSON válido");

    assert_eq!(
        schema["x-aos-contract"]["contract_id"].as_str(),
        Some("AOS-EFFECT-001")
    );
    assert_eq!(schema["x-aos-contract"]["gate"].as_str(), Some("G0"));
    assert_eq!(
        schema["x-aos-contract"]["independent_verification_rule"].as_str(),
        Some("verifier_identity != executor_identity")
    );

    // Paridade exata entre o enum Rust EffectState e o schema JSON.
    let schema_states: Vec<String> = schema["$defs"]["EffectState"]["enum"]
        .as_array()
        .expect("$defs.EffectState.enum deve ser um array")
        .iter()
        .map(|v| v.as_str().expect("estado deve ser string").to_string())
        .collect();
    let rust_states: Vec<String> = EffectState::ALL
        .iter()
        .map(|state| {
            serde_json::to_value(state)
                .expect("serialização de EffectState")
                .as_str()
                .expect("EffectState deve serializar como string")
                .to_string()
        })
        .collect();
    assert_eq!(schema_states, rust_states);

    // Todos os objetos de contrato devem declarar additionalProperties: false (fail-closed, §12.6).
    for def_name in ["EffectRecord", "OutcomeReport", "EffectTransition"] {
        assert_eq!(
            schema["$defs"][def_name]["additionalProperties"].as_bool(),
            Some(false),
            "$defs.{def_name} deve impor additionalProperties: false"
        );
    }

    // Deserialização Rust também rejeita campos desconhecidos (deny_unknown_fields).
    let unknown_outcome = serde_json::json!({
        "operation_id": "op-1",
        "executor_identity": "exec-1",
        "verifier_identity": "ver-1",
        "receiver_identity": "rcv-1",
        "receiver_status": "200",
        "observed_effect": "ok",
        "evidence_reference": "cid:1",
        "verification_method": "probe",
        "verified_at": 1,
        "outcome_state": "COMPLETED",
        "unexpected_field": true
    });
    assert!(serde_json::from_value::<OutcomeReport>(unknown_outcome).is_err());

    let unknown_record = serde_json::json!({
        "schema_version": "1.0.0",
        "effect_id": "eff-1",
        "operation_id": "op-1",
        "principal_id": "princ-1",
        "agent_id": "agent-1",
        "capability_id": "cap-1",
        "resource_id": "res-1",
        "action": "write",
        "declared_scope": "scope:a",
        "policy_decision": "ALLOW",
        "approval_reference": null,
        "intent_timestamp": 1,
        "dispatch_timestamp": null,
        "receiver_ack": null,
        "outcome": null,
        "evidence_digest": "0000000000000000000000000000000000000000000000000000000000000000",
        "previous_record_digest": "0000000000000000000000000000000000000000000000000000000000000000",
        "record_signature": "sig",
        "executor_identity": "exec-1",
        "state": "REQUESTED",
        "shadow_authority": "root"
    });
    assert!(serde_json::from_value::<EffectRecord>(unknown_record).is_err());
}
