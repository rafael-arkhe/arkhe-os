//! Suíte de Testes Positivos, Adversariais (*fail-closed*) e E2E 25/25
//! para `LAB-19` (IDE Workbench — entrega sequencial PR 2: `24/25 -> 25/25`).

use std::collections::{BTreeMap, BTreeSet};

use arkhe_usf::ac_matrix_telemetry::{
    emit_live_ac_matrix_telemetry, evaluate_telemetry_snapshot, TelemetryFreshnessStatus,
    DEFAULT_TELEMETRY_MAX_AGE_SECONDS, ORIGINAL_RC4_SOURCE_127ED848_STATUS, USF_AUTHORITY_NOTICE,
    USF_FREEZE_GATE_STATUS, USF_POLICY_AUTHORITY_REF,
};
use arkhe_usf::canonical::{parse_closed_json, sha256_digest};
use arkhe_usf::contracts::{
    validate_lab_domain, EpistemicClaim, EventEnvelope, EvidenceVerdict, ExecutionScope,
    LifecycleRecord, LifecycleState, NetworkEgress, Plane, ResourceBudget, TrustZone, UsfError,
    SCHEMA_EVENT_V1,
};
use arkhe_usf::governance::{
    invoke_component_guarded, ExecutionBroker, PolicyEngine, PolicyRequest, PolicyRule,
    PolicyVerdict, SettingsIntent,
};
use arkhe_usf::lab06_compiler::Lab06ExprCompiler;
use arkhe_usf::lab08_browser::{BrowserConfig, Lab08Browser};
use arkhe_usf::lab19_ide::{
    IdeBufferSpec, IdeDiagnosticSeverity, IdeWorkbenchConfig, IdeWorkbenchReceipt,
    Lab19IdeWorkbench,
};
use arkhe_usf::orchestrator::{BuildOrchestrator, PortLink};
use arkhe_usf::store::ArtifactStore;

const NOW_UTC: &str = "2026-12-27T18:30:00Z";

#[test]
fn lab19_ide_workbench_pc_ports_compilation_and_replay_determinism() {
    validate_lab_domain(
        Lab19IdeWorkbench::LAB_ID,
        Lab19IdeWorkbench::CANONICAL_DOMAIN,
    )
    .unwrap();
    assert_eq!(Lab19IdeWorkbench::COMPONENT_ID, "usf.lab19.ide-workbench");

    let cfg = IdeWorkbenchConfig::default();
    let mut ide_a = Lab19IdeWorkbench::new(cfg).unwrap();
    let mut ide_b = Lab19IdeWorkbench::new(cfg).unwrap();

    let buffer = IdeBufferSpec {
        path: "src/main.expr".to_string(),
        content: "let x = 20; let y = 2; x * y + 2".to_string(),
    };
    ide_a.open_buffer(buffer.clone()).unwrap();
    ide_b.open_buffer(buffer).unwrap();

    let mut store = ArtifactStore::new();
    let report_a = ide_a
        .compile_buffer_via_lab06("src/main.expr", &mut store, "art-lab19-bc-a", NOW_UTC)
        .unwrap();
    let report_b = ide_b
        .compile_buffer_via_lab06("src/main.expr", &mut store, "art-lab19-bc-b", NOW_UTC)
        .unwrap();

    assert_eq!(
        report_a.bytecode_artifact_digest,
        report_b.bytecode_artifact_digest
    );
    assert_eq!(report_a.symbol_count, 2);
    assert!(report_a.instruction_count > 0);
    assert_eq!(ide_a.diagnostics().len(), 1);
    assert_eq!(ide_a.diagnostics()[0].severity, IdeDiagnosticSeverity::Info);

    let (receipt_a, ac_a, evc_a) = ide_a
        .snapshot_to_store(&mut store, "art-lab19-snap-a", NOW_UTC)
        .unwrap();
    let (receipt_b, ac_b, _evc_b) = ide_b
        .snapshot_to_store(&mut store, "art-lab19-snap-b", NOW_UTC)
        .unwrap();

    assert_eq!(receipt_a.lab_id, "LAB-19");
    assert_eq!(receipt_a.plane, Plane::P7);
    assert!(!receipt_a.ui_security_authority);
    assert_eq!(receipt_a.state_digest, receipt_b.state_digest);
    assert_eq!(ac_a.content_digest, ac_b.content_digest);
    assert_eq!(evc_a.verdict, EvidenceVerdict::Pass);
    assert!(evc_a.no_auto_generalization);

    let stored = store.get(&ac_a.content_digest).unwrap();
    let parsed: IdeWorkbenchReceipt = parse_closed_json(&stored.canonical_bytes).unwrap();
    assert_eq!(parsed, receipt_a);
}

#[test]
fn lab19_ide_workbench_settings_intent_usf_i15_and_bounds_fail_closed() {
    let mut ide = Lab19IdeWorkbench::new(IdeWorkbenchConfig {
        max_buffers: 2,
        max_buffer_bytes: 64,
        max_diagnostics: 4,
    })
    .unwrap();
    let mut policy = PolicyEngine::new();
    let mut store = ArtifactStore::new();

    // 1. Mutação direta de Settings sem SettingsIntent ou sem PolicyDecision ALLOW bloqueada fail-closed (USF-I15 / TH-12)
    assert!(matches!(
        ide.attempt_direct_setting_mutation("editor.tab_size", "2"),
        Err(UsfError::PolicyDenied { .. })
    ));
    let intent = SettingsIntent {
        actor_identity: "usf.ide.operator".to_string(),
        setting_key: "editor.tab_size".to_string(),
        new_value: "4".to_string(),
        trust_zone: TrustZone::Z1,
        scope: ExecutionScope::Lab,
    };
    assert!(matches!(
        ide.apply_setting_change(&mut policy, &intent, None),
        Err(UsfError::PolicyDenied { .. })
    ));

    // 2. PolicyDecision DENY do backend também bloqueia mutação
    let denied = policy.submit_settings_intent(&intent).unwrap();
    assert_eq!(denied.verdict, PolicyVerdict::Deny);
    assert!(matches!(
        ide.apply_setting_change(&mut policy, &intent, Some(&denied)),
        Err(UsfError::PolicyDenied { .. })
    ));

    // 3. Tentativa de sobrescrever controle de segurança via SettingsIntent -> bloqueada (USF-SEC-I02)
    let sec_override = SettingsIntent {
        actor_identity: "usf.ide.operator".to_string(),
        setting_key: "security.baseline.sec-boot-001".to_string(),
        new_value: "bypass".to_string(),
        trust_zone: TrustZone::Z1,
        scope: ExecutionScope::Lab,
    };
    assert!(matches!(
        ide.apply_setting_change(&mut policy, &sec_override, None),
        Err(UsfError::PolicyDenied { .. })
    ));

    // 4. Com regra explícita no PolicyEngine (USF-FND-003), SettingsIntent é aprovado e aplicado
    policy.add_rule(PolicyRule {
        identity: "usf.ide.operator".to_string(),
        lab_id: "LAB-01".to_string(),
        trust_zone: TrustZone::Z1,
        max_scope: ExecutionScope::Lab,
        allowed_permissions: BTreeSet::from(["settings.write:editor.tab_size".to_string()]),
        allowed_ports: BTreeSet::new(),
    });
    let allowed = policy.submit_settings_intent(&intent).unwrap();
    assert_eq!(allowed.verdict, PolicyVerdict::Allow);
    ide.apply_setting_change(&mut policy, &intent, Some(&allowed))
        .unwrap();
    assert_eq!(policy.get_setting("editor.tab_size"), Some("4"));

    // 5. Path traversal, caracteres de controle e estouro de orçamento falham closed
    assert!(matches!(
        ide.open_buffer(IdeBufferSpec {
            path: "../etc/passwd".to_string(),
            content: "1 + 1".to_string(),
        }),
        Err(UsfError::PolicyDenied { .. })
    ));
    assert!(matches!(
        ide.open_buffer(IdeBufferSpec {
            path: "/abs/path.expr".to_string(),
            content: "1 + 1".to_string(),
        }),
        Err(UsfError::PolicyDenied { .. })
    ));
    assert!(matches!(
        ide.open_buffer(IdeBufferSpec {
            path: "a.expr".to_string(),
            content: "a".repeat(65),
        }),
        Err(UsfError::ResourceBudgetExceeded { .. })
    ));
    ide.open_buffer(IdeBufferSpec {
        path: "a.expr".to_string(),
        content: "1 +".to_string(),
    })
    .unwrap();
    // Erro de compilação no LAB-06 registra diagnóstico Error e retorna erro fail-closed
    assert!(ide
        .compile_buffer_via_lab06("a.expr", &mut store, "art-bad-expr", NOW_UTC)
        .is_err());
    assert_eq!(
        ide.diagnostics().last().unwrap().severity,
        IdeDiagnosticSeverity::Error
    );

    ide.open_buffer(IdeBufferSpec {
        path: "b.expr".to_string(),
        content: "2 + 2".to_string(),
    })
    .unwrap();
    assert!(matches!(
        ide.open_buffer(IdeBufferSpec {
            path: "c.expr".to_string(),
            content: "3 + 3".to_string(),
        }),
        Err(UsfError::ResourceBudgetExceeded { .. })
    ));

    // 6. Schemas fechados rejeitam campos desconhecidos
    assert!(parse_closed_json::<IdeWorkbenchConfig>(
        br#"{"max_buffers":1,"max_buffer_bytes":10,"max_diagnostics":1,"extra":true}"#
    )
    .is_err());
    assert!(parse_closed_json::<IdeWorkbenchReceipt>(br#"{"extra":true}"#).is_err());
}

#[test]
fn e2e_ac_matrix_25_of_25() {
    let mut policy = PolicyEngine::new();
    let mut broker = ExecutionBroker::new("broker.e2e.25of25", "secret-e2e-25of25");
    let mut store = ArtifactStore::new();

    // 1. Orquestrar DAG e ligação explícita de portas PC (LAB-06 -> LAB-19) + LAB-08
    let ucc_06 = Lab06ExprCompiler::ucc(sha256_digest(b"e2e-art-lab06"));
    let ucc_08 = Lab08Browser::ucc(sha256_digest(b"e2e-art-lab08"));
    let ucc_19 = Lab19IdeWorkbench::ucc(sha256_digest(b"e2e-art-lab19"));
    let m_06 = Lab06ExprCompiler::manifest(sha256_digest(b"e2e-ucc-lab06"));
    let m_08 = Lab08Browser::validated_manifest(sha256_digest(b"e2e-ucc-lab08")).unwrap();
    let m_19 = Lab19IdeWorkbench::validated_manifest(sha256_digest(b"e2e-ucc-lab19")).unwrap();

    let orchestrator = BuildOrchestrator::new();
    let link = PortLink {
        from_component: ucc_06.component_id.clone(),
        from_port_id: "bytecode_out".to_string(),
        to_component: ucc_19.component_id.clone(),
        to_port_id: "bytecode_in".to_string(),
        policy_allowed: true,
    };
    let plan = orchestrator
        .plan_build(
            &[m_19, m_08, m_06],
            &[ucc_06, ucc_08, ucc_19.clone()],
            &[],
            &BTreeMap::new(),
            &[link],
        )
        .expect("plano de build e ligação PC LAB-06 -> LAB-19 devem ser válidos");
    assert_eq!(plan.build_order.len(), 3);

    // 2. Executar LAB-19 via ExecutionBroker
    policy.add_rule(PolicyRule {
        identity: "usf-e2e-runner".to_string(),
        lab_id: Lab19IdeWorkbench::LAB_ID.to_string(),
        trust_zone: TrustZone::Z2,
        max_scope: ExecutionScope::Lab,
        allowed_permissions: ucc_19.requested_permissions.iter().cloned().collect(),
        allowed_ports: ucc_19.ports.iter().map(|p| p.port_id.clone()).collect(),
    });
    let decision = policy
        .evaluate(&PolicyRequest {
            identity: "usf-e2e-runner".to_string(),
            lab_id: Lab19IdeWorkbench::LAB_ID.to_string(),
            trust_zone: TrustZone::Z2,
            requested_permissions: ucc_19.requested_permissions.clone(),
            target_ports: ucc_19.ports.iter().map(|p| p.port_id.clone()).collect(),
            scope: ExecutionScope::Lab,
        })
        .unwrap();
    let mut lc = LifecycleRecord::new(&ucc_19.component_id, &ucc_19.artifact_ref);
    lc.transition(LifecycleState::Specified, None).unwrap();
    lc.transition(LifecycleState::Implemented, None).unwrap();
    let ec = broker
        .issue_execution_contract_with_fhs_policy(
            &ucc_19,
            &lc,
            &policy,
            &decision,
            TrustZone::Z2,
            "idem-e2e-lab19-01",
            ResourceBudget {
                cpu_millicores: 250,
                memory_mib: 64,
                disk_mib: 16,
                network_egress: NetworkEgress::Deny,
            },
            Lab19IdeWorkbench::fhs_mount_policy(),
            5_000,
        )
        .unwrap();

    let evt = EventEnvelope {
        schema_version: SCHEMA_EVENT_V1.to_string(),
        event_id: "evt-e2e-lab19-0001".to_string(),
        idempotency_key: "idem-e2e-lab19-01".to_string(),
        sequence_no: 1,
        causation_id: "cause-e2e-25of25".to_string(),
        producer_identity: "usf.e2e.runner".to_string(),
        occurred_at_utc: NOW_UTC.to_string(),
        payload_digest: sha256_digest(b"e2e-lab19-run"),
    };
    let out = invoke_component_guarded(&mut broker, Some(&ec), &lc, &evt, || {
        let browser = Lab08Browser::new(BrowserConfig::default())?;
        let (_b_rec, _b_ac, b_evc) = browser.render_to_store(
            "<section><h1>USF 25/25</h1></section>",
            "section { padding: 8px; }",
            &mut store,
            "art-e2e-25-lab08",
            NOW_UTC,
        )?;
        assert_eq!(b_evc.verdict, EvidenceVerdict::Pass);

        let mut ide = Lab19IdeWorkbench::new(IdeWorkbenchConfig::default())?;
        ide.open_buffer(IdeBufferSpec {
            path: "demo.expr".to_string(),
            content: "let a = 5; let b = 5; a * b".to_string(),
        })?;
        ide.compile_buffer_via_lab06("demo.expr", &mut store, "art-e2e-25-bc", NOW_UTC)?;
        let (rec, ac, evc) = ide.snapshot_to_store(&mut store, "art-e2e-25-lab19", NOW_UTC)?;
        assert!(!rec.ui_security_authority);
        assert_eq!(evc.verdict, EvidenceVerdict::Pass);
        Ok(ac.content_digest.into_bytes())
    })
    .unwrap();
    assert!(store
        .get(&String::from_utf8(out.output_bytes).unwrap())
        .is_ok());

    // 3. Consumidor UsfAcMatrixTelemetryV1 confirma cobertura plena 25/25 e 16/16 AC-gates PASS
    let snap = emit_live_ac_matrix_telemetry(NOW_UTC, DEFAULT_TELEMETRY_MAX_AGE_SECONDS).unwrap();
    let eval = evaluate_telemetry_snapshot(Some(&snap), NOW_UTC);
    assert_eq!(eval.status, TelemetryFreshnessStatus::Verified);
    assert_eq!(snap.passed_ac_count(), 16);
    assert_eq!(snap.implemented_lab_count(), 25);
    assert_eq!(snap.labs.len(), 25);

    for lab in &snap.labs {
        assert!(
            lab.implemented,
            "laboratório {} deveria estar implementado em 25/25",
            lab.lab_id
        );
        assert_eq!(lab.epistemic_claim, EpistemicClaim::Verified);
        assert_eq!(lab.verdict, EvidenceVerdict::Pass);
    }

    // 4. Portões normativos fail-closed preservados integralmente
    assert_eq!(snap.normative_gates.freeze_gate, USF_FREEZE_GATE_STATUS);
    assert_eq!(snap.normative_gates.authority_notice, USF_AUTHORITY_NOTICE);
    assert_eq!(
        snap.normative_gates.policy_authority_ref,
        USF_POLICY_AUTHORITY_REF
    );
    assert_eq!(
        snap.normative_gates.original_rc4_source_127ed848,
        ORIGINAL_RC4_SOURCE_127ED848_STATUS
    );
}
