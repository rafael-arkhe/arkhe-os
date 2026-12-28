//! Suíte de Testes Positivos, Adversariais (*fail-closed*) e Consumidor de Telemetria
//! para `LAB-08` (Browser Engine — entrega sequencial PR 1: `23/25 -> 24/25`).

use arkhe_usf::ac_matrix_telemetry::{
    emit_live_ac_matrix_telemetry, evaluate_telemetry_snapshot, TelemetryFreshnessStatus,
    DEFAULT_TELEMETRY_MAX_AGE_SECONDS, ORIGINAL_RC4_SOURCE_127ED848_STATUS, USF_AUTHORITY_NOTICE,
    USF_FREEZE_GATE_STATUS, USF_POLICY_AUTHORITY_REF,
};
use arkhe_usf::canonical::{parse_closed_json, sha256_digest};
use arkhe_usf::contracts::{
    validate_lab_domain, EpistemicClaim, EventEnvelope, EvidenceVerdict, ExecutionScope,
    LifecycleRecord, LifecycleState, NetworkEgress, ResourceBudget, TrustZone, UsfError,
    SCHEMA_EVENT_V1,
};
use arkhe_usf::governance::{
    invoke_component_guarded, ExecutionBroker, PolicyEngine, PolicyRequest, PolicyRule,
};
use arkhe_usf::lab08_browser::{validate_safe_url, BrowserConfig, BrowserDomReceipt, Lab08Browser};
use arkhe_usf::store::ArtifactStore;

const NOW_UTC: &str = "2026-12-27T18:00:00Z";

#[test]
fn lab08_browser_deterministic_dom_css_layout_and_replay() {
    validate_lab_domain(Lab08Browser::LAB_ID, "Browser").unwrap();

    let cfg = BrowserConfig {
        viewport_width: 800,
        viewport_height: 600,
        max_nodes: 32,
        max_depth: 8,
        max_input_bytes: 4096,
        max_css_rules: 16,
    };
    let browser_a = Lab08Browser::new(cfg).unwrap();
    let browser_b = Lab08Browser::new(cfg).unwrap();

    let html = r#"
        <html>
            <body>
                <section class="card">
                    <h1>Arkhe USF</h1>
                    <p>Navegador determinístico</p>
                    <a href="https://arkhe.local/docs">Documentação</a>
                    <a href="/local/status">Status</a>
                </section>
            </body>
        </html>
    "#;
    let css = r#"
        body { padding: 12px; }
        .card { width: 640px; height: 200px; padding: 8px; margin: 10px; }
        h1 { height: 36px; }
    "#;

    let mut store = ArtifactStore::new();
    let (receipt_a, ac_a, evc_a) = browser_a
        .render_to_store(html, css, &mut store, "art-lab08-run-a", NOW_UTC)
        .unwrap();
    let (receipt_b, ac_b, _evc_b) = browser_b
        .render_to_store(html, css, &mut store, "art-lab08-run-b", NOW_UTC)
        .unwrap();

    assert_eq!(receipt_a.lab_id, "LAB-08");
    assert!(!receipt_a.ui_security_authority);
    assert_eq!(receipt_a.css_rule_count, 3);
    assert_eq!(receipt_a.state_digest, receipt_b.state_digest);
    assert_eq!(ac_a.content_digest, ac_b.content_digest);
    assert_eq!(evc_a.verdict, EvidenceVerdict::Pass);
    assert!(evc_a.no_auto_generalization);
    assert_eq!(evc_a.subject_artifact_digest, ac_a.content_digest);

    let stored = store.get(&ac_a.content_digest).unwrap();
    let parsed: BrowserDomReceipt = parse_closed_json(&stored.canonical_bytes).unwrap();
    assert_eq!(parsed, receipt_a);
}

#[test]
fn lab08_browser_url_schemes_xss_malformed_html_and_budgets_fail_closed() {
    let browser = Lab08Browser::new(BrowserConfig {
        viewport_width: 800,
        viewport_height: 600,
        max_nodes: 6,
        max_depth: 3,
        max_input_bytes: 512,
        max_css_rules: 2,
    })
    .unwrap();

    // 1. Esquemas de URL proibidos (incluindo evasão com maiúsculas e espaços) -> PolicyDenied
    for bad_url in [
        "javascript:alert(1)",
        "  JaVaScRiPt:alert(1)",
        "java script:alert(1)",
        "file:///etc/passwd",
        "data:text/html,<script>alert(1)</script>",
        "vbscript:msgbox(1)",
        "blob:https://example.org/id",
        "//evil.example/payload",
    ] {
        assert!(
            matches!(
                validate_safe_url(bad_url),
                Err(UsfError::PolicyDenied { .. })
            ),
            "esquema inseguro '{bad_url}' deveria falhar closed com PolicyDenied"
        );
        let doc = format!(r#"<div><a href="{bad_url}">clique</a></div>"#);
        assert!(matches!(
            browser.parse_html(&doc),
            Err(UsfError::PolicyDenied { .. })
        ));
    }

    // 2. Tags inseguras e atributos inline (on*, style) -> PolicyDenied
    assert!(matches!(
        browser.parse_html("<div><script>alert(1)</script></div>"),
        Err(UsfError::PolicyDenied { .. })
    ));
    assert!(matches!(
        browser.parse_html(r#"<div><iframe href="https://a.local"></iframe></div>"#),
        Err(UsfError::PolicyDenied { .. })
    ));
    assert!(matches!(
        browser.parse_html(r#"<div onclick="x()">oi</div>"#),
        Err(UsfError::PolicyDenied { .. })
    ));

    // 3. HTML malformado / tags incompatíveis / não fechadas -> SchemaValidation
    assert!(matches!(
        browser.parse_html("<div><p>aberto</div>"),
        Err(UsfError::SchemaValidation { .. })
    ));
    assert!(matches!(
        browser.parse_html("<div><p>sem fechar"),
        Err(UsfError::SchemaValidation { .. })
    ));
    assert!(matches!(
        browser.parse_html("<div><p>ok</p></div><div>extra</div>"),
        Err(UsfError::SchemaValidation { .. })
    ));

    // 4. Estouro de profundidade DOM e de nós -> ResourceBudgetExceeded
    assert!(matches!(
        browser.parse_html("<div><div><div><div>profundo</div></div></div></div>"),
        Err(UsfError::ResourceBudgetExceeded { .. })
    ));
    assert!(matches!(
        browser.parse_html("<div><p>1</p><p>2</p><p>3</p><p>4</p></div>"),
        Err(UsfError::ResourceBudgetExceeded { .. })
    ));

    // 5. CSS inseguro (@import, url(), expression()) -> PolicyDenied; excesso de regras -> ResourceBudgetExceeded
    assert!(matches!(
        browser.parse_css("@import 'evil.css';"),
        Err(UsfError::PolicyDenied { .. })
    ));
    assert!(matches!(
        browser.parse_css("div { width: url(http://evil); }"),
        Err(UsfError::PolicyDenied { .. })
    ));
    assert!(matches!(
        browser.parse_css("div { width: 10px; } p { height: 20px; } span { padding: 4px; }"),
        Err(UsfError::ResourceBudgetExceeded { .. })
    ));

    // 6. Schema fechado rejeita campo desconhecido
    assert!(parse_closed_json::<BrowserConfig>(
        br#"{"viewport_width":800,"viewport_height":600,"max_nodes":10,"max_depth":4,"max_input_bytes":100,"max_css_rules":2,"extra":true}"#
    )
    .is_err());
    assert!(parse_closed_json::<BrowserDomReceipt>(br#"{"extra":true}"#).is_err());
}

#[test]
fn lab08_execution_broker_and_ac_matrix_telemetry_consumer_24_of_25() {
    let mut policy = PolicyEngine::new();
    let mut broker = ExecutionBroker::new("broker.lab08", "secret-lab08");
    let mut store = ArtifactStore::new();

    let art_ref = sha256_digest(b"lab08-browser-artifact");
    let ucc = Lab08Browser::ucc(art_ref);
    let manifest = Lab08Browser::manifest(sha256_digest(b"lab08-ucc"));
    ucc.validate(&[]).unwrap();
    manifest.validate().unwrap();

    policy.add_rule(PolicyRule {
        identity: "usf-lab08-runner".to_string(),
        lab_id: Lab08Browser::LAB_ID.to_string(),
        trust_zone: TrustZone::Z2,
        max_scope: ExecutionScope::Lab,
        allowed_permissions: ucc.requested_permissions.iter().cloned().collect(),
        allowed_ports: ucc.ports.iter().map(|p| p.port_id.clone()).collect(),
    });
    let decision = policy
        .evaluate(&PolicyRequest {
            identity: "usf-lab08-runner".to_string(),
            lab_id: Lab08Browser::LAB_ID.to_string(),
            trust_zone: TrustZone::Z2,
            requested_permissions: ucc.requested_permissions.clone(),
            target_ports: ucc.ports.iter().map(|p| p.port_id.clone()).collect(),
            scope: ExecutionScope::Lab,
        })
        .unwrap();
    let mut lc = LifecycleRecord::new(&ucc.component_id, &ucc.artifact_ref);
    lc.transition(LifecycleState::Specified, None).unwrap();
    lc.transition(LifecycleState::Implemented, None).unwrap();
    let ec = broker
        .issue_execution_contract_with_fhs_policy(
            &ucc,
            &lc,
            &policy,
            &decision,
            TrustZone::Z2,
            "idem-lab08-broker-01",
            ResourceBudget {
                cpu_millicores: 200,
                memory_mib: 64,
                disk_mib: 16,
                network_egress: NetworkEgress::Deny,
            },
            Lab08Browser::fhs_mount_policy(),
            5_000,
        )
        .unwrap();

    let evt = EventEnvelope {
        schema_version: SCHEMA_EVENT_V1.to_string(),
        event_id: "evt-lab08-0001".to_string(),
        idempotency_key: "idem-lab08-broker-01".to_string(),
        sequence_no: 1,
        causation_id: "cause-lab08".to_string(),
        producer_identity: "usf.lab08.runner".to_string(),
        occurred_at_utc: NOW_UTC.to_string(),
        payload_digest: sha256_digest(b"lab08-doc"),
    };
    let outcome = invoke_component_guarded(&mut broker, Some(&ec), &lc, &evt, || {
        let browser = Lab08Browser::new(BrowserConfig::default())?;
        let (_receipt, ac, evc) = browser.render_to_store(
            "<div><p>Isolado via Broker</p></div>",
            "div { padding: 4px; }",
            &mut store,
            "art-lab08-broker",
            NOW_UTC,
        )?;
        assert_eq!(evc.verdict, EvidenceVerdict::Pass);
        Ok(ac.content_digest.into_bytes())
    })
    .unwrap();
    let stored_digest = String::from_utf8(outcome.output_bytes).unwrap();
    assert!(store.get(&stored_digest).is_ok());

    // Assertivas no consumidor UsfAcMatrixTelemetryV1 (estado intermediário 24/25)
    let snap = emit_live_ac_matrix_telemetry(NOW_UTC, DEFAULT_TELEMETRY_MAX_AGE_SECONDS).unwrap();
    let eval = evaluate_telemetry_snapshot(Some(&snap), NOW_UTC);
    assert_eq!(eval.status, TelemetryFreshnessStatus::Verified);
    assert_eq!(snap.passed_ac_count(), 16);
    assert_eq!(snap.implemented_lab_count(), 24);

    let lab08 = snap.labs.iter().find(|l| l.lab_id == "LAB-08").unwrap();
    assert!(lab08.implemented);
    assert_eq!(lab08.epistemic_claim, EpistemicClaim::Verified);
    assert_eq!(lab08.verdict, EvidenceVerdict::Pass);

    let lab19 = snap.labs.iter().find(|l| l.lab_id == "LAB-19").unwrap();
    assert!(!lab19.implemented);
    assert_eq!(lab19.epistemic_claim, EpistemicClaim::Declared);
    assert_eq!(lab19.verdict, EvidenceVerdict::NotRun);

    // Portões normativos fail-closed preservados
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
