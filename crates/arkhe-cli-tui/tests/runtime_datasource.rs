use std::fs;
use std::net::SocketAddr;
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arkhe_l10n::Locale;
use axum::http::{header, HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::Terminal;
use serde_json::{json, Value};

use arkhe_cli_tui::app::{App, Screen};
use arkhe_cli_tui::data::{
    ArkheStatus, BudgetStatus, ConnectionFailureKind, CostVerdict, DataSource, DataSourceMode,
    MockDataSource, TelemetryCapabilities,
};
use arkhe_cli_tui::runner::{draw_with_locale, handle_key};
use arkhe_cli_tui::runtime::{map_component_state, RuntimeConfig, RuntimeDataSource};
use arkhe_cli_tui::screens::InferState;
use arkhe_cli_tui::theme::Palette;

fn render_screen_text(
    app: &mut App,
    infer_state: &InferState,
    data: &dyn DataSource,
    locale: Locale,
) -> (String, ratatui::buffer::Buffer) {
    let backend = TestBackend::new(120, 30);
    let mut terminal = Terminal::new(backend).expect("create test terminal");
    terminal
        .draw(|f| draw_with_locale(f, app, infer_state, data, locale))
        .expect("draw frame");
    let buffer = terminal.backend().buffer().clone();
    let text: String = buffer.content().iter().map(|c| c.symbol()).collect();
    (text, buffer)
}

fn spawn_test_server(router: Router) -> (SocketAddr, std::thread::JoinHandle<()>) {
    let (tx, rx) = std::sync::mpsc::channel();
    let handle = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build test server runtime");
        rt.block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind ephemeral port");
            let addr = listener.local_addr().expect("local addr");
            tx.send(addr).expect("send addr");
            let _ = axum::serve(listener, router).await;
        });
    });
    let addr = rx.recv().expect("receive server addr");
    (addr, handle)
}

#[test]
fn component_state_mapping_never_fabricates_verified() {
    for raw in [
        "UP",
        "PARTIAL",
        "DEGRADED",
        "UNAVAILABLE",
        "UNBOUND",
        "NONEXISTENT",
        "STUB",
        "FAILED",
        "ERROR",
        "DOWN",
        "PENDING",
        "BLOCKED",
        "VERIFIED",
        "UNKNOWN",
    ] {
        assert_ne!(
            map_component_state(raw),
            ArkheStatus::Verified,
            "state {raw} must never be fabricated as Verified without cryptographic proof"
        );
    }

    assert_eq!(map_component_state("UP"), ArkheStatus::Partial);
    assert_eq!(map_component_state("PARTIAL"), ArkheStatus::Partial);
    assert_eq!(map_component_state("DEGRADED"), ArkheStatus::Degraded);
    assert_eq!(map_component_state("UNAVAILABLE"), ArkheStatus::Nonexistent);
    assert_eq!(map_component_state("UNBOUND"), ArkheStatus::Nonexistent);
    assert_eq!(map_component_state("FAILED"), ArkheStatus::Failed);
}

#[test]
fn live_runtime_datasource_polls_arkhe_os_core_and_maps_honestly() {
    let router = Router::new()
        .route("/health", get(|| async { "OK" }))
        .route(
            "/status",
            get(|| async {
                Json(json!([
                    { "name": "liveness", "state": "UP", "detail": "the process accepts connections" },
                    { "name": "boot", "state": "UNAVAILABLE", "detail": "no measured UEFI boot chain" },
                    { "name": "tpm", "state": "UNAVAILABLE", "detail": "a PCR check without a quote stays closed" },
                    { "name": "groth16", "state": "UNBOUND", "detail": "proof bytes without a verifying key are not accepted" },
                    { "name": "verify", "state": "PARTIAL", "detail": "Ed25519 and a BLAKE3 inclusion path are checked when both are supplied" },
                    { "name": "mcp", "state": "PARTIAL", "detail": "JSON-RPC initialize, tools/list and arkhe_status; no model execution" },
                    { "name": "iso", "state": "PARTIAL", "detail": "ISO 9660 volume identifier CD001; not a bootable image" }
                ]))
            }),
        );

    let (addr, _server) = spawn_test_server(router);
    let config = RuntimeConfig::new(format!("http://{addr}"))
        .with_trust_anchor(Some("arkhe:reference-node-2026".into()));
    let source = RuntimeDataSource::from_config_without_polling(config);
    source.poll_once();

    let conn = source.connection_info();
    assert_eq!(conn.mode, DataSourceMode::Live);
    assert!(conn.error.is_none());

    let state = source.global_state();
    assert_eq!(state.status, ArkheStatus::Partial);
    assert_eq!(state.budget, BudgetStatus::Unavailable);
    assert!(!state.budget_exceeded());
    assert_eq!(source.capabilities(), TelemetryCapabilities::none());
    assert_eq!(
        state.trust_anchor.as_deref(),
        Some("arkhe:reference-node-2026")
    );
    assert_eq!(state.components_up, 1);
    assert_eq!(state.gates_ok, 0);
    assert_eq!(state.gates_total, 7);
    assert_eq!(state.events_total, 0);
    assert_eq!(state.invariants_total, 0);

    let gates = source.gates();
    assert_eq!(gates.len(), 7);
    assert!(gates.iter().all(|g| g.status != ArkheStatus::Verified));
    assert!(gates.iter().all(|g| g.record_hash.is_none()));
    assert_eq!(
        gates.iter().find(|g| g.name == "boot").unwrap().status,
        ArkheStatus::Nonexistent
    );
    assert_eq!(
        gates.iter().find(|g| g.name == "groth16").unwrap().status,
        ArkheStatus::Nonexistent
    );
    assert_eq!(
        gates.iter().find(|g| g.name == "verify").unwrap().status,
        ArkheStatus::Partial
    );

    assert!(source.worm_events(50).is_empty());
    assert!(source.invariants().is_empty());

    // Live dashboard should NOT show [DEMO] banner and should display real anchor
    let mut app = App::new();
    let infer = InferState::default();
    let (dash_text, _) = render_screen_text(&mut app, &infer, &source, Locale::PtBr);
    assert!(!dash_text.contains("[DEMO]"));
    assert!(dash_text.contains("arkhe:reference-node-2026"));
    assert!(dash_text.contains("PARTIAL"));

    // Gates screen renders real components from GET /status
    app.set_screen(Screen::Gates);
    let (gates_text, _) = render_screen_text(&mut app, &infer, &source, Locale::EnUs);
    assert!(!gates_text.contains("[DEMO]"));
    assert!(gates_text.contains("groth16"));
    assert!(gates_text.contains("boot"));

    // WormGraph screen shows honest empty state when no live endpoint exists
    app.set_screen(Screen::WormGraph);
    let (wg_text, _) = render_screen_text(&mut app, &infer, &source, Locale::EnUs);
    assert!(wg_text.contains("No WormGraph events available"));

    // Missing --runtime-url fails closed on execute
    let err = source
        .execute("hello", "text_generation")
        .expect_err("must fail closed without runtime_url");
    assert!(err.contains("--runtime-url") || err.contains("ARKHE_RUNTIME_URL"));
}

#[test]
fn live_runtime_datasource_shows_missing_anchor_when_unset() {
    let router = Router::new()
        .route("/health", get(|| async { "OK" }))
        .route(
            "/status",
            get(|| async {
                Json(json!([
                    { "name": "liveness", "state": "UP", "detail": "ok" }
                ]))
            }),
        );

    let (addr, _server) = spawn_test_server(router);
    let config = RuntimeConfig::new(format!("http://{addr}"));
    let source = RuntimeDataSource::from_config_without_polling(config);
    source.poll_once();

    assert!(source.global_state().trust_anchor.is_none());

    let mut app = App::new();
    let infer = InferState::default();
    let (pt_text, _) = render_screen_text(&mut app, &infer, &source, Locale::PtBr);
    assert!(pt_text.contains("(ausente)"));
    let (en_text, _) = render_screen_text(&mut app, &infer, &source, Locale::EnUs);
    assert!(en_text.contains("(missing)"));
}

#[test]
fn disconnected_runtime_fails_closed_and_blocks_inference_in_both_locales() {
    let config = RuntimeConfig {
        endpoint: "http://127.0.0.1:1".into(),
        runtime_url: None,
        trust_anchor: Some("should-be-cleared-when-disconnected".into()),
        runtime_token: None,
        telemetry_token: None,
        telemetry_token_file: None,
        poll_timeout: Duration::from_millis(200),
        poll_interval: Duration::from_secs(60),
        execute_timeout: Duration::from_millis(200),
    };
    let source = RuntimeDataSource::new_disconnected(config, "connection refused");

    assert_eq!(source.connection_info().mode, DataSourceMode::Disconnected);
    assert_eq!(source.global_state().status, ArkheStatus::Failed);
    assert!(
        source.global_state().trust_anchor.is_none(),
        "trust anchor must be cleared when disconnected"
    );
    assert!(source.gates().is_empty());

    // Inference must be blocked
    let err = source
        .execute("test prompt", "text_generation")
        .expect_err("inference must be blocked when disconnected");
    assert!(!err.is_empty());

    let mut app = App::new();
    let infer = InferState::default();

    // pt-BR disconnected dashboard
    let (pt_dash, _) = render_screen_text(&mut app, &infer, &source, Locale::PtBr);
    assert!(pt_dash.contains("[DESCONECTADO]"));
    assert!(pt_dash.contains("arkhe-os"));
    assert!(pt_dash.contains("--demo"));
    assert!(pt_dash.contains("(ausente)"));

    // en-US disconnected dashboard
    let (en_dash, _) = render_screen_text(&mut app, &infer, &source, Locale::EnUs);
    assert!(en_dash.contains("[DISCONNECTED]"));
    assert!(en_dash.contains("arkhe-os"));
    assert!(en_dash.contains("--demo"));
    assert!(en_dash.contains("(missing)"));

    // Disconnected Infer screen shows fail-closed block message
    app.set_screen(Screen::Infer);
    let (en_infer, _) = render_screen_text(&mut app, &infer, &source, Locale::EnUs);
    assert!(en_infer.contains("Inference blocked"));
}

#[test]
fn live_inference_routes_to_v1_work_and_validates_record_hash() {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct StrictWorkIntent {
        requested_by: String,
        intent_type: String,
        target: [u8; 32],
        parameters_digest: [u8; 32],
        #[serde(default)]
        context: Vec<Value>,
        context_refs: Vec<[u8; 32]>,
        request_identity: [u8; 32],
        claimed_created_at: i64,
    }

    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct StrictTelemetryInput {
        cpu_usage: f64,
        network_latency: f64,
        active_connections: f64,
        memory_usage: f64,
        external_goal: Option<String>,
        scenario_id: Option<String>,
        scenario_metadata: Option<Value>,
    }

    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct StrictProposedWork {
        intent: StrictWorkIntent,
        #[serde(default)]
        worker_record: Option<Value>,
        #[serde(default)]
        telemetry: Option<StrictTelemetryInput>,
        #[serde(default)]
        telemetry_attestation: Option<Value>,
        #[serde(default)]
        review_decision: Option<Value>,
        #[serde(default)]
        human_review: Option<Value>,
        #[serde(default)]
        tau_epistemic_label: Option<String>,
        #[serde(default)]
        adapter_manifest_id: Option<String>,
    }

    let expected_hash = *blake3::hash(b"live-runtime-receipt").as_bytes();
    let expected_exec = *blake3::hash(b"live-runtime-exec-receipt").as_bytes();
    let expected_hex = hex::encode(expected_hash);
    let expected_exec_hex = hex::encode(expected_exec);
    let hex_clone = expected_hex.clone();
    let exec_clone = expected_exec_hex.clone();

    let router = Router::new()
        .route("/health", get(|| async { "OK" }))
        .route(
            "/status",
            get(|| async {
                Json(json!([
                    { "name": "liveness", "state": "UP", "detail": "ok" }
                ]))
            }),
        )
        .route(
            "/v1/work",
            post(move |Json(body): Json<StrictProposedWork>| {
                let record_hash = hex_clone.clone();
                let exec_hash = exec_clone.clone();
                async move {
                    let _ = (
                        body.worker_record,
                        body.telemetry_attestation,
                        body.review_decision,
                        body.human_review,
                        body.intent.context,
                        body.intent.context_refs,
                        body.intent.target,
                        body.intent.parameters_digest,
                        body.intent.request_identity,
                        body.intent.claimed_created_at,
                    );
                    assert_eq!(body.intent.requested_by, "arkhe:operator-node");
                    assert_eq!(body.intent.intent_type, "DraftDocument");
                    assert_eq!(
                        body.tau_epistemic_label.as_deref(),
                        Some(arkhe_cli_tui::runtime::DEFAULT_TUI_TAU_EPISTEMIC_LABEL)
                    );
                    assert_eq!(
                        body.adapter_manifest_id.as_deref(),
                        Some(arkhe_cli_tui::runtime::DEFAULT_TUI_ADAPTER_MANIFEST_ID)
                    );
                    let telemetry = body.telemetry.expect("telemetry must be supplied");
                    assert!(telemetry.cpu_usage.is_finite() && telemetry.cpu_usage >= 0.0);
                    assert!(
                        telemetry.network_latency.is_finite() && telemetry.network_latency >= 0.0
                    );
                    assert!(
                        telemetry.active_connections.is_finite()
                            && telemetry.active_connections >= 1.0
                    );
                    assert!(telemetry.memory_usage.is_finite() && telemetry.memory_usage >= 0.0);
                    assert_eq!(telemetry.scenario_id.as_deref(), Some("text_generation"));
                    let metadata = telemetry
                        .scenario_metadata
                        .as_ref()
                        .expect("scenario_metadata must be present");
                    assert_eq!(metadata["telemetry_origin"], "host_proc_and_poll_rtt");
                    let prompt = telemetry.external_goal.unwrap_or_default();
                    if prompt == "trigger_error" {
                        return (StatusCode::FORBIDDEN, Json(json!({"error": "denied"})));
                    }
                    (
                        StatusCode::OK,
                        Json(json!({
                            "record_hash": record_hash,
                            "formal_verdict": "OK",
                            "execution_receipt_digest": exec_hash,
                            "output": format!("verified:{prompt}"),
                            "model_id": "arkhe-runtime-v1",
                            "cost": 0.0025,
                            "input_tokens": 4,
                            "output_tokens": 8
                        })),
                    )
                }
            }),
        );

    let (addr, _server) = spawn_test_server(router);
    let base = format!("http://{addr}");
    let config = RuntimeConfig::new(base.clone())
        .with_runtime_url(Some(base))
        .with_trust_anchor(Some("arkhe:operator-node".into()));
    let source = RuntimeDataSource::from_config_without_polling(config);
    source.poll_once();

    let result = source
        .execute("check posture", "text_generation")
        .expect("live /v1/work should succeed");
    assert!(!result.is_demo);
    assert_eq!(result.record_hash, expected_hash);
    assert_eq!(result.formal_verdict.as_deref(), Some("OK"));
    assert_eq!(result.execution_receipt_digest, Some(expected_exec));
    assert_eq!(result.output, "verified:check posture");
    assert_eq!(result.model_id, "arkhe-runtime-v1");

    let denied = source
        .execute("trigger_error", "text_generation")
        .expect_err("HTTP 403 must fail closed");
    assert!(denied.contains("403"));
}

#[test]
fn demo_mode_renders_persistent_banner_on_all_five_screens_in_both_locales() {
    let data = MockDataSource::demo();
    assert_eq!(data.connection_info().mode, DataSourceMode::Demo);

    let infer = InferState::default();
    for locale in [Locale::PtBr, Locale::EnUs] {
        for screen in Screen::ALL {
            let mut app = App::new();
            app.set_screen(screen);
            let (rendered, buffer) = render_screen_text(&mut app, &infer, &data, locale);

            assert!(
                rendered.contains("[DEMO]"),
                "missing [DEMO] banner on {screen:?} ({locale:?})"
            );
            assert!(
                rendered.contains('\u{26A0}'),
                "missing warning symbol on {screen:?} ({locale:?}) (INV-TUI-05)"
            );

            // Top row (y = 0) should be styled with Palette::PARTIAL
            let first_row_has_partial =
                (0..buffer.area.width).any(|x| buffer[(x, 0)].fg == Palette::PARTIAL);
            assert!(
                first_row_has_partial,
                "banner row must use Palette::PARTIAL on {screen:?} ({locale:?})"
            );
        }
    }
}

#[test]
fn demo_inference_uses_real_blake3_and_labels_synthetic_output_in_both_locales() {
    let data = MockDataSource::demo();
    let prompt = "audit arkhe node";
    let result = data
        .execute(prompt, "text_generation")
        .expect("demo execute should succeed");

    assert!(result.is_demo);
    let expected_blake3 = *blake3::hash(prompt.as_bytes()).as_bytes();
    assert_eq!(
        result.record_hash, expected_blake3,
        "demo hash must be a real BLAKE3 digest, not blake3_stub"
    );

    let mut app = App::new();
    app.set_screen(Screen::Infer);
    let mut infer = InferState::default();
    infer.complete(result);

    let (pt_text, _) = render_screen_text(&mut app, &infer, &data, Locale::PtBr);
    assert!(pt_text.contains("[DEMO]"));
    assert!(pt_text.contains("simulado") || pt_text.contains("simulada"));
    assert!(pt_text.contains(&hex::encode(expected_blake3)));

    let (en_text, _) = render_screen_text(&mut app, &infer, &data, Locale::EnUs);
    assert!(en_text.contains("[DEMO]"));
    assert!(en_text.contains("simulated") || en_text.contains("Simulated"));
    assert!(en_text.contains(&hex::encode(expected_blake3)));
}

#[test]
fn live_dashboard_and_infer_agree_on_unavailable_budget_and_unsupported_tabs() {
    let router = Router::new()
        .route("/health", get(|| async { "OK" }))
        .route(
            "/status",
            get(|| async {
                Json(json!([
                    { "name": "liveness", "state": "UP", "detail": "accepting connections" },
                    { "name": "verify", "state": "PARTIAL", "detail": "Ed25519 + BLAKE3" },
                    { "name": "boot", "state": "UNAVAILABLE", "detail": "no measured boot" }
                ]))
            }),
        );

    let (addr, _server) = spawn_test_server(router);
    let base = format!("http://{addr}");
    let config = RuntimeConfig::new(base.clone())
        .with_runtime_url(Some(base))
        .with_trust_anchor(Some("arkhe:live-node".into()));
    let source = RuntimeDataSource::from_config_without_polling(config);
    source.poll_once();

    let state = source.global_state();
    assert_eq!(state.budget, BudgetStatus::Unavailable);
    assert_eq!(state.components_up, 1);
    assert_eq!(state.gates_ok, 0);
    assert_eq!(state.gates_total, 3);

    let estimate = source.estimate_cost("check status", "text_generation");
    assert_eq!(estimate.verdict, CostVerdict::BudgetUnavailable);

    let mut app = App::new();
    let mut infer = InferState {
        prompt: "check status".into(),
        ..InferState::default()
    };
    infer.request_preview(estimate);

    // Dashboard shows neutral unavailable budget, live components vs verified gates, and no green OK for budget
    let (dash_pt, _) = render_screen_text(&mut app, &infer, &source, Locale::PtBr);
    assert!(dash_pt.contains("○ indisponível"));
    assert!(dash_pt.contains("1/3 ativos"));
    assert!(dash_pt.contains("0/3 verificados"));
    assert!(!dash_pt.contains("✓ OK"));

    let (dash_en, _) = render_screen_text(&mut app, &infer, &source, Locale::EnUs);
    assert!(dash_en.contains("○ unavailable"));
    assert!(dash_en.contains("1/3 live"));
    assert!(dash_en.contains("0/3 verified"));
    assert!(!dash_en.contains("✓ OK"));

    // Infer preview renders neutral budget unavailable without red cross
    app.set_screen(Screen::Infer);
    let (infer_pt, infer_buf_pt) = render_screen_text(&mut app, &infer, &source, Locale::PtBr);
    assert!(infer_pt.contains("orçamento indisponível"));
    assert!(infer_pt.contains('○'));
    let has_failed_in_preview =
        (0..infer_buf_pt.area.width).any(|x| infer_buf_pt[(x, 7)].fg == Palette::FAILED);
    assert!(
        !has_failed_in_preview,
        "live Infer preview with unavailable budget must not use Palette::FAILED"
    );

    let (infer_en, _) = render_screen_text(&mut app, &infer, &source, Locale::EnUs);
    assert!(infer_en.contains("budget unavailable"));
    assert!(infer_en.contains('○'));

    // WormGraph and Invariants tabs render localized capability-unavailable notices in both locales
    app.set_screen(Screen::WormGraph);
    let (wg_pt, _) = render_screen_text(&mut app, &infer, &source, Locale::PtBr);
    assert!(wg_pt.contains("ainda não expõe telemetria do WormGraph"));
    let (wg_en, _) = render_screen_text(&mut app, &infer, &source, Locale::EnUs);
    assert!(wg_en.contains("does not expose WormGraph telemetry yet"));

    app.set_screen(Screen::Invariants);
    let (inv_pt, _) = render_screen_text(&mut app, &infer, &source, Locale::PtBr);
    assert!(inv_pt.contains("ainda não publica invariantes ao vivo"));
    let (inv_en, _) = render_screen_text(&mut app, &infer, &source, Locale::EnUs);
    assert!(inv_en.contains("does not publish live invariants yet"));
}

#[test]
fn acal_snapshot_and_work_response_render_canonical_tau_and_degradation_in_dashboard_and_infer() {
    let record_hash = "ab".repeat(32);
    let record_hash_work = record_hash.clone();

    let router = Router::new()
        .route("/health", get(|| async { "OK" }))
        .route(
            "/status",
            get(|| async {
                Json(serde_json::json!([
                    { "name": "runtime", "state": "UP", "detail": "ready" }
                ]))
            }),
        )
        .route(
            "/v1/acal/snapshot",
            get(|| async {
                Json(serde_json::json!({
                    "tau_label": "HIPÓTESE",
                    "schema_active": true,
                    "process_model_active": false,
                    "broadcast_active": true,
                    "metacognition_active": false
                }))
            }),
        )
        .route(
            "/v1/work",
            post(move || {
                let hash = record_hash_work.clone();
                async move {
                    Json(serde_json::json!({
                        "record_hash": hash,
                        "formal_verdict": "OK",
                        "output": "proposta auditada com ACAL",
                        "model_id": "arkhe-acal-v1",
                        "cost": 0.002,
                        "input_tokens": 10,
                        "output_tokens": 18,
                        "acal_summary": "CONFIRMADO",
                        "acal_snapshot": {
                            "tau_label": "CONFIRMADO",
                            "schema_active": true,
                            "process_model_active": false,
                            "broadcast_active": true,
                            "metacognition_active": true
                        }
                    }))
                }
            }),
        );

    let (addr, _server) = spawn_test_server(router);
    let base = format!("http://{addr}");
    let config = RuntimeConfig::new(base.clone())
        .with_runtime_url(Some(base))
        .with_trust_anchor(Some("arkhe:acal-node".into()));
    let source = RuntimeDataSource::from_config_without_polling(config);
    source.poll_once();

    let state = source.global_state();
    let acal = state
        .acal
        .as_ref()
        .expect("GET /v1/acal/snapshot deve popular GlobalState.acal");
    assert_eq!(acal.canonical_tau(), "HIPÓTESE");
    assert!(acal.is_degraded());
    assert_eq!(
        acal.degraded_modules(),
        vec!["process_model", "metacognition"]
    );

    let mut app = App::new();
    let mut infer = InferState::default();

    // Dashboard exibe τ canônico e alerta de degradação ACAL em pt-BR e en-US
    let (dash_pt, _) = render_screen_text(&mut app, &infer, &source, Locale::PtBr);
    assert!(
        dash_pt.contains("τ: HIPÓTESE"),
        "Dashboard pt-BR deve exibir τ canônico: {dash_pt}"
    );
    assert!(
        dash_pt.contains("ACAL degradado: process_model, metacognition"),
        "Dashboard pt-BR deve alertar módulos ACAL degradados: {dash_pt}"
    );
    assert!(
        !dash_pt.contains("LEMMA")
            && !dash_pt.contains("CONJECTURE")
            && !dash_pt.contains("REFUTED"),
        "Dashboard não deve vazar taxonomia legada"
    );

    let (dash_en, _) = render_screen_text(&mut app, &infer, &source, Locale::EnUs);
    assert!(
        dash_en.contains("τ: HIPÓTESE"),
        "Dashboard en-US deve manter taxonomia canônica ACAL: {dash_en}"
    );
    assert!(
        dash_en.contains("ACAL degraded: process_model, metacognition"),
        "Dashboard en-US deve alertar módulos ACAL degradados: {dash_en}"
    );

    // Infer executa POST /v1/work e renderiza τ canônico + banner de degradação ACAL
    let result = source
        .execute("verificar acoplamento ACAL", "text_generation")
        .expect("POST /v1/work deve retornar InferenceResult com campos ACAL");
    assert_eq!(result.tau_label.as_deref(), Some("CONFIRMADO"));
    assert!(result.acal_degraded);
    assert_eq!(result.acal_degraded_modules, vec!["process_model"]);

    infer.complete(result);
    app.set_screen(Screen::Infer);

    let (infer_pt, _) = render_screen_text(&mut app, &infer, &source, Locale::PtBr);
    assert!(
        infer_pt.contains("τ: CONFIRMADO"),
        "Infer pt-BR deve exibir τ canônico: {infer_pt}"
    );
    assert!(
        infer_pt.contains("ACAL degradado (process_model)"),
        "Infer pt-BR deve exibir alerta de degradação ACAL: {infer_pt}"
    );

    let (infer_en, _) = render_screen_text(&mut app, &infer, &source, Locale::EnUs);
    assert!(
        infer_en.contains("τ: CONFIRMADO"),
        "Infer en-US deve manter rótulo canônico ACAL: {infer_en}"
    );
    assert!(
        infer_en.contains("ACAL degraded (process_model)"),
        "Infer en-US deve exibir alerta de degradação ACAL: {infer_en}"
    );
}

#[test]
fn telemetry_token_file_and_auth_error_classification() {
    const VALID_TOKEN: &str = "arkhe-tui-telemetry-token-32-bytes-minimum-ok";
    const WRONG_TOKEN: &str = "arkhe-tui-telemetry-token-32-bytes-wrong-val";

    // 1. Servidor que exige Bearer token em /status (401 sem token ou inválido; 403 em token revogado)
    let auth_router = Router::new()
        .route("/health", get(|| async { "OK" }))
        .route(
            "/status",
            get(|headers: HeaderMap| async move {
                let auth = headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok());
                match auth {
                    Some(h) if h == format!("Bearer {VALID_TOKEN}") => (
                        StatusCode::OK,
                        Json(json!([
                            { "name": "liveness", "state": "UP", "detail": "ok" }
                        ])),
                    ),
                    Some("Bearer revoked-scope-token-32-bytes-minimum-value") => (
                        StatusCode::FORBIDDEN,
                        Json(json!({
                            "error": "FORBIDDEN_SCOPE",
                            "message": "escopo de telemetria insuficiente"
                        })),
                    ),
                    _ => (
                        StatusCode::UNAUTHORIZED,
                        Json(json!({
                            "error": "AUTH_REQUIRED",
                            "message": "Autenticação Bearer válida é obrigatória nos endpoints de telemetria"
                        })),
                    ),
                }
            }),
        );
    let (auth_addr, _auth_server) = spawn_test_server(auth_router);
    let auth_base = format!("http://{auth_addr}");

    // 1a. HTTP 401 -> ConnectionFailureKind::Unauthorized com preservação do corpo e telas dedicadas
    let unauth_source =
        RuntimeDataSource::from_config_without_polling(RuntimeConfig::new(auth_base.clone()));
    unauth_source.poll_once();
    let conn_401 = unauth_source.connection_info();
    assert_eq!(conn_401.mode, DataSourceMode::Unauthorized);
    assert_eq!(
        conn_401.failure_kind,
        Some(ConnectionFailureKind::Unauthorized)
    );
    assert!(conn_401.is_auth_failure());
    let err_401 = conn_401.error.as_deref().unwrap_or("");
    assert!(err_401.contains("401"), "expected 401 in error: {err_401}");
    assert!(
        err_401.contains("AUTH_REQUIRED"),
        "server error body must be preserved: {err_401}"
    );

    let mut app = App::new();
    let infer = InferState::default();
    let (dash_401_pt, _) = render_screen_text(&mut app, &infer, &unauth_source, Locale::PtBr);
    assert!(dash_401_pt.contains("[AUTENTICAÇÃO NECESSÁRIA]"));
    assert!(dash_401_pt.contains("--telemetry-token-file"));
    assert!(dash_401_pt.contains("ARKHE_OS_TELEMETRY_TOKEN"));
    assert!(dash_401_pt.contains("[r] tentar novamente"));
    assert!(
        !dash_401_pt.contains("Inicie o nó com `arkhe-os`"),
        "401 must not instruct operator to start the node"
    );

    let (dash_401_en, _) = render_screen_text(&mut app, &infer, &unauth_source, Locale::EnUs);
    assert!(dash_401_en.contains("[AUTH REQUIRED]"));
    assert!(dash_401_en.contains("--telemetry-token-file"));
    assert!(dash_401_en.contains("[r] retry auth"));

    app.set_screen(Screen::WormGraph);
    let (wg_401_pt, _) = render_screen_text(&mut app, &infer, &unauth_source, Locale::PtBr);
    assert!(wg_401_pt.contains("[AUTENTICAÇÃO NECESSÁRIA]"));
    assert!(!wg_401_pt.contains("ainda não expõe telemetria"));

    app.set_screen(Screen::Invariants);
    let (inv_401_en, _) = render_screen_text(&mut app, &infer, &unauth_source, Locale::EnUs);
    assert!(inv_401_en.contains("[AUTH REQUIRED]"));
    assert!(!inv_401_en.contains("does not publish live invariants yet"));

    // 1b. HTTP 403 -> ConnectionFailureKind::Unauthorized com preservação do corpo
    let forbidden_source = RuntimeDataSource::from_config_without_polling(
        RuntimeConfig::new(auth_base.clone())
            .with_telemetry_token(Some("revoked-scope-token-32-bytes-minimum-value".into())),
    );
    forbidden_source.poll_once();
    let conn_403 = forbidden_source.connection_info();
    assert_eq!(conn_403.mode, DataSourceMode::Unauthorized);
    assert_eq!(
        conn_403.failure_kind,
        Some(ConnectionFailureKind::Unauthorized)
    );
    let err_403 = conn_403.error.as_deref().unwrap_or("");
    assert!(err_403.contains("403"), "expected 403 in error: {err_403}");
    assert!(
        err_403.contains("FORBIDDEN_SCOPE"),
        "403 error body must be preserved: {err_403}"
    );

    // 2. Servidor com HTTP 503 (ARKHE_OS_TELEMETRY_TOKEN não configurado no servidor)
    let unconfigured_router = Router::new()
        .route("/health", get(|| async { "OK" }))
        .route(
            "/status",
            get(|| async {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(json!({
                        "error": "TELEMETRY_AUTH_UNCONFIGURED",
                        "message": "ARKHE_OS_TELEMETRY_TOKEN não configurado; endpoints de telemetria bloqueados em modo fail-closed"
                    })),
                )
            }),
        );
    let (unconf_addr, _unconf_server) = spawn_test_server(unconfigured_router);
    let unconf_base = format!("http://{unconf_addr}");

    let unconf_source =
        RuntimeDataSource::from_config_without_polling(RuntimeConfig::new(unconf_base.clone()));
    unconf_source.poll_once();
    let conn_503 = unconf_source.connection_info();
    assert_eq!(conn_503.mode, DataSourceMode::AuthMisconfigured);
    assert_eq!(
        conn_503.failure_kind,
        Some(ConnectionFailureKind::ServerAuthUnconfigured)
    );
    assert!(conn_503.is_auth_failure());
    let err_503 = conn_503.error.as_deref().unwrap_or("");
    assert!(err_503.contains("503"), "expected 503 in error: {err_503}");
    assert!(err_503.contains("TELEMETRY_AUTH_UNCONFIGURED"));

    app.set_screen(Screen::Dashboard);
    let (dash_503_pt, _) = render_screen_text(&mut app, &infer, &unconf_source, Locale::PtBr);
    assert!(dash_503_pt.contains("[AUTENTICAÇÃO NECESSÁRIA]"));
    assert!(dash_503_pt.contains("ARKHE_OS_TELEMETRY_TOKEN"));

    app.set_screen(Screen::WormGraph);
    let (wg_503_en, _) = render_screen_text(&mut app, &infer, &unconf_source, Locale::EnUs);
    assert!(wg_503_en.contains("HTTP 503"));
    assert!(!wg_503_en.contains("does not expose WormGraph telemetry yet"));

    app.set_screen(Screen::Invariants);
    let (inv_503_pt, _) = render_screen_text(&mut app, &infer, &unconf_source, Locale::PtBr);
    assert!(inv_503_pt.contains("HTTP 503"));
    assert!(!inv_503_pt.contains("ainda não publica invariantes ao vivo"));

    // 3. Carregamento seguro por --telemetry-token-file: valida permissões fail-closed e rotação + atalho `r`
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let token_path = std::env::temp_dir().join(format!(
        "arkhe_tui_token_{}_{}.secret",
        std::process::id(),
        unique
    ));

    // 3a. Arquivo inexistente falha fechado
    let missing_source = RuntimeDataSource::from_config_without_polling(
        RuntimeConfig::new(auth_base.clone()).with_telemetry_token_file(Some(token_path.clone())),
    );
    missing_source.poll_once();
    assert_eq!(
        missing_source.connection_info().failure_kind,
        Some(ConnectionFailureKind::Unauthorized)
    );

    // 3b. Permissões permissivas (0644 em Unix) falham fechadas sem vazar o segredo
    fs::write(&token_path, format!("{VALID_TOKEN}\n")).expect("write token file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&token_path, fs::Permissions::from_mode(0o644)).expect("chmod 0644");
        let insecure_source = RuntimeDataSource::from_config_without_polling(
            RuntimeConfig::new(auth_base.clone())
                .with_telemetry_token_file(Some(token_path.clone())),
        );
        insecure_source.poll_once();
        let conn = insecure_source.connection_info();
        assert_eq!(conn.mode, DataSourceMode::Unauthorized);
        assert_eq!(conn.failure_kind, Some(ConnectionFailureKind::Unauthorized));
        let reason = conn.error.as_deref().unwrap_or("");
        assert!(
            reason.contains("0644") && reason.contains("0600"),
            "insecure permissions must be reported clearly: {reason}"
        );
        assert!(
            !reason.contains(VALID_TOKEN),
            "token secret must never leak into error messages"
        );

        // Restringe para 0600 antes do teste de rotação
        fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600)).expect("chmod 0600");
    }

    // 3c. Arquivo 0600 com token errado -> 401; rotaciona arquivo -> pressiona `r` -> reconecta em Live
    fs::write(&token_path, format!("{WRONG_TOKEN}\n")).expect("write wrong token");
    let rotatable_source = RuntimeDataSource::from_config_without_polling(
        RuntimeConfig::new(auth_base.clone()).with_telemetry_token_file(Some(token_path.clone())),
    );
    rotatable_source.poll_once();
    assert_eq!(
        rotatable_source.connection_info().failure_kind,
        Some(ConnectionFailureKind::Unauthorized)
    );

    // Rotaciona o arquivo de token para o segredo válido e pressiona `r` na tela de erro de autenticação
    fs::write(&token_path, format!("{VALID_TOKEN}\n")).expect("rotate token file");
    app.set_screen(Screen::Dashboard);
    let mut infer_state = InferState::default();
    handle_key(
        &mut app,
        &mut infer_state,
        &rotatable_source,
        KeyEvent::new(KeyCode::Char('r'), KeyModifiers::NONE),
    );
    let recovered = rotatable_source.connection_info();
    assert_eq!(
        recovered.mode,
        DataSourceMode::Live,
        "pressing `r` after rotating token file must immediately recover Live mode: {recovered:?}"
    );
    assert_eq!(recovered.failure_kind, None);

    let _ = fs::remove_file(&token_path);

    // 4. --fail-fast CLI imprime orientação específica de auth (401/503) em vez de tui.cli.mode_required
    let bin = env!("CARGO_BIN_EXE_arkhe-tui");
    let out_401 = Command::new(bin)
        .args(["--endpoint", &auth_base, "--fail-fast"])
        .env("ARKHE_LANG", "pt-BR")
        .env_remove("ARKHE_OS_TELEMETRY_TOKEN")
        .output()
        .expect("run arkhe-tui --fail-fast against 401");
    assert!(!out_401.status.success());
    let stderr_401 = String::from_utf8_lossy(&out_401.stderr);
    assert!(
        stderr_401.contains("--telemetry-token-file")
            && stderr_401.contains("ARKHE_OS_TELEMETRY_TOKEN"),
        "401 --fail-fast stderr must guide telemetry token setup: {stderr_401}"
    );
    assert!(
        !stderr_401.contains("Nenhum endpoint ou modo explícito informado"),
        "401 --fail-fast must not emit mode_required: {stderr_401}"
    );

    let out_503 = Command::new(bin)
        .args(["--endpoint", &unconf_base, "--fail-fast"])
        .env("ARKHE_LANG", "pt-BR")
        .env_remove("ARKHE_OS_TELEMETRY_TOKEN")
        .output()
        .expect("run arkhe-tui --fail-fast against 503");
    assert!(!out_503.status.success());
    let stderr_503 = String::from_utf8_lossy(&out_503.stderr);
    assert!(
        stderr_503.contains("503") && stderr_503.contains("ARKHE_OS_TELEMETRY_TOKEN"),
        "503 --fail-fast stderr must guide server token configuration: {stderr_503}"
    );
    assert!(
        !stderr_503.contains("Nenhum endpoint ou modo explícito informado"),
        "503 --fail-fast must not emit mode_required: {stderr_503}"
    );
}

#[test]
fn infer_preserves_acal_tau_and_degradation_banner() {
    let expected_hash = *blake3::hash(b"acal-live-receipt").as_bytes();
    let expected_hex = hex::encode(expected_hash);
    let hex_clone = expected_hex.clone();

    let router = Router::new()
        .route("/health", get(|| async { "OK" }))
        .route(
            "/status",
            get(|| async {
                Json(json!([
                    { "name": "liveness", "state": "UP", "detail": "ok" },
                    { "name": "metacognition", "state": "DEGRADED", "detail": "HOT lesioned" }
                ]))
            }),
        )
        .route(
            "/v1/work",
            post(move |Json(body): Json<Value>| {
                let record_hash = hex_clone.clone();
                async move {
                    let prompt = body
                        .pointer("/telemetry/external_goal")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    if prompt == "no_acal" {
                        return (
                            StatusCode::OK,
                            Json(json!({
                                "record_hash": record_hash,
                                "output": "plain output",
                                "model_id": "arkhe-runtime-v1"
                            })),
                        );
                    }
                    (
                        StatusCode::OK,
                        Json(json!({
                            "record_hash": record_hash,
                            "output": "proposta com monitoramento ACAL",
                            "model_id": "arkhe-runtime-v1",
                            "acal_summary": {
                                "proposal_digest": record_hash,
                                "authority": "observational_only",
                                "acal_monitoring": {
                                    "step_index": 3,
                                    "tau_label": "HIPÓTESE",
                                    "schema_active": true,
                                    "process_model_active": true,
                                    "broadcast_attended": true
                                }
                            },
                            "acal_snapshot": {
                                "step_index": 3,
                                "monitored_evaluations": 1,
                                "last_tau_label": "HIPÓTESE",
                                "schema_active": true,
                                "process_model_active": true,
                                "broadcast_active": true,
                                "metacognition_active": false,
                                "monitoring_authority": "observational_only"
                            }
                        })),
                    )
                }
            }),
        );

    let (addr, _server) = spawn_test_server(router);
    let base = format!("http://{addr}");
    let config = RuntimeConfig::new(base.clone())
        .with_runtime_url(Some(base))
        .with_trust_anchor(Some("arkhe:acal-node".into()));
    let source = RuntimeDataSource::from_config_without_polling(config);
    source.poll_once();

    // Dashboard must distinguish Degraded from Partial
    assert_eq!(source.global_state().status, ArkheStatus::Degraded);
    let mut app = App::new();
    let mut infer = InferState::default();
    let (dash_text, _) = render_screen_text(&mut app, &infer, &source, Locale::PtBr);
    assert!(
        dash_text.contains("DEGRADED"),
        "dashboard must render DEGRADED: {dash_text}"
    );

    // Live inference must preserve tau_label and ACAL lesion flags
    let degraded_result = source
        .execute("avaliar hipótese", "text_generation")
        .expect("live /v1/work with ACAL payload should succeed");
    assert_eq!(degraded_result.tau_label.as_deref(), Some("HIPÓTESE"));
    assert_eq!(degraded_result.schema_active, Some(true));
    assert_eq!(degraded_result.process_model_active, Some(true));
    assert_eq!(degraded_result.broadcast_active, Some(true));
    assert_eq!(degraded_result.metacognition_active, Some(false));
    assert!(degraded_result.is_acal_degraded());

    app.set_screen(Screen::Infer);
    infer.complete(degraded_result);
    let (infer_text, _) = render_screen_text(&mut app, &infer, &source, Locale::PtBr);
    assert!(
        infer_text.contains("τ: HIPÓTESE"),
        "Infer screen must render τ: HIPÓTESE badge: {infer_text}"
    );
    assert!(
        infer_text.contains("DEGRADAÇÃO ACAL") && infer_text.contains("metacognition"),
        "Infer screen must render explicit ACAL degradation banner: {infer_text}"
    );

    // Missing ACAL payload must render explicit τ: NÃO ENCONTRADO
    let missing_acal = source
        .execute("no_acal", "text_generation")
        .expect("live /v1/work without ACAL payload should succeed");
    assert!(missing_acal.tau_label.is_none());
    assert!(!missing_acal.is_acal_degraded());

    infer.complete(missing_acal);
    let (missing_text, _) = render_screen_text(&mut app, &infer, &source, Locale::PtBr);
    assert!(
        missing_text.contains("τ: NÃO ENCONTRADO"),
        "Infer screen must render τ: NÃO ENCONTRADO when tau_label is absent: {missing_text}"
    );
}

#[test]
fn status_401_and_503_classify_as_auth_failure_not_offline() {
    use clap::CommandFactory;
    use std::process::Command;

    const SECRET_TOKEN: &str = "super-secret-telemetry-token-never-print-0123456789";

    // 1. /health 200 OK + /status 401 Unauthorized
    let router_401 = Router::new()
        .route("/health", get(|| async { "OK" }))
        .route(
            "/status",
            get(|| async {
                (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({
                        "error": "AUTH_REQUIRED",
                        "message": "Autenticação Bearer válida é obrigatória nos endpoints de telemetria"
                    })),
                )
            }),
        );
    let (addr_401, _server_401) = spawn_test_server(router_401);
    let config_401 = RuntimeConfig::new(format!("http://{addr_401}"))
        .with_telemetry_token(Some(SECRET_TOKEN.into()));
    let source_401 = RuntimeDataSource::from_config_without_polling(config_401);
    source_401.poll_once();

    let conn_401 = source_401.connection_info();
    assert_eq!(conn_401.mode, DataSourceMode::Unauthorized);
    assert!(conn_401.is_auth_failure());
    assert_eq!(source_401.global_state().status, ArkheStatus::Blocked);
    assert!(source_401.global_state().trust_anchor.is_none());
    let err_401 = conn_401
        .error
        .as_deref()
        .expect("401 must preserve server error");
    assert!(err_401.contains("401"), "expected HTTP 401 in: {err_401}");
    assert!(
        err_401.contains("Autenticação Bearer válida"),
        "expected server message in: {err_401}"
    );
    assert!(!err_401.contains(SECRET_TOKEN));

    let infer = InferState::default();
    let mut app = App::new();

    let (dash_pt_401, _) = render_screen_text(&mut app, &infer, &source_401, Locale::PtBr);
    assert!(dash_pt_401.contains("[AUTENTICAÇÃO NECESSÁRIA]"));
    assert!(dash_pt_401.contains("ARKHE_OS_TELEMETRY_TOKEN"));
    assert!(dash_pt_401.contains("Autenticação Bearer válida"));
    assert!(!dash_pt_401.contains("[DESCONECTADO]"));
    assert!(!dash_pt_401.contains("Inicie o nó"));
    assert!(!dash_pt_401.contains(SECRET_TOKEN));

    let (dash_en_401, _) = render_screen_text(&mut app, &infer, &source_401, Locale::EnUs);
    assert!(dash_en_401.contains("[AUTH REQUIRED]"));
    assert!(dash_en_401.contains("ARKHE_OS_TELEMETRY_TOKEN"));
    assert!(!dash_en_401.contains("[DISCONNECTED]"));

    app.set_screen(Screen::WormGraph);
    let (wg_pt_401, _) = render_screen_text(&mut app, &infer, &source_401, Locale::PtBr);
    assert!(wg_pt_401.contains("[AUTENTICAÇÃO NECESSÁRIA]"));
    assert!(wg_pt_401.contains("ARKHE_OS_TELEMETRY_TOKEN"));
    assert!(!wg_pt_401.contains("ainda não expõe telemetria"));

    let (wg_en_401, _) = render_screen_text(&mut app, &infer, &source_401, Locale::EnUs);
    assert!(wg_en_401.contains("[AUTH REQUIRED]"));
    assert!(wg_en_401.contains("ARKHE_OS_TELEMETRY_TOKEN"));
    assert!(!wg_en_401.contains("does not expose WormGraph telemetry yet"));

    app.set_screen(Screen::Invariants);
    let (inv_pt_401, _) = render_screen_text(&mut app, &infer, &source_401, Locale::PtBr);
    assert!(inv_pt_401.contains("[AUTENTICAÇÃO NECESSÁRIA]"));
    assert!(inv_pt_401.contains("ARKHE_OS_TELEMETRY_TOKEN"));
    assert!(!inv_pt_401.contains("ainda não publica invariantes"));

    let (inv_en_401, _) = render_screen_text(&mut app, &infer, &source_401, Locale::EnUs);
    assert!(inv_en_401.contains("[AUTH REQUIRED]"));
    assert!(inv_en_401.contains("ARKHE_OS_TELEMETRY_TOKEN"));
    assert!(!inv_en_401.contains("does not publish live invariants yet"));

    app.set_screen(Screen::Infer);
    let (infer_pt_401, _) = render_screen_text(&mut app, &infer, &source_401, Locale::PtBr);
    assert!(infer_pt_401.contains("ARKHE_OS_TELEMETRY_TOKEN"));
    let exec_err = source_401
        .execute("check status", "text_generation")
        .expect_err("execute must fail closed on auth failure");
    assert!(exec_err.contains("ARKHE_OS_TELEMETRY_TOKEN"));

    // 2. /health 200 OK + /status 403 Forbidden (redacts echoed token)
    let router_403 = Router::new()
        .route("/health", get(|| async { "OK" }))
        .route(
            "/status",
            get(|| async {
                (
                    StatusCode::FORBIDDEN,
                    Json(json!({
                        "error": "FORBIDDEN",
                        "message": format!("Token rejeitado: {SECRET_TOKEN}\n\x1b[31minjected")
                    })),
                )
            }),
        );
    let (addr_403, _server_403) = spawn_test_server(router_403);
    let config_403 = RuntimeConfig::new(format!("http://{addr_403}"))
        .with_telemetry_token(Some(SECRET_TOKEN.into()));
    let source_403 = RuntimeDataSource::from_config_without_polling(config_403);
    source_403.poll_once();

    let conn_403 = source_403.connection_info();
    assert_eq!(conn_403.mode, DataSourceMode::Unauthorized);
    let err_403 = conn_403
        .error
        .as_deref()
        .expect("403 must preserve sanitized server error");
    assert!(err_403.contains("403"));
    assert!(err_403.contains("[REDACTED]"));
    assert!(
        !err_403.contains(SECRET_TOKEN),
        "secret token must never be exposed in error message: {err_403}"
    );
    assert!(!err_403.contains('\n') && !err_403.contains('\x1b'));

    // 3. /health 200 OK + /status 503 AuthMisconfigured
    let router_503 = Router::new()
        .route("/health", get(|| async { "OK" }))
        .route(
            "/status",
            get(|| async {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(json!({
                        "error": "TELEMETRY_AUTH_UNCONFIGURED",
                        "message": "ARKHE_OS_TELEMETRY_TOKEN não configurado; endpoints de telemetria bloqueados em modo fail-closed"
                    })),
                )
            }),
        );
    let (addr_503, _server_503) = spawn_test_server(router_503);
    let config_503 = RuntimeConfig::new(format!("http://{addr_503}"));
    let source_503 = RuntimeDataSource::from_config_without_polling(config_503);
    source_503.poll_once();

    let conn_503 = source_503.connection_info();
    assert_eq!(conn_503.mode, DataSourceMode::AuthMisconfigured);
    assert!(conn_503.is_auth_failure());
    let err_503 = conn_503
        .error
        .as_deref()
        .expect("503 must preserve server error");
    assert!(err_503.contains("503"));
    assert!(err_503.contains("ARKHE_OS_TELEMETRY_TOKEN não configurado"));

    app.set_screen(Screen::Dashboard);
    let (dash_pt_503, _) = render_screen_text(&mut app, &infer, &source_503, Locale::PtBr);
    assert!(dash_pt_503.contains("[AUTENTICAÇÃO NECESSÁRIA]"));
    assert!(dash_pt_503.contains("ARKHE_OS_TELEMETRY_TOKEN"));
    assert!(dash_pt_503.contains("503"));
    assert!(!dash_pt_503.contains("[DESCONECTADO]"));

    // 4. --help documents ARKHE_OS_TELEMETRY_TOKEN
    let help = arkhe_cli_tui::launch::CliArgs::command()
        .render_help()
        .to_string();
    assert!(
        help.contains("ARKHE_OS_TELEMETRY_TOKEN"),
        "--help must document ARKHE_OS_TELEMETRY_TOKEN: {help}"
    );

    // 5. --fail-fast emits specific auth guidance (not mode_required) and never leaks token
    let bin = env!("CARGO_BIN_EXE_arkhe-tui");
    for (addr, expected_code) in [(addr_401, "401"), (addr_503, "503")] {
        let out = Command::new(bin)
            .args(["--endpoint", &format!("http://{addr}"), "--fail-fast"])
            .env("ARKHE_LANG", "pt-BR")
            .env("ARKHE_OS_TELEMETRY_TOKEN", SECRET_TOKEN)
            .env_remove("ARKHE_OS_URL")
            .output()
            .expect("run arkhe-tui --fail-fast");
        assert!(!out.status.success());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("[AUTENTICAÇÃO NECESSÁRIA]"),
            "stderr for HTTP {expected_code} must contain auth banner: {stderr}"
        );
        assert!(
            stderr.contains("ARKHE_OS_TELEMETRY_TOKEN"),
            "stderr for HTTP {expected_code} must mention ARKHE_OS_TELEMETRY_TOKEN: {stderr}"
        );
        assert!(
            stderr.contains(expected_code),
            "stderr must preserve HTTP {expected_code}: {stderr}"
        );
        assert!(
            !stderr.contains("Nenhum endpoint ou modo explícito informado"),
            "stderr for HTTP {expected_code} must not print mode_required: {stderr}"
        );
        assert!(
            !stderr.contains("[DESCONECTADO]"),
            "stderr for HTTP {expected_code} must not print [DESCONECTADO]: {stderr}"
        );
        assert!(
            !stderr.contains(SECRET_TOKEN),
            "stderr must never leak ARKHE_OS_TELEMETRY_TOKEN value: {stderr}"
        );
    }
}
