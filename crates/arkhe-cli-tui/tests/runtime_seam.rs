use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::sync::Arc;
use std::time::{Duration, Instant};

use arkhe_l10n::Locale;
use axum::extract::Request;
use axum::http::{header, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use clap::Parser;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::Terminal;
use serde_json::{json, Value};

use arkhe_cli_tui::app::{App, Screen};
use arkhe_cli_tui::data::{BudgetStatus, CostEstimate, CostVerdict, DataSource, DataSourceMode};
use arkhe_cli_tui::launch::{resolve_launch_mode, CliArgs, LaunchMode};
use arkhe_cli_tui::runner::{
    apply_infer_command, draw_with_locale, handle_key, poll_pending_inference, PendingInference,
};
use arkhe_cli_tui::runtime::{RuntimeDataSource, DEFAULT_ENDPOINT};
use arkhe_cli_tui::screens::{InferPhase, InferState};

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn render_text(
    app: &mut App,
    infer_state: &InferState,
    data: &dyn DataSource,
    locale: Locale,
) -> String {
    let backend = TestBackend::new(120, 30);
    let mut terminal = Terminal::new(backend).expect("create test terminal");
    terminal
        .draw(|f| draw_with_locale(f, app, infer_state, data, locale))
        .expect("draw frame");
    terminal
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|c| c.symbol())
        .collect()
}

fn spawn_seam_server(expected_hash_hex: String) -> (SocketAddr, std::thread::JoinHandle<()>) {
    let router = Router::new()
        .route("/health", get(|| async { "OK" }))
        .route(
            "/status",
            get(|| async {
                Json(json!([
                    { "name": "liveness", "state": "UP", "detail": "seam node alive" },
                    { "name": "verify", "state": "PARTIAL", "detail": "Ed25519 + BLAKE3" },
                    { "name": "tpm", "state": "UNAVAILABLE", "detail": "no hardware quote" }
                ]))
            }),
        )
        .route(
            "/v1/work",
            post(move |Json(body): Json<Value>| {
                let record_hash = expected_hash_hex.clone();
                async move {
                    let prompt = body
                        .pointer("/telemetry/external_goal")
                        .and_then(Value::as_str)
                        .or_else(|| body.get("prompt").and_then(Value::as_str))
                        .unwrap_or_default();
                    (
                        StatusCode::OK,
                        Json(json!({
                            "record_hash": record_hash,
                            "intent_digest": record_hash,
                            "worker_digest": record_hash,
                            "formal_verdict": format!("seam-verified:{prompt}"),
                            "output": format!("seam-verified:{prompt}"),
                            "model_id": "arkhe-runtime-seam",
                            "cost": 0.0015,
                            "input_tokens": 2,
                            "output_tokens": 4
                        })),
                    )
                }
            }),
        );

    let (tx, rx) = std::sync::mpsc::channel();
    let handle = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build seam server runtime");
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
fn seam_launch_mode_resolution_defaults_env_flags_and_demo() {
    let default_cli = CliArgs::parse_from(["arkhe-tui"]);
    assert_eq!(
        resolve_launch_mode(&default_cli, |_| None),
        LaunchMode::Live {
            endpoint: DEFAULT_ENDPOINT.to_string(),
            runtime_url: None,
            trust_anchor: None,
            runtime_token: None,
            telemetry_token: None,
            telemetry_token_file: None,
            fail_fast: false,
        }
    );

    let env_mode = resolve_launch_mode(&default_cli, |k| match k {
        "ARKHE_OS_URL" => Some("http://arkhe-os.local:8080".into()),
        "ARKHE_RUNTIME_URL" => Some("http://arkhe-runtime.local:8090".into()),
        "ARKHE_TRUST_ANCHOR" => Some("arkhe:seam-anchor-2026".into()),
        "ARKHE_RUNTIME_TOKEN" => Some("tok-seam".into()),
        "ARKHE_OS_TELEMETRY_TOKEN" => Some("seam-telemetry-bearer-token-32-bytes-minimum".into()),
        _ => None,
    });
    assert_eq!(
        env_mode,
        LaunchMode::Live {
            endpoint: "http://arkhe-os.local:8080".into(),
            runtime_url: Some("http://arkhe-runtime.local:8090".into()),
            trust_anchor: Some("arkhe:seam-anchor-2026".into()),
            runtime_token: Some("tok-seam".into()),
            telemetry_token: Some("seam-telemetry-bearer-token-32-bytes-minimum".into()),
            telemetry_token_file: None,
            fail_fast: false,
        }
    );

    let flag_cli = CliArgs::parse_from([
        "arkhe-tui",
        "--endpoint",
        "http://127.0.0.1:9001",
        "--runtime-url",
        "http://127.0.0.1:9002",
        "--fail-fast",
    ]);
    assert_eq!(
        resolve_launch_mode(&flag_cli, |k| match k {
            "ARKHE_OS_URL" => Some("http://ignored:8080".into()),
            "ARKHE_RUNTIME_URL" => Some("http://ignored:8090".into()),
            _ => None,
        }),
        LaunchMode::Live {
            endpoint: "http://127.0.0.1:9001".into(),
            runtime_url: Some("http://127.0.0.1:9002".into()),
            trust_anchor: None,
            runtime_token: None,
            telemetry_token: None,
            telemetry_token_file: None,
            fail_fast: true,
        }
    );

    let demo_cli = CliArgs::parse_from(["arkhe-tui", "--demo"]);
    assert_eq!(resolve_launch_mode(&demo_cli, |_| None), LaunchMode::Demo);
}

#[test]
fn seam_live_launch_mode_drives_runner_against_local_runtime() {
    let expected_hash = *blake3::hash(b"seam-live-receipt").as_bytes();
    let expected_hex = hex::encode(expected_hash);
    let (addr, _server) = spawn_seam_server(expected_hex.clone());
    let base_url = format!("http://{addr}");

    let cli = CliArgs::parse_from([
        "arkhe-tui",
        "--endpoint",
        &base_url,
        "--runtime-url",
        &base_url,
    ]);
    let mode = resolve_launch_mode(&cli, |k| match k {
        "ARKHE_TRUST_ANCHOR" => Some("arkhe:seam-live-node".into()),
        _ => None,
    });
    let config = mode
        .into_runtime_config()
        .expect("live launch mode must produce RuntimeConfig");
    let source: Arc<dyn DataSource> = Arc::new(RuntimeDataSource::connect(config));

    assert_eq!(source.connection_info().mode, DataSourceMode::Live);
    assert!(!source.is_demo());

    let mut app = App::new();
    let mut infer = InferState::default();
    let mut pending: Option<PendingInference> = None;

    // Dashboard renders live runtime anchor & status without [DEMO] banner
    let dash_pt = render_text(&mut app, &infer, source.as_ref(), Locale::PtBr);
    assert!(!dash_pt.contains("[DEMO]"));
    assert!(dash_pt.contains("AO VIVO"));
    assert!(dash_pt.contains("arkhe:seam-live-node"));
    assert!(dash_pt.contains("PARTIAL"));

    // Navigate via runner key handler to Gates screen and verify real runtime components
    handle_key(
        &mut app,
        &mut infer,
        source.as_ref(),
        key(KeyCode::Char('2')),
    );
    assert_eq!(app.screen, Screen::Gates);
    let gates_en = render_text(&mut app, &infer, source.as_ref(), Locale::EnUs);
    assert!(!gates_en.contains("[DEMO]"));
    assert!(gates_en.contains("liveness"));
    assert!(gates_en.contains("verify"));
    assert!(gates_en.contains("tpm"));

    // Navigate to Infer screen, type a prompt, preview cost, confirm execution -> hits /v1/work asynchronously
    handle_key(
        &mut app,
        &mut infer,
        source.as_ref(),
        key(KeyCode::Char('5')),
    );
    assert_eq!(app.screen, Screen::Infer);
    for ch in "ping".chars() {
        handle_key(
            &mut app,
            &mut infer,
            source.as_ref(),
            key(KeyCode::Char(ch)),
        );
    }
    handle_key(&mut app, &mut infer, source.as_ref(), key(KeyCode::Enter));
    assert_eq!(infer.phase, InferPhase::Previewing);

    let cmd = handle_key(&mut app, &mut infer, source.as_ref(), key(KeyCode::Enter))
        .expect("confirming preview must emit Execute command");
    assert_eq!(
        infer.phase,
        InferPhase::Executing,
        "Enter must transition to Executing without blocking synchronously"
    );

    apply_infer_command(&mut pending, cmd, &source);
    let deadline = Instant::now() + Duration::from_secs(5);
    while infer.phase == InferPhase::Executing && Instant::now() < deadline {
        poll_pending_inference(&mut pending, &mut infer);
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(infer.phase, InferPhase::Done);
    assert!(pending.is_none());

    let infer_en = render_text(&mut app, &infer, source.as_ref(), Locale::EnUs);
    assert!(!infer_en.contains("[DEMO]"));
    assert!(infer_en.contains("seam-verified:ping"));
    assert!(infer_en.contains("arkhe-runtime-seam"));
    assert!(infer_en.contains(&expected_hex));
}

#[test]
fn seam_unreachable_live_endpoint_fails_closed_in_runner() {
    // Bind and immediately drop a listener to guarantee an unused local port.
    let unused_addr = {
        let listener = StdTcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        listener.local_addr().expect("local addr")
    };
    let unreachable = format!("http://{unused_addr}");

    let cli = CliArgs::parse_from(["arkhe-tui", "--endpoint", &unreachable]);
    let mut config = resolve_launch_mode(&cli, |_| None)
        .into_runtime_config()
        .expect("live launch mode must produce RuntimeConfig");
    config.poll_timeout = Duration::from_millis(250);
    config.poll_interval = Duration::from_secs(60);

    let source = RuntimeDataSource::from_config_without_polling(config);
    source.poll_once();

    assert_eq!(source.connection_info().mode, DataSourceMode::Disconnected);
    assert!(!source.is_demo());

    let mut app = App::new();
    let infer = InferState::default();
    let dash_pt = render_text(&mut app, &infer, &source, Locale::PtBr);
    assert!(dash_pt.contains("[DESCONECTADO]"));
    assert!(dash_pt.contains(&unreachable));

    app.set_screen(Screen::Infer);
    let infer_en = render_text(&mut app, &infer, &source, Locale::EnUs);
    assert!(infer_en.contains("Inference blocked"));
}

#[test]
fn seam_live_telemetry_populates_all_tabs_and_blocks_over_budget_infer() {
    const SEAM_TELEMETRY_TOKEN: &str = "seam-telemetry-bearer-token-32-bytes-minimum-value";

    let verified_hash = *blake3::hash(b"seam-verified-ledger-head").as_bytes();
    let verified_hex = hex::encode(verified_hash);
    let hash_for_status = verified_hex.clone();

    let expected_auth = format!("Bearer {SEAM_TELEMETRY_TOKEN}");
    let protected_telemetry = Router::new()
        .route(
            "/status",
            get(move || {
                let h = hash_for_status.clone();
                async move {
                    Json(json!([
                        { "name": "liveness", "state": "UP", "detail": "node alive" },
                        { "name": "wormgraph", "state": "VERIFIED", "detail": "BLAKE3 chain verified", "record_hash": h },
                        { "name": "forged", "state": "VERIFIED", "detail": "missing hash must stay unverified" },
                        { "name": "zero_hash", "state": "VERIFIED", "detail": "all-zero hash rejected", "record_hash": "0000000000000000000000000000000000000000000000000000000000000000" }
                    ]))
                }
            }),
        )
        .route(
            "/v1/budget",
            get(|| async {
                Json(json!({
                    "configured": true,
                    "used": 10.0,
                    "total": 10.0,
                    "unit": "USD"
                }))
            }),
        )
        .route(
            "/v1/wormgraph/events",
            get(|| async {
                Json(json!({
                    "total": 2,
                    "events": [
                        {
                            "sequence": 42,
                            "kind": "VERIFY_OK",
                            "summary": "Live ledger verification passed",
                            "cid": "bafk9876543210abcdef9876543210abcdef9876543210abcdef9876543210abcd",
                            "timestamp_ns": 1700000042000000000u64,
                            "payload_hex": "cafebabe"
                        },
                        {
                            "sequence": 41,
                            "kind": "BOOT",
                            "summary": "Node booted",
                            "cid": "bafk1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcd",
                            "timestamp_ns": 1700000041000000000u64
                        }
                    ]
                }))
            }),
        )
        .route(
            "/v1/invariants",
            get(|| async {
                Json(json!([
                    {
                        "id": "INV-OS-01",
                        "statement": "Liveness is not verification",
                        "falsifier": "liveness reports VERIFIED",
                        "category": "AUDIT",
                        "status": "VERIFIED"
                    },
                    {
                        "id": "INV-OS-03",
                        "statement": "Budget limit respected",
                        "falsifier": "spend exceeds total",
                        "category": "SAFETY",
                        "status": "FAILED"
                    }
                ]))
            }),
        )
        .route_layer(middleware::from_fn(move |req: Request, next: Next| {
            let expected_auth = expected_auth.clone();
            async move {
                let authorized = req
                    .headers()
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .map(|v| v == expected_auth)
                    .unwrap_or(false);
                if authorized {
                    next.run(req).await
                } else {
                    let mut resp: Response =
                        (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
                    resp.headers_mut()
                        .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
                    resp
                }
            }
        }));

    let router = Router::new()
        .route("/health", get(|| async { "OK" }))
        .merge(protected_telemetry);

    let (tx, rx) = std::sync::mpsc::channel();
    let _handle = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build seam telemetry server");
        rt.block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind ephemeral port");
            let addr = listener.local_addr().expect("local addr");
            tx.send(addr).expect("send addr");
            let _ = axum::serve(listener, router).await;
        });
    });
    let addr = rx.recv().expect("receive addr");
    let base_url = format!("http://{addr}");

    // Sem token configurado, o cliente falha fechado como Unauthorized contra servidor autenticado.
    let unauth_config = arkhe_cli_tui::runtime::RuntimeConfig::new(base_url.clone())
        .with_runtime_url(Some(base_url.clone()));
    let unauth_source = RuntimeDataSource::from_config_without_polling(unauth_config);
    unauth_source.poll_once();
    assert_eq!(
        unauth_source.connection_info().mode,
        DataSourceMode::Unauthorized
    );

    let config = arkhe_cli_tui::runtime::RuntimeConfig::new(base_url.clone())
        .with_runtime_url(Some(base_url))
        .with_trust_anchor(Some("arkhe:live-telemetry-node".into()))
        .with_telemetry_token(Some(SEAM_TELEMETRY_TOKEN.into()));
    let source = RuntimeDataSource::from_config_without_polling(config);
    source.poll_once();

    // Only the component with a valid non-zero 32-byte record_hash is Verified (INV-TUI-02)
    let state = source.global_state();
    assert_eq!(state.gates_ok, 1);
    assert_eq!(state.gates_total, 4);
    assert_eq!(state.invariants_ok, 1);
    assert_eq!(state.invariants_total, 2);
    assert_eq!(state.events_total, 2);

    let mut app = App::new();
    let mut infer = InferState::default();

    // Dashboard shows real budget figures (10.00 / 10.00), gates 1/4, invariants 1/2, events 2
    let dash_en = render_text(&mut app, &infer, &source, Locale::EnUs);
    assert!(dash_en.contains("10.00 / 10.00"));
    assert!(dash_en.contains("1/4"));
    assert!(dash_en.contains("1/2"));

    // WormGraph tab displays live records instead of empty placeholder
    app.set_screen(Screen::WormGraph);
    let wg_en = render_text(&mut app, &infer, &source, Locale::EnUs);
    assert!(!wg_en.contains("No WormGraph events available"));
    assert!(wg_en.contains("#42"));
    assert!(wg_en.contains("Live ledger verification passed"));

    // Invariants tab displays live evaluated invariants instead of empty placeholder
    app.set_screen(Screen::Invariants);
    let inv_en = render_text(&mut app, &infer, &source, Locale::EnUs);
    assert!(!inv_en.contains("No invariants published"));
    assert!(inv_en.contains("INV-OS-01"));
    assert!(inv_en.contains("INV-OS-03"));

    // Infer tab previews exhausted budget and blocks confirm()
    app.set_screen(Screen::Infer);
    for ch in "budget test".chars() {
        handle_key(&mut app, &mut infer, &source, key(KeyCode::Char(ch)));
    }
    handle_key(&mut app, &mut infer, &source, key(KeyCode::Enter));
    assert_eq!(infer.phase, InferPhase::Previewing);
    assert_eq!(
        infer.estimate.as_ref().map(|e| e.verdict),
        Some(CostVerdict::ExceedsBudget)
    );

    let cmd = handle_key(&mut app, &mut infer, &source, key(KeyCode::Enter));
    assert!(
        cmd.is_none(),
        "confirming over-budget prompt must NOT emit Execute command"
    );
    assert_eq!(infer.phase, InferPhase::Previewing);
    let infer_en = render_text(&mut app, &infer, &source, Locale::EnUs);
    assert!(infer_en.contains('\u{2717}'));
}

#[test]
fn live_infer_blocks_exceeded_budget_and_allows_unavailable_budget() {
    let expected_hash = *blake3::hash(b"seam-budget-enforcement").as_bytes();
    let expected_hex = hex::encode(expected_hash);
    let (addr, _server) = spawn_seam_server(expected_hex.clone());
    let base_url = format!("http://{addr}");

    // 1. Live node WITHOUT --runtime-url -> Blocked; Enter in Previewing refuses execution
    let no_runtime_cli = CliArgs::parse_from(["arkhe-tui", "--endpoint", &base_url]);
    let no_runtime_cfg = resolve_launch_mode(&no_runtime_cli, |_| None)
        .into_runtime_config()
        .expect("live config");
    let no_runtime_source = RuntimeDataSource::from_config_without_polling(no_runtime_cfg);
    no_runtime_source.poll_once();

    let blocked_estimate = no_runtime_source.estimate_cost("blocked prompt", "text_generation");
    assert_eq!(blocked_estimate.verdict, CostVerdict::Blocked);

    let mut app = App::new();
    app.set_screen(Screen::Infer);
    let mut blocked_infer = InferState::default();
    for ch in "blocked prompt".chars() {
        handle_key(
            &mut app,
            &mut blocked_infer,
            &no_runtime_source,
            key(KeyCode::Char(ch)),
        );
    }
    handle_key(
        &mut app,
        &mut blocked_infer,
        &no_runtime_source,
        key(KeyCode::Enter),
    );
    assert_eq!(blocked_infer.phase, InferPhase::Previewing);
    assert_eq!(
        blocked_infer.estimate.as_ref().map(|e| e.verdict),
        Some(CostVerdict::Blocked)
    );
    let blocked_cmd = handle_key(
        &mut app,
        &mut blocked_infer,
        &no_runtime_source,
        key(KeyCode::Enter),
    );
    assert!(
        blocked_cmd.is_none(),
        "Blocked verdict must not emit Execute command"
    );
    assert_eq!(
        blocked_infer.phase,
        InferPhase::Previewing,
        "Blocked verdict must remain in Previewing"
    );

    // 2. ExceedsBudget verdict -> InferState::confirm returns false and stays in Previewing
    let mut exceeded_infer = InferState {
        prompt: "expensive prompt".into(),
        ..InferState::default()
    };
    exceeded_infer.request_preview(CostEstimate {
        estimated_cost: 5.0,
        budget_available: 1.0,
        verdict: CostVerdict::ExceedsBudget,
        unit: "USD",
    });
    assert_eq!(exceeded_infer.phase, InferPhase::Previewing);
    assert!(
        !exceeded_infer.confirm(),
        "ExceedsBudget verdict must be rejected by InferState::confirm"
    );
    assert_eq!(exceeded_infer.phase, InferPhase::Previewing);
    assert!(exceeded_infer.active_request_id.is_none());

    // 3. Live node WITH --runtime-url and unavailable budget -> BudgetUnavailable; confirm allows /v1/work
    let live_cli = CliArgs::parse_from([
        "arkhe-tui",
        "--endpoint",
        &base_url,
        "--runtime-url",
        &base_url,
    ]);
    let live_cfg = resolve_launch_mode(&live_cli, |_| None)
        .into_runtime_config()
        .expect("live config");
    let live_source: Arc<dyn DataSource> = Arc::new(RuntimeDataSource::connect(live_cfg));

    assert_eq!(live_source.global_state().budget, BudgetStatus::Unavailable);
    let live_est = live_source.estimate_cost("run live", "text_generation");
    assert_eq!(
        live_est.verdict,
        CostVerdict::BudgetUnavailable,
        "live node without budget telemetry must not flag unavailable budget as exceeded"
    );

    let mut live_infer = InferState::default();
    let mut pending: Option<PendingInference> = None;
    for ch in "run live".chars() {
        handle_key(
            &mut app,
            &mut live_infer,
            live_source.as_ref(),
            key(KeyCode::Char(ch)),
        );
    }
    handle_key(
        &mut app,
        &mut live_infer,
        live_source.as_ref(),
        key(KeyCode::Enter),
    );
    assert_eq!(live_infer.phase, InferPhase::Previewing);
    assert_eq!(
        live_infer.estimate.as_ref().map(|e| e.verdict),
        Some(CostVerdict::BudgetUnavailable)
    );

    let cmd = handle_key(
        &mut app,
        &mut live_infer,
        live_source.as_ref(),
        key(KeyCode::Enter),
    )
    .expect("BudgetUnavailable verdict must allow execution on live runtime");
    assert_eq!(live_infer.phase, InferPhase::Executing);

    apply_infer_command(&mut pending, cmd, &live_source);
    let deadline = Instant::now() + Duration::from_secs(5);
    while live_infer.phase == InferPhase::Executing && Instant::now() < deadline {
        poll_pending_inference(&mut pending, &mut live_infer);
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(live_infer.phase, InferPhase::Done);
    assert_eq!(
        live_infer.result.as_ref().map(|r| r.output.as_str()),
        Some("seam-verified:run live")
    );
}

fn spawn_router_server(router: Router) -> (SocketAddr, std::thread::JoinHandle<()>) {
    let (tx, rx) = std::sync::mpsc::channel();
    let handle = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build seam router server");
        rt.block_on(async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind ephemeral port");
            let addr = listener.local_addr().expect("local addr");
            tx.send(addr).expect("send addr");
            let _ = axum::serve(listener, router).await;
        });
    });
    let addr = rx.recv().expect("receive addr");
    (addr, handle)
}

#[test]
fn seam_default_endpoint_targets_loopback_telemetry_without_health_route() {
    assert_eq!(DEFAULT_ENDPOINT, "http://127.0.0.1:8081");

    let telemetry_router = Router::new()
        .route(
            "/status",
            get(|| async {
                Json(json!([
                    { "name": "liveness", "state": "UP", "detail": "telemetry listener alive" }
                ]))
            }),
        )
        .route(
            "/v1/budget",
            get(|| async {
                Json(json!({
                    "configured": true,
                    "used": 1.0,
                    "total": 10.0,
                    "unit": "USD"
                }))
            }),
        );

    let (telemetry_addr, _telemetry_server) = spawn_router_server(telemetry_router);
    let cli = CliArgs::parse_from([
        "arkhe-tui",
        "--endpoint",
        &format!("http://{telemetry_addr}"),
    ]);
    let config = resolve_launch_mode(&cli, |_| None)
        .into_runtime_config()
        .expect("live config");
    let source = RuntimeDataSource::from_config_without_polling(config);
    source.poll_once();

    assert_eq!(source.connection_info().mode, DataSourceMode::Live);
    assert!(source.capabilities().budget);

    let probe_only_router = Router::new().route("/health", get(|| async { "OK" }));
    let (probe_addr, _probe_server) = spawn_router_server(probe_only_router);
    let probe_cli =
        CliArgs::parse_from(["arkhe-tui", "--endpoint", &format!("http://{probe_addr}")]);
    let probe_config = resolve_launch_mode(&probe_cli, |_| None)
        .into_runtime_config()
        .expect("live config");
    let probe_source = RuntimeDataSource::from_config_without_polling(probe_config);
    probe_source.poll_once();

    assert_eq!(
        probe_source.connection_info().mode,
        DataSourceMode::Disconnected
    );
}

#[test]
fn seam_startup_keeps_disconnected_tui_open_unless_fail_fast() {
    let unused_addr = {
        let listener = StdTcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        listener.local_addr().expect("local addr")
    };
    let unreachable = format!("http://{unused_addr}");
    let bin = env!("CARGO_BIN_EXE_arkhe-tui");

    // 1. With --fail-fast, disconnected startup exits immediately with disconnected diagnostic
    let fail_fast_out = std::process::Command::new(bin)
        .args(["--endpoint", &unreachable, "--fail-fast"])
        .env_remove("ARKHE_OS_URL")
        .env("ARKHE_LANG", "pt-BR")
        .output()
        .expect("run arkhe-tui --fail-fast");
    assert!(
        !fail_fast_out.status.success(),
        "expected --fail-fast to exit non-zero when endpoint is unreachable"
    );
    let fail_fast_stderr = String::from_utf8_lossy(&fail_fast_out.stderr);
    assert!(
        fail_fast_stderr.contains("[DESCONECTADO]") || fail_fast_stderr.contains("[DISCONNECTED]"),
        "expected --fail-fast stderr to include disconnected banner, got: {fail_fast_stderr}"
    );
    assert!(
        fail_fast_stderr.contains("--demo"),
        "expected --fail-fast stderr to include demo hint, got: {fail_fast_stderr}"
    );

    // 2. Without --fail-fast, startup must NOT take the early disconnect exit path
    let default_out = std::process::Command::new(bin)
        .args(["--endpoint", &unreachable])
        .env_remove("ARKHE_OS_URL")
        .env("ARKHE_LANG", "pt-BR")
        .output()
        .expect("run arkhe-tui without --fail-fast");
    let default_stderr = String::from_utf8_lossy(&default_out.stderr);
    assert!(
        !default_stderr.contains("[DESCONECTADO]") && !default_stderr.contains("[DISCONNECTED]"),
        "default startup must enter runner::run instead of exiting on disconnect, got stderr: {default_stderr}"
    );
    assert!(
        !default_stderr.contains("--demo"),
        "default startup must not emit startup disconnect exit text, got stderr: {default_stderr}"
    );
}

#[test]
fn seam_ctrl_r_refreshes_disconnected_source_to_live() {
    let addr = {
        let listener = StdTcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        listener.local_addr().expect("local addr")
    };
    let base_url = format!("http://{addr}");

    let mut config = arkhe_cli_tui::runtime::RuntimeConfig::new(base_url);
    config.poll_timeout = Duration::from_millis(250);
    // Long interval so only an immediate Ctrl+R wakeup can transition to Live before the 3s deadline
    config.poll_interval = Duration::from_secs(60);

    let source = RuntimeDataSource::connect(config);
    assert_eq!(source.connection_info().mode, DataSourceMode::Disconnected);

    // Boot the server on the previously unreachable address
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let _server = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build delayed server runtime");
        rt.block_on(async move {
            let router = Router::new()
                .route("/health", get(|| async { "OK" }))
                .route(
                    "/status",
                    get(|| async {
                        Json(json!([
                            { "name": "liveness", "state": "UP", "detail": "booted after tui start" }
                        ]))
                    }),
                );
            let listener = tokio::net::TcpListener::bind(addr)
                .await
                .expect("rebind ephemeral port");
            ready_tx.send(()).expect("signal server ready");
            let _ = axum::serve(listener, router).await;
        });
    });
    ready_rx.recv().expect("wait for server bind");

    let mut app = App::new();
    let mut infer = InferState::default();
    let ctrl_r = KeyEvent::new(KeyCode::Char('r'), KeyModifiers::CONTROL);
    let tick_start = Instant::now();
    handle_key(&mut app, &mut infer, &source, ctrl_r);
    assert!(
        tick_start.elapsed() < Duration::from_millis(100),
        "Ctrl+R must wake poller asynchronously without blocking UI tick"
    );
    assert!(
        app.status_notice.is_some(),
        "Ctrl+R must set a status notice"
    );

    let deadline = Instant::now() + Duration::from_secs(3);
    while source.connection_info().mode != DataSourceMode::Live && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(
        source.connection_info().mode,
        DataSourceMode::Live,
        "Ctrl+R must refresh disconnected RuntimeDataSource to Live before poll_interval"
    );
}
