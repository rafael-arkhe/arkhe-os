use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::sync::Arc;
use std::time::{Duration, Instant};

use arkhe_l10n::Locale;
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use clap::Parser;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::Terminal;
use serde_json::{json, Value};

use arkhe_cli_tui::app::{App, Screen};
use arkhe_cli_tui::data::{DataSource, DataSourceMode};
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
    app: &App,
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
        }
    );

    let env_mode = resolve_launch_mode(&default_cli, |k| match k {
        "ARKHE_OS_URL" => Some("http://arkhe-os.local:8080".into()),
        "ARKHE_RUNTIME_URL" => Some("http://arkhe-runtime.local:8090".into()),
        "ARKHE_TRUST_ANCHOR" => Some("arkhe:seam-anchor-2026".into()),
        "ARKHE_RUNTIME_TOKEN" => Some("tok-seam".into()),
        _ => None,
    });
    assert_eq!(
        env_mode,
        LaunchMode::Live {
            endpoint: "http://arkhe-os.local:8080".into(),
            runtime_url: Some("http://arkhe-runtime.local:8090".into()),
            trust_anchor: Some("arkhe:seam-anchor-2026".into()),
            runtime_token: Some("tok-seam".into()),
        }
    );

    let flag_cli = CliArgs::parse_from([
        "arkhe-tui",
        "--endpoint",
        "http://127.0.0.1:9001",
        "--runtime-url",
        "http://127.0.0.1:9002",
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
    let dash_pt = render_text(&app, &infer, source.as_ref(), Locale::PtBr);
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
    let gates_en = render_text(&app, &infer, source.as_ref(), Locale::EnUs);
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

    let infer_en = render_text(&app, &infer, source.as_ref(), Locale::EnUs);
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
    let dash_pt = render_text(&app, &infer, &source, Locale::PtBr);
    assert!(dash_pt.contains("[DESCONECTADO]"));
    assert!(dash_pt.contains(&unreachable));

    app.set_screen(Screen::Infer);
    let infer_en = render_text(&app, &infer, &source, Locale::EnUs);
    assert!(infer_en.contains("Inference blocked"));
}

#[test]
fn seam_live_telemetry_populates_all_tabs_and_blocks_over_budget_infer() {
    let verified_hash = *blake3::hash(b"seam-verified-ledger-head").as_bytes();
    let verified_hex = hex::encode(verified_hash);
    let hash_for_status = verified_hex.clone();

    let router = Router::new()
        .route("/health", get(|| async { "OK" }))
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
        );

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

    let config = arkhe_cli_tui::runtime::RuntimeConfig::new(base_url.clone())
        .with_runtime_url(Some(base_url))
        .with_trust_anchor(Some("arkhe:live-telemetry-node".into()));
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
    let dash_en = render_text(&app, &infer, &source, Locale::EnUs);
    assert!(dash_en.contains("10.00 / 10.00"));
    assert!(dash_en.contains("1/4"));
    assert!(dash_en.contains("1/2"));

    // WormGraph tab displays live records instead of empty placeholder
    app.set_screen(Screen::WormGraph);
    let wg_en = render_text(&app, &infer, &source, Locale::EnUs);
    assert!(!wg_en.contains("No WormGraph events available"));
    assert!(wg_en.contains("#42"));
    assert!(wg_en.contains("Live ledger verification passed"));

    // Invariants tab displays live evaluated invariants instead of empty placeholder
    app.set_screen(Screen::Invariants);
    let inv_en = render_text(&app, &infer, &source, Locale::EnUs);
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
    assert!(infer.estimate.as_ref().unwrap().exceeds);

    let cmd = handle_key(&mut app, &mut infer, &source, key(KeyCode::Enter));
    assert!(
        cmd.is_none(),
        "confirming over-budget prompt must NOT emit Execute command"
    );
    assert_eq!(infer.phase, InferPhase::Previewing);
    let infer_en = render_text(&app, &infer, &source, Locale::EnUs);
    assert!(infer_en.contains('\u{2717}'));
}
