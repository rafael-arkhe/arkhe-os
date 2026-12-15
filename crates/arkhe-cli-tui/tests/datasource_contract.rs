use std::net::SocketAddr;
use std::time::Duration;

use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};

use arkhe_cli_tui::data::{ArkheStatus, DataSource, DataSourceMode, MockDataSource};
use arkhe_cli_tui::demo::{DemoDataSource, DEMO_SIMULATOR_VERSION};
use arkhe_cli_tui::runtime::{RuntimeConfig, RuntimeDataSource};

struct ContractExpectations {
    is_demo: bool,
    mode: DataSourceMode,
    min_gates: usize,
    expect_events: bool,
    expect_invariants: bool,
    expect_execute_ok: bool,
    expected_record_hash: Option<[u8; 32]>,
}

fn spawn_contract_server(expected_hash_hex: String) -> (SocketAddr, std::thread::JoinHandle<()>) {
    let router = Router::new()
        .route("/health", get(|| async { "OK" }))
        .route(
            "/status",
            get(|| async {
                Json(json!([
                    { "name": "liveness", "state": "UP", "detail": "accepting connections" },
                    { "name": "verify", "state": "PARTIAL", "detail": "Ed25519 + BLAKE3 inclusion" },
                    { "name": "boot", "state": "UNAVAILABLE", "detail": "no measured UEFI boot chain" }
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
                            "formal_verdict": format!("runtime:{prompt}"),
                            "output": format!("runtime:{prompt}"),
                            "model_id": "arkhe-runtime-contract",
                            "cost": 0.002,
                            "input_tokens": 3,
                            "output_tokens": 5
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
            .expect("build contract test server runtime");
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

fn assert_datasource_contract(source: &dyn DataSource, expected: &ContractExpectations) {
    // 1. is_demo() and connection_info() consistency
    let conn = source.connection_info();
    assert_eq!(conn.mode, expected.mode);
    assert_eq!(source.is_demo(), expected.is_demo);
    assert_eq!(source.is_demo(), conn.mode == DataSourceMode::Demo);

    // 2. global_state()
    let state = source.global_state();
    assert!(
        ArkheStatus::ALL.contains(&state.status),
        "global_state status must be a canonical ArkheStatus"
    );
    assert!(
        state.gates_ok <= state.gates_total,
        "gates_ok ({}) must not exceed gates_total ({})",
        state.gates_ok,
        state.gates_total
    );
    assert!(
        state.invariants_ok <= state.invariants_total,
        "invariants_ok ({}) must not exceed invariants_total ({})",
        state.invariants_ok,
        state.invariants_total
    );

    // 3. gates() — INV-TUI-02: never Verified without cryptographic record_hash
    let gates = source.gates();
    assert!(
        gates.len() >= expected.min_gates,
        "expected at least {} gates, got {}",
        expected.min_gates,
        gates.len()
    );
    assert_eq!(gates.len(), state.gates_total);
    for gate in &gates {
        if gate.record_hash.is_none() {
            assert_ne!(
                gate.status,
                ArkheStatus::Verified,
                "gate '{}' without record_hash must never be Verified",
                gate.name
            );
        }
    }

    // 4. worm_events(limit) respects limit
    assert!(source.worm_events(0).is_empty());
    let limited = source.worm_events(2);
    assert!(limited.len() <= 2);
    if expected.expect_events {
        assert_eq!(limited.len(), 2);
        assert!(
            limited[0].sequence >= limited[1].sequence,
            "worm_events should return newest events first"
        );
    } else {
        assert!(limited.is_empty());
    }

    // 5. invariants()
    let invariants = source.invariants();
    assert_eq!(invariants.len(), state.invariants_total);
    if expected.expect_invariants {
        assert!(!invariants.is_empty());
    } else {
        assert!(invariants.is_empty());
    }

    // 6. estimate_cost(...)
    let estimate = source.estimate_cost("verify arkhe contract prompt", "text_generation");
    assert!(estimate.estimated_cost > 0.0);
    assert!(estimate.budget_available >= 0.0);
    assert_eq!(estimate.unit, "USD");

    // 7. execute(...) — empty/whitespace prompts always fail closed
    assert!(
        source.execute("   ", "text_generation").is_err(),
        "empty prompt must be rejected"
    );

    let exec_result = source.execute("contract check", "text_generation");
    if expected.expect_execute_ok {
        let result = exec_result.expect("execute should succeed for valid prompt");
        assert_eq!(result.is_demo, expected.is_demo);
        assert!(!result.output.is_empty());
        assert!(!result.model_id.is_empty());
        assert!(result.input_tokens >= 1);
        if let Some(expected_hash) = expected.expected_record_hash {
            assert_eq!(result.record_hash, expected_hash);
        }
    } else {
        let err = exec_result.expect_err("execute must fail closed when unavailable");
        assert!(!err.trim().is_empty());
    }
}

#[test]
fn contract_demo_datasource_v1_0() {
    let source = DemoDataSource::v1_0();
    assert_eq!(source.version(), DEMO_SIMULATOR_VERSION);
    let expected_hash = *blake3::hash(b"contract check").as_bytes();
    assert_datasource_contract(
        &source,
        &ContractExpectations {
            is_demo: true,
            mode: DataSourceMode::Demo,
            min_gates: 4,
            expect_events: true,
            expect_invariants: true,
            expect_execute_ok: true,
            expected_record_hash: Some(expected_hash),
        },
    );
}

#[test]
fn contract_mock_datasource_demo() {
    let source = MockDataSource::demo();
    let expected_hash = *blake3::hash(b"contract check").as_bytes();
    assert_datasource_contract(
        &source,
        &ContractExpectations {
            is_demo: true,
            mode: DataSourceMode::Demo,
            min_gates: 4,
            expect_events: true,
            expect_invariants: true,
            expect_execute_ok: true,
            expected_record_hash: Some(expected_hash),
        },
    );
}

#[test]
fn contract_runtime_datasource_live() {
    let expected_hash = *blake3::hash(b"runtime-contract-receipt").as_bytes();
    let (addr, _server) = spawn_contract_server(hex::encode(expected_hash));
    let base = format!("http://{addr}");
    let config = RuntimeConfig::new(base.clone())
        .with_runtime_url(Some(base))
        .with_trust_anchor(Some("arkhe:contract-anchor".into()));
    let source = RuntimeDataSource::from_config_without_polling(config);
    source.poll_once();

    assert_datasource_contract(
        &source,
        &ContractExpectations {
            is_demo: false,
            mode: DataSourceMode::Live,
            min_gates: 3,
            expect_events: false,
            expect_invariants: false,
            expect_execute_ok: true,
            expected_record_hash: Some(expected_hash),
        },
    );
}

#[test]
fn contract_runtime_datasource_disconnected_fails_closed() {
    let config = RuntimeConfig {
        endpoint: "http://127.0.0.1:1".into(),
        runtime_url: None,
        trust_anchor: Some("should-not-leak".into()),
        runtime_token: None,
        poll_timeout: Duration::from_millis(200),
        poll_interval: Duration::from_secs(60),
        execute_timeout: Duration::from_millis(200),
    };
    let source = RuntimeDataSource::new_disconnected(config, "connection refused");

    assert_datasource_contract(
        &source,
        &ContractExpectations {
            is_demo: false,
            mode: DataSourceMode::Disconnected,
            min_gates: 0,
            expect_events: false,
            expect_invariants: false,
            expect_execute_ok: false,
            expected_record_hash: None,
        },
    );
    assert_eq!(source.global_state().status, ArkheStatus::Failed);
    assert!(source.global_state().trust_anchor.is_none());
}
