use std::net::SocketAddr;
use std::time::Duration;

use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};

use arkhe_cli_tui::data::{
    ArkheStatus, BudgetState, DataSource, DataSourceMode, MockDataSource, TelemetryState,
};
use arkhe_cli_tui::demo::{DemoDataSource, DEMO_SIMULATOR_VERSION};
use arkhe_cli_tui::runtime::{RuntimeConfig, RuntimeDataSource};
use arkhe_cli_tui::screens::{InferPhase, InferState};

struct ContractExpectations {
    is_demo: bool,
    mode: DataSourceMode,
    min_gates: usize,
    expect_events: bool,
    expect_invariants: bool,
    expect_execute_ok: bool,
    expected_record_hash: Option<[u8; 32]>,
}

fn spawn_contract_server(
    expected_hash_hex: String,
    budget_used: f64,
    budget_total: f64,
) -> (SocketAddr, std::thread::JoinHandle<()>) {
    let wg_hash_hex = expected_hash_hex.clone();
    let router = Router::new()
        .route("/health", get(|| async { "OK" }))
        .route(
            "/status",
            get(move || {
                let hash = wg_hash_hex.clone();
                async move {
                    Json(json!([
                        { "name": "liveness", "state": "UP", "detail": "accepting connections" },
                        { "name": "verify", "state": "PARTIAL", "detail": "Ed25519 + BLAKE3 inclusion" },
                        { "name": "boot", "state": "UNAVAILABLE", "detail": "no measured UEFI boot chain" },
                        { "name": "wormgraph", "state": "VERIFIED", "detail": "BLAKE3 provenance chain verified", "record_hash": hash }
                    ]))
                }
            }),
        )
        .route(
            "/v1/budget",
            get(move || async move {
                Json(json!({
                    "configured": true,
                    "used": budget_used,
                    "total": budget_total,
                    "unit": "USD"
                }))
            }),
        )
        .route(
            "/v1/wormgraph/events",
            get(|| async {
                Json(json!({
                    "total": 3,
                    "events": [
                        {
                            "sequence": 103,
                            "kind": "VERIFY_OK",
                            "summary": "gate verified",
                            "cid": "bafk0000000000000000000000000000000000000000000000000000000000000103",
                            "timestamp_ns": 1700000003000000000u64,
                            "payload_hex": "deadbeef"
                        },
                        {
                            "sequence": 102,
                            "kind": "SIGN",
                            "summary": "checkpoint signed",
                            "cid": "bafk0000000000000000000000000000000000000000000000000000000000000102",
                            "timestamp_ns": 1700000002000000000u64
                        },
                        {
                            "sequence": 101,
                            "kind": "BOOT",
                            "summary": "node initialized",
                            "cid": "bafk0000000000000000000000000000000000000000000000000000000000000101",
                            "timestamp_ns": 1700000001000000000u64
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
                        "id": "INV-OS-02",
                        "statement": "WormGraph maintains non-zero BLAKE3 hashes",
                        "falsifier": "event published with zero hash",
                        "category": "AUDIT",
                        "status": "VERIFIED"
                    },
                    {
                        "id": "INV-OS-03",
                        "statement": "Budget policy enforced",
                        "falsifier": "execution allowed over budget",
                        "category": "SAFETY",
                        "status": "PARTIAL"
                    }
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
    let (addr, _server) = spawn_contract_server(hex::encode(expected_hash), 4.5, 25.0);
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
            min_gates: 4,
            expect_events: true,
            expect_invariants: true,
            expect_execute_ok: true,
            expected_record_hash: Some(expected_hash),
        },
    );

    let state = source.global_state();
    assert_eq!(
        state.gates_ok, 1,
        "verified wormgraph component must count toward gates_ok"
    );
    assert_eq!(state.budget_state, BudgetState::Configured);
    assert_eq!(state.budget_used, 4.5);
    assert_eq!(state.budget_total, 25.0);
    assert_eq!(state.invariants_ok, 2);
    assert_eq!(state.invariants_total, 3);
    assert_eq!(state.events_total, 3);
    assert_eq!(state.wormgraph_telemetry, TelemetryState::Available);
    assert_eq!(state.invariants_telemetry, TelemetryState::Available);

    // Within budget -> InferState::confirm allows execution
    let mut ok_infer = InferState {
        prompt: "within budget prompt".into(),
        ..InferState::default()
    };
    let ok_est = source.estimate_cost(&ok_infer.prompt, &ok_infer.capability);
    assert!(!ok_est.exceeds);
    ok_infer.request_preview(ok_est);
    assert!(ok_infer.confirm());
    assert_eq!(ok_infer.phase, InferPhase::Executing);

    // Exhausted budget -> InferState::confirm blocks execution
    let (exhausted_addr, _exhausted_server) =
        spawn_contract_server(hex::encode(expected_hash), 25.0, 25.0);
    let exhausted_base = format!("http://{exhausted_addr}");
    let exhausted_cfg =
        RuntimeConfig::new(exhausted_base.clone()).with_runtime_url(Some(exhausted_base));
    let exhausted_source = RuntimeDataSource::from_config_without_polling(exhausted_cfg);
    exhausted_source.poll_once();

    let mut blocked_infer = InferState {
        prompt: "over budget prompt".into(),
        ..InferState::default()
    };
    let blocked_est =
        exhausted_source.estimate_cost(&blocked_infer.prompt, &blocked_infer.capability);
    assert!(blocked_est.exceeds);
    blocked_infer.request_preview(blocked_est);
    assert!(
        !blocked_infer.confirm(),
        "InferState::confirm must block execution when live budget is exceeded"
    );
    assert_eq!(blocked_infer.phase, InferPhase::Previewing);
    assert!(blocked_infer.error.is_some());
}

#[test]
fn contract_runtime_datasource_404_degrades_gracefully_to_unavailable() {
    let router = Router::new()
        .route("/health", get(|| async { "OK" }))
        .route(
            "/status",
            get(|| async {
                Json(json!([
                    { "name": "liveness", "state": "UP", "detail": "legacy node alive" },
                    { "name": "boot", "state": "UNAVAILABLE", "detail": "no UEFI quote" }
                ]))
            }),
        );

    let (tx, rx) = std::sync::mpsc::channel();
    let _handle = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build legacy server runtime");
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

    let config = RuntimeConfig::new(format!("http://{addr}"));
    let source = RuntimeDataSource::from_config_without_polling(config);
    source.poll_once();

    assert_eq!(source.connection_info().mode, DataSourceMode::Live);
    let state = source.global_state();
    assert_eq!(state.budget_state, BudgetState::Unavailable);
    assert_eq!(state.wormgraph_telemetry, TelemetryState::Unavailable);
    assert_eq!(state.invariants_telemetry, TelemetryState::Unavailable);
    assert!(source.worm_events(50).is_empty());
    assert!(source.invariants().is_empty());

    let est = source.estimate_cost("legacy prompt", "text_generation");
    assert_eq!(est.budget_state, BudgetState::Unavailable);
    assert!(!est.exceeds);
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
