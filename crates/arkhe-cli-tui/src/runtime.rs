use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arkhe_runtime_client::{ArkheRuntimeClient, RuntimeClientError, SimpleWorkRequest};
use serde::{Deserialize, Serialize};

use crate::data::{
    ArkheStatus, ConnectionInfo, CostEstimate, DataSource, DataSourceMode, Gate, GlobalState,
    InferenceResult, Invariant, WormEvent,
};

pub const DEFAULT_ENDPOINT: &str = "http://127.0.0.1:8080";
pub const DEFAULT_POLL_TIMEOUT: Duration = Duration::from_millis(800);
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(2);
pub const DEFAULT_EXECUTE_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone)]
pub struct RuntimeConfig {
    pub endpoint: String,
    pub runtime_url: Option<String>,
    pub trust_anchor: Option<String>,
    pub runtime_token: Option<String>,
    pub poll_timeout: Duration,
    pub poll_interval: Duration,
    pub execute_timeout: Duration,
}

impl RuntimeConfig {
    pub fn new(endpoint: impl Into<String>) -> Self {
        Self {
            endpoint: endpoint.into(),
            runtime_url: None,
            trust_anchor: None,
            runtime_token: None,
            poll_timeout: DEFAULT_POLL_TIMEOUT,
            poll_interval: DEFAULT_POLL_INTERVAL,
            execute_timeout: DEFAULT_EXECUTE_TIMEOUT,
        }
    }

    pub fn with_runtime_url(mut self, url: Option<String>) -> Self {
        self.runtime_url = url.filter(|s| !s.trim().is_empty());
        self
    }

    pub fn with_trust_anchor(mut self, anchor: Option<String>) -> Self {
        self.trust_anchor = anchor.filter(|s| !s.trim().is_empty());
        self
    }

    pub fn with_runtime_token(mut self, token: Option<String>) -> Self {
        self.runtime_token = token.filter(|s| !s.trim().is_empty());
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentStatusDto {
    pub name: String,
    pub state: String,
    pub detail: String,
}

#[derive(Debug, Clone)]
struct RuntimeSnapshot {
    connection: ConnectionInfo,
    state: GlobalState,
    gates: Vec<Gate>,
}

impl RuntimeSnapshot {
    fn disconnected(config: &RuntimeConfig, reason: impl Into<String>) -> Self {
        let state = GlobalState {
            status: ArkheStatus::Failed,
            trust_anchor: None,
            budget_used: 0.0,
            budget_total: 0.0,
            last_check_ns: now_ns(),
            gates_ok: 0,
            gates_total: 0,
            invariants_ok: 0,
            invariants_total: 0,
            events_total: 0,
        };
        Self {
            connection: ConnectionInfo::disconnected(
                config.endpoint.clone(),
                config.runtime_url.clone(),
                reason,
            ),
            state,
            gates: Vec::new(),
        }
    }
}

/// Maps `arkhe-os-core` component states into canonical `ArkheStatus` values.
///
/// Never fabricates `ArkheStatus::Verified`: `ComponentStatus` carries no
/// cryptographic `record_hash`, and process liveness (`UP`) is not verification.
pub fn map_component_state(state: &str) -> ArkheStatus {
    match state.trim().to_ascii_uppercase().as_str() {
        "UP" | "PARTIAL" | "DEGRADED" => ArkheStatus::Partial,
        "UNAVAILABLE" | "UNBOUND" | "NONEXISTENT" | "STUB" => ArkheStatus::Nonexistent,
        "FAILED" | "ERROR" | "DOWN" => ArkheStatus::Failed,
        "PENDING" => ArkheStatus::Pending,
        "BLOCKED" => ArkheStatus::Blocked,
        _ => ArkheStatus::Nonexistent,
    }
}

pub fn map_components(
    components: &[ComponentStatusDto],
    env_trust_anchor: Option<&str>,
) -> (GlobalState, Vec<Gate>) {
    let gates: Vec<Gate> = components
        .iter()
        .enumerate()
        .map(|(idx, component)| Gate {
            id: u8::try_from(idx).unwrap_or(u8::MAX),
            name: component.name.clone(),
            status: map_component_state(&component.state),
            detail: component.detail.clone(),
            record_hash: None,
        })
        .collect();

    let trust_anchor = components
        .iter()
        .find(|c| {
            c.name.eq_ignore_ascii_case("trust_anchor")
                && !matches!(
                    map_component_state(&c.state),
                    ArkheStatus::Nonexistent | ArkheStatus::Failed | ArkheStatus::Blocked
                )
                && !c.detail.trim().is_empty()
        })
        .map(|c| c.detail.trim().to_string())
        .or_else(|| {
            env_trust_anchor
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
        });

    let aggregate_status = if gates.is_empty() {
        ArkheStatus::Nonexistent
    } else if gates.iter().any(|g| g.status == ArkheStatus::Failed) {
        ArkheStatus::Failed
    } else if gates.iter().any(|g| g.status == ArkheStatus::Blocked) {
        ArkheStatus::Blocked
    } else if gates.iter().any(|g| g.status == ArkheStatus::Partial) {
        ArkheStatus::Partial
    } else if gates.iter().any(|g| g.status == ArkheStatus::Pending) {
        ArkheStatus::Pending
    } else {
        ArkheStatus::Nonexistent
    };

    let gates_ok = gates
        .iter()
        .filter(|g| g.status == ArkheStatus::Verified)
        .count();

    let state = GlobalState {
        status: aggregate_status,
        trust_anchor,
        budget_used: 0.0,
        budget_total: 0.0,
        last_check_ns: now_ns(),
        gates_ok,
        gates_total: gates.len(),
        invariants_ok: 0,
        invariants_total: 0,
        events_total: 0,
    };

    (state, gates)
}

pub struct RuntimeDataSource {
    config: RuntimeConfig,
    snapshot: Arc<RwLock<RuntimeSnapshot>>,
    client: reqwest::Client,
    exec_client: reqwest::Client,
    runtime: Arc<tokio::runtime::Runtime>,
    stop_flag: Arc<AtomicBool>,
    poller: Option<JoinHandle<()>>,
}

impl RuntimeDataSource {
    pub fn connect(config: RuntimeConfig) -> Self {
        let mut source = Self::from_config_without_polling(config);
        source.poll_once();
        source.start_background_polling();
        source
    }

    pub fn from_config_without_polling(config: RuntimeConfig) -> Self {
        let client = reqwest::Client::builder()
            .connect_timeout(config.poll_timeout)
            .timeout(config.poll_timeout)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        let exec_client = reqwest::Client::builder()
            .connect_timeout(config.poll_timeout)
            .timeout(config.execute_timeout)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        let runtime = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .expect("create tokio runtime for RuntimeDataSource"),
        );

        let initial = RuntimeSnapshot::disconnected(&config, "not polled yet");

        Self {
            config,
            snapshot: Arc::new(RwLock::new(initial)),
            client,
            exec_client,
            runtime,
            stop_flag: Arc::new(AtomicBool::new(false)),
            poller: None,
        }
    }

    pub fn new_disconnected(config: RuntimeConfig, reason: impl Into<String>) -> Self {
        let source = Self::from_config_without_polling(config.clone());
        if let Ok(mut guard) = source.snapshot.write() {
            *guard = RuntimeSnapshot::disconnected(&config, reason);
        }
        source
    }

    pub fn poll_once(&self) {
        let next = self
            .runtime
            .block_on(fetch_snapshot(&self.client, &self.config));
        if let Ok(mut guard) = self.snapshot.write() {
            *guard = next;
        }
    }

    fn start_background_polling(&mut self) {
        let config = self.config.clone();
        let snapshot = Arc::clone(&self.snapshot);
        let client = self.client.clone();
        let stop_flag = Arc::clone(&self.stop_flag);
        let interval = config.poll_interval;

        let handle = thread::spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };

            let step = Duration::from_millis(100);
            while !stop_flag.load(Ordering::Relaxed) {
                let mut waited = Duration::ZERO;
                while waited < interval {
                    if stop_flag.load(Ordering::Relaxed) {
                        return;
                    }
                    let sleep_for = (interval - waited).min(step);
                    thread::sleep(sleep_for);
                    waited += sleep_for;
                }
                if stop_flag.load(Ordering::Relaxed) {
                    return;
                }
                let next = rt.block_on(fetch_snapshot(&client, &config));
                if let Ok(mut guard) = snapshot.write() {
                    *guard = next;
                }
            }
        });

        self.poller = Some(handle);
    }
}

impl Drop for RuntimeDataSource {
    fn drop(&mut self) {
        self.stop_flag.store(true, Ordering::Relaxed);
        if let Some(handle) = self.poller.take() {
            let _ = handle.join();
        }
    }
}

async fn fetch_snapshot(client: &reqwest::Client, config: &RuntimeConfig) -> RuntimeSnapshot {
    let base = config.endpoint.trim_end_matches('/');
    let health_url = format!("{base}/health");
    let status_url = format!("{base}/status");

    let health_resp = match client.get(&health_url).send().await {
        Ok(resp) => resp,
        Err(err) => {
            return RuntimeSnapshot::disconnected(config, format!("GET /health: {err}"));
        }
    };

    if !health_resp.status().is_success() {
        return RuntimeSnapshot::disconnected(
            config,
            format!("GET /health HTTP {}", health_resp.status().as_u16()),
        );
    }

    let status_resp = match client.get(&status_url).send().await {
        Ok(resp) => resp,
        Err(err) => {
            return RuntimeSnapshot::disconnected(config, format!("GET /status: {err}"));
        }
    };

    if !status_resp.status().is_success() {
        return RuntimeSnapshot::disconnected(
            config,
            format!("GET /status HTTP {}", status_resp.status().as_u16()),
        );
    }

    let components: Vec<ComponentStatusDto> = match status_resp.json().await {
        Ok(items) => items,
        Err(err) => {
            return RuntimeSnapshot::disconnected(config, format!("GET /status JSON: {err}"));
        }
    };

    let (state, gates) = map_components(&components, config.trust_anchor.as_deref());

    RuntimeSnapshot {
        connection: ConnectionInfo::live(config.endpoint.clone(), config.runtime_url.clone()),
        state,
        gates,
    }
}

impl DataSource for RuntimeDataSource {
    fn connection_info(&self) -> ConnectionInfo {
        self.snapshot
            .read()
            .map(|s| s.connection.clone())
            .unwrap_or_else(|_| {
                ConnectionInfo::disconnected(
                    self.config.endpoint.clone(),
                    self.config.runtime_url.clone(),
                    "snapshot lock poisoned",
                )
            })
    }

    fn global_state(&self) -> GlobalState {
        self.snapshot
            .read()
            .map(|s| s.state.clone())
            .unwrap_or_else(|_| GlobalState {
                status: ArkheStatus::Failed,
                ..GlobalState::default()
            })
    }

    fn gates(&self) -> Vec<Gate> {
        self.snapshot
            .read()
            .map(|s| s.gates.clone())
            .unwrap_or_default()
    }

    fn worm_events(&self, _limit: usize) -> Vec<WormEvent> {
        Vec::new()
    }

    fn invariants(&self) -> Vec<Invariant> {
        Vec::new()
    }

    fn estimate_cost(&self, prompt: &str, _capability: &str) -> CostEstimate {
        let state = self.global_state();
        let tokens = (prompt.chars().count() / 4).max(1);
        let estimated = (tokens as f64 / 1000.0) * 0.001;
        let available = (state.budget_total - state.budget_used).max(0.0);
        let disconnected = self.connection_info().mode != DataSourceMode::Live;
        CostEstimate {
            estimated_cost: estimated,
            budget_available: available,
            exceeds: disconnected || self.config.runtime_url.is_none() || estimated > available,
            unit: "USD",
        }
    }

    fn execute(&self, prompt: &str, capability: &str) -> Result<InferenceResult, String> {
        if prompt.trim().is_empty() {
            return Err(arkhe_l10n::t("tui.infer.error.empty_prompt").to_string());
        }

        let conn = self.connection_info();
        if conn.mode != DataSourceMode::Live {
            return Err(arkhe_l10n::t("tui.infer.error.disconnected").to_string());
        }

        let Some(runtime_url) = self.config.runtime_url.as_deref() else {
            return Err(arkhe_l10n::t("tui.infer.error.no_runtime").to_string());
        };

        let trust_anchor = self.global_state().trust_anchor;
        let actor = "arkhe-cli-tui";
        let simple_request = SimpleWorkRequest::new(prompt, capability)
            .with_requested_by(actor)
            .with_trust_anchor(trust_anchor);

        let sdk_client = ArkheRuntimeClient::with_client(
            runtime_url,
            self.config.runtime_token.clone(),
            self.exec_client.clone(),
        )
        .map_err(|err| {
            arkhe_l10n::t_fmt(
                "tui.infer.error.runtime_request",
                &[("url", runtime_url), ("detail", &err.to_string())],
            )
        })?;

        self.runtime.block_on(async {
            let parsed = sdk_client
                .submit_simple_work(&simple_request)
                .await
                .map_err(|err| match err {
                    RuntimeClientError::HttpStatus { status, body } => {
                        let status_str = status.to_string();
                        let detail = if body.trim().is_empty() {
                            "error".to_string()
                        } else {
                            body
                        };
                        arkhe_l10n::t_fmt(
                            "tui.infer.error.runtime_http",
                            &[("status", &status_str), ("detail", &detail)],
                        )
                    }
                    RuntimeClientError::InvalidResponse(_) => {
                        arkhe_l10n::t("tui.infer.error.runtime_invalid_response").to_string()
                    }
                    other => arkhe_l10n::t_fmt(
                        "tui.infer.error.runtime_request",
                        &[
                            ("url", sdk_client.base_url()),
                            ("detail", &other.to_string()),
                        ],
                    ),
                })?;

            let record_hash = parse_hash32(&parsed.record_hash).ok_or_else(|| {
                arkhe_l10n::t("tui.infer.error.runtime_invalid_response").to_string()
            })?;

            let execution_receipt_digest = parsed
                .execution_receipt_digest
                .as_deref()
                .and_then(parse_hash32);

            let formal_verdict = parsed.formal_verdict.clone();
            let output = parsed
                .output
                .or_else(|| parsed.formal_verdict.clone())
                .unwrap_or_else(|| "OK".to_string());

            Ok(InferenceResult {
                output,
                model_id: parsed.model_id.unwrap_or_else(|| "arkhe-runtime".into()),
                record_hash,
                formal_verdict,
                execution_receipt_digest,
                cost: parsed.cost.unwrap_or(0.0),
                input_tokens: parsed
                    .input_tokens
                    .unwrap_or_else(|| (prompt.chars().count() / 4).max(1)),
                output_tokens: parsed.output_tokens.unwrap_or(0),
                is_demo: false,
            })
        })
    }
}

fn parse_hash32(hex_str: &str) -> Option<[u8; 32]> {
    let bytes = hex::decode(hex_str.trim()).ok()?;
    bytes.try_into().ok()
}

fn now_ns() -> Option<u64> {
    let dur = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    u64::try_from(dur.as_nanos()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        http::{HeaderMap, StatusCode},
        routing::{get, post},
        Json, Router,
    };
    use serde_json::json;

    #[test]
    fn cli_tui_calls_work_simple_via_sdk() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("create tokio runtime");

        let expected_hash = "ab".repeat(32);
        let hash_for_handler = expected_hash.clone();

        let (addr, server_handle) = rt.block_on(async move {
            let app = Router::new()
                .route("/health", get(|| async { StatusCode::OK }))
                .route(
                    "/status",
                    get(|| async {
                        Json(vec![ComponentStatusDto {
                            name: "arkhe-runtime".into(),
                            state: "UP".into(),
                            detail: "ok".into(),
                        }])
                    }),
                )
                .route(
                    "/v1/work/simple",
                    post(
                        move |headers: HeaderMap, Json(req): Json<SimpleWorkRequest>| {
                            let record_hash = hash_for_handler.clone();
                            async move {
                                let auth = headers
                                    .get("authorization")
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("");
                                if auth != "Bearer static-tui-token" {
                                    return (
                                        StatusCode::UNAUTHORIZED,
                                        Json(json!({"code": "AUTH_REQUIRED"})),
                                    );
                                }
                                assert_eq!(req.requested_by.as_deref(), Some("arkhe-cli-tui"));
                                assert_eq!(req.prompt, "executar diagnóstico de borda");
                                assert_eq!(req.capability, "simulate");
                                (
                                    StatusCode::OK,
                                    Json(json!({
                                        "record_hash": record_hash,
                                        "formal_verdict": "OK",
                                        "output": "OK",
                                        "model_id": "arkhe-runtime",
                                        "cost": 0.0,
                                        "input_tokens": 7,
                                        "output_tokens": 0
                                    })),
                                )
                            }
                        },
                    ),
                );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind test server");
            let addr = listener.local_addr().expect("local addr");
            let handle = tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });
            (addr, handle)
        });

        let base = format!("http://{addr}");
        let cfg = RuntimeConfig::new(base.clone())
            .with_runtime_url(Some(base))
            .with_runtime_token(Some("static-tui-token".into()));
        let source = RuntimeDataSource::from_config_without_polling(cfg);
        source.poll_once();

        let result = source
            .execute("executar diagnóstico de borda", "simulate")
            .expect("POST /v1/work/simple via ArkheRuntimeClient deve retornar sucesso");
        assert_eq!(hex::encode(result.record_hash), expected_hash);
        assert_eq!(result.formal_verdict.as_deref(), Some("OK"));

        server_handle.abort();
    }
}
