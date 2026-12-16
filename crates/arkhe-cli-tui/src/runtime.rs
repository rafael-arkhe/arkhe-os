use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arkhe_federation_proto::ed25519_dalek::SigningKey;
use arkhe_federation_proto::{
    connect_mtls_channel, sign_host_telemetry_bundle, sign_work_intent, MtlsMaterials,
    SignedHostTelemetryBundle, SubmitWorkRequest, WorkIntent, WorkSubmissionServiceClient,
    PROTOCOL_VERSION,
};
use serde::{Deserialize, Serialize};

use crate::data::{
    ArkheStatus, ConnectionInfo, CostEstimate, DataSource, DataSourceMode, Gate, GlobalState,
    InferenceResult, Invariant, WormEvent,
};

pub const DEFAULT_ENDPOINT: &str = "http://127.0.0.1:8080";
pub const DEFAULT_POLL_TIMEOUT: Duration = Duration::from_millis(800);
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(2);
pub const DEFAULT_EXECUTE_TIMEOUT: Duration = Duration::from_secs(15);

/// Configuração mTLS gRPC para submissão de trabalho ao `arkhe-runtime` via `WorkSubmissionService`.
#[derive(Debug, Clone)]
pub struct RuntimeGrpcConfig {
    pub endpoint: String,
    pub server_domain: String,
    pub mtls: MtlsMaterials,
    pub signing_key: SigningKey,
    pub tenant_id: String,
}

impl RuntimeGrpcConfig {
    /// Carrega materiais mTLS e chave Ed25519 do ambiente quando configurados.
    pub fn from_env() -> Option<Self> {
        let endpoint = std::env::var("ARKHE_RUNTIME_GRPC_ENDPOINT")
            .or_else(|_| std::env::var("ARKHE_RUNTIME_URL"))
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| v.starts_with("https://"))?;
        let ca_path = std::env::var("ARKHE_MTLS_CA_CERT").ok()?;
        let cert_path = std::env::var("ARKHE_MTLS_CERT").ok()?;
        let key_path = std::env::var("ARKHE_MTLS_KEY").ok()?;
        let signing_hex = std::env::var("ARKHE_SIGNING_KEY_HEX").ok()?;
        let ca_cert_pem = std::fs::read(&ca_path).ok()?;
        let cert_pem = std::fs::read(&cert_path).ok()?;
        let key_pem = std::fs::read(&key_path).ok()?;
        let key_bytes: [u8; 32] = hex::decode(signing_hex.trim()).ok()?.try_into().ok()?;
        let server_domain = std::env::var("ARKHE_RUNTIME_SERVER_DOMAIN")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "arkhe-runtime.local".to_string());
        let tenant_id = std::env::var("ARKHE_TENANT_ID")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "default".to_string());
        Some(Self {
            endpoint,
            server_domain,
            mtls: MtlsMaterials {
                ca_cert_pem,
                cert_pem,
                key_pem,
            },
            signing_key: SigningKey::from_bytes(&key_bytes),
            tenant_id,
        })
    }
}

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

/// Wire-compatible `WorkIntent` matching `arkhe-core::work::WorkIntent`
/// (`#[serde(deny_unknown_fields)]`), with 32-byte BLAKE3 digest arrays.
#[derive(Debug, Serialize)]
pub struct WorkIntentPayload {
    pub requested_by: String,
    pub intent_type: &'static str,
    pub target: [u8; 32],
    pub parameters_digest: [u8; 32],
    pub context_refs: Vec<[u8; 32]>,
    pub request_identity: [u8; 32],
    pub claimed_created_at: i64,
}

/// Wire-compatible `TelemetryInput` matching `arkhe-cognition-bridge::TelemetryInput`.
#[derive(Debug, Serialize)]
pub struct TelemetryInputPayload {
    pub cpu_usage: f64,
    pub network_latency: f64,
    pub active_connections: f64,
    pub memory_usage: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_goal: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scenario_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scenario_metadata: Option<serde_json::Value>,
}

/// Wire-compatible `ProposedWork` matching `arkhe-runtime::server::ProposedWork`
/// (`#[serde(deny_unknown_fields)]`).
#[derive(Debug, Serialize)]
pub struct ProposedWorkPayload {
    pub intent: WorkIntentPayload,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub telemetry: Option<TelemetryInputPayload>,
}

pub fn map_capability_to_intent_type(capability: &str) -> &'static str {
    match capability.trim().to_ascii_lowercase().as_str() {
        "publish" => "Publish",
        "simulate" => "Simulate",
        "query" | "query_knowledge_base" | "search" => "QueryKnowledgeBase",
        "triage" | "triage_report" => "TriageReport",
        "release" | "release_software" => "ReleaseSoftware",
        "implement" | "code_generation" => "Implement",
        _ => "DraftDocument",
    }
}

pub fn build_proposed_work_payload(
    prompt: &str,
    capability: &str,
    trust_anchor: Option<&str>,
) -> ProposedWorkPayload {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let requested_by = trust_anchor
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("arkhe-cli-tui")
        .to_string();
    let target =
        *blake3::hash(format!("arkhe-tui:target:{capability}:{prompt}").as_bytes()).as_bytes();
    let parameters_digest = *blake3::hash(prompt.as_bytes()).as_bytes();
    let request_identity = *blake3::hash(
        format!("AKG:REQUEST:v1\0{requested_by}:{capability}:{now_secs}:{prompt}").as_bytes(),
    )
    .as_bytes();

    ProposedWorkPayload {
        intent: WorkIntentPayload {
            requested_by,
            intent_type: map_capability_to_intent_type(capability),
            target,
            parameters_digest,
            context_refs: Vec::new(),
            request_identity,
            claimed_created_at: now_secs,
        },
        telemetry: Some(TelemetryInputPayload {
            cpu_usage: 25.0,
            network_latency: 15.0,
            active_connections: 1.0,
            memory_usage: 30.0,
            external_goal: Some(prompt.to_string()),
            scenario_id: Some(capability.to_string()),
            scenario_metadata: Some(serde_json::json!({
                "source": "arkhe-cli-tui",
                "capability": capability,
                "trust_anchor": trust_anchor,
            })),
        }),
    }
}

#[derive(Debug, Deserialize)]
struct WorkResponsePayload {
    record_hash: Option<String>,
    output: Option<String>,
    formal_verdict: Option<String>,
    execution_receipt_digest: Option<String>,
    model_id: Option<String>,
    cost: Option<f64>,
    input_tokens: Option<usize>,
    output_tokens: Option<usize>,
}

pub struct RuntimeDataSource {
    config: RuntimeConfig,
    grpc_config: Option<RuntimeGrpcConfig>,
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
            grpc_config: RuntimeGrpcConfig::from_env(),
            snapshot: Arc::new(RwLock::new(initial)),
            client,
            exec_client,
            runtime,
            stop_flag: Arc::new(AtomicBool::new(false)),
            poller: None,
        }
    }

    pub fn with_grpc_config(mut self, grpc: RuntimeGrpcConfig) -> Self {
        self.config.runtime_url = Some(grpc.endpoint.clone());
        self.grpc_config = Some(grpc);
        self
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

    fn execute_via_mtls_grpc(
        &self,
        grpc: &RuntimeGrpcConfig,
        prompt: &str,
        capability: &str,
        trust_anchor: Option<&str>,
    ) -> Result<InferenceResult, String> {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let requested_by = trust_anchor
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("arkhe-cli-tui")
            .to_string();
        let target_digest = blake3::hash(format!("arkhe-tui:target:{capability}:{prompt}").as_bytes())
            .as_bytes()
            .to_vec();
        let parameters_digest = blake3::hash(prompt.as_bytes()).as_bytes().to_vec();
        let request_identity = blake3::hash(
            format!("AKG:REQUEST:v1\0{requested_by}:{capability}:{now_secs}:{prompt}").as_bytes(),
        )
        .as_bytes()
        .to_vec();

        let mut intent = WorkIntent {
            protocol_version: PROTOCOL_VERSION.to_string(),
            requested_by,
            intent_type: map_capability_to_intent_type(capability).to_string(),
            target_digest,
            parameters_digest,
            context_refs: Vec::new(),
            request_identity,
            claimed_created_at: now_secs,
            prompt: prompt.to_string(),
            canonical_digest: Vec::new(),
            signer_public_key: Vec::new(),
            signature: Vec::new(),
        };
        sign_work_intent(&mut intent, &grpc.signing_key);

        let telemetry_payload = serde_json::json!({
            "source": "arkhe-cli-tui",
            "capability": capability,
            "trust_anchor": trust_anchor,
            "cpu_usage": 25.0,
            "network_latency": 15.0,
            "active_connections": 1.0,
            "memory_usage": 30.0,
        })
        .to_string();

        let mut telemetry = SignedHostTelemetryBundle {
            protocol_version: PROTOCOL_VERSION.to_string(),
            intent_digest: intent.canonical_digest.clone(),
            prev_safety_e6: 900_000,
            prev_utility_e6: 850_000,
            prev_capability_e6: 800_000,
            next_safety_e6: 920_000,
            next_utility_e6: 870_000,
            next_capability_e6: 820_000,
            issued_at: now_secs,
            payload_json: telemetry_payload,
            canonical_digest: Vec::new(),
            signer_public_key: Vec::new(),
            signature: Vec::new(),
        };
        sign_host_telemetry_bundle(&mut telemetry, &grpc.signing_key);

        let endpoint = grpc.endpoint.clone();
        let server_domain = grpc.server_domain.clone();
        let mtls = grpc.mtls.clone();
        let tenant_id = grpc.tenant_id.clone();
        let timeout = self.config.execute_timeout;
        let cap = capability.to_string();
        let input_tokens = (prompt.chars().count() / 4).max(1);

        self.runtime.block_on(async move {
            let channel = connect_mtls_channel(&endpoint, &server_domain, &mtls, timeout)
                .await
                .map_err(|err| {
                    arkhe_l10n::t_fmt(
                        "tui.infer.error.runtime_request",
                        &[("url", &endpoint), ("detail", &err.to_string())],
                    )
                })?;

            let mut client = WorkSubmissionServiceClient::new(channel);
            let resp = client
                .submit_work(SubmitWorkRequest {
                    protocol_version: PROTOCOL_VERSION.to_string(),
                    intent: Some(intent),
                    telemetry_attestation: Some(telemetry),
                    capability: cap,
                    tenant_id,
                })
                .await
                .map_err(|status| {
                    arkhe_l10n::t_fmt(
                        "tui.infer.error.runtime_request",
                        &[("url", &endpoint), ("detail", &status.to_string())],
                    )
                })?
                .into_inner();

            let receipt = resp.receipt.ok_or_else(|| {
                arkhe_l10n::t("tui.infer.error.runtime_invalid_response").to_string()
            })?;

            let record_hash: [u8; 32] = receipt
                .evidence_record_hash
                .as_slice()
                .try_into()
                .or_else(|_| receipt.intent_digest.as_slice().try_into())
                .map_err(|_| {
                    arkhe_l10n::t("tui.infer.error.runtime_invalid_response").to_string()
                })?;

            let execution_receipt_digest: Option<[u8; 32]> =
                receipt.canonical_digest.as_slice().try_into().ok();

            let formal_verdict = resp.verdict.as_ref().map(|v| {
                if v.verdict_code == 0 {
                    "OK".to_string()
                } else {
                    format!("DENIED:{}", v.verdict_code)
                }
            });
            let output = formal_verdict
                .clone()
                .unwrap_or_else(|| receipt.status.clone());

            Ok(InferenceResult {
                output,
                model_id: "arkhe-runtime-grpc".into(),
                record_hash,
                formal_verdict,
                execution_receipt_digest,
                cost: 0.0,
                input_tokens,
                output_tokens: 0,
                is_demo: false,
            })
        })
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

        if let Some(grpc) = &self.grpc_config {
            return self.execute_via_mtls_grpc(grpc, prompt, capability, trust_anchor.as_deref());
        }

        if !legacy_http_allowed() {
            return Err(
                "FAIL_CLOSED: transporte mTLS gRPC não configurado (defina ARKHE_MTLS_CA_CERT, ARKHE_MTLS_CERT, ARKHE_MTLS_KEY e ARKHE_SIGNING_KEY_HEX)"
                    .to_string(),
            );
        }

        let work_url = format!("{}/v1/work", runtime_url.trim_end_matches('/'));
        let payload = build_proposed_work_payload(prompt, capability, trust_anchor.as_deref());

        self.runtime.block_on(async {
            let mut req = self.exec_client.post(&work_url).json(&payload);
            if let Some(token) = &self.config.runtime_token {
                req = req.bearer_auth(token);
            }

            let resp = req.send().await.map_err(|err| {
                arkhe_l10n::t_fmt(
                    "tui.infer.error.runtime_request",
                    &[("url", &work_url), ("detail", &err.to_string())],
                )
            })?;

            let status = resp.status();
            if !status.is_success() {
                let body = resp.text().await.unwrap_or_default();
                let status_str = status.as_u16().to_string();
                let detail = if body.trim().is_empty() {
                    status.canonical_reason().unwrap_or("error").to_string()
                } else {
                    body
                };
                return Err(arkhe_l10n::t_fmt(
                    "tui.infer.error.runtime_http",
                    &[("status", &status_str), ("detail", &detail)],
                ));
            }

            let parsed: WorkResponsePayload = resp.json().await.map_err(|_| {
                arkhe_l10n::t("tui.infer.error.runtime_invalid_response").to_string()
            })?;

            let record_hash = parsed
                .record_hash
                .as_deref()
                .and_then(parse_hash32)
                .ok_or_else(|| {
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

fn legacy_http_allowed() -> bool {
    cfg!(any(test, feature = "test-utils"))
        || std::env::var("ARKHE_ALLOW_LEGACY_HTTP")
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false)
}

fn now_ns() -> Option<u64> {
    let dur = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    u64::try_from(dur.as_nanos()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_federation_proto::tonic::{self, Request, Response, Status};
    use arkhe_federation_proto::{
        verify_host_telemetry_bundle, verify_work_intent, ExecutionReceipt, FormalVerdict,
        SubmitCognitionHandoffRequest, SubmitCognitionHandoffResponse, SubmitFederatedWorkRequest,
        SubmitFederatedWorkResponse, SubmitWorkRequest, SubmitWorkResponse, WorkSubmissionService,
        WorkSubmissionServiceServer, PROTOCOL_VERSION,
    };
    use rcgen::{BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, KeyPair};
    use tokio::net::TcpListener;
    use tokio_stream::wrappers::TcpListenerStream;

    struct SeamWorkServer {
        trusted_key: arkhe_federation_proto::ed25519_dalek::VerifyingKey,
    }

    #[tonic::async_trait]
    impl WorkSubmissionService for SeamWorkServer {
        async fn submit_work(
            &self,
            request: Request<SubmitWorkRequest>,
        ) -> Result<Response<SubmitWorkResponse>, Status> {
            let req = request.into_inner();
            if req.protocol_version != PROTOCOL_VERSION {
                return Err(Status::failed_precondition("protocol_version mismatch"));
            }
            let intent = req
                .intent
                .ok_or_else(|| Status::invalid_argument("intent ausente"))?;
            verify_work_intent(&intent, &self.trusted_key)
                .map_err(|e| Status::unauthenticated(e.to_string()))?;
            let telemetry = req
                .telemetry_attestation
                .ok_or_else(|| Status::invalid_argument("telemetry_attestation ausente"))?;
            let intent_digest: [u8; 32] = intent
                .canonical_digest
                .as_slice()
                .try_into()
                .map_err(|_| Status::invalid_argument("intent_digest inválido"))?;
            verify_host_telemetry_bundle(&telemetry, &self.trusted_key, &intent_digest)
                .map_err(|e| Status::unauthenticated(e.to_string()))?;

            Ok(Response::new(SubmitWorkResponse {
                protocol_version: PROTOCOL_VERSION.to_string(),
                receipt: Some(ExecutionReceipt {
                    protocol_version: PROTOCOL_VERSION.to_string(),
                    receipt_id: "rcpt-tui-mtls-1".to_string(),
                    intent_digest: intent.canonical_digest,
                    evidence_record_hash: vec![0x42; 32],
                    canonical_digest: vec![0x99; 32],
                    status: "COMMITTED".to_string(),
                    ..Default::default()
                }),
                evidence: None,
                verdict: Some(FormalVerdict {
                    protocol_version: PROTOCOL_VERSION.to_string(),
                    verdict_code: 0,
                    ..Default::default()
                }),
                authenticated_actor: "arkhe-cli-tui.local".to_string(),
            }))
        }

        async fn submit_federated_work(
            &self,
            _request: Request<SubmitFederatedWorkRequest>,
        ) -> Result<Response<SubmitFederatedWorkResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }

        async fn submit_cognition_handoff(
            &self,
            _request: Request<SubmitCognitionHandoffRequest>,
        ) -> Result<Response<SubmitCognitionHandoffResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }
    }

    #[test]
    fn mtls_work_submission_roundtrip() {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let mut ca_dn = DistinguishedName::new();
        ca_dn.push(DnType::CommonName, "arkhe-tui-seam-ca");
        ca_params.distinguished_name = ca_dn;
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_pem = ca_cert.pem().into_bytes();

        let issue = |cn: &str| {
            let key = KeyPair::generate().unwrap();
            let mut params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CommonName, cn);
            params.distinguished_name = dn;
            let cert = params.signed_by(&key, &ca_cert, &ca_key).unwrap();
            MtlsMaterials {
                ca_cert_pem: ca_pem.clone(),
                cert_pem: cert.pem().into_bytes(),
                key_pem: key.serialize_pem().into_bytes(),
            }
        };

        let server_mtls = issue("arkhe-runtime.local");
        let client_mtls = issue("arkhe-cli-tui.local");
        let signing_key = SigningKey::from_bytes(&[19u8; 32]);
        let trusted_key = signing_key.verifying_key();

        let (addr_tx, addr_rx) = std::sync::mpsc::channel();
        let srv_thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                addr_tx.send(addr).unwrap();
                let incoming = TcpListenerStream::new(listener);
                tonic::transport::Server::builder()
                    .tls_config(server_mtls.server_tls_config())
                    .unwrap()
                    .add_service(WorkSubmissionServiceServer::new(SeamWorkServer {
                        trusted_key,
                    }))
                    .serve_with_incoming(incoming)
                    .await
                    .unwrap();
            });
        });

        let addr = addr_rx.recv().unwrap();
        let config = RuntimeConfig::new("http://127.0.0.1:8080")
            .with_runtime_url(Some(format!("https://{addr}")));
        let source = RuntimeDataSource::from_config_without_polling(config).with_grpc_config(
            RuntimeGrpcConfig {
                endpoint: format!("https://{addr}"),
                server_domain: "localhost".to_string(),
                mtls: client_mtls,
                signing_key,
                tenant_id: "default".to_string(),
            },
        );
        // Simula conexão ativa com arkhe-os-core para exercitar a submissão mTLS gRPC.
        if let Ok(mut guard) = source.snapshot.write() {
            guard.connection = ConnectionInfo::live(
                "http://127.0.0.1:8080".to_string(),
                Some(format!("https://{addr}")),
            );
        }

        let res = source
            .execute("verificar malha mTLS gRPC", "simulate")
            .expect("submissão mTLS gRPC deve retornar InferenceResult válido");
        assert_eq!(res.record_hash, [0x42; 32]);
        assert_eq!(res.execution_receipt_digest, Some([0x99; 32]));
        assert_eq!(res.formal_verdict.as_deref(), Some("OK"));
        assert!(!res.is_demo);
        drop(srv_thread);
    }
}
