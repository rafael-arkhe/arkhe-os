use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::data::{
    ArkheStatus, BudgetState, ConnectionInfo, CostEstimate, DataSource, DataSourceMode, Gate,
    GlobalState, InferenceResult, Invariant, InvariantCategory, TelemetryState, WormEvent,
    WormEventKind,
};

pub const DEFAULT_ENDPOINT: &str = "http://127.0.0.1:8080";
pub const DEFAULT_POLL_TIMEOUT: Duration = Duration::from_millis(800);
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(2);
pub const DEFAULT_EXECUTE_TIMEOUT: Duration = Duration::from_secs(15);
pub const DEFAULT_WORMGRAPH_POLL_LIMIT: usize = 50;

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
    #[serde(default)]
    pub record_hash: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BudgetDto {
    pub configured: bool,
    pub used: f64,
    pub total: f64,
    #[serde(default)]
    pub unit: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WormEventDto {
    pub sequence: u64,
    pub kind: String,
    pub summary: String,
    pub cid: String,
    pub timestamp_ns: u64,
    #[serde(default)]
    pub payload_hex: Option<String>,
    #[serde(default)]
    pub record_hash: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
enum WormEventsWire {
    Envelope {
        total: u64,
        events: Vec<WormEventDto>,
    },
    List(Vec<WormEventDto>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvariantDto {
    pub id: String,
    pub statement: String,
    pub falsifier: String,
    pub category: String,
    pub status: String,
}

#[derive(Debug, Clone)]
struct RuntimeSnapshot {
    connection: ConnectionInfo,
    state: GlobalState,
    gates: Vec<Gate>,
    worm_events: Vec<WormEvent>,
    invariants: Vec<Invariant>,
}

impl RuntimeSnapshot {
    fn disconnected(config: &RuntimeConfig, reason: impl Into<String>) -> Self {
        let state = GlobalState {
            status: ArkheStatus::Failed,
            trust_anchor: None,
            budget_used: 0.0,
            budget_total: 0.0,
            budget_state: BudgetState::Unavailable,
            last_check_ns: now_ns(),
            gates_ok: 0,
            gates_total: 0,
            invariants_ok: 0,
            invariants_total: 0,
            events_total: 0,
            wormgraph_telemetry: TelemetryState::Unavailable,
            invariants_telemetry: TelemetryState::Unavailable,
        };
        Self {
            connection: ConnectionInfo::disconnected(
                config.endpoint.clone(),
                config.runtime_url.clone(),
                reason,
            ),
            state,
            gates: Vec::new(),
            worm_events: Vec::new(),
            invariants: Vec::new(),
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
        .map(|(idx, component)| {
            let parsed_hash = component
                .record_hash
                .as_deref()
                .and_then(parse_nonzero_hash32);
            let status = if parsed_hash.is_some()
                && component.state.trim().eq_ignore_ascii_case("VERIFIED")
            {
                ArkheStatus::Verified
            } else {
                map_component_state(&component.state)
            };
            Gate {
                id: u8::try_from(idx).unwrap_or(u8::MAX),
                name: component.name.clone(),
                status,
                detail: component.detail.clone(),
                record_hash: parsed_hash,
            }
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
    } else if gates.iter().all(|g| g.status == ArkheStatus::Verified) {
        ArkheStatus::Verified
    } else if gates.iter().any(|g| g.status == ArkheStatus::Verified) {
        ArkheStatus::Partial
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
        budget_state: BudgetState::Unavailable,
        last_check_ns: now_ns(),
        gates_ok,
        gates_total: gates.len(),
        invariants_ok: 0,
        invariants_total: 0,
        events_total: 0,
        wormgraph_telemetry: TelemetryState::Unavailable,
        invariants_telemetry: TelemetryState::Unavailable,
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

    let (mut state, gates) = map_components(&components, config.trust_anchor.as_deref());

    let budget_url = format!("{base}/v1/budget");
    let wormgraph_url = format!("{base}/v1/wormgraph/events?limit={DEFAULT_WORMGRAPH_POLL_LIMIT}");
    let invariants_url = format!("{base}/v1/invariants");

    let (budget_opt, wormgraph_opt, invariants_opt) = tokio::join!(
        fetch_optional_json::<BudgetDto>(client, &budget_url),
        fetch_optional_json::<WormEventsWire>(client, &wormgraph_url),
        fetch_optional_json::<Vec<InvariantDto>>(client, &invariants_url),
    );

    if let Some(budget) = budget_opt {
        if budget.used.is_finite()
            && budget.total.is_finite()
            && budget.used >= 0.0
            && budget.total >= 0.0
        {
            if budget.configured {
                state.budget_used = budget.used;
                state.budget_total = budget.total;
                state.budget_state = BudgetState::Configured;
            } else {
                state.budget_used = 0.0;
                state.budget_total = 0.0;
                state.budget_state = BudgetState::Unconfigured;
            }
        } else {
            state.budget_state = BudgetState::Unavailable;
        }
    } else {
        state.budget_state = BudgetState::Unavailable;
    }

    let worm_events = match wormgraph_opt {
        Some(wire) => {
            let (total, raw_events) = match wire {
                WormEventsWire::Envelope { total, events } => (total, events),
                WormEventsWire::List(events) => (events.len() as u64, events),
            };
            let mut mapped: Vec<WormEvent> = raw_events.into_iter().map(map_worm_event).collect();
            mapped.sort_by_key(|b| std::cmp::Reverse(b.sequence));
            state.events_total = total.max(mapped.len() as u64);
            state.wormgraph_telemetry = TelemetryState::Available;
            mapped
        }
        None => {
            state.events_total = 0;
            state.wormgraph_telemetry = TelemetryState::Unavailable;
            Vec::new()
        }
    };

    let invariants = match invariants_opt {
        Some(raw_invs) => {
            let mapped: Vec<Invariant> = raw_invs.into_iter().map(map_invariant).collect();
            state.invariants_total = mapped.len();
            state.invariants_ok = mapped
                .iter()
                .filter(|inv| inv.status == ArkheStatus::Verified)
                .count();
            state.invariants_telemetry = TelemetryState::Available;
            mapped
        }
        None => {
            state.invariants_total = 0;
            state.invariants_ok = 0;
            state.invariants_telemetry = TelemetryState::Unavailable;
            Vec::new()
        }
    };

    RuntimeSnapshot {
        connection: ConnectionInfo::live(config.endpoint.clone(), config.runtime_url.clone()),
        state,
        gates,
        worm_events,
        invariants,
    }
}

async fn fetch_optional_json<T: serde::de::DeserializeOwned>(
    client: &reqwest::Client,
    url: &str,
) -> Option<T> {
    let resp = client.get(url).send().await.ok()?;
    if resp.status() == reqwest::StatusCode::NOT_FOUND || !resp.status().is_success() {
        return None;
    }
    resp.json::<T>().await.ok()
}

fn map_worm_event_kind(raw: &str) -> WormEventKind {
    match raw.trim().to_ascii_uppercase().as_str() {
        "BOOT" | "0" => WormEventKind::Boot,
        "VERIFY_OK" | "VERIFYOK" | "1" => WormEventKind::VerifyOk,
        "VERIFY_FAIL" | "VERIFYFAIL" | "2" => WormEventKind::VerifyFail,
        "SIGN" | "3" => WormEventKind::Sign,
        "REKOR" | "4" => WormEventKind::Rekor,
        "IDE" | "IDENTITY_DISRUPTION" | "IDENTITYDISRUPTION" | "5" => {
            WormEventKind::IdentityDisruption
        }
        "DEFENSE" | "DEFENSE_REFORMULATION" | "DEFENSEREFORMULATION" | "6" => {
            WormEventKind::DefenseReformulation
        }
        "MONITOR" | "MONITOR_FAILURE_MODE" | "MONITORFAILUREMODE" | "7" => {
            WormEventKind::MonitorFailureMode
        }
        _ => WormEventKind::Boot,
    }
}

fn map_worm_event(dto: WormEventDto) -> WormEvent {
    WormEvent {
        sequence: dto.sequence,
        kind: map_worm_event_kind(&dto.kind),
        summary: dto.summary,
        cid: dto.cid,
        timestamp_ns: dto.timestamp_ns,
        payload_hex: dto.payload_hex,
    }
}

fn map_invariant_category(raw: &str) -> InvariantCategory {
    match raw.trim().to_ascii_uppercase().as_str() {
        "SAFETY" => InvariantCategory::Safety,
        "AUDIT" | "AUDITABILITY" => InvariantCategory::Auditability,
        "GOV" | "GOVERNANCE" => InvariantCategory::Governance,
        "CRYPTO" | "CRYPTOGRAPHY" => InvariantCategory::Cryptography,
        _ => InvariantCategory::Auditability,
    }
}

fn map_invariant_status(raw: &str) -> ArkheStatus {
    match raw.trim().to_ascii_uppercase().as_str() {
        "VERIFIED" | "OK" | "PASS" => ArkheStatus::Verified,
        "PARTIAL" | "DEGRADED" => ArkheStatus::Partial,
        "FAILED" | "FAIL" | "ERROR" => ArkheStatus::Failed,
        "PENDING" => ArkheStatus::Pending,
        "BLOCKED" => ArkheStatus::Blocked,
        _ => ArkheStatus::Nonexistent,
    }
}

fn map_invariant(dto: InvariantDto) -> Invariant {
    Invariant {
        id: dto.id,
        statement: dto.statement,
        falsifier: dto.falsifier,
        category: map_invariant_category(&dto.category),
        status: map_invariant_status(&dto.status),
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

    fn worm_events(&self, limit: usize) -> Vec<WormEvent> {
        if limit == 0 {
            return Vec::new();
        }
        self.snapshot
            .read()
            .map(|s| s.worm_events.iter().take(limit).cloned().collect())
            .unwrap_or_default()
    }

    fn invariants(&self) -> Vec<Invariant> {
        self.snapshot
            .read()
            .map(|s| s.invariants.clone())
            .unwrap_or_default()
    }

    fn estimate_cost(&self, prompt: &str, _capability: &str) -> CostEstimate {
        let state = self.global_state();
        let tokens = (prompt.chars().count() / 4).max(1);
        let estimated = (tokens as f64 / 1000.0) * 0.001;
        let (available, exceeds) = match state.budget_state {
            BudgetState::Configured => {
                let avail = (state.budget_total - state.budget_used).max(0.0);
                (avail, estimated > avail)
            }
            BudgetState::Unconfigured | BudgetState::Unavailable => (0.0, false),
        };
        CostEstimate {
            estimated_cost: estimated,
            budget_available: available,
            exceeds,
            unit: "USD",
            budget_state: state.budget_state,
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

        let work_url = format!("{}/v1/work", runtime_url.trim_end_matches('/'));
        let trust_anchor = self.global_state().trust_anchor;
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

fn parse_nonzero_hash32(hex_str: &str) -> Option<[u8; 32]> {
    let bytes = parse_hash32(hex_str)?;
    if bytes.iter().any(|&b| b != 0) {
        Some(bytes)
    } else {
        None
    }
}

fn now_ns() -> Option<u64> {
    let dur = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    u64::try_from(dur.as_nanos()).ok()
}
