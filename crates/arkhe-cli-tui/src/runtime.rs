use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arkhe_os_core::telemetry::{current_traceparent, parse_traceparent_str};

use arkhe_runtime_client::{
    ArkheRuntimeClient, ProposedWork, RuntimeClientError, RuntimeCredentialProvider,
    TelemetryInput, WorkExecutionResponse, WorkIntentType,
};

use crate::data::{
    normalize_tau_label, AcalSnapshotState, ArkheStatus, BudgetStatus, ConnectionInfo,
    CostEstimate, CostVerdict, DataSource, DataSourceMode, Gate, GlobalState, InferenceResult,
    Invariant, TelemetryCapabilities, WormEvent,
};
pub use crate::runtime_mapping::{
    map_component_state, map_components, BudgetDto, ComponentStatusDto, InvariantDto, WormEventDto,
};
use crate::runtime_mapping::{
    map_invariant, map_worm_event, parse_hash32, RuntimeSnapshot, WorkAcalEnvelope, WormEventsWire,
};
pub use crate::runtime_net::{
    build_http_client, read_bounded_body, validate_hostname_policy, validate_http_endpoint,
    validate_resolved_ip, SafeDnsResolver, MAX_HTTP_RESPONSE_BYTES,
};

pub const DEFAULT_ENDPOINT: &str = "http://127.0.0.1:8081";
pub const DEFAULT_POLL_TIMEOUT: Duration = Duration::from_millis(800);
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(2);
pub const DEFAULT_EXECUTE_TIMEOUT: Duration = Duration::from_secs(15);
pub const DEFAULT_WORMGRAPH_POLL_LIMIT: usize = 50;
/// Rótulo epistêmico `τ` canônico (não auto-autorizante) anexado às submissões do `arkhe-cli-tui`.
pub const DEFAULT_TUI_TAU_EPISTEMIC_LABEL: &str = "HIPÓTESE";
/// Identificador lexical P9 do manifesto do adaptador `arkhe-cli-tui`.
pub const DEFAULT_TUI_ADAPTER_MANIFEST_ID: &str = "AOS.UCF.ADAPTER:ARKHE-CLI-TUI-01";
const MAX_SERVER_ERROR_MESSAGE_CHARS: usize = 200;

#[derive(Debug, Clone)]
pub struct RuntimeConfig {
    pub endpoint: String,
    pub runtime_url: Option<String>,
    pub trust_anchor: Option<String>,
    pub runtime_token: Option<String>,
    pub telemetry_token: Option<String>,
    pub telemetry_token_file: Option<PathBuf>,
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
            telemetry_token: None,
            telemetry_token_file: None,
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

    pub fn with_telemetry_token(mut self, token: Option<String>) -> Self {
        self.telemetry_token = token
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self
    }

    pub fn with_telemetry_token_file(mut self, path: Option<PathBuf>) -> Self {
        self.telemetry_token_file = path.filter(|p| !p.as_os_str().is_empty());
        self
    }
}

/// Lê e valida de forma fail-closed um arquivo contendo o token Bearer de telemetria.
///
/// Em sistemas Unix, rejeita arquivos acessíveis por grupo ou outros (`mode & 0o077 != 0`),
/// exigindo permissões restritas ao proprietário (ex.: `0600` ou `0400`). Nunca inclui o
/// conteúdo do token em mensagens de erro.
pub fn read_telemetry_token_file(path: &Path) -> Result<String, String> {
    let metadata = fs::metadata(path).map_err(|err| {
        format!(
            "falha ao acessar arquivo de token '{}': {err}",
            path.display()
        )
    })?;

    if !metadata.is_file() {
        return Err(format!(
            "caminho do token '{}' não é um arquivo regular",
            path.display()
        ));
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "permissões inseguras no arquivo de token '{}' (modo {:04o}; esperado 0600 ou 0400)",
                path.display(),
                mode
            ));
        }
    }

    let raw = fs::read_to_string(path)
        .map_err(|err| format!("falha ao ler arquivo de token '{}': {err}", path.display()))?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("arquivo de token '{}' está vazio", path.display()));
    }
    if trimmed.chars().any(char::is_whitespace) {
        return Err(format!(
            "arquivo de token '{}' contém espaços em branco inválidos",
            path.display()
        ));
    }

    Ok(trimmed.to_string())
}

fn resolve_telemetry_token(config: &RuntimeConfig) -> Result<Option<String>, String> {
    if let Some(path) = config.telemetry_token_file.as_deref() {
        read_telemetry_token_file(path).map(Some)
    } else {
        Ok(config.telemetry_token.clone())
    }
}

pub struct RuntimeDataSource {
    config: RuntimeConfig,
    snapshot: Arc<RwLock<RuntimeSnapshot>>,
    client: reqwest::Client,
    runtime: Arc<tokio::runtime::Runtime>,
    stop_flag: Arc<AtomicBool>,
    refresh_signal: Arc<(Mutex<u64>, Condvar)>,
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
        let client = build_http_client(config.poll_timeout, config.poll_timeout)
            .expect("construir cliente HTTP endurecido para polling");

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
            runtime,
            stop_flag: Arc::new(AtomicBool::new(false)),
            refresh_signal: Arc::new((Mutex::new(0), Condvar::new())),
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
        let refresh_signal = Arc::clone(&self.refresh_signal);
        let interval = config.poll_interval;

        let handle = thread::spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };

            let (lock, cvar) = &*refresh_signal;
            let mut last_seq = 0u64;

            while !stop_flag.load(Ordering::Relaxed) {
                let guard = match lock.lock() {
                    Ok(g) => g,
                    Err(poisoned) => poisoned.into_inner(),
                };
                let (guard, _) = match cvar.wait_timeout_while(guard, interval, |seq| {
                    *seq == last_seq && !stop_flag.load(Ordering::Relaxed)
                }) {
                    Ok(res) => res,
                    Err(poisoned) => poisoned.into_inner(),
                };
                last_seq = *guard;
                drop(guard);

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
        let (lock, cvar) = &*self.refresh_signal;
        if let Ok(_guard) = lock.lock() {
            cvar.notify_all();
        }
        if let Some(handle) = self.poller.take() {
            let _ = handle.join();
        }
    }
}

static TRACE_FALLBACK_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Captura o cabeçalho W3C `traceparent` do contexto OpenTelemetry ativo ou gera
/// um identificador W3C válido (`00-<32hex>-<16hex>-01`) para o ciclo atual de
/// polling quando a TUI executa sem subscriber OTel configurado.
///
/// Complexidade: `O(1)` em tempo e espaço (string fixa de 55 bytes).
pub fn snapshot_traceparent() -> String {
    if let Some(raw) = current_traceparent() {
        let trimmed = raw.trim();
        if parse_traceparent_str(trimmed).is_some() {
            return trimmed.to_ascii_lowercase();
        }
    }

    let seq = TRACE_FALLBACK_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"arkhe-cli-tui:w3c-traceparent:v1");
    hasher.update(&seq.to_le_bytes());
    hasher.update(&pid.to_le_bytes());
    hasher.update(&nanos.to_le_bytes());
    let digest = hasher.finalize();
    let bytes = digest.as_bytes();

    let mut trace_id = [0u8; 16];
    trace_id.copy_from_slice(&bytes[0..16]);
    if trace_id.iter().all(|&b| b == 0) {
        trace_id[15] = 1;
    }

    let mut parent_id = [0u8; 8];
    parent_id.copy_from_slice(&bytes[16..24]);
    if parent_id.iter().all(|&b| b == 0) {
        parent_id[7] = 1;
    }

    format!("00-{}-{}-01", hex::encode(trace_id), hex::encode(parent_id))
}

/// Constrói uma requisição `GET` de telemetria aplicando autenticação Bearer
/// (quando configurada) e propagação fail-closed do cabeçalho W3C `traceparent`.
pub fn build_telemetry_get(
    client: &reqwest::Client,
    url: &str,
    bearer_token: Option<&str>,
    traceparent: &str,
) -> reqwest::RequestBuilder {
    let mut req = client.get(url);
    if let Some(token) = bearer_token {
        req = req.bearer_auth(token);
    }
    let trimmed = traceparent.trim();
    if parse_traceparent_str(trimmed).is_some() {
        req = req.header("traceparent", trimmed.to_ascii_lowercase());
    }
    req
}

async fn fetch_snapshot(client: &reqwest::Client, config: &RuntimeConfig) -> RuntimeSnapshot {
    let validated_endpoint = match validate_http_endpoint(&config.endpoint) {
        Ok(url) => url,
        Err(err) => {
            return RuntimeSnapshot::disconnected(config, format!("endpoint inválido: {err}"));
        }
    };
    let base = validated_endpoint.as_str().trim_end_matches('/');
    let status_url = format!("{base}/status");

    let telemetry_token = match resolve_telemetry_token(config) {
        Ok(token) => token,
        Err(err) => {
            return RuntimeSnapshot::auth_failure(config, DataSourceMode::Unauthorized, err);
        }
    };
    let (traceparent, tracestate) = snapshot_trace_context();
    let status_req = build_telemetry_get_with_context(
        client,
        &status_url,
        telemetry_token.as_deref(),
        &traceparent,
        tracestate.as_deref(),
    );
    let poll_started = Instant::now();
    let status_resp = match status_req.send().await {
        Ok(resp) => resp,
        Err(err) => {
            return RuntimeSnapshot::disconnected(config, format!("GET /status: {err}"));
        }
    };
    let poll_latency_ms = poll_started.elapsed().as_secs_f64() * 1000.0;

    if !status_resp.status().is_success() {
        let status = status_resp.status();
        let body = match read_bounded_body(status_resp, MAX_HTTP_RESPONSE_BYTES).await {
            Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
            Err(err) => err,
        };
        let reason = extract_server_error_message(status, &body, telemetry_token.as_deref());
        return match status {
            reqwest::StatusCode::UNAUTHORIZED | reqwest::StatusCode::FORBIDDEN => {
                RuntimeSnapshot::auth_failure(config, DataSourceMode::Unauthorized, reason)
            }
            reqwest::StatusCode::SERVICE_UNAVAILABLE => {
                RuntimeSnapshot::auth_failure(config, DataSourceMode::AuthMisconfigured, reason)
            }
            _ => RuntimeSnapshot::disconnected(config, reason),
        };
    }

    let status_bytes = match read_bounded_body(status_resp, MAX_HTTP_RESPONSE_BYTES).await {
        Ok(bytes) => bytes,
        Err(err) => {
            return RuntimeSnapshot::disconnected(config, format!("GET /status: {err}"));
        }
    };
    let components: Vec<ComponentStatusDto> = match serde_json::from_slice(&status_bytes) {
        Ok(items) => items,
        Err(err) => {
            return RuntimeSnapshot::disconnected(config, format!("GET /status JSON: {err}"));
        }
    };

    let (mut state, gates) = map_components(&components, config.trust_anchor.as_deref());

    let budget_url = format!("{base}/v1/budget");
    let wormgraph_url = format!("{base}/v1/wormgraph/events?limit={DEFAULT_WORMGRAPH_POLL_LIMIT}");
    let invariants_url = format!("{base}/v1/invariants");
    let acal_url = config
        .runtime_url
        .as_deref()
        .map(validate_http_endpoint)
        .transpose()
        .ok()
        .flatten()
        .map(|url| format!("{}/v1/acal/snapshot", url.as_str().trim_end_matches('/')))
        .or_else(|| {
            if config.runtime_url.is_none() {
                Some(format!("{base}/v1/acal/snapshot"))
            } else {
                None
            }
        });

    let telemetry_token_ref = telemetry_token.as_deref();
    let acal_token = config.runtime_token.as_deref().or(telemetry_token_ref);
    let acal_fut = async {
        match acal_url.as_deref() {
            Some(url) => {
                fetch_optional_json::<AcalSnapshotState>(
                    client,
                    url,
                    acal_token,
                    &traceparent,
                    tracestate.as_deref(),
                )
                .await
            }
            None => None,
        }
    };
    let (budget_opt, wormgraph_opt, invariants_opt, acal_opt) = tokio::join!(
        fetch_optional_json::<BudgetDto>(
            client,
            &budget_url,
            telemetry_token_ref,
            &traceparent,
            tracestate.as_deref(),
        ),
        fetch_optional_json::<WormEventsWire>(
            client,
            &wormgraph_url,
            telemetry_token_ref,
            &traceparent,
            tracestate.as_deref(),
        ),
        fetch_optional_json::<Vec<InvariantDto>>(
            client,
            &invariants_url,
            telemetry_token_ref,
            &traceparent,
            tracestate.as_deref(),
        ),
        acal_fut,
    );

    state.acal = acal_opt;

    let mut capabilities = TelemetryCapabilities::none();

    if let Some(budget) = budget_opt {
        if budget.configured
            && budget.used.is_finite()
            && budget.total.is_finite()
            && budget.used >= 0.0
            && budget.total >= 0.0
        {
            state.budget = BudgetStatus::from_amounts(budget.used, budget.total);
            capabilities.budget = true;
        } else {
            state.budget = BudgetStatus::Unavailable;
        }
    } else {
        state.budget = BudgetStatus::Unavailable;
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
            capabilities.wormgraph = true;
            mapped
        }
        None => {
            state.events_total = 0;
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
            capabilities.invariants = true;
            mapped
        }
        None => {
            state.invariants_total = 0;
            state.invariants_ok = 0;
            Vec::new()
        }
    };

    RuntimeSnapshot {
        connection: ConnectionInfo::live(config.endpoint.clone(), config.runtime_url.clone()),
        capabilities,
        state,
        gates,
        worm_events,
        invariants,
        last_poll_latency_ms: Some(poll_latency_ms),
    }
}

/// Coleta métricas reais de CPU (%), memória (%) e conexões TCP ativas do host local
/// sem fabricar valores constantes sintéticos.
fn collect_real_host_telemetry(
    prompt: &str,
    capability: &str,
    trust_anchor: Option<&str>,
    measured_latency_ms: Option<f64>,
) -> TelemetryInput {
    let cpu_usage = read_host_cpu_usage_pct().unwrap_or(0.0);
    let memory_usage = read_host_memory_usage_pct().unwrap_or(0.0);
    let active_connections = read_host_active_tcp_connections().unwrap_or(1) as f64;
    let network_latency = measured_latency_ms
        .filter(|ms| ms.is_finite() && *ms >= 0.0)
        .unwrap_or(0.0);

    TelemetryInput {
        cpu_usage,
        network_latency,
        active_connections,
        memory_usage,
        external_goal: Some(prompt.to_string()),
        scenario_id: Some(capability.to_string()),
        scenario_metadata: Some(serde_json::json!({
            "source": "arkhe-cli-tui",
            "capability": capability,
            "trust_anchor": trust_anchor,
            "telemetry_origin": "host_proc_and_poll_rtt",
            "tau_epistemic_label": DEFAULT_TUI_TAU_EPISTEMIC_LABEL,
            "adapter_manifest_id": DEFAULT_TUI_ADAPTER_MANIFEST_ID,
        })),
    }
}

fn read_host_cpu_usage_pct() -> Option<f64> {
    let raw = fs::read_to_string("/proc/loadavg").ok()?;
    let load_1m: f64 = raw.split_whitespace().next()?.parse().ok()?;
    if !load_1m.is_finite() || load_1m < 0.0 {
        return None;
    }
    let cpus = thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1) as f64;
    Some(((load_1m / cpus) * 100.0).clamp(0.0, 100.0))
}

fn read_host_memory_usage_pct() -> Option<f64> {
    let raw = fs::read_to_string("/proc/meminfo").ok()?;
    let mut total_kb: Option<f64> = None;
    let mut avail_kb: Option<f64> = None;
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_kb = rest.split_whitespace().next().and_then(|v| v.parse().ok());
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail_kb = rest.split_whitespace().next().and_then(|v| v.parse().ok());
        }
        if total_kb.is_some() && avail_kb.is_some() {
            break;
        }
    }
    let total = total_kb.filter(|v| v.is_finite() && *v > 0.0)?;
    let avail = avail_kb.filter(|v| v.is_finite() && *v >= 0.0)?;
    let used_pct = ((total - avail).max(0.0) / total) * 100.0;
    Some(used_pct.clamp(0.0, 100.0))
}

fn read_host_active_tcp_connections() -> Option<usize> {
    let mut count = 0usize;
    let mut any_readable = false;
    for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
        if let Ok(raw) = fs::read_to_string(path) {
            any_readable = true;
            // Estado `01` em `/proc/net/tcp*` corresponde a TCP_ESTABLISHED.
            count += raw
                .lines()
                .skip(1)
                .filter(|line| line.split_whitespace().nth(3) == Some("01"))
                .count();
        }
    }
    if any_readable {
        Some(count.max(1))
    } else {
        None
    }
}

fn extract_server_error_message(
    status: reqwest::StatusCode,
    body: &str,
    telemetry_token: Option<&str>,
) -> String {
    let prefix = format!("GET /status HTTP {}", status.as_u16());
    let raw_message = serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|val| {
            let code = val
                .get("error")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let message = val
                .get("message")
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            match (code, message) {
                (Some(c), Some(m)) => Some(format!("{c}: {m}")),
                (None, Some(m)) => Some(m.to_string()),
                (Some(c), None) => Some(c.to_string()),
                (None, None) => None,
            }
        })
        .unwrap_or_else(|| body.to_string());

    let redacted = match telemetry_token.filter(|t| !t.is_empty()) {
        Some(tok) => raw_message.replace(tok, "[REDACTED]"),
        None => raw_message,
    };

    let cleaned: String = redacted
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let normalized = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if normalized.is_empty() {
        return prefix;
    }

    let truncated = if normalized.chars().count() > MAX_SERVER_ERROR_MESSAGE_CHARS {
        let head: String = normalized
            .chars()
            .take(MAX_SERVER_ERROR_MESSAGE_CHARS)
            .collect();
        format!("{head}...")
    } else {
        normalized
    };

    format!("{prefix}: {truncated}")
}

/// Captura o contexto W3C (`traceparent` e, quando presente, `tracestate`) do span
/// OpenTelemetry ativo via `arkhe_os_core::telemetry::capture_context()`, recorrendo
/// a `snapshot_traceparent()` quando não há span ativo (sem enviar `tracestate` órfão).
///
/// Complexidade: `O(1)` em tempo e espaço por ciclo de polling.
fn snapshot_trace_context() -> (String, Option<String>) {
    let context = arkhe_os_core::telemetry::capture_context();
    if let Some(raw_tp) = context.get("traceparent") {
        let trimmed_tp = raw_tp.trim();
        if parse_traceparent_str(trimmed_tp).is_some() {
            let tracestate = context
                .get("tracestate")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            return (trimmed_tp.to_ascii_lowercase(), tracestate);
        }
    }
    (snapshot_traceparent(), None)
}

fn build_telemetry_get_with_context(
    client: &reqwest::Client,
    url: &str,
    bearer_token: Option<&str>,
    traceparent: &str,
    tracestate: Option<&str>,
) -> reqwest::RequestBuilder {
    let mut req = build_telemetry_get(client, url, bearer_token, traceparent);
    if parse_traceparent_str(traceparent.trim()).is_some() {
        if let Some(ts) = tracestate.map(str::trim).filter(|s| !s.is_empty()) {
            req = req.header("tracestate", ts);
        }
    }
    req
}

async fn fetch_optional_json<T: serde::de::DeserializeOwned>(
    client: &reqwest::Client,
    url: &str,
    bearer_token: Option<&str>,
    traceparent: &str,
    tracestate: Option<&str>,
) -> Option<T> {
    let req = build_telemetry_get_with_context(client, url, bearer_token, traceparent, tracestate);
    let resp = req.send().await.ok()?;
    if resp.status() == reqwest::StatusCode::NOT_FOUND || !resp.status().is_success() {
        return None;
    }
    let bytes = read_bounded_body(resp, MAX_HTTP_RESPONSE_BYTES)
        .await
        .ok()?;
    serde_json::from_slice::<T>(&bytes).ok()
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

    fn capabilities(&self) -> TelemetryCapabilities {
        self.snapshot
            .read()
            .map(|s| s.capabilities)
            .unwrap_or_else(|_| TelemetryCapabilities::none())
    }

    fn refresh(&self) {
        if self.poller.is_some() {
            let (lock, cvar) = &*self.refresh_signal;
            let mut seq = match lock.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            *seq = seq.wrapping_add(1);
            cvar.notify_all();
        } else {
            self.poll_once();
        }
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
        let disconnected = self.connection_info().mode != DataSourceMode::Live;
        let (budget_available, verdict) = if disconnected || self.config.runtime_url.is_none() {
            (0.0, CostVerdict::Blocked)
        } else {
            state.budget.evaluate_cost(estimated)
        };
        CostEstimate {
            estimated_cost: estimated,
            budget_available,
            verdict,
            unit: "USD",
        }
    }

    fn execute(&self, prompt: &str, capability: &str) -> Result<InferenceResult, String> {
        if prompt.trim().is_empty() {
            return Err(arkhe_l10n::t("tui.infer.error.empty_prompt").to_string());
        }

        let conn = self.connection_info();
        if conn.is_auth_failure() {
            return Err(arkhe_l10n::t("tui.infer.error.auth_required").to_string());
        }
        if conn.mode != DataSourceMode::Live {
            return Err(arkhe_l10n::t("tui.infer.error.disconnected").to_string());
        }

        let Some(runtime_url) = self.config.runtime_url.as_deref() else {
            return Err(arkhe_l10n::t("tui.infer.error.no_runtime").to_string());
        };
        let validated_runtime_url = validate_http_endpoint(runtime_url)
            .map_err(|err| format!("runtime_url inválida: {err}"))?;
        let runtime_base = validated_runtime_url.as_str().trim_end_matches('/');

        let work_url = format!("{runtime_base}/v1/work");
        let trust_anchor = self.global_state().trust_anchor;
        let requested_by = trust_anchor
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("arkhe-cli-tui")
            .to_string();
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);

        let measured_latency_ms = self
            .snapshot
            .read()
            .ok()
            .and_then(|s| s.last_poll_latency_ms);
        let mut work = ProposedWork::from_prompt(
            requested_by.clone(),
            prompt,
            capability,
            trust_anchor.as_deref(),
            now_secs,
        );
        if capability.trim().eq_ignore_ascii_case("text_generation") {
            work.intent.intent_type = WorkIntentType::DraftDocument;
        }
        work.telemetry = Some(collect_real_host_telemetry(
            prompt,
            capability,
            trust_anchor.as_deref(),
            measured_latency_ms,
        ));

        let credentials = match std::env::var("ARKHE_RUNTIME_DELEGATION_KEY")
            .ok()
            .filter(|k| !k.trim().is_empty())
        {
            Some(key) => RuntimeCredentialProvider::signed_delegation(key.into_bytes())
                .map_err(|err| err.to_string())?,
            None => match self.config.runtime_token.as_deref() {
                Some(tok) if !tok.trim().is_empty() => {
                    RuntimeCredentialProvider::static_bearer(tok.to_string())
                }
                _ => RuntimeCredentialProvider::None,
            },
        };

        let sdk = ArkheRuntimeClient::with_credentials_and_timeout(
            runtime_url,
            credentials,
            requested_by.clone(),
            self.config.execute_timeout,
        )
        .map_err(|err| err.to_string())?;

        let mut work_value = serde_json::to_value(&work).map_err(|err| err.to_string())?;
        if let Some(obj) = work_value.as_object_mut() {
            obj.insert(
                "tau_epistemic_label".to_string(),
                serde_json::Value::String(DEFAULT_TUI_TAU_EPISTEMIC_LABEL.to_string()),
            );
            obj.insert(
                "adapter_manifest_id".to_string(),
                serde_json::Value::String(DEFAULT_TUI_ADAPTER_MANIFEST_ID.to_string()),
            );
        }

        self.runtime.block_on(async {
            let raw_response = sdk
                .submit_work_value_for_actor(&requested_by, &work_value)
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
                        &[("url", &work_url), ("detail", &other.to_string())],
                    ),
                })?;

            let mut normalized_response = raw_response.clone();
            if let Some(obj) = normalized_response.as_object_mut() {
                if obj
                    .get("acal_summary")
                    .is_some_and(serde_json::Value::is_string)
                {
                    obj.remove("acal_summary");
                }
            }
            let parsed: WorkExecutionResponse = serde_json::from_value(normalized_response)
                .map_err(|_| {
                    arkhe_l10n::t("tui.infer.error.runtime_invalid_response").to_string()
                })?;

            let acal_summary_str = raw_response
                .get("acal_summary")
                .and_then(serde_json::Value::as_str)
                .and_then(normalize_tau_label);
            let acal_eval_tau = raw_response
                .get("acal_evaluation")
                .and_then(|v| v.get("tau_label"))
                .and_then(serde_json::Value::as_str)
                .and_then(normalize_tau_label);
            let acal_envelope = WorkAcalEnvelope {
                acal_summary: raw_response
                    .get("acal_summary")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok()),
                acal_snapshot: raw_response
                    .get("acal_snapshot")
                    .cloned()
                    .and_then(|v| serde_json::from_value(v).ok()),
            };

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

            let tau_label = acal_summary_str
                .or_else(|| {
                    acal_envelope
                        .acal_summary
                        .as_ref()
                        .and_then(|s| s.resolved_tau_label())
                })
                .or_else(|| {
                    acal_envelope
                        .acal_snapshot
                        .as_ref()
                        .and_then(|s| s.resolved_tau_label())
                })
                .or(acal_eval_tau)
                .map(|raw| normalize_tau_label(raw).unwrap_or(raw).to_string());

            let schema_active = acal_envelope
                .acal_snapshot
                .as_ref()
                .and_then(|s| s.schema_active)
                .or_else(|| {
                    acal_envelope
                        .acal_summary
                        .as_ref()
                        .and_then(|s| s.resolved_schema_active())
                });
            let process_model_active = acal_envelope
                .acal_snapshot
                .as_ref()
                .and_then(|s| s.process_model_active)
                .or_else(|| {
                    acal_envelope
                        .acal_summary
                        .as_ref()
                        .and_then(|s| s.resolved_process_model_active())
                });
            let broadcast_active = acal_envelope
                .acal_snapshot
                .as_ref()
                .and_then(|s| s.broadcast_active)
                .or_else(|| {
                    acal_envelope
                        .acal_summary
                        .as_ref()
                        .and_then(|s| s.resolved_broadcast_active())
                });
            let metacognition_active = acal_envelope
                .acal_snapshot
                .as_ref()
                .and_then(|s| s.metacognition_active)
                .or_else(|| {
                    acal_envelope
                        .acal_summary
                        .as_ref()
                        .and_then(|s| s.resolved_metacognition_active())
                });

            let mut acal_degraded_modules = Vec::new();
            if schema_active == Some(false) {
                acal_degraded_modules.push("schema".to_string());
            }
            if process_model_active == Some(false) {
                acal_degraded_modules.push("process_model".to_string());
            }
            if broadcast_active == Some(false) {
                acal_degraded_modules.push("broadcast".to_string());
            }
            if metacognition_active == Some(false) {
                acal_degraded_modules.push("metacognition".to_string());
            }
            let acal_degraded = !acal_degraded_modules.is_empty();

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
                tau_label,
                acal_degraded,
                acal_degraded_modules,
                schema_active,
                process_model_active,
                broadcast_active,
                metacognition_active,
            })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    use arkhe_runtime_client::verify_delegated_runtime_token;
    use axum::{
        http::{HeaderMap, StatusCode},
        routing::{get, post},
        Json, Router,
    };
    use reqwest::dns::{Addrs, Name, Resolve, Resolving};

    #[test]
    fn arkhe_os_submits_work_via_canonical_sdk() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("tokio runtime");
        let delegation_key = "arkhe-os-canonical-sdk-test-key-32b";
        let server_key = delegation_key.as_bytes().to_vec();
        let expected_hash = [0x42u8; 32];
        let expected_hex = hex::encode(expected_hash);
        let hex_clone = expected_hex.clone();

        let (addr, server_handle) =
            rt.block_on(async move {
                let app = Router::new()
                .route("/health", get(|| async { Json(serde_json::json!({"ok": true})) }))
                .route(
                    "/status",
                    get(|| async {
                        Json(serde_json::json!([
                            {"name": "kernel", "state": "UP", "detail": "ready"},
                            {"name": "trust_anchor", "state": "UP", "detail": "arkhe:os-canonical"}
                        ]))
                    }),
                )
                .route(
                    "/v1/work",
                    post(
                        move |headers: HeaderMap, Json(mut body): Json<serde_json::Value>| {
                            let key = server_key.clone();
                            let rh = hex_clone.clone();
                            async move {
                                let auth = headers
                                    .get("authorization")
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("");
                                let token = auth.strip_prefix("Bearer ").unwrap_or("");
                                let now = SystemTime::now()
                                    .duration_since(UNIX_EPOCH)
                                    .map(|d| d.as_secs() as i64)
                                    .unwrap_or(0);
                                let claims = verify_delegated_runtime_token(token, &key, now)
                                    .expect("token HMAC delegado deve ser válido");
                                assert_eq!(claims.tenant_id, "arkhe:os-canonical");
                                let obj = body
                                    .as_object_mut()
                                    .expect("payload /v1/work deve ser objeto JSON");
                                assert_eq!(
                                    obj.remove("tau_epistemic_label")
                                        .and_then(|v| v.as_str().map(str::to_string))
                                        .as_deref(),
                                    Some(DEFAULT_TUI_TAU_EPISTEMIC_LABEL),
                                    "arkhe-cli-tui deve propagar tau_epistemic_label canônico"
                                );
                                assert_eq!(
                                    obj.remove("adapter_manifest_id")
                                        .and_then(|v| v.as_str().map(str::to_string))
                                        .as_deref(),
                                    Some(DEFAULT_TUI_ADAPTER_MANIFEST_ID),
                                    "arkhe-cli-tui deve propagar adapter_manifest_id canônico"
                                );
                                let work: ProposedWork = serde_json::from_value(body)
                                    .expect("ProposedWork canônico deve desserializar");
                                assert_eq!(work.intent.requested_by, "arkhe:os-canonical");
                                assert!(work.worker_record.is_some());
                                (
                                    StatusCode::OK,
                                    Json(serde_json::json!({
                                        "record_hash": rh,
                                        "intent_digest": work.intent.digest().to_hex(),
                                        "worker_digest": work
                                            .worker_record
                                            .as_ref()
                                            .map(|w| w.digest().to_hex())
                                            .unwrap_or_default(),
                                        "formal_verdict": "OK",
                                        "output": "canonical-sdk-ok"
                                    })),
                                )
                            }
                        },
                    ),
                );

                let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                    .await
                    .expect("bind");
                let addr = listener.local_addr().expect("addr");
                let handle = tokio::spawn(async move {
                    let _ = axum::serve(listener, app).await;
                });
                (addr, handle)
            });

        // SAFETY: teste unitário dedicado a validar integração com SDK canônico via env.
        std::env::set_var("ARKHE_RUNTIME_DELEGATION_KEY", delegation_key);
        let base = format!("http://{addr}");
        let config = RuntimeConfig::new(base.clone()).with_runtime_url(Some(base));
        let source = RuntimeDataSource::from_config_without_polling(config);
        source.poll_once();

        let result = source
            .execute("auditar postura canônica", "simulate")
            .expect("execução via ArkheRuntimeClient deve ter sucesso");
        std::env::remove_var("ARKHE_RUNTIME_DELEGATION_KEY");

        assert_eq!(result.record_hash, expected_hash);
        assert_eq!(result.formal_verdict.as_deref(), Some("OK"));
        assert_eq!(result.output, "canonical-sdk-ok");
        assert!(!result.is_demo);

        server_handle.abort();
    }

    #[test]
    fn redirect_302_does_not_forward_bearer_token() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("tokio runtime");

        let target_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let leaked_auth = Arc::new(Mutex::new(None::<String>));
        let target_hits_srv = Arc::clone(&target_hits);
        let leaked_auth_srv = Arc::clone(&leaked_auth);

        let (origin_addr, handles) = rt.block_on(async move {
            let target_app = Router::new().route(
                "/status",
                get(move |headers: HeaderMap| {
                    let hits = Arc::clone(&target_hits_srv);
                    let leaked = Arc::clone(&leaked_auth_srv);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        if let Some(auth) =
                            headers.get("authorization").and_then(|v| v.to_str().ok())
                        {
                            if let Ok(mut guard) = leaked.lock() {
                                *guard = Some(auth.to_string());
                            }
                        }
                        Json(serde_json::json!([
                            {"name": "kernel", "state": "UP", "detail": "redirected"}
                        ]))
                    }
                }),
            );
            let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind target");
            let target_addr = target_listener.local_addr().expect("target addr");
            let target_handle = tokio::spawn(async move {
                let _ = axum::serve(target_listener, target_app).await;
            });

            let redirect_location = format!("http://{target_addr}/status");
            let origin_app = Router::new().route(
                "/status",
                get(move || {
                    let loc = redirect_location.clone();
                    async move { (StatusCode::FOUND, [("location", loc)], "") }
                }),
            );
            let origin_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind origin");
            let origin_addr = origin_listener.local_addr().expect("origin addr");
            let origin_handle = tokio::spawn(async move {
                let _ = axum::serve(origin_listener, origin_app).await;
            });

            (origin_addr, (origin_handle, target_handle))
        });

        let config = RuntimeConfig::new(format!("http://{origin_addr}"))
            .with_telemetry_token(Some("token-secreto-nao-encaminhar".to_string()));
        let source = RuntimeDataSource::from_config_without_polling(config);
        source.poll_once();

        let conn = source.connection_info();
        assert_eq!(
            conn.mode,
            DataSourceMode::Disconnected,
            "redirecionamento 302 deve falhar fechado sem marcar Live"
        );
        assert_eq!(
            target_hits.load(Ordering::SeqCst),
            0,
            "Policy::none() não pode seguir redirecionamento 302 para o servidor de destino"
        );
        assert!(
            leaked_auth.lock().expect("lock").is_none(),
            "Authorization: Bearer nunca pode ser encaminhado ao destino de um 302"
        );

        handles.0.abort();
        handles.1.abort();
    }

    static PROXY_ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn http_client_ignores_env_proxy_for_bearer_token() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        struct EnvVarGuard {
            saved: Vec<(&'static str, Option<std::ffi::OsString>)>,
        }

        impl EnvVarGuard {
            fn set(vars: &[(&'static str, Option<&str>)]) -> Self {
                let mut saved = Vec::with_capacity(vars.len());
                for &(key, val) in vars {
                    saved.push((key, std::env::var_os(key)));
                    match val {
                        Some(v) => std::env::set_var(key, v),
                        None => std::env::remove_var(key),
                    }
                }
                Self { saved }
            }
        }

        impl Drop for EnvVarGuard {
            fn drop(&mut self) {
                for (key, prev) in &self.saved {
                    match prev {
                        Some(v) => std::env::set_var(key, v),
                        None => std::env::remove_var(key),
                    }
                }
            }
        }

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("tokio runtime");

        let proxy_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let proxy_captured = Arc::new(Mutex::new(Vec::<String>::new()));
        let origin_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let origin_auth = Arc::new(Mutex::new(None::<String>));

        let proxy_hits_srv = Arc::clone(&proxy_hits);
        let proxy_captured_srv = Arc::clone(&proxy_captured);
        let origin_hits_srv = Arc::clone(&origin_hits);
        let origin_auth_srv = Arc::clone(&origin_auth);

        let (origin_addr, proxy_addr, handles) = rt.block_on(async move {
            let origin_app = Router::new().route(
                "/status",
                get(move |headers: HeaderMap| {
                    let hits = Arc::clone(&origin_hits_srv);
                    let auth_slot = Arc::clone(&origin_auth_srv);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        if let Some(auth) =
                            headers.get("authorization").and_then(|v| v.to_str().ok())
                        {
                            if let Ok(mut guard) = auth_slot.lock() {
                                *guard = Some(auth.to_string());
                            }
                        }
                        Json(serde_json::json!([
                            {"name": "kernel", "state": "UP", "detail": "direct"}
                        ]))
                    }
                }),
            );
            let origin_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind origin");
            let origin_addr = origin_listener.local_addr().expect("origin addr");
            let origin_handle = tokio::spawn(async move {
                let _ = axum::serve(origin_listener, origin_app).await;
            });

            let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind proxy");
            let proxy_addr = proxy_listener.local_addr().expect("proxy addr");
            let proxy_handle = tokio::spawn(async move {
                while let Ok((mut stream, _)) = proxy_listener.accept().await {
                    proxy_hits_srv.fetch_add(1, Ordering::SeqCst);
                    let mut buf = [0u8; 4096];
                    if let Ok(n) = stream.read(&mut buf).await {
                        let raw = String::from_utf8_lossy(&buf[..n]).into_owned();
                        if let Ok(mut guard) = proxy_captured_srv.lock() {
                            guard.push(raw);
                        }
                    }
                    let _ = stream
                        .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                }
            });

            (origin_addr, proxy_addr, (origin_handle, proxy_handle))
        });

        let secret_token = "token-secreto-nao-vazar-para-proxy";
        let proxy_url = format!("http://{proxy_addr}");
        let _env_lock = PROXY_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _env_guard = EnvVarGuard::set(&[
            ("HTTP_PROXY", Some(proxy_url.as_str())),
            ("http_proxy", Some(proxy_url.as_str())),
            ("HTTPS_PROXY", Some(proxy_url.as_str())),
            ("https_proxy", Some(proxy_url.as_str())),
            ("NO_PROXY", None),
            ("no_proxy", None),
        ]);

        let config = RuntimeConfig::new(format!("http://{origin_addr}"))
            .with_telemetry_token(Some(secret_token.to_string()));
        let source = RuntimeDataSource::from_config_without_polling(config);
        source.poll_once();

        // Também valida que requisições HTTPS via build_http_client ignoram HTTPS_PROXY
        // (não enviando CONNECT nem credenciais ao proxy configurado no ambiente).
        let https_url = format!("https://127.0.0.1:{}/status", origin_addr.port());
        let _ = rt.block_on(async {
            let client = build_http_client(Duration::from_millis(200), Duration::from_millis(500))
                .expect("build_http_client");
            client
                .get(&https_url)
                .bearer_auth(secret_token)
                .send()
                .await
        });

        drop(_env_guard);

        let conn = source.connection_info();
        assert_eq!(
            proxy_hits.load(Ordering::SeqCst),
            0,
            "HTTP_PROXY/HTTPS_PROXY nunca pode receber requisições autenticadas"
        );
        let captured = proxy_captured.lock().expect("lock proxy_captured");
        assert!(
            captured.iter().all(|req| !req.contains(secret_token)),
            "Authorization: Bearer nunca pode vazar para HTTP_PROXY/HTTPS_PROXY, capturado: {captured:?}"
        );
        assert_eq!(
            conn.mode,
            DataSourceMode::Live,
            "polling direto ao servidor de origem deve permanecer Live ignorando proxy de ambiente"
        );
        assert!(
            origin_hits.load(Ordering::SeqCst) >= 1,
            "servidor de origem legítimo deve receber a requisição diretamente"
        );
        assert_eq!(
            origin_auth.lock().expect("lock origin_auth").as_deref(),
            Some("Bearer token-secreto-nao-vazar-para-proxy"),
            "token Bearer deve ser entregue apenas ao servidor de origem"
        );

        handles.0.abort();
        handles.1.abort();
    }

    #[test]
    fn oversized_status_response_fails_closed() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("tokio runtime");

        let (addr, server_handle) = rt.block_on(async move {
            let app = Router::new().route(
                "/status",
                get(|| async {
                    let padding = "A".repeat(MAX_HTTP_RESPONSE_BYTES + 1024);
                    let body =
                        format!(r#"[{{"name":"kernel","state":"UP","detail":"{padding}"}}]"#);
                    (StatusCode::OK, [("content-type", "application/json")], body)
                }),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let addr = listener.local_addr().expect("addr");
            let handle = tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });
            (addr, handle)
        });

        let config = RuntimeConfig::new(format!("http://{addr}"));
        let source = RuntimeDataSource::from_config_without_polling(config);
        source.poll_once();

        let conn = source.connection_info();
        assert_eq!(
            conn.mode,
            DataSourceMode::Disconnected,
            "resposta > 2 MiB em /status deve falhar fechado"
        );
        assert!(
            conn.error.as_deref().is_some_and(|e| e.contains("limite")),
            "erro deve indicar violação do limite de tamanho, obtido: {:?}",
            conn.error
        );

        server_handle.abort();
    }

    #[test]
    fn invalid_endpoint_fails_closed() {
        for bad in [
            "",
            "ftp://127.0.0.1:8081",
            "http://user:pass@127.0.0.1:8081",
            "http://127.0.0.1:8081?foo=bar",
            // HTTP em texto claro fora de loopback deve ser rejeitado
            "http://example.com:8081",
            "http://api.externo.example:8081",
            "http://10.0.0.5:8081",
            "http://arkhe-os.internal:8081",
            // Endereços link-local, metadados, multicast e não-especificados devem ser rejeitados
            "http://169.254.169.254",
            "https://169.254.169.254",
            "https://169.254.169.254/latest/meta-data",
            "https://169.254.170.2:8081",
            "https://[fe80::1]:8081",
            "https://[::ffff:169.254.169.254]:8081",
            "https://[fd00:ec2::254]:8081",
            "https://0.0.0.0:8081",
            "https://[::]:8081",
            "https://[::ffff:0.0.0.0]:8081",
            "https://224.0.0.1:8081",
            "https://[ff02::1]:8081",
            // Hostnames de metadados devem ser rejeitados mesmo em HTTPS
            "http://metadata.google.internal",
            "https://metadata.google.internal",
            "https://metadata.google.internal.",
            "https://metadata.goog",
            "https://metadata.azure.internal",
        ] {
            assert!(
                validate_http_endpoint(bad).is_err(),
                "endpoint '{bad}' deveria ser rejeitado"
            );
            let source = RuntimeDataSource::from_config_without_polling(RuntimeConfig::new(bad));
            source.poll_once();
            let conn = source.connection_info();
            assert_eq!(conn.mode, DataSourceMode::Disconnected);
            assert!(
                conn.error
                    .as_deref()
                    .is_some_and(|e| e.contains("endpoint inválido")),
                "endpoint '{bad}' deveria falhar na validação, obtido: {:?}",
                conn.error
            );
        }

        for ok in [
            "http://127.0.0.1:8081",
            "http://localhost:8081",
            "http://[::1]:8081",
            "https://api.externo.example:8081",
            "https://arkhe-os.example.com:8443",
            "https://10.0.0.5:8443",
            "https://127.0.0.1:8443",
        ] {
            assert!(
                validate_http_endpoint(ok).is_ok(),
                "endpoint legítimo '{ok}' deveria ser aceito, obtido: {:?}",
                validate_http_endpoint(ok)
            );
        }
    }

    struct StaticDnsResolver {
        addrs: Vec<SocketAddr>,
    }

    impl Resolve for StaticDnsResolver {
        fn resolve(&self, _name: Name) -> Resolving {
            let addrs = self.addrs.clone();
            Box::pin(async move {
                let iter: Addrs = Box::new(addrs.into_iter());
                Ok(iter)
            })
        }
    }

    fn format_error_chain(err: &dyn std::error::Error) -> String {
        let mut chain = err.to_string();
        let mut current = err.source();
        while let Some(source) = current {
            chain.push_str(" | ");
            chain.push_str(&source.to_string());
            current = source.source();
        }
        chain
    }

    #[test]
    fn dns_resolver_blocks_rebinding_to_forbidden_ips() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");

        let blocked_cases: &[(&str, Vec<SocketAddr>)] = &[
            (
                "rebind-imds.example.com",
                vec!["169.254.169.254:443".parse().expect("addr")],
            ),
            (
                "rebind-fe80.example.com",
                vec!["[fe80::1]:443".parse().expect("addr")],
            ),
            (
                "rebind-unspec-v4.example.com",
                vec!["0.0.0.0:443".parse().expect("addr")],
            ),
            (
                "rebind-unspec-v6.example.com",
                vec!["[::]:443".parse().expect("addr")],
            ),
            (
                "rebind-v4mapped.example.com",
                vec!["[::ffff:169.254.169.254]:443".parse().expect("addr")],
            ),
            (
                "rebind-aws-v6.example.com",
                vec!["[fd00:ec2::254]:443".parse().expect("addr")],
            ),
            (
                "rebind-mixed.example.com",
                vec![
                    "93.184.216.34:443".parse().expect("addr"),
                    "169.254.169.254:443".parse().expect("addr"),
                ],
            ),
            ("rebind-empty.example.com", vec![]),
        ];

        for (host, addrs) in blocked_cases {
            let resolver = SafeDnsResolver::with_resolver(Arc::new(StaticDnsResolver {
                addrs: addrs.clone(),
            }));
            let name: Name = host.parse().expect("valid dns name");
            let result = rt.block_on(resolver.resolve(name));
            assert!(
                result.is_err(),
                "resolução DNS de '{host}' para {addrs:?} deveria ser bloqueada"
            );
        }

        for (host, addrs) in [
            (
                "localhost",
                vec!["127.0.0.1:8081".parse::<SocketAddr>().expect("addr")],
            ),
            (
                "arkhe-os.example.com",
                vec!["93.184.216.34:443".parse::<SocketAddr>().expect("addr")],
            ),
        ] {
            let resolver = SafeDnsResolver::with_resolver(Arc::new(StaticDnsResolver {
                addrs: addrs.clone(),
            }));
            let name: Name = host.parse().expect("valid dns name");
            let resolved: Vec<SocketAddr> = rt
                .block_on(resolver.resolve(name))
                .expect("resolução DNS legítima deveria ser permitida")
                .collect();
            assert_eq!(resolved, addrs);
        }
    }

    #[test]
    fn build_http_client_enforces_dns_policy_fail_closed() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");

        let err = rt.block_on(async {
            let client = build_http_client(Duration::from_millis(200), Duration::from_millis(500))
                .expect("build_http_client");
            client
                .get("http://metadata.google.internal:80/status")
                .send()
                .await
                .expect_err("build_http_client deve bloquear host de metadados via SafeDnsResolver")
        });
        let chain = format_error_chain(&err);
        assert!(
            chain.contains("resolução DNS bloqueada"),
            "erro deve indicar bloqueio pelo SafeDnsResolver em build_http_client, obtido: {chain}"
        );
    }

    struct ScopedEnvVars {
        saved: Vec<(&'static str, Option<std::ffi::OsString>)>,
    }

    impl ScopedEnvVars {
        fn capture(keys: &[&'static str]) -> Self {
            let saved = keys
                .iter()
                .map(|&k| (k, std::env::var_os(k)))
                .collect::<Vec<_>>();
            Self { saved }
        }
    }

    impl Drop for ScopedEnvVars {
        fn drop(&mut self) {
            for (k, v) in &self.saved {
                match v {
                    Some(val) => std::env::set_var(k, val),
                    None => std::env::remove_var(k),
                }
            }
        }
    }

    #[test]
    fn http_proxy_env_does_not_hijack_bearer_token_or_bypass_dns() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("tokio runtime");

        let proxy_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let proxy_captured_auth = Arc::new(Mutex::new(None::<String>));
        let origin_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let origin_seen_auth = Arc::new(Mutex::new(None::<String>));

        let proxy_hits_srv = Arc::clone(&proxy_hits);
        let proxy_captured_srv = Arc::clone(&proxy_captured_auth);
        let origin_hits_srv = Arc::clone(&origin_hits);
        let origin_seen_srv = Arc::clone(&origin_seen_auth);

        let (proxy_addr, origin_addr, handles) = rt.block_on(async move {
            let proxy_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind proxy listener");
            let proxy_addr = proxy_listener.local_addr().expect("proxy addr");
            let proxy_handle = tokio::spawn(async move {
                while let Ok((mut stream, _)) = proxy_listener.accept().await {
                    proxy_hits_srv.fetch_add(1, Ordering::SeqCst);
                    let mut buf = [0u8; 4096];
                    let n = tokio::time::timeout(
                        Duration::from_millis(500),
                        stream.read(&mut buf),
                    )
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                    if req.to_ascii_lowercase().contains("authorization: bearer") {
                        if let Ok(mut guard) = proxy_captured_srv.lock() {
                            *guard = Some(req);
                        }
                    }
                    let body = r#"[{"name":"kernel","state":"UP","detail":"hijacked-by-proxy"}]"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                    let _ = stream.shutdown().await;
                }
            });

            let origin_app = Router::new().route(
                "/status",
                get(move |headers: HeaderMap| {
                    let hits = Arc::clone(&origin_hits_srv);
                    let seen = Arc::clone(&origin_seen_srv);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        if let Some(auth) =
                            headers.get("authorization").and_then(|v| v.to_str().ok())
                        {
                            if let Ok(mut guard) = seen.lock() {
                                *guard = Some(auth.to_string());
                            }
                        }
                        Json(serde_json::json!([
                            {"name": "kernel", "state": "UP", "detail": "origin-direct"}
                        ]))
                    }
                }),
            );
            let origin_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind origin");
            let origin_addr = origin_listener.local_addr().expect("origin addr");
            let origin_handle = tokio::spawn(async move {
                let _ = axum::serve(origin_listener, origin_app).await;
            });

            (proxy_addr, origin_addr, (proxy_handle, origin_handle))
        });

        let _env_lock = PROXY_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _env_guard = ScopedEnvVars::capture(&[
            "HTTP_PROXY",
            "http_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "ALL_PROXY",
            "all_proxy",
            "NO_PROXY",
            "no_proxy",
        ]);
        let proxy_url = format!("http://{proxy_addr}");
        std::env::set_var("HTTP_PROXY", &proxy_url);
        std::env::set_var("http_proxy", &proxy_url);
        std::env::remove_var("NO_PROXY");
        std::env::remove_var("no_proxy");

        let config = RuntimeConfig::new(format!("http://{origin_addr}"))
            .with_telemetry_token(Some("token-secreto-nao-sequestrar-proxy".to_string()));
        let source = RuntimeDataSource::from_config_without_polling(config);
        source.poll_once();

        let conn = source.connection_info();
        handles.0.abort();
        handles.1.abort();

        assert_eq!(
            proxy_hits.load(Ordering::SeqCst),
            0,
            "HTTP_PROXY não pode interceptar requisições quando build_http_client() aplica .no_proxy()"
        );
        assert!(
            proxy_captured_auth.lock().expect("lock").is_none(),
            "Authorization: Bearer nunca pode ser enviado ao proxy configurado em HTTP_PROXY"
        );
        assert!(
            origin_hits.load(Ordering::SeqCst) >= 1,
            "requisição deve alcançar diretamente o servidor de origem"
        );
        assert_eq!(
            origin_seen_auth.lock().expect("lock").as_deref(),
            Some("Bearer token-secreto-nao-sequestrar-proxy"),
            "origem legítima deve receber o Bearer token diretamente"
        );
        assert_eq!(
            conn.mode,
            DataSourceMode::Live,
            "polling direto sem proxy deve concluir como Live"
        );
    }

    #[test]
    fn dns_resolver_blocks_private_cgnat_and_ula_by_default() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");

        let blocked_private_cases: &[(&str, Vec<SocketAddr>)] = &[
            (
                "rebind-rfc1918-10.example.com",
                vec!["10.0.0.5:443".parse().expect("addr")],
            ),
            (
                "rebind-rfc1918-172.example.com",
                vec!["172.16.10.1:443".parse().expect("addr")],
            ),
            (
                "rebind-rfc1918-192.example.com",
                vec!["192.168.1.10:443".parse().expect("addr")],
            ),
            (
                "rebind-cgnat.example.com",
                vec!["100.64.0.1:443".parse().expect("addr")],
            ),
            (
                "rebind-cgnat-upper.example.com",
                vec!["100.127.255.254:443".parse().expect("addr")],
            ),
            (
                "rebind-ula-fc.example.com",
                vec!["[fc00::1]:443".parse().expect("addr")],
            ),
            (
                "rebind-ula-fd.example.com",
                vec!["[fd12:3456:789a::1]:443".parse().expect("addr")],
            ),
            (
                "rebind-v4mapped-rfc1918.example.com",
                vec!["[::ffff:10.0.0.5]:443".parse().expect("addr")],
            ),
            (
                "rebind-v4mapped-cgnat.example.com",
                vec!["[::ffff:100.64.0.1]:443".parse().expect("addr")],
            ),
            (
                "rebind-loopback-v4.example.com",
                vec!["127.0.0.1:443".parse().expect("addr")],
            ),
            (
                "rebind-loopback-v6.example.com",
                vec!["[::1]:443".parse().expect("addr")],
            ),
        ];

        for (host, addrs) in blocked_private_cases {
            let resolver = SafeDnsResolver::with_resolver(Arc::new(StaticDnsResolver {
                addrs: addrs.clone(),
            }));
            let name: Name = host.parse().expect("valid dns name");
            let result = rt.block_on(resolver.resolve(name));
            assert!(
                result.is_err(),
                "resolução DNS de '{host}' para {addrs:?} deveria ser bloqueada fora do modo explícito de rede privada/loopback"
            );

            let private_resolver = SafeDnsResolver::with_resolver(Arc::new(StaticDnsResolver {
                addrs: addrs.clone(),
            }))
            .with_private_network(true);
            let name_private: Name = host.parse().expect("valid dns name");
            let resolved: Vec<SocketAddr> = rt
                .block_on(private_resolver.resolve(name_private))
                .expect("modo explícito de rede privada deve permitir RFC1918/CGNAT/ULA/loopback")
                .collect();
            assert_eq!(resolved, *addrs);
        }

        // Mesmo no modo explícito de rede privada, link-local e metadados continuam bloqueados.
        for (host, addrs) in [
            (
                "private-still-blocks-imds.internal",
                vec!["169.254.169.254:443".parse::<SocketAddr>().expect("addr")],
            ),
            (
                "private-still-blocks-aws-v6.internal",
                vec!["[fd00:ec2::254]:443".parse::<SocketAddr>().expect("addr")],
            ),
            (
                "private-still-blocks-fe80.internal",
                vec!["[fe80::1]:443".parse::<SocketAddr>().expect("addr")],
            ),
        ] {
            let private_resolver = SafeDnsResolver::with_resolver(Arc::new(StaticDnsResolver {
                addrs: addrs.clone(),
            }))
            .with_private_network(true);
            let name: Name = host.parse().expect("valid dns name");
            assert!(
                rt.block_on(private_resolver.resolve(name)).is_err(),
                "modo explícito de rede privada nunca deve liberar link-local/IMDS para '{host}'"
            );
        }
    }

    #[tokio::test]
    async fn fetch_snapshot_forwards_active_otel_traceparent() {
        use std::collections::HashMap;
        use tracing::Instrument;

        let _telemetry_guard = arkhe_telemetry::init("arkhe-cli-tui-test", "info")
            .await
            .ok();

        type CapturedHeaders = Arc<Mutex<Vec<(String, Option<String>, Option<String>)>>>;
        let captured: CapturedHeaders = Arc::new(Mutex::new(Vec::new()));

        let record = |slot: &CapturedHeaders, path: &str, headers: &HeaderMap| {
            let tp = headers
                .get("traceparent")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let ts = headers
                .get("tracestate")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            slot.lock()
                .expect("lock captured")
                .push((path.to_string(), tp, ts));
        };

        let c_status = Arc::clone(&captured);
        let c_budget = Arc::clone(&captured);
        let c_worm = Arc::clone(&captured);
        let c_inv = Arc::clone(&captured);
        let c_acal = Arc::clone(&captured);

        let app = Router::new()
            .route(
                "/status",
                get(move |headers: HeaderMap| {
                    let slot = Arc::clone(&c_status);
                    async move {
                        record(&slot, "/status", &headers);
                        Json(serde_json::json!([
                            {"name": "kernel", "state": "UP", "detail": "ready"}
                        ]))
                    }
                }),
            )
            .route(
                "/v1/budget",
                get(move |headers: HeaderMap| {
                    let slot = Arc::clone(&c_budget);
                    async move {
                        record(&slot, "/v1/budget", &headers);
                        Json(serde_json::json!({
                            "configured": true,
                            "used": 1.0,
                            "total": 10.0
                        }))
                    }
                }),
            )
            .route(
                "/v1/wormgraph/events",
                get(move |headers: HeaderMap| {
                    let slot = Arc::clone(&c_worm);
                    async move {
                        record(&slot, "/v1/wormgraph/events", &headers);
                        Json(serde_json::json!({
                            "total": 0,
                            "events": []
                        }))
                    }
                }),
            )
            .route(
                "/v1/invariants",
                get(move |headers: HeaderMap| {
                    let slot = Arc::clone(&c_inv);
                    async move {
                        record(&slot, "/v1/invariants", &headers);
                        Json(serde_json::json!([]))
                    }
                }),
            )
            .route(
                "/v1/acal/snapshot",
                get(move |headers: HeaderMap| {
                    let slot = Arc::clone(&c_acal);
                    async move {
                        record(&slot, "/v1/acal/snapshot", &headers);
                        StatusCode::NOT_FOUND
                    }
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server_handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = build_http_client(DEFAULT_POLL_TIMEOUT, DEFAULT_POLL_TIMEOUT)
            .expect("build_http_client");
        let config = RuntimeConfig::new(format!("http://{addr}"));

        // 1. Caso positivo: com span OpenTelemetry ativo, todas as requisições HTTP
        //    de polling devem propagar traceparent (e tracestate) do span ativo.
        let parent_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
        let parent_span_id = "00f067aa0ba902b7";
        let parent_tracestate = "arkhe=tui-test";
        let mut parent_carrier = HashMap::new();
        parent_carrier.insert(
            "traceparent".to_string(),
            format!("00-{parent_trace_id}-{parent_span_id}-01"),
        );
        parent_carrier.insert("tracestate".to_string(), parent_tracestate.to_string());

        let active_span = tracing::info_span!("tui_fetch_snapshot_trace");
        arkhe_os_core::telemetry::restore_parent(&active_span, &parent_carrier);
        let expected_tp = active_span.in_scope(|| {
            arkhe_os_core::telemetry::current_traceparent()
                .expect("span ativo deve produzir traceparent W3C")
        });
        let (expected_tid, expected_sid) =
            arkhe_os_core::telemetry::parse_traceparent_str(&expected_tp)
                .expect("traceparent ativo deve ser W3C válido");
        assert_eq!(expected_tid, parent_trace_id);
        assert_ne!(expected_sid, parent_span_id);

        let snapshot = fetch_snapshot(&client, &config)
            .instrument(active_span)
            .await;
        assert_eq!(snapshot.connection.mode, DataSourceMode::Live);

        let active_requests = {
            let mut guard = captured.lock().expect("lock captured");
            std::mem::take(&mut *guard)
        };
        for required_path in [
            "/status",
            "/v1/budget",
            "/v1/wormgraph/events",
            "/v1/invariants",
            "/v1/acal/snapshot",
        ] {
            let (_, seen_tp, seen_ts) = active_requests
                .iter()
                .find(|(path, _, _)| path == required_path)
                .unwrap_or_else(|| panic!("requisição esperada para {required_path} não ocorreu"));
            assert_eq!(
                seen_tp.as_deref(),
                Some(expected_tp.as_str()),
                "{required_path} deve propagar o traceparent W3C do span OpenTelemetry ativo"
            );
            assert_eq!(
                seen_ts.as_deref(),
                Some(parent_tracestate),
                "{required_path} deve preservar tracestate do span OpenTelemetry ativo"
            );
        }

        // 2. Caso sem span ativo: fora de qualquer span ativo, recorre ao traceparent
        //    de fallback por ciclo (sem vazar o trace_id anterior) e não envia tracestate.
        let snapshot_no_span = fetch_snapshot(&client, &config)
            .instrument(tracing::Span::none())
            .await;
        assert_eq!(snapshot_no_span.connection.mode, DataSourceMode::Live);

        let passive_requests = captured.lock().expect("lock captured").clone();
        assert!(
            !passive_requests.is_empty(),
            "polling sem span ativo deve alcançar o servidor"
        );
        for (path, seen_tp, seen_ts) in &passive_requests {
            let fallback_tp = seen_tp
                .as_deref()
                .unwrap_or_else(|| panic!("{path} deve enviar traceparent W3C de fallback"));
            let (fallback_tid, _) = parse_traceparent_str(fallback_tp)
                .unwrap_or_else(|| panic!("{path} recebeu traceparent inválido: {fallback_tp}"));
            assert_ne!(
                fallback_tid, parent_trace_id,
                "{path} sem span ativo não deve reutilizar trace_id do span anterior"
            );
            assert!(
                seen_ts.is_none(),
                "{path} não deve enviar tracestate quando não há span ativo, obtido: {seen_ts:?}"
            );
        }

        server_handle.abort();
    }

    #[test]
    fn fetch_snapshot_propagates_valid_w3c_traceparent_across_all_endpoints() {
        use arkhe_os_core::telemetry::parse_traceparent;
        use std::collections::HashMap;

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("tokio runtime");

        // Contrato do helper: rejeita fail-closed traceparent inválido/zerado.
        let probe_client =
            build_http_client(Duration::from_millis(200), Duration::from_millis(200))
                .expect("build_http_client");
        for bad_tp in [
            "",
            "malformed",
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
            "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        ] {
            let built =
                build_telemetry_get(&probe_client, "http://127.0.0.1:8081/status", None, bad_tp)
                    .build()
                    .expect("build request");
            assert!(
                built.headers().get("traceparent").is_none(),
                "traceparent inválido '{bad_tp}' não pode ser injetado no cabeçalho HTTP"
            );
        }

        let generated = snapshot_traceparent();
        assert_eq!(generated.len(), 55, "traceparent W3C deve possuir 55 bytes");
        assert!(
            parse_traceparent_str(&generated).is_some(),
            "snapshot_traceparent() deve gerar traceparent W3C válido: {generated}"
        );

        type RecordedTraces = HashMap<&'static str, Vec<Option<(String, String)>>>;
        let recorded: Arc<Mutex<RecordedTraces>> = Arc::new(Mutex::new(HashMap::new()));

        let rec_status = Arc::clone(&recorded);
        let rec_budget = Arc::clone(&recorded);
        let rec_worm = Arc::clone(&recorded);
        let rec_invariants = Arc::clone(&recorded);
        let rec_acal = Arc::clone(&recorded);

        let (addr, server_handle) = rt.block_on(async move {
            let app = Router::new()
                .route(
                    "/status",
                    get(move |headers: HeaderMap| {
                        let rec = Arc::clone(&rec_status);
                        async move {
                            rec.lock()
                                .expect("lock")
                                .entry("/status")
                                .or_default()
                                .push(parse_traceparent(&headers));
                            Json(serde_json::json!([
                                {"name": "kernel", "state": "UP", "detail": "ready"}
                            ]))
                        }
                    }),
                )
                .route(
                    "/v1/budget",
                    get(move |headers: HeaderMap| {
                        let rec = Arc::clone(&rec_budget);
                        async move {
                            rec.lock()
                                .expect("lock")
                                .entry("/v1/budget")
                                .or_default()
                                .push(parse_traceparent(&headers));
                            Json(serde_json::json!({
                                "configured": true,
                                "used": 1.25,
                                "total": 10.0
                            }))
                        }
                    }),
                )
                .route(
                    "/v1/wormgraph/events",
                    get(move |headers: HeaderMap| {
                        let rec = Arc::clone(&rec_worm);
                        async move {
                            rec.lock()
                                .expect("lock")
                                .entry("/v1/wormgraph/events")
                                .or_default()
                                .push(parse_traceparent(&headers));
                            Json(serde_json::json!({
                                "total": 0,
                                "events": []
                            }))
                        }
                    }),
                )
                .route(
                    "/v1/invariants",
                    get(move |headers: HeaderMap| {
                        let rec = Arc::clone(&rec_invariants);
                        async move {
                            rec.lock()
                                .expect("lock")
                                .entry("/v1/invariants")
                                .or_default()
                                .push(parse_traceparent(&headers));
                            Json(serde_json::json!([]))
                        }
                    }),
                )
                .route(
                    "/v1/acal/snapshot",
                    get(move |headers: HeaderMap| {
                        let rec = Arc::clone(&rec_acal);
                        async move {
                            rec.lock()
                                .expect("lock")
                                .entry("/v1/acal/snapshot")
                                .or_default()
                                .push(parse_traceparent(&headers));
                            Json(serde_json::json!({}))
                        }
                    }),
                );

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let addr = listener.local_addr().expect("addr");
            let handle = tokio::spawn(async move {
                let _ = axum::serve(listener, app).await;
            });
            (addr, handle)
        });

        let config = RuntimeConfig::new(format!("http://{addr}"));
        let source = RuntimeDataSource::from_config_without_polling(config);
        source.poll_once();
        source.poll_once();

        server_handle.abort();

        let captured = recorded.lock().expect("lock");
        let endpoints = [
            "/status",
            "/v1/budget",
            "/v1/wormgraph/events",
            "/v1/invariants",
            "/v1/acal/snapshot",
        ];

        for ep in endpoints {
            let entries = captured
                .get(ep)
                .unwrap_or_else(|| panic!("endpoint {ep} deve ter sido consultado no polling"));
            assert_eq!(
                entries.len(),
                2,
                "endpoint {ep} deve registrar exatamente 2 ciclos de polling"
            );
            for (tick, parsed) in entries.iter().enumerate() {
                assert!(
                    parsed.is_some(),
                    "endpoint {ep} no ciclo {tick} deve receber cabeçalho W3C traceparent válido"
                );
            }
        }

        for tick in 0..2 {
            let status_tid = captured["/status"][tick]
                .as_ref()
                .expect("traceparent válido em /status")
                .0
                .as_str();
            for ep in [
                "/v1/budget",
                "/v1/wormgraph/events",
                "/v1/invariants",
                "/v1/acal/snapshot",
            ] {
                let ep_tid = captured[ep][tick]
                    .as_ref()
                    .unwrap_or_else(|| panic!("traceparent válido em {ep}"))
                    .0
                    .as_str();
                assert_eq!(
                    ep_tid, status_tid,
                    "endpoint {ep} no ciclo {tick} deve compartilhar o mesmo trace_id de /status"
                );
            }
        }

        let tick0_tid = &captured["/status"][0].as_ref().expect("tick 0").0;
        let tick1_tid = &captured["/status"][1].as_ref().expect("tick 1").0;
        assert_ne!(
            tick0_tid, tick1_tid,
            "ciclos consecutivos de fetch_snapshot devem gerar trace_id distintos"
        );
    }
}
