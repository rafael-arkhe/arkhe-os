use std::fs;
use std::io;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use reqwest::dns::{Addrs, Name, Resolve, Resolving};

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

pub const DEFAULT_ENDPOINT: &str = "http://127.0.0.1:8081";
pub const DEFAULT_POLL_TIMEOUT: Duration = Duration::from_millis(800);
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(2);
pub const DEFAULT_EXECUTE_TIMEOUT: Duration = Duration::from_secs(15);
pub const DEFAULT_WORMGRAPH_POLL_LIMIT: usize = 50;
pub const MAX_HTTP_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const MAX_SERVER_ERROR_MESSAGE_CHARS: usize = 200;

const AWS_IPV6_IMDS: Ipv6Addr = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);

/// Valida se um endereço IP resolvido ou literal é permitido pela política de
/// saída HTTP (rejeita faixas link-local, metadados de nuvem, não-especificadas,
/// broadcast, multicast e equivalentes IPv4-mapeados em IPv6).
pub fn validate_resolved_ip(ip: IpAddr) -> Result<(), String> {
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_unspecified() || v4.octets()[0] == 0 {
                return Err(format!(
                    "endereço IPv4 não-especificado '{v4}' (0.0.0.0/8) não é permitido"
                ));
            }
            if v4.is_link_local() {
                return Err(format!(
                    "endereço IPv4 link-local/metadados '{v4}' (169.254.0.0/16) não é permitido"
                ));
            }
            if v4.is_broadcast() {
                return Err(format!("endereço IPv4 de broadcast '{v4}' não é permitido"));
            }
            if v4.is_multicast() {
                return Err(format!("endereço IPv4 multicast '{v4}' não é permitido"));
            }
            Ok(())
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return validate_resolved_ip(IpAddr::V4(mapped));
            }
            if v6.is_unspecified() {
                return Err(format!(
                    "endereço IPv6 não-especificado '{v6}' (::) não é permitido"
                ));
            }
            if (v6.segments()[0] & 0xffc0) == 0xfe80 {
                return Err(format!(
                    "endereço IPv6 link-local '{v6}' (fe80::/10) não é permitido"
                ));
            }
            if v6 == AWS_IPV6_IMDS {
                return Err(format!(
                    "endereço IPv6 de metadados de nuvem '{v6}' não é permitido"
                ));
            }
            if v6.is_multicast() {
                return Err(format!("endereço IPv6 multicast '{v6}' não é permitido"));
            }
            Ok(())
        }
    }
}

/// Valida se um hostname é permitido pela política de saída HTTP (rejeita
/// hostnames reservados de metadados de nuvem).
pub fn validate_hostname_policy(host: &str) -> Result<(), String> {
    let normalized = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if normalized.is_empty() {
        return Err("hostname vazio não é permitido".to_string());
    }
    let is_blocked_metadata = normalized == "metadata"
        || normalized == "metadata.google.internal"
        || normalized.ends_with(".metadata.google.internal")
        || normalized == "metadata.goog"
        || normalized.ends_with(".metadata.goog")
        || normalized == "metadata.azure.internal"
        || normalized.ends_with(".metadata.azure.internal")
        || normalized == "instance-data"
        || normalized == "instance-data.ec2.internal";
    if is_blocked_metadata {
        return Err(format!("hostname de metadados bloqueado: '{host}'"));
    }
    Ok(())
}

fn parse_url_host_ip(host: &str) -> Option<IpAddr> {
    let trimmed = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    trimmed.parse::<IpAddr>().ok()
}

struct SystemDnsResolver;

impl Resolve for SystemDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> =
                tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

/// Resolvedor DNS fail-closed para `reqwest::Client` que bloqueia hostnames de
/// metadados e qualquer IP resolvido em faixas proibidas (defesa contra DNS
/// rebinding).
pub struct SafeDnsResolver {
    inner: Arc<dyn Resolve>,
}

impl SafeDnsResolver {
    /// Cria um resolvedor DNS seguro utilizando a resolução do sistema operacional.
    pub fn system() -> Self {
        Self {
            inner: Arc::new(SystemDnsResolver),
        }
    }

    /// Cria um resolvedor DNS seguro envolvendo um resolvedor interno customizado.
    pub fn with_resolver(inner: Arc<dyn Resolve>) -> Self {
        Self { inner }
    }
}

impl Resolve for SafeDnsResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        if let Err(reason) = validate_hostname_policy(&host) {
            return Box::pin(async move {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("resolução DNS bloqueada: {reason}"),
                )
                .into())
            });
        }
        if let Some(ip) = parse_url_host_ip(&host) {
            if let Err(reason) = validate_resolved_ip(ip) {
                return Box::pin(async move {
                    Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("resolução DNS bloqueada para '{host}': {reason}"),
                    )
                    .into())
                });
            }
        }
        let inner = Arc::clone(&self.inner);
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = inner.resolve(name).await?.collect();
            if addrs.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("resolução DNS bloqueada: nenhum endereço retornado para '{host}'"),
                )
                .into());
            }
            for addr in &addrs {
                if let Err(reason) = validate_resolved_ip(addr.ip()) {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "resolução DNS bloqueada para '{host}' ({}): {reason}",
                            addr.ip()
                        ),
                    )
                    .into());
                }
            }
            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

/// Valida que um endpoint HTTP/HTTPS é bem-formado, sem credenciais embutidas,
/// query string ou fragmento, aplicando invariantes fail-closed de transporte e
/// proteção contra SSRF (reutilizada por `config.endpoint` e `config.runtime_url`):
///
/// 1. Exige `https://` para qualquer host fora de loopback (`127.0.0.0/8`,
///    `localhost`, `[::1]`) para evitar envio de `Authorization: Bearer` em texto plano.
/// 2. Rejeita fail-closed endereços IP link-local (`169.254.0.0/16`, `fe80::/10`,
///    incluindo IPv4-mapped IPv6), metadados de nuvem (`fd00:ec2::254`),
///    não-especificados (`0.0.0.0/8`, `::`), multicast, broadcast e hostnames de
///    metadados de nuvem (`metadata.google.internal`, `metadata.goog`,
///    `metadata.azure.internal`, `instance-data`), mesmo sob `https://`.
pub fn validate_http_endpoint(raw: &str) -> Result<reqwest::Url, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("URL do endpoint está vazia".to_string());
    }
    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|err| format!("URL do endpoint inválida '{trimmed}': {err}"))?;
    let require_loopback = match parsed.scheme() {
        "https" => false,
        "http" => true,
        other => {
            return Err(format!(
                "esquema de URL não permitido '{other}' (esperado https, ou http apenas para loopback)"
            ));
        }
    };
    let Some(host_str) = parsed.host_str() else {
        return Err(format!("URL do endpoint sem host: '{trimmed}'"));
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("credenciais embutidas na URL do endpoint não são permitidas".to_string());
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(
            "query string e fragmento não são permitidos na URL base do endpoint".to_string(),
        );
    }

    let is_loopback = if let Some(ip) = parse_url_host_ip(host_str) {
        validate_resolved_ip(ip)?;
        ip.is_loopback()
    } else {
        validate_hostname_policy(host_str)?;
        host_str
            .trim_end_matches('.')
            .eq_ignore_ascii_case("localhost")
    };

    if require_loopback && !is_loopback {
        return Err(format!(
            "esquema 'http' só é permitido para hosts loopback (127.0.0.0/8, ::1, localhost); use 'https://' para '{host_str}'"
        ));
    }

    Ok(parsed)
}

/// Constrói um `reqwest::Client` endurecido com timeouts explícitos,
/// `reqwest::redirect::Policy::none()` para evitar encaminhamento de credenciais
/// e redirecionamentos SSRF, e `SafeDnsResolver` para mitigar DNS rebinding.
pub fn build_http_client(
    connect_timeout: Duration,
    request_timeout: Duration,
) -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .connect_timeout(connect_timeout)
        .timeout(request_timeout)
        .redirect(reqwest::redirect::Policy::none())
        .dns_resolver(Arc::new(SafeDnsResolver::system()))
        .build()
}

/// Lê o corpo de uma resposta HTTP com teto estrito de `max_bytes`, falhando
/// fechado caso `Content-Length` ou o fluxo acumulado exceda o limite.
pub async fn read_bounded_body(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    if let Some(len) = resp.content_length() {
        if len > max_bytes as u64 {
            return Err(format!(
                "corpo da resposta excedeu o limite de {max_bytes} bytes (Content-Length: {len})"
            ));
        }
    }

    let initial_cap = resp
        .content_length()
        .and_then(|len| usize::try_from(len).ok())
        .map(|len| len.min(max_bytes).min(64 * 1024))
        .unwrap_or(0);
    let mut buf = Vec::with_capacity(initial_cap);

    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|err| format!("falha ao ler corpo da resposta HTTP: {err}"))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!(
                "corpo da resposta excedeu o limite de {max_bytes} bytes"
            ));
        }
        buf.extend_from_slice(&chunk);
    }

    Ok(buf)
}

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
    exec_client: reqwest::Client,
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

        let exec_client = build_http_client(config.poll_timeout, config.execute_timeout)
            .expect("construir cliente HTTP endurecido para execução");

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
    let mut status_req = client.get(&status_url);
    if let Some(token) = telemetry_token.as_deref() {
        status_req = status_req.bearer_auth(token);
    }
    let status_resp = match status_req.send().await {
        Ok(resp) => resp,
        Err(err) => {
            return RuntimeSnapshot::disconnected(config, format!("GET /status: {err}"));
        }
    };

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
            Some(url) => fetch_optional_json::<AcalSnapshotState>(client, url, acal_token).await,
            None => None,
        }
    };
    let (budget_opt, wormgraph_opt, invariants_opt, acal_opt) = tokio::join!(
        fetch_optional_json::<BudgetDto>(client, &budget_url, telemetry_token_ref),
        fetch_optional_json::<WormEventsWire>(client, &wormgraph_url, telemetry_token_ref),
        fetch_optional_json::<Vec<InvariantDto>>(client, &invariants_url, telemetry_token_ref),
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

async fn fetch_optional_json<T: serde::de::DeserializeOwned>(
    client: &reqwest::Client,
    url: &str,
    bearer_token: Option<&str>,
) -> Option<T> {
    let mut req = client.get(url);
    if let Some(token) = bearer_token {
        req = req.bearer_auth(token);
    }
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
        work.telemetry = Some(TelemetryInput {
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
        });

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

        let sdk = ArkheRuntimeClient::with_credentials_and_client(
            runtime_url,
            credentials,
            requested_by.clone(),
            self.exec_client.clone(),
        )
        .map_err(|err| err.to_string())?;

        let work_value = serde_json::to_value(&work).map_err(|err| err.to_string())?;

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
    use arkhe_runtime_client::verify_delegated_runtime_token;
    use axum::{
        http::{HeaderMap, StatusCode},
        routing::{get, post},
        Json, Router,
    };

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
                    post(move |headers: HeaderMap, Json(work): Json<ProposedWork>| {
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
}
