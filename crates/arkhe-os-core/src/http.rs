//! Sondas HTTP de liveness (`/healthz`), readiness (`/readyz`) e telemetria (`/v1/*`) do `arkhe-os-core`.

use crate::status::{
    component_status, BudgetDto, ComponentStatus, InvariantDto, NodeTelemetry, TelemetrySnapshot,
    WormEventsResponseDto, DEFAULT_WORMGRAPH_LIMIT,
};
use axum::{
    extract::{Query, Request, State},
    http::{header, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use serde::Deserialize;
use serde_json::json;
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

/// Timeout padrão aplicado às verificações locais de readiness.
pub const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Comprimento mínimo em bytes exigido para o token Bearer de telemetria (`ARKHE_OS_TELEMETRY_TOKEN`).
pub const MIN_TELEMETRY_TOKEN_LEN: usize = 32;

/// Valida o token Bearer de telemetria configurado via `ARKHE_OS_TELEMETRY_TOKEN`.
///
/// Rejeita valores vazios, compostos apenas por espaços em branco, com espaços internos
/// ou menores que [`MIN_TELEMETRY_TOKEN_LEN`] bytes.
pub fn validate_telemetry_token(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(
            "ARKHE_OS_TELEMETRY_TOKEN não pode ser vazio ou conter apenas espaços".to_string(),
        );
    }
    if trimmed.chars().any(char::is_whitespace) {
        return Err("ARKHE_OS_TELEMETRY_TOKEN não pode conter espaços em branco".to_string());
    }
    if trimmed.len() < MIN_TELEMETRY_TOKEN_LEN {
        return Err(format!(
            "ARKHE_OS_TELEMETRY_TOKEN deve conter pelo menos {MIN_TELEMETRY_TOKEN_LEN} bytes"
        ));
    }
    Ok(trimmed.to_string())
}

/// Parâmetros de consulta aceitos por `GET /v1/wormgraph/events`.
#[derive(Debug, Default, Deserialize)]
pub struct WormEventsQuery {
    pub limit: Option<usize>,
}

/// Estado compartilhado das sondas de prontidão e telemetria do runtime local.
#[derive(Clone)]
pub struct RuntimeProbeState {
    ready: Arc<AtomicBool>,
    probe_timeout: Duration,
    telemetry: Arc<NodeTelemetry>,
    telemetry_token: Option<Arc<String>>,
}

impl RuntimeProbeState {
    pub fn new(ready: bool) -> Self {
        Self {
            ready: Arc::new(AtomicBool::new(ready)),
            probe_timeout: DEFAULT_PROBE_TIMEOUT,
            telemetry: Arc::new(NodeTelemetry::default()),
            telemetry_token: None,
        }
    }

    /// Constrói estado a partir de `ARKHE_OS_TELEMETRY_TOKEN` e variáveis de telemetria.
    ///
    /// Se `ARKHE_OS_TELEMETRY_TOKEN` estiver ausente ou inválido, os endpoints `/status` e `/v1/*`
    /// falham fechados com HTTP 503.
    pub fn from_env(ready: bool) -> Self {
        let mut state = Self {
            ready: Arc::new(AtomicBool::new(ready)),
            probe_timeout: DEFAULT_PROBE_TIMEOUT,
            telemetry: Arc::new(NodeTelemetry::from_env()),
            telemetry_token: None,
        };
        match std::env::var("ARKHE_OS_TELEMETRY_TOKEN") {
            Ok(raw) => match validate_telemetry_token(&raw) {
                Ok(token) => {
                    state.telemetry_token = Some(Arc::new(token));
                }
                Err(reason) => {
                    tracing::warn!(
                        service = "arkhe-os-core",
                        reason = %reason,
                        "ARKHE_OS_TELEMETRY_TOKEN inválido; endpoints de telemetria permanecerão bloqueados em modo fail-closed (503)"
                    );
                }
            },
            Err(_) => {
                tracing::warn!(
                    service = "arkhe-os-core",
                    "ARKHE_OS_TELEMETRY_TOKEN não definido; endpoints de telemetria permanecerão bloqueados em modo fail-closed (503)"
                );
            }
        }
        state
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.probe_timeout = timeout;
        self
    }

    pub fn with_telemetry(mut self, telemetry: NodeTelemetry) -> Self {
        self.telemetry = Arc::new(telemetry);
        self
    }

    /// Configura o token Bearer de telemetria após validar o comprimento mínimo de 32 bytes.
    pub fn with_telemetry_token(mut self, token: impl AsRef<str>) -> Result<Self, String> {
        let validated = validate_telemetry_token(token.as_ref())?;
        self.telemetry_token = Some(Arc::new(validated));
        Ok(self)
    }

    pub fn has_telemetry_token(&self) -> bool {
        self.telemetry_token.is_some()
    }

    pub fn telemetry_token(&self) -> Option<&str> {
        self.telemetry_token.as_deref().map(String::as_str)
    }

    pub fn telemetry(&self) -> &NodeTelemetry {
        &self.telemetry
    }

    pub fn set_ready(&self, ready: bool) {
        self.ready.store(ready, Ordering::Release);
    }

    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }

    /// Verifica se o banco SQLite do WormGraph configurado está legível e persistido.
    pub fn is_wormgraph_healthy(&self) -> bool {
        self.telemetry.is_wormgraph_healthy()
    }
}

impl Default for RuntimeProbeState {
    fn default() -> Self {
        Self::new(true)
    }
}

async fn healthz() -> Response {
    (
        StatusCode::OK,
        Json(json!({
            "status": "ok",
            "service": "arkhe-os-core",
        })),
    )
        .into_response()
}

async fn readyz(State(state): State<RuntimeProbeState>) -> Response {
    let check = tokio::time::timeout(state.probe_timeout, async {
        if !state.is_ready() {
            return false;
        }
        component_status()
            .iter()
            .any(|component| component.name == "liveness" && component.state == "UP")
    })
    .await;

    match check {
        Ok(true) => (
            StatusCode::OK,
            Json(json!({
                "ready": true,
                "service": "arkhe-os-core",
                "liveness": "UP",
            })),
        )
            .into_response(),
        _ => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "ready": false,
                "service": "arkhe-os-core",
                "liveness": "unavailable",
            })),
        )
            .into_response(),
    }
}

async fn load_telemetry_snapshot(telemetry: Arc<NodeTelemetry>) -> Arc<TelemetrySnapshot> {
    if let Some(snapshot) = telemetry.cached_snapshot() {
        return snapshot;
    }
    let fallback = Arc::clone(&telemetry);
    tokio::task::spawn_blocking(move || telemetry.snapshot())
        .await
        .unwrap_or_else(|_| fallback.fallback_snapshot())
}

async fn status_handler(State(state): State<RuntimeProbeState>) -> Json<Vec<ComponentStatus>> {
    let snapshot = load_telemetry_snapshot(Arc::clone(&state.telemetry)).await;
    Json(NodeTelemetry::components_from_snapshot(&snapshot))
}

async fn v1_budget(State(state): State<RuntimeProbeState>) -> Json<BudgetDto> {
    Json(state.telemetry.budget())
}

async fn v1_wormgraph_events(
    State(state): State<RuntimeProbeState>,
    Query(query): Query<WormEventsQuery>,
) -> Json<WormEventsResponseDto> {
    let limit = query.limit.unwrap_or(DEFAULT_WORMGRAPH_LIMIT);
    let snapshot = load_telemetry_snapshot(Arc::clone(&state.telemetry)).await;
    Json(NodeTelemetry::wormgraph_events_from_snapshot(
        &snapshot, limit,
    ))
}

async fn v1_invariants(State(state): State<RuntimeProbeState>) -> Json<Vec<InvariantDto>> {
    let ready = state.is_ready();
    let snapshot = load_telemetry_snapshot(Arc::clone(&state.telemetry)).await;
    Json(state.telemetry.invariants_from_snapshot(&snapshot, ready))
}

async fn require_telemetry_bearer_auth(
    State(state): State<RuntimeProbeState>,
    req: Request,
    next: Next,
) -> Response {
    let Some(expected_token) = state.telemetry_token() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "error": "TELEMETRY_AUTH_UNCONFIGURED",
                "message": "ARKHE_OS_TELEMETRY_TOKEN não configurado; endpoints de telemetria bloqueados em modo fail-closed"
            })),
        )
            .into_response();
    };

    let auth_header = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok());

    if arkhe_observability::verify_bearer_header(auth_header, expected_token) {
        next.run(req).await
    } else {
        let mut resp = (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "error": "AUTH_REQUIRED",
                "message": "Autenticação Bearer válida é obrigatória nos endpoints de telemetria"
            })),
        )
            .into_response();
        resp.headers_mut()
            .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        resp
    }
}

/// Constrói o sub-roteador com os endpoints `/status` e `/v1/*` protegidos por Bearer auth fail-closed.
pub fn telemetry_router(state: RuntimeProbeState) -> Router {
    Router::new()
        .route("/status", get(status_handler))
        .route("/v1/budget", get(v1_budget))
        .route("/v1/wormgraph/events", get(v1_wormgraph_events))
        .route("/v1/invariants", get(v1_invariants))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_telemetry_bearer_auth,
        ))
        .with_state(state)
}

/// Constrói o roteador Axum do `arkhe-os-core` com `/healthz`, `/readyz`, `/health` (sem autenticação)
/// e `/status`, `/v1/*` (protegidos por Bearer token fail-closed).
pub fn build_router(state: RuntimeProbeState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/health", get(healthz))
        .route("/readyz", get(readyz))
        .with_state(state.clone())
        .merge(telemetry_router(state))
}

/// Serve um roteador do `arkhe-os-core` sobre um `TcpListener` já vinculado.
pub async fn serve(listener: tokio::net::TcpListener, router: Router) -> std::io::Result<()> {
    axum::serve(listener, router).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::status::MAX_WORMGRAPH_LIMIT;
    use rusqlite::{params, Connection};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    const TEST_TELEMETRY_TOKEN: &str = "telemetry-inbound-bearer-token-32-bytes-minimum-val";

    async fn get_http_with_auth(
        addr: std::net::SocketAddr,
        path: &str,
        authorization: Option<&str>,
    ) -> (u16, String, serde_json::Value) {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let auth_line = authorization
            .map(|value| format!("Authorization: {value}\r\n"))
            .unwrap_or_default();
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: localhost\r\n{auth_line}Connection: close\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).await.unwrap();
        let (head, body) = raw.split_once("\r\n\r\n").unwrap();
        let status: u16 = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let json: serde_json::Value = serde_json::from_str(body.trim()).unwrap();
        (status, head.to_string(), json)
    }

    async fn get_http(addr: std::net::SocketAddr, path: &str) -> (u16, serde_json::Value) {
        let (status, _, json) = get_http_with_auth(addr, path, None).await;
        (status, json)
    }

    async fn get_http_bearer(
        addr: std::net::SocketAddr,
        path: &str,
        token: &str,
    ) -> (u16, serde_json::Value) {
        let auth = format!("Bearer {token}");
        let (status, _, json) = get_http_with_auth(addr, path, Some(&auth)).await;
        (status, json)
    }

    #[test]
    fn validate_telemetry_token_enforces_length_and_no_whitespace() {
        assert!(validate_telemetry_token("").is_err());
        assert!(validate_telemetry_token("   ").is_err());
        assert!(validate_telemetry_token("curto-demais").is_err());
        assert!(validate_telemetry_token("token com espaco interno 12345678901234567890").is_err());
        let valid = validate_telemetry_token(&format!("  {TEST_TELEMETRY_TOKEN}  ")).unwrap();
        assert_eq!(valid, TEST_TELEMETRY_TOKEN);
    }

    #[tokio::test]
    async fn telemetry_endpoints_fail_closed_with_503_when_token_unconfigured() {
        let probe_state = RuntimeProbeState::new(true);
        assert!(!probe_state.has_telemetry_token());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = build_router(probe_state);
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        for probe in ["/health", "/healthz", "/readyz"] {
            let (status, _) = get_http(addr, probe).await;
            assert_eq!(
                status, 200,
                "sonda {probe} deve permanecer acessível sem autenticação"
            );
        }

        for path in [
            "/status",
            "/v1/budget",
            "/v1/wormgraph/events?limit=1",
            "/v1/invariants",
        ] {
            let (status, body) = get_http(addr, path).await;
            assert_eq!(
                status, 503,
                "endpoint {path} deve falhar fechado com HTTP 503 sem token configurado"
            );
            assert_eq!(body["error"], "TELEMETRY_AUTH_UNCONFIGURED");
        }

        server.abort();
    }

    #[tokio::test]
    async fn telemetry_endpoints_require_valid_bearer_token_and_emit_www_authenticate() {
        let probe_state = RuntimeProbeState::new(true)
            .with_telemetry_token(TEST_TELEMETRY_TOKEN)
            .unwrap();
        assert!(probe_state.has_telemetry_token());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = build_router(probe_state);
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        for path in [
            "/status",
            "/v1/budget",
            "/v1/wormgraph/events?limit=1",
            "/v1/invariants",
        ] {
            let (status_missing, head_missing, body_missing) =
                get_http_with_auth(addr, path, None).await;
            assert_eq!(status_missing, 401);
            assert!(
                head_missing
                    .to_ascii_lowercase()
                    .contains("www-authenticate: bearer"),
                "cabeçalho WWW-Authenticate: Bearer ausente em {path}: {head_missing}"
            );
            assert_eq!(body_missing["error"], "AUTH_REQUIRED");

            let (status_wrong, head_wrong, _) = get_http_with_auth(
                addr,
                path,
                Some("Bearer wrong-token-value-1234567890123456"),
            )
            .await;
            assert_eq!(status_wrong, 401);
            assert!(head_wrong
                .to_ascii_lowercase()
                .contains("www-authenticate: bearer"));

            let (status_ok, _) = get_http_bearer(addr, path, TEST_TELEMETRY_TOKEN).await;
            assert_eq!(status_ok, 200);
        }

        server.abort();
    }

    #[tokio::test]
    async fn healthz_and_readyz_reflect_runtime_state() {
        let probe_state = RuntimeProbeState::new(true);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = build_router(probe_state.clone());
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let (status, body) = get_http(addr, "/healthz").await;
        assert_eq!(status, 200);
        assert_eq!(body["status"], "ok");
        assert_eq!(body["service"], "arkhe-os-core");

        let (status, body) = get_http(addr, "/readyz").await;
        assert_eq!(status, 200);
        assert_eq!(body["ready"], true);

        probe_state.set_ready(false);
        let (status, body) = get_http(addr, "/readyz").await;
        assert_eq!(status, 503);
        assert_eq!(body["ready"], false);

        server.abort();
    }

    #[tokio::test]
    async fn telemetry_endpoints_serve_live_budget_wormgraph_invariants_and_verified_status() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("wormgraph.db");
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "CREATE TABLE events (
                sequence INTEGER PRIMARY KEY,
                kind INTEGER NOT NULL,
                timestamp_ns INTEGER NOT NULL,
                cid TEXT NOT NULL UNIQUE,
                record_hash BLOB NOT NULL,
                payload_hash BLOB NOT NULL
            );",
        )
        .unwrap();

        for seq in 1..=5i64 {
            let payload = format!("evento-{seq}");
            let record_hash = blake3::hash(payload.as_bytes()).as_bytes().to_vec();
            let payload_hash = blake3::hash(format!("p-{seq}").as_bytes())
                .as_bytes()
                .to_vec();
            let cid = format!("bafk{}", hex::encode(&record_hash));
            conn.execute(
                "INSERT INTO events (sequence, kind, timestamp_ns, cid, record_hash, payload_hash)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    seq,
                    1i32,
                    1_700_000_000_000_000_000i64 + seq,
                    cid,
                    record_hash,
                    payload_hash
                ],
            )
            .unwrap();
        }
        drop(conn);

        let telemetry = NodeTelemetry::new(
            Some(dir.path().to_path_buf()),
            BudgetDto::configured(12.5, 50.0, "USD"),
        );
        let probe_state = RuntimeProbeState::new(true)
            .with_telemetry(telemetry)
            .with_telemetry_token(TEST_TELEMETRY_TOKEN)
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = build_router(probe_state);
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let (status, budget) = get_http_bearer(addr, "/v1/budget", TEST_TELEMETRY_TOKEN).await;
        assert_eq!(status, 200);
        assert_eq!(budget["configured"], true);
        assert_eq!(budget["used"], 12.5);
        assert_eq!(budget["total"], 50.0);
        assert_eq!(budget["unit"], "USD");

        let (status, wg) =
            get_http_bearer(addr, "/v1/wormgraph/events?limit=2", TEST_TELEMETRY_TOKEN).await;
        assert_eq!(status, 200);
        assert_eq!(wg["total"], 5);
        let events = wg["events"].as_array().unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["sequence"], 5);
        assert_eq!(events[1]["sequence"], 4);
        assert_eq!(events[0]["kind"], "VERIFY_OK");

        // Limite acima do máximo do servidor é truncado de forma segura.
        let (status, wg_clamped) = get_http_bearer(
            addr,
            &format!("/v1/wormgraph/events?limit={}", MAX_WORMGRAPH_LIMIT + 500),
            TEST_TELEMETRY_TOKEN,
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(wg_clamped["events"].as_array().unwrap().len(), 5);

        let (status, invariants) =
            get_http_bearer(addr, "/v1/invariants", TEST_TELEMETRY_TOKEN).await;
        assert_eq!(status, 200);
        let invs = invariants.as_array().unwrap();
        assert!(invs.len() >= 5);
        assert!(invs
            .iter()
            .any(|i| i["id"] == "INV-OS-01" && i["status"] == "VERIFIED"));
        assert!(invs
            .iter()
            .any(|i| i["id"] == "INV-OS-02" && i["status"] == "VERIFIED"));
        assert!(invs
            .iter()
            .any(|i| i["id"] == "INV-OS-03" && i["status"] == "VERIFIED"));

        let (status, comps) = get_http_bearer(addr, "/status", TEST_TELEMETRY_TOKEN).await;
        assert_eq!(status, 200);
        let comp_list = comps.as_array().unwrap();
        let liveness = comp_list.iter().find(|c| c["name"] == "liveness").unwrap();
        assert_eq!(liveness["state"], "UP");
        assert!(liveness.get("record_hash").is_none());

        let wg_comp = comp_list.iter().find(|c| c["name"] == "wormgraph").unwrap();
        assert_eq!(wg_comp["state"], "VERIFIED");
        assert_eq!(wg_comp["record_hash"].as_str().unwrap().len(), 64);

        server.abort();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn telemetry_snapshot_cache_coalesces_concurrent_tui_poll_and_invalidates_on_write() {
        use crate::status::TELEMETRY_SNAPSHOT_TTL;

        let worker_thread_id = std::thread::current().id();
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("wormgraph.db");
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             CREATE TABLE events (
                 sequence INTEGER PRIMARY KEY,
                 kind INTEGER NOT NULL,
                 timestamp_ns INTEGER NOT NULL,
                 cid TEXT NOT NULL UNIQUE,
                 record_hash BLOB NOT NULL,
                 payload_hash BLOB NOT NULL
             );
             CREATE INDEX idx_cid ON events(cid);
             CREATE INDEX idx_timestamp ON events(timestamp_ns);
             CREATE INDEX idx_kind ON events(kind);",
        )
        .unwrap();

        let insert_event = |conn: &Connection, seq: i64| -> String {
            let payload = format!("evento-coalesce-{seq}");
            let record_hash = blake3::hash(payload.as_bytes()).as_bytes().to_vec();
            let payload_hash = blake3::hash(format!("payload-{seq}").as_bytes())
                .as_bytes()
                .to_vec();
            let cid = format!("bafk{}", hex::encode(&record_hash));
            conn.execute(
                "INSERT INTO events (sequence, kind, timestamp_ns, cid, record_hash, payload_hash)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    seq,
                    1i32,
                    1_700_000_000_000_000_000i64 + seq,
                    cid,
                    record_hash,
                    payload_hash
                ],
            )
            .unwrap();
            hex::encode(blake3::hash(payload.as_bytes()).as_bytes())
        };

        let mut initial_head_hash = String::new();
        for seq in 1..=5i64 {
            initial_head_hash = insert_event(&conn, seq);
        }

        let telemetry = NodeTelemetry::new(
            Some(dir.path().to_path_buf()),
            BudgetDto::configured(10.0, 100.0, "USD"),
        );
        let probe_state = RuntimeProbeState::new(true)
            .with_telemetry(telemetry)
            .with_telemetry_token(TEST_TELEMETRY_TOKEN)
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = build_router(probe_state.clone());
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        // Dispara uma rajada concorrente de polling da TUI junto com sondas /healthz
        // em um runtime Tokio single-threaded.
        let ((s_status, comps), (s_wg, wg), (s_inv, invs), (s_h1, h1), (s_h2, h2)) = tokio::join!(
            get_http_bearer(addr, "/status", TEST_TELEMETRY_TOKEN),
            get_http_bearer(addr, "/v1/wormgraph/events?limit=50", TEST_TELEMETRY_TOKEN),
            get_http_bearer(addr, "/v1/invariants", TEST_TELEMETRY_TOKEN),
            get_http(addr, "/healthz"),
            get_http(addr, "/healthz"),
        );

        assert_eq!(s_status, 200);
        assert_eq!(s_wg, 200);
        assert_eq!(s_inv, 200);
        assert_eq!(s_h1, 200);
        assert_eq!(s_h2, 200);
        assert_eq!(h1["status"], "ok");
        assert_eq!(h2["status"], "ok");
        assert_eq!(wg["total"], 5);
        assert_eq!(
            wg["events"][0]["record_hash"].as_str(),
            Some(initial_head_hash.as_str())
        );
        let wg_comp = comps
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "wormgraph")
            .unwrap();
        assert_eq!(wg_comp["state"], "VERIFIED");
        assert_eq!(
            wg_comp["record_hash"].as_str(),
            Some(initial_head_hash.as_str())
        );
        assert!(invs
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["id"] == "INV-OS-02" && i["status"] == "VERIFIED"));

        // Toda a rajada deve coalescer em 1 abertura SQLite, 1 refresh e 1 varredura COUNT(*),
        // executados fora da thread worker do Tokio (via spawn_blocking).
        let stats1 = probe_state.telemetry().reader_stats();
        assert_eq!(stats1.connection_opens, 1);
        assert_eq!(stats1.refresh_count, 1);
        assert_eq!(stats1.count_scans, 1);
        assert_ne!(
            stats1.last_refresh_thread_id,
            Some(worker_thread_id),
            "atualização do snapshot deve rodar em spawn_blocking, nunca na thread worker do Tokio"
        );

        // Adiciona um novo evento em modo WAL e aguarda o TTL expirar.
        let updated_head_hash = insert_event(&conn, 6);
        tokio::time::sleep(TELEMETRY_SNAPSHOT_TTL + Duration::from_millis(50)).await;

        let ((s_status2, comps2), (s_wg2, wg2), (s_inv2, invs2), (s_h3, _)) = tokio::join!(
            get_http_bearer(addr, "/status", TEST_TELEMETRY_TOKEN),
            get_http_bearer(addr, "/v1/wormgraph/events?limit=50", TEST_TELEMETRY_TOKEN),
            get_http_bearer(addr, "/v1/invariants", TEST_TELEMETRY_TOKEN),
            get_http(addr, "/healthz"),
        );

        assert_eq!(s_status2, 200);
        assert_eq!(s_wg2, 200);
        assert_eq!(s_inv2, 200);
        assert_eq!(s_h3, 200);
        assert_eq!(wg2["total"], 6);
        assert_eq!(
            wg2["events"][0]["record_hash"].as_str(),
            Some(updated_head_hash.as_str())
        );
        let wg_comp2 = comps2
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["name"] == "wormgraph")
            .unwrap();
        assert_eq!(
            wg_comp2["record_hash"].as_str(),
            Some(updated_head_hash.as_str())
        );
        assert!(invs2
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["id"] == "INV-OS-02" && i["status"] == "VERIFIED"));

        // Conexão persistente é reutilizada (connection_opens permanece 1); data_version mudou,
        // então COUNT(*) executa exatamente mais uma vez.
        let stats2 = probe_state.telemetry().reader_stats();
        assert_eq!(stats2.connection_opens, 1);
        assert_eq!(stats2.refresh_count, 2);
        assert_eq!(stats2.count_scans, 2);
        assert_ne!(stats2.last_refresh_thread_id, Some(worker_thread_id));

        // Em regime estacionário após novo TTL sem escritas, PRAGMA data_version não muda:
        // 0 novos COUNT(*) e 0 novas aberturas de conexão.
        tokio::time::sleep(TELEMETRY_SNAPSHOT_TTL + Duration::from_millis(50)).await;
        let ((s_wg3, wg3), (s_status3, _), (s_inv3, _)) = tokio::join!(
            get_http_bearer(addr, "/v1/wormgraph/events?limit=50", TEST_TELEMETRY_TOKEN),
            get_http_bearer(addr, "/status", TEST_TELEMETRY_TOKEN),
            get_http_bearer(addr, "/v1/invariants", TEST_TELEMETRY_TOKEN),
        );
        assert_eq!(s_wg3, 200);
        assert_eq!(s_status3, 200);
        assert_eq!(s_inv3, 200);
        assert_eq!(wg3["total"], 6);

        let stats3 = probe_state.telemetry().reader_stats();
        assert_eq!(stats3.connection_opens, 1);
        assert_eq!(stats3.refresh_count, 3);
        assert_eq!(stats3.count_scans, 2);

        drop(conn);
        server.abort();
    }
}
