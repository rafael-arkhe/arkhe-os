//! Sondas HTTP de liveness (`/healthz`), readiness (`/readyz`) e telemetria (`/v1/*`) do `arkhe-os-core`.

use crate::status::{
    component_status, BudgetDto, ComponentStatus, InvariantDto, NodeTelemetry,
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

async fn status_handler(
    State(state): State<RuntimeProbeState>,
) -> Result<Json<Vec<ComponentStatus>>, StatusCode> {
    let telemetry = Arc::clone(&state.telemetry);
    let components = tokio::task::spawn_blocking(move || telemetry.components())
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(components))
}

async fn v1_budget(State(state): State<RuntimeProbeState>) -> Json<BudgetDto> {
    Json(state.telemetry.budget())
}

async fn v1_wormgraph_events(
    State(state): State<RuntimeProbeState>,
    Query(query): Query<WormEventsQuery>,
) -> Result<Json<WormEventsResponseDto>, StatusCode> {
    let limit = query.limit.unwrap_or(DEFAULT_WORMGRAPH_LIMIT);
    let telemetry = Arc::clone(&state.telemetry);
    let events = tokio::task::spawn_blocking(move || telemetry.wormgraph_events(limit))
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(events))
}

async fn v1_invariants(
    State(state): State<RuntimeProbeState>,
) -> Result<Json<Vec<InvariantDto>>, StatusCode> {
    let ready = state.is_ready();
    let telemetry = Arc::clone(&state.telemetry);
    let invariants = tokio::task::spawn_blocking(move || telemetry.invariants(ready))
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(invariants))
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
    async fn telemetry_handlers_do_not_block_current_thread_health_probe() {
        use crate::status::{
            test_hooks::SqliteOpenGuard, WORMGRAPH_COUNT_RANGE_SQL, WORMGRAPH_HEAD_SQL,
        };

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("wormgraph.db");
        let conn = Connection::open(&db_path).unwrap();
        conn.execute_batch(include_str!(
            "../../arkhe-os-wormgraph/src/index/schema.sql"
        ))
        .unwrap();
        conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = OFF;")
            .unwrap();

        let tx = conn.unchecked_transaction().unwrap();
        {
            let mut stmt = tx
                .prepare(
                    "INSERT INTO events (sequence, kind, timestamp_ns, cid, record_hash, payload_hash)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                )
                .unwrap();
            let record_hash = blake3::hash(b"wormgraph-100k-record").as_bytes().to_vec();
            let payload_hash = blake3::hash(b"wormgraph-100k-payload").as_bytes().to_vec();
            for seq in 0..100_000i64 {
                let cid = format!("bafk{seq:064x}");
                stmt.execute(params![
                    seq,
                    1i32,
                    1_700_000_000_000_000_000i64 + seq,
                    cid,
                    &record_hash,
                    &payload_hash
                ])
                .unwrap();
            }
        }
        tx.commit().unwrap();

        // Verifica que COUNT(*) foi substituído por buscas na chave primária.
        assert!(
            !WORMGRAPH_COUNT_RANGE_SQL
                .to_ascii_uppercase()
                .contains("COUNT("),
            "consulta de total não pode regredir para COUNT(*)"
        );
        let range_plan: Vec<String> = conn
            .prepare(&format!("EXPLAIN QUERY PLAN {WORMGRAPH_COUNT_RANGE_SQL}"))
            .unwrap()
            .query_map([], |row| row.get::<_, String>(3))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert!(
            range_plan.iter().any(|step| step.contains("SEARCH events")),
            "consulta MIN/MAX deve usar SEARCH na chave primária: {range_plan:?}"
        );
        assert!(
            !range_plan.iter().any(|step| step.contains("idx_kind")),
            "consulta MIN/MAX não pode fazer varredura completa em idx_kind: {range_plan:?}"
        );
        let head_plan: Vec<String> = conn
            .prepare(&format!("EXPLAIN QUERY PLAN {WORMGRAPH_HEAD_SQL}"))
            .unwrap()
            .query_map([], |row| row.get::<_, String>(3))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        assert!(
            !head_plan.iter().any(|step| step.contains("idx_kind")),
            "consulta de cabeça não pode varrer idx_kind: {head_plan:?}"
        );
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

        let worker_thread = std::thread::current().id();
        let open_guard = SqliteOpenGuard::start(db_path.clone(), worker_thread);

        let poll_bursts = 10usize;
        let mut health_latencies_us = Vec::new();
        let mut burst_latencies_us = Vec::new();

        for _ in 0..poll_bursts {
            let t0 = std::time::Instant::now();
            let poll_task = tokio::spawn(async move {
                let ((st_status, comps), (st_events, wg), (st_inv, invs)) = tokio::join!(
                    get_http_bearer(addr, "/status", TEST_TELEMETRY_TOKEN),
                    get_http_bearer(addr, "/v1/wormgraph/events?limit=50", TEST_TELEMETRY_TOKEN),
                    get_http_bearer(addr, "/v1/invariants", TEST_TELEMETRY_TOKEN),
                );
                assert_eq!(st_status, 200);
                assert_eq!(st_events, 200);
                assert_eq!(st_inv, 200);
                assert_eq!(wg["total"], 100_000);
                assert_eq!(wg["events"].as_array().unwrap().len(), 50);
                assert_eq!(wg["events"][0]["sequence"], 99_999);
                assert!(comps
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|c| c["name"] == "wormgraph" && c["state"] == "VERIFIED"));
                assert!(invs
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|i| i["id"] == "INV-OS-02" && i["status"] == "VERIFIED"));
            });
            let health_task = tokio::spawn(async move {
                let mut lats = Vec::new();
                for _ in 0..5 {
                    let h0 = std::time::Instant::now();
                    let (st, body) = get_http(addr, "/healthz").await;
                    assert_eq!(st, 200);
                    assert_eq!(body["status"], "ok");
                    lats.push(h0.elapsed().as_micros());
                }
                lats
            });
            poll_task.await.unwrap();
            burst_latencies_us.push(t0.elapsed().as_micros());
            health_latencies_us.extend(health_task.await.unwrap());
        }

        let (total_opens, worker_opens) = open_guard.snapshot();
        assert_eq!(
            worker_opens, 0,
            "leituras SQLite não podem bloquear a thread worker do Tokio (spawn_blocking)"
        );
        assert_eq!(
            total_opens,
            poll_bursts * 3,
            "cada ciclo de telemetria deve abrir SQLite exatamente 3 vezes (1 /status, 1 /v1/wormgraph/events, 1 /v1/invariants)"
        );

        health_latencies_us.sort_unstable();
        burst_latencies_us.sort_unstable();
        let h_p50 = health_latencies_us[health_latencies_us.len() / 2];
        let h_p95 = health_latencies_us[(health_latencies_us.len() * 95) / 100];
        let h_max = *health_latencies_us.last().unwrap();
        let b_p50 = burst_latencies_us[burst_latencies_us.len() / 2];
        let b_p95 = burst_latencies_us[(burst_latencies_us.len() * 95) / 100];
        println!(
            "POST-FIX 100k rows: healthz p50={:.2}ms p95={:.2}ms max={:.2}ms | burst p50={:.2}ms p95={:.2}ms | opens/burst={} worker_opens={}",
            h_p50 as f64 / 1000.0,
            h_p95 as f64 / 1000.0,
            h_max as f64 / 1000.0,
            b_p50 as f64 / 1000.0,
            b_p95 as f64 / 1000.0,
            total_opens / poll_bursts,
            worker_opens,
        );
        assert!(
            h_p95 < 5_000,
            "latência p95 de /healthz em runtime current_thread deve ficar abaixo de 5 ms (obtido {:.2} ms)",
            h_p95 as f64 / 1000.0
        );

        server.abort();
    }
}
