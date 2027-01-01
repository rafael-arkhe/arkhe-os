//! Sondas HTTP de liveness (`/healthz`) e readiness (`/readyz`) e roteamento MCP do `arkhe-ai-mcp`.

use crate::rpc::{
    handle_rpc, handle_rpc_async_value_with_manifest, McpErrorPayload, RuntimeHttpClient,
    MCP_PROTOCOL_VERSION_LATEST,
};
use crate::server::{McpServer, ValidatedAdapterManifest};
use crate::session::{
    InMemorySessionStore, McpSessionStore, SessionConfig, SessionStoreError, MCP_SESSION_ID_HEADER,
};
use crate::strict_json::StrictJsonF01;
use arkhe_health::{HealthRegistry, SyncHealthCheck};
use axum::{
    body::Body,
    extract::{Json, Request, State},
    http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Router,
};
use serde_json::{json, Value};
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

/// Timeout padrão aplicado às verificações locais de readiness.
pub const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Comprimento mínimo em bytes exigido para o token Bearer de entrada (`ARKHE_MCP_TOKEN`).
pub const MIN_MCP_TOKEN_LEN: usize = 32;

fn validate_bearer_token(env_name: &str, raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!(
            "{env_name} não pode ser vazio ou conter apenas espaços"
        ));
    }
    if trimmed.chars().any(char::is_whitespace) {
        return Err(format!("{env_name} não pode conter espaços em branco"));
    }
    if trimmed.len() < MIN_MCP_TOKEN_LEN {
        return Err(format!(
            "{env_name} deve conter pelo menos {MIN_MCP_TOKEN_LEN} bytes"
        ));
    }
    Ok(trimmed.to_string())
}

/// Valida o token Bearer de entrada configurado via `ARKHE_MCP_TOKEN`.
///
/// Rejeita valores vazios, compostos apenas por espaços em branco, com espaços internos
/// ou menores que [`MIN_MCP_TOKEN_LEN`] bytes.
pub fn validate_mcp_token(raw: &str) -> Result<String, String> {
    validate_bearer_token("ARKHE_MCP_TOKEN", raw)
}

/// Comparação em tempo constante usando digests BLAKE3 de tamanho fixo (32 bytes),
/// evitando vazamento por temporização tanto do conteúdo quanto do comprimento.
fn constant_time_token_eq(provided: &str, expected: &str) -> bool {
    let provided_hash = blake3::hash(provided.as_bytes());
    let expected_hash = blake3::hash(expected.as_bytes());
    let mut diff = 0u8;
    for (a, b) in provided_hash
        .as_bytes()
        .iter()
        .zip(expected_hash.as_bytes().iter())
    {
        diff |= a ^ b;
    }
    diff == 0
}

/// Origens loopback padrão permitidas pelo transporte Streamable HTTP conforme MCP 2025-03-26.
pub fn default_allowed_origins() -> Vec<String> {
    vec![
        "http://localhost".to_string(),
        "http://127.0.0.1".to_string(),
        "http://[::1]".to_string(),
        "https://localhost".to_string(),
        "https://127.0.0.1".to_string(),
        "https://[::1]".to_string(),
    ]
}

/// Configuração HTTP do servidor Streamable HTTP MCP (allowlist de `Origin` e limites de sessão).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpConfig {
    pub allowed_origins: Vec<String>,
    pub session: SessionConfig,
}

impl HttpConfig {
    pub fn new(allowed_origins: Vec<String>, session: SessionConfig) -> Self {
        Self {
            allowed_origins,
            session,
        }
    }

    /// Constrói a configuração HTTP a partir de `ARKHE_MCP_ALLOWED_ORIGINS` (lista separada por vírgulas)
    /// e das variáveis de sessão (`ARKHE_MCP_MAX_SESSIONS`, `ARKHE_MCP_SESSION_IDLE_TTL_SECS`).
    pub fn from_env() -> Self {
        let allowed_origins = match std::env::var("ARKHE_MCP_ALLOWED_ORIGINS") {
            Ok(raw) if !raw.trim().is_empty() => raw
                .split(',')
                .map(str::trim)
                .filter(|entry| !entry.is_empty())
                .map(ToOwned::to_owned)
                .collect(),
            _ => default_allowed_origins(),
        };
        Self {
            allowed_origins,
            session: SessionConfig::from_env(),
        }
    }

    pub fn with_allowed_origins(mut self, allowed_origins: Vec<String>) -> Self {
        self.allowed_origins = allowed_origins;
        self
    }

    pub fn with_session_config(mut self, session: SessionConfig) -> Self {
        self.session = session;
        self
    }
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            allowed_origins: default_allowed_origins(),
            session: SessionConfig::default(),
        }
    }
}

/// Estado compartilhado das sondas de prontidão, autenticação Bearer de entrada, sessões Streamable HTTP, manifesto validado no boot e cliente HTTP do `arkhe-runtime`.
#[derive(Clone)]
pub struct McpProbeState {
    ready: Arc<AtomicBool>,
    probe_timeout: Duration,
    runtime_client: Option<RuntimeHttpClient>,
    adapter_manifest: Arc<ValidatedAdapterManifest>,
    mcp_token: Option<Arc<String>>,
    metrics_token: Option<Arc<String>>,
    session_store: Arc<dyn McpSessionStore>,
    http_config: HttpConfig,
}

impl McpProbeState {
    pub fn new(ready: bool) -> Self {
        let http_config = HttpConfig::default();
        let session_store = Arc::new(InMemorySessionStore::with_config(
            http_config.session.clone(),
        ));
        Self {
            ready: Arc::new(AtomicBool::new(ready)),
            probe_timeout: DEFAULT_PROBE_TIMEOUT,
            runtime_client: None,
            adapter_manifest: McpServer::embedded_manifest_arc(),
            mcp_token: None,
            metrics_token: None,
            session_store,
            http_config,
        }
    }

    /// Constrói estado a partir de `ARKHE_MCP_TOKEN` (autenticação de entrada),
    /// `ARKHE_MCP_ALLOWED_ORIGINS` / limites de sessão e `ARKHE_RUNTIME_URL` / `ARKHE_RUNTIME_TOKEN`.
    ///
    /// Mantém `ARKHE_MCP_TOKEN` estritamente separado de `ARKHE_RUNTIME_TOKEN`: se
    /// `ARKHE_MCP_TOKEN` estiver ausente ou inválido, `POST /mcp` falha fechado com HTTP 503.
    pub fn from_env() -> Self {
        let mut state = Self::new(true).with_http_config(HttpConfig::from_env());
        match RuntimeHttpClient::try_from_env() {
            Ok(client) => {
                state.runtime_client = client;
            }
            Err(err) => {
                tracing::warn!(
                    service = "arkhe-ai-mcp",
                    error = %err,
                    "FAIL_CLOSED: configuração inválida do arkhe-runtime; cliente runtime permanecerá desabilitado"
                );
            }
        }
        match std::env::var("ARKHE_MCP_TOKEN") {
            Ok(raw) => match validate_mcp_token(&raw) {
                Ok(token) => {
                    state.mcp_token = Some(Arc::new(token));
                }
                Err(reason) => {
                    tracing::warn!(
                        service = "arkhe-ai-mcp",
                        reason = %reason,
                        "ARKHE_MCP_TOKEN inválido; POST /mcp permanecerá bloqueado em modo fail-closed (503)"
                    );
                }
            },
            Err(_) => {
                tracing::warn!(
                    service = "arkhe-ai-mcp",
                    "ARKHE_MCP_TOKEN não definido; POST /mcp permanecerá bloqueado em modo fail-closed (503)"
                );
            }
        }
        if let Ok(raw) = std::env::var("ARKHE_MCP_METRICS_TOKEN") {
            match validate_bearer_token("ARKHE_MCP_METRICS_TOKEN", &raw) {
                Ok(token) => {
                    state.metrics_token = Some(Arc::new(token));
                }
                Err(reason) => {
                    tracing::warn!(
                        service = "arkhe-ai-mcp",
                        reason = %reason,
                        "ARKHE_MCP_METRICS_TOKEN inválido; GET /metrics usará ARKHE_MCP_TOKEN se configurado ou permanecerá bloqueado em modo fail-closed (503)"
                    );
                }
            }
        }
        state
    }

    pub fn with_http_config(mut self, config: HttpConfig) -> Self {
        self.session_store = Arc::new(InMemorySessionStore::with_config(config.session.clone()));
        self.http_config = config;
        self
    }

    pub fn with_allowed_origins(mut self, allowed_origins: Vec<String>) -> Self {
        self.http_config.allowed_origins = allowed_origins;
        self
    }

    pub fn http_config(&self) -> &HttpConfig {
        &self.http_config
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.probe_timeout = timeout;
        self
    }

    pub fn probe_timeout(&self) -> Duration {
        self.probe_timeout
    }

    pub fn with_runtime_client(mut self, client: Option<RuntimeHttpClient>) -> Self {
        let embedded = McpServer::embedded_manifest_arc();
        let state_has_custom_manifest = !Arc::ptr_eq(&self.adapter_manifest, &embedded);
        self.runtime_client = client.map(|mut c| {
            if state_has_custom_manifest {
                c.set_adapter_manifest_arc(Arc::clone(&self.adapter_manifest));
            } else if !Arc::ptr_eq(&c.adapter_manifest_arc(), &embedded) {
                self.adapter_manifest = c.adapter_manifest_arc();
            }
            c
        });
        self
    }

    /// Associa o `ValidatedAdapterManifest` validado no boot ao estado HTTP e ao cliente runtime.
    pub fn with_adapter_manifest(mut self, manifest: ValidatedAdapterManifest) -> Self {
        let arc = Arc::new(manifest);
        self.adapter_manifest = Arc::clone(&arc);
        if let Some(client) = self.runtime_client.as_mut() {
            client.set_adapter_manifest_arc(arc);
        }
        self
    }

    /// Retorna o `ValidatedAdapterManifest` ativo neste servidor MCP.
    pub fn adapter_manifest(&self) -> &ValidatedAdapterManifest {
        self.adapter_manifest.as_ref()
    }

    pub fn with_session_store(mut self, store: Arc<dyn McpSessionStore>) -> Self {
        self.session_store = store;
        self
    }

    pub fn session_store(&self) -> &dyn McpSessionStore {
        self.session_store.as_ref()
    }

    pub fn runtime_client(&self) -> Option<&RuntimeHttpClient> {
        self.runtime_client.as_ref()
    }

    /// Configura o token Bearer de entrada após validar o comprimento mínimo de 32 bytes.
    pub fn with_mcp_token(mut self, token: impl AsRef<str>) -> Result<Self, String> {
        let validated = validate_mcp_token(token.as_ref())?;
        self.mcp_token = Some(Arc::new(validated));
        Ok(self)
    }

    /// Configura o token Bearer dedicado de métricas (`ARKHE_MCP_METRICS_TOKEN`) após validar
    /// o comprimento mínimo de 32 bytes.
    pub fn with_metrics_token(mut self, token: impl AsRef<str>) -> Result<Self, String> {
        let validated = validate_bearer_token("ARKHE_MCP_METRICS_TOKEN", token.as_ref())?;
        self.metrics_token = Some(Arc::new(validated));
        Ok(self)
    }

    /// Retorna o token Bearer efetivo para `GET /metrics`, priorizando
    /// `ARKHE_MCP_METRICS_TOKEN` (quando definido e validado) e reutilizando
    /// `ARKHE_MCP_TOKEN` como fallback. Retorna `None` quando nenhum token está
    /// configurado, exigindo bloqueio fail-closed no roteador.
    pub fn metrics_bearer_token(&self) -> Option<String> {
        self.metrics_token
            .as_deref()
            .or(self.mcp_token.as_deref())
            .cloned()
    }

    pub fn has_mcp_token(&self) -> bool {
        self.mcp_token.is_some()
    }

    fn mcp_token(&self) -> Option<&str> {
        self.mcp_token.as_deref().map(String::as_str)
    }

    pub fn set_ready(&self, ready: bool) {
        self.ready.store(ready, Ordering::Release);
    }

    pub fn is_ready(&self) -> bool {
        self.ready.load(Ordering::Acquire)
    }
}

impl Default for McpProbeState {
    fn default() -> Self {
        Self::new(true)
    }
}

fn structured_error_response(status: StatusCode, payload: McpErrorPayload) -> Response {
    (
        status,
        Json(json!({
            "error": payload.error_code,
            "error_code": payload.error_code,
            "message": payload.message,
            "hint": payload.hint,
            "doc_url": payload.doc_url,
        })),
    )
        .into_response()
}

fn normalize_origin(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    let (scheme, rest) = trimmed.split_once("://")?;
    if scheme.is_empty()
        || rest.is_empty()
        || rest.contains('/')
        || rest.contains('?')
        || rest.contains('#')
        || rest.chars().any(char::is_whitespace)
    {
        return None;
    }
    Some(format!(
        "{}://{}",
        scheme.to_ascii_lowercase(),
        rest.to_ascii_lowercase()
    ))
}

fn is_origin_allowed(origin: &str, allowed_origins: &[String]) -> bool {
    let Some(normalized) = normalize_origin(origin) else {
        return false;
    };
    allowed_origins
        .iter()
        .filter_map(|candidate| normalize_origin(candidate))
        .any(|allowed| allowed == normalized)
}

async fn validate_mcp_origin(
    State(state): State<McpProbeState>,
    req: Request,
    next: Next,
) -> Response {
    let mut origin_headers = req.headers().get_all(header::ORIGIN).iter();
    let Some(first) = origin_headers.next() else {
        return next.run(req).await;
    };
    if origin_headers.next().is_some() {
        return structured_error_response(
            StatusCode::FORBIDDEN,
            McpErrorPayload::origin_forbidden(),
        );
    }
    let Ok(origin_str) = first.to_str() else {
        return structured_error_response(
            StatusCode::FORBIDDEN,
            McpErrorPayload::origin_forbidden(),
        );
    };
    if !is_origin_allowed(origin_str, &state.http_config().allowed_origins) {
        return structured_error_response(
            StatusCode::FORBIDDEN,
            McpErrorPayload::origin_forbidden(),
        );
    }
    next.run(req).await
}

async fn require_mcp_bearer_auth(
    State(state): State<McpProbeState>,
    req: Request,
    next: Next,
) -> Response {
    let Some(expected_token) = state.mcp_token() else {
        return structured_error_response(
            StatusCode::SERVICE_UNAVAILABLE,
            McpErrorPayload::mcp_auth_unconfigured(),
        );
    };

    let provided = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .filter(|token| !token.is_empty());

    match provided {
        Some(token) if constant_time_token_eq(token, expected_token) => next.run(req).await,
        _ => {
            let mut resp = structured_error_response(
                StatusCode::UNAUTHORIZED,
                McpErrorPayload::auth_required(),
            );
            resp.headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
            resp
        }
    }
}

fn extract_session_id(headers: &HeaderMap) -> Option<String> {
    headers
        .get(MCP_SESSION_ID_HEADER)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned)
}

fn attach_session_header(resp: &mut Response, session_id: &str) {
    if let Ok(value) = HeaderValue::from_str(session_id) {
        resp.headers_mut()
            .insert(HeaderName::from_static("mcp-session-id"), value);
    }
}

async fn mcp_post(
    State(state): State<McpProbeState>,
    headers: HeaderMap,
    StrictJsonF01(body): StrictJsonF01,
) -> Response {
    let method = body.get("method").and_then(Value::as_str).unwrap_or("");
    let incoming_session_id = extract_session_id(&headers);

    if method != "initialize" {
        if let Some(ref session_id) = incoming_session_id {
            if !state.session_store().session_exists(session_id) {
                return structured_error_response(
                    StatusCode::NOT_FOUND,
                    McpErrorPayload::session_not_found(session_id),
                );
            }
        }
    }

    let rpc_resp = handle_rpc_async_value_with_manifest(
        &body,
        state.runtime_client(),
        state.adapter_manifest().manifest_id(),
    )
    .await;
    let mut response = Json(rpc_resp.clone()).into_response();

    if method == "initialize" && rpc_resp.get("error").is_none() {
        let negotiated = rpc_resp
            .pointer("/result/protocolVersion")
            .and_then(Value::as_str)
            .unwrap_or(MCP_PROTOCOL_VERSION_LATEST)
            .to_string();
        match state.session_store().create_session(negotiated) {
            Ok(session) => attach_session_header(&mut response, &session.id),
            Err(SessionStoreError::CapacityExceeded { max_sessions }) => {
                return structured_error_response(
                    StatusCode::TOO_MANY_REQUESTS,
                    McpErrorPayload::session_capacity_exceeded(max_sessions),
                );
            }
            Err(SessionStoreError::EntropyFailure(_)) => {
                return structured_error_response(
                    StatusCode::SERVICE_UNAVAILABLE,
                    McpErrorPayload::session_entropy_unavailable(),
                );
            }
        }
    } else if let Some(session_id) = incoming_session_id {
        attach_session_header(&mut response, &session_id);
    }

    response
}

async fn mcp_get(State(state): State<McpProbeState>, headers: HeaderMap) -> Response {
    if let Some(accept) = headers
        .get(header::ACCEPT)
        .and_then(|value| value.to_str().ok())
    {
        if !accept.contains("text/event-stream") && !accept.contains("*/*") {
            return structured_error_response(
                StatusCode::NOT_ACCEPTABLE,
                McpErrorPayload::not_acceptable(),
            );
        }
    }

    let Some(session_id) = extract_session_id(&headers) else {
        return structured_error_response(
            StatusCode::BAD_REQUEST,
            McpErrorPayload::session_required(),
        );
    };

    let Some(session) = state.session_store().get_session(&session_id) else {
        return structured_error_response(
            StatusCode::NOT_FOUND,
            McpErrorPayload::session_not_found(&session_id),
        );
    };

    let event_data = json!({
        "session_id": session.id,
        "protocolVersion": session.protocol_version,
        "service": "arkhe-ai-mcp",
    });
    let sse_frame = format!("event: ready\ndata: {event_data}\n\n");

    let mut response = (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/event-stream"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        Body::from(sse_frame),
    )
        .into_response();
    attach_session_header(&mut response, &session.id);
    response
}

async fn mcp_delete(State(state): State<McpProbeState>, headers: HeaderMap) -> Response {
    let Some(session_id) = extract_session_id(&headers) else {
        return structured_error_response(
            StatusCode::BAD_REQUEST,
            McpErrorPayload::session_required(),
        );
    };

    if state.session_store().delete_session(&session_id) {
        StatusCode::NO_CONTENT.into_response()
    } else {
        structured_error_response(
            StatusCode::NOT_FOUND,
            McpErrorPayload::session_not_found(&session_id),
        )
    }
}

/// Constrói as rotas Streamable HTTP autenticadas em `/mcp` (`POST`, `GET` SSE e `DELETE`)
/// com validação de `Origin` (MCP 2025-03-26) e middleware Bearer fail-closed.
pub fn mcp_route(state: McpProbeState) -> Router {
    Router::new()
        .route("/mcp", post(mcp_post).get(mcp_get).delete(mcp_delete))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_mcp_bearer_auth,
        ))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            validate_mcp_origin,
        ))
        .with_state(state)
}

/// Constrói o roteador Axum do `arkhe-ai-mcp` com `/healthz`, `/readyz`, `/health` (sem autenticação)
/// e `/mcp` (protegido por Bearer token fail-closed).
pub fn build_router(state: McpProbeState) -> Router {
    let token_state = state.clone();
    let ready_state = state.clone();
    let registry = Arc::new(
        HealthRegistry::new("arkhe-ai-mcp")
            .with_check(SyncHealthCheck::new("mcp_auth_token", move || {
                token_state.has_mcp_token()
            }))
            .with_check(SyncHealthCheck::new("runtime_ready", move || {
                ready_state.is_ready()
            }))
            .with_check(SyncHealthCheck::new("json_rpc", || {
                let raw = handle_rpc(r#"{"jsonrpc":"2.0","id":"readyz","method":"ping"}"#);
                serde_json::from_str::<Value>(&raw)
                    .map(|v| v.get("result").is_some() && v.get("error").is_none())
                    .unwrap_or(false)
            })),
    );
    Router::new()
        .route("/health", get(|| async { "OK" }))
        .merge(mcp_route(state))
        .merge(arkhe_health::axum::router(registry))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    const TEST_MCP_TOKEN: &str = "mcp-inbound-bearer-token-32-bytes-minimum-value";

    async fn get_http(addr: std::net::SocketAddr, path: &str) -> (u16, Value) {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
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
        let json: Value = serde_json::from_str(body.trim()).unwrap();
        (status, json)
    }

    #[test]
    fn validate_mcp_token_rejects_empty_whitespace_and_short_values() {
        assert!(validate_mcp_token("").is_err());
        assert!(validate_mcp_token("   \t\n  ").is_err());
        assert!(validate_mcp_token(&" ".repeat(40)).is_err());
        assert!(validate_mcp_token("too-short-token").is_err());
        assert!(validate_mcp_token(&"a".repeat(31)).is_err());
        assert!(validate_mcp_token("token with internal whitespace that is long enough").is_err());
        assert_eq!(
            validate_mcp_token(&format!("  {}  ", "a".repeat(32))).unwrap(),
            "a".repeat(32)
        );
    }

    #[test]
    fn metrics_bearer_token_prioritizes_dedicated_token_then_mcp_token_else_none() {
        let empty = McpProbeState::new(true);
        assert_eq!(empty.metrics_bearer_token(), None);

        let mcp_only = McpProbeState::new(true)
            .with_mcp_token(TEST_MCP_TOKEN)
            .unwrap();
        assert_eq!(
            mcp_only.metrics_bearer_token().as_deref(),
            Some(TEST_MCP_TOKEN)
        );

        let dedicated_token = "metrics-dedicated-bearer-token-32-bytes-minimum";
        let both = McpProbeState::new(true)
            .with_mcp_token(TEST_MCP_TOKEN)
            .unwrap()
            .with_metrics_token(dedicated_token)
            .unwrap();
        assert_eq!(
            both.metrics_bearer_token().as_deref(),
            Some(dedicated_token)
        );

        let dedicated_only = McpProbeState::new(true)
            .with_metrics_token(dedicated_token)
            .unwrap();
        assert_eq!(
            dedicated_only.metrics_bearer_token().as_deref(),
            Some(dedicated_token)
        );
        assert!(McpProbeState::new(true)
            .with_metrics_token("curto")
            .is_err());
    }

    #[tokio::test]
    async fn healthz_and_readyz_reflect_mcp_runtime_state() {
        let probe_state = McpProbeState::new(true)
            .with_mcp_token(TEST_MCP_TOKEN)
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = build_router(probe_state.clone());
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let (status, body) = get_http(addr, "/healthz").await;
        assert_eq!(status, 200);
        assert_eq!(body["alive"], true);
        assert_eq!(body["service"], "arkhe-ai-mcp");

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
    async fn mcp_fails_closed_when_token_is_unconfigured() {
        let probe_state = McpProbeState::new(true);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, build_router(probe_state)).await;
        });

        let http = reqwest::Client::new();
        let resp = http
            .post(format!("http://{addr}/mcp"))
            .bearer_auth(TEST_MCP_TOKEN)
            .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);

        server.abort();
    }

    #[tokio::test]
    async fn mcp_tools_query_arkhe_runtime_health_and_evidence_via_http() {
        use axum::extract::Path;
        use axum::http::HeaderMap;

        let valid_digest = "a".repeat(64);
        let digest_clone = valid_digest.clone();

        let runtime_app = Router::new()
            .route(
                "/health",
                get(|headers: HeaderMap| async move {
                    if headers.get("authorization").and_then(|v| v.to_str().ok())
                        != Some("Bearer test-token")
                    {
                        return (StatusCode::UNAUTHORIZED, Json(json!({"error": "auth"})));
                    }
                    (StatusCode::OK, Json(json!({"status": "ok"})))
                }),
            )
            .route(
                "/v1/evidence/{digest}",
                get(move |headers: HeaderMap, Path(d): Path<String>| {
                    let expected = digest_clone.clone();
                    async move {
                        if headers.get("authorization").and_then(|v| v.to_str().ok())
                            != Some("Bearer test-token")
                        {
                            return (StatusCode::UNAUTHORIZED, Json(json!({"error": "auth"})));
                        }
                        if d == expected {
                            (
                                StatusCode::OK,
                                Json(json!({
                                    "record_hash": expected,
                                    "kind": "work-authorization",
                                })),
                            )
                        } else {
                            (StatusCode::NOT_FOUND, Json(json!({"error": "not found"})))
                        }
                    }
                }),
            );

        let rt_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rt_addr = rt_listener.local_addr().unwrap();
        let rt_server = tokio::spawn(async move {
            let _ = axum::serve(rt_listener, runtime_app).await;
        });

        let client =
            RuntimeHttpClient::try_new(format!("http://{rt_addr}"), Some("test-token".to_string()))
                .expect("cliente runtime loopback válido");
        let probe_state = McpProbeState::new(true)
            .with_runtime_client(Some(client))
            .with_mcp_token(TEST_MCP_TOKEN)
            .unwrap();
        let mcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mcp_addr = mcp_listener.local_addr().unwrap();
        let mcp_server = tokio::spawn(async move {
            let _ = axum::serve(mcp_listener, build_router(probe_state)).await;
        });

        let http = reqwest::Client::new();
        let health_payload = json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {"name": "arkhe_runtime_health"}
        });

        // Requisição sem cabeçalho Authorization deve receber 401 Unauthorized.
        let unauth_resp = http
            .post(format!("http://{mcp_addr}/mcp"))
            .json(&health_payload)
            .send()
            .await
            .unwrap();
        assert_eq!(unauth_resp.status(), reqwest::StatusCode::UNAUTHORIZED);

        // Requisição com token Bearer incorreto deve receber 401 Unauthorized.
        let wrong_token_resp = http
            .post(format!("http://{mcp_addr}/mcp"))
            .bearer_auth("wrong-bearer-token-value-at-least-32-bytes-long")
            .json(&health_payload)
            .send()
            .await
            .unwrap();
        assert_eq!(wrong_token_resp.status(), reqwest::StatusCode::UNAUTHORIZED);

        // Requisição autenticada com Bearer token válido deve consultar arkhe_runtime_health.
        let health_resp: Value = http
            .post(format!("http://{mcp_addr}/mcp"))
            .bearer_auth(TEST_MCP_TOKEN)
            .json(&health_payload)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(health_resp["result"]["isError"], false);
        let health_text = health_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap();
        let health_json: Value = serde_json::from_str(health_text).unwrap();
        assert_eq!(health_json["reachable"], true);
        assert_eq!(health_json["body"]["status"], "ok");

        // Requisição autenticada com Bearer token válido deve consultar arkhe_evidence_get.
        let ev_resp: Value = http
            .post(format!("http://{mcp_addr}/mcp"))
            .bearer_auth(TEST_MCP_TOKEN)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "arkhe_evidence_get",
                    "arguments": {"digest": valid_digest}
                }
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ev_resp["result"]["isError"], false);
        let ev_text = ev_resp["result"]["content"][0]["text"].as_str().unwrap();
        let ev_json: Value = serde_json::from_str(ev_text).unwrap();
        assert_eq!(ev_json["found"], true);
        assert_eq!(ev_json["envelope"]["kind"], "work-authorization");

        mcp_server.abort();
        rt_server.abort();
    }

    #[tokio::test]
    async fn mcp_http_dispatches_json_values_for_methods_unknown_tools_and_large_work_payloads() {
        use axum::http::HeaderMap;

        let expected_digest = "d".repeat(64);
        let digest_clone = expected_digest.clone();
        let large_prompt = "x".repeat(128 * 1024);
        let expected_params_digest = arkhe_runtime_client::Digest32::blake3(
            b"AKG:CLIENT:PARAMS:v1\0",
            large_prompt.as_bytes(),
        );
        let expected_params_json = serde_json::to_value(expected_params_digest).unwrap();
        let expected_params_hex = expected_params_digest.to_hex();
        let expected_params_json_clone = expected_params_json.clone();
        let expected_params_hex_clone = expected_params_hex.clone();

        let runtime_app = Router::new().route(
            "/v1/work",
            post(move |headers: HeaderMap, Json(body): Json<Value>| {
                let digest = digest_clone.clone();
                let expected_params = expected_params_json_clone.clone();
                let expected_hex = expected_params_hex_clone.clone();
                async move {
                    if headers.get("authorization").and_then(|v| v.to_str().ok())
                        != Some("Bearer test-token")
                    {
                        return (StatusCode::UNAUTHORIZED, Json(json!({"error": "auth"})));
                    }
                    assert!(
                        body.get("telemetry").is_none(),
                        "arkhe_submit_work não pode fabricar telemetria sintética: {body}"
                    );
                    let params_digest = body
                        .pointer("/intent/parameters_digest")
                        .cloned()
                        .unwrap_or(Value::Null);
                    assert_eq!(params_digest, expected_params);
                    (
                        StatusCode::OK,
                        Json(json!({
                            "record_hash": digest,
                            "formal_verdict": "OK",
                            "parameters_digest": expected_hex,
                        })),
                    )
                }
            }),
        );

        let rt_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rt_addr = rt_listener.local_addr().unwrap();
        let rt_server = tokio::spawn(async move {
            let _ = axum::serve(rt_listener, runtime_app).await;
        });

        let guarded_fixture = crate::guarded_effect_adapter::tests::TestGuardedBrokerFixture::new();
        let client =
            RuntimeHttpClient::try_new(format!("http://{rt_addr}"), Some("test-token".to_string()))
                .expect("cliente runtime loopback válido")
                .with_execution_broker(guarded_fixture.broker());
        let probe_state = McpProbeState::new(true)
            .with_runtime_client(Some(client))
            .with_mcp_token(TEST_MCP_TOKEN)
            .unwrap();
        let mcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mcp_addr = mcp_listener.local_addr().unwrap();
        let mcp_server = tokio::spawn(async move {
            let _ = axum::serve(mcp_listener, build_router(probe_state)).await;
        });

        let http = reqwest::Client::new();
        let url = format!("http://{mcp_addr}/mcp");

        // initialize
        let init_resp: Value = http
            .post(&url)
            .bearer_auth(TEST_MCP_TOKEN)
            .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(init_resp["id"], 1);
        assert_eq!(init_resp["result"]["protocolVersion"], "2024-11-05");
        assert_eq!(init_resp["result"]["serverInfo"]["name"], "arkhe-os");

        // tools/list
        let list_resp: Value = http
            .post(&url)
            .bearer_auth(TEST_MCP_TOKEN)
            .json(&json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(list_resp["id"], 2);
        let tools = list_resp["result"]["tools"].as_array().unwrap();
        assert!(tools.iter().any(|t| t["name"] == "arkhe_submit_work"));

        // ping
        let ping_resp: Value = http
            .post(&url)
            .bearer_auth(TEST_MCP_TOKEN)
            .json(&json!({"jsonrpc": "2.0", "id": 3, "method": "ping"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ping_resp["id"], 3);
        assert_eq!(ping_resp["result"], json!({}));

        // ferramenta desconhecida
        let unknown_resp: Value = http
            .post(&url)
            .bearer_auth(TEST_MCP_TOKEN)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "unknown_tool_http"}
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(unknown_resp["id"], 4);
        assert_eq!(unknown_resp["error"]["code"], -32602);
        assert_eq!(
            unknown_resp["error"]["data"]["error_code"],
            "MCP_UNKNOWN_TOOL"
        );

        // valores JSON válidos não-objeto (null e [])
        for non_obj in [Value::Null, json!([])] {
            let resp: Value = http
                .post(&url)
                .bearer_auth(TEST_MCP_TOKEN)
                .json(&non_obj)
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(resp["id"], Value::Null);
            assert_eq!(resp["error"]["code"], -32601);
            assert_eq!(resp["error"]["data"]["error_code"], "MCP_METHOD_NOT_FOUND");
        }

        // JSON malformado ainda falha no extrator Json<Value> com HTTP 400
        let malformed = http
            .post(&url)
            .bearer_auth(TEST_MCP_TOKEN)
            .header(header::CONTENT_TYPE, "application/json")
            .body("{invalid json")
            .send()
            .await
            .unwrap();
        assert_eq!(malformed.status(), reqwest::StatusCode::BAD_REQUEST);

        // payload grande em arkhe_submit_work
        let work_bundle = guarded_fixture.make_bundle("http-large-work");
        let work_resp: Value = http
            .post(&url)
            .bearer_auth(TEST_MCP_TOKEN)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "arkhe_submit_work",
                    "arguments": {
                        "prompt": large_prompt,
                        "capability": "code_generation",
                        "requested_by": "http-consumer-test",
                        "tau_epistemic_label": "HIPÓTESE",
                        "guarded_effect": work_bundle
                    }
                }
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(work_resp["id"], 5);
        assert_eq!(work_resp["result"]["isError"], false);
        let work_text = work_resp["result"]["content"][0]["text"].as_str().unwrap();
        let work_json: Value = serde_json::from_str(work_text).unwrap();
        assert_eq!(work_json["record_hash"], expected_digest);
        assert_eq!(work_json["parameters_digest"], expected_params_hex);

        mcp_server.abort();
        rt_server.abort();
    }

    #[tokio::test]
    async fn mcp_streamable_http_negotiates_session_sse_and_delete_teardown() {
        let probe_state = McpProbeState::new(true)
            .with_mcp_token(TEST_MCP_TOKEN)
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, build_router(probe_state)).await;
        });

        let http = reqwest::Client::new();
        let url = format!("http://{addr}/mcp");

        // 1. POST /mcp com initialize negocia protocolVersion 2025-03-26 e retorna Mcp-Session-Id.
        let init_resp = http
            .post(&url)
            .bearer_auth(TEST_MCP_TOKEN)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": "2025-03-26" }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(init_resp.status(), reqwest::StatusCode::OK);
        let session_id = init_resp
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .expect("POST /mcp initialize deve retornar cabeçalho Mcp-Session-Id")
            .to_string();
        assert!(!session_id.is_empty());
        let init_body: Value = init_resp.json().await.unwrap();
        assert_eq!(init_body["result"]["protocolVersion"], "2025-03-26");

        // 2. GET /mcp sem Bearer token deve falhar fechado com 401.
        let unauth_sse = http
            .get(&url)
            .header(header::ACCEPT, "text/event-stream")
            .header("Mcp-Session-Id", &session_id)
            .send()
            .await
            .unwrap();
        assert_eq!(unauth_sse.status(), reqwest::StatusCode::UNAUTHORIZED);

        // 3. GET /mcp autenticado com Accept: text/event-stream e Mcp-Session-Id retorna SSE válido.
        let sse_resp = http
            .get(&url)
            .bearer_auth(TEST_MCP_TOKEN)
            .header(header::ACCEPT, "text/event-stream")
            .header("Mcp-Session-Id", &session_id)
            .send()
            .await
            .unwrap();
        assert_eq!(sse_resp.status(), reqwest::StatusCode::OK);
        let content_type = sse_resp
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(
            content_type.contains("text/event-stream"),
            "Content-Type SSE esperado, obtido: {content_type}"
        );
        assert_eq!(
            sse_resp
                .headers()
                .get("mcp-session-id")
                .and_then(|v| v.to_str().ok()),
            Some(session_id.as_str())
        );
        let sse_body = sse_resp.text().await.unwrap();
        assert!(
            sse_body.contains("event:") && sse_body.contains("data:"),
            "framing SSE inválido: {sse_body:?}"
        );
        assert!(sse_body.contains(&session_id));

        // 4. DELETE /mcp sem Bearer token deve falhar fechado com 401.
        let unauth_del = http
            .delete(&url)
            .header("Mcp-Session-Id", &session_id)
            .send()
            .await
            .unwrap();
        assert_eq!(unauth_del.status(), reqwest::StatusCode::UNAUTHORIZED);

        // 5. DELETE /mcp autenticado encerra a sessão com 204 No Content.
        let del_resp = http
            .delete(&url)
            .bearer_auth(TEST_MCP_TOKEN)
            .header("Mcp-Session-Id", &session_id)
            .send()
            .await
            .unwrap();
        assert_eq!(del_resp.status(), reqwest::StatusCode::NO_CONTENT);

        // 6. Uso posterior do Mcp-Session-Id removido deve retornar 404 MCP_SESSION_NOT_FOUND.
        let after_del = http
            .get(&url)
            .bearer_auth(TEST_MCP_TOKEN)
            .header(header::ACCEPT, "text/event-stream")
            .header("Mcp-Session-Id", &session_id)
            .send()
            .await
            .unwrap();
        assert_eq!(after_del.status(), reqwest::StatusCode::NOT_FOUND);
        let after_del_body: Value = after_del.json().await.unwrap();
        assert_eq!(after_del_body["error_code"], "MCP_SESSION_NOT_FOUND");
        assert!(after_del_body["hint"]
            .as_str()
            .is_some_and(|s| !s.is_empty()));
        assert!(after_del_body["doc_url"]
            .as_str()
            .is_some_and(|s| s.contains("docs/API_REFERENCE.md")));

        server.abort();
    }

    #[tokio::test]
    async fn mcp_structured_errors_include_code_hint_and_doc_url() {
        // 1. HTTP 503 MCP_AUTH_UNCONFIGURED quando ARKHE_MCP_TOKEN não está definido.
        let unconfigured_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let unconfigured_addr = unconfigured_listener.local_addr().unwrap();
        let unconfigured_server = tokio::spawn(async move {
            let _ = axum::serve(
                unconfigured_listener,
                build_router(McpProbeState::new(true)),
            )
            .await;
        });

        let http = reqwest::Client::new();
        let resp_503 = http
            .post(format!("http://{unconfigured_addr}/mcp"))
            .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp_503.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
        let body_503: Value = resp_503.json().await.unwrap();
        assert_eq!(body_503["error"], "MCP_AUTH_UNCONFIGURED");
        assert_eq!(body_503["error_code"], "MCP_AUTH_UNCONFIGURED");
        assert!(body_503["message"].as_str().is_some_and(|s| !s.is_empty()));
        assert!(body_503["hint"].as_str().is_some_and(|s| !s.is_empty()));
        assert!(body_503["doc_url"]
            .as_str()
            .is_some_and(|s| s.contains("docs/API_REFERENCE.md")));
        unconfigured_server.abort();

        // 2. HTTP 401 AUTH_REQUIRED e erro de ferramenta quando ARKHE_RUNTIME_URL não está configurado.
        let configured_state = McpProbeState::new(true)
            .with_mcp_token(TEST_MCP_TOKEN)
            .unwrap();
        let configured_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let configured_addr = configured_listener.local_addr().unwrap();
        let configured_server = tokio::spawn(async move {
            let _ = axum::serve(configured_listener, build_router(configured_state)).await;
        });

        let url = format!("http://{configured_addr}/mcp");
        let resp_401 = http
            .post(&url)
            .json(&json!({"jsonrpc": "2.0", "id": 2, "method": "ping"}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp_401.status(), reqwest::StatusCode::UNAUTHORIZED);
        let body_401: Value = resp_401.json().await.unwrap();
        assert_eq!(body_401["error"], "AUTH_REQUIRED");
        assert_eq!(body_401["error_code"], "AUTH_REQUIRED");
        assert!(body_401["message"].as_str().is_some_and(|s| !s.is_empty()));
        assert!(body_401["hint"].as_str().is_some_and(|s| !s.is_empty()));
        assert!(body_401["doc_url"]
            .as_str()
            .is_some_and(|s| s.contains("docs/API_REFERENCE.md")));

        // 3. Chamadas de ferramentas com ARKHE_RUNTIME_URL ausente retornam erro estruturado.
        let tool_calls = vec![
            json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "arkhe_runtime_health"}}),
            json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "arkhe_evidence_get", "arguments": {"digest": "a".repeat(64)}}}),
            json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "arkhe_submit_work", "arguments": {"prompt": "test", "tau_epistemic_label": "HIPÓTESE"}}}),
        ];
        for call in tool_calls {
            let tool_resp: Value = http
                .post(&url)
                .bearer_auth(TEST_MCP_TOKEN)
                .json(&call)
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(tool_resp["result"]["isError"], true);
            let payload_text = tool_resp["result"]["content"][0]["text"]
                .as_str()
                .expect("conteúdo textual da ferramenta ausente");
            let payload_json: Value = serde_json::from_str(payload_text).unwrap();
            assert_eq!(payload_json["error_code"], "ARKHE_RUNTIME_URL_UNCONFIGURED");
            assert!(payload_json["message"]
                .as_str()
                .is_some_and(|s| !s.is_empty()));
            assert!(payload_json["hint"].as_str().is_some_and(|s| !s.is_empty()));
            assert!(payload_json["doc_url"]
                .as_str()
                .is_some_and(|s| s.contains("docs/API_REFERENCE.md")));
        }

        configured_server.abort();
    }

    #[tokio::test]
    async fn rejects_disallowed_origin_and_enforces_session_cap() {
        let http_config = HttpConfig::new(
            vec!["http://localhost:3000".to_string()],
            SessionConfig::new(2, Duration::from_secs(60)),
        );
        let probe_state = McpProbeState::new(true)
            .with_http_config(http_config)
            .with_mcp_token(TEST_MCP_TOKEN)
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, build_router(probe_state)).await;
        });

        let http = reqwest::Client::new();
        let url = format!("http://{addr}/mcp");
        let init_payload = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-03-26" }
        });

        // 1. Origens fora da allowlist (e Origin: null) devem ser rejeitadas com HTTP 403.
        for bad_origin in [
            "https://evil.example",
            "http://localhost:3000.evil.example",
            "null",
        ] {
            let forbidden = http
                .post(&url)
                .bearer_auth(TEST_MCP_TOKEN)
                .header(header::ORIGIN, bad_origin)
                .json(&init_payload)
                .send()
                .await
                .unwrap();
            assert_eq!(
                forbidden.status(),
                reqwest::StatusCode::FORBIDDEN,
                "origem não permitida `{bad_origin}` deve retornar 403 Forbidden"
            );
            let body: Value = forbidden.json().await.unwrap();
            assert_eq!(body["error_code"], "MCP_ORIGIN_FORBIDDEN");
        }

        // GET /mcp e DELETE /mcp também devem rejeitar Origin fora da allowlist com 403.
        let forbidden_get = http
            .get(&url)
            .bearer_auth(TEST_MCP_TOKEN)
            .header(header::ORIGIN, "https://evil.example")
            .header(header::ACCEPT, "text/event-stream")
            .send()
            .await
            .unwrap();
        assert_eq!(forbidden_get.status(), reqwest::StatusCode::FORBIDDEN);

        let forbidden_del = http
            .delete(&url)
            .bearer_auth(TEST_MCP_TOKEN)
            .header(header::ORIGIN, "https://evil.example")
            .send()
            .await
            .unwrap();
        assert_eq!(forbidden_del.status(), reqwest::StatusCode::FORBIDDEN);

        // 2. Origem presente na allowlist deve ser aceita e respeitar o teto max_sessions = 2.
        let s1_resp = http
            .post(&url)
            .bearer_auth(TEST_MCP_TOKEN)
            .header(header::ORIGIN, "http://localhost:3000")
            .json(&init_payload)
            .send()
            .await
            .unwrap();
        assert_eq!(s1_resp.status(), reqwest::StatusCode::OK);
        let s1_id = s1_resp
            .headers()
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .expect("primeira sessão deve retornar Mcp-Session-Id")
            .to_string();
        assert_eq!(s1_id.len(), 64);

        let s2_resp = http
            .post(&url)
            .bearer_auth(TEST_MCP_TOKEN)
            .header(header::ORIGIN, "http://localhost:3000")
            .json(&init_payload)
            .send()
            .await
            .unwrap();
        assert_eq!(s2_resp.status(), reqwest::StatusCode::OK);

        // 3. Terceira sessão além do limite deve retornar HTTP 429 Too Many Requests.
        let s3_resp = http
            .post(&url)
            .bearer_auth(TEST_MCP_TOKEN)
            .header(header::ORIGIN, "http://localhost:3000")
            .json(&init_payload)
            .send()
            .await
            .unwrap();
        assert_eq!(s3_resp.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);
        let s3_body: Value = s3_resp.json().await.unwrap();
        assert_eq!(s3_body["error_code"], "MCP_SESSION_CAPACITY_EXCEEDED");

        // 4. Encerrar a primeira sessão libera capacidade para uma nova inicialização.
        let del_resp = http
            .delete(&url)
            .bearer_auth(TEST_MCP_TOKEN)
            .header(header::ORIGIN, "http://localhost:3000")
            .header("Mcp-Session-Id", &s1_id)
            .send()
            .await
            .unwrap();
        assert_eq!(del_resp.status(), reqwest::StatusCode::NO_CONTENT);

        let s4_resp = http
            .post(&url)
            .bearer_auth(TEST_MCP_TOKEN)
            .header(header::ORIGIN, "http://localhost:3000")
            .json(&init_payload)
            .send()
            .await
            .unwrap();
        assert_eq!(s4_resp.status(), reqwest::StatusCode::OK);

        server.abort();
    }

    #[test]
    fn from_env_disables_runtime_client_and_warns_without_leaking_secrets_on_invalid_runtime_url() {
        use std::sync::{Arc, Mutex};
        use tracing::{
            field::{Field, Visit},
            Event, Level, Metadata, Subscriber,
        };

        struct WarnCapture {
            messages: Arc<Mutex<Vec<String>>>,
        }

        struct FieldCollector(String);

        impl Visit for FieldCollector {
            fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
                if !self.0.is_empty() {
                    self.0.push(' ');
                }
                self.0.push_str(&format!("{}={:?}", field.name(), value));
            }
        }

        impl Subscriber for WarnCapture {
            fn enabled(&self, metadata: &Metadata<'_>) -> bool {
                *metadata.level() <= Level::WARN
            }

            fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
                tracing::span::Id::from_u64(1)
            }

            fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

            fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {
            }

            fn event(&self, event: &Event<'_>) {
                if *event.metadata().level() == Level::WARN {
                    let mut collector = FieldCollector(String::new());
                    event.record(&mut collector);
                    self.messages
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push(collector.0);
                }
            }

            fn enter(&self, _span: &tracing::span::Id) {}
            fn exit(&self, _span: &tracing::span::Id) {}
        }

        let _lock = crate::rpc_runtime_client::env_test_lock();
        let secret_bearer = "segredo-runtime-bearer-nao-deve-vazar-em-logs";
        let secret_hmac = "segredo-runtime-hmac-nao-deve-vazar-em-logs";
        let _guard = crate::rpc_runtime_client::EnvGuard::set(&[
            ("ARKHE_RUNTIME_URL", Some("http://10.0.0.5:8080")),
            ("ARKHE_RUNTIME_TOKEN", Some(secret_bearer)),
            ("ARKHE_RUNTIME_DELEGATION_KEY", Some(secret_hmac)),
            ("ARKHE_MCP_TOKEN", Some(TEST_MCP_TOKEN)),
        ]);

        let captured = Arc::new(Mutex::new(Vec::new()));
        let subscriber = WarnCapture {
            messages: Arc::clone(&captured),
        };
        let state = tracing::subscriber::with_default(subscriber, McpProbeState::from_env);

        assert!(
            state.runtime_client().is_none(),
            "McpProbeState::from_env() deve manter runtime_client() == None quando ARKHE_RUNTIME_URL é inválida"
        );
        let warns = captured.lock().unwrap_or_else(|e| e.into_inner());
        assert!(
            warns.iter().any(|msg| msg.contains("arkhe-runtime")),
            "McpProbeState::from_env() deve emitir tracing::warn! ao rejeitar configuração inválida do arkhe-runtime; capturado: {warns:?}"
        );
        for msg in warns.iter() {
            assert!(
                !msg.contains(secret_bearer) && !msg.contains(secret_hmac),
                "tracing::warn! não deve vazar segredos de credenciais: {msg}"
            );
        }
    }
}
