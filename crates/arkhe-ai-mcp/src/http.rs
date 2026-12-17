//! Sondas HTTP de liveness (`/healthz`) e readiness (`/readyz`) e roteamento MCP do `arkhe-ai-mcp`.

use crate::rpc::{handle_rpc, handle_rpc_async_value, RuntimeHttpClient};
use axum::{
    extract::{Json, Request, State},
    http::{header, HeaderValue, StatusCode},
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

/// Valida o token Bearer de entrada configurado via `ARKHE_MCP_TOKEN`.
///
/// Rejeita valores vazios, compostos apenas por espaços em branco, com espaços internos
/// ou menores que [`MIN_MCP_TOKEN_LEN`] bytes.
pub fn validate_mcp_token(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("ARKHE_MCP_TOKEN não pode ser vazio ou conter apenas espaços".to_string());
    }
    if trimmed.chars().any(char::is_whitespace) {
        return Err("ARKHE_MCP_TOKEN não pode conter espaços em branco".to_string());
    }
    if trimmed.len() < MIN_MCP_TOKEN_LEN {
        return Err(format!(
            "ARKHE_MCP_TOKEN deve conter pelo menos {MIN_MCP_TOKEN_LEN} bytes"
        ));
    }
    Ok(trimmed.to_string())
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

/// Estado compartilhado das sondas de prontidão, autenticação Bearer de entrada e cliente HTTP do `arkhe-runtime`.
#[derive(Clone)]
pub struct McpProbeState {
    ready: Arc<AtomicBool>,
    probe_timeout: Duration,
    runtime_client: Option<RuntimeHttpClient>,
    mcp_token: Option<Arc<String>>,
}

impl McpProbeState {
    pub fn new(ready: bool) -> Self {
        Self {
            ready: Arc::new(AtomicBool::new(ready)),
            probe_timeout: DEFAULT_PROBE_TIMEOUT,
            runtime_client: None,
            mcp_token: None,
        }
    }

    /// Constrói estado a partir de `ARKHE_MCP_TOKEN` (autenticação de entrada) e
    /// `ARKHE_RUNTIME_URL` / `ARKHE_RUNTIME_TOKEN` (cliente de saída).
    ///
    /// Mantém `ARKHE_MCP_TOKEN` estritamente separado de `ARKHE_RUNTIME_TOKEN`: se
    /// `ARKHE_MCP_TOKEN` estiver ausente ou inválido, `POST /mcp` falha fechado com HTTP 503.
    pub fn from_env() -> Self {
        let mut state = Self::new(true);
        state.runtime_client = RuntimeHttpClient::from_env();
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
        state
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.probe_timeout = timeout;
        self
    }

    pub fn with_runtime_client(mut self, client: Option<RuntimeHttpClient>) -> Self {
        self.runtime_client = client;
        self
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

async fn require_mcp_bearer_auth(
    State(state): State<McpProbeState>,
    req: Request,
    next: Next,
) -> Response {
    let Some(expected_token) = state.mcp_token() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "error": "MCP_AUTH_UNCONFIGURED",
                "message": "ARKHE_MCP_TOKEN não configurado; endpoint POST /mcp bloqueado em modo fail-closed"
            })),
        )
            .into_response();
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
            let mut resp = (
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "error": "AUTH_REQUIRED",
                    "message": "Autenticação Bearer válida é obrigatória em POST /mcp"
                })),
            )
                .into_response();
            resp.headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
            resp
        }
    }
}

async fn healthz() -> Response {
    (
        StatusCode::OK,
        Json(json!({
            "status": "ok",
            "service": "arkhe-ai-mcp",
        })),
    )
        .into_response()
}

async fn readyz(State(state): State<McpProbeState>) -> Response {
    let check = tokio::time::timeout(state.probe_timeout, async {
        if !state.is_ready() {
            return false;
        }
        let probe_req = r#"{"jsonrpc":"2.0","id":0,"method":"tools/list"}"#;
        let raw = handle_rpc(probe_req);
        serde_json::from_str::<Value>(&raw)
            .map(|value| value.get("result").is_some())
            .unwrap_or(false)
    })
    .await;

    match check {
        Ok(true) => (
            StatusCode::OK,
            Json(json!({
                "ready": true,
                "service": "arkhe-ai-mcp",
                "rpc": "ready",
            })),
        )
            .into_response(),
        _ => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "ready": false,
                "service": "arkhe-ai-mcp",
                "rpc": "unavailable",
            })),
        )
            .into_response(),
    }
}

async fn mcp(State(state): State<McpProbeState>, Json(body): Json<Value>) -> Json<Value> {
    Json(handle_rpc_async_value(&body, state.runtime_client()).await)
}

/// Constrói a rota autenticada `POST /mcp` com middleware Bearer fail-closed.
pub fn mcp_route(state: McpProbeState) -> Router {
    Router::new()
        .route("/mcp", post(mcp))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_mcp_bearer_auth,
        ))
        .with_state(state)
}

/// Constrói o roteador Axum do `arkhe-ai-mcp` com `/healthz`, `/readyz`, `/health` (sem autenticação)
/// e `/mcp` (protegido por Bearer token fail-closed).
pub fn build_router(state: McpProbeState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/health", get(|| async { "OK" }))
        .route("/readyz", get(readyz))
        .with_state(state.clone())
        .merge(mcp_route(state))
}

#[cfg(test)]
mod tests {
    use super::*;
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

    #[tokio::test]
    async fn healthz_and_readyz_reflect_mcp_runtime_state() {
        let probe_state = McpProbeState::new(true);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = build_router(probe_state.clone());
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let (status, body) = get_http(addr, "/healthz").await;
        assert_eq!(status, 200);
        assert_eq!(body["status"], "ok");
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
            RuntimeHttpClient::new(format!("http://{rt_addr}"), Some("test-token".to_string()));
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
        let expected_prompt_len = large_prompt.len();

        let runtime_app = Router::new().route(
            "/v1/work",
            post(move |headers: HeaderMap, Json(body): Json<Value>| {
                let digest = digest_clone.clone();
                async move {
                    if headers.get("authorization").and_then(|v| v.to_str().ok())
                        != Some("Bearer test-token")
                    {
                        return (StatusCode::UNAUTHORIZED, Json(json!({"error": "auth"})));
                    }
                    let goal = body
                        .pointer("/telemetry/external_goal")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    assert_eq!(goal.len(), expected_prompt_len);
                    (
                        StatusCode::OK,
                        Json(json!({
                            "record_hash": digest,
                            "formal_verdict": "OK",
                            "received_bytes": goal.len(),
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

        let client =
            RuntimeHttpClient::new(format!("http://{rt_addr}"), Some("test-token".to_string()));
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
                        "requested_by": "http-consumer-test"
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
        assert_eq!(work_json["received_bytes"], expected_prompt_len);

        mcp_server.abort();
        rt_server.abort();
    }

    #[tokio::test]
    async fn mcp_structured_errors_include_code_hint_and_doc_url() {
        let http = reqwest::Client::new();

        // 1. HTTP 503 MCP_AUTH_UNCONFIGURED quando ARKHE_MCP_TOKEN não está configurado
        let unconfigured_state = McpProbeState::new(true);
        let listener_503 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_503 = listener_503.local_addr().unwrap();
        let server_503 = tokio::spawn(async move {
            let _ = axum::serve(listener_503, build_router(unconfigured_state)).await;
        });

        let resp_503 = http
            .post(format!("http://{addr_503}/mcp"))
            .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp_503.status(), reqwest::StatusCode::SERVICE_UNAVAILABLE);
        let body_503: Value = resp_503.json().await.unwrap();
        assert_eq!(body_503["error"], "MCP_AUTH_UNCONFIGURED");
        assert_eq!(body_503["error_code"], "MCP_AUTH_UNCONFIGURED");
        assert!(
            body_503["hint"]
                .as_str()
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false),
            "HTTP 503 deve incluir campo hint não vazio: {body_503}"
        );
        assert!(
            body_503["doc_url"]
                .as_str()
                .map(|s| s.contains("docs/API_REFERENCE.md"))
                .unwrap_or(false),
            "HTTP 503 deve incluir doc_url apontando para docs/API_REFERENCE.md: {body_503}"
        );
        server_503.abort();

        // 2. HTTP 401 AUTH_REQUIRED quando o cabeçalho Authorization Bearer está ausente
        let authed_no_runtime_state = McpProbeState::new(true)
            .with_mcp_token(TEST_MCP_TOKEN)
            .unwrap();
        let listener_401 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_401 = listener_401.local_addr().unwrap();
        let server_401 = tokio::spawn(async move {
            let _ = axum::serve(listener_401, build_router(authed_no_runtime_state)).await;
        });

        let resp_401 = http
            .post(format!("http://{addr_401}/mcp"))
            .json(&json!({"jsonrpc": "2.0", "id": 2, "method": "ping"}))
            .send()
            .await
            .unwrap();
        assert_eq!(resp_401.status(), reqwest::StatusCode::UNAUTHORIZED);
        let body_401: Value = resp_401.json().await.unwrap();
        assert_eq!(body_401["error"], "AUTH_REQUIRED");
        assert_eq!(body_401["error_code"], "AUTH_REQUIRED");
        assert!(
            body_401["hint"]
                .as_str()
                .map(|s| !s.trim().is_empty())
                .unwrap_or(false),
            "HTTP 401 deve incluir campo hint não vazio: {body_401}"
        );
        assert!(
            body_401["doc_url"]
                .as_str()
                .map(|s| s.contains("docs/API_REFERENCE.md"))
                .unwrap_or(false),
            "HTTP 401 deve incluir doc_url apontando para docs/API_REFERENCE.md: {body_401}"
        );

        // 3. Chamadas de ferramentas quando ARKHE_RUNTIME_URL não está configurado
        let tool_calls = vec![
            json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "arkhe_runtime_health"}}),
            json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "arkhe_evidence_get", "arguments": {"digest": "a".repeat(64)}}}),
            json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "arkhe_submit_work", "arguments": {"prompt": "test"}}}),
        ];

        for call in tool_calls {
            let resp: Value = http
                .post(format!("http://{addr_401}/mcp"))
                .bearer_auth(TEST_MCP_TOKEN)
                .json(&call)
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(resp["result"]["isError"], true);
            let inner_text = resp["result"]["content"][0]["text"].as_str().unwrap();
            let inner: Value = serde_json::from_str(inner_text).unwrap();
            assert_eq!(inner["error_code"], "MCP_RUNTIME_UNCONFIGURED");
            assert!(
                inner["hint"]
                    .as_str()
                    .map(|s| !s.trim().is_empty())
                    .unwrap_or(false),
                "erro de ARKHE_RUNTIME_URL ausente deve incluir hint não vazio: {inner}"
            );
            assert!(
                inner["doc_url"]
                    .as_str()
                    .map(|s| s.contains("docs/API_REFERENCE.md"))
                    .unwrap_or(false),
                "erro de ARKHE_RUNTIME_URL ausente deve incluir doc_url: {inner}"
            );
        }

        server_401.abort();
    }
}
