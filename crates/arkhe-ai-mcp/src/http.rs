//! Sondas HTTP de liveness (`/healthz`) e readiness (`/readyz`) e roteamento MCP do `arkhe-ai-mcp`.

use crate::rpc::{handle_rpc, handle_rpc_async, RuntimeHttpClient};
use axum::{
    extract::{Json, State},
    http::StatusCode,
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
    time::{Duration, SystemTime, UNIX_EPOCH},
};

/// Timeout padrão aplicado às verificações locais de readiness.
pub const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Estado compartilhado das sondas de prontidão e cliente HTTP do `arkhe-runtime`.
#[derive(Clone)]
pub struct McpProbeState {
    ready: Arc<AtomicBool>,
    probe_timeout: Duration,
    runtime_client: Option<RuntimeHttpClient>,
}

impl McpProbeState {
    pub fn new(ready: bool) -> Self {
        Self {
            ready: Arc::new(AtomicBool::new(ready)),
            probe_timeout: DEFAULT_PROBE_TIMEOUT,
            runtime_client: None,
        }
    }

    /// Constrói estado a partir das variáveis `ARKHE_RUNTIME_URL` e `ARKHE_RUNTIME_TOKEN`.
    pub fn from_env() -> Self {
        let mut state = Self::new(true);
        if let Ok(url) = std::env::var("ARKHE_RUNTIME_URL") {
            let trimmed = url.trim().to_string();
            if !trimmed.is_empty() {
                let token = std::env::var("ARKHE_RUNTIME_TOKEN")
                    .ok()
                    .or_else(|| std::env::var("ARKHE_API_TOKEN").ok())
                    .map(|v| v.trim().to_string())
                    .filter(|v| !v.is_empty());
                if let Ok(client) = ArkheRuntimeClient::new(trimmed, token) {
                    state.runtime_client = Some(client);
                }
            }
        }
        state
    }

    pub fn with_runtime_client(mut self, client: ArkheRuntimeClient) -> Self {
        self.runtime_client = Some(client);
        self
    }

    pub fn runtime_client(&self) -> Option<&ArkheRuntimeClient> {
        self.runtime_client.as_ref()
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
    let raw = body.to_string();
    match serde_json::from_str(&handle_rpc_async(&raw, state.runtime_client()).await) {
        Ok(value) => Json(value),
        Err(_) => Json(json!({
            "jsonrpc": "2.0",
            "id": null,
            "error": {"code": -32603, "message": "internal error"}
        })),
    }
}

/// Constrói o roteador Axum do `arkhe-ai-mcp` com `/healthz`, `/readyz`, `/health` e `/mcp`.
pub fn build_router(state: McpProbeState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/health", get(|| async { "OK" }))
        .route("/readyz", get(readyz))
        .route("/mcp", post(mcp))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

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
        let probe_state = McpProbeState::new(true).with_runtime_client(client);
        let mcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mcp_addr = mcp_listener.local_addr().unwrap();
        let mcp_server = tokio::spawn(async move {
            let _ = axum::serve(mcp_listener, build_router(probe_state)).await;
        });

        let http = reqwest::Client::new();
        let health_resp: Value = http
            .post(format!("http://{mcp_addr}/mcp"))
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {"name": "arkhe_runtime_health"}
            }))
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

        let ev_resp: Value = http
            .post(format!("http://{mcp_addr}/mcp"))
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
}
