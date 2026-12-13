//! Sondas HTTP de liveness (`/healthz`) e readiness (`/readyz`) do `arkhe-ai-mcp`.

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
    time::Duration,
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
}
