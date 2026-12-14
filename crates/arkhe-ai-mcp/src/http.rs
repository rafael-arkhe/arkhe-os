//! Sondas HTTP de liveness (`/healthz`) e readiness (`/readyz`) e roteamento MCP do `arkhe-ai-mcp`.

use crate::rpc::handle_rpc;
use arkhe_runtime_client::{ArkheRuntimeClient, ProposedWork};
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

/// Estado compartilhado das sondas de prontidão e do cliente canônico `arkhe-runtime-client`.
#[derive(Clone)]
pub struct McpProbeState {
    ready: Arc<AtomicBool>,
    probe_timeout: Duration,
    runtime_client: Option<ArkheRuntimeClient>,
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

fn jsonrpc_tool_text(id: Value, text: String, is_error: bool) -> Json<Value> {
    Json(json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "content": [{
                "type": "text",
                "text": text
            }],
            "isError": is_error
        }
    }))
}

fn jsonrpc_error(id: Value, code: i64, message: impl Into<String>) -> Json<Value> {
    Json(json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {"code": code, "message": message.into()}
    }))
}

async fn handle_runtime_tool_call(
    state: &McpProbeState,
    id: Value,
    name: &str,
    args: &Value,
) -> Json<Value> {
    let Some(client) = state.runtime_client() else {
        return jsonrpc_error(
            id,
            -32001,
            "ARKHE_RUNTIME_URL não configurado neste servidor arkhe-ai-mcp",
        );
    };

    match name {
        "arkhe_submit_work" => {
            let Some(prompt) = args
                .get("prompt")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            else {
                return jsonrpc_error(id, -32602, "parâmetro obrigatório 'prompt' ausente");
            };
            let capability = args
                .get("capability")
                .and_then(Value::as_str)
                .unwrap_or("text_generation");
            let actor = args
                .get("actor")
                .and_then(Value::as_str)
                .unwrap_or("arkhe-ai-mcp");
            let trust_anchor = args.get("trust_anchor").and_then(Value::as_str);
            let now_secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let work = ProposedWork::from_prompt(actor, prompt, capability, trust_anchor, now_secs);
            match client.submit_work(&work).await {
                Ok(resp) => {
                    jsonrpc_tool_text(id, serde_json::to_string(&resp).unwrap_or_default(), false)
                }
                Err(err) => {
                    jsonrpc_tool_text(id, format!("erro ao submeter trabalho: {err}"), true)
                }
            }
        }
        "arkhe_get_evidence" => {
            let Some(digest) = args
                .get("digest")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            else {
                return jsonrpc_error(id, -32602, "parâmetro obrigatório 'digest' ausente");
            };
            match client.get_evidence(digest).await {
                Ok(envelope) => jsonrpc_tool_text(
                    id,
                    serde_json::to_string(&envelope).unwrap_or_default(),
                    false,
                ),
                Err(err) => {
                    jsonrpc_tool_text(id, format!("erro ao consultar evidência: {err}"), true)
                }
            }
        }
        "arkhe_get_object" => {
            let Some(kind) = args
                .get("kind")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            else {
                return jsonrpc_error(id, -32602, "parâmetro obrigatório 'kind' ausente");
            };
            let Some(digest) = args
                .get("digest")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            else {
                return jsonrpc_error(id, -32602, "parâmetro obrigatório 'digest' ausente");
            };
            match client.get_object(kind, digest).await {
                Ok(obj) => {
                    jsonrpc_tool_text(id, serde_json::to_string(&obj).unwrap_or_default(), false)
                }
                Err(err) => jsonrpc_tool_text(id, format!("erro ao consultar objeto: {err}"), true),
            }
        }
        _ => jsonrpc_error(id, -32602, "ferramenta desconhecida"),
    }
}

pub async fn mcp(State(state): State<McpProbeState>, Json(body): Json<Value>) -> Json<Value> {
    if body.get("method").and_then(Value::as_str) == Some("tools/call") {
        let name = body
            .pointer("/params/name")
            .and_then(Value::as_str)
            .unwrap_or("");
        if matches!(
            name,
            "arkhe_submit_work" | "arkhe_get_evidence" | "arkhe_get_object"
        ) {
            let id = body.get("id").cloned().unwrap_or(Value::Null);
            let args = body
                .pointer("/params/arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            return handle_runtime_tool_call(&state, id, name, &args).await;
        }
    }

    let raw = body.to_string();
    match serde_json::from_str(&handle_rpc(&raw)) {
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
    async fn mcp_submit_work_uses_shared_runtime_client_contract() {
        let mock_runtime = Router::new().route(
            "/v1/work",
            post(|Json(body): Json<Value>| async move {
                let work: ProposedWork =
                    serde_json::from_value(body).expect("deve enviar ProposedWork canônico");
                (
                    StatusCode::OK,
                    Json(json!({
                        "record_hash": "ab".repeat(32),
                        "intent_digest": work.intent.digest().to_hex(),
                        "worker_digest": "cd".repeat(32),
                        "formal_verdict": format!("ok:{}", work.intent.requested_by),
                    })),
                )
            }),
        );
        let rt_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rt_addr = rt_listener.local_addr().unwrap();
        let rt_server = tokio::spawn(async move {
            let _ = axum::serve(rt_listener, mock_runtime).await;
        });

        let client = ArkheRuntimeClient::new(format!("http://{rt_addr}"), None).unwrap();
        let probe_state = McpProbeState::new(true).with_runtime_client(client);
        let mcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mcp_addr = mcp_listener.local_addr().unwrap();
        let mcp_server = tokio::spawn(async move {
            let _ = axum::serve(mcp_listener, build_router(probe_state)).await;
        });

        let payload = json!({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {
                "name": "arkhe_submit_work",
                "arguments": {
                    "prompt": "verificar postura",
                    "capability": "text_generation"
                }
            }
        })
        .to_string();
        let mut stream = TcpStream::connect(mcp_addr).await.unwrap();
        let req = format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            payload.len(),
            payload
        );
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).await.unwrap();
        let (_, body_str) = raw.split_once("\r\n\r\n").unwrap();
        let body: Value = serde_json::from_str(body_str.trim()).unwrap();
        assert_eq!(body["result"]["isError"], false);
        let text = body["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("ok:arkhe-ai-mcp"));

        mcp_server.abort();
        rt_server.abort();
    }
}
