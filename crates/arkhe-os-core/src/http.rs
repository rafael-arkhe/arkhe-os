//! Sondas HTTP de liveness (`/healthz`) e readiness (`/readyz`) do `arkhe-os-core`.

use crate::status::component_status;
use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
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

/// Estado compartilhado das sondas de prontidão do runtime local.
#[derive(Clone)]
pub struct RuntimeProbeState {
    ready: Arc<AtomicBool>,
    probe_timeout: Duration,
}

impl RuntimeProbeState {
    pub fn new(ready: bool) -> Self {
        Self {
            ready: Arc::new(AtomicBool::new(ready)),
            probe_timeout: DEFAULT_PROBE_TIMEOUT,
        }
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

/// Constrói o roteador Axum do `arkhe-os-core` com `/healthz`, `/readyz`, `/health` e `/status`.
pub fn build_router(state: RuntimeProbeState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/health", get(healthz))
        .route("/readyz", get(readyz))
        .route("/status", get(|| async { Json(component_status()) }))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    async fn get_http(addr: std::net::SocketAddr, path: &str) -> (u16, serde_json::Value) {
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
        let json: serde_json::Value = serde_json::from_str(body.trim()).unwrap();
        (status, json)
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
}
