use arkhe_ai_mcp::rpc::handle_rpc;
use arkhe_health::{HealthRegistry, SyncHealthCheck};
use arkhe_os_core::status::component_status;
use axum::{
    extract::Json,
    routing::{get, post},
    Router,
};
use serde_json::{json, Value};
use std::sync::Arc;

fn default_health_registry() -> Arc<HealthRegistry> {
    Arc::new(
        HealthRegistry::new("arkhe-ai-mcp")
            .with_check(SyncHealthCheck::new("json_rpc", || {
                let raw = handle_rpc(r#"{"jsonrpc":"2.0","id":"readyz","method":"ping"}"#);
                serde_json::from_str::<Value>(&raw)
                    .map(|v| v.get("result").is_some() && v.get("error").is_none())
                    .unwrap_or(false)
            }))
            .with_check(SyncHealthCheck::new("os_components", || {
                component_status()
                    .iter()
                    .any(|c| c.name == "liveness" && c.state == "UP")
            })),
    )
}

fn build_app(registry: Arc<HealthRegistry>) -> Router {
    Router::new()
        .route("/health", get(|| async { "OK" }))
        .route("/mcp", post(mcp))
        .merge(arkhe_health::axum::router(registry))
}

#[tokio::main]
async fn main() {
    let app = build_app(default_health_registry());
    let listener = tokio::net::TcpListener::bind("0.0.0.0:8081").await.unwrap();
    println!("arkhe-mcp running on port 8081");
    axum::serve(listener, app).await.unwrap();
}

async fn mcp(Json(body): Json<Value>) -> Json<Value> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn http_get(addr: std::net::SocketAddr, path: &str) -> String {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).await.unwrap();
        resp
    }

    #[tokio::test]
    async fn mcp_healthz_and_readyz_reflect_rpc_and_dependency_state() {
        let rpc_ok = Arc::new(AtomicBool::new(true));
        let flag = Arc::clone(&rpc_ok);
        let registry = Arc::new(HealthRegistry::new("arkhe-ai-mcp").with_check(
            SyncHealthCheck::new("json_rpc", move || flag.load(Ordering::SeqCst)),
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = build_app(registry);
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let ready = http_get(addr, "/readyz").await;
        assert!(ready.starts_with("HTTP/1.1 200"));
        assert!(ready.contains("\"ready\":true"));

        rpc_ok.store(false, Ordering::SeqCst);
        let degraded = http_get(addr, "/readyz").await;
        assert!(degraded.starts_with("HTTP/1.1 503"));
        assert!(degraded.contains("\"ready\":false"));

        let live = http_get(addr, "/healthz").await;
        assert!(live.starts_with("HTTP/1.1 200"));

        server.abort();
    }
}
