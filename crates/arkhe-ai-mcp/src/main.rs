use arkhe_ai_mcp::rpc::handle_rpc;
use axum::{
    extract::Json,
    routing::{get, post},
    Router,
};
use serde_json::{json, Value};

#[tokio::main]
async fn main() {
    let telemetry = arkhe_os_core::telemetry::init("arkhe-ai-mcp", "info,arkhe_ai_mcp=info")
        .await
        .expect("telemetry initialization");
    let app = arkhe_os_core::telemetry::instrument(
        Router::new()
            .route("/health", get(|| async { "OK" }))
            .route("/mcp", post(mcp)),
    );
    let listen = std::env::var("ARKHE_MCP_LISTEN").unwrap_or_else(|_| "0.0.0.0:8081".into());
    let listener = tokio::net::TcpListener::bind(&listen).await.unwrap();
    tracing::info!(addr = %listen, "arkhe-mcp running");
    axum::serve(listener, app)
        .with_graceful_shutdown(arkhe_os_core::telemetry::shutdown_signal())
        .await
        .unwrap();
    arkhe_os_core::telemetry::shutdown(telemetry).await;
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
