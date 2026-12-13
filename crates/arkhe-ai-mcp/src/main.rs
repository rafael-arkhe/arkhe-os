use arkhe_ai_mcp::rpc::handle_rpc;
use arkhe_os_core::telemetry::{http_trace_middleware, init_json_logging};
use axum::{
    extract::Json,
    middleware,
    routing::{get, post},
    Router,
};
use serde_json::{json, Value};

#[tokio::main]
async fn main() {
    init_json_logging("info,arkhe_ai_mcp=info");
    let app = Router::new()
        .route("/health", get(|| async { "OK" }))
        .route("/mcp", post(mcp))
        .layer(middleware::from_fn(http_trace_middleware));
    let listener = tokio::net::TcpListener::bind("0.0.0.0:8081").await.unwrap();
    tracing::info!(
        listen = "0.0.0.0:8081",
        service = "arkhe-ai-mcp",
        "arkhe-mcp running on port 8081"
    );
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
