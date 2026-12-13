use arkhe_os_core::{
    status::component_status,
    telemetry::{http_trace_middleware, init_json_logging},
};
use axum::{middleware, routing::get, Json, Router};

#[tokio::main]
async fn main() {
    init_json_logging("info,arkhe_os_core=info");
    let app = Router::new()
        .route("/health", get(|| async { "OK" }))
        .route("/status", get(|| async { Json(component_status()) }))
        .layer(middleware::from_fn(http_trace_middleware));
    let listener = tokio::net::TcpListener::bind("0.0.0.0:8080").await.unwrap();
    tracing::info!(
        listen = "0.0.0.0:8080",
        service = "arkhe-os-core",
        "arkhe-os running on port 8080"
    );
    axum::serve(listener, app).await.unwrap();
}
