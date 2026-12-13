use arkhe_os_core::status::component_status;
use axum::{routing::get, Json, Router};

#[tokio::main]
async fn main() {
    let telemetry = arkhe_os_core::telemetry::init("arkhe-os-core", "info,arkhe_os_core=info")
        .await
        .expect("telemetry initialization");
    let app = arkhe_os_core::telemetry::instrument(
        Router::new()
            .route("/health", get(|| async { "OK" }))
            .route("/status", get(|| async { Json(component_status()) })),
    );
    let listen = std::env::var("ARKHE_OS_LISTEN").unwrap_or_else(|_| "0.0.0.0:8080".into());
    let listener = tokio::net::TcpListener::bind(&listen).await.unwrap();
    tracing::info!(addr = %listen, "arkhe-os running");
    axum::serve(listener, app)
        .with_graceful_shutdown(arkhe_os_core::telemetry::shutdown_signal())
        .await
        .unwrap();
    arkhe_os_core::telemetry::shutdown(telemetry).await;
}
