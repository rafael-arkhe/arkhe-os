use arkhe_os_core::status::component_status;
use arkhe_os_core::telemetry;
use axum::{routing::get, Json, Router};

#[tokio::main]
async fn main() {
    let guard = telemetry::init("arkhe-os-core").await.unwrap_or_else(|e| {
        eprintln!("arkhe-os-core telemetry init warning: {e}");
        None
    });
    let app = telemetry::instrument_http(
        Router::new()
            .route("/health", get(|| async { "OK" }))
            .route("/status", get(|| async { Json(component_status()) })),
    );
    let listener = tokio::net::TcpListener::bind("0.0.0.0:8080").await.unwrap();
    println!("arkhe-os running on port 8080");
    axum::serve(listener, app).await.unwrap();
    if let Some(guard) = guard {
        let _ = tokio::task::spawn_blocking(move || guard.shutdown()).await;
    }
}
