use std::process::ExitCode;

use arkhe_os_core::status::component_status;
use arkhe_os_core::telemetry;
use axum::{routing::get, Json, Router};

const DEFAULT_BIND_ADDR: &str = "0.0.0.0:8080";

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            tracing::error!(error = %err, "arkhe-os encerrado com erro");
            eprintln!("arkhe-os: erro: {err}");
            ExitCode::FAILURE
        }
    }
}

fn resolve_bind_addr() -> String {
    std::env::var("ARKHE_OS_ADDR")
        .ok()
        .filter(|v| !v.is_empty())
        .or_else(|| {
            std::env::var("ARKHE_OS_LISTEN")
                .ok()
                .filter(|v| !v.is_empty())
        })
        .unwrap_or_else(|| DEFAULT_BIND_ADDR.to_string())
}

fn build_router() -> Router {
    telemetry::instrument_service(
        Router::new()
            .route("/health", get(|| async { "OK" }))
            .route("/status", get(|| async { Json(component_status()) })),
        "arkhe-os-core",
    )
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let provider = telemetry::init("arkhe-os-core", "info,arkhe_os_core=info").await?;
    let app = build_router();

    let addr = resolve_bind_addr();
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .map_err(|e| format!("falha ao vincular endereço {addr}: {e}"))?;
    let local_addr = listener.local_addr()?;
    println!("arkhe-os em execução em {local_addr}");
    tracing::info!(addr = %local_addr, "arkhe-os em execução");

    let serve_result = axum::serve(listener, app)
        .with_graceful_shutdown(telemetry::shutdown_signal())
        .await
        .map_err(|e| format!("falha ao servir HTTP em {local_addr}: {e}"));

    telemetry::shutdown(provider).await;
    serve_result?;

    tracing::info!("arkhe-os encerrado com sucesso");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    #[test]
    fn default_bind_addr_is_port_8080() {
        assert_eq!(DEFAULT_BIND_ADDR, "0.0.0.0:8080");
    }

    #[tokio::test]
    async fn metrics_endpoint_exposes_http_counters_and_histograms() {
        let app = build_router();
        let health = app
            .clone()
            .oneshot(Request::get("/health").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(health.status(), StatusCode::OK);

        let metrics_resp = app
            .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(metrics_resp.status(), StatusCode::OK);
        let body = String::from_utf8(
            metrics_resp
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(body.contains("http_requests_total"));
        assert!(body.contains("http_request_duration_seconds_bucket"));
        assert!(body.contains("service=\"arkhe-os-core\""));
    }
}
