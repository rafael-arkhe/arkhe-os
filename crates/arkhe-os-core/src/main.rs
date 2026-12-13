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
            eprintln!("arkhe-os: erro: {err}");
            ExitCode::FAILURE
        }
    }
}

fn resolve_bind_addr() -> String {
    std::env::var("ARKHE_OS_ADDR")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| DEFAULT_BIND_ADDR.to_string())
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let app = Router::new()
        .route("/health", get(|| async { "OK" }))
        .route("/status", get(|| async { Json(component_status()) }));

    let addr = resolve_bind_addr();
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .map_err(|e| format!("falha ao vincular endereço {addr}: {e}"))?;
    let local_addr = listener.local_addr()?;
    println!("arkhe-os em execução em {local_addr}");

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .map_err(|e| format!("falha ao servir HTTP em {local_addr}: {e}"))?;

    println!("arkhe-os encerrado com sucesso");
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            eprintln!("arkhe-os: falha ao aguardar SIGINT: {err}");
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut stream) => {
                stream.recv().await;
            }
            Err(err) => {
                eprintln!("arkhe-os: falha ao aguardar SIGTERM: {err}");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_bind_addr_is_port_8080() {
        assert_eq!(DEFAULT_BIND_ADDR, "0.0.0.0:8080");
    }
}

#[cfg(test)]
mod tests {
    use super::build_router;
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use http_body_util::BodyExt;
    use tower::ServiceExt;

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
