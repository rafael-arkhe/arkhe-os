use std::process::ExitCode;

use arkhe_os_core::status::component_status;
use axum::{routing::get, Json, Router};

const DEFAULT_BIND_ADDR: &str = "0.0.0.0:8080";

fn router() -> Router {
    arkhe_telemetry::instrument(
        Router::new()
            .route("/health", get(|| async { "OK" }))
            .route("/status", get(|| async { Json(component_status()) })),
    )
}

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
    let telemetry = arkhe_telemetry::init("arkhe-os", "info,arkhe_os=info")
        .await
        .map_err(|e| format!("falha ao inicializar telemetria: {e}"))?;

    let app = router();

    let addr = resolve_bind_addr();
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .map_err(|e| format!("falha ao vincular endereço {addr}: {e}"))?;
    let local_addr = listener.local_addr()?;
    println!("arkhe-os em execução em {local_addr}");
    tracing::info!(addr = %local_addr, "arkhe-os em execução");

    axum::serve(listener, app)
        .with_graceful_shutdown(arkhe_telemetry::shutdown_signal())
        .await
        .map_err(|e| format!("falha ao servir HTTP em {local_addr}: {e}"))?;

    telemetry.shutdown().await;
    println!("arkhe-os encerrado com sucesso");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_bind_addr_is_port_8080() {
        assert_eq!(DEFAULT_BIND_ADDR, "0.0.0.0:8080");
    }

    #[tokio::test]
    async fn exposes_metrics_and_handles_traceparent_without_leaking_query() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, router()).await;
        });

        let client = reqwest::Client::new();
        let resp = client
            .get(format!("http://{addr}/health?secret_token=do_not_leak"))
            .header(
                "traceparent",
                "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            )
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);

        let metrics_resp = client
            .get(format!("http://{addr}/metrics"))
            .send()
            .await
            .unwrap();
        assert_eq!(metrics_resp.status(), 200);
        let body = metrics_resp.text().await.unwrap();
        assert!(
            body.contains("axum_http_requests"),
            "expected Prometheus HTTP metrics, got: {body}"
        );
        assert!(
            !body.contains("secret_token") && !body.contains("do_not_leak"),
            "query string leaked into Prometheus metrics: {body}"
        );

        server.abort();
    }
}
