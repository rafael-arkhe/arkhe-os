use std::process::ExitCode;
use std::sync::Arc;

use arkhe_health::{HealthRegistry, SyncHealthCheck};
use arkhe_os_core::status::component_status;
use arkhe_os_core::telemetry;
use axum::{middleware, routing::get, Json, Router};

fn default_health_registry() -> Arc<HealthRegistry> {
    let mut registry = HealthRegistry::new("arkhe-os-core").with_check(SyncHealthCheck::new(
        "component_status",
        || {
            component_status()
                .iter()
                .any(|c| c.name == "liveness" && c.state == "UP")
        },
    ));
    if let Ok(ledger_dir) = std::env::var("ARKHE_LEDGER_DIR") {
        registry = registry.with_check(SyncHealthCheck::new("ledger_dir", move || {
            std::path::Path::new(&ledger_dir).is_dir()
        }));
    }
    Arc::new(registry)
}

fn build_app(registry: Arc<HealthRegistry>) -> Router {
    let router = Router::new()
        .route("/health", get(|| async { "OK" }))
        .route("/status", get(|| async { Json(component_status()) }))
        .merge(arkhe_health::axum::router(registry))
        .layer(middleware::from_fn(telemetry::http_trace_middleware));
    arkhe_observability::instrument_router(router, "arkhe-os-core")
}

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
    let telemetry_guard = arkhe_telemetry::init("arkhe-os", "info")
        .await
        .map_err(|e| format!("falha ao inicializar telemetria: {e}"))?;

    let app = build_app(default_health_registry());

    let addr = resolve_bind_addr();
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .map_err(|e| format!("falha ao vincular endereço {addr}: {e}"))?;
    let local_addr = listener.local_addr()?;
    tracing::info!(addr = %local_addr, "arkhe-os em execução em {local_addr}");

    let serve_result = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .map_err(|e| format!("falha ao servir HTTP em {local_addr}: {e}"));

    if serve_result.is_ok() {
        tracing::info!("arkhe-os encerrado com sucesso");
    }
    telemetry_guard.shutdown().await;
    serve_result?;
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
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use http_body_util::BodyExt;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tower::ServiceExt;

    async fn http_get(addr: std::net::SocketAddr, path: &str) -> String {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).await.unwrap();
        resp
    }

    #[test]
    fn default_bind_addr_is_port_8080() {
        assert_eq!(DEFAULT_BIND_ADDR, "0.0.0.0:8080");
    }

    #[tokio::test]
    async fn metrics_endpoint_exposes_http_counters_and_histograms() {
        let app = build_app(default_health_registry());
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

    #[tokio::test]
    async fn healthz_readyz_and_legacy_health_behave_as_expected() {
        let dep_ok = Arc::new(AtomicBool::new(true));
        let flag = Arc::clone(&dep_ok);
        let registry = Arc::new(HealthRegistry::new("arkhe-os-core").with_check(
            SyncHealthCheck::new("component_status", move || flag.load(Ordering::SeqCst)),
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = build_app(registry);
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let legacy = http_get(addr, "/health").await;
        assert!(legacy.starts_with("HTTP/1.1 200"));
        assert!(legacy.ends_with("OK"));

        let live = http_get(addr, "/healthz").await;
        assert!(live.starts_with("HTTP/1.1 200"));

        let ready = http_get(addr, "/readyz").await;
        assert!(ready.starts_with("HTTP/1.1 200"));
        assert!(ready.contains("\"ready\":true"));

        dep_ok.store(false, Ordering::SeqCst);
        let degraded = http_get(addr, "/readyz").await;
        assert!(degraded.starts_with("HTTP/1.1 503"));
        assert!(degraded.contains("\"ready\":false"));
        assert!(degraded.contains("\"component_status\":\"unavailable\""));

        let still_live = http_get(addr, "/healthz").await;
        assert!(still_live.starts_with("HTTP/1.1 200"));

        server.abort();
    }
}
