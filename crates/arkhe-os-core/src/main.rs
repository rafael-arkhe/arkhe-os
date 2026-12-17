use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use arkhe_health::{HealthRegistry, ReadinessGate};
use arkhe_os_core::http::{telemetry_router, RuntimeProbeState};
use arkhe_os_core::telemetry;
use axum::{middleware, routing::get, Router};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const DEFAULT_BIND_ADDR: &str = "0.0.0.0:8080";
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

fn health_registry_for_ledger_dir(ledger_dir: Option<PathBuf>) -> Arc<HealthRegistry> {
    Arc::new(
        HealthRegistry::fail_closed("arkhe-os-core")
            .require_gates(["ledger_dir"])
            .with_gate(ReadinessGate::mandatory_sync("ledger_dir", move || {
                ledger_dir.as_deref().is_some_and(|path| path.is_dir())
            }))
            .build()
            .expect("registro fail-closed de prontidão do arkhe-os-core"),
    )
}

fn default_health_registry() -> Arc<HealthRegistry> {
    let ledger_dir = std::env::var("ARKHE_LEDGER_DIR")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    health_registry_for_ledger_dir(ledger_dir)
}

fn build_app(registry: Arc<HealthRegistry>) -> Router {
    let probe_state = RuntimeProbeState::from_env(true);
    let router = Router::new()
        .route("/health", get(|| async { "OK" }))
        .merge(telemetry_router(probe_state))
        .merge(arkhe_health::axum::router(registry))
        .layer(middleware::from_fn(telemetry::http_trace_middleware));
    arkhe_observability::instrument_router(router, "arkhe-os-core")
}

#[tokio::main]
async fn main() -> ExitCode {
    if std::env::args().skip(1).any(|arg| arg == "--probe-readyz") {
        return match probe_readyz(&resolve_bind_addr()).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("arkhe-os: erro: {err}");
                ExitCode::FAILURE
            }
        };
    }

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

fn resolve_probe_addr(bind_addr: &str) -> String {
    if let Some(port) = bind_addr.strip_prefix("0.0.0.0:") {
        format!("127.0.0.1:{port}")
    } else if let Some(port) = bind_addr.strip_prefix("[::]:") {
        format!("[::1]:{port}")
    } else if let Some(port) = bind_addr.strip_prefix(":::") {
        format!("[::1]:{port}")
    } else {
        bind_addr.to_string()
    }
}

async fn probe_readyz(addr: &str) -> Result<(), String> {
    let target = resolve_probe_addr(addr);
    tokio::time::timeout(PROBE_TIMEOUT, async move {
        let mut stream = tokio::net::TcpStream::connect(&target)
            .await
            .map_err(|e| format!("falha ao conectar em {target}/readyz: {e}"))?;
        let req = "GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| format!("falha ao enviar sonda /readyz: {e}"))?;
        let mut resp = String::new();
        stream
            .read_to_string(&mut resp)
            .await
            .map_err(|e| format!("falha ao ler resposta /readyz: {e}"))?;
        let status_line = resp.lines().next().unwrap_or_default();
        if status_line.split_whitespace().nth(1) == Some("200") {
            Ok(())
        } else {
            Err(format!(
                "sonda /readyz retornou status inválido: {status_line}"
            ))
        }
    })
    .await
    .map_err(|_| format!("tempo limite excedido na sonda /readyz em {addr}"))?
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

        let status = app
            .clone()
            .oneshot(Request::get("/status").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(status.status(), StatusCode::OK);
        let status_body = String::from_utf8(
            status
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(status_body.contains("liveness"));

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
    async fn healthz_readyz_probe_and_legacy_health_behave_as_expected() {
        let dep_ok = Arc::new(AtomicBool::new(true));
        let flag = Arc::clone(&dep_ok);
        let registry = Arc::new(
            HealthRegistry::fail_closed("arkhe-os-core")
                .require_gates(["ledger_dir"])
                .with_gate(ReadinessGate::mandatory_sync("ledger_dir", move || {
                    flag.load(Ordering::SeqCst)
                }))
                .build()
                .unwrap(),
        );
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
        assert!(probe_readyz(&addr.to_string()).await.is_ok());

        dep_ok.store(false, Ordering::SeqCst);
        let degraded = http_get(addr, "/readyz").await;
        assert!(degraded.starts_with("HTTP/1.1 503"));
        assert!(degraded.contains("\"ready\":false"));
        assert!(degraded.contains("\"ledger_dir\":\"unavailable\""));
        assert!(probe_readyz(&addr.to_string()).await.is_err());

        let still_live = http_get(addr, "/healthz").await;
        assert!(still_live.starts_with("HTTP/1.1 200"));

        server.abort();
    }

    #[tokio::test]
    async fn main_app_exposes_v1_telemetry_endpoints() {
        let app = build_app(default_health_registry());

        for path in [
            "/v1/budget",
            "/v1/wormgraph/events?limit=50",
            "/v1/invariants",
        ] {
            let resp = app
                .clone()
                .oneshot(Request::get(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::OK,
                "endpoint {path} deve retornar HTTP 200"
            );
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            let _: serde_json::Value =
                serde_json::from_slice(&bytes).expect("resposta deve ser JSON válido");
        }
    }

    #[tokio::test]
    async fn readyz_returns_503_when_ledger_dir_is_unset_or_missing() {
        // 1. ARKHE_LEDGER_DIR ausente -> HTTP 503 com ledger_dir=unavailable.
        let unset_app = build_app(health_registry_for_ledger_dir(None));
        let unset_resp = unset_app
            .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(unset_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let unset_bytes = unset_resp.into_body().collect().await.unwrap().to_bytes();
        let unset_json: serde_json::Value = serde_json::from_slice(&unset_bytes).unwrap();
        assert_eq!(unset_json["ready"], false);
        assert_eq!(unset_json["components"]["ledger_dir"], "unavailable");

        // 2. Diretório configurado inexistente -> HTTP 503 com ledger_dir=unavailable.
        let missing_dir = tempfile::tempdir().unwrap().keep();
        std::fs::remove_dir_all(&missing_dir).unwrap();
        let missing_app = build_app(health_registry_for_ledger_dir(Some(missing_dir)));
        let missing_resp = missing_app
            .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(missing_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let missing_bytes = missing_resp.into_body().collect().await.unwrap().to_bytes();
        let missing_json: serde_json::Value = serde_json::from_slice(&missing_bytes).unwrap();
        assert_eq!(missing_json["ready"], false);
        assert_eq!(missing_json["components"]["ledger_dir"], "unavailable");

        // 3. Diretório de ledger existente -> HTTP 200 com ledger_dir=ready.
        let existing_dir = tempfile::tempdir().unwrap();
        let ready_app = build_app(health_registry_for_ledger_dir(Some(
            existing_dir.path().to_path_buf(),
        )));
        let ready_resp = ready_app
            .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(ready_resp.status(), StatusCode::OK);
        let ready_bytes = ready_resp.into_body().collect().await.unwrap().to_bytes();
        let ready_json: serde_json::Value = serde_json::from_slice(&ready_bytes).unwrap();
        assert_eq!(ready_json["ready"], true);
        assert_eq!(ready_json["components"]["ledger_dir"], "ready");
    }
}
