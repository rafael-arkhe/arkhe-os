use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use arkhe_health::{HealthRegistry, SyncHealthCheck};
use arkhe_os_core::http::{telemetry_router, RuntimeProbeState};
use arkhe_os_core::telemetry;
use axum::{middleware, routing::get, Router};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const DEFAULT_BIND_ADDR: &str = "0.0.0.0:8080";
const DEFAULT_TELEMETRY_BIND_ADDR: &str = "127.0.0.1:8081";
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

fn default_health_registry() -> Arc<HealthRegistry> {
    let ledger_dir = std::env::var("ARKHE_LEDGER_DIR")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    Arc::new(
        HealthRegistry::new("arkhe-os-core").with_check(SyncHealthCheck::new(
            "ledger_dir",
            move || {
                ledger_dir
                    .as_deref()
                    .map(|dir| std::path::Path::new(dir).is_dir())
                    .unwrap_or(false)
            },
        )),
    )
}

#[allow(dead_code)]
fn build_probe_app(registry: Arc<HealthRegistry>) -> Router {
    let router = Router::new()
        .route("/health", get(|| async { "OK" }))
        .merge(arkhe_health::axum::router(registry))
        .layer(middleware::from_fn(telemetry::http_trace_middleware));
    arkhe_observability::apply_http_metrics_layer(router, "arkhe-os-core")
}

#[allow(dead_code)]
fn build_telemetry_app(probe_state: RuntimeProbeState) -> Router {
    let router = telemetry_router(probe_state)
        .layer(middleware::from_fn(telemetry::http_trace_middleware));
    arkhe_observability::instrument_router(router, "arkhe-os-core")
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

#[allow(dead_code)]
fn parse_telemetry_bind_addr(raw: Option<&str>) -> Result<SocketAddr, String> {
    let raw_addr = raw
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or(DEFAULT_TELEMETRY_BIND_ADDR);
    raw_addr
        .parse()
        .map_err(|e| format!("endereço ARKHE_OS_TELEMETRY_ADDR inválido '{raw_addr}': {e}"))
}

#[allow(dead_code)]
fn resolve_telemetry_bind_addr() -> Result<SocketAddr, String> {
    let raw = std::env::var("ARKHE_OS_TELEMETRY_ADDR").ok();
    parse_telemetry_bind_addr(raw.as_deref())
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
        assert!(probe_readyz(&addr.to_string()).await.is_ok());

        dep_ok.store(false, Ordering::SeqCst);
        let degraded = http_get(addr, "/readyz").await;
        assert!(degraded.starts_with("HTTP/1.1 503"));
        assert!(degraded.contains("\"ready\":false"));
        assert!(degraded.contains("\"component_status\":\"unavailable\""));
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
        let prev_ledger_dir = std::env::var_os("ARKHE_LEDGER_DIR");

        // 1. ARKHE_LEDGER_DIR não definido -> /readyz retorna 503, /healthz permanece 200.
        std::env::remove_var("ARKHE_LEDGER_DIR");
        let app_unset = build_app(default_health_registry());
        let resp_unset = app_unset
            .clone()
            .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp_unset.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body_unset = String::from_utf8(
            resp_unset
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(body_unset.contains("\"ready\":false"));
        assert!(body_unset.contains("\"ledger_dir\":\"unavailable\""));

        let live_unset = app_unset
            .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(live_unset.status(), StatusCode::OK);

        // 2. ARKHE_LEDGER_DIR vazio -> /readyz retorna 503.
        std::env::set_var("ARKHE_LEDGER_DIR", "   ");
        let app_empty = build_app(default_health_registry());
        let resp_empty = app_empty
            .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp_empty.status(), StatusCode::SERVICE_UNAVAILABLE);

        // 3. ARKHE_LEDGER_DIR apontando para diretório inexistente -> /readyz retorna 503.
        let missing_dir = std::env::temp_dir().join(format!(
            "arkhe-os-missing-ledger-dir-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&missing_dir);
        std::env::set_var("ARKHE_LEDGER_DIR", &missing_dir);
        let app_missing = build_app(default_health_registry());
        let resp_missing = app_missing
            .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp_missing.status(), StatusCode::SERVICE_UNAVAILABLE);

        // 4. ARKHE_LEDGER_DIR apontando para diretório existente -> /readyz retorna 200.
        std::fs::create_dir_all(&missing_dir).unwrap();
        std::env::set_var("ARKHE_LEDGER_DIR", &missing_dir);
        let app_valid = build_app(default_health_registry());
        let resp_valid = app_valid
            .clone()
            .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp_valid.status(), StatusCode::OK);
        let body_valid = String::from_utf8(
            resp_valid
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(body_valid.contains("\"ready\":true"));
        assert!(body_valid.contains("\"ledger_dir\":\"ready\""));

        // 5. Remoção do diretório em tempo de execução faz /readyz voltar para 503.
        std::fs::remove_dir_all(&missing_dir).unwrap();
        let resp_removed = app_valid
            .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp_removed.status(), StatusCode::SERVICE_UNAVAILABLE);

        match prev_ledger_dir {
            Some(val) => std::env::set_var("ARKHE_LEDGER_DIR", val),
            None => std::env::remove_var("ARKHE_LEDGER_DIR"),
        }
    }
}
