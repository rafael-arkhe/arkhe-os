use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use arkhe_health::{AsyncHealthCheck, ComponentStatus, HealthRegistry};
use arkhe_os_core::http::{telemetry_router, RuntimeProbeState};
use arkhe_os_core::status::{check_wormgraph_readable, WormGraphReadError};
use arkhe_os_core::telemetry;
use axum::{
    http::{header, HeaderMap, StatusCode},
    middleware,
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const DEFAULT_BIND_ADDR: &str = "127.0.0.1:8080";
const DEFAULT_TELEMETRY_BIND_ADDR: &str = "127.0.0.1:8081";
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_PROBE_RESPONSE_BYTES: u64 = 64 * 1024;

fn allow_empty_ledger_from_env() -> bool {
    std::env::var("ARKHE_OS_ALLOW_EMPTY_LEDGER")
        .ok()
        .map(|v| {
            let trimmed = v.trim();
            trimmed == "1" || trimmed.eq_ignore_ascii_case("true")
        })
        .unwrap_or(false)
}

fn health_registry_for_state(probe_state: RuntimeProbeState) -> Arc<HealthRegistry> {
    let ledger_dir = std::env::var("ARKHE_LEDGER_DIR")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    let allow_empty_ledger = allow_empty_ledger_from_env();
    Arc::new(
        HealthRegistry::new("arkhe-os-core").with_check(AsyncHealthCheck::new(
            "ledger_dir",
            move || {
                let state = probe_state.clone();
                let ledger_dir = ledger_dir.clone();
                async move {
                    let healthy = tokio::task::spawn_blocking(move || {
                        if state.is_wormgraph_healthy() {
                            return true;
                        }
                        if allow_empty_ledger {
                            if let Some(dir) = ledger_dir.as_deref() {
                                let path = std::path::Path::new(dir);
                                if path.is_dir()
                                    && matches!(
                                        check_wormgraph_readable(path),
                                        Err(WormGraphReadError::NotFound)
                                    )
                                {
                                    return true;
                                }
                            }
                        }
                        false
                    })
                    .await
                    .unwrap_or(false);
                    ComponentStatus::from_ready(healthy)
                }
            },
        )),
    )
}

#[cfg(test)]
fn default_health_registry() -> Arc<HealthRegistry> {
    health_registry_for_state(RuntimeProbeState::from_env(true))
}

async fn metrics_auth_unconfigured() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        Json(json!({
            "error": "TELEMETRY_AUTH_UNCONFIGURED",
            "message": "ARKHE_OS_TELEMETRY_TOKEN não configurado; endpoint /metrics bloqueado em modo fail-closed"
        })),
    )
        .into_response()
}

async fn metrics_with_bearer(headers: HeaderMap, expected: Arc<String>) -> Response {
    let auth = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    if !arkhe_observability::verify_bearer_header(auth, &expected) {
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer")],
            "unauthorized\n",
        )
            .into_response();
    }
    arkhe_observability::axum_metrics::metrics_handler().await
}

fn build_probe_app(registry: Arc<HealthRegistry>) -> Router {
    let router = Router::new()
        .route("/health", get(|| async { "OK" }))
        .merge(arkhe_health::axum::router(registry))
        .layer(middleware::from_fn(telemetry::http_trace_middleware));
    arkhe_observability::apply_http_metrics_layer(router, "arkhe-os-core")
}

fn build_telemetry_app(probe_state: RuntimeProbeState) -> Router {
    let bearer_token = probe_state.telemetry_token().map(str::to_owned);
    let router =
        telemetry_router(probe_state).layer(middleware::from_fn(telemetry::http_trace_middleware));
    let router = match bearer_token {
        Some(token) => {
            let expected = Arc::new(token);
            router.route(
                "/metrics",
                get(move |headers: HeaderMap| {
                    let expected = Arc::clone(&expected);
                    async move { metrics_with_bearer(headers, expected).await }
                }),
            )
        }
        None => router.route("/metrics", get(metrics_auth_unconfigured)),
    };
    arkhe_observability::apply_http_metrics_layer(router, "arkhe-os-core")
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

fn parse_telemetry_bind_addr(raw: Option<&str>) -> Result<SocketAddr, String> {
    let raw_addr = raw
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or(DEFAULT_TELEMETRY_BIND_ADDR);
    let addr: SocketAddr = raw_addr
        .parse()
        .map_err(|e| format!("endereço ARKHE_OS_TELEMETRY_ADDR inválido '{raw_addr}': {e}"))?;
    if !addr.ip().is_loopback() {
        return Err(format!(
            "ARKHE_OS_TELEMETRY_ADDR deve usar endereço loopback (127.0.0.0/8 ou ::1), recebido '{addr}'"
        ));
    }
    Ok(addr)
}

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
        let mut buf = Vec::new();
        stream
            .take(MAX_PROBE_RESPONSE_BYTES + 1)
            .read_to_end(&mut buf)
            .await
            .map_err(|e| format!("falha ao ler resposta /readyz: {e}"))?;
        if buf.len() as u64 > MAX_PROBE_RESPONSE_BYTES {
            return Err(format!(
                "resposta /readyz excedeu o limite máximo de {MAX_PROBE_RESPONSE_BYTES} bytes"
            ));
        }
        let resp = String::from_utf8(buf)
            .map_err(|e| format!("falha ao decodificar resposta /readyz como UTF-8: {e}"))?;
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
    let telemetry_addr = resolve_telemetry_bind_addr()?;

    let telemetry_guard = arkhe_telemetry::init("arkhe-os", "info")
        .await
        .map_err(|e| format!("falha ao inicializar telemetria: {e}"))?;

    let probe_state = RuntimeProbeState::from_env(true);
    let probe_app = build_probe_app(health_registry_for_state(probe_state.clone()));
    let telemetry_app = build_telemetry_app(probe_state);

    let probe_addr = resolve_bind_addr();
    let probe_listener = tokio::net::TcpListener::bind(&probe_addr)
        .await
        .map_err(|e| format!("falha ao vincular endereço {probe_addr}: {e}"))?;
    let probe_local_addr = probe_listener.local_addr()?;

    let telemetry_listener = tokio::net::TcpListener::bind(telemetry_addr)
        .await
        .map_err(|e| format!("falha ao vincular endereço de telemetria {telemetry_addr}: {e}"))?;
    let telemetry_local_addr = telemetry_listener.local_addr()?;

    tracing::info!(addr = %probe_local_addr, "arkhe-os em execução em {probe_local_addr}");
    tracing::info!(
        telemetry_addr = %telemetry_local_addr,
        "telemetria loopback do arkhe-os em execução em {telemetry_local_addr}"
    );

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let signal_tx = shutdown_tx.clone();
    let shutdown_task = tokio::spawn(async move {
        shutdown_signal().await;
        let _ = signal_tx.send(true);
    });

    let mut probe_rx = shutdown_rx.clone();
    let probe_tx = shutdown_tx.clone();
    let probe_server = async move {
        let res = axum::serve(probe_listener, probe_app)
            .with_graceful_shutdown(async move {
                let _ = probe_rx.wait_for(|&triggered| triggered).await;
            })
            .await
            .map_err(|e| format!("falha ao servir HTTP em {probe_local_addr}: {e}"));
        let _ = probe_tx.send(true);
        res
    };

    let mut telemetry_rx = shutdown_rx;
    let telemetry_tx = shutdown_tx;
    let telemetry_server = async move {
        let res = axum::serve(telemetry_listener, telemetry_app)
            .with_graceful_shutdown(async move {
                let _ = telemetry_rx.wait_for(|&triggered| triggered).await;
            })
            .await
            .map_err(|e| format!("falha ao servir telemetria HTTP em {telemetry_local_addr}: {e}"));
        let _ = telemetry_tx.send(true);
        res
    };

    let (probe_res, telemetry_res) = tokio::join!(probe_server, telemetry_server);
    shutdown_task.abort();
    let serve_result = probe_res.and(telemetry_res);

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
    use arkhe_health::SyncHealthCheck;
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

    const TEST_TELEMETRY_TOKEN: &str = "arkhe-os-core-telemetry-bearer-token-32-bytes-min";

    #[test]
    fn default_bind_addr_is_port_8080() {
        assert_eq!(DEFAULT_BIND_ADDR, "127.0.0.1:8080");
    }

    #[test]
    fn resolve_telemetry_bind_addr_enforces_loopback_only() {
        assert_eq!(
            parse_telemetry_bind_addr(None).unwrap(),
            "127.0.0.1:8081".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            parse_telemetry_bind_addr(Some("   ")).unwrap(),
            "127.0.0.1:8081".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            parse_telemetry_bind_addr(Some("127.0.0.1:0")).unwrap(),
            "127.0.0.1:0".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            parse_telemetry_bind_addr(Some("[::1]:8081")).unwrap(),
            "[::1]:8081".parse::<SocketAddr>().unwrap()
        );

        for invalid in [
            "0.0.0.0:8081",
            "[::]:8081",
            "192.168.1.10:8081",
            "10.0.0.1:8081",
            "not-an-addr",
        ] {
            assert!(
                parse_telemetry_bind_addr(Some(invalid)).is_err(),
                "endereço não loopback ou inválido '{invalid}' deve ser rejeitado"
            );
        }

        let prev = std::env::var_os("ARKHE_OS_TELEMETRY_ADDR");
        std::env::remove_var("ARKHE_OS_TELEMETRY_ADDR");
        assert_eq!(
            resolve_telemetry_bind_addr().unwrap(),
            "127.0.0.1:8081".parse::<SocketAddr>().unwrap()
        );
        std::env::set_var("ARKHE_OS_TELEMETRY_ADDR", "0.0.0.0:8081");
        assert!(resolve_telemetry_bind_addr().is_err());
        match prev {
            Some(val) => std::env::set_var("ARKHE_OS_TELEMETRY_ADDR", val),
            None => std::env::remove_var("ARKHE_OS_TELEMETRY_ADDR"),
        }
    }

    #[tokio::test]
    async fn probe_app_isolates_telemetry_and_metrics_routes() {
        let probe_app = build_probe_app(default_health_registry());

        for allowed in ["/health", "/healthz"] {
            let resp = probe_app
                .clone()
                .oneshot(Request::get(allowed).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::OK,
                "sonda pública {allowed} deve retornar HTTP 200"
            );
        }

        for isolated in [
            "/status",
            "/v1/budget",
            "/v1/wormgraph/events",
            "/v1/invariants",
            "/metrics",
        ] {
            let resp = probe_app
                .clone()
                .oneshot(Request::get(isolated).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::NOT_FOUND,
                "rota operacional {isolated} deve retornar HTTP 404 no listener público de sondas"
            );
        }
    }

    #[tokio::test]
    async fn metrics_endpoint_exposes_http_counters_and_histograms() {
        let probe_app = build_probe_app(default_health_registry());
        let probe_state = RuntimeProbeState::new(true)
            .with_telemetry_token(TEST_TELEMETRY_TOKEN)
            .unwrap();
        let telemetry_app = build_telemetry_app(probe_state);
        let auth_header = format!("Bearer {TEST_TELEMETRY_TOKEN}");

        let health = probe_app
            .oneshot(Request::get("/health").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(health.status(), StatusCode::OK);

        let status_unauth = telemetry_app
            .clone()
            .oneshot(Request::get("/status").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(status_unauth.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            status_unauth
                .headers()
                .get(axum::http::header::WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok()),
            Some("Bearer")
        );

        let status = telemetry_app
            .clone()
            .oneshot(
                Request::get("/status")
                    .header(axum::http::header::AUTHORIZATION, &auth_header)
                    .body(Body::empty())
                    .unwrap(),
            )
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

        let metrics_unauth = telemetry_app
            .clone()
            .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(metrics_unauth.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            metrics_unauth
                .headers()
                .get(axum::http::header::WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok()),
            Some("Bearer")
        );

        let metrics_resp = telemetry_app
            .oneshot(
                Request::get("/metrics")
                    .header(axum::http::header::AUTHORIZATION, &auth_header)
                    .body(Body::empty())
                    .unwrap(),
            )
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
        let app = build_probe_app(registry);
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
    async fn probe_readyz_rejects_response_exceeding_64_kib() {
        let oversized_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let oversized_addr = oversized_listener.local_addr().unwrap();
        let oversized_server = tokio::spawn(async move {
            let (mut socket, _) = oversized_listener.accept().await.unwrap();
            let mut req_buf = [0u8; 256];
            let _ = socket.read(&mut req_buf).await;
            let header = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n";
            let payload_len = (MAX_PROBE_RESPONSE_BYTES as usize) + 1024;
            let mut resp = Vec::with_capacity(header.len() + payload_len);
            resp.extend_from_slice(header);
            resp.resize(header.len() + payload_len, b'a');
            let _ = socket.write_all(&resp).await;
            let _ = socket.shutdown().await;
        });

        let err = probe_readyz(&oversized_addr.to_string())
            .await
            .expect_err("resposta /readyz acima de 64 KiB deve ser rejeitada");
        assert!(
            err.contains(&MAX_PROBE_RESPONSE_BYTES.to_string()),
            "mensagem de erro deve mencionar o limite máximo: {err}"
        );
        oversized_server.abort();

        let valid_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let valid_addr = valid_listener.local_addr().unwrap();
        let valid_server = tokio::spawn(async move {
            let (mut socket, _) = valid_listener.accept().await.unwrap();
            let mut req_buf = [0u8; 256];
            let _ = socket.read(&mut req_buf).await;
            let _ = socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 14\r\n\r\n{\"ready\":true}")
                .await;
            let _ = socket.shutdown().await;
        });

        probe_readyz(&valid_addr.to_string())
            .await
            .expect("resposta /readyz dentro do limite de 64 KiB deve ser aceita");
        valid_server.abort();
    }

    #[tokio::test]
    async fn main_app_exposes_v1_telemetry_endpoints() {
        // 1. Sem token configurado -> sondas continuam 200 e todos os endpoints de telemetria e /metrics falham fechados (503).
        let probe_app = build_probe_app(default_health_registry());
        let unconfigured_app = build_telemetry_app(RuntimeProbeState::new(true));
        for probe in ["/health", "/healthz"] {
            let resp = probe_app
                .clone()
                .oneshot(Request::get(probe).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK);
        }
        for path in [
            "/status",
            "/v1/budget",
            "/v1/wormgraph/events?limit=50",
            "/v1/invariants",
            "/metrics",
        ] {
            let resp = unconfigured_app
                .clone()
                .oneshot(Request::get(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::SERVICE_UNAVAILABLE,
                "endpoint {path} deve retornar HTTP 503 sem ARKHE_OS_TELEMETRY_TOKEN"
            );
        }

        // 2. Com token válido configurado -> 401 + WWW-Authenticate: Bearer sem token; 200 com Bearer válido.
        let probe_state = RuntimeProbeState::new(true)
            .with_telemetry_token(TEST_TELEMETRY_TOKEN)
            .unwrap();
        let app = build_telemetry_app(probe_state);
        let auth_header = format!("Bearer {TEST_TELEMETRY_TOKEN}");

        for path in [
            "/status",
            "/v1/budget",
            "/v1/wormgraph/events?limit=50",
            "/v1/invariants",
        ] {
            let unauth = app
                .clone()
                .oneshot(Request::get(path).body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(
                unauth.status(),
                StatusCode::UNAUTHORIZED,
                "endpoint {path} deve retornar HTTP 401 sem cabeçalho Bearer"
            );
            assert_eq!(
                unauth
                    .headers()
                    .get(axum::http::header::WWW_AUTHENTICATE)
                    .and_then(|v| v.to_str().ok()),
                Some("Bearer")
            );

            let resp = app
                .clone()
                .oneshot(
                    Request::get(path)
                        .header(axum::http::header::AUTHORIZATION, &auth_header)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                resp.status(),
                StatusCode::OK,
                "endpoint {path} deve retornar HTTP 200 com Bearer válido"
            );
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            let _: serde_json::Value =
                serde_json::from_slice(&bytes).expect("resposta deve ser JSON válido");
        }
    }

    async fn lock_ledger_env() -> tokio::sync::MutexGuard<'static, ()> {
        static ENV_LOCK: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
        ENV_LOCK
            .get_or_init(|| tokio::sync::Mutex::new(()))
            .lock()
            .await
    }

    fn create_valid_wormgraph_db(path: &std::path::Path) {
        let conn = rusqlite::Connection::open(path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             CREATE TABLE IF NOT EXISTS events (
                 sequence INTEGER PRIMARY KEY,
                 kind INTEGER NOT NULL,
                 timestamp_ns INTEGER NOT NULL,
                 cid TEXT NOT NULL UNIQUE,
                 record_hash BLOB NOT NULL,
                 payload_hash BLOB NOT NULL
             );",
        )
        .unwrap();
    }

    #[tokio::test]
    async fn readyz_returns_503_when_ledger_dir_is_unset_or_missing() {
        let _env_guard = lock_ledger_env().await;
        let prev_ledger_dir = std::env::var_os("ARKHE_LEDGER_DIR");
        let prev_allow_empty = std::env::var_os("ARKHE_OS_ALLOW_EMPTY_LEDGER");
        std::env::remove_var("ARKHE_OS_ALLOW_EMPTY_LEDGER");

        // 1. ARKHE_LEDGER_DIR não definido -> /readyz retorna 503, /healthz permanece 200.
        std::env::remove_var("ARKHE_LEDGER_DIR");
        let app_unset = build_probe_app(default_health_registry());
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
        let app_empty = build_probe_app(default_health_registry());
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
        let app_missing = build_probe_app(default_health_registry());
        let resp_missing = app_missing
            .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp_missing.status(), StatusCode::SERVICE_UNAVAILABLE);

        // 4. ARKHE_LEDGER_DIR apontando para diretório existente com wormgraph.db válido -> /readyz retorna 200.
        std::fs::create_dir_all(&missing_dir).unwrap();
        create_valid_wormgraph_db(&missing_dir.join("wormgraph.db"));
        std::env::set_var("ARKHE_LEDGER_DIR", &missing_dir);
        let app_valid = build_probe_app(default_health_registry());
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
        match prev_allow_empty {
            Some(val) => std::env::set_var("ARKHE_OS_ALLOW_EMPTY_LEDGER", val),
            None => std::env::remove_var("ARKHE_OS_ALLOW_EMPTY_LEDGER"),
        }
    }

    #[tokio::test]
    async fn readyz_returns_503_when_wormgraph_db_missing_or_corrupt() {
        let _env_guard = lock_ledger_env().await;
        let prev_ledger_dir = std::env::var_os("ARKHE_LEDGER_DIR");
        let prev_allow_empty = std::env::var_os("ARKHE_OS_ALLOW_EMPTY_LEDGER");

        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("wormgraph.db");
        std::env::set_var("ARKHE_LEDGER_DIR", dir.path());
        std::env::remove_var("ARKHE_OS_ALLOW_EMPTY_LEDGER");

        // 1. Diretório existe, mas wormgraph.db está ausente (padrão fail-closed) -> 503 em /readyz, 200 em /healthz.
        let app_missing_db = build_probe_app(default_health_registry());
        let resp_missing_db = app_missing_db
            .clone()
            .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp_missing_db.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body_missing_db = String::from_utf8(
            resp_missing_db
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(body_missing_db.contains("\"ready\":false"));
        assert!(body_missing_db.contains("\"ledger_dir\":\"unavailable\""));

        let live = app_missing_db
            .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(live.status(), StatusCode::OK);

        // 2. Com ARKHE_OS_ALLOW_EMPTY_LEDGER=true em bootstrap inicial -> /readyz retorna 200.
        std::env::set_var("ARKHE_OS_ALLOW_EMPTY_LEDGER", "true");
        let app_bootstrap = build_probe_app(default_health_registry());
        let resp_bootstrap = app_bootstrap
            .clone()
            .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp_bootstrap.status(), StatusCode::OK);

        // 3. wormgraph.db corrompido -> /readyz retorna 503 mesmo com ARKHE_OS_ALLOW_EMPTY_LEDGER=true.
        std::fs::write(&db_path, b"arquivo-corrompido-nao-sqlite").unwrap();
        let resp_corrupt_bootstrap = app_bootstrap
            .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            resp_corrupt_bootstrap.status(),
            StatusCode::SERVICE_UNAVAILABLE
        );

        std::env::remove_var("ARKHE_OS_ALLOW_EMPTY_LEDGER");
        let app_corrupt = build_probe_app(default_health_registry());
        let resp_corrupt = app_corrupt
            .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp_corrupt.status(), StatusCode::SERVICE_UNAVAILABLE);

        // 4. Banco SQLite sem tabela `events` -> /readyz retorna 503.
        std::fs::remove_file(&db_path).unwrap();
        {
            let conn = rusqlite::Connection::open(&db_path).unwrap();
            conn.execute_batch("CREATE TABLE other (id INTEGER PRIMARY KEY);")
                .unwrap();
        }
        let app_bad_schema = build_probe_app(default_health_registry());
        let resp_bad_schema = app_bad_schema
            .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp_bad_schema.status(), StatusCode::SERVICE_UNAVAILABLE);

        // 5. Banco wormgraph.db válido com tabela `events` -> /readyz retorna 200.
        std::fs::remove_file(&db_path).unwrap();
        create_valid_wormgraph_db(&db_path);
        let app_valid = build_probe_app(default_health_registry());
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

        // 6. Corrupção em tempo de execução faz /readyz voltar imediatamente para 503.
        std::fs::write(&db_path, b"corrompido-em-execucao").unwrap();
        let resp_runtime_corrupt = app_valid
            .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            resp_runtime_corrupt.status(),
            StatusCode::SERVICE_UNAVAILABLE
        );

        match prev_ledger_dir {
            Some(val) => std::env::set_var("ARKHE_LEDGER_DIR", val),
            None => std::env::remove_var("ARKHE_LEDGER_DIR"),
        }
        match prev_allow_empty {
            Some(val) => std::env::set_var("ARKHE_OS_ALLOW_EMPTY_LEDGER", val),
            None => std::env::remove_var("ARKHE_OS_ALLOW_EMPTY_LEDGER"),
        }
    }
}
