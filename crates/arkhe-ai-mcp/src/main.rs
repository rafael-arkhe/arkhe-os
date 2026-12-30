use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use arkhe_ai_mcp::http::{mcp_route, McpProbeState};
use arkhe_ai_mcp::rpc::{handle_rpc, RuntimeHttpClient};
use arkhe_ai_mcp::server::McpServer;
use arkhe_ai_mcp::stdio::run_stdio;
use arkhe_health::{HealthRegistry, SyncHealthCheck};
use arkhe_os_core::status::component_status;
use arkhe_os_core::telemetry::http_trace_middleware;
use axum::{middleware, routing::get, Router};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const DEFAULT_BIND_ADDR: &str = "127.0.0.1:8081";
#[cfg(unix)]
const SD_LISTEN_FDS_START: std::os::unix::io::RawFd = 3;
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_PROBE_RESPONSE_BYTES: u64 = 64 * 1024;

fn default_health_registry(state: &McpProbeState) -> Arc<HealthRegistry> {
    let token_state = state.clone();
    Arc::new(
        HealthRegistry::new("arkhe-ai-mcp")
            .with_check(SyncHealthCheck::new("mcp_auth_token", move || {
                token_state.has_mcp_token()
            }))
            .with_check(SyncHealthCheck::new("json_rpc", || {
                let raw = handle_rpc(r#"{"jsonrpc":"2.0","id":"readyz","method":"ping"}"#);
                serde_json::from_str::<Value>(&raw)
                    .map(|v| v.get("result").is_some() && v.get("error").is_none())
                    .unwrap_or(false)
            }))
            .with_check(SyncHealthCheck::new("os_components", || {
                component_status()
                    .iter()
                    .any(|c| c.name == "liveness" && c.state == "UP")
            })),
    )
}

fn build_app(registry: Arc<HealthRegistry>, state: McpProbeState) -> Router {
    let metrics_token = state.metrics_bearer_token();
    let router = Router::new()
        .route("/health", get(|| async { "OK" }))
        .merge(mcp_route(state))
        .merge(arkhe_health::axum::router(registry))
        .layer(middleware::from_fn(http_trace_middleware));
    match metrics_token {
        Some(token) => {
            arkhe_observability::instrument_router_with_bearer(router, "arkhe-ai-mcp", Some(token))
        }
        None => arkhe_observability::apply_http_metrics_layer(
            router.route(
                "/metrics",
                get(|| async {
                    (
                        axum::http::StatusCode::SERVICE_UNAVAILABLE,
                        "token de métricas não configurado (fail-closed)\n",
                    )
                }),
            ),
            "arkhe-ai-mcp",
        ),
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    if std::env::args().skip(1).any(|arg| arg == "--probe-readyz") {
        return match probe_readyz(&resolve_bind_addr()).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("arkhe-mcp: erro: {err}");
                ExitCode::FAILURE
            }
        };
    }

    if std::env::args().skip(1).any(|arg| arg == "--stdio") {
        // Modo stdio: não inicializa arkhe_telemetry (que escreve NDJSON em stdout)
        // para garantir que apenas quadros JSON-RPC 2.0 válidos sejam emitidos em stdout.
        let validated_manifest = match McpServer::boot_from_env() {
            Ok(manifest) => manifest,
            Err(err) => {
                eprintln!("arkhe-mcp: FAIL_CLOSED: manifesto AdapterManifest v0.2 inválido no boot (--stdio): {err}");
                return ExitCode::FAILURE;
            }
        };
        let runtime = match RuntimeHttpClient::try_from_env() {
            Ok(client) => client.map(|c| c.with_validated_manifest(validated_manifest)),
            Err(err) => {
                eprintln!(
                    "arkhe-mcp: FAIL_CLOSED: configuração inválida do arkhe-runtime no modo --stdio: {err}"
                );
                return ExitCode::FAILURE;
            }
        };
        return match run_stdio(runtime.as_ref()).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("arkhe-mcp: erro no transporte stdio: {err}");
                ExitCode::FAILURE
            }
        };
    }

    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("arkhe-mcp: erro: {err}");
            ExitCode::FAILURE
        }
    }
}

fn resolve_bind_addr() -> String {
    std::env::var("ARKHE_MCP_ADDR")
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

fn should_adopt_systemd_socket(
    listen_fds: Option<&str>,
    listen_pid: Option<&str>,
    current_pid: u32,
) -> bool {
    let count = match listen_fds.and_then(|v| v.parse::<usize>().ok()) {
        Some(n) if n >= 1 => n,
        _ => return false,
    };
    let _ = count;
    if let Some(pid_str) = listen_pid.filter(|v| !v.is_empty()) {
        matches!(pid_str.parse::<u32>(), Ok(pid) if pid == current_pid)
    } else {
        true
    }
}

#[cfg(unix)]
fn adopt_systemd_listener(fd: std::os::unix::io::RawFd) -> Result<tokio::net::TcpListener, String> {
    use std::os::unix::io::FromRawFd;

    // SAFETY: O descritor `fd` foi entregue pelo systemd via protocolo `LISTEN_FDS`
    // (ou por teste unitário controlado) e passa a ser de propriedade exclusiva deste listener.
    let std_listener = unsafe { std::net::TcpListener::from_raw_fd(fd) };
    std_listener
        .set_nonblocking(true)
        .map_err(|e| format!("falha ao configurar socket systemd como não bloqueante: {e}"))?;
    tokio::net::TcpListener::from_std(std_listener)
        .map_err(|e| format!("falha ao adotar socket systemd para tokio: {e}"))
}

async fn bind_or_adopt_listener() -> Result<(tokio::net::TcpListener, bool), String> {
    #[cfg(unix)]
    {
        let listen_fds = std::env::var("LISTEN_FDS").ok();
        let listen_pid = std::env::var("LISTEN_PID").ok();
        if should_adopt_systemd_socket(
            listen_fds.as_deref(),
            listen_pid.as_deref(),
            std::process::id(),
        ) {
            let listener = adopt_systemd_listener(SD_LISTEN_FDS_START)?;
            return Ok((listener, true));
        }
    }

    let addr = resolve_bind_addr();
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .map_err(|e| format!("falha ao vincular endereço {addr}: {e}"))?;
    Ok((listener, false))
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let validated_manifest = McpServer::boot_from_env()?;
    let telemetry_guard = arkhe_telemetry::init("arkhe-mcp", "info")
        .await
        .map_err(|e| format!("falha ao inicializar telemetria: {e}"))?;
    tracing::info!(
        service = "arkhe-ai-mcp",
        manifest_id = %validated_manifest.manifest.manifest_id,
        manifest_sha256 = %validated_manifest.canonical_sha256_hex,
        "AdapterManifest v0.2 validado no boot em modo fail-closed"
    );

    let state = McpProbeState::from_env().with_adapter_manifest(validated_manifest);
    let app = build_app(default_health_registry(&state), state);

    let (listener, adopted) = bind_or_adopt_listener().await?;
    let local_addr = listener.local_addr()?;
    if adopted {
        tracing::info!(addr = %local_addr, adopted = true, "arkhe-mcp em execução via socket systemd em {local_addr}");
    } else {
        tracing::info!(addr = %local_addr, adopted = false, "arkhe-mcp em execução em {local_addr}");
    }

    let serve_result = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .map_err(|e| format!("falha ao servir HTTP em {local_addr}: {e}"));

    if serve_result.is_ok() {
        tracing::info!("arkhe-mcp encerrado com sucesso");
    }
    telemetry_guard.shutdown().await;
    serve_result?;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            eprintln!("arkhe-mcp: falha ao aguardar SIGINT: {err}");
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut stream) => {
                stream.recv().await;
            }
            Err(err) => {
                eprintln!("arkhe-mcp: falha ao aguardar SIGTERM: {err}");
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
        http::{header, Request, StatusCode},
    };
    use http_body_util::BodyExt;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tower::ServiceExt;

    #[test]
    fn default_bind_addr_is_port_8081() {
        assert_eq!(DEFAULT_BIND_ADDR, "127.0.0.1:8081");
        assert_eq!(resolve_probe_addr("0.0.0.0:8081"), "127.0.0.1:8081");
        assert_eq!(resolve_probe_addr("[::]:8081"), "[::1]:8081");
        assert_eq!(resolve_probe_addr("127.0.0.1:18081"), "127.0.0.1:18081");
    }

    #[test]
    fn systemd_socket_activation_detection() {
        assert!(!should_adopt_systemd_socket(None, None, 100));
        assert!(!should_adopt_systemd_socket(Some("0"), None, 100));
        assert!(!should_adopt_systemd_socket(Some("abc"), None, 100));
        assert!(should_adopt_systemd_socket(Some("1"), None, 100));
        assert!(should_adopt_systemd_socket(Some("1"), Some("100"), 100));
        assert!(!should_adopt_systemd_socket(Some("1"), Some("200"), 100));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn adopts_unix_tcp_socket_fd() {
        use std::os::unix::io::IntoRawFd;

        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let expected_addr = std_listener.local_addr().unwrap();
        let raw_fd = std_listener.into_raw_fd();

        let adopted = adopt_systemd_listener(raw_fd).unwrap();
        assert_eq!(adopted.local_addr().unwrap(), expected_addr);
    }

    #[tokio::test]
    async fn metrics_endpoint_exposes_http_counters_and_histograms() {
        let token = "metrics-test-bearer-token-with-at-least-32-bytes";
        let state = McpProbeState::new(true).with_mcp_token(token).unwrap();
        let app = build_app(default_health_registry(&state), state);
        let health = app
            .clone()
            .oneshot(Request::get("/health").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(health.status(), StatusCode::OK);

        // Sem Bearer token: GET /metrics deve rejeitar com 401 Unauthorized.
        let unauth_resp = app
            .clone()
            .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);

        // Com Bearer token válido: GET /metrics retorna 200 OK com contadores e histogramas.
        let metrics_resp = app
            .oneshot(
                Request::get("/metrics")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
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
        assert!(body.contains("service=\"arkhe-ai-mcp\""));

        // Sem nenhum token configurado: GET /metrics deve falhar fechado (503).
        let unconfigured_state = McpProbeState::new(true);
        let unconfigured_app = build_app(
            default_health_registry(&unconfigured_state),
            unconfigured_state,
        );
        let fail_closed_resp = unconfigured_app
            .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(fail_closed_resp.status(), StatusCode::SERVICE_UNAVAILABLE);

        // Quando ARKHE_MCP_METRICS_TOKEN está definido, ele tem precedência sobre ARKHE_MCP_TOKEN.
        let dedicated_token = "dedicated-metrics-bearer-token-with-at-least-32b";
        let dedicated_state = McpProbeState::new(true)
            .with_mcp_token(token)
            .unwrap()
            .with_metrics_token(dedicated_token)
            .unwrap();
        let dedicated_app = build_app(default_health_registry(&dedicated_state), dedicated_state);
        let wrong_token_resp = dedicated_app
            .clone()
            .oneshot(
                Request::get("/metrics")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(wrong_token_resp.status(), StatusCode::UNAUTHORIZED);

        let dedicated_ok = dedicated_app
            .oneshot(
                Request::get("/metrics")
                    .header(header::AUTHORIZATION, format!("Bearer {dedicated_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(dedicated_ok.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn healthz_readyz_and_legacy_health_behave_as_expected() {
        let dep_ok = Arc::new(AtomicBool::new(true));
        let flag = Arc::clone(&dep_ok);
        let registry = Arc::new(HealthRegistry::new("arkhe-ai-mcp").with_check(
            SyncHealthCheck::new("json_rpc", move || flag.load(Ordering::SeqCst)),
        ));
        let app = build_app(registry, McpProbeState::new(true));

        let legacy = app
            .clone()
            .oneshot(Request::get("/health").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(legacy.status(), StatusCode::OK);
        let legacy_body = legacy.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&legacy_body[..], b"OK");

        let live = app
            .clone()
            .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(live.status(), StatusCode::OK);

        let ready = app
            .clone()
            .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(ready.status(), StatusCode::OK);
        let ready_body = String::from_utf8(
            ready
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(ready_body.contains("\"ready\":true"));

        dep_ok.store(false, Ordering::SeqCst);
        let degraded = app
            .clone()
            .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(degraded.status(), StatusCode::SERVICE_UNAVAILABLE);
        let degraded_body = String::from_utf8(
            degraded
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(degraded_body.contains("\"ready\":false"));
        assert!(degraded_body.contains("\"json_rpc\":\"unavailable\""));

        let still_live = app
            .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(still_live.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn main_app_enforces_bearer_auth_on_mcp_while_probes_stay_open() {
        let token = "main-app-bearer-token-with-at-least-32-bytes-len";
        let state = McpProbeState::new(true).with_mcp_token(token).unwrap();
        let app = build_app(default_health_registry(&state), state);

        let unauth = app
            .clone()
            .oneshot(
                Request::post("/mcp")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

        let authed = app
            .clone()
            .oneshot(
                Request::post("/mcp")
                    .header(header::CONTENT_TYPE, "application/json")
                    .header(header::AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(authed.status(), StatusCode::OK);

        let metrics_unauth = app
            .clone()
            .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(metrics_unauth.status(), StatusCode::UNAUTHORIZED);

        let health = app
            .clone()
            .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(health.status(), StatusCode::OK);

        let ready = app
            .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(ready.status(), StatusCode::OK);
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
    async fn readyz_returns_503_when_mcp_token_is_missing() {
        // Sem ARKHE_MCP_TOKEN configurado: /readyz deve falhar fechado (503) enquanto /healthz permanece 200.
        let unconfigured_state = McpProbeState::new(true);
        let unconfigured_app = build_app(
            default_health_registry(&unconfigured_state),
            unconfigured_state,
        );

        let readyz_unconfigured = unconfigured_app
            .clone()
            .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            readyz_unconfigured.status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        let body = String::from_utf8(
            readyz_unconfigured
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(body.contains("\"ready\":false"));
        assert!(body.contains("\"mcp_auth_token\":\"unavailable\""));

        let healthz_unconfigured = unconfigured_app
            .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(healthz_unconfigured.status(), StatusCode::OK);

        // Com token Bearer válido (>= 32 bytes): /readyz retorna HTTP 200.
        let configured_state = McpProbeState::new(true)
            .with_mcp_token("valid-mcp-bearer-token-with-at-least-32-bytes")
            .unwrap();
        let configured_app =
            build_app(default_health_registry(&configured_state), configured_state);
        let readyz_configured = configured_app
            .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(readyz_configured.status(), StatusCode::OK);
        let ok_body = String::from_utf8(
            readyz_configured
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(ok_body.contains("\"ready\":true"));
        assert!(ok_body.contains("\"mcp_auth_token\":\"ready\""));
    }
}
