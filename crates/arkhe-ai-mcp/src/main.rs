use std::process::ExitCode;
use std::sync::Arc;

use arkhe_ai_mcp::rpc::handle_rpc;
use arkhe_health::{HealthRegistry, SyncHealthCheck};
use arkhe_os_core::status::component_status;
use axum::{
    extract::Json,
    routing::{get, post},
    Router,
};
use serde_json::{json, Value};

fn default_health_registry() -> Arc<HealthRegistry> {
    Arc::new(
        HealthRegistry::new("arkhe-ai-mcp")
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

fn build_app(registry: Arc<HealthRegistry>) -> Router {
    let app = Router::new()
        .route("/health", get(|| async { "OK" }))
        .route("/mcp", post(mcp))
        .merge(arkhe_health::axum::router(registry));
    arkhe_observability::instrument_router(app, "arkhe-ai-mcp")
}

const DEFAULT_BIND_ADDR: &str = "0.0.0.0:8081";
#[cfg(unix)]
const SD_LISTEN_FDS_START: std::os::unix::io::RawFd = 3;

#[tokio::main]
async fn main() -> ExitCode {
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
    let app = build_app(default_health_registry());

    let (listener, adopted) = bind_or_adopt_listener().await?;
    let local_addr = listener.local_addr()?;
    if adopted {
        println!("arkhe-mcp em execução via socket systemd em {local_addr}");
    } else {
        println!("arkhe-mcp em execução em {local_addr}");
    }

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .map_err(|e| format!("falha ao servir HTTP em {local_addr}: {e}"))?;

    println!("arkhe-mcp encerrado com sucesso");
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

async fn mcp(Json(body): Json<Value>) -> Json<Value> {
    let raw = body.to_string();
    match serde_json::from_str(&handle_rpc(&raw)) {
        Ok(value) => Json(value),
        Err(_) => Json(json!({
            "jsonrpc": "2.0",
            "id": null,
            "error": {"code": -32603, "message": "internal error"}
        })),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn http_get(addr: std::net::SocketAddr, path: &str) -> String {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).await.unwrap();
        resp
    }

    #[tokio::test]
    async fn mcp_healthz_and_readyz_reflect_rpc_and_dependency_state() {
        let rpc_ok = Arc::new(AtomicBool::new(true));
        let flag = Arc::clone(&rpc_ok);
        let registry = Arc::new(HealthRegistry::new("arkhe-ai-mcp").with_check(
            SyncHealthCheck::new("json_rpc", move || flag.load(Ordering::SeqCst)),
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = build_app(registry);
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let ready = http_get(addr, "/readyz").await;
        assert!(ready.starts_with("HTTP/1.1 200"));
        assert!(ready.contains("\"ready\":true"));

        rpc_ok.store(false, Ordering::SeqCst);
        let degraded = http_get(addr, "/readyz").await;
        assert!(degraded.starts_with("HTTP/1.1 503"));
        assert!(degraded.contains("\"ready\":false"));

        let live = http_get(addr, "/healthz").await;
        assert!(live.starts_with("HTTP/1.1 200"));

        server.abort();
    }

    #[test]
    fn default_bind_addr_is_port_8081() {
        assert_eq!(DEFAULT_BIND_ADDR, "0.0.0.0:8081");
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
}
