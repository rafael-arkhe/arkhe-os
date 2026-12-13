use std::process::ExitCode;

use arkhe_ai_mcp::rpc::handle_rpc;
use axum::{
    extract::Json,
    routing::{get, post},
    Router,
};
use serde_json::{json, Value};

const DEFAULT_BIND_ADDR: &str = "0.0.0.0:8081";
#[cfg(unix)]
const SD_LISTEN_FDS_START: std::os::unix::io::RawFd = 3;

fn router() -> Router {
    arkhe_telemetry::instrument(
        Router::new()
            .route("/health", get(|| async { "OK" }))
            .route("/mcp", post(mcp)),
    )
}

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
    let telemetry = arkhe_telemetry::init("arkhe-mcp", "info,arkhe_mcp=info")
        .await
        .map_err(|e| format!("falha ao inicializar telemetria: {e}"))?;

    let app = router();

    let (listener, adopted) = bind_or_adopt_listener().await?;
    let local_addr = listener.local_addr()?;
    if adopted {
        println!("arkhe-mcp em execução via socket systemd em {local_addr}");
        tracing::info!(addr = %local_addr, "arkhe-mcp em execução via socket systemd");
    } else {
        println!("arkhe-mcp em execução em {local_addr}");
        tracing::info!(addr = %local_addr, "arkhe-mcp em execução");
    }

    axum::serve(listener, app)
        .with_graceful_shutdown(arkhe_telemetry::shutdown_signal())
        .await
        .map_err(|e| format!("falha ao servir HTTP em {local_addr}: {e}"))?;

    telemetry.shutdown().await;
    println!("arkhe-mcp encerrado com sucesso");
    Ok(())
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
