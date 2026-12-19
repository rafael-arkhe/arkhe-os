use std::future::Future;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

use arkhe_health::{HealthRegistry, SyncHealthCheck};
use arkhe_os_wormgraph::wal::{WalConfig, DB_FILE_NAME};
use axum::Router;
use tracing::{error, info};

const DEFAULT_DATA_DIR: &str = "/var/lib/arkhe/wormgraph";
const HEALTH_ADDR_ENV: &str = "ARKHE_WORMGRAPH_HEALTH_ADDR";
const DEFAULT_HEALTH_BIND_ADDR: &str = "127.0.0.1:8082";

#[tokio::main]
async fn main() -> ExitCode {
    let telemetry_guard = match arkhe_telemetry::init("arkhe-os-wormgraph", "info").await {
        Ok(guard) => Some(guard),
        Err(err) => {
            eprintln!("arkhe-wormgraph: falha ao inicializar telemetria: {err}");
            None
        }
    };

    let data_dir = resolve_data_dir();
    let health_addr = resolve_health_addr();
    let exit_code = match run(data_dir, &health_addr).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            error!("arkhe-wormgraph falhou: {err}");
            eprintln!("arkhe-wormgraph: erro: {err}");
            ExitCode::FAILURE
        }
    };

    if let Some(guard) = telemetry_guard {
        guard.shutdown().await;
    }

    exit_code
}

fn resolve_data_dir() -> PathBuf {
    std::env::var_os("ARKHE_WORMGRAPH_DIR")
        .filter(|val| !val.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_DATA_DIR))
}

fn resolve_health_addr() -> String {
    std::env::var(HEALTH_ADDR_ENV)
        .ok()
        .map(|val| val.trim().to_string())
        .filter(|val| !val.is_empty())
        .unwrap_or_else(|| DEFAULT_HEALTH_BIND_ADDR.to_string())
}

fn build_wormgraph_health_registry(
    data_dir: PathBuf,
    wal_ready: Arc<AtomicBool>,
) -> Arc<HealthRegistry> {
    Arc::new(
        HealthRegistry::new("arkhe-os-wormgraph").with_check(SyncHealthCheck::new(
            "wal_recovery",
            move || {
                wal_ready.load(Ordering::Acquire)
                    && data_dir.is_dir()
                    && data_dir.join(DB_FILE_NAME).is_file()
            },
        )),
    )
}

fn build_health_app(registry: Arc<HealthRegistry>) -> Router {
    let router = Router::new().merge(arkhe_health::axum::router(registry));
    arkhe_observability::instrument_router(router, "arkhe-os-wormgraph")
}

async fn run(data_dir: PathBuf, health_addr: &str) -> Result<(), String> {
    let listener = tokio::net::TcpListener::bind(health_addr)
        .await
        .map_err(|e| format!("falha ao vincular endereço de saúde '{health_addr}': {e}"))?;
    run_with_listener(data_dir, listener, shutdown_signal()).await
}

async fn run_with_listener<F>(
    data_dir: PathBuf,
    listener: tokio::net::TcpListener,
    shutdown: F,
) -> Result<(), String>
where
    F: Future<Output = Result<(), String>>,
{
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("falha ao obter endereço local do servidor HTTP: {e}"))?;
    let wal_ready = Arc::new(AtomicBool::new(false));
    let registry = build_wormgraph_health_registry(data_dir.clone(), Arc::clone(&wal_ready));
    let app = build_health_app(registry);

    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
    let server_task = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.wait_for(|&triggered| triggered).await;
            })
            .await
            .map_err(|e| format!("falha ao servir HTTP de saúde em {local_addr}: {e}"))
    });

    let wal_config = WalConfig {
        dir: data_dir.clone(),
        ..WalConfig::default()
    };

    let (_wal, graph) = match arkhe_os_wormgraph::recover_from_wal(wal_config).await {
        Ok(recovered) => recovered,
        Err(err) => {
            let _ = shutdown_tx.send(true);
            let _ = server_task.await;
            return Err(err);
        }
    };

    wal_ready.store(true, Ordering::Release);

    info!(
        data_dir = %data_dir.display(),
        health_addr = %local_addr,
        records = graph.len(),
        "arkhe-wormgraph inicializado e cadeia verificada"
    );

    let shutdown_res = shutdown.await;
    let _ = shutdown_tx.send(true);
    let server_res = server_task
        .await
        .map_err(|e| format!("falha na tarefa do servidor HTTP de saúde: {e}"))?;

    shutdown_res?;
    server_res?;

    info!("arkhe-wormgraph encerrado com sucesso");
    Ok(())
}

async fn shutdown_signal() -> Result<(), String> {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .map_err(|e| format!("falha ao registrar manipulador SIGINT: {e}"))
    };

    #[cfg(unix)]
    let terminate = async {
        let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .map_err(|e| format!("falha ao registrar manipulador SIGTERM: {e}"))?;
        sigterm.recv().await;
        Ok::<(), String>(())
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<Result<(), String>>();

    tokio::select! {
        res = ctrl_c => res,
        res = terminate => res,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_os_wormgraph::wal::WriteAheadLog;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn http_get(addr: std::net::SocketAddr, path: &str) -> (u16, String, String) {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).await.unwrap();
        let (head, body) = raw.split_once("\r\n\r\n").unwrap();
        let status: u16 = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        (status, head.to_string(), body.to_string())
    }

    #[tokio::test]
    async fn wormgraph_daemon_exposes_readyz_and_metrics_after_wal_recovery() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("wormgraph");

        // 1. Antes da recuperação do WAL, /readyz deve retornar 503 enquanto /healthz permanece 200.
        let unready_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let unready_addr = unready_listener.local_addr().unwrap();
        let unready_app = build_health_app(build_wormgraph_health_registry(
            data_dir.clone(),
            Arc::new(AtomicBool::new(false)),
        ));
        let unready_server = tokio::spawn(async move {
            let _ = axum::serve(unready_listener, unready_app).await;
        });

        let (live_status, _, live_body) = http_get(unready_addr, "/healthz").await;
        assert_eq!(live_status, 200);
        assert!(live_body.contains("\"alive\":true"));

        let (not_ready_status, _, not_ready_body) = http_get(unready_addr, "/readyz").await;
        assert_eq!(not_ready_status, 503);
        assert!(not_ready_body.contains("\"ready\":false"));
        assert!(not_ready_body.contains("\"wal_recovery\":\"unavailable\""));
        unready_server.abort();

        // 2. Semeia registros no WAL e sobe o loop de vida do daemon com listener HTTP real.
        {
            let mut wal = WriteAheadLog::open(WalConfig {
                dir: data_dir.clone(),
                ..WalConfig::default()
            })
            .unwrap();
            wal.append(b"registro-wal-0").unwrap();
            wal.append(b"registro-wal-1").unwrap();
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();

        let daemon = tokio::spawn(run_with_listener(data_dir.clone(), listener, async move {
            let _ = stop_rx.await;
            Ok(())
        }));

        // Aguarda recover_from_wal concluir e /readyz retornar 200.
        let mut ready_body = String::new();
        let mut became_ready = false;
        for _ in 0..50 {
            let (status, _, body) = http_get(addr, "/readyz").await;
            if status == 200 {
                ready_body = body;
                became_ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            became_ready,
            "daemon arkhe-wormgraph não alcançou /readyz == 200 após recover_from_wal"
        );
        assert!(ready_body.contains("\"ready\":true"));
        assert!(ready_body.contains("\"wal_recovery\":\"ready\""));
        assert!(ready_body.contains("\"service\":\"arkhe-os-wormgraph\""));

        let (health_status, _, health_body) = http_get(addr, "/healthz").await;
        assert_eq!(health_status, 200);
        assert!(health_body.contains("\"alive\":true"));

        let (metrics_status, metrics_head, metrics_body) = http_get(addr, "/metrics").await;
        assert_eq!(metrics_status, 200);
        assert!(
            metrics_head.to_ascii_lowercase().contains("text/plain"),
            "cabeçalho Content-Type de /metrics deve ser exposição Prometheus: {metrics_head}"
        );
        assert!(
            metrics_body.contains("http_requests_total"),
            "métrica http_requests_total ausente em /metrics: {metrics_body}"
        );
        assert!(
            metrics_body.contains("http_request_duration_seconds_bucket"),
            "histograma http_request_duration_seconds_bucket ausente em /metrics: {metrics_body}"
        );
        assert!(
            metrics_body.contains("service=\"arkhe-os-wormgraph\""),
            "rótulo service=\"arkhe-os-wormgraph\" ausente em /metrics: {metrics_body}"
        );

        let _ = stop_tx.send(());
        daemon
            .await
            .expect("tarefa do daemon não deve entrar em pânico")
            .expect("daemon deve encerrar graciosamente");
    }
}
