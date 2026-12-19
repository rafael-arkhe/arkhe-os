use std::path::PathBuf;
use std::process::ExitCode;

use arkhe_os_wormgraph::wal::WalConfig;
use tracing::{error, info};

const DEFAULT_DATA_DIR: &str = "/var/lib/arkhe/wormgraph";
#[allow(dead_code)]
const HEALTH_ADDR_ENV: &str = "ARKHE_WORMGRAPH_HEALTH_ADDR";
#[allow(dead_code)]
const DEFAULT_HEALTH_BIND_ADDR: &str = "127.0.0.1:8082";

#[tokio::main]
async fn main() -> ExitCode {
    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .try_init();

    let data_dir = resolve_data_dir();
    match run(data_dir).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            error!("arkhe-wormgraph falhou: {err}");
            eprintln!("arkhe-wormgraph: erro: {err}");
            ExitCode::FAILURE
        }
    }
}

fn resolve_data_dir() -> PathBuf {
    std::env::var_os("ARKHE_WORMGRAPH_DIR")
        .filter(|val| !val.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_DATA_DIR))
}

#[allow(dead_code)]
fn resolve_health_addr() -> String {
    std::env::var(HEALTH_ADDR_ENV)
        .ok()
        .map(|val| val.trim().to_string())
        .filter(|val| !val.is_empty())
        .unwrap_or_else(|| DEFAULT_HEALTH_BIND_ADDR.to_string())
}

async fn run(data_dir: PathBuf) -> Result<(), String> {
    let wal_config = WalConfig {
        dir: data_dir.clone(),
        ..WalConfig::default()
    };

    let (_wal, graph) = arkhe_os_wormgraph::recover_from_wal(wal_config).await?;

    info!(
        data_dir = %data_dir.display(),
        records = graph.len(),
        "arkhe-wormgraph inicializado e cadeia verificada"
    );

    shutdown_signal().await?;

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
