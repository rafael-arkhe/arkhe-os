use std::path::PathBuf;
use std::process::ExitCode;

use arkhe_os_core::wormgraph_client::{
    resolve_wormgraph_socket_path, DEFAULT_WORMGRAPH_SOCKET_NAME,
};
use arkhe_os_wormgraph::cid::compute_cid_v1;
use arkhe_os_wormgraph::index::sqlite::EventIndexRecord;
use arkhe_os_wormgraph::uds_api::WormGraphUdsServer;
use arkhe_os_wormgraph::wal::{WalConfig, WriteAheadLog};
use arkhe_os_wormgraph::WormGraph;
use tracing::{error, info};

const DEFAULT_DATA_DIR: &str = "/var/lib/arkhe/wormgraph";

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

async fn run(data_dir: PathBuf) -> Result<(), String> {
    let wal_config = WalConfig {
        dir: data_dir.clone(),
        ..WalConfig::default()
    };

    let (wal, recovered) = WriteAheadLog::open_and_recover(wal_config).map_err(|e| {
        format!(
            "falha ao abrir e recuperar entradas WAL em '{}': {e}",
            data_dir.display()
        )
    })?;
    let mut index = wal.index();

    let mut graph = WormGraph::new();
    for (idx, payload) in recovered.into_iter().enumerate() {
        let cid = compute_cid_v1(&payload);
        let payload_hash = blake3::hash(&payload).as_bytes().to_vec();
        let record_hash = graph
            .append(idx as u64, payload, 0)
            .await
            .map_err(|e| format!("falha ao reidratar registro {idx} no WormGraph: {e}"))?;

        index
            .insert_if_absent(EventIndexRecord {
                sequence: idx as i64,
                kind: 0,
                timestamp_ns: 0,
                cid,
                record_hash: record_hash.0.to_vec(),
                payload_hash,
            })
            .map_err(|e| format!("falha ao indexar registro {idx} no SqliteIndex: {e}"))?;
    }

    graph
        .verify_chain()
        .map_err(|e| format!("falha na verificação da cadeia WormGraph: {e}"))?;
    graph
        .verify_canonical()
        .await
        .map_err(|e| format!("falha na verificação canônica do WormGraph: {e}"))?;

    let socket_path = resolve_wormgraph_socket_path(Some(&data_dir))
        .unwrap_or_else(|| data_dir.join(DEFAULT_WORMGRAPH_SOCKET_NAME));
    let uds_server = WormGraphUdsServer::bind(socket_path, index)?;

    info!(
        data_dir = %data_dir.display(),
        socket = %uds_server.socket_path().display(),
        records = graph.len(),
        "arkhe-wormgraph inicializado e cadeia verificada"
    );

    uds_server.serve_until(shutdown_signal()).await?;
    drop(wal);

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
