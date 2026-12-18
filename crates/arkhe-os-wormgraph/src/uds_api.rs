//! Servidor HTTP/1.1 somente leitura sobre Unix domain socket para snapshots do WormGraph.

#[cfg(unix)]
mod unix_server {
    use std::future::Future;
    use std::io;
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use arkhe_os_core::status::{DEFAULT_WORMGRAPH_LIMIT, MAX_WORMGRAPH_LIMIT};
    use arkhe_os_core::wormgraph_client::{SNAPSHOT_EVENTS_PATH, SNAPSHOT_HEAD_PATH};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{UnixListener, UnixStream};
    use tracing::warn;

    use crate::index::sqlite::SqliteIndex;

    const SOCKET_FILE_MODE: u32 = 0o660;
    const MAX_REQUEST_BYTES: usize = 4096;
    const CONNECTION_IO_TIMEOUT: Duration = Duration::from_secs(2);

    /// Servidor somente leitura de snapshots do WormGraph vinculado a um Unix domain socket.
    pub struct WormGraphUdsServer {
        listener: Option<UnixListener>,
        socket_path: PathBuf,
        index: SqliteIndex,
        cleanup_on_drop: bool,
    }

    impl WormGraphUdsServer {
        /// Vincula o Unix domain socket em `socket_path` com permissões `0660`.
        ///
        /// Remove um arquivo de socket obsoleto apenas se nenhum processo ativo responder
        /// naquele caminho; recusa sobrescrever sockets ativos ou arquivos comuns.
        pub fn bind(socket_path: PathBuf, index: SqliteIndex) -> Result<Self, String> {
            prepare_socket_path(&socket_path)?;

            if let Some(parent) = socket_path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent).map_err(|e| {
                        format!(
                            "falha ao criar diretório pai do socket Unix '{}': {e}",
                            parent.display()
                        )
                    })?;
                }
            }

            let listener = UnixListener::bind(&socket_path).map_err(|e| {
                format!(
                    "falha ao vincular socket Unix do WormGraph em '{}': {e}",
                    socket_path.display()
                )
            })?;

            if let Err(err) = std::fs::set_permissions(
                &socket_path,
                std::fs::Permissions::from_mode(SOCKET_FILE_MODE),
            ) {
                let _ = std::fs::remove_file(&socket_path);
                return Err(format!(
                    "falha ao aplicar permissão 0660 no socket Unix '{}': {err}",
                    socket_path.display()
                ));
            }

            Ok(Self {
                listener: Some(listener),
                socket_path,
                index,
                cleanup_on_drop: true,
            })
        }

        pub fn socket_path(&self) -> &Path {
            &self.socket_path
        }

        /// Atende conexões HTTP/1.1 somente leitura até que `shutdown` seja concluído,
        /// removendo o arquivo de socket de forma limpa no encerramento.
        pub async fn serve_until<F>(mut self, shutdown: F) -> Result<(), String>
        where
            F: Future<Output = Result<(), String>>,
        {
            tokio::pin!(shutdown);

            let listener = self
                .listener
                .take()
                .ok_or_else(|| "listener UDS já encerrado".to_string())?;
            let shutdown_result = loop {
                tokio::select! {
                    res = &mut shutdown => {
                        break res;
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _)) => {
                                let index = self.index.clone();
                                tokio::spawn(async move {
                                    if let Err(err) = handle_connection(stream, index).await {
                                        warn!(error = %err, "falha ao atender conexão UDS de snapshot");
                                    }
                                });
                            }
                            Err(err) => {
                                warn!(error = %err, "falha ao aceitar conexão no socket Unix do WormGraph");
                            }
                        }
                    }
                }
            };

            drop(listener);
            let socket_path = self.socket_path.clone();
            self.cleanup_on_drop = false;
            remove_socket_file(&socket_path);

            shutdown_result
        }
    }

    impl Drop for WormGraphUdsServer {
        fn drop(&mut self) {
            let _ = self.listener.take();
            if self.cleanup_on_drop {
                remove_socket_file(&self.socket_path);
            }
        }
    }

    fn prepare_socket_path(socket_path: &Path) -> Result<(), String> {
        let metadata = match std::fs::symlink_metadata(socket_path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(err) => {
                return Err(format!(
                    "falha ao inspecionar caminho de socket Unix '{}': {err}",
                    socket_path.display()
                ));
            }
        };

        if !metadata.file_type().is_socket() {
            return Err(format!(
                "recusado sobrescrever arquivo não-socket em '{}'",
                socket_path.display()
            ));
        }

        match std::os::unix::net::UnixStream::connect(socket_path) {
            Ok(_) => Err(format!(
                "socket Unix '{}' já está ativo em outro processo arkhe-wormgraph",
                socket_path.display()
            )),
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                ) =>
            {
                std::fs::remove_file(socket_path).map_err(|rm_err| {
                    format!(
                        "falha ao remover socket Unix obsoleto '{}': {rm_err}",
                        socket_path.display()
                    )
                })
            }
            Err(err) => Err(format!(
                "falha ao verificar atividade do socket Unix '{}': {err}",
                socket_path.display()
            )),
        }
    }

    fn remove_socket_file(socket_path: &Path) {
        if let Err(err) = std::fs::remove_file(socket_path) {
            if err.kind() != io::ErrorKind::NotFound {
                warn!(
                    socket = %socket_path.display(),
                    error = %err,
                    "falha ao remover arquivo de socket Unix no encerramento"
                );
            }
        }
    }

    async fn handle_connection(mut stream: UnixStream, index: SqliteIndex) -> Result<(), String> {
        let mut buf = [0u8; MAX_REQUEST_BYTES];
        let mut total_read = 0usize;

        let read_result = tokio::time::timeout(CONNECTION_IO_TIMEOUT, async {
            loop {
                let n = stream
                    .read(&mut buf[total_read..])
                    .await
                    .map_err(|e| format!("erro ao ler requisição UDS: {e}"))?;
                if n == 0 {
                    break;
                }
                total_read += n;
                if buf[..total_read]
                    .windows(4)
                    .any(|window| window == b"\r\n\r\n")
                    || total_read >= MAX_REQUEST_BYTES
                {
                    break;
                }
            }
            Ok::<usize, String>(total_read)
        })
        .await
        .map_err(|_| "tempo limite excedido ao ler requisição UDS".to_string())??;

        if read_result == 0 {
            return Ok(());
        }

        let req_text = String::from_utf8_lossy(&buf[..read_result]);
        let request_line = req_text.lines().next().unwrap_or("");
        let mut parts = request_line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let target = parts.next().unwrap_or("");

        let (status, content_type, body) = route_request(method, target, index).await;
        let response = format!(
            "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );

        tokio::time::timeout(CONNECTION_IO_TIMEOUT, stream.write_all(response.as_bytes()))
            .await
            .map_err(|_| "tempo limite excedido ao enviar resposta UDS".to_string())?
            .map_err(|e| format!("erro ao gravar resposta UDS: {e}"))?;

        Ok(())
    }

    async fn route_request(
        method: &str,
        target: &str,
        index: SqliteIndex,
    ) -> (&'static str, &'static str, String) {
        if method != "GET" {
            return (
                "405 Method Not Allowed",
                "application/json",
                "{\"error\":\"method_not_allowed\"}".to_string(),
            );
        }

        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        match path {
            SNAPSHOT_HEAD_PATH => {
                let result = tokio::task::spawn_blocking(move || index.snapshot_head()).await;
                match result {
                    Ok(Ok(dto)) => match serde_json::to_string(&dto) {
                        Ok(json) => ("200 OK", "application/json", json),
                        Err(_) => (
                            "500 Internal Server Error",
                            "application/json",
                            "{\"error\":\"serialize_failed\"}".to_string(),
                        ),
                    },
                    _ => (
                        "500 Internal Server Error",
                        "application/json",
                        "{\"error\":\"snapshot_head_failed\"}".to_string(),
                    ),
                }
            }
            SNAPSHOT_EVENTS_PATH => {
                let limit = match parse_limit_query(query) {
                    Ok(limit) => limit.min(MAX_WORMGRAPH_LIMIT),
                    Err(()) => {
                        return (
                            "400 Bad Request",
                            "application/json",
                            "{\"error\":\"invalid_limit\"}".to_string(),
                        );
                    }
                };
                let result =
                    tokio::task::spawn_blocking(move || index.snapshot_events(limit)).await;
                match result {
                    Ok(Ok(dto)) => match serde_json::to_string(&dto) {
                        Ok(json) => ("200 OK", "application/json", json),
                        Err(_) => (
                            "500 Internal Server Error",
                            "application/json",
                            "{\"error\":\"serialize_failed\"}".to_string(),
                        ),
                    },
                    _ => (
                        "500 Internal Server Error",
                        "application/json",
                        "{\"error\":\"snapshot_events_failed\"}".to_string(),
                    ),
                }
            }
            _ => (
                "404 Not Found",
                "application/json",
                "{\"error\":\"not_found\"}".to_string(),
            ),
        }
    }

    fn parse_limit_query(query: &str) -> Result<usize, ()> {
        if query.is_empty() {
            return Ok(DEFAULT_WORMGRAPH_LIMIT);
        }
        for pair in query.split('&') {
            if let Some((key, value)) = pair.split_once('=') {
                if key == "limit" {
                    return value.parse::<usize>().map_err(|_| ());
                }
            }
        }
        Ok(DEFAULT_WORMGRAPH_LIMIT)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::index::sqlite::EventIndexRecord;
        use arkhe_os_core::wormgraph_client::{
            UdsWormGraphSnapshotClient, WormGraphSnapshotClient,
        };
        use tokio::sync::oneshot;

        #[tokio::test]
        async fn uds_server_serves_head_and_events_with_0660_permissions_and_cleans_up() {
            let dir = tempfile::tempdir().unwrap();
            let socket_path = dir.path().join("wormgraph.sock");

            let mut index = SqliteIndex::new();
            let record_hash = blake3::hash(b"uds-record-0").as_bytes().to_vec();
            let payload_hash = blake3::hash(b"uds-payload-0").as_bytes().to_vec();
            index
                .insert(EventIndexRecord {
                    sequence: 0,
                    kind: 1,
                    timestamp_ns: 1_700_000_000,
                    cid: "bafkuds0".to_string(),
                    record_hash: record_hash.clone(),
                    payload_hash,
                })
                .unwrap();

            let server = WormGraphUdsServer::bind(socket_path.clone(), index.clone()).unwrap();
            let mode = std::fs::metadata(&socket_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o660, "permissão do socket Unix deve ser 0660");

            // Recusa sobrescrever um socket ativo enquanto outro servidor está escutando.
            let second_bind = WormGraphUdsServer::bind(socket_path.clone(), index);
            assert!(
                second_bind.is_err(),
                "não deve sobrescrever socket Unix ativo de outro processo"
            );

            let (tx, rx) = oneshot::channel::<()>();
            let task = tokio::spawn(async move {
                server
                    .serve_until(async move {
                        let _ = rx.await;
                        Ok(())
                    })
                    .await
            });

            let client_path = socket_path.clone();
            let (head, events) = tokio::task::spawn_blocking(move || {
                let client = UdsWormGraphSnapshotClient::new(client_path);
                let head = client.fetch_head().unwrap();
                let events = client.fetch_events(10).unwrap();
                (head, events)
            })
            .await
            .unwrap();

            assert!(head.ledger_persisted);
            assert_eq!(head.head_record_hash, Some(hex::encode(&record_hash)));
            assert_eq!(events.total, 1);
            assert_eq!(events.events.len(), 1);
            assert_eq!(events.events[0].cid, "bafkuds0");

            let _ = tx.send(());
            task.await.unwrap().unwrap();
            assert!(
                !socket_path.exists(),
                "arquivo de socket Unix deve ser removido no encerramento gracioso"
            );
        }

        #[tokio::test]
        async fn uds_server_replaces_stale_socket_and_rejects_write_methods() {
            let dir = tempfile::tempdir().unwrap();
            let socket_path = dir.path().join("stale.sock");

            // Cria e encerra um listener para deixar um arquivo de socket obsoleto no disco.
            {
                let _stale = std::os::unix::net::UnixListener::bind(&socket_path).unwrap();
            }
            assert!(socket_path.exists());

            let server = WormGraphUdsServer::bind(socket_path.clone(), SqliteIndex::new()).unwrap();
            let (tx, rx) = oneshot::channel::<()>();
            let task = tokio::spawn(async move {
                server
                    .serve_until(async move {
                        let _ = rx.await;
                        Ok(())
                    })
                    .await
            });

            // Verifica que métodos de escrita (POST) são rejeitados com 405.
            let mut stream = UnixStream::connect(&socket_path).await.unwrap();
            stream
                .write_all(b"POST /v1/snapshot/head HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut resp = String::new();
            stream.read_to_string(&mut resp).await.unwrap();
            assert!(
                resp.starts_with("HTTP/1.1 405 Method Not Allowed"),
                "método POST deveria ser rejeitado com 405: {resp}"
            );

            let _ = tx.send(());
            task.await.unwrap().unwrap();
        }
    }
}

#[cfg(unix)]
pub use unix_server::WormGraphUdsServer;

#[cfg(not(unix))]
pub struct WormGraphUdsServer {
    socket_path: std::path::PathBuf,
}

#[cfg(not(unix))]
impl WormGraphUdsServer {
    pub fn bind(
        socket_path: std::path::PathBuf,
        _index: crate::index::sqlite::SqliteIndex,
    ) -> Result<Self, String> {
        let _ = socket_path;
        Err("servidor UDS de snapshots do WormGraph é suportado apenas em Unix".to_string())
    }

    pub fn socket_path(&self) -> &std::path::Path {
        &self.socket_path
    }

    pub async fn serve_until<F>(self, shutdown: F) -> Result<(), String>
    where
        F: std::future::Future<Output = Result<(), String>>,
    {
        shutdown.await
    }
}
