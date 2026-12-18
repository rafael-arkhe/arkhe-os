//! Contrato de cliente UDS somente leitura para snapshots de telemetria do `arkhe-wormgraph`.

use std::fmt::Debug;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::status::{WormEventsResponseDto, MAX_WORMGRAPH_LIMIT};

/// Variável de ambiente que define o caminho explícito do Unix domain socket do `arkhe-wormgraph`.
pub const WORMGRAPH_SOCKET_ENV: &str = "ARKHE_WORMGRAPH_SOCKET";

/// Nome padrão do arquivo de socket Unix dentro do diretório de dados/ledger do WormGraph.
pub const DEFAULT_WORMGRAPH_SOCKET_NAME: &str = "wormgraph.sock";

/// Timeout padrão aplicado a conexões e leituras de snapshot via UDS.
pub const DEFAULT_WORMGRAPH_UDS_TIMEOUT: Duration = Duration::from_millis(500);

/// Rota versionada para leitura do resumo do head do ledger WormGraph.
pub const SNAPSHOT_HEAD_PATH: &str = "/v1/snapshot/head";

/// Rota versionada para leitura paginada de eventos do ledger WormGraph.
pub const SNAPSHOT_EVENTS_PATH: &str = "/v1/snapshot/events";

/// Limite máximo de bytes aceitos em uma resposta HTTP/1.1 sobre UDS (4 MiB).
const MAX_SNAPSHOT_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// DTO retornado por `GET /v1/snapshot/head` no servidor UDS do `arkhe-wormgraph`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WormGraphHeadSnapshotDto {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_record_hash: Option<String>,
    pub ledger_persisted: bool,
}

/// Erros de consulta ao servidor UDS de snapshots do `arkhe-wormgraph`.
#[derive(Debug, Error)]
pub enum WormGraphClientError {
    #[error("falha ao conectar ao socket UDS do WormGraph: {0}")]
    Connect(String),
    #[error("tempo limite excedido ao consultar snapshot UDS do WormGraph: {0}")]
    Timeout(String),
    #[error("erro de E/S na comunicação UDS com o WormGraph: {0}")]
    Io(String),
    #[error("servidor UDS do WormGraph retornou status HTTP inesperado: {0}")]
    HttpStatus(u16),
    #[error("falha ao decodificar resposta de snapshot UDS do WormGraph: {0}")]
    Decode(String),
    #[error("Unix domain sockets não são suportados nesta plataforma")]
    UnsupportedPlatform,
}

impl WormGraphClientError {
    /// Motivo normalizado de baixa cardinalidade para métricas Prometheus.
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Connect(_) => "connect",
            Self::Timeout(_) => "timeout",
            Self::Io(_) => "io",
            Self::HttpStatus(_) => "http_status",
            Self::Decode(_) => "decode",
            Self::UnsupportedPlatform => "unsupported_platform",
        }
    }
}

/// Fronteira de trait para leitura somente leitura de snapshots do `arkhe-wormgraph`.
pub trait WormGraphSnapshotClient: Send + Sync + Debug {
    /// Consulta o `head_record_hash` e o estado de persistência do ledger WormGraph.
    fn fetch_head(&self) -> Result<WormGraphHeadSnapshotDto, WormGraphClientError>;

    /// Consulta os eventos mais recentes do ledger WormGraph (ordem decrescente de `sequence`).
    fn fetch_events(&self, limit: usize) -> Result<WormEventsResponseDto, WormGraphClientError>;
}

/// Resolve o caminho do Unix domain socket do WormGraph a partir de `ARKHE_WORMGRAPH_SOCKET`
/// ou do fallback `<ledger_dir>/wormgraph.sock`.
///
/// Retorna `None` quando nem `ARKHE_WORMGRAPH_SOCKET` nem `ledger_dir` estão configurados
/// (modo efêmero autônomo).
pub fn resolve_wormgraph_socket_path(ledger_dir: Option<&Path>) -> Option<PathBuf> {
    let explicit = std::env::var(WORMGRAPH_SOCKET_ENV)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    resolve_wormgraph_socket_path_with_override(explicit.as_deref(), ledger_dir)
}

/// Variante determinística de [`resolve_wormgraph_socket_path`] para composição e testes.
pub fn resolve_wormgraph_socket_path_with_override(
    socket_override: Option<&Path>,
    ledger_dir: Option<&Path>,
) -> Option<PathBuf> {
    if let Some(socket_path) = socket_override {
        if !socket_path.as_os_str().is_empty() {
            return Some(socket_path.to_path_buf());
        }
    }
    ledger_dir.map(|dir| dir.join(DEFAULT_WORMGRAPH_SOCKET_NAME))
}

/// Cliente HTTP/1.1 sobre Unix domain socket com timeouts limitados para snapshots do WormGraph.
#[derive(Debug, Clone)]
pub struct UdsWormGraphSnapshotClient {
    socket_path: PathBuf,
    timeout: Duration,
}

impl UdsWormGraphSnapshotClient {
    /// Cria um cliente UDS com timeout padrão ([`DEFAULT_WORMGRAPH_UDS_TIMEOUT`]).
    pub fn new(socket_path: PathBuf) -> Self {
        Self::with_timeout(socket_path, DEFAULT_WORMGRAPH_UDS_TIMEOUT)
    }

    /// Cria um cliente UDS com timeout explícito de leitura e escrita.
    pub fn with_timeout(socket_path: PathBuf, timeout: Duration) -> Self {
        Self {
            socket_path,
            timeout,
        }
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    #[cfg(unix)]
    fn get_json<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
    ) -> Result<T, WormGraphClientError> {
        use std::os::unix::net::UnixStream;

        let mut stream = UnixStream::connect(&self.socket_path).map_err(|err| {
            if is_timeout_error(&err) {
                WormGraphClientError::Timeout(err.to_string())
            } else {
                WormGraphClientError::Connect(err.to_string())
            }
        })?;

        stream
            .set_read_timeout(Some(self.timeout))
            .map_err(|err| WormGraphClientError::Io(err.to_string()))?;
        stream
            .set_write_timeout(Some(self.timeout))
            .map_err(|err| WormGraphClientError::Io(err.to_string()))?;

        let request =
            format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        stream.write_all(request.as_bytes()).map_err(map_io_error)?;
        stream.flush().map_err(map_io_error)?;

        let mut raw = Vec::new();
        let mut limited = stream.take((MAX_SNAPSHOT_RESPONSE_BYTES + 1) as u64);
        limited.read_to_end(&mut raw).map_err(map_io_error)?;
        if raw.len() > MAX_SNAPSHOT_RESPONSE_BYTES {
            return Err(WormGraphClientError::Decode(
                "resposta HTTP UDS excedeu o limite máximo permitido".to_string(),
            ));
        }

        let body = parse_http_response_body(&raw)?;
        serde_json::from_slice(body).map_err(|err| WormGraphClientError::Decode(err.to_string()))
    }

    #[cfg(not(unix))]
    fn get_json<T: serde::de::DeserializeOwned>(
        &self,
        _path: &str,
    ) -> Result<T, WormGraphClientError> {
        Err(WormGraphClientError::UnsupportedPlatform)
    }
}

impl WormGraphSnapshotClient for UdsWormGraphSnapshotClient {
    fn fetch_head(&self) -> Result<WormGraphHeadSnapshotDto, WormGraphClientError> {
        self.get_json(SNAPSHOT_HEAD_PATH)
    }

    fn fetch_events(&self, limit: usize) -> Result<WormEventsResponseDto, WormGraphClientError> {
        let clamped = limit.min(MAX_WORMGRAPH_LIMIT);
        let path = format!("{SNAPSHOT_EVENTS_PATH}?limit={clamped}");
        self.get_json(&path)
    }
}

fn is_timeout_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    )
}

fn map_io_error(err: io::Error) -> WormGraphClientError {
    if is_timeout_error(&err) {
        WormGraphClientError::Timeout(err.to_string())
    } else {
        WormGraphClientError::Io(err.to_string())
    }
}

fn parse_http_response_body(raw: &[u8]) -> Result<&[u8], WormGraphClientError> {
    let separator = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| {
            WormGraphClientError::Decode(
                "resposta HTTP/1.1 sem separador de cabeçalhos".to_string(),
            )
        })?;
    let head = std::str::from_utf8(&raw[..separator])
        .map_err(|err| WormGraphClientError::Decode(err.to_string()))?;
    let status_line = head.lines().next().ok_or_else(|| {
        WormGraphClientError::Decode("linha de status HTTP/1.1 ausente".to_string())
    })?;
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| {
            WormGraphClientError::Decode(format!(
                "linha de status HTTP/1.1 inválida: {status_line}"
            ))
        })?;

    if status_code != 200 {
        return Err(WormGraphClientError::HttpStatus(status_code));
    }

    Ok(&raw[separator + 4..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_socket_path_with_override_or_ledger_fallback() {
        assert_eq!(
            resolve_wormgraph_socket_path_with_override(None, None),
            None
        );
        assert_eq!(
            resolve_wormgraph_socket_path_with_override(None, Some(Path::new("/var/lib/arkhe"))),
            Some(PathBuf::from("/var/lib/arkhe/wormgraph.sock"))
        );
        assert_eq!(
            resolve_wormgraph_socket_path_with_override(
                Some(Path::new("/run/arkhe/custom.sock")),
                Some(Path::new("/var/lib/arkhe")),
            ),
            Some(PathBuf::from("/run/arkhe/custom.sock"))
        );
    }

    #[test]
    fn parses_http_response_and_rejects_non_200_status() {
        let ok =
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"ledger_persisted\":true}";
        assert_eq!(
            parse_http_response_body(ok).unwrap(),
            b"{\"ledger_persisted\":true}"
        );

        let err =
            parse_http_response_body(b"HTTP/1.1 503 Service Unavailable\r\n\r\nfail").unwrap_err();
        assert_eq!(err.reason(), "http_status");
    }

    #[cfg(unix)]
    #[test]
    fn uds_client_reports_connect_error_when_socket_missing() {
        let dir = tempfile::tempdir().unwrap();
        let client = UdsWormGraphSnapshotClient::with_timeout(
            dir.path().join("missing.sock"),
            Duration::from_millis(100),
        );
        let err = client.fetch_head().unwrap_err();
        assert_eq!(err.reason(), "connect");
    }

    #[cfg(unix)]
    #[test]
    fn uds_client_enforces_read_timeout_against_stalled_peer() {
        use std::os::unix::net::UnixListener;

        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("stalled.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();
        let handle = std::thread::spawn(move || {
            if let Ok((_stream, _)) = listener.accept() {
                std::thread::sleep(Duration::from_millis(400));
            }
        });

        let client = UdsWormGraphSnapshotClient::with_timeout(sock_path, Duration::from_millis(80));
        let start = std::time::Instant::now();
        let err = client.fetch_head().unwrap_err();
        assert_eq!(err.reason(), "timeout");
        assert!(
            start.elapsed() < Duration::from_millis(350),
            "timeout UDS excedeu limite esperado: {:?}",
            start.elapsed()
        );
        let _ = handle.join();
    }
}
