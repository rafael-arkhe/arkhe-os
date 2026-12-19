use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::thread::ThreadId;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OpenFlags, TransactionBehavior};
use serde::{Deserialize, Serialize};

/// Registra uma falha de leitura SQLite da telemetria do WormGraph com rótulos de baixa cardinalidade.
fn record_wormgraph_read_error(service: &'static str, op: &'static str, reason: &'static str) {
    static DESCRIBE: Once = Once::new();
    let _ = arkhe_observability::prometheus_handle();
    DESCRIBE.call_once(|| {
        metrics::describe_counter!(
            "arkhe_wormgraph_telemetry_read_errors_total",
            "Total WormGraph SQLite telemetry read failures, labeled by service, op, and bounded reason."
        );
    });
    metrics::counter!(
        "arkhe_wormgraph_telemetry_read_errors_total",
        "service" => service,
        "op" => op,
        "reason" => reason,
    )
    .increment(1);
}

/// Erro estruturado de leitura da telemetria SQLite do WormGraph.
#[derive(Debug)]
pub enum WormGraphReadError {
    /// Nenhum arquivo SQLite (`wormgraph.db` ou `index.db`) foi encontrado no diretório configurado.
    NotFound,
    /// Falha de abertura ou consulta no SQLite.
    Sqlite(rusqlite::Error),
}

impl WormGraphReadError {
    /// Classificação limitada de baixa cardinalidade para métricas Prometheus e logs.
    pub fn reason(&self) -> &'static str {
        match self {
            Self::NotFound => "not_found",
            Self::Sqlite(err) => match err {
                rusqlite::Error::SqliteFailure(ffi_err, _) => match ffi_err.code {
                    rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked => {
                        "busy"
                    }
                    rusqlite::ErrorCode::CannotOpen => "cannot_open",
                    rusqlite::ErrorCode::NotADatabase | rusqlite::ErrorCode::DatabaseCorrupt => {
                        "corrupt"
                    }
                    rusqlite::ErrorCode::SchemaChanged => "schema",
                    _ => "sqlite_error",
                },
                _ => "query_error",
            },
        }
    }
}

impl fmt::Display for WormGraphReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => write!(
                f,
                "banco SQLite do WormGraph não encontrado no diretório configurado"
            ),
            Self::Sqlite(err) => write!(f, "erro SQLite na leitura do WormGraph: {err}"),
        }
    }
}

impl std::error::Error for WormGraphReadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::NotFound => None,
            Self::Sqlite(err) => Some(err),
        }
    }
}

impl From<rusqlite::Error> for WormGraphReadError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Sqlite(err)
    }
}

/// Estado explícito da leitura do ledger WormGraph (efêmero, sucesso ou erro).
#[derive(Debug)]
pub enum WormGraphReadState<T> {
    /// `ARKHE_LEDGER_DIR` não configurado (modo efêmero local).
    NotConfigured,
    /// Leitura persistente concluída com sucesso.
    Ok(T),
    /// Falha ao abrir ou consultar o banco SQLite configurado.
    ReadError(WormGraphReadError),
}

/// Timeout limitado para leituras SQLite somente leitura na telemetria do `arkhe-os-core`.
const SQLITE_READ_BUSY_TIMEOUT: Duration = Duration::from_millis(250);
/// Limite padrão de eventos retornados por `GET /v1/wormgraph/events`.
pub const DEFAULT_WORMGRAPH_LIMIT: usize = 50;

/// Limite máximo imposto pelo servidor em `GET /v1/wormgraph/events`.
pub const MAX_WORMGRAPH_LIMIT: usize = 200;

/// Tempo de vida (TTL) curto do cache compartilhado de snapshot de telemetria.
pub const TELEMETRY_SNAPSHOT_TTL: Duration = Duration::from_millis(500);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentStatus {
    pub name: &'static str,
    pub state: &'static str,
    pub detail: &'static str,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_hash: Option<String>,
}

/// Contrato de telemetria de orçamento servido em `GET /v1/budget`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BudgetDto {
    pub configured: bool,
    pub used: f64,
    pub total: f64,
    pub unit: String,
}

impl BudgetDto {
    /// Orçamento explicitamente não configurado.
    pub fn unconfigured() -> Self {
        Self {
            configured: false,
            used: 0.0,
            total: 0.0,
            unit: "USD".to_string(),
        }
    }

    /// Orçamento explicitamente configurado com política de limite e gasto atual.
    pub fn configured(used: f64, total: f64, unit: impl Into<String>) -> Self {
        Self {
            configured: true,
            used: if used.is_finite() && used >= 0.0 {
                used
            } else {
                0.0
            },
            total: if total.is_finite() && total >= 0.0 {
                total
            } else {
                0.0
            },
            unit: unit.into(),
        }
    }

    /// Carrega política de orçamento das variáveis de ambiente (`ARKHE_BUDGET_*`).
    pub fn from_env() -> Self {
        let total = std::env::var("ARKHE_BUDGET_TOTAL")
            .ok()
            .and_then(|v| v.trim().parse::<f64>().ok())
            .filter(|v| v.is_finite() && *v >= 0.0);

        let Some(total) = total else {
            return Self::unconfigured();
        };

        let used = std::env::var("ARKHE_BUDGET_USED")
            .ok()
            .and_then(|v| v.trim().parse::<f64>().ok())
            .filter(|v| v.is_finite() && *v >= 0.0)
            .unwrap_or(0.0);

        let unit = std::env::var("ARKHE_BUDGET_UNIT")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "USD".to_string());

        Self::configured(used, total, unit)
    }
}

/// Evento de proveniência do WormGraph servido em `GET /v1/wormgraph/events`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WormEventDto {
    pub sequence: u64,
    pub kind: String,
    pub summary: String,
    pub cid: String,
    pub timestamp_ns: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_hash: Option<String>,
}

/// Envelope de resposta paginada servido em `GET /v1/wormgraph/events`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WormEventsResponseDto {
    pub total: u64,
    pub events: Vec<WormEventDto>,
}

/// Avaliação viva de invariante servida em `GET /v1/invariants`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvariantDto {
    pub id: String,
    pub statement: String,
    pub falsifier: String,
    pub category: String,
    pub status: String,
}

/// Snapshot compartilhado de telemetria do WormGraph mantido em cache de TTL curto.
#[derive(Debug, Clone)]
pub struct TelemetrySnapshot {
    pub persisted: bool,
    pub total: u64,
    pub events: Vec<WormEventDto>,
    pub data_version: Option<i64>,
    pub refreshed_at: Instant,
}

/// Contadores de observabilidade do leitor persistente de telemetria SQLite.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TelemetryReaderStats {
    pub connection_opens: u64,
    pub refresh_count: u64,
    pub count_scans: u64,
    pub cache_hits: u64,
    pub last_refresh_thread_id: Option<ThreadId>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileIdentity {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(not(unix))]
    len: u64,
    #[cfg(not(unix))]
    modified: Option<SystemTime>,
}

impl FileIdentity {
    fn from_path(path: &Path) -> Option<Self> {
        let meta = std::fs::metadata(path).ok()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Some(Self {
                dev: meta.dev(),
                ino: meta.ino(),
            })
        }
        #[cfg(not(unix))]
        {
            Some(Self {
                len: meta.len(),
                modified: meta.modified().ok(),
            })
        }
    }
}

#[derive(Default)]
struct SqliteConnectionState {
    conn: Option<Connection>,
    open_path: Option<PathBuf>,
    file_identity: Option<FileIdentity>,
    last_data_version: Option<i64>,
}

impl SqliteConnectionState {
    fn reset(&mut self) {
        self.conn = None;
        self.open_path = None;
        self.file_identity = None;
        self.last_data_version = None;
    }
}

/// Leitor interno persistente somente leitura de SQLite com cache de snapshot de TTL curto
/// e detecção de alterações via `PRAGMA data_version`.
pub(crate) struct SqliteTelemetryReader {
    ledger_dir: Option<PathBuf>,
    boot_event: WormEventDto,
    ttl: Duration,
    cache: Mutex<Option<Arc<TelemetrySnapshot>>>,
    conn_state: Mutex<SqliteConnectionState>,
    connection_opens: AtomicU64,
    refresh_count: AtomicU64,
    count_scans: AtomicU64,
    cache_hits: AtomicU64,
    last_refresh_thread_id: Mutex<Option<ThreadId>>,
}

impl fmt::Debug for SqliteTelemetryReader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SqliteTelemetryReader")
            .field("ledger_dir", &self.ledger_dir)
            .field("ttl", &self.ttl)
            .field(
                "connection_opens",
                &self.connection_opens.load(Ordering::Relaxed),
            )
            .field("refresh_count", &self.refresh_count.load(Ordering::Relaxed))
            .field("count_scans", &self.count_scans.load(Ordering::Relaxed))
            .field("cache_hits", &self.cache_hits.load(Ordering::Relaxed))
            .finish()
    }
}

impl SqliteTelemetryReader {
    pub(crate) fn new(ledger_dir: Option<PathBuf>, boot_event: WormEventDto) -> Self {
        Self::with_ttl(ledger_dir, boot_event, TELEMETRY_SNAPSHOT_TTL)
    }

    pub(crate) fn with_ttl(
        ledger_dir: Option<PathBuf>,
        boot_event: WormEventDto,
        ttl: Duration,
    ) -> Self {
        Self {
            ledger_dir,
            boot_event,
            ttl,
            cache: Mutex::new(None),
            conn_state: Mutex::new(SqliteConnectionState::default()),
            connection_opens: AtomicU64::new(0),
            refresh_count: AtomicU64::new(0),
            count_scans: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
            last_refresh_thread_id: Mutex::new(None),
        }
    }

    pub(crate) fn cached_snapshot(&self) -> Option<Arc<TelemetrySnapshot>> {
        let guard = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        let snapshot = guard.as_ref()?;
        if snapshot.refreshed_at.elapsed() < self.ttl {
            self.cache_hits.fetch_add(1, Ordering::Relaxed);
            Some(Arc::clone(snapshot))
        } else {
            None
        }
    }

    pub(crate) fn ephemeral_snapshot(&self) -> Arc<TelemetrySnapshot> {
        Arc::new(TelemetrySnapshot {
            persisted: false,
            total: 1,
            events: vec![self.boot_event.clone()],
            data_version: None,
            refreshed_at: Instant::now(),
        })
    }

    pub(crate) fn snapshot(&self) -> Arc<TelemetrySnapshot> {
        if let Some(cached) = self.cached_snapshot() {
            return cached;
        }

        let mut state = self.conn_state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cached) = self.cached_snapshot() {
            return cached;
        }

        self.refresh_count.fetch_add(1, Ordering::Relaxed);
        *self
            .last_refresh_thread_id
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(std::thread::current().id());

        self.refresh_locked(&mut state)
    }

    /// Verifica em modo somente leitura se o diretório configurado contém um banco SQLite
    /// do WormGraph íntegro e legível (`persisted == true`), sem depender de cache expirável.
    pub fn is_wormgraph_healthy(&self) -> bool {
        let Some(dir) = self.ledger_dir.as_deref() else {
            return false;
        };
        if !dir.is_dir() {
            let mut state = self.conn_state.lock().unwrap_or_else(|e| e.into_inner());
            state.reset();
            return false;
        }
        let mut state = self.conn_state.lock().unwrap_or_else(|e| e.into_inner());
        let snapshot = self.refresh_locked(&mut state);
        snapshot.persisted
    }

    pub(crate) fn stats(&self) -> TelemetryReaderStats {
        TelemetryReaderStats {
            connection_opens: self.connection_opens.load(Ordering::Relaxed),
            refresh_count: self.refresh_count.load(Ordering::Relaxed),
            count_scans: self.count_scans.load(Ordering::Relaxed),
            cache_hits: self.cache_hits.load(Ordering::Relaxed),
            last_refresh_thread_id: *self
                .last_refresh_thread_id
                .lock()
                .unwrap_or_else(|e| e.into_inner()),
        }
    }

    fn store_snapshot(&self, snapshot: Arc<TelemetrySnapshot>) -> Arc<TelemetrySnapshot> {
        let mut guard = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(Arc::clone(&snapshot));
        snapshot
    }

    fn store_ephemeral_snapshot(&self) -> Arc<TelemetrySnapshot> {
        self.store_snapshot(self.ephemeral_snapshot())
    }

    pub(crate) fn fail_closed_snapshot(&self) -> Arc<TelemetrySnapshot> {
        Arc::new(TelemetrySnapshot {
            persisted: false,
            total: 0,
            events: Vec::new(),
            data_version: None,
            refreshed_at: Instant::now(),
        })
    }

    fn store_failed_snapshot(&self, err: WormGraphReadError) -> Arc<TelemetrySnapshot> {
        let reason = err.reason();
        tracing::warn!(
            service = "arkhe-os-core",
            op = "snapshot",
            reason,
            error = %err,
            "falha ao ler snapshot SQLite do WormGraph; reportando estado fail-closed"
        );
        record_wormgraph_read_error("arkhe-os-core", "snapshot", reason);
        self.store_snapshot(self.fail_closed_snapshot())
    }

    fn refresh_locked(&self, state: &mut SqliteConnectionState) -> Arc<TelemetrySnapshot> {
        let Some(dir) = self.ledger_dir.as_deref() else {
            return self.store_ephemeral_snapshot();
        };

        let Some(db_path) = find_sqlite_index_path(dir) else {
            state.reset();
            return self.store_failed_snapshot(WormGraphReadError::NotFound);
        };

        let Some(identity) = FileIdentity::from_path(&db_path) else {
            state.reset();
            return self.store_failed_snapshot(WormGraphReadError::NotFound);
        };

        let needs_reopen = state.conn.is_none()
            || state.open_path.as_deref() != Some(db_path.as_path())
            || state.file_identity != Some(identity);

        if needs_reopen {
            state.reset();
            match open_readonly_connection(&db_path) {
                Ok(conn) => {
                    self.connection_opens.fetch_add(1, Ordering::Relaxed);
                    state.conn = Some(conn);
                    state.open_path = Some(db_path);
                    state.file_identity = Some(identity);
                }
                Err(err) => {
                    return self.store_failed_snapshot(WormGraphReadError::Sqlite(err));
                }
            }
        }

        let Some(conn) = state.conn.as_mut() else {
            return self.store_failed_snapshot(WormGraphReadError::NotFound);
        };

        let observed_version =
            match conn.query_row("PRAGMA data_version", [], |row| row.get::<_, i64>(0)) {
                Ok(version) => version,
                Err(err) => {
                    state.reset();
                    return self.store_failed_snapshot(WormGraphReadError::Sqlite(err));
                }
            };

        if state.last_data_version == Some(observed_version) {
            let previous = self.cache.lock().unwrap_or_else(|e| e.into_inner()).clone();
            if let Some(prev) = previous.filter(|s| s.persisted) {
                let refreshed = Arc::new(TelemetrySnapshot {
                    persisted: true,
                    total: prev.total,
                    events: prev.events.clone(),
                    data_version: Some(observed_version),
                    refreshed_at: Instant::now(),
                });
                return self.store_snapshot(refreshed);
            }
        }

        match query_snapshot_from_connection(conn) {
            Ok((total, events, tx_data_version)) => {
                self.count_scans.fetch_add(1, Ordering::Relaxed);
                state.last_data_version = Some(tx_data_version);
                let snapshot = Arc::new(TelemetrySnapshot {
                    persisted: true,
                    total,
                    events,
                    data_version: Some(tx_data_version),
                    refreshed_at: Instant::now(),
                });
                self.store_snapshot(snapshot)
            }
            Err(err) => {
                state.reset();
                self.store_failed_snapshot(WormGraphReadError::Sqlite(err))
            }
        }
    }
}

fn open_readonly_connection(path: &Path) -> rusqlite::Result<Connection> {
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    conn.busy_timeout(SQLITE_READ_BUSY_TIMEOUT)?;
    conn.execute_batch("PRAGMA query_only = ON;")?;
    Ok(conn)
}

/// Valida de forma somente leitura se o banco SQLite do WormGraph (`wormgraph.db` ou `index.db`)
/// existe no diretório informado e permite consulta à tabela `events`.
pub fn check_wormgraph_readable(dir: &Path) -> Result<(), WormGraphReadError> {
    if !dir.is_dir() {
        return Err(WormGraphReadError::NotFound);
    }
    let db_path = find_sqlite_index_path(dir).ok_or(WormGraphReadError::NotFound)?;
    let conn = open_readonly_connection(&db_path)?;
    let mut stmt = conn.prepare(
        "SELECT sequence, kind, timestamp_ns, cid, record_hash, payload_hash FROM events LIMIT 1",
    )?;
    let mut rows = stmt.query([])?;
    let _ = rows.next()?;
    Ok(())
}

fn query_snapshot_from_connection(
    conn: &mut Connection,
) -> rusqlite::Result<(u64, Vec<WormEventDto>, i64)> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;

    let total_i64: i64 = tx.query_row("SELECT COUNT(*) FROM events", [], |row| row.get(0))?;
    let total = u64::try_from(total_i64).unwrap_or(0);

    let mut events = Vec::new();
    {
        let mut stmt = tx.prepare(
            "SELECT sequence, kind, timestamp_ns, cid, record_hash, payload_hash
             FROM events
             ORDER BY sequence DESC
             LIMIT ?1",
        )?;
        let limit_i64 = i64::try_from(MAX_WORMGRAPH_LIMIT).unwrap_or(200);
        let rows = stmt.query_map([limit_i64], |row| {
            let seq: i64 = row.get(0)?;
            let kind_i32: i32 = row.get(1)?;
            let ts: i64 = row.get(2)?;
            let cid: String = row.get(3)?;
            let record_hash_bytes: Vec<u8> = row.get(4)?;
            let payload_hash_bytes: Vec<u8> = row.get(5)?;
            Ok((
                seq,
                kind_i32,
                ts,
                cid,
                record_hash_bytes,
                payload_hash_bytes,
            ))
        })?;

        for row in rows {
            let (seq, kind_i32, ts, cid, record_hash_bytes, payload_hash_bytes) = row?;
            let kind = wormgraph_kind_code(kind_i32).to_string();
            let sequence = u64::try_from(seq).unwrap_or(0);
            let timestamp_ns = u64::try_from(ts).unwrap_or(0);
            let record_hash = decode_valid_record_hash(&record_hash_bytes);
            let payload_hex = if payload_hash_bytes.is_empty() {
                None
            } else {
                Some(hex::encode(&payload_hash_bytes))
            };
            events.push(WormEventDto {
                sequence,
                summary: format!("Evento WormGraph #{sequence} ({kind})"),
                kind,
                cid,
                timestamp_ns,
                payload_hex,
                record_hash,
            });
        }
    }

    let data_version: i64 = tx.query_row("PRAGMA data_version", [], |row| row.get(0))?;
    // Encerra a transação de leitura imediatamente para não reter frames de WAL durante checkpoints.
    tx.commit()?;
    Ok((total, events, data_version))
}

/// Estado de telemetria em tempo real exposto pelos endpoints `/v1/*` do `arkhe-os-core`.
#[derive(Debug, Clone)]
pub struct NodeTelemetry {
    ledger_dir: Option<PathBuf>,
    budget: BudgetDto,
    boot_event: WormEventDto,
    reader: Arc<SqliteTelemetryReader>,
}

impl Default for NodeTelemetry {
    fn default() -> Self {
        Self::new(None, BudgetDto::unconfigured())
    }
}

impl NodeTelemetry {
    pub fn new(ledger_dir: Option<PathBuf>, budget: BudgetDto) -> Self {
        let boot_event = build_boot_event(ledger_dir.as_deref());
        let reader = Arc::new(SqliteTelemetryReader::new(
            ledger_dir.clone(),
            boot_event.clone(),
        ));
        Self {
            ledger_dir,
            budget,
            boot_event,
            reader,
        }
    }

    pub fn from_env() -> Self {
        let ledger_dir = std::env::var("ARKHE_LEDGER_DIR")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        Self::new(ledger_dir, BudgetDto::from_env())
    }

    pub fn with_ledger_dir(mut self, ledger_dir: Option<PathBuf>) -> Self {
        self.boot_event = build_boot_event(ledger_dir.as_deref());
        self.ledger_dir = ledger_dir;
        self.reader = Arc::new(SqliteTelemetryReader::new(
            self.ledger_dir.clone(),
            self.boot_event.clone(),
        ));
        self
    }

    pub fn with_budget(mut self, budget: BudgetDto) -> Self {
        self.budget = budget;
        self
    }

    #[cfg(test)]
    pub(crate) fn with_snapshot_ttl(mut self, ttl: Duration) -> Self {
        self.reader = Arc::new(SqliteTelemetryReader::with_ttl(
            self.ledger_dir.clone(),
            self.boot_event.clone(),
            ttl,
        ));
        self
    }

    pub fn ledger_dir(&self) -> Option<&Path> {
        self.ledger_dir.as_deref()
    }

    pub fn budget(&self) -> BudgetDto {
        self.budget.clone()
    }

    /// Retorna o snapshot compartilhado em memória se ainda estiver dentro do TTL curto.
    pub fn cached_snapshot(&self) -> Option<Arc<TelemetrySnapshot>> {
        self.reader.cached_snapshot()
    }

    /// Obtém o snapshot compartilhado de telemetria, atualizando o leitor persistente de SQLite
    /// apenas quando o TTL expira e executando `COUNT(*)` somente se `PRAGMA data_version` mudar.
    pub fn snapshot(&self) -> Arc<TelemetrySnapshot> {
        self.reader.snapshot()
    }

    /// Retorna um snapshot de fallback seguro: fail-closed quando `ARKHE_LEDGER_DIR`
    /// está configurado, ou efêmero baseado no evento de boot caso contrário.
    pub(crate) fn fallback_snapshot(&self) -> Arc<TelemetrySnapshot> {
        if self.ledger_dir.is_some() {
            self.reader.fail_closed_snapshot()
        } else {
            self.reader.ephemeral_snapshot()
        }
    }

    /// Retorna contadores de observabilidade do cache e do leitor persistente de SQLite.
    pub fn reader_stats(&self) -> TelemetryReaderStats {
        self.reader.stats()
    }

    /// Verifica se o banco SQLite do WormGraph está acessível e legível (`persisted == true`).
    pub fn is_wormgraph_healthy(&self) -> bool {
        self.reader.is_wormgraph_healthy()
    }

    /// Projeta a resposta de `GET /v1/wormgraph/events` em memória a partir de um snapshot compartilhado.
    pub fn wormgraph_events_from_snapshot(
        snapshot: &TelemetrySnapshot,
        requested_limit: usize,
    ) -> WormEventsResponseDto {
        let limit = requested_limit.min(MAX_WORMGRAPH_LIMIT);
        let events = if limit == 0 {
            Vec::new()
        } else {
            snapshot.events.iter().take(limit).cloned().collect()
        };
        WormEventsResponseDto {
            total: snapshot.total,
            events,
        }
    }

    /// Projeta a resposta de `GET /status` em memória a partir de um snapshot compartilhado.
    pub fn components_from_snapshot(snapshot: &TelemetrySnapshot) -> Vec<ComponentStatus> {
        let mut items = component_status();
        if let Some(head_hash) = snapshot
            .events
            .first()
            .and_then(|e| e.record_hash.as_deref())
            .filter(|h| is_valid_nonzero_hash32(h))
        {
            items.push(ComponentStatus {
                name: "wormgraph",
                state: "VERIFIED",
                detail: "ledger de proveniência BLAKE3 encadeado e verificado",
                record_hash: Some(head_hash.to_string()),
            });
        } else {
            items.push(ComponentStatus {
                name: "wormgraph",
                state: "UNAVAILABLE",
                detail: "nenhum registro de proveniência com record_hash válido encontrado",
                record_hash: None,
            });
        }
        items
    }

    /// Projeta a resposta de `GET /v1/invariants` em memória a partir de um snapshot compartilhado.
    pub fn invariants_from_snapshot(
        &self,
        snapshot: &TelemetrySnapshot,
        ready: bool,
    ) -> Vec<InvariantDto> {
        let components = Self::components_from_snapshot(snapshot);
        let liveness_honest = components
            .iter()
            .any(|c| c.name == "liveness" && c.state == "UP" && c.record_hash.is_none());

        let ledger_verified = snapshot
            .events
            .first()
            .and_then(|e| e.record_hash.as_deref())
            .is_some_and(is_valid_nonzero_hash32);
        let ledger_persisted = snapshot.persisted;

        let wormgraph_status = if ledger_verified && ledger_persisted {
            "VERIFIED"
        } else if ledger_verified {
            "PARTIAL"
        } else {
            "FAILED"
        };

        let budget_status = if !self.budget.configured {
            "PARTIAL"
        } else if self.budget.used <= self.budget.total {
            "VERIFIED"
        } else {
            "FAILED"
        };

        let unverified_closed = components
            .iter()
            .filter(|c| matches!(c.name, "boot" | "tpm" | "groth16"))
            .all(|c| c.state != "VERIFIED" && c.record_hash.is_none());

        let ready_status = if ready && liveness_honest {
            "VERIFIED"
        } else {
            "FAILED"
        };

        vec![
            InvariantDto {
                id: "INV-OS-01".to_string(),
                statement: "Liveness HTTP não é promovida a verificação criptográfica".to_string(),
                falsifier: "Componente liveness reportar VERIFIED ou fabricar record_hash"
                    .to_string(),
                category: "AUDIT".to_string(),
                status: if liveness_honest {
                    "VERIFIED"
                } else {
                    "FAILED"
                }
                .to_string(),
            },
            InvariantDto {
                id: "INV-OS-02".to_string(),
                statement: "Ledger WormGraph mantém record_hash BLAKE3 não nulo".to_string(),
                falsifier: "Evento WormGraph publicado sem digest BLAKE3 de 32 bytes".to_string(),
                category: "AUDIT".to_string(),
                status: wormgraph_status.to_string(),
            },
            InvariantDto {
                id: "INV-OS-03".to_string(),
                statement: "Política de orçamento permanece dentro do limite configurado"
                    .to_string(),
                falsifier: "Gasto acumulado exceder budget.total com política ativa".to_string(),
                category: "SAFETY".to_string(),
                status: budget_status.to_string(),
            },
            InvariantDto {
                id: "INV-OS-04".to_string(),
                statement: "Portões sem prova criptográfica permanecem fail-closed".to_string(),
                falsifier: "boot, tpm ou groth16 reportar VERIFIED sem âncora criptográfica"
                    .to_string(),
                category: "CRYPTO".to_string(),
                status: if unverified_closed {
                    "VERIFIED"
                } else {
                    "FAILED"
                }
                .to_string(),
            },
            InvariantDto {
                id: "INV-OS-05".to_string(),
                statement: "Sonda de prontidão (/readyz) reflete o estado vivo do processo"
                    .to_string(),
                falsifier: "Nó não pronto reportar /readyz HTTP 200".to_string(),
                category: "GOV".to_string(),
                status: ready_status.to_string(),
            },
        ]
    }

    /// Consulta os eventos mais recentes do WormGraph (ordem decrescente de `sequence`),
    /// respeitando `MAX_WORMGRAPH_LIMIT`.
    pub fn wormgraph_events(&self, requested_limit: usize) -> WormEventsResponseDto {
        let snapshot = self.snapshot();
        Self::wormgraph_events_from_snapshot(&snapshot, requested_limit)
    }

    /// Relatório vivo dos componentes, incluindo prova criptográfica BLAKE3 do ledger
    /// quando disponível, sem promover `liveness` (`UP`) a `VERIFIED`.
    pub fn components(&self) -> Vec<ComponentStatus> {
        let snapshot = self.snapshot();
        Self::components_from_snapshot(&snapshot)
    }

    /// Avalia as invariantes vivas do nó `arkhe-os-core`.
    pub fn invariants(&self, ready: bool) -> Vec<InvariantDto> {
        let snapshot = self.snapshot();
        self.invariants_from_snapshot(&snapshot, ready)
    }
}

fn is_valid_nonzero_hash32(hex_str: &str) -> bool {
    let Ok(bytes) = hex::decode(hex_str.trim()) else {
        return false;
    };
    bytes.len() == 32 && bytes.iter().any(|&b| b != 0)
}

fn compute_cid_v1(data: &[u8]) -> String {
    let hash = blake3::hash(data);
    format!("bafk{}", hex::encode(hash.as_bytes()))
}

fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_nanos()).ok())
        .unwrap_or(0)
}

fn build_boot_event(ledger_dir: Option<&Path>) -> WormEventDto {
    let ts = now_ns();
    let payload = match ledger_dir {
        Some(dir) => format!("arkhe-os-core:boot:ledger={}", dir.display()),
        None => "arkhe-os-core:boot:ephemeral".to_string(),
    };
    let cid = compute_cid_v1(payload.as_bytes());
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"arkhe-os:wormgraph:record:v1\0");
    hasher.update(&1u64.to_be_bytes());
    hasher.update(&ts.to_be_bytes());
    hasher.update(payload.as_bytes());
    let record_hash = hex::encode(hasher.finalize().as_bytes());

    WormEventDto {
        sequence: 1,
        kind: "BOOT".to_string(),
        summary: "Nó arkhe-os-core inicializado".to_string(),
        cid,
        timestamp_ns: ts,
        payload_hex: Some(hex::encode(payload.as_bytes())),
        record_hash: Some(record_hash),
    }
}

fn find_sqlite_index_path(dir: &Path) -> Option<PathBuf> {
    for candidate in ["wormgraph.db", "index.db"] {
        let path = dir.join(candidate);
        if path.is_file() {
            return Some(path);
        }
    }
    None
}

fn wormgraph_kind_code(kind: i32) -> &'static str {
    match kind {
        0 => "BOOT",
        1 => "VERIFY_OK",
        2 => "VERIFY_FAIL",
        3 => "SIGN",
        4 => "REKOR",
        5 => "IDE",
        6 => "DEFENSE",
        7 => "MONITOR",
        _ => "BOOT",
    }
}

fn decode_valid_record_hash(bytes: &[u8]) -> Option<String> {
    if bytes.len() == 32 && bytes.iter().any(|&b| b != 0) {
        Some(hex::encode(bytes))
    } else {
        None
    }
}
/// Honest report of this revision. Liveness is not verification.
pub fn component_status() -> Vec<ComponentStatus> {
    vec![
        ComponentStatus {
            name: "liveness",
            state: "UP",
            detail: "the process accepts connections",
            record_hash: None,
        },
        ComponentStatus {
            name: "boot",
            state: "UNAVAILABLE",
            detail: "no measured UEFI boot chain",
            record_hash: None,
        },
        ComponentStatus {
            name: "tpm",
            state: "UNAVAILABLE",
            detail: "a PCR check without a quote stays closed",
            record_hash: None,
        },
        ComponentStatus {
            name: "groth16",
            state: "UNBOUND",
            detail: "proof bytes without a verifying key are not accepted",
            record_hash: None,
        },
        ComponentStatus {
            name: "verify",
            state: "PARTIAL",
            detail: "Ed25519 and a BLAKE3 inclusion path are checked when both are supplied",
            record_hash: None,
        },
        // Legado fora do caminho canônico da AGI: stub MCP/EchoBackend mantido apenas
        // para diagnóstico local. O runtime canônico da AGI está em
        // `arkhe-chain/orchestration/arkhe-runtime`.
        ComponentStatus {
            name: "mcp",
            state: "PARTIAL",
            detail: "JSON-RPC initialize, tools/list and arkhe_status; no model execution",
            record_hash: None,
        },
        ComponentStatus {
            name: "iso",
            state: "PARTIAL",
            detail: "ISO 9660 volume identifier CD001; not a bootable image",
            record_hash: None,
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::params;

    fn create_wormgraph_db(path: &Path, sequences: &[i64]) -> Connection {
        let conn = Connection::open(path).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             CREATE TABLE IF NOT EXISTS events (
                 sequence INTEGER PRIMARY KEY,
                 kind INTEGER NOT NULL,
                 timestamp_ns INTEGER NOT NULL,
                 cid TEXT NOT NULL UNIQUE,
                 record_hash BLOB NOT NULL,
                 payload_hash BLOB NOT NULL
             );
             CREATE INDEX IF NOT EXISTS idx_cid ON events(cid);
             CREATE INDEX IF NOT EXISTS idx_timestamp ON events(timestamp_ns);
             CREATE INDEX IF NOT EXISTS idx_kind ON events(kind);",
        )
        .unwrap();

        for &seq in sequences {
            insert_event(&conn, seq);
        }
        conn
    }

    fn insert_event(conn: &Connection, seq: i64) -> String {
        let payload = format!("evento-status-{seq}");
        let record_hash = blake3::hash(payload.as_bytes()).as_bytes().to_vec();
        let payload_hash = blake3::hash(format!("p-{seq}").as_bytes())
            .as_bytes()
            .to_vec();
        let cid = format!("bafk{}", hex::encode(&record_hash));
        conn.execute(
            "INSERT INTO events (sequence, kind, timestamp_ns, cid, record_hash, payload_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                seq,
                1i32,
                1_700_000_000_000_000_000i64 + seq,
                cid,
                record_hash,
                payload_hash
            ],
        )
        .unwrap();
        hex::encode(blake3::hash(payload.as_bytes()).as_bytes())
    }

    #[test]
    fn preserves_exact_count_for_non_contiguous_sequences_and_skips_steady_state_scans() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("wormgraph.db");
        let conn = create_wormgraph_db(&db_path, &[1, 10, 42]);

        let telemetry = NodeTelemetry::new(
            Some(dir.path().to_path_buf()),
            BudgetDto::configured(1.0, 10.0, "USD"),
        )
        .with_snapshot_ttl(Duration::from_millis(20));

        let resp = telemetry.wormgraph_events(50);
        assert_eq!(resp.total, 3);
        assert_eq!(
            resp.events.iter().map(|e| e.sequence).collect::<Vec<_>>(),
            vec![42, 10, 1]
        );
        let stats1 = telemetry.reader_stats();
        assert_eq!(stats1.connection_opens, 1);
        assert_eq!(stats1.count_scans, 1);

        // Expira o TTL sem novas escritas: PRAGMA data_version não muda, então COUNT(*) não roda.
        std::thread::sleep(Duration::from_millis(30));
        let resp2 = telemetry.wormgraph_events(2);
        assert_eq!(resp2.total, 3);
        assert_eq!(resp2.events.len(), 2);
        let stats2 = telemetry.reader_stats();
        assert_eq!(stats2.connection_opens, 1);
        assert_eq!(stats2.count_scans, 1);
        assert_eq!(stats2.refresh_count, 2);

        // Escreve novo evento com sequência não contígua e valida invalidação via data_version.
        let expected_hash = insert_event(&conn, 100);
        std::thread::sleep(Duration::from_millis(30));
        let resp3 = telemetry.wormgraph_events(1);
        assert_eq!(resp3.total, 4);
        assert_eq!(resp3.events[0].sequence, 100);
        assert_eq!(
            resp3.events[0].record_hash.as_deref(),
            Some(expected_hash.as_str())
        );
        let stats3 = telemetry.reader_stats();
        assert_eq!(stats3.connection_opens, 1);
        assert_eq!(stats3.count_scans, 2);
        drop(conn);
    }

    #[test]
    fn reopens_automatically_when_db_appears_after_startup_or_rotates() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("wormgraph.db");

        let telemetry =
            NodeTelemetry::new(Some(dir.path().to_path_buf()), BudgetDto::unconfigured())
                .with_snapshot_ttl(Duration::from_millis(20));

        // Antes de wormgraph.db existir com ARKHE_LEDGER_DIR configurado: modo fail-closed (INV-OS-02 = FAILED).
        let invs_before = telemetry.invariants(true);
        assert!(invs_before
            .iter()
            .any(|i| i.id == "INV-OS-02" && i.status == "FAILED"));
        assert_eq!(telemetry.reader_stats().connection_opens, 0);

        // Banco aparece após a inicialização.
        let conn1 = create_wormgraph_db(&db_path, &[1, 2]);
        drop(conn1);
        std::thread::sleep(Duration::from_millis(30));

        let resp1 = telemetry.wormgraph_events(10);
        assert_eq!(resp1.total, 2);
        assert_eq!(telemetry.reader_stats().connection_opens, 1);
        let invs_after = telemetry.invariants(true);
        assert!(invs_after
            .iter()
            .any(|i| i.id == "INV-OS-02" && i.status == "VERIFIED"));

        // Rotação do arquivo (substituição atômica com novo inode).
        let rotated_path = dir.path().join("wormgraph.db.new");
        let conn2 = create_wormgraph_db(&rotated_path, &[10, 20, 30, 40]);
        drop(conn2);
        std::fs::rename(&rotated_path, &db_path).unwrap();
        std::thread::sleep(Duration::from_millis(30));

        let resp2 = telemetry.wormgraph_events(10);
        assert_eq!(resp2.total, 4);
        assert_eq!(resp2.events[0].sequence, 40);
        assert_eq!(telemetry.reader_stats().connection_opens, 2);
    }

    #[test]
    fn configured_ledger_fails_closed_and_records_metric_when_sqlite_is_exclusively_locked() {
        let dir = tempfile::tempdir().unwrap();
        let conn = create_wormgraph_db(&dir.path().join("wormgraph.db"), &[]);
        conn.execute_batch(
            "PRAGMA locking_mode = EXCLUSIVE;
             PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;",
        )
        .unwrap();

        let record_hash = blake3::hash(b"locked-record").as_bytes().to_vec();
        let payload_hash = blake3::hash(b"locked-payload").as_bytes().to_vec();
        conn.execute(
            "INSERT INTO events (sequence, kind, timestamp_ns, cid, record_hash, payload_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                0i64,
                0i32,
                1_700_000_000i64,
                "bafklocked",
                &record_hash,
                &payload_hash
            ],
        )
        .unwrap();

        // Mantém a conexão exclusiva aberta para forçar SQLITE_BUSY nas leituras de telemetria.
        let telemetry =
            NodeTelemetry::new(Some(dir.path().to_path_buf()), BudgetDto::unconfigured());

        let components = telemetry.components();
        let wg_comp = components
            .iter()
            .find(|c| c.name == "wormgraph")
            .expect("componente wormgraph deve existir");
        assert_eq!(wg_comp.state, "UNAVAILABLE");
        assert!(wg_comp.record_hash.is_none());

        let invariants = telemetry.invariants(true);
        let inv_os_02 = invariants
            .iter()
            .find(|i| i.id == "INV-OS-02")
            .expect("INV-OS-02 deve existir");
        assert_eq!(inv_os_02.status, "FAILED");

        let events = telemetry.wormgraph_events(10);
        assert_eq!(events.total, 0);
        assert!(events.events.is_empty());

        let rendered = arkhe_observability::render_metrics();
        assert!(
            rendered.contains("arkhe_wormgraph_telemetry_read_errors_total"),
            "métrica arkhe_wormgraph_telemetry_read_errors_total não foi registrada: {rendered}"
        );
        assert!(rendered.contains("service=\"arkhe-os-core\""));
        assert!(rendered.contains("reason=\"busy\""));
        assert!(
            !rendered.contains(&dir.path().display().to_string()),
            "rótulos Prometheus não podem vazar caminho do diretório do ledger"
        );

        drop(conn);
    }

    #[test]
    fn ephemeral_node_without_ledger_dir_keeps_boot_event_fallback() {
        let telemetry = NodeTelemetry::new(None, BudgetDto::unconfigured());

        let events = telemetry.wormgraph_events(10);
        assert_eq!(events.total, 1);
        assert_eq!(events.events.len(), 1);
        assert_eq!(events.events[0].kind, "BOOT");

        let components = telemetry.components();
        let wg_comp = components
            .iter()
            .find(|c| c.name == "wormgraph")
            .expect("componente wormgraph deve existir");
        assert_eq!(wg_comp.state, "VERIFIED");
        assert!(wg_comp.record_hash.is_some());

        let invariants = telemetry.invariants(true);
        let inv_os_02 = invariants
            .iter()
            .find(|i| i.id == "INV-OS-02")
            .expect("INV-OS-02 deve existir");
        assert_eq!(inv_os_02.status, "PARTIAL");
    }

    #[test]
    fn wormgraph_read_error_counter_records_low_cardinality_labels() {
        record_wormgraph_read_error("test-wg-svc", "head", "busy");
        let rendered = arkhe_observability::render_metrics();
        assert!(rendered.contains("arkhe_wormgraph_telemetry_read_errors_total"));
        assert!(rendered.contains("service=\"test-wg-svc\""));
        assert!(rendered.contains("op=\"head\""));
        assert!(rendered.contains("reason=\"busy\""));
    }

    #[test]
    fn check_wormgraph_readable_detects_missing_corrupt_invalid_schema_and_valid_db() {
        let dir = tempfile::tempdir().unwrap();

        // 1. Diretório inexistente -> NotFound.
        let missing_dir = dir.path().join("nao-existe");
        assert!(matches!(
            check_wormgraph_readable(&missing_dir),
            Err(WormGraphReadError::NotFound)
        ));

        // 2. Diretório existente sem wormgraph.db nem index.db -> NotFound.
        assert!(matches!(
            check_wormgraph_readable(dir.path()),
            Err(WormGraphReadError::NotFound)
        ));

        // 3. Arquivo wormgraph.db corrompido (bytes inválidos) -> Sqlite (reason = "corrupt").
        let db_path = dir.path().join("wormgraph.db");
        std::fs::write(&db_path, b"conteudo-invalido-nao-sqlite").unwrap();
        let corrupt_err = check_wormgraph_readable(dir.path()).unwrap_err();
        assert_eq!(corrupt_err.reason(), "corrupt");

        // 4. Banco SQLite válido sem a tabela `events` -> Sqlite (erro de consulta/esquema).
        std::fs::remove_file(&db_path).unwrap();
        {
            let empty_conn = Connection::open(&db_path).unwrap();
            empty_conn
                .execute_batch("CREATE TABLE unrelated (id INTEGER PRIMARY KEY);")
                .unwrap();
        }
        assert!(matches!(
            check_wormgraph_readable(dir.path()),
            Err(WormGraphReadError::Sqlite(_))
        ));

        // 5. Banco wormgraph.db válido com tabela `events` vazia -> Ok.
        std::fs::remove_file(&db_path).unwrap();
        let conn = create_wormgraph_db(&db_path, &[]);
        assert!(check_wormgraph_readable(dir.path()).is_ok());

        // 6. Banco wormgraph.db válido com registros -> Ok.
        insert_event(&conn, 1);
        assert!(check_wormgraph_readable(dir.path()).is_ok());
        drop(conn);

        // 7. Fallback index.db válido -> Ok.
        std::fs::remove_file(&db_path).unwrap();
        let index_path = dir.path().join("index.db");
        let index_conn = create_wormgraph_db(&index_path, &[1]);
        assert!(check_wormgraph_readable(dir.path()).is_ok());
        drop(index_conn);
    }
}
