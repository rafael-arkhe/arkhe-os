pub mod entry;
pub mod recovery;
pub mod rotation;

pub use entry::WalEntry;
pub use recovery::{
    can_auto_replay_after_crash, compute_ledger_head_digest, reconcile_effect_after_crash, recover,
    recover_with_context, DispatchRequest, EffectIntentRecord, EffectStatus, IdempotencyMode,
    OsSystemState, ReconciliationAction, ReconciliationEntry, RecoveryAuditEvent, RecoveryContext,
    RecoveryError, RecoveryExitChecklist, RecoveryReport, RecoveryRequest, SystemTransitionReceipt,
    WalRecoveryOutcome, AOS_RECOVERY_CONTRACT_VERSION,
};
pub use rotation::WalConfig;

use std::fs::{File, OpenOptions, TryLockError};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};

use crate::index::sqlite::{SqliteIndex, INDEX_SCHEMA_SQL};

/// Nome do banco SQLite embutido utilizado pelo `WriteAheadLog` e `SqliteIndex`.
pub const DB_FILE_NAME: &str = "wormgraph.db";

/// Nome do arquivo de bloqueio exclusivo do sistema operacional para exclusão de escritor único.
pub const WRITER_LOCK_FILE_NAME: &str = "wormgraph.lock";

/// Diretório de backup para segmentos legados `wal.<index>` após migração.
pub const LEGACY_WAL_DIR_NAME: &str = "legacy_wal";

const WAL_SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS wal_entries (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    payload BLOB NOT NULL,
    checksum INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS wal_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    lock_epoch INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS wal_legacy_migrations (
    segment_idx INTEGER PRIMARY KEY,
    content_hash BLOB NOT NULL
);
";

/// Timeout limitado para operações de escrita SQLite após aquisição do lockfile do SO.
const WRITER_BUSY_TIMEOUT: Duration = Duration::from_millis(250);

pub struct WriteAheadLog {
    config: WalConfig,
    db_path: PathBuf,
    conn: Arc<Mutex<Connection>>,
    _writer_lock: File,
}

impl WriteAheadLog {
    pub fn open(config: WalConfig) -> io::Result<Self> {
        std::fs::create_dir_all(&config.dir)?;

        // Exclusão imediata de escritor único via bloqueio consultivo exclusivo do SO,
        // liberando o SQLite para operar em modo WAL com leitores concorrentes.
        let lock_path = config.dir.join(WRITER_LOCK_FILE_NAME);
        let writer_lock = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)?;
        writer_lock.try_lock().map_err(|err| match err {
            TryLockError::WouldBlock => io::Error::new(
                io::ErrorKind::WouldBlock,
                format!(
                    "bloqueio exclusivo de escritor ativo em '{}'",
                    lock_path.display()
                ),
            ),
            TryLockError::Error(io_err) => io_err,
        })?;

        let db_path = config.dir.join(DB_FILE_NAME);
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let mut conn = Connection::open_with_flags(&db_path, flags).map_err(sqlite_to_io_err)?;

        conn.busy_timeout(WRITER_BUSY_TIMEOUT)
            .map_err(sqlite_to_io_err)?;

        let autocheckpoint = config.wal_autocheckpoint_pages();
        let pragmas = format!(
            "PRAGMA locking_mode = NORMAL;
             PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA wal_autocheckpoint = {autocheckpoint};"
        );
        conn.execute_batch(&pragmas).map_err(sqlite_to_io_err)?;

        // Inicializa o esquema e registra a época do escritor sob o lockfile já retido.
        {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sqlite_to_io_err)?;
            tx.execute_batch(WAL_SCHEMA_SQL).map_err(sqlite_to_io_err)?;
            tx.execute_batch(INDEX_SCHEMA_SQL)
                .map_err(sqlite_to_io_err)?;
            tx.execute(
                "INSERT INTO wal_meta (id, lock_epoch) VALUES (1, 1)
                 ON CONFLICT(id) DO UPDATE SET lock_epoch = lock_epoch + 1",
                [],
            )
            .map_err(sqlite_to_io_err)?;
            tx.commit().map_err(sqlite_to_io_err)?;
        }

        let mut wal = Self {
            config,
            db_path,
            conn: Arc::new(Mutex::new(conn)),
            _writer_lock: writer_lock,
        };

        wal.migrate_legacy_segments()?;

        Ok(wal)
    }

    /// Abre o WAL SQLite e recupera todas as entradas válidas em uma única chamada.
    pub fn open_and_recover(config: WalConfig) -> io::Result<(Self, Vec<Vec<u8>>)> {
        let mut wal = Self::open(config)?;
        let recovered = wal.recover()?;
        Ok((wal, recovered))
    }

    /// Retorna o caminho do arquivo SQLite subjacente (`<dir>/wormgraph.db`).
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Retorna um `SqliteIndex` respaldado pela mesma conexão SQLite exclusiva.
    pub fn index(&self) -> SqliteIndex {
        SqliteIndex::from_shared_connection(Arc::clone(&self.conn))
            .expect("esquema events já inicializado na abertura do WriteAheadLog")
    }

    fn discover_legacy_segments(&self) -> io::Result<Vec<usize>> {
        let mut indices = Vec::new();
        for entry in std::fs::read_dir(&self.config.dir)? {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                continue;
            };
            let Some(suffix) = name.strip_prefix("wal.") else {
                continue;
            };
            if let Ok(index) = suffix.parse::<usize>() {
                if index.to_string() == suffix {
                    indices.push(index);
                }
            }
        }
        indices.sort_unstable();
        Ok(indices)
    }

    fn migrate_legacy_segments(&mut self) -> io::Result<()> {
        let indices = self.discover_legacy_segments()?;
        if indices.is_empty() {
            return Ok(());
        }

        // Lê e valida todos os segmentos legados antes de iniciar a importação transacional.
        struct RecoveredLegacySegment {
            idx: usize,
            segment_idx: i64,
            path: PathBuf,
            payloads: Vec<Vec<u8>>,
            content_hash: [u8; 32],
        }

        let mut segments = Vec::with_capacity(indices.len());
        for idx in indices {
            let segment_idx = i64::try_from(idx).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("índice de segmento WAL legado fora do intervalo i64: wal.{idx}"),
                )
            })?;
            let path = self.config.dir.join(format!("wal.{idx}"));
            let outcome = recovery::recover(&path)?;
            if matches!(
                outcome.report.resulting_state,
                OsSystemState::Halted | OsSystemState::Containment
            ) || !outcome.report.exit_checklist.ledger_integrity_verified
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "falha fail-closed na recuperação do segmento WAL legado wal.{idx}: estado {:?} (eventos={})",
                        outcome.report.resulting_state,
                        outcome.report.audit_events.len()
                    ),
                ));
            }
            let segment_payloads = outcome.payloads;
            let content_hash = compute_legacy_segment_hash(&segment_payloads);
            segments.push(RecoveredLegacySegment {
                idx,
                segment_idx,
                path,
                payloads: segment_payloads,
                content_hash,
            });
        }

        // Importa e registra cada segmento legado de forma idempotente em uma única transação atômica.
        {
            let mut conn = self
                .conn
                .lock()
                .map_err(|_| io::Error::other("mutex da conexão SQLite envenenado"))?;
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(sqlite_to_io_err)?;
            {
                let mut select_migration = tx
                    .prepare(
                        "SELECT content_hash FROM wal_legacy_migrations WHERE segment_idx = ?1",
                    )
                    .map_err(sqlite_to_io_err)?;
                let mut insert_entry = tx
                    .prepare("INSERT INTO wal_entries (payload, checksum) VALUES (?1, ?2)")
                    .map_err(sqlite_to_io_err)?;
                let mut insert_migration = tx
                    .prepare(
                        "INSERT INTO wal_legacy_migrations (segment_idx, content_hash) VALUES (?1, ?2)",
                    )
                    .map_err(sqlite_to_io_err)?;

                for segment in &segments {
                    let existing_hash: Option<Vec<u8>> = select_migration
                        .query_row(params![segment.segment_idx], |row| row.get(0))
                        .optional()
                        .map_err(sqlite_to_io_err)?;

                    if let Some(stored_hash) = existing_hash {
                        if stored_hash.as_slice() != segment.content_hash.as_slice() {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!(
                                    "hash divergente para segmento WAL legado wal.{} já migrado",
                                    segment.idx
                                ),
                            ));
                        }
                        continue;
                    }

                    for payload in &segment.payloads {
                        let checksum = i64::from(WalEntry::compute_checksum(payload));
                        insert_entry
                            .execute(params![payload.as_slice(), checksum])
                            .map_err(sqlite_to_io_err)?;
                    }

                    insert_migration
                        .execute(params![
                            segment.segment_idx,
                            segment.content_hash.as_slice()
                        ])
                        .map_err(sqlite_to_io_err)?;
                }
            }
            tx.commit().map_err(sqlite_to_io_err)?;
        }

        // Move todos os segmentos legados descobertos para a pasta de backup `legacy_wal/`,
        // incluindo segmentos já comprometidos em uma tentativa anterior interrompida.
        let backup_dir = self.config.dir.join(LEGACY_WAL_DIR_NAME);
        std::fs::create_dir_all(&backup_dir)?;
        for segment in &segments {
            let dst_path = backup_dir.join(format!("wal.{}", segment.idx));
            std::fs::rename(&segment.path, &dst_path)?;
        }

        #[cfg(unix)]
        {
            std::fs::File::open(&backup_dir)?.sync_all()?;
            std::fs::File::open(&self.config.dir)?.sync_all()?;
        }

        Ok(())
    }

    pub fn append(&mut self, payload: &[u8]) -> io::Result<()> {
        let checksum = i64::from(WalEntry::compute_checksum(payload));
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| io::Error::other("mutex da conexão SQLite envenenado"))?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_to_io_err)?;
        tx.execute(
            "INSERT INTO wal_entries (payload, checksum) VALUES (?1, ?2)",
            params![payload, checksum],
        )
        .map_err(sqlite_to_io_err)?;
        tx.commit().map_err(sqlite_to_io_err)?;
        Ok(())
    }

    pub fn recover(&mut self) -> io::Result<Vec<Vec<u8>>> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| io::Error::other("mutex da conexão SQLite envenenado"))?;
        let mut stmt = conn
            .prepare("SELECT payload, checksum FROM wal_entries ORDER BY seq ASC")
            .map_err(sqlite_to_io_err)?;
        let rows = stmt
            .query_map([], |row| {
                let payload: Vec<u8> = row.get(0)?;
                let checksum: i64 = row.get(1)?;
                Ok((payload, checksum))
            })
            .map_err(sqlite_to_io_err)?;

        let mut valid_payloads = Vec::new();
        for row in rows {
            let (payload, checksum_raw) = row.map_err(sqlite_to_io_err)?;
            let checksum = u32::try_from(checksum_raw).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "checksum WAL fora do intervalo u32",
                )
            })?;
            let entry = WalEntry { payload, checksum };
            if !entry.verify() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "WAL checksum mismatch",
                ));
            }
            valid_payloads.push(entry.payload);
        }
        Ok(valid_payloads)
    }

    /// Recupera até `limit` entradas WAL válidas com `seq > after_seq` em ordem crescente,
    /// retornando `(last_seq, payloads)` para permitir replay em fluxo com RAM constante.
    pub fn recover_chunk(
        &mut self,
        after_seq: i64,
        limit: usize,
    ) -> io::Result<(i64, Vec<Vec<u8>>)> {
        if limit == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "limit deve ser maior que zero",
            ));
        }
        let limit_sql = i64::try_from(limit).unwrap_or(i64::MAX);
        let conn = self
            .conn
            .lock()
            .map_err(|_| io::Error::other("mutex da conexão SQLite envenenado"))?;
        let mut stmt = conn
            .prepare_cached(
                "SELECT seq, payload, checksum
                 FROM wal_entries
                 WHERE seq > ?1
                 ORDER BY seq ASC
                 LIMIT ?2",
            )
            .map_err(sqlite_to_io_err)?;
        let rows = stmt
            .query_map(params![after_seq, limit_sql], |row| {
                let seq: i64 = row.get(0)?;
                let payload: Vec<u8> = row.get(1)?;
                let checksum: i64 = row.get(2)?;
                Ok((seq, payload, checksum))
            })
            .map_err(sqlite_to_io_err)?;

        let mut last_seq = after_seq;
        let mut valid_payloads = Vec::with_capacity(limit.min(4096));
        for row in rows {
            let (seq, payload, checksum_raw) = row.map_err(sqlite_to_io_err)?;
            let checksum = u32::try_from(checksum_raw).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "checksum WAL fora do intervalo u32",
                )
            })?;
            let entry = WalEntry { payload, checksum };
            if !entry.verify() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "WAL checksum mismatch",
                ));
            }
            last_seq = seq;
            valid_payloads.push(entry.payload);
        }
        Ok((last_seq, valid_payloads))
    }
}

fn compute_legacy_segment_hash(payloads: &[Vec<u8>]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&(payloads.len() as u64).to_le_bytes());
    for payload in payloads {
        hasher.update(&(payload.len() as u64).to_le_bytes());
        hasher.update(payload);
    }
    *hasher.finalize().as_bytes()
}

fn sqlite_to_io_err(err: rusqlite::Error) -> io::Error {
    match &err {
        rusqlite::Error::SqliteFailure(ffi_err, _)
            if matches!(
                ffi_err.code,
                rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked
            ) =>
        {
            io::Error::new(io::ErrorKind::WouldBlock, err)
        }
        _ => io::Error::other(err),
    }
}
