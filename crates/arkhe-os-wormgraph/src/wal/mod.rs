pub mod entry;
pub mod recovery;
pub mod rotation;

pub use entry::WalEntry;
pub use recovery::{
    can_auto_replay_after_crash, compute_ledger_head_digest, reconcile_effect_after_crash, recover,
    recover_with_context, recovery_report_signing_digest, sign_recovery_report_pqc,
    verify_legacy_recovery_report_with_policy, verify_recovery_report_pqc, DispatchRequest,
    EffectIntentRecord, EffectStatus, IdempotencyMode, OsSystemState, PqcSignedRecoveryArtifact,
    ReconciliationAction, ReconciliationEntry, RecoveryAuditEvent, RecoveryContext, RecoveryError,
    RecoveryExitChecklist, RecoveryReport, RecoveryRequest, SystemTransitionReceipt,
    WalRecoveryOutcome, AOS_RECOVERY_CONTRACT_VERSION, AOS_RECOVERY_PQC_FIPS204_CONTEXT,
};
pub use rotation::WalConfig;

use std::fmt;
use std::fs::{File, OpenOptions, TryLockError};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};

use crate::index::sqlite::{SqliteIndex, INDEX_SCHEMA_SQL};
use crate::record::{
    DurableIntentConfirmation, EffectChainSummary, EffectIntentRecord as LedgerEffectIntentRecord,
    EffectLedgerError, EffectLedgerPort, EffectState, EffectTransitionRecord,
    IdempotencyMode as LedgerIdempotencyMode, IdempotencyRecordSnapshot, SignedOutcomeReport,
};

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
CREATE TABLE IF NOT EXISTS effect_intents (
    effect_id TEXT PRIMARY KEY,
    message_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL,
    idempotency_mode TEXT NOT NULL,
    sequence_no INTEGER NOT NULL CHECK (sequence_no = 1),
    state TEXT NOT NULL CHECK (state = 'INTENT_DURABLE'),
    arguments_digest TEXT NOT NULL,
    policy_version TEXT NOT NULL,
    executor_identity TEXT NOT NULL,
    actor_id TEXT NOT NULL,
    timestamp_monotonic_ns INTEGER NOT NULL,
    record_digest BLOB NOT NULL UNIQUE
);
CREATE INDEX IF NOT EXISTS idx_effect_intents_idempotency_key
    ON effect_intents (idempotency_key);
CREATE TABLE IF NOT EXISTS effect_transitions (
    effect_id TEXT NOT NULL,
    sequence_no INTEGER NOT NULL CHECK (sequence_no >= 2),
    from_state TEXT NOT NULL,
    to_state TEXT NOT NULL,
    previous_record_digest BLOB NOT NULL,
    record_digest BLOB NOT NULL UNIQUE,
    actor_id TEXT NOT NULL,
    evidence_digest BLOB NOT NULL,
    timestamp_monotonic_ns INTEGER NOT NULL,
    PRIMARY KEY (effect_id, sequence_no),
    FOREIGN KEY (effect_id) REFERENCES effect_intents(effect_id)
);
CREATE TABLE IF NOT EXISTS effect_outcomes (
    effect_id TEXT PRIMARY KEY,
    effect_record_digest BLOB NOT NULL,
    executor_identity TEXT NOT NULL,
    verifier_identity TEXT NOT NULL,
    verifier_public_key BLOB NOT NULL,
    verifier_signature BLOB NOT NULL,
    reported_state TEXT NOT NULL,
    evidence_digest BLOB NOT NULL,
    output_digest TEXT,
    output_bytes BLOB,
    timestamp_monotonic_ns INTEGER NOT NULL,
    FOREIGN KEY (effect_id) REFERENCES effect_intents(effect_id)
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

/// Ledger *append-only* durável de efeitos (`AOS-EFFECT-001`) apoiado no `WriteAheadLog`
/// SQLite/WAL (`PRAGMA synchronous = FULL` + bloqueio exclusivo de escritor).
pub struct WormgraphEffectLedger {
    wal: WriteAheadLog,
}

impl fmt::Debug for WormgraphEffectLedger {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WormgraphEffectLedger")
            .field("db_path", &self.wal.db_path)
            .finish()
    }
}

impl WormgraphEffectLedger {
    /// Abre (ou cria) um `WormgraphEffectLedger` durável no diretório configurado.
    pub fn open(config: WalConfig) -> io::Result<Self> {
        let wal = WriteAheadLog::open(config)?;
        Ok(Self { wal })
    }

    /// Constrói um `WormgraphEffectLedger` sobre um `WriteAheadLog` já aberto.
    #[must_use]
    pub fn from_wal(wal: WriteAheadLog) -> Self {
        Self { wal }
    }

    /// Retorna o caminho do banco SQLite WAL subjacente (`<dir>/wormgraph.db`).
    #[must_use]
    pub fn db_path(&self) -> &Path {
        self.wal.db_path()
    }

    fn load_intent_in_conn(
        conn: &Connection,
        effect_id: &str,
    ) -> Result<Option<LedgerEffectIntentRecord>, EffectLedgerError> {
        let row = conn
            .query_row(
                "SELECT effect_id, message_id, idempotency_key, idempotency_mode, sequence_no,
                        state, arguments_digest, policy_version, executor_identity, actor_id,
                        timestamp_monotonic_ns, record_digest
                 FROM effect_intents
                 WHERE effect_id = ?1",
                params![effect_id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, String>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, String>(7)?,
                        row.get::<_, String>(8)?,
                        row.get::<_, String>(9)?,
                        row.get::<_, i64>(10)?,
                        row.get::<_, Vec<u8>>(11)?,
                    ))
                },
            )
            .optional()
            .map_err(sqlite_to_ledger_err)?;

        let Some((
            effect_id,
            message_id,
            idempotency_key,
            idempotency_mode_raw,
            sequence_no_raw,
            state_raw,
            arguments_digest,
            policy_version,
            executor_identity,
            actor_id,
            ts_raw,
            digest_vec,
        )) = row
        else {
            return Ok(None);
        };

        let sequence_no =
            u64::try_from(sequence_no_raw).map_err(|_| EffectLedgerError::HashChainTampered {
                effect_id: effect_id.clone(),
                sequence_no: 1,
                detail: "sequence_no negativo no registro de intenção".to_string(),
            })?;
        let timestamp_monotonic_ns =
            u64::try_from(ts_raw).map_err(|_| EffectLedgerError::HashChainTampered {
                effect_id: effect_id.clone(),
                sequence_no,
                detail: "timestamp_monotonic_ns negativo no registro de intenção".to_string(),
            })?;
        let record_digest = bytes_to_digest32(&digest_vec, &effect_id, sequence_no)?;

        Ok(Some(LedgerEffectIntentRecord {
            effect_id,
            message_id,
            idempotency_key,
            idempotency_mode: LedgerIdempotencyMode::from_canonical_str(&idempotency_mode_raw)?,
            sequence_no,
            state: EffectState::from_canonical_str(&state_raw)?,
            arguments_digest,
            policy_version,
            executor_identity,
            actor_id,
            timestamp_monotonic_ns,
            record_digest,
        }))
    }

    fn load_transitions_in_conn(
        conn: &Connection,
        effect_id: &str,
    ) -> Result<Vec<EffectTransitionRecord>, EffectLedgerError> {
        let mut stmt = conn
            .prepare(
                "SELECT effect_id, sequence_no, from_state, to_state, previous_record_digest,
                        record_digest, actor_id, evidence_digest, timestamp_monotonic_ns
                 FROM effect_transitions
                 WHERE effect_id = ?1
                 ORDER BY sequence_no ASC",
            )
            .map_err(sqlite_to_ledger_err)?;

        let rows = stmt
            .query_map(params![effect_id], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, Vec<u8>>(4)?,
                    row.get::<_, Vec<u8>>(5)?,
                    row.get::<_, String>(6)?,
                    row.get::<_, Vec<u8>>(7)?,
                    row.get::<_, i64>(8)?,
                ))
            })
            .map_err(sqlite_to_ledger_err)?;

        let mut transitions = Vec::new();
        for row in rows {
            let (eff_id, seq_raw, from_raw, to_raw, prev_vec, rec_vec, actor_id, ev_vec, ts_raw) =
                row.map_err(sqlite_to_ledger_err)?;
            let sequence_no =
                u64::try_from(seq_raw).map_err(|_| EffectLedgerError::HashChainTampered {
                    effect_id: eff_id.clone(),
                    sequence_no: 0,
                    detail: "sequence_no negativo em effect_transitions".to_string(),
                })?;
            let timestamp_monotonic_ns =
                u64::try_from(ts_raw).map_err(|_| EffectLedgerError::HashChainTampered {
                    effect_id: eff_id.clone(),
                    sequence_no,
                    detail: "timestamp_monotonic_ns negativo em effect_transitions".to_string(),
                })?;
            transitions.push(EffectTransitionRecord {
                effect_id: eff_id.clone(),
                sequence_no,
                from_state: EffectState::from_canonical_str(&from_raw)?,
                to_state: EffectState::from_canonical_str(&to_raw)?,
                previous_record_digest: bytes_to_digest32(&prev_vec, &eff_id, sequence_no)?,
                record_digest: bytes_to_digest32(&rec_vec, &eff_id, sequence_no)?,
                actor_id,
                evidence_digest: bytes_to_digest32(&ev_vec, &eff_id, sequence_no)?,
                timestamp_monotonic_ns,
            });
        }
        Ok(transitions)
    }

    fn verify_chain_slices(
        intent: &LedgerEffectIntentRecord,
        transitions: &[EffectTransitionRecord],
    ) -> Result<EffectChainSummary, EffectLedgerError> {
        intent.validate()?;
        let mut expected_seq = 1u64;
        let mut current_state = intent.state;
        let mut prev_digest = intent.record_digest;

        for tr in transitions {
            expected_seq = expected_seq.checked_add(1).ok_or_else(|| {
                EffectLedgerError::HashChainTampered {
                    effect_id: intent.effect_id.clone(),
                    sequence_no: tr.sequence_no,
                    detail: "estouro de sequence_no na cadeia de transições".to_string(),
                }
            })?;

            if tr.effect_id != intent.effect_id {
                return Err(EffectLedgerError::HashChainTampered {
                    effect_id: intent.effect_id.clone(),
                    sequence_no: tr.sequence_no,
                    detail: format!("effect_id divergente na transição: '{}'", tr.effect_id),
                });
            }
            if tr.sequence_no != expected_seq {
                return Err(EffectLedgerError::HashChainTampered {
                    effect_id: intent.effect_id.clone(),
                    sequence_no: tr.sequence_no,
                    detail: format!(
                        "lacuna ou reordenação de sequence_no (esperado {expected_seq}, encontrado {})",
                        tr.sequence_no
                    ),
                });
            }
            if tr.from_state != current_state {
                return Err(EffectLedgerError::HashChainTampered {
                    effect_id: intent.effect_id.clone(),
                    sequence_no: tr.sequence_no,
                    detail: format!(
                        "from_state ({:?}) diverge do estado anterior ({:?})",
                        tr.from_state, current_state
                    ),
                });
            }
            if tr.previous_record_digest != prev_digest {
                return Err(EffectLedgerError::HashChainTampered {
                    effect_id: intent.effect_id.clone(),
                    sequence_no: tr.sequence_no,
                    detail: "previous_record_digest diverge do digest do registro anterior"
                        .to_string(),
                });
            }
            tr.validate_structure()?;

            current_state = tr.to_state;
            prev_digest = tr.record_digest;
        }

        Ok(EffectChainSummary {
            effect_id: intent.effect_id.clone(),
            current_state,
            head_sequence_no: expected_seq,
            head_record_digest: prev_digest,
            transition_count: transitions.len(),
        })
    }
}

impl EffectLedgerPort for WormgraphEffectLedger {
    fn persist_intent_durable(
        &self,
        intent: &LedgerEffectIntentRecord,
    ) -> Result<DurableIntentConfirmation, EffectLedgerError> {
        intent.validate()?;
        let wal_payload =
            serde_json::to_vec(intent).map_err(|e| EffectLedgerError::StorageFailure {
                detail: format!("falha ao serializar EffectIntentRecord: {e}"),
            })?;
        let checksum = i64::from(WalEntry::compute_checksum(&wal_payload));

        let mut conn = self
            .wal
            .conn
            .lock()
            .map_err(|_| EffectLedgerError::StorageFailure {
                detail: "mutex da conexão SQLite envenenado".to_string(),
            })?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_to_ledger_err)?;

        // Verifica conflito de idempotência na gravação de intenção (mesma chave com argumentos distintos).
        let existing_args: Option<String> = tx
            .query_row(
                "SELECT arguments_digest FROM effect_intents WHERE idempotency_key = ?1 LIMIT 1",
                params![intent.idempotency_key],
                |row| row.get(0),
            )
            .optional()
            .map_err(sqlite_to_ledger_err)?;
        if let Some(expected_digest) = existing_args {
            if expected_digest != intent.arguments_digest {
                return Err(EffectLedgerError::IdempotencyConflict {
                    idempotency_key: intent.idempotency_key.clone(),
                    expected_digest,
                    actual_digest: intent.arguments_digest.clone(),
                });
            }
        }

        let seq_sql =
            i64::try_from(intent.sequence_no).map_err(|_| EffectLedgerError::InvalidSchema {
                detail: "sequence_no fora do intervalo i64".to_string(),
            })?;
        let ts_sql = i64::try_from(intent.timestamp_monotonic_ns).map_err(|_| {
            EffectLedgerError::InvalidSchema {
                detail: "timestamp_monotonic_ns fora do intervalo i64".to_string(),
            }
        })?;

        tx.execute(
            "INSERT INTO effect_intents (
                effect_id, message_id, idempotency_key, idempotency_mode, sequence_no,
                state, arguments_digest, policy_version, executor_identity, actor_id,
                timestamp_monotonic_ns, record_digest
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                intent.effect_id,
                intent.message_id,
                intent.idempotency_key,
                intent.idempotency_mode.as_str(),
                seq_sql,
                intent.state.as_str(),
                intent.arguments_digest,
                intent.policy_version,
                intent.executor_identity,
                intent.actor_id,
                ts_sql,
                intent.record_digest.as_slice(),
            ],
        )
        .map_err(sqlite_to_ledger_err)?;

        tx.execute(
            "INSERT INTO wal_entries (payload, checksum) VALUES (?1, ?2)",
            params![wal_payload.as_slice(), checksum],
        )
        .map_err(sqlite_to_ledger_err)?;

        // Commit com PRAGMA synchronous = FULL garante fsync antes do retorno.
        tx.commit().map_err(sqlite_to_ledger_err)?;

        Ok(DurableIntentConfirmation {
            effect_id: intent.effect_id.clone(),
            record_digest: intent.record_digest,
            fsync_confirmed: true,
        })
    }

    fn append_transition(
        &self,
        transition: &EffectTransitionRecord,
    ) -> Result<[u8; 32], EffectLedgerError> {
        transition.validate_structure()?;

        // AOS-I10 / AOS-FX-040: COMPLETED só pode ser gravado via commit_verified_outcome.
        if transition.to_state == EffectState::Completed {
            return Err(EffectLedgerError::ForbiddenTransition {
                effect_id: transition.effect_id.clone(),
                from: transition.from_state,
                to: transition.to_state,
                detail: "transição para COMPLETED exige commit_verified_outcome com OutcomeReport independente (AOS-I10 / AOS-FX-040)".to_string(),
            });
        }

        let wal_payload =
            serde_json::to_vec(transition).map_err(|e| EffectLedgerError::StorageFailure {
                detail: format!("falha ao serializar EffectTransitionRecord: {e}"),
            })?;
        let checksum = i64::from(WalEntry::compute_checksum(&wal_payload));

        let mut conn = self
            .wal
            .conn
            .lock()
            .map_err(|_| EffectLedgerError::StorageFailure {
                detail: "mutex da conexão SQLite envenenado".to_string(),
            })?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_to_ledger_err)?;

        let Some(intent) = Self::load_intent_in_conn(&tx, &transition.effect_id)? else {
            return Err(EffectLedgerError::IntentNotDurable {
                effect_id: transition.effect_id.clone(),
                detail: "EffectIntentRecord ausente no ledger em disco".to_string(),
            });
        };
        let existing_transitions = Self::load_transitions_in_conn(&tx, &transition.effect_id)?;
        let summary = Self::verify_chain_slices(&intent, &existing_transitions)?;

        let expected_seq = summary.head_sequence_no + 1;
        if transition.sequence_no != expected_seq {
            return Err(EffectLedgerError::NonMonotonicSequence {
                effect_id: transition.effect_id.clone(),
                expected: expected_seq,
                received: transition.sequence_no,
            });
        }
        if transition.from_state != summary.current_state {
            return Err(EffectLedgerError::ForbiddenTransition {
                effect_id: transition.effect_id.clone(),
                from: transition.from_state,
                to: transition.to_state,
                detail: format!(
                    "estado atual no ledger é {:?}, divergindo de from_state {:?}",
                    summary.current_state, transition.from_state
                ),
            });
        }
        if transition.previous_record_digest != summary.head_record_digest {
            return Err(EffectLedgerError::HashChainTampered {
                effect_id: transition.effect_id.clone(),
                sequence_no: transition.sequence_no,
                detail: "previous_record_digest não corresponde ao head atual no ledger"
                    .to_string(),
            });
        }

        let seq_sql = i64::try_from(transition.sequence_no).map_err(|_| {
            EffectLedgerError::InvalidSchema {
                detail: "sequence_no fora do intervalo i64".to_string(),
            }
        })?;
        let ts_sql = i64::try_from(transition.timestamp_monotonic_ns).map_err(|_| {
            EffectLedgerError::InvalidSchema {
                detail: "timestamp_monotonic_ns fora do intervalo i64".to_string(),
            }
        })?;

        tx.execute(
            "INSERT INTO effect_transitions (
                effect_id, sequence_no, from_state, to_state, previous_record_digest,
                record_digest, actor_id, evidence_digest, timestamp_monotonic_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                transition.effect_id,
                seq_sql,
                transition.from_state.as_str(),
                transition.to_state.as_str(),
                transition.previous_record_digest.as_slice(),
                transition.record_digest.as_slice(),
                transition.actor_id,
                transition.evidence_digest.as_slice(),
                ts_sql,
            ],
        )
        .map_err(sqlite_to_ledger_err)?;

        tx.execute(
            "INSERT INTO wal_entries (payload, checksum) VALUES (?1, ?2)",
            params![wal_payload.as_slice(), checksum],
        )
        .map_err(sqlite_to_ledger_err)?;

        tx.commit().map_err(sqlite_to_ledger_err)?;
        Ok(transition.record_digest)
    }

    fn commit_verified_outcome(
        &self,
        report: &SignedOutcomeReport,
        actor_id: &str,
    ) -> Result<EffectTransitionRecord, EffectLedgerError> {
        // EFF-G0-03 / AOS-I10 / AOS-FX-040: valida separação ATK-M06 != ATK-M08 e Ed25519.
        report.verify_independent_attestation()?;

        let mut conn = self
            .wal
            .conn
            .lock()
            .map_err(|_| EffectLedgerError::StorageFailure {
                detail: "mutex da conexão SQLite envenenado".to_string(),
            })?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_to_ledger_err)?;

        let Some(intent) = Self::load_intent_in_conn(&tx, &report.effect_id)? else {
            return Err(EffectLedgerError::IntentNotDurable {
                effect_id: report.effect_id.clone(),
                detail: "EffectIntentRecord ausente ao registrar OutcomeReport".to_string(),
            });
        };
        if intent.executor_identity != report.executor_identity {
            return Err(EffectLedgerError::InvalidSchema {
                detail: format!(
                    "OutcomeReport.executor_identity ('{}') diverge do intent ('{}')",
                    report.executor_identity, intent.executor_identity
                ),
            });
        }

        let existing_transitions = Self::load_transitions_in_conn(&tx, &report.effect_id)?;
        let summary = Self::verify_chain_slices(&intent, &existing_transitions)?;

        // AOS-I10 / AOS-FX-040: exige OUTCOME_PENDING ou UNCONFIRMED (bloqueia ACKNOWLEDGED -> COMPLETED).
        if !matches!(
            summary.current_state,
            EffectState::OutcomePending | EffectState::Unconfirmed
        ) {
            return Err(EffectLedgerError::ForbiddenTransition {
                effect_id: report.effect_id.clone(),
                from: summary.current_state,
                to: report.reported_state,
                detail: "OutcomeReport exige estado atual OUTCOME_PENDING ou UNCONFIRMED (ACKNOWLEDGED -> COMPLETED é proibido — AOS-I10 / AOS-FX-040)".to_string(),
            });
        }

        if report.effect_record_digest != summary.head_record_digest {
            return Err(EffectLedgerError::HashChainTampered {
                effect_id: report.effect_id.clone(),
                sequence_no: summary.head_sequence_no,
                detail: "OutcomeReport.effect_record_digest diverge do head atual da cadeia"
                    .to_string(),
            });
        }

        let transition = EffectTransitionRecord::new(
            &report.effect_id,
            summary.head_sequence_no + 1,
            summary.current_state,
            report.reported_state,
            summary.head_record_digest,
            actor_id,
            report.evidence_digest,
            report.timestamp_monotonic_ns,
        )?;

        let wal_payload = serde_json::to_vec(&(&transition, report)).map_err(|e| {
            EffectLedgerError::StorageFailure {
                detail: format!("falha ao serializar transição + OutcomeReport: {e}"),
            }
        })?;
        let checksum = i64::from(WalEntry::compute_checksum(&wal_payload));

        let seq_sql = i64::try_from(transition.sequence_no).map_err(|_| {
            EffectLedgerError::InvalidSchema {
                detail: "sequence_no fora do intervalo i64".to_string(),
            }
        })?;
        let ts_sql = i64::try_from(transition.timestamp_monotonic_ns).map_err(|_| {
            EffectLedgerError::InvalidSchema {
                detail: "timestamp_monotonic_ns fora do intervalo i64".to_string(),
            }
        })?;

        tx.execute(
            "INSERT INTO effect_transitions (
                effect_id, sequence_no, from_state, to_state, previous_record_digest,
                record_digest, actor_id, evidence_digest, timestamp_monotonic_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                transition.effect_id,
                seq_sql,
                transition.from_state.as_str(),
                transition.to_state.as_str(),
                transition.previous_record_digest.as_slice(),
                transition.record_digest.as_slice(),
                transition.actor_id,
                transition.evidence_digest.as_slice(),
                ts_sql,
            ],
        )
        .map_err(sqlite_to_ledger_err)?;

        tx.execute(
            "INSERT INTO effect_outcomes (
                effect_id, effect_record_digest, executor_identity, verifier_identity,
                verifier_public_key, verifier_signature, reported_state, evidence_digest,
                output_digest, output_bytes, timestamp_monotonic_ns
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL, ?10)",
            params![
                report.effect_id,
                report.effect_record_digest.as_slice(),
                report.executor_identity,
                report.verifier_identity,
                report.verifier_public_key.as_slice(),
                report.verifier_signature.as_slice(),
                report.reported_state.as_str(),
                report.evidence_digest.as_slice(),
                report.output_digest,
                ts_sql,
            ],
        )
        .map_err(sqlite_to_ledger_err)?;

        tx.execute(
            "INSERT INTO wal_entries (payload, checksum) VALUES (?1, ?2)",
            params![wal_payload.as_slice(), checksum],
        )
        .map_err(sqlite_to_ledger_err)?;

        tx.commit().map_err(sqlite_to_ledger_err)?;
        Ok(transition)
    }

    fn is_intent_durable(&self, effect_id: &str) -> Result<bool, EffectLedgerError> {
        let conn = self
            .wal
            .conn
            .lock()
            .map_err(|_| EffectLedgerError::StorageFailure {
                detail: "mutex da conexão SQLite envenenado".to_string(),
            })?;
        let Some(intent) = Self::load_intent_in_conn(&conn, effect_id)? else {
            return Ok(false);
        };
        intent.validate()?;
        Ok(intent.state == EffectState::IntentDurable)
    }

    fn lookup_idempotency(
        &self,
        idempotency_key: &str,
    ) -> Result<Option<IdempotencyRecordSnapshot>, EffectLedgerError> {
        let conn = self
            .wal
            .conn
            .lock()
            .map_err(|_| EffectLedgerError::StorageFailure {
                detail: "mutex da conexão SQLite envenenado".to_string(),
            })?;
        let mut stmt = conn
            .prepare(
                "SELECT effect_id FROM effect_intents
                 WHERE idempotency_key = ?1
                 ORDER BY rowid DESC",
            )
            .map_err(sqlite_to_ledger_err)?;
        let effect_ids: Vec<String> = stmt
            .query_map(params![idempotency_key], |row| row.get(0))
            .map_err(sqlite_to_ledger_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(sqlite_to_ledger_err)?;

        if effect_ids.is_empty() {
            return Ok(None);
        }

        let mut latest_snapshot: Option<IdempotencyRecordSnapshot> = None;
        for eff_id in effect_ids {
            let Some(intent) = Self::load_intent_in_conn(&conn, &eff_id)? else {
                continue;
            };
            let transitions = Self::load_transitions_in_conn(&conn, &eff_id)?;
            let summary = Self::verify_chain_slices(&intent, &transitions)?;
            let outcome_row: Option<(Option<String>, Option<Vec<u8>>)> = conn
                .query_row(
                    "SELECT output_digest, output_bytes FROM effect_outcomes WHERE effect_id = ?1",
                    params![eff_id],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()
                .map_err(sqlite_to_ledger_err)?;
            let (output_digest, output_bytes) = outcome_row.unwrap_or((None, None));
            let snapshot = IdempotencyRecordSnapshot {
                effect_id: intent.effect_id,
                idempotency_key: intent.idempotency_key,
                arguments_digest: intent.arguments_digest,
                current_state: summary.current_state,
                head_sequence_no: summary.head_sequence_no,
                head_record_digest: summary.head_record_digest,
                output_digest,
                output_bytes,
            };
            if snapshot.current_state == EffectState::Completed {
                return Ok(Some(snapshot));
            }
            if latest_snapshot.is_none() {
                latest_snapshot = Some(snapshot);
            }
        }

        Ok(latest_snapshot)
    }

    fn store_completed_output(
        &self,
        effect_id: &str,
        output_digest: &str,
        output_bytes: &[u8],
    ) -> Result<(), EffectLedgerError> {
        let mut conn = self
            .wal
            .conn
            .lock()
            .map_err(|_| EffectLedgerError::StorageFailure {
                detail: "mutex da conexão SQLite envenenado".to_string(),
            })?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(sqlite_to_ledger_err)?;
        let updated = tx
            .execute(
                "UPDATE effect_outcomes
                 SET output_digest = ?2, output_bytes = ?3
                 WHERE effect_id = ?1 AND reported_state = 'COMPLETED'",
                params![effect_id, output_digest, output_bytes],
            )
            .map_err(sqlite_to_ledger_err)?;
        if updated != 1 {
            return Err(EffectLedgerError::ForbiddenTransition {
                effect_id: effect_id.to_string(),
                from: EffectState::OutcomePending,
                to: EffectState::Completed,
                detail: "store_completed_output exige efeito já confirmado em COMPLETED"
                    .to_string(),
            });
        }
        tx.commit().map_err(sqlite_to_ledger_err)?;
        Ok(())
    }

    fn verify_effect_chain(
        &self,
        effect_id: &str,
    ) -> Result<EffectChainSummary, EffectLedgerError> {
        let conn = self
            .wal
            .conn
            .lock()
            .map_err(|_| EffectLedgerError::StorageFailure {
                detail: "mutex da conexão SQLite envenenado".to_string(),
            })?;
        let Some(intent) = Self::load_intent_in_conn(&conn, effect_id)? else {
            return Err(EffectLedgerError::IntentNotDurable {
                effect_id: effect_id.to_string(),
                detail: "efeito inexistente no ledger".to_string(),
            });
        };
        let transitions = Self::load_transitions_in_conn(&conn, effect_id)?;
        Self::verify_chain_slices(&intent, &transitions)
    }

    fn get_effect_history(
        &self,
        effect_id: &str,
    ) -> Result<Option<(LedgerEffectIntentRecord, Vec<EffectTransitionRecord>)>, EffectLedgerError>
    {
        let conn = self
            .wal
            .conn
            .lock()
            .map_err(|_| EffectLedgerError::StorageFailure {
                detail: "mutex da conexão SQLite envenenado".to_string(),
            })?;
        let Some(intent) = Self::load_intent_in_conn(&conn, effect_id)? else {
            return Ok(None);
        };
        let transitions = Self::load_transitions_in_conn(&conn, effect_id)?;
        Self::verify_chain_slices(&intent, &transitions)?;
        Ok(Some((intent, transitions)))
    }
}

/// Impõe o invariante `AOS-I06`: `executor` só pode ser invocado após confirmação durável
/// de `INTENT_DURABLE` (`fsync_confirmed == true`) e leitura verificada no ledger em disco.
pub fn dispatch_after_durable_intent<L, F, T, E>(
    ledger: &L,
    intent: &LedgerEffectIntentRecord,
    executor: F,
) -> Result<(DurableIntentConfirmation, T), EffectLedgerError>
where
    L: EffectLedgerPort + ?Sized,
    F: FnOnce() -> Result<T, E>,
    E: fmt::Display,
{
    let confirmation = ledger.persist_intent_durable(intent)?;
    if !confirmation.fsync_confirmed
        || confirmation.record_digest != intent.record_digest
        || !ledger.is_intent_durable(&intent.effect_id)?
    {
        return Err(EffectLedgerError::IntentNotDurable {
            effect_id: intent.effect_id.clone(),
            detail: "confirmação de fsync em INTENT_DURABLE ausente; despacho bloqueado"
                .to_string(),
        });
    }

    let output = executor().map_err(|err| EffectLedgerError::StorageFailure {
        detail: format!("falha na execução após INTENT_DURABLE: {err}"),
    })?;
    Ok((confirmation, output))
}

fn bytes_to_digest32(
    bytes: &[u8],
    effect_id: &str,
    sequence_no: u64,
) -> Result<[u8; 32], EffectLedgerError> {
    if bytes.len() != 32 {
        return Err(EffectLedgerError::HashChainTampered {
            effect_id: effect_id.to_string(),
            sequence_no,
            detail: format!("digest inválido com {} bytes (esperado 32)", bytes.len()),
        });
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(bytes);
    Ok(out)
}

fn sqlite_to_ledger_err(err: rusqlite::Error) -> EffectLedgerError {
    EffectLedgerError::StorageFailure {
        detail: err.to_string(),
    }
}
