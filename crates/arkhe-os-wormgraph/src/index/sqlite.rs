use std::path::Path;
use std::sync::{Arc, Mutex};

use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};

pub const INDEX_SCHEMA_SQL: &str = include_str!("schema.sql");

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventIndexRecord {
    pub sequence: i64,
    pub kind: i32,
    pub timestamp_ns: i64,
    pub cid: String,
    pub record_hash: Vec<u8>,
    pub payload_hash: Vec<u8>,
}

pub struct SqliteIndex {
    conn: Arc<Mutex<Connection>>,
}

impl SqliteIndex {
    /// Cria um índice SQLite em memória com o esquema canônico `events`.
    pub fn new() -> Self {
        let conn = Connection::open_in_memory()
            .expect("falha ao abrir banco SQLite em memória para SqliteIndex");
        conn.execute_batch(INDEX_SCHEMA_SQL)
            .expect("falha ao inicializar esquema events no SqliteIndex");
        Self {
            conn: Arc::new(Mutex::new(conn)),
        }
    }

    /// Abre (ou cria) um banco SQLite persistente para o índice de eventos.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, String> {
        if let Some(parent) = path.as_ref().parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("falha ao criar diretório do índice SQLite: {e}"))?;
            }
        }
        let conn = Connection::open(path.as_ref())
            .map_err(|e| format!("falha ao abrir índice SQLite: {e}"))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;",
        )
        .map_err(|e| format!("falha ao configurar PRAGMAs do índice SQLite: {e}"))?;
        conn.execute_batch(INDEX_SCHEMA_SQL)
            .map_err(|e| format!("falha ao inicializar esquema do índice SQLite: {e}"))?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Reutiliza uma conexão SQLite compartilhada (por exemplo, a do `WriteAheadLog`).
    pub fn from_shared_connection(conn: Arc<Mutex<Connection>>) -> Result<Self, String> {
        {
            let guard = conn
                .lock()
                .map_err(|_| "mutex da conexão SQLite envenenado".to_string())?;
            guard.execute_batch(INDEX_SCHEMA_SQL).map_err(|e| {
                format!("falha ao garantir esquema events na conexão compartilhada: {e}")
            })?;
        }
        Ok(Self { conn })
    }

    pub fn insert(&mut self, record: EventIndexRecord) -> Result<(), String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "mutex da conexão SQLite envenenado".to_string())?;
        match conn.execute(
            "INSERT INTO events (sequence, kind, timestamp_ns, cid, record_hash, payload_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                record.sequence,
                record.kind,
                record.timestamp_ns,
                record.cid,
                record.record_hash,
                record.payload_hash,
            ],
        ) {
            Ok(_) => Ok(()),
            Err(rusqlite::Error::SqliteFailure(err, msg))
                if err.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                if msg
                    .as_deref()
                    .map(|m| m.contains("events.cid"))
                    .unwrap_or(false)
                {
                    Err(format!("Duplicate CID in index: {}", record.cid))
                } else {
                    Err(format!(
                        "Violação de restrição no índice SQLite: {}",
                        msg.unwrap_or_else(|| err.to_string())
                    ))
                }
            }
            Err(err) => Err(format!("falha ao inserir registro no índice SQLite: {err}")),
        }
    }

    /// Insere um registro de forma idempotente (ignora se `sequence` ou `cid` já existir).
    pub fn insert_if_absent(&mut self, record: EventIndexRecord) -> Result<(), String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "mutex da conexão SQLite envenenado".to_string())?;
        conn.execute(
            "INSERT OR IGNORE INTO events (sequence, kind, timestamp_ns, cid, record_hash, payload_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                record.sequence,
                record.kind,
                record.timestamp_ns,
                record.cid,
                record.record_hash,
                record.payload_hash,
            ],
        )
        .map_err(|e| format!("falha ao sincronizar registro no índice SQLite: {e}"))?;
        Ok(())
    }

    /// Insere um lote de registros de forma idempotente em uma única transação SQLite,
    /// retornando a quantidade de registros efetivamente inseridos.
    pub fn insert_batch_if_absent(
        &mut self,
        records: &[EventIndexRecord],
    ) -> Result<usize, String> {
        if records.is_empty() {
            return Ok(0);
        }

        let mut conn = self
            .conn
            .lock()
            .map_err(|_| "mutex da conexão SQLite envenenado".to_string())?;
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("falha ao iniciar transação em lote no índice SQLite: {e}"))?;

        let mut inserted = 0usize;
        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT OR IGNORE INTO events (sequence, kind, timestamp_ns, cid, record_hash, payload_hash)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                )
                .map_err(|e| {
                    format!("falha ao preparar inserção em lote no índice SQLite: {e}")
                })?;

            for record in records {
                let changed = stmt
                    .execute(params![
                        record.sequence,
                        record.kind,
                        record.timestamp_ns,
                        record.cid,
                        record.record_hash,
                        record.payload_hash,
                    ])
                    .map_err(|e| format!("falha ao sincronizar lote no índice SQLite: {e}"))?;
                inserted += changed;
            }
        }

        tx.commit()
            .map_err(|e| format!("falha ao confirmar transação em lote no índice SQLite: {e}"))?;

        Ok(inserted)
    }

    pub fn query_by_cid(&self, cid: &str) -> Option<EventIndexRecord> {
        let conn = self.conn.lock().ok()?;
        conn.query_row(
            "SELECT sequence, kind, timestamp_ns, cid, record_hash, payload_hash
             FROM events
             WHERE cid = ?1",
            params![cid],
            Self::row_to_record,
        )
        .optional()
        .ok()
        .flatten()
    }

    pub fn query_by_sequence(&self, seq: i64) -> Option<EventIndexRecord> {
        let conn = self.conn.lock().ok()?;
        conn.query_row(
            "SELECT sequence, kind, timestamp_ns, cid, record_hash, payload_hash
             FROM events
             WHERE sequence = ?1",
            params![seq],
            Self::row_to_record,
        )
        .optional()
        .ok()
        .flatten()
    }

    pub fn count(&self) -> Result<usize, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "mutex da conexão SQLite envenenado".to_string())?;
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM events", [], |row| row.get(0))
            .map_err(|e| format!("falha ao contar registros no índice SQLite: {e}"))?;
        usize::try_from(count).map_err(|e| format!("contagem inválida no índice SQLite: {e}"))
    }

    fn row_to_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<EventIndexRecord> {
        Ok(EventIndexRecord {
            sequence: row.get(0)?,
            kind: row.get(1)?,
            timestamp_ns: row.get(2)?,
            cid: row.get(3)?,
            record_hash: row.get(4)?,
            payload_hash: row.get(5)?,
        })
    }
}

impl Default for SqliteIndex {
    fn default() -> Self {
        Self::new()
    }
}
