use std::path::Path;
use std::sync::{Arc, Mutex};

use arkhe_os_core::status::{WormEventDto, WormEventsResponseDto, MAX_WORMGRAPH_LIMIT};
use arkhe_os_core::wormgraph_client::WormGraphHeadSnapshotDto;
use rusqlite::{params, Connection, OptionalExtension};

pub const INDEX_SCHEMA_SQL: &str = include_str!("schema.sql");

/// Consulta SQL O(log N) para leitura apenas do `record_hash` mais recente do WormGraph.
pub const WORMGRAPH_HEAD_SQL: &str =
    "SELECT record_hash FROM events ORDER BY sequence DESC LIMIT 1";

/// Consulta SQL O(log N) sobre as extremidades da chave primária para contar eventos contíguos.
pub const WORMGRAPH_COUNT_RANGE_SQL: &str =
    "SELECT (SELECT MIN(sequence) FROM events), (SELECT MAX(sequence) FROM events)";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventIndexRecord {
    pub sequence: i64,
    pub kind: i32,
    pub timestamp_ns: i64,
    pub cid: String,
    pub record_hash: Vec<u8>,
    pub payload_hash: Vec<u8>,
}

#[derive(Clone)]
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

    /// Retorna o snapshot do head do ledger usando busca O(log N) na chave primária `sequence`.
    pub fn snapshot_head(&self) -> Result<WormGraphHeadSnapshotDto, String> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| "mutex da conexão SQLite envenenado".to_string())?;
        let record_hash_bytes: Option<Vec<u8>> = conn
            .query_row(WORMGRAPH_HEAD_SQL, [], |row| row.get(0))
            .optional()
            .map_err(|e| format!("falha ao consultar head do WormGraph no SQLite: {e}"))?;
        let head_record_hash = record_hash_bytes
            .as_deref()
            .and_then(decode_valid_record_hash);

        Ok(WormGraphHeadSnapshotDto {
            head_record_hash,
            ledger_persisted: true,
        })
    }

    /// Retorna os eventos mais recentes do ledger (ordem decrescente de `sequence`)
    /// usando busca O(log N) para a contagem contígua (`WORMGRAPH_COUNT_RANGE_SQL`).
    pub fn snapshot_events(&self, requested_limit: usize) -> Result<WormEventsResponseDto, String> {
        let limit = requested_limit.min(MAX_WORMGRAPH_LIMIT);
        let conn = self
            .conn
            .lock()
            .map_err(|_| "mutex da conexão SQLite envenenado".to_string())?;

        let (min_seq, max_seq): (Option<i64>, Option<i64>) = conn
            .query_row(WORMGRAPH_COUNT_RANGE_SQL, [], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .map_err(|e| format!("falha ao consultar faixa de sequências no SQLite: {e}"))?;
        let total = match (min_seq, max_seq) {
            (Some(min), Some(max)) if max >= min => {
                u64::try_from(i128::from(max) - i128::from(min) + 1).unwrap_or(0)
            }
            _ => 0,
        };

        if limit == 0 {
            return Ok(WormEventsResponseDto {
                total,
                events: Vec::new(),
            });
        }

        let mut stmt = conn
            .prepare(
                "SELECT sequence, kind, timestamp_ns, cid, record_hash, payload_hash
                 FROM events
                 ORDER BY sequence DESC
                 LIMIT ?1",
            )
            .map_err(|e| format!("falha ao preparar consulta de eventos no SQLite: {e}"))?;

        let limit_i64 = i64::try_from(limit).unwrap_or(MAX_WORMGRAPH_LIMIT as i64);
        let rows = stmt
            .query_map([limit_i64], Self::row_to_record)
            .map_err(|e| format!("falha ao ler eventos do WormGraph no SQLite: {e}"))?;

        let mut events = Vec::new();
        for row in rows {
            let record =
                row.map_err(|e| format!("falha ao decodificar linha de evento no SQLite: {e}"))?;
            let kind = wormgraph_kind_code(record.kind).to_string();
            let sequence = u64::try_from(record.sequence).unwrap_or(0);
            let timestamp_ns = u64::try_from(record.timestamp_ns).unwrap_or(0);
            let record_hash = decode_valid_record_hash(&record.record_hash);
            let payload_hex = if record.payload_hash.is_empty() {
                None
            } else {
                Some(hex::encode(&record.payload_hash))
            };
            events.push(WormEventDto {
                sequence,
                summary: format!("Evento WormGraph #{sequence} ({kind})"),
                kind,
                cid: record.cid,
                timestamp_ns,
                payload_hex,
                record_hash,
            });
        }

        Ok(WormEventsResponseDto { total, events })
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

impl Default for SqliteIndex {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_head_handles_empty_valid_and_zero_hashes() {
        let mut index = SqliteIndex::new();

        let empty_head = index.snapshot_head().unwrap();
        assert_eq!(
            empty_head,
            WormGraphHeadSnapshotDto {
                head_record_hash: None,
                ledger_persisted: true,
            }
        );

        let valid_hash = blake3::hash(b"seq-0").as_bytes().to_vec();
        let payload_hash = blake3::hash(b"payload-0").as_bytes().to_vec();
        index
            .insert(EventIndexRecord {
                sequence: 0,
                kind: 0,
                timestamp_ns: 1_700_000_000,
                cid: "bafk0".to_string(),
                record_hash: valid_hash.clone(),
                payload_hash: payload_hash.clone(),
            })
            .unwrap();

        let valid_head = index.snapshot_head().unwrap();
        assert_eq!(
            valid_head,
            WormGraphHeadSnapshotDto {
                head_record_hash: Some(hex::encode(&valid_hash)),
                ledger_persisted: true,
            }
        );

        index
            .insert(EventIndexRecord {
                sequence: 1,
                kind: 1,
                timestamp_ns: 1_700_000_001,
                cid: "bafk1".to_string(),
                record_hash: vec![0u8; 32],
                payload_hash,
            })
            .unwrap();

        let zero_head = index.snapshot_head().unwrap();
        assert_eq!(
            zero_head,
            WormGraphHeadSnapshotDto {
                head_record_hash: None,
                ledger_persisted: true,
            }
        );
    }

    #[test]
    fn snapshot_queries_use_primary_key_edge_seeks_and_count_contiguous_sequences() {
        let mut index = SqliteIndex::new();

        {
            let conn = index.conn.lock().unwrap();
            let explain = |sql: &str| -> Vec<String> {
                let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
                stmt.query_map([], |row| row.get::<_, String>(3))
                    .unwrap()
                    .map(Result::unwrap)
                    .collect()
            };

            let range_plan = explain(WORMGRAPH_COUNT_RANGE_SQL);
            assert!(
                range_plan.iter().any(|step| step.contains("SEARCH events")),
                "plano MIN/MAX deve usar SEARCH na chave primária: {range_plan:?}"
            );
            assert!(
                !range_plan.iter().any(|step| step.contains("idx_kind")),
                "plano MIN/MAX não pode varrer idx_kind: {range_plan:?}"
            );

            let head_plan = explain(WORMGRAPH_HEAD_SQL);
            assert!(
                !head_plan.iter().any(|step| step.contains("idx_kind")),
                "consulta de cabeça não pode varrer idx_kind: {head_plan:?}"
            );
        }

        let empty_resp = index.snapshot_events(10).unwrap();
        assert_eq!(empty_resp.total, 0);
        assert!(empty_resp.events.is_empty());

        let record_hash = blake3::hash(b"zero-based").as_bytes().to_vec();
        let payload_hash = blake3::hash(b"payload").as_bytes().to_vec();
        for seq in 0..=4i64 {
            index
                .insert(EventIndexRecord {
                    sequence: seq,
                    kind: 1,
                    timestamp_ns: 1_700_000_000 + seq,
                    cid: format!("bafk{seq:064x}"),
                    record_hash: record_hash.clone(),
                    payload_hash: payload_hash.clone(),
                })
                .unwrap();
        }

        let zero_based = index.snapshot_events(2).unwrap();
        assert_eq!(zero_based.total, 5);
        assert_eq!(zero_based.events.len(), 2);
        assert_eq!(zero_based.events[0].sequence, 4);
        assert_eq!(zero_based.events[0].kind, "VERIFY_OK");
    }
}
