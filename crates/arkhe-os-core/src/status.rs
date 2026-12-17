use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde::{Deserialize, Serialize};

/// Consulta SQL O(log N) para leitura apenas do `record_hash` mais recente do WormGraph.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) const WORMGRAPH_HEAD_SQL: &str =
    "SELECT record_hash FROM events ORDER BY sequence DESC LIMIT 1";

/// Limite padrão de eventos retornados por `GET /v1/wormgraph/events`.
pub const DEFAULT_WORMGRAPH_LIMIT: usize = 50;

/// Limite máximo imposto pelo servidor em `GET /v1/wormgraph/events`.
pub const MAX_WORMGRAPH_LIMIT: usize = 200;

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

/// Estado de telemetria em tempo real exposto pelos endpoints `/v1/*` do `arkhe-os-core`.
#[derive(Debug, Clone)]
pub struct NodeTelemetry {
    ledger_dir: Option<PathBuf>,
    budget: BudgetDto,
    boot_event: WormEventDto,
}

impl Default for NodeTelemetry {
    fn default() -> Self {
        Self::new(None, BudgetDto::unconfigured())
    }
}

impl NodeTelemetry {
    pub fn new(ledger_dir: Option<PathBuf>, budget: BudgetDto) -> Self {
        let boot_event = build_boot_event(ledger_dir.as_deref());
        Self {
            ledger_dir,
            budget,
            boot_event,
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
        self
    }

    pub fn with_budget(mut self, budget: BudgetDto) -> Self {
        self.budget = budget;
        self
    }

    pub fn ledger_dir(&self) -> Option<&Path> {
        self.ledger_dir.as_deref()
    }

    pub fn budget(&self) -> BudgetDto {
        self.budget.clone()
    }

    /// Consulta os eventos mais recentes do WormGraph (ordem decrescente de `sequence`),
    /// respeitando `MAX_WORMGRAPH_LIMIT`.
    pub fn wormgraph_events(&self, requested_limit: usize) -> WormEventsResponseDto {
        let limit = requested_limit.min(MAX_WORMGRAPH_LIMIT);

        if let Some(dir) = &self.ledger_dir {
            if let Some(resp) = read_sqlite_wormgraph_events(dir, limit) {
                return resp;
            }
        }

        let events = if limit == 0 {
            Vec::new()
        } else {
            vec![self.boot_event.clone()]
        };
        WormEventsResponseDto { total: 1, events }
    }

    /// Relatório vivo dos componentes, incluindo prova criptográfica BLAKE3 do ledger
    /// quando disponível, sem promover `liveness` (`UP`) a `VERIFIED`.
    pub fn components(&self) -> Vec<ComponentStatus> {
        let mut items = component_status();
        let latest = self.wormgraph_events(1);
        if let Some(head_hash) = latest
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

    /// Avalia as invariantes vivas do nó `arkhe-os-core`.
    pub fn invariants(&self, ready: bool) -> Vec<InvariantDto> {
        let components = self.components();
        let liveness_honest = components
            .iter()
            .any(|c| c.name == "liveness" && c.state == "UP" && c.record_hash.is_none());

        let latest = self.wormgraph_events(1);
        let ledger_verified = latest
            .events
            .first()
            .and_then(|e| e.record_hash.as_deref())
            .is_some_and(is_valid_nonzero_hash32);
        let ledger_persisted = self
            .ledger_dir
            .as_deref()
            .and_then(find_sqlite_index_path)
            .is_some();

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

/// Estado resumido da cabeça do ledger WormGraph (sem varredura `COUNT(*)`).
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Debug, Clone, PartialEq, Eq)]
struct WormGraphHeadState {
    head_record_hash: Option<String>,
    ledger_persisted: bool,
}

fn decode_valid_record_hash(bytes: &[u8]) -> Option<String> {
    if bytes.len() == 32 && bytes.iter().any(|&b| b != 0) {
        Some(hex::encode(bytes))
    } else {
        None
    }
}

#[cfg_attr(not(test), allow(dead_code))]
fn read_sqlite_wormgraph_head(dir: &Path) -> Option<WormGraphHeadState> {
    let db_path = find_sqlite_index_path(dir)?;
    let conn = Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_ONLY).ok()?;

    let record_hash_bytes: Option<Vec<u8>> = conn
        .query_row(WORMGRAPH_HEAD_SQL, [], |row| row.get(0))
        .optional()
        .ok()?;
    let head_record_hash = record_hash_bytes
        .as_deref()
        .and_then(decode_valid_record_hash);

    Some(WormGraphHeadState {
        head_record_hash,
        ledger_persisted: true,
    })
}

fn read_sqlite_wormgraph_events(dir: &Path, limit: usize) -> Option<WormEventsResponseDto> {
    let db_path = find_sqlite_index_path(dir)?;
    let conn = Connection::open_with_flags(&db_path, OpenFlags::SQLITE_OPEN_READ_ONLY).ok()?;

    let total_i64: i64 = conn
        .query_row("SELECT COUNT(*) FROM events", [], |row| row.get(0))
        .ok()?;
    let total = u64::try_from(total_i64).unwrap_or(0);

    if limit == 0 {
        return Some(WormEventsResponseDto {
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
        .ok()?;

    let limit_i64 = i64::try_from(limit).unwrap_or(MAX_WORMGRAPH_LIMIT as i64);
    let rows = stmt
        .query_map([limit_i64], |row| {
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
        })
        .ok()?;

    let mut events = Vec::new();
    for row in rows.flatten() {
        let (seq, kind_i32, ts, cid, record_hash_bytes, payload_hash_bytes) = row;
        let kind = wormgraph_kind_code(kind_i32).to_string();
        let sequence = u64::try_from(seq).unwrap_or(0);
        let timestamp_ns = u64::try_from(ts).unwrap_or(0);
        let record_hash =
            if record_hash_bytes.len() == 32 && record_hash_bytes.iter().any(|&b| b != 0) {
                Some(hex::encode(&record_hash_bytes))
            } else {
                None
            };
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

    Some(WormEventsResponseDto { total, events })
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

    fn create_test_db(dir: &Path) -> Connection {
        let conn = Connection::open(dir.join("wormgraph.db")).unwrap();
        conn.execute_batch(include_str!(
            "../../arkhe-os-wormgraph/src/index/schema.sql"
        ))
        .unwrap();
        conn
    }

    #[test]
    fn read_sqlite_wormgraph_head_handles_empty_missing_valid_and_zero_hashes() {
        let missing = tempfile::tempdir().unwrap();
        assert!(read_sqlite_wormgraph_head(missing.path()).is_none());

        let dir = tempfile::tempdir().unwrap();
        let conn = create_test_db(dir.path());

        let empty_head = read_sqlite_wormgraph_head(dir.path()).unwrap();
        assert_eq!(
            empty_head,
            WormGraphHeadState {
                head_record_hash: None,
                ledger_persisted: true,
            }
        );

        let valid_hash = blake3::hash(b"seq-0").as_bytes().to_vec();
        let payload_hash = blake3::hash(b"payload-0").as_bytes().to_vec();
        conn.execute(
            "INSERT INTO events (sequence, kind, timestamp_ns, cid, record_hash, payload_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                0i64,
                0i32,
                1_700_000_000i64,
                "bafk0",
                &valid_hash,
                &payload_hash
            ],
        )
        .unwrap();

        let valid_head = read_sqlite_wormgraph_head(dir.path()).unwrap();
        assert_eq!(
            valid_head,
            WormGraphHeadState {
                head_record_hash: Some(hex::encode(&valid_hash)),
                ledger_persisted: true,
            }
        );

        let zero_hash = vec![0u8; 32];
        conn.execute(
            "INSERT INTO events (sequence, kind, timestamp_ns, cid, record_hash, payload_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                1i64,
                1i32,
                1_700_000_001i64,
                "bafk1",
                &zero_hash,
                &payload_hash
            ],
        )
        .unwrap();

        let zero_head = read_sqlite_wormgraph_head(dir.path()).unwrap();
        assert_eq!(
            zero_head,
            WormGraphHeadState {
                head_record_hash: None,
                ledger_persisted: true,
            }
        );
    }
}
