use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::wormgraph_client::{
    resolve_wormgraph_socket_path, UdsWormGraphSnapshotClient, WormGraphHeadSnapshotDto,
    WormGraphSnapshotClient, DEFAULT_WORMGRAPH_SOCKET_NAME,
};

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
    socket_path: Option<PathBuf>,
    snapshot_client: Option<Arc<dyn WormGraphSnapshotClient>>,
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
        let socket_path = ledger_dir
            .as_deref()
            .map(|dir| dir.join(DEFAULT_WORMGRAPH_SOCKET_NAME));
        let snapshot_client = socket_path.clone().map(|path| {
            Arc::new(UdsWormGraphSnapshotClient::new(path)) as Arc<dyn WormGraphSnapshotClient>
        });
        Self {
            ledger_dir,
            socket_path,
            snapshot_client,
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
        let socket_path = resolve_wormgraph_socket_path(ledger_dir.as_deref());
        let boot_event = build_boot_event(ledger_dir.as_deref());
        let snapshot_client = socket_path.clone().map(|path| {
            Arc::new(UdsWormGraphSnapshotClient::new(path)) as Arc<dyn WormGraphSnapshotClient>
        });
        Self {
            ledger_dir,
            socket_path,
            snapshot_client,
            budget: BudgetDto::from_env(),
            boot_event,
        }
    }

    pub fn with_ledger_dir(mut self, ledger_dir: Option<PathBuf>) -> Self {
        self.boot_event = build_boot_event(ledger_dir.as_deref());
        self.socket_path = ledger_dir
            .as_deref()
            .map(|dir| dir.join(DEFAULT_WORMGRAPH_SOCKET_NAME));
        self.snapshot_client = self.socket_path.clone().map(|path| {
            Arc::new(UdsWormGraphSnapshotClient::new(path)) as Arc<dyn WormGraphSnapshotClient>
        });
        self.ledger_dir = ledger_dir;
        self
    }

    pub fn with_wormgraph_socket(mut self, socket_path: PathBuf) -> Self {
        self.snapshot_client = Some(Arc::new(UdsWormGraphSnapshotClient::new(
            socket_path.clone(),
        )));
        self.socket_path = Some(socket_path);
        self
    }

    pub fn with_wormgraph_socket_timeout(
        mut self,
        socket_path: PathBuf,
        timeout: Duration,
    ) -> Self {
        self.snapshot_client = Some(Arc::new(UdsWormGraphSnapshotClient::with_timeout(
            socket_path.clone(),
            timeout,
        )));
        self.socket_path = Some(socket_path);
        self
    }

    pub fn with_snapshot_client(mut self, client: Arc<dyn WormGraphSnapshotClient>) -> Self {
        self.snapshot_client = Some(client);
        self
    }

    pub fn with_budget(mut self, budget: BudgetDto) -> Self {
        self.budget = budget;
        self
    }

    pub fn ledger_dir(&self) -> Option<&Path> {
        self.ledger_dir.as_deref()
    }

    pub fn socket_path(&self) -> Option<&Path> {
        self.socket_path.as_deref()
    }

    pub fn budget(&self) -> BudgetDto {
        self.budget.clone()
    }

    /// Consulta os eventos mais recentes do WormGraph (ordem decrescente de `sequence`),
    /// respeitando `MAX_WORMGRAPH_LIMIT`.
    pub fn wormgraph_events(&self, requested_limit: usize) -> WormEventsResponseDto {
        let limit = requested_limit.min(MAX_WORMGRAPH_LIMIT);

        if let Some(client) = &self.snapshot_client {
            return match client.fetch_events(limit) {
                Ok(mut resp) => {
                    if resp.events.len() > limit {
                        resp.events.truncate(limit);
                    }
                    resp
                }
                Err(err) => {
                    warn!(
                        error = %err,
                        reason = err.reason(),
                        "falha ao consultar eventos do WormGraph via UDS; mantendo falha fechada"
                    );
                    arkhe_observability::record_wormgraph_read_error("events", err.reason());
                    WormEventsResponseDto {
                        total: 0,
                        events: Vec::new(),
                    }
                }
            };
        }

        let events = if limit == 0 {
            Vec::new()
        } else {
            vec![self.boot_event.clone()]
        };
        WormEventsResponseDto { total: 1, events }
    }

    fn wormgraph_head(&self) -> WormGraphHeadSnapshotDto {
        if let Some(client) = &self.snapshot_client {
            return match client.fetch_head() {
                Ok(head) => WormGraphHeadSnapshotDto {
                    head_record_hash: head
                        .head_record_hash
                        .as_deref()
                        .filter(|h| is_valid_nonzero_hash32(h))
                        .map(str::to_string),
                    ledger_persisted: head.ledger_persisted,
                },
                Err(err) => {
                    warn!(
                        error = %err,
                        reason = err.reason(),
                        "falha ao consultar head do WormGraph via UDS; reportando UNAVAILABLE"
                    );
                    arkhe_observability::record_wormgraph_read_error("head", err.reason());
                    WormGraphHeadSnapshotDto {
                        head_record_hash: None,
                        ledger_persisted: false,
                    }
                }
            };
        }

        let head_record_hash = self
            .boot_event
            .record_hash
            .as_deref()
            .filter(|h| is_valid_nonzero_hash32(h))
            .map(str::to_string);

        WormGraphHeadSnapshotDto {
            head_record_hash,
            ledger_persisted: false,
        }
    }

    /// Relatório vivo dos componentes, incluindo prova criptográfica BLAKE3 do ledger
    /// quando disponível, sem promover `liveness` (`UP`) a `VERIFIED`.
    pub fn components(&self) -> Vec<ComponentStatus> {
        let head = self.wormgraph_head();
        components_with_head(&head)
    }

    /// Avalia as invariantes vivas do nó `arkhe-os-core`.
    pub fn invariants(&self, ready: bool) -> Vec<InvariantDto> {
        let head = self.wormgraph_head();
        let components = components_with_head(&head);
        let liveness_honest = components
            .iter()
            .any(|c| c.name == "liveness" && c.state == "UP" && c.record_hash.is_none());

        let ledger_verified = head.head_record_hash.is_some();
        let ledger_persisted = head.ledger_persisted;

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

fn components_with_head(head: &WormGraphHeadSnapshotDto) -> Vec<ComponentStatus> {
    let mut items = component_status();
    if let Some(head_hash) = head.head_record_hash.as_deref() {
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
    use crate::wormgraph_client::WormGraphClientError;

    #[derive(Debug)]
    struct StaticSnapshotClient {
        head: Result<WormGraphHeadSnapshotDto, &'static str>,
        events: Result<WormEventsResponseDto, &'static str>,
    }

    impl WormGraphSnapshotClient for StaticSnapshotClient {
        fn fetch_head(&self) -> Result<WormGraphHeadSnapshotDto, WormGraphClientError> {
            self.head
                .clone()
                .map_err(|msg| WormGraphClientError::Connect(msg.to_string()))
        }

        fn fetch_events(
            &self,
            limit: usize,
        ) -> Result<WormEventsResponseDto, WormGraphClientError> {
            self.events
                .clone()
                .map(|mut resp| {
                    resp.events.truncate(limit);
                    resp
                })
                .map_err(|msg| WormGraphClientError::Timeout(msg.to_string()))
        }
    }

    #[test]
    fn standalone_ephemeral_mode_preserves_boot_event_without_socket_or_ledger_dir() {
        let telemetry = NodeTelemetry::default();
        assert!(telemetry.socket_path().is_none());

        let events = telemetry.wormgraph_events(10);
        assert_eq!(events.total, 1);
        assert_eq!(events.events.len(), 1);
        assert_eq!(events.events[0].kind, "BOOT");

        let comps = telemetry.components();
        let wg = comps.iter().find(|c| c.name == "wormgraph").unwrap();
        assert_eq!(wg.state, "VERIFIED");
        assert!(wg.record_hash.is_some());

        let invs = telemetry.invariants(true);
        let inv2 = invs.iter().find(|i| i.id == "INV-OS-02").unwrap();
        assert_eq!(inv2.status, "PARTIAL");
    }

    #[test]
    fn configured_snapshot_client_fails_closed_and_increments_metric_on_error() {
        let failing_client = Arc::new(StaticSnapshotClient {
            head: Err("socket indisponível"),
            events: Err("tempo limite excedido"),
        });
        let telemetry = NodeTelemetry::default().with_snapshot_client(failing_client);

        let events = telemetry.wormgraph_events(10);
        assert_eq!(events.total, 0);
        assert!(
            events.events.is_empty(),
            "não deve fazer fallback silencioso para boot_event quando UDS está configurado"
        );

        let comps = telemetry.components();
        let wg = comps.iter().find(|c| c.name == "wormgraph").unwrap();
        assert_eq!(wg.state, "UNAVAILABLE");
        assert!(wg.record_hash.is_none());

        let invs = telemetry.invariants(true);
        let inv2 = invs.iter().find(|i| i.id == "INV-OS-02").unwrap();
        assert_eq!(inv2.status, "FAILED");

        let rendered = arkhe_observability::render_metrics();
        assert!(rendered.contains("arkhe_wormgraph_telemetry_read_errors_total"));
    }

    #[test]
    fn configured_snapshot_client_rejects_zero_hash_and_promotes_valid_persisted_hash() {
        let zero_client = Arc::new(StaticSnapshotClient {
            head: Ok(WormGraphHeadSnapshotDto {
                head_record_hash: Some(hex::encode([0u8; 32])),
                ledger_persisted: true,
            }),
            events: Ok(WormEventsResponseDto {
                total: 0,
                events: Vec::new(),
            }),
        });
        let zero_telemetry = NodeTelemetry::default().with_snapshot_client(zero_client);
        let wg_zero = zero_telemetry
            .components()
            .into_iter()
            .find(|c| c.name == "wormgraph")
            .unwrap();
        assert_eq!(wg_zero.state, "UNAVAILABLE");
        assert!(wg_zero.record_hash.is_none());

        let valid_hash = hex::encode(blake3::hash(b"persisted-head").as_bytes());
        let valid_client = Arc::new(StaticSnapshotClient {
            head: Ok(WormGraphHeadSnapshotDto {
                head_record_hash: Some(valid_hash.clone()),
                ledger_persisted: true,
            }),
            events: Ok(WormEventsResponseDto {
                total: 1,
                events: vec![WormEventDto {
                    sequence: 0,
                    kind: "VERIFY_OK".to_string(),
                    summary: "Evento WormGraph #0 (VERIFY_OK)".to_string(),
                    cid: "bafk0".to_string(),
                    timestamp_ns: 1_700_000_000,
                    payload_hex: None,
                    record_hash: Some(valid_hash.clone()),
                }],
            }),
        });
        let valid_telemetry = NodeTelemetry::default().with_snapshot_client(valid_client);
        let wg_valid = valid_telemetry
            .components()
            .into_iter()
            .find(|c| c.name == "wormgraph")
            .unwrap();
        assert_eq!(wg_valid.state, "VERIFIED");
        assert_eq!(wg_valid.record_hash.as_deref(), Some(valid_hash.as_str()));
        let inv2 = valid_telemetry
            .invariants(true)
            .into_iter()
            .find(|i| i.id == "INV-OS-02")
            .unwrap();
        assert_eq!(inv2.status, "VERIFIED");
    }
}
