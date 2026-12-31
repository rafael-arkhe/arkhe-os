//! Contratos de mapeamento de fio, DTOs de telemetria, mappers puros de estado,
//! eventos WormGraph, invariantes e envelopes ACAL consumidos por `crate::runtime`.
//!
//! Este módulo isola a transformação pura de payloads externos em tipos canônicos
//! de domínio (`ArkheStatus`, `GlobalState`, `Gate`, `WormEvent`, `Invariant`) sem
//! fabricar `ArkheStatus::Verified` a partir de sinais sem prova criptográfica.

use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::data::{
    ArkheStatus, BudgetStatus, ConnectionInfo, DataSourceMode, Gate, GlobalState, Invariant,
    InvariantCategory, TelemetryCapabilities, WormEvent, WormEventKind,
};
use crate::runtime::RuntimeConfig;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentStatusDto {
    pub name: String,
    pub state: String,
    pub detail: String,
    #[serde(default)]
    pub record_hash: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BudgetDto {
    pub configured: bool,
    pub used: f64,
    pub total: f64,
    #[serde(default)]
    pub unit: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WormEventDto {
    pub sequence: u64,
    pub kind: String,
    pub summary: String,
    pub cid: String,
    pub timestamp_ns: u64,
    #[serde(default)]
    pub payload_hex: Option<String>,
    #[serde(default)]
    pub record_hash: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub(crate) enum WormEventsWire {
    Envelope {
        total: u64,
        events: Vec<WormEventDto>,
    },
    List(Vec<WormEventDto>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvariantDto {
    pub id: String,
    pub statement: String,
    pub falsifier: String,
    pub category: String,
    pub status: String,
}

#[derive(Debug, Clone)]
pub(crate) struct RuntimeSnapshot {
    pub(crate) connection: ConnectionInfo,
    pub(crate) capabilities: TelemetryCapabilities,
    pub(crate) state: GlobalState,
    pub(crate) gates: Vec<Gate>,
    pub(crate) worm_events: Vec<WormEvent>,
    pub(crate) invariants: Vec<Invariant>,
    pub(crate) last_poll_latency_ms: Option<f64>,
}

impl RuntimeSnapshot {
    pub(crate) fn disconnected(config: &RuntimeConfig, reason: impl Into<String>) -> Self {
        let state = GlobalState {
            status: ArkheStatus::Failed,
            trust_anchor: None,
            budget: BudgetStatus::Unavailable,
            last_check_ns: now_ns(),
            components_up: 0,
            gates_ok: 0,
            gates_total: 0,
            invariants_ok: 0,
            invariants_total: 0,
            events_total: 0,
            acal: None,
        };
        Self {
            connection: ConnectionInfo::disconnected(
                config.endpoint.clone(),
                config.runtime_url.clone(),
                reason,
            ),
            capabilities: TelemetryCapabilities::none(),
            state,
            gates: Vec::new(),
            worm_events: Vec::new(),
            invariants: Vec::new(),
            last_poll_latency_ms: None,
        }
    }

    pub(crate) fn auth_failure(
        config: &RuntimeConfig,
        mode: DataSourceMode,
        reason: impl Into<String>,
    ) -> Self {
        let state = GlobalState {
            status: ArkheStatus::Blocked,
            trust_anchor: None,
            budget: BudgetStatus::Unavailable,
            last_check_ns: now_ns(),
            components_up: 0,
            gates_ok: 0,
            gates_total: 0,
            invariants_ok: 0,
            invariants_total: 0,
            events_total: 0,
            acal: None,
        };
        let connection = match mode {
            DataSourceMode::AuthMisconfigured => ConnectionInfo::auth_misconfigured(
                config.endpoint.clone(),
                config.runtime_url.clone(),
                reason,
            ),
            _ => ConnectionInfo::unauthorized(
                config.endpoint.clone(),
                config.runtime_url.clone(),
                reason,
            ),
        };
        Self {
            connection,
            capabilities: TelemetryCapabilities::none(),
            state,
            gates: Vec::new(),
            worm_events: Vec::new(),
            invariants: Vec::new(),
            last_poll_latency_ms: None,
        }
    }
}

/// Mapeia estados de componentes do `arkhe-os-core` para valores canônicos `ArkheStatus`.
///
/// Nunca fabrica `ArkheStatus::Verified`: `ComponentStatus` não carrega `record_hash`
/// criptográfico, e vivacidade de processo (`UP`) não equivale a verificação.
pub fn map_component_state(state: &str) -> ArkheStatus {
    match state.trim().to_ascii_uppercase().as_str() {
        "UP" | "PARTIAL" => ArkheStatus::Partial,
        "DEGRADED" => ArkheStatus::Degraded,
        "UNAVAILABLE" | "UNBOUND" | "NONEXISTENT" | "STUB" => ArkheStatus::Nonexistent,
        "FAILED" | "ERROR" | "DOWN" => ArkheStatus::Failed,
        "PENDING" => ArkheStatus::Pending,
        "BLOCKED" => ArkheStatus::Blocked,
        _ => ArkheStatus::Nonexistent,
    }
}

pub fn map_components(
    components: &[ComponentStatusDto],
    env_trust_anchor: Option<&str>,
) -> (GlobalState, Vec<Gate>) {
    let gates: Vec<Gate> = components
        .iter()
        .enumerate()
        .map(|(idx, component)| {
            let parsed_hash = component
                .record_hash
                .as_deref()
                .and_then(parse_nonzero_hash32);
            let status = if parsed_hash.is_some()
                && component.state.trim().eq_ignore_ascii_case("VERIFIED")
            {
                ArkheStatus::Verified
            } else {
                map_component_state(&component.state)
            };
            Gate {
                id: u8::try_from(idx).unwrap_or(u8::MAX),
                name: component.name.clone(),
                status,
                detail: component.detail.clone(),
                record_hash: parsed_hash,
            }
        })
        .collect();

    let trust_anchor = components
        .iter()
        .find(|c| {
            c.name.eq_ignore_ascii_case("trust_anchor")
                && !matches!(
                    map_component_state(&c.state),
                    ArkheStatus::Nonexistent | ArkheStatus::Failed | ArkheStatus::Blocked
                )
                && !c.detail.trim().is_empty()
        })
        .map(|c| c.detail.trim().to_string())
        .or_else(|| {
            env_trust_anchor
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
        });

    let aggregate_status = if gates.is_empty() {
        ArkheStatus::Nonexistent
    } else if gates.iter().any(|g| g.status == ArkheStatus::Failed) {
        ArkheStatus::Failed
    } else if gates.iter().any(|g| g.status == ArkheStatus::Blocked) {
        ArkheStatus::Blocked
    } else if gates.iter().any(|g| g.status == ArkheStatus::Degraded) {
        ArkheStatus::Degraded
    } else if gates.iter().any(|g| g.status == ArkheStatus::Partial) {
        ArkheStatus::Partial
    } else if gates.iter().any(|g| g.status == ArkheStatus::Pending) {
        ArkheStatus::Pending
    } else if gates.iter().all(|g| g.status == ArkheStatus::Verified) {
        ArkheStatus::Verified
    } else if gates.iter().any(|g| g.status == ArkheStatus::Verified) {
        ArkheStatus::Partial
    } else {
        ArkheStatus::Nonexistent
    };

    let components_up = components
        .iter()
        .filter(|c| c.state.trim().eq_ignore_ascii_case("UP"))
        .count();

    let gates_ok = gates
        .iter()
        .filter(|g| g.status == ArkheStatus::Verified)
        .count();

    let state = GlobalState {
        status: aggregate_status,
        trust_anchor,
        budget: BudgetStatus::Unavailable,
        last_check_ns: now_ns(),
        components_up,
        gates_ok,
        gates_total: gates.len(),
        invariants_ok: 0,
        invariants_total: 0,
        events_total: 0,
        acal: None,
    };

    (state, gates)
}

fn map_worm_event_kind(raw: &str) -> WormEventKind {
    match raw.trim().to_ascii_uppercase().as_str() {
        "BOOT" | "0" => WormEventKind::Boot,
        "VERIFY_OK" | "VERIFYOK" | "1" => WormEventKind::VerifyOk,
        "VERIFY_FAIL" | "VERIFYFAIL" | "2" => WormEventKind::VerifyFail,
        "SIGN" | "3" => WormEventKind::Sign,
        "REKOR" | "4" => WormEventKind::Rekor,
        "IDE" | "IDENTITY_DISRUPTION" | "IDENTITYDISRUPTION" | "5" => {
            WormEventKind::IdentityDisruption
        }
        "DEFENSE" | "DEFENSE_REFORMULATION" | "DEFENSEREFORMULATION" | "6" => {
            WormEventKind::DefenseReformulation
        }
        "MONITOR" | "MONITOR_FAILURE_MODE" | "MONITORFAILUREMODE" | "7" => {
            WormEventKind::MonitorFailureMode
        }
        _ => WormEventKind::Boot,
    }
}

pub(crate) fn map_worm_event(dto: WormEventDto) -> WormEvent {
    WormEvent {
        sequence: dto.sequence,
        kind: map_worm_event_kind(&dto.kind),
        summary: dto.summary,
        cid: dto.cid,
        timestamp_ns: dto.timestamp_ns,
        payload_hex: dto.payload_hex,
    }
}

fn map_invariant_category(raw: &str) -> InvariantCategory {
    match raw.trim().to_ascii_uppercase().as_str() {
        "SAFETY" => InvariantCategory::Safety,
        "AUDIT" | "AUDITABILITY" => InvariantCategory::Auditability,
        "GOV" | "GOVERNANCE" => InvariantCategory::Governance,
        "CRYPTO" | "CRYPTOGRAPHY" => InvariantCategory::Cryptography,
        _ => InvariantCategory::Auditability,
    }
}

fn map_invariant_status(raw: &str) -> ArkheStatus {
    match raw.trim().to_ascii_uppercase().as_str() {
        "VERIFIED" | "OK" | "PASS" => ArkheStatus::Verified,
        "PARTIAL" => ArkheStatus::Partial,
        "DEGRADED" => ArkheStatus::Degraded,
        "FAILED" | "FAIL" | "ERROR" => ArkheStatus::Failed,
        "PENDING" => ArkheStatus::Pending,
        "BLOCKED" => ArkheStatus::Blocked,
        _ => ArkheStatus::Nonexistent,
    }
}

pub(crate) fn map_invariant(dto: InvariantDto) -> Invariant {
    Invariant {
        id: dto.id,
        statement: dto.statement,
        falsifier: dto.falsifier,
        category: map_invariant_category(&dto.category),
        status: map_invariant_status(&dto.status),
    }
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct WorkAcalEnvelope {
    #[serde(default)]
    pub(crate) acal_summary: Option<WorkAcalSummary>,
    #[serde(default)]
    pub(crate) acal_snapshot: Option<WorkAcalSnapshot>,
}

#[derive(Debug, Default, Deserialize)]
struct WorkAcalMonitoring {
    #[serde(default)]
    tau_label: Option<String>,
    #[serde(default)]
    schema_active: Option<bool>,
    #[serde(default)]
    process_model_active: Option<bool>,
    #[serde(default)]
    broadcast_active: Option<bool>,
    #[serde(default)]
    metacognition_active: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct WorkAcalSummary {
    #[serde(default)]
    tau_label: Option<String>,
    #[serde(default)]
    schema_active: Option<bool>,
    #[serde(default)]
    process_model_active: Option<bool>,
    #[serde(default)]
    broadcast_active: Option<bool>,
    #[serde(default)]
    metacognition_active: Option<bool>,
    #[serde(default)]
    acal_monitoring: Option<WorkAcalMonitoring>,
}

impl WorkAcalSummary {
    pub(crate) fn resolved_tau_label(&self) -> Option<&str> {
        self.tau_label
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                self.acal_monitoring
                    .as_ref()
                    .and_then(|m| m.tau_label.as_deref())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
    }

    pub(crate) fn resolved_schema_active(&self) -> Option<bool> {
        self.schema_active
            .or_else(|| self.acal_monitoring.as_ref().and_then(|m| m.schema_active))
    }

    pub(crate) fn resolved_process_model_active(&self) -> Option<bool> {
        self.process_model_active.or_else(|| {
            self.acal_monitoring
                .as_ref()
                .and_then(|m| m.process_model_active)
        })
    }

    pub(crate) fn resolved_broadcast_active(&self) -> Option<bool> {
        self.broadcast_active.or_else(|| {
            self.acal_monitoring
                .as_ref()
                .and_then(|m| m.broadcast_active)
        })
    }

    pub(crate) fn resolved_metacognition_active(&self) -> Option<bool> {
        self.metacognition_active.or_else(|| {
            self.acal_monitoring
                .as_ref()
                .and_then(|m| m.metacognition_active)
        })
    }
}

#[derive(Debug, Default, Deserialize)]
pub(crate) struct WorkAcalSnapshot {
    #[serde(default)]
    last_tau_label: Option<String>,
    #[serde(default)]
    tau_label: Option<String>,
    #[serde(default)]
    pub(crate) schema_active: Option<bool>,
    #[serde(default)]
    pub(crate) process_model_active: Option<bool>,
    #[serde(default)]
    pub(crate) broadcast_active: Option<bool>,
    #[serde(default)]
    pub(crate) metacognition_active: Option<bool>,
}

impl WorkAcalSnapshot {
    pub(crate) fn resolved_tau_label(&self) -> Option<&str> {
        self.last_tau_label
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                self.tau_label
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
    }
}

pub(crate) fn parse_hash32(hex_str: &str) -> Option<[u8; 32]> {
    let bytes = hex::decode(hex_str.trim()).ok()?;
    bytes.try_into().ok()
}

fn parse_nonzero_hash32(hex_str: &str) -> Option<[u8; 32]> {
    let bytes = parse_hash32(hex_str)?;
    if bytes.iter().any(|&b| b != 0) {
        Some(bytes)
    } else {
        None
    }
}

fn now_ns() -> Option<u64> {
    let dur = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    u64::try_from(dur.as_nanos()).ok()
}
