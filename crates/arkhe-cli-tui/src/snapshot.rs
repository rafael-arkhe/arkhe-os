use serde::Serialize;

use crate::app::{App, Screen};
use crate::data::{
    ArtifactItem, ConnectionInfo, CostEstimate, DataSource, Gate, GlobalState, GovernanceProposal,
    InferenceResult, Invariant, TelemetryCapabilities, WormEvent,
};
use crate::screens::{InferPhase, InferState};

/// Origem do conteúdo selecionado para cópia via clipboard (OSC 52).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CopyKind {
    WormGraphCid,
    Invariant,
    ArtifactHash,
    GovernanceProposal,
    UsfItem,
    InferResult,
    InferError,
}

/// Conteúdo estruturado resolvido para cópia via clipboard (`y` / OSC 52).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CopyPayload {
    pub kind: CopyKind,
    /// Resumo curto exibido no aviso da barra de status.
    pub summary: String,
    /// Conteúdo integral enviado via sequência OSC 52.
    pub content: String,
}

/// Resumo serializável do estado da tela `Infer` para snapshots de diagnóstico.
#[derive(Debug, Clone, Serialize)]
pub struct InferSnapshot {
    pub phase: &'static str,
    pub capability: String,
    pub prompt: String,
    pub estimate: Option<CostEstimate>,
    pub result: Option<InferenceResult>,
    pub error: Option<String>,
}

/// Snapshot JSON estruturado e determinístico do estado filtrado atual da TUI.
#[derive(Debug, Clone, Serialize)]
pub struct TuiSnapshot {
    pub schema_version: &'static str,
    pub screen: &'static str,
    pub filter_query: String,
    pub filter_active: bool,
    pub show_detail: bool,
    pub selected_index: Option<usize>,
    pub connection: ConnectionInfo,
    pub capabilities: TelemetryCapabilities,
    pub global_state: GlobalState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gates: Option<Vec<Gate>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub worm_events: Option<Vec<WormEvent>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub invariants: Option<Vec<Invariant>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub artifacts: Option<Vec<ArtifactItem>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub governance_proposals: Option<Vec<GovernanceProposal>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub infer: Option<InferSnapshot>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usf_summary: Option<arkhe_usf::UsfP7StatusSummary>,
}

impl TuiSnapshot {
    pub const SCHEMA_VERSION: &'static str = "arkhe.tui.snapshot.v1";

    /// Captura um snapshot determinístico da visão e do filtro ativos.
    pub fn capture(app: &App, infer_state: &InferState, data: &dyn DataSource) -> Self {
        let connection = data.connection_info();
        let capabilities = data.capabilities();
        let global_state = data.global_state();

        let screen = match app.screen {
            Screen::Dashboard => "dashboard",
            Screen::Gates => "gates",
            Screen::WormGraph => "wormgraph",
            Screen::Invariants => "invariants",
            Screen::Infer => "infer",
            Screen::Artifacts => "artifacts",
            Screen::Governance => "governance",
            Screen::UsfStudio => "usf_studio",
        };

        let mut selected_index = None;
        let mut gates = None;
        let mut worm_events = None;
        let mut invariants = None;
        let mut artifacts = None;
        let mut governance_proposals = None;
        let mut infer = None;
        let mut usf_summary = None;

        match app.screen {
            Screen::Dashboard => {}
            Screen::Gates => {
                gates = Some(data.gates());
            }
            Screen::WormGraph => {
                let events = data.worm_events(app.wormgraph_limit);
                let filtered: Vec<WormEvent> =
                    crate::screens::wormgraph::filter_events(&events, &app.filter_query)
                        .into_iter()
                        .cloned()
                        .collect();
                selected_index =
                    (!filtered.is_empty()).then(|| app.wormgraph_selected.min(filtered.len() - 1));
                worm_events = Some(filtered);
            }
            Screen::Invariants => {
                let all_invs = data.invariants();
                let filtered: Vec<Invariant> =
                    crate::screens::invariants::filter_invariants(&all_invs, &app.filter_query)
                        .into_iter()
                        .cloned()
                        .collect();
                selected_index =
                    (!filtered.is_empty()).then(|| app.invariants_selected.min(filtered.len() - 1));
                invariants = Some(filtered);
            }
            Screen::Infer => {
                let phase = match infer_state.phase {
                    InferPhase::Editing => "editing",
                    InferPhase::Previewing => "previewing",
                    InferPhase::Executing => "executing",
                    InferPhase::Done => "done",
                    InferPhase::Failed => "failed",
                };
                infer = Some(InferSnapshot {
                    phase,
                    capability: infer_state.capability.clone(),
                    prompt: infer_state.prompt.clone(),
                    estimate: infer_state.estimate.clone(),
                    result: infer_state.result.clone(),
                    error: infer_state.error.clone(),
                });
            }
            Screen::Artifacts => {
                let all_artifacts = data.artifacts();
                let filtered: Vec<ArtifactItem> =
                    crate::screens::artifacts::filter_artifacts(&all_artifacts, &app.filter_query)
                        .into_iter()
                        .cloned()
                        .collect();
                selected_index =
                    (!filtered.is_empty()).then(|| app.artifacts_selected.min(filtered.len() - 1));
                artifacts = Some(filtered);
            }
            Screen::Governance => {
                let all_proposals = data.governance_proposals();
                let filtered: Vec<GovernanceProposal> =
                    crate::screens::governance::filter_proposals(&all_proposals, &app.filter_query)
                        .into_iter()
                        .cloned()
                        .collect();
                selected_index =
                    (!filtered.is_empty()).then(|| app.governance_selected.min(filtered.len() - 1));
                governance_proposals = Some(filtered);
            }
            Screen::UsfStudio => {
                let len = app.usf.current_item_count(&app.filter_query);
                selected_index = (len > 0).then(|| app.usf.selected.min(len - 1));
                usf_summary = Some(arkhe_usf::usf_p7_status_summary());
            }
        }

        Self {
            schema_version: Self::SCHEMA_VERSION,
            screen,
            filter_query: app.filter_query.clone(),
            filter_active: app.filter_active,
            show_detail: app.show_detail,
            selected_index,
            connection,
            capabilities,
            global_state,
            gates,
            worm_events,
            invariants,
            artifacts,
            governance_proposals,
            infer,
            usf_summary,
        }
    }

    /// Serializa o snapshot em JSON formatado e determinístico.
    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}

/// Resolve o conteúdo selecionado para cópia via clipboard (`y` / OSC 52).
pub fn resolve_copy_payload(
    app: &App,
    infer_state: &InferState,
    data: &dyn DataSource,
) -> Option<CopyPayload> {
    let caps = data.capabilities();
    match app.screen {
        Screen::WormGraph if caps.wormgraph => {
            let events = data.worm_events(app.wormgraph_limit);
            let filtered = crate::screens::wormgraph::filter_events(&events, &app.filter_query);
            if filtered.is_empty() {
                return None;
            }
            let idx = app.wormgraph_selected.min(filtered.len() - 1);
            let cid = filtered[idx].cid.clone();
            Some(CopyPayload {
                kind: CopyKind::WormGraphCid,
                summary: cid.clone(),
                content: cid,
            })
        }
        Screen::Invariants if caps.invariants => {
            let invariants = data.invariants();
            let filtered =
                crate::screens::invariants::filter_invariants(&invariants, &app.filter_query);
            if filtered.is_empty() {
                return None;
            }
            let idx = app.invariants_selected.min(filtered.len() - 1);
            let inv = filtered[idx];
            Some(CopyPayload {
                kind: CopyKind::Invariant,
                summary: inv.id.clone(),
                content: format!("{}: {}", inv.id, inv.statement),
            })
        }
        Screen::Artifacts => {
            let artifacts = data.artifacts();
            let filtered =
                crate::screens::artifacts::filter_artifacts(&artifacts, &app.filter_query);
            if filtered.is_empty() {
                return None;
            }
            let idx = app.artifacts_selected.min(filtered.len() - 1);
            let art = filtered[idx];
            let content = art.hash.clone().unwrap_or_else(|| art.name.clone());
            let summary: String = content.chars().take(16).collect();
            Some(CopyPayload {
                kind: CopyKind::ArtifactHash,
                summary,
                content,
            })
        }
        Screen::Governance => {
            let proposals = data.governance_proposals();
            let filtered =
                crate::screens::governance::filter_proposals(&proposals, &app.filter_query);
            if filtered.is_empty() {
                return None;
            }
            let idx = app.governance_selected.min(filtered.len() - 1);
            let prop = filtered[idx];
            let content = prop
                .evidence_hash
                .as_deref()
                .map(|h| format!("{} ({})", prop.id, h))
                .unwrap_or_else(|| format!("{}: {}", prop.id, prop.title));
            Some(CopyPayload {
                kind: CopyKind::GovernanceProposal,
                summary: prop.id.clone(),
                content,
            })
        }
        Screen::UsfStudio => app
            .usf
            .selected_copy_summary_and_content(&app.filter_query)
            .map(|(summary, content)| CopyPayload {
                kind: CopyKind::UsfItem,
                summary,
                content,
            }),
        Screen::Infer if matches!(infer_state.phase, InferPhase::Done | InferPhase::Failed) => {
            if let Some(res) = &infer_state.result {
                let record_hex = hex::encode(res.record_hash);
                let mut content = res.output.clone();
                content.push_str("\nrecord_hash=");
                content.push_str(&record_hex);
                if let Some(digest) = res.execution_receipt_digest {
                    content.push_str("\nreceipt_digest=");
                    content.push_str(&hex::encode(digest));
                }
                let summary: String = record_hex.chars().take(12).collect();
                Some(CopyPayload {
                    kind: CopyKind::InferResult,
                    summary,
                    content,
                })
            } else {
                infer_state.error.as_ref().map(|err| CopyPayload {
                    kind: CopyKind::InferError,
                    summary: "erro".into(),
                    content: err.clone(),
                })
            }
        }
        _ => None,
    }
}
