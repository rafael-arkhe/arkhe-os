use serde::Serialize;

use crate::data::{
    ArtifactItem, ConnectionInfo, CostEstimate, Gate, GlobalState, GovernanceProposal,
    InferenceResult, Invariant, TelemetryCapabilities, WormEvent,
};

/// Origem do conteúdo selecionado para cópia via clipboard (OSC 52).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CopyKind {
    WormGraphCid,
    Invariant,
    ArtifactHash,
    GovernanceProposal,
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
}
