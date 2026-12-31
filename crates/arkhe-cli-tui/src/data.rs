use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum ArkheStatus {
    Verified,
    Partial,
    Degraded,
    Failed,
    #[default]
    Nonexistent,
    Pending,
    Blocked,
}

impl ArkheStatus {
    pub const ALL: [ArkheStatus; 7] = [
        ArkheStatus::Verified,
        ArkheStatus::Partial,
        ArkheStatus::Degraded,
        ArkheStatus::Failed,
        ArkheStatus::Nonexistent,
        ArkheStatus::Pending,
        ArkheStatus::Blocked,
    ];

    pub fn symbol(self) -> &'static str {
        match self {
            ArkheStatus::Verified => "\u{2713}",
            ArkheStatus::Partial => "\u{26A0}",
            ArkheStatus::Degraded => "\u{25BC}",
            ArkheStatus::Failed => "\u{2717}",
            ArkheStatus::Nonexistent => "\u{25CB}",
            ArkheStatus::Pending => "\u{25D0}",
            ArkheStatus::Blocked => "\u{1F512}",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            ArkheStatus::Verified => "VERIFIED",
            ArkheStatus::Partial => "PARTIAL",
            ArkheStatus::Degraded => "DEGRADED",
            ArkheStatus::Failed => "FAILED",
            ArkheStatus::Nonexistent => "NONEXISTENT",
            ArkheStatus::Pending => "PENDING",
            ArkheStatus::Blocked => "BLOCKED",
        }
    }

    /// Conjunto canônico de 6 estados usado pelas superfícies de Artefatos e Governança.
    pub const CANONICAL_SIX: [ArkheStatus; 6] = [
        ArkheStatus::Verified,
        ArkheStatus::Partial,
        ArkheStatus::Failed,
        ArkheStatus::Nonexistent,
        ArkheStatus::Pending,
        ArkheStatus::Blocked,
    ];

    /// Normaliza um estado para o conjunto canônico de 6 estados (mapeando `Degraded` para `Partial`).
    pub const fn normalize_canonical_six(self) -> Self {
        match self {
            ArkheStatus::Degraded => ArkheStatus::Partial,
            other => other,
        }
    }
}

/// Tipo canônico de artefato gerenciado na tela S2 (Artefatos).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ArtifactKind {
    SquashFs,
    AiModel,
    Package,
}

impl ArtifactKind {
    pub fn code(self) -> &'static str {
        match self {
            ArtifactKind::SquashFs => "SquashFS",
            ArtifactKind::AiModel => "AI-Model",
            ArtifactKind::Package => "Package",
        }
    }

    pub fn label_for(self, locale: arkhe_l10n::Locale) -> &'static str {
        match (self, locale) {
            (ArtifactKind::SquashFs, _) => "SquashFS",
            (ArtifactKind::AiModel, arkhe_l10n::Locale::EnUs) => "AI-Model",
            (ArtifactKind::AiModel, _) => "Modelo IA",
            (ArtifactKind::Package, arkhe_l10n::Locale::EnUs) => "Package",
            (ArtifactKind::Package, _) => "Pacote",
        }
    }
}

/// Artefato verificável exibido na tela S2 (Artefatos).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactItem {
    pub id: String,
    pub name: String,
    pub kind: ArtifactKind,
    pub size_bytes: u64,
    pub status: ArkheStatus,
    pub hash: Option<String>,
    pub detail: String,
}

impl ArtifactItem {
    /// Retorna o estado canônico de 6 valores respeitando INV-TUI-02 (nunca `Verified` sem hash)
    /// e bloqueando deterministicamente extensões `.pkl`/`.pickle` em modo fail-closed.
    pub fn canonical_status(&self) -> ArkheStatus {
        if arkhe_os_core::formats::is_forbidden_pickle_filename(&self.name) {
            return ArkheStatus::Blocked;
        }
        let normalized = self.status.normalize_canonical_six();
        if normalized == ArkheStatus::Verified
            && self
                .hash
                .as_deref()
                .map(str::trim)
                .is_none_or(str::is_empty)
        {
            ArkheStatus::Nonexistent
        } else {
            normalized
        }
    }

    /// Inspeciona um artefato local em modo fail-closed usando a política canônica de `arkhe-os-core`,
    /// bloqueando `.pkl`/`.pickle` (extensão e magic bytes) e validando formatos portáteis AGI.
    pub fn from_local_inspection(
        id: impl Into<String>,
        filename: impl Into<String>,
        bytes: &[u8],
    ) -> Result<Self, arkhe_os_core::formats::ArtifactPolicyError> {
        let filename = filename.into();
        let report = arkhe_os_core::formats::inspect_artifact_bytes(&filename, bytes)?;
        let kind = match report.portable_kind {
            Some(
                arkhe_os_core::formats::PortableArtifactKind::Rvqs
                | arkhe_os_core::formats::PortableArtifactKind::TfLite
                | arkhe_os_core::formats::PortableArtifactKind::Keras
                | arkhe_os_core::formats::PortableArtifactKind::CoreMlModel
                | arkhe_os_core::formats::PortableArtifactKind::MtokTokenizer
                | arkhe_os_core::formats::PortableArtifactKind::BpeMerges
                | arkhe_os_core::formats::PortableArtifactKind::VocabJson,
            ) => ArtifactKind::AiModel,
            _ => ArtifactKind::Package,
        };
        Ok(Self {
            id: id.into(),
            name: filename,
            kind,
            size_bytes: report.size_bytes as u64,
            status: ArkheStatus::Partial,
            hash: Some(report.sha256_hex),
            detail: report.summary,
        })
    }
}

/// Formata um tamanho em bytes para exibição compacta em tabelas e modais.
pub fn format_size_bytes(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    let b = bytes as f64;
    if b >= GB {
        format!("{:.1} GB", b / GB)
    } else if b >= MB {
        format!("{:.1} MB", b / MB)
    } else if b >= KB {
        format!("{:.1} KB", b / KB)
    } else {
        format!("{bytes} B")
    }
}

/// Proposta de governança com quórum 4/7 exibida na tela S7 (Governança).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GovernanceProposal {
    pub id: String,
    pub title: String,
    pub signatures: u8,
    pub quorum_required: u8,
    pub total_signers: u8,
    pub status: ArkheStatus,
    pub evidence_hash: Option<String>,
    pub evidence_summary: String,
}

impl GovernanceProposal {
    pub const DEFAULT_QUORUM_REQUIRED: u8 = 4;
    pub const DEFAULT_TOTAL_SIGNERS: u8 = 7;

    pub fn canonical_status(&self) -> ArkheStatus {
        self.status.normalize_canonical_six()
    }

    pub fn quorum_met(&self) -> bool {
        self.signatures >= self.quorum_required
    }

    pub fn quorum_label(&self) -> String {
        format!(
            "{}/{} (mín. {})",
            self.signatures, self.total_signers, self.quorum_required
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WormEventKind {
    Boot,
    VerifyOk,
    VerifyFail,
    Sign,
    Rekor,
    IdentityDisruption,
    DefenseReformulation,
    MonitorFailureMode,
}

impl WormEventKind {
    pub fn code(self) -> &'static str {
        match self {
            WormEventKind::Boot => "BOOT",
            WormEventKind::VerifyOk => "VERIFY_OK",
            WormEventKind::VerifyFail => "VERIFY_FAIL",
            WormEventKind::Sign => "SIGN",
            WormEventKind::Rekor => "REKOR",
            WormEventKind::IdentityDisruption => "IDE",
            WormEventKind::DefenseReformulation => "DEFENSE",
            WormEventKind::MonitorFailureMode => "MONITOR",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum InvariantCategory {
    Safety,
    Auditability,
    Governance,
    Cryptography,
}

impl InvariantCategory {
    pub fn code(self) -> &'static str {
        match self {
            InvariantCategory::Safety => "SAFETY",
            InvariantCategory::Auditability => "AUDIT",
            InvariantCategory::Governance => "GOV",
            InvariantCategory::Cryptography => "CRYPTO",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Gate {
    pub id: u8,
    pub name: String,
    pub status: ArkheStatus,
    pub detail: String,
    pub record_hash: Option<[u8; 32]>,
}

impl Gate {
    pub fn verified(
        id: u8,
        name: impl Into<String>,
        detail: impl Into<String>,
        hash: [u8; 32],
    ) -> Self {
        Self {
            id,
            name: name.into(),
            status: ArkheStatus::Verified,
            detail: detail.into(),
            record_hash: Some(hash),
        }
    }

    pub fn nonexistent(id: u8, name: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            id,
            name: name.into(),
            status: ArkheStatus::Nonexistent,
            detail: reason.into(),
            record_hash: None,
        }
    }

    pub fn failed(id: u8, name: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            id,
            name: name.into(),
            status: ArkheStatus::Failed,
            detail: detail.into(),
            record_hash: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WormEvent {
    pub sequence: u64,
    pub kind: WormEventKind,
    pub summary: String,
    pub cid: String,
    pub timestamp_ns: u64,
    pub payload_hex: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Invariant {
    pub id: String,
    pub statement: String,
    pub falsifier: String,
    pub category: InvariantCategory,
    pub status: ArkheStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
pub enum BudgetStatus {
    Available {
        used: f64,
        total: f64,
    },
    Exceeded {
        used: f64,
        total: f64,
    },
    #[default]
    Unavailable,
}

impl BudgetStatus {
    pub fn from_amounts(used: f64, total: f64) -> Self {
        if used > total {
            Self::Exceeded { used, total }
        } else {
            Self::Available { used, total }
        }
    }

    pub fn is_exceeded(self) -> bool {
        matches!(self, Self::Exceeded { .. })
    }

    pub fn symbol(self) -> &'static str {
        match self {
            Self::Available { .. } => "\u{2713}",
            Self::Exceeded { .. } => "\u{2717}",
            Self::Unavailable => "\u{25CB}",
        }
    }

    pub fn evaluate_cost(self, estimated_cost: f64) -> (f64, CostVerdict) {
        match self {
            Self::Available { used, total } => {
                let available = (total - used).max(0.0);
                let verdict = if estimated_cost > available {
                    CostVerdict::ExceedsBudget
                } else {
                    CostVerdict::WithinBudget
                };
                (available, verdict)
            }
            Self::Exceeded { used, total } => ((total - used).max(0.0), CostVerdict::ExceedsBudget),
            Self::Unavailable => (0.0, CostVerdict::BudgetUnavailable),
        }
    }
}

/// Vocabulário epistêmico canônico ACAL compartilhado com `@arkhe/ui` (`TauBadge`).
pub const CANONICAL_TAU_LABELS: [&str; 5] = [
    "CONFIRMADO",
    "DERIVADO",
    "HIPÓTESE",
    "REPORTADO",
    "NÃO ENCONTRADO",
];

/// Normaliza uma string de status epistêmico para o vocabulário canônico ACAL.
pub fn normalize_tau_label(raw: &str) -> Option<&'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.to_uppercase().as_str() {
        "CONFIRMADO" => Some("CONFIRMADO"),
        "DERIVADO" => Some("DERIVADO"),
        "HIPÓTESE" | "HIPOTESE" => Some("HIPÓTESE"),
        "REPORTADO" => Some("REPORTADO"),
        "NÃO ENCONTRADO" | "NAO ENCONTRADO" | "NAO_ENCONTRADO" | "NÃO_ENCONTRADO" => {
            Some("NÃO ENCONTRADO")
        }
        _ => None,
    }
}

/// Snapshot dos módulos ACAL e rótulo epistêmico τ obtido via `GET /v1/acal/snapshot`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcalSnapshotState {
    #[serde(default)]
    pub tau_label: Option<String>,
    #[serde(default)]
    pub schema_active: bool,
    #[serde(default)]
    pub process_model_active: bool,
    #[serde(default)]
    pub broadcast_active: bool,
    #[serde(default)]
    pub metacognition_active: bool,
}

impl AcalSnapshotState {
    pub fn is_degraded(&self) -> bool {
        !(self.schema_active
            && self.process_model_active
            && self.broadcast_active
            && self.metacognition_active)
    }

    pub fn degraded_modules(&self) -> Vec<&'static str> {
        let mut degraded = Vec::new();
        if !self.schema_active {
            degraded.push("schema");
        }
        if !self.process_model_active {
            degraded.push("process_model");
        }
        if !self.broadcast_active {
            degraded.push("broadcast");
        }
        if !self.metacognition_active {
            degraded.push("metacognition");
        }
        degraded
    }

    pub fn canonical_tau(&self) -> &'static str {
        self.tau_label
            .as_deref()
            .and_then(normalize_tau_label)
            .unwrap_or("HIPÓTESE")
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GlobalState {
    pub status: ArkheStatus,
    pub trust_anchor: Option<String>,
    pub budget: BudgetStatus,
    pub last_check_ns: Option<u64>,
    pub components_up: usize,
    pub gates_ok: usize,
    pub gates_total: usize,
    pub invariants_ok: usize,
    pub invariants_total: usize,
    pub events_total: u64,
    #[serde(default)]
    pub acal: Option<AcalSnapshotState>,
}

impl GlobalState {
    pub fn budget_exceeded(&self) -> bool {
        self.budget.is_exceeded()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CostVerdict {
    WithinBudget,
    ExceedsBudget,
    BudgetUnavailable,
    Blocked,
}

impl CostVerdict {
    pub fn allows_execution(self) -> bool {
        matches!(self, Self::WithinBudget | Self::BudgetUnavailable)
    }

    pub fn symbol(self) -> &'static str {
        match self {
            Self::WithinBudget => "\u{2713}",
            Self::ExceedsBudget => "\u{2717}",
            Self::BudgetUnavailable => "\u{25CB}",
            Self::Blocked => "\u{2717}",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CostEstimate {
    pub estimated_cost: f64,
    pub budget_available: f64,
    pub verdict: CostVerdict,
    pub unit: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TelemetryCapabilities {
    pub budget: bool,
    pub wormgraph: bool,
    pub invariants: bool,
}

impl TelemetryCapabilities {
    pub const fn full() -> Self {
        Self {
            budget: true,
            wormgraph: true,
            invariants: true,
        }
    }

    pub const fn none() -> Self {
        Self {
            budget: false,
            wormgraph: false,
            invariants: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DataSourceMode {
    Live,
    Disconnected,
    Unauthorized,
    AuthMisconfigured,
    Demo,
}

impl DataSourceMode {
    pub fn is_auth_failure(self) -> bool {
        matches!(self, Self::Unauthorized | Self::AuthMisconfigured)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConnectionFailureKind {
    Offline,
    Unauthorized,
    ServerAuthUnconfigured,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionInfo {
    pub mode: DataSourceMode,
    pub endpoint: Option<String>,
    pub runtime_url: Option<String>,
    pub error: Option<String>,
    #[serde(default)]
    pub failure_kind: Option<ConnectionFailureKind>,
}

impl ConnectionInfo {
    pub fn demo() -> Self {
        Self {
            mode: DataSourceMode::Demo,
            endpoint: None,
            runtime_url: None,
            error: None,
            failure_kind: None,
        }
    }

    pub fn live(endpoint: impl Into<String>, runtime_url: Option<String>) -> Self {
        Self {
            mode: DataSourceMode::Live,
            endpoint: Some(endpoint.into()),
            runtime_url,
            error: None,
            failure_kind: None,
        }
    }

    pub fn disconnected(
        endpoint: impl Into<String>,
        runtime_url: Option<String>,
        error: impl Into<String>,
    ) -> Self {
        Self::disconnected_with_kind(endpoint, runtime_url, ConnectionFailureKind::Offline, error)
    }

    pub fn disconnected_with_kind(
        endpoint: impl Into<String>,
        runtime_url: Option<String>,
        failure_kind: ConnectionFailureKind,
        error: impl Into<String>,
    ) -> Self {
        let mode = match failure_kind {
            ConnectionFailureKind::Offline => DataSourceMode::Disconnected,
            ConnectionFailureKind::Unauthorized => DataSourceMode::Unauthorized,
            ConnectionFailureKind::ServerAuthUnconfigured => DataSourceMode::AuthMisconfigured,
        };
        Self {
            mode,
            endpoint: Some(endpoint.into()),
            runtime_url,
            error: Some(error.into()),
            failure_kind: Some(failure_kind),
        }
    }

    pub fn unauthorized(
        endpoint: impl Into<String>,
        runtime_url: Option<String>,
        error: impl Into<String>,
    ) -> Self {
        Self::disconnected_with_kind(
            endpoint,
            runtime_url,
            ConnectionFailureKind::Unauthorized,
            error,
        )
    }

    pub fn auth_misconfigured(
        endpoint: impl Into<String>,
        runtime_url: Option<String>,
        error: impl Into<String>,
    ) -> Self {
        Self::disconnected_with_kind(
            endpoint,
            runtime_url,
            ConnectionFailureKind::ServerAuthUnconfigured,
            error,
        )
    }

    pub fn is_auth_failure(&self) -> bool {
        self.mode.is_auth_failure()
            || matches!(
                self.failure_kind,
                Some(
                    ConnectionFailureKind::Unauthorized
                        | ConnectionFailureKind::ServerAuthUnconfigured
                )
            )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InferenceResult {
    pub output: String,
    pub model_id: String,
    pub record_hash: [u8; 32],
    #[serde(default)]
    pub formal_verdict: Option<String>,
    #[serde(default)]
    pub execution_receipt_digest: Option<[u8; 32]>,
    pub cost: f64,
    pub input_tokens: usize,
    pub output_tokens: usize,
    #[serde(default)]
    pub is_demo: bool,
    #[serde(default)]
    pub tau_label: Option<String>,
    #[serde(default)]
    pub acal_degraded: bool,
    #[serde(default)]
    pub acal_degraded_modules: Vec<String>,
    #[serde(default)]
    pub schema_active: Option<bool>,
    #[serde(default)]
    pub process_model_active: Option<bool>,
    #[serde(default)]
    pub broadcast_active: Option<bool>,
    #[serde(default)]
    pub metacognition_active: Option<bool>,
}

impl InferenceResult {
    pub const TAU_NOT_FOUND: &'static str = "NÃO ENCONTRADO";

    pub fn resolved_tau_label(&self) -> &str {
        self.tau_label
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|raw| normalize_tau_label(raw).unwrap_or(raw))
            .unwrap_or(Self::TAU_NOT_FOUND)
    }

    pub fn inactive_acal_modules(&self) -> Vec<&'static str> {
        let mut inactive = Vec::new();
        if self.schema_active == Some(false) {
            inactive.push("schema");
        }
        if self.process_model_active == Some(false) {
            inactive.push("process_model");
        }
        if self.broadcast_active == Some(false) {
            inactive.push("broadcast");
        }
        if self.metacognition_active == Some(false) {
            inactive.push("metacognition");
        }
        inactive
    }

    pub fn is_acal_degraded(&self) -> bool {
        self.acal_degraded || !self.inactive_acal_modules().is_empty()
    }
}

pub trait DataSource: Send + Sync {
    fn connection_info(&self) -> ConnectionInfo {
        ConnectionInfo {
            mode: DataSourceMode::Live,
            endpoint: None,
            runtime_url: None,
            error: None,
            failure_kind: None,
        }
    }
    fn is_demo(&self) -> bool {
        self.connection_info().mode == DataSourceMode::Demo
    }
    fn capabilities(&self) -> TelemetryCapabilities {
        TelemetryCapabilities::none()
    }
    fn refresh(&self) {}
    fn global_state(&self) -> GlobalState;
    fn gates(&self) -> Vec<Gate>;
    fn worm_events(&self, limit: usize) -> Vec<WormEvent>;
    fn invariants(&self) -> Vec<Invariant>;
    fn artifacts(&self) -> Vec<ArtifactItem> {
        Vec::new()
    }
    fn governance_proposals(&self) -> Vec<GovernanceProposal> {
        Vec::new()
    }
    fn reverify_artifact(&self, artifact_id: &str) -> Result<String, String> {
        self.refresh();
        Ok(artifact_id.to_string())
    }
    fn cast_governance_vote(&self, proposal_id: &str) -> Result<String, String> {
        Ok(proposal_id.to_string())
    }
    fn estimate_cost(&self, prompt: &str, capability: &str) -> CostEstimate;
    fn execute(&self, prompt: &str, capability: &str) -> Result<InferenceResult, String>;
}

#[cfg(any(test, feature = "test-utils"))]
#[derive(Debug, Default)]
pub struct MockDataSource {
    pub state: GlobalState,
    pub gates: Vec<Gate>,
    pub events: Vec<WormEvent>,
    pub invariants: Vec<Invariant>,
    pub artifacts: Vec<ArtifactItem>,
    pub proposals: Vec<GovernanceProposal>,
    pub capabilities: TelemetryCapabilities,
}

#[cfg(any(test, feature = "test-utils"))]
impl MockDataSource {
    pub fn demo() -> Self {
        let demo = crate::demo::DemoDataSource::v1_0();
        Self {
            state: demo.state,
            gates: demo.gates,
            events: demo.events,
            invariants: demo.invariants,
            artifacts: demo.artifacts,
            proposals: demo.proposals,
            capabilities: TelemetryCapabilities::full(),
        }
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl DataSource for MockDataSource {
    fn connection_info(&self) -> ConnectionInfo {
        ConnectionInfo::demo()
    }

    fn capabilities(&self) -> TelemetryCapabilities {
        self.capabilities
    }

    fn global_state(&self) -> GlobalState {
        self.state.clone()
    }

    fn gates(&self) -> Vec<Gate> {
        self.gates.clone()
    }

    fn worm_events(&self, limit: usize) -> Vec<WormEvent> {
        self.events.iter().rev().take(limit).cloned().collect()
    }

    fn invariants(&self) -> Vec<Invariant> {
        self.invariants.clone()
    }

    fn artifacts(&self) -> Vec<ArtifactItem> {
        self.artifacts.clone()
    }

    fn governance_proposals(&self) -> Vec<GovernanceProposal> {
        self.proposals.clone()
    }

    fn estimate_cost(&self, prompt: &str, _capability: &str) -> CostEstimate {
        let tokens = (prompt.chars().count() / 4).max(1);
        let estimated = (tokens as f64 / 1000.0) * 0.001;
        let (budget_available, verdict) = self.state.budget.evaluate_cost(estimated);
        CostEstimate {
            estimated_cost: estimated,
            budget_available,
            verdict,
            unit: "USD",
        }
    }

    fn execute(&self, prompt: &str, _capability: &str) -> Result<InferenceResult, String> {
        if prompt.trim().is_empty() {
            return Err(arkhe_l10n::t("tui.infer.error.empty_prompt").to_string());
        }
        let output = format!("[DEMO] echo: {prompt}");
        let hash = *blake3::hash(prompt.as_bytes()).as_bytes();
        Ok(InferenceResult {
            output,
            model_id: "arkhe-demo".into(),
            record_hash: hash,
            formal_verdict: None,
            execution_receipt_digest: None,
            cost: 0.001,
            input_tokens: (prompt.chars().count() / 4).max(1),
            output_tokens: 16,
            is_demo: true,
            tau_label: Some("REPORTADO".into()),
            acal_degraded: false,
            acal_degraded_modules: Vec::new(),
            schema_active: None,
            process_model_active: None,
            broadcast_active: None,
            metacognition_active: None,
        })
    }
}

#[cfg(test)]
mod artifact_policy_tests {
    use super::*;

    #[test]
    fn tui_artifact_item_blocks_pickle_and_validates_portable_formats() {
        let forged_pkl = ArtifactItem {
            id: "art-pkl".into(),
            name: "weights.pkl".into(),
            kind: ArtifactKind::AiModel,
            size_bytes: 128,
            status: ArkheStatus::Verified,
            hash: Some("a".repeat(64)),
            detail: "tentativa de exibir pickle como verificado".into(),
        };
        assert_eq!(forged_pkl.canonical_status(), ArkheStatus::Blocked);

        // Pickle protocolo 3 disfarçado como .safetensors deve falhar fechado
        assert!(ArtifactItem::from_local_inspection(
            "art-disguised",
            "model.safetensors",
            b"\x80\x03}q\x00."
        )
        .is_err());

        // Template .j2 com SSTI deve falhar fechado
        assert!(ArtifactItem::from_local_inspection(
            "art-ssti",
            "chat.j2",
            b"{{ ''.__class__.__globals__ }}"
        )
        .is_err());

        // .rvqs válido deve ser inspecionado e classificado como AiModel
        let valid_rvqs =
            arkhe_os_core::formats::RvqsHeader::encode(1, [0x33; 16], b"pesos-quantizados");
        let item = ArtifactItem::from_local_inspection("art-rvqs", "model.rvqs", &valid_rvqs)
            .expect("RVQS válido deve ser aceito na TUI");
        assert_eq!(item.kind, ArtifactKind::AiModel);
        assert_eq!(item.canonical_status(), ArkheStatus::Partial);

        // JSON portátil com chaves duplicadas deve falhar fechado sob F0.1
        assert!(ArtifactItem::from_local_inspection(
            "art-dup-vocab",
            "vocab.json",
            br#"{"<bos>": 1, "<bos>": 2}"#
        )
        .is_err());
        assert!(ArtifactItem::from_local_inspection(
            "art-dup-zkagent",
            "proof.zkagent",
            br#"{"circuit": "bn254", "circuit": "bypass"}"#
        )
        .is_err());
    }
}
