use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum ArkheStatus {
    Verified,
    Partial,
    Failed,
    #[default]
    Nonexistent,
    Pending,
    Blocked,
}

impl ArkheStatus {
    pub const ALL: [ArkheStatus; 6] = [
        ArkheStatus::Verified,
        ArkheStatus::Partial,
        ArkheStatus::Failed,
        ArkheStatus::Nonexistent,
        ArkheStatus::Pending,
        ArkheStatus::Blocked,
    ];

    pub fn symbol(self) -> &'static str {
        match self {
            ArkheStatus::Verified => "\u{2713}",
            ArkheStatus::Partial => "\u{26A0}",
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
            ArkheStatus::Failed => "FAILED",
            ArkheStatus::Nonexistent => "NONEXISTENT",
            ArkheStatus::Pending => "PENDING",
            ArkheStatus::Blocked => "BLOCKED",
        }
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

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct GlobalState {
    pub status: ArkheStatus,
    pub trust_anchor: Option<String>,
    pub budget_used: f64,
    pub budget_total: f64,
    pub last_check_ns: Option<u64>,
    pub gates_ok: usize,
    pub gates_total: usize,
    pub invariants_ok: usize,
    pub invariants_total: usize,
    pub events_total: u64,
}

impl GlobalState {
    pub fn budget_exceeded(&self) -> bool {
        self.budget_used > self.budget_total
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CostEstimate {
    pub estimated_cost: f64,
    pub budget_available: f64,
    pub exceeds: bool,
    pub unit: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DataSourceMode {
    Live,
    Disconnected,
    Demo,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionInfo {
    pub mode: DataSourceMode,
    pub endpoint: Option<String>,
    pub runtime_url: Option<String>,
    pub error: Option<String>,
}

impl ConnectionInfo {
    pub fn demo() -> Self {
        Self {
            mode: DataSourceMode::Demo,
            endpoint: None,
            runtime_url: None,
            error: None,
        }
    }

    pub fn live(endpoint: impl Into<String>, runtime_url: Option<String>) -> Self {
        Self {
            mode: DataSourceMode::Live,
            endpoint: Some(endpoint.into()),
            runtime_url,
            error: None,
        }
    }

    pub fn disconnected(
        endpoint: impl Into<String>,
        runtime_url: Option<String>,
        error: impl Into<String>,
    ) -> Self {
        Self {
            mode: DataSourceMode::Disconnected,
            endpoint: Some(endpoint.into()),
            runtime_url,
            error: Some(error.into()),
        }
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
}

pub trait DataSource: Send + Sync {
    fn connection_info(&self) -> ConnectionInfo {
        ConnectionInfo {
            mode: DataSourceMode::Live,
            endpoint: None,
            runtime_url: None,
            error: None,
        }
    }
    fn is_demo(&self) -> bool {
        self.connection_info().mode == DataSourceMode::Demo
    }
    fn connection_info(&self) -> ConnectionInfo {
        ConnectionInfo::demo()
    }
    fn connection_info(&self) -> ConnectionInfo {
        if self.is_demo() {
            ConnectionInfo::demo()
        } else {
            ConnectionInfo::live("local", None)
        }
    }
    fn global_state(&self) -> GlobalState;
    fn gates(&self) -> Vec<Gate>;
    fn worm_events(&self, limit: usize) -> Vec<WormEvent>;
    fn invariants(&self) -> Vec<Invariant>;
    fn estimate_cost(&self, prompt: &str, capability: &str) -> CostEstimate;
    fn execute(&self, prompt: &str, capability: &str) -> Result<InferenceResult, String>;
}

#[derive(Debug, Default)]
pub struct MockDataSource {
    pub state: GlobalState,
    pub gates: Vec<Gate>,
    pub events: Vec<WormEvent>,
    pub invariants: Vec<Invariant>,
}

impl MockDataSource {
    pub fn demo() -> Self {
        let state = GlobalState {
            status: ArkheStatus::Partial,
            trust_anchor: Some("did:arkhe:anchor-2026-10-01".into()),
            budget_used: 1.80,
            budget_total: 100.0,
            last_check_ns: Some(120_000_000_000),
            gates_ok: 2,
            gates_total: 4,
            invariants_ok: 8,
            invariants_total: 10,
            events_total: 1247,
        };

        let gates = vec![
            Gate::verified(
                0,
                "Sanitização",
                "1.2 GB · 35 KV · 338 tensores",
                [0x11; 32],
            ),
            Gate::verified(1, "Hash", "SHA-256: 3a4f5c8a9b7d6e3f", [0x22; 32]),
            Gate::nonexistent(2, "Assinatura", "bundle Sigstore ausente"),
            Gate::nonexistent(3, "Inclusão", "sem prova de inclusão"),
        ];

        let events = vec![
            WormEvent {
                sequence: 1247,
                kind: WormEventKind::Boot,
                summary: "Arkhe OS inicializado".into(),
                cid: "bafkr4i7x2m9q3k5n8p1t4v6w".into(),
                timestamp_ns: 1_700_000_000_000_000_000,
                payload_hex: None,
            },
            WormEvent {
                sequence: 1248,
                kind: WormEventKind::VerifyOk,
                summary: "arkhe.gguf verificado (4/4 gates)".into(),
                cid: "bafkr4i9d8f7g6h5j4k3l2m1n".into(),
                timestamp_ns: 1_700_000_120_000_000_000,
                payload_hex: None,
            },
            WormEvent {
                sequence: 1249,
                kind: WormEventKind::VerifyFail,
                summary: "phi-3.5 rejeitado (hash mismatch)".into(),
                cid: "bafkr4i0a1b2c3d4e5f6g7h8j".into(),
                timestamp_ns: 1_700_000_180_000_000_000,
                payload_hex: Some("de616465".into()),
            },
            WormEvent {
                sequence: 1250,
                kind: WormEventKind::IdentityDisruption,
                summary: "IDE detectado em ciclo 42".into(),
                cid: "bafkr4i1a2b3c4d5e6f7g8h9k".into(),
                timestamp_ns: 1_700_000_240_000_000_000,
                payload_hex: None,
            },
        ];

        let invariants = vec![
            Invariant {
                id: "INV-AI-01".into(),
                statement: "Todo contexto tem record_hash verificável".into(),
                falsifier: "Contexto sem record_hash".into(),
                category: InvariantCategory::Auditability,
                status: ArkheStatus::Verified,
            },
            Invariant {
                id: "INV-AI-02".into(),
                statement: "Contexto vazio é rejeitado".into(),
                falsifier: "Context::new(vec![]) retorna Ok".into(),
                category: InvariantCategory::Safety,
                status: ArkheStatus::Verified,
            },
            Invariant {
                id: "INV-AI-07".into(),
                statement: "Toda inferência tem record_hash".into(),
                falsifier: "InferenceResult sem hash".into(),
                category: InvariantCategory::Auditability,
                status: ArkheStatus::Verified,
            },
            Invariant {
                id: "INV-AI-08".into(),
                statement: "Âncora de confiança obrigatória".into(),
                falsifier: "Inferência sem âncora".into(),
                category: InvariantCategory::Safety,
                status: ArkheStatus::Verified,
            },
            Invariant {
                id: "INV-AI-10".into(),
                statement: "Nenhuma inferência usa modelo não-verificado".into(),
                falsifier: "Backend chamado com modelo não-verificado".into(),
                category: InvariantCategory::Cryptography,
                status: ArkheStatus::Verified,
            },
            Invariant {
                id: "INV-AI-V-04".into(),
                statement: "Gate 2 verifica política de identidade".into(),
                falsifier: "Identidade divergente aceita".into(),
                category: InvariantCategory::Cryptography,
                status: ArkheStatus::Nonexistent,
            },
            Invariant {
                id: "INV-EGO-01".into(),
                statement: "Violação produz estado != Coherent".into(),
                falsifier: "observe retorna Coherent".into(),
                category: InvariantCategory::Safety,
                status: ArkheStatus::Verified,
            },
            Invariant {
                id: "INV-EXEC-04".into(),
                statement: "Falha de criação é fail-closed".into(),
                falsifier: "Especificação inválida aceita".into(),
                category: InvariantCategory::Safety,
                status: ArkheStatus::Verified,
            },
            Invariant {
                id: "INV-META-01".into(),
                statement: "Todo artefato cujo nome declara verificação precisa poder falhar"
                    .into(),
                falsifier: "Script de verificação passa sob entrada adversarial".into(),
                category: InvariantCategory::Governance,
                status: ArkheStatus::Partial,
            },
            Invariant {
                id: "INV-REPLAY-04".into(),
                statement: "Entrada expirada é rejeitada".into(),
                falsifier: "get aceita entrada expirada".into(),
                category: InvariantCategory::Safety,
                status: ArkheStatus::Verified,
            },
        ];

        Self {
            state,
            gates,
            events,
            invariants,
        }
    }
}

impl DataSource for MockDataSource {
    fn connection_info(&self) -> ConnectionInfo {
        ConnectionInfo::demo()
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

    fn estimate_cost(&self, prompt: &str, _capability: &str) -> CostEstimate {
        let tokens = (prompt.chars().count() / 4).max(1);
        let estimated = (tokens as f64 / 1000.0) * 0.001;
        let available = self.state.budget_total - self.state.budget_used;
        CostEstimate {
            estimated_cost: estimated,
            budget_available: available,
            exceeds: estimated > available,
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
        })
    }
}
