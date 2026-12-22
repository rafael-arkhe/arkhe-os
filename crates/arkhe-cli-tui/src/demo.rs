use crate::data::{
    ArkheStatus, ArtifactItem, ArtifactKind, BudgetStatus, ConnectionInfo, CostEstimate,
    DataSource, Gate, GlobalState, GovernanceProposal, InferenceResult, Invariant,
    InvariantCategory, TelemetryCapabilities, WormEvent, WormEventKind,
};

/// Versão explícita do simulador de demonstração (`--demo`).
pub const DEMO_SIMULATOR_VERSION: &str = "v1.0";

/// Simulador explícito de demonstração (`--demo`) para pré-visualização local da TUI.
///
/// Todos os dados são sintéticos e marcados com `DataSourceMode::Demo` e `is_demo: true`.
#[derive(Debug, Default, Clone)]
pub struct DemoDataSource {
    pub version: &'static str,
    pub state: GlobalState,
    pub gates: Vec<Gate>,
    pub events: Vec<WormEvent>,
    pub invariants: Vec<Invariant>,
    pub artifacts: Vec<ArtifactItem>,
    pub proposals: Vec<GovernanceProposal>,
}

impl DemoDataSource {
    pub fn v1_0() -> Self {
        let state = GlobalState {
            status: ArkheStatus::Partial,
            trust_anchor: Some("did:arkhe:anchor-2026-10-01".into()),
            budget: BudgetStatus::from_amounts(1.80, 100.0),
            last_check_ns: Some(120_000_000_000),
            components_up: 2,
            gates_ok: 2,
            gates_total: 4,
            invariants_ok: 8,
            invariants_total: 10,
            events_total: 1247,
            acal: None,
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

        let artifacts = vec![
            ArtifactItem {
                id: "art-llama3-8b".into(),
                name: "llama3-8b.safetensors".into(),
                kind: ArtifactKind::AiModel,
                size_bytes: 4_939_212_390,
                status: ArkheStatus::Verified,
                hash: Some(
                    "3a4f5c8a9b7d6e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a3b2c1d0e9f".into(),
                ),
                detail: "4/4 gates verificados · assinatura ML-DSA-65 e inclusão Rekor válidas"
                    .into(),
            },
            ArtifactItem {
                id: "art-core-squashfs".into(),
                name: "core-base.squashfs".into(),
                kind: ArtifactKind::SquashFs,
                size_bytes: 1_288_490_188,
                status: ArkheStatus::Verified,
                hash: Some(
                    "9822626ecb93d38a4f1e5c8a9b7d6e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7d".into(),
                ),
                detail: "Imagem SquashFS imutável verificada com prova de inclusão Merkle".into(),
            },
            ArtifactItem {
                id: "art-qwen-gguf".into(),
                name: "qwen-1.5b.gguf".into(),
                kind: ArtifactKind::AiModel,
                size_bytes: 1_932_735_283,
                status: ArkheStatus::Partial,
                hash: Some(
                    "7c8a9b7d4a8b2c1f0e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f".into(),
                ),
                detail: "Gates 0 e 1 verificados; prova de inclusão Rekor pendente".into(),
            },
            ArtifactItem {
                id: "art-untrusted-pkg".into(),
                name: "untrusted-plugin.pkg".into(),
                kind: ArtifactKind::Package,
                size_bytes: 524_288_000,
                status: ArkheStatus::Failed,
                hash: Some(
                    "deadbeef00112233445566778899aabbccddeeff00112233445566778899aabb".into(),
                ),
                detail: "Falha no Gate 1: divergência de digest BLAKE3 (hash_mismatch)".into(),
            },
            ArtifactItem {
                id: "art-staging-pkg".into(),
                name: "telemetry-agent.pkg".into(),
                kind: ArtifactKind::Package,
                size_bytes: 48_234_496,
                status: ArkheStatus::Pending,
                hash: Some(
                    "5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1f0e9d8c7b6a5f4e".into(),
                ),
                detail: "Aguardando verificação de assinatura no pipeline de 4 gates".into(),
            },
            ArtifactItem {
                id: "art-missing-bundle".into(),
                name: "legacy-initrd.squashfs".into(),
                kind: ArtifactKind::SquashFs,
                size_bytes: 314_572_800,
                status: ArkheStatus::Nonexistent,
                hash: None,
                detail: "Sem manifesto ou hash criptográfico registrado no ledger".into(),
            },
            ArtifactItem {
                id: "art-quarantined-model".into(),
                name: "exp-policy-v0.gguf".into(),
                kind: ArtifactKind::AiModel,
                size_bytes: 858_993_459,
                status: ArkheStatus::Blocked,
                hash: Some(
                    "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff".into(),
                ),
                detail: "Isolado por política INV-AI-10: tráfego de inferência bloqueado".into(),
            },
        ];

        let proposals = vec![
            GovernanceProposal {
                id: "#PROP-89".into(),
                title: "Atualizar chave de trust anchor em validator-02".into(),
                signatures: 3,
                quorum_required: GovernanceProposal::DEFAULT_QUORUM_REQUIRED,
                total_signers: GovernanceProposal::DEFAULT_TOTAL_SIGNERS,
                status: ArkheStatus::Pending,
                evidence_hash: Some(
                    "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90".into(),
                ),
                evidence_summary:
                    "3 de 7 assinaturas coletadas; falta 1 assinatura válida para atingir quórum 4/7."
                        .into(),
            },
            GovernanceProposal {
                id: "#PROP-88".into(),
                title: "Alterar orçamento padrão de inferência verificável".into(),
                signatures: 5,
                quorum_required: GovernanceProposal::DEFAULT_QUORUM_REQUIRED,
                total_signers: GovernanceProposal::DEFAULT_TOTAL_SIGNERS,
                status: ArkheStatus::Verified,
                evidence_hash: Some(
                    "f0e1d2c3b4a5968778695a4b3c2d1e0ff0e1d2c3b4a5968778695a4b3c2d1e0f".into(),
                ),
                evidence_summary:
                    "Quórum 5/7 atingido e registrado no WormGraph com recibo assinado.".into(),
            },
            GovernanceProposal {
                id: "#PROP-87".into(),
                title: "Isolar modelo experimental sem prova Rekor".into(),
                signatures: 2,
                quorum_required: GovernanceProposal::DEFAULT_QUORUM_REQUIRED,
                total_signers: GovernanceProposal::DEFAULT_TOTAL_SIGNERS,
                status: ArkheStatus::Blocked,
                evidence_hash: Some(
                    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
                ),
                evidence_summary:
                    "Execução bloqueada aguardando auditoria de conformidade INV-META-01.".into(),
            },
        ];

        Self {
            version: DEMO_SIMULATOR_VERSION,
            state,
            gates,
            events,
            invariants,
            artifacts,
            proposals,
        }
    }

    pub fn version(&self) -> &'static str {
        self.version
    }
}

impl DataSource for DemoDataSource {
    fn connection_info(&self) -> ConnectionInfo {
        ConnectionInfo::demo()
    }

    fn capabilities(&self) -> TelemetryCapabilities {
        TelemetryCapabilities::full()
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
mod tests {
    use super::*;
    use crate::data::DataSourceMode;

    #[test]
    fn demo_simulator_exposes_explicit_v1_0_version() {
        let demo = DemoDataSource::v1_0();
        assert_eq!(demo.version(), "v1.0");
        assert_eq!(demo.connection_info().mode, DataSourceMode::Demo);
        assert!(demo.is_demo());
    }
}
