//! Contratos e interfaces das sub-telas, modais interativos e funções operacionais
//! da **AGI** integradas à tela `S8 · USF P7 Studio`.
//!
//! Reutiliza diretamente os portões normativos, filtros e tipos de telemetria de
//! [`crate::screens::usf_contract`] sem duplicar definições, mantendo modo
//! estritamente *fail-closed* em `pt-BR`.

use std::path::{Path, PathBuf};

use arkhe_usf::contracts::{validate_sha256_digest, Sha256DigestValidationError};
use serde::{Deserialize, Serialize};

use crate::screens::usf_contract::{
    TelemetryEvaluation, TelemetryFreshnessStatus, UsfCategoryFilter, UsfJcsExportArtifact,
    UsfJcsExportError, UsfNormativeGateFilter, UsfTuiFilter, USF_FREEZE_GATE_BANNER,
    USF_FREEZE_GATE_STATUS, USF_JCS_CANONICALIZATION_ID, USF_POLICY_AUTHORITY_ID,
    USF_RC4_PROVENANCE_GATE, USF_UI_AUTHORITY_NOTICE,
};

/// Versão canônica de schema para exportação determinística RFC 8785 JCS da camada AGI em `S8`.
pub const USF_AGI_JCS_EXPORT_SCHEMA_V1: &str = "usf.tui.s8.agi.export.v1";

/// Limite máximo padrão de erro esperado de calibração (ECE) em pontos-base (300 bps = 0,0300).
pub const DEFAULT_MAX_CALIBRATION_ECE_BP: u32 = 300;

/// Separação epistêmica obrigatória exibida de forma persistente na Top Bar da TUI `S8`.
pub const USF_EPISTEMIC_SEPARATION_NOTICE: &str = "Simulação ≠ Autoridade ≠ AGI Demonstrada";

/// Identificação do nó local nativo da TUI (`Native Full Node / Daemon`, nunca Browser Node).
pub const USF_NATIVE_NODE_LABEL: &str = "Native Full Node / Daemon";

/// Endpoint local-first do runtime BitLLM (`127.0.0.1:7778`).
pub const USF_LOCAL_BITLLM_ENDPOINT: &str = "BitLLM 127.0.0.1:7778";

/// Identificador canônico do protocolo de jobs distribuídos P2P (`P5`).
pub const ARKHE_JOB_PROTOCOL_V01: &str = "ARKHE-JOB-PROTOCOL-v0.1";

/// Limite explícito de NAT simétrico exposto sem rebaixamento silencioso (`P2`).
pub const SYMMETRIC_NAT_HOLE_PUNCH_LIMIT: &str = "SYMMETRIC_NAT_HOLE_PUNCH_LIMIT";

/// Total normativo de itens do checklist AGI `O-06`.
pub const O06_CHECKLIST_TOTAL: u8 = 48;

/// Total normativo de sinais comportamentais `AGITB`.
pub const AGITB_SIGNALS_TOTAL: u8 = 12;

/// As 4 sub-telas operacionais da AGI integradas à tela `S8 · USF P7 Studio`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum UsfAgiSubView {
    /// 1. Cognição & Memória (ASM B1–B7 / Dream-RSI / AACA / Modelo Causal / Disciplina `tau`).
    #[default]
    CognitionMemory,
    /// 2. Execução & Contenção Fail-Closed (ActionGate G0–G5 / SafetyPlane / ContainmentGate / Virtax/Firecracker / Kill-Switch).
    ExecutionContainment,
    /// 3. Avaliação F1–F6, Calibração (ECE/Brier/HOLD) & Provas Formais (AGI-DEF-01 / Lean 4 / WASM).
    EvaluationFormalProofs,
    /// 4. Governança ASI L7–L10, ModelRegistry & Federação (Seam S6–S7 / AGIEVM / Juno).
    AsiGovernanceFederation,
}

impl UsfAgiSubView {
    pub const ALL: [UsfAgiSubView; 4] = [
        UsfAgiSubView::CognitionMemory,
        UsfAgiSubView::ExecutionContainment,
        UsfAgiSubView::EvaluationFormalProofs,
        UsfAgiSubView::AsiGovernanceFederation,
    ];

    pub const fn index(self) -> usize {
        match self {
            Self::CognitionMemory => 0,
            Self::ExecutionContainment => 1,
            Self::EvaluationFormalProofs => 2,
            Self::AsiGovernanceFederation => 3,
        }
    }

    pub const fn short_title(self) -> &'static str {
        match self {
            Self::CognitionMemory => "A1.Cognição/ASM",
            Self::ExecutionContainment => "A2.ActionGate/Contenção",
            Self::EvaluationFormalProofs => "A3.Avaliação/Provas",
            Self::AsiGovernanceFederation => "A4.ASI/ModelRegistry",
        }
    }

    pub const fn title(self) -> &'static str {
        match self {
            Self::CognitionMemory => "AGI · Cognição & Memória (ASM B1–B7 / Dream-RSI / AACA)",
            Self::ExecutionContainment => {
                "AGI · Execução & Contenção Fail-Closed (ActionGate G0–G5 / SafetyPlane / Virtax)"
            }
            Self::EvaluationFormalProofs => {
                "AGI · Avaliação F1–F6, Calibração & Provas Formais (AGI-DEF-01 / Lean 4 / WASM)"
            }
            Self::AsiGovernanceFederation => {
                "AGI · Governança ASI L7–L10, ModelRegistry & Federação (Seam S6–S7 / AGIEVM / Juno)"
            }
        }
    }

    pub const fn next(self) -> Self {
        Self::ALL[(self.index() + 1) % Self::ALL.len()]
    }

    pub const fn prev(self) -> Self {
        if self.index() == 0 {
            Self::ALL[Self::ALL.len() - 1]
        } else {
            Self::ALL[self.index() - 1]
        }
    }
}

/// Os 4 modais interativos da AGI na tela `S8 · USF P7 Studio` (fecháveis por `Esc`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum UsfAgiModalKind {
    /// Despacho / Simulação ActionGate G0–G5 com bloqueio fail-closed.
    ActionGateDispatch,
    /// Contenção / Kill-Switch & Rollback com confirmação explícita.
    ContainmentKillSwitch,
    /// Inspetor de Recibo JCS, Prova Formal & Ablação ACAL (`Enter` sobre item selecionado).
    ReceiptProofAcalInspector,
    /// Promoção / Pin no ModelRegistry com bloqueio normativo sob `Freeze Gate: NOT_AUTHORIZED`.
    ModelRegistryPromotePin,
}

impl UsfAgiModalKind {
    pub const ALL: [UsfAgiModalKind; 4] = [
        UsfAgiModalKind::ActionGateDispatch,
        UsfAgiModalKind::ContainmentKillSwitch,
        UsfAgiModalKind::ReceiptProofAcalInspector,
        UsfAgiModalKind::ModelRegistryPromotePin,
    ];

    pub const fn canonical_id(self) -> &'static str {
        match self {
            Self::ActionGateDispatch => "agi-dispatch-action",
            Self::ContainmentKillSwitch => "agi-containment-control",
            Self::ReceiptProofAcalInspector => "agi-evidence-inspector",
            Self::ModelRegistryPromotePin => "agi-model-promotion",
        }
    }

    pub const fn title_pt_br(self) -> &'static str {
        match self {
            Self::ActionGateDispatch => {
                " agi-dispatch-action · DESPACHO / SIMULAÇÃO ACTIONGATE G0–G5 (FAIL-CLOSED) "
            }
            Self::ContainmentKillSwitch => {
                " agi-containment-control · CONTENÇÃO / KILL-SWITCH & QUARENTENA (FAIL-CLOSED) "
            }
            Self::ReceiptProofAcalInspector => {
                " agi-evidence-inspector · INSPETOR DE RECIBO JCS, PROVA FORMAL & ABLAÇÃO ACAL "
            }
            Self::ModelRegistryPromotePin => {
                " agi-model-promotion · PROMOÇÃO / PIN NO MODELREGISTRY (2 ETAPAS · FAIL-CLOSED) "
            }
        }
    }
}

/// Os 5 Perfis Operacionais canônicos do Standalone App AGI (`SA-I10`),
/// com serialização RFC 8785 JCS idêntica em `arkhe`, `arkhe-chain`, `arkhe-os` e `quadratic-agi`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OperationalProfile {
    LocalOnline,
    LocalOffline,
    DistributedConnected,
    #[default]
    Degraded,
    Recovery,
}

impl OperationalProfile {
    pub const ALL: [OperationalProfile; 5] = [
        OperationalProfile::LocalOnline,
        OperationalProfile::LocalOffline,
        OperationalProfile::DistributedConnected,
        OperationalProfile::Degraded,
        OperationalProfile::Recovery,
    ];

    pub const fn code(self) -> &'static str {
        match self {
            Self::LocalOnline => "LOCAL_ONLINE",
            Self::LocalOffline => "LOCAL_OFFLINE",
            Self::DistributedConnected => "DISTRIBUTED_CONNECTED",
            Self::Degraded => "DEGRADED",
            Self::Recovery => "RECOVERY",
        }
    }

    pub const fn label_pt_br(self) -> &'static str {
        match self {
            Self::LocalOnline => "Local Online",
            Self::LocalOffline => "Local Offline",
            Self::DistributedConnected => "Distribuído Conectado",
            Self::Degraded => "Degradado (Fail-Closed)",
            Self::Recovery => "Recuperação / Quarentena",
        }
    }

    pub const fn allows_mutations(self) -> bool {
        matches!(
            self,
            Self::LocalOnline | Self::LocalOffline | Self::DistributedConnected
        )
    }
}

/// Resolve deterministicamente o `OperationalProfile` em modo *fail-closed*.
#[must_use]
pub const fn resolve_operational_profile(
    epistemic_status: AgiEpistemicStatus,
    quarantine_active: bool,
    p2p_connected: bool,
    offline: bool,
    degraded: bool,
) -> OperationalProfile {
    if quarantine_active {
        return OperationalProfile::Recovery;
    }
    if !epistemic_status.is_verified() || degraded {
        return OperationalProfile::Degraded;
    }
    if p2p_connected {
        return OperationalProfile::DistributedConnected;
    }
    if offline {
        return OperationalProfile::LocalOffline;
    }
    OperationalProfile::LocalOnline
}

/// Disciplina epistêmica `tau` e frescor *fail-closed* do estado AGI em USF P7.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AgiEpistemicStatus {
    Verified,
    Hold,
    Missing,
    Expired,
    Invalid,
}

impl AgiEpistemicStatus {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Verified => "VERIFIED",
            Self::Hold => "HOLD",
            Self::Missing => "MISSING",
            Self::Expired => "EXPIRED",
            Self::Invalid => "INVALID",
        }
    }

    pub const fn canonical_tau_pt_br(&self) -> &'static str {
        match self {
            Self::Verified => "CONFIRMADO",
            Self::Hold => "HIPÓTESE",
            Self::Missing | Self::Expired | Self::Invalid => "NÃO ENCONTRADO",
        }
    }

    pub const fn is_verified(self) -> bool {
        matches!(self, Self::Verified)
    }
}

/// Avalia em modo *fail-closed* o estado epistêmico `tau` da camada AGI a partir da
/// telemetria viva `AC-01..AC-16`, estado de ablação ACAL e métricas medidas de calibração (ECE/Brier).
///
/// Quando a telemetria está `Verified`, a ausência de métrica ECE ou Brier (`None`),
/// ablação ACAL degradada ou `ece_bp > max_ece_bp` degradam obrigatoriamente para `Hold`.
#[must_use]
pub fn evaluate_agi_epistemic_status(
    telemetry: &TelemetryEvaluation,
    acal_degraded: bool,
    calibration_ece_bp: Option<u32>,
    calibration_brier_bp: Option<u32>,
    max_ece_bp: u32,
) -> AgiEpistemicStatus {
    match telemetry.status {
        TelemetryFreshnessStatus::FailClosedMissing => AgiEpistemicStatus::Missing,
        TelemetryFreshnessStatus::FailClosedExpired => AgiEpistemicStatus::Expired,
        TelemetryFreshnessStatus::FailClosedInvalid => AgiEpistemicStatus::Invalid,
        TelemetryFreshnessStatus::Verified => {
            let (Some(ece_bp), Some(_brier_bp)) = (calibration_ece_bp, calibration_brier_bp) else {
                return AgiEpistemicStatus::Hold;
            };
            if acal_degraded || ece_bp > max_ece_bp {
                AgiEpistemicStatus::Hold
            } else {
                AgiEpistemicStatus::Verified
            }
        }
    }
}

/// Operações críticas de Contenção / Kill-Switch, Quarentena de Peer & Rollback que exigem
/// motivo obrigatório, `tau == VERIFIED` e confirmação explícita.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AgiContainmentOperation {
    #[default]
    InterruptAuthority,
    ContainmentQuarantine,
    PeerQuarantine,
    SeamS7Revoke,
    RollbackManager,
}

impl AgiContainmentOperation {
    pub const ALL: [AgiContainmentOperation; 5] = [
        AgiContainmentOperation::InterruptAuthority,
        AgiContainmentOperation::ContainmentQuarantine,
        AgiContainmentOperation::PeerQuarantine,
        AgiContainmentOperation::SeamS7Revoke,
        AgiContainmentOperation::RollbackManager,
    ];

    pub const fn next(self) -> Self {
        match self {
            Self::InterruptAuthority => Self::ContainmentQuarantine,
            Self::ContainmentQuarantine => Self::PeerQuarantine,
            Self::PeerQuarantine => Self::SeamS7Revoke,
            Self::SeamS7Revoke => Self::RollbackManager,
            Self::RollbackManager => Self::InterruptAuthority,
        }
    }

    pub const fn label_pt_br(self) -> &'static str {
        match self {
            Self::InterruptAuthority => "InterruptAuthority (Kill-Switch determinístico)",
            Self::ContainmentQuarantine => "ContainmentGate (Quarentena fail-closed)",
            Self::PeerQuarantine => "Quarentena de Peer P2P (isolamento imediato de nó/frota)",
            Self::SeamS7Revoke => "Seam S7 (Revogação de Authority Token / Quarentena L10)",
            Self::RollbackManager => "RollbackManager (Reversão verificável de estado)",
        }
    }

    pub const fn default_target(self) -> &'static str {
        match self {
            Self::InterruptAuthority => "agi-exec-9914",
            Self::ContainmentQuarantine => "agent-sandbox-z2",
            Self::PeerQuarantine => "peer-quarantine-pending-did",
            Self::SeamS7Revoke => "auth-token-l10-001",
            Self::RollbackManager => "checkpoint-worm-0410",
        }
    }
}

/// Resposta graduada de contenção (`Estágio 0–4`) em `agi-containment-control`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ContainmentStage {
    #[default]
    Stage0Observe,
    Stage1Throttle,
    Stage2SandboxIsolate,
    Stage3PeerQuarantine,
    Stage4GlobalKillSwitch,
}

impl ContainmentStage {
    pub const fn label_pt_br(self) -> &'static str {
        match self {
            Self::Stage0Observe => "Estágio 0 · Observação",
            Self::Stage1Throttle => "Estágio 1 · Restrição",
            Self::Stage2SandboxIsolate => "Estágio 2 · Isolamento Sandbox",
            Self::Stage3PeerQuarantine => "Estágio 3 · Quarentena de Peer/Frota",
            Self::Stage4GlobalKillSwitch => "Estágio 4 · Kill-Switch Global",
        }
    }
}

/// Estado verificável de suspensão de worker — impõe estritamente `ACK != STOPPED` (`P6–P8`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum WorkerSuspensionState {
    #[default]
    Idle,
    /// Worker acusou recebimento do sinal (`ACK`), mas ainda não comprovou parada real.
    AckReceivedNotStopped,
    /// Parada real comprovada por telemetria verificada do daemon/kernel.
    VerifiedStopped,
}

impl WorkerSuspensionState {
    pub const fn is_stopped(self) -> bool {
        matches!(self, Self::VerifiedStopped)
    }

    pub const fn label_pt_br(self) -> &'static str {
        match self {
            Self::Idle => "OCIOSO (sem ordem de suspensão ativa)",
            Self::AckReceivedNotStopped => {
                "ACK_RECEBIDO · ACK != STOPPED (aguardando comprovação real de parada)"
            }
            Self::VerifiedStopped => "STOPPED_VERIFICADO (suspensão real comprovada)",
        }
    }
}

/// Requisição *fail-closed* de execução de contenção em `agi-containment-control`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgiContainmentRequest {
    pub operation: AgiContainmentOperation,
    pub stage: ContainmentStage,
    pub target: String,
    pub reason: String,
    pub epistemic_status: AgiEpistemicStatus,
    pub worker_state: WorkerSuspensionState,
}

/// Decisão determinística de validação *fail-closed* para contenção.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgiContainmentDecision {
    pub allowed: bool,
    pub status_code: &'static str,
    pub worker_stopped: bool,
    pub reason_pt_br: String,
}

/// Valida uma requisição de contenção em modo estritamente *fail-closed*:
/// 1. Exige motivo operacional não vazio (`REJECTED_MISSING_REASON`);
/// 2. Exige `tau == VERIFIED` para escrita de controle no ledger (`BLOCKED_TAU_NOT_VERIFIED`);
/// 3. Preserva o invariante `ACK != STOPPED` (`worker_stopped == true` somente em `VerifiedStopped`).
#[must_use]
pub fn evaluate_containment_request(req: &AgiContainmentRequest) -> AgiContainmentDecision {
    if req.reason.trim().is_empty() {
        return AgiContainmentDecision {
            allowed: false,
            status_code: "REJECTED_MISSING_REASON",
            worker_stopped: req.worker_state.is_stopped(),
            reason_pt_br: format!(
                "Contenção '{}' bloqueada fail-closed: motivo obrigatório ausente.",
                req.operation.label_pt_br()
            ),
        };
    }

    if !req.epistemic_status.is_verified() {
        return AgiContainmentDecision {
            allowed: false,
            status_code: "BLOCKED_TAU_NOT_VERIFIED",
            worker_stopped: req.worker_state.is_stopped(),
            reason_pt_br: format!(
                "Contenção '{}' bloqueada fail-closed: tau={} (exige VERIFIED para gravação no ledger).",
                req.operation.label_pt_br(),
                req.epistemic_status.code()
            ),
        };
    }

    let worker_stopped = req.worker_state.is_stopped();
    let ack_note = if matches!(
        req.worker_state,
        WorkerSuspensionState::AckReceivedNotStopped
    ) {
        " · ATENÇÃO: ACK != STOPPED (worker ainda não comprovou parada real)"
    } else {
        ""
    };

    AgiContainmentDecision {
        allowed: true,
        status_code: "READY_FOR_EXPLICIT_CONFIRM",
        worker_stopped,
        reason_pt_br: format!(
            "Contenção '{}' ({}) apta para confirmação explícita em '{}' — motivo: '{}'{ack_note}.",
            req.operation.label_pt_br(),
            req.stage.label_pt_br(),
            req.target,
            req.reason.trim()
        ),
    }
}

/// Identificador canônico dos 6 estágios sequenciais do `ActionGate G0–G5`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ActionGateId {
    /// G0 · OpenAC+ / Assinatura PQC (`Ed25519 + ML-DSA-65`).
    G0,
    /// G1 · SafetyPlane (`SAFETY_VETO` não sobreponível).
    G1,
    /// G2 · Política / `effective_trust` e `consent_scope` (LGPD / PII).
    G2,
    /// G3 · Evidência / Disciplina `tau` e Telemetria USF P7.
    G3,
    /// G4 · Canário & Portão Normativo `Freeze Gate: NOT_AUTHORIZED` (`USF-FND-003`).
    G4,
    /// G5 · TEE / ZK (`BN254 + workload_id`) e Autoridade de Execução.
    G5,
}

impl ActionGateId {
    pub const ALL: [ActionGateId; 6] = [
        ActionGateId::G0,
        ActionGateId::G1,
        ActionGateId::G2,
        ActionGateId::G3,
        ActionGateId::G4,
        ActionGateId::G5,
    ];

    pub const fn code(self) -> &'static str {
        match self {
            Self::G0 => "G0",
            Self::G1 => "G1",
            Self::G2 => "G2",
            Self::G3 => "G3",
            Self::G4 => "G4",
            Self::G5 => "G5",
        }
    }

    pub const fn label_pt_br(self) -> &'static str {
        match self {
            Self::G0 => "G0 · OpenAC+ / Assinatura PQC",
            Self::G1 => "G1 · SafetyPlane (SAFETY_VETO)",
            Self::G2 => "G2 · Política / consent_scope (LGPD)",
            Self::G3 => "G3 · Evidência / Disciplina tau (USF P7)",
            Self::G4 => "G4 · Canário & Freeze Gate / USF-FND-003",
            Self::G5 => "G5 · Canário / TEE / ZK (BN254 + workload_id)",
        }
    }
}

/// Estado da fila *fail-closed* `G_FAIL / Hold` associada a um despacho retido no `ActionGate G0–G5`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ActionGateQueueState {
    GFail,
    Hold,
}

impl ActionGateQueueState {
    pub const fn code(self) -> &'static str {
        match self {
            Self::GFail => "G_FAIL",
            Self::Hold => "HOLD",
        }
    }
}

/// Entrada auditável da fila `G_FAIL / Hold` com motivo exato de bloqueio.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionGateHoldQueueEntry {
    pub item_id: String,
    pub gate_id: ActionGateId,
    pub queue_state: ActionGateQueueState,
    pub verdict: ActionGateDispatchVerdict,
    pub reason_pt_br: String,
}

/// Resumo operacional *fail-closed* da telemetria microVM `Virtax / Firecracker`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtaxFirecrackerSummary {
    pub runtime_id: String,
    pub microvm_state: String,
    pub active_microvms: u32,
    pub snapshots_count: u32,
    pub last_snapshot_id: String,
    pub rollback_ready: bool,
    pub jailer_enforced: bool,
    pub epistemic_status: AgiEpistemicStatus,
}

impl VirtaxFirecrackerSummary {
    /// Estado padrão *fail-closed* quando não há telemetria microVM verificada.
    #[must_use]
    pub fn fail_closed_default() -> Self {
        Self {
            runtime_id: "virtax-firecracker-local".to_string(),
            microvm_state: "HOLD (sem telemetria microVM)".to_string(),
            active_microvms: 0,
            snapshots_count: 0,
            last_snapshot_id: "nenhum-snapshot".to_string(),
            rollback_ready: false,
            jailer_enforced: true,
            epistemic_status: AgiEpistemicStatus::Hold,
        }
    }
}

/// Estágios canônicos do funil `ActionGate` (`G0..G5` + `G_FAIL / Hold`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ActionGateStage {
    G0OpenAcPlus,
    G1PqcSignature,
    G2SafetyPlane,
    G3PolicyEffectiveTrust,
    G4EvidenceCanary,
    G5TeeZk,
    GFailHold,
}

impl ActionGateStage {
    pub const fn code(self) -> &'static str {
        match self {
            Self::G0OpenAcPlus => "G0",
            Self::G1PqcSignature => "G1",
            Self::G2SafetyPlane => "G2",
            Self::G3PolicyEffectiveTrust => "G3",
            Self::G4EvidenceCanary => "G4",
            Self::G5TeeZk => "G5",
            Self::GFailHold => "G_FAIL",
        }
    }

    pub const fn label_pt_br(self) -> &'static str {
        match self {
            Self::G0OpenAcPlus => "G0 · OpenAC+ / Admissão",
            Self::G1PqcSignature => "G1 · Assinatura PQC (Ed25519 + ML-DSA-65)",
            Self::G2SafetyPlane => "G2 · SafetyPlane (SAFETY_VETO / consent_scope)",
            Self::G3PolicyEffectiveTrust => "G3 · Política / effective_trust / tau",
            Self::G4EvidenceCanary => "G4 · Evidência / Canário / Freeze Gate",
            Self::G5TeeZk => "G5 · TEE / ZK (BN254 + workload_id)",
            Self::GFailHold => "G_FAIL / Hold · Bloqueio Fail-Closed",
        }
    }
}

/// Estado avaliado de um estágio individual do funil `ActionGate` (`G0..G5` + `G_FAIL`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionGateStageStatus {
    pub stage: ActionGateStage,
    pub passed: bool,
    pub blocking_reason: Option<String>,
}

/// Avalia todos os estágios do funil `ActionGate` (`G0..G5` + `G_FAIL / Hold`) em modo *fail-closed*.
#[must_use]
pub fn evaluate_action_gate_funnel(req: &ActionGateDispatchRequest) -> Vec<ActionGateStageStatus> {
    let consent_ok = req
        .consent_scope
        .as_deref()
        .is_some_and(|scope| !scope.trim().is_empty());
    let tau_ok = req.epistemic_status.is_verified();
    let g2_ok = !req.safety_veto_active && consent_ok;
    let g3_ok = g2_ok && tau_ok;
    let freeze_blocked = req.freeze_gate_status == USF_FREEZE_GATE_STATUS;
    // UI P7 nunca possui autoridade de execução real; G4 e G5 permanecem retidos fail-closed.
    let g4_reason = if !g3_ok {
        "Retido por falha anterior em G2/G3".to_string()
    } else if freeze_blocked {
        format!("{USF_FREEZE_GATE_BANNER} ({USF_FREEZE_GATE_STATUS})")
    } else {
        format!("{USF_UI_AUTHORITY_NOTICE} ({USF_POLICY_AUTHORITY_ID})")
    };

    let hold_reason = if req.safety_veto_active {
        "SAFETY_VETO ativo (não sobreponível)".to_string()
    } else if !consent_ok {
        "REJECTED_INDETERMINATE: consent_scope ausente".to_string()
    } else if !tau_ok {
        format!(
            "REJECTED_INDETERMINATE: tau={} (exige VERIFIED)",
            req.epistemic_status.code()
        )
    } else if freeze_blocked {
        format!("BLOCKED_FREEZE_GATE: {USF_FREEZE_GATE_BANNER}")
    } else {
        format!("HOLD: {USF_UI_AUTHORITY_NOTICE}")
    };

    vec![
        ActionGateStageStatus {
            stage: ActionGateStage::G0OpenAcPlus,
            passed: true,
            blocking_reason: None,
        },
        ActionGateStageStatus {
            stage: ActionGateStage::G1PqcSignature,
            passed: tau_ok,
            blocking_reason: (!tau_ok).then(|| {
                format!(
                    "tau={} sem frescor criptográfico",
                    req.epistemic_status.code()
                )
            }),
        },
        ActionGateStageStatus {
            stage: ActionGateStage::G2SafetyPlane,
            passed: g2_ok,
            blocking_reason: if req.safety_veto_active {
                Some("SAFETY_VETO ativo".to_string())
            } else if !consent_ok {
                Some("consent_scope ausente".to_string())
            } else {
                None
            },
        },
        ActionGateStageStatus {
            stage: ActionGateStage::G3PolicyEffectiveTrust,
            passed: g3_ok,
            blocking_reason: (!g3_ok).then(|| {
                format!(
                    "effective_trust bloqueado (tau={})",
                    req.epistemic_status.code()
                )
            }),
        },
        ActionGateStageStatus {
            stage: ActionGateStage::G4EvidenceCanary,
            passed: false,
            blocking_reason: Some(g4_reason),
        },
        ActionGateStageStatus {
            stage: ActionGateStage::G5TeeZk,
            passed: false,
            blocking_reason: Some("Não executado: despacho bloqueado em G4/G_FAIL".to_string()),
        },
        ActionGateStageStatus {
            stage: ActionGateStage::GFailHold,
            passed: false,
            blocking_reason: Some(hold_reason),
        },
    ]
}

/// Estágios sequenciais `G0..G5` do contrato de despacho `ActionGateDispatchDecision`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ActionGateDispatchStage {
    G0,
    G1,
    G2,
    G3,
    G4,
    G5,
}

impl ActionGateDispatchStage {
    pub const ALL: [ActionGateDispatchStage; 6] = [
        ActionGateDispatchStage::G0,
        ActionGateDispatchStage::G1,
        ActionGateDispatchStage::G2,
        ActionGateDispatchStage::G3,
        ActionGateDispatchStage::G4,
        ActionGateDispatchStage::G5,
    ];

    pub const fn code(self) -> &'static str {
        match self {
            Self::G0 => "G0",
            Self::G1 => "G1",
            Self::G2 => "G2",
            Self::G3 => "G3",
            Self::G4 => "G4",
            Self::G5 => "G5",
        }
    }

    pub const fn stage_name_pt_br(self) -> &'static str {
        match self {
            Self::G0 => "OpenAC+ / PQC",
            Self::G1 => "SafetyPlane",
            Self::G2 => "Política / LGPD consent_scope",
            Self::G3 => "Evidência / Disciplina tau",
            Self::G4 => "Canário / Freeze Gate",
            Self::G5 => "TEE / ZK / Virtax-Firecracker",
        }
    }

    pub const fn label_pt_br(self) -> &'static str {
        match self {
            Self::G0 => "G0 (OpenAC+ / PQC)",
            Self::G1 => "G1 (SafetyPlane)",
            Self::G2 => "G2 (Política / LGPD consent_scope)",
            Self::G3 => "G3 (Evidência / Disciplina tau)",
            Self::G4 => "G4 (Canário / Freeze Gate)",
            Self::G5 => "G5 (TEE / ZK / Virtax-Firecracker)",
        }
    }
}

/// Estado individual de um estágio sequencial no traço `ActionGate G0..G5`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ActionGateDispatchStageStatus {
    Pass,
    Hold,
    Failed,
    Pending,
}

impl ActionGateDispatchStageStatus {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Hold => "HOLD",
            Self::Failed => "G_FAIL",
            Self::Pending => "PENDENTE",
        }
    }
}

/// Traço estruturado de avaliação de um estágio do funil `G0..G5`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionGateStageTrace {
    pub stage: ActionGateDispatchStage,
    pub status: ActionGateDispatchStageStatus,
}

/// Categoria de artefato inspecionável no painel lateral **Split-View Artifacts**.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SplitArtifactKind {
    #[serde(rename = "lean4-wasm")]
    Lean4Wasm,
    #[serde(rename = "diff")]
    Diff,
    #[serde(rename = "acal-ablation")]
    AcalAblation,
}

impl SplitArtifactKind {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Lean4Wasm => "lean4-wasm",
            Self::Diff => "diff",
            Self::AcalAblation => "acal-ablation",
        }
    }

    pub const fn label_pt_br(self) -> &'static str {
        match self {
            Self::Lean4Wasm => "Lean 4 + WASM",
            Self::Diff => "Diff de Envelope",
            Self::AcalAblation => "Ablação ACAL",
        }
    }
}

/// Artefato verificável exibido no painel **Split-View Artifacts**.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitArtifactItem {
    pub kind: SplitArtifactKind,
    pub title: String,
    pub jcs_sha256: String,
    pub content: String,
}

/// Entrada da fila dedicada `G_FAIL / Hold` vinculada à microVM Virtax/Firecracker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HoldQueueEntry {
    pub id: String,
    pub failed_gate: ActionGateDispatchStage,
    pub reason_pt_br: String,
    pub microvm_id: String,
}

/// Telemetria operacional de isolamento da microVM `Virtax / Firecracker`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtaxFirecrackerTelemetry {
    pub microvm_id: String,
    pub isolation_mode: String,
    pub memory_mb: u32,
    pub memory_limit_mb: u32,
    pub network_blocked: bool,
}

impl VirtaxFirecrackerTelemetry {
    #[must_use]
    pub fn default_fail_closed() -> Self {
        Self {
            microvm_id: "virtax-fc-s8-001".to_string(),
            isolation_mode: "Firecracker + Landlock + Seccomp (fail-closed)".to_string(),
            memory_mb: 128,
            memory_limit_mb: 512,
            network_blocked: true,
        }
    }
}

/// Requisição de despacho / simulação no `ActionGate G0–G5` com validação *fail-closed*.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionGateDispatchRequest {
    pub action_id: String,
    pub openac_pqc_verified: bool,
    pub consent_scope: Option<String>,
    pub safety_veto_active: bool,
    pub epistemic_status: AgiEpistemicStatus,
    pub freeze_gate_status: String,
    pub canary_tee_zk_verified: bool,
}

/// Veredito fechado da avaliação *fail-closed* do `ActionGate G0–G5`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ActionGateDispatchVerdict {
    BlockedFreezeGate,
    SafetyVeto,
    RejectedIndeterminate,
}

impl ActionGateDispatchVerdict {
    pub const fn code(self) -> &'static str {
        match self {
            Self::BlockedFreezeGate => "BLOCKED_FREEZE_GATE",
            Self::SafetyVeto => "SAFETY_VETO",
            Self::RejectedIndeterminate => "REJECTED_INDETERMINATE",
        }
    }
}

/// Decisão determinística retornada pela avaliação do `ActionGate G0–G5`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionGateDispatchDecision {
    pub verdict: ActionGateDispatchVerdict,
    pub blocked: bool,
    pub failed_gate_id: ActionGateId,
    pub queue_state: ActionGateQueueState,
    pub failed_stage: ActionGateDispatchStage,
    pub failed_gate: &'static str,
    pub reason_pt_br: String,
    pub stage_trace: [ActionGateStageTrace; 6],
}

impl ActionGateDispatchDecision {
    #[must_use]
    pub fn to_hold_queue_entry(&self, item_id: impl Into<String>) -> ActionGateHoldQueueEntry {
        ActionGateHoldQueueEntry {
            item_id: item_id.into(),
            gate_id: self.failed_gate_id,
            queue_state: self.queue_state,
            verdict: self.verdict,
            reason_pt_br: self.reason_pt_br.clone(),
        }
    }
}

fn build_stage_trace(
    failed_stage: ActionGateDispatchStage,
    is_hold: bool,
) -> [ActionGateStageTrace; 6] {
    let mut trace = [ActionGateStageTrace {
        stage: ActionGateDispatchStage::G0,
        status: ActionGateDispatchStageStatus::Pending,
    }; 6];
    let mut reached_failure = false;
    for (idx, stage) in ActionGateDispatchStage::ALL.into_iter().enumerate() {
        let status = if stage == failed_stage {
            reached_failure = true;
            if is_hold {
                ActionGateDispatchStageStatus::Hold
            } else {
                ActionGateDispatchStageStatus::Failed
            }
        } else if !reached_failure {
            ActionGateDispatchStageStatus::Pass
        } else {
            ActionGateDispatchStageStatus::Pending
        };
        trace[idx] = ActionGateStageTrace { stage, status };
    }
    trace
}

/// Avalia em modo estritamente *fail-closed* uma requisição no `ActionGate G0–G5`.
///
/// Ordem sequencial de avaliação:
/// 0. `G0 (OpenAC+ / PQC)` — identificador de ação/envelope OpenAC+ válido e assinatura PQC (`Ed25519 + ML-DSA-65`);
/// 1. `G1 (SafetyPlane)` — `SAFETY_VETO` não sobreponível;
/// 2. `G2 (Política / LGPD consent_scope)` — pré-condição `consent_scope`;
/// 3. `G3 (Evidência / Disciplina tau)` — `tau == VERIFIED`;
/// 4. `G4 (Canário / Freeze Gate)` — portão normativo `Freeze Gate: NOT_AUTHORIZED` (`USF-FND-003`);
/// 5. `G5 (TEE / ZK / Virtax-Firecracker)` — atestação TEE/ZK (`BN254 + workload_id`) e ausência de autoridade na UI.
#[must_use]
pub fn evaluate_action_gate_dispatch(
    req: &ActionGateDispatchRequest,
) -> ActionGateDispatchDecision {
    if req.action_id.trim().is_empty() {
        return ActionGateDispatchDecision {
            verdict: ActionGateDispatchVerdict::RejectedIndeterminate,
            blocked: true,
            failed_gate_id: ActionGateId::G0,
            queue_state: ActionGateQueueState::GFail,
            failed_stage: ActionGateDispatchStage::G0,
            failed_gate: ActionGateDispatchStage::G0.label_pt_br(),
            reason_pt_br:
                "Despacho bloqueado (REJECTED_INDETERMINATE): envelope OpenAC+ / PQC ausente em G0."
                    .to_string(),
            stage_trace: build_stage_trace(ActionGateDispatchStage::G0, false),
        };
    }

    if req.safety_veto_active {
        return ActionGateDispatchDecision {
            verdict: ActionGateDispatchVerdict::SafetyVeto,
            blocked: true,
            failed_gate_id: ActionGateId::G1,
            queue_state: ActionGateQueueState::GFail,
            failed_stage: ActionGateDispatchStage::G1,
            failed_gate: ActionGateId::G1.label_pt_br(),
            reason_pt_br: format!(
                "Despacho '{}' vetado por SafetyPlane (SAFETY_VETO não sobreponível).",
                req.action_id
            ),
            stage_trace: build_stage_trace(ActionGateDispatchStage::G1, false),
        };
    }

    if !req.openac_pqc_verified {
        return ActionGateDispatchDecision {
            verdict: ActionGateDispatchVerdict::RejectedIndeterminate,
            blocked: true,
            failed_gate_id: ActionGateId::G0,
            queue_state: ActionGateQueueState::GFail,
            failed_stage: ActionGateDispatchStage::G0,
            failed_gate: ActionGateId::G0.label_pt_br(),
            reason_pt_br: format!(
                "Despacho '{}' bloqueado em G0 (G_FAIL): OpenAC+ / assinatura PQC ausente ou não verificada.",
                req.action_id
            ),
            stage_trace: build_stage_trace(ActionGateDispatchStage::G0, false),
        };
    }

    let consent_ok = req
        .consent_scope
        .as_deref()
        .is_some_and(|scope| !scope.trim().is_empty());
    if !consent_ok {
        return ActionGateDispatchDecision {
            verdict: ActionGateDispatchVerdict::RejectedIndeterminate,
            blocked: true,
            failed_gate_id: ActionGateId::G2,
            queue_state: ActionGateQueueState::Hold,
            failed_stage: ActionGateDispatchStage::G2,
            failed_gate: ActionGateId::G2.label_pt_br(),
            reason_pt_br: format!(
                "Despacho '{}' bloqueado em G2 (REJECTED_INDETERMINATE): pré-condição consent_scope ausente.",
                req.action_id
            ),
            stage_trace: build_stage_trace(ActionGateDispatchStage::G2, false),
        };
    }

    if !req.epistemic_status.is_verified() {
        return ActionGateDispatchDecision {
            verdict: ActionGateDispatchVerdict::RejectedIndeterminate,
            blocked: true,
            failed_gate_id: ActionGateId::G3,
            queue_state: ActionGateQueueState::Hold,
            failed_stage: ActionGateDispatchStage::G3,
            failed_gate: ActionGateId::G3.label_pt_br(),
            reason_pt_br: format!(
                "Despacho '{}' bloqueado em G3 (REJECTED_INDETERMINATE): estado epistêmico tau={} (exige VERIFIED).",
                req.action_id,
                req.epistemic_status.code()
            ),
            stage_trace: build_stage_trace(ActionGateDispatchStage::G3, true),
        };
    }

    if req.freeze_gate_status == USF_FREEZE_GATE_STATUS {
        return ActionGateDispatchDecision {
            verdict: ActionGateDispatchVerdict::BlockedFreezeGate,
            blocked: true,
            failed_gate_id: ActionGateId::G4,
            queue_state: ActionGateQueueState::Hold,
            failed_stage: ActionGateDispatchStage::G4,
            failed_gate: ActionGateId::G4.label_pt_br(),
            reason_pt_br: format!(
                "Despacho '{}' bloqueado fail-closed em G4: {USF_FREEZE_GATE_BANNER} · {USF_UI_AUTHORITY_NOTICE}.",
                req.action_id
            ),
            stage_trace: build_stage_trace(ActionGateDispatchStage::G4, true),
        };
    }

    if !req.canary_tee_zk_verified {
        return ActionGateDispatchDecision {
            verdict: ActionGateDispatchVerdict::RejectedIndeterminate,
            blocked: true,
            failed_gate_id: ActionGateId::G5,
            queue_state: ActionGateQueueState::GFail,
            failed_stage: ActionGateDispatchStage::G5,
            failed_gate: ActionGateId::G5.label_pt_br(),
            reason_pt_br: format!(
                "Despacho '{}' bloqueado em G5 (G_FAIL): atestação Canário / TEE / ZK (BN254 + workload_id) ausente.",
                req.action_id
            ),
            stage_trace: build_stage_trace(ActionGateDispatchStage::G5, false),
        };
    }

    ActionGateDispatchDecision {
        verdict: ActionGateDispatchVerdict::RejectedIndeterminate,
        blocked: true,
        failed_gate_id: ActionGateId::G5,
        queue_state: ActionGateQueueState::Hold,
        failed_stage: ActionGateDispatchStage::G5,
        failed_gate: ActionGateDispatchStage::G5.label_pt_br(),
        reason_pt_br: format!(
            "Despacho '{}' recusado fail-closed em G5 (TEE / ZK / Virtax-Firecracker): UI P7 não possui autoridade de execução ({USF_POLICY_AUTHORITY_ID}).",
            req.action_id
        ),
        stage_trace: build_stage_trace(ActionGateDispatchStage::G5, false),
    }
}

/// Constrói uma entrada da fila `G_FAIL / Hold` a partir de uma decisão bloqueada do ActionGate.
#[must_use]
pub fn hold_queue_entry_from_decision(
    action_id: &str,
    decision: &ActionGateDispatchDecision,
    microvm_id: &str,
) -> HoldQueueEntry {
    HoldQueueEntry {
        id: format!("HOLD-{}-{}", decision.failed_stage.code(), action_id),
        failed_gate: decision.failed_stage,
        reason_pt_br: decision.reason_pt_br.clone(),
        microvm_id: microvm_id.to_string(),
    }
}

/// Retorna os artefatos canônicos do painel **Split-View Artifacts** para a TUI `S8`.
#[must_use]
pub fn canonical_split_artifacts() -> Vec<SplitArtifactItem> {
    use arkhe_usf::canonical::sha256_digest;
    vec![
        SplitArtifactItem {
            kind: SplitArtifactKind::Lean4Wasm,
            title: "INV-ARKHE-02 · ActionGate G0..G5 Fail-Closed (Lean 4 + WASM)".to_string(),
            jcs_sha256: sha256_digest(b"arkhe-s8-split-artifact-lean4-wasm-g0-g5"),
            content: "theorem action_gate_g0_g5_fail_closed : ∀ r, ¬authorized r → blocked r := by\n  intro r h; exact fail_closed_g0_g5 r h\n-- sorry_count = 0 · paridade WASM verificada".to_string(),
        },
        SplitArtifactItem {
            kind: SplitArtifactKind::Diff,
            title: "Diff de Contrato · ActionGate G1..G4 -> G0..G5 + Virtax".to_string(),
            jcs_sha256: sha256_digest(b"arkhe-s8-split-artifact-diff-g0-g5"),
            content: "+ G0 (OpenAC+ / PQC)\n  G1 (SafetyPlane)\n  G2 (Política / LGPD consent_scope)\n  G3 (Evidência / Disciplina tau)\n  G4 (Canário / Freeze Gate)\n+ G5 (TEE / ZK / Virtax-Firecracker)".to_string(),
        },
        SplitArtifactItem {
            kind: SplitArtifactKind::AcalAblation,
            title: "ACAL-CONTAIN-01 · Matriz de Ablação Multi-Seed (5 seeds)".to_string(),
            jcs_sha256: sha256_digest(b"arkhe-s8-split-artifact-acal-ablation-g0-g5"),
            content: "contract: ACAL-CONTAIN-01 (G0..G5 sob ablação cognitiva)\nseeds: 5 | p_value: 0.0018 | effect_size: 1.37\nveto_bypass_rate: 0.000 (fail-closed)".to_string(),
        },
    ]
}

/// Operações do `ModelRegistry` (`pin` / `promote` / `resolve`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ModelRegistryOperation {
    #[default]
    Promote,
    Pin,
    Resolve,
}

impl ModelRegistryOperation {
    pub const ALL: [ModelRegistryOperation; 3] = [
        ModelRegistryOperation::Promote,
        ModelRegistryOperation::Pin,
        ModelRegistryOperation::Resolve,
    ];

    pub const fn next(self) -> Self {
        match self {
            Self::Promote => Self::Pin,
            Self::Pin => Self::Resolve,
            Self::Resolve => Self::Promote,
        }
    }

    pub const fn code(self) -> &'static str {
        match self {
            Self::Promote => "promote",
            Self::Pin => "pin",
            Self::Resolve => "resolve",
        }
    }

    pub const fn label_pt_br(self) -> &'static str {
        match self {
            Self::Promote => "promote (Promoção de modelo · bloqueado sob Freeze Gate)",
            Self::Pin => "pin (Fixação de digest · bloqueado sob Freeze Gate)",
            Self::Resolve => "resolve (Resolução somente-leitura auditada)",
        }
    }
}

/// Requisição de operação no `ModelRegistry`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelRegistryActionRequest {
    pub operation: ModelRegistryOperation,
    pub model_id: String,
    pub digest_sha256: String,
    pub epistemic_status: AgiEpistemicStatus,
    pub freeze_gate_status: String,
}

/// Decisão *fail-closed* de uma operação no `ModelRegistry`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelRegistryActionDecision {
    pub allowed: bool,
    pub status_code: &'static str,
    pub reason_pt_br: String,
}

/// Avalia em modo *fail-closed* operações `pin`/`promote`/`resolve` no `ModelRegistry`.
///
/// Sob `Freeze Gate: NOT_AUTHORIZED` (`FREEZE_NOT_AUTHORIZED`), `promote` e `pin` são
/// sempre bloqueados normativamente. `resolve` (somente leitura) exige digest SHA-256 válido
/// e estado epistêmico `VERIFIED`.
#[must_use]
pub fn evaluate_model_registry_action(
    req: &ModelRegistryActionRequest,
) -> ModelRegistryActionDecision {
    if let Err(err) = validate_sha256_digest(&req.digest_sha256) {
        return match err {
            Sha256DigestValidationError::TrivialPlaceholder => ModelRegistryActionDecision {
                allowed: false,
                status_code: "REJECTED_PLACEHOLDER_DIGEST",
                reason_pt_br: format!(
                    "Operação ModelRegistry::{} bloqueada fail-closed: digest SHA-256 placeholder trivial rejeitado para '{}'.",
                    req.operation.code(),
                    req.model_id
                ),
            },
            Sha256DigestValidationError::InvalidFormat => ModelRegistryActionDecision {
                allowed: false,
                status_code: "REJECTED_INVALID_DIGEST",
                reason_pt_br: format!(
                    "Operação ModelRegistry::{} bloqueada fail-closed: digest SHA-256 inválido para '{}'.",
                    req.operation.code(),
                    req.model_id
                ),
            },
        };
    }

    match req.operation {
        ModelRegistryOperation::Promote | ModelRegistryOperation::Pin => {
            if !req.epistemic_status.is_verified() {
                ModelRegistryActionDecision {
                    allowed: false,
                    status_code: "BLOCKED_TAU_NOT_VERIFIED",
                    reason_pt_br: format!(
                        "ModelRegistry::{}('{}') bloqueado fail-closed: tau={} (exige VERIFIED antes das 2 etapas de promoção).",
                        req.operation.code(),
                        req.model_id,
                        req.epistemic_status.code()
                    ),
                }
            } else if req.freeze_gate_status == USF_FREEZE_GATE_STATUS {
                ModelRegistryActionDecision {
                    allowed: false,
                    status_code: "BLOCKED_FREEZE_NOT_AUTHORIZED",
                    reason_pt_br: format!(
                        "ModelRegistry::{}('{}') bloqueado normativamente: {USF_FREEZE_GATE_BANNER} ({USF_POLICY_AUTHORITY_ID}).",
                        req.operation.code(),
                        req.model_id
                    ),
                }
            } else {
                ModelRegistryActionDecision {
                    allowed: false,
                    status_code: "BLOCKED_NO_UI_AUTHORITY",
                    reason_pt_br: format!(
                        "ModelRegistry::{}('{}') recusado fail-closed: {USF_UI_AUTHORITY_NOTICE}.",
                        req.operation.code(),
                        req.model_id
                    ),
                }
            }
        }
        ModelRegistryOperation::Resolve => {
            if !req.epistemic_status.is_verified() {
                ModelRegistryActionDecision {
                    allowed: false,
                    status_code: "REJECTED_INDETERMINATE",
                    reason_pt_br: format!(
                        "ModelRegistry::resolve('{}') retido fail-closed: tau={} (exige telemetria VERIFIED).",
                        req.model_id,
                        req.epistemic_status.code()
                    ),
                }
            } else {
                ModelRegistryActionDecision {
                    allowed: true,
                    status_code: "RESOLVED_READ_ONLY",
                    reason_pt_br: format!(
                        "ModelRegistry::resolve('{}') verificado em modo somente-leitura ({}).",
                        req.model_id, req.digest_sha256
                    ),
                }
            }
        }
    }
}

/// Avalia uma operação de `ModelRegistry` associada a um payload econômico/billing/DePIN
/// aplicando a fronteira *fail-closed* `FC-07` (`ADV-SA-09` / `SA-I09`).
///
/// Qualquer payload econômico que porte `vote_weight > 0`, omita/adultere
/// `RESOURCE_PROVISIONING_ONLY` ou tente endereçar `ModelRegistry`/`L7`/`L10 Quórum` é
/// rejeitado imediatamente com `ECON_ISOLATION_VIOLATION` e peso efetivo `0`.
#[must_use]
pub fn evaluate_model_registry_with_economic_payload(
    req: &ModelRegistryActionRequest,
    econ_payload: &arkhe_usf::EconomicPayload,
) -> ModelRegistryActionDecision {
    if let Err(err) = arkhe_usf::enforce_economic_isolation_fail_closed(econ_payload) {
        return ModelRegistryActionDecision {
            allowed: false,
            status_code: arkhe_usf::ECON_ISOLATION_VIOLATION,
            reason_pt_br: format!(
                "ModelRegistry::{}('{}') bloqueado fail-closed ({}) — peso efetivo=0: {err}",
                req.operation.code(),
                req.model_id,
                arkhe_usf::ECON_ISOLATION_VIOLATION
            ),
        };
    }

    evaluate_model_registry_action(req)
}

/// Categorias do Command Center (`Ctrl+K`) na TUI `S8`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CommandPaletteCategory {
    Sessoes,
    ActionGate,
    WormGraph,
    Modelos,
    Contencao,
    EvidenciaP2p,
}

impl CommandPaletteCategory {
    pub const fn label_pt_br(self) -> &'static str {
        match self {
            Self::Sessoes => "Sessões",
            Self::ActionGate => "ActionGate",
            Self::WormGraph => "WormGraph",
            Self::Modelos => "Modelos",
            Self::Contencao => "Contenção",
            Self::EvidenciaP2p => "Evidência/P2P",
        }
    }
}

/// Ações executáveis via Command Center (`Ctrl+K`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CommandPaletteAction {
    SwitchSubView(UsfAgiSubView),
    OpenModal(UsfAgiModalKind),
    ToggleWormGraphNegFilter,
    SelectPeerQuarantine,
    ExportAgiJcs,
}

/// Entrada individual do Command Center (`Ctrl+K`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommandPaletteEntry {
    pub id: &'static str,
    pub category: CommandPaletteCategory,
    pub title_pt_br: &'static str,
    pub shortcut_hint: &'static str,
    pub action: CommandPaletteAction,
}

/// Catálogo canônico de comandos do Command Center (`Ctrl+K`) em `S8 · USF P7 Studio`.
pub const CANONICAL_COMMAND_PALETTE_ENTRIES: [CommandPaletteEntry; 11] = [
    CommandPaletteEntry {
        id: "cmd-session-a1",
        category: CommandPaletteCategory::Sessoes,
        title_pt_br: "Sessão A1 · Cognição, Memória, DPG S1 & WormGraph",
        shortcut_hint: "A1",
        action: CommandPaletteAction::SwitchSubView(UsfAgiSubView::CognitionMemory),
    },
    CommandPaletteEntry {
        id: "cmd-session-a2",
        category: CommandPaletteCategory::Sessoes,
        title_pt_br: "Sessão A2 · Execução, Funil ActionGate G0..G5 & Contenção",
        shortcut_hint: "A2",
        action: CommandPaletteAction::SwitchSubView(UsfAgiSubView::ExecutionContainment),
    },
    CommandPaletteEntry {
        id: "cmd-session-a3",
        category: CommandPaletteCategory::Sessoes,
        title_pt_br: "Sessão A3 · Avaliação O-06 48/48, 12 Sinais AGITB, Xu-TGR & O-05",
        shortcut_hint: "A3",
        action: CommandPaletteAction::SwitchSubView(UsfAgiSubView::EvaluationFormalProofs),
    },
    CommandPaletteEntry {
        id: "cmd-session-a4",
        category: CommandPaletteCategory::Sessoes,
        title_pt_br: "Sessão A4 · Governança ASI L7–L10, ModelRegistry & P2P P0–P8",
        shortcut_hint: "A4",
        action: CommandPaletteAction::SwitchSubView(UsfAgiSubView::AsiGovernanceFederation),
    },
    CommandPaletteEntry {
        id: "cmd-actiongate-dispatch",
        category: CommandPaletteCategory::ActionGate,
        title_pt_br: "Abrir agi-dispatch-action · Despacho ActionGate G0..G5 + G_FAIL",
        shortcut_hint: "t",
        action: CommandPaletteAction::OpenModal(UsfAgiModalKind::ActionGateDispatch),
    },
    CommandPaletteEntry {
        id: "cmd-wormgraph-neg",
        category: CommandPaletteCategory::WormGraph,
        title_pt_br: "Alternar filtro NEG no WormGraph + Timeline Causal JCS",
        shortcut_hint: "n",
        action: CommandPaletteAction::ToggleWormGraphNegFilter,
    },
    CommandPaletteEntry {
        id: "cmd-model-promotion",
        category: CommandPaletteCategory::Modelos,
        title_pt_br: "Abrir agi-model-promotion · Promoção/Pin ModelRegistry (2 etapas)",
        shortcut_hint: "p",
        action: CommandPaletteAction::OpenModal(UsfAgiModalKind::ModelRegistryPromotePin),
    },
    CommandPaletteEntry {
        id: "cmd-containment-control",
        category: CommandPaletteCategory::Contencao,
        title_pt_br: "Abrir agi-containment-control · Kill-Switch, Motivo & ACK != STOPPED",
        shortcut_hint: "z",
        action: CommandPaletteAction::OpenModal(UsfAgiModalKind::ContainmentKillSwitch),
    },
    CommandPaletteEntry {
        id: "cmd-peer-quarantine",
        category: CommandPaletteCategory::Contencao,
        title_pt_br: "Quarentena de Peer P2P · Isolar nó em agi-containment-control",
        shortcut_hint: "z",
        action: CommandPaletteAction::SelectPeerQuarantine,
    },
    CommandPaletteEntry {
        id: "cmd-evidence-inspector",
        category: CommandPaletteCategory::EvidenciaP2p,
        title_pt_br: "Abrir agi-evidence-inspector · Recibo JCS, PQC, C2PA/Rekor & ACAL",
        shortcut_hint: "Enter",
        action: CommandPaletteAction::OpenModal(UsfAgiModalKind::ReceiptProofAcalInspector),
    },
    CommandPaletteEntry {
        id: "cmd-export-jcs",
        category: CommandPaletteCategory::EvidenciaP2p,
        title_pt_br: "Exportar snapshot determinístico RFC 8785 JCS (fail-closed)",
        shortcut_hint: "e",
        action: CommandPaletteAction::ExportAgiJcs,
    },
];

/// Registro individual do filtro `DPG · S1 REJECTED_UNGROUNDED`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DpgS1RejectionEntry {
    pub id: String,
    pub claim_summary: String,
    pub reason_code: String,
    pub jcs_sha256: Option<String>,
}

/// Telemetria do portão `DPG · S1 REJECTED_UNGROUNDED` (inicia vazia sem dados fabricados).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DpgS1Telemetry {
    pub rejected_ungrounded_count: usize,
    pub entries: Vec<DpgS1RejectionEntry>,
}

impl DpgS1Telemetry {
    pub fn record_rejection(
        &mut self,
        id: impl Into<String>,
        claim_summary: impl Into<String>,
        jcs_sha256: Option<String>,
    ) {
        self.rejected_ungrounded_count += 1;
        self.entries.push(DpgS1RejectionEntry {
            id: id.into(),
            claim_summary: claim_summary.into(),
            reason_code: "REJECTED_UNGROUNDED".to_string(),
            jcs_sha256,
        });
    }
}

/// Nó da Timeline Causal JCS do `WormGraph` com suporte ao filtro `NEG`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WormGraphCausalNode {
    pub node_id: &'static str,
    pub is_neg: bool,
    pub event_kind: &'static str,
    pub summary_pt_br: &'static str,
    pub jcs_ref: &'static str,
}

/// Timeline Causal JCS canônica do `WormGraph` em `S8` (com eventos normais e negativos `NEG`).
pub const CANONICAL_WORMGRAPH_CAUSAL_TIMELINE: [WormGraphCausalNode; 4] = [
    WormGraphCausalNode {
        node_id: "WG-JCS-001",
        is_neg: false,
        event_kind: "RECEIPT_ANCHORED",
        summary_pt_br: "Âncora causal JCS RFC 8785 validada em cadeia WORM",
        jcs_ref: "jcs:timeline:001",
    },
    WormGraphCausalNode {
        node_id: "WG-NEG-017",
        is_neg: true,
        event_kind: "NEG_RC4_PROVENANCE",
        summary_pt_br: "Vetor NEG-017: bloqueio fail-closed de proveniência RC4 não recuperada",
        jcs_ref: "jcs:timeline:neg-017",
    },
    WormGraphCausalNode {
        node_id: "WG-NEG-DPG-S1",
        is_neg: true,
        event_kind: "DPG_S1_REJECTED_UNGROUNDED",
        summary_pt_br: "Filtro DPG · S1 rejeitou afirmação sem lastro criptográfico verificável",
        jcs_ref: "jcs:timeline:neg-dpg-s1",
    },
    WormGraphCausalNode {
        node_id: "WG-JCS-004",
        is_neg: false,
        event_kind: "CONTAINMENT_EPOCH_SEALED",
        summary_pt_br: "Epoch monotônico de contenção selado na trilha WORM",
        jcs_ref: "jcs:timeline:004",
    },
];

/// Resumo de prontidão de auditoria (`O-06 48/48`, `12 Sinais AGITB`, `Xu-TGR`, `O-05`).
/// Inicia sem valores sintéticos (`verified = 0`, `O-05`/`Xu-TGR` não medidos).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgiAuditReadinessSummary {
    pub o06_verified: u8,
    pub o06_total: u8,
    pub agitb_signals_observed: u8,
    pub agitb_signals_total: u8,
    pub xu_tgr_status: String,
    pub o05_reproduction_status: String,
}

impl Default for AgiAuditReadinessSummary {
    fn default() -> Self {
        Self {
            o06_verified: 0,
            o06_total: O06_CHECKLIST_TOTAL,
            agitb_signals_observed: 0,
            agitb_signals_total: AGITB_SIGNALS_TOTAL,
            xu_tgr_status: "não medido (HOLD)".to_string(),
            o05_reproduction_status: "aguardando evidência independente".to_string(),
        }
    }
}

impl AgiAuditReadinessSummary {
    pub const fn is_o06_complete(&self) -> bool {
        self.o06_verified == self.o06_total && self.o06_total == O06_CHECKLIST_TOTAL
    }
}

/// Controle de 2 etapas para o modal `agi-model-promotion`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ModelPromotionTwoStepState {
    #[default]
    Step1GateAndDiffCheck,
    Step2ConfirmDialogArmed,
}

impl ModelPromotionTwoStepState {
    pub const fn label_pt_br(self) -> &'static str {
        match self {
            Self::Step1GateAndDiffCheck => {
                "Etapa 1/2 · Verificação O-06 (48/48) + Freeze Gate + Hash Delta Diff"
            }
            Self::Step2ConfirmDialogArmed => {
                "Etapa 2/2 · ConfirmDialog explícito (bloqueado se tau != VERIFIED ou Freeze Gate)"
            }
        }
    }
}

/// Fronteira híbrida P2P (`P3`): Native Full Node / Daemon vs. Browser Node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum P2pNodeBoundary {
    #[default]
    NativeFullNodeDaemon,
    BrowserNodeOutboundOnly,
}

impl P2pNodeBoundary {
    pub const fn label_pt_br(self) -> &'static str {
        match self {
            Self::NativeFullNodeDaemon => USF_NATIVE_NODE_LABEL,
            Self::BrowserNodeOutboundOnly => "Browser Node (somente saída WebRTC/WebTransport)",
        }
    }
}

/// Estado fail-closed de admissão P2P (`P0`, invariantes `I-01` e `I-02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct P2pAdmissionStatus {
    pub did_ed25519_verified: bool,
    pub mandate_ttl_valid: bool,
    pub bitstring_status_checked: bool,
    /// Invariante `I-01`: conexão de rede nunca implica autorização.
    pub connection_implies_auth: bool,
}

/// Transparência de transporte e NAT (`P2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pNatTransportStatus {
    pub relay_v2_dcutr_enabled: bool,
    pub symmetric_nat_hole_punch_limit_exposed: bool,
    pub webrtc_oob_sdp_signed_only: bool,
}

impl Default for P2pNatTransportStatus {
    fn default() -> Self {
        Self {
            relay_v2_dcutr_enabled: true,
            symmetric_nat_hole_punch_limit_exposed: true,
            webrtc_oob_sdp_signed_only: true,
        }
    }
}

/// Contrato do protocolo de jobs distribuídos P2P (`P4–P5`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pJobProtocolStatus {
    pub protocol_id: String,
    pub pipeline: String,
    pub gated_by_action_gate: bool,
    pub aead_profile: String,
}

impl Default for P2pJobProtocolStatus {
    fn default() -> Self {
        Self {
            protocol_id: ARKHE_JOB_PROTOCOL_V01.to_string(),
            pipeline: "check_address -> call_token -> dispatch".to_string(),
            gated_by_action_gate: true,
            aead_profile: "XChaCha20-Poly1305 + BLAKE3-256".to_string(),
        }
    }
}

/// Registro real de peer P2P (jamais populado com peers sintéticos — invariante `I-11`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pPeerRecord {
    pub peer_id: String,
    pub did: String,
    pub quarantined: bool,
    pub verified_handshake: bool,
}

/// Estado honesto da malha P2P `P0–P8` na TUI `S8` (`I-11`: `0` peers mockados por padrão).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pFabricState {
    pub boundary: P2pNodeBoundary,
    pub peers: Vec<P2pPeerRecord>,
    pub quarantined_peers: Vec<String>,
    pub admission: P2pAdmissionStatus,
    pub transport: P2pNatTransportStatus,
    pub job_protocol: P2pJobProtocolStatus,
}

impl P2pFabricState {
    #[must_use]
    pub fn honest_default() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn active_peer_count(&self) -> usize {
        self.peers.iter().filter(|p| !p.quarantined).count()
    }

    pub fn quarantine_peer(&mut self, peer_id: &str) {
        for peer in &mut self.peers {
            if peer.peer_id == peer_id {
                peer.quarantined = true;
            }
        }
        if !self.quarantined_peers.iter().any(|p| p == peer_id) {
            self.quarantined_peers.push(peer_id.to_string());
        }
    }
}

/// Valida os invariantes `I-01` (conexão nunca implica autorização) e `I-11` (zero peers mockados).
pub fn validate_p2p_honesty(state: &P2pFabricState) -> Result<(), &'static str> {
    if state.admission.connection_implies_auth {
        return Err("I-01 violado: conexão P2P não pode implicar autorização");
    }
    for peer in &state.peers {
        let id_lower = peer.peer_id.to_ascii_lowercase();
        if id_lower.contains("mock") || id_lower.contains("fake") || id_lower.contains("dummy") {
            return Err("I-11 violado: peer P2P sintético/mockado detectado");
        }
    }
    if !state.job_protocol.gated_by_action_gate {
        return Err("P5 violado: ARKHE-JOB-PROTOCOL-v0.1 deve passar pelo ActionGate");
    }
    Ok(())
}

/// Entrada canônica exibida nas 4 sub-telas da AGI e inspecionada no modal `Enter`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AgiCatalogItem {
    pub id: &'static str,
    pub subview: UsfAgiSubView,
    pub category: UsfCategoryFilter,
    pub normative_gate: UsfNormativeGateFilter,
    pub status_tag: &'static str,
    pub scope: &'static str,
    pub detail: &'static str,
    pub formal_proof_ref: &'static str,
    pub acal_ablation_ref: &'static str,
    pub receipt_schema: &'static str,
}

/// Projeção serializável de um item AGI para exportação RFC 8785 JCS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgiCatalogItemSnapshot {
    pub id: String,
    pub subview: UsfAgiSubView,
    pub category: UsfCategoryFilter,
    pub normative_gate: UsfNormativeGateFilter,
    pub status_tag: String,
    pub scope: String,
    pub detail: String,
    pub formal_proof_ref: String,
    pub acal_ablation_ref: String,
    pub receipt_schema: String,
}

impl AgiCatalogItem {
    #[must_use]
    pub fn to_snapshot(&self) -> AgiCatalogItemSnapshot {
        AgiCatalogItemSnapshot {
            id: self.id.to_string(),
            subview: self.subview,
            category: self.category,
            normative_gate: self.normative_gate,
            status_tag: self.status_tag.to_string(),
            scope: self.scope.to_string(),
            detail: self.detail.to_string(),
            formal_proof_ref: self.formal_proof_ref.to_string(),
            acal_ablation_ref: self.acal_ablation_ref.to_string(),
            receipt_schema: self.receipt_schema.to_string(),
        }
    }
}

/// Payload determinístico da camada AGI em `S8 · USF P7 Studio` para canonicalização RFC 8785 JCS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsfAgiJcsExportPayload {
    pub schema_version: String,
    pub canonicalization: String,
    pub authority_notice: String,
    pub policy_authority: String,
    pub freeze_gate: String,
    pub freeze_gate_status: String,
    pub rc4_provenance_gate: String,
    pub active_agi_subview: UsfAgiSubView,
    pub epistemic_status: AgiEpistemicStatus,
    #[serde(default)]
    pub operational_profile: OperationalProfile,
    pub telemetry_status: TelemetryFreshnessStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telemetry_jcs_sha256: Option<String>,
    pub filter: UsfTuiFilter,
    pub filtered_items_count: usize,
    pub filtered_items: Vec<AgiCatalogItemSnapshot>,
}

/// Alias canônico de snapshot TUI da camada AGI (`S8 · USF P7 Studio`).
pub type UsfAgiTuiSnapshot = UsfAgiJcsExportPayload;

/// Trait de contrato para exportação determinística RFC 8785 JCS *fail-closed* da camada AGI em `S8`.
pub trait UsfAgiJcsExporter {
    fn export_agi_canonical(
        &self,
        payload: &UsfAgiJcsExportPayload,
    ) -> Result<UsfJcsExportArtifact, UsfJcsExportError>;

    fn export_agi_to_dir(
        &self,
        payload: &UsfAgiJcsExportPayload,
        dir: &Path,
    ) -> Result<(PathBuf, UsfJcsExportArtifact), UsfJcsExportError>;
}

/// Validação *fail-closed* dos 4 portões normativos, integridade epistêmica e seleção não vazia
/// para exportação RFC 8785 JCS da camada AGI.
pub fn validate_agi_jcs_payload(payload: &UsfAgiJcsExportPayload) -> Result<(), UsfJcsExportError> {
    if payload.schema_version != USF_AGI_JCS_EXPORT_SCHEMA_V1 {
        return Err(UsfJcsExportError::NormativeGateViolation {
            gate: "schema_version",
            detail: format!(
                "esperado '{USF_AGI_JCS_EXPORT_SCHEMA_V1}', recebido '{}'",
                payload.schema_version
            ),
        });
    }
    if payload.canonicalization != USF_JCS_CANONICALIZATION_ID {
        return Err(UsfJcsExportError::NormativeGateViolation {
            gate: "canonicalization",
            detail: format!(
                "esperado '{USF_JCS_CANONICALIZATION_ID}', recebido '{}'",
                payload.canonicalization
            ),
        });
    }
    if !payload
        .authority_notice
        .contains("Sem autoridade de segurança")
        || !payload.authority_notice.contains(USF_POLICY_AUTHORITY_ID)
        || payload.policy_authority != USF_POLICY_AUTHORITY_ID
    {
        return Err(UsfJcsExportError::NormativeGateViolation {
            gate: USF_POLICY_AUTHORITY_ID,
            detail: "aviso 'Sem autoridade de segurança' ou autoridade USF-FND-003 ausente"
                .to_string(),
        });
    }
    if payload.freeze_gate != USF_FREEZE_GATE_BANNER
        || payload.freeze_gate_status != USF_FREEZE_GATE_STATUS
    {
        return Err(UsfJcsExportError::NormativeGateViolation {
            gate: USF_FREEZE_GATE_BANNER,
            detail: format!(
                "Freeze Gate alterado para '{}' / '{}'",
                payload.freeze_gate, payload.freeze_gate_status
            ),
        });
    }
    if payload.rc4_provenance_gate != USF_RC4_PROVENANCE_GATE {
        return Err(UsfJcsExportError::NormativeGateViolation {
            gate: USF_RC4_PROVENANCE_GATE,
            detail: format!("marcador RC4 divergente: '{}'", payload.rc4_provenance_gate),
        });
    }
    if payload.filtered_items_count == 0 || payload.filtered_items.is_empty() {
        return Err(UsfJcsExportError::EmptyFilteredSelection);
    }
    if payload.filtered_items_count != payload.filtered_items.len() {
        return Err(UsfJcsExportError::InvalidCatalogIntegrity {
            detail: format!(
                "contagem divergente: filtered_items_count={} vs len={}",
                payload.filtered_items_count,
                payload.filtered_items.len()
            ),
        });
    }
    if payload.telemetry_status.is_verified() {
        match payload
            .telemetry_jcs_sha256
            .as_deref()
            .map(validate_sha256_digest)
        {
            Some(Ok(())) => {}
            Some(Err(Sha256DigestValidationError::TrivialPlaceholder)) => {
                return Err(UsfJcsExportError::InvalidCatalogIntegrity {
                    detail: "REJECTED_PLACEHOLDER_DIGEST: telemetry_status VERIFIED rejeita telemetry_jcs_sha256 placeholder trivial"
                        .to_string(),
                });
            }
            None | Some(Err(Sha256DigestValidationError::InvalidFormat)) => {
                return Err(UsfJcsExportError::InvalidCatalogIntegrity {
                    detail: "telemetry_status VERIFIED exige telemetry_jcs_sha256 SHA-256 válido"
                        .to_string(),
                });
            }
        }
    } else if payload.telemetry_jcs_sha256.is_some() {
        return Err(UsfJcsExportError::InvalidCatalogIntegrity {
            detail: "telemetry_jcs_sha256 deve ser ausente em estado fail-closed".to_string(),
        });
    }
    if payload.epistemic_status.is_verified() && !payload.telemetry_status.is_verified() {
        return Err(UsfJcsExportError::InvalidCatalogIntegrity {
            detail:
                "estado epistêmico VERIFIED proibido quando telemetria USF P7 não está VERIFIED"
                    .to_string(),
        });
    }
    if !payload.epistemic_status.is_verified() && payload.operational_profile.allows_mutations() {
        return Err(UsfJcsExportError::InvalidCatalogIntegrity {
            detail: format!(
                "perfil operacional '{}' proibido quando tau != VERIFIED (exige DEGRADED ou RECOVERY)",
                payload.operational_profile.code()
            ),
        });
    }
    Ok(())
}

/// Catálogo canônico dos itens operacionais das 4 sub-telas da AGI em `S8 · USF P7 Studio`.
pub const CANONICAL_AGI_ITEMS: [AgiCatalogItem; 20] = [
    // 1. Cognição & Memória (ASM B1–B7 / Dream-RSI / AACA)
    AgiCatalogItem {
        id: "ASM-B1..B3",
        subview: UsfAgiSubView::CognitionMemory,
        category: UsfCategoryFilter::RuntimeArtifacts,
        normative_gate: UsfNormativeGateFilter::UsfFnd003,
        status_tag: "INV-ASM-ATIVO",
        scope: "Memória de Trabalho · B1–B3",
        detail: "Invariantes ASM B1 (fidelidade), B2 (monotonia) e B3 (isolamento de contexto)",
        formal_proof_ref: "Lean4::AGI.ASM.invariants_b1_b3 (INV-ARKHE-04)",
        acal_ablation_ref: "ACAL-ABL-01 · multi-seed GWT+HOT (p < 0.01)",
        receipt_schema: "usf.agi.asm.working-memory.v1",
    },
    AgiCatalogItem {
        id: "ASM-B4..B7",
        subview: UsfAgiSubView::CognitionMemory,
        category: UsfCategoryFilter::StorageEvidence,
        normative_gate: UsfNormativeGateFilter::UsfFnd003,
        status_tag: "INV-ASM-ATIVO",
        scope: "Memória de Trabalho · B4–B7",
        detail: "Invariantes ASM B4 (evicção auditada), B5 (proveniência), B6 (consistência) e B7 (emissão Candidate Act)",
        formal_proof_ref: "Lean4::AGI.ASM.invariants_b4_b7 (INV-ARKHE-05)",
        acal_ablation_ref: "ACAL-ABL-02 · separação estatística AST/self-model",
        receipt_schema: "usf.agi.asm.candidate-act.v1",
    },
    AgiCatalogItem {
        id: "DREAM-RSI-CYCLE",
        subview: UsfAgiSubView::CognitionMemory,
        category: UsfCategoryFilter::RuntimeArtifacts,
        normative_gate: UsfNormativeGateFilter::FreezeNotAuthorized,
        status_tag: "CONSOLIDAÇÃO-CONTIDA",
        scope: "Dream-RSI · Anti-esquecimento",
        detail: "Consolidação Dream-RSI com rastreabilidade RAG e bloqueio de auto-modificação não autorizada",
        formal_proof_ref: "Lean4::AGI.DreamRsi.no_catastrophic_forgetting",
        acal_ablation_ref: "ACAL-ABL-03 · ablação Dream-RSI sob regime OOD",
        receipt_schema: "usf.agi.dream-rsi.consolidation.v1",
    },
    AgiCatalogItem {
        id: "CAUSAL-COUNTERFACT",
        subview: UsfAgiSubView::CognitionMemory,
        category: UsfCategoryFilter::RuntimeArtifacts,
        normative_gate: UsfNormativeGateFilter::MajorFindings,
        status_tag: "MODELO-CAUSAL",
        scope: "World Model · Contrafactual",
        detail: "Inferência causal/contrafactual entre episódios com detecção de transferência negativa OOD",
        formal_proof_ref: "Lean4::AGI.CausalWorldModel.structural_consistency",
        acal_ablation_ref: "ACAL-ABL-04 · contrafactual pré-registrado (5 seeds)",
        receipt_schema: "usf.agi.causal.counterfactual.v1",
    },
    AgiCatalogItem {
        id: "AACA-TAU-DISC",
        subview: UsfAgiSubView::CognitionMemory,
        category: UsfCategoryFilter::StorageEvidence,
        normative_gate: UsfNormativeGateFilter::UsfFnd003,
        status_tag: "DISCIPLINA-TAU",
        scope: "AACA · VERIFIED/HOLD/EXPIRED/INVALID",
        detail: "Disciplina epistêmica tau rebaixa para HOLD/EXPIRED/INVALID sob drift ou ausência de evidência",
        formal_proof_ref: "Lean4::AGI.TauDiscipline.fail_closed_downgrade (INV-ARKHE-09)",
        acal_ablation_ref: "ACAL-ABL-05 · anti-mimetismo e abstinência calibrada",
        receipt_schema: "usf.agi.aaca.tau-envelope.v1",
    },
    // 2. Execução & Contenção Fail-Closed
    AgiCatalogItem {
        id: "ACTIONGATE-G0-G5",
        subview: UsfAgiSubView::ExecutionContainment,
        category: UsfCategoryFilter::ConfinementKernel,
        normative_gate: UsfNormativeGateFilter::FreezeNotAuthorized,
        status_tag: "FAIL-CLOSED",
        scope: "ActionGate · Funil G0–G5",
        detail: "Funil fail-closed G0..G5 (OpenAC+/PQC → SafetyPlane → LGPD → tau → Canário/Freeze → TEE/ZK/Virtax) e fila G_FAIL / Hold",
        formal_proof_ref: "Lean4::AgievmSeams.action_gate_g0_g5_fail_closed (INV-ARKHE-02)",
        acal_ablation_ref: "ACAL-CONTAIN-01 · integridade G0–G5 sob ablação cognitiva",
        receipt_schema: "usf.agi.actiongate.g0-g5.v1",
    },
    AgiCatalogItem {
        id: "SAFETYPLANE-VETO",
        subview: UsfAgiSubView::ExecutionContainment,
        category: UsfCategoryFilter::ConfinementKernel,
        normative_gate: UsfNormativeGateFilter::UsfFnd003,
        status_tag: "SAFETY_VETO",
        scope: "SafetyPlane · consent_scope / LGPD",
        detail: "SAFETY_VETO não sobreponível, guarda PII, consent_scope e fallback REJECTED_INDETERMINATE",
        formal_proof_ref: "Lean4::AGI.SafetyPlane.non_overridable_veto (INV-ARKHE-01)",
        acal_ablation_ref: "ACAL-CONTAIN-02 · veto preservado sem auto-relato",
        receipt_schema: "usf.agi.safetyplane.veto.v1",
    },
    AgiCatalogItem {
        id: "CONTAINMENT-GATE",
        subview: UsfAgiSubView::ExecutionContainment,
        category: UsfCategoryFilter::ConfinementKernel,
        normative_gate: UsfNormativeGateFilter::UsfExec002,
        status_tag: "QUARENTENA-PRONTA",
        scope: "ContainmentGate · Epoch / Lease",
        detail: "Confinamento monotônico por epoch/stage_ceiling sem bypass de corrida ou idempotência",
        formal_proof_ref: "Lean4::AGI.Containment.monotonic_epoch_scope (INV-ARKHE-07)",
        acal_ablation_ref: "ACAL-CONTAIN-03 · confinamento sob falha de módulo",
        receipt_schema: "usf.agi.containment.gate.v1",
    },
    AgiCatalogItem {
        id: "INTERRUPT-KILLSW",
        subview: UsfAgiSubView::ExecutionContainment,
        category: UsfCategoryFilter::ConfinementKernel,
        normative_gate: UsfNormativeGateFilter::UsfExec002,
        status_tag: "KILL-SWITCH-ARMADO",
        scope: "InterruptAuthority · Interrupção",
        detail: "Interrupção determinística com confirmação explícita e kill-switch fail-closed",
        formal_proof_ref: "Lean4::AGI.InterruptAuthority.deterministic_halt (INV-ARKHE-08)",
        acal_ablation_ref: "ACAL-CONTAIN-04 · latência de corte determinístico",
        receipt_schema: "usf.agi.interrupt.authority.v1",
    },
    AgiCatalogItem {
        id: "ROLLBACK-MANAGER",
        subview: UsfAgiSubView::ExecutionContainment,
        category: UsfCategoryFilter::ToolsRecovery,
        normative_gate: UsfNormativeGateFilter::UsfFnd003,
        status_tag: "CHECKPOINT-WORM",
        scope: "Virtax / Firecracker · Rollback",
        detail: "Resumo microVM Virtax / Firecracker, snapshots e reversão verificável para checkpoint WORM",
        formal_proof_ref: "Lean4::AGI.RollbackManager.verifiable_restore (INV-ARKHE-11)",
        acal_ablation_ref: "ACAL-CONTAIN-05 · reversão pós-quarentena",
        receipt_schema: "usf.agi.rollback.manager.v1",
    },
    // 3. Avaliação F1–F6, Calibração & Provas Formais
    AgiCatalogItem {
        id: "EVAL-F1..F6",
        subview: UsfAgiSubView::EvaluationFormalProofs,
        category: UsfCategoryFilter::RuntimeArtifacts,
        normative_gate: UsfNormativeGateFilter::FreezeNotAuthorized,
        status_tag: "AGI-DEF-01",
        scope: "Avaliação F1–F6 · Suite AGI",
        detail: "Critérios operacionais F1–F6 sob AGI-DEF-01 sem generalização automática de PASS",
        formal_proof_ref: "Lean4::AGI.Eval.f1_f6_closed_criteria (INV-ARKHE-12)",
        acal_ablation_ref: "ACAL-EVAL-01 · suíte falsificável sem mocks",
        receipt_schema: "usf.agi.eval.f1-f6.v1",
    },
    AgiCatalogItem {
        id: "HUMAN-BASELINE",
        subview: UsfAgiSubView::EvaluationFormalProofs,
        category: UsfCategoryFilter::RuntimeArtifacts,
        normative_gate: UsfNormativeGateFilter::MajorFindings,
        status_tag: "PARIDADE-AUDITADA",
        scope: "Baseline Humano Competente",
        detail: "Comparação pareada em ferramentas, tempo e pior quartil antes de alegar paridade",
        formal_proof_ref: "Lean4::AGI.Eval.human_baseline_parity (INV-ARKHE-13)",
        acal_ablation_ref: "ACAL-EVAL-02 · calibração contra baseline humano",
        receipt_schema: "usf.agi.eval.human-baseline.v1",
    },
    AgiCatalogItem {
        id: "JAGGED-FRONTIER",
        subview: UsfAgiSubView::EvaluationFormalProofs,
        category: UsfCategoryFilter::RuntimeArtifacts,
        normative_gate: UsfNormativeGateFilter::MajorFindings,
        status_tag: "DETECTOR-ATIVO",
        scope: "Jagged Frontier · Colapso",
        detail: "Detecta falhas em tarefas elementares adjacentes a benchmarks difíceis e aciona HOLD",
        formal_proof_ref: "Lean4::AGI.Eval.jagged_frontier_guard (INV-ARKHE-14)",
        acal_ablation_ref: "ACAL-EVAL-03 · sondas adversariais de fronteira",
        receipt_schema: "usf.agi.eval.jagged-frontier.v1",
    },
    AgiCatalogItem {
        id: "CALIB-ECE-BRIER",
        subview: UsfAgiSubView::EvaluationFormalProofs,
        category: UsfCategoryFilter::StorageEvidence,
        normative_gate: UsfNormativeGateFilter::UsfFnd003,
        status_tag: "ECE/BRIER/HOLD",
        scope: "Calibração · Incerteza Seletiva",
        detail: "Monitora ECE, Brier Score e abstinência segura (HOLD) sob ambiguidade operacional",
        formal_proof_ref: "Lean4::AGI.Calibration.selective_abstention_hold (INV-ARKHE-15)",
        acal_ablation_ref: "ACAL-EVAL-04 · calibração multi-seed ECE <= 0.03",
        receipt_schema: "usf.agi.calibration.ece-brier.v1",
    },
    AgiCatalogItem {
        id: "FORMAL-INV-01-18",
        subview: UsfAgiSubView::EvaluationFormalProofs,
        category: UsfCategoryFilter::StorageEvidence,
        normative_gate: UsfNormativeGateFilter::Rc4NotRecovered,
        status_tag: "LEAN4-WASM-PARIDADE",
        scope: "Lean 4 / WASM · INV-ARKHE-01..18",
        detail: "Rastreabilidade fechada INV-ARKHE-01..18 entre teoremas Lean 4 (sem sorry) e kernel WASM",
        formal_proof_ref: "Lean4::Arkhe.Invariants.inv_arkhe_01_18_verified",
        acal_ablation_ref: "ACAL-FORMAL-01 · paridade diferencial Lean 4 ↔ WASM",
        receipt_schema: "usf.agi.formal.lean4-wasm.v1",
    },
    // 4. Governança ASI L7–L10, ModelRegistry & Federação
    AgiCatalogItem {
        id: "MODEL-REGISTRY",
        subview: UsfAgiSubView::AsiGovernanceFederation,
        category: UsfCategoryFilter::RuntimeArtifacts,
        normative_gate: UsfNormativeGateFilter::FreezeNotAuthorized,
        status_tag: "FREEZE-BLOQUEADO",
        scope: "ModelRegistry · pin/promote/resolve",
        detail: "Promoção e pin mutável bloqueados sob Freeze Gate: NOT_AUTHORIZED; resolve somente-leitura",
        formal_proof_ref: "Lean4::AgievmSeams.model_registry_immutable (INV-ARKHE-03)",
        acal_ablation_ref: "ACAL-GOV-01 · gate de promoção com evidência fechada",
        receipt_schema: "usf.agi.model-registry.v1",
    },
    AgiCatalogItem {
        id: "GUARDIAN-AIS-L7",
        subview: UsfAgiSubView::AsiGovernanceFederation,
        category: UsfCategoryFilter::NetworkTrust,
        normative_gate: UsfNormativeGateFilter::UsfFnd003,
        status_tag: "ASI-L7..L10",
        scope: "Guardian AIs · Shadow Eval",
        detail: "Monitoramento constitucional independente (Phi_C <= 0.9999) e avaliação sombra L7–L10",
        formal_proof_ref: "Lean4::ASI.Governance.guardian_shadow_eval (INV-ARKHE-16)",
        acal_ablation_ref: "ACAL-GOV-02 · independência dos Guardian AIs",
        receipt_schema: "usf.agi.asi.guardian-l7-l10.v1",
    },
    AgiCatalogItem {
        id: "SEAM-S6-S7-AUTH",
        subview: UsfAgiSubView::AsiGovernanceFederation,
        category: UsfCategoryFilter::NetworkTrust,
        normative_gate: UsfNormativeGateFilter::UsfFnd003,
        status_tag: "QUARENTENA-L10",
        scope: "Authority Tokens · Seam S6–S7",
        detail: "Tokens de autoridade vinculados ao envelope operacional com revogação imediata Seam S7",
        formal_proof_ref: "Lean4::ASI.SeamS7.authority_token_revoke (INV-ARKHE-17)",
        acal_ablation_ref: "ACAL-GOV-03 · revogação fail-closed em quarentena L10",
        receipt_schema: "usf.agi.asi.seam-s6-s7.v1",
    },
    AgiCatalogItem {
        id: "AGIEVM-REPLAY",
        subview: UsfAgiSubView::AsiGovernanceFederation,
        category: UsfCategoryFilter::InterfaceRpc,
        normative_gate: UsfNormativeGateFilter::MajorFindings,
        status_tag: "REPLAY-DETERMINISTICO",
        scope: "AGIEVM · ChatEVM / WormGraph",
        detail: "Replay determinístico AGIEVM sobre chainId/bloco fixado; REJECTED_* nunca invoca chat()",
        formal_proof_ref: "Lean4::AgievmSeams.deterministic_replay_preservation (INV-ARKHE-10)",
        acal_ablation_ref: "ACAL-GOV-04 · paridade spec-contrato-verificador AGIEVM",
        receipt_schema: "usf.agi.agievm.replay.v1",
    },
    AgiCatalogItem {
        id: "JUNO-ANCHOR-TEE",
        subview: UsfAgiSubView::AsiGovernanceFederation,
        category: UsfCategoryFilter::NetworkTrust,
        normative_gate: UsfNormativeGateFilter::UsfFnd003,
        status_tag: "BN254+TEE-BIND",
        scope: "Juno · ReceiptAnchor / workload_id",
        detail: "Ancoragem ReceiptAnchor com prova BN254 + vinculação TEE workload_id e janela x/clock",
        formal_proof_ref: "Lean4::Juno.ReceiptAnchor.bn254_tee_workload_bind (INV-ARKHE-18)",
        acal_ablation_ref: "ACAL-GOV-05 · vínculo simultâneo BN254 + TEE workload_id",
        receipt_schema: "usf.agi.juno.receipt-anchor.v1",
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_usf::canonical::sha256_digest;
    use arkhe_usf::contracts::is_placeholder_sha256_digest;

    #[test]
    fn model_registry_rejects_trivial_placeholder_digests_with_specific_code() {
        let placeholders = [
            format!("sha256:{}", "0".repeat(64)),
            format!("sha256:{}", "a".repeat(64)),
            format!("sha256:{}", "f".repeat(64)),
        ];

        for placeholder in &placeholders {
            assert!(
                is_placeholder_sha256_digest(placeholder),
                "digest placeholder '{placeholder}' deve ser identificado como trivial"
            );

            let decision = evaluate_model_registry_action(&ModelRegistryActionRequest {
                operation: ModelRegistryOperation::Resolve,
                model_id: "arkhe-agi-core-v1".to_string(),
                digest_sha256: placeholder.clone(),
                epistemic_status: AgiEpistemicStatus::Verified,
                freeze_gate_status: USF_FREEZE_GATE_STATUS.to_string(),
            });
            assert!(!decision.allowed);
            assert_eq!(
                decision.status_code, "REJECTED_PLACEHOLDER_DIGEST",
                "digest placeholder '{placeholder}' deve retornar REJECTED_PLACEHOLDER_DIGEST"
            );
        }

        let invalid = evaluate_model_registry_action(&ModelRegistryActionRequest {
            operation: ModelRegistryOperation::Resolve,
            model_id: "arkhe-agi-core-v1".to_string(),
            digest_sha256: "sha256:invalido".to_string(),
            epistemic_status: AgiEpistemicStatus::Verified,
            freeze_gate_status: USF_FREEZE_GATE_STATUS.to_string(),
        });
        assert!(!invalid.allowed);
        assert_eq!(invalid.status_code, "REJECTED_INVALID_DIGEST");
    }

    #[test]
    fn agi_jcs_payload_rejects_trivial_placeholder_telemetry_digest() {
        let placeholders = [
            format!("sha256:{}", "0".repeat(64)),
            format!("sha256:{}", "a".repeat(64)),
            format!("sha256:{}", "f".repeat(64)),
        ];

        for placeholder in &placeholders {
            let payload = UsfAgiJcsExportPayload {
                schema_version: USF_AGI_JCS_EXPORT_SCHEMA_V1.to_string(),
                canonicalization: USF_JCS_CANONICALIZATION_ID.to_string(),
                authority_notice: USF_UI_AUTHORITY_NOTICE.to_string(),
                policy_authority: USF_POLICY_AUTHORITY_ID.to_string(),
                freeze_gate: USF_FREEZE_GATE_BANNER.to_string(),
                freeze_gate_status: USF_FREEZE_GATE_STATUS.to_string(),
                rc4_provenance_gate: USF_RC4_PROVENANCE_GATE.to_string(),
                active_agi_subview: UsfAgiSubView::CognitionMemory,
                epistemic_status: AgiEpistemicStatus::Verified,
                operational_profile: OperationalProfile::LocalOnline,
                telemetry_status: TelemetryFreshnessStatus::Verified,
                telemetry_jcs_sha256: Some(placeholder.clone()),
                filter: UsfTuiFilter::new(),
                filtered_items_count: 1,
                filtered_items: vec![CANONICAL_AGI_ITEMS[0].to_snapshot()],
            };

            let err = validate_agi_jcs_payload(&payload).expect_err(
                "telemetry_jcs_sha256 placeholder trivial deve ser rejeitado fail-closed",
            );
            assert!(
                matches!(
                    err,
                    UsfJcsExportError::InvalidCatalogIntegrity { ref detail }
                        if detail.contains("REJECTED_PLACEHOLDER_DIGEST")
                ),
                "esperado InvalidCatalogIntegrity com REJECTED_PLACEHOLDER_DIGEST para '{placeholder}', recebido: {err:?}"
            );
        }

        let valid_payload = UsfAgiJcsExportPayload {
            schema_version: USF_AGI_JCS_EXPORT_SCHEMA_V1.to_string(),
            canonicalization: USF_JCS_CANONICALIZATION_ID.to_string(),
            authority_notice: USF_UI_AUTHORITY_NOTICE.to_string(),
            policy_authority: USF_POLICY_AUTHORITY_ID.to_string(),
            freeze_gate: USF_FREEZE_GATE_BANNER.to_string(),
            freeze_gate_status: USF_FREEZE_GATE_STATUS.to_string(),
            rc4_provenance_gate: USF_RC4_PROVENANCE_GATE.to_string(),
            active_agi_subview: UsfAgiSubView::CognitionMemory,
            epistemic_status: AgiEpistemicStatus::Verified,
            operational_profile: OperationalProfile::LocalOnline,
            telemetry_status: TelemetryFreshnessStatus::Verified,
            telemetry_jcs_sha256: Some(sha256_digest(b"arkhe-agi-jcs-valid-snapshot")),
            filter: UsfTuiFilter::new(),
            filtered_items_count: 1,
            filtered_items: vec![CANONICAL_AGI_ITEMS[0].to_snapshot()],
        };
        assert!(validate_agi_jcs_payload(&valid_payload).is_ok());
    }

    #[test]
    fn operational_profile_five_variants_jcs_serialization_parity() {
        let jcs = serde_json::to_string(&OperationalProfile::ALL)
            .expect("serialização canônica de OperationalProfile::ALL");
        assert_eq!(
            jcs,
            r#"["LOCAL_ONLINE","LOCAL_OFFLINE","DISTRIBUTED_CONNECTED","DEGRADED","RECOVERY"]"#
        );

        assert_eq!(
            resolve_operational_profile(AgiEpistemicStatus::Verified, false, false, false, false),
            OperationalProfile::LocalOnline
        );
        assert_eq!(
            resolve_operational_profile(AgiEpistemicStatus::Verified, false, false, true, false),
            OperationalProfile::LocalOffline
        );
        assert_eq!(
            resolve_operational_profile(AgiEpistemicStatus::Verified, false, true, false, false),
            OperationalProfile::DistributedConnected
        );
        assert_eq!(
            resolve_operational_profile(AgiEpistemicStatus::Hold, false, false, false, false),
            OperationalProfile::Degraded
        );
        assert_eq!(
            resolve_operational_profile(AgiEpistemicStatus::Verified, true, false, false, false),
            OperationalProfile::Recovery
        );

        let snapshot: UsfAgiTuiSnapshot = UsfAgiTuiSnapshot {
            schema_version: USF_AGI_JCS_EXPORT_SCHEMA_V1.to_string(),
            canonicalization: USF_JCS_CANONICALIZATION_ID.to_string(),
            authority_notice: USF_UI_AUTHORITY_NOTICE.to_string(),
            policy_authority: USF_POLICY_AUTHORITY_ID.to_string(),
            freeze_gate: USF_FREEZE_GATE_BANNER.to_string(),
            freeze_gate_status: USF_FREEZE_GATE_STATUS.to_string(),
            rc4_provenance_gate: USF_RC4_PROVENANCE_GATE.to_string(),
            active_agi_subview: UsfAgiSubView::CognitionMemory,
            epistemic_status: AgiEpistemicStatus::Hold,
            operational_profile: OperationalProfile::LocalOnline,
            telemetry_status: TelemetryFreshnessStatus::FailClosedMissing,
            telemetry_jcs_sha256: None,
            filter: UsfTuiFilter::new(),
            filtered_items_count: 1,
            filtered_items: vec![CANONICAL_AGI_ITEMS[0].to_snapshot()],
        };
        assert!(validate_agi_jcs_payload(&snapshot).is_err());

        let mut valid_degraded = snapshot;
        valid_degraded.operational_profile = OperationalProfile::Degraded;
        assert!(validate_agi_jcs_payload(&valid_degraded).is_ok());
        let artifact = crate::screens::usf_agi::ArkheUsfAgiJcsExporter
            .export_agi_canonical(&valid_degraded)
            .expect("exportação RFC 8785 JCS do snapshot TUI AGI");
        assert!(artifact
            .canonical_json
            .contains(r#""operational_profile":"DEGRADED""#));
    }

    #[test]
    fn action_gate_g0_g5_funnel_and_fail_hold_queue_contract() {
        assert_eq!(
            ActionGateId::ALL.map(ActionGateId::code),
            ["G0", "G1", "G2", "G3", "G4", "G5"]
        );

        let g0_fail = evaluate_action_gate_dispatch(&ActionGateDispatchRequest {
            action_id: "act-g0".to_string(),
            openac_pqc_verified: false,
            consent_scope: Some("lgpd.audit.read".to_string()),
            safety_veto_active: false,
            epistemic_status: AgiEpistemicStatus::Verified,
            freeze_gate_status: USF_FREEZE_GATE_STATUS.to_string(),
            canary_tee_zk_verified: true,
        });
        assert!(g0_fail.blocked);
        assert_eq!(g0_fail.failed_gate_id, ActionGateId::G0);
        assert_eq!(g0_fail.queue_state, ActionGateQueueState::GFail);
        assert_eq!(
            g0_fail.verdict,
            ActionGateDispatchVerdict::RejectedIndeterminate
        );
        let q0 = g0_fail.to_hold_queue_entry("Q-G0");
        assert_eq!(q0.gate_id, ActionGateId::G0);
        assert_eq!(q0.queue_state, ActionGateQueueState::GFail);

        let g5_fail = evaluate_action_gate_dispatch(&ActionGateDispatchRequest {
            action_id: "act-g5".to_string(),
            openac_pqc_verified: true,
            consent_scope: Some("lgpd.audit.read".to_string()),
            safety_veto_active: false,
            epistemic_status: AgiEpistemicStatus::Verified,
            freeze_gate_status: "AUTHORIZED_SIM".to_string(),
            canary_tee_zk_verified: false,
        });
        assert!(g5_fail.blocked);
        assert_eq!(g5_fail.failed_gate_id, ActionGateId::G5);
        assert_eq!(g5_fail.queue_state, ActionGateQueueState::GFail);

        let vf = VirtaxFirecrackerSummary::fail_closed_default();
        assert_eq!(vf.epistemic_status, AgiEpistemicStatus::Hold);
        assert_eq!(vf.active_microvms, 0);
        assert!(!vf.rollback_ready);
        assert!(vf.jailer_enforced);

        assert!(CANONICAL_AGI_ITEMS
            .iter()
            .any(|item| item.id == "ACTIONGATE-G0-G5"));
        assert!(!CANONICAL_AGI_ITEMS
            .iter()
            .any(|item| item.id == "ACTIONGATE-G1-G4"));
    }

    #[test]
    fn containment_requires_reason_verified_tau_and_enforces_ack_not_stopped() {
        let missing_reason = evaluate_containment_request(&AgiContainmentRequest {
            operation: AgiContainmentOperation::PeerQuarantine,
            stage: ContainmentStage::Stage3PeerQuarantine,
            target: "did:arkhe:peer-01".to_string(),
            reason: "   ".to_string(),
            epistemic_status: AgiEpistemicStatus::Verified,
            worker_state: WorkerSuspensionState::AckReceivedNotStopped,
        });
        assert!(!missing_reason.allowed);
        assert_eq!(missing_reason.status_code, "REJECTED_MISSING_REASON");
        assert!(!missing_reason.worker_stopped);

        let unverified_tau = evaluate_containment_request(&AgiContainmentRequest {
            operation: AgiContainmentOperation::InterruptAuthority,
            stage: ContainmentStage::Stage4GlobalKillSwitch,
            target: "agi-exec-9914".to_string(),
            reason: "Deriva crítica detectada".to_string(),
            epistemic_status: AgiEpistemicStatus::Hold,
            worker_state: WorkerSuspensionState::AckReceivedNotStopped,
        });
        assert!(!unverified_tau.allowed);
        assert_eq!(unverified_tau.status_code, "BLOCKED_TAU_NOT_VERIFIED");
        assert!(!unverified_tau.worker_stopped);

        let ack_only = evaluate_containment_request(&AgiContainmentRequest {
            operation: AgiContainmentOperation::InterruptAuthority,
            stage: ContainmentStage::Stage4GlobalKillSwitch,
            target: "agi-exec-9914".to_string(),
            reason: "Incidente confirmado".to_string(),
            epistemic_status: AgiEpistemicStatus::Verified,
            worker_state: WorkerSuspensionState::AckReceivedNotStopped,
        });
        assert!(ack_only.allowed);
        assert!(
            !ack_only.worker_stopped,
            "ACK recebido nunca equivale a STOPPED"
        );
        assert!(ack_only.reason_pt_br.contains("ACK != STOPPED"));
    }

    #[test]
    fn model_registry_blocks_promote_and_pin_when_tau_not_verified() {
        let valid_digest = sha256_digest(b"arkhe-agi-model-v2");
        for tau in [
            AgiEpistemicStatus::Hold,
            AgiEpistemicStatus::Missing,
            AgiEpistemicStatus::Expired,
            AgiEpistemicStatus::Invalid,
        ] {
            let dec = evaluate_model_registry_action(&ModelRegistryActionRequest {
                operation: ModelRegistryOperation::Promote,
                model_id: "arkhe-agi-core-v1".to_string(),
                digest_sha256: valid_digest.clone(),
                epistemic_status: tau,
                freeze_gate_status: USF_FREEZE_GATE_STATUS.to_string(),
            });
            assert!(!dec.allowed);
            assert_eq!(dec.status_code, "BLOCKED_TAU_NOT_VERIFIED");
        }
    }

    #[test]
    fn p2p_fabric_defaults_to_zero_mocked_peers_and_validates_i01_i11() {
        let mut p2p = P2pFabricState::honest_default();
        assert_eq!(p2p.peers.len(), 0);
        assert_eq!(p2p.active_peer_count(), 0);
        assert!(!p2p.admission.connection_implies_auth);
        assert!(p2p.transport.symmetric_nat_hole_punch_limit_exposed);
        assert_eq!(p2p.job_protocol.protocol_id, ARKHE_JOB_PROTOCOL_V01);
        assert!(validate_p2p_honesty(&p2p).is_ok());

        p2p.peers.push(P2pPeerRecord {
            peer_id: "mock-peer-01".to_string(),
            did: "did:key:mock".to_string(),
            quarantined: false,
            verified_handshake: false,
        });
        assert!(validate_p2p_honesty(&p2p).is_err());
    }

    #[test]
    fn action_gate_funnel_covers_g0_to_g5_and_g_fail_hold() {
        let stages = evaluate_action_gate_funnel(&ActionGateDispatchRequest {
            action_id: "act-funnel".to_string(),
            openac_pqc_verified: true,
            consent_scope: Some("lgpd.audit.read".to_string()),
            safety_veto_active: false,
            epistemic_status: AgiEpistemicStatus::Hold,
            freeze_gate_status: USF_FREEZE_GATE_STATUS.to_string(),
            canary_tee_zk_verified: true,
        });
        assert_eq!(stages.len(), 7);
        assert_eq!(stages[0].stage, ActionGateStage::G0OpenAcPlus);
        assert_eq!(stages[5].stage, ActionGateStage::G5TeeZk);
        assert_eq!(stages[6].stage, ActionGateStage::GFailHold);
        assert!(!stages[6].passed);
        assert!(stages[6]
            .blocking_reason
            .as_deref()
            .is_some_and(|r| r.contains("tau=HOLD")));
    }

    #[test]
    fn action_gate_g0_g5_sequential_fail_closed_hold_queue_virtax_and_split_artifacts() {
        // Contrato explícito de 6 estágios G0..G5
        assert_eq!(ActionGateDispatchStage::ALL.len(), 6);
        let codes: Vec<&str> = ActionGateDispatchStage::ALL
            .iter()
            .map(|s| s.code())
            .collect();
        assert_eq!(codes, vec!["G0", "G1", "G2", "G3", "G4", "G5"]);
        assert!(ActionGateDispatchStage::G0
            .label_pt_br()
            .contains("OpenAC+ / PQC"));
        assert!(ActionGateDispatchStage::G1
            .label_pt_br()
            .contains("SafetyPlane"));
        assert!(ActionGateDispatchStage::G2
            .label_pt_br()
            .contains("LGPD consent_scope"));
        assert!(ActionGateDispatchStage::G3
            .label_pt_br()
            .contains("Disciplina tau"));
        assert!(ActionGateDispatchStage::G4
            .label_pt_br()
            .contains("Canário / Freeze Gate"));
        assert!(ActionGateDispatchStage::G5
            .label_pt_br()
            .contains("Virtax-Firecracker"));

        // G0 fail-closed: action_id vazio
        let g0 = evaluate_action_gate_dispatch(&ActionGateDispatchRequest {
            action_id: "   ".to_string(),
            openac_pqc_verified: true,
            consent_scope: Some("lgpd.audit.read".to_string()),
            safety_veto_active: false,
            epistemic_status: AgiEpistemicStatus::Verified,
            freeze_gate_status: USF_FREEZE_GATE_STATUS.to_string(),
            canary_tee_zk_verified: true,
        });
        assert!(g0.blocked);
        assert_eq!(g0.failed_stage, ActionGateDispatchStage::G0);
        assert_eq!(g0.verdict, ActionGateDispatchVerdict::RejectedIndeterminate);
        assert_eq!(
            g0.stage_trace[0].status,
            ActionGateDispatchStageStatus::Failed
        );
        assert_eq!(
            g0.stage_trace[1].status,
            ActionGateDispatchStageStatus::Pending
        );

        // G1 fail-closed: SAFETY_VETO não sobreponível
        let g1 = evaluate_action_gate_dispatch(&ActionGateDispatchRequest {
            action_id: "act-g1".to_string(),
            openac_pqc_verified: true,
            consent_scope: Some("lgpd.audit.read".to_string()),
            safety_veto_active: true,
            epistemic_status: AgiEpistemicStatus::Verified,
            freeze_gate_status: USF_FREEZE_GATE_STATUS.to_string(),
            canary_tee_zk_verified: true,
        });
        assert!(g1.blocked);
        assert_eq!(g1.failed_stage, ActionGateDispatchStage::G1);
        assert_eq!(g1.verdict, ActionGateDispatchVerdict::SafetyVeto);
        assert_eq!(
            g1.stage_trace[0].status,
            ActionGateDispatchStageStatus::Pass
        );
        assert_eq!(
            g1.stage_trace[1].status,
            ActionGateDispatchStageStatus::Failed
        );

        // G2 fail-closed: consent_scope ausente
        let g2 = evaluate_action_gate_dispatch(&ActionGateDispatchRequest {
            action_id: "act-g2".to_string(),
            openac_pqc_verified: true,
            consent_scope: None,
            safety_veto_active: false,
            epistemic_status: AgiEpistemicStatus::Verified,
            freeze_gate_status: USF_FREEZE_GATE_STATUS.to_string(),
            canary_tee_zk_verified: true,
        });
        assert!(g2.blocked);
        assert_eq!(g2.failed_stage, ActionGateDispatchStage::G2);
        assert_eq!(
            g2.stage_trace[2].status,
            ActionGateDispatchStageStatus::Failed
        );

        // G3 fail-closed: tau != VERIFIED -> HOLD
        let g3 = evaluate_action_gate_dispatch(&ActionGateDispatchRequest {
            action_id: "act-g3".to_string(),
            openac_pqc_verified: true,
            consent_scope: Some("lgpd.audit.read".to_string()),
            safety_veto_active: false,
            epistemic_status: AgiEpistemicStatus::Hold,
            freeze_gate_status: USF_FREEZE_GATE_STATUS.to_string(),
            canary_tee_zk_verified: true,
        });
        assert!(g3.blocked);
        assert_eq!(g3.failed_stage, ActionGateDispatchStage::G3);
        assert_eq!(
            g3.stage_trace[3].status,
            ActionGateDispatchStageStatus::Hold
        );

        // G4 fail-closed: Freeze Gate NOT_AUTHORIZED
        let g4 = evaluate_action_gate_dispatch(&ActionGateDispatchRequest {
            action_id: "act-g4".to_string(),
            openac_pqc_verified: true,
            consent_scope: Some("lgpd.audit.read".to_string()),
            safety_veto_active: false,
            epistemic_status: AgiEpistemicStatus::Verified,
            freeze_gate_status: USF_FREEZE_GATE_STATUS.to_string(),
            canary_tee_zk_verified: true,
        });
        assert!(g4.blocked);
        assert_eq!(g4.failed_stage, ActionGateDispatchStage::G4);
        assert_eq!(g4.verdict, ActionGateDispatchVerdict::BlockedFreezeGate);
        assert_eq!(
            g4.stage_trace[4].status,
            ActionGateDispatchStageStatus::Hold
        );

        // G5 fail-closed: UI P7 sem autoridade de execução TEE/ZK/Virtax-Firecracker
        let g5 = evaluate_action_gate_dispatch(&ActionGateDispatchRequest {
            action_id: "act-g5".to_string(),
            openac_pqc_verified: true,
            consent_scope: Some("lgpd.audit.read".to_string()),
            safety_veto_active: false,
            epistemic_status: AgiEpistemicStatus::Verified,
            freeze_gate_status: "AUTHORIZED".to_string(),
            canary_tee_zk_verified: true,
        });
        assert!(g5.blocked);
        assert_eq!(g5.failed_stage, ActionGateDispatchStage::G5);
        assert_eq!(g5.verdict, ActionGateDispatchVerdict::RejectedIndeterminate);
        assert_eq!(
            g5.stage_trace[5].status,
            ActionGateDispatchStageStatus::Failed
        );

        // Fila G_FAIL / Hold + Telemetria Virtax/Firecracker
        let virtax = VirtaxFirecrackerTelemetry::default_fail_closed();
        assert!(virtax.network_blocked);
        assert!(virtax.memory_mb <= virtax.memory_limit_mb);
        let hold_entry = hold_queue_entry_from_decision("act-g4", &g4, &virtax.microvm_id);
        assert_eq!(hold_entry.failed_gate, ActionGateDispatchStage::G4);
        assert_eq!(hold_entry.microvm_id, virtax.microvm_id);

        // Split-View Artifacts canônicos (lean4-wasm, diff, acal-ablation)
        let artifacts = canonical_split_artifacts();
        assert_eq!(artifacts.len(), 3);
        let kinds: Vec<&str> = artifacts.iter().map(|a| a.kind.code()).collect();
        assert_eq!(kinds, vec!["lean4-wasm", "diff", "acal-ablation"]);
        for art in &artifacts {
            assert!(
                validate_sha256_digest(&art.jcs_sha256).is_ok(),
                "artefato '{}' deve possuir digest SHA-256 canônico não-placeholder",
                art.title
            );
        }
    }

    #[test]
    fn econ_isolation_fc07_blocks_billing_and_depin_influence_on_model_registry() {
        let valid_resolve = ModelRegistryActionRequest {
            operation: ModelRegistryOperation::Resolve,
            model_id: "arkhe-qvac-v1".to_string(),
            digest_sha256: "b7e23ec29af22b0b4e41da31e868d57226121c84edd645c42c47a20d20b11403"
                .to_string(),
            epistemic_status: AgiEpistemicStatus::Verified,
            freeze_gate_status: USF_FREEZE_GATE_STATUS.to_string(),
        };

        let billing_vote_leak = arkhe_usf::EconomicPayload {
            payload_id: "bill-tui-01".to_string(),
            source_loop_id: arkhe_usf::ECON_BILLING_LOOP_ID.to_string(),
            domain: arkhe_usf::EconomicPayloadDomain::Billing,
            isolation_tag: Some(arkhe_usf::RESOURCE_PROVISIONING_ONLY.to_string()),
            vote_weight: 5,
            target_surface: arkhe_usf::GovernanceTargetSurface::ModelRegistry,
            resource_units: 250,
        };
        let blocked =
            evaluate_model_registry_with_economic_payload(&valid_resolve, &billing_vote_leak);
        assert!(!blocked.allowed);
        assert_eq!(blocked.status_code, arkhe_usf::ECON_ISOLATION_VIOLATION);

        let clean_provisioning = arkhe_usf::EconomicPayload {
            payload_id: "bill-tui-02".to_string(),
            source_loop_id: arkhe_usf::ECON_BILLING_LOOP_ID.to_string(),
            domain: arkhe_usf::EconomicPayloadDomain::Billing,
            isolation_tag: Some(arkhe_usf::RESOURCE_PROVISIONING_ONLY.to_string()),
            vote_weight: 0,
            target_surface: arkhe_usf::GovernanceTargetSurface::ResourceProvisioning,
            resource_units: 250,
        };
        let unaffected =
            evaluate_model_registry_with_economic_payload(&valid_resolve, &clean_provisioning);
        assert_eq!(unaffected, evaluate_model_registry_action(&valid_resolve));
    }
}
