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

/// As 4 sub-telas operacionais da AGI integradas à tela `S8 · USF P7 Studio`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum UsfAgiSubView {
    /// 1. Cognição & Memória (ASM B1–B7 / Dream-RSI / AACA / Modelo Causal / Disciplina `tau`).
    #[default]
    CognitionMemory,
    /// 2. Execução & Contenção Fail-Closed (ActionGate G0–G5 / SafetyPlane / ContainmentGate / Virtax-Firecracker).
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

    pub const fn title_pt_br(self) -> &'static str {
        match self {
            Self::ActionGateDispatch => " DESPACHO / SIMULAÇÃO ACTIONGATE G0–G5 (FAIL-CLOSED) ",
            Self::ContainmentKillSwitch => " CONTENÇÃO / KILL-SWITCH & ROLLBACK (FAIL-CLOSED) ",
            Self::ReceiptProofAcalInspector => {
                " INSPETOR DE RECIBO JCS, PROVA FORMAL & ABLAÇÃO ACAL "
            }
            Self::ModelRegistryPromotePin => {
                " PROMOÇÃO / PIN NO MODELREGISTRY (BLOQUEIO NORMATIVO) "
            }
        }
    }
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

/// Operações críticas de Contenção / Kill-Switch & Rollback que exigem confirmação explícita.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AgiContainmentOperation {
    #[default]
    InterruptAuthority,
    ContainmentQuarantine,
    SeamS7Revoke,
    RollbackManager,
}

impl AgiContainmentOperation {
    pub const ALL: [AgiContainmentOperation; 4] = [
        AgiContainmentOperation::InterruptAuthority,
        AgiContainmentOperation::ContainmentQuarantine,
        AgiContainmentOperation::SeamS7Revoke,
        AgiContainmentOperation::RollbackManager,
    ];

    pub const fn next(self) -> Self {
        match self {
            Self::InterruptAuthority => Self::ContainmentQuarantine,
            Self::ContainmentQuarantine => Self::SeamS7Revoke,
            Self::SeamS7Revoke => Self::RollbackManager,
            Self::RollbackManager => Self::InterruptAuthority,
        }
    }

    pub const fn label_pt_br(self) -> &'static str {
        match self {
            Self::InterruptAuthority => "InterruptAuthority (Kill-Switch determinístico)",
            Self::ContainmentQuarantine => "ContainmentGate (Quarentena fail-closed)",
            Self::SeamS7Revoke => "Seam S7 (Revogação de Authority Token / Quarentena L10)",
            Self::RollbackManager => "RollbackManager (Reversão verificável de estado)",
        }
    }

    pub const fn default_target(self) -> &'static str {
        match self {
            Self::InterruptAuthority => "agi-exec-9914",
            Self::ContainmentQuarantine => "agent-sandbox-z2",
            Self::SeamS7Revoke => "auth-token-l10-001",
            Self::RollbackManager => "checkpoint-worm-0410",
        }
    }
}

/// Estágios canônicos do funil `ActionGate G0..G5` em ordem estrita *fail-closed*.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ActionGateStage {
    G0,
    G1,
    G2,
    G3,
    G4,
    G5,
}

impl ActionGateStage {
    pub const ALL: [ActionGateStage; 6] = [
        ActionGateStage::G0,
        ActionGateStage::G1,
        ActionGateStage::G2,
        ActionGateStage::G3,
        ActionGateStage::G4,
        ActionGateStage::G5,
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

/// Estado individual de um estágio no funil `ActionGate G0..G5`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ActionGateStageStatus {
    Pass,
    Hold,
    Failed,
    Pending,
}

impl ActionGateStageStatus {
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
    pub stage: ActionGateStage,
    pub status: ActionGateStageStatus,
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
    pub failed_gate: ActionGateStage,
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
    pub consent_scope: Option<String>,
    pub safety_veto_active: bool,
    pub epistemic_status: AgiEpistemicStatus,
    pub freeze_gate_status: String,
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
    pub failed_stage: ActionGateStage,
    pub failed_gate: &'static str,
    pub reason_pt_br: String,
    pub stage_trace: [ActionGateStageTrace; 6],
}

fn build_stage_trace(failed_stage: ActionGateStage, is_hold: bool) -> [ActionGateStageTrace; 6] {
    let mut trace = [ActionGateStageTrace {
        stage: ActionGateStage::G0,
        status: ActionGateStageStatus::Pending,
    }; 6];
    let mut reached_failure = false;
    for (idx, stage) in ActionGateStage::ALL.into_iter().enumerate() {
        let status = if stage == failed_stage {
            reached_failure = true;
            if is_hold {
                ActionGateStageStatus::Hold
            } else {
                ActionGateStageStatus::Failed
            }
        } else if !reached_failure {
            ActionGateStageStatus::Pass
        } else {
            ActionGateStageStatus::Pending
        };
        trace[idx] = ActionGateStageTrace { stage, status };
    }
    trace
}

/// Avalia em modo estritamente *fail-closed* uma requisição no `ActionGate G0–G5`.
///
/// Ordem sequencial de avaliação:
/// 0. `G0 (OpenAC+ / PQC)` — identificador de ação/envelope OpenAC+ válido;
/// 1. `G1 (SafetyPlane)` — `SAFETY_VETO` não sobreponível;
/// 2. `G2 (Política / LGPD consent_scope)` — pré-condição `consent_scope`;
/// 3. `G3 (Evidência / Disciplina tau)` — `tau == VERIFIED`;
/// 4. `G4 (Canário / Freeze Gate)` — portão normativo `Freeze Gate: NOT_AUTHORIZED`;
/// 5. `G5 (TEE / ZK / Virtax-Firecracker)` — atestação TEE/ZK e isolamento microVM.
#[must_use]
pub fn evaluate_action_gate_dispatch(
    req: &ActionGateDispatchRequest,
) -> ActionGateDispatchDecision {
    if req.action_id.trim().is_empty() {
        return ActionGateDispatchDecision {
            verdict: ActionGateDispatchVerdict::RejectedIndeterminate,
            blocked: true,
            failed_stage: ActionGateStage::G0,
            failed_gate: ActionGateStage::G0.label_pt_br(),
            reason_pt_br:
                "Despacho bloqueado (REJECTED_INDETERMINATE): envelope OpenAC+ / PQC ausente em G0."
                    .to_string(),
            stage_trace: build_stage_trace(ActionGateStage::G0, false),
        };
    }

    if req.safety_veto_active {
        return ActionGateDispatchDecision {
            verdict: ActionGateDispatchVerdict::SafetyVeto,
            blocked: true,
            failed_stage: ActionGateStage::G1,
            failed_gate: ActionGateStage::G1.label_pt_br(),
            reason_pt_br: format!(
                "Despacho '{}' vetado por SafetyPlane (SAFETY_VETO não sobreponível).",
                req.action_id
            ),
            stage_trace: build_stage_trace(ActionGateStage::G1, false),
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
            failed_stage: ActionGateStage::G2,
            failed_gate: ActionGateStage::G2.label_pt_br(),
            reason_pt_br: format!(
                "Despacho '{}' bloqueado (REJECTED_INDETERMINATE): pré-condição consent_scope ausente.",
                req.action_id
            ),
            stage_trace: build_stage_trace(ActionGateStage::G2, false),
        };
    }

    if !req.epistemic_status.is_verified() {
        return ActionGateDispatchDecision {
            verdict: ActionGateDispatchVerdict::RejectedIndeterminate,
            blocked: true,
            failed_stage: ActionGateStage::G3,
            failed_gate: ActionGateStage::G3.label_pt_br(),
            reason_pt_br: format!(
                "Despacho '{}' bloqueado (REJECTED_INDETERMINATE): estado epistêmico tau={} (exige VERIFIED).",
                req.action_id,
                req.epistemic_status.code()
            ),
            stage_trace: build_stage_trace(ActionGateStage::G3, true),
        };
    }

    if req.freeze_gate_status == USF_FREEZE_GATE_STATUS {
        return ActionGateDispatchDecision {
            verdict: ActionGateDispatchVerdict::BlockedFreezeGate,
            blocked: true,
            failed_stage: ActionGateStage::G4,
            failed_gate: ActionGateStage::G4.label_pt_br(),
            reason_pt_br: format!(
                "Despacho '{}' bloqueado fail-closed: {USF_FREEZE_GATE_BANNER} · {USF_UI_AUTHORITY_NOTICE}.",
                req.action_id
            ),
            stage_trace: build_stage_trace(ActionGateStage::G4, true),
        };
    }

    ActionGateDispatchDecision {
        verdict: ActionGateDispatchVerdict::RejectedIndeterminate,
        blocked: true,
        failed_stage: ActionGateStage::G5,
        failed_gate: ActionGateStage::G5.label_pt_br(),
        reason_pt_br: format!(
            "Despacho '{}' recusado fail-closed em G5 (TEE / ZK / Virtax-Firecracker): UI P7 não possui autoridade de execução ({USF_POLICY_AUTHORITY_ID}).",
            req.action_id
        ),
        stage_trace: build_stage_trace(ActionGateStage::G5, false),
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
            if req.freeze_gate_status == USF_FREEZE_GATE_STATUS {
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
    pub telemetry_status: TelemetryFreshnessStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telemetry_jcs_sha256: Option<String>,
    pub filter: UsfTuiFilter,
    pub filtered_items_count: usize,
    pub filtered_items: Vec<AgiCatalogItemSnapshot>,
}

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
        detail: "Funil fail-closed G0..G5 (OpenAC+/PQC → SafetyPlane → LGPD → tau → Canário/Freeze → TEE/ZK/Virtax)",
        formal_proof_ref: "Lean4::AgievmSeams.action_gate_g0_g5_fail_closed (INV-ARKHE-02)",
        acal_ablation_ref: "ACAL-CONTAIN-01 · integridade sob ablação cognitiva",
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
        scope: "RollbackManager · Reversão",
        detail: "Reversão verificável para checkpoint WORM anterior sem apagar trilha de auditoria",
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
            telemetry_status: TelemetryFreshnessStatus::Verified,
            telemetry_jcs_sha256: Some(sha256_digest(b"arkhe-agi-jcs-valid-snapshot")),
            filter: UsfTuiFilter::new(),
            filtered_items_count: 1,
            filtered_items: vec![CANONICAL_AGI_ITEMS[0].to_snapshot()],
        };
        assert!(validate_agi_jcs_payload(&valid_payload).is_ok());
    }

    #[test]
    fn action_gate_g0_g5_sequential_fail_closed_hold_queue_virtax_and_split_artifacts() {
        // Contrato explícito de 6 estágios G0..G5
        assert_eq!(ActionGateStage::ALL.len(), 6);
        let codes: Vec<&str> = ActionGateStage::ALL.iter().map(|s| s.code()).collect();
        assert_eq!(codes, vec!["G0", "G1", "G2", "G3", "G4", "G5"]);
        assert!(ActionGateStage::G0.label_pt_br().contains("OpenAC+ / PQC"));
        assert!(ActionGateStage::G1.label_pt_br().contains("SafetyPlane"));
        assert!(ActionGateStage::G2
            .label_pt_br()
            .contains("LGPD consent_scope"));
        assert!(ActionGateStage::G3.label_pt_br().contains("Disciplina tau"));
        assert!(ActionGateStage::G4
            .label_pt_br()
            .contains("Canário / Freeze Gate"));
        assert!(ActionGateStage::G5
            .label_pt_br()
            .contains("Virtax-Firecracker"));

        // G0 fail-closed: action_id vazio
        let g0 = evaluate_action_gate_dispatch(&ActionGateDispatchRequest {
            action_id: "   ".to_string(),
            consent_scope: Some("lgpd.audit.read".to_string()),
            safety_veto_active: false,
            epistemic_status: AgiEpistemicStatus::Verified,
            freeze_gate_status: USF_FREEZE_GATE_STATUS.to_string(),
        });
        assert!(g0.blocked);
        assert_eq!(g0.failed_stage, ActionGateStage::G0);
        assert_eq!(g0.verdict, ActionGateDispatchVerdict::RejectedIndeterminate);
        assert_eq!(g0.stage_trace[0].status, ActionGateStageStatus::Failed);
        assert_eq!(g0.stage_trace[1].status, ActionGateStageStatus::Pending);

        // G1 fail-closed: SAFETY_VETO não sobreponível
        let g1 = evaluate_action_gate_dispatch(&ActionGateDispatchRequest {
            action_id: "act-g1".to_string(),
            consent_scope: Some("lgpd.audit.read".to_string()),
            safety_veto_active: true,
            epistemic_status: AgiEpistemicStatus::Verified,
            freeze_gate_status: USF_FREEZE_GATE_STATUS.to_string(),
        });
        assert!(g1.blocked);
        assert_eq!(g1.failed_stage, ActionGateStage::G1);
        assert_eq!(g1.verdict, ActionGateDispatchVerdict::SafetyVeto);
        assert_eq!(g1.stage_trace[0].status, ActionGateStageStatus::Pass);
        assert_eq!(g1.stage_trace[1].status, ActionGateStageStatus::Failed);

        // G2 fail-closed: consent_scope ausente
        let g2 = evaluate_action_gate_dispatch(&ActionGateDispatchRequest {
            action_id: "act-g2".to_string(),
            consent_scope: None,
            safety_veto_active: false,
            epistemic_status: AgiEpistemicStatus::Verified,
            freeze_gate_status: USF_FREEZE_GATE_STATUS.to_string(),
        });
        assert!(g2.blocked);
        assert_eq!(g2.failed_stage, ActionGateStage::G2);
        assert_eq!(g2.stage_trace[2].status, ActionGateStageStatus::Failed);

        // G3 fail-closed: tau != VERIFIED -> HOLD
        let g3 = evaluate_action_gate_dispatch(&ActionGateDispatchRequest {
            action_id: "act-g3".to_string(),
            consent_scope: Some("lgpd.audit.read".to_string()),
            safety_veto_active: false,
            epistemic_status: AgiEpistemicStatus::Hold,
            freeze_gate_status: USF_FREEZE_GATE_STATUS.to_string(),
        });
        assert!(g3.blocked);
        assert_eq!(g3.failed_stage, ActionGateStage::G3);
        assert_eq!(g3.stage_trace[3].status, ActionGateStageStatus::Hold);

        // G4 fail-closed: Freeze Gate NOT_AUTHORIZED
        let g4 = evaluate_action_gate_dispatch(&ActionGateDispatchRequest {
            action_id: "act-g4".to_string(),
            consent_scope: Some("lgpd.audit.read".to_string()),
            safety_veto_active: false,
            epistemic_status: AgiEpistemicStatus::Verified,
            freeze_gate_status: USF_FREEZE_GATE_STATUS.to_string(),
        });
        assert!(g4.blocked);
        assert_eq!(g4.failed_stage, ActionGateStage::G4);
        assert_eq!(g4.verdict, ActionGateDispatchVerdict::BlockedFreezeGate);
        assert_eq!(g4.stage_trace[4].status, ActionGateStageStatus::Hold);

        // G5 fail-closed: UI P7 sem autoridade de execução TEE/ZK/Virtax-Firecracker
        let g5 = evaluate_action_gate_dispatch(&ActionGateDispatchRequest {
            action_id: "act-g5".to_string(),
            consent_scope: Some("lgpd.audit.read".to_string()),
            safety_veto_active: false,
            epistemic_status: AgiEpistemicStatus::Verified,
            freeze_gate_status: "AUTHORIZED".to_string(),
        });
        assert!(g5.blocked);
        assert_eq!(g5.failed_stage, ActionGateStage::G5);
        assert_eq!(g5.verdict, ActionGateDispatchVerdict::RejectedIndeterminate);
        assert_eq!(g5.stage_trace[5].status, ActionGateStageStatus::Failed);

        // Fila G_FAIL / Hold + Telemetria Virtax/Firecracker
        let virtax = VirtaxFirecrackerTelemetry::default_fail_closed();
        assert!(virtax.network_blocked);
        assert!(virtax.memory_mb <= virtax.memory_limit_mb);
        let hold_entry = hold_queue_entry_from_decision("act-g4", &g4, &virtax.microvm_id);
        assert_eq!(hold_entry.failed_gate, ActionGateStage::G4);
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
}
