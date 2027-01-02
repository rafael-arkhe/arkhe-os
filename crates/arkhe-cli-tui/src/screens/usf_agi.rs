//! Implementação das 4 sub-telas operacionais da **AGI**, 4 modais interativos
//! *fail-closed* e exportação determinística RFC 8785 JCS integrados à tela
//! `S8 · USF P7 Studio`.

use std::fs;
use std::path::{Path, PathBuf};

use arkhe_usf::canonical::{canonical_struct_digest, canonicalize_struct, sha256_digest};
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Row, TableState};
use ratatui::Frame;

use crate::interaction::{render_scrollable_table, render_wrapped_modal};
use crate::screens::usf_agi_contract::{
    canonical_split_artifacts, evaluate_action_gate_dispatch, evaluate_action_gate_funnel,
    evaluate_agi_epistemic_status, evaluate_containment_request, evaluate_model_registry_action,
    hold_queue_entry_from_decision, resolve_operational_profile, validate_agi_jcs_payload,
    ActionGateDispatchDecision,
    ActionGateDispatchRequest, ActionGateHoldQueueEntry, ActionGateStageStatus,
    AgiAuditReadinessSummary, AgiCatalogItem, AgiContainmentDecision, AgiContainmentOperation,
    AgiContainmentRequest, AgiEpistemicStatus, CommandPaletteEntry, ContainmentStage,
    DpgS1Telemetry, HoldQueueEntry, ModelPromotionTwoStepState, ModelRegistryActionDecision,
    ModelRegistryActionRequest, ModelRegistryOperation, P2pFabricState, SplitArtifactItem,
    UsfAgiJcsExportPayload, UsfAgiJcsExporter, UsfAgiModalKind, UsfAgiSubView,
    VirtaxFirecrackerSummary, VirtaxFirecrackerTelemetry, WorkerSuspensionState,
    WormGraphCausalNode, CANONICAL_AGI_ITEMS, CANONICAL_COMMAND_PALETTE_ENTRIES,
    CANONICAL_WORMGRAPH_CAUSAL_TIMELINE, DEFAULT_MAX_CALIBRATION_ECE_BP,
    SYMMETRIC_NAT_HOLE_PUNCH_LIMIT, USF_AGI_JCS_EXPORT_SCHEMA_V1, USF_EPISTEMIC_SEPARATION_NOTICE,
    USF_LOCAL_BITLLM_ENDPOINT, USF_NATIVE_NODE_LABEL,
};
use crate::screens::usf_contract::{
    TelemetryEvaluation, TelemetryFreshnessStatus, UsfJcsExportArtifact, UsfJcsExportError,
    UsfTuiFilter, USF_FREEZE_GATE_BANNER, USF_FREEZE_GATE_STATUS, USF_JCS_CANONICALIZATION_ID,
    USF_POLICY_AUTHORITY_ID, USF_RC4_PROVENANCE_GATE, USF_TELEMETRY_FAIL_CLOSED_TAG,
    USF_UI_AUTHORITY_NOTICE,
};
use crate::theme::Palette;

const DEFAULT_MODEL_REGISTRY_ID: &str = "arkhe-agi-core-v1";

fn format_calibration_bp(metric: Option<u32>) -> String {
    match metric {
        Some(bp) => format!("{bp}bps"),
        None => "não medido".to_string(),
    }
}

/// Exportador determinístico RFC 8785 JCS *fail-closed* para a camada AGI em `S8`.
#[derive(Debug, Default, Clone, Copy)]
pub struct ArkheUsfAgiJcsExporter;

impl UsfAgiJcsExporter for ArkheUsfAgiJcsExporter {
    fn export_agi_canonical(
        &self,
        payload: &UsfAgiJcsExportPayload,
    ) -> Result<UsfJcsExportArtifact, UsfJcsExportError> {
        validate_agi_jcs_payload(payload)?;

        let canonical_json = canonicalize_struct(payload).map_err(|err| {
            UsfJcsExportError::CanonicalizationFailed {
                detail: err.to_string(),
            }
        })?;
        let sha256_digest_value = sha256_digest(canonical_json.as_bytes());
        let verified_digest = canonical_struct_digest(payload).map_err(|err| {
            UsfJcsExportError::CanonicalizationFailed {
                detail: err.to_string(),
            }
        })?;
        if sha256_digest_value != verified_digest {
            return Err(UsfJcsExportError::CanonicalizationFailed {
                detail: "divergência determinística entre digest JCS e bytes canônicos".to_string(),
            });
        }

        Ok(UsfJcsExportArtifact {
            canonical_json,
            sha256_digest: sha256_digest_value,
        })
    }

    fn export_agi_to_dir(
        &self,
        payload: &UsfAgiJcsExportPayload,
        dir: &Path,
    ) -> Result<(PathBuf, UsfJcsExportArtifact), UsfJcsExportError> {
        let artifact = self.export_agi_canonical(payload)?;
        let digest_hex = artifact
            .sha256_digest
            .strip_prefix("sha256:")
            .unwrap_or(&artifact.sha256_digest);
        let short_hash: String = digest_hex.chars().take(12).collect();
        let file_name = format!("usf-s8-agi-jcs-{short_hash}.json");
        fs::create_dir_all(dir).map_err(|err| UsfJcsExportError::IoError {
            detail: err.to_string(),
        })?;
        let path = dir.join(file_name);
        fs::write(&path, artifact.canonical_json.as_bytes()).map_err(|err| {
            UsfJcsExportError::IoError {
                detail: err.to_string(),
            }
        })?;
        Ok((path, artifact))
    }
}

/// Estado operacional da camada AGI integrada à tela `S8 · USF P7 Studio`.
#[derive(Debug, Clone)]
pub struct UsfAgiState {
    pub active_view: UsfAgiSubView,
    pub selected: usize,
    pub active_modal: Option<UsfAgiModalKind>,
    pub command_palette_open: bool,
    pub command_palette_query: String,
    pub command_palette_selected: usize,
    pub containment_operation: AgiContainmentOperation,
    pub containment_stage: ContainmentStage,
    pub containment_reason: String,
    pub worker_suspension_state: WorkerSuspensionState,
    pub last_containment_decision: Option<AgiContainmentDecision>,
    pub model_registry_operation: ModelRegistryOperation,
    pub model_promotion_step: ModelPromotionTwoStepState,
    pub acal_degraded: bool,
    pub calibration_ece_bp: Option<u32>,
    pub calibration_brier_bp: Option<u32>,
    pub openac_pqc_verified: bool,
    pub canary_tee_zk_verified: bool,
    pub dispatch_consent_scope: Option<String>,
    pub safety_veto_active: bool,
    pub dpg_s1: DpgS1Telemetry,
    pub wormgraph_neg_only: bool,
    pub audit_readiness: AgiAuditReadinessSummary,
    pub p2p_fabric: P2pFabricState,
    pub last_dispatch_decision: Option<ActionGateDispatchDecision>,
    pub fail_hold_queue: Vec<ActionGateHoldQueueEntry>,
    pub virtax_firecracker: VirtaxFirecrackerSummary,
    pub last_model_registry_decision: Option<ModelRegistryActionDecision>,
    pub containment_executions: usize,
    pub last_containment_summary: Option<String>,
    pub last_agi_jcs_export: Option<UsfJcsExportArtifact>,
    pub split_view_open: bool,
    pub split_artifact_index: usize,
    pub split_artifacts: Vec<SplitArtifactItem>,
    pub hold_queue: Vec<HoldQueueEntry>,
    pub virtax_telemetry: VirtaxFirecrackerTelemetry,
}

impl Default for UsfAgiState {
    fn default() -> Self {
        Self::new()
    }
}

impl UsfAgiState {
    #[must_use]
    pub fn new() -> Self {
        Self {
            active_view: UsfAgiSubView::CognitionMemory,
            selected: 0,
            active_modal: None,
            command_palette_open: false,
            command_palette_query: String::new(),
            command_palette_selected: 0,
            containment_operation: AgiContainmentOperation::InterruptAuthority,
            containment_stage: ContainmentStage::Stage4GlobalKillSwitch,
            containment_reason: String::new(),
            worker_suspension_state: WorkerSuspensionState::Idle,
            last_containment_decision: None,
            model_registry_operation: ModelRegistryOperation::Promote,
            model_promotion_step: ModelPromotionTwoStepState::Step1GateAndDiffCheck,
            acal_degraded: false,
            calibration_ece_bp: None,
            calibration_brier_bp: None,
            openac_pqc_verified: false,
            canary_tee_zk_verified: false,
            dispatch_consent_scope: None,
            safety_veto_active: false,
            dpg_s1: DpgS1Telemetry::default(),
            wormgraph_neg_only: false,
            audit_readiness: AgiAuditReadinessSummary::default(),
            p2p_fabric: P2pFabricState::honest_default(),
            last_dispatch_decision: None,
            fail_hold_queue: Vec::new(),
            virtax_firecracker: VirtaxFirecrackerSummary::fail_closed_default(),
            last_model_registry_decision: None,
            containment_executions: 0,
            last_containment_summary: None,
            last_agi_jcs_export: None,
            split_view_open: false,
            split_artifact_index: 0,
            split_artifacts: canonical_split_artifacts(),
            hold_queue: Vec::new(),
            virtax_telemetry: VirtaxFirecrackerTelemetry::default_fail_closed(),
        }
    }

    pub fn toggle_split_view(&mut self) -> bool {
        self.split_view_open = !self.split_view_open;
        self.split_view_open
    }

    pub fn next_split_artifact(&mut self) {
        if !self.split_artifacts.is_empty() {
            self.split_artifact_index =
                (self.split_artifact_index + 1) % self.split_artifacts.len();
        }
    }

    #[must_use]
    pub fn active_split_artifact(&self) -> Option<&SplitArtifactItem> {
        self.split_artifacts.get(self.split_artifact_index)
    }

    pub fn open_command_palette(&mut self) {
        self.command_palette_open = true;
        self.command_palette_query.clear();
        self.command_palette_selected = 0;
    }

    pub fn close_command_palette(&mut self) {
        self.command_palette_open = false;
        self.command_palette_query.clear();
        self.command_palette_selected = 0;
    }

    #[must_use]
    pub fn filtered_command_entries(&self) -> Vec<&'static CommandPaletteEntry> {
        let query = self.command_palette_query.trim().to_ascii_lowercase();
        CANONICAL_COMMAND_PALETTE_ENTRIES
            .iter()
            .filter(|entry| {
                if query.is_empty() {
                    return true;
                }
                entry.id.to_ascii_lowercase().contains(&query)
                    || entry
                        .category
                        .label_pt_br()
                        .to_ascii_lowercase()
                        .contains(&query)
                    || entry.title_pt_br.to_ascii_lowercase().contains(&query)
            })
            .collect()
    }

    pub fn clamp_command_palette_selection(&mut self) {
        let len = self.filtered_command_entries().len();
        self.command_palette_selected = if len == 0 {
            0
        } else {
            self.command_palette_selected.min(len - 1)
        };
    }

    pub fn command_palette_next(&mut self) {
        let len = self.filtered_command_entries().len();
        if len > 0 {
            self.command_palette_selected = (self.command_palette_selected + 1) % len;
        }
    }

    pub fn command_palette_prev(&mut self) {
        let len = self.filtered_command_entries().len();
        if len > 0 {
            self.command_palette_selected = if self.command_palette_selected == 0 {
                len - 1
            } else {
                self.command_palette_selected - 1
            };
        }
    }

    #[must_use]
    pub fn selected_command_entry(&self) -> Option<&'static CommandPaletteEntry> {
        let entries = self.filtered_command_entries();
        if entries.is_empty() {
            None
        } else {
            let idx = self.command_palette_selected.min(entries.len() - 1);
            Some(entries[idx])
        }
    }

    pub fn toggle_wormgraph_neg_filter(&mut self) -> bool {
        self.wormgraph_neg_only = !self.wormgraph_neg_only;
        self.wormgraph_neg_only
    }

    #[must_use]
    pub fn filtered_wormgraph_timeline(&self) -> Vec<&'static WormGraphCausalNode> {
        CANONICAL_WORMGRAPH_CAUSAL_TIMELINE
            .iter()
            .filter(|node| !self.wormgraph_neg_only || node.is_neg)
            .collect()
    }

    #[must_use]
    pub fn evaluate_funnel_now(
        &self,
        telemetry: &TelemetryEvaluation,
    ) -> Vec<ActionGateStageStatus> {
        let tau = self.epistemic_status(telemetry);
        evaluate_action_gate_funnel(&ActionGateDispatchRequest {
            action_id: format!("agi-dispatch-{:02}", self.active_view.index() + 1),
            openac_pqc_verified: self.openac_pqc_verified,
            consent_scope: self.dispatch_consent_scope.clone(),
            safety_veto_active: self.safety_veto_active,
            epistemic_status: tau,
            freeze_gate_status: USF_FREEZE_GATE_STATUS.to_string(),
            canary_tee_zk_verified: self.canary_tee_zk_verified,
        })
    }

    pub fn evaluate_containment_now(
        &mut self,
        telemetry: &TelemetryEvaluation,
    ) -> AgiContainmentDecision {
        let tau = self.epistemic_status(telemetry);
        let req = AgiContainmentRequest {
            operation: self.containment_operation,
            stage: self.containment_stage,
            target: self.containment_operation.default_target().to_string(),
            reason: self.containment_reason.clone(),
            epistemic_status: tau,
            worker_state: self.worker_suspension_state,
        };
        let decision = evaluate_containment_request(&req);
        self.last_containment_decision = Some(decision.clone());
        decision
    }

    pub fn next_view(&mut self) {
        self.active_view = self.active_view.next();
        self.selected = 0;
        self.active_modal = None;
    }

    pub fn prev_view(&mut self) {
        self.active_view = self.active_view.prev();
        self.selected = 0;
        self.active_modal = None;
    }

    pub fn set_view(&mut self, view: UsfAgiSubView) {
        self.active_view = view;
        self.selected = 0;
        self.active_modal = None;
    }

    #[must_use]
    pub fn epistemic_status(&self, telemetry: &TelemetryEvaluation) -> AgiEpistemicStatus {
        evaluate_agi_epistemic_status(
            telemetry,
            self.acal_degraded,
            self.calibration_ece_bp,
            self.calibration_brier_bp,
            DEFAULT_MAX_CALIBRATION_ECE_BP,
        )
    }

    #[must_use]
    pub fn filtered_items(&self, filter: &UsfTuiFilter) -> Vec<&'static AgiCatalogItem> {
        CANONICAL_AGI_ITEMS
            .iter()
            .filter(|item| item.subview == self.active_view)
            .filter(|item| {
                filter.matches_item(
                    item.category,
                    &[item.normative_gate],
                    &[
                        item.id,
                        item.status_tag,
                        item.scope,
                        item.detail,
                        item.formal_proof_ref,
                        item.acal_ablation_ref,
                        item.receipt_schema,
                    ],
                )
            })
            .collect()
    }

    #[must_use]
    pub fn filtered_rows(
        &self,
        filter: &UsfTuiFilter,
        telemetry: &TelemetryEvaluation,
    ) -> Vec<[String; 4]> {
        let tau = self.epistemic_status(telemetry);
        self.filtered_items(filter)
            .into_iter()
            .map(|item| {
                let state_col = if tau.is_verified() {
                    format!(
                        "{} · tau:{} ({})",
                        item.status_tag,
                        tau.code(),
                        tau.canonical_tau_pt_br()
                    )
                } else {
                    format!(
                        "{} · tau:{} ({})",
                        USF_TELEMETRY_FAIL_CLOSED_TAG,
                        tau.code(),
                        tau.canonical_tau_pt_br()
                    )
                };
                [
                    item.id.to_string(),
                    state_col,
                    item.scope.to_string(),
                    item.detail.to_string(),
                ]
            })
            .collect()
    }

    #[must_use]
    pub fn selected_item(&self, filter: &UsfTuiFilter) -> Option<&'static AgiCatalogItem> {
        let items = self.filtered_items(filter);
        if items.is_empty() {
            None
        } else {
            let idx = self.selected.min(items.len() - 1);
            Some(items[idx])
        }
    }

    pub fn clamp_selection(&mut self, filter: &UsfTuiFilter) {
        let len = self.filtered_items(filter).len();
        self.selected = if len == 0 {
            0
        } else {
            self.selected.min(len - 1)
        };
    }

    pub fn scroll_down(&mut self, filter: &UsfTuiFilter) {
        let len = self.filtered_items(filter).len();
        if len == 0 {
            self.selected = 0;
        } else if self.selected + 1 < len {
            self.selected += 1;
        } else {
            self.selected = len - 1;
        }
    }

    pub fn scroll_up(&mut self) {
        self.selected = self.selected.saturating_sub(1);
    }

    pub fn cycle_containment_operation(&mut self) -> AgiContainmentOperation {
        self.containment_operation = self.containment_operation.next();
        self.containment_operation
    }

    pub fn cycle_model_registry_operation(&mut self) -> ModelRegistryOperation {
        self.model_registry_operation = self.model_registry_operation.next();
        self.model_registry_operation
    }

    pub fn evaluate_dispatch_now(
        &mut self,
        telemetry: &TelemetryEvaluation,
    ) -> ActionGateDispatchDecision {
        let tau = self.epistemic_status(telemetry);
        let action_id = format!("agi-dispatch-{:02}", self.active_view.index() + 1);
        let req = ActionGateDispatchRequest {
            action_id: action_id.clone(),
            openac_pqc_verified: self.openac_pqc_verified,
            consent_scope: self.dispatch_consent_scope.clone(),
            safety_veto_active: self.safety_veto_active,
            epistemic_status: tau,
            freeze_gate_status: USF_FREEZE_GATE_STATUS.to_string(),
            canary_tee_zk_verified: self.canary_tee_zk_verified,
        };
        let decision = evaluate_action_gate_dispatch(&req);
        let queue_entry = decision.to_hold_queue_entry(format!(
            "Q-{}-{:02}",
            decision.failed_gate_id.code(),
            self.fail_hold_queue.len() + 1
        ));
        self.fail_hold_queue.push(queue_entry);
        if decision.blocked {
            let entry = hold_queue_entry_from_decision(
                &req.action_id,
                &decision,
                &self.virtax_telemetry.microvm_id,
            );
            if let Some(existing) = self.hold_queue.iter_mut().find(|e| e.id == entry.id) {
                *existing = entry;
            } else {
                self.hold_queue.push(entry);
            }
        }
        self.last_dispatch_decision = Some(decision.clone());
        decision
    }

    pub fn evaluate_model_registry_now(
        &mut self,
        telemetry: &TelemetryEvaluation,
    ) -> ModelRegistryActionDecision {
        let tau = self.epistemic_status(telemetry);
        let digest = sha256_digest(DEFAULT_MODEL_REGISTRY_ID.as_bytes());
        let req = ModelRegistryActionRequest {
            operation: self.model_registry_operation,
            model_id: DEFAULT_MODEL_REGISTRY_ID.to_string(),
            digest_sha256: digest,
            epistemic_status: tau,
            freeze_gate_status: USF_FREEZE_GATE_STATUS.to_string(),
        };
        let decision = evaluate_model_registry_action(&req);
        self.last_model_registry_decision = Some(decision.clone());
        decision
    }

    pub fn execute_confirmed_containment(
        &mut self,
        operation: AgiContainmentOperation,
        target: &str,
    ) -> String {
        self.containment_executions += 1;
        if operation == AgiContainmentOperation::PeerQuarantine {
            self.p2p_fabric.quarantine_peer(target);
        }
        if matches!(
            operation,
            AgiContainmentOperation::InterruptAuthority
                | AgiContainmentOperation::ContainmentQuarantine
        ) && !self.worker_suspension_state.is_stopped()
        {
            // Recebimento de ACK não comprova parada real (invariante ACK != STOPPED).
            self.worker_suspension_state = WorkerSuspensionState::AckReceivedNotStopped;
        }
        let reason_label = if self.containment_reason.trim().is_empty() {
            "não informado"
        } else {
            self.containment_reason.trim()
        };
        let msg = format!(
            "Contenção confirmada [{}]: alvo '{}' isolado em modo fail-closed · motivo='{}' · worker={} ({USF_POLICY_AUTHORITY_ID})",
            operation.label_pt_br(),
            target,
            reason_label,
            self.worker_suspension_state.label_pt_br()
        );
        self.last_containment_summary = Some(msg.clone());
        msg
    }

    #[must_use]
    pub fn build_jcs_export_payload(
        &self,
        filter: &UsfTuiFilter,
        telemetry: &TelemetryEvaluation,
    ) -> UsfAgiJcsExportPayload {
        let filtered_items: Vec<_> = self
            .filtered_items(filter)
            .into_iter()
            .map(AgiCatalogItem::to_snapshot)
            .collect();
        let telemetry_jcs_sha256 = telemetry
            .status
            .is_verified()
            .then(|| {
                telemetry
                    .snapshot
                    .as_ref()
                    .map(|snap| snap.jcs_sha256.clone())
            })
            .flatten();

        let epistemic_status = self.epistemic_status(telemetry);
        let quarantine_active = matches!(
            self.worker_suspension_state,
            WorkerSuspensionState::AckReceivedNotStopped | WorkerSuspensionState::VerifiedStopped
        );
        let p2p_connected = !self.p2p_fabric.peers.is_empty();
        let operational_profile = resolve_operational_profile(
            epistemic_status,
            quarantine_active,
            p2p_connected,
            false,
            false,
        );

        UsfAgiJcsExportPayload {
            schema_version: USF_AGI_JCS_EXPORT_SCHEMA_V1.to_string(),
            canonicalization: USF_JCS_CANONICALIZATION_ID.to_string(),
            authority_notice: USF_UI_AUTHORITY_NOTICE.to_string(),
            policy_authority: USF_POLICY_AUTHORITY_ID.to_string(),
            freeze_gate: USF_FREEZE_GATE_BANNER.to_string(),
            freeze_gate_status: USF_FREEZE_GATE_STATUS.to_string(),
            rc4_provenance_gate: USF_RC4_PROVENANCE_GATE.to_string(),
            active_agi_subview: self.active_view,
            epistemic_status,
            operational_profile,
            telemetry_status: telemetry.status,
            telemetry_jcs_sha256,
            filter: filter.clone(),
            filtered_items_count: filtered_items.len(),
            filtered_items,
        }
    }

    pub fn export_jcs_fail_closed(
        &mut self,
        filter: &UsfTuiFilter,
        telemetry: &TelemetryEvaluation,
        dir: &Path,
    ) -> Result<(PathBuf, UsfJcsExportArtifact), UsfJcsExportError> {
        let payload = self.build_jcs_export_payload(filter, telemetry);
        let (path, artifact) = ArkheUsfAgiJcsExporter.export_agi_to_dir(&payload, dir)?;
        self.last_agi_jcs_export = Some(artifact.clone());
        Ok((path, artifact))
    }

    #[must_use]
    pub fn telemetry_banner_text_and_style(
        &self,
        telemetry: &TelemetryEvaluation,
    ) -> (String, Style) {
        let tau = self.epistemic_status(telemetry);
        let ece_label = format_calibration_bp(self.calibration_ece_bp);
        let brier_label = format_calibration_bp(self.calibration_brier_bp);
        match tau {
            AgiEpistemicStatus::Verified => {
                let snap = telemetry.snapshot.as_ref();
                let passed = snap.map(|s| s.passed_ac_count()).unwrap_or(0);
                let implemented = snap.map(|s| s.implemented_lab_count()).unwrap_or(0);
                let short_digest = snap
                    .map(|s| s.jcs_sha256.chars().take(23).collect::<String>())
                    .unwrap_or_else(|| "indisponível".to_string());
                (
                    format!(
                        " Estado AGI · tau=VERIFIED ({}) · Telemetria USF P7: {passed}/16 AC PASS · {implemented}/25 impl · ECE={ece_label} · Brier={brier_label} · {short_digest}…",
                        tau.canonical_tau_pt_br()
                    ),
                    Style::default().fg(Palette::VERIFIED).bg(Palette::BG),
                )
            }
            AgiEpistemicStatus::Hold => (
                format!(
                    " Estado AGI · tau=HOLD ({}) · abstinência calibrada · ACAL degradado={} · ECE={ece_label}/{DEFAULT_MAX_CALIBRATION_ECE_BP}bps · Brier={brier_label}",
                    tau.canonical_tau_pt_br(),
                    if self.acal_degraded { "SIM" } else { "NÃO" }
                ),
                Style::default()
                    .fg(Palette::PARTIAL)
                    .bg(Palette::BG)
                    .add_modifier(Modifier::BOLD),
            ),
            AgiEpistemicStatus::Missing
            | AgiEpistemicStatus::Expired
            | AgiEpistemicStatus::Invalid => {
                let status_label = match telemetry.status {
                    TelemetryFreshnessStatus::FailClosedMissing => "FAIL_CLOSED_MISSING",
                    TelemetryFreshnessStatus::FailClosedExpired => "FAIL_CLOSED_EXPIRED",
                    TelemetryFreshnessStatus::FailClosedInvalid => "FAIL_CLOSED_INVALID",
                    TelemetryFreshnessStatus::Verified => "INDETERMINADO",
                };
                (
                    format!(
                        " Estado AGI · {USF_TELEMETRY_FAIL_CLOSED_TAG} · tau={} ({} / {status_label}) · {}",
                        tau.code(),
                        tau.canonical_tau_pt_br(),
                        telemetry.reason_pt_br
                    ),
                    Style::default()
                        .fg(Palette::FAILED)
                        .bg(Palette::BG)
                        .add_modifier(Modifier::BOLD),
                )
            }
        }
    }
}

/// Renderiza a sub-tela ativa da camada AGI dentro de `S8 · USF P7 Studio`.
#[allow(clippy::too_many_arguments)]
pub fn render_agi_subview(
    frame: &mut Frame<'_>,
    area: Rect,
    agi: &UsfAgiState,
    filter: &UsfTuiFilter,
    telemetry: &TelemetryEvaluation,
    last_event_summary: &str,
    table_state: &mut TableState,
    filter_query: &str,
    filter_active: bool,
) {
    let show_filter_bar = filter_active || !filter_query.is_empty();
    let chunks = if show_filter_bar && area.height > 10 {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(1),
                Constraint::Length(1),
                Constraint::Length(1),
                Constraint::Length(1),
                Constraint::Length(1),
                Constraint::Length(1),
                Constraint::Min(4),
                Constraint::Length(1),
            ])
            .split(area)
    } else {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(1),
                Constraint::Length(1),
                Constraint::Length(1),
                Constraint::Length(1),
                Constraint::Length(1),
                Constraint::Min(4),
                Constraint::Length(1),
            ])
            .split(area)
    };

    // 1. Top Bar Epistêmica persistente (linha 1: autoridade e Freeze Gate; linha 2: separação epistêmica, Native Full Node e BitLLM)
    let authority_line = Line::from(vec![
        Span::styled(" USF P7 · Unified Studio [AGI] ", Palette::accent()),
        Span::styled("│ ", Palette::dim()),
        Span::styled(
            USF_UI_AUTHORITY_NOTICE,
            Style::default().fg(Palette::PARTIAL).bg(Palette::BG),
        ),
        Span::styled(" │ ", Palette::dim()),
        Span::styled(
            format!("{USF_FREEZE_GATE_BANNER} ({USF_FREEZE_GATE_STATUS})"),
            Style::default()
                .fg(Palette::FAILED)
                .bg(Palette::BG)
                .add_modifier(Modifier::BOLD),
        ),
    ]);
    frame.render_widget(
        Paragraph::new(authority_line).style(Palette::base()),
        chunks[0],
    );

    let epistemic_runtime_line = Line::from(vec![
        Span::styled(
            format!(" {USF_EPISTEMIC_SEPARATION_NOTICE} "),
            Style::default()
                .fg(Palette::PARTIAL)
                .bg(Palette::BG)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled("│ ", Palette::dim()),
        Span::styled(USF_NATIVE_NODE_LABEL, Palette::muted()),
        Span::styled(" │ ", Palette::dim()),
        Span::styled(USF_LOCAL_BITLLM_ENDPOINT, Palette::muted()),
    ]);
    frame.render_widget(
        Paragraph::new(epistemic_runtime_line).style(Palette::base()),
        chunks[1],
    );

    // 2. Barra das 4 sub-telas AGI + Command Center Ctrl+K + retorno às 9 sub-visões USF P7
    let mut subview_spans = Vec::with_capacity(UsfAgiSubView::ALL.len() * 2 + 4);
    for view in UsfAgiSubView::ALL {
        let style = if view == agi.active_view {
            Style::default()
                .fg(Palette::BG)
                .bg(Palette::ACCENT)
                .add_modifier(Modifier::BOLD)
        } else {
            Palette::muted()
        };
        subview_spans.push(Span::styled(format!(" {} ", view.short_title()), style));
        subview_spans.push(Span::raw(" "));
    }
    subview_spans.push(Span::styled(
        "│ [Ctrl+K] Command Center ",
        Palette::accent(),
    ));
    subview_spans.push(Span::styled("│ [u] USF P7 (9) ", Palette::dim()));
    frame.render_widget(
        Paragraph::new(Line::from(subview_spans)).style(Palette::base()),
        chunks[2],
    );

    // 3. Barra de estado epistêmico AGI & telemetria viva fail-closed
    let (telemetry_text, telemetry_style) = agi.telemetry_banner_text_and_style(telemetry);
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(telemetry_text, telemetry_style)))
            .style(Palette::base()),
        chunks[3],
    );

    // 4. Barra de KPIs e atalhos contextuais da sub-tela AGI ativa (6 camadas + P2P P0–P8)
    let kpi_text = match agi.active_view {
        UsfAgiSubView::CognitionMemory => {
            let timeline_nodes = agi.filtered_wormgraph_timeline();
            format!(
                "DPG · S1 REJECTED_UNGROUNDED: {} · WormGraph NEG={} ({}/{} nós Timeline Causal JCS) · {} · [n] NEG · [Ctrl+K] Comandos",
                agi.dpg_s1.rejected_ungrounded_count,
                if agi.wormgraph_neg_only { "ATIVO" } else { "TODOS" },
                timeline_nodes.len(),
                CANONICAL_WORMGRAPH_CAUSAL_TIMELINE.len(),
                filter.summary_pt_br()
            )
        }
        UsfAgiSubView::ExecutionContainment => {
            let funnel = agi.evaluate_funnel_now(telemetry);
            let passed_stages = funnel.iter().filter(|s| s.passed).count();
            format!(
                "Funil ActionGate G0..G5 + G_FAIL ({passed_stages}/6 ok) · ActionGate G0–G5 · Fila G_FAIL/Hold ({}) · Virtax/Firecracker: {} ({}/{}MiB · rede:{}) · Contenção ({}) · {} · [t] agi-dispatch-action",
                agi.fail_hold_queue.len().max(agi.hold_queue.len()),
                agi.virtax_telemetry.microvm_id,
                agi.virtax_telemetry.memory_mb,
                agi.virtax_telemetry.memory_limit_mb,
                if agi.virtax_telemetry.network_blocked {
                    "BLOQUEADA"
                } else {
                    "ABERTA"
                },
                agi.containment_executions,
                agi.worker_suspension_state.label_pt_br()
            )
        }
        UsfAgiSubView::EvaluationFormalProofs => format!(
            "Checklist O-06 {}/48 · 12 Sinais AGITB ({}/12) · Xu-TGR: {} · O-05: {} · ECE={} · Brier={} · [Enter] agi-evidence-inspector",
            agi.audit_readiness.o06_verified,
            agi.audit_readiness.agitb_signals_observed,
            agi.audit_readiness.xu_tgr_status,
            agi.audit_readiness.o05_reproduction_status,
            format_calibration_bp(agi.calibration_ece_bp),
            format_calibration_bp(agi.calibration_brier_bp)
        ),
        UsfAgiSubView::AsiGovernanceFederation => format!(
            "ASI L7–L10 · ModelRegistry ({}) · P2P P0–P8: {} peers (I-11: 0 mockados) · {} · DID/Mandate/Bitstring={} · {} · [p] agi-model-promotion",
            agi.model_registry_operation.code(),
            agi.p2p_fabric.active_peer_count(),
            SYMMETRIC_NAT_HOLE_PUNCH_LIMIT,
            if agi.p2p_fabric.admission.did_ed25519_verified
                && agi.p2p_fabric.admission.mandate_ttl_valid
                && agi.p2p_fabric.admission.bitstring_status_checked
            {
                "VERIFIED"
            } else {
                "FAIL_CLOSED"
            },
            agi.p2p_fabric.job_protocol.protocol_id
        ),
    };
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            format!(" {kpi_text}"),
            Palette::muted(),
        )))
        .style(Palette::base()),
        chunks[4],
    );

    let (table_area, footer_area) = if show_filter_bar && area.height > 10 {
        let cursor = if filter_active { "_" } else { "" };
        let filter_line = Line::from(vec![
            Span::styled(" Filtro (/): ", Palette::accent()),
            Span::raw(format!("{filter_query}{cursor}")),
        ]);
        frame.render_widget(
            Paragraph::new(filter_line).style(Palette::base()),
            chunks[5],
        );
        (chunks[6], chunks[7])
    } else {
        (chunks[5], chunks[6])
    };

    let (main_table_area, split_pane_area) = if agi.split_view_open && table_area.width >= 60 {
        let split_chunks = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(60), Constraint::Percentage(40)])
            .split(table_area);
        (split_chunks[0], Some(split_chunks[1]))
    } else if agi.split_view_open && table_area.height >= 10 {
        let split_chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
            .split(table_area);
        (split_chunks[0], Some(split_chunks[1]))
    } else {
        (table_area, None)
    };

    let rows_data = agi.filtered_rows(filter, telemetry);
    let block = Block::default()
        .title(format!(" S8 · {} ", agi.active_view.title()))
        .title_bottom(format!(
            " {USF_RC4_PROVENANCE_GATE} · [a] AGI(4) · [u] USF(9) · [t] G0–G5 · [z/d] Contenção · [p] ModelRegistry · [e] JCS "
        ))
        .borders(Borders::ALL)
        .border_style(Palette::border_hi())
        .style(Palette::base());

    if rows_data.is_empty() {
        let inner = block.inner(main_table_area);
        frame.render_widget(block, main_table_area);
        frame.render_widget(
            Paragraph::new(
                "Nenhum item AGI corresponde ao filtro atual. Pressione Esc para limpar o filtro.",
            )
            .style(Palette::muted()),
            inner,
        );
    } else {
        let clamped = agi.selected.min(rows_data.len() - 1);
        table_state.select(Some(clamped));
        let header = Row::new(vec!["IDENTIFICADOR", "ESTADO / TAU", "ESCOPO", "DETALHE"])
            .style(Palette::dim());
        let rows: Vec<Row<'_>> = rows_data
            .into_iter()
            .map(|cols| Row::new(cols.to_vec()).style(Palette::base()))
            .collect();
        render_scrollable_table(
            frame,
            main_table_area,
            block,
            header,
            rows,
            [
                Constraint::Length(20),
                Constraint::Length(30),
                Constraint::Length(30),
                Constraint::Min(24),
            ],
            table_state,
        );
    }

    if let Some(split_area) = split_pane_area {
        let split_block = Block::default()
            .title(" Split-View Artifacts (Lean 4+WASM / Diff / ACAL) ")
            .borders(Borders::ALL)
            .border_style(Palette::border_hi())
            .style(Palette::base());
        let inner = split_block.inner(split_area);
        frame.render_widget(split_block, split_area);
        let mut split_lines = Vec::new();
        if let Some(art) = agi.active_split_artifact() {
            split_lines.push(Line::from(vec![
                Span::styled(format!("[{}] ", art.kind.code()), Palette::accent()),
                Span::raw(art.title.as_str()),
            ]));
            split_lines.push(Line::from(Span::styled(
                format!("JCS: {}", art.jcs_sha256),
                Palette::dim(),
            )));
            split_lines.push(Line::from(""));
            for content_line in art.content.lines() {
                split_lines.push(Line::from(content_line.to_string()));
            }
        } else {
            split_lines.push(Line::from("Nenhum artefato disponível no Split-View."));
        }
        frame.render_widget(Paragraph::new(split_lines).style(Palette::base()), inner);
    }

    let footer_line = Line::from(vec![
        Span::styled(" Auditoria: ", Palette::accent()),
        Span::raw(last_event_summary),
    ]);
    frame.render_widget(
        Paragraph::new(footer_line).style(Palette::base()),
        footer_area,
    );
}

/// Renderiza o modal interativo ativo da camada AGI (sempre fechável por `Esc`).
pub fn render_agi_modal(
    frame: &mut Frame<'_>,
    area: Rect,
    agi: &UsfAgiState,
    filter: &UsfTuiFilter,
    telemetry: &TelemetryEvaluation,
    audit_log: &[String],
    scroll: u16,
) {
    let modal = agi
        .active_modal
        .unwrap_or(UsfAgiModalKind::ReceiptProofAcalInspector);
    let tau = agi.epistemic_status(telemetry);

    let mut lines = vec![
        Line::from(Span::styled(USF_UI_AUTHORITY_NOTICE, Palette::accent())),
        Line::from(format!(
            "{USF_FREEZE_GATE_BANNER} ({USF_FREEZE_GATE_STATUS}) · {USF_RC4_PROVENANCE_GATE}"
        )),
        Line::from(format!(
            "Sub-tela AGI: {} · Disciplina tau: {} ({})",
            agi.active_view.short_title(),
            tau.code(),
            tau.canonical_tau_pt_br()
        )),
        Line::from(""),
    ];

    match modal {
        UsfAgiModalKind::ActionGateDispatch => {
            let decision = agi.last_dispatch_decision.clone().unwrap_or_else(|| {
                evaluate_action_gate_dispatch(&ActionGateDispatchRequest {
                    action_id: format!("agi-dispatch-{:02}", agi.active_view.index() + 1),
                    openac_pqc_verified: agi.openac_pqc_verified,
                    consent_scope: agi.dispatch_consent_scope.clone(),
                    safety_veto_active: agi.safety_veto_active,
                    epistemic_status: tau,
                    freeze_gate_status: USF_FREEZE_GATE_STATUS.to_string(),
                    canary_tee_zk_verified: agi.canary_tee_zk_verified,
                })
            });
            let funnel = agi.evaluate_funnel_now(telemetry);
            let consent_label = agi
                .dispatch_consent_scope
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("AUSENTE (pré-condição não satisfeita)");
            lines.push(Line::from(format!(
                "Modal Canônico: {} · {USF_EPISTEMIC_SEPARATION_NOTICE}",
                modal.canonical_id()
            )));
            if !tau.is_verified() {
                lines.push(Line::from(format!(
                    "BLOQUEIO FAIL-CLOSED: despacho travado porque tau={} (exige VERIFIED).",
                    tau.code()
                )));
            }
            lines.push(Line::from(
                "Funil Fail-Closed ActionGate G0..G5 + G_FAIL / Hold:",
            ));
            for stage in &funnel {
                let state_str = if stage.passed { "PASS" } else { "BLOQUEADO" };
                let detail = stage
                    .blocking_reason
                    .as_deref()
                    .map(|r| format!(" — {r}"))
                    .unwrap_or_default();
                lines.push(Line::from(format!(
                    "  • {} [{}]{detail}",
                    stage.stage.label_pt_br(),
                    state_str
                )));
            }
            lines.push(Line::from(format!(
                "  • consent_scope (LGPD): {consent_label} · SAFETY_VETO={} · OpenAC+/PQC={} · TEE/ZK={}",
                if agi.safety_veto_active {
                    "ATIVO"
                } else {
                    "ARMADO"
                },
                if agi.openac_pqc_verified {
                    "VERIFICADO"
                } else {
                    "AUSENTE"
                },
                if agi.canary_tee_zk_verified {
                    "VERIFICADO"
                } else {
                    "AUSENTE"
                }
            )));
            lines.push(Line::from(format!(
                "Fila G_FAIL / Hold:   {} entrada(s) · Virtax / Firecracker: {} ({}/{}MiB · rede:{} · microVMs={} · snaps={} · jailer={})",
                agi.fail_hold_queue.len().max(agi.hold_queue.len()),
                agi.virtax_telemetry.microvm_id,
                agi.virtax_telemetry.memory_mb,
                agi.virtax_telemetry.memory_limit_mb,
                if agi.virtax_telemetry.network_blocked {
                    "BLOQUEADA (fail-closed)"
                } else {
                    "NÃO ISOLADA"
                },
                agi.virtax_firecracker.active_microvms,
                agi.virtax_firecracker.snapshots_count,
                if agi.virtax_firecracker.jailer_enforced {
                    "ATIVO"
                } else {
                    "AUSENTE"
                }
            )));
            lines.push(Line::from(format!(
                "Veredito Fail-Closed: {} · Fila: {} (bloqueado={}) · Portão: {} ({})",
                decision.verdict.code(),
                decision.queue_state.code(),
                if decision.blocked { "SIM" } else { "NÃO" },
                decision.failed_gate_id.code(),
                decision.failed_gate
            )));
            let trace_summary: String = decision
                .stage_trace
                .iter()
                .map(|t| format!("{}={}", t.stage.code(), t.status.code()))
                .collect::<Vec<_>>()
                .join(" · ");
            lines.push(Line::from(format!(
                "Traço G0–G5:          {trace_summary} · consent_scope: {consent_label}"
            )));
            lines.push(Line::from(format!(
                "Diagnóstico:          {}",
                decision.reason_pt_br
            )));
            lines.push(Line::from(""));
            lines.push(Line::from(
                "Controles: [Esc] Fechar modal · Sem execução real sob Freeze Gate: NOT_AUTHORIZED",
            ));
        }
        UsfAgiModalKind::ContainmentKillSwitch => {
            lines.push(Line::from(format!(
                "Modal Canônico: {} · Resposta Graduada: {}",
                modal.canonical_id(),
                agi.containment_stage.label_pt_br()
            )));
            if !tau.is_verified() {
                lines.push(Line::from(format!(
                    "BLOQUEIO FAIL-CLOSED: controle de contenção travado porque tau={} (exige VERIFIED).",
                    tau.code()
                )));
            }
            lines.push(Line::from(
                "Operações de Contenção / Kill-Switch, Quarentena de Peer & Rollback:",
            ));
            for op in AgiContainmentOperation::ALL {
                let marker = if op == agi.containment_operation {
                    "▶"
                } else {
                    " "
                };
                lines.push(Line::from(format!(
                    "  {marker} {} · alvo: {}",
                    op.label_pt_br(),
                    op.default_target()
                )));
            }
            let reason_display = if agi.containment_reason.trim().is_empty() {
                "AUSENTE (obrigatório para prosseguir)"
            } else {
                agi.containment_reason.trim()
            };
            lines.push(Line::from(""));
            lines.push(Line::from(format!(
                "Operação selecionada:  {}",
                agi.containment_operation.label_pt_br()
            )));
            lines.push(Line::from(format!(
                "Alvo de contenção:     {}",
                agi.containment_operation.default_target()
            )));
            lines.push(Line::from(format!(
                "Motivo obrigatório:    {reason_display}"
            )));
            lines.push(Line::from(format!(
                "Suspensão de Worker:   {} (ACK != STOPPED)",
                agi.worker_suspension_state.label_pt_br()
            )));
            lines.push(Line::from(format!(
                "Peers em quarentena:   {} · Peers P2P ativos: {} (I-11: 0 mockados)",
                agi.p2p_fabric.quarantined_peers.len(),
                agi.p2p_fabric.active_peer_count()
            )));
            lines.push(Line::from(format!(
                "Execuções confirmadas: {}",
                agi.containment_executions
            )));
            if let Some(summary) = &agi.last_containment_summary {
                lines.push(Line::from(format!("Último evento:         {summary}")));
            }
            lines.push(Line::from(""));
            lines.push(Line::from(
                "Confirmação explícita obrigatória (exige motivo + tau=VERIFIED): pressione [c] para confirmar ou [Esc] para fechar.",
            ));
        }
        UsfAgiModalKind::ReceiptProofAcalInspector => {
            lines.push(Line::from(format!(
                "Modal Canônico: {} (somente leitura) · Assinatura: Ed25519 + ML-DSA-65 · C2PA / Rekor",
                modal.canonical_id()
            )));
            if let Some(item) = agi.selected_item(filter) {
                lines.push(Line::from(format!("Identificador:     {}", item.id)));
                lines.push(Line::from(format!(
                    "Estado/Tag:        {}",
                    item.status_tag
                )));
                lines.push(Line::from(format!("Escopo:            {}", item.scope)));
                lines.push(Line::from(format!("Detalhe:           {}", item.detail)));
                lines.push(Line::from(""));
                lines.push(Line::from(format!(
                    "Schema Recibo JCS: {}",
                    item.receipt_schema
                )));
                lines.push(Line::from(format!(
                    "Prova Formal:      {}",
                    item.formal_proof_ref
                )));
                lines.push(Line::from(format!(
                    "Ablação ACAL:      {}",
                    item.acal_ablation_ref
                )));
            } else {
                lines.push(Line::from(
                    "Nenhum item AGI selecionado (seleção filtrada vazia).",
                ));
            }
            lines.push(Line::from(""));
            lines.push(Line::from(format!(
                "DPG · S1 REJECTED_UNGROUNDED: {} · WormGraph Timeline Causal JCS (filtro NEG={}):",
                agi.dpg_s1.rejected_ungrounded_count,
                if agi.wormgraph_neg_only {
                    "ATIVO"
                } else {
                    "TODOS"
                }
            )));
            for node in agi.filtered_wormgraph_timeline() {
                lines.push(Line::from(format!(
                    "  • {} [{}] {} ({})",
                    node.node_id, node.event_kind, node.summary_pt_br, node.jcs_ref
                )));
            }
            lines.push(Line::from(""));
            lines.push(Line::from("Telemetria Viva & Digest RFC 8785 JCS:"));
            if let Some(snap) = telemetry
                .status
                .is_verified()
                .then_some(telemetry.snapshot.as_ref())
                .flatten()
            {
                lines.push(Line::from(format!(
                    "  • Telemetria AC-01..AC-16: VERIFIED ({}/16 AC · {}/25 labs)",
                    snap.passed_ac_count(),
                    snap.implemented_lab_count()
                )));
                lines.push(Line::from(format!("  • Digest JCS: {}", snap.jcs_sha256)));
            } else {
                lines.push(Line::from(format!(
                    "  • {USF_TELEMETRY_FAIL_CLOSED_TAG} · tau={} ({}) · {}",
                    tau.code(),
                    tau.canonical_tau_pt_br(),
                    telemetry.reason_pt_br
                )));
            }
            if let Some(export) = &agi.last_agi_jcs_export {
                lines.push(Line::from(format!(
                    "  • Última exportação JCS AGI: {}",
                    export.sha256_digest
                )));
            }
            lines.push(Line::from(""));
            lines.push(Line::from("Últimos eventos de auditoria:"));
            for ev in audit_log.iter().rev().take(3) {
                lines.push(Line::from(format!("  • {ev}")));
            }
        }
        UsfAgiModalKind::ModelRegistryPromotePin => {
            let digest = sha256_digest(DEFAULT_MODEL_REGISTRY_ID.as_bytes());
            let decision = agi.last_model_registry_decision.clone().unwrap_or_else(|| {
                evaluate_model_registry_action(&ModelRegistryActionRequest {
                    operation: agi.model_registry_operation,
                    model_id: DEFAULT_MODEL_REGISTRY_ID.to_string(),
                    digest_sha256: digest.clone(),
                    epistemic_status: tau,
                    freeze_gate_status: USF_FREEZE_GATE_STATUS.to_string(),
                })
            });
            lines.push(Line::from(format!(
                "Modal Canônico: {} · Fluxo 2 Etapas: {}",
                modal.canonical_id(),
                agi.model_promotion_step.label_pt_br()
            )));
            if !tau.is_verified() {
                lines.push(Line::from(format!(
                    "BLOQUEIO FAIL-CLOSED: promoção travada porque tau={} (exige VERIFIED).",
                    tau.code()
                )));
            }
            lines.push(Line::from(format!(
                "Modelo alvo:          {DEFAULT_MODEL_REGISTRY_ID}"
            )));
            lines.push(Line::from(format!("Digest SHA-256:       {digest}")));
            lines.push(Line::from(format!(
                "Checklist O-06:       {}/48 (completo={})",
                agi.audit_readiness.o06_verified,
                if agi.audit_readiness.is_o06_complete() {
                    "SIM"
                } else {
                    "NÃO"
                }
            )));
            lines.push(Line::from(format!(
                "Operação selecionada: {}",
                agi.model_registry_operation.label_pt_br()
            )));
            lines.push(Line::from(""));
            lines.push(Line::from(format!(
                "Status Fail-Closed:   {} (autorizado={})",
                decision.status_code,
                if decision.allowed { "SIM" } else { "NÃO" }
            )));
            lines.push(Line::from(format!(
                "Justificativa:        {}",
                decision.reason_pt_br
            )));
            lines.push(Line::from(""));
            lines.push(Line::from(
                "Regra normativa: promote e pin exigem tau=VERIFIED + O-06 48/48 + 2 etapas e permanecem bloqueados sob Freeze Gate: NOT_AUTHORIZED (USF-FND-003). Pressione [Esc] para fechar.",
            ));
        }
    }

    render_wrapped_modal(frame, area, modal.title_pt_br(), lines, scroll);
}

/// Renderiza o overlay do Command Center (`Ctrl+K`) na tela `S8 · USF P7 Studio`.
pub fn render_command_palette(
    frame: &mut Frame<'_>,
    area: Rect,
    agi: &UsfAgiState,
    telemetry: &TelemetryEvaluation,
) {
    let tau = agi.epistemic_status(telemetry);
    let entries = agi.filtered_command_entries();
    let selected = agi
        .command_palette_selected
        .min(entries.len().saturating_sub(1));

    let mut lines = vec![
        Line::from(Span::styled(
            format!(
                "Command Center S8 (Ctrl+K) · tau={} ({}) · {USF_EPISTEMIC_SEPARATION_NOTICE}",
                tau.code(),
                tau.canonical_tau_pt_br()
            ),
            Palette::accent(),
        )),
        Line::from(format!("Busca: {}_", agi.command_palette_query)),
        Line::from(""),
    ];

    if entries.is_empty() {
        lines.push(Line::from(
            "Nenhum comando corresponde à busca atual. Pressione Backspace ou Esc.",
        ));
    } else {
        for (idx, entry) in entries.iter().enumerate() {
            let marker = if idx == selected { "▶" } else { " " };
            let style = if idx == selected {
                Style::default()
                    .fg(Palette::BG)
                    .bg(Palette::ACCENT)
                    .add_modifier(Modifier::BOLD)
            } else {
                Palette::base()
            };
            lines.push(Line::from(Span::styled(
                format!(
                    " {marker} [{}] {} ({}) ",
                    entry.category.label_pt_br(),
                    entry.title_pt_br,
                    entry.shortcut_hint
                ),
                style,
            )));
        }
    }

    lines.push(Line::from(""));
    lines.push(Line::from(
        "Controles: [↑/↓] Selecionar · [Enter] Executar comando · [Esc] Fechar Command Center",
    ));

    render_wrapped_modal(
        frame,
        area,
        " COMMAND CENTER · S8 USF P7 STUDIO (Ctrl+K) ",
        lines,
        0,
    );
}

#[cfg(test)]
mod tests {
    use arkhe_usf::ac_matrix_telemetry::{
        emit_live_ac_matrix_telemetry, evaluate_telemetry_snapshot,
        DEFAULT_TELEMETRY_MAX_AGE_SECONDS,
    };

    use super::*;

    fn verified_telemetry() -> TelemetryEvaluation {
        let live_snap = emit_live_ac_matrix_telemetry(
            "2026-12-27T12:00:00Z",
            DEFAULT_TELEMETRY_MAX_AGE_SECONDS,
        )
        .expect("emitir telemetria viva");
        evaluate_telemetry_snapshot(Some(&live_snap), "2026-12-27T12:01:00Z")
    }

    #[test]
    fn usf_agi_state_new_starts_without_synthetic_calibration_or_consent() {
        let state = UsfAgiState::new();
        assert_eq!(state.calibration_ece_bp, None);
        assert_eq!(state.calibration_brier_bp, None);
        assert_eq!(state.dispatch_consent_scope, None);
    }

    #[test]
    fn usf_agi_epistemic_status_holds_when_ece_or_brier_is_missing() {
        let verified = verified_telemetry();

        let default_state = UsfAgiState::new();
        assert_eq!(
            default_state.epistemic_status(&verified),
            AgiEpistemicStatus::Hold
        );

        let mut missing_brier = UsfAgiState::new();
        missing_brier.calibration_ece_bp = Some(150);
        assert_eq!(
            missing_brier.epistemic_status(&verified),
            AgiEpistemicStatus::Hold
        );

        let mut missing_ece = UsfAgiState::new();
        missing_ece.calibration_brier_bp = Some(180);
        assert_eq!(
            missing_ece.epistemic_status(&verified),
            AgiEpistemicStatus::Hold
        );

        let mut measured = UsfAgiState::new();
        measured.calibration_ece_bp = Some(150);
        measured.calibration_brier_bp = Some(180);
        assert_eq!(
            measured.epistemic_status(&verified),
            AgiEpistemicStatus::Verified
        );
    }

    #[test]
    fn usf_agi_telemetry_banner_never_shows_synthetic_values_and_shows_hold_hipotese_when_missing()
    {
        let verified = verified_telemetry();
        let state = UsfAgiState::new();
        let (banner, _) = state.telemetry_banner_text_and_style(&verified);

        assert!(!banner.contains("ECE=180bps"));
        assert!(!banner.contains("Brier=210bps"));
        assert!(
            banner.contains("não medido"),
            "banner deve indicar 'não medido': {banner}"
        );
        assert!(
            banner.contains("HOLD (HIPÓTESE)"),
            "banner deve indicar 'HOLD (HIPÓTESE)': {banner}"
        );
    }

    #[test]
    fn usf_agi_canonical_tau_pt_br_maps_all_epistemic_states() {
        assert_eq!(
            AgiEpistemicStatus::Verified.canonical_tau_pt_br(),
            "CONFIRMADO"
        );
        assert_eq!(AgiEpistemicStatus::Hold.canonical_tau_pt_br(), "HIPÓTESE");
        assert_eq!(
            AgiEpistemicStatus::Missing.canonical_tau_pt_br(),
            "NÃO ENCONTRADO"
        );
        assert_eq!(
            AgiEpistemicStatus::Expired.canonical_tau_pt_br(),
            "NÃO ENCONTRADO"
        );
        assert_eq!(
            AgiEpistemicStatus::Invalid.canonical_tau_pt_br(),
            "NÃO ENCONTRADO"
        );
    }
}
