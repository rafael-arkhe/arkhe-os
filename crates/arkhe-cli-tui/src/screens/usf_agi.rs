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
    evaluate_action_gate_dispatch, evaluate_agi_epistemic_status, evaluate_model_registry_action,
    validate_agi_jcs_payload, ActionGateDispatchDecision, ActionGateDispatchRequest,
    ActionGateHoldQueueEntry, AgiCatalogItem, AgiContainmentOperation, AgiEpistemicStatus,
    ModelRegistryActionDecision, ModelRegistryActionRequest, ModelRegistryOperation,
    UsfAgiJcsExportPayload, UsfAgiJcsExporter, UsfAgiModalKind, UsfAgiSubView,
    VirtaxFirecrackerSummary, CANONICAL_AGI_ITEMS, DEFAULT_MAX_CALIBRATION_ECE_BP,
    USF_AGI_JCS_EXPORT_SCHEMA_V1,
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
    pub containment_operation: AgiContainmentOperation,
    pub model_registry_operation: ModelRegistryOperation,
    pub acal_degraded: bool,
    pub calibration_ece_bp: Option<u32>,
    pub calibration_brier_bp: Option<u32>,
    pub openac_pqc_verified: bool,
    pub canary_tee_zk_verified: bool,
    pub dispatch_consent_scope: Option<String>,
    pub safety_veto_active: bool,
    pub last_dispatch_decision: Option<ActionGateDispatchDecision>,
    pub fail_hold_queue: Vec<ActionGateHoldQueueEntry>,
    pub virtax_firecracker: VirtaxFirecrackerSummary,
    pub last_model_registry_decision: Option<ModelRegistryActionDecision>,
    pub containment_executions: usize,
    pub last_containment_summary: Option<String>,
    pub last_agi_jcs_export: Option<UsfJcsExportArtifact>,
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
            containment_operation: AgiContainmentOperation::InterruptAuthority,
            model_registry_operation: ModelRegistryOperation::Promote,
            acal_degraded: false,
            calibration_ece_bp: None,
            calibration_brier_bp: None,
            openac_pqc_verified: false,
            canary_tee_zk_verified: false,
            dispatch_consent_scope: None,
            safety_veto_active: false,
            last_dispatch_decision: None,
            fail_hold_queue: Vec::new(),
            virtax_firecracker: VirtaxFirecrackerSummary::fail_closed_default(),
            last_model_registry_decision: None,
            containment_executions: 0,
            last_containment_summary: None,
            last_agi_jcs_export: None,
        }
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
        let msg = format!(
            "Contenção confirmada [{}]: alvo '{}' isolado em modo fail-closed ({USF_POLICY_AUTHORITY_ID})",
            operation.label_pt_br(),
            target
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

        UsfAgiJcsExportPayload {
            schema_version: USF_AGI_JCS_EXPORT_SCHEMA_V1.to_string(),
            canonicalization: USF_JCS_CANONICALIZATION_ID.to_string(),
            authority_notice: USF_UI_AUTHORITY_NOTICE.to_string(),
            policy_authority: USF_POLICY_AUTHORITY_ID.to_string(),
            freeze_gate: USF_FREEZE_GATE_BANNER.to_string(),
            freeze_gate_status: USF_FREEZE_GATE_STATUS.to_string(),
            rc4_provenance_gate: USF_RC4_PROVENANCE_GATE.to_string(),
            active_agi_subview: self.active_view,
            epistemic_status: self.epistemic_status(telemetry),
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
    let chunks = if show_filter_bar && area.height > 9 {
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
    } else {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(1),
                Constraint::Length(1),
                Constraint::Length(1),
                Constraint::Length(1),
                Constraint::Min(4),
                Constraint::Length(1),
            ])
            .split(area)
    };

    // 1. Barra de autoridade e Freeze Gate (preservação obrigatória)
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

    // 2. Barra das 4 sub-telas AGI + retorno às 9 sub-visões USF P7
    let mut subview_spans = Vec::with_capacity(UsfAgiSubView::ALL.len() * 2 + 2);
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
    subview_spans.push(Span::styled("│ [u] USF P7 (9) ", Palette::dim()));
    frame.render_widget(
        Paragraph::new(Line::from(subview_spans)).style(Palette::base()),
        chunks[1],
    );

    // 3. Barra de estado epistêmico AGI & telemetria viva fail-closed
    let (telemetry_text, telemetry_style) = agi.telemetry_banner_text_and_style(telemetry);
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(telemetry_text, telemetry_style)))
            .style(Palette::base()),
        chunks[2],
    );

    // 4. Barra de KPIs e atalhos contextuais da sub-tela AGI ativa
    let kpi_text = match agi.active_view {
        UsfAgiSubView::CognitionMemory => format!(
            "ASM B1–B7 · Dream-RSI · AACA · {} · [t] ActionGate G0–G5 · [Enter] Inspetor JCS/ACAL · [e] Exportar JCS",
            filter.summary_pt_br()
        ),
        UsfAgiSubView::ExecutionContainment => format!(
            "ActionGate G0–G5 · Fila G_FAIL/Hold ({}) · Virtax/Firecracker: {} ({} microVMs/{} snaps) · Contenção ({}) · [t] Despacho G0–G5",
            agi.fail_hold_queue.len(),
            agi.virtax_firecracker.microvm_state,
            agi.virtax_firecracker.active_microvms,
            agi.virtax_firecracker.snapshots_count,
            agi.containment_executions
        ),
        UsfAgiSubView::EvaluationFormalProofs => format!(
            "AGI-DEF-01 (F1–F6) · ECE={} · Brier={} · INV-ARKHE-01..18 · [Enter] Prova Formal/ACAL · [e] Exportar JCS",
            format_calibration_bp(agi.calibration_ece_bp),
            format_calibration_bp(agi.calibration_brier_bp)
        ),
        UsfAgiSubView::AsiGovernanceFederation => format!(
            "ASI L7–L10 · ModelRegistry ({}) · Seam S6–S7 · AGIEVM · Juno · [p] Modal ModelRegistry · [z] Quarentena L10 · [e] JCS",
            agi.model_registry_operation.code()
        ),
    };
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            format!(" {kpi_text}"),
            Palette::muted(),
        )))
        .style(Palette::base()),
        chunks[3],
    );

    let (table_area, footer_area) = if show_filter_bar && area.height > 9 {
        let cursor = if filter_active { "_" } else { "" };
        let filter_line = Line::from(vec![
            Span::styled(" Filtro (/): ", Palette::accent()),
            Span::raw(format!("{filter_query}{cursor}")),
        ]);
        frame.render_widget(
            Paragraph::new(filter_line).style(Palette::base()),
            chunks[4],
        );
        (chunks[5], chunks[6])
    } else {
        (chunks[4], chunks[5])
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
        let inner = block.inner(table_area);
        frame.render_widget(block, table_area);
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
            table_area,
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
            let consent_label = agi
                .dispatch_consent_scope
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("AUSENTE (pré-condição não satisfeita)");
            lines.push(Line::from("Pipeline Fail-Closed ActionGate G0–G5:"));
            lines.push(Line::from(format!(
                "  • G0 OpenAC+ / PQC:             {}",
                if agi.openac_pqc_verified {
                    "VERIFICADO (Ed25519 + ML-DSA-65)"
                } else {
                    "AUSENTE / G_FAIL"
                }
            )));
            lines.push(Line::from(format!(
                "  • G1 SafetyPlane (SAFETY_VETO): {}",
                if agi.safety_veto_active {
                    "ATIVO (VETO)"
                } else {
                    "ARMADO (sem veto ativo)"
                }
            )));
            lines.push(Line::from(format!(
                "  • G2 Política / consent_scope:  {consent_label}"
            )));
            lines.push(Line::from(format!(
                "  • G3 Evidência / Disciplina tau: {} ({})",
                tau.code(),
                tau.canonical_tau_pt_br()
            )));
            lines.push(Line::from(format!(
                "  • G4 Canário / Freeze Gate:     {USF_FREEZE_GATE_BANNER}"
            )));
            lines.push(Line::from(format!(
                "  • G5 TEE / ZK (BN254+workload): {}",
                if agi.canary_tee_zk_verified {
                    "VERIFICADO"
                } else {
                    "AUSENTE / G_FAIL"
                }
            )));
            lines.push(Line::from(""));
            lines.push(Line::from(format!(
                "Veredito Fail-Closed: {} · Fila: {} (bloqueado={})",
                decision.verdict.code(),
                decision.queue_state.code(),
                if decision.blocked { "SIM" } else { "NÃO" }
            )));
            lines.push(Line::from(format!(
                "Portão de Bloqueio:   {} ({})",
                decision.failed_gate_id.code(),
                decision.failed_gate
            )));
            lines.push(Line::from(format!(
                "Diagnóstico:          {}",
                decision.reason_pt_br
            )));
            lines.push(Line::from(format!(
                "Fila G_FAIL / Hold:   {} item(ns) retido(s)",
                agi.fail_hold_queue.len()
            )));
            lines.push(Line::from(format!(
                "Virtax / Firecracker: {} · {} · microVMs={} · snaps={} · jailer={}",
                agi.virtax_firecracker.runtime_id,
                agi.virtax_firecracker.microvm_state,
                agi.virtax_firecracker.active_microvms,
                agi.virtax_firecracker.snapshots_count,
                if agi.virtax_firecracker.jailer_enforced {
                    "ATIVO"
                } else {
                    "AUSENTE"
                }
            )));
            lines.push(Line::from(""));
            lines.push(Line::from(
                "Controles: [Esc] Fechar modal · Sem execução real sob Freeze Gate: NOT_AUTHORIZED",
            ));
        }
        UsfAgiModalKind::ContainmentKillSwitch => {
            lines.push(Line::from(
                "Operações de Contenção / Kill-Switch & Rollback:",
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
                "Execuções confirmadas: {}",
                agi.containment_executions
            )));
            if let Some(summary) = &agi.last_containment_summary {
                lines.push(Line::from(format!("Último evento:         {summary}")));
            }
            lines.push(Line::from(""));
            lines.push(Line::from(
                "Confirmação explícita obrigatória: pressione [c] para abrir confirmação crítica ou [Esc] para fechar.",
            ));
        }
        UsfAgiModalKind::ReceiptProofAcalInspector => {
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
                "Modelo alvo:          {DEFAULT_MODEL_REGISTRY_ID}"
            )));
            lines.push(Line::from(format!("Digest SHA-256:       {digest}")));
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
                "Regra normativa: promote e pin permanecem bloqueados sob Freeze Gate: NOT_AUTHORIZED (USF-FND-003). Pressione [Esc] para fechar.",
            ));
        }
    }

    render_wrapped_modal(frame, area, modal.title_pt_br(), lines, scroll);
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
