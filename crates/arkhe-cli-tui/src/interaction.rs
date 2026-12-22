use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::layout::{Constraint, Rect};
use ratatui::text::Line;
use ratatui::widgets::{Block, Borders, Paragraph, Row, Table, TableState, Wrap};
use ratatui::Frame;
use serde::Serialize;

use crate::app::{App, Screen};
use crate::data::{
    ArtifactItem, ConnectionInfo, CostEstimate, DataSource, Gate, GlobalState, GovernanceProposal,
    InferenceResult, Invariant, TelemetryCapabilities, WormEvent,
};
use crate::screens::{InferPhase, InferState};
use crate::theme::Palette;

/// Ações de teclado canônicas roteadas pelo registro compartilhado da TUI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAction {
    Quit,
    NextScreen,
    PrevScreen,
    SelectScreen(Screen),
    ScrollDown,
    ScrollUp,
    ToggleDetail,
    CloseDetail,
    DetailScrollDown,
    DetailScrollUp,
    InferBackToDashboard,
    InferReset,
    InferCancel,
    InferPreviewCost,
    InferConfirmExecute,
    InferEditPrompt,
    InferRetry,
    InferToggleOutputModal,
    InferHistoryPrev,
    InferHistoryNext,
    InferOutputScrollUp,
    InferOutputScrollDown,
    InferOutputPageUp,
    InferOutputPageDown,
    InferCycleCapability,
    InferCursorLeft,
    InferCursorRight,
    InferCursorHome,
    InferCursorEnd,
    InferBackspace,
    RetryAuth,
    CopySelected,
    ExportSnapshot,
    ToggleHelpModal,
    ConfirmModalAccept,
    ConfirmModalCancel,
    ReverifyArtifact,
    GovernanceVote,
}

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
        };

        let mut selected_index = None;
        let mut gates = None;
        let mut worm_events = None;
        let mut invariants = None;
        let mut artifacts = None;
        let mut governance_proposals = None;
        let mut infer = None;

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

/// Padrão declarativo de correspondência para eventos de teclado.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyPattern {
    Ctrl(char),
    Code(KeyCode),
    AnyCode(&'static [KeyCode]),
    ScreenDigit(Screen, char),
}

impl KeyPattern {
    pub fn matches(self, key: KeyEvent) -> bool {
        match self {
            KeyPattern::Ctrl(ch) => {
                key.modifiers.contains(KeyModifiers::CONTROL)
                    && matches!(key.code, KeyCode::Char(c) if c.eq_ignore_ascii_case(&ch))
            }
            KeyPattern::Code(code) => {
                !key.modifiers.contains(KeyModifiers::CONTROL) && key.code == code
            }
            KeyPattern::AnyCode(codes) => {
                !key.modifiers.contains(KeyModifiers::CONTROL) && codes.contains(&key.code)
            }
            KeyPattern::ScreenDigit(_, digit) => {
                !key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char(digit)
            }
        }
    }
}

/// Entrada declarativa no registro de atalhos da TUI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyBinding {
    pub pattern: KeyPattern,
    pub action: KeyAction,
    pub key_label: &'static str,
    pub status_hint_key: Option<&'static str>,
    pub action_hint_key: Option<&'static str>,
}

/// Contexto completo da interface usado para derivar atalhos ativos e dicas exibidas.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UiKeyContext {
    pub screen: Screen,
    pub show_detail: bool,
    pub show_help: bool,
    pub confirm_modal_active: bool,
    pub capabilities: TelemetryCapabilities,
    pub infer_phase: InferPhase,
    pub infer_can_execute: bool,
    pub auth_failure: bool,
}

impl UiKeyContext {
    pub fn from_app(
        app: &App,
        capabilities: TelemetryCapabilities,
        infer_phase: InferPhase,
        infer_can_execute: bool,
    ) -> Self {
        Self {
            screen: app.screen,
            show_detail: app.show_detail,
            show_help: app.show_help,
            confirm_modal_active: app.pending_confirm.is_some(),
            capabilities,
            infer_phase,
            infer_can_execute,
            auth_failure: false,
        }
    }

    pub fn with_auth_failure(mut self, auth_failure: bool) -> Self {
        self.auth_failure = auth_failure;
        self
    }

    pub fn list_supported(self) -> bool {
        match self.screen {
            Screen::WormGraph => self.capabilities.wormgraph,
            Screen::Invariants => self.capabilities.invariants,
            Screen::Artifacts | Screen::Governance => true,
            _ => false,
        }
    }

    pub fn infer_output_modal_supported(self) -> bool {
        self.screen == Screen::Infer
            && matches!(self.infer_phase, InferPhase::Done | InferPhase::Failed)
    }

    pub fn copy_supported(self) -> bool {
        self.list_supported() || self.infer_output_modal_supported()
    }

    pub fn detail_modal_active(self) -> bool {
        self.show_detail && (self.list_supported() || self.infer_output_modal_supported())
    }
}

const UP_KEYS: &[KeyCode] = &[KeyCode::Up, KeyCode::Char('k')];
const DOWN_KEYS: &[KeyCode] = &[KeyCode::Down, KeyCode::Char('j')];
const QUIT_OR_CLOSE_KEYS: &[KeyCode] = &[KeyCode::Esc, KeyCode::Char('q')];
const HELP_CLOSE_KEYS: &[KeyCode] = &[KeyCode::Esc, KeyCode::Char('?'), KeyCode::Char('q')];
const CONFIRM_ACCEPT_KEYS: &[KeyCode] = &[KeyCode::Enter, KeyCode::Char('y'), KeyCode::Char('Y')];
const CONFIRM_CANCEL_KEYS: &[KeyCode] = &[KeyCode::Esc, KeyCode::Char('n'), KeyCode::Char('N')];
const EDIT_PROMPT_KEYS: &[KeyCode] = &[KeyCode::Char('e'), KeyCode::Backspace, KeyCode::Esc];

/// Retorna a lista ordenada de atalhos ativos para o contexto atual da TUI.
pub fn bindings_for_context(ctx: UiKeyContext) -> Vec<KeyBinding> {
    let mut bindings = Vec::with_capacity(20);

    // Ctrl+C sempre encerra imediatamente em qualquer tela/estado.
    bindings.push(KeyBinding {
        pattern: KeyPattern::Ctrl('c'),
        action: KeyAction::Quit,
        key_label: "Ctrl+C",
        status_hint_key: None,
        action_hint_key: None,
    });

    if ctx.confirm_modal_active {
        bindings.push(KeyBinding {
            pattern: KeyPattern::AnyCode(CONFIRM_ACCEPT_KEYS),
            action: KeyAction::ConfirmModalAccept,
            key_label: "Enter/y",
            status_hint_key: Some("tui.hint.confirm"),
            action_hint_key: None,
        });
        bindings.push(KeyBinding {
            pattern: KeyPattern::AnyCode(CONFIRM_CANCEL_KEYS),
            action: KeyAction::ConfirmModalCancel,
            key_label: "Esc/n",
            status_hint_key: Some("tui.hint.cancel"),
            action_hint_key: None,
        });
        return bindings;
    }

    if ctx.show_help {
        bindings.push(KeyBinding {
            pattern: KeyPattern::AnyCode(HELP_CLOSE_KEYS),
            action: KeyAction::ToggleHelpModal,
            key_label: "Esc/?",
            status_hint_key: Some("tui.hint.close_detail"),
            action_hint_key: None,
        });
        return bindings;
    }

    if ctx.detail_modal_active() {
        bindings.push(KeyBinding {
            pattern: KeyPattern::AnyCode(UP_KEYS),
            action: KeyAction::DetailScrollUp,
            key_label: "\u{2191}\u{2193}",
            status_hint_key: Some("tui.hint.scroll"),
            action_hint_key: None,
        });
        bindings.push(KeyBinding {
            pattern: KeyPattern::AnyCode(DOWN_KEYS),
            action: KeyAction::DetailScrollDown,
            key_label: "\u{2191}\u{2193}",
            status_hint_key: None,
            action_hint_key: None,
        });
        bindings.push(KeyBinding {
            pattern: KeyPattern::AnyCode(QUIT_OR_CLOSE_KEYS),
            action: KeyAction::CloseDetail,
            key_label: "Esc/q",
            status_hint_key: Some("tui.hint.close_detail"),
            action_hint_key: None,
        });
        bindings.push(KeyBinding {
            pattern: KeyPattern::Code(KeyCode::Tab),
            action: KeyAction::NextScreen,
            key_label: "Tab",
            status_hint_key: Some("tui.hint.next_screen"),
            action_hint_key: None,
        });
        bindings.push(KeyBinding {
            pattern: KeyPattern::Code(KeyCode::BackTab),
            action: KeyAction::PrevScreen,
            key_label: "Shift+Tab",
            status_hint_key: None,
            action_hint_key: None,
        });
        if ctx.copy_supported() {
            bindings.push(KeyBinding {
                pattern: KeyPattern::Code(KeyCode::Char('y')),
                action: KeyAction::CopySelected,
                key_label: "y",
                status_hint_key: Some("tui.hint.copy"),
                action_hint_key: None,
            });
        }
        bindings.push(KeyBinding {
            pattern: KeyPattern::Ctrl('s'),
            action: KeyAction::ExportSnapshot,
            key_label: "Ctrl+S",
            status_hint_key: Some("tui.hint.export_snapshot"),
            action_hint_key: None,
        });
        push_screen_digit_bindings(&mut bindings, false);
        return bindings;
    }

    if ctx.screen == Screen::Infer {
        match ctx.infer_phase {
            InferPhase::Editing => {
                bindings.push(KeyBinding {
                    pattern: KeyPattern::Code(KeyCode::Enter),
                    action: KeyAction::InferPreviewCost,
                    key_label: "Enter",
                    status_hint_key: None,
                    action_hint_key: Some("tui.hint.preview_cost"),
                });
                bindings.push(KeyBinding {
                    pattern: KeyPattern::Ctrl('k'),
                    action: KeyAction::InferCycleCapability,
                    key_label: "Ctrl+K",
                    status_hint_key: None,
                    action_hint_key: Some("tui.hint.capability"),
                });
                bindings.push(KeyBinding {
                    pattern: KeyPattern::Code(KeyCode::Tab),
                    action: KeyAction::NextScreen,
                    key_label: "Tab/Shift+Tab",
                    status_hint_key: Some("tui.hint.switch_screen"),
                    action_hint_key: Some("tui.hint.switch_screen"),
                });
                bindings.push(KeyBinding {
                    pattern: KeyPattern::Code(KeyCode::BackTab),
                    action: KeyAction::PrevScreen,
                    key_label: "Shift+Tab",
                    status_hint_key: None,
                    action_hint_key: None,
                });
                bindings.push(KeyBinding {
                    pattern: KeyPattern::Code(KeyCode::Esc),
                    action: KeyAction::InferBackToDashboard,
                    key_label: "Esc",
                    status_hint_key: Some("tui.hint.dashboard_or_reset"),
                    action_hint_key: Some("tui.hint.back_to_dashboard"),
                });
                bindings.push(KeyBinding {
                    pattern: KeyPattern::Code(KeyCode::Backspace),
                    action: KeyAction::InferBackspace,
                    key_label: "Backspace",
                    status_hint_key: None,
                    action_hint_key: None,
                });
                bindings.push(KeyBinding {
                    pattern: KeyPattern::Code(KeyCode::Left),
                    action: KeyAction::InferCursorLeft,
                    key_label: "Left",
                    status_hint_key: None,
                    action_hint_key: None,
                });
                bindings.push(KeyBinding {
                    pattern: KeyPattern::Code(KeyCode::Right),
                    action: KeyAction::InferCursorRight,
                    key_label: "Right",
                    status_hint_key: None,
                    action_hint_key: None,
                });
                bindings.push(KeyBinding {
                    pattern: KeyPattern::Code(KeyCode::Home),
                    action: KeyAction::InferCursorHome,
                    key_label: "Home",
                    status_hint_key: None,
                    action_hint_key: None,
                });
                bindings.push(KeyBinding {
                    pattern: KeyPattern::Code(KeyCode::End),
                    action: KeyAction::InferCursorEnd,
                    key_label: "End",
                    status_hint_key: None,
                    action_hint_key: None,
                });
                bindings.push(KeyBinding {
                    pattern: KeyPattern::Code(KeyCode::Up),
                    action: KeyAction::InferHistoryPrev,
                    key_label: "Up",
                    status_hint_key: None,
                    action_hint_key: None,
                });
                bindings.push(KeyBinding {
                    pattern: KeyPattern::Code(KeyCode::Down),
                    action: KeyAction::InferHistoryNext,
                    key_label: "Down",
                    status_hint_key: None,
                    action_hint_key: None,
                });
            }
            InferPhase::Previewing => {
                if ctx.infer_can_execute {
                    bindings.push(KeyBinding {
                        pattern: KeyPattern::Code(KeyCode::Enter),
                        action: KeyAction::InferConfirmExecute,
                        key_label: "Enter",
                        status_hint_key: None,
                        action_hint_key: Some("tui.hint.execute"),
                    });
                }
                bindings.push(KeyBinding {
                    pattern: KeyPattern::Code(KeyCode::Backspace),
                    action: KeyAction::InferEditPrompt,
                    key_label: "Backspace",
                    status_hint_key: None,
                    action_hint_key: Some("tui.hint.edit_prompt"),
                });
                bindings.push(KeyBinding {
                    pattern: KeyPattern::Code(KeyCode::Tab),
                    action: KeyAction::NextScreen,
                    key_label: "Tab/Shift+Tab",
                    status_hint_key: Some("tui.hint.switch_screen"),
                    action_hint_key: Some("tui.hint.switch_screen"),
                });
                bindings.push(KeyBinding {
                    pattern: KeyPattern::Code(KeyCode::BackTab),
                    action: KeyAction::PrevScreen,
                    key_label: "Shift+Tab",
                    status_hint_key: None,
                    action_hint_key: None,
                });
                bindings.push(KeyBinding {
                    pattern: KeyPattern::Code(KeyCode::Esc),
                    action: KeyAction::InferReset,
                    key_label: "Esc",
                    status_hint_key: Some("tui.hint.dashboard_or_reset"),
                    action_hint_key: Some("tui.hint.reset"),
                });
            }
            InferPhase::Executing => {
                bindings.push(KeyBinding {
                    pattern: KeyPattern::Code(KeyCode::Tab),
                    action: KeyAction::NextScreen,
                    key_label: "Tab/Shift+Tab",
                    status_hint_key: Some("tui.hint.switch_screen"),
                    action_hint_key: Some("tui.hint.switch_screen"),
                });
                bindings.push(KeyBinding {
                    pattern: KeyPattern::Code(KeyCode::BackTab),
                    action: KeyAction::PrevScreen,
                    key_label: "Shift+Tab",
                    status_hint_key: None,
                    action_hint_key: None,
                });
                bindings.push(KeyBinding {
                    pattern: KeyPattern::Code(KeyCode::Esc),
                    action: KeyAction::InferCancel,
                    key_label: "Esc",
                    status_hint_key: Some("tui.hint.cancel"),
                    action_hint_key: Some("tui.hint.cancel"),
                });
            }
            InferPhase::Done | InferPhase::Failed => {
                bindings.push(KeyBinding {
                    pattern: KeyPattern::Code(KeyCode::Char('o')),
                    action: KeyAction::InferToggleOutputModal,
                    key_label: "o",
                    status_hint_key: Some("tui.hint.inspect_output"),
                    action_hint_key: Some("tui.hint.inspect_output"),
                });
                bindings.push(KeyBinding {
                    pattern: KeyPattern::AnyCode(EDIT_PROMPT_KEYS),
                    action: KeyAction::InferEditPrompt,
                    key_label: "e/Esc",
                    status_hint_key: Some("tui.hint.edit_prompt"),
                    action_hint_key: Some("tui.hint.edit_prompt"),
                });
                bindings.push(KeyBinding {
                    pattern: KeyPattern::Code(KeyCode::Enter),
                    action: KeyAction::InferRetry,
                    key_label: "Enter",
                    status_hint_key: Some("tui.hint.retry"),
                    action_hint_key: Some("tui.hint.retry"),
                });
                bindings.push(KeyBinding {
                    pattern: KeyPattern::AnyCode(UP_KEYS),
                    action: KeyAction::InferOutputScrollUp,
                    key_label: "\u{2191}\u{2193}",
                    status_hint_key: Some("tui.hint.scroll"),
                    action_hint_key: Some("tui.hint.scroll"),
                });
                bindings.push(KeyBinding {
                    pattern: KeyPattern::AnyCode(DOWN_KEYS),
                    action: KeyAction::InferOutputScrollDown,
                    key_label: "\u{2191}\u{2193}",
                    status_hint_key: None,
                    action_hint_key: None,
                });
                bindings.push(KeyBinding {
                    pattern: KeyPattern::Code(KeyCode::PageUp),
                    action: KeyAction::InferOutputPageUp,
                    key_label: "PgUp",
                    status_hint_key: None,
                    action_hint_key: None,
                });
                bindings.push(KeyBinding {
                    pattern: KeyPattern::Code(KeyCode::PageDown),
                    action: KeyAction::InferOutputPageDown,
                    key_label: "PgDn",
                    status_hint_key: None,
                    action_hint_key: None,
                });
                bindings.push(KeyBinding {
                    pattern: KeyPattern::Code(KeyCode::Char('y')),
                    action: KeyAction::CopySelected,
                    key_label: "y",
                    status_hint_key: Some("tui.hint.copy"),
                    action_hint_key: Some("tui.hint.copy"),
                });
                bindings.push(KeyBinding {
                    pattern: KeyPattern::Code(KeyCode::Char('r')),
                    action: KeyAction::InferReset,
                    key_label: "r",
                    status_hint_key: Some("tui.hint.reset"),
                    action_hint_key: Some("tui.hint.reset"),
                });
                bindings.push(KeyBinding {
                    pattern: KeyPattern::Code(KeyCode::Tab),
                    action: KeyAction::NextScreen,
                    key_label: "Tab/Shift+Tab",
                    status_hint_key: Some("tui.hint.switch_screen"),
                    action_hint_key: Some("tui.hint.switch_screen"),
                });
                bindings.push(KeyBinding {
                    pattern: KeyPattern::Code(KeyCode::BackTab),
                    action: KeyAction::PrevScreen,
                    key_label: "Shift+Tab",
                    status_hint_key: None,
                    action_hint_key: None,
                });
            }
        }
        bindings.push(KeyBinding {
            pattern: KeyPattern::Ctrl('s'),
            action: KeyAction::ExportSnapshot,
            key_label: "Ctrl+S",
            status_hint_key: Some("tui.hint.export_snapshot"),
            action_hint_key: None,
        });
        return bindings;
    }

    if ctx.auth_failure {
        bindings.push(KeyBinding {
            pattern: KeyPattern::Code(KeyCode::Char('r')),
            action: KeyAction::RetryAuth,
            key_label: "r",
            status_hint_key: Some("tui.hint.retry_auth"),
            action_hint_key: None,
        });
    }

    if ctx.list_supported() {
        bindings.push(KeyBinding {
            pattern: KeyPattern::AnyCode(UP_KEYS),
            action: KeyAction::ScrollUp,
            key_label: "\u{2191}\u{2193}",
            status_hint_key: Some("tui.hint.navigate"),
            action_hint_key: None,
        });
        bindings.push(KeyBinding {
            pattern: KeyPattern::AnyCode(DOWN_KEYS),
            action: KeyAction::ScrollDown,
            key_label: "\u{2191}\u{2193}",
            status_hint_key: None,
            action_hint_key: None,
        });
        bindings.push(KeyBinding {
            pattern: KeyPattern::Code(KeyCode::Enter),
            action: KeyAction::ToggleDetail,
            key_label: "Enter",
            status_hint_key: Some("tui.hint.detail"),
            action_hint_key: None,
        });
        if ctx.screen == Screen::Artifacts {
            bindings.push(KeyBinding {
                pattern: KeyPattern::Code(KeyCode::Char('v')),
                action: KeyAction::ReverifyArtifact,
                key_label: "v",
                status_hint_key: Some("tui.hint.reverify"),
                action_hint_key: None,
            });
        }
        if ctx.screen == Screen::Governance {
            bindings.push(KeyBinding {
                pattern: KeyPattern::Code(KeyCode::Char('a')),
                action: KeyAction::GovernanceVote,
                key_label: "a",
                status_hint_key: Some("tui.hint.vote"),
                action_hint_key: None,
            });
        }
        bindings.push(KeyBinding {
            pattern: KeyPattern::Code(KeyCode::Char('y')),
            action: KeyAction::CopySelected,
            key_label: "y",
            status_hint_key: Some("tui.hint.copy"),
            action_hint_key: None,
        });
        bindings.push(KeyBinding {
            pattern: KeyPattern::Code(KeyCode::Tab),
            action: KeyAction::NextScreen,
            key_label: "Tab",
            status_hint_key: Some("tui.hint.next_screen"),
            action_hint_key: None,
        });
        bindings.push(KeyBinding {
            pattern: KeyPattern::Code(KeyCode::BackTab),
            action: KeyAction::PrevScreen,
            key_label: "Shift+Tab",
            status_hint_key: None,
            action_hint_key: None,
        });
        push_screen_digit_bindings(&mut bindings, false);
        bindings.push(KeyBinding {
            pattern: KeyPattern::Code(KeyCode::Char('?')),
            action: KeyAction::ToggleHelpModal,
            key_label: "?",
            status_hint_key: Some("tui.hint.help"),
            action_hint_key: None,
        });
        bindings.push(KeyBinding {
            pattern: KeyPattern::Ctrl('s'),
            action: KeyAction::ExportSnapshot,
            key_label: "Ctrl+S",
            status_hint_key: Some("tui.hint.export_snapshot"),
            action_hint_key: None,
        });
        bindings.push(KeyBinding {
            pattern: KeyPattern::AnyCode(QUIT_OR_CLOSE_KEYS),
            action: KeyAction::Quit,
            key_label: "q",
            status_hint_key: Some("tui.hint.quit"),
            action_hint_key: None,
        });
        return bindings;
    }

    bindings.push(KeyBinding {
        pattern: KeyPattern::Code(KeyCode::Tab),
        action: KeyAction::NextScreen,
        key_label: "Tab",
        status_hint_key: Some("tui.hint.next_screen"),
        action_hint_key: None,
    });
    bindings.push(KeyBinding {
        pattern: KeyPattern::Code(KeyCode::BackTab),
        action: KeyAction::PrevScreen,
        key_label: "Shift+Tab",
        status_hint_key: None,
        action_hint_key: None,
    });
    push_screen_digit_bindings(&mut bindings, true);
    bindings.push(KeyBinding {
        pattern: KeyPattern::Code(KeyCode::Char('?')),
        action: KeyAction::ToggleHelpModal,
        key_label: "?",
        status_hint_key: Some("tui.hint.help"),
        action_hint_key: None,
    });
    bindings.push(KeyBinding {
        pattern: KeyPattern::Ctrl('s'),
        action: KeyAction::ExportSnapshot,
        key_label: "Ctrl+S",
        status_hint_key: Some("tui.hint.export_snapshot"),
        action_hint_key: None,
    });
    bindings.push(KeyBinding {
        pattern: KeyPattern::AnyCode(QUIT_OR_CLOSE_KEYS),
        action: KeyAction::Quit,
        key_label: "q",
        status_hint_key: Some("tui.hint.quit"),
        action_hint_key: None,
    });

    bindings
}

fn push_screen_digit_bindings(bindings: &mut Vec<KeyBinding>, show_hint: bool) {
    let digits = [
        (Screen::Dashboard, '1'),
        (Screen::Gates, '2'),
        (Screen::WormGraph, '3'),
        (Screen::Invariants, '4'),
        (Screen::Infer, '5'),
        (Screen::Artifacts, '6'),
        (Screen::Governance, '7'),
    ];
    for (idx, (screen, digit)) in digits.into_iter().enumerate() {
        bindings.push(KeyBinding {
            pattern: KeyPattern::ScreenDigit(screen, digit),
            action: KeyAction::SelectScreen(screen),
            key_label: "1-7",
            status_hint_key: if show_hint && idx == 0 {
                Some("tui.hint.go_to_screen")
            } else {
                None
            },
            action_hint_key: None,
        });
    }
}

fn resolve_hint_label(locale: arkhe_l10n::Locale, key: &'static str) -> &'static str {
    if arkhe_l10n::contains_key(key) {
        return arkhe_l10n::t_for(locale, key);
    }
    match (key, locale) {
        ("tui.hint.help", arkhe_l10n::Locale::EnUs) => "help",
        ("tui.hint.help", _) => "ajuda",
        ("tui.hint.confirm", arkhe_l10n::Locale::EnUs) => "confirm",
        ("tui.hint.confirm", _) => "confirmar",
        ("tui.hint.reverify", arkhe_l10n::Locale::EnUs) => "re-verify",
        ("tui.hint.reverify", _) => "re-verificar",
        ("tui.hint.vote", arkhe_l10n::Locale::EnUs) => "sign proposal",
        ("tui.hint.vote", _) => "assinar proposta",
        _ => key,
    }
}

/// Resolve um `KeyEvent` usando a mesma tabela declarativa que gera as dicas de UI.
pub fn resolve_key(ctx: UiKeyContext, key: KeyEvent) -> Option<KeyAction> {
    bindings_for_context(ctx)
        .into_iter()
        .find(|b| b.pattern.matches(key))
        .map(|b| b.action)
}

/// Formata as dicas da barra de status a partir dos atalhos ativos no contexto.
pub fn format_status_hints(ctx: UiKeyContext, locale: arkhe_l10n::Locale) -> String {
    bindings_for_context(ctx)
        .into_iter()
        .filter_map(|b| {
            b.status_hint_key
                .map(|k| format!("[{}] {}", b.key_label, resolve_hint_label(locale, k)))
        })
        .collect::<Vec<_>>()
        .join(" \u{00B7} ")
}

/// Formata as dicas de ação da tela `Infer` a partir dos atalhos ativos no contexto.
pub fn format_infer_action_hints(ctx: UiKeyContext, locale: arkhe_l10n::Locale) -> String {
    bindings_for_context(ctx)
        .into_iter()
        .filter_map(|b| {
            b.action_hint_key
                .map(|k| format!("{}: {}", b.key_label, resolve_hint_label(locale, k)))
        })
        .collect::<Vec<_>>()
        .join("   ")
}

/// Renderiza uma tabela com estado persistente (`TableState`) e destaque unificado.
pub fn render_scrollable_table<'a, I, C>(
    frame: &mut Frame<'_>,
    area: Rect,
    block: Block<'a>,
    header: Row<'a>,
    rows: I,
    widths: C,
    state: &mut TableState,
) where
    I: IntoIterator<Item = Row<'a>>,
    C: IntoIterator,
    C::Item: Into<Constraint>,
{
    let table = Table::new(rows, widths)
        .header(header)
        .block(block)
        .row_highlight_style(Palette::selected());

    frame.render_stateful_widget(table, area, state);
}

/// Renderiza um modal de detalhe com quebra de linha (`Wrap { trim: false }`) e rolagem vertical.
pub fn render_wrapped_modal<'a>(
    frame: &mut Frame<'_>,
    area: Rect,
    title: &'a str,
    lines: Vec<Line<'a>>,
    scroll: u16,
) {
    let block = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(Palette::border_hi())
        .style(Palette::surface());
    let inner = block.inner(area);
    frame.render_widget(block, area);
    frame.render_widget(
        Paragraph::new(lines)
            .style(Palette::surface())
            .wrap(Wrap { trim: false })
            .scroll((scroll, 0)),
        inner,
    );
}
