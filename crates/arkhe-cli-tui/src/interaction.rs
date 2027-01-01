use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::layout::{Constraint, Rect};
use ratatui::text::Line;
use ratatui::widgets::{Block, Borders, Paragraph, Row, Table, TableState, Wrap};
use ratatui::Frame;

use crate::app::{App, Screen};
use crate::data::TelemetryCapabilities;
use crate::screens::InferPhase;
use crate::theme::Palette;

pub use crate::snapshot::{
    resolve_copy_payload, CopyKind, CopyPayload, InferSnapshot, TuiSnapshot,
};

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
    UsfNextSubView,
    UsfPrevSubView,
    UsfPrimaryAction,
    UsfSecondaryAction,
    UsfTertiaryAction,
    UsfCycleFilter,
    UsfCycleGateFilter,
    UsfToggleNegCatalog,
    UsfExportJcs,
    UsfToggleModal,
    JumpToUsfStudio,
    UsfAgiCycleSubView,
    UsfExitAgiMode,
    UsfAgiActionGateModal,
    UsfAgiContainmentModal,
    UsfAgiModelRegistryModal,
    UsfAgiRequestContainmentConfirm,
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
            Screen::Artifacts | Screen::Governance | Screen::UsfStudio => true,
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
const USF_PREV_SUBVIEW_KEYS: &[KeyCode] = &[KeyCode::Char('['), KeyCode::Char('h')];
const USF_NEXT_SUBVIEW_KEYS: &[KeyCode] = &[KeyCode::Char(']'), KeyCode::Char('l')];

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
        if ctx.screen == Screen::UsfStudio {
            bindings.push(KeyBinding {
                pattern: KeyPattern::Code(KeyCode::Char('c')),
                action: KeyAction::UsfAgiRequestContainmentConfirm,
                key_label: "c",
                status_hint_key: Some("tui.hint.usf_agi_confirm"),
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
        if ctx.screen == Screen::UsfStudio {
            bindings.push(KeyBinding {
                pattern: KeyPattern::AnyCode(USF_PREV_SUBVIEW_KEYS),
                action: KeyAction::UsfPrevSubView,
                key_label: "[/] h/l",
                status_hint_key: Some("tui.hint.usf_subview"),
                action_hint_key: None,
            });
            bindings.push(KeyBinding {
                pattern: KeyPattern::AnyCode(USF_NEXT_SUBVIEW_KEYS),
                action: KeyAction::UsfNextSubView,
                key_label: "]",
                status_hint_key: None,
                action_hint_key: None,
            });
            bindings.push(KeyBinding {
                pattern: KeyPattern::Code(KeyCode::Char('f')),
                action: KeyAction::UsfCycleFilter,
                key_label: "f",
                status_hint_key: Some("tui.hint.usf_filter"),
                action_hint_key: None,
            });
            bindings.push(KeyBinding {
                pattern: KeyPattern::Code(KeyCode::Char('g')),
                action: KeyAction::UsfCycleGateFilter,
                key_label: "g",
                status_hint_key: Some("tui.hint.usf_gate_filter"),
                action_hint_key: None,
            });
            bindings.push(KeyBinding {
                pattern: KeyPattern::Code(KeyCode::Char('n')),
                action: KeyAction::UsfToggleNegCatalog,
                key_label: "n",
                status_hint_key: Some("tui.hint.usf_neg_catalog"),
                action_hint_key: None,
            });
            bindings.push(KeyBinding {
                pattern: KeyPattern::Code(KeyCode::Char('e')),
                action: KeyAction::UsfExportJcs,
                key_label: "e",
                status_hint_key: Some("tui.hint.usf_export_jcs"),
                action_hint_key: None,
            });
            bindings.push(KeyBinding {
                pattern: KeyPattern::Code(KeyCode::Char('x')),
                action: KeyAction::UsfPrimaryAction,
                key_label: "x",
                status_hint_key: Some("tui.hint.usf_action"),
                action_hint_key: None,
            });
            bindings.push(KeyBinding {
                pattern: KeyPattern::Code(KeyCode::Char('s')),
                action: KeyAction::UsfSecondaryAction,
                key_label: "s",
                status_hint_key: Some("tui.hint.usf_simulate"),
                action_hint_key: None,
            });
            bindings.push(KeyBinding {
                pattern: KeyPattern::Code(KeyCode::Char('d')),
                action: KeyAction::UsfTertiaryAction,
                key_label: "d",
                status_hint_key: Some("tui.hint.usf_critical"),
                action_hint_key: None,
            });
            bindings.push(KeyBinding {
                pattern: KeyPattern::Code(KeyCode::Char('m')),
                action: KeyAction::UsfToggleModal,
                key_label: "m",
                status_hint_key: Some("tui.hint.usf_modal"),
                action_hint_key: None,
            });
            bindings.push(KeyBinding {
                pattern: KeyPattern::Code(KeyCode::Char('a')),
                action: KeyAction::UsfAgiCycleSubView,
                key_label: "a",
                status_hint_key: Some("tui.hint.usf_agi_views"),
                action_hint_key: None,
            });
            bindings.push(KeyBinding {
                pattern: KeyPattern::Code(KeyCode::Char('u')),
                action: KeyAction::UsfExitAgiMode,
                key_label: "u",
                status_hint_key: Some("tui.hint.usf_classic"),
                action_hint_key: None,
            });
            bindings.push(KeyBinding {
                pattern: KeyPattern::Code(KeyCode::Char('t')),
                action: KeyAction::UsfAgiActionGateModal,
                key_label: "t",
                status_hint_key: Some("tui.hint.usf_agi_actiongate"),
                action_hint_key: None,
            });
            bindings.push(KeyBinding {
                pattern: KeyPattern::Code(KeyCode::Char('z')),
                action: KeyAction::UsfAgiContainmentModal,
                key_label: "z",
                status_hint_key: Some("tui.hint.usf_agi_containment"),
                action_hint_key: None,
            });
            bindings.push(KeyBinding {
                pattern: KeyPattern::Code(KeyCode::Char('p')),
                action: KeyAction::UsfAgiModelRegistryModal,
                key_label: "p",
                status_hint_key: Some("tui.hint.usf_agi_registry"),
                action_hint_key: None,
            });
        }
        if ctx.screen != Screen::UsfStudio {
            bindings.push(KeyBinding {
                pattern: KeyPattern::Code(KeyCode::Char('u')),
                action: KeyAction::JumpToUsfStudio,
                key_label: "u",
                status_hint_key: None,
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
        pattern: KeyPattern::Code(KeyCode::Char('u')),
        action: KeyAction::JumpToUsfStudio,
        key_label: "u",
        status_hint_key: None,
        action_hint_key: None,
    });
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
        (Screen::UsfStudio, '8'),
    ];
    for (idx, (screen, digit)) in digits.into_iter().enumerate() {
        bindings.push(KeyBinding {
            pattern: KeyPattern::ScreenDigit(screen, digit),
            action: KeyAction::SelectScreen(screen),
            key_label: "1-8",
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
        ("tui.hint.usf_subview", arkhe_l10n::Locale::EnUs) => "sub-views (9)",
        ("tui.hint.usf_subview", _) => "sub-visões (9)",
        ("tui.hint.usf_filter", arkhe_l10n::Locale::EnUs) => "category",
        ("tui.hint.usf_filter", _) => "categoria",
        ("tui.hint.usf_gate_filter", arkhe_l10n::Locale::EnUs) => "gate",
        ("tui.hint.usf_gate_filter", _) => "portão",
        ("tui.hint.usf_neg_catalog", arkhe_l10n::Locale::EnUs) => "NEG vectors",
        ("tui.hint.usf_neg_catalog", _) => "vetores NEG",
        ("tui.hint.usf_export_jcs", arkhe_l10n::Locale::EnUs) => "export JCS",
        ("tui.hint.usf_export_jcs", _) => "exportar JCS",
        ("tui.hint.usf_action", arkhe_l10n::Locale::EnUs) => "action",
        ("tui.hint.usf_action", _) => "ação",
        ("tui.hint.usf_simulate", arkhe_l10n::Locale::EnUs) => "simulate",
        ("tui.hint.usf_simulate", _) => "simular",
        ("tui.hint.usf_critical", arkhe_l10n::Locale::EnUs) => "revoke/reconcile",
        ("tui.hint.usf_critical", _) => "revogar/reconciliar",
        ("tui.hint.usf_modal", arkhe_l10n::Locale::EnUs) => "spec modal",
        ("tui.hint.usf_modal", _) => "modal spec",
        ("tui.hint.usf_agi_views", arkhe_l10n::Locale::EnUs) => "AGI views (4)",
        ("tui.hint.usf_agi_views", _) => "AGI (4)",
        ("tui.hint.usf_classic", arkhe_l10n::Locale::EnUs) => "USF P7 (9)",
        ("tui.hint.usf_classic", _) => "USF P7 (9)",
        ("tui.hint.usf_agi_actiongate", arkhe_l10n::Locale::EnUs) => "ActionGate G0-G5",
        ("tui.hint.usf_agi_actiongate", _) => "ActionGate G0–G5",
        ("tui.hint.usf_agi_containment", arkhe_l10n::Locale::EnUs) => "containment",
        ("tui.hint.usf_agi_containment", _) => "contenção",
        ("tui.hint.usf_agi_registry", arkhe_l10n::Locale::EnUs) => "ModelRegistry",
        ("tui.hint.usf_agi_registry", _) => "ModelRegistry",
        ("tui.hint.usf_agi_confirm", arkhe_l10n::Locale::EnUs) => "confirm containment",
        ("tui.hint.usf_agi_confirm", _) => "confirmar contenção",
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
