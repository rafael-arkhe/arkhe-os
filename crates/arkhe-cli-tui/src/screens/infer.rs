use std::collections::VecDeque;

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Wrap};
use ratatui::Frame;

use crate::app::Screen;
use crate::components::{render_cost_preview_with_locale, HashChip};
use crate::data::{
    normalize_tau_label, ConnectionInfo, CostEstimate, CostVerdict, DataSourceMode,
    InferenceResult, TelemetryCapabilities,
};
use crate::interaction::{format_infer_action_hints, render_wrapped_modal, UiKeyContext};
use crate::theme::Palette;

/// Capacidades suportadas alinhadas ao mapeamento de intenções em `runtime.rs` / `arkhe-runtime-client`.
pub const SUPPORTED_CAPABILITIES: [&str; 7] = [
    "text_generation",
    "query_knowledge_base",
    "triage_report",
    "implement",
    "simulate",
    "publish",
    "release_software",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InferPhase {
    Editing,
    Previewing,
    Executing,
    Done,
    Failed,
}

impl InferPhase {
    pub fn can_execute(self) -> bool {
        matches!(self, InferPhase::Previewing)
    }
}

/// Capacidade máxima do histórico de prompts em memória (sem persistência em disco).
pub const PROMPT_HISTORY_CAPACITY: usize = 20;

/// Entrada imutável do histórico recente de prompts submetidos na tela Inferir.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromptHistoryEntry {
    pub prompt: String,
    pub capability: String,
}

#[derive(Debug, Clone)]
pub struct InferState {
    pub prompt: String,
    pub cursor: usize,
    pub capability: String,
    pub phase: InferPhase,
    pub estimate: Option<CostEstimate>,
    pub result: Option<InferenceResult>,
    pub error: Option<String>,
    pub request_id: u64,
    pub active_request_id: Option<u64>,
    pub history: VecDeque<PromptHistoryEntry>,
    pub history_cursor: Option<usize>,
    pub output_scroll: u16,
}

impl Default for InferState {
    fn default() -> Self {
        Self {
            prompt: String::new(),
            cursor: 0,
            capability: SUPPORTED_CAPABILITIES[0].into(),
            phase: InferPhase::Editing,
            estimate: None,
            result: None,
            error: None,
            request_id: 0,
            active_request_id: None,
            history: VecDeque::new(),
            history_cursor: None,
            output_scroll: 0,
        }
    }
}

impl InferState {
    fn byte_index_for_char(&self, char_idx: usize) -> usize {
        self.prompt
            .char_indices()
            .nth(char_idx)
            .map_or(self.prompt.len(), |(idx, _)| idx)
    }

    pub fn type_char(&mut self, c: char) {
        if self.phase == InferPhase::Editing {
            let char_len = self.prompt.chars().count();
            let pos = self.cursor.min(char_len);
            let byte_idx = self.byte_index_for_char(pos);
            self.prompt.insert(byte_idx, c);
            self.cursor = pos + 1;
            self.history_cursor = None;
        }
    }

    pub fn backspace(&mut self) {
        if self.phase == InferPhase::Editing {
            let char_len = self.prompt.chars().count();
            let pos = self.cursor.min(char_len);
            if pos > 0 {
                let start = self.byte_index_for_char(pos - 1);
                let end = self.byte_index_for_char(pos);
                self.prompt.replace_range(start..end, "");
                self.cursor = pos - 1;
                self.history_cursor = None;
            }
        }
    }

    pub fn move_cursor_left(&mut self) {
        if self.phase == InferPhase::Editing {
            let char_len = self.prompt.chars().count();
            self.cursor = self.cursor.min(char_len).saturating_sub(1);
        }
    }

    pub fn move_cursor_right(&mut self) {
        if self.phase == InferPhase::Editing {
            let char_len = self.prompt.chars().count();
            self.cursor = (self.cursor.min(char_len) + 1).min(char_len);
        }
    }

    pub fn move_cursor_home(&mut self) {
        if self.phase == InferPhase::Editing {
            self.cursor = 0;
        }
    }

    pub fn move_cursor_end(&mut self) {
        if self.phase == InferPhase::Editing {
            self.cursor = self.prompt.chars().count();
        }
    }

    pub fn cycle_capability(&mut self) {
        if self.phase != InferPhase::Editing {
            return;
        }
        let current_idx = SUPPORTED_CAPABILITIES
            .iter()
            .position(|cap| cap.eq_ignore_ascii_case(self.capability.trim()))
            .unwrap_or(0);
        let next_idx = (current_idx + 1) % SUPPORTED_CAPABILITIES.len();
        self.capability = SUPPORTED_CAPABILITIES[next_idx].to_string();
        self.history_cursor = None;
    }

    pub fn edit_prompt(&mut self) {
        self.edit();
    }

    fn record_history(&mut self) {
        if self.prompt.trim().is_empty() {
            return;
        }
        let entry = PromptHistoryEntry {
            prompt: self.prompt.clone(),
            capability: self.capability.clone(),
        };
        if self.history.back() != Some(&entry) {
            while self.history.len() >= PROMPT_HISTORY_CAPACITY {
                self.history.pop_front();
            }
            self.history.push_back(entry);
        }
        self.history_cursor = None;
    }

    pub fn history_prev(&mut self) {
        if self.phase != InferPhase::Editing || self.history.is_empty() {
            return;
        }
        let next_idx = match self.history_cursor {
            None => self.history.len() - 1,
            Some(idx) => idx.saturating_sub(1),
        };
        self.history_cursor = Some(next_idx);
        if let Some(entry) = self.history.get(next_idx) {
            self.prompt = entry.prompt.clone();
            self.cursor = self.prompt.chars().count();
            self.capability = entry.capability.clone();
        }
    }

    pub fn history_next(&mut self) {
        if self.phase != InferPhase::Editing {
            return;
        }
        let Some(idx) = self.history_cursor else {
            return;
        };
        if idx + 1 < self.history.len() {
            let next_idx = idx + 1;
            self.history_cursor = Some(next_idx);
            if let Some(entry) = self.history.get(next_idx) {
                self.prompt = entry.prompt.clone();
                self.cursor = self.prompt.chars().count();
                self.capability = entry.capability.clone();
            }
        } else {
            self.history_cursor = None;
            self.prompt.clear();
            self.cursor = 0;
            self.capability = SUPPORTED_CAPABILITIES[0].into();
        }
    }

    pub fn can_confirm(&self) -> bool {
        self.phase.can_execute()
            && self
                .estimate
                .as_ref()
                .is_some_and(|est| est.verdict.allows_execution())
    }

    pub const OUTPUT_PAGE_SCROLL_STEP: u16 = 5;

    pub fn scroll_output_up(&mut self) {
        self.output_scroll = self.output_scroll.saturating_sub(1);
    }

    pub fn scroll_output_down(&mut self) {
        self.output_scroll = self.output_scroll.saturating_add(1);
    }

    pub fn scroll_output_page_up(&mut self) {
        self.output_scroll = self
            .output_scroll
            .saturating_sub(Self::OUTPUT_PAGE_SCROLL_STEP);
    }

    pub fn scroll_output_page_down(&mut self) {
        self.output_scroll = self
            .output_scroll
            .saturating_add(Self::OUTPUT_PAGE_SCROLL_STEP);
    }

    pub fn edit(&mut self) {
        self.phase = InferPhase::Editing;
        self.estimate = None;
        self.result = None;
        self.error = None;
        self.output_scroll = 0;
        self.history_cursor = None;
    }

    pub fn request_preview(&mut self, estimate: CostEstimate) {
        if matches!(
            self.phase,
            InferPhase::Editing | InferPhase::Done | InferPhase::Failed
        ) {
            self.estimate = Some(estimate);
            self.result = None;
            self.error = None;
            self.output_scroll = 0;
            self.history_cursor = None;
            self.phase = InferPhase::Previewing;
        }
    }

    pub fn confirm(&mut self) -> bool {
        if self.can_confirm() {
            self.record_history();
            self.request_id = self.request_id.wrapping_add(1);
            self.active_request_id = Some(self.request_id);
            self.result = None;
            self.error = None;
            self.output_scroll = 0;
            self.phase = InferPhase::Executing;
            true
        } else {
            false
        }
    }

    pub fn complete(&mut self, result: InferenceResult) {
        self.result = Some(result);
        self.error = None;
        self.output_scroll = 0;
        self.phase = InferPhase::Done;
        self.active_request_id = None;
    }

    pub fn fail(&mut self, reason: String) {
        self.result = None;
        self.error = Some(reason);
        self.output_scroll = 0;
        self.phase = InferPhase::Failed;
        self.active_request_id = None;
    }

    pub fn complete_for(&mut self, id: u64, result: InferenceResult) -> bool {
        if self.phase != InferPhase::Executing || self.active_request_id != Some(id) {
            return false;
        }
        self.complete(result);
        true
    }

    pub fn fail_for(&mut self, id: u64, reason: String) -> bool {
        if self.phase != InferPhase::Executing || self.active_request_id != Some(id) {
            return false;
        }
        self.fail(reason);
        true
    }

    pub fn reset(&mut self) {
        let next_request_id = self.request_id;
        let history = std::mem::take(&mut self.history);
        *self = Self {
            request_id: next_request_id,
            history,
            ..Self::default()
        };
    }
}

pub fn render(frame: &mut Frame<'_>, area: Rect, state: &InferState) {
    let conn = ConnectionInfo {
        mode: DataSourceMode::Live,
        endpoint: None,
        runtime_url: None,
        error: None,
        failure_kind: None,
    };
    render_with_context(frame, area, state, &conn, arkhe_l10n::Locale::active());
}

pub fn render_with_context(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &InferState,
    conn: &ConnectionInfo,
    locale: arkhe_l10n::Locale,
) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Length(3),
            Constraint::Min(8),
            Constraint::Length(3),
        ])
        .split(area);

    render_prompt(frame, chunks[0], state, locale);
    render_phase_indicator(frame, chunks[1], state, locale);
    render_output(frame, chunks[2], state, conn, locale);
    render_actions(frame, chunks[3], state, locale);
}

fn render_prompt(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &InferState,
    locale: arkhe_l10n::Locale,
) {
    let block = Block::default()
        .title(arkhe_l10n::t_for(locale, "tui.infer.title.prompt"))
        .borders(Borders::ALL)
        .border_style(Palette::border_hi())
        .style(Palette::base());
    let inner = block.inner(area);
    frame.render_widget(block, area);

    if state.prompt.is_empty() {
        frame.render_widget(
            Paragraph::new(arkhe_l10n::t_for(locale, "tui.infer.placeholder.prompt"))
                .style(Palette::muted()),
            inner,
        );
        if state.phase == InferPhase::Editing && inner.width > 0 && inner.height > 0 {
            frame.set_cursor_position((inner.x, inner.y));
        }
        return;
    }

    let char_len = state.prompt.chars().count();
    let cursor_pos = state.cursor.min(char_len);
    let max_visible = (inner.width as usize).saturating_sub(1);
    let scroll_x = cursor_pos.saturating_sub(max_visible) as u16;

    frame.render_widget(
        Paragraph::new(state.prompt.as_str())
            .style(Palette::base())
            .scroll((0, scroll_x)),
        inner,
    );

    if state.phase == InferPhase::Editing && inner.width > 0 && inner.height > 0 {
        let rel_x = (cursor_pos as u16)
            .saturating_sub(scroll_x)
            .min(inner.width.saturating_sub(1));
        frame.set_cursor_position((inner.x + rel_x, inner.y));
    }
}

fn render_phase_indicator(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &InferState,
    locale: arkhe_l10n::Locale,
) {
    let block = Block::default()
        .title(arkhe_l10n::t_for(locale, "tui.infer.title.phase"))
        .borders(Borders::ALL)
        .border_style(Palette::border())
        .style(Palette::base());
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let (symbol, phase_key, color) = match state.phase {
        InferPhase::Editing => ("\u{25CF}", "tui.infer.phase.editing", Palette::MUTED),
        InferPhase::Previewing => ("\u{25D0}", "tui.infer.phase.previewing", Palette::PENDING),
        InferPhase::Executing => ("\u{25D0}", "tui.infer.phase.executing", Palette::PENDING),
        InferPhase::Done => ("\u{2713}", "tui.infer.phase.done", Palette::VERIFIED),
        InferPhase::Failed => ("\u{2717}", "tui.infer.phase.failed", Palette::FAILED),
    };

    let mut spans = vec![
        Span::styled(
            arkhe_l10n::t_for(locale, "tui.infer.label.capability"),
            Palette::dim(),
        ),
        Span::raw(state.capability.clone()),
        Span::raw("   "),
        Span::styled(symbol.to_string(), Style::default().fg(color)),
        Span::raw(" "),
        Span::styled(
            arkhe_l10n::t_for(locale, phase_key),
            Style::default().fg(color),
        ),
    ];

    if let Some(est) = &state.estimate {
        let preview = render_cost_preview_with_locale(est, locale);
        spans.push(Span::raw("   "));
        spans.extend(preview.line.spans);
    }

    frame.render_widget(Paragraph::new(Line::from(spans)), inner);
}

fn output_lines(
    state: &InferState,
    conn: &ConnectionInfo,
    locale: arkhe_l10n::Locale,
) -> Vec<Line<'static>> {
    if let Some(result) = &state.result {
        let mut out = Vec::new();
        if result.is_demo {
            out.push(Line::from(vec![
                Span::styled("\u{26A0} ", Style::default().fg(Palette::PARTIAL)),
                Span::styled(
                    arkhe_l10n::t_for(locale, "tui.infer.demo_output_notice"),
                    Style::default().fg(Palette::PARTIAL),
                ),
            ]));
        }
        let tau_label = result.resolved_tau_label();
        let tau_color = match tau_label {
            "CONFIRMADO" => Palette::VERIFIED,
            "DERIVADO" => Palette::ACCENT,
            "HIPÓTESE" | "REPORTADO" => Palette::PARTIAL,
            _ => Palette::FAILED,
        };
        out.push(Line::from(vec![Span::styled(
            format!("\u{03C4}: {tau_label}"),
            Style::default().fg(tau_color),
        )]));
        let inactive_modules = result.inactive_acal_modules();
        if !inactive_modules.is_empty() {
            let banner = format!(
                "\u{26A0} DEGRADAÇÃO ACAL: módulos inativos ({}) — saída sem monitoramento metacognitivo completo",
                inactive_modules.join(", ")
            );
            out.push(Line::from(vec![Span::styled(
                banner,
                Style::default().fg(Palette::FAILED),
            )]));
        }
        if result.output.is_empty() {
            out.push(Line::from(""));
        } else {
            for line in result.output.lines() {
                out.push(Line::from(line.to_string()));
            }
        }
        out.push(Line::from(""));
        out.push(Line::from(vec![
            Span::styled(
                arkhe_l10n::t_for(locale, "tui.infer.label.model"),
                Palette::dim(),
            ),
            Span::raw(result.model_id.clone()),
        ]));

        let full_hash = HashChip::full(hex::encode(result.record_hash)).render();
        if result.is_demo {
            out.push(Line::from(vec![
                Span::styled(
                    arkhe_l10n::t_for(locale, "tui.infer.label.demo_record_hash"),
                    Style::default().fg(Palette::PARTIAL),
                ),
                Span::styled(full_hash, Style::default().fg(Palette::PARTIAL)),
                Span::styled(
                    arkhe_l10n::t_for(locale, "tui.infer.demo_hash_suffix"),
                    Style::default().fg(Palette::PARTIAL),
                ),
            ]));
        } else {
            out.push(Line::from(vec![
                Span::styled(
                    arkhe_l10n::t_for(locale, "tui.infer.label.record_hash"),
                    Palette::dim(),
                ),
                Span::styled(full_hash, Palette::accent()),
            ]));
        }

        if let Some(verdict) = &result.formal_verdict {
            out.push(Line::from(vec![
                Span::styled(
                    arkhe_l10n::t_for(locale, "tui.infer.label.verdict"),
                    Palette::dim(),
                ),
                Span::styled(verdict.clone(), Palette::accent()),
            ]));
        }
        if let Some(raw_tau) = result.tau_label.as_deref() {
            let tau = normalize_tau_label(raw_tau).unwrap_or("HIPÓTESE");
            let tau_style = match tau {
                "CONFIRMADO" => Style::default().fg(Palette::VERIFIED),
                "DERIVADO" => Palette::accent(),
                "NÃO ENCONTRADO" => Style::default().fg(Palette::FAILED),
                _ => Style::default().fg(Palette::PARTIAL),
            };
            out.push(Line::from(vec![
                Span::styled(
                    arkhe_l10n::t_for(locale, "tui.infer.label.tau"),
                    Palette::dim(),
                ),
                Span::styled(format!("τ: {tau}"), tau_style),
            ]));
        }
        if result.acal_degraded {
            let modules = if result.acal_degraded_modules.is_empty() {
                "ACAL".to_string()
            } else {
                result.acal_degraded_modules.join(", ")
            };
            let banner = arkhe_l10n::t_fmt_for(
                locale,
                "tui.infer.acal_degraded_banner",
                &[("modules", &modules)],
            );
            out.push(Line::from(Span::styled(
                banner,
                Style::default().fg(Palette::PARTIAL),
            )));
        }
        if let Some(exec_digest) = result.execution_receipt_digest {
            out.push(Line::from(vec![
                Span::styled(
                    arkhe_l10n::t_for(locale, "tui.infer.label.exec_digest"),
                    Palette::dim(),
                ),
                Span::styled(
                    HashChip::full(hex::encode(exec_digest)).render(),
                    Palette::accent(),
                ),
            ]));
        }

        out.push(Line::from(vec![
            Span::styled(
                arkhe_l10n::t_for(locale, "tui.infer.label.cost"),
                Palette::dim(),
            ),
            Span::raw(format!("{:.6}", result.cost)),
        ]));
        out
    } else if let Some(err) = &state.error {
        let err_style = Style::default().fg(Palette::FAILED);
        if err.is_empty() {
            vec![Line::from(Span::styled(String::new(), err_style))]
        } else {
            err.lines()
                .map(|line| Line::from(Span::styled(line.to_string(), err_style)))
                .collect()
        }
    } else if conn.is_auth_failure() {
        vec![Line::from(vec![
            Span::styled("\u{1F512} ", Style::default().fg(Palette::PARTIAL)),
            Span::styled(
                arkhe_l10n::t_for(locale, "tui.infer.blocked_auth"),
                Style::default().fg(Palette::PARTIAL),
            ),
        ])]
    } else if conn.mode == DataSourceMode::Disconnected {
        vec![Line::from(vec![
            Span::styled("\u{2717} ", Style::default().fg(Palette::FAILED)),
            Span::styled(
                arkhe_l10n::t_for(locale, "tui.infer.blocked_disconnected"),
                Style::default().fg(Palette::FAILED),
            ),
        ])]
    } else if state
        .estimate
        .as_ref()
        .is_some_and(|est| est.verdict == CostVerdict::ExceedsBudget)
    {
        vec![Line::from(vec![
            Span::styled("\u{2717} ", Style::default().fg(Palette::FAILED)),
            Span::styled(
                arkhe_l10n::t_for(locale, "tui.infer.blocked_exceeded"),
                Style::default().fg(Palette::FAILED),
            ),
        ])]
    } else if state
        .estimate
        .as_ref()
        .is_some_and(|est| est.verdict == CostVerdict::Blocked)
        || (conn.mode == DataSourceMode::Live && conn.runtime_url.is_none())
    {
        vec![Line::from(vec![
            Span::styled("\u{2717} ", Style::default().fg(Palette::FAILED)),
            Span::styled(
                arkhe_l10n::t_for(locale, "tui.infer.blocked_no_runtime"),
                Style::default().fg(Palette::FAILED),
            ),
        ])]
    } else {
        vec![Line::from(Span::styled(
            arkhe_l10n::t_for(locale, "tui.infer.empty_result"),
            Palette::dim(),
        ))]
    }
}

/// Renderiza o modal de detalhe da saída da tela Inferir em tela cheia da área de conteúdo.
pub fn render_output_modal_with_context(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &InferState,
    conn: &ConnectionInfo,
    scroll: u16,
    locale: arkhe_l10n::Locale,
) {
    let lines = output_lines(state, conn, locale);
    render_wrapped_modal(
        frame,
        area,
        arkhe_l10n::t_for(locale, "tui.infer.title.output"),
        lines,
        scroll,
    );
}

fn render_output(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &InferState,
    conn: &ConnectionInfo,
    locale: arkhe_l10n::Locale,
) {
    let lines = output_lines(state, conn, locale);

    let base_title = arkhe_l10n::t_for(locale, "tui.infer.title.output");
    let inner = Block::default().borders(Borders::ALL).inner(area);
    let total_lines = wrapped_line_count(&lines, inner.width);
    let paragraph = Paragraph::new(lines).wrap(Wrap { trim: false });
    let viewport_height = usize::from(inner.height);
    let max_scroll = total_lines
        .saturating_sub(viewport_height)
        .min(usize::from(u16::MAX)) as u16;
    let clamped_scroll = state.output_scroll.min(max_scroll);

    let title = if max_scroll > 0 && viewport_height > 0 {
        let first_line = usize::from(clamped_scroll) + 1;
        let last_line = (usize::from(clamped_scroll) + viewport_height).min(total_lines);
        format!(
            "{} [{first_line}-{last_line}/{total_lines}] ",
            base_title.trim_end()
        )
    } else {
        base_title.to_string()
    };

    let block = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(Palette::border())
        .style(Palette::base());
    frame.render_widget(block, area);
    frame.render_widget(paragraph.scroll((clamped_scroll, 0)), inner);
}

fn wrapped_line_count(lines: &[Line<'_>], width: u16) -> usize {
    let max_width = usize::from(width);
    if max_width == 0 {
        return 0;
    }
    lines
        .iter()
        .map(|line| {
            let line_width = line.width();
            if line_width == 0 {
                return 1;
            }
            let mut rows = 1usize;
            let mut col = 0usize;
            for span in &line.spans {
                for chunk in span.content.split_inclusive(char::is_whitespace) {
                    let w = chunk.chars().count();
                    if col > 0 && col + w > max_width {
                        rows += 1;
                        col = 0;
                    }
                    if w > max_width {
                        rows += (w - 1) / max_width;
                        col = w % max_width;
                        if col == 0 {
                            col = max_width;
                        }
                    } else {
                        col += w;
                    }
                }
            }
            rows.max(line_width.div_ceil(max_width))
        })
        .sum()
}

pub fn action_hints(phase: InferPhase) -> String {
    action_hints_for(phase, arkhe_l10n::Locale::active())
}

pub fn action_hints_for(phase: InferPhase, locale: arkhe_l10n::Locale) -> String {
    let ctx = UiKeyContext {
        screen: Screen::Infer,
        show_detail: false,
        show_help: false,
        confirm_modal_active: false,
        capabilities: TelemetryCapabilities::full(),
        infer_phase: phase,
        infer_can_execute: phase == InferPhase::Previewing,
        auth_failure: false,
    };
    format_infer_action_hints(ctx, locale)
}

pub fn action_hints_for_state(state: &InferState, locale: arkhe_l10n::Locale) -> String {
    let ctx = UiKeyContext {
        screen: Screen::Infer,
        show_detail: false,
        show_help: false,
        confirm_modal_active: false,
        capabilities: TelemetryCapabilities::full(),
        infer_phase: state.phase,
        infer_can_execute: state.can_confirm(),
        auth_failure: false,
    };
    format_infer_action_hints(ctx, locale)
}

fn render_actions(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &InferState,
    locale: arkhe_l10n::Locale,
) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(Palette::border())
        .style(Palette::base());
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let text = action_hints_for_state(state, locale);

    frame.render_widget(Paragraph::new(text).style(Palette::muted()), inner);
}
