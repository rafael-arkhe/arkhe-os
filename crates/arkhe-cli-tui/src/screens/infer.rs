use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Wrap};
use ratatui::Frame;

use crate::components::{render_cost_preview_with_locale, HashChip};
use crate::data::{ConnectionInfo, CostEstimate, CostVerdict, DataSourceMode, InferenceResult};
use crate::theme::Palette;

pub const INFER_CAPABILITIES: [&str; 7] = [
    "text_generation",
    "publish",
    "simulate",
    "query",
    "triage",
    "release",
    "implement",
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

#[derive(Debug, Clone)]
pub struct InferState {
    pub prompt: String,
    pub capability: String,
    pub phase: InferPhase,
    pub estimate: Option<CostEstimate>,
    pub result: Option<InferenceResult>,
    pub error: Option<String>,
    pub request_id: u64,
    pub active_request_id: Option<u64>,
}

impl Default for InferState {
    fn default() -> Self {
        Self {
            prompt: String::new(),
            capability: "text_generation".into(),
            phase: InferPhase::Editing,
            estimate: None,
            result: None,
            error: None,
            request_id: 0,
            active_request_id: None,
        }
    }
}

impl InferState {
    pub fn type_char(&mut self, c: char) {
        if self.phase == InferPhase::Editing {
            self.prompt.push(c);
        }
    }

    pub fn backspace(&mut self) {
        if self.phase == InferPhase::Editing {
            self.prompt.pop();
        }
    }

    pub fn cycle_capability(&mut self) {
        if self.phase != InferPhase::Editing {
            return;
        }
        let next_idx = INFER_CAPABILITIES
            .iter()
            .position(|&cap| cap == self.capability)
            .map(|idx| (idx + 1) % INFER_CAPABILITIES.len())
            .unwrap_or(0);
        self.capability = INFER_CAPABILITIES[next_idx].to_string();
    }

    pub fn request_preview(&mut self, estimate: CostEstimate) {
        if self.phase == InferPhase::Editing {
            self.estimate = Some(estimate);
            self.phase = InferPhase::Previewing;
        }
    }

    pub fn confirm(&mut self) -> bool {
        let verdict_allows = self
            .estimate
            .as_ref()
            .is_some_and(|est| est.verdict.allows_execution());
        if self.phase.can_execute() && verdict_allows {
            self.request_id = self.request_id.wrapping_add(1);
            self.active_request_id = Some(self.request_id);
            self.result = None;
            self.error = None;
            self.phase = InferPhase::Executing;
            true
        } else {
            false
        }
    }

    pub fn complete(&mut self, result: InferenceResult) {
        self.result = Some(result);
        self.error = None;
        self.phase = InferPhase::Done;
        self.active_request_id = None;
    }

    pub fn fail(&mut self, reason: String) {
        self.error = Some(reason);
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
        *self = Self {
            request_id: next_request_id,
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
        let placeholder = arkhe_l10n::t_for(locale, "tui.infer.placeholder.prompt");
        let line = if state.phase == InferPhase::Editing {
            Line::from(vec![
                Span::styled(placeholder, Palette::muted()),
                Span::styled(" \u{258C}", Palette::accent()),
            ])
        } else {
            Line::from(Span::styled(placeholder, Palette::muted()))
        };
        frame.render_widget(Paragraph::new(line).style(Palette::muted()), inner);
    } else {
        let show_cursor = state.phase == InferPhase::Editing;
        let line = if show_cursor {
            Line::from(vec![
                Span::styled(state.prompt.as_str(), Palette::base()),
                Span::styled("\u{258C}", Palette::accent()),
            ])
        } else {
            Line::from(Span::styled(state.prompt.as_str(), Palette::base()))
        };
        let display_width = state.prompt.chars().count() + usize::from(show_cursor);
        let viewport_width = usize::from(inner.width);
        let scroll_x = if viewport_width > 0 && display_width > viewport_width {
            u16::try_from(display_width - viewport_width).unwrap_or(u16::MAX)
        } else {
            0
        };
        frame.render_widget(
            Paragraph::new(line)
                .style(Palette::base())
                .scroll((0, scroll_x)),
            inner,
        );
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

fn render_output(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &InferState,
    conn: &ConnectionInfo,
    locale: arkhe_l10n::Locale,
) {
    let block = Block::default()
        .title(arkhe_l10n::t_for(locale, "tui.infer.title.output"))
        .borders(Borders::ALL)
        .border_style(Palette::border())
        .style(Palette::base());
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let lines = if let Some(result) = &state.result {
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
        out.push(Line::from(result.output.clone()));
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
                    arkhe_l10n::t_for(locale, "tui.infer.label.formal_verdict"),
                    Palette::dim(),
                ),
                Span::styled(verdict.clone(), Palette::accent()),
            ]));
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
        vec![Line::from(Span::styled(
            err.clone(),
            Style::default().fg(Palette::FAILED),
        ))]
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
    };

    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

pub fn action_hints(phase: InferPhase) -> &'static str {
    action_hints_for(phase, arkhe_l10n::Locale::active())
}

pub fn action_hints_for(phase: InferPhase, locale: arkhe_l10n::Locale) -> &'static str {
    match phase {
        InferPhase::Editing => arkhe_l10n::t_for(locale, "tui.infer.actions.editing"),
        InferPhase::Previewing => arkhe_l10n::t_for(locale, "tui.infer.actions.previewing"),
        InferPhase::Executing => arkhe_l10n::t_for(locale, "tui.infer.actions.executing"),
        InferPhase::Done => arkhe_l10n::t_for(locale, "tui.infer.actions.done"),
        InferPhase::Failed => arkhe_l10n::t_for(locale, "tui.infer.actions.failed"),
    }
}

pub fn action_hints_for_state(state: &InferState, locale: arkhe_l10n::Locale) -> &'static str {
    if state.phase == InferPhase::Previewing
        && state
            .estimate
            .as_ref()
            .is_some_and(|est| !est.verdict.allows_execution())
    {
        return arkhe_l10n::t_for(locale, "tui.infer.actions.previewing_blocked");
    }
    action_hints_for(state.phase, locale)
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
