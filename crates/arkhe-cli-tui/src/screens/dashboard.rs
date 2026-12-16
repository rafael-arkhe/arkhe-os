use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Wrap};
use ratatui::Frame;

use crate::components::render_status_badge;
use crate::data::{BudgetState, ConnectionInfo, DataSourceMode, GlobalState};
use crate::theme::Palette;

pub fn render(frame: &mut Frame<'_>, area: Rect, state: &GlobalState) {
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
    state: &GlobalState,
    conn: &ConnectionInfo,
    locale: arkhe_l10n::Locale,
) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(7),
            Constraint::Length(5),
            Constraint::Min(0),
        ])
        .split(area);

    render_verdict(frame, chunks[0], state, locale);
    render_metrics(frame, chunks[1], state, locale);
    if conn.mode == DataSourceMode::Disconnected {
        render_disconnected_footer(frame, chunks[2], conn, locale);
    } else {
        render_footer(frame, chunks[2], state, locale);
    }
}

fn render_verdict(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &GlobalState,
    locale: arkhe_l10n::Locale,
) {
    let block = Block::default()
        .title(arkhe_l10n::t_for(locale, "tui.dashboard.title.verdict"))
        .borders(Borders::ALL)
        .border_style(Palette::border_hi())
        .style(Palette::base());

    let inner = block.inner(area);
    frame.render_widget(block, area);

    let mut lines = Vec::new();
    lines.push(Line::from(""));
    let mut verdict = Vec::new();
    verdict.push(Span::raw("  "));
    verdict.extend(render_status_badge(state.status).spans);
    lines.push(Line::from(verdict));
    lines.push(Line::from(""));
    lines.push(Line::from(vec![
        Span::styled(
            arkhe_l10n::t_for(locale, "tui.dashboard.label.anchor"),
            Palette::dim(),
        ),
        Span::styled(
            state.trust_anchor.clone().unwrap_or_else(|| {
                arkhe_l10n::t_for(locale, "tui.dashboard.value.missing_parens").into()
            }),
            if state.trust_anchor.is_some() {
                Palette::accent()
            } else {
                Style::default().fg(Palette::FAILED)
            },
        ),
    ]));
    let (budget_value, budget_style) = match state.budget_state {
        BudgetState::Configured => (
            format!("{:.2} / {:.2}", state.budget_used, state.budget_total),
            if state.budget_exceeded() {
                Style::default().fg(Palette::FAILED)
            } else {
                Palette::base()
            },
        ),
        BudgetState::Unconfigured => (
            arkhe_l10n::t_for(locale, "tui.dashboard.value.unconfigured").to_string(),
            Palette::muted(),
        ),
        BudgetState::Unavailable => (
            arkhe_l10n::t_for(locale, "tui.dashboard.value.unavailable").to_string(),
            Style::default().fg(Palette::PARTIAL),
        ),
    };
    lines.push(Line::from(vec![
        Span::styled(
            arkhe_l10n::t_for(locale, "tui.dashboard.label.budget"),
            Palette::dim(),
        ),
        Span::styled(budget_value, budget_style),
    ]));

    frame.render_widget(Paragraph::new(lines), inner);
}

fn render_metrics(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &GlobalState,
    locale: arkhe_l10n::Locale,
) {
    let block = Block::default()
        .title(arkhe_l10n::t_for(locale, "tui.dashboard.title.metrics"))
        .borders(Borders::ALL)
        .border_style(Palette::border())
        .style(Palette::base());
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let lines = vec![
        Line::from(vec![
            Span::styled(
                arkhe_l10n::t_for(locale, "tui.dashboard.label.gates"),
                Palette::muted(),
            ),
            Span::raw(format!("{}/{}", state.gates_ok, state.gates_total)),
        ]),
        Line::from(vec![
            Span::styled(
                arkhe_l10n::t_for(locale, "tui.dashboard.label.invariants"),
                Palette::muted(),
            ),
            Span::raw(format!(
                "{}/{}",
                state.invariants_ok, state.invariants_total
            )),
        ]),
        Line::from(vec![
            Span::styled(
                arkhe_l10n::t_for(locale, "tui.dashboard.label.events"),
                Palette::muted(),
            ),
            Span::raw(state.events_total.to_string()),
        ]),
    ];

    frame.render_widget(Paragraph::new(lines), inner);
}

fn render_disconnected_footer(
    frame: &mut Frame<'_>,
    area: Rect,
    conn: &ConnectionInfo,
    locale: arkhe_l10n::Locale,
) {
    let block = Block::default()
        .title(arkhe_l10n::t_for(
            locale,
            "tui.dashboard.disconnected.title",
        ))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Palette::FAILED))
        .style(Palette::base());
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let endpoint = conn.endpoint.as_deref().unwrap_or("http://127.0.0.1:8080");
    let reason = conn.error.as_deref().unwrap_or("unreachable");

    let lines = vec![
        Line::from(vec![
            Span::styled(
                arkhe_l10n::t_for(locale, "tui.dashboard.disconnected.endpoint"),
                Palette::muted(),
            ),
            Span::styled(endpoint.to_string(), Palette::accent()),
        ]),
        Line::from(vec![
            Span::styled(
                arkhe_l10n::t_for(locale, "tui.dashboard.disconnected.reason"),
                Palette::muted(),
            ),
            Span::styled(reason.to_string(), Style::default().fg(Palette::FAILED)),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            arkhe_l10n::t_for(locale, "tui.dashboard.disconnected.hint_start"),
            Palette::base(),
        )),
        Line::from(Span::styled(
            arkhe_l10n::t_for(locale, "tui.dashboard.disconnected.hint_demo"),
            Style::default().fg(Palette::PARTIAL),
        )),
    ];

    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

fn render_footer(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &GlobalState,
    locale: arkhe_l10n::Locale,
) {
    let block = Block::default()
        .title(arkhe_l10n::t_for(locale, "tui.dashboard.title.state"))
        .borders(Borders::ALL)
        .border_style(Palette::border())
        .style(Palette::base());
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let anchor_present = state.trust_anchor.is_some();
    let lines = vec![
        Line::from(vec![
            Span::styled(
                arkhe_l10n::t_for(locale, "tui.dashboard.label.trust_anchor"),
                Palette::muted(),
            ),
            if anchor_present {
                Span::styled(
                    arkhe_l10n::t_for(locale, "tui.dashboard.value.configured"),
                    Style::default().fg(Palette::VERIFIED),
                )
            } else {
                Span::styled(
                    arkhe_l10n::t_for(locale, "tui.dashboard.value.missing"),
                    Style::default().fg(Palette::FAILED),
                )
            },
        ]),
        Line::from(vec![
            Span::styled(
                arkhe_l10n::t_for(locale, "tui.dashboard.label.budget_state"),
                Palette::muted(),
            ),
            match state.budget_state {
                BudgetState::Configured if state.budget_exceeded() => Span::styled(
                    arkhe_l10n::t_for(locale, "tui.dashboard.value.exceeded"),
                    Style::default().fg(Palette::FAILED),
                ),
                BudgetState::Configured => Span::styled(
                    arkhe_l10n::t_for(locale, "tui.dashboard.value.ok"),
                    Style::default().fg(Palette::VERIFIED),
                ),
                BudgetState::Unconfigured => Span::styled(
                    arkhe_l10n::t_for(locale, "tui.dashboard.value.unconfigured"),
                    Palette::muted(),
                ),
                BudgetState::Unavailable => Span::styled(
                    arkhe_l10n::t_for(locale, "tui.dashboard.value.unavailable"),
                    Style::default().fg(Palette::PARTIAL),
                ),
            },
        ]),
    ];

    frame.render_widget(Paragraph::new(lines), inner);
}
