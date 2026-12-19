use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Row, TableState, Wrap};
use ratatui::Frame;

use crate::components::badge_content;
use crate::data::{ConnectionInfo, DataSourceMode, Invariant};
use crate::interaction::{render_scrollable_table, render_wrapped_modal};
use crate::theme::Palette;

pub fn filter_invariants<'a>(invariants: &'a [Invariant], query: &str) -> Vec<&'a Invariant> {
    let needle = query.trim().to_lowercase();
    if needle.is_empty() {
        return invariants.iter().collect();
    }
    invariants
        .iter()
        .filter(|inv| {
            inv.id.to_lowercase().contains(&needle)
                || inv.statement.to_lowercase().contains(&needle)
                || inv.falsifier.to_lowercase().contains(&needle)
                || inv.category.code().to_lowercase().contains(&needle)
                || inv.status.label().to_lowercase().contains(&needle)
        })
        .collect()
}

pub fn render(
    frame: &mut Frame<'_>,
    area: Rect,
    invariants: &[Invariant],
    table_state: &mut TableState,
) {
    render_with_locale(
        frame,
        area,
        invariants,
        table_state,
        arkhe_l10n::Locale::active(),
    );
}

pub fn render_with_locale(
    frame: &mut Frame<'_>,
    area: Rect,
    invariants: &[Invariant],
    table_state: &mut TableState,
    locale: arkhe_l10n::Locale,
) {
    render_with_capability(frame, area, invariants, table_state, true, locale);
}

pub fn render_with_capability(
    frame: &mut Frame<'_>,
    area: Rect,
    invariants: &[Invariant],
    table_state: &mut TableState,
    supported: bool,
    locale: arkhe_l10n::Locale,
) {
    render_with_filter(
        frame,
        area,
        invariants,
        table_state,
        supported,
        "",
        false,
        locale,
    );
}

#[allow(clippy::too_many_arguments)]
pub fn render_with_filter(
    frame: &mut Frame<'_>,
    area: Rect,
    invariants: &[Invariant],
    table_state: &mut TableState,
    supported: bool,
    filter_query: &str,
    filter_active: bool,
    locale: arkhe_l10n::Locale,
) {
    render_with_connection(
        frame,
        area,
        invariants,
        table_state,
        supported,
        filter_query,
        filter_active,
        None,
        locale,
    );
}

#[allow(clippy::too_many_arguments)]
pub fn render_with_connection(
    frame: &mut Frame<'_>,
    area: Rect,
    invariants: &[Invariant],
    table_state: &mut TableState,
    supported: bool,
    filter_query: &str,
    filter_active: bool,
    conn: Option<&ConnectionInfo>,
    locale: arkhe_l10n::Locale,
) {
    let block = Block::default()
        .title(arkhe_l10n::t_for(locale, "tui.invariants.title"))
        .borders(Borders::ALL)
        .border_style(Palette::border_hi())
        .style(Palette::base());

    if !supported {
        let inner = block.inner(area);
        frame.render_widget(block, area);
        if let Some(conn) = conn.filter(|c| c.is_auth_failure()) {
            let color = match conn.mode {
                DataSourceMode::AuthMisconfigured => Palette::FAILED,
                _ => Palette::PARTIAL,
            };
            let mut lines = vec![Line::from(vec![
                Span::styled("\u{1F512} ", Style::default().fg(color)),
                Span::styled(
                    arkhe_l10n::t_for(locale, "tui.invariants.auth_required"),
                    Style::default().fg(color),
                ),
            ])];
            if let Some(reason) = conn.error.as_deref() {
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    reason.to_string(),
                    Palette::muted(),
                )));
            }
            frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
            return;
        }
        let notice = Line::from(vec![
            Span::styled("\u{25CB} ", Palette::muted()),
            Span::styled(
                arkhe_l10n::t_for(locale, "tui.invariants.unsupported"),
                Palette::muted(),
            ),
        ]);
        frame.render_widget(Paragraph::new(notice).wrap(Wrap { trim: false }), inner);
        return;
    }

    let filtered = filter_invariants(invariants, filter_query);
    let show_filter_bar = filter_active || !filter_query.is_empty();
    let table_area = if show_filter_bar && area.height > 3 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(3)])
            .split(area);
        let cursor = if filter_active { "_" } else { "" };
        let filter_line = Line::from(vec![
            Span::styled(
                arkhe_l10n::t_for(locale, "tui.filter.prompt"),
                Palette::accent(),
            ),
            Span::raw(format!("{filter_query}{cursor}")),
            Span::styled(
                format!("  ({}/{})", filtered.len(), invariants.len()),
                Palette::dim(),
            ),
        ]);
        frame.render_widget(
            Paragraph::new(filter_line).style(Palette::base()),
            chunks[0],
        );
        chunks[1]
    } else {
        area
    };

    if invariants.is_empty() {
        let inner = block.inner(table_area);
        frame.render_widget(block, table_area);
        frame.render_widget(
            Paragraph::new(arkhe_l10n::t_for(locale, "tui.invariants.empty"))
                .style(Palette::muted()),
            inner,
        );
        return;
    }

    if filtered.is_empty() {
        let inner = block.inner(table_area);
        frame.render_widget(block, table_area);
        frame.render_widget(
            Paragraph::new(arkhe_l10n::t_for(locale, "tui.filter.no_matches"))
                .style(Palette::muted()),
            inner,
        );
        return;
    }

    let clamped = table_state.selected().unwrap_or(0).min(filtered.len() - 1);
    table_state.select(Some(clamped));

    let rows: Vec<Row<'_>> = filtered
        .iter()
        .map(|inv| {
            let badge = badge_content(inv.status);
            Row::new(vec![
                inv.id.clone(),
                inv.statement.clone(),
                inv.category.code().to_string(),
                format!("{} {}", badge.symbol, badge.label),
            ])
            .style(Palette::base())
        })
        .collect();

    let header = Row::new(vec![
        arkhe_l10n::t_for(locale, "tui.invariants.col.id"),
        arkhe_l10n::t_for(locale, "tui.invariants.col.statement"),
        arkhe_l10n::t_for(locale, "tui.invariants.col.category"),
        arkhe_l10n::t_for(locale, "tui.invariants.col.status"),
    ])
    .style(Palette::dim());

    render_scrollable_table(
        frame,
        table_area,
        block,
        header,
        rows,
        [
            Constraint::Length(14),
            Constraint::Min(40),
            Constraint::Length(8),
            Constraint::Length(16),
        ],
        table_state,
    );
}

pub fn render_detail(frame: &mut Frame<'_>, area: Rect, inv: &Invariant, scroll: u16) {
    render_detail_with_locale(frame, area, inv, scroll, arkhe_l10n::Locale::active());
}

pub fn render_detail_with_locale(
    frame: &mut Frame<'_>,
    area: Rect,
    inv: &Invariant,
    scroll: u16,
    locale: arkhe_l10n::Locale,
) {
    let lines = vec![
        Line::from(vec![
            Span::styled(
                arkhe_l10n::t_for(locale, "tui.invariants.detail.id"),
                Palette::dim(),
            ),
            Span::styled(inv.id.clone(), Palette::accent()),
        ]),
        Line::from(vec![
            Span::styled(
                arkhe_l10n::t_for(locale, "tui.invariants.detail.statement"),
                Palette::dim(),
            ),
            Span::raw(inv.statement.clone()),
        ]),
        Line::from(vec![
            Span::styled(
                arkhe_l10n::t_for(locale, "tui.invariants.detail.falsifier"),
                Palette::dim(),
            ),
            Span::styled(
                inv.falsifier.clone(),
                ratatui::style::Style::default().fg(Palette::PARTIAL),
            ),
        ]),
    ];

    render_wrapped_modal(
        frame,
        area,
        arkhe_l10n::t_for(locale, "tui.invariants.detail.title"),
        lines,
        scroll,
    );
}
