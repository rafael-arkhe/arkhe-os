use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Row, TableState, Wrap};
use ratatui::Frame;

use crate::components::HashChip;
use crate::data::{ConnectionInfo, DataSourceMode, WormEvent};
use crate::interaction::{render_scrollable_table, render_wrapped_modal};
use crate::theme::Palette;

pub fn filter_events<'a>(events: &'a [WormEvent], query: &str) -> Vec<&'a WormEvent> {
    let needle = query.trim().to_lowercase();
    if needle.is_empty() {
        return events.iter().collect();
    }
    events
        .iter()
        .filter(|e| {
            format!("#{}", e.sequence).to_lowercase().contains(&needle)
                || e.kind.code().to_lowercase().contains(&needle)
                || e.summary.to_lowercase().contains(&needle)
                || e.cid.to_lowercase().contains(&needle)
        })
        .collect()
}

pub fn render(
    frame: &mut Frame<'_>,
    area: Rect,
    events: &[WormEvent],
    table_state: &mut TableState,
) {
    render_with_locale(
        frame,
        area,
        events,
        table_state,
        arkhe_l10n::Locale::active(),
    );
}

pub fn render_with_locale(
    frame: &mut Frame<'_>,
    area: Rect,
    events: &[WormEvent],
    table_state: &mut TableState,
    locale: arkhe_l10n::Locale,
) {
    render_with_capability(frame, area, events, table_state, true, locale);
}

pub fn render_with_capability(
    frame: &mut Frame<'_>,
    area: Rect,
    events: &[WormEvent],
    table_state: &mut TableState,
    supported: bool,
    locale: arkhe_l10n::Locale,
) {
    render_with_filter(
        frame,
        area,
        events,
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
    events: &[WormEvent],
    table_state: &mut TableState,
    supported: bool,
    filter_query: &str,
    filter_active: bool,
    locale: arkhe_l10n::Locale,
) {
    render_with_connection(
        frame,
        area,
        events,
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
    events: &[WormEvent],
    table_state: &mut TableState,
    supported: bool,
    filter_query: &str,
    filter_active: bool,
    conn: Option<&ConnectionInfo>,
    locale: arkhe_l10n::Locale,
) {
    let block = Block::default()
        .title(arkhe_l10n::t_for(locale, "tui.wormgraph.title"))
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
                    arkhe_l10n::t_for(locale, "tui.wormgraph.auth_required"),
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
                arkhe_l10n::t_for(locale, "tui.wormgraph.unsupported"),
                Palette::muted(),
            ),
        ]);
        frame.render_widget(Paragraph::new(notice).wrap(Wrap { trim: false }), inner);
        return;
    }

    let filtered = filter_events(events, filter_query);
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
                format!("  ({}/{})", filtered.len(), events.len()),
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

    if events.is_empty() {
        let inner = block.inner(table_area);
        frame.render_widget(block, table_area);
        frame.render_widget(
            Paragraph::new(arkhe_l10n::t_for(locale, "tui.wormgraph.empty"))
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
        .map(|e| {
            Row::new(vec![
                format!("#{}", e.sequence),
                e.kind.code().to_string(),
                e.summary.clone(),
                HashChip::truncated(e.cid.clone()).render(),
            ])
            .style(Palette::base())
        })
        .collect();

    let header = Row::new(vec![
        arkhe_l10n::t_for(locale, "tui.wormgraph.col.seq"),
        arkhe_l10n::t_for(locale, "tui.wormgraph.col.kind"),
        arkhe_l10n::t_for(locale, "tui.wormgraph.col.summary"),
        arkhe_l10n::t_for(locale, "tui.wormgraph.col.cid"),
    ])
    .style(Palette::dim());

    render_scrollable_table(
        frame,
        table_area,
        block,
        header,
        rows,
        [
            Constraint::Length(8),
            Constraint::Length(14),
            Constraint::Min(30),
            Constraint::Length(28),
        ],
        table_state,
    );
}

pub fn render_detail(frame: &mut Frame<'_>, area: Rect, event: &WormEvent, scroll: u16) {
    render_detail_with_locale(frame, area, event, scroll, arkhe_l10n::Locale::active());
}

pub fn render_detail_with_locale(
    frame: &mut Frame<'_>,
    area: Rect,
    event: &WormEvent,
    scroll: u16,
    locale: arkhe_l10n::Locale,
) {
    let cid_full = HashChip::full(event.cid.clone()).render();
    let mut lines = vec![
        Line::from(vec![
            Span::styled(
                arkhe_l10n::t_for(locale, "tui.wormgraph.detail.seq"),
                Palette::dim(),
            ),
            Span::raw(event.sequence.to_string()),
        ]),
        Line::from(vec![
            Span::styled(
                arkhe_l10n::t_for(locale, "tui.wormgraph.detail.kind"),
                Palette::dim(),
            ),
            Span::styled(event.kind.code().to_string(), Palette::accent()),
        ]),
        Line::from(vec![
            Span::styled(
                arkhe_l10n::t_for(locale, "tui.wormgraph.detail.cid"),
                Palette::dim(),
            ),
            Span::raw(cid_full),
        ]),
        Line::from(vec![
            Span::styled(
                arkhe_l10n::t_for(locale, "tui.wormgraph.detail.summary"),
                Palette::dim(),
            ),
            Span::raw(event.summary.clone()),
        ]),
    ];
    if let Some(p) = &event.payload_hex {
        lines.push(Line::from(vec![Span::styled(
            arkhe_l10n::t_for(locale, "tui.wormgraph.detail.payload"),
            Palette::dim(),
        )]));
        lines.push(Line::from(format!("  {p}")));
    }

    render_wrapped_modal(
        frame,
        area,
        arkhe_l10n::t_for(locale, "tui.wormgraph.detail.title"),
        lines,
        scroll,
    );
}
