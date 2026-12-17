use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Row, Table, Wrap};
use ratatui::Frame;

use crate::components::HashChip;
use crate::data::WormEvent;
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

pub fn render(frame: &mut Frame<'_>, area: Rect, events: &[WormEvent], selected: usize) {
    render_with_locale(frame, area, events, selected, arkhe_l10n::Locale::active());
}

pub fn render_with_locale(
    frame: &mut Frame<'_>,
    area: Rect,
    events: &[WormEvent],
    selected: usize,
    locale: arkhe_l10n::Locale,
) {
    render_with_capability(frame, area, events, selected, true, locale);
}

pub fn render_with_capability(
    frame: &mut Frame<'_>,
    area: Rect,
    events: &[WormEvent],
    selected: usize,
    supported: bool,
    locale: arkhe_l10n::Locale,
) {
    render_with_filter(frame, area, events, selected, supported, "", false, locale);
}

#[allow(clippy::too_many_arguments)]
pub fn render_with_filter(
    frame: &mut Frame<'_>,
    area: Rect,
    events: &[WormEvent],
    selected: usize,
    supported: bool,
    filter_query: &str,
    filter_active: bool,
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

    let clamped_selected = selected.min(filtered.len().saturating_sub(1));
    let rows: Vec<Row<'_>> = filtered
        .iter()
        .enumerate()
        .map(|(i, e)| {
            let style = if i == clamped_selected {
                Palette::selected()
            } else {
                Palette::base()
            };
            Row::new(vec![
                format!("#{}", e.sequence),
                e.kind.code().to_string(),
                e.summary.clone(),
                HashChip::truncated(e.cid.clone()).render(),
            ])
            .style(style)
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(8),
            Constraint::Length(14),
            Constraint::Min(30),
            Constraint::Length(28),
        ],
    )
    .header(
        Row::new(vec![
            arkhe_l10n::t_for(locale, "tui.wormgraph.col.seq"),
            arkhe_l10n::t_for(locale, "tui.wormgraph.col.kind"),
            arkhe_l10n::t_for(locale, "tui.wormgraph.col.summary"),
            arkhe_l10n::t_for(locale, "tui.wormgraph.col.cid"),
        ])
        .style(Palette::dim()),
    )
    .block(block);

    frame.render_widget(table, table_area);
}

pub fn render_detail(frame: &mut Frame<'_>, area: Rect, event: &WormEvent) {
    render_detail_with_locale(frame, area, event, arkhe_l10n::Locale::active());
}

pub fn render_detail_with_locale(
    frame: &mut Frame<'_>,
    area: Rect,
    event: &WormEvent,
    locale: arkhe_l10n::Locale,
) {
    let block = Block::default()
        .title(arkhe_l10n::t_for(locale, "tui.wormgraph.detail.title"))
        .borders(Borders::ALL)
        .border_style(Palette::border_hi())
        .style(Palette::surface());
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let cid_full = HashChip::full(event.cid.clone()).render();
    let mut lines = vec![
        ratatui::text::Line::from(vec![
            ratatui::text::Span::styled(
                arkhe_l10n::t_for(locale, "tui.wormgraph.detail.seq"),
                Palette::dim(),
            ),
            ratatui::text::Span::raw(event.sequence.to_string()),
        ]),
        ratatui::text::Line::from(vec![
            ratatui::text::Span::styled(
                arkhe_l10n::t_for(locale, "tui.wormgraph.detail.kind"),
                Palette::dim(),
            ),
            ratatui::text::Span::styled(event.kind.code().to_string(), Palette::accent()),
        ]),
        ratatui::text::Line::from(vec![
            ratatui::text::Span::styled(
                arkhe_l10n::t_for(locale, "tui.wormgraph.detail.cid"),
                Palette::dim(),
            ),
            ratatui::text::Span::raw(cid_full),
        ]),
        ratatui::text::Line::from(vec![
            ratatui::text::Span::styled(
                arkhe_l10n::t_for(locale, "tui.wormgraph.detail.summary"),
                Palette::dim(),
            ),
            ratatui::text::Span::raw(event.summary.clone()),
        ]),
    ];
    if let Some(p) = &event.payload_hex {
        lines.push(ratatui::text::Line::from(vec![
            ratatui::text::Span::styled(
                arkhe_l10n::t_for(locale, "tui.wormgraph.detail.payload"),
                Palette::dim(),
            ),
        ]));
        lines.push(ratatui::text::Line::from(format!("  {p}")));
    }

    frame.render_widget(Paragraph::new(lines), inner);
}
