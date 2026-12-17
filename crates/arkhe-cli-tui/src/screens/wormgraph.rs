use ratatui::layout::{Constraint, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Row, TableState, Wrap};
use ratatui::Frame;

use crate::components::HashChip;
use crate::data::WormEvent;
use crate::interaction::{render_scrollable_table, render_wrapped_modal};
use crate::theme::Palette;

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

    if events.is_empty() {
        let inner = block.inner(area);
        frame.render_widget(block, area);
        frame.render_widget(
            Paragraph::new(arkhe_l10n::t_for(locale, "tui.wormgraph.empty"))
                .style(Palette::muted()),
            inner,
        );
        return;
    }

    let clamped = table_state.selected().unwrap_or(0).min(events.len() - 1);
    table_state.select(Some(clamped));

    let rows: Vec<Row<'_>> = events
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
        area,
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
