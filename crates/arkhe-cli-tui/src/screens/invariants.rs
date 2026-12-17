use ratatui::layout::{Constraint, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Row, TableState, Wrap};
use ratatui::Frame;

use crate::components::badge_content;
use crate::data::Invariant;
use crate::interaction::{render_scrollable_table, render_wrapped_modal};
use crate::theme::Palette;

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
    let block = Block::default()
        .title(arkhe_l10n::t_for(locale, "tui.invariants.title"))
        .borders(Borders::ALL)
        .border_style(Palette::border_hi())
        .style(Palette::base());

    if !supported {
        let inner = block.inner(area);
        frame.render_widget(block, area);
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

    if invariants.is_empty() {
        let inner = block.inner(area);
        frame.render_widget(block, area);
        frame.render_widget(
            Paragraph::new(arkhe_l10n::t_for(locale, "tui.invariants.empty"))
                .style(Palette::muted()),
            inner,
        );
        return;
    }

    let clamped = table_state
        .selected()
        .unwrap_or(0)
        .min(invariants.len() - 1);
    table_state.select(Some(clamped));

    let rows: Vec<Row<'_>> = invariants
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
        area,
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
