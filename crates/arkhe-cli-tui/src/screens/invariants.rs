use ratatui::layout::{Constraint, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Row, Table, Wrap};
use ratatui::Frame;

use crate::components::badge_content;
use crate::data::Invariant;
use crate::theme::Palette;

pub fn render(frame: &mut Frame<'_>, area: Rect, invariants: &[Invariant], selected: usize) {
    render_with_locale(
        frame,
        area,
        invariants,
        selected,
        arkhe_l10n::Locale::active(),
    );
}

pub fn render_with_locale(
    frame: &mut Frame<'_>,
    area: Rect,
    invariants: &[Invariant],
    selected: usize,
    locale: arkhe_l10n::Locale,
) {
    render_with_capability(frame, area, invariants, selected, true, locale);
}

pub fn render_with_capability(
    frame: &mut Frame<'_>,
    area: Rect,
    invariants: &[Invariant],
    selected: usize,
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

    let rows: Vec<Row<'_>> = invariants
        .iter()
        .enumerate()
        .map(|(i, inv)| {
            let badge = badge_content(inv.status);
            let style = if i == selected {
                Palette::selected()
            } else {
                Palette::base()
            };
            Row::new(vec![
                inv.id.clone(),
                inv.statement.clone(),
                inv.category.code().to_string(),
                format!("{} {}", badge.symbol, badge.label),
            ])
            .style(style)
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(14),
            Constraint::Min(40),
            Constraint::Length(8),
            Constraint::Length(16),
        ],
    )
    .header(
        Row::new(vec![
            arkhe_l10n::t_for(locale, "tui.invariants.col.id"),
            arkhe_l10n::t_for(locale, "tui.invariants.col.statement"),
            arkhe_l10n::t_for(locale, "tui.invariants.col.category"),
            arkhe_l10n::t_for(locale, "tui.invariants.col.status"),
        ])
        .style(Palette::dim()),
    )
    .block(block);

    frame.render_widget(table, area);
}

pub fn render_detail(frame: &mut Frame<'_>, area: Rect, inv: &Invariant) {
    render_detail_with_locale(frame, area, inv, arkhe_l10n::Locale::active());
}

pub fn render_detail_with_locale(
    frame: &mut Frame<'_>,
    area: Rect,
    inv: &Invariant,
    locale: arkhe_l10n::Locale,
) {
    let block = Block::default()
        .title(arkhe_l10n::t_for(locale, "tui.invariants.detail.title"))
        .borders(Borders::ALL)
        .border_style(Palette::border_hi())
        .style(Palette::surface());
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let lines = vec![
        ratatui::text::Line::from(vec![
            ratatui::text::Span::styled(
                arkhe_l10n::t_for(locale, "tui.invariants.detail.id"),
                Palette::dim(),
            ),
            ratatui::text::Span::styled(inv.id.clone(), Palette::accent()),
        ]),
        ratatui::text::Line::from(vec![
            ratatui::text::Span::styled(
                arkhe_l10n::t_for(locale, "tui.invariants.detail.statement"),
                Palette::dim(),
            ),
            ratatui::text::Span::raw(inv.statement.clone()),
        ]),
        ratatui::text::Line::from(vec![
            ratatui::text::Span::styled(
                arkhe_l10n::t_for(locale, "tui.invariants.detail.falsifier"),
                Palette::dim(),
            ),
            ratatui::text::Span::styled(
                inv.falsifier.clone(),
                ratatui::style::Style::default().fg(Palette::PARTIAL),
            ),
        ]),
    ];

    frame.render_widget(Paragraph::new(lines), inner);
}
