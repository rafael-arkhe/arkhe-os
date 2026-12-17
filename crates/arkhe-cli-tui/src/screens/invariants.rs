use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Row, Table, Wrap};
use ratatui::Frame;

use crate::components::badge_content;
use crate::data::Invariant;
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
    render_with_filter(
        frame, area, invariants, selected, supported, "", false, locale,
    );
}

#[allow(clippy::too_many_arguments)]
pub fn render_with_filter(
    frame: &mut Frame<'_>,
    area: Rect,
    invariants: &[Invariant],
    selected: usize,
    supported: bool,
    filter_query: &str,
    filter_active: bool,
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

    let clamped_selected = selected.min(filtered.len().saturating_sub(1));
    let rows: Vec<Row<'_>> = filtered
        .iter()
        .enumerate()
        .map(|(i, inv)| {
            let badge = badge_content(inv.status);
            let style = if i == clamped_selected {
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

    frame.render_widget(table, table_area);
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
