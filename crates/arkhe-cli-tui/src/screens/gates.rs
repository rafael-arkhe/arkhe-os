use ratatui::layout::Rect;
use ratatui::widgets::{Block, Borders, Paragraph, Row, Table};
use ratatui::Frame;

use crate::components::{badge_content, HashChip};
use crate::data::Gate;
use crate::theme::Palette;

pub fn render(frame: &mut Frame<'_>, area: Rect, gates: &[Gate]) {
    render_with_locale(frame, area, gates, arkhe_l10n::Locale::active());
}

pub fn render_with_locale(
    frame: &mut Frame<'_>,
    area: Rect,
    gates: &[Gate],
    locale: arkhe_l10n::Locale,
) {
    let block = Block::default()
        .title(arkhe_l10n::t_for(locale, "tui.gates.title"))
        .borders(Borders::ALL)
        .border_style(Palette::border_hi())
        .style(Palette::base());

    if gates.is_empty() {
        let inner = block.inner(area);
        frame.render_widget(block, area);
        frame.render_widget(
            Paragraph::new(arkhe_l10n::t_for(locale, "tui.gates.empty")).style(Palette::muted()),
            inner,
        );
        return;
    }

    let rows: Vec<Row<'_>> = gates
        .iter()
        .map(|g| {
            let badge = badge_content(g.status);
            let hash_cell = match g.record_hash {
                Some(h) => HashChip::truncated(hex::encode(h)).render(),
                None => "\u{2014}".into(),
            };
            let id_str = g.id.to_string();
            Row::new(vec![
                arkhe_l10n::t_fmt_for(locale, "tui.gates.row.id", &[("id", &id_str)]),
                format!("{} {}", badge.symbol, g.name),
                g.detail.clone(),
                hash_cell,
            ])
            .style(match g.status {
                crate::data::ArkheStatus::Verified => Palette::base(),
                crate::data::ArkheStatus::Failed => {
                    ratatui::style::Style::default().fg(Palette::FAILED)
                }
                _ => Palette::muted(),
            })
        })
        .collect();

    let table = Table::new(
        rows,
        [
            ratatui::layout::Constraint::Length(10),
            ratatui::layout::Constraint::Length(24),
            ratatui::layout::Constraint::Min(20),
            ratatui::layout::Constraint::Length(20),
        ],
    )
    .header(
        Row::new(vec![
            arkhe_l10n::t_for(locale, "tui.gates.col.id"),
            arkhe_l10n::t_for(locale, "tui.gates.col.gate"),
            arkhe_l10n::t_for(locale, "tui.gates.col.detail"),
            arkhe_l10n::t_for(locale, "tui.gates.col.record_hash"),
        ])
        .style(Palette::dim()),
    )
    .block(block);

    frame.render_widget(table, area);
}
