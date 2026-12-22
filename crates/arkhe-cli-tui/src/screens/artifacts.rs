use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Row, TableState};
use ratatui::Frame;

use crate::components::{badge_content, HashChip};
use crate::data::{format_size_bytes, ArkheStatus, ArtifactItem};
use crate::interaction::{render_scrollable_table, render_wrapped_modal};
use crate::theme::Palette;

fn l10n(
    locale: arkhe_l10n::Locale,
    key: &'static str,
    pt_br: &'static str,
    en_us: &'static str,
) -> &'static str {
    if arkhe_l10n::contains_key(key) {
        arkhe_l10n::t_for(locale, key)
    } else {
        match locale {
            arkhe_l10n::Locale::EnUs => en_us,
            _ => pt_br,
        }
    }
}

/// Filtra artefatos por nome, tipo, hash ou estado canônico de 6 valores.
pub fn filter_artifacts<'a>(artifacts: &'a [ArtifactItem], query: &str) -> Vec<&'a ArtifactItem> {
    let needle = query.trim().to_lowercase();
    if needle.is_empty() {
        return artifacts.iter().collect();
    }
    artifacts
        .iter()
        .filter(|art| {
            art.id.to_lowercase().contains(&needle)
                || art.name.to_lowercase().contains(&needle)
                || art.kind.code().to_lowercase().contains(&needle)
                || art
                    .canonical_status()
                    .label()
                    .to_lowercase()
                    .contains(&needle)
                || art
                    .hash
                    .as_deref()
                    .is_some_and(|h| h.to_lowercase().contains(&needle))
                || art.detail.to_lowercase().contains(&needle)
        })
        .collect()
}

pub fn render(
    frame: &mut Frame<'_>,
    area: Rect,
    artifacts: &[ArtifactItem],
    table_state: &mut TableState,
) {
    render_with_filter(
        frame,
        area,
        artifacts,
        table_state,
        "",
        false,
        arkhe_l10n::Locale::active(),
    );
}

#[allow(clippy::too_many_arguments)]
pub fn render_with_filter(
    frame: &mut Frame<'_>,
    area: Rect,
    artifacts: &[ArtifactItem],
    table_state: &mut TableState,
    filter_query: &str,
    filter_active: bool,
    locale: arkhe_l10n::Locale,
) {
    let block = Block::default()
        .title(l10n(
            locale,
            "tui.artifacts.title",
            " ARTEFATOS ",
            " ARTIFACTS ",
        ))
        .borders(Borders::ALL)
        .border_style(Palette::border_hi())
        .style(Palette::base());

    let filtered = filter_artifacts(artifacts, filter_query);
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
                format!("  ({}/{})", filtered.len(), artifacts.len()),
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

    if artifacts.is_empty() {
        let inner = block.inner(table_area);
        frame.render_widget(block, table_area);
        frame.render_widget(
            Paragraph::new(l10n(
                locale,
                "tui.artifacts.empty",
                "Nenhum artefato registrado neste endpoint.",
                "No artifacts registered on this endpoint.",
            ))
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
        .map(|art| {
            let status: ArkheStatus = art.canonical_status();
            let badge = badge_content(status);
            let hash_cell = art
                .hash
                .as_deref()
                .filter(|h| !h.trim().is_empty())
                .map(|h| HashChip::truncated(h).render())
                .unwrap_or_else(|| "-".to_string());
            Row::new(vec![
                art.name.clone(),
                art.kind.label_for(locale).to_string(),
                format_size_bytes(art.size_bytes),
                format!("{} {}", badge.symbol, badge.label),
                hash_cell,
            ])
            .style(Palette::base())
        })
        .collect();

    let header = Row::new(vec![
        l10n(locale, "tui.artifacts.col.name", "NOME", "NAME"),
        l10n(locale, "tui.artifacts.col.kind", "TIPO", "TYPE"),
        l10n(locale, "tui.artifacts.col.size", "TAMANHO", "SIZE"),
        l10n(locale, "tui.artifacts.col.status", "ESTADO", "STATUS"),
        l10n(locale, "tui.artifacts.col.hash", "HASH", "HASH"),
    ])
    .style(Palette::dim());

    render_scrollable_table(
        frame,
        table_area,
        block,
        header,
        rows,
        [
            Constraint::Min(24),
            Constraint::Length(12),
            Constraint::Length(10),
            Constraint::Length(16),
            Constraint::Length(18),
        ],
        table_state,
    );
}

pub fn render_detail(frame: &mut Frame<'_>, area: Rect, artifact: &ArtifactItem, scroll: u16) {
    render_detail_with_locale(frame, area, artifact, scroll, arkhe_l10n::Locale::active());
}

pub fn render_detail_with_locale(
    frame: &mut Frame<'_>,
    area: Rect,
    artifact: &ArtifactItem,
    scroll: u16,
    locale: arkhe_l10n::Locale,
) {
    let status = artifact.canonical_status();
    let badge = badge_content(status);
    let full_hash = artifact
        .hash
        .as_deref()
        .filter(|h| !h.trim().is_empty())
        .map(|h| HashChip::full(h).render())
        .unwrap_or_else(|| {
            l10n(
                locale,
                "tui.artifacts.detail.no_hash",
                "(sem hash criptográfico)",
                "(no cryptographic hash)",
            )
            .to_string()
        });

    let lines = vec![
        Line::from(vec![
            Span::styled(
                l10n(
                    locale,
                    "tui.artifacts.detail.name",
                    "artefato: ",
                    "artifact: ",
                ),
                Palette::dim(),
            ),
            Span::styled(artifact.name.clone(), Palette::accent()),
        ]),
        Line::from(vec![
            Span::styled(
                l10n(
                    locale,
                    "tui.artifacts.detail.kind",
                    "tipo:     ",
                    "type:     ",
                ),
                Palette::dim(),
            ),
            Span::raw(format!(
                "{} ({})",
                artifact.kind.label_for(locale),
                artifact.kind.code()
            )),
        ]),
        Line::from(vec![
            Span::styled(
                l10n(
                    locale,
                    "tui.artifacts.detail.size",
                    "tamanho:  ",
                    "size:     ",
                ),
                Palette::dim(),
            ),
            Span::raw(format!(
                "{} ({} bytes)",
                format_size_bytes(artifact.size_bytes),
                artifact.size_bytes
            )),
        ]),
        Line::from(vec![
            Span::styled(
                l10n(
                    locale,
                    "tui.artifacts.detail.status",
                    "estado:   ",
                    "status:   ",
                ),
                Palette::dim(),
            ),
            Span::styled(format!("{} {}", badge.symbol, badge.label), badge.style),
        ]),
        Line::from(vec![
            Span::styled(
                l10n(
                    locale,
                    "tui.artifacts.detail.hash",
                    "hash:     ",
                    "hash:     ",
                ),
                Palette::dim(),
            ),
            Span::raw(full_hash),
        ]),
        Line::from(vec![
            Span::styled(
                l10n(
                    locale,
                    "tui.artifacts.detail.detail",
                    "detalhe:  ",
                    "detail:   ",
                ),
                Palette::dim(),
            ),
            Span::raw(artifact.detail.clone()),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            l10n(
                locale,
                "tui.artifacts.detail.reverify_hint",
                "Pressione [v] para re-verificar este artefato ou [y] para copiar o hash.",
                "Press [v] to re-verify this artifact or [y] to copy the hash.",
            ),
            Palette::dim(),
        )),
    ];

    render_wrapped_modal(
        frame,
        area,
        l10n(
            locale,
            "tui.artifacts.detail.title",
            " DETALHE DO ARTEFATO ",
            " ARTIFACT DETAIL ",
        ),
        lines,
        scroll,
    );
}
