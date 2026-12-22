use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Row, TableState};
use ratatui::Frame;

use crate::components::{badge_content, HashChip};
use crate::data::{ArkheStatus, GovernanceProposal};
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

/// Filtra propostas de governança por ID, título, estado canônico ou hash de evidência.
pub fn filter_proposals<'a>(
    proposals: &'a [GovernanceProposal],
    query: &str,
) -> Vec<&'a GovernanceProposal> {
    let needle = query.trim().to_lowercase();
    if needle.is_empty() {
        return proposals.iter().collect();
    }
    proposals
        .iter()
        .filter(|prop| {
            prop.id.to_lowercase().contains(&needle)
                || prop.title.to_lowercase().contains(&needle)
                || prop
                    .canonical_status()
                    .label()
                    .to_lowercase()
                    .contains(&needle)
                || prop
                    .evidence_hash
                    .as_deref()
                    .is_some_and(|h| h.to_lowercase().contains(&needle))
                || prop.evidence_summary.to_lowercase().contains(&needle)
        })
        .collect()
}

fn render_quorum_bar(signatures: u8, total: u8) -> String {
    let total_slots = usize::from(total.max(1));
    let filled = usize::from(signatures).min(total_slots);
    let empty = total_slots.saturating_sub(filled);
    format!(
        "[{}{}] {}/{}",
        "#".repeat(filled),
        ".".repeat(empty),
        signatures,
        total
    )
}

pub fn render(
    frame: &mut Frame<'_>,
    area: Rect,
    proposals: &[GovernanceProposal],
    table_state: &mut TableState,
) {
    render_with_filter(
        frame,
        area,
        proposals,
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
    proposals: &[GovernanceProposal],
    table_state: &mut TableState,
    filter_query: &str,
    filter_active: bool,
    locale: arkhe_l10n::Locale,
) {
    let block = Block::default()
        .title(l10n(
            locale,
            "tui.governance.title",
            " GOVERNANÇA — QUÓRUM 4/7 ",
            " GOVERNANCE — QUORUM 4/7 ",
        ))
        .borders(Borders::ALL)
        .border_style(Palette::border_hi())
        .style(Palette::base());

    let filtered = filter_proposals(proposals, filter_query);
    let show_filter_bar = filter_active || !filter_query.is_empty();

    let (summary_area, table_area) = if show_filter_bar && area.height > 5 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(1),
                Constraint::Length(1),
                Constraint::Min(3),
            ])
            .split(area);
        let cursor = if filter_active { "_" } else { "" };
        let filter_line = Line::from(vec![
            Span::styled(
                arkhe_l10n::t_for(locale, "tui.filter.prompt"),
                Palette::accent(),
            ),
            Span::raw(format!("{filter_query}{cursor}")),
            Span::styled(
                format!("  ({}/{})", filtered.len(), proposals.len()),
                Palette::dim(),
            ),
        ]);
        frame.render_widget(
            Paragraph::new(filter_line).style(Palette::base()),
            chunks[0],
        );
        (Some(chunks[1]), chunks[2])
    } else if area.height > 4 {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(3)])
            .split(area);
        (Some(chunks[0]), chunks[1])
    } else {
        (None, area)
    };

    if let Some(s_area) = summary_area {
        let met_count = proposals.iter().filter(|p| p.quorum_met()).count();
        let pending_count = proposals
            .iter()
            .filter(|p| p.canonical_status() == ArkheStatus::Pending)
            .count();
        let summary_line = Line::from(vec![
            Span::styled(
                l10n(
                    locale,
                    "tui.governance.quorum_header",
                    " Quórum ativo: 4/7 ",
                    " Active quorum: 4/7 ",
                ),
                Palette::accent(),
            ),
            Span::styled("· ", Palette::dim()),
            Span::raw(format!(
                "{}: {}  |  {}: {}",
                l10n(locale, "tui.governance.pending_label", "Abertas", "Open",),
                pending_count,
                l10n(
                    locale,
                    "tui.governance.met_label",
                    "Quórum atingido",
                    "Quorum met",
                ),
                met_count
            )),
        ]);
        frame.render_widget(Paragraph::new(summary_line).style(Palette::base()), s_area);
    }

    if proposals.is_empty() {
        let inner = block.inner(table_area);
        frame.render_widget(block, table_area);
        frame.render_widget(
            Paragraph::new(l10n(
                locale,
                "tui.governance.empty",
                "Nenhuma proposta de governança disponível neste endpoint.",
                "No governance proposals available on this endpoint.",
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
        .map(|prop| {
            let status = prop.canonical_status();
            let badge = badge_content(status);
            Row::new(vec![
                prop.id.clone(),
                prop.title.clone(),
                render_quorum_bar(prop.signatures, prop.total_signers),
                format!("{} {}", badge.symbol, badge.label),
            ])
            .style(Palette::base())
        })
        .collect();

    let header = Row::new(vec![
        l10n(locale, "tui.governance.col.id", "PROPOSTA", "PROPOSAL"),
        l10n(
            locale,
            "tui.governance.col.title",
            "DESCRIÇÃO",
            "DESCRIPTION",
        ),
        l10n(
            locale,
            "tui.governance.col.quorum",
            "QUÓRUM 4/7",
            "QUORUM 4/7",
        ),
        l10n(locale, "tui.governance.col.status", "ESTADO", "STATUS"),
    ])
    .style(Palette::dim());

    render_scrollable_table(
        frame,
        table_area,
        block,
        header,
        rows,
        [
            Constraint::Length(12),
            Constraint::Min(28),
            Constraint::Length(16),
            Constraint::Length(16),
        ],
        table_state,
    );
}

pub fn render_detail(
    frame: &mut Frame<'_>,
    area: Rect,
    proposal: &GovernanceProposal,
    scroll: u16,
) {
    render_detail_with_locale(frame, area, proposal, scroll, arkhe_l10n::Locale::active());
}

pub fn render_detail_with_locale(
    frame: &mut Frame<'_>,
    area: Rect,
    proposal: &GovernanceProposal,
    scroll: u16,
    locale: arkhe_l10n::Locale,
) {
    let status = proposal.canonical_status();
    let badge = badge_content(status);
    let evidence_hash = proposal
        .evidence_hash
        .as_deref()
        .filter(|h| !h.trim().is_empty())
        .map(|h| HashChip::full(h).render())
        .unwrap_or_else(|| {
            l10n(
                locale,
                "tui.governance.detail.no_evidence",
                "(sem hash de evidência)",
                "(no evidence hash)",
            )
            .to_string()
        });

    let lines = vec![
        Line::from(vec![
            Span::styled(
                l10n(locale, "tui.governance.detail.id", "proposta:  ", "proposal:  "),
                Palette::dim(),
            ),
            Span::styled(proposal.id.clone(), Palette::accent()),
        ]),
        Line::from(vec![
            Span::styled(
                l10n(locale, "tui.governance.detail.title_label", "título:    ", "title:     "),
                Palette::dim(),
            ),
            Span::raw(proposal.title.clone()),
        ]),
        Line::from(vec![
            Span::styled(
                l10n(locale, "tui.governance.detail.quorum", "quórum:    ", "quorum:    "),
                Palette::dim(),
            ),
            Span::raw(format!(
                "{} {}",
                render_quorum_bar(proposal.signatures, proposal.total_signers),
                proposal.quorum_label()
            )),
        ]),
        Line::from(vec![
            Span::styled(
                l10n(locale, "tui.governance.detail.status", "estado:    ", "status:    "),
                Palette::dim(),
            ),
            Span::styled(
                format!("{} {}", badge.symbol, badge.label),
                badge.style,
            ),
        ]),
        Line::from(vec![
            Span::styled(
                l10n(
                    locale,
                    "tui.governance.detail.evidence_hash",
                    "evidência: ",
                    "evidence:  ",
                ),
                Palette::dim(),
            ),
            Span::raw(evidence_hash),
        ]),
        Line::from(vec![
            Span::styled(
                l10n(
                    locale,
                    "tui.governance.detail.summary",
                    "resumo:    ",
                    "summary:   ",
                ),
                Palette::dim(),
            ),
            Span::raw(proposal.evidence_summary.clone()),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            l10n(
                locale,
                "tui.governance.detail.vote_hint",
                "Pressione [a] para assinar/aprovar proposta (com confirmação) ou [y] para copiar evidência.",
                "Press [a] to sign/approve proposal (with confirmation) or [y] to copy evidence.",
            ),
            Palette::dim(),
        )),
    ];

    render_wrapped_modal(
        frame,
        area,
        l10n(
            locale,
            "tui.governance.detail.title",
            " EVIDÊNCIA DE GOVERNANÇA ",
            " GOVERNANCE EVIDENCE ",
        ),
        lines,
        scroll,
    );
}
