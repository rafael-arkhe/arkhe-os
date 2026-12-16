use ratatui::style::Style;
use ratatui::text::{Line, Span};

use crate::data::{BudgetState, CostEstimate};
use crate::theme::Palette;

#[derive(Debug, Clone)]
pub struct CostPreviewContent {
    pub line: Line<'static>,
    pub exceeds: bool,
}

pub fn render_cost_preview(estimate: &CostEstimate) -> CostPreviewContent {
    render_cost_preview_for(estimate, arkhe_l10n::Locale::active())
}

pub fn render_cost_preview_for(
    estimate: &CostEstimate,
    locale: arkhe_l10n::Locale,
) -> CostPreviewContent {
    let cost = format!("{:.6}", estimate.estimated_cost);
    let available = format!("{:.2}", estimate.budget_available);

    let (symbol, symbol_colour, text, text_colour) = match estimate.budget_state {
        BudgetState::Configured => {
            let summary = arkhe_l10n::t_fmt_for(
                locale,
                "tui.cost_preview.summary",
                &[
                    ("cost", &cost),
                    ("unit", estimate.unit),
                    ("available", &available),
                ],
            );
            if estimate.exceeds {
                ("\u{2717}", Palette::FAILED, summary, Palette::FAILED)
            } else {
                ("\u{2713}", Palette::VERIFIED, summary, Palette::MUTED)
            }
        }
        BudgetState::Unconfigured => {
            let summary = arkhe_l10n::t_fmt_for(
                locale,
                "tui.cost_preview.unconfigured",
                &[("cost", &cost), ("unit", estimate.unit)],
            );
            ("\u{25CB}", Palette::MUTED, summary, Palette::MUTED)
        }
        BudgetState::Unavailable => {
            let summary = arkhe_l10n::t_fmt_for(
                locale,
                "tui.cost_preview.unavailable",
                &[("cost", &cost), ("unit", estimate.unit)],
            );
            ("\u{26A0}", Palette::PARTIAL, summary, Palette::PARTIAL)
        }
    };

    let line = Line::from(vec![
        Span::styled(symbol.to_string(), Style::default().fg(symbol_colour)),
        Span::raw(" "),
        Span::styled(text, Style::default().fg(text_colour)),
    ]);

    CostPreviewContent {
        line,
        exceeds: estimate.exceeds,
    }
}
