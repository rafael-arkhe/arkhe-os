use ratatui::style::Style;
use ratatui::text::{Line, Span};

use crate::data::{CostEstimate, CostVerdict};
use crate::theme::Palette;

#[derive(Debug, Clone)]
pub struct CostPreviewContent {
    pub line: Line<'static>,
    pub verdict: CostVerdict,
}

pub fn render_cost_preview(estimate: &CostEstimate) -> CostPreviewContent {
    render_cost_preview_with_locale(estimate, arkhe_l10n::Locale::active())
}

pub fn render_cost_preview_with_locale(
    estimate: &CostEstimate,
    locale: arkhe_l10n::Locale,
) -> CostPreviewContent {
    let cost = format!("{:.6}", estimate.estimated_cost);
    let available = format!("{:.2}", estimate.budget_available);
    let symbol = estimate.verdict.symbol();

    let (symbol_colour, text_colour, text) = match estimate.verdict {
        CostVerdict::WithinBudget => (
            Palette::VERIFIED,
            Palette::MUTED,
            arkhe_l10n::t_fmt_for(
                locale,
                "tui.cost_preview.summary",
                &[
                    ("cost", &cost),
                    ("unit", estimate.unit),
                    ("available", &available),
                ],
            ),
        ),
        CostVerdict::ExceedsBudget => (
            Palette::FAILED,
            Palette::FAILED,
            arkhe_l10n::t_fmt_for(
                locale,
                "tui.cost_preview.exceeded",
                &[
                    ("cost", &cost),
                    ("unit", estimate.unit),
                    ("available", &available),
                ],
            ),
        ),
        CostVerdict::BudgetUnavailable => (
            Palette::MUTED,
            Palette::MUTED,
            arkhe_l10n::t_fmt_for(
                locale,
                "tui.cost_preview.unavailable",
                &[("cost", &cost), ("unit", estimate.unit)],
            ),
        ),
        CostVerdict::Blocked => (
            Palette::FAILED,
            Palette::FAILED,
            arkhe_l10n::t_fmt_for(
                locale,
                "tui.cost_preview.blocked",
                &[("cost", &cost), ("unit", estimate.unit)],
            ),
        ),
    };

    let line = Line::from(vec![
        Span::styled(symbol.to_string(), Style::default().fg(symbol_colour)),
        Span::raw(" "),
        Span::styled(text, Style::default().fg(text_colour)),
    ]);

    CostPreviewContent {
        line,
        verdict: estimate.verdict,
    }
}
