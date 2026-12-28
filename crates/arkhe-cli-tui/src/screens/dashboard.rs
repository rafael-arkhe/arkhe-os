use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Wrap};
use ratatui::Frame;

use crate::components::render_status_badge;
use crate::data::{
    BudgetStatus, ConnectionInfo, DataSourceMode, GlobalState, TelemetryCapabilities,
};
use crate::theme::Palette;

pub fn render(frame: &mut Frame<'_>, area: Rect, state: &GlobalState) {
    let conn = ConnectionInfo {
        mode: DataSourceMode::Live,
        endpoint: None,
        runtime_url: None,
        error: None,
        failure_kind: None,
    };
    render_with_context(frame, area, state, &conn, arkhe_l10n::Locale::active());
}

pub fn render_with_context(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &GlobalState,
    conn: &ConnectionInfo,
    locale: arkhe_l10n::Locale,
) {
    let caps = if conn.mode == DataSourceMode::Demo {
        TelemetryCapabilities::full()
    } else {
        TelemetryCapabilities::none()
    };
    render_with_capabilities(frame, area, state, conn, caps, locale);
}

pub fn render_with_capabilities(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &GlobalState,
    conn: &ConnectionInfo,
    caps: TelemetryCapabilities,
    locale: arkhe_l10n::Locale,
) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(7),
            Constraint::Length(6),
            Constraint::Min(0),
        ])
        .split(area);

    render_verdict(frame, chunks[0], state, locale);
    render_metrics(frame, chunks[1], state, caps, locale);
    if conn.is_auth_failure() {
        render_auth_failure_footer(frame, chunks[2], conn, locale);
    } else if conn.mode == DataSourceMode::Disconnected {
        render_disconnected_footer(frame, chunks[2], conn, locale);
    } else {
        render_footer(frame, chunks[2], state, locale);
    }
}

fn render_verdict(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &GlobalState,
    locale: arkhe_l10n::Locale,
) {
    let block = Block::default()
        .title(arkhe_l10n::t_for(locale, "tui.dashboard.title.verdict"))
        .borders(Borders::ALL)
        .border_style(Palette::border_hi())
        .style(Palette::base());

    let inner = block.inner(area);
    frame.render_widget(block, area);

    let mut lines = Vec::new();
    lines.push(Line::from(""));
    let mut verdict = Vec::new();
    verdict.push(Span::raw("  "));
    verdict.extend(render_status_badge(state.status).spans);
    lines.push(Line::from(verdict));
    lines.push(Line::from(""));
    lines.push(Line::from(vec![
        Span::styled(
            arkhe_l10n::t_for(locale, "tui.dashboard.label.anchor"),
            Palette::dim(),
        ),
        Span::styled(
            state.trust_anchor.clone().unwrap_or_else(|| {
                arkhe_l10n::t_for(locale, "tui.dashboard.value.missing_parens").into()
            }),
            if state.trust_anchor.is_some() {
                Palette::accent()
            } else {
                Style::default().fg(Palette::FAILED)
            },
        ),
    ]));
    let mut budget_spans = vec![Span::styled(
        arkhe_l10n::t_for(locale, "tui.dashboard.label.budget"),
        Palette::dim(),
    )];
    match state.budget {
        BudgetStatus::Available { used, total } => {
            budget_spans.push(Span::styled(
                format!("{} ", state.budget.symbol()),
                Style::default().fg(Palette::VERIFIED),
            ));
            budget_spans.push(Span::styled(
                format!("{used:.2} / {total:.2}"),
                Palette::base(),
            ));
        }
        BudgetStatus::Exceeded { used, total } => {
            budget_spans.push(Span::styled(
                format!("{} ", state.budget.symbol()),
                Style::default().fg(Palette::FAILED),
            ));
            budget_spans.push(Span::styled(
                format!("{used:.2} / {total:.2}"),
                Style::default().fg(Palette::FAILED),
            ));
        }
        BudgetStatus::Unavailable => {
            budget_spans.push(Span::styled(
                arkhe_l10n::t_for(locale, "tui.dashboard.value.unavailable"),
                Palette::muted(),
            ));
        }
    }
    lines.push(Line::from(budget_spans));

    frame.render_widget(Paragraph::new(lines), inner);
}

fn render_metrics(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &GlobalState,
    caps: TelemetryCapabilities,
    locale: arkhe_l10n::Locale,
) {
    let block = Block::default()
        .title(arkhe_l10n::t_for(locale, "tui.dashboard.title.metrics"))
        .borders(Borders::ALL)
        .border_style(Palette::border())
        .style(Palette::base());
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let up_str = state.components_up.to_string();
    let total_str = state.gates_total.to_string();
    let verified_str = state.gates_ok.to_string();

    let components_value = arkhe_l10n::t_fmt_for(
        locale,
        "tui.dashboard.value.components_up",
        &[("up", &up_str), ("total", &total_str)],
    );
    let gates_value = arkhe_l10n::t_fmt_for(
        locale,
        "tui.dashboard.value.gates_verified",
        &[("verified", &verified_str), ("total", &total_str)],
    );

    let invariants_span = if caps.invariants {
        Span::raw(format!(
            "{}/{}",
            state.invariants_ok, state.invariants_total
        ))
    } else {
        Span::styled(
            arkhe_l10n::t_for(locale, "tui.dashboard.value.unavailable"),
            Palette::muted(),
        )
    };

    let events_span = if caps.wormgraph {
        Span::raw(state.events_total.to_string())
    } else {
        Span::styled(
            arkhe_l10n::t_for(locale, "tui.dashboard.value.unavailable"),
            Palette::muted(),
        )
    };

    let lines = vec![
        Line::from(vec![
            Span::styled(
                arkhe_l10n::t_for(locale, "tui.dashboard.label.components"),
                Palette::muted(),
            ),
            Span::raw(components_value),
        ]),
        Line::from(vec![
            Span::styled(
                arkhe_l10n::t_for(locale, "tui.dashboard.label.gates"),
                Palette::muted(),
            ),
            Span::raw(gates_value),
        ]),
        Line::from(vec![
            Span::styled(
                arkhe_l10n::t_for(locale, "tui.dashboard.label.invariants"),
                Palette::muted(),
            ),
            invariants_span,
        ]),
        Line::from(vec![
            Span::styled(
                arkhe_l10n::t_for(locale, "tui.dashboard.label.events"),
                Palette::muted(),
            ),
            events_span,
        ]),
    ];

    frame.render_widget(Paragraph::new(lines), inner);
}

fn render_auth_failure_footer(
    frame: &mut Frame<'_>,
    area: Rect,
    conn: &ConnectionInfo,
    locale: arkhe_l10n::Locale,
) {
    let border_color = match conn.mode {
        DataSourceMode::AuthMisconfigured => Palette::FAILED,
        _ => Palette::PARTIAL,
    };
    let block = Block::default()
        .title(arkhe_l10n::t_for(locale, "tui.dashboard.auth.title"))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(border_color))
        .style(Palette::base());
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let endpoint = conn.endpoint.as_deref().unwrap_or("http://127.0.0.1:8080");
    let reason = conn.error.as_deref().unwrap_or("HTTP 401");
    let hint_key = match conn.mode {
        DataSourceMode::AuthMisconfigured => "tui.dashboard.auth.hint_server_misconfigured",
        _ => "tui.dashboard.auth.hint_token",
    };

    let lines = vec![
        Line::from(vec![
            Span::styled(
                arkhe_l10n::t_for(locale, "tui.dashboard.disconnected.endpoint"),
                Palette::muted(),
            ),
            Span::styled(endpoint.to_string(), Palette::accent()),
        ]),
        Line::from(vec![
            Span::styled(
                arkhe_l10n::t_for(locale, "tui.dashboard.disconnected.reason"),
                Palette::muted(),
            ),
            Span::styled(reason.to_string(), Style::default().fg(border_color)),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            arkhe_l10n::t_for(locale, hint_key),
            Palette::base(),
        )),
        Line::from(Span::styled(
            arkhe_l10n::t_for(locale, "tui.dashboard.auth.hint_retry"),
            Style::default().fg(Palette::PARTIAL),
        )),
        Line::from(Span::styled(
            arkhe_l10n::t_for(locale, "tui.dashboard.disconnected.hint_demo"),
            Palette::muted(),
        )),
    ];

    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

fn render_disconnected_footer(
    frame: &mut Frame<'_>,
    area: Rect,
    conn: &ConnectionInfo,
    locale: arkhe_l10n::Locale,
) {
    let block = Block::default()
        .title(arkhe_l10n::t_for(
            locale,
            "tui.dashboard.disconnected.title",
        ))
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Palette::FAILED))
        .style(Palette::base());
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let endpoint = conn
        .endpoint
        .as_deref()
        .unwrap_or(crate::runtime::DEFAULT_ENDPOINT);
    let reason = conn.error.as_deref().unwrap_or("unreachable");

    let lines = vec![
        Line::from(vec![
            Span::styled(
                arkhe_l10n::t_for(locale, "tui.dashboard.disconnected.endpoint"),
                Palette::muted(),
            ),
            Span::styled(endpoint.to_string(), Palette::accent()),
        ]),
        Line::from(vec![
            Span::styled(
                arkhe_l10n::t_for(locale, "tui.dashboard.disconnected.reason"),
                Palette::muted(),
            ),
            Span::styled(reason.to_string(), Style::default().fg(Palette::FAILED)),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            arkhe_l10n::t_for(locale, "tui.dashboard.disconnected.hint_start"),
            Palette::base(),
        )),
        Line::from(Span::styled(
            arkhe_l10n::t_for(locale, "tui.dashboard.disconnected.hint_demo"),
            Style::default().fg(Palette::PARTIAL),
        )),
    ];

    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), inner);
}

fn render_footer(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &GlobalState,
    locale: arkhe_l10n::Locale,
) {
    let block = Block::default()
        .title(arkhe_l10n::t_for(locale, "tui.dashboard.title.state"))
        .borders(Borders::ALL)
        .border_style(Palette::border())
        .style(Palette::base());
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let anchor_present = state.trust_anchor.is_some();
    let mut lines = vec![
        Line::from(vec![
            Span::styled(
                arkhe_l10n::t_for(locale, "tui.dashboard.label.trust_anchor"),
                Palette::muted(),
            ),
            if anchor_present {
                Span::styled(
                    arkhe_l10n::t_for(locale, "tui.dashboard.value.configured"),
                    Style::default().fg(Palette::VERIFIED),
                )
            } else {
                Span::styled(
                    arkhe_l10n::t_for(locale, "tui.dashboard.value.missing"),
                    Style::default().fg(Palette::FAILED),
                )
            },
        ]),
        Line::from(vec![
            Span::styled(
                arkhe_l10n::t_for(locale, "tui.dashboard.label.budget_state"),
                Palette::muted(),
            ),
            match state.budget {
                BudgetStatus::Available { .. } => Span::styled(
                    arkhe_l10n::t_for(locale, "tui.dashboard.value.ok"),
                    Style::default().fg(Palette::VERIFIED),
                ),
                BudgetStatus::Exceeded { .. } => Span::styled(
                    arkhe_l10n::t_for(locale, "tui.dashboard.value.exceeded"),
                    Style::default().fg(Palette::FAILED),
                ),
                BudgetStatus::Unavailable => Span::styled(
                    arkhe_l10n::t_for(locale, "tui.dashboard.value.unavailable"),
                    Palette::muted(),
                ),
            },
        ]),
    ];
    if state.status == crate::data::ArkheStatus::Degraded {
        lines.push(Line::from(Span::styled(
            "\u{25BC} DEGRADED: componente(s) em operação degradada — verifique os gates e módulos ACAL",
            Style::default().fg(Palette::FAILED),
        )));
    }

    if let Some(acal) = &state.acal {
        let tau = acal.canonical_tau();
        let tau_style = match tau {
            "CONFIRMADO" => Style::default().fg(Palette::VERIFIED),
            "DERIVADO" => Palette::accent(),
            "NÃO ENCONTRADO" => Style::default().fg(Palette::FAILED),
            _ => Style::default().fg(Palette::PARTIAL),
        };
        lines.push(Line::from(vec![
            Span::styled(
                arkhe_l10n::t_for(locale, "tui.dashboard.label.acal_tau"),
                Palette::muted(),
            ),
            Span::styled(format!("τ: {tau}"), tau_style),
        ]));
        if acal.is_degraded() {
            let modules = acal.degraded_modules().join(", ");
            let banner = arkhe_l10n::t_fmt_for(
                locale,
                "tui.dashboard.acal_degraded_banner",
                &[("modules", &modules)],
            );
            lines.push(Line::from(Span::styled(
                banner,
                Style::default().fg(Palette::PARTIAL),
            )));
        }
    }

    let usf_summary = arkhe_usf::usf_p7_status_summary();
    lines.push(Line::from(vec![
        Span::styled("USF P7 Studio: ", Palette::muted()),
        Span::styled(
            format!(
                "{}/{} labs · AC {}/{} · {} · {} · [8]/u → S8",
                usf_summary.implemented_labs,
                usf_summary.total_labs,
                usf_summary.ac_gates_passed,
                usf_summary.ac_gates_total,
                usf_summary.freeze_gate_label,
                usf_summary.policy_authority
            ),
            Palette::accent(),
        ),
    ]));

    frame.render_widget(Paragraph::new(lines), inner);
}
