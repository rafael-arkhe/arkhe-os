use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Tabs};
use ratatui::Frame;

use crate::app::{App, PendingConfirmModal, Screen};
use crate::data::{ArkheStatus, ConnectionInfo, DataSource, DataSourceMode, TelemetryCapabilities};
use crate::interaction::{format_status_hints, UiKeyContext};
use crate::screens;
use crate::theme::Palette;

pub fn draw(
    frame: &mut Frame<'_>,
    app: &mut App,
    infer_state: &screens::InferState,
    data: &dyn DataSource,
) {
    draw_with_locale(frame, app, infer_state, data, arkhe_l10n::Locale::active());
}

pub fn draw_with_locale(
    frame: &mut Frame<'_>,
    app: &mut App,
    infer_state: &screens::InferState,
    data: &dyn DataSource,
    locale: arkhe_l10n::Locale,
) {
    let size = frame.area();
    let conn = data.connection_info();
    let caps = data.capabilities();
    let has_banner = matches!(
        conn.mode,
        DataSourceMode::Demo
            | DataSourceMode::Disconnected
            | DataSourceMode::Unauthorized
            | DataSourceMode::AuthMisconfigured
    );

    if has_banner {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(1),
                Constraint::Length(3),
                Constraint::Min(10),
                Constraint::Length(1),
            ])
            .split(size);

        render_mode_banner(frame, chunks[0], &conn, locale);
        render_tabs(frame, chunks[1], app.screen, caps, locale);
        render_screen(
            frame,
            chunks[2],
            app,
            infer_state,
            data,
            &conn,
            caps,
            locale,
        );
        render_status_bar(
            frame,
            chunks[3],
            app,
            infer_state,
            data,
            &conn,
            caps,
            locale,
        );
    } else {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Min(10),
                Constraint::Length(1),
            ])
            .split(size);

        render_tabs(frame, chunks[0], app.screen, caps, locale);
        render_screen(
            frame,
            chunks[1],
            app,
            infer_state,
            data,
            &conn,
            caps,
            locale,
        );
        render_status_bar(
            frame,
            chunks[2],
            app,
            infer_state,
            data,
            &conn,
            caps,
            locale,
        );
    }

    if app.show_help {
        render_help_modal(frame, size, locale);
    }

    if let Some(pending_confirm) = app.pending_confirm.as_ref() {
        render_confirm_modal(frame, size, pending_confirm, locale);
    }
}

fn render_mode_banner(
    frame: &mut Frame<'_>,
    area: Rect,
    conn: &ConnectionInfo,
    locale: arkhe_l10n::Locale,
) {
    let (symbol, text, color) = match conn.mode {
        DataSourceMode::Demo => (
            ArkheStatus::Partial.symbol(),
            arkhe_l10n::t_for(locale, "tui.banner.demo"),
            Palette::PARTIAL,
        ),
        DataSourceMode::Disconnected => (
            ArkheStatus::Failed.symbol(),
            arkhe_l10n::t_for(locale, "tui.banner.disconnected"),
            Palette::FAILED,
        ),
        DataSourceMode::Unauthorized => (
            ArkheStatus::Blocked.symbol(),
            arkhe_l10n::t_for(locale, "tui.banner.auth_required"),
            Palette::PARTIAL,
        ),
        DataSourceMode::AuthMisconfigured => (
            ArkheStatus::Blocked.symbol(),
            arkhe_l10n::t_for(locale, "tui.banner.auth_misconfigured"),
            Palette::FAILED,
        ),
        DataSourceMode::Live => return,
    };

    let style = Style::default()
        .fg(color)
        .bg(Palette::SURFACE)
        .add_modifier(Modifier::BOLD);
    let line = Line::from(vec![
        Span::styled(format!(" {symbol} "), style),
        Span::styled(text, style),
    ]);
    frame.render_widget(Paragraph::new(line).style(style), area);
}

fn render_tabs(
    frame: &mut Frame<'_>,
    area: Rect,
    current: Screen,
    caps: TelemetryCapabilities,
    locale: arkhe_l10n::Locale,
) {
    let titles: Vec<Line> = Screen::ALL
        .iter()
        .map(|s| {
            let supported = match s {
                Screen::WormGraph => caps.wormgraph,
                Screen::Invariants => caps.invariants,
                _ => true,
            };
            if supported {
                Line::from(format!("[{}] {}", s.index() + 1, s.title_for(locale)))
            } else {
                Line::from(Span::styled(
                    format!("[{}] {} \u{25CB}", s.index() + 1, s.title_for(locale)),
                    Palette::dim(),
                ))
            }
        })
        .collect();
    let tabs = Tabs::new(titles)
        .select(current.index())
        .style(Palette::muted())
        .highlight_style(Palette::accent())
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Palette::border_hi())
                .style(Palette::base()),
        );
    frame.render_widget(tabs, area);
}

#[allow(clippy::too_many_arguments)]
fn render_screen(
    frame: &mut Frame<'_>,
    area: Rect,
    app: &mut App,
    infer_state: &screens::InferState,
    data: &dyn DataSource,
    conn: &ConnectionInfo,
    caps: TelemetryCapabilities,
    locale: arkhe_l10n::Locale,
) {
    match app.screen {
        Screen::Dashboard => {
            screens::dashboard::render_with_capabilities(
                frame,
                area,
                &data.global_state(),
                conn,
                caps,
                locale,
            );
        }
        Screen::Gates => {
            screens::gates::render_with_locale(frame, area, &data.gates(), locale);
        }
        Screen::WormGraph => {
            let events = data.worm_events(app.wormgraph_limit);
            let filtered = screens::wormgraph::filter_events(&events, &app.filter_query);
            if app.show_detail && caps.wormgraph {
                let detail_area = centered_rect(70, 50, area);
                let dim = Block::default().style(Style::default().bg(Palette::BG));
                frame.render_widget(dim, area);
                if !filtered.is_empty() {
                    let idx = app.wormgraph_selected.min(filtered.len() - 1);
                    screens::wormgraph::render_detail_with_locale(
                        frame,
                        detail_area,
                        filtered[idx],
                        app.detail_scroll,
                        locale,
                    );
                }
            } else {
                app.wormgraph_table_state.select(
                    (!filtered.is_empty()).then(|| app.wormgraph_selected.min(filtered.len() - 1)),
                );
                screens::wormgraph::render_with_connection(
                    frame,
                    area,
                    &events,
                    &mut app.wormgraph_table_state,
                    caps.wormgraph,
                    &app.filter_query,
                    app.filter_active,
                    Some(conn),
                    locale,
                );
            }
        }
        Screen::Invariants => {
            let invariants = data.invariants();
            let filtered = screens::invariants::filter_invariants(&invariants, &app.filter_query);
            if app.show_detail && caps.invariants {
                let detail_area = centered_rect(70, 30, area);
                let dim = Block::default().style(Style::default().bg(Palette::BG));
                frame.render_widget(dim, area);
                if !filtered.is_empty() {
                    let idx = app.invariants_selected.min(filtered.len() - 1);
                    screens::invariants::render_detail_with_locale(
                        frame,
                        detail_area,
                        filtered[idx],
                        app.detail_scroll,
                        locale,
                    );
                }
            } else {
                app.invariants_table_state.select(
                    (!filtered.is_empty()).then(|| app.invariants_selected.min(filtered.len() - 1)),
                );
                screens::invariants::render_with_connection(
                    frame,
                    area,
                    &invariants,
                    &mut app.invariants_table_state,
                    caps.invariants,
                    &app.filter_query,
                    app.filter_active,
                    Some(conn),
                    locale,
                );
            }
        }
        Screen::Infer => {
            if app.show_detail
                && matches!(
                    infer_state.phase,
                    screens::InferPhase::Done | screens::InferPhase::Failed
                )
            {
                screens::infer::render_output_modal_with_context(
                    frame,
                    area,
                    infer_state,
                    conn,
                    app.detail_scroll,
                    locale,
                );
            } else {
                screens::infer::render_with_context(frame, area, infer_state, conn, locale);
            }
        }
        Screen::Artifacts => {
            let artifacts = data.artifacts();
            let filtered = screens::artifacts::filter_artifacts(&artifacts, &app.filter_query);
            if app.show_detail {
                let detail_area = centered_rect(72, 52, area);
                let dim = Block::default().style(Style::default().bg(Palette::BG));
                frame.render_widget(dim, area);
                if !filtered.is_empty() {
                    let idx = app.artifacts_selected.min(filtered.len() - 1);
                    screens::artifacts::render_detail_with_locale(
                        frame,
                        detail_area,
                        filtered[idx],
                        app.detail_scroll,
                        locale,
                    );
                }
            } else {
                app.artifacts_table_state.select(
                    (!filtered.is_empty()).then(|| app.artifacts_selected.min(filtered.len() - 1)),
                );
                screens::artifacts::render_with_filter(
                    frame,
                    area,
                    &artifacts,
                    &mut app.artifacts_table_state,
                    &app.filter_query,
                    app.filter_active,
                    locale,
                );
            }
        }
        Screen::Governance => {
            let proposals = data.governance_proposals();
            let filtered = screens::governance::filter_proposals(&proposals, &app.filter_query);
            if app.show_detail {
                let detail_area = centered_rect(72, 52, area);
                let dim = Block::default().style(Style::default().bg(Palette::BG));
                frame.render_widget(dim, area);
                if !filtered.is_empty() {
                    let idx = app.governance_selected.min(filtered.len() - 1);
                    screens::governance::render_detail_with_locale(
                        frame,
                        detail_area,
                        filtered[idx],
                        app.detail_scroll,
                        locale,
                    );
                }
            } else {
                app.governance_table_state.select(
                    (!filtered.is_empty()).then(|| app.governance_selected.min(filtered.len() - 1)),
                );
                screens::governance::render_with_filter(
                    frame,
                    area,
                    &proposals,
                    &mut app.governance_table_state,
                    &app.filter_query,
                    app.filter_active,
                    locale,
                );
            }
        }
        Screen::UsfStudio => {
            if app.usf.agi.command_palette_open {
                let palette_area = centered_rect(82, 72, area);
                let dim = Block::default().style(Style::default().bg(Palette::BG));
                frame.render_widget(dim, area);
                screens::usf_agi::render_command_palette(
                    frame,
                    palette_area,
                    &app.usf.agi,
                    &app.usf.telemetry_evaluation,
                );
            } else if app.show_detail {
                let detail_area = centered_rect(78, 68, area);
                let dim = Block::default().style(Style::default().bg(Palette::BG));
                frame.render_widget(dim, area);
                screens::usf::render_detail(
                    frame,
                    detail_area,
                    &app.usf,
                    &app.filter_query,
                    app.detail_scroll,
                    locale,
                );
            } else {
                screens::usf::render(
                    frame,
                    area,
                    &app.usf,
                    &mut app.usf_table_state,
                    &app.filter_query,
                    app.filter_active,
                    locale,
                );
            }
        }
    }
}

pub fn status_bar_hints(screen: Screen) -> String {
    status_bar_hints_for(screen, arkhe_l10n::Locale::active())
}

pub fn status_bar_hints_for(screen: Screen, locale: arkhe_l10n::Locale) -> String {
    let ctx = UiKeyContext {
        screen,
        show_detail: false,
        show_help: false,
        confirm_modal_active: false,
        capabilities: TelemetryCapabilities::full(),
        infer_phase: screens::InferPhase::Editing,
        infer_can_execute: false,
        auth_failure: false,
    };
    format_status_hints(ctx, locale)
}

pub fn status_bar_hints_for_context(
    app: &App,
    caps: TelemetryCapabilities,
    infer_state: &screens::InferState,
    locale: arkhe_l10n::Locale,
) -> String {
    let ctx = UiKeyContext::from_app(app, caps, infer_state.phase, infer_state.can_confirm());
    format_status_hints(ctx, locale)
}

#[allow(clippy::too_many_arguments)]
fn render_status_bar(
    frame: &mut Frame<'_>,
    area: Rect,
    app: &App,
    infer_state: &screens::InferState,
    data: &dyn DataSource,
    conn: &ConnectionInfo,
    caps: TelemetryCapabilities,
    locale: arkhe_l10n::Locale,
) {
    let state = data.global_state();
    let hints = format_status_hints(
        UiKeyContext::from_app(app, caps, infer_state.phase, infer_state.can_confirm())
            .with_auth_failure(conn.is_auth_failure()),
        locale,
    );
    let anchor_ok = state.trust_anchor.is_some();
    let anchor_marker = if anchor_ok { "\u{2713}" } else { "\u{2717}" };
    let anchor_colour = if anchor_ok {
        Palette::VERIFIED
    } else {
        Palette::FAILED
    };

    let (mode_symbol, mode_label, mode_colour) = match conn.mode {
        DataSourceMode::Live => (
            "\u{25CF}",
            arkhe_l10n::t_for(locale, "tui.status.mode.live"),
            Palette::VERIFIED,
        ),
        DataSourceMode::Disconnected => (
            "\u{2717}",
            arkhe_l10n::t_for(locale, "tui.status.mode.disconnected"),
            Palette::FAILED,
        ),
        DataSourceMode::Unauthorized => (
            "\u{1F512}",
            arkhe_l10n::t_for(locale, "tui.status.mode.unauthorized"),
            Palette::PARTIAL,
        ),
        DataSourceMode::AuthMisconfigured => (
            "\u{1F512}",
            arkhe_l10n::t_for(locale, "tui.status.mode.auth_misconfigured"),
            Palette::FAILED,
        ),
        DataSourceMode::Demo => (
            "\u{26A0}",
            arkhe_l10n::t_for(locale, "tui.status.mode.demo"),
            Palette::PARTIAL,
        ),
    };

    let mut spans = vec![
        Span::styled(
            format!("{mode_symbol} {mode_label} "),
            Style::default().fg(mode_colour),
        ),
        Span::styled(
            anchor_marker.to_string(),
            Style::default().fg(anchor_colour),
        ),
        Span::raw(arkhe_l10n::t_for(locale, "tui.status.anchor_label")),
    ];

    if let Some(notice) = app.notice_text() {
        spans.push(Span::styled(notice, Palette::accent()));
        if app.screen == Screen::Infer {
            spans.push(Span::styled(
                arkhe_l10n::t_for(locale, "tui.status.ctrl_c_quit"),
                Palette::dim(),
            ));
        }
        spans.push(Span::styled(" · ", Palette::dim()));
        spans.push(Span::styled(hints, Palette::dim()));
    } else {
        spans.push(Span::styled(hints, Palette::dim()));
        if app.screen == Screen::Infer {
            spans.push(Span::styled(
                arkhe_l10n::t_for(locale, "tui.status.ctrl_c_quit"),
                Palette::dim(),
            ));
        }
    }

    frame.render_widget(
        Paragraph::new(Line::from(spans)).style(Palette::base()),
        area,
    );
}

fn render_help_modal(frame: &mut Frame<'_>, area: Rect, locale: arkhe_l10n::Locale) {
    let modal_area = centered_rect(78, 74, area);
    frame.render_widget(Clear, modal_area);
    let block = Block::default()
        .title(arkhe_l10n::t_for(locale, "tui.help.title"))
        .borders(Borders::ALL)
        .border_style(Palette::border_hi())
        .style(Palette::surface());
    let inner = block.inner(modal_area);
    frame.render_widget(block, modal_area);

    let screens_summary = Screen::ALL
        .iter()
        .map(|s| format!("[{}] {}", s.index() + 1, s.title_for(locale)))
        .collect::<Vec<_>>()
        .join("  ");
    let screens_label = match locale {
        arkhe_l10n::Locale::EnUs => "  Screens (1-8): ",
        _ => "  Telas (1-8):   ",
    };
    let nav_line = match locale {
        arkhe_l10n::Locale::EnUs => "  Tab / Shift+Tab / 1-8   Switch between all 8 screens",
        _ => "  Tab / Shift+Tab / 1-8   Navegar entre as 8 telas",
    };
    let artifact_action_line = match locale {
        arkhe_l10n::Locale::EnUs => {
            "  v                       Re-verify selected artifact (Artifacts)"
        }
        _ => "  v                       Re-verificar artefato selecionado (Artefatos)",
    };
    let gov_action_line = match locale {
        arkhe_l10n::Locale::EnUs => {
            "  a                       Sign/approve proposal with confirmation (Governance)"
        }
        _ => "  a                       Assinar/aprovar proposta com confirmação (Governança)",
    };
    let usf_action_line = match locale {
        arkhe_l10n::Locale::EnUs => {
            "  [/] h/l · a/u · t/z/p   USF P7 Studio: 9 USF views, 4 AGI views, modals & JCS export"
        }
        _ => "  [/] h/l · a/u · t/z/p   USF P7 Studio: 9 sub-visões USF, 4 sub-telas AGI, modais e JCS",
    };

    let lines = vec![
        Line::from(vec![
            Span::styled(screens_label, Palette::accent()),
            Span::raw(screens_summary),
        ]),
        Line::from(""),
        Line::from(nav_line),
        Line::from(arkhe_l10n::t_for(locale, "tui.help.line.scroll")),
        Line::from(arkhe_l10n::t_for(locale, "tui.help.line.detail")),
        Line::from(arkhe_l10n::t_for(locale, "tui.help.line.filter")),
        Line::from(artifact_action_line),
        Line::from(gov_action_line),
        Line::from(usf_action_line),
        Line::from(arkhe_l10n::t_for(locale, "tui.help.line.copy")),
        Line::from(arkhe_l10n::t_for(locale, "tui.help.line.snapshot")),
        Line::from(arkhe_l10n::t_for(locale, "tui.help.line.refresh")),
        Line::from(arkhe_l10n::t_for(locale, "tui.help.line.help")),
        Line::from(arkhe_l10n::t_for(locale, "tui.help.line.close")),
    ];
    frame.render_widget(Paragraph::new(lines).style(Palette::surface()), inner);
}

fn render_confirm_modal(
    frame: &mut Frame<'_>,
    area: Rect,
    pending: &PendingConfirmModal,
    locale: arkhe_l10n::Locale,
) {
    let modal_area = centered_rect(68, 34, area);
    frame.render_widget(Clear, modal_area);
    let title = match locale {
        arkhe_l10n::Locale::EnUs => " CONFIRM CRITICAL ACTION ",
        _ => " CONFIRMAR AÇÃO CRÍTICA ",
    };
    let block = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Palette::PARTIAL))
        .style(Palette::surface());
    let inner = block.inner(modal_area);
    frame.render_widget(block, modal_area);

    let (headline, detail) = match (pending, locale) {
        (PendingConfirmModal::ExportSnapshot, arkhe_l10n::Locale::EnUs) => (
            "Export filtered TUI state as deterministic JSON snapshot?".to_string(),
            "Writes a local diagnostic file to the configured snapshot directory.".to_string(),
        ),
        (PendingConfirmModal::ExportSnapshot, _) => (
            "Exportar o estado filtrado da TUI como snapshot JSON determinístico?".to_string(),
            "Grava um arquivo de diagnóstico local no diretório de snapshots configurado."
                .to_string(),
        ),
        (PendingConfirmModal::GovernanceVote { proposal_id, title }, arkhe_l10n::Locale::EnUs) => (
            format!("Sign governance proposal {proposal_id} (quorum 4/7)?"),
            title.clone(),
        ),
        (PendingConfirmModal::GovernanceVote { proposal_id, title }, _) => (
            format!("Assinar proposta de governança {proposal_id} (quórum 4/7)?"),
            title.clone(),
        ),
        (PendingConfirmModal::UsfCriticalAction(action), _) => action.confirm_copy(),
    };

    let prompt_line = match locale {
        arkhe_l10n::Locale::EnUs => "  [Enter / y] Confirm   ·   [Esc / n] Cancel",
        _ => "  [Enter / y] Confirmar   ·   [Esc / n] Cancelar",
    };

    let lines = vec![
        Line::from(Span::styled(headline, Palette::accent())),
        Line::from(""),
        Line::from(Span::raw(detail)),
        Line::from(""),
        Line::from(Span::styled(
            prompt_line,
            Style::default().fg(Palette::PARTIAL),
        )),
    ];
    frame.render_widget(Paragraph::new(lines).style(Palette::surface()), inner);
}

fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);

    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(vertical[1])[1]
}
