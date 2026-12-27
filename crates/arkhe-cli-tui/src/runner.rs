use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, TryRecvError};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Tabs};
use ratatui::{Frame, Terminal};

use crate::app::{App, PendingConfirmModal, Screen};
use crate::data::{
    ArkheStatus, ConnectionInfo, DataSource, DataSourceMode, InferenceResult, TelemetryCapabilities,
};
use crate::interaction::{
    format_status_hints, resolve_copy_payload, resolve_key, CopyKind, KeyAction, TuiSnapshot,
    UiKeyContext,
};
pub use crate::runner_render::{
    draw, draw_with_locale, status_bar_hints, status_bar_hints_for, status_bar_hints_for_context,
};
use crate::screens;
use crate::theme::Palette;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InferCommand {
    Execute {
        request_id: u64,
        prompt: String,
        capability: String,
    },
    Cancel,
}

pub struct PendingInference {
    pub request_id: u64,
    rx: mpsc::Receiver<Result<InferenceResult, String>>,
}

pub fn apply_infer_command(
    pending: &mut Option<PendingInference>,
    cmd: InferCommand,
    data: &Arc<dyn DataSource>,
) {
    match cmd {
        InferCommand::Execute {
            request_id,
            prompt,
            capability,
        } => {
            let (tx, rx) = mpsc::channel();
            let data = Arc::clone(data);
            thread::spawn(move || {
                let result = data.execute(&prompt, &capability);
                let _ = tx.send(result);
            });
            *pending = Some(PendingInference { request_id, rx });
        }
        InferCommand::Cancel => {
            *pending = None;
        }
    }
}

pub fn poll_pending_inference(
    pending: &mut Option<PendingInference>,
    infer_state: &mut screens::InferState,
) {
    let outcome = match pending.as_ref() {
        Some(active) => match active.rx.try_recv() {
            Ok(result) => Some((active.request_id, Ok(result))),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => Some((active.request_id, Err(()))),
        },
        None => None,
    };

    if let Some((request_id, result)) = outcome {
        *pending = None;
        match result {
            Ok(Ok(inference)) => {
                infer_state.complete_for(request_id, inference);
            }
            Ok(Err(err)) => {
                infer_state.fail_for(request_id, err);
            }
            Err(()) => {
                infer_state.fail_for(
                    request_id,
                    arkhe_l10n::t("tui.infer.error.worker_disconnected").to_string(),
                );
            }
        }
    }
}

pub fn run(data: Arc<dyn DataSource>) -> io::Result<()> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut app = App::new();
    let mut infer_state = screens::InferState::default();

    let result = run_loop(&mut terminal, &mut app, &mut infer_state, data);

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    result
}

fn run_loop<B: ratatui::backend::Backend>(
    terminal: &mut Terminal<B>,
    app: &mut App,
    infer_state: &mut screens::InferState,
    data: Arc<dyn DataSource>,
) -> io::Result<()>
where
    io::Error: From<B::Error>,
{
    let mut pending: Option<PendingInference> = None;

    loop {
        app.expire_notice_if_due(Instant::now());
        poll_pending_inference(&mut pending, infer_state);
        app.poll_snapshot_export();
        terminal.draw(|f| draw(f, app, infer_state, data.as_ref()))?;

        if event::poll(Duration::from_millis(100))? {
            if let Event::Key(key) = event::read()? {
                if let Some(cmd) = handle_key(app, infer_state, data.as_ref(), key) {
                    apply_infer_command(&mut pending, cmd, &data);
                }
            }
        }

        if app.should_quit {
            return Ok(());
        }
    }
}

pub fn osc52_sequence(text: &str) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = text.as_bytes();
    let mut encoded = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        encoded.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        encoded.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            encoded.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            encoded.push('=');
        }
        if chunk.len() > 2 {
            encoded.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            encoded.push('=');
        }
    }
    format!("\x1b]52;c;{encoded}\x07")
}

fn emit_osc52(text: &str) {
    let mut stdout = io::stdout();
    if stdout.is_terminal() {
        let seq = osc52_sequence(text);
        let _ = write!(stdout, "{seq}");
        let _ = stdout.flush();
    }
}

/// Resolve o diretório de destino para exportação de snapshots JSON.
pub fn resolve_snapshot_dir(app: &App) -> PathBuf {
    if let Some(dir) = &app.snapshot_dir {
        return dir.clone();
    }
    if let Ok(env_dir) = std::env::var("ARKHE_TUI_SNAPSHOT_DIR") {
        let trimmed = env_dir.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    std::env::temp_dir()
}

/// Grava um `TuiSnapshot` JSON determinístico em `dir` retornando o caminho salvo.
pub fn write_snapshot_to_dir(snapshot: &TuiSnapshot, dir: &Path) -> Result<PathBuf, String> {
    let json = snapshot.to_json_pretty().map_err(|err| err.to_string())?;
    let digest = blake3::hash(json.as_bytes());
    let short_hash = &digest.to_hex()[..8];
    let file_name = format!("arkhe-tui-snapshot-{}-{short_hash}.json", snapshot.screen);
    fs::create_dir_all(dir).map_err(|err| err.to_string())?;
    let path = dir.join(file_name);
    fs::write(&path, json).map_err(|err| err.to_string())?;
    Ok(path)
}

pub fn handle_key(
    app: &mut App,
    infer_state: &mut screens::InferState,
    data: &dyn DataSource,
    key: KeyEvent,
) -> Option<InferCommand> {
    if key.modifiers.contains(KeyModifiers::CONTROL)
        && matches!(key.code, KeyCode::Char('c') | KeyCode::Char('C'))
    {
        app.quit();
        return Some(InferCommand::Cancel);
    }

    if app.pending_confirm.is_some() {
        let ctx = UiKeyContext::from_app(
            app,
            data.capabilities(),
            infer_state.phase,
            infer_state.can_confirm(),
        );
        if let Some(action) = resolve_key(ctx, key) {
            return dispatch_action(app, infer_state, data, action);
        }
        return None;
    }

    if key.modifiers.contains(KeyModifiers::CONTROL)
        && matches!(key.code, KeyCode::Char('r') | KeyCode::Char('R'))
    {
        data.refresh();
        app.set_notice(arkhe_l10n::t("tui.notice.refreshing"));
        return None;
    }

    app.clear_notice();

    let ctx = UiKeyContext::from_app(
        app,
        data.capabilities(),
        infer_state.phase,
        infer_state.can_confirm(),
    )
    .with_auth_failure(data.connection_info().is_auth_failure());

    if app.show_help {
        if let Some(action) = resolve_key(ctx, key) {
            return dispatch_action(app, infer_state, data, action);
        }
        return None;
    }

    if app.screen != Screen::Infer {
        match key.code {
            KeyCode::Tab => {
                app.next_screen();
                return None;
            }
            KeyCode::BackTab => {
                app.prev_screen();
                return None;
            }
            _ => {}
        }

        if app.filter_active {
            if key.modifiers.contains(KeyModifiers::CONTROL)
                && matches!(key.code, KeyCode::Char('s') | KeyCode::Char('S'))
            {
                return dispatch_action(app, infer_state, data, KeyAction::ExportSnapshot);
            }
            match key.code {
                KeyCode::Esc => app.clear_filter(),
                KeyCode::Enter => app.filter_active = false,
                KeyCode::Backspace => {
                    app.filter_query.pop();
                    app.clamp_selection(data);
                }
                KeyCode::Down => app.scroll_down(data),
                KeyCode::Up => app.scroll_up(),
                KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                    app.filter_query.push(c);
                    app.clamp_selection(data);
                }
                _ => {}
            }
            return None;
        }

        if !key.modifiers.contains(KeyModifiers::CONTROL) {
            match key.code {
                KeyCode::Char('/') if ctx.list_supported() => {
                    app.filter_active = true;
                    app.close_detail();
                    return None;
                }
                KeyCode::Esc if !app.show_detail && !app.filter_query.is_empty() => {
                    app.clear_filter();
                    return None;
                }
                _ => {}
            }
        }
    }

    if let Some(action) = resolve_key(ctx, key) {
        return dispatch_action(app, infer_state, data, action);
    }

    if app.screen == Screen::Infer
        && infer_state.phase == screens::InferPhase::Editing
        && !key.modifiers.contains(KeyModifiers::CONTROL)
    {
        if let KeyCode::Char(c) = key.code {
            infer_state.type_char(c);
        }
    }

    None
}

fn dispatch_action(
    app: &mut App,
    infer_state: &mut screens::InferState,
    data: &dyn DataSource,
    action: KeyAction,
) -> Option<InferCommand> {
    match action {
        KeyAction::Quit => {
            app.quit();
            return Some(InferCommand::Cancel);
        }
        KeyAction::NextScreen => app.next_screen(),
        KeyAction::PrevScreen => app.prev_screen(),
        KeyAction::SelectScreen(screen) => app.set_screen(screen),
        KeyAction::ScrollDown => app.scroll_down(data),
        KeyAction::ScrollUp => app.scroll_up(),
        KeyAction::ToggleDetail => app.toggle_detail(),
        KeyAction::CloseDetail => app.close_detail(),
        KeyAction::DetailScrollDown => app.scroll_detail_down(),
        KeyAction::DetailScrollUp => app.scroll_detail_up(),
        KeyAction::InferBackToDashboard => app.set_screen(Screen::Dashboard),
        KeyAction::InferReset | KeyAction::InferCancel => {
            app.close_detail();
            infer_state.reset();
            return Some(InferCommand::Cancel);
        }
        KeyAction::InferPreviewCost | KeyAction::InferRetry => {
            if !infer_state.prompt.trim().is_empty() {
                app.close_detail();
                let est = data.estimate_cost(&infer_state.prompt, &infer_state.capability);
                infer_state.request_preview(est);
            }
        }
        KeyAction::InferConfirmExecute => {
            if infer_state.confirm() {
                app.close_detail();
                let request_id = infer_state
                    .active_request_id
                    .expect("confirm must assign active_request_id");
                let prompt = infer_state.prompt.clone();
                let capability = infer_state.capability.clone();
                return Some(InferCommand::Execute {
                    request_id,
                    prompt,
                    capability,
                });
            }
        }
        KeyAction::InferEditPrompt => {
            app.close_detail();
            infer_state.edit();
        }
        KeyAction::InferToggleOutputModal => app.toggle_detail(),
        KeyAction::InferHistoryPrev => infer_state.history_prev(),
        KeyAction::InferHistoryNext => infer_state.history_next(),
        KeyAction::InferOutputScrollUp => infer_state.scroll_output_up(),
        KeyAction::InferOutputScrollDown => infer_state.scroll_output_down(),
        KeyAction::InferOutputPageUp => infer_state.scroll_output_page_up(),
        KeyAction::InferOutputPageDown => infer_state.scroll_output_page_down(),
        KeyAction::InferCycleCapability => infer_state.cycle_capability(),
        KeyAction::InferCursorLeft => infer_state.move_cursor_left(),
        KeyAction::InferCursorRight => infer_state.move_cursor_right(),
        KeyAction::InferCursorHome => infer_state.move_cursor_home(),
        KeyAction::InferCursorEnd => infer_state.move_cursor_end(),
        KeyAction::InferBackspace => infer_state.backspace(),
        KeyAction::RetryAuth => {
            data.refresh();
            app.set_notice(arkhe_l10n::t("tui.notice.refreshing"));
        }
        KeyAction::CopySelected => {
            if let Some(payload) = resolve_copy_payload(app, infer_state, data) {
                emit_osc52(&payload.content);
                let notice = match payload.kind {
                    CopyKind::WormGraphCid => {
                        arkhe_l10n::t_fmt("tui.notice.copied_hash", &[("hash", &payload.summary)])
                    }
                    CopyKind::Invariant => arkhe_l10n::t_fmt(
                        "tui.notice.copied_invariant",
                        &[("id", &payload.summary)],
                    ),
                    CopyKind::InferResult => arkhe_l10n::t_fmt(
                        "tui.notice.copied_infer",
                        &[("receipt", &payload.summary)],
                    ),
                    CopyKind::InferError => {
                        arkhe_l10n::t("tui.notice.copied_infer_error").to_string()
                    }
                    CopyKind::ArtifactHash => {
                        format!("Hash do artefato copiado: {}", payload.summary)
                    }
                    CopyKind::GovernanceProposal => {
                        format!("Proposta copiada: {}", payload.summary)
                    }
                };
                app.set_notice(notice);
            }
        }
        KeyAction::ExportSnapshot => {
            app.open_confirm(PendingConfirmModal::ExportSnapshot);
        }
        KeyAction::ToggleHelpModal => app.toggle_help(),
        KeyAction::ConfirmModalAccept => {
            if let Some(pending) = app.take_confirm() {
                match pending {
                    PendingConfirmModal::ExportSnapshot => {
                        let snapshot = TuiSnapshot::capture(app, infer_state, data);
                        let dir = resolve_snapshot_dir(app);
                        let (tx, rx) = mpsc::channel();
                        thread::spawn(move || {
                            let result = write_snapshot_to_dir(&snapshot, &dir);
                            let _ = tx.send(result);
                        });
                        app.set_pending_snapshot(rx);
                        app.set_notice(arkhe_l10n::t("tui.notice.exporting_snapshot"));
                    }
                    PendingConfirmModal::GovernanceVote { proposal_id, .. } => {
                        match data.cast_governance_vote(&proposal_id) {
                            Ok(_) => {
                                app.set_notice(format!(
                                    "Assinatura de governança registrada para {proposal_id}"
                                ));
                            }
                            Err(err) => {
                                app.set_notice(format!(
                                    "Falha ao assinar proposta {proposal_id}: {err}"
                                ));
                            }
                        }
                    }
                }
            }
        }
        KeyAction::ConfirmModalCancel => {
            app.cancel_confirm();
            app.set_notice("Ação cancelada");
        }
        KeyAction::ReverifyArtifact => {
            let artifacts = data.artifacts();
            let filtered = screens::artifacts::filter_artifacts(&artifacts, &app.filter_query);
            if !filtered.is_empty() {
                let idx = app.artifacts_selected.min(filtered.len() - 1);
                let art = filtered[idx];
                match data.reverify_artifact(&art.id) {
                    Ok(_) => {
                        app.set_notice(format!("Re-verificação solicitada: {}", art.name));
                    }
                    Err(err) => {
                        app.set_notice(format!("Falha ao re-verificar {}: {err}", art.name));
                    }
                }
            }
        }
        KeyAction::GovernanceVote => {
            let proposals = data.governance_proposals();
            let filtered = screens::governance::filter_proposals(&proposals, &app.filter_query);
            if !filtered.is_empty() {
                let idx = app.governance_selected.min(filtered.len() - 1);
                let prop = filtered[idx];
                app.open_confirm(PendingConfirmModal::GovernanceVote {
                    proposal_id: prop.id.clone(),
                    title: prop.title.clone(),
                });
            }
        }
    }

    None
}

pub(crate) fn draw_impl(
    frame: &mut Frame<'_>,
    app: &mut App,
    infer_state: &screens::InferState,
    data: &dyn DataSource,
) {
    draw_with_locale_impl(frame, app, infer_state, data, arkhe_l10n::Locale::active());
}

pub(crate) fn draw_with_locale_impl(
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
    }
}

pub(crate) fn status_bar_hints_impl(screen: Screen) -> String {
    status_bar_hints_for_impl(screen, arkhe_l10n::Locale::active())
}

pub(crate) fn status_bar_hints_for_impl(screen: Screen, locale: arkhe_l10n::Locale) -> String {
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

pub(crate) fn status_bar_hints_for_context_impl(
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
        arkhe_l10n::Locale::EnUs => "  Screens (1-7): ",
        _ => "  Telas (1-7):   ",
    };
    let nav_line = match locale {
        arkhe_l10n::Locale::EnUs => "  Tab / Shift+Tab / 1-7   Switch between all 7 screens",
        _ => "  Tab / Shift+Tab / 1-7   Navegar entre as 7 telas",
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data::MockDataSource;
    use crate::screens::{InferPhase, InferState};
    use ratatui::backend::TestBackend;

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn ctrl_c() -> KeyEvent {
        KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)
    }

    #[test]
    fn tab_and_backtab_leave_infer_screen() {
        let data = MockDataSource::demo();
        let mut app = App::new();
        let mut infer_state = InferState::default();

        app.set_screen(Screen::Infer);
        handle_key(&mut app, &mut infer_state, &data, key(KeyCode::Tab));
        assert_eq!(app.screen, Screen::Artifacts);
        assert!(!app.should_quit);

        app.set_screen(Screen::Infer);
        handle_key(&mut app, &mut infer_state, &data, key(KeyCode::BackTab));
        assert_eq!(app.screen, Screen::Invariants);
        assert!(!app.should_quit);
    }

    #[test]
    fn esc_in_infer_editing_returns_to_dashboard_without_quitting() {
        let data = MockDataSource::demo();
        let mut app = App::new();
        let mut infer_state = InferState::default();

        app.set_screen(Screen::Infer);
        assert_eq!(infer_state.phase, InferPhase::Editing);

        handle_key(&mut app, &mut infer_state, &data, key(KeyCode::Esc));
        assert_eq!(app.screen, Screen::Dashboard);
        assert!(!app.should_quit);
    }

    #[test]
    fn esc_in_non_editing_infer_phases_resets_to_editing() {
        let data = MockDataSource::demo();
        let mut app = App::new();

        for phase in [
            InferPhase::Previewing,
            InferPhase::Executing,
            InferPhase::Done,
            InferPhase::Failed,
        ] {
            app.set_screen(Screen::Infer);
            let mut infer_state = InferState {
                prompt: "teste".into(),
                phase,
                ..InferState::default()
            };

            handle_key(&mut app, &mut infer_state, &data, key(KeyCode::Esc));
            assert_eq!(app.screen, Screen::Infer);
            assert_eq!(infer_state.phase, InferPhase::Editing);
            assert!(!app.should_quit);
        }
    }

    #[test]
    fn ctrl_c_quits_from_infer_and_other_screens() {
        let data = MockDataSource::demo();
        for screen in Screen::ALL {
            let mut app = App::new();
            let mut infer_state = InferState::default();
            app.set_screen(screen);

            handle_key(&mut app, &mut infer_state, &data, ctrl_c());
            assert!(app.should_quit, "Ctrl+C should quit on {screen:?}");
        }
    }

    #[test]
    fn infer_status_bar_and_action_hints_match_key_bindings() {
        let data = MockDataSource::demo();
        let mut app = App::new();
        app.set_screen(Screen::Infer);
        let infer_state = InferState::default();

        let backend = TestBackend::new(100, 24);
        let mut terminal = Terminal::new(backend).expect("create test terminal");
        terminal
            .draw(|f| draw(f, &mut app, &infer_state, &data))
            .expect("draw infer screen");

        let rendered: String = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|c| c.symbol())
            .collect();

        assert!(rendered.contains("Tab/Shift+Tab"));
        assert!(rendered.contains("Esc: voltar ao painel"));
        assert!(rendered.contains("[Esc] painel/reiniciar"));
    }

    struct DelayedDataSource {
        delay: Duration,
        should_panic: bool,
    }

    impl DataSource for DelayedDataSource {
        fn global_state(&self) -> crate::data::GlobalState {
            crate::data::GlobalState::default()
        }

        fn gates(&self) -> Vec<crate::data::Gate> {
            Vec::new()
        }

        fn worm_events(&self, _limit: usize) -> Vec<crate::data::WormEvent> {
            Vec::new()
        }

        fn invariants(&self) -> Vec<crate::data::Invariant> {
            Vec::new()
        }

        fn estimate_cost(&self, _prompt: &str, _capability: &str) -> crate::data::CostEstimate {
            crate::data::CostEstimate {
                estimated_cost: 0.001,
                budget_available: 1.0,
                verdict: crate::data::CostVerdict::WithinBudget,
                unit: "USD",
            }
        }

        fn execute(&self, prompt: &str, _capability: &str) -> Result<InferenceResult, String> {
            if self.should_panic {
                panic!("simulated worker panic");
            }
            thread::sleep(self.delay);
            Ok(InferenceResult {
                output: format!("delayed:{prompt}"),
                model_id: "delayed-mock".into(),
                record_hash: *blake3::hash(prompt.as_bytes()).as_bytes(),
                formal_verdict: None,
                execution_receipt_digest: None,
                cost: 0.001,
                input_tokens: 1,
                output_tokens: 1,
                is_demo: false,
                tau_label: None,
                acal_degraded: false,
                acal_degraded_modules: Vec::new(),
                schema_active: None,
                process_model_active: None,
                broadcast_active: None,
                metacognition_active: None,
            })
        }
    }

    fn render_infer(app: &mut App, infer_state: &InferState, data: &dyn DataSource) -> String {
        let backend = TestBackend::new(120, 24);
        let mut terminal = Terminal::new(backend).expect("create test terminal");
        terminal
            .draw(|f| draw_with_locale(f, app, infer_state, data, arkhe_l10n::Locale::EnUs))
            .expect("draw infer screen");
        terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|c| c.symbol())
            .collect()
    }

    #[test]
    fn delayed_inference_renders_executing_and_keeps_loop_under_100ms() {
        let data: Arc<dyn DataSource> = Arc::new(DelayedDataSource {
            delay: Duration::from_millis(500),
            should_panic: false,
        });
        let mut app = App::new();
        let mut infer_state = InferState::default();
        let mut pending: Option<PendingInference> = None;
        app.set_screen(Screen::Infer);

        for c in "hello".chars() {
            assert!(handle_key(
                &mut app,
                &mut infer_state,
                data.as_ref(),
                key(KeyCode::Char(c))
            )
            .is_none());
        }
        assert!(handle_key(
            &mut app,
            &mut infer_state,
            data.as_ref(),
            key(KeyCode::Enter)
        )
        .is_none());
        assert_eq!(infer_state.phase, InferPhase::Previewing);

        let tick_start = std::time::Instant::now();
        let cmd = handle_key(
            &mut app,
            &mut infer_state,
            data.as_ref(),
            key(KeyCode::Enter),
        )
        .expect("confirming preview must return Execute command");
        apply_infer_command(&mut pending, cmd, &data);
        poll_pending_inference(&mut pending, &mut infer_state);
        let rendered = render_infer(&mut app, &infer_state, data.as_ref());
        let tick_elapsed = tick_start.elapsed();

        assert_eq!(infer_state.phase, InferPhase::Executing);
        assert!(
            tick_elapsed < Duration::from_millis(100),
            "main-loop tick must stay under 100ms, took {tick_elapsed:?}"
        );
        assert!(
            rendered.contains(arkhe_l10n::t_for(
                arkhe_l10n::Locale::EnUs,
                "tui.infer.phase.executing"
            )),
            "Executing phase indicator must render before completion: {rendered}"
        );

        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while infer_state.phase == InferPhase::Executing && std::time::Instant::now() < deadline {
            poll_pending_inference(&mut pending, &mut infer_state);
            thread::sleep(Duration::from_millis(15));
        }

        assert_eq!(infer_state.phase, InferPhase::Done);
        assert!(pending.is_none());
        assert_eq!(
            infer_state.result.as_ref().map(|r| r.output.as_str()),
            Some("delayed:hello")
        );
    }

    #[test]
    fn esc_during_executing_resets_within_100ms_and_drops_stale_results() {
        let data: Arc<dyn DataSource> = Arc::new(DelayedDataSource {
            delay: Duration::from_millis(500),
            should_panic: false,
        });
        let mut app = App::new();
        let mut infer_state = InferState::default();
        let mut pending: Option<PendingInference> = None;
        app.set_screen(Screen::Infer);

        for c in "first".chars() {
            handle_key(
                &mut app,
                &mut infer_state,
                data.as_ref(),
                key(KeyCode::Char(c)),
            );
        }
        handle_key(
            &mut app,
            &mut infer_state,
            data.as_ref(),
            key(KeyCode::Enter),
        );
        let cmd1 = handle_key(
            &mut app,
            &mut infer_state,
            data.as_ref(),
            key(KeyCode::Enter),
        )
        .expect("first execute command");
        let first_id = infer_state
            .active_request_id
            .expect("first active request id");
        apply_infer_command(&mut pending, cmd1, &data);
        assert_eq!(infer_state.phase, InferPhase::Executing);

        // Press Esc while first worker is still running -> resets immediately
        let esc_start = std::time::Instant::now();
        let cancel_cmd = handle_key(&mut app, &mut infer_state, data.as_ref(), key(KeyCode::Esc));
        assert_eq!(cancel_cmd, Some(InferCommand::Cancel));
        apply_infer_command(&mut pending, cancel_cmd.unwrap(), &data);
        let esc_elapsed = esc_start.elapsed();

        assert!(
            esc_elapsed < Duration::from_millis(100),
            "Esc reset must complete under 100ms, took {esc_elapsed:?}"
        );
        assert_eq!(infer_state.phase, InferPhase::Editing);
        assert!(infer_state.active_request_id.is_none());
        assert!(pending.is_none());
        assert_eq!(infer_state.request_id, first_id);

        // Stale completion for first_id must be ignored even if delivered directly
        let stale_result = InferenceResult {
            output: "stale".into(),
            model_id: "stale".into(),
            record_hash: [0u8; 32],
            formal_verdict: None,
            execution_receipt_digest: None,
            cost: 0.0,
            input_tokens: 1,
            output_tokens: 1,
            is_demo: false,
            tau_label: None,
            acal_degraded: false,
            acal_degraded_modules: Vec::new(),
            schema_active: None,
            process_model_active: None,
            broadcast_active: None,
            metacognition_active: None,
        };
        assert!(!infer_state.complete_for(first_id, stale_result.clone()));
        assert_eq!(infer_state.phase, InferPhase::Editing);

        // Submit a second prompt -> monotonic request_id increments, stale first_id still ignored
        for c in "second".chars() {
            handle_key(
                &mut app,
                &mut infer_state,
                data.as_ref(),
                key(KeyCode::Char(c)),
            );
        }
        handle_key(
            &mut app,
            &mut infer_state,
            data.as_ref(),
            key(KeyCode::Enter),
        );
        let cmd2 = handle_key(
            &mut app,
            &mut infer_state,
            data.as_ref(),
            key(KeyCode::Enter),
        )
        .expect("second execute command");
        let second_id = infer_state
            .active_request_id
            .expect("second active request id");
        assert!(second_id > first_id);
        assert!(!infer_state.complete_for(first_id, stale_result));
        assert_eq!(infer_state.phase, InferPhase::Executing);

        apply_infer_command(&mut pending, cmd2, &data);
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while infer_state.phase == InferPhase::Executing && std::time::Instant::now() < deadline {
            poll_pending_inference(&mut pending, &mut infer_state);
            thread::sleep(Duration::from_millis(15));
        }
        assert_eq!(infer_state.phase, InferPhase::Done);
        assert_eq!(
            infer_state.result.as_ref().map(|r| r.output.as_str()),
            Some("delayed:second")
        );
    }

    #[test]
    fn ctrl_c_during_executing_quits_immediately() {
        let data: Arc<dyn DataSource> = Arc::new(DelayedDataSource {
            delay: Duration::from_millis(500),
            should_panic: false,
        });
        let mut app = App::new();
        let mut infer_state = InferState::default();
        let mut pending: Option<PendingInference> = None;
        app.set_screen(Screen::Infer);

        handle_key(
            &mut app,
            &mut infer_state,
            data.as_ref(),
            key(KeyCode::Char('x')),
        );
        handle_key(
            &mut app,
            &mut infer_state,
            data.as_ref(),
            key(KeyCode::Enter),
        );
        let cmd = handle_key(
            &mut app,
            &mut infer_state,
            data.as_ref(),
            key(KeyCode::Enter),
        )
        .expect("execute command");
        apply_infer_command(&mut pending, cmd, &data);
        assert_eq!(infer_state.phase, InferPhase::Executing);

        let quit_start = std::time::Instant::now();
        let cancel_cmd = handle_key(&mut app, &mut infer_state, data.as_ref(), ctrl_c());
        if let Some(cancel) = cancel_cmd {
            apply_infer_command(&mut pending, cancel, &data);
        }
        let quit_elapsed = quit_start.elapsed();

        assert!(app.should_quit);
        assert!(pending.is_none());
        assert!(
            quit_elapsed < Duration::from_millis(100),
            "Ctrl+C must set should_quit immediately, took {quit_elapsed:?}"
        );
    }

    #[test]
    fn worker_disconnect_transitions_executing_to_failed() {
        let data: Arc<dyn DataSource> = Arc::new(DelayedDataSource {
            delay: Duration::ZERO,
            should_panic: true,
        });
        let mut app = App::new();
        let mut infer_state = InferState::default();
        let mut pending: Option<PendingInference> = None;
        app.set_screen(Screen::Infer);

        handle_key(
            &mut app,
            &mut infer_state,
            data.as_ref(),
            key(KeyCode::Char('p')),
        );
        handle_key(
            &mut app,
            &mut infer_state,
            data.as_ref(),
            key(KeyCode::Enter),
        );
        let cmd = handle_key(
            &mut app,
            &mut infer_state,
            data.as_ref(),
            key(KeyCode::Enter),
        )
        .expect("execute command");
        apply_infer_command(&mut pending, cmd, &data);

        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while infer_state.phase == InferPhase::Executing && std::time::Instant::now() < deadline {
            poll_pending_inference(&mut pending, &mut infer_state);
            thread::sleep(Duration::from_millis(10));
        }

        assert_eq!(infer_state.phase, InferPhase::Failed);
        assert!(pending.is_none());
        assert!(infer_state.error.is_some());
    }

    #[test]
    fn ctrl_r_notice_expires_and_restores_status_bar_hints() {
        let data = MockDataSource::demo();
        let mut app = App::new();
        let mut infer_state = InferState::default();
        let ctrl_r = KeyEvent::new(KeyCode::Char('r'), KeyModifiers::CONTROL);
        let locale = arkhe_l10n::Locale::active();
        let refreshing = arkhe_l10n::t_for(locale, "tui.notice.refreshing");
        let ctrl_c_quit = arkhe_l10n::t_for(locale, "tui.status.ctrl_c_quit");

        let render_screen_str =
            |app: &mut App, infer_state: &InferState, data: &dyn DataSource| -> String {
                let backend = TestBackend::new(140, 24);
                let mut terminal = Terminal::new(backend).expect("create test terminal");
                terminal
                    .draw(|f| draw_with_locale(f, app, infer_state, data, locale))
                    .expect("draw screen");
                terminal
                    .backend()
                    .buffer()
                    .content()
                    .iter()
                    .map(|c| c.symbol())
                    .collect()
            };

        // 1. Ctrl+R em Infer define aviso com TTL e não suprime [Ctrl+C] nem atalhos contextuais
        app.set_screen(Screen::Infer);
        let infer_hints =
            status_bar_hints_for_context(&app, data.capabilities(), &infer_state, locale);
        handle_key(&mut app, &mut infer_state, &data, ctrl_r);

        let expires_at = app
            .status_notice
            .as_ref()
            .expect("Ctrl+R deve definir status_notice com expiração")
            .expires_at;
        assert_eq!(app.notice_text(), Some(refreshing));

        let with_notice = render_screen_str(&mut app, &infer_state, &data);
        assert!(
            with_notice.contains(refreshing),
            "aviso transitório deve aparecer antes de expirar: {with_notice}"
        );
        assert!(
            with_notice.contains(ctrl_c_quit),
            "[Ctrl+C] em Infer não pode ser suprimido durante aviso transitório: {with_notice}"
        );
        assert!(
            with_notice.contains(&infer_hints),
            "atalhos contextuais devem permanecer visíveis ao lado do aviso: {with_notice}"
        );

        // 2. Antes do prazo de TTL o aviso permanece; ao atingir expires_at ele expira
        let before_deadline = expires_at
            .checked_sub(Duration::from_millis(1))
            .expect("instante anterior ao prazo de expiração");
        assert!(!app.expire_notice_if_due(before_deadline));
        assert!(app.status_notice.is_some());

        assert!(app.expire_notice_if_due(expires_at));
        assert!(app.status_notice.is_none());

        let after_expiry = render_screen_str(&mut app, &infer_state, &data);
        assert!(
            !after_expiry.contains(refreshing),
            "aviso expirado não deve permanecer na barra de status: {after_expiry}"
        );
        assert!(after_expiry.contains(&infer_hints));
        assert!(after_expiry.contains(ctrl_c_quit));

        // 3. Tecla subsequente não-refresh limpa imediatamente o aviso e restaura os atalhos
        app.set_screen(Screen::WormGraph);
        let wormgraph_hints =
            status_bar_hints_for_context(&app, data.capabilities(), &infer_state, locale);
        handle_key(&mut app, &mut infer_state, &data, ctrl_r);
        assert!(app.status_notice.is_some());

        handle_key(&mut app, &mut infer_state, &data, key(KeyCode::Down));
        assert!(
            app.status_notice.is_none(),
            "tecla de navegação subsequente deve limpar status_notice"
        );

        let after_nav = render_screen_str(&mut app, &infer_state, &data);
        assert!(!after_nav.contains(refreshing));
        assert!(after_nav.contains(&wormgraph_hints));
    }
}
