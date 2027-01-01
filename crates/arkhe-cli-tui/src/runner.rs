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
use ratatui::Terminal;

use crate::app::{App, PendingConfirmModal, Screen};
use crate::data::{DataSource, InferenceResult};
use crate::interaction::{
    resolve_copy_payload, resolve_key, CopyKind, KeyAction, TuiSnapshot, UiKeyContext,
};
pub use crate::runner_render::{
    draw, draw_with_locale, status_bar_hints, status_bar_hints_for, status_bar_hints_for_context,
};
use crate::screens;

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

    if app.screen == Screen::UsfStudio {
        if key.modifiers.contains(KeyModifiers::CONTROL)
            && matches!(key.code, KeyCode::Char('k') | KeyCode::Char('K'))
        {
            let was_open = app.usf.agi.command_palette_open;
            app.filter_active = false;
            app.close_detail();
            let notice = if was_open {
                app.usf.close_command_palette()
            } else {
                app.usf.toggle_command_palette()
            };
            app.set_notice(notice);
            return None;
        }

        if app.usf.agi.command_palette_open {
            match key.code {
                KeyCode::Esc => {
                    let notice = app.usf.close_command_palette();
                    app.set_notice(notice);
                }
                KeyCode::Down => app.usf.agi.command_palette_next(),
                KeyCode::Up => app.usf.agi.command_palette_prev(),
                KeyCode::Backspace => {
                    app.usf.agi.command_palette_query.pop();
                    app.usf.agi.clamp_command_palette_selection();
                }
                KeyCode::Enter => {
                    if let Some(entry) = app.usf.agi.selected_command_entry() {
                        let action = entry.action;
                        app.usf.agi.close_command_palette();
                        match action {
                            screens::CommandPaletteAction::SwitchSubView(subview) => {
                                app.usf.agi_mode = true;
                                app.usf.agi.set_view(subview);
                                app.usf_table_state.select(Some(0));
                                app.close_detail();
                                app.set_notice(format!("Command Center → {}", subview.title()));
                            }
                            screens::CommandPaletteAction::OpenModal(modal) => {
                                let notice = app.usf.open_agi_modal(modal);
                                app.show_detail = true;
                                app.detail_scroll = 0;
                                app.set_notice(notice);
                            }
                            screens::CommandPaletteAction::ToggleWormGraphNegFilter => {
                                app.usf.agi_mode = true;
                                let notice = app.usf.toggle_conformance_neg_catalog();
                                app.set_notice(notice);
                            }
                            screens::CommandPaletteAction::SelectPeerQuarantine => {
                                app.usf.agi.containment_operation =
                                    screens::AgiContainmentOperation::PeerQuarantine;
                                app.usf.agi.containment_stage =
                                    screens::ContainmentStage::Stage3PeerQuarantine;
                                let notice = app.usf.open_agi_modal(
                                    screens::UsfAgiModalKind::ContainmentKillSwitch,
                                );
                                app.show_detail = true;
                                app.detail_scroll = 0;
                                app.set_notice(notice);
                            }
                            screens::CommandPaletteAction::ExportAgiJcs => {
                                app.usf.agi_mode = true;
                                let dir = resolve_snapshot_dir(app);
                                match app.usf.export_jcs_fail_closed(&app.filter_query, &dir) {
                                    Ok((path, artifact)) => {
                                        let short_digest: String =
                                            artifact.sha256_digest.chars().take(23).collect();
                                        app.set_notice(format!(
                                            "JCS RFC 8785 exportado: {} ({short_digest}…)",
                                            path.display()
                                        ));
                                    }
                                    Err(err) => app.set_notice(err.to_string()),
                                }
                            }
                        }
                    } else {
                        let notice = app.usf.close_command_palette();
                        app.set_notice(notice);
                    }
                }
                KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                    app.usf.agi.command_palette_query.push(c);
                    app.usf.agi.clamp_command_palette_selection();
                }
                _ => {}
            }
            return None;
        }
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
                    CopyKind::UsfItem => {
                        format!("Item USF copiado: {}", payload.summary)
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
                    PendingConfirmModal::UsfCriticalAction(action) => {
                        let notice = app.usf.execute_confirmed_action(action);
                        app.set_notice(notice);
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
        KeyAction::UsfNextSubView => {
            app.usf.next_view();
            app.usf_table_state.select(Some(0));
            app.close_detail();
            app.set_notice(format!("USF P7 · {}", app.usf.active_view_title()));
        }
        KeyAction::UsfPrevSubView => {
            app.usf.prev_view();
            app.usf_table_state.select(Some(0));
            app.close_detail();
            app.set_notice(format!("USF P7 · {}", app.usf.active_view_title()));
        }
        KeyAction::UsfAgiCycleSubView => {
            let notice = app.usf.enter_or_next_agi_view();
            app.usf_table_state.select(Some(0));
            app.close_detail();
            app.set_notice(notice);
        }
        KeyAction::UsfExitAgiMode => {
            let notice = app.usf.exit_agi_mode();
            app.usf_table_state.select(Some(0));
            app.close_detail();
            app.set_notice(notice);
        }
        KeyAction::UsfAgiActionGateModal => {
            let notice = app
                .usf
                .open_agi_modal(screens::UsfAgiModalKind::ActionGateDispatch);
            app.show_detail = true;
            app.detail_scroll = 0;
            app.set_notice(notice);
        }
        KeyAction::UsfAgiContainmentModal => {
            let notice = app
                .usf
                .open_agi_modal(screens::UsfAgiModalKind::ContainmentKillSwitch);
            app.show_detail = true;
            app.detail_scroll = 0;
            app.set_notice(notice);
        }
        KeyAction::UsfAgiModelRegistryModal => {
            let notice = app
                .usf
                .open_agi_modal(screens::UsfAgiModalKind::ModelRegistryPromotePin);
            app.show_detail = true;
            app.detail_scroll = 0;
            app.set_notice(notice);
        }
        KeyAction::UsfAgiRequestContainmentConfirm => {
            if app.usf.agi_mode
                && app.usf.agi.active_modal == Some(screens::UsfAgiModalKind::ContainmentKillSwitch)
            {
                let decision = app
                    .usf
                    .agi
                    .evaluate_containment_now(&app.usf.telemetry_evaluation);
                if decision.allowed {
                    let action = app.usf.build_agi_containment_confirm_action();
                    app.open_confirm(PendingConfirmModal::UsfCriticalAction(action));
                } else {
                    app.set_notice(format!(
                        "Contenção bloqueada [{}]: {}",
                        decision.status_code, decision.reason_pt_br
                    ));
                }
            }
        }
        KeyAction::UsfCycleFilter => {
            let notice = app.usf.cycle_filter();
            app.usf_table_state.select(Some(0));
            app.set_notice(notice);
        }
        KeyAction::UsfCycleGateFilter => {
            let notice = app.usf.cycle_normative_gate_filter();
            app.usf_table_state.select(Some(0));
            app.set_notice(notice);
        }
        KeyAction::UsfToggleNegCatalog => {
            let notice = app.usf.toggle_conformance_neg_catalog();
            app.usf_table_state.select(Some(0));
            app.close_detail();
            app.set_notice(notice);
        }
        KeyAction::UsfExportJcs => {
            let dir = resolve_snapshot_dir(app);
            match app.usf.export_jcs_fail_closed(&app.filter_query, &dir) {
                Ok((path, artifact)) => {
                    let short_digest: String = artifact.sha256_digest.chars().take(23).collect();
                    app.set_notice(format!(
                        "JCS RFC 8785 exportado: {} ({short_digest}…)",
                        path.display()
                    ));
                }
                Err(err) => {
                    app.set_notice(err.to_string());
                }
            }
        }
        KeyAction::UsfPrimaryAction => match app.usf.trigger_primary_action() {
            screens::UsfActionOutcome::Notice(msg) => app.set_notice(msg),
            screens::UsfActionOutcome::RequireConfirm(action) => {
                app.open_confirm(PendingConfirmModal::UsfCriticalAction(action));
            }
            screens::UsfActionOutcome::OpenedModal(_) => {
                app.show_detail = true;
                app.detail_scroll = 0;
            }
        },
        KeyAction::UsfSecondaryAction => match app.usf.trigger_secondary_action() {
            screens::UsfActionOutcome::Notice(msg) => app.set_notice(msg),
            screens::UsfActionOutcome::RequireConfirm(action) => {
                app.open_confirm(PendingConfirmModal::UsfCriticalAction(action));
            }
            screens::UsfActionOutcome::OpenedModal(_) => {
                app.show_detail = true;
                app.detail_scroll = 0;
            }
        },
        KeyAction::UsfTertiaryAction => match app.usf.trigger_tertiary_action() {
            screens::UsfActionOutcome::Notice(msg) => app.set_notice(msg),
            screens::UsfActionOutcome::RequireConfirm(action) => {
                app.open_confirm(PendingConfirmModal::UsfCriticalAction(action));
            }
            screens::UsfActionOutcome::OpenedModal(_) => {
                app.show_detail = true;
                app.detail_scroll = 0;
            }
        },
        KeyAction::UsfToggleModal => {
            if app.usf.toggle_spec_modal().is_some() {
                app.show_detail = true;
                app.detail_scroll = 0;
            } else {
                app.close_detail();
            }
        }
        KeyAction::JumpToUsfStudio => {
            let target_view = match app.screen {
                Screen::Artifacts => screens::UsfSubView::ArtifactsWorm,
                Screen::Governance => screens::UsfSubView::TrustIdentity,
                Screen::Invariants => screens::UsfSubView::Conformance,
                Screen::Gates => screens::UsfSubView::PolicyMountManager,
                Screen::WormGraph => screens::UsfSubView::ExecutionDebugger,
                _ => screens::UsfSubView::Workspace,
            };
            app.set_screen(Screen::UsfStudio);
            app.usf.set_view(target_view);
            app.usf_table_state.select(Some(0));
            app.set_notice(format!(
                "Salto contextual → USF P7 · {}",
                target_view.title()
            ));
        }
    }

    None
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
