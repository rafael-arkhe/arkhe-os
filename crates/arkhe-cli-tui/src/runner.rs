use std::io;
use std::time::Duration;

use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Tabs};
use ratatui::{Frame, Terminal};

use crate::app::{App, Screen};
use crate::data::{ArkheStatus, ConnectionInfo, DataSource, DataSourceMode};
use crate::screens;
use crate::theme::Palette;

pub fn run(data: &dyn DataSource) -> io::Result<()> {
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
    data: &dyn DataSource,
) -> io::Result<()>
where
    io::Error: From<B::Error>,
{
    loop {
        terminal.draw(|f| draw(f, app, infer_state, data))?;

        if event::poll(Duration::from_millis(100))? {
            if let Event::Key(key) = event::read()? {
                handle_key(app, infer_state, data, key);
            }
        }

        if app.should_quit {
            return Ok(());
        }
    }
}

pub fn handle_key(
    app: &mut App,
    infer_state: &mut screens::InferState,
    data: &dyn DataSource,
    key: KeyEvent,
) {
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
        app.quit();
        return;
    }

    match key.code {
        KeyCode::Tab => {
            app.next_screen();
            return;
        }
        KeyCode::BackTab => {
            app.prev_screen();
            return;
        }
        _ => {}
    }

    if app.screen == Screen::Infer {
        handle_infer_key(app, infer_state, data, key);
        return;
    }

    match key.code {
        KeyCode::Char('q') | KeyCode::Esc => {
            if app.show_detail {
                app.show_detail = false;
            } else {
                app.quit();
            }
        }
        KeyCode::Char('1') => app.set_screen(Screen::Dashboard),
        KeyCode::Char('2') => app.set_screen(Screen::Gates),
        KeyCode::Char('3') => app.set_screen(Screen::WormGraph),
        KeyCode::Char('4') => app.set_screen(Screen::Invariants),
        KeyCode::Char('5') => app.set_screen(Screen::Infer),
        KeyCode::Down | KeyCode::Char('j') => app.scroll_down(data),
        KeyCode::Up | KeyCode::Char('k') => app.scroll_up(),
        KeyCode::Enter => {
            if matches!(app.screen, Screen::WormGraph | Screen::Invariants) {
                app.toggle_detail();
            }
        }
        _ => {}
    }
}

fn handle_infer_key(
    app: &mut App,
    infer_state: &mut screens::InferState,
    data: &dyn DataSource,
    key: KeyEvent,
) {
    match key.code {
        KeyCode::Tab => app.next_screen(),
        KeyCode::BackTab => app.prev_screen(),
        KeyCode::Esc => {
            if infer_state.phase == screens::InferPhase::Editing {
                app.set_screen(Screen::Dashboard);
            } else {
                infer_state.reset();
            }
        }
        KeyCode::Backspace => {
            if infer_state.phase == screens::InferPhase::Previewing {
                infer_state.phase = screens::InferPhase::Editing;
                infer_state.estimate = None;
            } else {
                infer_state.backspace();
            }
        }
        KeyCode::Enter => {
            let phase = infer_state.phase;
            match phase {
                screens::InferPhase::Editing => {
                    if !infer_state.prompt.trim().is_empty() {
                        let est = data.estimate_cost(&infer_state.prompt, &infer_state.capability);
                        infer_state.request_preview(est);
                    }
                }
                screens::InferPhase::Previewing if infer_state.confirm() => {
                    let prompt = infer_state.prompt.clone();
                    let capability = infer_state.capability.clone();
                    match data.execute(&prompt, &capability) {
                        Ok(result) => infer_state.complete(result),
                        Err(e) => infer_state.fail(e),
                    }
                }
                _ => {}
            }
        }
        KeyCode::Char('r') => {
            if matches!(
                infer_state.phase,
                screens::InferPhase::Done | screens::InferPhase::Failed
            ) {
                infer_state.reset();
            } else {
                infer_state.type_char('r');
            }
        }
        KeyCode::Char(c) if infer_state.phase == screens::InferPhase::Editing => {
            infer_state.type_char(c);
        }
        _ => {}
    }
}

pub fn draw(
    frame: &mut Frame<'_>,
    app: &App,
    infer_state: &screens::InferState,
    data: &dyn DataSource,
) {
    draw_with_locale(frame, app, infer_state, data, arkhe_l10n::Locale::active());
}

pub fn draw_with_locale(
    frame: &mut Frame<'_>,
    app: &App,
    infer_state: &screens::InferState,
    data: &dyn DataSource,
    locale: arkhe_l10n::Locale,
) {
    let size = frame.area();
    let conn = data.connection_info();
    if conn.mode == DataSourceMode::Demo {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(1),
                Constraint::Length(3),
                Constraint::Min(10),
                Constraint::Length(1),
            ])
            .split(size);

        render_demo_banner(frame, chunks[0], locale);
        render_tabs(frame, chunks[1], app.screen, locale);
        render_screen(frame, chunks[2], app, infer_state, data, &conn, locale);
        render_status_bar(frame, chunks[3], app, data, &conn, locale);
    } else if conn.mode == DataSourceMode::Disconnected {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(1),
                Constraint::Length(3),
                Constraint::Min(10),
                Constraint::Length(1),
            ])
            .split(size);

        render_disconnected_banner(frame, chunks[0], locale);
        render_tabs(frame, chunks[1], app.screen, locale);
        render_screen(frame, chunks[2], app, infer_state, data, &conn, locale);
        render_status_bar(frame, chunks[3], app, data, &conn, locale);
    } else {
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(3),
                Constraint::Min(10),
                Constraint::Length(1),
            ])
            .split(size);

        render_tabs(frame, chunks[0], app.screen, locale);
        render_screen(frame, chunks[1], app, infer_state, data, &conn, locale);
        render_status_bar(frame, chunks[2], app, data, &conn, locale);
    }
}

fn render_disconnected_banner(frame: &mut Frame<'_>, area: Rect, locale: arkhe_l10n::Locale) {
    let style = Style::default()
        .fg(Palette::FAILED)
        .bg(Palette::SURFACE)
        .add_modifier(Modifier::BOLD);
    let line = Line::from(vec![
        Span::styled(format!(" {} ", ArkheStatus::Failed.symbol()), style),
        Span::styled(arkhe_l10n::t_for(locale, "tui.banner.disconnected"), style),
    ]);
    frame.render_widget(Paragraph::new(line).style(style), area);
}

fn render_demo_banner(frame: &mut Frame<'_>, area: Rect, locale: arkhe_l10n::Locale) {
    let style = Style::default()
        .fg(Palette::PARTIAL)
        .bg(Palette::SURFACE)
        .add_modifier(Modifier::BOLD);
    let line = Line::from(vec![
        Span::styled(format!(" {} ", ArkheStatus::Partial.symbol()), style),
        Span::styled(arkhe_l10n::t_for(locale, "tui.demo.banner"), style),
    ]);
    frame.render_widget(Paragraph::new(line).style(style), area);
}

fn render_tabs(frame: &mut Frame<'_>, area: Rect, current: Screen, locale: arkhe_l10n::Locale) {
    let titles: Vec<Line> = Screen::ALL
        .iter()
        .map(|s| Line::from(format!("[{}] {}", s.index() + 1, s.title_for(locale))))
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

fn render_screen(
    frame: &mut Frame<'_>,
    area: Rect,
    app: &App,
    infer_state: &screens::InferState,
    data: &dyn DataSource,
    conn: &ConnectionInfo,
    locale: arkhe_l10n::Locale,
) {
    match app.screen {
        Screen::Dashboard => {
            screens::dashboard::render_with_context(
                frame,
                area,
                &data.global_state(),
                conn,
                locale,
            );
        }
        Screen::Gates => {
            screens::gates::render_with_locale(frame, area, &data.gates(), locale);
        }
        Screen::WormGraph => {
            let events = data.worm_events(app.wormgraph_limit);
            if app.show_detail {
                let detail_area = centered_rect(70, 50, area);
                let dim = Block::default().style(Style::default().bg(Palette::BG));
                frame.render_widget(dim, area);
                if let Some(ev) = events.get(app.wormgraph_selected) {
                    screens::wormgraph::render_detail_with_locale(frame, detail_area, ev, locale);
                }
            } else {
                screens::wormgraph::render_with_locale(
                    frame,
                    area,
                    &events,
                    app.wormgraph_selected,
                    locale,
                );
            }
        }
        Screen::Invariants => {
            let invariants = data.invariants();
            if app.show_detail {
                let detail_area = centered_rect(70, 30, area);
                let dim = Block::default().style(Style::default().bg(Palette::BG));
                frame.render_widget(dim, area);
                if let Some(inv) = invariants.get(app.invariants_selected) {
                    screens::invariants::render_detail_with_locale(frame, detail_area, inv, locale);
                }
            } else {
                screens::invariants::render_with_locale(
                    frame,
                    area,
                    &invariants,
                    app.invariants_selected,
                    locale,
                );
            }
        }
        Screen::Infer => {
            screens::infer::render_with_context(frame, area, infer_state, conn, locale);
        }
    }
}

pub fn status_bar_hints(screen: Screen) -> &'static str {
    status_bar_hints_for(screen, arkhe_l10n::Locale::active())
}

pub fn status_bar_hints_for(screen: Screen, locale: arkhe_l10n::Locale) -> &'static str {
    match screen {
        Screen::Infer => arkhe_l10n::t_for(locale, "tui.status.hints.infer"),
        Screen::WormGraph | Screen::Invariants => {
            arkhe_l10n::t_for(locale, "tui.status.hints.list")
        }
        _ => arkhe_l10n::t_for(locale, "tui.status.hints.default"),
    }
}

fn render_status_bar(
    frame: &mut Frame<'_>,
    area: Rect,
    app: &App,
    data: &dyn DataSource,
    conn: &ConnectionInfo,
    locale: arkhe_l10n::Locale,
) {
    let state = data.global_state();
    let hints = status_bar_hints_for(app.screen, locale);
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
        Span::styled(hints, Palette::dim()),
    ];

    if app.screen == Screen::Infer {
        spans.push(Span::styled(
            arkhe_l10n::t_for(locale, "tui.status.ctrl_c_quit"),
            Palette::dim(),
        ));
    }

    frame.render_widget(
        Paragraph::new(Line::from(spans)).style(Palette::base()),
        area,
    );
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
        assert_eq!(app.screen, Screen::Dashboard);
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
            .draw(|f| draw(f, &app, &infer_state, &data))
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
}
