use std::sync::atomic::{AtomicUsize, Ordering};

use arkhe_l10n::Locale;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::Terminal;

use arkhe_cli_tui::app::{App, Screen};
use arkhe_cli_tui::data::{
    ConnectionInfo, CostEstimate, DataSource, Gate, GlobalState, InferenceResult, Invariant,
    MockDataSource, TelemetryCapabilities, WormEvent,
};
use arkhe_cli_tui::runner::{draw, draw_with_locale, handle_key, osc52_sequence, status_bar_hints};
use arkhe_cli_tui::screens::infer::action_hints;
use arkhe_cli_tui::screens::{InferPhase, InferState};

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

#[test]
fn tab_and_backtab_switch_screens_from_infer() {
    let data = MockDataSource::demo();
    let mut app = App::new();
    let mut infer = InferState::default();
    app.set_screen(Screen::Infer);

    // Tab wraps from Infer -> Dashboard without quitting
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Tab));
    assert_eq!(app.screen, Screen::Dashboard);
    assert!(!app.should_quit);

    // Back to Infer, then Shift+Tab (BackTab) moves to Invariants
    app.set_screen(Screen::Infer);
    handle_key(
        &mut app,
        &mut infer,
        &data,
        KeyEvent::new(KeyCode::BackTab, KeyModifiers::SHIFT),
    );
    assert_eq!(app.screen, Screen::Invariants);
    assert!(!app.should_quit);
}

#[test]
fn esc_never_terminates_app_from_infer_editing_or_other_phases() {
    let data = MockDataSource::demo();
    let mut app = App::new();
    let mut infer = InferState::default();
    app.set_screen(Screen::Infer);

    // Type a prompt while in Editing
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('h')));
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('i')));
    assert_eq!(infer.prompt, "hi");
    assert_eq!(infer.phase, InferPhase::Editing);

    // Esc in Editing returns to Dashboard and MUST NOT quit
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Esc));
    assert_eq!(app.screen, Screen::Dashboard);
    assert!(!app.should_quit);

    // Move back to Infer, enter Previewing, then Esc resets to Editing without quitting
    app.set_screen(Screen::Infer);
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Enter));
    assert_eq!(infer.phase, InferPhase::Previewing);

    handle_key(&mut app, &mut infer, &data, key(KeyCode::Esc));
    assert_eq!(app.screen, Screen::Infer);
    assert_eq!(infer.phase, InferPhase::Editing);
    assert!(infer.prompt.is_empty());
    assert!(!app.should_quit);

    // Done phase: Esc resets to Editing without quitting
    infer.phase = InferPhase::Done;
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Esc));
    assert_eq!(infer.phase, InferPhase::Editing);
    assert!(!app.should_quit);

    // Failed phase: Esc resets to Editing without quitting
    infer.phase = InferPhase::Failed;
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Esc));
    assert_eq!(infer.phase, InferPhase::Editing);
    assert!(!app.should_quit);
}

#[test]
fn infer_hints_match_key_routing_and_never_advertise_esc_quit() {
    let status_hint = status_bar_hints(Screen::Infer);
    assert!(
        status_hint.contains("Tab") && status_hint.contains("Esc"),
        "status bar hint should advertise Tab and Esc: {status_hint}"
    );
    assert!(
        !status_hint.to_lowercase().contains("sair")
            && !status_hint.to_lowercase().contains("quit"),
        "Screen::Infer status bar hint must not claim Esc quits: {status_hint}"
    );

    for phase in [
        InferPhase::Editing,
        InferPhase::Previewing,
        InferPhase::Done,
        InferPhase::Failed,
    ] {
        let hint = action_hints(phase);
        assert!(
            hint.contains("Tab"),
            "action hint for {phase:?} should advertise Tab: {hint}"
        );
        assert!(
            !hint.to_lowercase().contains("sair") && !hint.to_lowercase().contains("quit"),
            "action hint for {phase:?} must not claim Esc quits: {hint}"
        );
    }

    // Render full Infer frame via TestBackend to verify hints appear on screen
    let data = MockDataSource::demo();
    let mut app = App::new();
    app.set_screen(Screen::Infer);
    let infer = InferState::default();
    let backend = TestBackend::new(120, 30);
    let mut terminal = Terminal::new(backend).expect("test terminal");
    terminal
        .draw(|f| draw(f, &mut app, &infer, &data))
        .expect("draw infer screen");
    let buffer = terminal.backend().buffer();
    let rendered: String = buffer.content().iter().map(|c| c.symbol()).collect();
    assert!(rendered.contains("Tab"));
    assert!(rendered.contains("Esc"));
}

struct CountingDataSource {
    inner: MockDataSource,
    refreshes: AtomicUsize,
}

impl CountingDataSource {
    fn demo() -> Self {
        Self {
            inner: MockDataSource::demo(),
            refreshes: AtomicUsize::new(0),
        }
    }

    fn refresh_count(&self) -> usize {
        self.refreshes.load(Ordering::SeqCst)
    }
}

impl DataSource for CountingDataSource {
    fn connection_info(&self) -> ConnectionInfo {
        self.inner.connection_info()
    }

    fn capabilities(&self) -> TelemetryCapabilities {
        self.inner.capabilities()
    }

    fn refresh(&self) {
        self.refreshes.fetch_add(1, Ordering::SeqCst);
    }

    fn global_state(&self) -> GlobalState {
        self.inner.global_state()
    }

    fn gates(&self) -> Vec<Gate> {
        self.inner.gates()
    }

    fn worm_events(&self, limit: usize) -> Vec<WormEvent> {
        self.inner.worm_events(limit)
    }

    fn invariants(&self) -> Vec<Invariant> {
        self.inner.invariants()
    }

    fn estimate_cost(&self, prompt: &str, capability: &str) -> CostEstimate {
        self.inner.estimate_cost(prompt, capability)
    }

    fn execute(&self, prompt: &str, capability: &str) -> Result<InferenceResult, String> {
        self.inner.execute(prompt, capability)
    }
}

fn render_frame(
    app: &mut App,
    infer: &InferState,
    data: &dyn DataSource,
    locale: Locale,
) -> String {
    let backend = TestBackend::new(140, 32);
    let mut terminal = Terminal::new(backend).expect("create test terminal");
    terminal
        .draw(|f| draw_with_locale(f, app, infer, data, locale))
        .expect("draw frame");
    terminal
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|c| c.symbol())
        .collect()
}

#[test]
fn help_overlay_table_filter_and_hash_copy_in_runner() {
    let data = CountingDataSource::demo();
    let mut app = App::new();
    let mut infer = InferState::default();

    // 1. `?` opens help modal, renders localized keybindings, and `Esc` closes without quitting
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('?')));
    assert!(app.show_help);
    let help_pt = render_frame(&mut app, &infer, &data, Locale::PtBr);
    assert!(help_pt.contains("AJUDA"));
    assert!(help_pt.contains("Ctrl+R"));
    let help_en = render_frame(&mut app, &infer, &data, Locale::EnUs);
    assert!(help_en.contains("HELP"));
    assert!(help_en.contains("OSC 52"));

    handle_key(&mut app, &mut infer, &data, key(KeyCode::Esc));
    assert!(!app.show_help);
    assert!(!app.should_quit);

    // 2. `Ctrl+R` triggers DataSource::refresh() and sets status notice
    handle_key(
        &mut app,
        &mut infer,
        &data,
        KeyEvent::new(KeyCode::Char('r'), KeyModifiers::CONTROL),
    );
    assert_eq!(data.refresh_count(), 1);
    assert!(app.status_notice.is_some());

    // 3. `/` filter on WormGraph isolates typing (`?`, `/`, `q`, `y`), filters rows, and `y` copies full CID
    app.set_screen(Screen::WormGraph);
    let all_events = data.worm_events(app.wormgraph_limit);
    assert!(all_events.len() >= 2, "demo data must have multiple events");
    let target_event = &all_events[all_events.len() - 1];
    app.wormgraph_selected = all_events.len() - 1;

    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('/')));
    assert!(app.filter_active);
    for ch in ['?', '/', 'q', 'y'] {
        handle_key(&mut app, &mut infer, &data, key(KeyCode::Char(ch)));
    }
    assert_eq!(app.filter_query, "?/qy");
    assert!(!app.show_help);
    assert!(!app.should_quit);
    assert!(app.status_notice.is_none());

    // Esc clears active filter without quitting
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Esc));
    assert!(!app.filter_active);
    assert!(app.filter_query.is_empty());
    assert!(!app.should_quit);

    // Filter to a specific event by its CID prefix and verify selection clamping + `y` hash copy
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('/')));
    for ch in target_event.cid.chars().take(12) {
        handle_key(&mut app, &mut infer, &data, key(KeyCode::Char(ch)));
    }
    assert_eq!(app.wormgraph_selected, 0);
    // Commit filter with Enter
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Enter));
    assert!(!app.filter_active);
    assert!(!app.filter_query.is_empty());

    let wg_filtered = render_frame(&mut app, &infer, &data, Locale::EnUs);
    assert!(wg_filtered.contains("Filter /:"));
    assert!(wg_filtered.contains(&format!("#{}", target_event.sequence)));

    // Press `y` to copy full CID and verify status notice + OSC 52 formatting
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('y')));
    let notice = app
        .status_notice
        .as_deref()
        .expect("y must display copied CID in status notice");
    assert!(
        notice.contains(&target_event.cid),
        "status notice must contain full CID {}, got: {notice}",
        target_event.cid
    );
    let osc = osc52_sequence(&target_event.cid);
    assert!(osc.starts_with("\x1b]52;c;") && osc.ends_with('\x07'));

    let wg_with_notice = render_frame(&mut app, &infer, &data, Locale::PtBr);
    assert!(wg_with_notice.contains(&target_event.cid));

    // Esc clears applied filter before quitting
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Esc));
    assert!(app.filter_query.is_empty());
    assert!(!app.should_quit);

    // 4. `/` filter on Invariants filters rows and clamps invariants_selected
    app.set_screen(Screen::Invariants);
    let all_invs = data.invariants();
    assert!(all_invs.len() >= 2);
    app.invariants_selected = all_invs.len() - 1;
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('/')));
    for ch in all_invs[0].id.chars() {
        handle_key(&mut app, &mut infer, &data, key(KeyCode::Char(ch)));
    }
    assert_eq!(app.invariants_selected, 0);
    let inv_filtered = render_frame(&mut app, &infer, &data, Locale::PtBr);
    assert!(inv_filtered.contains("Filtro /:"));
    assert!(inv_filtered.contains(&all_invs[0].id));

    // 5. Screen::Infer typing remains isolated: `?`, `/`, `q`, `y` type characters
    app.set_screen(Screen::Infer);
    assert_eq!(infer.phase, InferPhase::Editing);
    for ch in ['?', '/', 'q', 'y'] {
        handle_key(&mut app, &mut infer, &data, key(KeyCode::Char(ch)));
    }
    assert_eq!(infer.prompt, "?/qy");
    assert!(!app.show_help);
    assert!(!app.filter_active);
    assert!(!app.should_quit);
}
