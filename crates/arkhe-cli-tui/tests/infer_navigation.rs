use std::sync::atomic::{AtomicUsize, Ordering};

use arkhe_l10n::Locale;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::Terminal;

use arkhe_cli_tui::app::{App, Screen};
use arkhe_cli_tui::data::{
    ConnectionInfo, CostEstimate, CostVerdict, DataSource, Gate, GlobalState, InferenceResult,
    Invariant, MockDataSource, TelemetryCapabilities, WormEvent,
};
use arkhe_cli_tui::runner::{
    draw, draw_with_locale, handle_key, osc52_sequence, status_bar_hints,
    status_bar_hints_for_context,
};
use arkhe_cli_tui::screens::infer::{action_hints, action_hints_for_state, SUPPORTED_CAPABILITIES};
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

struct BudgetExceededDataSource;

impl DataSource for BudgetExceededDataSource {
    fn global_state(&self) -> GlobalState {
        GlobalState::default()
    }

    fn gates(&self) -> Vec<Gate> {
        Vec::new()
    }

    fn worm_events(&self, _limit: usize) -> Vec<WormEvent> {
        Vec::new()
    }

    fn invariants(&self) -> Vec<Invariant> {
        Vec::new()
    }

    fn estimate_cost(&self, _prompt: &str, _capability: &str) -> CostEstimate {
        CostEstimate {
            estimated_cost: 99.0,
            budget_available: 1.0,
            verdict: CostVerdict::ExceedsBudget,
            unit: "USD",
        }
    }

    fn execute(&self, _prompt: &str, _capability: &str) -> Result<InferenceResult, String> {
        unreachable!("fail-closed retry must never execute when budget is exceeded")
    }
}

fn render_frame(
    app: &mut App,
    infer: &InferState,
    data: &dyn DataSource,
    locale: Locale,
) -> String {
    render_infer_frame(140, 32, app, infer, data, locale)
}

fn render_infer_frame(
    width: u16,
    height: u16,
    app: &mut App,
    infer: &InferState,
    data: &dyn DataSource,
    locale: Locale,
) -> String {
    let backend = TestBackend::new(width, height);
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

fn sample_result(output: String) -> InferenceResult {
    InferenceResult {
        output,
        model_id: "arkhe-test-model".into(),
        record_hash: [0xAB; 32],
        formal_verdict: Some("VERIFIED".into()),
        execution_receipt_digest: Some([0xCD; 32]),
        cost: 0.001234,
        input_tokens: 12,
        output_tokens: 34,
        is_demo: false,
    }
}

fn seed_phase_state(phase: InferPhase) -> InferState {
    let prompt = "analisar invariante de contencao".to_string();
    let cursor = 14;
    let capability = SUPPORTED_CAPABILITIES[2].to_string(); // triage_report
    let mut state = InferState {
        prompt,
        cursor,
        capability,
        estimate: Some(CostEstimate {
            estimated_cost: 0.002,
            budget_available: 5.0,
            verdict: CostVerdict::WithinBudget,
            unit: "USD",
        }),
        output_scroll: 4,
        ..InferState::default()
    };
    match phase {
        InferPhase::Done => {
            state.complete(sample_result("ok".into()));
            state.output_scroll = 4;
        }
        InferPhase::Failed => {
            state.fail("HTTP 503: runtime indisponivel".into());
            state.output_scroll = 4;
        }
        _ => panic!("expected Done or Failed"),
    }
    state
}

#[test]
fn done_and_failed_preserve_prompt_on_edit_and_retry() {
    let data = MockDataSource::demo();
    let exceeded = BudgetExceededDataSource;
    let mut app = App::new();
    app.set_screen(Screen::Infer);

    for phase in [InferPhase::Done, InferPhase::Failed] {
        // 1. e, Backspace, and Esc return to Editing preserving prompt, cursor, and capability
        for edit_key in [KeyCode::Char('e'), KeyCode::Backspace, KeyCode::Esc] {
            let mut infer = seed_phase_state(phase);
            let cmd = handle_key(&mut app, &mut infer, &data, key(edit_key));
            assert!(cmd.is_none());
            assert_eq!(app.screen, Screen::Infer);
            assert!(!app.should_quit);
            assert_eq!(infer.phase, InferPhase::Editing);
            assert_eq!(infer.prompt, "analisar invariante de contencao");
            assert_eq!(infer.cursor, 14);
            assert_eq!(infer.capability, SUPPORTED_CAPABILITIES[2]);
            assert!(infer.estimate.is_none());
            assert!(infer.result.is_none());
            assert!(infer.error.is_none());
            assert_eq!(infer.output_scroll, 0);
        }

        // 2. Enter retries through Previewing with a fresh CostEstimate and same prompt/capability
        let mut infer = seed_phase_state(phase);
        let cmd = handle_key(&mut app, &mut infer, &data, key(KeyCode::Enter));
        assert!(
            cmd.is_none(),
            "Enter in {phase:?} must enter Previewing, never execute directly"
        );
        assert_eq!(infer.phase, InferPhase::Previewing);
        assert!(infer.estimate.is_some());
        assert!(infer.result.is_none());
        assert!(infer.error.is_none());
        assert_eq!(infer.output_scroll, 0);
        assert_eq!(infer.prompt, "analisar invariante de contencao");
        assert_eq!(infer.cursor, 14);
        assert_eq!(infer.capability, SUPPORTED_CAPABILITIES[2]);

        // 3. Fail-closed invariant: retry with ExceedsBudget verdict blocks subsequent Enter execution
        let mut blocked_infer = seed_phase_state(phase);
        assert!(handle_key(&mut app, &mut blocked_infer, &exceeded, key(KeyCode::Enter)).is_none());
        assert_eq!(blocked_infer.phase, InferPhase::Previewing);
        assert!(!blocked_infer.can_confirm());
        assert!(
            handle_key(&mut app, &mut blocked_infer, &exceeded, key(KeyCode::Enter)).is_none(),
            "ExceedsBudget after retry must remain blocked"
        );
        assert_eq!(blocked_infer.phase, InferPhase::Previewing);

        // 4. Explicit 'r' performs full reset
        let mut reset_infer = seed_phase_state(phase);
        let _ = handle_key(&mut app, &mut reset_infer, &data, key(KeyCode::Char('r')));
        assert_eq!(reset_infer.phase, InferPhase::Editing);
        assert!(reset_infer.prompt.is_empty());
        assert_eq!(reset_infer.cursor, 0);
        assert_eq!(reset_infer.capability, SUPPORTED_CAPABILITIES[0]);
        assert!(reset_infer.estimate.is_none());
        assert!(reset_infer.result.is_none());
        assert!(reset_infer.error.is_none());
        assert_eq!(reset_infer.output_scroll, 0);

        // 5. Action hints and status bar hints in pt-BR and en-US advertise edit, retry, scroll, reset
        let hint_state = seed_phase_state(phase);
        let action_pt = action_hints_for_state(&hint_state, Locale::PtBr);
        let action_en = action_hints_for_state(&hint_state, Locale::EnUs);
        let status_pt = status_bar_hints_for_context(
            &app,
            TelemetryCapabilities::full(),
            &hint_state,
            Locale::PtBr,
        );
        let status_en = status_bar_hints_for_context(
            &app,
            TelemetryCapabilities::full(),
            &hint_state,
            Locale::EnUs,
        );

        for (label, text) in [("action_pt", &action_pt), ("status_pt", &status_pt)] {
            assert!(
                text.contains("voltar a editar")
                    && text.contains("repetir")
                    && text.contains("rolar")
                    && text.contains("reiniciar"),
                "{label} ({phase:?}) missing expected pt-BR hints: {text}"
            );
            assert!(
                !text.to_lowercase().contains("sair"),
                "{label} ({phase:?}) must not advertise quit on Esc: {text}"
            );
        }
        for (label, text) in [("action_en", &action_en), ("status_en", &status_en)] {
            assert!(
                text.contains("edit prompt")
                    && text.contains("retry")
                    && text.contains("scroll")
                    && text.contains("reset"),
                "{label} ({phase:?}) missing expected en-US hints: {text}"
            );
            assert!(
                !text.to_lowercase().contains("quit"),
                "{label} ({phase:?}) must not advertise quit on Esc: {text}"
            );
        }
    }
}

#[test]
fn infer_output_scrolls_long_response_and_error_on_24_row_terminal() {
    let data = MockDataSource::demo();
    let mut app = App::new();
    app.set_screen(Screen::Infer);

    // 1. Multi-line completion in Done phase on 80x24 terminal
    let mut infer = InferState {
        prompt: "gerar relatorio longo".into(),
        cursor: 21,
        capability: SUPPORTED_CAPABILITIES[1].into(),
        ..InferState::default()
    };
    let long_output = (1..=16)
        .map(|i| {
            if i == 16 {
                format!("LINE_{i:02}_FINAL_COMPLETION_SENTINEL")
            } else {
                format!("LINE_{i:02}_COMPLETION_BODY")
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    infer.complete(sample_result(long_output));
    assert_eq!(infer.output_scroll, 0);

    let initial_done = render_infer_frame(80, 24, &mut app, &infer, &data, Locale::EnUs);
    assert!(
        initial_done.contains("LINE_01_COMPLETION_BODY"),
        "first completion line should be visible at scroll 0: {initial_done}"
    );
    assert!(
        !initial_done.contains("LINE_16_FINAL_COMPLETION_SENTINEL"),
        "tail completion line should be clipped at scroll 0 on 24-row terminal"
    );
    assert!(
        initial_done.contains("OUTPUT [1-"),
        "Output title should show scroll indicator when content overflows: {initial_done}"
    );

    // Scroll down with Down, j, and PageDown until the final line and cost are visible
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Down));
    assert_eq!(infer.output_scroll, 1);
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('j')));
    assert_eq!(infer.output_scroll, 2);
    handle_key(&mut app, &mut infer, &data, key(KeyCode::PageDown));
    assert!(infer.output_scroll > 2);

    let mut reached_tail = false;
    for _ in 0..20 {
        let rendered = render_infer_frame(80, 24, &mut app, &infer, &data, Locale::EnUs);
        if rendered.contains("LINE_16_FINAL_COMPLETION_SENTINEL") && rendered.contains("0.001234") {
            reached_tail = true;
            break;
        }
        handle_key(&mut app, &mut infer, &data, key(KeyCode::Down));
    }
    assert!(
        reached_tail,
        "scrolling down must reveal clipped completion tail and cost metadata on 24-row terminal"
    );

    // Scroll back up to top with PageUp, Up, and k
    for _ in 0..10 {
        handle_key(&mut app, &mut infer, &data, key(KeyCode::PageUp));
    }
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Up));
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('k')));
    assert_eq!(infer.output_scroll, 0);
    let top_again = render_infer_frame(80, 24, &mut app, &infer, &data, Locale::EnUs);
    assert!(top_again.contains("LINE_01_COMPLETION_BODY"));

    // 2. Long multi-line HTTP error payload in Failed phase on 80x24 terminal
    let long_error = (1..=16)
        .map(|i| {
            if i == 1 {
                "HTTP 502 Bad Gateway: upstream runtime error".to_string()
            } else if i == 16 {
                "HTTP_ERROR_TAIL_SENTINEL: retryable backend timeout".to_string()
            } else {
                format!("error_detail_line_{i:02}: gateway trace context")
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    infer.fail(long_error);
    assert_eq!(infer.phase, InferPhase::Failed);
    assert_eq!(infer.output_scroll, 0);

    let initial_err = render_infer_frame(80, 24, &mut app, &infer, &data, Locale::PtBr);
    assert!(initial_err.contains("HTTP 502 Bad Gateway"));
    assert!(
        !initial_err.contains("HTTP_ERROR_TAIL_SENTINEL"),
        "tail error line should be clipped at scroll 0 on 24-row terminal"
    );
    assert!(
        initial_err.contains("SAÍDA [1-"),
        "Output title in pt-BR should show scroll indicator when error overflows: {initial_err}"
    );

    let mut reached_err_tail = false;
    for _ in 0..20 {
        handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('j')));
        let rendered = render_infer_frame(80, 24, &mut app, &infer, &data, Locale::PtBr);
        if rendered.contains("HTTP_ERROR_TAIL_SENTINEL") {
            reached_err_tail = true;
            break;
        }
    }
    assert!(
        reached_err_tail,
        "scrolling down with j/Down must reveal clipped HTTP error tail on 24-row terminal"
    );

    // Returning to Editing resets output_scroll while preserving prompt and capability
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('e')));
    assert_eq!(infer.phase, InferPhase::Editing);
    assert_eq!(infer.output_scroll, 0);
    assert_eq!(infer.prompt, "gerar relatorio longo");
    assert_eq!(infer.capability, SUPPORTED_CAPABILITIES[1]);
}
