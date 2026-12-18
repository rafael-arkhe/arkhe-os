use arkhe_l10n::Locale;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::Terminal;

use arkhe_cli_tui::app::{App, Screen};
use arkhe_cli_tui::data::{DataSource, InferenceResult, MockDataSource, TelemetryCapabilities};
use arkhe_cli_tui::runner::{
    draw, draw_with_locale, handle_key, status_bar_hints, status_bar_hints_for_context,
};
use arkhe_cli_tui::screens::infer::{
    action_hints, action_hints_for_state, PROMPT_HISTORY_CAPACITY, SUPPORTED_CAPABILITIES,
};
use arkhe_cli_tui::screens::{InferPhase, InferState, PromptHistoryEntry};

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

fn ctrl(ch: char) -> KeyEvent {
    KeyEvent::new(KeyCode::Char(ch), KeyModifiers::CONTROL)
}

fn render_infer_80x24(
    app: &mut App,
    infer: &InferState,
    data: &dyn DataSource,
    locale: Locale,
) -> String {
    let backend = TestBackend::new(80, 24);
    let mut terminal = Terminal::new(backend).expect("test terminal 80x24");
    terminal
        .draw(|f| draw_with_locale(f, app, infer, data, locale))
        .expect("draw infer 80x24");
    terminal
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|c| c.symbol())
        .collect()
}

#[test]
fn infer_output_modal_scrolls_and_closes_without_quitting() {
    let data = MockDataSource::demo();
    let mut app = App::new();
    app.set_screen(Screen::Infer);

    let mut infer = InferState {
        prompt: "prompt longo para inspecionar".into(),
        cursor: 29,
        capability: SUPPORTED_CAPABILITIES[1].into(),
        ..InferState::default()
    };

    // 1. Fase Done com saída multilinha que excede a viewport compacta de 80x24
    let completion_tail = "MARCADOR_FINAL_SAIDA_4242";
    let multiline_output = (1..=26)
        .map(|i| format!("Linha {i:02}: resposta detalhada da inferencia"))
        .chain(std::iter::once(completion_tail.to_string()))
        .collect::<Vec<_>>()
        .join("\n");
    infer.complete(InferenceResult {
        output: multiline_output,
        model_id: "arkhe-test-model".into(),
        record_hash: [0xAB; 32],
        formal_verdict: Some("VERIFIED".into()),
        execution_receipt_digest: Some([0xCD; 32]),
        cost: 0.0042,
        input_tokens: 12,
        output_tokens: 240,
        is_demo: false,
    });
    assert_eq!(infer.phase, InferPhase::Done);

    // Dicas localizadas (modal fechado) em pt-BR e en-US
    let closed_status_pt =
        status_bar_hints_for_context(&app, TelemetryCapabilities::full(), &infer, Locale::PtBr);
    let closed_status_en =
        status_bar_hints_for_context(&app, TelemetryCapabilities::full(), &infer, Locale::EnUs);
    let closed_action_pt = action_hints_for_state(&infer, Locale::PtBr);
    let closed_action_en = action_hints_for_state(&infer, Locale::EnUs);
    assert!(
        closed_status_pt.contains("[o] ver saída"),
        "{closed_status_pt}"
    );
    assert!(
        closed_status_en.contains("[o] inspect output"),
        "{closed_status_en}"
    );
    assert!(
        closed_action_pt.contains("o: ver saída") && closed_action_pt.contains("Enter: repetir"),
        "{closed_action_pt}"
    );
    assert!(
        closed_action_en.contains("o: inspect output") && closed_action_en.contains("Enter: retry"),
        "{closed_action_en}"
    );

    // Sem modal aberto, a cauda da saída multilinha fica cortada na viewport 80x24
    let compact_frame = render_infer_80x24(&mut app, &infer, &data, Locale::PtBr);
    assert!(compact_frame.contains("Linha 01:"));
    assert!(!compact_frame.contains(completion_tail));

    // Pressionar `o` abre o modal de saída
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('o')));
    assert!(app.show_detail);
    assert_eq!(app.detail_scroll, 0);

    // Dicas localizadas (modal aberto) em pt-BR e en-US
    let open_status_pt =
        status_bar_hints_for_context(&app, TelemetryCapabilities::full(), &infer, Locale::PtBr);
    let open_status_en =
        status_bar_hints_for_context(&app, TelemetryCapabilities::full(), &infer, Locale::EnUs);
    assert!(
        open_status_pt.contains("rolar")
            && open_status_pt.contains("Esc/q")
            && open_status_pt.contains("fechar"),
        "{open_status_pt}"
    );
    assert!(
        open_status_en.contains("scroll")
            && open_status_en.contains("Esc/q")
            && open_status_en.contains("close"),
        "{open_status_en}"
    );

    let modal_top = render_infer_80x24(&mut app, &infer, &data, Locale::PtBr);
    assert!(modal_top.contains("Linha 01:"));
    assert!(modal_top.contains("Linha 15:"));
    assert!(!modal_top.contains(completion_tail));

    // Rolar com Down e `j` revela o final da resposta e os hashes de proveniência
    let mut found_tail = false;
    for step in 0..25 {
        let down_key = if step % 2 == 0 {
            KeyCode::Down
        } else {
            KeyCode::Char('j')
        };
        handle_key(&mut app, &mut infer, &data, key(down_key));
        let scrolled = render_infer_80x24(&mut app, &infer, &data, Locale::PtBr);
        if scrolled.contains(completion_tail) {
            found_tail = true;
            break;
        }
    }
    assert!(
        found_tail,
        "modal deve rolar até o final da resposta multilinha"
    );
    let scroll_after_down = app.detail_scroll;
    assert!(scroll_after_down > 0);

    // Up e `k` rolam de volta para cima
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Up));
    assert_eq!(app.detail_scroll, scroll_after_down - 1);
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('k')));
    assert_eq!(app.detail_scroll, scroll_after_down.saturating_sub(2));

    // Esc fecha apenas o modal: preserva Done, prompt e !should_quit
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Esc));
    assert!(!app.show_detail);
    assert_eq!(app.detail_scroll, 0);
    assert_eq!(infer.phase, InferPhase::Done);
    assert_eq!(infer.prompt, "prompt longo para inspecionar");
    assert!(!app.should_quit);

    // 2. Fase Failed com payload de erro multilinha: `o` abre, rola, `q` fecha sem sair
    let err_tail = "ERRO_CAUDA_DETALHADA_9191";
    let multiline_err = (1..=24)
        .map(|i| format!("erro linha {i:02}: detalhe HTTP completo do runtime"))
        .chain(std::iter::once(err_tail.to_string()))
        .collect::<Vec<_>>()
        .join("\n");
    infer.result = None;
    infer.fail(multiline_err);
    assert_eq!(infer.phase, InferPhase::Failed);

    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('o')));
    assert!(app.show_detail);

    let err_top = render_infer_80x24(&mut app, &infer, &data, Locale::EnUs);
    assert!(err_top.contains("erro linha 01:"));
    assert!(!err_top.contains(err_tail));

    let mut found_err_tail = false;
    for _ in 0..20 {
        handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('j')));
        let scrolled = render_infer_80x24(&mut app, &infer, &data, Locale::EnUs);
        if scrolled.contains(err_tail) {
            found_err_tail = true;
            break;
        }
    }
    assert!(
        found_err_tail,
        "modal de erro deve rolar até o fim do payload"
    );

    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('q')));
    assert!(!app.show_detail);
    assert_eq!(infer.phase, InferPhase::Failed);
    assert_eq!(infer.prompt, "prompt longo para inspecionar");
    assert!(!app.should_quit);
}

#[test]
fn infer_history_recalls_prompt_and_capability_after_reset() {
    let data = MockDataSource::demo();
    let mut app = App::new();
    let mut infer = InferState::default();
    app.set_screen(Screen::Infer);

    let submit_run = |app: &mut App, infer: &mut InferState, text: &str, cap_cycles: usize| {
        for _ in 0..cap_cycles {
            handle_key(app, infer, &data, ctrl('k'));
        }
        for ch in text.chars() {
            handle_key(app, infer, &data, key(KeyCode::Char(ch)));
        }
        handle_key(app, infer, &data, key(KeyCode::Enter));
        assert_eq!(infer.phase, InferPhase::Previewing);
        let cmd = handle_key(app, infer, &data, key(KeyCode::Enter));
        assert!(
            cmd.is_some(),
            "confirmar preview deve emitir InferCommand::Execute"
        );
        assert_eq!(infer.phase, InferPhase::Executing);
        infer.complete(InferenceResult {
            output: format!("ok:{text}"),
            model_id: "demo-model".into(),
            record_hash: [0x11; 32],
            formal_verdict: None,
            execution_receipt_digest: None,
            cost: 0.001,
            input_tokens: 2,
            output_tokens: 4,
            is_demo: true,
        });
        assert_eq!(infer.phase, InferPhase::Done);
    };

    // Submete primeiro prompt com capacidade SUPPORTED_CAPABILITIES[1]
    submit_run(&mut app, &mut infer, "primeiro prompt", 1);
    assert_eq!(infer.capability, SUPPORTED_CAPABILITIES[1]);

    // `e` em Done volta a Editing preservando prompt, cursor e capacidade
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('e')));
    assert_eq!(infer.phase, InferPhase::Editing);
    assert_eq!(infer.prompt, "primeiro prompt");
    assert_eq!(infer.cursor, "primeiro prompt".chars().count());
    assert_eq!(infer.capability, SUPPORTED_CAPABILITIES[1]);

    // Volta a Done e testa Backspace preservando prompt, cursor e capacidade
    infer.phase = InferPhase::Done;
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Backspace));
    assert_eq!(infer.phase, InferPhase::Editing);
    assert_eq!(infer.prompt, "primeiro prompt");
    assert_eq!(infer.capability, SUPPORTED_CAPABILITIES[1]);

    // `Enter` em Done/Failed reexecuta estimate_cost e entra em Previewing
    infer.phase = InferPhase::Failed;
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Enter));
    assert_eq!(infer.phase, InferPhase::Previewing);
    assert!(infer.estimate.is_some());
    assert_eq!(infer.prompt, "primeiro prompt");
    assert_eq!(infer.capability, SUPPORTED_CAPABILITIES[1]);

    // `r` limpa a entrada ativa mas preserva o histórico em memória
    infer.phase = InferPhase::Done;
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('r')));
    assert_eq!(infer.phase, InferPhase::Editing);
    assert!(infer.prompt.is_empty());
    assert_eq!(infer.cursor, 0);
    assert_eq!(infer.capability, SUPPORTED_CAPABILITIES[0]);
    assert_eq!(infer.history.len(), 1);

    // Submete segundo prompt com capacidade SUPPORTED_CAPABILITIES[2]
    submit_run(&mut app, &mut infer, "segundo prompt", 2);
    assert_eq!(infer.history.len(), 2);

    // `r` limpa novamente; `Up` recupera segundo prompt e depois primeiro prompt com suas capacidades
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('r')));
    assert!(infer.prompt.is_empty());

    handle_key(&mut app, &mut infer, &data, key(KeyCode::Up));
    assert_eq!(infer.prompt, "segundo prompt");
    assert_eq!(infer.cursor, "segundo prompt".chars().count());
    assert_eq!(infer.capability, SUPPORTED_CAPABILITIES[2]);

    handle_key(&mut app, &mut infer, &data, key(KeyCode::Up));
    assert_eq!(infer.prompt, "primeiro prompt");
    assert_eq!(infer.cursor, "primeiro prompt".chars().count());
    assert_eq!(infer.capability, SUPPORTED_CAPABILITIES[1]);

    // `Down` avança de volta ao segundo prompt e depois limpa ao passar do mais recente
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Down));
    assert_eq!(infer.prompt, "segundo prompt");
    assert_eq!(infer.capability, SUPPORTED_CAPABILITIES[2]);

    handle_key(&mut app, &mut infer, &data, key(KeyCode::Down));
    assert!(infer.prompt.is_empty());
    assert_eq!(infer.cursor, 0);
    assert_eq!(infer.history_cursor, None);

    // Limite estrito de 20 entradas no histórico em memória
    for i in 0..25 {
        handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('r')));
        infer.prompt = format!("prompt-{i:02}");
        infer.cursor = infer.prompt.chars().count();
        infer.capability = SUPPORTED_CAPABILITIES[i % SUPPORTED_CAPABILITIES.len()].into();
        let est = data.estimate_cost(&infer.prompt, &infer.capability);
        infer.request_preview(est);
        assert!(infer.confirm());
        infer.phase = InferPhase::Done;
    }
    assert_eq!(infer.history.len(), PROMPT_HISTORY_CAPACITY);
    assert_eq!(
        infer.history.front(),
        Some(&PromptHistoryEntry {
            prompt: "prompt-05".into(),
            capability: SUPPORTED_CAPABILITIES[5 % SUPPORTED_CAPABILITIES.len()].into(),
        })
    );
    assert_eq!(
        infer.history.back(),
        Some(&PromptHistoryEntry {
            prompt: "prompt-24".into(),
            capability: SUPPORTED_CAPABILITIES[24 % SUPPORTED_CAPABILITIES.len()].into(),
        })
    );
}
