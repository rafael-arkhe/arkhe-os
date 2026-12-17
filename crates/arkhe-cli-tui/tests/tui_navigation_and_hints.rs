use std::process::Command;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use arkhe_l10n::Locale;
use arkhe_runtime_client::{map_capability_to_intent_type, WorkIntentType};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::style::Modifier;
use ratatui::Terminal;

use arkhe_cli_tui::app::{App, Screen};
use arkhe_cli_tui::data::{
    ArkheStatus, BudgetStatus, ConnectionInfo, CostEstimate, CostVerdict, DataSource, Gate,
    GlobalState, InferenceResult, Invariant, InvariantCategory, MockDataSource,
    TelemetryCapabilities, WormEvent, WormEventKind,
};
use arkhe_cli_tui::runner::{
    apply_infer_command, draw_with_locale, handle_key, poll_pending_inference,
    status_bar_hints_for_context, PendingInference,
};
use arkhe_cli_tui::screens::infer::{action_hints_for_state, INFER_CAPABILITIES};
use arkhe_cli_tui::screens::{InferPhase, InferState};
use arkhe_cli_tui::theme::Palette;

fn render_lines(
    width: u16,
    height: u16,
    app: &App,
    infer: &InferState,
    data: &dyn DataSource,
    locale: Locale,
) -> (Vec<String>, ratatui::buffer::Buffer) {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("create test terminal");
    terminal
        .draw(|f| draw_with_locale(f, app, infer, data, locale))
        .expect("draw frame");
    let buffer = terminal.backend().buffer().clone();
    let lines = (0..height)
        .map(|y| (0..width).map(|x| buffer[(x, y)].symbol()).collect())
        .collect();
    (lines, buffer)
}

#[test]
fn wormgraph_and_invariants_tables_scroll_selected_row_into_view() {
    let mut data = MockDataSource::demo();
    data.capabilities = TelemetryCapabilities::full();
    data.events = (0..40u64)
        .map(|seq| WormEvent {
            sequence: seq,
            kind: WormEventKind::VerifyOk,
            summary: format!("WORM_ROW_{seq:02}"),
            cid: format!("{seq:064x}"),
            timestamp_ns: seq * 1_000,
            payload_hex: None,
        })
        .collect();
    data.invariants = (0..40usize)
        .map(|idx| Invariant {
            id: format!("INV-ROW-{idx:02}"),
            statement: format!("Enunciado da invariante {idx:02}"),
            falsifier: format!("Falsificador {idx:02}"),
            category: InvariantCategory::Safety,
            status: ArkheStatus::Verified,
        })
        .collect();

    let infer = InferState::default();

    // WormGraph: row index 30 must scroll into view in an 80x16 terminal
    let worm_events = data.worm_events(50);
    let expected_worm_summary = worm_events[30].summary.clone();
    let mut app = App::new();
    app.set_screen(Screen::WormGraph);
    app.wormgraph_selected = 30;

    let (worm_lines, worm_buf) = render_lines(80, 16, &app, &infer, &data, Locale::PtBr);
    let worm_text = worm_lines.join("\n");
    assert!(
        worm_text.contains(&expected_worm_summary),
        "selected WormGraph row 30 ({expected_worm_summary}) must be visible in 80x16 viewport:\n{worm_text}"
    );
    let worm_row_y = worm_lines
        .iter()
        .position(|line| line.contains(&expected_worm_summary))
        .expect("locate selected WormGraph row");
    let worm_highlighted = (1..79).any(|x| {
        let cell = &worm_buf[(x, worm_row_y as u16)];
        cell.bg == Palette::SURFACE && cell.modifier.contains(Modifier::BOLD)
    });
    assert!(
        worm_highlighted,
        "selected WormGraph row must be highlighted with Palette::selected()"
    );

    // Invariants: row index 30 must scroll into view in an 80x16 terminal
    let expected_inv_id = data.invariants[30].id.clone();
    app.set_screen(Screen::Invariants);
    app.invariants_selected = 30;

    let (inv_lines, inv_buf) = render_lines(80, 16, &app, &infer, &data, Locale::PtBr);
    let inv_text = inv_lines.join("\n");
    assert!(
        inv_text.contains(&expected_inv_id),
        "selected Invariants row 30 ({expected_inv_id}) must be visible in 80x16 viewport:\n{inv_text}"
    );
    let inv_row_y = inv_lines
        .iter()
        .position(|line| line.contains(&expected_inv_id))
        .expect("locate selected Invariants row");
    let inv_highlighted = (1..79).any(|x| {
        let cell = &inv_buf[(x, inv_row_y as u16)];
        cell.bg == Palette::SURFACE && cell.modifier.contains(Modifier::BOLD)
    });
    assert!(
        inv_highlighted,
        "selected Invariants row must be highlighted with Palette::selected()"
    );
}

#[test]
fn detail_modals_wrap_long_cid_payload_and_falsifier() {
    let cid_64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789ABCDEF";
    assert_eq!(cid_64.len(), 64);
    let payload_hex =
        "deadbeef00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff99887766";
    let falsifier_120 = "FALSIFIER_START_0123456789_alpha_beta_gamma_delta_epsilon_zeta_eta_theta_iota_kappa_lambda_mu_nu_xi_omicron_TAIL_END_120";
    assert_eq!(falsifier_120.len(), 120);

    let mut data = MockDataSource::demo();
    data.capabilities = TelemetryCapabilities::full();
    data.events = vec![WormEvent {
        sequence: 7,
        kind: WormEventKind::Sign,
        summary: "Assinatura de evento".into(),
        cid: cid_64.into(),
        timestamp_ns: 42,
        payload_hex: Some(payload_hex.into()),
    }];
    data.invariants = vec![Invariant {
        id: "INV-WRAP-01".into(),
        statement: "Enunciado completo verificado".into(),
        falsifier: falsifier_120.into(),
        category: InvariantCategory::Cryptography,
        status: ArkheStatus::Verified,
    }];

    let infer = InferState::default();

    // WormGraph detail modal in 80x24
    let mut app = App::new();
    app.set_screen(Screen::WormGraph);
    app.wormgraph_selected = 0;
    app.show_detail = true;

    let (worm_lines, _) = render_lines(80, 24, &app, &infer, &data, Locale::PtBr);
    let worm_compact: String = worm_lines
        .iter()
        .map(|l| l.trim().trim_matches(['│', '┌', '┐', '└', '┘', '─', ' ']))
        .collect();
    assert!(
        worm_compact.contains(cid_64),
        "64-char CID must wrap without truncation in 80x24 modal:\n{}",
        worm_lines.join("\n")
    );
    assert!(
        worm_compact.contains(payload_hex),
        "long hex payload must wrap without truncation in 80x24 modal:\n{}",
        worm_lines.join("\n")
    );
    let cid_lines_count = worm_lines
        .iter()
        .filter(|l| l.contains("0123456789abcdef") || l.contains("89ABCDEF"))
        .count();
    assert!(
        cid_lines_count >= 2,
        "64-char CID should span multiple lines in 80x24 modal:\n{}",
        worm_lines.join("\n")
    );

    // Invariants detail modal in 80x24
    app.set_screen(Screen::Invariants);
    app.invariants_selected = 0;
    app.show_detail = true;

    let (inv_lines, _) = render_lines(80, 24, &app, &infer, &data, Locale::PtBr);
    let inv_compact: String = inv_lines
        .iter()
        .map(|l| l.trim().trim_matches(['│', '┌', '┐', '└', '┘', '─', ' ']))
        .collect();
    assert!(
        inv_compact.contains("FALSIFIER_START_0123456789") && inv_compact.contains("TAIL_END_120"),
        "120-char falsifier must wrap across lines without truncation in 80x24 modal:\n{}",
        inv_lines.join("\n")
    );
    let falsifier_lines_count = inv_lines
        .iter()
        .filter(|l| {
            l.contains("FALSIFIER_START")
                || l.contains("epsilon_zeta")
                || l.contains("TAIL_END_120")
        })
        .count();
    assert!(
        falsifier_lines_count >= 2,
        "120-char falsifier should span multiple lines in 80x24 modal:\n{}",
        inv_lines.join("\n")
    );
}

#[test]
fn status_bar_hints_track_detail_modal_and_capabilities() {
    let full = TelemetryCapabilities::full();
    let none = TelemetryCapabilities::none();

    assert_eq!(
        status_bar_hints_for_context(Screen::WormGraph, true, full, Locale::PtBr),
        arkhe_l10n::t_for(Locale::PtBr, "tui.status.hints.detail")
    );
    assert_eq!(
        status_bar_hints_for_context(Screen::Invariants, true, full, Locale::PtBr),
        arkhe_l10n::t_for(Locale::PtBr, "tui.status.hints.detail")
    );
    assert_eq!(
        status_bar_hints_for_context(Screen::WormGraph, false, none, Locale::PtBr),
        arkhe_l10n::t_for(Locale::PtBr, "tui.status.hints.default")
    );
    assert_eq!(
        status_bar_hints_for_context(Screen::Invariants, false, none, Locale::PtBr),
        arkhe_l10n::t_for(Locale::PtBr, "tui.status.hints.default")
    );

    let infer = InferState::default();

    // Supported WormGraph with open detail modal renders close-modal hint in status bar
    let mut supported_data = MockDataSource::demo();
    supported_data.capabilities = full;
    let mut app = App::new();
    app.set_screen(Screen::WormGraph);
    app.show_detail = true;

    let (lines, _) = render_lines(120, 24, &app, &infer, &supported_data, Locale::PtBr);
    let status_bar = lines.last().expect("status bar row");
    assert!(
        status_bar.contains("[Esc/q] fechar detalhe"),
        "open detail modal must show close-modal hint in status bar: {status_bar}"
    );
    assert!(
        !status_bar.contains("[Enter] detalhe"),
        "open detail modal must not show list Enter hint: {status_bar}"
    );

    // Unsupported WormGraph and Invariants omit [Enter] detalhe
    let mut unsupported_data = MockDataSource::demo();
    unsupported_data.capabilities = none;
    for screen in [Screen::WormGraph, Screen::Invariants] {
        app.set_screen(screen);
        app.show_detail = false;
        let (lines, _) = render_lines(120, 24, &app, &infer, &unsupported_data, Locale::PtBr);
        let status_bar = lines.last().expect("status bar row");
        assert!(
            !status_bar.contains("[Enter] detalhe"),
            "unsupported {screen:?} must omit [Enter] detalhe: {status_bar}"
        );
        assert!(
            status_bar.contains("[q] sair"),
            "unsupported {screen:?} must fall back to default status bar hints: {status_bar}"
        );
    }
}

#[test]
fn infer_hints_capability_cycle_and_prompt_style_match_state() {
    let data = MockDataSource::demo();
    let mut app = App::new();
    app.set_screen(Screen::Infer);

    // 1. Empty placeholder uses Palette::muted() and renders cursor marker in Editing
    let mut infer = InferState::default();
    let (lines, buf) = render_lines(100, 24, &app, &infer, &data, Locale::PtBr);
    let placeholder = arkhe_l10n::t_for(Locale::PtBr, "tui.infer.placeholder.prompt");
    let prompt_y = lines
        .iter()
        .position(|l| l.contains(placeholder))
        .expect("placeholder should render in prompt box");
    let prompt_x = lines[prompt_y]
        .chars()
        .position(|c| c == '(')
        .expect("locate placeholder start");
    assert_eq!(
        buf[(prompt_x as u16, prompt_y as u16)].fg,
        Palette::MUTED,
        "empty prompt placeholder must be styled with Palette::muted()"
    );
    assert!(
        lines[prompt_y].contains('\u{258C}'),
        "Editing prompt should show cursor marker: {}",
        lines[prompt_y]
    );

    // 2. Ctrl+K cycles capabilities in Editing without inserting 'k' into prompt,
    //    and every capability maps cleanly to runtime WorkIntentType.
    let ctrl_k = KeyEvent::new(KeyCode::Char('k'), KeyModifiers::CONTROL);
    let mut observed = vec![infer.capability.clone()];
    for _ in 0..INFER_CAPABILITIES.len() {
        handle_key(&mut app, &mut infer, &data, ctrl_k);
        observed.push(infer.capability.clone());
    }
    assert!(
        infer.prompt.is_empty(),
        "Ctrl+K must not insert characters into prompt, got: {:?}",
        infer.prompt
    );
    assert_eq!(
        &observed[..INFER_CAPABILITIES.len()],
        &INFER_CAPABILITIES
            .iter()
            .map(|s| (*s).to_string())
            .collect::<Vec<_>>()
    );
    assert_eq!(observed.last().map(String::as_str), Some("text_generation"));

    let expected_intents = [
        ("text_generation", WorkIntentType::Simulate), // runtime.rs overrides to DraftDocument
        ("publish", WorkIntentType::Publish),
        ("simulate", WorkIntentType::Simulate),
        ("query", WorkIntentType::QueryKnowledgeBase),
        ("triage", WorkIntentType::TriageReport),
        ("release", WorkIntentType::ReleaseSoftware),
        ("implement", WorkIntentType::Implement),
    ];
    for (cap, expected) in expected_intents {
        assert_eq!(
            map_capability_to_intent_type(cap),
            expected,
            "capability {cap} must map cleanly in map_capability_to_intent_type"
        );
    }

    // 3. Long prompt scrolls horizontally so the tail remains visible
    infer.prompt = format!("{}TAIL_MARKER", "a".repeat(120));
    let (long_lines, _) = render_lines(80, 24, &app, &infer, &data, Locale::PtBr);
    let long_joined = long_lines.join("\n");
    assert!(
        long_joined.contains("TAIL_MARKER"),
        "long prompt must scroll horizontally to keep tail visible:\n{long_joined}"
    );

    // 4. Blocked and ExceedsBudget previews hide Enter: executar
    for verdict in [CostVerdict::Blocked, CostVerdict::ExceedsBudget] {
        let mut blocked = InferState {
            prompt: "prompt bloqueado".into(),
            phase: InferPhase::Previewing,
            estimate: Some(CostEstimate {
                estimated_cost: 5.0,
                budget_available: 1.0,
                verdict,
                unit: "USD",
            }),
            ..InferState::default()
        };
        let hint_pt = action_hints_for_state(&blocked, Locale::PtBr);
        assert!(
            !hint_pt.contains("executar"),
            "blocked preview ({verdict:?}) must not advertise execute: {hint_pt}"
        );
        let (blocked_lines, _) = render_lines(120, 24, &app, &blocked, &data, Locale::PtBr);
        let blocked_text = blocked_lines.join("\n");
        assert!(
            !blocked_text.contains("Enter: executar"),
            "rendered blocked preview ({verdict:?}) must not show Enter: executar:\n{blocked_text}"
        );
        assert!(!blocked.confirm());
    }

    // 5. Executing phase advertises Esc cancel
    let executing = InferState {
        prompt: "em andamento".into(),
        phase: InferPhase::Executing,
        ..InferState::default()
    };
    let exec_hint_pt = action_hints_for_state(&executing, Locale::PtBr);
    assert!(
        exec_hint_pt.contains("Esc"),
        "Executing hint must advertise Esc cancellation: {exec_hint_pt}"
    );
    let (exec_lines, _) = render_lines(120, 24, &app, &executing, &data, Locale::PtBr);
    let exec_text = exec_lines.join("\n");
    assert!(
        exec_text.contains("Esc: cancelar"),
        "rendered Executing screen must advertise Esc: cancelar:\n{exec_text}"
    );
}

struct PanickingWorkerDataSource;

impl DataSource for PanickingWorkerDataSource {
    fn connection_info(&self) -> ConnectionInfo {
        ConnectionInfo::live(
            "http://127.0.0.1:8080",
            Some("http://127.0.0.1:8090".into()),
        )
    }

    fn capabilities(&self) -> TelemetryCapabilities {
        TelemetryCapabilities::full()
    }

    fn global_state(&self) -> GlobalState {
        GlobalState {
            budget: BudgetStatus::from_amounts(0.0, 10.0),
            ..GlobalState::default()
        }
    }

    fn gates(&self) -> Vec<Gate> {
        vec![Gate::verified(0, "Integridade", "ok", [0x11; 32])]
    }

    fn worm_events(&self, _limit: usize) -> Vec<WormEvent> {
        Vec::new()
    }

    fn invariants(&self) -> Vec<Invariant> {
        Vec::new()
    }

    fn estimate_cost(&self, _prompt: &str, _capability: &str) -> CostEstimate {
        CostEstimate {
            estimated_cost: 0.001,
            budget_available: 10.0,
            verdict: CostVerdict::WithinBudget,
            unit: "USD",
        }
    }

    fn execute(&self, _prompt: &str, _capability: &str) -> Result<InferenceResult, String> {
        panic!("simulated worker crash for pt-BR l10n test");
    }
}

#[test]
fn pt_br_startup_and_screens_have_no_obsolete_or_english_copy() {
    // 1. tui.cli.demo_required is deleted; tui.cli.mode_required exists
    assert!(
        !arkhe_l10n::contains_key("tui.cli.demo_required"),
        "obsolete tui.cli.demo_required key must be deleted from catalogs"
    );
    assert!(
        arkhe_l10n::contains_key("tui.cli.mode_required"),
        "tui.cli.mode_required key must exist in catalogs"
    );

    // 2. CLI startup disconnect prints tui.cli.mode_required in pt-BR
    let bin = env!("CARGO_BIN_EXE_arkhe-tui");
    let out = Command::new(bin)
        .args(["--endpoint", "http://127.0.0.1:1"])
        .env("ARKHE_LANG", "pt-BR")
        .output()
        .expect("run arkhe-tui against unreachable endpoint");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--endpoint")
            && stderr.contains("ARKHE_OS_URL")
            && stderr.contains("--demo"),
        "startup disconnect must print tui.cli.mode_required in pt-BR, got:\n{stderr}"
    );
    assert!(
        !stderr.contains("ainda não possui integração"),
        "obsolete demo_required copy must never appear on startup:\n{stderr}"
    );

    // 3. Gates screen in pt-BR has no hardcoded "Gate " row prefix
    let data = MockDataSource::demo();
    let infer = InferState::default();
    let mut app = App::new();
    app.set_screen(Screen::Gates);
    let (gate_lines, _) = render_lines(100, 24, &app, &infer, &data, Locale::PtBr);
    let gate_text = gate_lines.join("\n");
    assert!(
        !gate_text.contains("Gate 0") && !gate_text.contains(" Gate  "),
        "Gates screen in pt-BR must not leak English Gate label:\n{gate_text}"
    );
    assert!(
        gate_text.contains("Portão 0"),
        "Gates screen in pt-BR should render localized row ID:\n{gate_text}"
    );

    // 4. Infer output with formal_verdict and execution_receipt_digest has no hardcoded English labels
    app.set_screen(Screen::Infer);
    let mut done_infer = InferState::default();
    done_infer.complete(InferenceResult {
        output: "resposta verificada".into(),
        model_id: "arkhe-runtime".into(),
        record_hash: [0xAB; 32],
        formal_verdict: Some("ALLOW".into()),
        execution_receipt_digest: Some([0xCD; 32]),
        cost: 0.002,
        input_tokens: 10,
        output_tokens: 20,
        is_demo: false,
    });
    let (infer_lines, _) = render_lines(120, 24, &app, &done_infer, &data, Locale::PtBr);
    let infer_text = infer_lines.join("\n");
    assert!(
        !infer_text.contains("verdict:") && !infer_text.contains("exec_digest:"),
        "Infer output in pt-BR must not leak verdict: or exec_digest::\n{infer_text}"
    );
    assert!(
        infer_text.contains("veredito:") && infer_text.contains("digest exec:"),
        "Infer output in pt-BR must render localized verdict/digest labels:\n{infer_text}"
    );

    // 5. Disconnected inference worker error is localized (never English hardcoded string in pt-BR)
    let worker_ds: Arc<dyn DataSource> = Arc::new(PanickingWorkerDataSource);
    let mut worker_infer = InferState::default();
    let mut pending: Option<PendingInference> = None;
    handle_key(
        &mut app,
        &mut worker_infer,
        worker_ds.as_ref(),
        KeyEvent::new(KeyCode::Char('a'), KeyModifiers::NONE),
    );
    handle_key(
        &mut app,
        &mut worker_infer,
        worker_ds.as_ref(),
        KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
    );
    let cmd = handle_key(
        &mut app,
        &mut worker_infer,
        worker_ds.as_ref(),
        KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
    )
    .expect("execute command");
    apply_infer_command(&mut pending, cmd, &worker_ds);

    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while worker_infer.phase == InferPhase::Executing && std::time::Instant::now() < deadline {
        poll_pending_inference(&mut pending, &mut worker_infer);
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(worker_infer.phase, InferPhase::Failed);
    let err_msg = worker_infer.error.as_deref().unwrap_or("");
    assert!(
        !err_msg.contains("inference worker disconnected"),
        "worker disconnect error must not be hardcoded English: {err_msg}"
    );
    assert!(
        err_msg.contains("Worker de inferência desconectado")
            || err_msg.contains("Inference worker disconnected"),
        "worker disconnect error should come from arkhe-l10n catalog: {err_msg}"
    );
}
