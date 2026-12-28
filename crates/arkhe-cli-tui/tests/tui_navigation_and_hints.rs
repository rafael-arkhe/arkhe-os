use std::net::TcpListener;
use std::process::Command;

use arkhe_l10n::Locale;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::Terminal;

use arkhe_cli_tui::app::{App, PendingConfirmModal, Screen};
use arkhe_cli_tui::data::{
    ArkheStatus, CostEstimate, CostVerdict, DataSource, InferenceResult, Invariant,
    InvariantCategory, MockDataSource, TelemetryCapabilities, WormEvent, WormEventKind,
};
use arkhe_cli_tui::interaction::{
    resolve_copy_payload, resolve_key, CopyKind, KeyAction, TuiSnapshot, UiKeyContext,
};
use arkhe_cli_tui::runner::{
    draw_with_locale, handle_key, status_bar_hints_for_context, InferCommand,
};
use arkhe_cli_tui::screens::infer::{action_hints_for_state, SUPPORTED_CAPABILITIES};
use arkhe_cli_tui::screens::usf::{
    detect_dag_cycles, USF_FREEZE_GATE_STATUS, USF_UI_AUTHORITY_NOTICE,
};
use arkhe_cli_tui::screens::{InferPhase, InferState, UsfCriticalAction, UsfSubView};
use arkhe_cli_tui::theme::Palette;

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn ctrl(ch: char) -> KeyEvent {
    KeyEvent::new(KeyCode::Char(ch), KeyModifiers::CONTROL)
}

fn render_frame(
    width: u16,
    height: u16,
    app: &mut App,
    infer_state: &InferState,
    data: &dyn DataSource,
    locale: Locale,
) -> (String, ratatui::buffer::Buffer, (u16, u16)) {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("create test terminal");
    terminal
        .draw(|f| draw_with_locale(f, app, infer_state, data, locale))
        .expect("draw frame");
    let cursor = terminal
        .get_cursor_position()
        .map(|p| (p.x, p.y))
        .unwrap_or((0, 0));
    let buffer = terminal.backend().buffer().clone();
    let text: String = buffer.content().iter().map(|c| c.symbol()).collect();
    (text, buffer, cursor)
}

fn mock_with_many_rows() -> MockDataSource {
    let mut data = MockDataSource::demo();
    data.events = (1..=50)
        .map(|seq| WormEvent {
            sequence: seq,
            kind: WormEventKind::VerifyOk,
            summary: format!("evento wormgraph numero {seq:02}"),
            cid: format!("bafkr4i{seq:040x}"),
            timestamp_ns: 1_700_000_000_000_000_000 + seq * 1_000,
            payload_hex: Some(format!("payload-{seq:02}-{}", "ab".repeat(90))),
        })
        .collect();
    data.invariants = (1..=40)
        .map(|idx| Invariant {
            id: format!("INV-TEST-{idx:02}"),
            statement: format!("Enunciado detalhado da invariante numero {idx:02}"),
            falsifier: format!("Falsificador detalhado da invariante numero {idx:02}"),
            category: InvariantCategory::Auditability,
            status: ArkheStatus::Verified,
        })
        .collect();
    data.capabilities = TelemetryCapabilities::full();
    data
}

#[test]
fn persisted_table_state_scrolls_down_and_up_smoothly() {
    let data = mock_with_many_rows();
    let mut app = App::new();
    let mut infer = InferState::default();

    // 1. WormGraph: desce até a linha 30 e verifica que a linha 30 fica visível e offset > 0
    app.set_screen(Screen::WormGraph);
    let _ = render_frame(90, 14, &mut app, &infer, &data, Locale::PtBr);
    assert_eq!(app.wormgraph_table_state.offset(), 0);

    for _ in 0..30 {
        handle_key(&mut app, &mut infer, &data, key(KeyCode::Down));
        let _ = render_frame(90, 14, &mut app, &infer, &data, Locale::PtBr);
    }

    let (rendered_at_30, _, _) = render_frame(90, 14, &mut app, &infer, &data, Locale::PtBr);
    let offset_at_30 = app.wormgraph_table_state.offset();
    assert_eq!(app.wormgraph_selected, 30);
    assert_eq!(app.wormgraph_table_state.selected(), Some(30));
    assert!(
        offset_at_30 > 0,
        "offset do WormGraph deve avançar ao navegar para a linha 30"
    );
    // MockDataSource retorna eventos em ordem reversa: índice 30 corresponde à sequência 20.
    assert!(
        rendered_at_30.contains("#20"),
        "linha selecionada #20 deve estar visível no viewport após rolagem: {rendered_at_30}"
    );

    // Sobe 2 linhas dentro do viewport atual: o offset não deve recentralizar bruscamente.
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Up));
    let _ = render_frame(90, 14, &mut app, &infer, &data, Locale::PtBr);
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Up));
    let (rendered_at_28, _, _) = render_frame(90, 14, &mut app, &infer, &data, Locale::PtBr);

    assert_eq!(app.wormgraph_selected, 28);
    assert_eq!(app.wormgraph_table_state.selected(), Some(28));
    assert_eq!(
        app.wormgraph_table_state.offset(),
        offset_at_30,
        "subir dentro do viewport visível deve preservar o offset sem saltos"
    );
    assert!(rendered_at_28.contains("#22"));

    // 2. Invariants: desce até a linha 30 e sobe mantendo o offset estável
    app.set_screen(Screen::Invariants);
    let _ = render_frame(90, 14, &mut app, &infer, &data, Locale::PtBr);
    for _ in 0..30 {
        handle_key(&mut app, &mut infer, &data, key(KeyCode::Down));
        let _ = render_frame(90, 14, &mut app, &infer, &data, Locale::PtBr);
    }

    let (inv_at_30, _, _) = render_frame(90, 14, &mut app, &infer, &data, Locale::PtBr);
    let inv_offset_at_30 = app.invariants_table_state.offset();
    assert_eq!(app.invariants_selected, 30);
    assert_eq!(app.invariants_table_state.selected(), Some(30));
    assert!(inv_offset_at_30 > 0);
    assert!(
        inv_at_30.contains("INV-TEST-31"),
        "invariante selecionada deve estar visível após rolagem: {inv_at_30}"
    );

    handle_key(&mut app, &mut infer, &data, key(KeyCode::Up));
    let _ = render_frame(90, 14, &mut app, &infer, &data, Locale::PtBr);
    assert_eq!(app.invariants_selected, 29);
    assert_eq!(app.invariants_table_state.offset(), inv_offset_at_30);
}

#[test]
fn wrapped_detail_modal_scrolls_overflowing_payload() {
    let mut data = MockDataSource::demo();
    let tail_marker = "CAUDA_FINAL_MODAL_9999";
    let long_payload = format!("{} {tail_marker}", "deadbeef0123456789 ".repeat(28));
    data.events = vec![WormEvent {
        sequence: 901,
        kind: WormEventKind::VerifyFail,
        summary: "Resumo longo que também quebra linha no modal de detalhe".into(),
        cid: "bafkr4i0123456789abcdef0123456789abcdef0123456789abcdef0123456789".into(),
        timestamp_ns: 1_700_000_901_000_000_000,
        payload_hex: Some(long_payload),
    }];

    let inv_tail = "FALSIFICADOR_CAUDA_8888";
    data.invariants = vec![Invariant {
        id: "INV-WRAP-01".into(),
        statement: format!("{} {}", "enunciado extenso ".repeat(14), "MEIO_INV"),
        falsifier: format!("{} {inv_tail}", "contraexemplo extenso ".repeat(14)),
        category: InvariantCategory::Cryptography,
        status: ArkheStatus::Partial,
    }];

    let mut app = App::new();
    let mut infer = InferState::default();

    // WormGraph modal em terminal 80x20
    app.set_screen(Screen::WormGraph);
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Enter));
    assert!(app.show_detail);
    assert_eq!(app.detail_scroll, 0);

    let (top_view, _, _) = render_frame(80, 20, &mut app, &infer, &data, Locale::PtBr);
    assert!(
        top_view.contains("bafkr4i0123456789"),
        "início do CID deve aparecer no topo do modal"
    );
    assert!(
        !top_view.contains(tail_marker),
        "cauda do payload extenso deve estar abaixo do viewport inicial antes de rolar"
    );

    let mut found_tail = false;
    for _ in 0..30 {
        handle_key(&mut app, &mut infer, &data, key(KeyCode::Down));
        let (scrolled_view, _, _) = render_frame(80, 20, &mut app, &infer, &data, Locale::PtBr);
        if scrolled_view.contains(tail_marker) {
            found_tail = true;
            break;
        }
    }
    assert!(app.detail_scroll > 0);
    assert!(
        found_tail,
        "rolagem vertical deve revelar a cauda do payload com quebra de linha"
    );

    let scroll_before_up = app.detail_scroll;
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Up));
    assert_eq!(app.detail_scroll, scroll_before_up - 1);

    handle_key(&mut app, &mut infer, &data, key(KeyCode::Esc));
    assert!(!app.show_detail);
    assert_eq!(app.detail_scroll, 0);

    // Invariants modal em terminal 80x20
    app.set_screen(Screen::Invariants);
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Enter));
    assert!(app.show_detail);
    let (inv_top, _, _) = render_frame(80, 20, &mut app, &infer, &data, Locale::PtBr);
    assert!(!inv_top.contains(inv_tail));

    let mut inv_found = false;
    for _ in 0..24 {
        handle_key(&mut app, &mut infer, &data, key(KeyCode::Down));
        let (inv_scrolled, _, _) = render_frame(80, 20, &mut app, &infer, &data, Locale::PtBr);
        if inv_scrolled.contains(inv_tail) {
            inv_found = true;
            break;
        }
    }
    assert!(
        inv_found,
        "modal de invariantes deve quebrar linha e rolar até o fim do falsificador"
    );
}

#[test]
fn binding_registry_matches_status_and_infer_hints() {
    let mut data = MockDataSource::demo();
    let mut app = App::new();
    let mut infer = InferState::default();

    // 1. Modal aberto em WormGraph: status bar anuncia rolar e fechar, não detalhe
    app.set_screen(Screen::WormGraph);
    app.show_detail = true;
    let modal_ctx = UiKeyContext::from_app(&app, data.capabilities(), infer.phase, false);
    assert_eq!(
        resolve_key(modal_ctx, key(KeyCode::Down)),
        Some(KeyAction::DetailScrollDown)
    );
    assert_eq!(
        resolve_key(modal_ctx, key(KeyCode::Esc)),
        Some(KeyAction::CloseDetail)
    );
    assert_eq!(resolve_key(modal_ctx, key(KeyCode::Enter)), None);

    let modal_hint = status_bar_hints_for_context(&app, data.capabilities(), &infer, Locale::PtBr);
    assert!(modal_hint.contains("rolar"), "modal hint: {modal_hint}");
    assert!(
        modal_hint.contains("Esc/q") && modal_hint.contains("fechar"),
        "modal hint: {modal_hint}"
    );
    assert!(
        !modal_hint.contains("detalhe"),
        "modal aberto não deve anunciar [Enter] detalhe: {modal_hint}"
    );

    // 2. Aba sem suporte (!caps.wormgraph / !caps.invariants): sem navegar nem detalhe
    app.show_detail = false;
    data.capabilities = TelemetryCapabilities::none();
    for screen in [Screen::WormGraph, Screen::Invariants] {
        app.set_screen(screen);
        let unsup_ctx = UiKeyContext::from_app(&app, data.capabilities(), infer.phase, false);
        assert_eq!(resolve_key(unsup_ctx, key(KeyCode::Down)), None);
        assert_eq!(resolve_key(unsup_ctx, key(KeyCode::Enter)), None);

        let unsup_hint =
            status_bar_hints_for_context(&app, data.capabilities(), &infer, Locale::PtBr);
        assert!(
            !unsup_hint.contains("navegar") && !unsup_hint.contains("detalhe"),
            "aba sem suporte {screen:?} não deve anunciar navegação de tabela: {unsup_hint}"
        );
        assert!(unsup_hint.contains("[Tab]") && unsup_hint.contains("[q]"));
    }

    // 3. Infer Previewing bloqueado (Blocked e ExceedsBudget): omite Enter: executar e não dispara Execute
    app.set_screen(Screen::Infer);
    for verdict in [CostVerdict::Blocked, CostVerdict::ExceedsBudget] {
        let mut blocked_infer = InferState {
            prompt: "prompt bloqueado".into(),
            cursor: 16,
            ..InferState::default()
        };
        blocked_infer.request_preview(CostEstimate {
            estimated_cost: 9.0,
            budget_available: 1.0,
            verdict,
            unit: "USD",
        });

        let ctx = UiKeyContext::from_app(
            &app,
            TelemetryCapabilities::full(),
            blocked_infer.phase,
            blocked_infer.can_confirm(),
        );
        assert_eq!(
            resolve_key(ctx, key(KeyCode::Enter)),
            None,
            "veredito {verdict:?} não deve vincular Enter à execução"
        );
        assert_eq!(
            resolve_key(ctx, key(KeyCode::Backspace)),
            Some(KeyAction::InferEditPrompt)
        );

        let pt_hint = action_hints_for_state(&blocked_infer, Locale::PtBr);
        let en_hint = action_hints_for_state(&blocked_infer, Locale::EnUs);
        assert!(
            !pt_hint.contains("Enter: executar"),
            "preview bloqueado ({verdict:?}) não deve exibir Enter: executar: {pt_hint}"
        );
        assert!(
            !en_hint.contains("Enter: execute"),
            "blocked preview ({verdict:?}) must not show Enter: execute: {en_hint}"
        );
        assert!(pt_hint.contains("Backspace:") && pt_hint.contains("Esc:"));

        let cmd = handle_key(&mut app, &mut blocked_infer, &data, key(KeyCode::Enter));
        assert!(cmd.is_none());
    }

    // 4. Infer Executing: expõe cancelamento via Esc nas dicas e no roteamento
    infer.prompt = "execucao ativa".into();
    infer.phase = InferPhase::Executing;
    let exec_ctx = UiKeyContext::from_app(
        &app,
        TelemetryCapabilities::full(),
        infer.phase,
        infer.can_confirm(),
    );
    assert_eq!(
        resolve_key(exec_ctx, key(KeyCode::Esc)),
        Some(KeyAction::InferCancel)
    );
    let exec_hint_pt = action_hints_for_state(&infer, Locale::PtBr);
    let exec_hint_en = action_hints_for_state(&infer, Locale::EnUs);
    assert!(
        exec_hint_pt.contains("Esc: cancelar"),
        "Executing em pt-BR deve expor Esc: cancelar: {exec_hint_pt}"
    );
    assert!(
        exec_hint_en.contains("Esc: cancel"),
        "Executing in en-US must expose Esc: cancel: {exec_hint_en}"
    );

    let (rendered_exec, _, _) = render_frame(100, 24, &mut app, &infer, &data, Locale::PtBr);
    assert!(rendered_exec.contains("Esc: cancelar"));

    let cancel_cmd = handle_key(&mut app, &mut infer, &data, key(KeyCode::Esc));
    assert_eq!(cancel_cmd, Some(InferCommand::Cancel));
    assert_eq!(infer.phase, InferPhase::Editing);
}

#[test]
fn infer_capability_cycle_and_prompt_input_behave_consistently() {
    let data = MockDataSource::demo();
    let mut app = App::new();
    app.set_screen(Screen::Infer);
    let mut infer = InferState::default();

    // 1. Placeholder vazio deve usar estilo Palette::muted()
    let (_, empty_buf, empty_cursor) = render_frame(80, 24, &mut app, &infer, &data, Locale::PtBr);
    // Layout com banner demo: linha 0 banner, linhas 1..4 tabs, linha 4 borda do prompt, linha 5 conteúdo do prompt.
    let prompt_row = 5u16;
    let placeholder_has_muted = (1..40).any(|x| empty_buf[(x, prompt_row)].fg == Palette::MUTED);
    assert!(
        placeholder_has_muted,
        "placeholder de prompt vazio deve ser estilizado com Palette::muted()"
    );
    assert_eq!(empty_cursor.1, prompt_row);

    // 2. Ctrl+K em Editing percorre todas as capacidades suportadas e retorna ao início
    assert_eq!(infer.capability, SUPPORTED_CAPABILITIES[0]);
    for expected in SUPPORTED_CAPABILITIES.iter().skip(1) {
        handle_key(&mut app, &mut infer, &data, ctrl('k'));
        assert_eq!(infer.capability, *expected);
    }
    handle_key(&mut app, &mut infer, &data, ctrl('k'));
    assert_eq!(infer.capability, SUPPORTED_CAPABILITIES[0]);

    // 3. Digitação de prompt longo (> largura da caixa) faz rolagem horizontal e mantém cursor visível
    let suffix = "FINAL_PROMPT_VISIVEL";
    let long_prompt = format!("{}{suffix}", "a".repeat(95));
    for ch in long_prompt.chars() {
        handle_key(&mut app, &mut infer, &data, key(KeyCode::Char(ch)));
    }
    assert_eq!(infer.prompt, long_prompt);
    assert_eq!(infer.cursor, long_prompt.chars().count());

    let (rendered_prompt, _, cursor_end) =
        render_frame(80, 24, &mut app, &infer, &data, Locale::PtBr);
    assert!(
        rendered_prompt.contains(suffix),
        "rolagem horizontal deve manter o fim do prompt visível: {rendered_prompt}"
    );
    assert_eq!(cursor_end.1, prompt_row);
    assert!(cursor_end.0 > 1 && cursor_end.0 < 80);

    // Home move cursor ao início e revela o prefixo; Left/Right editam na posição do cursor
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Home));
    assert_eq!(infer.cursor, 0);
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('Z')));
    assert!(infer.prompt.starts_with("Zaaa"));
    assert_eq!(infer.cursor, 1);
}

#[test]
fn pt_br_startup_and_screens_have_no_obsolete_or_english_copy() {
    // 1. Chave obsoleta tui.cli.demo_required foi removida; tui.cli.mode_required existe
    assert!(
        !arkhe_l10n::contains_key("tui.cli.demo_required"),
        "chave obsoleta tui.cli.demo_required deve ser removida"
    );
    assert!(arkhe_l10n::contains_key("tui.cli.mode_required"));

    // 2. Startup desconectado imprime tui.cli.mode_required com --endpoint, ARKHE_OS_URL e --demo
    let unused_addr = {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        listener.local_addr().expect("local addr")
    };
    let bin = env!("CARGO_BIN_EXE_arkhe-tui");
    let out = Command::new(bin)
        .args([
            "--endpoint",
            &format!("http://{unused_addr}"),
            "--fail-fast",
        ])
        .env("ARKHE_LANG", "pt-BR")
        .env_remove("ARKHE_OS_URL")
        .output()
        .expect("executar arkhe-tui desconectado");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("--endpoint")
            && stderr.contains("ARKHE_OS_URL")
            && stderr.contains("--demo"),
        "stderr de startup desconectado deve exibir tui.cli.mode_required: {stderr}"
    );
    assert!(
        !stderr.contains("ainda não possui integração"),
        "stderr não deve conter cópia obsoleta de tui.cli.demo_required: {stderr}"
    );

    // 3. Tela Gates em pt-BR não vaza "Gate 0"
    let data = MockDataSource::demo();
    let mut app = App::new();
    app.set_screen(Screen::Gates);
    let infer_empty = InferState::default();
    let (gates_pt, _, _) = render_frame(100, 24, &mut app, &infer_empty, &data, Locale::PtBr);
    assert!(
        gates_pt.contains("Portão 0"),
        "Gates em pt-BR deve usar rótulo localizado: {gates_pt}"
    );
    assert!(
        !gates_pt.contains("Gate 0"),
        "Gates em pt-BR não deve vazar 'Gate 0': {gates_pt}"
    );

    // 4. Tela Infer em pt-BR não vaza "verdict:" nem "exec_digest:"
    app.set_screen(Screen::Infer);
    let mut infer_done = InferState::default();
    infer_done.complete(InferenceResult {
        output: "resposta verificada".into(),
        model_id: "arkhe-model".into(),
        record_hash: [0x42; 32],
        formal_verdict: Some("APROVADO".into()),
        execution_receipt_digest: Some([0x24; 32]),
        cost: 0.002,
        input_tokens: 4,
        output_tokens: 8,
        is_demo: false,
        tau_label: None,
        acal_degraded: false,
        acal_degraded_modules: Vec::new(),
        schema_active: None,
        process_model_active: None,
        broadcast_active: None,
        metacognition_active: None,
    });
    let (infer_pt, _, _) = render_frame(120, 24, &mut app, &infer_done, &data, Locale::PtBr);
    assert!(infer_pt.contains("veredito:"));
    assert!(infer_pt.contains("digest_exec:"));
    assert!(
        !infer_pt.contains("verdict:") && !infer_pt.contains("exec_digest:"),
        "Infer em pt-BR não deve vazar rótulos em inglês: {infer_pt}"
    );

    // 5. Mensagem de desconexão do worker está localizada em pt-BR
    let worker_err_pt = arkhe_l10n::t_for(Locale::PtBr, "tui.infer.error.worker_disconnected");
    assert!(
        !worker_err_pt.contains("before completing"),
        "erro de desconexão do worker em pt-BR não pode estar em inglês: {worker_err_pt}"
    );
}

#[test]
fn copy_and_snapshot_key_resolution_contract() {
    let mut app = App::new();

    // 1. `y` resolve para CopySelected em WormGraph e Invariants apenas quando suportados
    for screen in [Screen::WormGraph, Screen::Invariants] {
        app.set_screen(screen);
        let full_ctx = UiKeyContext::from_app(
            &app,
            TelemetryCapabilities::full(),
            InferPhase::Editing,
            false,
        );
        assert_eq!(
            resolve_key(full_ctx, key(KeyCode::Char('y'))),
            Some(KeyAction::CopySelected),
            "y deve resolver para CopySelected em {screen:?} com suporte ativo"
        );

        let unsup_ctx = UiKeyContext::from_app(
            &app,
            TelemetryCapabilities::none(),
            InferPhase::Editing,
            false,
        );
        assert_eq!(
            resolve_key(unsup_ctx, key(KeyCode::Char('y'))),
            None,
            "y não deve resolver em {screen:?} sem suporte"
        );
    }

    // 2. `y` não resolve em Dashboard ou Gates
    for screen in [Screen::Dashboard, Screen::Gates] {
        app.set_screen(screen);
        let ctx = UiKeyContext::from_app(
            &app,
            TelemetryCapabilities::full(),
            InferPhase::Editing,
            false,
        );
        assert_eq!(resolve_key(ctx, key(KeyCode::Char('y'))), None);
    }

    // 3. `y` em Infer resolve apenas em Done/Failed (nunca em Editing/Previewing/Executing)
    app.set_screen(Screen::Infer);
    for phase in [
        InferPhase::Editing,
        InferPhase::Previewing,
        InferPhase::Executing,
    ] {
        let ctx = UiKeyContext::from_app(&app, TelemetryCapabilities::full(), phase, true);
        assert_eq!(
            resolve_key(ctx, key(KeyCode::Char('y'))),
            None,
            "y não pode interceptar digitação/preview/execução em Infer::{phase:?}"
        );
    }
    for phase in [InferPhase::Done, InferPhase::Failed] {
        let ctx = UiKeyContext::from_app(&app, TelemetryCapabilities::full(), phase, false);
        assert_eq!(
            resolve_key(ctx, key(KeyCode::Char('y'))),
            Some(KeyAction::CopySelected),
            "y deve resolver para CopySelected em Infer::{phase:?}"
        );
    }

    // 4. `Ctrl+S` resolve para ExportSnapshot em todas as telas e no modal de detalhe
    for screen in Screen::ALL {
        app.set_screen(screen);
        let ctx = UiKeyContext::from_app(
            &app,
            TelemetryCapabilities::full(),
            InferPhase::Editing,
            false,
        );
        assert_eq!(
            resolve_key(ctx, ctrl('s')),
            Some(KeyAction::ExportSnapshot),
            "Ctrl+S deve resolver para ExportSnapshot em {screen:?}"
        );
    }
    app.set_screen(Screen::WormGraph);
    app.show_detail = true;
    let modal_ctx = UiKeyContext::from_app(
        &app,
        TelemetryCapabilities::full(),
        InferPhase::Editing,
        false,
    );
    assert_eq!(
        resolve_key(modal_ctx, key(KeyCode::Char('y'))),
        Some(KeyAction::CopySelected)
    );
    assert_eq!(
        resolve_key(modal_ctx, ctrl('s')),
        Some(KeyAction::ExportSnapshot)
    );
}

#[test]
fn copy_payload_and_deterministic_tui_snapshot_contract() {
    let data = mock_with_many_rows();
    let mut app = App::new();
    let mut infer = InferState::default();

    // WormGraph com filtro ativo -> resolve CID do evento filtrado
    app.set_screen(Screen::WormGraph);
    app.filter_query = "numero 12".into();
    let wg_payload = resolve_copy_payload(&app, &infer, &data).expect("payload em WormGraph");
    assert_eq!(wg_payload.kind, CopyKind::WormGraphCid);
    assert_eq!(wg_payload.content, format!("bafkr4i{:040x}", 12));
    assert_eq!(wg_payload.summary, wg_payload.content);

    // Snapshot JSON determinístico com filtro ativo em WormGraph
    let snap_a = TuiSnapshot::capture(&app, &infer, &data)
        .to_json_pretty()
        .expect("serializar snapshot A");
    let snap_b = TuiSnapshot::capture(&app, &infer, &data)
        .to_json_pretty()
        .expect("serializar snapshot B");
    assert_eq!(snap_a, snap_b, "snapshot JSON deve ser determinístico");
    let parsed: serde_json::Value = serde_json::from_str(&snap_a).expect("JSON válido");
    assert_eq!(parsed["schema_version"], TuiSnapshot::SCHEMA_VERSION);
    assert_eq!(parsed["screen"], "wormgraph");
    assert_eq!(parsed["filter_query"], "numero 12");
    assert_eq!(parsed["worm_events"].as_array().map(Vec::len), Some(1));
    assert_eq!(parsed["worm_events"][0]["sequence"], 12);

    // Invariants com filtro ativo -> resolve `id: statement`
    app.set_screen(Screen::Invariants);
    app.filter_query = "INV-TEST-07".into();
    let inv_payload = resolve_copy_payload(&app, &infer, &data).expect("payload em Invariants");
    assert_eq!(inv_payload.kind, CopyKind::Invariant);
    assert_eq!(inv_payload.summary, "INV-TEST-07");
    assert_eq!(
        inv_payload.content,
        "INV-TEST-07: Enunciado detalhado da invariante numero 07"
    );

    // Infer Done -> resolve resposta + recibo
    app.set_screen(Screen::Infer);
    infer.complete(InferenceResult {
        output: "resposta auditada".into(),
        model_id: "arkhe-model".into(),
        record_hash: [0x11; 32],
        formal_verdict: Some("APROVADO".into()),
        execution_receipt_digest: Some([0x22; 32]),
        cost: 0.001,
        input_tokens: 5,
        output_tokens: 9,
        is_demo: false,
        tau_label: Some("DERIVADO".into()),
        acal_degraded: false,
        acal_degraded_modules: Vec::new(),
        schema_active: None,
        process_model_active: None,
        broadcast_active: None,
        metacognition_active: None,
    });
    let infer_payload = resolve_copy_payload(&app, &infer, &data).expect("payload em Infer::Done");
    assert_eq!(infer_payload.kind, CopyKind::InferResult);
    assert!(infer_payload.content.contains("resposta auditada"));
    assert!(infer_payload.content.contains(&hex::encode([0x11; 32])));
    assert!(infer_payload.content.contains(&hex::encode([0x22; 32])));
}

#[test]
fn unified_copy_and_non_blocking_json_snapshot_export_work_end_to_end() {
    let data = mock_with_many_rows();
    let mut app = App::new();
    let mut infer = InferState::default();

    // 1. `y` em WormGraph com filtro exibe confirmação no notice com CID completo
    app.set_screen(Screen::WormGraph);
    app.filter_query = "numero 09".into();
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('y')));
    let expected_cid = format!("bafkr4i{:040x}", 9);
    let wg_notice = app
        .notice_text()
        .expect("y em WormGraph deve exibir confirmação no notice");
    assert!(
        wg_notice.contains(&expected_cid),
        "notice de WormGraph deve conter o CID completo {expected_cid}, obtido: {wg_notice}"
    );

    // 2. `y` em Invariants com filtro exibe confirmação no notice com ID da invariante
    app.set_screen(Screen::Invariants);
    app.filter_query = "INV-TEST-15".into();
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('y')));
    let inv_notice = app
        .notice_text()
        .expect("y em Invariants deve exibir confirmação no notice");
    assert!(
        inv_notice.contains("INV-TEST-15"),
        "notice de Invariants deve conter o ID da invariante, obtido: {inv_notice}"
    );

    // 3. `y` em Infer::Done exibe confirmação no notice com prefixo do recibo; em Infer::Failed copia erro
    app.set_screen(Screen::Infer);
    infer.complete(InferenceResult {
        output: "saída determinística".into(),
        model_id: "arkhe-model".into(),
        record_hash: [0xAB; 32],
        formal_verdict: Some("APROVADO".into()),
        execution_receipt_digest: Some([0xCD; 32]),
        cost: 0.002,
        input_tokens: 4,
        output_tokens: 6,
        is_demo: false,
        tau_label: Some("DERIVADO".into()),
        acal_degraded: false,
        acal_degraded_modules: Vec::new(),
        schema_active: None,
        process_model_active: None,
        broadcast_active: None,
        metacognition_active: None,
    });
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('y')));
    let infer_notice = app
        .notice_text()
        .expect("y em Infer::Done deve exibir confirmação no notice");
    let receipt_prefix: String = hex::encode([0xAB; 32]).chars().take(12).collect();
    assert!(
        infer_notice.contains(&receipt_prefix),
        "notice de Infer::Done deve conter o recibo {receipt_prefix}, obtido: {infer_notice}"
    );

    infer.fail("falha simulada de inferência".into());
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('y')));
    assert!(
        app.notice_text().is_some(),
        "y em Infer::Failed deve exibir confirmação no notice"
    );

    // 4. `Ctrl+S` exporta snapshot JSON determinístico sem bloquear e reporta caminho no notice
    let unique_dir =
        std::env::temp_dir().join(format!("arkhe-tui-snap-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&unique_dir);
    app.set_screen(Screen::Invariants);
    app.filter_query = "INV-TEST-15".into();
    app.snapshot_dir = Some(unique_dir.clone());

    let expected_json = TuiSnapshot::capture(&app, &infer, &data)
        .to_json_pretty()
        .expect("gerar JSON esperado");

    let start = std::time::Instant::now();
    handle_key(&mut app, &mut infer, &data, ctrl('s'));
    assert_eq!(
        app.pending_confirm,
        Some(PendingConfirmModal::ExportSnapshot),
        "Ctrl+S deve exigir confirmação explícita antes de exportar"
    );
    assert!(
        app.pending_snapshot.is_none(),
        "exportação não pode iniciar antes da confirmação no modal"
    );
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Enter));
    assert!(
        start.elapsed() < std::time::Duration::from_millis(100),
        "Ctrl+S + Enter não deve bloquear o loop de eventos"
    );
    assert!(app.pending_confirm.is_none());
    assert!(app.pending_snapshot.is_some());

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    let mut completed = false;
    while std::time::Instant::now() < deadline {
        if app.poll_snapshot_export() {
            completed = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(completed, "exportação de snapshot deve concluir");

    let saved_notice = app
        .notice_text()
        .expect("notice deve reportar o caminho salvo")
        .to_string();
    let expected_dir_str = unique_dir.display().to_string();
    assert!(
        saved_notice.contains(&expected_dir_str) && saved_notice.contains(".json"),
        "notice deve conter o caminho salvo em {expected_dir_str}, obtido: {saved_notice}"
    );

    let saved_files: Vec<_> = std::fs::read_dir(&unique_dir)
        .expect("ler diretório de snapshot")
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .collect();
    assert_eq!(saved_files.len(), 1);
    let file_contents = std::fs::read_to_string(&saved_files[0]).expect("ler snapshot salvo");
    assert_eq!(
        file_contents, expected_json,
        "arquivo salvo deve corresponder exatamente ao snapshot JSON determinístico"
    );

    // 5. Diretório inválido reporta erro claro no notice (sem pânico)
    let blocking_file = unique_dir.join("not-a-directory");
    std::fs::write(&blocking_file, b"occupied").expect("criar arquivo bloqueador");
    app.snapshot_dir = Some(blocking_file);
    handle_key(&mut app, &mut infer, &data, ctrl('s'));
    assert_eq!(
        app.pending_confirm,
        Some(PendingConfirmModal::ExportSnapshot)
    );
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('y')));

    let err_deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    let mut err_completed = false;
    while std::time::Instant::now() < err_deadline {
        if app.poll_snapshot_export() {
            err_completed = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(err_completed, "exportação com erro deve concluir");
    let err_notice = app
        .notice_text()
        .expect("notice deve reportar erro claro de exportação");
    assert!(
        err_notice.contains("Erro ao exportar snapshot")
            || err_notice.contains("Snapshot export error"),
        "notice deve reportar erro claro, obtido: {err_notice}"
    );

    let _ = std::fs::remove_dir_all(&unique_dir);
}

#[test]
fn status_bar_displays_localized_copy_and_snapshot_hints() {
    let mut app = App::new();
    let mut infer = InferState::default();

    // WormGraph e Invariants suportados exibem [y] copiar/copy e [Ctrl+S] snapshot
    for screen in [Screen::WormGraph, Screen::Invariants] {
        app.set_screen(screen);
        let pt =
            status_bar_hints_for_context(&app, TelemetryCapabilities::full(), &infer, Locale::PtBr);
        let en =
            status_bar_hints_for_context(&app, TelemetryCapabilities::full(), &infer, Locale::EnUs);
        assert!(
            pt.contains("[y] copiar") && pt.contains("[Ctrl+S] snapshot"),
            "pt-BR em {screen:?} deve anunciar copiar e snapshot: {pt}"
        );
        assert!(
            en.contains("[y] copy") && en.contains("[Ctrl+S] snapshot"),
            "en-US em {screen:?} deve anunciar copy e snapshot: {en}"
        );
    }

    // Dashboard e Gates exibem [Ctrl+S] snapshot, mas não [y] copiar
    for screen in [Screen::Dashboard, Screen::Gates] {
        app.set_screen(screen);
        let pt =
            status_bar_hints_for_context(&app, TelemetryCapabilities::full(), &infer, Locale::PtBr);
        assert!(
            pt.contains("[Ctrl+S] snapshot"),
            "pt-BR em {screen:?}: {pt}"
        );
        assert!(
            !pt.contains("[y] copiar"),
            "{screen:?} não deve anunciar [y] copiar: {pt}"
        );
    }

    // Infer::Editing não anuncia [y] copiar; Infer::Done anuncia [y] copiar e [Ctrl+S] snapshot
    app.set_screen(Screen::Infer);
    let edit_pt =
        status_bar_hints_for_context(&app, TelemetryCapabilities::full(), &infer, Locale::PtBr);
    assert!(!edit_pt.contains("[y] copiar"), "Infer::Editing: {edit_pt}");
    assert!(
        edit_pt.contains("[Ctrl+S] snapshot"),
        "Infer::Editing: {edit_pt}"
    );

    infer.phase = InferPhase::Done;
    let done_pt =
        status_bar_hints_for_context(&app, TelemetryCapabilities::full(), &infer, Locale::PtBr);
    let done_en =
        status_bar_hints_for_context(&app, TelemetryCapabilities::full(), &infer, Locale::EnUs);
    assert!(
        done_pt.contains("[y] copiar") && done_pt.contains("[Ctrl+S] snapshot"),
        "Infer::Done pt-BR: {done_pt}"
    );
    assert!(
        done_en.contains("[y] copy") && done_en.contains("[Ctrl+S] snapshot"),
        "Infer::Done en-US: {done_en}"
    );
    assert!(action_hints_for_state(&infer, Locale::PtBr).contains("y: copiar"));
    assert!(action_hints_for_state(&infer, Locale::EnUs).contains("y: copy"));
}

#[test]
fn artifacts_and_governance_navigation_and_canonical_six_states_render() {
    let data = MockDataSource::demo();
    let mut app = App::new();
    let mut infer = InferState::default();

    // 1. Tecla '6' navega diretamente para Screen::Artifacts
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('6')));
    assert_eq!(app.screen, Screen::Artifacts);

    let (artifacts_pt, _, _) = render_frame(120, 28, &mut app, &infer, &data, Locale::PtBr);
    assert!(
        artifacts_pt.contains("ARTEFATOS"),
        "título da tela S2 em pt-BR deve aparecer: {artifacts_pt}"
    );
    // Todos os 6 estados canônicos devem ser renderizados com símbolo + rótulo
    for status in ArkheStatus::CANONICAL_SIX {
        assert!(
            artifacts_pt.contains(status.symbol()) && artifacts_pt.contains(status.label()),
            "tela Artifacts deve renderizar estado canônico {} {}: {artifacts_pt}",
            status.symbol(),
            status.label()
        );
    }
    assert!(artifacts_pt.contains("llama3-8b.safetensors"));
    assert!(artifacts_pt.contains("core-base.squashfs"));

    // Filtragem por estado/tipo funciona e reduz linhas exibidas
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('/')));
    for ch in "SquashFS".chars() {
        handle_key(&mut app, &mut infer, &data, key(KeyCode::Char(ch)));
    }
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Enter));
    let (filtered_artifacts, _, _) = render_frame(120, 28, &mut app, &infer, &data, Locale::PtBr);
    assert!(filtered_artifacts.contains("core-base.squashfs"));
    assert!(!filtered_artifacts.contains("llama3-8b.safetensors"));

    // Enter abre modal de detalhe com hash completo e tamanho em bytes
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Enter));
    assert!(app.show_detail);
    let (artifact_detail, _, _) = render_frame(120, 28, &mut app, &infer, &data, Locale::PtBr);
    assert!(artifact_detail.contains("DETALHE DO ARTEFATO"));
    assert!(
        artifact_detail
            .contains("9822626ecb93d38a4f1e5c8a9b7d6e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7d"),
        "modal de detalhe deve expor hash completo (INV-TUI-04): {artifact_detail}"
    );
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Esc));
    assert!(!app.show_detail);

    // Tecla 'v' dispara ação de re-verificação do artefato selecionado
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('v')));
    let reverify_notice = app
        .notice_text()
        .expect("v em Artifacts deve exibir aviso de re-verificação");
    assert!(
        reverify_notice.contains("core-base.squashfs"),
        "aviso de re-verificação deve citar o artefato selecionado: {reverify_notice}"
    );

    // 2. Tecla '7' navega diretamente para Screen::Governance
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('7')));
    assert_eq!(app.screen, Screen::Governance);
    let (gov_pt, _, _) = render_frame(120, 28, &mut app, &infer, &data, Locale::PtBr);
    assert!(
        gov_pt.contains("GOVERNANÇA") && gov_pt.contains("4/7"),
        "tela S7 deve exibir título e quórum 4/7: {gov_pt}"
    );
    assert!(gov_pt.contains("#PROP-89"));
    assert!(gov_pt.contains("3/7"));
    assert!(gov_pt.contains("5/7"));

    // Enter abre modal de evidência de governança com hash completo
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Enter));
    assert!(app.show_detail);
    let (gov_detail, _, _) = render_frame(120, 28, &mut app, &infer, &data, Locale::PtBr);
    assert!(gov_detail.contains("EVIDÊNCIA DE GOVERNANÇA"));
    assert!(gov_detail.contains("a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90"));
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Esc));
    assert!(!app.show_detail);

    // Tab em Governance avança para UsfStudio, depois retorna a Dashboard; BackTab volta a UsfStudio
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Tab));
    assert_eq!(app.screen, Screen::UsfStudio);
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Tab));
    assert_eq!(app.screen, Screen::Dashboard);
    handle_key(&mut app, &mut infer, &data, key(KeyCode::BackTab));
    assert_eq!(app.screen, Screen::UsfStudio);
}

#[test]
fn help_modal_lists_all_eight_screens_and_toggles_via_key_action() {
    let data = MockDataSource::demo();
    let mut app = App::new();
    let mut infer = InferState::default();

    let ctx = UiKeyContext::from_app(&app, data.capabilities(), infer.phase, false);
    assert_eq!(
        resolve_key(ctx, key(KeyCode::Char('?'))),
        Some(KeyAction::ToggleHelpModal)
    );

    // Abre com '?'
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('?')));
    assert!(app.show_help);
    let (help_pt, _, _) = render_frame(140, 32, &mut app, &infer, &data, Locale::PtBr);
    for screen in Screen::ALL {
        let title = screen.title_for(Locale::PtBr);
        assert!(
            help_pt.contains(title),
            "modal de ajuda deve listar todas as 8 telas (faltou {title}): {help_pt}"
        );
    }
    assert!(help_pt.contains("1-8"));

    // Fecha com Esc sem sair da aplicação
    let open_ctx = UiKeyContext::from_app(&app, data.capabilities(), infer.phase, false);
    assert_eq!(
        resolve_key(open_ctx, key(KeyCode::Esc)),
        Some(KeyAction::ToggleHelpModal)
    );
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Esc));
    assert!(!app.show_help);
    assert!(!app.should_quit);

    // Abre novamente com '?' e fecha com '?'
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('?')));
    assert!(app.show_help);
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('?')));
    assert!(!app.show_help);
    assert!(!app.should_quit);
}

#[test]
fn confirm_modal_blocks_export_snapshot_until_explicit_confirmation() {
    let data = MockDataSource::demo();
    let mut app = App::new();
    let mut infer = InferState::default();
    let unique_dir =
        std::env::temp_dir().join(format!("arkhe-tui-confirm-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&unique_dir);
    app.snapshot_dir = Some(unique_dir.clone());

    // 1. Ctrl+S abre modal de confirmação e NÃO inicia exportação nem cria arquivo
    handle_key(&mut app, &mut infer, &data, ctrl('s'));
    assert_eq!(
        app.pending_confirm,
        Some(PendingConfirmModal::ExportSnapshot)
    );
    assert!(app.pending_snapshot.is_none());
    assert!(!unique_dir.exists());

    let (modal_rendered, _, _) = render_frame(120, 28, &mut app, &infer, &data, Locale::PtBr);
    assert!(
        modal_rendered.contains("CONFIRMAR AÇÃO CRÍTICA")
            && modal_rendered.contains("[Enter / y] Confirmar")
            && modal_rendered.contains("[Esc / n] Cancelar"),
        "modal de confirmação deve renderizar controles explícitos: {modal_rendered}"
    );

    // Teclas não relacionadas são ignoradas enquanto o modal está ativo
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('6')));
    assert_eq!(app.screen, Screen::Dashboard);
    assert!(app.pending_confirm.is_some());
    assert!(app.pending_snapshot.is_none());

    // 2. Cancelar com 'n' ou Esc fecha o modal sem executar a exportação
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('n')));
    assert!(app.pending_confirm.is_none());
    assert!(app.pending_snapshot.is_none());
    assert!(!app.should_quit);
    assert!(!unique_dir.exists());

    handle_key(&mut app, &mut infer, &data, ctrl('s'));
    assert!(app.pending_confirm.is_some());
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Esc));
    assert!(app.pending_confirm.is_none());
    assert!(app.pending_snapshot.is_none());
    assert!(!app.should_quit);

    // 3. Confirmar com Enter executa a exportação
    handle_key(&mut app, &mut infer, &data, ctrl('s'));
    assert!(app.pending_confirm.is_some());
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Enter));
    assert!(app.pending_confirm.is_none());
    assert!(app.pending_snapshot.is_some());

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    while std::time::Instant::now() < deadline {
        if app.poll_snapshot_export() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert!(unique_dir.exists());
    let _ = std::fs::remove_dir_all(&unique_dir);
}

#[test]
fn governance_vote_requires_confirmation_modal_before_execution() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct VotingDataSource {
        inner: MockDataSource,
        votes_cast: AtomicUsize,
    }

    impl DataSource for VotingDataSource {
        fn connection_info(&self) -> arkhe_cli_tui::data::ConnectionInfo {
            self.inner.connection_info()
        }
        fn capabilities(&self) -> TelemetryCapabilities {
            self.inner.capabilities()
        }
        fn global_state(&self) -> arkhe_cli_tui::data::GlobalState {
            self.inner.global_state()
        }
        fn gates(&self) -> Vec<arkhe_cli_tui::data::Gate> {
            self.inner.gates()
        }
        fn worm_events(&self, limit: usize) -> Vec<WormEvent> {
            self.inner.worm_events(limit)
        }
        fn invariants(&self) -> Vec<Invariant> {
            self.inner.invariants()
        }
        fn governance_proposals(&self) -> Vec<arkhe_cli_tui::data::GovernanceProposal> {
            self.inner.governance_proposals()
        }
        fn cast_governance_vote(&self, proposal_id: &str) -> Result<String, String> {
            self.votes_cast.fetch_add(1, Ordering::SeqCst);
            Ok(proposal_id.to_string())
        }
        fn estimate_cost(&self, prompt: &str, capability: &str) -> CostEstimate {
            self.inner.estimate_cost(prompt, capability)
        }
        fn execute(&self, prompt: &str, capability: &str) -> Result<InferenceResult, String> {
            self.inner.execute(prompt, capability)
        }
    }

    let data = VotingDataSource {
        inner: MockDataSource::demo(),
        votes_cast: AtomicUsize::new(0),
    };
    let mut app = App::new();
    let mut infer = InferState::default();

    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('7')));
    assert_eq!(app.screen, Screen::Governance);

    // Pressionar 'a' abre modal de confirmação e NÃO registra voto ainda
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('a')));
    assert!(matches!(
        app.pending_confirm,
        Some(PendingConfirmModal::GovernanceVote { ref proposal_id, .. }) if proposal_id == "#PROP-89"
    ));
    assert_eq!(data.votes_cast.load(Ordering::SeqCst), 0);

    // Cancelar com 'n' mantém votes_cast == 0
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('n')));
    assert!(app.pending_confirm.is_none());
    assert_eq!(data.votes_cast.load(Ordering::SeqCst), 0);

    // Abrir novamente com 'a' e confirmar com 'y' executa o voto exatamente uma vez
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('a')));
    assert!(app.pending_confirm.is_some());
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('y')));
    assert!(app.pending_confirm.is_none());
    assert_eq!(data.votes_cast.load(Ordering::SeqCst), 1);
    assert!(app.notice_text().is_some_and(|n| n.contains("#PROP-89")));
}

#[test]
fn usf_p7_studio_s8_navigation_nine_subviews_and_authority_invariants() {
    let data = MockDataSource::demo();
    let mut app = App::new();
    let mut infer = InferState::default();

    // 1. Tecla '8' navega diretamente para S8 · USF P7 Studio
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('8')));
    assert_eq!(app.screen, Screen::UsfStudio);
    assert_eq!(app.usf.active_view, UsfSubView::Workspace);
    assert_eq!(
        app.usf.current_item_count(""),
        arkhe_usf::CANONICAL_LAB_IDS.len()
    );
    assert_eq!(app.usf.fhs_matrix_rows().len(), 15);
    assert_eq!(detect_dag_cycles(), 0);

    let (rendered_ws, _, _) = render_frame(160, 34, &mut app, &infer, &data, Locale::PtBr);
    assert!(
        rendered_ws.contains(USF_UI_AUTHORITY_NOTICE),
        "S8 deve preservar aviso 'Sem autoridade de segurança' / USF-FND-003: {rendered_ws}"
    );
    assert!(
        rendered_ws.contains(USF_FREEZE_GATE_STATUS),
        "S8 deve preservar Freeze Gate FREEZE_NOT_AUTHORIZED: {rendered_ws}"
    );
    assert!(rendered_ws.contains("LAB-01"));

    // 2. Navegação pelas 9 sub-visões com ']' / 'l' e retorno com '[' / 'h'
    for expected in UsfSubView::ALL.iter().skip(1) {
        handle_key(&mut app, &mut infer, &data, key(KeyCode::Char(']')));
        assert_eq!(app.usf.active_view, *expected);
        let (view_out, _, _) = render_frame(160, 34, &mut app, &infer, &data, Locale::PtBr);
        assert!(
            view_out.contains(expected.title()),
            "sub-visão {:?} deve renderizar seu título: {view_out}",
            expected
        );
    }
    // Wrap-around com 'l' volta a Workspace e 'h' retorna a IpcRpcProtocol
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('l')));
    assert_eq!(app.usf.active_view, UsfSubView::Workspace);
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('h')));
    assert_eq!(app.usf.active_view, UsfSubView::IpcRpcProtocol);
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('[')));
    assert_eq!(app.usf.active_view, UsfSubView::TrustIdentity);

    // 3. Inspetor FS-ADR-003 (Enter) e modal de especificação (m)
    app.usf.set_view(UsfSubView::Workspace);
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Enter));
    assert!(app.show_detail);
    let (inspector_out, _, _) = render_frame(140, 30, &mut app, &infer, &data, Locale::PtBr);
    assert!(inspector_out.contains("FS-ADR-003"));
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Esc));
    assert!(!app.show_detail);

    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('m')));
    assert!(app.show_detail);
    let (spec_modal, _, _) = render_frame(140, 30, &mut app, &infer, &data, Locale::PtBr);
    assert!(spec_modal.contains("v0.2") && spec_modal.contains("USF-FND-003"));
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Esc));
    assert!(!app.show_detail);

    // 4. Cópia do item selecionado via 'y'
    let payload = resolve_copy_payload(&app, &infer, &data).expect("copy payload em UsfStudio");
    assert_eq!(payload.kind, CopyKind::UsfItem);
    assert!(payload.content.contains("LAB-01"));
}

#[test]
fn usf_p7_studio_fail_closed_simulations_and_critical_confirm_modals() {
    let data = MockDataSource::demo();
    let mut app = App::new();
    let mut infer = InferState::default();

    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('8')));
    assert_eq!(app.screen, Screen::UsfStudio);

    // 1. Grafo de Dependências: validação de Contrato I5 (0 ciclos, 25 labs)
    app.usf.set_view(UsfSubView::DependencyGraph);
    assert!(!app.usf.i5_validated);
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('x')));
    assert!(app.usf.i5_validated);
    assert!(app
        .notice_text()
        .is_some_and(|n| n.contains("Contrato I5") && n.contains("0 ciclos")));

    // 2. Policy & Mount Manager: Bind Mount Cego (FS-CONF-001) + Reuso de PID (FS-TMP-001) + Revogar projeção com confirmação
    app.usf.set_view(UsfSubView::PolicyMountManager);
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('s')));
    assert_eq!(app.usf.blind_mount_blocked_count, 1);
    assert!(app
        .notice_text()
        .is_some_and(|n| n.contains("FS-CONF-001") && n.contains("BLOQUEADO")));

    // Revogar projeção exige confirmação (cancelar não revoga; confirmar revoga)
    let active_mount = app
        .usf
        .active_mount_id
        .clone()
        .expect("projeção inicial deve estar ativa");
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('d')));
    assert!(matches!(
        app.pending_confirm,
        Some(PendingConfirmModal::UsfCriticalAction(
            UsfCriticalAction::RevokeProjection { ref mount_id }
        )) if mount_id == &active_mount
    ));
    let (confirm_out, _, _) = render_frame(140, 30, &mut app, &infer, &data, Locale::PtBr);
    assert!(confirm_out.contains("CONFIRMAR AÇÃO CRÍTICA") && confirm_out.contains("Revogar"));

    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('n')));
    assert!(app.pending_confirm.is_none());
    assert_eq!(app.usf.revoked_mounts_count, 0);
    assert!(app.usf.active_mount_id.is_some());

    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('d')));
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('y')));
    assert_eq!(app.usf.revoked_mounts_count, 1);
    assert!(app.usf.active_mount_id.is_none());

    // Alterna para seção Temporários & Leases (índice 3) e simula Reuso de PID (FS-TMP-001)
    app.usf.policy_section_index = 3;
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('d')));
    assert_eq!(app.usf.pid_reuse_blocked_count, 1);
    assert!(app.notice_text().is_some_and(|n| n.contains("FS-TMP-001")));

    // 3. Artefatos & Evidências WORM: GC em quarentena (FS-EVD-002), Publicação Atômica e Reconciliação com confirmação
    app.usf.set_view(UsfSubView::ArtifactsWorm);
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('s')));
    assert_eq!(app.usf.gc_protected_count, 1);
    assert!(app
        .notice_text()
        .is_some_and(|n| n.contains("FS-EVD-002") && n.contains("EFFECT_UNKNOWN_QUARANTINED")));

    let pub_before = app.usf.published_count;
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('x')));
    assert!(matches!(
        app.pending_confirm,
        Some(PendingConfirmModal::UsfCriticalAction(
            UsfCriticalAction::AtomicPublish { .. }
        ))
    ));
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Enter));
    assert_eq!(app.usf.published_count, pub_before + 1);

    // Reconciliar registro em quarentena com confirmação
    assert!(app.usf.quarantined_object_id.is_some());
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('d')));
    assert!(matches!(
        app.pending_confirm,
        Some(PendingConfirmModal::UsfCriticalAction(
            UsfCriticalAction::ReconcileRecord { .. }
        ))
    ));
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('y')));
    assert!(app.usf.quarantined_object_id.is_none());
    assert!(app.notice_text().is_some_and(|n| n.contains("FS-REC-001")));

    // 4. Conformidade: Suíte 14 testes + 35 Vetores NEG
    app.usf.set_view(UsfSubView::Conformance);
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('x')));
    assert_eq!(
        app.usf
            .conformance_verdicts
            .iter()
            .filter(|v| v.2 == arkhe_usf::contracts::EvidenceVerdict::Pass)
            .count(),
        14
    );
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('s')));
    assert_eq!(app.usf.neg_vectors_passed, 35);

    // 5. Protocolo IPC/RPC: máquina de idempotência 8 etapas + Queda & UNKNOWN fail-closed
    app.usf.set_view(UsfSubView::IpcRpcProtocol);
    assert_eq!(app.usf.rpc_step_index, 0);
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('x')));
    assert_eq!(app.usf.rpc_step_index, 1);
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('s')));
    assert!(app.usf.rpc_quarantined);
    handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('x')));
    assert_eq!(
        app.usf.rpc_step_index, 1,
        "máquina RPC em quarentena deve bloquear avanço fail-closed"
    );
}

#[test]
fn tui_screens_connect_to_usf_p7_via_dashboard_summary_contextual_jump_and_snapshot() {
    let data = MockDataSource::demo();
    let mut app = App::new();
    let mut infer = InferState::default();

    // 1. Dashboard exibe resumo USF P7 Studio com telemetria viva 25/25 e portões normativos ativos
    let (dash_text, _, _) = render_frame(120, 32, &mut app, &infer, &data, Locale::PtBr);
    assert!(
        dash_text.contains("USF P7 Studio:") && dash_text.contains("25/25 labs"),
        "Dashboard deve exibir resumo USF P7 Studio (25/25 labs): {dash_text}"
    );
    assert!(
        dash_text.contains("Freeze Gate: NOT_AUTHORIZED") && dash_text.contains("USF-FND-003"),
        "Dashboard deve preservar portões normativos USF P7: {dash_text}"
    );

    // 2. Salto contextual 'u' a partir de cada tela para a sub-visão USF P7 correspondente
    let jumps = [
        (Screen::Dashboard, UsfSubView::Workspace),
        (Screen::Gates, UsfSubView::PolicyMountManager),
        (Screen::WormGraph, UsfSubView::ExecutionDebugger),
        (Screen::Invariants, UsfSubView::Conformance),
        (Screen::Artifacts, UsfSubView::ArtifactsWorm),
        (Screen::Governance, UsfSubView::TrustIdentity),
    ];
    for (origin, expected_subview) in jumps {
        app.set_screen(origin);
        handle_key(&mut app, &mut infer, &data, key(KeyCode::Char('u')));
        assert_eq!(
            app.screen,
            Screen::UsfStudio,
            "tecla 'u' em {origin:?} deve saltar para Screen::UsfStudio"
        );
        assert_eq!(
            app.usf.active_view, expected_subview,
            "tecla 'u' em {origin:?} deve abrir {expected_subview:?}"
        );
    }

    // 3. Snapshot JSON na tela S8 captura usf_summary canônico com telemetria viva 25/25
    let snapshot = TuiSnapshot::capture(&app, &infer, &data);
    let usf_summary = snapshot
        .usf_summary
        .expect("TuiSnapshot em UsfStudio deve incluir usf_summary");
    assert_eq!(usf_summary.total_labs, 25);
    assert_eq!(usf_summary.implemented_labs, 25);
    assert_eq!(usf_summary.ac_gates_total, 16);
    assert_eq!(usf_summary.ac_gates_passed, 16);
    assert_eq!(usf_summary.freeze_gate, "NOT_AUTHORIZED");
    assert_eq!(usf_summary.policy_authority, "USF-FND-003");
}
