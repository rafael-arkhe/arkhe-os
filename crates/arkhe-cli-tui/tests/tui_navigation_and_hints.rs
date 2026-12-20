use std::net::TcpListener;
use std::process::Command;

use arkhe_l10n::Locale;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::Terminal;

use arkhe_cli_tui::app::{App, Screen};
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
use arkhe_cli_tui::screens::{InferPhase, InferState};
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
