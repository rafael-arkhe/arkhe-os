use std::process::Command;

use ratatui::backend::TestBackend;
use ratatui::Terminal;

use arkhe_cli_tui::app::{App, Screen};
use arkhe_cli_tui::data::{ArkheStatus, DataSource, DataSourceMode, MockDataSource};
use arkhe_cli_tui::runner::draw;
use arkhe_cli_tui::runtime::{RuntimeConfig, RuntimeDataSource, DEFAULT_ENDPOINT};
use arkhe_cli_tui::screens::InferState;
use arkhe_cli_tui::theme::Palette;

#[test]
fn live_default_endpoint_renders_disconnected_banner_when_unreachable() {
    let config = RuntimeConfig::new(DEFAULT_ENDPOINT);
    let data = RuntimeDataSource::new_disconnected(config, "connection refused");
    assert_eq!(data.connection_info().mode, DataSourceMode::Disconnected);
    assert!(!data.is_demo());

    let mut app = App::new();
    let infer_state = InferState::default();

    let backend = TestBackend::new(100, 24);
    let mut terminal = Terminal::new(backend).expect("create test terminal");
    terminal
        .draw(|f| draw(f, &mut app, &infer_state, &data))
        .expect("draw disconnected screen");

    let buffer = terminal.backend().buffer();
    let top_row: String = (0..100).map(|x| buffer[(x, 0)].symbol()).collect();

    assert!(
        top_row.contains(ArkheStatus::Failed.symbol()),
        "disconnected banner missing failure symbol (INV-TUI-05): {top_row}"
    );
    assert!(
        top_row.contains("[DESCONECTADO]") || top_row.contains("[DISCONNECTED]"),
        "disconnected banner missing localized label: {top_row}"
    );
    let has_failed_fg = (0..100).any(|x| buffer[(x, 0)].fg == Palette::FAILED);
    assert!(
        has_failed_fg,
        "disconnected banner must use Palette::FAILED foreground color"
    );
}

#[test]
fn cli_unknown_arg_exits_nonzero() {
    let bin = env!("CARGO_BIN_EXE_arkhe-tui");

    for args in [&["--invalid"][..], &["--demo", "--extra"][..]] {
        let out = Command::new(bin)
            .args(args)
            .env_remove("ARKHE_OS_URL")
            .env("ARKHE_LANG", "pt-BR")
            .output()
            .expect("run arkhe-tui with unknown args");
        assert!(
            !out.status.success(),
            "expected non-zero exit for args {args:?}"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.trim().is_empty(),
            "expected error message on stderr for args {args:?}"
        );
    }
}

#[test]
fn cli_help_exits_zero_and_documents_live_and_demo_options() {
    let bin = env!("CARGO_BIN_EXE_arkhe-tui");

    let out = Command::new(bin)
        .arg("--help")
        .env("ARKHE_LANG", "pt-BR")
        .output()
        .expect("run arkhe-tui --help");
    assert!(out.status.success(), "expected --help to exit 0");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("--endpoint"),
        "expected --help output to document --endpoint, got: {stdout}"
    );
    assert!(
        stdout.contains("--runtime-url"),
        "expected --help output to document --runtime-url, got: {stdout}"
    );
    assert!(
        stdout.contains("--demo"),
        "expected --help output to document --demo, got: {stdout}"
    );
    assert!(
        stdout.contains("--fail-fast"),
        "expected --help output to document --fail-fast, got: {stdout}"
    );
}

#[test]
fn demo_banner_renders_on_all_five_screens_with_symbol_text_and_partial_color() {
    let data = MockDataSource::demo();
    assert!(data.is_demo());

    let infer_state = InferState::default();

    for screen in Screen::ALL {
        let mut app = App::new();
        app.set_screen(screen);

        let backend = TestBackend::new(100, 24);
        let mut terminal = Terminal::new(backend).expect("create test terminal");
        terminal
            .draw(|f| draw(f, &mut app, &infer_state, &data))
            .expect("draw screen");

        let buffer = terminal.backend().buffer();
        let top_row: String = (0..100).map(|x| buffer[(x, 0)].symbol()).collect();

        assert!(
            top_row.contains(ArkheStatus::Partial.symbol()),
            "screen {screen:?} banner missing warning symbol (INV-TUI-05): {top_row}"
        );
        assert!(
            top_row.contains("[DEMO]"),
            "screen {screen:?} banner missing [DEMO] text: {top_row}"
        );

        let has_partial_fg = (0..100).any(|x| buffer[(x, 0)].fg == Palette::PARTIAL);
        assert!(
            has_partial_fg,
            "screen {screen:?} banner must use Palette::PARTIAL foreground color"
        );
    }
}

#[test]
fn demo_inference_uses_blake3_and_labels_demo_digest() {
    let data = MockDataSource::demo();
    let prompt = "verificar digest blake3";
    let expected_hash = *blake3::hash(prompt.as_bytes()).as_bytes();
    let expected_hex = hex::encode(expected_hash);

    let result = data
        .execute(prompt, "text_generation")
        .expect("demo execute should succeed");
    assert_eq!(result.record_hash, expected_hash);
    assert!(
        result.output.contains("[DEMO]"),
        "demo inference output should be marked as [DEMO]: {}",
        result.output
    );

    let mut app = App::new();
    app.set_screen(Screen::Infer);
    let mut infer_state = InferState::default();
    infer_state.complete(result);

    let backend = TestBackend::new(120, 24);
    let mut terminal = Terminal::new(backend).expect("create test terminal");
    terminal
        .draw(|f| draw(f, &mut app, &infer_state, &data))
        .expect("draw infer done screen");

    let rendered: String = terminal
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|c| c.symbol())
        .collect();

    assert!(
        rendered.contains("hash_demo:") || rendered.contains("demo_hash:"),
        "expected demo hash label in infer output: {rendered}"
    );
    assert!(
        rendered.contains("(DEMO simulado)") || rendered.contains("(DEMO simulated)"),
        "expected demo hash suffix in infer output: {rendered}"
    );
    assert!(
        rendered.contains(&expected_hex),
        "expected full blake3 hex digest in infer output"
    );
}
