use std::process::Command;

use ratatui::backend::TestBackend;
use ratatui::Terminal;

use arkhe_cli_tui::app::{App, Screen};
use arkhe_cli_tui::data::{ArkheStatus, DataSource, MockDataSource};
use arkhe_cli_tui::runner::draw;
use arkhe_cli_tui::screens::InferState;
use arkhe_cli_tui::theme::Palette;

#[test]
fn cli_without_args_exits_nonzero_with_localized_notice() {
    let bin = env!("CARGO_BIN_EXE_arkhe-tui");

    let pt = Command::new(bin)
        .env_remove("ARKHE_OS_URL")
        .env("ARKHE_LANG", "pt-BR")
        .output()
        .expect("run arkhe-tui without args (pt-BR)");
    assert!(
        !pt.status.success(),
        "expected non-zero exit without --endpoint, ARKHE_OS_URL, or --demo"
    );
    let stderr_pt = String::from_utf8_lossy(&pt.stderr);
    assert!(
        stderr_pt.contains("--endpoint") && stderr_pt.contains("ARKHE_OS_URL"),
        "expected live endpoint instructions in pt-BR stderr, got: {stderr_pt}"
    );
    assert!(
        stderr_pt.contains("--demo"),
        "expected --demo instructions in pt-BR stderr, got: {stderr_pt}"
    );
    assert!(
        stderr_pt.contains("arkhe-os-core"),
        "expected backend notice in pt-BR stderr, got: {stderr_pt}"
    );

    let en = Command::new(bin)
        .env_remove("ARKHE_OS_URL")
        .env("ARKHE_LANG", "en-US")
        .output()
        .expect("run arkhe-tui without args (en-US)");
    assert!(
        !en.status.success(),
        "expected non-zero exit without --endpoint, ARKHE_OS_URL, or --demo"
    );
    let stderr_en = String::from_utf8_lossy(&en.stderr);
    assert!(
        stderr_en.contains("--endpoint") && stderr_en.contains("ARKHE_OS_URL"),
        "expected live endpoint instructions in en-US stderr, got: {stderr_en}"
    );
    assert!(
        stderr_en.contains("--demo"),
        "expected --demo instructions in en-US stderr, got: {stderr_en}"
    );
    assert!(
        stderr_en.contains("arkhe-os-core"),
        "expected backend notice in en-US stderr, got: {stderr_en}"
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
fn cli_help_exits_zero_and_documents_live_and_demo_modes() {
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
            .draw(|f| draw(f, &app, &infer_state, &data))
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
        .draw(|f| draw(f, &app, &infer_state, &data))
        .expect("draw infer done screen");

    let rendered: String = terminal
        .backend()
        .buffer()
        .content()
        .iter()
        .map(|c| c.symbol())
        .collect();

    assert!(
        rendered.contains("digest demo:") || rendered.contains("demo digest:"),
        "expected demo digest label in infer output: {rendered}"
    );
    assert!(
        rendered.contains(&expected_hex),
        "expected full blake3 hex digest in infer output"
    );
}
