use std::process::ExitCode;

use arkhe_cli_tui::data::MockDataSource;
use arkhe_cli_tui::runner;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["--demo"] => {
            let data = MockDataSource::demo();
            if let Err(err) = runner::run(&data) {
                eprintln!("{err}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        ["-h"] | ["--help"] => {
            println!("{}", arkhe_l10n::t("tui.cli.help"));
            ExitCode::SUCCESS
        }
        [] => {
            eprintln!("{}", arkhe_l10n::t("tui.cli.demo_required"));
            ExitCode::FAILURE
        }
        [first, ..] => {
            eprintln!(
                "{}",
                arkhe_l10n::t_fmt("tui.cli.unknown_arg", &[("arg", first)])
            );
            ExitCode::FAILURE
        }
    }
}
