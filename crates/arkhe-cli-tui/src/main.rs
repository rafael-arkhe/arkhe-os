use std::process::ExitCode;

use clap::Parser;

use arkhe_cli_tui::data::MockDataSource;
use arkhe_cli_tui::runner;
#[allow(unused_imports)]
use arkhe_cli_tui::runtime::{RuntimeConfig, RuntimeDataSource, DEFAULT_ENDPOINT};

#[allow(dead_code)]
#[derive(Debug, Parser)]
#[command(name = "arkhe-tui", version, about = "Terminal UI para o Arkhe OS")]
struct Cli {
    /// Endpoint HTTP do arkhe-os (também lê ARKHE_OS_URL; padrão: http://127.0.0.1:8080)
    #[arg(long)]
    endpoint: Option<String>,

    /// Endpoint HTTP do arkhe-runtime para inferência em /v1/work (também lê ARKHE_RUNTIME_URL)
    #[arg(long)]
    runtime_url: Option<String>,

    /// Executa com dados simulados locais e exibe o banner [DEMO] em todas as telas
    #[arg(long, default_value_t = false)]
    demo: bool,
}

#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
enum LaunchMode {
    Demo,
    Live {
        endpoint: String,
        runtime_url: Option<String>,
        trust_anchor: Option<String>,
        runtime_token: Option<String>,
    },
}

#[allow(dead_code)]
fn resolve_launch_mode<F>(cli: &Cli, env_var: F) -> LaunchMode
where
    F: Fn(&str) -> Option<String>,
{
    if cli.demo {
        return LaunchMode::Demo;
    }

    let endpoint = cli
        .endpoint
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| env_var("ARKHE_OS_URL").filter(|s| !s.trim().is_empty()))
        .unwrap_or_else(|| DEFAULT_ENDPOINT.to_string());

    let runtime_url = cli
        .runtime_url
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| env_var("ARKHE_RUNTIME_URL").filter(|s| !s.trim().is_empty()));

    let trust_anchor = env_var("ARKHE_TRUST_ANCHOR").filter(|s| !s.trim().is_empty());
    let runtime_token = env_var("ARKHE_RUNTIME_TOKEN").filter(|s| !s.trim().is_empty());

    LaunchMode::Live {
        endpoint,
        runtime_url,
        trust_anchor,
        runtime_token,
    }
}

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
