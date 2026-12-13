use std::process::ExitCode;

use clap::Parser;

use arkhe_cli_tui::data::MockDataSource;
use arkhe_cli_tui::runner;
use arkhe_cli_tui::runtime::{RuntimeConfig, RuntimeDataSource, DEFAULT_ENDPOINT};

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
    let cli = Cli::parse();
    let result = match resolve_launch_mode(&cli, |key| std::env::var(key).ok()) {
        LaunchMode::Demo => {
            let data = MockDataSource::demo();
            runner::run(&data)
        }
        LaunchMode::Live {
            endpoint,
            runtime_url,
            trust_anchor,
            runtime_token,
        } => {
            let config = RuntimeConfig::new(endpoint)
                .with_runtime_url(runtime_url)
                .with_trust_anchor(trust_anchor)
                .with_runtime_token(runtime_token);
            let data = RuntimeDataSource::connect(config);
            runner::run(&data)
        }
    };
    if let Err(err) = result {
        eprintln!("{err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
