use clap::Parser;

use clap::Parser;

use clap::Parser;

use clap::Parser;

use arkhe_cli_tui::data::MockDataSource;
use arkhe_cli_tui::runner;
use arkhe_cli_tui::runtime::{RuntimeConfig, RuntimeDataSource};

#[allow(dead_code)]
#[derive(Debug, Parser)]
#[command(name = "arkhe-tui", version, about = "Terminal UI para o Arkhe OS")]
struct Cli {
    /// Endpoint HTTP do arkhe-os (também lê ARKHE_OS_URL)
    #[arg(long)]
    endpoint: Option<String>,

    /// Endpoint HTTP do arkhe-runtime para inferência em /v1/work/simple (também lê ARKHE_RUNTIME_URL)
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

#[derive(Debug, Clone, PartialEq, Eq)]
enum LaunchError {
    MissingModeOrEndpoint,
}

fn resolve_launch_mode<F>(cli: &Cli, env_var: F) -> Result<LaunchMode, LaunchError>
where
    F: Fn(&str) -> Option<String>,
{
    if cli.demo {
        return Ok(LaunchMode::Demo);
    }

    let endpoint = cli
        .endpoint
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| env_var("ARKHE_OS_URL").filter(|s| !s.trim().is_empty()))
        .ok_or(LaunchError::MissingModeOrEndpoint)?;

    let runtime_url = cli
        .runtime_url
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| env_var("ARKHE_RUNTIME_URL").filter(|s| !s.trim().is_empty()));

    let trust_anchor = env_var("ARKHE_TRUST_ANCHOR").filter(|s| !s.trim().is_empty());
    let runtime_token = env_var("ARKHE_RUNTIME_TOKEN").filter(|s| !s.trim().is_empty());

    Ok(LaunchMode::Live {
        endpoint,
        runtime_url,
        trust_anchor,
        runtime_token,
    })
}

fn main() -> std::io::Result<()> {
    let cli = Cli::parse();
    match resolve_launch_mode(&cli, |k| std::env::var(k).ok()) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_without_args_or_env_fails_closed() {
        let cli = Cli::parse_from(["arkhe-tui"]);
        assert_eq!(
            resolve_launch_mode(&cli, |_| None),
            Err(LaunchError::MissingModeOrEndpoint)
        );
    }

    #[test]
    fn cli_blank_endpoint_and_env_fail_closed() {
        let cli = Cli::parse_from(["arkhe-tui", "--endpoint", "   "]);
        assert_eq!(
            resolve_launch_mode(&cli, |_| Some("  ".into())),
            Err(LaunchError::MissingModeOrEndpoint)
        );
    }

    #[test]
    fn cli_reads_env_vars_and_prefers_explicit_flags() {
        let cli_env = Cli::parse_from(["arkhe-tui"]);
        let mode = resolve_launch_mode(&cli_env, |k| match k {
            "ARKHE_OS_URL" => Some("http://arkhe-os:8080".into()),
            "ARKHE_RUNTIME_URL" => Some("http://arkhe-runtime:8090".into()),
            "ARKHE_TRUST_ANCHOR" => Some("arkhe:reference-node-2026".into()),
            "ARKHE_RUNTIME_TOKEN" => Some("secret-token".into()),
            _ => None,
        });
        assert_eq!(
            mode,
            Ok(LaunchMode::Live {
                endpoint: "http://arkhe-os:8080".into(),
                runtime_url: Some("http://arkhe-runtime:8090".into()),
                trust_anchor: Some("arkhe:reference-node-2026".into()),
                runtime_token: Some("secret-token".into()),
            })
        );

        let cli_flag = Cli::parse_from([
            "arkhe-tui",
            "--endpoint",
            "http://10.0.0.5:9000",
            "--runtime-url",
            "http://10.0.0.6:9090",
        ]);
        let mode = resolve_launch_mode(&cli_flag, |k| match k {
            "ARKHE_OS_URL" => Some("http://ignored:8080".into()),
            "ARKHE_RUNTIME_URL" => Some("http://ignored:8090".into()),
            _ => None,
        });
        assert_eq!(
            mode,
            Ok(LaunchMode::Live {
                endpoint: "http://10.0.0.5:9000".into(),
                runtime_url: Some("http://10.0.0.6:9090".into()),
                trust_anchor: None,
                runtime_token: None,
            })
        );
    }

    #[test]
    fn cli_demo_flag_selects_demo_mode() {
        let cli = Cli::parse_from(["arkhe-tui", "--demo"]);
        assert_eq!(resolve_launch_mode(&cli, |_| None), Ok(LaunchMode::Demo));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_defaults_to_live_localhost_8080() {
        let cli = Cli::parse_from(["arkhe-tui"]);
        let mode = resolve_launch_mode(&cli, |_| None);
        assert_eq!(
            mode,
            LaunchMode::Live {
                endpoint: DEFAULT_ENDPOINT.to_string(),
                runtime_url: None,
                trust_anchor: None,
                runtime_token: None,
            }
        );
    }

    #[test]
    fn cli_reads_env_vars_and_prefers_explicit_flags() {
        let cli_env = Cli::parse_from(["arkhe-tui"]);
        let mode = resolve_launch_mode(&cli_env, |k| match k {
            "ARKHE_OS_URL" => Some("http://arkhe-os:8080".into()),
            "ARKHE_RUNTIME_URL" => Some("http://arkhe-runtime:8090".into()),
            "ARKHE_TRUST_ANCHOR" => Some("arkhe:reference-node-2026".into()),
            _ => None,
        });
        assert_eq!(
            mode,
            LaunchMode::Live {
                endpoint: "http://arkhe-os:8080".into(),
                runtime_url: Some("http://arkhe-runtime:8090".into()),
                trust_anchor: Some("arkhe:reference-node-2026".into()),
                runtime_token: None,
            }
        );

        let cli_flag = Cli::parse_from([
            "arkhe-tui",
            "--endpoint",
            "http://10.0.0.5:9000",
            "--runtime-url",
            "http://10.0.0.6:9090",
        ]);
        let mode = resolve_launch_mode(&cli_flag, |k| match k {
            "ARKHE_OS_URL" => Some("http://ignored:8080".into()),
            "ARKHE_RUNTIME_URL" => Some("http://ignored:8090".into()),
            _ => None,
        });
        assert_eq!(
            mode,
            LaunchMode::Live {
                endpoint: "http://10.0.0.5:9000".into(),
                runtime_url: Some("http://10.0.0.6:9090".into()),
                trust_anchor: None,
                runtime_token: None,
            }
        );
    }

    #[test]
    fn cli_demo_flag_selects_demo_mode() {
        let cli = Cli::parse_from(["arkhe-tui", "--demo"]);
        assert_eq!(resolve_launch_mode(&cli, |_| None), LaunchMode::Demo);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_defaults_to_live_localhost_8080() {
        let cli = Cli::parse_from(["arkhe-tui"]);
        let mode = resolve_launch_mode(&cli, |_| None);
        assert_eq!(
            mode,
            LaunchMode::Live {
                endpoint: DEFAULT_ENDPOINT.to_string(),
                runtime_url: None,
                trust_anchor: None,
                runtime_token: None,
            }
        );
    }

    #[test]
    fn cli_reads_env_vars_and_prefers_explicit_flags() {
        let cli_env = Cli::parse_from(["arkhe-tui"]);
        let mode = resolve_launch_mode(&cli_env, |k| match k {
            "ARKHE_OS_URL" => Some("http://arkhe-os:8080".into()),
            "ARKHE_RUNTIME_URL" => Some("http://arkhe-runtime:8090".into()),
            "ARKHE_TRUST_ANCHOR" => Some("arkhe:reference-node-2026".into()),
            _ => None,
        });
        assert_eq!(
            mode,
            LaunchMode::Live {
                endpoint: "http://arkhe-os:8080".into(),
                runtime_url: Some("http://arkhe-runtime:8090".into()),
                trust_anchor: Some("arkhe:reference-node-2026".into()),
                runtime_token: None,
            }
        );

        let cli_flag = Cli::parse_from([
            "arkhe-tui",
            "--endpoint",
            "http://10.0.0.5:9000",
            "--runtime-url",
            "http://10.0.0.6:9090",
        ]);
        let mode = resolve_launch_mode(&cli_flag, |k| match k {
            "ARKHE_OS_URL" => Some("http://ignored:8080".into()),
            "ARKHE_RUNTIME_URL" => Some("http://ignored:8090".into()),
            _ => None,
        });
        assert_eq!(
            mode,
            LaunchMode::Live {
                endpoint: "http://10.0.0.5:9000".into(),
                runtime_url: Some("http://10.0.0.6:9090".into()),
                trust_anchor: None,
                runtime_token: None,
            }
        );
    }

    #[test]
    fn cli_demo_flag_selects_demo_mode() {
        let cli = Cli::parse_from(["arkhe-tui", "--demo"]);
        assert_eq!(resolve_launch_mode(&cli, |_| None), LaunchMode::Demo);
    }
    ExitCode::SUCCESS
}
