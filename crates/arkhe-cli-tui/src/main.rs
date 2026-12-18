use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;

use arkhe_cli_tui::data::{ConnectionFailureKind, DataSource, DataSourceMode};
use arkhe_cli_tui::demo::DemoDataSource;
use arkhe_cli_tui::launch::{resolve_launch_mode, CliArgs, LaunchMode};
use arkhe_cli_tui::runner;
use arkhe_cli_tui::runtime::{RuntimeConfig, RuntimeDataSource, DEFAULT_ENDPOINT};

fn main() -> ExitCode {
    let cli = CliArgs::parse();
    match resolve_launch_mode(&cli, |k| std::env::var(k).ok()) {
        LaunchMode::Demo => {
            let data = Arc::new(DemoDataSource::v1_0());
            if let Err(err) = runner::run(data) {
                eprintln!("{err}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        LaunchMode::Live {
            endpoint,
            runtime_url,
            trust_anchor,
            runtime_token,
            telemetry_token,
            telemetry_token_file,
            fail_fast,
        } => {
            let config = RuntimeConfig::new(endpoint)
                .with_runtime_url(runtime_url)
                .with_trust_anchor(trust_anchor)
                .with_runtime_token(runtime_token)
                .with_telemetry_token(telemetry_token)
                .with_telemetry_token_file(telemetry_token_file);
            let data = RuntimeDataSource::connect(config);
            let conn = data.connection_info();
            if fail_fast && conn.mode == DataSourceMode::Disconnected {
                let (banner_key, guidance_key) = match conn.failure_kind {
                    Some(ConnectionFailureKind::Unauthorized) => {
                        ("tui.banner.unauthorized", "tui.cli.auth_required")
                    }
                    Some(ConnectionFailureKind::ServerAuthUnconfigured) => (
                        "tui.banner.server_auth_unconfigured",
                        "tui.cli.server_auth_unconfigured",
                    ),
                    Some(ConnectionFailureKind::Offline) | None => {
                        ("tui.banner.disconnected", "tui.cli.mode_required")
                    }
                };
                eprintln!("{}", arkhe_l10n::t(banner_key));
                if let Some(reason) = conn.error {
                    eprintln!(
                        "{}: {reason}",
                        conn.endpoint.as_deref().unwrap_or(DEFAULT_ENDPOINT)
                    );
                }
                eprintln!("{}", arkhe_l10n::t(guidance_key));
                return ExitCode::FAILURE;
            }
            if let Err(err) = runner::run(Arc::new(data)) {
                eprintln!("{err}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_defaults_to_live_localhost_8080() {
        let cli = CliArgs::parse_from(["arkhe-tui"]);
        let mode = resolve_launch_mode(&cli, |_| None);
        assert_eq!(
            mode,
            LaunchMode::Live {
                endpoint: DEFAULT_ENDPOINT.to_string(),
                runtime_url: None,
                trust_anchor: None,
                runtime_token: None,
                telemetry_token: None,
                telemetry_token_file: None,
                fail_fast: false,
            }
        );
    }

    #[test]
    fn cli_reads_env_vars_and_prefers_explicit_flags() {
        let cli_env = CliArgs::parse_from(["arkhe-tui"]);
        let mode = resolve_launch_mode(&cli_env, |k| match k {
            "ARKHE_OS_URL" => Some("http://arkhe-os:8080".into()),
            "ARKHE_RUNTIME_URL" => Some("http://arkhe-runtime:8090".into()),
            "ARKHE_TRUST_ANCHOR" => Some("arkhe:reference-node-2026".into()),
            "ARKHE_OS_TELEMETRY_TOKEN" => {
                Some("tui-telemetry-bearer-token-32-bytes-minimum-value".into())
            }
            _ => None,
        });
        assert_eq!(
            mode,
            LaunchMode::Live {
                endpoint: "http://arkhe-os:8080".into(),
                runtime_url: Some("http://arkhe-runtime:8090".into()),
                trust_anchor: Some("arkhe:reference-node-2026".into()),
                runtime_token: None,
                telemetry_token: Some("tui-telemetry-bearer-token-32-bytes-minimum-value".into()),
                telemetry_token_file: None,
                fail_fast: false,
            }
        );

        let cli_flag = CliArgs::parse_from([
            "arkhe-tui",
            "--endpoint",
            "http://10.0.0.5:9000",
            "--runtime-url",
            "http://10.0.0.6:9090",
            "--telemetry-token-file",
            "/run/secrets/arkhe-telemetry.token",
        ]);
        let mode = resolve_launch_mode(&cli_flag, |k| match k {
            "ARKHE_OS_URL" => Some("http://ignored:8080".into()),
            "ARKHE_RUNTIME_URL" => Some("http://ignored:8090".into()),
            "ARKHE_OS_TELEMETRY_TOKEN" => Some("ignored-env-token".into()),
            _ => None,
        });
        assert_eq!(
            mode,
            LaunchMode::Live {
                endpoint: "http://10.0.0.5:9000".into(),
                runtime_url: Some("http://10.0.0.6:9090".into()),
                trust_anchor: None,
                runtime_token: None,
                telemetry_token: None,
                telemetry_token_file: Some(std::path::PathBuf::from(
                    "/run/secrets/arkhe-telemetry.token"
                )),
                fail_fast: false,
            }
        );
    }

    #[test]
    fn cli_demo_flag_selects_demo_mode() {
        let cli = CliArgs::parse_from(["arkhe-tui", "--demo"]);
        assert_eq!(resolve_launch_mode(&cli, |_| None), LaunchMode::Demo);
    }
}
