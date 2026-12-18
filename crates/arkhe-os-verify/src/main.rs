use std::process::ExitCode;

use arkhe_os_verify::daemon::{run_boot_check, run_daemon, run_health_check};
use clap::Parser;

#[derive(Debug, Parser)]
#[command(
    name = "arkhe-verify",
    about = "Daemon e verificador criptográfico do Arkhe OS"
)]
struct Cli {
    /// Executa a verificação única de saúde do verificador e encerra
    #[arg(long, conflicts_with = "boot_check")]
    health: bool,

    /// Executa a verificação única de integridade na inicialização e encerra
    #[arg(long, conflicts_with = "health")]
    boot_check: bool,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("arkhe-verify: erro: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run(cli: Cli) -> Result<(), String> {
    if cli.health {
        run_health_check()?;
        return Ok(());
    }

    if cli.boot_check {
        run_boot_check()?;
        return Ok(());
    }

    run_daemon().await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_health_flag() {
        let cli = Cli::try_parse_from(["arkhe-verify", "--health"]).unwrap();
        assert!(cli.health);
        assert!(!cli.boot_check);
    }

    #[test]
    fn cli_parses_boot_check_flag() {
        let cli = Cli::try_parse_from(["arkhe-verify", "--boot-check"]).unwrap();
        assert!(!cli.health);
        assert!(cli.boot_check);
    }

    #[test]
    fn cli_parses_daemon_mode_by_default() {
        let cli = Cli::try_parse_from(["arkhe-verify"]).unwrap();
        assert!(!cli.health);
        assert!(!cli.boot_check);
    }

    #[test]
    fn cli_rejects_conflicting_flags() {
        let res = Cli::try_parse_from(["arkhe-verify", "--health", "--boot-check"]);
        assert!(res.is_err());
    }
}
