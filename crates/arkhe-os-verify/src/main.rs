use std::path::PathBuf;
use std::process::ExitCode;

use arkhe_os_core::status::component_status;
use arkhe_os_core::types::GateResult;
use arkhe_os_verify::verify::{verify_4_gates, VerifyExitCode};
use clap::{Args, Parser, Subcommand};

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

    /// Subcomando opcional de verificação sob demanda
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Verifica um artefato (4 gates) ou envelope pós-quântico ML-DSA-65
    Verify(VerifyArgs),
}

#[derive(Debug, Args)]
struct VerifyArgs {
    /// Caminho do artefato a ser verificado nos 4 gates
    #[arg(value_name = "PATH")]
    path: Option<PathBuf>,

    /// Arquivo JSON com evidência criptográfica (hash, chave, assinatura e prova Merkle)
    #[arg(long, value_name = "FILE")]
    evidence: Option<PathBuf>,

    /// Digest BLAKE3 esperado em hexadecimal (32 bytes)
    #[arg(long, value_name = "HEX")]
    hash: Option<String>,

    /// Chave pública (hexadecimal ou caminho de arquivo)
    #[arg(long, value_name = "KEY")]
    key: Option<String>,

    /// Assinatura Ed25519 em hexadecimal (64 bytes) ou caminho de arquivo
    #[arg(long, value_name = "SIG")]
    sig: Option<String>,

    /// Raiz Merkle esperada em hexadecimal (32 bytes)
    #[arg(long, value_name = "HEX")]
    root: Option<String>,

    /// Índice da folha na árvore Merkle
    #[arg(long, value_name = "INDEX")]
    leaf_index: Option<u64>,

    /// Nós irmãos da prova Merkle em hexadecimal (repetível ou separado por vírgula)
    #[arg(long, value_name = "HEX", value_delimiter = ',')]
    siblings: Vec<String>,

    /// Caminho do envelope CBOR de recibo pós-quântico ML-DSA-65
    #[arg(long, value_name = "FILE")]
    envelope: Option<PathBuf>,

    /// Emite o relatório estruturado em formato JSON na saída padrão
    #[arg(long)]
    json: bool,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli).await {
        Ok(code) => code.into(),
        Err(err) => {
            eprintln!("arkhe-verify: erro: {err}");
            VerifyExitCode::CliOrIoError.into()
        }
    }
}

async fn run(cli: Cli) -> Result<VerifyExitCode, String> {
    if let Some(Commands::Verify(args)) = cli.command {
        let _ = args;
        return Err("subcomando verify ainda não implementado".to_string());
    }

    if cli.health {
        run_health_check()?;
        return Ok(VerifyExitCode::Verified);
    }

    if cli.boot_check {
        run_boot_check()?;
        return Ok(VerifyExitCode::Verified);
    }

    run_daemon().await?;
    Ok(VerifyExitCode::Verified)
}

fn run_health_check() -> Result<(), String> {
    let components = component_status();
    let liveness_ok = components
        .iter()
        .any(|c| c.name == "liveness" && c.state == "UP");
    if !liveness_ok {
        return Err("componente liveness indisponível".to_string());
    }

    // Confirma comportamento fail-closed das 4 portas sem evidência.
    match verify_4_gates(b"health-self-check") {
        GateResult::Fail(_) => {}
        GateResult::Pass => {
            return Err(
                "verificação fail-closed inesperadamente aprovada sem evidência".to_string(),
            );
        }
    }

    println!(
        "arkhe-verify: saúde OK ({} componentes avaliados)",
        components.len()
    );
    Ok(())
}

fn run_boot_check() -> Result<(), String> {
    let components = component_status();
    if components.is_empty() {
        return Err("nenhum componente reportado na verificação de inicialização".to_string());
    }

    // Confirma comportamento fail-closed das portas de verificação no boot.
    match verify_4_gates(b"boot-self-check") {
        GateResult::Fail(_) => {}
        GateResult::Pass => {
            return Err("verificação de boot aprovada sem evidência criptográfica".to_string());
        }
    }

    println!(
        "arkhe-verify: verificação de inicialização concluída ({} componentes)",
        components.len()
    );
    Ok(())
}

async fn run_daemon() -> Result<(), String> {
    run_health_check()?;
    println!("arkhe-verify: daemon ativo aguardando sinal de encerramento");
    shutdown_signal().await?;
    println!("arkhe-verify: encerramento limpo concluído");
    Ok(())
}

async fn shutdown_signal() -> Result<(), String> {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .map_err(|e| format!("falha ao registrar manipulador SIGINT: {e}"))
    };

    #[cfg(unix)]
    let terminate = async {
        let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .map_err(|e| format!("falha ao registrar manipulador SIGTERM: {e}"))?;
        sigterm.recv().await;
        Ok::<(), String>(())
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<Result<(), String>>();

    tokio::select! {
        res = ctrl_c => res,
        res = terminate => res,
    }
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
