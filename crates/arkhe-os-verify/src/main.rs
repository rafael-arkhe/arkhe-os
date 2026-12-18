use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use arkhe_l10n::Locale;
use arkhe_os_core::status::component_status;
use arkhe_os_core::types::GateResult;
use arkhe_os_verify::verify::{
    decode_hex_array, format_human_report, verify_4_gates, verify_envelope_report, verify_report,
    verify_report_without_evidence, EvidenceFile, VerificationEvidence, VerificationReport,
    VerifyExitCode,
};
use clap::error::ErrorKind;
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
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => {
            let is_info = matches!(
                err.kind(),
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
            );
            let _ = err.print();
            return if is_info {
                ExitCode::SUCCESS
            } else {
                VerifyExitCode::CliOrIoError.into()
            };
        }
    };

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
        if cli.health || cli.boot_check {
            return Err(
                "os sinalizadores --health e --boot-check não podem ser combinados com verify"
                    .to_string(),
            );
        }
        return run_verify(args);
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

fn run_verify(args: VerifyArgs) -> Result<VerifyExitCode, String> {
    if args.envelope.is_some() && args.path.is_some() {
        return Err("informe apenas <PATH> ou --envelope <FILE>, não ambos".to_string());
    }

    let report = if let Some(envelope_path) = args.envelope {
        let envelope_bytes = fs::read(&envelope_path)
            .map_err(|e| format!("falha ao ler envelope '{}': {e}", envelope_path.display()))?;
        let key_bytes = match args.key {
            Some(key_path) => Some(
                fs::read(&key_path)
                    .map_err(|e| format!("falha ao ler chave pública '{key_path}': {e}"))?,
            ),
            None => None,
        };
        verify_envelope_report(
            &envelope_path.display().to_string(),
            &envelope_bytes,
            key_bytes.as_deref(),
        )
    } else if let Some(artifact_path) = args.path {
        let artifact_bytes = fs::read(&artifact_path)
            .map_err(|e| format!("falha ao ler artefato '{}': {e}", artifact_path.display()))?;
        let label = artifact_path.display().to_string();

        if let Some(evidence_path) = args.evidence {
            let raw = fs::read_to_string(&evidence_path).map_err(|e| {
                format!(
                    "falha ao ler arquivo de evidência '{}': {e}",
                    evidence_path.display()
                )
            })?;
            let evidence_file: EvidenceFile = serde_json::from_str(&raw).map_err(|e| {
                format!(
                    "JSON de evidência inválido em '{}': {e}",
                    evidence_path.display()
                )
            })?;
            let expected_blake3 =
                decode_hex_array::<32>(&evidence_file.expected_blake3, "expected_blake3")?;
            let verifying_key =
                decode_hex_array::<32>(&evidence_file.verifying_key, "verifying_key")?;
            let signature = decode_hex_array::<64>(&evidence_file.signature, "signature")?;
            let root = decode_hex_array::<32>(&evidence_file.root, "root")?;
            let siblings = evidence_file
                .siblings
                .iter()
                .enumerate()
                .map(|(i, s)| decode_hex_array::<32>(s, &format!("siblings[{i}]")))
                .collect::<Result<Vec<[u8; 32]>, String>>()?;

            verify_report(
                &label,
                VerificationEvidence {
                    artifact: &artifact_bytes,
                    expected_blake3: &expected_blake3,
                    verifying_key: &verifying_key,
                    signature: &signature,
                    leaf_index: evidence_file.leaf_index,
                    siblings: &siblings,
                    root: &root,
                },
            )
        } else if let (Some(hash), Some(key), Some(sig), Some(root)) =
            (args.hash, args.key, args.sig, args.root)
        {
            let expected_blake3 = decode_hex_array::<32>(&hash, "--hash")?;
            let verifying_key = decode_fixed_bytes_or_file::<32>(&key, "--key")?;
            let signature = decode_fixed_bytes_or_file::<64>(&sig, "--sig")?;
            let root_bytes = decode_hex_array::<32>(&root, "--root")?;
            let siblings = args
                .siblings
                .iter()
                .enumerate()
                .map(|(i, s)| decode_hex_array::<32>(s, &format!("--siblings[{i}]")))
                .collect::<Result<Vec<[u8; 32]>, String>>()?;

            verify_report(
                &label,
                VerificationEvidence {
                    artifact: &artifact_bytes,
                    expected_blake3: &expected_blake3,
                    verifying_key: &verifying_key,
                    signature: &signature,
                    leaf_index: args.leaf_index.unwrap_or(0),
                    siblings: &siblings,
                    root: &root_bytes,
                },
            )
        } else {
            verify_report_without_evidence(&label, &artifact_bytes)
        }
    } else {
        return Err("informe um caminho de artefato <PATH> ou --envelope <FILE>".to_string());
    };

    emit_report(&report, args.json)?;
    Ok(exit_code_from_report(&report))
}

fn decode_fixed_bytes_or_file<const N: usize>(value: &str, field: &str) -> Result<[u8; N], String> {
    if let Ok(decoded) = decode_hex_array::<N>(value, field) {
        return Ok(decoded);
    }
    let path = Path::new(value);
    if path.is_file() {
        let raw =
            fs::read(path).map_err(|e| format!("{field}: falha ao ler arquivo '{value}': {e}"))?;
        if raw.len() == N {
            let mut arr = [0u8; N];
            arr.copy_from_slice(&raw);
            return Ok(arr);
        }
        if let Ok(text) = std::str::from_utf8(&raw) {
            return decode_hex_array::<N>(text, field);
        }
        return Err(format!(
            "{field}: arquivo '{value}' deve conter {N} bytes brutos ou hexadecimal válido"
        ));
    }
    decode_hex_array::<N>(value, field)
}

fn emit_report(report: &VerificationReport, json: bool) -> Result<(), String> {
    if json {
        let serialized = serde_json::to_string_pretty(report)
            .map_err(|e| format!("falha ao serializar relatório JSON: {e}"))?;
        println!("{serialized}");
    } else {
        print!("{}", format_human_report(report, Locale::active()));
    }
    Ok(())
}

fn exit_code_from_report(report: &VerificationReport) -> VerifyExitCode {
    match report.exit_code {
        0 => VerifyExitCode::Verified,
        1 => VerifyExitCode::CliOrIoError,
        2 => VerifyExitCode::SanitizationOrHashFailure,
        3 => VerifyExitCode::SignatureOrPolicyFailure,
        4 => VerifyExitCode::InclusionFailure,
        _ => VerifyExitCode::CliOrIoError,
    }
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

    #[test]
    fn cli_parses_verify_subcommand_artifact_and_envelope() {
        let artifact_cli = Cli::try_parse_from([
            "arkhe-verify",
            "verify",
            "/tmp/model.bin",
            "--evidence",
            "/tmp/ev.json",
            "--json",
        ])
        .unwrap();
        match artifact_cli.command {
            Some(Commands::Verify(args)) => {
                assert_eq!(args.path, Some(PathBuf::from("/tmp/model.bin")));
                assert_eq!(args.evidence, Some(PathBuf::from("/tmp/ev.json")));
                assert!(args.json);
            }
            None => panic!("esperado subcomando verify"),
        }

        let env_cli = Cli::try_parse_from([
            "arkhe-verify",
            "verify",
            "--envelope",
            "/tmp/receipt.cbor",
            "--key",
            "/tmp/pk.bin",
            "--json",
        ])
        .unwrap();
        match env_cli.command {
            Some(Commands::Verify(args)) => {
                assert_eq!(args.envelope, Some(PathBuf::from("/tmp/receipt.cbor")));
                assert_eq!(args.key.as_deref(), Some("/tmp/pk.bin"));
                assert!(args.json);
            }
            None => panic!("esperado subcomando verify"),
        }
    }
}
