use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use arkhe_l10n::Locale;
use arkhe_os_core::types::GateResult;
use arkhe_os_verify::daemon::{run_boot_check, run_daemon, run_health_check};
use arkhe_os_verify::release_manifest::{
    generate_release_manifest, verify_release_manifest, OsReleaseManifestError,
    OsReleaseManifestV1, OsReleaseManifestVerifier, ReleaseManifestVerifyReport,
    Sha256ReleaseManifestVerifier, RELEASE_MANIFEST_FILENAME,
};
use arkhe_os_verify::replication_manifest::ReplicationManifestV1;
use arkhe_os_verify::verify::{
    decode_hex_array, format_human_report, verify_artifact_report, verify_envelope_report,
    verify_replication_manifest_report, GateReport, VerificationEvidence, VerifyExitCode,
    VerifyReport,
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
    /// Gera ou verifica o manifesto de release OS-level (SHA-256, proveniência e smoke tests)
    ReleaseManifest(ReleaseManifestArgs),
}

#[derive(Debug, Args)]
#[command(args_conflicts_with_subcommands = true)]
struct ReleaseManifestArgs {
    /// Ação opcional do manifesto de pacote (`generate` ou `verify`)
    #[command(subcommand)]
    action: Option<ReleaseManifestAction>,

    /// Caminho do arquivo release-manifest.json (contrato OS-level v1)
    #[arg(value_name = "MANIFEST")]
    manifest: Option<PathBuf>,

    /// Diretório base para resolução dos caminhos relativos dos artefatos (padrão: diretório do manifesto)
    #[arg(long, value_name = "DIR")]
    base_dir: Option<PathBuf>,

    /// Emite o relatório estruturado em formato JSON na saída padrão
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Subcommand)]
enum ReleaseManifestAction {
    /// Gera `release-manifest.json`, `arkhe-node.sha256`, proveniência e SBOM (fail-closed)
    Generate {
        /// Diretório de saída dos artefatos de distribuição
        #[arg(long, default_value = "dist", value_name = "DIR")]
        dist_dir: PathBuf,

        /// Caminho explícito do binário compilado do nó (`arkhe-os`)
        #[arg(long, value_name = "FILE")]
        binary: Option<PathBuf>,

        /// Diretório opcional com arquivos de template de release (`release/template`)
        #[arg(long, value_name = "DIR")]
        template_dir: Option<PathBuf>,

        /// Versão semântica gravada no manifesto de release
        #[arg(long, default_value = env!("CARGO_PKG_VERSION"), value_name = "VERSION")]
        version: String,

        /// Emite o manifesto estruturado em JSON na saída padrão
        #[arg(long)]
        json: bool,
    },
    /// Verifica integridade SHA-256, schema e proveniência do manifesto de release (fail-closed)
    Verify {
        /// Diretório contendo os artefatos de distribuição
        #[arg(long, default_value = "dist", value_name = "DIR")]
        dist_dir: PathBuf,

        /// Caminho opcional do manifesto JSON (padrão: `<dist-dir>/release-manifest.json`)
        #[arg(long, value_name = "FILE")]
        manifest: Option<PathBuf>,

        /// Emite o relatório de verificação em JSON na saída padrão
        #[arg(long)]
        json: bool,
    },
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
                VerifyExitCode::MalformedInput.into()
            };
        }
    };

    match run(cli).await {
        Ok(code) => code.into(),
        Err(err) => {
            eprintln!("arkhe-verify: erro: {err}");
            VerifyExitCode::MalformedInput.into()
        }
    }
}

async fn run(cli: Cli) -> Result<VerifyExitCode, String> {
    if let Some(command) = cli.command {
        if cli.health || cli.boot_check {
            return Err(
                "os sinalizadores --health e --boot-check não podem ser combinados com subcomandos"
                    .to_string(),
            );
        }
        return match command {
            Commands::Verify(args) => run_verify(args),
            Commands::ReleaseManifest(args) => run_release_manifest(args),
        };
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
        let label = envelope_path.display().to_string();
        let envelope_bytes = fs::read(&envelope_path)
            .map_err(|e| format!("falha ao ler envelope '{label}': {e}"))?;
        if let Some(key_path) = args.key {
            let key_bytes = fs::read(&key_path)
                .map_err(|e| format!("falha ao ler chave pública '{key_path}': {e}"))?;
            verify_envelope_report(label, &envelope_bytes, &key_bytes, None)
        } else {
            missing_envelope_key_report(label, &envelope_bytes)
        }
    } else if let Some(artifact_path) = args.path {
        let artifact_bytes = fs::read(&artifact_path)
            .map_err(|e| format!("falha ao ler artefato '{}': {e}", artifact_path.display()))?;
        let label = artifact_path.display().to_string();

        if let Some(evidence_path) = args.evidence {
            let raw = fs::read(&evidence_path).map_err(|e| {
                format!(
                    "falha ao ler arquivo de evidência '{}': {e}",
                    evidence_path.display()
                )
            })?;
            let manifest = ReplicationManifestV1::parse_json(&raw).map_err(|e| {
                format!(
                    "manifesto ReplicationManifestV1 inválido em '{}': {e}",
                    evidence_path.display()
                )
            })?;
            verify_replication_manifest_report(label, &artifact_bytes, &manifest)
        } else if let (Some(hash), Some(key), Some(sig), Some(root)) =
            (args.hash, args.key, args.sig, args.root)
        {
            let expected_blake3 =
                decode_hex_array::<32>(&hash).map_err(|e| format!("--hash: {e}"))?;
            let verifying_key = decode_fixed_bytes_or_file::<32>(&key, "--key")?;
            let signature = decode_fixed_bytes_or_file::<64>(&sig, "--sig")?;
            let root_bytes = decode_hex_array::<32>(&root).map_err(|e| format!("--root: {e}"))?;
            let siblings = args
                .siblings
                .iter()
                .enumerate()
                .map(|(i, s)| {
                    decode_hex_array::<32>(s).map_err(|e| format!("--siblings[{i}]: {e}"))
                })
                .collect::<Result<Vec<[u8; 32]>, String>>()?;

            let evidence = VerificationEvidence {
                artifact: &artifact_bytes,
                expected_blake3: &expected_blake3,
                verifying_key: &verifying_key,
                signature: &signature,
                leaf_index: args.leaf_index.unwrap_or(0),
                siblings: &siblings,
                root: &root_bytes,
            };
            verify_artifact_report(label, &artifact_bytes, Some(&evidence))
        } else {
            verify_artifact_report(label, &artifact_bytes, None)
        }
    } else {
        return Err("informe um caminho de artefato <PATH> ou --envelope <FILE>".to_string());
    };

    emit_report(&report, args.json)?;
    Ok(report.exit_code_enum())
}

fn run_os_release_manifest_v1(
    manifest_path: &Path,
    base_dir: Option<PathBuf>,
    json: bool,
) -> Result<VerifyExitCode, String> {
    let raw = fs::read(manifest_path).map_err(|e| {
        format!(
            "falha ao ler manifesto de release '{}': {e}",
            manifest_path.display()
        )
    })?;
    let manifest = OsReleaseManifestV1::parse_json(&raw).map_err(|e| e.to_string())?;
    let base_dir = base_dir.unwrap_or_else(|| {
        manifest_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."))
    });

    let verifier = Sha256ReleaseManifestVerifier;
    match verifier.verify_manifest(&manifest, &base_dir) {
        Ok(report) => {
            if json {
                let serialized = serde_json::to_string_pretty(&report)
                    .map_err(|e| format!("falha ao serializar relatório JSON: {e}"))?;
                println!("{serialized}");
            } else {
                println!(
                    "arkhe-verify: manifesto de release {} verificado ({} targets, {} artefatos com SHA-256 validado)",
                    report.release_version,
                    report.verified_targets.len(),
                    report.verified_artifacts
                );
            }
            Ok(VerifyExitCode::Verified)
        }
        Err(err) => {
            let exit_code = match &err {
                OsReleaseManifestError::Sha256Mismatch { .. }
                | OsReleaseManifestError::InvalidSha256Format { .. }
                | OsReleaseManifestError::ArtifactSizeMismatch { .. } => {
                    VerifyExitCode::HashMismatch
                }
                _ => VerifyExitCode::MalformedInput,
            };
            if json {
                let payload = serde_json::json!({
                    "status": "FAILED",
                    "exit_code": exit_code.as_u8(),
                    "error": err.to_string(),
                });
                let serialized = serde_json::to_string_pretty(&payload)
                    .map_err(|e| format!("falha ao serializar erro JSON: {e}"))?;
                println!("{serialized}");
                Ok(exit_code)
            } else {
                eprintln!("arkhe-verify: erro no manifesto de release: {err}");
                Ok(exit_code)
            }
        }
    }
}

fn missing_envelope_key_report(label: String, envelope_bytes: &[u8]) -> VerifyReport {
    let locale = Locale::active();
    let missing = GateResult::fail_coded_for("GATE_EVIDENCE_REQUIRED", locale);
    VerifyReport {
        status: "FAILED".to_string(),
        artifact: label,
        record_hash: blake3::hash(envelope_bytes).to_hex().to_string(),
        exit_code: VerifyExitCode::SignatureFailed.as_u8(),
        gates: vec![
            GateReport {
                gate_id: 0,
                name: "Sanitização".to_string(),
                status: "VERIFIED".to_string(),
                code: "GATE_PASS".to_string(),
                message: GateResult::Pass.localized_message(locale),
            },
            GateReport {
                gate_id: 1,
                name: "Hash".to_string(),
                status: "SKIPPED".to_string(),
                code: "GATE_SKIPPED".to_string(),
                message: "Gate ignorado devido a falha anterior no pipeline.".to_string(),
            },
            GateReport {
                gate_id: 2,
                name: "Assinatura".to_string(),
                status: "FAILED".to_string(),
                code: missing.code().to_string(),
                message: missing.localized_message(locale),
            },
            GateReport {
                gate_id: 3,
                name: "Inclusão".to_string(),
                status: "SKIPPED".to_string(),
                code: "GATE_SKIPPED".to_string(),
                message: "Gate ignorado devido a falha anterior no pipeline.".to_string(),
            },
        ],
    }
}

fn decode_fixed_bytes_or_file<const N: usize>(value: &str, field: &str) -> Result<[u8; N], String> {
    if let Ok(decoded) = decode_hex_array::<N>(value) {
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
            return decode_hex_array::<N>(text).map_err(|e| format!("{field}: {e}"));
        }
        return Err(format!(
            "{field}: arquivo '{value}' deve conter {N} bytes brutos ou hexadecimal válido"
        ));
    }
    decode_hex_array::<N>(value).map_err(|e| format!("{field}: {e}"))
}

fn run_release_manifest(args: ReleaseManifestArgs) -> Result<VerifyExitCode, String> {
    if let Some(action) = args.action {
        return run_release_manifest_action(action);
    }
    if let Some(manifest_path) = args.manifest {
        return run_os_release_manifest_v1(&manifest_path, args.base_dir, args.json);
    }
    Err(
        "informe um subcomando (`generate` ou `verify`) ou o caminho <MANIFEST> de release-manifest.json"
            .to_string(),
    )
}

fn run_release_manifest_action(action: ReleaseManifestAction) -> Result<VerifyExitCode, String> {
    match action {
        ReleaseManifestAction::Generate {
            dist_dir,
            binary,
            template_dir,
            version,
            json,
        } => {
            let manifest = generate_release_manifest(
                &dist_dir,
                binary.as_deref(),
                template_dir.as_deref(),
                &version,
            )
            .map_err(|e| e.to_string())?;

            // Autoverificação imediata fail-closed após a geração.
            verify_release_manifest(&dist_dir, None).map_err(|e| e.to_string())?;

            if json {
                let serialized = serde_json::to_string_pretty(&manifest)
                    .map_err(|e| format!("falha ao serializar manifesto JSON: {e}"))?;
                println!("{serialized}");
            } else {
                println!(
                    "arkhe-verify: manifesto de release gerado e verificado em '{}' ({} artefatos, sha256={})",
                    dist_dir.display(),
                    manifest.artifacts.len(),
                    manifest.manifest_sha256
                );
            }
            Ok(VerifyExitCode::Verified)
        }
        ReleaseManifestAction::Verify {
            dist_dir,
            manifest,
            json,
        } => {
            let manifest_display = manifest
                .clone()
                .unwrap_or_else(|| dist_dir.join(RELEASE_MANIFEST_FILENAME))
                .display()
                .to_string();

            match verify_release_manifest(&dist_dir, manifest.as_deref()) {
                Ok(parsed) => {
                    let report = ReleaseManifestVerifyReport {
                        status: "VERIFIED".to_string(),
                        exit_code: VerifyExitCode::Verified.as_u8(),
                        manifest: manifest_display,
                        manifest_sha256: parsed.manifest_sha256,
                        artifacts_verified: parsed.artifacts.len(),
                        error: None,
                    };
                    if json {
                        let serialized = serde_json::to_string_pretty(&report)
                            .map_err(|e| format!("falha ao serializar relatório JSON: {e}"))?;
                        println!("{serialized}");
                    } else {
                        println!(
                            "arkhe-verify: manifesto de release VERIFIED ({} artefatos, sha256={})",
                            report.artifacts_verified, report.manifest_sha256
                        );
                    }
                    Ok(VerifyExitCode::Verified)
                }
                Err(err) => {
                    let code = if err.is_integrity_mismatch() {
                        VerifyExitCode::HashMismatch
                    } else {
                        VerifyExitCode::MalformedInput
                    };
                    if json {
                        let report = ReleaseManifestVerifyReport {
                            status: "FAILED".to_string(),
                            exit_code: code.as_u8(),
                            manifest: manifest_display,
                            manifest_sha256: String::new(),
                            artifacts_verified: 0,
                            error: Some(err.to_string()),
                        };
                        let serialized = serde_json::to_string_pretty(&report)
                            .map_err(|e| format!("falha ao serializar relatório JSON: {e}"))?;
                        println!("{serialized}");
                    } else {
                        eprintln!("arkhe-verify: erro: {err}");
                    }
                    Ok(code)
                }
            }
        }
    }
}

fn emit_report(report: &VerifyReport, json: bool) -> Result<(), String> {
    if json {
        let serialized = serde_json::to_string_pretty(report)
            .map_err(|e| format!("falha ao serializar relatório JSON: {e}"))?;
        println!("{serialized}");
    } else {
        print!("{}", format_human_report(report, Locale::active()));
    }
    Ok(())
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
            None | Some(Commands::ReleaseManifest(_)) => panic!("esperado subcomando verify"),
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
            None | Some(Commands::ReleaseManifest(_)) => panic!("esperado subcomando verify"),
        }
    }

    #[test]
    fn cli_parses_release_manifest_subcommand() {
        let gen_cli = Cli::try_parse_from([
            "arkhe-verify",
            "release-manifest",
            "generate",
            "--dist-dir",
            "target/release-manifest",
            "--binary",
            "target/release/arkhe-os",
            "--template-dir",
            "release/template",
            "--json",
        ])
        .unwrap();
        match gen_cli.command {
            Some(Commands::ReleaseManifest(ReleaseManifestArgs {
                action:
                    Some(ReleaseManifestAction::Generate {
                        dist_dir,
                        binary,
                        template_dir,
                        json,
                        ..
                    }),
                ..
            })) => {
                assert_eq!(dist_dir, PathBuf::from("target/release-manifest"));
                assert_eq!(binary, Some(PathBuf::from("target/release/arkhe-os")));
                assert_eq!(template_dir, Some(PathBuf::from("release/template")));
                assert!(json);
            }
            _ => panic!("esperado subcomando release-manifest generate"),
        }

        let ver_cli = Cli::try_parse_from([
            "arkhe-verify",
            "release-manifest",
            "verify",
            "--dist-dir",
            "target/release-manifest",
            "--json",
        ])
        .unwrap();
        match ver_cli.command {
            Some(Commands::ReleaseManifest(ReleaseManifestArgs {
                action:
                    Some(ReleaseManifestAction::Verify {
                        dist_dir,
                        manifest,
                        json,
                    }),
                ..
            })) => {
                assert_eq!(dist_dir, PathBuf::from("target/release-manifest"));
                assert!(manifest.is_none());
                assert!(json);
            }
            _ => panic!("esperado subcomando release-manifest verify"),
        }

        let os_cli = Cli::try_parse_from([
            "arkhe-verify",
            "release-manifest",
            "/tmp/release-manifest.json",
            "--base-dir",
            "/tmp",
            "--json",
        ])
        .unwrap();
        match os_cli.command {
            Some(Commands::ReleaseManifest(args)) => {
                assert!(args.action.is_none());
                assert_eq!(
                    args.manifest,
                    Some(PathBuf::from("/tmp/release-manifest.json"))
                );
                assert_eq!(args.base_dir, Some(PathBuf::from("/tmp")));
                assert!(args.json);
            }
            _ => panic!("esperado subcomando release-manifest"),
        }
    }
}
