use std::fs;
use std::io;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use arkhe_cli_tui::data::{DataSource, DataSourceMode};
use arkhe_cli_tui::demo::DemoDataSource;
use arkhe_cli_tui::launch::{resolve_launch_mode, CliArgs as TuiCliArgs, LaunchMode};
use arkhe_cli_tui::runner;
use arkhe_cli_tui::runtime::{RuntimeConfig, RuntimeDataSource, DEFAULT_ENDPOINT};
use arkhe_os_verify::daemon::{run_boot_check, run_daemon, run_health_check};
use arkhe_os_verify::replication_manifest::ReplicationManifestV1;
use arkhe_os_verify::verify::{
    verify_artifact_report, verify_envelope_report, verify_replication_manifest_report,
    VerifyReport,
};
use clap::{Args, CommandFactory, Parser, Subcommand};
use clap_complete::Shell;

#[derive(Debug, Parser)]
#[command(
    name = "arkhe",
    version,
    about = "CLI unificada do Arkhe OS para verificação, daemon e TUI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Verifica um artefato (pipeline de 4 gates) ou envelope ML-DSA-65
    Verify(VerifyArgs),
    /// Executa verificações de saúde, inicialização ou o daemon do verificador
    Daemon(DaemonArgs),
    /// Inicia a interface interativa de terminal (TUI) do Arkhe OS
    Tui(TuiArgs),
    /// Gera script de autocompletar para o shell especificado
    Completions(CompletionsArgs),
}

#[derive(Debug, Args)]
struct VerifyArgs {
    /// Caminho do artefato a ser verificado
    artifact: Option<PathBuf>,

    /// Arquivo JSON com evidência criptográfica (hash, chave, assinatura e prova Merkle)
    #[arg(long)]
    evidence: Option<PathBuf>,

    /// Arquivo de envelope de recibo AKG-CBOR-v1 assinado com ML-DSA-65
    #[arg(long, conflicts_with = "evidence")]
    envelope: Option<PathBuf>,

    /// Arquivo da chave pública ML-DSA-65 usada com --envelope
    #[arg(long)]
    key: Option<PathBuf>,

    /// Emite o relatório de verificação em formato JSON estruturado
    #[arg(long, default_value_t = false)]
    json: bool,
}

#[derive(Debug, Args)]
struct DaemonArgs {
    /// Executa a verificação única de saúde do verificador e encerra
    #[arg(long, conflicts_with = "boot_check")]
    health: bool,

    /// Executa a verificação única de integridade na inicialização e encerra
    #[arg(long, conflicts_with = "health")]
    boot_check: bool,
}

#[derive(Debug, Args)]
struct TuiArgs {
    /// Endpoint HTTP de telemetria do arkhe-os (também lê ARKHE_OS_URL; padrão: http://127.0.0.1:8081)
    #[arg(long)]
    endpoint: Option<String>,

    /// Endpoint HTTP do arkhe-runtime para inferência em /v1/work (também lê ARKHE_RUNTIME_URL)
    #[arg(long)]
    runtime_url: Option<String>,

    /// Arquivo contendo o token Bearer de telemetria (evita exposição em ps/argv; fallback: ARKHE_OS_TELEMETRY_TOKEN)
    #[arg(long)]
    telemetry_token_file: Option<PathBuf>,

    /// Executa com dados simulados locais e exibe o banner [DEMO] em todas as telas
    #[arg(long, default_value_t = false)]
    demo: bool,

    /// Encerra com código de erro na inicialização se o nó arkhe-os estiver desconectado ou sem autorização
    #[arg(long, default_value_t = false)]
    fail_fast: bool,
}

#[derive(Debug, Args)]
struct CompletionsArgs {
    /// Shell de destino para o script de autocompletar (bash, zsh, fish, powershell, elvish)
    #[arg(value_enum)]
    shell: Shell,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Commands::Verify(args) => handle_verify(args),
        Commands::Daemon(args) => handle_daemon(args),
        Commands::Tui(args) => handle_tui(args),
        Commands::Completions(args) => handle_completions(args),
    }
}

fn handle_completions(args: CompletionsArgs) -> ExitCode {
    clap_complete::generate(args.shell, &mut Cli::command(), "arkhe", &mut io::stdout());
    ExitCode::SUCCESS
}

fn handle_verify(args: VerifyArgs) -> ExitCode {
    let report = build_verify_report(&args);
    if args.json {
        match serde_json::to_string_pretty(&report) {
            Ok(rendered) => println!("{rendered}"),
            Err(err) => {
                eprintln!("arkhe: erro ao serializar relatório JSON: {err}");
                return ExitCode::from(1);
            }
        }
    } else {
        print_human_report(&report);
    }
    ExitCode::from(report.exit_code)
}

fn build_verify_report(args: &VerifyArgs) -> VerifyReport {
    if let Some(envelope_path) = &args.envelope {
        let label = args
            .artifact
            .as_ref()
            .unwrap_or(envelope_path)
            .display()
            .to_string();

        let Some(key_path) = &args.key else {
            return VerifyReport::malformed_input(
                label,
                "GATE_FAILED",
                "Informe --key <arquivo> ao verificar um envelope com --envelope.",
            );
        };

        let envelope_bytes = match fs::read(envelope_path) {
            Ok(bytes) => bytes,
            Err(err) => {
                return VerifyReport::malformed_input(
                    label,
                    "GATE_FAILED",
                    format!("Falha ao ler envelope '{}': {err}", envelope_path.display()),
                );
            }
        };

        let key_bytes = match fs::read(key_path) {
            Ok(bytes) => bytes,
            Err(err) => {
                return VerifyReport::malformed_input(
                    label,
                    "GATE_FAILED",
                    format!("Falha ao ler chave '{}': {err}", key_path.display()),
                );
            }
        };

        let artifact_bytes = match &args.artifact {
            Some(path) => match fs::read(path) {
                Ok(bytes) => Some(bytes),
                Err(err) => {
                    return VerifyReport::malformed_input(
                        label,
                        "GATE_FAILED",
                        format!("Falha ao ler artefato '{}': {err}", path.display()),
                    );
                }
            },
            None => None,
        };

        return verify_envelope_report(
            label,
            &envelope_bytes,
            &key_bytes,
            artifact_bytes.as_deref(),
        );
    }

    let Some(artifact_path) = &args.artifact else {
        return VerifyReport::malformed_input(
            "",
            "GATE_EMPTY_INPUT",
            "Informe <caminho> do artefato ou --envelope <arquivo> --key <arquivo>.",
        );
    };

    let label = artifact_path.display().to_string();
    let artifact_bytes = match fs::read(artifact_path) {
        Ok(bytes) => bytes,
        Err(err) => {
            return VerifyReport::malformed_input(
                label,
                "GATE_FAILED",
                format!("Falha ao ler artefato '{}': {err}", artifact_path.display()),
            );
        }
    };

    if let Some(evidence_path) = &args.evidence {
        let evidence_raw = match fs::read(evidence_path) {
            Ok(bytes) => bytes,
            Err(err) => {
                return VerifyReport::malformed_input(
                    label,
                    "GATE_FAILED",
                    format!(
                        "Falha ao ler evidência '{}': {err}",
                        evidence_path.display()
                    ),
                );
            }
        };
        let manifest = match ReplicationManifestV1::parse_json(&evidence_raw) {
            Ok(ev) => ev,
            Err(err) => {
                return VerifyReport::malformed_input(label, "GATE_FAILED", err.to_string());
            }
        };
        verify_replication_manifest_report(label, &artifact_bytes, &manifest)
    } else {
        verify_artifact_report(label, &artifact_bytes, None)
    }
}

fn print_human_report(report: &VerifyReport) {
    for gate in &report.gates {
        let icon = match gate.status.as_str() {
            "VERIFIED" => "✓",
            "FAILED" => "✗",
            _ => "○",
        };
        if gate.status == "FAILED" {
            println!(
                "{icon} Gate {} · {:<14} [{}] {}",
                gate.gate_id, gate.name, gate.code, gate.message
            );
        } else {
            println!(
                "{icon} Gate {} · {:<14} {}",
                gate.gate_id, gate.name, gate.message
            );
        }
    }
    println!("─────────────────────────────────────────────────────────────");
    println!("Resultado: {}", report.status);
    if !report.record_hash.is_empty() {
        println!("record_hash: {}", report.record_hash);
    }
    println!("Código de Saída: {}", report.exit_code);
}

fn handle_daemon(args: DaemonArgs) -> ExitCode {
    let result = if args.health {
        run_health_check()
    } else if args.boot_check {
        run_boot_check()
    } else {
        match tokio::runtime::Runtime::new() {
            Ok(rt) => rt.block_on(run_daemon()),
            Err(err) => Err(format!("falha ao inicializar runtime assíncrono: {err}")),
        }
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("arkhe daemon: erro: {err}");
            ExitCode::FAILURE
        }
    }
}

fn handle_tui(args: TuiArgs) -> ExitCode {
    let cli_args = TuiCliArgs {
        endpoint: args.endpoint,
        runtime_url: args.runtime_url,
        telemetry_token_file: args.telemetry_token_file,
        demo: args.demo,
        fail_fast: args.fail_fast,
    };
    match resolve_launch_mode(&cli_args, |k| std::env::var(k).ok()) {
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
            fail_fast: _,
        } => {
            let config = RuntimeConfig::new(endpoint)
                .with_runtime_url(runtime_url)
                .with_trust_anchor(trust_anchor)
                .with_runtime_token(runtime_token)
                .with_telemetry_token(telemetry_token)
                .with_telemetry_token_file(telemetry_token_file);
            let data = RuntimeDataSource::connect(config);
            let conn = data.connection_info();
            if conn.mode != DataSourceMode::Live {
                let (banner_key, guidance_key) = if conn.is_auth_failure() {
                    match conn.mode {
                        DataSourceMode::AuthMisconfigured => (
                            "tui.banner.auth_misconfigured",
                            "tui.cli.auth_misconfigured",
                        ),
                        _ => ("tui.banner.auth_required", "tui.cli.auth_required"),
                    }
                } else {
                    ("tui.banner.disconnected", "tui.cli.mode_required")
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
