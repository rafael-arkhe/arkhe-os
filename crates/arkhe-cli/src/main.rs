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
use arkhe_usf::contracts::{
    EvidenceVerdict, FhsAccessOp, FhsAccessRequest, FhsMountPolicy, TrustZone,
};
use arkhe_usf::{
    evaluate_fhs_access_fail_closed, usf_p7_status_summary, validate_evidence_verdict_fail_closed,
};
use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum};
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
    /// Inspeciona telemetria viva 25/25, catálogo canônico e portões fail-closed da USF P7 (`USF-FND-003`)
    Usf(UsfArgs),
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

#[derive(Debug, Args)]
struct UsfArgs {
    #[command(subcommand)]
    action: UsfAction,
}

#[derive(Debug, Subcommand)]
enum UsfAction {
    /// Exibe o relatório de estado normativo e telemetria viva 25/25 da USF P7 (`Freeze Gate: NOT_AUTHORIZED`, `USF-FND-003`)
    Status {
        /// Emite o relatório em formato JSON estruturado
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Inspeciona o catálogo fechado canônico `CANONICAL_LAB_CATALOG` (25 laboratórios A–F)
    Catalog {
        /// Filtra por família (A, B, C, D, E ou F)
        #[arg(long)]
        family: Option<String>,
        /// Emite o catálogo em formato JSON estruturado
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Avalia uma solicitação de acesso FHS em modo fail-closed contra `FhsMountPolicy`
    CheckFhs {
        /// Caminho FHS solicitado (ex.: `/etc/hostname`, `/boot/vmlinuz`)
        #[arg(long)]
        path: String,
        /// Operação FHS solicitada
        #[arg(long, value_enum)]
        op: CliFhsOp,
        /// Zona de confiança solicitante (`Z0..Z6`)
        #[arg(long, value_enum, default_value_t = CliTrustZone::Z1)]
        zone: CliTrustZone,
        /// Digest SHA-256 opcional (`sha256:<64 hex>`) exigido por `/opt` ou `/boot`
        #[arg(long)]
        digest: Option<String>,
        /// Emite o relatório em formato JSON estruturado
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Valida um `EvidenceVerdict` em modo estritamente fail-closed (`USF-FND-003`)
    CheckEvidence {
        /// Identificador da evidência avaliada
        #[arg(long)]
        id: String,
        /// Veredito normativo da evidência
        #[arg(long, value_enum)]
        verdict: CliEvidenceVerdict,
        /// Emite o relatório em formato JSON estruturado
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliFhsOp {
    Read,
    Write,
    Execute,
    DeviceIo,
}

impl From<CliFhsOp> for FhsAccessOp {
    fn from(value: CliFhsOp) -> Self {
        match value {
            CliFhsOp::Read => Self::Read,
            CliFhsOp::Write => Self::Write,
            CliFhsOp::Execute => Self::Execute,
            CliFhsOp::DeviceIo => Self::DeviceIo,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliTrustZone {
    Z0,
    Z1,
    Z2,
    Z3,
    Z4,
    Z5,
    Z6,
}

impl From<CliTrustZone> for TrustZone {
    fn from(value: CliTrustZone) -> Self {
        match value {
            CliTrustZone::Z0 => Self::Z0,
            CliTrustZone::Z1 => Self::Z1,
            CliTrustZone::Z2 => Self::Z2,
            CliTrustZone::Z3 => Self::Z3,
            CliTrustZone::Z4 => Self::Z4,
            CliTrustZone::Z5 => Self::Z5,
            CliTrustZone::Z6 => Self::Z6,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliEvidenceVerdict {
    Pass,
    Fail,
    Inconclusive,
    NotRun,
    Blocked,
    Invalid,
}

impl From<CliEvidenceVerdict> for EvidenceVerdict {
    fn from(value: CliEvidenceVerdict) -> Self {
        match value {
            CliEvidenceVerdict::Pass => Self::Pass,
            CliEvidenceVerdict::Fail => Self::Fail,
            CliEvidenceVerdict::Inconclusive => Self::Inconclusive,
            CliEvidenceVerdict::NotRun => Self::NotRun,
            CliEvidenceVerdict::Blocked => Self::Blocked,
            CliEvidenceVerdict::Invalid => Self::Invalid,
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Commands::Verify(args) => handle_verify(args),
        Commands::Daemon(args) => handle_daemon(args),
        Commands::Tui(args) => handle_tui(args),
        Commands::Usf(args) => handle_usf(args),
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

fn handle_usf(args: UsfArgs) -> ExitCode {
    match args.action {
        UsfAction::Status { json } => {
            let summary = usf_p7_status_summary();
            if json {
                match serde_json::to_string_pretty(&summary) {
                    Ok(rendered) => println!("{rendered}"),
                    Err(err) => {
                        eprintln!("arkhe usf: erro ao serializar JSON: {err}");
                        return ExitCode::from(1);
                    }
                }
            } else {
                println!("USF P7 · {}", summary.freeze_gate_label);
                println!("{}", summary.authority_notice);
                println!(
                    "Telemetria viva: {} | AC-Matrix: {}/{} PASS | Laboratórios: {}/{} impl ({}/{} PASS) | Caminhos FHS complementares: {} | Política FHS padrão válida: {}",
                    summary.telemetry_status.label_pt_br(),
                    summary.ac_gates_passed,
                    summary.ac_gates_total,
                    summary.implemented_labs,
                    summary.total_labs,
                    summary.passed_labs,
                    summary.total_labs,
                    summary.fhs_complementary_paths,
                    summary.default_fhs_policy_valid
                );
                if !summary.telemetry_jcs_sha256.is_empty() {
                    println!("Digest JCS (RFC 8785): {}", summary.telemetry_jcs_sha256);
                }
            }
            if summary.default_fhs_policy_valid && summary.telemetry_status.is_verified() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            }
        }
        UsfAction::Catalog { family, json } => {
            let mut summary = usf_p7_status_summary();
            if let Some(fam) = family {
                let fam_upper = fam.trim().to_ascii_uppercase();
                if !matches!(fam_upper.as_str(), "A" | "B" | "C" | "D" | "E" | "F") {
                    eprintln!(
                        "FAIL_CLOSED: família '{fam}' inválida (esperado A, B, C, D, E ou F)"
                    );
                    return ExitCode::from(2);
                }
                summary.labs.retain(|lab| lab.family == fam_upper);
                summary.total_labs = summary.labs.len();
                summary.implemented_labs = summary.labs.iter().filter(|l| l.implemented).count();
                summary.passed_labs = summary
                    .labs
                    .iter()
                    .filter(|l| l.verdict == EvidenceVerdict::Pass)
                    .count();
            }
            if json {
                match serde_json::to_string_pretty(&summary) {
                    Ok(rendered) => println!("{rendered}"),
                    Err(err) => {
                        eprintln!("arkhe usf: erro ao serializar catálogo JSON: {err}");
                        return ExitCode::from(1);
                    }
                }
            } else {
                println!(
                    "USF P7 · Catálogo Canônico ({}/{} laboratórios impl) · {}",
                    summary.implemented_labs, summary.total_labs, summary.freeze_gate_label
                );
                println!("{}", summary.authority_notice);
                for lab in &summary.labs {
                    println!(
                        "  {} [Família {} · {} · {}] {} · impl={} · {:?}",
                        lab.lab_id,
                        lab.family,
                        lab.plane,
                        lab.family_label,
                        lab.domain,
                        lab.implemented,
                        lab.verdict
                    );
                }
            }
            if summary.telemetry_status.is_verified() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            }
        }
        UsfAction::CheckFhs {
            path,
            op,
            zone,
            digest,
            json,
        } => {
            let trust_zone: TrustZone = zone.into();
            let policy =
                FhsMountPolicy::strict_for_zone(trust_zone).with_default_complementary_matrix();
            let req = FhsAccessRequest {
                path,
                operation: op.into(),
                caller_zone: trust_zone,
                actor_is_root: false,
                artifact_digest: digest,
            };
            let report = evaluate_fhs_access_fail_closed(&policy, &req, false);
            if json {
                match serde_json::to_string_pretty(&report) {
                    Ok(rendered) => println!("{rendered}"),
                    Err(err) => {
                        eprintln!("arkhe usf: erro ao serializar relatório FHS JSON: {err}");
                        return ExitCode::from(1);
                    }
                }
            } else {
                println!(
                    "USF P7 FHS · {:?} {} ({:?}) -> {:?} | Freeze Gate: {}",
                    report.operation,
                    report.path,
                    report.caller_zone,
                    report.verdict,
                    report.freeze_gate
                );
                println!("{}", report.authority_notice);
                println!("Detalhe: {}", report.detail);
            }
            if report.allowed {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            }
        }
        UsfAction::CheckEvidence { id, verdict, json } => {
            let report = validate_evidence_verdict_fail_closed(&id, verdict.into());
            if json {
                match serde_json::to_string_pretty(&report) {
                    Ok(rendered) => println!("{rendered}"),
                    Err(err) => {
                        eprintln!(
                            "arkhe usf: erro ao serializar relatório de evidência JSON: {err}"
                        );
                        return ExitCode::from(1);
                    }
                }
            } else {
                println!(
                    "USF P7 Evidência · {} -> {:?} (aceita={}) | Freeze Gate: {}",
                    report.evidence_id, report.verdict, report.accepted, report.freeze_gate
                );
                println!("{}", report.authority_notice);
                println!("Detalhe: {}", report.detail);
            }
            if report.accepted {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            }
        }
    }
}
