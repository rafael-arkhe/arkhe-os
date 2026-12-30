//! Binário CLI *fail-closed* para validação das 8 etapas e 6 travas de segurança FPV.

use std::path::PathBuf;
use std::process::ExitCode;

use arkhe_fpv_gate::{evaluate_manifest, parse_manifest_file, FpvGateDecision, FpvGateVerdict};
use clap::{Parser, Subcommand, ValueEnum};

/// Validador *fail-closed* das 8 etapas e 6 travas obrigatórias de segurança FPV (`F0.1`).
#[derive(Debug, Parser)]
#[command(
    name = "arkhe-fpv-gate",
    version,
    about = "Validador fail-closed das 8 etapas e 6 travas de segurança FPV (Arkhe OS)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Valida um manifesto JSON FPV sob parsing estrito F0.1 e emite o veredito.
    Validate {
        /// Caminho do arquivo JSON contendo o `FpvBuildManifest`.
        #[arg(long)]
        manifest: PathBuf,
        /// Formato de saída do veredito (`json` ou `text`).
        #[arg(long, value_enum, default_value_t = OutputFormat::Json)]
        format: OutputFormat,
    },
    /// Audita backups `Betaflight diff all` e perfis `EdgeTX`/`ExpressLRS` sob perfil F0.1.
    AuditFlight {
        /// Caminho para o arquivo de backup `Betaflight diff all`.
        #[arg(long)]
        diff: Option<PathBuf>,
        /// Caminho para o arquivo JSON do perfil `EdgeTX`/`ExpressLRS`.
        #[arg(long)]
        radio: Option<PathBuf>,
        /// Confirma explicitamente (`true`/`false`) o teste de failsafe em bancada sem hélices.
        #[arg(long, num_args = 0..=1, default_missing_value = "true")]
        props_off_failsafe_verified: Option<bool>,
        /// Desabilita a exigência de `dshot_bidir = ON` para ESCs sem suporte bidirecional.
        #[arg(long, default_value_t = false)]
        no_dshot_bidir_support: bool,
        /// Caminho opcional para arquivo JSON contendo `BetaflightDiffPolicy`.
        #[arg(long)]
        bf_policy: Option<PathBuf>,
        /// Caminho opcional para arquivo JSON contendo `ElrsRadioPolicy`.
        #[arg(long)]
        elrs_policy: Option<PathBuf>,
        /// Executa apenas o parsing estrito do backup `Betaflight diff all` e emite JSON.
        #[arg(long, default_value_t = false)]
        parse_diff_only: bool,
        /// Executa apenas o parsing estrito F0.1 do perfil JSON `EdgeTX`/`ExpressLRS` e emite JSON.
        #[arg(long, default_value_t = false)]
        parse_radio_only: bool,
        /// Formato de saída do relatório (`json` ou `text`).
        #[arg(long, value_enum, default_value_t = OutputFormat::Json)]
        format: OutputFormat,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum OutputFormat {
    Json,
    Text,
}

fn render_text_verdict(verdict: &FpvGateVerdict) -> String {
    let mut out = String::new();
    let status = match verdict.decision {
        FpvGateDecision::Approved => "APROVADO",
        FpvGateDecision::Rejected => "REJEITADO",
    };
    out.push_str(&format!(
        "Veredito FPV [{}]: {} (esquema {})\n",
        verdict.build_id, status, verdict.schema_version
    ));
    out.push_str(&format!(
        "Etapas aprovadas: {}/{}\n",
        verdict.stages.iter().filter(|s| s.passed).count(),
        verdict.stages.len()
    ));
    out.push_str(&format!(
        "Travas obrigatórias aprovadas: {}/{}\n",
        verdict.safety_locks.iter().filter(|l| l.passed).count(),
        verdict.safety_locks.len()
    ));
    if !verdict.violations.is_empty() {
        out.push_str("Violações detectadas:\n");
        for v in &verdict.violations {
            out.push_str(&format!("  - [{}] {}\n", v.code, v.message));
        }
    }
    out
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Commands::Validate { manifest, format } => match parse_manifest_file(&manifest) {
            Ok(parsed) => {
                let verdict = evaluate_manifest(&parsed);
                match format {
                    OutputFormat::Json => match serde_json::to_string_pretty(&verdict) {
                        Ok(json) => println!("{json}"),
                        Err(err) => {
                            eprintln!("FAIL_CLOSED: erro ao serializar veredito JSON: {err}");
                            return ExitCode::from(1);
                        }
                    },
                    OutputFormat::Text => print!("{}", render_text_verdict(&verdict)),
                }
                match verdict.decision {
                    FpvGateDecision::Approved => ExitCode::SUCCESS,
                    FpvGateDecision::Rejected => ExitCode::from(2),
                }
            }
            Err(err) => {
                eprintln!("{err}");
                ExitCode::from(1)
            }
        },
        Commands::AuditFlight { .. } => {
            eprintln!("FAIL_CLOSED: subcomando audit-flight ainda não conectado à implementação");
            ExitCode::from(1)
        }
    }
}
