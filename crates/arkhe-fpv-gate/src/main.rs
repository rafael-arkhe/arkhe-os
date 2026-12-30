//! Binário CLI *fail-closed* para validação das 8 etapas e 6 travas de segurança FPV.

use std::path::PathBuf;
use std::process::ExitCode;

use arkhe_fpv_gate::{
    audit_flight_config, evaluate_manifest, parse_betaflight_diff_strict,
    parse_bf_policy_strict_json, parse_elrs_policy_strict_json, parse_elrs_profile_strict_json,
    parse_manifest_file, AuditErrorCode, BetaflightAuditInput, BetaflightDiffPolicy,
    ElrsRadioPolicy, FlightAuditError, FlightConfigAuditResult, FpvGateDecision, FpvGateVerdict,
};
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

fn render_flight_audit_text(result: &FlightConfigAuditResult) -> String {
    let mut out = String::new();
    let status = if result.passed {
        "APROVADO"
    } else {
        "REPROVADO"
    };
    out.push_str(&format!(
        "Auditoria Betaflight/ELRS: {status} (erros={})\n",
        result.error_count
    ));
    for finding in &result.findings {
        let sev = match finding.severity {
            arkhe_fpv_gate::AuditSeverity::Error => "ERROR",
            arkhe_fpv_gate::AuditSeverity::Warning => "WARNING",
        };
        out.push_str(&format!(
            "- [{sev}] {}: {}\n",
            finding.rule_id, finding.message
        ));
    }
    out
}

fn read_text_fail_closed(path: &std::path::Path) -> Result<String, FlightAuditError> {
    std::fs::read_to_string(path).map_err(|err| {
        FlightAuditError::new(
            AuditErrorCode::IoError,
            format!("Falha ao ler arquivo `{}`: {err}", path.display()),
        )
    })
}

#[allow(clippy::too_many_arguments)]
fn run_audit_flight(
    diff: Option<PathBuf>,
    radio: Option<PathBuf>,
    props_off_failsafe_verified: Option<bool>,
    no_dshot_bidir_support: bool,
    bf_policy_path: Option<PathBuf>,
    elrs_policy_path: Option<PathBuf>,
    parse_diff_only: bool,
    parse_radio_only: bool,
    format: OutputFormat,
) -> ExitCode {
    if parse_diff_only && parse_radio_only {
        eprintln!(
            "FAIL_CLOSED [{}]: --parse-diff-only e --parse-radio-only são mutuamente exclusivos.",
            AuditErrorCode::BfParseError
        );
        return ExitCode::from(1);
    }

    if parse_diff_only {
        let Some(diff_path) = diff else {
            eprintln!(
                "FAIL_CLOSED [{}]: --diff é obrigatório com --parse-diff-only.",
                AuditErrorCode::BfParseError
            );
            return ExitCode::from(1);
        };
        let raw = match read_text_fail_closed(&diff_path) {
            Ok(raw) => raw,
            Err(err) => {
                eprintln!("{err}");
                return ExitCode::from(1);
            }
        };
        match parse_betaflight_diff_strict(&raw) {
            Ok(parsed) => match serde_json::to_string_pretty(&parsed) {
                Ok(json) => {
                    println!("{json}");
                    return ExitCode::SUCCESS;
                }
                Err(err) => {
                    eprintln!("FAIL_CLOSED: erro ao serializar ParsedBetaflightDiff: {err}");
                    return ExitCode::from(1);
                }
            },
            Err(err) => {
                eprintln!("{err}");
                return ExitCode::from(1);
            }
        }
    }

    if parse_radio_only {
        let Some(radio_path) = radio else {
            eprintln!(
                "FAIL_CLOSED [{}]: --radio é obrigatório com --parse-radio-only.",
                AuditErrorCode::ElrsStrictParseError
            );
            return ExitCode::from(1);
        };
        let raw = match read_text_fail_closed(&radio_path) {
            Ok(raw) => raw,
            Err(err) => {
                eprintln!("{err}");
                return ExitCode::from(1);
            }
        };
        match parse_elrs_profile_strict_json(&raw) {
            Ok(profile) => match serde_json::to_string_pretty(&profile) {
                Ok(json) => {
                    println!("{json}");
                    return ExitCode::SUCCESS;
                }
                Err(err) => {
                    eprintln!("FAIL_CLOSED: erro ao serializar ElrsProfileInput: {err}");
                    return ExitCode::from(1);
                }
            },
            Err(err) => {
                eprintln!("{err}");
                return ExitCode::from(1);
            }
        }
    }

    let (Some(diff_path), Some(radio_path)) = (diff, radio) else {
        eprintln!(
            "FAIL_CLOSED [{}]: --diff e --radio são obrigatórios em audit-flight.",
            AuditErrorCode::BfParseError
        );
        return ExitCode::from(1);
    };

    let diff_text = match read_text_fail_closed(&diff_path) {
        Ok(raw) => raw,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::from(1);
        }
    };
    let radio_raw = match read_text_fail_closed(&radio_path) {
        Ok(raw) => raw,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::from(1);
        }
    };

    let mut bf_policy = if let Some(path) = bf_policy_path {
        let raw = match read_text_fail_closed(&path) {
            Ok(raw) => raw,
            Err(err) => {
                eprintln!("{err}");
                return ExitCode::from(1);
            }
        };
        match parse_bf_policy_strict_json(&raw) {
            Ok(policy) => policy,
            Err(err) => {
                eprintln!("{err}");
                return ExitCode::from(1);
            }
        }
    } else {
        BetaflightDiffPolicy::default()
    };
    if no_dshot_bidir_support {
        bf_policy.dshot_bidir_supported = false;
    }

    let elrs_policy = if let Some(path) = elrs_policy_path {
        let raw = match read_text_fail_closed(&path) {
            Ok(raw) => raw,
            Err(err) => {
                eprintln!("{err}");
                return ExitCode::from(1);
            }
        };
        match parse_elrs_policy_strict_json(&raw) {
            Ok(policy) => policy,
            Err(err) => {
                eprintln!("{err}");
                return ExitCode::from(1);
            }
        }
    } else {
        ElrsRadioPolicy::default()
    };

    let elrs_profile = match parse_elrs_profile_strict_json(&radio_raw) {
        Ok(profile) => profile,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::from(1);
        }
    };

    let bf_input = BetaflightAuditInput {
        diff_text,
        policy: bf_policy,
        props_off_failsafe_verified,
    };

    match audit_flight_config(&bf_input, &elrs_profile, &elrs_policy) {
        Ok(result) => {
            match format {
                OutputFormat::Json => match serde_json::to_string_pretty(&result) {
                    Ok(json) => println!("{json}"),
                    Err(err) => {
                        eprintln!("FAIL_CLOSED: erro ao serializar relatório de auditoria: {err}");
                        return ExitCode::from(1);
                    }
                },
                OutputFormat::Text => print!("{}", render_flight_audit_text(&result)),
            }
            if result.passed {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            }
        }
        Err(err) => {
            eprintln!("{err}");
            ExitCode::from(1)
        }
    }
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
        Commands::AuditFlight {
            diff,
            radio,
            props_off_failsafe_verified,
            no_dshot_bidir_support,
            bf_policy,
            elrs_policy,
            parse_diff_only,
            parse_radio_only,
            format,
        } => run_audit_flight(
            diff,
            radio,
            props_off_failsafe_verified,
            no_dshot_bidir_support,
            bf_policy,
            elrs_policy,
            parse_diff_only,
            parse_radio_only,
            format,
        ),
    }
}
