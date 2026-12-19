use std::path::PathBuf;

use clap::Parser;

use crate::runtime::{RuntimeConfig, DEFAULT_ENDPOINT};

#[derive(Debug, Clone, Parser)]
#[command(
    name = "arkhe-tui",
    version,
    about = "Terminal UI para o Arkhe OS",
    after_help = "Variáveis de ambiente:\n  ARKHE_OS_URL              Endpoint HTTP de telemetria do arkhe-os (padrão: http://127.0.0.1:8081)\n  ARKHE_OS_TELEMETRY_TOKEN  Token Bearer para autenticar /status e /v1/* no arkhe-os\n  ARKHE_RUNTIME_URL         Endpoint HTTP do arkhe-runtime para inferência em /v1/work\n  ARKHE_RUNTIME_TOKEN       Token Bearer opcional para o arkhe-runtime\n  ARKHE_TRUST_ANCHOR        Identificador opcional da âncora de confiança"
)]
pub struct CliArgs {
    /// Endpoint HTTP de telemetria do arkhe-os (também lê ARKHE_OS_URL e ARKHE_OS_TELEMETRY_TOKEN; padrão: http://127.0.0.1:8081)
    #[arg(long)]
    pub endpoint: Option<String>,

    /// Endpoint HTTP do arkhe-runtime para inferência em /v1/work (também lê ARKHE_RUNTIME_URL)
    #[arg(long)]
    pub runtime_url: Option<String>,

    /// Arquivo contendo o token Bearer de telemetria (evita exposição em ps/argv; fallback: ARKHE_OS_TELEMETRY_TOKEN)
    #[arg(long)]
    pub telemetry_token_file: Option<PathBuf>,

    /// Executa com dados simulados locais e exibe o banner [DEMO] em todas as telas
    #[arg(long, default_value_t = false)]
    pub demo: bool,

    /// Encerra com código de erro na inicialização se o nó arkhe-os estiver desconectado ou rejeitar autenticação
    #[arg(long, default_value_t = false)]
    pub fail_fast: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LaunchMode {
    Demo,
    Live {
        endpoint: String,
        runtime_url: Option<String>,
        trust_anchor: Option<String>,
        runtime_token: Option<String>,
        telemetry_token: Option<String>,
        telemetry_token_file: Option<PathBuf>,
        fail_fast: bool,
    },
}

impl LaunchMode {
    pub fn into_runtime_config(self) -> Option<RuntimeConfig> {
        match self {
            LaunchMode::Demo => None,
            LaunchMode::Live {
                endpoint,
                runtime_url,
                trust_anchor,
                runtime_token,
                telemetry_token,
                telemetry_token_file,
                ..
            } => Some(
                RuntimeConfig::new(endpoint)
                    .with_runtime_url(runtime_url)
                    .with_trust_anchor(trust_anchor)
                    .with_runtime_token(runtime_token)
                    .with_telemetry_token(telemetry_token)
                    .with_telemetry_token_file(telemetry_token_file),
            ),
        }
    }
}

pub fn resolve_launch_mode<F>(cli: &CliArgs, env_var: F) -> LaunchMode
where
    F: Fn(&str) -> Option<String>,
{
    if cli.demo {
        return LaunchMode::Demo;
    }

    let endpoint = cli
        .endpoint
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| env_var("ARKHE_OS_URL").filter(|s| !s.trim().is_empty()))
        .unwrap_or_else(|| DEFAULT_ENDPOINT.to_string());

    let runtime_url = cli
        .runtime_url
        .clone()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| env_var("ARKHE_RUNTIME_URL").filter(|s| !s.trim().is_empty()));

    let trust_anchor = env_var("ARKHE_TRUST_ANCHOR").filter(|s| !s.trim().is_empty());
    let runtime_token = env_var("ARKHE_RUNTIME_TOKEN").filter(|s| !s.trim().is_empty());
    let telemetry_token_file = cli
        .telemetry_token_file
        .clone()
        .filter(|p| !p.as_os_str().is_empty());
    let telemetry_token = if telemetry_token_file.is_some() {
        None
    } else {
        env_var("ARKHE_OS_TELEMETRY_TOKEN").filter(|s| !s.trim().is_empty())
    };

    LaunchMode::Live {
        endpoint,
        runtime_url,
        trust_anchor,
        runtime_token,
        telemetry_token,
        telemetry_token_file,
        fail_fast: cli.fail_fast,
    }
}
