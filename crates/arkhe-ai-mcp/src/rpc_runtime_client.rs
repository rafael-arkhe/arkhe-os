use std::time::Duration;

use arkhe_runtime_client::ArkheRuntimeClient;

/// Timeout padrão aplicado às chamadas HTTP para o `arkhe-runtime`.
pub const DEFAULT_RUNTIME_TIMEOUT: Duration = Duration::from_secs(5);

/// Adaptador assíncrono de `arkhe-ai-mcp` sobre o SDK canônico [`ArkheRuntimeClient`].
#[derive(Debug, Clone)]
pub struct RuntimeHttpClient {
    pub(crate) base_url: String,
    pub(crate) sdk: ArkheRuntimeClient,
}
