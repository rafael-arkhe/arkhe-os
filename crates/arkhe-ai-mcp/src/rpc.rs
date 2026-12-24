use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arkhe_l10n::{t_for, Locale};
use arkhe_os_core::formats::{
    assert_not_pickle, inspect_artifact_bytes, is_forbidden_pickle_filename,
    validate_jinja_anti_ssti, ArtifactPolicyError,
};
use arkhe_os_core::status::component_status;
use arkhe_runtime_client::{
    ArkheRuntimeClient, ProposedWork, RuntimeClientError, RuntimeCredentialProvider,
    TelemetryInput, WorkIntentType,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// URL base da seção de erros estruturados do servidor MCP em `docs/API_REFERENCE.md`.
pub const MCP_ERRORS_DOC_URL: &str =
    "https://github.com/rafael-arkhe/arkhe-os/blob/main/docs/API_REFERENCE.md#erros-estruturados";

/// URL base da seção de transporte Streamable HTTP em `docs/API_REFERENCE.md`.
pub const MCP_HTTP_DOC_URL: &str =
    "https://github.com/rafael-arkhe/arkhe-os/blob/main/docs/API_REFERENCE.md#transporte-streamable-http";

/// Versão mais recente suportada da especificação Anthropic MCP.
pub const MCP_PROTOCOL_VERSION_LATEST: &str = "2025-03-26";

/// Versão legada suportada da especificação Anthropic MCP para retrocompatibilidade.
pub const MCP_PROTOCOL_VERSION_LEGACY: &str = "2024-11-05";

/// URI canônica do recurso somente leitura de status dos componentes do Arkhe OS.
pub const RESOURCE_URI_STATUS_COMPONENTS: &str = "arkhe://status/components";

/// URI canônica do recurso somente leitura de saúde do `arkhe-runtime`.
pub const RESOURCE_URI_RUNTIME_HEALTH: &str = "arkhe://runtime/health";

/// URI canônica do recurso somente leitura de metadados e capacidades do servidor MCP.
pub const RESOURCE_URI_SERVER_INFO: &str = "arkhe://server/info";

pub use crate::catalog::{
    CanonicalMcpToolCatalog, CanonicalToolEntry, CanonicalToolId, CatalogValidationError,
    ToolAnnotations, ToolDefinition,
};

/// Envelope JSON-RPC 2.0 estrito aceito pela fronteira MCP (`deny_unknown_fields`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JsonRpcRequest {
    #[serde(default)]
    pub jsonrpc: Option<String>,
    #[serde(default)]
    pub id: Option<Value>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub params: Option<Value>,
}

/// Parâmetros vazios para métodos ou ferramentas que não aceitam campos extras.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmptyParams {}

/// Parâmetros aceitos por `initialize` (MCP 2025-03-26 / 2024-11-05).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InitializeParams {
    #[serde(default)]
    pub protocol_version: Option<String>,
    #[serde(default)]
    pub capabilities: Option<Value>,
    #[serde(default)]
    pub client_info: Option<Value>,
}

/// Parâmetros aceitos por `resources/read`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceReadParams {
    #[serde(default)]
    pub uri: Option<String>,
}

/// Parâmetros aceitos por `tools/call`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolCallParams {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub arguments: Option<Value>,
}

/// Argumentos aceitos pela ferramenta MCP `arkhe_evidence_get`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceGetArgs {
    #[serde(default)]
    pub digest: String,
}

/// Argumentos aceitos pela ferramenta MCP `arkhe_submit_work`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubmitWorkArgs {
    #[serde(default)]
    pub prompt: Option<String>,
    #[serde(default)]
    pub capability: Option<String>,
    #[serde(default)]
    pub requested_by: Option<String>,
    #[serde(default)]
    pub proposed_work: Option<Value>,
    #[serde(default)]
    pub intent: Option<Value>,
}

/// Descritor de recurso somente leitura anunciado em `resources/list` (MCP 2025-03-26).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceDescriptor {
    pub uri: String,
    pub name: String,
    pub description: String,
    pub mime_type: String,
}

/// Conteúdo textual retornado por `resources/read` para uma URI autorizada (MCP 2025-03-26).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceContent {
    pub uri: String,
    pub mime_type: String,
    pub text: String,
}

/// Capacidade `tools` anunciada no handshake `initialize`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolsCapability {}

/// Capacidade `resources` anunciada no handshake `initialize` (MCP 2025-03-26).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourcesCapability {
    pub subscribe: bool,
    pub list_changed: bool,
}

/// Conjunto de capacidades do servidor MCP anunciadas em `initialize`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerCapabilities {
    pub tools: ToolsCapability,
    pub resources: ResourcesCapability,
}

/// Payload estruturado de erro MCP no estilo Stripe com código legível por máquina,
/// mensagem operacional, dica de remediação em pt-BR e link para documentação.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpErrorPayload {
    pub error_code: String,
    pub message: String,
    pub hint: String,
    pub doc_url: String,
}

impl McpErrorPayload {
    pub fn new(
        error_code: impl Into<String>,
        message: impl Into<String>,
        hint: impl Into<String>,
        doc_url: impl Into<String>,
    ) -> Self {
        Self {
            error_code: error_code.into(),
            message: message.into(),
            hint: hint.into(),
            doc_url: doc_url.into(),
        }
    }

    pub fn mcp_auth_unconfigured() -> Self {
        Self::new(
            "MCP_AUTH_UNCONFIGURED",
            "ARKHE_MCP_TOKEN não configurado; endpoint /mcp bloqueado em modo fail-closed.",
            "Defina a variável de ambiente ARKHE_MCP_TOKEN com pelo menos 32 bytes sem espaços em branco (ou use `arkhe-mcp --stdio` para clientes locais).",
            MCP_ERRORS_DOC_URL,
        )
    }

    pub fn auth_required() -> Self {
        Self::new(
            "AUTH_REQUIRED",
            "Autenticação Bearer válida é obrigatória em /mcp.",
            "Envie o cabeçalho HTTP `Authorization: Bearer <ARKHE_MCP_TOKEN>` usando o mesmo token configurado no servidor `arkhe-mcp`.",
            MCP_ERRORS_DOC_URL,
        )
    }

    pub fn runtime_url_unconfigured() -> Self {
        Self::new(
            "ARKHE_RUNTIME_URL_UNCONFIGURED",
            "ARKHE_RUNTIME_URL não configurado.",
            "Defina a variável de ambiente ARKHE_RUNTIME_URL apontando para a instância do `arkhe-runtime` (ex.: http://127.0.0.1:8080) e opcionalmente ARKHE_RUNTIME_TOKEN.",
            MCP_ERRORS_DOC_URL,
        )
    }

    pub fn session_required() -> Self {
        Self::new(
            "MCP_SESSION_REQUIRED",
            "Cabeçalho `Mcp-Session-Id` obrigatório para esta operação Streamable HTTP.",
            "Execute primeiro `POST /mcp` com o método `initialize` e reutilize o valor retornado no cabeçalho `Mcp-Session-Id`.",
            MCP_HTTP_DOC_URL,
        )
    }

    pub fn session_not_found(session_id: &str) -> Self {
        Self::new(
            "MCP_SESSION_NOT_FOUND",
            format!("Sessão MCP `{session_id}` não encontrada ou já encerrada."),
            "Inicie uma nova sessão via `POST /mcp` com o método `initialize` para obter um novo `Mcp-Session-Id`.",
            MCP_HTTP_DOC_URL,
        )
    }

    pub fn not_acceptable() -> Self {
        Self::new(
            "MCP_NOT_ACCEPTABLE",
            "O endpoint `GET /mcp` requer `Accept: text/event-stream`.",
            "Inclua o cabeçalho `Accept: text/event-stream` ao abrir o fluxo SSE em `GET /mcp`.",
            MCP_HTTP_DOC_URL,
        )
    }

    pub fn origin_forbidden() -> Self {
        Self::new(
            "MCP_ORIGIN_FORBIDDEN",
            "Cabeçalho `Origin` não autorizado para o transporte Streamable HTTP em `/mcp`.",
            "Envie uma origem permitida ou configure `ARKHE_MCP_ALLOWED_ORIGINS` com as origens confiáveis (especificação MCP 2025-03-26).",
            MCP_HTTP_DOC_URL,
        )
    }

    pub fn session_capacity_exceeded(max_sessions: usize) -> Self {
        Self::new(
            "MCP_SESSION_CAPACITY_EXCEEDED",
            format!("Capacidade máxima de sessões MCP atingida ({max_sessions} sessões ativas)."),
            "Encerre sessões inativas via `DELETE /mcp`, aguarde a expiração por `idle_ttl` ou ajuste `ARKHE_MCP_MAX_SESSIONS`.",
            MCP_HTTP_DOC_URL,
        )
    }

    pub fn session_entropy_unavailable() -> Self {
        Self::new(
            "MCP_SESSION_ENTROPY_UNAVAILABLE",
            "Não foi possível gerar identificador criptográfico de sessão MCP no CSPRNG do sistema.",
            "Verifique a disponibilidade do gerador de entropia do sistema operacional e tente novamente.",
            MCP_HTTP_DOC_URL,
        )
    }
}

/// Timeout padrão aplicado às chamadas HTTP para o `arkhe-runtime`.
pub const DEFAULT_RUNTIME_TIMEOUT: Duration = Duration::from_secs(5);

/// Adaptador assíncrono de `arkhe-ai-mcp` sobre o SDK canônico [`ArkheRuntimeClient`].
#[derive(Debug, Clone)]
pub struct RuntimeHttpClient {
    base_url: String,
    sdk: ArkheRuntimeClient,
}

impl RuntimeHttpClient {
    pub fn new(base_url: impl Into<String>, bearer_token: Option<String>) -> Self {
        Self::with_timeout(base_url, bearer_token, DEFAULT_RUNTIME_TIMEOUT)
    }

    pub fn with_timeout(
        base_url: impl Into<String>,
        bearer_token: Option<String>,
        timeout: Duration,
    ) -> Self {
        let base = base_url.into().trim_end_matches('/').to_string();
        let credentials = match bearer_token
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
        {
            Some(tok) => RuntimeCredentialProvider::static_bearer(tok),
            None => RuntimeCredentialProvider::None,
        };
        let sdk = ArkheRuntimeClient::with_credentials_and_timeout(
            base.clone(),
            credentials,
            "arkhe-ai-mcp",
            timeout,
        )
        .unwrap_or_else(|_| {
            ArkheRuntimeClient::with_timeout("http://127.0.0.1:8080", None, timeout)
                .expect("fallback ArkheRuntimeClient")
        });
        Self {
            base_url: base,
            sdk,
        }
    }

    /// Constrói o cliente autenticado por HMAC-SHA256 delegado (`v1.<b64>.<sig>`).
    pub fn from_delegated_hmac(
        base_url: impl Into<String>,
        delegation_key: Vec<u8>,
        actor: impl Into<String>,
    ) -> Result<Self, RuntimeClientError> {
        let base = base_url.into().trim_end_matches('/').to_string();
        let provider = RuntimeCredentialProvider::signed_delegation(delegation_key)?;
        let sdk = ArkheRuntimeClient::with_credentials_and_timeout(
            base.clone(),
            provider,
            actor,
            DEFAULT_RUNTIME_TIMEOUT,
        )?;
        Ok(Self {
            base_url: base,
            sdk,
        })
    }

    pub fn from_env() -> Option<Self> {
        let base_url = std::env::var("ARKHE_RUNTIME_URL")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())?;
        if let Ok(key) = std::env::var("ARKHE_RUNTIME_DELEGATION_KEY") {
            if !key.trim().is_empty() {
                let actor = std::env::var("ARKHE_RUNTIME_ACTOR")
                    .ok()
                    .map(|v| v.trim().to_string())
                    .filter(|v| !v.is_empty())
                    .unwrap_or_else(|| "arkhe-ai-mcp".to_string());
                if let Ok(client) =
                    Self::from_delegated_hmac(base_url.clone(), key.into_bytes(), actor)
                {
                    return Some(client);
                }
            }
        }
        let token = std::env::var("ARKHE_RUNTIME_TOKEN").ok();
        Some(Self::new(base_url, token))
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Consulta `GET /health` no `arkhe-runtime` via SDK canônico.
    pub async fn check_health(&self) -> Value {
        let url = format!("{}/health", self.base_url);
        match self.sdk.health().await {
            Ok(body) => json!({
                "configured": true,
                "reachable": true,
                "endpoint": url,
                "http_status": 200,
                "body": body,
            }),
            Err(RuntimeClientError::HttpStatus { status, body }) => {
                let parsed = serde_json::from_str::<Value>(&body).unwrap_or(Value::String(body));
                json!({
                    "configured": true,
                    "reachable": false,
                    "endpoint": url,
                    "http_status": status,
                    "error_code": "ARKHE_RUNTIME_HTTP_ERROR",
                    "body": parsed,
                })
            }
            Err(err) => json!({
                "configured": true,
                "reachable": false,
                "endpoint": url,
                "error_code": "ARKHE_RUNTIME_UNREACHABLE",
                "error": err.to_string(),
            }),
        }
    }

    /// Submete trabalho governado (`ProposedWork`) para `POST /v1/work` via SDK canônico.
    ///
    /// O ator usado na assinatura do token HMAC delegado é sempre fixado na identidade
    /// configurada do serviço (`self.sdk.default_actor()`, definida via `ARKHE_RUNTIME_ACTOR`),
    /// impedindo override arbitrário por `requested_by` no payload MCP.
    pub async fn submit_work_from_args(&self, args: &Value) -> Result<Value, String> {
        let parsed: SubmitWorkArgs = serde_json::from_value(args.clone())
            .map_err(|e| format!("argumentos inválidos para arkhe_submit_work: {e}"))?;
        self.submit_work_from_parsed(&parsed, args).await
    }

    async fn submit_work_from_parsed(
        &self,
        parsed: &SubmitWorkArgs,
        raw_args: &Value,
    ) -> Result<Value, String> {
        let actor = self.sdk.default_actor();
        if let Some(proposed) = parsed.proposed_work.as_ref().filter(|v| v.is_object()) {
            return self
                .sdk
                .submit_work_value_for_actor(actor, proposed)
                .await
                .map_err(|e| format!("POST /v1/work falhou: {e}"));
        }
        if parsed.intent.is_some() {
            return self
                .sdk
                .submit_work_value_for_actor(actor, raw_args)
                .await
                .map_err(|e| format!("POST /v1/work falhou: {e}"));
        }

        let prompt = parsed
            .prompt
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                "parâmetro obrigatório ausente: `prompt` ou `proposed_work`".to_string()
            })?;
        let capability = parsed.capability.as_deref().unwrap_or("text_generation");
        let requested_by = parsed
            .requested_by
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(actor);
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);

        let mut work = ProposedWork::from_prompt(requested_by, prompt, capability, None, now_secs);
        if capability.trim().eq_ignore_ascii_case("text_generation") {
            work.intent.intent_type = WorkIntentType::DraftDocument;
        }
        work.telemetry = Some(TelemetryInput {
            cpu_usage: 25.0,
            network_latency: 15.0,
            active_connections: 1.0,
            memory_usage: 30.0,
            external_goal: Some(prompt.to_string()),
            scenario_id: Some(capability.to_string()),
            scenario_metadata: Some(json!({
                "source": "arkhe-ai-mcp",
                "capability": capability,
            })),
        });

        let work_value = serde_json::to_value(&work)
            .map_err(|e| format!("falha ao serializar ProposedWork para POST /v1/work: {e}"))?;
        self.sdk
            .submit_work_value_for_actor(actor, &work_value)
            .await
            .map_err(|e| format!("POST /v1/work falhou: {e}"))
    }

    /// Consulta `GET /v1/evidence/{digest}` no `arkhe-runtime` via SDK canônico.
    pub async fn get_evidence(&self, digest: &str) -> Result<Value, String> {
        let trimmed = digest.trim().to_ascii_lowercase();
        if !is_valid_hex64(&trimmed) {
            return Err(
                "digest inválido: esperado hash BLAKE3 hexadecimal de 64 caracteres".to_string(),
            );
        }
        match self
            .sdk
            .get_evidence_value_for_actor(self.sdk.default_actor(), &trimmed)
            .await
        {
            Ok(envelope) => Ok(json!({
                "configured": true,
                "found": true,
                "digest": trimmed,
                "http_status": 200,
                "envelope": envelope,
            })),
            Err(RuntimeClientError::HttpStatus { status: 404, .. }) => Ok(json!({
                "configured": true,
                "found": false,
                "digest": trimmed,
                "http_status": 404,
            })),
            Err(RuntimeClientError::HttpStatus { status, body }) => Err(format!(
                "arkhe-runtime retornou HTTP {status} para /v1/evidence/{trimmed}: {body}"
            )),
            Err(err) => Err(format!(
                "falha ao consultar arkhe-runtime em {}/v1/evidence/{trimmed}: {err}",
                self.base_url
            )),
        }
    }

    /// Consulta somente leitura do snapshot observacional ACAL em `GET /v1/acal/snapshot`
    /// delegando exclusivamente ao SDK canônico [`ArkheRuntimeClient::get_acal_snapshot`].
    pub async fn get_acal_snapshot(&self) -> Result<Value, Value> {
        match self.sdk.get_acal_snapshot().await {
            Ok(snapshot) => {
                let tau_status = snapshot
                    .last_tau_label
                    .clone()
                    .or_else(|| {
                        snapshot
                            .last_report
                            .as_ref()
                            .map(|r| r.tau_status.as_str().to_string())
                    })
                    .unwrap_or_else(|| "NÃO ENCONTRADO".to_string());
                Ok(json!({
                    "configured": true,
                    "reachable": true,
                    "tau_status": tau_status,
                    "monitoring_authority": snapshot.monitoring_authority,
                    "snapshot": snapshot,
                }))
            }
            Err(RuntimeClientError::InvalidResponse(reason)) => Err(json!({
                "configured": true,
                "reachable": false,
                "tau_status": "INCONCLUSIVO",
                "epistemic_state": "INDETERMINADO",
                "error_code": "ACAL_SNAPSHOT_INVALID_PAYLOAD",
                "error": format!("payload ACAL inválido do arkhe-runtime: {reason}"),
            })),
            Err(err) => Err(json!({
                "configured": true,
                "reachable": false,
                "tau_status": "INCONCLUSIVO",
                "epistemic_state": "INDETERMINADO",
                "error_code": "ACAL_SNAPSHOT_UNAVAILABLE",
                "error": format!("falha ao consultar GET /v1/acal/snapshot no arkhe-runtime: {err}"),
            })),
        }
    }
}

fn is_valid_hex64(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Valida fail-closed referências de artefatos, payloads binários em hex e templates Jinja
/// presentes nos argumentos de `arkhe_submit_work` antes do encaminhamento ao `arkhe-runtime`.
pub fn validate_submit_work_artifacts(
    args: &SubmitWorkArgs,
    raw_args: &Value,
) -> Result<(), ArtifactPolicyError> {
    if let Some(prompt) = args.prompt.as_deref() {
        if prompt.contains("{{") || prompt.contains("{%") {
            validate_jinja_anti_ssti("prompt", prompt)?;
        }
    }
    if let Some(proposed) = args.proposed_work.as_ref() {
        validate_json_value_artifacts(proposed)?;
    }
    if let Some(intent) = args.intent.as_ref() {
        validate_json_value_artifacts(intent)?;
    }
    if let Some(obj) = raw_args.as_object() {
        for (k, v) in obj {
            if k != "proposed_work" && k != "intent" && k != "prompt" {
                validate_json_value_artifacts(v)?;
            }
        }
    }
    Ok(())
}

fn validate_json_value_artifacts(value: &Value) -> Result<(), ArtifactPolicyError> {
    match value {
        Value::Object(map) => {
            let filename = [
                "filename",
                "artifact_path",
                "model_path",
                "template_path",
                "file",
                "path",
                "artifact",
            ]
            .iter()
            .find_map(|key| map.get(*key).and_then(Value::as_str));

            if let Some(name) = filename {
                if is_forbidden_pickle_filename(name) {
                    return Err(ArtifactPolicyError::ForbiddenPickleExtension {
                        filename: name.to_string(),
                    });
                }
            }

            if let Some(hex_str) = map
                .get("artifact_bytes_hex")
                .or_else(|| map.get("bytes_hex"))
                .and_then(Value::as_str)
            {
                let bytes = hex::decode(hex_str.trim()).map_err(|err| {
                    ArtifactPolicyError::InvalidStructuredFormat {
                        filename: filename.unwrap_or("<inline>").to_string(),
                        format: "hex".to_string(),
                        detail: format!("hexadecimal inválido em payload de artefato: {err}"),
                    }
                })?;
                if let Some(name) = filename {
                    inspect_artifact_bytes(name, &bytes)?;
                } else {
                    assert_not_pickle("<inline>", &bytes)?;
                }
            }

            if let Some(content) = map
                .get("content")
                .or_else(|| map.get("template"))
                .or_else(|| map.get("jinja"))
                .and_then(Value::as_str)
            {
                if let Some(name) = filename {
                    inspect_artifact_bytes(name, content.as_bytes())?;
                } else if map.contains_key("template") || map.contains_key("jinja") {
                    validate_jinja_anti_ssti("inline.jinja", content)?;
                }
            }

            for (key, val) in map {
                let lower_key = key.to_ascii_lowercase();
                if let Some(s) = val.as_str() {
                    if (lower_key.contains("path")
                        || lower_key.contains("file")
                        || lower_key.contains("artifact")
                        || lower_key.contains("model")
                        || lower_key.contains("template")
                        || lower_key == "uri"
                        || lower_key == "name")
                        && is_forbidden_pickle_filename(s)
                    {
                        return Err(ArtifactPolicyError::ForbiddenPickleExtension {
                            filename: s.to_string(),
                        });
                    }
                } else {
                    validate_json_value_artifacts(val)?;
                }
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                validate_json_value_artifacts(item)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Retorna o catálogo tipado de ferramentas MCP derivado de [`CanonicalMcpToolCatalog`].
pub fn tool_definitions(locale: Locale) -> Vec<ToolDefinition> {
    CanonicalMcpToolCatalog::canonical().tool_definitions(locale)
}

fn tools_list_result(id: Value, locale: Locale) -> Value {
    let catalog = CanonicalMcpToolCatalog::canonical();
    let tools = catalog.tool_definitions(locale);
    if let Err(err) = catalog.validate_tools_list(&tools) {
        return catalog_validation_error_value(id, &err);
    }
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "tools": tools
        }
    })
}

/// Retorna a lista allowlist de recursos diagnósticos/status somente leitura do servidor MCP.
pub fn resource_descriptors() -> Vec<ResourceDescriptor> {
    vec![
        ResourceDescriptor {
            uri: RESOURCE_URI_STATUS_COMPONENTS.to_string(),
            name: "Status dos componentes do Arkhe OS".to_string(),
            description: "Snapshot somente leitura do estado atual dos componentes do Arkhe OS."
                .to_string(),
            mime_type: "application/json".to_string(),
        },
        ResourceDescriptor {
            uri: RESOURCE_URI_RUNTIME_HEALTH.to_string(),
            name: "Saúde do arkhe-runtime".to_string(),
            description:
                "Snapshot somente leitura de conectividade e saúde do arkhe-runtime (GET /health)."
                    .to_string(),
            mime_type: "application/json".to_string(),
        },
        ResourceDescriptor {
            uri: RESOURCE_URI_SERVER_INFO.to_string(),
            name: "Metadados do servidor Arkhe MCP".to_string(),
            description: "Metadados somente leitura do servidor MCP, versões de protocolo suportadas e capacidades anunciadas."
                .to_string(),
            mime_type: "application/json".to_string(),
        },
    ]
}

fn resources_list_payload() -> Value {
    json!({
        "resources": resource_descriptors()
    })
}

fn resource_templates_list_payload() -> Value {
    json!({
        "resourceTemplates": []
    })
}

fn invalid_resource_uri_value(id: Value, uri: Option<&str>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": -32602,
            "message": "Parâmetro `params.uri` inválido ou fora do escopo permitido (`arkhe://`).",
            "data": {
                "error_code": "MCP_INVALID_RESOURCE_URI",
                "uri": uri,
                "hint": "Consulte `resources/list` e forneça uma URI válida no esquema `arkhe://` sem sequências de travessia.",
                "doc_url": MCP_ERRORS_DOC_URL
            }
        }
    })
}

fn resource_not_found_value(id: Value, uri: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": -32002,
            "message": format!("Recurso MCP não encontrado: `{uri}`."),
            "data": {
                "error_code": "MCP_RESOURCE_NOT_FOUND",
                "uri": uri,
                "hint": "Consulte `resources/list` para descobrir as URIs somente leitura anunciadas por este servidor.",
                "doc_url": MCP_ERRORS_DOC_URL
            }
        }
    })
}

fn resource_read_value(id: Value, content: ResourceContent) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "contents": [content]
        }
    })
}

fn invalid_params_value(id: Value, detail: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": -32602,
            "message": format!("FAIL_CLOSED: parâmetros JSON-RPC inválidos: {detail}"),
            "data": {
                "error_code": "MCP_INVALID_PARAMS",
                "detail": detail,
                "hint": "Remova campos desconhecidos ou corrija os tipos do payload conforme o esquema estrito publicado em `tools/list`.",
                "doc_url": MCP_ERRORS_DOC_URL
            }
        }
    })
}

fn parse_optional_params<T>(params: Option<Value>) -> Result<T, serde_json::Error>
where
    T: Default + for<'de> Deserialize<'de>,
{
    match params {
        None | Some(Value::Null) => Ok(T::default()),
        Some(value) => serde_json::from_value(value),
    }
}

fn validate_resource_uri(uri: Option<&str>) -> Result<&str, Option<&str>> {
    let Some(uri) = uri else {
        return Err(None);
    };
    if uri.is_empty()
        || uri.trim() != uri
        || uri.bytes().any(|b| b.is_ascii_control())
        || uri.contains("..")
        || !uri.starts_with("arkhe://")
    {
        return Err(Some(uri));
    }
    Ok(uri)
}

fn runtime_unconfigured_health_payload() -> Value {
    let err = McpErrorPayload::runtime_url_unconfigured();
    json!({
        "configured": false,
        "reachable": false,
        "error": err.message,
        "error_code": err.error_code,
        "message": err.message,
        "hint": err.hint,
        "doc_url": err.doc_url,
    })
}

fn static_resource_payload(uri: &str) -> Option<Value> {
    match uri {
        RESOURCE_URI_STATUS_COMPONENTS => Some(json!({
            "service": "arkhe-ai-mcp",
            "components": component_status(),
        })),
        RESOURCE_URI_SERVER_INFO => Some(json!({
            "service": "arkhe-ai-mcp",
            "name": "arkhe-os",
            "version": env!("CARGO_PKG_VERSION"),
            "protocolVersions": [MCP_PROTOCOL_VERSION_LATEST, MCP_PROTOCOL_VERSION_LEGACY],
            "capabilities": ServerCapabilities::default(),
        })),
        _ => None,
    }
}

fn handle_resources_read_sync(id: Value, params: Option<Value>) -> Value {
    let parsed: ResourceReadParams = match parse_optional_params(params) {
        Ok(parsed) => parsed,
        Err(err) => return invalid_params_value(id, &err.to_string()),
    };
    let uri = match validate_resource_uri(parsed.uri.as_deref()) {
        Ok(uri) => uri,
        Err(raw) => return invalid_resource_uri_value(id, raw),
    };
    let payload = if uri == RESOURCE_URI_RUNTIME_HEALTH {
        runtime_unconfigured_health_payload()
    } else if let Some(payload) = static_resource_payload(uri) {
        payload
    } else {
        return resource_not_found_value(id, uri);
    };
    resource_read_value(
        id,
        ResourceContent {
            uri: uri.to_string(),
            mime_type: "application/json".to_string(),
            text: payload.to_string(),
        },
    )
}

async fn handle_resources_read_async(
    id: Value,
    params: Option<Value>,
    runtime: Option<&RuntimeHttpClient>,
) -> Value {
    let parsed: ResourceReadParams = match parse_optional_params(params) {
        Ok(parsed) => parsed,
        Err(err) => return invalid_params_value(id, &err.to_string()),
    };
    let uri = match validate_resource_uri(parsed.uri.as_deref()) {
        Ok(uri) => uri,
        Err(raw) => return invalid_resource_uri_value(id, raw),
    };
    let payload = if uri == RESOURCE_URI_RUNTIME_HEALTH {
        match runtime {
            Some(client) => client.check_health().await,
            None => runtime_unconfigured_health_payload(),
        }
    } else if let Some(payload) = static_resource_payload(uri) {
        payload
    } else {
        return resource_not_found_value(id, uri);
    };
    resource_read_value(
        id,
        ResourceContent {
            uri: uri.to_string(),
            mime_type: "application/json".to_string(),
            text: payload.to_string(),
        },
    )
}

fn parse_error_value(locale: Locale) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": null,
        "error": {
            "code": -32700,
            "message": t_for(locale, "ai_mcp.error.parse_error"),
            "data": {"error_code": "MCP_PARSE_ERROR"}
        }
    })
}

fn unknown_tool_value(id: Value, locale: Locale) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": -32602,
            "message": t_for(locale, "ai_mcp.error.unknown_tool"),
            "data": {"error_code": "MCP_UNKNOWN_TOOL"}
        }
    })
}

fn catalog_validation_error_value(id: Value, err: &CatalogValidationError) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": err.jsonrpc_code(),
            "message": err.to_string(),
            "data": {
                "error_code": err.error_code(),
                "doc_url": MCP_ERRORS_DOC_URL
            }
        }
    })
}

fn method_not_found_value(id: Value, locale: Locale) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": -32601,
            "message": t_for(locale, "ai_mcp.error.method_not_found"),
            "data": {"error_code": "MCP_METHOD_NOT_FOUND"}
        }
    })
}

fn tool_call_value(id: Value, payload: &Value, is_error: bool) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": {
            "content": [{
                "type": "text",
                "text": payload.to_string()
            }],
            "isError": is_error
        }
    })
}

/// Negocia a versão do protocolo MCP solicitada pelo cliente em `initialize`.
///
/// Aceita `2025-03-26` (mais recente) e `2024-11-05` (retrocompatível). Quando o cliente
/// omite `params.protocolVersion`, preserva `2024-11-05` para retrocompatibilidade; quando
/// informa uma versão desconhecida, retorna a versão mais recente suportada (`2025-03-26`).
pub fn negotiate_protocol_version(requested: Option<&str>) -> &'static str {
    match requested.map(str::trim).filter(|v| !v.is_empty()) {
        Some(MCP_PROTOCOL_VERSION_LATEST) => MCP_PROTOCOL_VERSION_LATEST,
        Some(MCP_PROTOCOL_VERSION_LEGACY) => MCP_PROTOCOL_VERSION_LEGACY,
        None => MCP_PROTOCOL_VERSION_LEGACY,
        Some(_) => MCP_PROTOCOL_VERSION_LATEST,
    }
}

/// Processa uma requisição JSON-RPC MCP já desserializada no locale ativo.
pub fn handle_rpc_value(request: &Value) -> Value {
    handle_rpc_value_for_locale(request, Locale::active())
}

/// Processa uma requisição JSON-RPC MCP já desserializada para um locale específico.
pub fn handle_rpc_value_for_locale(request: &Value, locale: Locale) -> Value {
    if !request.is_object() {
        return method_not_found_value(Value::Null, locale);
    }
    let id = request.get("id").cloned().unwrap_or(Value::Null);
    let parsed: JsonRpcRequest = match serde_json::from_value(request.clone()) {
        Ok(parsed) => parsed,
        Err(err) => return invalid_params_value(id, &err.to_string()),
    };
    dispatch_sync_request(parsed, locale)
}

fn dispatch_sync_request(parsed: JsonRpcRequest, locale: Locale) -> Value {
    let id = parsed.id.unwrap_or(Value::Null);
    let method = parsed.method.as_deref().unwrap_or("");
    let result = match method {
        "initialize" => {
            let params: InitializeParams = match parse_optional_params(parsed.params) {
                Ok(params) => params,
                Err(err) => return invalid_params_value(id, &err.to_string()),
            };
            let negotiated = negotiate_protocol_version(params.protocol_version.as_deref());
            json!({
                "protocolVersion": negotiated,
                "capabilities": ServerCapabilities::default(),
                "serverInfo": {"name": "arkhe-os", "version": env!("CARGO_PKG_VERSION")}
            })
        }
        "tools/list" => {
            if let Err(err) = parse_optional_params::<EmptyParams>(parsed.params) {
                return invalid_params_value(id, &err.to_string());
            }
            return tools_list_result(id, locale);
        }
        "resources/list" => {
            if let Err(err) = parse_optional_params::<EmptyParams>(parsed.params) {
                return invalid_params_value(id, &err.to_string());
            }
            resources_list_payload()
        }
        "resources/templates/list" => {
            if let Err(err) = parse_optional_params::<EmptyParams>(parsed.params) {
                return invalid_params_value(id, &err.to_string());
            }
            resource_templates_list_payload()
        }
        "resources/read" => return handle_resources_read_sync(id, parsed.params),
        "tools/call" => {
            let params: ToolCallParams = match parse_optional_params(parsed.params) {
                Ok(params) => params,
                Err(err) => return invalid_params_value(id, &err.to_string()),
            };
            let catalog = CanonicalMcpToolCatalog::canonical();
            let entry = match catalog.resolve_tool(&params.name) {
                Ok(entry) => entry,
                Err(_) => return unknown_tool_value(id, locale),
            };
            if !entry.available_in_sync_rpc {
                return unknown_tool_value(id, locale);
            }
            if let Err(err) = parse_optional_params::<EmptyParams>(params.arguments.clone()) {
                return invalid_params_value(id, &err.to_string());
            }
            if let Err(err) = catalog.validate_tool_call(&params.name, params.arguments.as_ref()) {
                return catalog_validation_error_value(id, &err);
            }
            match entry.id {
                CanonicalToolId::ArkheStatus => {
                    let components = component_status();
                    let payload = json!({
                        "service": "arkhe-ai-mcp",
                        "components": components,
                    });
                    return tool_call_value(id, &payload, false);
                }
                _ => return unknown_tool_value(id, locale),
            }
        }
        "notifications/initialized" | "ping" => {
            if let Err(err) = parse_optional_params::<EmptyParams>(parsed.params) {
                return invalid_params_value(id, &err.to_string());
            }
            json!({})
        }
        _ => return method_not_found_value(id, locale),
    };
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

pub fn handle_rpc(body: &str) -> String {
    handle_rpc_for_locale(body, Locale::active())
}

pub fn handle_rpc_for_locale(body: &str, locale: Locale) -> String {
    let request: Value = match serde_json::from_str(body) {
        Ok(value) => value,
        Err(_) => return parse_error_value(locale).to_string(),
    };
    handle_rpc_value_for_locale(&request, locale).to_string()
}

/// Processa requisições JSON-RPC MCP já desserializadas de forma assíncrona no locale ativo,
/// suportando consultas e submissões ao `arkhe-runtime` (`/health`, `/v1/work` e `/v1/evidence/{digest}`).
pub async fn handle_rpc_async_value(request: &Value, runtime: Option<&RuntimeHttpClient>) -> Value {
    handle_rpc_async_value_for_locale(request, Locale::active(), runtime).await
}

/// Processa requisições JSON-RPC MCP já desserializadas de forma assíncrona para um locale específico.
pub async fn handle_rpc_async_value_for_locale(
    request: &Value,
    locale: Locale,
    runtime: Option<&RuntimeHttpClient>,
) -> Value {
    if !request.is_object() {
        return method_not_found_value(Value::Null, locale);
    }
    let id_fallback = request.get("id").cloned().unwrap_or(Value::Null);
    let parsed: JsonRpcRequest = match serde_json::from_value(request.clone()) {
        Ok(parsed) => parsed,
        Err(err) => return invalid_params_value(id_fallback, &err.to_string()),
    };
    let method = parsed.method.as_deref().unwrap_or("");
    if method == "resources/read" {
        let id = parsed.id.unwrap_or(Value::Null);
        return handle_resources_read_async(id, parsed.params, runtime).await;
    }
    if method != "tools/call" {
        return dispatch_sync_request(parsed, locale);
    }
    let id = parsed.id.unwrap_or(Value::Null);
    let params: ToolCallParams = match parse_optional_params(parsed.params) {
        Ok(params) => params,
        Err(err) => return invalid_params_value(id, &err.to_string()),
    };
    let catalog = CanonicalMcpToolCatalog::canonical();
    let entry = match catalog.resolve_tool(&params.name) {
        Ok(entry) => entry,
        Err(_) => return unknown_tool_value(id, locale),
    };
    let (payload, is_error) = match entry.id {
        CanonicalToolId::ArkheStatus => {
            if let Err(err) = parse_optional_params::<EmptyParams>(params.arguments.clone()) {
                return invalid_params_value(id, &err.to_string());
            }
            if let Err(err) = catalog.validate_tool_call(&params.name, params.arguments.as_ref()) {
                return catalog_validation_error_value(id, &err);
            }
            let components = component_status();
            let runtime_health = match runtime {
                Some(client) => Some(client.check_health().await),
                None => None,
            };
            let payload = json!({
                "service": "arkhe-ai-mcp",
                "components": components,
                "runtime": runtime_health,
            });
            (payload, false)
        }
        CanonicalToolId::ArkheRuntimeHealth => {
            if let Err(err) = parse_optional_params::<EmptyParams>(params.arguments.clone()) {
                return invalid_params_value(id, &err.to_string());
            }
            if let Err(err) = catalog.validate_tool_call(&params.name, params.arguments.as_ref()) {
                return catalog_validation_error_value(id, &err);
            }
            match runtime {
                Some(client) => {
                    let res = client.check_health().await;
                    let ok = res
                        .get("reachable")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    (res, !ok)
                }
                None => {
                    let err = McpErrorPayload::runtime_url_unconfigured();
                    (
                        json!({
                            "configured": false,
                            "reachable": false,
                            "error": err.message,
                            "error_code": err.error_code,
                            "message": err.message,
                            "hint": err.hint,
                            "doc_url": err.doc_url,
                        }),
                        true,
                    )
                }
            }
        }
        CanonicalToolId::ArkheEvidenceGet => {
            let args: EvidenceGetArgs = match parse_optional_params(params.arguments.clone()) {
                Ok(args) => args,
                Err(err) => return invalid_params_value(id, &err.to_string()),
            };
            if let Err(err) = catalog.validate_tool_call(&params.name, params.arguments.as_ref()) {
                return catalog_validation_error_value(id, &err);
            }
            let digest = args.digest.as_str();
            match runtime {
                Some(client) => match client.get_evidence(digest).await {
                    Ok(res) => (res, false),
                    Err(err) => (
                        json!({
                            "configured": true,
                            "error_code": "ARKHE_RUNTIME_REQUEST_FAILED",
                            "error": err,
                        }),
                        true,
                    ),
                },
                None => {
                    let err = McpErrorPayload::runtime_url_unconfigured();
                    (
                        json!({
                            "configured": false,
                            "found": false,
                            "digest": digest,
                            "error": err.message,
                            "error_code": err.error_code,
                            "message": err.message,
                            "hint": err.hint,
                            "doc_url": err.doc_url,
                        }),
                        true,
                    )
                }
            }
        }
        CanonicalToolId::ArkheSubmitWork => {
            let raw_args = params
                .arguments
                .unwrap_or_else(|| Value::Object(serde_json::Map::new()));
            let args: SubmitWorkArgs = match parse_optional_params(Some(raw_args.clone())) {
                Ok(args) => args,
                Err(err) => return invalid_params_value(id, &err.to_string()),
            };
            if let Err(err) = catalog.validate_tool_call(&params.name, Some(&raw_args)) {
                return catalog_validation_error_value(id, &err);
            }
            if let Err(err) = validate_submit_work_artifacts(&args, &raw_args) {
                (
                    json!({
                        "configured": runtime.is_some(),
                        "error_code": "ARKHE_ARTIFACT_POLICY_VIOLATION",
                        "policy_code": err.code(),
                        "error": err.to_string(),
                        "message": err.to_string(),
                    }),
                    true,
                )
            } else {
                match runtime {
                    Some(client) => match client.submit_work_from_parsed(&args, &raw_args).await {
                        Ok(res) => (res, false),
                        Err(err) => (
                            json!({
                                "configured": true,
                                "error_code": "ARKHE_RUNTIME_REQUEST_FAILED",
                                "error": err,
                            }),
                            true,
                        ),
                    },
                    None => {
                        let err = McpErrorPayload::runtime_url_unconfigured();
                        (
                            json!({
                                "configured": false,
                                "error": err.message,
                                "error_code": err.error_code,
                                "message": err.message,
                                "hint": err.hint,
                                "doc_url": err.doc_url,
                            }),
                            true,
                        )
                    }
                }
            }
        }
        CanonicalToolId::GetAcalSnapshot => {
            if let Err(err) = parse_optional_params::<EmptyParams>(params.arguments.clone()) {
                return invalid_params_value(id, &err.to_string());
            }
            if let Err(err) = catalog.validate_tool_call(&params.name, params.arguments.as_ref()) {
                return catalog_validation_error_value(id, &err);
            }
            match runtime {
                Some(client) => match client.get_acal_snapshot().await {
                    Ok(res) => (res, false),
                    Err(err_payload) => (err_payload, true),
                },
                None => {
                    let err = McpErrorPayload::runtime_url_unconfigured();
                    (
                        json!({
                            "configured": false,
                            "reachable": false,
                            "tau_status": "INCONCLUSIVO",
                            "epistemic_state": "INDETERMINADO",
                            "error": err.message,
                            "error_code": err.error_code,
                            "message": err.message,
                            "hint": err.hint,
                            "doc_url": err.doc_url,
                        }),
                        true,
                    )
                }
            }
        }
    };
    if is_error {
        if let Err(err) = catalog.validate_tool_error_payload(&entry.name, &payload) {
            return catalog_validation_error_value(id, &err);
        }
    }
    tool_call_value(id, &payload, is_error)
}

/// Processa requisições JSON-RPC MCP de forma assíncrona no locale ativo, suportando
/// consultas e submissões ao `arkhe-runtime` (`/health`, `/v1/work` e `/v1/evidence/{digest}`).
pub async fn handle_rpc_async(body: &str, runtime: Option<&RuntimeHttpClient>) -> String {
    handle_rpc_async_for_locale(body, Locale::active(), runtime).await
}

/// Processa requisições JSON-RPC MCP de forma assíncrona para um locale específico.
pub async fn handle_rpc_async_for_locale(
    body: &str,
    locale: Locale,
    runtime: Option<&RuntimeHttpClient>,
) -> String {
    let request: Value = match serde_json::from_str(body) {
        Ok(value) => value,
        Err(_) => return parse_error_value(locale).to_string(),
    };
    handle_rpc_async_value_for_locale(&request, locale, runtime)
        .await
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        extract::Path,
        http::{HeaderMap, StatusCode},
        routing::{get, post},
        Json, Router,
    };
    use tokio::net::TcpListener;

    #[test]
    fn initialize_and_status_tool() {
        let init = handle_rpc(r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#);
        assert!(init.contains("2024-11-05"));
        assert!(init.contains("arkhe-os"));

        let call = handle_rpc(
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"arkhe_status"}}"#,
        );
        assert!(call.contains("UNAVAILABLE"));
        assert!(!call.contains("\"state\":\"VERIFIED\""));
    }

    #[test]
    fn unknown_method_is_an_error() {
        let response = handle_rpc(r#"{"jsonrpc":"2.0","id":3,"method":"tools/execute"}"#);
        assert!(response.contains("-32601"));
        assert!(response.contains("MCP_METHOD_NOT_FOUND"));
    }

    #[test]
    fn tools_list_and_errors_localize_in_pt_br_and_en_us() {
        let req = r#"{"jsonrpc":"2.0","id":4,"method":"tools/list"}"#;
        let pt = handle_rpc_for_locale(req, Locale::PtBr);
        let en = handle_rpc_for_locale(req, Locale::EnUs);
        assert!(pt.contains("Informa quais componentes do Arkhe OS"));
        assert!(en.contains("Report which Arkhe OS components"));
        assert!(pt.contains("arkhe_submit_work"));
        assert!(pt.contains("arkhe_evidence_get"));
        assert!(!pt.contains("arkhe_get_evidence"));
        let pt_json: Value = serde_json::from_str(&pt).unwrap();
        let tools = pt_json["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 5);

        let removed_tool = handle_rpc_for_locale(
            r#"{"jsonrpc":"2.0","id":40,"method":"tools/call","params":{"name":"arkhe_get_evidence"}}"#,
            Locale::PtBr,
        );
        assert!(removed_tool.contains("MCP_UNKNOWN_TOOL"));

        let bad = r#"{"jsonrpc":"2.0","id":5,"method":"tools/execute"}"#;
        assert!(handle_rpc_for_locale(bad, Locale::PtBr).contains("Método não encontrado"));
        assert!(handle_rpc_for_locale(bad, Locale::EnUs).contains("Method not found"));
    }

    #[tokio::test]
    async fn async_mcp_tools_bridge_health_work_and_evidence_with_bearer_auth() {
        let expected_token = "Bearer secret-runtime-token";
        let expected_digest = "a".repeat(64);
        let expected_digest_for_work = expected_digest.clone();
        let expected_digest_for_ev = expected_digest.clone();

        let app = Router::new()
            .route(
                "/health",
                get(|| async { Json(json!({ "status": "ok", "service": "arkhe-runtime" })) }),
            )
            .route(
                "/v1/work",
                post(move |headers: HeaderMap, Json(body): Json<Value>| {
                    let digest = expected_digest_for_work.clone();
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        if auth != expected_token {
                            return (
                                StatusCode::UNAUTHORIZED,
                                Json(json!({"error": "unauthorized"})),
                            );
                        }
                        assert!(body.get("intent").is_some());
                        assert!(body.get("telemetry").is_some());
                        (
                            StatusCode::OK,
                            Json(json!({
                                "record_hash": digest,
                                "formal_verdict": "OK",
                                "execution_receipt_digest": "b".repeat(64)
                            })),
                        )
                    }
                }),
            )
            .route(
                "/v1/evidence/{digest}",
                get(move |headers: HeaderMap, Path(digest): Path<String>| {
                    let expected = expected_digest_for_ev.clone();
                    async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        if auth != expected_token {
                            return (
                                StatusCode::UNAUTHORIZED,
                                Json(json!({"error": "unauthorized"})),
                            );
                        }
                        if digest != expected {
                            return (StatusCode::NOT_FOUND, Json(json!({"error": "not_found"})));
                        }
                        (
                            StatusCode::OK,
                            Json(json!({
                                "record_hash": digest,
                                "kind": "work-authorization",
                                "causal_parents": []
                            })),
                        )
                    }
                }),
            );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = RuntimeHttpClient::new(
            format!("http://{addr}"),
            Some("secret-runtime-token".to_string()),
        );

        let status_raw = handle_rpc_async(
            r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"arkhe_status"}}"#,
            Some(&client),
        )
        .await;
        assert!(status_raw.contains("arkhe-runtime"));
        assert!(status_raw.contains("\"isError\":false"));

        let work_req = json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "arkhe_submit_work",
                "arguments": {
                    "prompt": "verify node posture",
                    "capability": "text_generation",
                    "requested_by": "operator-mcp"
                }
            }
        })
        .to_string();
        let work_raw = handle_rpc_async(&work_req, Some(&client)).await;
        assert!(work_raw.contains(&expected_digest));
        assert!(work_raw.contains("\"isError\":false"));

        let ev_req = json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "arkhe_evidence_get",
                "arguments": { "digest": expected_digest }
            }
        })
        .to_string();
        let ev_raw = handle_rpc_async(&ev_req, Some(&client)).await;
        assert!(ev_raw.contains("work-authorization"));
        assert!(ev_raw.contains("\"isError\":false"));

        server.abort();
    }

    #[test]
    fn value_sync_dispatch_matches_string_wrapper_for_all_methods_and_locales() {
        let requests = vec![
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
            json!({"jsonrpc": "2.0", "id": 21, "method": "resources/list"}),
            json!({"jsonrpc": "2.0", "id": 22, "method": "resources/templates/list"}),
            json!({"jsonrpc": "2.0", "id": 23, "method": "resources/read", "params": {"uri": RESOURCE_URI_STATUS_COMPONENTS}}),
            json!({"jsonrpc": "2.0", "id": 24, "method": "resources/read", "params": {"uri": "arkhe://unknown/resource"}}),
            json!({"jsonrpc": "2.0", "id": 25, "method": "resources/read", "params": {"uri": "file:///etc/passwd"}}),
            json!({"jsonrpc": "2.0", "id": 3, "method": "ping"}),
            json!({"jsonrpc": "2.0", "id": "n1", "method": "notifications/initialized"}),
            json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "arkhe_status"}}),
            json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "nonexistent_tool"}}),
            json!({"jsonrpc": "2.0", "id": 6, "method": "tools/execute"}),
            Value::Null,
            json!([]),
        ];

        for locale in [Locale::PtBr, Locale::EnUs] {
            for req in &requests {
                let via_value = handle_rpc_value_for_locale(req, locale);
                let via_str: Value =
                    serde_json::from_str(&handle_rpc_for_locale(&req.to_string(), locale)).unwrap();
                assert_eq!(via_value, via_str, "divergência para {req} em {locale:?}");
            }
        }

        // Verifica também que handle_rpc_value corresponde ao wrapper handle_rpc.
        let ping_req = json!({"jsonrpc": "2.0", "id": 99, "method": "ping"});
        let ping_val = handle_rpc_value(&ping_req);
        let ping_str: Value = serde_json::from_str(&handle_rpc(&ping_req.to_string())).unwrap();
        assert_eq!(ping_val, ping_str);
    }

    #[tokio::test]
    async fn value_async_dispatch_matches_string_wrapper_for_all_methods_tools_and_locales() {
        let valid_digest = "c".repeat(64);
        let requests = vec![
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize"}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
            json!({"jsonrpc": "2.0", "id": 21, "method": "resources/list"}),
            json!({"jsonrpc": "2.0", "id": 22, "method": "resources/templates/list"}),
            json!({"jsonrpc": "2.0", "id": 23, "method": "resources/read", "params": {"uri": RESOURCE_URI_RUNTIME_HEALTH}}),
            json!({"jsonrpc": "2.0", "id": 24, "method": "resources/read", "params": {"uri": "arkhe://unknown/resource"}}),
            json!({"jsonrpc": "2.0", "id": 25, "method": "resources/read", "params": {"uri": "file:///etc/passwd"}}),
            json!({"jsonrpc": "2.0", "id": 3, "method": "ping"}),
            json!({"jsonrpc": "2.0", "id": 4, "method": "notifications/initialized"}),
            json!({"jsonrpc": "2.0", "id": 5, "method": "tools/execute"}),
            json!({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "arkhe_status"}}),
            json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "arkhe_runtime_health"}}),
            json!({"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "arkhe_evidence_get", "arguments": {"digest": valid_digest}}}),
            json!({"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "arkhe_submit_work", "arguments": {"prompt": "test work"}}}),
            json!({"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "unknown_tool_xyz"}}),
            Value::Null,
            json!([]),
        ];

        for locale in [Locale::PtBr, Locale::EnUs] {
            for req in &requests {
                let via_value = handle_rpc_async_value_for_locale(req, locale, None).await;
                let via_str: Value = serde_json::from_str(
                    &handle_rpc_async_for_locale(&req.to_string(), locale, None).await,
                )
                .unwrap();
                assert_eq!(via_value, via_str, "divergência para {req} em {locale:?}");
            }
        }

        // Verifica diferença esperada entre sync e async para arkhe_status (campo runtime).
        let status_req = json!({"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "arkhe_status"}});
        let sync_val = handle_rpc_value(&status_req);
        let async_val = handle_rpc_async_value(&status_req, None).await;
        let sync_inner: Value =
            serde_json::from_str(sync_val["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        let async_inner: Value =
            serde_json::from_str(async_val["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert!(sync_inner.get("runtime").is_none());
        assert!(async_inner.get("runtime").is_some());

        // Verifica erro de parse no wrapper de string (sync e async).
        for locale in [Locale::PtBr, Locale::EnUs] {
            let sync_err: Value =
                serde_json::from_str(&handle_rpc_for_locale("{invalid json", locale)).unwrap();
            let async_err: Value = serde_json::from_str(
                &handle_rpc_async_for_locale("{invalid json", locale, None).await,
            )
            .unwrap();
            assert_eq!(sync_err, async_err);
            assert_eq!(sync_err["error"]["code"], -32700);
            assert_eq!(sync_err["error"]["data"]["error_code"], "MCP_PARSE_ERROR");
        }
    }

    #[test]
    fn tools_list_exposes_canonical_arkhe_evidence_get_and_omits_duplicate() {
        let resp = handle_rpc_value(&json!({
            "jsonrpc": "2.0",
            "id": 100,
            "method": "tools/list"
        }));
        let tools = resp["result"]["tools"]
            .as_array()
            .expect("tools deve ser um array");
        let names: Vec<&str> = tools
            .iter()
            .filter_map(|t| t.get("name").and_then(Value::as_str))
            .collect();
        assert_eq!(
            names.len(),
            5,
            "esperadas exatamente 5 ferramentas únicas: {names:?}"
        );
        assert!(names.contains(&"arkhe_status"));
        assert!(names.contains(&"arkhe_runtime_health"));
        assert!(names.contains(&"arkhe_evidence_get"));
        assert!(names.contains(&"arkhe_submit_work"));
        assert!(names.contains(&"get_acal_snapshot"));
        assert!(
            !names.contains(&"arkhe_get_evidence"),
            "ferramenta duplicada arkhe_get_evidence não deve constar em tools/list"
        );
    }

    #[test]
    fn initialize_negotiates_2025_03_26_and_2024_11_05() {
        let init_latest = handle_rpc_value(&json!({
            "jsonrpc": "2.0",
            "id": 101,
            "method": "initialize",
            "params": { "protocolVersion": "2025-03-26" }
        }));
        assert_eq!(init_latest["result"]["protocolVersion"], "2025-03-26");

        let init_legacy = handle_rpc_value(&json!({
            "jsonrpc": "2.0",
            "id": 102,
            "method": "initialize",
            "params": { "protocolVersion": "2024-11-05" }
        }));
        assert_eq!(init_legacy["result"]["protocolVersion"], "2024-11-05");

        let init_default = handle_rpc_value(&json!({
            "jsonrpc": "2.0",
            "id": 103,
            "method": "initialize"
        }));
        assert_eq!(init_default["result"]["protocolVersion"], "2024-11-05");
    }

    #[tokio::test]
    async fn mcp_get_acal_snapshot_delegates_to_runtime_and_fails_closed() {
        let expected_token = "Bearer acal-mcp-token";
        let app = Router::new().route(
            "/v1/acal/snapshot",
            get(move |headers: HeaderMap| async move {
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if auth != expected_token {
                    return (
                        StatusCode::UNAUTHORIZED,
                        Json(json!({"error": "unauthorized"})),
                    );
                }
                (
                    StatusCode::OK,
                    Json(json!({
                        "step_index": 3,
                        "previous_focus": "text_generation",
                        "monitored_evaluations": 3,
                        "last_report": {
                            "provenance": { "provenance": "in_memory_simulation" },
                            "tau_status": "HIPÓTESE",
                            "modeling_scope": "observational_only",
                            "broadcast_attended": true,
                            "effective_noise": 0.12,
                            "calibrated_confidence_bps": 7800,
                            "exceeds_noise_threshold": false,
                            "actual_focus_share_bps": 6500,
                            "reported_focus_share_bps": 6500,
                            "reported_competition_bps": 3500,
                            "reported_transition": "steady",
                            "process_confidence_bps": 7800,
                            "schema_active": true,
                            "process_model_active": true,
                            "focus_dwell_steps": 3,
                            "focus_transitions_tracked": 1
                        },
                        "last_derived_noise_level": 0.12,
                        "last_tau_label": "HIPÓTESE",
                        "schema_active": true,
                        "process_model_active": true,
                        "broadcast_active": true,
                        "metacognition_active": true,
                        "monitoring_authority": "observational_only_no_containment_authority"
                    })),
                )
            }),
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client =
            RuntimeHttpClient::new(format!("http://{addr}"), Some("acal-mcp-token".to_string()));
        let req = json!({
            "jsonrpc": "2.0",
            "id": 201,
            "method": "tools/call",
            "params": {
                "name": "get_acal_snapshot",
                "arguments": {}
            }
        });

        // 1. Happy path via ArkheRuntimeClient::get_acal_snapshot()
        let ok_resp = handle_rpc_async_value(&req, Some(&client)).await;
        assert_eq!(ok_resp["result"]["isError"], json!(false));
        let ok_payload: Value =
            serde_json::from_str(ok_resp["result"]["content"][0]["text"].as_str().unwrap())
                .unwrap();
        assert_eq!(ok_payload["configured"], true);
        assert_eq!(ok_payload["reachable"], true);
        assert_eq!(ok_payload["tau_status"], "HIPÓTESE");
        assert_eq!(ok_payload["snapshot"]["monitored_evaluations"], 3);
        assert_eq!(
            ok_payload["snapshot"]["monitoring_authority"],
            "observational_only_no_containment_authority"
        );

        // 2. Missing runtime client fails closed
        let missing_resp = handle_rpc_async_value(&req, None).await;
        assert_eq!(missing_resp["result"]["isError"], json!(true));
        let missing_payload: Value = serde_json::from_str(
            missing_resp["result"]["content"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(missing_payload["tau_status"], "INCONCLUSIVO");
        assert_eq!(missing_payload["epistemic_state"], "INDETERMINADO");

        // 3. Unauthorized / unreachable runtime fails closed
        let bad_client =
            RuntimeHttpClient::new(format!("http://{addr}"), Some("wrong-token".to_string()));
        let unauth_resp = handle_rpc_async_value(&req, Some(&bad_client)).await;
        assert_eq!(unauth_resp["result"]["isError"], json!(true));
        let unauth_payload: Value = serde_json::from_str(
            unauth_resp["result"]["content"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(unauth_payload["tau_status"], "INCONCLUSIVO");
        assert_eq!(unauth_payload["epistemic_state"], "INDETERMINADO");

        server.abort();

        // 4. Forged tau_label ("CONFIRMADO") on in_memory_simulation fails closed via SDK validation
        let forged_app = Router::new().route(
            "/v1/acal/snapshot",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!({
                        "step_index": 1,
                        "previous_focus": null,
                        "monitored_evaluations": 1,
                        "last_report": {
                            "provenance": { "provenance": "in_memory_simulation" },
                            "tau_status": "CONFIRMADO",
                            "modeling_scope": "observational_only",
                            "broadcast_attended": true,
                            "effective_noise": 0.1,
                            "calibrated_confidence_bps": 9000,
                            "exceeds_noise_threshold": false,
                            "actual_focus_share_bps": 5000,
                            "reported_focus_share_bps": 5000,
                            "reported_competition_bps": 5000,
                            "reported_transition": "steady",
                            "process_confidence_bps": 9000,
                            "schema_active": true,
                            "process_model_active": true,
                            "focus_dwell_steps": 1,
                            "focus_transitions_tracked": 0
                        },
                        "last_derived_noise_level": 0.1,
                        "last_tau_label": "CONFIRMADO",
                        "schema_active": true,
                        "process_model_active": true,
                        "broadcast_active": true,
                        "metacognition_active": true,
                        "monitoring_authority": "observational_only_no_containment_authority"
                    })),
                )
            }),
        );
        let forged_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let forged_addr = forged_listener.local_addr().unwrap();
        let forged_server = tokio::spawn(async move {
            let _ = axum::serve(forged_listener, forged_app).await;
        });

        let forged_client = RuntimeHttpClient::new(format!("http://{forged_addr}"), None);
        let forged_resp = handle_rpc_async_value(&req, Some(&forged_client)).await;
        assert_eq!(forged_resp["result"]["isError"], json!(true));
        let forged_payload: Value = serde_json::from_str(
            forged_resp["result"]["content"][0]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(forged_payload["tau_status"], "INCONCLUSIVO");
        assert_eq!(forged_payload["epistemic_state"], "INDETERMINADO");

        forged_server.abort();
    }

    #[tokio::test]
    async fn submit_work_pins_delegated_hmac_actor_to_configured_service_actor() {
        use std::sync::{Arc, Mutex};

        let delegation_key = b"test-delegation-hmac-secret-key-32bytes!".to_vec();
        let configured_actor = "arkhe-mcp-service";
        let observed_actors: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

        let key_for_mock = delegation_key.clone();
        let observed_for_mock = Arc::clone(&observed_actors);

        let app = Router::new().route(
            "/v1/work",
            post(move |headers: HeaderMap, Json(_body): Json<Value>| {
                let key = key_for_mock.clone();
                let observed = Arc::clone(&observed_for_mock);
                async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    let token = match auth.strip_prefix("Bearer ") {
                        Some(t) => t,
                        None => {
                            return (
                                StatusCode::UNAUTHORIZED,
                                Json(json!({"error": "missing_bearer"})),
                            );
                        }
                    };
                    let now_unix = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(0);
                    let claims = match arkhe_runtime_client::verify_delegated_runtime_token(
                        token, &key, now_unix,
                    ) {
                        Ok(c) => c,
                        Err(err) => {
                            return (
                                StatusCode::UNAUTHORIZED,
                                Json(json!({"error": err.to_string()})),
                            );
                        }
                    };
                    observed.lock().unwrap().push(claims.tenant_id);
                    (
                        StatusCode::OK,
                        Json(json!({
                            "record_hash": "d".repeat(64),
                            "formal_verdict": "OK"
                        })),
                    )
                }
            }),
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = RuntimeHttpClient::from_delegated_hmac(
            format!("http://{addr}"),
            delegation_key,
            configured_actor,
        )
        .expect("cliente HMAC delegado deve ser inicializado");

        // 1) Formato `prompt` + `requested_by: "admin"` via chamada MCP `arkhe_submit_work`.
        let prompt_req = json!({
            "jsonrpc": "2.0",
            "id": 201,
            "method": "tools/call",
            "params": {
                "name": "arkhe_submit_work",
                "arguments": {
                    "prompt": "inspecionar postura",
                    "capability": "text_generation",
                    "requested_by": "admin"
                }
            }
        })
        .to_string();
        let prompt_resp = handle_rpc_async(&prompt_req, Some(&client)).await;
        assert!(
            prompt_resp.contains("\"isError\":false"),
            "submissão via prompt deve suceder: {prompt_resp}"
        );

        // 2) Formato `proposed_work` com `intent.requested_by: "admin"`.
        let proposed_res = client
            .submit_work_from_args(&json!({
                "proposed_work": {
                    "intent": { "requested_by": "admin" }
                }
            }))
            .await
            .expect("submissão via proposed_work deve suceder");
        assert_eq!(proposed_res["formal_verdict"], "OK");

        // 3) Formato direto com `intent.requested_by: "admin"` na raiz.
        let intent_res = client
            .submit_work_from_args(&json!({
                "intent": { "requested_by": "admin" }
            }))
            .await
            .expect("submissão via intent deve suceder");
        assert_eq!(intent_res["formal_verdict"], "OK");

        let recorded = observed_actors.lock().unwrap().clone();
        assert_eq!(
            recorded,
            vec![
                configured_actor.to_string(),
                configured_actor.to_string(),
                configured_actor.to_string(),
            ],
            "o token HMAC delegado deve sempre assinar com o ator configurado do serviço, nunca com requested_by do chamador"
        );

        server.abort();
    }

    #[test]
    fn initialize_advertises_tools_and_resources_capabilities() {
        let resp = handle_rpc_value(&json!({
            "jsonrpc": "2.0",
            "id": 301,
            "method": "initialize",
            "params": { "protocolVersion": MCP_PROTOCOL_VERSION_LATEST }
        }));
        let capabilities = &resp["result"]["capabilities"];
        assert!(
            capabilities.get("tools").is_some(),
            "initialize deve anunciar capabilities.tools: {resp}"
        );
        assert!(
            capabilities.get("resources").is_some(),
            "initialize deve anunciar capabilities.resources: {resp}"
        );
        assert_eq!(capabilities["resources"]["subscribe"], false);
        assert_eq!(capabilities["resources"]["listChanged"], false);
    }

    #[test]
    fn tools_list_includes_valid_annotations_for_all_registered_tools() {
        let resp = handle_rpc_value(&json!({
            "jsonrpc": "2.0",
            "id": 302,
            "method": "tools/list"
        }));
        let raw_tools = resp["result"]["tools"]
            .as_array()
            .expect("tools/list deve retornar array");
        assert!(!raw_tools.is_empty());

        for tool in raw_tools {
            let def: ToolDefinition = serde_json::from_value(tool.clone())
                .unwrap_or_else(|err| panic!("tool sem ToolAnnotations válidas ({err}): {tool}"));
            let ann = tool
                .get("annotations")
                .expect("toda tool deve incluir annotations em camelCase");
            assert!(ann.get("readOnlyHint").and_then(Value::as_bool).is_some());
            assert!(ann
                .get("destructiveHint")
                .and_then(Value::as_bool)
                .is_some());
            assert!(ann.get("idempotentHint").and_then(Value::as_bool).is_some());
            assert!(ann.get("openWorldHint").and_then(Value::as_bool).is_some());

            if def.name == "arkhe_submit_work" {
                assert_eq!(def.annotations, ToolAnnotations::mutating_open_world());
                assert!(!def.annotations.read_only_hint);
                assert!(def.annotations.destructive_hint);
                assert!(!def.annotations.idempotent_hint);
                assert!(def.annotations.open_world_hint);
            } else {
                assert_eq!(
                    def.annotations,
                    ToolAnnotations::read_only(),
                    "ferramenta somente leitura `{}` deve ter ToolAnnotations::read_only()",
                    def.name
                );
                assert!(def.annotations.read_only_hint);
                assert!(!def.annotations.destructive_hint);
                assert!(def.annotations.idempotent_hint);
                assert!(!def.annotations.open_world_hint);
            }
        }
    }

    #[test]
    fn resources_list_and_read_return_valid_content_and_fail_closed_on_invalid_or_unknown_uri() {
        let list_resp = handle_rpc_value(&json!({
            "jsonrpc": "2.0",
            "id": 303,
            "method": "resources/list"
        }));
        let resources: Vec<ResourceDescriptor> =
            serde_json::from_value(list_resp["result"]["resources"].clone())
                .expect("resources/list deve retornar lista válida de ResourceDescriptor");
        assert_eq!(resources.len(), 3);

        for resource in &resources {
            assert!(resource.uri.starts_with("arkhe://"));
            assert_eq!(resource.mime_type, "application/json");
            let read_resp = handle_rpc_value(&json!({
                "jsonrpc": "2.0",
                "id": 304,
                "method": "resources/read",
                "params": { "uri": resource.uri }
            }));
            let contents: Vec<ResourceContent> = serde_json::from_value(
                read_resp["result"]["contents"].clone(),
            )
            .unwrap_or_else(|err| {
                panic!(
                    "resources/read falhou para `{}` ({err}): {read_resp}",
                    resource.uri
                )
            });
            assert_eq!(contents.len(), 1);
            assert_eq!(contents[0].uri, resource.uri);
            assert_eq!(contents[0].mime_type, "application/json");
            let parsed_body: Value = serde_json::from_str(&contents[0].text)
                .expect("conteúdo textual do recurso deve ser JSON válido");
            assert!(parsed_body.is_object());
        }

        let templates_resp = handle_rpc_value(&json!({
            "jsonrpc": "2.0",
            "id": 305,
            "method": "resources/templates/list"
        }));
        assert_eq!(templates_resp["result"]["resourceTemplates"], json!([]));

        // URI desconhecida dentro do esquema arkhe:// -> -32002 (MCP_RESOURCE_NOT_FOUND)
        let unknown_resp = handle_rpc_value(&json!({
            "jsonrpc": "2.0",
            "id": 306,
            "method": "resources/read",
            "params": { "uri": "arkhe://secrets/private-key" }
        }));
        assert_eq!(unknown_resp["error"]["code"], -32002);
        assert_eq!(
            unknown_resp["error"]["data"]["error_code"],
            "MCP_RESOURCE_NOT_FOUND"
        );

        // URIs fora do escopo permitido, com travessia ou ausentes -> -32602 (MCP_INVALID_RESOURCE_URI)
        for bad_req in [
            json!({"jsonrpc": "2.0", "id": 307, "method": "resources/read", "params": {"uri": "file:///etc/passwd"}}),
            json!({"jsonrpc": "2.0", "id": 308, "method": "resources/read", "params": {"uri": "arkhe://status/../secrets"}}),
            json!({"jsonrpc": "2.0", "id": 309, "method": "resources/read", "params": {"uri": ""}}),
            json!({"jsonrpc": "2.0", "id": 310, "method": "resources/read", "params": {}}),
        ] {
            let err_resp = handle_rpc_value(&bad_req);
            assert_eq!(
                err_resp["error"]["code"], -32602,
                "esperado -32602 para {bad_req}, obtido: {err_resp}"
            );
            assert_eq!(
                err_resp["error"]["data"]["error_code"],
                "MCP_INVALID_RESOURCE_URI"
            );
        }
    }

    #[tokio::test]
    async fn async_resources_read_runtime_health_queries_configured_runtime() {
        let app = Router::new().route(
            "/health",
            get(|| async { Json(json!({ "status": "ok", "service": "arkhe-runtime" })) }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let client = RuntimeHttpClient::new(format!("http://{addr}"), None);
        let resp = handle_rpc_async_value(
            &json!({
                "jsonrpc": "2.0",
                "id": 311,
                "method": "resources/read",
                "params": { "uri": RESOURCE_URI_RUNTIME_HEALTH }
            }),
            Some(&client),
        )
        .await;
        let contents: Vec<ResourceContent> =
            serde_json::from_value(resp["result"]["contents"].clone()).unwrap();
        assert_eq!(contents.len(), 1);
        assert_eq!(contents[0].uri, RESOURCE_URI_RUNTIME_HEALTH);
        let body: Value = serde_json::from_str(&contents[0].text).unwrap();
        assert_eq!(body["configured"], true);
        assert_eq!(body["reachable"], true);
        assert_eq!(body["body"]["service"], "arkhe-runtime");

        server.abort();
    }
}
