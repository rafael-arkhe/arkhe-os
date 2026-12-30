use std::fmt;

use arkhe_os_core::formats::{
    assert_not_pickle, inspect_artifact_bytes, is_forbidden_pickle_filename,
    validate_jinja_anti_ssti, ArtifactPolicyError,
};
use arkhe_runtime_client::TelemetryInput;
use arkhe_usf::aos_json_c14n_1::{parse_aos_json_c14n_1_bytes, AosJsonC14nError};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::rpc::{MCP_ERRORS_DOC_URL, MCP_HTTP_DOC_URL};
use crate::server::{McpServer, ValidatedAdapterManifest};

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

/// Rótulo epistêmico fechado (`τ`) permitido na fronteira de submissão P10 (`arkhe_submit_work`).
///
/// Impõe a disciplina epistêmica `τ` do núcleo `G/V/P`: rótulos auto-autorizantes como
/// `CONFIRMADO`, `VERIFIED`, `COMPLETED`, `AUTORIZADO` ou `APROVADO` são estruturalmente
/// inexistentes neste enum e falham fechado na desserialização estrita.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TauEpistemicLabel {
    #[serde(rename = "REPORTADO")]
    Reportado,
    #[serde(rename = "DERIVADO")]
    Derivado,
    #[serde(rename = "HIPÓTESE")]
    Hipotese,
    #[serde(rename = "INCONCLUSIVO")]
    Inconclusivo,
    #[serde(rename = "NÃO ENCONTRADO")]
    NaoEncontrado,
}

impl TauEpistemicLabel {
    /// Lista fechada dos rótulos canônicos aceitos na submissão MCP P10.
    pub const ALLOWED_SUBMISSION_LABELS: [&'static str; 5] = [
        "REPORTADO",
        "DERIVADO",
        "HIPÓTESE",
        "INCONCLUSIVO",
        "NÃO ENCONTRADO",
    ];

    /// Retorna a representação textual canônica em NFC do rótulo `τ`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Reportado => "REPORTADO",
            Self::Derivado => "DERIVADO",
            Self::Hipotese => "HIPÓTESE",
            Self::Inconclusivo => "INCONCLUSIVO",
            Self::NaoEncontrado => "NÃO ENCONTRADO",
        }
    }

    /// Confirma que o rótulo nunca concede auto-autorização nem atesta verificação independente.
    #[must_use]
    pub const fn is_non_self_authorizing(self) -> bool {
        true
    }
}

impl fmt::Display for TauEpistemicLabel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Argumentos aceitos pela ferramenta MCP `arkhe_submit_work`.
///
/// Sob disciplina epistêmica `τ`, o servidor MCP nunca fabrica telemetria sintética:
/// `telemetry` só é encaminhada quando explicitamente observada e informada pelo chamador,
/// sendo validada em modo fail-closed (valores finitos e não negativos).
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
    #[serde(default)]
    pub tau_epistemic_label: Option<TauEpistemicLabel>,
    #[serde(default)]
    pub adapter_manifest_id: Option<String>,
    #[serde(default)]
    pub telemetry: Option<TelemetryInput>,
}

impl SubmitWorkArgs {
    /// Valida a disciplina epistêmica `τ` sobre telemetria declarada pelo chamador,
    /// rejeitando métricas não finitas ou negativas em modo fail-closed.
    pub fn validate_tau_discipline(&self) -> Result<(), String> {
        if let Some(t) = self.telemetry.as_ref() {
            for (field, val) in [
                ("telemetry.cpu_usage", t.cpu_usage),
                ("telemetry.network_latency", t.network_latency),
                ("telemetry.active_connections", t.active_connections),
                ("telemetry.memory_usage", t.memory_usage),
            ] {
                if !val.is_finite() || val < 0.0 {
                    return Err(format!(
                        "FAIL_CLOSED (disciplina τ): campo `{field}` inválido ({val}); esperado número finito não negativo"
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Erros fail-closed do contrato de validação P9 (`AOS-JSON-C14N-1`) e disciplina epistêmica `τ`
/// na borda de submissão `arkhe_submit_work`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubmitWorkP9TauError {
    /// Selo `tau_epistemic_label` ausente na submissão.
    MissingTauEpistemicLabel,
    /// Tentativa de contrabandear rótulo auto-autorizante (ex.: `CONFIRMADO` / `VERIFIED`) no payload.
    ForgedSelfAuthorizingTau { field: String, value: String },
    /// Identificador `adapter_manifest_id` inválido ou fora das regras lexicais P9.
    InvalidAdapterManifestId { detail: String },
    /// Identificador `adapter_manifest_id` não corresponde ao `ValidatedAdapterManifest` carregado no boot.
    UnknownAdapterManifestId { provided: String, expected: String },
    /// Payload violou o perfil semântico canônico P9 (`AOS-JSON-C14N-1`).
    P9CanonicalViolation { detail: String },
}

impl SubmitWorkP9TauError {
    /// Código de erro estruturado publicado no catálogo canônico MCP.
    #[must_use]
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::MissingTauEpistemicLabel | Self::ForgedSelfAuthorizingTau { .. } => {
                "ARKHE_TAU_EPISTEMIC_VIOLATION"
            }
            Self::InvalidAdapterManifestId { .. }
            | Self::UnknownAdapterManifestId { .. }
            | Self::P9CanonicalViolation { .. } => "ARKHE_P9_CONTRACT_VIOLATION",
        }
    }

    /// Código granular de política fail-closed para auditoria.
    #[must_use]
    pub const fn policy_code(&self) -> &'static str {
        match self {
            Self::MissingTauEpistemicLabel => "TAU_MISSING_LABEL",
            Self::ForgedSelfAuthorizingTau { .. } => "TAU_FORGED_SELF_AUTHORIZATION",
            Self::InvalidAdapterManifestId { .. } => "P9_INVALID_ADAPTER_MANIFEST_ID",
            Self::UnknownAdapterManifestId { .. } => "P9_UNKNOWN_ADAPTER_MANIFEST_ID",
            Self::P9CanonicalViolation { .. } => "P9_AOS_JSON_C14N_1_VIOLATION",
        }
    }
}

impl fmt::Display for SubmitWorkP9TauError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingTauEpistemicLabel => write!(
                f,
                "FAIL_CLOSED: campo obrigatório `tau_epistemic_label` ausente em `arkhe_submit_work` (disciplina epistêmica τ exige selo não auto-autorizante)."
            ),
            Self::ForgedSelfAuthorizingTau { field, value } => write!(
                f,
                "FAIL_CLOSED: rótulo epistêmico τ auto-autorizante proibido `{value}` detectado em `{field}`."
            ),
            Self::InvalidAdapterManifestId { detail } => write!(
                f,
                "FAIL_CLOSED: `adapter_manifest_id` inválido sob contrato P9: {detail}."
            ),
            Self::UnknownAdapterManifestId { provided, expected } => write!(
                f,
                "FAIL_CLOSED: `adapter_manifest_id` desconhecido `{provided}` não corresponde ao `ValidatedAdapterManifest` do boot (`{expected}`)."
            ),
            Self::P9CanonicalViolation { detail } => write!(
                f,
                "FAIL_CLOSED: payload rejeitado pelo plano semântico P9 (AOS-JSON-C14N-1): {detail}"
            ),
        }
    }
}

impl std::error::Error for SubmitWorkP9TauError {}

impl From<AosJsonC14nError> for SubmitWorkP9TauError {
    fn from(err: AosJsonC14nError) -> Self {
        Self::P9CanonicalViolation {
            detail: err.to_string(),
        }
    }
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

/// Valida fail-closed o contrato P9 (`AOS-JSON-C14N-1`) e a disciplina epistêmica `τ`
/// (não auto-autorização) nos argumentos de `arkhe_submit_work`, confrontando
/// `adapter_manifest_id` contra o `ValidatedAdapterManifest` embarcado padrão.
pub fn validate_submit_work_p9_tau(
    args: &SubmitWorkArgs,
    raw_args: &Value,
) -> Result<TauEpistemicLabel, SubmitWorkP9TauError> {
    let embedded = McpServer::validate_embedded_manifest().map_err(|err| {
        SubmitWorkP9TauError::P9CanonicalViolation {
            detail: format!("manifesto embarcado de boot indisponível: {err}"),
        }
    })?;
    validate_submit_work_p9_tau_with_manifest(args, raw_args, &embedded)
}

/// Valida fail-closed o contrato P9 (`AOS-JSON-C14N-1`), a disciplina epistêmica `τ` e o
/// vínculo explícito de `adapter_manifest_id` contra o `ValidatedAdapterManifest` do boot.
pub fn validate_submit_work_p9_tau_with_manifest(
    args: &SubmitWorkArgs,
    raw_args: &Value,
    boot_manifest: &ValidatedAdapterManifest,
) -> Result<TauEpistemicLabel, SubmitWorkP9TauError> {
    let label = args
        .tau_epistemic_label
        .ok_or(SubmitWorkP9TauError::MissingTauEpistemicLabel)?;
    debug_assert!(label.is_non_self_authorizing());

    if let Some(manifest_id) = args.adapter_manifest_id.as_deref() {
        validate_adapter_manifest_id(manifest_id)?;
        let expected_id = boot_manifest.manifest.manifest_id.as_str();
        if manifest_id != expected_id {
            return Err(SubmitWorkP9TauError::UnknownAdapterManifestId {
                provided: manifest_id.to_string(),
                expected: expected_id.to_string(),
            });
        }
    }

    // Validação P9 estrita (Unicode 18.0.0 NFC, inteiros seguros, sem chaves duplicadas)
    // também para caminhos diretos que não passaram pelo extractor HTTP `StrictJsonF01`.
    let raw_bytes =
        serde_json::to_vec(raw_args).map_err(|err| SubmitWorkP9TauError::P9CanonicalViolation {
            detail: format!("falha ao serializar argumentos para validação P9: {err}"),
        })?;
    parse_aos_json_c14n_1_bytes(&raw_bytes, true)?;

    if let Some(proposed) = args.proposed_work.as_ref() {
        reject_forged_tau_in_value("proposed_work", proposed)?;
    }
    if let Some(intent) = args.intent.as_ref() {
        reject_forged_tau_in_value("intent", intent)?;
    }

    Ok(label)
}

fn validate_adapter_manifest_id(manifest_id: &str) -> Result<(), SubmitWorkP9TauError> {
    if manifest_id.is_empty()
        || manifest_id.trim() != manifest_id
        || manifest_id.len() > 128
        || manifest_id.contains("..")
        || manifest_id
            .bytes()
            .any(|b| !(b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':')))
    {
        return Err(SubmitWorkP9TauError::InvalidAdapterManifestId {
            detail: format!(
                "esperado identificador ASCII canônico sem espaços ou travessia (1..=128 bytes): `{manifest_id}`"
            ),
        });
    }
    Ok(())
}

fn is_forbidden_self_authorizing_tau_value(raw: &str) -> bool {
    let normalized = raw.trim().to_ascii_uppercase();
    matches!(
        normalized.as_str(),
        "CONFIRMADO"
            | "CONFIRMED"
            | "VERIFIED"
            | "VERIFICADO"
            | "COMPLETED"
            | "CONCLUÍDO"
            | "CONCLUIDO"
            | "AUTORIZADO"
            | "AUTHORIZED"
            | "APROVADO"
            | "APPROVED"
    )
}

fn reject_forged_tau_in_value(path: &str, value: &Value) -> Result<(), SubmitWorkP9TauError> {
    match value {
        Value::Object(map) => {
            for (key, val) in map {
                let child_path = format!("{path}.{key}");
                let lower_key = key.to_ascii_lowercase();
                if matches!(
                    lower_key.as_str(),
                    "tau_epistemic_label"
                        | "tau_status"
                        | "last_tau_label"
                        | "epistemic_label"
                        | "epistemic_status"
                ) {
                    if let Some(s) = val.as_str() {
                        if is_forbidden_self_authorizing_tau_value(s) {
                            return Err(SubmitWorkP9TauError::ForgedSelfAuthorizingTau {
                                field: child_path,
                                value: s.to_string(),
                            });
                        }
                    } else {
                        return Err(SubmitWorkP9TauError::ForgedSelfAuthorizingTau {
                            field: child_path,
                            value: val.to_string(),
                        });
                    }
                }
                reject_forged_tau_in_value(&child_path, val)?;
            }
            Ok(())
        }
        Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                reject_forged_tau_in_value(&format!("{path}[{idx}]"), item)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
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
