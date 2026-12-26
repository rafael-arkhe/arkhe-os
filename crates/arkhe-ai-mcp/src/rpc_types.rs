use serde::{Deserialize, Serialize};
use serde_json::Value;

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
