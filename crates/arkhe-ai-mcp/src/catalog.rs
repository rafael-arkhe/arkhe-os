//! Catálogo canônico de ferramentas MCP do `arkhe-ai-mcp`.
//!
//! Define a fonte única de verdade para nomes canônicos, `inputSchema`,
//! `ToolAnnotations` obrigatórias e códigos de erro estruturados permitidos,
//! impedindo colisões de nomes e deriva silenciosa de schemas em `tools/list`
//! e `tools/call`.

use std::collections::{HashMap, HashSet};
use std::fmt;

use arkhe_l10n::{t_for, Locale};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Anotações de classificação de risco e efeitos colaterais de uma ferramenta MCP (MCP 2025-03-26).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolAnnotations {
    pub read_only_hint: bool,
    pub destructive_hint: bool,
    pub idempotent_hint: bool,
    pub open_world_hint: bool,
}

impl ToolAnnotations {
    /// Classificação para ferramentas estritamente somente leitura em domínio fechado.
    pub const fn read_only() -> Self {
        Self {
            read_only_hint: true,
            destructive_hint: false,
            idempotent_hint: true,
            open_world_hint: false,
        }
    }

    /// Classificação fail-closed para ferramentas que mutam estado e podem interagir com entidades externas.
    pub const fn mutating_open_world() -> Self {
        Self {
            read_only_hint: false,
            destructive_hint: true,
            idempotent_hint: false,
            open_world_hint: true,
        }
    }
}

/// Definição tipada de ferramenta MCP com `annotations` obrigatórias em tempo de compilação.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolDefinition {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
    pub annotations: ToolAnnotations,
}

/// Identificador tipado e exaustivo das ferramentas MCP canônicas do `arkhe-ai-mcp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CanonicalToolId {
    ArkheStatus,
    ArkheRuntimeHealth,
    ArkheEvidenceGet,
    ArkheSubmitWork,
    GetAcalSnapshot,
    ArkheUsfStatus,
}

impl CanonicalToolId {
    /// Lista ordenada de todas as ferramentas canônicas suportadas.
    pub const ALL: [Self; 6] = [
        Self::ArkheStatus,
        Self::ArkheRuntimeHealth,
        Self::ArkheEvidenceGet,
        Self::ArkheSubmitWork,
        Self::GetAcalSnapshot,
        Self::ArkheUsfStatus,
    ];

    /// Retorna o nome canônico exato anunciado em `tools/list` e aceito em `tools/call`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ArkheStatus => "arkhe_status",
            Self::ArkheRuntimeHealth => "arkhe_runtime_health",
            Self::ArkheEvidenceGet => "arkhe_evidence_get",
            Self::ArkheSubmitWork => "arkhe_submit_work",
            Self::GetAcalSnapshot => "get_acal_snapshot",
            Self::ArkheUsfStatus => "arkhe_usf_status",
        }
    }

    /// Resolve um nome de ferramenta para o identificador canônico, falhando fechado (`None`)
    /// para nomes desconhecidos ou aliases legados removidos.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "arkhe_status" => Some(Self::ArkheStatus),
            "arkhe_runtime_health" => Some(Self::ArkheRuntimeHealth),
            "arkhe_evidence_get" => Some(Self::ArkheEvidenceGet),
            "arkhe_submit_work" => Some(Self::ArkheSubmitWork),
            "get_acal_snapshot" => Some(Self::GetAcalSnapshot),
            "arkhe_usf_status" => Some(Self::ArkheUsfStatus),
            _ => None,
        }
    }

    /// Retorna a descrição localizada da ferramenta para publicação em `tools/list`.
    pub fn description(self, locale: Locale) -> String {
        match self {
            Self::ArkheStatus => t_for(locale, "ai_mcp.tool.arkhe_status.description").to_string(),
            Self::ArkheRuntimeHealth => {
                "Consulta somente leitura em GET /health do arkhe-runtime para verificar o estado real do runtime."
                    .to_string()
            }
            Self::ArkheEvidenceGet => {
                "Consulta somente leitura em GET /v1/evidence/{digest} do arkhe-runtime para verificar um digest de evidência."
                    .to_string()
            }
            Self::ArkheSubmitWork => {
                "Submete trabalho governado (ProposedWork) para POST /v1/work no arkhe-runtime."
                    .to_string()
            }
            Self::GetAcalSnapshot => {
                "Consulta somente leitura do snapshot observacional ACAL e disciplina epistêmica τ em GET /v1/acal/snapshot via arkhe-runtime-client. Falha fechado com τ = INCONCLUSIVO / INDETERMINADO quando o runtime estiver indisponível ou retornar payload inválido."
                    .to_string()
            }
            Self::ArkheUsfStatus => {
                "Consulta somente leitura da telemetria viva 25/25 e catálogo canônico USF P7 (16 critérios AC-01..AC-16, 25 laboratórios) com avaliação fail-closed de FhsMountPolicy via USF-FND-003 (Freeze Gate: NOT_AUTHORIZED; sem autoridade de segurança)."
                    .to_string()
            }
        }
    }
}

/// Entrada do manifesto canônico descrevendo contrato de entrada, anotações e erros permitidos.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CanonicalToolEntry {
    pub id: CanonicalToolId,
    pub name: String,
    pub input_schema: Value,
    pub annotations: ToolAnnotations,
    pub allowed_error_codes: Vec<String>,
    pub available_in_sync_rpc: bool,
}

impl CanonicalToolEntry {
    /// Constrói a [`ToolDefinition`] serializável para `tools/list` no locale informado.
    pub fn to_definition(&self, locale: Locale) -> ToolDefinition {
        ToolDefinition {
            name: self.name.clone(),
            description: self.id.description(locale),
            input_schema: self.input_schema.clone(),
            annotations: self.annotations,
        }
    }

    /// Verifica se o código de erro estruturado é permitido pelo manifesto desta ferramenta.
    pub fn allows_error_code(&self, code: &str) -> bool {
        self.allowed_error_codes
            .iter()
            .any(|allowed| allowed == code)
    }
}

/// Erros fail-closed emitidos na validação do catálogo canônico de ferramentas MCP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatalogValidationError {
    /// Ferramenta não registrada no catálogo canônico.
    UnregisteredTool { name: String },
    /// Colisão de nomes duplicados em `tools/list` ou manifesto customizado.
    DuplicateToolName { name: String },
    /// Ferramenta obrigatória do catálogo canônico ausente em `tools/list`.
    MissingCanonicalTool { name: String },
    /// Deriva entre o `inputSchema` anunciado e o schema canônico.
    SchemaDrift { name: String, detail: String },
    /// Deriva entre as `ToolAnnotations` anunciadas e as anotações canônicas.
    AnnotationDrift { name: String, detail: String },
    /// Código de erro fora do manifesto de erros permitidos para a ferramenta.
    ErrorSchemaDrift { name: String, error_code: String },
    /// Argumentos enviados em `tools/call` violam o `inputSchema` canônico.
    InvalidToolArguments { name: String, detail: String },
}

impl CatalogValidationError {
    /// Código de erro legível por máquina associado à violação do catálogo.
    pub const fn error_code(&self) -> &'static str {
        match self {
            Self::UnregisteredTool { .. } => "MCP_UNKNOWN_TOOL",
            Self::DuplicateToolName { .. } => "MCP_TOOL_CATALOG_COLLISION",
            Self::MissingCanonicalTool { .. } => "MCP_TOOL_CATALOG_DRIFT",
            Self::SchemaDrift { .. } | Self::AnnotationDrift { .. } => "MCP_TOOL_SCHEMA_DRIFT",
            Self::ErrorSchemaDrift { .. } => "MCP_TOOL_ERROR_SCHEMA_DRIFT",
            Self::InvalidToolArguments { .. } => "MCP_INVALID_TOOL_ARGUMENTS",
        }
    }

    /// Código JSON-RPC 2.0 correspondente à violação.
    pub const fn jsonrpc_code(&self) -> i64 {
        match self {
            Self::UnregisteredTool { .. } | Self::InvalidToolArguments { .. } => -32602,
            Self::DuplicateToolName { .. }
            | Self::MissingCanonicalTool { .. }
            | Self::SchemaDrift { .. }
            | Self::AnnotationDrift { .. }
            | Self::ErrorSchemaDrift { .. } => -32603,
        }
    }
}

impl fmt::Display for CatalogValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnregisteredTool { name } => {
                write!(
                    f,
                    "Ferramenta MCP não registrada no catálogo canônico: `{name}`."
                )
            }
            Self::DuplicateToolName { name } => {
                write!(
                    f,
                    "Colisão de nome detectada no catálogo MCP: ferramenta duplicada `{name}`."
                )
            }
            Self::MissingCanonicalTool { name } => {
                write!(
                    f,
                    "Ferramenta canônica obrigatória ausente em `tools/list`: `{name}`."
                )
            }
            Self::SchemaDrift { name, detail } => {
                write!(
                    f,
                    "Deriva de `inputSchema` detectada para a ferramenta `{name}`: {detail}."
                )
            }
            Self::AnnotationDrift { name, detail } => {
                write!(
                    f,
                    "Deriva de `annotations` detectada para a ferramenta `{name}`: {detail}."
                )
            }
            Self::ErrorSchemaDrift { name, error_code } => {
                write!(
                    f,
                    "Código de erro `{error_code}` não permitido pelo manifesto canônico da ferramenta `{name}`."
                )
            }
            Self::InvalidToolArguments { name, detail } => {
                write!(
                    f,
                    "Argumentos inválidos para a ferramenta `{name}` segundo o schema canônico: {detail}."
                )
            }
        }
    }
}

impl std::error::Error for CatalogValidationError {}

/// Catálogo canônico compartilhado de ferramentas MCP do `arkhe-ai-mcp`.
#[derive(Debug, Clone, PartialEq)]
pub struct CanonicalMcpToolCatalog {
    entries: Vec<CanonicalToolEntry>,
}

impl CanonicalMcpToolCatalog {
    /// Constrói o catálogo canônico imutável das 5 ferramentas MCP do `arkhe-ai-mcp`.
    pub fn canonical() -> Self {
        let entries = vec![
            CanonicalToolEntry {
                id: CanonicalToolId::ArkheStatus,
                name: CanonicalToolId::ArkheStatus.as_str().to_string(),
                input_schema: json!({
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {}
                }),
                annotations: ToolAnnotations::read_only(),
                allowed_error_codes: vec![],
                available_in_sync_rpc: true,
            },
            CanonicalToolEntry {
                id: CanonicalToolId::ArkheRuntimeHealth,
                name: CanonicalToolId::ArkheRuntimeHealth.as_str().to_string(),
                input_schema: json!({
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {}
                }),
                annotations: ToolAnnotations::read_only(),
                allowed_error_codes: vec![
                    "ARKHE_RUNTIME_URL_UNCONFIGURED".to_string(),
                    "ARKHE_RUNTIME_HTTP_ERROR".to_string(),
                    "ARKHE_RUNTIME_UNREACHABLE".to_string(),
                ],
                available_in_sync_rpc: false,
            },
            CanonicalToolEntry {
                id: CanonicalToolId::ArkheEvidenceGet,
                name: CanonicalToolId::ArkheEvidenceGet.as_str().to_string(),
                input_schema: json!({
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
                        "digest": {
                            "type": "string",
                            "description": "Digest BLAKE3 hexadecimal de 64 caracteres."
                        }
                    },
                    "required": ["digest"]
                }),
                annotations: ToolAnnotations::read_only(),
                allowed_error_codes: vec![
                    "ARKHE_RUNTIME_URL_UNCONFIGURED".to_string(),
                    "ARKHE_RUNTIME_REQUEST_FAILED".to_string(),
                ],
                available_in_sync_rpc: false,
            },
            CanonicalToolEntry {
                id: CanonicalToolId::ArkheSubmitWork,
                name: CanonicalToolId::ArkheSubmitWork.as_str().to_string(),
                input_schema: json!({
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
                        "prompt": {"type": "string"},
                        "capability": {"type": "string"},
                        "requested_by": {"type": "string"},
                        "proposed_work": {"type": "object"},
                        "tau_epistemic_label": {
                            "type": "string",
                            "enum": [
                                "REPORTADO",
                                "DERIVADO",
                                "HIPÓTESE",
                                "INCONCLUSIVO",
                                "NÃO ENCONTRADO"
                            ],
                            "description": "Selo epistêmico τ fechado e não auto-autorizante obrigatório sob disciplina G/V/P."
                        },
                        "adapter_manifest_id": {
                            "type": "string",
                            "description": "Identificador opcional do manifesto de adaptador UCF validado sob P9 (AOS-JSON-C14N-1)."
                        },
                        "telemetry": {"type": "object"},
                        "guarded_effect": {
                            "type": "object",
                            "description": "Pacote opcional/obrigatório de efeito externo protegido (AosAuthDecision, AosDispatchRequest, ProcessStartIdentity e AgiProtocolDispatchEnvelope P9->P8->P7-HLC->P6) validado via ExecutionBroker::dispatch_external_effect_guarded antes da emissão RPC (mantendo FREEZE = NOT_AUTHORIZED)."
                        },
                        "agi_protocol_envelope": {
                            "type": "object",
                            "description": "Envelope canônico AgiProtocolDispatchEnvelope (P8 AosIdentityBindingRecord VERIFIED_IN_SCOPE + P7-HLC AosCausalityRecord + P6 AosIntentRecord com generation fencing, preservando FREEZE = NOT_AUTHORIZED)."
                        }
                    }
                }),
                annotations: ToolAnnotations::mutating_open_world(),
                allowed_error_codes: vec![
                    "ARKHE_RUNTIME_URL_UNCONFIGURED".to_string(),
                    "ARKHE_RUNTIME_REQUEST_FAILED".to_string(),
                    "ARKHE_ARTIFACT_POLICY_VIOLATION".to_string(),
                    "ARKHE_TAU_EPISTEMIC_VIOLATION".to_string(),
                    "ARKHE_P9_CONTRACT_VIOLATION".to_string(),
                    "ARKHE_USF_GUARDED_DISPATCH_DENIED".to_string(),
                    "UNVERIFIED_IDENTITY_SCOPE".to_string(),
                    "CAUSAL_FRONTIER_BROKEN".to_string(),
                    "INTENT_FENCE_STALE".to_string(),
                ],
                available_in_sync_rpc: false,
            },
            CanonicalToolEntry {
                id: CanonicalToolId::GetAcalSnapshot,
                name: CanonicalToolId::GetAcalSnapshot.as_str().to_string(),
                input_schema: json!({
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {}
                }),
                annotations: ToolAnnotations::read_only(),
                allowed_error_codes: vec![
                    "ARKHE_RUNTIME_URL_UNCONFIGURED".to_string(),
                    "ACAL_SNAPSHOT_INVALID_PAYLOAD".to_string(),
                    "ACAL_SNAPSHOT_UNAVAILABLE".to_string(),
                ],
                available_in_sync_rpc: false,
            },
            CanonicalToolEntry {
                id: CanonicalToolId::ArkheUsfStatus,
                name: CanonicalToolId::ArkheUsfStatus.as_str().to_string(),
                input_schema: json!({
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {
                        "path": {
                            "type": "string",
                            "description": "Caminho FHS opcional para avaliação fail-closed (ex.: /etc/hostname)."
                        },
                        "operation": {
                            "type": "string",
                            "description": "Operação FHS opcional: read, write, execute ou device-io."
                        },
                        "zone": {
                            "type": "string",
                            "description": "Zona de confiança opcional: Z0..Z6 (padrão: Z1)."
                        },
                        "digest": {
                            "type": "string",
                            "description": "Digest SHA-256 opcional (sha256:<64 hex>)."
                        }
                    }
                }),
                annotations: ToolAnnotations::read_only(),
                allowed_error_codes: vec![
                    "USF_INVALID_FHS_REQUEST".to_string(),
                    "USF_FHS_ACCESS_DENIED".to_string(),
                ],
                available_in_sync_rpc: true,
            },
        ];
        Self { entries }
    }

    /// Retorna todas as entradas do manifesto canônico na ordem determinística.
    pub fn entries(&self) -> &[CanonicalToolEntry] {
        &self.entries
    }

    /// Deriva a lista completa de [`ToolDefinition`] para `tools/list` no locale especificado.
    pub fn tool_definitions(&self, locale: Locale) -> Vec<ToolDefinition> {
        self.entries
            .iter()
            .map(|entry| entry.to_definition(locale))
            .collect()
    }

    /// Resolve uma ferramenta pelo nome de forma fail-closed.
    pub fn resolve_tool(&self, name: &str) -> Result<&CanonicalToolEntry, CatalogValidationError> {
        self.entries
            .iter()
            .find(|entry| entry.name == name)
            .ok_or_else(|| CatalogValidationError::UnregisteredTool {
                name: name.to_string(),
            })
    }

    /// Valida uma lista de definições (`tools/list`) contra o catálogo canônico,
    /// rejeitando ferramentas não registradas, colisões de nomes, ausências,
    /// deriva de `inputSchema` e deriva de `annotations`.
    pub fn validate_tools_list(
        &self,
        definitions: &[ToolDefinition],
    ) -> Result<(), CatalogValidationError> {
        let canonical_by_name: HashMap<&str, &CanonicalToolEntry> = self
            .entries
            .iter()
            .map(|entry| (entry.name.as_str(), entry))
            .collect();
        let mut seen = HashSet::with_capacity(definitions.len());

        for def in definitions {
            if !seen.insert(def.name.as_str()) {
                return Err(CatalogValidationError::DuplicateToolName {
                    name: def.name.clone(),
                });
            }
            let Some(expected) = canonical_by_name.get(def.name.as_str()) else {
                return Err(CatalogValidationError::UnregisteredTool {
                    name: def.name.clone(),
                });
            };
            if def.input_schema != expected.input_schema {
                return Err(CatalogValidationError::SchemaDrift {
                    name: def.name.clone(),
                    detail: "o schema anunciado diverge do manifesto canônico".to_string(),
                });
            }
            if def.annotations != expected.annotations {
                return Err(CatalogValidationError::AnnotationDrift {
                    name: def.name.clone(),
                    detail: "as anotações anunciadas divergem do manifesto canônico".to_string(),
                });
            }
        }

        for entry in &self.entries {
            if !seen.contains(entry.name.as_str()) {
                return Err(CatalogValidationError::MissingCanonicalTool {
                    name: entry.name.clone(),
                });
            }
        }

        Ok(())
    }

    /// Valida uma invocação `tools/call` (nome + argumentos) contra o catálogo canônico.
    pub fn validate_tool_call(
        &self,
        name: &str,
        arguments: Option<&Value>,
    ) -> Result<&CanonicalToolEntry, CatalogValidationError> {
        let entry = self.resolve_tool(name)?;
        validate_arguments_against_schema(&entry.name, &entry.input_schema, arguments)?;
        Ok(entry)
    }

    /// Valida que um payload de erro retornado por uma ferramenta declara um `error_code`
    /// explicitamente permitido no manifesto canônico daquela ferramenta.
    pub fn validate_tool_error_payload(
        &self,
        name: &str,
        payload: &Value,
    ) -> Result<(), CatalogValidationError> {
        let entry = self.resolve_tool(name)?;
        let Some(error_code) = payload
            .get("error_code")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|code| !code.is_empty())
        else {
            return Err(CatalogValidationError::ErrorSchemaDrift {
                name: entry.name.clone(),
                error_code: "<ausente>".to_string(),
            });
        };
        if !entry.allows_error_code(error_code) {
            return Err(CatalogValidationError::ErrorSchemaDrift {
                name: entry.name.clone(),
                error_code: error_code.to_string(),
            });
        }
        Ok(())
    }
}

impl Default for CanonicalMcpToolCatalog {
    fn default() -> Self {
        Self::canonical()
    }
}

fn validate_arguments_against_schema(
    tool_name: &str,
    schema: &Value,
    arguments: Option<&Value>,
) -> Result<(), CatalogValidationError> {
    let empty_map = serde_json::Map::new();
    let args_obj = match arguments {
        None | Some(Value::Null) => &empty_map,
        Some(Value::Object(map)) => map,
        Some(_) => {
            return Err(CatalogValidationError::InvalidToolArguments {
                name: tool_name.to_string(),
                detail: "`params.arguments` deve ser um objeto JSON".to_string(),
            });
        }
    };

    if let Some(required) = schema.get("required").and_then(Value::as_array) {
        for req in required {
            if let Some(field) = req.as_str() {
                if !args_obj.contains_key(field) {
                    return Err(CatalogValidationError::InvalidToolArguments {
                        name: tool_name.to_string(),
                        detail: format!("campo obrigatório ausente: `{field}`"),
                    });
                }
            }
        }
    }

    let properties = schema.get("properties").and_then(Value::as_object);
    let forbid_additional =
        schema.get("additionalProperties").and_then(Value::as_bool) == Some(false);

    if forbid_additional {
        for key in args_obj.keys() {
            let allowed = properties.is_some_and(|props| props.contains_key(key));
            if !allowed {
                return Err(CatalogValidationError::InvalidToolArguments {
                    name: tool_name.to_string(),
                    detail: format!("propriedade não permitida pelo schema canônico: `{key}`"),
                });
            }
        }
    }

    if let Some(props) = properties {
        for (key, value) in args_obj {
            if let Some(prop_schema) = props.get(key) {
                if let Some(expected_type) = prop_schema.get("type").and_then(Value::as_str) {
                    if !matches_json_type(value, expected_type) {
                        return Err(CatalogValidationError::InvalidToolArguments {
                            name: tool_name.to_string(),
                            detail: format!("campo `{key}` deve ser do tipo `{expected_type}`"),
                        });
                    }
                }
                if let Some(allowed_values) = prop_schema.get("enum").and_then(Value::as_array) {
                    if !allowed_values.contains(value) {
                        return Err(CatalogValidationError::InvalidToolArguments {
                            name: tool_name.to_string(),
                            detail: format!(
                                "valor não permitido pelo enum fechado do campo `{key}`"
                            ),
                        });
                    }
                }
            }
        }
    }

    Ok(())
}

fn matches_json_type(value: &Value, expected_type: &str) -> bool {
    match expected_type {
        "string" => value.is_string(),
        "object" => value.is_object(),
        "array" => value.is_array(),
        "boolean" => value.is_boolean(),
        "integer" => value.is_i64() || value.is_u64(),
        "number" => value.is_number(),
        "null" => value.is_null(),
        _ => false,
    }
}
