use arkhe_l10n::{t_for, Locale};
use arkhe_os_core::status::component_status;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::server::McpServer;

/// URL base da seção de erros estruturados do servidor MCP em `docs/API_REFERENCE.md`.
pub const MCP_ERRORS_DOC_URL: &str =
    "https://github.com/rafael-arkhe/arkhe-os/blob/main/docs/API_REFERENCE.md#erros-estruturados";

/// URL base da seção de transporte Streamable HTTP em `docs/API_REFERENCE.md`.
pub const MCP_HTTP_DOC_URL: &str =
    "https://github.com/rafael-arkhe/arkhe-os/blob/main/docs/API_REFERENCE.md#transporte-streamable-http";

/// Versão da era `2026-07-28` da especificação MCP (`server/discover` em `stdio` sem `initialize` prévio e `Roots` depreciado).
pub const MCP_PROTOCOL_VERSION_2026_07_28: &str = "2026-07-28";

/// Código de erro estruturado emitido em rejeição fail-closed de `roots/list` ou parâmetros `roots`.
pub const MCP_ROOTS_DEPRECATED_ERROR_CODE: &str = "MCP_ROOTS_DEPRECATED_FAIL_CLOSED";

/// Versão mais recente suportada da especificação Anthropic MCP (era `initialize`).
pub const MCP_PROTOCOL_VERSION_LATEST: &str = "2025-03-26";

/// Versão legada suportada da especificação Anthropic MCP para retrocompatibilidade.
pub const MCP_PROTOCOL_VERSION_LEGACY: &str = "2024-11-05";

/// URI canônica do recurso somente leitura de status dos componentes do Arkhe OS.
pub const RESOURCE_URI_STATUS_COMPONENTS: &str = "arkhe://status/components";

/// URI canônica do recurso somente leitura de saúde do `arkhe-runtime`.
pub const RESOURCE_URI_RUNTIME_HEALTH: &str = "arkhe://runtime/health";

/// URI canônica do recurso somente leitura de metadados e capacidades do servidor MCP.
pub const RESOURCE_URI_SERVER_INFO: &str = "arkhe://server/info";

/// URI canônica do recurso somente leitura de estado normativo e telemetria viva 25/25 da USF P7 (`USF-FND-003`).
pub const RESOURCE_URI_USF_STATUS: &str = "arkhe://usf/status";

pub use crate::catalog::{
    CanonicalMcpToolCatalog, CanonicalToolEntry, CanonicalToolId, CatalogValidationError,
    ToolAnnotations, ToolDefinition,
};
pub use crate::guarded_effect_adapter::{
    ClassifiedEffectDispatch, EffectProtectionClass, ExecutionBrokerEffectAdapter,
    GuardedDispatchOutcome, GuardedExternalEffectAdapter, GuardedExternalEffectBundle,
    GuardedExternalEffectError, ProtectedExternalEffectRequest,
    ERROR_CODE_USF_GUARDED_DISPATCH_DENIED,
};
use crate::rpc_runtime_client::SubmitWorkDispatchError;
pub use crate::rpc_runtime_client::{RuntimeHttpClient, DEFAULT_RUNTIME_TIMEOUT};
pub use crate::rpc_types::{
    validate_submit_work_artifacts, validate_submit_work_p9_tau, EmptyParams, EvidenceGetArgs,
    InitializeParams, JsonRpcRequest, McpErrorPayload, ResourceContent, ResourceDescriptor,
    ResourceReadParams, ResourcesCapability, ServerCapabilities, SubmitWorkArgs,
    SubmitWorkP9TauError, TauEpistemicLabel, ToolCallParams, ToolsCapability,
};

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
        ResourceDescriptor {
            uri: RESOURCE_URI_USF_STATUS.to_string(),
            name: "Estado normativo da USF P7".to_string(),
            description: "Resumo somente leitura da telemetria viva 25/25 (AC-01..AC-16), catálogo canônico USF P7 e política FHS padrão sob USF-FND-003 (Freeze Gate: NOT_AUTHORIZED)."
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
            "protocolVersions": [
                MCP_PROTOCOL_VERSION_2026_07_28,
                MCP_PROTOCOL_VERSION_LATEST,
                MCP_PROTOCOL_VERSION_LEGACY,
            ],
            "capabilities": ServerCapabilities::default(),
            "rootsTrustPolicy": {
                "deprecatedIn20260728": true,
                "trustedAsSecurityBoundary": false,
                "serverSideAllowlistRequired": true,
            },
            "referenceImplEqualsProductionReady": false,
        })),
        RESOURCE_URI_USF_STATUS => Some(json!({
            "service": "arkhe-ai-mcp",
            "usf": arkhe_usf::usf_p7_status_summary(),
        })),
        _ => None,
    }
}

fn eval_usf_status_tool(arguments: Option<&Value>) -> (Value, bool) {
    let summary = arkhe_usf::usf_p7_status_summary();
    let Some(obj) = arguments.and_then(Value::as_object) else {
        return (
            json!({
                "service": "arkhe-ai-mcp",
                "usf": summary,
            }),
            false,
        );
    };
    if obj.is_empty() {
        return (
            json!({
                "service": "arkhe-ai-mcp",
                "usf": summary,
            }),
            false,
        );
    }

    let Some(path) = obj
        .get("path")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|p| !p.is_empty())
    else {
        return (
            json!({
                "error_code": "USF_INVALID_FHS_REQUEST",
                "error": "FAIL_CLOSED: informe `path` não vazio ao avaliar FhsMountPolicy em `arkhe_usf_status`.",
                "policy_authority": arkhe_usf::USF_POLICY_AUTHORITY_ID,
                "freeze_gate": arkhe_usf::USF_FREEZE_GATE_CODE,
            }),
            true,
        );
    };

    let op_str = obj
        .get("operation")
        .and_then(Value::as_str)
        .unwrap_or("read")
        .trim()
        .to_ascii_lowercase();
    let operation = match op_str.as_str() {
        "read" => arkhe_usf::contracts::FhsAccessOp::Read,
        "write" => arkhe_usf::contracts::FhsAccessOp::Write,
        "execute" => arkhe_usf::contracts::FhsAccessOp::Execute,
        "device-io" | "device_io" => arkhe_usf::contracts::FhsAccessOp::DeviceIo,
        _ => {
            return (
                json!({
                    "error_code": "USF_INVALID_FHS_REQUEST",
                    "error": format!("FAIL_CLOSED: operação FHS inválida `{op_str}` (use read, write, execute ou device-io)."),
                    "policy_authority": arkhe_usf::USF_POLICY_AUTHORITY_ID,
                    "freeze_gate": arkhe_usf::USF_FREEZE_GATE_CODE,
                }),
                true,
            );
        }
    };

    let zone_str = obj
        .get("zone")
        .and_then(Value::as_str)
        .unwrap_or("Z1")
        .trim()
        .to_ascii_uppercase();
    let caller_zone = match zone_str.as_str() {
        "Z0" => arkhe_usf::contracts::TrustZone::Z0,
        "Z1" => arkhe_usf::contracts::TrustZone::Z1,
        "Z2" => arkhe_usf::contracts::TrustZone::Z2,
        "Z3" => arkhe_usf::contracts::TrustZone::Z3,
        "Z4" => arkhe_usf::contracts::TrustZone::Z4,
        "Z5" => arkhe_usf::contracts::TrustZone::Z5,
        "Z6" => arkhe_usf::contracts::TrustZone::Z6,
        _ => {
            return (
                json!({
                    "error_code": "USF_INVALID_FHS_REQUEST",
                    "error": format!("FAIL_CLOSED: TrustZone inválida `{zone_str}` (esperado Z0..Z6)."),
                    "policy_authority": arkhe_usf::USF_POLICY_AUTHORITY_ID,
                    "freeze_gate": arkhe_usf::USF_FREEZE_GATE_CODE,
                }),
                true,
            );
        }
    };

    let artifact_digest = obj.get("digest").and_then(Value::as_str).map(String::from);
    let policy = arkhe_usf::contracts::FhsMountPolicy::strict_for_zone(caller_zone)
        .with_default_complementary_matrix();
    let req = arkhe_usf::contracts::FhsAccessRequest {
        path: path.to_string(),
        operation,
        caller_zone,
        actor_is_root: false,
        artifact_digest,
    };
    let report = arkhe_usf::evaluate_fhs_access_fail_closed(&policy, &req, false);
    if report.allowed {
        (
            json!({
                "service": "arkhe-ai-mcp",
                "usf": summary,
                "fhs_evaluation": report,
            }),
            false,
        )
    } else {
        (
            json!({
                "service": "arkhe-ai-mcp",
                "error_code": "USF_FHS_ACCESS_DENIED",
                "error": report.detail,
                "fhs_evaluation": report,
            }),
            true,
        )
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

pub(crate) fn parse_error_value(locale: Locale) -> Value {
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

fn roots_method_deprecated_value(id: Value, method: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": -32601,
            "message": format!(
                "FAIL_CLOSED: método MCP `{method}` depreciado/bloqueado (MCP 2026-07-28); Roots nunca constitui fronteira de confiança."
            ),
            "data": {
                "error_code": MCP_ROOTS_DEPRECATED_ERROR_CODE,
                "method": method,
                "roots_trusted_as_security_boundary": false,
                "server_side_allowlist_required": true,
                "hint": "Utilize allowlists canônicas impostas no servidor (`resources/list`, `tools/list`, política FHS) sem depender de `roots` do cliente.",
                "doc_url": MCP_ERRORS_DOC_URL
            }
        }
    })
}

fn roots_param_forbidden_value(id: Value, location: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": -32602,
            "message": format!(
                "FAIL_CLOSED: parâmetro `{location}` rejeitado; Roots é depreciado em MCP 2026-07-28 e nunca concede autoridade ou bypass de allowlist do servidor."
            ),
            "data": {
                "error_code": MCP_ROOTS_DEPRECATED_ERROR_CODE,
                "location": location,
                "roots_trusted_as_security_boundary": false,
                "server_side_allowlist_required": true,
                "hint": "Remova qualquer campo ou capacidade `roots` do payload JSON-RPC; o controle de acesso é imposto exclusivamente no servidor.",
                "doc_url": MCP_ERRORS_DOC_URL
            }
        }
    })
}

fn detect_forbidden_roots_param(params: Option<&Value>) -> Option<&'static str> {
    let obj = params.and_then(Value::as_object)?;
    if obj.contains_key("roots") {
        return Some("params.roots");
    }
    if obj
        .get("capabilities")
        .and_then(Value::as_object)
        .is_some_and(|caps| caps.contains_key("roots"))
    {
        return Some("params.capabilities.roots");
    }
    if obj
        .get("arguments")
        .and_then(Value::as_object)
        .is_some_and(|args| args.contains_key("roots"))
    {
        return Some("params.arguments.roots");
    }
    None
}

/// Negocia a versão do protocolo MCP solicitada pelo cliente em `initialize`.
///
/// Aceita `2026-07-28`, `2025-03-26` e `2024-11-05` (retrocompatível). Quando o cliente
/// omite `params.protocolVersion`, preserva `2024-11-05` para retrocompatibilidade; quando
/// informa uma versão desconhecida, retorna a versão `initialize` padrão (`2025-03-26`).
pub fn negotiate_protocol_version(requested: Option<&str>) -> &'static str {
    match requested.map(str::trim).filter(|v| !v.is_empty()) {
        Some(MCP_PROTOCOL_VERSION_2026_07_28) => MCP_PROTOCOL_VERSION_2026_07_28,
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
    if matches!(method, "roots/list" | "notifications/roots/list_changed") {
        return roots_method_deprecated_value(id, method);
    }
    if let Some(location) = detect_forbidden_roots_param(parsed.params.as_ref()) {
        return roots_param_forbidden_value(id, location);
    }
    let result = match method {
        "server/discover" => {
            if let Err(err) = parse_optional_params::<EmptyParams>(parsed.params) {
                return invalid_params_value(id, &err.to_string());
            }
            json!({
                "protocolVersion": MCP_PROTOCOL_VERSION_2026_07_28,
                "supportedProtocolVersions": [
                    MCP_PROTOCOL_VERSION_2026_07_28,
                    MCP_PROTOCOL_VERSION_LATEST,
                    MCP_PROTOCOL_VERSION_LEGACY,
                ],
                "capabilities": ServerCapabilities::default(),
                "serverInfo": {"name": "arkhe-os", "version": env!("CARGO_PKG_VERSION")},
                "rootsTrustPolicy": {
                    "deprecatedIn20260728": true,
                    "trustedAsSecurityBoundary": false,
                    "serverSideAllowlistRequired": true,
                },
                "referenceImplEqualsProductionReady": false,
            })
        }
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
            match entry.id {
                CanonicalToolId::ArkheStatus => {
                    if let Err(err) = parse_optional_params::<EmptyParams>(params.arguments.clone())
                    {
                        return invalid_params_value(id, &err.to_string());
                    }
                    if let Err(err) =
                        catalog.validate_tool_call(&params.name, params.arguments.as_ref())
                    {
                        return catalog_validation_error_value(id, &err);
                    }
                    let components = component_status();
                    let payload = json!({
                        "service": "arkhe-ai-mcp",
                        "components": components,
                    });
                    return tool_call_value(id, &payload, false);
                }
                CanonicalToolId::ArkheUsfStatus => {
                    if let Err(err) =
                        catalog.validate_tool_call(&params.name, params.arguments.as_ref())
                    {
                        return catalog_validation_error_value(id, &err);
                    }
                    let (payload, is_error) = eval_usf_status_tool(params.arguments.as_ref());
                    return tool_call_value(id, &payload, is_error);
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
    let request: Value =
        match arkhe_usf::aos_json_c14n_1::parse_aos_json_c14n_1_bytes(body.as_bytes(), false) {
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

/// Processa requisições JSON-RPC MCP já desserializadas de forma assíncrona no locale ativo,
/// confrontando `adapter_manifest_id` com `active_manifest_id` em modo fail-closed.
pub async fn handle_rpc_async_value_with_manifest(
    request: &Value,
    runtime: Option<&RuntimeHttpClient>,
    active_manifest_id: &str,
) -> Value {
    handle_rpc_async_value_for_locale_with_manifest(
        request,
        Locale::active(),
        runtime,
        active_manifest_id,
    )
    .await
}

/// Processa requisições JSON-RPC MCP já desserializadas de forma assíncrona para um locale específico.
pub async fn handle_rpc_async_value_for_locale(
    request: &Value,
    locale: Locale,
    runtime: Option<&RuntimeHttpClient>,
) -> Value {
    let embedded = McpServer::embedded_manifest_arc();
    let active_manifest_id = runtime
        .map(RuntimeHttpClient::active_manifest_id)
        .unwrap_or_else(|| embedded.manifest_id());
    handle_rpc_async_value_for_locale_with_manifest(request, locale, runtime, active_manifest_id)
        .await
}

/// Processa requisições JSON-RPC MCP já desserializadas de forma assíncrona para um locale específico,
/// confrontando `adapter_manifest_id` com `active_manifest_id` em modo fail-closed.
pub async fn handle_rpc_async_value_for_locale_with_manifest(
    request: &Value,
    locale: Locale,
    runtime: Option<&RuntimeHttpClient>,
    active_manifest_id: &str,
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
    if matches!(method, "roots/list" | "notifications/roots/list_changed") {
        let id = parsed.id.unwrap_or(Value::Null);
        return roots_method_deprecated_value(id, method);
    }
    if let Some(location) = detect_forbidden_roots_param(parsed.params.as_ref()) {
        let id = parsed.id.unwrap_or(Value::Null);
        return roots_param_forbidden_value(id, location);
    }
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
            } else if let Err(err) =
                validate_submit_work_p9_tau(&args, &raw_args, active_manifest_id)
            {
                (
                    json!({
                        "configured": runtime.is_some(),
                        "error_code": err.error_code(),
                        "policy_code": err.policy_code(),
                        "tau_status": "INCONCLUSIVO",
                        "epistemic_state": "INDETERMINADO",
                        "error": err.to_string(),
                        "message": err.to_string(),
                    }),
                    true,
                )
            } else {
                match runtime {
                    Some(client) => match client.submit_work_from_parsed(&args, &raw_args).await {
                        Ok(res) => (res, false),
                        Err(SubmitWorkDispatchError::MissingAgiProtocolEnvelope { detail }) => {
                            let message =
                                format!("FAIL_CLOSED [MISSING_AGI_PROTOCOL_ENVELOPE]: {detail}");
                            (
                                json!({
                                    "configured": true,
                                    "error_code": ERROR_CODE_USF_GUARDED_DISPATCH_DENIED,
                                    "policy_code": "USF_GUARDED_ENVELOPE_MISSING",
                                    "freeze_gate": arkhe_usf::contracts::USF_FREEZE_GATE_CODE,
                                    "error": message,
                                    "message": message,
                                }),
                                true,
                            )
                        }
                        Err(SubmitWorkDispatchError::GuardedDispatchDenied(err)) => (
                            json!({
                                "configured": true,
                                "error_code": err.error_code(),
                                "policy_code": err.policy_code(),
                                "freeze_gate": err.freeze_gate(),
                                "error": err.to_string(),
                                "message": err.to_string(),
                            }),
                            true,
                        ),
                        Err(SubmitWorkDispatchError::RuntimeRequestFailed(err)) => (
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
        CanonicalToolId::ArkheUsfStatus => {
            if let Err(err) = catalog.validate_tool_call(&params.name, params.arguments.as_ref()) {
                return catalog_validation_error_value(id, &err);
            }
            eval_usf_status_tool(params.arguments.as_ref())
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
    let request: Value =
        match arkhe_usf::aos_json_c14n_1::parse_aos_json_c14n_1_bytes(body.as_bytes(), false) {
            Ok(value) => value,
            Err(_) => return parse_error_value(locale).to_string(),
        };
    handle_rpc_async_value_for_locale(&request, locale, runtime)
        .await
        .to_string()
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};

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
        assert_eq!(tools.len(), 6);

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
                        assert!(
                            body.get("telemetry").is_none(),
                            "arkhe_submit_work não pode fabricar telemetria sintética sob disciplina τ: {body}"
                        );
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

        let guarded_fixture = crate::guarded_effect_adapter::tests::TestGuardedBrokerFixture::new();
        let client = RuntimeHttpClient::try_new(
            format!("http://{addr}"),
            Some("secret-runtime-token".to_string()),
        )
        .expect("cliente runtime loopback válido")
        .with_execution_broker(guarded_fixture.broker());

        let status_raw = handle_rpc_async(
            r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"arkhe_status"}}"#,
            Some(&client),
        )
        .await;
        assert!(status_raw.contains("arkhe-runtime"));
        assert!(status_raw.contains("\"isError\":false"));

        let work_bundle = guarded_fixture.make_bundle("rpc-bridge-work");
        let work_req = json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "arkhe_submit_work",
                "arguments": {
                    "prompt": "verify node posture",
                    "capability": "text_generation",
                    "requested_by": "operator-mcp",
                    "tau_epistemic_label": "HIPÓTESE",
                    "guarded_effect": work_bundle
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
            json!({"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "arkhe_submit_work", "arguments": {"prompt": "test work", "tau_epistemic_label": "HIPÓTESE"}}}),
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
            6,
            "esperadas exatamente 6 ferramentas únicas: {names:?}"
        );
        assert!(names.contains(&"arkhe_status"));
        assert!(names.contains(&"arkhe_runtime_health"));
        assert!(names.contains(&"arkhe_evidence_get"));
        assert!(names.contains(&"arkhe_submit_work"));
        assert!(names.contains(&"get_acal_snapshot"));
        assert!(names.contains(&"arkhe_usf_status"));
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

        let client = RuntimeHttpClient::try_new(
            format!("http://{addr}"),
            Some("acal-mcp-token".to_string()),
        )
        .expect("cliente runtime loopback válido");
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
            RuntimeHttpClient::try_new(format!("http://{addr}"), Some("wrong-token".to_string()))
                .expect("cliente runtime loopback válido");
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

        let forged_client = RuntimeHttpClient::try_new(format!("http://{forged_addr}"), None)
            .expect("cliente runtime loopback válido");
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

        let guarded_fixture = crate::guarded_effect_adapter::tests::TestGuardedBrokerFixture::new();
        let client = RuntimeHttpClient::from_delegated_hmac(
            format!("http://{addr}"),
            delegation_key,
            configured_actor,
        )
        .expect("cliente HMAC delegado deve ser inicializado")
        .with_execution_broker(guarded_fixture.broker());

        // 1) Formato `prompt` + `requested_by: "admin"` via chamada MCP `arkhe_submit_work`.
        let prompt_bundle = guarded_fixture.make_bundle("hmac-prompt");
        let prompt_req = json!({
            "jsonrpc": "2.0",
            "id": 201,
            "method": "tools/call",
            "params": {
                "name": "arkhe_submit_work",
                "arguments": {
                    "prompt": "inspecionar postura",
                    "capability": "text_generation",
                    "requested_by": "admin",
                    "tau_epistemic_label": "HIPÓTESE",
                    "guarded_effect": prompt_bundle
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
        let proposed_bundle = guarded_fixture.make_bundle("hmac-proposed");
        let proposed_res = client
            .submit_work_from_args(&json!({
                "tau_epistemic_label": "REPORTADO",
                "proposed_work": {
                    "intent": { "requested_by": "admin" }
                },
                "guarded_effect": proposed_bundle
            }))
            .await
            .expect("submissão via proposed_work deve suceder");
        assert_eq!(proposed_res["formal_verdict"], "OK");

        // 3) Formato direto com `intent.requested_by: "admin"` na raiz.
        let intent_bundle = guarded_fixture.make_bundle("hmac-intent");
        let intent_res = client
            .submit_work_from_args(&json!({
                "tau_epistemic_label": "DERIVADO",
                "intent": { "requested_by": "admin" },
                "guarded_effect": intent_bundle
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
        assert_eq!(resources.len(), 4);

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

        let client = RuntimeHttpClient::try_new(format!("http://{addr}"), None)
            .expect("cliente runtime loopback válido");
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

    #[tokio::test]
    async fn handle_rpc_sync_and_async_reject_duplicate_json_keys_fail_closed() {
        let duplicate_payload =
            r#"{"jsonrpc":"2.0","id":99,"method":"ping","method":"initialize"}"#;

        let sync_resp: Value = serde_json::from_str(&handle_rpc(duplicate_payload)).unwrap();
        assert_eq!(sync_resp["jsonrpc"], "2.0");
        assert!(sync_resp["id"].is_null());
        assert!(sync_resp.get("result").is_none());
        assert_eq!(sync_resp["error"]["code"], -32700);
        assert_eq!(sync_resp["error"]["data"]["error_code"], "MCP_PARSE_ERROR");

        let async_resp: Value =
            serde_json::from_str(&handle_rpc_async(duplicate_payload, None).await).unwrap();
        assert_eq!(async_resp["jsonrpc"], "2.0");
        assert!(async_resp["id"].is_null());
        assert!(async_resp.get("result").is_none());
        assert_eq!(async_resp["error"]["code"], -32700);
        assert_eq!(async_resp["error"]["data"]["error_code"], "MCP_PARSE_ERROR");
    }

    #[test]
    fn server_discover_2026_07_28_and_roots_fail_closed_guard() {
        let discover = handle_rpc_value(&json!({
            "jsonrpc": "2.0",
            "id": 401,
            "method": "server/discover"
        }));
        assert!(discover.get("error").is_none(), "{discover}");
        assert_eq!(
            discover["result"]["protocolVersion"],
            MCP_PROTOCOL_VERSION_2026_07_28
        );
        assert_eq!(
            discover["result"]["supportedProtocolVersions"],
            json!([
                MCP_PROTOCOL_VERSION_2026_07_28,
                MCP_PROTOCOL_VERSION_LATEST,
                MCP_PROTOCOL_VERSION_LEGACY
            ])
        );
        assert!(discover["result"]["capabilities"].get("tools").is_some());
        assert!(discover["result"]["capabilities"]
            .get("resources")
            .is_some());
        assert!(discover["result"]["capabilities"].get("roots").is_none());
        assert_eq!(
            discover["result"]["rootsTrustPolicy"]["deprecatedIn20260728"],
            true
        );
        assert_eq!(
            discover["result"]["rootsTrustPolicy"]["trustedAsSecurityBoundary"],
            false
        );
        assert_eq!(
            discover["result"]["rootsTrustPolicy"]["serverSideAllowlistRequired"],
            true
        );
        assert_eq!(
            discover["result"]["referenceImplEqualsProductionReady"],
            false
        );

        assert_eq!(
            negotiate_protocol_version(Some(MCP_PROTOCOL_VERSION_2026_07_28)),
            MCP_PROTOCOL_VERSION_2026_07_28
        );
        assert_eq!(
            negotiate_protocol_version(Some(MCP_PROTOCOL_VERSION_LATEST)),
            MCP_PROTOCOL_VERSION_LATEST
        );
        assert_eq!(
            negotiate_protocol_version(Some(MCP_PROTOCOL_VERSION_LEGACY)),
            MCP_PROTOCOL_VERSION_LEGACY
        );

        let roots_list = handle_rpc_value(&json!({
            "jsonrpc": "2.0",
            "id": 402,
            "method": "roots/list"
        }));
        assert_eq!(roots_list["error"]["code"], -32601);
        assert_eq!(
            roots_list["error"]["data"]["error_code"],
            MCP_ROOTS_DEPRECATED_ERROR_CODE
        );

        let init_roots = handle_rpc_value(&json!({
            "jsonrpc": "2.0",
            "id": 403,
            "method": "initialize",
            "params": {
                "protocolVersion": MCP_PROTOCOL_VERSION_2026_07_28,
                "capabilities": { "roots": { "listChanged": true } }
            }
        }));
        assert_eq!(init_roots["error"]["code"], -32602);
        assert_eq!(
            init_roots["error"]["data"]["error_code"],
            MCP_ROOTS_DEPRECATED_ERROR_CODE
        );
    }
}
