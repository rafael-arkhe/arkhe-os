use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arkhe_l10n::{t_for, Locale};
use arkhe_os_core::status::component_status;
use serde_json::{json, Value};

/// Timeout padrão aplicado às chamadas HTTP para o `arkhe-runtime`.
pub const DEFAULT_RUNTIME_TIMEOUT: Duration = Duration::from_secs(5);

/// Cliente HTTP assíncrono para consumir `/health`, `POST /v1/work` e `GET /v1/evidence/{digest}`
/// no `arkhe-runtime` com autenticação Bearer.
#[derive(Debug, Clone)]
pub struct RuntimeHttpClient {
    base_url: String,
    bearer_token: Option<String>,
    client: reqwest::Client,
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
        let client = reqwest::Client::builder()
            .connect_timeout(timeout)
            .timeout(timeout)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            bearer_token: bearer_token
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty()),
            client,
        }
    }

    pub fn from_env() -> Option<Self> {
        let base_url = std::env::var("ARKHE_RUNTIME_URL")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())?;
        let token = std::env::var("ARKHE_RUNTIME_TOKEN").ok();
        Some(Self::new(base_url, token))
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    fn attach_auth(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        if let Some(token) = &self.bearer_token {
            req.bearer_auth(token)
        } else {
            req
        }
    }

    /// Consulta `GET /health` no `arkhe-runtime`.
    pub async fn check_health(&self) -> Value {
        let url = format!("{}/health", self.base_url);
        let req = self.attach_auth(self.client.get(&url));
        match req.send().await {
            Ok(resp) => {
                let status = resp.status().as_u16();
                let ok = resp.status().is_success();
                let body_text = resp.text().await.unwrap_or_default();
                let body =
                    serde_json::from_str::<Value>(&body_text).unwrap_or(Value::String(body_text));
                json!({
                    "configured": true,
                    "reachable": ok,
                    "endpoint": url,
                    "http_status": status,
                    "body": body,
                })
            }
            Err(err) => json!({
                "configured": true,
                "reachable": false,
                "endpoint": url,
                "error": err.to_string(),
            }),
        }
    }

    /// Submete trabalho governado (`ProposedWork`) para `POST /v1/work` no `arkhe-runtime`.
    pub async fn submit_work(&self, payload: &Value) -> Result<Value, String> {
        let url = format!("{}/v1/work", self.base_url);
        let resp = self
            .attach_auth(self.client.post(&url).json(payload))
            .send()
            .await
            .map_err(|e| format!("POST /v1/work falhou: {e}"))?;
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            return Err(format!(
                "POST /v1/work retornou HTTP {}: {body}",
                status.as_u16()
            ));
        }
        serde_json::from_str::<Value>(&body)
            .map_err(|e| format!("resposta JSON inválida de POST /v1/work: {e}"))
    }

    /// Consulta `GET /v1/evidence/{digest}` no `arkhe-runtime` em modo somente leitura.
    pub async fn get_evidence(&self, digest: &str) -> Result<Value, String> {
        let trimmed = digest.trim().to_ascii_lowercase();
        if !is_valid_hex64(&trimmed) {
            return Err(
                "digest inválido: esperado hash BLAKE3 hexadecimal de 64 caracteres".to_string(),
            );
        }
        let url = format!("{}/v1/evidence/{trimmed}", self.base_url);
        let resp = self
            .attach_auth(self.client.get(&url))
            .send()
            .await
            .map_err(|err| format!("falha ao consultar arkhe-runtime em {url}: {err}"))?;
        let status = resp.status();
        if status.as_u16() == 404 {
            return Ok(json!({
                "configured": true,
                "found": false,
                "digest": trimmed,
                "http_status": 404,
            }));
        }
        if !status.is_success() {
            let detail = resp.text().await.unwrap_or_default();
            return Err(format!(
                "arkhe-runtime retornou HTTP {} para /v1/evidence/{trimmed}: {detail}",
                status.as_u16()
            ));
        }
        let envelope: Value = resp
            .json()
            .await
            .map_err(|err| format!("resposta JSON inválida do arkhe-runtime: {err}"))?;
        Ok(json!({
            "configured": true,
            "found": true,
            "digest": trimmed,
            "http_status": status.as_u16(),
            "envelope": envelope,
        }))
    }
}

fn is_valid_hex64(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn map_capability_to_intent_type(capability: &str) -> &'static str {
    match capability.trim().to_ascii_lowercase().as_str() {
        "publish" => "Publish",
        "simulate" => "Simulate",
        "query" | "query_knowledge_base" | "search" => "QueryKnowledgeBase",
        "triage" | "triage_report" => "TriageReport",
        "release" | "release_software" => "ReleaseSoftware",
        "implement" | "code_generation" => "Implement",
        _ => "DraftDocument",
    }
}

fn build_proposed_work_from_args(args: &Value) -> Result<Value, String> {
    if let Some(proposed) = args.get("proposed_work") {
        if proposed.is_object() {
            return Ok(proposed.clone());
        }
    }
    if args.get("intent").is_some() {
        return Ok(args.clone());
    }
    let prompt = args
        .get("prompt")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "parâmetro obrigatório ausente: `prompt` ou `proposed_work`".to_string())?;
    let capability = args
        .get("capability")
        .and_then(Value::as_str)
        .unwrap_or("text_generation");
    let requested_by = args
        .get("requested_by")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("arkhe-ai-mcp");
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let target =
        *blake3::hash(format!("arkhe-mcp:target:{capability}:{prompt}").as_bytes()).as_bytes();
    let parameters_digest = *blake3::hash(prompt.as_bytes()).as_bytes();
    let request_identity = *blake3::hash(
        format!("AKG:REQUEST:v1\0{requested_by}:{capability}:{now_secs}:{prompt}").as_bytes(),
    )
    .as_bytes();

    Ok(json!({
        "intent": {
            "requested_by": requested_by,
            "intent_type": map_capability_to_intent_type(capability),
            "target": target.to_vec(),
            "parameters_digest": parameters_digest.to_vec(),
            "context_refs": [],
            "request_identity": request_identity.to_vec(),
            "claimed_created_at": now_secs,
        },
        "telemetry": {
            "cpu_usage": 25.0,
            "network_latency": 15.0,
            "active_connections": 1.0,
            "memory_usage": 30.0,
            "external_goal": prompt,
            "scenario_id": capability,
            "scenario_metadata": {
                "source": "arkhe-ai-mcp",
                "capability": capability,
            }
        }
    }))
}

fn tools_list_payload(locale: Locale) -> Value {
    json!({
        "tools": [
            {
                "name": "arkhe_status",
                "description": t_for(locale, "ai_mcp.tool.arkhe_status.description"),
                "inputSchema": {"type": "object", "properties": {}}
            },
            {
                "name": "arkhe_runtime_health",
                "description": "Consulta somente leitura em GET /health do arkhe-runtime para verificar o estado real do runtime.",
                "inputSchema": {"type": "object", "properties": {}}
            },
            {
                "name": "arkhe_evidence_get",
                "description": "Consulta somente leitura em GET /v1/evidence/{digest} do arkhe-runtime para verificar um digest de evidência.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "digest": {
                            "type": "string",
                            "description": "Digest BLAKE3 hexadecimal de 64 caracteres."
                        }
                    },
                    "required": ["digest"]
                }
            },
            {
                "name": "arkhe_submit_work",
                "description": "Submete trabalho governado (ProposedWork) para POST /v1/work no arkhe-runtime.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "prompt": {"type": "string"},
                        "capability": {"type": "string"},
                        "requested_by": {"type": "string"},
                        "proposed_work": {"type": "object"}
                    }
                }
            },
            {
                "name": "arkhe_get_evidence",
                "description": "Consulta um envelope de evidência verificável em GET /v1/evidence/{digest} no arkhe-runtime.",
                "inputSchema": {
                    "type": "object",
                    "required": ["digest"],
                    "properties": {
                        "digest": {"type": "string"}
                    }
                }
            }
        ]
    })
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

/// Processa uma requisição JSON-RPC MCP já desserializada no locale ativo.
pub fn handle_rpc_value(request: &Value) -> Value {
    handle_rpc_value_for_locale(request, Locale::active())
}

/// Processa uma requisição JSON-RPC MCP já desserializada para um locale específico.
pub fn handle_rpc_value_for_locale(request: &Value, locale: Locale) -> Value {
    let raw = handle_rpc_for_locale(&request.to_string(), locale);
    serde_json::from_str(&raw).unwrap_or_else(|_| parse_error_value(locale))
}

pub fn handle_rpc(body: &str) -> String {
    handle_rpc_for_locale(body, Locale::active())
}

pub fn handle_rpc_for_locale(body: &str, locale: Locale) -> String {
    let request: Value = match serde_json::from_str(body) {
        Ok(value) => value,
        Err(_) => return parse_error_value(locale).to_string(),
    };
    let id = request.get("id").cloned().unwrap_or(Value::Null);
    let method = request.get("method").and_then(Value::as_str).unwrap_or("");
    let result = match method {
        "initialize" => json!({
            "protocolVersion": "2024-11-05",
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "arkhe-os", "version": env!("CARGO_PKG_VERSION")}
        }),
        "tools/list" => tools_list_payload(locale),
        "tools/call" => {
            let name = request
                .pointer("/params/name")
                .and_then(Value::as_str)
                .unwrap_or("");
            if name != "arkhe_status" {
                return unknown_tool_value(id, locale).to_string();
            }
            let components = component_status();
            let payload = json!({
                "service": "arkhe-ai-mcp",
                "components": components,
            });
            return tool_call_value(id, &payload, false).to_string();
        }
        "notifications/initialized" | "ping" => json!({}),
        _ => return method_not_found_value(id, locale).to_string(),
    };
    json!({"jsonrpc": "2.0", "id": id, "result": result}).to_string()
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
    let raw = handle_rpc_async_for_locale(&request.to_string(), locale, runtime).await;
    serde_json::from_str(&raw).unwrap_or_else(|_| parse_error_value(locale))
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
        Err(_) => return handle_rpc_for_locale(body, locale),
    };
    let method = request.get("method").and_then(Value::as_str).unwrap_or("");
    if method != "tools/call" {
        return handle_rpc_for_locale(body, locale);
    }
    let id = request.get("id").cloned().unwrap_or(Value::Null);
    let name = request
        .pointer("/params/name")
        .and_then(Value::as_str)
        .unwrap_or("");
    match name {
        "arkhe_status" => {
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
            tool_call_value(id, &payload, false).to_string()
        }
        "arkhe_runtime_health" => {
            let (payload, is_error) = match runtime {
                Some(client) => {
                    let res = client.check_health().await;
                    let ok = res
                        .get("reachable")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    (res, !ok)
                }
                None => (
                    json!({
                        "configured": false,
                        "reachable": false,
                        "error": "ARKHE_RUNTIME_URL não configurado"
                    }),
                    true,
                ),
            };
            tool_call_value(id, &payload, is_error).to_string()
        }
        "arkhe_evidence_get" | "arkhe_get_evidence" => {
            let digest = request
                .pointer("/params/arguments/digest")
                .and_then(Value::as_str)
                .unwrap_or("");
            let (payload, is_error) = match runtime {
                Some(client) => match client.get_evidence(digest).await {
                    Ok(res) => (res, false),
                    Err(err) => (json!({"configured": true, "error": err}), true),
                },
                None => (
                    json!({
                        "configured": false,
                        "found": false,
                        "digest": digest,
                        "error": "ARKHE_RUNTIME_URL não configurado"
                    }),
                    true,
                ),
            };
            tool_call_value(id, &payload, is_error).to_string()
        }
        "arkhe_submit_work" => {
            let args = request
                .pointer("/params/arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let (payload, is_error) = match runtime {
                Some(client) => match build_proposed_work_from_args(&args) {
                    Ok(work_payload) => match client.submit_work(&work_payload).await {
                        Ok(res) => (res, false),
                        Err(err) => (json!({"configured": true, "error": err}), true),
                    },
                    Err(err) => (json!({"configured": true, "error": err}), true),
                },
                None => (
                    json!({
                        "configured": false,
                        "error": "ARKHE_RUNTIME_URL não configurado"
                    }),
                    true,
                ),
            };
            tool_call_value(id, &payload, is_error).to_string()
        }
        _ => handle_rpc_for_locale(body, locale),
    }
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
        assert!(pt.contains("arkhe_get_evidence"));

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
                "name": "arkhe_get_evidence",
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
            json!({"jsonrpc": "2.0", "id": 3, "method": "ping"}),
            json!({"jsonrpc": "2.0", "id": 4, "method": "notifications/initialized"}),
            json!({"jsonrpc": "2.0", "id": 5, "method": "tools/execute"}),
            json!({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "arkhe_status"}}),
            json!({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": "arkhe_runtime_health"}}),
            json!({"jsonrpc": "2.0", "id": 8, "method": "tools/call", "params": {"name": "arkhe_evidence_get", "arguments": {"digest": valid_digest}}}),
            json!({"jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": {"name": "arkhe_get_evidence", "arguments": {"digest": valid_digest}}}),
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
}
