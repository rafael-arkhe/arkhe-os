use arkhe_l10n::{t_for, Locale};
use arkhe_os_core::status::component_status;
use serde_json::{json, Value};
use std::time::Duration;

const DEFAULT_RUNTIME_TIMEOUT: Duration = Duration::from_secs(5);

/// Cliente HTTP somente leitura para consultar `/health` e `/v1/evidence/{digest}` no `arkhe-runtime`.
#[derive(Debug, Clone)]
pub struct RuntimeHttpClient {
    base_url: String,
    bearer_token: Option<String>,
    client: reqwest::Client,
}

impl RuntimeHttpClient {
    pub fn new(base_url: impl Into<String>, bearer_token: Option<String>) -> Self {
        let client = reqwest::Client::builder()
            .connect_timeout(DEFAULT_RUNTIME_TIMEOUT)
            .timeout(DEFAULT_RUNTIME_TIMEOUT)
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            bearer_token: bearer_token.filter(|t| !t.trim().is_empty()),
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

    /// Consulta `GET /health` no `arkhe-runtime`.
    pub async fn check_health(&self) -> Value {
        let url = format!("{}/health", self.base_url);
        let mut req = self.client.get(&url);
        if let Some(token) = &self.bearer_token {
            req = req.bearer_auth(token);
        }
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

    /// Consulta `GET /v1/evidence/{digest}` no `arkhe-runtime` em modo somente leitura.
    pub async fn get_evidence(&self, digest: &str) -> Result<Value, String> {
        let trimmed = digest.trim();
        if !is_valid_hex64(trimmed) {
            return Err(
                "digest inválido: esperado hash BLAKE3 hexadecimal de 64 caracteres".to_string(),
            );
        }
        let url = format!("{}/v1/evidence/{trimmed}", self.base_url);
        let mut req = self.client.get(&url);
        if let Some(token) = &self.bearer_token {
            req = req.bearer_auth(token);
        }
        let resp = req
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

fn tools_list_payload(locale: Locale) -> Value {
    let status_desc = t_for(locale, "ai_mcp.tool.arkhe_status.description");
    json!({
        "tools": [
            {
                "name": "arkhe_status",
                "description": status_desc,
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
            }
        ]
    })
}

pub fn handle_rpc(body: &str) -> String {
    handle_rpc_for_locale(body, Locale::active())
}

pub fn handle_rpc_for_locale(body: &str, locale: Locale) -> String {
    let request: Value = match serde_json::from_str(body) {
        Ok(value) => value,
        Err(_) => {
            return json!({
                "jsonrpc": "2.0",
                "id": null,
                "error": {"code": -32700, "message": t_for(locale, "ai_mcp.error.parse_error")}
            })
            .to_string();
        }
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
            match name {
                "arkhe_status" => json!({
                    "content": [{
                        "type": "text",
                        "text": serde_json::to_string(&component_status()).unwrap_or_default()
                    }],
                    "isError": false
                }),
                "arkhe_runtime_health" | "arkhe_evidence_get" => json!({
                    "content": [{
                        "type": "text",
                        "text": json!({
                            "configured": false,
                            "error": "ARKHE_RUNTIME_URL não configurado neste contexto síncrono"
                        }).to_string()
                    }],
                    "isError": true
                }),
                _ => {
                    return json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": {"code": -32602, "message": t_for(locale, "ai_mcp.error.unknown_tool")}
                    })
                    .to_string();
                }
            }
        }
        "notifications/initialized" | "ping" => json!({}),
        _ => {
            return json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {
                    "code": -32601,
                    "message": format!("MCP_METHOD_NOT_FOUND: {}", t_for(locale, "ai_mcp.error.method_not_found"))
                }
            })
            .to_string();
        }
    };
    json!({"jsonrpc": "2.0", "id": id, "result": result}).to_string()
}

/// Processa requisições JSON-RPC MCP de forma assíncrona, suportando consultas HTTP
/// somente leitura ao `arkhe-runtime` (`/health` e `/v1/evidence/{digest}`).
pub async fn handle_rpc_async(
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
            .to_string()
        }
        "arkhe_evidence_get" => {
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
            .to_string()
        }
        _ => handle_rpc_for_locale(body, locale),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

        let bad = r#"{"jsonrpc":"2.0","id":5,"method":"tools/execute"}"#;
        assert!(handle_rpc_for_locale(bad, Locale::PtBr).contains("Método não encontrado"));
        assert!(handle_rpc_for_locale(bad, Locale::EnUs).contains("Method not found"));
    }
}
