use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arkhe_federation_proto::ed25519_dalek::SigningKey;
use arkhe_federation_proto::{
    connect_mtls_channel, sign_host_telemetry_bundle, sign_work_intent, EvidenceQueryServiceClient,
    GetEvidenceRequest, MtlsMaterials, SignedHostTelemetryBundle, SubmitWorkRequest, WorkIntent,
    WorkSubmissionServiceClient, PROTOCOL_VERSION,
};
use arkhe_l10n::{t_for, Locale};
use arkhe_os_core::status::component_status;
use serde_json::{json, Value};

/// Timeout padrão aplicado às chamadas ao `arkhe-runtime`.
pub const DEFAULT_RUNTIME_TIMEOUT: Duration = Duration::from_secs(5);

/// Configuração mTLS gRPC canônica para o cliente MCP (`arkhe-ai-mcp`) falar com `arkhe-runtime`.
#[derive(Debug, Clone)]
pub struct RuntimeGrpcConfig {
    pub endpoint: String,
    pub server_domain: String,
    pub mtls: MtlsMaterials,
    pub signing_key: SigningKey,
    pub tenant_id: String,
    pub timeout: Duration,
}

impl RuntimeGrpcConfig {
    pub fn from_env() -> Option<Self> {
        let endpoint = std::env::var("ARKHE_RUNTIME_GRPC_ENDPOINT")
            .or_else(|_| std::env::var("ARKHE_RUNTIME_URL"))
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| v.starts_with("https://"))?;
        let ca_path = std::env::var("ARKHE_MTLS_CA_CERT").ok()?;
        let cert_path = std::env::var("ARKHE_MTLS_CERT").ok()?;
        let key_path = std::env::var("ARKHE_MTLS_KEY").ok()?;
        let signing_hex = std::env::var("ARKHE_SIGNING_KEY_HEX").ok()?;
        let ca_cert_pem = std::fs::read(&ca_path).ok()?;
        let cert_pem = std::fs::read(&cert_path).ok()?;
        let key_pem = std::fs::read(&key_path).ok()?;
        let key_bytes: [u8; 32] = hex::decode(signing_hex.trim()).ok()?.try_into().ok()?;
        let server_domain = std::env::var("ARKHE_RUNTIME_SERVER_DOMAIN")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "arkhe-runtime.local".to_string());
        let tenant_id = std::env::var("ARKHE_TENANT_ID")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "default".to_string());
        Some(Self {
            endpoint,
            server_domain,
            mtls: MtlsMaterials {
                ca_cert_pem,
                cert_pem,
                key_pem,
            },
            signing_key: SigningKey::from_bytes(&key_bytes),
            tenant_id,
            timeout: DEFAULT_RUNTIME_TIMEOUT,
        })
    }
}

/// Cliente assíncrono para consumir `arkhe-runtime` via malha mTLS gRPC (preferencial) ou HTTP legado.
#[derive(Debug, Clone)]
pub struct RuntimeHttpClient {
    base_url: String,
    bearer_token: Option<String>,
    client: reqwest::Client,
    grpc: Option<RuntimeGrpcConfig>,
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
            grpc: None,
        }
    }

    /// Constrói um cliente MCP configurado diretamente para a malha mTLS gRPC canônica.
    pub fn from_grpc(grpc: RuntimeGrpcConfig) -> Self {
        let mut this = Self::with_timeout(grpc.endpoint.clone(), None, grpc.timeout);
        this.grpc = Some(grpc);
        this
    }

    pub fn from_env() -> Option<Self> {
        if let Some(grpc) = RuntimeGrpcConfig::from_env() {
            return Some(Self::from_grpc(grpc));
        }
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

    /// Submete trabalho governado via malha mTLS gRPC (`WorkSubmissionService::SubmitWork`).
    pub async fn submit_work(&self, payload: &Value) -> Result<Value, String> {
        if let Some(grpc) = &self.grpc {
            return self.submit_work_grpc(grpc, payload).await;
        }
        if !legacy_http_allowed() {
            return Err(
                "FAIL_CLOSED: transporte mTLS gRPC não configurado (defina ARKHE_MTLS_CA_CERT, ARKHE_MTLS_CERT, ARKHE_MTLS_KEY e ARKHE_SIGNING_KEY_HEX)"
                    .to_string(),
            );
        }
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

    async fn submit_work_grpc(
        &self,
        grpc: &RuntimeGrpcConfig,
        payload: &Value,
    ) -> Result<Value, String> {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let requested_by = payload
            .pointer("/intent/requested_by")
            .and_then(Value::as_str)
            .unwrap_or("arkhe-ai-mcp")
            .to_string();
        let intent_type = payload
            .pointer("/intent/intent_type")
            .and_then(Value::as_str)
            .unwrap_or("DraftDocument")
            .to_string();
        let prompt = payload
            .pointer("/telemetry/external_goal")
            .and_then(Value::as_str)
            .unwrap_or("arkhe-ai-mcp-work")
            .to_string();
        let capability = payload
            .pointer("/telemetry/scenario_id")
            .and_then(Value::as_str)
            .unwrap_or("text_generation")
            .to_string();

        let target_digest = blake3::hash(format!("arkhe-mcp:target:{capability}:{prompt}").as_bytes())
            .as_bytes()
            .to_vec();
        let parameters_digest = blake3::hash(prompt.as_bytes()).as_bytes().to_vec();
        let request_identity = blake3::hash(
            format!("AKG:REQUEST:v1\0{requested_by}:{capability}:{now_secs}:{prompt}").as_bytes(),
        )
        .as_bytes()
        .to_vec();

        let mut intent = WorkIntent {
            protocol_version: PROTOCOL_VERSION.to_string(),
            requested_by,
            intent_type,
            target_digest,
            parameters_digest,
            context_refs: Vec::new(),
            request_identity,
            claimed_created_at: now_secs,
            prompt,
            canonical_digest: Vec::new(),
            signer_public_key: Vec::new(),
            signature: Vec::new(),
        };
        sign_work_intent(&mut intent, &grpc.signing_key);

        let mut telemetry = SignedHostTelemetryBundle {
            protocol_version: PROTOCOL_VERSION.to_string(),
            intent_digest: intent.canonical_digest.clone(),
            prev_safety_e6: 900_000,
            prev_utility_e6: 850_000,
            prev_capability_e6: 800_000,
            next_safety_e6: 920_000,
            next_utility_e6: 870_000,
            next_capability_e6: 820_000,
            issued_at: now_secs,
            payload_json: payload
                .get("telemetry")
                .map(|v| v.to_string())
                .unwrap_or_else(|| "{}".to_string()),
            canonical_digest: Vec::new(),
            signer_public_key: Vec::new(),
            signature: Vec::new(),
        };
        sign_host_telemetry_bundle(&mut telemetry, &grpc.signing_key);

        let channel = connect_mtls_channel(
            &grpc.endpoint,
            &grpc.server_domain,
            &grpc.mtls,
            grpc.timeout,
        )
        .await
        .map_err(|e| format!("FAIL_CLOSED: conexão mTLS gRPC falhou: {e}"))?;

        let mut client = WorkSubmissionServiceClient::new(channel);
        let resp = client
            .submit_work(SubmitWorkRequest {
                protocol_version: PROTOCOL_VERSION.to_string(),
                intent: Some(intent),
                telemetry_attestation: Some(telemetry),
                capability,
                tenant_id: grpc.tenant_id.clone(),
            })
            .await
            .map_err(|status| format!("gRPC SubmitWork falhou: {status}"))?
            .into_inner();

        let record_hash = resp
            .receipt
            .as_ref()
            .map(|r| hex::encode(&r.evidence_record_hash))
            .unwrap_or_default();
        let execution_receipt_digest = resp
            .receipt
            .as_ref()
            .map(|r| hex::encode(&r.canonical_digest))
            .unwrap_or_default();
        let formal_verdict = resp
            .verdict
            .as_ref()
            .map(|v| {
                if v.verdict_code == 0 {
                    "OK".to_string()
                } else {
                    format!("DENIED:{}", v.verdict_code)
                }
            })
            .unwrap_or_else(|| "OK".to_string());

        Ok(json!({
            "transport": "grpc-mtls",
            "protocol_version": resp.protocol_version,
            "record_hash": record_hash,
            "formal_verdict": formal_verdict,
            "execution_receipt_digest": execution_receipt_digest,
            "authenticated_actor": resp.authenticated_actor,
        }))
    }

    /// Consulta evidência no `arkhe-runtime` via malha mTLS gRPC (`EvidenceQueryService::GetEvidence`) ou HTTP legado.
    pub async fn get_evidence(&self, digest: &str) -> Result<Value, String> {
        let trimmed = digest.trim().to_ascii_lowercase();
        if !is_valid_hex64(&trimmed) {
            return Err(
                "digest inválido: esperado hash BLAKE3 hexadecimal de 64 caracteres".to_string(),
            );
        }
        if let Some(grpc) = &self.grpc {
            let digest_bytes = hex::decode(&trimmed)
                .map_err(|e| format!("digest hexadecimal inválido: {e}"))?;
            let channel = connect_mtls_channel(
                &grpc.endpoint,
                &grpc.server_domain,
                &grpc.mtls,
                grpc.timeout,
            )
            .await
            .map_err(|e| format!("FAIL_CLOSED: conexão mTLS gRPC falhou: {e}"))?;
            let mut client = EvidenceQueryServiceClient::new(channel);
            let resp = client
                .get_evidence(GetEvidenceRequest {
                    protocol_version: PROTOCOL_VERSION.to_string(),
                    tenant_id: grpc.tenant_id.clone(),
                    digest: digest_bytes,
                })
                .await
                .map_err(|status| format!("gRPC GetEvidence falhou: {status}"))?
                .into_inner();
            if !resp.found {
                return Ok(json!({
                    "configured": true,
                    "transport": "grpc-mtls",
                    "found": false,
                    "digest": trimmed,
                }));
            }
            let envelope = resp.envelope.map(|env| {
                json!({
                    "record_hash": hex::encode(&env.record_hash),
                    "kind": env.kind,
                    "tenant_id": env.tenant_id,
                    "causal_parents": env.causal_parents.iter().map(hex::encode).collect::<Vec<_>>(),
                })
            });
            return Ok(json!({
                "configured": true,
                "transport": "grpc-mtls",
                "found": true,
                "digest": trimmed,
                "envelope": envelope,
            }));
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

fn legacy_http_allowed() -> bool {
    cfg!(test)
        || std::env::var("ARKHE_ALLOW_LEGACY_HTTP")
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(false)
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
                "description": "Consulta somente leitura de evidência via malha mTLS gRPC (EvidenceQueryService::GetEvidence) no arkhe-runtime.",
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
                "description": "Submete trabalho governado assinado via malha mTLS gRPC (WorkSubmissionService::SubmitWork) no arkhe-runtime.",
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
                "description": "Consulta um envelope de evidência verificável via malha mTLS gRPC (EvidenceQueryService::GetEvidence) no arkhe-runtime.",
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

fn parse_error_response(locale: Locale) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": null,
        "error": {
            "code": -32700,
            "message": t_for(locale, "ai_mcp.error.parse_error"),
            "data": {"error_code": "MCP_PARSE_ERROR"}
        }
    })
    .to_string()
}

fn unknown_tool_response(id: Value, locale: Locale) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": -32602,
            "message": t_for(locale, "ai_mcp.error.unknown_tool"),
            "data": {"error_code": "MCP_UNKNOWN_TOOL"}
        }
    })
    .to_string()
}

fn method_not_found_response(id: Value, locale: Locale) -> String {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": -32601,
            "message": t_for(locale, "ai_mcp.error.method_not_found"),
            "data": {"error_code": "MCP_METHOD_NOT_FOUND"}
        }
    })
    .to_string()
}

fn tool_call_response(id: Value, payload: &Value, is_error: bool) -> String {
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

pub fn handle_rpc(body: &str) -> String {
    handle_rpc_for_locale(body, Locale::active())
}

pub fn handle_rpc_for_locale(body: &str, locale: Locale) -> String {
    let request: Value = match serde_json::from_str(body) {
        Ok(value) => value,
        Err(_) => return parse_error_response(locale),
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
                return unknown_tool_response(id, locale);
            }
            let components = component_status();
            let payload = json!({
                "service": "arkhe-ai-mcp",
                "components": components,
            });
            return tool_call_response(id, &payload, false);
        }
        "notifications/initialized" | "ping" => json!({}),
        _ => return method_not_found_response(id, locale),
    };
    json!({"jsonrpc": "2.0", "id": id, "result": result}).to_string()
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
            tool_call_response(id, &payload, false)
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
            tool_call_response(id, &payload, is_error)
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
            tool_call_response(id, &payload, is_error)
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
            tool_call_response(id, &payload, is_error)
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
}
