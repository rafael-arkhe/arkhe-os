//! Servidor MCP oficial do `arkhe-os-mcp` baseado no SDK `rmcp` (stdio + Streamable HTTP).

use std::sync::Arc;

use arkhe_os_core::status::component_status;
use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, ContentBlock, Implementation, ServerCapabilities, ServerConfig},
    tool, tool_router,
    transport::{
        io::stdio,
        streamable_http_server::{
            session::local::LocalSessionManager, StreamableHttpServerConfig, StreamableHttpService,
        },
    },
    ErrorData as McpError, ServiceExt,
};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio_util::sync::CancellationToken;

use crate::rpc::{handle_rpc_async, RuntimeHttpClient};

#[derive(Debug, Deserialize, JsonSchema)]
pub struct EvidenceDigestArgs {
    /// Digest BLAKE3 hexadecimal de 64 caracteres.
    pub digest: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SubmitWorkArgs {
    /// Prompt de entrada quando `proposed_work` não é fornecido diretamente.
    pub prompt: Option<String>,
    /// Capacidade solicitada (ex.: `text_generation`, `publish`, `simulate`).
    pub capability: Option<String>,
    /// Identificador do solicitante.
    pub requested_by: Option<String>,
    /// Objeto `ProposedWork` completo, quando já estruturado pelo chamador.
    pub proposed_work: Option<Value>,
}

/// Implementação `rmcp` do servidor MCP do Arkhe OS.
#[derive(Clone)]
pub struct ArkheOsMcpServer {
    runtime_client: Option<RuntimeHttpClient>,
}

impl Default for ArkheOsMcpServer {
    fn default() -> Self {
        Self::new(None)
    }
}

#[tool_router(server_handler)]
impl ArkheOsMcpServer {
    pub fn new(runtime_client: Option<RuntimeHttpClient>) -> Self {
        Self { runtime_client }
    }

    #[tool(
        name = "arkhe_status",
        description = "Retorna o estado operacional atual dos componentes do Arkhe OS."
    )]
    async fn arkhe_status(&self) -> Result<CallToolResult, McpError> {
        let payload = json!({
            "service": "arkhe-os-mcp",
            "components": component_status(),
        });
        Ok(CallToolResult::success(vec![ContentBlock::text(
            payload.to_string(),
        )]))
    }

    #[tool(
        name = "arkhe_runtime_health",
        description = "Consulta somente leitura em GET /health do arkhe-runtime para verificar o estado real do runtime."
    )]
    async fn arkhe_runtime_health(&self) -> Result<CallToolResult, McpError> {
        let payload = match &self.runtime_client {
            Some(client) => client.check_health().await,
            None => json!({
                "configured": false,
                "reachable": false,
                "message": "ARKHE_RUNTIME_URL não configurado",
            }),
        };
        Ok(CallToolResult::success(vec![ContentBlock::text(
            payload.to_string(),
        )]))
    }

    #[tool(
        name = "arkhe_evidence_get",
        description = "Consulta somente leitura em GET /v1/evidence/{digest} do arkhe-runtime para verificar um digest de evidência."
    )]
    async fn arkhe_evidence_get(
        &self,
        Parameters(args): Parameters<EvidenceDigestArgs>,
    ) -> Result<CallToolResult, McpError> {
        self.fetch_evidence(&args.digest).await
    }

    #[tool(
        name = "arkhe_get_evidence",
        description = "Consulta um envelope de evidência verificável em GET /v1/evidence/{digest} no arkhe-runtime."
    )]
    async fn arkhe_get_evidence(
        &self,
        Parameters(args): Parameters<EvidenceDigestArgs>,
    ) -> Result<CallToolResult, McpError> {
        self.fetch_evidence(&args.digest).await
    }

    #[tool(
        name = "arkhe_submit_work",
        description = "Submete trabalho governado (ProposedWork) para POST /v1/work no arkhe-runtime."
    )]
    async fn arkhe_submit_work(
        &self,
        Parameters(args): Parameters<SubmitWorkArgs>,
    ) -> Result<CallToolResult, McpError> {
        let mut rpc_args = serde_json::Map::new();
        if let Some(p) = args.prompt {
            rpc_args.insert("prompt".into(), Value::String(p));
        }
        if let Some(c) = args.capability {
            rpc_args.insert("capability".into(), Value::String(c));
        }
        if let Some(r) = args.requested_by {
            rpc_args.insert("requested_by".into(), Value::String(r));
        }
        if let Some(pw) = args.proposed_work {
            rpc_args.insert("proposed_work".into(), pw);
        }
        let req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "arkhe_submit_work",
                "arguments": Value::Object(rpc_args),
            }
        });
        let raw = handle_rpc_async(&req.to_string(), self.runtime_client.as_ref()).await;
        Ok(CallToolResult::success(vec![ContentBlock::text(raw)]))
    }

    async fn fetch_evidence(&self, digest: &str) -> Result<CallToolResult, McpError> {
        let Some(client) = &self.runtime_client else {
            return Ok(CallToolResult::error(vec![ContentBlock::text(
                json!({
                    "configured": false,
                    "error": "ARKHE_RUNTIME_URL não configurado"
                })
                .to_string(),
            )]));
        };
        match client.get_evidence(digest).await {
            Ok(value) => Ok(CallToolResult::success(vec![ContentBlock::text(
                value.to_string(),
            )])),
            Err(err) => Ok(CallToolResult::error(vec![ContentBlock::text(err)])),
        }
    }

    pub fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new(
                "arkhe-os-mcp",
                env!("CARGO_PKG_VERSION"),
            ))
            .with_instructions(
                "Servidor MCP oficial do Arkhe OS baseado em rmcp para inspeção de estado, evidências e submissão de trabalho governado.",
            )
    }
}

/// Constrói o serviço Axum Streamable HTTP do `rmcp` para `arkhe-os-mcp`.
pub fn streamable_http_service(
    runtime_client: Option<RuntimeHttpClient>,
) -> StreamableHttpService<ArkheOsMcpServer, LocalSessionManager> {
    let config = StreamableHttpServerConfig::default()
        .with_cancellation_token(CancellationToken::new());
    StreamableHttpService::new(
        move || Ok(ArkheOsMcpServer::new(runtime_client.clone())),
        Arc::new(LocalSessionManager::default()),
        config,
    )
}

/// Executa o servidor `arkhe-os-mcp` sobre transporte `rmcp` stdio.
pub async fn serve_rmcp_stdio(runtime_client: Option<RuntimeHttpClient>) -> Result<(), String> {
    let service = ArkheOsMcpServer::new(runtime_client)
        .serve(stdio())
        .await
        .map_err(|err| format!("falha ao inicializar servidor rmcp stdio: {err}"))?;
    service
        .waiting()
        .await
        .map_err(|err| format!("erro durante execução do servidor rmcp stdio: {err}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    #[tokio::test]
    async fn rmcp_stdio_handshake_and_tools_list_expose_canonical_os_tools() {
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let server_task = tokio::spawn(async move {
            let svc = ArkheOsMcpServer::default()
                .serve(server_io)
                .await
                .expect("serve rmcp duplex");
            let _ = svc.waiting().await;
        });

        let (read_half, mut write_half) = tokio::io::split(client_io);
        let mut lines = BufReader::new(read_half).lines();

        let init = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "arkhe-os-mcp-test", "version": "0.1.0"}
            }
        });
        write_half
            .write_all(format!("{init}\n").as_bytes())
            .await
            .unwrap();
        let init_line = lines.next_line().await.unwrap().expect("init response");
        let init_json: Value = serde_json::from_str(&init_line).unwrap();
        assert_eq!(init_json["id"], 1);
        assert!(init_json["result"]["capabilities"]["tools"].is_object());

        let initialized = serde_json::json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        });
        write_half
            .write_all(format!("{initialized}\n").as_bytes())
            .await
            .unwrap();

        let list = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {}
        });
        write_half
            .write_all(format!("{list}\n").as_bytes())
            .await
            .unwrap();
        let list_line = lines.next_line().await.unwrap().expect("tools/list");
        let list_json: Value = serde_json::from_str(&list_line).unwrap();
        let names: Vec<&str> = list_json["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .collect();
        for expected in [
            "arkhe_status",
            "arkhe_runtime_health",
            "arkhe_evidence_get",
            "arkhe_get_evidence",
            "arkhe_submit_work",
        ] {
            assert!(
                names.contains(&expected),
                "ferramenta rmcp ausente: {expected}; encontradas: {names:?}"
            );
        }

        drop(write_half);
        drop(lines);
        let _ = server_task.await;
    }
}
