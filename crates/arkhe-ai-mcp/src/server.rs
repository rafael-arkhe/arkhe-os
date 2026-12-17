use std::future::Future;
use std::io;
use std::pin::Pin;

use crate::rpc::RuntimeHttpClient;

/// Nome canônico do cabeçalho HTTP de sessão Streamable HTTP da especificação MCP 2025-03-26.
pub const MCP_SESSION_ID_HEADER: &str = "Mcp-Session-Id";

/// Metadados de uma sessão MCP ativa negociada via `POST /mcp` (`initialize`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpSession {
    pub id: String,
    pub protocol_version: String,
    pub created_at_epoch_secs: u64,
}

/// Contrato de armazenamento de sessões Streamable HTTP do servidor MCP.
pub trait McpSessionStore: Send + Sync {
    /// Cria e registra uma nova sessão para a versão de protocolo negociada.
    fn create_session(&self, protocol_version: String) -> McpSession;

    /// Recupera uma sessão ativa pelo seu `Mcp-Session-Id`.
    fn get_session(&self, session_id: &str) -> Option<McpSession>;

    /// Remove uma sessão ativa e retorna `true` se ela existia.
    fn delete_session(&self, session_id: &str) -> bool;

    /// Verifica se o `Mcp-Session-Id` informado corresponde a uma sessão ativa.
    fn session_exists(&self, session_id: &str) -> bool {
        self.get_session(session_id).is_some()
    }
}

/// Contrato de transporte JSON-RPC 2.0 delimitado por quebra de linha sobre `stdio`.
pub trait McpStdioTransport: Send + Sync {
    fn run<'a>(
        &'a self,
        runtime: Option<&'a RuntimeHttpClient>,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + 'a>>;
}

pub struct McpServer;

impl McpServer {
    pub fn start() {
        tracing::info!(
            service = "arkhe-ai-mcp",
            "Arkhe MCP Server aceita JSON-RPC via Streamable HTTP (/mcp) e --stdio"
        );
    }
}
