pub use crate::session::{
    InMemorySessionStore, McpSession, McpSessionStore, SessionConfig, SessionStoreError,
    MCP_SESSION_ID_HEADER,
};
pub use crate::stdio::{McpStdioTransport, StdioTransport};

pub struct McpServer;

impl McpServer {
    pub fn start() {
        tracing::info!(
            service = "arkhe-ai-mcp",
            "Arkhe MCP Server aceita JSON-RPC via Streamable HTTP (/mcp) e --stdio"
        );
    }
}
