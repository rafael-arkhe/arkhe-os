pub struct McpServer;

impl McpServer {
    pub fn start() {
        tracing::info!(
            service = "arkhe-ai-mcp",
            "Arkhe MCP Server accepts JSON-RPC on POST /mcp"
        );
    }
}
