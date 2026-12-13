use arkhe_ai_mcp::http::{build_router, McpProbeState};

#[tokio::main]
async fn main() {
    let probe_state = McpProbeState::new(true);
    let app = build_router(probe_state);
    let listener = tokio::net::TcpListener::bind("0.0.0.0:8081").await.unwrap();
    println!("arkhe-mcp running on port 8081");
    axum::serve(listener, app).await.unwrap();
}
