//! Teste de contrato federado MCP para `arkhe-ai-mcp` (binário `arkhe-os-mcp`).

use arkhe_ai_mcp::rpc::handle_rpc;
use serde_json::Value;
use std::collections::BTreeSet;

#[test]
fn tools_list_cumpre_catalogo_federado_mcp() {
    let raw = handle_rpc(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#);
    let parsed: Value = serde_json::from_str(&raw).expect("JSON-RPC válido");
    let tools = parsed["result"]["tools"]
        .as_array()
        .expect("result.tools deve ser uma lista");

    let names: BTreeSet<String> = tools
        .iter()
        .filter_map(|t| t["name"].as_str().map(str::to_string))
        .collect();

    let expected: BTreeSet<String> = [
        "arkhe_status",
        "arkhe_runtime_health",
        "arkhe_evidence_get",
        "arkhe_submit_work",
        "arkhe_get_evidence",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();

    assert_eq!(
        names, expected,
        "tools/list de arkhe-os-mcp divergiu do contrato federado MCP"
    );

    for tool in tools {
        let schema = &tool["inputSchema"];
        assert_eq!(
            schema["type"].as_str(),
            Some("object"),
            "cada ferramenta MCP deve expor inputSchema do tipo object"
        );
    }
}
