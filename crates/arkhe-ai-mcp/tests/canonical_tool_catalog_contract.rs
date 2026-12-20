use arkhe_ai_mcp::catalog::{
    CanonicalMcpToolCatalog, CatalogValidationError, ToolAnnotations, ToolDefinition,
};
use arkhe_ai_mcp::rpc::{handle_rpc_async_value, handle_rpc_value};
use serde_json::{json, Value};

#[tokio::test]
async fn rejects_unregistered_or_drifted_mcp_tool_schema() {
    let catalog = CanonicalMcpToolCatalog::canonical();

    // 1. `tools/list` emitido pelo servidor RPC deve satisfazer 100% do catálogo canônico.
    let list_resp = handle_rpc_value(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/list"
    }));
    let listed_tools: Vec<ToolDefinition> =
        serde_json::from_value(list_resp["result"]["tools"].clone())
            .expect("tools/list deve retornar definições válidas de ToolDefinition");
    assert!(
        catalog.validate_tools_list(&listed_tools).is_ok(),
        "tools/list retornado por rpc.rs divergiu do catálogo canônico: {listed_tools:?}"
    );
    assert_eq!(listed_tools.len(), catalog.entries().len());

    // 2. `tools/call` (sync e async) deve falhar fechado para ferramentas não registradas.
    let unregistered_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "shadow_unregistered_tool",
            "arguments": {}
        }
    });
    let sync_unregistered = handle_rpc_value(&unregistered_req);
    assert_eq!(sync_unregistered["error"]["code"], -32602);
    assert_eq!(
        sync_unregistered["error"]["data"]["error_code"],
        "MCP_UNKNOWN_TOOL"
    );

    let async_unregistered = handle_rpc_async_value(&unregistered_req, None).await;
    assert_eq!(async_unregistered["error"]["code"], -32602);
    assert_eq!(
        async_unregistered["error"]["data"]["error_code"],
        "MCP_UNKNOWN_TOOL"
    );

    // 3. `tools/call` deve rejeitar fail-closed argumentos que violem o `inputSchema` canônico
    //    (campo obrigatório ausente, tipo incorreto ou propriedade extra proibida).
    let missing_required_digest = handle_rpc_async_value(
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "arkhe_evidence_get",
                "arguments": {}
            }
        }),
        None,
    )
    .await;
    assert_eq!(missing_required_digest["error"]["code"], -32602);
    assert_eq!(
        missing_required_digest["error"]["data"]["error_code"],
        "MCP_INVALID_TOOL_ARGUMENTS",
        "arkhe_evidence_get sem campo obrigatório `digest` deve falhar na validação canônica: {missing_required_digest}"
    );

    let wrong_digest_type = handle_rpc_async_value(
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "arkhe_evidence_get",
                "arguments": { "digest": 12345 }
            }
        }),
        None,
    )
    .await;
    assert_eq!(wrong_digest_type["error"]["code"], -32602);
    assert_eq!(
        wrong_digest_type["error"]["data"]["error_code"],
        "MCP_INVALID_PARAMS"
    );
    assert!(matches!(
        catalog.validate_tool_call("arkhe_evidence_get", Some(&json!({ "digest": 12345 }))),
        Err(CatalogValidationError::InvalidToolArguments { ref name, .. })
            if name == "arkhe_evidence_get"
    ));

    let unexpected_acal_arg = handle_rpc_async_value(
        &json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "get_acal_snapshot",
                "arguments": { "forged_override": true }
            }
        }),
        None,
    )
    .await;
    assert_eq!(unexpected_acal_arg["error"]["code"], -32602);
    assert_eq!(
        unexpected_acal_arg["error"]["data"]["error_code"],
        "MCP_INVALID_PARAMS",
        "get_acal_snapshot com additionalProperties: false deve rejeitar argumentos extras: {unexpected_acal_arg}"
    );
    assert!(matches!(
        catalog.validate_tool_call("get_acal_snapshot", Some(&json!({ "forged_override": true }))),
        Err(CatalogValidationError::InvalidToolArguments { ref name, .. })
            if name == "get_acal_snapshot"
    ));

    // 4. Validação do catálogo detecta ferramenta não registrada injetada em `tools/list`.
    let mut with_unregistered = listed_tools.clone();
    with_unregistered.push(ToolDefinition {
        name: "arkhe_get_evidence".to_string(),
        description: "Alias legado não registrado".to_string(),
        input_schema: json!({"type": "object", "properties": {}}),
        annotations: ToolAnnotations::read_only(),
    });
    assert!(matches!(
        catalog.validate_tools_list(&with_unregistered),
        Err(CatalogValidationError::UnregisteredTool { ref name }) if name == "arkhe_get_evidence"
    ));

    // 5. Validação do catálogo detecta colisão de nomes duplicados em `tools/list`.
    let mut with_collision = listed_tools.clone();
    with_collision.push(listed_tools[0].clone());
    assert!(matches!(
        catalog.validate_tools_list(&with_collision),
        Err(CatalogValidationError::DuplicateToolName { ref name }) if name == "arkhe_status"
    ));

    // 6. Validação do catálogo detecta deriva de `inputSchema`.
    let mut drifted_schema = listed_tools.clone();
    let evidence_tool = drifted_schema
        .iter_mut()
        .find(|t| t.name == "arkhe_evidence_get")
        .expect("arkhe_evidence_get deve existir");
    evidence_tool.input_schema = json!({
        "type": "object",
        "properties": {
            "digest": { "type": "string" }
        }
    });
    assert!(matches!(
        catalog.validate_tools_list(&drifted_schema),
        Err(CatalogValidationError::SchemaDrift { ref name, .. }) if name == "arkhe_evidence_get"
    ));

    // 7. Validação do catálogo detecta deriva de `ToolAnnotations`.
    let mut drifted_annotations = listed_tools.clone();
    let submit_tool = drifted_annotations
        .iter_mut()
        .find(|t| t.name == "arkhe_submit_work")
        .expect("arkhe_submit_work deve existir");
    submit_tool.annotations = ToolAnnotations::read_only();
    assert!(matches!(
        catalog.validate_tools_list(&drifted_annotations),
        Err(CatalogValidationError::AnnotationDrift { ref name, .. }) if name == "arkhe_submit_work"
    ));

    // 8. Validação do catálogo detecta deriva de schema de erro (`error_code` não permitido).
    let drifted_error_payload: Value = json!({
        "configured": false,
        "error_code": "UNDECLARED_ERROR_DRIFT",
        "error": "erro fora do manifesto canônico"
    });
    assert!(matches!(
        catalog.validate_tool_error_payload("get_acal_snapshot", &drifted_error_payload),
        Err(CatalogValidationError::ErrorSchemaDrift { ref name, ref error_code })
            if name == "get_acal_snapshot" && error_code == "UNDECLARED_ERROR_DRIFT"
    ));
}
