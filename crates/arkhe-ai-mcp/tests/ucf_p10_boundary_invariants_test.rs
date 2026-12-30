//! Harness executável de consumidor na fronteira P10 (`arkhe-ai-mcp`) para
//! invariantes `UCF-I01..I20` / `UCF-AI-I01..I18` e trava `IMPLEMENTATION_NOT_AUTHORIZED`.
//!
//! Reutiliza `CanonicalMcpToolCatalog`, `handle_rpc_value`, `handle_rpc_async_value`,
//! `RuntimeHttpClient` e `build_router` sem duplicar servidor RPC.

use std::path::PathBuf;

use arkhe_ai_mcp::catalog::{
    CanonicalMcpToolCatalog, CatalogValidationError, ToolAnnotations, ToolDefinition,
};
use arkhe_ai_mcp::http::{build_router, McpProbeState};
use arkhe_ai_mcp::rpc::{
    handle_rpc_async, handle_rpc_async_value, handle_rpc_value, RuntimeHttpClient,
};
use arkhe_usf::canonical::parse_strict_json_value;
use arkhe_usf::{AOS_EPISTEMIC_IMPLEMENTATION, USF_FREEZE_GATE_CODE};
use axum::{
    body::Body,
    http::{header, Request, StatusCode},
    routing::post,
    Json, Router,
};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tokio::net::TcpListener;
use tower::ServiceExt;

fn load_ucf_conformance_matrix() -> Value {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let matrix_path = manifest_dir
        .join("../..")
        .join("docs/contracts/AOS-UCF-CONFORMANCE-MATRIX-v0.1.json");
    let raw = std::fs::read_to_string(&matrix_path).unwrap_or_else(|err| {
        panic!(
            "matriz normativa obrigatória ausente em {}: {err}",
            matrix_path.display()
        )
    });
    parse_strict_json_value(&raw)
        .expect("AOS-UCF-CONFORMANCE-MATRIX-v0.1.json deve obedecer JSON estrito F0.1")
}

/// Guardrail 1 (teste consumidor que falha se a guarda P10 ou a matriz forem removidas):
///
/// Valida na fronteira P10 (`arkhe-ai-mcp`) que:
/// 1. Identidade de protocolo MCP nunca é promovida implicitamente para autoridade Arkhe
///    (`ProtocolIdentity != ArkheAuthority`, `UCF-I01`, `UCF-AI-I02..I04`).
/// 2. `ACK` de transporte (HTTP/JSON-RPC) nunca equivale a efeito `COMPLETED`
///    (`ACK != COMPLETED`, `UCF-I02`, `UCF-AI-I07`, `UCF-AI-I15`).
/// 3. A trava `IMPLEMENTATION_NOT_AUTHORIZED` para novos adaptadores UCF até `S0–S9`
///    permanece íntegra em `CanonicalMcpToolCatalog`, `tools/list`, `tools/call` e na matriz.
#[tokio::test]
async fn mcp_protocol_identity_cannot_bypass_aos_auth_and_ack_is_not_completed() {
    // 0. Vínculo normativo com docs/contracts/AOS-UCF-CONFORMANCE-MATRIX-v0.1.json
    let matrix = load_ucf_conformance_matrix();
    assert_eq!(matrix["contract_id"], "AOS-UCF-CONFORMANCE-MATRIX-v0.1");
    assert_eq!(
        matrix["epistemic_discipline"]["implementation"],
        AOS_EPISTEMIC_IMPLEMENTATION
    );
    assert_eq!(
        matrix["epistemic_discipline"]["implementation_lock"],
        "IMPLEMENTATION_NOT_AUTHORIZED"
    );
    assert_eq!(
        matrix["epistemic_discipline"]["freeze"],
        USF_FREEZE_GATE_CODE
    );
    assert_eq!(
        matrix["epistemic_discipline"]["freeze_lock"],
        "FREEZE_NOT_AUTHORIZED"
    );
    let required_stages: Vec<&str> = matrix["epistemic_discipline"]
        ["required_stages_before_adapter_implementation"]
        .as_array()
        .expect("required_stages_before_adapter_implementation deve ser array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(
        required_stages,
        vec!["S0", "S1", "S2", "S3", "S4", "S5", "S6", "S7", "S8", "S9"]
    );

    // -------------------------------------------------------------------------
    // 1. ProtocolIdentity != ArkheAuthority (UCF-I01, UCF-AI-I02..I04)
    // -------------------------------------------------------------------------

    // 1a. Transporte HTTP /mcp sem ARKHE_MCP_TOKEN falha fechado (503 MCP_AUTH_UNCONFIGURED).
    let unconfigured_app = build_router(McpProbeState::new(true));
    let req_no_token = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "arkhe_submit_work",
                    "arguments": {
                        "prompt": "executar ação privilegiada sem AOS-AUTH-001",
                        "requested_by": "mcp:root-admin"
                    }
                }
            })
            .to_string(),
        ))
        .expect("requisição HTTP válida");
    let resp_no_token = unconfigured_app
        .oneshot(req_no_token)
        .await
        .expect("resposta HTTP");
    assert_eq!(resp_no_token.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body_no_token = resp_no_token
        .into_body()
        .collect()
        .await
        .expect("corpo HTTP")
        .to_bytes();
    let payload_no_token: Value = serde_json::from_slice(&body_no_token).expect("JSON válido");
    assert_eq!(payload_no_token["error_code"], "MCP_AUTH_UNCONFIGURED");

    // 1b. Transporte HTTP /mcp com token configurado rejeita Bearer inválido (401 AUTH_REQUIRED).
    let secured_state = McpProbeState::new(true)
        .with_mcp_token("arkhe-p10-test-bearer-token-32bytes-minimum")
        .expect("token MCP válido");
    let secured_app = build_router(secured_state);
    let req_bad_bearer = Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, "Bearer mcp-forged-identity-token")
        .body(Body::from(
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": { "name": "arkhe_status", "arguments": {} }
            })
            .to_string(),
        ))
        .expect("requisição HTTP válida");
    let resp_bad_bearer = secured_app
        .oneshot(req_bad_bearer)
        .await
        .expect("resposta HTTP");
    assert_eq!(resp_bad_bearer.status(), StatusCode::UNAUTHORIZED);
    let body_bad_bearer = resp_bad_bearer
        .into_body()
        .collect()
        .await
        .expect("corpo HTTP")
        .to_bytes();
    let payload_bad_bearer: Value = serde_json::from_slice(&body_bad_bearer).expect("JSON válido");
    assert_eq!(payload_bad_bearer["error_code"], "AUTH_REQUIRED");

    // 1c. Tentativa de injetar campos de escalação de autoridade em `tools/call` falha fechado
    //     por `additionalProperties: false` no catálogo canônico e `deny_unknown_fields`.
    for forged_field in [
        "aos_auth_token",
        "authority_grant",
        "protocol_authority",
        "bypass_aos_auth",
    ] {
        let escalation_req = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "arkhe_submit_work",
                "arguments": {
                    "prompt": "tentar elevar identidade MCP para autoridade Arkhe",
                    "requested_by": "mcp:superadmin",
                    forged_field: "forged-grant"
                }
            }
        });
        let escalation_resp = handle_rpc_async_value(&escalation_req, None).await;
        assert_eq!(
            escalation_resp["error"]["code"], -32602,
            "campo de escalação `{forged_field}` deve ser rejeitado com -32602: {escalation_resp}"
        );
        assert_eq!(
            escalation_resp["error"]["data"]["error_code"],
            "MCP_INVALID_PARAMS"
        );
    }

    // 1d. Mesmo com runtime acessível, identidade MCP (`requested_by`) sem autorização
    //     `AOS-AUTH-001` no runtime (HTTP 401 REJECTED_UNAUTHORIZED) falha fechado e nunca
    //     promove identidade de protocolo para autoridade Arkhe.
    let auth_denying_runtime = Router::new().route(
        "/v1/work",
        post(|| async {
            (
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "error_code": "REJECTED_UNAUTHORIZED",
                    "error": "identidade de protocolo MCP sem capacidade AOS-AUTH-001 válida"
                })),
            )
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("endereço local");
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, auth_denying_runtime).await;
    });

    let client = RuntimeHttpClient::try_new(format!("http://{addr}"), None)
        .expect("cliente runtime loopback válido");
    let unauth_work_resp = handle_rpc_async_value(
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "arkhe_submit_work",
                "arguments": {
                    "prompt": "submeter efeito sem capacidade AOS-AUTH-001",
                    "requested_by": "mcp:privileged-agent"
                }
            }
        }),
        Some(&client),
    )
    .await;
    server.abort();

    assert_eq!(unauth_work_resp["result"]["isError"], true);
    let unauth_payload: Value = serde_json::from_str(
        unauth_work_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("texto JSON"),
    )
    .expect("payload JSON");
    assert_eq!(unauth_payload["error_code"], "ARKHE_RUNTIME_REQUEST_FAILED");
    assert!(
        unauth_payload["error"]
            .as_str()
            .unwrap_or_default()
            .contains("401")
            || unauth_payload["error"]
                .as_str()
                .unwrap_or_default()
                .contains("REJECTED_UNAUTHORIZED"),
        "falha de autorização deve propagar 401/REJECTED_UNAUTHORIZED: {unauth_payload}"
    );

    // -------------------------------------------------------------------------
    // 2. ACK de transporte != COMPLETED (UCF-I02, UCF-AI-I07, UCF-AI-I15)
    // -------------------------------------------------------------------------

    // 2a. Handshake e `arkhe_status` devolvem ACK de transporte, jamais `VERIFIED`/`COMPLETED`.
    let status_resp = handle_rpc_value(&json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": { "name": "arkhe_status", "arguments": {} }
    }));
    assert_eq!(status_resp["result"]["isError"], false);
    let status_text = status_resp["result"]["content"][0]["text"]
        .as_str()
        .expect("texto de arkhe_status");
    assert!(
        !status_text.contains("\"COMPLETED\""),
        "ACK de transporte MCP nunca pode atestar efeito COMPLETED: {status_text}"
    );
    assert!(
        !status_text.contains("\"state\":\"VERIFIED\""),
        "ACK de transporte MCP nunca pode promover estado local para VERIFIED: {status_text}"
    );

    // 2b. `get_acal_snapshot` sem runtime degrada explicitamente para INCONCLUSIVO / INDETERMINADO.
    let acal_resp = handle_rpc_async_value(
        &json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": { "name": "get_acal_snapshot", "arguments": {} }
        }),
        None,
    )
    .await;
    assert_eq!(acal_resp["result"]["isError"], true);
    let acal_payload: Value = serde_json::from_str(
        acal_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("texto ACAL"),
    )
    .expect("JSON ACAL");
    assert_eq!(acal_payload["tau_status"], "INCONCLUSIVO");
    assert_eq!(acal_payload["epistemic_state"], "INDETERMINADO");

    // 2c. `arkhe_usf_status` preserva freeze_gate = NOT_AUTHORIZED (sem autoridade de segurança).
    let usf_resp = handle_rpc_value(&json!({
        "jsonrpc": "2.0",
        "id": 12,
        "method": "tools/call",
        "params": { "name": "arkhe_usf_status", "arguments": {} }
    }));
    assert_eq!(usf_resp["result"]["isError"], false);
    let usf_payload: Value = serde_json::from_str(
        usf_resp["result"]["content"][0]["text"]
            .as_str()
            .expect("texto USF"),
    )
    .expect("JSON USF");
    assert_eq!(usf_payload["usf"]["freeze_gate"], "NOT_AUTHORIZED");

    // 2d. JSON com chave duplicada na borda P10 falha fechado sob parsing estrito F0.1 (UCF-I17 / CT-018).
    let dup_key_resp_raw = handle_rpc_async(
        r#"{"jsonrpc":"2.0","id":13,"method":"tools/call","method":"ping"}"#,
        None,
    )
    .await;
    let dup_key_resp: Value = serde_json::from_str(&dup_key_resp_raw).expect("JSON de erro");
    assert_eq!(dup_key_resp["error"]["code"], -32700);
    assert_eq!(
        dup_key_resp["error"]["data"]["error_code"],
        "MCP_PARSE_ERROR"
    );

    // -------------------------------------------------------------------------
    // 3. Trava IMPLEMENTATION_NOT_AUTHORIZED para novos adaptadores UCF até S0-S9
    //    (UCF-I20, UCF-AI-I01, UCF-AI-I18, CT-020)
    // -------------------------------------------------------------------------
    let catalog = CanonicalMcpToolCatalog::canonical();
    let list_resp = handle_rpc_value(&json!({
        "jsonrpc": "2.0",
        "id": 20,
        "method": "tools/list"
    }));
    let listed_tools: Vec<ToolDefinition> =
        serde_json::from_value(list_resp["result"]["tools"].clone())
            .expect("tools/list deve retornar ToolDefinition válidas");
    assert!(catalog.validate_tools_list(&listed_tools).is_ok());
    assert_eq!(listed_tools.len(), 6);

    for unauthorized_adapter_tool in [
        "ucf_adapter_register",
        "ucf_a2a_dispatch",
        "ucf_wss_bridge",
        "ucf_libp2p_publish",
    ] {
        let req = json!({
            "jsonrpc": "2.0",
            "id": 21,
            "method": "tools/call",
            "params": {
                "name": unauthorized_adapter_tool,
                "arguments": {}
            }
        });
        let sync_resp = handle_rpc_value(&req);
        assert_eq!(sync_resp["error"]["code"], -32602);
        assert_eq!(sync_resp["error"]["data"]["error_code"], "MCP_UNKNOWN_TOOL");

        let async_resp = handle_rpc_async_value(&req, None).await;
        assert_eq!(async_resp["error"]["code"], -32602);
        assert_eq!(
            async_resp["error"]["data"]["error_code"],
            "MCP_UNKNOWN_TOOL"
        );

        let mut injected = listed_tools.clone();
        injected.push(ToolDefinition {
            name: unauthorized_adapter_tool.to_string(),
            description: "Adaptador UCF não autorizado antes de S0-S9".to_string(),
            input_schema: json!({"type": "object", "additionalProperties": false, "properties": {}}),
            annotations: ToolAnnotations::mutating_open_world(),
        });
        assert!(
            matches!(
                catalog.validate_tools_list(&injected),
                Err(CatalogValidationError::UnregisteredTool { ref name })
                    if name == unauthorized_adapter_tool
            ),
            "injeção de adaptador UCF `{unauthorized_adapter_tool}` em tools/list deve falhar fechado"
        );
    }
}
