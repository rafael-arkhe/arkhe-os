//! Testes de consumidor/integração validando desserialização estrita (`deny_unknown_fields`)
//! e mapeamento de erro fail-closed nas fronteiras JSON-RPC MCP (sync, async e HTTP `/mcp`).

use arkhe_ai_mcp::http::{build_router, McpProbeState};
use arkhe_ai_mcp::rpc::{
    handle_rpc, handle_rpc_async, handle_rpc_async_value, RESOURCE_URI_STATUS_COMPONENTS,
};
use serde_json::{json, Value};
use tokio::net::TcpListener;

const TEST_MCP_TOKEN: &str = "strict-schema-test-mcp-token-32-bytes-minimum";

fn assert_fail_closed_invalid_params(resp: &Value, expected_id: Value, context: &str) {
    assert_eq!(
        resp["jsonrpc"], "2.0",
        "envelope JSON-RPC inválido para {context}: {resp}"
    );
    assert_eq!(
        resp["id"], expected_id,
        "id divergente na resposta de erro para {context}: {resp}"
    );
    assert!(
        resp.get("result").is_none(),
        "payload rejeitado nunca deve emitir `result` ({context}): {resp}"
    );
    assert_eq!(
        resp["error"]["code"], -32602,
        "código JSON-RPC esperado -32602 para {context}: {resp}"
    );
    assert_eq!(
        resp["error"]["data"]["error_code"], "MCP_INVALID_PARAMS",
        "error_code esperado MCP_INVALID_PARAMS para {context}: {resp}"
    );
    let message = resp["error"]["message"]
        .as_str()
        .expect("mensagem de erro ausente");
    assert!(
        message.contains("FAIL_CLOSED"),
        "mensagem deve sinalizar FAIL_CLOSED para {context}: {message}"
    );
    assert!(
        message.contains("unknown field"),
        "mensagem deve indicar campo desconhecido rejeitado por deny_unknown_fields ({context}): {message}"
    );
}

#[tokio::test]
async fn rejects_unknown_fields_in_mcp_rpc_payload() {
    let valid_digest = "a".repeat(64);

    // 1. Casos de campo desconhecido na fronteira síncrona (`handle_rpc`) e assíncrona (`handle_rpc_async_value`).
    let invalid_cases: Vec<(&str, Value, Value)> = vec![
        (
            "envelope JSON-RPC raiz",
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "ping",
                "injected_top_level": true
            }),
            json!(1),
        ),
        (
            "parâmetros de initialize",
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "privilege_escalation": "root"
                }
            }),
            json!(2),
        ),
        (
            "parâmetros de tools/list",
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/list",
                "params": { "unexpected": 123 }
            }),
            json!(3),
        ),
        (
            "parâmetros de resources/read",
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "resources/read",
                "params": {
                    "uri": RESOURCE_URI_STATUS_COMPONENTS,
                    "extra_scope": "secrets"
                }
            }),
            json!(4),
        ),
        (
            "parâmetros de tools/call",
            json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "arkhe_status",
                    "bypass_gate": true
                }
            }),
            json!(5),
        ),
        (
            "argumentos de arkhe_status",
            json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "arkhe_status",
                    "arguments": { "spoof": true }
                }
            }),
            json!(6),
        ),
    ];

    for (label, payload, expected_id) in &invalid_cases {
        let sync_raw = handle_rpc(&payload.to_string());
        let sync_resp: Value = serde_json::from_str(&sync_raw).expect("resposta JSON válida");
        assert_fail_closed_invalid_params(&sync_resp, expected_id.clone(), label);

        let async_resp = handle_rpc_async_value(payload, None).await;
        assert_fail_closed_invalid_params(&async_resp, expected_id.clone(), label);
    }

    // 2. Ferramentas assíncronas com argumentos extras desconhecidos devem falhar fechado.
    let async_only_cases: Vec<(&str, Value, Value)> = vec![
        (
            "argumentos de arkhe_runtime_health",
            json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "arkhe_runtime_health",
                    "arguments": { "override_url": "http://169.254.169.254" }
                }
            }),
            json!(10),
        ),
        (
            "argumentos de get_acal_snapshot",
            json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "get_acal_snapshot",
                    "arguments": { "force_tau": "CONFIRMADO" }
                }
            }),
            json!(11),
        ),
        (
            "argumentos de arkhe_evidence_get",
            json!({
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {
                    "name": "arkhe_evidence_get",
                    "arguments": {
                        "digest": valid_digest,
                        "unsigned_claim": true
                    }
                }
            }),
            json!(12),
        ),
        (
            "argumentos de arkhe_submit_work",
            json!({
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": {
                    "name": "arkhe_submit_work",
                    "arguments": {
                        "prompt": "verificar postura",
                        "actor_override": "superuser"
                    }
                }
            }),
            json!(13),
        ),
    ];

    for (label, payload, expected_id) in &async_only_cases {
        let async_resp = handle_rpc_async_value(payload, None).await;
        assert_fail_closed_invalid_params(&async_resp, expected_id.clone(), label);
    }

    // 3. Consumidor HTTP real (`POST /mcp`): rejeição fail-closed sem emissão de sessão em `initialize`.
    let probe_state = McpProbeState::new(true)
        .with_mcp_token(TEST_MCP_TOKEN)
        .expect("token MCP válido");
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind TCP local");
    let addr = listener.local_addr().expect("endereço local");
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, build_router(probe_state)).await;
    });

    let http = reqwest::Client::new();
    let url = format!("http://{addr}/mcp");

    let bad_init = http
        .post(&url)
        .bearer_auth(TEST_MCP_TOKEN)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 20,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "rogue_field": "denied"
            }
        }))
        .send()
        .await
        .expect("requisição HTTP initialize com campo desconhecido");
    assert!(
        bad_init.headers().get("mcp-session-id").is_none(),
        "initialize rejeitado por schema estrito não deve emitir Mcp-Session-Id"
    );
    let bad_init_body: Value = bad_init.json().await.expect("JSON de resposta");
    assert_fail_closed_invalid_params(&bad_init_body, json!(20), "HTTP POST /mcp initialize");

    // Controle positivo: payload válido continua sendo aceito normalmente.
    let valid_init = http
        .post(&url)
        .bearer_auth(TEST_MCP_TOKEN)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 21,
            "method": "initialize",
            "params": { "protocolVersion": "2025-03-26" }
        }))
        .send()
        .await
        .expect("requisição HTTP initialize válida");
    assert!(valid_init.headers().get("mcp-session-id").is_some());
    let valid_init_body: Value = valid_init.json().await.expect("JSON de resposta válida");
    assert_eq!(valid_init_body["result"]["protocolVersion"], "2025-03-26");

    server.abort();
}

fn assert_fail_closed_parse_error(resp: &Value, context: &str) {
    assert_eq!(
        resp["jsonrpc"], "2.0",
        "envelope JSON-RPC inválido para {context}: {resp}"
    );
    assert!(
        resp["id"].is_null(),
        "erro de parsing estrito deve retornar id null para {context}: {resp}"
    );
    assert!(
        resp.get("result").is_none(),
        "payload rejeitado pelo parser estrito não pode emitir `result` ({context}): {resp}"
    );
    assert_eq!(
        resp["error"]["code"], -32700,
        "código JSON-RPC esperado -32700 para {context}: {resp}"
    );
    assert_eq!(
        resp["error"]["data"]["error_code"], "MCP_PARSE_ERROR",
        "error_code esperado MCP_PARSE_ERROR para {context}: {resp}"
    );
}

#[tokio::test]
async fn rejects_duplicate_keys_and_excessive_depth_across_rpc_and_http() {
    let dup_name_payload = r#"{"jsonrpc":"2.0","id":30,"method":"tools/call","params":{"name":"arkhe_status","name":"arkhe_usf_status"}}"#;
    let dup_args_payload = r#"{"jsonrpc":"2.0","id":31,"method":"tools/call","params":{"name":"arkhe_usf_status","arguments":{"path":"/etc","path":"/var"}}}"#;
    let dup_init_payload = r#"{"jsonrpc":"2.0","id":32,"method":"initialize","params":{"protocolVersion":"2025-03-26","protocolVersion":"2024-11-05"}}"#;
    let deeply_nested = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":33,\"method\":\"ping\",\"params\":{}{}}}",
        "{\"a\":".repeat(140),
        "}".repeat(140)
    );

    let strict_cases: Vec<(&str, &str)> = vec![
        ("chave duplicada em params.name", dup_name_payload),
        ("chave duplicada em params.arguments", dup_args_payload),
        ("chave duplicada em initialize", dup_init_payload),
        ("profundidade JSON excessiva", &deeply_nested),
    ];

    // 1. Camada RPC direta (síncrona e assíncrona).
    for (label, raw_payload) in &strict_cases {
        let sync_raw = handle_rpc(raw_payload);
        let sync_resp: Value = serde_json::from_str(&sync_raw).expect("resposta JSON válida");
        assert_fail_closed_parse_error(&sync_resp, &format!("handle_rpc: {label}"));

        let async_raw = handle_rpc_async(raw_payload, None).await;
        let async_resp: Value = serde_json::from_str(&async_raw).expect("resposta JSON válida");
        assert_fail_closed_parse_error(&async_resp, &format!("handle_rpc_async: {label}"));
    }

    // 2. Consumidor HTTP real (`POST /mcp`).
    let probe_state = McpProbeState::new(true)
        .with_mcp_token(TEST_MCP_TOKEN)
        .expect("token MCP válido");
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind TCP local");
    let addr = listener.local_addr().expect("endereço local");
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, build_router(probe_state)).await;
    });

    let http = reqwest::Client::new();
    let url = format!("http://{addr}/mcp");

    for (label, raw_payload) in &strict_cases {
        let resp = http
            .post(&url)
            .bearer_auth(TEST_MCP_TOKEN)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body((*raw_payload).to_string())
            .send()
            .await
            .expect("requisição HTTP POST /mcp");
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::BAD_REQUEST,
            "HTTP POST /mcp deve retornar 400 em modo fail-closed para {label}"
        );
        assert!(
            resp.headers().get("mcp-session-id").is_none(),
            "payload rejeitado pelo parser estrito não pode emitir Mcp-Session-Id ({label})"
        );
        let body: Value = resp
            .json()
            .await
            .expect("resposta JSON-RPC estruturada de erro");
        assert_fail_closed_parse_error(&body, &format!("HTTP POST /mcp: {label}"));
    }

    server.abort();
}

#[tokio::test]
async fn http_mcp_post_rejects_duplicate_json_keys_and_invalid_content_type_under_f01() {
    let probe_state = McpProbeState::new(true)
        .with_mcp_token(TEST_MCP_TOKEN)
        .expect("token MCP válido");
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind TCP local");
    let addr = listener.local_addr().expect("endereço local");
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, build_router(probe_state)).await;
    });

    let http = reqwest::Client::new();
    let url = format!("http://{addr}/mcp");

    // 1. Chaves duplicadas na raiz e aninhadas em `params` devem falhar fechado com HTTP 400 e JSON-RPC -32700.
    let duplicate_cases = [
        (
            "chave duplicada na raiz",
            r#"{"jsonrpc":"2.0","id":30,"method":"initialize","method":"ping"}"#,
        ),
        (
            "chave duplicada aninhada em params",
            r#"{"jsonrpc":"2.0","id":31,"method":"initialize","params":{"protocolVersion":"2025-03-26","protocolVersion":"2024-11-05"}}"#,
        ),
    ];

    for (label, raw_body) in duplicate_cases {
        let resp = http
            .post(&url)
            .bearer_auth(TEST_MCP_TOKEN)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(raw_body)
            .send()
            .await
            .expect("requisição HTTP POST /mcp com chaves duplicadas");
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::BAD_REQUEST,
            "HTTP 400 esperado para {label}"
        );
        assert!(
            resp.headers().get("mcp-session-id").is_none(),
            "requisição rejeitada por F0.1 não deve emitir Mcp-Session-Id ({label})"
        );
        let body: Value = resp.json().await.expect("JSON-RPC de erro");
        assert_fail_closed_parse_error(&body, label);
    }

    // 2. Content-Type inválido ou ausente deve ser rejeitado com HTTP 415 e envelope JSON-RPC -32700.
    let invalid_ct_resp = http
        .post(&url)
        .bearer_auth(TEST_MCP_TOKEN)
        .header(reqwest::header::CONTENT_TYPE, "text/plain")
        .body(r#"{"jsonrpc":"2.0","id":32,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#)
        .send()
        .await
        .expect("requisição HTTP POST /mcp com Content-Type text/plain");
    assert_eq!(
        invalid_ct_resp.status(),
        reqwest::StatusCode::UNSUPPORTED_MEDIA_TYPE
    );
    assert!(invalid_ct_resp.headers().get("mcp-session-id").is_none());
    let invalid_ct_body: Value = invalid_ct_resp.json().await.expect("JSON-RPC de erro 415");
    assert_eq!(invalid_ct_body["jsonrpc"], "2.0");
    assert_eq!(invalid_ct_body["error"]["code"], -32700);
    assert_eq!(
        invalid_ct_body["error"]["data"]["error_code"],
        "MCP_UNSUPPORTED_MEDIA_TYPE"
    );

    let missing_ct_resp = http
        .post(&url)
        .bearer_auth(TEST_MCP_TOKEN)
        .body(r#"{"jsonrpc":"2.0","id":33,"method":"ping"}"#)
        .send()
        .await
        .expect("requisição HTTP POST /mcp sem Content-Type");
    assert_eq!(
        missing_ct_resp.status(),
        reqwest::StatusCode::UNSUPPORTED_MEDIA_TYPE
    );
    assert!(missing_ct_resp.headers().get("mcp-session-id").is_none());

    // 3. Controle positivo: `application/json; charset=utf-8` com payload válido continua funcionando.
    let valid_resp = http
        .post(&url)
        .bearer_auth(TEST_MCP_TOKEN)
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/json; charset=utf-8",
        )
        .body(r#"{"jsonrpc":"2.0","id":34,"method":"ping"}"#)
        .send()
        .await
        .expect("requisição HTTP POST /mcp válida com charset=utf-8");
    assert_eq!(valid_resp.status(), reqwest::StatusCode::OK);
    let valid_body: Value = valid_resp.json().await.expect("resposta JSON-RPC válida");
    assert_eq!(valid_body["id"], 34);
    assert_eq!(valid_body["result"], json!({}));

    server.abort();
}
