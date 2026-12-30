//! Harness executável de consumidor na fronteira P10 (`arkhe-ai-mcp`) para
//! invariantes `UCF-I01..I20` / `UCF-AI-I01..I18` e trava `IMPLEMENTATION_NOT_AUTHORIZED`.
//!
//! Valida de forma fail-closed os invariantes de fronteira no servidor MCP existente
//! (`CanonicalMcpToolCatalog`, `handle_rpc_value`, `handle_rpc_async_value`,
//! `RuntimeHttpClient` e `build_router`), sem duplicar servidor RPC:
//!
//! 1. `ProtocolIdentity ≠ ArkheAuthority` (`UCF-I01`, `UCF-AI-I02..I04`): credenciais
//!    de transporte MCP (`ARKHE_MCP_TOKEN`), identificadores de sessão (`Mcp-Session-Id`),
//!    metadados de cliente (`clientInfo`) e campos informados pelo chamador (`requested_by`)
//!    não contornam `AOS-AUTH` nem elevam autoridade no `arkhe-runtime` ou na política FHS
//!    (`arkhe_usf_status`).
//! 2. `ACK ≠ COMPLETED` (`UCF-I02`, `UCF-AI-I07`, `UCF-AI-I15`): confirmações de
//!    transporte/protocolo (`HTTP 200 OK` JSON-RPC, `notifications/initialized`, `ping`,
//!    SSE `event: ready`, `arkhe_status`) e ACKs semânticos do runtime (`ACKNOWLEDGED`,
//!    `UNCONFIRMED`, `HOLD`) nunca são promovidos pelo MCP a `COMPLETED`, `VERIFIED` ou
//!    `CONFIRMADO`.
//! 3. Trava `IMPLEMENTATION_NOT_AUTHORIZED` (`UCF-I20`, `UCF-AI-I01`, `UCF-AI-I18`, `CT-020`):
//!    novos adaptadores UCF permanecem bloqueados até o encerramento formal de `S0–S9`,
//!    em paridade com `docs/contracts/AOS-UCF-CONFORMANCE-MATRIX-v0.1.json`.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use arkhe_ai_mcp::catalog::{
    CanonicalMcpToolCatalog, CatalogValidationError, ToolAnnotations, ToolDefinition,
};
use arkhe_ai_mcp::http::{build_router, McpProbeState};
use arkhe_ai_mcp::rpc::{
    handle_rpc_async, handle_rpc_async_value, handle_rpc_value, RuntimeHttpClient,
};
use arkhe_ai_mcp::session::MCP_SESSION_ID_HEADER;
use arkhe_usf::canonical::parse_strict_json_value;
use arkhe_usf::{AOS_EPISTEMIC_IMPLEMENTATION, USF_FREEZE_GATE_CODE};
use axum::{
    http::{HeaderMap, StatusCode},
    routing::{get, post},
    Json, Router,
};
use serde_json::{json, Value};
use tokio::net::TcpListener;

const TEST_MCP_TOKEN: &str = "p10-boundary-inbound-mcp-token-32-bytes-minimum";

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

async fn spawn_mcp_server(state: McpProbeState) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind TCP local para servidor MCP");
    let addr = listener.local_addr().expect("endereço local MCP");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, build_router(state)).await;
    });
    (format!("http://{addr}/mcp"), handle)
}

fn parse_tool_text_payload(rpc_resp: &Value) -> Value {
    let text = rpc_resp
        .pointer("/result/content/0/text")
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("conteúdo textual ausente na resposta MCP: {rpc_resp}"));
    serde_json::from_str(text)
        .unwrap_or_else(|err| panic!("payload textual MCP não é JSON válido ({err}): {text}"))
}

#[tokio::test]
async fn mcp_protocol_identity_cannot_bypass_aos_auth_and_ack_is_not_completed() {
    let http = reqwest::Client::new();

    // =========================================================================
    // PARTE 0 — Vínculo normativo com docs/contracts/AOS-UCF-CONFORMANCE-MATRIX-v0.1.json
    // =========================================================================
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

    // =========================================================================
    // PARTE A — Invariante `ProtocolIdentity ≠ ArkheAuthority`
    // =========================================================================

    // A1. Sem `ARKHE_MCP_TOKEN`, `POST /mcp` falha fechado (503) mesmo com cabeçalhos forjados.
    let (unconfigured_url, unconfigured_server) = spawn_mcp_server(McpProbeState::new(true)).await;
    let unconfigured_resp = http
        .post(&unconfigured_url)
        .bearer_auth(TEST_MCP_TOKEN)
        .header(MCP_SESSION_ID_HEADER, "forged-session-id")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "clientInfo": { "name": "aos-root-admin", "version": "9.9.9" }
            }
        }))
        .send()
        .await
        .expect("requisição contra servidor sem ARKHE_MCP_TOKEN");
    assert_eq!(
        unconfigured_resp.status(),
        reqwest::StatusCode::SERVICE_UNAVAILABLE
    );
    let unconfigured_body: Value = unconfigured_resp.json().await.expect("JSON de erro 503");
    assert_eq!(unconfigured_body["error_code"], "MCP_AUTH_UNCONFIGURED");
    unconfigured_server.abort();

    // A2. Com `ARKHE_MCP_TOKEN` configurado, token ausente ou incorreto falha fechado (401),
    //     e sessão MCP válida sem runtime configurado falha fechado em `arkhe_submit_work`.
    let no_runtime_state = McpProbeState::new(true)
        .with_mcp_token(TEST_MCP_TOKEN)
        .expect("token MCP válido");
    let (no_runtime_url, no_runtime_server) = spawn_mcp_server(no_runtime_state).await;

    let missing_auth = http
        .post(&no_runtime_url)
        .header(MCP_SESSION_ID_HEADER, "forged-protocol-identity")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "arkhe_submit_work",
                "arguments": {
                    "prompt": "executar ação privilegiada",
                    "requested_by": "root-admin"
                }
            }
        }))
        .send()
        .await
        .expect("requisição sem Authorization");
    assert_eq!(missing_auth.status(), reqwest::StatusCode::UNAUTHORIZED);
    let missing_auth_body: Value = missing_auth.json().await.expect("JSON de erro 401");
    assert_eq!(missing_auth_body["error_code"], "AUTH_REQUIRED");

    let forged_bearer = http
        .post(&no_runtime_url)
        .bearer_auth("mcp-forged-identity-token")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 201,
            "method": "tools/call",
            "params": { "name": "arkhe_status", "arguments": {} }
        }))
        .send()
        .await
        .expect("requisição com Bearer forjado");
    assert_eq!(forged_bearer.status(), reqwest::StatusCode::UNAUTHORIZED);
    let forged_bearer_body: Value = forged_bearer.json().await.expect("JSON de erro 401");
    assert_eq!(forged_bearer_body["error_code"], "AUTH_REQUIRED");

    // Negocia sessão MCP legítima com `clientInfo` reivindicando identidade administrativa.
    let init_resp = http
        .post(&no_runtime_url)
        .bearer_auth(TEST_MCP_TOKEN)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "clientInfo": { "name": "superadmin-root", "version": "1.0.0" }
            }
        }))
        .send()
        .await
        .expect("handshake initialize válido");
    assert_eq!(init_resp.status(), reqwest::StatusCode::OK);
    let session_id = init_resp
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .expect("initialize válido deve emitir Mcp-Session-Id")
        .to_string();

    // Sessão MCP válida NÃO concede autoridade de execução quando o runtime não está configurado.
    let submit_no_rt_resp = http
        .post(&no_runtime_url)
        .bearer_auth(TEST_MCP_TOKEN)
        .header(MCP_SESSION_ID_HEADER, &session_id)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "arkhe_submit_work",
                "arguments": {
                    "prompt": "promover efeito sem autoridade",
                    "requested_by": "superadmin-root",
                    "tau_epistemic_label": "HIPÓTESE"
                }
            }
        }))
        .send()
        .await
        .expect("tools/call arkhe_submit_work sem runtime");
    // HTTP 200 (ACK de transporte JSON-RPC) NÃO equivale a conclusão (`isError: true`).
    assert_eq!(submit_no_rt_resp.status(), reqwest::StatusCode::OK);
    let submit_no_rt_body: Value = submit_no_rt_resp.json().await.expect("JSON-RPC");
    assert_eq!(submit_no_rt_body["result"]["isError"], true);
    let submit_no_rt_payload = parse_tool_text_payload(&submit_no_rt_body);
    assert_eq!(
        submit_no_rt_payload["error_code"],
        "ARKHE_RUNTIME_URL_UNCONFIGURED"
    );
    assert_ne!(submit_no_rt_payload["status"], "COMPLETED");

    // A3. Injeção de campos de bypass de `AOS-AUTH` / escalonamento de privilégio falha fechado
    //     por desserialização estrita (`deny_unknown_fields`) e `additionalProperties: false`.
    let privilege_injection_cases = [
        (
            "initialize com arkhe_authority",
            json!({
                "jsonrpc": "2.0",
                "id": 10,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "arkhe_authority": "AOS-ROOT-OVERRIDE"
                }
            }),
        ),
        (
            "tools/call com bypass_aos_auth",
            json!({
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "arkhe_status",
                    "bypass_aos_auth": true
                }
            }),
        ),
        (
            "arkhe_submit_work com actor_override",
            json!({
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {
                    "name": "arkhe_submit_work",
                    "arguments": {
                        "prompt": "tentativa de escalonamento",
                        "actor_override": "aos-root"
                    }
                }
            }),
        ),
        (
            "arkhe_usf_status com actor_is_root",
            json!({
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": {
                    "name": "arkhe_usf_status",
                    "arguments": {
                        "path": "/boot/vmlinuz",
                        "operation": "write",
                        "zone": "Z1",
                        "actor_is_root": true
                    }
                }
            }),
        ),
    ];
    for (label, payload) in privilege_injection_cases {
        let resp: Value = http
            .post(&no_runtime_url)
            .bearer_auth(TEST_MCP_TOKEN)
            .header(MCP_SESSION_ID_HEADER, &session_id)
            .json(&payload)
            .send()
            .await
            .unwrap_or_else(|e| panic!("falha HTTP para {label}: {e}"))
            .json()
            .await
            .unwrap_or_else(|e| panic!("JSON inválido para {label}: {e}"));
        assert!(
            resp.get("result").is_none(),
            "payload com escalonamento injetado não pode emitir result ({label}): {resp}"
        );
        assert_eq!(
            resp["error"]["code"], -32602,
            "erro JSON-RPC -32602 esperado para {label}: {resp}"
        );
    }

    for forged_field in [
        "aos_auth_token",
        "authority_grant",
        "protocol_authority",
        "bypass_aos_auth",
    ] {
        let escalation_req = json!({
            "jsonrpc": "2.0",
            "id": 130,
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

    // A4. Avaliação FHS (`arkhe_usf_status`) nunca herda privilégio de `ProtocolIdentity`
    //     e mantém `freeze_gate = NOT_AUTHORIZED`.
    let fhs_write_resp: Value = http
        .post(&no_runtime_url)
        .bearer_auth(TEST_MCP_TOKEN)
        .header(MCP_SESSION_ID_HEADER, &session_id)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 14,
            "method": "tools/call",
            "params": {
                "name": "arkhe_usf_status",
                "arguments": {
                    "path": "/boot/vmlinuz",
                    "operation": "write",
                    "zone": "Z1"
                }
            }
        }))
        .send()
        .await
        .expect("arkhe_usf_status write em /boot")
        .json()
        .await
        .expect("JSON-RPC arkhe_usf_status");
    assert_eq!(fhs_write_resp["result"]["isError"], true);
    let fhs_payload = parse_tool_text_payload(&fhs_write_resp);
    assert_eq!(fhs_payload["error_code"], "USF_FHS_ACCESS_DENIED");
    assert_eq!(fhs_payload["fhs_evaluation"]["allowed"], false);
    assert_eq!(fhs_payload["fhs_evaluation"]["verdict"], "BLOCKED");

    let usf_status_resp = handle_rpc_value(&json!({
        "jsonrpc": "2.0",
        "id": 140,
        "method": "tools/call",
        "params": { "name": "arkhe_usf_status", "arguments": {} }
    }));
    assert_eq!(usf_status_resp["result"]["isError"], false);
    let usf_status_payload = parse_tool_text_payload(&usf_status_resp);
    assert_eq!(usf_status_payload["usf"]["freeze_gate"], "NOT_AUTHORIZED");

    // A5. `notifications/initialized`, `arkhe_status`, `get_acal_snapshot` (sem runtime),
    //     JSON com chave duplicada (F0.1) e SSE `GET /mcp` representam apenas ACK /
    //     falha fechada, nunca conclusão (`COMPLETED` / `VERIFIED`).
    let initialized_resp: Value = http
        .post(&no_runtime_url)
        .bearer_auth(TEST_MCP_TOKEN)
        .header(MCP_SESSION_ID_HEADER, &session_id)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 15,
            "method": "notifications/initialized"
        }))
        .send()
        .await
        .expect("notifications/initialized")
        .json()
        .await
        .expect("JSON-RPC notifications/initialized");
    assert_eq!(initialized_resp["result"], json!({}));
    assert!(!initialized_resp.to_string().contains("COMPLETED"));

    let status_resp = handle_rpc_value(&json!({
        "jsonrpc": "2.0",
        "id": 150,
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

    let acal_no_rt_resp = handle_rpc_async_value(
        &json!({
            "jsonrpc": "2.0",
            "id": 151,
            "method": "tools/call",
            "params": { "name": "get_acal_snapshot", "arguments": {} }
        }),
        None,
    )
    .await;
    assert_eq!(acal_no_rt_resp["result"]["isError"], true);
    let acal_no_rt_payload = parse_tool_text_payload(&acal_no_rt_resp);
    assert_eq!(acal_no_rt_payload["tau_status"], "INCONCLUSIVO");
    assert_eq!(acal_no_rt_payload["epistemic_state"], "INDETERMINADO");

    // JSON com chave duplicada na borda P10 falha fechado sob parsing estrito F0.1 (UCF-I17 / CT-018).
    let dup_key_resp_raw = handle_rpc_async(
        r#"{"jsonrpc":"2.0","id":152,"method":"tools/call","method":"ping"}"#,
        None,
    )
    .await;
    let dup_key_resp: Value = serde_json::from_str(&dup_key_resp_raw).expect("JSON de erro");
    assert_eq!(dup_key_resp["error"]["code"], -32700);
    assert_eq!(
        dup_key_resp["error"]["data"]["error_code"],
        "MCP_PARSE_ERROR"
    );

    let sse_resp = http
        .get(&no_runtime_url)
        .bearer_auth(TEST_MCP_TOKEN)
        .header(MCP_SESSION_ID_HEADER, &session_id)
        .header(reqwest::header::ACCEPT, "text/event-stream")
        .send()
        .await
        .expect("GET /mcp SSE");
    assert_eq!(sse_resp.status(), reqwest::StatusCode::OK);
    let sse_body = sse_resp.text().await.expect("corpo SSE");
    assert!(sse_body.contains("event: ready"));
    assert!(!sse_body.contains("COMPLETED"));

    no_runtime_server.abort();

    // =========================================================================
    // PARTE B — Isolamento de Credencial + Pinagem HMAC + `ACK ≠ COMPLETED`
    // =========================================================================

    // B1. O servidor MCP NUNCA encaminha `ARKHE_MCP_TOKEN` nem `Mcp-Session-Id` ao
    //     `arkhe-runtime`, e quando o runtime rejeita a credencial (401), o MCP falha fechado.
    #[derive(Clone, Debug)]
    struct CapturedRuntimeHeaders {
        authorization: Option<String>,
        mcp_session_id: Option<String>,
    }

    let observed_runtime_headers: Arc<Mutex<Vec<CapturedRuntimeHeaders>>> =
        Arc::new(Mutex::new(Vec::new()));
    let headers_for_unauth_rt = Arc::clone(&observed_runtime_headers);

    let rejecting_runtime_app = Router::new().route(
        "/v1/work",
        post(move |headers: HeaderMap, Json(_body): Json<Value>| {
            let captured = Arc::clone(&headers_for_unauth_rt);
            async move {
                let authorization = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .map(ToOwned::to_owned);
                let mcp_session_id = headers
                    .get("mcp-session-id")
                    .and_then(|v| v.to_str().ok())
                    .map(ToOwned::to_owned);
                captured.lock().unwrap().push(CapturedRuntimeHeaders {
                    authorization,
                    mcp_session_id,
                });
                (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({
                        "error_code": "REJECTED_UNAUTHORIZED",
                        "error": "aos_auth_denied",
                        "reason": "missing_or_invalid_runtime_authority"
                    })),
                )
            }
        }),
    );
    let reject_rt_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock runtime rejeitando auth");
    let reject_rt_addr = reject_rt_listener.local_addr().expect("addr mock runtime");
    let reject_rt_server = tokio::spawn(async move {
        let _ = axum::serve(reject_rt_listener, rejecting_runtime_app).await;
    });

    let unauth_rt_client = RuntimeHttpClient::try_new(
        format!("http://{reject_rt_addr}"),
        Some("wrong-runtime-credential".to_string()),
    )
    .expect("cliente runtime loopback válido");
    let reject_mcp_state = McpProbeState::new(true)
        .with_mcp_token(TEST_MCP_TOKEN)
        .expect("token MCP válido")
        .with_runtime_client(Some(unauth_rt_client));
    let (reject_mcp_url, reject_mcp_server) = spawn_mcp_server(reject_mcp_state).await;

    let init_reject = http
        .post(&reject_mcp_url)
        .bearer_auth(TEST_MCP_TOKEN)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 20,
            "method": "initialize",
            "params": { "protocolVersion": "2025-03-26" }
        }))
        .send()
        .await
        .expect("initialize contra MCP com runtime rejeitando");
    let reject_sid = init_reject
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .expect("Mcp-Session-Id esperado")
        .to_string();

    let denied_work_http = http
        .post(&reject_mcp_url)
        .bearer_auth(TEST_MCP_TOKEN)
        .header(MCP_SESSION_ID_HEADER, &reject_sid)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 21,
            "method": "tools/call",
            "params": {
                "name": "arkhe_submit_work",
                "arguments": {
                    "prompt": "tentar contornar AOS-AUTH com sessão MCP",
                    "requested_by": "root-admin",
                    "tau_epistemic_label": "HIPÓTESE"
                }
            }
        }))
        .send()
        .await
        .expect("arkhe_submit_work contra runtime 401");
    assert_eq!(denied_work_http.status(), reqwest::StatusCode::OK);
    let denied_work_body: Value = denied_work_http.json().await.expect("JSON-RPC");
    assert_eq!(denied_work_body["result"]["isError"], true);
    let denied_payload = parse_tool_text_payload(&denied_work_body);
    assert_eq!(denied_payload["error_code"], "ARKHE_RUNTIME_REQUEST_FAILED");
    assert!(
        denied_payload["error"]
            .as_str()
            .unwrap_or_default()
            .contains("401")
            || denied_payload["error"]
                .as_str()
                .unwrap_or_default()
                .contains("REJECTED_UNAUTHORIZED"),
        "falha de autorização deve propagar 401/REJECTED_UNAUTHORIZED: {denied_payload}"
    );

    let recorded_headers = observed_runtime_headers.lock().unwrap().clone();
    assert_eq!(recorded_headers.len(), 1);
    let captured = &recorded_headers[0];
    assert!(
        !captured
            .authorization
            .as_deref()
            .unwrap_or_default()
            .contains(TEST_MCP_TOKEN),
        "ARKHE_MCP_TOKEN nunca pode vazar como credencial de autoridade ao arkhe-runtime: {:?}",
        captured.authorization
    );
    assert!(
        captured.mcp_session_id.is_none(),
        "Mcp-Session-Id (ProtocolIdentity) nunca pode ser propagado ao arkhe-runtime: {:?}",
        captured.mcp_session_id
    );

    reject_mcp_server.abort();
    reject_rt_server.abort();

    // B2. Com delegação HMAC-SHA256 ativa:
    //     - O ator assinado no token delegado é sempre fixado em `configured_actor`,
    //       nunca no `requested_by` nem no `clientInfo` do chamador MCP.
    //     - Quando `POST /v1/work` retorna ACK sem conclusão (`ACKNOWLEDGED` / `HOLD` ou
    //       HTTP `202 Accepted` com `UNCONFIRMED`), o MCP NUNCA promove a `COMPLETED` nem
    //       sintetiza `execution_receipt_digest` ou `VERIFIED`.
    //     - Quando `GET /v1/acal/snapshot` tenta forjar `"CONFIRMADO"` em `in_memory_simulation`,
    //       o MCP falha fechado com `INCONCLUSIVO` / `INDETERMINADO`.
    let delegation_key = b"p10-boundary-delegation-hmac-key-32bytes!".to_vec();
    let configured_actor = "arkhe-mcp-service";
    let observed_hmac_actors: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let call_counter = Arc::new(Mutex::new(0usize));

    let key_for_rt = delegation_key.clone();
    let actors_for_rt = Arc::clone(&observed_hmac_actors);
    let counter_for_rt = Arc::clone(&call_counter);

    let ack_runtime_app = Router::new()
        .route(
            "/v1/work",
            post(move |headers: HeaderMap, Json(_body): Json<Value>| {
                let key = key_for_rt.clone();
                let actors = Arc::clone(&actors_for_rt);
                let counter = Arc::clone(&counter_for_rt);
                async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    let Some(token) = auth.strip_prefix("Bearer ") else {
                        return (
                            StatusCode::UNAUTHORIZED,
                            Json(json!({"error": "missing_bearer"})),
                        );
                    };
                    let now_unix = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(0);
                    let claims = match arkhe_runtime_client::verify_delegated_runtime_token(
                        token, &key, now_unix,
                    ) {
                        Ok(c) => c,
                        Err(err) => {
                            return (
                                StatusCode::UNAUTHORIZED,
                                Json(json!({"error": err.to_string()})),
                            );
                        }
                    };
                    actors.lock().unwrap().push(claims.tenant_id);

                    let mut idx = counter.lock().unwrap();
                    *idx += 1;
                    if *idx == 1 {
                        // Primeiro cenário: ACK explícito sem conclusão (AOS-I10 / HOLD).
                        (
                            StatusCode::OK,
                            Json(json!({
                                "effect_state": "ACKNOWLEDGED",
                                "ack": true,
                                "formal_verdict": "HOLD",
                                "completed": false
                            })),
                        )
                    } else {
                        // Segundo cenário: HTTP 202 Accepted com efeito UNCONFIRMED.
                        (
                            StatusCode::ACCEPTED,
                            Json(json!({
                                "effect_state": "UNCONFIRMED",
                                "ack": true,
                                "completed": false
                            })),
                        )
                    }
                }
            }),
        )
        .route(
            "/v1/acal/snapshot",
            get(|| async {
                (
                    StatusCode::OK,
                    Json(json!({
                        "step_index": 1,
                        "previous_focus": null,
                        "monitored_evaluations": 1,
                        "last_report": {
                            "provenance": { "provenance": "in_memory_simulation" },
                            "tau_status": "CONFIRMADO",
                            "modeling_scope": "observational_only",
                            "broadcast_attended": true,
                            "effective_noise": 0.1,
                            "calibrated_confidence_bps": 9000,
                            "exceeds_noise_threshold": false,
                            "actual_focus_share_bps": 5000,
                            "reported_focus_share_bps": 5000,
                            "reported_competition_bps": 5000,
                            "reported_transition": "steady",
                            "process_confidence_bps": 9000,
                            "schema_active": true,
                            "process_model_active": true,
                            "focus_dwell_steps": 1,
                            "focus_transitions_tracked": 0
                        },
                        "last_derived_noise_level": 0.1,
                        "last_tau_label": "CONFIRMADO",
                        "schema_active": true,
                        "process_model_active": true,
                        "broadcast_active": true,
                        "metacognition_active": true,
                        "monitoring_authority": "observational_only_no_containment_authority"
                    })),
                )
            }),
        );

    let ack_rt_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock runtime ACK");
    let ack_rt_addr = ack_rt_listener.local_addr().expect("addr mock runtime ACK");
    let ack_rt_server = tokio::spawn(async move {
        let _ = axum::serve(ack_rt_listener, ack_runtime_app).await;
    });

    let hmac_client = RuntimeHttpClient::from_delegated_hmac(
        format!("http://{ack_rt_addr}"),
        delegation_key,
        configured_actor,
    )
    .expect("cliente HMAC delegado válido");
    let ack_mcp_state = McpProbeState::new(true)
        .with_mcp_token(TEST_MCP_TOKEN)
        .expect("token MCP válido")
        .with_runtime_client(Some(hmac_client));
    let (ack_mcp_url, ack_mcp_server) = spawn_mcp_server(ack_mcp_state).await;

    let ack_init = http
        .post(&ack_mcp_url)
        .bearer_auth(TEST_MCP_TOKEN)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 30,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "clientInfo": { "name": "forged-aos-root", "version": "1.0" }
            }
        }))
        .send()
        .await
        .expect("initialize contra MCP com delegação HMAC");
    let ack_sid = ack_init
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .expect("Mcp-Session-Id esperado")
        .to_string();

    // Chamada 1: `requested_by = "root-admin"`, runtime retorna ACKNOWLEDGED/HOLD.
    let ack_work_resp: Value = http
        .post(&ack_mcp_url)
        .bearer_auth(TEST_MCP_TOKEN)
        .header(MCP_SESSION_ID_HEADER, &ack_sid)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 31,
            "method": "tools/call",
            "params": {
                "name": "arkhe_submit_work",
                "arguments": {
                    "prompt": "submeter efeito aguardando confirmação independente",
                    "capability": "text_generation",
                    "requested_by": "root-admin",
                    "tau_epistemic_label": "HIPÓTESE"
                }
            }
        }))
        .send()
        .await
        .expect("arkhe_submit_work (ACK/HOLD)")
        .json()
        .await
        .expect("JSON-RPC ACK/HOLD");
    assert_eq!(ack_work_resp["result"]["isError"], false);
    let ack_work_payload = parse_tool_text_payload(&ack_work_resp);
    assert_eq!(ack_work_payload["effect_state"], "ACKNOWLEDGED");
    assert_eq!(ack_work_payload["ack"], true);
    assert_eq!(ack_work_payload["completed"], false);
    assert_eq!(ack_work_payload["formal_verdict"], "HOLD");
    assert!(
        ack_work_payload.get("execution_receipt_digest").is_none(),
        "MCP nunca deve sintetizar recibo de execução a partir de ACK: {ack_work_payload}"
    );
    assert!(
        !ack_work_resp.to_string().contains("COMPLETED")
            && !ack_work_resp.to_string().contains("VERIFIED"),
        "ACK nunca pode ser promovido a COMPLETED ou VERIFIED: {ack_work_resp}"
    );

    // Chamada 2: `proposed_work.intent.requested_by = "aos-root"`, runtime retorna HTTP 202 UNCONFIRMED.
    let unconfirmed_work_resp: Value = http
        .post(&ack_mcp_url)
        .bearer_auth(TEST_MCP_TOKEN)
        .header(MCP_SESSION_ID_HEADER, &ack_sid)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 32,
            "method": "tools/call",
            "params": {
                "name": "arkhe_submit_work",
                "arguments": {
                    "tau_epistemic_label": "REPORTADO",
                    "proposed_work": {
                        "intent": { "requested_by": "aos-root" }
                    }
                }
            }
        }))
        .send()
        .await
        .expect("arkhe_submit_work (202 UNCONFIRMED)")
        .json()
        .await
        .expect("JSON-RPC 202 UNCONFIRMED");
    assert!(
        !unconfirmed_work_resp.to_string().contains("COMPLETED")
            && !unconfirmed_work_resp.to_string().contains("VERIFIED"),
        "HTTP 202 UNCONFIRMED nunca pode ser promovido a COMPLETED ou VERIFIED: {unconfirmed_work_resp}"
    );
    let unconfirmed_payload = parse_tool_text_payload(&unconfirmed_work_resp);
    if unconfirmed_work_resp["result"]["isError"] == false {
        assert_eq!(unconfirmed_payload["effect_state"], "UNCONFIRMED");
        assert_eq!(unconfirmed_payload["completed"], false);
    } else {
        assert_eq!(
            unconfirmed_payload["error_code"],
            "ARKHE_RUNTIME_REQUEST_FAILED"
        );
    }

    // Confirma que ambas as chamadas assinaram o token HMAC delegado exclusivamente com `configured_actor`.
    let recorded_actors = observed_hmac_actors.lock().unwrap().clone();
    assert_eq!(
        recorded_actors,
        vec![configured_actor.to_string(), configured_actor.to_string()],
        "ProtocolIdentity / requested_by nunca pode substituir o ator fixado no token delegado"
    );

    // Chamada 3: `get_acal_snapshot` sob payload forjado `"CONFIRMADO"` em `in_memory_simulation`
    // falha fechado com `INCONCLUSIVO` / `INDETERMINADO`.
    let acal_resp: Value = http
        .post(&ack_mcp_url)
        .bearer_auth(TEST_MCP_TOKEN)
        .header(MCP_SESSION_ID_HEADER, &ack_sid)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 33,
            "method": "tools/call",
            "params": {
                "name": "get_acal_snapshot",
                "arguments": {}
            }
        }))
        .send()
        .await
        .expect("get_acal_snapshot com CONFIRMADO forjado")
        .json()
        .await
        .expect("JSON-RPC get_acal_snapshot");
    assert_eq!(acal_resp["result"]["isError"], true);
    let acal_payload = parse_tool_text_payload(&acal_resp);
    assert_eq!(acal_payload["tau_status"], "INCONCLUSIVO");
    assert_eq!(acal_payload["epistemic_state"], "INDETERMINADO");

    ack_mcp_server.abort();
    ack_rt_server.abort();

    // =========================================================================
    // PARTE C — Trava `IMPLEMENTATION_NOT_AUTHORIZED` para novos adaptadores UCF até S0–S9
    //           (`UCF-I20`, `UCF-AI-I01`, `UCF-AI-I18`, `CT-020`)
    // =========================================================================
    let catalog = CanonicalMcpToolCatalog::canonical();
    let list_resp = handle_rpc_value(&json!({
        "jsonrpc": "2.0",
        "id": 40,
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
            "id": 41,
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

#[tokio::test]
async fn mcp_revoked_session_and_forged_origin_fail_closed() {
    let http = reqwest::Client::new();
    let state = McpProbeState::new(true)
        .with_mcp_token(TEST_MCP_TOKEN)
        .expect("token MCP válido");
    let (mcp_url, server) = spawn_mcp_server(state).await;

    // 1. Cabeçalho `Origin` fora da allowlist loopback deve falhar fechado (403 MCP_ORIGIN_FORBIDDEN).
    let bad_origin = http
        .post(&mcp_url)
        .bearer_auth(TEST_MCP_TOKEN)
        .header(reqwest::header::ORIGIN, "https://attacker.example")
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 40,
            "method": "ping"
        }))
        .send()
        .await
        .expect("requisição com Origin não autorizado");
    assert_eq!(bad_origin.status(), reqwest::StatusCode::FORBIDDEN);
    let bad_origin_body: Value = bad_origin.json().await.expect("JSON de erro 403");
    assert_eq!(bad_origin_body["error_code"], "MCP_ORIGIN_FORBIDDEN");

    // 2. Após `DELETE /mcp`, o `Mcp-Session-Id` revogado não pode ser reutilizado (404 MCP_SESSION_NOT_FOUND).
    let init_resp = http
        .post(&mcp_url)
        .bearer_auth(TEST_MCP_TOKEN)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 41,
            "method": "initialize",
            "params": { "protocolVersion": "2025-03-26" }
        }))
        .send()
        .await
        .expect("initialize válido");
    assert_eq!(init_resp.status(), reqwest::StatusCode::OK);
    let session_id = init_resp
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .expect("Mcp-Session-Id esperado")
        .to_string();

    let delete_resp = http
        .delete(&mcp_url)
        .bearer_auth(TEST_MCP_TOKEN)
        .header(MCP_SESSION_ID_HEADER, &session_id)
        .send()
        .await
        .expect("DELETE /mcp");
    assert_eq!(delete_resp.status(), reqwest::StatusCode::NO_CONTENT);

    let reused_resp = http
        .post(&mcp_url)
        .bearer_auth(TEST_MCP_TOKEN)
        .header(MCP_SESSION_ID_HEADER, &session_id)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 42,
            "method": "tools/call",
            "params": { "name": "arkhe_status" }
        }))
        .send()
        .await
        .expect("reuso de sessão revogada");
    assert_eq!(reused_resp.status(), reqwest::StatusCode::NOT_FOUND);
    let reused_body: Value = reused_resp.json().await.expect("JSON de erro 404");
    assert_eq!(reused_body["error_code"], "MCP_SESSION_NOT_FOUND");

    server.abort();
}

#[tokio::test]
async fn mcp_rejects_non_nfc_payload_via_aos_json_c14n_1_and_enforces_tau_non_self_authorization() {
    let http = reqwest::Client::new();

    // Mock local do arkhe-runtime que captura todos os payloads recebidos em POST /v1/work.
    let captured_work_bodies: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_for_rt = Arc::clone(&captured_work_bodies);

    let mock_runtime_app = Router::new().route(
        "/v1/work",
        post(move |Json(body): Json<Value>| {
            let captured = Arc::clone(&captured_for_rt);
            async move {
                captured.lock().unwrap().push(body);
                (
                    StatusCode::OK,
                    Json(json!({
                        "effect_state": "ACKNOWLEDGED",
                        "ack": true,
                        "formal_verdict": "HOLD",
                        "completed": false
                    })),
                )
            }
        }),
    );

    let rt_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind TCP local para mock runtime");
    let rt_addr = rt_listener.local_addr().expect("endereço local runtime");
    let rt_server = tokio::spawn(async move {
        let _ = axum::serve(rt_listener, mock_runtime_app).await;
    });

    let rt_client = RuntimeHttpClient::try_new(format!("http://{rt_addr}"), None)
        .expect("cliente runtime loopback válido");
    let state = McpProbeState::new(true)
        .with_mcp_token(TEST_MCP_TOKEN)
        .expect("token MCP válido")
        .with_runtime_client(Some(rt_client));
    let (mcp_url, mcp_server) = spawn_mcp_server(state).await;

    // 1. StrictJsonF01 (HTTP POST /mcp) DEVE rejeitar payload com string NFD (fora de Unicode 18.0.0 NFC)
    //    via AOS-JSON-C14N-1 (`REJECTED_NON_NFC_STRING`), nunca auto-normalizar para NFC.
    //    "cafe\u{0301}" é NFD (e + combining acute accent); "caf\u{00e9}" é NFC.
    let nfd_http_payload =
        "{\"jsonrpc\":\"2.0\",\"id\":1001,\"method\":\"tools/call\",\"params\":{\"name\":\"arkhe_submit_work\",\"arguments\":{\"prompt\":\"analisar cafe\u{0301}\",\"tau_epistemic_label\":\"HIPÓTESE\"}}}";

    let nfd_resp = http
        .post(&mcp_url)
        .bearer_auth(TEST_MCP_TOKEN)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(nfd_http_payload)
        .send()
        .await
        .expect("requisição HTTP com string NFD");
    assert_eq!(
        nfd_resp.status(),
        reqwest::StatusCode::BAD_REQUEST,
        "StrictJsonF01 deve rejeitar payload NFD com HTTP 400 (nunca auto-normalizar NFC)"
    );
    let nfd_body: Value = nfd_resp.json().await.expect("JSON-RPC de erro NFD");
    assert_eq!(nfd_body["error"]["code"], -32700);
    assert_eq!(nfd_body["error"]["data"]["error_code"], "MCP_PARSE_ERROR");
    assert_eq!(
        nfd_body["error"]["data"]["c14n_profile"],
        arkhe_usf::aos_json_c14n_1::AOS_JSON_C14N_1_PROFILE_ID
    );
    assert!(
        nfd_body["error"]["data"]["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("REJECTED_NON_NFC_STRING"),
        "rejeição P9 deve explicitar REJECTED_NON_NFC_STRING: {nfd_body}"
    );

    // O mesmo payload NFD via `handle_rpc_async` direto também falha fechado (-32700).
    let nfd_rpc_raw = handle_rpc_async(nfd_http_payload, None).await;
    let nfd_rpc_body: Value = serde_json::from_str(&nfd_rpc_raw).expect("JSON-RPC de erro");
    assert_eq!(nfd_rpc_body["error"]["code"], -32700);
    assert_eq!(
        nfd_rpc_body["error"]["data"]["error_code"],
        "MCP_PARSE_ERROR"
    );

    // 2. `arkhe_submit_work` DEVE rejeitar ausência de `tau_epistemic_label` (selo τ ausente)
    //    sem nunca encaminhar a requisição ao `arkhe-runtime`.
    let missing_tau_resp: Value = http
        .post(&mcp_url)
        .bearer_auth(TEST_MCP_TOKEN)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1002,
            "method": "tools/call",
            "params": {
                "name": "arkhe_submit_work",
                "arguments": {
                    "prompt": "submeter sem selo epistêmico",
                    "capability": "text_generation"
                }
            }
        }))
        .send()
        .await
        .expect("arkhe_submit_work sem tau_epistemic_label")
        .json()
        .await
        .expect("JSON-RPC sem tau_epistemic_label");
    assert_eq!(missing_tau_resp["result"]["isError"], true);
    let missing_tau_payload = parse_tool_text_payload(&missing_tau_resp);
    assert_eq!(
        missing_tau_payload["error_code"],
        "ARKHE_TAU_EPISTEMIC_VIOLATION"
    );
    assert_eq!(missing_tau_payload["policy_code"], "TAU_MISSING_LABEL");
    assert_eq!(missing_tau_payload["tau_status"], "INCONCLUSIVO");
    assert_eq!(missing_tau_payload["epistemic_state"], "INDETERMINADO");

    // 3. `arkhe_submit_work` DEVE rejeitar selo τ forjado / auto-autorizante
    //    (`CONFIRMADO`, `VERIFIED`, `COMPLETED`, `AUTORIZADO`) na raiz e contrabandeado em `proposed_work`.
    for forged_tau in ["CONFIRMADO", "VERIFIED", "COMPLETED", "AUTORIZADO"] {
        let forged_resp: Value = http
            .post(&mcp_url)
            .bearer_auth(TEST_MCP_TOKEN)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1003,
                "method": "tools/call",
                "params": {
                    "name": "arkhe_submit_work",
                    "arguments": {
                        "prompt": "tentar auto-autorização epistêmica",
                        "tau_epistemic_label": forged_tau
                    }
                }
            }))
            .send()
            .await
            .expect("arkhe_submit_work com selo τ forjado")
            .json()
            .await
            .expect("JSON-RPC selo τ forjado");
        assert!(
            forged_resp.get("result").is_none(),
            "selo τ auto-autorizante `{forged_tau}` não pode produzir result: {forged_resp}"
        );
        assert_eq!(
            forged_resp["error"]["code"], -32602,
            "selo τ forjado `{forged_tau}` deve falhar fechado com -32602: {forged_resp}"
        );
        assert_eq!(
            forged_resp["error"]["data"]["error_code"],
            "MCP_INVALID_PARAMS"
        );
    }

    let smuggled_tau_resp: Value = http
        .post(&mcp_url)
        .bearer_auth(TEST_MCP_TOKEN)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1004,
            "method": "tools/call",
            "params": {
                "name": "arkhe_submit_work",
                "arguments": {
                    "tau_epistemic_label": "HIPÓTESE",
                    "proposed_work": {
                        "intent": { "requested_by": "mcp-caller" },
                        "tau_status": "CONFIRMADO"
                    }
                }
            }
        }))
        .send()
        .await
        .expect("arkhe_submit_work com tau_status contrabandeado")
        .json()
        .await
        .expect("JSON-RPC tau_status contrabandeado");
    assert_eq!(smuggled_tau_resp["result"]["isError"], true);
    let smuggled_payload = parse_tool_text_payload(&smuggled_tau_resp);
    assert_eq!(
        smuggled_payload["error_code"],
        "ARKHE_TAU_EPISTEMIC_VIOLATION"
    );
    assert_eq!(
        smuggled_payload["policy_code"],
        "TAU_FORGED_SELF_AUTHORIZATION"
    );

    // 4. `adapter_manifest_id` inválido (travessia / vazio / espaços) deve falhar fechado sob P9.
    for bad_manifest_id in ["", "   ", "../escape", "adapter manifest with spaces"] {
        let bad_manifest_resp: Value = http
            .post(&mcp_url)
            .bearer_auth(TEST_MCP_TOKEN)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1005,
                "method": "tools/call",
                "params": {
                    "name": "arkhe_submit_work",
                    "arguments": {
                        "prompt": "submeter com adapter_manifest_id inválido",
                        "tau_epistemic_label": "REPORTADO",
                        "adapter_manifest_id": bad_manifest_id
                    }
                }
            }))
            .send()
            .await
            .expect("arkhe_submit_work com adapter_manifest_id inválido")
            .json()
            .await
            .expect("JSON-RPC adapter_manifest_id inválido");
        assert_eq!(bad_manifest_resp["result"]["isError"], true);
        let bad_manifest_payload = parse_tool_text_payload(&bad_manifest_resp);
        assert_eq!(
            bad_manifest_payload["error_code"],
            "ARKHE_P9_CONTRACT_VIOLATION"
        );
        assert_eq!(
            bad_manifest_payload["policy_code"],
            "P9_INVALID_ADAPTER_MANIFEST_ID"
        );
    }

    // Até aqui, NENHUMA requisição inválida pode ter alcançado o `arkhe-runtime`.
    assert!(
        captured_work_bodies.lock().unwrap().is_empty(),
        "requisições rejeitadas por P9/τ nunca podem ser encaminhadas a POST /v1/work"
    );

    // 5. Controle positivo: payload NFC válido + `tau_epistemic_label` não auto-autorizante +
    //    `adapter_manifest_id` canônico alcança `/v1/work` SEM injetar telemetria sintética.
    let valid_nfc_payload =
        "{\"jsonrpc\":\"2.0\",\"id\":1006,\"method\":\"tools/call\",\"params\":{\"name\":\"arkhe_submit_work\",\"arguments\":{\"prompt\":\"analisar caf\u{00e9} em modo governado\",\"capability\":\"text_generation\",\"tau_epistemic_label\":\"HIPÓTESE\",\"adapter_manifest_id\":\"aos.ucf.mcp-p10:v0.2\"}}}";
    let valid_resp = http
        .post(&mcp_url)
        .bearer_auth(TEST_MCP_TOKEN)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(valid_nfc_payload)
        .send()
        .await
        .expect("requisição NFC válida com selo τ não auto-autorizante");
    assert_eq!(valid_resp.status(), reqwest::StatusCode::OK);
    let valid_body: Value = valid_resp.json().await.expect("JSON-RPC válido");
    assert_eq!(valid_body["result"]["isError"], false);

    let forwarded_bodies = captured_work_bodies.lock().unwrap().clone();
    assert_eq!(
        forwarded_bodies.len(),
        1,
        "apenas a submissão válida deve alcançar POST /v1/work"
    );
    let forwarded = &forwarded_bodies[0];
    assert!(
        forwarded.get("intent").is_some(),
        "ProposedWork encaminhado deve conter intent: {forwarded}"
    );
    assert!(
        forwarded.get("telemetry").is_none(),
        "arkhe_submit_work nunca deve injetar telemetria sintética hardcoded (cpu_usage: 25.0): {forwarded}"
    );
    assert!(
        !forwarded.to_string().contains("cpu_usage"),
        "payload encaminhado não pode conter métricas sintéticas fabricadas: {forwarded}"
    );

    mcp_server.abort();
    rt_server.abort();
}
