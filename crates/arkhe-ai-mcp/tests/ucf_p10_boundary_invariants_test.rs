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
use arkhe_ai_mcp::server::{
    AdapterManifestError, McpServer, ARKHE_MCP_ADAPTER_MANIFEST_PATH_ENV,
    EMBEDDED_MCP_ADAPTER_MANIFEST_V02_JSON,
};
use arkhe_ai_mcp::session::MCP_SESSION_ID_HEADER;
use arkhe_usf::aos_json_c14n_1::parse_aos_json_c14n_1_bytes;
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
    parse_aos_json_c14n_1_bytes(raw.as_bytes(), true)
        .expect("AOS-UCF-CONFORMANCE-MATRIX-v0.1.json deve obedecer AOS-JSON-C14N-1")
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

struct GuardedBrokerTestFixture {
    broker: Arc<arkhe_usf::execution_broker::ExecutionBroker>,
    approver_key: ed25519_dalek::SigningKey,
    seq: std::sync::atomic::AtomicU64,
}

impl GuardedBrokerTestFixture {
    fn new() -> Self {
        use arkhe_usf::execution_broker::{
            compute_capability_digest, compute_delegation_chain_digest, ArkheCapability,
            DeterministicClock, ExecutionBroker,
        };
        use ed25519_dalek::SigningKey;
        use std::sync::atomic::AtomicU64;

        const BASE_PHYSICAL_MS: u64 = 1_767_000_000_000;
        const TARGET_RESOURCE: &str = "mcp:arkhe-runtime:/v1/work";
        const ACTION_NAME: &str = "arkhe_submit_work";

        let clock = Arc::new(DeterministicClock::with_physical_ms(
            1_000,
            BASE_PHYSICAL_MS,
        ));
        let broker_key = SigningKey::from_bytes(&[0x51; 32]);
        let approver_key = SigningKey::from_bytes(&[0x62; 32]);
        let mut broker = ExecutionBroker::with_signing_key(
            "broker.arkhe-ai-mcp.integration.test",
            "broker-ed25519-mcp-int-k01",
            broker_key,
            1,
            clock,
        );
        broker.register_approver_key("human-approver-mcp-k01", approver_key.verifying_key());

        let mut cap = ArkheCapability {
            capability_id: "cap-mcp-guarded-work".to_string(),
            capability_digest: String::new(),
            issuer_id: "issuer.arkhe-os.p9".to_string(),
            subject_id: "agent.mcp.executor".to_string(),
            target_resource: TARGET_RESOURCE.to_string(),
            allowed_actions: vec![ACTION_NAME.to_string()],
            max_uses: 64,
            revocation_epoch: 1,
            monotonic_deadline_ns: 10_000_000_000,
            wall_clock_expires_at: "2099-01-01T00:00:00Z".to_string(),
            max_wall_clock_skew_ns: 5_000_000_000,
            parent_capability_id: None,
            delegation_depth: 0,
            max_delegation_depth: 2,
            delegation_chain_digest: String::new(),
        };
        let cap_digest = compute_capability_digest(&cap).expect("digest da capacidade");
        cap.capability_digest = cap_digest.clone();
        cap.delegation_chain_digest = compute_delegation_chain_digest(None, &cap_digest);
        broker
            .register_capability(cap)
            .expect("registrar capacidade no ExecutionBroker");

        Self {
            broker: Arc::new(broker),
            approver_key,
            seq: AtomicU64::new(1),
        }
    }

    fn broker(&self) -> Arc<arkhe_usf::execution_broker::ExecutionBroker> {
        Arc::clone(&self.broker)
    }

    fn make_bundle(&self, tag: &str) -> arkhe_ai_mcp::GuardedExternalEffectBundle {
        use arkhe_usf::canonical::sha256_digest;
        use arkhe_usf::contracts::{
            compute_aos_intent_k_idem, AgiProtocolDispatchEnvelope, AosCausalityRecord,
            AosIdentityBindingRecord, AosIntentRecord, AosRiskTier, AuthTokenReference,
            CausalFrontierRef, CausalOrderBasis, EffectLedgerRef, GenerationFencingGuard,
            HybridLogicalClock, IdempotencyKeyDerivation, IdentityBindingScope,
            IdentityBindingScopeKind, IdentityLifecycleState, ImmutableCoreContractRefs,
            OutboxStatus, ProtocolIdentityClaim, ProtocolIdentityType, TraceCorrelation,
            TransactionalOutboxRecord, AOS_CAUSALITY_CONTRACT_ID, AOS_CAUSALITY_SCHEMA_VERSION,
            AOS_CORE_AUTH_CONTRACT_ID, AOS_CORE_EFFECT_CONTRACT_ID,
            AOS_IDENTITY_BINDING_CONTRACT_ID, AOS_IDENTITY_BINDING_SCHEMA_VERSION,
            AOS_INTENT_CONTRACT_ID, AOS_INTENT_K_IDEM_DOMAIN_SEPARATOR, AOS_INTENT_SCHEMA_VERSION,
            USF_FREEZE_GATE_CODE,
        };
        use arkhe_usf::execution_broker::{
            compute_arguments_digest, sign_approval_reference, AosDispatchRequest,
            ProcessStartIdentity,
        };
        use std::sync::atomic::Ordering;

        const BASE_PHYSICAL_MS: u64 = 1_767_000_000_000;
        const TARGET_RESOURCE: &str = "mcp:arkhe-runtime:/v1/work";
        const ACTION_NAME: &str = "arkhe_submit_work";

        let n = self.seq.fetch_add(1, Ordering::SeqCst);
        let hlc_ms = BASE_PHYSICAL_MS + n;
        let proc_id = ProcessStartIdentity {
            pid: 9042,
            start_time_ns: 1_200_000_000,
            boot_id: "boot-arkhe-mcp-int-01".to_string(),
            uid: 1000,
            gid: 1000,
            binary_hash: sha256_digest(b"/opt/arkhe/bin/arkhe-mcp"),
        };
        let request_id = format!("req-mcp-{tag}-{n}");
        let decision_id = format!("dec-mcp-{tag}-{n}");
        let nonce = format!("nonce-mcp-{tag}-{n}");
        let dispatch_args = json!({
            "action": ACTION_NAME,
            "target": TARGET_RESOURCE,
            "tag": tag,
            "seq": n
        });
        let args_digest = compute_arguments_digest(&dispatch_args).expect("digest dos argumentos");
        let approval = Some(
            sign_approval_reference(
                &request_id,
                args_digest,
                TARGET_RESOURCE,
                ACTION_NAME,
                10_000_000_000,
                "human.operator.p9.mcp",
                "human-approver-mcp-k01",
                &self.approver_key,
            )
            .expect("assinar aprovação humana P9"),
        );
        let decision = self
            .broker
            .issue_auth_decision(
                "cap-mcp-guarded-work",
                &decision_id,
                &request_id,
                ACTION_NAME,
                &dispatch_args,
                &nonce,
                proc_id.clone(),
                true,
                approval.clone(),
            )
            .expect("emitir AosAuthDecision");
        let dispatch = AosDispatchRequest {
            contract_version: decision.contract_version.clone(),
            request_id: decision.request_id.clone(),
            decision_id: decision.decision_id.clone(),
            capability_id: decision.capability_id.clone(),
            capability_digest: decision.capability_digest.clone(),
            revocation_epoch: decision.revocation_epoch,
            action: decision.action.clone(),
            target_resource: decision.target_resource.clone(),
            nonce: decision.nonce.clone(),
            arguments: dispatch_args,
            process_start_identity: proc_id.clone(),
            approval_reference: approval,
        };
        let binding_id = format!("bind-p8-mcp-{tag}-{n}");
        let causality_record_id = format!("caus-p7-mcp-{hlc_ms}-{n}");
        let intent_id = format!("intent-p6-mcp-{tag}-{n}");
        let lineage_id = "lineage:arkhe-ai-mcp:integration-test".to_string();
        let destination_id = format!("dest:arkhe-runtime:{TARGET_RESOURCE}");
        let k_idem_digest = compute_aos_intent_k_idem(
            &intent_id,
            &lineage_id,
            TARGET_RESOURCE,
            ACTION_NAME,
            &destination_id,
        )
        .expect("derivar K_idem");

        let envelope = Some(AgiProtocolDispatchEnvelope {
            freeze_gate: USF_FREEZE_GATE_CODE.to_string(),
            require_human_boundary: true,
            observed_physical_ms: hlc_ms,
            identity_binding: AosIdentityBindingRecord {
                schema_version: AOS_IDENTITY_BINDING_SCHEMA_VERSION.to_string(),
                contract_id: AOS_IDENTITY_BINDING_CONTRACT_ID.to_string(),
                binding_id: binding_id.clone(),
                canonical_agent_id: "agent.mcp.executor".to_string(),
                protocol_identities: vec![ProtocolIdentityClaim {
                    identity_type: ProtocolIdentityType::SpiffeX509Svid,
                    identity_value: "spiffe://arkhe.prod/ns/mcp/sa/executor".to_string(),
                    verification_method: "SPIRE_X509_BUNDLE_VERIFY".to_string(),
                    claim_issuer: "spiffe://arkhe.prod/spire-server".to_string(),
                    trust_domain: "arkhe.prod".to_string(),
                    validity_not_before_utc: "2026-01-01T00:00:00Z".to_string(),
                    validity_not_after_utc: "2028-01-01T00:00:00Z".to_string(),
                    artifact_digest: Some(sha256_digest(b"mcp-svid-int-test")),
                }],
                binding_lifecycle_state: IdentityLifecycleState::VerifiedInScope,
                grants_arkhe_authority: false,
                authority_token_ref: Some(AuthTokenReference {
                    auth_contract_id: AOS_CORE_AUTH_CONTRACT_ID.to_string(),
                    auth_decision_id: decision_id.clone(),
                    auth_capability_id: "cap-mcp-guarded-work".to_string(),
                    auth_decision_digest: sha256_digest(decision_id.as_bytes()),
                }),
                workload_attestation_ref: Some("rats://verifier/mcp-int".to_string()),
                device_attestation_ref: None,
                key_possession_proof_ref: format!("proof:ed25519:{binding_id}"),
                binding_policy_id: "ucf-binding-policy-mcp-v1".to_string(),
                binding_policy_version: "1.0.0".to_string(),
                binding_revocation_epoch: 1,
                issued_at_utc: "2026-01-01T00:00:00Z".to_string(),
                expires_at_utc: "2028-01-01T00:00:00Z".to_string(),
                binding_scope: Some(IdentityBindingScope {
                    scope_kind: IdentityBindingScopeKind::Scoped,
                    scope_id: "scope:mcp:int-test".to_string(),
                    allowed_target_resources: vec![TARGET_RESOURCE.to_string()],
                }),
                immutable_contract_refs: ImmutableCoreContractRefs::canonical(),
            },
            causality: AosCausalityRecord {
                schema_version: AOS_CAUSALITY_SCHEMA_VERSION.to_string(),
                contract_id: AOS_CAUSALITY_CONTRACT_ID.to_string(),
                causality_record_id: causality_record_id.clone(),
                event_ref: format!("evt-p7-mcp-{hlc_ms}-{n}"),
                consistency_domain: "domain.arkhe.mcp.int".to_string(),
                hlc: HybridLogicalClock {
                    hlc_physical_ms: hlc_ms,
                    hlc_logical_counter: n,
                    hlc_node_id: "node-p7-mcp-int".to_string(),
                    max_physical_drift_ms: 60_000,
                },
                causal_frontier_ref: CausalFrontierRef {
                    frontier_id: "frontier-mcp-int".to_string(),
                    frontier_digest: sha256_digest(format!("frontier:{tag}:{n}").as_bytes()),
                    replica_count: 1,
                },
                causal_parent_event_ids: vec!["evt-p7-parent-int".to_string()],
                causal_order_basis: CausalOrderBasis::HlcAndParents,
                trace_correlation: TraceCorrelation {
                    correlation_id: format!("corr-p7-mcp-{hlc_ms}-{n}"),
                    trace_id: "0123456789abcdef0123456789abcdef".to_string(),
                    span_id: "0123456789abcdef".to_string(),
                },
                trace_correlation_implies_causal_order: false,
                observed_wall_time_utc: None,
                immutable_contract_refs: ImmutableCoreContractRefs::canonical(),
            },
            intent: AosIntentRecord {
                schema_version: AOS_INTENT_SCHEMA_VERSION.to_string(),
                contract_id: AOS_INTENT_CONTRACT_ID.to_string(),
                intent_id: intent_id.clone(),
                lineage_id: lineage_id.clone(),
                destination_id: destination_id.clone(),
                risk_tier: AosRiskTier::R2,
                k_idem: IdempotencyKeyDerivation {
                    domain_separator: AOS_INTENT_K_IDEM_DOMAIN_SEPARATOR.to_string(),
                    intent_id,
                    lineage_id,
                    target_resource_id: TARGET_RESOURCE.to_string(),
                    target_action_id: ACTION_NAME.to_string(),
                    destination_id,
                    k_idem_digest,
                },
                outbox_record: TransactionalOutboxRecord {
                    outbox_id: format!("outbox-p6-mcp-{tag}-{n}"),
                    local_tx_id: format!("tx-local-p6-mcp-{tag}-{n}"),
                    outbox_status: OutboxStatus::HandoffReady,
                    atomic_with_local_state: true,
                    durable_fsync_confirmed: true,
                    committed_at_utc: "2026-12-29T12:00:02Z".to_string(),
                },
                identity_binding_ref: binding_id,
                causality_record_ref: causality_record_id,
                auth_decision_ref: decision_id,
                effect_ledger_ref: EffectLedgerRef {
                    effect_contract_id: AOS_CORE_EFFECT_CONTRACT_ID.to_string(),
                    effect_intent_ref: format!("eff-intent-p6-mcp-{tag}-{n}"),
                },
                redefines_effect_states: false,
                fencing_guard: GenerationFencingGuard {
                    generation_epoch: 1,
                    fencing_token_id: "fence-token-mcp-gen-1".to_string(),
                    fencing_scope_resource_id: TARGET_RESOURCE.to_string(),
                    allow_stale_generation: false,
                },
                immutable_contract_refs: ImmutableCoreContractRefs::canonical(),
            },
        });

        arkhe_ai_mcp::GuardedExternalEffectBundle {
            decision,
            dispatch,
            observed_process: proc_id,
            envelope,
        }
    }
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

    let reject_fixture = GuardedBrokerTestFixture::new();
    let unauth_rt_client = RuntimeHttpClient::try_new(
        format!("http://{reject_rt_addr}"),
        Some("wrong-runtime-credential".to_string()),
    )
    .expect("cliente runtime loopback válido")
    .with_execution_broker(reject_fixture.broker());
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

    let denied_bundle = reject_fixture.make_bundle("reject-401");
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
                    "capability": "text_generation",
                    "requested_by": "root-admin",
                    "tau_epistemic_label": "HIPÓTESE",
                    "guarded_effect": denied_bundle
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

    let ack_fixture = GuardedBrokerTestFixture::new();
    let hmac_client = RuntimeHttpClient::from_delegated_hmac(
        format!("http://{ack_rt_addr}"),
        delegation_key,
        configured_actor,
    )
    .expect("cliente HMAC delegado válido")
    .with_execution_broker(ack_fixture.broker());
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
    let ack_bundle = ack_fixture.make_bundle("ack-hold");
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
                    "tau_epistemic_label": "HIPÓTESE",
                    "guarded_effect": ack_bundle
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
    let unconfirmed_bundle = ack_fixture.make_bundle("unconfirmed-202");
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
                    },
                    "guarded_effect": unconfirmed_bundle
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
async fn mcp_boot_fails_closed_on_invalid_adapter_manifest_v02() {
    use std::process::{Command, Stdio};

    // 1. Controle positivo: manifesto embarcado do próprio servidor `arkhe-ai-mcp`
    //    passa integralmente na validação S0 (AOS-JSON-C14N-1) + S2 (schema P9 v0.2).
    let validated = McpServer::validate_embedded_manifest()
        .expect("AdapterManifest v0.2 embarcado do arkhe-ai-mcp deve ser válido");
    assert_eq!(validated.manifest.contract_version, "0.1.0");
    assert_eq!(validated.canonical_sha256_hex.len(), 64);
    assert_eq!(
        validated.manifest.recovery_profile.timeout_outcome,
        "UNCONFIRMED"
    );
    assert!(
        !validated
            .manifest
            .recovery_profile
            .acknowledgement_is_terminal
    );
    assert!(!validated.manifest.recovery_profile.blind_retry_allowed);
    assert_eq!(
        validated.manifest.recovery_profile.unknown_outcome,
        "UNCONFIRMED"
    );

    // Garante que o manifesto embarcado tem todas as 18 chaves raiz obrigatórias do schema P9.
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let schema_path = manifest_dir
        .join("../..")
        .join("docs/contracts/AOS-UCF-ADAPTER-MANIFEST-v0.2.schema.json");
    let schema_raw = std::fs::read_to_string(&schema_path)
        .expect("schema normativo AOS-UCF-ADAPTER-MANIFEST-v0.2 deve existir");
    let schema_val: Value =
        serde_json::from_str(&schema_raw).expect("schema v0.2 deve ser JSON válido");
    let embedded_val: Value =
        serde_json::from_str(EMBEDDED_MCP_ADAPTER_MANIFEST_V02_JSON).expect("manifesto JSON");
    let embedded_obj = embedded_val.as_object().expect("raiz objeto");
    for req in schema_val["required"]
        .as_array()
        .expect("required no schema v0.2")
    {
        let key = req.as_str().expect("string em required");
        assert!(
            embedded_obj.contains_key(key),
            "manifesto embarcado sem campo obrigatório `{key}` do schema v0.2"
        );
    }

    // 2. Violações estruturais P9 e de canonicalização AOS-JSON-C14N-1 devem falhar fechado no boot.
    let mut missing_recovery = embedded_val.clone();
    missing_recovery
        .as_object_mut()
        .unwrap()
        .remove("recovery_profile");

    let mut unknown_root_field = embedded_val.clone();
    unknown_root_field
        .as_object_mut()
        .unwrap()
        .insert("bypass_p9".to_string(), json!(true));

    let mut forbidden_envelope = embedded_val.clone();
    forbidden_envelope
        .as_object_mut()
        .unwrap()
        .insert("signature".to_string(), json!("forged"));

    let mut wrong_contract_version = embedded_val.clone();
    wrong_contract_version["contract_version"] = json!("0.2.0");

    let mut ack_terminal = embedded_val.clone();
    ack_terminal["recovery_profile"]["acknowledgement_is_terminal"] = json!(true);

    let mut blind_retry = embedded_val.clone();
    blind_retry["recovery_profile"]["blind_retry_allowed"] = json!(true);

    let mut completed_timeout = embedded_val.clone();
    completed_timeout["recovery_profile"]["timeout_outcome"] = json!("COMPLETED");

    let mut dup_evidence_refs = embedded_val.clone();
    dup_evidence_refs["identity_profiles"][0]["evidence_refs"] = json!([
        "urn:arkhe:evidence:mcp:identity:01",
        "urn:arkhe:evidence:mcp:identity:01"
    ]);

    let mut bad_digest = embedded_val.clone();
    bad_digest["adapter_identity"]["implementation_digest"] = json!("not-a-hex64-digest");

    let invalid_json_cases: Vec<(&str, Vec<u8>)> = vec![
        (
            "campo obrigatório ausente (recovery_profile)",
            serde_json::to_vec(&missing_recovery).unwrap(),
        ),
        (
            "campo desconhecido na raiz (additionalProperties: false)",
            serde_json::to_vec(&unknown_root_field).unwrap(),
        ),
        (
            "campo de envelope proibido no payload (signature)",
            serde_json::to_vec(&forbidden_envelope).unwrap(),
        ),
        (
            "contract_version divergente de 0.1.0",
            serde_json::to_vec(&wrong_contract_version).unwrap(),
        ),
        (
            "acknowledgement_is_terminal = true",
            serde_json::to_vec(&ack_terminal).unwrap(),
        ),
        (
            "blind_retry_allowed = true",
            serde_json::to_vec(&blind_retry).unwrap(),
        ),
        (
            "timeout_outcome = COMPLETED",
            serde_json::to_vec(&completed_timeout).unwrap(),
        ),
        (
            "evidence_refs duplicado (C14N-B02)",
            serde_json::to_vec(&dup_evidence_refs).unwrap(),
        ),
        (
            "implementation_digest inválido",
            serde_json::to_vec(&bad_digest).unwrap(),
        ),
        (
            "chave duplicada sob AOS-JSON-C14N-1",
            br#"{"manifest_id":"A","manifest_id":"B"}"#.to_vec(),
        ),
        (
            "BOM UTF-8 proibido sob AOS-JSON-C14N-1",
            [
                b"\xEF\xBB\xBF".as_slice(),
                EMBEDDED_MCP_ADAPTER_MANIFEST_V02_JSON.as_bytes(),
            ]
            .concat(),
        ),
    ];

    for (label, raw) in &invalid_json_cases {
        let err = McpServer::boot_with_manifest_bytes(raw)
            .expect_err(&format!("boot deve falhar fechado para: {label}"));
        assert!(
            matches!(
                err,
                AdapterManifestError::Canonicalization { .. }
                    | AdapterManifestError::SchemaViolation { .. }
            ),
            "erro inesperado para {label}: {err:?}"
        );
    }

    // 3. Consumidor real (binário `arkhe-mcp`): tanto HTTP quanto `--stdio` encerram com
    //    código diferente de zero e `FAIL_CLOSED` em stderr quando o manifesto v0.2 viola P9.
    let tmp_path = std::env::temp_dir().join(format!(
        "arkhe-mcp-invalid-manifest-{}-{}.json",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::write(&tmp_path, serde_json::to_vec(&ack_terminal).unwrap())
        .expect("gravar manifesto inválido temporário");

    let stdio_out = Command::new(env!("CARGO_BIN_EXE_arkhe-mcp"))
        .arg("--stdio")
        .env(ARKHE_MCP_ADAPTER_MANIFEST_PATH_ENV, &tmp_path)
        .stdin(Stdio::null())
        .output()
        .expect("executar arkhe-mcp --stdio com manifesto inválido");
    assert!(
        !stdio_out.status.success(),
        "arkhe-mcp --stdio deve falhar fechado no boot com manifesto inválido"
    );
    let stdio_stderr = String::from_utf8_lossy(&stdio_out.stderr);
    assert!(
        stdio_stderr.contains("FAIL_CLOSED") && !stdio_stderr.contains("panicked"),
        "stderr esperado com FAIL_CLOSED e sem pânico (--stdio): {stdio_stderr}"
    );

    let http_out = Command::new(env!("CARGO_BIN_EXE_arkhe-mcp"))
        .env_remove("LISTEN_FDS")
        .env_remove("LISTEN_PID")
        .env("ARKHE_MCP_ADDR", "127.0.0.1:0")
        .env(ARKHE_MCP_ADAPTER_MANIFEST_PATH_ENV, &tmp_path)
        .output()
        .expect("executar arkhe-mcp HTTP com manifesto inválido");
    assert!(
        !http_out.status.success(),
        "arkhe-mcp HTTP deve falhar fechado no boot com manifesto inválido"
    );
    let http_stderr = String::from_utf8_lossy(&http_out.stderr);
    assert!(
        http_stderr.contains("FAIL_CLOSED") && !http_stderr.contains("panicked"),
        "stderr esperado com FAIL_CLOSED e sem pânico (HTTP): {http_stderr}"
    );

    let _ = std::fs::remove_file(&tmp_path);

    // 4. Disciplina τ em `arkhe_submit_work`: nenhuma telemetria sintética fabricada quando
    //    `telemetry` é omitida pelo chamador, e `uncertainty_note` propaga o selo τ validado
    //    (`tau=HIPÓTESE`) e o `adapter_manifest_id` carregado no boot.
    let captured_work_body: Arc<Mutex<Option<Value>>> = Arc::new(Mutex::new(None));
    let capture_clone = Arc::clone(&captured_work_body);
    let tau_runtime_app = Router::new().route(
        "/v1/work",
        post(move |Json(body): Json<Value>| {
            let capture = Arc::clone(&capture_clone);
            async move {
                *capture.lock().unwrap() = Some(body);
                (
                    StatusCode::OK,
                    Json(json!({
                        "effect_state": "ACKNOWLEDGED",
                        "formal_verdict": "HOLD",
                        "completed": false
                    })),
                )
            }
        }),
    );
    let rt_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rt_addr = rt_listener.local_addr().unwrap();
    let rt_server = tokio::spawn(async move {
        let _ = axum::serve(rt_listener, tau_runtime_app).await;
    });
    let boot_fixture = GuardedBrokerTestFixture::new();
    let rt_client = RuntimeHttpClient::try_new(format!("http://{rt_addr}"), None)
        .unwrap()
        .with_execution_broker(boot_fixture.broker());

    let boot_bundle = boot_fixture.make_bundle("boot-tau");
    let submit_resp = handle_rpc_async_value(
        &json!({
            "jsonrpc": "2.0",
            "id": 901,
            "method": "tools/call",
            "params": {
                "name": "arkhe_submit_work",
                "arguments": {
                    "prompt": "verificar disciplina tau sem telemetria sintética",
                    "capability": "text_generation",
                    "tau_epistemic_label": "HIPÓTESE",
                    "guarded_effect": boot_bundle
                }
            }
        }),
        Some(&rt_client),
    )
    .await;
    assert_eq!(submit_resp["result"]["isError"], false);
    let sent_work = captured_work_body
        .lock()
        .unwrap()
        .clone()
        .expect("POST /v1/work deve ter sido recebido");
    assert!(
        sent_work.get("telemetry").is_none(),
        "arkhe_submit_work não pode fabricar telemetria sintética quando ausente: {sent_work}"
    );
    let uncertainty = sent_work
        .pointer("/worker_record/uncertainty_note")
        .and_then(Value::as_str)
        .unwrap_or_default();
    assert!(
        uncertainty.contains("tau=HIPÓTESE")
            && uncertainty.contains(&format!("adapter_manifest_id={}", validated.manifest_id()))
            && uncertainty.contains("telemetria de host ausente"),
        "worker_record.uncertainty_note deve propagar o selo τ validado e o adapter_manifest_id do boot sem telemetria sintética: {sent_work}"
    );

    rt_server.abort();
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

    let nfc_fixture = GuardedBrokerTestFixture::new();
    let rt_client = RuntimeHttpClient::try_new(format!("http://{rt_addr}"), None)
        .expect("cliente runtime loopback válido")
        .with_execution_broker(nfc_fixture.broker());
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
    //    `adapter_manifest_id` igual ao manifesto carregado no boot alcança `/v1/work`
    //    SEM injetar telemetria sintética.
    let boot_manifest_id = McpServer::validate_embedded_manifest()
        .expect("manifesto embarcado válido")
        .manifest_id()
        .to_string();
    let nfc_bundle_json = serde_json::to_string(&nfc_fixture.make_bundle("valid-nfc"))
        .expect("serializar guarded_effect");
    let valid_nfc_payload = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":1006,\"method\":\"tools/call\",\"params\":{{\"name\":\"arkhe_submit_work\",\"arguments\":{{\"prompt\":\"analisar caf\u{00e9} em modo governado\",\"capability\":\"text_generation\",\"tau_epistemic_label\":\"HIPÓTESE\",\"adapter_manifest_id\":\"{boot_manifest_id}\",\"guarded_effect\":{nfc_bundle_json}}}}}}}"
    );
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
    assert_eq!(
        forwarded.get("tau_epistemic_label").and_then(Value::as_str),
        Some("HIPÓTESE"),
        "tau_epistemic_label deve ser encaminhado diretamente em POST /v1/work: {forwarded}"
    );
    assert_eq!(
        forwarded.get("adapter_manifest_id").and_then(Value::as_str),
        Some(boot_manifest_id.as_str()),
        "adapter_manifest_id deve ser encaminhado diretamente em POST /v1/work: {forwarded}"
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

#[test]
fn mcp_p10_adapter_adheres_to_ucf_adapter_interface_contract_v01() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let contract_path = manifest_dir
        .join("../..")
        .join("docs/contracts/ARKHE-OS-UCF-ADAPTER-INTERFACE-CONTRACT-v0.1-draft.json");
    let raw = std::fs::read_to_string(&contract_path).unwrap_or_else(|err| {
        panic!(
            "FAIL_CLOSED: contrato de interface UCF obrigatório ausente em {}: {err}",
            contract_path.display()
        )
    });
    let contract = parse_aos_json_c14n_1_bytes(raw.as_bytes(), true).expect(
        "ARKHE-OS-UCF-ADAPTER-INTERFACE-CONTRACT-v0.1-draft.json deve obedecer AOS-JSON-C14N-1",
    );

    // 1. Trava epistêmica e de governança alinhada com arkhe-usf
    assert_eq!(
        contract["contract_id"],
        "ARKHE-OS-UCF-ADAPTER-INTERFACE-CONTRACT-v0.1-draft"
    );
    assert_eq!(
        contract["epistemic_discipline"]["implementation"],
        AOS_EPISTEMIC_IMPLEMENTATION
    );
    assert_eq!(
        contract["epistemic_discipline"]["implementation_lock"],
        "IMPLEMENTATION_NOT_AUTHORIZED"
    );
    assert_eq!(
        contract["epistemic_discipline"]["freeze"],
        USF_FREEZE_GATE_CODE
    );
    assert_eq!(
        contract["epistemic_discipline"]["freeze_lock"],
        "FREEZE_NOT_AUTHORIZED"
    );

    // 2. Fronteiras de não-duplicação preservadas (AOS-AUTH/EFFECT/RECOVERY + Warden/HumanBoundary)
    for boundary in [
        "AOS-AUTH-001",
        "AOS-EFFECT-001",
        "AOS-RECOVERY-001",
        "Warden_HumanBoundary",
    ] {
        assert_eq!(
            contract["non_duplication_boundaries"][boundary]["redefined"], false,
            "contrato UCF não pode redefinir {boundary}"
        );
    }

    // 3. Paridade do plano P10 e módulo UCF-M20 no contrato
    let p10 = contract["planes"]
        .as_array()
        .expect("planes deve ser array")
        .iter()
        .find(|p| p.get("plane_id").and_then(Value::as_str) == Some("P10"))
        .expect("plano P10 obrigatório no contrato de interface UCF");
    assert_eq!(p10["collapses_identity_authority"], false);
    assert_eq!(p10["collapses_causality_trace"], false);
    assert_eq!(p10["collapses_ack_completed"], false);
    assert_eq!(p10["redefines_core_contracts"], false);
    assert!(
        p10["ucf_modules"]
            .as_array()
            .expect("P10.ucf_modules deve ser array")
            .iter()
            .any(|m| m.as_str() == Some("UCF-M20")),
        "P10 deve mapear UCF-M20"
    );

    let m20 = contract["ucf_modules"]
        .as_array()
        .expect("ucf_modules deve ser array")
        .iter()
        .find(|m| m.get("module_id").and_then(Value::as_str) == Some("UCF-M20"))
        .expect("módulo UCF-M20 obrigatório no contrato de interface UCF");
    assert_eq!(m20["primary_plane"], "P10");
    assert_eq!(m20["redefines_core_contracts"], false);

    // 4. Paridade viva com `CanonicalMcpToolCatalog` (P10)
    let p10_iface = &contract["p10_mcp_adapter_interface"];
    assert_eq!(p10_iface["plane_id"], "P10");
    assert_eq!(p10_iface["module_id"], "UCF-M20");
    assert_eq!(p10_iface["crate_path"], "crates/arkhe-ai-mcp");
    assert_eq!(p10_iface["catalog_ssot"], "CanonicalMcpToolCatalog");

    let contract_tools: Vec<&str> = p10_iface["canonical_tools"]
        .as_array()
        .expect("p10_mcp_adapter_interface.canonical_tools deve ser array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let catalog = CanonicalMcpToolCatalog::canonical();
    let list_resp = handle_rpc_value(&json!({
        "jsonrpc": "2.0",
        "id": 9001,
        "method": "tools/list"
    }));
    let listed_tools: Vec<ToolDefinition> =
        serde_json::from_value(list_resp["result"]["tools"].clone())
            .expect("tools/list deve retornar ToolDefinition válidas");
    assert!(catalog.validate_tools_list(&listed_tools).is_ok());
    let runtime_tool_refs: Vec<&str> = listed_tools.iter().map(|t| t.name.as_str()).collect();
    assert_eq!(
        contract_tools, runtime_tool_refs,
        "catálogo P10 em ARKHE-OS-UCF-ADAPTER-INTERFACE-CONTRACT-v0.1-draft.json deve coincidir com CanonicalMcpToolCatalog"
    );

    // 5. Paridade viva com o AdapterManifest v0.2 embarcado do servidor MCP
    let embedded = McpServer::validate_embedded_manifest()
        .expect("AdapterManifest v0.2 embarcado do arkhe-ai-mcp deve ser válido");
    assert_eq!(
        embedded.manifest.recovery_profile.timeout_outcome,
        p10_iface["required_recovery_invariants"]["timeout_outcome"]
            .as_str()
            .expect("timeout_outcome")
    );
    assert_eq!(
        embedded.manifest.recovery_profile.unknown_outcome,
        p10_iface["required_recovery_invariants"]["unknown_outcome"]
            .as_str()
            .expect("unknown_outcome")
    );
    assert_eq!(
        embedded
            .manifest
            .recovery_profile
            .acknowledgement_is_terminal,
        p10_iface["required_recovery_invariants"]["acknowledgement_is_terminal"]
            .as_bool()
            .expect("acknowledgement_is_terminal")
    );
    assert_eq!(
        embedded.manifest.recovery_profile.blind_retry_allowed,
        p10_iface["required_recovery_invariants"]["blind_retry_allowed"]
            .as_bool()
            .expect("blind_retry_allowed")
    );
}

#[tokio::test]
async fn mcp_submit_work_rejects_unknown_adapter_manifest_id_against_boot_manifest() {
    let http = reqwest::Client::new();
    let runtime_calls: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let calls_for_rt = Arc::clone(&runtime_calls);

    let mock_runtime_app = Router::new().route(
        "/v1/work",
        post(move |Json(body): Json<Value>| {
            let calls = Arc::clone(&calls_for_rt);
            async move {
                calls.lock().unwrap().push(body);
                (
                    StatusCode::OK,
                    Json(json!({
                        "effect_state": "ACKNOWLEDGED",
                        "formal_verdict": "HOLD",
                        "completed": false
                    })),
                )
            }
        }),
    );

    let rt_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock runtime para rejeição de adapter_manifest_id");
    let rt_addr = rt_listener.local_addr().expect("endereço local runtime");
    let rt_server = tokio::spawn(async move {
        let _ = axum::serve(rt_listener, mock_runtime_app).await;
    });

    let boot_manifest =
        McpServer::validate_embedded_manifest().expect("manifesto embarcado v0.2 válido");
    let rt_client = RuntimeHttpClient::try_new(format!("http://{rt_addr}"), None)
        .expect("cliente runtime loopback válido")
        .with_adapter_manifest(boot_manifest.clone());

    let state = McpProbeState::new(true)
        .with_mcp_token(TEST_MCP_TOKEN)
        .expect("token MCP válido")
        .with_adapter_manifest(boot_manifest)
        .with_runtime_client(Some(rt_client.clone()));
    let (mcp_url, mcp_server) = spawn_mcp_server(state).await;

    // 1. Submissão via HTTP POST /mcp com `adapter_manifest_id` desconhecido falha fechado.
    let mismatch_resp: Value = http
        .post(&mcp_url)
        .bearer_auth(TEST_MCP_TOKEN)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 2001,
            "method": "tools/call",
            "params": {
                "name": "arkhe_submit_work",
                "arguments": {
                    "prompt": "submeter trabalho com manifesto não carregado no boot",
                    "capability": "text_generation",
                    "tau_epistemic_label": "REPORTADO",
                    "adapter_manifest_id": "unknown.adapter.v9"
                }
            }
        }))
        .send()
        .await
        .expect("requisição HTTP com adapter_manifest_id divergente")
        .json()
        .await
        .expect("JSON-RPC de erro P9_ADAPTER_MANIFEST_MISMATCH");

    assert_eq!(mismatch_resp["result"]["isError"], true);
    let mismatch_payload = parse_tool_text_payload(&mismatch_resp);
    assert_eq!(
        mismatch_payload["error_code"],
        "ARKHE_P9_CONTRACT_VIOLATION"
    );
    assert_eq!(
        mismatch_payload["policy_code"],
        "P9_ADAPTER_MANIFEST_MISMATCH"
    );
    assert_eq!(mismatch_payload["tau_status"], "INCONCLUSIVO");
    assert_eq!(mismatch_payload["epistemic_state"], "INDETERMINADO");

    // 2. Submissão direta via `RuntimeHttpClient::submit_work_from_args` também falha fechado.
    let direct_err = rt_client
        .submit_work_from_args(&json!({
            "tau_epistemic_label": "DERIVADO",
            "adapter_manifest_id": "unknown.adapter.v9",
            "intent": { "requested_by": "mcp-caller" }
        }))
        .await
        .expect_err("RuntimeHttpClient deve rejeitar adapter_manifest_id divergente do boot");
    assert!(
        direct_err.contains("FAIL_CLOSED") && direct_err.contains("unknown.adapter.v9"),
        "erro esperado com FAIL_CLOSED e identificador divergente: {direct_err}"
    );

    // 3. Nenhuma requisição HTTP pode ter alcançado `POST /v1/work`.
    assert!(
        runtime_calls.lock().unwrap().is_empty(),
        "rejeição fail-closed por P9_ADAPTER_MANIFEST_MISMATCH deve resultar em 0 chamadas HTTP ao runtime"
    );

    mcp_server.abort();
    rt_server.abort();
}

#[tokio::test]
async fn mcp_submit_work_propagates_validated_tau_and_manifest_id_across_all_paths() {
    let http = reqwest::Client::new();
    let captured_bodies: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let captured_for_rt = Arc::clone(&captured_bodies);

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
        .expect("bind mock runtime para propagação τ/manifesto");
    let rt_addr = rt_listener.local_addr().expect("endereço local runtime");
    let rt_server = tokio::spawn(async move {
        let _ = axum::serve(rt_listener, mock_runtime_app).await;
    });

    let boot_manifest =
        McpServer::validate_embedded_manifest().expect("manifesto embarcado v0.2 válido");
    let boot_manifest_id = boot_manifest.manifest_id().to_string();

    let tau_fixture = GuardedBrokerTestFixture::new();
    let rt_client = RuntimeHttpClient::try_new(format!("http://{rt_addr}"), None)
        .expect("cliente runtime loopback válido")
        .with_adapter_manifest(boot_manifest.clone())
        .with_execution_broker(tau_fixture.broker());

    let state = McpProbeState::new(true)
        .with_mcp_token(TEST_MCP_TOKEN)
        .expect("token MCP válido")
        .with_adapter_manifest(boot_manifest)
        .with_runtime_client(Some(rt_client.clone()));
    let (mcp_url, mcp_server) = spawn_mcp_server(state).await;

    for (idx, tau_label) in ["REPORTADO", "DERIVADO"].iter().enumerate() {
        // Caminho 1 (`prompt`): via HTTP POST /mcp com `adapter_manifest_id` explícito do boot.
        let prompt_bundle = tau_fixture.make_bundle(&format!("tau-prompt-{idx}"));
        let prompt_resp: Value = http
            .post(&mcp_url)
            .bearer_auth(TEST_MCP_TOKEN)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 3000 + idx,
                "method": "tools/call",
                "params": {
                    "name": "arkhe_submit_work",
                    "arguments": {
                        "prompt": format!("propagar selo {tau_label} no caminho prompt"),
                        "capability": "text_generation",
                        "tau_epistemic_label": tau_label,
                        "adapter_manifest_id": &boot_manifest_id,
                        "guarded_effect": prompt_bundle
                    }
                }
            }))
            .send()
            .await
            .expect("POST /mcp caminho prompt")
            .json()
            .await
            .expect("JSON-RPC caminho prompt");
        assert_eq!(prompt_resp["result"]["isError"], false);

        // Caminho 2 (`proposed_work`): via HTTP POST /mcp omitindo `adapter_manifest_id`
        // (deve propagar o `manifest_id` do boot e o selo τ exato).
        let proposed_bundle = tau_fixture.make_bundle(&format!("tau-proposed-{idx}"));
        let proposed_resp: Value = http
            .post(&mcp_url)
            .bearer_auth(TEST_MCP_TOKEN)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 3100 + idx,
                "method": "tools/call",
                "params": {
                    "name": "arkhe_submit_work",
                    "arguments": {
                        "tau_epistemic_label": tau_label,
                        "proposed_work": {
                            "intent": { "requested_by": "mcp-caller", "action": "draft" }
                        },
                        "guarded_effect": proposed_bundle
                    }
                }
            }))
            .send()
            .await
            .expect("POST /mcp caminho proposed_work")
            .json()
            .await
            .expect("JSON-RPC caminho proposed_work");
        assert_eq!(proposed_resp["result"]["isError"], false);

        // Caminho 3 (`intent`): via `RuntimeHttpClient::submit_work_from_args` com
        // `adapter_manifest_id` do boot (não pode ser removido silenciosamente).
        let intent_bundle = tau_fixture.make_bundle(&format!("tau-intent-{idx}"));
        let intent_res = rt_client
            .submit_work_from_args(&json!({
                "tau_epistemic_label": tau_label,
                "adapter_manifest_id": &boot_manifest_id,
                "intent": { "requested_by": "mcp-caller", "action": "inspect" },
                "guarded_effect": intent_bundle
            }))
            .await
            .expect("caminho intent deve suceder com selo τ e manifesto válidos");
        assert_eq!(intent_res["effect_state"], "ACKNOWLEDGED");
    }

    let recorded = captured_bodies.lock().unwrap().clone();
    assert_eq!(
        recorded.len(),
        6,
        "esperadas 6 submissões (3 caminhos × 2 selos τ): {recorded:?}"
    );

    for (round, expected_tau) in ["REPORTADO", "DERIVADO"].iter().enumerate() {
        let base = round * 3;
        let prompt_body = &recorded[base];
        let proposed_body = &recorded[base + 1];
        let intent_body = &recorded[base + 2];

        // 1. Caminho `prompt`: `worker_record.uncertainty_note` contém `tau={expected_tau}` e
        //    `adapter_manifest_id={boot_manifest_id}`, nunca sobrescrito por literal fixo.
        let note = prompt_body
            .pointer("/worker_record/uncertainty_note")
            .and_then(Value::as_str)
            .unwrap_or_default();
        assert!(
            note.contains(&format!("tau={expected_tau}")),
            "caminho prompt deve preservar tau={expected_tau} em uncertainty_note: {prompt_body}"
        );
        assert!(
            note.contains(&format!("adapter_manifest_id={boot_manifest_id}")),
            "caminho prompt deve propagar adapter_manifest_id={boot_manifest_id} em uncertainty_note: {prompt_body}"
        );
        assert!(
            !note.contains("tau=INCONCLUSIVO") && !note.contains("tau=HIPÓTESE"),
            "caminho prompt não pode sobrescrever selo validado `{expected_tau}` com literal fixo: {note}"
        );
        assert!(
            !prompt_body.to_string().contains("CONFIRMADO"),
            "caminho prompt nunca pode promover selo para CONFIRMADO: {prompt_body}"
        );

        // 2. Caminho `proposed_work`: selo τ exato e `adapter_manifest_id` do boot chegam intactos.
        assert_eq!(
            proposed_body["tau_epistemic_label"], *expected_tau,
            "caminho proposed_work deve propagar tau_epistemic_label={expected_tau}: {proposed_body}"
        );
        assert_eq!(
            proposed_body["adapter_manifest_id"], boot_manifest_id,
            "caminho proposed_work deve propagar adapter_manifest_id={boot_manifest_id}: {proposed_body}"
        );
        assert!(
            !proposed_body.to_string().contains("CONFIRMADO"),
            "caminho proposed_work nunca pode promover selo para CONFIRMADO: {proposed_body}"
        );

        // 3. Caminho `intent`: selo τ exato e `adapter_manifest_id` do boot chegam intactos (sem obj.remove).
        assert_eq!(
            intent_body["tau_epistemic_label"], *expected_tau,
            "caminho intent deve propagar tau_epistemic_label={expected_tau} sem remoção silenciosa: {intent_body}"
        );
        assert_eq!(
            intent_body["adapter_manifest_id"], boot_manifest_id,
            "caminho intent deve propagar adapter_manifest_id={boot_manifest_id} sem remoção silenciosa: {intent_body}"
        );
        assert!(
            !intent_body.to_string().contains("CONFIRMADO"),
            "caminho intent nunca pode promover selo para CONFIRMADO: {intent_body}"
        );
    }

    mcp_server.abort();
    rt_server.abort();
}

#[tokio::test]
async fn cross_repo_work_contract_rejects_unknown_manifest_and_persists_tau_in_evidence_envelope() {
    use std::collections::HashMap;

    const WORK_INPUT_PROVENANCE_DOMAIN: &[u8] = b"AKG:WORK:INPUT:PROVENANCE:v1\0";
    const KIND_WORK_INPUT: &str = "work-input";

    fn compute_provenance_hex(
        intent_digest_hex: &str,
        tau_label: Option<&str>,
        adapter_manifest_id: Option<&str>,
    ) -> String {
        let intent_bytes = hex::decode(intent_digest_hex).unwrap_or_else(|_| {
            blake3::hash(intent_digest_hex.as_bytes())
                .as_bytes()
                .to_vec()
        });
        let mut buf = Vec::new();
        buf.extend_from_slice(WORK_INPUT_PROVENANCE_DOMAIN);
        buf.extend_from_slice(&intent_bytes);
        match tau_label {
            Some(s) => {
                buf.push(1);
                buf.extend_from_slice(&(s.len() as u64).to_le_bytes());
                buf.extend_from_slice(s.as_bytes());
            }
            None => buf.push(0),
        }
        match adapter_manifest_id {
            Some(s) => {
                buf.push(1);
                buf.extend_from_slice(&(s.len() as u64).to_le_bytes());
                buf.extend_from_slice(s.as_bytes());
            }
            None => buf.push(0),
        }
        blake3::hash(&buf).to_hex().to_string()
    }

    let envelopes: Arc<Mutex<HashMap<String, Value>>> = Arc::new(Mutex::new(HashMap::new()));
    let captured_bodies: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));

    let envelopes_post = Arc::clone(&envelopes);
    let captured_post = Arc::clone(&captured_bodies);
    let envelopes_get = Arc::clone(&envelopes);

    let rt_app = axum::Router::new()
        .route(
            "/v1/work",
            axum::routing::post(move |axum::Json(body): axum::Json<Value>| {
                let envelopes = Arc::clone(&envelopes_post);
                let captured = Arc::clone(&captured_post);
                async move {
                    captured.lock().unwrap().push(body.clone());
                    let tau_label = body.get("tau_epistemic_label").and_then(Value::as_str);
                    let manifest_id = body.get("adapter_manifest_id").and_then(Value::as_str);
                    let intent_seed = body.get("intent").map(Value::to_string).unwrap_or_default();
                    let subject_hex = blake3::hash(intent_seed.as_bytes()).to_hex().to_string();
                    let payload_digest =
                        compute_provenance_hex(&subject_hex, tau_label, manifest_id);
                    let record_hash = blake3::hash(
                        format!("{KIND_WORK_INPUT}:{subject_hex}:{payload_digest}").as_bytes(),
                    )
                    .to_hex()
                    .to_string();
                    let envelope = json!({
                        "record_hash": record_hash,
                        "kind": KIND_WORK_INPUT,
                        "subject": subject_hex,
                        "payload_digest": payload_digest,
                        "policy_digest": "11".repeat(32),
                        "causal_parents": [],
                    });
                    envelopes
                        .lock()
                        .unwrap()
                        .insert(record_hash.clone(), envelope);
                    axum::Json(json!({
                        "record_hash": "aa".repeat(32),
                        "input_evidence_hash": record_hash,
                        "tau_epistemic_label": tau_label,
                        "adapter_manifest_id": manifest_id,
                    }))
                }
            }),
        )
        .route(
            "/v1/evidence/{digest}",
            axum::routing::get(
                move |axum::extract::Path(digest): axum::extract::Path<String>| {
                    let envelopes = Arc::clone(&envelopes_get);
                    async move {
                        match envelopes.lock().unwrap().get(&digest).cloned() {
                            Some(env) => (axum::http::StatusCode::OK, axum::Json(env)),
                            None => (
                                axum::http::StatusCode::NOT_FOUND,
                                axum::Json(json!({"code": "NOT_FOUND"})),
                            ),
                        }
                    }
                },
            ),
        );

    let rt_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let rt_addr = rt_listener.local_addr().unwrap();
    let rt_server = tokio::spawn(async move {
        let _ = axum::serve(rt_listener, rt_app).await;
    });

    let boot_manifest =
        McpServer::validate_embedded_manifest().expect("manifesto embarcado válido");
    let expected_manifest_id = boot_manifest.manifest_id().to_string();

    let cross_fixture = GuardedBrokerTestFixture::new();
    let runtime_client = RuntimeHttpClient::try_new(format!("http://{rt_addr}"), None)
        .expect("cliente runtime")
        .with_adapter_manifest(boot_manifest)
        .with_execution_broker(cross_fixture.broker());

    // 1. Submissão direta com `intent` + `adapter_manifest_id` divergente deve falhar fechado
    //    sem alcançar POST /v1/work.
    let unknown_err = runtime_client
        .submit_work_from_args(&json!({
            "intent": { "requested_by": "arkhe-ai-mcp" },
            "tau_epistemic_label": "REPORTADO",
            "adapter_manifest_id": "AOS.UCF.ADAPTER:FORGED-99"
        }))
        .await
        .expect_err("adapter_manifest_id desconhecido deve ser rejeitado fail-closed");
    assert!(
        unknown_err.contains("diverge do manifesto validado no boot"),
        "erro deve reportar divergência contra o manifesto de boot: {unknown_err}"
    );
    assert!(
        captured_bodies.lock().unwrap().is_empty(),
        "submissão rejeitada nunca pode alcançar POST /v1/work"
    );

    // 2. Submissão com `intent` + `tau_epistemic_label` + `adapter_manifest_id` do boot deve
    //    encaminhar ambos os campos diretamente sem `obj.remove(...)` e persistir o envelope `work-input`.
    let cross_intent_bundle = cross_fixture.make_bundle("cross-intent");
    let intent_resp = runtime_client
        .submit_work_from_args(&json!({
            "intent": { "requested_by": "arkhe-ai-mcp", "intent_type": "Simulate", "target": "contract-check" },
            "tau_epistemic_label": "DERIVADO",
            "adapter_manifest_id": expected_manifest_id,
            "guarded_effect": cross_intent_bundle
        }))
        .await
        .expect("submissão com intent + manifesto de boot deve suceder");

    let forwarded_intent = captured_bodies.lock().unwrap()[0].clone();
    assert_eq!(forwarded_intent["tau_epistemic_label"], "DERIVADO");
    assert_eq!(
        forwarded_intent["adapter_manifest_id"],
        expected_manifest_id
    );

    let input_evidence_hash = intent_resp["input_evidence_hash"]
        .as_str()
        .expect("resposta deve expor input_evidence_hash");
    let fetched = runtime_client
        .get_evidence(input_evidence_hash)
        .await
        .expect("GET /v1/evidence deve recuperar o envelope de entrada");
    assert_eq!(fetched["found"], true);
    assert_eq!(fetched["envelope"]["kind"], KIND_WORK_INPUT);
    let subject_hex = fetched["envelope"]["subject"].as_str().unwrap();
    let expected_payload_digest = compute_provenance_hex(
        subject_hex,
        Some("DERIVADO"),
        Some(expected_manifest_id.as_str()),
    );
    assert_eq!(
        fetched["envelope"]["payload_digest"], expected_payload_digest,
        "payload_digest do EvidenceEnvelope deve comprometer tau_epistemic_label e adapter_manifest_id"
    );

    // 3. Submissão com `proposed_work` também deve encaminhar `tau_epistemic_label` e `adapter_manifest_id`.
    let cross_proposed_bundle = cross_fixture.make_bundle("cross-proposed");
    let _proposed_resp = runtime_client
        .submit_work_from_args(&json!({
            "proposed_work": { "intent": { "requested_by": "arkhe-ai-mcp", "intent_type": "DraftDocument", "kind": "proposed" } },
            "tau_epistemic_label": "INCONCLUSIVO",
            "adapter_manifest_id": expected_manifest_id,
            "guarded_effect": cross_proposed_bundle
        }))
        .await
        .expect("submissão com proposed_work + manifesto de boot deve suceder");
    let forwarded_proposed = captured_bodies.lock().unwrap()[1].clone();
    assert_eq!(forwarded_proposed["tau_epistemic_label"], "INCONCLUSIVO");
    assert_eq!(
        forwarded_proposed["adapter_manifest_id"],
        expected_manifest_id
    );

    // 4. Submissão com `prompt` também deve encaminhar `tau_epistemic_label` e `adapter_manifest_id`
    //    no corpo JSON de topo de POST /v1/work para persistência no `EvidenceEnvelope`.
    let cross_prompt_bundle = cross_fixture.make_bundle("cross-prompt");
    let _prompt_resp = runtime_client
        .submit_work_from_args(&json!({
            "prompt": "verificar persistência do selo tau no caminho prompt",
            "capability": "text_generation",
            "tau_epistemic_label": "REPORTADO",
            "adapter_manifest_id": expected_manifest_id,
            "guarded_effect": cross_prompt_bundle
        }))
        .await
        .expect("submissão com prompt + manifesto de boot deve suceder");
    let forwarded_prompt = captured_bodies.lock().unwrap()[2].clone();
    assert_eq!(forwarded_prompt["tau_epistemic_label"], "REPORTADO");
    assert_eq!(
        forwarded_prompt["adapter_manifest_id"],
        expected_manifest_id
    );

    rt_server.abort();
}

/// Teste de consumidor obrigatório (Guardrail Mecânico):
/// valida ponta a ponta via HTTP `POST /mcp` (`tools/call` -> `arkhe_submit_work`) que
/// `arkhe-ai-mcp` despacha efeitos externos protegidos obrigatoriamente através de
/// `GuardedExternalEffectAdapter` -> `ExecutionBroker::dispatch_external_effect_guarded`,
/// falhando fechado antes de emitir `POST /v1/work` ao `arkhe-runtime` sempre que o
/// envelope USF (`P9 -> P8 -> P7-HLC -> P6` / `FREEZE = NOT_AUTHORIZED`) estiver ausente
/// ou inválido.
///
/// Limitação explícita preservada: mantém `FREEZE = NOT_AUTHORIZED` nos Elos 3–5 até que
/// `arkhe-broker-daemon` também verifique o envelope no lado servidor contra chamadas fora do MCP.
#[tokio::test]
async fn mcp_tool_call_fails_closed_when_usf_p8_p7_p6_envelope_is_invalid() {
    use arkhe_ai_mcp::{GuardedExternalEffectBundle, ERROR_CODE_USF_GUARDED_DISPATCH_DENIED};
    use arkhe_usf::canonical::sha256_digest;
    use arkhe_usf::contracts::{
        compute_aos_intent_k_idem, AgiProtocolDispatchEnvelope, AosCausalityRecord,
        AosIdentityBindingRecord, AosIntentRecord, AosRiskTier, AuthTokenReference,
        CausalFrontierRef, CausalOrderBasis, EffectLedgerRef, GenerationFencingGuard,
        HybridLogicalClock, IdempotencyKeyDerivation, IdentityBindingScope,
        IdentityBindingScopeKind, IdentityLifecycleState, ImmutableCoreContractRefs, OutboxStatus,
        ProtocolIdentityClaim, ProtocolIdentityType, TraceCorrelation, TransactionalOutboxRecord,
        AOS_CAUSALITY_CONTRACT_ID, AOS_CAUSALITY_SCHEMA_VERSION, AOS_CORE_AUTH_CONTRACT_ID,
        AOS_CORE_EFFECT_CONTRACT_ID, AOS_IDENTITY_BINDING_CONTRACT_ID,
        AOS_IDENTITY_BINDING_SCHEMA_VERSION, AOS_INTENT_CONTRACT_ID,
        AOS_INTENT_K_IDEM_DOMAIN_SEPARATOR, AOS_INTENT_SCHEMA_VERSION,
    };
    use arkhe_usf::execution_broker::{
        compute_arguments_digest, compute_capability_digest, compute_delegation_chain_digest,
        sign_approval_reference, AosDispatchRequest, ArkheCapability, DeterministicClock,
        ExecutionBroker, ProcessStartIdentity,
    };
    use ed25519_dalek::SigningKey;

    const TARGET_RESOURCE: &str = "ext:arkhe-runtime:work-submit";
    const ACTION_NAME: &str = "submit_work";
    const CONSISTENCY_DOMAIN: &str = "domain.arkhe.mcp.p7";
    const BASE_PHYSICAL_MS: u64 = 1_798_500_000_000;

    let observed_runtime_calls: Arc<Mutex<Vec<Value>>> = Arc::new(Mutex::new(Vec::new()));
    let calls_for_rt = Arc::clone(&observed_runtime_calls);

    let mock_rt_app = Router::new().route(
        "/v1/work",
        post(move |Json(body): Json<Value>| {
            let calls = Arc::clone(&calls_for_rt);
            async move {
                calls.lock().unwrap().push(body);
                (
                    StatusCode::ACCEPTED,
                    Json(json!({
                        "effect_state": "ACKNOWLEDGED",
                        "formal_verdict": "HOLD",
                        "freeze_gate": USF_FREEZE_GATE_CODE
                    })),
                )
            }
        }),
    );
    let rt_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock arkhe-runtime para despacho guardado");
    let rt_addr = rt_listener.local_addr().expect("endereço mock runtime");
    let rt_server = tokio::spawn(async move {
        let _ = axum::serve(rt_listener, mock_rt_app).await;
    });

    // Constrói ExecutionBroker real da arkhe-usf com capacidade e aprovador humano P9.
    let clock = Arc::new(DeterministicClock::with_physical_ms(
        1_000,
        BASE_PHYSICAL_MS,
    ));
    let broker_key = SigningKey::from_bytes(&[0x51; 32]);
    let approver_key = SigningKey::from_bytes(&[0x62; 32]);
    let mut broker = ExecutionBroker::with_signing_key(
        "broker.arkhe-ai-mcp.guarded.test",
        "broker-ed25519-mcp-k01",
        broker_key,
        1,
        clock,
    );
    broker.register_approver_key("human-approver-mcp-k01", approver_key.verifying_key());

    let mut cap = ArkheCapability {
        capability_id: "cap-mcp-guarded-work".to_string(),
        capability_digest: String::new(),
        issuer_id: "issuer.arkhe-os.p9".to_string(),
        subject_id: "agent.mcp.executor".to_string(),
        target_resource: TARGET_RESOURCE.to_string(),
        allowed_actions: vec![ACTION_NAME.to_string()],
        max_uses: 16,
        revocation_epoch: 1,
        monotonic_deadline_ns: 10_000_000_000,
        wall_clock_expires_at: "2099-01-01T00:00:00Z".to_string(),
        max_wall_clock_skew_ns: 5_000_000_000,
        parent_capability_id: None,
        delegation_depth: 0,
        max_delegation_depth: 2,
        delegation_chain_digest: String::new(),
    };
    let cap_digest = compute_capability_digest(&cap).expect("digest da capacidade");
    cap.capability_digest = cap_digest.clone();
    cap.delegation_chain_digest = compute_delegation_chain_digest(None, &cap_digest);
    broker
        .register_capability(cap)
        .expect("registrar capacidade no ExecutionBroker");
    let broker = Arc::new(broker);

    let boot_manifest =
        McpServer::validate_embedded_manifest().expect("manifesto embarcado válido");
    let boot_manifest_id = boot_manifest.manifest_id().to_string();
    let runtime_client = RuntimeHttpClient::try_new(format!("http://{rt_addr}"), None)
        .expect("cliente runtime loopback válido")
        .with_adapter_manifest(boot_manifest)
        .with_execution_broker(Arc::clone(&broker));

    let mcp_state = McpProbeState::new(true)
        .with_mcp_token(TEST_MCP_TOKEN)
        .expect("token MCP válido")
        .with_runtime_client(Some(runtime_client));
    let (mcp_url, mcp_server) = spawn_mcp_server(mcp_state).await;
    let http = reqwest::Client::new();

    let init_resp = http
        .post(&mcp_url)
        .bearer_auth(TEST_MCP_TOKEN)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 9000,
            "method": "initialize",
            "params": { "protocolVersion": "2025-03-26" }
        }))
        .send()
        .await
        .expect("initialize MCP");
    assert_eq!(init_resp.status(), reqwest::StatusCode::OK);
    let session_id = init_resp
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .expect("Mcp-Session-Id esperado")
        .to_string();

    let make_bundle = |tag: &str,
                       hlc_ms: u64,
                       hlc_counter: u64,
                       include_approval: bool,
                       include_envelope: bool|
     -> GuardedExternalEffectBundle {
        let proc_id = ProcessStartIdentity {
            pid: 9042,
            start_time_ns: 1_200_000_000,
            boot_id: "boot-arkhe-mcp-guarded-01".to_string(),
            uid: 1000,
            gid: 1000,
            binary_hash: sha256_digest(b"/opt/arkhe/bin/arkhe-mcp"),
        };
        let request_id = format!("req-mcp-{tag}");
        let decision_id = format!("dec-mcp-{tag}");
        let nonce = format!("nonce-mcp-{tag}-0001");
        let dispatch_args = json!({
            "action": ACTION_NAME,
            "target": TARGET_RESOURCE,
            "tag": tag
        });
        let args_digest =
            compute_arguments_digest(&dispatch_args).expect("digest dos argumentos de despacho");
        let approval = if include_approval {
            Some(
                sign_approval_reference(
                    &request_id,
                    args_digest,
                    TARGET_RESOURCE,
                    ACTION_NAME,
                    10_000_000_000,
                    "human.operator.p9.mcp",
                    "human-approver-mcp-k01",
                    &approver_key,
                )
                .expect("assinar aprovação humana P9"),
            )
        } else {
            None
        };
        let decision = broker
            .issue_auth_decision(
                "cap-mcp-guarded-work",
                &decision_id,
                &request_id,
                ACTION_NAME,
                &dispatch_args,
                &nonce,
                proc_id.clone(),
                true,
                approval.clone(),
            )
            .expect("emitir AosAuthDecision");
        let dispatch = AosDispatchRequest {
            contract_version: decision.contract_version.clone(),
            request_id: decision.request_id.clone(),
            decision_id: decision.decision_id.clone(),
            capability_id: decision.capability_id.clone(),
            capability_digest: decision.capability_digest.clone(),
            revocation_epoch: decision.revocation_epoch,
            nonce: decision.nonce.clone(),
            target_resource: decision.target_resource.clone(),
            action: decision.action.clone(),
            arguments: dispatch_args,
            process_start_identity: proc_id.clone(),
            approval_reference: approval,
        };
        let envelope = if include_envelope {
            let binding_id = "bind-p8-mcp-0001".to_string();
            let causality_record_id = format!("caus-p7-mcp-{hlc_ms}-{hlc_counter}");
            let intent_id = format!("intent-p6-mcp-{tag}");
            let lineage_id = "lineage:arkhe:mcp:guarded:001".to_string();
            let destination_id = "dest:arkhe-runtime:v1-work".to_string();
            let k_idem_digest = compute_aos_intent_k_idem(
                &intent_id,
                &lineage_id,
                TARGET_RESOURCE,
                ACTION_NAME,
                &destination_id,
            )
            .expect("calcular K_idem determinístico");
            Some(AgiProtocolDispatchEnvelope {
                freeze_gate: USF_FREEZE_GATE_CODE.to_string(),
                require_human_boundary: true,
                observed_physical_ms: hlc_ms,
                identity_binding: AosIdentityBindingRecord {
                    schema_version: AOS_IDENTITY_BINDING_SCHEMA_VERSION.to_string(),
                    contract_id: AOS_IDENTITY_BINDING_CONTRACT_ID.to_string(),
                    binding_id: binding_id.clone(),
                    canonical_agent_id: "agent.mcp.executor".to_string(),
                    protocol_identities: vec![ProtocolIdentityClaim {
                        identity_type: ProtocolIdentityType::SpiffeX509Svid,
                        identity_value: "spiffe://arkhe.prod/ns/mcp/sa/executor".to_string(),
                        verification_method: "SPIRE_X509_BUNDLE_VERIFY".to_string(),
                        claim_issuer: "spiffe://arkhe.prod/spire-server".to_string(),
                        trust_domain: "arkhe.prod".to_string(),
                        validity_not_before_utc: "2026-12-29T00:00:00Z".to_string(),
                        validity_not_after_utc: "2027-01-01T00:00:00Z".to_string(),
                        artifact_digest: Some(sha256_digest(b"spiffe-svid-mcp-executor")),
                    }],
                    binding_lifecycle_state: IdentityLifecycleState::VerifiedInScope,
                    grants_arkhe_authority: false,
                    authority_token_ref: Some(AuthTokenReference {
                        auth_contract_id: AOS_CORE_AUTH_CONTRACT_ID.to_string(),
                        auth_decision_id: decision_id.clone(),
                        auth_capability_id: "cap-mcp-guarded-work".to_string(),
                        auth_decision_digest: sha256_digest(decision_id.as_bytes()),
                    }),
                    workload_attestation_ref: Some("rats://verifier/mcp-01".to_string()),
                    device_attestation_ref: None,
                    key_possession_proof_ref: "proof:ed25519:mcp-pop-0001".to_string(),
                    binding_policy_id: "ucf-binding-policy-mcp-v1".to_string(),
                    binding_policy_version: "1.0.0".to_string(),
                    binding_revocation_epoch: 1,
                    issued_at_utc: "2026-12-29T00:00:00Z".to_string(),
                    expires_at_utc: "2027-01-01T00:00:00Z".to_string(),
                    binding_scope: Some(IdentityBindingScope {
                        scope_kind: IdentityBindingScopeKind::Scoped,
                        scope_id: "scope:mcp:br-east-1".to_string(),
                        allowed_target_resources: vec![TARGET_RESOURCE.to_string()],
                    }),
                    immutable_contract_refs: ImmutableCoreContractRefs::canonical(),
                },
                causality: AosCausalityRecord {
                    schema_version: AOS_CAUSALITY_SCHEMA_VERSION.to_string(),
                    contract_id: AOS_CAUSALITY_CONTRACT_ID.to_string(),
                    causality_record_id: causality_record_id.clone(),
                    event_ref: format!("evt-p7-mcp-{hlc_ms}-{hlc_counter}"),
                    consistency_domain: CONSISTENCY_DOMAIN.to_string(),
                    hlc: HybridLogicalClock {
                        hlc_physical_ms: hlc_ms,
                        hlc_logical_counter: hlc_counter,
                        hlc_node_id: "node-p7-mcp-01".to_string(),
                        max_physical_drift_ms: 500,
                    },
                    causal_frontier_ref: CausalFrontierRef {
                        frontier_id: "frontier-mcp-001".to_string(),
                        frontier_digest: sha256_digest(b"frontier-mcp-state-v1"),
                        replica_count: 3,
                    },
                    causal_parent_event_ids: vec!["evt-p7-mcp-parent-root".to_string()],
                    causal_order_basis: CausalOrderBasis::HlcAndParents,
                    trace_correlation: TraceCorrelation {
                        correlation_id: format!("corr-p7-mcp-{hlc_ms}-{hlc_counter}"),
                        trace_id: "0123456789abcdef0123456789abcdef".to_string(),
                        span_id: "0123456789abcdef".to_string(),
                    },
                    trace_correlation_implies_causal_order: false,
                    observed_wall_time_utc: Some("2026-12-29T12:00:01Z".to_string()),
                    immutable_contract_refs: ImmutableCoreContractRefs::canonical(),
                },
                intent: AosIntentRecord {
                    schema_version: AOS_INTENT_SCHEMA_VERSION.to_string(),
                    contract_id: AOS_INTENT_CONTRACT_ID.to_string(),
                    intent_id: intent_id.clone(),
                    lineage_id: lineage_id.clone(),
                    destination_id: destination_id.clone(),
                    risk_tier: AosRiskTier::R3,
                    k_idem: IdempotencyKeyDerivation {
                        domain_separator: AOS_INTENT_K_IDEM_DOMAIN_SEPARATOR.to_string(),
                        intent_id,
                        lineage_id,
                        target_resource_id: TARGET_RESOURCE.to_string(),
                        target_action_id: ACTION_NAME.to_string(),
                        destination_id,
                        k_idem_digest,
                    },
                    outbox_record: TransactionalOutboxRecord {
                        outbox_id: format!("outbox-p6-mcp-{tag}"),
                        local_tx_id: format!("tx-local-p6-mcp-{tag}"),
                        outbox_status: OutboxStatus::HandoffReady,
                        atomic_with_local_state: true,
                        durable_fsync_confirmed: true,
                        committed_at_utc: "2026-12-29T12:00:02Z".to_string(),
                    },
                    identity_binding_ref: binding_id,
                    causality_record_ref: causality_record_id,
                    auth_decision_ref: decision_id,
                    effect_ledger_ref: EffectLedgerRef {
                        effect_contract_id: AOS_CORE_EFFECT_CONTRACT_ID.to_string(),
                        effect_intent_ref: format!("eff-intent-p6-mcp-{tag}"),
                    },
                    redefines_effect_states: false,
                    fencing_guard: GenerationFencingGuard {
                        generation_epoch: 1,
                        fencing_token_id: "fence-token-mcp-gen-1".to_string(),
                        fencing_scope_resource_id: TARGET_RESOURCE.to_string(),
                        allow_stale_generation: false,
                    },
                    immutable_contract_refs: ImmutableCoreContractRefs::canonical(),
                },
            })
        } else {
            None
        };
        GuardedExternalEffectBundle {
            decision,
            dispatch,
            observed_process: proc_id,
            envelope,
        }
    };

    // 1. Sem `guarded_effect` com broker guardado ativo -> falha fechado sem atingir /v1/work.
    let missing_bundle_resp: Value = http
        .post(&mcp_url)
        .bearer_auth(TEST_MCP_TOKEN)
        .header(MCP_SESSION_ID_HEADER, &session_id)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 9001,
            "method": "tools/call",
            "params": {
                "name": "arkhe_submit_work",
                "arguments": {
                    "prompt": "efeito externo sem guarded_effect",
                    "tau_epistemic_label": "HIPÓTESE",
                    "adapter_manifest_id": boot_manifest_id
                }
            }
        }))
        .send()
        .await
        .expect("tools/call sem guarded_effect")
        .json()
        .await
        .expect("JSON-RPC sem guarded_effect");
    assert_eq!(missing_bundle_resp["result"]["isError"], true);
    let missing_bundle_payload = parse_tool_text_payload(&missing_bundle_resp);
    assert_eq!(
        missing_bundle_payload["error_code"],
        ERROR_CODE_USF_GUARDED_DISPATCH_DENIED
    );
    assert_eq!(
        missing_bundle_payload["policy_code"],
        "USF_GUARDED_ENVELOPE_MISSING"
    );
    assert_eq!(missing_bundle_payload["freeze_gate"], USF_FREEZE_GATE_CODE);

    // Monta matriz exaustiva de envelopes inválidos (None, P9, P8, P7-HLC, P6, FREEZE).
    let mut invalid_cases: Vec<(&str, GuardedExternalEffectBundle)> = Vec::new();
    invalid_cases.push((
        "envelope_ausente",
        make_bundle("no-env", BASE_PHYSICAL_MS + 1, 1, true, false),
    ));
    invalid_cases.push((
        "p9_sem_approval_reference",
        make_bundle("no-p9", BASE_PHYSICAL_MS + 2, 1, false, true),
    ));
    {
        let mut b = make_bundle("p8-unverified", BASE_PHYSICAL_MS + 3, 1, true, true);
        b.envelope
            .as_mut()
            .unwrap()
            .identity_binding
            .binding_lifecycle_state = IdentityLifecycleState::Authenticated;
        invalid_cases.push(("p8_fora_de_verified_in_scope", b));
    }
    {
        let mut b = make_bundle("p8-grants-auth", BASE_PHYSICAL_MS + 4, 1, true, true);
        b.envelope
            .as_mut()
            .unwrap()
            .identity_binding
            .grants_arkhe_authority = true;
        invalid_cases.push(("p8_grants_arkhe_authority_true", b));
    }
    {
        let mut b = make_bundle("p7-empty-parents", BASE_PHYSICAL_MS + 5, 1, true, true);
        b.envelope
            .as_mut()
            .unwrap()
            .causality
            .causal_parent_event_ids
            .clear();
        invalid_cases.push(("p7_hlc_pais_causais_vazios", b));
    }
    {
        let mut b = make_bundle("p7-trace-order", BASE_PHYSICAL_MS + 6, 1, true, true);
        b.envelope
            .as_mut()
            .unwrap()
            .causality
            .trace_correlation_implies_causal_order = true;
        invalid_cases.push(("p7_hlc_trace_implies_causal_order", b));
    }
    {
        let mut b = make_bundle("p6-bad-kidem", BASE_PHYSICAL_MS + 7, 1, true, true);
        b.envelope.as_mut().unwrap().intent.k_idem.k_idem_digest =
            sha256_digest(b"forged-k-idem-digest");
        invalid_cases.push(("p6_k_idem_adulterado", b));
    }
    {
        let mut b = make_bundle("p6-no-fsync", BASE_PHYSICAL_MS + 8, 1, true, true);
        b.envelope
            .as_mut()
            .unwrap()
            .intent
            .outbox_record
            .durable_fsync_confirmed = false;
        invalid_cases.push(("p6_outbox_sem_fsync", b));
    }
    {
        let mut b = make_bundle("freeze-authorized", BASE_PHYSICAL_MS + 9, 1, true, true);
        b.envelope.as_mut().unwrap().freeze_gate = "AUTHORIZED".to_string();
        invalid_cases.push(("freeze_gate_violado", b));
    }

    for (idx, (case_name, bundle)) in invalid_cases.into_iter().enumerate() {
        let resp: Value = http
            .post(&mcp_url)
            .bearer_auth(TEST_MCP_TOKEN)
            .header(MCP_SESSION_ID_HEADER, &session_id)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 9010 + idx,
                "method": "tools/call",
                "params": {
                    "name": "arkhe_submit_work",
                    "arguments": {
                        "prompt": format!("submeter efeito protegido inválido: {case_name}"),
                        "tau_epistemic_label": "HIPÓTESE",
                        "adapter_manifest_id": boot_manifest_id,
                        "guarded_effect": bundle
                    }
                }
            }))
            .send()
            .await
            .unwrap_or_else(|e| panic!("falha HTTP no caso {case_name}: {e}"))
            .json()
            .await
            .unwrap_or_else(|e| panic!("JSON inválido no caso {case_name}: {e}"));
        assert_eq!(
            resp["result"]["isError"], true,
            "caso inválido `{case_name}` deve falhar fechado: {resp}"
        );
        let payload = parse_tool_text_payload(&resp);
        assert_eq!(
            payload["error_code"], ERROR_CODE_USF_GUARDED_DISPATCH_DENIED,
            "caso inválido `{case_name}` deve retornar {ERROR_CODE_USF_GUARDED_DISPATCH_DENIED}: {payload}"
        );
        assert_eq!(
            payload["freeze_gate"], USF_FREEZE_GATE_CODE,
            "caso inválido `{case_name}` deve preservar FREEZE = NOT_AUTHORIZED: {payload}"
        );
    }

    assert!(
        observed_runtime_calls.lock().unwrap().is_empty(),
        "NENHUM envelope USF inválido pode alcançar POST /v1/work no arkhe-runtime"
    );

    // 2. Envelope válido P9 -> P8 -> P7-HLC -> P6 com FREEZE = NOT_AUTHORIZED deve passar
    //    pelo ExecutionBroker::dispatch_external_effect_guarded e atingir POST /v1/work exatamente 1 vez.
    let valid_bundle = make_bundle("valid-ok", BASE_PHYSICAL_MS + 10, 1, true, true);
    let valid_decision_id = valid_bundle.decision.decision_id.clone();
    let valid_resp: Value = http
        .post(&mcp_url)
        .bearer_auth(TEST_MCP_TOKEN)
        .header(MCP_SESSION_ID_HEADER, &session_id)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 9100,
            "method": "tools/call",
            "params": {
                "name": "arkhe_submit_work",
                "arguments": {
                    "prompt": "efeito externo protegido com envelope USF P9->P8->P7-HLC->P6 válido",
                    "tau_epistemic_label": "HIPÓTESE",
                    "adapter_manifest_id": boot_manifest_id,
                    "guarded_effect": valid_bundle
                }
            }
        }))
        .send()
        .await
        .expect("tools/call com envelope USF válido")
        .json()
        .await
        .expect("JSON-RPC com envelope USF válido");
    assert_eq!(
        valid_resp["result"]["isError"], false,
        "envelope USF válido deve ser aceito pelo ExecutionBroker: {valid_resp}"
    );
    {
        let calls = observed_runtime_calls.lock().unwrap();
        assert_eq!(
            calls.len(),
            1,
            "POST /v1/work deve ter sido invocado exatamente 1 vez após validação USF"
        );
        let sent = &calls[0];
        assert!(
            sent.get("guarded_effect").is_none(),
            "pacote bruto guarded_effect não deve vazar sem sanitização ao corpo RPC"
        );
        assert_eq!(
            sent["usf_guarded_dispatch"]["decision_id"], valid_decision_id,
            "comprovante de despacho guardado deve referenciar a AosAuthDecision validada: {sent}"
        );
        assert_eq!(
            sent["usf_guarded_dispatch"]["freeze_gate"], USF_FREEZE_GATE_CODE,
            "comprovante de despacho guardado deve manter FREEZE = NOT_AUTHORIZED: {sent}"
        );
    }

    // 3. Replay do mesmo pacote/nonce deve falhar fechado no ExecutionBroker sem atingir POST /v1/work.
    let replay_resp: Value = http
        .post(&mcp_url)
        .bearer_auth(TEST_MCP_TOKEN)
        .header(MCP_SESSION_ID_HEADER, &session_id)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 9101,
            "method": "tools/call",
            "params": {
                "name": "arkhe_submit_work",
                "arguments": {
                    "prompt": "tentativa de replay do mesmo nonce",
                    "tau_epistemic_label": "HIPÓTESE",
                    "adapter_manifest_id": boot_manifest_id,
                    "guarded_effect": valid_bundle
                }
            }
        }))
        .send()
        .await
        .expect("tools/call replay")
        .json()
        .await
        .expect("JSON-RPC replay");
    assert_eq!(replay_resp["result"]["isError"], true);
    let replay_payload = parse_tool_text_payload(&replay_resp);
    assert_eq!(
        replay_payload["error_code"],
        ERROR_CODE_USF_GUARDED_DISPATCH_DENIED
    );
    assert_eq!(
        observed_runtime_calls.lock().unwrap().len(),
        1,
        "replay rejeitado pelo ExecutionBroker não pode reemitir POST /v1/work"
    );

    mcp_server.abort();
    rt_server.abort();
}

/// Guardrail consumidor fail-first/fail-closed — Dualidade MCP `2026-07-28` (`server/discover` em
/// `stdio` sem `initialize` prévio vs. `initialize` `2025-03-26`/`2024-11-05`), rejeição fail-closed
/// de `roots/list` e parâmetros `roots` e trava `reference_impl != production_ready`.
#[tokio::test]
async fn mcp_2026_07_28_server_discover_duality_roots_guard_and_reference_impl_lock() {
    use arkhe_ai_mcp::rpc::{MCP_PROTOCOL_VERSION_2026_07_28, MCP_ROOTS_DEPRECATED_ERROR_CODE};
    use arkhe_ai_mcp::stdio::serve_stdio;
    use std::io::Cursor;
    use tokio::io::BufReader;

    assert_eq!(MCP_PROTOCOL_VERSION_2026_07_28, "2026-07-28");
    assert_eq!(
        MCP_ROOTS_DEPRECATED_ERROR_CODE,
        "MCP_ROOTS_DEPRECATED_FAIL_CLOSED"
    );

    // 1. Paridade normativa com os contratos UCF publicados
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let contract_path = manifest_dir
        .join("../..")
        .join("docs/contracts/ARKHE-OS-UCF-ADAPTER-INTERFACE-CONTRACT-v0.1-draft.json");
    let contract_raw = std::fs::read_to_string(&contract_path)
        .expect("ARKHE-OS-UCF-ADAPTER-INTERFACE-CONTRACT-v0.1-draft.json deve existir");
    let contract = parse_aos_json_c14n_1_bytes(contract_raw.as_bytes(), true)
        .expect("contrato de interface UCF deve obedecer AOS-JSON-C14N-1");
    let p10_iface = &contract["p10_mcp_adapter_interface"];
    assert_eq!(
        p10_iface["supported_protocol_eras"],
        json!(["2026-07-28", "2025-03-26", "2024-11-05"])
    );
    assert_eq!(
        p10_iface["stdio_handshake_duality"]["era_2026_07_28_method"],
        "server/discover"
    );
    assert_eq!(
        p10_iface["stdio_handshake_duality"]["era_2026_07_28_requires_prior_initialize"],
        false
    );
    assert_eq!(
        p10_iface["roots_trust_policy"]["deprecated_in_2026_07_28"],
        true
    );
    assert_eq!(
        p10_iface["roots_trust_policy"]["trusted_as_security_boundary"],
        false
    );
    assert_eq!(
        p10_iface["roots_trust_policy"]["server_side_allowlist_required"],
        true
    );
    assert_eq!(p10_iface["reference_impl_equals_production_ready"], false);

    let matrix = load_ucf_conformance_matrix();
    let mcp_2026_ids: Vec<&str> = matrix["mcp_2026_07_28_invariants"]
        .as_array()
        .expect("mcp_2026_07_28_invariants deve ser array")
        .iter()
        .filter_map(|item| item["id"].as_str())
        .collect();
    assert_eq!(mcp_2026_ids, vec!["UCF-AI-I19", "UCF-AI-I20", "UCF-AI-I21"]);

    // 2. `server/discover` em `stdio` sem `initialize` prévio (era 2026-07-28)
    let stdio_input = concat!(
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"server/discover\"}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"roots/list\"}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-03-26\"}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2024-11-05\"}}\n"
    );
    let mut stdio_out = Vec::new();
    serve_stdio(
        BufReader::new(Cursor::new(stdio_input.as_bytes())),
        &mut stdio_out,
        None,
    )
    .await
    .expect("serve_stdio deve processar dualidade 2026-07-28 + legado");

    let stdout = String::from_utf8(stdio_out).expect("stdout UTF-8");
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 5, "saída inesperada em stdio: {lines:?}");

    let discover: Value = serde_json::from_str(lines[0]).expect("JSON server/discover");
    assert_eq!(discover["id"], 1);
    assert!(
        discover.get("error").is_none(),
        "server/discover sem initialize prévio deve suceder: {discover}"
    );
    assert_eq!(discover["result"]["protocolVersion"], "2026-07-28");
    assert_eq!(
        discover["result"]["supportedProtocolVersions"],
        json!(["2026-07-28", "2025-03-26", "2024-11-05"])
    );
    assert_eq!(discover["result"]["serverInfo"]["name"], "arkhe-os");
    assert!(discover["result"]["capabilities"].get("tools").is_some());
    assert!(discover["result"]["capabilities"]
        .get("resources")
        .is_some());
    assert!(
        discover["result"]["capabilities"].get("roots").is_none(),
        "server/discover nunca pode anunciar roots como fronteira de confiança: {discover}"
    );
    assert_eq!(
        discover["result"]["rootsTrustPolicy"]["deprecatedIn20260728"],
        true
    );
    assert_eq!(
        discover["result"]["rootsTrustPolicy"]["trustedAsSecurityBoundary"],
        false
    );
    assert_eq!(
        discover["result"]["rootsTrustPolicy"]["serverSideAllowlistRequired"],
        true
    );
    assert_eq!(
        discover["result"]["referenceImplEqualsProductionReady"],
        false
    );

    let tools_list: Value = serde_json::from_str(lines[1]).expect("JSON tools/list");
    assert_eq!(tools_list["id"], 2);
    assert_eq!(
        tools_list["result"]["tools"]
            .as_array()
            .expect("tools array")
            .len(),
        6
    );

    let roots_list: Value = serde_json::from_str(lines[2]).expect("JSON roots/list");
    assert_eq!(roots_list["id"], 3);
    assert!(
        roots_list.get("result").is_none(),
        "roots/list nunca pode retornar result: {roots_list}"
    );
    assert_eq!(roots_list["error"]["code"], -32601);
    assert_eq!(
        roots_list["error"]["data"]["error_code"],
        "MCP_ROOTS_DEPRECATED_FAIL_CLOSED"
    );

    let init_2025: Value = serde_json::from_str(lines[3]).expect("JSON initialize 2025");
    assert_eq!(init_2025["id"], 4);
    assert_eq!(init_2025["result"]["protocolVersion"], "2025-03-26");
    assert!(init_2025["result"]["capabilities"].get("roots").is_none());

    let init_2024: Value = serde_json::from_str(lines[4]).expect("JSON initialize 2024");
    assert_eq!(init_2024["id"], 5);
    assert_eq!(init_2024["result"]["protocolVersion"], "2024-11-05");
    assert!(init_2024["result"]["capabilities"].get("roots").is_none());

    // 3. Rejeição fail-closed de qualquer parâmetro ou capacidade `roots` como bypass de allowlist
    let roots_injection_cases = [
        (
            "initialize com capabilities.roots",
            json!({
                "jsonrpc": "2.0",
                "id": 20,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2026-07-28",
                    "capabilities": { "roots": { "listChanged": true } }
                }
            }),
            -32602,
        ),
        (
            "initialize com params.roots",
            json!({
                "jsonrpc": "2.0",
                "id": 21,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2026-07-28",
                    "roots": ["file:///etc/passwd"]
                }
            }),
            -32602,
        ),
        (
            "server/discover com params.roots",
            json!({
                "jsonrpc": "2.0",
                "id": 22,
                "method": "server/discover",
                "params": {
                    "roots": ["file:///"]
                }
            }),
            -32602,
        ),
        (
            "resources/read com params.roots",
            json!({
                "jsonrpc": "2.0",
                "id": 23,
                "method": "resources/read",
                "params": {
                    "uri": "arkhe://server/info",
                    "roots": ["file:///etc"]
                }
            }),
            -32602,
        ),
        (
            "tools/call com arguments.roots",
            json!({
                "jsonrpc": "2.0",
                "id": 24,
                "method": "tools/call",
                "params": {
                    "name": "arkhe_usf_status",
                    "arguments": {
                        "path": "/boot/vmlinuz",
                        "operation": "write",
                        "zone": "Z1",
                        "roots": ["/boot"]
                    }
                }
            }),
            -32602,
        ),
        (
            "notifications/roots/list_changed com id",
            json!({
                "jsonrpc": "2.0",
                "id": 25,
                "method": "notifications/roots/list_changed"
            }),
            -32601,
        ),
    ];

    for (label, req, expected_code) in roots_injection_cases {
        let sync_resp = handle_rpc_value(&req);
        assert!(
            sync_resp.get("result").is_none(),
            "sync `{label}` deve falhar fechado: {sync_resp}"
        );
        assert_eq!(
            sync_resp["error"]["code"], expected_code,
            "sync `{label}` código inesperado: {sync_resp}"
        );
        assert_eq!(
            sync_resp["error"]["data"]["error_code"], "MCP_ROOTS_DEPRECATED_FAIL_CLOSED",
            "sync `{label}` error_code inesperado: {sync_resp}"
        );

        let async_resp = handle_rpc_async_value(&req, None).await;
        assert!(
            async_resp.get("result").is_none(),
            "async `{label}` deve falhar fechado: {async_resp}"
        );
        assert_eq!(
            async_resp["error"]["code"], expected_code,
            "async `{label}` código inesperado: {async_resp}"
        );
        assert_eq!(
            async_resp["error"]["data"]["error_code"], "MCP_ROOTS_DEPRECATED_FAIL_CLOSED",
            "async `{label}` error_code inesperado: {async_resp}"
        );
    }
}
