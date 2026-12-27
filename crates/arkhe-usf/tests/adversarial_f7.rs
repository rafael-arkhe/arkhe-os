//! Suíte de Testes Positivos, Adversariais (*fail-closed*) e Integração E2E
//! para a Fase F7: `LAB-02` (Database B-Tree/WAL), `LAB-04` (HTTP Server C11),
//! `LAB-21` (Network Protocol) e `LAB-24` (Memory Allocator C11).

use std::collections::{BTreeMap, BTreeSet};

use arkhe_usf::canonical::{canonical_struct_digest, parse_closed_json, sha256_digest};
use arkhe_usf::contracts::{
    validate_lab_domain, CanonicalizationMode, EventEnvelope, EvidenceVerdict, ExecutionContract,
    ExecutionScope, FhsAccessOp, FhsAccessRequest, FhsMountPolicy, LifecycleRecord, LifecycleState,
    NetworkEgress, ResourceBudget, TrustZone, UniversalComponentContract, UsfError,
    SCHEMA_EVENT_V1,
};
use arkhe_usf::governance::{
    invoke_component_guarded, ExecutionBroker, PolicyEngine, PolicyRequest, PolicyRule,
};
use arkhe_usf::labs_f7::{
    default_repo_root, AllocatorArenaConfig, BTreeWalConfig, BTreeWalReceipt, HttpServerC11Receipt,
    HttpServerLimits, Lab02BTreeWalDb, Lab04HttpServerC11, Lab21NetProtocol,
    Lab24MemoryAllocatorC11, MemoryAllocatorC11Receipt, NetProtocolLimits, NetProtocolReceipt,
    NetProtocolState, WalOp, NET_FRAME_FLAG_FIN, NET_FRAME_MAGIC, NET_FRAME_VERSION,
};
use arkhe_usf::orchestrator::BuildOrchestrator;
use arkhe_usf::store::ArtifactStore;

fn default_budget() -> ResourceBudget {
    ResourceBudget {
        cpu_millicores: 250,
        memory_mib: 64,
        disk_mib: 16,
        network_egress: NetworkEgress::Deny,
    }
}

fn sample_event(idempotency_key: &str, payload_digest: &str, seq: u64) -> EventEnvelope {
    EventEnvelope {
        schema_version: SCHEMA_EVENT_V1.to_string(),
        event_id: format!("evt-f7-{seq:04}"),
        idempotency_key: idempotency_key.to_string(),
        sequence_no: seq,
        causation_id: "cause-f7-labs".to_string(),
        producer_identity: "usf.f7.runner".to_string(),
        occurred_at_utc: "2026-12-27T14:00:00Z".to_string(),
        payload_digest: payload_digest.to_string(),
    }
}

fn issue_f7_ec(
    broker: &mut ExecutionBroker,
    policy: &mut PolicyEngine,
    ucc: &UniversalComponentContract,
    fhs_policy: FhsMountPolicy,
    idem_key: &str,
) -> (ExecutionContract, LifecycleRecord) {
    policy.add_rule(PolicyRule {
        identity: "usf-f7-runner".to_string(),
        lab_id: ucc.lab_id.clone(),
        trust_zone: TrustZone::Z2,
        max_scope: ExecutionScope::Lab,
        allowed_permissions: ucc.requested_permissions.iter().cloned().collect(),
        allowed_ports: ucc.ports.iter().map(|p| p.port_id.clone()).collect(),
    });
    let decision = policy
        .evaluate(&PolicyRequest {
            identity: "usf-f7-runner".to_string(),
            lab_id: ucc.lab_id.clone(),
            trust_zone: TrustZone::Z2,
            requested_permissions: ucc.requested_permissions.clone(),
            target_ports: ucc.ports.iter().map(|p| p.port_id.clone()).collect(),
            scope: ExecutionScope::Lab,
        })
        .unwrap();
    let mut lc = LifecycleRecord::new(&ucc.component_id, &ucc.artifact_ref);
    lc.transition(LifecycleState::Specified, None).unwrap();
    lc.transition(LifecycleState::Implemented, None).unwrap();
    let ec = broker
        .issue_execution_contract_with_fhs_policy(
            ucc,
            &lc,
            policy,
            &decision,
            TrustZone::Z2,
            idem_key,
            default_budget(),
            fhs_policy,
            5_000,
        )
        .unwrap();
    (ec, lc)
}

// ============================================================================
// LAB-02 (Database B-Tree/WAL): crash recovery Committed => Recoverable + WAL
// ============================================================================
#[test]
fn lab02_btree_wal_crash_recovery_positive_and_fail_closed() {
    let cfg = BTreeWalConfig {
        order: 3, // Força múltiplos splits de B-Tree para validar balanceamento
        max_key_bytes: 64,
        max_value_bytes: 256,
        max_entries: 16,
    };
    let mut db = Lab02BTreeWalDb::new(cfg).unwrap();

    // Tx 1 (Committed): insere chaves suficientes para provocar splits multi-nível
    let tx1 = db.begin_tx().unwrap();
    for (k, v) in [
        ("k05", "v05"),
        ("k01", "v01"),
        ("k03", "v03"),
        ("k02", "v02"),
        ("k04", "v04"),
        ("k06", "v06"),
    ] {
        db.tx_put(tx1, k, v).unwrap();
    }
    db.commit_tx(tx1).unwrap();
    assert!(db.tree_height().unwrap() >= 2);
    assert_eq!(db.len(), 6);

    // Tx 2 (Committed): atualiza k03 e remove k02
    let tx2 = db.begin_tx().unwrap();
    db.tx_put(tx2, "k03", "v03-updated").unwrap();
    db.tx_delete(tx2, "k02").unwrap();
    db.commit_tx(tx2).unwrap();
    assert_eq!(db.get("k03"), Some("v03-updated"));
    assert_eq!(db.get("k02"), None);

    // Tx 3 (Aborted): nunca deve aparecer no estado nem após recovery
    let tx3 = db.begin_tx().unwrap();
    db.tx_put(tx3, "k99", "aborted-value").unwrap();
    db.abort_tx(tx3).unwrap();
    assert_eq!(db.get("k99"), None);

    // Tx 4 (Uncommitted — simula crash antes do Commit!): gravada no WAL mas sem Commit
    let tx4 = db.begin_tx().unwrap();
    db.tx_put(tx4, "k88", "uncommitted-crash").unwrap();
    assert_eq!(db.get("k88"), None);

    // Crash recovery exclusivamente a partir do WAL persistido:
    // Invariante Committed => Recoverable e descarte de transações Abort/Uncommitted
    let recovered = Lab02BTreeWalDb::recover_from_wal(cfg, db.wal().to_vec()).unwrap();
    assert_eq!(recovered.len(), 5);
    assert_eq!(recovered.get("k01"), Some("v01"));
    assert_eq!(recovered.get("k02"), None);
    assert_eq!(recovered.get("k03"), Some("v03-updated"));
    assert_eq!(recovered.get("k06"), Some("v06"));
    assert_eq!(recovered.get("k99"), None);
    assert_eq!(recovered.get("k88"), None);
    assert_eq!(
        recovered.range_scan("k03", "k05"),
        vec![
            ("k03".to_string(), "v03-updated".to_string()),
            ("k04".to_string(), "v04".to_string()),
            ("k05".to_string(), "v05".to_string()),
        ]
    );
    assert_eq!(
        recovered.state_digest().unwrap(),
        db.state_digest().unwrap()
    );

    // Persistência no ArtifactStore + EVC PASS
    let mut store = ArtifactStore::new();
    let (receipt, ac, evc) = db
        .snapshot_to_store(&mut store, "art-lab02-snap", "2026-12-27T14:00:00Z")
        .unwrap();
    assert!(receipt.recovery_verified);
    assert_eq!(receipt.committed_tx_count, 2);
    assert_eq!(evc.verdict, EvidenceVerdict::Pass);
    assert_eq!(evc.subject_artifact_digest, ac.content_digest);
    let stored = store.get(&ac.content_digest).unwrap();
    let parsed: BTreeWalReceipt = parse_closed_json(&stored.canonical_bytes).unwrap();
    assert_eq!(parsed, receipt);

    // Adversarial 1: WAL adulterado (1 bit alterado em valor) -> ERR_ARTIFACT_INTEGRITY
    let mut tampered_wal = db.wal().to_vec();
    tampered_wal[1].op = WalOp::Put {
        key: "k05".to_string(),
        value: "TAMPERED".to_string(),
    };
    assert!(matches!(
        Lab02BTreeWalDb::recover_from_wal(cfg, tampered_wal),
        Err(UsfError::ArtifactIntegrity { .. })
    ));

    // Adversarial 2: WAL com LSN fora de ordem / salto -> ERR_ARTIFACT_INTEGRITY
    let mut gapped_wal = db.wal().to_vec();
    gapped_wal.remove(0);
    assert!(matches!(
        Lab02BTreeWalDb::recover_from_wal(cfg, gapped_wal),
        Err(UsfError::ArtifactIntegrity { .. })
    ));

    // Adversarial 3: chave com path traversal ou NUL -> fail-closed
    let tx5 = db.begin_tx().unwrap();
    assert!(matches!(
        db.tx_put(tx5, "../etc/passwd", "x"),
        Err(UsfError::SchemaValidation { .. })
    ));
    assert!(matches!(
        db.tx_put(tx5, "bad\0key", "x"),
        Err(UsfError::SchemaValidation { .. })
    ));
}

// ============================================================================
// LAB-04 (HTTP Server C11): paridade C11 + bloqueio fail-closed de smuggling
// ============================================================================
#[test]
fn lab04_http_server_c11_smuggling_and_limits_fail_closed() {
    let repo_root = default_repo_root();
    let limits = HttpServerLimits::default();
    let mut store = ArtifactStore::new();

    // Positivo 1: GET /health válido vinculado aos arquivos reais c-systems-labs/*
    let valid_get = b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n";
    let (receipt, ac, evc) = Lab04HttpServerC11::execute_to_store(
        valid_get,
        limits,
        &repo_root,
        &mut store,
        "art-lab04-health",
        "2026-12-27T14:01:00Z",
    )
    .unwrap();
    assert_eq!(receipt.status_code, 200);
    assert!(receipt.smuggling_guard_active);
    assert_eq!(receipt.c11_binding.c_standard, "c11");
    assert_eq!(
        receipt.c11_binding.source_path,
        "c-systems-labs/src/http_server.c"
    );
    assert_eq!(evc.verdict, EvidenceVerdict::Pass);
    assert_eq!(evc.subject_artifact_digest, ac.content_digest);
    let stored = store.get(&ac.content_digest).unwrap();
    let parsed: HttpServerC11Receipt = parse_closed_json(&stored.canonical_bytes).unwrap();
    assert_eq!(parsed, receipt);

    // Positivo 2: POST /echo com Content-Length exato
    let valid_post = b"POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\n\r\narkhe";
    let parsed_post = Lab04HttpServerC11::parse_request(valid_post, limits).unwrap();
    assert_eq!(parsed_post.content_length, 5);
    assert_eq!(parsed_post.body_digest, sha256_digest(b"arkhe"));

    // Adversarial 1: Request smuggling — Content-Length duplicado
    let dup_cl = b"POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello";
    assert!(matches!(
        Lab04HttpServerC11::parse_request(dup_cl, limits),
        Err(UsfError::PolicyDenied { .. })
    ));

    // Adversarial 2: Request smuggling — Transfer-Encoding + Content-Length
    let te_cl = b"POST /echo HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\nhello";
    assert!(matches!(
        Lab04HttpServerC11::parse_request(te_cl, limits),
        Err(UsfError::PolicyDenied { .. })
    ));

    // Adversarial 3: Bare LF / CRLF inválido nos cabeçalhos
    let bare_lf = b"GET /health HTTP/1.1\nHost: localhost\r\n\r\n";
    assert!(matches!(
        Lab04HttpServerC11::parse_request(bare_lf, limits),
        Err(UsfError::PolicyDenied { .. })
    ));

    // Adversarial 4: Path traversal na URI (literal e percent-encoded)
    for bad_uri in [
        b"GET /../../etc/passwd HTTP/1.1\r\nHost: localhost\r\n\r\n".as_slice(),
        b"GET /%2e%2e/secret HTTP/1.1\r\nHost: localhost\r\n\r\n".as_slice(),
    ] {
        assert!(matches!(
            Lab04HttpServerC11::parse_request(bad_uri, limits),
            Err(UsfError::PolicyDenied { .. })
        ));
    }

    // Adversarial 5: Pipelined smuggling (bytes extras além de Content-Length)
    let trailing =
        b"POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\nhiGET /admin HTTP/1.1\r\n\r\n";
    assert!(matches!(
        Lab04HttpServerC11::parse_request(trailing, limits),
        Err(UsfError::PolicyDenied { .. })
    ));
}

// ============================================================================
// LAB-21 (Network Protocol): framing fragmentado, backpressure e frame limit
// ============================================================================
#[test]
fn lab21_net_protocol_framing_backpressure_and_limits_fail_closed() {
    assert_eq!(Lab21NetProtocol::LAB_ID, "LAB-21");
    assert_eq!(Lab21NetProtocol::COMPONENT_ID, "usf.lab21.net-protocol");
    validate_lab_domain(Lab21NetProtocol::LAB_ID, "Network Protocol")
        .expect("LAB-21 deve mapear para Network Protocol no catálogo canônico");

    let limits = NetProtocolLimits {
        max_frame_bytes: 32,
        max_inflight_frames: 2,
        max_buffer_bytes: 256,
    };
    let mut proto = Lab21NetProtocol::new(limits).unwrap();

    // Positivo 1: entrega fragmentada (chunk a chunk) e reconstrução determinística
    let f1 = Lab21NetProtocol::encode_frame(1, 0, b"frame-um", limits).unwrap();
    let f2 = Lab21NetProtocol::encode_frame(2, 0, b"frame-dois", limits).unwrap();
    let (f1_part_a, f1_part_b) = f1.split_at(19);
    assert_eq!(proto.feed_bytes(f1_part_a).unwrap(), 0);
    assert_eq!(proto.state(), NetProtocolState::Streaming);
    assert_eq!(proto.feed_bytes(f1_part_b).unwrap(), 1);
    assert_eq!(proto.feed_bytes(&f2).unwrap(), 1);
    assert_eq!(proto.inflight_len(), 2);
    assert_eq!(proto.state(), NetProtocolState::Backpressured);

    // Adversarial 1: backpressure — 3º frame com fila inflight cheia é rejeitado fail-closed
    let f3 = Lab21NetProtocol::encode_frame(3, NET_FRAME_FLAG_FIN, b"frame-tres", limits).unwrap();
    assert!(matches!(
        proto.feed_bytes(&f3),
        Err(UsfError::PolicyDenied { .. })
    ));
    assert_eq!(proto.state(), NetProtocolState::Backpressured);

    // Positivo 2: ACK libera crédito de backpressure e permite concluir stream com FIN
    let d1 = proto.pop_and_ack_frame().unwrap().unwrap();
    assert_eq!(d1.seq_no, 1);
    assert_eq!(d1.payload, b"frame-um");
    assert_eq!(proto.state(), NetProtocolState::Streaming);

    // Re-sincroniza sem perder integridade: o buffer ainda contém f3? Não —
    // como f3 já foi anexado ao recv_buf antes do bloqueio de inflight,
    // alimentar slice vazio processa f3 pendente agora que há crédito!
    assert_eq!(proto.feed_bytes(&[]).unwrap(), 1);
    assert_eq!(proto.state(), NetProtocolState::Closed);

    let d2 = proto.pop_and_ack_frame().unwrap().unwrap();
    let d3 = proto.pop_and_ack_frame().unwrap().unwrap();
    assert_eq!(d2.seq_no, 2);
    assert_eq!(d3.seq_no, 3);
    assert_eq!(d3.flags, NET_FRAME_FLAG_FIN);

    // Adversarial 2: bytes após Closed -> fail-closed
    assert!(matches!(
        proto.feed_bytes(b"extra"),
        Err(UsfError::ExecutionFailed { .. })
    ));

    // Persistência no ArtifactStore + EVC PASS
    let mut store = ArtifactStore::new();
    let (receipt, ac, evc) = proto
        .snapshot_to_store(&mut store, "art-lab21-proto", "2026-12-27T14:02:00Z")
        .unwrap();
    assert_eq!(receipt.frames_decoded, 3);
    assert_eq!(receipt.frames_acked, 3);
    assert_eq!(receipt.state, NetProtocolState::Closed);
    assert_eq!(evc.verdict, EvidenceVerdict::Pass);
    assert_eq!(evc.scope.lab_id, "LAB-21");
    assert_eq!(evc.check_id, "chk-lab21-net-protocol-framing");
    assert_eq!(evc.subject_artifact_digest, ac.content_digest);
    let stored = store.get(&ac.content_digest).unwrap();
    let parsed: NetProtocolReceipt = parse_closed_json(&stored.canonical_bytes).unwrap();
    assert_eq!(parsed, receipt);

    // Adversarial 3: frame acima de max_frame_bytes -> Faulted + fail-closed
    let mut proto_oversize = Lab21NetProtocol::new(limits).unwrap();
    let mut forged_oversize = Vec::new();
    forged_oversize.extend_from_slice(&NET_FRAME_MAGIC);
    forged_oversize.push(NET_FRAME_VERSION);
    forged_oversize.push(0);
    forged_oversize.extend_from_slice(&1u64.to_be_bytes());
    forged_oversize.extend_from_slice(&(9999u32).to_be_bytes());
    forged_oversize.extend_from_slice(&[0u8; 32]);
    assert!(matches!(
        proto_oversize.feed_bytes(&forged_oversize),
        Err(UsfError::PolicyDenied { .. })
    ));
    assert_eq!(proto_oversize.state(), NetProtocolState::Faulted);
    assert!(matches!(
        proto_oversize.snapshot_to_store(&mut store, "art-lab21-fault", "2026-12-27T14:02:01Z"),
        Err(UsfError::ExecutionFailed { .. })
    ));

    // Adversarial 4: sequência não monotônica (replay de seq_no=1) -> ERR_NON_MONOTONIC_SEQUENCE
    let mut proto_replay = Lab21NetProtocol::new(limits).unwrap();
    proto_replay.feed_bytes(&f1).unwrap();
    assert!(matches!(
        proto_replay.feed_bytes(&f1),
        Err(UsfError::NonMonotonicSequence { .. })
    ));
    assert_eq!(proto_replay.state(), NetProtocolState::Faulted);

    // Adversarial 5: payload adulterado -> ERR_ARTIFACT_INTEGRITY
    let mut proto_tamper = Lab21NetProtocol::new(limits).unwrap();
    let mut bad_frame = f1.clone();
    let last_idx = bad_frame.len() - 1;
    bad_frame[last_idx] ^= 0xFF;
    assert!(matches!(
        proto_tamper.feed_bytes(&bad_frame),
        Err(UsfError::ArtifactIntegrity { .. })
    ));
}

// ============================================================================
// LAB-24 (Memory Allocator C11): alinhamento, coalescing, double-free, overflow
// ============================================================================
#[test]
fn lab24_memory_allocator_c11_double_free_overflow_and_canary_fail_closed() {
    let repo_root = default_repo_root();
    let cfg = AllocatorArenaConfig {
        arena_bytes: 256,
        alignment: 16,
    };
    let mut alloc = Lab24MemoryAllocatorC11::new(cfg).unwrap();

    // Positivo: alocação alinhada a 16B, splitting, calloc zerado e coalescing
    let p1 = alloc.alloc(24).unwrap(); // 32 bytes alinhados
    let p2 = alloc.calloc(4, 8).unwrap(); // 32 bytes zerados
    let p3 = alloc.alloc(64).unwrap();
    assert_eq!(p1 % 16, 0);
    assert_eq!(p2 % 16, 0);
    assert_eq!(p3 % 16, 0);
    assert_eq!(alloc.read_slice(p2, 32).unwrap(), &[0u8; 32]);

    alloc.write_slice(p1, b"arkhe-f7-slab").unwrap();
    assert_eq!(alloc.read_slice(p1, 13).unwrap(), b"arkhe-f7-slab");

    // Libera p1 e p2 -> deve executar coalescing
    alloc.free(p1).unwrap();
    alloc.free(p2).unwrap();

    // Adversarial 1: double-free -> fail-closed
    assert!(matches!(alloc.free(p1), Err(UsfError::PolicyDenied { .. })));

    // Adversarial 2: overflow de multiplicação em calloc -> fail-closed
    assert!(matches!(
        alloc.calloc(usize::MAX, 2),
        Err(UsfError::ExecutionFailed { .. })
    ));

    // Adversarial 3: ponteiro interior / desalinhado / fora da arena -> fail-closed
    assert!(matches!(
        alloc.free(p3 + 8),
        Err(UsfError::PolicyDenied { .. })
    ));
    assert!(matches!(
        alloc.free(1024),
        Err(UsfError::PolicyDenied { .. })
    ));

    // Adversarial 4: OOM (alocação maior que a arena) -> fail-closed
    assert!(matches!(
        alloc.alloc(512),
        Err(UsfError::ExecutionFailed { .. })
    ));

    // Adversarial 5: buffer overflow em write_slice -> fail-closed
    assert!(matches!(
        alloc.write_slice(p3, &[0xAA; 128]),
        Err(UsfError::PolicyDenied { .. })
    ));

    // Positivo: persistência no ArtifactStore + EVC PASS vinculado a memory_allocator.c
    let mut store = ArtifactStore::new();
    let (receipt, ac, evc) = alloc
        .execute_to_store(
            &repo_root,
            &mut store,
            "art-lab24-alloc",
            "2026-12-27T14:03:00Z",
        )
        .unwrap();
    assert!(receipt.canary_intact);
    assert!(receipt.coalesced_merges >= 1);
    assert_eq!(receipt.live_allocations, 1);
    assert_eq!(
        receipt.c11_binding.source_path,
        "c-systems-labs/src/memory_allocator.c"
    );
    assert_eq!(evc.verdict, EvidenceVerdict::Pass);
    assert_eq!(evc.subject_artifact_digest, ac.content_digest);
    let stored = store.get(&ac.content_digest).unwrap();
    let parsed: MemoryAllocatorC11Receipt = parse_closed_json(&stored.canonical_bytes).unwrap();
    assert_eq!(parsed, receipt);

    // Adversarial 6: corrupção de canário detectada fail-closed em validate() e free()
    let mut corrupted = alloc.clone();
    assert!(corrupted.tamper_canary_for_test(p3));
    assert!(matches!(
        corrupted.validate(),
        Err(UsfError::ArtifactIntegrity { .. })
    ));
    assert!(matches!(
        corrupted.free(p3),
        Err(UsfError::ArtifactIntegrity { .. })
    ));
}

// ============================================================================
// Teste Consumidor E2E (falha se deletado): Os 4 Labs F7 orquestrados via
// BuildOrchestrator, PolicyEngine, ExecutionBroker, FhsMountPolicy e EVC PASS
// ============================================================================
#[test]
fn e2e_f7_four_labs_orchestrated_via_execution_broker() {
    let repo_root = default_repo_root();
    let mut store = ArtifactStore::new();
    let mut policy = PolicyEngine::new();
    let mut broker = ExecutionBroker::new("broker-f7-e2e", "secret-f7-e2e");

    // 1. Registrar artefatos dos 4 labs F7 no ArtifactStore
    let bin_02 = store
        .store_payload(
            "bin-lab02",
            b"usf-lab02-btree-wal-v0.1.0",
            CanonicalizationMode::RawBytes,
            "application/octet-stream",
            Lab02BTreeWalDb::COMPONENT_ID,
            Vec::new(),
            "2026-12-27T14:00:00Z",
        )
        .unwrap();
    let bin_04 = store
        .store_payload(
            "bin-lab04",
            b"usf-lab04-http-c11-v0.1.0",
            CanonicalizationMode::RawBytes,
            "application/octet-stream",
            Lab04HttpServerC11::COMPONENT_ID,
            Vec::new(),
            "2026-12-27T14:00:00Z",
        )
        .unwrap();
    let bin_21 = store
        .store_payload(
            "bin-lab21",
            b"usf-lab21-net-protocol-v0.1.0",
            CanonicalizationMode::RawBytes,
            "application/octet-stream",
            Lab21NetProtocol::COMPONENT_ID,
            Vec::new(),
            "2026-12-27T14:00:00Z",
        )
        .unwrap();
    let bin_24 = store
        .store_payload(
            "bin-lab24",
            b"usf-lab24-memory-allocator-c11-v0.1.0",
            CanonicalizationMode::RawBytes,
            "application/octet-stream",
            Lab24MemoryAllocatorC11::COMPONENT_ID,
            Vec::new(),
            "2026-12-27T14:00:00Z",
        )
        .unwrap();

    let ucc_02 = Lab02BTreeWalDb::ucc(bin_02.content_digest);
    let ucc_04 = Lab04HttpServerC11::ucc(bin_04.content_digest);
    let ucc_21 = Lab21NetProtocol::ucc(bin_21.content_digest);
    let ucc_24 = Lab24MemoryAllocatorC11::ucc(bin_24.content_digest);

    validate_lab_domain(&ucc_21.lab_id, "Network Protocol")
        .expect("UCC de Lab21NetProtocol deve corresponder ao domínio canônico Network Protocol");

    let manifests = vec![
        Lab02BTreeWalDb::manifest(canonical_struct_digest(&ucc_02).unwrap()),
        Lab04HttpServerC11::manifest(canonical_struct_digest(&ucc_04).unwrap()),
        Lab21NetProtocol::manifest(canonical_struct_digest(&ucc_21).unwrap()),
        Lab24MemoryAllocatorC11::manifest(canonical_struct_digest(&ucc_24).unwrap()),
    ];
    let components = vec![
        ucc_02.clone(),
        ucc_04.clone(),
        ucc_21.clone(),
        ucc_24.clone(),
    ];

    // 2. Validar manifestos e UCCs no BuildOrchestrator
    let plan = BuildOrchestrator::new()
        .plan_build(&manifests, &components, &[], &BTreeMap::new(), &[])
        .unwrap();
    assert_eq!(
        plan.build_order,
        vec!["LAB-02", "LAB-04", "LAB-21", "LAB-24"]
    );

    // 3. Executar LAB-02 sob ExecutionBroker com verificação FhsMountPolicy
    let (ec_02, lc_02) = issue_f7_ec(
        &mut broker,
        &mut policy,
        &ucc_02,
        Lab02BTreeWalDb::fhs_mount_policy(),
        "idem-f7-e2e-lab02-01",
    );
    let out_02 = broker
        .execute_with_fhs_checks(
            &ec_02,
            &lc_02,
            &sample_event("idem-f7-e2e-lab02-01", &sha256_digest(b"db-e2e"), 1),
            &policy,
            &[FhsAccessRequest {
                path: "/var/z2/db/wal.log".to_string(),
                operation: FhsAccessOp::Write,
                actor_is_root: false,
                caller_zone: TrustZone::Z2,
                artifact_digest: None,
            }],
            None,
            || {
                let mut db = Lab02BTreeWalDb::new(BTreeWalConfig::default())?;
                let tx = db.begin_tx()?;
                db.tx_put(tx, "usf:block", "F7")?;
                db.commit_tx(tx)?;
                let (rec, ac, evc) =
                    db.snapshot_to_store(&mut store, "art-e2e-lab02", "2026-12-27T14:00:01Z")?;
                assert!(rec.recovery_verified);
                assert_eq!(evc.verdict, EvidenceVerdict::Pass);
                Ok(ac.content_digest.into_bytes())
            },
        )
        .unwrap();
    assert!(store
        .get(&String::from_utf8(out_02.output_bytes).unwrap())
        .is_ok());

    // 4. Executar LAB-04 sob ExecutionBroker
    let (ec_04, lc_04) = issue_f7_ec(
        &mut broker,
        &mut policy,
        &ucc_04,
        Lab04HttpServerC11::fhs_mount_policy(),
        "idem-f7-e2e-lab04-01",
    );
    let out_04 = invoke_component_guarded(
        &mut broker,
        Some(&ec_04),
        &lc_04,
        &sample_event("idem-f7-e2e-lab04-01", &sha256_digest(b"http-e2e"), 1),
        || {
            let (rec, ac, evc) = Lab04HttpServerC11::execute_to_store(
                b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
                HttpServerLimits::default(),
                &repo_root,
                &mut store,
                "art-e2e-lab04",
                "2026-12-27T14:00:02Z",
            )?;
            assert_eq!(rec.status_code, 200);
            assert_eq!(evc.verdict, EvidenceVerdict::Pass);
            Ok(ac.content_digest.into_bytes())
        },
    )
    .unwrap();
    assert!(store
        .get(&String::from_utf8(out_04.output_bytes).unwrap())
        .is_ok());

    // 5. Executar LAB-21 sob ExecutionBroker
    let (ec_21, lc_21) = issue_f7_ec(
        &mut broker,
        &mut policy,
        &ucc_21,
        Lab21NetProtocol::fhs_mount_policy(),
        "idem-f7-e2e-lab21-01",
    );
    let out_21 = invoke_component_guarded(
        &mut broker,
        Some(&ec_21),
        &lc_21,
        &sample_event("idem-f7-e2e-lab21-01", &sha256_digest(b"net-e2e"), 1),
        || {
            let lim = NetProtocolLimits::default();
            let mut proto = Lab21NetProtocol::new(lim)?;
            let frame = Lab21NetProtocol::encode_frame(1, NET_FRAME_FLAG_FIN, b"ok-f7", lim)?;
            proto.feed_bytes(&frame)?;
            let _ = proto.pop_and_ack_frame()?;
            let (rec, ac, evc) =
                proto.snapshot_to_store(&mut store, "art-e2e-lab21", "2026-12-27T14:00:03Z")?;
            assert_eq!(rec.state, NetProtocolState::Closed);
            assert_eq!(evc.verdict, EvidenceVerdict::Pass);
            assert_eq!(evc.scope.lab_id, "LAB-21");
            assert_eq!(evc.check_id, "chk-lab21-net-protocol-framing");
            Ok(ac.content_digest.into_bytes())
        },
    )
    .unwrap();
    assert!(store
        .get(&String::from_utf8(out_21.output_bytes).unwrap())
        .is_ok());

    // 6. Executar LAB-24 sob ExecutionBroker
    let (ec_24, lc_24) = issue_f7_ec(
        &mut broker,
        &mut policy,
        &ucc_24,
        Lab24MemoryAllocatorC11::fhs_mount_policy(),
        "idem-f7-e2e-lab24-01",
    );
    let out_24 = invoke_component_guarded(
        &mut broker,
        Some(&ec_24),
        &lc_24,
        &sample_event("idem-f7-e2e-lab24-01", &sha256_digest(b"alloc-e2e"), 1),
        || {
            let mut alloc = Lab24MemoryAllocatorC11::new(AllocatorArenaConfig::default())?;
            let ptr = alloc.calloc(8, 16)?;
            alloc.free(ptr)?;
            let (rec, ac, evc) = alloc.execute_to_store(
                &repo_root,
                &mut store,
                "art-e2e-lab24",
                "2026-12-27T14:00:04Z",
            )?;
            assert!(rec.canary_intact);
            assert_eq!(rec.live_allocations, 0);
            assert_eq!(evc.verdict, EvidenceVerdict::Pass);
            Ok(ac.content_digest.into_bytes())
        },
    )
    .unwrap();
    assert!(store
        .get(&String::from_utf8(out_24.output_bytes).unwrap())
        .is_ok());

    // 7. Garante que campos desconhecidos em receipts fechados são rejeitados fail-closed
    assert!(parse_closed_json::<BTreeWalReceipt>(br#"{"extra_field":true}"#).is_err());
    assert!(parse_closed_json::<HttpServerC11Receipt>(br#"{"extra_field":true}"#).is_err());
    assert!(parse_closed_json::<NetProtocolReceipt>(br#"{"extra_field":true}"#).is_err());
    assert!(parse_closed_json::<MemoryAllocatorC11Receipt>(br#"{"extra_field":true}"#).is_err());

    // 8. Confirma os 4 labs distintos no Bloco F7 (11 -> 15/25 laboratórios verificados)
    let lab_ids: BTreeSet<&str> = manifests.iter().map(|m| m.lab_id.as_str()).collect();
    assert_eq!(lab_ids.len(), 4);
}
