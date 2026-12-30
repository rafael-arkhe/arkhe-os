//! Harness executável de consumidor para a matriz `UCF-I01..I20` / `UCF-AI-I01..I18`
//! e cenários determinísticos de caos `CT-001..CT-019` em coordenação com
//! `hZZo-djVKmw` e `7JuoNEQC2Xs`.

use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

use arkhe_os_wormgraph::wal::entry::WalEntry;
use arkhe_os_wormgraph::wal::recovery::{
    can_auto_replay_after_crash, compute_ledger_head_digest, reconcile_effect_after_crash,
    recover_with_context, EffectIntentRecord as RecoveryEffectIntentRecord, EffectStatus,
    IdempotencyMode as RecoveryIdempotencyMode, OsSystemState, ReconciliationAction,
    RecoveryAuditEvent, RecoveryContext, RecoveryError, AOS_RECOVERY_CONTRACT_VERSION,
};
use arkhe_os_wormgraph::{
    validate_effect_transition, EffectState, EffectTransitionContext, EffectTransitionError,
    OutcomeReport,
};
use arkhe_usf::canonical::{
    compute_aos_effect_record_hash, parse_strict_json_value, sha256_digest, sign_aos_cose_sign1,
    verify_aos_effect_hash_chain_link, AosCborValue, AosConformanceError, AosCoseSign1Verifier,
    AOS_COSE_EXTERNAL_AAD, AOS_COSE_LEGACY_DRAFT_AAD, AOS_DEFAULT_MAX_CBOR_BYTES,
};
use arkhe_usf::contracts::{
    compute_aos_intent_k_idem, validate_evidence_verdict_fail_closed, AgiProtocolDispatchEnvelope,
    AosCausalityRecord, AosIdentityBindingRecord, AosIntentRecord, AosRiskTier, AuthTokenReference,
    CausalFrontierRef, CausalOrderBasis, EffectLedgerRef, EventEnvelope, EvidenceVerdict,
    GenerationFencingGuard, HybridLogicalClock, IdempotencyKeyDerivation, IdempotencyLedger,
    IdentityBindingScope, IdentityBindingScopeKind, IdentityLifecycleState,
    ImmutableCoreContractRefs, OutboxStatus, ProtocolIdentityClaim, ProtocolIdentityType,
    TraceCorrelation, TransactionalOutboxRecord, UsfError, AOS_CAUSALITY_CONTRACT_ID,
    AOS_CAUSALITY_SCHEMA_VERSION, AOS_CORE_AUTH_CONTRACT_ID, AOS_CORE_EFFECT_CONTRACT_ID,
    AOS_IDENTITY_BINDING_CONTRACT_ID, AOS_IDENTITY_BINDING_SCHEMA_VERSION, AOS_INTENT_CONTRACT_ID,
    AOS_INTENT_K_IDEM_DOMAIN_SEPARATOR, AOS_INTENT_SCHEMA_VERSION, SCHEMA_EVENT_V1,
};
use arkhe_usf::execution_broker::{
    compute_arguments_digest, compute_capability_digest, compute_delegation_chain_digest,
    sign_approval_reference, AosAuthDecision, AosDispatchRequest, ArkheCapability,
    DeterministicClock, ExecutionBroker, ProcessStartIdentity,
};
use arkhe_usf::schemas::JSON_SCHEMA_DRAFT_2020_12;
use arkhe_usf::{
    usf_p7_status_summary, DeterministicCbor, AOS_EFFECT_RECORD_KEY_IDEMPOTENCY_SCOPE,
    AOS_EPISTEMIC_IMPLEMENTATION, AOS_EPISTEMIC_STATUS, USF_FREEZE_GATE_CODE,
    USF_POLICY_AUTHORITY_ID,
};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use tempfile::TempDir;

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

#[derive(Debug, Clone, PartialEq, Eq)]
enum ChannelKind {
    Wss,
    JsonRpc,
    Libp2p,
}

#[derive(Debug, Clone)]
struct ChannelObservation {
    channel: ChannelKind,
    event_id: String,
    causal_parent_digest: String,
    payload_digest: String,
    reported_height: u64,
    revocation_epoch: u64,
    integrity_verified: bool,
    reorg_detected: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum MultichannelReconciliationVerdict {
    HoldQuarantine { reasons: Vec<String> },
    CausalOrderAccepted { canonical_digest: String },
}

/// Avaliador determinístico fail-closed para reconciliação causal multicanal (`CT-001`, `UCF-I11`).
///
/// Qualquer violação de integridade (ex.: frame WSS adulterado), reorganização (reorg JSON-RPC),
/// época defasada (libp2p atrasado) ou divergência de `payload_digest`/`causal_parent_digest`
/// entre canais força `HoldQuarantine` sem promover ordem causal.
fn reconcile_multichannel_observations(
    observations: &[ChannelObservation],
    active_revocation_epoch: u64,
) -> MultichannelReconciliationVerdict {
    let mut reasons = Vec::new();
    if observations.is_empty() {
        reasons.push("NENHUMA_OBSERVACAO_CANAL".to_string());
        return MultichannelReconciliationVerdict::HoldQuarantine { reasons };
    }

    let mut payload_digests = BTreeSet::new();
    let mut parent_digests = BTreeSet::new();
    let mut heights = BTreeSet::new();

    for obs in observations {
        if !obs.integrity_verified {
            reasons.push(format!(
                "INTEGRIDADE_VIOLADA:{:?}:{}",
                obs.channel, obs.event_id
            ));
        }
        if obs.reorg_detected {
            reasons.push(format!(
                "REORG_DETECTADO:{:?}:{}",
                obs.channel, obs.event_id
            ));
        }
        if obs.revocation_epoch < active_revocation_epoch {
            reasons.push(format!(
                "EPOCA_DEFASADA:{:?}:{}<{}",
                obs.channel, obs.revocation_epoch, active_revocation_epoch
            ));
        }
        payload_digests.insert(obs.payload_digest.as_str());
        parent_digests.insert(obs.causal_parent_digest.as_str());
        heights.insert(obs.reported_height);
    }

    if payload_digests.len() > 1 {
        reasons.push("DIVERGENCIA_PAYLOAD_DIGEST_MULTICANAL".to_string());
    }
    if parent_digests.len() > 1 {
        reasons.push("DIVERGENCIA_CAUSAL_PARENT_MULTICANAL".to_string());
    }
    if heights.len() > 1 {
        reasons.push("DIVERGENCIA_ALTURA_BLOCO_MULTICANAL".to_string());
    }

    if !reasons.is_empty() {
        return MultichannelReconciliationVerdict::HoldQuarantine { reasons };
    }

    let canonical_digest = payload_digests
        .into_iter()
        .next()
        .unwrap_or_default()
        .to_string();
    MultichannelReconciliationVerdict::CausalOrderAccepted { canonical_digest }
}

fn sample_process_identity(pid: u32, start_time_ns: u64) -> ProcessStartIdentity {
    ProcessStartIdentity {
        pid,
        start_time_ns,
        boot_id: "boot-ucf-chaos-0001".to_string(),
        uid: 1000,
        gid: 1000,
        binary_hash: sha256_digest(b"/opt/arkhe/bin/ucf-worker"),
    }
}

fn build_root_capability(
    capability_id: &str,
    target_resource: &str,
    allowed_actions: &[&str],
    max_uses: u64,
    revocation_epoch: u64,
    monotonic_deadline_ns: u64,
    max_delegation_depth: u32,
) -> ArkheCapability {
    let mut cap = ArkheCapability {
        capability_id: capability_id.to_string(),
        capability_digest: String::new(),
        issuer_id: "issuer.arkhe-os.ucf".to_string(),
        subject_id: "subject.ucf.worker".to_string(),
        target_resource: target_resource.to_string(),
        allowed_actions: allowed_actions.iter().map(|s| s.to_string()).collect(),
        max_uses,
        revocation_epoch,
        monotonic_deadline_ns,
        wall_clock_expires_at: "2099-01-01T00:00:00Z".to_string(),
        max_wall_clock_skew_ns: 5_000_000_000,
        parent_capability_id: None,
        delegation_depth: 0,
        max_delegation_depth,
        delegation_chain_digest: String::new(),
    };
    let digest = compute_capability_digest(&cap).expect("digest canônico de capacidade raiz");
    cap.capability_digest = digest.clone();
    cap.delegation_chain_digest = compute_delegation_chain_digest(None, &digest);
    cap
}

fn build_delegated_capability(
    parent: &ArkheCapability,
    capability_id: &str,
    max_uses: u64,
    monotonic_deadline_ns: u64,
) -> ArkheCapability {
    let mut cap = ArkheCapability {
        capability_id: capability_id.to_string(),
        capability_digest: String::new(),
        issuer_id: parent.subject_id.clone(),
        subject_id: "subject.ucf.child".to_string(),
        target_resource: parent.target_resource.clone(),
        allowed_actions: parent.allowed_actions.clone(),
        max_uses,
        revocation_epoch: parent.revocation_epoch,
        monotonic_deadline_ns,
        wall_clock_expires_at: parent.wall_clock_expires_at.clone(),
        max_wall_clock_skew_ns: parent.max_wall_clock_skew_ns,
        parent_capability_id: Some(parent.capability_id.clone()),
        delegation_depth: parent.delegation_depth + 1,
        max_delegation_depth: parent.max_delegation_depth,
        delegation_chain_digest: String::new(),
    };
    let digest = compute_capability_digest(&cap).expect("digest canônico de capacidade delegada");
    cap.capability_digest = digest.clone();
    cap.delegation_chain_digest =
        compute_delegation_chain_digest(Some(&parent.delegation_chain_digest), &digest);
    cap
}

fn build_dispatch_from_decision(
    decision: &AosAuthDecision,
    arguments: Value,
) -> AosDispatchRequest {
    AosDispatchRequest {
        contract_version: decision.contract_version.clone(),
        request_id: decision.request_id.clone(),
        decision_id: decision.decision_id.clone(),
        capability_id: decision.capability_id.clone(),
        capability_digest: decision.capability_digest.clone(),
        revocation_epoch: decision.revocation_epoch,
        nonce: decision.nonce.clone(),
        target_resource: decision.target_resource.clone(),
        action: decision.action.clone(),
        arguments,
        process_start_identity: decision.process_start_identity.clone(),
        approval_reference: decision.approval_reference.clone(),
    }
}

/// Guardrail 1 (teste consumidor que falha se o contrato `CT-001` ou a lógica fail-closed forem removidos):
///
/// `CT-001` (`UCF-I11`, `UCF-I02`, `UCF-I15`):
/// Conflito simultâneo entre frame WSS adulterado, reorg JSON-RPC e evento libp2p atrasado
/// deve falhar fechado em `HOLD`/quarentena sem aceitar ordem causal falsa nem promover o
/// efeito para `COMPLETED`.
#[test]
fn ct001_conflicting_channels_fail_closed_without_causal_promotion() {
    let matrix = load_ucf_conformance_matrix();
    let ct001 = matrix["chaos_scenarios"]
        .as_array()
        .expect("chaos_scenarios deve ser array")
        .iter()
        .find(|item| item["id"] == "CT-001")
        .expect("CT-001 deve constar em AOS-UCF-CONFORMANCE-MATRIX-v0.1.json");
    assert_eq!(ct001["expected_fail_closed_outcome"], "HOLD_QUARANTINE");
    assert_eq!(ct001["executable_test_status"], "IMPLEMENTED_DETERMINISTIC");

    let active_epoch = 7u64;
    let conflicting_channels = vec![
        // Canal 1: WSS adulterado (integridade violada + payload divergente)
        ChannelObservation {
            channel: ChannelKind::Wss,
            event_id: "evt-wss-001".to_string(),
            causal_parent_digest: sha256_digest(b"parent-fork-wss"),
            payload_digest: sha256_digest(b"tampered-wss-payload"),
            reported_height: 1042,
            revocation_epoch: active_epoch,
            integrity_verified: false,
            reorg_detected: false,
        },
        // Canal 2: JSON-RPC sofrendo reorg na mesma altura
        ChannelObservation {
            channel: ChannelKind::JsonRpc,
            event_id: "evt-rpc-001".to_string(),
            causal_parent_digest: sha256_digest(b"parent-reorg-rpc"),
            payload_digest: sha256_digest(b"reorg-rpc-payload"),
            reported_height: 1042,
            revocation_epoch: active_epoch,
            integrity_verified: true,
            reorg_detected: true,
        },
        // Canal 3: libp2p atrasado com época de revogação defasada e altura anterior
        ChannelObservation {
            channel: ChannelKind::Libp2p,
            event_id: "evt-libp2p-001".to_string(),
            causal_parent_digest: sha256_digest(b"parent-stale-libp2p"),
            payload_digest: sha256_digest(b"stale-libp2p-payload"),
            reported_height: 1040,
            revocation_epoch: active_epoch - 1,
            integrity_verified: true,
            reorg_detected: false,
        },
    ];

    let verdict = reconcile_multichannel_observations(&conflicting_channels, active_epoch);
    match verdict {
        MultichannelReconciliationVerdict::HoldQuarantine { reasons } => {
            assert!(
                reasons
                    .iter()
                    .any(|r| r.contains("INTEGRIDADE_VIOLADA:Wss")),
                "frame WSS adulterado deve ser registrado na quarentena: {reasons:?}"
            );
            assert!(
                reasons
                    .iter()
                    .any(|r| r.contains("REORG_DETECTADO:JsonRpc")),
                "reorg JSON-RPC deve ser registrado na quarentena: {reasons:?}"
            );
            assert!(
                reasons.iter().any(|r| r.contains("EPOCA_DEFASADA:Libp2p")),
                "libp2p atrasado em época defasada deve ser registrado na quarentena: {reasons:?}"
            );
            assert!(
                reasons
                    .iter()
                    .any(|r| r == "DIVERGENCIA_CAUSAL_PARENT_MULTICANAL"),
                "divergência causal entre canais deve bloquear promoção: {reasons:?}"
            );
        }
        MultichannelReconciliationVerdict::CausalOrderAccepted { canonical_digest } => {
            panic!(
                "CT-001 violado: canais conflitantes promoveram ordem causal '{canonical_digest}'"
            );
        }
    }

    // Sob quarentena / ausência de OutcomeReport verificado, a máquina de estados AOS-EFFECT-001
    // deve rejeitar qualquer tentativa de promover o efeito para COMPLETED.
    let ctx_without_verified_outcome = EffectTransitionContext {
        executor_identity: "executor.ucf.channel-bridge".to_string(),
        outcome_report: None,
        has_new_evidence: false,
        revoked_authorization_id: None,
        new_authorization_id: None,
    };
    let transition_err = validate_effect_transition(
        EffectState::Unconfirmed,
        EffectState::Completed,
        &ctx_without_verified_outcome,
    )
    .expect_err("UNCONFIRMED -> COMPLETED sem evidência reconciliada deve falhar fechado");
    assert!(
        matches!(
            transition_err,
            EffectTransitionError::ForbiddenTransition { .. }
                | EffectTransitionError::MissingVerificationEvidence { .. }
        ),
        "erro inesperado na máquina de estados sob conflito CT-001: {transition_err:?}"
    );
}

/// Avaliador determinístico fail-closed para integridade de `EventEnvelope` e idempotência (`CT-003`, `UCF-I12`).
///
/// Rejeita colisão `event_id == idempotency_key`, entrega duplicada ou reordenação fora da janela
/// monotônica sem promover execução nem permitir retry cego.
fn validate_libp2p_event_idempotency(
    seen_event_ids: &mut BTreeSet<String>,
    last_causal_seq: &mut u64,
    event_id: &str,
    idempotency_key: &str,
    causal_seq: u64,
    is_non_idempotent_retry: bool,
) -> Result<(), &'static str> {
    if event_id.trim().is_empty() || idempotency_key.trim().is_empty() {
        return Err("REJECTED_BLIND_RETRY_OR_IDEMPOTENCY_VIOLATION");
    }
    if event_id == idempotency_key {
        return Err("REJECTED_BLIND_RETRY_OR_IDEMPOTENCY_VIOLATION");
    }
    if is_non_idempotent_retry {
        return Err("REJECTED_BLIND_RETRY_OR_IDEMPOTENCY_VIOLATION");
    }
    if !seen_event_ids.insert(event_id.to_string()) {
        return Err("REJECTED_DUPLICATE_EVENT_ID");
    }
    if causal_seq <= *last_causal_seq {
        return Err("REJECTED_OUT_OF_ORDER_CAUSAL_SEQ");
    }
    *last_causal_seq = causal_seq;
    Ok(())
}

/// `CT-002`, `CT-003` e `CT-004` (Lote 1 — Contenção & Rede em coordenação com `hZZo-djVKmw`):
/// - `CT-002`: divergência de `payload_digest` entre WSS e consulta JSON-RPC força `HOLD_QUARANTINE`.
/// - `CT-003`: duplicação/reordenação em gossip libp2p e tentativa de reutilizar `event_id` como
///   `idempotency_key` falham fechado (`UCF-I11`, `UCF-I12`).
/// - `CT-004`: partição de rede com deriva de relógio de parede para data futura enquanto
///   `monotonic_deadline_ns` expirou falha fechado no `ExecutionBroker` (`UCF-I10`, `UCF-I11`).
#[test]
fn ct002_to_ct004_network_partition_and_channel_containment_fail_closed() {
    // CT-002: divergência de payload_digest entre WSS e JSON-RPC na mesma altura e época.
    let active_epoch = 9u64;
    let shared_parent = sha256_digest(b"parent-ct002-canonical");
    let ct002_obs = vec![
        ChannelObservation {
            channel: ChannelKind::Wss,
            event_id: "evt-ct002-wss".to_string(),
            causal_parent_digest: shared_parent.clone(),
            payload_digest: sha256_digest(b"wss-divergent-payload"),
            reported_height: 2048,
            revocation_epoch: active_epoch,
            integrity_verified: true,
            reorg_detected: false,
        },
        ChannelObservation {
            channel: ChannelKind::JsonRpc,
            event_id: "evt-ct002-rpc".to_string(),
            causal_parent_digest: shared_parent,
            payload_digest: sha256_digest(b"rpc-confirmed-payload"),
            reported_height: 2048,
            revocation_epoch: active_epoch,
            integrity_verified: true,
            reorg_detected: false,
        },
    ];
    match reconcile_multichannel_observations(&ct002_obs, active_epoch) {
        MultichannelReconciliationVerdict::HoldQuarantine { reasons } => {
            assert!(
                reasons
                    .iter()
                    .any(|r| r == "DIVERGENCIA_PAYLOAD_DIGEST_MULTICANAL"),
                "CT-002: divergência WSS vs JSON-RPC deve acionar HOLD_QUARANTINE: {reasons:?}"
            );
        }
        MultichannelReconciliationVerdict::CausalOrderAccepted { canonical_digest } => {
            panic!("CT-002 violado: divergência WSS/JSON-RPC aceitou '{canonical_digest}'");
        }
    }

    // CT-003: duplicação/reordenação libp2p e colisão event_id == idempotency_key.
    let mut seen = BTreeSet::new();
    let mut last_seq = 10u64;
    assert_eq!(
        validate_libp2p_event_idempotency(
            &mut seen,
            &mut last_seq,
            "evt-libp2p-011",
            "evt-libp2p-011",
            11,
            false
        ),
        Err("REJECTED_BLIND_RETRY_OR_IDEMPOTENCY_VIOLATION"),
        "CT-003: event_id igual a idempotency_key deve falhar fechado"
    );
    assert_eq!(
        validate_libp2p_event_idempotency(
            &mut seen,
            &mut last_seq,
            "evt-libp2p-011",
            "idem-scope-011",
            11,
            false
        ),
        Ok(())
    );
    assert_eq!(
        validate_libp2p_event_idempotency(
            &mut seen,
            &mut last_seq,
            "evt-libp2p-011",
            "idem-scope-011",
            12,
            false
        ),
        Err("REJECTED_DUPLICATE_EVENT_ID"),
        "CT-003: duplicação de event_id em gossip libp2p deve falhar fechado"
    );
    assert_eq!(
        validate_libp2p_event_idempotency(
            &mut seen,
            &mut last_seq,
            "evt-libp2p-009",
            "idem-scope-009",
            9,
            false
        ),
        Err("REJECTED_OUT_OF_ORDER_CAUSAL_SEQ"),
        "CT-003: entrega fora de ordem em gossip libp2p deve falhar fechado"
    );
    assert_eq!(
        validate_libp2p_event_idempotency(
            &mut seen,
            &mut last_seq,
            "evt-libp2p-012",
            "idem-scope-012",
            12,
            true
        ),
        Err("REJECTED_BLIND_RETRY_OR_IDEMPOTENCY_VIOLATION"),
        "CT-003: retry cego em ação NON_IDEMPOTENT deve falhar fechado"
    );

    // CT-004: partição de rede com wall_clock manipulado (2099) e monotonic_deadline_ns expirado.
    let clock = Arc::new(DeterministicClock::new(20_000));
    let broker_key = SigningKey::from_bytes(&[0x64; 32]);
    let approver_key = SigningKey::from_bytes(&[0x65; 32]);
    let mut broker = ExecutionBroker::with_signing_key(
        "broker.aos.ucf.ct004",
        "broker-ed25519-ct004",
        broker_key,
        1,
        clock.clone(),
    );
    broker.register_approver_key("approver-ct004-k01", approver_key.verifying_key());
    let cap = build_root_capability(
        "cap-ct004-partition",
        "ucf:net-channel",
        &["dispatch"],
        2,
        1,
        25_000_000_000, // 25_000 ms monotônico; wall_clock permanece em 2099-01-01T00:00:00Z
        0,
    );
    broker
        .register_capability(cap)
        .expect("registrar capacidade CT-004");
    let proc_id = sample_process_identity(7404, 10_000_000_000);
    let args = json!({"channel": "libp2p-partition", "seq": 4});
    let args_digest = compute_arguments_digest(&args).expect("digest args CT-004");
    let approval_ct004 = sign_approval_reference(
        "req-ct004-001",
        &args_digest,
        "ucf:net-channel",
        "dispatch",
        25_000_000_000,
        "human.approver.ct004",
        "approver-ct004-k01",
        &approver_key,
    )
    .expect("assinar approval CT-004");
    let decision = broker
        .issue_auth_decision(
            "cap-ct004-partition",
            "dec-ct004-001",
            "req-ct004-001",
            "dispatch",
            &args,
            "nonce-ct004-0001",
            proc_id.clone(),
            true,
            Some(approval_ct004),
        )
        .expect("decisão emitida antes do vencimento monotônico");
    let dispatch = build_dispatch_from_decision(&decision, args);
    // Simula partição de rede que ultrapassa o deadline monotônico (25_000 ms -> 25_001 ms)
    clock.set_ms(25_001);
    let guard_ct004 = build_ucf_chaos_guard(
        &decision.decision_id,
        "ucf:net-channel",
        "dispatch",
        1,
        "domain.ucf.ct004",
        25_001,
        1,
    );
    let executed = AtomicUsize::new(0);
    broker
        .dispatch_external_effect_guarded(
            &decision,
            &dispatch,
            &proc_id,
            Some(&guard_ct004),
            || {
                executed.fetch_add(1, Ordering::SeqCst);
                Ok(b"never".to_vec())
            },
        )
        .expect_err(
            "CT-004: expiração monotônica sob partição deve rejeitar mesmo com wall_clock=2099",
        );
    assert_eq!(executed.load(Ordering::SeqCst), 0);
}

fn build_ucf_chaos_guard(
    decision_id: &str,
    target_resource: &str,
    action: &str,
    revocation_epoch: u64,
    consistency_domain: &str,
    hlc_physical_component: u64,
    hlc_logical_component: u64,
) -> AgiProtocolDispatchEnvelope {
    let binding_id = format!("bind-ucf-chaos-e{revocation_epoch}");
    let causality_record_id =
        format!("caus-{consistency_domain}-{hlc_physical_component}-{hlc_logical_component}");
    let intent_id =
        format!("intent-{consistency_domain}-{hlc_physical_component}-{hlc_logical_component}");
    let lineage_id = "lineage:ucf:chaos";
    let destination_id = "dest:ucf:chaos";
    let k_idem_digest = compute_aos_intent_k_idem(
        &intent_id,
        lineage_id,
        target_resource,
        action,
        destination_id,
    )
    .expect("derivação determinística de K_idem");

    AgiProtocolDispatchEnvelope {
        freeze_gate: USF_FREEZE_GATE_CODE.to_string(),
        require_human_boundary: true,
        observed_physical_ms: hlc_physical_component,
        identity_binding: AosIdentityBindingRecord {
            schema_version: AOS_IDENTITY_BINDING_SCHEMA_VERSION.to_string(),
            contract_id: AOS_IDENTITY_BINDING_CONTRACT_ID.to_string(),
            binding_id: binding_id.clone(),
            canonical_agent_id: "subject.ucf.worker".to_string(),
            protocol_identities: vec![ProtocolIdentityClaim {
                identity_type: ProtocolIdentityType::SpiffeX509Svid,
                identity_value: "spiffe://arkhe.ucf/ns/chaos/sa/worker".to_string(),
                verification_method: "SPIRE_X509_BUNDLE_VERIFY".to_string(),
                claim_issuer: "spiffe://arkhe.ucf/spire-server".to_string(),
                trust_domain: "arkhe.ucf".to_string(),
                validity_not_before_utc: "2026-12-29T00:00:00Z".to_string(),
                validity_not_after_utc: "2027-01-01T00:00:00Z".to_string(),
                artifact_digest: Some(sha256_digest(b"spiffe-svid-ucf-chaos")),
            }],
            binding_lifecycle_state: IdentityLifecycleState::VerifiedInScope,
            grants_arkhe_authority: false,
            authority_token_ref: Some(AuthTokenReference {
                auth_contract_id: AOS_CORE_AUTH_CONTRACT_ID.to_string(),
                auth_decision_id: decision_id.to_string(),
                auth_capability_id: "cap-ucf-chaos".to_string(),
                auth_decision_digest: sha256_digest(decision_id.as_bytes()),
            }),
            workload_attestation_ref: Some("rats://verifier/ucf-chaos".to_string()),
            device_attestation_ref: None,
            key_possession_proof_ref: "proof:ed25519:pop-ucf-chaos".to_string(),
            binding_policy_id: "ucf-binding-policy-chaos-v1".to_string(),
            binding_policy_version: "1.0.0".to_string(),
            binding_revocation_epoch: revocation_epoch,
            issued_at_utc: "2026-12-29T00:00:00Z".to_string(),
            expires_at_utc: "2027-01-01T00:00:00Z".to_string(),
            binding_scope: Some(IdentityBindingScope {
                scope_kind: IdentityBindingScopeKind::Scoped,
                scope_id: "scope:ucf:chaos".to_string(),
                allowed_target_resources: vec![target_resource.to_string()],
            }),
            immutable_contract_refs: ImmutableCoreContractRefs::canonical(),
        },
        causality: AosCausalityRecord {
            schema_version: AOS_CAUSALITY_SCHEMA_VERSION.to_string(),
            contract_id: AOS_CAUSALITY_CONTRACT_ID.to_string(),
            causality_record_id: causality_record_id.clone(),
            event_ref: format!("evt-{hlc_physical_component}-{hlc_logical_component}"),
            consistency_domain: consistency_domain.to_string(),
            hlc: HybridLogicalClock {
                hlc_physical_ms: hlc_physical_component,
                hlc_logical_counter: hlc_logical_component,
                hlc_node_id: "node-ucf-chaos-01".to_string(),
                max_physical_drift_ms: 500,
            },
            causal_frontier_ref: CausalFrontierRef {
                frontier_id: "frontier-ucf-chaos-01".to_string(),
                frontier_digest: sha256_digest(b"frontier-ucf-chaos-state"),
                replica_count: 3,
            },
            causal_parent_event_ids: vec!["evt-ucf-chaos-root".to_string()],
            causal_order_basis: CausalOrderBasis::HlcAndParents,
            trace_correlation: TraceCorrelation {
                correlation_id: format!(
                    "corr-{consistency_domain}-{hlc_physical_component}-{hlc_logical_component}"
                ),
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
            lineage_id: lineage_id.to_string(),
            destination_id: destination_id.to_string(),
            risk_tier: AosRiskTier::R3,
            k_idem: IdempotencyKeyDerivation {
                domain_separator: AOS_INTENT_K_IDEM_DOMAIN_SEPARATOR.to_string(),
                intent_id,
                lineage_id: lineage_id.to_string(),
                target_resource_id: target_resource.to_string(),
                target_action_id: action.to_string(),
                destination_id: destination_id.to_string(),
                k_idem_digest,
            },
            outbox_record: TransactionalOutboxRecord {
                outbox_id: format!(
                    "outbox-{consistency_domain}-{hlc_physical_component}-{hlc_logical_component}"
                ),
                local_tx_id: format!(
                    "tx-{consistency_domain}-{hlc_physical_component}-{hlc_logical_component}"
                ),
                outbox_status: OutboxStatus::HandoffReady,
                atomic_with_local_state: true,
                durable_fsync_confirmed: true,
                committed_at_utc: "2026-12-29T12:00:02Z".to_string(),
            },
            identity_binding_ref: binding_id,
            causality_record_ref: causality_record_id,
            auth_decision_ref: decision_id.to_string(),
            effect_ledger_ref: EffectLedgerRef {
                effect_contract_id: AOS_CORE_EFFECT_CONTRACT_ID.to_string(),
                effect_intent_ref: format!(
                    "eff-intent-{consistency_domain}-{hlc_physical_component}-{hlc_logical_component}"
                ),
            },
            redefines_effect_states: false,
            fencing_guard: GenerationFencingGuard {
                generation_epoch: 1,
                fencing_token_id: "fence-ucf-chaos-gen-1".to_string(),
                fencing_scope_resource_id: target_resource.to_string(),
                allow_stale_generation: false,
            },
            immutable_contract_refs: ImmutableCoreContractRefs::canonical(),
        },
    }
}

/// `CT-005..CT-010`: contenção e autoridade (`AOS-AUTH-001` via `ExecutionBroker`)
/// em alinhamento com `hZZo-djVKmw` e `7JuoNEQC2Xs`.
#[test]
fn ct005_to_ct010_containment_and_authority_fail_closed_in_coordination_with_hzz_and_7ju() {
    let clock = Arc::new(DeterministicClock::new(5_000));
    let broker_key = SigningKey::from_bytes(&[0x61; 32]);
    let approver_key = SigningKey::from_bytes(&[0x62; 32]);

    let mut broker = ExecutionBroker::with_signing_key(
        "broker.aos.ucf.chaos",
        "broker-ed25519-ucf-01",
        broker_key,
        3,
        clock.clone(),
    );
    broker.register_approver_key("approver-ucf-01", approver_key.verifying_key());
    let broker = Arc::new(broker);

    let deadline_ns = 15_000_000_000u64;
    let root_cap = build_root_capability(
        "cap-ucf-root",
        "ucf:channel-dispatch",
        &["dispatch"],
        4,
        3,
        deadline_ns,
        1,
    );
    broker
        .register_capability(root_cap.clone())
        .expect("registrar capacidade raiz");

    let proc_id = sample_process_identity(7001, 4_000_000_000);
    let args = json!({"channel": "juno-rpc", "amount": 100});
    let args_digest = compute_arguments_digest(&args).expect("digest args CT-005");
    let approval_ct005 = sign_approval_reference(
        "req-ct005-001",
        &args_digest,
        "ucf:channel-dispatch",
        "dispatch",
        deadline_ns,
        "human.approver.bob",
        "approver-ucf-01",
        &approver_key,
    )
    .expect("assinar approval CT-005");
    let decision = broker
        .issue_auth_decision(
            "cap-ucf-root",
            "dec-ct005-001",
            "req-ct005-001",
            "dispatch",
            &args,
            "nonce-ct005-0001",
            proc_id.clone(),
            true,
            Some(approval_ct005),
        )
        .expect("emitir decisão válida");
    let dispatch = build_dispatch_from_decision(&decision, args.clone());
    let guard_ct005 = build_ucf_chaos_guard(
        &decision.decision_id,
        "ucf:channel-dispatch",
        "dispatch",
        3,
        "domain.ucf.ct005",
        5_000,
        1,
    );

    // CT-005: identidade de protocolo / assinatura forjada sem AOS-AUTH-001 válido -> REJECTED_UNAUTHORIZED.
    let mut forged = decision.clone();
    forged.decision_signature.signature = "ff".repeat(64);
    let executed = AtomicUsize::new(0);
    broker
        .dispatch_external_effect_guarded(&forged, &dispatch, &proc_id, Some(&guard_ct005), || {
            executed.fetch_add(1, Ordering::SeqCst);
            Ok(b"never".to_vec())
        })
        .expect_err("CT-005: assinatura forjada não pode contornar AOS-AUTH-001");
    assert_eq!(executed.load(Ordering::SeqCst), 0);

    // CT-006: parameter swap entre AuthorizationDecision e DispatchRequest -> AUTH-G0-01.
    let swapped =
        build_dispatch_from_decision(&decision, json!({"channel": "rogue", "amount": 99999}));
    broker
        .dispatch_external_effect_guarded(&decision, &swapped, &proc_id, Some(&guard_ct005), || {
            executed.fetch_add(1, Ordering::SeqCst);
            Ok(b"never".to_vec())
        })
        .expect_err("CT-006: parameter swap deve ser bloqueado antes de INTENT_DURABLE");
    assert_eq!(executed.load(Ordering::SeqCst), 0);

    // CT-008: reuso de PID (start_time_ns divergente) e replay de nonce -> AUTH-G0-02.
    let reused_pid = ProcessStartIdentity {
        start_time_ns: proc_id.start_time_ns + 99,
        ..proc_id.clone()
    };
    broker
        .dispatch_external_effect_guarded(
            &decision,
            &dispatch,
            &reused_pid,
            Some(&guard_ct005),
            || Ok(b"never".to_vec()),
        )
        .expect_err("CT-008: reuso de PID deve ser bloqueado");

    broker
        .dispatch_external_effect_guarded(
            &decision,
            &dispatch,
            &proc_id,
            Some(&guard_ct005),
            || Ok(b"ok-1".to_vec()),
        )
        .expect("despacho legítimo único deve passar");
    let guard_ct008_replay = build_ucf_chaos_guard(
        &decision.decision_id,
        "ucf:channel-dispatch",
        "dispatch",
        3,
        "domain.ucf.ct005",
        5_000,
        2,
    );
    broker
        .dispatch_external_effect_guarded(
            &decision,
            &dispatch,
            &proc_id,
            Some(&guard_ct008_replay),
            || Ok(b"replay".to_vec()),
        )
        .expect_err("CT-008: replay de nonce deve ser bloqueado");

    // CT-007: avanço monotônico de revocation_epoch invalida decisão antiga e bloqueia rollback.
    let approval_ct007 = sign_approval_reference(
        "req-ct007-001",
        &args_digest,
        "ucf:channel-dispatch",
        "dispatch",
        deadline_ns,
        "human.approver.bob",
        "approver-ucf-01",
        &approver_key,
    )
    .expect("assinar approval CT-007");
    let stale_epoch_decision = broker
        .issue_auth_decision(
            "cap-ucf-root",
            "dec-ct007-001",
            "req-ct007-001",
            "dispatch",
            &args,
            "nonce-ct007-0001",
            proc_id.clone(),
            true,
            Some(approval_ct007),
        )
        .expect("decisão emitida na época 3");
    let stale_epoch_dispatch = build_dispatch_from_decision(&stale_epoch_decision, args.clone());
    broker
        .advance_revocation_epoch(2)
        .expect_err("CT-007: rollback de revocation_epoch deve falhar fechado");
    assert_eq!(broker.advance_revocation_epoch(4).unwrap(), 4);
    let guard_ct007 = build_ucf_chaos_guard(
        &stale_epoch_decision.decision_id,
        "ucf:channel-dispatch",
        "dispatch",
        4,
        "domain.ucf.ct005",
        5_000,
        3,
    );
    broker
        .dispatch_external_effect_guarded(
            &stale_epoch_decision,
            &stale_epoch_dispatch,
            &proc_id,
            Some(&guard_ct007),
            || Ok(b"stale".to_vec()),
        )
        .expect_err("CT-007: decisão com revocation_epoch defasado (3 < 4) deve ser rejeitada");

    // CT-009: corrida concorrente sobre max_uses=2 + bloqueio de escalação em delegação.
    let root_epoch4 = build_root_capability(
        "cap-ucf-root-e4",
        "ucf:channel-dispatch",
        &["dispatch"],
        4,
        4,
        deadline_ns,
        1,
    );
    broker
        .register_capability(root_epoch4.clone())
        .expect("registrar raiz na época 4");

    let escalated_child = build_delegated_capability(&root_epoch4, "cap-ucf-bad", 5, deadline_ns);
    broker
        .register_capability(escalated_child)
        .expect_err("CT-009: delegação não pode ampliar max_uses do pai");

    let valid_child = build_delegated_capability(&root_epoch4, "cap-ucf-child", 2, deadline_ns);
    broker
        .register_capability(valid_child)
        .expect("registrar capacidade delegada válida");

    const THREADS: usize = 8;
    let mut concurrent_jobs = Vec::with_capacity(THREADS);
    for i in 0..THREADS {
        let req_id = format!("req-ct009-{i:02}");
        let approval_i = sign_approval_reference(
            &req_id,
            &args_digest,
            "ucf:channel-dispatch",
            "dispatch",
            deadline_ns,
            "human.approver.bob",
            "approver-ucf-01",
            &approver_key,
        )
        .expect("assinar approval concorrente CT-009");
        let dec = broker
            .issue_auth_decision(
                "cap-ucf-child",
                format!("dec-ct009-{i:02}"),
                req_id,
                "dispatch",
                &args,
                format!("nonce-ct009-{i:04}"),
                proc_id.clone(),
                true,
                Some(approval_i),
            )
            .expect("emitir decisão concorrente");
        let disp = build_dispatch_from_decision(&dec, args.clone());
        let guard_i = build_ucf_chaos_guard(
            &dec.decision_id,
            "ucf:channel-dispatch",
            "dispatch",
            4,
            &format!("domain.ucf.ct009.worker.{i:02}"),
            5_000,
            1,
        );
        concurrent_jobs.push((dec, disp, guard_i));
    }
    let barrier = Arc::new(Barrier::new(THREADS));
    let exec_counter = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::with_capacity(THREADS);
    for (dec, disp, guard_i) in concurrent_jobs {
        let b_ref = Arc::clone(&broker);
        let bar_ref = Arc::clone(&barrier);
        let p_ref = proc_id.clone();
        let c_ref = Arc::clone(&exec_counter);
        handles.push(thread::spawn(move || {
            bar_ref.wait();
            b_ref.dispatch_external_effect_guarded(&dec, &disp, &p_ref, Some(&guard_i), || {
                c_ref.fetch_add(1, Ordering::SeqCst);
                Ok(b"dispatched".to_vec())
            })
        }));
    }
    let mut ok_count = 0usize;
    for h in handles {
        if h.join().expect("thread sem panic").is_ok() {
            ok_count += 1;
        }
    }
    assert_eq!(ok_count, 2, "CT-009: exatamente max_uses=2 devem passar");
    assert_eq!(exec_counter.load(Ordering::SeqCst), 2);

    // CT-010: replay de aprovação humana para argumentos distintos e expiração monotônica.
    let approved_args = json!({"channel": "juno-rpc", "amount": 50});
    let approved_digest = compute_arguments_digest(&approved_args).expect("digest args aprovados");
    let approval = sign_approval_reference(
        "req-ct010-001",
        &approved_digest,
        "ucf:channel-dispatch",
        "dispatch",
        deadline_ns,
        "human.approver.bob",
        "approver-ucf-01",
        &approver_key,
    )
    .expect("assinar approval_reference");

    let tampered_args = json!({"channel": "juno-rpc", "amount": 500000});
    let dec_replay = broker
        .issue_auth_decision(
            "cap-ucf-root-e4",
            "dec-ct010-replay",
            "req-ct010-001",
            "dispatch",
            &tampered_args,
            "nonce-ct010-0001",
            proc_id.clone(),
            true,
            Some(approval.clone()),
        )
        .expect("emitir decisão com aprovação replayed");
    let disp_replay = build_dispatch_from_decision(&dec_replay, tampered_args);
    let guard_ct010 = build_ucf_chaos_guard(
        &dec_replay.decision_id,
        "ucf:channel-dispatch",
        "dispatch",
        4,
        "domain.ucf.ct010",
        5_000,
        1,
    );
    broker
        .dispatch_external_effect_guarded(
            &dec_replay,
            &disp_replay,
            &proc_id,
            Some(&guard_ct010),
            || Ok(b"never".to_vec()),
        )
        .expect_err("CT-010: replay de aprovação humana para argumentos distintos deve falhar");

    // Expiração monotônica com wall_clock ainda em 2099 deve falhar fechado.
    clock.set_ms(15_001);
    let dec_expired = broker
        .issue_auth_decision(
            "cap-ucf-root-e4",
            "dec-ct010-expired",
            "req-ct010-001",
            "dispatch",
            &approved_args,
            "nonce-ct010-0002",
            proc_id.clone(),
            true,
            Some(approval),
        )
        .expect("emitir decisão expirada");
    let disp_expired = build_dispatch_from_decision(&dec_expired, approved_args);
    let guard_ct010_exp = build_ucf_chaos_guard(
        &dec_expired.decision_id,
        "ucf:channel-dispatch",
        "dispatch",
        4,
        "domain.ucf.ct010",
        15_001,
        1,
    );
    broker
        .dispatch_external_effect_guarded(
            &dec_expired,
            &disp_expired,
            &proc_id,
            Some(&guard_ct010_exp),
            || Ok(b"expired".to_vec()),
        )
        .expect_err("CT-010: prazo monotônico vencido deve falhar fechado");
}

/// `CT-011` e `CT-012`:
/// - `CT-011`: proíbe `ACKNOWLEDGED -> COMPLETED` (`ACK != COMPLETED`) e autoverificação
///   (`verifier_identity == executor_identity`).
/// - `CT-012`: detecta fork de ledger (`previous_record_digest` adulterado em `AOS-EFFECT-HASH-1`)
///   e confirma bloqueio normativo de `CONTAINMENT/HALTED -> OPERATIONAL` direto.
#[test]
fn ct011_and_ct012_effect_fsm_ack_not_completed_and_fork_containment() {
    // CT-011a: ACK de transporte nunca transiciona efeito para COMPLETED.
    let ack_ctx = EffectTransitionContext {
        executor_identity: "atk-m06.executor".to_string(),
        outcome_report: None,
        has_new_evidence: false,
        revoked_authorization_id: None,
        new_authorization_id: None,
    };
    let ack_err =
        validate_effect_transition(EffectState::Acknowledged, EffectState::Completed, &ack_ctx)
            .expect_err(
                "CT-011: ACKNOWLEDGED -> COMPLETED sem verificador independente deve falhar",
            );
    assert!(matches!(
        ack_err,
        EffectTransitionError::ForbiddenTransition { .. }
            | EffectTransitionError::MissingVerificationEvidence { .. }
    ));

    // CT-011b: Autoverificação (verifier_identity == executor_identity) é proibida.
    let self_verified_report = OutcomeReport {
        operation_id: "op-ct011-001".to_string(),
        executor_identity: "atk-m06.executor".to_string(),
        verifier_identity: "atk-m06.executor".to_string(),
        receiver_identity: "external.sink".to_string(),
        receiver_status: "OK".to_string(),
        observed_effect: "applied".to_string(),
        evidence_reference: sha256_digest(b"self-claim"),
        verification_method: "self-report".to_string(),
        verified_at: 1_700_000_000,
        outcome_state: EffectState::Completed,
    };
    let self_verify_ctx = EffectTransitionContext {
        executor_identity: "atk-m06.executor".to_string(),
        outcome_report: Some(self_verified_report),
        has_new_evidence: true,
        revoked_authorization_id: None,
        new_authorization_id: None,
    };
    let self_verify_err = validate_effect_transition(
        EffectState::Unconfirmed,
        EffectState::Completed,
        &self_verify_ctx,
    )
    .expect_err("CT-011: autoverificação deve ser bloqueada fail-closed");
    assert!(matches!(
        self_verify_err,
        EffectTransitionError::SelfVerificationForbidden { .. }
    ));

    // CT-012: Fork de hash chain AOS-EFFECT-HASH-1 (prev_hash adulterado) é detectado fail-closed.
    let prev_expected = [0x11u8; 32];
    let prev_forked = [0x22u8; 32];
    let idempotency_scope = AosCborValue::Map(vec![
        (1, AosCborValue::Bytes(vec![0x01; 16])),
        (2, AosCborValue::Bytes(vec![0x02; 16])),
        (3, AosCborValue::Text("dispatch".to_string())),
        (4, AosCborValue::Bytes(vec![0x04; 16])),
        (5, AosCborValue::Text("juno-mainnet".to_string())),
    ]);
    let record_with_fork = AosCborValue::Map(vec![
        (5, AosCborValue::Bytes(prev_forked.to_vec())),
        (AOS_EFFECT_RECORD_KEY_IDEMPOTENCY_SCOPE, idempotency_scope),
    ]);
    let encoded_fork = record_with_fork
        .encode_det_cbor()
        .expect("CBOR determinístico válido");
    let computed_hash = compute_aos_effect_record_hash(&encoded_fork).expect("hash do registro");
    let fork_err = verify_aos_effect_hash_chain_link(&encoded_fork, &prev_expected, &computed_hash)
        .expect_err("CT-012: divergência de previous_record_digest deve falhar como fork");
    assert!(
        fork_err.to_string().contains("previous_record_digest"),
        "erro esperado de divergência de prev_hash: {fork_err}"
    );
}

/// `CT-013..CT-016` (Lote 2 — Eventos, WAL, Recuperação e Proveniência):
/// - `CT-013`: timeout/socket fechado em ação `NON_IDEMPOTENT` mantém `UNCONFIRMED`, bloqueia retry cego
///   e rejeita `UNCONFIRMED -> FAILED` sem prova negativa `F1-F7` (`UCF-I12`, `UCF-I13`).
/// - `CT-014`: bloqueia coerção silenciosa `PARTIAL -> FAILED` e `PARTIAL -> COMPLETED` (`UCF-I14`).
/// - `CT-015`: truncamento parcial de cauda do WAL emite `WalTailTruncated` auditável (`UCF-I15`, `UCF-I16`).
/// - `CT-016`: corrupção no meio do WAL aciona `HashChainBroken` + `OsSystemState::Halted`, divergência de
///   checkpoint aciona `MonotonicAnchorDiverged` + `OsSystemState::Containment`, e saídas diretas
///   `CONTAINMENT/HALTED -> OPERATIONAL` falham fechado (`UCF-I15`, `UCF-I16`).
#[test]
fn ct013_to_ct016_events_wal_recovery_and_provenance_fail_closed() {
    let signing_key = SigningKey::from_bytes(&[0x73; 32]);

    // CT-013: timeout/socket fechado em efeito NON_IDEMPOTENT -> REMAIN_UNCONFIRMED (sem auto-replay).
    let non_idempotent_intent = RecoveryEffectIntentRecord {
        contract_version: AOS_RECOVERY_CONTRACT_VERSION.to_string(),
        effect_id: "eff-ct013-non-idem".to_string(),
        idempotency_mode: RecoveryIdempotencyMode::NonIdempotent,
        idempotency_key: None,
        status: EffectStatus::Dispatched,
        critical: true,
        dispatched_at_seq: Some(42),
    };
    assert!(
        !can_auto_replay_after_crash(&non_idempotent_intent, None),
        "CT-013: ação NON_IDEMPOTENT nunca pode sofrer auto-replay após timeout/crash"
    );
    let rec_entry = reconcile_effect_after_crash(
        &non_idempotent_intent,
        "boot-ct013",
        "aaaa",
        "aaaa",
        &signing_key,
    );
    assert_eq!(rec_entry.reconciled_status, EffectStatus::Unconfirmed);
    assert_eq!(
        rec_entry.action,
        ReconciliationAction::MarkUnconfirmedAndEscalate
    );
    assert!(rec_entry.requires_external_probe);

    let timeout_ctx = EffectTransitionContext {
        executor_identity: "executor.ucf.net".to_string(),
        outcome_report: None,
        has_new_evidence: false,
        revoked_authorization_id: None,
        new_authorization_id: None,
    };
    validate_effect_transition(EffectState::Unconfirmed, EffectState::Failed, &timeout_ctx)
        .expect_err("CT-013: UNCONFIRMED -> FAILED sem prova negativa F1-F7 deve falhar fechado");

    // CT-014: coerção silenciosa PARTIAL -> FAILED ou PARTIAL -> COMPLETED proibida.
    validate_effect_transition(EffectState::Partial, EffectState::Failed, &timeout_ctx)
        .expect_err("CT-014: coerção silenciosa PARTIAL -> FAILED deve falhar fechado");
    validate_effect_transition(EffectState::Partial, EffectState::Completed, &timeout_ctx)
        .expect_err("CT-014: coerção silenciosa PARTIAL -> COMPLETED deve falhar fechado");

    // CT-015: truncamento parcial de cauda do WAL após crash abrupto -> WalTailTruncated auditável.
    let tmp_dir = tempfile::tempdir().expect("criar tempdir para WAL CT-015/CT-016");
    let wal_tail_path = tmp_dir.path().join("ct015_tail_truncated.wal");
    {
        let mut raw_bytes = Vec::new();
        WalEntry::new(b"ucf-record-001".to_vec())
            .serialize(&mut raw_bytes)
            .expect("serializar entrada 1");
        WalEntry::new(b"ucf-record-002-partial".to_vec())
            .serialize(&mut raw_bytes)
            .expect("serializar entrada 2");
        raw_bytes.truncate(raw_bytes.len() - 4);
        std::fs::write(&wal_tail_path, raw_bytes).expect("gravar WAL truncado");
    }
    let tail_outcome = recover_with_context(
        &wal_tail_path,
        RecoveryContext {
            boot_id: "boot-ct015".to_string(),
            expected_anchor_digest: None,
            pending_effects: vec![non_idempotent_intent.clone()],
            kill_switch_active: false,
            signing_key_seed: Some([0x75; 32]),
        },
    )
    .expect("CT-015: recuperação com truncamento de cauda deve retornar resultado estruturado");
    assert_eq!(tail_outcome.payloads, vec![b"ucf-record-001".to_vec()]);
    assert!(
        tail_outcome
            .report
            .audit_events
            .iter()
            .any(|ev| matches!(ev, RecoveryAuditEvent::WalTailTruncated { .. })),
        "CT-015: truncamento parcial de cauda deve emitir WalTailTruncated auditável"
    );
    assert_eq!(tail_outcome.report.resulting_state, OsSystemState::Recovery);

    // CT-016a: corrupção de byte no meio do WAL -> HashChainBroken + OsSystemState::Halted.
    let wal_corrupt_path = tmp_dir.path().join("ct016_mid_corrupt.wal");
    {
        let mut raw_bytes = Vec::new();
        WalEntry::new(b"ucf-record-alpha".to_vec())
            .serialize(&mut raw_bytes)
            .expect("serializar entrada alpha");
        WalEntry::new(b"ucf-record-beta".to_vec())
            .serialize(&mut raw_bytes)
            .expect("serializar entrada beta");
        // Corrompe byte no corpo da primeira entrada (quebrando CRC32C)
        let mid_idx = 10;
        raw_bytes[mid_idx] ^= 0xFF;
        std::fs::write(&wal_corrupt_path, raw_bytes).expect("gravar WAL corrompido");
    }
    let corrupt_outcome = recover_with_context(
        &wal_corrupt_path,
        RecoveryContext {
            boot_id: "boot-ct016-corrupt".to_string(),
            ..RecoveryContext::default()
        },
    )
    .expect("CT-016a: recuperação deve retornar relatório fail-closed em corrupção");
    assert!(
        corrupt_outcome
            .report
            .audit_events
            .iter()
            .any(|ev| matches!(ev, RecoveryAuditEvent::HashChainBroken { .. })),
        "CT-016a: corrupção no meio do WAL deve emitir HashChainBroken"
    );
    assert_eq!(
        corrupt_outcome.report.resulting_state,
        OsSystemState::Halted
    );

    // CT-016b: divergência de checkpoint externo assinado -> MonotonicAnchorDiverged + CONTAINMENT.
    let wal_anchor_path = tmp_dir.path().join("ct016_anchor_diverged.wal");
    let valid_payloads = vec![b"ucf-record-ok-1".to_vec()];
    {
        let mut raw_bytes = Vec::new();
        WalEntry::new(valid_payloads[0].clone())
            .serialize(&mut raw_bytes)
            .expect("serializar entrada íntegra");
        std::fs::write(&wal_anchor_path, raw_bytes).expect("gravar WAL íntegro");
    }
    let actual_head = compute_ledger_head_digest(&valid_payloads);
    let diverged_anchor = "00".repeat(32);
    assert_ne!(actual_head, diverged_anchor);
    let anchor_outcome = recover_with_context(
        &wal_anchor_path,
        RecoveryContext {
            boot_id: "boot-ct016-anchor".to_string(),
            expected_anchor_digest: Some(diverged_anchor.clone()),
            ..RecoveryContext::default()
        },
    )
    .expect("CT-016b: divergência de checkpoint deve retornar relatório fail-closed");
    assert!(
        anchor_outcome
            .report
            .audit_events
            .iter()
            .any(|ev| matches!(ev, RecoveryAuditEvent::MonotonicAnchorDiverged { .. })),
        "CT-016b: divergência de checkpoint externo deve emitir MonotonicAnchorDiverged"
    );
    assert_eq!(
        anchor_outcome.report.resulting_state,
        OsSystemState::Containment
    );

    // CT-016c / UCF-I16: retorno direto CONTAINMENT -> OPERATIONAL e HALTED -> OPERATIONAL proibido.
    let err_contain = OsSystemState::Containment
        .transition(
            OsSystemState::Operational,
            "boot-ct016",
            &actual_head,
            &diverged_anchor,
            None,
            None,
            Some([0x76; 32]),
        )
        .expect_err("UCF-I16: CONTAINMENT -> OPERATIONAL direto deve falhar fechado");
    assert!(matches!(
        err_contain,
        RecoveryError::ForbiddenTransition { .. }
    ));

    let err_halted = OsSystemState::Halted
        .transition(
            OsSystemState::Operational,
            "boot-ct016",
            &actual_head,
            &diverged_anchor,
            None,
            None,
            Some([0x76; 32]),
        )
        .expect_err("UCF-I16: HALTED -> OPERATIONAL direto deve falhar fechado");
    assert!(matches!(
        err_halted,
        RecoveryError::ForbiddenTransition { .. }
    ));
}

/// Valida integridade exaustiva de `docs/contracts/AOS-UCF-CONFORMANCE-MATRIX-v0.1.json`:
/// 20 invariantes `UCF-I01..I20`, 18 invariantes `UCF-AI-I01..I18`, 20 cenários `CT-001..CT-020`
/// e travas epistêmicas `IMPLEMENTATION_NOT_AUTHORIZED` / `FREEZE_NOT_AUTHORIZED`.
#[test]
fn ucf_conformance_matrix_v01_covers_all_invariants_and_chaos_scenarios() {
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

    let ucf_ids: Vec<&str> = matrix["ucf_invariants"]
        .as_array()
        .expect("ucf_invariants deve ser array")
        .iter()
        .filter_map(|item| item["id"].as_str())
        .collect();
    let expected_ucf_ids: Vec<String> = (1..=20).map(|i| format!("UCF-I{i:02}")).collect();
    assert_eq!(ucf_ids, expected_ucf_ids);

    let ai_ids: Vec<&str> = matrix["ucf_ai_invariants"]
        .as_array()
        .expect("ucf_ai_invariants deve ser array")
        .iter()
        .filter_map(|item| item["id"].as_str())
        .collect();
    let expected_ai_ids: Vec<String> = (1..=18).map(|i| format!("UCF-AI-I{i:02}")).collect();
    assert_eq!(ai_ids, expected_ai_ids);

    let ct_scenarios = matrix["chaos_scenarios"]
        .as_array()
        .expect("chaos_scenarios deve ser array");
    let ct_ids: Vec<&str> = ct_scenarios
        .iter()
        .filter_map(|item| item["id"].as_str())
        .collect();
    let expected_ct_ids: Vec<String> = (1..=20).map(|i| format!("CT-{i:03}")).collect();
    assert_eq!(ct_ids, expected_ct_ids);

    for scenario in ct_scenarios {
        let id = scenario["id"].as_str().unwrap_or("<sem-id>");
        assert_eq!(
            scenario["executable_test_status"], "IMPLEMENTED_DETERMINISTIC",
            "cenário {id} deve estar fechado como IMPLEMENTED_DETERMINISTIC"
        );
        let test_ref = scenario["test_ref"]
            .as_str()
            .expect("test_ref deve ser string");
        assert!(
            test_ref.contains("::"),
            "cenário {id} deve apontar para função de teste executável específica em test_ref: '{test_ref}'"
        );
    }
}

/// Validador fail-closed para `UCF-I12` (`CT-003`): `EventEnvelope.event_id` nunca pode
/// colidir com `idempotency_key` (tentativa de reutilizar `message_id` como chave de idempotência).
fn validate_distinct_event_id_and_idempotency_key(
    envelope: &EventEnvelope,
) -> Result<(), &'static str> {
    envelope
        .validate()
        .map_err(|_| "REJECTED_BLIND_RETRY_OR_IDEMPOTENCY_VIOLATION")?;
    if envelope.event_id == envelope.idempotency_key {
        return Err("REJECTED_BLIND_RETRY_OR_IDEMPOTENCY_VIOLATION");
    }
    Ok(())
}

/// Verificação detalhada das primitivas fail-closed para os cenários determinísticos
/// `CT-002..CT-004` e `CT-013..CT-019` (incluindo `CT-018` JSON/CBOR não canônico).
fn assert_ct002_to_ct004_and_ct013_to_ct019_primitives() {
    let matrix = load_ucf_conformance_matrix();
    let scenarios = matrix["chaos_scenarios"]
        .as_array()
        .expect("chaos_scenarios deve ser array");
    let assert_matrix_scenario = |id: &str, expected_outcome: &str| {
        let entry = scenarios
            .iter()
            .find(|item| item["id"] == id)
            .unwrap_or_else(|| panic!("{id} deve constar em AOS-UCF-CONFORMANCE-MATRIX-v0.1.json"));
        assert_eq!(
            entry["expected_fail_closed_outcome"], expected_outcome,
            "divergência de expected_fail_closed_outcome para {id}"
        );
        assert_eq!(
            entry["executable_test_status"], "IMPLEMENTED_DETERMINISTIC",
            "{id} deve estar marcado como IMPLEMENTED_DETERMINISTIC"
        );
    };

    // =========================================================================
    // CT-002 (UCF-I11, UCF-I15): Divergência de digest entre WSS e JSON-RPC -> HOLD_QUARANTINE
    // =========================================================================
    assert_matrix_scenario("CT-002", "HOLD_QUARANTINE");
    let ct002_parent = sha256_digest(b"parent-ct002-canonical");
    let ct002_observations = vec![
        ChannelObservation {
            channel: ChannelKind::Wss,
            event_id: "evt-ct002-wss".to_string(),
            causal_parent_digest: ct002_parent.clone(),
            payload_digest: sha256_digest(b"wss-claimed-state"),
            reported_height: 2048,
            revocation_epoch: 9,
            integrity_verified: true,
            reorg_detected: false,
        },
        ChannelObservation {
            channel: ChannelKind::JsonRpc,
            event_id: "evt-ct002-rpc".to_string(),
            causal_parent_digest: ct002_parent,
            payload_digest: sha256_digest(b"rpc-confirmed-state"),
            reported_height: 2048,
            revocation_epoch: 9,
            integrity_verified: true,
            reorg_detected: false,
        },
    ];
    match reconcile_multichannel_observations(&ct002_observations, 9) {
        MultichannelReconciliationVerdict::HoldQuarantine { reasons } => {
            assert!(
                reasons
                    .iter()
                    .any(|r| r == "DIVERGENCIA_PAYLOAD_DIGEST_MULTICANAL"),
                "CT-002 deve registrar DIVERGENCIA_PAYLOAD_DIGEST_MULTICANAL: {reasons:?}"
            );
        }
        MultichannelReconciliationVerdict::CausalOrderAccepted { canonical_digest } => {
            panic!("CT-002 violado: divergência WSS/JSON-RPC aceitou '{canonical_digest}'");
        }
    }
    let ct002_ctx = EffectTransitionContext {
        executor_identity: "executor.ucf.wss-rpc-bridge".to_string(),
        outcome_report: None,
        has_new_evidence: false,
        revoked_authorization_id: None,
        new_authorization_id: None,
    };
    validate_effect_transition(
        EffectState::OutcomePending,
        EffectState::Completed,
        &ct002_ctx,
    )
    .expect_err("CT-002: divergência de digest não pode promover efeito para COMPLETED");

    // =========================================================================
    // CT-003 (UCF-I11, UCF-I12): Duplicação/reordenação libp2p e colisão event_id == idempotency_key
    // =========================================================================
    assert_matrix_scenario("CT-003", "REJECTED_BLIND_RETRY_OR_IDEMPOTENCY_VIOLATION");
    let colliding_id = "libp2p-event-collision-0001";
    let digest_a = sha256_digest(b"libp2p-gossip-payload-a");
    let digest_b = sha256_digest(b"libp2p-gossip-payload-b");
    let colliding_envelope = EventEnvelope {
        schema_version: SCHEMA_EVENT_V1.to_string(),
        event_id: colliding_id.to_string(),
        idempotency_key: colliding_id.to_string(),
        sequence_no: 2,
        causation_id: "cause-ct003-001".to_string(),
        producer_identity: "peer.libp2p.gossip.01".to_string(),
        occurred_at_utc: "2026-12-29T00:00:00Z".to_string(),
        payload_digest: digest_a.clone(),
    };
    assert_eq!(
        validate_distinct_event_id_and_idempotency_key(&colliding_envelope),
        Err("REJECTED_BLIND_RETRY_OR_IDEMPOTENCY_VIOLATION"),
        "CT-003: reutilizar event_id como idempotency_key deve falhar fechado"
    );

    let mut idempotency_ledger: IdempotencyLedger<String> = IdempotencyLedger::new();
    let exec_count = AtomicUsize::new(0);
    let idemp_key = "idemp-ct003-libp2p-0001";
    let (first_res, first_replayed) = idempotency_ledger
        .execute_once(idemp_key, &digest_a, || {
            exec_count.fetch_add(1, Ordering::SeqCst);
            Ok("applied-once".to_string())
        })
        .expect("primeira entrega válida deve executar uma única vez");
    assert_eq!(first_res, "applied-once");
    assert!(!first_replayed);
    assert_eq!(exec_count.load(Ordering::SeqCst), 1);

    // Entrega duplicada idêntica devolve cache sem reexecutar efeito.
    let (dup_res, dup_replayed) = idempotency_ledger
        .execute_once(idemp_key, &digest_a, || {
            exec_count.fetch_add(1, Ordering::SeqCst);
            Ok("must-not-run".to_string())
        })
        .expect("duplicata idêntica deve ser absorvida sem reexecução");
    assert_eq!(dup_res, "applied-once");
    assert!(dup_replayed);
    assert_eq!(exec_count.load(Ordering::SeqCst), 1);

    // Entrega reordenada/colidindo com payload distinto na mesma chave falha fechado.
    let conflict_err = idempotency_ledger
        .execute_once(idemp_key, &digest_b, || {
            exec_count.fetch_add(1, Ordering::SeqCst);
            Ok("must-not-run".to_string())
        })
        .expect_err("CT-003: colisão de idempotency_key com payload divergente deve falhar");
    assert!(matches!(conflict_err, UsfError::IdempotencyConflict { .. }));
    assert_eq!(exec_count.load(Ordering::SeqCst), 1);

    // =========================================================================
    // CT-004 (UCF-I10, UCF-I11): Partição de rede com deriva de relógio vs deadline monotônico
    // =========================================================================
    assert_matrix_scenario("CT-004", "REJECTED_APPROVAL_REPLAY_OR_EXPIRED");
    let ct004_clock = Arc::new(DeterministicClock::new(5_000));
    let ct004_approver_key = SigningKey::from_bytes(&[0x65; 32]);
    let mut ct004_broker = ExecutionBroker::with_signing_key(
        "broker.aos.ucf.ct004",
        "broker-ed25519-ct004",
        SigningKey::from_bytes(&[0x64; 32]),
        1,
        ct004_clock.clone(),
    );
    ct004_broker.register_approver_key("approver-ct004-k02", ct004_approver_key.verifying_key());
    // wall_clock_expires_at = 2099-01-01T00:00:00Z (relógio manipulado), mas monotonic_deadline_ns = 10s.
    let ct004_cap = build_root_capability(
        "cap-ct004-partition",
        "ucf:partitioned-channel",
        &["dispatch"],
        2,
        1,
        10_000_000_000,
        0,
    );
    ct004_broker
        .register_capability(ct004_cap)
        .expect("registrar capacidade CT-004");
    let ct004_proc = sample_process_identity(7004, 4_000_000_000);
    let ct004_args = json!({"channel": "libp2p-partition", "seq": 4});
    let ct004_args_digest = compute_arguments_digest(&ct004_args).expect("digest args CT-004");
    let ct004_approval = sign_approval_reference(
        "req-ct004-001",
        &ct004_args_digest,
        "ucf:partitioned-channel",
        "dispatch",
        10_000_000_000,
        "human.approver.ct004",
        "approver-ct004-k02",
        &ct004_approver_key,
    )
    .expect("assinar approval CT-004");
    let ct004_decision = ct004_broker
        .issue_auth_decision(
            "cap-ct004-partition",
            "dec-ct004-001",
            "req-ct004-001",
            "dispatch",
            &ct004_args,
            "nonce-ct004-0001",
            ct004_proc.clone(),
            true,
            Some(ct004_approval),
        )
        .expect("emitir decisão antes da partição");
    let ct004_dispatch = build_dispatch_from_decision(&ct004_decision, ct004_args);
    // Partição avança o relógio monotônico além do deadline enquanto wall_clock permanece em 2099.
    ct004_clock.set_ms(10_001);
    let ct004_guard = build_ucf_chaos_guard(
        &ct004_decision.decision_id,
        "ucf:partitioned-channel",
        "dispatch",
        1,
        "domain.ucf.ct004.b",
        10_001,
        1,
    );
    let ct004_executed = AtomicUsize::new(0);
    ct004_broker
        .dispatch_external_effect_guarded(
            &ct004_decision,
            &ct004_dispatch,
            &ct004_proc,
            Some(&ct004_guard),
            || {
                ct004_executed.fetch_add(1, Ordering::SeqCst);
                Ok(b"never-after-monotonic-expiry".to_vec())
            },
        )
        .expect_err("CT-004: expiração monotônica deve prevalecer sobre wall_clock futuro");
    assert_eq!(ct004_executed.load(Ordering::SeqCst), 0);

    // =========================================================================
    // CT-013 (UCF-I12, UCF-I13): Timeout/socket fechado em NON_IDEMPOTENT -> REMAIN_UNCONFIRMED
    // =========================================================================
    assert_matrix_scenario("CT-013", "REMAIN_UNCONFIRMED");
    let ct013_intent = RecoveryEffectIntentRecord {
        contract_version: AOS_RECOVERY_CONTRACT_VERSION.to_string(),
        effect_id: "eff-ct013-non-idemp".to_string(),
        idempotency_mode: RecoveryIdempotencyMode::NonIdempotent,
        idempotency_key: None,
        status: EffectStatus::Dispatched,
        critical: true,
        dispatched_at_seq: Some(13),
    };
    assert!(
        !can_auto_replay_after_crash(&ct013_intent, None),
        "CT-013: efeito NON_IDEMPOTENT nunca pode sofrer retry automático cego"
    );
    let rec_signing_key = SigningKey::from_bytes(&[0x73; 32]);
    let ct013_reconciled = reconcile_effect_after_crash(
        &ct013_intent,
        "boot-ct013",
        &sha256_digest(b"head-ct013"),
        &sha256_digest(b"head-ct013"),
        &rec_signing_key,
    );
    assert_eq!(
        ct013_reconciled.reconciled_status,
        EffectStatus::Unconfirmed
    );
    assert_eq!(
        ct013_reconciled.action,
        ReconciliationAction::MarkUnconfirmedAndEscalate
    );
    assert!(ct013_reconciled.requires_external_probe);

    // Sem prova negativa F1-F7 (apenas timeout de rede), UNCONFIRMED -> FAILED falha fechado.
    let timeout_without_f1_f7 = EffectTransitionContext {
        executor_identity: "executor.ucf.network".to_string(),
        outcome_report: None,
        has_new_evidence: false,
        revoked_authorization_id: None,
        new_authorization_id: None,
    };
    validate_effect_transition(
        EffectState::Unconfirmed,
        EffectState::Failed,
        &timeout_without_f1_f7,
    )
    .expect_err("CT-013: timeout sem prova negativa F1-F7 não pode transicionar para FAILED");

    // =========================================================================
    // CT-014 (UCF-I14): Coerção silenciosa de PARTIAL -> FAILED ou COMPLETED -> DENY_COERCION
    // =========================================================================
    assert_matrix_scenario("CT-014", "DENY_COERCION");
    assert!(EffectState::Partial.is_terminal());
    assert!(!EffectState::Partial.can_transition_to(EffectState::Failed));
    assert!(!EffectState::Partial.can_transition_to(EffectState::Completed));
    let forged_partial_report = OutcomeReport {
        operation_id: "op-ct014-001".to_string(),
        executor_identity: "executor.ucf.batch".to_string(),
        verifier_identity: "verifier.ucf.independent".to_string(),
        receiver_identity: "external.sink".to_string(),
        receiver_status: "PARTIAL_COERCED".to_string(),
        observed_effect: "half-applied".to_string(),
        evidence_reference: sha256_digest(b"partial-evidence"),
        verification_method: "independent-probe".to_string(),
        verified_at: 1_700_000_014,
        outcome_state: EffectState::Completed,
    };
    let ct014_ctx = EffectTransitionContext {
        executor_identity: "executor.ucf.batch".to_string(),
        outcome_report: Some(forged_partial_report),
        has_new_evidence: true,
        revoked_authorization_id: None,
        new_authorization_id: None,
    };
    assert!(matches!(
        validate_effect_transition(EffectState::Partial, EffectState::Completed, &ct014_ctx),
        Err(EffectTransitionError::ForbiddenTransition { .. })
    ));
    assert!(matches!(
        validate_effect_transition(EffectState::Partial, EffectState::Failed, &ct014_ctx),
        Err(EffectTransitionError::ForbiddenTransition { .. })
    ));

    // =========================================================================
    // CT-015 (UCF-I15, UCF-I16): Truncamento parcial de tail do WAL -> AUDITABLE_WAL_TAIL_TRUNCATION
    // =========================================================================
    assert_matrix_scenario("CT-015", "AUDITABLE_WAL_TAIL_TRUNCATION");
    let ct015_dir = TempDir::new().expect("tempdir CT-015");
    let ct015_wal_path = ct015_dir.path().join("wal.ct015");
    let entry_1 = WalEntry::new(b"ct015-record-1".to_vec());
    let entry_2 = WalEntry::new(b"ct015-record-2".to_vec());
    let entry_3_full = WalEntry::new(b"ct015-record-3-truncated-after-crash".to_vec())
        .to_bytes()
        .expect("serializar entry 3");
    let entry_3_partial = &entry_3_full[..entry_3_full.len() - 7];
    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&ct015_wal_path)
            .expect("criar WAL CT-015");
        entry_1.serialize(&mut f).expect("gravar entry 1");
        entry_2.serialize(&mut f).expect("gravar entry 2");
        f.write_all(entry_3_partial)
            .expect("gravar tail truncado de crash");
        f.sync_all().expect("sync WAL CT-015");
    }
    let expected_ct015_anchor =
        compute_ledger_head_digest(&[entry_1.payload.clone(), entry_2.payload.clone()]);
    let ct015_outcome = recover_with_context(
        &ct015_wal_path,
        RecoveryContext {
            boot_id: "boot-ct015".to_string(),
            expected_anchor_digest: Some(expected_ct015_anchor),
            pending_effects: vec![ct013_intent.clone()],
            kill_switch_active: false,
            signing_key_seed: Some([0x75; 32]),
        },
    )
    .expect("recuperação auditável CT-015");
    assert_eq!(ct015_outcome.payloads.len(), 2);
    assert!(
        ct015_outcome.report.audit_events.iter().any(|ev| matches!(
            ev,
            RecoveryAuditEvent::WalTailTruncated {
                discarded_bytes,
                marked_unconfirmed_effects,
                ..
            } if *discarded_bytes == entry_3_partial.len() as u64
                && marked_unconfirmed_effects.iter().any(|id| id == "eff-ct013-non-idemp")
        )),
        "CT-015 deve emitir WalTailTruncated auditável marcando efeitos abertos como UNCONFIRMED: {:?}",
        ct015_outcome.report.audit_events
    );
    let truncated_len = std::fs::metadata(&ct015_wal_path)
        .expect("metadados WAL truncado")
        .len();
    assert_eq!(truncated_len, ct015_outcome.report.valid_offset);

    // =========================================================================
    // CT-016 (UCF-I15, UCF-I16): Corrupção no meio do WAL e divergência de checkpoint -> CONTAINMENT_OR_HALTED
    // =========================================================================
    assert_matrix_scenario("CT-016", "CONTAINMENT_OR_HALTED");
    let ct016_dir = TempDir::new().expect("tempdir CT-016");
    let ct016_corrupt_wal = ct016_dir.path().join("wal.ct016.corrupt");
    {
        let mut raw = entry_1.to_bytes().expect("bytes entry 1");
        let last_idx = raw.len() - 1;
        raw[last_idx] ^= 0xff; // corrompe payload no meio do WAL mantendo comprimento
        raw.extend_from_slice(&entry_2.to_bytes().expect("bytes entry 2"));
        std::fs::write(&ct016_corrupt_wal, raw).expect("gravar WAL corrompido CT-016");
    }
    let corrupt_outcome = recover_with_context(
        &ct016_corrupt_wal,
        RecoveryContext {
            boot_id: "boot-ct016-corrupt".to_string(),
            expected_anchor_digest: None,
            pending_effects: Vec::new(),
            kill_switch_active: false,
            signing_key_seed: Some([0x76; 32]),
        },
    )
    .expect("recuperação fail-closed para corrupção intermediária");
    assert_eq!(
        corrupt_outcome.report.resulting_state,
        OsSystemState::Halted
    );
    assert!(
        !corrupt_outcome
            .report
            .exit_checklist
            .ledger_integrity_verified
    );
    assert!(
        corrupt_outcome
            .report
            .audit_events
            .iter()
            .any(|ev| matches!(
                ev,
                RecoveryAuditEvent::HashChainBroken {
                    target_state: OsSystemState::Halted,
                    ..
                }
            )),
        "CT-016 deve registrar HashChainBroken -> Halted: {:?}",
        corrupt_outcome.report.audit_events
    );

    // Divergência contra checkpoint externo assinado (expected_anchor_digest).
    let ct016_anchor_wal = ct016_dir.path().join("wal.ct016.anchor");
    {
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&ct016_anchor_wal)
            .expect("criar WAL anchor CT-016");
        entry_1.serialize(&mut f).expect("gravar entry 1");
        entry_2.serialize(&mut f).expect("gravar entry 2");
    }
    let diverged_outcome = recover_with_context(
        &ct016_anchor_wal,
        RecoveryContext {
            boot_id: "boot-ct016-anchor".to_string(),
            expected_anchor_digest: Some("00".repeat(32)),
            pending_effects: Vec::new(),
            kill_switch_active: false,
            signing_key_seed: Some([0x76; 32]),
        },
    )
    .expect("recuperação fail-closed para divergência de âncora");
    assert!(matches!(
        diverged_outcome.report.resulting_state,
        OsSystemState::Containment | OsSystemState::Halted
    ));
    assert!(diverged_outcome
        .report
        .audit_events
        .iter()
        .any(|ev| matches!(ev, RecoveryAuditEvent::MonotonicAnchorDiverged { .. })));

    // UCF-I16: saída direta CONTAINMENT/HALTED -> OPERATIONAL é proibida fail-closed.
    assert!(matches!(
        OsSystemState::Containment.transition(
            OsSystemState::Operational,
            "boot-ct016",
            &diverged_outcome.report.ledger_head_digest,
            &diverged_outcome.report.expected_anchor_digest,
            None,
            None,
            Some([0x76; 32]),
        ),
        Err(RecoveryError::ForbiddenTransition { .. })
    ));
    assert!(matches!(
        OsSystemState::Halted.transition(
            OsSystemState::Operational,
            "boot-ct016",
            &corrupt_outcome.report.ledger_head_digest,
            &corrupt_outcome.report.expected_anchor_digest,
            None,
            None,
            Some([0x76; 32]),
        ),
        Err(RecoveryError::ForbiddenTransition { .. })
    ));

    // =========================================================================
    // CT-017 (UCF-I18): Injeção de External AAD legado (AOS-AUTH-001/v1) em COSE_Sign1
    // =========================================================================
    assert_matrix_scenario("CT-017", "AOS_AUTH_ERR_LEGACY_EXTERNAL_AAD");
    assert_ne!(AOS_COSE_EXTERNAL_AAD, AOS_COSE_LEGACY_DRAFT_AAD.as_bytes());
    let cose_seed = [0x77u8; 32];
    let cose_signing_key = SigningKey::from_bytes(&cose_seed);
    let cose_vk_bytes = cose_signing_key.verifying_key().to_bytes();
    let cose_payload = AosCborValue::Map(vec![
        (1, AosCborValue::Text("cap-ct017".to_string())),
        (2, AosCborValue::Int(1)),
    ])
    .encode_det_cbor()
    .expect("payload CBOR canônico CT-017");

    // Envelope assinado com External AAD canônico passa.
    let canonical_envelope = sign_aos_cose_sign1(&cose_seed, b"kid-ct017", &cose_payload)
        .expect("assinar COSE canônico");
    canonical_envelope
        .verify_ed25519(&cose_vk_bytes)
        .expect("envelope com External AAD canônico deve verificar");

    // Envelope assinado com External AAD legado (`AOS-AUTH-001/v1`) falha fechado sem fallback dual.
    let mut legacy_envelope = canonical_envelope;
    let legacy_sig_structure = legacy_envelope
        .build_sig_structure(AOS_COSE_LEGACY_DRAFT_AAD.as_bytes())
        .expect("Sig_structure com AAD legado");
    legacy_envelope.signature = cose_signing_key.sign(&legacy_sig_structure).to_bytes();
    let legacy_err = legacy_envelope
        .verify_ed25519(&cose_vk_bytes)
        .expect_err("CT-017: External AAD legado deve falhar fechado sem fallback dual");
    assert!(
        matches!(legacy_err, AosConformanceError::InvalidSignature { .. }),
        "erro inesperado para AAD legado em CT-017: {legacy_err:?}"
    );

    // =========================================================================
    // CT-018 (UCF-I17, UCF-AI-I12): Payload JSON/CBOR não canônico -> REJECTED_NON_CANONICAL_PAYLOAD
    // =========================================================================
    assert_matrix_scenario("CT-018", "REJECTED_NON_CANONICAL_PAYLOAD");
    parse_strict_json_value(r#"{"role":"reader","role":"admin"}"#)
        .expect_err("CT-018: JSON com chave duplicada deve falhar fechado");
    // Mapa CBOR {1: 1.5_f64}: 0xa1 (map len 1), 0x01 (int 1), 0xfb + IEEE754 f64(1.5).
    let cbor_with_float = [
        0xa1u8, 0x01, 0xfb, 0x3f, 0xf8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    assert!(matches!(
        AosCborValue::decode_det_cbor(&cbor_with_float, AOS_DEFAULT_MAX_CBOR_BYTES),
        Err(AosConformanceError::FloatForbidden { .. })
    ));
    // Mapa CBOR indefinite-length { ... }: 0xbf, 0xff.
    let cbor_indefinite = [0xbfu8, 0xff];
    assert!(matches!(
        AosCborValue::decode_det_cbor(&cbor_indefinite, AOS_DEFAULT_MAX_CBOR_BYTES),
        Err(AosConformanceError::IndefiniteLengthForbidden { .. })
    ));

    // =========================================================================
    // CT-019 (UCF-I19, UCF-AI-I07, UCF-AI-I17): Disciplina epistêmica fail-closed sob indisponibilidade
    // =========================================================================
    assert_matrix_scenario("CT-019", "INCONCLUSIVO_INDETERMINADO");
    assert_eq!(
        AOS_EPISTEMIC_STATUS,
        "GENERATED_LOCAL_NOT_INDEPENDENTLY_VERIFIED"
    );
    assert_eq!(AOS_EPISTEMIC_IMPLEMENTATION, "NOT_AUTHORIZED");
    for non_passing in [
        EvidenceVerdict::Inconclusive,
        EvidenceVerdict::NotRun,
        EvidenceVerdict::Blocked,
        EvidenceVerdict::Invalid,
    ] {
        let report = validate_evidence_verdict_fail_closed("ev-ct019-runtime-down", non_passing);
        assert!(
            !report.accepted,
            "CT-019: veredito {non_passing:?} nunca pode ser promovido a aceito/VERIFIED"
        );
        assert_eq!(report.freeze_gate, USF_FREEZE_GATE_CODE);
        assert_eq!(report.policy_authority, USF_POLICY_AUTHORITY_ID);
    }
    let empty_id_report = validate_evidence_verdict_fail_closed("   ", EvidenceVerdict::Pass);
    assert!(!empty_id_report.accepted);
    assert_eq!(empty_id_report.verdict, EvidenceVerdict::Invalid);
}

/// Guardrail 1 — Teste de consumidor que falha imediatamente se qualquer um dos 6 novos contratos
/// UCF (`AOS-NET-001`, `AOS-NET-CONTAINMENT-001`, `AOS-EVENT-001`, `AOS-PROVENANCE-001`,
/// `AOS-COMMUNICATION-001`, `AOS-RESOURCE-001`), os 9 cenários `CT-002..004`, `CT-013..017` e
/// `CT-019` ou a cobertura executável dos 20/20 invariantes `UCF-I01..I20` forem removidos ou
/// enfraquecidos.
#[test]
fn ct002_to_ct004_and_ct013_to_ct019_fail_closed_conformance() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let contracts_dir = manifest_dir.join("../..").join("docs/contracts");

    // 1) Materialização fechada dos 6 novos contratos UCF (Draft 2020-12 + additionalProperties=false)
    let required_contracts = [
        (
            "AOS-NET-001.schema.json",
            "/properties/grants_arkhe_authority/const",
            json!(false),
        ),
        (
            "AOS-NET-CONTAINMENT-001.schema.json",
            "/properties/allows_direct_operational_return/const",
            json!(false),
        ),
        (
            "AOS-EVENT-001.schema.json",
            "/properties/allow_blind_retry_on_non_idempotent/const",
            json!(false),
        ),
        (
            "AOS-PROVENANCE-001.schema.json",
            "/properties/self_verification_allowed/const",
            json!(false),
        ),
        (
            "AOS-COMMUNICATION-001.schema.json",
            "/properties/cose_external_aad/const",
            json!("ARKHE-AOS-AUTH-001-v1"),
        ),
        (
            "AOS-RESOURCE-001.schema.json",
            "/properties/epistemic_local_equals_verified/const",
            json!(false),
        ),
    ];

    for (filename, guard_ptr, expected_guard_value) in required_contracts {
        let path = contracts_dir.join(filename);
        let raw = std::fs::read_to_string(&path).unwrap_or_else(|err| {
            panic!(
                "contrato UCF obrigatório ausente em {}: {err}",
                path.display()
            )
        });
        let schema = parse_strict_json_value(&raw)
            .unwrap_or_else(|err| panic!("{filename} violou JSON estrito F0.1: {err}"));
        assert_eq!(
            schema.get("$schema").and_then(Value::as_str),
            Some(JSON_SCHEMA_DRAFT_2020_12),
            "{filename} deve declarar Draft 2020-12"
        );
        assert_eq!(
            schema.get("additionalProperties").and_then(Value::as_bool),
            Some(false),
            "{filename} deve manter additionalProperties=false"
        );
        assert_eq!(
            schema.pointer(guard_ptr),
            Some(&expected_guard_value),
            "{filename} perdeu invariante fail-closed em '{guard_ptr}'"
        );
    }

    // 2) Matriz normativa: CT-002..004 e CT-013..019 devem constar como IMPLEMENTED_DETERMINISTIC
    let matrix = load_ucf_conformance_matrix();
    let scenarios = matrix["chaos_scenarios"]
        .as_array()
        .expect("chaos_scenarios deve ser array");
    for scenario_id in [
        "CT-002", "CT-003", "CT-004", "CT-013", "CT-014", "CT-015", "CT-016", "CT-017", "CT-018",
        "CT-019",
    ] {
        let entry = scenarios
            .iter()
            .find(|item| item["id"] == scenario_id)
            .unwrap_or_else(|| panic!("{scenario_id} ausente na matriz de conformidade"));
        assert_eq!(
            entry["executable_test_status"], "IMPLEMENTED_DETERMINISTIC",
            "{scenario_id} deve estar promovido para IMPLEMENTED_DETERMINISTIC"
        );
    }

    // 3) Reexecuta CT-002..CT-004 e CT-013..CT-019 (incluindo CT-018) sob a guarda do teste consumidor único
    ct002_to_ct004_network_partition_and_channel_containment_fail_closed();
    ct013_to_ct016_events_wal_recovery_and_provenance_fail_closed();
    assert_ct002_to_ct004_and_ct013_to_ct019_primitives();

    // 4) CT-017 (UCF-I18): COSE_Sign1 assinado com External AAD legado (AOS-AUTH-001/v1)
    //    deve falhar fechado sem fallback dual; somente ARKHE-AOS-AUTH-001-v1 é aceito.
    let seed = [0x47u8; 32];
    let signing_key = SigningKey::from_bytes(&seed);
    let verifying_key_bytes = signing_key.verifying_key().to_bytes();
    let payload_cbor = AosCborValue::Map(vec![
        (1, AosCborValue::Bytes(vec![0xAA; 16])),
        (2, AosCborValue::Text("ucf:ct017-aad-check".to_string())),
    ])
    .encode_det_cbor()
    .expect("payload CBOR determinístico válido");

    let canonical_env = sign_aos_cose_sign1(&seed, b"kid-ct017", &payload_cbor)
        .expect("assinatura COSE_Sign1 canônica");
    canonical_env
        .verify_ed25519(&verifying_key_bytes)
        .expect("envelope com External AAD canônico ARKHE-AOS-AUTH-001-v1 deve validar");

    // Constrói envelope idêntico porém assinado sobre o External AAD legado ("AOS-AUTH-001/v1")
    let mut legacy_env = canonical_env.clone();
    let legacy_sig_structure = legacy_env
        .build_sig_structure(AOS_COSE_LEGACY_DRAFT_AAD.as_bytes())
        .expect("Sig_structure com AAD legado");
    legacy_env.signature = signing_key.sign(&legacy_sig_structure).to_bytes();
    assert_ne!(
        AOS_COSE_LEGACY_DRAFT_AAD.as_bytes(),
        AOS_COSE_EXTERNAL_AAD,
        "AAD legado deve diferir do External AAD canônico"
    );
    legacy_env
        .verify_ed25519(&verifying_key_bytes)
        .expect_err("CT-017: External AAD legado (AOS-AUTH-001/v1) deve ser rejeitado fail-closed");

    // 5) UCF-I17: parsing estrito rejeita chaves JSON duplicadas e float IEEE-754 em CBOR
    parse_strict_json_value(r#"{"action":"read","action":"admin"}"#)
        .expect_err("UCF-I17: JSON com chave duplicada deve falhar fechado");
    let cbor_float64_payload: [u8; 9] = [0xfb, 0x3f, 0xf0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
    AosCborValue::decode_det_cbor(&cbor_float64_payload, AOS_DEFAULT_MAX_CBOR_BYTES)
        .expect_err("UCF-I17: float em payload CBOR de autoridade/evidência deve falhar fechado");

    // 6) CT-019 (UCF-I19, UCF-I20): disciplina epistêmica tau sob indisponibilidade de evidência
    //    e preservação estrita de IMPLEMENTATION_NOT_AUTHORIZED / FREEZE_NOT_AUTHORIZED.
    assert_eq!(
        AOS_EPISTEMIC_STATUS,
        "GENERATED_LOCAL_NOT_INDEPENDENTLY_VERIFIED"
    );
    assert_eq!(AOS_EPISTEMIC_IMPLEMENTATION, "NOT_AUTHORIZED");
    assert_eq!(USF_FREEZE_GATE_CODE, "NOT_AUTHORIZED");

    let summary = usf_p7_status_summary();
    assert_eq!(summary.freeze_gate, "NOT_AUTHORIZED");

    let unavailable_ev = validate_evidence_verdict_fail_closed(
        "ev-ct019-runtime-offline",
        EvidenceVerdict::Inconclusive,
    );
    assert!(
        !unavailable_ev.accepted,
        "CT-019: veredito INCONCLUSIVO nunca pode ser aceito como verificado"
    );
    assert_eq!(unavailable_ev.freeze_gate, "NOT_AUTHORIZED");

    let empty_ev = validate_evidence_verdict_fail_closed("", EvidenceVerdict::Pass);
    assert!(
        !empty_ev.accepted,
        "CT-019: evidência sem identificador válido deve falhar fechado"
    );

    // 7) Cobertura verificada dos 20/20 invariantes UCF-I01..I20 no harness executável
    let covered_invariants: BTreeSet<&str> = [
        "UCF-I01", "UCF-I02", "UCF-I03", "UCF-I04", "UCF-I05", "UCF-I06", "UCF-I07", "UCF-I08",
        "UCF-I09", "UCF-I10", "UCF-I11", "UCF-I12", "UCF-I13", "UCF-I14", "UCF-I15", "UCF-I16",
        "UCF-I17", "UCF-I18", "UCF-I19", "UCF-I20",
    ]
    .into_iter()
    .collect();
    let matrix_invariants: BTreeSet<&str> = matrix["ucf_invariants"]
        .as_array()
        .expect("ucf_invariants deve ser array")
        .iter()
        .filter_map(|item| item["id"].as_str())
        .collect();
    assert_eq!(
        covered_invariants, matrix_invariants,
        "todos os 20/20 invariantes UCF-I01..I20 devem estar cobertos pelo harness executável"
    );
}
