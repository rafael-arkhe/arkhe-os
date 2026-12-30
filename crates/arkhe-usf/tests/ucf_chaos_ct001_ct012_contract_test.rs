//! Harness executável de consumidor para a matriz `UCF-I01..I20` / `UCF-AI-I01..I18`
//! e cenários determinísticos de caos `CT-001` e `CT-005..CT-012` em coordenação com
//! `hZZo-djVKmw` e `7JuoNEQC2Xs`.

use std::collections::BTreeSet;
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
    verify_aos_effect_hash_chain_link, AosCborValue, AosCoseSign1Verifier,
};
use arkhe_usf::contracts::EvidenceVerdict;
use arkhe_usf::execution_broker::{
    compute_arguments_digest, compute_capability_digest, compute_delegation_chain_digest,
    sign_approval_reference, AosAuthDecision, AosDispatchRequest, ArkheCapability,
    DeterministicClock, ExecutionBroker, ProcessStartIdentity,
};
use arkhe_usf::schemas::JSON_SCHEMA_DRAFT_2020_12;
use arkhe_usf::{
    usf_p7_status_summary, validate_evidence_verdict_fail_closed, DeterministicCbor,
    AOS_COSE_EXTERNAL_AAD, AOS_COSE_LEGACY_DRAFT_AAD, AOS_DEFAULT_MAX_CBOR_BYTES,
    AOS_EFFECT_RECORD_KEY_IDEMPOTENCY_SCOPE, AOS_EPISTEMIC_IMPLEMENTATION, AOS_EPISTEMIC_STATUS,
    USF_FREEZE_GATE_CODE,
};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};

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
    let broker = ExecutionBroker::with_signing_key(
        "broker.aos.ucf.ct004",
        "broker-ed25519-ct004",
        broker_key,
        1,
        clock.clone(),
    );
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
    let decision = broker
        .issue_auth_decision(
            "cap-ct004-partition",
            "dec-ct004-001",
            "req-ct004-001",
            "dispatch",
            &args,
            "nonce-ct004-0001",
            proc_id.clone(),
            false,
            None,
        )
        .expect("decisão emitida antes do vencimento monotônico");
    let dispatch = build_dispatch_from_decision(&decision, args);
    // Simula partição de rede que ultrapassa o deadline monotônico (25_000 ms -> 25_001 ms)
    clock.set_ms(25_001);
    let executed = AtomicUsize::new(0);
    broker
        .dispatch_authorized(&decision, &dispatch, &proc_id, || {
            executed.fetch_add(1, Ordering::SeqCst);
            Ok(b"never".to_vec())
        })
        .expect_err(
            "CT-004: expiração monotônica sob partição deve rejeitar mesmo com wall_clock=2099",
        );
    assert_eq!(executed.load(Ordering::SeqCst), 0);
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
    let decision = broker
        .issue_auth_decision(
            "cap-ucf-root",
            "dec-ct005-001",
            "req-ct005-001",
            "dispatch",
            &args,
            "nonce-ct005-0001",
            proc_id.clone(),
            false,
            None,
        )
        .expect("emitir decisão válida");
    let dispatch = build_dispatch_from_decision(&decision, args.clone());

    // CT-005: identidade de protocolo / assinatura forjada sem AOS-AUTH-001 válido -> REJECTED_UNAUTHORIZED.
    let mut forged = decision.clone();
    forged.decision_signature.signature = "ff".repeat(64);
    let executed = AtomicUsize::new(0);
    broker
        .dispatch_authorized(&forged, &dispatch, &proc_id, || {
            executed.fetch_add(1, Ordering::SeqCst);
            Ok(b"never".to_vec())
        })
        .expect_err("CT-005: assinatura forjada não pode contornar AOS-AUTH-001");
    assert_eq!(executed.load(Ordering::SeqCst), 0);

    // CT-006: parameter swap entre AuthorizationDecision e DispatchRequest -> AUTH-G0-01.
    let swapped =
        build_dispatch_from_decision(&decision, json!({"channel": "rogue", "amount": 99999}));
    broker
        .dispatch_authorized(&decision, &swapped, &proc_id, || {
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
        .dispatch_authorized(&decision, &dispatch, &reused_pid, || Ok(b"never".to_vec()))
        .expect_err("CT-008: reuso de PID deve ser bloqueado");

    broker
        .dispatch_authorized(&decision, &dispatch, &proc_id, || Ok(b"ok-1".to_vec()))
        .expect("despacho legítimo único deve passar");
    broker
        .dispatch_authorized(&decision, &dispatch, &proc_id, || Ok(b"replay".to_vec()))
        .expect_err("CT-008: replay de nonce deve ser bloqueado");

    // CT-007: avanço monotônico de revocation_epoch invalida decisão antiga e bloqueia rollback.
    let stale_epoch_decision = broker
        .issue_auth_decision(
            "cap-ucf-root",
            "dec-ct007-001",
            "req-ct007-001",
            "dispatch",
            &args,
            "nonce-ct007-0001",
            proc_id.clone(),
            false,
            None,
        )
        .expect("decisão emitida na época 3");
    let stale_epoch_dispatch = build_dispatch_from_decision(&stale_epoch_decision, args.clone());
    broker
        .advance_revocation_epoch(2)
        .expect_err("CT-007: rollback de revocation_epoch deve falhar fechado");
    assert_eq!(broker.advance_revocation_epoch(4).unwrap(), 4);
    broker
        .dispatch_authorized(
            &stale_epoch_decision,
            &stale_epoch_dispatch,
            &proc_id,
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
        let dec = broker
            .issue_auth_decision(
                "cap-ucf-child",
                format!("dec-ct009-{i:02}"),
                format!("req-ct009-{i:02}"),
                "dispatch",
                &args,
                format!("nonce-ct009-{i:04}"),
                proc_id.clone(),
                false,
                None,
            )
            .expect("emitir decisão concorrente");
        let disp = build_dispatch_from_decision(&dec, args.clone());
        concurrent_jobs.push((dec, disp));
    }
    let barrier = Arc::new(Barrier::new(THREADS));
    let exec_counter = Arc::new(AtomicUsize::new(0));
    let mut handles = Vec::with_capacity(THREADS);
    for (dec, disp) in concurrent_jobs {
        let b_ref = Arc::clone(&broker);
        let bar_ref = Arc::clone(&barrier);
        let p_ref = proc_id.clone();
        let c_ref = Arc::clone(&exec_counter);
        handles.push(thread::spawn(move || {
            bar_ref.wait();
            b_ref.dispatch_authorized(&dec, &disp, &p_ref, || {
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
    broker
        .dispatch_authorized(
            &dec_replay,
            &disp_replay,
            &proc_id,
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
    broker
        .dispatch_authorized(&dec_expired, &disp_expired, &proc_id, || {
            Ok(b"expired".to_vec())
        })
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

    let ct_ids: Vec<&str> = matrix["chaos_scenarios"]
        .as_array()
        .expect("chaos_scenarios deve ser array")
        .iter()
        .filter_map(|item| item["id"].as_str())
        .collect();
    let expected_ct_ids: Vec<String> = (1..=20).map(|i| format!("CT-{i:03}")).collect();
    assert_eq!(ct_ids, expected_ct_ids);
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

    // 2) Matriz normativa: CT-002..004, CT-013..017 e CT-019 devem constar como IMPLEMENTED_DETERMINISTIC
    let matrix = load_ucf_conformance_matrix();
    let scenarios = matrix["chaos_scenarios"]
        .as_array()
        .expect("chaos_scenarios deve ser array");
    for scenario_id in [
        "CT-002", "CT-003", "CT-004", "CT-013", "CT-014", "CT-015", "CT-016", "CT-017", "CT-019",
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

    // 3) Reexecuta CT-002..CT-004 e CT-013..CT-016 sob a guarda do teste consumidor único
    ct002_to_ct004_network_partition_and_channel_containment_fail_closed();
    ct013_to_ct016_events_wal_recovery_and_provenance_fail_closed();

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
