use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use arkhe_os_wormgraph::wal::WalConfig;
use arkhe_os_wormgraph::{
    dispatch_after_durable_intent, DurableIntentConfirmation, EffectChainSummary,
    EffectIntentRecord, EffectLedgerError, EffectLedgerPort, EffectState, EffectTransitionRecord,
    IdempotencyMode, IdempotencyRecordSnapshot, SignedOutcomeReport, WormgraphEffectLedger,
};
use ed25519_dalek::SigningKey;
use rusqlite::{params, Connection};
use tempfile::TempDir;

#[derive(Debug)]
struct FailingFsyncLedger {
    return_unconfirmed_fsync: bool,
}

impl EffectLedgerPort for FailingFsyncLedger {
    fn persist_intent_durable(
        &self,
        intent: &EffectIntentRecord,
    ) -> Result<DurableIntentConfirmation, EffectLedgerError> {
        if self.return_unconfirmed_fsync {
            Ok(DurableIntentConfirmation {
                effect_id: intent.effect_id.clone(),
                record_digest: intent.record_digest,
                fsync_confirmed: false,
            })
        } else {
            Err(EffectLedgerError::StorageFailure {
                detail: "falha simulada de fsync antes de INTENT_DURABLE".to_string(),
            })
        }
    }

    fn append_transition(
        &self,
        _transition: &EffectTransitionRecord,
    ) -> Result<[u8; 32], EffectLedgerError> {
        Err(EffectLedgerError::IntentNotDurable {
            effect_id: "unpersisted".to_string(),
            detail: "ledger indisponível".to_string(),
        })
    }

    fn commit_verified_outcome(
        &self,
        report: &SignedOutcomeReport,
        _actor_id: &str,
    ) -> Result<EffectTransitionRecord, EffectLedgerError> {
        Err(EffectLedgerError::IntentNotDurable {
            effect_id: report.effect_id.clone(),
            detail: "ledger indisponível".to_string(),
        })
    }

    fn is_intent_durable(&self, _effect_id: &str) -> Result<bool, EffectLedgerError> {
        Ok(false)
    }

    fn lookup_idempotency(
        &self,
        _idempotency_key: &str,
    ) -> Result<Option<IdempotencyRecordSnapshot>, EffectLedgerError> {
        Ok(None)
    }

    fn store_completed_output(
        &self,
        effect_id: &str,
        _output_digest: &str,
        _output_bytes: &[u8],
    ) -> Result<(), EffectLedgerError> {
        Err(EffectLedgerError::IntentNotDurable {
            effect_id: effect_id.to_string(),
            detail: "ledger indisponível".to_string(),
        })
    }

    fn verify_effect_chain(
        &self,
        effect_id: &str,
    ) -> Result<EffectChainSummary, EffectLedgerError> {
        Err(EffectLedgerError::IntentNotDurable {
            effect_id: effect_id.to_string(),
            detail: "ledger indisponível".to_string(),
        })
    }

    fn get_effect_history(
        &self,
        _effect_id: &str,
    ) -> Result<Option<(EffectIntentRecord, Vec<EffectTransitionRecord>)>, EffectLedgerError> {
        Ok(None)
    }
}

fn sample_intent(effect_id: &str, message_id: &str, idempotency_key: &str) -> EffectIntentRecord {
    EffectIntentRecord::new(
        effect_id,
        message_id,
        idempotency_key,
        IdempotencyMode::IdempotentKeyed,
        "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "aos.policy.v0.1.0-rc1",
        "atk-m06:broker:primary",
        "actor:orchestrator",
        10_000,
    )
    .expect("EffectIntentRecord válido")
}

/// Guardrail `AOS-I06`: nenhum despacho externo pode ocorrer antes da confirmação durável
/// (`fsync`) de `EffectIntentRecord` em `INTENT_DURABLE` no ledger em disco.
#[test]
fn rejects_dispatch_before_durable_intent_fsync() {
    let intent = sample_intent(
        "eff-i06-0001",
        "msg-i06-0001",
        "idem-i06-durable-intent-0001",
    );

    // 1. Falha de armazenamento ao gravar INTENT_DURABLE bloqueia despacho; executor nunca roda.
    let failing_ledger = FailingFsyncLedger {
        return_unconfirmed_fsync: false,
    };
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_ref = Arc::clone(&calls);
    let err =
        dispatch_after_durable_intent(&failing_ledger, &intent, move || -> Result<(), &str> {
            calls_ref.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
        .expect_err("falha de fsync em INTENT_DURABLE deve bloquear despacho");
    assert!(matches!(err, EffectLedgerError::StorageFailure { .. }));
    assert_eq!(
        calls.load(Ordering::SeqCst),
        0,
        "executor não pode ser invocado sem persistência durável de INTENT_DURABLE"
    );

    // 2. Retorno com fsync_confirmed == false também bloqueia despacho fail-closed.
    let unconfirmed_ledger = FailingFsyncLedger {
        return_unconfirmed_fsync: true,
    };
    let calls_ref2 = Arc::clone(&calls);
    let err2 =
        dispatch_after_durable_intent(&unconfirmed_ledger, &intent, move || -> Result<(), &str> {
            calls_ref2.fetch_add(1, Ordering::SeqCst);
            Ok(())
        })
        .expect_err("fsync_confirmed=false deve bloquear despacho");
    assert!(matches!(err2, EffectLedgerError::IntentNotDurable { .. }));
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // 3. Tentar anexar transição DISPATCHING sem EffectIntentRecord durável no WAL falha fechado.
    let dir = TempDir::new().expect("tempdir");
    let ledger = WormgraphEffectLedger::open(WalConfig::new(dir.path()))
        .expect("abrir WormgraphEffectLedger");
    let orphan_dispatch = EffectTransitionRecord::new(
        "eff-missing-intent",
        2,
        EffectState::IntentDurable,
        EffectState::Dispatching,
        [0xAA; 32],
        "atk-m06:broker:primary",
        [0x11; 32],
        11_000,
    )
    .expect("transição estruturalmente válida");
    let err3 = ledger
        .append_transition(&orphan_dispatch)
        .expect_err("transição sem INTENT_DURABLE prévio em disco deve falhar");
    assert!(matches!(err3, EffectLedgerError::IntentNotDurable { .. }));

    // 4. Com WormgraphEffectLedger real em disco (SQLite WAL + PRAGMA synchronous = FULL),
    // INTENT_DURABLE é confirmado com fsync e só então o executor é invocado.
    let calls_ref3 = Arc::clone(&calls);
    let (confirmation, result) =
        dispatch_after_durable_intent(&ledger, &intent, move || -> Result<&'static str, &str> {
            calls_ref3.fetch_add(1, Ordering::SeqCst);
            Ok("dispatched")
        })
        .expect("despacho após fsync durável deve suceder");
    assert!(confirmation.fsync_confirmed);
    assert_eq!(confirmation.record_digest, intent.record_digest);
    assert_eq!(result, "dispatched");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(ledger.is_intent_durable(&intent.effect_id).unwrap());
}

/// Guardrail `AOS-I10` / `AOS-FX-040` (`EFF-G0-03`): rejeita transição direta
/// `ACKNOWLEDGED -> COMPLETED` e rejeita auto-atestação (`verifier_identity == executor_identity`).
#[test]
fn rejects_self_attested_acknowledged_to_completed() {
    let dir = TempDir::new().expect("tempdir");
    let ledger = WormgraphEffectLedger::open(WalConfig::new(dir.path()))
        .expect("abrir WormgraphEffectLedger");

    let intent = sample_intent("eff-i10-0001", "msg-i10-0001", "idem-i10-separation-0001");
    let intent_conf = ledger
        .persist_intent_durable(&intent)
        .expect("persistir INTENT_DURABLE");

    let t_dispatch = EffectTransitionRecord::new(
        &intent.effect_id,
        2,
        EffectState::IntentDurable,
        EffectState::Dispatching,
        intent_conf.record_digest,
        &intent.executor_identity,
        *blake3::hash(b"dispatch").as_bytes(),
        20_000,
    )
    .unwrap();
    let d_dispatch = ledger.append_transition(&t_dispatch).unwrap();

    let t_ack = EffectTransitionRecord::new(
        &intent.effect_id,
        3,
        EffectState::Dispatching,
        EffectState::Acknowledged,
        d_dispatch,
        &intent.executor_identity,
        *blake3::hash(b"ack").as_bytes(),
        30_000,
    )
    .unwrap();
    let d_ack = ledger.append_transition(&t_ack).unwrap();

    // 1. Transição direta ACKNOWLEDGED -> COMPLETED é proibida pela matriz fechada.
    let direct_completed = EffectTransitionRecord::new(
        &intent.effect_id,
        4,
        EffectState::Acknowledged,
        EffectState::Completed,
        d_ack,
        &intent.executor_identity,
        *blake3::hash(b"ack-is-not-complete").as_bytes(),
        40_000,
    );
    assert!(matches!(
        direct_completed,
        Err(EffectLedgerError::ForbiddenTransition {
            from: EffectState::Acknowledged,
            to: EffectState::Completed,
            ..
        })
    ));

    // 2. Mesmo com OutcomeReport assinado por verificador independente (ATK-M08 != ATK-M06),
    // commit_verified_outcome rejeita fail-closed se o efeito ainda estiver em ACKNOWLEDGED
    // (sem transitar antes para OUTCOME_PENDING).
    let verifier_key = SigningKey::from_bytes(&[0x55; 32]);
    let ack_report = SignedOutcomeReport::sign_with_key(
        &intent.effect_id,
        d_ack,
        &intent.executor_identity,
        "atk-m08:verifier:independent",
        &verifier_key,
        EffectState::Completed,
        *blake3::hash(b"verified-evidence").as_bytes(),
        Some("sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string()),
        45_000,
    )
    .expect("report assinado estruturalmente válido");
    let err_ack_commit = ledger
        .commit_verified_outcome(&ack_report, "atk-m08:verifier:independent")
        .expect_err("ACKNOWLEDGED não pode concluir sem OUTCOME_PENDING");
    assert!(matches!(
        err_ack_commit,
        EffectLedgerError::ForbiddenTransition {
            from: EffectState::Acknowledged,
            to: EffectState::Completed,
            ..
        }
    ));

    // 3. Transita para OUTCOME_PENDING; agora tenta auto-atestação (verifier == executor) -> rejeitada!
    let t_pending = EffectTransitionRecord::new(
        &intent.effect_id,
        4,
        EffectState::Acknowledged,
        EffectState::OutcomePending,
        d_ack,
        &intent.executor_identity,
        *blake3::hash(b"awaiting-independent-verifier").as_bytes(),
        50_000,
    )
    .unwrap();
    let d_pending = ledger.append_transition(&t_pending).unwrap();

    let self_attested = SignedOutcomeReport::sign_with_key(
        &intent.effect_id,
        d_pending,
        &intent.executor_identity,
        &intent.executor_identity, // ATK-M06 == ATK-M08 -> proibido!
        &verifier_key,
        EffectState::Completed,
        *blake3::hash(b"self-attested").as_bytes(),
        None,
        55_000,
    );
    assert!(matches!(
        self_attested,
        Err(EffectLedgerError::SelfAttestationForbidden { .. })
    ));

    // Também rejeita se alguém construir a struct manualmente burlando sign_with_key.
    let manual_self_report = SignedOutcomeReport {
        effect_id: intent.effect_id.clone(),
        effect_record_digest: d_pending,
        executor_identity: intent.executor_identity.clone(),
        verifier_identity: intent.executor_identity.clone(),
        verifier_public_key: verifier_key.verifying_key().to_bytes(),
        verifier_signature: vec![0x11; 64],
        reported_state: EffectState::Completed,
        evidence_digest: *blake3::hash(b"self-attested-manual").as_bytes(),
        output_digest: None,
        timestamp_monotonic_ns: 56_000,
    };
    let err_manual = ledger
        .commit_verified_outcome(&manual_self_report, &intent.executor_identity)
        .expect_err("auto-atestação manual deve falhar fechado");
    assert!(matches!(
        err_manual,
        EffectLedgerError::SelfAttestationForbidden { .. }
    ));

    // 4. Assinatura adulterada de verificador distinto também é rejeitada fail-closed.
    let mut forged_report = SignedOutcomeReport::sign_with_key(
        &intent.effect_id,
        d_pending,
        &intent.executor_identity,
        "atk-m08:verifier:independent",
        &verifier_key,
        EffectState::Completed,
        *blake3::hash(b"independent-evidence").as_bytes(),
        Some("sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string()),
        60_000,
    )
    .unwrap();
    forged_report.verifier_signature[0] ^= 0xFF;
    let err_sig = ledger
        .commit_verified_outcome(&forged_report, "atk-m08:verifier:independent")
        .expect_err("assinatura adulterada deve falhar fechado");
    assert!(matches!(
        err_sig,
        EffectLedgerError::InvalidVerifierSignature { .. }
    ));

    // 5. OutcomeReport independente (ATK-M08 != ATK-M06) com assinatura Ed25519 válida e
    // effect_record_digest correspondente conclui OUTCOME_PENDING -> COMPLETED com sucesso.
    let valid_report = SignedOutcomeReport::sign_with_key(
        &intent.effect_id,
        d_pending,
        &intent.executor_identity,
        "atk-m08:verifier:independent",
        &verifier_key,
        EffectState::Completed,
        *blake3::hash(b"independent-evidence").as_bytes(),
        Some("sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string()),
        65_000,
    )
    .unwrap();
    let completed_tr = ledger
        .commit_verified_outcome(&valid_report, "atk-m08:verifier:independent")
        .expect("OutcomeReport independente válido deve concluir efeito");
    assert_eq!(completed_tr.from_state, EffectState::OutcomePending);
    assert_eq!(completed_tr.to_state, EffectState::Completed);
    assert_eq!(completed_tr.sequence_no, 5);

    let summary = ledger.verify_effect_chain(&intent.effect_id).unwrap();
    assert_eq!(summary.current_state, EffectState::Completed);
    assert_eq!(summary.head_sequence_no, 5);
}

/// Guardrail `AOS-T09` / `AOS-FX-029/030` (`EFF-G0-02`): detecta qualquer adulteração
/// na cadeia de hashes de `effect_transitions` (e `effect_intents`) no log em disco.
#[test]
fn detects_hash_chain_tampering_on_transition_log() {
    let dir = TempDir::new().expect("tempdir");
    let ledger = WormgraphEffectLedger::open(WalConfig::new(dir.path()))
        .expect("abrir WormgraphEffectLedger");

    let intent = sample_intent("eff-t09-0001", "msg-t09-0001", "idem-t09-hash-chain-0001");
    let conf = ledger.persist_intent_durable(&intent).unwrap();

    let t2 = EffectTransitionRecord::new(
        &intent.effect_id,
        2,
        EffectState::IntentDurable,
        EffectState::Dispatching,
        conf.record_digest,
        &intent.executor_identity,
        *blake3::hash(b"dispatch-ev").as_bytes(),
        100_000,
    )
    .unwrap();
    let d2 = ledger.append_transition(&t2).unwrap();

    let t3 = EffectTransitionRecord::new(
        &intent.effect_id,
        3,
        EffectState::Dispatching,
        EffectState::OutcomePending,
        d2,
        &intent.executor_identity,
        *blake3::hash(b"pending-ev").as_bytes(),
        200_000,
    )
    .unwrap();
    let d3 = ledger.append_transition(&t3).unwrap();

    let verifier_key = SigningKey::from_bytes(&[0x77; 32]);
    let report = SignedOutcomeReport::sign_with_key(
        &intent.effect_id,
        d3,
        &intent.executor_identity,
        "atk-m08:verifier:auditor",
        &verifier_key,
        EffectState::Completed,
        *blake3::hash(b"completed-ev").as_bytes(),
        None,
        300_000,
    )
    .unwrap();
    ledger
        .commit_verified_outcome(&report, "atk-m08:verifier:auditor")
        .unwrap();

    // Antes da adulteração, a cadeia de hashes é íntegra.
    let summary = ledger.verify_effect_chain(&intent.effect_id).unwrap();
    assert_eq!(summary.transition_count, 3);
    assert_eq!(summary.current_state, EffectState::Completed);

    // Tentar anexar transição com previous_record_digest forjado falha fechado.
    let forged_prev = EffectTransitionRecord::new(
        &intent.effect_id,
        5,
        EffectState::OutcomePending,
        EffectState::Failed,
        [0xDE; 32],
        "attacker",
        [0xAD; 32],
        350_000,
    )
    .unwrap();
    assert!(ledger.append_transition(&forged_prev).is_err());

    // Adulteração direta no banco SQLite em disco: altera actor_id na transição seq=2.
    let db_path = ledger.db_path().to_path_buf();
    {
        let raw_conn = Connection::open(&db_path).expect("abrir SQLite para simular adulteração");
        let affected = raw_conn
            .execute(
                "UPDATE effect_transitions SET actor_id = ?1 WHERE effect_id = ?2 AND sequence_no = 2",
                params!["attacker:tampered-actor", &intent.effect_id],
            )
            .expect("adulterar actor_id");
        assert_eq!(affected, 1);
    }

    // verify_effect_chain e get_effect_history devem falhar fechado com HashChainTampered!
    let tamper_err = ledger
        .verify_effect_chain(&intent.effect_id)
        .expect_err("adulteração de actor_id em effect_transitions deve ser detectada");
    assert!(matches!(
        tamper_err,
        EffectLedgerError::HashChainTampered { sequence_no: 2, .. }
    ));
    assert!(matches!(
        ledger.get_effect_history(&intent.effect_id),
        Err(EffectLedgerError::HashChainTampered { sequence_no: 2, .. })
    ));
}

/// Valida alinhamento normativo `EFF-G0-01`: `REVOKED` (`AUTHORIZATION_REVOKED`) como estado
/// terminal fechado, distinção `message_id != idempotency_key` (§6.2) e aderência do schema JSON.
#[test]
fn enforces_closed_state_machine_revoked_and_schema_contract() {
    // 1. §6.2: message_id == idempotency_key deve falhar fechado.
    let same_id_err = EffectIntentRecord::new(
        "eff-same-id",
        "same-key-0123456789",
        "same-key-0123456789",
        IdempotencyMode::StrictOnce,
        "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "aos.policy.v0.1.0-rc1",
        "atk-m06:broker:primary",
        "actor:test",
        100,
    );
    assert!(matches!(
        same_id_err,
        Err(EffectLedgerError::InvalidSchema { .. })
    ));

    // 2. REVOKED (alias AUTHORIZATION_REVOKED) é aceito na transição a partir de INTENT_DURABLE
    // e proíbe qualquer transição de saída (terminalidade absoluta).
    assert_eq!(
        EffectState::from_canonical_str("AUTHORIZATION_REVOKED").unwrap(),
        EffectState::Revoked
    );
    assert!(EffectState::Revoked.is_terminal());
    assert!(EffectState::Revoked.allowed_next_states().is_empty());

    let dir = TempDir::new().expect("tempdir");
    let ledger = WormgraphEffectLedger::open(WalConfig::new(dir.path()))
        .expect("abrir WormgraphEffectLedger");
    let intent = sample_intent(
        "eff-revoked-0001",
        "msg-revoked-0001",
        "idem-revoked-state-0001",
    );
    let conf = ledger.persist_intent_durable(&intent).unwrap();

    let revoke_tr = EffectTransitionRecord::new(
        &intent.effect_id,
        2,
        EffectState::IntentDurable,
        EffectState::Revoked,
        conf.record_digest,
        "authority:revocation-service",
        *blake3::hash(b"authorization-revoked").as_bytes(),
        2_000,
    )
    .unwrap();
    let d_revoked = ledger.append_transition(&revoke_tr).unwrap();

    let post_revoke = EffectTransitionRecord::new(
        &intent.effect_id,
        3,
        EffectState::Revoked,
        EffectState::Dispatching,
        d_revoked,
        &intent.executor_identity,
        *blake3::hash(b"illegal-dispatch-after-revoke").as_bytes(),
        3_000,
    );
    assert!(matches!(
        post_revoke,
        Err(EffectLedgerError::ForbiddenTransition {
            from: EffectState::Revoked,
            to: EffectState::Dispatching,
            ..
        })
    ));

    // 3. Valida presença e integridade estrutural de docs/contracts/AOS-EFFECT-001.schema.json.
    let schema_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/contracts/AOS-EFFECT-001.schema.json");
    let raw = std::fs::read_to_string(&schema_path)
        .expect("ler docs/contracts/AOS-EFFECT-001.schema.json");
    let schema: serde_json::Value = serde_json::from_str(&raw).expect("JSON válido");
    assert_eq!(schema["x-contract-id"], "AOS-EFFECT-001");
    assert_eq!(schema["x-contract-version"], "0.1.0-rc1");
    let states = schema["$defs"]["EffectState"]["enum"]
        .as_array()
        .expect("enum EffectState");
    assert!(states.iter().any(|v| v == "REVOKED"));
    assert!(states.iter().any(|v| v == "INTENT_DURABLE"));
    assert!(states.iter().any(|v| v == "OUTCOME_PENDING"));
    assert_eq!(
        schema["$defs"]["EffectIntentRecord"]["additionalProperties"],
        serde_json::Value::Bool(false)
    );
    assert_eq!(
        schema["$defs"]["EffectTransitionRecord"]["additionalProperties"],
        serde_json::Value::Bool(false)
    );
    assert_eq!(
        schema["$defs"]["OutcomeReport"]["additionalProperties"],
        serde_json::Value::Bool(false)
    );
}
