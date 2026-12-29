//! Testes de contrato e integração `AOS-RECOVERY-001` (`v0.1.0-rc1`).
//!
//! Cobre as 4 lacunas normativas (`REC-G0-01..04`) e os casos `AOS-FX-028`, `AOS-FX-029`,
//! `AOS-FX-030` e `AOS-FX-039`, além da invariante `AOS-I12` e ameaças `AOS-T09`, `AOS-T10`, `AOS-T20`.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use arkhe_os_wormgraph::wal::{
    can_auto_replay_after_crash, compute_ledger_head_digest, recover_with_context, DispatchRequest,
    EffectIntentRecord, EffectStatus, IdempotencyMode, OsSystemState, ReconciliationAction,
    RecoveryAuditEvent, RecoveryContext, RecoveryError, RecoveryExitChecklist, RecoveryRequest,
    WalEntry, AOS_RECOVERY_CONTRACT_VERSION,
};
use tempfile::tempdir;

fn write_wal_entries(path: &Path, payloads: &[&[u8]]) {
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(path)
        .expect("criar arquivo WAL");
    for payload in payloads {
        let entry = WalEntry::new(payload.to_vec());
        entry.serialize(&mut file).expect("serializar entrada WAL");
    }
    file.sync_all().expect("sincronizar arquivo WAL");
}

/// `AOS-I12`, `AOS-T10`, `AOS-FX-039` (`REC-G0-03`):
/// - `NON_IDEMPOTENT` após crash pós-`DISPATCHED` **nunca** é reexecutado automaticamente;
///   vai obrigatoriamente para `UNCONFIRMED` + `MARK_UNCONFIRMED_AND_ESCALATE` com sonda externa.
/// - `IDEMPOTENT_WITH_KEY` só pode ser retentado preservando exatamente a mesma `idempotency_key`.
/// - `READ_ONLY_QUERY` pode ser reexecutado com segurança.
#[test]
fn never_replays_non_idempotent_effect_after_crash() {
    let dir = tempdir().expect("diretório temporário");
    let wal_path = dir.path().join("wal.0");
    write_wal_entries(&wal_path, &[b"intent-dispatched-01"]);

    // Validação do DispatchRequest: IDEMPOTENT_WITH_KEY sem chave deve falhar fechado.
    let invalid_dispatch = DispatchRequest {
        contract_version: AOS_RECOVERY_CONTRACT_VERSION.to_string(),
        effect_id: "eff-idemp-sem-chave".to_string(),
        idempotency_mode: IdempotencyMode::IdempotentWithKey,
        idempotency_key: None,
        payload_digest: compute_ledger_head_digest(&[b"x".to_vec()]),
        critical: true,
    };
    assert!(matches!(
        invalid_dispatch.validate(),
        Err(RecoveryError::MissingIdempotencyKey { .. })
    ));

    let non_idempotent = EffectIntentRecord {
        contract_version: AOS_RECOVERY_CONTRACT_VERSION.to_string(),
        effect_id: "eff-pix-transfer-001".to_string(),
        idempotency_mode: IdempotencyMode::NonIdempotent,
        idempotency_key: None,
        status: EffectStatus::Dispatched,
        critical: true,
        dispatched_at_seq: Some(1),
    };
    let idempotent_with_key = EffectIntentRecord {
        contract_version: AOS_RECOVERY_CONTRACT_VERSION.to_string(),
        effect_id: "eff-webhook-002".to_string(),
        idempotency_mode: IdempotencyMode::IdempotentWithKey,
        idempotency_key: Some("idem-key-002".to_string()),
        status: EffectStatus::Dispatched,
        critical: false,
        dispatched_at_seq: Some(2),
    };
    let read_only = EffectIntentRecord {
        contract_version: AOS_RECOVERY_CONTRACT_VERSION.to_string(),
        effect_id: "eff-balance-query-003".to_string(),
        idempotency_mode: IdempotencyMode::ReadOnlyQuery,
        idempotency_key: None,
        status: EffectStatus::Dispatched,
        critical: false,
        dispatched_at_seq: Some(3),
    };

    // Guardas diretos de reexecução automática pós-crash.
    assert!(!can_auto_replay_after_crash(&non_idempotent, None));
    assert!(!can_auto_replay_after_crash(
        &non_idempotent,
        Some("qualquer-chave")
    ));
    assert!(can_auto_replay_after_crash(
        &idempotent_with_key,
        Some("idem-key-002")
    ));
    assert!(!can_auto_replay_after_crash(
        &idempotent_with_key,
        Some("chave-diferente")
    ));
    assert!(!can_auto_replay_after_crash(&idempotent_with_key, None));
    assert!(can_auto_replay_after_crash(&read_only, None));

    let outcome = recover_with_context(
        &wal_path,
        RecoveryContext {
            boot_id: "boot-fx-039".to_string(),
            expected_anchor_digest: None,
            pending_effects: vec![non_idempotent, idempotent_with_key, read_only],
            kill_switch_active: false,
            signing_key_seed: Some([0x39; 32]),
        },
    )
    .expect("recuperação com reconciliação deve suceder");

    let report = &outcome.report;
    assert_eq!(report.contract_version, AOS_RECOVERY_CONTRACT_VERSION);
    assert_eq!(report.boot_id, "boot-fx-039");
    assert_eq!(report.signature.len(), 128);
    assert_eq!(report.reconciliations.len(), 3);

    // 1. NON_IDEMPOTENT -> UNCONFIRMED + escalonamento/sonda externa obrigatória.
    let rec_non_idemp = &report.reconciliations[0];
    assert_eq!(rec_non_idemp.effect_id, "eff-pix-transfer-001");
    assert_eq!(rec_non_idemp.reconciled_status, EffectStatus::Unconfirmed);
    assert_eq!(
        rec_non_idemp.action,
        ReconciliationAction::MarkUnconfirmedAndEscalate
    );
    assert!(rec_non_idemp.requires_external_probe);
    assert_eq!(
        rec_non_idemp.contract_version,
        AOS_RECOVERY_CONTRACT_VERSION
    );
    assert_eq!(rec_non_idemp.signature.len(), 128);

    // 2. IDEMPOTENT_WITH_KEY -> retentativa apenas com a mesma idempotency_key preservada.
    let rec_idemp = &report.reconciliations[1];
    assert_eq!(rec_idemp.effect_id, "eff-webhook-002");
    assert_eq!(
        rec_idemp.action,
        ReconciliationAction::RetryWithPreservedKey
    );
    assert_eq!(rec_idemp.idempotency_key.as_deref(), Some("idem-key-002"));
    assert!(!rec_idemp.requires_external_probe);

    // 3. READ_ONLY_QUERY -> reexecução somente leitura segura.
    let rec_ro = &report.reconciliations[2];
    assert_eq!(rec_ro.effect_id, "eff-balance-query-003");
    assert_eq!(rec_ro.action, ReconciliationAction::SafeReexecuteReadOnly);
    assert!(!rec_ro.requires_external_probe);

    // Como existe 1 efeito crítico não classificado (NON_IDEMPOTENT), o OS permanece em RECOVERY.
    assert_eq!(report.exit_checklist.unclassified_critical_effects, 1);
    assert_eq!(report.resulting_state, OsSystemState::Recovery);
}

/// `AOS-T09`, `AOS-T20`, `AOS-FX-029`, `AOS-FX-030` (`REC-G0-04`):
/// - `UnexpectedEof` no último frame parcial emite obrigatoriamente `WalTailTruncated` no
///   `RecoveryReport`, marca efeitos em aberto como `UNCONFIRMED` e nunca trunca silenciosamente.
/// - Quebra de integridade/hash chain ou divergência de âncora monotônica/TPM transita
///   fail-closed para `CONTAINMENT` ou `HALTED` (nunca `OPERATIONAL`).
#[test]
fn emits_audit_event_on_wal_tail_truncation_and_halts_on_chain_tamper() {
    let dir = tempdir().expect("diretório temporário");

    // Parte 1 (AOS-FX-029 / AOS-T09): UnexpectedEof na cauda do WAL emite WalTailTruncated.
    let tail_wal = dir.path().join("wal.tail");
    write_wal_entries(&tail_wal, &[b"frame-0", b"frame-1"]);
    let valid_len = std::fs::metadata(&tail_wal).expect("metadata").len();

    {
        let mut f = OpenOptions::new()
            .append(true)
            .open(&tail_wal)
            .expect("abrir para append parcial");
        // Simula crash gravando cabeçalho parcial de 5 bytes.
        f.write_all(&[0x10, 0x00, 0x00, 0x00, 0xAA])
            .expect("escrever cauda parcial");
        f.sync_all().expect("sync cauda parcial");
    }

    let open_effect = EffectIntentRecord {
        contract_version: AOS_RECOVERY_CONTRACT_VERSION.to_string(),
        effect_id: "eff-open-before-crash".to_string(),
        idempotency_mode: IdempotencyMode::NonIdempotent,
        idempotency_key: None,
        status: EffectStatus::Dispatched,
        critical: true,
        dispatched_at_seq: Some(2),
    };

    let tail_outcome = recover_with_context(
        &tail_wal,
        RecoveryContext {
            boot_id: "boot-fx-029".to_string(),
            expected_anchor_digest: None,
            pending_effects: vec![open_effect],
            kill_switch_active: false,
            signing_key_seed: Some([0x29; 32]),
        },
    )
    .expect("recuperação de cauda parcial deve retornar WalRecoveryOutcome");

    assert_eq!(
        tail_outcome.payloads,
        vec![b"frame-0".to_vec(), b"frame-1".to_vec()]
    );
    assert_eq!(
        std::fs::metadata(&tail_wal)
            .expect("metadata pós-truncate")
            .len(),
        valid_len
    );
    assert_eq!(tail_outcome.report.resulting_state, OsSystemState::Recovery);
    assert!(
        tail_outcome.report.audit_events.iter().any(|ev| matches!(
            ev,
            RecoveryAuditEvent::WalTailTruncated {
                valid_offset,
                discarded_bytes: 5,
                marked_unconfirmed_effects,
                ..
            } if *valid_offset == valid_len
                && marked_unconfirmed_effects == &vec!["eff-open-before-crash".to_string()]
        )),
        "deve emitir evento auditável WalTailTruncated com efeito aberto marcado como UNCONFIRMED"
    );

    // Parte 2 (AOS-T09 / adulteração de cadeia): corrupção de checksum/cadeia -> HALTED sem truncar.
    let tamper_wal = dir.path().join("wal.tamper");
    write_wal_entries(&tamper_wal, &[b"block-0", b"block-1", b"block-2"]);
    let mut raw = std::fs::read(&tamper_wal).expect("ler WAL");
    let tamper_len = raw.len() as u64;
    let first_len = u32::from_le_bytes(raw[0..4].try_into().unwrap()) as usize;
    let second_payload_offset = 4 + 4 + first_len + 4 + 4;
    raw[second_payload_offset] ^= 0xFF;
    std::fs::write(&tamper_wal, &raw).expect("gravar WAL adulterado");

    let tamper_outcome = recover_with_context(
        &tamper_wal,
        RecoveryContext {
            boot_id: "boot-tamper".to_string(),
            expected_anchor_digest: None,
            pending_effects: Vec::new(),
            kill_switch_active: false,
            signing_key_seed: Some([0x30; 32]),
        },
    )
    .expect("recuperação deve produzir RecoveryReport fail-closed em adulteração");

    assert_eq!(
        std::fs::metadata(&tamper_wal)
            .expect("metadata WAL adulterado")
            .len(),
        tamper_len,
        "arquivo adulterado nunca deve ser truncado"
    );
    assert_eq!(tamper_outcome.report.resulting_state, OsSystemState::Halted);
    assert!(
        !tamper_outcome
            .report
            .exit_checklist
            .ledger_integrity_verified
    );
    assert!(
        tamper_outcome.report.audit_events.iter().any(|ev| matches!(
            ev,
            RecoveryAuditEvent::HashChainBroken {
                at_sequence: 1,
                target_state: OsSystemState::Halted,
                ..
            }
        )),
        "deve emitir HashChainBroken com destino HALTED"
    );

    // Parte 3 (AOS-T20 / AOS-FX-030): divergência contra âncora monotônica/TPM -> CONTAINMENT.
    let rollback_wal = dir.path().join("wal.rollback");
    write_wal_entries(&rollback_wal, &[b"older-head"]);
    let expected_tpm_anchor =
        compute_ledger_head_digest(&[b"older-head".to_vec(), b"newer-committed".to_vec()]);

    let rollback_outcome = recover_with_context(
        &rollback_wal,
        RecoveryContext {
            boot_id: "boot-fx-030".to_string(),
            expected_anchor_digest: Some(expected_tpm_anchor.clone()),
            pending_effects: Vec::new(),
            kill_switch_active: false,
            signing_key_seed: Some([0x31; 32]),
        },
    )
    .expect("recuperação deve produzir RecoveryReport fail-closed em rollback");

    assert_eq!(
        rollback_outcome.report.resulting_state,
        OsSystemState::Containment
    );
    assert_ne!(
        rollback_outcome.report.resulting_state,
        OsSystemState::Operational
    );
    assert!(
        !rollback_outcome
            .report
            .exit_checklist
            .monotonic_anchor_valid
    );
    assert!(
        rollback_outcome
            .report
            .audit_events
            .iter()
            .any(|ev| matches!(
                ev,
                RecoveryAuditEvent::MonotonicAnchorDiverged {
                    expected_anchor_digest,
                    target_state: OsSystemState::Containment,
                    ..
                } if expected_anchor_digest == &expected_tpm_anchor
            )),
        "deve emitir MonotonicAnchorDiverged com destino CONTAINMENT"
    );
}

/// `§13.2`, `REC-G0-02`, `AOS-FX-028`:
/// - Proíbe explicitamente `BOOT_BLOCKED -> OPERATIONAL`, `CONTAINMENT -> OPERATIONAL`
///   (sem passar por `RECOVERY`) e `DEGRADED -> OPERATIONAL` sem evidência.
/// - Exige checklist explícito completo na saída `RECOVERY -> OPERATIONAL`.
#[test]
fn forbids_containment_to_operational_without_recovery() {
    let head = compute_ledger_head_digest(&[b"genesis-ok".to_vec()]);
    let seed = Some([0x28; 32]);

    // 1. CONTAINMENT -> OPERATIONAL direto é proibido.
    let err_containment = OsSystemState::Containment
        .transition(
            OsSystemState::Operational,
            "boot-fx-028",
            &head,
            &head,
            Some(head.clone()),
            Some(RecoveryExitChecklist {
                ledger_integrity_verified: true,
                unclassified_critical_effects: 0,
                monotonic_anchor_valid: true,
                kill_switch_inactive: true,
            }),
            seed,
        )
        .expect_err("CONTAINMENT -> OPERATIONAL direto deve ser proibido");
    assert!(matches!(
        err_containment,
        RecoveryError::ForbiddenTransition {
            from: OsSystemState::Containment,
            to: OsSystemState::Operational,
            ..
        }
    ));

    // 2. BOOT_BLOCKED -> OPERATIONAL direto é proibido.
    let err_boot = OsSystemState::BootBlocked
        .transition(
            OsSystemState::Operational,
            "boot-fx-028",
            &head,
            &head,
            None,
            None,
            seed,
        )
        .expect_err("BOOT_BLOCKED -> OPERATIONAL direto deve ser proibido");
    assert!(matches!(
        err_boot,
        RecoveryError::ForbiddenTransition {
            from: OsSystemState::BootBlocked,
            to: OsSystemState::Operational,
            ..
        }
    ));

    // 3. DEGRADED -> OPERATIONAL sem evidência é proibido; com evidência é permitido.
    let err_degraded = OsSystemState::Degraded
        .transition(
            OsSystemState::Operational,
            "boot-fx-028",
            &head,
            &head,
            None,
            None,
            seed,
        )
        .expect_err("DEGRADED -> OPERATIONAL sem evidência deve ser proibido");
    assert!(matches!(
        err_degraded,
        RecoveryError::MissingTransitionEvidence {
            from: OsSystemState::Degraded,
            to: OsSystemState::Operational,
        }
    ));

    let degraded_receipt = OsSystemState::Degraded
        .transition(
            OsSystemState::Operational,
            "boot-fx-028",
            &head,
            &head,
            Some(head.clone()),
            None,
            seed,
        )
        .expect("DEGRADED -> OPERATIONAL com evidence_digest deve suceder");
    assert_eq!(
        degraded_receipt.contract_version,
        AOS_RECOVERY_CONTRACT_VERSION
    );
    assert_eq!(degraded_receipt.signature.len(), 128);

    // 4. Caminho válido CONTAINMENT -> RECOVERY, seguido de validação do checklist de saída.
    let to_recovery = OsSystemState::Containment
        .transition(
            OsSystemState::Recovery,
            "boot-fx-028",
            &head,
            &head,
            None,
            None,
            seed,
        )
        .expect("CONTAINMENT -> RECOVERY deve ser permitido");
    assert_eq!(to_recovery.to_state, OsSystemState::Recovery);

    // Cada um dos 4 itens do checklist de saída bloqueia RECOVERY -> OPERATIONAL se violado.
    let invalid_checklists = [
        RecoveryExitChecklist {
            ledger_integrity_verified: false,
            unclassified_critical_effects: 0,
            monotonic_anchor_valid: true,
            kill_switch_inactive: true,
        },
        RecoveryExitChecklist {
            ledger_integrity_verified: true,
            unclassified_critical_effects: 1,
            monotonic_anchor_valid: true,
            kill_switch_inactive: true,
        },
        RecoveryExitChecklist {
            ledger_integrity_verified: true,
            unclassified_critical_effects: 0,
            monotonic_anchor_valid: false,
            kill_switch_inactive: true,
        },
        RecoveryExitChecklist {
            ledger_integrity_verified: true,
            unclassified_critical_effects: 0,
            monotonic_anchor_valid: true,
            kill_switch_inactive: false,
        },
    ];
    for checklist in invalid_checklists {
        let err = OsSystemState::Recovery
            .transition(
                OsSystemState::Operational,
                "boot-fx-028",
                &head,
                &head,
                None,
                Some(checklist),
                seed,
            )
            .expect_err("checklist incompleto deve bloquear RECOVERY -> OPERATIONAL");
        assert!(matches!(err, RecoveryError::ExitChecklistFailed { .. }));
    }

    // Com todos os 4 itens do checklist satisfeitos, RECOVERY -> OPERATIONAL emite recibo assinado.
    let valid_checklist = RecoveryExitChecklist {
        ledger_integrity_verified: true,
        unclassified_critical_effects: 0,
        monotonic_anchor_valid: true,
        kill_switch_inactive: true,
    };
    let to_operational = OsSystemState::Recovery
        .transition(
            OsSystemState::Operational,
            "boot-fx-028",
            &head,
            &head,
            Some(head.clone()),
            Some(valid_checklist),
            seed,
        )
        .expect("RECOVERY -> OPERATIONAL com checklist completo deve suceder");
    assert_eq!(
        to_operational.contract_version,
        AOS_RECOVERY_CONTRACT_VERSION
    );
    assert_eq!(to_operational.from_state, OsSystemState::Recovery);
    assert_eq!(to_operational.to_state, OsSystemState::Operational);
    assert_eq!(to_operational.signature.len(), 128);
}

/// `REC-G0-01`: valida que `docs/contracts/AOS-RECOVERY-001.schema.json` define formalmente
/// todos os payloads exigidos (`RecoveryRequest`, `ReconciliationEntry`, `RecoveryReport`,
/// `SystemTransitionReceipt`) na versão `0.1.0-rc1` e preserva paridade de serialização JSON.
#[test]
fn schema_contract_file_defines_all_rec_g0_payloads() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let schema_path = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("raiz do repositório")
        .join("docs/contracts/AOS-RECOVERY-001.schema.json");
    let raw = std::fs::read_to_string(&schema_path)
        .expect("ler docs/contracts/AOS-RECOVERY-001.schema.json");
    let schema: serde_json::Value =
        serde_json::from_str(&raw).expect("AOS-RECOVERY-001.schema.json deve ser JSON válido");

    let defs = schema
        .get("$defs")
        .and_then(serde_json::Value::as_object)
        .expect("$defs presente no schema");

    assert_eq!(
        defs.get("ContractVersion")
            .and_then(|v| v.get("const"))
            .and_then(serde_json::Value::as_str),
        Some(AOS_RECOVERY_CONTRACT_VERSION)
    );

    for required_def in [
        "RecoveryRequest",
        "ReconciliationEntry",
        "RecoveryReport",
        "SystemTransitionReceipt",
        "DispatchRequest",
        "EffectIntentRecord",
        "IdempotencyMode",
        "OsSystemState",
        "RecoveryExitChecklist",
        "RecoveryAuditEvent",
    ] {
        assert!(
            defs.contains_key(required_def),
            "definição obrigatória ausente no schema: {required_def}"
        );
    }

    // Valida serialização JSON de RecoveryRequest com campos obrigatórios de REC-G0-01.
    let head = compute_ledger_head_digest(&[]);
    let req = RecoveryRequest::new_signed(
        "boot-schema-check",
        &head,
        &head,
        OsSystemState::BootBlocked,
        0,
        Some([0x11; 32]),
    );
    let req_json = serde_json::to_value(&req).expect("serializar RecoveryRequest");
    for field in [
        "contract_version",
        "boot_id",
        "ledger_head_digest",
        "expected_anchor_digest",
        "signature",
    ] {
        assert!(
            req_json.get(field).is_some(),
            "campo obrigatório '{field}' ausente em RecoveryRequest"
        );
    }
}
