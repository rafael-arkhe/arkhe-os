//! Suíte de conformidade normativa `USF-SEC-HARDENING-BASELINE-v0.1` (`SEC-T-001`..`SEC-T-012`).
//!
//! Valida *fail-closed* os três controles obrigatórios (`SEC-BOOT-001`, `SEC-FW-001`,
//! `SEC-BOOT-002`), anti-auto-atestação (`USF-SEC-I02`), expiração (`USF-SEC-I03`),
//! divergência de perfil/dispositivo (`USF-SEC-I09`), exceções formais (`USF-SEC-I06`),
//! bloqueio de aprovação direta via `P7` (`SettingsIntent`), canonicalização estrita
//! `USF-CANON-01`/`USF-SCHEMA-01` e integração `ExecutionBroker` + `FhsMountPolicy`.

use arkhe_usf::canonical::{parse_closed_json, sha256_digest};
use arkhe_usf::contracts::{
    AttestorRole, BootMountMode, EventEnvelope, ExecutionScope, FirmwarePasswordEvidence,
    LifecycleRecord, LuksDiskEncryptionEvidence, NetworkEgress, ResourceBudget,
    SecureBootKernelEvidence, SecurityBaselineProfile, SecurityControlAttestation,
    SecurityControlEvidence, SecurityControlId, SecurityControlState, SecurityException, TrustZone,
    UsfError, SCHEMA_EVENT_V1, SCHEMA_SEC_ATTESTATION_V1, SCHEMA_SEC_BASELINE_PROFILE_V1,
    SCHEMA_SEC_EXCEPTION_V1,
};
use arkhe_usf::governance::{
    ExecutionBroker, PolicyEngine, PolicyRequest, PolicyRule, SettingsIntent,
};
use arkhe_usf::labs::Lab01SystemControl;

const DEVICE_ID: &str = "arkhe-host-prod-01";
const SUBJECT_ID: &str = "usf.host.node-01";
const NOW_UTC: &str = "2026-12-27T12:00:00Z";
const OBSERVED_UTC: &str = "2026-12-27T11:00:00Z";
const EXPIRES_UTC: &str = "2026-12-28T12:00:00Z";

fn sample_digest(tag: &[u8]) -> String {
    sha256_digest(tag)
}

fn standard_profile() -> SecurityBaselineProfile {
    SecurityBaselineProfile::standard("usf-sec-hardening-baseline-v0.1", DEVICE_ID)
        .expect("perfil padrão deve ser válido")
}

fn valid_boot001_attestation(profile: &SecurityBaselineProfile) -> SecurityControlAttestation {
    SecurityControlAttestation {
        schema_version: SCHEMA_SEC_ATTESTATION_V1.to_string(),
        control_id: SecurityControlId::SecBoot001,
        state: SecurityControlState::Verified,
        subject_id: SUBJECT_ID.to_string(),
        attestor_id: "z0.host-attester.01".to_string(),
        attestor_role: AttestorRole::HostAttesterZ0,
        challenge_nonce: "nonce-boot001-0123456789abcdef".to_string(),
        device_id: profile.device_id.clone(),
        measurement_digest: sample_digest(b"luks2-var-measurement"),
        baseline_profile_digest: profile.profile_digest.clone(),
        observed_at_utc: OBSERVED_UTC.to_string(),
        expires_at_utc: EXPIRES_UTC.to_string(),
        evidence: SecurityControlEvidence::LuksDiskEncryption(LuksDiskEncryptionEvidence {
            luks2_header_present: true,
            dm_crypt_active: true,
            inspected_in_z0: true,
            persistent_volume_path: "/dev/mapper/arkhe_var_crypt".to_string(),
            luks2_header_digest: Some(sample_digest(b"luks2-header-v2")),
        }),
        attestation_digest: String::new(),
    }
    .seal()
    .expect("atestação SEC-BOOT-001 válida")
}

fn valid_fw001_attestation(profile: &SecurityBaselineProfile) -> SecurityControlAttestation {
    SecurityControlAttestation {
        schema_version: SCHEMA_SEC_ATTESTATION_V1.to_string(),
        control_id: SecurityControlId::SecFw001,
        state: SecurityControlState::Verified,
        subject_id: SUBJECT_ID.to_string(),
        attestor_id: "oob.bmc-inspector.01".to_string(),
        attestor_role: AttestorRole::OutOfBandInspector,
        challenge_nonce: "nonce-fw001-0123456789abcdef".to_string(),
        device_id: profile.device_id.clone(),
        measurement_digest: sample_digest(b"bmc-uefi-password-proof"),
        baseline_profile_digest: profile.profile_digest.clone(),
        observed_at_utc: OBSERVED_UTC.to_string(),
        expires_at_utc: EXPIRES_UTC.to_string(),
        evidence: SecurityControlEvidence::FirmwarePassword(FirmwarePasswordEvidence {
            firmware_password_set: true,
            authenticated_proof_present: true,
            runtime_os_only: false,
            proof_source: Some("oem.redfish-bmc-signed-tool.v2".to_string()),
            proof_digest: Some(sample_digest(b"signed-bmc-firmware-password-receipt")),
        }),
        attestation_digest: String::new(),
    }
    .seal()
    .expect("atestação SEC-FW-001 válida")
}

fn valid_boot002_attestation(profile: &SecurityBaselineProfile) -> SecurityControlAttestation {
    SecurityControlAttestation {
        schema_version: SCHEMA_SEC_ATTESTATION_V1.to_string(),
        control_id: SecurityControlId::SecBoot002,
        state: SecurityControlState::Verified,
        subject_id: SUBJECT_ID.to_string(),
        attestor_id: "tpm2.quote-attester.01".to_string(),
        attestor_role: AttestorRole::HardwareTpmQuote,
        challenge_nonce: "nonce-boot002-0123456789abcdef".to_string(),
        device_id: profile.device_id.clone(),
        measurement_digest: sample_digest(b"tpm2-pcr7-secureboot-kernel"),
        baseline_profile_digest: profile.profile_digest.clone(),
        observed_at_utc: OBSERVED_UTC.to_string(),
        expires_at_utc: EXPIRES_UTC.to_string(),
        evidence: SecurityControlEvidence::SecureBootKernel(SecureBootKernelEvidence {
            secure_boot_enabled: true,
            kernel_signature_verified: true,
            boot_mount_mode: BootMountMode::RoDigestVerified,
            boot_kernel_path: "/boot/vmlinuz-arkhe-signed".to_string(),
            boot_kernel_digest: sample_digest(b"vmlinuz-arkhe-signed-image"),
        }),
        attestation_digest: String::new(),
    }
    .seal()
    .expect("atestação SEC-BOOT-002 válida")
}

fn valid_all_attestations(profile: &SecurityBaselineProfile) -> Vec<SecurityControlAttestation> {
    vec![
        valid_boot001_attestation(profile),
        valid_fw001_attestation(profile),
        valid_boot002_attestation(profile),
    ]
}

// ============================================================================
// SEC-T-001: BaselinePass == true com 3 controles Verified não expirados
// para o mesmo device_id e baseline_profile_digest
// ============================================================================
#[test]
fn sec_t_001_baseline_pass_with_three_verified_controls() {
    let pe = PolicyEngine::new();
    let profile = standard_profile();
    let attestations = valid_all_attestations(&profile);

    let verdict = pe
        .evaluate_security_baseline(&profile, &attestations, &[], Some("broker-sec-01"), NOW_UTC)
        .expect("avaliação do baseline deve suceder");

    assert!(verdict.baseline_pass);
    assert!(verdict.error_code.is_none());
    assert!(verdict.reason.is_none());
    for ctrl in SecurityControlId::ALL {
        let cv = verdict
            .controls
            .get(&ctrl)
            .expect("veredito individual presente");
        assert!(cv.passed);
        assert_eq!(cv.effective_state, SecurityControlState::Verified);
    }

    // Validação adicional SEC-BOOT-001: flag booleana declarativa isolada sem inspeção Z0
    // não promove para Verified.
    let mut declarative_boot001 = valid_boot001_attestation(&profile);
    declarative_boot001.evidence =
        SecurityControlEvidence::LuksDiskEncryption(LuksDiskEncryptionEvidence {
            luks2_header_present: true,
            dm_crypt_active: true,
            inspected_in_z0: false,
            persistent_volume_path: "/var".to_string(),
            luks2_header_digest: None,
        });
    let declarative_boot001 = declarative_boot001.seal().unwrap();
    let degraded = pe
        .evaluate_security_baseline(
            &profile,
            &[
                declarative_boot001,
                valid_fw001_attestation(&profile),
                valid_boot002_attestation(&profile),
            ],
            &[],
            None,
            NOW_UTC,
        )
        .unwrap();
    assert!(!degraded.baseline_pass);
    assert_ne!(
        degraded.controls[&SecurityControlId::SecBoot001].effective_state,
        SecurityControlState::Verified
    );
}

// ============================================================================
// SEC-T-002: Reprovação fail-closed se qualquer controle estiver em
// Unknown, EnabledUnverified, Disabled, Violated, NotSupported ou NotVerified
// ============================================================================
#[test]
fn sec_t_002_fail_closed_for_any_non_verified_control_state() {
    let pe = PolicyEngine::new();
    let profile = standard_profile();

    let failing_states = [
        SecurityControlState::Unknown,
        SecurityControlState::EnabledUnverified,
        SecurityControlState::Disabled,
        SecurityControlState::Violated,
        SecurityControlState::NotSupported,
        SecurityControlState::NotVerified,
    ];

    for bad_state in failing_states {
        let mut att_boot001 = valid_boot001_attestation(&profile);
        att_boot001.state = bad_state;
        let att_boot001 = att_boot001.seal().unwrap();

        let verdict = pe
            .evaluate_security_baseline(
                &profile,
                &[
                    att_boot001,
                    valid_fw001_attestation(&profile),
                    valid_boot002_attestation(&profile),
                ],
                &[],
                None,
                NOW_UTC,
            )
            .expect("avaliação deve retornar veredito determinístico reprovado");

        assert!(
            !verdict.baseline_pass,
            "estado {bad_state:?} deve reprovar baseline_pass fail-closed"
        );
        assert!(
            !verdict.controls[&SecurityControlId::SecBoot001].passed,
            "controle em {bad_state:?} não pode passar"
        );
        assert_eq!(
            verdict.controls[&SecurityControlId::SecBoot001].effective_state,
            bad_state
        );
        assert!(verdict.error_code.is_some());
    }
}

// ============================================================================
// SEC-T-003: Bloqueio fail-closed de auto-atestação quando attestor_id == subject_id
// ============================================================================
#[test]
fn sec_t_003_reject_self_attestation_when_attestor_equals_subject() {
    let pe = PolicyEngine::new();
    let profile = standard_profile();

    let mut self_att = valid_boot001_attestation(&profile);
    self_att.attestor_id = self_att.subject_id.clone();
    let self_att = self_att.seal().unwrap();

    let res = pe.evaluate_security_baseline(
        &profile,
        &[
            self_att,
            valid_fw001_attestation(&profile),
            valid_boot002_attestation(&profile),
        ],
        &[],
        None,
        NOW_UTC,
    );

    assert!(matches!(res, Err(UsfError::PolicyDenied { .. })));
}

// ============================================================================
// SEC-T-004: Bloqueio fail-closed de auto-atestação quando attestor_id == broker_id
// ============================================================================
#[test]
fn sec_t_004_reject_self_attestation_when_attestor_equals_broker() {
    let pe = PolicyEngine::new();
    let profile = standard_profile();
    let broker_id = "usf.execution-broker.01";

    let mut broker_att = valid_boot002_attestation(&profile);
    broker_att.attestor_id = broker_id.to_string();
    let broker_att = broker_att.seal().unwrap();

    let res = pe.evaluate_security_baseline(
        &profile,
        &[
            valid_boot001_attestation(&profile),
            valid_fw001_attestation(&profile),
            broker_att,
        ],
        &[],
        Some(broker_id),
        NOW_UTC,
    );

    assert!(matches!(res, Err(UsfError::PolicyDenied { .. })));
}

// ============================================================================
// SEC-T-005: SEC-FW-001 sem prova autenticada resulta em NotSupported/NotVerified
// e reprova (nunca Verified)
// ============================================================================
#[test]
fn sec_t_005_fw001_without_authenticated_proof_never_verified() {
    let pe = PolicyEngine::new();
    let profile = standard_profile();

    // Caso 5a: SO em runtime sem ferramenta OEM/BMC assinada -> NotSupported
    let mut fw_runtime_only = valid_fw001_attestation(&profile);
    fw_runtime_only.state = SecurityControlState::Verified; // tentativa de promoção indevida
    fw_runtime_only.evidence =
        SecurityControlEvidence::FirmwarePassword(FirmwarePasswordEvidence {
            firmware_password_set: true,
            authenticated_proof_present: false,
            runtime_os_only: true,
            proof_source: None,
            proof_digest: None,
        });
    let fw_runtime_only = fw_runtime_only.seal().unwrap();

    let v1 = pe
        .evaluate_security_baseline(
            &profile,
            &[
                valid_boot001_attestation(&profile),
                fw_runtime_only,
                valid_boot002_attestation(&profile),
            ],
            &[],
            None,
            NOW_UTC,
        )
        .unwrap();
    assert!(!v1.baseline_pass);
    assert_eq!(
        v1.controls[&SecurityControlId::SecFw001].effective_state,
        SecurityControlState::NotSupported
    );
    assert!(!v1.controls[&SecurityControlId::SecFw001].passed);

    // Caso 5b: fora do runtime mas sem prova autenticada/digest -> NotVerified
    let mut fw_unverified = valid_fw001_attestation(&profile);
    fw_unverified.state = SecurityControlState::Verified;
    fw_unverified.evidence = SecurityControlEvidence::FirmwarePassword(FirmwarePasswordEvidence {
        firmware_password_set: true,
        authenticated_proof_present: false,
        runtime_os_only: false,
        proof_source: Some("manual-checklist".to_string()),
        proof_digest: None,
    });
    let fw_unverified = fw_unverified.seal().unwrap();

    let v2 = pe
        .evaluate_security_baseline(
            &profile,
            &[
                valid_boot001_attestation(&profile),
                fw_unverified,
                valid_boot002_attestation(&profile),
            ],
            &[],
            None,
            NOW_UTC,
        )
        .unwrap();
    assert!(!v2.baseline_pass);
    assert_eq!(
        v2.controls[&SecurityControlId::SecFw001].effective_state,
        SecurityControlState::NotVerified
    );
    assert!(!v2.controls[&SecurityControlId::SecFw001].passed);
}

// ============================================================================
// SEC-T-006: SEC-BOOT-002 com secure_boot_enabled == true e
// kernel_signature_verified == false resulta em EnabledUnverified/Violated e reprova
// ============================================================================
#[test]
fn sec_t_006_boot002_secure_boot_without_kernel_signature_fails() {
    let pe = PolicyEngine::new();
    let profile = standard_profile();

    let mut boot002_unverified = valid_boot002_attestation(&profile);
    boot002_unverified.state = SecurityControlState::Verified; // tentativa de promoção indevida
    boot002_unverified.evidence =
        SecurityControlEvidence::SecureBootKernel(SecureBootKernelEvidence {
            secure_boot_enabled: true,
            kernel_signature_verified: false,
            boot_mount_mode: BootMountMode::RoDigestVerified,
            boot_kernel_path: "/boot/vmlinuz-arkhe-unsigned".to_string(),
            boot_kernel_digest: sample_digest(b"vmlinuz-unsigned"),
        });
    let boot002_unverified = boot002_unverified.seal().unwrap();

    let verdict = pe
        .evaluate_security_baseline(
            &profile,
            &[
                valid_boot001_attestation(&profile),
                valid_fw001_attestation(&profile),
                boot002_unverified,
            ],
            &[],
            None,
            NOW_UTC,
        )
        .unwrap();

    assert!(!verdict.baseline_pass);
    let ctrl = &verdict.controls[&SecurityControlId::SecBoot002];
    assert!(!ctrl.passed);
    assert!(matches!(
        ctrl.effective_state,
        SecurityControlState::EnabledUnverified | SecurityControlState::Violated
    ));
    assert_ne!(ctrl.effective_state, SecurityControlState::Verified);
}

// ============================================================================
// SEC-T-007: Evidência expirada (expires_at_utc <= now_utc) decai para NotVerified
// e reprova
// ============================================================================
#[test]
fn sec_t_007_expired_attestation_decays_to_not_verified_and_fails() {
    let pe = PolicyEngine::new();
    let profile = standard_profile();

    let mut expired_boot001 = valid_boot001_attestation(&profile);
    expired_boot001.observed_at_utc = "2026-12-26T10:00:00Z".to_string();
    expired_boot001.expires_at_utc = NOW_UTC.to_string(); // exatamente expires_at_utc == now_utc
    let expired_boot001 = expired_boot001.seal().unwrap();

    let verdict = pe
        .evaluate_security_baseline(
            &profile,
            &[
                expired_boot001,
                valid_fw001_attestation(&profile),
                valid_boot002_attestation(&profile),
            ],
            &[],
            None,
            NOW_UTC,
        )
        .unwrap();

    assert!(!verdict.baseline_pass);
    let ctrl = &verdict.controls[&SecurityControlId::SecBoot001];
    assert!(!ctrl.passed);
    assert_eq!(ctrl.effective_state, SecurityControlState::NotVerified);
    assert_eq!(
        ctrl.error_code.as_deref(),
        Some("USF_SEC_ATTESTATION_EXPIRED")
    );
}

// ============================================================================
// SEC-T-008: Divergência em attestation.baseline_profile_digest (e device_id)
// reprova fail-closed
// ============================================================================
#[test]
fn sec_t_008_profile_digest_or_device_mismatch_fails_closed() {
    let pe = PolicyEngine::new();
    let profile = standard_profile();

    // 8a. Divergência de baseline_profile_digest
    let mut wrong_profile_att = valid_boot002_attestation(&profile);
    wrong_profile_att.baseline_profile_digest = sample_digest(b"other-baseline-profile");
    let wrong_profile_att = wrong_profile_att.seal().unwrap();

    let v_profile = pe
        .evaluate_security_baseline(
            &profile,
            &[
                valid_boot001_attestation(&profile),
                valid_fw001_attestation(&profile),
                wrong_profile_att,
            ],
            &[],
            None,
            NOW_UTC,
        )
        .unwrap();
    assert!(!v_profile.baseline_pass);
    assert_eq!(
        v_profile.controls[&SecurityControlId::SecBoot002].effective_state,
        SecurityControlState::Violated
    );
    assert_eq!(
        v_profile.controls[&SecurityControlId::SecBoot002]
            .error_code
            .as_deref(),
        Some("USF_SEC_PROFILE_DIGEST_MISMATCH")
    );

    // 8b. Divergência de device_id
    let mut wrong_device_att = valid_boot001_attestation(&profile);
    wrong_device_att.device_id = "arkhe-host-rogue-99".to_string();
    let wrong_device_att = wrong_device_att.seal().unwrap();

    let v_device = pe
        .evaluate_security_baseline(
            &profile,
            &[
                wrong_device_att,
                valid_fw001_attestation(&profile),
                valid_boot002_attestation(&profile),
            ],
            &[],
            None,
            NOW_UTC,
        )
        .unwrap();
    assert!(!v_device.baseline_pass);
    assert_eq!(
        v_device.controls[&SecurityControlId::SecBoot001].effective_state,
        SecurityControlState::Violated
    );
    assert_eq!(
        v_device.controls[&SecurityControlId::SecBoot001]
            .error_code
            .as_deref(),
        Some("USF_SEC_DEVICE_MISMATCH")
    );
}

// ============================================================================
// SEC-T-009: SecurityException válida de T permite Exempted dentro do prazo;
// após expires_at_utc, reprova automaticamente
// ============================================================================
#[test]
fn sec_t_009_security_exception_allows_exempted_until_expiry() {
    let mut pe = PolicyEngine::new();
    let profile = standard_profile();

    // Exceção sem controles compensatórios deve ser rejeitada fail-closed
    let empty_comp = pe.issue_security_exception(
        &profile,
        SecurityControlId::SecFw001,
        "2026-12-27T00:00:00Z",
        "2027-01-10T00:00:00Z",
        Vec::new(),
        "plataforma sem BMC em bancada",
    );
    assert!(matches!(empty_comp, Err(UsfError::SchemaValidation { .. })));

    // Exceção válida emitida por PolicyEngine (T)
    let exc = pe
        .issue_security_exception(
            &profile,
            SecurityControlId::SecFw001,
            "2026-12-27T00:00:00Z",
            "2027-01-10T00:00:00Z",
            vec![
                "chassis-physical-seal".to_string(),
                "tpm2-measured-boot-alerting".to_string(),
            ],
            "hardware sem ferramenta OEM/BMC assinada; mitigação física ativa",
        )
        .expect("exceção válida de T deve ser emitida");

    // SEC-FW-001 sem prova autenticada em runtime OS
    let mut fw_unauth = valid_fw001_attestation(&profile);
    fw_unauth.state = SecurityControlState::NotSupported;
    fw_unauth.evidence = SecurityControlEvidence::FirmwarePassword(FirmwarePasswordEvidence {
        firmware_password_set: false,
        authenticated_proof_present: false,
        runtime_os_only: true,
        proof_source: None,
        proof_digest: None,
    });
    let fw_unauth = fw_unauth.seal().unwrap();

    // Dentro do prazo -> Exempted e BaselinePass == true
    let during = pe
        .evaluate_security_baseline(
            &profile,
            &[
                valid_boot001_attestation(&profile),
                fw_unauth.clone(),
                valid_boot002_attestation(&profile),
            ],
            std::slice::from_ref(&exc),
            None,
            NOW_UTC,
        )
        .unwrap();
    assert!(during.baseline_pass);
    assert_eq!(
        during.controls[&SecurityControlId::SecFw001].effective_state,
        SecurityControlState::Exempted
    );
    assert!(during.controls[&SecurityControlId::SecFw001].passed);

    // Após expires_at_utc da exceção (mantendo atestações vigentes para os demais controles)
    let after_expiry_now = "2027-01-10T00:00:01Z";
    let mut b1_later = valid_boot001_attestation(&profile);
    b1_later.expires_at_utc = "2027-01-20T00:00:00Z".to_string();
    let b1_later = b1_later.seal().unwrap();

    let mut fw_later = fw_unauth;
    fw_later.expires_at_utc = "2027-01-20T00:00:00Z".to_string();
    let fw_later = fw_later.seal().unwrap();

    let mut b2_later = valid_boot002_attestation(&profile);
    b2_later.expires_at_utc = "2027-01-20T00:00:00Z".to_string();
    let b2_later = b2_later.seal().unwrap();

    let after = pe
        .evaluate_security_baseline(
            &profile,
            &[b1_later, fw_later, b2_later],
            &[exc],
            None,
            after_expiry_now,
        )
        .unwrap();
    assert!(!after.baseline_pass);
    assert!(!after.controls[&SecurityControlId::SecFw001].passed);
    assert_ne!(
        after.controls[&SecurityControlId::SecFw001].effective_state,
        SecurityControlState::Exempted
    );

    // Exceção forjada fora do PolicyEngine (T) não é aceita
    let mut forged = SecurityException {
        schema_version: SCHEMA_SEC_EXCEPTION_V1.to_string(),
        exception_id: "sec-exc-forged-999".to_string(),
        control_id: SecurityControlId::SecFw001,
        device_id: profile.device_id.clone(),
        baseline_profile_digest: profile.profile_digest.clone(),
        issued_by_policy_engine: "rogue-ui-p7".to_string(),
        issued_at_utc: "2026-12-27T00:00:00Z".to_string(),
        expires_at_utc: "2027-01-10T00:00:00Z".to_string(),
        compensating_controls: vec!["fake".to_string()],
        justification: "tentativa forjada".to_string(),
        exception_digest: String::new(),
    };
    forged.exception_digest = forged.compute_digest().unwrap();
    let forged_verdict = pe
        .evaluate_security_baseline(
            &profile,
            &[
                valid_boot001_attestation(&profile),
                valid_boot002_attestation(&profile),
            ],
            &[forged],
            None,
            NOW_UTC,
        )
        .unwrap();
    assert!(!forged_verdict.baseline_pass);
}

// ============================================================================
// SEC-T-010: Tentativa de SettingsIntent (P7) aprovar controle diretamente
// sem avaliação de PolicyEngine (T) falha com PolicyDenied
// ============================================================================
#[test]
fn sec_t_010_p7_settings_intent_cannot_directly_approve_security_control() {
    let mut pe = PolicyEngine::new();
    let intent = SettingsIntent {
        actor_identity: "ui.p7.operator".to_string(),
        setting_key: "security.baseline.SEC-FW-001.state".to_string(),
        new_value: "VERIFIED".to_string(),
        trust_zone: TrustZone::Z1,
        scope: ExecutionScope::Production,
    };

    // Mesmo que o operador tenha regra genérica, P7 é bloqueado fail-closed
    pe.add_rule(PolicyRule {
        identity: "ui.p7.operator".to_string(),
        lab_id: "LAB-01".to_string(),
        trust_zone: TrustZone::Z1,
        max_scope: ExecutionScope::Production,
        allowed_permissions: ["settings.write:security.baseline.SEC-FW-001.state".to_string()]
            .into_iter()
            .collect(),
        allowed_ports: Default::default(),
    });

    assert!(matches!(
        pe.submit_settings_intent(&intent),
        Err(UsfError::PolicyDenied { .. })
    ));
    assert!(matches!(
        pe.apply_settings_intent(&intent, None),
        Err(UsfError::PolicyDenied { .. })
    ));
}

// ============================================================================
// SEC-T-011: Campos desconhecidos, chaves duplicadas, floats não finitos ou
// AttestorRole inválido falham sob USF-CANON-01 / USF-SCHEMA-01
// ============================================================================
#[test]
fn sec_t_011_canonical_and_closed_schema_rejections() {
    let profile = standard_profile();
    let d = sample_digest(b"m");
    let pd = &profile.profile_digest;

    // 11a. Campo desconhecido em SecurityBaselineProfile
    let profile_unknown = format!(
        r#"{{
            "schema_version": "{SCHEMA_SEC_BASELINE_PROFILE_V1}",
            "profile_id": "p1",
            "device_id": "{DEVICE_ID}",
            "required_controls": ["SEC-BOOT-001", "SEC-FW-001", "SEC-BOOT-002"],
            "profile_digest": "{pd}",
            "extra_rogue": true
        }}"#
    );
    assert!(matches!(
        parse_closed_json::<SecurityBaselineProfile>(profile_unknown.as_bytes()),
        Err(UsfError::SchemaValidation { .. })
    ));

    // 11b. Chave duplicada em SecurityBaselineProfile
    let profile_dup = format!(
        r#"{{
            "schema_version": "{SCHEMA_SEC_BASELINE_PROFILE_V1}",
            "profile_id": "p1",
            "device_id": "{DEVICE_ID}",
            "device_id": "other",
            "required_controls": ["SEC-BOOT-001", "SEC-FW-001", "SEC-BOOT-002"],
            "profile_digest": "{pd}"
        }}"#
    );
    assert!(matches!(
        parse_closed_json::<SecurityBaselineProfile>(profile_dup.as_bytes()),
        Err(UsfError::DuplicateKey { .. })
    ));

    // 11c. Float não finito (NaN / Infinity) em SecurityControlAttestation
    let att_non_finite = format!(
        r#"{{
            "schema_version": "{SCHEMA_SEC_ATTESTATION_V1}",
            "control_id": "SEC-BOOT-001",
            "state": "VERIFIED",
            "subject_id": "{SUBJECT_ID}",
            "attestor_id": "z0.attester",
            "attestor_role": "HOST_ATTESTER_Z0",
            "challenge_nonce": NaN,
            "device_id": "{DEVICE_ID}",
            "measurement_digest": "{d}",
            "baseline_profile_digest": "{pd}",
            "observed_at_utc": "{OBSERVED_UTC}",
            "expires_at_utc": "{EXPIRES_UTC}",
            "evidence": {{
                "kind": "LUKS_DISK_ENCRYPTION",
                "luks2_header_present": true,
                "dm_crypt_active": true,
                "inspected_in_z0": true,
                "persistent_volume_path": "/var"
            }},
            "attestation_digest": "{d}"
        }}"#
    );
    assert!(matches!(
        parse_closed_json::<SecurityControlAttestation>(att_non_finite.as_bytes()),
        Err(UsfError::NonFiniteNumber { .. })
    ));

    // 11d. Papel de atestador proibido (ex.: EXECUTION_BROKER / UI_P7) falha fail-closed
    for forbidden_role in ["EXECUTION_BROKER", "UI_P7", "COMPONENT_EXECUTOR"] {
        let att_bad_role = format!(
            r#"{{
                "schema_version": "{SCHEMA_SEC_ATTESTATION_V1}",
                "control_id": "SEC-BOOT-001",
                "state": "VERIFIED",
                "subject_id": "{SUBJECT_ID}",
                "attestor_id": "rogue",
                "attestor_role": "{forbidden_role}",
                "challenge_nonce": "nonce-123",
                "device_id": "{DEVICE_ID}",
                "measurement_digest": "{d}",
                "baseline_profile_digest": "{pd}",
                "observed_at_utc": "{OBSERVED_UTC}",
                "expires_at_utc": "{EXPIRES_UTC}",
                "evidence": {{
                    "kind": "LUKS_DISK_ENCRYPTION",
                    "luks2_header_present": true,
                    "dm_crypt_active": true,
                    "inspected_in_z0": true,
                    "persistent_volume_path": "/var"
                }},
                "attestation_digest": "{d}"
            }}"#
        );
        assert!(matches!(
            parse_closed_json::<SecurityControlAttestation>(att_bad_role.as_bytes()),
            Err(UsfError::SchemaValidation { .. })
        ));
    }

    // 11e. Campo desconhecido dentro de SecurityControlAttestation
    let att_extra = format!(
        r#"{{
            "schema_version": "{SCHEMA_SEC_ATTESTATION_V1}",
            "control_id": "SEC-BOOT-001",
            "state": "VERIFIED",
            "subject_id": "{SUBJECT_ID}",
            "attestor_id": "z0.attester",
            "attestor_role": "HOST_ATTESTER_Z0",
            "challenge_nonce": "nonce-123",
            "device_id": "{DEVICE_ID}",
            "measurement_digest": "{d}",
            "baseline_profile_digest": "{pd}",
            "observed_at_utc": "{OBSERVED_UTC}",
            "expires_at_utc": "{EXPIRES_UTC}",
            "evidence": {{
                "kind": "LUKS_DISK_ENCRYPTION",
                "luks2_header_present": true,
                "dm_crypt_active": true,
                "inspected_in_z0": true,
                "persistent_volume_path": "/var"
            }},
            "attestation_digest": "{d}",
            "bypass": true
        }}"#
    );
    assert!(matches!(
        parse_closed_json::<SecurityControlAttestation>(att_extra.as_bytes()),
        Err(UsfError::SchemaValidation { .. })
    ));
}

// ============================================================================
// SEC-T-012: Integração com ExecutionBroker / FhsMountPolicy
// (boot: RO_DIGEST_VERIFIED) exige BaselinePass == true antes de emitir/executar EC
// ============================================================================
#[test]
fn sec_t_012_execution_broker_boot_ro_digest_verified_requires_baseline_pass() {
    let mut broker = ExecutionBroker::new("broker-sec-12", "secret-sec-12");
    let mut pe = PolicyEngine::new();
    let profile = standard_profile();

    let ucc = Lab01SystemControl::ucc(sample_digest(b"lab01-sec-bin"));
    let fhs_policy = Lab01SystemControl::fhs_mount_policy();
    assert_eq!(fhs_policy.boot, BootMountMode::RoDigestVerified);

    pe.add_rule(PolicyRule {
        identity: "sec-baseline-runner".to_string(),
        lab_id: ucc.lab_id.clone(),
        trust_zone: TrustZone::Z1,
        max_scope: ExecutionScope::Production,
        allowed_permissions: ucc.requested_permissions.iter().cloned().collect(),
        allowed_ports: ucc.ports.iter().map(|p| p.port_id.clone()).collect(),
    });
    let decision = pe
        .evaluate(&PolicyRequest {
            identity: "sec-baseline-runner".to_string(),
            lab_id: ucc.lab_id.clone(),
            trust_zone: TrustZone::Z1,
            requested_permissions: ucc.requested_permissions.clone(),
            target_ports: ucc.ports.iter().map(|p| p.port_id.clone()).collect(),
            scope: ExecutionScope::Production,
        })
        .unwrap();
    let lc = LifecycleRecord::new(&ucc.component_id, &ucc.artifact_ref);
    let budget = ResourceBudget {
        cpu_millicores: 200,
        memory_mib: 64,
        disk_mib: 16,
        network_egress: NetworkEgress::Deny,
    };

    // 12a. Sem veredito de baseline -> emissão bloqueada fail-closed
    let no_verdict = broker.issue_execution_contract_with_security_baseline(
        &ucc,
        &lc,
        &pe,
        &decision,
        TrustZone::Z1,
        "idem-sec-t012-missing",
        budget.clone(),
        fhs_policy.clone(),
        None,
        5_000,
    );
    assert!(matches!(no_verdict, Err(UsfError::PolicyDenied { .. })));

    // 12b. Com veredito reprovado (baseline_pass == false) -> emissão bloqueada fail-closed
    let failing_verdict = pe
        .evaluate_security_baseline(
            &profile,
            &[
                valid_boot001_attestation(&profile),
                valid_boot002_attestation(&profile),
            ],
            &[],
            Some(broker.broker_id()),
            NOW_UTC,
        )
        .unwrap();
    assert!(!failing_verdict.baseline_pass);

    let failed_issue = broker.issue_execution_contract_with_security_baseline(
        &ucc,
        &lc,
        &pe,
        &decision,
        TrustZone::Z1,
        "idem-sec-t012-failed",
        budget.clone(),
        fhs_policy.clone(),
        Some(&failing_verdict),
        5_000,
    );
    assert!(matches!(failed_issue, Err(UsfError::PolicyDenied { .. })));

    // 12c. Com veredito aprovado (baseline_pass == true) -> emissão e execução sucedem
    let passing_verdict = pe
        .evaluate_security_baseline(
            &profile,
            &valid_all_attestations(&profile),
            &[],
            Some(broker.broker_id()),
            NOW_UTC,
        )
        .unwrap();
    assert!(passing_verdict.baseline_pass);

    let ec = broker
        .issue_execution_contract_with_security_baseline(
            &ucc,
            &lc,
            &pe,
            &decision,
            TrustZone::Z1,
            "idem-sec-t012-passed",
            budget,
            fhs_policy,
            Some(&passing_verdict),
            5_000,
        )
        .expect("emissão de EC com BaselinePass == true deve suceder");

    let event = EventEnvelope {
        schema_version: SCHEMA_EVENT_V1.to_string(),
        event_id: "evt-sec-t012-0001".to_string(),
        idempotency_key: "idem-sec-t012-passed".to_string(),
        sequence_no: 1,
        causation_id: "cause-sec-t012".to_string(),
        producer_identity: "usf.pipeline.runner".to_string(),
        occurred_at_utc: NOW_UTC.to_string(),
        payload_digest: sample_digest(b"sec-t012-payload"),
    };

    // Tentativa de executar EC sob RO_DIGEST_VERIFIED com veredito reprovado falha fail-closed
    let exec_denied = broker.execute_with_security_baseline(
        &ec,
        &lc,
        &event,
        &pe,
        Some(&failing_verdict),
        || Ok(b"should-not-run".to_vec()),
    );
    assert!(matches!(exec_denied, Err(UsfError::PolicyDenied { .. })));

    // Execução com veredito aprovado sucede
    let outcome = broker
        .execute_with_security_baseline(&ec, &lc, &event, &pe, Some(&passing_verdict), || {
            Ok(b"sec-baseline-verified-ok".to_vec())
        })
        .expect("execução com BaselinePass == true deve suceder");
    assert_eq!(outcome.output_bytes, b"sec-baseline-verified-ok");
}
