//! Avaliadores determinísticos e *fail-closed* do baseline de segurança de boot
//! (`USF-SEC-HARDENING-BASELINE-v0.1`: `SEC-BOOT-001`, `SEC-FW-001`, `SEC-BOOT-002`).
//!
//! Enforça:
//! - `USF-SEC-I01`: exigência de `BaselinePass == true` sob `BootMountMode::RoDigestVerified`.
//! - `USF-SEC-I03`: decaimento automático por expiração (`expires_at_utc <= now_utc`).
//! - `USF-SEC-I04` / `USF-SEC-I05`: regras estruturais por controle de hardening.
//! - `USF-SEC-I06`: isenção formal via `SecurityException` emitida por `PolicyEngine` (`T`).
//! - `USF-SEC-I09`: rejeição *fail-closed* em divergência de `device_id` ou `baseline_profile_digest`.

use crate::contracts::{
    is_valid_sha256_digest, parse_utc_timestamp, AttestorRole, BootMountMode, FhsMountPolicy,
    SecurityBaselineProfile, SecurityBaselineVerdict, SecurityControlAttestation,
    SecurityControlEvidence, SecurityControlId, SecurityControlState, SecurityControlVerdict,
    SecurityException, UsfError,
};
use crate::governance::PolicyEngine;

pub(crate) fn evaluate_single_control(
    control_id: SecurityControlId,
    att: &SecurityControlAttestation,
    profile: &SecurityBaselineProfile,
    now_ts: (i64, u32),
    active_exception: Option<&SecurityException>,
    has_rejected_exception: bool,
) -> Result<SecurityControlVerdict, UsfError> {
    // Divergência de dispositivo ou perfil (USF-SEC-I09) -> reprova fail-closed.
    if att.device_id != profile.device_id {
        return Ok(SecurityControlVerdict {
            control_id,
            effective_state: SecurityControlState::Violated,
            passed: false,
            error_code: Some("USF_SEC_DEVICE_MISMATCH".to_string()),
            detail: format!(
                "device_id da atestação ('{}') diverge do perfil ativo ('{}') (USF-SEC-I09)",
                att.device_id, profile.device_id
            ),
        });
    }
    if att.baseline_profile_digest != profile.profile_digest {
        return Ok(SecurityControlVerdict {
            control_id,
            effective_state: SecurityControlState::Violated,
            passed: false,
            error_code: Some("USF_SEC_PROFILE_DIGEST_MISMATCH".to_string()),
            detail: format!(
                "baseline_profile_digest da atestação ('{}') diverge do perfil ativo ('{}') (USF-SEC-I09)",
                att.baseline_profile_digest, profile.profile_digest
            ),
        });
    }

    // Expiração automática (USF-SEC-I03): expires_at_utc <= now_utc decai para NotVerified.
    let expires_ts = parse_utc_timestamp(&att.expires_at_utc)?;
    if expires_ts <= now_ts {
        if let Some(exc) = active_exception {
            return Ok(SecurityControlVerdict {
                control_id,
                effective_state: SecurityControlState::Exempted,
                passed: true,
                error_code: None,
                detail: format!(
                    "controle '{}' isento via SecurityException '{}' válida até {} (USF-SEC-I06)",
                    control_id.as_str(),
                    exc.exception_id,
                    exc.expires_at_utc
                ),
            });
        }
        return Ok(SecurityControlVerdict {
            control_id,
            effective_state: SecurityControlState::NotVerified,
            passed: false,
            error_code: Some("USF_SEC_ATTESTATION_EXPIRED".to_string()),
            detail: format!(
                "atestação de '{}' expirada em {} (USF-SEC-I03)",
                control_id.as_str(),
                att.expires_at_utc
            ),
        });
    }

    // Regras estruturais por controle (USF-SEC-I04, USF-SEC-I05).
    match (&att.evidence, control_id) {
        (SecurityControlEvidence::LuksDiskEncryption(ev), SecurityControlId::SecBoot001) => {
            let role_ok = matches!(
                att.attestor_role,
                AttestorRole::HostAttesterZ0 | AttestorRole::HardwareTpmQuote
            );
            let evidence_ok = role_ok
                && ev.inspected_in_z0
                && ev.luks2_header_present
                && ev.dm_crypt_active
                && !ev.persistent_volume_path.trim().is_empty()
                && ev
                    .luks2_header_digest
                    .as_deref()
                    .is_some_and(is_valid_sha256_digest);

            if att.state == SecurityControlState::Verified && evidence_ok {
                return Ok(SecurityControlVerdict {
                    control_id,
                    effective_state: SecurityControlState::Verified,
                    passed: true,
                    error_code: None,
                    detail: format!(
                        "SEC-BOOT-001 verificado em Z0 com LUKS2 + dm-crypt ativo em '{}'",
                        ev.persistent_volume_path
                    ),
                });
            }
            if let Some(exc) = active_exception {
                return Ok(exempted_verdict(control_id, exc));
            }
            if att.state == SecurityControlState::Verified && !evidence_ok {
                let degraded = if ev.luks2_header_present || ev.dm_crypt_active {
                    SecurityControlState::EnabledUnverified
                } else {
                    SecurityControlState::NotVerified
                };
                return Ok(SecurityControlVerdict {
                    control_id,
                    effective_state: degraded,
                    passed: false,
                    error_code: Some("USF_SEC_BOOT001_EVIDENCE_INSUFFICIENT".to_string()),
                    detail: "SEC-BOOT-001 exige inspeção privilegiada Z0 com header LUKS2, dm-crypt ativo e digest válido (USF-SEC-I04)"
                        .to_string(),
                });
            }
            Ok(non_verified_control_verdict(
                control_id,
                att.state,
                has_rejected_exception,
            ))
        }
        (SecurityControlEvidence::FirmwarePassword(ev), SecurityControlId::SecFw001) => {
            let authenticated_ok = ev.authenticated_proof_present
                && !ev.runtime_os_only
                && ev
                    .proof_source
                    .as_deref()
                    .is_some_and(|s| !s.trim().is_empty())
                && ev
                    .proof_digest
                    .as_deref()
                    .is_some_and(is_valid_sha256_digest);

            if ev.firmware_password_set
                && authenticated_ok
                && att.state == SecurityControlState::Verified
            {
                return Ok(SecurityControlVerdict {
                    control_id,
                    effective_state: SecurityControlState::Verified,
                    passed: true,
                    error_code: None,
                    detail:
                        "SEC-FW-001 verificado via prova autenticada de firmware/BMC/out-of-band"
                            .to_string(),
                });
            }
            if let Some(exc) = active_exception {
                return Ok(exempted_verdict(control_id, exc));
            }
            if !authenticated_ok {
                let effective = if ev.runtime_os_only {
                    SecurityControlState::NotSupported
                } else {
                    SecurityControlState::NotVerified
                };
                return Ok(SecurityControlVerdict {
                    control_id,
                    effective_state: effective,
                    passed: false,
                    error_code: Some(if has_rejected_exception {
                        "USF_SEC_EXCEPTION_INVALID_OR_EXPIRED".to_string()
                    } else {
                        "USF_SEC_FW001_UNAUTHENTICATED".to_string()
                    }),
                    detail: "SEC-FW-001 sem prova autenticada de fabricante/BMC/out-of-band nunca promove para VERIFIED (USF-SEC-I04)"
                        .to_string(),
                });
            }
            Ok(non_verified_control_verdict(
                control_id,
                att.state,
                has_rejected_exception,
            ))
        }
        (SecurityControlEvidence::SecureBootKernel(ev), SecurityControlId::SecBoot002) => {
            let boot_bound_ok = ev.boot_mount_mode == BootMountMode::RoDigestVerified
                && ev.boot_kernel_path.starts_with("/boot/")
                && is_valid_sha256_digest(&ev.boot_kernel_digest);

            if ev.secure_boot_enabled
                && ev.kernel_signature_verified
                && boot_bound_ok
                && att.state == SecurityControlState::Verified
            {
                return Ok(SecurityControlVerdict {
                    control_id,
                    effective_state: SecurityControlState::Verified,
                    passed: true,
                    error_code: None,
                    detail: format!(
                        "SEC-BOOT-002 verificado: Secure Boot ativo e assinatura do kernel '{}' confirmada sob RO_DIGEST_VERIFIED",
                        ev.boot_kernel_path
                    ),
                });
            }
            if let Some(exc) = active_exception {
                return Ok(exempted_verdict(control_id, exc));
            }
            if ev.secure_boot_enabled && !ev.kernel_signature_verified {
                let effective = if att.state == SecurityControlState::Violated {
                    SecurityControlState::Violated
                } else {
                    SecurityControlState::EnabledUnverified
                };
                return Ok(SecurityControlVerdict {
                    control_id,
                    effective_state: effective,
                    passed: false,
                    error_code: Some("USF_SEC_BOOT002_KERNEL_UNVERIFIED".to_string()),
                    detail: "SEC-BOOT-002 com secure_boot_enabled == true e kernel_signature_verified == false nunca promove para VERIFIED (USF-SEC-I05)"
                        .to_string(),
                });
            }
            if !ev.secure_boot_enabled {
                let effective = if att.state == SecurityControlState::Violated {
                    SecurityControlState::Violated
                } else {
                    SecurityControlState::Disabled
                };
                return Ok(SecurityControlVerdict {
                    control_id,
                    effective_state: effective,
                    passed: false,
                    error_code: Some("USF_SEC_BOOT002_SECURE_BOOT_DISABLED".to_string()),
                    detail: "SEC-BOOT-002 exige secure_boot_enabled == true (USF-SEC-I05)"
                        .to_string(),
                });
            }
            if !boot_bound_ok {
                return Ok(SecurityControlVerdict {
                    control_id,
                    effective_state: SecurityControlState::Violated,
                    passed: false,
                    error_code: Some("USF_SEC_BOOT002_BOOT_DIGEST_UNBOUND".to_string()),
                    detail: "SEC-BOOT-002 exige vínculo ao digest SHA-256 do kernel em /boot sob RO_DIGEST_VERIFIED (USF-SEC-I05)"
                        .to_string(),
                });
            }
            Ok(non_verified_control_verdict(
                control_id,
                att.state,
                has_rejected_exception,
            ))
        }
        _ => Err(UsfError::SchemaValidation {
            detail: format!(
                "evidência incompatível com o controle '{}'",
                control_id.as_str()
            ),
        }),
    }
}

fn exempted_verdict(
    control_id: SecurityControlId,
    exc: &SecurityException,
) -> SecurityControlVerdict {
    SecurityControlVerdict {
        control_id,
        effective_state: SecurityControlState::Exempted,
        passed: true,
        error_code: None,
        detail: format!(
            "controle '{}' isento via SecurityException '{}' válida até {} (USF-SEC-I06)",
            control_id.as_str(),
            exc.exception_id,
            exc.expires_at_utc
        ),
    }
}

fn non_verified_control_verdict(
    control_id: SecurityControlId,
    claimed_state: SecurityControlState,
    has_rejected_exception: bool,
) -> SecurityControlVerdict {
    let effective = if claimed_state == SecurityControlState::Exempted {
        SecurityControlState::NotVerified
    } else {
        claimed_state
    };
    let error_code = if has_rejected_exception {
        "USF_SEC_EXCEPTION_INVALID_OR_EXPIRED"
    } else if claimed_state == SecurityControlState::Exempted {
        "USF_SEC_EXCEPTION_REQUIRED"
    } else {
        "USF_SEC_CONTROL_NOT_VERIFIED"
    };
    SecurityControlVerdict {
        control_id,
        effective_state: effective,
        passed: false,
        error_code: Some(error_code.to_string()),
        detail: format!(
            "controle '{}' reprovado fail-closed em estado {:?}",
            control_id.as_str(),
            effective
        ),
    }
}

pub(crate) fn enforce_security_baseline_for_boot_policy(
    fhs_mount_policy: &FhsMountPolicy,
    policy_engine: &PolicyEngine,
    baseline_verdict: Option<&SecurityBaselineVerdict>,
) -> Result<(), UsfError> {
    if fhs_mount_policy.boot != BootMountMode::RoDigestVerified {
        return Ok(());
    }
    let Some(verdict) = baseline_verdict else {
        return Err(UsfError::PolicyDenied {
            detail: "FhsMountPolicy.boot == RO_DIGEST_VERIFIED exige SecurityBaselineVerdict com BaselinePass == true antes de emitir/executar EC (SEC-T-012 / USF-SEC-I01)"
                .to_string(),
        });
    };
    policy_engine.verify_security_baseline_verdict(verdict)?;
    if !verdict.baseline_pass {
        return Err(UsfError::PolicyDenied {
            detail: format!(
                "SecurityBaselineVerdict reprovado (baseline_pass == false, erro={:?}): execução sob RO_DIGEST_VERIFIED bloqueada fail-closed (SEC-T-012)",
                verdict.error_code
            ),
        });
    }
    Ok(())
}
