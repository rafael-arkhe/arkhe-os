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
    FhsMountPolicy, SecurityBaselineProfile, SecurityBaselineVerdict, SecurityControlAttestation,
    SecurityControlId, SecurityControlVerdict, SecurityException, UsfError,
};
use crate::governance::PolicyEngine;

pub(crate) fn evaluate_single_control(
    _control_id: SecurityControlId,
    _att: &SecurityControlAttestation,
    _profile: &SecurityBaselineProfile,
    _now_ts: (i64, u32),
    _active_exception: Option<&SecurityException>,
    _has_rejected_exception: bool,
) -> Result<SecurityControlVerdict, UsfError> {
    todo!("implementado no commit de migração")
}

#[allow(dead_code)]
pub(crate) fn enforce_security_baseline_for_boot_policy(
    _fhs_mount_policy: &FhsMountPolicy,
    _policy_engine: &PolicyEngine,
    _baseline_verdict: Option<&SecurityBaselineVerdict>,
) -> Result<(), UsfError> {
    todo!("implementado no commit de migração")
}
