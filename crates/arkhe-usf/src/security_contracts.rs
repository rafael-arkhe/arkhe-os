//! Contratos fechados de segurança e baseline normativo da Universal Systems Foundry.
//!
//! Módulo extraído de `contracts.rs` preservando 100% de compatibilidade via reexportação pública:
//! - Perfil `FhsMountPolicy` e matriz complementar de 15 caminhos FHS (extraídos para `fhs_policy.rs`
//!   e reexportados integralmente por este módulo);
//! - Baseline normativo `USF-SEC-HARDENING-BASELINE-v0.1` (`SEC-BOOT-001`, `SEC-FW-001`, `SEC-BOOT-002`,
//!   `SecurityControlAttestation`, `SecurityBaselineProfile`, `SecurityException`, `SecurityBaselineVerdict`).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::canonical::canonical_struct_digest;
use crate::contracts::{is_valid_sha256_digest, parse_utc_timestamp, UsfError};

pub const SCHEMA_SEC_ATTESTATION_V1: &str = "usf.sec.attestation.v1";
pub const SCHEMA_SEC_BASELINE_PROFILE_V1: &str = "usf.sec.baseline-profile.v1";
pub const SCHEMA_SEC_EXCEPTION_V1: &str = "usf.sec.exception.v1";
pub const SCHEMA_SEC_BASELINE_VERDICT_V1: &str = "usf.sec.baseline-verdict.v1";

/// Duração máxima permitida (90 dias em segundos) para uma `SecurityException` (`USF-SEC-I06`).
pub const MAX_SECURITY_EXCEPTION_DURATION_SECS: i64 = 90 * 24 * 60 * 60;

pub use crate::fhs_policy::{
    BootMountMode, DevMountMode, EtcMountMode, FhsAccessOp, FhsAccessRequest,
    FhsCompatibilityState, FhsMountPolicy, HomeMountMode, OptMountMode, RootMountMode,
    TmpMountMode, VarMountMode, FHS_COMPLEMENTARY_PATHS, FHS_DEV_MINIMAL_ALLOWLIST,
};

/// Identificador fechado dos três controles obrigatórios do baseline
/// `USF-SEC-HARDENING-BASELINE-v0.1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SecurityControlId {
    /// LUKS2 + mapeamento `dm-crypt` ativo nos volumes persistentes (`/var` / `P0`).
    #[serde(rename = "SEC-BOOT-001")]
    SecBoot001,
    /// Senha BIOS/UEFI (`P0` firmware) com prova autenticada OEM/BMC/out-of-band.
    #[serde(rename = "SEC-FW-001")]
    SecFw001,
    /// Secure Boot + assinatura de kernel vinculada ao digest em `/boot` (`RO_DIGEST_VERIFIED`).
    #[serde(rename = "SEC-BOOT-002")]
    SecBoot002,
}

impl SecurityControlId {
    /// Conjunto canônico ordenado dos três controles obrigatórios do baseline.
    pub const ALL: [Self; 3] = [Self::SecBoot001, Self::SecFw001, Self::SecBoot002];

    /// Representação normativa do identificador do controle.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SecBoot001 => "SEC-BOOT-001",
            Self::SecFw001 => "SEC-FW-001",
            Self::SecBoot002 => "SEC-BOOT-002",
        }
    }
}

/// Estado normativo fechado de um controle de segurança do baseline USF.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SecurityControlState {
    Unknown,
    EnabledUnverified,
    Verified,
    Disabled,
    Violated,
    NotSupported,
    NotVerified,
    Exempted,
}

impl SecurityControlState {
    /// Retorna `true` apenas para os estados que satisfazem `ControlPass` (`VERIFIED` ou `EXEMPTED`).
    pub const fn is_passing(self) -> bool {
        matches!(self, Self::Verified | Self::Exempted)
    }
}

/// Papel fechado de atestador autorizado para controles do baseline de hardening.
///
/// Papéis não privilegiados ou de execução/interface (como executor, componente,
/// `ExecutionBroker` ou UI `P7`) não existem neste enum e falham *fail-closed*
/// na desserialização.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AttestorRole {
    HostAttesterZ0,
    HardwareTpmQuote,
    OutOfBandInspector,
}

/// Evidência estruturada para `SEC-BOOT-001` (LUKS2 + `dm-crypt` ativo sob inspeção `Z0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LuksDiskEncryptionEvidence {
    pub luks2_header_present: bool,
    pub dm_crypt_active: bool,
    pub inspected_in_z0: bool,
    pub persistent_volume_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub luks2_header_digest: Option<String>,
}

/// Evidência estruturada para `SEC-FW-001` (senha BIOS/UEFI em `P0` firmware).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirmwarePasswordEvidence {
    pub firmware_password_set: bool,
    pub authenticated_proof_present: bool,
    pub runtime_os_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof_digest: Option<String>,
}

/// Evidência estruturada para `SEC-BOOT-002` (Secure Boot + assinatura de kernel em `/boot`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecureBootKernelEvidence {
    pub secure_boot_enabled: bool,
    pub kernel_signature_verified: bool,
    pub boot_mount_mode: BootMountMode,
    pub boot_kernel_path: String,
    pub boot_kernel_digest: String,
}

/// Evidência estruturada tipada por controle do baseline `USF-SEC-HARDENING-BASELINE-v0.1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SecurityControlEvidence {
    LuksDiskEncryption(LuksDiskEncryptionEvidence),
    FirmwarePassword(FirmwarePasswordEvidence),
    SecureBootKernel(SecureBootKernelEvidence),
}

impl SecurityControlEvidence {
    /// Retorna o controle normativo associado à variante de evidência.
    pub const fn control_id(&self) -> SecurityControlId {
        match self {
            Self::LuksDiskEncryption(_) => SecurityControlId::SecBoot001,
            Self::FirmwarePassword(_) => SecurityControlId::SecFw001,
            Self::SecureBootKernel(_) => SecurityControlId::SecBoot002,
        }
    }
}

/// Atestação fechada de controle de segurança (`usf.sec.attestation.v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityControlAttestation {
    pub schema_version: String,
    pub control_id: SecurityControlId,
    pub state: SecurityControlState,
    pub subject_id: String,
    pub attestor_id: String,
    pub attestor_role: AttestorRole,
    pub challenge_nonce: String,
    pub device_id: String,
    pub measurement_digest: String,
    pub baseline_profile_digest: String,
    pub observed_at_utc: String,
    pub expires_at_utc: String,
    pub evidence: SecurityControlEvidence,
    pub attestation_digest: String,
}

#[derive(Serialize)]
struct SecurityControlAttestationDigestView<'a> {
    schema_version: &'a str,
    control_id: SecurityControlId,
    state: SecurityControlState,
    subject_id: &'a str,
    attestor_id: &'a str,
    attestor_role: AttestorRole,
    challenge_nonce: &'a str,
    device_id: &'a str,
    measurement_digest: &'a str,
    baseline_profile_digest: &'a str,
    observed_at_utc: &'a str,
    expires_at_utc: &'a str,
    evidence: &'a SecurityControlEvidence,
}

impl SecurityControlAttestation {
    /// Calcula o digest canônico `USF-CANON-01` da atestação (excluindo `attestation_digest`).
    pub fn compute_digest(&self) -> Result<String, UsfError> {
        let view = SecurityControlAttestationDigestView {
            schema_version: &self.schema_version,
            control_id: self.control_id,
            state: self.state,
            subject_id: &self.subject_id,
            attestor_id: &self.attestor_id,
            attestor_role: self.attestor_role,
            challenge_nonce: &self.challenge_nonce,
            device_id: &self.device_id,
            measurement_digest: &self.measurement_digest,
            baseline_profile_digest: &self.baseline_profile_digest,
            observed_at_utc: &self.observed_at_utc,
            expires_at_utc: &self.expires_at_utc,
            evidence: &self.evidence,
        };
        canonical_struct_digest(&view)
    }

    /// Preenche `attestation_digest` com o digest canônico `USF-CANON-01` e valida o contrato.
    pub fn seal(mut self) -> Result<Self, UsfError> {
        self.attestation_digest = self.compute_digest()?;
        self.validate()?;
        Ok(self)
    }

    /// Valida o schema fechado, timestamps (`expires_at_utc > observed_at_utc`),
    /// formatos `SHA-256`, correspondência `control_id`/`evidence` e integridade do digest.
    pub fn validate(&self) -> Result<(), UsfError> {
        if self.schema_version != SCHEMA_SEC_ATTESTATION_V1 {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "SecurityControlAttestation.schema_version esperado '{SCHEMA_SEC_ATTESTATION_V1}', recebido '{}'",
                    self.schema_version
                ),
            });
        }
        if self.subject_id.trim().is_empty()
            || self.attestor_id.trim().is_empty()
            || self.challenge_nonce.trim().is_empty()
            || self.device_id.trim().is_empty()
        {
            return Err(UsfError::SchemaValidation {
                detail: "SecurityControlAttestation exige subject_id, attestor_id, challenge_nonce e device_id não vazios"
                    .to_string(),
            });
        }
        if !is_valid_sha256_digest(&self.measurement_digest) {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "SecurityControlAttestation.measurement_digest inválido: '{}'",
                    self.measurement_digest
                ),
            });
        }
        if !is_valid_sha256_digest(&self.baseline_profile_digest) {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "SecurityControlAttestation.baseline_profile_digest inválido: '{}'",
                    self.baseline_profile_digest
                ),
            });
        }
        if !is_valid_sha256_digest(&self.attestation_digest) {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "SecurityControlAttestation.attestation_digest inválido: '{}'",
                    self.attestation_digest
                ),
            });
        }

        let observed = parse_utc_timestamp(&self.observed_at_utc)?;
        let expires = parse_utc_timestamp(&self.expires_at_utc)?;
        if expires <= observed {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "SecurityControlAttestation exige expires_at_utc ({}) > observed_at_utc ({})",
                    self.expires_at_utc, self.observed_at_utc
                ),
            });
        }

        if self.evidence.control_id() != self.control_id {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "SecurityControlAttestation.evidence ({}) diverge de control_id ({})",
                    self.evidence.control_id().as_str(),
                    self.control_id.as_str()
                ),
            });
        }

        let expected_digest = self.compute_digest()?;
        if self.attestation_digest != expected_digest {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "SecurityControlAttestation.attestation_digest inválido ou adulterado para '{}'",
                    self.control_id.as_str()
                ),
            });
        }

        Ok(())
    }
}

/// Perfil ativo de baseline de hardening (`usf.sec.baseline-profile.v1`)
/// com digest canônico `USF-CANON-01`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityBaselineProfile {
    pub schema_version: String,
    pub profile_id: String,
    pub device_id: String,
    pub required_controls: Vec<SecurityControlId>,
    pub profile_digest: String,
}

#[derive(Serialize)]
struct SecurityBaselineProfileDigestView<'a> {
    schema_version: &'a str,
    profile_id: &'a str,
    device_id: &'a str,
    required_controls: &'a [SecurityControlId],
}

impl SecurityBaselineProfile {
    /// Constrói o perfil canônico padrão com os três controles obrigatórios
    /// (`SEC-BOOT-001`, `SEC-FW-001`, `SEC-BOOT-002`) e calcula `profile_digest`.
    pub fn standard(
        profile_id: impl Into<String>,
        device_id: impl Into<String>,
    ) -> Result<Self, UsfError> {
        let mut profile = Self {
            schema_version: SCHEMA_SEC_BASELINE_PROFILE_V1.to_string(),
            profile_id: profile_id.into(),
            device_id: device_id.into(),
            required_controls: SecurityControlId::ALL.to_vec(),
            profile_digest: String::new(),
        };
        profile.profile_digest = profile.compute_digest()?;
        profile.validate()?;
        Ok(profile)
    }

    /// Calcula o digest canônico `USF-CANON-01` do perfil (excluindo `profile_digest`).
    pub fn compute_digest(&self) -> Result<String, UsfError> {
        let view = SecurityBaselineProfileDigestView {
            schema_version: &self.schema_version,
            profile_id: &self.profile_id,
            device_id: &self.device_id,
            required_controls: &self.required_controls,
        };
        canonical_struct_digest(&view)
    }

    /// Valida o schema fechado, a presença obrigatória dos três controles normativos
    /// sem duplicatas e a integridade do `profile_digest`.
    pub fn validate(&self) -> Result<(), UsfError> {
        if self.schema_version != SCHEMA_SEC_BASELINE_PROFILE_V1 {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "SecurityBaselineProfile.schema_version esperado '{SCHEMA_SEC_BASELINE_PROFILE_V1}', recebido '{}'",
                    self.schema_version
                ),
            });
        }
        if self.profile_id.trim().is_empty() || self.device_id.trim().is_empty() {
            return Err(UsfError::SchemaValidation {
                detail: "SecurityBaselineProfile exige profile_id e device_id não vazios"
                    .to_string(),
            });
        }
        let mut seen = BTreeSet::new();
        for &ctrl in &self.required_controls {
            if !seen.insert(ctrl) {
                return Err(UsfError::SchemaValidation {
                    detail: format!(
                        "SecurityBaselineProfile.required_controls contém controle duplicado '{}'",
                        ctrl.as_str()
                    ),
                });
            }
        }
        for required in SecurityControlId::ALL {
            if !seen.contains(&required) {
                return Err(UsfError::SchemaValidation {
                    detail: format!(
                        "SecurityBaselineProfile deve exigir obrigatoriamente o controle '{}'",
                        required.as_str()
                    ),
                });
            }
        }
        if !is_valid_sha256_digest(&self.profile_digest) {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "SecurityBaselineProfile.profile_digest inválido: '{}'",
                    self.profile_digest
                ),
            });
        }
        let expected = self.compute_digest()?;
        if self.profile_digest != expected {
            return Err(UsfError::SchemaValidation {
                detail: "SecurityBaselineProfile.profile_digest diverge do conteúdo canônico"
                    .to_string(),
            });
        }
        Ok(())
    }
}

/// Exceção formal para estado `EXEMPTED`, emitida/aprovada pelo `PolicyEngine` (`T`)
/// com prazo limitado e controles compensatórios obrigatórios (`USF-SEC-I06`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityException {
    pub schema_version: String,
    pub exception_id: String,
    pub control_id: SecurityControlId,
    pub device_id: String,
    pub baseline_profile_digest: String,
    pub issued_by_policy_engine: String,
    pub issued_at_utc: String,
    pub expires_at_utc: String,
    pub compensating_controls: Vec<String>,
    pub justification: String,
    pub exception_digest: String,
}

#[derive(Serialize)]
struct SecurityExceptionDigestView<'a> {
    schema_version: &'a str,
    exception_id: &'a str,
    control_id: SecurityControlId,
    device_id: &'a str,
    baseline_profile_digest: &'a str,
    issued_by_policy_engine: &'a str,
    issued_at_utc: &'a str,
    expires_at_utc: &'a str,
    compensating_controls: &'a [String],
    justification: &'a str,
}

impl SecurityException {
    /// Calcula o digest canônico `USF-CANON-01` da exceção (excluindo `exception_digest`).
    pub fn compute_digest(&self) -> Result<String, UsfError> {
        let view = SecurityExceptionDigestView {
            schema_version: &self.schema_version,
            exception_id: &self.exception_id,
            control_id: self.control_id,
            device_id: &self.device_id,
            baseline_profile_digest: &self.baseline_profile_digest,
            issued_by_policy_engine: &self.issued_by_policy_engine,
            issued_at_utc: &self.issued_at_utc,
            expires_at_utc: &self.expires_at_utc,
            compensating_controls: &self.compensating_controls,
            justification: &self.justification,
        };
        canonical_struct_digest(&view)
    }

    /// Valida o schema fechado, prazo limitado, controles compensatórios não vazios
    /// e integridade criptográfica do `exception_digest`.
    pub fn validate(&self) -> Result<(), UsfError> {
        if self.schema_version != SCHEMA_SEC_EXCEPTION_V1 {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "SecurityException.schema_version esperado '{SCHEMA_SEC_EXCEPTION_V1}', recebido '{}'",
                    self.schema_version
                ),
            });
        }
        if self.exception_id.trim().is_empty()
            || self.device_id.trim().is_empty()
            || self.issued_by_policy_engine.trim().is_empty()
            || self.justification.trim().is_empty()
        {
            return Err(UsfError::SchemaValidation {
                detail: "SecurityException exige exception_id, device_id, issued_by_policy_engine e justification não vazios"
                    .to_string(),
            });
        }
        if !is_valid_sha256_digest(&self.baseline_profile_digest) {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "SecurityException.baseline_profile_digest inválido: '{}'",
                    self.baseline_profile_digest
                ),
            });
        }
        if self.compensating_controls.is_empty()
            || self
                .compensating_controls
                .iter()
                .any(|c| c.trim().is_empty())
        {
            return Err(UsfError::SchemaValidation {
                detail: "SecurityException exige compensating_controls não vazios (USF-SEC-I06)"
                    .to_string(),
            });
        }

        let issued = parse_utc_timestamp(&self.issued_at_utc)?;
        let expires = parse_utc_timestamp(&self.expires_at_utc)?;
        if expires <= issued {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "SecurityException exige expires_at_utc ({}) > issued_at_utc ({})",
                    self.expires_at_utc, self.issued_at_utc
                ),
            });
        }
        let duration_secs = expires.0 - issued.0;
        if duration_secs > MAX_SECURITY_EXCEPTION_DURATION_SECS {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "SecurityException excede duração máxima permitida ({duration_secs}s > {MAX_SECURITY_EXCEPTION_DURATION_SECS}s)"
                ),
            });
        }

        if !is_valid_sha256_digest(&self.exception_digest) {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "SecurityException.exception_digest inválido: '{}'",
                    self.exception_digest
                ),
            });
        }
        let expected = self.compute_digest()?;
        if self.exception_digest != expected {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "SecurityException '{}' possui exception_digest inválido ou forjado",
                    self.exception_id
                ),
            });
        }

        Ok(())
    }
}

/// Resultado determinístico da avaliação de um controle individual do baseline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityControlVerdict {
    pub control_id: SecurityControlId,
    pub effective_state: SecurityControlState,
    pub passed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    pub detail: String,
}

/// Veredito determinístico agregado do baseline `USF-SEC-HARDENING-BASELINE-v0.1`
/// (`usf.sec.baseline-verdict.v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityBaselineVerdict {
    pub schema_version: String,
    pub device_id: String,
    pub baseline_profile_digest: String,
    pub evaluated_at_utc: String,
    pub controls: BTreeMap<SecurityControlId, SecurityControlVerdict>,
    pub baseline_pass: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub verdict_digest: String,
}

#[derive(Serialize)]
struct SecurityBaselineVerdictDigestView<'a> {
    schema_version: &'a str,
    device_id: &'a str,
    baseline_profile_digest: &'a str,
    evaluated_at_utc: &'a str,
    controls: &'a BTreeMap<SecurityControlId, SecurityControlVerdict>,
    baseline_pass: bool,
    error_code: &'a Option<String>,
    reason: &'a Option<String>,
}

impl SecurityBaselineVerdict {
    /// Calcula o digest canônico `USF-CANON-01` do veredito (excluindo `verdict_digest`).
    pub fn compute_digest(&self) -> Result<String, UsfError> {
        let view = SecurityBaselineVerdictDigestView {
            schema_version: &self.schema_version,
            device_id: &self.device_id,
            baseline_profile_digest: &self.baseline_profile_digest,
            evaluated_at_utc: &self.evaluated_at_utc,
            controls: &self.controls,
            baseline_pass: self.baseline_pass,
            error_code: &self.error_code,
            reason: &self.reason,
        };
        canonical_struct_digest(&view)
    }

    /// Valida o schema fechado, a regra composta `USF-SEC-I01` e a integridade de `verdict_digest`.
    pub fn validate(&self) -> Result<(), UsfError> {
        if self.schema_version != SCHEMA_SEC_BASELINE_VERDICT_V1 {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "SecurityBaselineVerdict.schema_version esperado '{SCHEMA_SEC_BASELINE_VERDICT_V1}', recebido '{}'",
                    self.schema_version
                ),
            });
        }
        if self.device_id.trim().is_empty() {
            return Err(UsfError::SchemaValidation {
                detail: "SecurityBaselineVerdict.device_id não pode ser vazio".to_string(),
            });
        }
        if !is_valid_sha256_digest(&self.baseline_profile_digest) {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "SecurityBaselineVerdict.baseline_profile_digest inválido: '{}'",
                    self.baseline_profile_digest
                ),
            });
        }
        parse_utc_timestamp(&self.evaluated_at_utc)?;

        let mut all_pass = true;
        for required in SecurityControlId::ALL {
            let Some(ctrl) = self.controls.get(&required) else {
                return Err(UsfError::SchemaValidation {
                    detail: format!(
                        "SecurityBaselineVerdict ausente para o controle obrigatório '{}'",
                        required.as_str()
                    ),
                });
            };
            if ctrl.control_id != required {
                return Err(UsfError::SchemaValidation {
                    detail: format!(
                        "SecurityBaselineVerdict chave '{}' diverge de control_id '{}'",
                        required.as_str(),
                        ctrl.control_id.as_str()
                    ),
                });
            }
            if ctrl.passed && !ctrl.effective_state.is_passing() {
                return Err(UsfError::SchemaValidation {
                    detail: format!(
                        "SecurityBaselineVerdict incoerente: controle '{}' marcado como passed com estado {:?}",
                        required.as_str(),
                        ctrl.effective_state
                    ),
                });
            }
            all_pass &= ctrl.passed;
        }
        if self.baseline_pass != all_pass {
            return Err(UsfError::SchemaValidation {
                detail: "SecurityBaselineVerdict.baseline_pass viola a regra composta USF-SEC-I01"
                    .to_string(),
            });
        }
        if !is_valid_sha256_digest(&self.verdict_digest) {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "SecurityBaselineVerdict.verdict_digest inválido: '{}'",
                    self.verdict_digest
                ),
            });
        }
        let expected = self.compute_digest()?;
        if self.verdict_digest != expected {
            return Err(UsfError::SchemaValidation {
                detail: "SecurityBaselineVerdict.verdict_digest inválido ou adulterado".to_string(),
            });
        }
        Ok(())
    }
}
