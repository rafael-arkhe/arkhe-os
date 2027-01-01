//! Contratos fechados (`USF-SCHEMA-01`, `draft-2020-12`, `additionalProperties: false`)
//! da Universal Systems Foundry (`F1`).
//!
//! Inclui `UCC`, `PC`, `EC`, `AC`, `EVC`, `LC`, `EventEnvelope`, `IdempotencyLedger`
//! e `LabManifest`, com validações *fail-closed* e regras normativas (`USF-I02`,
//! `USF-PC-COMPAT`, anti-regressão de 1 byte e bloqueio `LAB-10`).

use std::collections::BTreeMap;

use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha2Digest, Sha256};
use thiserror::Error;

use crate::canonical::canonical_struct_digest;

pub const SCHEMA_UCC_V1: &str = "usf.contract.ucc.v1";
pub const SCHEMA_PC_V1: &str = "usf.contract.pc.v1";
pub const SCHEMA_EC_V1: &str = "usf.contract.ec.v1";
pub const SCHEMA_AC_V1: &str = "usf.contract.ac.v1";
pub const SCHEMA_EVC_V1: &str = "usf.contract.evc.v1";
pub const SCHEMA_EVENT_V1: &str = "usf.event.v1";
pub const SCHEMA_LAB_MANIFEST_V1: &str = "usf.lab.manifest.v1";
pub const SCHEMA_POLICY_DECISION_V1: &str = "usf.contract.policy-decision.v1";
pub const SCHEMA_LIFECYCLE_TRANSITION_V1: &str = "usf.contract.lifecycle-transition.v1";
pub const SCHEMA_FS_POLICY_DECISION_V1: &str = "usf.contract.fs-policy-decision.v1";
pub const SCHEMA_FS_POLICY_REVOCATION_V1: &str = "usf.contract.fs-policy-revocation.v1";
pub const SCHEMA_EXECUTION_ISOLATION_PROFILE_V1: &str =
    "usf.contract.execution-isolation-profile.v1";
pub const SCHEMA_FS_OBJECT_DESCRIPTOR_V1: &str = "usf.contract.fs-object-descriptor.v1";
pub const SCHEMA_FS_CONTROLLED_EXCHANGE_V1: &str = "usf.contract.fs-controlled-exchange.v1";
pub const SCHEMA_FS_TEMPORARY_OBJECT_V1: &str = "usf.contract.fs-temporary-object.v1";
pub const SCHEMA_FS_CONFORMANCE_EVIDENCE_V1: &str = "usf.contract.fs-conformance-evidence.v1";
/// Versão fechada do contrato `AOS-IDENTITY-BINDING-001` (`P8` / `UCF-M04`).
pub const AOS_IDENTITY_BINDING_SCHEMA_VERSION: &str = "aos.ucf.identity-binding.v0.1";
/// Identificador normativo do contrato de vinculação de identidade (`P8`).
pub const AOS_IDENTITY_BINDING_CONTRACT_ID: &str = "AOS-IDENTITY-BINDING-001";
/// Versão fechada do contrato `AOS-CAUSALITY-001` (`P7-HLC` / `UCF-M07`).
pub const AOS_CAUSALITY_SCHEMA_VERSION: &str = "aos.ucf.causality.v0.1";
/// Identificador normativo do contrato de causalidade distribuída e HLC (`P7-HLC`).
pub const AOS_CAUSALITY_CONTRACT_ID: &str = "AOS-CAUSALITY-001";
/// Versão fechada do contrato `AOS-INTENT-001` (`P6` / `UCF-M17`).
pub const AOS_INTENT_SCHEMA_VERSION: &str = "aos.ucf.intent.v0.1";
/// Identificador normativo do contrato de intenção durável e outbox (`P6`).
pub const AOS_INTENT_CONTRACT_ID: &str = "AOS-INTENT-001";
/// Separador de domínio canônico para derivação determinística de `K_idem` (`AOS-INTENT-001` / `UCF-M17`).
pub const AOS_INTENT_K_IDEM_DOMAIN_SEPARATOR: &str = "ARKHE/AOS-INTENT/K_IDEM/v1";
/// `$id` imutável do contrato central `AOS-AUTH-001`.
pub const AOS_CORE_AUTH_CONTRACT_ID: &str =
    "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json";
/// `$id` imutável do contrato central `AOS-EFFECT-001`.
pub const AOS_CORE_EFFECT_CONTRACT_ID: &str =
    "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json";
/// `$id` imutável do contrato central `AOS-RECOVERY-001`.
pub const AOS_CORE_RECOVERY_CONTRACT_ID: &str =
    "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json";

pub use crate::security_contracts::{
    AttestorRole, BootMountMode, DevMountMode, EtcMountMode, FhsAccessOp, FhsAccessRequest,
    FhsCompatibilityState, FhsMountPolicy, FirmwarePasswordEvidence, HomeMountMode,
    LuksDiskEncryptionEvidence, OptMountMode, RootMountMode, SecureBootKernelEvidence,
    SecurityBaselineProfile, SecurityBaselineVerdict, SecurityControlAttestation,
    SecurityControlEvidence, SecurityControlId, SecurityControlState, SecurityControlVerdict,
    SecurityException, TmpMountMode, VarMountMode, FHS_COMPLEMENTARY_PATHS,
    FHS_DEV_MINIMAL_ALLOWLIST, MAX_SECURITY_EXCEPTION_DURATION_SECS, SCHEMA_SEC_ATTESTATION_V1,
    SCHEMA_SEC_BASELINE_PROFILE_V1, SCHEMA_SEC_BASELINE_VERDICT_V1, SCHEMA_SEC_EXCEPTION_V1,
};

/// Taxonomia de erros normativos *fail-closed* da Universal Systems Foundry.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum UsfError {
    #[error("ERR_INVALID_UTF8: entrada textual não é UTF-8 válido: {detail}")]
    InvalidUtf8 { detail: String },

    #[error("ERR_DUPLICATE_KEY: chave JSON duplicada rejeitada: '{key}'")]
    DuplicateKey { key: String },

    #[error("ERR_NON_FINITE_NUMBER: número não finito rejeitado: {detail}")]
    NonFiniteNumber { detail: String },

    #[error("ERR_CANONICALIZATION: falha de canonicalização: {detail}")]
    Canonicalization { detail: String },

    #[error("ERR_SCHEMA_VALIDATION: violação de schema fechado: {detail}")]
    SchemaValidation { detail: String },

    #[error("ERR_EPISTEMIC_VIOLATION: {detail}")]
    EpistemicViolation { detail: String },

    #[error("ERR_PORT_INCOMPATIBLE: {detail}")]
    PortIncompatible { detail: String },

    #[error("ERR_BUILD_GRAPH_CYCLE: ciclo detectado em G_build envolvendo {nodes:?}")]
    BuildGraphCycle { nodes: Vec<String> },

    #[error("ERR_UNDECLARED_RUNTIME_CYCLE: ciclo em G_runtime não declarado ou sem ordens explícitas: {detail}")]
    UndeclaredRuntimeCycle { detail: String },

    #[error("ERR_POLICY_DENIED: {detail}")]
    PolicyDenied { detail: String },

    #[error("ERR_LAB10_PRODUCTION_DENIED: {detail}")]
    Lab10ProductionDenied { detail: String },

    #[error("ERR_BROKER_REQUIRED: {detail}")]
    BrokerRequired { detail: String },

    #[error("ERR_IDEMPOTENCY_CONFLICT: chave '{key}' reutilizada com payload_digest distinto (esperado {expected_digest}, recebido {actual_digest})")]
    IdempotencyConflict {
        key: String,
        expected_digest: String,
        actual_digest: String,
    },

    #[error("ERR_LIFECYCLE_TRANSITION: transição inválida de {from:?} para {to:?}: {detail}")]
    LifecycleTransition {
        from: LifecycleState,
        to: LifecycleState,
        detail: String,
    },

    #[error("ERR_ARTIFACT_INTEGRITY: integridade violada para '{artifact_id}': {detail}")]
    ArtifactIntegrity { artifact_id: String, detail: String },

    #[error("ERR_ARTIFACT_NOT_FOUND: artefato '{digest}' não encontrado no Artifact Store")]
    ArtifactNotFound { digest: String },

    #[error("ERR_CASCADE_BLOCKED: composição bloqueada em cascata ({detail})")]
    CascadeBlocked { detail: String },

    #[error("ERR_RESOURCE_BUDGET: orçamento excede limites da zona {zone:?}: {detail}")]
    ResourceBudgetExceeded { zone: TrustZone, detail: String },

    #[error("ERR_FHS_MOUNT_DENIED: acesso FHS negado ({operation:?}) em '{path}': {detail}")]
    FhsMountDenied {
        path: String,
        operation: FhsAccessOp,
        detail: String,
    },

    #[error("ERR_NON_MONOTONIC_SEQUENCE: sequência não monotônica no stream '{stream_id}' (última={last_sequence:?}, recebida={received_sequence}): {detail}")]
    NonMonotonicSequence {
        stream_id: String,
        last_sequence: Option<u64>,
        received_sequence: u64,
        detail: String,
    },

    #[error("ERR_EXECUTION_TIMEOUT: execução '{execution_id}' excedeu timeout_ms ({elapsed_ms}ms > {timeout_ms}ms)")]
    ExecutionTimeout {
        execution_id: String,
        timeout_ms: u64,
        elapsed_ms: u64,
    },

    #[error("ERR_EXECUTION_FAILED: {detail}")]
    ExecutionFailed { detail: String },

    #[error("ECON_ISOLATION_VIOLATION: {detail}")]
    EconIsolationViolation { detail: String },

    #[error("BYPASS_ATTEMPT_DENIED: {detail}")]
    BypassAttemptDenied { detail: String },

    #[error("TARGET_AUTH_REJECTED: {detail}")]
    TargetAuthRejected { detail: String },

    #[error("REVOKED_AT_USE: capacidade '{capability_id}' revogada na W3C Bitstring Status List '{status_list_id}' (índice {bit_index}, sequência {sequence}): {detail}")]
    RevokedAtUse {
        capability_id: String,
        status_list_id: String,
        bit_index: u32,
        sequence: u64,
        detail: String,
    },

    #[error("LEDGER_PERSISTENCE_FAILURE: {detail}")]
    LedgerPersistenceFailure { detail: String },
}

impl UsfError {
    /// Mapeia os caminhos *fail-closed* de runtime para o código canônico literal P2 (`P4-R5`).
    #[must_use]
    pub fn p2_error_code(&self) -> Option<arkhe_os_wormgraph::P2FailClosedErrorCode> {
        use arkhe_os_wormgraph::P2FailClosedErrorCode;
        match self {
            Self::BypassAttemptDenied { .. } => Some(P2FailClosedErrorCode::BypassAttemptDenied),
            Self::TargetAuthRejected { .. } => Some(P2FailClosedErrorCode::TargetAuthRejected),
            Self::RevokedAtUse { .. } => Some(P2FailClosedErrorCode::RevokedAtUse),
            Self::EconIsolationViolation { .. } => {
                Some(P2FailClosedErrorCode::EconIsolationViolation)
            }
            Self::LedgerPersistenceFailure { .. } => {
                Some(P2FailClosedErrorCode::LedgerPersistenceFailure)
            }
            Self::BrokerRequired { detail } => {
                if detail.contains("revocation_epoch") || detail.contains("REVOKED") {
                    Some(P2FailClosedErrorCode::RevokedAtUse)
                } else {
                    Some(P2FailClosedErrorCode::BypassAttemptDenied)
                }
            }
            Self::CascadeBlocked { detail } => {
                if detail.contains("REVOKED")
                    || detail.contains("AUTHORIZATION_REVOKED")
                    || detail.contains("revog")
                {
                    Some(P2FailClosedErrorCode::RevokedAtUse)
                } else {
                    None
                }
            }
            Self::PolicyDenied { detail } => {
                if detail.contains("revocation_epoch")
                    || detail.contains("revogada")
                    || detail.contains("REVOKED")
                {
                    Some(P2FailClosedErrorCode::RevokedAtUse)
                } else if detail.contains("process_start_identity")
                    || detail.contains("target_resource")
                    || detail.contains("troca de parâmetros")
                    || detail.contains("divergência entre AosAuthDecision e AosDispatchRequest")
                    || detail.contains("reuso de PID")
                {
                    Some(P2FailClosedErrorCode::TargetAuthRejected)
                } else {
                    None
                }
            }
            Self::ExecutionFailed { detail } => {
                if detail.contains("AOS-EFFECT-E002")
                    || detail.contains("AOS-EFFECT-E009")
                    || detail.contains("INTENT_DURABLE")
                    || detail.contains("fsync")
                    || detail.contains("LEDGER_PERSISTENCE_FAILURE")
                {
                    Some(P2FailClosedErrorCode::LedgerPersistenceFailure)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    /// Serializa o erro *fail-closed* de runtime no envelope canônico P2 com código literal (`P4-R5`).
    #[must_use]
    pub fn to_p2_envelope(&self) -> Option<arkhe_os_wormgraph::P2FailClosedErrorEnvelope> {
        let code = self.p2_error_code()?;
        Some(arkhe_os_wormgraph::P2FailClosedErrorEnvelope {
            code,
            detail: self.to_string(),
        })
    }

    /// Converte o erro de runtime para a variante literal canônica P2 de [`UsfError`], quando aplicável.
    #[must_use]
    pub fn into_p2_canonical(self) -> Self {
        use arkhe_os_wormgraph::P2FailClosedErrorCode;
        let Some(code) = self.p2_error_code() else {
            return self;
        };
        if matches!(
            self,
            Self::BypassAttemptDenied { .. }
                | Self::TargetAuthRejected { .. }
                | Self::RevokedAtUse { .. }
                | Self::EconIsolationViolation { .. }
                | Self::LedgerPersistenceFailure { .. }
        ) {
            return self;
        }
        let detail = self.to_string();
        let stripped = detail
            .strip_prefix(&format!("{}: ", code.as_str()))
            .unwrap_or(&detail)
            .to_string();
        match code {
            P2FailClosedErrorCode::BypassAttemptDenied => {
                Self::BypassAttemptDenied { detail: stripped }
            }
            P2FailClosedErrorCode::TargetAuthRejected => {
                Self::TargetAuthRejected { detail: stripped }
            }
            P2FailClosedErrorCode::RevokedAtUse => Self::RevokedAtUse {
                capability_id: "unknown".to_string(),
                status_list_id: "runtime-revocation-epoch".to_string(),
                bit_index: 0,
                sequence: 0,
                detail: stripped,
            },
            P2FailClosedErrorCode::EconIsolationViolation => {
                Self::EconIsolationViolation { detail: stripped }
            }
            P2FailClosedErrorCode::LedgerPersistenceFailure => {
                Self::LedgerPersistenceFailure { detail: stripped }
            }
        }
    }
}

/// Planos arquiteturais da Universal Systems Foundry (`P0..P7`, `T`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Plane {
    P0,
    P1,
    P2,
    P3,
    P4,
    P5,
    P6,
    P7,
    T,
}

/// Zonas de confiança (`Z0..Z6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum TrustZone {
    Z0,
    Z1,
    Z2,
    Z3,
    Z4,
    Z5,
    Z6,
}

/// Escopo de execução / promoção avaliado pelo `Policy Engine`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ExecutionScope {
    Lab,
    Staging,
    Production,
}

/// Alegação epistêmica de um componente (`USF-I02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EpistemicClaim {
    Declared,
    Implemented,
    Verified,
}

/// Direção de uma porta tipada (`PC`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PortDirection {
    In,
    Out,
    Bidir,
}

/// Binding de transporte opcional para `PC`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TransportBinding {
    InProcessIpc,
    UnixSocket,
    Grpc,
    HttpLocal,
    FilePipe,
}

/// Política de egresso de rede no orçamento de execução (`EC`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum NetworkEgress {
    Deny,
    AllowlistOnly,
}

/// Modo de canonicalização declarado em `AC`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CanonicalizationMode {
    #[serde(rename = "RAW_BYTES")]
    RawBytes,
    #[serde(rename = "UTF8_NFC_TEXT")]
    Utf8NfcText,
    #[serde(rename = "UTF8_NFC_RFC8785_JCS")]
    Utf8NfcRfc8785Jcs,
}

/// Veredito normativo de evidência (`EVC`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EvidenceVerdict {
    Pass,
    Fail,
    Inconclusive,
    NotRun,
    Blocked,
    Invalid,
}

/// Estados do Lifecycle Contract (`LC`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum LifecycleState {
    Draft,
    Specified,
    Implemented,
    VerificationPending,
    Verified,
    Homologated,
    Blocked,
    Failed,
    Quarantined,
    Deprecated,
    Revoked,
}

/// Tipo de dependência entre laboratórios no manifesto (`H|S|I|B`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DependencyKind {
    /// Hard build dependency (`G_build`).
    H,
    /// Soft / runtime dependency (`G_runtime`).
    S,
    /// Interface / contract dependency.
    I,
    /// Build-time tooling dependency (`G_build`).
    B,
}

/// Erro diagnóstico *fail-closed* para validação de digests `sha256:<64 hex lowercase>`.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
pub enum Sha256DigestValidationError {
    #[error("formato inválido de digest SHA-256 (esperado sha256:<64 hex lowercase>)")]
    InvalidFormat,
    #[error("digest SHA-256 placeholder trivial/uniforme rejeitado (violação epistêmica USF-I02)")]
    TrivialPlaceholder,
}

/// Valida digest no formato `sha256:<64 hex lowercase>` e rejeita placeholders triviais/uniformes
/// (ex.: `sha256:0000...`, `sha256:aaaa...`, `sha256:ffff...`).
pub fn validate_sha256_digest(s: &str) -> Result<(), Sha256DigestValidationError> {
    let Some(hex_part) = s.strip_prefix("sha256:") else {
        return Err(Sha256DigestValidationError::InvalidFormat);
    };
    let bytes = hex_part.as_bytes();
    if bytes.len() != 64 || !bytes.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(Sha256DigestValidationError::InvalidFormat);
    }
    let first = bytes[0];
    if bytes.iter().all(|&b| b == first) {
        return Err(Sha256DigestValidationError::TrivialPlaceholder);
    }
    Ok(())
}

/// Identifica digests SHA-256 placeholder triviais no formato `sha256:<64 hex lowercase>`
/// compostos por 64 dígitos hexadecimais idênticos (ex.: `sha256:0000...`, `sha256:aaaa...`,
/// `sha256:ffff...`).
pub fn is_placeholder_sha256_digest(s: &str) -> bool {
    matches!(
        validate_sha256_digest(s),
        Err(Sha256DigestValidationError::TrivialPlaceholder)
    )
}

/// Valida digest no formato `sha256:<64 hex lowercase>` e rejeita placeholders triviais/uniformes.
pub fn is_valid_sha256_digest(s: &str) -> bool {
    validate_sha256_digest(s).is_ok()
}

/// Valida `component_id` conforme `^[a-z0-9][a-z0-9._-]{2,127}$`.
pub fn is_valid_component_id(s: &str) -> bool {
    let bytes = s.as_bytes();
    if !(3..=128).contains(&bytes.len()) {
        return false;
    }
    let first_ok = matches!(bytes[0], b'a'..=b'z' | b'0'..=b'9');
    let rest_ok = bytes[1..]
        .iter()
        .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'));
    first_ok && rest_ok
}

/// Catálogo fechado canônico dos 25 laboratórios da Universal Systems Foundry
/// (`LAB-01..LAB-25`) conforme Seção 5 da especificação arquitetural USF.
///
/// Cada entrada mapeia `(lab_id, dominio_oficial)` de forma unívoca e imutável.
pub const CANONICAL_LAB_CATALOG: [(&str, &str); 25] = [
    ("LAB-01", "Operating System"),
    ("LAB-02", "Database"),
    ("LAB-03", "Virtual Machine"),
    ("LAB-04", "Web Server"),
    ("LAB-05", "Game Engine"),
    ("LAB-06", "Compiler"),
    ("LAB-07", "Programming Language"),
    ("LAB-08", "Browser"),
    ("LAB-09", "Blockchain"),
    ("LAB-10", "Encryption Algorithm"),
    ("LAB-11", "CPU Emulator"),
    ("LAB-12", "File System"),
    ("LAB-13", "Container Runtime"),
    ("LAB-14", "Package Manager"),
    ("LAB-15", "Shell"),
    ("LAB-16", "Window Manager"),
    ("LAB-17", "GUI Toolkit"),
    ("LAB-18", "Text Editor"),
    ("LAB-19", "IDE"),
    ("LAB-20", "Version Control System"),
    ("LAB-21", "Network Protocol"),
    ("LAB-22", "OS Kernel in Assembly"),
    ("LAB-23", "Scheduler"),
    ("LAB-24", "Memory Allocator"),
    ("LAB-25", "Hypervisor"),
];

/// Retorna o domínio oficial de um `lab_id` no catálogo fechado `CANONICAL_LAB_CATALOG`.
#[must_use]
pub fn canonical_lab_domain(lab_id: &str) -> Option<&'static str> {
    CANONICAL_LAB_CATALOG
        .iter()
        .find_map(|(id, domain)| (*id == lab_id).then_some(*domain))
}

/// Valida de forma *fail-closed* que `lab_id` existe no catálogo canônico `LAB-01..LAB-25`
/// e corresponde exatamente ao domínio oficial esperado (`expected_domain`).
pub fn validate_lab_domain(lab_id: &str, expected_domain: &str) -> Result<(), UsfError> {
    let Some(actual_domain) = canonical_lab_domain(lab_id) else {
        return Err(UsfError::SchemaValidation {
            detail: format!("lab_id '{lab_id}' não pertence ao catálogo canônico LAB-01..LAB-25"),
        });
    };
    if actual_domain != expected_domain {
        return Err(UsfError::SchemaValidation {
            detail: format!(
                "domínio divergente para '{lab_id}': catálogo canônico define '{actual_domain}', recebido '{expected_domain}'"
            ),
        });
    }
    Ok(())
}

/// Valida `lab_id` conforme `^LAB-(0[1-9]|1[0-9]|2[0-5])$` usando `CANONICAL_LAB_CATALOG`.
pub fn is_valid_lab_id(s: &str) -> bool {
    canonical_lab_domain(s).is_some()
}

/// Contrato de Porta (`PC`, `usf.contract.pc.v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortContract {
    pub schema_version: String,
    pub port_id: String,
    pub direction: PortDirection,
    pub port_type: String,
    pub schema_ref: String,
    pub version_range: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport_binding: Option<TransportBinding>,
}

impl PortContract {
    pub fn validate(&self) -> Result<(), UsfError> {
        if self.schema_version != SCHEMA_PC_V1 {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "PC.schema_version esperado '{SCHEMA_PC_V1}', recebido '{}'",
                    self.schema_version
                ),
            });
        }
        if self.port_id.trim().is_empty() {
            return Err(UsfError::SchemaValidation {
                detail: "PC.port_id não pode ser vazio".to_string(),
            });
        }
        if self.port_type.trim().is_empty() {
            return Err(UsfError::SchemaValidation {
                detail: "PC.port_type não pode ser vazio".to_string(),
            });
        }
        if !is_valid_sha256_digest(&self.schema_ref) {
            return Err(UsfError::SchemaValidation {
                detail: format!("PC.schema_ref inválido: '{}'", self.schema_ref),
            });
        }
        VersionReq::parse(&self.version_range).map_err(|err| UsfError::SchemaValidation {
            detail: format!(
                "PC.version_range SemVer inválido '{}': {err}",
                self.version_range
            ),
        })?;
        Ok(())
    }
}

/// Verifica compatibilidade de direção entre duas portas (`OUT <-> IN/BIDIR`, `IN <-> OUT/BIDIR`).
pub fn directions_compatible(a: PortDirection, b: PortDirection) -> bool {
    matches!(
        (a, b),
        (PortDirection::Out, PortDirection::In | PortDirection::Bidir)
            | (PortDirection::In, PortDirection::Out | PortDirection::Bidir)
            | (
                PortDirection::Bidir,
                PortDirection::In | PortDirection::Out | PortDirection::Bidir
            )
    )
}

/// Verifica se dois intervalos SemVer possuem interseção não vazia (`SemVerIntersect`).
pub fn semver_ranges_intersect(range_a: &str, range_b: &str) -> Result<bool, UsfError> {
    let req_a = VersionReq::parse(range_a).map_err(|err| UsfError::SchemaValidation {
        detail: format!("intervalo SemVer inválido '{range_a}': {err}"),
    })?;
    let req_b = VersionReq::parse(range_b).map_err(|err| UsfError::SchemaValidation {
        detail: format!("intervalo SemVer inválido '{range_b}': {err}"),
    })?;

    let mut candidates = vec![
        Version::new(0, 0, 0),
        Version::new(0, 0, 1),
        Version::new(0, 1, 0),
        Version::new(1, 0, 0),
        Version::new(1_000_000, 0, 0),
    ];

    for req in [&req_a, &req_b] {
        for comp in &req.comparators {
            let maj = comp.major;
            let min = comp.minor.unwrap_or(0);
            let pat = comp.patch.unwrap_or(0);
            candidates.push(Version::new(maj, min, pat));
            candidates.push(Version::new(maj, min, pat.saturating_add(1)));
            if pat > 0 {
                candidates.push(Version::new(maj, min, pat - 1));
            }
            candidates.push(Version::new(maj, min.saturating_add(1), 0));
            if min > 0 {
                candidates.push(Version::new(maj, min - 1, 0));
            }
            candidates.push(Version::new(maj.saturating_add(1), 0, 0));
            if maj > 0 {
                candidates.push(Version::new(maj - 1, 0, 0));
            }
        }
    }

    Ok(candidates
        .iter()
        .any(|ver| req_a.matches(ver) && req_b.matches(ver)))
}

/// Verifica a regra normativa `USF-PC-COMPAT`:
/// `DirectionCompatible ∧ (port_type ==) ∧ SchemaCompatible ∧ SemVerIntersect ∧ PolicyAllowed`.
pub fn check_port_compatibility(
    a: &PortContract,
    b: &PortContract,
    policy_allowed: bool,
) -> Result<(), UsfError> {
    a.validate()?;
    b.validate()?;
    if !directions_compatible(a.direction, b.direction) {
        return Err(UsfError::PortIncompatible {
            detail: format!(
                "direções incompatíveis entre '{}' ({:?}) e '{}' ({:?})",
                a.port_id, a.direction, b.port_id, b.direction
            ),
        });
    }
    if a.port_type != b.port_type {
        return Err(UsfError::PortIncompatible {
            detail: format!(
                "port_type incompatível entre '{}' ('{}') e '{}' ('{}')",
                a.port_id, a.port_type, b.port_id, b.port_type
            ),
        });
    }
    if a.schema_ref != b.schema_ref {
        return Err(UsfError::PortIncompatible {
            detail: format!(
                "schema_ref incompatível entre '{}' ('{}') e '{}' ('{}')",
                a.port_id, a.schema_ref, b.port_id, b.schema_ref
            ),
        });
    }
    if !semver_ranges_intersect(&a.version_range, &b.version_range)? {
        return Err(UsfError::PortIncompatible {
            detail: format!(
                "intervalos SemVer disjuntos entre '{}' ('{}') e '{}' ('{}')",
                a.port_id, a.version_range, b.port_id, b.version_range
            ),
        });
    }
    if !policy_allowed {
        return Err(UsfError::PortIncompatible {
            detail: format!(
                "política bloqueou a ligação entre '{}' e '{}'",
                a.port_id, b.port_id
            ),
        });
    }
    Ok(())
}

/// Verifica se a direção da porta substituta preserva compatibilidade com a porta original (`USF-I16`).
fn replacement_direction_compatible(existing: PortDirection, replacement: PortDirection) -> bool {
    match existing {
        PortDirection::In => matches!(replacement, PortDirection::In | PortDirection::Bidir),
        PortDirection::Out => matches!(replacement, PortDirection::Out | PortDirection::Bidir),
        PortDirection::Bidir => replacement == PortDirection::Bidir,
    }
}

/// Valida *fail-closed* se `replacement` pode substituir `existing` preservando todas as
/// garantias de `PortContract` (`PC`) — invariante `USF-I16`.
pub fn check_component_substitution(
    existing: &UniversalComponentContract,
    replacement: &UniversalComponentContract,
    evidences: &[EvidenceContract],
) -> Result<(), UsfError> {
    existing.validate(evidences)?;
    replacement.validate(evidences)?;

    for req_port in &existing.ports {
        let Some(rep_port) = replacement
            .ports
            .iter()
            .find(|p| p.port_id == req_port.port_id)
        else {
            return Err(UsfError::PortIncompatible {
                detail: format!(
                    "substituição de '{}' por '{}' removeu a porta obrigatória '{}' (USF-I16)",
                    existing.component_id, replacement.component_id, req_port.port_id
                ),
            });
        };

        if !replacement_direction_compatible(req_port.direction, rep_port.direction) {
            return Err(UsfError::PortIncompatible {
                detail: format!(
                    "porta '{}' na substituição '{}' possui direção incompatível ({:?} vs {:?}) (USF-I16)",
                    req_port.port_id,
                    replacement.component_id,
                    rep_port.direction,
                    req_port.direction
                ),
            });
        }

        if rep_port.port_type != req_port.port_type {
            return Err(UsfError::PortIncompatible {
                detail: format!(
                    "porta '{}' na substituição '{}' alterou port_type ('{}' vs '{}') (USF-I16)",
                    req_port.port_id,
                    replacement.component_id,
                    rep_port.port_type,
                    req_port.port_type
                ),
            });
        }

        if rep_port.schema_ref != req_port.schema_ref {
            return Err(UsfError::PortIncompatible {
                detail: format!(
                    "porta '{}' na substituição '{}' alterou schema_ref ('{}' vs '{}') (USF-I16)",
                    req_port.port_id,
                    replacement.component_id,
                    rep_port.schema_ref,
                    req_port.schema_ref
                ),
            });
        }

        if !semver_ranges_intersect(&req_port.version_range, &rep_port.version_range)? {
            return Err(UsfError::PortIncompatible {
                detail: format!(
                    "porta '{}' na substituição '{}' possui version_range disjunto ('{}' vs '{}') (USF-I16)",
                    req_port.port_id,
                    replacement.component_id,
                    rep_port.version_range,
                    req_port.version_range
                ),
            });
        }

        if req_port.transport_binding.is_some()
            && rep_port.transport_binding != req_port.transport_binding
        {
            return Err(UsfError::PortIncompatible {
                detail: format!(
                    "porta '{}' na substituição '{}' alterou transport_binding ({:?} vs {:?}) (USF-I16)",
                    req_port.port_id,
                    replacement.component_id,
                    rep_port.transport_binding,
                    req_port.transport_binding
                ),
            });
        }
    }

    Ok(())
}

/// Contrato Universal de Componente (`UCC`, `usf.contract.ucc.v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UniversalComponentContract {
    pub schema_version: String,
    pub component_id: String,
    pub lab_id: String,
    pub plane: Plane,
    pub version: String,
    pub epistemic_claim: EpistemicClaim,
    pub ports: Vec<PortContract>,
    pub requested_permissions: Vec<String>,
    pub artifact_ref: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_decision_ref: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_refs: Vec<String>,
}

impl UniversalComponentContract {
    /// Valida o schema fechado e a regra epistêmica *fail-closed* `USF-I02`.
    pub fn validate(&self, evidences: &[EvidenceContract]) -> Result<(), UsfError> {
        if self.schema_version != SCHEMA_UCC_V1 {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "UCC.schema_version esperado '{SCHEMA_UCC_V1}', recebido '{}'",
                    self.schema_version
                ),
            });
        }
        if !is_valid_component_id(&self.component_id) {
            return Err(UsfError::SchemaValidation {
                detail: format!("UCC.component_id inválido: '{}'", self.component_id),
            });
        }
        if !is_valid_lab_id(&self.lab_id) {
            return Err(UsfError::SchemaValidation {
                detail: format!("UCC.lab_id inválido: '{}'", self.lab_id),
            });
        }
        Version::parse(&self.version).map_err(|err| UsfError::SchemaValidation {
            detail: format!("UCC.version SemVer inválido '{}': {err}", self.version),
        })?;
        if !is_valid_sha256_digest(&self.artifact_ref) {
            return Err(UsfError::SchemaValidation {
                detail: format!("UCC.artifact_ref inválido: '{}'", self.artifact_ref),
            });
        }
        if let Some(ref pd_ref) = self.policy_decision_ref {
            if !is_valid_sha256_digest(pd_ref) {
                return Err(UsfError::SchemaValidation {
                    detail: format!("UCC.policy_decision_ref inválido: '{pd_ref}'"),
                });
            }
        }
        for port in &self.ports {
            port.validate()?;
        }

        // Regra fail-closed USF-I02
        if self.epistemic_claim == EpistemicClaim::Verified {
            if self.evidence_refs.is_empty() {
                return Err(UsfError::EpistemicViolation {
                    detail: format!(
                        "componente '{}' declarou VERIFIED com evidence_refs vazio (USF-I02)",
                        self.component_id
                    ),
                });
            }
            for ev_ref in &self.evidence_refs {
                let Some(evc) = evidences.iter().find(|e| &e.evidence_id == ev_ref) else {
                    return Err(UsfError::EpistemicViolation {
                        detail: format!(
                            "evidência '{ev_ref}' referenciada por '{}' não encontrada (USF-I02)",
                            self.component_id
                        ),
                    });
                };
                evc.validate()?;
                if evc.verdict != EvidenceVerdict::Pass {
                    return Err(UsfError::EpistemicViolation {
                        detail: format!(
                            "evidência '{ev_ref}' possui veredito {:?} (exigido PASS) (USF-I02)",
                            evc.verdict
                        ),
                    });
                }
                if evc.subject_artifact_digest != self.artifact_ref {
                    return Err(UsfError::EpistemicViolation {
                        detail: format!(
                            "evidência '{ev_ref}' aponta para '{}', divergindo de artifact_ref '{}' (USF-I02)",
                            evc.subject_artifact_digest, self.artifact_ref
                        ),
                    });
                }
            }
        }

        Ok(())
    }
}

/// Orçamento de recursos para `ExecutionContract` (`EC`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceBudget {
    pub cpu_millicores: u32,
    pub memory_mib: u32,
    pub disk_mib: u32,
    pub network_egress: NetworkEgress,
}

impl ResourceBudget {
    pub fn validate(&self) -> Result<(), UsfError> {
        if self.cpu_millicores < 10 {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "EC.resource_budget.cpu_millicores deve ser >= 10, recebido {}",
                    self.cpu_millicores
                ),
            });
        }
        if self.memory_mib < 16 {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "EC.resource_budget.memory_mib deve ser >= 16, recebido {}",
                    self.memory_mib
                ),
            });
        }
        Ok(())
    }
}

/// Contrato de Execução (`EC`, `usf.contract.ec.v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionContract {
    pub schema_version: String,
    pub execution_id: String,
    pub broker_id: String,
    pub component_ref: String,
    pub trust_zone: TrustZone,
    pub idempotency_key: String,
    pub resource_budget: ResourceBudget,
    pub fhs_mount_policy: FhsMountPolicy,
    pub timeout_ms: u64,
    pub fail_closed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broker_attestation: Option<String>,
}

impl ExecutionContract {
    pub fn validate(&self) -> Result<(), UsfError> {
        if self.schema_version != SCHEMA_EC_V1 {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "EC.schema_version esperado '{SCHEMA_EC_V1}', recebido '{}'",
                    self.schema_version
                ),
            });
        }
        if self.execution_id.trim().is_empty() || self.broker_id.trim().is_empty() {
            return Err(UsfError::SchemaValidation {
                detail: "EC.execution_id e EC.broker_id são obrigatórios".to_string(),
            });
        }
        if !is_valid_sha256_digest(&self.component_ref) {
            return Err(UsfError::SchemaValidation {
                detail: format!("EC.component_ref inválido: '{}'", self.component_ref),
            });
        }
        if !(16..=128).contains(&self.idempotency_key.len()) {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "EC.idempotency_key deve ter entre 16 e 128 caracteres, recebido {}",
                    self.idempotency_key.len()
                ),
            });
        }
        self.resource_budget.validate()?;
        self.fhs_mount_policy.validate(self.trust_zone)?;
        if !(1..=3_600_000).contains(&self.timeout_ms) {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "EC.timeout_ms deve estar em 1..=3600000, recebido {}",
                    self.timeout_ms
                ),
            });
        }
        if !self.fail_closed {
            return Err(UsfError::SchemaValidation {
                detail: "EC.fail_closed deve ser estritamente true".to_string(),
            });
        }
        Ok(())
    }
}

/// Contrato de Artefato (`AC`, `usf.contract.ac.v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactContract {
    pub schema_version: String,
    pub artifact_id: String,
    pub content_digest: String,
    pub canonicalization: CanonicalizationMode,
    pub media_type: String,
    pub size_bytes: u64,
    pub producer_component_id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub input_digests: Vec<String>,
    pub created_at_utc: String,
}

impl ArtifactContract {
    pub fn validate(&self) -> Result<(), UsfError> {
        if self.schema_version != SCHEMA_AC_V1 {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "AC.schema_version esperado '{SCHEMA_AC_V1}', recebido '{}'",
                    self.schema_version
                ),
            });
        }
        if self.artifact_id.trim().is_empty()
            || self.media_type.trim().is_empty()
            || self.created_at_utc.trim().is_empty()
        {
            return Err(UsfError::SchemaValidation {
                detail: "AC.artifact_id, media_type e created_at_utc são obrigatórios".to_string(),
            });
        }
        if !is_valid_sha256_digest(&self.content_digest) {
            return Err(UsfError::SchemaValidation {
                detail: format!("AC.content_digest inválido: '{}'", self.content_digest),
            });
        }
        if !is_valid_component_id(&self.producer_component_id) {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "AC.producer_component_id inválido: '{}'",
                    self.producer_component_id
                ),
            });
        }
        for digest in &self.input_digests {
            if !is_valid_sha256_digest(digest) {
                return Err(UsfError::SchemaValidation {
                    detail: format!("AC.input_digests contém digest inválido: '{digest}'"),
                });
            }
        }
        Ok(())
    }
}

/// Escopo de uma evidência (`EVC.scope`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceScope {
    pub lab_id: String,
    pub environment: String,
    pub constraints: Vec<String>,
}

/// Contrato de Evidência (`EVC`, `usf.contract.evc.v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceContract {
    pub schema_version: String,
    pub evidence_id: String,
    pub subject_artifact_digest: String,
    pub scope: EvidenceScope,
    pub verdict: EvidenceVerdict,
    pub check_id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifact_refs: Vec<String>,
    pub no_auto_generalization: bool,
    pub observed_at_utc: String,
}

impl EvidenceContract {
    pub fn validate(&self) -> Result<(), UsfError> {
        if self.schema_version != SCHEMA_EVC_V1 {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "EVC.schema_version esperado '{SCHEMA_EVC_V1}', recebido '{}'",
                    self.schema_version
                ),
            });
        }
        if self.evidence_id.trim().is_empty()
            || self.check_id.trim().is_empty()
            || self.observed_at_utc.trim().is_empty()
        {
            return Err(UsfError::SchemaValidation {
                detail: "EVC.evidence_id, check_id e observed_at_utc são obrigatórios".to_string(),
            });
        }
        if !is_valid_sha256_digest(&self.subject_artifact_digest) {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "EVC.subject_artifact_digest inválido: '{}'",
                    self.subject_artifact_digest
                ),
            });
        }
        if !is_valid_lab_id(&self.scope.lab_id) {
            return Err(UsfError::SchemaValidation {
                detail: format!("EVC.scope.lab_id inválido: '{}'", self.scope.lab_id),
            });
        }
        if self.scope.environment.trim().is_empty() {
            return Err(UsfError::SchemaValidation {
                detail: "EVC.scope.environment não pode ser vazio".to_string(),
            });
        }
        for digest in &self.artifact_refs {
            if !is_valid_sha256_digest(digest) {
                return Err(UsfError::SchemaValidation {
                    detail: format!("EVC.artifact_refs contém digest inválido: '{digest}'"),
                });
            }
        }
        if !self.no_auto_generalization {
            return Err(UsfError::SchemaValidation {
                detail: "EVC.no_auto_generalization deve ser estritamente true".to_string(),
            });
        }
        Ok(())
    }
}

/// Registro de ciclo de vida (`LC`) com máquina de estados *fail-closed* e
/// invalidação automática em caso de mutação de 1 byte após `VERIFIED`/`HOMOLOGATED`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LifecycleRecord {
    pub subject_id: String,
    pub artifact_digest: String,
    pub state: LifecycleState,
    pub history: Vec<LifecycleState>,
}

impl LifecycleRecord {
    pub fn new(subject_id: impl Into<String>, artifact_digest: impl Into<String>) -> Self {
        Self {
            subject_id: subject_id.into(),
            artifact_digest: artifact_digest.into(),
            state: LifecycleState::Draft,
            history: vec![LifecycleState::Draft],
        }
    }

    /// Retorna `true` se o estado atual bloqueia execução ou composição (`REVOKED` ou `QUARANTINED`).
    pub fn is_cascade_blocked(&self) -> bool {
        matches!(
            self.state,
            LifecycleState::Revoked | LifecycleState::Quarantined
        )
    }

    /// Realiza transição *fail-closed* de estado com guardas explícitas.
    pub fn transition(
        &mut self,
        to: LifecycleState,
        evidence: Option<&EvidenceContract>,
    ) -> Result<(), UsfError> {
        let from = self.state;
        if from == LifecycleState::Revoked {
            return Err(UsfError::LifecycleTransition {
                from,
                to,
                detail: "estado REVOKED é terminal e irreversível".to_string(),
            });
        }

        let allowed = matches!(
            (from, to),
            (LifecycleState::Draft, LifecycleState::Specified)
                | (LifecycleState::Specified, LifecycleState::Implemented)
                | (
                    LifecycleState::Implemented,
                    LifecycleState::VerificationPending
                )
                | (
                    LifecycleState::VerificationPending,
                    LifecycleState::Verified
                )
                | (LifecycleState::VerificationPending, LifecycleState::Failed)
                | (LifecycleState::Verified, LifecycleState::Homologated)
                | (LifecycleState::Failed, LifecycleState::Implemented)
                | (LifecycleState::Blocked, LifecycleState::Implemented)
                | (LifecycleState::Quarantined, LifecycleState::Implemented)
                | (LifecycleState::Verified, LifecycleState::Deprecated)
                | (LifecycleState::Homologated, LifecycleState::Deprecated)
                | (
                    _,
                    LifecycleState::Blocked | LifecycleState::Quarantined | LifecycleState::Revoked
                )
        );

        if !allowed {
            return Err(UsfError::LifecycleTransition {
                from,
                to,
                detail: "transição não permitida pela máquina de estados LC".to_string(),
            });
        }

        if to == LifecycleState::Verified {
            let Some(evc) = evidence else {
                return Err(UsfError::LifecycleTransition {
                    from,
                    to,
                    detail: "transição para VERIFIED exige EVC PASS para o mesmo artifact_digest"
                        .to_string(),
                });
            };
            evc.validate()?;
            if evc.verdict != EvidenceVerdict::Pass
                || evc.subject_artifact_digest != self.artifact_digest
            {
                return Err(UsfError::LifecycleTransition {
                    from,
                    to,
                    detail: "EVC fornecida não é PASS ou diverge do artifact_digest atual"
                        .to_string(),
                });
            }
        }

        self.state = to;
        self.history.push(to);
        Ok(())
    }

    /// Regra anti-regressão: qualquer alteração (mesmo 1 byte) no `content_digest` após
    /// `VERIFIED` ou `HOMOLOGATED` invalida automaticamente o estado e retorna para `IMPLEMENTED`.
    pub fn observe_artifact_digest(&mut self, new_digest: &str) -> bool {
        if self.artifact_digest == new_digest {
            return false;
        }
        self.artifact_digest = new_digest.to_string();
        if matches!(
            self.state,
            LifecycleState::Verified | LifecycleState::Homologated
        ) {
            self.state = LifecycleState::Implemented;
            self.history.push(LifecycleState::Implemented);
            return true;
        }
        false
    }
}

/// Contrato fechado de transição de ciclo de vida (`usf.contract.lifecycle-transition.v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LifecycleTransition {
    pub schema_version: String,
    pub subject_id: String,
    pub artifact_digest: String,
    pub from_state: LifecycleState,
    pub to_state: LifecycleState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence_ref: Option<String>,
    pub actor_identity: String,
    pub transitioned_at_utc: String,
    pub reason: String,
}

impl LifecycleTransition {
    /// Valida *fail-closed* o contrato fechado `LifecycleTransition`.
    pub fn validate(&self) -> Result<(), UsfError> {
        if self.schema_version != SCHEMA_LIFECYCLE_TRANSITION_V1 {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "LifecycleTransition.schema_version esperado '{SCHEMA_LIFECYCLE_TRANSITION_V1}', recebido '{}'",
                    self.schema_version
                ),
            });
        }
        if self.subject_id.trim().is_empty()
            || self.actor_identity.trim().is_empty()
            || self.reason.trim().is_empty()
        {
            return Err(UsfError::SchemaValidation {
                detail: "LifecycleTransition.subject_id, actor_identity e reason são obrigatórios"
                    .to_string(),
            });
        }
        if !is_valid_sha256_digest(&self.artifact_digest) {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "LifecycleTransition.artifact_digest inválido: '{}'",
                    self.artifact_digest
                ),
            });
        }
        parse_utc_timestamp(&self.transitioned_at_utc)?;
        if self.from_state == LifecycleState::Revoked {
            return Err(UsfError::LifecycleTransition {
                from: self.from_state,
                to: self.to_state,
                detail: "estado REVOKED é terminal e irreversível".to_string(),
            });
        }
        if self.to_state == LifecycleState::Verified {
            match self.evidence_ref.as_deref() {
                Some(reference) if !reference.trim().is_empty() => {}
                _ => {
                    return Err(UsfError::LifecycleTransition {
                        from: self.from_state,
                        to: self.to_state,
                        detail: "transição para VERIFIED exige evidence_ref não vazia (USF-I02)"
                            .to_string(),
                    });
                }
            }
        }
        Ok(())
    }
}

/// Envelope de Evento normativo (`usf.event.v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventEnvelope {
    pub schema_version: String,
    pub event_id: String,
    pub idempotency_key: String,
    pub sequence_no: u64,
    pub causation_id: String,
    pub producer_identity: String,
    pub occurred_at_utc: String,
    pub payload_digest: String,
}

impl EventEnvelope {
    pub fn validate(&self) -> Result<(), UsfError> {
        if self.schema_version != SCHEMA_EVENT_V1 {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "EventEnvelope.schema_version esperado '{SCHEMA_EVENT_V1}', recebido '{}'",
                    self.schema_version
                ),
            });
        }
        if self.event_id.trim().is_empty()
            || self.causation_id.trim().is_empty()
            || self.producer_identity.trim().is_empty()
            || self.occurred_at_utc.trim().is_empty()
        {
            return Err(UsfError::SchemaValidation {
                detail: "campos obrigatórios do EventEnvelope não podem ser vazios".to_string(),
            });
        }
        if !(16..=128).contains(&self.idempotency_key.len()) {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "EventEnvelope.idempotency_key deve ter 16..=128 caracteres, recebido {}",
                    self.idempotency_key.len()
                ),
            });
        }
        if !is_valid_sha256_digest(&self.payload_digest) {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "EventEnvelope.payload_digest inválido: '{}'",
                    self.payload_digest
                ),
            });
        }
        Ok(())
    }
}

/// Registro determinístico de idempotência para `EventEnvelope` e `ExecutionBroker`.
#[derive(Debug, Clone, Default)]
pub struct IdempotencyLedger<T> {
    entries: BTreeMap<String, (String, T)>,
}

impl<T: Clone> IdempotencyLedger<T> {
    pub fn new() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Executa `op` apenas se `idempotency_key` for inédita.
    /// - Mesma chave + mesmo `payload_digest` => retorna resultado anterior sem reexecutar.
    /// - Mesma chave + `payload_digest` distinto => `ERR_IDEMPOTENCY_CONFLICT`.
    pub fn execute_once<F>(
        &mut self,
        idempotency_key: &str,
        payload_digest: &str,
        op: F,
    ) -> Result<(T, bool), UsfError>
    where
        F: FnOnce() -> Result<T, UsfError>,
    {
        if let Some((stored_digest, cached)) = self.entries.get(idempotency_key) {
            if stored_digest == payload_digest {
                return Ok((cached.clone(), true));
            }
            return Err(UsfError::IdempotencyConflict {
                key: idempotency_key.to_string(),
                expected_digest: stored_digest.clone(),
                actual_digest: payload_digest.to_string(),
            });
        }
        let outcome = op()?;
        self.entries.insert(
            idempotency_key.to_string(),
            (payload_digest.to_string(), outcome.clone()),
        );
        Ok((outcome, false))
    }
}

/// Dependência declarada em `LabManifest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LabDependency {
    pub target_lab: String,
    pub kind: DependencyKind,
    pub version_range: String,
}

/// Política explícita de ciclos de runtime (`S`) em `LabManifest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeCycleSpec {
    pub allowed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_cycle_policy: Option<String>,
    #[serde(default)]
    pub startup_order: Vec<String>,
    #[serde(default)]
    pub shutdown_order: Vec<String>,
}

/// Manifesto de Laboratório (`usf.lab.manifest.v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LabManifest {
    pub schema_version: String,
    pub lab_id: String,
    pub name: String,
    pub plane: Plane,
    pub trust_zone: TrustZone,
    pub production_crypto_allowed: bool,
    pub fhs_mount_policy: FhsMountPolicy,
    #[serde(default)]
    pub dependencies: Vec<LabDependency>,
    pub runtime_cycles: RuntimeCycleSpec,
    pub ucc_ref: String,
}

impl LabManifest {
    pub fn validate(&self) -> Result<(), UsfError> {
        if self.schema_version != SCHEMA_LAB_MANIFEST_V1 {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "LabManifest.schema_version esperado '{SCHEMA_LAB_MANIFEST_V1}', recebido '{}'",
                    self.schema_version
                ),
            });
        }
        if !is_valid_lab_id(&self.lab_id) {
            return Err(UsfError::SchemaValidation {
                detail: format!("LabManifest.lab_id inválido: '{}'", self.lab_id),
            });
        }
        if self.name.trim().is_empty() {
            return Err(UsfError::SchemaValidation {
                detail: "LabManifest.name não pode ser vazio".to_string(),
            });
        }
        if self.lab_id == "LAB-10" && self.production_crypto_allowed {
            return Err(UsfError::Lab10ProductionDenied {
                detail: "LAB-10 exige production_crypto_allowed == false (USF-I10)".to_string(),
            });
        }
        if !is_valid_sha256_digest(&self.ucc_ref) {
            return Err(UsfError::SchemaValidation {
                detail: format!("LabManifest.ucc_ref inválido: '{}'", self.ucc_ref),
            });
        }
        self.fhs_mount_policy.validate(self.trust_zone)?;
        for dep in &self.dependencies {
            if !is_valid_lab_id(&dep.target_lab) {
                return Err(UsfError::SchemaValidation {
                    detail: format!(
                        "LabManifest.dependencies.target_lab inválido: '{}'",
                        dep.target_lab
                    ),
                });
            }
            VersionReq::parse(&dep.version_range).map_err(|err| UsfError::SchemaValidation {
                detail: format!(
                    "LabManifest.dependencies.version_range inválido '{}': {err}",
                    dep.version_range
                ),
            })?;
        }
        Ok(())
    }
}

// ============================================================================
// Baseline normativo USF-SEC-HARDENING-BASELINE-v0.1
// ============================================================================

/// Analisa um timestamp UTC estrito no formato RFC 3339 (`YYYY-MM-DDTHH:MM:SS[.fff...]Z`)
/// e retorna `(segundos_desde_epoch, nanossegundos)` para comparação determinística *fail-closed*.
pub fn parse_utc_timestamp(ts: &str) -> Result<(i64, u32), UsfError> {
    let invalid = || UsfError::SchemaValidation {
        detail: format!("timestamp UTC RFC 3339 inválido: '{ts}'"),
    };

    let core = ts.strip_suffix('Z').ok_or_else(invalid)?;
    let (datetime_part, frac_nanos) = match core.split_once('.') {
        Some((dt, frac)) => {
            if frac.is_empty() || frac.len() > 9 || !frac.bytes().all(|b| b.is_ascii_digit()) {
                return Err(invalid());
            }
            let mut padded = frac.to_string();
            while padded.len() < 9 {
                padded.push('0');
            }
            let nanos = padded.parse::<u32>().map_err(|_| invalid())?;
            (dt, nanos)
        }
        None => (core, 0),
    };

    if datetime_part.len() != 19 {
        return Err(invalid());
    }
    let bytes = datetime_part.as_bytes();
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return Err(invalid());
    }

    let year: i64 = datetime_part[0..4].parse().map_err(|_| invalid())?;
    let month: u32 = datetime_part[5..7].parse().map_err(|_| invalid())?;
    let day: u32 = datetime_part[8..10].parse().map_err(|_| invalid())?;
    let hour: u32 = datetime_part[11..13].parse().map_err(|_| invalid())?;
    let minute: u32 = datetime_part[14..16].parse().map_err(|_| invalid())?;
    let second: u32 = datetime_part[17..19].parse().map_err(|_| invalid())?;

    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(invalid());
    }

    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => return Err(invalid()),
    };
    if day == 0 || day > max_day {
        return Err(invalid());
    }

    // Conversão civil -> dias desde 1970-01-01 (algoritmo de Howard Hinnant).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(month);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days_since_epoch = era * 146_097 + doe - 719_468;

    let secs = days_since_epoch * 86_400
        + i64::from(hour) * 3_600
        + i64::from(minute) * 60
        + i64::from(second);

    Ok((secs, frac_nanos))
}

// ============================================================================
// Contratos Fechados — USF-FILESYSTEM-HIERARCHY-CONTRACT-v0.2
// ============================================================================

/// Catálogo fechado das 19 operações normativas de sistema de arquivos (`v0.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum FsOperation {
    #[serde(rename = "fs.object.create")]
    ObjectCreate,
    #[serde(rename = "fs.object.read")]
    ObjectRead,
    #[serde(rename = "fs.object.write")]
    ObjectWrite,
    #[serde(rename = "fs.object.delete")]
    ObjectDelete,
    #[serde(rename = "fs.object.publish")]
    ObjectPublish,
    #[serde(rename = "fs.object.resolve")]
    ObjectResolve,
    #[serde(rename = "fs.object.project")]
    ObjectProject,
    #[serde(rename = "fs.exchange.create")]
    ExchangeCreate,
    #[serde(rename = "fs.exchange.commit")]
    ExchangeCommit,
    #[serde(rename = "fs.exchange.cancel")]
    ExchangeCancel,
    #[serde(rename = "fs.evidence.append")]
    EvidenceAppend,
    #[serde(rename = "fs.evidence.resolve")]
    EvidenceResolve,
    #[serde(rename = "fs.evidence.retention.evaluate")]
    EvidenceRetentionEvaluate,
    #[serde(rename = "fs.temporary.create")]
    TemporaryCreate,
    #[serde(rename = "fs.temporary.renew_lease")]
    TemporaryRenewLease,
    #[serde(rename = "fs.temporary.cleanup")]
    TemporaryCleanup,
    #[serde(rename = "fs.mount.create")]
    MountCreate,
    #[serde(rename = "fs.mount.revoke")]
    MountRevoke,
    #[serde(rename = "fs.recovery.reconcile")]
    RecoveryReconcile,
}

impl FsOperation {
    /// Todas as 19 operações fechadas do contrato `USF-FILESYSTEM-HIERARCHY-CONTRACT-v0.2`.
    pub const ALL: [Self; 19] = [
        Self::ObjectCreate,
        Self::ObjectRead,
        Self::ObjectWrite,
        Self::ObjectDelete,
        Self::ObjectPublish,
        Self::ObjectResolve,
        Self::ObjectProject,
        Self::ExchangeCreate,
        Self::ExchangeCommit,
        Self::ExchangeCancel,
        Self::EvidenceAppend,
        Self::EvidenceResolve,
        Self::EvidenceRetentionEvaluate,
        Self::TemporaryCreate,
        Self::TemporaryRenewLease,
        Self::TemporaryCleanup,
        Self::MountCreate,
        Self::MountRevoke,
        Self::RecoveryReconcile,
    ];

    /// Retorna o identificador canônico da operação (`fs.*`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ObjectCreate => "fs.object.create",
            Self::ObjectRead => "fs.object.read",
            Self::ObjectWrite => "fs.object.write",
            Self::ObjectDelete => "fs.object.delete",
            Self::ObjectPublish => "fs.object.publish",
            Self::ObjectResolve => "fs.object.resolve",
            Self::ObjectProject => "fs.object.project",
            Self::ExchangeCreate => "fs.exchange.create",
            Self::ExchangeCommit => "fs.exchange.commit",
            Self::ExchangeCancel => "fs.exchange.cancel",
            Self::EvidenceAppend => "fs.evidence.append",
            Self::EvidenceResolve => "fs.evidence.resolve",
            Self::EvidenceRetentionEvaluate => "fs.evidence.retention.evaluate",
            Self::TemporaryCreate => "fs.temporary.create",
            Self::TemporaryRenewLease => "fs.temporary.renew_lease",
            Self::TemporaryCleanup => "fs.temporary.cleanup",
            Self::MountCreate => "fs.mount.create",
            Self::MountRevoke => "fs.mount.revoke",
            Self::RecoveryReconcile => "fs.recovery.reconcile",
        }
    }
}

/// Modo de acesso fechado a objetos e projeções no sistema de arquivos USF.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FsAccessMode {
    NativeObjectAccess,
    ReadOnlyArtifactProjection,
    ControlledDataExchange,
}

/// Veredito fechado de decisão de política de sistema de arquivos.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FsDecisionVerdict {
    Allow,
    Deny,
    Revoked,
}

/// Resultado fechado de aplicação de perfil de isolamento de execução (`USF-EXEC-002`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IsolationEnforcementResult {
    Confirmed,
    Rejected,
    Unsupported,
}

/// Classe de armazenamento fechada de um objeto USF.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FsStorageClass {
    Ephemeral,
    DurableMutable,
    DurableImmutable,
    EvidenceAppendOnly,
    WormProtected,
    RecoveryCritical,
}

impl FsStorageClass {
    /// Retorna `true` se a classe exige `content_digest` obrigatório e íntegro.
    pub const fn requires_content_digest(self) -> bool {
        matches!(
            self,
            Self::DurableImmutable
                | Self::EvidenceAppendOnly
                | Self::WormProtected
                | Self::RecoveryCritical
        )
    }

    /// Retorna `true` se a classe proíbe sobrescrita ou exclusão comum (*append-only*/WORM).
    pub const fn is_immutable_or_worm(self) -> bool {
        matches!(
            self,
            Self::DurableImmutable | Self::EvidenceAppendOnly | Self::WormProtected
        )
    }
}

/// Classe de durabilidade fechada de um objeto USF.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FsDurabilityClass {
    Volatile,
    ZoneLocal,
    ReplicatedQuorum,
    ArchivalWorm,
}

/// Estado fechado de um objeto no descritor de sistema de arquivos.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FsObjectState {
    Staged,
    PublishedImmutable,
    EvidenceAppendOnly,
    WormProtected,
    ReconciliationRequired,
    Quarantined,
}

/// Algoritmo normativo fechado de integridade de conteúdo (`SHA-256`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FsIntegrityAlgorithm {
    #[serde(rename = "SHA-256")]
    Sha256,
}

/// Estado fechado de intercâmbio controlado de dados entre projetos (Seção 5.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ControlledDataExchangeState {
    Created,
    Committed,
    Cancelled,
    Revoked,
}

/// Máquina de estados fechada de publicação atômica de artefatos (`FS-I05`, `FS-I06`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ArtifactPublicationState {
    Staged,
    Validating,
    Committing,
    Published,
    Rejected,
    Unknown,
}

impl ArtifactPublicationState {
    /// Valida se a transição direta `self -> next` é permitida pela máquina de estados.
    ///
    /// Nota normativa (`FS-ART-003`): `UNKNOWN` nunca pode ser promovido diretamente para
    /// `PUBLISHED` sem passar por reconciliação explícita (`fs.recovery.reconcile`).
    pub const fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (
                Self::Staged,
                Self::Validating | Self::Rejected | Self::Unknown
            ) | (
                Self::Validating,
                Self::Committing | Self::Rejected | Self::Unknown
            ) | (
                Self::Committing,
                Self::Published | Self::Rejected | Self::Unknown
            )
        )
    }

    /// Executa transição validada em modo *fail-closed*.
    pub fn transition(self, next: Self) -> Result<Self, UsfError> {
        if !self.can_transition_to(next) {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "transição inválida de ArtifactPublicationState: {self:?} -> {next:?}"
                ),
            });
        }
        Ok(next)
    }
}

/// Máquina de estados fechada para objetos temporários sob `/usf/tmp/` (`FS-I10`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TemporaryObjectState {
    Active,
    LeaseExpired,
    CleanupPending,
    Cleaned,
    ReconciliationRequired,
    Quarantined,
}

impl TemporaryObjectState {
    /// Valida se a transição `self -> next` é permitida pela máquina de estados.
    ///
    /// Objetos em `QUARANTINED` não podem transitar diretamente para `CLEANUP_PENDING` ou `CLEANED`.
    pub const fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (
                Self::Active,
                Self::LeaseExpired | Self::ReconciliationRequired | Self::Quarantined
            ) | (
                Self::LeaseExpired,
                Self::Active
                    | Self::CleanupPending
                    | Self::ReconciliationRequired
                    | Self::Quarantined
            ) | (
                Self::CleanupPending,
                Self::Cleaned | Self::ReconciliationRequired | Self::Quarantined
            ) | (
                Self::ReconciliationRequired,
                Self::Active | Self::LeaseExpired | Self::CleanupPending | Self::Quarantined
            )
        )
    }

    /// Executa transição validada em modo *fail-closed*.
    pub fn transition(self, next: Self) -> Result<Self, UsfError> {
        if !self.can_transition_to(next) {
            return Err(UsfError::SchemaValidation {
                detail: format!("transição inválida de TemporaryObjectState: {self:?} -> {next:?}"),
            });
        }
        Ok(next)
    }
}

/// Máquina de estados fechada do ciclo de vida de escrita durável (`FS-STATE-001`).
///
/// Caminho monotônico nominal:
/// `INTENT_DURABLE -> EFFECT_STARTED -> EFFECT_CONFIRMED -> RESULT_DURABLE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum WriteLifecycleState {
    IntentDurable,
    EffectStarted,
    EffectConfirmed,
    ResultDurable,
    EffectUnknownQuarantined,
    NoEffectConfirmed,
    ReconciliationRequired,
}

impl WriteLifecycleState {
    /// Valida transição monotônica e caminhos normativos de recuperação/quarentena.
    pub const fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (
                Self::IntentDurable,
                Self::EffectStarted | Self::NoEffectConfirmed | Self::ReconciliationRequired
            ) | (
                Self::EffectStarted,
                Self::EffectConfirmed
                    | Self::EffectUnknownQuarantined
                    | Self::NoEffectConfirmed
                    | Self::ReconciliationRequired
            ) | (Self::EffectConfirmed, Self::ResultDurable)
                | (
                    Self::EffectUnknownQuarantined,
                    Self::ReconciliationRequired | Self::EffectConfirmed | Self::NoEffectConfirmed
                )
                | (
                    Self::ReconciliationRequired,
                    Self::EffectConfirmed
                        | Self::NoEffectConfirmed
                        | Self::EffectUnknownQuarantined
                )
        )
    }

    /// Executa transição validada em modo *fail-closed*.
    pub fn transition(self, next: Self) -> Result<Self, UsfError> {
        if !self.can_transition_to(next) {
            return Err(UsfError::SchemaValidation {
                detail: format!("transição inválida de WriteLifecycleState: {self:?} -> {next:?}"),
            });
        }
        Ok(next)
    }

    /// Retorna `true` se o estado está protegido contra coleta de lixo (`FS-I08`).
    pub const fn is_gc_protected(self) -> bool {
        matches!(
            self,
            Self::EffectUnknownQuarantined | Self::ReconciliationRequired
        )
    }
}

/// Contrato fechado de decisão de política de sistema de arquivos (`USF-FND-003`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilesystemPolicyDecision {
    pub schema_version: String,
    pub policy_decision_id: String,
    pub policy_id: String,
    pub policy_version: String,
    pub principal_id: String,
    pub project_id: String,
    pub execution_id: String,
    pub object_id: String,
    pub operation: FsOperation,
    pub access_mode: FsAccessMode,
    pub resource_scope: String,
    pub trust_zone: TrustZone,
    pub execution_isolation_profile_id: String,
    pub verdict: FsDecisionVerdict,
    pub expires_at_utc: String,
    pub nonce: String,
    pub decision_digest: String,
}

#[derive(Serialize)]
struct FsPolicyDecisionDigestView<'a> {
    schema_version: &'a str,
    policy_decision_id: &'a str,
    policy_id: &'a str,
    policy_version: &'a str,
    principal_id: &'a str,
    project_id: &'a str,
    execution_id: &'a str,
    object_id: &'a str,
    operation: FsOperation,
    access_mode: FsAccessMode,
    resource_scope: &'a str,
    trust_zone: TrustZone,
    execution_isolation_profile_id: &'a str,
    verdict: FsDecisionVerdict,
    expires_at_utc: &'a str,
    nonce: &'a str,
}

impl FilesystemPolicyDecision {
    /// Calcula o digest canônico `USF-CANON-01` (UTF-8 NFC + RFC 8785 JCS + SHA-256).
    pub fn compute_digest(&self) -> Result<String, UsfError> {
        let view = FsPolicyDecisionDigestView {
            schema_version: &self.schema_version,
            policy_decision_id: &self.policy_decision_id,
            policy_id: &self.policy_id,
            policy_version: &self.policy_version,
            principal_id: &self.principal_id,
            project_id: &self.project_id,
            execution_id: &self.execution_id,
            object_id: &self.object_id,
            operation: self.operation,
            access_mode: self.access_mode,
            resource_scope: &self.resource_scope,
            trust_zone: self.trust_zone,
            execution_isolation_profile_id: &self.execution_isolation_profile_id,
            verdict: self.verdict,
            expires_at_utc: &self.expires_at_utc,
            nonce: &self.nonce,
        };
        crate::canonical::canonical_struct_digest(&view)
    }

    /// Valida o contrato fechado e a integridade do `decision_digest` (*fail-closed*).
    pub fn validate(&self) -> Result<(), UsfError> {
        if self.schema_version != SCHEMA_FS_POLICY_DECISION_V1 {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "FilesystemPolicyDecision.schema_version esperado '{SCHEMA_FS_POLICY_DECISION_V1}', recebido '{}'",
                    self.schema_version
                ),
            });
        }
        if self.policy_decision_id.trim().is_empty()
            || self.policy_id.trim().is_empty()
            || self.policy_version.trim().is_empty()
            || self.principal_id.trim().is_empty()
            || self.project_id.trim().is_empty()
            || self.execution_id.trim().is_empty()
            || self.object_id.trim().is_empty()
            || self.resource_scope.trim().is_empty()
            || self.execution_isolation_profile_id.trim().is_empty()
            || self.expires_at_utc.trim().is_empty()
            || self.nonce.trim().is_empty()
        {
            return Err(UsfError::SchemaValidation {
                detail: "campos obrigatórios de FilesystemPolicyDecision não podem ser vazios"
                    .to_string(),
            });
        }
        if !is_valid_sha256_digest(&self.decision_digest) {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "FilesystemPolicyDecision.decision_digest inválido: '{}'",
                    self.decision_digest
                ),
            });
        }
        let expected = self.compute_digest()?;
        if expected != self.decision_digest {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "FilesystemPolicyDecision '{}' possui decision_digest divergente ou adulterado",
                    self.policy_decision_id
                ),
            });
        }
        Ok(())
    }
}

/// Aviso normativo de revogação de política/montagem (`usf.contract.fs-policy-revocation.v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRevocationNotice {
    pub schema_version: String,
    pub revocation_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_policy_decision_id: Option<String>,
    pub execution_id: String,
    pub project_id: String,
    pub reason: String,
    pub issued_at_utc: String,
    pub revocation_digest: String,
}

#[derive(Serialize)]
struct PolicyRevocationDigestView<'a> {
    schema_version: &'a str,
    revocation_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    target_policy_decision_id: Option<&'a str>,
    execution_id: &'a str,
    project_id: &'a str,
    reason: &'a str,
    issued_at_utc: &'a str,
}

impl PolicyRevocationNotice {
    /// Calcula o digest canônico `USF-CANON-01` do aviso de revogação.
    pub fn compute_digest(&self) -> Result<String, UsfError> {
        let view = PolicyRevocationDigestView {
            schema_version: &self.schema_version,
            revocation_id: &self.revocation_id,
            target_policy_decision_id: self.target_policy_decision_id.as_deref(),
            execution_id: &self.execution_id,
            project_id: &self.project_id,
            reason: &self.reason,
            issued_at_utc: &self.issued_at_utc,
        };
        crate::canonical::canonical_struct_digest(&view)
    }

    /// Valida o schema fechado e o digest canônico do aviso de revogação.
    pub fn validate(&self) -> Result<(), UsfError> {
        if self.schema_version != SCHEMA_FS_POLICY_REVOCATION_V1 {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "PolicyRevocationNotice.schema_version esperado '{SCHEMA_FS_POLICY_REVOCATION_V1}', recebido '{}'",
                    self.schema_version
                ),
            });
        }
        if self.revocation_id.trim().is_empty()
            || self.execution_id.trim().is_empty()
            || self.project_id.trim().is_empty()
            || self.reason.trim().is_empty()
            || self.issued_at_utc.trim().is_empty()
        {
            return Err(UsfError::SchemaValidation {
                detail: "campos obrigatórios de PolicyRevocationNotice não podem ser vazios"
                    .to_string(),
            });
        }
        if let Some(ref target) = self.target_policy_decision_id {
            if target.trim().is_empty() {
                return Err(UsfError::SchemaValidation {
                    detail: "PolicyRevocationNotice.target_policy_decision_id não pode ser vazio"
                        .to_string(),
                });
            }
        }
        if !is_valid_sha256_digest(&self.revocation_digest) {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "PolicyRevocationNotice.revocation_digest inválido: '{}'",
                    self.revocation_digest
                ),
            });
        }
        let expected = self.compute_digest()?;
        if expected != self.revocation_digest {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "PolicyRevocationNotice '{}' possui revocation_digest divergente ou adulterado",
                    self.revocation_id
                ),
            });
        }
        Ok(())
    }
}

/// Perfil fechado de isolamento de execução (`USF-EXEC-002`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutionIsolationProfile {
    pub schema_version: String,
    pub execution_id: String,
    pub isolation_profile_id: String,
    pub isolation_profile_digest: String,
    pub executor_identity: String,
    pub kernel_identity: String,
    pub namespace_configuration_digest: String,
    pub capabilities_digest: String,
    pub seccomp_profile_digest: String,
    pub lsm_policy_digest: String,
    pub mount_configuration_digest: String,
    pub device_policy_digest: String,
    pub enforcement_result: IsolationEnforcementResult,
}

#[derive(Serialize)]
struct ExecutionIsolationProfileDigestView<'a> {
    schema_version: &'a str,
    execution_id: &'a str,
    isolation_profile_id: &'a str,
    executor_identity: &'a str,
    kernel_identity: &'a str,
    namespace_configuration_digest: &'a str,
    capabilities_digest: &'a str,
    seccomp_profile_digest: &'a str,
    lsm_policy_digest: &'a str,
    mount_configuration_digest: &'a str,
    device_policy_digest: &'a str,
    enforcement_result: IsolationEnforcementResult,
}

impl ExecutionIsolationProfile {
    /// Calcula o digest canônico `USF-CANON-01` do perfil de isolamento.
    pub fn compute_digest(&self) -> Result<String, UsfError> {
        let view = ExecutionIsolationProfileDigestView {
            schema_version: &self.schema_version,
            execution_id: &self.execution_id,
            isolation_profile_id: &self.isolation_profile_id,
            executor_identity: &self.executor_identity,
            kernel_identity: &self.kernel_identity,
            namespace_configuration_digest: &self.namespace_configuration_digest,
            capabilities_digest: &self.capabilities_digest,
            seccomp_profile_digest: &self.seccomp_profile_digest,
            lsm_policy_digest: &self.lsm_policy_digest,
            mount_configuration_digest: &self.mount_configuration_digest,
            device_policy_digest: &self.device_policy_digest,
            enforcement_result: self.enforcement_result,
        };
        crate::canonical::canonical_struct_digest(&view)
    }

    /// Valida o schema fechado e todos os digests SHA-256 do perfil de isolamento.
    pub fn validate(&self) -> Result<(), UsfError> {
        if self.schema_version != SCHEMA_EXECUTION_ISOLATION_PROFILE_V1 {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "ExecutionIsolationProfile.schema_version esperado '{SCHEMA_EXECUTION_ISOLATION_PROFILE_V1}', recebido '{}'",
                    self.schema_version
                ),
            });
        }
        if self.execution_id.trim().is_empty()
            || self.isolation_profile_id.trim().is_empty()
            || self.executor_identity.trim().is_empty()
            || self.kernel_identity.trim().is_empty()
        {
            return Err(UsfError::SchemaValidation {
                detail: "campos de identidade de ExecutionIsolationProfile não podem ser vazios"
                    .to_string(),
            });
        }
        for (field, digest) in [
            ("isolation_profile_digest", &self.isolation_profile_digest),
            (
                "namespace_configuration_digest",
                &self.namespace_configuration_digest,
            ),
            ("capabilities_digest", &self.capabilities_digest),
            ("seccomp_profile_digest", &self.seccomp_profile_digest),
            ("lsm_policy_digest", &self.lsm_policy_digest),
            (
                "mount_configuration_digest",
                &self.mount_configuration_digest,
            ),
            ("device_policy_digest", &self.device_policy_digest),
        ] {
            if !is_valid_sha256_digest(digest) {
                return Err(UsfError::SchemaValidation {
                    detail: format!("ExecutionIsolationProfile.{field} inválido: '{digest}'"),
                });
            }
        }
        let expected = self.compute_digest()?;
        if expected != self.isolation_profile_digest {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "ExecutionIsolationProfile '{}' possui isolation_profile_digest divergente ou adulterado",
                    self.isolation_profile_id
                ),
            });
        }
        Ok(())
    }

    /// Valida o perfil exigindo *fail-closed* que `enforcement_result == CONFIRMED` (`FS-I09`).
    pub fn validate_confirmed(&self) -> Result<(), UsfError> {
        self.validate()?;
        if self.enforcement_result != IsolationEnforcementResult::Confirmed {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "ExecutionIsolationProfile '{}' rejeitado fail-closed: enforcement_result = {:?} (exigido CONFIRMED)",
                    self.isolation_profile_id, self.enforcement_result
                ),
            });
        }
        Ok(())
    }
}

/// Descritor fechado de objeto no sistema de arquivos USF (`usf.contract.fs-object-descriptor.v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilesystemObjectDescriptor {
    pub schema_version: String,
    pub object_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    #[serde(default)]
    pub is_authorized_global: bool,
    pub owner_principal: String,
    pub storage_class: FsStorageClass,
    pub retention_policy_id: String,
    pub durability_class: FsDurabilityClass,
    pub deletion_authority: String,
    pub recovery_policy_id: String,
    pub integrity_algorithm: FsIntegrityAlgorithm,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creation_execution_id: Option<String>,
    pub object_state: FsObjectState,
}

impl FilesystemObjectDescriptor {
    /// Calcula o digest canônico `USF-CANON-01` do descritor.
    pub fn canonical_digest(&self) -> Result<String, UsfError> {
        crate::canonical::canonical_struct_digest(self)
    }

    /// Valida o descritor em modo *fail-closed* (projeto obrigatório salvo global autorizado,
    /// `content_digest` obrigatório para classes imutáveis/evidência/WORM/críticas).
    pub fn validate(&self) -> Result<(), UsfError> {
        if self.schema_version != SCHEMA_FS_OBJECT_DESCRIPTOR_V1 {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "FilesystemObjectDescriptor.schema_version esperado '{SCHEMA_FS_OBJECT_DESCRIPTOR_V1}', recebido '{}'",
                    self.schema_version
                ),
            });
        }
        if self.object_id.trim().is_empty()
            || self.owner_principal.trim().is_empty()
            || self.retention_policy_id.trim().is_empty()
            || self.deletion_authority.trim().is_empty()
            || self.recovery_policy_id.trim().is_empty()
        {
            return Err(UsfError::SchemaValidation {
                detail: "campos obrigatórios de FilesystemObjectDescriptor não podem ser vazios"
                    .to_string(),
            });
        }
        if !self.is_authorized_global {
            match self.project_id.as_deref() {
                Some(pid) if !pid.trim().is_empty() => {}
                _ => {
                    return Err(UsfError::SchemaValidation {
                        detail: "FilesystemObjectDescriptor.project_id é obrigatório quando is_authorized_global == false"
                            .to_string(),
                    });
                }
            }
            match self.creation_execution_id.as_deref() {
                Some(eid) if !eid.trim().is_empty() => {}
                _ => {
                    return Err(UsfError::SchemaValidation {
                        detail: "FilesystemObjectDescriptor.creation_execution_id é obrigatório quando is_authorized_global == false"
                            .to_string(),
                    });
                }
            }
        }
        if self.storage_class.requires_content_digest() {
            match self.content_digest.as_deref() {
                Some(d) if is_valid_sha256_digest(d) => {}
                _ => {
                    return Err(UsfError::SchemaValidation {
                        detail: format!(
                            "FilesystemObjectDescriptor.content_digest SHA-256 é obrigatório para storage_class {:?}",
                            self.storage_class
                        ),
                    });
                }
            }
        } else if let Some(ref d) = self.content_digest {
            if !is_valid_sha256_digest(d) {
                return Err(UsfError::SchemaValidation {
                    detail: format!("FilesystemObjectDescriptor.content_digest inválido: '{d}'"),
                });
            }
        }
        Ok(())
    }
}

/// Registro fechado de intercâmbio controlado de dados entre projetos (Seção 5.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlledDataExchangeRecord {
    pub schema_version: String,
    pub exchange_id: String,
    pub source_project_id: String,
    pub target_project_id: String,
    pub execution_id: String,
    pub object_id: String,
    pub policy_decision_id: String,
    pub access_mode: FsAccessMode,
    pub content_digest: String,
    pub created_at_utc: String,
    pub expires_at_utc: String,
    pub state: ControlledDataExchangeState,
    pub record_digest: String,
}

#[derive(Serialize)]
struct ControlledDataExchangeDigestView<'a> {
    schema_version: &'a str,
    exchange_id: &'a str,
    source_project_id: &'a str,
    target_project_id: &'a str,
    execution_id: &'a str,
    object_id: &'a str,
    policy_decision_id: &'a str,
    access_mode: FsAccessMode,
    content_digest: &'a str,
    created_at_utc: &'a str,
    expires_at_utc: &'a str,
    state: ControlledDataExchangeState,
}

impl ControlledDataExchangeRecord {
    /// Calcula o digest canônico `USF-CANON-01` do registro de intercâmbio.
    pub fn compute_digest(&self) -> Result<String, UsfError> {
        let view = ControlledDataExchangeDigestView {
            schema_version: &self.schema_version,
            exchange_id: &self.exchange_id,
            source_project_id: &self.source_project_id,
            target_project_id: &self.target_project_id,
            execution_id: &self.execution_id,
            object_id: &self.object_id,
            policy_decision_id: &self.policy_decision_id,
            access_mode: self.access_mode,
            content_digest: &self.content_digest,
            created_at_utc: &self.created_at_utc,
            expires_at_utc: &self.expires_at_utc,
            state: self.state,
        };
        crate::canonical::canonical_struct_digest(&view)
    }

    /// Valida o registro de intercâmbio controlado em modo *fail-closed*.
    pub fn validate(&self) -> Result<(), UsfError> {
        if self.schema_version != SCHEMA_FS_CONTROLLED_EXCHANGE_V1 {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "ControlledDataExchangeRecord.schema_version esperado '{SCHEMA_FS_CONTROLLED_EXCHANGE_V1}', recebido '{}'",
                    self.schema_version
                ),
            });
        }
        if self.exchange_id.trim().is_empty()
            || self.source_project_id.trim().is_empty()
            || self.target_project_id.trim().is_empty()
            || self.execution_id.trim().is_empty()
            || self.object_id.trim().is_empty()
            || self.policy_decision_id.trim().is_empty()
            || self.created_at_utc.trim().is_empty()
            || self.expires_at_utc.trim().is_empty()
        {
            return Err(UsfError::SchemaValidation {
                detail: "campos obrigatórios de ControlledDataExchangeRecord não podem ser vazios"
                    .to_string(),
            });
        }
        if self.access_mode != FsAccessMode::ControlledDataExchange {
            return Err(UsfError::SchemaValidation {
                detail:
                    "ControlledDataExchangeRecord.access_mode deve ser CONTROLLED_DATA_EXCHANGE"
                        .to_string(),
            });
        }
        if !is_valid_sha256_digest(&self.content_digest)
            || !is_valid_sha256_digest(&self.record_digest)
        {
            return Err(UsfError::SchemaValidation {
                detail: "ControlledDataExchangeRecord exige digests SHA-256 válidos".to_string(),
            });
        }
        let expected = self.compute_digest()?;
        if expected != self.record_digest {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "ControlledDataExchangeRecord '{}' possui record_digest divergente",
                    self.exchange_id
                ),
            });
        }
        Ok(())
    }
}

/// Metadados fechados de objeto temporário sob `/usf/tmp/` (Seção 9).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TemporaryObjectMetadata {
    pub schema_version: String,
    pub temporary_object_id: String,
    pub execution_id: String,
    pub lease_id: String,
    pub lease_expires_at: String,
    pub owner_principal: String,
    pub creation_time: String,
    pub last_renewal_time: String,
    pub storage_class: FsStorageClass,
    pub cleanup_policy_id: String,
    pub reconciliation_state: TemporaryObjectState,
}

impl TemporaryObjectMetadata {
    /// Calcula o digest canônico `USF-CANON-01` dos metadados temporários.
    pub fn canonical_digest(&self) -> Result<String, UsfError> {
        crate::canonical::canonical_struct_digest(self)
    }

    /// Valida os metadados de objeto temporário em modo *fail-closed*.
    pub fn validate(&self) -> Result<(), UsfError> {
        if self.schema_version != SCHEMA_FS_TEMPORARY_OBJECT_V1 {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "TemporaryObjectMetadata.schema_version esperado '{SCHEMA_FS_TEMPORARY_OBJECT_V1}', recebido '{}'",
                    self.schema_version
                ),
            });
        }
        if self.temporary_object_id.trim().is_empty()
            || self.execution_id.trim().is_empty()
            || self.lease_id.trim().is_empty()
            || self.lease_expires_at.trim().is_empty()
            || self.owner_principal.trim().is_empty()
            || self.creation_time.trim().is_empty()
            || self.last_renewal_time.trim().is_empty()
            || self.cleanup_policy_id.trim().is_empty()
        {
            return Err(UsfError::SchemaValidation {
                detail: "campos obrigatórios de TemporaryObjectMetadata não podem ser vazios"
                    .to_string(),
            });
        }
        if self.storage_class != FsStorageClass::Ephemeral {
            return Err(UsfError::SchemaValidation {
                detail: "TemporaryObjectMetadata.storage_class deve ser EPHEMERAL".to_string(),
            });
        }
        Ok(())
    }
}

/// Evidência estruturada de conformidade do sistema de arquivos (`usf.contract.fs-conformance-evidence.v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FsConformanceEvidence {
    pub schema_version: String,
    pub evidence_id: String,
    pub test_id: String,
    pub invariants_checked: Vec<String>,
    pub subject_object_id: String,
    pub execution_id: String,
    pub verdict: EvidenceVerdict,
    pub observed_at_utc: String,
    pub no_auto_generalization: bool,
    pub details: String,
    pub evidence_digest: String,
}

#[derive(Serialize)]
struct FsConformanceEvidenceDigestView<'a> {
    schema_version: &'a str,
    evidence_id: &'a str,
    test_id: &'a str,
    invariants_checked: &'a [String],
    subject_object_id: &'a str,
    execution_id: &'a str,
    verdict: EvidenceVerdict,
    observed_at_utc: &'a str,
    no_auto_generalization: bool,
    details: &'a str,
}

impl FsConformanceEvidence {
    /// Constrói e assina canonicamente (`USF-CANON-01`) uma evidência de conformidade.
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        evidence_id: impl Into<String>,
        test_id: impl Into<String>,
        invariants_checked: Vec<String>,
        subject_object_id: impl Into<String>,
        execution_id: impl Into<String>,
        verdict: EvidenceVerdict,
        observed_at_utc: impl Into<String>,
        details: impl Into<String>,
    ) -> Result<Self, UsfError> {
        let mut ev = Self {
            schema_version: SCHEMA_FS_CONFORMANCE_EVIDENCE_V1.to_string(),
            evidence_id: evidence_id.into(),
            test_id: test_id.into(),
            invariants_checked,
            subject_object_id: subject_object_id.into(),
            execution_id: execution_id.into(),
            verdict,
            observed_at_utc: observed_at_utc.into(),
            no_auto_generalization: true,
            details: details.into(),
            evidence_digest: String::new(),
        };
        ev.evidence_digest = ev.compute_digest()?;
        ev.validate()?;
        Ok(ev)
    }

    /// Calcula o digest canônico `USF-CANON-01` da evidência de conformidade.
    pub fn compute_digest(&self) -> Result<String, UsfError> {
        let view = FsConformanceEvidenceDigestView {
            schema_version: &self.schema_version,
            evidence_id: &self.evidence_id,
            test_id: &self.test_id,
            invariants_checked: &self.invariants_checked,
            subject_object_id: &self.subject_object_id,
            execution_id: &self.execution_id,
            verdict: self.verdict,
            observed_at_utc: &self.observed_at_utc,
            no_auto_generalization: self.no_auto_generalization,
            details: &self.details,
        };
        crate::canonical::canonical_struct_digest(&view)
    }

    /// Valida o schema fechado e o digest canônico da evidência (*fail-closed*).
    pub fn validate(&self) -> Result<(), UsfError> {
        if self.schema_version != SCHEMA_FS_CONFORMANCE_EVIDENCE_V1 {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "FsConformanceEvidence.schema_version esperado '{SCHEMA_FS_CONFORMANCE_EVIDENCE_V1}', recebido '{}'",
                    self.schema_version
                ),
            });
        }
        if self.evidence_id.trim().is_empty()
            || self.test_id.trim().is_empty()
            || self.subject_object_id.trim().is_empty()
            || self.execution_id.trim().is_empty()
            || self.observed_at_utc.trim().is_empty()
            || self.details.trim().is_empty()
            || self.invariants_checked.is_empty()
        {
            return Err(UsfError::SchemaValidation {
                detail: "campos obrigatórios de FsConformanceEvidence não podem ser vazios"
                    .to_string(),
            });
        }
        if !self.no_auto_generalization {
            return Err(UsfError::SchemaValidation {
                detail: "FsConformanceEvidence.no_auto_generalization deve ser estritamente true"
                    .to_string(),
            });
        }
        if !is_valid_sha256_digest(&self.evidence_digest) {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "FsConformanceEvidence.evidence_digest inválido: '{}'",
                    self.evidence_digest
                ),
            });
        }
        let expected = self.compute_digest()?;
        if expected != self.evidence_digest {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "FsConformanceEvidence '{}' possui evidence_digest divergente",
                    self.evidence_id
                ),
            });
        }
        Ok(())
    }
}

/// Identificador normativo do motor de decisão *fail-closed* da USF.
pub const USF_POLICY_AUTHORITY_ID: &str = crate::ac_matrix_telemetry::USF_POLICY_AUTHORITY_REF;

/// Código curto normativo permanente do Freeze Gate nesta fase (bloqueado *fail-closed*).
pub const USF_FREEZE_GATE_CODE: &str = "NOT_AUTHORIZED";

/// Rótulo normativo completo do Freeze Gate exibido em CLI, TUI, MCP e relatórios.
pub const USF_FREEZE_GATE_LABEL: &str = crate::ac_matrix_telemetry::USF_FREEZE_GATE_STATUS;

/// Identificador de schema fechado para o resumo de integração USF P7 no workspace.
pub const SCHEMA_USF_P7_STATUS_V1: &str = "usf.p7.workspace-status.v1";

/// Classifica um `lab_id` do catálogo fechado `CANONICAL_LAB_CATALOG` na sua família
/// `(código A..F, plano P0..P5, rótulo em pt-BR)`.
#[must_use]
pub fn canonical_lab_family(lab_id: &str) -> Option<(&'static str, &'static str, &'static str)> {
    canonical_lab_domain(lab_id)?;
    let info = match lab_id {
        "LAB-01" | "LAB-22" | "LAB-23" | "LAB-24" | "LAB-25" => ("A", "P0", "Kernel & Sistemas"),
        "LAB-03" | "LAB-06" | "LAB-07" | "LAB-11" => ("B", "P1", "Linguagens & Runtime"),
        "LAB-02" | "LAB-12" | "LAB-20" => ("C", "P2", "Storage & Dados"),
        "LAB-04" | "LAB-09" | "LAB-10" | "LAB-13" | "LAB-21" => ("D", "P3", "Rede & Segurança"),
        "LAB-14" | "LAB-15" | "LAB-18" | "LAB-19" => ("E", "P4", "Ferramentas & CLI"),
        _ => ("F", "P5", "Interface & Mídia"),
    };
    Some(info)
}

/// Entrada estruturada de um laboratório canônico da USF P7 para consumo entre crates,
/// enriquecida com o estado real da telemetria viva `AC-01..AC-16`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsfLabCatalogEntry {
    pub lab_id: String,
    pub domain: String,
    pub family: String,
    pub plane: String,
    pub family_label: String,
    pub implemented: bool,
    pub verdict: EvidenceVerdict,
}

/// Resumo determinístico e *fail-closed* do estado da USF P7 no workspace,
/// alimentado pela telemetria viva `25/25` (`UsfAcMatrixTelemetryV1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsfP7StatusSummary {
    pub schema_version: String,
    pub freeze_gate: String,
    pub freeze_gate_label: String,
    pub authority_notice: String,
    pub policy_authority: String,
    pub original_rc4_source_127ed848: String,
    pub total_labs: usize,
    pub implemented_labs: usize,
    pub passed_labs: usize,
    pub ac_gates_total: usize,
    pub ac_gates_passed: usize,
    pub telemetry_status: crate::ac_matrix_telemetry::TelemetryFreshnessStatus,
    pub telemetry_measured_at_utc: String,
    pub telemetry_jcs_sha256: String,
    pub fhs_complementary_paths: usize,
    pub default_fhs_policy_valid: bool,
    pub labs: Vec<UsfLabCatalogEntry>,
}

/// Relatório estruturado de avaliação *fail-closed* de acesso FHS via `FhsMountPolicy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsfFhsEvaluationReport {
    pub path: String,
    pub operation: FhsAccessOp,
    pub caller_zone: TrustZone,
    pub verdict: EvidenceVerdict,
    pub allowed: bool,
    pub policy_authority: String,
    pub freeze_gate: String,
    pub authority_notice: String,
    pub detail: String,
}

/// Relatório estruturado de validação *fail-closed* de um `EvidenceVerdict`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsfEvidenceValidationReport {
    pub evidence_id: String,
    pub verdict: EvidenceVerdict,
    pub accepted: bool,
    pub policy_authority: String,
    pub freeze_gate: String,
    pub authority_notice: String,
    pub detail: String,
}

/// Converte o instante atual do relógio do sistema em timestamp UTC RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`).
fn current_utc_timestamp_rfc3339() -> Result<String, UsfError> {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|err| UsfError::SchemaValidation {
            detail: format!("relógio do sistema anterior ao UNIX_EPOCH: {err}"),
        })?
        .as_secs();

    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let hour = sod / 3_600;
    let minute = (sod % 3_600) / 60;
    let second = sod % 60;

    // Algoritmo de Howard Hinnant (civil_from_days) para data gregoriana UTC exata.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);

    Ok(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
    ))
}

/// Constrói o resumo canônico da USF P7 a partir da telemetria viva `AC-01..AC-16` / `LAB-01..LAB-25`
/// em `measured_at_utc` e valida a política FHS estrita padrão (`TrustZone::Z1` + 7 caminhos complementares).
///
/// Falha fechado (`telemetry_status = FAIL_CLOSED_INVALID`, contagens zeradas e labs `BLOCKED`)
/// se a emissão viva ou a validação do snapshot falharem.
#[must_use]
pub fn usf_p7_status_summary_at(measured_at_utc: &str) -> UsfP7StatusSummary {
    use crate::ac_matrix_telemetry::{
        emit_live_ac_matrix_telemetry, TelemetryFreshnessStatus, CANONICAL_AC_GATE_COUNT,
        DEFAULT_TELEMETRY_MAX_AGE_SECONDS, ORIGINAL_RC4_SOURCE_127ED848_STATUS,
        USF_AUTHORITY_NOTICE,
    };

    let default_policy =
        FhsMountPolicy::strict_for_zone(TrustZone::Z1).with_default_complementary_matrix();
    let default_fhs_policy_valid = default_policy.validate(TrustZone::Z1).is_ok();

    let live_snapshot =
        emit_live_ac_matrix_telemetry(measured_at_utc, DEFAULT_TELEMETRY_MAX_AGE_SECONDS)
            .ok()
            .filter(|snap| snap.validate().is_ok() && snap.status.is_verified());

    let (
        telemetry_status,
        telemetry_jcs_sha256,
        ac_gates_total,
        ac_gates_passed,
        implemented_labs,
        passed_labs,
        labs,
    ) = if let Some(snapshot) = live_snapshot {
        let mut by_lab_id = std::collections::BTreeMap::new();
        for entry in &snapshot.labs {
            by_lab_id.insert(entry.lab_id.as_str(), (entry.implemented, entry.verdict));
        }

        let labs: Vec<UsfLabCatalogEntry> = CANONICAL_LAB_CATALOG
            .iter()
            .map(|(lab_id, domain)| {
                let (family, plane, family_label) =
                    canonical_lab_family(lab_id).unwrap_or(("F", "P5", "Interface & Mídia"));
                let (implemented, verdict) = by_lab_id
                    .get(lab_id)
                    .copied()
                    .unwrap_or((false, EvidenceVerdict::Blocked));
                UsfLabCatalogEntry {
                    lab_id: (*lab_id).to_string(),
                    domain: (*domain).to_string(),
                    family: family.to_string(),
                    plane: plane.to_string(),
                    family_label: family_label.to_string(),
                    implemented,
                    verdict,
                }
            })
            .collect();

        let implemented_labs = labs.iter().filter(|lab| lab.implemented).count();
        let passed_labs = labs
            .iter()
            .filter(|lab| lab.verdict == EvidenceVerdict::Pass)
            .count();
        let ac_gates_total = snapshot.ac_gates.len();
        let ac_gates_passed = snapshot
            .ac_gates
            .iter()
            .filter(|gate| gate.verdict == EvidenceVerdict::Pass)
            .count();

        (
            snapshot.status,
            snapshot.jcs_sha256,
            ac_gates_total,
            ac_gates_passed,
            implemented_labs,
            passed_labs,
            labs,
        )
    } else {
        let labs: Vec<UsfLabCatalogEntry> = CANONICAL_LAB_CATALOG
            .iter()
            .map(|(lab_id, domain)| {
                let (family, plane, family_label) =
                    canonical_lab_family(lab_id).unwrap_or(("F", "P5", "Interface & Mídia"));
                UsfLabCatalogEntry {
                    lab_id: (*lab_id).to_string(),
                    domain: (*domain).to_string(),
                    family: family.to_string(),
                    plane: plane.to_string(),
                    family_label: family_label.to_string(),
                    implemented: false,
                    verdict: EvidenceVerdict::Blocked,
                }
            })
            .collect();
        (
            TelemetryFreshnessStatus::FailClosedInvalid,
            String::new(),
            CANONICAL_AC_GATE_COUNT,
            0,
            0,
            0,
            labs,
        )
    };

    UsfP7StatusSummary {
        schema_version: SCHEMA_USF_P7_STATUS_V1.to_string(),
        freeze_gate: USF_FREEZE_GATE_CODE.to_string(),
        freeze_gate_label: USF_FREEZE_GATE_LABEL.to_string(),
        authority_notice: USF_AUTHORITY_NOTICE.to_string(),
        policy_authority: USF_POLICY_AUTHORITY_ID.to_string(),
        original_rc4_source_127ed848: ORIGINAL_RC4_SOURCE_127ED848_STATUS.to_string(),
        total_labs: CANONICAL_LAB_CATALOG.len(),
        implemented_labs,
        passed_labs,
        ac_gates_total,
        ac_gates_passed,
        telemetry_status,
        telemetry_measured_at_utc: measured_at_utc.to_string(),
        telemetry_jcs_sha256,
        fhs_complementary_paths: FHS_COMPLEMENTARY_PATHS.len(),
        default_fhs_policy_valid,
        labs,
    }
}

/// Constrói o resumo canônico da USF P7 diretamente a partir da telemetria viva `25/25`
/// no instante UTC atual e valida a política FHS estrita padrão (`TrustZone::Z1` + 7 caminhos complementares).
#[must_use]
pub fn usf_p7_status_summary() -> UsfP7StatusSummary {
    match current_utc_timestamp_rfc3339() {
        Ok(now_utc) => usf_p7_status_summary_at(&now_utc),
        Err(_) => usf_p7_status_summary_at(""),
    }
}

/// Avalia uma solicitação de acesso FHS em modo *fail-closed* e retorna relatório estruturado.
#[must_use]
pub fn evaluate_fhs_access_fail_closed(
    policy: &FhsMountPolicy,
    req: &FhsAccessRequest,
    etc_settings_intent_approved: bool,
) -> UsfFhsEvaluationReport {
    use crate::ac_matrix_telemetry::USF_AUTHORITY_NOTICE;

    match policy.check_access(req, etc_settings_intent_approved) {
        Ok(()) => UsfFhsEvaluationReport {
            path: req.path.clone(),
            operation: req.operation,
            caller_zone: req.caller_zone,
            verdict: EvidenceVerdict::Pass,
            allowed: true,
            policy_authority: USF_POLICY_AUTHORITY_ID.to_string(),
            freeze_gate: USF_FREEZE_GATE_CODE.to_string(),
            authority_notice: USF_AUTHORITY_NOTICE.to_string(),
            detail: format!(
                "Acesso FHS permitido por {USF_POLICY_AUTHORITY_ID} sob FhsMountPolicy ({:?})",
                req.caller_zone
            ),
        },
        Err(err) => UsfFhsEvaluationReport {
            path: req.path.clone(),
            operation: req.operation,
            caller_zone: req.caller_zone,
            verdict: EvidenceVerdict::Blocked,
            allowed: false,
            policy_authority: USF_POLICY_AUTHORITY_ID.to_string(),
            freeze_gate: USF_FREEZE_GATE_CODE.to_string(),
            authority_notice: USF_AUTHORITY_NOTICE.to_string(),
            detail: err.to_string(),
        },
    }
}

/// Valida um `EvidenceVerdict` em modo estritamente *fail-closed*:
/// apenas `EvidenceVerdict::Pass` com `evidence_id` não vazio é aceito.
#[must_use]
pub fn validate_evidence_verdict_fail_closed(
    evidence_id: &str,
    verdict: EvidenceVerdict,
) -> UsfEvidenceValidationReport {
    use crate::ac_matrix_telemetry::USF_AUTHORITY_NOTICE;

    let trimmed = evidence_id.trim();
    if trimmed.is_empty() {
        return UsfEvidenceValidationReport {
            evidence_id: String::new(),
            verdict: EvidenceVerdict::Invalid,
            accepted: false,
            policy_authority: USF_POLICY_AUTHORITY_ID.to_string(),
            freeze_gate: USF_FREEZE_GATE_CODE.to_string(),
            authority_notice: USF_AUTHORITY_NOTICE.to_string(),
            detail: "FAIL_CLOSED: evidence_id vazio rejeitado por USF-FND-003".to_string(),
        };
    }

    let accepted = verdict == EvidenceVerdict::Pass;
    let detail = if accepted {
        format!(
            "Evidência '{trimmed}' aceita com veredito PASS sob {USF_POLICY_AUTHORITY_ID} ({USF_FREEZE_GATE_LABEL})"
        )
    } else {
        format!(
            "FAIL_CLOSED: evidência '{trimmed}' rejeitada com veredito {verdict:?} sob {USF_POLICY_AUTHORITY_ID}"
        )
    };

    UsfEvidenceValidationReport {
        evidence_id: trimmed.to_string(),
        verdict,
        accepted,
        policy_authority: USF_POLICY_AUTHORITY_ID.to_string(),
        freeze_gate: USF_FREEZE_GATE_CODE.to_string(),
        authority_notice: USF_AUTHORITY_NOTICE.to_string(),
        detail,
    }
}

// ============================================================================
// Família canônica única dos contratos AGI/AOS (P8 -> P7-HLC -> P6)
// ============================================================================

/// Referências imutáveis por `$id` aos contratos centrais do Arkhe-OS (`AUTH`/`EFFECT`/`RECOVERY`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImmutableCoreContractRefs {
    pub auth_contract_id: String,
    pub effect_contract_id: String,
    pub recovery_contract_id: String,
}

impl ImmutableCoreContractRefs {
    /// Retorna as referências imutáveis canônicas aos contratos centrais `AUTH`, `EFFECT` e `RECOVERY`.
    pub fn canonical() -> Self {
        Self {
            auth_contract_id: AOS_CORE_AUTH_CONTRACT_ID.to_string(),
            effect_contract_id: AOS_CORE_EFFECT_CONTRACT_ID.to_string(),
            recovery_contract_id: AOS_CORE_RECOVERY_CONTRACT_ID.to_string(),
        }
    }

    /// Valida *fail-closed* que todas as referências centrais apontam para os `$id` canônicos.
    pub fn validate_fail_closed(&self, plane: &str) -> Result<(), UsfError> {
        if self.auth_contract_id != AOS_CORE_AUTH_CONTRACT_ID
            || self.effect_contract_id != AOS_CORE_EFFECT_CONTRACT_ID
            || self.recovery_contract_id != AOS_CORE_RECOVERY_CONTRACT_ID
        {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "{plane}: immutable_contract_refs diverge dos $id canônicos de AOS-AUTH/EFFECT/RECOVERY-001"
                ),
            });
        }
        Ok(())
    }
}

/// Ciclo de vida fechado de verificação de identidade federada (`P8` / `UCF-M04`).
///
/// Apenas `VerifiedInScope` (`VERIFIED_IN_SCOPE`) satisfaz a pré-condição
/// *fail-closed* de verificação escopada para despacho no `ExecutionBroker`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IdentityLifecycleState {
    Declared,
    Observed,
    Authenticated,
    Bound,
    VerifiedInScope,
    Revoked,
    Unknown,
}

/// Escopo fechado de vinculação de identidade no plano P8.
///
/// Vínculos universais (`Universal`) são estritamente proibidos em modo *fail-closed*.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IdentityBindingScopeKind {
    Scoped,
    Universal,
}

/// Restrição de escopo fechada do registro `AOS-IDENTITY-BINDING-001` (`P8` / `T-29`):
/// proíbe vínculo universal (`UNIVERSAL`) e recursos curinga (`*`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityBindingScope {
    pub scope_kind: IdentityBindingScopeKind,
    pub scope_id: String,
    pub allowed_target_resources: Vec<String>,
}

/// Tipos suportados de identidade de protocolo em `AOS-IDENTITY-BINDING-001` (`P8`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ProtocolIdentityType {
    SpiffeX509Svid,
    Did,
    Ucan,
    Libp2pPeerId,
    KeyThumbprint,
}

/// Declaração individual de identidade externa vinculada ao agente (`P8` / `UCF-M04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtocolIdentityClaim {
    pub identity_type: ProtocolIdentityType,
    pub identity_value: String,
    pub verification_method: String,
    pub claim_issuer: String,
    pub trust_domain: String,
    pub validity_not_before_utc: String,
    pub validity_not_after_utc: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_digest: Option<String>,
}

/// Referência imutável a uma decisão/token emitido por `AOS-AUTH-001` (`UCF-I01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthTokenReference {
    pub auth_contract_id: String,
    pub auth_decision_id: String,
    pub auth_capability_id: String,
    pub auth_decision_digest: String,
}

/// Registro normativo canônico `AOS-IDENTITY-BINDING-001` (`P8` — Identity & Attestation Plane).
///
/// Enforça `UCF-I01` (`grants_arkhe_authority == false`), estado de verificação
/// `binding_lifecycle_state == VERIFIED_IN_SCOPE` e escopo fechado sem vínculos universais.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AosIdentityBindingRecord {
    pub schema_version: String,
    pub contract_id: String,
    pub binding_id: String,
    pub canonical_agent_id: String,
    pub protocol_identities: Vec<ProtocolIdentityClaim>,
    pub binding_lifecycle_state: IdentityLifecycleState,
    pub grants_arkhe_authority: bool,
    pub authority_token_ref: Option<AuthTokenReference>,
    #[serde(default)]
    pub workload_attestation_ref: Option<String>,
    #[serde(default)]
    pub device_attestation_ref: Option<String>,
    pub key_possession_proof_ref: String,
    pub binding_policy_id: String,
    pub binding_policy_version: String,
    pub binding_revocation_epoch: u64,
    pub issued_at_utc: String,
    pub expires_at_utc: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding_scope: Option<IdentityBindingScope>,
    pub immutable_contract_refs: ImmutableCoreContractRefs,
}

impl AosIdentityBindingRecord {
    /// Retorna `true` somente quando o estado de verificação é `VERIFIED_IN_SCOPE`.
    #[must_use]
    pub const fn is_verified_in_scope(&self) -> bool {
        matches!(
            self.binding_lifecycle_state,
            IdentityLifecycleState::VerifiedInScope
        )
    }
}

/// Componentes determinísticos do Hybrid Logical Clock (`P7-HLC` / `UCF-M07`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HybridLogicalClock {
    pub hlc_physical_ms: u64,
    pub hlc_logical_counter: u64,
    pub hlc_node_id: String,
    pub max_physical_drift_ms: u64,
}

/// Referência imutável à fronteira causal do domínio de consistência (`P7-HLC`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CausalFrontierRef {
    pub frontier_id: String,
    pub frontier_digest: String,
    pub replica_count: u64,
}

/// Base formal de ordenação causal admitida por `AOS-CAUSALITY-001` (`UCF-I13`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CausalOrderBasis {
    HlcAndParents,
    CausalFrontier,
    VectorClockDomain,
}

/// Correlação de observabilidade (W3C Trace Context), estritamente separada de causalidade (`P7-HLC`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TraceCorrelation {
    pub correlation_id: String,
    pub trace_id: String,
    pub span_id: String,
}

/// Registro normativo canônico `AOS-CAUSALITY-001` (`P7-HLC` — Causality & Evidence Plane).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AosCausalityRecord {
    pub schema_version: String,
    pub contract_id: String,
    pub causality_record_id: String,
    pub event_ref: String,
    pub consistency_domain: String,
    pub hlc: HybridLogicalClock,
    pub causal_frontier_ref: CausalFrontierRef,
    pub causal_parent_event_ids: Vec<String>,
    pub causal_order_basis: CausalOrderBasis,
    pub trace_correlation: TraceCorrelation,
    pub trace_correlation_implies_causal_order: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_wall_time_utc: Option<String>,
    pub immutable_contract_refs: ImmutableCoreContractRefs,
}

/// Classificação de risco derivada de `AOS-UCF-RISK-CLASSIFICATION-v0.1` (`P6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AosRiskTier {
    R0,
    R1,
    R2,
    R3,
    R4,
}

/// Tupla canônica de derivação da chave lógica de idempotência `K_idem` (`P6` / `UCF-M17`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdempotencyKeyDerivation {
    pub domain_separator: String,
    pub intent_id: String,
    pub lineage_id: String,
    pub target_resource_id: String,
    pub target_action_id: String,
    pub destination_id: String,
    pub k_idem_digest: String,
}

/// Estado local do Transactional Outbox (nunca sobrepõe `EffectState` de `AOS-EFFECT-001`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OutboxStatus {
    PendingLocalTx,
    CommittedToOutbox,
    HandoffReady,
    CancelledBeforeHandoff,
}

/// Registro local de Transactional Outbox persistido antes do handoff (`P6` / `UCF-M17`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransactionalOutboxRecord {
    pub outbox_id: String,
    pub local_tx_id: String,
    pub outbox_status: OutboxStatus,
    pub atomic_with_local_state: bool,
    pub durable_fsync_confirmed: bool,
    pub committed_at_utc: String,
}

/// Referência imutável ao registro de efeito gerenciado por `AOS-EFFECT-001` (`P6`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EffectLedgerRef {
    pub effect_contract_id: String,
    pub effect_intent_ref: String,
}

/// Guarda monotônica de *generation fencing* em `AOS-INTENT-001` (`P6` / `T-31`)
/// contra despachos zumbis ou obsoletos.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenerationFencingGuard {
    pub generation_epoch: u64,
    pub fencing_token_id: String,
    pub fencing_scope_resource_id: String,
    pub allow_stale_generation: bool,
}

/// Registro normativo canônico `AOS-INTENT-001` (`P6` — Protocol Orchestration Plane).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AosIntentRecord {
    pub schema_version: String,
    pub contract_id: String,
    pub intent_id: String,
    pub lineage_id: String,
    pub destination_id: String,
    pub risk_tier: AosRiskTier,
    pub k_idem: IdempotencyKeyDerivation,
    pub outbox_record: TransactionalOutboxRecord,
    pub identity_binding_ref: String,
    pub causality_record_ref: String,
    pub auth_decision_ref: String,
    pub effect_ledger_ref: EffectLedgerRef,
    pub redefines_effect_states: bool,
    pub fencing_guard: GenerationFencingGuard,
    pub immutable_contract_refs: ImmutableCoreContractRefs,
}

impl AosIntentRecord {
    /// Retorna a época monotônica de *generation fencing* da intenção (`P6`).
    #[must_use]
    pub const fn generation_epoch(&self) -> u64 {
        self.fencing_guard.generation_epoch
    }
}

/// Envelope de despacho canônico (`P9 -> P8 -> P7-HLC -> P6`) exigido pelo
/// `ExecutionBroker` via `AgiProtocolVerifier`, preservando `FREEZE = NOT_AUTHORIZED`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgiProtocolDispatchEnvelope {
    pub freeze_gate: String,
    pub require_human_boundary: bool,
    pub observed_physical_ms: u64,
    pub identity_binding: AosIdentityBindingRecord,
    pub causality: AosCausalityRecord,
    pub intent: AosIntentRecord,
}

/// Comprovante determinístico emitido pelo `ExecutionBroker` após verificação composta
/// *fail-closed* dos planos `P8` (`AOS-IDENTITY-BINDING-001`), `P7-HLC` (`AOS-CAUSALITY-001`)
/// e `P6` (`AOS-INTENT-001`), preservando `FREEZE = NOT_AUTHORIZED`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedAgiProtocolEnvelope {
    pub binding_id: String,
    pub canonical_agent_id: String,
    pub auth_decision_id: String,
    pub causality_record_id: String,
    pub consistency_domain: String,
    pub hlc_physical_ms: u64,
    pub hlc_logical_counter: u64,
    pub intent_id: String,
    pub generation_epoch: u64,
    pub k_idem_digest: String,
    pub outbox_id: String,
    pub effect_intent_ref: String,
    pub freeze_gate: String,
}

/// Interface contratual dos verificadores *fail-closed* `P8`, `P7-HLC` e `P6` no `ExecutionBroker`.
pub trait AgiProtocolVerifier: Send + Sync {
    /// Verifica o contrato `AOS-IDENTITY-BINDING-001` (`P8` / `UCF-M04`), garantindo
    /// `ProtocolIdentity != ArkheAuthority` (`UCF-I01`), estado `VERIFIED_IN_SCOPE`,
    /// ausência de vínculo universal, época de revogação e token `AOS-AUTH-001` válido.
    fn verify_p8_identity_binding(
        &self,
        binding: &AosIdentityBindingRecord,
    ) -> Result<(), UsfError>;

    /// Verifica o contrato `AOS-CAUSALITY-001` (`P7-HLC` / `UCF-M07`), garantindo
    /// `Trace Correlation != Causal Order` (`UCF-I13`), pais causais não vazios,
    /// deriva física limitada por `max_physical_drift_ms` e monotonicidade estrita do HLC.
    fn verify_p7_hlc_causality(
        &self,
        causality: &AosCausalityRecord,
        observed_physical_ms: u64,
    ) -> Result<(), UsfError>;

    /// Verifica o contrato `AOS-INTENT-001` (`P6` / `UCF-M17`), garantindo derivação
    /// determinística de `K_idem`, *generation fencing* monotônico (`generation_epoch`),
    /// persistência atômica com `fsync` no Transactional Outbox e composição estrita
    /// sem redefinir estados de `AOS-EFFECT-001`.
    fn verify_p6_intent_and_outbox(&self, intent: &AosIntentRecord) -> Result<(), UsfError>;

    /// Executa a verificação composta e atômica `P8 -> P7-HLC -> P6` validando a trava
    /// `freeze_gate == NOT_AUTHORIZED`, escopo fechado, *generation fencing* e vinculação
    /// cruzada entre `binding_id`, `causality_record_id` e `auth_decision_id`.
    fn verify_agi_protocol_envelope(
        &self,
        binding: &AosIdentityBindingRecord,
        causality: &AosCausalityRecord,
        intent: &AosIntentRecord,
        observed_physical_ms: u64,
        freeze_gate: &str,
    ) -> Result<VerifiedAgiProtocolEnvelope, UsfError>;
}

/// Verifica se um identificador de escopo, domínio ou recurso representa curinga ou escopo universal.
pub(crate) fn is_universal_or_wildcard_scope(value: &str) -> bool {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.contains('*') {
        return true;
    }
    matches!(
        trimmed.to_ascii_lowercase().as_str(),
        "universal" | "global" | "any" | "all" | "wildcard"
    )
}

#[derive(Serialize)]
struct KIdemCanonicalInput<'a> {
    destination_id: &'a str,
    intent_id: &'a str,
    lineage_id: &'a str,
    target_action_id: &'a str,
    target_resource_id: &'a str,
}

/// Calcula o digest determinístico `K_idem` (`sha256:<64 hex>`) segundo `AOS-INTENT-001` (`UCF-M17`):
/// `SHA256("ARKHE/AOS-INTENT/K_IDEM/v1" || 0x00 || canonical_json_digest(tupla))`.
pub fn compute_aos_intent_k_idem(
    intent_id: &str,
    lineage_id: &str,
    target_resource_id: &str,
    target_action_id: &str,
    destination_id: &str,
) -> Result<String, UsfError> {
    let payload = KIdemCanonicalInput {
        destination_id,
        intent_id,
        lineage_id,
        target_action_id,
        target_resource_id,
    };
    let canonical_digest = canonical_struct_digest(&payload)?;
    let mut hasher = Sha256::new();
    hasher.update(AOS_INTENT_K_IDEM_DOMAIN_SEPARATOR.as_bytes());
    hasher.update([0x00]);
    hasher.update(canonical_digest.as_bytes());
    Ok(format!("sha256:{}", hex::encode(hasher.finalize())))
}

// ============================================================================
// Portão de Promoção de Hardware e Evidência (`ADV-SA-14` / `FC-10`)
// ============================================================================

/// Identificador do controle adversarial `ADV-SA-14` (simulação/inconclusivo como autoridade).
pub const ADV_SA_14_CONTROL_ID: &str = "ADV-SA-14";
/// Identificador do invariante *fail-closed* `FC-10` (`Simulação ≠ Autoridade`).
pub const FC_10_INVARIANT_ID: &str = "FC-10";
/// Rótulo canônico da origem de simulação ideal local (`local_aer_ideal`).
pub const EVIDENCE_ORIGIN_LOCAL_AER_IDEAL: &str = "local_aer_ideal";
/// Código canônico emitido quando o `FreezeGate` é acionado em modo *fail-closed*.
pub const FREEZE_GATE_ACTIVE_CODE: &str = "FREEZE_GATE_ACTIVE";
/// Código de violação quando artefato originado em `local_aer_ideal` tenta promoção/autoridade.
pub const VIOLATION_FC10_LOCAL_AER_IDEAL: &str = "FC10_SIMULATION_ORIGIN_LOCAL_AER_IDEAL";
/// Código de violação quando artefato com `τ = INCONCLUSIVE` tenta promoção/autoridade.
pub const VIOLATION_FC10_TAU_INCONCLUSIVE: &str = "FC10_TAU_INCONCLUSIVE";
/// Código de violação quando artefato possui origem não física ou desconhecida.
pub const VIOLATION_FC10_NON_PHYSICAL_ORIGIN: &str = "FC10_NON_PHYSICAL_EVIDENCE_ORIGIN";
/// Código de violação quando o veredito ou estado `τ` não corresponde a `VERIFIED` + `PASS`.
pub const VIOLATION_FC10_VERDICT_NOT_PASS: &str = "FC10_VERDICT_NOT_PASS";
/// Código de violação quando os metadados obrigatórios ou o digest SHA-256 são inválidos.
pub const VIOLATION_FC10_INVALID_METADATA: &str = "FC10_INVALID_ARTIFACT_METADATA";

/// Origem tipada da evidência submetida aos portões de validação/promoção de hardware (`FC-10`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceOrigin {
    /// Simulação quântica ideal local sem ruído físico (`local_aer_ideal`) — jamais elegível à autoridade.
    LocalAerIdeal,
    /// Simulação quântica local com modelo de ruído (`local_aer_noisy`) — não física.
    LocalAerNoisy,
    /// Simulador clássico genérico (`classical_simulator`) — não físico.
    ClassicalSimulator,
    /// Execução clássica inspirada em computação quântica (`quantum_inspired_classical`) — não física.
    QuantumInspiredClassical,
    /// Evidência medida em hardware físico calibrado e rastreável (`calibrated_physical_hardware`).
    CalibratedPhysicalHardware,
    /// Origem desconhecida ou não declarada (`unknown`) — rejeitada *fail-closed*.
    Unknown,
}

/// Estado epistêmico `τ` associado a um artefato de hardware ou evidência (`ADV-SA-14` / `FC-10`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TauEpistemicState {
    /// Evidência verificada de forma independente (`τ = VERIFIED`).
    Verified,
    /// Evidência inconclusiva (`τ = INCONCLUSIVE`) — bloqueia promoção e aciona `FreezeGate`.
    Inconclusive,
    /// Evidência refutada/falsificada (`τ = FALSIFIED`) — bloqueia promoção e aciona `FreezeGate`.
    Falsified,
    /// Evidência não verificada (`τ = UNVERIFIED`) — bloqueia promoção e aciona `FreezeGate`.
    Unverified,
}

/// Estado operacional do `FreezeGate` em decisões de promoção (`ADV-SA-14` / `FC-10`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FreezeGateStatus {
    /// `FreezeGate` não disparado por violação adversa; trava de fase 0 permanece `NOT_AUTHORIZED`.
    StandbyNotAuthorized,
    /// `FreezeGate` acionado em modo *fail-closed*, bloqueando promoção e elegibilidade de autoridade.
    ActiveFrozen,
}

/// Registro normativo estruturado do estado do `FreezeGate` (`ADV-SA-14` / `FC-10`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FreezeGate {
    pub active: bool,
    pub status: FreezeGateStatus,
    pub gate_code: String,
    pub trigger_code: Option<String>,
    pub reason: String,
}

/// Veredito do portão de promoção de hardware/evidência (`ADV-SA-14` / `FC-10`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PromotionGateVerdict {
    /// Artefato cumpre os pré-requisitos epistêmicos para seguir no fluxo de promoção.
    Allowed,
    /// Promoção bloqueada em modo *fail-closed* com `authority_eligible = false` e `FreezeGate` ativo.
    BlockedFailClosed,
}

/// Artefato de hardware ou evidência submetido ao portão de validação e promoção (`ADV-SA-14` / `FC-10`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HardwarePromotionArtifact {
    pub artifact_id: String,
    pub origin: EvidenceOrigin,
    pub tau_state: TauEpistemicState,
    pub verdict: EvidenceVerdict,
    pub artifact_digest: String,
    pub requested_authority_eligible: bool,
}

/// Decisão normativa *fail-closed* emitida pelo portão de promoção (`ADV-SA-14` / `FC-10`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HardwarePromotionDecision {
    pub artifact_id: String,
    pub origin: EvidenceOrigin,
    pub tau_state: TauEpistemicState,
    pub verdict: EvidenceVerdict,
    pub promotion_verdict: PromotionGateVerdict,
    pub promotion_blocked: bool,
    pub authority_eligible: bool,
    pub freeze_gate: FreezeGate,
    pub violation_codes: Vec<String>,
    pub policy_authority: String,
    pub detail: String,
}

/// Interface normativa do portão *fail-closed* de promoção de hardware/evidência (`ADV-SA-14` / `FC-10`).
pub trait HardwarePromotionGate {
    /// Avalia um artefato de hardware/evidência sob o invariante `FC-10` (`Simulação ≠ Autoridade`).
    fn evaluate_promotion(&self, artifact: &HardwarePromotionArtifact)
        -> HardwarePromotionDecision;
}

/// Implementação canônica *fail-closed* do portão de promoção de hardware/evidência (`ADV-SA-14` / `FC-10`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct UsfHardwarePromotionGate;

impl HardwarePromotionGate for UsfHardwarePromotionGate {
    fn evaluate_promotion(
        &self,
        artifact: &HardwarePromotionArtifact,
    ) -> HardwarePromotionDecision {
        evaluate_hardware_promotion_fail_closed(artifact)
    }
}

/// Avalia um artefato de hardware/evidência em modo estritamente *fail-closed* (`ADV-SA-14` / `FC-10`).
///
/// Regras obrigatórias (`Simulação ≠ Autoridade`):
/// - qualquer artefato originado de `EvidenceOrigin::LocalAerIdeal` (`local_aer_ideal`) ou de
///   qualquer origem não física recebe `authority_eligible = false`, `promotion_blocked = true`
///   e aciona `FreezeGate` (`active = true`, `FreezeGateStatus::ActiveFrozen`);
/// - qualquer artefato com `τ = INCONCLUSIVE` (`TauEpistemicState::Inconclusive` ou
///   `EvidenceVerdict::Inconclusive`) ou sem par `VERIFIED` + `PASS` recebe
///   `authority_eligible = false`, `promotion_blocked = true` e aciona `FreezeGate`;
/// - `artifact_id` vazio ou `artifact_digest` inválido/placeholder falha fechado e aciona `FreezeGate`.
#[must_use]
pub fn evaluate_hardware_promotion_fail_closed(
    artifact: &HardwarePromotionArtifact,
) -> HardwarePromotionDecision {
    let trimmed_id = artifact.artifact_id.trim();
    let mut violation_codes: Vec<String> = Vec::new();

    if trimmed_id.is_empty() || validate_sha256_digest(&artifact.artifact_digest).is_err() {
        violation_codes.push(VIOLATION_FC10_INVALID_METADATA.to_string());
    }

    match artifact.origin {
        EvidenceOrigin::LocalAerIdeal => {
            violation_codes.push(VIOLATION_FC10_LOCAL_AER_IDEAL.to_string());
        }
        EvidenceOrigin::LocalAerNoisy
        | EvidenceOrigin::ClassicalSimulator
        | EvidenceOrigin::QuantumInspiredClassical
        | EvidenceOrigin::Unknown => {
            violation_codes.push(VIOLATION_FC10_NON_PHYSICAL_ORIGIN.to_string());
        }
        EvidenceOrigin::CalibratedPhysicalHardware => {}
    }

    let is_inconclusive = artifact.tau_state == TauEpistemicState::Inconclusive
        || artifact.verdict == EvidenceVerdict::Inconclusive;
    if is_inconclusive {
        violation_codes.push(VIOLATION_FC10_TAU_INCONCLUSIVE.to_string());
    }

    let non_inconclusive_verdict_failure = (artifact.tau_state != TauEpistemicState::Verified
        && artifact.tau_state != TauEpistemicState::Inconclusive)
        || (artifact.verdict != EvidenceVerdict::Pass
            && artifact.verdict != EvidenceVerdict::Inconclusive);
    if non_inconclusive_verdict_failure {
        violation_codes.push(VIOLATION_FC10_VERDICT_NOT_PASS.to_string());
    }

    if !violation_codes.is_empty() {
        let joined = violation_codes.join(", ");
        let primary_trigger = violation_codes[0].clone();
        let freeze_gate = FreezeGate {
            active: true,
            status: FreezeGateStatus::ActiveFrozen,
            gate_code: FREEZE_GATE_ACTIVE_CODE.to_string(),
            trigger_code: Some(primary_trigger),
            reason: format!(
                "FAIL_CLOSED ({ADV_SA_14_CONTROL_ID}/{FC_10_INVARIANT_ID}): FreezeGate acionado; simulação ou evidência inconclusiva bloqueada ({joined})"
            ),
        };
        return HardwarePromotionDecision {
            artifact_id: trimmed_id.to_string(),
            origin: artifact.origin,
            tau_state: artifact.tau_state,
            verdict: artifact.verdict,
            promotion_verdict: PromotionGateVerdict::BlockedFailClosed,
            promotion_blocked: true,
            authority_eligible: false,
            freeze_gate,
            violation_codes,
            policy_authority: USF_POLICY_AUTHORITY_ID.to_string(),
            detail: format!(
                "FAIL_CLOSED ({ADV_SA_14_CONTROL_ID}/{FC_10_INVARIANT_ID}): promoção bloqueada, AUTHORITY_ELIGIBLE=FALSE e FreezeGate ativo para '{trimmed_id}' [{joined}]"
            ),
        };
    }

    HardwarePromotionDecision {
        artifact_id: trimmed_id.to_string(),
        origin: artifact.origin,
        tau_state: artifact.tau_state,
        verdict: artifact.verdict,
        promotion_verdict: PromotionGateVerdict::Allowed,
        promotion_blocked: false,
        authority_eligible: artifact.requested_authority_eligible,
        freeze_gate: FreezeGate {
            active: false,
            status: FreezeGateStatus::StandbyNotAuthorized,
            gate_code: USF_FREEZE_GATE_CODE.to_string(),
            trigger_code: None,
            reason: format!(
                "Sem violação {ADV_SA_14_CONTROL_ID}/{FC_10_INVARIANT_ID}; trava de fase 0 preservada em {USF_FREEZE_GATE_CODE}"
            ),
        },
        violation_codes,
        policy_authority: USF_POLICY_AUTHORITY_ID.to_string(),
        detail: format!(
            "Artefato físico calibrado '{trimmed_id}' aprovado no portão {FC_10_INVARIANT_ID} sob {USF_POLICY_AUTHORITY_ID}"
        ),
    }
}

// -----------------------------------------------------------------------------
// Contrato e Schema do Manifesto Executável `ADV-SA-01..ADV-SA-14` (`P4-R5`)
// -----------------------------------------------------------------------------

/// Versão fechada do schema do manifesto adversarial `ADV-SA-01..ADV-SA-14` (`P4-R5`).
pub const SCHEMA_ADV_SA_MANIFEST_V0_1: &str = "arkhe.standalone.adv-sa.manifest.v0.1";

/// Caminho relativo canônico do manifesto `ADV-SA-01..ADV-SA-14` em `rafael-arkhe/arkhe-os`.
pub const ADV_SA_MANIFEST_RELATIVE_PATH: &str =
    "docs/contracts/arkhe-standalone-adv-sa-manifest-v0.1.json";

/// Repositório proprietário local verificado pelo agregador em `arkhe-os`.
pub const ADV_SA_LOCAL_OWNER_REPO: &str = "rafael-arkhe/arkhe-os";

/// Lista exaustiva e ordenada dos 14 identificadores adversariais `ADV-SA-01..ADV-SA-14`.
pub const ADV_SA_CANONICAL_IDS: [&str; 14] = [
    "ADV-SA-01",
    "ADV-SA-02",
    "ADV-SA-03",
    "ADV-SA-04",
    "ADV-SA-05",
    "ADV-SA-06",
    "ADV-SA-07",
    "ADV-SA-08",
    "ADV-SA-09",
    "ADV-SA-10",
    "ADV-SA-11",
    "ADV-SA-12",
    "ADV-SA-13",
    "ADV-SA-14",
];

/// Situação epistêmica de cobertura de um cenário `ADV-SA-*` no manifesto executável (`P4-R5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AdvSaCoverageStatus {
    /// Cenário pertencente a `rafael-arkhe/arkhe-os`, respaldado por testes reais verificados em disco.
    CoveredLocal,
    /// Cenário cuja superfície de runtime reside em outro repositório (sem fabricação de teste local).
    ExternalRepoScope,
}

/// Referência verificável a um teste real existente no repositório `rafael-arkhe/arkhe-os`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdvSaTestRef {
    pub crate_name: String,
    pub test_file: String,
    pub test_name: String,
}

/// Entrada fechada de um cenário adversarial `ADV-SA-01..ADV-SA-14` no manifesto executável.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdvSaScenarioEntry {
    pub adversarial_id: String,
    pub invariant_id: String,
    pub title: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p2_error_code: Option<arkhe_os_wormgraph::P2FailClosedErrorCode>,
    pub owner_repo: String,
    pub coverage_status: AdvSaCoverageStatus,
    pub test_refs: Vec<AdvSaTestRef>,
}

/// Manifesto fechado `ADV-SA-01..ADV-SA-14` para agregação e auditoria executável (`P4-R5`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdvSaManifest {
    pub schema_version: String,
    pub plan_ref: String,
    pub remediation_id: String,
    pub owner_repo: String,
    pub scenarios: Vec<AdvSaScenarioEntry>,
}

/// Relatório determinístico emitido pelo agregador executável do manifesto `ADV-SA-01..ADV-SA-14`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdvSaAggregationReport {
    pub schema_version: String,
    pub remediation_id: String,
    pub total_scenarios: usize,
    pub covered_local_count: usize,
    pub external_repo_count: usize,
    pub verified_test_refs_count: usize,
    pub p2_codes_covered: Vec<arkhe_os_wormgraph::P2FailClosedErrorCode>,
}

/// Interface normativa do verificador/agregador *fail-closed* do manifesto `ADV-SA-01..ADV-SA-14`.
pub trait AdvSaManifestVerifier: Send + Sync {
    /// Valida o manifesto contra a árvore real do repositório em `repo_root`, falhando em modo
    /// *fail-closed* caso algum ID `ADV-SA-01..ADV-SA-14`, código P2 ou teste referenciado falte.
    fn verify_manifest(
        &self,
        manifest: &AdvSaManifest,
        repo_root: &std::path::Path,
    ) -> Result<AdvSaAggregationReport, UsfError>;
}

/// Implementação estrita e *fail-closed* do agregador executável `ADV-SA-01..ADV-SA-14` (`P4-R5`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct StrictAdvSaManifestVerifier;

impl StrictAdvSaManifestVerifier {
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

fn contains_rust_test_fn(source: &str, test_name: &str) -> bool {
    let direct = format!("fn {test_name}(");
    let spaced = format!("fn {test_name} (");
    source.contains(&direct) || source.contains(&spaced)
}

impl AdvSaManifest {
    /// Carrega e desserializa em modo fechado (`deny_unknown_fields`) o manifesto `ADV-SA-01..ADV-SA-14`.
    pub fn load_from_path(path: &std::path::Path) -> Result<Self, UsfError> {
        let raw = std::fs::read_to_string(path).map_err(|err| UsfError::SchemaValidation {
            detail: format!(
                "falha ao ler manifesto ADV-SA em '{}': {err}",
                path.display()
            ),
        })?;
        serde_json::from_str::<Self>(&raw).map_err(|err| UsfError::SchemaValidation {
            detail: format!("manifesto ADV-SA inválido em '{}': {err}", path.display()),
        })
    }

    /// Executa a verificação agregada *fail-closed* do manifesto contra `repo_root`.
    pub fn verify_against_repo_root(
        &self,
        repo_root: &std::path::Path,
    ) -> Result<AdvSaAggregationReport, UsfError> {
        StrictAdvSaManifestVerifier::new().verify_manifest(self, repo_root)
    }
}

impl AdvSaManifestVerifier for StrictAdvSaManifestVerifier {
    fn verify_manifest(
        &self,
        manifest: &AdvSaManifest,
        repo_root: &std::path::Path,
    ) -> Result<AdvSaAggregationReport, UsfError> {
        use std::collections::BTreeSet;
        use std::path::Component;

        use arkhe_os_wormgraph::P2FailClosedErrorCode;

        if manifest.schema_version != SCHEMA_ADV_SA_MANIFEST_V0_1 {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "schema_version inválido no manifesto ADV-SA: esperado '{SCHEMA_ADV_SA_MANIFEST_V0_1}', recebido '{}'",
                    manifest.schema_version
                ),
            });
        }
        if manifest.remediation_id != "P4-R5" {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "remediation_id inválido no manifesto ADV-SA: esperado 'P4-R5', recebido '{}'",
                    manifest.remediation_id
                ),
            });
        }
        if manifest.owner_repo != ADV_SA_LOCAL_OWNER_REPO {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "owner_repo inválido no manifesto ADV-SA: esperado '{ADV_SA_LOCAL_OWNER_REPO}', recebido '{}'",
                    manifest.owner_repo
                ),
            });
        }
        if manifest.scenarios.len() != ADV_SA_CANONICAL_IDS.len() {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "manifesto ADV-SA deve declarar exatamente {} cenários (ADV-SA-01..ADV-SA-14), recebido {}",
                    ADV_SA_CANONICAL_IDS.len(),
                    manifest.scenarios.len()
                ),
            });
        }

        let mut covered_local_count = 0usize;
        let mut external_repo_count = 0usize;
        let mut verified_test_refs_count = 0usize;
        let mut p2_codes_covered: BTreeSet<P2FailClosedErrorCode> = BTreeSet::new();

        for (idx, expected_id) in ADV_SA_CANONICAL_IDS.iter().enumerate() {
            let entry = &manifest.scenarios[idx];
            if entry.adversarial_id != *expected_id {
                return Err(UsfError::SchemaValidation {
                    detail: format!(
                        "cenário na posição {idx} deve ser '{expected_id}', recebido '{}'",
                        entry.adversarial_id
                    ),
                });
            }
            if entry.invariant_id.trim().is_empty()
                || entry.title.trim().is_empty()
                || entry.owner_repo.trim().is_empty()
            {
                return Err(UsfError::SchemaValidation {
                    detail: format!(
                        "cenário '{}' possui metadados obrigatórios vazios (invariant_id/title/owner_repo)",
                        entry.adversarial_id
                    ),
                });
            }

            match entry.coverage_status {
                AdvSaCoverageStatus::CoveredLocal => {
                    if entry.owner_repo != ADV_SA_LOCAL_OWNER_REPO {
                        return Err(UsfError::SchemaValidation {
                            detail: format!(
                                "cenário '{}' marcado como COVERED_LOCAL exige owner_repo='{ADV_SA_LOCAL_OWNER_REPO}', recebido '{}'",
                                entry.adversarial_id, entry.owner_repo
                            ),
                        });
                    }
                    if entry.test_refs.is_empty() {
                        return Err(UsfError::SchemaValidation {
                            detail: format!(
                                "cenário '{}' marcado como COVERED_LOCAL exige ao menos um test_ref verificável",
                                entry.adversarial_id
                            ),
                        });
                    }
                    for test_ref in &entry.test_refs {
                        if test_ref.crate_name.trim().is_empty()
                            || test_ref.test_file.trim().is_empty()
                            || test_ref.test_name.trim().is_empty()
                        {
                            return Err(UsfError::SchemaValidation {
                                detail: format!(
                                    "cenário '{}' contém test_ref com campos vazios",
                                    entry.adversarial_id
                                ),
                            });
                        }
                        let rel_path = std::path::Path::new(&test_ref.test_file);
                        if rel_path.is_absolute()
                            || rel_path.components().any(|c| {
                                matches!(
                                    c,
                                    Component::ParentDir
                                        | Component::RootDir
                                        | Component::Prefix(_)
                                )
                            })
                        {
                            return Err(UsfError::SchemaValidation {
                                detail: format!(
                                    "cenário '{}' contém caminho inseguro/absoluto em test_file: '{}'",
                                    entry.adversarial_id, test_ref.test_file
                                ),
                            });
                        }
                        let full_path = repo_root.join(rel_path);
                        let source = std::fs::read_to_string(&full_path).map_err(|err| {
                            UsfError::SchemaValidation {
                                detail: format!(
                                    "cenário '{}' referencia arquivo de teste inexistente '{}': {err}",
                                    entry.adversarial_id,
                                    full_path.display()
                                ),
                            }
                        })?;
                        if !contains_rust_test_fn(&source, &test_ref.test_name) {
                            return Err(UsfError::SchemaValidation {
                                detail: format!(
                                    "cenário '{}' referencia teste inexistente 'fn {}' em '{}'",
                                    entry.adversarial_id, test_ref.test_name, test_ref.test_file
                                ),
                            });
                        }
                        verified_test_refs_count += 1;
                    }
                    if let Some(code) = entry.p2_error_code {
                        p2_codes_covered.insert(code);
                    }
                    covered_local_count += 1;
                }
                AdvSaCoverageStatus::ExternalRepoScope => {
                    if entry.owner_repo == ADV_SA_LOCAL_OWNER_REPO {
                        return Err(UsfError::SchemaValidation {
                            detail: format!(
                                "cenário '{}' pertence a '{ADV_SA_LOCAL_OWNER_REPO}' e não pode ser classificado como EXTERNAL_REPO_SCOPE",
                                entry.adversarial_id
                            ),
                        });
                    }
                    if !entry.test_refs.is_empty() {
                        return Err(UsfError::SchemaValidation {
                            detail: format!(
                                "cenário externo '{}' não deve declarar test_refs locais fabricados",
                                entry.adversarial_id
                            ),
                        });
                    }
                    external_repo_count += 1;
                }
            }
        }

        for required_code in P2FailClosedErrorCode::ALL {
            if !p2_codes_covered.contains(&required_code) {
                return Err(UsfError::SchemaValidation {
                    detail: format!(
                        "manifesto ADV-SA não cobre localmente o código canônico P2 obrigatório '{}'",
                        required_code.as_str()
                    ),
                });
            }
        }

        Ok(AdvSaAggregationReport {
            schema_version: manifest.schema_version.clone(),
            remediation_id: manifest.remediation_id.clone(),
            total_scenarios: manifest.scenarios.len(),
            covered_local_count,
            external_repo_count,
            verified_test_refs_count,
            p2_codes_covered: p2_codes_covered.into_iter().collect(),
        })
    }
}

/// Carrega e valida o manifesto canônico `ADV-SA-01..ADV-SA-14` a partir de `repo_root`.
pub fn verify_adv_sa_manifest_at(
    repo_root: &std::path::Path,
) -> Result<AdvSaAggregationReport, UsfError> {
    let manifest_path = repo_root.join(ADV_SA_MANIFEST_RELATIVE_PATH);
    let manifest = AdvSaManifest::load_from_path(&manifest_path)?;
    manifest.verify_against_repo_root(repo_root)
}
