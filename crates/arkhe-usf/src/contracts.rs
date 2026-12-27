//! Contratos fechados (`USF-SCHEMA-01`, `draft-2020-12`, `additionalProperties: false`)
//! da Universal Systems Foundry (`F1`).
//!
//! Inclui `UCC`, `PC`, `EC`, `AC`, `EVC`, `LC`, `EventEnvelope`, `IdempotencyLedger`
//! e `LabManifest`, com validações *fail-closed* e regras normativas (`USF-I02`,
//! `USF-PC-COMPAT`, anti-regressão de 1 byte e bloqueio `LAB-10`).

use std::collections::{BTreeMap, BTreeSet};

use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};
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
pub const SCHEMA_SEC_ATTESTATION_V1: &str = "usf.sec.attestation.v1";
pub const SCHEMA_SEC_BASELINE_PROFILE_V1: &str = "usf.sec.baseline-profile.v1";
pub const SCHEMA_SEC_EXCEPTION_V1: &str = "usf.sec.exception.v1";
pub const SCHEMA_SEC_BASELINE_VERDICT_V1: &str = "usf.sec.baseline-verdict.v1";

/// Duração máxima permitida (90 dias em segundos) para uma `SecurityException` (`USF-SEC-I06`).
pub const MAX_SECURITY_EXCEPTION_DURATION_SECS: i64 = 90 * 24 * 60 * 60;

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

/// Allowlist mínima canônica de dispositivos permitidos sob `/dev` em `ALLOWLIST_MINIMAL`.
pub const FHS_DEV_MINIMAL_ALLOWLIST: &[&str] = &["/dev/null", "/dev/zero", "/dev/urandom"];

/// Os 7 caminhos FHS complementares cobertos pela matriz de compatibilidade de 15 caminhos
/// (`USF-FILESYSTEM-HIERARCHY-CONTRACT-v0.2`), somando-se aos 8 pontos granulares
/// (`/boot`, `/etc`, `/opt`, `/var`, `/tmp`, `/home`, `/root`, `/dev`).
pub const FHS_COMPLEMENTARY_PATHS: [&str; 7] =
    ["/bin", "/sbin", "/usr", "/lib", "/lib64", "/proc", "/sys"];

/// Estado fechado de compatibilidade FHS (9 estados normativos da especificação v0.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FhsCompatibilityState {
    SupportedNatively,
    SupportedAsProjection,
    Conditional,
    RestrictedProjection,
    ControlledDeviceProjection,
    ControlledRuntimeProjection,
    ControlledBootProjection,
    Unsupported,
    NotApplicable,
}

/// Operação de acesso a sistema de arquivos avaliada por `FhsMountPolicy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum FhsAccessOp {
    Read,
    Write,
    Execute,
    DeviceIo,
}

/// Modo de montagem fechado para `/boot`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BootMountMode {
    RoDigestVerified,
    Deny,
}

/// Modo de montagem fechado para `/etc`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EtcMountMode {
    RoSettingsIntentOnly,
}

/// Modo de montagem fechado para `/opt`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OptMountMode {
    RoArtifactDigest,
}

/// Modo de montagem fechado para `/var`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum VarMountMode {
    RwZoneScoped,
    RoOnly,
}

/// Modo de montagem fechado para `/tmp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TmpMountMode {
    RwEphemeralNoexec,
}

/// Modo de montagem fechado para `/home`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum HomeMountMode {
    RwNonRoot,
    RoNonRoot,
    Deny,
}

/// Modo de montagem fechado para `/root` (sempre negado).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RootMountMode {
    Deny,
}

/// Modo de montagem fechado para `/dev`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DevMountMode {
    AllowlistMinimal,
    Deny,
}

/// Solicitação de acesso a caminho FHS avaliada de forma *fail-closed*.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FhsAccessRequest {
    pub path: String,
    pub operation: FhsAccessOp,
    pub actor_is_root: bool,
    pub caller_zone: TrustZone,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_digest: Option<String>,
}

/// Perfil fechado de política de montagem FHS (`FhsMountPolicy`) integrado a
/// `ExecutionContract` e `LabManifest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FhsMountPolicy {
    pub boot: BootMountMode,
    pub etc: EtcMountMode,
    pub opt: OptMountMode,
    pub var: VarMountMode,
    pub tmp: TmpMountMode,
    pub home: HomeMountMode,
    pub root: RootMountMode,
    pub dev: DevMountMode,
    /// Dispositivos permitidos sob `/dev` quando `dev == DevMountMode::AllowlistMinimal`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dev_allowlist: Vec<String>,
    /// Zonas de confiança explicitamente autorizadas para acesso a `/dev`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dev_authorized_zones: Vec<TrustZone>,
    /// Zona de confiança vinculada ao contrato/manifesto para isolamento de `/var` e `/dev`.
    pub bound_trust_zone: TrustZone,
    /// Matriz de compatibilidade fechada para os 7 caminhos FHS complementares
    /// (`/bin`, `/sbin`, `/usr`, `/lib`, `/lib64`, `/proc`, `/sys`), estendendo a
    /// cobertura normativa para todos os 15 caminhos FHS sem quebrar compatibilidade.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fhs_compatibility_matrix: BTreeMap<String, FhsCompatibilityState>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FhsTopMount {
    Boot,
    Etc,
    Opt,
    Var,
    Tmp,
    Home,
    Root,
    Dev,
}

impl FhsMountPolicy {
    /// Constrói o perfil *fail-closed* mais restritivo padrão para uma `TrustZone`.
    pub fn strict_for_zone(zone: TrustZone) -> Self {
        Self {
            boot: BootMountMode::Deny,
            etc: EtcMountMode::RoSettingsIntentOnly,
            opt: OptMountMode::RoArtifactDigest,
            var: if zone == TrustZone::Z0 {
                VarMountMode::RoOnly
            } else {
                VarMountMode::RwZoneScoped
            },
            tmp: TmpMountMode::RwEphemeralNoexec,
            home: HomeMountMode::Deny,
            root: RootMountMode::Deny,
            dev: DevMountMode::Deny,
            dev_allowlist: Vec::new(),
            dev_authorized_zones: Vec::new(),
            bound_trust_zone: zone,
            fhs_compatibility_matrix: BTreeMap::new(),
        }
    }

    /// Retorna a matriz padrão *fail-closed* para os 7 caminhos FHS complementares.
    pub fn default_complementary_matrix() -> BTreeMap<String, FhsCompatibilityState> {
        let mut matrix = BTreeMap::new();
        matrix.insert(
            "/bin".to_string(),
            FhsCompatibilityState::RestrictedProjection,
        );
        matrix.insert(
            "/sbin".to_string(),
            FhsCompatibilityState::RestrictedProjection,
        );
        matrix.insert(
            "/usr".to_string(),
            FhsCompatibilityState::SupportedAsProjection,
        );
        matrix.insert(
            "/lib".to_string(),
            FhsCompatibilityState::RestrictedProjection,
        );
        matrix.insert(
            "/lib64".to_string(),
            FhsCompatibilityState::RestrictedProjection,
        );
        matrix.insert(
            "/proc".to_string(),
            FhsCompatibilityState::ControlledRuntimeProjection,
        );
        matrix.insert("/sys".to_string(), FhsCompatibilityState::Unsupported);
        matrix
    }

    /// Preenche `fhs_compatibility_matrix` com os 7 caminhos FHS complementares padrão,
    /// completando a cobertura explícita dos 15 caminhos FHS.
    pub fn with_default_complementary_matrix(mut self) -> Self {
        self.fhs_compatibility_matrix = Self::default_complementary_matrix();
        self
    }

    /// Valida a coerência estrutural e *fail-closed* de `FhsMountPolicy` contra a `TrustZone` esperada.
    pub fn validate(&self, expected_zone: TrustZone) -> Result<(), UsfError> {
        if self.bound_trust_zone != expected_zone {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "FhsMountPolicy.bound_trust_zone ({:?}) diverge da TrustZone esperada ({expected_zone:?})",
                    self.bound_trust_zone
                ),
            });
        }
        if expected_zone == TrustZone::Z0 && self.var == VarMountMode::RwZoneScoped {
            return Err(UsfError::SchemaValidation {
                detail: "FhsMountPolicy.var não pode ser RW_ZONE_SCOPED em TrustZone::Z0"
                    .to_string(),
            });
        }
        match self.dev {
            DevMountMode::Deny => {
                if !self.dev_allowlist.is_empty() || !self.dev_authorized_zones.is_empty() {
                    return Err(UsfError::SchemaValidation {
                        detail: "FhsMountPolicy.dev == DENY exige dev_allowlist e dev_authorized_zones vazios"
                            .to_string(),
                    });
                }
            }
            DevMountMode::AllowlistMinimal => {
                if expected_zone == TrustZone::Z0 {
                    return Err(UsfError::SchemaValidation {
                        detail:
                            "FhsMountPolicy.dev == ALLOWLIST_MINIMAL é proibido em TrustZone::Z0"
                                .to_string(),
                    });
                }
                if self.dev_allowlist.is_empty() {
                    return Err(UsfError::SchemaValidation {
                        detail:
                            "FhsMountPolicy.dev == ALLOWLIST_MINIMAL exige dev_allowlist não vazia"
                                .to_string(),
                    });
                }
                for dev_path in &self.dev_allowlist {
                    if !FHS_DEV_MINIMAL_ALLOWLIST.contains(&dev_path.as_str()) {
                        return Err(UsfError::SchemaValidation {
                            detail: format!(
                                "dispositivo '{dev_path}' não pertence à allowlist mínima permitida de /dev"
                            ),
                        });
                    }
                }
                if self.dev_authorized_zones.is_empty() {
                    return Err(UsfError::SchemaValidation {
                        detail: "FhsMountPolicy.dev == ALLOWLIST_MINIMAL exige dev_authorized_zones não vazia"
                            .to_string(),
                    });
                }
                if self.dev_authorized_zones.contains(&TrustZone::Z0) {
                    return Err(UsfError::SchemaValidation {
                        detail: "TrustZone::Z0 não pode constar em dev_authorized_zones"
                            .to_string(),
                    });
                }
            }
        }
        for path in self.fhs_compatibility_matrix.keys() {
            if !FHS_COMPLEMENTARY_PATHS.contains(&path.as_str()) {
                return Err(UsfError::SchemaValidation {
                    detail: format!(
                        "caminho '{path}' em FhsMountPolicy.fhs_compatibility_matrix fora dos 7 caminhos FHS complementares"
                    ),
                });
            }
        }
        Ok(())
    }

    /// Avalia uma solicitação de acesso FHS em modo estritamente *fail-closed*.
    ///
    /// O parâmetro `etc_settings_intent_approved` só deve ser definido como `true`
    /// pelo `PolicyEngine` após verificação criptográfica de `SettingsIntent` + `PolicyDecision`.
    pub fn check_access(
        &self,
        req: &FhsAccessRequest,
        etc_settings_intent_approved: bool,
    ) -> Result<(), UsfError> {
        self.validate(self.bound_trust_zone)
            .map_err(|err| UsfError::FhsMountDenied {
                path: req.path.clone(),
                operation: req.operation,
                detail: format!("política FHS inválida: {err}"),
            })?;

        let (mount, sub_segments) = parse_fhs_path(&req.path, req.operation)?;

        if req.caller_zone != self.bound_trust_zone {
            return Err(UsfError::FhsMountDenied {
                path: req.path.clone(),
                operation: req.operation,
                detail: format!(
                    "caller_zone ({:?}) diverge da zona vinculada ({:?})",
                    req.caller_zone, self.bound_trust_zone
                ),
            });
        }

        match mount {
            FhsTopMount::Boot => match self.boot {
                BootMountMode::Deny => Err(UsfError::FhsMountDenied {
                    path: req.path.clone(),
                    operation: req.operation,
                    detail: "/boot configurado como DENY".to_string(),
                }),
                BootMountMode::RoDigestVerified => match req.operation {
                    FhsAccessOp::Read => match req.artifact_digest.as_deref() {
                        Some(d) if is_valid_sha256_digest(d) => Ok(()),
                        _ => Err(UsfError::FhsMountDenied {
                            path: req.path.clone(),
                            operation: req.operation,
                            detail:
                                "/boot exige artifact_digest SHA-256 válido em RO_DIGEST_VERIFIED"
                                    .to_string(),
                        }),
                    },
                    FhsAccessOp::Write | FhsAccessOp::Execute | FhsAccessOp::DeviceIo => {
                        Err(UsfError::FhsMountDenied {
                            path: req.path.clone(),
                            operation: req.operation,
                            detail: "escrita, mutação ou execução em /boot é estritamente proibida"
                                .to_string(),
                        })
                    }
                },
            },
            FhsTopMount::Etc => match self.etc {
                EtcMountMode::RoSettingsIntentOnly => match req.operation {
                    FhsAccessOp::Read => Ok(()),
                    FhsAccessOp::Write => {
                        if etc_settings_intent_approved {
                            Ok(())
                        } else {
                            Err(UsfError::FhsMountDenied {
                                path: req.path.clone(),
                                operation: req.operation,
                                detail: "escrita direta em /etc bloqueada: requer SettingsIntent aprovado pelo PolicyEngine"
                                    .to_string(),
                            })
                        }
                    }
                    FhsAccessOp::Execute | FhsAccessOp::DeviceIo => Err(UsfError::FhsMountDenied {
                        path: req.path.clone(),
                        operation: req.operation,
                        detail: "operação incompatível com /etc (RO_SETTINGS_INTENT_ONLY)"
                            .to_string(),
                    }),
                },
            },
            FhsTopMount::Opt => match self.opt {
                OptMountMode::RoArtifactDigest => match req.operation {
                    FhsAccessOp::Read | FhsAccessOp::Execute => match req.artifact_digest.as_deref()
                    {
                        Some(d) if is_valid_sha256_digest(d) => Ok(()),
                        _ => Err(UsfError::FhsMountDenied {
                            path: req.path.clone(),
                            operation: req.operation,
                            detail:
                                "/opt exige artifact_digest SHA-256 válido em RO_ARTIFACT_DIGEST"
                                    .to_string(),
                        }),
                    },
                    FhsAccessOp::Write | FhsAccessOp::DeviceIo => Err(UsfError::FhsMountDenied {
                        path: req.path.clone(),
                        operation: req.operation,
                        detail: "mutação em /opt é proibida (RO_ARTIFACT_DIGEST)".to_string(),
                    }),
                },
            },
            FhsTopMount::Var => {
                let Some(zone_seg) = sub_segments.first() else {
                    return Err(UsfError::FhsMountDenied {
                        path: req.path.clone(),
                        operation: req.operation,
                        detail: "/var exige prefixo de isolamento por TrustZone (/var/z0..z6/...)"
                            .to_string(),
                    });
                };
                let Some(path_zone) = parse_trust_zone_segment(zone_seg) else {
                    return Err(UsfError::FhsMountDenied {
                        path: req.path.clone(),
                        operation: req.operation,
                        detail: format!(
                            "segmento de zona inválido '{zone_seg}' em /var (esperado z0..z6)"
                        ),
                    });
                };
                if path_zone != self.bound_trust_zone {
                    return Err(UsfError::FhsMountDenied {
                        path: req.path.clone(),
                        operation: req.operation,
                        detail: format!(
                            "acesso cross-zone em /var bloqueado: caminho pertence a {:?}, zona vinculada é {:?}",
                            path_zone, self.bound_trust_zone
                        ),
                    });
                }
                match (self.var, req.operation) {
                    (VarMountMode::RwZoneScoped, FhsAccessOp::Read | FhsAccessOp::Write) => Ok(()),
                    (VarMountMode::RoOnly, FhsAccessOp::Read) => Ok(()),
                    (VarMountMode::RoOnly, FhsAccessOp::Write) => Err(UsfError::FhsMountDenied {
                        path: req.path.clone(),
                        operation: req.operation,
                        detail: "escrita em /var bloqueada sob modo RO_ONLY".to_string(),
                    }),
                    (_, FhsAccessOp::Execute | FhsAccessOp::DeviceIo) => {
                        Err(UsfError::FhsMountDenied {
                            path: req.path.clone(),
                            operation: req.operation,
                            detail: "execução ou DeviceIo em /var é proibida".to_string(),
                        })
                    }
                }
            }
            FhsTopMount::Tmp => match (self.tmp, req.operation) {
                (TmpMountMode::RwEphemeralNoexec, FhsAccessOp::Read | FhsAccessOp::Write) => Ok(()),
                (TmpMountMode::RwEphemeralNoexec, FhsAccessOp::Execute) => {
                    Err(UsfError::FhsMountDenied {
                        path: req.path.clone(),
                        operation: req.operation,
                        detail: "execução em /tmp é bloqueada (RW_EPHEMERAL_NOEXEC)".to_string(),
                    })
                }
                (TmpMountMode::RwEphemeralNoexec, FhsAccessOp::DeviceIo) => {
                    Err(UsfError::FhsMountDenied {
                        path: req.path.clone(),
                        operation: req.operation,
                        detail: "DeviceIo em /tmp é proibido".to_string(),
                    })
                }
            },
            FhsTopMount::Home => match self.home {
                HomeMountMode::Deny => Err(UsfError::FhsMountDenied {
                    path: req.path.clone(),
                    operation: req.operation,
                    detail: "/home configurado como DENY".to_string(),
                }),
                HomeMountMode::RoNonRoot | HomeMountMode::RwNonRoot if req.actor_is_root => {
                    Err(UsfError::FhsMountDenied {
                        path: req.path.clone(),
                        operation: req.operation,
                        detail: "acesso como root em /home é proibido (NON_ROOT)".to_string(),
                    })
                }
                HomeMountMode::RoNonRoot => match req.operation {
                    FhsAccessOp::Read => Ok(()),
                    FhsAccessOp::Write | FhsAccessOp::Execute | FhsAccessOp::DeviceIo => {
                        Err(UsfError::FhsMountDenied {
                            path: req.path.clone(),
                            operation: req.operation,
                            detail: "mutação/execução em /home bloqueada sob RO_NON_ROOT"
                                .to_string(),
                        })
                    }
                },
                HomeMountMode::RwNonRoot => match req.operation {
                    FhsAccessOp::Read | FhsAccessOp::Write => Ok(()),
                    FhsAccessOp::Execute | FhsAccessOp::DeviceIo => Err(UsfError::FhsMountDenied {
                        path: req.path.clone(),
                        operation: req.operation,
                        detail: "execução/DeviceIo em /home é proibida".to_string(),
                    }),
                },
            },
            FhsTopMount::Root => Err(UsfError::FhsMountDenied {
                path: req.path.clone(),
                operation: req.operation,
                detail: "/root é estritamente negado (DENY)".to_string(),
            }),
            FhsTopMount::Dev => match self.dev {
                DevMountMode::Deny => Err(UsfError::FhsMountDenied {
                    path: req.path.clone(),
                    operation: req.operation,
                    detail: "/dev configurado como DENY".to_string(),
                }),
                DevMountMode::AllowlistMinimal => {
                    if req.operation == FhsAccessOp::Execute {
                        return Err(UsfError::FhsMountDenied {
                            path: req.path.clone(),
                            operation: req.operation,
                            detail: "execução em /dev é proibida".to_string(),
                        });
                    }
                    if !self.dev_authorized_zones.contains(&req.caller_zone) {
                        return Err(UsfError::FhsMountDenied {
                            path: req.path.clone(),
                            operation: req.operation,
                            detail: format!(
                                "zona {:?} não autorizada para acesso a /dev",
                                req.caller_zone
                            ),
                        });
                    }
                    if !self.dev_allowlist.contains(&req.path)
                        || !FHS_DEV_MINIMAL_ALLOWLIST.contains(&req.path.as_str())
                    {
                        return Err(UsfError::FhsMountDenied {
                            path: req.path.clone(),
                            operation: req.operation,
                            detail: format!(
                                "dispositivo '{}' fora da allowlist mínima autorizada",
                                req.path
                            ),
                        });
                    }
                    Ok(())
                }
            },
        }
    }
}

fn parse_trust_zone_segment(segment: &str) -> Option<TrustZone> {
    match segment {
        "z0" => Some(TrustZone::Z0),
        "z1" => Some(TrustZone::Z1),
        "z2" => Some(TrustZone::Z2),
        "z3" => Some(TrustZone::Z3),
        "z4" => Some(TrustZone::Z4),
        "z5" => Some(TrustZone::Z5),
        "z6" => Some(TrustZone::Z6),
        _ => None,
    }
}

fn parse_fhs_path(
    path: &str,
    operation: FhsAccessOp,
) -> Result<(FhsTopMount, Vec<&str>), UsfError> {
    if !path.starts_with('/') {
        return Err(UsfError::FhsMountDenied {
            path: path.to_string(),
            operation,
            detail: "caminho FHS deve ser absoluto (iniciar com '/')".to_string(),
        });
    }
    if path.contains('\0') || path.contains('\\') || path.bytes().any(|b| b.is_ascii_control()) {
        return Err(UsfError::FhsMountDenied {
            path: path.to_string(),
            operation,
            detail: "caminho FHS contém caracteres de controle ou separadores inválidos"
                .to_string(),
        });
    }

    let trimmed = &path[1..];
    if trimmed.is_empty() {
        return Err(UsfError::FhsMountDenied {
            path: path.to_string(),
            operation,
            detail: "acesso à raiz '/' fora dos pontos de montagem FHS cobertos".to_string(),
        });
    }

    let segments: Vec<&str> = trimmed.split('/').collect();
    for seg in &segments {
        if seg.is_empty() {
            return Err(UsfError::FhsMountDenied {
                path: path.to_string(),
                operation,
                detail: "caminho FHS contém barra duplicada ou barra final vazia".to_string(),
            });
        }
        if *seg == "." || *seg == ".." {
            return Err(UsfError::FhsMountDenied {
                path: path.to_string(),
                operation,
                detail: "traversal de caminho ('.' ou '..') rejeitado fail-closed".to_string(),
            });
        }
    }

    let top = match segments[0] {
        "boot" => FhsTopMount::Boot,
        "etc" => FhsTopMount::Etc,
        "opt" => FhsTopMount::Opt,
        "var" => FhsTopMount::Var,
        "tmp" => FhsTopMount::Tmp,
        "home" => FhsTopMount::Home,
        "root" => FhsTopMount::Root,
        "dev" => FhsTopMount::Dev,
        other => {
            return Err(UsfError::FhsMountDenied {
                path: path.to_string(),
                operation,
                detail: format!("ponto de montagem '/{other}' não coberto pela FhsMountPolicy"),
            });
        }
    };

    Ok((top, segments[1..].to_vec()))
}

/// Valida digest no formato `sha256:<64 hex lowercase>`.
pub fn is_valid_sha256_digest(s: &str) -> bool {
    let Some(hex_part) = s.strip_prefix("sha256:") else {
        return false;
    };
    hex_part.len() == 64
        && hex_part
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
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
