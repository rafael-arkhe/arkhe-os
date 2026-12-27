//! Contratos fechados (`USF-SCHEMA-01`, `draft-2020-12`, `additionalProperties: false`)
//! da Universal Systems Foundry (`F1`).
//!
//! Inclui `UCC`, `PC`, `EC`, `AC`, `EVC`, `LC`, `EventEnvelope`, `IdempotencyLedger`
//! e `LabManifest`, com validações *fail-closed* e regras normativas (`USF-I02`,
//! `USF-PC-COMPAT`, anti-regressão de 1 byte e bloqueio `LAB-10`).

use std::collections::BTreeMap;

use semver::{Version, VersionReq};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const SCHEMA_UCC_V1: &str = "usf.contract.ucc.v1";
pub const SCHEMA_PC_V1: &str = "usf.contract.pc.v1";
pub const SCHEMA_EC_V1: &str = "usf.contract.ec.v1";
pub const SCHEMA_AC_V1: &str = "usf.contract.ac.v1";
pub const SCHEMA_EVC_V1: &str = "usf.contract.evc.v1";
pub const SCHEMA_EVENT_V1: &str = "usf.event.v1";
pub const SCHEMA_LAB_MANIFEST_V1: &str = "usf.lab.manifest.v1";
pub const SCHEMA_POLICY_DECISION_V1: &str = "usf.contract.policy-decision.v1";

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
        }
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

/// Valida `lab_id` conforme `^LAB-(0[1-9]|1[0-9]|2[0-5])$`.
pub fn is_valid_lab_id(s: &str) -> bool {
    let Some(num_str) = s.strip_prefix("LAB-") else {
        return false;
    };
    if num_str.len() != 2 || !num_str.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    matches!(num_str.parse::<u8>(), Ok(1..=25))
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

/// Veredito de decisão do `PolicyEngine`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PolicyVerdict {
    Allow,
    Deny,
}

/// Solicitação fechada de avaliação ao `PolicyEngine`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRequest {
    pub identity: String,
    pub lab_id: String,
    pub trust_zone: TrustZone,
    pub requested_permissions: Vec<String>,
    pub target_ports: Vec<String>,
    pub scope: ExecutionScope,
}

fn deserialize_policy_decision_schema_version<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let version = String::deserialize(deserializer)?;
    if version != SCHEMA_POLICY_DECISION_V1 {
        return Err(serde::de::Error::custom(format!(
            "PolicyDecision.schema_version esperado '{SCHEMA_POLICY_DECISION_V1}', recebido '{version}'"
        )));
    }
    Ok(version)
}

/// Decisão fechada emitida pelo `PolicyEngine` (`usf.contract.policy-decision.v1`)
/// com `schema_version` canônico validado *fail-closed* e digest verificável.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyDecision {
    #[serde(deserialize_with = "deserialize_policy_decision_schema_version")]
    pub schema_version: String,
    pub decision_id: String,
    pub identity: String,
    pub lab_id: String,
    pub trust_zone: TrustZone,
    pub scope: ExecutionScope,
    pub verdict: PolicyVerdict,
    pub granted_permissions: Vec<String>,
    pub reason: String,
    pub decision_digest: String,
}

impl PolicyDecision {
    /// Valida *fail-closed* o contrato fechado `PolicyDecision` e sua `schema_version`.
    pub fn validate(&self) -> Result<(), UsfError> {
        if self.schema_version != SCHEMA_POLICY_DECISION_V1 {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "PolicyDecision.schema_version esperado '{SCHEMA_POLICY_DECISION_V1}', recebido '{}'",
                    self.schema_version
                ),
            });
        }
        if self.decision_id.trim().is_empty()
            || self.identity.trim().is_empty()
            || self.reason.trim().is_empty()
        {
            return Err(UsfError::SchemaValidation {
                detail: "PolicyDecision.decision_id, identity e reason são obrigatórios"
                    .to_string(),
            });
        }
        if !is_valid_lab_id(&self.lab_id) {
            return Err(UsfError::SchemaValidation {
                detail: format!("PolicyDecision.lab_id inválido: '{}'", self.lab_id),
            });
        }
        if !is_valid_sha256_digest(&self.decision_digest) {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "PolicyDecision.decision_digest inválido: '{}'",
                    self.decision_digest
                ),
            });
        }
        Ok(())
    }
}

/// Submissão fechada de `Settings` (`P7`) tratada exclusivamente como `Intent` (`USF-I15` / `TH-12`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingsIntent {
    pub actor_identity: String,
    pub setting_key: String,
    pub new_value: String,
    pub trust_zone: TrustZone,
    pub scope: ExecutionScope,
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
