//! Contratos fechados de segurança e isolamento de montagem FHS da Universal Systems Foundry.
//!
//! Módulo extraído de `contracts.rs` preservando 100% de compatibilidade via reexportação pública:
//! - Perfil `FhsMountPolicy` e matriz complementar de 15 caminhos FHS;
//! - Baseline normativo `USF-SEC-HARDENING-BASELINE-v0.1` (`SEC-BOOT-001`, `SEC-FW-001`, `SEC-BOOT-002`,
//!   `SecurityControlAttestation`, `SecurityBaselineProfile`, `SecurityException`, `SecurityBaselineVerdict`).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::canonical::canonical_struct_digest;
use crate::contracts::{is_valid_sha256_digest, parse_utc_timestamp, TrustZone, UsfError};

pub const SCHEMA_SEC_ATTESTATION_V1: &str = "usf.sec.attestation.v1";
pub const SCHEMA_SEC_BASELINE_PROFILE_V1: &str = "usf.sec.baseline-profile.v1";
pub const SCHEMA_SEC_EXCEPTION_V1: &str = "usf.sec.exception.v1";
pub const SCHEMA_SEC_BASELINE_VERDICT_V1: &str = "usf.sec.baseline-verdict.v1";

/// Duração máxima permitida (90 dias em segundos) para uma `SecurityException` (`USF-SEC-I06`).
pub const MAX_SECURITY_EXCEPTION_DURATION_SECS: i64 = 90 * 24 * 60 * 60;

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
