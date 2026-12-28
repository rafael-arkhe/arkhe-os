//! Política fechada de hierarquia e montagem FHS (`FhsMountPolicy`) da Universal Systems Foundry.
//!
//! Submódulo extraído de `security_contracts.rs` preservando 100% de compatibilidade
//! pública via reexportação em `arkhe_usf::security_contracts` e `arkhe_usf::contracts`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::contracts::{is_valid_sha256_digest, TrustZone, UsfError};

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
