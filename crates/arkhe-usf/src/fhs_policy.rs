//! Política fechada de hierarquia e montagem FHS (`FhsMountPolicy`) da Universal Systems Foundry.
//!
//! Submódulo extraído de `security_contracts.rs` preservando 100% de compatibilidade
//! pública via reexportação em `arkhe_usf::security_contracts` e `arkhe_usf::contracts`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::contracts::TrustZone;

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
