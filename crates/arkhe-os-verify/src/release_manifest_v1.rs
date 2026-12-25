use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::release_manifest::{OsReleaseManifestError, OsReleaseManifestV1};

/// Versão canônica do schema do manifesto único de release OS-level (`0tQjHiXVjmM`).
pub const OS_RELEASE_MANIFEST_VERSION_V1: &str = "arkhe.os.release-manifest.v1";

/// Identificador canônico do loop de entrega instalável unificada.
pub const OS_RELEASE_LOOP_ID: &str = "0tQjHiXVjmM";

/// Conjunto obrigatório de targets OS-level que todo manifesto de release deve cobrir.
pub const REQUIRED_OS_RELEASE_TARGETS: [OsReleaseTarget; 6] = [
    OsReleaseTarget::Apkbuild,
    OsReleaseTarget::AppImage,
    OsReleaseTarget::Pkgbuild,
    OsReleaseTarget::Systemd,
    OsReleaseTarget::Cli,
    OsReleaseTarget::Mcp,
];

/// Targets OS-level cobertos pelo manifesto único de release.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OsReleaseTarget {
    Apkbuild,
    #[serde(rename = "appimage")]
    AppImage,
    Pkgbuild,
    Systemd,
    Cli,
    Mcp,
}

impl OsReleaseTarget {
    /// Nome canônico serializado do target.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Apkbuild => "apkbuild",
            Self::AppImage => "appimage",
            Self::Pkgbuild => "pkgbuild",
            Self::Systemd => "systemd",
            Self::Cli => "cli",
            Self::Mcp => "mcp",
        }
    }
}

impl fmt::Display for OsReleaseTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Estado canônico de um smoke test de contrato no manifesto de release.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmokeTestStatus {
    Passed,
    Failed,
    Skipped,
}

impl fmt::Display for SmokeTestStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::Skipped => "skipped",
        };
        f.write_str(label)
    }
}

/// Registro de execução de smoke test associado a um target OS-level.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SmokeTestRecord {
    pub status: SmokeTestStatus,
    pub command: String,
    pub summary: String,
}

/// Artefato individual listado sob um target OS-level com checksum SHA-256 real.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OsReleaseArtifact {
    pub name: String,
    pub path: String,
    pub sha256: String,
    pub size_bytes: u64,
}

/// Entrada de um target OS-level no manifesto único de release.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OsReleaseTargetEntry {
    pub target: OsReleaseTarget,
    pub artifacts: Vec<OsReleaseArtifact>,
    pub smoke_test: SmokeTestRecord,
}

/// Relatório estruturado emitido pelo verificador de manifesto OS-level.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsReleaseManifestReport {
    pub status: String,
    pub schema_version: String,
    pub release_version: String,
    pub verified_targets: Vec<OsReleaseTarget>,
    pub verified_artifacts: usize,
    pub sha256_digests: BTreeMap<String, String>,
}

/// Interface do verificador fail-closed de manifestos de release OS-level.
pub trait OsReleaseManifestVerifier {
    /// Valida contrato estrutural, cobertura dos 6 targets obrigatórios,
    /// checksums SHA-256 reais no disco e status dos smoke tests.
    fn verify_manifest(
        &self,
        manifest: &OsReleaseManifestV1,
        base_dir: &Path,
    ) -> Result<OsReleaseManifestReport, OsReleaseManifestError>;
}
