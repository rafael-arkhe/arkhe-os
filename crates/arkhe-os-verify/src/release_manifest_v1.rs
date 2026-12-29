use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Component, Path};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::release_manifest::is_valid_sha256_hex;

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

/// Manifesto único de release OS-level (`arkhe.os.release-manifest.v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OsReleaseManifestV1 {
    pub schema_version: String,
    pub loop_id: String,
    pub release_version: String,
    pub generated_at_utc: String,
    pub targets: Vec<OsReleaseTargetEntry>,
}

impl OsReleaseManifestV1 {
    /// Decodifica um manifesto JSON estrito (`USF-CANON-1` F0.1 + `deny_unknown_fields`).
    pub fn parse_json(raw: &[u8]) -> Result<Self, OsReleaseManifestError> {
        let raw_str = std::str::from_utf8(raw)
            .map_err(|err| OsReleaseManifestError::JsonParse(format!("UTF-8 inválido: {err}")))?;
        let value = usf_contracts::canon::parse_strict_json_value(raw_str)
            .map_err(|err| OsReleaseManifestError::JsonParse(err.to_string()))?;
        serde_json::from_value(value)
            .map_err(|err| OsReleaseManifestError::JsonParse(err.to_string()))
    }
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

/// Erros fail-closed de validação estrutural, integridade SHA-256 e smoke tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OsReleaseManifestError {
    JsonParse(String),
    UnsupportedSchemaVersion {
        expected: &'static str,
        found: String,
    },
    InvalidReleaseVersion(String),
    EmptyTimestamp,
    DuplicateTarget(OsReleaseTarget),
    MissingRequiredTargets(Vec<OsReleaseTarget>),
    EmptyArtifacts(OsReleaseTarget),
    EmptyArtifactName(OsReleaseTarget),
    UnsafeArtifactPath {
        target: OsReleaseTarget,
        path: String,
    },
    InvalidSha256Format {
        target: OsReleaseTarget,
        path: String,
        value: String,
    },
    ZeroSizeArtifact {
        target: OsReleaseTarget,
        path: String,
    },
    MissingArtifactFile {
        target: OsReleaseTarget,
        path: String,
    },
    ArtifactReadError {
        target: OsReleaseTarget,
        path: String,
        detail: String,
    },
    ArtifactSizeMismatch {
        target: OsReleaseTarget,
        path: String,
        expected: u64,
        actual: u64,
    },
    Sha256Mismatch {
        target: OsReleaseTarget,
        path: String,
        expected: String,
        actual: String,
    },
    SmokeTestNotPassed {
        target: OsReleaseTarget,
        status: SmokeTestStatus,
        summary: String,
    },
    EmptySmokeTestCommand(OsReleaseTarget),
}

impl fmt::Display for OsReleaseManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::JsonParse(detail) => {
                write!(f, "falha ao decodificar manifesto de release JSON: {detail}")
            }
            Self::UnsupportedSchemaVersion { expected, found } => write!(
                f,
                "schema_version inválido: esperado '{expected}', encontrado '{found}'"
            ),
            Self::InvalidReleaseVersion(ver) => write!(
                f,
                "release_version inválida (esperado SemVer X.Y.Z): '{ver}'"
            ),
            Self::EmptyTimestamp => {
                write!(f, "generated_at_utc não pode ser vazio")
            }
            Self::DuplicateTarget(target) => {
                write!(f, "target OS-level duplicado no manifesto: '{target}'")
            }
            Self::MissingRequiredTargets(missing) => {
                let names: Vec<&str> = missing.iter().map(|t| t.as_str()).collect();
                write!(
                    f,
                    "targets OS-level obrigatórios ausentes no manifesto: {}",
                    names.join(", ")
                )
            }
            Self::EmptyArtifacts(target) => {
                write!(
                    f,
                    "target '{target}' não declarou nenhum artefato no manifesto"
                )
            }
            Self::EmptyArtifactName(target) => {
                write!(f, "target '{target}' contém artefato com nome vazio")
            }
            Self::UnsafeArtifactPath { target, path } => write!(
                f,
                "caminho de artefato inseguro em '{target}' (deve ser relativo sem '..'): '{path}'"
            ),
            Self::InvalidSha256Format {
                target,
                path,
                value,
            } => write!(
                f,
                "checksum SHA-256 inválido em '{target}' ({path}): esperado 64 dígitos hex minúsculos, encontrado '{value}'"
            ),
            Self::ZeroSizeArtifact { target, path } => {
                write!(f, "artefato vazio (size_bytes == 0) em '{target}': '{path}'")
            }
            Self::MissingArtifactFile { target, path } => {
                write!(
                    f,
                    "arquivo de artefato ausente no disco em '{target}': '{path}'"
                )
            }
            Self::ArtifactReadError {
                target,
                path,
                detail,
            } => write!(
                f,
                "falha ao ler artefato em '{target}' ('{path}'): {detail}"
            ),
            Self::ArtifactSizeMismatch {
                target,
                path,
                expected,
                actual,
            } => write!(
                f,
                "tamanho divergente em '{target}' ('{path}'): manifesto={expected} bytes, disco={actual} bytes"
            ),
            Self::Sha256Mismatch {
                target,
                path,
                expected,
                actual,
            } => write!(
                f,
                "checksum SHA-256 divergente em '{target}' ('{path}'): esperado={expected}, calculado={actual}"
            ),
            Self::SmokeTestNotPassed {
                target,
                status,
                summary,
            } => write!(
                f,
                "smoke test do target '{target}' não aprovado (status={status}): {summary}"
            ),
            Self::EmptySmokeTestCommand(target) => {
                write!(f, "smoke_test.command não pode ser vazio em '{target}'")
            }
        }
    }
}

impl std::error::Error for OsReleaseManifestError {}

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

/// Verificador canônico que recalcula SHA-256 reais no disco via `sha2::Sha256`.
#[derive(Debug, Default, Clone, Copy)]
pub struct Sha256ReleaseManifestVerifier;

impl Sha256ReleaseManifestVerifier {
    /// Calcula o checksum SHA-256 real (64 dígitos hex minúsculos) de um slice de bytes.
    #[must_use]
    pub fn sha256_hex(bytes: &[u8]) -> String {
        let digest = Sha256::digest(bytes);
        hex::encode(digest)
    }
}

impl OsReleaseManifestVerifier for Sha256ReleaseManifestVerifier {
    fn verify_manifest(
        &self,
        manifest: &OsReleaseManifestV1,
        base_dir: &Path,
    ) -> Result<OsReleaseManifestReport, OsReleaseManifestError> {
        if manifest.schema_version != OS_RELEASE_MANIFEST_VERSION_V1 {
            return Err(OsReleaseManifestError::UnsupportedSchemaVersion {
                expected: OS_RELEASE_MANIFEST_VERSION_V1,
                found: manifest.schema_version.clone(),
            });
        }

        if !is_valid_semver(&manifest.release_version) {
            return Err(OsReleaseManifestError::InvalidReleaseVersion(
                manifest.release_version.clone(),
            ));
        }

        if manifest.generated_at_utc.trim().is_empty() {
            return Err(OsReleaseManifestError::EmptyTimestamp);
        }

        let mut seen_targets = BTreeSet::new();
        let mut verified_artifacts = 0usize;
        let mut sha256_digests = BTreeMap::new();

        for entry in &manifest.targets {
            if !seen_targets.insert(entry.target) {
                return Err(OsReleaseManifestError::DuplicateTarget(entry.target));
            }

            if entry.smoke_test.command.trim().is_empty() {
                return Err(OsReleaseManifestError::EmptySmokeTestCommand(entry.target));
            }
            if entry.smoke_test.status != SmokeTestStatus::Passed {
                return Err(OsReleaseManifestError::SmokeTestNotPassed {
                    target: entry.target,
                    status: entry.smoke_test.status,
                    summary: entry.smoke_test.summary.clone(),
                });
            }

            if entry.artifacts.is_empty() {
                return Err(OsReleaseManifestError::EmptyArtifacts(entry.target));
            }

            for artifact in &entry.artifacts {
                if artifact.name.trim().is_empty() {
                    return Err(OsReleaseManifestError::EmptyArtifactName(entry.target));
                }
                if !is_safe_relative_path(&artifact.path) {
                    return Err(OsReleaseManifestError::UnsafeArtifactPath {
                        target: entry.target,
                        path: artifact.path.clone(),
                    });
                }
                if !is_valid_sha256_hex(&artifact.sha256) {
                    return Err(OsReleaseManifestError::InvalidSha256Format {
                        target: entry.target,
                        path: artifact.path.clone(),
                        value: artifact.sha256.clone(),
                    });
                }
                if artifact.size_bytes == 0 {
                    return Err(OsReleaseManifestError::ZeroSizeArtifact {
                        target: entry.target,
                        path: artifact.path.clone(),
                    });
                }

                let full_path = base_dir.join(&artifact.path);
                if !full_path.is_file() {
                    return Err(OsReleaseManifestError::MissingArtifactFile {
                        target: entry.target,
                        path: artifact.path.clone(),
                    });
                }

                let bytes = fs::read(&full_path).map_err(|err| {
                    OsReleaseManifestError::ArtifactReadError {
                        target: entry.target,
                        path: artifact.path.clone(),
                        detail: err.to_string(),
                    }
                })?;

                let actual_size = bytes.len() as u64;
                if actual_size != artifact.size_bytes {
                    return Err(OsReleaseManifestError::ArtifactSizeMismatch {
                        target: entry.target,
                        path: artifact.path.clone(),
                        expected: artifact.size_bytes,
                        actual: actual_size,
                    });
                }

                let actual_sha = Self::sha256_hex(&bytes);
                if actual_sha != artifact.sha256 {
                    return Err(OsReleaseManifestError::Sha256Mismatch {
                        target: entry.target,
                        path: artifact.path.clone(),
                        expected: artifact.sha256.clone(),
                        actual: actual_sha,
                    });
                }

                sha256_digests.insert(artifact.path.clone(), actual_sha);
                verified_artifacts += 1;
            }
        }

        let missing: Vec<OsReleaseTarget> = REQUIRED_OS_RELEASE_TARGETS
            .iter()
            .copied()
            .filter(|required| !seen_targets.contains(required))
            .collect();
        if !missing.is_empty() {
            return Err(OsReleaseManifestError::MissingRequiredTargets(missing));
        }

        Ok(OsReleaseManifestReport {
            status: "VERIFIED".to_string(),
            schema_version: manifest.schema_version.clone(),
            release_version: manifest.release_version.clone(),
            verified_targets: seen_targets.into_iter().collect(),
            verified_artifacts,
            sha256_digests,
        })
    }
}

fn is_valid_semver(version: &str) -> bool {
    let base = version.split(['-', '+']).next().unwrap_or("");
    let mut parts = base.split('.');
    let major = parts.next();
    let minor = parts.next();
    let patch = parts.next();
    if parts.next().is_some() {
        return false;
    }
    matches!(
        (major, minor, patch),
        (Some(a), Some(b), Some(c))
            if !a.is_empty()
                && !b.is_empty()
                && !c.is_empty()
                && a.bytes().all(|ch| ch.is_ascii_digit())
                && b.bytes().all(|ch| ch.is_ascii_digit())
                && c.bytes().all(|ch| ch.is_ascii_digit())
    )
}

fn is_safe_relative_path(raw: &str) -> bool {
    if raw.trim().is_empty() || raw.contains('\0') {
        return false;
    }
    let path = Path::new(raw);
    if path.is_absolute() {
        return false;
    }
    let mut has_normal = false;
    for comp in path.components() {
        match comp {
            Component::Normal(_) => has_normal = true,
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return false,
        }
    }
    has_normal
}
