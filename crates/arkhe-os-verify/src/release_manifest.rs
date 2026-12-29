use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub use crate::release_manifest_v1::{
    OsReleaseArtifact, OsReleaseManifestError, OsReleaseManifestReport, OsReleaseManifestV1,
    OsReleaseManifestVerifier, OsReleaseTarget, OsReleaseTargetEntry,
    Sha256ReleaseManifestVerifier, SmokeTestRecord, SmokeTestStatus, OS_RELEASE_LOOP_ID,
    OS_RELEASE_MANIFEST_VERSION_V1, REQUIRED_OS_RELEASE_TARGETS,
};

/// Versão canônica do schema do manifesto de release do Arkhe OS.
pub const RELEASE_MANIFEST_SCHEMA_V1: &str = "arkhe-os.release-manifest.v1";

/// Nome padrão do arquivo JSON do manifesto de release no diretório de distribuição.
pub const RELEASE_MANIFEST_FILENAME: &str = "release-manifest.json";

/// Nome canônico do binário principal do nó no pacote de release.
pub const NODE_BINARY_NAME: &str = "arkhe-node";

/// Identificador canônico do builder SLSA/in-toto do Arkhe OS.
pub const DEFAULT_BUILDER_ID: &str = "https://github.com/rafael-arkhe/arkhe-os/builder";

/// Tipo canônico de build SLSA/in-toto do Arkhe OS.
pub const DEFAULT_BUILD_TYPE: &str = "https://arkhe.os/release/v1";

/// Arquivos derivados gerados pelo próprio subcomando `release-manifest` e
/// excluídos da lista de artefatos de entrada para evitar autorreferência circular.
const GENERATED_METADATA_FILES: &[&str] = &[
    RELEASE_MANIFEST_FILENAME,
    "arkhe-node.sha256",
    "arkhe-node.provenance",
    "arkhe-node.sbom",
    "arkhe-node.sigstore",
];

/// Entrada determinística de artefato no manifesto de release do Arkhe OS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseArtifactEntry {
    /// Nome relativo normalizado do artefato dentro do diretório de distribuição.
    pub name: String,
    /// Digest SHA-256 em hexadecimal minúsculo (64 caracteres).
    pub sha256: String,
    /// Tamanho exato do arquivo em bytes (`> 0`).
    pub size_bytes: u64,
    /// Categoria do artefato (`binary`, `template` ou `artifact`).
    pub kind: String,
}

/// Manifesto canônico de release SHA-256 e proveniência do Arkhe OS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OsReleaseManifest {
    /// Versão do schema (`arkhe-os.release-manifest.v1`).
    pub schema_version: String,
    /// Versão do release empacotado.
    pub version: String,
    /// Identificador do builder de proveniência.
    pub builder_id: String,
    /// Tipo de build de proveniência.
    pub build_type: String,
    /// Lista ordenada e sem duplicatas de artefatos incluídos no release.
    pub artifacts: Vec<ReleaseArtifactEntry>,
    /// Digest SHA-256 canônico sobre os campos do manifesto (exceto este próprio campo).
    pub manifest_sha256: String,
}

/// Relatório estruturado emitido pelo subcomando `arkhe-verify release-manifest verify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseManifestVerifyReport {
    pub status: String,
    pub exit_code: u8,
    pub manifest: String,
    pub manifest_sha256: String,
    pub artifacts_verified: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Erros fail-closed de geração ou verificação do manifesto de release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaseManifestError {
    /// Erro de entrada/saída ou caminho inválido.
    Io(String),
    /// Binário principal do nó ausente, vazio ou stub sintético proibido.
    MissingOrInvalidBinary(String),
    /// Erro de serialização ou desserialização JSON.
    Json(String),
    /// Violação estrutural do schema do manifesto (campos inválidos, ordenação, path traversal).
    InvalidSchema(String),
    /// Divergência de integridade SHA-256, tamanho, manifesto ou proveniência.
    IntegrityMismatch(String),
}

impl ReleaseManifestError {
    /// Retorna `true` quando o erro representa divergência de hash/integridade (exit code 2).
    #[must_use]
    pub fn is_integrity_mismatch(&self) -> bool {
        matches!(self, Self::IntegrityMismatch(_))
    }
}

impl fmt::Display for ReleaseManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "erro de E/S no manifesto de release: {msg}"),
            Self::MissingOrInvalidBinary(msg) => {
                write!(f, "binário de release ausente ou inválido: {msg}")
            }
            Self::Json(msg) => write!(f, "JSON inválido no manifesto de release: {msg}"),
            Self::InvalidSchema(msg) => {
                write!(f, "schema inválido no manifesto de release: {msg}")
            }
            Self::IntegrityMismatch(msg) => {
                write!(
                    f,
                    "divergência de integridade no manifesto de release: {msg}"
                )
            }
        }
    }
}

impl std::error::Error for ReleaseManifestError {}

/// Calcula o digest SHA-256 em hexadecimal minúsculo (64 caracteres).
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Verifica se uma string contém exatamente 64 dígitos hexadecimais minúsculos (SHA-256).
#[must_use]
pub fn is_valid_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn validate_artifact_name(name: &str) -> Result<(), ReleaseManifestError> {
    if name.is_empty()
        || name.starts_with('/')
        || name.contains('\\')
        || name.contains('\0')
        || name
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(ReleaseManifestError::InvalidSchema(format!(
            "nome de artefato inválido ou inseguro: '{name}'"
        )));
    }
    Ok(())
}

fn is_mock_node_stub(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    text.starts_with("#!/bin/sh") && text.contains("Arkhe Node Release Binary")
}

impl OsReleaseManifest {
    /// Calcula o digest SHA-256 canônico sobre os campos do manifesto (excluindo `manifest_sha256`).
    #[must_use]
    pub fn compute_manifest_sha256(&self) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"arkhe-os:release-manifest:v1\0");
        for field in [
            &self.schema_version,
            &self.version,
            &self.builder_id,
            &self.build_type,
        ] {
            hasher.update((field.len() as u64).to_be_bytes());
            hasher.update(field.as_bytes());
        }
        hasher.update((self.artifacts.len() as u64).to_be_bytes());
        for entry in &self.artifacts {
            for part in [&entry.name, &entry.sha256, &entry.kind] {
                hasher.update((part.len() as u64).to_be_bytes());
                hasher.update(part.as_bytes());
            }
            hasher.update(entry.size_bytes.to_be_bytes());
        }
        hex::encode(hasher.finalize())
    }

    /// Constrói um `OsReleaseManifest` já com `manifest_sha256` calculado e validado.
    pub fn new(
        version: impl Into<String>,
        mut artifacts: Vec<ReleaseArtifactEntry>,
    ) -> Result<Self, ReleaseManifestError> {
        artifacts.sort_by(|a, b| a.name.cmp(&b.name));
        let mut manifest = Self {
            schema_version: RELEASE_MANIFEST_SCHEMA_V1.to_string(),
            version: version.into(),
            builder_id: DEFAULT_BUILDER_ID.to_string(),
            build_type: DEFAULT_BUILD_TYPE.to_string(),
            artifacts,
            manifest_sha256: String::new(),
        };
        manifest.manifest_sha256 = manifest.compute_manifest_sha256();
        manifest.validate()?;
        Ok(manifest)
    }

    /// Desserializa e valida estritamente o manifesto a partir de bytes JSON (F0.1).
    pub fn parse_json(raw: &[u8]) -> Result<Self, ReleaseManifestError> {
        let raw_str = std::str::from_utf8(raw)
            .map_err(|e| ReleaseManifestError::Json(format!("UTF-8 inválido: {e}")))?;
        let value = usf_contracts::canon::parse_strict_json_value(raw_str)
            .map_err(|e| ReleaseManifestError::Json(e.to_string()))?;
        let manifest: Self =
            serde_json::from_value(value).map_err(|e| ReleaseManifestError::Json(e.to_string()))?;
        manifest.validate()?;
        Ok(manifest)
    }

    /// Valida invariantes estruturais e integridade interna do manifesto (fail-closed).
    pub fn validate(&self) -> Result<(), ReleaseManifestError> {
        if self.schema_version != RELEASE_MANIFEST_SCHEMA_V1 {
            return Err(ReleaseManifestError::InvalidSchema(format!(
                "schema_version inesperado: '{}' (esperado '{}')",
                self.schema_version, RELEASE_MANIFEST_SCHEMA_V1
            )));
        }
        if self.version.trim().is_empty() {
            return Err(ReleaseManifestError::InvalidSchema(
                "version não pode ser vazio".to_string(),
            ));
        }
        if self.builder_id.trim().is_empty() || self.build_type.trim().is_empty() {
            return Err(ReleaseManifestError::InvalidSchema(
                "builder_id e build_type não podem ser vazios".to_string(),
            ));
        }
        if self.artifacts.is_empty() {
            return Err(ReleaseManifestError::InvalidSchema(
                "artifacts não pode ser vazio".to_string(),
            ));
        }

        let mut seen = BTreeSet::new();
        let mut prev_name: Option<&str> = None;
        for entry in &self.artifacts {
            validate_artifact_name(&entry.name)?;
            if !seen.insert(entry.name.as_str()) {
                return Err(ReleaseManifestError::InvalidSchema(format!(
                    "artefato duplicado no manifesto: '{}'",
                    entry.name
                )));
            }
            if let Some(prev) = prev_name {
                if entry.name.as_str() < prev {
                    return Err(ReleaseManifestError::InvalidSchema(format!(
                        "artifacts deve estar ordenado lexicograficamente ('{}' após '{}')",
                        entry.name, prev
                    )));
                }
            }
            prev_name = Some(entry.name.as_str());

            if !is_valid_sha256_hex(&entry.sha256) {
                return Err(ReleaseManifestError::InvalidSchema(format!(
                    "digest sha256 inválido para '{}': '{}'",
                    entry.name, entry.sha256
                )));
            }
            if entry.size_bytes == 0 {
                return Err(ReleaseManifestError::InvalidSchema(format!(
                    "artefato '{}' não pode ter tamanho 0 bytes",
                    entry.name
                )));
            }
            if entry.kind.trim().is_empty() {
                return Err(ReleaseManifestError::InvalidSchema(format!(
                    "kind vazio para artefato '{}'",
                    entry.name
                )));
            }
        }

        if !is_valid_sha256_hex(&self.manifest_sha256) {
            return Err(ReleaseManifestError::InvalidSchema(format!(
                "manifest_sha256 inválido: '{}'",
                self.manifest_sha256
            )));
        }
        let expected = self.compute_manifest_sha256();
        if self.manifest_sha256 != expected {
            return Err(ReleaseManifestError::IntegrityMismatch(format!(
                "manifest_sha256 divergente: declarado '{}', calculado '{expected}'",
                self.manifest_sha256
            )));
        }

        Ok(())
    }

    /// Retorna a entrada do binário principal `arkhe-node`, se presente.
    #[must_use]
    pub fn node_binary_entry(&self) -> Option<&ReleaseArtifactEntry> {
        self.artifacts.iter().find(|e| e.name == NODE_BINARY_NAME)
    }
}

fn resolve_node_binary(
    dist_dir: &Path,
    explicit_binary: Option<&Path>,
) -> Result<PathBuf, ReleaseManifestError> {
    if let Some(path) = explicit_binary {
        if !path.is_file() {
            return Err(ReleaseManifestError::MissingOrInvalidBinary(format!(
                "arquivo '{}' não encontrado (execução fail-closed; stub sintético proibido)",
                path.display()
            )));
        }
        return Ok(path.to_path_buf());
    }

    let candidates = [
        PathBuf::from("target/release/arkhe-os"),
        PathBuf::from("target/debug/arkhe-os"),
        dist_dir.join(NODE_BINARY_NAME),
    ];
    for candidate in candidates {
        if candidate.is_file() {
            return Ok(candidate);
        }
    }

    Err(ReleaseManifestError::MissingOrInvalidBinary(
        "nenhum binário compilado encontrado em target/release/arkhe-os, target/debug/arkhe-os ou --binary (stub sintético proibido)".to_string(),
    ))
}

fn same_canonical_path(a: &Path, b: &Path) -> bool {
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(ca), Ok(cb)) => ca == cb,
        _ => false,
    }
}

/// Gera `release-manifest.json`, `arkhe-node.sha256`, `arkhe-node.provenance` e
/// `arkhe-node.sbom` em `dist_dir` de forma fail-closed e determinística.
pub fn generate_release_manifest(
    dist_dir: &Path,
    binary_path: Option<&Path>,
    template_dir: Option<&Path>,
    version: &str,
) -> Result<OsReleaseManifest, ReleaseManifestError> {
    let resolved_bin = resolve_node_binary(dist_dir, binary_path)?;
    let bin_bytes = fs::read(&resolved_bin).map_err(|e| {
        ReleaseManifestError::Io(format!(
            "falha ao ler binário '{}': {e}",
            resolved_bin.display()
        ))
    })?;
    if bin_bytes.is_empty() {
        return Err(ReleaseManifestError::MissingOrInvalidBinary(format!(
            "binário '{}' está vazio (0 bytes)",
            resolved_bin.display()
        )));
    }
    if is_mock_node_stub(&bin_bytes) {
        return Err(ReleaseManifestError::MissingOrInvalidBinary(format!(
            "binário '{}' é um stub sintético proibido em manifesto de release",
            resolved_bin.display()
        )));
    }

    fs::create_dir_all(dist_dir).map_err(|e| {
        ReleaseManifestError::Io(format!(
            "falha ao criar diretório de distribuição '{}': {e}",
            dist_dir.display()
        ))
    })?;

    let mut template_names = BTreeSet::new();
    if let Some(tpl_dir) = template_dir {
        if !tpl_dir.is_dir() {
            return Err(ReleaseManifestError::Io(format!(
                "diretório de template não encontrado: '{}'",
                tpl_dir.display()
            )));
        }
        let mut copied = 0usize;
        for entry in fs::read_dir(tpl_dir).map_err(|e| {
            ReleaseManifestError::Io(format!(
                "falha ao listar diretório de template '{}': {e}",
                tpl_dir.display()
            ))
        })? {
            let entry = entry.map_err(|e| {
                ReleaseManifestError::Io(format!("entrada inválida em template: {e}"))
            })?;
            let src = entry.path();
            if !src.is_file() {
                continue;
            }
            let file_name = entry.file_name().to_string_lossy().into_owned();
            let dst = dist_dir.join(&file_name);
            if !same_canonical_path(&src, &dst) {
                fs::copy(&src, &dst).map_err(|e| {
                    ReleaseManifestError::Io(format!(
                        "falha ao copiar template '{}' para '{}': {e}",
                        src.display(),
                        dst.display()
                    ))
                })?;
            }
            template_names.insert(file_name);
            copied += 1;
        }
        if copied == 0 {
            return Err(ReleaseManifestError::Io(format!(
                "diretório de template '{}' não contém arquivos regulares",
                tpl_dir.display()
            )));
        }
    }

    let target_node_path = dist_dir.join(NODE_BINARY_NAME);
    if !same_canonical_path(&resolved_bin, &target_node_path) {
        fs::copy(&resolved_bin, &target_node_path).map_err(|e| {
            ReleaseManifestError::Io(format!(
                "falha ao copiar binário '{}' para '{}': {e}",
                resolved_bin.display(),
                target_node_path.display()
            ))
        })?;
    }

    let mut artifacts = Vec::new();
    for entry in fs::read_dir(dist_dir).map_err(|e| {
        ReleaseManifestError::Io(format!(
            "falha ao listar diretório '{}': {e}",
            dist_dir.display()
        ))
    })? {
        let entry = entry
            .map_err(|e| ReleaseManifestError::Io(format!("entrada inválida em dist: {e}")))?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if GENERATED_METADATA_FILES.contains(&name.as_str()) {
            continue;
        }
        let bytes = fs::read(&path).map_err(|e| {
            ReleaseManifestError::Io(format!("falha ao ler artefato '{}': {e}", path.display()))
        })?;
        let kind = if name == NODE_BINARY_NAME {
            "binary"
        } else if template_names.contains(&name) {
            "template"
        } else {
            "artifact"
        };
        artifacts.push(ReleaseArtifactEntry {
            name,
            sha256: sha256_hex(&bytes),
            size_bytes: bytes.len() as u64,
            kind: kind.to_string(),
        });
    }

    let manifest = OsReleaseManifest::new(version, artifacts)?;
    let node_entry = manifest.node_binary_entry().ok_or_else(|| {
        ReleaseManifestError::MissingOrInvalidBinary(format!(
            "artefato obrigatório '{NODE_BINARY_NAME}' ausente após coleta"
        ))
    })?;

    let manifest_json = serde_json::to_string_pretty(&manifest)
        .map_err(|e| ReleaseManifestError::Json(e.to_string()))?;
    fs::write(
        dist_dir.join(RELEASE_MANIFEST_FILENAME),
        format!("{manifest_json}\n"),
    )
    .map_err(|e| {
        ReleaseManifestError::Io(format!("falha ao gravar {RELEASE_MANIFEST_FILENAME}: {e}"))
    })?;

    fs::write(
        dist_dir.join("arkhe-node.sha256"),
        format!("{}  {}\n", node_entry.sha256, NODE_BINARY_NAME),
    )
    .map_err(|e| ReleaseManifestError::Io(format!("falha ao gravar arkhe-node.sha256: {e}")))?;

    let subjects: Vec<serde_json::Value> = manifest
        .artifacts
        .iter()
        .map(|a| {
            serde_json::json!({
                "name": a.name,
                "digest": {
                    "sha256": a.sha256
                }
            })
        })
        .collect();
    let provenance = serde_json::json!({
        "_type": "https://in-toto.io/Statement/v0.1",
        "predicateType": "https://slsa.dev/provenance/v0.2",
        "subject": subjects,
        "predicate": {
            "builder": {
                "id": manifest.builder_id
            },
            "buildType": manifest.build_type,
            "metadata": {
                "manifestSha256": manifest.manifest_sha256,
                "schemaVersion": manifest.schema_version,
                "version": manifest.version
            }
        }
    });
    let provenance_json = serde_json::to_string_pretty(&provenance)
        .map_err(|e| ReleaseManifestError::Json(e.to_string()))?;
    fs::write(
        dist_dir.join("arkhe-node.provenance"),
        format!("{provenance_json}\n"),
    )
    .map_err(|e| ReleaseManifestError::Io(format!("falha ao gravar arkhe-node.provenance: {e}")))?;

    let sbom = serde_json::json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.4",
        "metadata": {
            "component": {
                "name": NODE_BINARY_NAME,
                "version": manifest.version,
                "type": "application",
                "hashes": [
                    {
                        "alg": "SHA-256",
                        "content": node_entry.sha256
                    }
                ]
            }
        }
    });
    let sbom_json = serde_json::to_string_pretty(&sbom)
        .map_err(|e| ReleaseManifestError::Json(e.to_string()))?;
    fs::write(dist_dir.join("arkhe-node.sbom"), format!("{sbom_json}\n"))
        .map_err(|e| ReleaseManifestError::Io(format!("falha ao gravar arkhe-node.sbom: {e}")))?;

    Ok(manifest)
}

/// Verifica de forma fail-closed o manifesto de release, todos os artefatos listados,
/// o arquivo `arkhe-node.sha256` e a proveniência `arkhe-node.provenance` em `dist_dir`.
pub fn verify_release_manifest(
    dist_dir: &Path,
    manifest_path: Option<&Path>,
) -> Result<OsReleaseManifest, ReleaseManifestError> {
    let manifest_file = manifest_path
        .map(Path::to_path_buf)
        .unwrap_or_else(|| dist_dir.join(RELEASE_MANIFEST_FILENAME));

    let raw = fs::read(&manifest_file).map_err(|e| {
        ReleaseManifestError::Io(format!(
            "falha ao ler manifesto '{}': {e}",
            manifest_file.display()
        ))
    })?;
    let manifest = OsReleaseManifest::parse_json(&raw)?;

    for entry in &manifest.artifacts {
        let artifact_path = dist_dir.join(&entry.name);
        if !artifact_path.is_file() {
            return Err(ReleaseManifestError::IntegrityMismatch(format!(
                "artefato ausente no diretório de distribuição: '{}'",
                entry.name
            )));
        }
        let bytes = fs::read(&artifact_path).map_err(|e| {
            ReleaseManifestError::Io(format!(
                "falha ao ler artefato '{}': {e}",
                artifact_path.display()
            ))
        })?;
        let actual_size = bytes.len() as u64;
        if actual_size != entry.size_bytes {
            return Err(ReleaseManifestError::IntegrityMismatch(format!(
                "tamanho divergente para '{}': esperado {} bytes, obtido {} bytes",
                entry.name, entry.size_bytes, actual_size
            )));
        }
        let actual_hash = sha256_hex(&bytes);
        if actual_hash != entry.sha256 {
            return Err(ReleaseManifestError::IntegrityMismatch(format!(
                "SHA-256 divergente para '{}': esperado '{}', obtido '{actual_hash}'",
                entry.name, entry.sha256
            )));
        }
        if entry.name == NODE_BINARY_NAME && is_mock_node_stub(&bytes) {
            return Err(ReleaseManifestError::MissingOrInvalidBinary(
                "arkhe-node é um stub sintético proibido".to_string(),
            ));
        }
    }

    if let Some(node_entry) = manifest.node_binary_entry() {
        let sha_file = dist_dir.join("arkhe-node.sha256");
        if sha_file.is_file() {
            let content = fs::read_to_string(&sha_file).map_err(|e| {
                ReleaseManifestError::Io(format!("falha ao ler arkhe-node.sha256: {e}"))
            })?;
            let expected_line = format!("{}  {}", node_entry.sha256, NODE_BINARY_NAME);
            if content.trim() != expected_line {
                return Err(ReleaseManifestError::IntegrityMismatch(format!(
                    "arkhe-node.sha256 divergente: esperado '{expected_line}', obtido '{}'",
                    content.trim()
                )));
            }
        }

        let prov_file = dist_dir.join("arkhe-node.provenance");
        if prov_file.is_file() {
            let raw_prov = fs::read(&prov_file).map_err(|e| {
                ReleaseManifestError::Io(format!("falha ao ler arkhe-node.provenance: {e}"))
            })?;
            let raw_prov_str = std::str::from_utf8(&raw_prov).map_err(|e| {
                ReleaseManifestError::Json(format!("arkhe-node.provenance: UTF-8 inválido: {e}"))
            })?;
            let prov: serde_json::Value =
                usf_contracts::canon::parse_strict_json_value(raw_prov_str).map_err(|e| {
                    ReleaseManifestError::Json(format!("arkhe-node.provenance: {e}"))
                })?;
            let subjects = prov
                .get("subject")
                .and_then(|v| v.as_array())
                .ok_or_else(|| {
                    ReleaseManifestError::InvalidSchema(
                        "arkhe-node.provenance sem campo array 'subject'".to_string(),
                    )
                })?;
            let node_subject_sha = subjects
                .iter()
                .find(|s| s.get("name").and_then(|n| n.as_str()) == Some(NODE_BINARY_NAME))
                .and_then(|s| s.get("digest"))
                .and_then(|d| d.get("sha256"))
                .and_then(|h| h.as_str())
                .ok_or_else(|| {
                    ReleaseManifestError::InvalidSchema(
                        "arkhe-node.provenance sem digest.sha256 para arkhe-node".to_string(),
                    )
                })?;
            if node_subject_sha != node_entry.sha256 {
                return Err(ReleaseManifestError::IntegrityMismatch(format!(
                    "arkhe-node.provenance digest divergente: esperado '{}', obtido '{node_subject_sha}'",
                    node_entry.sha256
                )));
            }
        }
    }

    Ok(manifest)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample_entry(name: &str, data: &[u8], kind: &str) -> ReleaseArtifactEntry {
        ReleaseArtifactEntry {
            name: name.to_string(),
            sha256: sha256_hex(data),
            size_bytes: data.len() as u64,
            kind: kind.to_string(),
        }
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("relógio do sistema anterior à época Unix")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "arkhe-release-manifest-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("criar diretório temporário");
        dir
    }

    fn write_artifact(base: &Path, rel: &str, content: &[u8]) -> OsReleaseArtifact {
        let full = base.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).expect("criar diretórios pais");
        }
        fs::write(&full, content).expect("gravar artefato de teste");
        OsReleaseArtifact {
            name: Path::new(rel)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(rel)
                .to_string(),
            path: rel.to_string(),
            sha256: Sha256ReleaseManifestVerifier::sha256_hex(content),
            size_bytes: content.len() as u64,
        }
    }

    fn build_valid_manifest(base: &Path) -> OsReleaseManifestV1 {
        let entries = vec![
            OsReleaseTargetEntry {
                target: OsReleaseTarget::Apkbuild,
                artifacts: vec![write_artifact(
                    base,
                    "packaging/alpine/APKBUILD",
                    b"pkgname=arkhe-os\n",
                )],
                smoke_test: SmokeTestRecord {
                    status: SmokeTestStatus::Passed,
                    command: "sh -n packaging/alpine/APKBUILD".to_string(),
                    summary: "APKBUILD válido".to_string(),
                },
            },
            OsReleaseTargetEntry {
                target: OsReleaseTarget::AppImage,
                artifacts: vec![write_artifact(
                    base,
                    "packaging/appimage/AppImageBuilder.yml",
                    b"version: 1\n",
                )],
                smoke_test: SmokeTestRecord {
                    status: SmokeTestStatus::Passed,
                    command: "python3 yaml check".to_string(),
                    summary: "AppImageBuilder.yml válido".to_string(),
                },
            },
            OsReleaseTargetEntry {
                target: OsReleaseTarget::Pkgbuild,
                artifacts: vec![write_artifact(
                    base,
                    "packaging/arch/PKGBUILD",
                    b"pkgname=arkhe-os\n",
                )],
                smoke_test: SmokeTestRecord {
                    status: SmokeTestStatus::Passed,
                    command: "bash -n packaging/arch/PKGBUILD".to_string(),
                    summary: "PKGBUILD válido".to_string(),
                },
            },
            OsReleaseTargetEntry {
                target: OsReleaseTarget::Systemd,
                artifacts: vec![write_artifact(
                    base,
                    "packaging/systemd/arkhe-mcp.service",
                    b"[Unit]\nDescription=Arkhe MCP\n",
                )],
                smoke_test: SmokeTestRecord {
                    status: SmokeTestStatus::Passed,
                    command: "systemd unit check".to_string(),
                    summary: "unidades systemd válidas".to_string(),
                },
            },
            OsReleaseTargetEntry {
                target: OsReleaseTarget::Cli,
                artifacts: vec![write_artifact(base, "bin/arkhe", b"elf-cli-bytes")],
                smoke_test: SmokeTestRecord {
                    status: SmokeTestStatus::Passed,
                    command: "arkhe --help".to_string(),
                    summary: "CLI respondeu com sucesso".to_string(),
                },
            },
            OsReleaseTargetEntry {
                target: OsReleaseTarget::Mcp,
                artifacts: vec![write_artifact(base, "bin/arkhe-mcp", b"elf-mcp-bytes")],
                smoke_test: SmokeTestRecord {
                    status: SmokeTestStatus::Passed,
                    command: "arkhe-mcp --stdio ping".to_string(),
                    summary: "MCP respondeu ping JSON-RPC".to_string(),
                },
            },
        ];

        OsReleaseManifestV1 {
            schema_version: OS_RELEASE_MANIFEST_VERSION_V1.to_string(),
            loop_id: OS_RELEASE_LOOP_ID.to_string(),
            release_version: "0.1.0".to_string(),
            generated_at_utc: "2026-12-23T00:00:00Z".to_string(),
            targets: entries,
        }
    }

    #[test]
    fn manifest_new_sorts_artifacts_and_validates() {
        let a = sample_entry("z.bin", b"zeta", "artifact");
        let b = sample_entry("a.bin", b"alpha", "binary");
        let manifest = OsReleaseManifest::new("0.1.0", vec![a, b]).expect("manifesto válido");
        assert_eq!(manifest.artifacts[0].name, "a.bin");
        assert_eq!(manifest.artifacts[1].name, "z.bin");
        assert!(is_valid_sha256_hex(&manifest.manifest_sha256));
        assert!(manifest.validate().is_ok());
    }

    #[test]
    fn manifest_rejects_placeholder_digest_and_tampering() {
        let mut manifest = OsReleaseManifest::new(
            "0.1.0",
            vec![sample_entry(NODE_BINARY_NAME, b"elf", "binary")],
        )
        .expect("manifesto válido");
        manifest.artifacts[0].sha256 = "deterministic-release-build".to_string();
        assert!(matches!(
            manifest.validate(),
            Err(ReleaseManifestError::InvalidSchema(_))
        ));

        let mut tampered = OsReleaseManifest::new(
            "0.1.0",
            vec![sample_entry(NODE_BINARY_NAME, b"elf", "binary")],
        )
        .expect("manifesto válido");
        tampered.version = "9.9.9".to_string();
        assert!(matches!(
            tampered.validate(),
            Err(ReleaseManifestError::IntegrityMismatch(_))
        ));
    }

    #[test]
    fn manifest_rejects_path_traversal() {
        let bad = sample_entry("../escape", b"data", "artifact");
        let err = OsReleaseManifest::new("0.1.0", vec![bad]).unwrap_err();
        assert!(matches!(err, ReleaseManifestError::InvalidSchema(_)));
    }

    #[test]
    fn valid_manifest_verifies_all_required_targets_and_sha256() {
        let dir = temp_dir("valid");
        let manifest = build_valid_manifest(&dir);
        let verifier = Sha256ReleaseManifestVerifier;

        let report = verifier
            .verify_manifest(&manifest, &dir)
            .expect("manifesto válido deve ser aprovado");
        assert_eq!(report.status, "VERIFIED");
        assert_eq!(report.verified_targets.len(), 6);
        assert_eq!(report.verified_artifacts, 6);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_any_required_target_fails_closed() {
        let dir = temp_dir("missing-target");
        let base_manifest = build_valid_manifest(&dir);
        let verifier = Sha256ReleaseManifestVerifier;

        for target in REQUIRED_OS_RELEASE_TARGETS {
            let mut mutated = base_manifest.clone();
            mutated.targets.retain(|entry| entry.target != target);
            let err = verifier
                .verify_manifest(&mutated, &dir)
                .expect_err("remoção de target obrigatório deve falhar fechado");
            assert_eq!(
                err,
                OsReleaseManifestError::MissingRequiredTargets(vec![target])
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tampered_sha256_or_placeholder_fails_closed() {
        let dir = temp_dir("tampered-sha");
        let mut manifest = build_valid_manifest(&dir);
        let verifier = Sha256ReleaseManifestVerifier;

        // Placeholder não-hexadecimal (como o antigo "deterministic-release-build") falha fechado.
        manifest.targets[0].artifacts[0].sha256 = "deterministic-release-build".to_string();
        assert!(matches!(
            verifier.verify_manifest(&manifest, &dir),
            Err(OsReleaseManifestError::InvalidSha256Format { .. })
        ));

        // Checksum hex válido mas divergente do conteúdo no disco falha fechado.
        manifest.targets[0].artifacts[0].sha256 = "0".repeat(64);
        assert!(matches!(
            verifier.verify_manifest(&manifest, &dir),
            Err(OsReleaseManifestError::Sha256Mismatch { .. })
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_or_skipped_smoke_test_and_path_traversal_fail_closed() {
        let dir = temp_dir("smoke-and-path");
        let verifier = Sha256ReleaseManifestVerifier;

        let mut skipped = build_valid_manifest(&dir);
        skipped.targets[5].smoke_test.status = SmokeTestStatus::Skipped;
        assert!(matches!(
            verifier.verify_manifest(&skipped, &dir),
            Err(OsReleaseManifestError::SmokeTestNotPassed {
                target: OsReleaseTarget::Mcp,
                status: SmokeTestStatus::Skipped,
                ..
            })
        ));

        let mut traversal = build_valid_manifest(&dir);
        traversal.targets[0].artifacts[0].path = "../etc/passwd".to_string();
        assert!(matches!(
            verifier.verify_manifest(&traversal, &dir),
            Err(OsReleaseManifestError::UnsafeArtifactPath { .. })
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn f01_rejects_duplicate_keys_and_non_finite_numbers_in_release_manifests() {
        // 1. OsReleaseManifest::parse_json — chave duplicada na raiz e número não finito.
        let valid_manifest = OsReleaseManifest::new(
            "0.1.0",
            vec![sample_entry(NODE_BINARY_NAME, b"elf-node", "binary")],
        )
        .expect("manifesto válido");
        let valid_json = serde_json::to_string(&valid_manifest).expect("serializa manifesto");

        let dup_manifest = valid_json.replacen(
            r#""version":"0.1.0""#,
            r#""version":"0.1.0","version":"9.9.9""#,
            1,
        );
        assert!(
            matches!(
                OsReleaseManifest::parse_json(dup_manifest.as_bytes()),
                Err(ReleaseManifestError::Json(_))
            ),
            "OsReleaseManifest::parse_json deve rejeitar chave duplicada sob F0.1"
        );

        let nan_manifest = valid_json.replacen(r#""size_bytes":8"#, r#""size_bytes":NaN"#, 1);
        assert!(
            matches!(
                OsReleaseManifest::parse_json(nan_manifest.as_bytes()),
                Err(ReleaseManifestError::Json(_))
            ),
            "OsReleaseManifest::parse_json deve rejeitar número não finito (NaN)"
        );

        let inf_manifest = valid_json.replacen(r#""size_bytes":8"#, r#""size_bytes":Infinity"#, 1);
        assert!(
            matches!(
                OsReleaseManifest::parse_json(inf_manifest.as_bytes()),
                Err(ReleaseManifestError::Json(_))
            ),
            "OsReleaseManifest::parse_json deve rejeitar número não finito (Infinity)"
        );

        // 2. verify_release_manifest (arkhe-node.provenance) — chave duplicada e não finito.
        let dir = temp_dir("f01-provenance");
        fs::write(dir.join(NODE_BINARY_NAME), b"\x7fELF-real-node-binary").unwrap();
        generate_release_manifest(&dir, None, None, "0.1.0")
            .expect("generate_release_manifest deve criar manifesto válido");
        let node_sha = sha256_hex(b"\x7fELF-real-node-binary");

        let dup_prov = format!(
            r#"{{"subject":[{{"name":"{NODE_BINARY_NAME}","digest":{{"sha256":"{node_sha}","sha256":"{node_sha}"}}}}]}}"#
        );
        fs::write(dir.join("arkhe-node.provenance"), dup_prov).unwrap();
        assert!(
            matches!(
                verify_release_manifest(&dir, None),
                Err(ReleaseManifestError::Json(_))
            ),
            "arkhe-node.provenance com chave duplicada deve ser rejeitado sob F0.1"
        );

        let inf_prov = format!(
            r#"{{"subject":[{{"name":"{NODE_BINARY_NAME}","digest":{{"sha256":"{node_sha}"}},"score":Infinity}}]}}"#
        );
        fs::write(dir.join("arkhe-node.provenance"), inf_prov).unwrap();
        assert!(
            matches!(
                verify_release_manifest(&dir, None),
                Err(ReleaseManifestError::Json(_))
            ),
            "arkhe-node.provenance com número não finito deve ser rejeitado sob F0.1"
        );

        // 3. OsReleaseManifestV1::parse_json — chave duplicada e número não finito.
        let v1_manifest = build_valid_manifest(&dir);
        let v1_json = serde_json::to_string(&v1_manifest).expect("serializa v1");
        let dup_v1 = v1_json.replacen(
            r#""release_version":"0.1.0""#,
            r#""release_version":"0.1.0","release_version":"9.9.9""#,
            1,
        );
        assert!(
            matches!(
                OsReleaseManifestV1::parse_json(dup_v1.as_bytes()),
                Err(OsReleaseManifestError::JsonParse(_))
            ),
            "OsReleaseManifestV1::parse_json deve rejeitar chave duplicada sob F0.1"
        );

        let nan_v1 = v1_json.replacen(r#""size_bytes":"#, r#""size_bytes":NaN,"ignored":"#, 1);
        assert!(
            matches!(
                OsReleaseManifestV1::parse_json(nan_v1.as_bytes()),
                Err(OsReleaseManifestError::JsonParse(_))
            ),
            "OsReleaseManifestV1::parse_json deve rejeitar número não finito sob F0.1"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn strict_f01_rejects_duplicate_keys_in_manifests_and_provenance() {
        let dir = temp_dir("f01-dup-keys");

        // 1. OsReleaseManifest::parse_json com chave duplicada deve falhar fechado.
        let valid_manifest = OsReleaseManifest::new(
            "0.1.0",
            vec![sample_entry(NODE_BINARY_NAME, b"elf-node-bin", "binary")],
        )
        .expect("manifesto válido");
        let manifest_json =
            serde_json::to_string(&valid_manifest).expect("serializar manifesto válido");
        let dup_manifest_json = manifest_json.replacen(
            r#""version":"0.1.0""#,
            r#""version":"0.0.1","version":"0.1.0""#,
            1,
        );
        assert!(
            matches!(
                OsReleaseManifest::parse_json(dup_manifest_json.as_bytes()),
                Err(ReleaseManifestError::Json(_))
            ),
            "OsReleaseManifest com chave duplicada deve falhar fechado"
        );

        // 2. OsReleaseManifestV1::parse_json com chave duplicada deve falhar fechado.
        let valid_v1 = build_valid_manifest(&dir);
        let v1_json = serde_json::to_string(&valid_v1).expect("serializar manifesto v1");
        let dup_v1_json = v1_json.replacen(
            r#""release_version":"0.1.0""#,
            r#""release_version":"0.0.1","release_version":"0.1.0""#,
            1,
        );
        assert!(
            matches!(
                OsReleaseManifestV1::parse_json(dup_v1_json.as_bytes()),
                Err(OsReleaseManifestError::JsonParse(_))
            ),
            "OsReleaseManifestV1 com chave duplicada deve falhar fechado"
        );

        // 3. arkhe-node.provenance com chave duplicada deve falhar fechado em verify_release_manifest.
        let dist_dir = dir.join("dist");
        fs::create_dir_all(&dist_dir).expect("criar dist_dir");
        let node_bytes = b"\x7fELF-arkhe-node-real-payload";
        fs::write(dist_dir.join(NODE_BINARY_NAME), node_bytes).expect("gravar arkhe-node");
        let dist_manifest = OsReleaseManifest::new(
            "0.1.0",
            vec![sample_entry(NODE_BINARY_NAME, node_bytes, "binary")],
        )
        .expect("manifesto de dist");
        let manifest_path = dist_dir.join(RELEASE_MANIFEST_FILENAME);
        fs::write(
            &manifest_path,
            serde_json::to_vec(&dist_manifest).expect("serializar dist_manifest"),
        )
        .expect("gravar release-manifest.json");
        let node_sha = sha256_hex(node_bytes);
        let dup_provenance = format!(
            r#"{{"subject":[],"subject":[{{"name":"{NODE_BINARY_NAME}","digest":{{"sha256":"{node_sha}"}}}}]}}"#
        );
        fs::write(dist_dir.join("arkhe-node.provenance"), dup_provenance)
            .expect("gravar arkhe-node.provenance");

        assert!(
            matches!(
                verify_release_manifest(&dist_dir, Some(&manifest_path)),
                Err(ReleaseManifestError::Json(_))
            ),
            "arkhe-node.provenance com chave duplicada deve falhar fechado"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
