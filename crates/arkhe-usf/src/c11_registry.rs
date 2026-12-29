//! Catálogo canônico único (`C11_ARTIFACT_REGISTRY`) de vínculos criptográficos
//! `C11ArtifactBinding` para todos os artefatos-fonte C11 em `c-systems-labs/src/*.c`.
//!
//! Centraliza cabeçalhos obrigatórios, símbolos verificados e sanitizers exigidos
//! (`ASan+UBSan`, `TSan`) em uma única fonte da verdade, evitando listas manuais
//! dispersas pelos laboratórios e suítes de teste.

use std::path::Path;

use crate::contracts::UsfError;
use crate::labs_f7::{verify_c11_binding, C11ArtifactBinding};

/// Especificação declarativa e fechada de um artefato-fonte C11 em `c-systems-labs/`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct C11ArtifactSpec {
    /// Identificador canônico estável do artefato C11 no catálogo.
    pub artifact_id: &'static str,
    /// Caminho relativo ao repositório do cabeçalho `.h` em `c-systems-labs/include/`.
    pub header_rel: &'static str,
    /// Caminho relativo ao repositório do arquivo-fonte `.c` em `c-systems-labs/src/`.
    pub source_rel: &'static str,
    /// Símbolos obrigatórios que devem constar no cabeçalho `.h`.
    pub required_header_symbols: &'static [&'static str],
    /// Sanitizers obrigatórios executados para este artefato em `c-systems-labs/Makefile`.
    pub sanitizers_required: &'static [&'static str],
}

impl C11ArtifactSpec {
    /// Verifica *fail-closed* a integridade do par (`.h`, `.c`) e dos símbolos
    /// obrigatórios definidos nesta especificação, retornando o [`C11ArtifactBinding`].
    pub fn verify(&self, repo_root: &Path) -> Result<C11ArtifactBinding, UsfError> {
        verify_c11_binding(
            repo_root,
            self.header_rel,
            self.source_rel,
            self.required_header_symbols,
            self.sanitizers_required
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        )
    }
}

/// Catálogo canônico único de todos os artefatos-fonte C11 em `c-systems-labs/src/*.c`.
pub const C11_ARTIFACT_REGISTRY: &[C11ArtifactSpec] = &[];

/// Localiza a especificação canônica de um artefato C11 pelo caminho relativo do fonte `.c`.
pub fn find_c11_artifact_spec(source_rel: &str) -> Option<&'static C11ArtifactSpec> {
    C11_ARTIFACT_REGISTRY
        .iter()
        .find(|spec| spec.source_rel == source_rel)
}

/// Verifica *fail-closed* o vínculo criptográfico `C11ArtifactBinding` de um fonte C11
/// consultando exclusivamente o catálogo único [`C11_ARTIFACT_REGISTRY`].
pub fn verify_c11_binding_from_registry(
    repo_root: &Path,
    source_rel: &str,
) -> Result<C11ArtifactBinding, UsfError> {
    let spec = find_c11_artifact_spec(source_rel).ok_or_else(|| UsfError::ArtifactIntegrity {
        artifact_id: source_rel.to_string(),
        detail: format!("fonte C11 '{source_rel}' não registrado em C11_ARTIFACT_REGISTRY"),
    })?;
    spec.verify(repo_root)
}

/// Verifica *fail-closed* todos os vínculos `C11ArtifactBinding` declarados em
/// [`C11_ARTIFACT_REGISTRY`] para a raiz de repositório informada.
pub fn verify_all_c11_bindings(repo_root: &Path) -> Result<Vec<C11ArtifactBinding>, UsfError> {
    let mut bindings = Vec::with_capacity(C11_ARTIFACT_REGISTRY.len());
    for spec in C11_ARTIFACT_REGISTRY {
        bindings.push(spec.verify(repo_root)?);
    }
    Ok(bindings)
}
