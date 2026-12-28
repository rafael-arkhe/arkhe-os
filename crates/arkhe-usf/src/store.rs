//! `Artifact Store` imutável endereçado por conteúdo (`F2`).
//!
//! Armazena artefatos por `sha256:<digest>` calculado após a canonicalização
//! declarada em `AC` (`RAW_BYTES` | `UTF8_NFC_TEXT` | `UTF8_NFC_RFC8785_JCS`),
//! verificando integridade tanto na gravação quanto na leitura (*fail-closed*).

use std::collections::BTreeMap;

use crate::canonical::{canonicalize_payload, sha256_digest};
use crate::contracts::{
    ArtifactContract, CanonicalizationMode, LifecycleRecord, UsfError, SCHEMA_AC_V1,
};

/// Entrada armazenada no `Artifact Store` contendo contrato `AC` e bytes canônicos.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredArtifact {
    pub contract: ArtifactContract,
    pub canonical_bytes: Vec<u8>,
}

/// Armazenamento imutável endereçado por conteúdo (`sha256:<digest>`).
#[derive(Debug, Default)]
pub struct ArtifactStore {
    entries: BTreeMap<String, StoredArtifact>,
    lifecycles: BTreeMap<String, LifecycleRecord>,
}

impl ArtifactStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Armazena um payload criando e validando um `ArtifactContract` (`AC`).
    #[allow(clippy::too_many_arguments)]
    pub fn store_payload(
        &mut self,
        artifact_id: impl Into<String>,
        raw_bytes: &[u8],
        canonicalization: CanonicalizationMode,
        media_type: impl Into<String>,
        producer_component_id: impl Into<String>,
        input_digests: Vec<String>,
        created_at_utc: impl Into<String>,
    ) -> Result<ArtifactContract, UsfError> {
        let canonical_bytes = canonicalize_payload(raw_bytes, canonicalization)?;
        let content_digest = sha256_digest(&canonical_bytes);
        let contract = ArtifactContract {
            schema_version: SCHEMA_AC_V1.to_string(),
            artifact_id: artifact_id.into(),
            content_digest,
            canonicalization,
            media_type: media_type.into(),
            size_bytes: canonical_bytes.len() as u64,
            producer_component_id: producer_component_id.into(),
            input_digests,
            created_at_utc: created_at_utc.into(),
        };
        self.put(contract.clone(), raw_bytes)?;
        Ok(contract)
    }

    /// Insere um artefato verificando `AC`, canonicalização, `size_bytes` e `content_digest`.
    /// A escrita é estritamente imutável: se o digest já existe com bytes distintos, falha *fail-closed*.
    pub fn put(&mut self, contract: ArtifactContract, raw_bytes: &[u8]) -> Result<(), UsfError> {
        contract.validate()?;
        let canonical_bytes = canonicalize_payload(raw_bytes, contract.canonicalization)?;
        let computed_digest = sha256_digest(&canonical_bytes);

        if computed_digest != contract.content_digest {
            return Err(UsfError::ArtifactIntegrity {
                artifact_id: contract.artifact_id.clone(),
                detail: format!(
                    "content_digest divergente na gravação: declarado '{}', calculado '{computed_digest}'",
                    contract.content_digest
                ),
            });
        }
        if canonical_bytes.len() as u64 != contract.size_bytes {
            return Err(UsfError::ArtifactIntegrity {
                artifact_id: contract.artifact_id.clone(),
                detail: format!(
                    "size_bytes divergente na gravação: declarado {}, calculado {}",
                    contract.size_bytes,
                    canonical_bytes.len()
                ),
            });
        }

        if let Some(existing) = self.entries.get(&contract.content_digest) {
            if existing.canonical_bytes != canonical_bytes {
                return Err(UsfError::ArtifactIntegrity {
                    artifact_id: contract.artifact_id.clone(),
                    detail: "tentativa de sobrescrever artefato imutável com conteúdo divergente"
                        .to_string(),
                });
            }
            return Ok(());
        }

        self.entries.insert(
            contract.content_digest.clone(),
            StoredArtifact {
                contract,
                canonical_bytes,
            },
        );
        Ok(())
    }

    /// Recupera um artefato por digest verificando integridade na leitura (*fail-closed*).
    pub fn get(&self, content_digest: &str) -> Result<&StoredArtifact, UsfError> {
        let entry = self
            .entries
            .get(content_digest)
            .ok_or_else(|| UsfError::ArtifactNotFound {
                digest: content_digest.to_string(),
            })?;

        let recomputed = sha256_digest(&entry.canonical_bytes);
        if recomputed != content_digest || recomputed != entry.contract.content_digest {
            return Err(UsfError::ArtifactIntegrity {
                artifact_id: entry.contract.artifact_id.clone(),
                detail: format!(
                    "corrupção detectada na leitura: esperado '{content_digest}', calculado '{recomputed}'"
                ),
            });
        }
        if entry.canonical_bytes.len() as u64 != entry.contract.size_bytes {
            return Err(UsfError::ArtifactIntegrity {
                artifact_id: entry.contract.artifact_id.clone(),
                detail: format!(
                    "tamanho corrompido na leitura: esperado {}, atual {}",
                    entry.contract.size_bytes,
                    entry.canonical_bytes.len()
                ),
            });
        }
        Ok(entry)
    }

    /// Simula/injeta corrupção interna em testes adversariais (apenas para verificação de integridade).
    pub fn tamper_bytes_for_test(&mut self, content_digest: &str, byte_index: usize) -> bool {
        if let Some(entry) = self.entries.get_mut(content_digest) {
            if let Some(slot) = entry.canonical_bytes.get_mut(byte_index) {
                *slot ^= 0x01;
                return true;
            }
        }
        false
    }

    /// Registra ou atualiza o ciclo de vida (`LC`) de um sujeito (componente ou artefato).
    pub fn upsert_lifecycle(&mut self, record: LifecycleRecord) {
        self.lifecycles.insert(record.subject_id.clone(), record);
    }

    /// Obtém referência imutável ao `LifecycleRecord` de um sujeito.
    pub fn lifecycle(&self, subject_id: &str) -> Option<&LifecycleRecord> {
        self.lifecycles.get(subject_id)
    }

    /// Obtém referência mutável ao `LifecycleRecord` de um sujeito.
    pub fn lifecycle_mut(&mut self, subject_id: &str) -> Option<&mut LifecycleRecord> {
        self.lifecycles.get_mut(subject_id)
    }

    /// Registra novo conteúdo para um sujeito existente, disparando a regra anti-regressão
    /// caso o `content_digest` mude em 1 byte após `VERIFIED`/`HOMOLOGATED`.
    pub fn observe_subject_artifact(
        &mut self,
        subject_id: &str,
        new_digest: &str,
    ) -> Result<bool, UsfError> {
        let Some(lc) = self.lifecycles.get_mut(subject_id) else {
            return Ok(false);
        };
        Ok(lc.observe_artifact_digest(new_digest))
    }

    /// Retorna todos os registros de ciclo de vida indexados por `subject_id`.
    pub fn all_lifecycles(&self) -> &BTreeMap<String, LifecycleRecord> {
        &self.lifecycles
    }
}
