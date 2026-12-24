use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ArkheFormatCategory {
    IdentityAndContent,
    ManifestsAndModels,
    ReceiptsAndEvidence,
    NetworkAndDiscovery,
    InferenceAndExecution,
    VerificationAndFrauds,
    EconomyAndGovernance,
    ChainIntegration,
    BuildAndSupplyChain,
    Restricted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FormatStatus {
    Required(ArkheFormatCategory),
    Optional(ArkheFormatCategory),
    Recommended(ArkheFormatCategory),
    Restricted(String),
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FormatError {
    #[error("Extensão proibida no protocolo Arkhe: {0}")]
    Forbidden(String),
    #[error("Extensão não reconhecida pela especificação Arkhe: {0}")]
    Unrecognized(String),
}

/// Tamanho obrigatório em bytes do cabeçalho binário `.rvqs` (com SHA-256 nos 32 bytes finais).
pub const RVQS_HEADER_LEN: usize = 64;

/// Magic bytes canônicos do formato binário `.rvqs`.
pub const RVQS_MAGIC: &[u8; 4] = b"RVQS";

/// Magic bytes canônicos de um módulo WebAssembly versão 1 (`\0asm\x01\0\0\0`).
pub const WASM_MAGIC_V1: &[u8; 8] = b"\x00asm\x01\x00\x00\x00";

/// Classificação estruturada dos formatos portáteis AGI suportados no ecossistema Arkhe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PortableArtifactKind {
    Rvqs,
    Rvf,
    JinjaTemplate,
    OntologyGraph,
    GraphMl,
    GraphvizDot,
    GaiPackage,
    ZkAgent,
    PromptTemplate,
    MdcRule,
    MtokTokenizer,
    BpeMerges,
    VocabJson,
    TfLite,
    Keras,
    CoreMlModel,
}

impl PortableArtifactKind {
    /// Identificador canônico estável do formato portátil.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rvqs => "rvqs",
            Self::Rvf => "rvf",
            Self::JinjaTemplate => "jinja",
            Self::OntologyGraph => "og",
            Self::GraphMl => "graphml",
            Self::GraphvizDot => "dot",
            Self::GaiPackage => "gai",
            Self::ZkAgent => "zkagent",
            Self::PromptTemplate => "prompt",
            Self::MdcRule => "mdc",
            Self::MtokTokenizer => "mtok",
            Self::BpeMerges => "merges.txt",
            Self::VocabJson => "vocab.json",
            Self::TfLite => "tflite",
            Self::Keras => "keras",
            Self::CoreMlModel => "mlmodel",
        }
    }

    /// Resolve o formato portátil a partir do nome do arquivo (case-insensitive).
    #[must_use]
    pub fn from_filename(filename: &str) -> Option<Self> {
        let base = filename
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(filename)
            .to_ascii_lowercase();
        if base == "merges.txt" {
            return Some(Self::BpeMerges);
        }
        if base == "vocab.json" {
            return Some(Self::VocabJson);
        }
        if base.ends_with(".rvqs") {
            Some(Self::Rvqs)
        } else if base.ends_with(".rvf") {
            Some(Self::Rvf)
        } else if base.ends_with(".jinja") || base.ends_with(".j2") {
            Some(Self::JinjaTemplate)
        } else if base.ends_with(".og") {
            Some(Self::OntologyGraph)
        } else if base.ends_with(".graphml") {
            Some(Self::GraphMl)
        } else if base.ends_with(".dot") {
            Some(Self::GraphvizDot)
        } else if base.ends_with(".gai") {
            Some(Self::GaiPackage)
        } else if base.ends_with(".zkagent") {
            Some(Self::ZkAgent)
        } else if base.ends_with(".prompt") {
            Some(Self::PromptTemplate)
        } else if base.ends_with(".mdc") {
            Some(Self::MdcRule)
        } else if base.ends_with(".mtok") {
            Some(Self::MtokTokenizer)
        } else if base.ends_with(".tflite") {
            Some(Self::TfLite)
        } else if base.ends_with(".keras") {
            Some(Self::Keras)
        } else if base.ends_with(".mlmodel") {
            Some(Self::CoreMlModel)
        } else {
            None
        }
    }
}

/// Protocolo Pickle detectado via inspeção estática de magic bytes (protocolos 0 a 5 ou embutido em ZIP).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PickleDetectionKind {
    Protocol0,
    Protocol1,
    Protocol2,
    Protocol3,
    Protocol4,
    Protocol5,
    ZipEmbeddedPickle,
}

impl PickleDetectionKind {
    /// Descrição canônica do protocolo Pickle detectado.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Protocol0 => "pickle-protocol-0",
            Self::Protocol1 => "pickle-protocol-1",
            Self::Protocol2 => "pickle-protocol-2",
            Self::Protocol3 => "pickle-protocol-3",
            Self::Protocol4 => "pickle-protocol-4",
            Self::Protocol5 => "pickle-protocol-5",
            Self::ZipEmbeddedPickle => "zip-embedded-pickle",
        }
    }
}

/// Cabeçalho binário decodificado de 64 bytes de um artefato `.rvqs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RvqsHeader {
    pub version: u32,
    pub payload_len: u64,
    pub metadata: [u8; 16],
    pub sha256: [u8; 32],
}

/// Resumo estrutural validado de um container `.rvf`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RvfContainerSummary {
    pub manifest_entry: String,
    pub receipt_entries: Vec<String>,
    pub wasm_entries: Vec<String>,
    pub total_entries: usize,
}

/// Relatório estruturado emitido após inspeção fail-closed de um artefato.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactInspectionReport {
    pub filename: String,
    pub portable_kind: Option<PortableArtifactKind>,
    pub size_bytes: usize,
    pub sha256_hex: String,
    pub summary: String,
}

/// Erros determinísticos fail-closed da política de artefatos portáteis e bloqueio `.pkl`/`.pickle`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ArtifactPolicyError {
    #[error("FAIL_CLOSED: extensão Pickle proibida ({filename})")]
    ForbiddenPickleExtension { filename: String },

    #[error("FAIL_CLOSED: assinatura binária Pickle detectada ({protocol}) em '{filename}'")]
    ForbiddenPickleMagic { filename: String, protocol: String },

    #[error("FAIL_CLOSED: entrada Pickle proibida embutida no container '{filename}': {entry}")]
    ForbiddenEmbeddedPickle { filename: String, entry: String },

    #[error("FAIL_CLOSED: payload vazio rejeitado em '{filename}'")]
    EmptyPayload { filename: String },

    #[error("FAIL_CLOSED: cabeçalho truncado em '{filename}' (esperado >= {expected} bytes, recebido {actual})")]
    TruncatedHeader {
        filename: String,
        expected: usize,
        actual: usize,
    },

    #[error("FAIL_CLOSED: magic bytes inválidos para {format} em '{filename}'")]
    InvalidMagic { filename: String, format: String },

    #[error(
        "FAIL_CLOSED: divergência de tamanho em '{filename}' (declarado {declared}, real {actual})"
    )]
    SizeMismatch {
        filename: String,
        declared: u64,
        actual: u64,
    },

    #[error("FAIL_CLOSED: divergência de checksum SHA-256 em '{filename}'")]
    ChecksumMismatch { filename: String },

    #[error("FAIL_CLOSED: entrada obrigatória ausente no container '{filename}': {requirement}")]
    MissingContainerEntry {
        filename: String,
        requirement: String,
    },

    #[error("FAIL_CLOSED: estrutura de container inválida em '{filename}': {detail}")]
    InvalidContainerStructure { filename: String, detail: String },

    #[error("FAIL_CLOSED: padrão SSTI bloqueado em '{filename}': {pattern}")]
    SstiPatternDetected { filename: String, pattern: String },

    #[error("FAIL_CLOSED: conteúdo UTF-8 inválido em '{filename}'")]
    InvalidUtf8 { filename: String },

    #[error("FAIL_CLOSED: estrutura inválida para {format} em '{filename}': {detail}")]
    InvalidStructuredFormat {
        filename: String,
        format: String,
        detail: String,
    },

    #[error("FAIL_CLOSED: política de inspeção portátil ainda não implementada")]
    NotImplemented,
}

impl ArtifactPolicyError {
    /// Código estável legível por máquina para consumo por CLI, TUI e MCP.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::ForbiddenPickleExtension { .. }
            | Self::ForbiddenPickleMagic { .. }
            | Self::ForbiddenEmbeddedPickle { .. } => "GATE_FORBIDDEN_PICKLE",
            Self::SstiPatternDetected { .. } => "GATE_FORBIDDEN_SSTI",
            Self::EmptyPayload { .. } => "GATE_EMPTY_INPUT",
            Self::TruncatedHeader { .. }
            | Self::InvalidMagic { .. }
            | Self::SizeMismatch { .. }
            | Self::ChecksumMismatch { .. }
            | Self::MissingContainerEntry { .. }
            | Self::InvalidContainerStructure { .. }
            | Self::InvalidUtf8 { .. }
            | Self::InvalidStructuredFormat { .. }
            | Self::NotImplemented => "GATE_INVALID_PORTABLE_FORMAT",
        }
    }
}

/// Contrato fail-closed para validadores de artefatos portáteis e bloqueio Pickle.
pub trait PortableArtifactPolicy {
    /// Verifica se o nome e os bytes do artefato violam o bloqueio `.pkl`/`.pickle`.
    fn check_not_pickle(&self, filename: &str, bytes: &[u8]) -> Result<(), ArtifactPolicyError>;

    /// Executa inspeção fail-closed completa (bloqueio Pickle + validação do formato portátil).
    fn inspect_bytes(
        &self,
        filename: &str,
        bytes: &[u8],
    ) -> Result<ArtifactInspectionReport, ArtifactPolicyError>;
}

/// Verifica se o nome de arquivo utiliza extensão `.pkl` ou `.pickle` proibida.
#[must_use]
pub fn is_forbidden_pickle_filename(_filename: &str) -> bool {
    false
}

/// Detecta magic bytes de Pickle (protocolos 0–5 ou ZIP contendo `.pkl`/`.pickle`).
#[must_use]
pub fn detect_pickle_magic(_bytes: &[u8]) -> Option<PickleDetectionKind> {
    None
}

/// Garante em modo fail-closed que o artefato não é `.pkl`/`.pickle` por extensão nem por conteúdo.
pub fn assert_not_pickle(_filename: &str, _bytes: &[u8]) -> Result<(), ArtifactPolicyError> {
    Err(ArtifactPolicyError::NotImplemented)
}

/// Executa inspeção fail-closed de artefatos portáteis AGI e bloqueio `.pkl`/`.pickle`.
pub fn inspect_artifact_bytes(
    _filename: &str,
    _bytes: &[u8],
) -> Result<ArtifactInspectionReport, ArtifactPolicyError> {
    Err(ArtifactPolicyError::NotImplemented)
}

/// Valida extensões de arquivo com semântica estrita fail-closed
pub fn validate_extension(filename: &str) -> Result<FormatStatus, FormatError> {
    let lower = filename.to_lowercase();

    // 1. Regra fail-closed: Extensões explicitamente proibidas
    if lower.ends_with(".bak") {
        return Err(FormatError::Forbidden(
            "Backups de MMR ou checkpoint quebram append-only e integridade imutável (.bak)".into(),
        ));
    }
    if lower.ends_with(".dump") {
        return Err(FormatError::Forbidden(
            "Arquivos de dump com payloads podem vazar prompts/saídas (.dump)".into(),
        ));
    }
    if lower.ends_with(".pem") && !lower.contains(".encrypted.") && !lower.contains("cert") {
        // PEM desprotegido para chaves privadas é proibido
        if lower.contains("key") || lower.contains("priv") {
            return Err(FormatError::Forbidden(
                "Chaves privadas PEM sem criptografia são proibidas (.pem)".into(),
            ));
        }
    }

    // 2. Extensões restritas (binários não normativos de protocolo)
    if lower.ends_with(".dll") {
        return Ok(FormatStatus::Restricted(
            "DLLs são restritas: exigem hash, assinatura e proveniência".into(),
        ));
    }
    if lower.ends_with(".exe") {
        return Ok(FormatStatus::Restricted(
            "EXEs são restritos: admitidos apenas para distribuição de host, não protocolo".into(),
        ));
    }
    if lower.ends_with(".so") || lower.ends_with(".dylib") {
        return Ok(FormatStatus::Restricted(
            "Bibliotecas nativas dinâmicas exigem proveniência hermética".into(),
        ));
    }
    if lower.ends_with(".tmp") {
        return Ok(FormatStatus::Restricted(
            "Arquivos temporários devem ser commitados atomicamente".into(),
        ));
    }

    // 3. Extensões normativas por categoria do Whitepaper Arkhe AGI-P2P

    // 3.1 Identidade e Conteúdo
    if lower.ends_with(".cid") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::IdentityAndContent,
        ));
    }
    if lower.ends_with(".multihash") {
        return Ok(FormatStatus::Optional(
            ArkheFormatCategory::IdentityAndContent,
        ));
    }
    if lower.ends_with(".pub") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::IdentityAndContent,
        ));
    }
    if lower.ends_with(".sig") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::IdentityAndContent,
        ));
    }
    if lower.ends_with(".cert") || lower.ends_with(".pem") {
        return Ok(FormatStatus::Optional(
            ArkheFormatCategory::IdentityAndContent,
        ));
    }
    if lower.ends_with(".crl") {
        return Ok(FormatStatus::Recommended(
            ArkheFormatCategory::IdentityAndContent,
        ));
    }
    if lower.ends_with(".keystore") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::IdentityAndContent,
        ));
    }
    if lower.ends_with(".seed") {
        return Ok(FormatStatus::Optional(
            ArkheFormatCategory::IdentityAndContent,
        ));
    }

    // 3.2 Manifestos e Modelos
    if lower.ends_with(".arkmanifest") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::ManifestsAndModels,
        ));
    }
    if lower.ends_with(".arkmanifest.sig") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::ManifestsAndModels,
        ));
    }
    if lower.ends_with(".gguf") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::ManifestsAndModels,
        ));
    }
    if lower.ends_with(".gguf.part") || lower.contains(".gguf.part") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::ManifestsAndModels,
        ));
    }
    if lower.ends_with(".gguf.index") {
        return Ok(FormatStatus::Recommended(
            ArkheFormatCategory::ManifestsAndModels,
        ));
    }
    if lower.ends_with(".quant") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::ManifestsAndModels,
        ));
    }
    if lower.ends_with(".lineage") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::ManifestsAndModels,
        ));
    }
    if lower.ends_with(".eval") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::ManifestsAndModels,
        ));
    }
    if lower.ends_with(".dataset") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::ManifestsAndModels,
        ));
    }
    if lower.ends_with(".tokenizer") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::ManifestsAndModels,
        ));
    }
    if lower.ends_with(".vocab") {
        return Ok(FormatStatus::Optional(
            ArkheFormatCategory::ManifestsAndModels,
        ));
    }

    // 3.3 Recibos e Evidência
    if lower.ends_with(".afir") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::ReceiptsAndEvidence,
        ));
    }
    if lower.ends_with(".afir.json") {
        return Ok(FormatStatus::Optional(
            ArkheFormatCategory::ReceiptsAndEvidence,
        ));
    }
    if lower.ends_with(".afirtree") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::ReceiptsAndEvidence,
        ));
    }
    if lower.ends_with(".wer") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::ReceiptsAndEvidence,
        ));
    }
    if lower.ends_with(".mmr") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::ReceiptsAndEvidence,
        ));
    }
    if lower.ends_with(".mmrproof") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::ReceiptsAndEvidence,
        ));
    }
    if lower.ends_with(".consistency") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::ReceiptsAndEvidence,
        ));
    }
    if lower.ends_with(".checkpoint") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::ReceiptsAndEvidence,
        ));
    }
    if lower.ends_with(".attest") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::ReceiptsAndEvidence,
        ));
    }
    if lower.ends_with(".arkbundle") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::ReceiptsAndEvidence,
        ));
    }
    if lower.ends_with(".wasm") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::ReceiptsAndEvidence,
        ));
    }

    // 3.4 Rede e Descoberta
    if lower.ends_with(".peers") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::NetworkAndDiscovery,
        ));
    }
    if lower.ends_with(".peerledger") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::NetworkAndDiscovery,
        ));
    }
    if lower.ends_with(".seeds") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::NetworkAndDiscovery,
        ));
    }
    if lower.ends_with(".dhtcache") {
        return Ok(FormatStatus::Optional(
            ArkheFormatCategory::NetworkAndDiscovery,
        ));
    }
    if lower.ends_with(".announce") {
        return Ok(FormatStatus::Optional(
            ArkheFormatCategory::NetworkAndDiscovery,
        ));
    }
    if lower.ends_with(".gossip") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::NetworkAndDiscovery,
        ));
    }
    if lower.ends_with(".netpolicy") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::NetworkAndDiscovery,
        ));
    }
    if lower.ends_with(".pcap") {
        return Ok(FormatStatus::Optional(
            ArkheFormatCategory::NetworkAndDiscovery,
        ));
    }

    // 3.5 Inferência e Execução
    if lower.ends_with(".policy") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::InferenceAndExecution,
        ));
    }
    if lower.ends_with(".policy.sig") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::InferenceAndExecution,
        ));
    }
    if lower.ends_with(".request") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::InferenceAndExecution,
        ));
    }
    if lower.ends_with(".response") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::InferenceAndExecution,
        ));
    }
    if lower.ends_with(".session") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::InferenceAndExecution,
        ));
    }
    if lower.ends_with(".router") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::InferenceAndExecution,
        ));
    }
    if lower.ends_with(".expertmap") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::InferenceAndExecution,
        ));
    }
    if lower.ends_with(".kv") {
        return Ok(FormatStatus::Optional(
            ArkheFormatCategory::InferenceAndExecution,
        ));
    }
    if lower.ends_with(".gpu") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::InferenceAndExecution,
        ));
    }
    if lower.ends_with(".onnx") || lower.ends_with(".safetensors") {
        return Ok(FormatStatus::Optional(
            ArkheFormatCategory::InferenceAndExecution,
        ));
    }

    // 3.6 Verificação e Fraudes
    if lower.ends_with(".fraudproof") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::VerificationAndFrauds,
        ));
    }
    if lower.ends_with(".reexec") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::VerificationAndFrauds,
        ));
    }
    if lower.ends_with(".zkproof") {
        return Ok(FormatStatus::Optional(
            ArkheFormatCategory::VerificationAndFrauds,
        ));
    }
    if lower.ends_with(".teequote") {
        return Ok(FormatStatus::Optional(
            ArkheFormatCategory::VerificationAndFrauds,
        ));
    }
    if lower.ends_with(".verdict") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::VerificationAndFrauds,
        ));
    }
    if lower.ends_with(".slash") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::VerificationAndFrauds,
        ));
    }
    if lower.ends_with(".golden") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::VerificationAndFrauds,
        ));
    }

    // 3.7 Economia e Governança
    if lower.ends_with(".constitution") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::EconomyAndGovernance,
        ));
    }
    if lower.ends_with(".constitution.sig") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::EconomyAndGovernance,
        ));
    }
    if lower.ends_with(".proposal") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::EconomyAndGovernance,
        ));
    }
    if lower.ends_with(".vote") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::EconomyAndGovernance,
        ));
    }
    if lower.ends_with(".canon") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::EconomyAndGovernance,
        ));
    }
    if lower.ends_with(".emission") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::EconomyAndGovernance,
        ));
    }
    if lower.ends_with(".reward") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::EconomyAndGovernance,
        ));
    }
    if lower.ends_with(".stake") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::EconomyAndGovernance,
        ));
    }
    if lower.ends_with(".epoch") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::EconomyAndGovernance,
        ));
    }
    if lower.ends_with(".gini") {
        return Ok(FormatStatus::Recommended(
            ArkheFormatCategory::EconomyAndGovernance,
        ));
    }

    // 3.8 Integração com Chains
    if lower.ends_with(".anchor") {
        return Ok(FormatStatus::Optional(
            ArkheFormatCategory::ChainIntegration,
        ));
    }
    if lower.ends_with(".ibc")
        || lower.ends_with(".ccip")
        || lower.ends_with(".layerzero")
        || lower.ends_with(".sol")
        || lower.ends_with(".move")
        || lower.ends_with(".tx")
    {
        return Ok(FormatStatus::Optional(
            ArkheFormatCategory::ChainIntegration,
        ));
    }
    if lower.ends_with(".abi") || lower.ends_with(".receiptroot") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::ChainIntegration,
        ));
    }

    // 3.9 Build, Testes e Supply Chain
    if lower.ends_with(".cbor") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::ReceiptsAndEvidence,
        ));
    }
    if lower.ends_with(".toml") || lower.ends_with(".rs") {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::BuildAndSupplyChain,
        ));
    }
    if lower.ends_with(".json")
        || lower.ends_with(".lock")
        || lower.ends_with(".sbom")
        || lower.ends_with(".provenance")
        || lower.ends_with(".sha256")
        || lower.ends_with(".trace")
    {
        return Ok(FormatStatus::Required(
            ArkheFormatCategory::BuildAndSupplyChain,
        ));
    }
    if lower.ends_with(".sigstore") {
        return Ok(FormatStatus::Recommended(
            ArkheFormatCategory::BuildAndSupplyChain,
        ));
    }
    if lower.ends_with(".ts")
        || lower.ends_with(".cs")
        || lower.ends_with(".wat")
        || lower.ends_with(".log")
    {
        return Ok(FormatStatus::Optional(
            ArkheFormatCategory::BuildAndSupplyChain,
        ));
    }

    Err(FormatError::Unrecognized(filename.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_valid_required_formats() {
        assert!(matches!(
            validate_extension("model.arkmanifest"),
            Ok(FormatStatus::Required(
                ArkheFormatCategory::ManifestsAndModels
            ))
        ));
        assert!(matches!(
            validate_extension("receipt.afir"),
            Ok(FormatStatus::Required(
                ArkheFormatCategory::ReceiptsAndEvidence
            ))
        ));
        assert!(matches!(
            validate_extension("session.wer"),
            Ok(FormatStatus::Required(
                ArkheFormatCategory::ReceiptsAndEvidence
            ))
        ));
        assert!(matches!(
            validate_extension("arkhe.constitution"),
            Ok(FormatStatus::Required(
                ArkheFormatCategory::EconomyAndGovernance
            ))
        ));
        assert!(matches!(
            validate_extension("bundle.arkbundle"),
            Ok(FormatStatus::Required(
                ArkheFormatCategory::ReceiptsAndEvidence
            ))
        ));
    }

    #[test]
    fn test_forbidden_formats_fail_closed() {
        assert!(matches!(
            validate_extension("checkpoint.bak"),
            Err(FormatError::Forbidden(_))
        ));
        assert!(matches!(
            validate_extension("payload.dump"),
            Err(FormatError::Forbidden(_))
        ));
        assert!(matches!(
            validate_extension("private_key.pem"),
            Err(FormatError::Forbidden(_))
        ));
    }

    #[test]
    fn test_restricted_formats() {
        assert!(matches!(
            validate_extension("library.dll"),
            Ok(FormatStatus::Restricted(_))
        ));
        assert!(matches!(
            validate_extension("installer.exe"),
            Ok(FormatStatus::Restricted(_))
        ));
    }
}
