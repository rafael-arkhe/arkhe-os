use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub use crate::formats_extensions::{
    validate_extension, FORBIDDEN_EXTENSIONS, PORTABLE_AGI_FORMATS,
};
pub use crate::formats_pickle_zip::{
    assert_not_pickle, detect_pickle_magic, is_forbidden_pickle_filename,
};
use crate::formats_pickle_zip::{detect_raw_pickle_magic, parse_zip_entries};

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

/// Implementação canônica fail-closed de [`PortableArtifactPolicy`].
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultPortableArtifactPolicy;

impl PortableArtifactPolicy for DefaultPortableArtifactPolicy {
    fn check_not_pickle(&self, filename: &str, bytes: &[u8]) -> Result<(), ArtifactPolicyError> {
        assert_not_pickle(filename, bytes)
    }

    fn inspect_bytes(
        &self,
        filename: &str,
        bytes: &[u8],
    ) -> Result<ArtifactInspectionReport, ArtifactPolicyError> {
        inspect_artifact_bytes(filename, bytes)
    }
}

impl RvqsHeader {
    /// Codifica um cabeçalho `.rvqs` válido de 64 bytes com `SHA-256` sobre `payload`.
    #[must_use]
    pub fn encode(version: u32, metadata: [u8; 16], payload: &[u8]) -> Vec<u8> {
        let digest = Sha256::digest(payload);
        let mut out = Vec::with_capacity(RVQS_HEADER_LEN + payload.len());
        out.extend_from_slice(RVQS_MAGIC);
        out.extend_from_slice(&version.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        out.extend_from_slice(&metadata);
        out.extend_from_slice(&digest);
        out.extend_from_slice(payload);
        out
    }
}

/// Valida cabeçalho binário de 64 bytes e digest `SHA-256` de um artefato `.rvqs`.
pub fn validate_rvqs(filename: &str, bytes: &[u8]) -> Result<RvqsHeader, ArtifactPolicyError> {
    if bytes.len() < RVQS_HEADER_LEN {
        return Err(ArtifactPolicyError::TruncatedHeader {
            filename: filename.to_string(),
            expected: RVQS_HEADER_LEN,
            actual: bytes.len(),
        });
    }
    if &bytes[0..4] != RVQS_MAGIC {
        return Err(ArtifactPolicyError::InvalidMagic {
            filename: filename.to_string(),
            format: "rvqs".to_string(),
        });
    }
    let version = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    if version == 0 {
        return Err(ArtifactPolicyError::InvalidStructuredFormat {
            filename: filename.to_string(),
            format: "rvqs".to_string(),
            detail: "versão RVQS deve ser >= 1".to_string(),
        });
    }
    let payload_len = u64::from_le_bytes([
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
    ]);
    let payload = &bytes[RVQS_HEADER_LEN..];
    if payload_len != payload.len() as u64 {
        return Err(ArtifactPolicyError::SizeMismatch {
            filename: filename.to_string(),
            declared: payload_len,
            actual: payload.len() as u64,
        });
    }
    let mut metadata = [0u8; 16];
    metadata.copy_from_slice(&bytes[16..32]);
    let mut expected_sha256 = [0u8; 32];
    expected_sha256.copy_from_slice(&bytes[32..64]);

    let computed = Sha256::digest(payload);
    if computed.as_slice() != expected_sha256 {
        return Err(ArtifactPolicyError::ChecksumMismatch {
            filename: filename.to_string(),
        });
    }
    if let Some(kind) = detect_pickle_magic(payload) {
        return Err(ArtifactPolicyError::ForbiddenPickleMagic {
            filename: filename.to_string(),
            protocol: kind.label().to_string(),
        });
    }

    Ok(RvqsHeader {
        version,
        payload_len,
        metadata,
        sha256: expected_sha256,
    })
}

fn has_unsafe_zip_path(name: &str) -> bool {
    name.is_empty()
        || name.contains('\0')
        || name.starts_with('/')
        || name.starts_with('\\')
        || name.split(['/', '\\']).any(|seg| seg == "..")
}

/// Valida integridade estrutural de um container `.rvf` (manifesto F1, recibo AFiR/MMR e `.wasm`).
pub fn validate_rvf(
    filename: &str,
    bytes: &[u8],
) -> Result<RvfContainerSummary, ArtifactPolicyError> {
    let entries = parse_zip_entries(bytes).map_err(|detail| {
        ArtifactPolicyError::InvalidContainerStructure {
            filename: filename.to_string(),
            detail,
        }
    })?;

    if entries.is_empty() {
        return Err(ArtifactPolicyError::InvalidContainerStructure {
            filename: filename.to_string(),
            detail: "container .rvf vazio".to_string(),
        });
    }

    let mut manifest_entry: Option<String> = None;
    let mut receipt_entries: Vec<String> = Vec::new();
    let mut wasm_entries: Vec<String> = Vec::new();

    for entry in &entries {
        if has_unsafe_zip_path(&entry.name) {
            return Err(ArtifactPolicyError::InvalidContainerStructure {
                filename: filename.to_string(),
                detail: format!("caminho inseguro/traversal no container: '{}'", entry.name),
            });
        }
        if is_forbidden_pickle_filename(&entry.name) {
            return Err(ArtifactPolicyError::ForbiddenEmbeddedPickle {
                filename: filename.to_string(),
                entry: entry.name.clone(),
            });
        }
        if entry.compression_method == 0 {
            if let Some(data) = entry.data {
                if detect_raw_pickle_magic(data).is_some() {
                    return Err(ArtifactPolicyError::ForbiddenEmbeddedPickle {
                        filename: filename.to_string(),
                        entry: entry.name.clone(),
                    });
                }
            }
        }

        let lower = entry.name.to_ascii_lowercase();
        let is_manifest = lower == "manifest.cbor"
            || lower == "manifest.json"
            || lower.ends_with("/manifest.cbor")
            || lower.ends_with("/manifest.json");
        if is_manifest {
            if entry.uncompressed_size == 0 {
                return Err(ArtifactPolicyError::InvalidContainerStructure {
                    filename: filename.to_string(),
                    detail: format!("manifesto F1 vazio: '{}'", entry.name),
                });
            }
            manifest_entry = Some(entry.name.clone());
        }

        let is_receipt = lower.starts_with("receipts/")
            || lower.ends_with(".afir")
            || lower.ends_with(".afir.json")
            || lower.ends_with(".mmr")
            || lower.ends_with(".mmrproof");
        if is_receipt && !lower.ends_with('/') {
            if entry.uncompressed_size == 0 {
                return Err(ArtifactPolicyError::InvalidContainerStructure {
                    filename: filename.to_string(),
                    detail: format!("recibo AFiR/MMR vazio: '{}'", entry.name),
                });
            }
            receipt_entries.push(entry.name.clone());
        }

        if lower.ends_with(".wasm") {
            if entry.uncompressed_size == 0 {
                return Err(ArtifactPolicyError::InvalidContainerStructure {
                    filename: filename.to_string(),
                    detail: format!("módulo WASM vazio: '{}'", entry.name),
                });
            }
            if entry.compression_method == 0 {
                let data = entry.data.unwrap_or_default();
                if data.len() < WASM_MAGIC_V1.len() || &data[..8] != WASM_MAGIC_V1 {
                    return Err(ArtifactPolicyError::InvalidMagic {
                        filename: format!("{filename}::{}", entry.name),
                        format: "wasm".to_string(),
                    });
                }
            }
            wasm_entries.push(entry.name.clone());
        }
    }

    let Some(manifest_entry) = manifest_entry else {
        return Err(ArtifactPolicyError::MissingContainerEntry {
            filename: filename.to_string(),
            requirement: "manifesto F1 (manifest.cbor ou manifest.json)".to_string(),
        });
    };
    if receipt_entries.is_empty() {
        return Err(ArtifactPolicyError::MissingContainerEntry {
            filename: filename.to_string(),
            requirement: "recibo AFiR/MMR (receipts/*, .afir ou .mmr/.mmrproof)".to_string(),
        });
    }
    if wasm_entries.is_empty() {
        return Err(ArtifactPolicyError::MissingContainerEntry {
            filename: filename.to_string(),
            requirement: "módulo WebAssembly (.wasm)".to_string(),
        });
    }

    Ok(RvfContainerSummary {
        manifest_entry,
        receipt_entries,
        wasm_entries,
        total_entries: entries.len(),
    })
}

/// Padrões SSTI proibidos em templates `.jinja`/`.j2` e prompts interpolados.
const FORBIDDEN_SSTI_PATTERNS: &[&str] = &[
    "__class__",
    "__mro__",
    "__subclasses__",
    "__globals__",
    "__builtins__",
    "__import__",
    "__init__",
    "__getattribute__",
    "__dict__",
    "__base__",
    "__bases__",
    "__code__",
    "__closure__",
    "__reduce__",
    "__reduce_ex__",
    "cycler.__init__",
    "joiner.__init__",
    "namespace.__init__",
    "lipsum.__globals__",
    "config.from_object",
    "_templatereference",
    "os.popen",
    "os.system",
    "subprocess",
    "importlib",
    "eval(",
    "exec(",
    "open(",
    "getattr(",
    "setattr(",
    "delattr(",
];

/// Inspeciona um template textual contra vetores de SSTI (Server-Side Template Injection).
pub fn validate_jinja_anti_ssti(filename: &str, text: &str) -> Result<(), ArtifactPolicyError> {
    if text.trim().is_empty() {
        return Err(ArtifactPolicyError::EmptyPayload {
            filename: filename.to_string(),
        });
    }
    let lower = text.to_ascii_lowercase();
    for pattern in FORBIDDEN_SSTI_PATTERNS {
        if lower.contains(pattern) {
            return Err(ArtifactPolicyError::SstiPatternDetected {
                filename: filename.to_string(),
                pattern: (*pattern).to_string(),
            });
        }
    }

    // Remove espaços/quebras para detectar bypass como `| attr ( '__class__' )`
    let compact: String = lower.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.contains("|attr(") {
        return Err(ArtifactPolicyError::SstiPatternDetected {
            filename: filename.to_string(),
            pattern: "|attr(".to_string(),
        });
    }

    // Bloqueia traversal em diretivas `{% include ... %}`, `{% import ... %}`, `{% from ... %}`
    let mut rest = lower.as_str();
    while let Some(start) = rest.find("{%") {
        let after = &rest[start + 2..];
        let Some(end) = after.find("%}") else {
            break;
        };
        let directive = after[..end].trim();
        if (directive.starts_with("include")
            || directive.starts_with("import")
            || directive.starts_with("from")
            || directive.starts_with("extends"))
            && (directive.contains("..")
                || directive.contains("/etc/")
                || directive.contains("/proc/"))
        {
            return Err(ArtifactPolicyError::SstiPatternDetected {
                filename: filename.to_string(),
                pattern: "template-path-traversal".to_string(),
            });
        }
        rest = &after[end + 2..];
    }

    Ok(())
}

fn require_utf8<'a>(filename: &str, bytes: &'a [u8]) -> Result<&'a str, ArtifactPolicyError> {
    std::str::from_utf8(bytes).map_err(|_| ArtifactPolicyError::InvalidUtf8 {
        filename: filename.to_string(),
    })
}

/// Valor JSON desserializado de forma estrita, rejeitando chaves duplicadas em qualquer nível.
#[derive(Debug)]
struct StrictJsonValue(serde_json::Value);

impl StrictJsonValue {
    fn is_object(&self) -> bool {
        self.0.is_object()
    }

    fn is_array(&self) -> bool {
        self.0.is_array()
    }
}

struct StrictJsonVisitor;

impl<'de> serde::de::DeserializeSeed<'de> for StrictJsonVisitor {
    type Value = StrictJsonValue;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::de::Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de> serde::de::Visitor<'de> for StrictJsonVisitor {
    type Value = StrictJsonValue;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("um valor JSON válido sem chaves duplicadas")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
        Ok(StrictJsonValue(serde_json::Value::Bool(v)))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
        Ok(StrictJsonValue(serde_json::Value::Number(v.into())))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
        Ok(StrictJsonValue(serde_json::Value::Number(v.into())))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        serde_json::Number::from_f64(v)
            .map(|n| StrictJsonValue(serde_json::Value::Number(n)))
            .ok_or_else(|| serde::de::Error::custom("número JSON não finito"))
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        Ok(StrictJsonValue(serde_json::Value::String(v.to_owned())))
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
        Ok(StrictJsonValue(serde_json::Value::String(v)))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(StrictJsonValue(serde_json::Value::Null))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(StrictJsonValue(serde_json::Value::Null))
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: serde::de::SeqAccess<'de>,
    {
        let mut values = Vec::new();
        while let Some(elem) = seq.next_element_seed(StrictJsonVisitor)? {
            values.push(elem.0);
        }
        Ok(StrictJsonValue(serde_json::Value::Array(values)))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: serde::de::MapAccess<'de>,
    {
        let mut entries = serde_json::Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if entries.contains_key(&key) {
                return Err(serde::de::Error::custom("duplicate key"));
            }
            let value = map.next_value_seed(StrictJsonVisitor)?;
            entries.insert(key, value.0);
        }
        Ok(StrictJsonValue(serde_json::Value::Object(entries)))
    }
}

impl<'de> serde::Deserialize<'de> for StrictJsonValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::de::Deserializer<'de>,
    {
        serde::de::DeserializeSeed::deserialize(StrictJsonVisitor, deserializer)
    }
}

fn parse_strict_json(input: &str) -> Result<StrictJsonValue, serde_json::Error> {
    serde_json::from_str::<StrictJsonValue>(input)
}

fn validate_portable_format(
    kind: PortableArtifactKind,
    filename: &str,
    bytes: &[u8],
) -> Result<String, ArtifactPolicyError> {
    match kind {
        PortableArtifactKind::Rvqs => {
            let hdr = validate_rvqs(filename, bytes)?;
            Ok(format!(
                "RVQS v{} válido ({} bytes de payload, SHA-256 verificado)",
                hdr.version, hdr.payload_len
            ))
        }
        PortableArtifactKind::Rvf => {
            let summary = validate_rvf(filename, bytes)?;
            Ok(format!(
                "RVF válido (manifesto={}, recibos={}, wasm={})",
                summary.manifest_entry,
                summary.receipt_entries.len(),
                summary.wasm_entries.len()
            ))
        }
        PortableArtifactKind::JinjaTemplate => {
            let text = require_utf8(filename, bytes)?;
            validate_jinja_anti_ssti(filename, text)?;
            Ok("Template Jinja/J2 aprovado na inspeção anti-SSTI".to_string())
        }
        PortableArtifactKind::OntologyGraph => {
            let text = require_utf8(filename, bytes)?;
            let trimmed = text.trim();
            if trimmed.is_empty() {
                return Err(ArtifactPolicyError::EmptyPayload {
                    filename: filename.to_string(),
                });
            }
            if trimmed.starts_with('{') || trimmed.starts_with('[') {
                parse_strict_json(trimmed).map_err(|e| {
                    ArtifactPolicyError::InvalidStructuredFormat {
                        filename: filename.to_string(),
                        format: "og".to_string(),
                        detail: format!("JSON inválido: {e}"),
                    }
                })?;
                return Ok("Grafo ontológico (.og) reconhecido e validado".to_string());
            }
            let valid_json = parse_strict_json(trimmed).is_ok();
            let valid_graph_text = trimmed.contains("->")
                || trimmed.contains("--")
                || trimmed.contains("node")
                || trimmed.contains("edge")
                || trimmed.contains('=');
            if !valid_json && !valid_graph_text {
                return Err(ArtifactPolicyError::InvalidStructuredFormat {
                    filename: filename.to_string(),
                    format: "og".to_string(),
                    detail:
                        "esperado grafo ontológico JSON ou declaração estruturada de nós/arestas"
                            .to_string(),
                });
            }
            Ok("Grafo ontológico (.og) reconhecido e validado".to_string())
        }
        PortableArtifactKind::GraphMl => {
            let text = require_utf8(filename, bytes)?;
            let lower = text.to_ascii_lowercase();
            if !lower.contains("<graphml") || !lower.contains("<graph") {
                return Err(ArtifactPolicyError::InvalidStructuredFormat {
                    filename: filename.to_string(),
                    format: "graphml".to_string(),
                    detail: "tags XML obrigatórias <graphml> e <graph> ausentes".to_string(),
                });
            }
            Ok("Documento GraphML (.graphml) validado".to_string())
        }
        PortableArtifactKind::GraphvizDot => {
            let text = require_utf8(filename, bytes)?;
            let lower = text.to_ascii_lowercase();
            let has_header = lower.contains("digraph") || lower.contains("graph");
            if !has_header || !text.contains('{') || !text.contains('}') {
                return Err(ArtifactPolicyError::InvalidStructuredFormat {
                    filename: filename.to_string(),
                    format: "dot".to_string(),
                    detail: "esperada declaração Graphviz `graph`/`digraph` com bloco `{ ... }`"
                        .to_string(),
                });
            }
            Ok("Grafo Graphviz (.dot) validado".to_string())
        }
        PortableArtifactKind::GaiPackage => {
            if bytes.len() >= 8 && &bytes[0..4] == b"GAI\x00" {
                return Ok("Pacote binário GAI (.gai) validado".to_string());
            }
            let text = require_utf8(filename, bytes)?;
            let trimmed = text.trim();
            if trimmed.starts_with('{') || trimmed.starts_with('[') {
                let parsed = parse_strict_json(trimmed).map_err(|e| {
                    ArtifactPolicyError::InvalidStructuredFormat {
                        filename: filename.to_string(),
                        format: "gai".to_string(),
                        detail: format!("JSON inválido: {e}"),
                    }
                })?;
                if !parsed.is_object() {
                    return Err(ArtifactPolicyError::InvalidStructuredFormat {
                        filename: filename.to_string(),
                        format: "gai".to_string(),
                        detail: "raiz JSON de pacote .gai deve ser um objeto".to_string(),
                    });
                }
                return Ok("Pacote governado GAI (.gai) validado".to_string());
            }
            let valid_kv = trimmed.contains('=');
            if !valid_kv {
                return Err(ArtifactPolicyError::InvalidStructuredFormat {
                    filename: filename.to_string(),
                    format: "gai".to_string(),
                    detail: "esperado cabeçalho GAI\\0, objeto JSON ou manifesto chave=valor"
                        .to_string(),
                });
            }
            Ok("Pacote governado GAI (.gai) validado".to_string())
        }
        PortableArtifactKind::ZkAgent => {
            if bytes.len() >= 8 && &bytes[0..4] == b"ZKAG" {
                return Ok("Pacote binário ZK-Agent (.zkagent) validado".to_string());
            }
            let text = require_utf8(filename, bytes)?;
            let valid_json = parse_strict_json(text.trim()).is_ok_and(|v| v.is_object());
            if !valid_json {
                return Err(ArtifactPolicyError::InvalidStructuredFormat {
                    filename: filename.to_string(),
                    format: "zkagent".to_string(),
                    detail: "esperado cabeçalho binário ZKAG ou objeto JSON estruturado"
                        .to_string(),
                });
            }
            Ok("Artefato ZK-Agent (.zkagent) validado".to_string())
        }
        PortableArtifactKind::PromptTemplate => {
            let text = require_utf8(filename, bytes)?;
            if text.trim().is_empty() {
                return Err(ArtifactPolicyError::EmptyPayload {
                    filename: filename.to_string(),
                });
            }
            if text.contains("{{") || text.contains("{%") {
                validate_jinja_anti_ssti(filename, text)?;
            }
            Ok("Template de prompt (.prompt) validado".to_string())
        }
        PortableArtifactKind::MdcRule => {
            let text = require_utf8(filename, bytes)?;
            if text.trim().is_empty() {
                return Err(ArtifactPolicyError::EmptyPayload {
                    filename: filename.to_string(),
                });
            }
            Ok("Regra de contexto Markdown (.mdc) validada".to_string())
        }
        PortableArtifactKind::MtokTokenizer => {
            if bytes.len() >= 8 && &bytes[0..4] == b"MTOK" {
                return Ok("Tokenizer binário (.mtok) validado".to_string());
            }
            let text = require_utf8(filename, bytes)?;
            let valid_json =
                parse_strict_json(text.trim()).is_ok_and(|v| v.is_object() || v.is_array());
            if !valid_json {
                return Err(ArtifactPolicyError::InvalidStructuredFormat {
                    filename: filename.to_string(),
                    format: "mtok".to_string(),
                    detail: "esperado cabeçalho binário MTOK ou JSON estruturado".to_string(),
                });
            }
            Ok("Tokenizer estruturado (.mtok) validado".to_string())
        }
        PortableArtifactKind::BpeMerges => {
            let text = require_utf8(filename, bytes)?;
            let has_pair = text.lines().any(|line| {
                let t = line.trim();
                !t.is_empty() && !t.starts_with('#') && t.split_whitespace().count() >= 2
            });
            if !has_pair {
                return Err(ArtifactPolicyError::InvalidStructuredFormat {
                    filename: filename.to_string(),
                    format: "merges.txt".to_string(),
                    detail: "nenhum par de fusão BPE válido encontrado".to_string(),
                });
            }
            Ok("Tabela BPE (merges.txt) validada".to_string())
        }
        PortableArtifactKind::VocabJson => {
            let text = require_utf8(filename, bytes)?;
            let parsed = parse_strict_json(text.trim()).map_err(|e| {
                ArtifactPolicyError::InvalidStructuredFormat {
                    filename: filename.to_string(),
                    format: "vocab.json".to_string(),
                    detail: format!("JSON inválido: {e}"),
                }
            })?;
            if !parsed.is_object() {
                return Err(ArtifactPolicyError::InvalidStructuredFormat {
                    filename: filename.to_string(),
                    format: "vocab.json".to_string(),
                    detail: "raiz de vocab.json deve ser um objeto JSON".to_string(),
                });
            }
            Ok("Vocabulário de tokenizer (vocab.json) validado".to_string())
        }
        PortableArtifactKind::TfLite => {
            if bytes.len() < 8 {
                return Err(ArtifactPolicyError::TruncatedHeader {
                    filename: filename.to_string(),
                    expected: 8,
                    actual: bytes.len(),
                });
            }
            if &bytes[4..8] != b"TFL3" && &bytes[4..8] != b"TFL2" {
                return Err(ArtifactPolicyError::InvalidMagic {
                    filename: filename.to_string(),
                    format: "tflite".to_string(),
                });
            }
            Ok("Modelo FlatBuffer TFLite (.tflite) validado".to_string())
        }
        PortableArtifactKind::Keras => {
            if bytes.len() >= 8 && &bytes[0..8] == b"\x89HDF\r\n\x1a\n" {
                return Ok("Modelo Keras HDF5 (.keras) validado".to_string());
            }
            let entries = parse_zip_entries(bytes).map_err(|detail| {
                ArtifactPolicyError::InvalidContainerStructure {
                    filename: filename.to_string(),
                    detail,
                }
            })?;
            for entry in &entries {
                if has_unsafe_zip_path(&entry.name) {
                    return Err(ArtifactPolicyError::InvalidContainerStructure {
                        filename: filename.to_string(),
                        detail: format!("caminho inseguro no arquivo .keras: '{}'", entry.name),
                    });
                }
            }
            Ok(format!(
                "Arquivo Keras v3 ZIP (.keras) validado ({} entradas, sem Pickle)",
                entries.len()
            ))
        }
        PortableArtifactKind::CoreMlModel => {
            if bytes.len() < 2 {
                return Err(ArtifactPolicyError::TruncatedHeader {
                    filename: filename.to_string(),
                    expected: 2,
                    actual: bytes.len(),
                });
            }
            // Protobuf CoreML `Model`: field 1 (`specificationVersion`, tag 0x08),
            // field 2 (`description`, tag 0x12) ou field 3 (`metadata`, tag 0x1a).
            if !matches!(bytes[0], 0x08 | 0x12 | 0x1a) {
                return Err(ArtifactPolicyError::InvalidMagic {
                    filename: filename.to_string(),
                    format: "mlmodel".to_string(),
                });
            }
            Ok("Modelo CoreML Protobuf (.mlmodel) validado".to_string())
        }
    }
}

/// Executa inspeção fail-closed de artefatos portáteis AGI e bloqueio `.pkl`/`.pickle`.
pub fn inspect_artifact_bytes(
    filename: &str,
    bytes: &[u8],
) -> Result<ArtifactInspectionReport, ArtifactPolicyError> {
    if bytes.is_empty() {
        return Err(ArtifactPolicyError::EmptyPayload {
            filename: filename.to_string(),
        });
    }
    assert_not_pickle(filename, bytes)?;

    let portable_kind = PortableArtifactKind::from_filename(filename);
    let summary = match portable_kind {
        Some(kind) => validate_portable_format(kind, filename, bytes)?,
        None => "Artefato aprovado na política fail-closed anti-Pickle".to_string(),
    };

    let sha256_hex = hex::encode(Sha256::digest(bytes));
    Ok(ArtifactInspectionReport {
        filename: filename.to_string(),
        portable_kind,
        size_bytes: bytes.len(),
        sha256_hex,
        summary,
    })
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
        assert!(matches!(
            validate_extension("weights.pkl"),
            Err(FormatError::Forbidden(_))
        ));
        assert!(matches!(
            validate_extension("checkpoint.pickle"),
            Err(FormatError::Forbidden(_))
        ));
        assert!(matches!(
            validate_extension("model.PICKLE"),
            Err(FormatError::Forbidden(_))
        ));
    }

    #[test]
    fn test_portable_agi_formats_explicit_policy() {
        let expected: &[(&str, ArkheFormatCategory)] = &[
            ("index.rvf", ArkheFormatCategory::ManifestsAndModels),
            ("shard.rvqs", ArkheFormatCategory::ManifestsAndModels),
            ("knowledge.og", ArkheFormatCategory::ManifestsAndModels),
            ("graph.graphml", ArkheFormatCategory::ManifestsAndModels),
            ("dag.dot", ArkheFormatCategory::ManifestsAndModels),
            ("agent.gai", ArkheFormatCategory::ManifestsAndModels),
            ("proof.zkagent", ArkheFormatCategory::VerificationAndFrauds),
            ("chat.jinja", ArkheFormatCategory::InferenceAndExecution),
            ("template.j2", ArkheFormatCategory::InferenceAndExecution),
            ("system.prompt", ArkheFormatCategory::InferenceAndExecution),
            ("rules.mdc", ArkheFormatCategory::InferenceAndExecution),
            ("vocab.mtok", ArkheFormatCategory::ManifestsAndModels),
            ("edge.tflite", ArkheFormatCategory::InferenceAndExecution),
            ("vision.keras", ArkheFormatCategory::InferenceAndExecution),
            ("apple.mlmodel", ArkheFormatCategory::InferenceAndExecution),
        ];

        for (filename, category) in expected {
            assert_eq!(
                validate_extension(filename),
                Ok(FormatStatus::Optional(category.clone())),
                "política explícita esperada para {filename}"
            );
        }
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

    fn build_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central_dir = Vec::new();

        for (name, data) in entries {
            let local_offset = out.len() as u32;
            let name_bytes = name.as_bytes();
            let size = data.len() as u32;

            // Local file header (PK\x03\x04)
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&20u16.to_le_bytes()); // version needed
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&0u16.to_le_bytes()); // method = stored
            out.extend_from_slice(&0u16.to_le_bytes()); // mod time
            out.extend_from_slice(&0u16.to_le_bytes()); // mod date
            out.extend_from_slice(&0u32.to_le_bytes()); // crc32 (placeholder)
            out.extend_from_slice(&size.to_le_bytes()); // compressed size
            out.extend_from_slice(&size.to_le_bytes()); // uncompressed size
            out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // extra len
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(data);

            // Central directory header (PK\x01\x02)
            central_dir.extend_from_slice(b"PK\x01\x02");
            central_dir.extend_from_slice(&20u16.to_le_bytes());
            central_dir.extend_from_slice(&20u16.to_le_bytes());
            central_dir.extend_from_slice(&0u16.to_le_bytes());
            central_dir.extend_from_slice(&0u16.to_le_bytes());
            central_dir.extend_from_slice(&0u16.to_le_bytes());
            central_dir.extend_from_slice(&0u16.to_le_bytes());
            central_dir.extend_from_slice(&0u32.to_le_bytes());
            central_dir.extend_from_slice(&size.to_le_bytes());
            central_dir.extend_from_slice(&size.to_le_bytes());
            central_dir.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            central_dir.extend_from_slice(&0u16.to_le_bytes());
            central_dir.extend_from_slice(&0u16.to_le_bytes());
            central_dir.extend_from_slice(&0u16.to_le_bytes());
            central_dir.extend_from_slice(&0u16.to_le_bytes());
            central_dir.extend_from_slice(&0u32.to_le_bytes());
            central_dir.extend_from_slice(&local_offset.to_le_bytes());
            central_dir.extend_from_slice(name_bytes);
        }

        let cd_offset = out.len() as u32;
        let cd_size = central_dir.len() as u32;
        out.extend_from_slice(&central_dir);

        // End of central directory (PK\x05\x06)
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn rejects_pickle_extensions_and_protocols_0_through_5() {
        for bad_name in [
            "model.pkl",
            "weights.pickle",
            "MODEL.PKL",
            "archive/weights.pickle.gz",
            "checkpoint.pkl.zst",
        ] {
            assert!(matches!(
                validate_extension(bad_name),
                Err(FormatError::Forbidden(_))
            ));
            assert!(matches!(
                inspect_artifact_bytes(bad_name, b"innocuous-payload"),
                Err(ArtifactPolicyError::ForbiddenPickleExtension { .. })
            ));
        }

        // Pickle disfarçado com extensão `.safetensors` (protocolos 0 a 5)
        let disguised_payloads: &[(&[u8], PickleDetectionKind)] = &[
            (b"cos\nsystem\n(S'id'\ntR.", PickleDetectionKind::Protocol0),
            (b"(dp0\nS'k'\np1\nI1\ns.", PickleDetectionKind::Protocol0),
            (b"]q\x00(K\x01K\x02e.", PickleDetectionKind::Protocol1),
            (b"\x80\x02}q\x00.", PickleDetectionKind::Protocol2),
            (b"\x80\x03}q\x00.", PickleDetectionKind::Protocol3),
            (
                b"\x80\x04\x95\x05\x00\x00\x00\x00\x00\x00\x00}\x94.",
                PickleDetectionKind::Protocol4,
            ),
            (
                b"\x80\x05\x95\x05\x00\x00\x00\x00\x00\x00\x00}\x94.",
                PickleDetectionKind::Protocol5,
            ),
        ];

        for (payload, expected_kind) in disguised_payloads {
            assert_eq!(detect_pickle_magic(payload), Some(*expected_kind));
            assert!(matches!(
                inspect_artifact_bytes("disguised.safetensors", payload),
                Err(ArtifactPolicyError::ForbiddenPickleMagic { .. })
            ));
        }

        // ZIP contendo `archive/data.pkl` (estilo checkpoint PyTorch)
        let zip_with_pkl = build_stored_zip(&[("archive/data.pkl", b"\x80\x02}q\x00.")]);
        assert_eq!(
            detect_pickle_magic(&zip_with_pkl),
            Some(PickleDetectionKind::ZipEmbeddedPickle)
        );
        assert!(matches!(
            inspect_artifact_bytes("checkpoint.bin", &zip_with_pkl),
            Err(ArtifactPolicyError::ForbiddenEmbeddedPickle { .. })
        ));
    }

    #[test]
    fn validates_rvqs_64b_header_and_sha256_fail_closed() {
        let valid = RvqsHeader::encode(1, [0x11; 16], b"quantized-weights-payload");
        let report = inspect_artifact_bytes("model.rvqs", &valid).expect("RVQS válido deve passar");
        assert_eq!(report.portable_kind, Some(PortableArtifactKind::Rvqs));

        // Cabeçalho truncado (< 64B)
        assert!(matches!(
            inspect_artifact_bytes("short.rvqs", &valid[..32]),
            Err(ArtifactPolicyError::TruncatedHeader { .. })
        ));

        // Magic inválido
        let mut bad_magic = valid.clone();
        bad_magic[0..4].copy_from_slice(b"NOPE");
        assert!(matches!(
            inspect_artifact_bytes("bad_magic.rvqs", &bad_magic),
            Err(ArtifactPolicyError::InvalidMagic { .. })
        ));

        // SHA-256 adulterado
        let mut tampered = valid.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xff;
        assert!(matches!(
            inspect_artifact_bytes("tampered.rvqs", &tampered),
            Err(ArtifactPolicyError::ChecksumMismatch { .. })
        ));

        // Payload Pickle encapsulado em RVQS válido deve ser bloqueado
        let pickle_rvqs = RvqsHeader::encode(
            1,
            [0; 16],
            b"\x80\x04\x95\x02\x00\x00\x00\x00\x00\x00\x00}.",
        );
        assert!(matches!(
            inspect_artifact_bytes("trojan.rvqs", &pickle_rvqs),
            Err(ArtifactPolicyError::ForbiddenPickleMagic { .. })
        ));
    }

    #[test]
    fn validates_rvf_container_integrity_fail_closed() {
        let valid_rvf = build_stored_zip(&[
            ("manifest.cbor", b"\xa1\x61v\x01"),
            ("receipts/01.cbor", b"\xa1\x62id\x64AFIR"),
            ("wasm/verify.wasm", WASM_MAGIC_V1),
        ]);
        let report =
            inspect_artifact_bytes("bundle.rvf", &valid_rvf).expect("RVF válido deve passar");
        assert_eq!(report.portable_kind, Some(PortableArtifactKind::Rvf));

        // Sem manifesto F1
        let no_manifest = build_stored_zip(&[
            ("receipts/01.cbor", b"\xa1\x62id\x64AFIR"),
            ("wasm/verify.wasm", WASM_MAGIC_V1),
        ]);
        assert!(matches!(
            inspect_artifact_bytes("no_manifest.rvf", &no_manifest),
            Err(ArtifactPolicyError::MissingContainerEntry { .. })
        ));

        // Sem recibo AFiR/MMR
        let no_receipt = build_stored_zip(&[
            ("manifest.cbor", b"\xa1\x61v\x01"),
            ("wasm/verify.wasm", WASM_MAGIC_V1),
        ]);
        assert!(matches!(
            inspect_artifact_bytes("no_receipt.rvf", &no_receipt),
            Err(ArtifactPolicyError::MissingContainerEntry { .. })
        ));

        // Sem módulo .wasm
        let no_wasm = build_stored_zip(&[
            ("manifest.cbor", b"\xa1\x61v\x01"),
            ("receipts/01.cbor", b"\xa1\x62id\x64AFIR"),
        ]);
        assert!(matches!(
            inspect_artifact_bytes("no_wasm.rvf", &no_wasm),
            Err(ArtifactPolicyError::MissingContainerEntry { .. })
        ));

        // .wasm com magic inválido
        let bad_wasm = build_stored_zip(&[
            ("manifest.cbor", b"\xa1\x61v\x01"),
            ("receipts/01.cbor", b"\xa1\x62id\x64AFIR"),
            ("wasm/verify.wasm", b"NOT_WASM_BYTES"),
        ]);
        assert!(matches!(
            inspect_artifact_bytes("bad_wasm.rvf", &bad_wasm),
            Err(ArtifactPolicyError::InvalidMagic { .. })
        ));

        // Path traversal no container
        let traversal = build_stored_zip(&[
            ("../manifest.cbor", b"\xa1\x61v\x01"),
            ("receipts/01.cbor", b"\xa1\x62id\x64AFIR"),
            ("wasm/verify.wasm", WASM_MAGIC_V1),
        ]);
        assert!(matches!(
            inspect_artifact_bytes("traversal.rvf", &traversal),
            Err(ArtifactPolicyError::InvalidContainerStructure { .. })
        ));
    }

    #[test]
    fn blocks_jinja_and_j2_ssti_vectors_fail_closed() {
        assert!(inspect_artifact_bytes(
            "chat.jinja",
            b"Sistema: {{ system_prompt }}\nUsu\xc3\xa1rio: {{ user_msg }}"
        )
        .is_ok());

        for evil in [
            "{{ ''.__class__.__mro__[1].__subclasses__() }}",
            "{{ cycler.__init__.__globals__.os.popen('id').read() }}",
            "{{ request | attr ( '__class__' ) }}",
            "{% include '../../../etc/passwd' %}",
        ] {
            assert!(matches!(
                inspect_artifact_bytes("evil.j2", evil.as_bytes()),
                Err(ArtifactPolicyError::SstiPatternDetected { .. })
            ));
        }
    }

    #[test]
    fn recognizes_and_validates_all_portable_agi_formats_fail_closed() {
        let valid_keras_zip = build_stored_zip(&[("config.json", b"{\"class_name\":\"Model\"}")]);
        let valid_cases: &[(&str, &[u8], PortableArtifactKind)] = &[
            (
                "ontology.og",
                b"node_a -> node_b",
                PortableArtifactKind::OntologyGraph,
            ),
            (
                "world.graphml",
                b"<graphml><graph id=\"G\" edgedefault=\"directed\"/></graphml>",
                PortableArtifactKind::GraphMl,
            ),
            (
                "flow.dot",
                b"digraph G { a -> b; }",
                PortableArtifactKind::GraphvizDot,
            ),
            (
                "agent.gai",
                b"{\"name\":\"arkhe-agent\"}",
                PortableArtifactKind::GaiPackage,
            ),
            (
                "proof.zkagent",
                b"{\"circuit\":\"bn254\"}",
                PortableArtifactKind::ZkAgent,
            ),
            (
                "system.prompt",
                b"Responda em pt-BR com rigor.",
                PortableArtifactKind::PromptTemplate,
            ),
            (
                "rules.mdc",
                b"---\ndescription: regra\n---\nSempre fail-closed.",
                PortableArtifactKind::MdcRule,
            ),
            (
                "model.mtok",
                b"MTOK\x01\x00\x00\x00",
                PortableArtifactKind::MtokTokenizer,
            ),
            (
                "merges.txt",
                b"#version: 0.2\na b\nc d\n",
                PortableArtifactKind::BpeMerges,
            ),
            (
                "vocab.json",
                b"{\"<bos>\": 1, \"arkhe\": 2}",
                PortableArtifactKind::VocabJson,
            ),
            (
                "edge.tflite",
                b"\x1c\x00\x00\x00TFL3\x00\x00",
                PortableArtifactKind::TfLite,
            ),
            ("net.keras", &valid_keras_zip, PortableArtifactKind::Keras),
            (
                "vision.mlmodel",
                b"\x08\x05\x12\x02hi",
                PortableArtifactKind::CoreMlModel,
            ),
        ];

        for (name, bytes, expected_kind) in valid_cases {
            assert!(
                validate_extension(name).is_ok(),
                "extensão {name} deveria ser reconhecida"
            );
            let report = inspect_artifact_bytes(name, bytes)
                .unwrap_or_else(|e| panic!("formato válido {name} falhou: {e}"));
            assert_eq!(report.portable_kind, Some(*expected_kind));
        }

        // Casos negativos para formatos estruturados
        assert!(inspect_artifact_bytes("bad.graphml", b"<xml>sem graph</xml>").is_err());
        assert!(inspect_artifact_bytes("bad.dot", b"texto sem grafo").is_err());
        assert!(inspect_artifact_bytes("bad.tflite", b"\x00\x00\x00\x00NOPE").is_err());
        assert!(inspect_artifact_bytes("vocab.json", b"[1, 2, 3]").is_err());
        assert!(inspect_artifact_bytes("merges.txt", b"# somente comentario\n").is_err());
        assert!(inspect_artifact_bytes("bad.mlmodel", b"\xff\xff").is_err());
    }

    #[test]
    fn rejects_duplicate_json_keys_and_blocks_json_textual_fallback() {
        // Chaves duplicadas no nível raiz e aninhadas (incluindo arrays e escape Unicode)
        let duplicate_cases: &[(&str, &[u8])] = &[
            ("ontology.og", br#"{"node": "a -> b", "node": "c -> d"}"#),
            ("ontology.og", br#"[{"edge": "x=y", "edge": "z=w"}]"#),
            ("agent.gai", br#"{"name": "k=v", "name": "evil=1"}"#),
            (
                "agent.gai",
                br#"{"meta": {"role": "user", "role": "admin"}}"#,
            ),
            (
                "proof.zkagent",
                br#"{"circuit": "bn254", "circuit": "fake"}"#,
            ),
            ("proof.zkagent", br#"{"inputs": [{"a": 1, "\u0061": 2}]}"#),
            ("model.mtok", br#"{"vocab": 1, "vocab": 2}"#),
            ("model.mtok", br#"[{"id": 1, "id": 2}]"#),
            ("vocab.json", br#"{"arkhe": 1, "arkhe": 2}"#),
            ("vocab.json", br#"{"nested": {"tok": 1, "tok": 2}}"#),
        ];

        for (filename, payload) in duplicate_cases {
            let err = inspect_artifact_bytes(filename, payload).expect_err(&format!(
                "esperava rejeição de chave duplicada para {filename}"
            ));
            assert!(
                matches!(err, ArtifactPolicyError::InvalidStructuredFormat { .. }),
                "esperava InvalidStructuredFormat para {filename}, obtido {err:?}"
            );
        }

        // Erro explícito de chave duplicada no parser estrito
        let err =
            parse_strict_json(r#"{"k": 1, "k": 2}"#).expect_err("chave duplicada deve falhar");
        assert!(
            err.to_string().contains("duplicate key"),
            "mensagem de erro deve conter 'duplicate key', obtido: {err}"
        );

        // Payloads iniciados por '{' ou '[' em .og e .gai não podem fazer fallback textual
        assert!(matches!(
            inspect_artifact_bytes("broken.og", b"{ node -> edge "),
            Err(ArtifactPolicyError::InvalidStructuredFormat { .. })
        ));
        assert!(matches!(
            inspect_artifact_bytes("broken_arr.og", b"[ node = 1 "),
            Err(ArtifactPolicyError::InvalidStructuredFormat { .. })
        ));
        assert!(matches!(
            inspect_artifact_bytes("broken.gai", b"{ key = value "),
            Err(ArtifactPolicyError::InvalidStructuredFormat { .. })
        ));
        assert!(matches!(
            inspect_artifact_bytes("array.gai", br#"["key=value"]"#),
            Err(ArtifactPolicyError::InvalidStructuredFormat { .. })
        ));

        // Payloads legítimos (JSON sem duplicatas e texto estruturado sem '{'/'[') seguem aceitos
        assert!(inspect_artifact_bytes("valid.og", br#"{"nodes": [{"id": 1}]}"#).is_ok());
        assert!(inspect_artifact_bytes("valid_text.og", b"node_a -> node_b").is_ok());
        assert!(inspect_artifact_bytes("valid_kv.gai", b"name=arkhe\nversion=1\n").is_ok());
        assert!(inspect_artifact_bytes("valid.mtok", br#"[{"id": 1}, {"id": 2}]"#).is_ok());
    }
}
