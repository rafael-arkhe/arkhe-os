use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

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

/// Verifica se o nome de arquivo utiliza extensão `.pkl` ou `.pickle` proibida (case-insensitive).
#[must_use]
pub fn is_forbidden_pickle_filename(filename: &str) -> bool {
    let base = filename
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(filename)
        .trim()
        .to_ascii_lowercase();
    base.ends_with(".pkl")
        || base.ends_with(".pickle")
        || base.contains(".pkl.")
        || base.contains(".pickle.")
}

fn is_valid_py_module_ident(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'.')
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
}

fn is_valid_py_attr_ident(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
}

fn trim_trailing_ascii_newlines(bytes: &[u8]) -> &[u8] {
    let mut end = bytes.len();
    while end > 0 && (bytes[end - 1] == b'\n' || bytes[end - 1] == b'\r') {
        end -= 1;
    }
    &bytes[..end]
}

fn detect_pickle_protocol0(bytes: &[u8]) -> bool {
    let trimmed = trim_trailing_ascii_newlines(bytes);
    if trimmed.len() < 4 {
        return false;
    }

    // Opcode GLOBAL (`c<module>\n<attr>\n...`)
    if trimmed[0] == b'c' {
        if let Some(first_nl) = trimmed[1..].iter().position(|&b| b == b'\n') {
            let module = &trimmed[1..1 + first_nl];
            let rest = &trimmed[2 + first_nl..];
            if let Some(second_nl) = rest.iter().position(|&b| b == b'\n') {
                let attr = &rest[..second_nl];
                let tail = &rest[second_nl + 1..];
                if is_valid_py_module_ident(module)
                    && is_valid_py_attr_ident(attr)
                    && (trimmed.ends_with(b".")
                        || tail.windows(3).any(|w| w == b"tR.")
                        || tail.windows(2).any(|w| w == b"R.")
                        || tail.starts_with(b"p0\n"))
                {
                    return true;
                }
            }
        }
    }

    // Estruturas clássicas do protocolo 0 terminadas com STOP (`.`)
    if trimmed.ends_with(b".") {
        if trimmed.starts_with(b"(dp0\n") || trimmed.starts_with(b"(lp0\n") {
            return true;
        }
        if (trimmed.starts_with(b"(S'")
            || trimmed.starts_with(b"(S\"")
            || trimmed.starts_with(b"(V"))
            && (trimmed.ends_with(b"t.")
                || trimmed.ends_with(b"tp0\n.")
                || trimmed.ends_with(b"tR."))
        {
            return true;
        }
        if (trimmed.starts_with(b"S'") || trimmed.starts_with(b"S\"") || trimmed.starts_with(b"V"))
            && trimmed.windows(4).any(|w| w == b"\np0\n")
        {
            return true;
        }
    }

    false
}

fn detect_pickle_protocol1(bytes: &[u8]) -> bool {
    let trimmed = trim_trailing_ascii_newlines(bytes);
    if trimmed.len() < 3 || !trimmed.ends_with(b".") {
        return false;
    }

    // Prefixos binários típicos do protocolo 1 (EMPTY_LIST/EMPTY_DICT/EMPTY_TUPLE + BINPUT/MARK/APPEND)
    let b0 = trimmed[0];
    let b1 = trimmed[1];
    if matches!(b0, b']' | b'}' | b')') && matches!(b1, b'q' | b'r' | b'(' | b'a' | b's') {
        return true;
    }

    // MARK seguido de opcode binário de protocolo 1 (SHORT_BINSTRING `U`, BINSTRING `T`, BININT1 `K`, etc.)
    if b0 == b'('
        && matches!(b1, b'U' | b'X' | b'K' | b'M' | b'J' | b']' | b'}' | 0x8c)
        && trimmed.len() >= 4
    {
        return true;
    }

    false
}

#[derive(Debug, Clone)]
struct ZipEntryRef<'a> {
    name: String,
    compression_method: u16,
    uncompressed_size: u64,
    data: Option<&'a [u8]>,
}

fn parse_zip_entries(bytes: &[u8]) -> Result<Vec<ZipEntryRef<'_>>, String> {
    if bytes.len() < 30 || &bytes[0..4] != b"PK\x03\x04" {
        return Err("assinatura ZIP local (PK\\x03\\x04) ausente ou truncada".to_string());
    }

    // Localiza End of Central Directory (EOCD: PK\x05\x06) nos últimos 65 KiB + 22 bytes
    let search_start = bytes.len().saturating_sub(65_557);
    let eocd_pos = (search_start..=bytes.len().saturating_sub(22))
        .rev()
        .find(|&pos| &bytes[pos..pos + 4] == b"PK\x05\x06");

    if let Some(eocd) = eocd_pos {
        let total_entries = u16::from_le_bytes([bytes[eocd + 10], bytes[eocd + 11]]) as usize;
        let cd_size = u32::from_le_bytes([
            bytes[eocd + 12],
            bytes[eocd + 13],
            bytes[eocd + 14],
            bytes[eocd + 15],
        ]) as usize;
        let cd_offset = u32::from_le_bytes([
            bytes[eocd + 16],
            bytes[eocd + 17],
            bytes[eocd + 18],
            bytes[eocd + 19],
        ]) as usize;

        if cd_offset.saturating_add(cd_size) > bytes.len() {
            return Err("diretório central ZIP fora dos limites do buffer".to_string());
        }

        let mut cursor = cd_offset;
        let cd_end = cd_offset + cd_size;
        let mut entries = Vec::with_capacity(total_entries);

        for _ in 0..total_entries {
            if cursor + 46 > cd_end || &bytes[cursor..cursor + 4] != b"PK\x01\x02" {
                return Err("entrada de diretório central ZIP truncada ou inválida".to_string());
            }
            let method = u16::from_le_bytes([bytes[cursor + 10], bytes[cursor + 11]]);
            let comp_size = u32::from_le_bytes([
                bytes[cursor + 20],
                bytes[cursor + 21],
                bytes[cursor + 22],
                bytes[cursor + 23],
            ]) as usize;
            let uncomp_size = u32::from_le_bytes([
                bytes[cursor + 24],
                bytes[cursor + 25],
                bytes[cursor + 26],
                bytes[cursor + 27],
            ]) as u64;
            let name_len = u16::from_le_bytes([bytes[cursor + 28], bytes[cursor + 29]]) as usize;
            let extra_len = u16::from_le_bytes([bytes[cursor + 30], bytes[cursor + 31]]) as usize;
            let comment_len = u16::from_le_bytes([bytes[cursor + 32], bytes[cursor + 33]]) as usize;
            let local_offset = u32::from_le_bytes([
                bytes[cursor + 42],
                bytes[cursor + 43],
                bytes[cursor + 44],
                bytes[cursor + 45],
            ]) as usize;

            let name_start = cursor + 46;
            let name_end = name_start + name_len;
            if name_end + extra_len + comment_len > cd_end {
                return Err("metadados de entrada ZIP excedem o diretório central".to_string());
            }
            let name = std::str::from_utf8(&bytes[name_start..name_end])
                .map_err(|_| "nome de entrada ZIP com UTF-8 inválido".to_string())?
                .to_string();

            let data = if local_offset + 30 <= bytes.len()
                && &bytes[local_offset..local_offset + 4] == b"PK\x03\x04"
            {
                let l_name_len =
                    u16::from_le_bytes([bytes[local_offset + 26], bytes[local_offset + 27]])
                        as usize;
                let l_extra_len =
                    u16::from_le_bytes([bytes[local_offset + 28], bytes[local_offset + 29]])
                        as usize;
                let data_start = local_offset + 30 + l_name_len + l_extra_len;
                let data_end = data_start.saturating_add(comp_size);
                if data_end <= bytes.len() {
                    Some(&bytes[data_start..data_end])
                } else {
                    return Err(format!(
                        "payload da entrada ZIP '{name}' excede o tamanho do arquivo"
                    ));
                }
            } else {
                return Err(format!(
                    "cabeçalho local ZIP inválido para entrada '{name}'"
                ));
            };

            entries.push(ZipEntryRef {
                name,
                compression_method: method,
                uncompressed_size: uncomp_size,
                data,
            });
            cursor = name_end + extra_len + comment_len;
        }

        return Ok(entries);
    }

    // Fallback seguro apenas para inspeção sequencial de cabeçalhos locais quando sem EOCD
    Err("registro End of Central Directory (PK\\x05\\x06) ausente no container ZIP".to_string())
}

fn find_zip_embedded_pickle_entry(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 30 || &bytes[0..4] != b"PK\x03\x04" {
        return None;
    }

    if let Ok(entries) = parse_zip_entries(bytes) {
        for entry in entries {
            if is_forbidden_pickle_filename(&entry.name) {
                return Some(entry.name);
            }
            if entry.compression_method == 0 {
                if let Some(payload) = entry.data {
                    if detect_raw_pickle_magic(payload).is_some() {
                        return Some(entry.name);
                    }
                }
            }
        }
        return None;
    }

    // Mesmo em ZIP parcial/truncado, varre cabeçalhos locais PK\x03\x04 para bloquear `.pkl`/`.pickle`
    let mut pos = 0usize;
    while pos + 30 <= bytes.len() {
        if &bytes[pos..pos + 4] == b"PK\x03\x04" {
            let name_len = u16::from_le_bytes([bytes[pos + 26], bytes[pos + 27]]) as usize;
            let name_start = pos + 30;
            let name_end = name_start.saturating_add(name_len);
            if name_end <= bytes.len() {
                if let Ok(name) = std::str::from_utf8(&bytes[name_start..name_end]) {
                    if is_forbidden_pickle_filename(name) {
                        return Some(name.to_string());
                    }
                }
            }
            pos = name_end.max(pos + 4);
        } else {
            pos += 1;
        }
    }
    None
}

fn detect_raw_pickle_magic(bytes: &[u8]) -> Option<PickleDetectionKind> {
    if bytes.len() >= 2 && bytes[0] == 0x80 {
        match bytes[1] {
            2 => return Some(PickleDetectionKind::Protocol2),
            3 => return Some(PickleDetectionKind::Protocol3),
            4 => return Some(PickleDetectionKind::Protocol4),
            5 => return Some(PickleDetectionKind::Protocol5),
            _ => {}
        }
    }
    if detect_pickle_protocol0(bytes) {
        return Some(PickleDetectionKind::Protocol0);
    }
    if detect_pickle_protocol1(bytes) {
        return Some(PickleDetectionKind::Protocol1);
    }
    None
}

/// Detecta magic bytes de Pickle (protocolos 0–5 ou arquivo ZIP contendo `.pkl`/`.pickle`).
#[must_use]
pub fn detect_pickle_magic(bytes: &[u8]) -> Option<PickleDetectionKind> {
    if let Some(kind) = detect_raw_pickle_magic(bytes) {
        return Some(kind);
    }
    if find_zip_embedded_pickle_entry(bytes).is_some() {
        return Some(PickleDetectionKind::ZipEmbeddedPickle);
    }
    None
}

/// Garante em modo fail-closed que o artefato não é `.pkl`/`.pickle` por extensão nem por conteúdo.
pub fn assert_not_pickle(filename: &str, bytes: &[u8]) -> Result<(), ArtifactPolicyError> {
    if is_forbidden_pickle_filename(filename) {
        return Err(ArtifactPolicyError::ForbiddenPickleExtension {
            filename: filename.to_string(),
        });
    }
    if let Some(kind) = detect_raw_pickle_magic(bytes) {
        return Err(ArtifactPolicyError::ForbiddenPickleMagic {
            filename: filename.to_string(),
            protocol: kind.label().to_string(),
        });
    }
    if let Some(entry) = find_zip_embedded_pickle_entry(bytes) {
        return Err(ArtifactPolicyError::ForbiddenEmbeddedPickle {
            filename: filename.to_string(),
            entry,
        });
    }
    Ok(())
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
            let valid_json = serde_json::from_str::<serde_json::Value>(trimmed).is_ok();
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
            let valid_json =
                serde_json::from_str::<serde_json::Value>(trimmed).is_ok_and(|v| v.is_object());
            let valid_kv = trimmed.contains('=');
            if !valid_json && !valid_kv {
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
            let valid_json =
                serde_json::from_str::<serde_json::Value>(text.trim()).is_ok_and(|v| v.is_object());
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
            let valid_json = serde_json::from_str::<serde_json::Value>(text.trim())
                .is_ok_and(|v| v.is_object() || v.is_array());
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
            let parsed = serde_json::from_str::<serde_json::Value>(text.trim()).map_err(|e| {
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

/// Tabela explícita fail-closed de extensões proibidas no protocolo Arkhe.
pub const FORBIDDEN_EXTENSIONS: &[(&str, &str)] = &[
    (
        ".bak",
        "Backups de MMR ou checkpoint quebram append-only e integridade imutável (.bak)",
    ),
    (
        ".dump",
        "Arquivos de dump com payloads podem vazar prompts/saídas (.dump)",
    ),
    (
        ".pkl",
        "Arquivos Python pickle permitem execução arbitrária de código na desserialização (.pkl)",
    ),
    (
        ".pickle",
        "Arquivos Python pickle permitem execução arbitrária de código na desserialização (.pickle)",
    ),
];

/// Política de formatos portáteis AGI registrados explicitamente no protocolo Arkhe.
pub const PORTABLE_AGI_FORMATS: &[(&str, ArkheFormatCategory)] = &[
    (".rvf", ArkheFormatCategory::ManifestsAndModels),
    (".rvqs", ArkheFormatCategory::ManifestsAndModels),
    (".og", ArkheFormatCategory::ManifestsAndModels),
    (".graphml", ArkheFormatCategory::ManifestsAndModels),
    (".dot", ArkheFormatCategory::ManifestsAndModels),
    (".gai", ArkheFormatCategory::ManifestsAndModels),
    (".zkagent", ArkheFormatCategory::VerificationAndFrauds),
    (".jinja", ArkheFormatCategory::InferenceAndExecution),
    (".j2", ArkheFormatCategory::InferenceAndExecution),
    (".prompt", ArkheFormatCategory::InferenceAndExecution),
    (".mdc", ArkheFormatCategory::InferenceAndExecution),
    (".mtok", ArkheFormatCategory::ManifestsAndModels),
    (".tflite", ArkheFormatCategory::InferenceAndExecution),
    (".keras", ArkheFormatCategory::InferenceAndExecution),
    (".mlmodel", ArkheFormatCategory::InferenceAndExecution),
];

/// Valida extensões de arquivo com semântica estrita fail-closed
pub fn validate_extension(filename: &str) -> Result<FormatStatus, FormatError> {
    let lower = filename.to_lowercase();

    // 1. Regra fail-closed: Extensões explicitamente proibidas
    if is_forbidden_pickle_filename(filename) {
        return Err(FormatError::Forbidden(
            "Arquivos Python pickle (.pkl/.pickle) permitem execução arbitrária de código na desserialização".into(),
        ));
    }
    for (ext, reason) in FORBIDDEN_EXTENSIONS {
        if lower.ends_with(ext) {
            return Err(FormatError::Forbidden((*reason).into()));
        }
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

    // 3.10 Formatos Portáteis AGI (política explícita + nomes canônicos de tokenizador)
    for (ext, category) in PORTABLE_AGI_FORMATS {
        if lower.ends_with(ext) {
            return Ok(FormatStatus::Optional(category.clone()));
        }
    }
    if PortableArtifactKind::from_filename(filename).is_some() {
        return Ok(FormatStatus::Optional(
            ArkheFormatCategory::ManifestsAndModels,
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
}
