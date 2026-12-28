use std::fmt;
use std::path::Path;

/// Limite máximo de bytes lidos para inspeção de cabeçalhos de artefatos (64 KiB).
pub const MAX_HEADER_INSPECT_BYTES: usize = 64 * 1024;

/// Limite máximo de bytes lidos para validação estrutural completa de artefatos portáteis (16 MiB).
pub const MAX_PORTABLE_ARTIFACT_BYTES: usize = 16 * 1024 * 1024;

/// Lê um arquivo de disco respeitando o teto `max_bytes` em modo fail-closed.
///
/// Quando `reject_truncated` é `true`, arquivos cujo tamanho exceda `max_bytes`
/// são rejeitados com [`VerifyError::OutOfBounds`] sem alocar o arquivo inteiro.
#[allow(dead_code)]
pub(crate) fn read_bounded(
    _path: &Path,
    _max_bytes: usize,
    _reject_truncated: bool,
) -> Result<Vec<u8>, VerifyError> {
    unimplemented!("contrato read_bounded pendente de implementação no commit seguinte")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub format_name: String,
    pub magic: Vec<u8>,
    pub metadata_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
    InvalidMagic,
    OutOfBounds,
    FileNotFound,
    UnsupportedFormat,
    ForbiddenPickle,
    ChecksumMismatch,
    ForbiddenFormat(String),
    InvalidPortableArtifact(String),
    IoError(String),
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VerifyError::InvalidMagic => write!(f, "assinatura mágica de cabeçalho inválida"),
            VerifyError::OutOfBounds => {
                write!(f, "cabeçalho truncado ou deslocamento fora dos limites")
            }
            VerifyError::FileNotFound => write!(f, "arquivo de artefato não encontrado"),
            VerifyError::UnsupportedFormat => write!(f, "formato de artefato não suportado"),
            VerifyError::ForbiddenPickle => {
                write!(f, "FAIL_CLOSED: payload pickle proibido detectado")
            }
            VerifyError::ChecksumMismatch => {
                write!(
                    f,
                    "divergência de checksum SHA-256 no cabeçalho do artefato"
                )
            }
            VerifyError::ForbiddenFormat(msg) => {
                write!(f, "FAIL_CLOSED: formato proibido: {msg}")
            }
            VerifyError::InvalidPortableArtifact(msg) => {
                write!(f, "FAIL_CLOSED: artefato portátil inválido: {msg}")
            }
            VerifyError::IoError(msg) => write!(f, "erro de E/S ao ler artefato: {msg}"),
        }
    }
}

impl std::error::Error for VerifyError {}

/// Contrato canônico para parsers estruturais de cabeçalhos binários portáteis.
pub trait PortableHeaderParser {
    /// Nome canônico do formato validado pelo parser.
    fn format_name(&self) -> &'static str;

    /// Extensões de arquivo suportadas em minúsculas (com ponto inicial).
    fn extensions(&self) -> &'static [&'static str];

    /// Valida e extrai o cabeçalho estrutural dos bytes do artefato em modo fail-closed.
    fn parse_header(&self, data: &[u8]) -> Result<Header, VerifyError>;

    /// Carrega o arquivo do disco e delega a validação para [`Self::parse_header`].
    fn parse_path<P: AsRef<Path>>(&self, path: P) -> Result<Header, VerifyError> {
        let p = path.as_ref();
        if !p.exists() {
            return Err(VerifyError::FileNotFound);
        }
        let data = std::fs::read(p).map_err(|e| VerifyError::IoError(e.to_string()))?;
        self.parse_header(&data)
    }
}

/// Retorna `true` se o caminho possuir extensão explícita de arquivo Python pickle (`.pkl` ou `.pickle`).
pub fn is_pickle_extension<P: AsRef<Path>>(path: P) -> bool {
    path.as_ref()
        .file_name()
        .and_then(|name| name.to_str())
        .map(|name| {
            let lower = name.to_ascii_lowercase();
            lower.ends_with(".pkl") || lower.ends_with(".pickle")
        })
        .unwrap_or(false)
}

/// Rejeita fail-closed magic bytes e assinaturas estruturais de Python pickle (protocolos 0 a 5).
pub fn reject_pickle_magic(bytes: &[u8]) -> Result<(), VerifyError> {
    if bytes.is_empty() {
        return Ok(());
    }

    // Protocolos 2, 3, 4 e 5: opcode PROTO (0x80) seguido da versão (0x02..=0x05).
    if bytes.len() >= 2 && bytes[0] == 0x80 && (2..=5).contains(&bytes[1]) {
        return Err(VerifyError::ForbiddenPickle);
    }

    // Protocolo 0: opcode GLOBAL (`c<modulo>\n<nome>\n`) ou INST (`(i<modulo>\n<nome>\n`).
    if is_pickle_proto0_global(bytes)
        || (bytes.starts_with(b"(c") && is_pickle_proto0_global(&bytes[1..]))
        || (bytes.starts_with(b"(i") && is_pickle_dotted_pair(&bytes[2..]))
    {
        return Err(VerifyError::ForbiddenPickle);
    }

    // Protocolo 0: MARK (`(`) seguido de containers/literais ou primitivos terminados em STOP (`.`).
    if bytes.starts_with(b"(dp0")
        || bytes.starts_with(b"(lp0")
        || bytes.starts_with(b"(S'")
        || bytes.starts_with(b"(S\"")
        || bytes.starts_with(b"(V")
        || bytes.starts_with(b"(I")
        || bytes == b"N."
        || bytes.starts_with(b"I01\n.")
        || bytes.starts_with(b"I00\n.")
        || ((bytes.starts_with(b"(t") || bytes.starts_with(b"(d") || bytes.starts_with(b"(l"))
            && bytes.ends_with(b"."))
        || ((bytes.starts_with(b"S'") || bytes.starts_with(b"S\"") || bytes.starts_with(b"V"))
            && (bytes.ends_with(b"\np0\n.") || bytes.ends_with(b"\n.")))
    {
        return Err(VerifyError::ForbiddenPickle);
    }

    // Protocolo 1: EMPTY_DICT/EMPTY_LIST/EMPTY_TUPLE + BINPUT/LONG_BINPUT/STOP.
    if bytes.starts_with(b"}q")
        || bytes.starts_with(b"}r")
        || bytes == b"}."
        || bytes.starts_with(b"]q")
        || bytes.starts_with(b"]r")
        || bytes == b"]."
        || bytes.starts_with(b")q")
        || bytes.starts_with(b")r")
        || bytes == b")."
        || bytes.starts_with(b"(}q")
        || bytes.starts_with(b"(]q")
    {
        return Err(VerifyError::ForbiddenPickle);
    }

    // Protocolo 1: SHORT_BINSTRING (`U`, 0x55) seguido de tamanho (1 byte) e BINPUT/STOP.
    if bytes.len() >= 3 && bytes[0] == b'U' {
        let len = bytes[1] as usize;
        let end = 2 + len;
        if (bytes.len() == end + 1 && bytes[end] == b'.')
            || (bytes.len() >= end + 3 && bytes[end] == b'q' && bytes[end + 2] == b'.')
        {
            return Err(VerifyError::ForbiddenPickle);
        }
    }

    // Protocolo 1: BINUNICODE (`X`, 0x58) seguido de tamanho u32 LE e BINPUT/STOP.
    if bytes.len() >= 6 && bytes[0] == b'X' {
        let len = u32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]) as usize;
        if let Some(end) = 5usize.checked_add(len) {
            if (bytes.len() == end + 1 && bytes[end] == b'.')
                || (bytes.len() >= end + 3 && bytes[end] == b'q' && bytes[end + 2] == b'.')
            {
                return Err(VerifyError::ForbiddenPickle);
            }
        }
    }

    Ok(())
}

fn is_pickle_proto0_global(bytes: &[u8]) -> bool {
    bytes.starts_with(b"c") && is_pickle_dotted_pair(&bytes[1..])
}

fn is_pickle_dotted_pair(bytes: &[u8]) -> bool {
    let Some(nl1) = bytes.iter().position(|&b| b == b'\n') else {
        return false;
    };
    if nl1 == 0 || !bytes[..nl1].iter().all(|&b| is_pickle_ident_byte(b)) {
        return false;
    }
    let rest = &bytes[nl1 + 1..];
    let Some(nl2) = rest.iter().position(|&b| b == b'\n') else {
        return false;
    };
    nl2 > 0 && rest[..nl2].iter().all(|&b| is_pickle_ident_byte(b))
}

fn is_pickle_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'.'
}

pub mod hdf5;
pub mod mlpackage;
pub mod portable;
pub mod pytorch_lightning;
pub mod tfgraph;
pub mod tokenizers;
