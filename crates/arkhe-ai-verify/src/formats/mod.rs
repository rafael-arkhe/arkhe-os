use std::fmt;
use std::fs::File;
use std::io::{ErrorKind, Read};
use std::path::Path;

/// Limite máximo de bytes lidos para inspeção de cabeçalhos de artefatos (64 KiB).
pub const MAX_HEADER_INSPECT_BYTES: usize = 64 * 1024;

/// Limite máximo de bytes lidos para validação estrutural completa de artefatos portáteis (16 MiB).
pub const MAX_PORTABLE_ARTIFACT_BYTES: usize = 16 * 1024 * 1024;

/// Lê um arquivo de disco respeitando o teto `max_bytes` em modo fail-closed.
///
/// Usa `File::open` diretamente (sem checagem prévia `Path::exists()` sujeita a TOCTOU),
/// mapeando [`ErrorKind::NotFound`] para [`VerifyError::FileNotFound`].
/// Quando `reject_truncated` é `true`, arquivos cujo tamanho exceda `max_bytes`
/// são rejeitados com [`VerifyError::OutOfBounds`] sem alocar o arquivo inteiro.
pub(crate) fn read_bounded(
    path: &Path,
    max_bytes: usize,
    reject_truncated: bool,
) -> Result<Vec<u8>, VerifyError> {
    let file = File::open(path).map_err(|e| match e.kind() {
        ErrorKind::NotFound => VerifyError::FileNotFound,
        _ => VerifyError::IoError(e.to_string()),
    })?;

    let max_bytes_u64 = max_bytes as u64;
    let initial_cap = match file.metadata() {
        Ok(meta) => {
            let file_len = meta.len();
            if reject_truncated && file_len > max_bytes_u64 {
                return Err(VerifyError::OutOfBounds);
            }
            usize::try_from(file_len)
                .unwrap_or(max_bytes)
                .min(max_bytes)
        }
        Err(_) => 0,
    };

    let mut buffer = Vec::with_capacity(initial_cap);
    file.take(max_bytes_u64.saturating_add(1))
        .read_to_end(&mut buffer)
        .map_err(|e| VerifyError::IoError(e.to_string()))?;

    if buffer.len() > max_bytes {
        if reject_truncated {
            return Err(VerifyError::OutOfBounds);
        }
        buffer.truncate(max_bytes);
    }

    Ok(buffer)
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

    /// Carrega o arquivo do disco com teto de leitura limitada e delega a validação para [`Self::parse_header`].
    fn parse_path<P: AsRef<Path>>(&self, path: P) -> Result<Header, VerifyError> {
        let data = read_bounded(path.as_ref(), MAX_PORTABLE_ARTIFACT_BYTES, true)?;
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

#[cfg(test)]
mod tests {
    use super::{read_bounded, VerifyError};

    #[test]
    fn read_bounded_enforces_exact_limit_truncation_and_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("sample.bin");
        std::fs::write(&file_path, b"0123456789").unwrap();

        // Limite exato aceito em modo estrito.
        assert_eq!(read_bounded(&file_path, 10, true).unwrap(), b"0123456789");

        // Acima do limite rejeitado com OutOfBounds em modo estrito.
        assert_eq!(
            read_bounded(&file_path, 9, true),
            Err(VerifyError::OutOfBounds)
        );

        // Em modo prefixo (reject_truncated = false), trunca exatamente no teto.
        assert_eq!(read_bounded(&file_path, 4, false).unwrap(), b"0123");

        // Arquivo ausente mapeado diretamente para FileNotFound sem TOCTOU.
        let missing = dir.path().join("missing.bin");
        assert_eq!(
            read_bounded(&missing, 16, true),
            Err(VerifyError::FileNotFound)
        );
    }
}
