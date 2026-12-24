use std::fmt;
use std::path::Path;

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

pub mod hdf5;
pub mod mlpackage;
pub mod portable;
pub mod pytorch_lightning;
pub mod tfgraph;
pub mod tokenizers;
