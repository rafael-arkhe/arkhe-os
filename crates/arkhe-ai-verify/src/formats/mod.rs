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
    ForbiddenFormat(String),
    InvalidPortableArtifact(String),
    IoError(String),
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
pub mod pytorch_lightning;
pub mod tfgraph;
pub mod tokenizers;
