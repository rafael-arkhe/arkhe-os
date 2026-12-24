use super::{is_pickle_extension, reject_pickle_magic, Header, VerifyError};
use std::fs::File;
use std::io::Read;
use std::path::Path;

const HEADER_PEEK_BYTES: usize = 64;

pub fn parse<P: AsRef<Path>>(path: P) -> Result<Header, VerifyError> {
    let path_ref = path.as_ref();
    if is_pickle_extension(path_ref) {
        return Err(VerifyError::ForbiddenPickle);
    }

    let mut file = File::open(path_ref).map_err(|e| VerifyError::IoError(e.to_string()))?;
    let mut buf = [0u8; HEADER_PEEK_BYTES];
    let n = file
        .read(&mut buf)
        .map_err(|e| VerifyError::IoError(e.to_string()))?;

    // Rejeita fail-closed payloads Python pickle (protocolos 0 a 5), mesmo disfarçados.
    reject_pickle_magic(&buf[..n])?;

    if n < 4 {
        return Err(VerifyError::OutOfBounds);
    }

    let magic = &buf[..4];

    // Aceita somente cabeçalho de arquivo ZIP de checkpoint (sem fallback para pickle).
    if magic != b"PK\x03\x04" {
        return Err(VerifyError::InvalidMagic);
    }

    Ok(Header {
        format_name: "PyTorch_Lightning_Checkpoint".to_string(),
        magic: magic.to_vec(),
        metadata_bytes: 4,
    })
}
