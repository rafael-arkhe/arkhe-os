use super::{Header, VerifyError};
use arkhe_os_core::formats::assert_not_pickle;
use std::fs;
use std::path::Path;

pub fn parse<P: AsRef<Path>>(path: P) -> Result<Header, VerifyError> {
    let path_ref = path.as_ref();
    let filename = path_ref
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    let bytes = fs::read(path_ref).map_err(|e| VerifyError::IoError(e.to_string()))?;

    if bytes.len() < 4 {
        return Err(VerifyError::OutOfBounds);
    }

    // Política fail-closed: rejeita .pkl/.pickle por extensão, magic bytes (protocolos 0–5)
    // e arquivos ZIP contendo entradas .pkl/.pickle embutidas.
    assert_not_pickle(filename, &bytes)
        .map_err(|err| VerifyError::ForbiddenFormat(err.to_string()))?;

    // Apenas containers ZIP sem Pickle embutido são aceitos
    if &bytes[0..4] != b"PK\x03\x04" {
        return Err(VerifyError::InvalidMagic);
    }

    Ok(Header {
        format_name: "PyTorch_Lightning_Checkpoint".to_string(),
        magic: bytes[0..4].to_vec(),
        metadata_bytes: 4,
    })
}
