use super::portable::{inspect_zip_no_pickle, is_pickle_magic};
use super::{Header, VerifyError};
use std::fs;
use std::path::Path;

/// Valida checkpoints PyTorch Lightning em modo fail-closed.
///
/// Payloads pickle (brutos ou embutidos em arquivos ZIP como `data.pkl`) são
/// explicitamente bloqueados com [`VerifyError::ForbiddenPickle`].
pub fn parse<P: AsRef<Path>>(path: P) -> Result<Header, VerifyError> {
    let p = path.as_ref();
    if !p.exists() {
        return Err(VerifyError::FileNotFound);
    }
    let data = fs::read(p).map_err(|e| VerifyError::IoError(e.to_string()))?;
    if data.len() < 4 {
        return Err(VerifyError::OutOfBounds);
    }

    if is_pickle_magic(&data) {
        return Err(VerifyError::ForbiddenPickle);
    }

    if &data[0..4] != b"PK\x03\x04" {
        return Err(VerifyError::InvalidMagic);
    }

    let metadata_bytes = inspect_zip_no_pickle(&data)?;

    Ok(Header {
        format_name: "PyTorch_Lightning_Checkpoint".to_string(),
        magic: data[0..4].to_vec(),
        metadata_bytes,
    })
}
