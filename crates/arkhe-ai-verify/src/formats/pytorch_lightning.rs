use super::portable::{inspect_zip_no_pickle, is_pickle_magic};
use super::{
    is_pickle_extension, read_bounded, reject_pickle_magic, Header, VerifyError,
    MAX_PORTABLE_ARTIFACT_BYTES,
};
use arkhe_os_core::formats::{assert_not_pickle, is_forbidden_pickle_filename};
use std::path::Path;

/// Valida checkpoints PyTorch Lightning em modo fail-closed.
///
/// Payloads pickle (brutos ou embutidos em arquivos ZIP como `data.pkl`) são
/// explicitamente bloqueados com [`VerifyError::ForbiddenPickle`].
pub fn parse<P: AsRef<Path>>(path: P) -> Result<Header, VerifyError> {
    let path_ref = path.as_ref();
    let filename = path_ref
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();

    if is_pickle_extension(path_ref) || is_forbidden_pickle_filename(filename) {
        return Err(VerifyError::ForbiddenPickle);
    }

    let bytes = read_bounded(path_ref, MAX_PORTABLE_ARTIFACT_BYTES, true)?;

    // Política fail-closed: rejeita payloads Python pickle (protocolos 0 a 5),
    // inclusive disfarçados e arquivos ZIP contendo entradas .pkl/.pickle embutidas.
    reject_pickle_magic(&bytes)?;
    if is_pickle_magic(&bytes) || assert_not_pickle(filename, &bytes).is_err() {
        return Err(VerifyError::ForbiddenPickle);
    }

    if bytes.len() < 4 {
        return Err(VerifyError::OutOfBounds);
    }

    // Aceita somente cabeçalho de arquivo ZIP de checkpoint (sem fallback para pickle).
    if &bytes[0..4] != b"PK\x03\x04" {
        return Err(VerifyError::InvalidMagic);
    }

    let metadata_bytes = if bytes.len() >= 30 {
        inspect_zip_no_pickle(&bytes)?
    } else {
        4
    };

    Ok(Header {
        format_name: "PyTorch_Lightning_Checkpoint".to_string(),
        magic: bytes[0..4].to_vec(),
        metadata_bytes,
    })
}
