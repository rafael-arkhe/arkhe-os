use super::portable::is_pickle_magic;
use super::{read_bounded, Header, VerifyError, MAX_HEADER_INSPECT_BYTES};
use std::path::Path;

pub fn parse<P: AsRef<Path>>(path: P) -> Result<Header, VerifyError> {
    let buffer = read_bounded(path.as_ref(), MAX_HEADER_INSPECT_BYTES, true)?;

    if buffer.is_empty() {
        return Err(VerifyError::OutOfBounds);
    }

    if is_pickle_magic(&buffer) {
        return Err(VerifyError::ForbiddenPickle);
    }

    let is_json = buffer.starts_with(b"{") || buffer.starts_with(b"[");
    let is_model = buffer.starts_with(b"\x08") || buffer.starts_with(b"tiktoken");

    if !is_json && !is_model {
        return Err(VerifyError::InvalidMagic);
    }

    Ok(Header {
        format_name: "Tokenizer".to_string(),
        magic: buffer[..buffer.len().min(8)].to_vec(),
        metadata_bytes: buffer.len(),
    })
}
