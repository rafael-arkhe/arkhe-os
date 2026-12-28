use super::{read_bounded, Header, VerifyError, MAX_HEADER_INSPECT_BYTES};
use std::path::Path;

pub fn parse<P: AsRef<Path>>(path: P) -> Result<Header, VerifyError> {
    let buffer = read_bounded(path.as_ref(), MAX_HEADER_INSPECT_BYTES, true)?;

    if buffer.len() < 4 {
        return Err(VerifyError::OutOfBounds);
    }

    // GraphDef protobuf begins with tag 0x0a (node field)
    if buffer[0] != 0x0a {
        return Err(VerifyError::InvalidMagic);
    }

    Ok(Header {
        format_name: "TensorFlow_GraphDef".to_string(),
        magic: buffer[..4].to_vec(),
        metadata_bytes: buffer.len(),
    })
}
