use std::fs::OpenOptions;
use std::io::{BufReader, Seek};
use std::path::Path;

use super::entry::WalEntry;

pub fn recover(path: &Path) -> std::io::Result<Vec<Vec<u8>>> {
    let mut valid_payloads = Vec::new();
    if !path.exists() {
        return Ok(valid_payloads);
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .truncate(false)
        .open(path)?;
    let mut reader = BufReader::new(file);
    let mut valid_offset = 0u64;
    let mut needs_truncate = false;

    loop {
        match WalEntry::deserialize(&mut reader) {
            Ok(Some(entry)) => {
                valid_payloads.push(entry.payload);
                valid_offset = reader.stream_position()?;
            }
            Ok(None) => break,
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => {
                needs_truncate = true;
                break;
            }
            Err(err) => return Err(err),
        }
    }

    if needs_truncate {
        let target_file = reader.into_inner();
        target_file.set_len(valid_offset)?;
        target_file.sync_all()?;
    }
    Ok(valid_payloads)
}
