//! Detecção binária fail-closed anti-pickle (protocolos 0–5) e inspeção de containers ZIP.
//!
//! Os símbolos públicos deste módulo são re-exportados via `crate::formats` para manter
//! estabilidade de contrato para todos os consumidores cross-crate.

use crate::formats::{ArtifactPolicyError, PickleDetectionKind};

/// Verifica se o nome de arquivo utiliza extensão `.pkl` ou `.pickle` proibida (case-insensitive).
#[must_use]
pub fn is_forbidden_pickle_filename(filename: &str) -> bool {
    let base = filename
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(filename)
        .trim()
        .to_ascii_lowercase();
    base.ends_with(".pkl")
        || base.ends_with(".pickle")
        || base.contains(".pkl.")
        || base.contains(".pickle.")
}

fn is_valid_py_module_ident(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'.')
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
}

fn is_valid_py_attr_ident(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
}

fn trim_trailing_ascii_newlines(bytes: &[u8]) -> &[u8] {
    let mut end = bytes.len();
    while end > 0 && (bytes[end - 1] == b'\n' || bytes[end - 1] == b'\r') {
        end -= 1;
    }
    &bytes[..end]
}

fn detect_pickle_protocol0(bytes: &[u8]) -> bool {
    let trimmed = trim_trailing_ascii_newlines(bytes);
    if trimmed.len() < 4 {
        return false;
    }

    // Opcode GLOBAL (`c<module>\n<attr>\n...`)
    if trimmed[0] == b'c' {
        if let Some(first_nl) = trimmed[1..].iter().position(|&b| b == b'\n') {
            let module = &trimmed[1..1 + first_nl];
            let rest = &trimmed[2 + first_nl..];
            if let Some(second_nl) = rest.iter().position(|&b| b == b'\n') {
                let attr = &rest[..second_nl];
                let tail = &rest[second_nl + 1..];
                if is_valid_py_module_ident(module)
                    && is_valid_py_attr_ident(attr)
                    && (trimmed.ends_with(b".")
                        || tail.windows(3).any(|w| w == b"tR.")
                        || tail.windows(2).any(|w| w == b"R.")
                        || tail.starts_with(b"p0\n"))
                {
                    return true;
                }
            }
        }
    }

    // Estruturas clássicas do protocolo 0 terminadas com STOP (`.`)
    if trimmed.ends_with(b".") {
        if trimmed.starts_with(b"(dp0\n") || trimmed.starts_with(b"(lp0\n") {
            return true;
        }
        if (trimmed.starts_with(b"(S'")
            || trimmed.starts_with(b"(S\"")
            || trimmed.starts_with(b"(V"))
            && (trimmed.ends_with(b"t.")
                || trimmed.ends_with(b"tp0\n.")
                || trimmed.ends_with(b"tR."))
        {
            return true;
        }
        if (trimmed.starts_with(b"S'") || trimmed.starts_with(b"S\"") || trimmed.starts_with(b"V"))
            && trimmed.windows(4).any(|w| w == b"\np0\n")
        {
            return true;
        }
    }

    false
}

fn detect_pickle_protocol1(bytes: &[u8]) -> bool {
    let trimmed = trim_trailing_ascii_newlines(bytes);
    if trimmed.len() < 3 || !trimmed.ends_with(b".") {
        return false;
    }

    // Prefixos binários típicos do protocolo 1 (EMPTY_LIST/EMPTY_DICT/EMPTY_TUPLE + BINPUT/MARK/APPEND)
    let b0 = trimmed[0];
    let b1 = trimmed[1];
    if matches!(b0, b']' | b'}' | b')') && matches!(b1, b'q' | b'r' | b'(' | b'a' | b's') {
        return true;
    }

    // MARK seguido de opcode binário de protocolo 1 (SHORT_BINSTRING `U`, BINSTRING `T`, BININT1 `K`, etc.)
    if b0 == b'('
        && matches!(b1, b'U' | b'X' | b'K' | b'M' | b'J' | b']' | b'}' | 0x8c)
        && trimmed.len() >= 4
    {
        return true;
    }

    false
}

#[derive(Debug, Clone)]
pub(crate) struct ZipEntryRef<'a> {
    pub(crate) name: String,
    pub(crate) compression_method: u16,
    pub(crate) uncompressed_size: u64,
    pub(crate) data: Option<&'a [u8]>,
}

pub(crate) fn parse_zip_entries(bytes: &[u8]) -> Result<Vec<ZipEntryRef<'_>>, String> {
    if bytes.len() < 30 || &bytes[0..4] != b"PK\x03\x04" {
        return Err("assinatura ZIP local (PK\\x03\\x04) ausente ou truncada".to_string());
    }

    // Localiza End of Central Directory (EOCD: PK\x05\x06) nos últimos 65 KiB + 22 bytes
    let search_start = bytes.len().saturating_sub(65_557);
    let eocd_pos = (search_start..=bytes.len().saturating_sub(22))
        .rev()
        .find(|&pos| &bytes[pos..pos + 4] == b"PK\x05\x06");

    if let Some(eocd) = eocd_pos {
        let total_entries = u16::from_le_bytes([bytes[eocd + 10], bytes[eocd + 11]]) as usize;
        let cd_size = u32::from_le_bytes([
            bytes[eocd + 12],
            bytes[eocd + 13],
            bytes[eocd + 14],
            bytes[eocd + 15],
        ]) as usize;
        let cd_offset = u32::from_le_bytes([
            bytes[eocd + 16],
            bytes[eocd + 17],
            bytes[eocd + 18],
            bytes[eocd + 19],
        ]) as usize;

        if cd_offset.saturating_add(cd_size) > bytes.len() {
            return Err("diretório central ZIP fora dos limites do buffer".to_string());
        }

        let mut cursor = cd_offset;
        let cd_end = cd_offset + cd_size;
        let mut entries = Vec::with_capacity(total_entries);

        for _ in 0..total_entries {
            if cursor + 46 > cd_end || &bytes[cursor..cursor + 4] != b"PK\x01\x02" {
                return Err("entrada de diretório central ZIP truncada ou inválida".to_string());
            }
            let method = u16::from_le_bytes([bytes[cursor + 10], bytes[cursor + 11]]);
            let comp_size = u32::from_le_bytes([
                bytes[cursor + 20],
                bytes[cursor + 21],
                bytes[cursor + 22],
                bytes[cursor + 23],
            ]) as usize;
            let uncomp_size = u32::from_le_bytes([
                bytes[cursor + 24],
                bytes[cursor + 25],
                bytes[cursor + 26],
                bytes[cursor + 27],
            ]) as u64;
            let name_len = u16::from_le_bytes([bytes[cursor + 28], bytes[cursor + 29]]) as usize;
            let extra_len = u16::from_le_bytes([bytes[cursor + 30], bytes[cursor + 31]]) as usize;
            let comment_len = u16::from_le_bytes([bytes[cursor + 32], bytes[cursor + 33]]) as usize;
            let local_offset = u32::from_le_bytes([
                bytes[cursor + 42],
                bytes[cursor + 43],
                bytes[cursor + 44],
                bytes[cursor + 45],
            ]) as usize;

            let name_start = cursor + 46;
            let name_end = name_start + name_len;
            if name_end + extra_len + comment_len > cd_end {
                return Err("metadados de entrada ZIP excedem o diretório central".to_string());
            }
            let name = std::str::from_utf8(&bytes[name_start..name_end])
                .map_err(|_| "nome de entrada ZIP com UTF-8 inválido".to_string())?
                .to_string();

            let data = if local_offset + 30 <= bytes.len()
                && &bytes[local_offset..local_offset + 4] == b"PK\x03\x04"
            {
                let l_name_len =
                    u16::from_le_bytes([bytes[local_offset + 26], bytes[local_offset + 27]])
                        as usize;
                let l_extra_len =
                    u16::from_le_bytes([bytes[local_offset + 28], bytes[local_offset + 29]])
                        as usize;
                let data_start = local_offset + 30 + l_name_len + l_extra_len;
                let data_end = data_start.saturating_add(comp_size);
                if data_end <= bytes.len() {
                    Some(&bytes[data_start..data_end])
                } else {
                    return Err(format!(
                        "payload da entrada ZIP '{name}' excede o tamanho do arquivo"
                    ));
                }
            } else {
                return Err(format!(
                    "cabeçalho local ZIP inválido para entrada '{name}'"
                ));
            };

            entries.push(ZipEntryRef {
                name,
                compression_method: method,
                uncompressed_size: uncomp_size,
                data,
            });
            cursor = name_end + extra_len + comment_len;
        }

        return Ok(entries);
    }

    // Fallback seguro apenas para inspeção sequencial de cabeçalhos locais quando sem EOCD
    Err("registro End of Central Directory (PK\\x05\\x06) ausente no container ZIP".to_string())
}

fn find_zip_embedded_pickle_entry(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 30 || &bytes[0..4] != b"PK\x03\x04" {
        return None;
    }

    if let Ok(entries) = parse_zip_entries(bytes) {
        for entry in entries {
            if is_forbidden_pickle_filename(&entry.name) {
                return Some(entry.name);
            }
            if entry.compression_method == 0 {
                if let Some(payload) = entry.data {
                    if detect_raw_pickle_magic(payload).is_some() {
                        return Some(entry.name);
                    }
                }
            }
        }
        return None;
    }

    // Mesmo em ZIP parcial/truncado, varre cabeçalhos locais PK\x03\x04 para bloquear `.pkl`/`.pickle`
    let mut pos = 0usize;
    while pos + 30 <= bytes.len() {
        if &bytes[pos..pos + 4] == b"PK\x03\x04" {
            let name_len = u16::from_le_bytes([bytes[pos + 26], bytes[pos + 27]]) as usize;
            let name_start = pos + 30;
            let name_end = name_start.saturating_add(name_len);
            if name_end <= bytes.len() {
                if let Ok(name) = std::str::from_utf8(&bytes[name_start..name_end]) {
                    if is_forbidden_pickle_filename(name) {
                        return Some(name.to_string());
                    }
                }
            }
            pos = name_end.max(pos + 4);
        } else {
            pos += 1;
        }
    }
    None
}

pub(crate) fn detect_raw_pickle_magic(bytes: &[u8]) -> Option<PickleDetectionKind> {
    if bytes.len() >= 2 && bytes[0] == 0x80 {
        match bytes[1] {
            2 => return Some(PickleDetectionKind::Protocol2),
            3 => return Some(PickleDetectionKind::Protocol3),
            4 => return Some(PickleDetectionKind::Protocol4),
            5 => return Some(PickleDetectionKind::Protocol5),
            _ => {}
        }
    }
    if detect_pickle_protocol0(bytes) {
        return Some(PickleDetectionKind::Protocol0);
    }
    if detect_pickle_protocol1(bytes) {
        return Some(PickleDetectionKind::Protocol1);
    }
    None
}

/// Detecta magic bytes de Pickle (protocolos 0–5 ou arquivo ZIP contendo `.pkl`/`.pickle`).
#[must_use]
pub fn detect_pickle_magic(bytes: &[u8]) -> Option<PickleDetectionKind> {
    if let Some(kind) = detect_raw_pickle_magic(bytes) {
        return Some(kind);
    }
    if find_zip_embedded_pickle_entry(bytes).is_some() {
        return Some(PickleDetectionKind::ZipEmbeddedPickle);
    }
    None
}

/// Garante em modo fail-closed que o artefato não é `.pkl`/`.pickle` por extensão nem por conteúdo.
pub fn assert_not_pickle(filename: &str, bytes: &[u8]) -> Result<(), ArtifactPolicyError> {
    if is_forbidden_pickle_filename(filename) {
        return Err(ArtifactPolicyError::ForbiddenPickleExtension {
            filename: filename.to_string(),
        });
    }
    if let Some(kind) = detect_raw_pickle_magic(bytes) {
        return Err(ArtifactPolicyError::ForbiddenPickleMagic {
            filename: filename.to_string(),
            protocol: kind.label().to_string(),
        });
    }
    if let Some(entry) = find_zip_embedded_pickle_entry(bytes) {
        return Err(ArtifactPolicyError::ForbiddenEmbeddedPickle {
            filename: filename.to_string(),
            entry,
        });
    }
    Ok(())
}
