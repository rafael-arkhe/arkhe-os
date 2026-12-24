//! Parsers binários estruturais fail-closed para formatos portáteis de modelos IA
//! (`.rvqs`, `.tflite`, `.keras`, `.mlmodel`) com bloqueio estrito de pickle e
//! vetores dourados determinísticos sincronizados com o perfil `arkhe-chain`.

use super::{Header, PortableHeaderParser, VerifyError};
use arkhe_os_core::formats::{validate_rvqs, ArtifactPolicyError, RvqsHeader};

/// Magic binário do formato `.rvqs` (4 bytes).
pub const RVQS_MAGIC: &[u8; 4] = b"RVQS";
/// Tamanho fixo do cabeçalho binário `.rvqs` (64 bytes, incluindo SHA-256 em `32..64`).
pub const RVQS_HEADER_LEN: usize = 64;

/// Identificador FlatBuffer do formato `.tflite` em `4..8`.
pub const TFLITE_MAGIC: &[u8; 4] = b"TFL3";

/// Magic ZIP local file header (`PK\x03\x04`).
const ZIP_LOCAL_HEADER_MAGIC: &[u8; 4] = b"PK\x03\x04";
/// Magic ZIP central directory header (`PK\x01\x02`).
const ZIP_CENTRAL_DIR_MAGIC: &[u8; 4] = b"PK\x01\x02";
/// Magic HDF5 superblock (`\x89HDF\r\n\x1a\n`).
const HDF5_MAGIC: &[u8; 8] = b"\x89HDF\r\n\x1a\n";

/// Detecta assinaturas binárias ou textuais de payloads Python pickle (protocolos 0–5).
pub fn is_pickle_magic(data: &[u8]) -> bool {
    if data.len() >= 2 && data[0] == 0x80 && (2..=5).contains(&data[1]) {
        return true;
    }
    data.starts_with(b"c__builtin__\n")
        || data.starts_with(b"cbuiltins\n")
        || data.starts_with(b"cposix\n")
        || data.starts_with(b"cos\n")
        || data.starts_with(b"(dp0\n")
}

fn is_forbidden_pickle_entry_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".pkl")
        || lower.ends_with(".pickle")
        || lower.contains(".pkl/")
        || lower.contains(".pickle/")
}

fn has_unsafe_zip_path(name: &str) -> bool {
    name.is_empty()
        || name.starts_with('/')
        || name.starts_with('\\')
        || name.split(['/', '\\']).any(|seg| seg == "..")
}

/// Inspeciona entradas ZIP (local file headers e central directory) garantindo ausência
/// absoluta de entradas `.pkl`/`.pickle` e payloads pickle não comprimidos.
pub fn inspect_zip_no_pickle(data: &[u8]) -> Result<usize, VerifyError> {
    if is_pickle_magic(data) {
        return Err(VerifyError::ForbiddenPickle);
    }
    if data.len() < 30 {
        return Err(VerifyError::OutOfBounds);
    }
    if &data[0..4] != ZIP_LOCAL_HEADER_MAGIC {
        return Err(VerifyError::InvalidMagic);
    }

    let mut offset = 0usize;
    let mut entries_seen = 0usize;
    let mut metadata_bytes = 0usize;

    while offset + 4 <= data.len() && &data[offset..offset + 4] == ZIP_LOCAL_HEADER_MAGIC {
        if offset + 30 > data.len() {
            return Err(VerifyError::OutOfBounds);
        }

        let flags = u16::from_le_bytes([data[offset + 6], data[offset + 7]]);
        let compression = u16::from_le_bytes([data[offset + 8], data[offset + 9]]);
        let comp_size = u32::from_le_bytes([
            data[offset + 18],
            data[offset + 19],
            data[offset + 20],
            data[offset + 21],
        ]) as usize;
        let fname_len = u16::from_le_bytes([data[offset + 26], data[offset + 27]]) as usize;
        let extra_len = u16::from_le_bytes([data[offset + 28], data[offset + 29]]) as usize;

        let name_start = offset + 30;
        let name_end = name_start
            .checked_add(fname_len)
            .ok_or(VerifyError::OutOfBounds)?;
        let data_start = name_end
            .checked_add(extra_len)
            .ok_or(VerifyError::OutOfBounds)?;
        if data_start > data.len() {
            return Err(VerifyError::OutOfBounds);
        }

        let entry_name = std::str::from_utf8(&data[name_start..name_end])
            .map_err(|_| VerifyError::InvalidMagic)?;
        if is_forbidden_pickle_entry_name(entry_name) {
            return Err(VerifyError::ForbiddenPickle);
        }
        if has_unsafe_zip_path(entry_name) {
            return Err(VerifyError::InvalidMagic);
        }

        entries_seen += 1;
        metadata_bytes = metadata_bytes.saturating_add(30 + fname_len + extra_len);

        let has_data_descriptor = (flags & 0x0008) != 0;
        if !has_data_descriptor {
            let data_end = data_start
                .checked_add(comp_size)
                .ok_or(VerifyError::OutOfBounds)?;
            if data_end > data.len() {
                return Err(VerifyError::OutOfBounds);
            }
            if compression == 0 && is_pickle_magic(&data[data_start..data_end]) {
                return Err(VerifyError::ForbiddenPickle);
            }
            offset = data_end;
        } else {
            // Com data descriptor (bit 3), avança até a próxima assinatura ZIP válida.
            let rest = &data[data_start..];
            let next_rel = rest
                .windows(4)
                .position(|w| w == ZIP_LOCAL_HEADER_MAGIC || w == ZIP_CENTRAL_DIR_MAGIC);
            match next_rel {
                Some(rel) => {
                    if compression == 0 && is_pickle_magic(&rest[..rel]) {
                        return Err(VerifyError::ForbiddenPickle);
                    }
                    offset = data_start + rel;
                }
                None => break,
            }
        }
    }

    // Defesa em profundidade: inspeciona também cabeçalhos do Central Directory (`PK\x01\x02`).
    let mut cd_pos = 0usize;
    while cd_pos + 4 <= data.len() {
        if let Some(rel) = data[cd_pos..]
            .windows(4)
            .position(|w| w == ZIP_CENTRAL_DIR_MAGIC)
        {
            let pos = cd_pos + rel;
            if pos + 46 > data.len() {
                return Err(VerifyError::OutOfBounds);
            }
            let fname_len = u16::from_le_bytes([data[pos + 28], data[pos + 29]]) as usize;
            let extra_len = u16::from_le_bytes([data[pos + 30], data[pos + 31]]) as usize;
            let comment_len = u16::from_le_bytes([data[pos + 32], data[pos + 33]]) as usize;
            let name_start = pos + 46;
            let name_end = name_start
                .checked_add(fname_len)
                .ok_or(VerifyError::OutOfBounds)?;
            if name_end > data.len() {
                return Err(VerifyError::OutOfBounds);
            }
            let entry_name = std::str::from_utf8(&data[name_start..name_end])
                .map_err(|_| VerifyError::InvalidMagic)?;
            if is_forbidden_pickle_entry_name(entry_name) {
                return Err(VerifyError::ForbiddenPickle);
            }
            if has_unsafe_zip_path(entry_name) {
                return Err(VerifyError::InvalidMagic);
            }
            cd_pos = name_end
                .checked_add(extra_len)
                .and_then(|v| v.checked_add(comment_len))
                .ok_or(VerifyError::OutOfBounds)?;
        } else {
            break;
        }
    }

    if entries_seen == 0 {
        return Err(VerifyError::InvalidMagic);
    }

    Ok(metadata_bytes)
}

/// Parser estrutural para artefatos `.rvqs` (cabeçalho fixo de 64 bytes + SHA-256 do payload).
///
/// Layout canônico sincronizado com `arkhe_os_core::formats::RvqsHeader` (little-endian):
/// - `0..4`: magic `b"RVQS"`
/// - `4..8`: `version: u32` (`>= 1`)
/// - `8..16`: `payload_len: u64` (`64 + payload_len == data.len()`)
/// - `16..32`: metadados de quantização (`[u8; 16]`)
/// - `32..64`: digest SHA-256 (32 bytes) de `&data[64..]`
#[derive(Debug, Default, Clone, Copy)]
pub struct RvqsHeaderParser;

impl PortableHeaderParser for RvqsHeaderParser {
    fn format_name(&self) -> &'static str {
        "RVQS"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &[".rvqs"]
    }

    fn parse_header(&self, data: &[u8]) -> Result<Header, VerifyError> {
        if is_pickle_magic(data) {
            return Err(VerifyError::ForbiddenPickle);
        }
        validate_rvqs("artifact.rvqs", data).map_err(|err| match err {
            ArtifactPolicyError::ForbiddenPickleExtension { .. }
            | ArtifactPolicyError::ForbiddenPickleMagic { .. }
            | ArtifactPolicyError::ForbiddenEmbeddedPickle { .. } => VerifyError::ForbiddenPickle,
            ArtifactPolicyError::TruncatedHeader { .. }
            | ArtifactPolicyError::SizeMismatch { .. } => VerifyError::OutOfBounds,
            ArtifactPolicyError::ChecksumMismatch { .. } => VerifyError::ChecksumMismatch,
            ArtifactPolicyError::InvalidMagic { .. } => VerifyError::InvalidMagic,
            _ => VerifyError::UnsupportedFormat,
        })?;

        Ok(Header {
            format_name: self.format_name().to_string(),
            magic: RVQS_MAGIC.to_vec(),
            metadata_bytes: RVQS_HEADER_LEN,
        })
    }
}

/// Parser estrutural para modelos TensorFlow Lite `.tflite` (FlatBuffer com identificador `TFL3`).
#[derive(Debug, Default, Clone, Copy)]
pub struct TfliteHeaderParser;

impl PortableHeaderParser for TfliteHeaderParser {
    fn format_name(&self) -> &'static str {
        "TFLite"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &[".tflite"]
    }

    fn parse_header(&self, data: &[u8]) -> Result<Header, VerifyError> {
        if is_pickle_magic(data) {
            return Err(VerifyError::ForbiddenPickle);
        }
        if data.len() < 8 {
            return Err(VerifyError::OutOfBounds);
        }
        if &data[4..8] != TFLITE_MAGIC {
            return Err(VerifyError::InvalidMagic);
        }

        let root_offset = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as usize;
        let root_end = root_offset.checked_add(4).ok_or(VerifyError::OutOfBounds)?;
        if root_offset < 8 || root_end > data.len() {
            return Err(VerifyError::OutOfBounds);
        }

        Ok(Header {
            format_name: self.format_name().to_string(),
            magic: TFLITE_MAGIC.to_vec(),
            metadata_bytes: 8,
        })
    }
}

/// Parser estrutural para modelos `.keras` (contêiner ZIP sem pickle ou HDF5 válido).
#[derive(Debug, Default, Clone, Copy)]
pub struct KerasHeaderParser;

impl PortableHeaderParser for KerasHeaderParser {
    fn format_name(&self) -> &'static str {
        "Keras"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &[".keras"]
    }

    fn parse_header(&self, data: &[u8]) -> Result<Header, VerifyError> {
        if is_pickle_magic(data) {
            return Err(VerifyError::ForbiddenPickle);
        }
        if data.len() < 4 {
            return Err(VerifyError::OutOfBounds);
        }

        if &data[0..4] == ZIP_LOCAL_HEADER_MAGIC {
            let metadata_bytes = inspect_zip_no_pickle(data)?;
            return Ok(Header {
                format_name: "Keras_ZIP".to_string(),
                magic: ZIP_LOCAL_HEADER_MAGIC.to_vec(),
                metadata_bytes,
            });
        }

        if data.len() >= 8 && &data[0..8] == HDF5_MAGIC {
            return Ok(Header {
                format_name: "Keras_HDF5".to_string(),
                magic: HDF5_MAGIC.to_vec(),
                metadata_bytes: 8,
            });
        }

        Err(VerifyError::InvalidMagic)
    }
}

fn decode_varint(data: &[u8], pos: &mut usize) -> Result<u64, VerifyError> {
    let mut value = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        if *pos >= data.len() {
            return Err(VerifyError::OutOfBounds);
        }
        let byte = data[*pos];
        *pos += 1;
        value |= u64::from(byte & 0x7f)
            .checked_shl(shift)
            .ok_or(VerifyError::OutOfBounds)?;
        if (byte & 0x80) == 0 {
            return Ok(value);
        }
        shift += 7;
    }
    Err(VerifyError::InvalidMagic)
}

/// Parser estrutural para modelos CoreML `.mlmodel` (framing Protobuf `CoreML.Specification.Model`).
#[derive(Debug, Default, Clone, Copy)]
pub struct MlModelHeaderParser;

impl PortableHeaderParser for MlModelHeaderParser {
    fn format_name(&self) -> &'static str {
        "CoreML_MLModel"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &[".mlmodel"]
    }

    fn parse_header(&self, data: &[u8]) -> Result<Header, VerifyError> {
        if is_pickle_magic(data) {
            return Err(VerifyError::ForbiddenPickle);
        }
        if data.len() < 2 {
            return Err(VerifyError::OutOfBounds);
        }

        let mut pos = 0usize;
        let mut spec_version: Option<u64> = None;
        let mut fields_parsed = 0usize;

        while pos < data.len() && fields_parsed < 64 {
            let tag = decode_varint(data, &mut pos)?;
            let field_number = tag >> 3;
            let wire_type = (tag & 0x07) as u8;
            if field_number == 0 {
                return Err(VerifyError::InvalidMagic);
            }

            match wire_type {
                0 => {
                    let v = decode_varint(data, &mut pos)?;
                    if field_number == 1 {
                        spec_version = Some(v);
                    }
                }
                1 => {
                    pos = pos.checked_add(8).ok_or(VerifyError::OutOfBounds)?;
                    if pos > data.len() {
                        return Err(VerifyError::OutOfBounds);
                    }
                }
                2 => {
                    let len = decode_varint(data, &mut pos)? as usize;
                    pos = pos.checked_add(len).ok_or(VerifyError::OutOfBounds)?;
                    if pos > data.len() {
                        return Err(VerifyError::OutOfBounds);
                    }
                }
                5 => {
                    pos = pos.checked_add(4).ok_or(VerifyError::OutOfBounds)?;
                    if pos > data.len() {
                        return Err(VerifyError::OutOfBounds);
                    }
                }
                _ => return Err(VerifyError::InvalidMagic),
            }
            fields_parsed += 1;
        }

        match spec_version {
            Some(v) if (1..=100).contains(&v) => Ok(Header {
                format_name: self.format_name().to_string(),
                magic: data[..data.len().min(4)].to_vec(),
                metadata_bytes: pos,
            }),
            _ => Err(VerifyError::InvalidMagic),
        }
    }
}

/// Despacha a validação de cabeçalho portátil pela extensão (em minúsculas, com ou sem ponto).
pub fn parse_portable_header(extension: &str, data: &[u8]) -> Result<Header, VerifyError> {
    let ext = extension.trim().to_ascii_lowercase();
    let normalized = if ext.starts_with('.') {
        ext
    } else {
        format!(".{ext}")
    };

    match normalized.as_str() {
        ".pkl" | ".pickle" => Err(VerifyError::ForbiddenPickle),
        ".rvqs" => RvqsHeaderParser.parse_header(data),
        ".tflite" => TfliteHeaderParser.parse_header(data),
        ".keras" => KerasHeaderParser.parse_header(data),
        ".mlmodel" => MlModelHeaderParser.parse_header(data),
        _ => Err(VerifyError::UnsupportedFormat),
    }
}

/// Vetores dourados determinísticos sincronizados com o perfil de verificação `arkhe-chain`.
pub mod golden_vectors {
    use super::*;

    /// Constrói um artefato `.rvqs` v1 válido (cabeçalho de 64 bytes + SHA-256 real do payload).
    pub fn build_rvqs_v1(payload: &[u8]) -> Vec<u8> {
        RvqsHeader::encode(1, [0x22; 16], payload)
    }

    /// Constrói um artefato `.tflite` mínimo válido com identificador `TFL3` e root table em bounds.
    pub fn build_tflite_v3() -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&12u32.to_le_bytes()); // root_table_offset = 12
        out.extend_from_slice(TFLITE_MAGIC);
        out.extend_from_slice(&[0u8; 4]); // padding
        out.extend_from_slice(&0i32.to_le_bytes()); // root table vtable offset
        out
    }

    /// Constrói um arquivo ZIP armazenado (sem compressão) completo com Central Directory e EOCD.
    pub fn build_stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central_dir = Vec::new();
        for (name, content) in entries {
            let local_offset = out.len() as u32;
            let name_bytes = name.as_bytes();
            let size = content.len() as u32;

            out.extend_from_slice(ZIP_LOCAL_HEADER_MAGIC);
            out.extend_from_slice(&20u16.to_le_bytes()); // version needed
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&0u16.to_le_bytes()); // method = stored
            out.extend_from_slice(&0u16.to_le_bytes()); // mod time
            out.extend_from_slice(&0u16.to_le_bytes()); // mod date
            out.extend_from_slice(&0u32.to_le_bytes()); // crc32
            out.extend_from_slice(&size.to_le_bytes()); // comp size
            out.extend_from_slice(&size.to_le_bytes()); // uncomp size
            out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // extra len
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(content);

            central_dir.extend_from_slice(ZIP_CENTRAL_DIR_MAGIC);
            central_dir.extend_from_slice(&20u16.to_le_bytes()); // version made by
            central_dir.extend_from_slice(&20u16.to_le_bytes()); // version needed
            central_dir.extend_from_slice(&0u16.to_le_bytes()); // flags
            central_dir.extend_from_slice(&0u16.to_le_bytes()); // method = stored
            central_dir.extend_from_slice(&0u16.to_le_bytes()); // mod time
            central_dir.extend_from_slice(&0u16.to_le_bytes()); // mod date
            central_dir.extend_from_slice(&0u32.to_le_bytes()); // crc32
            central_dir.extend_from_slice(&size.to_le_bytes()); // comp size
            central_dir.extend_from_slice(&size.to_le_bytes()); // uncomp size
            central_dir.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            central_dir.extend_from_slice(&0u16.to_le_bytes()); // extra len
            central_dir.extend_from_slice(&0u16.to_le_bytes()); // comment len
            central_dir.extend_from_slice(&0u16.to_le_bytes()); // disk number
            central_dir.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
            central_dir.extend_from_slice(&0u32.to_le_bytes()); // external attrs
            central_dir.extend_from_slice(&local_offset.to_le_bytes());
            central_dir.extend_from_slice(name_bytes);
        }

        let cd_offset = out.len() as u32;
        let cd_size = central_dir.len() as u32;
        let count = entries.len() as u16;
        out.extend_from_slice(&central_dir);

        // End of Central Directory (PK\x05\x06)
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes()); // disk number
        out.extend_from_slice(&0u16.to_le_bytes()); // disk with cd
        out.extend_from_slice(&count.to_le_bytes()); // entries on disk
        out.extend_from_slice(&count.to_le_bytes()); // total entries
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // comment len
        out
    }

    /// Constrói um artefato `.keras` em formato ZIP válido (sem pickle).
    pub fn build_keras_zip() -> Vec<u8> {
        build_stored_zip(&[
            ("config.json", br#"{"class_name":"Sequential"}"#),
            ("metadata.json", br#"{"keras_version":"3.0.0"}"#),
        ])
    }

    /// Constrói um artefato `.keras` em formato HDF5 válido.
    pub fn build_keras_hdf5() -> Vec<u8> {
        let mut out = HDF5_MAGIC.to_vec();
        out.extend_from_slice(&[0u8; 16]);
        out
    }

    /// Constrói um artefato `.mlmodel` CoreML válido (`specificationVersion = 4` + descrição).
    pub fn build_mlmodel_v4() -> Vec<u8> {
        let mut out = vec![
            // Field 1 (specificationVersion, varint): tag 0x08, value 4
            0x08, 0x04,
            // Field 2 (ModelDescription, length-delimited): tag 0x12, len 4, payload
            0x12, 0x04,
        ];
        out.extend_from_slice(b"arkh");
        out
    }

    /// Constrói um payload pickle v2 (protocolo legado PyTorch) para testes negativos.
    pub fn build_raw_pickle_v2() -> Vec<u8> {
        b"\x80\x02\x8a\x0a\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00.".to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::golden_vectors::*;
    use super::*;

    #[test]
    fn parses_rvqs_tflite_keras_mlmodel_golden_vectors() {
        let rvqs = build_rvqs_v1(b"arkhe-rvqs-golden-payload-v1");
        let h_rvqs = RvqsHeaderParser.parse_header(&rvqs).unwrap();
        assert_eq!(h_rvqs.format_name, "RVQS");
        assert_eq!(h_rvqs.metadata_bytes, RVQS_HEADER_LEN);

        let tflite = build_tflite_v3();
        let h_tflite = TfliteHeaderParser.parse_header(&tflite).unwrap();
        assert_eq!(h_tflite.format_name, "TFLite");
        assert_eq!(h_tflite.magic, b"TFL3");

        let keras_zip = build_keras_zip();
        let h_kz = KerasHeaderParser.parse_header(&keras_zip).unwrap();
        assert_eq!(h_kz.format_name, "Keras_ZIP");

        let keras_h5 = build_keras_hdf5();
        let h_kh = KerasHeaderParser.parse_header(&keras_h5).unwrap();
        assert_eq!(h_kh.format_name, "Keras_HDF5");

        let mlmodel = build_mlmodel_v4();
        let h_ml = MlModelHeaderParser.parse_header(&mlmodel).unwrap();
        assert_eq!(h_ml.format_name, "CoreML_MLModel");
    }

    #[test]
    fn rejects_corrupted_rvqs_checksum_and_embedded_pickle() {
        let mut bad_rvqs = build_rvqs_v1(b"payload-original");
        let last = bad_rvqs.len() - 1;
        bad_rvqs[last] ^= 0xff;
        assert_eq!(
            RvqsHeaderParser.parse_header(&bad_rvqs),
            Err(VerifyError::ChecksumMismatch)
        );

        let evil_keras = build_stored_zip(&[
            ("config.json", b"{}"),
            ("weights/data.pkl", &build_raw_pickle_v2()),
        ]);
        assert_eq!(
            KerasHeaderParser.parse_header(&evil_keras),
            Err(VerifyError::ForbiddenPickle)
        );

        let hidden_pickle_keras =
            build_stored_zip(&[("config.json", b"{}"), ("blob.bin", &build_raw_pickle_v2())]);
        assert_eq!(
            KerasHeaderParser.parse_header(&hidden_pickle_keras),
            Err(VerifyError::ForbiddenPickle)
        );
    }
}
