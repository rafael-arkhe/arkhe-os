use std::io::{self, ErrorKind};
use std::path::Path;

use arkhe_core::{evidence::EvidenceEnvelope, Digest32};

const CHECKPOINT_MAGIC: &[u8; 8] = b"ARKHECKP";
const CHECKPOINT_VERSION: u32 = 1;
const DIGEST_LEN: usize = 32;

/// Estado persistido de checkpoint atômico do `WormGraph`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WormGraphCheckpoint {
    /// Maior índice de segmento WAL coberto por este checkpoint.
    pub compacted_segment_index: usize,
    /// Cadeia verificada de envelopes de evidência até `compacted_segment_index`.
    pub chain: Vec<EvidenceEnvelope>,
}

impl WormGraphCheckpoint {
    /// Codifica o checkpoint em formato binário determinístico com integridade BLAKE3.
    pub fn to_bytes(&self) -> io::Result<Vec<u8>> {
        let mut body = Vec::new();
        body.extend_from_slice(CHECKPOINT_MAGIC);
        body.extend_from_slice(&CHECKPOINT_VERSION.to_le_bytes());
        body.extend_from_slice(&(self.compacted_segment_index as u64).to_le_bytes());
        body.extend_from_slice(&(self.chain.len() as u64).to_le_bytes());

        for envelope in &self.chain {
            body.extend_from_slice(&envelope.record_hash.0);

            let kind_bytes = envelope.kind.as_bytes();
            let kind_len = u32::try_from(kind_bytes.len()).map_err(|_| {
                io::Error::new(
                    ErrorKind::InvalidInput,
                    "campo kind do envelope excede u32::MAX",
                )
            })?;
            body.extend_from_slice(&kind_len.to_le_bytes());
            body.extend_from_slice(kind_bytes);

            body.extend_from_slice(&envelope.subject.0);
            body.extend_from_slice(&envelope.payload_digest.0);

            match envelope.policy_digest {
                Some(digest) => {
                    body.push(1);
                    body.extend_from_slice(&digest.0);
                }
                None => body.push(0),
            }

            let parents_len = u32::try_from(envelope.causal_parents.len()).map_err(|_| {
                io::Error::new(
                    ErrorKind::InvalidInput,
                    "lista causal_parents do envelope excede u32::MAX",
                )
            })?;
            body.extend_from_slice(&parents_len.to_le_bytes());
            for parent in &envelope.causal_parents {
                body.extend_from_slice(&parent.0);
            }
        }

        let digest = blake3::hash(&body);
        body.extend_from_slice(digest.as_bytes());
        Ok(body)
    }

    /// Decodifica e verifica a integridade BLAKE3 de um checkpoint binário.
    pub fn from_bytes(bytes: &[u8]) -> io::Result<Self> {
        let min_len = CHECKPOINT_MAGIC.len() + 4 + 8 + 8 + DIGEST_LEN;
        if bytes.len() < min_len {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "arquivo checkpoint.bin truncado ou incompleto",
            ));
        }

        let (body, stored_digest) = bytes.split_at(bytes.len() - DIGEST_LEN);
        let computed_digest = blake3::hash(body);
        if computed_digest.as_bytes() != stored_digest {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "falha na verificação de integridade BLAKE3 do checkpoint.bin",
            ));
        }

        let mut cursor = ByteCursor::new(body);
        let magic = cursor.read_exact(8)?;
        if magic != CHECKPOINT_MAGIC {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "cabeçalho mágico inválido em checkpoint.bin",
            ));
        }

        let version = cursor.read_u32()?;
        if version != CHECKPOINT_VERSION {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!("versão não suportada de checkpoint.bin: {version}"),
            ));
        }

        let compacted_u64 = cursor.read_u64()?;
        let compacted_segment_index = usize::try_from(compacted_u64).map_err(|_| {
            io::Error::new(
                ErrorKind::InvalidData,
                "índice de segmento compactado fora do intervalo usize",
            )
        })?;

        let count_u64 = cursor.read_u64()?;
        let count = usize::try_from(count_u64).map_err(|_| {
            io::Error::new(
                ErrorKind::InvalidData,
                "contagem de envelopes fora do intervalo usize",
            )
        })?;

        const MAX_PREALLOC: usize = 64 * 1024;
        let mut chain = Vec::with_capacity(count.min(MAX_PREALLOC));

        for _ in 0..count {
            let record_hash = Digest32(cursor.read_array32()?);

            let kind_len = cursor.read_u32()? as usize;
            let kind_bytes = cursor.read_exact(kind_len)?;
            let kind = String::from_utf8(kind_bytes.to_vec()).map_err(|_| {
                io::Error::new(
                    ErrorKind::InvalidData,
                    "campo kind UTF-8 inválido em checkpoint.bin",
                )
            })?;

            let subject = Digest32(cursor.read_array32()?);
            let payload_digest = Digest32(cursor.read_array32()?);

            let has_policy = cursor.read_u8()?;
            let policy_digest = match has_policy {
                0 => None,
                1 => Some(Digest32(cursor.read_array32()?)),
                _ => {
                    return Err(io::Error::new(
                        ErrorKind::InvalidData,
                        "marcador policy_digest inválido em checkpoint.bin",
                    ))
                }
            };

            let parents_len = cursor.read_u32()? as usize;
            let mut causal_parents = Vec::with_capacity(parents_len.min(MAX_PREALLOC));
            for _ in 0..parents_len {
                causal_parents.push(Digest32(cursor.read_array32()?));
            }

            chain.push(EvidenceEnvelope {
                record_hash,
                kind,
                subject,
                payload_digest,
                policy_digest,
                causal_parents,
            });
        }

        if cursor.remaining() != 0 {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "bytes extras inesperados no final de checkpoint.bin",
            ));
        }

        Ok(Self {
            compacted_segment_index,
            chain,
        })
    }
}

/// Lê e valida o índice compactado de `checkpoint.bin`, se o arquivo existir.
pub fn read_checkpoint_index(path: &Path) -> io::Result<Option<usize>> {
    if !path.exists() {
        return Ok(None);
    }
    let bytes = std::fs::read(path)?;
    let checkpoint = WormGraphCheckpoint::from_bytes(&bytes)?;
    Ok(Some(checkpoint.compacted_segment_index))
}

struct ByteCursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> ByteCursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn read_exact(&mut self, len: usize) -> io::Result<&'a [u8]> {
        let end = self.pos.checked_add(len).ok_or_else(|| {
            io::Error::new(
                ErrorKind::InvalidData,
                "estouro de deslocamento no checkpoint",
            )
        })?;
        if end > self.data.len() {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "fim inesperado ao decodificar checkpoint.bin",
            ));
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> io::Result<u8> {
        Ok(self.read_exact(1)?[0])
    }

    fn read_u32(&mut self) -> io::Result<u32> {
        let slice = self.read_exact(4)?;
        Ok(u32::from_le_bytes(slice.try_into().unwrap()))
    }

    fn read_u64(&mut self) -> io::Result<u64> {
        let slice = self.read_exact(8)?;
        Ok(u64::from_le_bytes(slice.try_into().unwrap()))
    }

    fn read_array32(&mut self) -> io::Result<[u8; 32]> {
        let slice = self.read_exact(32)?;
        Ok(slice.try_into().unwrap())
    }
}
