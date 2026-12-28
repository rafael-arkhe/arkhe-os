use std::io::{Read, Write};

/// Polinômio refletido CRC32C (Castagnoli / iSCSI).
const CRC32C_POLY: u32 = 0x82F6_3B78;

/// Tabelas pré-computadas *slicing-by-4* (4 KiB em `.rodata`) para cálculo CRC32C sem novas dependências.
const CRC32C_TABLES: [[u32; 256]; 4] = {
    let mut tables = [[0u32; 256]; 4];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (CRC32C_POLY & mask);
            bit += 1;
        }
        tables[0][i] = crc;
        i += 1;
    }

    let mut t = 1usize;
    while t < 4 {
        let mut j = 0usize;
        while j < 256 {
            let prev = tables[t - 1][j];
            tables[t][j] = (prev >> 8) ^ tables[0][(prev & 0xFF) as usize];
            j += 1;
        }
        t += 1;
    }

    tables
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalEntry {
    pub payload: Vec<u8>,
    pub checksum: u32,
}

impl WalEntry {
    pub fn new(payload: Vec<u8>) -> Self {
        let checksum = Self::compute_checksum(&payload);
        Self { payload, checksum }
    }

    pub fn compute_checksum(data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        let chunks = data.chunks_exact(4);
        let remainder = chunks.remainder();

        for chunk in chunks {
            crc ^= u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            crc = CRC32C_TABLES[3][(crc & 0xFF) as usize]
                ^ CRC32C_TABLES[2][((crc >> 8) & 0xFF) as usize]
                ^ CRC32C_TABLES[1][((crc >> 16) & 0xFF) as usize]
                ^ CRC32C_TABLES[0][(crc >> 24) as usize];
        }

        for &byte in remainder {
            crc = (crc >> 8) ^ CRC32C_TABLES[0][((crc ^ u32::from(byte)) & 0xFF) as usize];
        }

        !crc
    }

    pub fn verify(&self) -> bool {
        Self::compute_checksum(&self.payload) == self.checksum
    }

    /// Serializa a entrada WAL em um único buffer contíguo preservando o layout `[len][crc][payload]`.
    pub fn to_bytes(&self) -> std::io::Result<Vec<u8>> {
        let len = u32::try_from(self.payload.len()).map_err(|_| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "payload WAL excede o limite de u32::MAX bytes",
            )
        })?;
        let mut buf = Vec::with_capacity(8 + self.payload.len());
        buf.extend_from_slice(&len.to_le_bytes());
        buf.extend_from_slice(&self.checksum.to_le_bytes());
        buf.extend_from_slice(&self.payload);
        Ok(buf)
    }

    pub fn serialize<W: Write>(&self, writer: &mut W) -> std::io::Result<()> {
        let buf = self.to_bytes()?;
        writer.write_all(&buf)?;
        Ok(())
    }

    pub fn deserialize<R: Read>(reader: &mut R) -> std::io::Result<Option<Self>> {
        let mut len_bytes = [0u8; 4];
        let mut read = 0;
        while read < len_bytes.len() {
            match reader.read(&mut len_bytes[read..]) {
                Ok(0) => {
                    if read == 0 {
                        return Ok(None);
                    }
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "partial WAL length header",
                    ));
                }
                Ok(n) => read += n,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }
        let len = u32::from_le_bytes(len_bytes) as usize;

        let mut crc_bytes = [0u8; 4];
        reader.read_exact(&mut crc_bytes)?;
        let checksum = u32::from_le_bytes(crc_bytes);

        const MAX_INITIAL_CAPACITY: usize = 64 * 1024;
        let mut payload = Vec::with_capacity(len.min(MAX_INITIAL_CAPACITY));
        let bytes_read = reader.by_ref().take(len as u64).read_to_end(&mut payload)?;
        if bytes_read < len {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "partial WAL payload",
            ));
        }

        let entry = Self { payload, checksum };
        if !entry.verify() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "WAL checksum mismatch",
            ));
        }
        Ok(Some(entry))
    }
}
