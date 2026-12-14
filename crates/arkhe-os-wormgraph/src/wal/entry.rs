use std::io::{Read, Write};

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
        let mut crc = 0xFFFFFFFFu32;
        for &byte in data {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0x82F63B78 & mask);
            }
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
