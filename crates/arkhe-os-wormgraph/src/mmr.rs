use arkhe_os_core::types::ArkheHash;

pub struct MerkleMountainRange {
    leaves: Vec<ArkheHash>,
    hasher: blake3::Hasher,
}

impl Default for MerkleMountainRange {
    fn default() -> Self {
        Self::new()
    }
}

impl MerkleMountainRange {
    pub fn new() -> Self {
        Self {
            leaves: Vec::new(),
            hasher: blake3::Hasher::new(),
        }
    }

    /// Retorna uma visualização imutável das folhas acumuladas em ordem append-only.
    pub fn leaves(&self) -> &[ArkheHash] {
        &self.leaves
    }

    pub fn append(&mut self, hash: ArkheHash) {
        self.hasher.update(&hash.0);
        self.leaves.push(hash);
    }

    pub fn root_hash(&self) -> ArkheHash {
        ArkheHash(*self.hasher.finalize().as_bytes())
    }
}
