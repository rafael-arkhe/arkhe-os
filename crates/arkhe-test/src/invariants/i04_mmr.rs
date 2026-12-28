//! I-04 — MMR append-only: Receipt streams are append-only and locally sealed (MobileWER).
//! Falsificador: Remover ou reordenar registro no MMR => Operação detectada como corrupção/violação.

use crate::harness::falsifier::{FalsifierResult, InvariantId};
use arkhe_os_core::types::ArkheHash;
use arkhe_os_wormgraph::mmr::MerkleMountainRange;

#[derive(Debug, Clone)]
pub struct MobileWerRecord {
    pub sequence: u64,
    pub session_id: [u8; 16],
    pub payload_hash: ArkheHash,
}

impl MobileWerRecord {
    pub fn entry_hash(&self) -> ArkheHash {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"arkhe-mobile-wer-v1:");
        hasher.update(&self.sequence.to_be_bytes());
        hasher.update(&self.session_id);
        hasher.update(&self.payload_hash.0);
        ArkheHash(*hasher.finalize().as_bytes())
    }
}

pub struct WerStream {
    records: Vec<MobileWerRecord>,
    pub mmr: MerkleMountainRange,
}

impl WerStream {
    pub fn new() -> Self {
        Self {
            records: Vec::new(),
            mmr: MerkleMountainRange::new(),
        }
    }

    pub fn append(&mut self, record: MobileWerRecord) -> Result<ArkheHash, &'static str> {
        if let Some(last) = self.records.last() {
            if record.sequence != last.sequence + 1 {
                return Err("Sequência MobileWER deve ser estritamente sequencial append-only");
            }
        } else if record.sequence != 0 {
            return Err("Primeiro registro MobileWER deve ter sequência 0");
        }

        let leaf_hash = record.entry_hash();
        self.records.push(record);
        self.mmr.append(leaf_hash);
        Ok(self.mmr.root_hash())
    }

    pub fn verify_integrity(&self, expected_root: &ArkheHash) -> bool {
        let root = self.mmr.root_hash();
        root == *expected_root
    }
}

impl Default for WerStream {
    fn default() -> Self {
        Self::new()
    }
}

pub fn run_test_i04() -> FalsifierResult {
    let mut stream = WerStream::new();
    let r0 = MobileWerRecord {
        sequence: 0,
        session_id: [0u8; 16],
        payload_hash: ArkheHash([1u8; 32]),
    };
    let r1 = MobileWerRecord {
        sequence: 1,
        session_id: [0u8; 16],
        payload_hash: ArkheHash([2u8; 32]),
    };
    let r2 = MobileWerRecord {
        sequence: 2,
        session_id: [0u8; 16],
        payload_hash: ArkheHash([3u8; 32]),
    };

    stream.append(r0).unwrap();
    stream.append(r1).unwrap();
    let root = stream.append(r2).unwrap();

    let valid_ok = stream.verify_integrity(&root);

    // Falsificador 1: Tentar append fora de ordem ou pulando sequência
    let bad_record = MobileWerRecord {
        sequence: 5,
        session_id: [0u8; 16],
        payload_hash: ArkheHash([4u8; 32]),
    };
    let f1_sequence_rejected = stream.append(bad_record).is_err();

    // Falsificador 2: Remover/adulterar uma folha no MMR
    let mut tampered_mmr = MerkleMountainRange::new();
    // Inserir apenas duas folhas em vez de três (simulando remoção de folha)
    for leaf in &stream.mmr.leaves()[0..2] {
        tampered_mmr.append(leaf.clone());
    }
    let f2_root_divergence = tampered_mmr.root_hash() != root;

    FalsifierResult::evaluate(
        InvariantId::I04,
        valid_ok,
        f1_sequence_rejected && f2_root_divergence,
        "Remoção ou reordenação de MobileWER na MMR altera a raiz ou quebra sequência",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn reference_mmr_root(leaves: &[ArkheHash]) -> ArkheHash {
        if leaves.is_empty() {
            return ArkheHash::from_bytes(&[]);
        }
        let mut combined = Vec::with_capacity(leaves.len() * 32);
        for leaf in leaves {
            combined.extend_from_slice(&leaf.0);
        }
        ArkheHash::from_bytes(&combined)
    }

    #[test]
    fn test_i04_falsifier() {
        let res = run_test_i04();
        assert!(res.passed);
    }

    #[test]
    fn test_i04_mmr_incremental_root_parity() {
        let mut mmr = MerkleMountainRange::new();
        assert!(mmr.leaves().is_empty());
        assert_eq!(
            mmr.root_hash(),
            reference_mmr_root(&[]),
            "MMR vazio deve produzir o mesmo digest BLAKE3 de entrada vazia"
        );

        let mut expected_leaves = Vec::new();
        for i in 0u64..64 {
            let leaf = ArkheHash::from_bytes(&i.to_be_bytes());
            mmr.append(leaf.clone());
            expected_leaves.push(leaf);

            let first_root = mmr.root_hash();
            let repeated_root = mmr.root_hash();
            assert_eq!(
                first_root, repeated_root,
                "chamadas repetidas a root_hash() devem ser idempotentes na folha {i}"
            );
            assert_eq!(
                first_root,
                reference_mmr_root(&expected_leaves),
                "paridade bit-a-bit de root_hash() violada após {i} appends"
            );
            assert_eq!(mmr.leaves(), expected_leaves.as_slice());
        }
    }

    #[test]
    fn test_i04_mmr_linear_budget_4096() {
        const N: usize = 4096;
        let leaves: Vec<ArkheHash> = (0..N)
            .map(|i| ArkheHash::from_bytes(&(i as u64).to_be_bytes()))
            .collect();

        let mut mmr = MerkleMountainRange::new();
        let start = Instant::now();
        let mut last_root = mmr.root_hash();
        for leaf in &leaves {
            mmr.append(leaf.clone());
            last_root = mmr.root_hash();
        }
        let elapsed = start.elapsed();

        assert_eq!(mmr.leaves().len(), N);
        assert_eq!(
            last_root,
            reference_mmr_root(&leaves),
            "raiz final após {N} appends incrementais deve ter paridade exata com o hash direto das folhas"
        );
        // Com complexidade O(N) (O(1) por append/root_hash), N=4096 conclui em < 1 ms no perfil de teste;
        // uma regressão quadrática O(N²) copia e re-hasheia ~256 MiB (~190 ms) e viola este orçamento.
        assert!(
            elapsed < Duration::from_millis(50),
            "orçamento linear violado para N={N} appends + root_hash(): {elapsed:?} (esperado < 50ms)"
        );
    }

    #[test]
    fn test_i04_mmr_root_hash_linear_parity() {
        let mut mmr = MerkleMountainRange::new();
        assert_eq!(
            mmr.root_hash(),
            ArkheHash::from_bytes(&[]),
            "MMR vazia deve produzir o mesmo hash que ArkheHash::from_bytes(&[])"
        );
        // Chamadas repetidas sem mutação devem ser idempotentes.
        assert_eq!(mmr.root_hash(), ArkheHash::from_bytes(&[]));

        // 64 folhas * 32 bytes = 2048 bytes, cobrindo a fronteira de chunk de 1024 bytes do BLAKE3.
        let mut concatenated = Vec::with_capacity(64 * 32);
        for i in 0u64..64 {
            let leaf = ArkheHash::from_bytes(&i.to_be_bytes());
            concatenated.extend_from_slice(&leaf.0);
            mmr.append(leaf);

            let expected = ArkheHash::from_bytes(&concatenated);
            let actual = mmr.root_hash();
            assert_eq!(
                actual, expected,
                "divergência de paridade linear na folha {i}"
            );
            // Verifica idempotência de root_hash() sem consumir o estado interno.
            assert_eq!(
                mmr.root_hash(),
                actual,
                "root_hash() deve ser idempotente em leituras consecutivas (folha {i})"
            );
        }
    }
}
