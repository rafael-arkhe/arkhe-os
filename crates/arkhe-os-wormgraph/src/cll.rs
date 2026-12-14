#![deny(missing_docs)]
#![deny(unsafe_code)]
#![warn(missing_debug_implementations)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

//! Adoção do Checkpointed Local Log (CLL) para o WormGraph.
//!
//! ## Âncora
//!
//! `draft-mih-scitt-checkpointed-local-log-00` (IETF, Agosto 2026):
//! *"a producer-operated append-only log, built on the Merkle Mountain
//! Range structure, together with a small signed checkpoint that commits
//! to the log's entire history."*
//!
//! ## Invariantes
//!
//! - `INV-CLL-01`: Checkpoint commite o tamanho e a raiz do MMR
//! - `INV-CLL-02`: Checkpoint é assinado com Ed25519
//! - `INV-CLL-03`: Consistência entre checkpoints é verificável
//! - `INV-CLL-04`: Checkpoint é registável num Transparency Service externo

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::MmrState;

/// Contrato de costura para verificação criptográfica de assinaturas de checkpoint (`INV-CLL-02`).
pub trait SignatureVerifier {
    /// Verifica `sig` sobre `payload` usando a chave pública Ed25519 `pk`.
    fn verify(&self, pk: &[u8; 32], payload: &[u8], sig: &[u8; 64]) -> bool;
}

/// Checkpoint CLL.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Checkpoint {
    /// Log identity: (producer identity, log identifier).
    pub log_identity: String,
    /// Tamanho do log no momento do checkpoint.
    pub tree_size: u64,
    /// Raiz do MMR (bagged root).
    pub root: [u8; 32],
    /// Timestamp Unix (segundos).
    pub timestamp: u64,
    /// Assinatura Ed25519 do checkpoint (usamos Vec em vez de [u8; 64] porque Serde nao implementa traits para arrays grandes por omissao no 1.0 sem features extras).
    pub signature: Option<Vec<u8>>,
    /// Chave pública do assinante.
    pub public_key: Option<[u8; 32]>,
}

impl Checkpoint {
    /// Cria um checkpoint a partir do estado MMR actual.
    #[must_use]
    pub fn from_mmr(log_identity: impl Into<String>, mmr: &MmrState, timestamp: u64) -> Self {
        Self {
            log_identity: log_identity.into(),
            tree_size: mmr.size,
            root: mmr.bagged_root(),
            timestamp,
            signature: None,
            public_key: None,
        }
    }

    /// Devolve os bytes do payload a assinar (sem a assinatura).
    #[must_use]
    pub fn signing_payload(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(128);
        buf.extend_from_slice(b"arkhe-cll-checkpoint-v1");
        buf.extend_from_slice(&(self.log_identity.len() as u64).to_le_bytes());
        buf.extend_from_slice(self.log_identity.as_bytes());
        buf.extend_from_slice(&self.tree_size.to_le_bytes());
        buf.extend_from_slice(&self.root);
        buf.extend_from_slice(&self.timestamp.to_le_bytes());
        buf
    }

    /// Verifica a assinatura do checkpoint (`INV-CLL-02`).
    #[must_use]
    pub fn verify_signature(&self) -> bool {
        match (&self.signature, self.public_key) {
            (Some(sig), Some(pk)) if sig.len() == 64 => {
                let payload = self.signing_payload();
                let mut sig_arr = [0u8; 64];
                sig_arr.copy_from_slice(sig);
                verify_ed25519(&pk, &payload, &sig_arr)
            }
            _ => false,
        }
    }

    /// Verifica a assinatura do checkpoint usando um verificador injetado (`INV-CLL-02`).
    #[must_use]
    pub fn verify_signature_with<V: SignatureVerifier + ?Sized>(&self, verifier: &V) -> bool {
        match (&self.signature, self.public_key) {
            (Some(sig), Some(pk)) if sig.len() == 64 => {
                let payload = self.signing_payload();
                let mut sig_arr = [0u8; 64];
                sig_arr.copy_from_slice(sig);
                verifier.verify(&pk, &payload, &sig_arr)
            }
            _ => false,
        }
    }
}

/// Prova de consistência entre dois checkpoints (`INV-CLL-03`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConsistencyProof {
    /// Tamanho antigo.
    pub old_size: u64,
    /// Tamanho novo.
    pub new_size: u64,
    /// Picos do log antigo.
    pub old_peaks: Vec<[u8; 32]>,
    /// Prova de inclusão de cada pico antigo no novo MMR.
    pub inclusion_proofs: Vec<Vec<[u8; 32]>>,
}

impl ConsistencyProof {
    /// Verifica que o log antigo é prefixo do log novo.
    ///
    /// # Errors
    ///
    /// Devolve `false` se qualquer pico antigo não estiver incluído no novo.
    #[must_use]
    pub fn verify(&self, new_peaks: &[[u8; 32]]) -> bool {
        if self.old_peaks.len() != self.inclusion_proofs.len() {
            return false;
        }
        for (peak, proof) in self.old_peaks.iter().zip(self.inclusion_proofs.iter()) {
            if !verify_inclusion(peak, proof, new_peaks) {
                return false;
            }
        }
        true
    }
}

fn verify_ed25519(pk: &[u8; 32], payload: &[u8], sig: &[u8; 64]) -> bool {
    // Implementação real usa ed25519-dalek.
    // Substitui o antigo // Stub honesto: sem chave carregada, não verifica.
    let Ok(verifying_key) = VerifyingKey::from_bytes(pk) else {
        return false;
    };
    let signature = Signature::from_bytes(sig);
    verifying_key.verify_strict(payload, &signature).is_ok()
}

fn verify_inclusion(_peak: &[u8; 32], _proof: &[[u8; 32]], _new_peaks: &[[u8; 32]]) -> bool {
    // Fail-closed: verificação de caminho Merkle em ConsistencyProof está fora do escopo do Item #12.
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inv_cll_01_checkpoint_commits_size_and_root() {
        let mut mmr = MmrState::empty();
        mmr.append([0xAA; 32]).unwrap();
        mmr.append([0xBB; 32]).unwrap();

        let cp = Checkpoint::from_mmr("arkhe:test", &mmr, 1_700_000_000);
        assert_eq!(cp.tree_size, mmr.size);
        assert_eq!(cp.root, mmr.bagged_root());
    }

    #[test]
    fn inv_cll_02_unsigned_checkpoint_fails_verification() {
        let mmr = MmrState::empty();
        let cp = Checkpoint::from_mmr("arkhe:test", &mmr, 1_700_000_000);
        assert!(!cp.verify_signature());
    }

    #[test]
    fn inv_cll_04_checkpoint_serializes() {
        let mmr = MmrState::empty();
        let cp = Checkpoint::from_mmr("arkhe:test", &mmr, 1_700_000_000);
        let json = serde_json::to_string(&cp).unwrap();
        assert!(json.contains("arkhe:test"));
        assert!(json.contains("tree_size"));
    }

    struct Ed25519DalekTestVerifier;

    impl SignatureVerifier for Ed25519DalekTestVerifier {
        fn verify(&self, pk: &[u8; 32], payload: &[u8], sig: &[u8; 64]) -> bool {
            let Ok(verifying_key) = ed25519_dalek::VerifyingKey::from_bytes(pk) else {
                return false;
            };
            let signature = ed25519_dalek::Signature::from_bytes(sig);
            verifying_key.verify_strict(payload, &signature).is_ok()
        }
    }

    #[test]
    fn inv_cll_02_seam_real_ed25519_signing_key_verifies_and_rejects_tampering() {
        use ed25519_dalek::{Signer, SigningKey};

        let mut mmr = MmrState::empty();
        mmr.append([0xAA; 32]).unwrap();
        mmr.append([0xBB; 32]).unwrap();

        let signing_key = SigningKey::from_bytes(&[0x42; 32]);
        let mut cp = Checkpoint::from_mmr("arkhe:seam", &mmr, 1_700_000_200);
        let signature = signing_key.sign(&cp.signing_payload());
        cp.signature = Some(signature.to_bytes().to_vec());
        cp.public_key = Some(signing_key.verifying_key().to_bytes());

        // Seam real com ed25519-dalek aceita assinatura válida.
        assert!(cp.verify_signature_with(&Ed25519DalekTestVerifier));
        assert!(cp.verify_signature());

        // Checkpoint adulterado deve ser rejeitado.
        let mut tampered_root = cp.clone();
        tampered_root.root[0] ^= 0xFF;
        assert!(!tampered_root.verify_signature_with(&Ed25519DalekTestVerifier));
        assert!(!tampered_root.verify_signature());

        let mut tampered_size = cp.clone();
        tampered_size.tree_size += 1;
        assert!(!tampered_size.verify_signature_with(&Ed25519DalekTestVerifier));
        assert!(!tampered_size.verify_signature());

        // Chave pública diferente deve ser rejeitada.
        let wrong_key = SigningKey::from_bytes(&[0x99; 32]);
        let mut wrong_pk = cp.clone();
        wrong_pk.public_key = Some(wrong_key.verifying_key().to_bytes());
        assert!(!wrong_pk.verify_signature_with(&Ed25519DalekTestVerifier));
        assert!(!wrong_pk.verify_signature());

        // Assinatura zerada deve ser rejeitada.
        let mut zero_sig = cp.clone();
        zero_sig.signature = Some(vec![0u8; 64]);
        assert!(!zero_sig.verify_signature_with(&Ed25519DalekTestVerifier));
        assert!(!zero_sig.verify_signature());
    }
}
