//! Validação fail-closed de prova de inclusão Rekor / `AKG-MMR-v2`.

use arkhe_mmr::{verify_inclusion_proof as verify_mmr_proof, InclusionProof};
use arkhe_verify_primitives::decode_fixed_hex;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct RekorInclusionPayload {
    leaf_hex: String,
    root_hex: String,
    proof: InclusionProof,
}

/// Valida uma prova de inclusão serializada em JSON de forma fail-closed.
pub fn verify_inclusion_proof(proof: &str) -> Result<(), String> {
    let trimmed = proof.trim();
    if trimmed.is_empty() {
        return Err("FAIL_CLOSED: prova de inclusão Rekor vazia".to_string());
    }
    let payload: RekorInclusionPayload = serde_json::from_str(trimmed)
        .map_err(|e| format!("FAIL_CLOSED: JSON de prova de inclusão inválido: {e}"))?;
    let leaf = decode_fixed_hex::<32>(&payload.leaf_hex)
        .map_err(|e| format!("FAIL_CLOSED: leaf_hex inválido na prova: {e}"))?;
    let root = decode_fixed_hex::<32>(&payload.root_hex)
        .map_err(|e| format!("FAIL_CLOSED: root_hex inválido na prova: {e}"))?;
    if !verify_mmr_proof(&leaf, &payload.proof, &root) {
        return Err("FAIL_CLOSED: prova de inclusão criptográfica inválida".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_inclusion_proof_rejects_empty_and_malformed() {
        assert!(verify_inclusion_proof("").is_err());
        assert!(verify_inclusion_proof("{}").is_err());
    }
}
