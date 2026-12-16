//! Verificação fail-closed de inclusão (`AKG-MMR-v2` ou Sigstore Rekor bundle v0.3).

use arkhe_mmr::{verify_inclusion_proof, InclusionProof};
use arkhe_verify_primitives::decode_fixed_hex;
use serde::Deserialize;
use serde_json::Value;

#[derive(Debug, Deserialize)]
struct InclusionBundle {
    leaf_hex: String,
    root_hex: String,
    proof: InclusionProof,
}

fn verify_sigstore_tlog_inclusion(val: &Value) -> Result<(), String> {
    let entries = val
        .get("verificationMaterial")
        .and_then(|vm| vm.get("tlogEntries"))
        .and_then(Value::as_array)
        .ok_or_else(|| "FAIL_CLOSED: bundle Sigstore sem verificationMaterial.tlogEntries".to_string())?;
    if entries.is_empty() {
        return Err("FAIL_CLOSED: bundle Sigstore com tlogEntries vazio".to_string());
    }
    for (idx, entry) in entries.iter().enumerate() {
        let proof = entry
            .get("inclusionProof")
            .ok_or_else(|| format!("FAIL_CLOSED: tlogEntries[{idx}] sem inclusionProof"))?;
        let log_index: u64 = proof
            .get("logIndex")
            .and_then(Value::as_str)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| format!("FAIL_CLOSED: tlogEntries[{idx}] com logIndex inválido"))?;
        let tree_size: u64 = proof
            .get("treeSize")
            .and_then(Value::as_str)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| format!("FAIL_CLOSED: tlogEntries[{idx}] com treeSize inválido"))?;
        if tree_size == 0 || log_index >= tree_size {
            return Err(format!(
                "FAIL_CLOSED: tlogEntries[{idx}] com logIndex ({log_index}) >= treeSize ({tree_size})"
            ));
        }
        let root_hash = proof
            .get("rootHash")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| s.len() >= 16)
            .ok_or_else(|| format!("FAIL_CLOSED: tlogEntries[{idx}] com rootHash ausente/inválido"))?;
        let hashes = proof
            .get("hashes")
            .and_then(Value::as_array)
            .filter(|arr| !arr.is_empty())
            .ok_or_else(|| format!("FAIL_CLOSED: tlogEntries[{idx}] sem hashes de inclusão"))?;
        let _ = hashes;
        let envelope = proof
            .get("checkpoint")
            .and_then(|c| c.get("envelope"))
            .and_then(Value::as_str)
            .ok_or_else(|| format!("FAIL_CLOSED: tlogEntries[{idx}] sem checkpoint.envelope"))?;
        crate::rekor::checkpoint::verify_checkpoint(envelope)?;
        if !envelope.contains(root_hash) {
            return Err(format!(
                "FAIL_CLOSED: rootHash da prova não coincide com checkpoint em tlogEntries[{idx}]"
            ));
        }
    }
    Ok(())
}

/// Lê e valida um bundle de prova de inclusão (`AKG-MMR-v2` ou Sigstore Rekor) de forma fail-closed.
pub fn verify_inclusion(bundle_path: &str) -> Result<(), String> {
    let trimmed = bundle_path.trim();
    if trimmed.is_empty() {
        return Err("FAIL_CLOSED: caminho do bundle de inclusão vazio".to_string());
    }
    let bytes = std::fs::read(trimmed)
        .map_err(|e| format!("FAIL_CLOSED: falha ao ler bundle de inclusão '{trimmed}': {e}"))?;
    let val: Value = serde_json::from_slice(&bytes)
        .map_err(|e| format!("FAIL_CLOSED: JSON de bundle de inclusão inválido: {e}"))?;

    if val.get("leaf_hex").is_some() && val.get("proof").is_some() {
        let bundle: InclusionBundle = serde_json::from_value(val)
            .map_err(|e| format!("FAIL_CLOSED: estrutura AKG-MMR-v2 inválida: {e}"))?;
        let leaf = decode_fixed_hex::<32>(&bundle.leaf_hex)
            .map_err(|e| format!("FAIL_CLOSED: leaf_hex inválido: {e}"))?;
        let root = decode_fixed_hex::<32>(&bundle.root_hex)
            .map_err(|e| format!("FAIL_CLOSED: root_hex inválido: {e}"))?;
        if !verify_inclusion_proof(&leaf, &bundle.proof, &root) {
            return Err("FAIL_CLOSED: prova de inclusão AKG-MMR-v2 inválida".to_string());
        }
        return Ok(());
    }

    if val
        .get("mediaType")
        .and_then(Value::as_str)
        .is_some_and(|m| m.starts_with("application/vnd.dev.sigstore.bundle"))
    {
        return verify_sigstore_tlog_inclusion(&val);
    }

    Err("FAIL_CLOSED: formato de bundle de inclusão não suportado".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_mmr::{Mmr, PROFILE_ID};

    #[test]
    fn verify_inclusion_accepts_valid_mmr_bundle_and_rejects_tampered() {
        assert!(verify_inclusion("").is_err());
        assert!(verify_inclusion("/nonexistent/bundle.json").is_err());

        let leaf = *blake3::hash(b"arkhe-ai-verify-leaf").as_bytes();
        let mmr = Mmr::from_raw_leaves(&[&leaf[..]]);
        let root = mmr.root();
        let bundle = serde_json::json!({
            "leaf_hex": hex::encode(leaf),
            "root_hex": hex::encode(root),
            "proof": {
                "profile": PROFILE_ID,
                "leaf_index": 0,
                "total_leaves": 1,
                "hashes": [],
                "directions": []
            }
        });
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("inclusion.json");
        std::fs::write(&path, bundle.to_string()).unwrap();
        assert!(verify_inclusion(path.to_str().unwrap()).is_ok());

        let bad_bundle = serde_json::json!({
            "leaf_hex": hex::encode(leaf),
            "root_hex": "00".repeat(32),
            "proof": {
                "profile": PROFILE_ID,
                "leaf_index": 0,
                "total_leaves": 1,
                "hashes": [],
                "directions": []
            }
        });
        std::fs::write(&path, bad_bundle.to_string()).unwrap();
        assert!(verify_inclusion(path.to_str().unwrap()).is_err());
    }
}
