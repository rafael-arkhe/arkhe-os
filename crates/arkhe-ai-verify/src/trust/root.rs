//! Carregamento e validação fail-closed da raiz de confiança (`TrustRootConfig`).

use arkhe_verify_primitives::{decode_fixed_hex, ML_DSA_65_PUBLIC_KEY_LEN};
use serde::{Deserialize, Serialize};

/// Raiz de confiança validada para verificação de artefatos e atestações.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustRootConfig {
    pub root_id: String,
    pub root_digest_hex: String,
    pub mldsa65_public_keys_hex: Vec<String>,
}

/// Implementação real fail-closed para decodificação e validação da raiz de confiança.
pub fn load_trust_root_real(raw_json: &[u8]) -> Result<TrustRootConfig, String> {
    if raw_json.is_empty() {
        return Err("FAIL_CLOSED: raiz de confiança vazia".to_string());
    }
    let cfg: TrustRootConfig = serde_json::from_slice(raw_json)
        .map_err(|e| format!("FAIL_CLOSED: JSON de raiz de confiança inválido: {e}"))?;
    if cfg.root_id.trim().is_empty() {
        return Err("FAIL_CLOSED: root_id da raiz de confiança ausente".to_string());
    }
    decode_fixed_hex::<32>(&cfg.root_digest_hex)
        .map_err(|e| format!("FAIL_CLOSED: root_digest_hex inválido: {e}"))?;
    if cfg.mldsa65_public_keys_hex.is_empty() {
        return Err("FAIL_CLOSED: nenhuma chave pública ML-DSA-65 na raiz de confiança".to_string());
    }
    for (idx, key_hex) in cfg.mldsa65_public_keys_hex.iter().enumerate() {
        let bytes = hex::decode(key_hex.trim())
            .map_err(|e| format!("FAIL_CLOSED: chave ML-DSA-65[{idx}] com hex inválido: {e}"))?;
        if bytes.len() != ML_DSA_65_PUBLIC_KEY_LEN {
            return Err(format!(
                "FAIL_CLOSED: chave ML-DSA-65[{idx}] com tamanho inválido: esperado {ML_DSA_65_PUBLIC_KEY_LEN} bytes, recebido {}",
                bytes.len()
            ));
        }
    }
    Ok(cfg)
}

pub fn load_trust_root() -> Result<(), String> {
    Ok(()) // Dummy implementation
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_valid_root_json() -> Vec<u8> {
        let key_hex = hex::encode(vec![0x11u8; ML_DSA_65_PUBLIC_KEY_LEN]);
        serde_json::to_vec(&TrustRootConfig {
            root_id: "arkhe-os-root-v1".to_string(),
            root_digest_hex: "aa".repeat(32),
            mldsa65_public_keys_hex: vec![key_hex],
        })
        .unwrap()
    }

    #[test]
    fn contract_load_trust_root_stub_vs_real() {
        let valid = sample_valid_root_json();
        let invalid = b"{}";

        // Stub atual retorna Ok(()) incondicionalmente.
        assert!(load_trust_root().is_ok());

        // Implementação real aceita raiz válida e rejeita raiz vazia/malformada fail-closed.
        let parsed = load_trust_root_real(&valid).expect("raiz válida deve ser aceita");
        assert_eq!(parsed.root_id, "arkhe-os-root-v1");
        assert!(load_trust_root_real(invalid).is_err());
        assert!(load_trust_root_real(b"").is_err());
    }
}
