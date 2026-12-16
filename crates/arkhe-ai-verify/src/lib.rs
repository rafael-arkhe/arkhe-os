pub mod attestation;
pub mod formats;
pub mod gates;
pub mod gguf;
pub mod onnx;
pub mod rekor;
pub mod safetensors;
pub mod trust;

use arkhe_verify_primitives::{
    blake3_bytes, decode_and_verify_receipt_envelope, decode_fixed_hex, sha256_bytes,
    verify_ed25519_strict, verify_ml_dsa_65, Fips204Context, SuitePolicy, ED25519_PUBLIC_KEY_LEN,
    ED25519_SIGNATURE_LEN, ML_DSA_65_PUBLIC_KEY_LEN, ML_DSA_65_SIGNATURE_LEN,
};
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ArkheStatus {
    Verified,
    Partial,
    Failed,
    Nonexistent,
    Pending,
    Blocked,
}

#[derive(Debug, Clone)]
pub struct Gate {
    pub gate_id: u8,
    pub status: ArkheStatus,
}

#[derive(Debug, Clone)]
pub struct VerifyResult {
    pub gates: Vec<Gate>,
    pub status: ArkheStatus,
}

#[derive(Debug, Default, Clone)]
pub struct TrustAnchor {
    pub id: String,
}

fn verify_header_for_path(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if bytes.is_empty() {
        return Err("FAIL_CLOSED: artefato vazio".into());
    }
    match path.extension().and_then(|e| e.to_str()) {
        Some("safetensors") => {
            safetensors::verify_safetensors_header(bytes).map_err(|e| format!("{e:?}"))
        }
        Some("gguf") => gguf::verify_gguf_header(bytes).map_err(|e| format!("{e:?}")),
        Some("onnx") => onnx::verify_onnx_header(bytes).map_err(|e| format!("{e:?}")),
        _ => Ok(()),
    }
}

fn verify_signature_unified(
    artifact: &[u8],
    sig: &[u8],
    anchor: &TrustAnchor,
) -> Result<(), String> {
    if sig.is_empty() {
        return Err("FAIL_CLOSED: assinatura vazia".into());
    }

    // 1. Tenta decodificar e verificar como envelope de recibo canônico (ML-DSA-65 estrito)
    if decode_and_verify_receipt_envelope(sig, artifact, &SuitePolicy::mldsa65_only()).is_ok() {
        return Ok(());
    }

    // 2. Tenta verificar como assinatura Ed25519 usando a chave hex do TrustAnchor
    if sig.len() == ED25519_SIGNATURE_LEN {
        if let Ok(pk) = decode_fixed_hex::<ED25519_PUBLIC_KEY_LEN>(&anchor.id) {
            let sig_arr: [u8; ED25519_SIGNATURE_LEN] = sig
                .try_into()
                .map_err(|_| "FAIL_CLOSED: assinatura Ed25519 com tamanho inválido".to_string())?;
            return verify_ed25519_strict(artifact, &sig_arr, &pk)
                .map_err(|e| format!("FAIL_CLOSED: assinatura Ed25519 rejeitada: {e}"));
        }
    }

    // 3. Tenta verificar como assinatura ML-DSA-65 usando a chave hex do TrustAnchor
    if sig.len() == ML_DSA_65_SIGNATURE_LEN {
        if let Ok(pk) = decode_fixed_hex::<ML_DSA_65_PUBLIC_KEY_LEN>(&anchor.id) {
            return verify_ml_dsa_65(artifact, sig, &pk, Fips204Context::AfirV2)
                .map_err(|e| format!("FAIL_CLOSED: assinatura ML-DSA-65 rejeitada: {e}"));
        }
    }

    Err("FAIL_CLOSED: assinatura inválida ou âncora de confiança incompatível".into())
}

pub async fn verify_artifact(
    path: &Path,
    sig: Option<&[u8]>,
    anchor: &TrustAnchor,
) -> Result<VerifyResult, String> {
    let artifact_bytes = std::fs::read(path)
        .map_err(|e| format!("FAIL_CLOSED: falha ao ler artefato '{}': {e}", path.display()))?;

    // Gate 0: validação estrutural do cabeçalho do formato de modelo
    let gate0 = if verify_header_for_path(path, &artifact_bytes).is_ok() {
        ArkheStatus::Verified
    } else {
        ArkheStatus::Failed
    };

    // Gate 1: cálculo determinístico de integridade (SHA-256 + BLAKE3 via arkhe-verify-primitives)
    let _sha256 = sha256_bytes(&artifact_bytes);
    let _blake3 = blake3_bytes(&artifact_bytes);
    let gate1 = if !artifact_bytes.is_empty() && gate0 == ArkheStatus::Verified {
        ArkheStatus::Verified
    } else {
        ArkheStatus::Failed
    };

    // Gate 2: verificação criptográfica fail-closed delegada a arkhe-verify-primitives
    let gate2 = match sig {
        None => ArkheStatus::Nonexistent,
        Some(sig_bytes) => match verify_signature_unified(&artifact_bytes, sig_bytes, anchor) {
            Ok(()) => ArkheStatus::Verified,
            Err(_) => ArkheStatus::Failed,
        },
    };

    // Gate 3: prova de transparência externa (não fornecida nesta chamada)
    let gate3 = ArkheStatus::Nonexistent;

    let gates = vec![
        Gate {
            gate_id: 0,
            status: gate0,
        },
        Gate {
            gate_id: 1,
            status: gate1,
        },
        Gate {
            gate_id: 2,
            status: gate2,
        },
        Gate {
            gate_id: 3,
            status: gate3,
        },
    ];

    let status = if gates.iter().any(|g| g.status == ArkheStatus::Failed) {
        ArkheStatus::Failed
    } else if gates.iter().all(|g| g.status == ArkheStatus::Verified) {
        ArkheStatus::Verified
    } else {
        ArkheStatus::Partial
    };

    Ok(VerifyResult { gates, status })
}

#[cfg(test)]
mod tests {
    use super::gguf::*;
    use super::onnx::*;
    use super::safetensors::*;

    #[test]
    fn test_ai_verify() {
        assert!(verify_gguf_header(b"GGUF_data").is_ok());
        assert!(verify_gguf_header(b"invalid").is_err());

        assert!(verify_onnx_header(b"onnx_model_bytes").is_ok());
        assert!(verify_onnx_header(b"").is_err());

        // Header length = 8 bytes
        let mut st_data = vec![0u8; 16];
        st_data[0] = 8;
        assert!(verify_safetensors_header(&st_data).is_ok());
        assert!(verify_safetensors_header(b"short").is_err());
    }
}
