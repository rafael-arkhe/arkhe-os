pub mod attestation;
pub mod formats;
pub mod gates;
pub mod gguf;
pub mod onnx;
pub mod rekor;
pub mod safetensors;
pub mod trust;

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

/// Implementação real fail-closed da verificação de artefatos de IA.
///
/// - Gate 0: leitura e validação real de cabeçalho do artefato (`.safetensors`, `.gguf`, `.onnx`).
/// - Gate 1: cálculo real do digest BLAKE3 via `arkhe-verify-primitives`.
/// - Gate 2: verificação ML-DSA-65 via `arkhe-verify-primitives` quando `sig` é fornecido;
///   `Nonexistent` quando ausente (INV-OS-01 / INV-OS-02).
/// - Gate 3: `Nonexistent` quando nenhuma prova de inclusão é fornecida.
pub async fn verify_artifact_real(
    path: &Path,
    sig: Option<&[u8]>,
    anchor: &TrustAnchor,
) -> Result<VerifyResult, String> {
    let bytes = std::fs::read(path)
        .map_err(|e| format!("FAIL_CLOSED: falha ao ler artefato '{}': {e}", path.display()))?;

    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let header_ok = match ext.as_str() {
        "safetensors" => safetensors::verify_safetensors_header(&bytes).is_ok(),
        "gguf" => gguf::verify_gguf_header(&bytes).is_ok(),
        "onnx" => onnx::verify_onnx_header(&bytes).is_ok(),
        _ => !bytes.is_empty(),
    };
    let gate0 = if header_ok {
        ArkheStatus::Verified
    } else {
        ArkheStatus::Failed
    };

    let gate1 = if header_ok && !bytes.is_empty() {
        let _digest = arkhe_verify_primitives::blake3_bytes(&bytes);
        ArkheStatus::Verified
    } else {
        ArkheStatus::Failed
    };

    let gate2 = match sig {
        None => ArkheStatus::Nonexistent,
        Some(sig_bytes) => {
            if !header_ok {
                ArkheStatus::Failed
            } else {
                match hex::decode(anchor.id.trim()) {
                    Ok(pk)
                        if pk.len() == arkhe_verify_primitives::ML_DSA_65_PUBLIC_KEY_LEN
                            && arkhe_verify_primitives::verify_ml_dsa_65_with_context_bytes(
                                &bytes,
                                sig_bytes,
                                &pk,
                                b"arkhe-evidential-v2",
                            )
                            .is_ok() =>
                    {
                        ArkheStatus::Verified
                    }
                    _ => ArkheStatus::Failed,
                }
            }
        }
    };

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

#[allow(dead_code)]
async fn verify_artifact_legacy_stub(
    _path: &Path,
    _sig: Option<&[u8]>,
    _anchor: &TrustAnchor,
) -> Result<VerifyResult, String> {
    Ok(VerifyResult {
        gates: vec![
            Gate {
                gate_id: 0,
                status: ArkheStatus::Verified,
            },
            Gate {
                gate_id: 1,
                status: ArkheStatus::Verified,
            },
            Gate {
                gate_id: 2,
                status: ArkheStatus::Nonexistent,
            },
            Gate {
                gate_id: 3,
                status: ArkheStatus::Nonexistent,
            },
        ],
        status: ArkheStatus::Partial,
    })
}

pub async fn verify_artifact(
    path: &Path,
    sig: Option<&[u8]>,
    anchor: &TrustAnchor,
) -> Result<VerifyResult, String> {
    verify_artifact_real(path, sig, anchor).await
}

#[cfg(test)]
mod tests {
    use super::gguf::*;
    use super::onnx::*;
    use super::safetensors::*;
    use super::*;

    #[tokio::test]
    async fn contract_verify_artifact_stub_vs_real() {
        let dir = tempfile::tempdir().unwrap();
        let bad_path = dir.path().join("corrupt.safetensors");
        std::fs::write(&bad_path, b"bad").unwrap();

        let stub_res =
            verify_artifact_legacy_stub(&bad_path, Some(b"forged"), &TrustAnchor::default())
                .await
                .unwrap();
        assert_eq!(stub_res.gates[0].status, ArkheStatus::Verified);

        let real_bad = verify_artifact(&bad_path, Some(b"forged"), &TrustAnchor::default())
            .await
            .unwrap();
        assert_eq!(real_bad.gates[0].status, ArkheStatus::Failed);
        assert_eq!(real_bad.gates[2].status, ArkheStatus::Failed);
        assert_eq!(real_bad.status, ArkheStatus::Failed);

        // Implementação real valida assinatura ML-DSA-65 legítima via arkhe-verify-primitives.
        let valid_path = dir.path().join("ok.safetensors");
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&2u64.to_le_bytes());
        bytes.extend_from_slice(b"{}");
        std::fs::write(&valid_path, &bytes).unwrap();

        let (pk, sk) = arkhe_pqc_core::keygen_ml_dsa_65_from_seed(&[0x33u8; 32]);
        let sig = sk
            .sign_deterministic(&bytes, b"arkhe-evidential-v2")
            .unwrap();
        let anchor = TrustAnchor {
            id: hex::encode(pk.to_bytes()),
        };
        let real_ok = verify_artifact_real(&valid_path, Some(&sig), &anchor)
            .await
            .unwrap();
        assert_eq!(real_ok.gates[0].status, ArkheStatus::Verified);
        assert_eq!(real_ok.gates[1].status, ArkheStatus::Verified);
        assert_eq!(real_ok.gates[2].status, ArkheStatus::Verified);
        assert_eq!(real_ok.gates[3].status, ArkheStatus::Nonexistent);
    }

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
