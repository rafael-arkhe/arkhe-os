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
    /// Hash BLAKE3 esperado do artefato (opcional; se presente, valida integridade no Gate 1).
    pub expected_blake3: Option<[u8; 32]>,
    /// Chave pública Ed25519 (32 bytes) para verificação estrita via `arkhe-verify-primitives`.
    pub ed25519_public_key: Option<[u8; 32]>,
    /// Chave pública ML-DSA-65 (FIPS 204) para verificação via `arkhe-verify-primitives`.
    pub mldsa65_public_key: Option<Vec<u8>>,
    /// Contexto FIPS 204 (deve pertencer ao catálogo canônico de `arkhe-verify-primitives`).
    pub fips204_context: Option<Vec<u8>>,
}

/// Stub legado a ser restringido no commit 4/4.
pub async fn verify_artifact_stub(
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

/// Verificação real e fail-closed de artefatos de modelo de IA delegando criptografia a `arkhe-verify-primitives`.
pub async fn verify_artifact_real(
    path: &Path,
    sig: Option<&[u8]>,
    anchor: &TrustAnchor,
) -> Result<VerifyResult, String> {
    let bytes = std::fs::read(path)
        .map_err(|e| format!("FAIL_CLOSED: não foi possível ler artefato {}: {e}", path.display()))?;

    let gate0 = if bytes.is_empty() {
        ArkheStatus::Failed
    } else {
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase());
        let header_ok = match ext.as_deref() {
            Some("safetensors") => safetensors::verify_safetensors_header(&bytes).is_ok(),
            Some("gguf") => gguf::verify_gguf_header(&bytes).is_ok(),
            Some("onnx") => onnx::verify_onnx_header(&bytes).is_ok(),
            _ => true,
        };
        if header_ok {
            ArkheStatus::Verified
        } else {
            ArkheStatus::Failed
        }
    };

    let gate1 = if gate0 == ArkheStatus::Failed {
        ArkheStatus::Failed
    } else {
        let digest = arkhe_verify_primitives::blake3_bytes(&bytes);
        match anchor.expected_blake3 {
            Some(expected) if digest != expected => ArkheStatus::Failed,
            _ => ArkheStatus::Verified,
        }
    };

    let gate2 = match sig {
        None => ArkheStatus::Nonexistent,
        Some(sig_bytes) => {
            if sig_bytes.is_empty() || gate0 == ArkheStatus::Failed {
                ArkheStatus::Failed
            } else if let Some(pk) = anchor.mldsa65_public_key.as_deref() {
                let ctx = anchor
                    .fips204_context
                    .as_deref()
                    .unwrap_or(arkhe_verify_primitives::Fips204Context::ReceiptEnvelopeV1.as_bytes());
                match arkhe_verify_primitives::verify_ml_dsa_65_with_context_bytes(
                    &bytes, sig_bytes, pk, ctx,
                ) {
                    Ok(()) => ArkheStatus::Verified,
                    Err(_) => ArkheStatus::Failed,
                }
            } else if let Some(pk) = anchor.ed25519_public_key.as_ref() {
                match arkhe_verify_primitives::verify_ed25519_strict(&bytes, sig_bytes, pk) {
                    Ok(()) => ArkheStatus::Verified,
                    Err(_) => ArkheStatus::Failed,
                }
            } else {
                // Assinatura fornecida sem chave pública de âncora de confiança configurada: fail-closed.
                ArkheStatus::Failed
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

    async fn assert_verify_artifact_contract<F, Fut>(
        name: &str,
        verifier: F,
        expect_fail_closed: bool,
    ) where
        F: Fn(std::path::PathBuf, Option<Vec<u8>>, super::TrustAnchor) -> Fut,
        Fut: std::future::Future<Output = Result<super::VerifyResult, String>>,
    {
        let dir = tempfile::tempdir().unwrap();
        let corrupt = dir.path().join("broken.safetensors");
        std::fs::write(&corrupt, b"bad").unwrap();

        let res = verifier(
            corrupt,
            Some(b"assinatura-invalida".to_vec()),
            super::TrustAnchor::default(),
        )
        .await
        .unwrap();
        if expect_fail_closed {
            assert_eq!(
                res.status,
                super::ArkheStatus::Failed,
                "{name} deveria falhar fechado para artefato/assinatura inválidos"
            );
            assert_eq!(res.gates[0].status, super::ArkheStatus::Failed);
            assert_eq!(res.gates[2].status, super::ArkheStatus::Failed);
        } else {
            assert_eq!(
                res.status,
                super::ArkheStatus::Partial,
                "stub {name} retorna Partial fixo mesmo com entrada inválida"
            );
        }
    }

    #[tokio::test]
    async fn contract_verify_artifact_parametrizado_stub_vs_real() {
        assert_verify_artifact_contract(
            "stub",
            |p, s, a| async move { super::verify_artifact_stub(&p, s.as_deref(), &a).await },
            false,
        )
        .await;
        assert_verify_artifact_contract(
            "real",
            |p, s, a| async move { super::verify_artifact(&p, s.as_deref(), &a).await },
            true,
        )
        .await;
    }
}
