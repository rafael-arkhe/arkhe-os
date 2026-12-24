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

pub async fn verify_artifact(
    path: &Path,
    _sig: Option<&[u8]>,
    _anchor: &TrustAnchor,
) -> Result<VerifyResult, String> {
    let filename = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default();
    let bytes = std::fs::read(path).map_err(|err| {
        format!(
            "FAIL_CLOSED: falha ao ler artefato '{}': {err}",
            path.display()
        )
    })?;

    arkhe_os_core::formats::inspect_artifact_bytes(filename, &bytes)
        .map_err(|err| err.to_string())?;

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

    #[test]
    fn pytorch_lightning_rejects_pickle_magic_and_extension_fail_closed() {
        let dir = tempfile::tempdir().unwrap();

        // Magic bytes de Pickle protocolo 2 antes aceitos pelo fallback permissivo
        let disguised = dir.path().join("checkpoint.ckpt");
        std::fs::write(&disguised, b"\x80\x02\x8a\x0a\x00\x00").unwrap();
        assert!(matches!(
            crate::formats::pytorch_lightning::parse(&disguised),
            Err(crate::formats::VerifyError::ForbiddenFormat(_))
        ));

        // Extensão .pkl explícita
        let pkl_path = dir.path().join("weights.pkl");
        std::fs::write(&pkl_path, b"PK\x03\x04clean").unwrap();
        assert!(matches!(
            crate::formats::pytorch_lightning::parse(&pkl_path),
            Err(crate::formats::VerifyError::ForbiddenFormat(_))
        ));
    }

    #[tokio::test]
    async fn verify_artifact_rejects_disguised_pickle_and_invalid_portable_formats() {
        let dir = tempfile::tempdir().unwrap();
        let anchor = crate::TrustAnchor::default();

        // Pickle protocolo 4 disfarçado como .safetensors
        let disguised = dir.path().join("model.safetensors");
        std::fs::write(
            &disguised,
            b"\x80\x04\x95\x05\x00\x00\x00\x00\x00\x00\x00}\x94.",
        )
        .unwrap();
        let err = crate::verify_artifact(&disguised, None, &anchor)
            .await
            .expect_err("pickle disfarçado deve ser bloqueado");
        assert!(err.contains("FAIL_CLOSED"));

        // Template .jinja com vetor SSTI
        let ssti = dir.path().join("prompt.jinja");
        std::fs::write(&ssti, b"{{ ''.__class__.__subclasses__() }}").unwrap();
        let err = crate::verify_artifact(&ssti, None, &anchor)
            .await
            .expect_err("template SSTI deve ser bloqueado");
        assert!(err.contains("SSTI"));

        // .rvqs válido deve passar na inspeção portátil
        let valid_rvqs = dir.path().join("weights.rvqs");
        let bytes = arkhe_os_core::formats::RvqsHeader::encode(1, [0x22; 16], b"tensor-data");
        std::fs::write(&valid_rvqs, bytes).unwrap();
        let ok = crate::verify_artifact(&valid_rvqs, None, &anchor)
            .await
            .expect("RVQS válido deve passar");
        assert_eq!(ok.status, crate::ArkheStatus::Partial);
    }
}
