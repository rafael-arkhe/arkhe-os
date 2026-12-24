pub mod attestation;
pub mod formats;
pub mod gates;
pub mod gguf;
pub mod onnx;
pub mod rekor;
pub mod safetensors;
pub mod trust;

use arkhe_os_core::formats::{validate_extension, FormatError};
use formats::portable::{is_pickle_magic, parse_portable_header};
use formats::VerifyError;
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

fn verify_structural_header(path: &Path, ext_lower: &str) -> Result<(), VerifyError> {
    if ext_lower == ".mlpackage" {
        formats::mlpackage::parse(path)?;
        return Ok(());
    }

    let data = std::fs::read(path).map_err(|e| VerifyError::IoError(e.to_string()))?;
    if is_pickle_magic(&data) {
        return Err(VerifyError::ForbiddenPickle);
    }

    match ext_lower {
        ".rvqs" | ".tflite" | ".keras" | ".mlmodel" | ".pkl" | ".pickle" => {
            parse_portable_header(ext_lower, &data)?;
            Ok(())
        }
        ".ckpt" | ".pt" | ".pth" => {
            formats::pytorch_lightning::parse(path)?;
            Ok(())
        }
        ".safetensors" => {
            safetensors::verify_safetensors_header(&data).map_err(|_| VerifyError::InvalidMagic)
        }
        ".gguf" => gguf::verify_gguf_header(&data).map_err(|_| VerifyError::InvalidMagic),
        ".onnx" => onnx::verify_onnx_header(&data).map_err(|_| VerifyError::InvalidMagic),
        ".h5" | ".hdf5" => {
            formats::hdf5::parse(path)?;
            Ok(())
        }
        ".pb" => {
            formats::tfgraph::parse(path)?;
            Ok(())
        }
        ".tokenizer" | ".json" | ".model" => {
            formats::tokenizers::parse(path)?;
            Ok(())
        }
        _ => Err(VerifyError::UnsupportedFormat),
    }
}

/// Executa a verificação fail-closed em 4 gates para artefatos de IA:
/// - Gate 0: existência do artefato e política de extensões (`arkhe-os-core`)
/// - Gate 1: parser estrutural de cabeçalho binário + bloqueio anti-pickle
/// - Gate 2: verificação de assinatura (nunca reporta `Verified` sem execução)
/// - Gate 3: prova de inclusão em transparência (`Nonexistent` quando não executada)
pub async fn verify_artifact(
    path: &Path,
    sig: Option<&[u8]>,
    anchor: &TrustAnchor,
) -> Result<VerifyResult, String> {
    if !path.exists() {
        return Ok(VerifyResult {
            gates: vec![
                Gate {
                    gate_id: 0,
                    status: ArkheStatus::Failed,
                },
                Gate {
                    gate_id: 1,
                    status: ArkheStatus::Nonexistent,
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
            status: ArkheStatus::Failed,
        });
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "nome de arquivo inválido (UTF-8)".to_string())?;
    let ext_lower = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| format!(".{}", e.to_ascii_lowercase()))
        .unwrap_or_default();

    // Gate 0: política fail-closed de extensão.
    let gate0 = match validate_extension(file_name) {
        Ok(_) => ArkheStatus::Verified,
        Err(FormatError::Forbidden(_)) => ArkheStatus::Blocked,
        Err(FormatError::Unrecognized(_)) => ArkheStatus::Failed,
    };

    // Gate 1: parser estrutural de cabeçalho binário + guarda anti-pickle.
    let gate1 = match verify_structural_header(path, &ext_lower) {
        Ok(()) => ArkheStatus::Verified,
        Err(VerifyError::ForbiddenPickle) => ArkheStatus::Blocked,
        Err(_) => ArkheStatus::Failed,
    };

    // Gate 2: assinatura / bundle (INV-OS-01 e INV-OS-02).
    // Sem execução criptográfica verificada por trust root, nunca reporta `Verified`.
    let gate2 = match sig {
        None => ArkheStatus::Nonexistent,
        Some(sig_bytes) if sig_bytes.is_empty() || anchor.id.trim().is_empty() => {
            ArkheStatus::Blocked
        }
        Some(_) => ArkheStatus::Blocked,
    };

    // Gate 3: prova de inclusão (nunca reporta Verified sem execução real).
    let gate3 = ArkheStatus::Nonexistent;

    let gates = vec![
        Gate {
            gate_id: 0,
            status: gate0.clone(),
        },
        Gate {
            gate_id: 1,
            status: gate1.clone(),
        },
        Gate {
            gate_id: 2,
            status: gate2.clone(),
        },
        Gate {
            gate_id: 3,
            status: gate3.clone(),
        },
    ];

    let status = if gates.iter().any(|g| g.status == ArkheStatus::Blocked) {
        ArkheStatus::Blocked
    } else if gates.iter().any(|g| g.status == ArkheStatus::Failed) {
        ArkheStatus::Failed
    } else if gate0 == ArkheStatus::Verified && gate1 == ArkheStatus::Verified {
        ArkheStatus::Partial
    } else {
        ArkheStatus::Failed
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
