pub mod attestation;
pub mod formats;
pub mod gates;
pub mod gguf;
pub mod onnx;
pub mod rekor;
pub mod safetensors;
pub mod trust;

use arkhe_os_core::formats::{
    assert_not_pickle, inspect_artifact_bytes, is_forbidden_pickle_filename, validate_extension,
    PortableArtifactKind,
};
use formats::portable::{is_pickle_magic, parse_portable_header};
use formats::{MAX_HEADER_INSPECT_BYTES, MAX_PORTABLE_ARTIFACT_BYTES};
use std::fs::File;
use std::io::Read;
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

fn blocked_result(gate0: ArkheStatus, gate1: ArkheStatus, gate2: ArkheStatus) -> VerifyResult {
    VerifyResult {
        gates: vec![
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
                status: ArkheStatus::Nonexistent,
            },
        ],
        status: ArkheStatus::Blocked,
    }
}

fn validate_format_header(path: &Path, lower_name: &str, bytes: &[u8], file_len: u64) -> bool {
    if lower_name.ends_with(".safetensors") {
        if bytes.len() < 8 {
            return false;
        }
        let header_len = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
        return header_len
            .checked_add(8)
            .is_some_and(|total| total <= file_len)
            && (file_len as usize > bytes.len()
                || safetensors::verify_safetensors_header(bytes).is_ok());
    }
    if lower_name.ends_with(".gguf") {
        return gguf::verify_gguf_header(bytes).is_ok();
    }
    if lower_name.ends_with(".onnx") {
        return onnx::verify_onnx_header(bytes).is_ok();
    }
    if lower_name.ends_with(".ckpt") || lower_name.ends_with(".pt") || lower_name.ends_with(".pth")
    {
        return formats::pytorch_lightning::parse(path).is_ok();
    }
    true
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
    let filename = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            format!(
                "Nome de arquivo inválido ou ausente para '{}'",
                path.display()
            )
        })?;

    // Gate 0: validação fail-closed de extensão segundo a política canônica de formatos.
    if validate_extension(filename).is_err() || is_forbidden_pickle_filename(filename) {
        return Ok(blocked_result(
            ArkheStatus::Blocked,
            ArkheStatus::Nonexistent,
            ArkheStatus::Nonexistent,
        ));
    }

    // Gate 1: leitura do artefato, bloqueio fail-closed de magic bytes de pickle,
    // validação estrutural de formatos portáteis AGI e verificação de cabeçalho.
    if let Some(portable_kind) = PortableArtifactKind::from_filename(filename) {
        let bytes = match formats::read_bounded(path, MAX_PORTABLE_ARTIFACT_BYTES, true) {
            Ok(bytes) => bytes,
            Err(formats::VerifyError::OutOfBounds) => {
                return Ok(blocked_result(
                    ArkheStatus::Verified,
                    ArkheStatus::Blocked,
                    ArkheStatus::Nonexistent,
                ));
            }
            Err(e) => {
                return Err(format!(
                    "Falha ao ler conteúdo de '{}': {}",
                    path.display(),
                    e
                ));
            }
        };
        let portable_header_ok = match portable_kind {
            PortableArtifactKind::Rvqs => parse_portable_header(".rvqs", &bytes).is_ok(),
            PortableArtifactKind::TfLite => parse_portable_header(".tflite", &bytes).is_ok(),
            PortableArtifactKind::Keras => parse_portable_header(".keras", &bytes).is_ok(),
            PortableArtifactKind::CoreMlModel => parse_portable_header(".mlmodel", &bytes).is_ok(),
            _ => true,
        };
        if bytes.is_empty()
            || is_pickle_magic(&bytes)
            || formats::reject_pickle_magic(&bytes).is_err()
            || inspect_artifact_bytes(filename, &bytes).is_err()
            || !portable_header_ok
        {
            return Ok(blocked_result(
                ArkheStatus::Verified,
                ArkheStatus::Blocked,
                ArkheStatus::Nonexistent,
            ));
        }
    } else {
        let mut file = File::open(path)
            .map_err(|e| format!("Falha ao abrir artefato '{}': {}", path.display(), e))?;
        let file_len = file
            .metadata()
            .map_err(|e| format!("Falha ao ler metadados de '{}': {}", path.display(), e))?
            .len();

        let mut bytes = Vec::new();
        file.by_ref()
            .take(MAX_HEADER_INSPECT_BYTES as u64)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("Falha ao ler conteúdo de '{}': {}", path.display(), e))?;

        if bytes.is_empty()
            || is_pickle_magic(&bytes)
            || formats::reject_pickle_magic(&bytes).is_err()
            || assert_not_pickle(filename, &bytes).is_err()
        {
            return Ok(blocked_result(
                ArkheStatus::Verified,
                ArkheStatus::Blocked,
                ArkheStatus::Nonexistent,
            ));
        }

        let lower_name = filename.to_ascii_lowercase();
        if !validate_format_header(path, &lower_name, &bytes, file_len) {
            return Ok(blocked_result(
                ArkheStatus::Verified,
                ArkheStatus::Blocked,
                ArkheStatus::Nonexistent,
            ));
        }
    }

    // Gate 2 e Gate 3: assinatura e prova de inclusão.
    // Sem assinatura fornecida, Gate 2 e Gate 3 permanecem Nonexistent (status Partial).
    // Com assinatura fornecida sem verificação criptográfica bem-sucedida, falha fechada (Blocked).
    if let Some(sig_bytes) = sig {
        let _ = (sig_bytes.is_empty(), anchor.id.trim().is_empty());
        return Ok(blocked_result(
            ArkheStatus::Verified,
            ArkheStatus::Verified,
            ArkheStatus::Blocked,
        ));
    }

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
    use super::formats::{pytorch_lightning, reject_pickle_magic, VerifyError};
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
        assert_eq!(
            crate::formats::pytorch_lightning::parse(&disguised),
            Err(crate::formats::VerifyError::ForbiddenPickle)
        );

        // Extensão .pkl explícita
        let pkl_path = dir.path().join("weights.pkl");
        std::fs::write(&pkl_path, b"PK\x03\x04clean").unwrap();
        assert_eq!(
            crate::formats::pytorch_lightning::parse(&pkl_path),
            Err(crate::formats::VerifyError::ForbiddenPickle)
        );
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
        let res = crate::verify_artifact(&disguised, None, &anchor)
            .await
            .expect("verify_artifact deve retornar VerifyResult Blocked");
        assert_eq!(res.status, crate::ArkheStatus::Blocked);
        assert_eq!(res.gates[1].status, crate::ArkheStatus::Blocked);

        // Template .jinja com vetor SSTI
        let ssti = dir.path().join("prompt.jinja");
        std::fs::write(&ssti, b"{{ ''.__class__.__subclasses__() }}").unwrap();
        let res = crate::verify_artifact(&ssti, None, &anchor)
            .await
            .expect("template SSTI deve retornar VerifyResult Blocked");
        assert_eq!(res.status, crate::ArkheStatus::Blocked);
        assert_eq!(res.gates[1].status, crate::ArkheStatus::Blocked);

        // .rvqs válido deve passar na inspeção portátil
        let valid_rvqs = dir.path().join("weights.rvqs");
        let bytes = arkhe_os_core::formats::RvqsHeader::encode(1, [0x22; 16], b"tensor-data");
        std::fs::write(&valid_rvqs, bytes).unwrap();
        let ok = crate::verify_artifact(&valid_rvqs, None, &anchor)
            .await
            .expect("RVQS válido deve passar");
        assert_eq!(ok.status, crate::ArkheStatus::Partial);
    }

    #[test]
    fn test_reject_pickle_magic_all_protocols_0_to_5() {
        let samples: &[&[u8]] = &[
            b"cos\nsystem\n(S'id'\ntR.",
            b"(dp0\nVa\np1\nI1\ns.",
            b"(lp0\nI1\na.",
            b"N.",
            b"}q\x00X\x01\x00\x00\x00aq\x01K\x01s.",
            b"]q\x00(K\x01e.",
            b"X\x05\x00\x00\x00helloq\x00.",
            b"\x80\x02\x8a\x0a",
            b"\x80\x03}q\x00.",
            b"\x80\x04\x95\x0a\x00\x00\x00\x00\x00\x00\x00}\x94.",
            b"\x80\x05\x95\x0a\x00\x00\x00\x00\x00\x00\x00}\x94.",
        ];
        for payload in samples {
            assert_eq!(
                reject_pickle_magic(payload),
                Err(VerifyError::ForbiddenPickle),
                "esperava ForbiddenPickle para {:?}",
                payload
            );
        }

        // Formatos legítimos não devem gerar falso positivo.
        let mut safetensors_valid = Vec::new();
        safetensors_valid.extend_from_slice(&2u64.to_le_bytes());
        safetensors_valid.extend_from_slice(b"{}");
        assert!(reject_pickle_magic(&safetensors_valid).is_ok());
        assert!(reject_pickle_magic(b"GGUF\x03\x00\x00\x00").is_ok());
        assert!(reject_pickle_magic(b"PK\x03\x04\x14\x00\x00\x00").is_ok());
        assert!(reject_pickle_magic(b"{\"weights\": []}").is_ok());
    }

    #[test]
    fn test_pytorch_lightning_rejects_pickle_and_accepts_zip() {
        let dir = tempfile::tempdir().unwrap();

        let pkl_path = dir.path().join("weights.pkl");
        std::fs::write(&pkl_path, b"PK\x03\x04valid_zip_bytes").unwrap();
        assert_eq!(
            pytorch_lightning::parse(&pkl_path),
            Err(VerifyError::ForbiddenPickle)
        );

        let disguised_proto2 = dir.path().join("model.ckpt");
        std::fs::write(&disguised_proto2, b"\x80\x02\x8a\x0a\x00\x00").unwrap();
        assert_eq!(
            pytorch_lightning::parse(&disguised_proto2),
            Err(VerifyError::ForbiddenPickle)
        );

        let disguised_proto4 = dir.path().join("model_v4.ckpt");
        std::fs::write(&disguised_proto4, b"\x80\x04\x95\x00\x00\x00").unwrap();
        assert_eq!(
            pytorch_lightning::parse(&disguised_proto4),
            Err(VerifyError::ForbiddenPickle)
        );

        let valid_zip = dir.path().join("clean.ckpt");
        std::fs::write(&valid_zip, b"PK\x03\x04\x14\x00\x00\x00").unwrap();
        assert!(pytorch_lightning::parse(&valid_zip).is_ok());
    }

    #[test]
    fn f01_rejects_duplicate_keys_non_finite_and_unknown_fields_in_dsse_and_bundle() {
        use crate::attestation::bundle::parse_bundle;
        use crate::attestation::dsse::parse_dsse;

        // DSSE válido continua aceito.
        let valid_dsse = r#"{
            "payloadType": "application/vnd.in-toto+json",
            "payload": "SGVsbG8=",
            "signatures": [{"sig": "c2ln", "keyid": "k1"}]
        }"#;
        assert!(
            parse_dsse(valid_dsse).is_ok(),
            "parse_dsse deve aceitar envelope válido"
        );

        // DSSE com chave duplicada rejeitado sob F0.1.
        let dup_dsse = r#"{
            "payloadType": "application/vnd.in-toto+json",
            "payload": "SGVsbG8=",
            "payload": "ZmFrZQ==",
            "signatures": [{"sig": "c2ln", "keyid": "k1"}]
        }"#;
        assert!(
            parse_dsse(dup_dsse).is_err(),
            "parse_dsse deve rejeitar chave duplicada sob F0.1"
        );

        // DSSE com número não finito rejeitado sob F0.1.
        let nan_dsse = r#"{
            "payloadType": "application/vnd.in-toto+json",
            "payload": "SGVsbG8=",
            "signatures": [{"sig": "c2ln", "keyid": "k1"}],
            "nonce": NaN
        }"#;
        assert!(
            parse_dsse(nan_dsse).is_err(),
            "parse_dsse deve rejeitar número não finito sob F0.1"
        );

        // DSSE com campo desconhecido rejeitado por deny_unknown_fields.
        let unknown_dsse = r#"{
            "payloadType": "application/vnd.in-toto+json",
            "payload": "SGVsbG8=",
            "signatures": [{"sig": "c2ln", "keyid": "k1"}],
            "extra_field": "unexpected"
        }"#;
        assert!(
            parse_dsse(unknown_dsse).is_err(),
            "parse_dsse deve rejeitar campo desconhecido"
        );

        // SigstoreBundle válido continua aceito.
        let valid_bundle = r#"{
            "mediaType": "application/vnd.dev.sigstore.bundle+json;version=0.1",
            "verificationMaterial": {
                "publicKey": {"hint": "key-hint"},
                "tlogEntries": [{"logIndex": "1", "logId": {"keyId": "abc"}}]
            },
            "messageSignature": {"signature": "c2ln"}
        }"#;
        assert!(
            parse_bundle(valid_bundle).is_ok(),
            "parse_bundle deve aceitar SigstoreBundle válido"
        );

        // SigstoreBundle com chave duplicada rejeitado sob F0.1.
        let dup_bundle = r#"{
            "mediaType": "application/vnd.dev.sigstore.bundle+json;version=0.1",
            "verificationMaterial": {
                "publicKey": {"hint": "key-hint", "hint": "evil-hint"},
                "tlogEntries": [{"logIndex": "1", "logId": {"keyId": "abc"}}]
            },
            "messageSignature": {"signature": "c2ln"}
        }"#;
        assert!(
            parse_bundle(dup_bundle).is_err(),
            "parse_bundle deve rejeitar chave duplicada sob F0.1"
        );

        // SigstoreBundle com número não finito rejeitado sob F0.1.
        let inf_bundle = r#"{
            "mediaType": "application/vnd.dev.sigstore.bundle+json;version=0.1",
            "verificationMaterial": {
                "publicKey": {"hint": "key-hint"},
                "tlogEntries": [{"logIndex": "1", "logId": {"keyId": "abc"}}]
            },
            "messageSignature": {"signature": "c2ln"},
            "score": Infinity
        }"#;
        assert!(
            parse_bundle(inf_bundle).is_err(),
            "parse_bundle deve rejeitar número não finito sob F0.1"
        );

        // SigstoreBundle com campo desconhecido rejeitado por deny_unknown_fields.
        let unknown_bundle = r#"{
            "mediaType": "application/vnd.dev.sigstore.bundle+json;version=0.1",
            "verificationMaterial": {
                "publicKey": {"hint": "key-hint"},
                "tlogEntries": [{"logIndex": "1", "logId": {"keyId": "abc"}}]
            },
            "messageSignature": {"signature": "c2ln"},
            "unexpected": true
        }"#;
        assert!(
            parse_bundle(unknown_bundle).is_err(),
            "parse_bundle deve rejeitar campo desconhecido"
        );
    }

    #[tokio::test]
    async fn verify_artifact_rejects_duplicate_json_keys_in_portable_artifacts() {
        let dir = tempfile::tempdir().unwrap();
        let anchor = crate::TrustAnchor::default();

        // .zkagent com chave duplicada deve ser bloqueado no Gate 1
        let dup_zkagent = dir.path().join("proof.zkagent");
        std::fs::write(
            &dup_zkagent,
            br#"{"circuit": "bn254", "circuit": "tampered"}"#,
        )
        .unwrap();
        let res = crate::verify_artifact(&dup_zkagent, None, &anchor)
            .await
            .expect("verify_artifact deve retornar VerifyResult Blocked para .zkagent duplicado");
        assert_eq!(res.status, crate::ArkheStatus::Blocked);
        assert_eq!(res.gates[0].status, crate::ArkheStatus::Verified);
        assert_eq!(res.gates[1].status, crate::ArkheStatus::Blocked);

        // vocab.json com chave duplicada deve ser bloqueado no Gate 1
        let dup_vocab = dir.path().join("vocab.json");
        std::fs::write(&dup_vocab, br#"{"<bos>": 1, "<bos>": 999}"#).unwrap();
        let res = crate::verify_artifact(&dup_vocab, None, &anchor)
            .await
            .expect("verify_artifact deve retornar VerifyResult Blocked para vocab.json duplicado");
        assert_eq!(res.status, crate::ArkheStatus::Blocked);
        assert_eq!(res.gates[0].status, crate::ArkheStatus::Verified);
        assert_eq!(res.gates[1].status, crate::ArkheStatus::Blocked);

        // .og e .gai com chave duplicada contendo marcadores textuais não devem passar via fallback
        let dup_og = dir.path().join("ontology.og");
        std::fs::write(&dup_og, br#"{"node": "a -> b", "node": "c -> d"}"#).unwrap();
        let res = crate::verify_artifact(&dup_og, None, &anchor)
            .await
            .expect("verify_artifact deve retornar VerifyResult Blocked para .og duplicado");
        assert_eq!(res.status, crate::ArkheStatus::Blocked);
        assert_eq!(res.gates[1].status, crate::ArkheStatus::Blocked);

        let dup_gai = dir.path().join("agent.gai");
        std::fs::write(&dup_gai, br#"{"name": "k=v", "name": "evil=1"}"#).unwrap();
        let res = crate::verify_artifact(&dup_gai, None, &anchor)
            .await
            .expect("verify_artifact deve retornar VerifyResult Blocked para .gai duplicado");
        assert_eq!(res.status, crate::ArkheStatus::Blocked);
        assert_eq!(res.gates[1].status, crate::ArkheStatus::Blocked);

        // Artefatos JSON válidos sem chaves duplicadas continuam passando no Gate 1
        let valid_zkagent = dir.path().join("valid.zkagent");
        std::fs::write(&valid_zkagent, br#"{"circuit": "bn254", "version": 1}"#).unwrap();
        let ok = crate::verify_artifact(&valid_zkagent, None, &anchor)
            .await
            .expect(".zkagent válido deve passar");
        assert_eq!(ok.status, crate::ArkheStatus::Partial);
        assert_eq!(ok.gates[1].status, crate::ArkheStatus::Verified);

        let valid_vocab_dir = tempfile::tempdir().unwrap();
        let valid_vocab = valid_vocab_dir.path().join("vocab.json");
        std::fs::write(&valid_vocab, br#"{"<bos>": 1, "arkhe": 2}"#).unwrap();
        let ok = crate::verify_artifact(&valid_vocab, None, &anchor)
            .await
            .expect("vocab.json válido deve passar");
        assert_eq!(ok.status, crate::ArkheStatus::Partial);
        assert_eq!(ok.gates[1].status, crate::ArkheStatus::Verified);
    }
}
