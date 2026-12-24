//! INV-OS-01: Assinatura inválida bloqueia antes da execução.

use arkhe_ai_verify::formats::{pytorch_lightning, VerifyError};
use arkhe_ai_verify::{verify_artifact, ArkheStatus, TrustAnchor};

#[tokio::test]
async fn inv_os_01_bundle_ausente_produz_nonexistent() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("model.safetensors");
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&2u64.to_le_bytes());
    bytes.extend_from_slice(b"{}");
    std::fs::write(&path, &bytes).unwrap();

    let r = verify_artifact(&path, None, &TrustAnchor::default())
        .await
        .unwrap();

    assert_eq!(r.gates[2].status, ArkheStatus::Nonexistent);
    assert_ne!(r.gates[2].status, ArkheStatus::Verified);
}

#[tokio::test]
async fn inv_os_01_rejects_pickle_extension_and_disguised_magic_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let anchor = TrustAnchor::default();

    // 1. Extensões .pkl e .pickle devem ser bloqueadas fail-closed mesmo com conteúdo aparentemente benigno.
    for ext in ["model.pkl", "weights.pickle"] {
        let pkl_path = dir.path().join(ext);
        std::fs::write(&pkl_path, b"{\"benign\": true}").unwrap();

        let res = verify_artifact(&pkl_path, None, &anchor).await;
        if let Ok(r) = res {
            assert_eq!(
                r.status,
                ArkheStatus::Blocked,
                "esperava Blocked para {ext}"
            );
            assert_eq!(r.gates[0].status, ArkheStatus::Blocked);
            assert_eq!(r.gates[2].status, ArkheStatus::Nonexistent);
            assert_eq!(r.gates[3].status, ArkheStatus::Nonexistent);
        }
    }

    // 2. Payload pickle protocolo 2 (\x80\x02\x8a\x0a) disfarçado como .safetensors deve ser bloqueado.
    let disguised_st_proto2 = dir.path().join("disguised_v2.safetensors");
    std::fs::write(&disguised_st_proto2, b"\x80\x02\x8a\x0a\x00\x00\x00\x00{}").unwrap();
    let r_st_v2 = verify_artifact(&disguised_st_proto2, None, &anchor)
        .await
        .unwrap();
    assert_eq!(r_st_v2.status, ArkheStatus::Blocked);
    assert_eq!(r_st_v2.gates[1].status, ArkheStatus::Blocked);

    // 3. Payload pickle protocolo 4 (\x80\x04\x95) disfarçado como .safetensors deve ser bloqueado.
    let disguised_st_proto4 = dir.path().join("disguised_v4.safetensors");
    std::fs::write(
        &disguised_st_proto4,
        b"\x80\x04\x95\x0a\x00\x00\x00\x00\x00\x00\x00}\x94.",
    )
    .unwrap();
    let r_st_v4 = verify_artifact(&disguised_st_proto4, None, &anchor)
        .await
        .unwrap();
    assert_eq!(r_st_v4.status, ArkheStatus::Blocked);
    assert_eq!(r_st_v4.gates[1].status, ArkheStatus::Blocked);

    // 4. Payload pickle disfarçado como .ckpt deve falhar em pytorch_lightning::parse com ForbiddenPickle e bloquear em verify_artifact.
    for (name, payload) in [
        ("checkpoint_v2.ckpt", b"\x80\x02\x8a\x0a\x00\x00".as_slice()),
        ("checkpoint_v4.ckpt", b"\x80\x04\x95\x00\x00\x00".as_slice()),
        ("checkpoint_v0.ckpt", b"cos\nsystem\n(S'id'\ntR.".as_slice()),
    ] {
        let ckpt_path = dir.path().join(name);
        std::fs::write(&ckpt_path, payload).unwrap();

        assert_eq!(
            pytorch_lightning::parse(&ckpt_path),
            Err(VerifyError::ForbiddenPickle),
            "pytorch_lightning::parse deve rejeitar {name} com ForbiddenPickle"
        );

        let r_ckpt = verify_artifact(&ckpt_path, None, &anchor).await.unwrap();
        assert_eq!(r_ckpt.status, ArkheStatus::Blocked);
    }

    // 5. Conteúdo .safetensors corrompido (cabeçalho truncado) e assinatura inválida devem bloquear fail-closed.
    let corrupt_st = dir.path().join("corrupt.safetensors");
    std::fs::write(&corrupt_st, b"short").unwrap();
    let r_corrupt = verify_artifact(&corrupt_st, None, &anchor).await.unwrap();
    assert_eq!(r_corrupt.status, ArkheStatus::Blocked);
    assert_eq!(r_corrupt.gates[1].status, ArkheStatus::Blocked);

    let valid_st = dir.path().join("signed.safetensors");
    let mut valid_bytes = Vec::new();
    valid_bytes.extend_from_slice(&2u64.to_le_bytes());
    valid_bytes.extend_from_slice(b"{}");
    std::fs::write(&valid_st, &valid_bytes).unwrap();
    let r_bad_sig = verify_artifact(&valid_st, Some(b"forged-sig"), &anchor)
        .await
        .unwrap();
    assert_eq!(r_bad_sig.status, ArkheStatus::Blocked);
    assert_eq!(r_bad_sig.gates[2].status, ArkheStatus::Blocked);
}
