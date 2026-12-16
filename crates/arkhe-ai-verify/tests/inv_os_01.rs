//! INV-OS-01: Assinatura inválida bloqueia antes da execução.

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

#[test]
fn inv_os_01_certificado_fulcio_invalido_falha_fail_closed() {
    let err_empty = arkhe_ai_verify::attestation::cert::validate_fulcio_cert(b"")
        .expect_err("certificado DER vazio deve falhar fail-closed");
    assert!(
        err_empty.contains("FAIL_CLOSED:"),
        "erro esperado com prefixo FAIL_CLOSED:, recebido: {err_empty}"
    );

    let err_garbage = arkhe_ai_verify::attestation::cert::validate_fulcio_cert(b"nao-e-der-x509")
        .expect_err("certificado DER inválido deve falhar fail-closed");
    assert!(
        err_garbage.contains("FAIL_CLOSED:"),
        "erro esperado com prefixo FAIL_CLOSED:, recebido: {err_garbage}"
    );
}

#[tokio::test]
async fn inv_os_01_assinatura_invalida_bloqueia_antes_da_execucao() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("model.safetensors");
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&2u64.to_le_bytes());
    bytes.extend_from_slice(b"{}");
    std::fs::write(&path, &bytes).unwrap();

    let r = verify_artifact(
        &path,
        Some(b"assinatura-corrompida"),
        &TrustAnchor::default(),
    )
    .await
    .expect("verify_artifact deve retornar VerifyResult fail-closed para assinatura inválida");

    assert_eq!(r.gates[2].status, ArkheStatus::Failed);
    assert_eq!(r.status, ArkheStatus::Failed);
}
