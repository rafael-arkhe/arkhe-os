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
fn inv_os_01_load_trust_root_rejeita_entrada_adulterada_fail_closed() {
    use arkhe_ai_verify::trust::root::{load_trust_root_real, TrustRootConfig};

    assert!(load_trust_root_real(b"").is_err());
    assert!(load_trust_root_real(b"{\"root_id\":\"\"}").is_err());

    let tampered = serde_json::to_vec(&TrustRootConfig {
        root_id: "arkhe-root".into(),
        root_digest_hex: "not-hex".into(),
        mldsa65_public_keys_hex: vec!["00".repeat(16)],
    })
    .unwrap();
    assert!(load_trust_root_real(&tampered).is_err());

    let valid = serde_json::to_vec(&TrustRootConfig {
        root_id: "arkhe-root-v1".into(),
        root_digest_hex: "ab".repeat(32),
        mldsa65_public_keys_hex: vec!["11".repeat(1952)],
    })
    .unwrap();
    assert!(load_trust_root_real(&valid).is_ok());
}

#[test]
fn inv_os_01_validate_fulcio_cert_rejeita_der_adulterado_fail_closed() {
    use arkhe_ai_verify::attestation::cert::validate_fulcio_cert_real;

    assert!(validate_fulcio_cert_real(b"").is_err());
    assert!(validate_fulcio_cert_real(b"\x30\x05\x01\x02").is_err());

    // Certificado X.509 DER mínimo válido
    let tbs = [0x30u8, 0x03, 0x02, 0x01, 0x01];
    let alg = [0x30u8, 0x03, 0x06, 0x01, 0x01];
    let sig = [0x03u8, 0x04, 0x00, 0xde, 0xad, 0xbe];
    let mut inner = Vec::new();
    inner.extend_from_slice(&tbs);
    inner.extend_from_slice(&alg);
    inner.extend_from_slice(&sig);
    let mut valid_der = vec![0x30u8, inner.len() as u8];
    valid_der.extend_from_slice(&inner);
    assert!(validate_fulcio_cert_real(&valid_der).is_ok());

    // Adulteração com trailing byte deve ser rejeitada fail-closed.
    let mut tampered = valid_der;
    tampered.push(0x00);
    assert!(validate_fulcio_cert_real(&tampered).is_err());
}

#[tokio::test]
async fn inv_os_01_verify_artifact_rejeita_assinatura_adulterada_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("model.safetensors");
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&2u64.to_le_bytes());
    bytes.extend_from_slice(b"{}");
    std::fs::write(&path, &bytes).unwrap();

    let r = arkhe_ai_verify::verify_artifact_real(&path, Some(b"tampered-sig"), &TrustAnchor::default())
        .await
        .unwrap();
    assert_eq!(r.gates[2].status, ArkheStatus::Failed);
    assert_eq!(r.status, ArkheStatus::Failed);
}
