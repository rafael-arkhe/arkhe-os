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
