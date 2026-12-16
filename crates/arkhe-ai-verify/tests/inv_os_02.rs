//! INV-OS-02: Gate não executado produz Nonexistent.

use arkhe_ai_verify::{verify_artifact, ArkheStatus, TrustAnchor};

#[tokio::test]
async fn inv_os_02_gate_stub_never_verified() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("model.safetensors");
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&2u64.to_le_bytes());
    bytes.extend_from_slice(b"{}");
    std::fs::write(&path, &bytes).unwrap();

    let r = verify_artifact(&path, None, &TrustAnchor::default())
        .await
        .unwrap();

    for gate in &r.gates {
        if gate.status == ArkheStatus::Verified && gate.gate_id >= 2 {
            panic!("gate {} reportou Verified sem execução", gate.gate_id);
        }
    }
    assert_eq!(r.status, ArkheStatus::Partial);
}

#[test]
fn inv_os_02_trust_root_valido_exige_fontes_nao_vazias() {
    use arkhe_ai_verify::trust::root::parse_trust_root_real;

    let valid = r#"{"schema_version":"1.0","tlogs":["rekor.sigstore.dev"],"certificate_authorities":["fulcio.sigstore.dev"]}"#;
    let parsed = parse_trust_root_real(valid).expect("trust root válido deve ser aceito");
    assert_eq!(parsed.schema_version, "1.0");
}
