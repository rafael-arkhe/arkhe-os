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

#[test]
fn inv_os_02_certificado_fulcio_der_valido_aceito() {
    use arkhe_ai_verify::attestation::cert::validate_fulcio_cert_real;

    let mut body = Vec::new();
    body.extend_from_slice(&[0x30, 0x03, 0x02, 0x01, 0x02]);
    body.extend_from_slice(&[0x30, 0x03, 0x06, 0x01, 0x01]);
    body.extend_from_slice(&[0x03, 0x04, 0x00, 0xde, 0xad, 0xbe]);
    let mut cert = vec![0x30, body.len() as u8];
    cert.extend_from_slice(&body);
    assert!(validate_fulcio_cert_real(&cert).is_ok());
}

#[test]
fn inv_os_02_intoto_valido_aceito() {
    use arkhe_ai_verify::attestation::intoto::parse_intoto_real;

    let valid = r#"{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"m.gguf","digest":{"sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}}],"predicateType":"https://slsa.dev/provenance/v1","predicate":{}}"#;
    assert!(parse_intoto_real(valid).is_ok());
}

#[test]
fn inv_os_02_sbom_valido_aceito() {
    use arkhe_ai_verify::attestation::sbom::parse_sbom_real;

    let valid = r#"{"bomFormat":"CycloneDX","specVersion":"1.5","components":[{"name":"arkhe-ai-verify"}]}"#;
    let doc = parse_sbom_real(valid).expect("SBOM CycloneDX válido deve ser aceito");
    assert_eq!(doc.format, "CycloneDX");
}

#[test]
fn inv_os_02_slsa_valido_aceito() {
    use arkhe_ai_verify::attestation::slsa::parse_slsa_real;

    let valid = r#"{"buildType":"https://arkhe.org/build/v0.2","builder":{"id":"https://github.com/actions"}}"#;
    let prov = parse_slsa_real(valid).expect("SLSA v0.2 válido deve ser aceito");
    assert_eq!(prov.version, "0.2");
}

#[tokio::test]
async fn inv_os_02_verify_artifact_real_hash_divergente_falha_e_gate3_nonexistent() {
    use arkhe_ai_verify::verify_artifact_real;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("model.gguf");
    std::fs::write(&path, b"GGUF_payload_valido").unwrap();

    let wrong_hash = TrustAnchor {
        id: "wrong-hash".into(),
        expected_blake3: Some([0xaa; 32]),
        ..Default::default()
    };
    let res = verify_artifact_real(&path, None, &wrong_hash).await.unwrap();
    assert_eq!(res.gates[0].status, ArkheStatus::Verified);
    assert_eq!(res.gates[1].status, ArkheStatus::Failed);
    assert_eq!(res.gates[2].status, ArkheStatus::Nonexistent);
    assert_eq!(res.gates[3].status, ArkheStatus::Nonexistent);
    assert_eq!(res.status, ArkheStatus::Failed);
}
