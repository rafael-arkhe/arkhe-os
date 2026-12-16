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
fn inv_os_01_trust_root_invalido_falha_fechado() {
    use arkhe_ai_verify::trust::root::{load_trust_root_from_path, parse_trust_root_real};

    assert!(parse_trust_root_real("").is_err());
    assert!(parse_trust_root_real(r#"{"schema_version":"1.0","tlogs":[],"certificate_authorities":[]}"#).is_err());

    let missing = std::path::Path::new("/tmp/arkhe-nonexistent-trust-root-inv-os-01.json");
    assert!(load_trust_root_from_path(missing).is_err());
}

#[test]
fn inv_os_01_certificado_fulcio_invalido_falha_fechado() {
    use arkhe_ai_verify::attestation::cert::validate_fulcio_cert_real;

    assert!(validate_fulcio_cert_real(b"").is_err());
    assert!(validate_fulcio_cert_real(b"certificado-falso").is_err());
    assert!(validate_fulcio_cert_real(&[0x30, 0x05, 0x30, 0x01, 0x00]).is_err());
}

#[test]
fn inv_os_01_intoto_invalido_falha_fechado() {
    use arkhe_ai_verify::attestation::intoto::parse_intoto_real;

    assert!(parse_intoto_real("").is_err());
    assert!(parse_intoto_real(r#"{"_type":"https://in-toto.io/Statement/v1","subject":[],"predicateType":"x","predicate":{}}"#).is_err());
}

#[test]
fn inv_os_01_sbom_invalido_falha_fechado() {
    use arkhe_ai_verify::attestation::sbom::parse_sbom_real;

    assert!(parse_sbom_real("").is_err());
    assert!(parse_sbom_real(r#"{"bomFormat":"CycloneDX","specVersion":"1.5","components":[]}"#).is_err());
}

#[test]
fn inv_os_01_slsa_invalido_falha_fechado() {
    use arkhe_ai_verify::attestation::slsa::parse_slsa_real;

    assert!(parse_slsa_real("").is_err());
    assert!(parse_slsa_real(r#"{"buildDefinition":{},"runDetails":{}}"#).is_err());
}
