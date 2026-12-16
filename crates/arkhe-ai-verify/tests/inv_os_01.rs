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

#[tokio::test]
async fn inv_os_01_verify_artifact_real_bloqueia_assinatura_invalida_e_delega_primitivas() {
    use arkhe_ai_verify::verify_artifact_real;
    use ed25519_dalek::{Signer, SigningKey};
    use fips204::ml_dsa_65;
    use fips204::traits::{KeyGen, SerDes, Signer as PqcSigner};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("model.safetensors");
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&2u64.to_le_bytes());
    bytes.extend_from_slice(b"{}");
    std::fs::write(&path, &bytes).unwrap();

    // 1. Assinatura inválida com Ed25519 deve bloquear (Gate 2 = Failed, status = Failed)
    let signing_key = SigningKey::from_bytes(&[7u8; 32]);
    let pubkey = signing_key.verifying_key().to_bytes();
    let valid_sig = signing_key.sign(&bytes).to_bytes();
    let mut bad_sig = valid_sig;
    bad_sig[0] ^= 0xff;

    let anchor = TrustAnchor {
        id: "ed25519-test".into(),
        expected_blake3: Some(arkhe_verify_primitives::blake3_bytes(&bytes)),
        ed25519_public_key: Some(pubkey),
        ..Default::default()
    };

    let res_bad = verify_artifact_real(&path, Some(&bad_sig), &anchor)
        .await
        .unwrap();
    assert_eq!(res_bad.gates[2].status, ArkheStatus::Failed);
    assert_eq!(res_bad.status, ArkheStatus::Failed);

    // 2. Chave pública Ed25519 fraca (identidade/ordem pequena) deve ser rejeitada por arkhe-verify-primitives
    let weak_anchor = TrustAnchor {
        id: "weak-key".into(),
        ed25519_public_key: Some([0u8; 32]),
        ..Default::default()
    };
    let res_weak = verify_artifact_real(&path, Some(&valid_sig), &weak_anchor)
        .await
        .unwrap();
    assert_eq!(res_weak.gates[2].status, ArkheStatus::Failed);
    assert_eq!(res_weak.status, ArkheStatus::Failed);

    // 3. Assinatura Ed25519 válida passa Gate 2
    let res_ok = verify_artifact_real(&path, Some(&valid_sig), &anchor)
        .await
        .unwrap();
    assert_eq!(res_ok.gates[0].status, ArkheStatus::Verified);
    assert_eq!(res_ok.gates[1].status, ArkheStatus::Verified);
    assert_eq!(res_ok.gates[2].status, ArkheStatus::Verified);
    assert_eq!(res_ok.gates[3].status, ArkheStatus::Nonexistent);
    assert_eq!(res_ok.status, ArkheStatus::Partial);

    // 4. ML-DSA-65 via arkhe-verify-primitives: contexto canônico passa, contexto não registrado bloqueia
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[42u8; 32]);
    let ctx = arkhe_verify_primitives::Fips204Context::ReceiptEnvelopeV1.as_bytes();
    let pqc_sig = sk
        .try_sign_with_seed(&[9u8; 32], &bytes, ctx)
        .expect("assinatura ML-DSA-65");

    let pqc_anchor_ok = TrustAnchor {
        id: "mldsa65-test".into(),
        mldsa65_public_key: Some(pk.into_bytes().to_vec()),
        fips204_context: Some(ctx.to_vec()),
        ..Default::default()
    };
    let res_pqc_ok = verify_artifact_real(&path, Some(&pqc_sig), &pqc_anchor_ok)
        .await
        .unwrap();
    assert_eq!(res_pqc_ok.gates[2].status, ArkheStatus::Verified);

    let pqc_anchor_bad_ctx = TrustAnchor {
        id: "mldsa65-unregistered-ctx".into(),
        mldsa65_public_key: pqc_anchor_ok.mldsa65_public_key.clone(),
        fips204_context: Some(b"contexto-nao-registrado-no-catalogo".to_vec()),
        ..Default::default()
    };
    let res_pqc_bad = verify_artifact_real(&path, Some(&pqc_sig), &pqc_anchor_bad_ctx)
        .await
        .unwrap();
    assert_eq!(res_pqc_bad.gates[2].status, ArkheStatus::Failed);
    assert_eq!(res_pqc_bad.status, ArkheStatus::Failed);
}
