use arkhe_os_verify::{
    verify_replication_manifest_json, AssuranceGateStatus, ExternalEvaluatorRole,
    ReplicationManifestError, ReplicationManifestV1, ReplicationMode,
    INDEPENDENT_ASSURANCE_VERSION_V1,
};

/// Vetor canônico gerado diretamente por
/// `arkhe-chain/cognition/arkhe-runtime/arkhe_runtime/independent_assurance.py`
/// (`sign_blind_replication_attestation` + `canonical_signing_payload()` + `signature_hex`).
const CANONICAL_ARKHE_CHAIN_REPLICATION_MANIFEST_JSON: &str = r#"{
  "assurance_version": "arkhe.f6.independent-assurance.v1",
  "criteria_satisfied": true,
  "environment_digest": "4444444444444444444444444444444444444444444444444444444444444444",
  "evaluator": {
    "credential_id": "cred-ext-rep-01",
    "evaluator_id": "ext-replicator-01",
    "organization": "Independent Audit Lab",
    "process_id": "pid-ext-rep-01",
    "pubkey_hex": "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12",
    "role": "blind_replicator"
  },
  "expires_at": 1700086400,
  "replicated_artifact_digest": "2222222222222222222222222222222222222222222222222222222222222222",
  "replicated_at": 1700000000,
  "replicated_bundle_digest": "1111111111111111111111111111111111111111111111111111111111111111",
  "replicated_dependency_root_digest": "3333333333333333333333333333333333333333333333333333333333333333",
  "replicated_metrics": {
    "avc_composite_index": 0.9125,
    "ece": 0.018,
    "generality_min": 0.87,
    "ood_score": 0.895,
    "retention_score": 0.94
  },
  "replicated_verdict": "VERIFIED_IN_PROTOCOL_SCOPE",
  "replication_id": "rep-arkhe-chain-v1-001",
  "replication_mode": "blind",
  "signature_hex": "eb80fcdd607e6cd5a8c4a29c65a45f292378b3d96ddeb1b7a67e9da54461091ff63a477002cb63626b0ed07f7d6ed9e590dcd7db1dc79b4fca54555e68acc204"
}"#;

#[test]
fn parses_canonical_replication_manifest_from_arkhe_chain() {
    let decoded = verify_replication_manifest_json(
        CANONICAL_ARKHE_CHAIN_REPLICATION_MANIFEST_JSON.as_bytes(),
    )
    .expect(
        "manifesto canônico emitido por independent_assurance.py deve ser validado sem adaptador",
    );

    assert_eq!(
        decoded.manifest.assurance_version,
        INDEPENDENT_ASSURANCE_VERSION_V1
    );
    assert_eq!(decoded.manifest.replication_id, "rep-arkhe-chain-v1-001");
    assert_eq!(decoded.manifest.replication_mode, ReplicationMode::Blind);
    assert_eq!(
        decoded.manifest.replicated_verdict,
        AssuranceGateStatus::VerifiedInProtocolScope
    );
    assert!(decoded.manifest.criteria_satisfied);
    assert_eq!(decoded.manifest.replicated_at, 1_700_000_000);
    assert_eq!(decoded.manifest.expires_at, 1_700_086_400);
    assert_eq!(decoded.manifest.evaluator.evaluator_id, "ext-replicator-01");
    assert_eq!(
        decoded.manifest.evaluator.role,
        ExternalEvaluatorRole::BlindReplicator
    );
    assert_eq!(decoded.replicated_bundle_digest, [0x11u8; 32]);
    assert_eq!(decoded.replicated_artifact_digest, [0x22u8; 32]);
    assert_eq!(decoded.replicated_dependency_root_digest, [0x33u8; 32]);
    assert_eq!(decoded.environment_digest, [0x44u8; 32]);
    assert_eq!(decoded.manifest.replicated_metrics.len(), 5);
    assert_eq!(
        decoded
            .manifest
            .replicated_metrics
            .get("avc_composite_index"),
        Some(&0.9125)
    );
}

#[test]
fn rejects_legacy_divergent_evidence_file_schema() {
    let legacy_json = br#"{
        "expected_blake3": "2222222222222222222222222222222222222222222222222222222222222222",
        "verifying_key": "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12",
        "signature": "eb80fcdd607e6cd5a8c4a29c65a45f292378b3d96ddeb1b7a67e9da54461091ff63a477002cb63626b0ed07f7d6ed9e590dcd7db1dc79b4fca54555e68acc204",
        "leaf_index": 0,
        "siblings": [],
        "root": "3333333333333333333333333333333333333333333333333333333333333333"
    }"#;

    let err = ReplicationManifestV1::parse_json(legacy_json)
        .expect_err("schema legado divergente EvidenceFile deve ser rejeitado em modo fail-closed");
    assert!(matches!(err, ReplicationManifestError::MalformedJson(_)));
}

#[test]
fn rejects_tampered_canonical_replication_manifest_signature() {
    let tampered = CANONICAL_ARKHE_CHAIN_REPLICATION_MANIFEST_JSON.replace("0.9125", "0.9999");
    let err = verify_replication_manifest_json(tampered.as_bytes())
        .expect_err("adulteração de métrica deve invalidar a assinatura Ed25519 canônica");
    assert!(matches!(
        err,
        ReplicationManifestError::SignatureRejected(_)
    ));
}

#[test]
fn rejects_unsupported_assurance_version_and_invalid_window() {
    let bad_version = CANONICAL_ARKHE_CHAIN_REPLICATION_MANIFEST_JSON.replace(
        "arkhe.f6.independent-assurance.v1",
        "arkhe.f6.independent-assurance.v0",
    );
    let err = ReplicationManifestV1::parse_json(bad_version.as_bytes())
        .expect_err("versão não suportada deve ser rejeitada");
    assert!(matches!(
        err,
        ReplicationManifestError::UnsupportedVersion { .. }
    ));

    let bad_window =
        CANONICAL_ARKHE_CHAIN_REPLICATION_MANIFEST_JSON.replace("1700086400", "1700000000");
    let err = ReplicationManifestV1::parse_json(bad_window.as_bytes())
        .expect_err("expires_at <= replicated_at deve ser rejeitado");
    assert!(matches!(
        err,
        ReplicationManifestError::InvalidTimeWindow { .. }
    ));
}

#[test]
fn f01_rejects_duplicate_keys_and_non_finite_numbers_in_replication_manifest() {
    // Chave duplicada no nível raiz.
    let dup_root = CANONICAL_ARKHE_CHAIN_REPLICATION_MANIFEST_JSON.replacen(
        r#""replication_mode": "blind""#,
        r#""replication_mode": "blind", "replication_mode": "open_replay""#,
        1,
    );
    let err = ReplicationManifestV1::parse_json(dup_root.as_bytes())
        .expect_err("chave duplicada na raiz deve ser rejeitada sob F0.1");
    assert!(matches!(err, ReplicationManifestError::MalformedJson(_)));

    // Chave duplicada dentro do objeto aninhado `evaluator`.
    let dup_nested = CANONICAL_ARKHE_CHAIN_REPLICATION_MANIFEST_JSON.replacen(
        r#""role": "blind_replicator""#,
        r#""role": "blind_replicator", "role": "independent_auditor""#,
        1,
    );
    let err = ReplicationManifestV1::parse_json(dup_nested.as_bytes())
        .expect_err("chave duplicada em evaluator deve ser rejeitada sob F0.1");
    assert!(matches!(err, ReplicationManifestError::MalformedJson(_)));

    // Chave duplicada dentro de `replicated_metrics`.
    let dup_metric = CANONICAL_ARKHE_CHAIN_REPLICATION_MANIFEST_JSON.replacen(
        r#""ece": 0.018"#,
        r#""ece": 0.018, "ece": 0.001"#,
        1,
    );
    let err = ReplicationManifestV1::parse_json(dup_metric.as_bytes())
        .expect_err("chave duplicada em replicated_metrics deve ser rejeitada sob F0.1");
    assert!(matches!(err, ReplicationManifestError::MalformedJson(_)));

    // Números não finitos (NaN, Infinity, -Infinity).
    for non_finite in ["NaN", "Infinity", "-Infinity"] {
        let bad_metric =
            CANONICAL_ARKHE_CHAIN_REPLICATION_MANIFEST_JSON.replacen("0.018", non_finite, 1);
        let err = ReplicationManifestV1::parse_json(bad_metric.as_bytes())
            .expect_err("número não finito deve ser rejeitado sob F0.1");
        assert!(matches!(err, ReplicationManifestError::MalformedJson(_)));
    }
}

#[test]
fn rejects_duplicate_keys_in_replication_manifest() {
    let dup_json = CANONICAL_ARKHE_CHAIN_REPLICATION_MANIFEST_JSON
        .replace(r#""ece": 0.018,"#, r#""ece": 0.999, "ece": 0.018,"#);
    let err = ReplicationManifestV1::parse_json(dup_json.as_bytes())
        .expect_err("manifesto de replicação com chave duplicada em métricas deve falhar fechado");
    assert!(matches!(err, ReplicationManifestError::MalformedJson(_)));
}
