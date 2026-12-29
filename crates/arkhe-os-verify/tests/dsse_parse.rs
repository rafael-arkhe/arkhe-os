use arkhe_os_verify::attestation::dsse::DsseEnvelope;
use arkhe_os_verify::attestation::intoto::Statement;

#[test]
fn test_parse_valid_dsse_envelope() {
    let json_str = r#"{
        "payload": "SGVsbG8gV29ybGQ=",
        "payloadType": "application/vnd.in-toto+json",
        "signatures": [
            {
                "keyid": "key-1",
                "sig": "MEQCID30...=="
            }
        ]
    }"#;

    let env = DsseEnvelope::parse_json(json_str).expect("Valid DSSE envelope should parse");
    assert_eq!(env.payload_type, "application/vnd.in-toto+json");
    let payload_bytes = env
        .decoded_payload()
        .expect("Payload decoding should succeed");
    assert_eq!(payload_bytes, b"Hello World");
}

#[test]
fn f01_rejects_duplicate_keys_and_non_finite_numbers_in_dsse_and_intoto() {
    let dup_dsse = r#"{
        "payload": "SGVsbG8gV29ybGQ=",
        "payload": "ZmFrZQ==",
        "payloadType": "application/vnd.in-toto+json",
        "signatures": [{"keyid": "key-1", "sig": "MEQCID30...=="}]
    }"#;
    assert!(
        DsseEnvelope::parse_json(dup_dsse).is_err(),
        "DsseEnvelope::parse_json deve rejeitar chave duplicada sob F0.1"
    );

    let nan_dsse = r#"{
        "payload": "SGVsbG8gV29ybGQ=",
        "payloadType": "application/vnd.in-toto+json",
        "signatures": [{"keyid": "key-1", "sig": "MEQCID30...=="}],
        "extra": NaN
    }"#;
    assert!(
        DsseEnvelope::parse_json(nan_dsse).is_err(),
        "DsseEnvelope::parse_json deve rejeitar número não finito sob F0.1"
    );

    let dup_intoto = br#"{
        "_type": "https://in-toto.io/Statement/v1",
        "predicateType": "https://slsa.dev/provenance/v1",
        "subject": [{"name": "arkhe-node", "digest": {"sha256": "aaaa", "sha256": "bbbb"}}],
        "predicate": {"buildType": "https://arkhe.os/release/v1"}
    }"#;
    assert!(
        Statement::parse_json(dup_intoto).is_err(),
        "Statement::parse_json deve rejeitar chave duplicada sob F0.1"
    );

    let inf_intoto = br#"{
        "_type": "https://in-toto.io/Statement/v1",
        "predicateType": "https://slsa.dev/provenance/v1",
        "subject": [{"name": "arkhe-node", "digest": {"sha256": "aaaa"}}],
        "predicate": {"score": Infinity}
    }"#;
    assert!(
        Statement::parse_json(inf_intoto).is_err(),
        "Statement::parse_json deve rejeitar número não finito sob F0.1"
    );
}
