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
fn inv_os_02_parse_intoto_rejeita_statement_adulterado_fail_closed() {
    use arkhe_ai_verify::attestation::intoto::parse_intoto_real;

    assert!(parse_intoto_real(b"").is_err());
    assert!(parse_intoto_real(b"{\"_type\":\"unknown\",\"subject\":[],\"predicateType\":\"\",\"predicate\":null}").is_err());

    let valid = serde_json::json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{
            "name": "weights.gguf",
            "digest": {"blake3": "b".repeat(64)}
        }],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {"builder": {"id": "https://arkhe.dev/builder"}}
    })
    .to_string();
    assert!(parse_intoto_real(valid.as_bytes()).is_ok());
}
