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
fn inv_os_02_trust_root_ausente_falha_fail_closed() {
    std::env::remove_var("ARKHE_TRUST_ROOT_JSON");
    let err = arkhe_ai_verify::trust::root::load_trust_root()
        .expect_err("trust root ausente/não configurado deve falhar fail-closed");
    assert!(
        err.contains("FAIL_CLOSED:"),
        "erro esperado com prefixo FAIL_CLOSED:, recebido: {err}"
    );
}
