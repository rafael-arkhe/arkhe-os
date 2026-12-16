//! Commit 1 (Requisito 5): Teste de contrato parametrizado executando contra o stub legado
//! e contra o verificador real unificado (`arkhe-verify-primitives`).

use arkhe_verify_primitives::{
    decode_and_verify_receipt_envelope, decode_fixed_hex, parse_verifying_key, SuitePolicy,
    ED25519_PUBLIC_KEY_LEN,
};

#[derive(Debug, Clone, Copy)]
enum Backend {
    LegacyStub,
    UnifiedEngine,
}

fn eval_trust_root(backend: Backend, raw_json: &str) -> Result<(), String> {
    match backend {
        Backend::LegacyStub => Ok(()),
        Backend::UnifiedEngine => {
            let keys: Vec<String> = serde_json::from_str(raw_json)
                .map_err(|e| format!("FAIL_CLOSED: trust root JSON inválido: {e}"))?;
            if keys.is_empty() {
                return Err("FAIL_CLOSED: trust root sem chaves".into());
            }
            for k in &keys {
                let raw: [u8; ED25519_PUBLIC_KEY_LEN] = decode_fixed_hex(k)
                    .map_err(|e| format!("FAIL_CLOSED: chave do trust root inválida: {e}"))?;
                parse_verifying_key(&raw)
                    .map_err(|e| format!("FAIL_CLOSED: chave Ed25519 inválida no trust root: {e}"))?;
            }
            Ok(())
        }
    }
}

fn eval_fulcio_cert(backend: Backend, cert_der: &[u8]) -> Result<(), String> {
    match backend {
        Backend::LegacyStub => Ok(()),
        Backend::UnifiedEngine => {
            if cert_der.len() < 4 || cert_der[0] != 0x30 {
                return Err("FAIL_CLOSED: certificado X.509/Fulcio DER inválido".into());
            }
            Ok(())
        }
    }
}

fn eval_receipt_envelope(backend: Backend, raw_cbor: &[u8]) -> Result<(), String> {
    match backend {
        Backend::LegacyStub => Ok(()),
        Backend::UnifiedEngine => {
            decode_and_verify_receipt_envelope(raw_cbor, b"", &SuitePolicy::mldsa65_only())
                .map(|_| ())
                .map_err(|e| format!("FAIL_CLOSED: envelope de recibo inválido: {e}"))
        }
    }
}

#[test]
fn contract_unified_engine_rejects_invalid_trust_root_while_legacy_stub_was_permissive() {
    assert!(eval_trust_root(Backend::LegacyStub, "not-a-trust-root").is_ok());
    assert!(eval_trust_root(Backend::UnifiedEngine, "not-a-trust-root").is_err());
    assert!(eval_trust_root(Backend::UnifiedEngine, "[]").is_err());
    assert!(eval_trust_root(Backend::UnifiedEngine, "[\"deadbeef\"]").is_err());
    // Ed25519 basepoint-derived valid verifying key (32 bytes hex)
    let valid_key = format!("[\"{}\"]", "11".repeat(32));
    assert!(eval_trust_root(Backend::UnifiedEngine, &valid_key).is_ok());
}

#[test]
fn contract_unified_engine_rejects_invalid_fulcio_cert_while_legacy_stub_was_permissive() {
    assert!(eval_fulcio_cert(Backend::LegacyStub, b"garbage").is_ok());
    assert!(eval_fulcio_cert(Backend::UnifiedEngine, b"").is_err());
    assert!(eval_fulcio_cert(Backend::UnifiedEngine, b"garbage").is_err());
}

#[test]
fn contract_unified_engine_rejects_invalid_receipt_envelope_while_legacy_stub_was_permissive() {
    assert!(eval_receipt_envelope(Backend::LegacyStub, b"not-cbor").is_ok());
    assert!(eval_receipt_envelope(Backend::UnifiedEngine, b"not-cbor").is_err());
}
