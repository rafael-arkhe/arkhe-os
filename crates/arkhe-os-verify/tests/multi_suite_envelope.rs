//! Cross-suite golden vector and downgrade rejection tests for `arkhe-os-verify`.

use arkhe_os_core::types::GateResult;
use arkhe_os_verify::{
    decode_and_verify_receipt_envelope, emit_ml_dsa_65_envelope, gate_receipt_envelope,
    verify_receipt_envelope_default, EnvelopeError, Fips204Context, MmrProofRef, ReceiptEnvelope,
    SuiteId, SuitePolicy, RECEIPT_ENVELOPE_VERSION_V1,
};

#[test]
fn emits_ml_dsa_65_envelope_and_blocks_downgrade_fail_closed() {
    let payload = b"arkhe-cross-repo-golden-receipt-v1";
    let mmr = Some(MmrProofRef {
        root: [0x5Au8; 32],
        leaf_index: 1,
        total_leaves: 4,
    });
    let (env, pk) = emit_ml_dsa_65_envelope(
        payload,
        Fips204Context::ReceiptEnvelopeV1,
        mmr,
        &[0x65u8; 32],
    )
    .expect("emit ml-dsa-65");
    assert_eq!(env.suite, SuiteId::MlDsa65);
    assert_eq!(verify_receipt_envelope_default(&env, &pk), GateResult::Pass);

    let encoded = env.encode_cbor();
    let (decoded, _) =
        decode_and_verify_receipt_envelope(&encoded, &pk, &SuitePolicy::mldsa65_only())
            .expect("decode and verify");
    assert_eq!(decoded, env);

    // Downgrade to Ed25519 or MlDsa44 must fail deterministically under mldsa65_only().
    let downgrade_ed = ReceiptEnvelope {
        version: RECEIPT_ENVELOPE_VERSION_V1,
        suite: SuiteId::Ed25519,
        context: Fips204Context::ReceiptEnvelopeV1,
        payload_digest: env.payload_digest,
        mmr_proof: mmr,
        signature: vec![0u8; 64],
    };
    assert!(matches!(
        verify_receipt_envelope_default(&downgrade_ed, &[0u8; 32]),
        GateResult::Fail(_)
    ));
    assert_eq!(
        decode_and_verify_receipt_envelope(
            &downgrade_ed.encode_cbor(),
            &[0u8; 32],
            &SuitePolicy::mldsa65_only()
        ),
        Err(EnvelopeError::DisallowedSuite {
            suite: SuiteId::Ed25519
        })
    );

    let downgrade_44 = ReceiptEnvelope {
        suite: SuiteId::MlDsa44,
        ..env.clone()
    };
    assert!(matches!(
        gate_receipt_envelope(&downgrade_44, &pk, &SuitePolicy::mldsa65_only()),
        GateResult::Fail(_)
    ));
}
