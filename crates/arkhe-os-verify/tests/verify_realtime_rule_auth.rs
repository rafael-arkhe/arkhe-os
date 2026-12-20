//! Testes de integração fail-closed para autenticidade criptográfica e sequência
//! monotônica em atualizações de regra/política em tempo real (`arkhe-os-verify`).

use arkhe_os_core::types::GateResult;
use arkhe_os_verify::{
    gate_signed_rule_shift, verify_signed_rule_shift, RuleShiftError, RuleShiftSequenceTracker,
    SignedRuleShiftEnvelope, RULE_SHIFT_FIPS204_CONTEXT,
};
use arkhe_pqc_core::{keygen_ml_dsa_65_from_seed, MlDsa65PrivateKey, PqcError};

fn sign_rule_shift(
    rule_id: &str,
    policy_payload: &[u8],
    sequence: u64,
    nonce: [u8; 32],
    fips204_context: &[u8],
    sk: &MlDsa65PrivateKey,
) -> SignedRuleShiftEnvelope {
    let mut envelope = SignedRuleShiftEnvelope {
        rule_id: rule_id.to_string(),
        policy_payload: policy_payload.to_vec(),
        sequence,
        nonce,
        fips204_context: fips204_context.to_vec(),
        signature: Vec::new(),
    };
    let digest = envelope.canonical_digest();
    let sig = sk
        .sign_deterministic(&digest, fips204_context)
        .expect("assinatura determinística ML-DSA-65 deve ser gerada");
    envelope.signature = sig.to_vec();
    envelope
}

#[test]
fn rejects_unauthenticated_or_replayed_rule_shift() {
    let (pk, sk) = keygen_ml_dsa_65_from_seed(&[0x4Au8; 32]);
    let pk_bytes = pk.to_bytes();

    let (wrong_pk, _wrong_sk) = keygen_ml_dsa_65_from_seed(&[0x9Bu8; 32]);
    let wrong_pk_bytes = wrong_pk.to_bytes();

    let mut tracker = RuleShiftSequenceTracker::new(0);

    // 1. Atualização não assinada (assinatura vazia) deve ser rejeitada em modo fail-closed.
    let unsigned = SignedRuleShiftEnvelope {
        rule_id: "policy.rate_limit.v1".to_string(),
        policy_payload: br#"{"max_rps": 100}"#.to_vec(),
        sequence: 1,
        nonce: [0x11u8; 32],
        fips204_context: RULE_SHIFT_FIPS204_CONTEXT.to_vec(),
        signature: Vec::new(),
    };
    assert_eq!(
        tracker.verify_and_advance(&unsigned, &pk_bytes),
        Err(RuleShiftError::UnsignedUpdate)
    );
    assert_eq!(tracker.last_sequence(), 0);
    assert!(matches!(
        gate_signed_rule_shift(&unsigned, &pk_bytes, 0),
        GateResult::Fail(_)
    ));

    // 2. Sequência não monotônica inicial (0 <= 0) deve ser rejeitada mesmo assinada.
    let seq_zero = sign_rule_shift(
        "policy.rate_limit.v1",
        br#"{"max_rps": 100}"#,
        0,
        [0x12u8; 32],
        RULE_SHIFT_FIPS204_CONTEXT,
        &sk,
    );
    assert_eq!(
        tracker.verify_and_advance(&seq_zero, &pk_bytes),
        Err(RuleShiftError::SequenceRegression {
            expected_gt: 0,
            received: 0,
        })
    );
    assert_eq!(tracker.last_sequence(), 0);

    // 3. Nonce zerado deve ser rejeitado fail-closed.
    let zero_nonce = sign_rule_shift(
        "policy.rate_limit.v1",
        br#"{"max_rps": 100}"#,
        1,
        [0u8; 32],
        RULE_SHIFT_FIPS204_CONTEXT,
        &sk,
    );
    assert_eq!(
        tracker.verify_and_advance(&zero_nonce, &pk_bytes),
        Err(RuleShiftError::ZeroNonce)
    );

    // 4. Contexto FIPS 204 vazio ou não registrado deve ser rejeitado fail-closed.
    let mut empty_ctx = SignedRuleShiftEnvelope {
        rule_id: "policy.rate_limit.v1".to_string(),
        policy_payload: br#"{"max_rps": 100}"#.to_vec(),
        sequence: 1,
        nonce: [0x13u8; 32],
        fips204_context: Vec::new(),
        signature: Vec::new(),
    };
    let empty_digest = empty_ctx.canonical_digest();
    assert_eq!(
        sk.sign_deterministic(&empty_digest, b""),
        Err(PqcError::EmptyContext)
    );
    empty_ctx.signature = sk
        .sign_deterministic(&empty_digest, RULE_SHIFT_FIPS204_CONTEXT)
        .expect("assinatura determinística ML-DSA-65 deve ser gerada")
        .to_vec();
    assert!(matches!(
        tracker.verify_and_advance(&empty_ctx, &pk_bytes),
        Err(RuleShiftError::InvalidSignature(_))
    ));

    let unregistered_ctx = sign_rule_shift(
        "policy.rate_limit.v1",
        br#"{"max_rps": 100}"#,
        1,
        [0x14u8; 32],
        b"arkhe-unregistered-ctx-v99",
        &sk,
    );
    assert!(matches!(
        tracker.verify_and_advance(&unregistered_ctx, &pk_bytes),
        Err(RuleShiftError::InvalidSignature(_))
    ));

    // 5. Atualização válida assinada com ML-DSA-65 avança o rastreador monotonicamente.
    let valid_v1 = sign_rule_shift(
        "policy.rate_limit.v1",
        br#"{"max_rps": 100}"#,
        1,
        [0x21u8; 32],
        RULE_SHIFT_FIPS204_CONTEXT,
        &sk,
    );
    assert_eq!(
        gate_signed_rule_shift(&valid_v1, &pk_bytes, 0),
        GateResult::Pass
    );
    let verified_v1 = tracker
        .verify_and_advance(&valid_v1, &pk_bytes)
        .expect("atualização válida assinada com sequência monotônica deve ser aceita");
    assert_eq!(verified_v1.rule_id, "policy.rate_limit.v1");
    assert_eq!(verified_v1.sequence, 1);
    assert_eq!(verified_v1.nonce, [0x21u8; 32]);
    assert_eq!(verified_v1.digest, valid_v1.canonical_digest());
    assert_eq!(tracker.last_sequence(), 1);

    // 6. Replay exato do envelope já aplicado deve ser rejeitado por regressão/igualdade de sequência.
    assert_eq!(
        tracker.verify_and_advance(&valid_v1, &pk_bytes),
        Err(RuleShiftError::SequenceRegression {
            expected_gt: 1,
            received: 1,
        })
    );
    assert_eq!(tracker.last_sequence(), 1);

    // 7. Replay de nonce já consumido mesmo com sequência maior e assinatura válida deve ser rejeitado.
    let replayed_nonce = sign_rule_shift(
        "policy.rate_limit.v1",
        br#"{"max_rps": 250}"#,
        2,
        [0x21u8; 32],
        RULE_SHIFT_FIPS204_CONTEXT,
        &sk,
    );
    assert_eq!(
        tracker.verify_and_advance(&replayed_nonce, &pk_bytes),
        Err(RuleShiftError::ReplayedNonce)
    );
    assert_eq!(tracker.last_sequence(), 1);

    // 8. Assinatura adulterada, payload adulterado ou chave verificadora incorreta devem ser rejeitados.
    let valid_v2 = sign_rule_shift(
        "policy.rate_limit.v1",
        br#"{"max_rps": 250}"#,
        2,
        [0x22u8; 32],
        RULE_SHIFT_FIPS204_CONTEXT,
        &sk,
    );
    let mut tampered_sig = valid_v2.clone();
    tampered_sig.signature[0] ^= 0xFF;
    assert!(matches!(
        tracker.verify_and_advance(&tampered_sig, &pk_bytes),
        Err(RuleShiftError::InvalidSignature(_))
    ));

    let mut tampered_payload = valid_v2.clone();
    tampered_payload.policy_payload = br#"{"max_rps": 999999}"#.to_vec();
    assert!(matches!(
        tracker.verify_and_advance(&tampered_payload, &pk_bytes),
        Err(RuleShiftError::InvalidSignature(_))
    ));

    assert!(matches!(
        verify_signed_rule_shift(&valid_v2, &wrong_pk_bytes, 1),
        Err(RuleShiftError::InvalidSignature(_))
    ));
    assert_eq!(tracker.last_sequence(), 1);

    // 9. Nova atualização válida com sequência 2 e nonce inédito é aceita.
    let verified_v2 = tracker
        .verify_and_advance(&valid_v2, &pk_bytes)
        .expect("atualização válida com sequência 2 e nonce inédito deve ser aceita");
    assert_eq!(verified_v2.sequence, 2);
    assert_eq!(tracker.last_sequence(), 2);

    // 10. Regressão de sequência (1 < 2) com nonce inédito e assinatura válida deve falhar.
    let regressive = sign_rule_shift(
        "policy.rate_limit.v1",
        br#"{"max_rps": 50}"#,
        1,
        [0x23u8; 32],
        RULE_SHIFT_FIPS204_CONTEXT,
        &sk,
    );
    assert_eq!(
        tracker.verify_and_advance(&regressive, &pk_bytes),
        Err(RuleShiftError::SequenceRegression {
            expected_gt: 2,
            received: 1,
        })
    );
    assert_eq!(tracker.last_sequence(), 2);

    // 11. Desserialização estrita deve rejeitar campos desconhecidos (anti-bypass de schema).
    let mut json_val = serde_json::to_value(&valid_v2).expect("serializar envelope");
    json_val
        .as_object_mut()
        .expect("objeto JSON")
        .insert("bypass_auth".to_string(), serde_json::Value::Bool(true));
    assert!(
        serde_json::from_value::<SignedRuleShiftEnvelope>(json_val).is_err(),
        "campos extras inesperados devem ser rejeitados na desserialização"
    );
}
