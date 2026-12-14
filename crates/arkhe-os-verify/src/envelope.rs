//! Versioned multi-suite receipt envelope emission (`SuiteId::MlDsa65` only)
//! and fail-closed `SuitePolicy` verification for `arkhe-os-verify`.

use arkhe_os_core::types::GateResult;
pub use arkhe_verify_primitives::{
    blake3_bytes, decode_and_verify_receipt_envelope, verify_receipt_envelope, EnvelopeError,
    Fips204Context, MmrProofRef, ReceiptEnvelope, SuiteId, SuitePolicy, ML_DSA_65_PUBLIC_KEY_LEN,
    RECEIPT_ENVELOPE_VERSION_V1,
};

/// Emits a versioned [`ReceiptEnvelope`] over `artifact` using
/// [`SuiteId::MlDsa65`] exclusively.
pub fn emit_ml_dsa_65_envelope(
    artifact: &[u8],
    context: Fips204Context,
    mmr_proof: Option<MmrProofRef>,
    seed: &[u8; 32],
) -> Result<(ReceiptEnvelope, [u8; ML_DSA_65_PUBLIC_KEY_LEN]), GateResult> {
    if let GateResult::Fail(err) = crate::gates::gate_sanitization(artifact) {
        return Err(GateResult::Fail(err));
    }
    use fips204::traits::{KeyGen, SerDes, Signer};
    let (pk, sk) = fips204::ml_dsa_65::KG::keygen_from_seed(seed);
    let mut envelope =
        ReceiptEnvelope::new_ml_dsa_65(context, blake3_bytes(artifact), mmr_proof, Vec::new());
    let digest = envelope.canonical_digest();
    let sig = sk
        .try_sign_with_seed(&[0u8; 32], &digest, envelope.context.as_bytes())
        .map_err(|_| GateResult::Fail("Falha ao assinar envelope ML-DSA-65".into()))?;
    envelope.signature = sig.to_vec();
    Ok((envelope, pk.into_bytes()))
}

/// Verifies a versioned [`ReceiptEnvelope`] against `public_key` under an
/// explicit [`SuitePolicy`] (fail-closed on disallowed suites).
pub fn gate_receipt_envelope(
    envelope: &ReceiptEnvelope,
    public_key: &[u8],
    policy: &SuitePolicy,
) -> GateResult {
    match verify_receipt_envelope(envelope, public_key, policy) {
        Ok(_) => GateResult::Pass,
        Err(err) => GateResult::Fail(format!("Envelope rejeitado: {err}")),
    }
}

/// Verifies a versioned [`ReceiptEnvelope`] using the production default policy
/// ([`SuitePolicy::mldsa65_only`]).
pub fn verify_receipt_envelope_default(
    envelope: &ReceiptEnvelope,
    public_key: &[u8],
) -> GateResult {
    gate_receipt_envelope(envelope, public_key, &SuitePolicy::mldsa65_only())
}
