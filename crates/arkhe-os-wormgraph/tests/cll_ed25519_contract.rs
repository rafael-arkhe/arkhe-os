//! Teste parametrizado de contrato para verificação Ed25519 de checkpoints CLL (`INV-CLL-02`).

use arkhe_os_wormgraph::{cll::Checkpoint, MmrState};
use ed25519_dalek::{Signer, SigningKey};

/// Contrato de verificação Ed25519 parametrizado sobre `(chave_pública, payload, assinatura)`.
trait Ed25519ContractVerifier {
    fn verify(&self, pk: &[u8; 32], payload: &[u8], sig: &[u8; 64]) -> bool;
}

/// Implementação real que exercita `Checkpoint::verify_signature()` para cada caso de contrato.
struct ProductionCheckpointVerifier;

impl ProductionCheckpointVerifier {
    fn verify_checkpoint(&self, cp: &Checkpoint) -> bool {
        cp.verify_signature()
    }
}

/// Adaptador do verificador de referência baseado em `ed25519-dalek` para payloads arbitrários.
struct Ed25519DalekReferenceVerifier;

impl Ed25519ContractVerifier for Ed25519DalekReferenceVerifier {
    fn verify(&self, pk: &[u8; 32], payload: &[u8], sig: &[u8; 64]) -> bool {
        let Ok(verifying_key) = ed25519_dalek::VerifyingKey::from_bytes(pk) else {
            return false;
        };
        let signature = ed25519_dalek::Signature::from_bytes(sig);
        verifying_key.verify_strict(payload, &signature).is_ok()
    }
}

fn sample_checkpoint() -> Checkpoint {
    let mut mmr = MmrState::empty();
    mmr.append([0x11; 32]).expect("append folha 1");
    mmr.append([0x22; 32]).expect("append folha 2");
    Checkpoint::from_mmr("arkhe:cll:contract-v1", &mmr, 1_700_000_123)
}

fn assert_ed25519_verification_contract<V: Ed25519ContractVerifier>(
    verifier: &V,
    cp: &Checkpoint,
    valid_pk: [u8; 32],
    valid_sig: [u8; 64],
    wrong_pk: [u8; 32],
) {
    let payload = cp.signing_payload();

    // 1. Assinatura válida é aceita.
    assert!(
        verifier.verify(&valid_pk, &payload, &valid_sig),
        "assinatura Ed25519 válida deve ser aceita"
    );

    // 2. Payload adulterado é rejeitado em todos os campos comprometidos.
    let mut tampered_identity = cp.clone();
    tampered_identity.log_identity.push_str(":tampered");
    assert!(
        !verifier.verify(&valid_pk, &tampered_identity.signing_payload(), &valid_sig),
        "log_identity adulterado deve ser rejeitado"
    );

    let mut tampered_size = cp.clone();
    tampered_size.tree_size += 1;
    assert!(
        !verifier.verify(&valid_pk, &tampered_size.signing_payload(), &valid_sig),
        "tree_size adulterado deve ser rejeitado"
    );

    let mut tampered_root = cp.clone();
    tampered_root.root[0] ^= 0xFF;
    assert!(
        !verifier.verify(&valid_pk, &tampered_root.signing_payload(), &valid_sig),
        "root adulterada deve ser rejeitada"
    );

    let mut tampered_ts = cp.clone();
    tampered_ts.timestamp += 1;
    assert!(
        !verifier.verify(&valid_pk, &tampered_ts.signing_payload(), &valid_sig),
        "timestamp adulterado deve ser rejeitado"
    );

    // 3. Chave pública errada é rejeitada.
    assert!(
        !verifier.verify(&wrong_pk, &payload, &valid_sig),
        "assinatura verificada com chave pública incorreta deve ser rejeitada"
    );

    // 4. Assinatura zerada ou malformada é rejeitada.
    assert!(
        !verifier.verify(&valid_pk, &payload, &[0u8; 64]),
        "assinatura zerada deve ser rejeitada"
    );

    let mut flipped_sig = valid_sig;
    flipped_sig[0] ^= 0x01;
    assert!(
        !verifier.verify(&valid_pk, &payload, &flipped_sig),
        "assinatura com bit invertido deve ser rejeitada"
    );
}

#[test]
fn inv_cll_02_contract_signing_payload_is_deterministic_and_binds_all_fields() {
    let cp = sample_checkpoint();
    let payload = cp.signing_payload();
    assert_eq!(payload, cp.signing_payload());
    assert!(payload.starts_with(b"arkhe-cll-checkpoint-v1"));

    let mut diff_identity = cp.clone();
    diff_identity.log_identity = "arkhe:cll:other".to_string();
    assert_ne!(payload, diff_identity.signing_payload());

    let mut diff_size = cp.clone();
    diff_size.tree_size += 1;
    assert_ne!(payload, diff_size.signing_payload());

    let mut diff_root = cp.clone();
    diff_root.root[31] ^= 0x01;
    assert_ne!(payload, diff_root.signing_payload());

    let mut diff_ts = cp.clone();
    diff_ts.timestamp += 1;
    assert_ne!(payload, diff_ts.signing_payload());
}

#[test]
fn inv_cll_02_contract_parameterized_ed25519_verification() {
    let cp = sample_checkpoint();
    let signing_key = SigningKey::from_bytes(&[0x33; 32]);
    let wrong_key = SigningKey::from_bytes(&[0x44; 32]);
    let valid_pk = signing_key.verifying_key().to_bytes();
    let wrong_pk = wrong_key.verifying_key().to_bytes();
    let valid_sig = signing_key.sign(&cp.signing_payload()).to_bytes();

    assert_ed25519_verification_contract(
        &Ed25519DalekReferenceVerifier,
        &cp,
        valid_pk,
        valid_sig,
        wrong_pk,
    );
}

#[test]
fn inv_cll_02_contract_production_checkpoint_verify_signature() {
    let signing_key = SigningKey::from_bytes(&[0x77; 32]);
    let wrong_key = SigningKey::from_bytes(&[0x88; 32]);

    let mut signed = sample_checkpoint();
    let sig = signing_key.sign(&signed.signing_payload());
    signed.signature = Some(sig.to_bytes().to_vec());
    signed.public_key = Some(signing_key.verifying_key().to_bytes());

    let verifier = ProductionCheckpointVerifier;

    // 1. Assinatura válida é aceita.
    assert!(
        verifier.verify_checkpoint(&signed),
        "Checkpoint::verify_signature deve aceitar assinatura Ed25519 válida"
    );

    // 2. Payload adulterado é rejeitado.
    let mut tampered_identity = signed.clone();
    tampered_identity.log_identity.push_str(":tampered");
    assert!(!verifier.verify_checkpoint(&tampered_identity));

    let mut tampered_size = signed.clone();
    tampered_size.tree_size += 1;
    assert!(!verifier.verify_checkpoint(&tampered_size));

    let mut tampered_root = signed.clone();
    tampered_root.root[0] ^= 0xFF;
    assert!(!verifier.verify_checkpoint(&tampered_root));

    let mut tampered_ts = signed.clone();
    tampered_ts.timestamp += 1;
    assert!(!verifier.verify_checkpoint(&tampered_ts));

    // 3. Chave pública errada ou inválida é rejeitada.
    let mut wrong_pk = signed.clone();
    wrong_pk.public_key = Some(wrong_key.verifying_key().to_bytes());
    assert!(!verifier.verify_checkpoint(&wrong_pk));

    let mut invalid_pk = signed.clone();
    invalid_pk.public_key = Some([0xFF; 32]);
    assert!(!verifier.verify_checkpoint(&invalid_pk));

    // 4. Assinatura zerada ou com bit invertido é rejeitada.
    let mut zero_sig = signed.clone();
    zero_sig.signature = Some(vec![0u8; 64]);
    assert!(!verifier.verify_checkpoint(&zero_sig));

    let mut flipped_sig = signed;
    flipped_sig.signature.as_mut().expect("assinatura")[0] ^= 0x01;
    assert!(!verifier.verify_checkpoint(&flipped_sig));
}

#[test]
fn inv_cll_02_contract_checkpoint_rejects_missing_malformed_and_zero_signatures() {
    let base = sample_checkpoint();

    // Sem assinatura nem chave pública.
    assert!(!base.verify_signature());

    // Assinatura presente, mas chave pública ausente.
    let mut missing_pk = base.clone();
    missing_pk.signature = Some(vec![0xAB; 64]);
    assert!(!missing_pk.verify_signature());

    // Chave pública presente, mas assinatura ausente.
    let mut missing_sig = base.clone();
    missing_sig.public_key = Some([0xCD; 32]);
    assert!(!missing_sig.verify_signature());

    // Comprimentos malformados (vazio, 63 bytes, 65 bytes).
    for malformed_len in [0usize, 63, 65] {
        let mut malformed = base.clone();
        malformed.public_key = Some([0xCD; 32]);
        malformed.signature = Some(vec![0xAB; malformed_len]);
        assert!(
            !malformed.verify_signature(),
            "assinatura de tamanho {malformed_len} deve ser rejeitada"
        );
    }

    // Assinatura zerada.
    let mut zero_sig = base;
    zero_sig.public_key = Some([0xCD; 32]);
    zero_sig.signature = Some(vec![0u8; 64]);
    assert!(!zero_sig.verify_signature());
}
