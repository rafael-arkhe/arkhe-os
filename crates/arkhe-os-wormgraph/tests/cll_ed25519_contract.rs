//! Teste parametrizado de contrato para verificação Ed25519 de checkpoints CLL (`INV-CLL-02`).

use arkhe_os_wormgraph::{cll::Checkpoint, MmrState};

/// Contrato de verificação Ed25519 parametrizado sobre `(chave_pública, payload, assinatura)`.
trait Ed25519ContractVerifier {
    fn verify(&self, pk: &[u8; 32], payload: &[u8], sig: &[u8; 64]) -> bool;
}

/// Harness de referência para validar o contrato parametrizado antes da integração
/// com `ed25519-dalek` no código de produção.
struct ReferenceContractVerifier {
    expected_pk: [u8; 32],
    expected_payload: Vec<u8>,
    expected_sig: [u8; 64],
}

impl Ed25519ContractVerifier for ReferenceContractVerifier {
    fn verify(&self, pk: &[u8; 32], payload: &[u8], sig: &[u8; 64]) -> bool {
        *pk == self.expected_pk && payload == self.expected_payload && *sig == self.expected_sig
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
    let valid_pk = [0x33; 32];
    let wrong_pk = [0x44; 32];
    let valid_sig = [0x55; 64];

    let verifier = ReferenceContractVerifier {
        expected_pk: valid_pk,
        expected_payload: cp.signing_payload(),
        expected_sig: valid_sig,
    };

    assert_ed25519_verification_contract(&verifier, &cp, valid_pk, valid_sig, wrong_pk);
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
