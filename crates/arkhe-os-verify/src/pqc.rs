//! Verificação pós-quântica fail-closed para `ML-DSA-65` (FIPS 204),
//! `AKG-MMR-v2` (via `arkhe-mmr`) e `AKG-CBOR-v1` com `BLAKE3`.
//!
//! Este módulo rejeita estritamente chaves e assinaturas legadas `ML-DSA-44`
//! (1312B / 2420B) e não utiliza RNG de sistema na verificação.

use arkhe_mmr::{verify_inclusion_proof, InclusionProof};
use arkhe_os_core::types::GateResult;
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Verifier};

pub const MLDSA65_PK_LEN: usize = ml_dsa_65::PK_LEN;
pub const MLDSA65_SIG_LEN: usize = ml_dsa_65::SIG_LEN;

/// Registro unificado de contextos FIPS 204 (ML-DSA-65) compartilhado entre os repositórios Arkhe.
///
/// Contexto vazio (`b""`) é proibido em verificação ativa (modo fail-closed).
///
/// # Invariante de domínio canônico
///
/// Os bytes retornados por [`Self::as_bytes`] são separadores criptográficos normativos
/// imutáveis e independentes de [`arkhe_l10n::Locale`] (`pt-BR` ou `en-US`): nunca devem
/// ser traduzidos ou localizados.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Fips204Context {
    WormgraphV1,
    EvidentialV2,
    AfirV2,
    Rfc0002V1,
    C2paClaimV1,
    RbbEvidenceV3,
    RbbAttestV1,
}

impl Fips204Context {
    /// Catálogo normativo completo de contextos FIPS 204 registrados e imutáveis.
    pub const ALL: [Self; 7] = [
        Self::WormgraphV1,
        Self::EvidentialV2,
        Self::AfirV2,
        Self::Rfc0002V1,
        Self::C2paClaimV1,
        Self::RbbEvidenceV3,
        Self::RbbAttestV1,
    ];

    pub const fn as_bytes(self) -> &'static [u8] {
        match self {
            Self::WormgraphV1 => b"arkhe-wormgraph-v1",
            Self::EvidentialV2 => b"arkhe-evidential-v2",
            Self::AfirV2 => b"arkhe-afir-v2",
            Self::Rfc0002V1 => b"arkhe-rfc0002-v1",
            Self::C2paClaimV1 => b"arkhe-c2pa-claim-v1",
            Self::RbbEvidenceV3 => b"ARKHE_RBB_EVIDENCE_V3",
            Self::RbbAttestV1 => b"ARKHE_RBB_ATTEST_V1",
        }
    }

    pub fn is_registered(ctx: &[u8]) -> bool {
        matches!(
            ctx,
            b"arkhe-wormgraph-v1"
                | b"arkhe-evidential-v2"
                | b"arkhe-afir-v2"
                | b"arkhe-rfc0002-v1"
                | b"arkhe-c2pa-claim-v1"
                | b"ARKHE_RBB_EVIDENCE_V3"
                | b"ARKHE_RBB_ATTEST_V1"
        )
    }
}

/// Verifica uma assinatura `ML-DSA-65` (FIPS 204) de forma estritamente fail-closed.
///
/// Rejeita chaves ou assinaturas com tamanho incorreto (incluindo `ML-DSA-44` legado),
/// contexto vazio (`&[]`), contextos não registrados ou com mais de 255 bytes, ou assinaturas inválidas.
///
/// O veredito criptográfico e os contextos aceitos são invariantes frente ao `Locale` ativo.
pub fn verify_mldsa65_strict(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    context: &[u8],
) -> Result<(), String> {
    if context.is_empty() {
        return Err("contexto FIPS 204 vazio é proibido em verificação ativa (fail-closed)".into());
    }
    if context.len() > 255 {
        return Err("contexto FIPS 204 excede o limite normativo de 255 bytes".into());
    }
    if !Fips204Context::is_registered(context) {
        return Err("contexto FIPS 204 não registrado no catálogo normativo Arkhe".into());
    }
    if public_key.len() != MLDSA65_PK_LEN {
        return Err(format!(
            "tamanho inválido da chave pública ML-DSA-65: esperado {} bytes, recebido {} bytes",
            MLDSA65_PK_LEN,
            public_key.len()
        ));
    }
    if signature.len() != MLDSA65_SIG_LEN {
        return Err(format!(
            "tamanho inválido da assinatura ML-DSA-65: esperado {} bytes, recebido {} bytes",
            MLDSA65_SIG_LEN,
            signature.len()
        ));
    }

    let pk_arr: [u8; MLDSA65_PK_LEN] = public_key
        .try_into()
        .map_err(|_| "falha ao converter chave pública ML-DSA-65".to_string())?;
    let sig_arr: [u8; MLDSA65_SIG_LEN] = signature
        .try_into()
        .map_err(|_| "falha ao converter assinatura ML-DSA-65".to_string())?;

    let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_arr)
        .map_err(|_| "chave pública ML-DSA-65 malformada".to_string())?;

    if pk.verify(message, &sig_arr, context) {
        Ok(())
    } else {
        Err("assinatura ML-DSA-65 inválida para a mensagem e contexto informados".into())
    }
}

/// Verifica evidência híbrida (Ed25519 + ML-DSA-65 + prova de inclusão `AKG-MMR-v2`).
pub struct HybridPqcEvidence<'a> {
    pub artifact: &'a [u8],
    pub expected_blake3: &'a [u8; 32],
    pub ed25519_pk: &'a [u8; 32],
    pub ed25519_sig: &'a [u8; 64],
    pub mldsa65_pk: &'a [u8],
    pub mldsa65_sig: &'a [u8],
    pub fips204_context: &'a [u8],
    pub mmr_leaf: &'a [u8; 32],
    pub mmr_proof: &'a InclusionProof,
    pub mmr_root: &'a [u8; 32],
}

pub fn verify_hybrid_pqc(evidence: HybridPqcEvidence<'_>) -> GateResult {
    if let GateResult::Fail(err) = crate::gates::gate_sanitization(evidence.artifact) {
        return GateResult::Fail(err);
    }
    if let GateResult::Fail(err) =
        crate::gates::gate_hash(evidence.artifact, evidence.expected_blake3)
    {
        return GateResult::Fail(err);
    }
    if let GateResult::Fail(err) =
        crate::gates::gate_signature(evidence.artifact, evidence.ed25519_pk, evidence.ed25519_sig)
    {
        return GateResult::Fail(err);
    }
    if let Err(err) = verify_mldsa65_strict(
        evidence.mldsa65_pk,
        evidence.artifact,
        evidence.mldsa65_sig,
        evidence.fips204_context,
    ) {
        return GateResult::Fail(err);
    }
    if !verify_inclusion_proof(evidence.mmr_leaf, evidence.mmr_proof, evidence.mmr_root) {
        return GateResult::Fail("prova de inclusão AKG-MMR-v2 inválida".into());
    }
    GateResult::Pass
}

/// Codificação determinística `AKG-CBOR-v1` (RFC 8949 §4.2) sobre `serde_json::Value`.
pub fn encode_akg_cbor_v1(value: &serde_json::Value) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    encode_value(value, &mut out)?;
    Ok(out)
}

/// Retorna o digest `BLAKE3` de 32 bytes da codificação canônica `AKG-CBOR-v1`.
///
/// O digest resultante é determinístico e bit-a-bit idêntico independentemente do `Locale` ativo.
pub fn akg_cbor_v1_blake3(value: &serde_json::Value) -> Result<[u8; 32], String> {
    let bytes = encode_akg_cbor_v1(value)?;
    Ok(*blake3::hash(&bytes).as_bytes())
}

fn write_type_and_len(major: u8, val: u64, out: &mut Vec<u8>) {
    let m = major << 5;
    if val < 24 {
        out.push(m | (val as u8));
    } else if val <= u8::MAX as u64 {
        out.push(m | 24);
        out.push(val as u8);
    } else if val <= u16::MAX as u64 {
        out.push(m | 25);
        out.extend_from_slice(&(val as u16).to_be_bytes());
    } else if val <= u32::MAX as u64 {
        out.push(m | 26);
        out.extend_from_slice(&(val as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

fn encode_value(value: &serde_json::Value, out: &mut Vec<u8>) -> Result<(), String> {
    match value {
        serde_json::Value::Null => out.push(0xf6),
        serde_json::Value::Bool(false) => out.push(0xf4),
        serde_json::Value::Bool(true) => out.push(0xf5),
        serde_json::Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                write_type_and_len(0, u, out);
            } else if let Some(i) = n.as_i64() {
                if i >= 0 {
                    write_type_and_len(0, i as u64, out);
                } else {
                    write_type_and_len(1, (-1i128 - i as i128) as u64, out);
                }
            } else {
                return Err("AKG-CBOR-v1 proíbe números de ponto flutuante".into());
            }
        }
        serde_json::Value::String(s) => {
            write_type_and_len(3, s.len() as u64, out);
            out.extend_from_slice(s.as_bytes());
        }
        serde_json::Value::Array(items) => {
            write_type_and_len(4, items.len() as u64, out);
            for item in items {
                encode_value(item, out)?;
            }
        }
        serde_json::Value::Object(map) => {
            let mut entries: Vec<(Vec<u8>, &serde_json::Value)> = Vec::with_capacity(map.len());
            for (k, v) in map {
                let mut kb = Vec::new();
                write_type_and_len(3, k.len() as u64, &mut kb);
                kb.extend_from_slice(k.as_bytes());
                entries.push((kb, v));
            }
            entries.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| a.0.cmp(&b.0)));
            write_type_and_len(5, entries.len() as u64, out);
            for (kb, v) in entries {
                out.extend_from_slice(&kb);
                encode_value(v, out)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_mmr::{Mmr, PROFILE_ID};
    use ed25519_dalek::{Signer as EdSigner, SigningKey as EdSigningKey};
    use fips204::traits::{KeyGen, Signer as FipsSigner};

    #[test]
    fn rejeita_contexto_vazio_em_is_registered_e_verify_mldsa65_strict() {
        assert!(
            !Fips204Context::is_registered(b""),
            "contexto FIPS 204 vazio não pode ser aceito em is_registered"
        );

        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[0x42u8; 32]);
        let msg = b"payload-teste-contexto-vazio";
        // Assinatura criptograficamente válida sob contexto vazio para provar que
        // a rejeição ocorre de forma fail-closed pela política de contexto.
        let sig = sk
            .try_sign_with_seed(&[0u8; 32], msg, b"")
            .expect("assinatura FIPS 204 determinística");
        let pk_bytes = pk.into_bytes();

        let err = verify_mldsa65_strict(&pk_bytes, msg, &sig, b"")
            .expect_err("verify_mldsa65_strict deve rejeitar contexto vazio fail-closed");
        assert!(
            err.contains("vazio"),
            "erro esperado em pt-BR citando contexto vazio, recebido: {err}"
        );
    }

    #[test]
    fn aceita_todos_os_contextos_registrados_nao_vazios_em_verify_mldsa65_strict() {
        let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[0x11u8; 32]);
        let pk_bytes = pk.into_bytes();
        let msg = b"payload-teste-contextos-registrados";

        for ctx in Fips204Context::ALL {
            let ctx_bytes = ctx.as_bytes();
            assert!(!ctx_bytes.is_empty());
            assert!(Fips204Context::is_registered(ctx_bytes));
            let sig = sk
                .try_sign_with_seed(&[0u8; 32], msg, ctx_bytes)
                .expect("assinatura FIPS 204 determinística");
            verify_mldsa65_strict(&pk_bytes, msg, &sig, ctx_bytes)
                .unwrap_or_else(|e| panic!("contexto registrado {:?} deveria passar: {e}", ctx));
        }
    }

    #[test]
    fn verify_hybrid_pqc_rejeita_contexto_vazio_e_aceita_contexto_registrado() {
        let artifact = b"artefato-evidencia-hibrida-pqc";
        let expected_blake3 = *blake3::hash(artifact).as_bytes();

        let ed_sk = EdSigningKey::from_bytes(&[0x23u8; 32]);
        let ed_pk = ed_sk.verifying_key().to_bytes();
        let ed_sig = ed_sk.sign(artifact).to_bytes();

        let (mldsa_pk, mldsa_sk) = ml_dsa_65::KG::keygen_from_seed(&[0x34u8; 32]);
        let mldsa_pk_bytes = mldsa_pk.into_bytes();

        let mmr = Mmr::from_raw_leaves(&[&expected_blake3[..]]);
        let mmr_root = mmr.root();
        let mmr_proof = InclusionProof {
            profile: PROFILE_ID.to_string(),
            leaf_index: 0,
            total_leaves: 1,
            hashes: vec![],
            directions: vec![],
        };

        // 1. Contexto vazio com assinatura válida deve falhar fail-closed.
        let empty_ctx_sig = mldsa_sk
            .try_sign_with_seed(&[0u8; 32], artifact, b"")
            .expect("assinatura FIPS 204 com contexto vazio");
        let empty_res = verify_hybrid_pqc(HybridPqcEvidence {
            artifact,
            expected_blake3: &expected_blake3,
            ed25519_pk: &ed_pk,
            ed25519_sig: &ed_sig,
            mldsa65_pk: &mldsa_pk_bytes,
            mldsa65_sig: &empty_ctx_sig,
            fips204_context: b"",
            mmr_leaf: &expected_blake3,
            mmr_proof: &mmr_proof,
            mmr_root: &mmr_root,
        });
        match empty_res {
            GateResult::Fail(err) => assert!(
                err.contains("vazio"),
                "erro esperado em pt-BR citando contexto vazio, recebido: {err}"
            ),
            GateResult::Pass => {
                panic!("verify_hybrid_pqc não pode aceitar contexto FIPS 204 vazio")
            }
        }

        // 2. Contexto registrado não vazio continua passando.
        let valid_ctx = Fips204Context::WormgraphV1.as_bytes();
        let valid_sig = mldsa_sk
            .try_sign_with_seed(&[0u8; 32], artifact, valid_ctx)
            .expect("assinatura FIPS 204 com contexto registrado");
        let valid_res = verify_hybrid_pqc(HybridPqcEvidence {
            artifact,
            expected_blake3: &expected_blake3,
            ed25519_pk: &ed_pk,
            ed25519_sig: &ed_sig,
            mldsa65_pk: &mldsa_pk_bytes,
            mldsa65_sig: &valid_sig,
            fips204_context: valid_ctx,
            mmr_leaf: &expected_blake3,
            mmr_proof: &mmr_proof,
            mmr_root: &mmr_root,
        });
        assert_eq!(valid_res, GateResult::Pass);
    }
}
