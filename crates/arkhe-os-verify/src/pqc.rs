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
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Fips204Context {
    LegacyEmpty,
    WormgraphV1,
    EvidentialV2,
    AfirV2,
    Rfc0002V1,
    C2paClaimV1,
    RbbEvidenceV3,
    RbbAttestV1,
}

impl Fips204Context {
    pub const fn as_bytes(self) -> &'static [u8] {
        match self {
            Self::LegacyEmpty => b"",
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
            b""
                | b"arkhe-wormgraph-v1"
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
/// contextos não registrados ou com mais de 255 bytes, ou assinaturas inválidas.
pub fn verify_mldsa65_strict(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
    context: &[u8],
) -> Result<(), String> {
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
    if let GateResult::Fail(err) = crate::gates::gate_signature(
        evidence.artifact,
        evidence.ed25519_pk,
        evidence.ed25519_sig,
    ) {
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
