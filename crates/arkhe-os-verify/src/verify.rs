use std::process::ExitCode;

use crate::gates::{gate_hash, gate_inclusion, gate_sanitization, gate_signature};
use arkhe_os_core::types::GateResult;
use serde::{Deserialize, Serialize};

/// Código de saída semântico do subcomando `arkhe-verify verify` (0 a 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum VerifyExitCode {
    /// Todos os gates e políticas criptográficas foram aprovados (`VERIFIED`).
    Verified = 0,
    /// Erro de CLI, E/S ou análise de entrada.
    CliOrIoError = 1,
    /// Falha no Gate 0 (sanitização) ou Gate 1 (digest BLAKE3).
    SanitizationOrHashFailure = 2,
    /// Falha no Gate 2 (assinatura), ausência de evidência ou política de envelope.
    SignatureOrPolicyFailure = 3,
    /// Falha no Gate 3 (prova de inclusão Merkle).
    InclusionFailure = 4,
}

impl VerifyExitCode {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn from_gate_result(result: &GateResult) -> Self {
        match result.code() {
            "GATE_PASS" => Self::Verified,
            "GATE_EMPTY_INPUT" | "GATE_INPUT_TOO_LARGE" | "GATE_HASH_MISMATCH" => {
                Self::SanitizationOrHashFailure
            }
            "GATE_INVALID_VERIFYING_KEY"
            | "GATE_SIGNATURE_REJECTED"
            | "GATE_EVIDENCE_REQUIRED" => Self::SignatureOrPolicyFailure,
            "GATE_INCLUSION_PROOF_INVALID" => Self::InclusionFailure,
            _ => Self::SignatureOrPolicyFailure,
        }
    }
}

impl From<VerifyExitCode> for ExitCode {
    fn from(code: VerifyExitCode) -> Self {
        ExitCode::from(code.as_u8())
    }
}

/// Entrada estruturada por gate no relatório de verificação.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateReportEntry {
    pub gate_id: u8,
    pub name: String,
    pub code: String,
    pub status: String,
}

/// Relatório estruturado emitido pelo subcomando `arkhe-verify verify`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationReport {
    pub status: String,
    pub artifact: String,
    pub record_hash: String,
    pub exit_code: u8,
    pub gates: Vec<GateReportEntry>,
}

/// Estrutura JSON aceita via `--evidence <arquivo.json>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceFile {
    #[serde(alias = "hash")]
    pub expected_blake3: String,
    #[serde(alias = "key")]
    pub verifying_key: String,
    #[serde(alias = "sig")]
    pub signature: String,
    #[serde(default)]
    pub leaf_index: u64,
    #[serde(default)]
    pub siblings: Vec<String>,
    pub root: String,
}

#[derive(Clone, Copy)]
pub struct VerificationEvidence<'a> {
    pub artifact: &'a [u8],
    pub expected_blake3: &'a [u8; 32],
    pub verifying_key: &'a [u8; 32],
    pub signature: &'a [u8; 64],
    pub leaf_index: u64,
    pub siblings: &'a [[u8; 32]],
    pub root: &'a [u8; 32],
}

/// Artifact bytes alone are not a verification. Signature and inclusion stay closed.
pub fn verify_4_gates(data: &[u8]) -> GateResult {
    if let GateResult::Fail(err) = gate_sanitization(data) {
        return GateResult::Fail(err);
    }
    GateResult::Fail("Assinatura Ed25519 e prova de inclusão são obrigatórias".into())
}

pub fn verify_with_evidence(evidence: VerificationEvidence<'_>) -> GateResult {
    if let GateResult::Fail(err) = gate_sanitization(evidence.artifact) {
        return GateResult::Fail(err);
    }
    if let GateResult::Fail(err) = gate_hash(evidence.artifact, evidence.expected_blake3) {
        return GateResult::Fail(err);
    }
    if let GateResult::Fail(err) = gate_signature(
        evidence.artifact,
        evidence.verifying_key,
        evidence.signature,
    ) {
        return GateResult::Fail(err);
    }
    gate_inclusion(
        evidence.artifact,
        evidence.leaf_index,
        evidence.siblings,
        evidence.root,
    )
}
