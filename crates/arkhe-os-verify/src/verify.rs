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
            "GATE_INVALID_VERIFYING_KEY" | "GATE_SIGNATURE_REJECTED" | "GATE_EVIDENCE_REQUIRED" => {
                Self::SignatureOrPolicyFailure
            }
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
    GateResult::fail_coded("GATE_EVIDENCE_REQUIRED")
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

fn gate_entry(gate_id: u8, name: &str, result: &GateResult) -> GateReportEntry {
    let status = match result {
        GateResult::Pass => "VERIFIED",
        GateResult::Fail(_) => "FAILED",
    };
    GateReportEntry {
        gate_id,
        name: name.to_string(),
        code: result.code().to_string(),
        status: status.to_string(),
    }
}

fn skipped_gate(gate_id: u8, name: &str) -> GateReportEntry {
    GateReportEntry {
        gate_id,
        name: name.to_string(),
        code: "GATE_SKIPPED".to_string(),
        status: "SKIPPED".to_string(),
    }
}

/// Executa o pipeline completo de 4 gates via `verify_with_evidence` e retorna o relatório estruturado.
pub fn verify_report(
    artifact_label: &str,
    evidence: VerificationEvidence<'_>,
) -> VerificationReport {
    let record_hash = encode_hex(blake3::hash(evidence.artifact).as_bytes());
    let overall = verify_with_evidence(evidence);
    let exit_code = VerifyExitCode::from_gate_result(&overall);

    let g0 = gate_sanitization(evidence.artifact);
    let gates = if matches!(g0, GateResult::Fail(_)) {
        vec![
            gate_entry(0, "Sanitização", &g0),
            skipped_gate(1, "Hash"),
            skipped_gate(2, "Assinatura"),
            skipped_gate(3, "Inclusão"),
        ]
    } else {
        let g1 = gate_hash(evidence.artifact, evidence.expected_blake3);
        if matches!(g1, GateResult::Fail(_)) {
            vec![
                gate_entry(0, "Sanitização", &g0),
                gate_entry(1, "Hash", &g1),
                skipped_gate(2, "Assinatura"),
                skipped_gate(3, "Inclusão"),
            ]
        } else {
            let g2 = gate_signature(
                evidence.artifact,
                evidence.verifying_key,
                evidence.signature,
            );
            if matches!(g2, GateResult::Fail(_)) {
                vec![
                    gate_entry(0, "Sanitização", &g0),
                    gate_entry(1, "Hash", &g1),
                    gate_entry(2, "Assinatura", &g2),
                    skipped_gate(3, "Inclusão"),
                ]
            } else {
                let g3 = gate_inclusion(
                    evidence.artifact,
                    evidence.leaf_index,
                    evidence.siblings,
                    evidence.root,
                );
                vec![
                    gate_entry(0, "Sanitização", &g0),
                    gate_entry(1, "Hash", &g1),
                    gate_entry(2, "Assinatura", &g2),
                    gate_entry(3, "Inclusão", &g3),
                ]
            }
        }
    };

    VerificationReport {
        status: if overall == GateResult::Pass {
            "VERIFIED".to_string()
        } else {
            "FAILED".to_string()
        },
        artifact: artifact_label.to_string(),
        record_hash,
        exit_code: exit_code.as_u8(),
        gates,
    }
}

/// Relatório fail-closed quando um artefato é verificado sem evidência criptográfica.
pub fn verify_report_without_evidence(artifact_label: &str, artifact: &[u8]) -> VerificationReport {
    let record_hash = encode_hex(blake3::hash(artifact).as_bytes());
    let overall = verify_4_gates(artifact);
    let exit_code = VerifyExitCode::from_gate_result(&overall);

    let g0 = gate_sanitization(artifact);
    let gates = if matches!(g0, GateResult::Fail(_)) {
        vec![
            gate_entry(0, "Sanitização", &g0),
            skipped_gate(1, "Hash"),
            skipped_gate(2, "Assinatura"),
            skipped_gate(3, "Inclusão"),
        ]
    } else {
        vec![
            gate_entry(0, "Sanitização", &GateResult::Pass),
            skipped_gate(1, "Hash"),
            gate_entry(2, "Assinatura", &overall),
            skipped_gate(3, "Inclusão"),
        ]
    };

    VerificationReport {
        status: "FAILED".to_string(),
        artifact: artifact_label.to_string(),
        record_hash,
        exit_code: exit_code.as_u8(),
        gates,
    }
}

/// Decodifica e verifica um `ReceiptEnvelope` CBOR sob `SuitePolicy::mldsa65_only()`,
/// falhando fechado em chave ausente, CBOR malformado ou suítes não permitidas.
pub fn verify_envelope_report(
    envelope_label: &str,
    envelope_cbor: &[u8],
    public_key: Option<&[u8]>,
) -> VerificationReport {
    let fallback_hash = encode_hex(blake3::hash(envelope_cbor).as_bytes());

    let Some(pk) = public_key else {
        let missing_key = GateResult::fail_coded("GATE_EVIDENCE_REQUIRED");
        return VerificationReport {
            status: "FAILED".to_string(),
            artifact: envelope_label.to_string(),
            record_hash: fallback_hash,
            exit_code: VerifyExitCode::SignatureOrPolicyFailure.as_u8(),
            gates: vec![
                gate_entry(0, "Sanitização", &GateResult::Pass),
                skipped_gate(1, "Hash"),
                gate_entry(2, "Assinatura", &missing_key),
                skipped_gate(3, "Inclusão"),
            ],
        };
    };

    if pk.is_empty() {
        let invalid_key = GateResult::fail_coded("GATE_INVALID_VERIFYING_KEY");
        return VerificationReport {
            status: "FAILED".to_string(),
            artifact: envelope_label.to_string(),
            record_hash: fallback_hash,
            exit_code: VerifyExitCode::SignatureOrPolicyFailure.as_u8(),
            gates: vec![
                gate_entry(0, "Sanitização", &GateResult::Pass),
                skipped_gate(1, "Hash"),
                gate_entry(2, "Assinatura", &invalid_key),
                skipped_gate(3, "Inclusão"),
            ],
        };
    }

    match crate::envelope::decode_and_verify_receipt_envelope(
        envelope_cbor,
        pk,
        &crate::envelope::SuitePolicy::mldsa65_only(),
    ) {
        Ok((env, _)) => VerificationReport {
            status: "VERIFIED".to_string(),
            artifact: envelope_label.to_string(),
            record_hash: encode_hex(&env.canonical_digest()),
            exit_code: VerifyExitCode::Verified.as_u8(),
            gates: vec![
                gate_entry(0, "Sanitização", &GateResult::Pass),
                gate_entry(1, "Hash", &GateResult::Pass),
                gate_entry(2, "Assinatura", &GateResult::Pass),
                gate_entry(3, "Inclusão", &GateResult::Pass),
            ],
        },
        Err(_) => {
            let rejected = GateResult::fail_coded("GATE_SIGNATURE_REJECTED");
            VerificationReport {
                status: "FAILED".to_string(),
                artifact: envelope_label.to_string(),
                record_hash: fallback_hash,
                exit_code: VerifyExitCode::SignatureOrPolicyFailure.as_u8(),
                gates: vec![
                    gate_entry(0, "Sanitização", &GateResult::Pass),
                    gate_entry(1, "Hash", &GateResult::Pass),
                    gate_entry(2, "Assinatura", &rejected),
                    skipped_gate(3, "Inclusão"),
                ],
            }
        }
    }
}

/// Formata o relatório para leitura humana localizada (`pt-BR` por padrão via `arkhe-l10n`).
pub fn format_human_report(report: &VerificationReport, locale: arkhe_l10n::Locale) -> String {
    let mut out = String::new();
    for gate in &report.gates {
        let icon = match gate.status.as_str() {
            "VERIFIED" => "✓",
            "FAILED" => "✗",
            _ => "○",
        };
        let detail = if gate.code == "GATE_SKIPPED" {
            match locale {
                arkhe_l10n::Locale::PtBr => "Ignorado.".to_string(),
                arkhe_l10n::Locale::EnUs => "Skipped.".to_string(),
            }
        } else {
            let key = format!("gate.code.{}", gate.code);
            let msg = arkhe_l10n::t_for(locale, &key);
            if gate.status == "VERIFIED" {
                msg.to_string()
            } else {
                format!("{}: {msg}", gate.code)
            }
        };
        out.push_str(&format!(
            "{icon} Gate {} · {:<14} {detail}\n",
            gate.gate_id, gate.name
        ));
    }
    out.push_str("─────────────────────────────────────────────────────────────\n");
    match locale {
        arkhe_l10n::Locale::PtBr => {
            out.push_str(&format!("Resultado: {}\n", report.status));
            out.push_str(&format!("record_hash: {}\n", report.record_hash));
            out.push_str(&format!("Código de Saída: {}\n", report.exit_code));
        }
        arkhe_l10n::Locale::EnUs => {
            out.push_str(&format!("Result: {}\n", report.status));
            out.push_str(&format!("record_hash: {}\n", report.record_hash));
            out.push_str(&format!("Exit Code: {}\n", report.exit_code));
        }
    }
    out
}

/// Codifica bytes em hexadecimal minúsculo.
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

/// Decodifica string hexadecimal (com ou sem prefixo `0x`).
pub fn decode_hex(input: &str) -> Result<Vec<u8>, String> {
    let trimmed = input.trim();
    let hex_str = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if !hex_str.len().is_multiple_of(2) {
        return Err("comprimento hexadecimal ímpar".to_string());
    }
    let bytes = hex_str.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = hex_nibble(pair[0])
            .ok_or_else(|| format!("caractere hexadecimal inválido: '{}'", pair[0] as char))?;
        let lo = hex_nibble(pair[1])
            .ok_or_else(|| format!("caractere hexadecimal inválido: '{}'", pair[1] as char))?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/// Decodifica string hexadecimal em um array fixo de `N` bytes.
pub fn decode_hex_array<const N: usize>(input: &str, field: &str) -> Result<[u8; N], String> {
    let bytes = decode_hex(input).map_err(|err| format!("{field}: {err}"))?;
    let len = bytes.len();
    bytes
        .try_into()
        .map_err(|_| format!("{field}: esperado {N} bytes em hexadecimal, obtido {len}"))
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}
