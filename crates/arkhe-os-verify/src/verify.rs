use std::collections::HashSet;
use std::fmt;
use std::process::ExitCode;

use arkhe_l10n::Locale;
use arkhe_os_core::types::GateResult;
use serde::{Deserialize, Serialize};

use crate::envelope::{
    decode_and_verify_receipt_envelope, EnvelopeError, SuitePolicy, ML_DSA_65_PUBLIC_KEY_LEN,
};
use crate::gates::{gate_hash, gate_inclusion, gate_sanitization, gate_signature};
use crate::pqc::{verify_mldsa65_strict, Fips204Context};
use crate::replication_manifest::{
    DecodedReplicationManifest, ReplicationManifestError, ReplicationManifestV1,
};

/// Separador de domínio canônico para digests de atualizações de regra em tempo real.
///
/// Invariante normativa: esta constante é imutável e independente de [`Locale`];
/// nunca deve ser traduzida ou localizada.
pub const RULE_SHIFT_DOMAIN_SEPARATOR: &[u8] = b"arkhe-os:realtime-rule-shift:v1";

/// Contexto FIPS 204 padrão (não vazio e registrado) para envelopes de atualização de regra.
///
/// Invariante normativa: permanece bit-a-bit idêntico independentemente do [`Locale`] ativo.
pub const RULE_SHIFT_FIPS204_CONTEXT: &[u8] = Fips204Context::Rfc0002V1.as_bytes();

/// Envelope autenticado e ordenado para atualizações de regra/política em tempo real.
///
/// Toda mudança de regra em tempo real exige assinatura criptográfica `ML-DSA-65`
/// com contexto FIPS 204 não vazio, número de sequência estritamente monotônico
/// e nonce único de 32 bytes para proteção anti-replay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedRuleShiftEnvelope {
    /// Identificador não vazio da regra ou política alvo.
    pub rule_id: String,
    /// Conteúdo da atualização de regra/política (sujeito à sanitização do Gate 0).
    pub policy_payload: Vec<u8>,
    /// Número de sequência estritamente monotônico (`> última sequência aplicada`).
    pub sequence: u64,
    /// Nonce criptográfico único de 32 bytes (não pode ser composto apenas de zeros).
    pub nonce: [u8; 32],
    /// Contexto FIPS 204 não vazio registrado no catálogo normativo Arkhe.
    pub fips204_context: Vec<u8>,
    /// Assinatura `ML-DSA-65` sobre [`Self::canonical_digest`].
    pub signature: Vec<u8>,
}

impl SignedRuleShiftEnvelope {
    /// Calcula o digest `BLAKE3` canônico do envelope com separador de domínio e
    /// prefixação explícita de comprimento para todos os campos variáveis.
    ///
    /// Invariante normativa: o digest retornado é bit-a-bit idêntico sob qualquer [`Locale`]
    /// (`Locale::PtBr` ou `Locale::EnUs`), pois depende apenas dos bytes canônicos do envelope
    /// e de [`RULE_SHIFT_DOMAIN_SEPARATOR`].
    #[must_use]
    pub fn canonical_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(RULE_SHIFT_DOMAIN_SEPARATOR);
        hasher.update(&(self.rule_id.len() as u64).to_be_bytes());
        hasher.update(self.rule_id.as_bytes());
        hasher.update(&(self.policy_payload.len() as u64).to_be_bytes());
        hasher.update(&self.policy_payload);
        hasher.update(&self.sequence.to_be_bytes());
        hasher.update(&self.nonce);
        hasher.update(&(self.fips204_context.len() as u64).to_be_bytes());
        hasher.update(&self.fips204_context);
        *hasher.finalize().as_bytes()
    }
}

/// Erro fail-closed retornado ao rejeitar uma atualização de regra em tempo real.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleShiftError {
    /// Atualização recebida sem assinatura criptográfica.
    UnsignedUpdate,
    /// Identificador de regra ausente ou vazio.
    EmptyRuleId,
    /// Payload rejeitado pelo gate de sanitização.
    InvalidPayload(String),
    /// Nonce composto exclusivamente por zeros.
    ZeroNonce,
    /// Sequência igual ou inferior à última sequência aplicada (replay ou regressão).
    SequenceRegression { expected_gt: u64, received: u64 },
    /// Nonce já consumido anteriormente (tentativa de replay).
    ReplayedNonce,
    /// Falha na verificação criptográfica `ML-DSA-65` ou contexto FIPS 204 inválido.
    InvalidSignature(String),
}

impl fmt::Display for RuleShiftError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsignedUpdate => {
                write!(
                    f,
                    "atualização de regra rejeitada: assinatura criptográfica obrigatória ausente"
                )
            }
            Self::EmptyRuleId => {
                write!(
                    f,
                    "atualização de regra rejeitada: identificador de regra vazio"
                )
            }
            Self::InvalidPayload(err) => {
                write!(f, "atualização de regra rejeitada: payload inválido ({err})")
            }
            Self::ZeroNonce => {
                write!(
                    f,
                    "atualização de regra rejeitada: nonce composto apenas por zeros é proibido"
                )
            }
            Self::SequenceRegression {
                expected_gt,
                received,
            } => write!(
                f,
                "atualização de regra rejeitada: sequência não monotônica (esperado > {expected_gt}, recebido {received})"
            ),
            Self::ReplayedNonce => {
                write!(
                    f,
                    "atualização de regra rejeitada: nonce já utilizado anteriormente (replay)"
                )
            }
            Self::InvalidSignature(err) => {
                write!(
                    f,
                    "atualização de regra rejeitada: verificação criptográfica ML-DSA-65 falhou ({err})"
                )
            }
        }
    }
}

impl std::error::Error for RuleShiftError {}

/// Resumo imutável de uma atualização de regra verificada com sucesso.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRuleShift {
    pub rule_id: String,
    pub sequence: u64,
    pub nonce: [u8; 32],
    pub digest: [u8; 32],
}

/// Rastreador de sequência monotônica e proteção anti-replay por nonce
/// para atualizações de regra em tempo real.
#[derive(Debug, Default)]
pub struct RuleShiftSequenceTracker {
    last_sequence: u64,
    seen_nonces: HashSet<[u8; 32]>,
}

impl RuleShiftSequenceTracker {
    /// Cria um rastreador iniciado em `initial_sequence`.
    #[must_use]
    pub fn new(initial_sequence: u64) -> Self {
        Self {
            last_sequence: initial_sequence,
            seen_nonces: HashSet::new(),
        }
    }

    /// Retorna a última sequência aceita e aplicada.
    #[must_use]
    pub const fn last_sequence(&self) -> u64 {
        self.last_sequence
    }

    /// Verifica o envelope em modo fail-closed e só avança o estado interno
    /// (sequência e conjunto de nonces) quando todas as checagens são aprovadas.
    pub fn verify_and_advance(
        &mut self,
        envelope: &SignedRuleShiftEnvelope,
        verifying_key: &[u8],
    ) -> Result<VerifiedRuleShift, RuleShiftError> {
        let verified = verify_signed_rule_shift(envelope, verifying_key, self.last_sequence)?;
        if self.seen_nonces.contains(&envelope.nonce) {
            return Err(RuleShiftError::ReplayedNonce);
        }
        self.last_sequence = envelope.sequence;
        self.seen_nonces.insert(envelope.nonce);
        Ok(verified)
    }
}

/// Verifica uma atualização de regra em tempo real em modo fail-closed,
/// exigindo autenticidade `ML-DSA-65` e sequência estritamente maior que `last_applied_sequence`.
pub fn verify_signed_rule_shift(
    envelope: &SignedRuleShiftEnvelope,
    verifying_key: &[u8],
    last_applied_sequence: u64,
) -> Result<VerifiedRuleShift, RuleShiftError> {
    if envelope.rule_id.trim().is_empty() {
        return Err(RuleShiftError::EmptyRuleId);
    }
    if let GateResult::Fail(err) = gate_sanitization(&envelope.policy_payload) {
        return Err(RuleShiftError::InvalidPayload(err));
    }
    if envelope.nonce == [0u8; 32] {
        return Err(RuleShiftError::ZeroNonce);
    }
    if envelope.sequence <= last_applied_sequence {
        return Err(RuleShiftError::SequenceRegression {
            expected_gt: last_applied_sequence,
            received: envelope.sequence,
        });
    }
    if envelope.signature.is_empty() {
        return Err(RuleShiftError::UnsignedUpdate);
    }

    let digest = envelope.canonical_digest();
    verify_mldsa65_strict(
        verifying_key,
        &digest,
        &envelope.signature,
        &envelope.fips204_context,
    )
    .map_err(RuleShiftError::InvalidSignature)?;

    Ok(VerifiedRuleShift {
        rule_id: envelope.rule_id.clone(),
        sequence: envelope.sequence,
        nonce: envelope.nonce,
        digest,
    })
}

/// Adaptador [`GateResult`] para [`verify_signed_rule_shift`] em modo fail-closed.
#[must_use]
pub fn gate_signed_rule_shift(
    envelope: &SignedRuleShiftEnvelope,
    verifying_key: &[u8],
    last_applied_sequence: u64,
) -> GateResult {
    match verify_signed_rule_shift(envelope, verifying_key, last_applied_sequence) {
        Ok(_) => GateResult::Pass,
        Err(err) => GateResult::Fail(err.to_string()),
    }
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

/// Código de saída semântico da verificação de artefatos (`0` a `4`),
/// conforme `docs/ui-ux/05-cli.md` e `<ExitCodeHint>` em `docs/ui-ux/02-componentes.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum VerifyExitCode {
    /// Todos os gates aprovados (`VERIFIED`).
    Verified = 0,
    /// Entrada malformada, vazia, acima do limite ou erro de leitura/codificação.
    MalformedInput = 1,
    /// Divergência de hash BLAKE3.
    HashMismatch = 2,
    /// Evidência ausente, assinatura rejeitada ou downgrade de suite ML-DSA-65.
    SignatureFailed = 3,
    /// Prova de inclusão Merkle inválida.
    InclusionFailed = 4,
}

impl VerifyExitCode {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

impl From<VerifyExitCode> for ExitCode {
    fn from(code: VerifyExitCode) -> Self {
        ExitCode::from(code.as_u8())
    }
}

/// Estado individual de um gate no relatório de verificação.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateReport {
    pub gate_id: u8,
    pub name: String,
    pub status: String,
    pub code: String,
    pub message: String,
}

/// Relatório estruturado de verificação compatível com `--json` em `docs/ui-ux/05-cli.md`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyReport {
    pub status: String,
    pub artifact: String,
    pub record_hash: String,
    pub exit_code: u8,
    pub gates: Vec<GateReport>,
}

impl VerifyReport {
    /// Constrói um relatório de erro de entrada malformada (exit code `1`).
    #[must_use]
    pub fn malformed_input(
        artifact: impl Into<String>,
        code: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        let code = code.into();
        let message = message.into();
        Self {
            status: "FAILED".to_string(),
            artifact: artifact.into(),
            record_hash: String::new(),
            exit_code: VerifyExitCode::MalformedInput.as_u8(),
            gates: vec![
                GateReport {
                    gate_id: 0,
                    name: "Sanitização".to_string(),
                    status: "FAILED".to_string(),
                    code,
                    message,
                },
                skipped_gate(1, "Hash"),
                skipped_gate(2, "Assinatura"),
                skipped_gate(3, "Inclusão"),
            ],
        }
    }

    #[must_use]
    pub fn exit_code_enum(&self) -> VerifyExitCode {
        match self.exit_code {
            0 => VerifyExitCode::Verified,
            1 => VerifyExitCode::MalformedInput,
            2 => VerifyExitCode::HashMismatch,
            3 => VerifyExitCode::SignatureFailed,
            _ => VerifyExitCode::InclusionFailed,
        }
    }
}

/// Faz o parsing e valida criptograficamente em modo fail-closed um manifesto JSON
/// canônico [`ReplicationManifestV1`] emitido por `independent_assurance.py`.
pub fn verify_replication_manifest_json(
    bytes: &[u8],
) -> Result<DecodedReplicationManifest, ReplicationManifestError> {
    let decoded = ReplicationManifestV1::parse_json(bytes)?;
    decoded.verify_signature()?;
    Ok(decoded)
}

/// Executa o pipeline completo de 4 gates sobre um artefato vinculado a um
/// [`DecodedReplicationManifest`] canônico (`arkhe.f6.independent-assurance.v1`),
/// sem adaptador paralelo.
#[must_use]
pub fn verify_replication_manifest_report(
    artifact_label: impl Into<String>,
    artifact: &[u8],
    manifest: &DecodedReplicationManifest,
) -> VerifyReport {
    let locale = Locale::active();
    let artifact_label = artifact_label.into();
    let record_hash = blake3::hash(artifact).to_hex().to_string();

    let g0 = gate_sanitization(artifact);
    if !matches!(g0, GateResult::Pass) {
        return VerifyReport {
            status: "FAILED".to_string(),
            artifact: artifact_label,
            record_hash,
            exit_code: VerifyExitCode::MalformedInput.as_u8(),
            gates: vec![
                gate_report_from_result(0, "Sanitização", &g0, locale),
                skipped_gate(1, "Hash"),
                skipped_gate(2, "Assinatura"),
                skipped_gate(3, "Inclusão"),
            ],
        };
    }
    if let Err(err) = arkhe_os_core::formats::inspect_artifact_bytes(&artifact_label, artifact) {
        return VerifyReport {
            status: "FAILED".to_string(),
            artifact: artifact_label,
            record_hash,
            exit_code: VerifyExitCode::MalformedInput.as_u8(),
            gates: vec![
                GateReport {
                    gate_id: 0,
                    name: "Sanitização".to_string(),
                    status: "FAILED".to_string(),
                    code: err.code().to_string(),
                    message: err.to_string(),
                },
                skipped_gate(1, "Hash"),
                skipped_gate(2, "Assinatura"),
                skipped_gate(3, "Inclusão"),
            ],
        };
    }
    let g0_report = gate_report_from_result(0, "Sanitização", &g0, locale);

    let g1 = gate_hash(artifact, &manifest.replicated_artifact_digest);
    let g1_report = gate_report_from_result(1, "Hash", &g1, locale);
    if !matches!(g1, GateResult::Pass) {
        return VerifyReport {
            status: "FAILED".to_string(),
            artifact: artifact_label,
            record_hash,
            exit_code: VerifyExitCode::HashMismatch.as_u8(),
            gates: vec![
                g0_report,
                g1_report,
                skipped_gate(2, "Assinatura"),
                skipped_gate(3, "Inclusão"),
            ],
        };
    }

    let g2 = match manifest.verify_signature() {
        Ok(()) => GateResult::Pass,
        Err(ReplicationManifestError::InvalidVerifyingKey(_)) => {
            GateResult::fail_coded_for("GATE_INVALID_VERIFYING_KEY", locale)
        }
        Err(_) => GateResult::fail_coded_for("GATE_SIGNATURE_REJECTED", locale),
    };
    let g2_report = gate_report_from_result(2, "Assinatura", &g2, locale);
    if !matches!(g2, GateResult::Pass) {
        return VerifyReport {
            status: "FAILED".to_string(),
            artifact: artifact_label,
            record_hash,
            exit_code: VerifyExitCode::SignatureFailed.as_u8(),
            gates: vec![g0_report, g1_report, g2_report, skipped_gate(3, "Inclusão")],
        };
    }

    let g3 = gate_inclusion(
        artifact,
        manifest.manifest.leaf_index,
        &manifest.siblings,
        &manifest.replicated_dependency_root_digest,
    );
    let g3_report = gate_report_from_result(3, "Inclusão", &g3, locale);
    if !matches!(g3, GateResult::Pass) {
        return VerifyReport {
            status: "FAILED".to_string(),
            artifact: artifact_label,
            record_hash,
            exit_code: VerifyExitCode::InclusionFailed.as_u8(),
            gates: vec![g0_report, g1_report, g2_report, g3_report],
        };
    }

    VerifyReport {
        status: "VERIFIED".to_string(),
        artifact: artifact_label,
        record_hash,
        exit_code: VerifyExitCode::Verified.as_u8(),
        gates: vec![g0_report, g1_report, g2_report, g3_report],
    }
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

/// Executa o pipeline completo de 4 gates sobre um artefato e produz um [`VerifyReport`]
/// estruturado com códigos estáveis e exit code semântico (`0` a `4`).
///
/// Sem evidência (`evidence: None`), falha em modo fail-closed com `GATE_EVIDENCE_REQUIRED`
/// e código de saída `3` (após validar sanitização no Gate 0).
#[must_use]
pub fn verify_artifact_report(
    artifact_label: impl Into<String>,
    artifact: &[u8],
    evidence: Option<&VerificationEvidence<'_>>,
) -> VerifyReport {
    let locale = Locale::active();
    let artifact_label = artifact_label.into();
    let record_hash = blake3::hash(artifact).to_hex().to_string();

    let g0 = gate_sanitization(artifact);
    if !matches!(g0, GateResult::Pass) {
        return VerifyReport {
            status: "FAILED".to_string(),
            artifact: artifact_label,
            record_hash,
            exit_code: VerifyExitCode::MalformedInput.as_u8(),
            gates: vec![
                gate_report_from_result(0, "Sanitização", &g0, locale),
                skipped_gate(1, "Hash"),
                skipped_gate(2, "Assinatura"),
                skipped_gate(3, "Inclusão"),
            ],
        };
    }
    if let Err(err) = arkhe_os_core::formats::inspect_artifact_bytes(&artifact_label, artifact) {
        return VerifyReport {
            status: "FAILED".to_string(),
            artifact: artifact_label,
            record_hash,
            exit_code: VerifyExitCode::MalformedInput.as_u8(),
            gates: vec![
                GateReport {
                    gate_id: 0,
                    name: "Sanitização".to_string(),
                    status: "FAILED".to_string(),
                    code: err.code().to_string(),
                    message: err.to_string(),
                },
                skipped_gate(1, "Hash"),
                skipped_gate(2, "Assinatura"),
                skipped_gate(3, "Inclusão"),
            ],
        };
    }
    let g0_report = gate_report_from_result(0, "Sanitização", &g0, locale);

    let Some(ev) = evidence else {
        let missing = GateResult::fail_coded_for("GATE_EVIDENCE_REQUIRED", locale);
        return VerifyReport {
            status: "FAILED".to_string(),
            artifact: artifact_label,
            record_hash,
            exit_code: VerifyExitCode::SignatureFailed.as_u8(),
            gates: vec![
                g0_report,
                skipped_gate(1, "Hash"),
                gate_report_from_result(2, "Assinatura", &missing, locale),
                skipped_gate(3, "Inclusão"),
            ],
        };
    };

    let g1 = gate_hash(artifact, ev.expected_blake3);
    let g1_report = gate_report_from_result(1, "Hash", &g1, locale);
    if !matches!(g1, GateResult::Pass) {
        return VerifyReport {
            status: "FAILED".to_string(),
            artifact: artifact_label,
            record_hash,
            exit_code: VerifyExitCode::HashMismatch.as_u8(),
            gates: vec![
                g0_report,
                g1_report,
                skipped_gate(2, "Assinatura"),
                skipped_gate(3, "Inclusão"),
            ],
        };
    }

    let g2 = gate_signature(artifact, ev.verifying_key, ev.signature);
    let g2_report = gate_report_from_result(2, "Assinatura", &g2, locale);
    if !matches!(g2, GateResult::Pass) {
        return VerifyReport {
            status: "FAILED".to_string(),
            artifact: artifact_label,
            record_hash,
            exit_code: VerifyExitCode::SignatureFailed.as_u8(),
            gates: vec![g0_report, g1_report, g2_report, skipped_gate(3, "Inclusão")],
        };
    }

    let g3 = gate_inclusion(artifact, ev.leaf_index, ev.siblings, ev.root);
    let g3_report = gate_report_from_result(3, "Inclusão", &g3, locale);
    if !matches!(g3, GateResult::Pass) {
        return VerifyReport {
            status: "FAILED".to_string(),
            artifact: artifact_label,
            record_hash,
            exit_code: VerifyExitCode::InclusionFailed.as_u8(),
            gates: vec![g0_report, g1_report, g2_report, g3_report],
        };
    }

    VerifyReport {
        status: "VERIFIED".to_string(),
        artifact: artifact_label,
        record_hash,
        exit_code: VerifyExitCode::Verified.as_u8(),
        gates: vec![g0_report, g1_report, g2_report, g3_report],
    }
}

/// Decodifica e verifica um envelope `AKG-CBOR-v1` sob `SuitePolicy::mldsa65_only()`,
/// validando opcionalmente o artefato associado contra `payload_digest`.
#[must_use]
pub fn verify_envelope_report(
    artifact_label: impl Into<String>,
    envelope_bytes: &[u8],
    raw_key_bytes: &[u8],
    artifact: Option<&[u8]>,
) -> VerifyReport {
    let locale = Locale::active();
    let artifact_label = artifact_label.into();

    if envelope_bytes.is_empty() {
        let empty = GateResult::fail_coded_for("GATE_EMPTY_INPUT", locale);
        return VerifyReport {
            status: "FAILED".to_string(),
            artifact: artifact_label,
            record_hash: String::new(),
            exit_code: VerifyExitCode::MalformedInput.as_u8(),
            gates: vec![
                gate_report_from_result(0, "Sanitização", &empty, locale),
                skipped_gate(1, "Hash"),
                skipped_gate(2, "Assinatura"),
                skipped_gate(3, "Inclusão"),
            ],
        };
    }

    if let Some(bytes) = artifact {
        let g0 = gate_sanitization(bytes);
        if !matches!(g0, GateResult::Pass) {
            return VerifyReport {
                status: "FAILED".to_string(),
                artifact: artifact_label,
                record_hash: blake3::hash(bytes).to_hex().to_string(),
                exit_code: VerifyExitCode::MalformedInput.as_u8(),
                gates: vec![
                    gate_report_from_result(0, "Sanitização", &g0, locale),
                    skipped_gate(1, "Hash"),
                    skipped_gate(2, "Assinatura"),
                    skipped_gate(3, "Inclusão"),
                ],
            };
        }
    }

    let key_bytes = normalize_public_key_bytes(raw_key_bytes);
    let fallback_hash = blake3::hash(envelope_bytes).to_hex().to_string();

    match decode_and_verify_receipt_envelope(
        envelope_bytes,
        &key_bytes,
        &SuitePolicy::mldsa65_only(),
    ) {
        Ok((envelope, canonical_digest)) => {
            let record_hash = blake3::Hash::from_bytes(canonical_digest)
                .to_hex()
                .to_string();
            let g0_report = GateReport {
                gate_id: 0,
                name: "Sanitização".to_string(),
                status: "VERIFIED".to_string(),
                code: "GATE_PASS".to_string(),
                message: GateResult::Pass.localized_message(locale),
            };

            if let Some(bytes) = artifact {
                let g1 = gate_hash(bytes, &envelope.payload_digest);
                if !matches!(g1, GateResult::Pass) {
                    return VerifyReport {
                        status: "FAILED".to_string(),
                        artifact: artifact_label,
                        record_hash,
                        exit_code: VerifyExitCode::HashMismatch.as_u8(),
                        gates: vec![
                            g0_report,
                            gate_report_from_result(1, "Hash", &g1, locale),
                            skipped_gate(2, "Assinatura"),
                            skipped_gate(3, "Inclusão"),
                        ],
                    };
                }
            }

            let g1_report = GateReport {
                gate_id: 1,
                name: "Hash".to_string(),
                status: "VERIFIED".to_string(),
                code: "GATE_PASS".to_string(),
                message: GateResult::Pass.localized_message(locale),
            };
            let g2_report = GateReport {
                gate_id: 2,
                name: "Assinatura".to_string(),
                status: "VERIFIED".to_string(),
                code: "GATE_PASS".to_string(),
                message: format!(
                    "Assinatura {} verificada sob SuitePolicy::mldsa65_only().",
                    envelope.suite
                ),
            };
            let g3_message = match envelope.mmr_proof {
                Some(proof) => format!(
                    "Referência MMR vinculada ao envelope (folha {}/{}).",
                    proof.leaf_index, proof.total_leaves
                ),
                None => GateResult::Pass.localized_message(locale),
            };
            let g3_report = GateReport {
                gate_id: 3,
                name: "Inclusão".to_string(),
                status: "VERIFIED".to_string(),
                code: "GATE_PASS".to_string(),
                message: g3_message,
            };

            VerifyReport {
                status: "VERIFIED".to_string(),
                artifact: artifact_label,
                record_hash,
                exit_code: VerifyExitCode::Verified.as_u8(),
                gates: vec![g0_report, g1_report, g2_report, g3_report],
            }
        }
        Err(err) => match err {
            EnvelopeError::MalformedEncoding
            | EnvelopeError::UnsupportedVersion(_)
            | EnvelopeError::UnknownSuite(_)
            | EnvelopeError::UnregisteredContext => VerifyReport {
                status: "FAILED".to_string(),
                artifact: artifact_label,
                record_hash: fallback_hash,
                exit_code: VerifyExitCode::MalformedInput.as_u8(),
                gates: vec![
                    GateReport {
                        gate_id: 0,
                        name: "Sanitização".to_string(),
                        status: "FAILED".to_string(),
                        code: "GATE_FAILED".to_string(),
                        message: format!("Envelope AKG-CBOR-v1 inválido: {err}"),
                    },
                    skipped_gate(1, "Hash"),
                    skipped_gate(2, "Assinatura"),
                    skipped_gate(3, "Inclusão"),
                ],
            },
            EnvelopeError::DisallowedSuite { .. }
            | EnvelopeError::SuiteNotCompiled(_)
            | EnvelopeError::Signature(_) => VerifyReport {
                status: "FAILED".to_string(),
                artifact: artifact_label,
                record_hash: fallback_hash,
                exit_code: VerifyExitCode::SignatureFailed.as_u8(),
                gates: vec![
                    GateReport {
                        gate_id: 0,
                        name: "Sanitização".to_string(),
                        status: "VERIFIED".to_string(),
                        code: "GATE_PASS".to_string(),
                        message: GateResult::Pass.localized_message(locale),
                    },
                    GateReport {
                        gate_id: 1,
                        name: "Hash".to_string(),
                        status: "VERIFIED".to_string(),
                        code: "GATE_PASS".to_string(),
                        message: GateResult::Pass.localized_message(locale),
                    },
                    GateReport {
                        gate_id: 2,
                        name: "Assinatura".to_string(),
                        status: "FAILED".to_string(),
                        code: "GATE_SIGNATURE_REJECTED".to_string(),
                        message: format!("Envelope ML-DSA-65 rejeitado: {err}"),
                    },
                    skipped_gate(3, "Inclusão"),
                ],
            },
        },
    }
}

/// Formata o [`VerifyReport`] para leitura humana localizada (`pt-BR` por padrão via `arkhe-l10n`).
#[must_use]
pub fn format_human_report(report: &VerifyReport, locale: Locale) -> String {
    let mut out = String::new();
    for gate in &report.gates {
        let icon = match gate.status.as_str() {
            "VERIFIED" => "✓",
            "FAILED" => "✗",
            _ => "○",
        };
        if gate.status == "FAILED" {
            out.push_str(&format!(
                "{icon} Gate {} · {:<14} [{}] {}\n",
                gate.gate_id, gate.name, gate.code, gate.message
            ));
        } else {
            out.push_str(&format!(
                "{icon} Gate {} · {:<14} {}\n",
                gate.gate_id, gate.name, gate.message
            ));
        }
    }
    out.push_str("─────────────────────────────────────────────────────────────\n");
    match locale {
        Locale::PtBr | Locale::PtPt => {
            out.push_str(&format!("Resultado: {}\n", report.status));
            if !report.record_hash.is_empty() {
                out.push_str(&format!("record_hash: {}\n", report.record_hash));
            }
            out.push_str(&format!("Código de Saída: {}\n", report.exit_code));
        }
        Locale::EnUs => {
            out.push_str(&format!("Result: {}\n", report.status));
            if !report.record_hash.is_empty() {
                out.push_str(&format!("record_hash: {}\n", report.record_hash));
            }
            out.push_str(&format!("Exit Code: {}\n", report.exit_code));
        }
    }
    out
}

fn gate_report_from_result(
    gate_id: u8,
    name: &str,
    result: &GateResult,
    locale: Locale,
) -> GateReport {
    let status = match result {
        GateResult::Pass => "VERIFIED",
        GateResult::Fail(_) => "FAILED",
    };
    GateReport {
        gate_id,
        name: name.to_string(),
        status: status.to_string(),
        code: result.code().to_string(),
        message: result.localized_message(locale),
    }
}

fn skipped_gate(gate_id: u8, name: &str) -> GateReport {
    GateReport {
        gate_id,
        name: name.to_string(),
        status: "SKIPPED".to_string(),
        code: "GATE_SKIPPED".to_string(),
        message: "Gate ignorado devido a falha anterior no pipeline.".to_string(),
    }
}

fn normalize_public_key_bytes(raw: &[u8]) -> Vec<u8> {
    if raw.len() == ML_DSA_65_PUBLIC_KEY_LEN {
        return raw.to_vec();
    }
    if let Ok(text) = std::str::from_utf8(raw) {
        let trimmed = text.trim();
        if let Ok(decoded) = decode_hex_vec(trimmed) {
            return decoded;
        }
    }
    raw.to_vec()
}

/// Decodifica string hexadecimal (com ou sem prefixo `0x`) em um array fixo de `N` bytes.
pub fn decode_hex_array<const N: usize>(input: &str) -> Result<[u8; N], String> {
    let decoded = decode_hex_vec(input.trim())?;
    decoded
        .try_into()
        .map_err(|v: Vec<u8>| format!("esperados {N} bytes, recebidos {}", v.len()))
}

fn decode_hex_vec(input: &str) -> Result<Vec<u8>, String> {
    let hex_str = input
        .strip_prefix("0x")
        .or_else(|| input.strip_prefix("0X"))
        .unwrap_or(input);
    let (pairs, remainder) = hex_str.as_bytes().as_chunks::<2>();
    if pairs.is_empty() || !remainder.is_empty() {
        return Err("comprimento hexadecimal inválido".to_string());
    }
    let mut out = Vec::with_capacity(pairs.len());
    for &[hi_byte, lo_byte] in pairs {
        let hi = hex_nibble(hi_byte)?;
        let lo = hex_nibble(lo_byte)?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err("caractere hexadecimal inválido".to_string()),
    }
}

/// Constrói um [`VerifyReport`] *fail-closed* a partir da validação de um `EvidenceVerdict`
/// da USF P7 (`USF-FND-003`, `Freeze Gate: NOT_AUTHORIZED`).
#[must_use]
pub fn verify_usf_evidence_report(
    evidence_id: &str,
    verdict: arkhe_usf::contracts::EvidenceVerdict,
) -> VerifyReport {
    let report = arkhe_usf::validate_evidence_verdict_fail_closed(evidence_id, verdict);
    let record_hash = blake3::hash(
        format!(
            "usf-evidence:{}:{:?}:{}",
            report.evidence_id, report.verdict, report.policy_authority
        )
        .as_bytes(),
    )
    .to_hex()
    .to_string();

    if report.accepted {
        VerifyReport {
            status: "VERIFIED".to_string(),
            artifact: report.evidence_id,
            record_hash,
            exit_code: VerifyExitCode::Verified.as_u8(),
            gates: vec![GateReport {
                gate_id: 0,
                name: "USF-FND-003".to_string(),
                status: "VERIFIED".to_string(),
                code: "USF_EVIDENCE_PASS".to_string(),
                message: format!("{} ({})", report.detail, report.authority_notice),
            }],
        }
    } else {
        VerifyReport {
            status: "FAILED".to_string(),
            artifact: report.evidence_id,
            record_hash,
            exit_code: VerifyExitCode::MalformedInput.as_u8(),
            gates: vec![GateReport {
                gate_id: 0,
                name: "USF-FND-003".to_string(),
                status: "FAILED".to_string(),
                code: "USF_EVIDENCE_REJECTED".to_string(),
                message: format!("{} ({})", report.detail, report.authority_notice),
            }],
        }
    }
}

/// Constrói um [`VerifyReport`] *fail-closed* a partir da avaliação de `FhsMountPolicy`
/// da USF P7 (`USF-FND-003`, `Freeze Gate: NOT_AUTHORIZED`).
#[must_use]
pub fn verify_usf_fhs_policy_report(
    policy: &arkhe_usf::contracts::FhsMountPolicy,
    req: &arkhe_usf::contracts::FhsAccessRequest,
    etc_settings_intent_approved: bool,
) -> VerifyReport {
    let report =
        arkhe_usf::evaluate_fhs_access_fail_closed(policy, req, etc_settings_intent_approved);
    let record_hash = blake3::hash(
        format!(
            "usf-fhs:{}:{:?}:{:?}:{}",
            report.path, report.operation, report.caller_zone, report.allowed
        )
        .as_bytes(),
    )
    .to_hex()
    .to_string();

    if report.allowed {
        VerifyReport {
            status: "VERIFIED".to_string(),
            artifact: report.path,
            record_hash,
            exit_code: VerifyExitCode::Verified.as_u8(),
            gates: vec![GateReport {
                gate_id: 0,
                name: "USF-FHS".to_string(),
                status: "VERIFIED".to_string(),
                code: "USF_FHS_ALLOWED".to_string(),
                message: format!("{} ({})", report.detail, report.authority_notice),
            }],
        }
    } else {
        VerifyReport {
            status: "FAILED".to_string(),
            artifact: report.path,
            record_hash,
            exit_code: VerifyExitCode::SignatureFailed.as_u8(),
            gates: vec![GateReport {
                gate_id: 0,
                name: "USF-FHS".to_string(),
                status: "FAILED".to_string(),
                code: "USF_FHS_DENIED".to_string(),
                message: format!("{} ({})", report.detail, report.authority_notice),
            }],
        }
    }
}

/// Constrói um [`VerifyReport`] *fail-closed* para a fronteira de isolamento econômico
/// `FC-07` (`ADV-SA-09` / `SA-I09`: `RESOURCE_PROVISIONING_ONLY` e `vote_weight == 0`).
#[must_use]
pub fn verify_usf_econ_isolation_report(payload: &arkhe_usf::EconomicPayload) -> VerifyReport {
    let report = arkhe_usf::evaluate_economic_isolation_fail_closed(payload);
    let record_hash = blake3::hash(
        format!(
            "usf-fc07:{}:{:?}:{:?}:{}:{}",
            report.payload_id,
            report.domain,
            report.target_surface,
            report.effective_vote_weight,
            report.accepted
        )
        .as_bytes(),
    )
    .to_hex()
    .to_string();

    if report.accepted {
        VerifyReport {
            status: "VERIFIED".to_string(),
            artifact: report.payload_id,
            record_hash,
            exit_code: VerifyExitCode::Verified.as_u8(),
            gates: vec![GateReport {
                gate_id: 0,
                name: "USF-FC-07".to_string(),
                status: "VERIFIED".to_string(),
                code: arkhe_usf::RESOURCE_PROVISIONING_ONLY.to_string(),
                message: report.detail,
            }],
        }
    } else {
        VerifyReport {
            status: "FAILED".to_string(),
            artifact: report.payload_id,
            record_hash,
            exit_code: VerifyExitCode::MalformedInput.as_u8(),
            gates: vec![GateReport {
                gate_id: 0,
                name: "USF-FC-07".to_string(),
                status: "FAILED".to_string(),
                code: report
                    .error_code
                    .unwrap_or_else(|| arkhe_usf::ECON_ISOLATION_VIOLATION.to_string()),
                message: report.detail,
            }],
        }
    }
}

#[cfg(test)]
mod usf_verify_tests {
    use super::*;
    use arkhe_usf::contracts::{
        EvidenceVerdict, FhsAccessOp, FhsAccessRequest, FhsMountPolicy, TrustZone,
    };

    #[test]
    fn usf_evidence_and_fhs_reports_are_fail_closed() {
        let ok = verify_usf_evidence_report("ev-verify-01", EvidenceVerdict::Pass);
        assert_eq!(ok.status, "VERIFIED");
        assert_eq!(ok.exit_code, 0);
        assert!(ok.gates[0].message.contains("Sem autoridade de segurança"));

        let blocked = verify_usf_evidence_report("ev-verify-02", EvidenceVerdict::Blocked);
        assert_eq!(blocked.status, "FAILED");
        assert_ne!(blocked.exit_code, 0);

        let policy =
            FhsMountPolicy::strict_for_zone(TrustZone::Z1).with_default_complementary_matrix();
        let read_etc = FhsAccessRequest {
            path: "/etc/hostname".to_string(),
            operation: FhsAccessOp::Read,
            caller_zone: TrustZone::Z1,
            actor_is_root: false,
            artifact_digest: None,
        };
        let fhs_ok = verify_usf_fhs_policy_report(&policy, &read_etc, false);
        assert_eq!(fhs_ok.status, "VERIFIED");
        assert_eq!(fhs_ok.exit_code, 0);

        let write_boot = FhsAccessRequest {
            path: "/boot/vmlinuz".to_string(),
            operation: FhsAccessOp::Write,
            caller_zone: TrustZone::Z1,
            actor_is_root: false,
            artifact_digest: None,
        };
        let fhs_denied = verify_usf_fhs_policy_report(&policy, &write_boot, false);
        assert_eq!(fhs_denied.status, "FAILED");
        assert_ne!(fhs_denied.exit_code, 0);
        assert_eq!(fhs_denied.gates[0].code, "USF_FHS_DENIED");
    }

    #[test]
    fn usf_econ_isolation_report_rejects_vote_weight_and_governance_influence() {
        let valid = arkhe_usf::EconomicPayload {
            payload_id: "bill-verify-01".to_string(),
            source_loop_id: arkhe_usf::ECON_BILLING_LOOP_ID.to_string(),
            domain: arkhe_usf::EconomicPayloadDomain::Billing,
            isolation_tag: Some(arkhe_usf::RESOURCE_PROVISIONING_ONLY.to_string()),
            vote_weight: 0,
            target_surface: arkhe_usf::GovernanceTargetSurface::ResourceProvisioning,
            resource_units: 100,
        };
        let ok = verify_usf_econ_isolation_report(&valid);
        assert_eq!(ok.status, "VERIFIED");
        assert_eq!(ok.exit_code, 0);
        assert_eq!(ok.gates[0].code, arkhe_usf::RESOURCE_PROVISIONING_ONLY);

        let mut leak = valid.clone();
        leak.vote_weight = 7;
        leak.target_surface = arkhe_usf::GovernanceTargetSurface::L10Quorum;
        let denied = verify_usf_econ_isolation_report(&leak);
        assert_eq!(denied.status, "FAILED");
        assert_ne!(denied.exit_code, 0);
        assert_eq!(denied.gates[0].code, arkhe_usf::ECON_ISOLATION_VIOLATION);
        assert!(denied.gates[0].message.contains("effective_vote_weight=0"));
    }
}
