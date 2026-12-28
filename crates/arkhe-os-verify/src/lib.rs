pub mod attestation;
pub mod envelope;
pub mod gates;
pub mod pqc;
pub mod release_manifest;
pub mod release_manifest_v1;
pub mod replication_manifest;
pub mod trust;
pub mod verify;

pub use envelope::{
    decode_and_verify_receipt_envelope, emit_ml_dsa_65_envelope, gate_receipt_envelope,
    verify_receipt_envelope, verify_receipt_envelope_default, EnvelopeError, Fips204Context,
    MmrProofRef, ReceiptEnvelope, SuiteId, SuitePolicy, RECEIPT_ENVELOPE_VERSION_V1,
};
pub use release_manifest::{
    generate_release_manifest, is_valid_sha256_hex, sha256_hex, verify_release_manifest,
    OsReleaseArtifact, OsReleaseManifest, OsReleaseManifestError, OsReleaseManifestReport,
    OsReleaseManifestV1, OsReleaseManifestVerifier, OsReleaseTarget, OsReleaseTargetEntry,
    ReleaseArtifactEntry, ReleaseManifestError, ReleaseManifestVerifyReport,
    Sha256ReleaseManifestVerifier, SmokeTestRecord, SmokeTestStatus, DEFAULT_BUILDER_ID,
    DEFAULT_BUILD_TYPE, NODE_BINARY_NAME, OS_RELEASE_LOOP_ID, OS_RELEASE_MANIFEST_VERSION_V1,
    RELEASE_MANIFEST_FILENAME, RELEASE_MANIFEST_SCHEMA_V1, REQUIRED_OS_RELEASE_TARGETS,
};
pub use replication_manifest::{
    AssuranceGateStatus, DecodedReplicationManifest, ExternalEvaluatorIdentity,
    ExternalEvaluatorRole, ReplicationManifestError, ReplicationManifestV1, ReplicationMode,
    BLIND_REPLICATION_SIGNATURE_DOMAIN_V1, INDEPENDENT_ASSURANCE_VERSION_V1,
};
pub use verify::{
    gate_signed_rule_shift, verify_artifact_report, verify_envelope_report,
    verify_replication_manifest_json, verify_replication_manifest_report, verify_signed_rule_shift,
    verify_usf_evidence_report, verify_usf_fhs_policy_report, GateReport, RuleShiftError,
    RuleShiftSequenceTracker, SignedRuleShiftEnvelope, VerificationEvidence, VerifiedRuleShift,
    VerifyExitCode, VerifyReport, RULE_SHIFT_DOMAIN_SEPARATOR, RULE_SHIFT_FIPS204_CONTEXT,
};

/// Ciclo de vida compartilhado do verificador (`--health`, `--boot-check` e modo daemon),
/// consumido tanto por `arkhe-verify` (systemd) quanto por `arkhe daemon`.
pub mod daemon {
    use arkhe_os_core::status::component_status;
    use arkhe_os_core::types::GateResult;

    use crate::verify::verify_4_gates;

    pub fn run_health_check() -> Result<(), String> {
        let components = component_status();
        let liveness_ok = components
            .iter()
            .any(|c| c.name == "liveness" && c.state == "UP");
        if !liveness_ok {
            return Err("componente liveness indisponível".to_string());
        }

        // Confirma comportamento fail-closed das 4 portas sem evidência.
        match verify_4_gates(b"health-self-check") {
            GateResult::Fail(_) => {}
            GateResult::Pass => {
                return Err(
                    "verificação fail-closed inesperadamente aprovada sem evidência".to_string(),
                );
            }
        }

        println!(
            "arkhe-verify: saúde OK ({} componentes avaliados)",
            components.len()
        );
        Ok(())
    }

    pub fn run_boot_check() -> Result<(), String> {
        let components = component_status();
        if components.is_empty() {
            return Err("nenhum componente reportado na verificação de inicialização".to_string());
        }

        // Confirma comportamento fail-closed das portas de verificação no boot.
        match verify_4_gates(b"boot-self-check") {
            GateResult::Fail(_) => {}
            GateResult::Pass => {
                return Err("verificação de boot aprovada sem evidência criptográfica".to_string());
            }
        }

        println!(
            "arkhe-verify: verificação de inicialização concluída ({} componentes)",
            components.len()
        );
        Ok(())
    }

    pub async fn run_daemon() -> Result<(), String> {
        run_health_check()?;
        println!("arkhe-verify: daemon ativo aguardando sinal de encerramento");
        shutdown_signal().await?;
        println!("arkhe-verify: encerramento limpo concluído");
        Ok(())
    }

    async fn shutdown_signal() -> Result<(), String> {
        let ctrl_c = async {
            tokio::signal::ctrl_c()
                .await
                .map_err(|e| format!("falha ao registrar manipulador SIGINT: {e}"))
        };

        #[cfg(unix)]
        let terminate = async {
            let mut sigterm =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                    .map_err(|e| format!("falha ao registrar manipulador SIGTERM: {e}"))?;
            sigterm.recv().await;
            Ok::<(), String>(())
        };

        #[cfg(not(unix))]
        let terminate = std::future::pending::<Result<(), String>>();

        tokio::select! {
            res = ctrl_c => res,
            res = terminate => res,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::verify::*;
    use arkhe_os_core::types::GateResult;

    #[test]
    fn test_4_gates_fail_closed_without_evidence() {
        assert!(matches!(verify_4_gates(b"12345678"), GateResult::Fail(_)));
        assert!(matches!(verify_4_gates(b"123"), GateResult::Fail(_)));
        assert!(matches!(verify_4_gates(b""), GateResult::Fail(_)));
    }

    #[test]
    fn test_4_gates_pass_with_signature_and_inclusion() {
        use ed25519_dalek::{Signer, SigningKey};

        let artifact = b"12345678";
        let signing = SigningKey::from_bytes(&[7u8; 32]);
        let signature = signing.sign(artifact);
        let expected = *blake3::hash(artifact).as_bytes();
        let digest = blake3::hash(artifact);
        let mut hasher = blake3::Hasher::new();
        hasher.update(&[0x00]);
        hasher.update(digest.as_bytes());
        let root = *hasher.finalize().as_bytes();
        let key = signing.verifying_key().to_bytes();

        let result = super::verify::verify_with_evidence(super::verify::VerificationEvidence {
            artifact,
            expected_blake3: &expected,
            verifying_key: &key,
            signature: &signature.to_bytes(),
            leaf_index: 0,
            siblings: &[],
            root: &root,
        });
        assert_eq!(result, GateResult::Pass);
        assert_eq!(result.code(), "GATE_PASS");
    }

    #[test]
    fn test_gate_structured_codes_and_localization() {
        use arkhe_l10n::Locale;
        let mismatch = super::gates::gate_hash(b"payload", &[0u8; 32]);
        assert_eq!(mismatch.code(), "GATE_HASH_MISMATCH");
        assert!(mismatch
            .localized_message(Locale::PtBr)
            .contains("não confere"));
        assert!(mismatch
            .localized_message(Locale::EnUs)
            .contains("does not match"));

        let empty = super::gates::gate_sanitization(b"");
        assert_eq!(empty.code(), "GATE_EMPTY_INPUT");
        assert_eq!(empty.localized_message(Locale::PtBr), "Entrada vazia.");
        assert_eq!(empty.localized_message(Locale::EnUs), "Empty input.");
    }
}
