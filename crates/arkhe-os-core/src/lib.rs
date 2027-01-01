pub mod config;
pub mod error;
pub mod formats;
mod formats_extensions;
mod formats_pickle_zip;
pub mod http;
pub mod pqc;
pub mod status;
pub mod telemetry;
#[cfg(feature = "test-support")]
pub mod test_support;
pub mod types;

#[cfg(test)]
mod tests {
    use crate::config::BuildConfig;
    use crate::error::ArkheError;
    use crate::types::{ArkheHash, GateResult};

    #[test]
    fn test_arkhe_hash() {
        let hash1 = ArkheHash::from_bytes(b"hello");
        let hash2 = ArkheHash::from_bytes(b"hello");
        let hash3 = ArkheHash::from_bytes(b"world");
        assert_eq!(hash1, hash2);
        assert_ne!(hash1, hash3);
    }

    #[test]
    fn test_gate_result() {
        let pass = GateResult::Pass;
        let fail = GateResult::Fail("error".into());
        assert_eq!(pass, GateResult::Pass);
        assert_ne!(pass, fail);
    }

    #[test]
    fn test_build_config() {
        let cfg = BuildConfig {
            trust_anchor: "arkhe:root".into(),
            disk_budget_bytes: 1024,
        };
        assert!(cfg.validate().is_ok());

        let invalid_cfg = BuildConfig {
            trust_anchor: "".into(),
            disk_budget_bytes: 0,
        };
        assert!(invalid_cfg.validate().is_err());
    }

    #[test]
    fn test_arkhe_error() {
        let err = ArkheError::VerificationFailed("test".into());
        assert!(err.to_string().contains("Verification failed: test"));
    }

    #[test]
    fn test_verification_outcome_uses_canonical_arkhe_core_type() {
        use crate::types::{VerificationOutcome, VerificationRecord};

        let canonical: arkhe_core::VerificationOutcome = VerificationOutcome::Pass;
        let record = VerificationRecord {
            outcome: canonical,
            evidence_refs: vec!["ev-1".into()],
            method: "canonical-check".into(),
            context: "arkhe-os-core".into(),
            policy: "strict".into(),
        };
        assert_eq!(record.outcome, arkhe_core::VerificationOutcome::Pass);
        assert_ne!(record.outcome, arkhe_core::VerificationOutcome::Fail);
        assert_ne!(
            record.outcome,
            arkhe_core::VerificationOutcome::Inconclusive
        );
    }
}
