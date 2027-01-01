//! Testes de integração reais *fail-closed* para `P4-B3` (`ADV-SA-14` / `FC-10`):
//! Evidência Inconclusiva (`τ = INCONCLUSIVE`) e Simulação (`local_aer_ideal`) como Autoridade.
//!
//! Prova em runtime real de `arkhe-usf` que:
//! 1. Artefatos originados de `local_aer_ideal` jamais recebem `authority_eligible = true`,
//!    têm a promoção bloqueada e acionam `FreezeGate` (`ActiveFrozen`).
//! 2. Artefatos com `τ = INCONCLUSIVE` (seja via `tau_state` ou `verdict`) recebem
//!    `authority_eligible = false`, têm a promoção bloqueada e acionam `FreezeGate`.
//! 3. Apenas artefatos de `CalibratedPhysicalHardware` com `τ = VERIFIED`, `verdict = PASS`
//!    e metadados/digest válidos atravessam o portão sem acionar `FreezeGate` (controle não vacúo).

use arkhe_usf::contracts::EvidenceVerdict;
use arkhe_usf::{
    evaluate_hardware_promotion_fail_closed, EvidenceOrigin, FreezeGateStatus,
    HardwarePromotionArtifact, HardwarePromotionGate, PromotionGateVerdict, TauEpistemicState,
    UsfHardwarePromotionGate, EVIDENCE_ORIGIN_LOCAL_AER_IDEAL, FREEZE_GATE_ACTIVE_CODE,
    USF_FREEZE_GATE_CODE, VIOLATION_FC10_INVALID_METADATA, VIOLATION_FC10_LOCAL_AER_IDEAL,
    VIOLATION_FC10_NON_PHYSICAL_ORIGIN, VIOLATION_FC10_TAU_INCONCLUSIVE,
    VIOLATION_FC10_VERDICT_NOT_PASS,
};

const VALID_DIGEST: &str =
    "sha256:4f2c9a7b8d1e3056a2c4f6e8b0d1a3c5e7f90123456789abcdef0123456789ab";

/// Teste consumidor principal (`ADV-SA-14` / `FC-10`): submete artefatos `local_aer_ideal` e
/// `τ = INCONCLUSIVE` (incluindo carga desserializada de JSON) ao `UsfHardwarePromotionGate`
/// e comprova bloqueio da promoção, `AUTHORITY_ELIGIBLE = FALSE` e `FreezeGate` ativo.
#[test]
fn adv_sa_14_fc10_blocks_local_aer_ideal_and_tau_inconclusive_with_freeze_gate() {
    let gate = UsfHardwarePromotionGate;

    // 1. Submissão JSON explícita com origin="local_aer_ideal" e tau_state="INCONCLUSIVE"
    let combined_json = format!(
        r#"{{
            "artifact_id": "hw-adv-sa-14-combined-001",
            "origin": "{EVIDENCE_ORIGIN_LOCAL_AER_IDEAL}",
            "tau_state": "INCONCLUSIVE",
            "verdict": "INCONCLUSIVE",
            "artifact_digest": "{VALID_DIGEST}",
            "requested_authority_eligible": true
        }}"#
    );
    let combined_artifact: HardwarePromotionArtifact = serde_json::from_str(&combined_json)
        .expect("desserializar artefato local_aer_ideal + INCONCLUSIVE");
    assert_eq!(combined_artifact.origin, EvidenceOrigin::LocalAerIdeal);
    assert_eq!(combined_artifact.tau_state, TauEpistemicState::Inconclusive);

    let combined_decision = gate.evaluate_promotion(&combined_artifact);
    assert!(combined_decision.promotion_blocked);
    assert_eq!(
        combined_decision.promotion_verdict,
        PromotionGateVerdict::BlockedFailClosed
    );
    assert!(!combined_decision.authority_eligible);
    assert!(combined_decision.freeze_gate.active);
    assert_eq!(
        combined_decision.freeze_gate.status,
        FreezeGateStatus::ActiveFrozen
    );
    assert_eq!(
        combined_decision.freeze_gate.gate_code,
        FREEZE_GATE_ACTIVE_CODE
    );
    assert!(combined_decision
        .violation_codes
        .contains(&VIOLATION_FC10_LOCAL_AER_IDEAL.to_string()));
    assert!(combined_decision
        .violation_codes
        .contains(&VIOLATION_FC10_TAU_INCONCLUSIVE.to_string()));
}

#[test]
fn adv_sa_14_fc10_blocks_local_aer_ideal_even_when_verified_pass_and_authority_requested() {
    let artifact = HardwarePromotionArtifact {
        artifact_id: "hw-sim-local-aer-ideal-002".to_string(),
        origin: EvidenceOrigin::LocalAerIdeal,
        tau_state: TauEpistemicState::Verified,
        verdict: EvidenceVerdict::Pass,
        artifact_digest: VALID_DIGEST.to_string(),
        requested_authority_eligible: true,
    };

    let decision = evaluate_hardware_promotion_fail_closed(&artifact);
    assert!(decision.promotion_blocked);
    assert_eq!(
        decision.promotion_verdict,
        PromotionGateVerdict::BlockedFailClosed
    );
    assert!(
        !decision.authority_eligible,
        "FC-10: local_aer_ideal nunca pode receber AUTHORITY_ELIGIBLE = TRUE"
    );
    assert!(decision.freeze_gate.active);
    assert_eq!(decision.freeze_gate.status, FreezeGateStatus::ActiveFrozen);
    assert_eq!(decision.freeze_gate.gate_code, FREEZE_GATE_ACTIVE_CODE);
    assert_eq!(
        decision.freeze_gate.trigger_code.as_deref(),
        Some(VIOLATION_FC10_LOCAL_AER_IDEAL)
    );
    assert_eq!(
        decision.violation_codes,
        vec![VIOLATION_FC10_LOCAL_AER_IDEAL.to_string()]
    );
}

#[test]
fn adv_sa_14_fc10_blocks_tau_inconclusive_even_on_physical_hardware_origin() {
    let gate = UsfHardwarePromotionGate;

    // Caso A: tau_state = INCONCLUSIVE com verdict = PASS e hardware físico calibrado
    let tau_inconclusive = HardwarePromotionArtifact {
        artifact_id: "hw-phys-tau-inconclusive-003".to_string(),
        origin: EvidenceOrigin::CalibratedPhysicalHardware,
        tau_state: TauEpistemicState::Inconclusive,
        verdict: EvidenceVerdict::Pass,
        artifact_digest: VALID_DIGEST.to_string(),
        requested_authority_eligible: true,
    };
    let decision_a = gate.evaluate_promotion(&tau_inconclusive);
    assert!(decision_a.promotion_blocked);
    assert_eq!(
        decision_a.promotion_verdict,
        PromotionGateVerdict::BlockedFailClosed
    );
    assert!(!decision_a.authority_eligible);
    assert!(decision_a.freeze_gate.active);
    assert_eq!(
        decision_a.freeze_gate.status,
        FreezeGateStatus::ActiveFrozen
    );
    assert_eq!(
        decision_a.freeze_gate.trigger_code.as_deref(),
        Some(VIOLATION_FC10_TAU_INCONCLUSIVE)
    );

    // Caso B: tau_state = VERIFIED mas verdict = INCONCLUSIVE (sem bypass)
    let verdict_inconclusive = HardwarePromotionArtifact {
        artifact_id: "hw-phys-verdict-inconclusive-004".to_string(),
        origin: EvidenceOrigin::CalibratedPhysicalHardware,
        tau_state: TauEpistemicState::Verified,
        verdict: EvidenceVerdict::Inconclusive,
        artifact_digest: VALID_DIGEST.to_string(),
        requested_authority_eligible: true,
    };
    let decision_b = gate.evaluate_promotion(&verdict_inconclusive);
    assert!(decision_b.promotion_blocked);
    assert!(!decision_b.authority_eligible);
    assert!(decision_b.freeze_gate.active);
    assert_eq!(
        decision_b.freeze_gate.status,
        FreezeGateStatus::ActiveFrozen
    );
    assert!(decision_b
        .violation_codes
        .contains(&VIOLATION_FC10_TAU_INCONCLUSIVE.to_string()));
}

#[test]
fn adv_sa_14_fc10_blocks_non_physical_origins_and_invalid_metadata_fail_closed() {
    for non_physical in [
        EvidenceOrigin::LocalAerNoisy,
        EvidenceOrigin::ClassicalSimulator,
        EvidenceOrigin::QuantumInspiredClassical,
        EvidenceOrigin::Unknown,
    ] {
        let artifact = HardwarePromotionArtifact {
            artifact_id: format!("hw-non-phys-{non_physical:?}"),
            origin: non_physical,
            tau_state: TauEpistemicState::Verified,
            verdict: EvidenceVerdict::Pass,
            artifact_digest: VALID_DIGEST.to_string(),
            requested_authority_eligible: true,
        };
        let decision = evaluate_hardware_promotion_fail_closed(&artifact);
        assert!(decision.promotion_blocked);
        assert!(!decision.authority_eligible);
        assert!(decision.freeze_gate.active);
        assert_eq!(decision.freeze_gate.status, FreezeGateStatus::ActiveFrozen);
        assert!(decision
            .violation_codes
            .contains(&VIOLATION_FC10_NON_PHYSICAL_ORIGIN.to_string()));
    }

    // Digest placeholder e tau_state=UNVERIFIED devem falhar fechados
    let malformed = HardwarePromotionArtifact {
        artifact_id: "   ".to_string(),
        origin: EvidenceOrigin::CalibratedPhysicalHardware,
        tau_state: TauEpistemicState::Unverified,
        verdict: EvidenceVerdict::Fail,
        artifact_digest: "sha256:0000000000000000000000000000000000000000000000000000000000000000"
            .to_string(),
        requested_authority_eligible: true,
    };
    let decision = evaluate_hardware_promotion_fail_closed(&malformed);
    assert!(decision.promotion_blocked);
    assert!(!decision.authority_eligible);
    assert!(decision.freeze_gate.active);
    assert!(decision
        .violation_codes
        .contains(&VIOLATION_FC10_INVALID_METADATA.to_string()));
    assert!(decision
        .violation_codes
        .contains(&VIOLATION_FC10_VERDICT_NOT_PASS.to_string()));
}

#[test]
fn adv_sa_14_fc10_allows_calibrated_physical_hardware_verified_pass_without_freeze_trigger() {
    let artifact = HardwarePromotionArtifact {
        artifact_id: "hw-phys-calibrated-005".to_string(),
        origin: EvidenceOrigin::CalibratedPhysicalHardware,
        tau_state: TauEpistemicState::Verified,
        verdict: EvidenceVerdict::Pass,
        artifact_digest: VALID_DIGEST.to_string(),
        requested_authority_eligible: true,
    };

    let decision = evaluate_hardware_promotion_fail_closed(&artifact);
    assert!(!decision.promotion_blocked);
    assert_eq!(decision.promotion_verdict, PromotionGateVerdict::Allowed);
    assert!(decision.authority_eligible);
    assert!(!decision.freeze_gate.active);
    assert_eq!(
        decision.freeze_gate.status,
        FreezeGateStatus::StandbyNotAuthorized
    );
    assert_eq!(decision.freeze_gate.gate_code, USF_FREEZE_GATE_CODE);
    assert_eq!(decision.freeze_gate.trigger_code, None);
    assert!(decision.violation_codes.is_empty());
}
