#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CriterionId(pub u32);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CriterionStatus {
    pub id: CriterionId,
    pub passed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompositionResult {
    pub a: u16,
    pub b: u16,
    pub success: bool,
}

#[derive(Debug, Clone)]
pub struct EvalVerdict {
    pub passed: bool,
    pub failed_criteria: Vec<CriterionId>,
    pub criteria: Vec<CriterionStatus>,
    pub agent_coverage: AgentCoverage,
    pub composition_results: Vec<CompositionResult>,
}

#[derive(Debug, Clone)]
pub struct AgentCoverage {
    pub total_agents: u32,
    pub fresh_agents: u32,
    pub with_valid_poc: u32,
    pub with_invalid_poc: u32,
    pub compositions_tested: u32,
}

impl EvalVerdict {
    /// Mapeia o resultado de avaliação para o [`arkhe_usf::contracts::EvidenceVerdict`] canônico
    /// em modo estritamente *fail-closed* (`USF-FND-003`).
    #[must_use]
    pub fn to_usf_evidence_verdict(&self) -> arkhe_usf::contracts::EvidenceVerdict {
        if self.criteria.is_empty() {
            return arkhe_usf::contracts::EvidenceVerdict::NotRun;
        }
        if self.passed && self.failed_criteria.is_empty() && self.criteria.iter().all(|c| c.passed)
        {
            arkhe_usf::contracts::EvidenceVerdict::Pass
        } else {
            arkhe_usf::contracts::EvidenceVerdict::Fail
        }
    }

    /// Valida o veredito de avaliação contra o portão normativo *fail-closed* da USF P7
    /// (`Freeze Gate: NOT_AUTHORIZED`, `Sem autoridade de segurança`, `USF-FND-003`).
    #[must_use]
    pub fn validate_usf_fail_closed(
        &self,
        evidence_id: &str,
    ) -> arkhe_usf::UsfEvidenceValidationReport {
        arkhe_usf::validate_evidence_verdict_fail_closed(
            evidence_id,
            self.to_usf_evidence_verdict(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_usf::contracts::EvidenceVerdict;

    fn sample_coverage() -> AgentCoverage {
        AgentCoverage {
            total_agents: 2,
            fresh_agents: 2,
            with_valid_poc: 2,
            with_invalid_poc: 0,
            compositions_tested: 1,
        }
    }

    #[test]
    fn eval_verdict_maps_fail_closed_to_usf_evidence_verdict() {
        let passed = EvalVerdict {
            passed: true,
            failed_criteria: vec![],
            criteria: vec![CriterionStatus {
                id: CriterionId(1),
                passed: true,
            }],
            agent_coverage: sample_coverage(),
            composition_results: vec![],
        };
        let report = passed.validate_usf_fail_closed("eval-pass-01");
        assert!(report.accepted);
        assert_eq!(report.verdict, EvidenceVerdict::Pass);
        assert_eq!(report.policy_authority, "USF-FND-003");
        assert_eq!(report.freeze_gate, "NOT_AUTHORIZED");

        let empty = EvalVerdict {
            passed: true,
            failed_criteria: vec![],
            criteria: vec![],
            agent_coverage: sample_coverage(),
            composition_results: vec![],
        };
        let empty_report = empty.validate_usf_fail_closed("eval-empty-01");
        assert!(!empty_report.accepted);
        assert_eq!(empty_report.verdict, EvidenceVerdict::NotRun);

        let failed = EvalVerdict {
            passed: false,
            failed_criteria: vec![CriterionId(2)],
            criteria: vec![CriterionStatus {
                id: CriterionId(2),
                passed: false,
            }],
            agent_coverage: sample_coverage(),
            composition_results: vec![],
        };
        let failed_report = failed.validate_usf_fail_closed("eval-fail-01");
        assert!(!failed_report.accepted);
        assert_eq!(failed_report.verdict, EvidenceVerdict::Fail);
    }
}
