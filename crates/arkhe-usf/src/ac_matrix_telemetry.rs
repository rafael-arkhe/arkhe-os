//! Contrato fechado de telemetria viva da matriz executável `AC-01..AC-16`
//! (`LAB-01..LAB-25`) da Universal Systems Foundry (`UsfAcMatrixTelemetryV1`).
//!
//! Este módulo define a interface canônica produtora (Solution Rank 1) com:
//! - catálogo fechado e ordenado dos 16 critérios `AC-01..AC-16`;
//! - cobertura estruturada dos 25 laboratórios canônicos `LAB-01..LAB-25`;
//! - digest determinístico `SHA-256` sobre **RFC 8785 (JCS)** (`jcs_sha256`);
//! - janela explícita de frescor (`measured_at_utc`, `max_age_seconds`) e estado
//!   *fail-closed* (`VERIFIED | FAIL_CLOSED_MISSING | FAIL_CLOSED_EXPIRED | FAIL_CLOSED_INVALID`);
//! - preservação obrigatória dos portões normativos (`Freeze Gate: NOT_AUTHORIZED`,
//!   `Sem autoridade de segurança`, `USF-FND-003` e
//!   `ORIGINAL_RC4_SOURCE_127ED848 = NOT_RECOVERED`).

use serde::{Deserialize, Serialize};

use crate::canonical::canonical_struct_digest;
use crate::contracts::{
    canonical_lab_domain, is_valid_sha256_digest, parse_utc_timestamp, EpistemicClaim,
    EvidenceVerdict, UsfError, CANONICAL_LAB_CATALOG,
};

/// Versão canônica do schema fechado de telemetria viva `AC-01..AC-16`.
pub const SCHEMA_USF_AC_MATRIX_TELEMETRY_V1: &str = "usf.telemetry.ac-matrix.v1";

/// Estado normativo permanente do Freeze Gate (não autorizado).
pub const USF_FREEZE_GATE_STATUS: &str = "Freeze Gate: NOT_AUTHORIZED";

/// Aviso normativo permanente de ausência de autoridade de segurança nos painéis/telemetria.
pub const USF_AUTHORITY_NOTICE: &str =
    "Sem autoridade de segurança · Decisões atribuídas a USF-FND-003";

/// Referência canônica da autoridade de política de segurança (`PolicyEngine`).
pub const USF_POLICY_AUTHORITY_REF: &str = "USF-FND-003";

/// Estado normativo permanente da origem RC4 histórica (`127ED848`).
pub const ORIGINAL_RC4_SOURCE_127ED848_STATUS: &str =
    "ORIGINAL_RC4_SOURCE_127ED848 = NOT_RECOVERED";

/// TTL padrão (em segundos) para aceitação de um snapshot de telemetria viva (15 minutos).
pub const DEFAULT_TELEMETRY_MAX_AGE_SECONDS: u64 = 900;

/// Teto normativo máximo (em segundos) de validade de um snapshot (24 horas).
pub const MAX_TELEMETRY_MAX_AGE_SECONDS: u64 = 86_400;

/// Cardinalidade fechada dos critérios de aceitação arquitetural (`AC-01..AC-16`).
pub const CANONICAL_AC_GATE_COUNT: usize = 16;

/// Cardinalidade fechada do catálogo de laboratórios (`LAB-01..LAB-25`).
pub const CANONICAL_LAB_COUNT: usize = 25;

/// Especificação canônica de um critério de aceitação arquitetural da matriz `AC-01..AC-16`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcGateSpec {
    pub id: &'static str,
    pub criterion: &'static str,
    pub expected_evidence: &'static str,
    pub test_symbol: &'static str,
}

/// Catálogo fechado e ordenado dos 16 critérios de aceitação arquitetural (`AC-01..AC-16`, Seção 12).
pub const CANONICAL_AC_MATRIX: [AcGateSpec; CANONICAL_AC_GATE_COUNT] = [
    AcGateSpec {
        id: "AC-01",
        criterion: "25 laboratórios possuem identidade canônica",
        expected_evidence: "Catálogo validado",
        test_symbol: "ac_01_twenty_five_labs_have_canonical_identity_and_closed_catalog",
    },
    AcGateSpec {
        id: "AC-02",
        criterion: "Todo laboratório tem perfil de execução",
        expected_evidence: "Execution Contract",
        test_symbol: "ac_02_every_lab_has_authenticated_execution_contract_profile",
    },
    AcGateSpec {
        id: "AC-03",
        criterion: "Dependências estão classificadas",
        expected_evidence: "Grafo sem ciclos obrigatórios",
        test_symbol: "ac_03_dependencies_classified_and_build_cycles_rejected_fail_closed",
    },
    AcGateSpec {
        id: "AC-04",
        criterion: "UCC e PC possuem versionamento",
        expected_evidence: "Testes de schema",
        test_symbol: "ac_04_ucc_and_pc_enforce_versioned_closed_schemas_and_semver",
    },
    AcGateSpec {
        id: "AC-05",
        criterion: "Estados de lifecycle são explícitos",
        expected_evidence: "Testes de transição",
        test_symbol: "ac_05_lifecycle_states_enforce_explicit_transitions_and_anti_regression",
    },
    AcGateSpec {
        id: "AC-06",
        criterion: "A UI não é autoridade de segurança",
        expected_evidence: "Testes de autorização no backend",
        test_symbol: "ac_06_ui_is_not_security_authority_backend_policy_engine_enforces",
    },
    AcGateSpec {
        id: "AC-07",
        criterion: "Execução passa pelo broker",
        expected_evidence: "Testes de bypass",
        test_symbol: "ac_07_execution_passes_exclusively_through_broker_bypass_blocked",
    },
    AcGateSpec {
        id: "AC-08",
        criterion: "Artefatos são endereçados por conteúdo",
        expected_evidence: "Testes de digest",
        test_symbol: "ac_08_artifacts_are_content_addressed_and_tamper_evident",
    },
    AcGateSpec {
        id: "AC-09",
        criterion: "Evidências vinculam artefato e ambiente",
        expected_evidence: "Testes de obsolescência",
        test_symbol: "ac_09_evidences_bind_artifact_and_environment_and_reject_stale_digests",
    },
    AcGateSpec {
        id: "AC-10",
        criterion: "Falhas são contidas",
        expected_evidence: "Testes de isolamento",
        test_symbol: "ac_10_faults_are_contained_across_fs_timeout_and_vm_budgets",
    },
    AcGateSpec {
        id: "AC-11",
        criterion: "API distingue falha e negação",
        expected_evidence: "Testes de erro",
        test_symbol: "ac_11_api_distinguishes_policy_denial_from_operational_failure",
    },
    AcGateSpec {
        id: "AC-12",
        criterion: "UI oferece navegação coerente",
        expected_evidence: "Testes de interação",
        test_symbol: "ac_12_ui_control_plane_navigation_and_settings_flow_are_coherent",
    },
    AcGateSpec {
        id: "AC-13",
        criterion: "Operações importantes geram eventos",
        expected_evidence: "Testes de auditabilidade",
        test_symbol: "ac_13_critical_operations_emit_monotonic_idempotent_worm_audit_events",
    },
    AcGateSpec {
        id: "AC-14",
        criterion: "Revogação é propagada",
        expected_evidence: "Testes de credenciais e evidências",
        test_symbol: "ac_14_revocation_propagates_across_cascade_lc_and_active_mounts",
    },
    AcGateSpec {
        id: "AC-15",
        criterion: "MVP tem fluxo ponta a ponta",
        expected_evidence: "Relatório de integração",
        test_symbol: "ac_15_mvp_end_to_end_pipeline_lab06_to_lab03_to_lab12_verified",
    },
    AcGateSpec {
        id: "AC-16",
        criterion: "Reprodução independente é possível",
        expected_evidence: "Relatório de terceiro",
        test_symbol:
            "ac_16_independent_reproduction_produces_identical_digests_without_auto_generalization",
    },
];

/// Estado *fail-closed* de frescor e integridade da telemetria viva `AC-01..AC-16`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TelemetryFreshnessStatus {
    /// Evidência íntegra, dentro do TTL e com todos os portões `AC-01..AC-16` verificados.
    Verified,
    /// Artefato de telemetria ausente ou vazio (bloqueio *fail-closed*).
    FailClosedMissing,
    /// Artefato íntegro porém fora da janela `max_age_seconds` (bloqueio *fail-closed*).
    FailClosedExpired,
    /// Artefato corrompido, adulterado, fora do schema fechado ou com falha normativa.
    FailClosedInvalid,
}

impl TelemetryFreshnessStatus {
    /// Retorna `true` somente quando o estado é estritamente `VERIFIED`.
    #[must_use]
    pub const fn is_verified(self) -> bool {
        matches!(self, Self::Verified)
    }

    /// Rótulo normativo em `pt-BR` para exibição em painéis consumidores.
    #[must_use]
    pub const fn label_pt_br(self) -> &'static str {
        match self {
            Self::Verified => "VERIFICADO",
            Self::FailClosedMissing => "INDISPONIVEL_FAIL_CLOSED (evidência ausente)",
            Self::FailClosedExpired => "INDISPONIVEL_FAIL_CLOSED (evidência expirada)",
            Self::FailClosedInvalid => {
                "INDISPONIVEL_FAIL_CLOSED (evidência inválida ou corrompida)"
            }
        }
    }
}

/// Bloco fechado dos portões normativos obrigatórios preservados no snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NormativeGatesSnapshot {
    pub freeze_gate: String,
    pub authority_notice: String,
    pub policy_authority_ref: String,
    pub original_rc4_source_127ed848: String,
}

impl NormativeGatesSnapshot {
    /// Constrói o conjunto canônico imutável dos portões normativos obrigatórios.
    #[must_use]
    pub fn canonical() -> Self {
        Self {
            freeze_gate: USF_FREEZE_GATE_STATUS.to_string(),
            authority_notice: USF_AUTHORITY_NOTICE.to_string(),
            policy_authority_ref: USF_POLICY_AUTHORITY_REF.to_string(),
            original_rc4_source_127ed848: ORIGINAL_RC4_SOURCE_127ED848_STATUS.to_string(),
        }
    }

    /// Valida de forma *fail-closed* que nenhum portão normativo foi removido ou enfraquecido.
    pub fn validate(&self) -> Result<(), UsfError> {
        if self.freeze_gate != USF_FREEZE_GATE_STATUS {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "portão normativo freeze_gate adulterado: esperado '{USF_FREEZE_GATE_STATUS}', recebido '{}'",
                    self.freeze_gate
                ),
            });
        }
        if !self
            .authority_notice
            .contains("Sem autoridade de segurança")
            || !self.authority_notice.contains(USF_POLICY_AUTHORITY_REF)
        {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "aviso normativo authority_notice deve preservar 'Sem autoridade de segurança' e '{USF_POLICY_AUTHORITY_REF}', recebido '{}'",
                    self.authority_notice
                ),
            });
        }
        if self.policy_authority_ref != USF_POLICY_AUTHORITY_REF {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "policy_authority_ref esperado '{USF_POLICY_AUTHORITY_REF}', recebido '{}'",
                    self.policy_authority_ref
                ),
            });
        }
        if self.original_rc4_source_127ed848 != ORIGINAL_RC4_SOURCE_127ED848_STATUS {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "portão normativo original_rc4_source_127ed848 adulterado: esperado '{ORIGINAL_RC4_SOURCE_127ED848_STATUS}', recebido '{}'",
                    self.original_rc4_source_127ed848
                ),
            });
        }
        Ok(())
    }
}

/// Entrada fechada de telemetria viva para um critério `AC-01..AC-16`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AcGateTelemetryEntry {
    pub ac_id: String,
    pub criterion: String,
    pub expected_evidence: String,
    pub test_symbol: String,
    pub verdict: EvidenceVerdict,
    pub evidence_digest: String,
    pub summary_pt_br: String,
}

/// Entrada fechada de telemetria viva para um laboratório canônico `LAB-01..LAB-25`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LabTelemetryEntry {
    pub lab_id: String,
    pub domain: String,
    pub implemented: bool,
    pub epistemic_claim: EpistemicClaim,
    pub verdict: EvidenceVerdict,
    pub probe_digest: String,
    pub summary_pt_br: String,
}

/// Contrato fechado de telemetria viva da matriz executável `AC-01..AC-16` (`LAB-01..LAB-25`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsfAcMatrixTelemetryV1 {
    pub schema_version: String,
    pub measured_at_utc: String,
    pub max_age_seconds: u64,
    pub status: TelemetryFreshnessStatus,
    pub normative_gates: NormativeGatesSnapshot,
    pub ac_gates: Vec<AcGateTelemetryEntry>,
    pub labs: Vec<LabTelemetryEntry>,
    pub jcs_sha256: String,
}

/// Visão canônica sem o campo `jcs_sha256` utilizada no cálculo do digest **RFC 8785 (JCS)**.
#[derive(Serialize)]
struct UsfAcMatrixTelemetryDigestView<'a> {
    schema_version: &'a str,
    measured_at_utc: &'a str,
    max_age_seconds: u64,
    status: TelemetryFreshnessStatus,
    normative_gates: &'a NormativeGatesSnapshot,
    ac_gates: &'a [AcGateTelemetryEntry],
    labs: &'a [LabTelemetryEntry],
}

impl UsfAcMatrixTelemetryV1 {
    /// Calcula o digest `SHA-256` canônico (**RFC 8785 JCS** + `UTF-8 NFC`) sobre todos os
    /// campos do contrato, exceto `jcs_sha256`.
    pub fn compute_jcs_sha256(&self) -> Result<String, UsfError> {
        let view = UsfAcMatrixTelemetryDigestView {
            schema_version: &self.schema_version,
            measured_at_utc: &self.measured_at_utc,
            max_age_seconds: self.max_age_seconds,
            status: self.status,
            normative_gates: &self.normative_gates,
            ac_gates: &self.ac_gates,
            labs: &self.labs,
        };
        canonical_struct_digest(&view)
    }

    /// Calcula e fixa `jcs_sha256` e valida integralmente o contrato em modo *fail-closed*.
    pub fn seal(mut self) -> Result<Self, UsfError> {
        self.jcs_sha256 = self.compute_jcs_sha256()?;
        self.validate()?;
        Ok(self)
    }

    /// Valida de forma *fail-closed* a estrutura completa, cardinalidade, ordenação canônica,
    /// portões normativos, disciplina epistêmica (`USF-I02`) e integridade do `jcs_sha256`.
    pub fn validate(&self) -> Result<(), UsfError> {
        if self.schema_version != SCHEMA_USF_AC_MATRIX_TELEMETRY_V1 {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "UsfAcMatrixTelemetryV1.schema_version esperado '{SCHEMA_USF_AC_MATRIX_TELEMETRY_V1}', recebido '{}'",
                    self.schema_version
                ),
            });
        }

        parse_utc_timestamp(&self.measured_at_utc)?;

        if self.max_age_seconds == 0 || self.max_age_seconds > MAX_TELEMETRY_MAX_AGE_SECONDS {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "UsfAcMatrixTelemetryV1.max_age_seconds deve estar em 1..={MAX_TELEMETRY_MAX_AGE_SECONDS}, recebido {}",
                    self.max_age_seconds
                ),
            });
        }

        self.normative_gates.validate()?;

        if self.ac_gates.len() != CANONICAL_AC_GATE_COUNT {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "UsfAcMatrixTelemetryV1.ac_gates exige exatamente {CANONICAL_AC_GATE_COUNT} entradas (AC-01..AC-16), recebido {}",
                    self.ac_gates.len()
                ),
            });
        }

        for (idx, (entry, spec)) in self
            .ac_gates
            .iter()
            .zip(CANONICAL_AC_MATRIX.iter())
            .enumerate()
        {
            if entry.ac_id != spec.id {
                return Err(UsfError::SchemaValidation {
                    detail: format!(
                        "ac_gates[{idx}].ac_id esperado '{}', recebido '{}'",
                        spec.id, entry.ac_id
                    ),
                });
            }
            if entry.criterion != spec.criterion {
                return Err(UsfError::SchemaValidation {
                    detail: format!(
                        "ac_gates[{idx}].criterion divergente para '{}': esperado '{}', recebido '{}'",
                        spec.id, spec.criterion, entry.criterion
                    ),
                });
            }
            if entry.expected_evidence != spec.expected_evidence {
                return Err(UsfError::SchemaValidation {
                    detail: format!(
                        "ac_gates[{idx}].expected_evidence divergente para '{}'",
                        spec.id
                    ),
                });
            }
            if entry.test_symbol != spec.test_symbol {
                return Err(UsfError::SchemaValidation {
                    detail: format!(
                        "ac_gates[{idx}].test_symbol divergente para '{}': esperado '{}', recebido '{}'",
                        spec.id, spec.test_symbol, entry.test_symbol
                    ),
                });
            }
            if !is_valid_sha256_digest(&entry.evidence_digest) {
                return Err(UsfError::SchemaValidation {
                    detail: format!(
                        "ac_gates[{idx}].evidence_digest inválido para '{}': '{}'",
                        spec.id, entry.evidence_digest
                    ),
                });
            }
            if entry.summary_pt_br.trim().is_empty() {
                return Err(UsfError::SchemaValidation {
                    detail: format!(
                        "ac_gates[{idx}].summary_pt_br não pode ser vazio para '{}'",
                        spec.id
                    ),
                });
            }
        }

        if self.labs.len() != CANONICAL_LAB_COUNT {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "UsfAcMatrixTelemetryV1.labs exige exatamente {CANONICAL_LAB_COUNT} entradas (LAB-01..LAB-25), recebido {}",
                    self.labs.len()
                ),
            });
        }

        for (idx, (lab, (expected_id, expected_domain))) in self
            .labs
            .iter()
            .zip(CANONICAL_LAB_CATALOG.iter())
            .enumerate()
        {
            if lab.lab_id != *expected_id {
                return Err(UsfError::SchemaValidation {
                    detail: format!(
                        "labs[{idx}].lab_id esperado '{expected_id}', recebido '{}'",
                        lab.lab_id
                    ),
                });
            }
            if canonical_lab_domain(&lab.lab_id) != Some(*expected_domain)
                || lab.domain != *expected_domain
            {
                return Err(UsfError::SchemaValidation {
                    detail: format!(
                        "labs[{idx}].domain divergente para '{expected_id}': esperado '{expected_domain}', recebido '{}'",
                        lab.domain
                    ),
                });
            }
            if !is_valid_sha256_digest(&lab.probe_digest) {
                return Err(UsfError::SchemaValidation {
                    detail: format!(
                        "labs[{idx}].probe_digest inválido para '{expected_id}': '{}'",
                        lab.probe_digest
                    ),
                });
            }
            if lab.summary_pt_br.trim().is_empty() {
                return Err(UsfError::SchemaValidation {
                    detail: format!(
                        "labs[{idx}].summary_pt_br não pode ser vazio para '{expected_id}'"
                    ),
                });
            }
            // Disciplina epistêmica (USF-I02): laboratório não implementado jamais pode declarar VERIFIED ou PASS.
            if !lab.implemented
                && (lab.epistemic_claim == EpistemicClaim::Verified
                    || lab.verdict == EvidenceVerdict::Pass)
            {
                return Err(UsfError::EpistemicViolation {
                    detail: format!(
                        "laboratório não implementado '{expected_id}' declarou {:?}/{:?} (violação USF-I02)",
                        lab.epistemic_claim, lab.verdict
                    ),
                });
            }
            if lab.epistemic_claim == EpistemicClaim::Verified
                && lab.verdict != EvidenceVerdict::Pass
            {
                return Err(UsfError::EpistemicViolation {
                    detail: format!(
                        "laboratório '{expected_id}' declarou VERIFIED com veredito {:?} (exigido PASS)",
                        lab.verdict
                    ),
                });
            }
        }

        let all_ac_pass = self
            .ac_gates
            .iter()
            .all(|gate| gate.verdict == EvidenceVerdict::Pass);
        if self.status == TelemetryFreshnessStatus::Verified && !all_ac_pass {
            return Err(UsfError::EpistemicViolation {
                detail: "snapshot declarou VERIFIED enquanto há critério AC-01..AC-16 fora de PASS"
                    .to_string(),
            });
        }

        if !is_valid_sha256_digest(&self.jcs_sha256) {
            return Err(UsfError::ArtifactIntegrity {
                artifact_id: SCHEMA_USF_AC_MATRIX_TELEMETRY_V1.to_string(),
                detail: format!("jcs_sha256 em formato inválido: '{}'", self.jcs_sha256),
            });
        }

        let expected_digest = self.compute_jcs_sha256()?;
        if self.jcs_sha256 != expected_digest {
            return Err(UsfError::ArtifactIntegrity {
                artifact_id: SCHEMA_USF_AC_MATRIX_TELEMETRY_V1.to_string(),
                detail: format!(
                    "digest JCS divergente: esperado '{expected_digest}', recebido '{}'",
                    self.jcs_sha256
                ),
            });
        }

        Ok(())
    }

    /// Quantidade de critérios `AC-01..AC-16` com veredito `PASS`.
    #[must_use]
    pub fn passed_ac_count(&self) -> usize {
        self.ac_gates
            .iter()
            .filter(|gate| gate.verdict == EvidenceVerdict::Pass)
            .count()
    }

    /// Quantidade de laboratórios implementados no catálogo `LAB-01..LAB-25`.
    #[must_use]
    pub fn implemented_lab_count(&self) -> usize {
        self.labs.iter().filter(|lab| lab.implemented).count()
    }
}

/// Resultado da avaliação *fail-closed* de frescor e integridade para consumidores da telemetria.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryEvaluation {
    pub status: TelemetryFreshnessStatus,
    pub evaluated_at_utc: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub age_seconds: Option<u64>,
    pub reason_pt_br: String,
    pub normative_gates: NormativeGatesSnapshot,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<UsfAcMatrixTelemetryV1>,
}

impl TelemetryEvaluation {
    /// Constrói uma avaliação *fail-closed* explícita, garantindo `snapshot == None` e
    /// preservação dos portões normativos obrigatórios.
    #[must_use]
    pub fn fail_closed(
        status: TelemetryFreshnessStatus,
        evaluated_at_utc: impl Into<String>,
        age_seconds: Option<u64>,
        reason_pt_br: impl Into<String>,
    ) -> Self {
        debug_assert!(!status.is_verified());
        Self {
            status,
            evaluated_at_utc: evaluated_at_utc.into(),
            age_seconds,
            reason_pt_br: reason_pt_br.into(),
            normative_gates: NormativeGatesSnapshot::canonical(),
            snapshot: None,
        }
    }
}
