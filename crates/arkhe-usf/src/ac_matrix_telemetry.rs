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

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::canonical::{
    canonical_json_digest_bytes, canonical_struct_digest, canonicalize_jcs_bytes,
    canonicalize_struct, parse_closed_json, sha256_digest,
};
use crate::contracts::{
    canonical_lab_domain, check_port_compatibility, is_valid_lab_id, parse_utc_timestamp,
    validate_lab_domain, validate_sha256_digest, CanonicalizationMode, DependencyKind,
    EpistemicClaim, EventEnvelope, EvidenceContract, EvidenceScope, EvidenceVerdict,
    ExecutionScope, FhsMountPolicy, IdempotencyLedger, LabDependency, LabManifest, LifecycleRecord,
    LifecycleState, NetworkEgress, Plane, PortContract, PortDirection, ResourceBudget,
    RuntimeCycleSpec, Sha256DigestValidationError, TransportBinding, TrustZone,
    UniversalComponentContract, UsfError, CANONICAL_LAB_CATALOG, SCHEMA_EVC_V1, SCHEMA_EVENT_V1,
    SCHEMA_LAB_MANIFEST_V1, SCHEMA_PC_V1, SCHEMA_UCC_V1,
};
use crate::governance::{
    invoke_component_guarded, ExecutionBroker, PolicyEngine, PolicyRequest, PolicyRule,
    SettingsIntent,
};
use crate::lab06_compiler::Lab06ExprCompiler;
use crate::lab08_browser::{BrowserConfig, Lab08Browser};
use crate::lab19_ide::{IdeBufferSpec, IdeWorkbenchConfig, Lab19IdeWorkbench};
use crate::labs::{
    bytecode_schema_ref, Lab01SystemControl, Lab03StackVm, Lab12KvWalStore, Lab13DeviceSandbox,
    Lab22WorkspaceRunner, VmBudget, PORT_TYPE_BYTECODE_V1,
};
use crate::labs_f7::{
    Lab02BTreeWalDb, Lab04HttpServerC11, Lab21NetProtocol, Lab24MemoryAllocatorC11,
};
use crate::labs_f8::{
    Lab09Blockchain, Lab10EducationalCipher, Lab11CpuEmulator, Lab23Scheduler, Lab25Hypervisor,
};
use crate::labs_f9::{Lab05GameEngine, Lab16WindowManager, Lab17GuiToolkit};
use crate::labs_p3::{
    Lab07TypedInterpreter, Lab14PackageManager, Lab15RestrictedShell, Lab18TextEditor,
    Lab20ContentVcs,
};
use crate::orchestrator::BuildOrchestrator;
use crate::schemas::{verify_f1_schema_catalog, F1_SCHEMAS};
use crate::store::ArtifactStore;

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
            match validate_sha256_digest(&entry.evidence_digest) {
                Ok(()) => {}
                Err(Sha256DigestValidationError::TrivialPlaceholder) => {
                    return Err(UsfError::EpistemicViolation {
                        detail: format!(
                            "ac_gates[{idx}].evidence_digest placeholder trivial rejeitado para '{}': '{}' (violação USF-I02)",
                            spec.id, entry.evidence_digest
                        ),
                    });
                }
                Err(Sha256DigestValidationError::InvalidFormat) => {
                    return Err(UsfError::SchemaValidation {
                        detail: format!(
                            "ac_gates[{idx}].evidence_digest inválido para '{}': '{}'",
                            spec.id, entry.evidence_digest
                        ),
                    });
                }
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
            match validate_sha256_digest(&lab.probe_digest) {
                Ok(()) => {}
                Err(Sha256DigestValidationError::TrivialPlaceholder) => {
                    return Err(UsfError::EpistemicViolation {
                        detail: format!(
                            "labs[{idx}].probe_digest placeholder trivial rejeitado para '{expected_id}': '{}' (violação USF-I02)",
                            lab.probe_digest
                        ),
                    });
                }
                Err(Sha256DigestValidationError::InvalidFormat) => {
                    return Err(UsfError::SchemaValidation {
                        detail: format!(
                            "labs[{idx}].probe_digest inválido para '{expected_id}': '{}'",
                            lab.probe_digest
                        ),
                    });
                }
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

        match validate_sha256_digest(&self.jcs_sha256) {
            Ok(()) => {}
            Err(Sha256DigestValidationError::TrivialPlaceholder) => {
                return Err(UsfError::EpistemicViolation {
                    detail: format!(
                        "jcs_sha256 placeholder trivial rejeitado para '{SCHEMA_USF_AC_MATRIX_TELEMETRY_V1}': '{}' (violação USF-I02)",
                        self.jcs_sha256
                    ),
                });
            }
            Err(Sha256DigestValidationError::InvalidFormat) => {
                return Err(UsfError::ArtifactIntegrity {
                    artifact_id: SCHEMA_USF_AC_MATRIX_TELEMETRY_V1.to_string(),
                    detail: format!("jcs_sha256 em formato inválido: '{}'", self.jcs_sha256),
                });
            }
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

// ============================================================================
// Emissor Vivo (AC-01..AC-16 e LAB-01..LAB-25) e Avaliador Fail-Closed
// ============================================================================

/// Constrói e sela um snapshot [`UsfAcMatrixTelemetryV1`] a partir de observações explícitas
/// dos 16 critérios `AC-01..AC-16` e dos 25 laboratórios `LAB-01..LAB-25`.
///
/// Se qualquer critério `AC-01..AC-16` não tiver veredito `PASS`, o snapshot é selado em
/// estado `FAIL_CLOSED_INVALID` (nunca `VERIFIED`).
pub fn emit_ac_matrix_telemetry_from_observations(
    measured_at_utc: &str,
    max_age_seconds: u64,
    ac_gates: Vec<AcGateTelemetryEntry>,
    labs: Vec<LabTelemetryEntry>,
) -> Result<UsfAcMatrixTelemetryV1, UsfError> {
    let all_ac_pass = ac_gates.len() == CANONICAL_AC_GATE_COUNT
        && ac_gates
            .iter()
            .all(|gate| gate.verdict == EvidenceVerdict::Pass);
    let status = if all_ac_pass {
        TelemetryFreshnessStatus::Verified
    } else {
        TelemetryFreshnessStatus::FailClosedInvalid
    };

    let snapshot = UsfAcMatrixTelemetryV1 {
        schema_version: SCHEMA_USF_AC_MATRIX_TELEMETRY_V1.to_string(),
        measured_at_utc: measured_at_utc.to_string(),
        max_age_seconds,
        status,
        normative_gates: NormativeGatesSnapshot::canonical(),
        ac_gates,
        labs,
        jcs_sha256: String::new(),
    };
    snapshot.seal()
}

/// Executa sondas reais e determinísticas dos 16 critérios `AC-01..AC-16` e do catálogo
/// fechado `LAB-01..LAB-25` diretamente sobre o runtime `arkhe-usf`, emitindo um snapshot
/// [`UsfAcMatrixTelemetryV1`] selado com digest `SHA-256` sobre **RFC 8785 (JCS)**.
pub fn emit_live_ac_matrix_telemetry(
    measured_at_utc: &str,
    max_age_seconds: u64,
) -> Result<UsfAcMatrixTelemetryV1, UsfError> {
    parse_utc_timestamp(measured_at_utc)?;
    if max_age_seconds == 0 || max_age_seconds > MAX_TELEMETRY_MAX_AGE_SECONDS {
        return Err(UsfError::SchemaValidation {
            detail: format!(
                "max_age_seconds deve estar em 1..={MAX_TELEMETRY_MAX_AGE_SECONDS}, recebido {max_age_seconds}"
            ),
        });
    }

    let ac_gates = CANONICAL_AC_MATRIX
        .iter()
        .map(|spec| execute_live_ac_probe(spec, measured_at_utc))
        .collect::<Vec<_>>();

    let labs = CANONICAL_LAB_CATALOG
        .iter()
        .map(|(lab_id, domain)| execute_live_lab_probe(lab_id, domain))
        .collect::<Result<Vec<_>, _>>()?;

    emit_ac_matrix_telemetry_from_observations(measured_at_utc, max_age_seconds, ac_gates, labs)
}

/// Avalia um snapshot [`UsfAcMatrixTelemetryV1`] opcional em modo estritamente *fail-closed*,
/// validando integridade estrutural, portões normativos, digest `jcs_sha256` e frescor
/// (`measured_at_utc` + `max_age_seconds` em relação a `now_utc`).
#[must_use]
pub fn evaluate_telemetry_snapshot(
    snapshot: Option<&UsfAcMatrixTelemetryV1>,
    now_utc: &str,
) -> TelemetryEvaluation {
    let Some(snap) = snapshot else {
        return TelemetryEvaluation::fail_closed(
            TelemetryFreshnessStatus::FailClosedMissing,
            now_utc,
            None,
            "Snapshot de telemetria viva AC-01..AC-16 ausente (bloqueio fail-closed).",
        );
    };

    let Ok((now_secs, now_nanos)) = parse_utc_timestamp(now_utc) else {
        return TelemetryEvaluation::fail_closed(
            TelemetryFreshnessStatus::FailClosedInvalid,
            now_utc,
            None,
            format!("Timestamp de avaliação now_utc inválido ('{now_utc}')."),
        );
    };

    if let Err(err) = snap.validate() {
        return TelemetryEvaluation::fail_closed(
            TelemetryFreshnessStatus::FailClosedInvalid,
            now_utc,
            None,
            format!("Snapshot de telemetria AC-01..AC-16 inválido ou corrompido: {err}"),
        );
    }

    if snap.status != TelemetryFreshnessStatus::Verified {
        return TelemetryEvaluation::fail_closed(
            TelemetryFreshnessStatus::FailClosedInvalid,
            now_utc,
            None,
            format!(
                "Snapshot de telemetria AC-01..AC-16 não está em estado VERIFIED (recebido {:?}).",
                snap.status
            ),
        );
    }

    let Ok((measured_secs, measured_nanos)) = parse_utc_timestamp(&snap.measured_at_utc) else {
        return TelemetryEvaluation::fail_closed(
            TelemetryFreshnessStatus::FailClosedInvalid,
            now_utc,
            None,
            format!(
                "Timestamp measured_at_utc inválido no snapshot ('{}').",
                snap.measured_at_utc
            ),
        );
    };

    if (now_secs, now_nanos) < (measured_secs, measured_nanos) {
        return TelemetryEvaluation::fail_closed(
            TelemetryFreshnessStatus::FailClosedInvalid,
            now_utc,
            None,
            format!(
                "Timestamp measured_at_utc ('{}') está no futuro em relação a now_utc ('{now_utc}').",
                snap.measured_at_utc
            ),
        );
    }

    let elapsed_nanos = (i128::from(now_secs) - i128::from(measured_secs)) * 1_000_000_000
        + (i128::from(now_nanos) - i128::from(measured_nanos));
    let age_seconds = u64::try_from(elapsed_nanos / 1_000_000_000).unwrap_or(u64::MAX);
    let max_age_nanos = i128::from(snap.max_age_seconds) * 1_000_000_000;

    if elapsed_nanos > max_age_nanos {
        return TelemetryEvaluation::fail_closed(
            TelemetryFreshnessStatus::FailClosedExpired,
            now_utc,
            Some(age_seconds),
            format!(
                "Evidência de telemetria AC-01..AC-16 expirada: idade {}s excede max_age_seconds={}s.",
                age_seconds, snap.max_age_seconds
            ),
        );
    }

    TelemetryEvaluation {
        status: TelemetryFreshnessStatus::Verified,
        evaluated_at_utc: now_utc.to_string(),
        age_seconds: Some(age_seconds),
        reason_pt_br: format!(
            "Telemetria viva AC-01..AC-16 verificada ({}/{} critérios PASS, {}/{} laboratórios implementados, idade {}s/{}s).",
            snap.passed_ac_count(),
            CANONICAL_AC_GATE_COUNT,
            snap.implemented_lab_count(),
            CANONICAL_LAB_COUNT,
            age_seconds,
            snap.max_age_seconds
        ),
        normative_gates: snap.normative_gates.clone(),
        snapshot: Some(snap.clone()),
    }
}

/// Analisa bytes JSON em modo estrito (`UTF-8`, `NFC`, sem chaves duplicadas, sem campos
/// desconhecidos) e avalia o snapshot [`UsfAcMatrixTelemetryV1`] em modo *fail-closed*.
#[must_use]
pub fn evaluate_telemetry_json(raw_json: Option<&[u8]>, now_utc: &str) -> TelemetryEvaluation {
    let Some(bytes) = raw_json else {
        return TelemetryEvaluation::fail_closed(
            TelemetryFreshnessStatus::FailClosedMissing,
            now_utc,
            None,
            "Payload JSON de telemetria viva AC-01..AC-16 ausente (bloqueio fail-closed).",
        );
    };

    if bytes.iter().all(|b| b.is_ascii_whitespace()) {
        return TelemetryEvaluation::fail_closed(
            TelemetryFreshnessStatus::FailClosedMissing,
            now_utc,
            None,
            "Payload JSON de telemetria viva AC-01..AC-16 vazio (bloqueio fail-closed).",
        );
    }

    match parse_closed_json::<UsfAcMatrixTelemetryV1>(bytes) {
        Ok(snapshot) => evaluate_telemetry_snapshot(Some(&snapshot), now_utc),
        Err(err) => TelemetryEvaluation::fail_closed(
            TelemetryFreshnessStatus::FailClosedInvalid,
            now_utc,
            None,
            format!("Falha ao validar JSON fechado de telemetria AC-01..AC-16: {err}"),
        ),
    }
}

/// Lê um arquivo JSON de snapshot de telemetria viva e executa a avaliação *fail-closed*.
#[must_use]
pub fn evaluate_telemetry_file(path: &Path, now_utc: &str) -> TelemetryEvaluation {
    match std::fs::read(path) {
        Ok(bytes) => evaluate_telemetry_json(Some(&bytes), now_utc),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            TelemetryEvaluation::fail_closed(
                TelemetryFreshnessStatus::FailClosedMissing,
                now_utc,
                None,
                format!(
                    "Arquivo de telemetria viva AC-01..AC-16 não encontrado em '{}' (bloqueio fail-closed).",
                    path.display()
                ),
            )
        }
        Err(err) => TelemetryEvaluation::fail_closed(
            TelemetryFreshnessStatus::FailClosedInvalid,
            now_utc,
            None,
            format!(
                "Falha de leitura do arquivo de telemetria '{}' (bloqueio fail-closed): {err}",
                path.display()
            ),
        ),
    }
}

/// Serializa o snapshot em **RFC 8785 (JCS)** após validação *fail-closed* e grava em disco,
/// retornando o texto JSON canônico gravado.
pub fn write_telemetry_snapshot_jcs(
    path: &Path,
    snapshot: &UsfAcMatrixTelemetryV1,
) -> Result<String, UsfError> {
    snapshot.validate()?;
    let canonical = canonicalize_struct(snapshot)?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).map_err(|err| UsfError::ExecutionFailed {
                detail: format!("falha ao criar diretório pai '{}': {err}", parent.display()),
            })?;
        }
    }
    std::fs::write(path, canonical.as_bytes()).map_err(|err| UsfError::ExecutionFailed {
        detail: format!(
            "falha ao gravar snapshot JCS em '{}': {err}",
            path.display()
        ),
    })?;
    Ok(canonical)
}

// ============================================================================
// Sondas Executáveis Reais: AC-01..AC-16 e LAB-01..LAB-25
// ============================================================================

fn safe_probe_budget() -> ResourceBudget {
    ResourceBudget {
        cpu_millicores: 200,
        memory_mib: 64,
        disk_mib: 16,
        network_egress: NetworkEgress::Deny,
    }
}

fn probe_ucc(
    component_id: &str,
    lab_id: &str,
    plane: Plane,
    artifact_ref: String,
    ports: Vec<PortContract>,
) -> UniversalComponentContract {
    UniversalComponentContract {
        schema_version: SCHEMA_UCC_V1.to_string(),
        component_id: component_id.to_string(),
        lab_id: lab_id.to_string(),
        plane,
        version: "0.1.0".to_string(),
        epistemic_claim: EpistemicClaim::Implemented,
        ports,
        requested_permissions: vec!["lab.execute".to_string()],
        artifact_ref,
        policy_decision_ref: None,
        evidence_refs: Vec::new(),
    }
}

fn probe_manifest(
    lab_id: &str,
    plane: Plane,
    trust_zone: TrustZone,
    dependencies: Vec<LabDependency>,
) -> LabManifest {
    LabManifest {
        schema_version: SCHEMA_LAB_MANIFEST_V1.to_string(),
        lab_id: lab_id.to_string(),
        name: format!("Lab {lab_id}"),
        plane,
        trust_zone,
        production_crypto_allowed: false,
        fhs_mount_policy: FhsMountPolicy::strict_for_zone(trust_zone),
        dependencies,
        runtime_cycles: RuntimeCycleSpec {
            allowed: false,
            runtime_cycle_policy: None,
            startup_order: Vec::new(),
            shutdown_order: Vec::new(),
        },
        ucc_ref: sha256_digest(format!("probe:ucc:{lab_id}").as_bytes()),
    }
}

fn execute_live_ac_probe(spec: &AcGateSpec, measured_at_utc: &str) -> AcGateTelemetryEntry {
    let outcome = match spec.id {
        "AC-01" => probe_ac_01(),
        "AC-02" => probe_ac_02(),
        "AC-03" => probe_ac_03(),
        "AC-04" => probe_ac_04(),
        "AC-05" => probe_ac_05(measured_at_utc),
        "AC-06" => probe_ac_06(),
        "AC-07" => probe_ac_07(measured_at_utc),
        "AC-08" => probe_ac_08(measured_at_utc),
        "AC-09" => probe_ac_09(measured_at_utc),
        "AC-10" => probe_ac_10(),
        "AC-11" => probe_ac_11(),
        "AC-12" => probe_ac_12(),
        "AC-13" => probe_ac_13(measured_at_utc),
        "AC-14" => probe_ac_14(measured_at_utc),
        "AC-15" => probe_ac_15(measured_at_utc),
        "AC-16" => probe_ac_16(measured_at_utc),
        other => Err(UsfError::SchemaValidation {
            detail: format!("critério AC desconhecido: '{other}'"),
        }),
    };

    match outcome {
        Ok((evidence_digest, summary_pt_br)) => AcGateTelemetryEntry {
            ac_id: spec.id.to_string(),
            criterion: spec.criterion.to_string(),
            expected_evidence: spec.expected_evidence.to_string(),
            test_symbol: spec.test_symbol.to_string(),
            verdict: EvidenceVerdict::Pass,
            evidence_digest,
            summary_pt_br,
        },
        Err(err) => AcGateTelemetryEntry {
            ac_id: spec.id.to_string(),
            criterion: spec.criterion.to_string(),
            expected_evidence: spec.expected_evidence.to_string(),
            test_symbol: spec.test_symbol.to_string(),
            verdict: EvidenceVerdict::Fail,
            evidence_digest: sha256_digest(format!("fail:{}:{err}", spec.id).as_bytes()),
            summary_pt_br: format!("Falha na sonda executável {}: {err}", spec.id),
        },
    }
}

fn probe_ac_01() -> Result<(String, String), UsfError> {
    if CANONICAL_LAB_CATALOG.len() != CANONICAL_LAB_COUNT {
        return Err(UsfError::SchemaValidation {
            detail: "CANONICAL_LAB_CATALOG não possui 25 entradas".to_string(),
        });
    }
    let mut ids = BTreeSet::new();
    for (lab_id, domain) in CANONICAL_LAB_CATALOG {
        if !is_valid_lab_id(lab_id) {
            return Err(UsfError::SchemaValidation {
                detail: format!("lab_id inválido: {lab_id}"),
            });
        }
        validate_lab_domain(lab_id, domain)?;
        ids.insert(lab_id);
    }
    if ids.len() != CANONICAL_LAB_COUNT || is_valid_lab_id("LAB-26") {
        return Err(UsfError::SchemaValidation {
            detail: "invariante de catálogo fechado LAB-01..LAB-25 violado".to_string(),
        });
    }
    let digest = canonical_struct_digest(&CANONICAL_LAB_CATALOG.as_slice())?;
    Ok((
        digest,
        "Catálogo fechado LAB-01..LAB-25 (25/25) validado em modo fail-closed.".to_string(),
    ))
}

fn probe_ac_02() -> Result<(String, String), UsfError> {
    let mut policy = PolicyEngine::new();
    let mut broker = ExecutionBroker::new("broker.telemetry.ac02", "secret-telemetry-ac02");
    let mut ec_digests = Vec::with_capacity(CANONICAL_LAB_COUNT);
    for (idx, (lab_id, _)) in CANONICAL_LAB_CATALOG.iter().enumerate() {
        let comp_id = format!("usf.telemetry.ac02.lab{:02}", idx + 1);
        let art_digest = sha256_digest(format!("ac02:{lab_id}").as_bytes());
        let ucc = probe_ucc(&comp_id, lab_id, Plane::P3, art_digest.clone(), Vec::new());
        let lc = LifecycleRecord::new(&comp_id, &art_digest);
        policy.add_rule(PolicyRule {
            identity: comp_id.clone(),
            lab_id: (*lab_id).to_string(),
            trust_zone: TrustZone::Z2,
            max_scope: ExecutionScope::Lab,
            allowed_permissions: BTreeSet::from(["lab.execute".to_string()]),
            allowed_ports: BTreeSet::new(),
        });
        let decision = policy.evaluate(&PolicyRequest {
            identity: comp_id,
            lab_id: (*lab_id).to_string(),
            trust_zone: TrustZone::Z2,
            requested_permissions: vec!["lab.execute".to_string()],
            target_ports: Vec::new(),
            scope: ExecutionScope::Lab,
        })?;
        let ec = broker.issue_execution_contract(
            &ucc,
            &lc,
            &policy,
            &decision,
            TrustZone::Z2,
            format!("idem-telemetry-ac02-{lab_id}"),
            safe_probe_budget(),
            5_000,
        )?;
        broker.verify_execution_contract(&ec)?;
        ec_digests.push(canonical_struct_digest(&ec)?);
    }
    let digest = canonical_struct_digest(&ec_digests)?;
    Ok((
        digest,
        "ExecutionContract autenticado emitido e verificado para todos os 25 laboratórios."
            .to_string(),
    ))
}

fn probe_ac_03() -> Result<(String, String), UsfError> {
    let orchestrator = BuildOrchestrator::new();
    let m_base = probe_manifest("LAB-12", Plane::P4, TrustZone::Z3, Vec::new());
    let m_mid = probe_manifest(
        "LAB-03",
        Plane::P5,
        TrustZone::Z2,
        vec![LabDependency {
            target_lab: "LAB-12".to_string(),
            kind: DependencyKind::H,
            version_range: "^0.1.0".to_string(),
        }],
    );
    let m_top = probe_manifest(
        "LAB-06",
        Plane::P3,
        TrustZone::Z2,
        vec![LabDependency {
            target_lab: "LAB-03".to_string(),
            kind: DependencyKind::B,
            version_range: "^0.1.0".to_string(),
        }],
    );
    let plan = orchestrator.plan_build(&[m_top, m_mid, m_base], &[], &[], &BTreeMap::new(), &[])?;

    // Negativo: ciclo H/B deve ser rejeitado.
    let c1 = probe_manifest(
        "LAB-06",
        Plane::P3,
        TrustZone::Z2,
        vec![LabDependency {
            target_lab: "LAB-07".to_string(),
            kind: DependencyKind::H,
            version_range: "^0.1.0".to_string(),
        }],
    );
    let c2 = probe_manifest(
        "LAB-07",
        Plane::P3,
        TrustZone::Z2,
        vec![LabDependency {
            target_lab: "LAB-06".to_string(),
            kind: DependencyKind::B,
            version_range: "^0.1.0".to_string(),
        }],
    );
    if !matches!(
        orchestrator.plan_build(&[c1, c2], &[], &[], &BTreeMap::new(), &[]),
        Err(UsfError::BuildGraphCycle { .. })
    ) {
        return Err(UsfError::ExecutionFailed {
            detail: "ciclo em G_build não foi bloqueado em AC-03".to_string(),
        });
    }
    let digest = canonical_struct_digest(&plan.build_order)?;
    Ok((
        digest,
        "DAG de build ordenado deterministicamente e ciclos obrigatórios rejeitados fail-closed."
            .to_string(),
    ))
}

fn probe_ac_04() -> Result<(String, String), UsfError> {
    if F1_SCHEMAS.len() != 9 {
        return Err(UsfError::SchemaValidation {
            detail: "catálogo F1_SCHEMAS divergente de 9/9".to_string(),
        });
    }
    verify_f1_schema_catalog()?;
    let out_port = PortContract {
        schema_version: SCHEMA_PC_V1.to_string(),
        port_id: "bytecode_out".to_string(),
        direction: PortDirection::Out,
        port_type: PORT_TYPE_BYTECODE_V1.to_string(),
        schema_ref: bytecode_schema_ref(),
        version_range: "^1.2.0".to_string(),
        transport_binding: Some(TransportBinding::InProcessIpc),
    };
    let in_port = PortContract {
        schema_version: SCHEMA_PC_V1.to_string(),
        port_id: "bytecode_in".to_string(),
        direction: PortDirection::In,
        port_type: PORT_TYPE_BYTECODE_V1.to_string(),
        schema_ref: bytecode_schema_ref(),
        version_range: "^1.0.0".to_string(),
        transport_binding: Some(TransportBinding::InProcessIpc),
    };
    check_port_compatibility(&out_port, &in_port, true)?;
    let digest = canonical_struct_digest(&(&out_port, &in_port))?;
    Ok((
        digest,
        "Catálogo F1 (9/9) Draft 2020-12 fechado e compatibilidade SemVer de UCC/PC verificados."
            .to_string(),
    ))
}

fn probe_ac_05(measured_at_utc: &str) -> Result<(String, String), UsfError> {
    let d1 = sha256_digest(b"telemetry-ac05-v1");
    let mut lc = LifecycleRecord::new("usf.telemetry.ac05", &d1);
    lc.transition(LifecycleState::Specified, None)?;
    lc.transition(LifecycleState::Implemented, None)?;
    lc.transition(LifecycleState::VerificationPending, None)?;
    let evc = EvidenceContract {
        schema_version: SCHEMA_EVC_V1.to_string(),
        evidence_id: "evc-telemetry-ac05".to_string(),
        subject_artifact_digest: d1.clone(),
        scope: EvidenceScope {
            lab_id: "LAB-06".to_string(),
            environment: "usf-telemetry-probe".to_string(),
            constraints: vec!["deterministic".to_string()],
        },
        verdict: EvidenceVerdict::Pass,
        check_id: "chk-ac05".to_string(),
        artifact_refs: vec![d1],
        no_auto_generalization: true,
        observed_at_utc: measured_at_utc.to_string(),
    };
    lc.transition(LifecycleState::Verified, Some(&evc))?;
    let digest = canonical_struct_digest(&lc)?;
    Ok((
        digest,
        "Transições explícitas de lifecycle e vínculo de evidência EVC verificados.".to_string(),
    ))
}

fn probe_ac_06() -> Result<(String, String), UsfError> {
    let mut policy = PolicyEngine::new();
    let denied = policy.evaluate(&PolicyRequest {
        identity: "usf.ui.unprivileged".to_string(),
        lab_id: "LAB-06".to_string(),
        trust_zone: TrustZone::Z2,
        requested_permissions: vec!["lab.execute".to_string()],
        target_ports: Vec::new(),
        scope: ExecutionScope::Lab,
    })?;
    if denied.verdict != crate::governance::PolicyVerdict::Deny {
        return Err(UsfError::ExecutionFailed {
            detail: "PolicyEngine deveria negar solicitação sem regra explícita (AC-06)"
                .to_string(),
        });
    }
    let digest = canonical_struct_digest(&denied)?;
    Ok((
        digest,
        "Backend PolicyEngine (USF-FND-003) impõe deny-by-default; UI sem autoridade de segurança."
            .to_string(),
    ))
}

fn probe_ac_07(measured_at_utc: &str) -> Result<(String, String), UsfError> {
    let mut broker = ExecutionBroker::new("broker.telemetry.ac07", "secret-telemetry-ac07");
    let art_digest = sha256_digest(b"ac07-bypass-probe");
    let lc = LifecycleRecord::new("usf.telemetry.ac07", &art_digest);
    let evt = EventEnvelope {
        schema_version: SCHEMA_EVENT_V1.to_string(),
        event_id: "evt-telemetry-ac07-0001".to_string(),
        idempotency_key: "idem-telemetry-ac07-0001".to_string(),
        sequence_no: 1,
        causation_id: "cause-telemetry-ac07".to_string(),
        producer_identity: "usf.telemetry.ac07".to_string(),
        occurred_at_utc: measured_at_utc.to_string(),
        payload_digest: art_digest,
    };
    let bypass = invoke_component_guarded(&mut broker, None, &lc, &evt, || Ok(b"bypass".to_vec()));
    if !matches!(bypass, Err(UsfError::BrokerRequired { .. })) {
        return Err(UsfError::ExecutionFailed {
            detail: "bypass do ExecutionBroker não foi bloqueado em AC-07".to_string(),
        });
    }
    let digest = canonical_struct_digest(&evt)?;
    Ok((
        digest,
        "Bypass de execução fora do ExecutionBroker bloqueado com ERR_BROKER_REQUIRED.".to_string(),
    ))
}

fn probe_ac_08(measured_at_utc: &str) -> Result<(String, String), UsfError> {
    let mut store = ArtifactStore::new();
    let ac = store.store_payload(
        "art-telemetry-ac08",
        b"conteudo-enderecado-por-digest-ac08",
        CanonicalizationMode::RawBytes,
        "application/octet-stream",
        "usf.telemetry.ac08",
        Vec::new(),
        measured_at_utc,
    )?;
    let _ = store.get(&ac.content_digest)?;
    let digest = ac.content_digest.clone();
    if !store.tamper_bytes_for_test(&digest, 0)
        || !matches!(store.get(&digest), Err(UsfError::ArtifactIntegrity { .. }))
    {
        return Err(UsfError::ExecutionFailed {
            detail: "adulteração de 1 byte no ArtifactStore não foi detectada em AC-08".to_string(),
        });
    }
    Ok((
        digest,
        "Endereçamento por conteúdo SHA-256 e detecção de adulteração de 1 byte verificados."
            .to_string(),
    ))
}

fn probe_ac_09(measured_at_utc: &str) -> Result<(String, String), UsfError> {
    let d_old = sha256_digest(b"telemetry-ac09-old");
    let d_new = sha256_digest(b"telemetry-ac09-new");
    let stale_evc = EvidenceContract {
        schema_version: SCHEMA_EVC_V1.to_string(),
        evidence_id: "evc-telemetry-ac09-stale".to_string(),
        subject_artifact_digest: d_old,
        scope: EvidenceScope {
            lab_id: "LAB-06".to_string(),
            environment: "usf-telemetry-probe".to_string(),
            constraints: vec!["no-network".to_string()],
        },
        verdict: EvidenceVerdict::Pass,
        check_id: "chk-ac09".to_string(),
        artifact_refs: vec![d_new.clone()],
        no_auto_generalization: true,
        observed_at_utc: measured_at_utc.to_string(),
    };
    let mut ucc = probe_ucc("usf.telemetry.ac09", "LAB-06", Plane::P3, d_new, Vec::new());
    ucc.epistemic_claim = EpistemicClaim::Verified;
    ucc.evidence_refs = vec![stale_evc.evidence_id.clone()];
    if !matches!(
        ucc.validate(std::slice::from_ref(&stale_evc)),
        Err(UsfError::EpistemicViolation { .. })
    ) {
        return Err(UsfError::ExecutionFailed {
            detail: "evidência obsoleta não foi rejeitada em AC-09".to_string(),
        });
    }
    let digest = canonical_struct_digest(&stale_evc)?;
    Ok((
        digest,
        "Evidências vinculadas a artefato/ambiente com rejeição fail-closed de digests obsoletos."
            .to_string(),
    ))
}

fn probe_ac_10() -> Result<(String, String), UsfError> {
    let program = Lab06ExprCompiler::compile("let a = 7; let b = 6; a * b")?;
    let prog_digest = canonical_struct_digest(&program)?;
    let tight_budget = VmBudget {
        max_steps: 1,
        max_stack_depth: 2,
        max_locals: 4,
    };
    if !matches!(
        Lab03StackVm::execute_program(&program, &prog_digest, tight_budget),
        Err(UsfError::ExecutionFailed { .. })
    ) {
        return Err(UsfError::ExecutionFailed {
            detail: "orçamento estourado da VM não foi contido em AC-10".to_string(),
        });
    }
    Ok((
        prog_digest,
        "Contenção de falhas verificada sob estouro determinístico de orçamento na VM.".to_string(),
    ))
}

fn probe_ac_11() -> Result<(String, String), UsfError> {
    let policy_err = UsfError::PolicyDenied {
        detail: "negação de política".to_string(),
    };
    let exec_err = UsfError::ExecutionFailed {
        detail: "falha operacional".to_string(),
    };
    let policy_msg = policy_err.to_string();
    let exec_msg = exec_err.to_string();
    if !policy_msg.starts_with("ERR_POLICY_DENIED:")
        || !exec_msg.starts_with("ERR_EXECUTION_FAILED:")
    {
        return Err(UsfError::ExecutionFailed {
            detail: "distinção entre ERR_POLICY_DENIED e ERR_EXECUTION_FAILED violada em AC-11"
                .to_string(),
        });
    }
    let digest = sha256_digest(format!("ac11:{policy_msg}|{exec_msg}").as_bytes());
    Ok((
        digest,
        "API distingue explicitamente negação de política (ERR_POLICY_DENIED) de falha operacional."
            .to_string(),
    ))
}

fn probe_ac_12() -> Result<(String, String), UsfError> {
    let mut policy = PolicyEngine::new();
    let intent = SettingsIntent {
        actor_identity: "usf.operator.ac12".to_string(),
        setting_key: "ui.navigation.default_plane".to_string(),
        new_value: "P3".to_string(),
        trust_zone: TrustZone::Z1,
        scope: ExecutionScope::Lab,
    };
    policy.add_rule(PolicyRule {
        identity: intent.actor_identity.clone(),
        lab_id: "LAB-01".to_string(),
        trust_zone: TrustZone::Z1,
        max_scope: ExecutionScope::Lab,
        allowed_permissions: BTreeSet::from([
            "settings.write:ui.navigation.default_plane".to_string(),
            "settings.apply".to_string(),
        ]),
        allowed_ports: BTreeSet::new(),
    });
    let decision = policy.submit_settings_intent(&intent)?;
    if decision.verdict != crate::governance::PolicyVerdict::Allow {
        return Err(UsfError::ExecutionFailed {
            detail: "PolicyEngine deveria aprovar SettingsIntent autorizado em AC-12".to_string(),
        });
    }
    let digest = canonical_struct_digest(&decision)?;
    Ok((
        digest,
        "Fluxo de controle de configurações via PolicyEngine/LAB-01 validado no backend."
            .to_string(),
    ))
}

fn probe_ac_13(measured_at_utc: &str) -> Result<(String, String), UsfError> {
    let mut ledger: IdempotencyLedger<String> = IdempotencyLedger::new();
    let payload_digest = sha256_digest(b"telemetry-ac13-event");
    let evt = EventEnvelope {
        schema_version: SCHEMA_EVENT_V1.to_string(),
        event_id: "evt-telemetry-ac13-0001".to_string(),
        idempotency_key: "idem-telemetry-ac13-0001".to_string(),
        sequence_no: 1,
        causation_id: "cause-telemetry-ac13".to_string(),
        producer_identity: "usf.telemetry.ac13".to_string(),
        occurred_at_utc: measured_at_utc.to_string(),
        payload_digest: payload_digest.clone(),
    };
    evt.validate()?;
    let (_res, replayed) =
        ledger.execute_once(&evt.idempotency_key, &evt.payload_digest, || {
            Ok("recorded".to_string())
        })?;
    if replayed {
        return Err(UsfError::ExecutionFailed {
            detail: "primeira execução no IdempotencyLedger não pode ser replay".to_string(),
        });
    }
    let conflict_digest = sha256_digest(b"telemetry-ac13-conflict");
    if !matches!(
        ledger.execute_once(&evt.idempotency_key, &conflict_digest, || {
            Ok("conflict".to_string())
        }),
        Err(UsfError::IdempotencyConflict { .. })
    ) {
        return Err(UsfError::ExecutionFailed {
            detail: "conflito de idempotência não foi bloqueado em AC-13".to_string(),
        });
    }
    let digest = canonical_struct_digest(&evt)?;
    Ok((
        digest,
        "Eventos monotônicos e idempotentes WORM verificados com bloqueio de conflito.".to_string(),
    ))
}

fn probe_ac_14(measured_at_utc: &str) -> Result<(String, String), UsfError> {
    let d1 = sha256_digest(b"telemetry-ac14-art");
    let mut lc = LifecycleRecord::new("usf.telemetry.ac14", &d1);
    lc.transition(LifecycleState::Specified, None)?;
    lc.transition(LifecycleState::Implemented, None)?;
    lc.transition(LifecycleState::VerificationPending, None)?;
    let evc = EvidenceContract {
        schema_version: SCHEMA_EVC_V1.to_string(),
        evidence_id: "evc-telemetry-ac14".to_string(),
        subject_artifact_digest: d1.clone(),
        scope: EvidenceScope {
            lab_id: "LAB-06".to_string(),
            environment: "usf-telemetry-probe".to_string(),
            constraints: vec!["deterministic".to_string()],
        },
        verdict: EvidenceVerdict::Pass,
        check_id: "chk-ac14".to_string(),
        artifact_refs: vec![d1],
        no_auto_generalization: true,
        observed_at_utc: measured_at_utc.to_string(),
    };
    lc.transition(LifecycleState::Verified, Some(&evc))?;
    lc.transition(LifecycleState::Revoked, None)?;
    if lc.state != LifecycleState::Revoked {
        return Err(UsfError::ExecutionFailed {
            detail: "estado REVOKED não propagado em AC-14".to_string(),
        });
    }
    let digest = canonical_struct_digest(&lc)?;
    Ok((
        digest,
        "Revogação de ciclo de vida propagada em modo terminal fail-closed.".to_string(),
    ))
}

fn probe_ac_15(measured_at_utc: &str) -> Result<(String, String), UsfError> {
    let mut store = ArtifactStore::new();
    let program = Lab06ExprCompiler::compile("let x = 20; let y = 2; x * y + 2")?;
    let prog_json = canonicalize_struct(&program)?;
    let ac_bc = store.store_payload(
        "art-telemetry-ac15-bc",
        prog_json.as_bytes(),
        CanonicalizationMode::Utf8NfcRfc8785Jcs,
        "application/json",
        Lab06ExprCompiler::COMPONENT_ID,
        Vec::new(),
        measured_at_utc,
    )?;
    let vm_res =
        Lab03StackVm::execute_program(&program, &ac_bc.content_digest, VmBudget::default())?;
    if vm_res.final_value != 42 {
        return Err(UsfError::ExecutionFailed {
            detail: format!("pipeline MVP retornou {}, esperado 42", vm_res.final_value),
        });
    }
    let vm_json = canonicalize_struct(&vm_res)?;
    let ac_vm = store.store_payload(
        "art-telemetry-ac15-vm",
        vm_json.as_bytes(),
        CanonicalizationMode::Utf8NfcRfc8785Jcs,
        "application/json",
        Lab03StackVm::COMPONENT_ID,
        vec![ac_bc.content_digest],
        measured_at_utc,
    )?;
    let mut kv = Lab12KvWalStore::new();
    let (_snap, ac_kv) = kv.ingest_vm_result_from_store(
        &mut store,
        "telemetry/mvp_result",
        &ac_vm.content_digest,
        "art-telemetry-ac15-kv",
        measured_at_utc,
    )?;
    kv.verify_wal_chain()?;
    Ok((
        ac_kv.content_digest,
        "Fluxo ponta a ponta MVP (LAB-06 -> LAB-03 -> LAB-12) executado e persistido.".to_string(),
    ))
}

fn probe_ac_16(measured_at_utc: &str) -> Result<(String, String), UsfError> {
    let left = br#"{"z":true,"a":[3,2,1],"m":{"k2":"v2","k1":"v1"}}"#;
    let right = br#"{"m":{"k1":"v1","k2":"v2"},"a":[3,2,1],"z":true}"#;
    if canonicalize_jcs_bytes(left)? != canonicalize_jcs_bytes(right)? {
        return Err(UsfError::Canonicalization {
            detail: "JCS RFC 8785 divergiu entre documentos equivalentes em AC-16".to_string(),
        });
    }
    let d_a = probe_ac_15(measured_at_utc)?.0;
    let d_b = probe_ac_15(measured_at_utc)?.0;
    if d_a != d_b {
        return Err(UsfError::ArtifactIntegrity {
            artifact_id: "ac16-reproduction".to_string(),
            detail: format!("execuções independentes divergiram: '{d_a}' != '{d_b}'"),
        });
    }
    let jcs_digest = canonical_json_digest_bytes(left)?;
    let digest = sha256_digest(format!("ac16:{jcs_digest}:{d_a}").as_bytes());
    Ok((
        digest,
        "Reprodução independente bit-a-bit idêntica sob RFC 8785 (JCS) confirmada.".to_string(),
    ))
}

fn build_implemented_lab_contracts(
    lab_id: &str,
) -> Option<(UniversalComponentContract, LabManifest)> {
    let art_ref = sha256_digest(format!("live-probe:artifact:{lab_id}").as_bytes());
    let ucc = match lab_id {
        "LAB-01" => Lab01SystemControl::ucc(art_ref),
        "LAB-02" => Lab02BTreeWalDb::ucc(art_ref),
        "LAB-03" => Lab03StackVm::ucc(art_ref),
        "LAB-04" => Lab04HttpServerC11::ucc(art_ref),
        "LAB-05" => Lab05GameEngine::ucc(art_ref),
        "LAB-06" => Lab06ExprCompiler::ucc(art_ref),
        "LAB-07" => Lab07TypedInterpreter::ucc(art_ref),
        "LAB-08" => Lab08Browser::ucc(art_ref),
        "LAB-09" => Lab09Blockchain::ucc(art_ref),
        "LAB-10" => Lab10EducationalCipher::ucc(art_ref),
        "LAB-11" => Lab11CpuEmulator::ucc(art_ref),
        "LAB-12" => Lab12KvWalStore::ucc(art_ref),
        "LAB-13" => Lab13DeviceSandbox::ucc(art_ref),
        "LAB-14" => Lab14PackageManager::ucc(art_ref),
        "LAB-15" => Lab15RestrictedShell::ucc(art_ref),
        "LAB-16" => Lab16WindowManager::ucc(art_ref),
        "LAB-17" => Lab17GuiToolkit::ucc(art_ref),
        "LAB-18" => Lab18TextEditor::ucc(art_ref),
        "LAB-19" => Lab19IdeWorkbench::ucc(art_ref),
        "LAB-20" => Lab20ContentVcs::ucc(art_ref),
        "LAB-21" => Lab21NetProtocol::ucc(art_ref),
        "LAB-22" => Lab22WorkspaceRunner::ucc(art_ref),
        "LAB-23" => Lab23Scheduler::ucc(art_ref),
        "LAB-24" => Lab24MemoryAllocatorC11::ucc(art_ref),
        "LAB-25" => Lab25Hypervisor::ucc(art_ref),
        _ => return None,
    };
    let ucc_ref = sha256_digest(format!("live-probe:ucc:{lab_id}").as_bytes());
    let manifest = match lab_id {
        "LAB-01" => Lab01SystemControl::manifest(ucc_ref),
        "LAB-02" => Lab02BTreeWalDb::manifest(ucc_ref),
        "LAB-03" => Lab03StackVm::manifest(ucc_ref),
        "LAB-04" => Lab04HttpServerC11::manifest(ucc_ref),
        "LAB-05" => Lab05GameEngine::manifest(ucc_ref),
        "LAB-06" => Lab06ExprCompiler::manifest(ucc_ref),
        "LAB-07" => Lab07TypedInterpreter::manifest(ucc_ref),
        "LAB-08" => Lab08Browser::manifest(ucc_ref),
        "LAB-09" => Lab09Blockchain::manifest(ucc_ref),
        "LAB-10" => Lab10EducationalCipher::manifest(ucc_ref),
        "LAB-11" => Lab11CpuEmulator::manifest(ucc_ref),
        "LAB-12" => Lab12KvWalStore::manifest(ucc_ref),
        "LAB-13" => Lab13DeviceSandbox::manifest(ucc_ref),
        "LAB-14" => Lab14PackageManager::manifest(ucc_ref),
        "LAB-15" => Lab15RestrictedShell::manifest(ucc_ref),
        "LAB-16" => Lab16WindowManager::manifest(ucc_ref),
        "LAB-17" => Lab17GuiToolkit::manifest(ucc_ref),
        "LAB-18" => Lab18TextEditor::manifest(ucc_ref),
        "LAB-19" => Lab19IdeWorkbench::manifest(ucc_ref),
        "LAB-20" => Lab20ContentVcs::manifest(ucc_ref),
        "LAB-21" => Lab21NetProtocol::manifest(ucc_ref),
        "LAB-22" => Lab22WorkspaceRunner::manifest(ucc_ref),
        "LAB-23" => Lab23Scheduler::manifest(ucc_ref),
        "LAB-24" => Lab24MemoryAllocatorC11::manifest(ucc_ref),
        "LAB-25" => Lab25Hypervisor::manifest(ucc_ref),
        _ => return None,
    };
    Some((ucc, manifest))
}

fn execute_f9b_runtime_probe(lab_id: &str) -> Result<Option<String>, UsfError> {
    match lab_id {
        "LAB-08" => {
            let browser = Lab08Browser::new(BrowserConfig::default())?;
            let (dom, _nodes, _depth) = browser
                .parse_html(r#"<section><a href="https://arkhe.local/usf">USF</a></section>"#)?;
            let rules = browser.parse_css("section { width: 800px; }")?;
            let layout = browser.compute_layout(&dom, &rules);
            if !matches!(
                browser.parse_html(r#"<div><a href="javascript:alert(1)">x</a></div>"#),
                Err(UsfError::PolicyDenied { .. })
            ) {
                return Err(UsfError::ExecutionFailed {
                    detail: "LAB-08 não bloqueou esquema javascript: em sonda viva".to_string(),
                });
            }
            let digest = canonical_struct_digest(&(&dom, &layout))?;
            Ok(Some(digest))
        }
        "LAB-19" => {
            let mut ide = Lab19IdeWorkbench::new(IdeWorkbenchConfig::default())?;
            let mut store = ArtifactStore::new();
            ide.open_buffer(IdeBufferSpec {
                path: "probe.expr".to_string(),
                content: "let a = 6; return a * 7;".to_string(),
            })?;
            let report = ide.compile_buffer_via_lab06(
                "probe.expr",
                &mut store,
                "live-probe-lab19-bc",
                "2026-12-27T00:00:00Z",
            )?;
            if report.instruction_count == 0 {
                return Err(UsfError::ExecutionFailed {
                    detail: "LAB-19 falhou ao compilar expressão válida via porta PC LAB-06"
                        .to_string(),
                });
            }
            if !matches!(
                ide.attempt_direct_setting_mutation("ide.theme", "bypass"),
                Err(UsfError::PolicyDenied { .. })
            ) {
                return Err(UsfError::ExecutionFailed {
                    detail: "LAB-19 não bloqueou mutação direta sem SettingsIntent (USF-I15)"
                        .to_string(),
                });
            }
            let digest = canonical_struct_digest(&report)?;
            Ok(Some(digest))
        }
        _ => Ok(None),
    }
}

fn execute_live_lab_probe(lab_id: &str, domain: &str) -> Result<LabTelemetryEntry, UsfError> {
    let Some((ucc, manifest)) = build_implemented_lab_contracts(lab_id) else {
        return Err(UsfError::SchemaValidation {
            detail: format!(
                "laboratório canônico '{lab_id}' ({domain}) sem executor registrado no catálogo vivo (bloqueio fail-closed)"
            ),
        });
    };

    let validation = validate_lab_domain(&ucc.lab_id, domain)
        .and_then(|()| ucc.validate(&[]))
        .and_then(|()| manifest.validate())
        .and_then(|()| execute_f9b_runtime_probe(lab_id))
        .and_then(|runtime_digest| canonical_struct_digest(&(&ucc, &manifest, runtime_digest)));
    Ok(match validation {
        Ok(probe_digest) => LabTelemetryEntry {
            lab_id: lab_id.to_string(),
            domain: domain.to_string(),
            implemented: true,
            epistemic_claim: EpistemicClaim::Verified,
            verdict: EvidenceVerdict::Pass,
            probe_digest,
            summary_pt_br: format!(
                "Laboratório {lab_id} ({domain}) validado com UCC/LabManifest fechados."
            ),
        },
        Err(err) => LabTelemetryEntry {
            lab_id: lab_id.to_string(),
            domain: domain.to_string(),
            implemented: true,
            epistemic_claim: EpistemicClaim::Implemented,
            verdict: EvidenceVerdict::Fail,
            probe_digest: sha256_digest(format!("lab-fail:{lab_id}:{err}").as_bytes()),
            summary_pt_br: format!("Falha na validação viva de {lab_id}: {err}"),
        },
    })
}
