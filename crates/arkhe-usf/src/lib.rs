//! Universal Systems Foundry (USF) — Runtime OS (`F1–F9`, `25/25` laboratórios).
//!
//! As primitivas puras/WASM (`USF-CANON-1`, `PrincipalId`, estados de observação e
//! mutação) têm Fonte Única da Verdade (SSOT) em `rafael-arkhe/arkhe-chain/kernel/usf-contracts`
//! (`usf_contracts`) e são reexportadas diretamente por este crate.
//!
//! Este crate mantém exclusivamente o runtime OS: `ArtifactStore`, `BuildOrchestrator`,
//! `PolicyEngine`, `ExecutionBroker`, `FhsMountPolicy`, `sec_hardening`, `fs_hierarchy`
//! e todos os 25 laboratórios executáveis (`LAB-01..25`, incluindo `F7`: `LAB-02`,
//! `LAB-04`, `LAB-21`, `LAB-24`; `F8`: `LAB-09`, `LAB-10`, `LAB-11`, `LAB-23`, `LAB-25`;
//! e `F9`: `LAB-05`, `LAB-08`, `LAB-16`, `LAB-17`, `LAB-19`).

pub mod ac_matrix_telemetry;
pub mod c11_registry;
pub mod canonical;
pub mod contracts;
pub mod execution_broker;
mod fhs_policy;
pub mod fs_hierarchy;
pub mod governance;
pub mod lab06_compiler;
pub mod lab08_browser;
pub mod lab19_ide;
pub mod labs;
pub mod labs_f7;
pub mod labs_f8;
mod labs_f8_crypto;
mod labs_f8_runtime;
pub mod labs_f9;
pub mod labs_p3;
pub mod orchestrator;
pub mod schemas;
mod security_baseline_eval;
pub mod security_contracts;
pub mod store;

pub use crate::ac_matrix_telemetry::{
    emit_ac_matrix_telemetry_from_observations, emit_live_ac_matrix_telemetry,
    evaluate_telemetry_file, evaluate_telemetry_json, evaluate_telemetry_snapshot,
    write_telemetry_snapshot_jcs, AcGateSpec, AcGateTelemetryEntry, LabTelemetryEntry,
    NormativeGatesSnapshot, TelemetryEvaluation, TelemetryFreshnessStatus, UsfAcMatrixTelemetryV1,
    CANONICAL_AC_MATRIX, DEFAULT_TELEMETRY_MAX_AGE_SECONDS, ORIGINAL_RC4_SOURCE_127ED848_STATUS,
    SCHEMA_USF_AC_MATRIX_TELEMETRY_V1, USF_AUTHORITY_NOTICE, USF_FREEZE_GATE_STATUS,
    USF_POLICY_AUTHORITY_REF,
};
pub use crate::c11_registry::{
    find_c11_artifact_spec, verify_all_c11_bindings, verify_c11_binding_from_registry,
    C11ArtifactSpec, C11_ARTIFACT_REGISTRY,
};
pub use crate::contracts::{
    canonical_lab_family, evaluate_fhs_access_fail_closed, usf_p7_status_summary,
    usf_p7_status_summary_at, validate_evidence_verdict_fail_closed, UsfEvidenceValidationReport,
    UsfFhsEvaluationReport, UsfLabCatalogEntry, UsfP7StatusSummary, SCHEMA_USF_P7_STATUS_V1,
    USF_FREEZE_GATE_CODE, USF_FREEZE_GATE_LABEL, USF_POLICY_AUTHORITY_ID,
};
pub use crate::labs_f7::{
    default_repo_root, verify_c11_binding, verify_hog_cli_c11_binding,
    verify_hog_perceptron_c11_binding, C11ArtifactBinding, C11SanitizerEvidence,
};
pub use usf_contracts::{
    canon as usf_canon, ComponentLifecycleState, ExecutionLifecycleState,
    ExecutionObservationState, MutationOperationState, PrincipalId, PrincipalRole, PrincipalType,
    UsfContractError, CANONICAL_LAB_IDS,
};
