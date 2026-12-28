//! Universal Systems Foundry (USF) — Runtime OS (`F1–F9a`).
//!
//! As primitivas puras/WASM (`USF-CANON-1`, `PrincipalId`, estados de observação e
//! mutação) têm Fonte Única da Verdade (SSOT) em `rafael-arkhe/arkhe-chain/kernel/usf-contracts`
//! (`usf_contracts`) e são reexportadas diretamente por este crate.
//!
//! Este crate mantém exclusivamente o runtime OS: `ArtifactStore`, `BuildOrchestrator`,
//! `PolicyEngine`, `ExecutionBroker`, `FhsMountPolicy`, `sec_hardening`, `fs_hierarchy`
//! e os laboratórios executáveis (`LAB-01..25`, incluindo os blocos `F7`: `LAB-02`,
//! `LAB-04`, `LAB-21`, `LAB-24`; `F8`: `LAB-09`, `LAB-10`, `LAB-11`, `LAB-23`, `LAB-25`;
//! e `F9a`: `LAB-05`, `LAB-16`, `LAB-17`).

pub mod canonical;
pub mod contracts;
pub mod execution_broker;
pub mod fs_hierarchy;
pub mod governance;
pub mod lab06_compiler;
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

pub use crate::contracts::{
    canonical_lab_family, evaluate_fhs_access_fail_closed, usf_p7_status_summary,
    validate_evidence_verdict_fail_closed, UsfEvidenceValidationReport, UsfFhsEvaluationReport,
    UsfLabCatalogEntry, UsfP7StatusSummary, SCHEMA_USF_P7_STATUS_V1, USF_AUTHORITY_NOTICE,
    USF_FREEZE_GATE_LABEL, USF_FREEZE_GATE_STATUS, USF_POLICY_AUTHORITY_ID,
};
pub use crate::labs_f7::{
    default_repo_root, verify_c11_binding, C11ArtifactBinding, C11SanitizerEvidence,
};
pub use usf_contracts::{
    canon as usf_canon, ComponentLifecycleState, ExecutionLifecycleState,
    ExecutionObservationState, MutationOperationState, PrincipalId, PrincipalRole, PrincipalType,
    UsfContractError, CANONICAL_LAB_IDS,
};
