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
pub mod actuator_hil_guard;
pub mod aos_json_c14n_1;
pub mod c11_registry;
pub mod canonical;
pub mod contracts;
pub mod econ_isolation;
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
pub use crate::actuator_hil_guard::{
    compute_actuator_command_digest, serve_ipc_stream_once, ActuatorCallToken,
    ActuatorCallTokenIssuer, ActuatorCommand, ActuatorCommandKind, ActuatorHilGuardError,
    ActuatorHilIpcReceiver, ActuatorHilIpcRequest, ActuatorHilIpcResponse, ActuatorHilReceipt,
    CheckAddressBinding, PhysicalActuatorBus, StrictActuatorHilGuard, ACTUATOR_CALL_TOKEN_DOMAIN,
    ACTUATOR_COMMAND_DIGEST_DOMAIN, ACTUATOR_HARDWARE_LOOP_ID, ACTUATOR_HIL_ADVERSARIAL_ID,
    ACTUATOR_HIL_CONTRACT_SCHEMA_V1, ACTUATOR_HIL_REMEDIATION_ID, ACTUATOR_IPC_MAX_FRAME_BYTES,
    BYPASS_ATTEMPT_DENIED, TARGET_AUTH_REJECTED,
};
pub use crate::c11_registry::{
    find_c11_artifact_spec, verify_all_c11_bindings, verify_c11_binding_from_registry,
    C11ArtifactSpec, C11_ARTIFACT_REGISTRY,
};
pub use crate::canonical::{
    compute_aos_effect_record_hash, sign_aos_cose_sign1, sign_aos_cose_sign1_pqc,
    validate_aos_cbor_against_cddl_rule, validate_aos_cddl_contract,
    validate_aos_reference_digests_manifest, verify_aos_cddl_sha256,
    verify_aos_effect_hash_chain_link, AosCborValue, AosCddlRuleKind, AosConformanceError,
    AosCoseProtectedHeader, AosCoseSign1Envelope, AosCoseSign1Verifier,
    AosFixtureVerificationReport, AosIndependentConformanceVerifier, AosPqcCoseSign1Envelope,
    DeterministicCbor, RustAosConformanceVerifier, AOS_CBOR_PROFILE, AOS_CDDL_REFERENCE_PATH,
    AOS_CDDL_REFERENCE_SHA256, AOS_CONFORMANCE_PACKAGE_VERSION, AOS_COSE_ALG_EDDSA,
    AOS_COSE_CONTENT_TYPE, AOS_COSE_EXTERNAL_AAD, AOS_COSE_EXTERNAL_AAD_HEX,
    AOS_COSE_LEGACY_DRAFT_AAD, AOS_COSE_PQC_FIPS204_CONTEXT, AOS_DEFAULT_MAX_CBOR_BYTES,
    AOS_EFFECT_HASH_DOMAIN, AOS_EFFECT_HASH_PROFILE, AOS_EFFECT_RECORD_KEY_IDEMPOTENCY_SCOPE,
    AOS_EFFECT_RECORD_KEY_RECORD_DIGEST, AOS_EPISTEMIC_CDDL, AOS_EPISTEMIC_FREEZE,
    AOS_EPISTEMIC_IMPLEMENTATION, AOS_EPISTEMIC_STATUS, AOS_MAX_CBOR_DEPTH,
    AOS_REF_AUTH_CAPABILITY_PAYLOAD_BYTES, AOS_REF_AUTH_CAPABILITY_PAYLOAD_SHA256,
    AOS_REF_AUTH_COSE_SIGN1_BYTES, AOS_REF_AUTH_COSE_SIGN1_SHA256,
    AOS_REF_AUTH_PROTECTED_HEADER_BYTES, AOS_REF_AUTH_PROTECTED_HEADER_SHA256,
    AOS_REF_AUTH_SIGNATURE_HEX, AOS_REF_AUTH_SIG_STRUCTURE_BYTES,
    AOS_REF_AUTH_SIG_STRUCTURE_SHA256, AOS_REF_EFFECT_RECORD_001_SHA256,
    AOS_REF_EFFECT_RECORD_002_SHA256,
};
pub use crate::contracts::{
    canonical_lab_family, compute_aos_intent_k_idem, evaluate_fhs_access_fail_closed,
    evaluate_hardware_promotion_fail_closed, usf_p7_status_summary, usf_p7_status_summary_at,
    validate_evidence_verdict_fail_closed, verify_adv_sa_manifest_at, AdvSaAggregationReport,
    AdvSaCoverageStatus, AdvSaManifest, AdvSaManifestVerifier, AdvSaScenarioEntry, AdvSaTestRef,
    AgiProtocolDispatchEnvelope, AgiProtocolVerifier, AosCausalityRecord, AosIdentityBindingRecord,
    AosIntentRecord, AosRiskTier, AuthTokenReference, CausalFrontierRef, CausalOrderBasis,
    EffectLedgerRef, EvidenceOrigin, FreezeGate, FreezeGateStatus, GenerationFencingGuard,
    HardwarePromotionArtifact, HardwarePromotionDecision, HardwarePromotionGate,
    HybridLogicalClock, IdempotencyKeyDerivation, IdentityBindingScope, IdentityBindingScopeKind,
    IdentityLifecycleState, ImmutableCoreContractRefs, OutboxStatus, PromotionGateVerdict,
    ProtocolIdentityClaim, ProtocolIdentityType, StrictAdvSaManifestVerifier, TauEpistemicState,
    TraceCorrelation, TransactionalOutboxRecord, UsfEvidenceValidationReport,
    UsfFhsEvaluationReport, UsfHardwarePromotionGate, UsfLabCatalogEntry, UsfP7StatusSummary,
    VerifiedAgiProtocolEnvelope, ADV_SA_14_CONTROL_ID, ADV_SA_CANONICAL_IDS,
    ADV_SA_LOCAL_OWNER_REPO, ADV_SA_MANIFEST_RELATIVE_PATH, AOS_CAUSALITY_CONTRACT_ID,
    AOS_CAUSALITY_SCHEMA_VERSION, AOS_CORE_AUTH_CONTRACT_ID, AOS_CORE_EFFECT_CONTRACT_ID,
    AOS_CORE_RECOVERY_CONTRACT_ID, AOS_IDENTITY_BINDING_CONTRACT_ID,
    AOS_IDENTITY_BINDING_SCHEMA_VERSION, AOS_INTENT_CONTRACT_ID,
    AOS_INTENT_K_IDEM_DOMAIN_SEPARATOR, AOS_INTENT_SCHEMA_VERSION, EVIDENCE_ORIGIN_LOCAL_AER_IDEAL,
    FC_10_INVARIANT_ID, FREEZE_GATE_ACTIVE_CODE, SCHEMA_ADV_SA_MANIFEST_V0_1,
    SCHEMA_USF_P7_STATUS_V1, USF_FREEZE_GATE_CODE, USF_FREEZE_GATE_LABEL, USF_POLICY_AUTHORITY_ID,
    VIOLATION_FC10_INVALID_METADATA, VIOLATION_FC10_LOCAL_AER_IDEAL,
    VIOLATION_FC10_NON_PHYSICAL_ORIGIN, VIOLATION_FC10_TAU_INCONCLUSIVE,
    VIOLATION_FC10_VERDICT_NOT_PASS,
};
pub use crate::econ_isolation::{
    enforce_economic_isolation_fail_closed, evaluate_economic_isolation_fail_closed,
    EconIsolationError, EconomicIsolationGate, EconomicIsolationReceipt, EconomicIsolationReport,
    EconomicPayload, EconomicPayloadDomain, GovernanceTargetSurface, StrictEconomicIsolationGate,
    ECON_BILLING_LOOP_ID, ECON_ISOLATION_ADVERSARIAL_ID, ECON_ISOLATION_CONTRACT_ID,
    ECON_ISOLATION_INVARIANT_ID, ECON_ISOLATION_VIOLATION, ECON_VOTE_WEIGHT_INVARIANT,
    RESOURCE_PROVISIONING_ONLY, SCHEMA_ECON_ISOLATION_VERDICT_V1,
};
pub use crate::execution_broker::{
    BitstringRevocationCheckResult, BitstringStatusBinding, BitstringStatusPurpose,
    W3cBitstringRevocationVerifier, W3cBitstringStatusList, ADV_SA_04_CONTROL_ID,
    AOS_REVOCATION_CODE_REVOKED_AT_USE, W3C_BITSTRING_MIN_BYTES, W3C_BITSTRING_STATUS_LIST_PROFILE,
};
pub use crate::labs_f7::{
    default_repo_root, verify_c11_binding, verify_hog_cli_c11_binding,
    verify_hog_perceptron_c11_binding, C11ArtifactBinding, C11SanitizerEvidence,
};
pub use arkhe_os_wormgraph::{
    P2FailClosedErrorCode, P2FailClosedErrorEnvelope, P2_CODE_BYPASS_ATTEMPT_DENIED,
    P2_CODE_ECON_ISOLATION_VIOLATION, P2_CODE_LEDGER_PERSISTENCE_FAILURE, P2_CODE_REVOKED_AT_USE,
    P2_CODE_TARGET_AUTH_REJECTED,
};
pub use usf_contracts::{
    canon as usf_canon, ComponentLifecycleState, ExecutionLifecycleState,
    ExecutionObservationState, MutationOperationState, PrincipalId, PrincipalRole, PrincipalType,
    UsfContractError, CANONICAL_LAB_IDS,
};
