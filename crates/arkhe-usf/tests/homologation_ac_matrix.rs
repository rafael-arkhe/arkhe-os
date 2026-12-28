//! Matriz executável de homologação arquitetural da Universal Systems Foundry (`AC-01..AC-16`)
//! conforme a Seção 12 de `universal-systems-foundry-architecture-v0.2-draft.md`.
//!
//! Este módulo de testes de integração valida de forma determinística e *fail-closed*:
//! - o catálogo fechado canônico `CANONICAL_LAB_CATALOG` (`LAB-01..LAB-25`, paridade de
//!   cardinalidade com `usf_contracts::CANONICAL_LAB_IDS`);
//! - a cobertura executável positiva e negativa (*fail-closed*) de todos os 16 critérios
//!   de aceitação arquitetural (`AC-01` a `AC-16`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use arkhe_usf::ac_matrix_telemetry::{
    emit_ac_matrix_telemetry_from_observations, emit_live_ac_matrix_telemetry,
    evaluate_telemetry_file, evaluate_telemetry_json, evaluate_telemetry_snapshot,
    write_telemetry_snapshot_jcs, TelemetryFreshnessStatus, CANONICAL_AC_MATRIX,
    DEFAULT_TELEMETRY_MAX_AGE_SECONDS, ORIGINAL_RC4_SOURCE_127ED848_STATUS,
    SCHEMA_USF_AC_MATRIX_TELEMETRY_V1, USF_AUTHORITY_NOTICE, USF_FREEZE_GATE_STATUS,
    USF_POLICY_AUTHORITY_REF,
};
use arkhe_usf::canonical::{
    canonical_json_digest_bytes, canonicalize_jcs_bytes, canonicalize_struct, parse_closed_json,
    sha256_digest,
};
use arkhe_usf::contracts::{
    canonical_lab_domain, check_port_compatibility, is_valid_lab_id, validate_lab_domain,
    ArtifactContract, CanonicalizationMode, DependencyKind, EpistemicClaim, EventEnvelope,
    EvidenceContract, EvidenceScope, EvidenceVerdict, ExecutionContract, ExecutionIsolationProfile,
    ExecutionScope, FhsMountPolicy, FilesystemPolicyDecision, FsAccessMode, FsDecisionVerdict,
    FsOperation, IsolationEnforcementResult, LabDependency, LabManifest, LifecycleRecord,
    LifecycleState, NetworkEgress, Plane, PortContract, PortDirection, ResourceBudget,
    RuntimeCycleSpec, TransportBinding, TrustZone, UniversalComponentContract, UsfError,
    CANONICAL_LAB_CATALOG, SCHEMA_AC_V1, SCHEMA_EC_V1, SCHEMA_EVC_V1, SCHEMA_EVENT_V1,
    SCHEMA_EXECUTION_ISOLATION_PROFILE_V1, SCHEMA_LAB_MANIFEST_V1, SCHEMA_PC_V1, SCHEMA_UCC_V1,
};
use arkhe_usf::fs_hierarchy::{FilesystemPolicyMountManager, FsAccessContext};
use arkhe_usf::governance::{
    invoke_component_guarded, DeterministicClock, ExecutionBroker, PolicyEngine, PolicyRequest,
    PolicyRule, PolicyVerdict, SettingsIntent,
};
use arkhe_usf::labs::{
    bytecode_schema_ref, kv_snapshot_schema_ref, vm_result_schema_ref, Lab01SystemControl,
    Lab03StackVm, Lab06ExprCompiler, Lab12KvWalStore, Lab13DeviceSandbox, Lab22WorkspaceRunner,
    VmBudget, PORT_TYPE_BYTECODE_V1,
};
use arkhe_usf::labs_f7::{
    Lab02BTreeWalDb, Lab04HttpServerC11, Lab21NetProtocol, Lab24MemoryAllocatorC11,
};
use arkhe_usf::labs_f8::{
    Lab09Blockchain, Lab10EducationalCipher, Lab11CpuEmulator, Lab23Scheduler, Lab25Hypervisor,
};
use arkhe_usf::labs_f9::{
    Lab05GameEngine, Lab08Browser, Lab16WindowManager, Lab17GuiToolkit, Lab19IdeWorkbench,
};
use arkhe_usf::labs_p3::{
    Lab07TypedInterpreter, Lab14PackageManager, Lab15RestrictedShell, Lab18TextEditor,
    Lab20ContentVcs,
};
use arkhe_usf::orchestrator::{BuildOrchestrator, PortLink};
use arkhe_usf::schemas::{
    find_f1_schema_by_version, parse_f1_schema, resolve_f1_schema_ref, verify_f1_schema_catalog,
    F1_SCHEMAS, JSON_SCHEMA_DRAFT_2020_12,
};
use arkhe_usf::store::ArtifactStore;
use arkhe_usf::{ExecutionObservationState, CANONICAL_LAB_IDS};
use serde_json::Value;

const NOW_UTC: &str = "2026-12-27T12:00:00Z";
const EXPIRES_UTC: &str = "2026-12-27T13:00:00Z";

// ============================================================================
// Helpers determinísticos compartilhados pela matriz AC-01..AC-16
// ============================================================================

fn safe_budget() -> ResourceBudget {
    ResourceBudget {
        cpu_millicores: 200,
        memory_mib: 64,
        disk_mib: 16,
        network_egress: NetworkEgress::Deny,
    }
}

fn sample_evc(
    evidence_id: &str,
    lab_id: &str,
    environment: &str,
    subject_digest: &str,
    verdict: EvidenceVerdict,
) -> EvidenceContract {
    EvidenceContract {
        schema_version: SCHEMA_EVC_V1.to_string(),
        evidence_id: evidence_id.to_string(),
        subject_artifact_digest: subject_digest.to_string(),
        scope: EvidenceScope {
            lab_id: lab_id.to_string(),
            environment: environment.to_string(),
            constraints: vec![
                "no-network".to_string(),
                "deterministic-sandbox".to_string(),
            ],
        },
        verdict,
        check_id: format!("chk-{evidence_id}"),
        artifact_refs: vec![subject_digest.to_string()],
        no_auto_generalization: true,
        observed_at_utc: NOW_UTC.to_string(),
    }
}

fn sample_event(
    producer: &str,
    idempotency_key: &str,
    payload_digest: &str,
    seq: u64,
) -> EventEnvelope {
    EventEnvelope {
        schema_version: SCHEMA_EVENT_V1.to_string(),
        event_id: format!("evt-{seq:04}"),
        idempotency_key: idempotency_key.to_string(),
        sequence_no: seq,
        causation_id: "cause-homologation-matrix".to_string(),
        producer_identity: producer.to_string(),
        occurred_at_utc: NOW_UTC.to_string(),
        payload_digest: payload_digest.to_string(),
    }
}

fn sample_manifest(
    lab_id: &str,
    plane: Plane,
    trust_zone: TrustZone,
    deps: Vec<LabDependency>,
    runtime_cycles: RuntimeCycleSpec,
) -> LabManifest {
    LabManifest {
        schema_version: SCHEMA_LAB_MANIFEST_V1.to_string(),
        lab_id: lab_id.to_string(),
        name: format!("Lab {lab_id}"),
        plane,
        trust_zone,
        production_crypto_allowed: false,
        fhs_mount_policy: FhsMountPolicy::strict_for_zone(trust_zone),
        dependencies: deps,
        runtime_cycles,
        ucc_ref: sha256_digest(format!("ucc:{lab_id}").as_bytes()),
    }
}

fn sample_ucc(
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

fn build_isolation_profile(
    execution_id: &str,
    profile_id: &str,
    enforcement_result: IsolationEnforcementResult,
) -> ExecutionIsolationProfile {
    let mut profile = ExecutionIsolationProfile {
        schema_version: SCHEMA_EXECUTION_ISOLATION_PROFILE_V1.to_string(),
        execution_id: execution_id.to_string(),
        isolation_profile_id: profile_id.to_string(),
        isolation_profile_digest: String::new(),
        executor_identity: "usf.homologation.sandbox".to_string(),
        kernel_identity: "linux-6.12-hardened-usf".to_string(),
        namespace_configuration_digest: sha256_digest(b"ns-mnt-pid-net-uts-ipc"),
        capabilities_digest: sha256_digest(b"caps-drop-all"),
        seccomp_profile_digest: sha256_digest(b"seccomp-strict-v1"),
        lsm_policy_digest: sha256_digest(b"landlock-apparmor-v1"),
        mount_configuration_digest: sha256_digest(b"mount-ro-strict-v1"),
        device_policy_digest: sha256_digest(b"dev-allowlist-minimal-v1"),
        enforcement_result,
    };
    profile.isolation_profile_digest = profile.compute_digest().expect("digest canônico válido");
    profile
}

#[allow(clippy::too_many_arguments)]
fn issue_fs_decision(
    policy: &mut PolicyEngine,
    principal_id: &str,
    project_id: &str,
    execution_id: &str,
    object_id: &str,
    operation: FsOperation,
    access_mode: FsAccessMode,
    resource_scope: &str,
    profile_id: &str,
    nonce: &str,
) -> FilesystemPolicyDecision {
    policy
        .issue_fs_policy_decision(
            "pol.usf.fs.v02",
            "0.2.0",
            principal_id,
            project_id,
            execution_id,
            object_id,
            operation,
            access_mode,
            resource_scope,
            TrustZone::Z2,
            profile_id,
            FsDecisionVerdict::Allow,
            EXPIRES_UTC,
            nonce,
        )
        .expect("PolicyEngine conectado deve emitir decisão FS válida")
}

fn make_fs_ctx(
    principal_id: &str,
    project_id: &str,
    execution_id: &str,
    object_id: &str,
    operation: FsOperation,
    access_mode: FsAccessMode,
    resource_scope: &str,
) -> FsAccessContext {
    FsAccessContext {
        principal_id: principal_id.to_string(),
        project_id: project_id.to_string(),
        execution_id: execution_id.to_string(),
        object_id: object_id.to_string(),
        operation,
        access_mode,
        resource_scope: resource_scope.to_string(),
        now_utc: NOW_UTC.to_string(),
    }
}

fn allow_lab_rule(
    policy: &mut PolicyEngine,
    identity: &str,
    lab_id: &str,
    zone: TrustZone,
    perms: &[&str],
) {
    policy.add_rule(PolicyRule {
        identity: identity.to_string(),
        lab_id: lab_id.to_string(),
        trust_zone: zone,
        max_scope: ExecutionScope::Lab,
        allowed_permissions: perms.iter().map(|p| (*p).to_string()).collect(),
        allowed_ports: BTreeSet::new(),
    });
}

// ============================================================================
// Contrato da Matriz Fechada AC-01..AC-16
// ============================================================================
#[test]
fn homologation_ac_matrix_contract_is_complete_ordered_and_closed() {
    assert_eq!(CANONICAL_AC_MATRIX.len(), 16);

    let mut seen_ids = BTreeSet::new();
    let mut seen_symbols = BTreeSet::new();

    for (idx, entry) in CANONICAL_AC_MATRIX.iter().enumerate() {
        let expected_id = format!("AC-{:02}", idx + 1);
        assert_eq!(entry.id, expected_id);
        assert!(!entry.criterion.trim().is_empty());
        assert!(!entry.expected_evidence.trim().is_empty());
        assert!(entry
            .test_symbol
            .starts_with(&format!("ac_{:02}_", idx + 1)));
        assert!(
            seen_ids.insert(entry.id),
            "ID de critério duplicado na matriz: {}",
            entry.id
        );
        assert!(
            seen_symbols.insert(entry.test_symbol),
            "símbolo de teste duplicado na matriz: {}",
            entry.test_symbol
        );
    }
}

// ============================================================================
// AC-01: 25 laboratórios possuem identidade canônica (Catálogo validado)
// ============================================================================
#[test]
fn ac_01_twenty_five_labs_have_canonical_identity_and_closed_catalog() {
    assert_eq!(CANONICAL_LAB_CATALOG.len(), 25);
    assert_eq!(CANONICAL_LAB_IDS.len(), 25);

    let mut seen_ids = BTreeSet::new();
    let mut seen_domains = BTreeSet::new();

    for (idx, (lab_id, domain)) in CANONICAL_LAB_CATALOG.iter().enumerate() {
        let expected_id = format!("LAB-{:02}", idx + 1);
        assert_eq!(*lab_id, expected_id);
        assert!(is_valid_lab_id(lab_id));
        assert_eq!(canonical_lab_domain(lab_id), Some(*domain));
        assert!(validate_lab_domain(lab_id, domain).is_ok());
        assert!(seen_ids.insert(*lab_id));
        assert!(seen_domains.insert(*domain));
    }

    assert_eq!(seen_ids.len(), 25);
    assert_eq!(seen_domains.len(), 25);

    let contract_ids: BTreeSet<&str> = CANONICAL_LAB_IDS.iter().copied().collect();
    assert_eq!(contract_ids.len(), 25);

    // Realocação canônica explícita: LAB-05 = Game Engine, LAB-21 = Network Protocol
    assert_eq!(canonical_lab_domain("LAB-05"), Some("Game Engine"));
    assert_eq!(canonical_lab_domain("LAB-21"), Some("Network Protocol"));
    assert_eq!(Lab21NetProtocol::LAB_ID, "LAB-21");
    assert!(validate_lab_domain(Lab21NetProtocol::LAB_ID, "Network Protocol").is_ok());

    // Fail-closed: IDs fora de LAB-01..LAB-25 e domínios trocados devem falhar
    assert!(!is_valid_lab_id("LAB-00"));
    assert!(!is_valid_lab_id("LAB-26"));
    assert!(matches!(
        validate_lab_domain("LAB-05", "Network Protocol"),
        Err(UsfError::SchemaValidation { .. })
    ));
    assert!(matches!(
        validate_lab_domain("LAB-21", "Game Engine"),
        Err(UsfError::SchemaValidation { .. })
    ));
    assert!(matches!(
        validate_lab_domain("LAB-99", "Unknown"),
        Err(UsfError::SchemaValidation { .. })
    ));
}

#[test]
fn ac_01_canonical_component_ids_and_lab_uniqueness_ssot_guard() {
    // Fonte Única da Verdade (SSOT) dos 25 laboratórios canônicos LAB-01..LAB-25:
    // verifica identidade única e padrão canônico de COMPONENT_ID com hífen (kebab-case).
    let canonical_components: [(&str, &str); 25] = [
        (Lab01SystemControl::LAB_ID, Lab01SystemControl::COMPONENT_ID),
        (Lab02BTreeWalDb::LAB_ID, Lab02BTreeWalDb::COMPONENT_ID),
        (Lab03StackVm::LAB_ID, Lab03StackVm::COMPONENT_ID),
        (Lab04HttpServerC11::LAB_ID, Lab04HttpServerC11::COMPONENT_ID),
        (Lab05GameEngine::LAB_ID, Lab05GameEngine::COMPONENT_ID),
        (Lab06ExprCompiler::LAB_ID, Lab06ExprCompiler::COMPONENT_ID),
        (
            Lab07TypedInterpreter::LAB_ID,
            Lab07TypedInterpreter::COMPONENT_ID,
        ),
        (Lab08Browser::LAB_ID, Lab08Browser::COMPONENT_ID),
        (Lab09Blockchain::LAB_ID, Lab09Blockchain::COMPONENT_ID),
        (
            Lab10EducationalCipher::LAB_ID,
            Lab10EducationalCipher::COMPONENT_ID,
        ),
        (Lab11CpuEmulator::LAB_ID, Lab11CpuEmulator::COMPONENT_ID),
        (Lab12KvWalStore::LAB_ID, Lab12KvWalStore::COMPONENT_ID),
        (Lab13DeviceSandbox::LAB_ID, Lab13DeviceSandbox::COMPONENT_ID),
        (
            Lab14PackageManager::LAB_ID,
            Lab14PackageManager::COMPONENT_ID,
        ),
        (
            Lab15RestrictedShell::LAB_ID,
            Lab15RestrictedShell::COMPONENT_ID,
        ),
        (Lab16WindowManager::LAB_ID, Lab16WindowManager::COMPONENT_ID),
        (Lab17GuiToolkit::LAB_ID, Lab17GuiToolkit::COMPONENT_ID),
        (Lab18TextEditor::LAB_ID, Lab18TextEditor::COMPONENT_ID),
        (Lab19IdeWorkbench::LAB_ID, Lab19IdeWorkbench::COMPONENT_ID),
        (Lab20ContentVcs::LAB_ID, Lab20ContentVcs::COMPONENT_ID),
        (Lab21NetProtocol::LAB_ID, Lab21NetProtocol::COMPONENT_ID),
        (
            Lab22WorkspaceRunner::LAB_ID,
            Lab22WorkspaceRunner::COMPONENT_ID,
        ),
        (Lab23Scheduler::LAB_ID, Lab23Scheduler::COMPONENT_ID),
        (
            Lab24MemoryAllocatorC11::LAB_ID,
            Lab24MemoryAllocatorC11::COMPONENT_ID,
        ),
        (Lab25Hypervisor::LAB_ID, Lab25Hypervisor::COMPONENT_ID),
    ];

    // Consolidação F9 (SSOT em labs_f9): padrão hífen alinhado em todos os labs F9
    assert_eq!(Lab05GameEngine::COMPONENT_ID, "usf.lab05.game-engine");
    assert_eq!(Lab08Browser::COMPONENT_ID, "usf.lab08.browser");
    assert_eq!(Lab16WindowManager::COMPONENT_ID, "usf.lab16.window-manager");
    assert_eq!(Lab17GuiToolkit::COMPONENT_ID, "usf.lab17.gui-toolkit");
    assert_eq!(Lab19IdeWorkbench::COMPONENT_ID, "usf.lab19.ide-workbench");

    let mut seen_lab_ids = BTreeSet::new();
    let mut seen_component_ids = BTreeSet::new();

    for (idx, (lab_id, component_id)) in canonical_components.iter().enumerate() {
        let expected_lab_id = format!("LAB-{:02}", idx + 1);
        let expected_prefix = format!("usf.lab{:02}.", idx + 1);
        assert_eq!(*lab_id, expected_lab_id);
        assert!(
            component_id.starts_with(&expected_prefix),
            "COMPONENT_ID '{component_id}' deve iniciar com '{expected_prefix}'"
        );
        assert!(
            !component_id.contains('_'),
            "COMPONENT_ID '{component_id}' deve usar padrão hífen (kebab-case), nunca underscore"
        );
        assert!(
            seen_lab_ids.insert(*lab_id),
            "LAB_ID duplicado detectado: {lab_id}"
        );
        assert!(
            seen_component_ids.insert(*component_id),
            "COMPONENT_ID duplicado detectado: {component_id}"
        );
    }

    let expected_catalog_ids: BTreeSet<&str> =
        CANONICAL_LAB_CATALOG.iter().map(|(id, _)| *id).collect();
    assert_eq!(seen_lab_ids, expected_catalog_ids);
    assert_eq!(seen_lab_ids.len(), CANONICAL_LAB_IDS.len());
    assert_eq!(seen_component_ids.len(), 25);
}

// ============================================================================
// AC-02: Todo laboratório tem perfil de execução (Execution Contract)
// ============================================================================
#[test]
fn ac_02_every_lab_has_authenticated_execution_contract_profile() {
    let mut policy = PolicyEngine::new();
    let mut broker = ExecutionBroker::new("broker.ac02", "secret-ac02");

    // Cada um dos 25 laboratórios canônicos consegue emitir um ExecutionContract autenticado
    for (idx, (lab_id, _domain)) in CANONICAL_LAB_CATALOG.iter().enumerate() {
        let comp_id = format!("usf.ac02.lab{:02}", idx + 1);
        let art_digest = sha256_digest(format!("artifact:{lab_id}").as_bytes());
        let ucc = sample_ucc(&comp_id, lab_id, Plane::P3, art_digest.clone(), Vec::new());
        let lc = LifecycleRecord::new(&comp_id, &art_digest);

        allow_lab_rule(
            &mut policy,
            &comp_id,
            lab_id,
            TrustZone::Z2,
            &["lab.execute"],
        );
        let decision = policy
            .evaluate(&PolicyRequest {
                identity: comp_id.clone(),
                lab_id: (*lab_id).to_string(),
                trust_zone: TrustZone::Z2,
                requested_permissions: vec!["lab.execute".to_string()],
                target_ports: Vec::new(),
                scope: ExecutionScope::Lab,
            })
            .expect("PolicyEngine deve aprovar regra explícita");

        let ec = broker
            .issue_execution_contract(
                &ucc,
                &lc,
                &policy,
                &decision,
                TrustZone::Z2,
                format!("idem-ac02-{lab_id}"),
                safe_budget(),
                5_000,
            )
            .expect("Broker deve emitir EC autenticado para todo laboratório canônico");

        assert_eq!(ec.schema_version, SCHEMA_EC_V1);
        assert!(ec.fail_closed);
        assert!(ec.broker_attestation.is_some());
        broker
            .verify_execution_contract(&ec)
            .expect("EC emitido deve passar verificação");
    }

    // Negativo 1: orçamento acima do teto da zona Z2 rejeitado fail-closed
    let ucc_over = sample_ucc(
        "usf.ac02.overbudget",
        "LAB-06",
        Plane::P3,
        sha256_digest(b"over"),
        Vec::new(),
    );
    let lc_over = LifecycleRecord::new("usf.ac02.overbudget", &ucc_over.artifact_ref);
    allow_lab_rule(
        &mut policy,
        "usf.ac02.overbudget",
        "LAB-06",
        TrustZone::Z2,
        &["lab.execute"],
    );
    let dec_over = policy
        .evaluate(&PolicyRequest {
            identity: "usf.ac02.overbudget".to_string(),
            lab_id: "LAB-06".to_string(),
            trust_zone: TrustZone::Z2,
            requested_permissions: vec!["lab.execute".to_string()],
            target_ports: Vec::new(),
            scope: ExecutionScope::Lab,
        })
        .expect("decisão válida");
    let excessive_budget = ResourceBudget {
        cpu_millicores: 100_000,
        memory_mib: 65_536,
        disk_mib: 65_536,
        network_egress: NetworkEgress::Deny,
    };
    assert!(matches!(
        broker.issue_execution_contract(
            &ucc_over,
            &lc_over,
            &policy,
            &dec_over,
            TrustZone::Z2,
            "idem-ac02-overbudget",
            excessive_budget,
            5_000,
        ),
        Err(UsfError::ResourceBudgetExceeded { .. })
    ));

    // Negativo 2: EC com fail_closed == false rejeitado na validação de schema
    let mut invalid_ec = ExecutionContract {
        schema_version: SCHEMA_EC_V1.to_string(),
        execution_id: "exec-invalid".to_string(),
        broker_id: "broker.ac02".to_string(),
        component_ref: sha256_digest(b"bad"),
        trust_zone: TrustZone::Z2,
        idempotency_key: "idem-bad".to_string(),
        resource_budget: safe_budget(),
        fhs_mount_policy: FhsMountPolicy::strict_for_zone(TrustZone::Z2),
        timeout_ms: 1_000,
        fail_closed: false,
        broker_attestation: None,
    };
    assert!(matches!(
        invalid_ec.validate(),
        Err(UsfError::SchemaValidation { .. })
    ));
    invalid_ec.fail_closed = true;
    invalid_ec.timeout_ms = 0;
    assert!(matches!(
        invalid_ec.validate(),
        Err(UsfError::SchemaValidation { .. })
    ));
}

// ============================================================================
// AC-03: Dependências estão classificadas (Grafo sem ciclos obrigatórios)
// ============================================================================
#[test]
fn ac_03_dependencies_classified_and_build_cycles_rejected_fail_closed() {
    let orchestrator = BuildOrchestrator::new();
    let no_cycles = RuntimeCycleSpec {
        allowed: false,
        runtime_cycle_policy: None,
        startup_order: Vec::new(),
        shutdown_order: Vec::new(),
    };

    // Caso positivo: DAG com dependências classificadas H (Hard) e B (Build)
    let m_base = sample_manifest(
        "LAB-12",
        Plane::P4,
        TrustZone::Z3,
        Vec::new(),
        no_cycles.clone(),
    );
    let m_mid = sample_manifest(
        "LAB-03",
        Plane::P5,
        TrustZone::Z2,
        vec![LabDependency {
            target_lab: "LAB-12".to_string(),
            kind: DependencyKind::H,
            version_range: "^0.1.0".to_string(),
        }],
        no_cycles.clone(),
    );
    let m_top = sample_manifest(
        "LAB-06",
        Plane::P3,
        TrustZone::Z2,
        vec![LabDependency {
            target_lab: "LAB-03".to_string(),
            kind: DependencyKind::B,
            version_range: "^0.1.0".to_string(),
        }],
        no_cycles.clone(),
    );

    let plan = orchestrator
        .plan_build(&[m_top, m_mid, m_base], &[], &[], &BTreeMap::new(), &[])
        .expect("DAG classificado H/B deve produzir plano determinístico");
    assert_eq!(plan.build_order, vec!["LAB-12", "LAB-03", "LAB-06"]);

    // Negativo 1: ciclo em G_build (H/B) rejeitado com ERR_BUILD_GRAPH_CYCLE
    let m_cyc_a = sample_manifest(
        "LAB-06",
        Plane::P3,
        TrustZone::Z2,
        vec![LabDependency {
            target_lab: "LAB-07".to_string(),
            kind: DependencyKind::H,
            version_range: "^0.1.0".to_string(),
        }],
        no_cycles.clone(),
    );
    let m_cyc_b = sample_manifest(
        "LAB-07",
        Plane::P3,
        TrustZone::Z2,
        vec![LabDependency {
            target_lab: "LAB-06".to_string(),
            kind: DependencyKind::B,
            version_range: "^0.1.0".to_string(),
        }],
        no_cycles.clone(),
    );
    assert!(matches!(
        orchestrator.plan_build(&[m_cyc_a, m_cyc_b], &[], &[], &BTreeMap::new(), &[]),
        Err(UsfError::BuildGraphCycle { .. })
    ));

    // Negativo 2: ciclo em G_runtime (S) sem declaração explícita -> ERR_UNDECLARED_RUNTIME_CYCLE
    let m_rt_a = sample_manifest(
        "LAB-16",
        Plane::P7,
        TrustZone::Z2,
        vec![LabDependency {
            target_lab: "LAB-17".to_string(),
            kind: DependencyKind::S,
            version_range: "^0.1.0".to_string(),
        }],
        no_cycles.clone(),
    );
    let m_rt_b = sample_manifest(
        "LAB-17",
        Plane::P7,
        TrustZone::Z2,
        vec![LabDependency {
            target_lab: "LAB-16".to_string(),
            kind: DependencyKind::S,
            version_range: "^0.1.0".to_string(),
        }],
        no_cycles,
    );
    assert!(matches!(
        orchestrator.plan_build(&[m_rt_a, m_rt_b], &[], &[], &BTreeMap::new(), &[]),
        Err(UsfError::UndeclaredRuntimeCycle { .. })
    ));
}

// ============================================================================
// AC-04: UCC e PC possuem versionamento (Testes de schema)
// ============================================================================
#[test]
fn ac_04_ucc_and_pc_enforce_versioned_closed_schemas_and_semver() {
    // Catálogo 9/9 de schemas Draft 2020-12 fechados e resolução offline de $ref UCC -> PC
    assert_eq!(F1_SCHEMAS.len(), 9);
    verify_f1_schema_catalog().expect("catálogo F1 9/9 deve ser estruturalmente válido");

    let ucc_entry = find_f1_schema_by_version(SCHEMA_UCC_V1).expect("schema UCC presente");
    let pc_entry = find_f1_schema_by_version(SCHEMA_PC_V1).expect("schema PC presente");
    let ucc_schema = parse_f1_schema(ucc_entry).expect("JSON válido");
    let pc_schema = parse_f1_schema(pc_entry).expect("JSON válido");

    assert_eq!(
        ucc_schema.get("$schema").and_then(Value::as_str),
        Some(JSON_SCHEMA_DRAFT_2020_12)
    );
    assert_eq!(
        pc_schema.get("$schema").and_then(Value::as_str),
        Some(JSON_SCHEMA_DRAFT_2020_12)
    );
    let ports_ref = ucc_schema
        .pointer("/properties/ports/items/$ref")
        .and_then(Value::as_str)
        .expect("UCC.ports.items deve referenciar PC via $ref");
    let resolved = resolve_f1_schema_ref(ucc_entry.id, ports_ref).expect("$ref offline resolvido");
    assert_eq!(resolved.schema_version, SCHEMA_PC_V1);

    // Negativo 1: campo extra desconhecido em UCC e PC rejeitado fail-closed
    let d = sha256_digest(b"ac04-art");
    let open_ucc = format!(
        r#"{{"schema_version":"{SCHEMA_UCC_V1}","component_id":"usf.lab06.c","lab_id":"LAB-06","plane":"P3","version":"1.0.0","epistemic_claim":"IMPLEMENTED","ports":[],"requested_permissions":[],"artifact_ref":"{d}","campo_extra":true}}"#
    );
    assert!(matches!(
        parse_closed_json::<UniversalComponentContract>(open_ucc.as_bytes()),
        Err(UsfError::SchemaValidation { .. })
    ));

    let open_pc = format!(
        r#"{{"schema_version":"{SCHEMA_PC_V1}","port_id":"p1","direction":"OUT","port_type":"{PORT_TYPE_BYTECODE_V1}","schema_ref":"{d}","version_range":"^1.0.0","extra":1}}"#
    );
    assert!(matches!(
        parse_closed_json::<PortContract>(open_pc.as_bytes()),
        Err(UsfError::SchemaValidation { .. })
    ));

    // Compatibilidade SemVer estrita de portas PC (positiva vs negativa)
    let out_port = PortContract {
        schema_version: SCHEMA_PC_V1.to_string(),
        port_id: "bytecode_out".to_string(),
        direction: PortDirection::Out,
        port_type: PORT_TYPE_BYTECODE_V1.to_string(),
        schema_ref: bytecode_schema_ref(),
        version_range: "^1.2.0".to_string(),
        transport_binding: Some(TransportBinding::InProcessIpc),
    };
    let in_compat = PortContract {
        schema_version: SCHEMA_PC_V1.to_string(),
        port_id: "bytecode_in".to_string(),
        direction: PortDirection::In,
        port_type: PORT_TYPE_BYTECODE_V1.to_string(),
        schema_ref: bytecode_schema_ref(),
        version_range: "^1.0.0".to_string(),
        transport_binding: Some(TransportBinding::InProcessIpc),
    };
    let in_incompat_major = PortContract {
        version_range: "^2.0.0".to_string(),
        ..in_compat.clone()
    };

    check_port_compatibility(&out_port, &in_compat, true)
        .expect("portas com SemVer e schema_ref compatíveis devem conectar");
    assert!(matches!(
        check_port_compatibility(&out_port, &in_incompat_major, true),
        Err(UsfError::PortIncompatible { .. })
    ));
}

// ============================================================================
// AC-05: Estados de lifecycle são explícitos (Testes de transição)
// ============================================================================
#[test]
fn ac_05_lifecycle_states_enforce_explicit_transitions_and_anti_regression() {
    let d1 = sha256_digest(b"ac05-v1");
    let d2 = sha256_digest(b"ac05-v1-modified-1-byte");
    let mut lc = LifecycleRecord::new("usf.lab06.compiler", &d1);
    assert_eq!(lc.state, LifecycleState::Draft);

    // Negativo 1: salto direto DRAFT -> VERIFIED proibido
    assert!(matches!(
        lc.transition(LifecycleState::Verified, None),
        Err(UsfError::LifecycleTransition { .. })
    ));

    // Transições explícitas ordenadas até VERIFICATION_PENDING
    lc.transition(LifecycleState::Specified, None)
        .expect("DRAFT -> SPECIFIED");
    lc.transition(LifecycleState::Implemented, None)
        .expect("SPECIFIED -> IMPLEMENTED");
    lc.transition(LifecycleState::VerificationPending, None)
        .expect("IMPLEMENTED -> VERIFICATION_PENDING");

    // Negativo 2: VERIFICATION_PENDING -> VERIFIED sem EVC proibido
    assert!(matches!(
        lc.transition(LifecycleState::Verified, None),
        Err(UsfError::LifecycleTransition { .. })
    ));

    // Negativo 3: VERIFICATION_PENDING -> VERIFIED com EVC FAIL proibido
    let evc_fail = sample_evc(
        "evc-ac05-fail",
        "LAB-06",
        "ci-sandbox",
        &d1,
        EvidenceVerdict::Fail,
    );
    assert!(matches!(
        lc.transition(LifecycleState::Verified, Some(&evc_fail)),
        Err(UsfError::LifecycleTransition { .. })
    ));

    // Positivo: VERIFICATION_PENDING -> VERIFIED com EVC PASS para o mesmo digest
    let evc_pass = sample_evc(
        "evc-ac05-pass",
        "LAB-06",
        "ci-sandbox",
        &d1,
        EvidenceVerdict::Pass,
    );
    lc.transition(LifecycleState::Verified, Some(&evc_pass))
        .expect("VERIFICATION_PENDING -> VERIFIED com EVC PASS");
    assert_eq!(lc.state, LifecycleState::Verified);

    // Regra anti-regressão de 1 byte: mudança de digest regride automaticamente para IMPLEMENTED
    assert!(lc.observe_artifact_digest(&d2));
    assert_eq!(lc.state, LifecycleState::Implemented);

    // Negativo 4: REVOKED é terminal e irreversível
    lc.transition(LifecycleState::Revoked, None)
        .expect("qualquer estado -> REVOKED");
    assert!(matches!(
        lc.transition(LifecycleState::Implemented, None),
        Err(UsfError::LifecycleTransition { .. })
    ));
}

// ============================================================================
// AC-06: A UI não é autoridade de segurança (Testes de autorização no backend)
// ============================================================================
#[test]
fn ac_06_ui_is_not_security_authority_backend_policy_engine_enforces() {
    let mut policy = PolicyEngine::new();

    // 1. UCC.requested_permissions nunca concede privilégio por si só (USF-I03)
    let decision = policy
        .evaluate(&PolicyRequest {
            identity: "usf.ui.client".to_string(),
            lab_id: "LAB-06".to_string(),
            trust_zone: TrustZone::Z2,
            requested_permissions: vec!["admin.override".to_string()],
            target_ports: Vec::new(),
            scope: ExecutionScope::Lab,
        })
        .expect("avaliação retorna PolicyDecision DENY verificável");
    assert_eq!(decision.verdict, PolicyVerdict::Deny);
    assert!(decision.granted_permissions.is_empty());

    // 2. SettingsIntent (P7) sem PolicyDecision ALLOW do backend é rejeitado (USF-I15 / TH-12)
    let intent = SettingsIntent {
        actor_identity: "usf.ui.operator".to_string(),
        setting_key: "theme.mode".to_string(),
        new_value: "high-contrast".to_string(),
        trust_zone: TrustZone::Z1,
        scope: ExecutionScope::Lab,
    };
    assert!(matches!(
        policy.apply_settings_intent(&intent, None),
        Err(UsfError::PolicyDenied { .. })
    ));
    assert!(matches!(
        policy.apply_settings_intent(&intent, Some(&decision)),
        Err(UsfError::PolicyDenied { .. })
    ));

    // 3. PolicyEngine desconectado bloqueia emissão de decisões FS fail-closed
    policy.set_connected(false);
    assert!(matches!(
        policy.issue_fs_policy_decision(
            "pol.usf.fs.v02",
            "0.2.0",
            "principal-ui",
            "proj-a",
            "exec-1",
            "obj-1",
            FsOperation::ObjectRead,
            FsAccessMode::NativeObjectAccess,
            "/usf/projects/proj-a/artifacts/obj-1",
            TrustZone::Z2,
            "iso-1",
            FsDecisionVerdict::Allow,
            EXPIRES_UTC,
            "nonce-ac06-1",
        ),
        Err(UsfError::PolicyDenied { .. })
    ));
}

// ============================================================================
// AC-07: Execução passa pelo broker (Testes de bypass)
// ============================================================================
#[test]
fn ac_07_execution_passes_exclusively_through_broker_bypass_blocked() {
    let mut policy = PolicyEngine::new();
    let mut broker = ExecutionBroker::new("broker.ac07", "secret-ac07");
    let other_broker = ExecutionBroker::new("broker.rogue", "secret-rogue");

    let art_digest = sha256_digest(b"ac07-binary");
    let ucc = sample_ucc(
        "usf.lab06.ac07",
        "LAB-06",
        Plane::P3,
        art_digest.clone(),
        Vec::new(),
    );
    let lc = LifecycleRecord::new("usf.lab06.ac07", &art_digest);

    // Negativo 1: invocação direta sem EC autenticado -> ERR_BROKER_REQUIRED (USF-I04)
    assert!(matches!(
        invoke_component_guarded(
            &mut broker,
            None,
            &lc,
            &sample_event("p", "k1", &art_digest, 1),
            || Ok(b"ok".to_vec())
        ),
        Err(UsfError::BrokerRequired { .. })
    ));

    // Emite EC legítimo via ExecutionBroker
    allow_lab_rule(
        &mut policy,
        "usf.lab06.ac07",
        "LAB-06",
        TrustZone::Z2,
        &["lab.execute"],
    );
    let decision = policy
        .evaluate(&PolicyRequest {
            identity: "usf.lab06.ac07".to_string(),
            lab_id: "LAB-06".to_string(),
            trust_zone: TrustZone::Z2,
            requested_permissions: vec!["lab.execute".to_string()],
            target_ports: Vec::new(),
            scope: ExecutionScope::Lab,
        })
        .expect("decisão ALLOW");
    let ec = broker
        .issue_execution_contract(
            &ucc,
            &lc,
            &policy,
            &decision,
            TrustZone::Z2,
            "idem-ac07-ok-0001",
            safe_budget(),
            5_000,
        )
        .expect("EC legítimo emitido");

    // Negativo 2: EC com atestação adulterada ou de outro broker -> ERR_BROKER_REQUIRED
    let mut forged_ec = ec.clone();
    forged_ec.broker_attestation = Some(sha256_digest(b"forged-tag"));
    assert!(matches!(
        broker.verify_execution_contract(&forged_ec),
        Err(UsfError::BrokerRequired { .. })
    ));
    assert!(matches!(
        other_broker.verify_execution_contract(&ec),
        Err(UsfError::BrokerRequired { .. })
    ));

    // Positivo: execução via ExecutionBroker com EC válido sucede
    let ev = sample_event("usf.lab06.ac07", "idem-ac07-ok-0001", &art_digest, 1);
    let outcome = broker
        .execute(&ec, &lc, &ev, || Ok(b"brokered-output".to_vec()))
        .expect("execução mediada pelo broker deve suceder");
    assert_eq!(outcome.output_bytes, b"brokered-output");
    assert_eq!(outcome.output_digest, sha256_digest(b"brokered-output"));
}

// ============================================================================
// AC-08: Artefatos são endereçados por conteúdo (Testes de digest)
// ============================================================================
#[test]
fn ac_08_artifacts_are_content_addressed_and_tamper_evident() {
    let mut store = ArtifactStore::new();

    // Canonicalização RFC 8785 JCS produz mesmo digest independente de ordem de chaves
    let json_a = br#"{"b":2,"a":1}"#;
    let json_b = br#"{ "a" : 1 , "b" : 2 }"#;

    let ac_a = store
        .store_payload(
            "art-ac08-a",
            json_a,
            CanonicalizationMode::Utf8NfcRfc8785Jcs,
            "application/json",
            "usf.lab06.compiler",
            Vec::new(),
            NOW_UTC,
        )
        .expect("armazenamento JCS deve suceder");
    let ac_b = store
        .store_payload(
            "art-ac08-b",
            json_b,
            CanonicalizationMode::Utf8NfcRfc8785Jcs,
            "application/json",
            "usf.lab06.compiler",
            Vec::new(),
            NOW_UTC,
        )
        .expect("armazenamento JCS equivalente é idempotente");
    assert_eq!(ac_a.content_digest, ac_b.content_digest);
    assert!(ac_a.content_digest.starts_with("sha256:"));

    // Negativo 1: put com content_digest divergente rejeitado fail-closed
    let forged_contract = ArtifactContract {
        schema_version: SCHEMA_AC_V1.to_string(),
        artifact_id: "art-forged".to_string(),
        content_digest: sha256_digest(b"outro-conteudo"),
        canonicalization: CanonicalizationMode::RawBytes,
        media_type: "application/octet-stream".to_string(),
        size_bytes: 5,
        producer_component_id: "usf.lab06.compiler".to_string(),
        input_digests: Vec::new(),
        created_at_utc: NOW_UTC.to_string(),
    };
    assert!(matches!(
        store.put(forged_contract, b"hello"),
        Err(UsfError::ArtifactIntegrity { .. })
    ));

    // Negativo 2: corrupção pós-escrita detectada na leitura
    assert!(store.tamper_bytes_for_test(&ac_a.content_digest, 0));
    assert!(matches!(
        store.get(&ac_a.content_digest),
        Err(UsfError::ArtifactIntegrity { .. })
    ));
}

// ============================================================================
// AC-09: Evidências vinculam artefato e ambiente (Testes de obsolescência)
// ============================================================================
#[test]
fn ac_09_evidences_bind_artifact_and_environment_and_reject_stale_digests() {
    let mut store = ArtifactStore::new();
    let v1 = store
        .store_payload(
            "art-ac09-v1",
            b"versao-1",
            CanonicalizationMode::RawBytes,
            "application/octet-stream",
            "usf.lab06.compiler",
            Vec::new(),
            NOW_UTC,
        )
        .expect("artefato v1");
    let v2 = store
        .store_payload(
            "art-ac09-v2",
            b"versao-2",
            CanonicalizationMode::RawBytes,
            "application/octet-stream",
            "usf.lab06.compiler",
            Vec::new(),
            NOW_UTC,
        )
        .expect("artefato v2");

    // EVC com no_auto_generalization == false é rejeitada fail-closed
    let mut bad_evc = sample_evc(
        "evc-ac09-autogen",
        "LAB-06",
        "ci-sandbox-linux",
        &v1.content_digest,
        EvidenceVerdict::Pass,
    );
    bad_evc.no_auto_generalization = false;
    assert!(matches!(
        bad_evc.validate(),
        Err(UsfError::SchemaValidation { .. })
    ));

    // Promove v1 a VERIFIED com EVC vinculada a v1 e ambiente explícito
    let evc_v1 = sample_evc(
        "evc-ac09-v1",
        "LAB-06",
        "ci-sandbox-linux",
        &v1.content_digest,
        EvidenceVerdict::Pass,
    );
    let mut lc = LifecycleRecord::new("usf.lab06.ac09", &v1.content_digest);
    lc.transition(LifecycleState::Specified, None).unwrap();
    lc.transition(LifecycleState::Implemented, None).unwrap();
    lc.transition(LifecycleState::VerificationPending, None)
        .unwrap();
    lc.transition(LifecycleState::Verified, Some(&evc_v1))
        .unwrap();
    store.upsert_lifecycle(lc);

    // Ao publicar v2, a evidência de v1 torna-se obsoleta e o estado regride
    let regressed = store
        .observe_subject_artifact("usf.lab06.ac09", &v2.content_digest)
        .expect("observação de novo artefato");
    assert!(regressed);
    assert_eq!(
        store.lifecycle("usf.lab06.ac09").unwrap().state,
        LifecycleState::Implemented
    );

    // Tentativa de promover v2 reutilizando evidência obsoleta de v1 falha
    let lc_mut = store.lifecycle_mut("usf.lab06.ac09").unwrap();
    lc_mut
        .transition(LifecycleState::VerificationPending, None)
        .unwrap();
    assert!(matches!(
        lc_mut.transition(LifecycleState::Verified, Some(&evc_v1)),
        Err(UsfError::LifecycleTransition { .. })
    ));
}

// ============================================================================
// AC-10: Falhas são contidas (Testes de isolamento)
// ============================================================================
#[test]
fn ac_10_faults_are_contained_across_fs_timeout_and_vm_budgets() {
    // 1. Isolamento de filesystem entre projetos e perfil de isolamento não confirmado
    let mut policy = PolicyEngine::new();
    let broker_fs = ExecutionBroker::new("broker.ac10.fs", "secret-ac10-fs");
    let mut manager = FilesystemPolicyMountManager::new("mgr.ac10", "secret-mgr-ac10");

    let prof_ok = build_isolation_profile("exec-a", "iso-a", IsolationEnforcementResult::Confirmed);
    let prof_unconfirmed =
        build_isolation_profile("exec-b", "iso-b", IsolationEnforcementResult::Unsupported);

    let pub_ctx = make_fs_ctx(
        "principal-a",
        "proj-alpha",
        "exec-a",
        "art-alpha",
        FsOperation::ObjectPublish,
        FsAccessMode::NativeObjectAccess,
        "/usf/projects/proj-alpha/artifacts/art-alpha",
    );
    let pub_dec = issue_fs_decision(
        &mut policy,
        "principal-a",
        "proj-alpha",
        "exec-a",
        "art-alpha",
        FsOperation::ObjectPublish,
        FsAccessMode::NativeObjectAccess,
        "/usf/projects/proj-alpha/artifacts/art-alpha",
        "iso-a",
        "nonce-ac10-pub",
    );
    manager
        .publish_artifact_atomic(
            &policy,
            &broker_fs,
            &prof_ok,
            &pub_dec,
            &pub_ctx,
            "idem-ac10-pub",
            b"segredo-projeto-alpha",
        )
        .expect("publicação no projeto alpha");

    // Projeto beta tentando ler objeto do projeto alpha -> bloqueado fail-closed
    let cross_ctx = make_fs_ctx(
        "principal-b",
        "proj-beta",
        "exec-b",
        "art-alpha",
        FsOperation::ObjectRead,
        FsAccessMode::NativeObjectAccess,
        "/usf/projects/proj-beta/artifacts/art-alpha",
    );
    let cross_dec = issue_fs_decision(
        &mut policy,
        "principal-b",
        "proj-beta",
        "exec-b",
        "art-alpha",
        FsOperation::ObjectRead,
        FsAccessMode::NativeObjectAccess,
        "/usf/projects/proj-beta/artifacts/art-alpha",
        "iso-a",
        "nonce-ac10-cross",
    );
    assert!(manager
        .read_artifact(&policy, &broker_fs, &prof_ok, &cross_dec, &cross_ctx)
        .is_err());

    // Perfil de isolamento UNSUPPORTED rejeitado fail-closed
    assert!(broker_fs
        .validate_isolation_profile(&prof_unconfirmed)
        .is_err());

    // 2. Contenção de timeout determinístico via DeterministicClock
    let clock = Arc::new(DeterministicClock::new(100));
    let mut broker_timed =
        ExecutionBroker::with_clock("broker.ac10.time", "secret-ac10-time", clock.clone());
    let digest = sha256_digest(b"ac10-timed");
    let ucc = sample_ucc(
        "usf.lab03.timed",
        "LAB-03",
        Plane::P5,
        digest.clone(),
        Vec::new(),
    );
    let lc = LifecycleRecord::new("usf.lab03.timed", &digest);
    allow_lab_rule(
        &mut policy,
        "usf.lab03.timed",
        "LAB-03",
        TrustZone::Z2,
        &["lab.execute"],
    );
    let dec = policy
        .evaluate(&PolicyRequest {
            identity: "usf.lab03.timed".to_string(),
            lab_id: "LAB-03".to_string(),
            trust_zone: TrustZone::Z2,
            requested_permissions: vec!["lab.execute".to_string()],
            target_ports: Vec::new(),
            scope: ExecutionScope::Lab,
        })
        .expect("decisão ALLOW");
    let ec = broker_timed
        .issue_execution_contract(
            &ucc,
            &lc,
            &policy,
            &dec,
            TrustZone::Z2,
            "idem-ac10-timeout",
            safe_budget(),
            50,
        )
        .expect("EC com timeout 50ms");
    let ev = sample_event("usf.lab03.timed", "idem-ac10-timeout", &digest, 1);
    let clock_in_closure = clock.clone();
    assert!(matches!(
        broker_timed.execute(&ec, &lc, &ev, move || {
            clock_in_closure.advance_ms(75);
            Ok(b"tarde-demais".to_vec())
        }),
        Err(UsfError::ExecutionTimeout {
            timeout_ms: 50,
            elapsed_ms: 75,
            ..
        })
    ));

    // 3. Contenção de orçamento de passos na VM (LAB-03)
    let program =
        Lab06ExprCompiler::compile("let x = 1 + 2; x * 3 + 4").expect("compilação determinística");
    let err_vm = Lab03StackVm::execute_program(
        &program,
        &sha256_digest(b"prog"),
        VmBudget {
            max_steps: 2,
            max_stack_depth: 16,
            max_locals: 16,
        },
    );
    assert!(matches!(err_vm, Err(UsfError::ExecutionFailed { .. })));
}

// ============================================================================
// AC-11: API distingue falha e negação (Testes de erro)
// ============================================================================
#[test]
fn ac_11_api_distinguishes_policy_denial_from_operational_failure() {
    let denial_errors = [
        UsfError::PolicyDenied {
            detail: "acesso negado".to_string(),
        },
        UsfError::Lab10ProductionDenied {
            detail: "LAB-10 bloqueado em produção".to_string(),
        },
        UsfError::BrokerRequired {
            detail: "EC obrigatório".to_string(),
        },
        UsfError::CascadeBlocked {
            detail: "componente revogado".to_string(),
        },
    ];

    let failure_errors = [
        UsfError::ExecutionFailed {
            detail: "falha interna de worker".to_string(),
        },
        UsfError::ExecutionTimeout {
            execution_id: "exec-1".to_string(),
            timeout_ms: 50,
            elapsed_ms: 100,
        },
        UsfError::ArtifactIntegrity {
            artifact_id: "art-1".to_string(),
            detail: "digest corrompido".to_string(),
        },
        UsfError::ArtifactNotFound {
            digest: sha256_digest(b"missing"),
        },
    ];

    // Códigos de erro normativos são distintos entre negações e falhas técnicas
    let denial_codes: BTreeSet<&str> = denial_errors
        .iter()
        .map(|e| e.to_string().leak().split(':').next().unwrap())
        .collect();
    let failure_codes: BTreeSet<&str> = failure_errors
        .iter()
        .map(|e| e.to_string().leak().split(':').next().unwrap())
        .collect();

    assert!(denial_codes.is_disjoint(&failure_codes));
    assert!(denial_codes.contains("ERR_POLICY_DENIED"));
    assert!(denial_codes.contains("ERR_LAB10_PRODUCTION_DENIED"));
    assert!(denial_codes.contains("ERR_BROKER_REQUIRED"));
    assert!(failure_codes.contains("ERR_EXECUTION_FAILED"));
    assert!(failure_codes.contains("ERR_EXECUTION_TIMEOUT"));
    assert!(failure_codes.contains("ERR_ARTIFACT_INTEGRITY"));

    // Estado epistêmico de observação distingue incerteza (Unknown) de estado conhecido (Known)
    assert_ne!(
        ExecutionObservationState::Unknown,
        ExecutionObservationState::Known
    );
    assert!(ExecutionObservationState::Known
        .transition_to(ExecutionObservationState::Unknown)
        .is_ok());
}

// ============================================================================
// AC-12: UI oferece navegação coerente (Testes de interação)
// ============================================================================
#[test]
fn ac_12_ui_control_plane_navigation_and_settings_flow_are_coherent() {
    let mut policy = PolicyEngine::new();
    let mut broker = ExecutionBroker::new("broker.ac12", "secret-ac12");

    // 1. Fluxo determinístico de interação em Settings (P7 -> PolicyEngine -> Lab01SystemControl)
    let intent = SettingsIntent {
        actor_identity: "usf.ui.operator".to_string(),
        setting_key: "ui.navigation.default_plane".to_string(),
        new_value: "P3".to_string(),
        trust_zone: TrustZone::Z1,
        scope: ExecutionScope::Lab,
    };

    // Sem regra explícita -> DENY
    let denied = policy
        .submit_settings_intent(&intent)
        .expect("submissão sem regra retorna DENY");
    assert_eq!(denied.verdict, PolicyVerdict::Deny);
    assert_eq!(policy.get_setting("ui.navigation.default_plane"), None);

    // Com regra explícita -> ALLOW e aplicação coerente via Lab01SystemControl
    allow_lab_rule(
        &mut policy,
        "usf.ui.operator",
        "LAB-01",
        TrustZone::Z1,
        &[
            "settings.write:ui.navigation.default_plane",
            "settings.apply",
        ],
    );
    let approved = policy
        .submit_settings_intent(&intent)
        .expect("submissão autorizada retorna ALLOW");
    assert_eq!(approved.verdict, PolicyVerdict::Allow);

    let lab01_art = sha256_digest(b"lab01-control");
    let lab01_ucc = Lab01SystemControl::ucc(lab01_art.clone());
    let lab01_lc = LifecycleRecord::new(Lab01SystemControl::COMPONENT_ID, &lab01_art);
    let ec_lab01 = broker
        .issue_execution_contract_with_fhs_policy(
            &lab01_ucc,
            &lab01_lc,
            &policy,
            &approved,
            TrustZone::Z1,
            "idem-ac12-settings",
            safe_budget(),
            Lab01SystemControl::fhs_mount_policy(),
            5_000,
        )
        .expect("EC válido para LAB-01");

    Lab01SystemControl::write_etc_setting_guarded(
        &broker,
        &ec_lab01,
        &mut policy,
        "/etc/ui.navigation.default_plane",
        Some((&intent, &approved)),
    )
    .expect("gravação mediada de configuração deve suceder");
    assert_eq!(
        policy.get_setting("ui.navigation.default_plane"),
        Some("P3")
    );

    // 2. Tentativa de UI aprovar controle de segurança do baseline diretamente -> bloqueada (USF-SEC-I02)
    let forbidden_override = SettingsIntent {
        actor_identity: "usf.ui.operator".to_string(),
        setting_key: "security.baseline.SEC-BOOT-002".to_string(),
        new_value: "VERIFIED".to_string(),
        trust_zone: TrustZone::Z1,
        scope: ExecutionScope::Lab,
    };
    assert!(matches!(
        policy.submit_settings_intent(&forbidden_override),
        Err(UsfError::PolicyDenied { .. })
    ));

    // 3. Navegação determinística: cada laboratório possui chave única LAB-01..LAB-25 e planos P0..P7+T são distintos
    let planes: BTreeSet<Plane> = [
        Plane::P0,
        Plane::P1,
        Plane::P2,
        Plane::P3,
        Plane::P4,
        Plane::P5,
        Plane::P6,
        Plane::P7,
        Plane::T,
    ]
    .into_iter()
    .collect();
    assert_eq!(planes.len(), 9);
}

// ============================================================================
// AC-13: Operações importantes geram eventos (Testes de auditabilidade)
// ============================================================================
#[test]
fn ac_13_critical_operations_emit_monotonic_idempotent_worm_audit_events() {
    let mut policy = PolicyEngine::new();
    let mut broker = ExecutionBroker::new("broker.ac13", "secret-ac13");

    let digest_a = sha256_digest(b"payload-a");
    let digest_b = sha256_digest(b"payload-b");
    let ucc = sample_ucc(
        "usf.lab06.ac13",
        "LAB-06",
        Plane::P3,
        digest_a.clone(),
        Vec::new(),
    );
    let lc = LifecycleRecord::new("usf.lab06.ac13", &digest_a);
    allow_lab_rule(
        &mut policy,
        "usf.lab06.ac13",
        "LAB-06",
        TrustZone::Z2,
        &["lab.execute"],
    );
    let dec = policy
        .evaluate(&PolicyRequest {
            identity: "usf.lab06.ac13".to_string(),
            lab_id: "LAB-06".to_string(),
            trust_zone: TrustZone::Z2,
            requested_permissions: vec!["lab.execute".to_string()],
            target_ports: Vec::new(),
            scope: ExecutionScope::Lab,
        })
        .expect("decisão ALLOW");
    let ec = broker
        .issue_execution_contract(
            &ucc,
            &lc,
            &policy,
            &dec,
            TrustZone::Z2,
            "idem-ac13-000001",
            safe_budget(),
            5_000,
        )
        .expect("EC emitido");

    // 1. Execução inicial com sequence_no = 1
    let ev1 = sample_event("usf.lab06.ac13", "idem-ac13-000001", &digest_a, 1);
    let out1 = broker
        .execute(&ec, &lc, &ev1, || Ok(b"audit-ok".to_vec()))
        .expect("primeira execução");
    assert!(!out1.replayed_from_idempotency);

    // 2. Replay idempotente (mesma chave + mesmo payload_digest, sequence_no monotônico = 2)
    let ev2 = sample_event("usf.lab06.ac13", "idem-ac13-000001", &digest_a, 2);
    let out2 = broker
        .execute(&ec, &lc, &ev2, || Ok(b"nao-deve-rodar".to_vec()))
        .expect("replay idempotente");
    assert!(out2.replayed_from_idempotency);
    assert_eq!(out2.output_bytes, b"audit-ok");

    // 3. Negativo: conflito de idempotência (mesma chave + payload_digest distinto)
    let ev3_conflict = sample_event("usf.lab06.ac13", "idem-ac13-000001", &digest_b, 3);
    assert!(matches!(
        broker.execute(&ec, &lc, &ev3_conflict, || Ok(b"x".to_vec())),
        Err(UsfError::IdempotencyConflict { .. })
    ));

    // 4. Negativo: sequence_no não monotônico (1 <= última sequência aceita 2) rejeitado fail-closed
    let ev_regress = sample_event("usf.lab06.ac13", "idem-ac13-000001", &digest_a, 1);
    assert!(matches!(
        broker.execute(&ec, &lc, &ev_regress, || Ok(b"x".to_vec())),
        Err(UsfError::NonMonotonicSequence { .. })
    ));

    // 5. Evidência WORM append-only em FilesystemPolicyMountManager bloqueia sobrescrita
    let mut manager = FilesystemPolicyMountManager::new("mgr.ac13", "secret-mgr-ac13");
    let prof =
        build_isolation_profile("exec-evd", "iso-evd", IsolationEnforcementResult::Confirmed);
    let evd_ctx = make_fs_ctx(
        "principal-audit",
        "proj-audit",
        "exec-evd",
        "evd-worm-001",
        FsOperation::EvidenceAppend,
        FsAccessMode::NativeObjectAccess,
        "/usf/evidence/proj-audit/evd-worm-001",
    );
    let evd_dec = issue_fs_decision(
        &mut policy,
        "principal-audit",
        "proj-audit",
        "exec-evd",
        "evd-worm-001",
        FsOperation::EvidenceAppend,
        FsAccessMode::NativeObjectAccess,
        "/usf/evidence/proj-audit/evd-worm-001",
        "iso-evd",
        "nonce-ac13-worm-1",
    );
    manager
        .append_worm_evidence(&policy, &broker, &prof, &evd_dec, &evd_ctx, b"evidencia-1")
        .expect("anexação WORM inicial deve suceder");

    let evd_dec_2 = issue_fs_decision(
        &mut policy,
        "principal-audit",
        "proj-audit",
        "exec-evd",
        "evd-worm-001",
        FsOperation::EvidenceAppend,
        FsAccessMode::NativeObjectAccess,
        "/usf/evidence/proj-audit/evd-worm-001",
        "iso-evd",
        "nonce-ac13-worm-2",
    );
    assert!(matches!(
        manager.append_worm_evidence(
            &policy,
            &broker,
            &prof,
            &evd_dec_2,
            &evd_ctx,
            b"sobrescrita"
        ),
        Err(UsfError::PolicyDenied { .. })
    ));
}

// ============================================================================
// AC-14: Revogação é propagada (Testes de credenciais e evidências)
// ============================================================================
#[test]
fn ac_14_revocation_propagates_across_cascade_lc_and_active_mounts() {
    // 1. Propagação em cascata (USF-I18): dependência REVOKED bloqueia BuildOrchestrator e ExecutionBroker
    let orchestrator = BuildOrchestrator::new();
    let no_cycles = RuntimeCycleSpec {
        allowed: false,
        runtime_cycle_policy: None,
        startup_order: Vec::new(),
        shutdown_order: Vec::new(),
    };
    let m_dep = sample_manifest(
        "LAB-12",
        Plane::P4,
        TrustZone::Z3,
        Vec::new(),
        no_cycles.clone(),
    );
    let m_consumer = sample_manifest(
        "LAB-03",
        Plane::P5,
        TrustZone::Z2,
        vec![LabDependency {
            target_lab: "LAB-12".to_string(),
            kind: DependencyKind::H,
            version_range: "^0.1.0".to_string(),
        }],
        no_cycles,
    );

    let mut revoked_lc = LifecycleRecord::new("LAB-12", sha256_digest(b"lab12-revoked"));
    revoked_lc
        .transition(LifecycleState::Revoked, None)
        .unwrap();
    let mut lifecycles = BTreeMap::new();
    lifecycles.insert("LAB-12".to_string(), revoked_lc.clone());

    assert!(matches!(
        orchestrator.plan_build(&[m_consumer, m_dep], &[], &[], &lifecycles, &[]),
        Err(UsfError::CascadeBlocked { .. })
    ));

    // ExecutionBroker também bloqueia emissão de EC para sujeito REVOKED
    let mut policy = PolicyEngine::new();
    let mut broker = ExecutionBroker::new("broker.ac14", "secret-ac14");
    let ucc_rev = sample_ucc(
        "usf.lab12.rev",
        "LAB-12",
        Plane::P4,
        revoked_lc.artifact_digest.clone(),
        Vec::new(),
    );
    allow_lab_rule(
        &mut policy,
        "usf.lab12.rev",
        "LAB-12",
        TrustZone::Z3,
        &["lab.execute"],
    );
    let dec_rev = policy
        .evaluate(&PolicyRequest {
            identity: "usf.lab12.rev".to_string(),
            lab_id: "LAB-12".to_string(),
            trust_zone: TrustZone::Z3,
            requested_permissions: vec!["lab.execute".to_string()],
            target_ports: Vec::new(),
            scope: ExecutionScope::Lab,
        })
        .expect("decisão ALLOW");
    assert!(matches!(
        broker.issue_execution_contract(
            &ucc_rev,
            &revoked_lc,
            &policy,
            &dec_rev,
            TrustZone::Z3,
            "idem-ac14-rev",
            safe_budget(),
            5_000,
        ),
        Err(UsfError::CascadeBlocked { .. })
    ));

    // 2. Revogação imediata de credencial/montagem em FilesystemPolicyMountManager
    let mut manager = FilesystemPolicyMountManager::new("mgr.ac14", "secret-mgr-ac14");
    let prof = build_isolation_profile("exec-m1", "iso-m1", IsolationEnforcementResult::Confirmed);

    let pub_ctx = make_fs_ctx(
        "principal-m",
        "proj-m",
        "exec-m1",
        "art-m1",
        FsOperation::ObjectPublish,
        FsAccessMode::NativeObjectAccess,
        "/usf/projects/proj-m/artifacts/art-m1",
    );
    let pub_dec = issue_fs_decision(
        &mut policy,
        "principal-m",
        "proj-m",
        "exec-m1",
        "art-m1",
        FsOperation::ObjectPublish,
        FsAccessMode::NativeObjectAccess,
        "/usf/projects/proj-m/artifacts/art-m1",
        "iso-m1",
        "nonce-ac14-pub",
    );
    manager
        .publish_artifact_atomic(
            &policy,
            &broker,
            &prof,
            &pub_dec,
            &pub_ctx,
            "idem-ac14-pub",
            b"conteudo-montado",
        )
        .expect("publicação inicial");

    let mount_ctx = make_fs_ctx(
        "principal-m",
        "proj-m",
        "exec-m1",
        "art-m1",
        FsOperation::MountCreate,
        FsAccessMode::ReadOnlyArtifactProjection,
        "/usf/projects/proj-m/artifacts/art-m1",
    );
    let mount_dec = issue_fs_decision(
        &mut policy,
        "principal-m",
        "proj-m",
        "exec-m1",
        "art-m1",
        FsOperation::MountCreate,
        FsAccessMode::ReadOnlyArtifactProjection,
        "/usf/projects/proj-m/artifacts/art-m1",
        "iso-m1",
        "nonce-ac14-mnt",
    );
    let mount = manager
        .create_mount(&policy, &broker, &prof, &mount_dec, &mount_ctx)
        .expect("montagem RO criada");

    // Leitura funciona antes da revogação
    let read_ctx = make_fs_ctx(
        "principal-m",
        "proj-m",
        "exec-m1",
        "art-m1",
        FsOperation::ObjectRead,
        FsAccessMode::ReadOnlyArtifactProjection,
        "/usf/projects/proj-m/artifacts/art-m1",
    );
    let read_dec = issue_fs_decision(
        &mut policy,
        "principal-m",
        "proj-m",
        "exec-m1",
        "art-m1",
        FsOperation::ObjectRead,
        FsAccessMode::ReadOnlyArtifactProjection,
        "/usf/projects/proj-m/artifacts/art-m1",
        "iso-m1",
        "nonce-ac14-read-1",
    );
    let bytes = manager
        .read_via_mount(
            &mount.mount_id,
            &policy,
            &broker,
            &prof,
            &read_dec,
            &read_ctx,
        )
        .expect("leitura ativa permitida");
    assert_eq!(bytes, b"conteudo-montado");

    // Revoga montagem com PolicyRevocationNotice
    let notice = policy
        .issue_fs_revocation_notice(
            Some(mount_dec.policy_decision_id.clone()),
            "exec-m1",
            "proj-m",
            "credencial comprometida",
            NOW_UTC,
        )
        .expect("aviso de revogação emitido");
    let rev_ctx = make_fs_ctx(
        "principal-m",
        "proj-m",
        "exec-m1",
        "art-m1",
        FsOperation::MountRevoke,
        FsAccessMode::ReadOnlyArtifactProjection,
        "/usf/projects/proj-m/artifacts/art-m1",
    );
    let rev_dec = issue_fs_decision(
        &mut policy,
        "principal-m",
        "proj-m",
        "exec-m1",
        "art-m1",
        FsOperation::MountRevoke,
        FsAccessMode::ReadOnlyArtifactProjection,
        "/usf/projects/proj-m/artifacts/art-m1",
        "iso-m1",
        "nonce-ac14-rev",
    );
    manager
        .revoke_mount(
            &mount.mount_id,
            &policy,
            &broker,
            &prof,
            &rev_dec,
            &rev_ctx,
            &notice,
        )
        .expect("revogação da montagem deve suceder");

    // Leitura após revogação bloqueada imediatamente fail-closed
    let read_dec_after = issue_fs_decision(
        &mut policy,
        "principal-m",
        "proj-m",
        "exec-m1",
        "art-m1",
        FsOperation::ObjectRead,
        FsAccessMode::ReadOnlyArtifactProjection,
        "/usf/projects/proj-m/artifacts/art-m1",
        "iso-m1",
        "nonce-ac14-read-2",
    );
    assert!(matches!(
        manager.read_via_mount(
            &mount.mount_id,
            &policy,
            &broker,
            &prof,
            &read_dec_after,
            &read_ctx,
        ),
        Err(UsfError::PolicyDenied { .. })
    ));
}

// ============================================================================
// AC-15: MVP tem fluxo ponta a ponta (Relatório de integração)
// ============================================================================
fn run_mvp_pipeline(source: &str) -> (String, String, String, i64) {
    let mut store = ArtifactStore::new();
    let mut policy = PolicyEngine::new();
    let mut broker = ExecutionBroker::new("broker.mvp", "secret-mvp");
    let orchestrator = BuildOrchestrator::new();

    // 1. LAB-06 compila expressão e armazena bytecode no ArtifactStore
    let program = Lab06ExprCompiler::compile(source).expect("compilação LAB-06");
    let bytecode_json = canonicalize_struct(&program).expect("serialização canônica bytecode");
    let ac_bytecode = store
        .store_payload(
            "mvp-bytecode",
            bytecode_json.as_bytes(),
            CanonicalizationMode::Utf8NfcRfc8785Jcs,
            "application/json",
            Lab06ExprCompiler::COMPONENT_ID,
            Vec::new(),
            NOW_UTC,
        )
        .expect("armazenamento bytecode");

    // 2. LAB-03 executa bytecode sob ExecutionBroker e armazena resultado
    let ucc_lab06 = Lab06ExprCompiler::ucc(ac_bytecode.content_digest.clone());
    let ucc_lab03 = Lab03StackVm::ucc(sha256_digest(b"lab03-bin"));
    let ucc_lab12 = Lab12KvWalStore::ucc(sha256_digest(b"lab12-bin"));

    let no_cycles = RuntimeCycleSpec {
        allowed: false,
        runtime_cycle_policy: None,
        startup_order: Vec::new(),
        shutdown_order: Vec::new(),
    };
    let m06 = sample_manifest(
        "LAB-06",
        Plane::P3,
        TrustZone::Z2,
        Vec::new(),
        no_cycles.clone(),
    );
    let m03 = sample_manifest(
        "LAB-03",
        Plane::P5,
        TrustZone::Z2,
        vec![LabDependency {
            target_lab: "LAB-06".to_string(),
            kind: DependencyKind::H,
            version_range: "^0.1.0".to_string(),
        }],
        no_cycles.clone(),
    );
    let m12 = sample_manifest(
        "LAB-12",
        Plane::P4,
        TrustZone::Z3,
        vec![LabDependency {
            target_lab: "LAB-03".to_string(),
            kind: DependencyKind::H,
            version_range: "^0.1.0".to_string(),
        }],
        no_cycles,
    );

    let links = vec![
        PortLink {
            from_component: Lab06ExprCompiler::COMPONENT_ID.to_string(),
            from_port_id: "bytecode_out".to_string(),
            to_component: Lab03StackVm::COMPONENT_ID.to_string(),
            to_port_id: "bytecode_in".to_string(),
            policy_allowed: true,
        },
        PortLink {
            from_component: Lab03StackVm::COMPONENT_ID.to_string(),
            from_port_id: "result_out".to_string(),
            to_component: Lab12KvWalStore::COMPONENT_ID.to_string(),
            to_port_id: "vm_result_in".to_string(),
            policy_allowed: true,
        },
    ];
    let plan = orchestrator
        .plan_build(
            &[m12, m03, m06],
            &[ucc_lab06, ucc_lab03.clone(), ucc_lab12],
            &[],
            &BTreeMap::new(),
            &links,
        )
        .expect("orquestração ponta a ponta válida");
    assert_eq!(plan.build_order, vec!["LAB-06", "LAB-03", "LAB-12"]);
    assert_eq!(plan.verified_links.len(), 2);

    // Execução da VM mediada pelo ExecutionBroker
    let lc_vm = LifecycleRecord::new(Lab03StackVm::COMPONENT_ID, &ucc_lab03.artifact_ref);
    allow_lab_rule(
        &mut policy,
        Lab03StackVm::COMPONENT_ID,
        "LAB-03",
        TrustZone::Z2,
        &["vm.execute"],
    );
    let dec_vm = policy
        .evaluate(&PolicyRequest {
            identity: Lab03StackVm::COMPONENT_ID.to_string(),
            lab_id: "LAB-03".to_string(),
            trust_zone: TrustZone::Z2,
            requested_permissions: vec!["vm.execute".to_string()],
            target_ports: Vec::new(),
            scope: ExecutionScope::Lab,
        })
        .expect("decisão ALLOW para LAB-03");
    let ec_vm = broker
        .issue_execution_contract(
            &ucc_lab03,
            &lc_vm,
            &policy,
            &dec_vm,
            TrustZone::Z2,
            "idem-mvp-vm-0001",
            safe_budget(),
            5_000,
        )
        .expect("EC para LAB-03");
    let ev_vm = sample_event(
        Lab03StackVm::COMPONENT_ID,
        "idem-mvp-vm-0001",
        &ac_bytecode.content_digest,
        1,
    );
    let vm_res =
        Lab03StackVm::execute_program(&program, &ac_bytecode.content_digest, VmBudget::default())
            .expect("execução LAB-03");
    let outcome_vm = broker
        .execute(&ec_vm, &lc_vm, &ev_vm, || {
            serde_json::to_vec(&vm_res).map_err(|e| UsfError::ExecutionFailed {
                detail: e.to_string(),
            })
        })
        .expect("execução mediada LAB-03");
    let ac_vm = store
        .store_payload(
            "mvp-vm-result",
            &outcome_vm.output_bytes,
            CanonicalizationMode::Utf8NfcRfc8785Jcs,
            "application/json",
            Lab03StackVm::COMPONENT_ID,
            vec![ac_bytecode.content_digest.clone()],
            NOW_UTC,
        )
        .expect("armazenamento resultado VM");

    // 3. LAB-12 persiste resultado em KV/WAL com cadeia SHA-256 verificável
    let mut kv = Lab12KvWalStore::new();
    let (_snapshot, ac_kv) = kv
        .ingest_vm_result_from_store(
            &mut store,
            "mvp/vm_result",
            &ac_vm.content_digest,
            "mvp-kv-snapshot",
            NOW_UTC,
        )
        .expect("ingestão WAL e snapshot no ArtifactStore");
    kv.verify_wal_chain().expect("integridade da cadeia WAL");

    // Promove artefato final com EVC PASS
    let evc = sample_evc(
        "evc-mvp-e2e",
        "LAB-12",
        "ci-mvp-deterministic",
        &ac_kv.content_digest,
        EvidenceVerdict::Pass,
    );
    let mut lc_final = LifecycleRecord::new("usf.mvp.pipeline", &ac_kv.content_digest);
    lc_final
        .transition(LifecycleState::Specified, None)
        .unwrap();
    lc_final
        .transition(LifecycleState::Implemented, None)
        .unwrap();
    lc_final
        .transition(LifecycleState::VerificationPending, None)
        .unwrap();
    lc_final
        .transition(LifecycleState::Verified, Some(&evc))
        .unwrap();
    assert_eq!(lc_final.state, LifecycleState::Verified);
    assert_ne!(vm_result_schema_ref(), kv_snapshot_schema_ref());

    (
        ac_bytecode.content_digest,
        ac_vm.content_digest,
        ac_kv.content_digest,
        vm_res.final_value,
    )
}

#[test]
fn ac_15_mvp_end_to_end_pipeline_lab06_to_lab03_to_lab12_verified() {
    let (bc_digest, vm_digest, kv_digest, final_value) =
        run_mvp_pipeline("let a = 6; let b = 7; a * b");
    assert_eq!(final_value, 42);
    assert!(bc_digest.starts_with("sha256:"));
    assert!(vm_digest.starts_with("sha256:"));
    assert!(kv_digest.starts_with("sha256:"));
}

// ============================================================================
// AC-16: Reprodução independente é possível (Relatório de terceiro)
// ============================================================================
#[test]
fn ac_16_independent_reproduction_produces_identical_digests_without_auto_generalization() {
    // 1. Canonicalização USF-CANON-1 (RFC 8785) invariante à ordem de chaves JSON
    let doc_left = br#"{"z":true,"a":[3,2,1],"m":{"k2":"v2","k1":"v1"}}"#;
    let doc_right = br#"{"m":{"k1":"v1","k2":"v2"},"a":[3,2,1],"z":true}"#;
    assert_eq!(
        canonicalize_jcs_bytes(doc_left).expect("JCS esquerdo"),
        canonicalize_jcs_bytes(doc_right).expect("JCS direito")
    );
    assert_eq!(
        canonical_json_digest_bytes(doc_left).expect("digest esquerdo"),
        canonical_json_digest_bytes(doc_right).expect("digest direito")
    );

    // 2. Dois runtimes isolados executam o mesmo pipeline e produzem digests bit-a-bit idênticos
    let expr = "let base = 10; let factor = 4; base * factor + 2";
    let run_executor = run_mvp_pipeline(expr);
    let run_independent_verifier = run_mvp_pipeline(expr);
    assert_eq!(run_executor, run_independent_verifier);
    assert_eq!(run_independent_verifier.3, 42);

    // 3. Evidência de reprodução independente exige no_auto_generalization == true e permite HOMOLOGATED
    let independent_evc = sample_evc(
        "evc-ac16-third-party",
        "LAB-12",
        "independent-verifier-env",
        &run_independent_verifier.2,
        EvidenceVerdict::Pass,
    );
    independent_evc
        .validate()
        .expect("evidência independente válida");
    assert!(independent_evc.no_auto_generalization);

    let mut lc = LifecycleRecord::new("usf.mvp.homologation", &run_independent_verifier.2);
    lc.transition(LifecycleState::Specified, None).unwrap();
    lc.transition(LifecycleState::Implemented, None).unwrap();
    lc.transition(LifecycleState::VerificationPending, None)
        .unwrap();
    lc.transition(LifecycleState::Verified, Some(&independent_evc))
        .unwrap();
    lc.transition(LifecycleState::Homologated, Some(&independent_evc))
        .unwrap();
    assert_eq!(lc.state, LifecycleState::Homologated);
}

#[test]
fn security_contracts_reexport_parity_preserved() {
    use std::any::TypeId;

    use arkhe_usf::contracts::{
        DevMountMode, EtcMountMode, HomeMountMode, OptMountMode, RootMountMode,
        SecurityBaselineProfile, SecurityBaselineVerdict, SecurityControlAttestation,
        SecurityException, TmpMountMode, VarMountMode,
    };
    use arkhe_usf::security_contracts as sec_contracts;

    assert_eq!(
        TypeId::of::<FhsMountPolicy>(),
        TypeId::of::<sec_contracts::FhsMountPolicy>()
    );
    assert_eq!(
        TypeId::of::<SecurityBaselineProfile>(),
        TypeId::of::<sec_contracts::SecurityBaselineProfile>()
    );
    assert_eq!(
        TypeId::of::<SecurityControlAttestation>(),
        TypeId::of::<sec_contracts::SecurityControlAttestation>()
    );
    assert_eq!(
        TypeId::of::<SecurityBaselineVerdict>(),
        TypeId::of::<sec_contracts::SecurityBaselineVerdict>()
    );
    assert_eq!(
        TypeId::of::<SecurityException>(),
        TypeId::of::<sec_contracts::SecurityException>()
    );
    assert_eq!(
        TypeId::of::<DevMountMode>(),
        TypeId::of::<sec_contracts::DevMountMode>()
    );
    assert_eq!(
        TypeId::of::<EtcMountMode>(),
        TypeId::of::<sec_contracts::EtcMountMode>()
    );
    assert_eq!(
        TypeId::of::<OptMountMode>(),
        TypeId::of::<sec_contracts::OptMountMode>()
    );
    assert_eq!(
        TypeId::of::<VarMountMode>(),
        TypeId::of::<sec_contracts::VarMountMode>()
    );
    assert_eq!(
        TypeId::of::<TmpMountMode>(),
        TypeId::of::<sec_contracts::TmpMountMode>()
    );
    assert_eq!(
        TypeId::of::<HomeMountMode>(),
        TypeId::of::<sec_contracts::HomeMountMode>()
    );
    assert_eq!(
        TypeId::of::<RootMountMode>(),
        TypeId::of::<sec_contracts::RootMountMode>()
    );
}

// ============================================================================
// Telemetria Viva AC-01..AC-16 / LAB-01..LAB-25 (UsfAcMatrixTelemetryV1)
// ============================================================================

#[test]
fn ac_matrix_live_telemetry_emits_deterministic_jcs_snapshot_with_normative_gates() {
    let snap_a = emit_live_ac_matrix_telemetry(NOW_UTC, DEFAULT_TELEMETRY_MAX_AGE_SECONDS)
        .expect("emissão viva AC-01..AC-16 deve produzir snapshot válido");
    let snap_b = emit_live_ac_matrix_telemetry(NOW_UTC, DEFAULT_TELEMETRY_MAX_AGE_SECONDS)
        .expect("segunda emissão viva independente deve ser determinística");

    assert_eq!(snap_a, snap_b);
    assert_eq!(snap_a.schema_version, SCHEMA_USF_AC_MATRIX_TELEMETRY_V1);
    assert_eq!(snap_a.status, TelemetryFreshnessStatus::Verified);
    assert_eq!(snap_a.measured_at_utc, NOW_UTC);
    assert_eq!(snap_a.max_age_seconds, DEFAULT_TELEMETRY_MAX_AGE_SECONDS);
    assert_eq!(snap_a.ac_gates.len(), 16);
    assert_eq!(snap_a.passed_ac_count(), 16);
    assert_eq!(snap_a.labs.len(), 25);
    assert_eq!(snap_a.implemented_lab_count(), 25);

    // Portões normativos obrigatórios preservados integralmente
    assert_eq!(snap_a.normative_gates.freeze_gate, USF_FREEZE_GATE_STATUS);
    assert_eq!(
        snap_a.normative_gates.authority_notice,
        USF_AUTHORITY_NOTICE
    );
    assert_eq!(
        snap_a.normative_gates.policy_authority_ref,
        USF_POLICY_AUTHORITY_REF
    );
    assert_eq!(
        snap_a.normative_gates.original_rc4_source_127ed848,
        ORIGINAL_RC4_SOURCE_127ED848_STATUS
    );

    // Bloco F9b fechado (25/25): todos os 25 laboratórios (incluindo LAB-08 e LAB-19)
    // estão implementados e verificados, com zero estados DECLARED ou NOT_RUN
    assert!(snap_a.labs.iter().all(|l| l.implemented
        && l.epistemic_claim == EpistemicClaim::Verified
        && l.verdict == EvidenceVerdict::Pass));
    assert!(snap_a
        .labs
        .iter()
        .all(|l| l.epistemic_claim != EpistemicClaim::Declared
            && l.verdict != EvidenceVerdict::NotRun));
    for f9b_id in ["LAB-08", "LAB-19"] {
        let entry = snap_a
            .labs
            .iter()
            .find(|l| l.lab_id == f9b_id)
            .expect("lab canônico F9b presente");
        assert!(entry.implemented);
        assert_eq!(entry.epistemic_claim, EpistemicClaim::Verified);
        assert_eq!(entry.verdict, EvidenceVerdict::Pass);
    }

    // Anti-hardcode: digests de evidência dos 16 gates e 25 labs são únicos e derivados da execução
    let ac_digests: BTreeSet<&str> = snap_a
        .ac_gates
        .iter()
        .map(|g| g.evidence_digest.as_str())
        .collect();
    assert_eq!(
        ac_digests.len(),
        16,
        "cada critério AC-01..AC-16 deve possuir digest de evidência próprio derivado da sonda viva"
    );
    let lab_digests: BTreeSet<&str> = snap_a
        .labs
        .iter()
        .map(|l| l.probe_digest.as_str())
        .collect();
    assert_eq!(
        lab_digests.len(),
        25,
        "cada laboratório LAB-01..LAB-25 deve possuir probe_digest próprio"
    );

    // Alterar measured_at_utc ou max_age_seconds deve alterar jcs_sha256 (anti-estático)
    let snap_later =
        emit_live_ac_matrix_telemetry("2026-12-27T12:00:05Z", DEFAULT_TELEMETRY_MAX_AGE_SECONDS)
            .expect("snapshot com timestamp distinto");
    let snap_shorter_ttl =
        emit_live_ac_matrix_telemetry(NOW_UTC, 300).expect("snapshot com TTL distinto");
    assert_ne!(snap_a.jcs_sha256, snap_later.jcs_sha256);
    assert_ne!(snap_a.jcs_sha256, snap_shorter_ttl.jcs_sha256);
    assert_eq!(
        snap_a.jcs_sha256,
        snap_a
            .compute_jcs_sha256()
            .expect("recomputação JCS deve bater")
    );
}

#[test]
fn ac_matrix_telemetry_enforces_fail_closed_missing_expired_and_invalid_states() {
    let snap = emit_live_ac_matrix_telemetry("2026-12-27T12:00:00Z", 60)
        .expect("snapshot vivo com TTL=60s");

    // 1. Ausente -> FAIL_CLOSED_MISSING (sem snapshot exposto)
    let eval_none = evaluate_telemetry_snapshot(None, "2026-12-27T12:00:10Z");
    assert_eq!(
        eval_none.status,
        TelemetryFreshnessStatus::FailClosedMissing
    );
    assert!(eval_none.snapshot.is_none());
    assert_eq!(
        eval_none.normative_gates.freeze_gate,
        USF_FREEZE_GATE_STATUS
    );
    assert_eq!(
        eval_none.status.label_pt_br(),
        "INDISPONIVEL_FAIL_CLOSED (evidência ausente)"
    );

    let eval_empty = evaluate_telemetry_json(Some(b"   \n\t "), "2026-12-27T12:00:10Z");
    assert_eq!(
        eval_empty.status,
        TelemetryFreshnessStatus::FailClosedMissing
    );
    assert!(eval_empty.snapshot.is_none());

    // 2. Dentro do TTL e fronteira exata (age == max_age_seconds) -> VERIFIED
    let eval_fresh = evaluate_telemetry_snapshot(Some(&snap), "2026-12-27T12:01:00Z");
    assert_eq!(eval_fresh.status, TelemetryFreshnessStatus::Verified);
    assert_eq!(eval_fresh.age_seconds, Some(60));
    assert!(eval_fresh.snapshot.is_some());

    // 3. Expirado (+1s e +1ms) -> FAIL_CLOSED_EXPIRED (sem snapshot exposto)
    let eval_expired_sec = evaluate_telemetry_snapshot(Some(&snap), "2026-12-27T12:01:01Z");
    assert_eq!(
        eval_expired_sec.status,
        TelemetryFreshnessStatus::FailClosedExpired
    );
    assert_eq!(eval_expired_sec.age_seconds, Some(61));
    assert!(eval_expired_sec.snapshot.is_none());

    let eval_expired_ms = evaluate_telemetry_snapshot(Some(&snap), "2026-12-27T12:01:00.001Z");
    assert_eq!(
        eval_expired_ms.status,
        TelemetryFreshnessStatus::FailClosedExpired
    );
    assert!(eval_expired_ms.snapshot.is_none());

    // 4. Timestamp no futuro (clock skew) -> FAIL_CLOSED_INVALID
    let eval_future = evaluate_telemetry_snapshot(Some(&snap), "2026-12-27T11:59:59Z");
    assert_eq!(
        eval_future.status,
        TelemetryFreshnessStatus::FailClosedInvalid
    );
    assert!(eval_future.snapshot.is_none());

    // 5. Adulteração de 1 byte no jcs_sha256 -> FAIL_CLOSED_INVALID
    let mut tampered_digest = snap.clone();
    tampered_digest.jcs_sha256 = sha256_digest(b"digest-forjado");
    let eval_tampered = evaluate_telemetry_snapshot(Some(&tampered_digest), "2026-12-27T12:00:10Z");
    assert_eq!(
        eval_tampered.status,
        TelemetryFreshnessStatus::FailClosedInvalid
    );
    assert!(eval_tampered.snapshot.is_none());

    // 6. Adulteração de portão normativo (Freeze Gate: AUTHORIZED) -> FAIL_CLOSED_INVALID
    let mut tampered_gate = snap.clone();
    tampered_gate.normative_gates.freeze_gate = "Freeze Gate: AUTHORIZED".to_string();
    tampered_gate.jcs_sha256 = tampered_gate
        .compute_jcs_sha256()
        .expect("digest recalculado ainda deve falhar no portão normativo");
    let eval_gate = evaluate_telemetry_snapshot(Some(&tampered_gate), "2026-12-27T12:00:10Z");
    assert_eq!(
        eval_gate.status,
        TelemetryFreshnessStatus::FailClosedInvalid
    );
    assert!(eval_gate.snapshot.is_none());

    // 7. JSON corrompido, campo extra desconhecido e chave duplicada -> FAIL_CLOSED_INVALID
    let canonical_json = canonicalize_struct(&snap).expect("serialização JCS válida");
    let eval_corrupt = evaluate_telemetry_json(Some(b"{invalido"), "2026-12-27T12:00:10Z");
    assert_eq!(
        eval_corrupt.status,
        TelemetryFreshnessStatus::FailClosedInvalid
    );

    let with_unknown_field = format!(
        "{},\"campo_extra\":true}}",
        canonical_json.trim_end_matches('}')
    );
    let eval_unknown =
        evaluate_telemetry_json(Some(with_unknown_field.as_bytes()), "2026-12-27T12:00:10Z");
    assert_eq!(
        eval_unknown.status,
        TelemetryFreshnessStatus::FailClosedInvalid
    );

    let with_dup_key = format!(
        "{},\"max_age_seconds\":60}}",
        canonical_json.trim_end_matches('}')
    );
    let eval_dup = evaluate_telemetry_json(Some(with_dup_key.as_bytes()), "2026-12-27T12:00:10Z");
    assert_eq!(eval_dup.status, TelemetryFreshnessStatus::FailClosedInvalid);

    // 8. Critério AC com veredito FAIL jamais pode ser VERIFIED (sela como FAIL_CLOSED_INVALID)
    let mut failing_gates = snap.ac_gates.clone();
    failing_gates[0].verdict = EvidenceVerdict::Fail;
    let failed_snap = emit_ac_matrix_telemetry_from_observations(
        "2026-12-27T12:00:00Z",
        60,
        failing_gates,
        snap.labs.clone(),
    )
    .expect("observação com AC falhando deve selar em FAIL_CLOSED_INVALID");
    assert_eq!(
        failed_snap.status,
        TelemetryFreshnessStatus::FailClosedInvalid
    );
    let eval_failed = evaluate_telemetry_snapshot(Some(&failed_snap), "2026-12-27T12:00:10Z");
    assert_eq!(
        eval_failed.status,
        TelemetryFreshnessStatus::FailClosedInvalid
    );
    assert!(eval_failed.snapshot.is_none());

    // 9. Laboratório marcado como não implementado tentando declarar VERIFIED/PASS -> rejeitado (USF-I02)
    let mut dishonest_labs = snap.labs.clone();
    let lab19 = dishonest_labs
        .iter_mut()
        .find(|l| l.lab_id == "LAB-19")
        .expect("LAB-19 presente");
    lab19.implemented = false;
    lab19.epistemic_claim = EpistemicClaim::Verified;
    lab19.verdict = EvidenceVerdict::Pass;
    assert!(matches!(
        emit_ac_matrix_telemetry_from_observations(
            "2026-12-27T12:00:00Z",
            60,
            snap.ac_gates.clone(),
            dishonest_labs,
        ),
        Err(UsfError::EpistemicViolation { .. })
    ));
}

#[test]
fn ac_matrix_telemetry_file_roundtrip_jcs_and_fail_closed_tampering() {
    let dir = std::env::temp_dir().join(format!(
        "arkhe_usf_ac_matrix_telemetry_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let path = dir.join("usf_ac_matrix_telemetry.v1.jcs.json");

    // Arquivo ausente -> FAIL_CLOSED_MISSING
    let missing_eval = evaluate_telemetry_file(&path, "2026-12-27T12:00:10Z");
    assert_eq!(
        missing_eval.status,
        TelemetryFreshnessStatus::FailClosedMissing
    );
    assert!(missing_eval.snapshot.is_none());

    // Gravar JCS canônico e ler dentro do TTL -> VERIFIED
    let snap =
        emit_live_ac_matrix_telemetry("2026-12-27T12:00:00Z", 120).expect("emissão viva válida");
    let written = write_telemetry_snapshot_jcs(&path, &snap).expect("gravação JCS bem-sucedida");
    assert!(!written.is_empty());

    let verified_eval = evaluate_telemetry_file(&path, "2026-12-27T12:01:30Z");
    assert_eq!(verified_eval.status, TelemetryFreshnessStatus::Verified);
    assert_eq!(verified_eval.age_seconds, Some(90));
    assert_eq!(verified_eval.snapshot.as_ref(), Some(&snap));

    // Leitura após TTL -> FAIL_CLOSED_EXPIRED
    let expired_eval = evaluate_telemetry_file(&path, "2026-12-27T12:02:01Z");
    assert_eq!(
        expired_eval.status,
        TelemetryFreshnessStatus::FailClosedExpired
    );
    assert!(expired_eval.snapshot.is_none());

    // Adulteração de 1 byte no arquivo em disco -> FAIL_CLOSED_INVALID
    let mut raw = std::fs::read(&path).expect("leitura do arquivo gravado");
    let pos = raw
        .windows(4)
        .position(|w| w == b"PASS")
        .expect("ocorrência de PASS no snapshot");
    raw[pos] = b'F';
    std::fs::write(&path, &raw).expect("escrita adulterada");
    let tampered_eval = evaluate_telemetry_file(&path, "2026-12-27T12:00:30Z");
    assert_eq!(
        tampered_eval.status,
        TelemetryFreshnessStatus::FailClosedInvalid
    );
    assert!(tampered_eval.snapshot.is_none());

    let _ = std::fs::remove_dir_all(&dir);
}
