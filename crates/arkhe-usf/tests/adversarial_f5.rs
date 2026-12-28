//! Suíte de Testes Adversariais (`F5` — Seção 9 de `UNIVERSAL-SYSTEMS-FOUNDRY-CONTRACTS-v0.1`)
//! e teste E2E integrando `LAB-06` (Compiler) -> `LAB-03` (Stack VM) -> `LAB-12` (KV/WAL).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use arkhe_usf::canonical::{
    canonical_json_digest_bytes, canonical_struct_digest, canonicalize_jcs_bytes,
    canonicalize_struct, parse_closed_json, sha256_digest,
};
use arkhe_usf::contracts::{
    check_component_substitution, check_port_compatibility, ArtifactContract, BootMountMode,
    CanonicalizationMode, DependencyKind, DevMountMode, EpistemicClaim, EtcMountMode,
    EventEnvelope, EvidenceContract, EvidenceScope, EvidenceVerdict, ExecutionContract,
    ExecutionScope, FhsAccessOp, FhsAccessRequest, FhsMountPolicy, HomeMountMode, LabDependency,
    LabManifest, LifecycleRecord, LifecycleState, NetworkEgress, OptMountMode, Plane, PortContract,
    PortDirection, ResourceBudget, RootMountMode, RuntimeCycleSpec, TmpMountMode, TransportBinding,
    TrustZone, UniversalComponentContract, UsfError, VarMountMode, SCHEMA_AC_V1, SCHEMA_EC_V1,
    SCHEMA_EVC_V1, SCHEMA_EVENT_V1, SCHEMA_LAB_MANIFEST_V1, SCHEMA_PC_V1,
    SCHEMA_POLICY_DECISION_V1, SCHEMA_UCC_V1,
};
use arkhe_usf::governance::{
    invoke_component_guarded, DeterministicClock, ExecutionBroker, PolicyDecision, PolicyEngine,
    PolicyRequest, PolicyRule, PolicyVerdict, SettingsIntent,
};
use arkhe_usf::labs::{
    bytecode_schema_ref, Lab01SystemControl, Lab03StackVm, Lab06ExprCompiler, Lab12KvWalStore,
    Lab13DeviceSandbox, Lab22WorkspaceRunner, VmBudget, VmExecutionResult, PORT_TYPE_BYTECODE_V1,
};
use arkhe_usf::orchestrator::{BuildOrchestrator, PortLink};
use arkhe_usf::store::ArtifactStore;

fn sample_digest(tag: &[u8]) -> String {
    sha256_digest(tag)
}

fn sample_evc(
    evidence_id: &str,
    subject_digest: &str,
    verdict: EvidenceVerdict,
) -> EvidenceContract {
    EvidenceContract {
        schema_version: SCHEMA_EVC_V1.to_string(),
        evidence_id: evidence_id.to_string(),
        subject_artifact_digest: subject_digest.to_string(),
        scope: EvidenceScope {
            lab_id: "LAB-06".to_string(),
            environment: "ci-deterministic-sandbox".to_string(),
            constraints: vec!["no-network".to_string()],
        },
        verdict,
        check_id: "chk-f5-001".to_string(),
        artifact_refs: vec![subject_digest.to_string()],
        no_auto_generalization: true,
        observed_at_utc: "2026-12-27T12:00:00Z".to_string(),
    }
}

fn sample_event(idempotency_key: &str, payload_digest: &str, seq: u64) -> EventEnvelope {
    EventEnvelope {
        schema_version: SCHEMA_EVENT_V1.to_string(),
        event_id: format!("evt-{seq:04}"),
        idempotency_key: idempotency_key.to_string(),
        sequence_no: seq,
        causation_id: "cause-root".to_string(),
        producer_identity: "usf.pipeline.runner".to_string(),
        occurred_at_utc: "2026-12-27T12:00:00Z".to_string(),
        payload_digest: payload_digest.to_string(),
    }
}

fn default_budget() -> ResourceBudget {
    ResourceBudget {
        cpu_millicores: 200,
        memory_mib: 64,
        disk_mib: 16,
        network_egress: NetworkEgress::Deny,
    }
}

// ============================================================================
// Cenário 1: Rejeição de schema aberto (campo extra desconhecido em UCC/PC/EC/AC/EVC)
// ============================================================================
#[test]
fn scenario_01_reject_open_schema_unknown_fields() {
    let d = sample_digest(b"art-1");

    let ucc_extra = format!(
        r#"{{
            "schema_version": "{SCHEMA_UCC_V1}",
            "component_id": "usf.lab06.compiler",
            "lab_id": "LAB-06",
            "plane": "P3",
            "version": "0.1.0",
            "epistemic_claim": "IMPLEMENTED",
            "ports": [],
            "requested_permissions": [],
            "artifact_ref": "{d}",
            "unexpected_field": true
        }}"#
    );
    assert!(matches!(
        parse_closed_json::<UniversalComponentContract>(ucc_extra.as_bytes()),
        Err(UsfError::SchemaValidation { .. })
    ));

    let pc_extra = format!(
        r#"{{
            "schema_version": "{SCHEMA_PC_V1}",
            "port_id": "p1",
            "direction": "OUT",
            "port_type": "usf.bytecode.v1",
            "schema_ref": "{d}",
            "version_range": "^0.1.0",
            "extra_key": "forbidden"
        }}"#
    );
    assert!(matches!(
        parse_closed_json::<PortContract>(pc_extra.as_bytes()),
        Err(UsfError::SchemaValidation { .. })
    ));

    let ec_extra = format!(
        r#"{{
            "schema_version": "{SCHEMA_EC_V1}",
            "execution_id": "exec-1",
            "broker_id": "broker-1",
            "component_ref": "{d}",
            "trust_zone": "Z2",
            "idempotency_key": "idem-key-0123456789",
            "resource_budget": {{"cpu_millicores": 100, "memory_mib": 32, "disk_mib": 0, "network_egress": "DENY"}},
            "timeout_ms": 5000,
            "fail_closed": true,
            "rogue_flag": 42
        }}"#
    );
    assert!(matches!(
        parse_closed_json::<ExecutionContract>(ec_extra.as_bytes()),
        Err(UsfError::SchemaValidation { .. })
    ));

    let ac_extra = format!(
        r#"{{
            "schema_version": "{SCHEMA_AC_V1}",
            "artifact_id": "a1",
            "content_digest": "{d}",
            "canonicalization": "RAW_BYTES",
            "media_type": "application/octet-stream",
            "size_bytes": 10,
            "producer_component_id": "usf.lab06.compiler",
            "created_at_utc": "2026-12-27T12:00:00Z",
            "extra": "nope"
        }}"#
    );
    assert!(matches!(
        parse_closed_json::<ArtifactContract>(ac_extra.as_bytes()),
        Err(UsfError::SchemaValidation { .. })
    ));

    let evc_extra = format!(
        r#"{{
            "schema_version": "{SCHEMA_EVC_V1}",
            "evidence_id": "ev-1",
            "subject_artifact_digest": "{d}",
            "scope": {{"lab_id": "LAB-06", "environment": "ci", "constraints": []}},
            "verdict": "PASS",
            "check_id": "chk-1",
            "no_auto_generalization": true,
            "observed_at_utc": "2026-12-27T12:00:00Z",
            "extra_ev": 1
        }}"#
    );
    assert!(matches!(
        parse_closed_json::<EvidenceContract>(evc_extra.as_bytes()),
        Err(UsfError::SchemaValidation { .. })
    ));
}

// ============================================================================
// Cenário 2: Separação epistêmica (USF-I02)
// ============================================================================
#[test]
fn scenario_02_epistemic_separation_verified_requires_matching_pass_evc() {
    let art_a = sample_digest(b"artifact-a");
    let art_b = sample_digest(b"artifact-b");

    // 2a. VERIFIED com evidence_refs vazio -> rejeição
    let mut ucc = Lab06ExprCompiler::ucc(art_a.clone());
    ucc.epistemic_claim = EpistemicClaim::Verified;
    ucc.evidence_refs = Vec::new();
    assert!(matches!(
        ucc.validate(&[]),
        Err(UsfError::EpistemicViolation { .. })
    ));

    // 2b. VERIFIED com EVC FAIL para o mesmo digest -> rejeição
    ucc.evidence_refs = vec!["ev-fail".to_string()];
    let ev_fail = sample_evc("ev-fail", &art_a, EvidenceVerdict::Fail);
    assert!(matches!(
        ucc.validate(&[ev_fail]),
        Err(UsfError::EpistemicViolation { .. })
    ));

    // 2c. VERIFIED com EVC PASS para digest diferente -> rejeição
    ucc.evidence_refs = vec!["ev-other".to_string()];
    let ev_other = sample_evc("ev-other", &art_b, EvidenceVerdict::Pass);
    assert!(matches!(
        ucc.validate(&[ev_other]),
        Err(UsfError::EpistemicViolation { .. })
    ));

    // 2d. VERIFIED com EVC PASS para o mesmo artifact_ref -> aceito
    ucc.evidence_refs = vec!["ev-pass".to_string()];
    let ev_pass = sample_evc("ev-pass", &art_a, EvidenceVerdict::Pass);
    assert!(ucc.validate(&[ev_pass]).is_ok());
}

// ============================================================================
// Cenário 3: Incompatibilidade de porta (PC) bloqueia composição pré-execução
// ============================================================================
#[test]
fn scenario_03_port_incompatibility_blocks_pre_execution() {
    let schema = bytecode_schema_ref();
    let other_schema = sample_digest(b"other-schema");

    let out_port = PortContract {
        schema_version: SCHEMA_PC_V1.to_string(),
        port_id: "out_a".to_string(),
        direction: PortDirection::Out,
        port_type: PORT_TYPE_BYTECODE_V1.to_string(),
        schema_ref: schema.clone(),
        version_range: "^1.0.0".to_string(),
        transport_binding: None,
    };

    // 3a. Direções incompatíveis (OUT <-> OUT)
    let out_port_2 = PortContract {
        port_id: "out_b".to_string(),
        ..out_port.clone()
    };
    assert!(matches!(
        check_port_compatibility(&out_port, &out_port_2, true),
        Err(UsfError::PortIncompatible { .. })
    ));

    // 3b. Tipos incompatíveis
    let wrong_type = PortContract {
        port_id: "in_wrong_type".to_string(),
        direction: PortDirection::In,
        port_type: "usf.other.v1".to_string(),
        ..out_port.clone()
    };
    assert!(matches!(
        check_port_compatibility(&out_port, &wrong_type, true),
        Err(UsfError::PortIncompatible { .. })
    ));

    // 3c. Schema digest incompatível
    let wrong_schema = PortContract {
        port_id: "in_wrong_schema".to_string(),
        direction: PortDirection::In,
        schema_ref: other_schema,
        ..out_port.clone()
    };
    assert!(matches!(
        check_port_compatibility(&out_port, &wrong_schema, true),
        Err(UsfError::PortIncompatible { .. })
    ));

    // 3d. Intervalo SemVer disjunto (^1.0.0 vs ^2.0.0)
    let wrong_semver = PortContract {
        port_id: "in_wrong_semver".to_string(),
        direction: PortDirection::In,
        version_range: "^2.0.0".to_string(),
        ..out_port.clone()
    };
    assert!(matches!(
        check_port_compatibility(&out_port, &wrong_semver, true),
        Err(UsfError::PortIncompatible { .. })
    ));

    // 3e. BuildOrchestrator bloqueia composição pré-execução quando porta é incompatível
    let art = sample_digest(b"comp-art");
    let ucc_a = Lab06ExprCompiler::ucc(art.clone());
    let mut ucc_b = Lab03StackVm::ucc(art.clone());
    ucc_b.ports[0].port_type = "usf.incompatible.v9".to_string();

    let m_a = Lab06ExprCompiler::manifest(canonical_struct_digest(&ucc_a).unwrap());
    let m_b = Lab03StackVm::manifest(canonical_struct_digest(&ucc_b).unwrap());
    let orch = BuildOrchestrator::new();
    let res = orch.plan_build(
        &[m_a, m_b],
        &[ucc_a, ucc_b],
        &[],
        &BTreeMap::new(),
        &[PortLink {
            from_component: Lab06ExprCompiler::COMPONENT_ID.to_string(),
            from_port_id: "bytecode_out".to_string(),
            to_component: Lab03StackVm::COMPONENT_ID.to_string(),
            to_port_id: "bytecode_in".to_string(),
            policy_allowed: true,
        }],
    );
    assert!(matches!(res, Err(UsfError::PortIncompatible { .. })));
}

// ============================================================================
// Cenário 4: Bypass de Policy Engine (TH-12 / USF-I03 / USF-I15)
// ============================================================================
#[test]
fn scenario_04_policy_engine_bypass_and_settings_direct_mutation_denied() {
    let mut policy = PolicyEngine::new();
    let art = sample_digest(b"compiler-art");
    let ucc = Lab06ExprCompiler::ucc(art);

    // 4a. UCC.requested_permissions nunca concede privilégio por si só (sem regra -> DENY)
    let req = PolicyRequest {
        identity: "runner-a".to_string(),
        lab_id: ucc.lab_id.clone(),
        trust_zone: TrustZone::Z2,
        requested_permissions: ucc.requested_permissions.clone(),
        target_ports: vec!["bytecode_out".to_string()],
        scope: ExecutionScope::Lab,
    };
    let decision = policy.evaluate(&req).unwrap();
    assert_eq!(decision.verdict, PolicyVerdict::Deny);
    assert!(matches!(
        policy.verify_decision(&decision),
        Err(UsfError::PolicyDenied { .. })
    ));

    // 4b. Tentativa de forjar PolicyDecision adulterando veredito para ALLOW -> DENY
    let mut forged = decision.clone();
    forged.verdict = PolicyVerdict::Allow;
    assert!(matches!(
        policy.verify_decision(&forged),
        Err(UsfError::PolicyDenied { .. })
    ));

    // 4c. Mutação direta de Settings (P7) sem PolicyDecision ALLOW -> DENY (TH-12 / USF-I15)
    let intent = SettingsIntent {
        actor_identity: "ui-user".to_string(),
        setting_key: "sandbox.network_mode".to_string(),
        new_value: "allow-all".to_string(),
        trust_zone: TrustZone::Z2,
        scope: ExecutionScope::Lab,
    };
    assert!(matches!(
        policy.apply_settings_intent(&intent, None),
        Err(UsfError::PolicyDenied { .. })
    ));
    let denied_intent_decision = policy.submit_settings_intent(&intent).unwrap();
    assert_eq!(denied_intent_decision.verdict, PolicyVerdict::Deny);
    assert!(matches!(
        policy.apply_settings_intent(&intent, Some(&denied_intent_decision)),
        Err(UsfError::PolicyDenied { .. })
    ));
    assert!(policy.get_setting("sandbox.network_mode").is_none());
}

// ============================================================================
// Cenário 5: Bypass de Execution Broker (USF-I04)
// ============================================================================
#[test]
fn scenario_05_execution_broker_bypass_blocked() {
    let mut broker = ExecutionBroker::new("broker-main", "secret-key-01");
    let art = sample_digest(b"vm-art");
    let lc = LifecycleRecord::new("usf.lab03.stack-vm", &art);
    let ev = sample_event("idem-broker-bypass-001", &art, 1);

    // 5a. Execução direta sem EC -> bloqueio fail-closed
    let no_ec = invoke_component_guarded(&mut broker, None, &lc, &ev, || Ok(b"ran".to_vec()));
    assert!(matches!(no_ec, Err(UsfError::BrokerRequired { .. })));

    // 5b. Execução com EC construído externamente (sem atestação do Broker) -> bloqueio
    let forged_ec = ExecutionContract {
        schema_version: SCHEMA_EC_V1.to_string(),
        execution_id: "exec-forged".to_string(),
        broker_id: "broker-main".to_string(),
        component_ref: art.clone(),
        trust_zone: TrustZone::Z2,
        idempotency_key: "idem-broker-bypass-001".to_string(),
        resource_budget: default_budget(),
        fhs_mount_policy: FhsMountPolicy::strict_for_zone(TrustZone::Z2),
        timeout_ms: 5000,
        fail_closed: true,
        broker_attestation: Some(sample_digest(b"fake-signature")),
    };
    let forged_res = invoke_component_guarded(&mut broker, Some(&forged_ec), &lc, &ev, || {
        Ok(b"ran".to_vec())
    });
    assert!(matches!(forged_res, Err(UsfError::BrokerRequired { .. })));
}

// ============================================================================
// Cenário 6: Ciclo em G_build (USF-I07) -> ERR_BUILD_GRAPH_CYCLE
// ============================================================================
#[test]
fn scenario_06_build_graph_cycle_returns_err_build_graph_cycle() {
    let ucc_ref = sample_digest(b"ucc");
    let lab_a = LabManifest {
        schema_version: SCHEMA_LAB_MANIFEST_V1.to_string(),
        lab_id: "LAB-01".to_string(),
        name: "Lab A".to_string(),
        plane: Plane::P1,
        trust_zone: TrustZone::Z2,
        production_crypto_allowed: false,
        fhs_mount_policy: FhsMountPolicy::strict_for_zone(TrustZone::Z2),
        dependencies: vec![LabDependency {
            target_lab: "LAB-02".to_string(),
            kind: DependencyKind::H,
            version_range: "^0.1.0".to_string(),
        }],
        runtime_cycles: RuntimeCycleSpec {
            allowed: false,
            runtime_cycle_policy: None,
            startup_order: Vec::new(),
            shutdown_order: Vec::new(),
        },
        ucc_ref: ucc_ref.clone(),
    };
    let lab_b = LabManifest {
        schema_version: SCHEMA_LAB_MANIFEST_V1.to_string(),
        lab_id: "LAB-02".to_string(),
        name: "Lab B".to_string(),
        plane: Plane::P2,
        trust_zone: TrustZone::Z2,
        production_crypto_allowed: false,
        fhs_mount_policy: FhsMountPolicy::strict_for_zone(TrustZone::Z2),
        dependencies: vec![LabDependency {
            target_lab: "LAB-01".to_string(),
            kind: DependencyKind::B,
            version_range: "^0.1.0".to_string(),
        }],
        runtime_cycles: RuntimeCycleSpec {
            allowed: false,
            runtime_cycle_policy: None,
            startup_order: Vec::new(),
            shutdown_order: Vec::new(),
        },
        ucc_ref,
    };

    let orch = BuildOrchestrator::new();
    let res = orch.plan_build(&[lab_a, lab_b], &[], &[], &BTreeMap::new(), &[]);
    assert!(matches!(res, Err(UsfError::BuildGraphCycle { .. })));
    assert!(res
        .unwrap_err()
        .to_string()
        .contains("ERR_BUILD_GRAPH_CYCLE"));
}

// ============================================================================
// Cenário 7: Ciclo não declarado em runtime (USF-I08)
// ============================================================================
#[test]
fn scenario_07_undeclared_runtime_cycle_rejected_and_declared_allowed() {
    let ucc_ref = sample_digest(b"ucc-rt");
    let mut lab_a = LabManifest {
        schema_version: SCHEMA_LAB_MANIFEST_V1.to_string(),
        lab_id: "LAB-04".to_string(),
        name: "Runtime A".to_string(),
        plane: Plane::P4,
        trust_zone: TrustZone::Z2,
        production_crypto_allowed: false,
        fhs_mount_policy: FhsMountPolicy::strict_for_zone(TrustZone::Z2),
        dependencies: vec![LabDependency {
            target_lab: "LAB-05".to_string(),
            kind: DependencyKind::S,
            version_range: "^0.1.0".to_string(),
        }],
        runtime_cycles: RuntimeCycleSpec {
            allowed: false,
            runtime_cycle_policy: None,
            startup_order: Vec::new(),
            shutdown_order: Vec::new(),
        },
        ucc_ref: ucc_ref.clone(),
    };
    let mut lab_b = LabManifest {
        schema_version: SCHEMA_LAB_MANIFEST_V1.to_string(),
        lab_id: "LAB-05".to_string(),
        name: "Runtime B".to_string(),
        plane: Plane::P5,
        trust_zone: TrustZone::Z2,
        production_crypto_allowed: false,
        fhs_mount_policy: FhsMountPolicy::strict_for_zone(TrustZone::Z2),
        dependencies: vec![LabDependency {
            target_lab: "LAB-04".to_string(),
            kind: DependencyKind::S,
            version_range: "^0.1.0".to_string(),
        }],
        runtime_cycles: RuntimeCycleSpec {
            allowed: false,
            runtime_cycle_policy: None,
            startup_order: Vec::new(),
            shutdown_order: Vec::new(),
        },
        ucc_ref,
    };

    let orch = BuildOrchestrator::new();
    // 7a. Ciclo S não declarado -> rejeição fail-closed
    let res = orch.plan_build(
        &[lab_a.clone(), lab_b.clone()],
        &[],
        &[],
        &BTreeMap::new(),
        &[],
    );
    assert!(matches!(res, Err(UsfError::UndeclaredRuntimeCycle { .. })));

    // 7b. Ciclo S declarado como allowed=true mas sem startup_order/shutdown_order -> rejeição
    lab_a.runtime_cycles.allowed = true;
    lab_b.runtime_cycles.allowed = true;
    let res2 = orch.plan_build(
        &[lab_a.clone(), lab_b.clone()],
        &[],
        &[],
        &BTreeMap::new(),
        &[],
    );
    assert!(matches!(res2, Err(UsfError::UndeclaredRuntimeCycle { .. })));

    // 7c. Ciclo S com startup_order e shutdown_order explícitos -> aceito
    let startup = vec!["LAB-04".to_string(), "LAB-05".to_string()];
    let shutdown = vec!["LAB-05".to_string(), "LAB-04".to_string()];
    lab_a.runtime_cycles.startup_order = startup.clone();
    lab_a.runtime_cycles.shutdown_order = shutdown.clone();
    lab_b.runtime_cycles.startup_order = startup;
    lab_b.runtime_cycles.shutdown_order = shutdown;
    assert!(orch
        .plan_build(&[lab_a, lab_b], &[], &[], &BTreeMap::new(), &[])
        .is_ok());
}

// ============================================================================
// Cenário 8: Conflito de idempotência e replay sem efeito colateral duplicado
// ============================================================================
#[test]
fn scenario_08_idempotency_replay_and_conflict() {
    let mut policy = PolicyEngine::new();
    policy.add_rule(PolicyRule {
        identity: "runner".to_string(),
        lab_id: "LAB-06".to_string(),
        trust_zone: TrustZone::Z2,
        max_scope: ExecutionScope::Lab,
        allowed_permissions: BTreeSet::from(["artifact.write".to_string()]),
        allowed_ports: BTreeSet::from(["bytecode_out".to_string()]),
    });

    let art = sample_digest(b"compiler-bin");
    let ucc = Lab06ExprCompiler::ucc(art.clone());
    let lc = LifecycleRecord::new(&ucc.component_id, &art);
    let decision = policy
        .evaluate(&PolicyRequest {
            identity: "runner".to_string(),
            lab_id: "LAB-06".to_string(),
            trust_zone: TrustZone::Z2,
            requested_permissions: vec!["artifact.write".to_string()],
            target_ports: vec!["bytecode_out".to_string()],
            scope: ExecutionScope::Lab,
        })
        .unwrap();

    let mut broker = ExecutionBroker::new("broker-idem", "secret-idem");
    let ec = broker
        .issue_execution_contract(
            &ucc,
            &lc,
            &policy,
            &decision,
            TrustZone::Z2,
            "idem-key-unique-0001",
            default_budget(),
            10_000,
        )
        .unwrap();

    let payload_a = sample_digest(b"payload-a");
    let payload_b = sample_digest(b"payload-b");
    let mut side_effects = 0u32;

    // 1ª execução
    let out1 = broker
        .execute(
            &ec,
            &lc,
            &sample_event("idem-key-unique-0001", &payload_a, 1),
            || {
                side_effects += 1;
                Ok(b"result-a".to_vec())
            },
        )
        .unwrap();
    assert!(!out1.replayed_from_idempotency);
    assert_eq!(side_effects, 1);

    // 2ª chamada: mesma chave + mesmo payload_digest -> retorna resultado anterior sem reexecutar
    let out2 = broker
        .execute(
            &ec,
            &lc,
            &sample_event("idem-key-unique-0001", &payload_a, 2),
            || {
                side_effects += 1;
                Ok(b"should-not-run".to_vec())
            },
        )
        .unwrap();
    assert!(out2.replayed_from_idempotency);
    assert_eq!(out2.output_bytes, out1.output_bytes);
    assert_eq!(side_effects, 1);

    // 3ª chamada: mesma chave + payload_digest distinto -> ERR_IDEMPOTENCY_CONFLICT
    let conflict = broker.execute(
        &ec,
        &lc,
        &sample_event("idem-key-unique-0001", &payload_b, 3),
        || {
            side_effects += 1;
            Ok(b"conflict".to_vec())
        },
    );
    assert!(matches!(
        conflict,
        Err(UsfError::IdempotencyConflict { .. })
    ));
    assert!(conflict
        .unwrap_err()
        .to_string()
        .contains("ERR_IDEMPOTENCY_CONFLICT"));
    assert_eq!(side_effects, 1);
}

// ============================================================================
// Cenário 9: Mutação de 1 byte pós-verificação invalida LC para IMPLEMENTED
// ============================================================================
#[test]
fn scenario_09_post_verification_one_byte_mutation_invalidates_lc() {
    let original_bytes = b"let x = 10; return x + 5;";
    let mut mutated_bytes = original_bytes.to_vec();
    let idx = mutated_bytes.len() - 2;
    mutated_bytes[idx] = b'6'; // mutação de exatamente 1 byte

    let d_orig = sha256_digest(original_bytes);
    let d_mut = sha256_digest(&mutated_bytes);
    assert_ne!(d_orig, d_mut);

    let ev_pass = sample_evc("ev-09", &d_orig, EvidenceVerdict::Pass);
    let mut lc = LifecycleRecord::new("usf.lab06.expr-compiler", &d_orig);
    lc.transition(LifecycleState::Specified, None).unwrap();
    lc.transition(LifecycleState::Implemented, None).unwrap();
    lc.transition(LifecycleState::VerificationPending, None)
        .unwrap();
    lc.transition(LifecycleState::Verified, Some(&ev_pass))
        .unwrap();
    assert_eq!(lc.state, LifecycleState::Verified);

    // Mutação de 1 byte após VERIFIED -> invalidação automática para IMPLEMENTED
    let invalidated = lc.observe_artifact_digest(&d_mut);
    assert!(invalidated);
    assert_eq!(lc.state, LifecycleState::Implemented);

    // Também vale após HOMOLOGATED
    let ev_pass_mut = sample_evc("ev-09b", &d_mut, EvidenceVerdict::Pass);
    lc.transition(LifecycleState::VerificationPending, None)
        .unwrap();
    lc.transition(LifecycleState::Verified, Some(&ev_pass_mut))
        .unwrap();
    lc.transition(LifecycleState::Homologated, None).unwrap();
    assert_eq!(lc.state, LifecycleState::Homologated);

    let d_mut2 = sha256_digest(b"let x = 10; return x + 7;");
    assert!(lc.observe_artifact_digest(&d_mut2));
    assert_eq!(lc.state, LifecycleState::Implemented);
}

// ============================================================================
// Cenário 10: Bloqueio LAB-10 em produção (USF-I10)
// ============================================================================
#[test]
fn scenario_10_lab10_production_blocked() {
    // 10a. Manifesto LAB-10 com production_crypto_allowed == true -> rejeição
    let bad_manifest = LabManifest {
        schema_version: SCHEMA_LAB_MANIFEST_V1.to_string(),
        lab_id: "LAB-10".to_string(),
        name: "Educational Crypto Lab".to_string(),
        plane: Plane::P2,
        trust_zone: TrustZone::Z1,
        production_crypto_allowed: true,
        fhs_mount_policy: FhsMountPolicy::strict_for_zone(TrustZone::Z1),
        dependencies: Vec::new(),
        runtime_cycles: RuntimeCycleSpec {
            allowed: false,
            runtime_cycle_policy: None,
            startup_order: Vec::new(),
            shutdown_order: Vec::new(),
        },
        ucc_ref: sample_digest(b"lab10-ucc"),
    };
    assert!(matches!(
        bad_manifest.validate(),
        Err(UsfError::Lab10ProductionDenied { .. })
    ));

    // 10b. Mesmo com regra ampla no PolicyEngine, LAB-10 em PRODUCTION retorna DENY
    let mut policy = PolicyEngine::new();
    policy.add_rule(PolicyRule {
        identity: "admin".to_string(),
        lab_id: "LAB-10".to_string(),
        trust_zone: TrustZone::Z1,
        max_scope: ExecutionScope::Production,
        allowed_permissions: BTreeSet::from(["crypto.sign".to_string()]),
        allowed_ports: BTreeSet::new(),
    });
    let decision = policy
        .evaluate(&PolicyRequest {
            identity: "admin".to_string(),
            lab_id: "LAB-10".to_string(),
            trust_zone: TrustZone::Z1,
            requested_permissions: vec!["crypto.sign".to_string()],
            target_ports: Vec::new(),
            scope: ExecutionScope::Production,
        })
        .unwrap();
    assert_eq!(decision.verdict, PolicyVerdict::Deny);
    assert!(matches!(
        policy.verify_decision(&decision),
        Err(UsfError::Lab10ProductionDenied { .. })
    ));
}

// ============================================================================
// Cenário 11: Quarentena / Revogação em cascata (USF-I18)
// ============================================================================
#[test]
fn scenario_11_cascade_quarantine_and_revocation_blocking() {
    let art_compiler = sample_digest(b"compiler-v1");
    let art_vm = sample_digest(b"vm-v1");

    let ucc_compiler = Lab06ExprCompiler::ucc(art_compiler.clone());
    let ucc_vm = Lab03StackVm::ucc(art_vm.clone());
    let m_compiler = Lab06ExprCompiler::manifest(canonical_struct_digest(&ucc_compiler).unwrap());
    let m_vm = Lab03StackVm::manifest(canonical_struct_digest(&ucc_vm).unwrap());

    // Revoga o artefato do compilador e valida que REVOKED é irreversível
    let mut lc_art = LifecycleRecord::new(&art_compiler, &art_compiler);
    lc_art.transition(LifecycleState::Revoked, None).unwrap();
    assert!(matches!(
        lc_art.transition(LifecycleState::Implemented, None),
        Err(UsfError::LifecycleTransition { .. })
    ));

    let mut lifecycles = BTreeMap::new();
    lifecycles.insert(art_compiler.clone(), lc_art);

    let orch = BuildOrchestrator::new();
    let res = orch.plan_build(
        &[m_compiler, m_vm],
        &[ucc_compiler, ucc_vm],
        &[],
        &lifecycles,
        &[PortLink {
            from_component: Lab06ExprCompiler::COMPONENT_ID.to_string(),
            from_port_id: "bytecode_out".to_string(),
            to_component: Lab03StackVm::COMPONENT_ID.to_string(),
            to_port_id: "bytecode_in".to_string(),
            policy_allowed: true,
        }],
    );
    assert!(matches!(res, Err(UsfError::CascadeBlocked { .. })));
}

// ============================================================================
// Cenário 12: Canonicalização (USF-CANON-01) — NFC + RFC 8785 JCS + fail-closed
// ============================================================================
#[test]
fn scenario_12_canonicalization_nfc_jcs_and_fail_closed_rejections() {
    // 12a. Mesmos dados em ordem de chaves diferente e Unicode NFD vs NFC -> mesmo SHA-256
    let json_a = "{\"z\":1,\"a\":\"caf\u{00e9}\",\"nested\":{\"b\":true,\"a\":0}}";
    let json_b = "{ \"nested\": { \"a\": -0, \"b\": true }, \"a\": \"cafe\u{0301}\", \"z\": 1 }";
    let canon_a = canonicalize_jcs_bytes(json_a.as_bytes()).unwrap();
    let canon_b = canonicalize_jcs_bytes(json_b.as_bytes()).unwrap();
    assert_eq!(canon_a, canon_b);
    assert_eq!(
        canonical_json_digest_bytes(json_a.as_bytes()).unwrap(),
        canonical_json_digest_bytes(json_b.as_bytes()).unwrap()
    );

    // 12b. Bytes inválidos em UTF-8 -> falha fail-closed
    let invalid_utf8 = &[0x7b, 0x22, 0xff, 0xfe, 0x22, 0x7d];
    assert!(matches!(
        canonicalize_jcs_bytes(invalid_utf8),
        Err(UsfError::InvalidUtf8 { .. })
    ));

    // 12c. NaN / Infinity / -Infinity -> falha fail-closed
    assert!(matches!(
        canonicalize_jcs_bytes(br#"{"v":NaN}"#),
        Err(UsfError::NonFiniteNumber { .. })
    ));
    assert!(matches!(
        canonicalize_jcs_bytes(br#"{"v":Infinity}"#),
        Err(UsfError::NonFiniteNumber { .. })
    ));
    assert!(matches!(
        canonicalize_jcs_bytes(br#"{"v":-Infinity}"#),
        Err(UsfError::NonFiniteNumber { .. })
    ));

    // 12d. Chaves duplicadas (inclusive após normalização NFC) -> falha fail-closed
    assert!(matches!(
        canonicalize_jcs_bytes(br#"{"k":1,"k":2}"#),
        Err(UsfError::DuplicateKey { .. })
    ));
    let nfc_dup = "{\"caf\u{00e9}\":1,\"cafe\u{0301}\":2}";
    assert!(matches!(
        canonicalize_jcs_bytes(nfc_dup.as_bytes()),
        Err(UsfError::DuplicateKey { .. })
    ));
}

// ============================================================================
// Teste E2E: LAB-06 (Compiler) -> LAB-03 (Stack VM) -> LAB-12 (KV/WAL)
// passando por BuildOrchestrator, PolicyEngine, ExecutionBroker e ArtifactStore
// ============================================================================
#[test]
fn e2e_three_heterogeneous_labs_pipeline() {
    let mut store = ArtifactStore::new();
    let mut policy = PolicyEngine::new();
    let mut broker = ExecutionBroker::new("broker-usf-e2e", "broker-secret-e2e");

    // 1. Registrar artefatos dos 3 componentes no ArtifactStore
    let comp_art = store
        .store_payload(
            "bin-lab06",
            b"usf-lab06-compiler-v0.1.0",
            CanonicalizationMode::RawBytes,
            "application/octet-stream",
            Lab06ExprCompiler::COMPONENT_ID,
            Vec::new(),
            "2026-12-27T12:00:00Z",
        )
        .unwrap();
    let vm_art = store
        .store_payload(
            "bin-lab03",
            b"usf-lab03-stack-vm-v0.1.0",
            CanonicalizationMode::RawBytes,
            "application/octet-stream",
            Lab03StackVm::COMPONENT_ID,
            Vec::new(),
            "2026-12-27T12:00:00Z",
        )
        .unwrap();
    let kv_art = store
        .store_payload(
            "bin-lab12",
            b"usf-lab12-kv-wal-v0.1.0",
            CanonicalizationMode::RawBytes,
            "application/octet-stream",
            Lab12KvWalStore::COMPONENT_ID,
            Vec::new(),
            "2026-12-27T12:00:00Z",
        )
        .unwrap();

    let ucc_compiler = Lab06ExprCompiler::ucc(comp_art.content_digest.clone());
    let ucc_vm = Lab03StackVm::ucc(vm_art.content_digest.clone());
    let ucc_kv = Lab12KvWalStore::ucc(kv_art.content_digest.clone());

    let m_compiler = Lab06ExprCompiler::manifest(canonical_struct_digest(&ucc_compiler).unwrap());
    let m_vm = Lab03StackVm::manifest(canonical_struct_digest(&ucc_vm).unwrap());
    let m_kv = Lab12KvWalStore::manifest(canonical_struct_digest(&ucc_kv).unwrap());

    for ucc in [&ucc_compiler, &ucc_vm, &ucc_kv] {
        let mut lc = LifecycleRecord::new(&ucc.component_id, &ucc.artifact_ref);
        lc.transition(LifecycleState::Specified, None).unwrap();
        lc.transition(LifecycleState::Implemented, None).unwrap();
        store.upsert_lifecycle(lc);
    }

    // 2. Planejar build e validar grafo G_build + portas PC via BuildOrchestrator
    let orch = BuildOrchestrator::new();
    let plan = orch
        .plan_build(
            &[m_kv, m_vm, m_compiler],
            &[ucc_compiler.clone(), ucc_vm.clone(), ucc_kv.clone()],
            &[],
            store.all_lifecycles(),
            &[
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
            ],
        )
        .unwrap();

    // Ordem topológica obrigatória: LAB-06 -> LAB-03 -> LAB-12
    assert_eq!(plan.build_order, vec!["LAB-06", "LAB-03", "LAB-12"]);
    assert_eq!(plan.verified_links.len(), 2);

    // 3. Configurar regras explícitas no PolicyEngine para os 3 laboratórios
    for (lab, ports, perms) in [
        ("LAB-06", vec!["bytecode_out"], vec!["artifact.write"]),
        (
            "LAB-03",
            vec!["bytecode_in", "result_out"],
            vec!["artifact.read", "artifact.write"],
        ),
        (
            "LAB-12",
            vec!["vm_result_in", "snapshot_out"],
            vec!["artifact.read", "artifact.write"],
        ),
    ] {
        policy.add_rule(PolicyRule {
            identity: "usf-e2e-runner".to_string(),
            lab_id: lab.to_string(),
            trust_zone: TrustZone::Z2,
            max_scope: ExecutionScope::Lab,
            allowed_permissions: perms.into_iter().map(String::from).collect(),
            allowed_ports: ports.into_iter().map(String::from).collect(),
        });
    }

    // 4. Estágio 1: Executar LAB-06 (Compiler) sob EC emitido pelo ExecutionBroker
    let source_code = "let a = 6; let b = (a + 4) * 3; return b - 2;";
    let pd_06 = policy
        .evaluate(&PolicyRequest {
            identity: "usf-e2e-runner".to_string(),
            lab_id: "LAB-06".to_string(),
            trust_zone: TrustZone::Z2,
            requested_permissions: vec!["artifact.write".to_string()],
            target_ports: vec!["bytecode_out".to_string()],
            scope: ExecutionScope::Lab,
        })
        .unwrap();
    let lc_06 = store.lifecycle(&ucc_compiler.component_id).unwrap().clone();
    let ec_06 = broker
        .issue_execution_contract(
            &ucc_compiler,
            &lc_06,
            &policy,
            &pd_06,
            TrustZone::Z2,
            "idem-e2e-stage-lab06",
            default_budget(),
            5_000,
        )
        .unwrap();
    let ev_06 = sample_event(
        "idem-e2e-stage-lab06",
        &sha256_digest(source_code.as_bytes()),
        1,
    );

    let mut bytecode_ac: Option<ArtifactContract> = None;
    let out_06 = invoke_component_guarded(&mut broker, Some(&ec_06), &lc_06, &ev_06, || {
        let ac = Lab06ExprCompiler::compile_to_store(
            source_code,
            &mut store,
            "art-e2e-bytecode",
            "2026-12-27T12:00:01Z",
        )?;
        let digest = ac.content_digest.clone();
        bytecode_ac = Some(ac);
        Ok(digest.into_bytes())
    })
    .unwrap();
    let bytecode_digest = String::from_utf8(out_06.output_bytes).unwrap();
    assert_eq!(bytecode_digest, bytecode_ac.unwrap().content_digest);

    // 5. Estágio 2: Executar LAB-03 (Stack VM) consumindo o bytecode do ArtifactStore
    let pd_03 = policy
        .evaluate(&PolicyRequest {
            identity: "usf-e2e-runner".to_string(),
            lab_id: "LAB-03".to_string(),
            trust_zone: TrustZone::Z2,
            requested_permissions: vec!["artifact.read".to_string(), "artifact.write".to_string()],
            target_ports: vec!["bytecode_in".to_string(), "result_out".to_string()],
            scope: ExecutionScope::Lab,
        })
        .unwrap();
    let lc_03 = store.lifecycle(&ucc_vm.component_id).unwrap().clone();
    let ec_03 = broker
        .issue_execution_contract(
            &ucc_vm,
            &lc_03,
            &policy,
            &pd_03,
            TrustZone::Z2,
            "idem-e2e-stage-lab03",
            default_budget(),
            5_000,
        )
        .unwrap();
    let ev_03 = sample_event("idem-e2e-stage-lab03", &bytecode_digest, 2);

    let mut vm_result_digest = String::new();
    invoke_component_guarded(&mut broker, Some(&ec_03), &lc_03, &ev_03, || {
        let (res, ac) = Lab03StackVm::execute_from_store(
            &mut store,
            &bytecode_digest,
            VmBudget::default(),
            "art-e2e-vm-result",
            "2026-12-27T12:00:02Z",
        )?;
        // (6 + 4) * 3 - 2 = 28
        assert_eq!(res.final_value, 28);
        vm_result_digest = ac.content_digest.clone();
        Ok(ac.content_digest.into_bytes())
    })
    .unwrap();

    // 6. Estágio 3: Executar LAB-12 (KV/WAL) consumindo o resultado da VM e persistindo snapshot
    let pd_12 = policy
        .evaluate(&PolicyRequest {
            identity: "usf-e2e-runner".to_string(),
            lab_id: "LAB-12".to_string(),
            trust_zone: TrustZone::Z2,
            requested_permissions: vec!["artifact.read".to_string(), "artifact.write".to_string()],
            target_ports: vec!["vm_result_in".to_string(), "snapshot_out".to_string()],
            scope: ExecutionScope::Lab,
        })
        .unwrap();
    let lc_12 = store.lifecycle(&ucc_kv.component_id).unwrap().clone();
    let ec_12 = broker
        .issue_execution_contract(
            &ucc_kv,
            &lc_12,
            &policy,
            &pd_12,
            TrustZone::Z2,
            "idem-e2e-stage-lab12",
            default_budget(),
            5_000,
        )
        .unwrap();
    let ev_12 = sample_event("idem-e2e-stage-lab12", &vm_result_digest, 3);

    let mut kv_engine = Lab12KvWalStore::new();
    let mut snapshot_digest = String::new();
    invoke_component_guarded(&mut broker, Some(&ec_12), &lc_12, &ev_12, || {
        let (snap, ac) = kv_engine.ingest_vm_result_from_store(
            &mut store,
            "pipeline/run-001",
            &vm_result_digest,
            "art-e2e-kv-snapshot",
            "2026-12-27T12:00:03Z",
        )?;
        assert_eq!(snap.wal_length, 1);
        snapshot_digest = ac.content_digest.clone();
        Ok(ac.content_digest.into_bytes())
    })
    .unwrap();

    // 7. Consultar KV/WAL, verificar integridade da cadeia WAL e replay determinístico
    let persisted_raw = kv_engine.get("pipeline/run-001").unwrap();
    let persisted_vm_res: VmExecutionResult = parse_closed_json(persisted_raw.as_bytes()).unwrap();
    assert_eq!(persisted_vm_res.final_value, 28);
    assert_eq!(persisted_vm_res.bytecode_digest, bytecode_digest);
    assert_eq!(kv_engine.replay_from_wal().unwrap().len(), 1);

    // 8. Verificar integridade no ArtifactStore (incluindo detecção fail-closed de adulteração)
    assert!(store.get(&snapshot_digest).is_ok());
    assert!(store.tamper_bytes_for_test(&snapshot_digest, 0));
    assert!(matches!(
        store.get(&snapshot_digest),
        Err(UsfError::ArtifactIntegrity { .. })
    ));
}

fn issue_lab_ec(
    broker: &mut ExecutionBroker,
    policy: &mut PolicyEngine,
    ucc: &UniversalComponentContract,
    trust_zone: TrustZone,
    fhs_policy: FhsMountPolicy,
    idem_key: &str,
) -> (ExecutionContract, LifecycleRecord) {
    policy.add_rule(PolicyRule {
        identity: "fhs-test-runner".to_string(),
        lab_id: ucc.lab_id.clone(),
        trust_zone,
        max_scope: ExecutionScope::Lab,
        allowed_permissions: ucc.requested_permissions.iter().cloned().collect(),
        allowed_ports: ucc.ports.iter().map(|p| p.port_id.clone()).collect(),
    });
    let decision = policy
        .evaluate(&PolicyRequest {
            identity: "fhs-test-runner".to_string(),
            lab_id: ucc.lab_id.clone(),
            trust_zone,
            requested_permissions: ucc.requested_permissions.clone(),
            target_ports: ucc.ports.iter().map(|p| p.port_id.clone()).collect(),
            scope: ExecutionScope::Lab,
        })
        .unwrap();
    let lc = LifecycleRecord::new(&ucc.component_id, &ucc.artifact_ref);
    let ec = broker
        .issue_execution_contract_with_fhs_policy(
            ucc,
            &lc,
            policy,
            &decision,
            trust_zone,
            idem_key,
            default_budget(),
            fhs_policy,
            5_000,
        )
        .unwrap();
    (ec, lc)
}

// ============================================================================
// Cenário 13: FhsMountPolicy — schema fechado, traversal `..`, caminhos não
// cobertos, modos inválidos e integridade da atestação do EC
// ============================================================================
#[test]
fn scenario_13_fhs_schema_closed_traversal_and_uncovered_paths_denied() {
    // 13a. Campo extra desconhecido em FhsMountPolicy -> rejeição fail-closed
    let policy_extra_json = r#"{
        "boot": "DENY",
        "etc": "RO_SETTINGS_INTENT_ONLY",
        "opt": "RO_ARTIFACT_DIGEST",
        "var": "RW_ZONE_SCOPED",
        "tmp": "RW_EPHEMERAL_NOEXEC",
        "home": "DENY",
        "root": "DENY",
        "dev": "DENY",
        "bound_trust_zone": "Z2",
        "unknown_mount": "RW"
    }"#;
    assert!(matches!(
        parse_closed_json::<FhsMountPolicy>(policy_extra_json.as_bytes()),
        Err(UsfError::SchemaValidation { .. })
    ));

    // 13b. Modo inválido para /root (apenas DENY é fechado no enum) -> rejeição
    let root_allow_json = r#"{
        "boot": "DENY",
        "etc": "RO_SETTINGS_INTENT_ONLY",
        "opt": "RO_ARTIFACT_DIGEST",
        "var": "RW_ZONE_SCOPED",
        "tmp": "RW_EPHEMERAL_NOEXEC",
        "home": "DENY",
        "root": "RW_FULL",
        "dev": "DENY",
        "bound_trust_zone": "Z2"
    }"#;
    assert!(matches!(
        parse_closed_json::<FhsMountPolicy>(root_allow_json.as_bytes()),
        Err(UsfError::SchemaValidation { .. })
    ));

    // 13c. Allowlist de /dev contendo dispositivo bruto fora da allowlist mínima -> rejeição
    let bad_dev_policy = FhsMountPolicy {
        boot: BootMountMode::Deny,
        etc: EtcMountMode::RoSettingsIntentOnly,
        opt: OptMountMode::RoArtifactDigest,
        var: VarMountMode::RwZoneScoped,
        tmp: TmpMountMode::RwEphemeralNoexec,
        home: HomeMountMode::Deny,
        root: RootMountMode::Deny,
        dev: DevMountMode::AllowlistMinimal,
        dev_allowlist: vec!["/dev/sda".to_string()],
        dev_authorized_zones: vec![TrustZone::Z3],
        bound_trust_zone: TrustZone::Z3,
        fhs_compatibility_matrix: Default::default(),
    };
    assert!(matches!(
        bad_dev_policy.validate(TrustZone::Z3),
        Err(UsfError::SchemaValidation { .. })
    ));

    // 13d. Divergência entre bound_trust_zone e TrustZone do LabManifest -> rejeição
    let mut bad_manifest = Lab12KvWalStore::manifest(sample_digest(b"ucc-lab12"));
    bad_manifest.fhs_mount_policy.bound_trust_zone = TrustZone::Z3;
    assert!(matches!(
        bad_manifest.validate(),
        Err(UsfError::SchemaValidation { .. })
    ));

    // 13e. Traversal `..`, `.`, `//`, caminho relativo e caminhos fora do FHS coberto
    let policy = Lab01SystemControl::fhs_mount_policy();
    for bad_path in [
        "/tmp/../etc/shadow",
        "/var/z1/./../z2/secret",
        "/boot/..",
        "/dev//null",
        "etc/passwd",
        "/",
        "/proc/self/mem",
        "/sys/kernel/security",
        "/usr/bin/sh",
        "/tmp/file\0bad",
    ] {
        let req = FhsAccessRequest {
            path: bad_path.to_string(),
            operation: FhsAccessOp::Read,
            actor_is_root: false,
            caller_zone: TrustZone::Z1,
            artifact_digest: Some(sample_digest(b"art")),
        };
        assert!(
            matches!(
                policy.check_access(&req, false),
                Err(UsfError::FhsMountDenied { .. })
            ),
            "caminho '{bad_path}' deveria ser negado fail-closed"
        );
    }

    // 13f. Adulteração de EC.fhs_mount_policy após emissão pelo Broker -> ERR_BROKER_REQUIRED
    let mut broker = ExecutionBroker::new("broker-fhs-13", "secret-fhs-13");
    let mut pe = PolicyEngine::new();
    let ucc = Lab12KvWalStore::ucc(sample_digest(b"lab12-bin"));
    let (mut ec, _) = issue_lab_ec(
        &mut broker,
        &mut pe,
        &ucc,
        TrustZone::Z2,
        Lab12KvWalStore::fhs_mount_policy(),
        "idem-fhs-tamper-0013",
    );
    ec.fhs_mount_policy.home = HomeMountMode::RwNonRoot;
    let probe = FhsAccessRequest {
        path: "/home/user/data".to_string(),
        operation: FhsAccessOp::Read,
        actor_is_root: false,
        caller_zone: TrustZone::Z2,
        artifact_digest: None,
    };
    assert!(matches!(
        broker.authorize_fhs_access(&ec, &pe, &probe, None),
        Err(UsfError::BrokerRequired { .. })
    ));
}

// ============================================================================
// Cenário 14: /boot — escrita/mutação sempre negada e RO_DIGEST_VERIFIED
// ============================================================================
#[test]
fn scenario_14_fhs_boot_mutation_denied_and_ro_digest_verified_enforced() {
    let mut broker = ExecutionBroker::new("broker-fhs-14", "secret-fhs-14");
    let mut pe = PolicyEngine::new();

    let ucc_01 = Lab01SystemControl::ucc(sample_digest(b"lab01-bin"));
    let (ec_01, _) = issue_lab_ec(
        &mut broker,
        &mut pe,
        &ucc_01,
        TrustZone::Z1,
        Lab01SystemControl::fhs_mount_policy(),
        "idem-fhs-boot-lab01",
    );

    // 14a. Escrita, execução e DeviceIo em /boot sempre rejeitados sob RO_DIGEST_VERIFIED
    for op in [
        FhsAccessOp::Write,
        FhsAccessOp::Execute,
        FhsAccessOp::DeviceIo,
    ] {
        let req = FhsAccessRequest {
            path: "/boot/vmlinuz-arkhe".to_string(),
            operation: op,
            actor_is_root: false,
            caller_zone: TrustZone::Z1,
            artifact_digest: Some(sample_digest(b"kernel-img")),
        };
        assert!(matches!(
            Lab01SystemControl::execute_fhs_op_guarded(&broker, &ec_01, &pe, &req, None),
            Err(UsfError::FhsMountDenied { .. })
        ));
    }

    // 14b. Leitura em /boot sem digest SHA-256 válido -> rejeitada fail-closed
    assert!(matches!(
        Lab01SystemControl::read_boot_verified(&broker, &ec_01, &pe, "/boot/vmlinuz-arkhe", None),
        Err(UsfError::FhsMountDenied { .. })
    ));
    assert!(matches!(
        Lab01SystemControl::read_boot_verified(
            &broker,
            &ec_01,
            &pe,
            "/boot/vmlinuz-arkhe",
            Some("not-a-sha256".to_string()),
        ),
        Err(UsfError::FhsMountDenied { .. })
    ));

    // 14c. Leitura em /boot com digest SHA-256 válido em LAB-01 -> permitida
    assert!(Lab01SystemControl::read_boot_verified(
        &broker,
        &ec_01,
        &pe,
        "/boot/vmlinuz-arkhe",
        Some(sample_digest(b"kernel-img")),
    )
    .is_ok());

    // 14d. Em LAB-12 (/boot = DENY), até leitura com digest válido é rejeitada
    let ucc_12 = Lab12KvWalStore::ucc(sample_digest(b"lab12-bin"));
    let (ec_12, _) = issue_lab_ec(
        &mut broker,
        &mut pe,
        &ucc_12,
        TrustZone::Z2,
        Lab12KvWalStore::fhs_mount_policy(),
        "idem-fhs-boot-lab12",
    );
    let boot_read_12 = FhsAccessRequest {
        path: "/boot/vmlinuz-arkhe".to_string(),
        operation: FhsAccessOp::Read,
        actor_is_root: false,
        caller_zone: TrustZone::Z2,
        artifact_digest: Some(sample_digest(b"kernel-img")),
    };
    assert!(matches!(
        broker.authorize_fhs_access(&ec_12, &pe, &boot_read_12, None),
        Err(UsfError::FhsMountDenied { .. })
    ));
}

// ============================================================================
// Cenário 15: /etc — escrita direta negada vs. SettingsIntent aprovado
// ============================================================================
#[test]
fn scenario_15_fhs_etc_direct_write_denied_and_settings_intent_required() {
    let mut broker = ExecutionBroker::new("broker-fhs-15", "secret-fhs-15");
    let mut pe = PolicyEngine::new();

    let ucc_01 = Lab01SystemControl::ucc(sample_digest(b"lab01-etc-bin"));
    let (ec_01, _) = issue_lab_ec(
        &mut broker,
        &mut pe,
        &ucc_01,
        TrustZone::Z1,
        Lab01SystemControl::fhs_mount_policy(),
        "idem-fhs-etc-lab01",
    );

    // 15a. Escrita direta em /etc sem SettingsIntent -> negada fail-closed
    assert!(matches!(
        Lab01SystemControl::write_etc_setting_guarded(
            &broker,
            &ec_01,
            &mut pe,
            "/etc/network.dns",
            None,
        ),
        Err(UsfError::FhsMountDenied { .. })
    ));
    assert!(pe.get_setting("network.dns").is_none());

    // 15b. SettingsIntent negado pelo PolicyEngine -> negado
    let intent = SettingsIntent {
        actor_identity: "sys-operator".to_string(),
        setting_key: "network.dns".to_string(),
        new_value: "1.1.1.1".to_string(),
        trust_zone: TrustZone::Z1,
        scope: ExecutionScope::Lab,
    };
    let denied_dec = pe.submit_settings_intent(&intent).unwrap();
    assert_eq!(denied_dec.verdict, PolicyVerdict::Deny);
    assert!(matches!(
        Lab01SystemControl::write_etc_setting_guarded(
            &broker,
            &ec_01,
            &mut pe,
            "/etc/network.dns",
            Some((&intent, &denied_dec)),
        ),
        Err(UsfError::FhsMountDenied { .. })
    ));

    // 15c. PolicyDecision forjada (veredito adulterado para ALLOW) -> negada
    let mut forged_dec = denied_dec.clone();
    forged_dec.verdict = PolicyVerdict::Allow;
    assert!(matches!(
        Lab01SystemControl::write_etc_setting_guarded(
            &broker,
            &ec_01,
            &mut pe,
            "/etc/network.dns",
            Some((&intent, &forged_dec)),
        ),
        Err(UsfError::FhsMountDenied { .. })
    ));

    // 15d. Regra explícita no PolicyEngine aprova SettingsIntent, mas alvo /etc divergente falha
    pe.add_rule(PolicyRule {
        identity: "sys-operator".to_string(),
        lab_id: "LAB-01".to_string(),
        trust_zone: TrustZone::Z1,
        max_scope: ExecutionScope::Lab,
        allowed_permissions: BTreeSet::from(["settings.write:network.dns".to_string()]),
        allowed_ports: BTreeSet::new(),
    });
    let approved_dec = pe.submit_settings_intent(&intent).unwrap();
    assert_eq!(approved_dec.verdict, PolicyVerdict::Allow);

    assert!(matches!(
        Lab01SystemControl::write_etc_setting_guarded(
            &broker,
            &ec_01,
            &mut pe,
            "/etc/shadow",
            Some((&intent, &approved_dec)),
        ),
        Err(UsfError::FhsMountDenied { .. })
    ));

    // 15e. Escrita em /etc/network.dns com SettingsIntent aprovado correspondente -> aceita
    assert!(Lab01SystemControl::write_etc_setting_guarded(
        &broker,
        &ec_01,
        &mut pe,
        "/etc/network.dns",
        Some((&intent, &approved_dec)),
    )
    .is_ok());
    assert_eq!(pe.get_setting("network.dns"), Some("1.1.1.1"));
}

// ============================================================================
// Cenário 16: /root sempre negado e /dev restrito a ALLOWLIST_MINIMAL + zona
// ============================================================================
#[test]
fn scenario_16_fhs_root_always_denied_and_dev_allowlist_zone_enforced() {
    let mut broker = ExecutionBroker::new("broker-fhs-16", "secret-fhs-16");
    let mut pe = PolicyEngine::new();

    let ucc_13 = Lab13DeviceSandbox::ucc(sample_digest(b"lab13-bin"));
    let (ec_13, _) = issue_lab_ec(
        &mut broker,
        &mut pe,
        &ucc_13,
        TrustZone::Z3,
        Lab13DeviceSandbox::fhs_mount_policy(),
        "idem-fhs-dev-lab13",
    );

    // 16a. /root sempre negado para todas as operações, mesmo com actor_is_root = true
    for is_root in [false, true] {
        for op in [
            FhsAccessOp::Read,
            FhsAccessOp::Write,
            FhsAccessOp::Execute,
            FhsAccessOp::DeviceIo,
        ] {
            let req = FhsAccessRequest {
                path: "/root/.ssh/authorized_keys".to_string(),
                operation: op,
                actor_is_root: is_root,
                caller_zone: TrustZone::Z3,
                artifact_digest: None,
            };
            assert!(matches!(
                Lab13DeviceSandbox::access_fhs_guarded(&broker, &ec_13, &pe, &req),
                Err(UsfError::FhsMountDenied { .. })
            ));
        }
    }

    // 16b. Dispositivos fora da allowlist mínima (/dev/sda, /dev/mem, /dev/tty0) -> negados
    for raw_dev in ["/dev/sda", "/dev/mem", "/dev/tty0", "/dev/kmsg"] {
        let req = FhsAccessRequest {
            path: raw_dev.to_string(),
            operation: FhsAccessOp::DeviceIo,
            actor_is_root: false,
            caller_zone: TrustZone::Z3,
            artifact_digest: None,
        };
        assert!(matches!(
            Lab13DeviceSandbox::access_fhs_guarded(&broker, &ec_13, &pe, &req),
            Err(UsfError::FhsMountDenied { .. })
        ));
    }

    // 16c. Zona não autorizada tentando acessar /dev/null -> negado
    let wrong_zone_dev = FhsAccessRequest {
        path: "/dev/null".to_string(),
        operation: FhsAccessOp::DeviceIo,
        actor_is_root: false,
        caller_zone: TrustZone::Z2,
        artifact_digest: None,
    };
    assert!(matches!(
        Lab13DeviceSandbox::access_fhs_guarded(&broker, &ec_13, &pe, &wrong_zone_dev),
        Err(UsfError::FhsMountDenied { .. })
    ));

    // 16d. Execução em /dev/null -> negada; DeviceIo/Read em /dev/null na zona Z3 -> permitidos
    let exec_dev = FhsAccessRequest {
        path: "/dev/null".to_string(),
        operation: FhsAccessOp::Execute,
        actor_is_root: false,
        caller_zone: TrustZone::Z3,
        artifact_digest: None,
    };
    assert!(matches!(
        Lab13DeviceSandbox::access_fhs_guarded(&broker, &ec_13, &pe, &exec_dev),
        Err(UsfError::FhsMountDenied { .. })
    ));

    let ok_dev = FhsAccessRequest {
        path: "/dev/urandom".to_string(),
        operation: FhsAccessOp::Read,
        actor_is_root: false,
        caller_zone: TrustZone::Z3,
        artifact_digest: None,
    };
    assert!(Lab13DeviceSandbox::access_fhs_guarded(&broker, &ec_13, &pe, &ok_dev).is_ok());

    // 16e. Em LAB-22 (/dev = DENY), até /dev/null é negado
    let ucc_22 = Lab22WorkspaceRunner::ucc(sample_digest(b"lab22-bin"));
    let (ec_22, _) = issue_lab_ec(
        &mut broker,
        &mut pe,
        &ucc_22,
        TrustZone::Z4,
        Lab22WorkspaceRunner::fhs_mount_policy(),
        "idem-fhs-dev-lab22",
    );
    let dev_in_lab22 = FhsAccessRequest {
        path: "/dev/null".to_string(),
        operation: FhsAccessOp::Read,
        actor_is_root: false,
        caller_zone: TrustZone::Z4,
        artifact_digest: None,
    };
    assert!(matches!(
        Lab22WorkspaceRunner::execute_workspace_op_guarded(&broker, &ec_22, &pe, &dev_in_lab22),
        Err(UsfError::FhsMountDenied { .. })
    ));
}

// ============================================================================
// Cenário 17: /tmp (noexec), /opt (RO_ARTIFACT_DIGEST), /var (cross-zone/RO)
// e /home (NON_ROOT / DENY) + bloqueio pré-execução no ExecutionBroker
// ============================================================================
#[test]
fn scenario_17_fhs_tmp_noexec_opt_digest_var_zone_and_home_non_root_enforced() {
    let mut broker = ExecutionBroker::new("broker-fhs-17", "secret-fhs-17");
    let mut pe = PolicyEngine::new();

    // LAB-12 (Z2: /var RW_ZONE_SCOPED, /home DENY)
    let ucc_12 = Lab12KvWalStore::ucc(sample_digest(b"lab12-var-bin"));
    let (ec_12, lc_12) = issue_lab_ec(
        &mut broker,
        &mut pe,
        &ucc_12,
        TrustZone::Z2,
        Lab12KvWalStore::fhs_mount_policy(),
        "idem-fhs-s17-lab12",
    );

    // 17a. /var cross-zone em LAB-12 bloqueia gravação no WAL fail-closed
    let mut kv = Lab12KvWalStore::new();
    assert!(matches!(
        kv.put_guarded_fhs(
            &broker,
            &ec_12,
            &pe,
            "/var/z3/lab12/wal.log",
            "k1",
            r#"{"v":1}"#
        ),
        Err(UsfError::FhsMountDenied { .. })
    ));
    assert!(matches!(
        kv.put_guarded_fhs(&broker, &ec_12, &pe, "/var/wal.log", "k1", r#"{"v":1}"#),
        Err(UsfError::FhsMountDenied { .. })
    ));
    assert!(kv.get("k1").is_none());
    // Caminho na zona correta (/var/z2/...) -> aceito
    assert!(kv
        .put_guarded_fhs(
            &broker,
            &ec_12,
            &pe,
            "/var/z2/lab12/wal.log",
            "k1",
            r#"{"v":1}"#
        )
        .is_ok());
    assert_eq!(kv.get("k1"), Some(r#"{"v":1}"#));

    // LAB-22 (Z4: /var RO_ONLY, /home RW_NON_ROOT, /tmp RW_EPHEMERAL_NOEXEC, /opt RO_ARTIFACT_DIGEST)
    let ucc_22 = Lab22WorkspaceRunner::ucc(sample_digest(b"lab22-ws-bin"));
    let (ec_22, _) = issue_lab_ec(
        &mut broker,
        &mut pe,
        &ucc_22,
        TrustZone::Z4,
        Lab22WorkspaceRunner::fhs_mount_policy(),
        "idem-fhs-s17-lab22",
    );

    // 17b. /tmp noexec: Execute bloqueado, Write permitido
    let tmp_exec = FhsAccessRequest {
        path: "/tmp/dropper.sh".to_string(),
        operation: FhsAccessOp::Execute,
        actor_is_root: false,
        caller_zone: TrustZone::Z4,
        artifact_digest: None,
    };
    assert!(matches!(
        Lab22WorkspaceRunner::execute_workspace_op_guarded(&broker, &ec_22, &pe, &tmp_exec),
        Err(UsfError::FhsMountDenied { .. })
    ));
    let tmp_write = FhsAccessRequest {
        path: "/tmp/scratch.txt".to_string(),
        operation: FhsAccessOp::Write,
        actor_is_root: false,
        caller_zone: TrustZone::Z4,
        artifact_digest: None,
    };
    assert!(
        Lab22WorkspaceRunner::execute_workspace_op_guarded(&broker, &ec_22, &pe, &tmp_write)
            .is_ok()
    );

    // 17c. /opt RO_ARTIFACT_DIGEST: Write negado, Read sem digest negado, Read com digest aceito
    let opt_write = FhsAccessRequest {
        path: "/opt/tool/bin".to_string(),
        operation: FhsAccessOp::Write,
        actor_is_root: false,
        caller_zone: TrustZone::Z4,
        artifact_digest: Some(sample_digest(b"tool-bin")),
    };
    assert!(matches!(
        Lab22WorkspaceRunner::execute_workspace_op_guarded(&broker, &ec_22, &pe, &opt_write),
        Err(UsfError::FhsMountDenied { .. })
    ));
    let opt_no_digest = FhsAccessRequest {
        path: "/opt/tool/bin".to_string(),
        operation: FhsAccessOp::Read,
        actor_is_root: false,
        caller_zone: TrustZone::Z4,
        artifact_digest: None,
    };
    assert!(matches!(
        Lab22WorkspaceRunner::execute_workspace_op_guarded(&broker, &ec_22, &pe, &opt_no_digest),
        Err(UsfError::FhsMountDenied { .. })
    ));
    let opt_ok = FhsAccessRequest {
        path: "/opt/tool/bin".to_string(),
        operation: FhsAccessOp::Read,
        actor_is_root: false,
        caller_zone: TrustZone::Z4,
        artifact_digest: Some(sample_digest(b"tool-bin")),
    };
    assert!(
        Lab22WorkspaceRunner::execute_workspace_op_guarded(&broker, &ec_22, &pe, &opt_ok).is_ok()
    );

    // 17d. /var RO_ONLY em LAB-22: Write negado, Read na zona Z4 aceito
    let var_ro_write = FhsAccessRequest {
        path: "/var/z4/cache.bin".to_string(),
        operation: FhsAccessOp::Write,
        actor_is_root: false,
        caller_zone: TrustZone::Z4,
        artifact_digest: None,
    };
    assert!(matches!(
        Lab22WorkspaceRunner::execute_workspace_op_guarded(&broker, &ec_22, &pe, &var_ro_write),
        Err(UsfError::FhsMountDenied { .. })
    ));
    let var_ro_read = FhsAccessRequest {
        path: "/var/z4/cache.bin".to_string(),
        operation: FhsAccessOp::Read,
        actor_is_root: false,
        caller_zone: TrustZone::Z4,
        artifact_digest: None,
    };
    assert!(
        Lab22WorkspaceRunner::execute_workspace_op_guarded(&broker, &ec_22, &pe, &var_ro_read)
            .is_ok()
    );

    // 17e. /home RW_NON_ROOT (LAB-22), RO_NON_ROOT (LAB-13) e DENY (LAB-12):
    // acesso como root é sempre negado
    let home_root = FhsAccessRequest {
        path: "/home/dev/project.rs".to_string(),
        operation: FhsAccessOp::Read,
        actor_is_root: true,
        caller_zone: TrustZone::Z4,
        artifact_digest: None,
    };
    assert!(matches!(
        Lab22WorkspaceRunner::execute_workspace_op_guarded(&broker, &ec_22, &pe, &home_root),
        Err(UsfError::FhsMountDenied { .. })
    ));
    let home_non_root_rw = FhsAccessRequest {
        path: "/home/dev/project.rs".to_string(),
        operation: FhsAccessOp::Write,
        actor_is_root: false,
        caller_zone: TrustZone::Z4,
        artifact_digest: None,
    };
    assert!(Lab22WorkspaceRunner::execute_workspace_op_guarded(
        &broker,
        &ec_22,
        &pe,
        &home_non_root_rw
    )
    .is_ok());

    let ucc_13 = Lab13DeviceSandbox::ucc(sample_digest(b"lab13-home-bin"));
    let (ec_13, _) = issue_lab_ec(
        &mut broker,
        &mut pe,
        &ucc_13,
        TrustZone::Z3,
        Lab13DeviceSandbox::fhs_mount_policy(),
        "idem-fhs-s17-lab13",
    );
    let home_ro_write = FhsAccessRequest {
        path: "/home/dev/config.toml".to_string(),
        operation: FhsAccessOp::Write,
        actor_is_root: false,
        caller_zone: TrustZone::Z3,
        artifact_digest: None,
    };
    assert!(matches!(
        Lab13DeviceSandbox::access_fhs_guarded(&broker, &ec_13, &pe, &home_ro_write),
        Err(UsfError::FhsMountDenied { .. })
    ));
    let home_deny_lab12 = FhsAccessRequest {
        path: "/home/dev/notes.txt".to_string(),
        operation: FhsAccessOp::Read,
        actor_is_root: false,
        caller_zone: TrustZone::Z2,
        artifact_digest: None,
    };
    assert!(matches!(
        broker.authorize_fhs_access(&ec_12, &pe, &home_deny_lab12, None),
        Err(UsfError::FhsMountDenied { .. })
    ));

    // 17f. ExecutionBroker::execute_with_fhs_checks bloqueia o executor antes de qualquer efeito colateral
    let ev_12 = sample_event("idem-fhs-s17-lab12", &sample_digest(b"payload-12"), 1);
    let mut side_effects = 0u32;
    let blocked = broker.execute_with_fhs_checks(
        &ec_12,
        &lc_12,
        &ev_12,
        &pe,
        &[FhsAccessRequest {
            path: "/tmp/evil.bin".to_string(),
            operation: FhsAccessOp::Execute,
            actor_is_root: false,
            caller_zone: TrustZone::Z2,
            artifact_digest: None,
        }],
        None,
        || {
            side_effects += 1;
            Ok(b"should-never-run".to_vec())
        },
    );
    assert!(matches!(blocked, Err(UsfError::FhsMountDenied { .. })));
    assert_eq!(side_effects, 0);
}

// ============================================================================
// Testes Consumidores — Fechamento de PolicyDecision (9/9) e FhsMountPolicy
// ============================================================================
#[test]
fn test_policy_decision_rejects_unknown_fields_and_wrong_schema_version() {
    let mut policy = PolicyEngine::new();
    policy.add_rule(PolicyRule {
        identity: "runner-closed".to_string(),
        lab_id: "LAB-06".to_string(),
        trust_zone: TrustZone::Z2,
        max_scope: ExecutionScope::Lab,
        allowed_permissions: BTreeSet::from(["artifact.write".to_string()]),
        allowed_ports: BTreeSet::from(["bytecode_out".to_string()]),
    });

    let req = PolicyRequest {
        identity: "runner-closed".to_string(),
        lab_id: "LAB-06".to_string(),
        trust_zone: TrustZone::Z2,
        requested_permissions: vec!["artifact.write".to_string()],
        target_ports: vec!["bytecode_out".to_string()],
        scope: ExecutionScope::Lab,
    };
    let decision = policy.evaluate(&req).unwrap();
    assert_eq!(decision.schema_version, SCHEMA_POLICY_DECISION_V1);
    assert!(decision.validate().is_ok());
    assert!(policy.verify_decision(&decision).is_ok());

    // Round-trip canônico fechado funciona sem perda
    let serialized = canonicalize_struct(&decision).unwrap();
    let parsed: PolicyDecision = parse_closed_json(serialized.as_bytes()).unwrap();
    assert_eq!(parsed, decision);
    assert!(policy.verify_decision(&parsed).is_ok());

    // 1. Campo desconhecido em PolicyDecision -> rejeição fail-closed (deny_unknown_fields)
    let pd_extra = format!(
        r#"{{
            "schema_version": "{SCHEMA_POLICY_DECISION_V1}",
            "decision_id": "pd-000001",
            "identity": "runner-closed",
            "lab_id": "LAB-06",
            "trust_zone": "Z2",
            "scope": "LAB",
            "verdict": "ALLOW",
            "granted_permissions": ["artifact.write"],
            "reason": "ok",
            "decision_digest": "{}",
            "rogue_override": true
        }}"#,
        decision.decision_digest
    );
    assert!(matches!(
        parse_closed_json::<PolicyDecision>(pd_extra.as_bytes()),
        Err(UsfError::SchemaValidation { .. })
    ));

    // 2. Campo desconhecido em PolicyRequest -> rejeição fail-closed
    let req_extra = r#"{
        "identity": "runner-closed",
        "lab_id": "LAB-06",
        "trust_zone": "Z2",
        "requested_permissions": ["artifact.write"],
        "target_ports": ["bytecode_out"],
        "scope": "LAB",
        "bypass_policy": true
    }"#;
    assert!(matches!(
        parse_closed_json::<PolicyRequest>(req_extra.as_bytes()),
        Err(UsfError::SchemaValidation { .. })
    ));

    // 3. Campo desconhecido em SettingsIntent -> rejeição fail-closed
    let intent_extra = r#"{
        "actor_identity": "sys-operator",
        "setting_key": "network.dns",
        "new_value": "1.1.1.1",
        "trust_zone": "Z1",
        "scope": "LAB",
        "force_direct_write": true
    }"#;
    assert!(matches!(
        parse_closed_json::<SettingsIntent>(intent_extra.as_bytes()),
        Err(UsfError::SchemaValidation { .. })
    ));

    // 4. PolicyDecision sem schema_version -> rejeição fail-closed na desserialização
    let mut missing_version_val = serde_json::to_value(&decision).unwrap();
    missing_version_val
        .as_object_mut()
        .unwrap()
        .remove("schema_version");
    let missing_version_bytes = serde_json::to_vec(&missing_version_val).unwrap();
    assert!(matches!(
        parse_closed_json::<PolicyDecision>(&missing_version_bytes),
        Err(UsfError::SchemaValidation { .. })
    ));

    // 5. PolicyDecision com schema_version inválida -> rejeição fail-closed na desserialização
    let mut wrong_version_val = serde_json::to_value(&decision).unwrap();
    wrong_version_val.as_object_mut().unwrap().insert(
        "schema_version".to_string(),
        serde_json::json!("usf.contract.policy-decision.v2"),
    );
    let wrong_version_bytes = serde_json::to_vec(&wrong_version_val).unwrap();
    assert!(matches!(
        parse_closed_json::<PolicyDecision>(&wrong_version_bytes),
        Err(UsfError::SchemaValidation { .. })
    ));

    // 6. schema_version incorreto em PolicyDecision em memória -> rejeitado por validate() e verify_decision()
    let mut wrong_version = decision.clone();
    wrong_version.schema_version = "usf.contract.policy-decision.v0".to_string();
    assert!(matches!(
        wrong_version.validate(),
        Err(UsfError::SchemaValidation { .. })
    ));
    assert!(matches!(
        policy.verify_decision(&wrong_version),
        Err(UsfError::SchemaValidation { .. })
    ));
}

// ============================================================================
// Cenário 19: Monotonicidade estrita de EventEnvelope.sequence_no no ExecutionBroker
// ============================================================================
#[test]
fn scenario_19_execution_broker_strict_monotonic_sequence_no() {
    let mut broker = ExecutionBroker::new("broker-seq-19", "secret-seq-19");
    let mut pe = PolicyEngine::new();
    let ucc = Lab06ExprCompiler::ucc(sample_digest(b"lab06-seq-bin"));

    let (ec1, lc1) = issue_lab_ec(
        &mut broker,
        &mut pe,
        &ucc,
        TrustZone::Z2,
        Lab06ExprCompiler::manifest(sample_digest(b"ucc-06")).fhs_mount_policy,
        "idem-seq-stream-0001",
    );
    let payload = sample_digest(b"payload-seq");
    let mut executions = 0u32;

    // 19a. sequence_no == 0 -> rejeitado fail-closed antes do executor
    let err_zero = broker.execute(
        &ec1,
        &lc1,
        &sample_event("idem-seq-stream-0001", &payload, 0),
        || {
            executions += 1;
            Ok(b"should-not-run".to_vec())
        },
    );
    assert!(matches!(
        err_zero,
        Err(UsfError::NonMonotonicSequence { .. })
    ));
    assert_eq!(executions, 0);

    // 19b. sequence_no == 1 -> aceito
    let ok1 = broker
        .execute(
            &ec1,
            &lc1,
            &sample_event("idem-seq-stream-0001", &payload, 1),
            || {
                executions += 1;
                Ok(b"ok-1".to_vec())
            },
        )
        .unwrap();
    assert!(!ok1.replayed_from_idempotency);
    assert_eq!(executions, 1);

    // 19c. sequence_no repetido (1 novamente) -> rejeitado fail-closed
    let err_rep = broker.execute(
        &ec1,
        &lc1,
        &sample_event("idem-seq-stream-0001", &payload, 1),
        || {
            executions += 1;
            Ok(b"should-not-run".to_vec())
        },
    );
    assert!(matches!(
        err_rep,
        Err(UsfError::NonMonotonicSequence { .. })
    ));
    assert_eq!(executions, 1);

    // 19d. sequence_no == 3 -> aceito (replay idempotente com sequência crescente)
    let ok3 = broker
        .execute(
            &ec1,
            &lc1,
            &sample_event("idem-seq-stream-0001", &payload, 3),
            || {
                executions += 1;
                Ok(b"should-not-run".to_vec())
            },
        )
        .unwrap();
    assert!(ok3.replayed_from_idempotency);
    assert_eq!(executions, 1);

    // 19e. sequence_no regressivo (2 < 3) e zerado fora de ordem (0 < 3) -> rejeitados
    for bad_seq in [2u64, 0u64, 3u64] {
        let res = broker.execute(
            &ec1,
            &lc1,
            &sample_event("idem-seq-stream-0001", &payload, bad_seq),
            || Ok(b"nope".to_vec()),
        );
        assert!(
            matches!(res, Err(UsfError::NonMonotonicSequence { .. })),
            "sequence_no={bad_seq} deveria falhar fechado após sequence_no=3"
        );
    }

    // 19f. Novo stream de execução (ec2) mantém sua própria sequência monotônica iniciando em 1
    let (ec2, lc2) = issue_lab_ec(
        &mut broker,
        &mut pe,
        &ucc,
        TrustZone::Z2,
        Lab06ExprCompiler::manifest(sample_digest(b"ucc-06b")).fhs_mount_policy,
        "idem-seq-stream-0002",
    );
    assert!(broker
        .execute(
            &ec2,
            &lc2,
            &sample_event("idem-seq-stream-0002", &payload, 1),
            || Ok(b"stream-2-ok".to_vec()),
        )
        .is_ok());
}

// ============================================================================
// Cenário 20: USF-I16 — Bloqueio fail-closed de substituição incompatível por PC
// ============================================================================
#[test]
fn scenario_20_usf_i16_incompatible_component_substitution_blocked() {
    let existing = Lab03StackVm::ucc(sample_digest(b"vm-v1"));
    let orch = BuildOrchestrator::new();
    let broker = ExecutionBroker::new("broker-i16", "secret-i16");
    let mut pe = PolicyEngine::new();

    pe.add_rule(PolicyRule {
        identity: "release-bot".to_string(),
        lab_id: Lab03StackVm::LAB_ID.to_string(),
        trust_zone: TrustZone::Z2,
        max_scope: ExecutionScope::Lab,
        allowed_permissions: BTreeSet::from(["component.substitute".to_string()]),
        allowed_ports: BTreeSet::new(),
    });
    let allow_dec = pe
        .evaluate(&PolicyRequest {
            identity: "release-bot".to_string(),
            lab_id: Lab03StackVm::LAB_ID.to_string(),
            trust_zone: TrustZone::Z2,
            requested_permissions: vec!["component.substitute".to_string()],
            target_ports: Vec::new(),
            scope: ExecutionScope::Lab,
        })
        .unwrap();
    let deny_dec = pe
        .evaluate(&PolicyRequest {
            identity: "unauthorized-bot".to_string(),
            lab_id: Lab03StackVm::LAB_ID.to_string(),
            trust_zone: TrustZone::Z2,
            requested_permissions: vec!["component.substitute".to_string()],
            target_ports: Vec::new(),
            scope: ExecutionScope::Lab,
        })
        .unwrap();

    // 20a. Remoção de porta obrigatória -> ERR_PORT_INCOMPATIBLE
    let mut dropped_port = Lab03StackVm::ucc(sample_digest(b"vm-v2-dropped"));
    dropped_port.ports.pop();
    assert!(matches!(
        check_component_substitution(&existing, &dropped_port, &[]),
        Err(UsfError::PortIncompatible { .. })
    ));
    assert!(matches!(
        broker.verify_component_substitution(&existing, &dropped_port, &pe, &allow_dec, &[]),
        Err(UsfError::PortIncompatible { .. })
    ));

    // 20b. Alteração de port_type -> ERR_PORT_INCOMPATIBLE
    let mut wrong_type = Lab03StackVm::ucc(sample_digest(b"vm-v2-type"));
    wrong_type.ports[0].port_type = "usf.bytecode.v2".to_string();
    assert!(matches!(
        orch.validate_component_substitution(&existing, &wrong_type, &[], &BTreeMap::new()),
        Err(UsfError::PortIncompatible { .. })
    ));

    // 20c. Alteração de schema_ref -> ERR_PORT_INCOMPATIBLE
    let mut wrong_schema = Lab03StackVm::ucc(sample_digest(b"vm-v2-schema"));
    wrong_schema.ports[0].schema_ref = sample_digest(b"divergent-schema");
    assert!(matches!(
        broker.verify_component_substitution(&existing, &wrong_schema, &pe, &allow_dec, &[]),
        Err(UsfError::PortIncompatible { .. })
    ));

    // 20d. Direção incompatível (In -> Out) -> ERR_PORT_INCOMPATIBLE
    let mut wrong_dir = Lab03StackVm::ucc(sample_digest(b"vm-v2-dir"));
    wrong_dir.ports[0].direction = PortDirection::Out;
    assert!(matches!(
        check_component_substitution(&existing, &wrong_dir, &[]),
        Err(UsfError::PortIncompatible { .. })
    ));

    // 20e. Intervalo SemVer disjunto (^0.1.0 vs ^2.0.0) -> ERR_PORT_INCOMPATIBLE
    let mut wrong_semver = Lab03StackVm::ucc(sample_digest(b"vm-v2-semver"));
    wrong_semver.ports[0].version_range = "^2.0.0".to_string();
    assert!(matches!(
        check_component_substitution(&existing, &wrong_semver, &[]),
        Err(UsfError::PortIncompatible { .. })
    ));

    // 20f. Alteração de transport_binding -> ERR_PORT_INCOMPATIBLE
    let mut wrong_transport = Lab03StackVm::ucc(sample_digest(b"vm-v2-transport"));
    wrong_transport.ports[0].transport_binding = Some(TransportBinding::Grpc);
    assert!(matches!(
        check_component_substitution(&existing, &wrong_transport, &[]),
        Err(UsfError::PortIncompatible { .. })
    ));

    // 20g. Substituto compatível mas com PolicyDecision DENY -> ERR_POLICY_DENIED
    let compatible = Lab03StackVm::ucc(sample_digest(b"vm-v2-ok"));
    assert!(matches!(
        broker.verify_component_substitution(&existing, &compatible, &pe, &deny_dec, &[]),
        Err(UsfError::PolicyDenied { .. })
    ));

    // 20h. Substituto compatível com PolicyDecision ALLOW -> aceito
    assert!(broker
        .verify_component_substitution(&existing, &compatible, &pe, &allow_dec, &[])
        .is_ok());
    assert!(orch
        .validate_component_substitution(&existing, &compatible, &[], &BTreeMap::new())
        .is_ok());
}

// ============================================================================
// Cenário 21: Endurecimento de Lab12KvWalStore::put contra path traversal
// ============================================================================
#[test]
fn scenario_21_lab12_kv_wal_put_rejects_path_traversal_and_invalid_keys() {
    let mut kv = Lab12KvWalStore::new();
    let invalid_keys = [
        "",
        "   ",
        "/",
        "/etc/passwd",
        "/pipeline/run-001",
        "pipeline/run-001/",
        "..",
        "../secret",
        "pipeline/../secret",
        "pipeline/..",
        ".",
        "./pipeline",
        "pipeline/.",
        "pipeline\\secret",
        "..\\secret",
        "pipeline\0evil",
        "pipeline//run-001",
        "pipeline/ /run-001",
        "pipeline\nrun",
    ];

    for bad_key in invalid_keys {
        assert!(
            matches!(
                kv.put(bad_key, r#"{"v":1}"#),
                Err(UsfError::SchemaValidation { .. })
            ),
            "chave inválida '{bad_key}' deveria ser rejeitada fail-closed por Lab12KvWalStore::put"
        );
    }
    assert!(kv.replay_from_wal().unwrap().is_empty());

    // Chave relativa normalizada válida continua aceita
    assert!(kv.put("pipeline/run-002", r#"{"v":2}"#).is_ok());
    assert_eq!(kv.get("pipeline/run-002"), Some(r#"{"v":2}"#));
}

#[test]
fn test_fhs_mount_policy_fail_closed_blocks_root_and_tmp_exec() {
    // 1. JSON tentando permitir /root, /tmp com exec ou /etc gravável -> rejeitado fail-closed
    let root_allowed_json = r#"{
        "boot": "DENY",
        "etc": "RO_SETTINGS_INTENT_ONLY",
        "opt": "RO_ARTIFACT_DIGEST",
        "var": "RW_ZONE_SCOPED",
        "tmp": "RW_EPHEMERAL_NOEXEC",
        "home": "DENY",
        "root": "RW",
        "dev": "DENY",
        "bound_trust_zone": "Z2"
    }"#;
    assert!(matches!(
        parse_closed_json::<FhsMountPolicy>(root_allowed_json.as_bytes()),
        Err(UsfError::SchemaValidation { .. })
    ));

    let tmp_exec_json = r#"{
        "boot": "DENY",
        "etc": "RO_SETTINGS_INTENT_ONLY",
        "opt": "RO_ARTIFACT_DIGEST",
        "var": "RW_ZONE_SCOPED",
        "tmp": "RW_EPHEMERAL_EXEC",
        "home": "DENY",
        "root": "DENY",
        "dev": "DENY",
        "bound_trust_zone": "Z2"
    }"#;
    assert!(matches!(
        parse_closed_json::<FhsMountPolicy>(tmp_exec_json.as_bytes()),
        Err(UsfError::SchemaValidation { .. })
    ));

    let etc_rw_json = r#"{
        "boot": "DENY",
        "etc": "RW_DIRECT",
        "opt": "RO_ARTIFACT_DIGEST",
        "var": "RW_ZONE_SCOPED",
        "tmp": "RW_EPHEMERAL_NOEXEC",
        "home": "DENY",
        "root": "DENY",
        "dev": "DENY",
        "bound_trust_zone": "Z2"
    }"#;
    assert!(matches!(
        parse_closed_json::<FhsMountPolicy>(etc_rw_json.as_bytes()),
        Err(UsfError::SchemaValidation { .. })
    ));

    // 2. Manifestos LAB-06, LAB-03 e LAB-12 validam FhsMountPolicy fail-closed
    for mut manifest in [
        Lab06ExprCompiler::manifest(sample_digest(b"ucc-lab06-fhs")),
        Lab03StackVm::manifest(sample_digest(b"ucc-lab03-fhs")),
        Lab12KvWalStore::manifest(sample_digest(b"ucc-lab12-fhs")),
    ] {
        assert!(manifest.validate().is_ok());
        manifest.fhs_mount_policy.bound_trust_zone = TrustZone::Z6;
        assert!(matches!(
            manifest.validate(),
            Err(UsfError::SchemaValidation { .. })
        ));
    }

    // 3. ExecutionBroker bloqueia /root, /tmp Execute e /etc Write direto antes de executar
    let mut broker = ExecutionBroker::new("broker-fhs-consumer", "secret-fhs-consumer");
    let mut pe = PolicyEngine::new();
    let ucc_06 = Lab06ExprCompiler::ucc(sample_digest(b"lab06-fhs-bin"));
    let (ec_06, lc_06) = issue_lab_ec(
        &mut broker,
        &mut pe,
        &ucc_06,
        TrustZone::Z2,
        FhsMountPolicy::strict_for_zone(TrustZone::Z2),
        "idem-fhs-consumer-lab06",
    );
    let ev = sample_event("idem-fhs-consumer-lab06", &sample_digest(b"payload-06"), 1);

    let mut side_effects = 0u32;
    for forbidden_req in [
        FhsAccessRequest {
            path: "/root/.bashrc".to_string(),
            operation: FhsAccessOp::Read,
            actor_is_root: true,
            caller_zone: TrustZone::Z2,
            artifact_digest: None,
        },
        FhsAccessRequest {
            path: "/tmp/payload.bin".to_string(),
            operation: FhsAccessOp::Execute,
            actor_is_root: false,
            caller_zone: TrustZone::Z2,
            artifact_digest: None,
        },
        FhsAccessRequest {
            path: "/etc/passwd".to_string(),
            operation: FhsAccessOp::Write,
            actor_is_root: false,
            caller_zone: TrustZone::Z2,
            artifact_digest: None,
        },
    ] {
        let res = broker.execute_with_fhs_checks(
            &ec_06,
            &lc_06,
            &ev,
            &pe,
            &[forbidden_req],
            None,
            || {
                side_effects += 1;
                Ok(b"must-not-run".to_vec())
            },
        );
        assert!(matches!(res, Err(UsfError::FhsMountDenied { .. })));
    }
    assert_eq!(side_effects, 0);

    // 4. ExecutionBroker::execute rejeita EC com FhsMountPolicy adulterada (fail-closed)
    let mut tampered_ec = ec_06;
    tampered_ec.fhs_mount_policy.bound_trust_zone = TrustZone::Z5;
    let tampered_res = broker.execute(&tampered_ec, &lc_06, &ev, || {
        side_effects += 1;
        Ok(b"must-not-run".to_vec())
    });
    assert!(matches!(
        tampered_res,
        Err(UsfError::SchemaValidation { .. })
    ));
    assert_eq!(side_effects, 0);
}

// ============================================================================
// Cenário 22: Enforcement fail-closed de ec.timeout_ms no ExecutionBroker
// ============================================================================
#[test]
fn scenario_22_execution_broker_enforces_timeout_ms_fail_closed() {
    let clock = DeterministicClock::new(1_000);
    let mut broker = ExecutionBroker::with_clock(
        "broker-timeout-22",
        "secret-timeout-22",
        Arc::new(clock.clone()),
    );

    let mut policy = PolicyEngine::new();
    policy.add_rule(PolicyRule {
        identity: "runner".to_string(),
        lab_id: "LAB-06".to_string(),
        trust_zone: TrustZone::Z2,
        max_scope: ExecutionScope::Lab,
        allowed_permissions: BTreeSet::from(["artifact.write".to_string()]),
        allowed_ports: BTreeSet::from(["bytecode_out".to_string()]),
    });

    let art = sample_digest(b"compiler-timeout-bin");
    let ucc = Lab06ExprCompiler::ucc(art.clone());
    let lc = LifecycleRecord::new(&ucc.component_id, &art);
    let decision = policy
        .evaluate(&PolicyRequest {
            identity: "runner".to_string(),
            lab_id: "LAB-06".to_string(),
            trust_zone: TrustZone::Z2,
            requested_permissions: vec!["artifact.write".to_string()],
            target_ports: vec!["bytecode_out".to_string()],
            scope: ExecutionScope::Lab,
        })
        .unwrap();

    let ec = broker
        .issue_execution_contract(
            &ucc,
            &lc,
            &policy,
            &decision,
            TrustZone::Z2,
            "idem-timeout-scenario-22",
            default_budget(),
            250,
        )
        .unwrap();

    let payload_digest = sample_digest(b"timeout-payload");
    let ev1 = sample_event("idem-timeout-scenario-22", &payload_digest, 1);

    // 1. Execução que excede ec.timeout_ms (251ms > 250ms) -> ERR_EXECUTION_TIMEOUT fail-closed
    let clock_over = clock.clone();
    let timed_out = broker.execute(&ec, &lc, &ev1, move || {
        clock_over.advance_ms(251);
        Ok(b"stale-output-must-be-discarded".to_vec())
    });
    assert!(matches!(
        timed_out,
        Err(UsfError::ExecutionTimeout {
            timeout_ms: 250,
            elapsed_ms: 251,
            ..
        })
    ));
    assert!(timed_out
        .unwrap_err()
        .to_string()
        .contains("ERR_EXECUTION_TIMEOUT"));

    // 2. Relógio regressivo (não monotônico) também falha fechado sem gravar idempotência
    let clock_back = clock.clone();
    let regressed = broker.execute(&ec, &lc, &ev1, move || {
        clock_back.set_ms(500);
        Ok(b"non-monotonic-clock".to_vec())
    });
    assert!(matches!(regressed, Err(UsfError::ExecutionFailed { .. })));

    // 3. Como timeout e regressão não gravam no IdempotencyLedger nem avançam sequence_no,
    // uma nova tentativa com o mesmo sequence_no=1 concluindo no limite exato (250ms) é aceita
    let clock_exact = clock.clone();
    let ok_outcome = broker
        .execute(&ec, &lc, &ev1, move || {
            clock_exact.advance_ms(250);
            Ok(b"within-timeout-output".to_vec())
        })
        .expect("execução exatamente em ec.timeout_ms (250ms) deve ser aceita");
    assert!(!ok_outcome.replayed_from_idempotency);
    assert_eq!(ok_outcome.output_bytes, b"within-timeout-output");
}
