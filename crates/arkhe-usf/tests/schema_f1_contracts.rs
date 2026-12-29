//! Testes de contrato para o catálogo fechado completo (`9/9`) de JSON Schemas
//! Draft 2020-12 da Universal Systems Foundry:
//! `UCC`, `PC`, `EC`, `AC`, `EVC`, `PolicyDecision`, `LifecycleTransition`,
//! `EventEnvelope` e `LabManifest`.
//!
//! Valida especificamente:
//! - presença dos 9 schemas fechados (`additionalProperties: false`) na raiz e em subobjetos;
//! - cláusulas `if/then` (`USF-I02` em `UCC` e `LifecycleTransition`, `USF-I10` em `LabManifest`);
//! - resolução determinística offline de `$ref` (`PC` em `UCC.ports.items` e
//!   `FhsMountPolicy` em `LabManifest.fhs_mount_policy`);
//! - paridade entre os campos serializados pelos structs Rust e os 9 schemas USF.

use std::collections::BTreeSet;

use arkhe_usf::canonical::{
    canonical_jcs_string, canonical_json_digest_bytes, canonicalize_jcs_bytes,
    parse_strict_json_value, sha256_digest, sha256_jcs_hex,
};
use arkhe_usf::contracts::{
    canonical_lab_domain, validate_lab_domain, ArtifactContract, CanonicalizationMode,
    DependencyKind, EpistemicClaim, EventEnvelope, EvidenceContract, EvidenceScope,
    EvidenceVerdict, ExecutionContract, ExecutionScope, FhsMountPolicy, LabDependency, LabManifest,
    LifecycleState, LifecycleTransition, NetworkEgress, Plane, PortContract, PortDirection,
    ResourceBudget, RuntimeCycleSpec, TransportBinding, TrustZone, UniversalComponentContract,
    UsfError, CANONICAL_LAB_CATALOG, SCHEMA_AC_V1, SCHEMA_EC_V1, SCHEMA_EVC_V1, SCHEMA_EVENT_V1,
    SCHEMA_LAB_MANIFEST_V1, SCHEMA_LIFECYCLE_TRANSITION_V1, SCHEMA_PC_V1,
    SCHEMA_POLICY_DECISION_V1, SCHEMA_UCC_V1,
};
use arkhe_usf::governance::{PolicyDecision, PolicyVerdict};
use arkhe_usf::labs_f7::Lab21NetProtocol;
use arkhe_usf::schemas::{
    collect_schema_refs, find_f1_schema_by_version, parse_f1_schema, resolve_f1_schema_ref,
    verify_f1_schema_catalog, F1_SCHEMAS, JSON_SCHEMA_DRAFT_2020_12,
};
use arkhe_usf::{ExecutionObservationState, MutationOperationState, PrincipalId, PrincipalType};
use serde_json::Value;

#[test]
fn f1_catalog_contains_all_nine_closed_schemas() {
    assert_eq!(F1_SCHEMAS.len(), 9);
    let versions: BTreeSet<&str> = F1_SCHEMAS.iter().map(|e| e.schema_version).collect();
    let expected: BTreeSet<&str> = [
        SCHEMA_UCC_V1,
        SCHEMA_PC_V1,
        SCHEMA_EC_V1,
        SCHEMA_AC_V1,
        SCHEMA_EVC_V1,
        SCHEMA_POLICY_DECISION_V1,
        SCHEMA_LIFECYCLE_TRANSITION_V1,
        SCHEMA_EVENT_V1,
        SCHEMA_LAB_MANIFEST_V1,
    ]
    .into_iter()
    .collect();
    assert_eq!(versions, expected);

    for version in &expected {
        let entry = find_f1_schema_by_version(version)
            .unwrap_or_else(|| panic!("schema '{version}' deve estar presente no catálogo 9/9"));
        let parsed = parse_f1_schema(entry).expect("JSON Schema deve ser JSON válido");
        assert_eq!(
            parsed.get("$schema").and_then(Value::as_str),
            Some(JSON_SCHEMA_DRAFT_2020_12)
        );
        assert_eq!(
            parsed.get("additionalProperties").and_then(Value::as_bool),
            Some(false),
            "schema '{}' deve ser fechado (additionalProperties: false)",
            entry.filename
        );
    }

    verify_f1_schema_catalog().expect("catálogo 9/9 deve ser estruturalmente válido");
}

#[test]
fn ucc_schema_declares_if_then_clause_for_usf_i02() {
    let ucc_entry = find_f1_schema_by_version(SCHEMA_UCC_V1).expect("schema UCC presente");
    let schema = parse_f1_schema(ucc_entry).expect("JSON válido");

    assert_eq!(
        schema.get("$schema").and_then(Value::as_str),
        Some(JSON_SCHEMA_DRAFT_2020_12)
    );
    assert_eq!(
        schema.pointer("/if/properties/epistemic_claim/const"),
        Some(&Value::String("VERIFIED".to_string()))
    );
    assert_eq!(
        schema.pointer("/if/required"),
        Some(&serde_json::json!(["epistemic_claim"]))
    );
    assert_eq!(
        schema.pointer("/then/required"),
        Some(&serde_json::json!(["evidence_refs"]))
    );
    assert_eq!(
        schema.pointer("/then/properties/evidence_refs/minItems"),
        Some(&serde_json::json!(1))
    );
}

#[test]
fn ucc_ports_items_ref_resolves_to_pc_schema() {
    let ucc_entry = find_f1_schema_by_version(SCHEMA_UCC_V1).expect("schema UCC presente");
    let pc_entry = find_f1_schema_by_version(SCHEMA_PC_V1).expect("schema PC presente");
    let ucc_schema = parse_f1_schema(ucc_entry).expect("JSON válido");

    let pc_ref = ucc_schema
        .pointer("/properties/ports/items/$ref")
        .and_then(Value::as_str)
        .expect("UCC.properties.ports.items.$ref deve existir");
    assert_eq!(pc_ref, pc_entry.filename);

    let resolved = resolve_f1_schema_ref(ucc_entry.id, pc_ref)
        .expect("$ref de PC em UCC deve resolver localmente");
    assert_eq!(resolved.schema_version, SCHEMA_PC_V1);
    assert_eq!(resolved.id, pc_entry.id);

    // LabManifest.fhs_mount_policy.$ref resolve offline para FhsMountPolicy em EC
    let manifest_entry =
        find_f1_schema_by_version(SCHEMA_LAB_MANIFEST_V1).expect("schema LabManifest presente");
    let ec_entry = find_f1_schema_by_version(SCHEMA_EC_V1).expect("schema EC presente");
    let manifest_schema = parse_f1_schema(manifest_entry).expect("JSON válido");
    let fhs_ref = manifest_schema
        .pointer("/properties/fhs_mount_policy/$ref")
        .and_then(Value::as_str)
        .expect("LabManifest.properties.fhs_mount_policy.$ref deve existir");
    assert_eq!(
        fhs_ref,
        "usf.contract.ec.v1.schema.json#/properties/fhs_mount_policy"
    );
    let resolved_ec = resolve_f1_schema_ref(manifest_entry.id, fhs_ref)
        .expect("$ref offline de FhsMountPolicy em LabManifest deve resolver para EC");
    assert_eq!(resolved_ec.schema_version, SCHEMA_EC_V1);
    assert_eq!(resolved_ec.id, ec_entry.id);

    // Nenhum $ref quebrado em qualquer um dos 9 schemas
    for entry in &F1_SCHEMAS {
        let parsed = parse_f1_schema(entry).expect("JSON válido");
        let mut refs = Vec::new();
        collect_schema_refs(&parsed, &mut refs);
        for reference in refs {
            assert!(
                resolve_f1_schema_ref(entry.id, &reference).is_ok(),
                "$ref não resolvido '{reference}' em '{}'",
                entry.filename
            );
        }
    }

    // $ref desconhecido ou fragmento JSON Pointer inexistente falha fechado
    assert!(resolve_f1_schema_ref(ucc_entry.id, "usf.contract.unknown.v1.schema.json").is_err());
    assert!(resolve_f1_schema_ref(
        manifest_entry.id,
        "usf.contract.ec.v1.schema.json#/properties/does_not_exist"
    )
    .is_err());
}

#[test]
fn nested_objects_enforce_closed_schemas_and_fail_closed_constants() {
    let ec_schema =
        parse_f1_schema(find_f1_schema_by_version(SCHEMA_EC_V1).unwrap()).expect("JSON válido");
    assert_eq!(
        ec_schema.pointer("/properties/resource_budget/additionalProperties"),
        Some(&Value::Bool(false))
    );
    assert_eq!(
        ec_schema.pointer("/properties/fhs_mount_policy/additionalProperties"),
        Some(&Value::Bool(false))
    );
    assert_eq!(
        ec_schema.pointer("/properties/fhs_mount_policy/properties/root/const"),
        Some(&Value::String("DENY".to_string()))
    );
    assert_eq!(
        ec_schema.pointer("/properties/fail_closed/const"),
        Some(&Value::Bool(true))
    );

    let evc_schema =
        parse_f1_schema(find_f1_schema_by_version(SCHEMA_EVC_V1).unwrap()).expect("JSON válido");
    assert_eq!(
        evc_schema.pointer("/properties/scope/additionalProperties"),
        Some(&Value::Bool(false))
    );
    assert_eq!(
        evc_schema.pointer("/properties/no_auto_generalization/const"),
        Some(&Value::Bool(true))
    );

    let lc_schema =
        parse_f1_schema(find_f1_schema_by_version(SCHEMA_LIFECYCLE_TRANSITION_V1).unwrap())
            .expect("JSON válido");
    assert_eq!(
        lc_schema.pointer("/if/properties/to_state/const"),
        Some(&Value::String("VERIFIED".to_string()))
    );
    assert_eq!(
        lc_schema.pointer("/then/required"),
        Some(&serde_json::json!(["evidence_ref"]))
    );

    let manifest_schema =
        parse_f1_schema(find_f1_schema_by_version(SCHEMA_LAB_MANIFEST_V1).unwrap())
            .expect("JSON válido");
    assert_eq!(
        manifest_schema.pointer("/properties/dependencies/items/additionalProperties"),
        Some(&Value::Bool(false))
    );
    assert_eq!(
        manifest_schema.pointer("/properties/runtime_cycles/additionalProperties"),
        Some(&Value::Bool(false))
    );
    assert_eq!(
        manifest_schema.pointer("/if/properties/lab_id/const"),
        Some(&Value::String("LAB-10".to_string()))
    );
    assert_eq!(
        manifest_schema.pointer("/then/properties/production_crypto_allowed/const"),
        Some(&Value::Bool(false))
    );
}

#[test]
fn rust_structs_match_schema_properties() {
    let digest = sha256_digest(b"f1-schema-parity");

    let pc = PortContract {
        schema_version: SCHEMA_PC_V1.to_string(),
        port_id: "bytecode_out".to_string(),
        direction: PortDirection::Out,
        port_type: "usf.bytecode.v1".to_string(),
        schema_ref: digest.clone(),
        version_range: "^0.1.0".to_string(),
        transport_binding: Some(TransportBinding::InProcessIpc),
    };
    let ucc = UniversalComponentContract {
        schema_version: SCHEMA_UCC_V1.to_string(),
        component_id: "usf.lab06.expr-compiler".to_string(),
        lab_id: "LAB-06".to_string(),
        plane: Plane::P3,
        version: "0.1.0".to_string(),
        epistemic_claim: EpistemicClaim::Verified,
        ports: vec![pc.clone()],
        requested_permissions: vec!["artifact.write".to_string()],
        artifact_ref: digest.clone(),
        policy_decision_ref: Some(digest.clone()),
        evidence_refs: vec!["ev-001".to_string()],
    };
    let ec = ExecutionContract {
        schema_version: SCHEMA_EC_V1.to_string(),
        execution_id: "exec-001".to_string(),
        broker_id: "broker-local".to_string(),
        component_ref: digest.clone(),
        trust_zone: TrustZone::Z2,
        idempotency_key: "idem-key-0123456789".to_string(),
        resource_budget: ResourceBudget {
            cpu_millicores: 200,
            memory_mib: 64,
            disk_mib: 16,
            network_egress: NetworkEgress::Deny,
        },
        fhs_mount_policy: FhsMountPolicy::strict_for_zone(TrustZone::Z2),
        timeout_ms: 5_000,
        fail_closed: true,
        broker_attestation: Some("broker-sig-v1".to_string()),
    };
    let ac = ArtifactContract {
        schema_version: SCHEMA_AC_V1.to_string(),
        artifact_id: "art-001".to_string(),
        content_digest: digest.clone(),
        canonicalization: CanonicalizationMode::Utf8NfcRfc8785Jcs,
        media_type: "application/json".to_string(),
        size_bytes: 128,
        producer_component_id: "usf.lab06.expr-compiler".to_string(),
        input_digests: vec![digest.clone()],
        created_at_utc: "2026-12-27T12:00:00Z".to_string(),
    };
    let evc = EvidenceContract {
        schema_version: SCHEMA_EVC_V1.to_string(),
        evidence_id: "ev-001".to_string(),
        subject_artifact_digest: digest.clone(),
        scope: EvidenceScope {
            lab_id: "LAB-06".to_string(),
            environment: "ci-deterministic-sandbox".to_string(),
            constraints: vec!["no-network".to_string()],
        },
        verdict: EvidenceVerdict::Pass,
        check_id: "chk-f1-001".to_string(),
        artifact_refs: vec![digest.clone()],
        no_auto_generalization: true,
        observed_at_utc: "2026-12-27T12:00:00Z".to_string(),
    };
    let policy_decision = PolicyDecision {
        schema_version: SCHEMA_POLICY_DECISION_V1.to_string(),
        decision_id: "pol-001".to_string(),
        identity: "runner".to_string(),
        lab_id: "LAB-06".to_string(),
        trust_zone: TrustZone::Z2,
        scope: ExecutionScope::Lab,
        verdict: PolicyVerdict::Allow,
        granted_permissions: vec!["artifact.write".to_string()],
        reason: "regra explícita aprovada".to_string(),
        decision_digest: digest.clone(),
    };
    let lifecycle_transition = LifecycleTransition {
        schema_version: SCHEMA_LIFECYCLE_TRANSITION_V1.to_string(),
        subject_id: "usf.lab06.expr-compiler".to_string(),
        artifact_digest: digest.clone(),
        from_state: LifecycleState::VerificationPending,
        to_state: LifecycleState::Verified,
        evidence_ref: Some("ev-001".to_string()),
        actor_identity: "verifier-ci".to_string(),
        transitioned_at_utc: "2026-12-27T12:00:00Z".to_string(),
        reason: "evidência EVC PASS verificada".to_string(),
    };
    lifecycle_transition
        .validate()
        .expect("LifecycleTransition válido deve passar validate()");

    let event = EventEnvelope {
        schema_version: SCHEMA_EVENT_V1.to_string(),
        event_id: "evt-001".to_string(),
        idempotency_key: "idem-key-0123456789".to_string(),
        sequence_no: 1,
        causation_id: "cause-001".to_string(),
        producer_identity: "broker-local".to_string(),
        occurred_at_utc: "2026-12-27T12:00:00Z".to_string(),
        payload_digest: digest.clone(),
    };
    let lab_manifest = LabManifest {
        schema_version: SCHEMA_LAB_MANIFEST_V1.to_string(),
        lab_id: "LAB-06".to_string(),
        name: "Expr Compiler Lab".to_string(),
        plane: Plane::P3,
        trust_zone: TrustZone::Z2,
        production_crypto_allowed: false,
        fhs_mount_policy: FhsMountPolicy::strict_for_zone(TrustZone::Z2),
        dependencies: vec![LabDependency {
            target_lab: "LAB-03".to_string(),
            kind: DependencyKind::I,
            version_range: "^0.1.0".to_string(),
        }],
        runtime_cycles: RuntimeCycleSpec {
            allowed: false,
            runtime_cycle_policy: Some("deny".to_string()),
            startup_order: Vec::new(),
            shutdown_order: Vec::new(),
        },
        ucc_ref: digest,
    };

    let pairs: [(&str, Value); 9] = [
        (SCHEMA_UCC_V1, serde_json::to_value(&ucc).unwrap()),
        (SCHEMA_PC_V1, serde_json::to_value(&pc).unwrap()),
        (SCHEMA_EC_V1, serde_json::to_value(&ec).unwrap()),
        (SCHEMA_AC_V1, serde_json::to_value(&ac).unwrap()),
        (SCHEMA_EVC_V1, serde_json::to_value(&evc).unwrap()),
        (
            SCHEMA_POLICY_DECISION_V1,
            serde_json::to_value(&policy_decision).unwrap(),
        ),
        (
            SCHEMA_LIFECYCLE_TRANSITION_V1,
            serde_json::to_value(&lifecycle_transition).unwrap(),
        ),
        (SCHEMA_EVENT_V1, serde_json::to_value(&event).unwrap()),
        (
            SCHEMA_LAB_MANIFEST_V1,
            serde_json::to_value(&lab_manifest).unwrap(),
        ),
    ];

    for (version, instance) in pairs {
        let entry = find_f1_schema_by_version(version).unwrap();
        let schema = parse_f1_schema(entry).unwrap();
        let schema_props: BTreeSet<&str> = schema
            .get("properties")
            .and_then(Value::as_object)
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        let required: BTreeSet<&str> = schema
            .get("required")
            .and_then(Value::as_array)
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        let instance_keys: BTreeSet<&str> = instance
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();

        // Todos os campos obrigatórios existem na instância e todos os campos da instância existem no schema
        assert!(
            required.is_subset(&instance_keys),
            "instância de {version} omite campo obrigatório"
        );
        assert_eq!(
            instance_keys, schema_props,
            "conjunto de chaves serializadas de {version} diverge do schema"
        );
    }
}

#[test]
fn usf_canon_1_digest_parity_matches_usf_contracts_reference_vectors() {
    // Vetores de referência normativos FX-001..FX-004 publicados em
    // rafael-arkhe/arkhe-chain/kernel/usf-contracts/tests/f1_conformance.rs.
    let vectors: [(&str, &str, usize, &str); 4] = [
        (
            "FX-001",
            r#"{
                "trust_domain": "usf://execution",
                "component_version": "1.0.0",
                "schema_version": "1",
                "kind": "COMPONENT_DECLARATION",
                "component_id": "USF-CORE-001"
            }"#,
            144,
            "sha256:940e9b265524bee68a38ca88616b16a47b300626ee45af776c903163ee2b14a7",
        ),
        (
            "FX-002",
            r#"{
                "size_bytes": 4096,
                "schema_version": "1",
                "media_type": "application/octet-stream",
                "digest_algorithm": "SHA-256",
                "component_id": "USF-FND-001",
                "artifact_id": "usf://project/demo/artifact/sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            }"#,
            254,
            "sha256:33535dcb488ef131d7fc6055f13081246c5ba10a551af046fa303b9f10502248",
        ),
        (
            "FX-003",
            r#"{
                "schema_version": "1",
                "resource_scope": {
                    "project_id": "demo",
                    "artifact_id": "artifact-demo-001"
                },
                "principal_id": "usf://execution/COMPONENT/USF-CORE-001",
                "policy_id": "USF-POLICY-001",
                "decision": "ALLOW",
                "capabilities": ["artifact.read", "artifact.verify"]
            }"#,
            250,
            "sha256:ef8cd56ccc798e03554a9fb49dab835976ae9420349195ae313abbeb53388677",
        ),
        (
            "FX-004",
            r#"{
                "verifier_principal_id": "usf://verification/VERIFIER/verifier-001",
                "subject": {
                    "artifact_id": "artifact-demo-001",
                    "artifact_digest": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                },
                "schema_version": "1",
                "result": "PASS",
                "execution_id": "USF-EXECUTION-001",
                "evidence_id": "USF-EVIDENCE-001"
            }"#,
            304,
            "sha256:7a101120cd0fb672bdc9254667116702bca6072c6873d07ee0c4ac2c4d5bd2ec",
        ),
    ];

    for (name, raw, expected_len, expected_digest) in vectors {
        let canonical = canonicalize_jcs_bytes(raw.as_bytes())
            .unwrap_or_else(|err| panic!("{name} deve canonicalizar sob USF-CANON-1: {err}"));
        assert_eq!(
            canonical.len(),
            expected_len,
            "comprimento JCS divergente para {name}"
        );
        let digest = canonical_json_digest_bytes(raw.as_bytes())
            .unwrap_or_else(|err| panic!("{name} deve gerar digest SHA-256: {err}"));
        assert_eq!(
            digest, expected_digest,
            "digest USF-CANON-1 divergente para {name}"
        );

        // Paridade direta com o SSOT reexportado de usf-contracts::canon
        let strict_val = parse_strict_json_value(raw).unwrap_or_else(|err| {
            panic!("{name} deve passar no parser estrito USF-CANON-1: {err}")
        });
        let ssot_canonical = canonical_jcs_string(&strict_val)
            .unwrap_or_else(|err| panic!("{name} deve serializar via usf-contracts::canon: {err}"));
        let ssot_digest = format!(
            "sha256:{}",
            sha256_jcs_hex(&strict_val)
                .unwrap_or_else(|err| panic!("{name} deve gerar digest via usf-contracts: {err}"))
        );
        assert_eq!(canonical, ssot_canonical);
        assert_eq!(digest, ssot_digest);
    }

    // Reexportação das primitivas puras SSOT (PrincipalId, observação e mutação)
    let principal =
        PrincipalId::parse("usf://execution/COMPONENT/USF-CORE-001").expect("principal válido");
    assert_eq!(principal.principal_type(), PrincipalType::Component);
    assert!(ExecutionObservationState::Known
        .transition_to(ExecutionObservationState::Unknown)
        .is_ok());
    assert!(MutationOperationState::EffectUnknown.forbids_automatic_retry());
}

#[test]
fn canonical_lab_catalog_matches_v02_spec_and_rejects_misassigned_domain() {
    let expected: [(&str, &str); 25] = [
        ("LAB-01", "Operating System"),
        ("LAB-02", "Database"),
        ("LAB-03", "Virtual Machine"),
        ("LAB-04", "Web Server"),
        ("LAB-05", "Game Engine"),
        ("LAB-06", "Compiler"),
        ("LAB-07", "Programming Language"),
        ("LAB-08", "Browser"),
        ("LAB-09", "Blockchain"),
        ("LAB-10", "Encryption Algorithm"),
        ("LAB-11", "CPU Emulator"),
        ("LAB-12", "File System"),
        ("LAB-13", "Container Runtime"),
        ("LAB-14", "Package Manager"),
        ("LAB-15", "Shell"),
        ("LAB-16", "Window Manager"),
        ("LAB-17", "GUI Toolkit"),
        ("LAB-18", "Text Editor"),
        ("LAB-19", "IDE"),
        ("LAB-20", "Version Control System"),
        ("LAB-21", "Network Protocol"),
        ("LAB-22", "OS Kernel in Assembly"),
        ("LAB-23", "Scheduler"),
        ("LAB-24", "Memory Allocator"),
        ("LAB-25", "Hypervisor"),
    ];

    assert_eq!(CANONICAL_LAB_CATALOG.len(), 25);
    assert_eq!(CANONICAL_LAB_CATALOG, expected);

    // Unicidade estrita de IDs e domínios no catálogo fechado
    let ids: BTreeSet<&str> = CANONICAL_LAB_CATALOG.iter().map(|(id, _)| *id).collect();
    let domains: BTreeSet<&str> = CANONICAL_LAB_CATALOG.iter().map(|(_, d)| *d).collect();
    assert_eq!(ids.len(), 25);
    assert_eq!(domains.len(), 25);

    for (lab_id, domain) in expected {
        assert_eq!(canonical_lab_domain(lab_id), Some(domain));
        assert!(validate_lab_domain(lab_id, domain).is_ok());
    }

    // Alocação canônica: LAB-05 = Game Engine, LAB-21 = Network Protocol
    assert_eq!(canonical_lab_domain("LAB-05"), Some("Game Engine"));
    assert_eq!(canonical_lab_domain("LAB-21"), Some("Network Protocol"));
    assert_eq!(Lab21NetProtocol::LAB_ID, "LAB-21");
    assert_eq!(Lab21NetProtocol::COMPONENT_ID, "usf.lab21.net-protocol");
    assert!(validate_lab_domain(Lab21NetProtocol::LAB_ID, "Network Protocol").is_ok());

    // Fail-closed: atribuição trocada ou lab_id fora do catálogo 1..=25 deve ser rejeitada
    assert!(matches!(
        validate_lab_domain("LAB-05", "Network Protocol"),
        Err(UsfError::SchemaValidation { .. })
    ));
    assert!(matches!(
        validate_lab_domain("LAB-21", "Game Engine"),
        Err(UsfError::SchemaValidation { .. })
    ));
    assert!(matches!(
        validate_lab_domain("LAB-00", "Operating System"),
        Err(UsfError::SchemaValidation { .. })
    ));
    assert!(matches!(
        validate_lab_domain("LAB-26", "Hypervisor"),
        Err(UsfError::SchemaValidation { .. })
    ));
}

#[test]
fn usf_p7_workspace_integration_contracts_are_fail_closed() {
    use arkhe_usf::ac_matrix_telemetry::{
        TelemetryFreshnessStatus, ORIGINAL_RC4_SOURCE_127ED848_STATUS, USF_AUTHORITY_NOTICE,
    };
    use arkhe_usf::contracts::{
        evaluate_fhs_access_fail_closed, usf_p7_status_summary, usf_p7_status_summary_at,
        validate_evidence_verdict_fail_closed, EvidenceVerdict, FhsAccessOp, FhsAccessRequest,
        FhsMountPolicy, TrustZone, USF_FREEZE_GATE_CODE, USF_FREEZE_GATE_LABEL,
        USF_POLICY_AUTHORITY_ID,
    };

    let summary = usf_p7_status_summary();
    assert_eq!(summary.total_labs, 25);
    assert_eq!(summary.implemented_labs, 25);
    assert_eq!(summary.passed_labs, 25);
    assert_eq!(summary.ac_gates_total, 16);
    assert_eq!(summary.ac_gates_passed, 16);
    assert_eq!(summary.telemetry_status, TelemetryFreshnessStatus::Verified);
    assert!(summary.telemetry_jcs_sha256.starts_with("sha256:"));
    assert_eq!(summary.labs.len(), 25);
    assert!(summary
        .labs
        .iter()
        .all(|lab| lab.implemented && lab.verdict == EvidenceVerdict::Pass));
    assert_eq!(summary.fhs_complementary_paths, 7);
    assert!(summary.default_fhs_policy_valid);
    assert_eq!(summary.freeze_gate, USF_FREEZE_GATE_CODE);
    assert_eq!(summary.freeze_gate_label, USF_FREEZE_GATE_LABEL);
    assert_eq!(summary.authority_notice, USF_AUTHORITY_NOTICE);
    assert_eq!(summary.policy_authority, USF_POLICY_AUTHORITY_ID);
    assert_eq!(
        summary.original_rc4_source_127ed848,
        ORIGINAL_RC4_SOURCE_127ED848_STATUS
    );

    // Determinismo JCS para o mesmo timestamp e bloqueio fail-closed para timestamp inválido
    let det_a = usf_p7_status_summary_at("2026-12-27T12:00:00Z");
    let det_b = usf_p7_status_summary_at("2026-12-27T12:00:00Z");
    assert_eq!(det_a.telemetry_jcs_sha256, det_b.telemetry_jcs_sha256);

    let invalid = usf_p7_status_summary_at("not-a-timestamp");
    assert_eq!(
        invalid.telemetry_status,
        TelemetryFreshnessStatus::FailClosedInvalid
    );
    assert_eq!(invalid.implemented_labs, 0);
    assert_eq!(invalid.passed_labs, 0);
    assert_eq!(invalid.ac_gates_passed, 0);
    assert!(invalid.telemetry_jcs_sha256.is_empty());
    assert!(invalid
        .labs
        .iter()
        .all(|lab| !lab.implemented && lab.verdict == EvidenceVerdict::Blocked));

    let policy = FhsMountPolicy::strict_for_zone(TrustZone::Z1).with_default_complementary_matrix();

    // Leitura em /etc é permitida sob RO_SETTINGS_INTENT_ONLY
    let allowed_req = FhsAccessRequest {
        path: "/etc/hostname".to_string(),
        operation: FhsAccessOp::Read,
        caller_zone: TrustZone::Z1,
        actor_is_root: false,
        artifact_digest: None,
    };
    let allowed = evaluate_fhs_access_fail_closed(&policy, &allowed_req, false);
    assert!(allowed.allowed);
    assert_eq!(allowed.verdict, EvidenceVerdict::Pass);
    assert_eq!(allowed.policy_authority, "USF-FND-003");
    assert_eq!(allowed.freeze_gate, "NOT_AUTHORIZED");

    // Escrita em /boot deve falhar fechada (BLOCKED)
    let blocked_req = FhsAccessRequest {
        path: "/boot/vmlinuz".to_string(),
        operation: FhsAccessOp::Write,
        caller_zone: TrustZone::Z1,
        actor_is_root: false,
        artifact_digest: None,
    };
    let blocked = evaluate_fhs_access_fail_closed(&policy, &blocked_req, false);
    assert!(!blocked.allowed);
    assert_eq!(blocked.verdict, EvidenceVerdict::Blocked);
    assert_eq!(blocked.policy_authority, "USF-FND-003");

    // Somente PASS com evidence_id não vazio é aceito
    let ev_pass = validate_evidence_verdict_fail_closed("ev-001", EvidenceVerdict::Pass);
    assert!(ev_pass.accepted);
    assert_eq!(ev_pass.verdict, EvidenceVerdict::Pass);

    for rejected in [
        EvidenceVerdict::Fail,
        EvidenceVerdict::Inconclusive,
        EvidenceVerdict::NotRun,
        EvidenceVerdict::Blocked,
        EvidenceVerdict::Invalid,
    ] {
        let rep = validate_evidence_verdict_fail_closed("ev-002", rejected);
        assert!(!rep.accepted);
        assert_eq!(rep.verdict, rejected);
    }

    let empty_id = validate_evidence_verdict_fail_closed("   ", EvidenceVerdict::Pass);
    assert!(!empty_id.accepted);
    assert_eq!(empty_id.verdict, EvidenceVerdict::Invalid);
}

#[test]
fn aos_core_conformance_v0_1_cddl_and_vectors_verify_fail_closed() {
    use arkhe_usf::{
        compute_aos_effect_record_hash, sign_aos_cose_sign1, validate_aos_cddl_contract,
        validate_aos_reference_digests_manifest, verify_aos_effect_hash_chain_link, AosCborValue,
        AosConformanceError, AosCoseSign1Envelope, AosCoseSign1Verifier, DeterministicCbor,
        AOS_CBOR_PROFILE, AOS_CDDL_REFERENCE_SHA256, AOS_CONFORMANCE_PACKAGE_VERSION,
        AOS_COSE_ALG_EDDSA, AOS_COSE_CONTENT_TYPE, AOS_COSE_EXTERNAL_AAD,
        AOS_COSE_EXTERNAL_AAD_HEX, AOS_COSE_LEGACY_DRAFT_AAD, AOS_DEFAULT_MAX_CBOR_BYTES,
        AOS_EFFECT_HASH_DOMAIN, AOS_EFFECT_HASH_PROFILE, AOS_EFFECT_RECORD_KEY_IDEMPOTENCY_SCOPE,
        AOS_EFFECT_RECORD_KEY_RECORD_DIGEST, AOS_EPISTEMIC_CDDL, AOS_EPISTEMIC_FREEZE,
        AOS_EPISTEMIC_IMPLEMENTATION, AOS_EPISTEMIC_STATUS,
    };
    use std::path::PathBuf;

    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..");
    let cddl_path = repo_root.join("docs/contracts/aos-core-v0.1.cddl");
    let vectors_path = repo_root.join("docs/contracts/vectors/aos-cp-vectors-v0.1.json");

    let cddl = std::fs::read_to_string(&cddl_path)
        .unwrap_or_else(|e| panic!("falha ao ler {}: {e}", cddl_path.display()));
    validate_aos_cddl_contract(&cddl)
        .expect("CDDL canônico v0.1 deve satisfazer todos os marcadores");

    // Testes negativos do CDDL: remover marcadores obrigatórios falha fechado.
    for required in [
        "ARKHE-AOS-AUTH-001-v1",
        AOS_CDDL_REFERENCE_SHA256,
        "8 => id128,",
        "22 => idempotency-scope,",
        "28 => digest256,",
        "fixture-envelope =",
    ] {
        let corrupted_cddl = cddl.replace(required, "REMOVED");
        assert!(
            matches!(
                validate_aos_cddl_contract(&corrupted_cddl),
                Err(AosConformanceError::CddlContractIncomplete { .. })
            ),
            "remover marcador '{required}' do CDDL deve falhar fechado"
        );
    }

    let vectors_raw = std::fs::read_to_string(&vectors_path)
        .unwrap_or_else(|e| panic!("falha ao ler {}: {e}", vectors_path.display()));
    let vectors: Value =
        serde_json::from_str(&vectors_raw).expect("aos-cp-vectors-v0.1.json deve ser JSON válido");

    // 1. Validação estrita do manifesto de digests de referência e estados epistêmicos canônicos.
    validate_aos_reference_digests_manifest(&vectors)
        .expect("manifesto reference_digests e estados epistêmicos devem bater com o canônico");

    assert_eq!(
        vectors["package_id"].as_str(),
        Some(AOS_CONFORMANCE_PACKAGE_VERSION)
    );
    assert_eq!(vectors["vectors_id"].as_str(), Some("AOS-CP-VECTORS-v0.1"));
    assert_eq!(vectors["cbor_profile"].as_str(), Some(AOS_CBOR_PROFILE));
    assert_eq!(
        vectors["effect_hash_profile"].as_str(),
        Some(AOS_EFFECT_HASH_PROFILE)
    );
    assert_eq!(
        vectors["epistemic_state"]["status"].as_str(),
        Some(AOS_EPISTEMIC_STATUS)
    );
    assert_eq!(
        vectors["epistemic_state"]["cddl"].as_str(),
        Some(AOS_EPISTEMIC_CDDL)
    );
    assert_eq!(
        vectors["epistemic_state"]["implementation"].as_str(),
        Some(AOS_EPISTEMIC_IMPLEMENTATION)
    );
    assert_eq!(
        vectors["epistemic_state"]["freeze"].as_str(),
        Some(AOS_EPISTEMIC_FREEZE)
    );
    assert_eq!(
        vectors["external_aad_reconciliation"]["canonical_external_aad_ascii"].as_str(),
        Some("ARKHE-AOS-AUTH-001-v1")
    );
    assert_eq!(
        vectors["external_aad_reconciliation"]["canonical_external_aad_hex"].as_str(),
        Some(AOS_COSE_EXTERNAL_AAD_HEX)
    );
    assert_eq!(
        hex::encode(AOS_COSE_EXTERNAL_AAD),
        AOS_COSE_EXTERNAL_AAD_HEX
    );
    assert_eq!(
        vectors["external_aad_reconciliation"]["revoked_legacy_draft_aad_ascii"].as_str(),
        Some(AOS_COSE_LEGACY_DRAFT_AAD)
    );

    // Negativos do manifesto de referência: promoção indevida ou adulteração de digest falha fechado.
    let mut promoted_status = vectors.clone();
    promoted_status["epistemic_state"]["status"] = Value::String("VERIFIED".to_string());
    assert!(matches!(
        validate_aos_reference_digests_manifest(&promoted_status),
        Err(AosConformanceError::ReferenceManifestMismatch { .. })
    ));

    let mut tampered_auth_digest = vectors.clone();
    tampered_auth_digest["reference_digests"]["auth-vector-manifest"]["auth-cose-sign1.cbor"]
        ["sha256"] = Value::String("00".repeat(32));
    assert!(matches!(
        validate_aos_reference_digests_manifest(&tampered_auth_digest),
        Err(AosConformanceError::ReferenceManifestMismatch { .. })
    ));

    let mut tampered_effect_digest = vectors.clone();
    tampered_effect_digest["reference_digests"]["effect-hash-chain-manifest"]
        ["effect-record-002"]["sha256"] = Value::String("ff".repeat(32));
    assert!(matches!(
        validate_aos_reference_digests_manifest(&tampered_effect_digest),
        Err(AosConformanceError::ReferenceManifestMismatch { .. })
    ));

    // 2. Primitivos CBOR determinísticos (`AOS-CBOR-C14N-1`).
    let primitives = vectors["cbor_primitives"]
        .as_array()
        .expect("cbor_primitives deve ser array");
    assert!(!primitives.is_empty());
    for prim in primitives {
        let id = prim["id"].as_str().expect("id de primitivo");
        let raw = hex::decode(prim["cbor_hex"].as_str().expect("cbor_hex"))
            .unwrap_or_else(|e| panic!("hex inválido em {id}: {e}"));
        let decoded = AosCborValue::decode_det_cbor(&raw, AOS_DEFAULT_MAX_CBOR_BYTES)
            .unwrap_or_else(|e| panic!("falha ao decodificar primitivo {id}: {e}"));
        let reencoded = decoded
            .encode_det_cbor()
            .unwrap_or_else(|e| panic!("falha ao reserializar primitivo {id}: {e}"));
        assert_eq!(reencoded, raw, "round-trip CBOR deve ser idêntico em {id}");

        match prim["kind"].as_str().expect("kind") {
            "int" => {
                let expected = prim["value"].as_i64().expect("valor inteiro");
                assert_eq!(decoded, AosCborValue::Int(i128::from(expected)));
            }
            "bstr" => {
                let expected = hex::decode(prim["hex_value"].as_str().expect("hex_value"))
                    .expect("hex_value válido");
                assert_eq!(decoded, AosCborValue::Bytes(expected));
            }
            "tstr" => {
                let expected = prim["value"].as_str().expect("tstr value");
                assert_eq!(decoded, AosCborValue::Text(expected.to_string()));
            }
            "int_map_order" => {
                let expected_keys: Vec<i64> = prim["expected_key_order"]
                    .as_array()
                    .expect("expected_key_order")
                    .iter()
                    .map(|v| v.as_i64().expect("chave inteira"))
                    .collect();
                let AosCborValue::Map(entries) = decoded else {
                    panic!("primitivo {id} deve decodificar como mapa");
                };
                let actual_keys: Vec<i64> = entries.into_iter().map(|(k, _)| k).collect();
                assert_eq!(actual_keys, expected_keys);
            }
            other => panic!("kind desconhecido em cbor_primitives: {other}"),
        }
    }

    // 3. Vetores negativos CBOR + validação de tamanho máximo antes de alocar.
    let neg_vectors = vectors["cbor_negative_vectors"]
        .as_array()
        .expect("cbor_negative_vectors deve ser array");
    assert!(neg_vectors.len() >= 9);
    for neg in neg_vectors {
        let id = neg["id"].as_str().expect("id negativo");
        let expected_err = neg["expected_error"].as_str().expect("expected_error");
        let raw = hex::decode(neg["cbor_hex"].as_str().expect("cbor_hex")).expect("hex válido");
        let err = AosCborValue::decode_det_cbor(&raw, AOS_DEFAULT_MAX_CBOR_BYTES)
            .expect_err(&format!("vetor negativo {id} deve falhar"));
        assert!(
            err.to_string().contains(expected_err),
            "vetor negativo {id}: esperado '{expected_err}', recebido '{err}'"
        );
    }
    let oversized = vec![0u8; 65];
    assert!(matches!(
        AosCborValue::decode_det_cbor(&oversized, 64),
        Err(AosConformanceError::MaxSizeExceeded {
            actual: 65,
            max: 64
        })
    ));

    // 4. Vetores determinísticos locais COSE_Sign1 com Ed25519 puro, External AAD canônico
    //    e `resource-scope` contendo `8: id128` (16B) e `9: uint`.
    let cose_vectors = vectors["cose_sign1_vectors"]
        .as_array()
        .expect("cose_sign1_vectors deve ser array");
    assert_eq!(cose_vectors.len(), 3);
    for vec_entry in cose_vectors {
        let id = vec_entry["id"].as_str().expect("id COSE");
        assert_eq!(
            vec_entry["computation_status"].as_str(),
            Some(AOS_EPISTEMIC_STATUS)
        );
        let expected_len = vec_entry["byte_length"].as_u64().expect("byte_length") as usize;
        let raw_env =
            hex::decode(vec_entry["cose_sign1_cbor_hex"].as_str().expect("cose hex")).unwrap();
        assert_eq!(raw_env.len(), expected_len, "tamanho exato em {id}");
        assert_eq!(
            sha256_digest(&raw_env),
            format!(
                "sha256:{}",
                vec_entry["cose_sign1_sha256_hex"].as_str().unwrap()
            )
        );

        let env = AosCoseSign1Envelope::decode_det_cbor(&raw_env, AOS_DEFAULT_MAX_CBOR_BYTES)
            .unwrap_or_else(|e| panic!("falha ao decodificar envelope COSE {id}: {e}"));
        assert_eq!(env.encode_det_cbor().unwrap(), raw_env);
        assert_eq!(env.protected_header.alg, AOS_COSE_ALG_EDDSA);
        assert_eq!(env.protected_header.content_type, AOS_COSE_CONTENT_TYPE);
        let expected_kid = hex::decode(vec_entry["kid_hex"].as_str().expect("kid_hex")).unwrap();
        assert_eq!(env.protected_header.kid, expected_kid);

        // Valida `resource-scope` no payload: chave 8 deve ser `id128` (bstr 16B) e chave 9 `uint`.
        let payload_val =
            AosCborValue::decode_det_cbor(&env.payload_raw, AOS_DEFAULT_MAX_CBOR_BYTES)
                .expect("payload DetCBOR válido");
        let AosCborValue::Map(cap_entries) = payload_val else {
            panic!("capability-payload deve ser mapa em {id}");
        };
        let scopes = cap_entries
            .iter()
            .find(|(k, _)| *k == 13)
            .and_then(|(_, v)| match v {
                AosCborValue::Array(arr) => Some(arr),
                _ => None,
            })
            .expect("campo 13 (scopes) presente");
        assert!(!scopes.is_empty());
        for scope in scopes {
            let AosCborValue::Map(scope_entries) = scope else {
                panic!("resource-scope deve ser mapa em {id}");
            };
            assert!(
                scope_entries
                    .iter()
                    .any(|(k, v)| *k == 8 && matches!(v, AosCborValue::Bytes(b) if b.len() == 16)),
                "resource-scope em {id} deve conter 8 => id128 (bstr 16B)"
            );
            assert!(
                scope_entries
                    .iter()
                    .any(|(k, v)| *k == 9 && matches!(v, AosCborValue::Int(n) if *n >= 0)),
                "resource-scope em {id} deve conter 9 => uint"
            );
        }

        let expected_sig_struct = hex::decode(
            vec_entry["sig_structure_cbor_hex"]
                .as_str()
                .expect("sig_struct"),
        )
        .unwrap();
        let built_sig_struct = env
            .build_sig_structure(AOS_COSE_EXTERNAL_AAD)
            .expect("Sig_structure determinística");
        assert_eq!(built_sig_struct, expected_sig_struct);

        let vk_bytes: [u8; 32] = hex::decode(vec_entry["verifying_key_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        env.verify_ed25519(&vk_bytes)
            .unwrap_or_else(|e| panic!("assinatura Ed25519 inválida em {id}: {e}"));

        // Reprodução determinística via seed de teste garante paridade entre Python e Rust.
        let seed_bytes: [u8; 32] = hex::decode(vec_entry["seed_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let resigned = sign_aos_cose_sign1(&seed_bytes, &expected_kid, &env.payload_raw)
            .expect("reassinatura determinística");
        assert_eq!(resigned.encode_det_cbor().unwrap(), raw_env);

        // Negativo 1: External AAD legado (`AOS-AUTH-001/v1`) DEVE falhar.
        assert!(matches!(
            env.verify_ed25519_with_aad(&vk_bytes, AOS_COSE_LEGACY_DRAFT_AAD.as_bytes()),
            Err(AosConformanceError::InvalidSignature { .. })
        ));

        // Negativo 2: adulteração de 1 bit na assinatura DEVE falhar.
        let mut tampered_sig = env.clone();
        tampered_sig.signature[0] ^= 0x01;
        assert!(matches!(
            tampered_sig.verify_ed25519(&vk_bytes),
            Err(AosConformanceError::InvalidSignature { .. })
        ));

        // Negativo 3: adulteração de 1 byte no payload DEVE falhar.
        let mut tampered_payload = env.clone();
        let last = tampered_payload.payload_raw.len() - 1;
        tampered_payload.payload_raw[last] ^= 0x01;
        assert!(matches!(
            tampered_payload.verify_ed25519(&vk_bytes),
            Err(AosConformanceError::InvalidSignature { .. })
        ));
    }

    // 5. Vetor `revocation-snapshot`.
    let rev = &vectors["revocation_snapshot_vector"];
    assert_eq!(
        rev["computation_status"].as_str(),
        Some(AOS_EPISTEMIC_STATUS)
    );
    let rev_raw = hex::decode(rev["cbor_hex"].as_str().unwrap()).unwrap();
    assert_eq!(rev_raw.len(), rev["byte_length"].as_u64().unwrap() as usize);
    let rev_val = AosCborValue::decode_det_cbor(&rev_raw, AOS_DEFAULT_MAX_CBOR_BYTES)
        .expect("revocation-snapshot deve ser DetCBOR válido");
    assert_eq!(rev_val.encode_det_cbor().unwrap(), rev_raw);
    let AosCborValue::Map(rev_entries) = rev_val else {
        panic!("revocation-snapshot deve ser mapa de chaves inteiras");
    };
    assert!(rev_entries
        .iter()
        .any(|(k, v)| *k == 4 && *v == AosCborValue::Int(2)));
    assert!(rev_entries
        .iter()
        .any(|(k, v)| *k == 5 && *v == AosCborValue::Int(1)));
    assert_eq!(
        sha256_digest(&rev_raw),
        format!("sha256:{}", rev["sha256_hex"].as_str().unwrap())
    );

    // 6. Vetores locais do hash chain (`effect-record` 28 campos, chave 22 = idempotency-scope,
    //    chave 28 = record_digest excluída do preimage).
    let chain = &vectors["effect_hash_chain_vectors"];
    assert_eq!(
        chain["domain_separator_ascii"].as_str().unwrap().as_bytes(),
        AOS_EFFECT_HASH_DOMAIN
    );
    let records = chain["records"].as_array().expect("records array");
    assert_eq!(records.len(), 2);

    let mut expected_prev = [0u8; 32];
    for (idx, rec) in records.iter().enumerate() {
        assert_eq!(
            rec["computation_status"].as_str(),
            Some(AOS_EPISTEMIC_STATUS)
        );
        assert_eq!(rec["ledger_sequence"].as_u64(), Some((idx + 1) as u64));
        let prev_hex: [u8; 32] = hex::decode(rec["previous_record_hash_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(prev_hex, expected_prev);

        let preimage_cbor = hex::decode(rec["preimage_det_cbor_hex"].as_str().unwrap()).unwrap();
        assert_eq!(
            preimage_cbor.len(),
            rec["preimage_byte_length"].as_u64().unwrap() as usize
        );
        let rec_cbor = hex::decode(rec["record_det_cbor_hex"].as_str().unwrap()).unwrap();
        assert_eq!(
            rec_cbor.len(),
            rec["byte_length"].as_u64().unwrap() as usize
        );
        let expected_hash: [u8; 32] = hex::decode(rec["record_hash_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();

        let verified_hash =
            verify_aos_effect_hash_chain_link(&rec_cbor, &expected_prev, &expected_hash)
                .expect("elo do hash chain effect-record deve verificar");
        assert_eq!(verified_hash, expected_hash);
        // Exclusão da chave 28 (record_digest): hash sobre registro completo == hash sobre preimage.
        assert_eq!(
            compute_aos_effect_record_hash(&preimage_cbor).unwrap(),
            expected_hash
        );
        assert_eq!(
            compute_aos_effect_record_hash(&rec_cbor).unwrap(),
            expected_hash
        );

        // Negativo 1: previous_record_digest adulterado DEVE falhar.
        let mut wrong_prev = expected_prev;
        wrong_prev[0] ^= 0xff;
        assert!(matches!(
            verify_aos_effect_hash_chain_link(&rec_cbor, &wrong_prev, &expected_hash),
            Err(AosConformanceError::HashChainMismatch { .. })
        ));

        // Negativo 2: remover chave 22 (idempotency-scope) DEVE falhar.
        if let AosCborValue::Map(entries) =
            AosCborValue::decode_det_cbor(&rec_cbor, AOS_DEFAULT_MAX_CBOR_BYTES).unwrap()
        {
            let without_idemp: Vec<(i64, AosCborValue)> = entries
                .iter()
                .filter(|(k, _)| *k != AOS_EFFECT_RECORD_KEY_IDEMPOTENCY_SCOPE)
                .cloned()
                .collect();
            let missing_idemp_bytes = AosCborValue::Map(without_idemp).encode_det_cbor().unwrap();
            assert!(matches!(
                verify_aos_effect_hash_chain_link(
                    &missing_idemp_bytes,
                    &expected_prev,
                    &expected_hash
                ),
                Err(AosConformanceError::HashChainMismatch { .. })
            ));

            // Negativo 3: corromper chave 28 (record_digest) embutida DEVE falhar.
            let tampered_digest_entries: Vec<(i64, AosCborValue)> = entries
                .into_iter()
                .map(|(k, v)| {
                    if k == AOS_EFFECT_RECORD_KEY_RECORD_DIGEST {
                        (k, AosCborValue::Bytes(vec![0xaa; 32]))
                    } else {
                        (k, v)
                    }
                })
                .collect();
            let tampered_digest_bytes = AosCborValue::Map(tampered_digest_entries)
                .encode_det_cbor()
                .unwrap();
            assert!(matches!(
                verify_aos_effect_hash_chain_link(
                    &tampered_digest_bytes,
                    &expected_prev,
                    &expected_hash
                ),
                Err(AosConformanceError::HashChainMismatch { .. })
            ));
        }

        expected_prev = verified_hash;
    }

    // 7. Vetor `fixture-envelope` (chaves 1..=6).
    let fx = &vectors["fixture_envelope_vector"];
    assert_eq!(
        fx["computation_status"].as_str(),
        Some(AOS_EPISTEMIC_STATUS)
    );
    let fx_raw = hex::decode(fx["cbor_hex"].as_str().unwrap()).unwrap();
    assert_eq!(fx_raw.len(), fx["byte_length"].as_u64().unwrap() as usize);
    let AosCborValue::Map(fx_entries) =
        AosCborValue::decode_det_cbor(&fx_raw, AOS_DEFAULT_MAX_CBOR_BYTES)
            .expect("fixture-envelope DetCBOR válido")
    else {
        panic!("fixture-envelope deve ser mapa");
    };
    let fx_keys: Vec<i64> = fx_entries.iter().map(|(k, _)| *k).collect();
    assert_eq!(fx_keys, vec![1, 2, 3, 4, 5, 6]);
    let subject_bytes = fx_entries
        .iter()
        .find(|(k, _)| *k == 5)
        .and_then(|(_, v)| match v {
            AosCborValue::Bytes(b) => Some(b.as_slice()),
            _ => None,
        })
        .expect("chave 5 (subject_bytes)");
    let subject_sha256 = fx_entries
        .iter()
        .find(|(k, _)| *k == 6)
        .and_then(|(_, v)| match v {
            AosCborValue::Bytes(b) => Some(b.as_slice()),
            _ => None,
        })
        .expect("chave 6 (subject_sha256)");
    assert_eq!(
        sha256_digest(subject_bytes),
        format!("sha256:{}", hex::encode(subject_sha256))
    );
    assert_eq!(
        hex::encode(subject_sha256),
        fx["subject_sha256_hex"].as_str().unwrap()
    );
}
