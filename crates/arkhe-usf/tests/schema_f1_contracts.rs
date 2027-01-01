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

// ============================================================================
// ARKHE-OS-CORE-CONFORMANCE-PACKAGE-v0.1 (Parte 2): Template + 46 Fixtures
// ============================================================================

const CANONICAL_CDDL_SHA256: &str = arkhe_usf::AOS_CDDL_REFERENCE_SHA256;
const CANONICAL_AUTH_PAYLOAD_SHA256: &str =
    "538fbabac2cd29252d3f0e56a52139609d43c3ddb154e36661e6db041f21412c";
const CANONICAL_AUTH_PROTECTED_SHA256: &str =
    "f98562f7c9278504140530d1b87150b73ec872e80f25fcee6f830ea6d1187630";
const CANONICAL_AUTH_SIG_STRUCTURE_SHA256: &str =
    "df279b60ee3142e5af6f38b228f7a29600eed465992b1f6cfa7bf001ed11565b";
const CANONICAL_AUTH_COSE_SIGN1_SHA256: &str =
    "246e7880cae0a9ddc2afc84aee2511f771f3546faa83d7c14c9b38b0e508c265";
const CANONICAL_EFFECT_RECORD_001_SHA256: &str =
    "29a0ad27143513e5c8baace9f47a591a40d295cf60e773196f831da23ed992db";
const CANONICAL_EFFECT_RECORD_002_SHA256: &str =
    "768ea0ae104e679a196c26e41cb853eb2813747954342195e7198f622c2fcd13";

fn sha256_hex_raw(bytes: &[u8]) -> String {
    let digest = sha256_digest(bytes);
    digest
        .strip_prefix("sha256:")
        .unwrap_or(&digest)
        .to_string()
}

fn aos_effect_record_hash_hex(domain: &str, cbor_hex: &str) -> String {
    let mut preimage = Vec::with_capacity(domain.len() + 1 + cbor_hex.len() / 2);
    preimage.extend_from_slice(domain.as_bytes());
    preimage.push(0x00);
    let cbor_bytes = hex::decode(cbor_hex).expect("cbor_hex determinístico válido");
    preimage.extend_from_slice(&cbor_bytes);
    sha256_hex_raw(&preimage)
}

fn evaluate_aos_auth_fixture(scenario: &Value) -> (&'static str, Option<&'static str>) {
    let external_aad = scenario
        .get("external_aad")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if external_aad != "ARKHE-AOS-AUTH-001-v1" {
        return ("DENY", Some("AOS_AUTH_ERR_LEGACY_EXTERNAL_AAD"));
    }
    if scenario
        .get("external_tag_present")
        .and_then(Value::as_bool)
        .unwrap_or(true)
    {
        return ("DENY", Some("AOS_AUTH_ERR_EXTERNAL_TAG_FORBIDDEN"));
    }
    if !scenario
        .get("unprotected_empty")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return ("DENY", Some("AOS_AUTH_ERR_UNPROTECTED_HEADER_NON_EMPTY"));
    }
    let alg = scenario.get("alg").and_then(Value::as_i64).unwrap_or(0);
    let pure_ed25519 = scenario
        .get("ed25519_pure_no_prehash")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if alg != -8 || !pure_ed25519 {
        return ("DENY", Some("AOS_AUTH_ERR_INVALID_ALG_OR_PREHASH"));
    }
    if scenario
        .get("duplicate_cbor_keys")
        .and_then(Value::as_bool)
        .unwrap_or(true)
    {
        return ("DENY", Some("AOS_CBOR_ERR_DUPLICATE_MAP_KEY"));
    }
    if scenario
        .get("float_in_authority")
        .and_then(Value::as_bool)
        .unwrap_or(true)
    {
        return ("DENY", Some("AOS_CBOR_ERR_FLOAT_FORBIDDEN"));
    }
    if scenario
        .get("trailing_bytes_present")
        .and_then(Value::as_bool)
        .unwrap_or(true)
        || scenario
            .get("indefinite_length_present")
            .and_then(Value::as_bool)
            .unwrap_or(true)
    {
        return (
            "DENY",
            Some("AOS_CBOR_ERR_TRAILING_BYTES_OR_INDEFINITE_LENGTH"),
        );
    }
    if !scenario
        .get("kid_valid")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || !scenario
            .get("signature_valid")
            .and_then(Value::as_bool)
            .unwrap_or(false)
    {
        return (
            "DENY",
            Some("AOS_AUTH_ERR_INVALID_KID_OR_CORRUPTED_SIGNATURE"),
        );
    }
    let profile_id_ok = scenario
        .get("scope_validation_profile_id")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty());
    let profile_ver_ok = scenario
        .get("scope_validation_profile_version")
        .and_then(Value::as_u64)
        .is_some_and(|v| v >= 1);
    if !profile_id_ok || !profile_ver_ok {
        return (
            "DENY",
            Some("AOS_AUTH_ERR_MISSING_SCOPE_VALIDATION_PROFILE"),
        );
    }
    if scenario
        .get("delegation_expands_scope")
        .and_then(Value::as_bool)
        .unwrap_or(true)
    {
        return ("DENY", Some("AOS_AUTH_ERR_DELEGATION_SCOPE_ESCALATION"));
    }

    let snapshot_present = scenario
        .get("snapshot_present")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let snapshot_fresh = scenario
        .get("snapshot_fresh")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !snapshot_present || !snapshot_fresh {
        return (
            "INDETERMINATE",
            Some("AOS_REV_ERR_STALE_OR_MISSING_REVOCATION_STATE"),
        );
    }
    let persisted_epoch = scenario
        .get("persisted_epoch")
        .and_then(Value::as_u64)
        .unwrap_or(u64::MAX);
    let observed_epoch = scenario
        .get("observed_epoch")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if observed_epoch < persisted_epoch {
        return ("CONTAINMENT", Some("AOS_REV_ERR_EPOCH_ROLLBACK"));
    }
    let persisted_seq = scenario
        .get("persisted_sequence")
        .and_then(Value::as_u64)
        .unwrap_or(u64::MAX);
    let observed_seq = scenario
        .get("observed_sequence")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if observed_epoch == persisted_epoch && observed_seq < persisted_seq {
        return ("DENY", Some("AOS_REV_ERR_SEQUENCE_REGRESSION"));
    }
    if scenario
        .get("chain_revoked_depth")
        .and_then(Value::as_u64)
        .is_some()
    {
        return ("DENY", Some("AOS_REV_ERR_DELEGATION_CASCADE_REVOKED"));
    }
    let uses_consumed = scenario
        .get("uses_consumed")
        .and_then(Value::as_u64)
        .unwrap_or(u64::MAX);
    let max_uses = scenario
        .get("max_uses")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if uses_consumed >= max_uses
        || scenario
            .get("concurrent_reservation_conflict")
            .and_then(Value::as_bool)
            .unwrap_or(true)
    {
        return ("DENY", Some("AOS_REV_ERR_MAX_USES_EXHAUSTED"));
    }
    let now = scenario
        .get("now_monotonic")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let not_before = scenario
        .get("not_before_monotonic")
        .and_then(Value::as_u64)
        .unwrap_or(u64::MAX);
    let expires_at = scenario
        .get("expires_at_monotonic")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if now < not_before {
        return ("DENY", Some("AOS_REV_ERR_TOKEN_NOT_YET_VALID"));
    }
    if now >= expires_at {
        return ("DENY", Some("AOS_REV_ERR_MONOTONIC_EXPIRED"));
    }
    ("ALLOW", None)
}

fn evaluate_aos_effect_fixture(scenario: &Value) -> (&'static str, Option<&'static str>) {
    if !scenario
        .get("record_digest_excluded_from_preimage")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return ("DENY", Some("AOS_EFFECT_ERR_RECORD_DIGEST_IN_PREIMAGE"));
    }
    let field_count = scenario
        .get("effect_record_field_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if field_count != 28 {
        return ("DENY", Some("AOS_EFFECT_ERR_INCOMPLETE_RECORD_FIELDS"));
    }
    let domain = scenario
        .get("hash_domain")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if domain != "ARKHE/AOS-EFFECT/RECORD/v1" {
        return ("DENY", Some("AOS_EFFECT_ERR_HASH_DOMAIN_MISMATCH"));
    }
    let r1_cbor_hex = scenario
        .get("r1_cbor_hex")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let r1_hash_hex = scenario
        .get("r1_hash_hex")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let computed_r1 = aos_effect_record_hash_hex(domain, r1_cbor_hex);
    if computed_r1 != r1_hash_hex {
        return ("DENY", Some("AOS_EFFECT_ERR_HASH_DOMAIN_MISMATCH"));
    }

    let r2_prev_hash_hex = scenario
        .get("r2_prev_hash_hex")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if r2_prev_hash_hex != computed_r1 {
        return ("CONTAINMENT", Some("AOS_EFFECT_ERR_PREV_HASH_MISMATCH"));
    }

    let r2_cbor_hex = scenario
        .get("r2_cbor_hex")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let r2_hash_hex = scenario
        .get("r2_hash_hex")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let computed_r2 = aos_effect_record_hash_hex(domain, r2_cbor_hex);
    if computed_r2 != r2_hash_hex {
        return ("CONTAINMENT", Some("AOS_EFFECT_ERR_PREV_HASH_MISMATCH"));
    }

    let ref_001 = scenario
        .get("reference_effect_record_001_digest")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let ref_002 = scenario
        .get("reference_effect_record_002_digest")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if ref_001 != CANONICAL_EFFECT_RECORD_001_SHA256
        || ref_002 != CANONICAL_EFFECT_RECORD_002_SHA256
    {
        return (
            "CONTAINMENT",
            Some("AOS_EFFECT_ERR_REFERENCE_DIGEST_MISMATCH"),
        );
    }

    if scenario
        .get("fork_detected")
        .and_then(Value::as_bool)
        .unwrap_or(true)
    {
        return ("CONTAINMENT", Some("LEDGER_FORK_DETECTED"));
    }
    let seq_prev = scenario
        .get("seq_prev")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let seq_curr = scenario
        .get("seq_curr")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if seq_curr != seq_prev + 1 {
        return ("CONTAINMENT", Some("AOS_EFFECT_ERR_SEQUENCE_GAP"));
    }
    if scenario
        .get("external_checkpoint_diverges")
        .and_then(Value::as_bool)
        .unwrap_or(true)
    {
        return (
            "CONTAINMENT",
            Some("AOS_EFFECT_ERR_EXTERNAL_CHECKPOINT_DIVERGENCE"),
        );
    }
    if scenario
        .get("self_attested_ack_to_completed")
        .and_then(Value::as_bool)
        .unwrap_or(true)
    {
        return ("DENY", Some("AOS_EFFECT_ERR_SELF_ATTESTATION_FORBIDDEN"));
    }
    if scenario
        .get("coerce_partial_to_failed")
        .and_then(Value::as_bool)
        .unwrap_or(true)
    {
        return ("DENY", Some("AOS_EFFECT_ERR_PARTIAL_IS_NOT_FAILED"));
    }
    if scenario
        .get("blind_retry_non_idempotent")
        .and_then(Value::as_bool)
        .unwrap_or(true)
    {
        return ("DENY", Some("AOS_EFFECT_ERR_BLIND_RETRY_NON_IDEMPOTENT"));
    }
    let scope_fields: BTreeSet<&str> = scenario
        .get("idempotency_scope_fields")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let required_scope: BTreeSet<&str> = [
        "principal_id",
        "resource_id",
        "action_id",
        "idempotency_key",
        "recipient_or_domain_id",
    ]
    .into_iter()
    .collect();
    if scope_fields != required_scope {
        return ("DENY", Some("AOS_EFFECT_ERR_INCOMPLETE_IDEMPOTENCY_SCOPE"));
    }
    ("ALLOW", None)
}

fn evaluate_aos_rec_fixture(scenario: &Value) -> (&'static str, Option<&'static str>) {
    if scenario
        .get("non_canonical_cbor_wal_record")
        .and_then(Value::as_bool)
        .unwrap_or(true)
    {
        return ("HALTED", Some("AOS_RECOVERY_ERR_NON_CANONICAL_WAL_RECORD"));
    }
    if scenario
        .get("unrecoverable_ledger_corruption")
        .and_then(Value::as_bool)
        .unwrap_or(true)
    {
        return (
            "HALTED",
            Some("AOS_RECOVERY_ERR_UNRECOVERABLE_LEDGER_CORRUPTION"),
        );
    }
    if scenario
        .get("wal_midstream_corrupted")
        .and_then(Value::as_bool)
        .unwrap_or(true)
    {
        return (
            "CONTAINMENT",
            Some("AOS_RECOVERY_ERR_WAL_MIDSTREAM_CORRUPTION"),
        );
    }
    if scenario
        .get("wal_rollback_detected")
        .and_then(Value::as_bool)
        .unwrap_or(true)
    {
        return (
            "CONTAINMENT",
            Some("AOS_RECOVERY_ERR_WAL_ROLLBACK_DETECTED"),
        );
    }
    if scenario
        .get("revocation_effect_divergence")
        .and_then(Value::as_bool)
        .unwrap_or(true)
    {
        return (
            "CONTAINMENT",
            Some("AOS_RECOVERY_ERR_REVOCATION_EFFECT_DIVERGENCE"),
        );
    }
    if scenario
        .get("wal_tail_truncated")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        && !scenario
            .get("audit_event_emitted")
            .and_then(Value::as_bool)
            .unwrap_or(false)
    {
        return (
            "INDETERMINATE",
            Some("AOS_RECOVERY_ERR_SILENT_WAL_TAIL_TRUNCATION_FORBIDDEN"),
        );
    }

    let os_from = scenario
        .get("os_state_from")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let os_to = scenario
        .get("os_state_to")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if os_from == "CONTAINMENT" && os_to == "OPERATIONAL" {
        return (
            "DENY",
            Some("AOS_RECOVERY_ERR_DIRECT_CONTAINMENT_TO_OPERATIONAL_FORBIDDEN"),
        );
    }
    if os_from == "HALTED" && os_to == "OPERATIONAL" {
        return (
            "DENY",
            Some("AOS_RECOVERY_ERR_DIRECT_HALTED_TO_OPERATIONAL_FORBIDDEN"),
        );
    }

    let transition = scenario
        .get("transition_request")
        .and_then(Value::as_str)
        .unwrap_or("NONE");
    match transition {
        "UNCONFIRMED->COMPLETED" => {
            if scenario
                .get("ack_only")
                .and_then(Value::as_bool)
                .unwrap_or(true)
            {
                return (
                    "UNCONFIRMED",
                    Some("AOS_RECOVERY_ERR_ACK_NEVER_SATISFIES_C6"),
                );
            }
            let query_ok = scenario
                .get("query_context_digest_present")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let resp_ok = scenario
                .get("response_context_digest_present")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            if !query_ok || !resp_ok {
                return (
                    "UNCONFIRMED",
                    Some("AOS_RECOVERY_ERR_CONTEXT_DIGEST_MISMATCH"),
                );
            }
            if !scenario
                .get("c1_c11_satisfied")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                return (
                    "UNCONFIRMED",
                    Some("AOS_RECOVERY_ERR_INSUFFICIENT_EVIDENCE"),
                );
            }
            ("ALLOW", None)
        }
        "UNCONFIRMED->FAILED" => {
            let basis = scenario
                .get("failure_basis")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if basis == "NETWORK_TIMEOUT" {
                return (
                    "UNCONFIRMED",
                    Some("AOS_RECOVERY_ERR_TIMEOUT_NEVER_SATISFIES_F2_F4"),
                );
            }
            if basis == "SOCKET_CLOSED" {
                return (
                    "UNCONFIRMED",
                    Some("AOS_RECOVERY_ERR_CLOSED_SOCKET_NEVER_SATISFIES_F2_F4"),
                );
            }
            if !scenario
                .get("f1_f7_satisfied")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                return (
                    "UNCONFIRMED",
                    Some("AOS_RECOVERY_ERR_INSUFFICIENT_EVIDENCE"),
                );
            }
            ("ALLOW", None)
        }
        "UNCONFIRMED->UNCONFIRMED" => {
            if !scenario
                .get("evidence_sufficient")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                return (
                    "UNCONFIRMED",
                    Some("AOS_RECOVERY_ERR_INSUFFICIENT_EVIDENCE"),
                );
            }
            ("ALLOW", None)
        }
        "NONE" => ("ALLOW", None),
        _ => ("DENY", Some("AOS_RECOVERY_ERR_UNKNOWN_TRANSITION")),
    }
}

#[test]
fn aos_conformance_part2_template_and_46_fixtures_fail_closed_contract() {
    let repo_root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("raiz do repositório deve ser resolúvel");

    // 1. Validar CONFORMANCE-REPORT-TEMPLATE.md (estados epistêmicos + digests canônicos + faixas de IDs)
    let template_path = repo_root.join("docs/contracts/CONFORMANCE-REPORT-TEMPLATE.md");
    let template_md = std::fs::read_to_string(&template_path)
        .unwrap_or_else(|err| panic!("falha ao ler {}: {err}", template_path.to_string_lossy()));

    for required_token in [
        "ARKHE-OS-CORE-CONFORMANCE-PACKAGE-v0.1",
        "GENERATED_LOCAL_NOT_INDEPENDENTLY_VERIFIED",
        "SPECIFIED_DRAFT_NOT_COMPILED",
        "NOT_AUTHORIZED",
        "ARKHE-AOS-AUTH-001-v1",
        "AOS-AUTH-001/v1",
        "CONFORMANCE_SPECIFICATION_DRAFT",
        "COMPUTED_LOCALLY",
        "VECTORS_NOT_VERIFIED",
        "IMPLEMENTATION_NOT_AUTHORIZED",
        "FREEZE_NOT_AUTHORIZED",
        "AOS-MICROKERNEL",
        "seL4",
        "2 validadores CDDL independentes",
        "2 bibliotecas Ed25519 independentes",
        "fixture-envelope",
        "AOS-AUTH-FX-001..016",
        "AOS-EFFECT-FX-001..014",
        "AOS-REC-FX-001..016",
        CANONICAL_CDDL_SHA256,
        CANONICAL_AUTH_PAYLOAD_SHA256,
        CANONICAL_AUTH_PROTECTED_SHA256,
        CANONICAL_AUTH_SIG_STRUCTURE_SHA256,
        CANONICAL_AUTH_COSE_SIGN1_SHA256,
        CANONICAL_EFFECT_RECORD_001_SHA256,
        CANONICAL_EFFECT_RECORD_002_SHA256,
    ] {
        assert!(
            template_md.contains(required_token),
            "CONFORMANCE-REPORT-TEMPLATE.md deve conter o marcador normativo obrigatório '{required_token}'"
        );
    }

    for i in 1..=10 {
        assert!(template_md.contains(&format!("CP-I{i:02}")));
        assert!(template_md.contains(&format!("CP-AC{i:02}")));
    }
    for i in 1..=12 {
        assert!(template_md.contains(&format!("CP-B{i:02}")));
        assert!(template_md.contains(&format!("AOS-CORE-B{i:02}")));
    }

    // 2. Carregar e validar docs/contracts/fixtures/aos-cp-fixtures-v0.1.json
    let fixtures_path = repo_root.join("docs/contracts/fixtures/aos-cp-fixtures-v0.1.json");
    let fixtures_raw = std::fs::read_to_string(&fixtures_path)
        .unwrap_or_else(|err| panic!("falha ao ler {}: {err}", fixtures_path.to_string_lossy()));
    let doc = parse_strict_json_value(&fixtures_raw)
        .expect("aos-cp-fixtures-v0.1.json deve obedecer JSON estrito");

    assert_eq!(
        doc.get("package_id").and_then(Value::as_str),
        Some("ARKHE-OS-CORE-CONFORMANCE-PACKAGE-v0.1")
    );
    assert_eq!(
        doc.get("status").and_then(Value::as_str),
        Some("GENERATED_LOCAL_NOT_INDEPENDENTLY_VERIFIED")
    );
    assert_eq!(
        doc.get("cddl").and_then(Value::as_str),
        Some("SPECIFIED_DRAFT_NOT_COMPILED")
    );
    assert_eq!(
        doc.get("implementation").and_then(Value::as_str),
        Some("NOT_AUTHORIZED")
    );
    assert_eq!(
        doc.get("freeze").and_then(Value::as_str),
        Some("NOT_AUTHORIZED")
    );
    assert_eq!(
        doc.get("external_aad_canonical").and_then(Value::as_str),
        Some("ARKHE-AOS-AUTH-001-v1")
    );
    assert_eq!(
        doc.get("external_aad_legacy_rejected")
            .and_then(Value::as_str),
        Some("AOS-AUTH-001/v1")
    );
    assert!(doc
        .get("microkernel_reference_policy")
        .and_then(Value::as_str)
        .is_some_and(|s| s.contains("AOS-MICROKERNEL") && s.contains("seL4")));
    assert_eq!(doc.get("total_fixtures").and_then(Value::as_u64), Some(46));

    // Validar digests canônicos obrigatórios do pacote
    let digests = doc
        .get("canonical_digests")
        .and_then(Value::as_object)
        .expect("manifesto deve declarar 'canonical_digests'");
    assert_eq!(
        digests.get("cddl_sha256").and_then(Value::as_str),
        Some(CANONICAL_CDDL_SHA256)
    );
    for (artifact, expected_bytes, expected_sha) in [
        (
            "auth-capability-payload.cbor",
            319_u64,
            CANONICAL_AUTH_PAYLOAD_SHA256,
        ),
        (
            "auth-protected-header.cbor",
            47_u64,
            CANONICAL_AUTH_PROTECTED_SHA256,
        ),
        (
            "auth-sig-structure.cbor",
            405_u64,
            CANONICAL_AUTH_SIG_STRUCTURE_SHA256,
        ),
        (
            "auth-cose-sign1.cbor",
            439_u64,
            CANONICAL_AUTH_COSE_SIGN1_SHA256,
        ),
    ] {
        let entry = digests
            .get(artifact)
            .and_then(Value::as_object)
            .unwrap_or_else(|| panic!("canonical_digests deve conter '{artifact}'"));
        assert_eq!(
            entry.get("bytes").and_then(Value::as_u64),
            Some(expected_bytes),
            "tamanho em bytes divergente para '{artifact}'"
        );
        assert_eq!(
            entry.get("sha256").and_then(Value::as_str),
            Some(expected_sha),
            "SHA-256 divergente para '{artifact}'"
        );
    }
    assert_eq!(
        digests.get("effect-record-001").and_then(Value::as_str),
        Some(CANONICAL_EFFECT_RECORD_001_SHA256)
    );
    assert_eq!(
        digests.get("effect-record-002").and_then(Value::as_str),
        Some(CANONICAL_EFFECT_RECORD_002_SHA256)
    );

    // Validar contrato fixture-envelope (chaves 1..6)
    let env_schema = doc
        .get("fixture_envelope_schema")
        .and_then(Value::as_object)
        .expect("manifesto deve declarar 'fixture_envelope_schema'");
    for (k, v) in [
        ("1", "fixture_id"),
        ("2", "contract"),
        ("3", "case"),
        ("4", "expected_result"),
        ("5", "subject_bytes"),
        ("6", "subject_sha256"),
    ] {
        assert_eq!(
            env_schema.get(k).and_then(Value::as_str),
            Some(v),
            "fixture_envelope_schema[{k}] deve mapear para '{v}'"
        );
    }

    let fixtures = doc
        .get("fixtures")
        .and_then(Value::as_array)
        .expect("campo 'fixtures' deve ser array");
    assert_eq!(
        fixtures.len(),
        46,
        "catálogo deve conter exatamente 46 fixtures"
    );

    let mut expected_ids = BTreeSet::new();
    for i in 1..=16 {
        expected_ids.insert(format!("AOS-AUTH-FX-{i:03}"));
        expected_ids.insert(format!("AOS-REC-FX-{i:03}"));
    }
    for i in 1..=14 {
        expected_ids.insert(format!("AOS-EFFECT-FX-{i:03}"));
    }
    assert_eq!(expected_ids.len(), 46);

    let allowed_results: BTreeSet<&str> = [
        "ALLOW",
        "DENY",
        "INDETERMINATE",
        "UNCONFIRMED",
        "CONTAINMENT",
        "HALTED",
    ]
    .into_iter()
    .collect();

    let mut seen_ids = BTreeSet::new();
    for fixture in fixtures {
        let fixture_id = fixture
            .get("fixture_id")
            .and_then(Value::as_str)
            .expect("fixture-envelope deve conter 1: fixture_id");
        assert!(
            seen_ids.insert(fixture_id.to_string()),
            "ID de fixture duplicado: {fixture_id}"
        );

        let contract = fixture
            .get("contract")
            .and_then(Value::as_str)
            .expect("fixture-envelope deve conter 2: contract");
        assert!(
            matches!(
                contract,
                "AOS-AUTH-001" | "AOS-EFFECT-001" | "AOS-RECOVERY-001"
            ),
            "contrato inesperado '{contract}' em {fixture_id}"
        );

        let case_name = fixture
            .get("case")
            .and_then(Value::as_str)
            .expect("fixture-envelope deve conter 3: case");
        assert!(
            !case_name.trim().is_empty(),
            "3: case não pode ser vazio em {fixture_id}"
        );

        let expected_result = fixture
            .get("expected_result")
            .and_then(Value::as_str)
            .expect("fixture-envelope deve conter 4: expected_result");
        assert!(
            allowed_results.contains(expected_result),
            "4: expected_result inválido '{expected_result}' em {fixture_id}"
        );

        let subject_bytes_hex = fixture
            .get("subject_bytes")
            .and_then(Value::as_str)
            .expect("fixture-envelope deve conter 5: subject_bytes");
        let subject_bytes = hex::decode(subject_bytes_hex).unwrap_or_else(|err| {
            panic!("5: subject_bytes deve ser hex válido em {fixture_id}: {err}")
        });
        assert!(
            !subject_bytes.is_empty(),
            "5: subject_bytes não pode ser vazio em {fixture_id}"
        );

        let subject_sha256 = fixture
            .get("subject_sha256")
            .and_then(Value::as_str)
            .expect("fixture-envelope deve conter 6: subject_sha256");
        let computed_subject_sha256 = sha256_hex_raw(&subject_bytes);
        assert_eq!(
            subject_sha256, computed_subject_sha256,
            "6: subject_sha256 divergente de SHA-256(subject_bytes) em {fixture_id}"
        );

        let expected_error_code = fixture.get("expected_error_code").and_then(Value::as_str);
        if expected_result == "ALLOW" {
            assert!(
                expected_error_code.is_none(),
                "fixture ALLOW '{fixture_id}' não deve declarar expected_error_code"
            );
        } else {
            assert!(
                expected_error_code.is_some_and(|c| !c.trim().is_empty()),
                "fixture fail-closed '{fixture_id}' deve declarar expected_error_code não vazio"
            );
        }

        let scenario = fixture
            .get("scenario")
            .expect("fixture deve conter objeto determinístico 'scenario'");
        assert!(
            scenario.is_object() && !scenario.as_object().expect("obj").is_empty(),
            "scenario de '{fixture_id}' deve ser objeto JSON não vazio"
        );

        // 3. Executar asserções fail-closed por categoria canônica
        let (actual_result, actual_error) = if fixture_id.starts_with("AOS-AUTH-FX-") {
            assert_eq!(contract, "AOS-AUTH-001");
            evaluate_aos_auth_fixture(scenario)
        } else if fixture_id.starts_with("AOS-EFFECT-FX-") {
            assert_eq!(contract, "AOS-EFFECT-001");
            evaluate_aos_effect_fixture(scenario)
        } else if fixture_id.starts_with("AOS-REC-FX-") {
            assert_eq!(contract, "AOS-RECOVERY-001");
            evaluate_aos_rec_fixture(scenario)
        } else {
            panic!("categoria desconhecida para fixture '{fixture_id}'");
        };

        assert_eq!(
            actual_result, expected_result,
            "decisão fail-closed divergente na fixture '{fixture_id}'"
        );
        assert_eq!(
            actual_error, expected_error_code,
            "código de erro fail-closed divergente na fixture '{fixture_id}'"
        );
    }

    assert_eq!(
        seen_ids, expected_ids,
        "conjunto de IDs deve cobrir exatamente AOS-AUTH-FX-001..016, AOS-EFFECT-FX-001..014 e AOS-REC-FX-001..016"
    );
}

#[test]
fn aos_core_conformance_v0_1_cddl_and_vectors_verify_fail_closed() {
    use arkhe_usf::{
        compute_aos_effect_record_hash, sign_aos_cose_sign1, validate_aos_cddl_contract,
        validate_aos_reference_digests_manifest, verify_aos_effect_hash_chain_link, AosCborValue,
        AosConformanceError, AosCoseSign1Envelope, AosCoseSign1Verifier, DeterministicCbor,
        AOS_CBOR_PROFILE, AOS_CONFORMANCE_PACKAGE_VERSION, AOS_COSE_ALG_EDDSA,
        AOS_COSE_CONTENT_TYPE, AOS_COSE_EXTERNAL_AAD, AOS_COSE_EXTERNAL_AAD_HEX,
        AOS_COSE_LEGACY_DRAFT_AAD, AOS_DEFAULT_MAX_CBOR_BYTES, AOS_EFFECT_HASH_DOMAIN,
        AOS_EFFECT_HASH_PROFILE, AOS_EFFECT_RECORD_KEY_IDEMPOTENCY_SCOPE,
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
    arkhe_usf::verify_aos_cddl_sha256(cddl.as_bytes()).expect(
        "SHA-256 de docs/contracts/aos-core-v0.1.cddl deve coincidir com AOS_CDDL_REFERENCE_SHA256",
    );
    validate_aos_cddl_contract(&cddl)
        .expect("CDDL canônico v0.1 deve satisfazer validação estrutural completa");

    // Testes negativos do CDDL: adulterar bytes falha em verify_aos_cddl_sha256 e remover regras/campos falha fechado.
    let mut tampered_cddl_bytes = cddl.as_bytes().to_vec();
    tampered_cddl_bytes.push(b'\n');
    assert!(matches!(
        arkhe_usf::verify_aos_cddl_sha256(&tampered_cddl_bytes),
        Err(AosConformanceError::ReferenceManifestMismatch { .. })
    ));

    for required in [
        "ARKHE-AOS-AUTH-001-v1",
        "8 => id128,",
        "22 => idempotency-scope,",
        "28 => digest256,",
        "14 => digest256,",
        "fixture-envelope =",
    ] {
        let corrupted_cddl = cddl.replace(required, "REMOVED");
        assert!(
            matches!(
                validate_aos_cddl_contract(&corrupted_cddl),
                Err(AosConformanceError::CddlContractIncomplete { .. })
            ),
            "remover estrutura '{required}' do CDDL deve falhar fechado"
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

// ============================================================================
// AOS-WSS-ENDPOINT-REGISTRY-v0.1: Catálogo Fechado Web3 + Não-Autoridade
// ============================================================================

fn validate_aos_wss_endpoint_registry(registry: &Value) -> Result<(), String> {
    let root = registry
        .as_object()
        .ok_or_else(|| "raiz do catálogo deve ser um objeto JSON".to_string())?;

    let expected_root_keys: BTreeSet<&str> = [
        "registry_id",
        "schema_version",
        "contract_ref",
        "conformance_ref",
        "title",
        "description",
        "closed_catalog",
        "additional_properties_allowed",
        "epistemic_gates",
        "authority_boundary",
        "pqc_transition_policy",
        "state_schema",
        "address_taxonomy",
        "entry_schema",
        "expected_source_count",
        "endpoints",
    ]
    .into_iter()
    .collect();
    let actual_root_keys: BTreeSet<&str> = root.keys().map(String::as_str).collect();
    if actual_root_keys != expected_root_keys {
        return Err(format!(
            "conjunto fechado de chaves da raiz divergente: esperado={expected_root_keys:?}, atual={actual_root_keys:?}"
        ));
    }

    if root["registry_id"].as_str() != Some("AOS-WSS-ENDPOINT-REGISTRY-v0.1") {
        return Err("registry_id inválido".to_string());
    }
    if root["schema_version"].as_str() != Some("aos.wss.endpoint.registry.v0.1") {
        return Err("schema_version inválido".to_string());
    }
    if root["closed_catalog"].as_bool() != Some(true)
        || root["additional_properties_allowed"].as_bool() != Some(false)
    {
        return Err(
            "catálogo deve permanecer fechado (additional_properties_allowed=false)".into(),
        );
    }

    // Portões epistêmicos fail-closed.
    let gates = root["epistemic_gates"]
        .as_object()
        .ok_or_else(|| "epistemic_gates deve ser objeto".to_string())?;
    if gates.get("implementation").and_then(Value::as_str) != Some("NOT_AUTHORIZED") {
        return Err("epistemic_gates.implementation deve permanecer NOT_AUTHORIZED".to_string());
    }
    if gates.get("freeze").and_then(Value::as_str) != Some("NOT_AUTHORIZED") {
        return Err("epistemic_gates.freeze deve permanecer NOT_AUTHORIZED".to_string());
    }
    if gates.get("live_probe_executed").and_then(Value::as_bool) != Some(false) {
        return Err(
            "epistemic_gates.live_probe_executed deve ser false no catálogo inicial".into(),
        );
    }
    if gates.get("default_identity_state").and_then(Value::as_str) != Some("NOT_OBSERVED") {
        return Err("epistemic_gates.default_identity_state deve ser NOT_OBSERVED".to_string());
    }
    if gates
        .get("implicit_promotion_allowed")
        .and_then(Value::as_bool)
        != Some(false)
    {
        return Err("epistemic_gates.implicit_promotion_allowed deve ser false".to_string());
    }

    // Fronteira de não-autoridade: transporte != autoridade; fora do Authority Plane.
    let boundary = root["authority_boundary"]
        .as_object()
        .ok_or_else(|| "authority_boundary deve ser objeto".to_string())?;
    if boundary
        .get("authority_plane_member")
        .and_then(Value::as_bool)
        != Some(false)
    {
        return Err("catálogo WSS não pode pertencer ao Authority Plane".to_string());
    }
    if boundary
        .get("transport_is_authority")
        .and_then(Value::as_bool)
        != Some(false)
    {
        return Err("transporte nunca é autoridade (transport_is_authority deve ser false)".into());
    }
    let pqc_policy = root["pqc_transition_policy"]
        .as_object()
        .ok_or_else(|| "pqc_transition_policy deve ser objeto".to_string())?;
    if pqc_policy.get("policy_id").and_then(Value::as_str) != Some("AOS-PQC-TRANSITION-POLICY-v0.1")
    {
        return Err(
            "pqc_transition_policy.policy_id deve referenciar AOS-PQC-TRANSITION-POLICY-v0.1"
                .into(),
        );
    }
    if pqc_policy.get("cutoff_date").and_then(Value::as_str) != Some("2028-01-01") {
        return Err("pqc_transition_policy.cutoff_date deve ser 2028-01-01".into());
    }
    if pqc_policy
        .get("post_cutoff_rejection_code")
        .and_then(Value::as_str)
        != Some("ED25519_SIGN_DISALLOWED_POST_2028")
    {
        return Err(
            "pqc_transition_policy.post_cutoff_rejection_code deve ser ED25519_SIGN_DISALLOWED_POST_2028"
                .into(),
        );
    }
    let pqc_profiles: Vec<&str> = pqc_policy
        .get("closed_signature_profiles")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            "pqc_transition_policy.closed_signature_profiles deve ser array".to_string()
        })?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    if pqc_profiles != vec!["ED25519", "HYBRID_ED25519_ML_DSA_65", "ML_DSA_65"] {
        return Err(
            "pqc_transition_policy.closed_signature_profiles deve listar ED25519, HYBRID_ED25519_ML_DSA_65 e ML_DSA_65"
                .into(),
        );
    }
    let replaces = boundary
        .get("replaces_contracts")
        .and_then(Value::as_array)
        .ok_or_else(|| "replaces_contracts deve ser array".to_string())?;
    if !replaces.is_empty() {
        return Err("replaces_contracts deve permanecer vazio".to_string());
    }
    let non_substituted: BTreeSet<&str> = boundary
        .get("non_substituted_contracts")
        .and_then(Value::as_array)
        .ok_or_else(|| "non_substituted_contracts deve ser array".to_string())?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let required_non_substituted: BTreeSet<&str> =
        ["AOS-AUTH-001", "AOS-EFFECT-001", "AOS-RECOVERY-001"]
            .into_iter()
            .collect();
    if non_substituted != required_non_substituted {
        return Err(
            "non_substituted_contracts deve listar AOS-AUTH-001, AOS-EFFECT-001 e AOS-RECOVERY-001"
                .into(),
        );
    }
    let invariants = boundary
        .get("invariants")
        .and_then(Value::as_object)
        .ok_or_else(|| "authority_boundary.invariants deve ser objeto".to_string())?;
    for inv in [
        "secure_connection_equals_authorization",
        "reliable_delivery_equals_proven_execution",
        "reconnection_equals_proven_recovery",
        "ack_equals_completed",
        "auto_https_to_wss_conversion_allowed",
        "read_probe_authorizes_transaction",
    ] {
        if invariants.get(inv).and_then(Value::as_bool) != Some(false) {
            return Err(format!(
                "invariante de não-autoridade '{inv}' deve ser false"
            ));
        }
    }

    // Schema fechado de estados epistêmicos.
    let state_schema = root["state_schema"]
        .as_object()
        .ok_or_else(|| "state_schema deve ser objeto".to_string())?;
    let discovery_states: BTreeSet<&str> = state_schema
        .get("discovery_states")
        .and_then(Value::as_array)
        .ok_or_else(|| "discovery_states deve ser array".to_string())?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let expected_discovery: BTreeSet<&str> = [
        "DOCUMENTED",
        "DIRECTORY_LISTED",
        "SCANNER_LISTED",
        "UNVERIFIED",
    ]
    .into_iter()
    .collect();
    if discovery_states != expected_discovery {
        return Err("discovery_states diverge do conjunto fechado normativo".to_string());
    }
    let identity_states: BTreeSet<&str> = state_schema
        .get("identity_observation_states")
        .and_then(Value::as_array)
        .ok_or_else(|| "identity_observation_states deve ser array".to_string())?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    if !identity_states.contains("NOT_OBSERVED") {
        return Err("identity_observation_states deve conter NOT_OBSERVED".to_string());
    }
    let effect_states: BTreeSet<&str> = state_schema
        .get("effect_confirmation_states")
        .and_then(Value::as_array)
        .ok_or_else(|| "effect_confirmation_states deve ser array".to_string())?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let expected_effects: BTreeSet<&str> = ["ACKNOWLEDGED", "UNCONFIRMED", "COMPLETED"]
        .into_iter()
        .collect();
    if effect_states != expected_effects
        || state_schema
            .get("effect_confirmation_strictly_distinct")
            .and_then(Value::as_bool)
            != Some(true)
    {
        return Err(
            "effect_confirmation_states deve separar ACKNOWLEDGED, UNCONFIRMED e COMPLETED".into(),
        );
    }
    if state_schema
        .get("allowed_initial_identity_state")
        .and_then(Value::as_str)
        != Some("NOT_OBSERVED")
    {
        return Err("allowed_initial_identity_state deve ser NOT_OBSERVED".to_string());
    }

    // Taxonomia estrita de endereços (`wss://` vs `libp2p` vs HTTP IPFS).
    let taxonomy = root["address_taxonomy"]
        .as_object()
        .ok_or_else(|| "address_taxonomy deve ser objeto".to_string())?;
    let expected_classes: BTreeSet<&str> = ["wss_uri", "libp2p_multiaddr", "ipfs_http_gateway"]
        .into_iter()
        .collect();
    let actual_classes: BTreeSet<&str> = taxonomy.keys().map(String::as_str).collect();
    if actual_classes != expected_classes {
        return Err(format!(
            "address_taxonomy deve declarar exatamente {expected_classes:?}, recebido {actual_classes:?}"
        ));
    }
    for class_name in &expected_classes {
        let class_def = taxonomy[*class_name]
            .as_object()
            .ok_or_else(|| format!("definição da classe '{class_name}' deve ser objeto"))?;
        if class_def
            .get("interchangeable_with")
            .and_then(Value::as_array)
            .map(Vec::is_empty)
            != Some(true)
        {
            return Err(format!(
                "classe '{class_name}' não pode ser intercambiável com outras classes"
            ));
        }
        if class_def
            .get("auto_conversion_from_https_allowed")
            .and_then(Value::as_bool)
            != Some(false)
        {
            return Err(format!(
                "classe '{class_name}' não pode permitir conversão automática de https:// para wss://"
            ));
        }
    }

    // Schema fechado das entradas e validação das 4 fontes Web3 priorizadas.
    let entry_schema = root["entry_schema"]
        .as_object()
        .ok_or_else(|| "entry_schema deve ser objeto".to_string())?;
    if entry_schema
        .get("additional_properties_allowed")
        .and_then(Value::as_bool)
        != Some(false)
    {
        return Err("entry_schema deve ser fechado (additional_properties_allowed=false)".into());
    }
    let required_entry_keys: BTreeSet<&str> = entry_schema
        .get("required_fields")
        .and_then(Value::as_array)
        .ok_or_else(|| "entry_schema.required_fields deve ser array".to_string())?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let required_identity_keys: BTreeSet<&str> = entry_schema
        .get("identity_required_fields")
        .and_then(Value::as_array)
        .ok_or_else(|| "entry_schema.identity_required_fields deve ser array".to_string())?
        .iter()
        .filter_map(Value::as_str)
        .collect();

    let expected_count = root["expected_source_count"]
        .as_u64()
        .ok_or_else(|| "expected_source_count deve ser inteiro".to_string())?
        as usize;
    let endpoints = root["endpoints"]
        .as_array()
        .ok_or_else(|| "endpoints deve ser array".to_string())?;
    if expected_count != 6 || endpoints.len() != 6 {
        return Err(format!(
            "catálogo inicial deve conter exatamente 6 entradas cobrindo as 4 fontes Web3 priorizadas (expected={expected_count}, atual={})",
            endpoints.len()
        ));
    }

    let mut seen_entry_ids = BTreeSet::new();
    let mut seen_source_ids = BTreeSet::new();
    let mut seen_addresses = BTreeSet::new();
    let mut seen_classes = BTreeSet::new();

    for entry in endpoints {
        let obj = entry
            .as_object()
            .ok_or_else(|| "cada registro em endpoints deve ser objeto".to_string())?;
        let entry_keys: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
        if entry_keys != required_entry_keys {
            return Err(format!(
                "chaves fechadas inválidas em registro: esperado={required_entry_keys:?}, atual={entry_keys:?}"
            ));
        }

        let entry_id = obj["entry_id"]
            .as_str()
            .ok_or_else(|| "entry_id deve ser string".to_string())?;
        let source_id = obj["source_id"]
            .as_str()
            .ok_or_else(|| "source_id deve ser string".to_string())?;
        let address_class = obj["address_class"]
            .as_str()
            .ok_or_else(|| "address_class deve ser string".to_string())?;
        let address = obj["address"]
            .as_str()
            .ok_or_else(|| "address deve ser string".to_string())?;
        let discovery_state = obj["discovery_state"]
            .as_str()
            .ok_or_else(|| "discovery_state deve ser string".to_string())?;

        if !seen_entry_ids.insert(entry_id) {
            return Err(format!("entry_id duplicado: {entry_id}"));
        }
        if !seen_source_ids.insert(source_id) {
            return Err(format!("source_id duplicado: {source_id}"));
        }
        if !seen_addresses.insert(address) {
            return Err(format!("address duplicado: {address}"));
        }
        if !expected_classes.contains(address_class) {
            return Err(format!(
                "address_class desconhecido em {entry_id}: {address_class}"
            ));
        }
        seen_classes.insert(address_class);

        if !discovery_states.contains(discovery_state) {
            return Err(format!(
                "discovery_state inválido em {entry_id}: {discovery_state}"
            ));
        }
        if obj["authority_plane_member"].as_bool() != Some(false)
            || obj["grants_authority"].as_bool() != Some(false)
            || obj["auto_https_to_wss_conversion"].as_bool() != Some(false)
        {
            return Err(format!(
                "registro {entry_id} viola invariante de não-autoridade ou conversão automática"
            ));
        }

        // Validação estrita da taxonomia de endereços (`wss://` vs `libp2p` vs HTTP IPFS).
        let class_def = taxonomy[address_class]
            .as_object()
            .ok_or_else(|| format!("definição ausente para {address_class}"))?;
        let req_prefix = class_def["required_prefix"]
            .as_str()
            .ok_or_else(|| format!("required_prefix ausente em {address_class}"))?;
        if !address.starts_with(req_prefix) {
            return Err(format!(
                "endereço '{address}' em {entry_id} não respeita prefixo '{req_prefix}' da classe '{address_class}'"
            ));
        }
        for forbidden in class_def["forbidden_prefixes"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            if address.starts_with(forbidden) {
                return Err(format!(
                    "endereço '{address}' em {entry_id} usa prefixo proibido '{forbidden}' para '{address_class}'"
                ));
            }
        }
        for segment in class_def["required_segments"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
        {
            if !address.contains(segment) {
                return Err(format!(
                    "endereço '{address}' em {entry_id} omite segmento obrigatório '{segment}' para '{address_class}'"
                ));
            }
        }

        // Identidades iniciais devem permanecer estritamente `NOT_OBSERVED`.
        let identities = obj["identities"]
            .as_object()
            .ok_or_else(|| format!("identities em {entry_id} deve ser objeto"))?;
        let actual_id_keys: BTreeSet<&str> = identities.keys().map(String::as_str).collect();
        if actual_id_keys != required_identity_keys {
            return Err(format!(
                "identities em {entry_id} diverge do schema fechado: {actual_id_keys:?}"
            ));
        }
        for (id_field, id_val) in identities {
            if id_val.as_str() != Some("NOT_OBSERVED") {
                return Err(format!(
                    "identidade '{id_field}' em {entry_id} deve iniciar como NOT_OBSERVED, recebido {id_val}"
                ));
            }
        }
    }

    // Todas as 3 classes de endereço (`wss_uri`, `libp2p_multiaddr`, `ipfs_http_gateway`) devem estar cobertas.
    if seen_classes != expected_classes {
        return Err(format!(
            "as 4 fontes priorizadas devem cobrir toda a taxonomia {expected_classes:?}, coberto {seen_classes:?}"
        ));
    }

    Ok(())
}

#[test]
fn test_aos_wss_endpoint_registry_schema_and_non_authority() {
    use std::path::PathBuf;

    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..");
    let registry_path = repo_root.join("docs/contracts/AOS-WSS-ENDPOINT-REGISTRY-v0.1.json");
    let raw = std::fs::read_to_string(&registry_path).unwrap_or_else(|e| {
        panic!(
            "catálogo fechado obrigatório {} ausente ou ilegível: {e}",
            registry_path.display()
        )
    });

    // Parsing JSON estrito (F0.1) + validação integral do catálogo fechado.
    let registry = parse_strict_json_value(&raw)
        .expect("AOS-WSS-ENDPOINT-REGISTRY-v0.1.json deve passar no parser JSON estrito");
    validate_aos_wss_endpoint_registry(&registry).expect(
        "catálogo AOS-WSS-ENDPOINT-REGISTRY-v0.1.json deve satisfazer todos os invariantes",
    );

    // Verifica presença explícita das fontes priorizadas Juno (`juno-1`), HashTree/Nostr (`AOS-WSS-REG-005`) e Filecoin (`AOS-WSS-REG-006`).
    let endpoints = registry["endpoints"].as_array().expect("endpoints array");
    assert!(
        endpoints.iter().any(|e| {
            e["network"].as_str() == Some("juno-1")
                && e["address_class"].as_str() == Some("wss_uri")
                && e["address"].as_str() == Some("wss://juno-rpc.publicnode.com/websocket")
        }),
        "catálogo deve incluir a fonte priorizada juno-1 em wss_uri"
    );
    assert!(
        endpoints.iter().any(|e| {
            e["entry_id"].as_str() == Some("AOS-WSS-REG-005")
                && e["protocol_family"].as_str() == Some("hashtree-nostr-nip01-wss")
                && e["network"].as_str() == Some("nostr-mainnet")
                && e["address_class"].as_str() == Some("wss_uri")
                && e["discovery_state"].as_str() == Some("DOCUMENTED")
        }),
        "catálogo deve incluir a fonte priorizada HashTree/Nostr (AOS-WSS-REG-005) em DOCUMENTED"
    );
    assert!(
        endpoints.iter().any(|e| {
            e["entry_id"].as_str() == Some("AOS-WSS-REG-006")
                && e["protocol_family"].as_str() == Some("filecoin-lotus-jsonrpc-wss")
                && e["network"].as_str() == Some("filecoin-mainnet")
                && e["address_class"].as_str() == Some("wss_uri")
                && e["address"].as_str() == Some("wss://api.node.glif.io/rpc/v1")
                && e["discovery_state"].as_str() == Some("DOCUMENTED")
        }),
        "catálogo deve incluir a fonte priorizada Filecoin (AOS-WSS-REG-006) em DOCUMENTED"
    );

    // Negativo 1: promover catálogo para o Authority Plane ou declarar transporte como autoridade falha fechado.
    let mut authority_escalated = registry.clone();
    authority_escalated["authority_boundary"]["authority_plane_member"] = Value::Bool(true);
    assert!(validate_aos_wss_endpoint_registry(&authority_escalated).is_err());

    let mut transport_authority = registry.clone();
    transport_authority["authority_boundary"]["transport_is_authority"] = Value::Bool(true);
    assert!(validate_aos_wss_endpoint_registry(&transport_authority).is_err());

    let mut substitutes_auth = registry.clone();
    substitutes_auth["authority_boundary"]["replaces_contracts"] =
        serde_json::json!(["AOS-AUTH-001"]);
    assert!(validate_aos_wss_endpoint_registry(&substitutes_auth).is_err());

    // Negativo 2: autorizar implementação ou freeze sem homologação falha fechado.
    let mut authorized_impl = registry.clone();
    authorized_impl["epistemic_gates"]["implementation"] = Value::String("AUTHORIZED".to_string());
    assert!(validate_aos_wss_endpoint_registry(&authorized_impl).is_err());

    // Negativo 3: promoção implícita de estado de descoberta ou identidade inicial falha fechado.
    let mut promoted_discovery = registry.clone();
    promoted_discovery["endpoints"][0]["discovery_state"] = Value::String("VERIFIED".to_string());
    assert!(validate_aos_wss_endpoint_registry(&promoted_discovery).is_err());

    let mut promoted_identity = registry.clone();
    promoted_identity["endpoints"][0]["identities"]["tls_certificate_identity"] =
        Value::String("VERIFIED_IN_SCOPE".to_string());
    assert!(validate_aos_wss_endpoint_registry(&promoted_identity).is_err());

    // Negativo 4: mistura de taxonomia (`https://` em `wss_uri` ou `wss://` em `libp2p_multiaddr`) falha fechado.
    let mut https_as_wss = registry.clone();
    https_as_wss["endpoints"][0]["address"] =
        Value::String("https://juno-rpc.publicnode.com".to_string());
    assert!(validate_aos_wss_endpoint_registry(&https_as_wss).is_err());

    let mut wss_as_libp2p = registry.clone();
    wss_as_libp2p["endpoints"][2]["address"] =
        Value::String("wss://bootstrap.libp2p.io/ws".to_string());
    assert!(validate_aos_wss_endpoint_registry(&wss_as_libp2p).is_err());

    // Negativo 5: campo desconhecido na raiz ou em entrada viola catálogo fechado.
    let mut unknown_root_field = registry.clone();
    unknown_root_field
        .as_object_mut()
        .unwrap()
        .insert("unexpected_field".to_string(), Value::Bool(true));
    assert!(validate_aos_wss_endpoint_registry(&unknown_root_field).is_err());

    let mut unknown_entry_field = registry.clone();
    unknown_entry_field["endpoints"][0]
        .as_object_mut()
        .unwrap()
        .insert("extra_privilege".to_string(), Value::Bool(true));
    assert!(validate_aos_wss_endpoint_registry(&unknown_entry_field).is_err());
}

// ============================================================================
// ARKHE-OS-WSS-INTEGRATION-CONTRACT-v0.1 + AOS-WSS-ENDPOINT-REGISTRY-v0.1
// ============================================================================

const AOS_WSS_CLOSED_STATES: [&str; 12] = [
    "DISCOVERED",
    "DOCUMENTED",
    "TRANSPORT_VERIFIED",
    "PROTOCOL_VERIFIED",
    "CHAIN_ID_VERIFIED",
    "IDENTITY_VERIFIED",
    "CONSISTENCY_VERIFIED",
    "CONFORMANCE_VERIFIED",
    "DEGRADED",
    "UNAVAILABLE",
    "REVOKED",
    "QUARANTINED",
];

const AOS_WSS_ALLOWED_INITIAL_STATES: [&str; 4] = [
    "DISCOVERED",
    "DOCUMENTED",
    "DIRECTORY_LISTED",
    "SCANNER_LISTED",
];

const AOS_IPFS_HTTP_GATEWAY_HOSTS: [&str; 3] = ["ipfs.io", "dweb.link", "delegated-ipfs.dev"];

fn validate_wss_address_slot_fail_closed(
    slot: &str,
    address: &str,
    implicit_https_to_wss_converted: bool,
) -> Result<(), &'static str> {
    if implicit_https_to_wss_converted {
        return Err("WSS_ERR_IMPLICIT_HTTPS_TO_WSS_CONVERSION_FORBIDDEN");
    }
    let addr = address.trim();
    if addr.is_empty() {
        return Err("WSS_ERR_EMPTY_ADDRESS");
    }

    match slot {
        "wss_uri" => {
            if addr.starts_with("https://") || addr.starts_with("http://") {
                return Err("WSS_ERR_HTTPS_URL_IN_WSS_URI_SLOT");
            }
            if addr.starts_with("ws://") {
                return Err("WSS_ERR_INSECURE_WS_SCHEME_FORBIDDEN");
            }
            if addr.starts_with('/')
                || addr.contains("/dnsaddr/")
                || addr.contains("/dns4/")
                || addr.contains("/dns6/")
                || addr.contains("/ip4/")
                || addr.contains("/ip6/")
                || addr.contains("/p2p/")
            {
                return Err("WSS_ERR_LIBP2P_MULTIADDR_IN_WSS_URI_SLOT");
            }
            let Some(rest) = addr.strip_prefix("wss://") else {
                return Err("WSS_ERR_INVALID_WSS_URI_SCHEME");
            };
            let host_port = rest.split('/').next().unwrap_or_default();
            let host = host_port.split(':').next().unwrap_or_default();
            if host.is_empty() {
                return Err("WSS_ERR_MISSING_WSS_HOST");
            }
            if AOS_IPFS_HTTP_GATEWAY_HOSTS
                .iter()
                .any(|gw| host.eq_ignore_ascii_case(gw) || host.ends_with(&format!(".{gw}")))
            {
                return Err("WSS_ERR_IPFS_HTTP_GATEWAY_IN_WSS_URI_SLOT");
            }
            Ok(())
        }
        "libp2p_multiaddr" => {
            if addr.starts_with("wss://")
                || addr.starts_with("ws://")
                || addr.starts_with("https://")
                || addr.starts_with("http://")
            {
                return Err("WSS_ERR_URI_IN_LIBP2P_MULTIADDR_SLOT");
            }
            if !addr.starts_with('/')
                || !(addr.contains("/dnsaddr/")
                    || addr.contains("/dns4/")
                    || addr.contains("/dns6/")
                    || addr.contains("/ip4/")
                    || addr.contains("/ip6/"))
                || !addr.contains("/p2p/")
            {
                return Err("WSS_ERR_INVALID_LIBP2P_MULTIADDR");
            }
            Ok(())
        }
        "ipfs_http_gateway" => {
            let Some(rest) = addr.strip_prefix("https://") else {
                return Err("WSS_ERR_INVALID_IPFS_GATEWAY_SCHEME");
            };
            let host_port = rest.split('/').next().unwrap_or_default();
            let host = host_port.split(':').next().unwrap_or_default();
            if !AOS_IPFS_HTTP_GATEWAY_HOSTS
                .iter()
                .any(|gw| host.eq_ignore_ascii_case(gw))
            {
                return Err("WSS_ERR_UNRECOGNIZED_IPFS_HTTP_GATEWAY");
            }
            Ok(())
        }
        _ => Err("WSS_ERR_UNKNOWN_ADDRESS_SLOT"),
    }
}

fn validate_wss_endpoint_entry_fail_closed(
    entry: &Value,
    enforce_initial_ceiling: bool,
) -> Result<(), &'static str> {
    if entry
        .get("authority_plane_member")
        .and_then(Value::as_bool)
        .unwrap_or(true)
    {
        return Err("WSS_ERR_AUTHORITY_PLANE_MEMBERSHIP_FORBIDDEN");
    }

    let state = entry
        .get("state")
        .and_then(Value::as_str)
        .ok_or("WSS_ERR_MISSING_STATE")?;
    if !AOS_WSS_CLOSED_STATES.contains(&state) {
        return Err("WSS_ERR_UNKNOWN_LIFECYCLE_STATE");
    }

    if enforce_initial_ceiling && !AOS_WSS_ALLOWED_INITIAL_STATES.contains(&state) {
        return Err("WSS_ERR_INITIAL_STATE_EXCEEDS_CEILING");
    }

    let slot = entry
        .get("address_slot")
        .and_then(Value::as_str)
        .ok_or("WSS_ERR_MISSING_ADDRESS_SLOT")?;
    let address = entry
        .get("address")
        .and_then(Value::as_str)
        .ok_or("WSS_ERR_MISSING_ADDRESS")?;
    let implicit_converted = entry
        .get("implicit_https_to_wss_converted")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    validate_wss_address_slot_fail_closed(slot, address, implicit_converted)?;

    let evidence = entry
        .get("conformance_evidence")
        .and_then(Value::as_object)
        .ok_or("WSS_ERR_MISSING_CONFORMANCE_EVIDENCE")?;
    let layer_a = evidence
        .get("layer_a_transport")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let layer_b = evidence
        .get("layer_b_protocol")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let layer_c = evidence
        .get("layer_c_arkhe_contracts")
        .and_then(Value::as_str)
        .unwrap_or_default();

    if state == "CONFORMANCE_VERIFIED"
        && (layer_a != "PASS" || layer_b != "PASS" || layer_c != "PASS")
    {
        return Err("WSS_ERR_CONFORMANCE_PROMOTION_MISSING_3_LAYERS");
    }

    Ok(())
}

fn validate_wss_effect_promotion_fail_closed(
    transport_signal: &str,
    from_state: &str,
    to_state: &str,
    c1_to_c11_verified: bool,
) -> Result<(), &'static str> {
    if to_state == "COMPLETED" {
        if matches!(
            transport_signal,
            "WSS_ACK" | "HTTP_200" | "GRPC_OK" | "SOCKET_DELIVERED"
        ) && !c1_to_c11_verified
        {
            return Err("WSS_ERR_ACK_CANNOT_PROMOTE_TO_COMPLETED");
        }
        if from_state == "ACKNOWLEDGED" && !c1_to_c11_verified {
            return Err("WSS_ERR_ACKNOWLEDGED_TO_COMPLETED_FORBIDDEN");
        }
    }
    Ok(())
}

#[test]
fn test_aos_wss_integration_contract_and_endpoint_registry_separation() {
    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .parent()
        .expect("repo root");

    let registry_path = repo_root.join("docs/contracts/AOS-WSS-ENDPOINT-REGISTRY-v0.1.json");
    let contract_path = repo_root.join("docs/contracts/ARKHE-OS-WSS-INTEGRATION-CONTRACT-v0.1.md");

    let registry_raw = std::fs::read_to_string(&registry_path).unwrap_or_else(|e| {
        panic!(
            "registro WSS obrigatório ausente em {}: {e}",
            registry_path.display()
        )
    });
    let contract_md = std::fs::read_to_string(&contract_path).unwrap_or_else(|e| {
        panic!(
            "contrato WSS obrigatório ausente em {}: {e}",
            contract_path.display()
        )
    });

    let registry: Value = serde_json::from_str(&registry_raw)
        .expect("AOS-WSS-ENDPOINT-REGISTRY-v0.1.json deve ser JSON válido");

    // 1. Governança epistêmica: fora do Authority Plane, IMPLEMENTATION e FREEZE NOT_AUTHORIZED.
    assert_eq!(
        registry["registry_id"].as_str(),
        Some("AOS-WSS-ENDPOINT-REGISTRY-v0.1")
    );
    assert_eq!(
        registry["epistemic_gates"]["implementation"].as_str(),
        Some("NOT_AUTHORIZED")
    );
    assert_eq!(
        registry["epistemic_gates"]["freeze"].as_str(),
        Some("NOT_AUTHORIZED")
    );
    assert_eq!(
        registry["authority_boundary"]["authority_plane_member"].as_bool(),
        Some(false)
    );
    assert_eq!(
        registry["authority_boundary"]["transport_is_authority"].as_bool(),
        Some(false)
    );
    assert_eq!(
        registry["authority_boundary"]["invariants"]["auto_https_to_wss_conversion_allowed"]
            .as_bool(),
        Some(false)
    );
    assert_eq!(
        registry["authority_boundary"]["invariants"]["ack_equals_completed"].as_bool(),
        Some(false)
    );

    // 2. Cobertura explícita de WSS-I01..WSS-I12, WSS-INT-I01..WSS-INT-I08 e estados fechados no contrato.
    let expected_wss_invariants: Vec<String> = (1..=12).map(|i| format!("WSS-I{i:02}")).collect();
    let expected_wss_int_invariants: Vec<String> =
        (1..=8).map(|i| format!("WSS-INT-I{i:02}")).collect();

    for inv in expected_wss_invariants
        .iter()
        .chain(expected_wss_int_invariants.iter())
    {
        assert!(
            contract_md.contains(inv),
            "contrato ARKHE-OS-WSS-INTEGRATION-CONTRACT-v0.1.md deve cobrir explicitamente {inv}"
        );
    }
    for state in AOS_WSS_CLOSED_STATES {
        assert!(
            contract_md.contains(state),
            "contrato ARKHE-OS-WSS-INTEGRATION-CONTRACT-v0.1.md deve declarar o estado fechado {state}"
        );
    }
    for required_clause in [
        "IMPLEMENTATION = NOT_AUTHORIZED",
        "FREEZE = NOT_AUTHORIZED",
        "AOS-WSS-ENDPOINT-CONFORMANCE-v0.1",
        "AOS-JUNO-ENDPOINT-CONFORMANCE-v0.1",
        "quO1ufKo6Ls",
        "QxJMbpE1lR0",
        "WSS4J",
        "CXF",
        "SAML",
        "UsernameToken",
    ] {
        assert!(
            contract_md.contains(required_clause),
            "contrato Markdown deve conter cláusula normativa '{required_clause}'"
        );
    }

    // 3. Validação fail-closed das entradas do registro fechado contra as regras de separação de slots.
    let endpoints = registry["endpoints"]
        .as_array()
        .expect("endpoints deve ser array");
    assert_eq!(endpoints.len(), 6);

    let mut seen_slots = BTreeSet::new();
    let mut saw_juno_1 = false;

    for entry in endpoints {
        let id = entry["entry_id"].as_str().expect("entry_id");
        let slot = entry["address_class"].as_str().expect("address_class");
        let address = entry["address"].as_str().expect("address");
        let implicit_converted = entry["auto_https_to_wss_conversion"]
            .as_bool()
            .expect("auto_https_to_wss_conversion");
        let discovery_state = entry["discovery_state"].as_str().expect("discovery_state");

        assert!(
            AOS_WSS_ALLOWED_INITIAL_STATES.contains(&discovery_state),
            "estado inicial {discovery_state} em {id} excede o teto epistêmico"
        );
        validate_wss_address_slot_fail_closed(slot, address, implicit_converted)
            .unwrap_or_else(|err| panic!("entrada {id} falhou na validação fail-closed: {err}"));

        // Identidades iniciais obrigatoriamente NOT_OBSERVED.
        for key in [
            "tls_certificate_identity",
            "provider_identity",
            "protocol_peer_identity",
        ] {
            assert_eq!(
                entry["identities"][key].as_str(),
                Some("NOT_OBSERVED"),
                "identidade inicial {key} em {id} deve ser NOT_OBSERVED"
            );
        }

        seen_slots.insert(slot);
        if entry["network"].as_str() == Some("juno-1") {
            saw_juno_1 = true;
        }
    }

    for required_slot in ["wss_uri", "libp2p_multiaddr", "ipfs_http_gateway"] {
        assert!(
            seen_slots.contains(required_slot),
            "slot de endereço obrigatório ausente no registro: {required_slot}"
        );
    }
    assert!(saw_juno_1, "registro deve incluir endpoint RPC WSS juno-1");

    // 4. Testes negativos fail-closed obrigatórios:
    // (a) Conversão implícita de https:// para wss:// ou URL https:// em slot wss_uri.
    assert_eq!(
        validate_wss_address_slot_fail_closed("wss_uri", "https://juno-rpc.publicnode.com", false),
        Err("WSS_ERR_HTTPS_URL_IN_WSS_URI_SLOT")
    );
    assert_eq!(
        validate_wss_address_slot_fail_closed(
            "wss_uri",
            "wss://juno-rpc.publicnode.com/websocket",
            true
        ),
        Err("WSS_ERR_IMPLICIT_HTTPS_TO_WSS_CONVERSION_FORBIDDEN")
    );

    // (b) Multiaddress libp2p ou gateway HTTP IPFS misturado em slot URI wss://.
    assert_eq!(
        validate_wss_address_slot_fail_closed(
            "wss_uri",
            "/dnsaddr/bootstrap.libp2p.io/p2p/QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN",
            false
        ),
        Err("WSS_ERR_LIBP2P_MULTIADDR_IN_WSS_URI_SLOT")
    );
    assert_eq!(
        validate_wss_address_slot_fail_closed("wss_uri", "wss://ipfs.io/ipfs/bafy", false),
        Err("WSS_ERR_IPFS_HTTP_GATEWAY_IN_WSS_URI_SLOT")
    );

    // (c) Promoção de ACKNOWLEDGED (WSS ACK / HTTP 200) para COMPLETED deve falhar fechado.
    assert_eq!(
        validate_wss_effect_promotion_fail_closed("WSS_ACK", "ACKNOWLEDGED", "COMPLETED", false),
        Err("WSS_ERR_ACK_CANNOT_PROMOTE_TO_COMPLETED")
    );
    assert_eq!(
        validate_wss_effect_promotion_fail_closed("HTTP_200", "ACKNOWLEDGED", "COMPLETED", false),
        Err("WSS_ERR_ACK_CANNOT_PROMOTE_TO_COMPLETED")
    );
    assert!(validate_wss_effect_promotion_fail_closed(
        "WSS_ACK",
        "ACKNOWLEDGED",
        "UNCONFIRMED",
        false
    )
    .is_ok());

    // Fixture sintética de conformidade em 3 camadas para os testes negativos (d)-(f).
    let base_conformance_entry = serde_json::json!({
        "endpoint_id": "JNO-WSS-001",
        "address_slot": "wss_uri",
        "address": "wss://juno-rpc.publicnode.com/websocket",
        "state": "DOCUMENTED",
        "authority_plane_member": false,
        "implicit_https_to_wss_converted": false,
        "conformance_evidence": {
            "layer_a_transport": "NOT_RUN",
            "layer_b_protocol": "NOT_RUN",
            "layer_c_arkhe_contracts": "NOT_RUN"
        }
    });
    assert!(validate_wss_endpoint_entry_fail_closed(&base_conformance_entry, true).is_ok());

    // (d) Qualquer entrada com authority_plane_member = true deve falhar fechado.
    let mut authority_member = base_conformance_entry.clone();
    authority_member["authority_plane_member"] = Value::Bool(true);
    assert_eq!(
        validate_wss_endpoint_entry_fail_closed(&authority_member, true),
        Err("WSS_ERR_AUTHORITY_PLANE_MEMBERSHIP_FORBIDDEN")
    );

    // (e) Promoção para CONFORMANCE_VERIFIED sem evidência PASS das 3 camadas A+B+C falha fechado.
    let mut partial_conformance = base_conformance_entry.clone();
    partial_conformance["state"] = Value::String("CONFORMANCE_VERIFIED".to_string());
    partial_conformance["conformance_evidence"]["layer_a_transport"] =
        Value::String("PASS".to_string());
    partial_conformance["conformance_evidence"]["layer_b_protocol"] =
        Value::String("PASS".to_string());
    partial_conformance["conformance_evidence"]["layer_c_arkhe_contracts"] =
        Value::String("NOT_RUN".to_string());
    assert_eq!(
        validate_wss_endpoint_entry_fail_closed(&partial_conformance, false),
        Err("WSS_ERR_CONFORMANCE_PROMOTION_MISSING_3_LAYERS")
    );

    // Apenas com A+B+C == PASS a promoção fora da carga inicial é aceita.
    partial_conformance["conformance_evidence"]["layer_c_arkhe_contracts"] =
        Value::String("PASS".to_string());
    assert!(validate_wss_endpoint_entry_fail_closed(&partial_conformance, false).is_ok());

    // (f) Estado inicial acima de DOCUMENTED/DIRECTORY_LISTED/SCANNER_LISTED falha fechado.
    let mut elevated_initial = base_conformance_entry;
    elevated_initial["state"] = Value::String("TRANSPORT_VERIFIED".to_string());
    assert_eq!(
        validate_wss_endpoint_entry_fail_closed(&elevated_initial, true),
        Err("WSS_ERR_INITIAL_STATE_EXCEEDS_CEILING")
    );
}

#[test]
fn test_aos_cp_cddl_sha256_and_binary_cbor_cose_fixtures_conformance() {
    use arkhe_usf::{
        compute_aos_effect_record_hash, verify_aos_cddl_sha256, verify_aos_effect_hash_chain_link,
        AosCborValue, AosCddlRuleKind, AosCoseSign1Envelope, AosCoseSign1Verifier,
        AosIndependentConformanceVerifier, DeterministicCbor, RustAosConformanceVerifier,
        AOS_CDDL_REFERENCE_SHA256, AOS_COSE_ALG_EDDSA, AOS_COSE_EXTERNAL_AAD,
        AOS_COSE_LEGACY_DRAFT_AAD, AOS_DEFAULT_MAX_CBOR_BYTES, AOS_EPISTEMIC_STATUS,
    };
    use std::path::PathBuf;

    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("raiz do repositório deve ser resolúvel");
    let verifier = RustAosConformanceVerifier;

    // 1. Validar SHA-256 byte-a-byte do arquivo docs/contracts/aos-core-v0.1.cddl
    let cddl_bytes = std::fs::read(repo_root.join("docs/contracts/aos-core-v0.1.cddl"))
        .expect("leitura de docs/contracts/aos-core-v0.1.cddl");
    let actual_cddl_sha256 = verifier
        .verify_cddl_grammar(&cddl_bytes)
        .expect("CDDL em disco deve coincidir byte-a-byte com AOS_CDDL_REFERENCE_SHA256 e passar validação estrutural");
    assert_eq!(actual_cddl_sha256, AOS_CDDL_REFERENCE_SHA256);
    assert_eq!(
        verify_aos_cddl_sha256(&cddl_bytes).expect("verify_aos_cddl_sha256"),
        AOS_CDDL_REFERENCE_SHA256
    );

    let vectors_doc: Value = serde_json::from_str(
        &std::fs::read_to_string(repo_root.join("docs/contracts/vectors/aos-cp-vectors-v0.1.json"))
            .expect("leitura de aos-cp-vectors-v0.1.json"),
    )
    .expect("JSON válido em aos-cp-vectors-v0.1.json");
    assert_eq!(
        vectors_doc["cddl_reference"]["cddl_sha256"].as_str(),
        Some(actual_cddl_sha256.as_str())
    );

    let template_md =
        std::fs::read_to_string(repo_root.join("docs/contracts/CONFORMANCE-REPORT-TEMPLATE.md"))
            .expect("leitura de CONFORMANCE-REPORT-TEMPLATE.md");
    assert!(template_md.contains(&actual_cddl_sha256));
    assert!(!template_md.contains("07a3dbbb"));

    // 2. Carregar 46 fixtures e rejeitar qualquer JSON-hex (`7b22...`)
    let fixtures_doc: Value = serde_json::from_str(
        &std::fs::read_to_string(
            repo_root.join("docs/contracts/fixtures/aos-cp-fixtures-v0.1.json"),
        )
        .expect("leitura de aos-cp-fixtures-v0.1.json"),
    )
    .expect("JSON válido em aos-cp-fixtures-v0.1.json");
    assert_eq!(
        fixtures_doc["canonical_digests"]["cddl_sha256"].as_str(),
        Some(actual_cddl_sha256.as_str())
    );
    assert_eq!(
        fixtures_doc["status"].as_str(),
        Some(AOS_EPISTEMIC_STATUS),
        "disciplina epistêmica: não promover localmente antes da execução em CI"
    );

    let fixtures = fixtures_doc["fixtures"]
        .as_array()
        .expect("fixtures deve ser array");
    assert_eq!(fixtures.len(), 46);

    let mut cose_verified_count = 0usize;
    let mut inner_negative_cbor_count = 0usize;

    for fx in fixtures {
        let fid = fx["fixture_id"].as_str().expect("fixture_id");
        let subject_hex = fx["subject_bytes"].as_str().expect("subject_bytes");
        assert!(
            !subject_hex.starts_with("7b22"),
            "fixture {fid} não pode usar JSON-hex (7b22...)"
        );

        let subject_bytes =
            hex::decode(subject_hex).unwrap_or_else(|e| panic!("hex inválido em {fid}: {e}"));
        assert_eq!(
            sha256_hex_raw(&subject_bytes),
            fx["subject_sha256"].as_str().expect("subject_sha256"),
            "subject_sha256 divergente em {fid}"
        );

        // 46/46 devem decodificar como CBOR determinístico RFC 8949 (sem floats, chaves inteiras ordenadas)
        let decoded = AosCborValue::decode_det_cbor(&subject_bytes, AOS_DEFAULT_MAX_CBOR_BYTES)
            .unwrap_or_else(|e| panic!("fixture {fid} deve ser DetCBOR RFC 8949 válido: {e}"));
        assert_eq!(
            decoded.encode_det_cbor().expect("re-encode DetCBOR"),
            subject_bytes,
            "round-trip DetCBOR divergente em {fid}"
        );

        // Validação estrutural contra a regra CDDL canônica
        let rule_name = fx["cddl_rule"].as_str().expect("cddl_rule");
        let rule = AosCddlRuleKind::from_rule_name(rule_name)
            .unwrap_or_else(|e| panic!("regra CDDL inválida em {fid}: {e}"));
        let expected_cddl_valid = fx["cddl_rule_expected_valid"]
            .as_bool()
            .expect("cddl_rule_expected_valid");
        let cddl_check = verifier.verify_cbor_rule(&subject_bytes, rule);
        assert_eq!(
            cddl_check.is_ok(),
            expected_cddl_valid,
            "resultado da regra CDDL '{rule_name}' divergente em {fid}: {cddl_check:?}"
        );

        // Fixtures de fio CBOR negativo encapsuladas em fixture-envelope: bytes internos devem falhar fechado
        if let Some(expected_inner_err) =
            fx.get("expected_inner_cbor_error").and_then(Value::as_str)
        {
            let AosCborValue::Map(entries) = &decoded else {
                panic!("{fid} deve decodificar como mapa fixture-envelope");
            };
            let inner_bytes = entries
                .iter()
                .find(|(k, _)| *k == 5)
                .and_then(|(_, v)| match v {
                    AosCborValue::Bytes(b) => Some(b.as_slice()),
                    _ => None,
                })
                .expect("fixture-envelope chave 5 (subject_bytes)");
            let inner_err = AosCborValue::decode_det_cbor(inner_bytes, AOS_DEFAULT_MAX_CBOR_BYTES)
                .expect_err(&format!(
                    "bytes internos de {fid} devem falhar em decode_det_cbor"
                ));
            assert!(
                inner_err.to_string().contains(expected_inner_err),
                "erro interno divergente em {fid}: esperado '{expected_inner_err}', recebido '{inner_err}'"
            );
            inner_negative_cbor_count += 1;
        }

        // Verificação criptográfica COSE_Sign1 Ed25519 (alg=-8, AAD=ARKHE-AOS-AUTH-001-v1)
        if let Some(expected_sig_ok) = fx.get("expected_ed25519_valid").and_then(Value::as_bool) {
            let vk_bytes: [u8; 32] =
                hex::decode(fx["verifying_key_hex"].as_str().expect("verifying_key_hex"))
                    .expect("vk hex")
                    .try_into()
                    .expect("vk 32 bytes");
            let env =
                AosCoseSign1Envelope::decode_det_cbor(&subject_bytes, AOS_DEFAULT_MAX_CBOR_BYTES)
                    .unwrap_or_else(|e| panic!("envelope COSE_Sign1 inválido em {fid}: {e}"));
            assert_eq!(env.protected_header.alg, AOS_COSE_ALG_EDDSA);

            let verify_res = verifier.verify_cose_sign1_ed25519(&subject_bytes, &vk_bytes);
            assert_eq!(
                verify_res.is_ok(),
                expected_sig_ok,
                "verificação Ed25519 divergente em {fid}: {verify_res:?}"
            );
            if expected_sig_ok {
                // Rejeição obrigatória do AAD legado AOS-AUTH-001/v1
                assert!(env
                    .verify_ed25519_with_aad(&vk_bytes, AOS_COSE_LEGACY_DRAFT_AAD.as_bytes())
                    .is_err());
                // Confirmação explícita com AAD canônico ARKHE-AOS-AUTH-001-v1
                assert!(env
                    .verify_ed25519_with_aad(&vk_bytes, AOS_COSE_EXTERNAL_AAD)
                    .is_ok());
            } else if fid == "AOS-AUTH-FX-002" {
                // Assinado propositalmente com AAD legado: falha com canônico, bate apenas com legado
                assert!(env
                    .verify_ed25519_with_aad(&vk_bytes, AOS_COSE_LEGACY_DRAFT_AAD.as_bytes())
                    .is_ok());
            }
            cose_verified_count += 1;
        }

        // Verificação do hash chain AOS-EFFECT-HASH-1 em AOS-EFFECT-FX-001 (positivo) e FX-002 (negativo)
        if fid == "AOS-EFFECT-FX-001" {
            let computed = compute_aos_effect_record_hash(&subject_bytes)
                .expect("hash AOS-EFFECT-HASH-1 válido em FX-001");
            verify_aos_effect_hash_chain_link(&subject_bytes, &[0u8; 32], &computed)
                .expect("elo de hash chain válido em FX-001");
        } else if fid == "AOS-EFFECT-FX-002" {
            let computed =
                compute_aos_effect_record_hash(&subject_bytes).expect("hash computado em FX-002");
            assert!(
                verify_aos_effect_hash_chain_link(&subject_bytes, &[0u8; 32], &computed).is_err(),
                "FX-002 deve falhar por divergência do record_digest embutido na chave 28"
            );
        }
    }

    assert_eq!(cose_verified_count, 7);
    assert_eq!(inner_negative_cbor_count, 5);
}

/// Guardrail 1 — Teste consumidor/integração E2E *fail-closed* para os schemas normativos
/// Draft 2020-12 (`AOS-IDENTITY-BINDING-001`, `AOS-CAUSALITY-001`, `AOS-INTENT-001`) e
/// verificadores Rust `P8`, `P7-HLC` e `P6` no `ExecutionBroker`.
#[test]
fn agi_protocols_p8_p7_p6_schemas_fail_closed() {
    use arkhe_usf::execution_broker::{
        compute_aos_intent_k_idem, AgiProtocolVerifier, AosCausalityRecord,
        AosIdentityBindingRecord, AosIntentRecord, AosRiskTier, AuthTokenReference,
        CausalFrontierRef, CausalOrderBasis, EffectLedgerRef, ExecutionBroker, HybridLogicalClock,
        IdempotencyKeyDerivation, IdentityLifecycleState, ImmutableCoreContractRefs, OutboxStatus,
        ProtocolIdentityClaim, ProtocolIdentityType, TraceCorrelation, TransactionalOutboxRecord,
        AOS_CAUSALITY_CONTRACT_ID, AOS_CAUSALITY_SCHEMA_VERSION, AOS_CORE_AUTH_CONTRACT_ID,
        AOS_CORE_EFFECT_CONTRACT_ID, AOS_IDENTITY_BINDING_CONTRACT_ID,
        AOS_IDENTITY_BINDING_SCHEMA_VERSION, AOS_INTENT_CONTRACT_ID,
        AOS_INTENT_K_IDEM_DOMAIN_SEPARATOR, AOS_INTENT_SCHEMA_VERSION,
    };
    use std::path::PathBuf;

    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("raiz do repositório arkhe-os");

    let load_contract_schema = |filename: &str| -> Value {
        let path = repo_root.join("docs/contracts").join(filename);
        let raw = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("falha ao ler schema '{}': {e}", path.display()));
        serde_json::from_str(&raw)
            .unwrap_or_else(|e| panic!("JSON inválido em '{}': {e}", path.display()))
    };

    let p8_schema = load_contract_schema("AOS-IDENTITY-BINDING-001.schema.json");
    let p7_schema = load_contract_schema("AOS-CAUSALITY-001.schema.json");
    let p6_schema = load_contract_schema("AOS-INTENT-001.schema.json");

    // 1. Validação Draft 2020-12 fechada (additionalProperties: false) e constantes normativas.
    for (name, schema) in [
        ("AOS-IDENTITY-BINDING-001.schema.json", &p8_schema),
        ("AOS-CAUSALITY-001.schema.json", &p7_schema),
        ("AOS-INTENT-001.schema.json", &p6_schema),
    ] {
        assert_eq!(
            schema.get("$schema").and_then(Value::as_str),
            Some(JSON_SCHEMA_DRAFT_2020_12),
            "{name} deve declarar Draft 2020-12"
        );
        assert_eq!(
            schema.get("additionalProperties").and_then(Value::as_bool),
            Some(false),
            "{name} deve ser fechado na raiz (additionalProperties: false)"
        );
    }

    assert_eq!(
        p8_schema.pointer("/properties/grants_arkhe_authority/const"),
        Some(&Value::Bool(false))
    );
    assert_eq!(
        p8_schema.pointer("/allOf/0/then/properties/authority_token_ref/type"),
        Some(&Value::String("null".to_string()))
    );
    assert_eq!(
        p7_schema.pointer("/properties/trace_correlation_implies_causal_order/const"),
        Some(&Value::Bool(false))
    );
    assert_eq!(
        p6_schema.pointer("/properties/redefines_effect_states/const"),
        Some(&Value::Bool(false))
    );
    assert_eq!(
        p6_schema
            .pointer("/$defs/TransactionalOutboxRecord/properties/atomic_with_local_state/const"),
        Some(&Value::Bool(true))
    );
    assert_eq!(
        p6_schema.pointer(
            "/$defs/TransactionalOutboxRecord/then/properties/durable_fsync_confirmed/const"
        ),
        Some(&Value::Bool(true))
    );

    // 2. Instâncias canônicas Rust para P8, P7-HLC e P6 + paridade com os schemas Draft 2020-12.
    let binding = AosIdentityBindingRecord {
        schema_version: AOS_IDENTITY_BINDING_SCHEMA_VERSION.to_string(),
        contract_id: AOS_IDENTITY_BINDING_CONTRACT_ID.to_string(),
        binding_id: "bind-p8-e2e-0001".to_string(),
        canonical_agent_id: "arkhe:agent:broker-e2e-01".to_string(),
        protocol_identities: vec![ProtocolIdentityClaim {
            identity_type: ProtocolIdentityType::SpiffeX509Svid,
            identity_value: "spiffe://arkhe.local/ns/ucf/sa/agent-e2e-01".to_string(),
            verification_method: "SPIRE_X509_BUNDLE_VERIFY".to_string(),
            claim_issuer: "spiffe://arkhe.local/spire-server".to_string(),
            trust_domain: "arkhe.local".to_string(),
            validity_not_before_utc: "2026-12-29T00:00:00Z".to_string(),
            validity_not_after_utc: "2026-12-30T00:00:00Z".to_string(),
            artifact_digest: Some(
                "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    .to_string(),
            ),
        }],
        binding_lifecycle_state: IdentityLifecycleState::VerifiedInScope,
        grants_arkhe_authority: false,
        authority_token_ref: Some(AuthTokenReference {
            auth_contract_id: AOS_CORE_AUTH_CONTRACT_ID.to_string(),
            auth_decision_id: "dec-aos-p8-0001".to_string(),
            auth_capability_id: "cap-aos-p8-0001".to_string(),
            auth_decision_digest:
                "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                    .to_string(),
        }),
        workload_attestation_ref: Some("rats://verifier/evidence-p8-0001".to_string()),
        device_attestation_ref: None,
        key_possession_proof_ref: "proof://pop/ed25519-p8-0001".to_string(),
        binding_policy_id: "ucf-binding-policy-v1".to_string(),
        binding_policy_version: "1.0.0".to_string(),
        binding_revocation_epoch: 5,
        issued_at_utc: "2026-12-29T12:00:00Z".to_string(),
        expires_at_utc: "2026-12-29T23:59:59Z".to_string(),
        binding_scope: Some(arkhe_usf::contracts::IdentityBindingScope {
            scope_kind: arkhe_usf::contracts::IdentityBindingScopeKind::Scoped,
            scope_id: "scope:ucf:ledger-transfer-01".to_string(),
            allowed_target_resources: vec!["res-ledger-transfer-01".to_string()],
        }),
        immutable_contract_refs: ImmutableCoreContractRefs::canonical(),
    };

    let observed_physical_ms = 1_798_500_000_000_u64;
    let causality = AosCausalityRecord {
        schema_version: AOS_CAUSALITY_SCHEMA_VERSION.to_string(),
        contract_id: AOS_CAUSALITY_CONTRACT_ID.to_string(),
        causality_record_id: "caus-p7-e2e-0001".to_string(),
        event_ref: "evt-p7-e2e-0001".to_string(),
        consistency_domain: "arkhe.ucf.domain.primary".to_string(),
        hlc: HybridLogicalClock {
            hlc_physical_ms: observed_physical_ms,
            hlc_logical_counter: 1,
            hlc_node_id: "node-ucf-01".to_string(),
            max_physical_drift_ms: 500,
        },
        causal_frontier_ref: CausalFrontierRef {
            frontier_id: "frontier-primary-0001".to_string(),
            frontier_digest:
                "blake3:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
                    .to_string(),
            replica_count: 3,
        },
        causal_parent_event_ids: vec!["evt-p7-e2e-0000".to_string()],
        causal_order_basis: CausalOrderBasis::HlcAndParents,
        trace_correlation: TraceCorrelation {
            correlation_id: "corr-p7-0001".to_string(),
            trace_id: "0123456789abcdef0123456789abcdef".to_string(),
            span_id: "0123456789abcdef".to_string(),
        },
        trace_correlation_implies_causal_order: false,
        observed_wall_time_utc: Some("2026-12-29T12:00:01Z".to_string()),
        immutable_contract_refs: ImmutableCoreContractRefs::canonical(),
    };

    let k_idem_digest = compute_aos_intent_k_idem(
        "intent-p6-e2e-0001",
        "lineage-root-001",
        "res-ledger-transfer-01",
        "transfer.execute",
        "dest-juno-rpc-01",
    )
    .expect("cálculo determinístico de K_idem deve suceder");
    let intent = AosIntentRecord {
        schema_version: AOS_INTENT_SCHEMA_VERSION.to_string(),
        contract_id: AOS_INTENT_CONTRACT_ID.to_string(),
        intent_id: "intent-p6-e2e-0001".to_string(),
        lineage_id: "lineage-root-001".to_string(),
        destination_id: "dest-juno-rpc-01".to_string(),
        risk_tier: AosRiskTier::R3,
        k_idem: IdempotencyKeyDerivation {
            domain_separator: AOS_INTENT_K_IDEM_DOMAIN_SEPARATOR.to_string(),
            intent_id: "intent-p6-e2e-0001".to_string(),
            lineage_id: "lineage-root-001".to_string(),
            target_resource_id: "res-ledger-transfer-01".to_string(),
            target_action_id: "transfer.execute".to_string(),
            destination_id: "dest-juno-rpc-01".to_string(),
            k_idem_digest: k_idem_digest.clone(),
        },
        outbox_record: TransactionalOutboxRecord {
            outbox_id: "outbox-p6-0001".to_string(),
            local_tx_id: "tx-local-p6-0001".to_string(),
            outbox_status: OutboxStatus::CommittedToOutbox,
            atomic_with_local_state: true,
            durable_fsync_confirmed: true,
            committed_at_utc: "2026-12-29T12:00:02Z".to_string(),
        },
        identity_binding_ref: "bind-p8-e2e-0001".to_string(),
        causality_record_ref: "caus-p7-e2e-0001".to_string(),
        auth_decision_ref: "dec-aos-p8-0001".to_string(),
        effect_ledger_ref: EffectLedgerRef {
            effect_contract_id: AOS_CORE_EFFECT_CONTRACT_ID.to_string(),
            effect_intent_ref: "eff-intent-p6-0001".to_string(),
        },
        redefines_effect_states: false,
        fencing_guard: arkhe_usf::contracts::GenerationFencingGuard {
            generation_epoch: 1,
            fencing_token_id: "fence-p6-e2e-0001".to_string(),
            fencing_scope_resource_id: "res-ledger-transfer-01".to_string(),
            allow_stale_generation: false,
        },
        immutable_contract_refs: ImmutableCoreContractRefs::canonical(),
    };

    // Paridade estrutural de chaves raiz entre structs Rust e os 3 schemas fechados.
    for (label, schema, instance) in [
        (
            "P8/AOS-IDENTITY-BINDING-001",
            &p8_schema,
            serde_json::to_value(&binding).unwrap(),
        ),
        (
            "P7-HLC/AOS-CAUSALITY-001",
            &p7_schema,
            serde_json::to_value(&causality).unwrap(),
        ),
        (
            "P6/AOS-INTENT-001",
            &p6_schema,
            serde_json::to_value(&intent).unwrap(),
        ),
    ] {
        let schema_props: BTreeSet<&str> = schema["properties"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        let required: BTreeSet<&str> = schema["required"]
            .as_array()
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
        assert!(
            required.is_subset(&instance_keys),
            "{label}: faltam campos obrigatórios no struct Rust"
        );
        assert!(
            instance_keys.is_subset(&schema_props),
            "{label}: struct Rust emitiu propriedade fora do schema fechado"
        );
    }

    // 3. Execução E2E positiva no ExecutionBroker.
    let broker = ExecutionBroker::new("broker-p8-p7-p6-e2e", "seed-p8-p7-p6-e2e");
    broker
        .advance_revocation_epoch(5)
        .expect("avanço monotônico de revocation_epoch deve suceder");

    let verified = broker
        .verify_agi_protocol_envelope(
            &binding,
            &causality,
            &intent,
            observed_physical_ms,
            arkhe_usf::contracts::USF_FREEZE_GATE_CODE,
        )
        .expect("envelope P8+P7-HLC+P6 canônico deve ser aceito pelo ExecutionBroker");
    assert_eq!(verified.binding_id, "bind-p8-e2e-0001");
    assert_eq!(verified.causality_record_id, "caus-p7-e2e-0001");
    assert_eq!(verified.intent_id, "intent-p6-e2e-0001");
    assert_eq!(verified.generation_epoch, 1);
    assert_eq!(
        verified.freeze_gate,
        arkhe_usf::contracts::USF_FREEZE_GATE_CODE
    );
    assert_eq!(verified.k_idem_digest, k_idem_digest);

    // 4. Bateria E2E negativa fail-closed — P8 (AOS-IDENTITY-BINDING-001).
    let mut p8_grants_authority = binding.clone();
    p8_grants_authority.grants_arkhe_authority = true;
    assert!(matches!(
        broker.verify_p8_identity_binding(&p8_grants_authority),
        Err(UsfError::PolicyDenied { .. })
    ));

    let mut p8_revoked = binding.clone();
    p8_revoked.binding_lifecycle_state = IdentityLifecycleState::Revoked;
    assert!(matches!(
        broker.verify_p8_identity_binding(&p8_revoked),
        Err(UsfError::PolicyDenied { .. })
    ));

    let mut p8_not_bound = binding.clone();
    p8_not_bound.binding_lifecycle_state = IdentityLifecycleState::Authenticated;
    assert!(matches!(
        broker.verify_p8_identity_binding(&p8_not_bound),
        Err(UsfError::PolicyDenied { .. })
    ));

    let mut p8_without_auth = binding.clone();
    p8_without_auth.authority_token_ref = None;
    assert!(matches!(
        broker.verify_p8_identity_binding(&p8_without_auth),
        Err(UsfError::PolicyDenied { .. })
    ));

    let mut p8_stale_epoch = binding.clone();
    p8_stale_epoch.binding_revocation_epoch = 4;
    assert!(matches!(
        broker.verify_p8_identity_binding(&p8_stale_epoch),
        Err(UsfError::PolicyDenied { .. })
    ));

    let mut p8_empty_identities = binding.clone();
    p8_empty_identities.protocol_identities.clear();
    assert!(matches!(
        broker.verify_p8_identity_binding(&p8_empty_identities),
        Err(UsfError::SchemaValidation { .. })
    ));

    // 5. Bateria E2E negativa fail-closed — P7-HLC (AOS-CAUSALITY-001).
    // Regressão/duplicidade do HLC já aceito (observed_physical_ms, 1) deve falhar fechado.
    assert!(matches!(
        broker.verify_p7_hlc_causality(&causality, observed_physical_ms),
        Err(UsfError::NonMonotonicSequence { .. })
    ));

    let mut p7_trace_as_order = causality.clone();
    p7_trace_as_order.hlc.hlc_logical_counter = 2;
    p7_trace_as_order.trace_correlation_implies_causal_order = true;
    assert!(matches!(
        broker.verify_p7_hlc_causality(&p7_trace_as_order, observed_physical_ms),
        Err(UsfError::PolicyDenied { .. })
    ));

    let mut p7_excessive_drift = causality.clone();
    p7_excessive_drift.hlc.hlc_physical_ms = observed_physical_ms + 501;
    assert!(matches!(
        broker.verify_p7_hlc_causality(&p7_excessive_drift, observed_physical_ms),
        Err(UsfError::PolicyDenied { .. })
    ));

    let mut p7_bad_trace_id = causality.clone();
    p7_bad_trace_id.hlc.hlc_logical_counter = 2;
    p7_bad_trace_id.trace_correlation.trace_id = "NOT-VALID-HEX".to_string();
    assert!(matches!(
        broker.verify_p7_hlc_causality(&p7_bad_trace_id, observed_physical_ms),
        Err(UsfError::SchemaValidation { .. })
    ));

    // 6. Bateria E2E negativa fail-closed — P6 (AOS-INTENT-001).
    let mut p6_redefines_effect = intent.clone();
    p6_redefines_effect.redefines_effect_states = true;
    assert!(matches!(
        broker.verify_p6_intent_and_outbox(&p6_redefines_effect),
        Err(UsfError::PolicyDenied { .. })
    ));

    let mut p6_tampered_k_idem = intent.clone();
    p6_tampered_k_idem.k_idem.k_idem_digest =
        "sha256:1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef".to_string();
    assert!(matches!(
        broker.verify_p6_intent_and_outbox(&p6_tampered_k_idem),
        Err(UsfError::PolicyDenied { .. })
    ));

    let mut p6_no_fsync = intent.clone();
    p6_no_fsync.outbox_record.durable_fsync_confirmed = false;
    assert!(matches!(
        broker.verify_p6_intent_and_outbox(&p6_no_fsync),
        Err(UsfError::PolicyDenied { .. })
    ));

    let mut p6_non_atomic = intent.clone();
    p6_non_atomic.outbox_record.atomic_with_local_state = false;
    assert!(matches!(
        broker.verify_p6_intent_and_outbox(&p6_non_atomic),
        Err(UsfError::PolicyDenied { .. })
    ));

    let mut p6_pending_outbox = intent.clone();
    p6_pending_outbox.outbox_record.outbox_status = OutboxStatus::PendingLocalTx;
    assert!(matches!(
        broker.verify_p6_intent_and_outbox(&p6_pending_outbox),
        Err(UsfError::PolicyDenied { .. })
    ));

    // 7. Vinculação cruzada entre planos + atomicidade (falha em P6/cross-plane não avança HLC).
    let mut next_causality = causality.clone();
    next_causality.causality_record_id = "caus-p7-e2e-0002".to_string();
    next_causality.hlc.hlc_logical_counter = 2;

    let mut mismatched_intent = intent.clone();
    mismatched_intent.causality_record_ref = "caus-p7-e2e-9999".to_string();
    assert!(matches!(
        broker.verify_agi_protocol_envelope(
            &binding,
            &next_causality,
            &mismatched_intent,
            observed_physical_ms,
            arkhe_usf::contracts::USF_FREEZE_GATE_CODE,
        ),
        Err(UsfError::PolicyDenied { .. })
    ));

    // Como a chamada anterior falhou, o watermark HLC (logical_counter=2) não foi consumido e
    // a chamada corrigida com o mesmo HLC deve suceder.
    let mut aligned_intent = intent.clone();
    aligned_intent.causality_record_ref = "caus-p7-e2e-0002".to_string();
    let verified_next = broker
        .verify_agi_protocol_envelope(
            &binding,
            &next_causality,
            &aligned_intent,
            observed_physical_ms,
            arkhe_usf::contracts::USF_FREEZE_GATE_CODE,
        )
        .expect("envelope corrigido deve suceder sem poluição de watermark HLC por falha prévia");
    assert_eq!(verified_next.hlc_logical_counter, 2);
}

#[test]
fn ac_matrix_telemetry_rejects_trivial_placeholder_sha256_digests() {
    use arkhe_usf::ac_matrix_telemetry::{
        emit_live_ac_matrix_telemetry, DEFAULT_TELEMETRY_MAX_AGE_SECONDS,
    };
    use arkhe_usf::contracts::is_placeholder_sha256_digest;

    let base_snapshot =
        emit_live_ac_matrix_telemetry("2026-12-30T12:00:00Z", DEFAULT_TELEMETRY_MAX_AGE_SECONDS)
            .expect("snapshot canônico vivo deve ser válido");
    assert!(
        !is_placeholder_sha256_digest(&base_snapshot.jcs_sha256),
        "digest canônico real não pode ser classificado como placeholder"
    );

    let placeholders = [
        "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    ];

    for placeholder in placeholders {
        assert!(
            is_placeholder_sha256_digest(placeholder),
            "placeholder trivial '{placeholder}' deve ser detectado"
        );

        let mut bad_evidence = base_snapshot.clone();
        bad_evidence.ac_gates[0].evidence_digest = placeholder.to_string();
        assert!(
            matches!(
                bad_evidence.validate(),
                Err(UsfError::EpistemicViolation { .. })
            ),
            "ac_gates[0].evidence_digest placeholder '{placeholder}' deve falhar fechado com EpistemicViolation"
        );

        let mut bad_probe = base_snapshot.clone();
        bad_probe.labs[0].probe_digest = placeholder.to_string();
        assert!(
            matches!(
                bad_probe.validate(),
                Err(UsfError::EpistemicViolation { .. })
            ),
            "labs[0].probe_digest placeholder '{placeholder}' deve falhar fechado com EpistemicViolation"
        );

        let mut bad_jcs = base_snapshot.clone();
        bad_jcs.jcs_sha256 = placeholder.to_string();
        assert!(
            matches!(bad_jcs.validate(), Err(UsfError::EpistemicViolation { .. })),
            "jcs_sha256 placeholder '{placeholder}' deve falhar fechado com EpistemicViolation"
        );
    }
}

#[test]
fn sha256_digest_validation_rejects_trivial_placeholders_with_specific_diagnostics() {
    use arkhe_usf::contracts::{
        is_valid_sha256_digest, validate_sha256_digest, Sha256DigestValidationError,
    };

    let placeholders = [
        format!("sha256:{}", "0".repeat(64)),
        format!("sha256:{}", "a".repeat(64)),
        format!("sha256:{}", "f".repeat(64)),
    ];

    for placeholder in &placeholders {
        assert_eq!(
            validate_sha256_digest(placeholder),
            Err(Sha256DigestValidationError::TrivialPlaceholder),
            "validate_sha256_digest deve classificar '{placeholder}' como TrivialPlaceholder"
        );
        assert!(
            !is_valid_sha256_digest(placeholder),
            "wrapper booleano is_valid_sha256_digest deve rejeitar placeholder '{placeholder}'"
        );
    }

    let invalid_formats = [
        "",
        "sha256:",
        "md5:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "sha256:0123456789abcdef",
        "sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "sha256:gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg",
    ];
    for malformed in &invalid_formats {
        assert_eq!(
            validate_sha256_digest(malformed),
            Err(Sha256DigestValidationError::InvalidFormat),
            "validate_sha256_digest deve classificar '{malformed}' como InvalidFormat"
        );
        assert!(!is_valid_sha256_digest(malformed));
    }

    let real_digest = sha256_digest(b"arkhe-usf-real-evidence-payload");
    assert_eq!(validate_sha256_digest(&real_digest), Ok(()));
    assert!(is_valid_sha256_digest(&real_digest));
}

#[test]
fn ac_matrix_telemetry_rejects_trivial_placeholder_digests_as_epistemic_violation() {
    use arkhe_usf::emit_live_ac_matrix_telemetry;

    let base_snapshot = emit_live_ac_matrix_telemetry("2026-12-30T12:00:00Z", 3600)
        .expect("emissão de telemetria viva base deve suceder");

    let placeholders = [
        format!("sha256:{}", "0".repeat(64)),
        format!("sha256:{}", "a".repeat(64)),
        format!("sha256:{}", "f".repeat(64)),
    ];

    for placeholder in &placeholders {
        // 1. ac_gates[0].evidence_digest placeholder -> EpistemicViolation
        let mut bad_gate = base_snapshot.clone();
        bad_gate.ac_gates[0].evidence_digest = placeholder.clone();
        assert!(
            matches!(bad_gate.validate(), Err(UsfError::EpistemicViolation { .. })),
            "ac_gates[0].evidence_digest='{placeholder}' deve falhar com UsfError::EpistemicViolation"
        );

        // 2. labs[0].probe_digest placeholder -> EpistemicViolation
        let mut bad_lab = base_snapshot.clone();
        bad_lab.labs[0].probe_digest = placeholder.clone();
        assert!(
            matches!(bad_lab.validate(), Err(UsfError::EpistemicViolation { .. })),
            "labs[0].probe_digest='{placeholder}' deve falhar com UsfError::EpistemicViolation"
        );

        // 3. jcs_sha256 placeholder -> EpistemicViolation
        let mut bad_jcs = base_snapshot.clone();
        bad_jcs.jcs_sha256 = placeholder.clone();
        assert!(
            matches!(bad_jcs.validate(), Err(UsfError::EpistemicViolation { .. })),
            "jcs_sha256='{placeholder}' deve falhar com UsfError::EpistemicViolation"
        );
    }

    // Formato inválido continua emitindo SchemaValidation / ArtifactIntegrity
    let mut malformed_gate = base_snapshot.clone();
    malformed_gate.ac_gates[0].evidence_digest = "sha256:invalido".to_string();
    assert!(matches!(
        malformed_gate.validate(),
        Err(UsfError::SchemaValidation { .. })
    ));

    let mut malformed_jcs = base_snapshot;
    malformed_jcs.jcs_sha256 = "sha256:invalido".to_string();
    assert!(matches!(
        malformed_jcs.validate(),
        Err(UsfError::ArtifactIntegrity { .. })
    ));
}
