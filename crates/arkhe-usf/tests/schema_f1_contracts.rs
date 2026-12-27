//! Testes de contrato para os 5 JSON Schemas Draft 2020-12 da Fase 1 (`F1`):
//! `UCC`, `PC`, `EC`, `AC` e `EVC`.
//!
//! Valida especificamente:
//! - a cláusula `if/then` de `USF-I02` em `UCC`;
//! - a resolução determinística de `$ref` de `PC` dentro de `UCC.ports.items`;
//! - fechamento (`additionalProperties: false`) na raiz e em subobjetos;
//! - paridade entre os campos serializados pelos structs Rust e os schemas F1;
//! - adiamento explícito dos 4 schemas restantes (`PolicyDecision`, `LC`,
//!   `EventEnvelope`, `LabManifest`) para PRs individuais de `F2–F4`.

use std::collections::BTreeSet;

use arkhe_usf::canonical::sha256_digest;
use arkhe_usf::contracts::{
    ArtifactContract, CanonicalizationMode, EpistemicClaim, EvidenceContract, EvidenceScope,
    EvidenceVerdict, ExecutionContract, FhsMountPolicy, NetworkEgress, Plane, PortContract,
    PortDirection, ResourceBudget, TransportBinding, TrustZone, UniversalComponentContract,
    SCHEMA_AC_V1, SCHEMA_EC_V1, SCHEMA_EVC_V1, SCHEMA_PC_V1, SCHEMA_UCC_V1,
};
use arkhe_usf::schemas::{
    collect_schema_refs, find_f1_schema_by_version, parse_f1_schema, resolve_f1_schema_ref,
    verify_f1_schema_catalog, F1_SCHEMAS, JSON_SCHEMA_DRAFT_2020_12,
};
use serde_json::Value;

#[test]
fn f1_catalog_contains_exactly_five_core_schemas() {
    assert_eq!(F1_SCHEMAS.len(), 5);
    let versions: BTreeSet<&str> = F1_SCHEMAS.iter().map(|e| e.schema_version).collect();
    let expected: BTreeSet<&str> = [
        SCHEMA_UCC_V1,
        SCHEMA_PC_V1,
        SCHEMA_EC_V1,
        SCHEMA_AC_V1,
        SCHEMA_EVC_V1,
    ]
    .into_iter()
    .collect();
    assert_eq!(versions, expected);

    // Garante que os 4 schemas postergados (F2-F4) não entram no catálogo F1
    assert!(find_f1_schema_by_version("usf.event.v1").is_none());
    assert!(find_f1_schema_by_version("usf.lab.manifest.v1").is_none());
    assert!(find_f1_schema_by_version("usf.contract.lc.v1").is_none());
    assert!(find_f1_schema_by_version("usf.policy.decision.v1").is_none());

    verify_f1_schema_catalog().expect("catálogo F1 deve ser estruturalmente válido");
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

    // Nenhum $ref quebrado em qualquer um dos 5 schemas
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

    // $ref desconhecido falha fechado
    assert!(resolve_f1_schema_ref(ucc_entry.id, "usf.contract.unknown.v1.schema.json").is_err());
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
}

#[test]
fn rust_structs_match_schema_properties_for_all_five_f1_contracts() {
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
        artifact_refs: vec![digest],
        no_auto_generalization: true,
        observed_at_utc: "2026-12-27T12:00:00Z".to_string(),
    };

    let pairs: [(&str, Value); 5] = [
        (SCHEMA_UCC_V1, serde_json::to_value(&ucc).unwrap()),
        (SCHEMA_PC_V1, serde_json::to_value(&pc).unwrap()),
        (SCHEMA_EC_V1, serde_json::to_value(&ec).unwrap()),
        (SCHEMA_AC_V1, serde_json::to_value(&ac).unwrap()),
        (SCHEMA_EVC_V1, serde_json::to_value(&evc).unwrap()),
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
