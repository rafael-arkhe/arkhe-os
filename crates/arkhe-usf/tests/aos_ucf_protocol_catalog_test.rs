//! Suíte consumidora fail-closed para `AOS-UCF-PROTOCOL-CATALOG-v0.1` (Onda 1).
//!
//! Valida:
//! 1. Integridade do JSON Schema Draft 2020-12 fechado (`additionalProperties: false`)
//!    com exatamente os 16 campos canônicos de `protocolRecord`;
//! 2. População da Onda 1 (`41/138` IDs: `UCF-OT` 11, `UCF-MSG` 13, `UCF-ID` 13, `UCF-FIN` 4)
//!    e disciplina epistêmica (`CATALOG_SPECIFIED_DRAFT`, `IMPLEMENTATION_NOT_AUTHORIZED`,
//!    `FREEZE_NOT_AUTHORIZED`);
//! 3. As 16 correções taxonômicas obrigatórias anti-colapso (`UCF-TAX-01..16`) e sua
//!    aplicação real nos registros populados;
//! 4. Os 5 casos operacionais IoT & Telemetria (`UCF-IOT-CASE-01..05`);
//! 5. A matriz de homologação `H0–H5` (6 estágios + 13 evidências), regras de progressão
//!    sem salto e os 15 requisitos universais de adaptadores (`UCF-REQ-001..015`);
//! 6. Rejeição fail-closed em cenários adversariais (campo obrigatório ausente, campo
//!    desconhecido, colapso taxonômico, `ACK -> VERIFIED`, salto de estágio `H0 -> H2`,
//!    violação de `OBSERVATION_ONLY` em OT ou de portão de produção em FIN).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use arkhe_usf::schemas::JSON_SCHEMA_DRAFT_2020_12;
use serde_json::{json, Value};

const SCHEMA_REL_PATH: &str = "../../docs/contracts/AOS-UCF-PROTOCOL-CATALOG-v0.1.schema.json";
const CATALOG_REL_PATH: &str = "../../docs/contracts/ARKHE-OS-UCF-PROTOCOL-CATALOG-v0.1.json";

const EXPECTED_16_FIELDS: [&str; 16] = [
    "protocol_id",
    "name",
    "version_profile",
    "domain",
    "layer",
    "technical_role",
    "operation_classes",
    "identity_model",
    "authority_binding",
    "finality_model",
    "failure_semantics",
    "homologation_profile",
    "dependencies",
    "known_limitations",
    "documentary_state",
    "conformance_state",
];

const REQUIRED_15_FIELDS: [&str; 15] = [
    "protocol_id",
    "name",
    "version_profile",
    "domain",
    "layer",
    "technical_role",
    "operation_classes",
    "identity_model",
    "authority_binding",
    "finality_model",
    "failure_semantics",
    "homologation_profile",
    "known_limitations",
    "documentary_state",
    "conformance_state",
];

const EXPECTED_TAXONOMIC_TECHNOLOGIES: [&str; 16] = [
    "MPI",
    "RDMA",
    "RoCEv2",
    "iWARP",
    "NVLink",
    "CXL",
    "ISO 20022",
    "SWIFT",
    "Matter",
    "Thread",
    "CAN",
    "J1939",
    "SPIFFE",
    "SPIRE",
    "UCAN",
    "C2PA",
];

const EXPECTED_H_STAGES: [&str; 6] = ["H0", "H1", "H2", "H3", "H4", "H5"];

const EXPECTED_EVIDENCE_MATRIX: [(&str, &[&str]); 13] = [
    ("EV-01", &["H0", "H2", "H5"]),
    ("EV-02", &["H0", "H2", "H5"]),
    ("EV-03", &["H1", "H5"]),
    ("EV-04", &["H1", "H3", "H5"]),
    ("EV-05", &["H2", "H3", "H5"]),
    ("EV-06", &["H2", "H5"]),
    ("EV-07", &["H3", "H5"]),
    ("EV-08", &["H3", "H5"]),
    ("EV-09", &["H4", "H5"]),
    ("EV-10", &["H2", "H4", "H5"]),
    ("EV-11", &["H4", "H5"]),
    ("EV-12", &["H4", "H5"]),
    ("EV-13", &["H0", "H1", "H2", "H3", "H4", "H5"]),
];

fn load_json(rel_path: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel_path);
    let raw = fs::read_to_string(&path).unwrap_or_else(|err| {
        panic!(
            "FAIL_CLOSED: artefato normativo obrigatório ausente em '{}': {err}",
            path.display()
        )
    });
    serde_json::from_str(&raw).unwrap_or_else(|err| {
        panic!(
            "FAIL_CLOSED: artefato JSON inválido em '{}': {err}",
            path.display()
        )
    })
}

fn risk_rank(class: &str) -> Result<u8, String> {
    match class {
        "R0" => Ok(0),
        "R1" => Ok(1),
        "R2" => Ok(2),
        "R3" => Ok(3),
        "R4" => Ok(4),
        other => Err(format!("classe de risco inválida '{other}'")),
    }
}

fn stage_order(stage: &str) -> Result<u8, String> {
    match stage {
        "H0" => Ok(0),
        "H1" => Ok(1),
        "H2" => Ok(2),
        "H3" => Ok(3),
        "H4" => Ok(4),
        "H5" => Ok(5),
        other => Err(format!("estágio de homologação inválido '{other}'")),
    }
}

fn validate_homologation_stage_transition(from: &str, to: &str) -> Result<(), String> {
    let from_ord = stage_order(from)?;
    let to_ord = stage_order(to)?;
    if to_ord == from_ord + 1 {
        Ok(())
    } else {
        Err(format!(
            "FAIL_CLOSED: transição de homologação ilegal '{from}' -> '{to}' (progressão monotônica sem salto obrigatória)"
        ))
    }
}

fn validate_conformance_transition(from: &str, to: &str) -> Result<(), String> {
    if from == "DISCOVERED" && to == "CONFORMANCE_VERIFIED" {
        return Err(
            "FAIL_CLOSED: promoção implícita DISCOVERED -> CONFORMANCE_VERIFIED é proibida"
                .to_string(),
        );
    }
    Ok(())
}

fn validate_confirmation_transition(
    from: &str,
    to: &str,
    independent_evidence: bool,
) -> Result<(), String> {
    if from == "ACKNOWLEDGED" && to == "VERIFIED" && !independent_evidence {
        return Err(
            "FAIL_CLOSED: promoção automática ACKNOWLEDGED -> VERIFIED sem evidência independente é proibida"
                .to_string(),
        );
    }
    Ok(())
}

fn validate_protocol_record(record: &Value) -> Result<(), String> {
    let obj = record
        .as_object()
        .ok_or_else(|| "registro de protocolo deve ser objeto JSON".to_string())?;

    let allowed: BTreeSet<&str> = EXPECTED_16_FIELDS.into_iter().collect();
    for key in obj.keys() {
        if !allowed.contains(key.as_str()) {
            return Err(format!(
                "FAIL_CLOSED: campo desconhecido '{key}' em protocolRecord (additionalProperties: false)"
            ));
        }
    }

    for req in REQUIRED_15_FIELDS {
        if !obj.contains_key(req) {
            return Err(format!(
                "FAIL_CLOSED: campo obrigatório '{req}' ausente em protocolRecord"
            ));
        }
    }

    let pid = obj["protocol_id"]
        .as_str()
        .ok_or_else(|| "protocol_id deve ser string".to_string())?;

    let classes = obj["operation_classes"]
        .as_array()
        .ok_or_else(|| format!("{pid}: operation_classes deve ser array"))?;
    if classes.is_empty() {
        return Err(format!("{pid}: operation_classes não pode ser vazio"));
    }
    for c in classes {
        let s = c
            .as_str()
            .ok_or_else(|| format!("{pid}: classe de risco não-string"))?;
        risk_rank(s)?;
    }

    let id_model = obj["identity_model"]
        .as_object()
        .ok_or_else(|| format!("{pid}: identity_model deve ser objeto"))?;
    if id_model.get("identity_implies_authority") != Some(&Value::Bool(false)) {
        return Err(format!(
            "FAIL_CLOSED: {pid} violou separação identidade/autoridade (identity_implies_authority deve ser false)"
        ));
    }

    let auth = obj["authority_binding"]
        .as_object()
        .ok_or_else(|| format!("{pid}: authority_binding deve ser objeto"))?;
    if auth.get("aos_auth_contract").and_then(Value::as_str) != Some("AOS-AUTH-001") {
        return Err(format!(
            "FAIL_CLOSED: {pid} deve vincular autoridade a AOS-AUTH-001"
        ));
    }
    if auth.get("explicit_binding_required") != Some(&Value::Bool(true)) {
        return Err(format!(
            "FAIL_CLOSED: {pid} deve exigir explicit_binding_required = true"
        ));
    }
    if auth.get("protocol_grants_authority") != Some(&Value::Bool(false)) {
        return Err(format!(
            "FAIL_CLOSED: {pid} violou Universal Connectivity != Universal Authority"
        ));
    }

    if pid.starts_with("UCF-OT-")
        && auth.get("initial_mode").and_then(Value::as_str) != Some("OBSERVATION_ONLY")
    {
        return Err(format!(
            "FAIL_CLOSED: {pid} (OT) deve iniciar obrigatoriamente em modo OBSERVATION_ONLY"
        ));
    }

    if pid.starts_with("UCF-FIN-")
        && auth.get("production_gate_required") != Some(&Value::Bool(true))
    {
        return Err(format!(
            "FAIL_CLOSED: {pid} (FIN) deve exigir production_gate_required = true"
        ));
    }

    let finality = obj["finality_model"]
        .as_object()
        .ok_or_else(|| format!("{pid}: finality_model deve ser objeto"))?;
    if finality.get("ack_is_not_verified") != Some(&Value::Bool(true)) {
        return Err(format!("FAIL_CLOSED: {pid} violou regra ACK != VERIFIED"));
    }
    if finality.get("timeout_remains_unconfirmed") != Some(&Value::Bool(true)) {
        return Err(format!(
            "FAIL_CLOSED: {pid} violou regra timeout -> UNCONFIRMED"
        ));
    }

    let failure = obj["failure_semantics"]
        .as_object()
        .ok_or_else(|| format!("{pid}: failure_semantics deve ser objeto"))?;
    if failure.get("blind_retry_prohibited") != Some(&Value::Bool(true)) {
        return Err(format!(
            "FAIL_CLOSED: {pid} deve proibir retry cego (blind_retry_prohibited = true)"
        ));
    }

    let hom = obj["homologation_profile"]
        .as_object()
        .ok_or_else(|| format!("{pid}: homologation_profile deve ser objeto"))?;
    if hom.get("endpoint_scoped_only") != Some(&Value::Bool(true)) {
        return Err(format!(
            "FAIL_CLOSED: {pid} deve restringir homologação ao escopo do endpoint"
        ));
    }
    if hom.get("adapter_existence_implies_homologation") != Some(&Value::Bool(false)) {
        return Err(format!(
            "FAIL_CLOSED: {pid} violou regra de que existência de adaptador não implica homologação"
        ));
    }

    Ok(())
}

fn validate_catalog_semantic_invariants(catalog: &Value) -> Result<(), String> {
    let gov = catalog
        .get("epistemic_governance")
        .and_then(Value::as_object)
        .ok_or_else(|| "epistemic_governance ausente".to_string())?;

    if gov.get("verdict").and_then(Value::as_str) != Some("CATALOG_SPECIFIED_DRAFT") {
        return Err("FAIL_CLOSED: verdict deve permanecer CATALOG_SPECIFIED_DRAFT".to_string());
    }
    if gov.get("implementation_authorized") != Some(&Value::Bool(false)) {
        return Err("FAIL_CLOSED: implementation_authorized deve ser false".to_string());
    }
    if gov.get("freeze_authorized") != Some(&Value::Bool(false)) {
        return Err("FAIL_CLOSED: freeze_authorized deve ser false".to_string());
    }

    let protocols = catalog
        .get("protocols")
        .and_then(Value::as_array)
        .ok_or_else(|| "protocols ausente".to_string())?;

    let mut by_id: BTreeMap<String, &Value> = BTreeMap::new();
    for rec in protocols {
        validate_protocol_record(rec)?;
        let pid = rec["protocol_id"]
            .as_str()
            .ok_or_else(|| "protocol_id ausente".to_string())?
            .to_string();
        if by_id.insert(pid.clone(), rec).is_some() {
            return Err(format!("FAIL_CLOSED: protocol_id duplicado '{pid}'"));
        }
    }

    // Regras anti-colapso obrigatórias entre registros populados na Onda 1
    let matter = by_id
        .get("UCF-OT-006")
        .ok_or_else(|| "UCF-OT-006 (Matter) ausente".to_string())?;
    let thread = by_id
        .get("UCF-OT-007")
        .ok_or_else(|| "UCF-OT-007 (Thread) ausente".to_string())?;
    if matter["layer"] == thread["layer"] {
        return Err(
            "FAIL_CLOSED: violação anti-colapso UCF-TAX-09/10 — Matter e Thread não podem compartilhar a mesma camada"
                .to_string(),
        );
    }

    let can = by_id
        .get("UCF-OT-004")
        .ok_or_else(|| "UCF-OT-004 (CAN) ausente".to_string())?;
    let j1939 = by_id
        .get("UCF-OT-005")
        .ok_or_else(|| "UCF-OT-005 (J1939) ausente".to_string())?;
    if can["layer"] == j1939["layer"] {
        return Err(
            "FAIL_CLOSED: violação anti-colapso UCF-TAX-11/12 — CAN e J1939 não podem ser colapsados na mesma camada"
                .to_string(),
        );
    }

    let spiffe = by_id
        .get("UCF-ID-003")
        .ok_or_else(|| "UCF-ID-003 (SPIFFE) ausente".to_string())?;
    let spire = by_id
        .get("UCF-ID-004")
        .ok_or_else(|| "UCF-ID-004 (SPIRE) ausente".to_string())?;
    if spiffe["layer"] == spire["layer"] {
        return Err(
            "FAIL_CLOSED: violação anti-colapso UCF-TAX-13/14 — SPIFFE (especificação) e SPIRE (implementação) não podem ser colapsados"
                .to_string(),
        );
    }

    let iso20022 = by_id
        .get("UCF-FIN-002")
        .ok_or_else(|| "UCF-FIN-002 (ISO 20022) ausente".to_string())?;
    let swift = by_id
        .get("UCF-FIN-003")
        .ok_or_else(|| "UCF-FIN-003 (SWIFT) ausente".to_string())?;
    if iso20022["layer"] == swift["layer"]
        || iso20022["layer"]
            .as_str()
            .unwrap_or_default()
            .to_lowercase()
            .contains("transporte")
    {
        return Err(
            "FAIL_CLOSED: violação anti-colapso UCF-TAX-07/08 — ISO 20022 não é transporte nem sinônimo de SWIFT"
                .to_string(),
        );
    }

    Ok(())
}

#[test]
fn schema_draft_2020_12_defines_exact_16_fields_and_closed_objects() {
    let schema = load_json(SCHEMA_REL_PATH);

    assert_eq!(
        schema.get("$schema").and_then(Value::as_str),
        Some(JSON_SCHEMA_DRAFT_2020_12),
        "schema deve declarar JSON Schema Draft 2020-12"
    );
    assert_eq!(
        schema.get("$id").and_then(Value::as_str),
        Some("https://arkhe.computer/schemas/aos/v1/AOS-UCF-PROTOCOL-CATALOG-v0.1.schema.json")
    );
    assert_eq!(
        schema.get("additionalProperties"),
        Some(&Value::Bool(false)),
        "raiz do schema deve ser fechada (additionalProperties: false)"
    );

    let defs = schema
        .get("$defs")
        .and_then(Value::as_object)
        .expect("$defs obrigatório no schema");
    for (name, def_val) in defs {
        if def_val.get("type").and_then(Value::as_str) == Some("object") {
            assert_eq!(
                def_val.get("additionalProperties"),
                Some(&Value::Bool(false)),
                "$defs/{name} deve impor additionalProperties: false"
            );
        }
    }

    let record_props = defs["protocolRecord"]["properties"]
        .as_object()
        .expect("$defs/protocolRecord/properties obrigatório");
    assert_eq!(
        record_props.len(),
        16,
        "protocolRecord deve conter exatamente 16 campos"
    );
    for field in EXPECTED_16_FIELDS {
        assert!(
            record_props.contains_key(field),
            "campo canônico '{field}' ausente em $defs/protocolRecord/properties"
        );
    }

    let required_fields: BTreeSet<&str> = defs["protocolRecord"]["required"]
        .as_array()
        .expect("$defs/protocolRecord/required obrigatório")
        .iter()
        .map(|v| v.as_str().expect("required deve conter strings"))
        .collect();
    let expected_required: BTreeSet<&str> = REQUIRED_15_FIELDS.into_iter().collect();
    assert_eq!(
        required_fields, expected_required,
        "os 15 campos obrigatórios devem corresponder à Seção 4 (dependencies é recomendado)"
    );
}

#[test]
fn wave1_catalog_populates_41_of_138_protocols_with_epistemic_discipline() {
    let catalog = load_json(CATALOG_REL_PATH);
    validate_catalog_semantic_invariants(&catalog)
        .expect("catálogo Onda 1 deve satisfazer todos os invariantes semânticos");

    let gov = catalog["epistemic_governance"]
        .as_object()
        .expect("epistemic_governance obrigatório");
    assert_eq!(gov["wave"].as_u64(), Some(1));
    assert_eq!(gov["populated_count"].as_u64(), Some(41));
    assert_eq!(gov["planned_total_count"].as_u64(), Some(138));

    let protocols = catalog["protocols"]
        .as_array()
        .expect("protocols deve ser array");
    assert_eq!(
        protocols.len(),
        41,
        "Onda 1 deve conter exatamente 41 registros (41/138)"
    );

    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for rec in protocols {
        let pid = rec["protocol_id"].as_str().expect("protocol_id");
        let prefix = if pid.starts_with("UCF-OT-") {
            "UCF-OT"
        } else if pid.starts_with("UCF-MSG-") {
            "UCF-MSG"
        } else if pid.starts_with("UCF-ID-") {
            "UCF-ID"
        } else if pid.starts_with("UCF-FIN-") {
            "UCF-FIN"
        } else {
            panic!("FAIL_CLOSED: família fora da Onda 1 encontrada em '{pid}'");
        };
        *counts.entry(prefix).or_insert(0) += 1;

        assert_eq!(
            rec["documentary_state"].as_str(),
            Some("CLASSIFIED"),
            "{pid} deve estar em documentary_state = CLASSIFIED na Onda 1"
        );
        assert_eq!(
            rec["conformance_state"].as_str(),
            Some("NOT_ASSESSED"),
            "{pid} deve estar em conformance_state = NOT_ASSESSED na Onda 1"
        );
    }

    assert_eq!(counts.get("UCF-OT"), Some(&11));
    assert_eq!(counts.get("UCF-MSG"), Some(&13));
    assert_eq!(counts.get("UCF-ID"), Some(&13));
    assert_eq!(counts.get("UCF-FIN"), Some(&4));
}

#[test]
fn all_16_taxonomic_corrections_and_5_iot_telemetry_cases_are_enforced() {
    let catalog = load_json(CATALOG_REL_PATH);

    let corrections = catalog["taxonomic_corrections"]
        .as_array()
        .expect("taxonomic_corrections obrigatório");
    assert_eq!(
        corrections.len(),
        16,
        "devem existir exatamente 16 correções taxonômicas"
    );

    let technologies: Vec<&str> = corrections
        .iter()
        .map(|c| c["technology"].as_str().expect("technology"))
        .collect();
    assert_eq!(
        technologies,
        EXPECTED_TAXONOMIC_TECHNOLOGIES.to_vec(),
        "as 16 tecnologias de correção taxonômica devem corresponder exatamente à Seção 6"
    );

    let populated_ids: BTreeSet<&str> = catalog["protocols"]
        .as_array()
        .expect("protocols")
        .iter()
        .map(|p| p["protocol_id"].as_str().expect("protocol_id"))
        .collect();

    let iot_cases = catalog["iot_telemetry_cases"]
        .as_array()
        .expect("iot_telemetry_cases obrigatório");
    assert_eq!(
        iot_cases.len(),
        5,
        "devem existir exatamente 5 casos operacionais IoT & Telemetria"
    );

    let mut covered_iot_protocols: BTreeSet<&str> = BTreeSet::new();
    for (idx, case) in iot_cases.iter().enumerate() {
        let expected_id = format!("UCF-IOT-CASE-{:02}", idx + 1);
        assert_eq!(case["case_id"].as_str(), Some(expected_id.as_str()));
        assert_eq!(case["ack_is_not_verified"], Value::Bool(true));
        assert_eq!(case["observation_only_initial_profile"], Value::Bool(true));

        let telem_rank = risk_rank(case["telemetry_risk_class"].as_str().unwrap()).unwrap();
        let act_rank = risk_rank(case["actuation_risk_class"].as_str().unwrap()).unwrap();
        assert!(
            act_rank > telem_rank,
            "{expected_id}: risco de atuação ({act_rank}) deve ser estritamente superior ao de telemetria ({telem_rank})"
        );

        let pids = case["protocol_ids"].as_array().expect("protocol_ids");
        assert!(!pids.is_empty());
        for pid in pids {
            let pid_str = pid.as_str().expect("protocol_id");
            assert!(
                populated_ids.contains(pid_str),
                "{expected_id}: referencia protocolo '{pid_str}' ausente da Onda 1"
            );
            covered_iot_protocols.insert(pid_str);
        }
    }

    for required_iot in [
        "UCF-MSG-001",
        "UCF-MSG-003",
        "UCF-OT-001",
        "UCF-OT-006",
        "UCF-OT-007",
        "UCF-OT-008",
    ] {
        assert!(
            covered_iot_protocols.contains(required_iot),
            "protocolo IoT/Telemetria obrigatório '{required_iot}' ausente dos 5 casos"
        );
    }
}

#[test]
fn homologation_matrix_h0_h5_and_ucf_req_001_015_have_strict_parity() {
    let schema = load_json(SCHEMA_REL_PATH);
    let catalog = load_json(CATALOG_REL_PATH);

    let matrix = &catalog["homologation_matrix"];
    let schema_matrix = &schema["x-homologation-matrix"];

    assert_eq!(matrix["stages"], schema_matrix["stages"]);
    assert_eq!(matrix["evidence_matrix"], schema_matrix["evidence_matrix"]);
    assert_eq!(matrix["non_skip_progression"], Value::Bool(true));
    assert_eq!(
        matrix["discovered_to_conformance_verified_implicit_prohibited"],
        Value::Bool(true)
    );
    assert_eq!(
        matrix["ack_to_verified_auto_promotion_prohibited"],
        Value::Bool(true)
    );

    let stages = matrix["stages"].as_array().expect("stages");
    assert_eq!(stages.len(), 6);
    for (idx, stage) in stages.iter().enumerate() {
        assert_eq!(stage["stage"].as_str(), Some(EXPECTED_H_STAGES[idx]));
        assert_eq!(stage["order"].as_u64(), Some(idx as u64));
    }

    let ev_rows = matrix["evidence_matrix"]
        .as_array()
        .expect("evidence_matrix");
    assert_eq!(ev_rows.len(), 13);
    for (idx, (expected_ev_id, expected_stages)) in EXPECTED_EVIDENCE_MATRIX.iter().enumerate() {
        assert_eq!(ev_rows[idx]["evidence_id"].as_str(), Some(*expected_ev_id));
        let actual_stages: Vec<&str> = ev_rows[idx]["required_in_stages"]
            .as_array()
            .expect("required_in_stages")
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert_eq!(actual_stages, expected_stages.to_vec());
    }

    // Progressão válida H0 -> H1 -> H2 -> H3 -> H4 -> H5
    for pair in EXPECTED_H_STAGES.windows(2) {
        validate_homologation_stage_transition(pair[0], pair[1])
            .expect("progressão sequencial H0–H5 deve ser aceita");
    }

    // Saltos e regressões devem falhar fechado
    assert!(validate_homologation_stage_transition("H0", "H2").is_err());
    assert!(validate_homologation_stage_transition("H1", "H5").is_err());
    assert!(validate_homologation_stage_transition("H3", "H2").is_err());
    assert!(validate_conformance_transition("DISCOVERED", "CONFORMANCE_VERIFIED").is_err());
    assert!(validate_confirmation_transition("ACKNOWLEDGED", "VERIFIED", false).is_err());
    assert!(validate_confirmation_transition("ACKNOWLEDGED", "VERIFIED", true).is_ok());

    let reqs = catalog["universal_adapter_requirements"]
        .as_array()
        .expect("universal_adapter_requirements obrigatório");
    assert_eq!(reqs.len(), 15);
    for (idx, req) in reqs.iter().enumerate() {
        let expected_id = format!("UCF-REQ-{:03}", idx + 1);
        assert_eq!(req["requirement_id"].as_str(), Some(expected_id.as_str()));
        stage_order(req["enforced_from_stage"].as_str().unwrap())
            .expect("enforced_from_stage deve ser estágio H0–H5 válido");
    }
}

#[test]
fn adversarial_mutations_fail_closed() {
    let catalog = load_json(CATALOG_REL_PATH);
    let sample = catalog["protocols"][0].clone();

    // 1. Remoção de campo obrigatório falha fechado
    for field in REQUIRED_15_FIELDS {
        let mut mutated = sample.clone();
        mutated.as_object_mut().unwrap().remove(field);
        assert!(
            validate_protocol_record(&mutated).is_err(),
            "remoção do campo obrigatório '{field}' deve falhar fechado"
        );
    }

    // 2. Campo desconhecido falha fechado
    let mut with_extra = sample.clone();
    with_extra
        .as_object_mut()
        .unwrap()
        .insert("bypass_authority".to_string(), json!(true));
    assert!(validate_protocol_record(&with_extra).is_err());

    // 3. Identidade == Autoridade falha fechado
    let mut id_auth = sample.clone();
    id_auth["identity_model"]["identity_implies_authority"] = json!(true);
    assert!(validate_protocol_record(&id_auth).is_err());

    // 4. Protocolo concedendo autoridade falha fechado
    let mut proto_auth = sample.clone();
    proto_auth["authority_binding"]["protocol_grants_authority"] = json!(true);
    assert!(validate_protocol_record(&proto_auth).is_err());

    // 5. ACK == VERIFIED falha fechado
    let mut ack_ver = sample.clone();
    ack_ver["finality_model"]["ack_is_not_verified"] = json!(false);
    assert!(validate_protocol_record(&ack_ver).is_err());

    // 6. OT sem OBSERVATION_ONLY falha fechado
    let mut ot_write = sample.clone();
    ot_write["authority_binding"]["initial_mode"] = json!("SCOPED_CAPABILITY");
    assert!(validate_protocol_record(&ot_write).is_err());

    // 7. FIN sem production_gate_required falha fechado
    let fin_sample = catalog["protocols"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["protocol_id"] == "UCF-FIN-001")
        .unwrap()
        .clone();
    let mut fin_bypass = fin_sample;
    fin_bypass["authority_binding"]["production_gate_required"] = json!(false);
    assert!(validate_protocol_record(&fin_bypass).is_err());

    // 8. Colapso taxonômico Matter == Thread falha fechado
    let mut collapsed_matter_thread = catalog.clone();
    for rec in collapsed_matter_thread["protocols"].as_array_mut().unwrap() {
        if rec["protocol_id"] == "UCF-OT-006" {
            rec["layer"] = json!("Rede mesh IPv6");
        }
    }
    assert!(validate_catalog_semantic_invariants(&collapsed_matter_thread).is_err());

    // 9. Colapso taxonômico ISO 20022 como transporte falha fechado
    let mut collapsed_iso = catalog.clone();
    for rec in collapsed_iso["protocols"].as_array_mut().unwrap() {
        if rec["protocol_id"] == "UCF-FIN-002" {
            rec["layer"] = json!("Transporte financeiro");
        }
    }
    assert!(validate_catalog_semantic_invariants(&collapsed_iso).is_err());

    // 10. Autorização prematura de implementação ou freeze falha fechado
    let mut premature_impl = catalog.clone();
    premature_impl["epistemic_governance"]["implementation_authorized"] = json!(true);
    assert!(validate_catalog_semantic_invariants(&premature_impl).is_err());

    let mut premature_freeze = catalog;
    premature_freeze["epistemic_governance"]["freeze_authorized"] = json!(true);
    assert!(validate_catalog_semantic_invariants(&premature_freeze).is_err());
}
