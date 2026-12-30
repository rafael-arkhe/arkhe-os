//! Suíte consumidora e de integração fail-closed para `ARKHE-OS-UCF-PROTOCOL-CATALOG-v0.1`:
//! - `docs/contracts/AOS-UCF-PROTOCOL-CATALOG-v0.1.schema.json` (JSON Schema Draft 2020-12)
//! - `docs/contracts/ARKHE-OS-UCF-PROTOCOL-CATALOG-v0.1.json` (138 registros canônicos em 11 famílias)
//!
//! Valida:
//! - Esquema Draft 2020-12 fechado (`additionalProperties: false`) e cabeçalho epistêmico
//!   (`IMPLEMENTATION_NOT_AUTHORIZED`, `FREEZE_NOT_AUTHORIZED`, `CATALOG_SPECIFIED_DRAFT`);
//! - Exatamente 138 IDs únicos distribuídos nas 11 famílias canônicas;
//! - Exatamente 16 campos obrigatórios por registro de protocolo;
//! - 16 regras de não-colapso taxonômico (Seção 6);
//! - 5 casos IoT/Telemetria sem colapso de `IDENTITY_BINDING_RECORD` ou `AOS-CAUSALITY-001`;
//! - Matriz de 13 evidências `H0–H5` e cadeia `DISCOVERED -> SENT -> ACKNOWLEDGED -> OBSERVED -> VERIFIED -> FINALIZED`
//!   com `ACKNOWLEDGED != VERIFIED` e `UNCONFIRMED`;
//! - Todos os 15 requisitos universais `UCF-REQ-001..015`;
//! - Referência imutável a `AOS-AUTH-001`, `AOS-EFFECT-001` e `AOS-RECOVERY-001` sem redefini-los.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use arkhe_usf::schemas::JSON_SCHEMA_DRAFT_2020_12;
use serde_json::{json, Value};

const SCHEMA_REL_PATH: &str = "../../docs/contracts/AOS-UCF-PROTOCOL-CATALOG-v0.1.schema.json";
const CATALOG_REL_PATH: &str = "../../docs/contracts/ARKHE-OS-UCF-PROTOCOL-CATALOG-v0.1.json";

const CORE_AUTH_SCHEMA_REL_PATH: &str = "../../docs/contracts/AOS-AUTH-001.schema.json";
const CORE_EFFECT_SCHEMA_REL_PATH: &str = "../../docs/contracts/AOS-EFFECT-001.schema.json";
const CORE_RECOVERY_SCHEMA_REL_PATH: &str = "../../docs/contracts/AOS-RECOVERY-001.schema.json";
const IDENTITY_BINDING_SCHEMA_REL_PATH: &str =
    "../../docs/contracts/AOS-IDENTITY-BINDING-001.schema.json";
const CAUSALITY_SCHEMA_REL_PATH: &str = "../../docs/contracts/AOS-CAUSALITY-001.schema.json";
const PROVENANCE_SCHEMA_REL_PATH: &str = "../../docs/contracts/AOS-PROVENANCE-001.schema.json";
const RISK_SCHEMA_REL_PATH: &str =
    "../../docs/contracts/AOS-UCF-RISK-CLASSIFICATION-v0.1.schema.json";

const EXPECTED_FAMILY_COUNTS: [(&str, usize); 11] = [
    ("UCF-NET", 25),
    ("UCF-API", 16),
    ("UCF-MSG", 13),
    ("UCF-P2P", 27),
    ("UCF-ID", 13),
    ("UCF-STO", 13),
    ("UCF-OT", 11),
    ("UCF-HPC", 7),
    ("UCF-OBS", 7),
    ("UCF-FIN", 4),
    ("UCF-TEL", 2),
];

const REQUIRED_PROTOCOL_FIELDS: [&str; 16] = [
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

const REQUIRED_TAXONOMIC_TECHS: [&str; 16] = [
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

const REQUIRED_CONFIRMATION_CHAIN: [&str; 6] = [
    "DISCOVERED",
    "SENT",
    "ACKNOWLEDGED",
    "OBSERVED",
    "VERIFIED",
    "FINALIZED",
];

const REQUIRED_HOMOLOGATION_STAGES: [&str; 6] = ["H0", "H1", "H2", "H3", "H4", "H5"];

const REQUIRED_EVIDENCE_MATRIX: [(&str, &str, [bool; 6]); 13] = [
    (
        "EV-H-01",
        "Especificação e versão",
        [true, false, true, false, false, true],
    ),
    (
        "EV-H-02",
        "Identificador de implementação",
        [true, false, true, false, false, true],
    ),
    (
        "EV-H-03",
        "Log de handshake",
        [false, true, false, false, false, true],
    ),
    (
        "EV-H-04",
        "Certificado/fingerprint",
        [false, true, false, true, false, true],
    ),
    (
        "EV-H-05",
        "Identidade observada",
        [false, false, true, true, false, true],
    ),
    (
        "EV-H-06",
        "Fixture de mensagem",
        [false, false, true, false, false, true],
    ),
    (
        "EV-H-07",
        "Teste de autenticação",
        [false, false, false, true, false, true],
    ),
    (
        "EV-H-08",
        "Teste de autorização",
        [false, false, false, true, false, true],
    ),
    (
        "EV-H-09",
        "Registro de intenção",
        [false, false, false, false, true, true],
    ),
    (
        "EV-H-10",
        "Teste de idempotência",
        [false, false, true, false, true, true],
    ),
    (
        "EV-H-11",
        "Evidência de efeito externo",
        [false, false, false, false, true, true],
    ),
    (
        "EV-H-12",
        "Teste de recuperação",
        [false, false, false, false, true, true],
    ),
    (
        "EV-H-13",
        "Manifesto de evidências",
        [true, true, true, true, true, true],
    ),
];

const REQUIRED_UCF_REQS: [&str; 15] = [
    "UCF-REQ-001",
    "UCF-REQ-002",
    "UCF-REQ-003",
    "UCF-REQ-004",
    "UCF-REQ-005",
    "UCF-REQ-006",
    "UCF-REQ-007",
    "UCF-REQ-008",
    "UCF-REQ-009",
    "UCF-REQ-010",
    "UCF-REQ-011",
    "UCF-REQ-012",
    "UCF-REQ-013",
    "UCF-REQ-014",
    "UCF-REQ-015",
];

fn load_json(rel_path: &str) -> Value {
    let full_path = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel_path);
    let raw = fs::read_to_string(&full_path)
        .unwrap_or_else(|err| panic!("falha ao ler artefato em '{}': {err}", full_path.display()));
    serde_json::from_str(&raw).unwrap_or_else(|err| {
        panic!(
            "artefato em '{}' não é JSON válido: {err}",
            full_path.display()
        )
    })
}

fn is_protocol_id(s: &str) -> bool {
    let Some((prefix, num)) = s.rsplit_once('-') else {
        return false;
    };
    let valid_family = EXPECTED_FAMILY_COUNTS
        .iter()
        .any(|(family, _)| *family == prefix);
    valid_family && num.len() == 3 && num.bytes().all(|b| b.is_ascii_digit())
}

fn is_tax_corr_id(s: &str) -> bool {
    let Some(num) = s.strip_prefix("TAX-CORR-") else {
        return false;
    };
    matches!(
        num,
        "01" | "02"
            | "03"
            | "04"
            | "05"
            | "06"
            | "07"
            | "08"
            | "09"
            | "10"
            | "11"
            | "12"
            | "13"
            | "14"
            | "15"
            | "16"
    )
}

fn is_iot_case_id(s: &str) -> bool {
    matches!(
        s,
        "IOT-TEL-001" | "IOT-TEL-002" | "IOT-TEL-003" | "IOT-TEL-004" | "IOT-TEL-005"
    )
}

fn is_evidence_id(s: &str) -> bool {
    let Some(num) = s.strip_prefix("EV-H-") else {
        return false;
    };
    matches!(
        num,
        "01" | "02" | "03" | "04" | "05" | "06" | "07" | "08" | "09" | "10" | "11" | "12" | "13"
    )
}

fn matches_supported_pattern(pattern: &str, value: &str) -> Result<bool, String> {
    match pattern {
        r".*\S.*" => Ok(value.chars().any(|c| !c.is_whitespace())),
        r"^UCF-(NET|API|MSG|P2P|ID|STO|OT|HPC|OBS|FIN|TEL)-[0-9]{3}$" => Ok(is_protocol_id(value)),
        r"^TAX-CORR-(0[1-9]|1[0-6])$" => Ok(is_tax_corr_id(value)),
        r"^IOT-TEL-00[1-5]$" => Ok(is_iot_case_id(value)),
        r"^EV-H-(0[1-9]|1[0-3])$" => Ok(is_evidence_id(value)),
        other => Err(format!(
            "padrão regex não suportado pelo validador fail-closed: '{other}'"
        )),
    }
}

fn resolve_local_ref<'a>(root_schema: &'a Value, ref_str: &str) -> Result<&'a Value, String> {
    let pointer = ref_str.strip_prefix('#').ok_or_else(|| {
        format!("referência $ref externa não permitida em validação local: '{ref_str}'")
    })?;
    root_schema
        .pointer(pointer)
        .ok_or_else(|| format!("referência local $ref não encontrada: '{ref_str}'"))
}

fn validate_against_schema(
    root_schema: &Value,
    schema: &Value,
    instance: &Value,
    path: &str,
) -> Result<(), String> {
    let schema_obj = schema
        .as_object()
        .ok_or_else(|| format!("{path}: nó de schema deve ser um objeto JSON"))?;

    if let Some(ref_str) = schema_obj.get("$ref").and_then(Value::as_str) {
        let target = resolve_local_ref(root_schema, ref_str)?;
        validate_against_schema(root_schema, target, instance, path)?;
    }

    if let Some(one_of) = schema_obj.get("oneOf").and_then(Value::as_array) {
        let mut matches = 0usize;
        for candidate in one_of {
            if validate_against_schema(root_schema, candidate, instance, path).is_ok() {
                matches += 1;
            }
        }
        if matches != 1 {
            return Err(format!(
                "{path}: valor deve casar exatamente 1 ramo de oneOf (casou {matches})"
            ));
        }
    }

    if let Some(expected_const) = schema_obj.get("const") {
        if instance != expected_const {
            return Err(format!(
                "{path}: esperado const {expected_const}, obtido {instance}"
            ));
        }
    }

    if let Some(enum_vals) = schema_obj.get("enum").and_then(Value::as_array) {
        if !enum_vals.iter().any(|candidate| candidate == instance) {
            return Err(format!("{path}: valor {instance} fora do enum permitido"));
        }
    }

    if let Some(expected_type) = schema_obj.get("type").and_then(Value::as_str) {
        let ok = match expected_type {
            "object" => instance.is_object(),
            "array" => instance.is_array(),
            "string" => instance.is_string(),
            "boolean" => instance.is_boolean(),
            "integer" => instance.as_i64().is_some() || instance.as_u64().is_some(),
            "null" => instance.is_null(),
            other => {
                return Err(format!(
                    "{path}: tipo de schema não suportado em validação fail-closed: '{other}'"
                ))
            }
        };
        if !ok {
            return Err(format!(
                "{path}: tipo esperado '{expected_type}', obtido {instance}"
            ));
        }
    }

    if let Some(s) = instance.as_str() {
        if let Some(min_len) = schema_obj.get("minLength").and_then(Value::as_u64) {
            if (s.chars().count() as u64) < min_len {
                return Err(format!("{path}: string menor que minLength={min_len}"));
            }
        }
        if let Some(pattern) = schema_obj.get("pattern").and_then(Value::as_str) {
            if !matches_supported_pattern(pattern, s)? {
                return Err(format!("{path}: string '{s}' não casa padrão '{pattern}'"));
            }
        }
    }

    if let Some(arr) = instance.as_array() {
        if let Some(min_items) = schema_obj.get("minItems").and_then(Value::as_u64) {
            if (arr.len() as u64) < min_items {
                return Err(format!(
                    "{path}: array com {} itens (< minItems={min_items})",
                    arr.len()
                ));
            }
        }
        if let Some(max_items) = schema_obj.get("maxItems").and_then(Value::as_u64) {
            if (arr.len() as u64) > max_items {
                return Err(format!(
                    "{path}: array com {} itens (> maxItems={max_items})",
                    arr.len()
                ));
            }
        }
        if schema_obj
            .get("uniqueItems")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            let mut seen = BTreeSet::new();
            for item in arr {
                let encoded = serde_json::to_string(item).unwrap();
                if !seen.insert(encoded) {
                    return Err(format!("{path}: item duplicado viola uniqueItems=true"));
                }
            }
        }
        if let Some(item_schema) = schema_obj.get("items") {
            for (idx, item) in arr.iter().enumerate() {
                validate_against_schema(root_schema, item_schema, item, &format!("{path}[{idx}]"))?;
            }
        }
    }

    if let Some(obj) = instance.as_object() {
        if let Some(required) = schema_obj.get("required").and_then(Value::as_array) {
            for req in required {
                let key = req
                    .as_str()
                    .ok_or_else(|| format!("{path}: required contém chave não string"))?;
                if !obj.contains_key(key) {
                    return Err(format!("{path}: campo obrigatório ausente '{key}'"));
                }
            }
        }
        let props = schema_obj.get("properties").and_then(Value::as_object);
        let disallow_extra = schema_obj
            .get("additionalProperties")
            .and_then(Value::as_bool)
            == Some(false);
        for (k, v) in obj {
            if let Some(prop_schema) = props.and_then(|p| p.get(k)) {
                validate_against_schema(root_schema, prop_schema, v, &format!("{path}.{k}"))?;
            } else if disallow_extra {
                return Err(format!(
                    "{path}: campo desconhecido '{k}' rejeitado por additionalProperties=false"
                ));
            }
        }
    }

    Ok(())
}

fn validate_catalog_semantics(schema: &Value, catalog: &Value) -> Result<(), String> {
    validate_against_schema(schema, schema, catalog, "$")?;

    // 1. Cabeçalho epistêmico e travas obrigatórias
    let header = &catalog["epistemic_header"];
    if header["implementation_lock"] != "IMPLEMENTATION_NOT_AUTHORIZED" {
        return Err("trava IMPLEMENTATION_NOT_AUTHORIZED ausente ou violada".to_string());
    }
    if header["freeze_lock"] != "FREEZE_NOT_AUTHORIZED" {
        return Err("trava FREEZE_NOT_AUTHORIZED ausente ou violada".to_string());
    }
    if header["universal_connectivity_implies_authority"] != Value::Bool(false)
        || header["protocol_identity_implies_arkhe_authority"] != Value::Bool(false)
    {
        return Err(
            "cabeçalho epistêmico viola separação ProtocolIdentity != ArkheAuthority".to_string(),
        );
    }

    // 2. Exatamente 138 IDs únicos com contagem exata por família e 16 campos obrigatórios
    let protocols = catalog["protocols"]
        .as_array()
        .ok_or_else(|| "protocols deve ser um array".to_string())?;
    if protocols.len() != 138 {
        return Err(format!(
            "catálogo deve conter exatamente 138 registros, obtido {}",
            protocols.len()
        ));
    }

    let mut seen_ids = BTreeSet::new();
    let mut family_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut id_to_record: BTreeMap<String, &Value> = BTreeMap::new();

    for (idx, rec) in protocols.iter().enumerate() {
        let obj = rec
            .as_object()
            .ok_or_else(|| format!("protocols[{idx}] deve ser objeto"))?;
        if obj.len() != REQUIRED_PROTOCOL_FIELDS.len() {
            return Err(format!(
                "protocols[{idx}] deve possuir exatamente 16 campos obrigatórios, obtido {}",
                obj.len()
            ));
        }
        for field in REQUIRED_PROTOCOL_FIELDS {
            if !obj.contains_key(field) {
                return Err(format!("protocols[{idx}] sem campo obrigatório '{field}'"));
            }
        }

        let pid = rec["protocol_id"]
            .as_str()
            .ok_or_else(|| format!("protocols[{idx}].protocol_id ausente"))?;
        if !seen_ids.insert(pid.to_string()) {
            return Err(format!("protocol_id duplicado no catálogo: '{pid}'"));
        }

        let domain = rec["domain"]
            .as_str()
            .ok_or_else(|| format!("protocols[{idx}].domain ausente"))?;
        let prefix = pid
            .rsplit_once('-')
            .map(|(p, _)| p)
            .ok_or_else(|| format!("protocol_id malformado: '{pid}'"))?;
        if prefix != domain {
            return Err(format!(
                "prefixo '{prefix}' de '{pid}' diverge de domain '{domain}'"
            ));
        }
        *family_counts.entry(domain.to_string()).or_insert(0) += 1;
        id_to_record.insert(pid.to_string(), rec);

        // Nenhum registro concede autoridade implícita ou promove ACK para VERIFIED
        if rec["authority_binding"]["grants_arkhe_authority"] != Value::Bool(false)
            || rec["authority_binding"]["promotes_protocol_identity_to_arkhe_authority"]
                != Value::Bool(false)
        {
            return Err(format!(
                "registro '{pid}' viola separação ProtocolIdentity != ArkheAuthority"
            ));
        }
        if rec["finality_model"]["ack_is_verified"] != Value::Bool(false)
            || rec["finality_model"]["timeout_state"] != "UNCONFIRMED"
        {
            return Err(format!(
                "registro '{pid}' viola ACKNOWLEDGED != VERIFIED ou estado UNCONFIRMED"
            ));
        }
    }

    for (family, expected_count) in EXPECTED_FAMILY_COUNTS {
        let actual = family_counts.get(family).copied().unwrap_or(0);
        if actual != expected_count {
            return Err(format!(
                "contagem da família '{family}' divergente: esperado {expected_count}, obtido {actual}"
            ));
        }
        // Verifica numeração sequencial contígua 001..=N
        for n in 1..=expected_count {
            let expected_id = format!("{family}-{n:03}");
            if !seen_ids.contains(&expected_id) {
                return Err(format!(
                    "ID canônico obrigatório ausente na sequência: '{expected_id}'"
                ));
            }
        }
    }

    // 3. 16 regras de não-colapso taxonômico (Seção 6)
    let corrections = catalog["taxonomic_corrections"]
        .as_array()
        .ok_or_else(|| "taxonomic_corrections deve ser array".to_string())?;
    if corrections.len() != 16 {
        return Err(format!(
            "esperadas 16 correções taxonômicas, obtidas {}",
            corrections.len()
        ));
    }
    let mut seen_techs = BTreeSet::new();
    let mut seen_corr_ids = BTreeSet::new();
    for corr in corrections {
        let cid = corr["correction_id"].as_str().unwrap_or("");
        if !seen_corr_ids.insert(cid.to_string()) {
            return Err(format!("correction_id duplicado: '{cid}'"));
        }
        let tech = corr["technology"].as_str().unwrap_or("");
        if !seen_techs.insert(tech.to_string()) {
            return Err(format!(
                "tecnologia duplicada em taxonomic_corrections: '{tech}'"
            ));
        }
        if tech == "C2PA" {
            if !corr["catalog_protocol_id"].is_null() {
                return Err("C2PA não deve colapsar com um protocol_id de transporte".to_string());
            }
            if corr["external_contract_ref"].as_str() != Some("AOS-PROVENANCE-001") {
                return Err("C2PA deve referenciar AOS-PROVENANCE-001".to_string());
            }
        } else {
            let ref_pid = corr["catalog_protocol_id"].as_str().ok_or_else(|| {
                format!("correção taxonômica para '{tech}' deve apontar para catalog_protocol_id válido")
            })?;
            let rec = id_to_record.get(ref_pid).ok_or_else(|| {
                format!(
                    "correção taxonômica '{tech}' referencia protocol_id inexistente '{ref_pid}'"
                )
            })?;
            if rec["name"].as_str() != Some(tech) {
                return Err(format!(
                    "correção taxonômica '{tech}' aponta para '{ref_pid}' cujo name é '{}'",
                    rec["name"]
                ));
            }
        }
    }
    for req_tech in REQUIRED_TAXONOMIC_TECHS {
        if !seen_techs.contains(req_tech) {
            return Err(format!(
                "regra de não-colapso taxonômico ausente para '{req_tech}'"
            ));
        }
    }
    // Verifica não-colapso direto entre pares críticos nos registros
    let non_collapse_pairs = [
        ("UCF-HPC-002", "UCF-HPC-003"), // RDMA != RoCEv2
        ("UCF-HPC-003", "UCF-HPC-004"), // RoCEv2 != iWARP
        ("UCF-HPC-006", "UCF-HPC-007"), // NVLink != CXL
        ("UCF-FIN-002", "UCF-FIN-003"), // ISO 20022 != SWIFT
        ("UCF-OT-006", "UCF-OT-007"),   // Matter != Thread
        ("UCF-OT-004", "UCF-OT-005"),   // CAN != J1939
        ("UCF-ID-003", "UCF-ID-004"),   // SPIFFE != SPIRE
        ("UCF-ID-003", "UCF-ID-005"),   // SPIFFE != UCAN
    ];
    for (a, b) in non_collapse_pairs {
        let ra = id_to_record
            .get(a)
            .ok_or_else(|| format!("ausente '{a}'"))?;
        let rb = id_to_record
            .get(b)
            .ok_or_else(|| format!("ausente '{b}'"))?;
        if ra["technical_role"] == rb["technical_role"] && ra["layer"] == rb["layer"] {
            return Err(format!(
                "colapso taxonômico detectado entre '{a}' ({}) e '{b}' ({})",
                ra["name"], rb["name"]
            ));
        }
    }

    // 4. 5 casos IoT/Telemetria sem colapso de IDENTITY_BINDING_RECORD / AOS-CAUSALITY-001
    let iot_cases = catalog["iot_telemetry_cases"]
        .as_array()
        .ok_or_else(|| "iot_telemetry_cases deve ser array".to_string())?;
    if iot_cases.len() != 5 {
        return Err(format!(
            "esperados 5 casos IoT/Telemetria, obtidos {}",
            iot_cases.len()
        ));
    }
    let mut seen_iot_ids = BTreeSet::new();
    for case in iot_cases {
        let cid = case["case_id"].as_str().unwrap_or("");
        if !seen_iot_ids.insert(cid.to_string()) {
            return Err(format!("case_id IoT duplicado: '{cid}'"));
        }
        for pid_val in case["protocol_ids"].as_array().unwrap() {
            let pid = pid_val.as_str().unwrap_or("");
            if !id_to_record.contains_key(pid) {
                return Err(format!(
                    "caso IoT '{cid}' referencia protocol_id inexistente '{pid}'"
                ));
            }
        }
        if case["identity_binding_contract"] != "AOS-IDENTITY-BINDING-001"
            || case["identity_binding_record_type"] != "IDENTITY_BINDING_RECORD"
            || case["collapses_identity_binding"] != Value::Bool(false)
            || case["causality_contract"] != "AOS-CAUSALITY-001"
            || case["collapses_causality"] != Value::Bool(false)
            || case["telemetry_is_auxiliary_only"] != Value::Bool(true)
            || case["ack_implies_verified"] != Value::Bool(false)
            || case["grants_arkhe_authority"] != Value::Bool(false)
        {
            return Err(format!(
                "caso IoT '{cid}' colapsa IDENTITY_BINDING_RECORD, AOS-CAUSALITY-001 ou autoridade"
            ));
        }
    }

    // 5. Modelo H0–H5, matriz de 13 evidências e cadeia de confirmação
    let hom = &catalog["homologation_model"];
    let stages: Vec<&str> = hom["stages"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["stage"].as_str())
        .collect();
    if stages.as_slice() != REQUIRED_HOMOLOGATION_STAGES {
        return Err(format!("etapas H0–H5 inválidas: {stages:?}"));
    }

    let matrix = hom["evidence_matrix"].as_array().unwrap();
    if matrix.len() != REQUIRED_EVIDENCE_MATRIX.len() {
        return Err(format!(
            "matriz H0–H5 deve ter 13 evidências, obtidas {}",
            matrix.len()
        ));
    }
    for (idx, (exp_id, exp_name, exp_flags)) in REQUIRED_EVIDENCE_MATRIX.iter().enumerate() {
        let row = &matrix[idx];
        if row["evidence_id"].as_str() != Some(*exp_id)
            || row["evidence_name"].as_str() != Some(*exp_name)
        {
            return Err(format!(
                "linha {idx} da matriz H0–H5 divergente: esperado ({exp_id}, {exp_name}), obtido ({}, {})",
                row["evidence_id"], row["evidence_name"]
            ));
        }
        let actual_flags = [
            row["H0"].as_bool().unwrap_or(false),
            row["H1"].as_bool().unwrap_or(false),
            row["H2"].as_bool().unwrap_or(false),
            row["H3"].as_bool().unwrap_or(false),
            row["H4"].as_bool().unwrap_or(false),
            row["H5"].as_bool().unwrap_or(false),
        ];
        if actual_flags != *exp_flags {
            return Err(format!(
                "flags H0–H5 de '{exp_id}' divergentes: esperado {exp_flags:?}, obtido {actual_flags:?}"
            ));
        }
    }

    let chain = &hom["confirmation_chain"];
    let ordered: Vec<&str> = chain["ordered_states"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    if ordered.as_slice() != REQUIRED_CONFIRMATION_CHAIN {
        return Err(format!("cadeia de confirmação inválida: {ordered:?}"));
    }
    if chain["ack_auto_promotes_to_verified"] != Value::Bool(false)
        || chain["timeout_after_dispatch_state"] != "UNCONFIRMED"
        || chain["reconnect_or_retry_proves_failure"] != Value::Bool(false)
    {
        return Err(
            "cadeia de confirmação viola ACKNOWLEDGED != VERIFIED ou UNCONFIRMED".to_string(),
        );
    }

    // 6. Todos os 15 requisitos UCF-REQ-001..015
    let reqs = catalog["universal_adapter_requirements"]
        .as_array()
        .unwrap();
    let req_ids: Vec<&str> = reqs
        .iter()
        .filter_map(|r| r["requirement_id"].as_str())
        .collect();
    if req_ids.as_slice() != REQUIRED_UCF_REQS {
        return Err(format!(
            "requisitos UCF-REQ-001..015 inválidos: {req_ids:?}"
        ));
    }

    Ok(())
}

#[test]
fn validates_canonical_ucf_protocol_catalog_and_core_contract_refs() {
    let schema = load_json(SCHEMA_REL_PATH);
    let catalog = load_json(CATALOG_REL_PATH);

    // Verifica metadados Draft 2020-12 do schema
    assert_eq!(
        schema["$schema"].as_str(),
        Some(JSON_SCHEMA_DRAFT_2020_12),
        "schema deve declarar JSON Schema Draft 2020-12"
    );
    assert_eq!(
        schema["additionalProperties"].as_bool(),
        Some(false),
        "schema raiz deve operar em modo fechado (additionalProperties: false)"
    );

    // Verifica paridade exata de $id com os contratos centrais sem redefini-los
    let auth_schema = load_json(CORE_AUTH_SCHEMA_REL_PATH);
    let effect_schema = load_json(CORE_EFFECT_SCHEMA_REL_PATH);
    let recovery_schema = load_json(CORE_RECOVERY_SCHEMA_REL_PATH);
    let id_binding_schema = load_json(IDENTITY_BINDING_SCHEMA_REL_PATH);
    let causality_schema = load_json(CAUSALITY_SCHEMA_REL_PATH);
    let provenance_schema = load_json(PROVENANCE_SCHEMA_REL_PATH);
    let risk_schema = load_json(RISK_SCHEMA_REL_PATH);

    let refs = &catalog["immutable_contract_refs"];
    assert_eq!(refs["AOS-AUTH-001"], auth_schema["$id"]);
    assert_eq!(refs["AOS-EFFECT-001"], effect_schema["$id"]);
    assert_eq!(refs["AOS-RECOVERY-001"], recovery_schema["$id"]);
    assert_eq!(refs["AOS-IDENTITY-BINDING-001"], id_binding_schema["$id"]);
    assert_eq!(refs["AOS-CAUSALITY-001"], causality_schema["$id"]);
    assert_eq!(refs["AOS-PROVENANCE-001"], provenance_schema["$id"]);
    assert_eq!(refs["AOS-UCF-RISK-CLASSIFICATION-v0.1"], risk_schema["$id"]);

    validate_catalog_semantics(&schema, &catalog)
        .unwrap_or_else(|err| panic!("catálogo canônico UCF falhou validação fail-closed: {err}"));
}

#[test]
fn rejects_adversarial_mutations_fail_closed() {
    let schema = load_json(SCHEMA_REL_PATH);
    let catalog = load_json(CATALOG_REL_PATH);

    // 1. Campo desconhecido na raiz
    let mut extra_root = catalog.clone();
    extra_root["campo_extra_proibido"] = json!(true);
    assert!(
        validate_catalog_semantics(&schema, &extra_root).is_err(),
        "campo desconhecido na raiz deve falhar fechado"
    );

    // 2. ID duplicado mantendo 138 entradas
    let mut dup_id = catalog.clone();
    dup_id["protocols"][1]["protocol_id"] = json!("UCF-NET-001");
    assert!(
        validate_catalog_semantics(&schema, &dup_id).is_err(),
        "protocol_id duplicado deve falhar fechado"
    );

    // 3. Omissão de um dos 16 campos obrigatórios
    let mut missing_field = catalog.clone();
    missing_field["protocols"][0]
        .as_object_mut()
        .unwrap()
        .remove("known_limitations");
    assert!(
        validate_catalog_semantics(&schema, &missing_field).is_err(),
        "omissão de campo obrigatório no registro deve falhar fechado"
    );

    // 4. Promoção indevida de ProtocolIdentity para ArkheAuthority
    let mut forged_auth = catalog.clone();
    forged_auth["protocols"][0]["authority_binding"]["grants_arkhe_authority"] = json!(true);
    assert!(
        validate_catalog_semantics(&schema, &forged_auth).is_err(),
        "concessão implícita de ArkheAuthority deve falhar fechado"
    );

    // 5. Promoção indevida de ACKNOWLEDGED para VERIFIED
    let mut forged_ack = catalog.clone();
    forged_ack["homologation_model"]["confirmation_chain"]["ack_auto_promotes_to_verified"] =
        json!(true);
    assert!(
        validate_catalog_semantics(&schema, &forged_ack).is_err(),
        "ACKNOWLEDGED -> VERIFIED automático deve falhar fechado"
    );

    // 6. Remoção de trava IMPLEMENTATION_NOT_AUTHORIZED / FREEZE_NOT_AUTHORIZED
    let mut forged_lock = catalog.clone();
    forged_lock["epistemic_header"]["implementation_lock"] = json!("IMPLEMENTATION_AUTHORIZED");
    assert!(
        validate_catalog_semantics(&schema, &forged_lock).is_err(),
        "remoção de IMPLEMENTATION_NOT_AUTHORIZED deve falhar fechado"
    );

    // 7. Colapso de IDENTITY_BINDING_RECORD em caso IoT
    let mut forged_iot = catalog.clone();
    forged_iot["iot_telemetry_cases"][0]["collapses_identity_binding"] = json!(true);
    assert!(
        validate_catalog_semantics(&schema, &forged_iot).is_err(),
        "colapso de IDENTITY_BINDING_RECORD em caso IoT deve falhar fechado"
    );

    // 8. Colapso de AOS-CAUSALITY-001 em caso IoT
    let mut forged_causality = catalog.clone();
    forged_causality["iot_telemetry_cases"][2]["collapses_causality"] = json!(true);
    assert!(
        validate_catalog_semantics(&schema, &forged_causality).is_err(),
        "colapso de AOS-CAUSALITY-001 em caso IoT deve falhar fechado"
    );

    // 9. Remoção de requisito UCF-REQ-015
    let mut missing_req = catalog.clone();
    missing_req["universal_adapter_requirements"]
        .as_array_mut()
        .unwrap()
        .pop();
    assert!(
        validate_catalog_semantics(&schema, &missing_req).is_err(),
        "omissão de UCF-REQ-015 deve falhar fechado"
    );

    // 10. Adulteração da matriz H0–H5 (remover H5 de EV-H-13)
    let mut forged_h5 = catalog.clone();
    forged_h5["homologation_model"]["evidence_matrix"][12]["H5"] = json!(false);
    assert!(
        validate_catalog_semantics(&schema, &forged_h5).is_err(),
        "adulteração da matriz de 13 evidências H0–H5 deve falhar fechado"
    );
}
