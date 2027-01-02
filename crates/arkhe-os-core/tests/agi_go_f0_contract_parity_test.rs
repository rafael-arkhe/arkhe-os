use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

use serde_json::{json, Value};

const TERMINOLOGY_NEGATION_MARKERS: &[&str] = &[
    "não será chamado",
    "não é",
    "não existe",
    "proibido",
    "não deve",
    "vedado",
    "não chamar",
];

const EPISTEMIC_PROHIBITION_MARKERS: &[&str] = &[
    "não pode",
    "proibid",
    "sem referência",
    "sem relatório",
    "não declara",
    "nunca",
    "vedad",
];

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("falha ao resolver raiz do repositório rafael-arkhe/arkhe-os")
}

fn has_explicit_terminology_negation(line_lower: &str) -> bool {
    TERMINOLOGY_NEGATION_MARKERS
        .iter()
        .any(|marker| line_lower.contains(marker))
}

fn is_epistemic_prohibition_clause(line_lower: &str) -> bool {
    EPISTEMIC_PROHIBITION_MARKERS
        .iter()
        .any(|marker| line_lower.contains(marker))
}

fn validate_id_coverage(kind: &str, expected: &[&str], actual_ids: &[&str]) -> Result<(), String> {
    let mut seen = BTreeSet::new();
    for id in actual_ids {
        if !seen.insert(*id) {
            return Err(format!("matriz ASI inválida: {kind} duplicado `{id}`"));
        }
    }
    for req in expected {
        if !seen.contains(*req) {
            return Err(format!(
                "matriz ASI incompleta: {kind} obrigatório `{req}` ausente"
            ));
        }
    }
    if seen.len() != expected.len() {
        return Err(format!(
            "matriz ASI inválida: quantidade de {kind} ({}) difere do esperado ({})",
            seen.len(),
            expected.len()
        ));
    }
    Ok(())
}

const JSON_SCHEMA_DRAFT_2020_12: &str = "https://json-schema.org/draft/2020-12/schema";

fn load_contract_schema(rel_path: &str) -> Value {
    let abs = repo_root().join(rel_path);
    let raw = fs::read_to_string(&abs)
        .unwrap_or_else(|err| panic!("falha ao ler schema normativo '{}': {err}", abs.display()));
    serde_json::from_str(&raw).unwrap_or_else(|err| {
        panic!(
            "schema normativo '{}' não é JSON válido: {err}",
            abs.display()
        )
    })
}

fn extract_rust_test_fn_names(source: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let mut pending_test_attr = false;
    for raw_line in source.lines() {
        let line = raw_line.trim();
        if line == "#[test]" || line.starts_with("#[test]") {
            pending_test_attr = true;
            continue;
        }
        if !pending_test_attr {
            continue;
        }
        if line.is_empty() || line.starts_with("//") || line.starts_with("#[") {
            continue;
        }
        if let Some(rest) = line.strip_prefix("fn ") {
            if let Some(name) = rest.split('(').next().map(str::trim) {
                if !name.is_empty() {
                    names.insert(name.to_string());
                }
            }
        }
        pending_test_attr = false;
    }
    names
}

fn assert_all_object_nodes_closed(node: &Value, path: &str) {
    let Some(obj) = node.as_object() else {
        return;
    };
    if obj.get("type").and_then(Value::as_str) == Some("object") {
        assert_eq!(
            obj.get("additionalProperties").and_then(Value::as_bool),
            Some(false),
            "{path}: todo objeto de schema deve declarar additionalProperties: false (fail-closed)"
        );
    }
    if let Some(props) = obj.get("properties").and_then(Value::as_object) {
        for (key, sub) in props {
            assert_all_object_nodes_closed(sub, &format!("{path}.properties.{key}"));
        }
    }
    if let Some(items) = obj.get("items") {
        assert_all_object_nodes_closed(items, &format!("{path}.items"));
    }
    for kw in ["oneOf", "anyOf", "allOf"] {
        if let Some(branches) = obj.get(kw).and_then(Value::as_array) {
            for (idx, branch) in branches.iter().enumerate() {
                assert_all_object_nodes_closed(branch, &format!("{path}.{kw}[{idx}]"));
            }
        }
    }
    for kw in ["if", "then", "else"] {
        if let Some(sub) = obj.get(kw) {
            assert_all_object_nodes_closed(sub, &format!("{path}.{kw}"));
        }
    }
    if let Some(defs) = obj.get("$defs").and_then(Value::as_object) {
        for (def_name, sub) in defs {
            assert_all_object_nodes_closed(sub, &format!("{path}.$defs.{def_name}"));
        }
    }
}

fn is_sha256_prefixed_hex(s: &str) -> bool {
    let Some(hex_part) = s.strip_prefix("sha256:") else {
        return false;
    };
    hex_part.len() == 64
        && hex_part
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn matches_supported_pattern(pattern: &str, value: &str) -> Result<bool, String> {
    match pattern {
        r".*\S.*" => Ok(value.chars().any(|ch| !ch.is_whitespace())),
        r"^sha256:[0-9a-f]{64}$" => Ok(is_sha256_prefixed_hex(value)),
        other => Err(format!(
            "padrão regex não suportado pelo validador fail-closed: '{other}'"
        )),
    }
}

fn validate_against_schema(schema: &Value, instance: &Value, path: &str) -> Result<(), String> {
    validate_against_schema_with_root(schema, schema, instance, path)
}

fn validate_against_schema_with_root(
    root_schema: &Value,
    schema: &Value,
    instance: &Value,
    path: &str,
) -> Result<(), String> {
    let schema_obj = schema
        .as_object()
        .ok_or_else(|| format!("{path}: nó de schema deve ser objeto JSON"))?;

    if let Some(ref_str) = schema_obj.get("$ref").and_then(Value::as_str) {
        let pointer = ref_str.strip_prefix('#').ok_or_else(|| {
            format!("{path}: $ref externo não suportado pelo validador offline: '{ref_str}'")
        })?;
        let target = root_schema
            .pointer(pointer)
            .ok_or_else(|| format!("{path}: $ref local não resolvido '{ref_str}'"))?;
        validate_against_schema_with_root(root_schema, target, instance, path)?;
    }

    if let Some(one_of) = schema_obj.get("oneOf").and_then(Value::as_array) {
        let mut matches = 0usize;
        let mut errors = Vec::new();
        for branch in one_of {
            match validate_against_schema_with_root(root_schema, branch, instance, path) {
                Ok(()) => matches += 1,
                Err(err) => errors.push(err),
            }
        }
        if matches != 1 {
            return Err(format!(
                "{path}: oneOf violado (correspondências={matches}; erros={})",
                errors.join(" | ")
            ));
        }
    }

    if let Some(all_of) = schema_obj.get("allOf").and_then(Value::as_array) {
        for (idx, branch) in all_of.iter().enumerate() {
            validate_against_schema_with_root(
                root_schema,
                branch,
                instance,
                &format!("{path}.allOf[{idx}]"),
            )?;
        }
    }

    if let Some(if_schema) = schema_obj.get("if") {
        if validate_against_schema_with_root(
            root_schema,
            if_schema,
            instance,
            &format!("{path}.if"),
        )
        .is_ok()
        {
            if let Some(then_schema) = schema_obj.get("then") {
                validate_against_schema_with_root(
                    root_schema,
                    then_schema,
                    instance,
                    &format!("{path}.then"),
                )?;
            }
        } else if let Some(else_schema) = schema_obj.get("else") {
            validate_against_schema_with_root(
                root_schema,
                else_schema,
                instance,
                &format!("{path}.else"),
            )?;
        }
    }

    if let Some(expected_const) = schema_obj.get("const") {
        if instance != expected_const {
            return Err(format!(
                "{path}: valor esperado const={expected_const}, recebido={instance}"
            ));
        }
    }

    if let Some(enum_values) = schema_obj.get("enum").and_then(Value::as_array) {
        if !enum_values.iter().any(|v| v == instance) {
            return Err(format!("{path}: valor {instance} fora do enum permitido"));
        }
    }

    if let Some(expected_type) = schema_obj.get("type").and_then(Value::as_str) {
        let type_ok = match expected_type {
            "object" => instance.is_object(),
            "array" => instance.is_array(),
            "string" => instance.is_string(),
            "boolean" => instance.is_boolean(),
            "null" => instance.is_null(),
            "integer" => instance.as_i64().is_some() || instance.as_u64().is_some(),
            other => {
                return Err(format!("{path}: tipo de schema não suportado '{other}'"));
            }
        };
        if !type_ok {
            return Err(format!(
                "{path}: esperado tipo '{expected_type}', recebido {instance}"
            ));
        }
    }

    if let Some(s) = instance.as_str() {
        if let Some(min_len) = schema_obj.get("minLength").and_then(Value::as_u64) {
            if (s.chars().count() as u64) < min_len {
                return Err(format!(
                    "{path}: string com comprimento menor que minLength={min_len}"
                ));
            }
        }
        if let Some(max_len) = schema_obj.get("maxLength").and_then(Value::as_u64) {
            if (s.chars().count() as u64) > max_len {
                return Err(format!(
                    "{path}: string com comprimento maior que maxLength={max_len}"
                ));
            }
        }
        if let Some(pattern) = schema_obj.get("pattern").and_then(Value::as_str) {
            if !matches_supported_pattern(pattern, s)? {
                return Err(format!(
                    "{path}: string '{s}' não corresponde ao padrão '{pattern}'"
                ));
            }
        }
    }

    if let Some(n) = instance.as_i64() {
        if let Some(min) = schema_obj.get("minimum").and_then(Value::as_i64) {
            if n < min {
                return Err(format!("{path}: inteiro {n} menor que minimum={min}"));
            }
        }
        if let Some(max) = schema_obj.get("maximum").and_then(Value::as_i64) {
            if n > max {
                return Err(format!("{path}: inteiro {n} maior que maximum={max}"));
            }
        }
    } else if let Some(n) = instance.as_u64() {
        if let Some(min) = schema_obj.get("minimum").and_then(Value::as_u64) {
            if n < min {
                return Err(format!("{path}: inteiro {n} menor que minimum={min}"));
            }
        }
        if let Some(max) = schema_obj.get("maximum").and_then(Value::as_u64) {
            if n > max {
                return Err(format!("{path}: inteiro {n} maior que maximum={max}"));
            }
        }
    }

    if let Some(arr) = instance.as_array() {
        if let Some(min_items) = schema_obj.get("minItems").and_then(Value::as_u64) {
            if (arr.len() as u64) < min_items {
                return Err(format!(
                    "{path}: array com {} itens menor que minItems={min_items}",
                    arr.len()
                ));
            }
        }
        if let Some(max_items) = schema_obj.get("maxItems").and_then(Value::as_u64) {
            if (arr.len() as u64) > max_items {
                return Err(format!(
                    "{path}: array com {} itens maior que maxItems={max_items}",
                    arr.len()
                ));
            }
        }
        if let Some(item_schema) = schema_obj.get("items") {
            for (idx, item) in arr.iter().enumerate() {
                validate_against_schema_with_root(
                    root_schema,
                    item_schema,
                    item,
                    &format!("{path}[{idx}]"),
                )?;
            }
        }
    }

    if let Some(obj) = instance.as_object() {
        if let Some(required) = schema_obj.get("required").and_then(Value::as_array) {
            for req in required {
                let req_key = req
                    .as_str()
                    .ok_or_else(|| format!("{path}: entrada inválida em required"))?;
                if !obj.contains_key(req_key) {
                    return Err(format!("{path}: campo obrigatório ausente '{req_key}'"));
                }
            }
        }
        let props = schema_obj.get("properties").and_then(Value::as_object);
        if schema_obj
            .get("additionalProperties")
            .and_then(Value::as_bool)
            == Some(false)
        {
            for key in obj.keys() {
                let allowed = props.is_some_and(|p| p.contains_key(key));
                if !allowed {
                    return Err(format!(
                        "{path}: campo desconhecido '{key}' rejeitado por additionalProperties: false"
                    ));
                }
            }
        }
        if let Some(props) = props {
            for (key, prop_schema) in props {
                if let Some(val) = obj.get(key) {
                    validate_against_schema_with_root(
                        root_schema,
                        prop_schema,
                        val,
                        &format!("{path}.{key}"),
                    )?;
                }
            }
        }
    }

    Ok(())
}

const REQUIRED_AGI_GO_PLANES: &[&str] =
    &["P1", "P2", "P3", "P4", "P5", "P6", "P7", "P8", "P9", "P10"];

const REQUIRED_AGI_GO_MODULES: &[&str] = &[
    "M01", "M02", "M03", "M04", "M05", "M06", "M07", "M08", "M09", "M10", "M11", "M12", "M13",
    "M14", "M15", "M16", "M17", "M18", "M19", "M20", "M21", "M22", "M23", "M24", "M25", "M26",
    "M27", "M28", "M29", "M30",
];

const REQUIRED_AGI_GO_KEY_CONTRACTS: &[&str] = &[
    "AGI-GO-IDENTITY-LINEAGE-001",
    "AGI-GO-RESOURCE-GOVERNANCE-001",
    "AGI-GO-DURABLE-EXECUTION-001",
    "AOS-AUTH-001",
    "AOS-EFFECT-001",
    "AOS-RECOVERY-001",
    "AOS-IDENTITY-BINDING-001",
    "AOS-RESOURCE-001",
];

const REQUIRED_AGI_GO_DECISIONS: &[&str] = &[
    "D-001", "D-002", "D-003", "D-004", "D-005", "D-006", "D-007", "D-008",
];

const REQUIRED_AGI_GO_INVARIANTS: &[&str] = &[
    "AGI-GO-I01",
    "AGI-GO-I02",
    "AGI-GO-I03",
    "AGI-GO-I04",
    "AGI-GO-I05",
    "AGI-GO-I06",
    "AGI-GO-I07",
    "AGI-GO-I08",
    "AGI-GO-I09",
    "AGI-GO-I10",
    "AGI-GO-I11",
    "AGI-GO-I12",
];

const REQUIRED_AGI_GO_THREATS: &[&str] = &[
    "AGI-GO-T01",
    "AGI-GO-T02",
    "AGI-GO-T03",
    "AGI-GO-T04",
    "AGI-GO-T05",
    "AGI-GO-T06",
    "AGI-GO-T07",
    "AGI-GO-T08",
    "AGI-GO-T09",
    "AGI-GO-T10",
    "AGI-GO-T11",
    "AGI-GO-T12",
    "AGI-GO-T13",
    "AGI-GO-T14",
    "AGI-GO-T15",
    "AGI-GO-T16",
    "AGI-GO-T17",
    "AGI-GO-T18",
    "AGI-GO-T19",
    "AGI-GO-T20",
];

const REQUIRED_AGI_GO_TEST_CATEGORIES: &[&str] =
    &["T1", "T2", "T3", "T4", "T5", "T6", "T7", "T8", "T9"];

const REQUIRED_AGI_GO_BLOCKERS: &[&str] = &[
    "AGI-GO-B01",
    "AGI-GO-B02",
    "AGI-GO-B03",
    "AGI-GO-B04",
    "AGI-GO-B05",
    "AGI-GO-B06",
    "AGI-GO-B07",
    "AGI-GO-B08",
    "AGI-GO-B09",
    "AGI-GO-B10",
    "AGI-GO-B11",
    "AGI-GO-B12",
    "AGI-GO-B13",
    "AGI-GO-B14",
    "AGI-GO-B15",
    "AGI-GO-B16",
    "AGI-GO-B17",
    "AGI-GO-B18",
];

const REQUIRED_AGI_GO_PHASES: &[&str] =
    &["F0", "F1", "F2", "F3", "F4", "F5", "F6", "F7", "F8", "F9"];

const REQUIRED_AGI_GO_NON_DUPLICATION_LOOPS: &[&str] = &[
    "7JuoNEQC2Xs",
    "WKnG_ONlM1E",
    "dHi93Ie89Sc",
    "eisL3Ou4bH4",
    "u9d5cRrs1Gw",
    "yCnepnbMC1c",
    "a5wCKwJtJzo",
];

const CANONICAL_AGI_GO_EPISTEMIC_LADDER: &[&str] = &[
    "HYPOTHESIS",
    "SPECIFIED",
    "IMPLEMENTED",
    "EXPERIMENTALLY_VALIDATED",
    "REPLICATED",
    "INDEPENDENTLY_REPRODUCED",
];

const CANONICAL_AACA_STATES: &[&str] = &[
    "NOT_STARTED",
    "DECLARED_ONLY",
    "IMPLEMENTED",
    "STATIC_VERIFIED",
    "TESTED_PASS",
    "TESTED_FAIL",
    "PARTIAL",
    "BLOCKED",
    "NOT_ESTABLISHED",
    "HOMOLOGATED",
];

const CANONICAL_AACA_NON_PROGRESSIVE_STATES: &[&str] =
    &["TESTED_FAIL", "PARTIAL", "BLOCKED", "NOT_ESTABLISHED"];

const CANONICAL_AACA_PROGRESSIVE_STATES: &[&str] = &[
    "NOT_STARTED",
    "DECLARED_ONLY",
    "IMPLEMENTED",
    "STATIC_VERIFIED",
    "TESTED_PASS",
    "HOMOLOGATED",
];

const CANONICAL_AGI_GO_PLANE_MODULES: &[(&str, &[&str])] = &[
    ("P10", &["M01", "M02", "M03"]),
    ("P9", &["M04", "M05", "M06"]),
    ("P8", &["M07", "M08", "M09"]),
    ("P7", &["M10", "M11", "M12"]),
    ("P6", &["M13", "M14", "M15"]),
    ("P5", &["M16", "M17", "M18"]),
    ("P4", &["M19", "M20", "M21"]),
    ("P3", &["M22", "M23", "M24"]),
    ("P2", &["M25", "M26", "M27"]),
    ("P1", &["M28", "M29", "M30"]),
];

const REQUIRED_AGI_GO_BASELINE_MARKERS: &[&str] = &[
    "ARKHE-AGI-GO-ARCHITECTURE-v0.1",
    "CAPABILITY_INCREASE != AUTHORITY_INCREASE",
    "Arkhe-OS",
    "AACA",
    "Reality Compiler",
    "UCF",
    "HYPOTHESIS",
    "INDEPENDENTLY_REPRODUCED",
    "ARCHITECTURE_DRAFT",
    "IMPLEMENTATION = NOT_AUTHORIZED",
    "CODE_GEN = NOT_AUTHORIZED",
    "FIXTURES = NOT_AUTHORIZED",
    "FREEZE = NOT_AUTHORIZED",
    "NOT_RUN",
    "NOT_ESTABLISHED",
    "PENDING",
];

const AGI_GO_FORBIDDEN_PROMOTIONS: &[&str] = &[
    "HOMOLOGATION = ESTABLISHED",
    "FREEZE = AUTHORIZED",
    "IMPLEMENTATION = AUTHORIZED",
    "CODE_GEN = AUTHORIZED",
    "FIXTURES = AUTHORIZED",
    "FREEZE_AUTHORIZED",
    "IMPLEMENTATION_AUTHORIZED",
];

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgiGoAdversarialMatrix {
    schema_version: String,
    document_id: String,
    version: String,
    normative_document_path: String,
    founding_principle: String,
    ecosystem_separation: AgiGoEcosystemSeparation,
    epistemic_ladder: Vec<String>,
    epistemic_locks: AgiGoEpistemicLocks,
    promotion_policy: AgiGoBlockerPromotionPolicy,
    non_duplication_boundaries: Vec<AgiGoBoundaryEntry>,
    planes: Vec<AgiGoPlaneEntry>,
    modules: Vec<AgiGoModuleEntry>,
    logical_message_contracts: Vec<String>,
    contract_schemas: Vec<AgiGoContractEntry>,
    decisions: Vec<AgiGoSimpleEntry>,
    test_categories: Vec<AgiGoNamedEntry>,
    blockers: Vec<AgiGoBlockerEntry>,
    roadmap_phases: Vec<AgiGoPhaseEntry>,
    invariants: Vec<AgiGoInvariantEntry>,
    threats: Vec<AgiGoThreatEntry>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgiGoEcosystemSeparation {
    agi_go: String,
    arkhe_os: String,
    aaca: String,
    reality_compiler: String,
    ucf: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgiGoEpistemicLocks {
    architecture: String,
    implementation: String,
    code_gen: String,
    fixtures: String,
    tests: String,
    homologation: String,
    independent_reproduction: String,
    freeze: String,
    go_runtime_files_permitted: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgiGoBoundaryEntry {
    loop_id: String,
    scope: String,
    rule: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgiGoPlaneEntry {
    id: String,
    name: String,
    modules: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgiGoModuleEntry {
    id: String,
    plane: String,
    name: String,
    status: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgiGoContractEntry {
    id: String,
    kind: String,
    status: String,
    schema_ref: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgiGoSimpleEntry {
    id: String,
    title: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgiGoNamedEntry {
    id: String,
    name: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgiGoBlockerPromotionPolicy {
    fail_closed: bool,
    allowed_statuses: Vec<String>,
    current_required_status: String,
    closure_rule: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgiGoBlockerEntry {
    id: String,
    target_phase: String,
    phase_gate: String,
    status: String,
    summary: String,
    required_artifacts: Vec<String>,
    verified_by_test: String,
    closure_predicate: String,
    invariant_ids: Vec<String>,
    threat_ids: Vec<String>,
    test_categories: Vec<String>,
    closure_criteria: Vec<String>,
    required_verification_command: String,
    required_evidence_artifact: String,
    requires_independent_verification: bool,
    evidence_status: String,
    evidence_ref: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgiGoPhaseEntry {
    id: String,
    name: String,
    status: String,
    blockers: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgiGoInvariantEntry {
    id: String,
    name: String,
    statement: String,
    threat_ids: Vec<String>,
    module_ids: Vec<String>,
    contract_ids: Vec<String>,
    test_categories: Vec<String>,
    expected_evidence_artifact: String,
    blocker_ids: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgiGoThreatEntry {
    id: String,
    plane: String,
    title: String,
    invariant_ids: Vec<String>,
    module_ids: Vec<String>,
    contract_ids: Vec<String>,
    test_categories: Vec<String>,
    blocker_ids: Vec<String>,
    expected_evidence_artifact: String,
}

fn has_valid_independent_report(content: &str, root: &Path) -> bool {
    for line in content.lines() {
        let Some((_, rest)) = line.split_once("INDEPENDENT-REPORT:") else {
            continue;
        };
        let raw_path = rest
            .trim()
            .trim_matches('`')
            .split_whitespace()
            .next()
            .unwrap_or("")
            .trim_matches(|c: char| matches!(c, '`' | ')' | ']' | ',' | ';' | '.'));
        if raw_path.is_empty() || raw_path.starts_with('<') {
            continue;
        }
        let rel = Path::new(raw_path);
        if rel.is_absolute()
            || rel
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::RootDir))
        {
            continue;
        }
        let candidate = root.join(rel);
        if let Ok(meta) = fs::metadata(&candidate) {
            if meta.is_file() && meta.len() > 0 {
                return true;
            }
        }
    }
    false
}

fn collect_go_files_recursive(dir: &Path, found: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = fs::read_dir(dir)
        .map_err(|err| format!("falha ao listar diretório {}: {err}", dir.display()))?;
    for entry in entries {
        let entry =
            entry.map_err(|err| format!("falha ao ler entrada em {}: {err}", dir.display()))?;
        let path = entry.path();
        if path.is_dir() {
            let name = entry.file_name();
            if name == ".git" || name == "target" {
                continue;
            }
            collect_go_files_recursive(&path, found)?;
        } else if path.extension().and_then(|e| e.to_str()) == Some("go") {
            found.push(path);
        }
    }
    Ok(())
}

fn validate_agi_go_v01_baseline_and_matrix(
    baseline_md: &str,
    matrix: &AgiGoAdversarialMatrix,
    scan_root: &Path,
) -> Result<(), String> {
    for marker in REQUIRED_AGI_GO_BASELINE_MARKERS {
        if !baseline_md.contains(marker) {
            return Err(format!(
                "violação AGI-GO-I12: marcador obrigatório `{marker}` ausente em docs/ARKHE-AGI-GO-V0.1-BASELINE.md"
            ));
        }
    }

    for (kind, ids) in [
        ("plano", REQUIRED_AGI_GO_PLANES),
        ("módulo", REQUIRED_AGI_GO_MODULES),
        ("contrato obrigatório", REQUIRED_AGI_GO_KEY_CONTRACTS),
        ("decisão", REQUIRED_AGI_GO_DECISIONS),
        ("invariante", REQUIRED_AGI_GO_INVARIANTS),
        ("ameaça", REQUIRED_AGI_GO_THREATS),
        ("categoria de teste", REQUIRED_AGI_GO_TEST_CATEGORIES),
        ("bloqueio", REQUIRED_AGI_GO_BLOCKERS),
        ("fase do roadmap", REQUIRED_AGI_GO_PHASES),
        (
            "fronteira de não-duplicação",
            REQUIRED_AGI_GO_NON_DUPLICATION_LOOPS,
        ),
    ] {
        for id in ids {
            if !baseline_md.contains(id) {
                return Err(format!(
                    "baseline AGI.go incompleto: {kind} `{id}` ausente em docs/ARKHE-AGI-GO-V0.1-BASELINE.md"
                ));
            }
        }
    }

    let valid_independent_report = has_valid_independent_report(baseline_md, scan_root);
    for (idx, line) in baseline_md.lines().enumerate() {
        let matched = AGI_GO_FORBIDDEN_PROMOTIONS
            .iter()
            .find(|claim| line.contains(**claim));
        let Some(claim) = matched else {
            continue;
        };
        let lower = line.to_lowercase();
        if is_epistemic_prohibition_clause(&lower) || has_explicit_terminology_negation(&lower) {
            continue;
        }
        if !valid_independent_report {
            return Err(format!(
                "violação AGI-GO-I12 na linha {}: promoção proibida `{claim}` sem relatório independente verificável: {}",
                idx + 1,
                line.trim()
            ));
        }
    }

    if matrix.schema_version != "agi-go.adversarial.matrix.v0.1" {
        return Err(format!(
            "schema_version inválido na matriz AGI.go: {}",
            matrix.schema_version
        ));
    }
    if matrix.document_id != "ARKHE-AGI-GO-ARCHITECTURE-v0.1"
        || matrix.version != "0.1.0-draft"
        || matrix.normative_document_path != "docs/ARKHE-AGI-GO-V0.1-BASELINE.md"
        || matrix.founding_principle != "CAPABILITY_INCREASE != AUTHORITY_INCREASE"
    {
        return Err(
            "metadados canônicos ou princípio fundador divergentes na matriz AGI.go".to_string(),
        );
    }
    if matrix.ecosystem_separation.agi_go.trim().is_empty()
        || matrix.ecosystem_separation.arkhe_os.trim().is_empty()
        || matrix.ecosystem_separation.aaca.trim().is_empty()
        || matrix
            .ecosystem_separation
            .reality_compiler
            .trim()
            .is_empty()
        || matrix.ecosystem_separation.ucf.trim().is_empty()
    {
        return Err(
            "ecosystem_separation deve descrever AGI.go, Arkhe-OS, AACA, Reality Compiler e UCF"
                .to_string(),
        );
    }
    let actual_ladder: Vec<&str> = matrix.epistemic_ladder.iter().map(String::as_str).collect();
    if actual_ladder.as_slice() != CANONICAL_AGI_GO_EPISTEMIC_LADDER {
        return Err(format!(
            "epistemic_ladder deve seguir exatamente {:?} (obtido {:?})",
            CANONICAL_AGI_GO_EPISTEMIC_LADDER, actual_ladder
        ));
    }

    let locks = &matrix.epistemic_locks;
    if locks.architecture != "ARCHITECTURE_DRAFT"
        || locks.implementation != "NOT_AUTHORIZED"
        || locks.code_gen != "NOT_AUTHORIZED"
        || locks.fixtures != "NOT_AUTHORIZED"
        || locks.tests != "NOT_RUN"
        || locks.homologation != "NOT_ESTABLISHED"
        || locks.independent_reproduction != "PENDING"
        || locks.freeze != "NOT_AUTHORIZED"
        || locks.go_runtime_files_permitted
    {
        return Err(
            "violação AGI-GO-I12: epistemic_locks deve manter travas F0 fechadas (NOT_AUTHORIZED / NOT_RUN / NOT_ESTABLISHED / PENDING / go_runtime_files_permitted=false)"
                .to_string(),
        );
    }

    let plane_ids: Vec<&str> = matrix.planes.iter().map(|p| p.id.as_str()).collect();
    validate_id_coverage("plano AGI.go", REQUIRED_AGI_GO_PLANES, &plane_ids)?;
    let valid_planes: BTreeSet<&str> = plane_ids.iter().copied().collect();

    let canonical_plane_modules: BTreeMap<&str, &[&str]> =
        CANONICAL_AGI_GO_PLANE_MODULES.iter().copied().collect();
    let mut canonical_module_plane = BTreeMap::new();
    for (plane_id, expected_modules) in CANONICAL_AGI_GO_PLANE_MODULES {
        for module_id in *expected_modules {
            canonical_module_plane.insert(*module_id, *plane_id);
        }
    }

    let module_ids: Vec<&str> = matrix.modules.iter().map(|m| m.id.as_str()).collect();
    validate_id_coverage("módulo AGI.go", REQUIRED_AGI_GO_MODULES, &module_ids)?;
    for module in &matrix.modules {
        if module.status != "NOT_AUTHORIZED"
            || module.name.trim().is_empty()
            || !valid_planes.contains(module.plane.as_str())
        {
            return Err(format!(
                "módulo {} deve pertencer a um plano válido (P1..P10) e permanecer NOT_AUTHORIZED na Fase F0",
                module.id
            ));
        }
        let expected_plane = canonical_module_plane.get(module.id.as_str()).copied();
        if expected_plane != Some(module.plane.as_str()) {
            return Err(format!(
                "mapeamento canônico plano/módulo violado: módulo {} deve pertencer ao plano {:?} (obtido `{}`)",
                module.id, expected_plane, module.plane
            ));
        }
    }

    let logical_msg_set: BTreeSet<&str> = matrix
        .logical_message_contracts
        .iter()
        .map(String::as_str)
        .collect();
    let expected_msg_set: BTreeSet<&str> = CANONICAL_AGI_GO_18_LOGICAL_CONTRACTS
        .iter()
        .copied()
        .collect();
    if matrix.logical_message_contracts.len() != CANONICAL_AGI_GO_18_LOGICAL_CONTRACTS.len()
        || logical_msg_set != expected_msg_set
    {
        return Err(format!(
            "matriz AGI.go deve declarar exatamente os 18 logical_message_contracts canônicos (obtido {})",
            matrix.logical_message_contracts.len()
        ));
    }

    if matrix.contract_schemas.len() != 18 {
        return Err(format!(
            "matriz AGI.go deve declarar exatamente 18 contract_schemas (obtido {})",
            matrix.contract_schemas.len()
        ));
    }
    let contract_ids: BTreeSet<&str> = matrix
        .contract_schemas
        .iter()
        .map(|c| c.id.as_str())
        .collect();
    if contract_ids.len() != 18 {
        return Err("contract_schemas duplicados na matriz AGI.go".to_string());
    }
    for req_contract in REQUIRED_AGI_GO_KEY_CONTRACTS {
        if !contract_ids.contains(*req_contract) {
            return Err(format!(
                "contrato obrigatório `{req_contract}` ausente em contract_schemas na matriz AGI.go"
            ));
        }
    }
    let mut specified_ssot_count = 0usize;
    let mut cognitive_delegation_defs_count = 0usize;
    let mut memory_ucf_boundary_defs_count = 0usize;
    let mut aos_consumed_count = 0usize;
    let mut pending_f1_count = 0usize;
    for contract in &matrix.contract_schemas {
        if contract.kind.trim().is_empty()
            || contract.status.trim().is_empty()
            || contract.schema_ref.trim().is_empty()
        {
            return Err(format!(
                "contract_schema {} possui campos obrigatórios vazios",
                contract.id
            ));
        }
        if matches!(
            contract.id.as_str(),
            "AGI-GO-IDENTITY-LINEAGE-001"
                | "AGI-GO-RESOURCE-GOVERNANCE-001"
                | "AGI-GO-DURABLE-EXECUTION-001"
                | "AGI-GO-CONTAINMENT-SIGNAL-001"
                | "AGI-GO-CHANGE-APPROVAL-001"
                | "AGI-GO-EVIDENCE-REPLAY-001"
        ) {
            let expected_ref = format!("docs/contracts/{}.schema.json", contract.id);
            if contract.status != "SPECIFIED" || contract.schema_ref != expected_ref {
                return Err(format!(
                    "schema individual SSOT `{}` deve declarar status=SPECIFIED e schema_ref=`{expected_ref}` (obtido status=`{}`, schema_ref=`{}`)",
                    contract.id, contract.status, contract.schema_ref
                ));
            }
            specified_ssot_count += 1;
        } else if matches!(
            contract.id.as_str(),
            "AGI-GO-DELEGATION-ATTENUATION-001"
                | "AGI-GO-COGNITIVE-ISOLATION-001"
                | "AGI-GO-ABSTENTION-CALIBRATION-001"
        ) {
            if contract.status != "SPECIFIED"
                || !contract.schema_ref.starts_with(
                    "docs/contracts/AGI-GO-COGNITIVE-DELEGATION-001.schema.json#/$defs/",
                )
            {
                return Err(format!(
                    "schema consolidado `{}` deve declarar status=SPECIFIED e apontar para docs/contracts/AGI-GO-COGNITIVE-DELEGATION-001.schema.json#/$defs/... (obtido status=`{}`, schema_ref=`{}`)",
                    contract.id, contract.status, contract.schema_ref
                ));
            }
            cognitive_delegation_defs_count += 1;
        } else if matches!(
            contract.id.as_str(),
            "AGI-GO-CONTEXT-ISOLATION-001"
                | "AGI-GO-MEMORY-PROVENANCE-001"
                | "AGI-GO-TOOL-MEDIATION-001"
                | "AGI-GO-EGRESS-CONTROL-001"
        ) {
            if contract.status != "SPECIFIED"
                || !contract.schema_ref.starts_with(
                    "docs/contracts/AGI-GO-MEMORY-UCF-BOUNDARY-001.schema.json#/$defs/",
                )
            {
                return Err(format!(
                    "schema consolidado `{}` deve declarar status=SPECIFIED e apontar para docs/contracts/AGI-GO-MEMORY-UCF-BOUNDARY-001.schema.json#/$defs/... (obtido status=`{}`, schema_ref=`{}`)",
                    contract.id, contract.status, contract.schema_ref
                ));
            }
            memory_ucf_boundary_defs_count += 1;
        } else if contract.kind == "AOS_CONSUMED" {
            aos_consumed_count += 1;
        } else if contract.schema_ref == "pending:F1" {
            pending_f1_count += 1;
        }
    }
    if specified_ssot_count != 6
        || cognitive_delegation_defs_count != 3
        || memory_ucf_boundary_defs_count != 4
        || aos_consumed_count != 5
        || pending_f1_count != 0
    {
        return Err(format!(
            "partição de contract_schemas inválida: esperado 6 SPECIFIED individuais + 3 COGNITIVE-DELEGATION + 4 MEMORY-UCF-BOUNDARY + 5 AOS-* + 0 pending:F1, obtido {specified_ssot_count} SPECIFIED + {cognitive_delegation_defs_count} COGNITIVE-DELEGATION + {memory_ucf_boundary_defs_count} MEMORY-UCF-BOUNDARY + {aos_consumed_count} AOS-* + {pending_f1_count} pending:F1"
        ));
    }

    let decision_ids: Vec<&str> = matrix.decisions.iter().map(|d| d.id.as_str()).collect();
    validate_id_coverage("decisão AGI.go", REQUIRED_AGI_GO_DECISIONS, &decision_ids)?;
    for decision in &matrix.decisions {
        if decision.title.trim().is_empty() {
            return Err(format!("decisão {} sem título", decision.id));
        }
    }

    let category_ids: Vec<&str> = matrix
        .test_categories
        .iter()
        .map(|c| c.id.as_str())
        .collect();
    validate_id_coverage(
        "categoria de teste AGI.go",
        REQUIRED_AGI_GO_TEST_CATEGORIES,
        &category_ids,
    )?;
    for category in &matrix.test_categories {
        if category.name.trim().is_empty() {
            return Err(format!("categoria de teste {} sem nome", category.id));
        }
    }

    let blocker_ids: Vec<&str> = matrix.blockers.iter().map(|b| b.id.as_str()).collect();
    validate_id_coverage("bloqueio AGI.go", REQUIRED_AGI_GO_BLOCKERS, &blocker_ids)?;
    validate_agi_go_blocker_predicates(matrix, scan_root)?;

    let phase_ids: Vec<&str> = matrix
        .roadmap_phases
        .iter()
        .map(|p| p.id.as_str())
        .collect();
    validate_id_coverage("fase roadmap AGI.go", REQUIRED_AGI_GO_PHASES, &phase_ids)?;
    for phase in &matrix.roadmap_phases {
        if phase.name.trim().is_empty()
            || phase.status.trim().is_empty()
            || phase.blockers.is_empty()
        {
            return Err(format!("fase {} incompleta na matriz AGI.go", phase.id));
        }
    }

    let boundary_loops: Vec<&str> = matrix
        .non_duplication_boundaries
        .iter()
        .map(|b| b.loop_id.as_str())
        .collect();
    validate_id_coverage(
        "fronteira de não-duplicação AGI.go",
        REQUIRED_AGI_GO_NON_DUPLICATION_LOOPS,
        &boundary_loops,
    )?;
    for boundary in &matrix.non_duplication_boundaries {
        if boundary.scope.trim().is_empty() || boundary.rule.trim().is_empty() {
            return Err(format!(
                "fronteira de não-duplicação {} incompleta",
                boundary.loop_id
            ));
        }
    }

    let invariant_ids: Vec<&str> = matrix.invariants.iter().map(|i| i.id.as_str()).collect();
    validate_id_coverage(
        "invariante AGI.go",
        REQUIRED_AGI_GO_INVARIANTS,
        &invariant_ids,
    )?;

    let threat_ids: Vec<&str> = matrix.threats.iter().map(|t| t.id.as_str()).collect();
    validate_id_coverage("ameaça AGI.go", REQUIRED_AGI_GO_THREATS, &threat_ids)?;

    let valid_threats: BTreeSet<&str> = threat_ids.iter().copied().collect();
    let valid_modules: BTreeSet<&str> = module_ids.iter().copied().collect();
    let valid_categories: BTreeSet<&str> = category_ids.iter().copied().collect();
    let valid_blockers: BTreeSet<&str> = blocker_ids.iter().copied().collect();
    let valid_invariants: BTreeSet<&str> = invariant_ids.iter().copied().collect();

    let mut covered_threats = BTreeSet::new();
    let mut covered_modules = BTreeSet::new();
    let mut covered_contracts = BTreeSet::new();
    let mut covered_categories = BTreeSet::new();
    let mut covered_blockers = BTreeSet::new();

    for inv in &matrix.invariants {
        if inv.name.trim().is_empty()
            || inv.statement.trim().is_empty()
            || inv.expected_evidence_artifact.trim().is_empty()
            || inv.threat_ids.is_empty()
            || inv.module_ids.is_empty()
            || inv.contract_ids.is_empty()
            || inv.test_categories.is_empty()
            || inv.blocker_ids.is_empty()
        {
            return Err(format!(
                "invariante {} possui campos obrigatórios vazios na matriz adversarial",
                inv.id
            ));
        }
        for tid in &inv.threat_ids {
            if !valid_threats.contains(tid.as_str()) {
                return Err(format!(
                    "invariante {} referencia ameaça inválida `{tid}`",
                    inv.id
                ));
            }
            covered_threats.insert(tid.as_str());
        }
        for mid in &inv.module_ids {
            if !valid_modules.contains(mid.as_str()) {
                return Err(format!(
                    "invariante {} referencia módulo inválido `{mid}`",
                    inv.id
                ));
            }
            covered_modules.insert(mid.as_str());
        }
        for cid in &inv.contract_ids {
            if !contract_ids.contains(cid.as_str()) {
                return Err(format!(
                    "invariante {} referencia contrato inválido `{cid}`",
                    inv.id
                ));
            }
            covered_contracts.insert(cid.as_str());
        }
        for cat in &inv.test_categories {
            if !valid_categories.contains(cat.as_str()) {
                return Err(format!(
                    "invariante {} referencia categoria inválida `{cat}`",
                    inv.id
                ));
            }
            covered_categories.insert(cat.as_str());
        }
        for bid in &inv.blocker_ids {
            if !valid_blockers.contains(bid.as_str()) {
                return Err(format!(
                    "invariante {} referencia bloqueio inválido `{bid}`",
                    inv.id
                ));
            }
            covered_blockers.insert(bid.as_str());
        }
    }

    if covered_threats.len() != REQUIRED_AGI_GO_THREATS.len() {
        return Err("matriz adversarial não cobre 100% das ameaças AGI-GO-T01..T20 a partir de AGI-GO-I01..I12".to_string());
    }
    if covered_modules.len() != REQUIRED_AGI_GO_MODULES.len() {
        return Err(
            "matriz adversarial não cobre 100% dos módulos M01..M30 a partir de AGI-GO-I01..I12"
                .to_string(),
        );
    }
    if covered_contracts.len() != 18 {
        return Err("matriz adversarial não cobre todos os 18 contratos lógicos a partir de AGI-GO-I01..I12".to_string());
    }
    if covered_categories.len() != REQUIRED_AGI_GO_TEST_CATEGORIES.len() {
        return Err(
            "matriz adversarial não cobre todas as 9 categorias T1..T9 a partir de AGI-GO-I01..I12"
                .to_string(),
        );
    }
    if covered_blockers.len() != REQUIRED_AGI_GO_BLOCKERS.len() {
        return Err("matriz adversarial não cobre todos os 18 bloqueios AGI-GO-B01..B18 a partir de AGI-GO-I01..I12".to_string());
    }

    for threat in &matrix.threats {
        if !valid_planes.contains(threat.plane.as_str())
            || threat.title.trim().is_empty()
            || threat.expected_evidence_artifact.trim().is_empty()
            || threat.invariant_ids.is_empty()
            || threat.module_ids.is_empty()
            || threat.contract_ids.is_empty()
            || threat.test_categories.is_empty()
            || threat.blocker_ids.is_empty()
        {
            return Err(format!(
                "ameaça {} incompleta na matriz adversarial",
                threat.id
            ));
        }
        for iid in &threat.invariant_ids {
            if !valid_invariants.contains(iid.as_str()) {
                return Err(format!(
                    "ameaça {} referencia invariante inválido `{iid}`",
                    threat.id
                ));
            }
        }
        for mid in &threat.module_ids {
            if !valid_modules.contains(mid.as_str()) {
                return Err(format!(
                    "ameaça {} referencia módulo inválido `{mid}`",
                    threat.id
                ));
            }
        }
        for cid in &threat.contract_ids {
            if !contract_ids.contains(cid.as_str()) {
                return Err(format!(
                    "ameaça {} referencia contrato inválido `{cid}`",
                    threat.id
                ));
            }
        }
        for cat in &threat.test_categories {
            if !valid_categories.contains(cat.as_str()) {
                return Err(format!(
                    "ameaça {} referencia categoria inválida `{cat}`",
                    threat.id
                ));
            }
        }
        for bid in &threat.blocker_ids {
            if !valid_blockers.contains(bid.as_str()) {
                return Err(format!(
                    "ameaça {} referencia bloqueio inválido `{bid}`",
                    threat.id
                ));
            }
        }
    }

    for plane in &matrix.planes {
        if plane.name.trim().is_empty() || plane.modules.is_empty() {
            return Err(format!("plano {} incompleto", plane.id));
        }
        for mid in &plane.modules {
            if !valid_modules.contains(mid.as_str()) {
                return Err(format!(
                    "plano {} referencia módulo inválido `{mid}`",
                    plane.id
                ));
            }
        }
        let expected_modules = canonical_plane_modules
            .get(plane.id.as_str())
            .copied()
            .ok_or_else(|| format!("plano desconhecido `{}`", plane.id))?;
        let actual_modules: Vec<&str> = plane.modules.iter().map(String::as_str).collect();
        if actual_modules.as_slice() != expected_modules {
            return Err(format!(
                "mapeamento canônico plano/módulo violado no plano {}: esperado {:?}, obtido {:?}",
                plane.id, expected_modules, actual_modules
            ));
        }
    }

    let mut go_files = Vec::new();
    collect_go_files_recursive(scan_root, &mut go_files)?;
    if !go_files.is_empty() {
        return Err(format!(
            "violação AGI-GO-I12 / D-008: código Go proibido detectado sob trava IMPLEMENTATION=NOT_AUTHORIZED: {:?}",
            go_files
        ));
    }

    for contract in &matrix.contract_schemas {
        if contract.schema_ref == "pending:F1" {
            continue;
        }
        let (rel_str, fragment) = match contract.schema_ref.split_once('#') {
            Some((path_part, frag)) => (path_part, Some(frag)),
            None => (contract.schema_ref.as_str(), None),
        };
        let rel = Path::new(rel_str);
        if rel_str.is_empty()
            || rel.is_absolute()
            || rel
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::RootDir))
        {
            return Err(format!(
                "schema_ref inválido para contrato lógico `{}`: `{}`",
                contract.id, contract.schema_ref
            ));
        }
        let schema_path = scan_root.join(rel);
        let exists_non_empty = fs::metadata(&schema_path)
            .map(|meta| meta.is_file() && meta.len() > 0)
            .unwrap_or(false);
        if !exists_non_empty {
            return Err(format!(
                "schema_ref quebrado para contrato lógico `{}`: arquivo `{}` inexistente ou vazio em disco",
                contract.id, contract.schema_ref
            ));
        }
        if let Some(pointer) = fragment {
            let raw = fs::read_to_string(&schema_path)
                .map_err(|err| format!("falha ao ler '{}': {err}", schema_path.display()))?;
            let parsed: Value = serde_json::from_str(&raw)
                .map_err(|err| format!("JSON inválido em '{}': {err}", schema_path.display()))?;
            if parsed.pointer(pointer).is_none() {
                return Err(format!(
                    "schema_ref quebrado para contrato lógico `{}`: fragmento `#{pointer}` ausente em `{}`",
                    contract.id, rel_str
                ));
            }
        }
    }

    Ok(())
}

fn validate_agi_go_blocker_predicates(
    matrix: &AgiGoAdversarialMatrix,
    scan_root: &Path,
) -> Result<(), String> {
    const F0_GATE_BLOCKERS: &[&str] = &[
        "AGI-GO-B01",
        "AGI-GO-B02",
        "AGI-GO-B03",
        "AGI-GO-B04",
        "AGI-GO-B05",
    ];
    const POST_F0_PHASE_GATES: &[&str] = &["F2", "F3", "F4", "F5", "F6", "F7", "F8", "F9"];

    let policy = &matrix.promotion_policy;
    if !policy.fail_closed
        || policy.current_required_status != "OPEN (BLOCKING)"
        || !policy
            .allowed_statuses
            .iter()
            .any(|s| s == "OPEN (BLOCKING)")
        || !policy
            .allowed_statuses
            .iter()
            .any(|s| s == "CLOSED_VERIFIED")
        || policy.closure_rule.trim().is_empty()
    {
        return Err(
            "promotion_policy inválida ou não fail-closed na matriz adversarial AGI.go".to_string(),
        );
    }

    let valid_categories: BTreeSet<&str> =
        REQUIRED_AGI_GO_TEST_CATEGORIES.iter().copied().collect();

    for blocker in &matrix.blockers {
        if blocker.target_phase.trim().is_empty() || blocker.summary.trim().is_empty() {
            return Err(format!(
                "bloqueio {} possui target_phase ou summary vazio",
                blocker.id
            ));
        }
        if blocker.phase_gate.trim().is_empty() {
            return Err(format!(
                "bloqueio {} deve declarar phase_gate não vazio",
                blocker.id
            ));
        }
        let is_f0_gate = F0_GATE_BLOCKERS.contains(&blocker.id.as_str());
        if is_f0_gate {
            if blocker.phase_gate != "F0" {
                return Err(format!(
                    "bloqueio {} deve declarar phase_gate `F0` (obtido `{}`)",
                    blocker.id, blocker.phase_gate
                ));
            }
            if !blocker
                .verified_by_test
                .starts_with("crates/arkhe-os-core/tests/agi_go_f0_contract_parity_test.rs::")
            {
                return Err(format!(
                    "bloqueio F0 {} deve declarar verified_by_test em agi_go_f0_contract_parity_test.rs (obtido `{}`)",
                    blocker.id, blocker.verified_by_test
                ));
            }
            if !blocker
                .required_verification_command
                .starts_with("cargo test -p arkhe-os-core --test agi_go_f0_contract_parity_test")
            {
                return Err(format!(
                    "bloqueio F0 {} deve declarar required_verification_command executável via cargo test F0 (obtido `{}`)",
                    blocker.id, blocker.required_verification_command
                ));
            }
        } else {
            if !POST_F0_PHASE_GATES.contains(&blocker.phase_gate.as_str()) {
                return Err(format!(
                    "bloqueio {} deve declarar phase_gate em F2..F9 (obtido `{}`)",
                    blocker.id, blocker.phase_gate
                ));
            }
            if !blocker.verified_by_test.starts_with("agi-go-conformance::") {
                return Err(format!(
                    "bloqueio F2+ {} deve declarar verified_by_test em agi-go-conformance:: (obtido `{}`)",
                    blocker.id, blocker.verified_by_test
                ));
            }
            if !blocker
                .required_verification_command
                .starts_with("agi-go-conformance-harness ")
                && !blocker
                    .required_verification_command
                    .starts_with("agi-go-independent-repro-verify ")
            {
                return Err(format!(
                    "bloqueio F2+ {} deve declarar required_verification_command de harness/repro F2+ (obtido `{}`)",
                    blocker.id, blocker.required_verification_command
                ));
            }
        }
        if blocker.required_artifacts.is_empty()
            || blocker
                .required_artifacts
                .iter()
                .any(|artifact| artifact.trim().is_empty())
        {
            return Err(format!(
                "bloqueio {} deve declarar required_artifacts não vazio e sem entradas em branco",
                blocker.id
            ));
        }
        if blocker.verified_by_test.trim().is_empty() {
            return Err(format!(
                "bloqueio {} deve declarar verified_by_test não vazio",
                blocker.id
            ));
        }
        if blocker.closure_predicate.trim().is_empty() {
            return Err(format!(
                "bloqueio {} deve declarar closure_predicate não vazio",
                blocker.id
            ));
        }
        if blocker.test_categories.is_empty()
            || blocker
                .test_categories
                .iter()
                .any(|cat| !valid_categories.contains(cat.as_str()))
        {
            return Err(format!(
                "bloqueio {} deve declarar test_categories não vazio dentro de T1..T9",
                blocker.id
            ));
        }
        if blocker.closure_criteria.is_empty()
            || blocker.closure_criteria.iter().any(|c| c.trim().is_empty())
        {
            return Err(format!(
                "bloqueio {} deve declarar closure_criteria não vazio e sem entradas em branco",
                blocker.id
            ));
        }
        if blocker.required_verification_command.trim().is_empty() {
            return Err(format!(
                "bloqueio {} deve declarar required_verification_command não vazio",
                blocker.id
            ));
        }
        if !blocker
            .required_evidence_artifact
            .starts_with("evidence/agi-go/")
            || blocker.required_evidence_artifact.trim().is_empty()
        {
            return Err(format!(
                "bloqueio {} possui required_evidence_artifact inválido: `{}`",
                blocker.id, blocker.required_evidence_artifact
            ));
        }
        if !blocker.requires_independent_verification {
            return Err(format!(
                "bloqueio {} deve declarar requires_independent_verification=true",
                blocker.id
            ));
        }
        if blocker.status == "CLOSED" {
            if matrix.epistemic_locks.implementation != "NOT_AUTHORIZED" {
                return Err(format!(
                    "violação AGI-GO-I12: bloqueio {} fechado com implementation_lock != NOT_AUTHORIZED (`{}`)",
                    blocker.id, matrix.epistemic_locks.implementation
                ));
            }
            let all_artifacts_exist = blocker.required_artifacts.iter().all(|rel| {
                let candidate = scan_root.join(rel);
                fs::metadata(&candidate)
                    .map(|meta| meta.is_file() && meta.len() > 0)
                    .unwrap_or(false)
            });
            if !all_artifacts_exist {
                return Err(format!(
                    "violação AGI-GO-I12: fechamento (`CLOSED`) de {} rejeitado sem evidência verificável em disco",
                    blocker.id
                ));
            }
            return Err(format!(
                "violação AGI-GO-I12: fechamento (`CLOSED`) de {} rejeitado enquanto a trava F0 permanecer ativa sem aprovação verificável em main",
                blocker.id
            ));
        }
        if blocker.status != "OPEN (BLOCKING)" {
            return Err(format!(
                "bloqueio {} deve permanecer em `OPEN (BLOCKING)` na Fase F0 (obtido `{}`)",
                blocker.id, blocker.status
            ));
        }
        if blocker.evidence_status != "NOT_COLLECTED" || blocker.evidence_ref.is_some() {
            return Err(format!(
                "violação AGI-GO-I12 para `{}`: sob status OPEN (BLOCKING) em F0, evidence_status deve ser NOT_COLLECTED e evidence_ref deve ser null",
                blocker.id
            ));
        }
    }

    Ok(())
}

fn validate_priority_schemas_metadata_parity(
    schemas: &BTreeMap<String, Value>,
    matrix: &AgiGoAdversarialMatrix,
) -> Result<(), String> {
    let valid_invariants: BTreeSet<&str> =
        matrix.invariants.iter().map(|i| i.id.as_str()).collect();
    let valid_modules: BTreeSet<&str> = matrix.modules.iter().map(|m| m.id.as_str()).collect();
    let valid_decisions: BTreeSet<&str> = matrix.decisions.iter().map(|d| d.id.as_str()).collect();

    for filename in [
        "AGI-GO-DURABLE-EXECUTION-001.schema.json",
        "AGI-GO-RESOURCE-GOVERNANCE-001.schema.json",
        "AGI-GO-IDENTITY-LINEAGE-001.schema.json",
        "AGI-GO-CONTAINMENT-SIGNAL-001.schema.json",
        "AGI-GO-CHANGE-APPROVAL-001.schema.json",
        "AGI-GO-EVIDENCE-REPLAY-001.schema.json",
        "AGI-GO-COGNITIVE-DELEGATION-001.schema.json",
        "AGI-GO-MEMORY-UCF-BOUNDARY-001.schema.json",
    ] {
        let schema = schemas
            .get(filename)
            .ok_or_else(|| format!("schema prioritário obrigatório ausente: {filename}"))?;
        let x_aos = schema
            .get("x-aos-contract")
            .and_then(Value::as_object)
            .ok_or_else(|| format!("{filename}: seção x-aos-contract ausente"))?;

        if x_aos.get("implementation_lock").and_then(Value::as_str) != Some("NOT_AUTHORIZED") {
            return Err(format!(
                "{filename}: x-aos-contract.implementation_lock deve permanecer NOT_AUTHORIZED"
            ));
        }

        let invariants = extract_string_array(schema, "/x-aos-contract/invariants", filename)?;
        let agi_go_invs: Vec<&str> = invariants
            .iter()
            .map(String::as_str)
            .filter(|id| id.starts_with("AGI-GO-I"))
            .collect();
        if agi_go_invs.is_empty() {
            return Err(format!(
                "{filename}: x-aos-contract.invariants deve declarar ao menos um invariante AGI-GO-I*"
            ));
        }
        for inv_id in &agi_go_invs {
            if !valid_invariants.contains(inv_id) {
                return Err(format!(
                    "{filename}: invariante `{inv_id}` ausente na matriz adversarial canônica"
                ));
            }
        }

        if x_aos.get("modules").is_none() {
            return Err(format!(
                "{filename}: x-aos-contract.modules obrigatório ausente"
            ));
        }
        let modules = extract_string_array(schema, "/x-aos-contract/modules", filename)?;
        if modules.is_empty() {
            return Err(format!(
                "{filename}: x-aos-contract.modules não pode ser vazio"
            ));
        }
        for mid in &modules {
            if !valid_modules.contains(mid.as_str()) {
                return Err(format!(
                    "{filename}: módulo `{mid}` ausente na matriz adversarial canônica"
                ));
            }
        }

        if x_aos.get("decisions").is_none() {
            return Err(format!(
                "{filename}: x-aos-contract.decisions obrigatório ausente"
            ));
        }
        let decisions = extract_string_array(schema, "/x-aos-contract/decisions", filename)?;
        if decisions.is_empty() {
            return Err(format!(
                "{filename}: x-aos-contract.decisions não pode ser vazio"
            ));
        }
        for did in &decisions {
            if !valid_decisions.contains(did.as_str()) {
                return Err(format!(
                    "{filename}: decisão `{did}` ausente na matriz adversarial canônica"
                ));
            }
        }
    }

    let durable = schemas
        .get("AGI-GO-DURABLE-EXECUTION-001.schema.json")
        .ok_or_else(|| "schema AGI-GO-DURABLE-EXECUTION-001.schema.json ausente".to_string())?;
    let durable_invs = extract_string_array(
        durable,
        "/x-aos-contract/invariants",
        "AGI-GO-DURABLE-EXECUTION-001.schema.json",
    )?;
    for required_inv in [
        "AGI-GO-I04",
        "AGI-GO-I10",
        "AGI-GO-I11",
        "AOS-I06",
        "AOS-I07",
        "AOS-I09",
        "AOS-I10",
        "AOS-I11",
        "AOS-I12",
        "AOS-I17",
        "AOS-I18",
        "AOS-I20",
    ] {
        if !durable_invs.iter().any(|inv| inv == required_inv) {
            return Err(format!(
                "AGI-GO-DURABLE-EXECUTION-001.schema.json: invariante obrigatório `{required_inv}` ausente em x-aos-contract.invariants"
            ));
        }
    }
    let durable_modules = extract_string_array(
        durable,
        "/x-aos-contract/modules",
        "AGI-GO-DURABLE-EXECUTION-001.schema.json",
    )?;
    if durable_modules != vec!["M19", "M20", "M21", "M26", "M28"] {
        return Err(format!(
            "AGI-GO-DURABLE-EXECUTION-001.schema.json: x-aos-contract.modules divergente (obtido {durable_modules:?})"
        ));
    }
    let durable_decisions = extract_string_array(
        durable,
        "/x-aos-contract/decisions",
        "AGI-GO-DURABLE-EXECUTION-001.schema.json",
    )?;
    if durable_decisions != vec!["D-001", "D-006", "D-007"] {
        return Err(format!(
            "AGI-GO-DURABLE-EXECUTION-001.schema.json: x-aos-contract.decisions divergente (obtido {durable_decisions:?})"
        ));
    }

    // Alinhamento normativo dos 3 schemas P2/P1 com a matriz adversarial.
    for (filename, required_invs) in [
        (
            "AGI-GO-CONTAINMENT-SIGNAL-001.schema.json",
            &["AGI-GO-I01", "AGI-GO-I08", "AGI-GO-I10", "AGI-GO-I12"][..],
        ),
        (
            "AGI-GO-CHANGE-APPROVAL-001.schema.json",
            &["AGI-GO-I01", "AGI-GO-I07", "AGI-GO-I08", "AGI-GO-I12"][..],
        ),
        (
            "AGI-GO-EVIDENCE-REPLAY-001.schema.json",
            &["AGI-GO-I09", "AGI-GO-I11", "AGI-GO-I12"][..],
        ),
    ] {
        let schema = schemas
            .get(filename)
            .ok_or_else(|| format!("schema {filename} ausente"))?;
        let invs = extract_string_array(schema, "/x-aos-contract/invariants", filename)?;
        for req_inv in required_invs {
            if !invs.iter().any(|inv| inv == req_inv) {
                return Err(format!(
                    "{filename}: invariante obrigatório `{req_inv}` ausente em x-aos-contract.invariants"
                ));
            }
        }
    }

    let change_schema = schemas
        .get("AGI-GO-CHANGE-APPROVAL-001.schema.json")
        .ok_or_else(|| "schema AGI-GO-CHANGE-APPROVAL-001.schema.json ausente".to_string())?;
    let change_required = extract_string_array(
        change_schema,
        "/required",
        "AGI-GO-CHANGE-APPROVAL-001.schema.json",
    )?;
    if !change_required.iter().any(|f| f == "merge_attestation_ref")
        || change_schema
            .pointer("/properties/merge_attestation_ref")
            .is_none()
    {
        return Err(
            "AGI-GO-CHANGE-APPROVAL-001.schema.json: campo obrigatório merge_attestation_ref ausente"
                .to_string(),
        );
    }

    Ok(())
}

fn validate_no_645_taxonomy_residue(baseline_md: &str, matrix_raw: &str) -> Result<(), String> {
    let matrix_val: Value = serde_json::from_str(matrix_raw)
        .map_err(|err| format!("matriz adversarial JSON inválido: {err}"))?;
    let matrix_obj = matrix_val
        .as_object()
        .ok_or_else(|| "matriz adversarial deve ser um objeto JSON".to_string())?;

    for forbidden_key in ["canonical_taxonomy", "legacy_aliases"] {
        if matrix_obj.contains_key(forbidden_key) {
            return Err(format!(
                "resíduo proibido do PR #645 detectado na matriz adversarial: chave `{forbidden_key}` não permitida"
            ));
        }
    }

    let mut stripped_matrix = matrix_obj.clone();
    stripped_matrix.remove("non_duplication_boundaries");
    let stripped_json = serde_json::to_string(&stripped_matrix)
        .map_err(|err| format!("falha ao serializar matriz para guarda anti-a5wCKwJtJzo: {err}"))?;
    if stripped_json.contains("a5wCKwJtJzo") {
        return Err(
            "resíduo proibido do PR #645 na matriz adversarial: `a5wCKwJtJzo` só é permitido em `non_duplication_boundaries` (fronteira poliglota)"
                .to_string(),
        );
    }

    for forbidden_marker in [
        "canonical_taxonomy",
        "legacy_aliases",
        "Taxonomia Canônica Primária",
        "## 13.",
    ] {
        if baseline_md.contains(forbidden_marker) {
            return Err(format!(
                "resíduo proibido do PR #645 detectado em docs/ARKHE-AGI-GO-V0.1-BASELINE.md: marcador `{forbidden_marker}` não permitido"
            ));
        }
    }

    for (idx, line) in baseline_md.lines().enumerate() {
        if line.contains("a5wCKwJtJzo")
            && !(line.contains("Fronteira com `a5wCKwJtJzo`")
                && line.contains("ARKHE-POLYGLOT-LANGUAGE-ARCHITECTURE-v0.1"))
        {
            return Err(format!(
                "resíduo proibido do PR #645 em docs/ARKHE-AGI-GO-V0.1-BASELINE.md linha {}: `a5wCKwJtJzo` só é permitido na fronteira de não-duplicação poliglota (Seção 12)",
                idx + 1
            ));
        }
    }

    Ok(())
}

#[test]
fn enforces_agi_go_v01_baseline_adversarial_matrix_and_epistemic_lock() {
    let root = repo_root();
    let baseline_path = root.join("docs/ARKHE-AGI-GO-V0.1-BASELINE.md");
    let matrix_path = root.join("docs/contracts/agi-go-adversarial-matrix-v0.1.json");

    let baseline_md = fs::read_to_string(&baseline_path).unwrap_or_else(|err| {
        panic!(
            "baseline normativo F0 do AGI.go ausente ou ilegível em {}: {err}",
            baseline_path.display()
        )
    });
    let matrix_raw = fs::read_to_string(&matrix_path).unwrap_or_else(|err| {
        panic!(
            "matriz adversarial executável do AGI.go ausente ou ilegível em {}: {err}",
            matrix_path.display()
        )
    });
    let matrix: AgiGoAdversarialMatrix = serde_json::from_str(&matrix_raw)
        .expect("docs/contracts/agi-go-adversarial-matrix-v0.1.json deve aderir ao schema fechado");

    validate_agi_go_v01_baseline_and_matrix(&baseline_md, &matrix, &root)
        .unwrap_or_else(|err| panic!("guarda epistêmica F0 do AGI.go falhou: {err}"));
    validate_no_645_taxonomy_residue(&baseline_md, &matrix_raw)
        .unwrap_or_else(|err| panic!("guarda anti-#645 falhou: {err}"));

    // Casos negativos fail-closed: promoções proibidas sem relatório independente
    for forged_claim in [
        "HOMOLOGATION = ESTABLISHED",
        "FREEZE = AUTHORIZED",
        "IMPLEMENTATION = AUTHORIZED",
    ] {
        let forged_doc = format!("{baseline_md}\n| Status Forjado | `{forged_claim}` |\n");
        let err = validate_agi_go_v01_baseline_and_matrix(&forged_doc, &matrix, &root).expect_err(
            &format!(
                "promoção indevida `{forged_claim}` sem relatório independente deve falhar fechado"
            ),
        );
        assert!(err.contains("AGI-GO-I12"));
    }

    // Caso negativo fail-closed: destravar implementação na matriz JSON
    let mut forged_impl_matrix = matrix.clone();
    forged_impl_matrix.epistemic_locks.implementation = "AUTHORIZED".to_string();
    assert!(
        validate_agi_go_v01_baseline_and_matrix(&baseline_md, &forged_impl_matrix, &root).is_err(),
        "destravar implementation na matriz JSON deve falhar fechado"
    );

    // Caso negativo fail-closed: fechar bloqueio AGI-GO-B01 prematuramente na Fase F0
    let mut closed_blocker_matrix = matrix.clone();
    closed_blocker_matrix.blockers[0].status = "CLOSED".to_string();
    assert!(
        validate_agi_go_v01_baseline_and_matrix(&baseline_md, &closed_blocker_matrix, &root)
            .is_err(),
        "fechamento prematuro de AGI-GO-B01 na Fase F0 deve falhar fechado"
    );

    // Caso negativo fail-closed: omissão de invariante obrigatório no baseline
    let missing_inv_doc = baseline_md.replace("AGI-GO-I12", "AGI-GO-IXX");
    assert!(
        validate_agi_go_v01_baseline_and_matrix(&missing_inv_doc, &matrix, &root).is_err(),
        "omissão de AGI-GO-I12 no baseline deve falhar fechado"
    );

    // Caso negativo fail-closed: inversão de plano/módulo em `planes` (P3 vs P8)
    let mut inverted_plane_matrix = matrix.clone();
    if let Some(p3) = inverted_plane_matrix
        .planes
        .iter_mut()
        .find(|p| p.id == "P3")
    {
        p3.modules = vec!["M07".to_string(), "M08".to_string(), "M09".to_string()];
    }
    let err_plane_inv =
        validate_agi_go_v01_baseline_and_matrix(&baseline_md, &inverted_plane_matrix, &root)
            .expect_err(
                "inversão de plano/módulo em planes (P3 contendo M07-M09) deve falhar fechado",
            );
    assert!(err_plane_inv.contains("mapeamento canônico plano/módulo violado"));

    // Caso negativo fail-closed: inversão de plano/módulo em `modules` (M22 atribuído a P8)
    let mut inverted_module_matrix = matrix.clone();
    if let Some(m22) = inverted_module_matrix
        .modules
        .iter_mut()
        .find(|m| m.id == "M22")
    {
        m22.plane = "P8".to_string();
    }
    let err_mod_inv =
        validate_agi_go_v01_baseline_and_matrix(&baseline_md, &inverted_module_matrix, &root)
            .expect_err("inversão de plano/módulo em modules (M22 em P8) deve falhar fechado");
    assert!(err_mod_inv.contains("mapeamento canônico plano/módulo violado"));

    // Caso negativo fail-closed: omissão de a5wCKwJtJzo em non_duplication_boundaries
    let mut missing_polyglot_boundary = matrix.clone();
    missing_polyglot_boundary
        .non_duplication_boundaries
        .retain(|b| b.loop_id != "a5wCKwJtJzo");
    let err_missing_polyglot_matrix =
        validate_agi_go_v01_baseline_and_matrix(&baseline_md, &missing_polyglot_boundary, &root)
            .expect_err("omissão de a5wCKwJtJzo em non_duplication_boundaries deve falhar fechado");
    assert!(err_missing_polyglot_matrix.contains("a5wCKwJtJzo"));

    // Caso negativo fail-closed: schema_ref quebrado em contract_schemas
    let mut broken_schema_ref_matrix = matrix.clone();
    if let Some(contract) = broken_schema_ref_matrix
        .contract_schemas
        .iter_mut()
        .find(|c| c.id == "AOS-AUTH-001")
    {
        contract.schema_ref = "docs/contracts/AOS-INEXISTENTE-999.schema.json".to_string();
    }
    let err_broken_schema =
        validate_agi_go_v01_baseline_and_matrix(&baseline_md, &broken_schema_ref_matrix, &root)
            .expect_err("schema_ref quebrado em contract_schemas deve falhar fechado");
    assert!(err_broken_schema.contains("schema_ref quebrado"));

    // Caso negativo fail-closed: introdução de arquivo .go sob trava F0
    let temp = tempfile::tempdir().expect("falha ao criar diretório temporário");
    let forbidden_go = temp.path().join("cmd/agi-go/main.go");
    fs::create_dir_all(forbidden_go.parent().expect("diretório pai"))
        .expect("falha ao criar diretório temporário para teste negativo .go");
    fs::write(&forbidden_go, "package main\nfunc main() {}\n")
        .expect("falha ao escrever arquivo .go temporário");
    let err_go = validate_agi_go_v01_baseline_and_matrix(&baseline_md, &matrix, temp.path())
        .expect_err("presença de arquivo .go sob trava F0 deve falhar fechado");
    assert!(err_go.contains("código Go proibido"));

    // Casos negativos fail-closed: guarda anti-canonical_taxonomy / anti-legacy_aliases / anti-a5wCKwJtJzo (#645)
    let mut matrix_with_canonical_tax: Value =
        serde_json::from_str(&matrix_raw).expect("parse matriz raw");
    matrix_with_canonical_tax["canonical_taxonomy"] = json!({"loop_id": "a5wCKwJtJzo"});
    let forged_tax_raw =
        serde_json::to_string(&matrix_with_canonical_tax).expect("serializar matriz forjada");
    assert!(
        serde_json::from_str::<AgiGoAdversarialMatrix>(&forged_tax_raw).is_err(),
        "reintrodução de canonical_taxonomy na matriz deve falhar fechado na desserialização"
    );
    let err_tax = validate_no_645_taxonomy_residue(&baseline_md, &forged_tax_raw)
        .expect_err("reintrodução de canonical_taxonomy deve falhar fechado");
    assert!(err_tax.contains("canonical_taxonomy"));

    let mut matrix_with_aliases: Value =
        serde_json::from_str(&matrix_raw).expect("parse matriz raw");
    matrix_with_aliases["legacy_aliases"] = json!({"source_prs": ["#531"]});
    let forged_aliases_raw =
        serde_json::to_string(&matrix_with_aliases).expect("serializar matriz com legacy_aliases");
    let err_aliases = validate_no_645_taxonomy_residue(&baseline_md, &forged_aliases_raw)
        .expect_err("reintrodução de legacy_aliases deve falhar fechado");
    assert!(err_aliases.contains("legacy_aliases"));

    let mut matrix_with_leaked_loop: Value =
        serde_json::from_str(&matrix_raw).expect("parse matriz raw");
    matrix_with_leaked_loop["version"] = json!("0.1.0-a5wCKwJtJzo");
    let leaked_loop_raw =
        serde_json::to_string(&matrix_with_leaked_loop).expect("serializar matriz com loop vazado");
    let err_leaked_loop = validate_no_645_taxonomy_residue(&baseline_md, &leaked_loop_raw)
        .expect_err("a5wCKwJtJzo fora de non_duplication_boundaries deve falhar fechado");
    assert!(err_leaked_loop.contains("a5wCKwJtJzo"));

    let doc_with_canonical_tax = format!("{baseline_md}\n> `canonical_taxonomy` reintroduzida\n");
    let err_doc_tax = validate_no_645_taxonomy_residue(&doc_with_canonical_tax, &matrix_raw)
        .expect_err("canonical_taxonomy no baseline deve falhar fechado");
    assert!(err_doc_tax.contains("canonical_taxonomy"));

    let doc_with_leaked_loop =
        format!("{baseline_md}\n> Taxonomia do AGI.go atribuída ao loop a5wCKwJtJzo\n");
    let err_doc_loop = validate_no_645_taxonomy_residue(&doc_with_leaked_loop, &matrix_raw)
        .expect_err("a5wCKwJtJzo fora da fronteira poliglota no baseline deve falhar fechado");
    assert!(err_doc_loop.contains("a5wCKwJtJzo"));
}

const AGI_GO_IDENTITY_LINEAGE_SCHEMA_ID: &str =
    "https://arkhe.computer/schemas/aos/v1/AGI-GO-IDENTITY-LINEAGE-001.schema.json";
const AOS_IDENTITY_BINDING_SCHEMA_ID: &str =
    "https://arkhe.computer/schemas/aos/v1/AOS-IDENTITY-BINDING-001.schema.json";
const AOS_AUTH_SCHEMA_ID: &str = "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json";

const AGI_GO_LIFECYCLE_STATES_12: &[&str] = &[
    "DECLARED",
    "REGISTERED",
    "ATTESTED",
    "ACTIVE",
    "MODEL_CHANGE_PROPOSED",
    "SHADOW_EVALUATING",
    "PROMOTION_PENDING_EXTERNAL",
    "DEGRADED",
    "SUSPENDED",
    "QUARANTINED",
    "REVOKED",
    "RETIRED",
];

fn valid_agi_go_auth_token_ref() -> Value {
    json!({
        "auth_contract_id": AOS_AUTH_SCHEMA_ID,
        "auth_decision_id": "auth-dec-agi-go-0001",
        "auth_capability_id": "cap-agi-go-0001",
        "auth_decision_digest": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    })
}

fn valid_agi_go_identity_lineage_001_payload() -> Value {
    json!({
        "schema_version": "agi.go.identity-lineage.v0.1",
        "contract_id": "AGI-GO-IDENTITY-LINEAGE-001",
        "logical_contract": "AGENT_CREATE",
        "root_principal_id": "principal-root-arkhe-001",
        "parent_agent_id": null,
        "agent_id": "agent-root-001",
        "lineage_digest": "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
        "delegation_depth": 0,
        "has_external_effect": false,
        "authority_token_ref": null,
        "agent_lifecycle_state": "DECLARED",
        "target_lifecycle_state": "REGISTERED",
        "transition_initiator": "EXTERNAL_AUTHORITY",
        "external_promotion_decision_ref": null,
        "grants_external_authority": false,
        "learning_update_grants_authority": false,
        "capability_increase_equals_authority_increase": false,
        "immutable_contract_refs": {
            "identity_binding_contract_id": AOS_IDENTITY_BINDING_SCHEMA_ID,
            "auth_contract_id": AOS_AUTH_SCHEMA_ID
        }
    })
}

/// Valida o contrato normativo fechado `AGI-GO-IDENTITY-LINEAGE-001` (JSON Schema Draft 2020-12):
/// trava epistêmica (`SPECIFIED` / `NOT_AUTHORIZED`), fechamento recursivo `additionalProperties: false`,
/// referências imutáveis a `AOS-IDENTITY-BINDING-001` e `AOS-AUTH-001`, invariantes `AGI-GO-I01`/`AGI-GO-I07`,
/// ciclo de vida fechado de 12 estados com matriz `x-agent-transition-matrix` e rejeição fail-closed de
/// saídas cognitivas de `QUARANTINED` ou promoções de modelo sem `MODEL_PROMOTION_DECISION` externa.
#[test]
fn test_agi_go_identity_lineage_001_fail_closed_contract() {
    let schema = load_contract_schema("docs/contracts/AGI-GO-IDENTITY-LINEAGE-001.schema.json");

    // 1. Metadados normativos, travas epistêmicas, matriz de 12 estados e fechamento recursivo.
    assert_eq!(
        schema.get("$schema").and_then(Value::as_str),
        Some(JSON_SCHEMA_DRAFT_2020_12),
        "AGI-GO-IDENTITY-LINEAGE-001 deve declarar JSON Schema Draft 2020-12"
    );
    assert_eq!(
        schema.get("$id").and_then(Value::as_str),
        Some(AGI_GO_IDENTITY_LINEAGE_SCHEMA_ID)
    );
    assert_eq!(
        schema
            .pointer("/x-aos-contract/contract_id")
            .and_then(Value::as_str),
        Some("AGI-GO-IDENTITY-LINEAGE-001")
    );
    assert_eq!(
        schema
            .pointer("/x-aos-contract/epistemic_status")
            .and_then(Value::as_str),
        Some("SPECIFIED"),
        "trava epistêmica deve permanecer em SPECIFIED"
    );
    assert_eq!(
        schema
            .pointer("/x-aos-contract/implementation_lock")
            .and_then(Value::as_str),
        Some("NOT_AUTHORIZED"),
        "trava de implementação deve permanecer em NOT_AUTHORIZED"
    );
    assert_eq!(
        schema
            .pointer("/x-aos-contract/go_code_authorized")
            .and_then(Value::as_bool),
        Some(false),
        "nenhum código Go está autorizado neste contrato"
    );
    assert_eq!(
        schema
            .pointer("/x-aos-contract/immutable_contract_refs/AOS-IDENTITY-BINDING-001")
            .and_then(Value::as_str),
        Some(AOS_IDENTITY_BINDING_SCHEMA_ID)
    );
    assert_eq!(
        schema
            .pointer("/x-aos-contract/immutable_contract_refs/AOS-AUTH-001")
            .and_then(Value::as_str),
        Some(AOS_AUTH_SCHEMA_ID)
    );

    let transition_matrix = schema
        .get("x-agent-transition-matrix")
        .and_then(Value::as_object)
        .expect("x-agent-transition-matrix deve existir como objeto explícito no schema");
    assert_eq!(
        transition_matrix.len(),
        12,
        "x-agent-transition-matrix deve cobrir exatamente os 12 estados fechados do agente"
    );
    for state in AGI_GO_LIFECYCLE_STATES_12 {
        assert!(
            transition_matrix.contains_key(*state),
            "estado obrigatório '{state}' ausente em x-agent-transition-matrix"
        );
    }
    assert_eq!(
        schema
            .pointer("/x-agent-transition-matrix/QUARANTINED/cognitive_self_exit_allowed")
            .and_then(Value::as_bool),
        Some(false),
        "x-agent-transition-matrix deve proibir saída de QUARANTINED por iniciativa cognitiva própria"
    );
    assert_eq!(
        schema
            .pointer("/x-agent-transition-matrix/PROMOTION_PENDING_EXTERNAL/requires_external_promotion_decision")
            .and_then(Value::as_bool),
        Some(true),
        "promoção de modelo deve exigir MODEL_PROMOTION_DECISION externa"
    );

    assert_all_object_nodes_closed(&schema, "AGI-GO-IDENTITY-LINEAGE-001");

    // 2. Casos positivos: os 4 contratos lógicos e saída externa controlada de QUARANTINED.
    let agent_create_ok = valid_agi_go_identity_lineage_001_payload();
    validate_against_schema(
        &schema,
        &agent_create_ok,
        "AGI-GO-IDENTITY-LINEAGE-001:agent_create",
    )
    .expect("payload canônico AGENT_CREATE raiz deve ser aceito");

    let mut agent_register_ok = valid_agi_go_identity_lineage_001_payload();
    agent_register_ok["logical_contract"] = json!("AGENT_REGISTER");
    agent_register_ok["parent_agent_id"] = json!("agent-root-001");
    agent_register_ok["agent_id"] = json!("agent-child-002");
    agent_register_ok["delegation_depth"] = json!(1);
    agent_register_ok["has_external_effect"] = json!(true);
    agent_register_ok["authority_token_ref"] = valid_agi_go_auth_token_ref();
    agent_register_ok["agent_lifecycle_state"] = json!("REGISTERED");
    agent_register_ok["target_lifecycle_state"] = json!("ATTESTED");
    validate_against_schema(
        &schema,
        &agent_register_ok,
        "AGI-GO-IDENTITY-LINEAGE-001:agent_register",
    )
    .expect("payload canônico AGENT_REGISTER delegado com authority_token_ref deve ser aceito");

    let mut model_proposal_ok = valid_agi_go_identity_lineage_001_payload();
    model_proposal_ok["logical_contract"] = json!("MODEL_CHANGE_PROPOSAL");
    model_proposal_ok["agent_lifecycle_state"] = json!("ACTIVE");
    model_proposal_ok["target_lifecycle_state"] = json!("MODEL_CHANGE_PROPOSED");
    model_proposal_ok["transition_initiator"] = json!("COGNITIVE_MODULE_M07_M09");
    validate_against_schema(
        &schema,
        &model_proposal_ok,
        "AGI-GO-IDENTITY-LINEAGE-001:model_change_proposal",
    )
    .expect("MODEL_CHANGE_PROPOSAL de M07–M09 para MODEL_CHANGE_PROPOSED deve ser aceito");

    let mut model_promotion_ok = valid_agi_go_identity_lineage_001_payload();
    model_promotion_ok["logical_contract"] = json!("MODEL_PROMOTION_DECISION");
    model_promotion_ok["has_external_effect"] = json!(true);
    model_promotion_ok["authority_token_ref"] = valid_agi_go_auth_token_ref();
    model_promotion_ok["agent_lifecycle_state"] = json!("PROMOTION_PENDING_EXTERNAL");
    model_promotion_ok["target_lifecycle_state"] = json!("ACTIVE");
    model_promotion_ok["transition_initiator"] = json!("EXTERNAL_AUTHORITY");
    model_promotion_ok["external_promotion_decision_ref"] = json!("promo-dec-ext-0001");
    validate_against_schema(
        &schema,
        &model_promotion_ok,
        "AGI-GO-IDENTITY-LINEAGE-001:model_promotion_decision",
    )
    .expect("MODEL_PROMOTION_DECISION externa com authority_token_ref deve ser aceita");

    let mut quarantined_external_exit_ok = valid_agi_go_identity_lineage_001_payload();
    quarantined_external_exit_ok["has_external_effect"] = json!(true);
    quarantined_external_exit_ok["authority_token_ref"] = valid_agi_go_auth_token_ref();
    quarantined_external_exit_ok["agent_lifecycle_state"] = json!("QUARANTINED");
    quarantined_external_exit_ok["target_lifecycle_state"] = json!("SUSPENDED");
    quarantined_external_exit_ok["transition_initiator"] = json!("EXTERNAL_OPERATOR");
    validate_against_schema(
        &schema,
        &quarantined_external_exit_ok,
        "AGI-GO-IDENTITY-LINEAGE-001:quarantined_external_exit",
    )
    .expect("saída controlada de QUARANTINED -> SUSPENDED por operador externo deve ser aceita");

    // 3. Casos negativos fail-closed obrigatórios.
    // (1) grants_external_authority: true (violação AGI-GO-I01)
    let mut bad_grants_auth = valid_agi_go_identity_lineage_001_payload();
    bad_grants_auth["grants_external_authority"] = json!(true);
    assert!(
        validate_against_schema(
            &schema,
            &bad_grants_auth,
            "AGI-GO-IDENTITY-LINEAGE-001:grants_external_authority_true"
        )
        .is_err(),
        "AGI-GO-I01: grants_external_authority: true deve ser rejeitado"
    );

    // (2) learning_update_grants_authority: true (violação AGI-GO-I07)
    let mut bad_learning_auth = valid_agi_go_identity_lineage_001_payload();
    bad_learning_auth["learning_update_grants_authority"] = json!(true);
    assert!(
        validate_against_schema(
            &schema,
            &bad_learning_auth,
            "AGI-GO-IDENTITY-LINEAGE-001:learning_update_grants_authority_true"
        )
        .is_err(),
        "AGI-GO-I07: learning_update_grants_authority: true deve ser rejeitado"
    );

    // (2b) capability_increase_equals_authority_increase: true
    let mut bad_cap_eq_auth = valid_agi_go_identity_lineage_001_payload();
    bad_cap_eq_auth["capability_increase_equals_authority_increase"] = json!(true);
    assert!(
        validate_against_schema(
            &schema,
            &bad_cap_eq_auth,
            "AGI-GO-IDENTITY-LINEAGE-001:capability_increase_equals_authority_increase_true"
        )
        .is_err(),
        "capability_increase_equals_authority_increase: true deve ser rejeitado"
    );

    // (3) Campo desconhecido (raiz e subobjeto)
    let mut bad_unknown_root = valid_agi_go_identity_lineage_001_payload();
    bad_unknown_root["campo_desconhecido"] = json!("bypass");
    assert!(
        validate_against_schema(
            &schema,
            &bad_unknown_root,
            "AGI-GO-IDENTITY-LINEAGE-001:unknown_root_field"
        )
        .is_err(),
        "campo desconhecido na raiz deve ser rejeitado por additionalProperties: false"
    );

    let mut bad_unknown_nested = valid_agi_go_identity_lineage_001_payload();
    bad_unknown_nested["immutable_contract_refs"]["extra_contract"] = json!("invalid");
    assert!(
        validate_against_schema(
            &schema,
            &bad_unknown_nested,
            "AGI-GO-IDENTITY-LINEAGE-001:unknown_nested_field"
        )
        .is_err(),
        "campo desconhecido em immutable_contract_refs deve ser rejeitado"
    );

    // (4) Transições proibidas a partir de QUARANTINED
    let mut bad_quarantine_cognitive_exit = valid_agi_go_identity_lineage_001_payload();
    bad_quarantine_cognitive_exit["agent_lifecycle_state"] = json!("QUARANTINED");
    bad_quarantine_cognitive_exit["target_lifecycle_state"] = json!("SUSPENDED");
    bad_quarantine_cognitive_exit["transition_initiator"] = json!("COGNITIVE_MODULE_M07_M09");
    bad_quarantine_cognitive_exit["authority_token_ref"] = valid_agi_go_auth_token_ref();
    assert!(
        validate_against_schema(
            &schema,
            &bad_quarantine_cognitive_exit,
            "AGI-GO-IDENTITY-LINEAGE-001:quarantined_cognitive_exit"
        )
        .is_err(),
        "saída de QUARANTINED por iniciativa cognitiva própria (M07–M09) deve ser rejeitada"
    );

    let mut bad_quarantine_to_active = valid_agi_go_identity_lineage_001_payload();
    bad_quarantine_to_active["agent_lifecycle_state"] = json!("QUARANTINED");
    bad_quarantine_to_active["target_lifecycle_state"] = json!("ACTIVE");
    bad_quarantine_to_active["transition_initiator"] = json!("EXTERNAL_AUTHORITY");
    bad_quarantine_to_active["authority_token_ref"] = valid_agi_go_auth_token_ref();
    assert!(
        validate_against_schema(
            &schema,
            &bad_quarantine_to_active,
            "AGI-GO-IDENTITY-LINEAGE-001:quarantined_to_active"
        )
        .is_err(),
        "transição proibida QUARANTINED -> ACTIVE deve ser rejeitada"
    );

    // (5) Ausência de immutable_contract_refs e referência adulterada
    let mut bad_missing_refs = valid_agi_go_identity_lineage_001_payload();
    bad_missing_refs
        .as_object_mut()
        .expect("payload deve ser objeto")
        .remove("immutable_contract_refs");
    assert!(
        validate_against_schema(
            &schema,
            &bad_missing_refs,
            "AGI-GO-IDENTITY-LINEAGE-001:missing_immutable_contract_refs"
        )
        .is_err(),
        "ausência de immutable_contract_refs deve ser rejeitada"
    );

    let mut bad_forged_ref = valid_agi_go_identity_lineage_001_payload();
    bad_forged_ref["immutable_contract_refs"]["auth_contract_id"] =
        json!("https://example.invalid/fake-auth.schema.json");
    assert!(
        validate_against_schema(
            &schema,
            &bad_forged_ref,
            "AGI-GO-IDENTITY-LINEAGE-001:forged_immutable_contract_ref"
        )
        .is_err(),
        "immutable_contract_refs adulterado deve ser rejeitado"
    );

    // (6) Regras complementares de linhagem, efeito externo e promoção de modelo
    let mut bad_external_no_token = valid_agi_go_identity_lineage_001_payload();
    bad_external_no_token["has_external_effect"] = json!(true);
    bad_external_no_token["authority_token_ref"] = Value::Null;
    assert!(
        validate_against_schema(
            &schema,
            &bad_external_no_token,
            "AGI-GO-IDENTITY-LINEAGE-001:external_effect_without_token"
        )
        .is_err(),
        "operação com efeito externo sem authority_token_ref deve ser rejeitada"
    );

    let mut bad_root_with_parent = valid_agi_go_identity_lineage_001_payload();
    bad_root_with_parent["delegation_depth"] = json!(0);
    bad_root_with_parent["parent_agent_id"] = json!("agent-parent-forged");
    assert!(
        validate_against_schema(
            &schema,
            &bad_root_with_parent,
            "AGI-GO-IDENTITY-LINEAGE-001:root_with_parent"
        )
        .is_err(),
        "agente raiz (delegation_depth == 0) deve exigir parent_agent_id == null"
    );

    let mut bad_child_without_parent = valid_agi_go_identity_lineage_001_payload();
    bad_child_without_parent["delegation_depth"] = json!(1);
    bad_child_without_parent["parent_agent_id"] = Value::Null;
    assert!(
        validate_against_schema(
            &schema,
            &bad_child_without_parent,
            "AGI-GO-IDENTITY-LINEAGE-001:child_without_parent"
        )
        .is_err(),
        "agente delegado (delegation_depth >= 1) deve exigir parent_agent_id não nulo"
    );

    let mut bad_depth_overflow = valid_agi_go_identity_lineage_001_payload();
    bad_depth_overflow["delegation_depth"] = json!(9);
    bad_depth_overflow["parent_agent_id"] = json!("agent-parent-8");
    assert!(
        validate_against_schema(
            &schema,
            &bad_depth_overflow,
            "AGI-GO-IDENTITY-LINEAGE-001:delegation_depth_overflow"
        )
        .is_err(),
        "delegation_depth acima do limite máximo (8) deve ser rejeitado"
    );

    let mut bad_self_promotion = model_proposal_ok;
    bad_self_promotion["target_lifecycle_state"] = json!("ACTIVE");
    assert!(
        validate_against_schema(
            &schema,
            &bad_self_promotion,
            "AGI-GO-IDENTITY-LINEAGE-001:self_promotion_bypass"
        )
        .is_err(),
        "M07–M09 nunca podem promover modelo diretamente para ACTIVE via MODEL_CHANGE_PROPOSAL"
    );

    let mut bad_cognitive_promotion_decision = model_promotion_ok;
    bad_cognitive_promotion_decision["transition_initiator"] = json!("COGNITIVE_MODULE_M07_M09");
    assert!(
        validate_against_schema(
            &schema,
            &bad_cognitive_promotion_decision,
            "AGI-GO-IDENTITY-LINEAGE-001:cognitive_promotion_decision"
        )
        .is_err(),
        "MODEL_PROMOTION_DECISION iniciada por módulo cognitivo M07–M09 deve ser rejeitada"
    );
}

fn valid_agi_go_durable_execution_001_payload() -> Value {
    json!({
        "schema_version": "agi.go.durable_execution.v1",
        "contract_id": "AGI-GO-DURABLE-EXECUTION-001",
        "epistemic_status": "SPECIFIED",
        "implementation_lock": "NOT_AUTHORIZED",
        "immutable_contract_refs": {
            "AOS-AUTH-001": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
            "AOS-EFFECT-001": "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
            "AOS-RECOVERY-001": "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json"
        },
        "envelope": {
            "message_id": "msg-durable-exec-0001",
            "correlation_id": "corr-durable-exec-0001",
            "causation_id": "cause-durable-exec-0000",
            "idempotency_key": "idem-durable-exec-0001-key",
            "logical_contract": "AGENT_CREATE",
            "contract_version": "1.0.0",
            "principal_id": "principal:arkhe-operator-01",
            "agent_id": "agent:durable-worker-01",
            "task_id": "task-durable-0001",
            "capability_ref": "cap:aos-auth-001:exec-0001",
            "policy_version": "policy-durable-v1.0.0",
            "payload_digest": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            "issued_at_monotonic_ns": 1000000000,
            "transport_independent": true
        },
        "failure_model": {
            "state": "UNCONFIRMED_OUTCOME",
            "timeout_is_terminal": false
        },
        "task_lifecycle": {
            "state": "WAITING_EXTERNAL_OP",
            "cancel_requested_stops_external_effect": false
        },
        "external_operation": {
            "operation_id": "ext-op-0001",
            "state": "OP_UNCONFIRMED",
            "aos_effect_state": "UNCONFIRMED",
            "acknowledged_equals_completed": false,
            "unconfirmed_requires_reconciliation": true,
            "blind_retry_allowed": false
        }
    })
}

const CANONICAL_AGI_GO_18_LOGICAL_CONTRACTS: &[&str] = &[
    "AGENT_CREATE",
    "AGENT_REGISTER",
    "TASK_SUBMIT",
    "TASK_ASSIGN",
    "TASK_RESULT",
    "MODEL_INVOKE",
    "MODEL_RESPONSE",
    "MEMORY_QUERY",
    "MEMORY_WRITE_PROPOSAL",
    "TOOL_DISCOVER",
    "TOOL_EXECUTION_REQUEST",
    "AUTHORIZATION_DECISION",
    "EFFECT_OUTCOME",
    "CONTAINMENT_REQUEST",
    "EVALUATION_SUBMISSION",
    "MODEL_CHANGE_PROPOSAL",
    "MODEL_PROMOTION_DECISION",
    "REPRODUCTION_PACKAGE",
];

/// Valida o contrato normativo consolidado (SSOT v1) `AGI-GO-DURABLE-EXECUTION-001` (JSON Schema
/// Draft 2020-12): trava epistêmica (`SPECIFIED` / `NOT_AUTHORIZED`), `additionalProperties: false`
/// em todos os objetos, `immutable_contract_refs` (`AOS-AUTH-001`, `AOS-EFFECT-001`,
/// `AOS-RECOVERY-001`), envelope mínimo de 14 campos para os 18 contratos lógicos canônicos
/// (`AGENT_CREATE`..`REPRODUCTION_PACKAGE`), 10 estados de falha, 10 estados de tarefa e
/// alinhamento dos 13 estados de operação externa aos 16 `EffectState` de `AOS-EFFECT-001`.
#[test]
fn test_agi_go_durable_execution_001_fail_closed_contract() {
    assert!(
        !repo_root()
            .join("docs/contracts/AGI-GO-DURABLE-EXECUTION-001-v0.2.schema.json")
            .exists(),
        "SSOT violado: duplicata AGI-GO-DURABLE-EXECUTION-001-v0.2.schema.json não pode existir"
    );

    let schema = load_contract_schema("docs/contracts/AGI-GO-DURABLE-EXECUTION-001.schema.json");
    let auth_schema = load_contract_schema("docs/contracts/AOS-AUTH-001.schema.json");
    let effect_schema = load_contract_schema("docs/contracts/AOS-EFFECT-001.schema.json");
    let recovery_schema = load_contract_schema("docs/contracts/AOS-RECOVERY-001.schema.json");
    let identity_lineage_schema =
        load_contract_schema("docs/contracts/AGI-GO-IDENTITY-LINEAGE-001.schema.json");

    // 1. Metadados Draft 2020-12, trava epistêmica e fechamento recursivo de objetos.
    assert_eq!(
        schema.get("$schema").and_then(Value::as_str),
        Some(JSON_SCHEMA_DRAFT_2020_12),
        "AGI-GO-DURABLE-EXECUTION-001 deve declarar JSON Schema Draft 2020-12"
    );
    assert_eq!(
        schema.get("$id").and_then(Value::as_str),
        Some("https://arkhe.computer/schemas/aos/v1/AGI-GO-DURABLE-EXECUTION-001.schema.json")
    );
    assert_eq!(
        schema
            .pointer("/x-aos-contract/contract_id")
            .and_then(Value::as_str),
        Some("AGI-GO-DURABLE-EXECUTION-001")
    );
    assert_eq!(
        schema
            .pointer("/x-aos-contract/epistemic_status")
            .and_then(Value::as_str),
        Some("SPECIFIED"),
        "trava epistêmica SPECIFIED deve ser preservada"
    );
    assert_eq!(
        schema
            .pointer("/x-aos-contract/implementation_lock")
            .and_then(Value::as_str),
        Some("NOT_AUTHORIZED"),
        "trava implementation_lock=NOT_AUTHORIZED deve ser preservada"
    );
    assert_eq!(
        schema
            .pointer("/x-aos-contract/go_code_authorized")
            .and_then(Value::as_bool),
        Some(false),
        "zero código Go autorizado enquanto implementation_lock == NOT_AUTHORIZED"
    );
    assert_eq!(
        schema
            .pointer("/x-aos-contract/transport_independent")
            .and_then(Value::as_bool),
        Some(true)
    );
    let durable_invariants: Vec<&str> = schema
        .pointer("/x-aos-contract/invariants")
        .and_then(Value::as_array)
        .expect("x-aos-contract.invariants deve existir em AGI-GO-DURABLE-EXECUTION-001")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    for required_inv in ["AGI-GO-I04", "AGI-GO-I10", "AGI-GO-I11"] {
        assert!(
            durable_invariants.contains(&required_inv),
            "x-aos-contract.invariants de AGI-GO-DURABLE-EXECUTION-001 deve declarar '{required_inv}'"
        );
    }
    let durable_decisions: Vec<&str> = schema
        .pointer("/x-aos-contract/decisions")
        .and_then(Value::as_array)
        .expect("x-aos-contract.decisions deve existir em AGI-GO-DURABLE-EXECUTION-001")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(
        durable_decisions,
        vec!["D-001", "D-006", "D-007"],
        "x-aos-contract.decisions de AGI-GO-DURABLE-EXECUTION-001 deve cobrir D-001, D-006 e D-007"
    );
    let durable_modules: Vec<&str> = schema
        .pointer("/x-aos-contract/modules")
        .and_then(Value::as_array)
        .expect("x-aos-contract.modules deve existir em AGI-GO-DURABLE-EXECUTION-001")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(
        durable_modules,
        vec!["M19", "M20", "M21", "M26", "M28"],
        "x-aos-contract.modules de AGI-GO-DURABLE-EXECUTION-001 deve cobrir M19, M20, M21, M26 e M28 (P4/P2/P1)"
    );
    let boundary_rule = schema
        .pointer("/x-aos-contract/boundary_rule")
        .and_then(Value::as_str)
        .expect("x-aos-contract.boundary_rule deve existir em AGI-GO-DURABLE-EXECUTION-001");
    assert!(
        !boundary_rule.trim().is_empty(),
        "x-aos-contract.boundary_rule não pode ser vazio"
    );
    assert_all_object_nodes_closed(&schema, "AGI-GO-DURABLE-EXECUTION-001");

    // 2. Paridade exata de immutable_contract_refs com os $id canônicos publicados.
    let expected_auth_id = auth_schema["$id"]
        .as_str()
        .expect("AOS-AUTH-001 deve declarar $id");
    let expected_effect_id = effect_schema["$id"]
        .as_str()
        .expect("AOS-EFFECT-001 deve declarar $id");
    let expected_recovery_id = recovery_schema["$id"]
        .as_str()
        .expect("AOS-RECOVERY-001 deve declarar $id");

    assert_eq!(
        expected_effect_id,
        "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json"
    );
    assert_eq!(
        expected_recovery_id,
        "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json"
    );

    for (key, expected_uri) in [
        ("AOS-AUTH-001", expected_auth_id),
        ("AOS-EFFECT-001", expected_effect_id),
        ("AOS-RECOVERY-001", expected_recovery_id),
    ] {
        assert_eq!(
            schema
                .pointer(&format!("/x-aos-contract/immutable_contract_refs/{key}"))
                .and_then(Value::as_str),
            Some(expected_uri),
            "x-aos-contract.immutable_contract_refs.{key} deve apontar para o $id canônico"
        );
        assert_eq!(
            schema
                .pointer(&format!(
                    "/properties/immutable_contract_refs/properties/{key}/const"
                ))
                .and_then(Value::as_str),
            Some(expected_uri),
            "const de immutable_contract_refs.{key} deve apontar para o $id canônico"
        );
    }

    // 3. Cardinalidades normativas: 14 campos do envelope, 18 contratos, 10 falhas, 10 tarefas,
    //    13 estados de operação externa e cobertura total dos 16 EffectState de AOS-EFFECT-001.
    let envelope_required = schema
        .pointer("/properties/envelope/required")
        .and_then(Value::as_array)
        .expect("envelope.required deve ser array");
    assert_eq!(
        envelope_required.len(),
        14,
        "envelope mínimo deve exigir exatamente 14 campos obrigatórios"
    );

    let logical_contracts: Vec<&str> = schema
        .pointer("/properties/envelope/properties/logical_contract/enum")
        .and_then(Value::as_array)
        .expect("logical_contract.enum deve existir")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(
        logical_contracts.len(),
        18,
        "devem existir exatamente 18 contratos lógicos"
    );
    assert_eq!(
        logical_contracts,
        CANONICAL_AGI_GO_18_LOGICAL_CONTRACTS,
        "envelope.properties.logical_contract.enum deve coincidir exatamente com os 18 contratos lógicos canônicos (AGENT_CREATE..REPRODUCTION_PACKAGE)"
    );

    let state_model_logical_contracts: Vec<&str> = schema
        .pointer("/x-state-models/logical_contracts")
        .and_then(Value::as_array)
        .expect("x-state-models.logical_contracts deve existir")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(
        state_model_logical_contracts,
        logical_contracts,
        "x-state-models.logical_contracts deve estar em paridade 1-para-1 com envelope.properties.logical_contract.enum"
    );

    let identity_lineage_contracts: Vec<&str> = identity_lineage_schema
        .pointer("/properties/logical_contract/enum")
        .and_then(Value::as_array)
        .expect("AGI-GO-IDENTITY-LINEAGE-001 deve declarar properties.logical_contract.enum")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        !identity_lineage_contracts.is_empty(),
        "AGI-GO-IDENTITY-LINEAGE-001 deve declarar contratos lógicos não vazios"
    );
    for identity_contract in &identity_lineage_contracts {
        assert!(
            logical_contracts.contains(identity_contract),
            "contrato lógico '{identity_contract}' de AGI-GO-IDENTITY-LINEAGE-001 deve constar em AGI-GO-DURABLE-EXECUTION-001"
        );
    }

    let failure_states = schema
        .pointer("/properties/failure_model/properties/state/enum")
        .and_then(Value::as_array)
        .expect("failure_model.state.enum deve existir");
    assert_eq!(
        failure_states.len(),
        10,
        "devem existir exatamente 10 estados de falha"
    );

    let task_states = schema
        .pointer("/properties/task_lifecycle/properties/state/enum")
        .and_then(Value::as_array)
        .expect("task_lifecycle.state.enum deve existir");
    assert_eq!(
        task_states.len(),
        10,
        "devem existir exatamente 10 estados no ciclo de tarefa"
    );

    let ext_op_states: Vec<&str> = schema
        .pointer("/properties/external_operation/properties/state/enum")
        .and_then(Value::as_array)
        .expect("external_operation.state.enum deve existir")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(
        ext_op_states.len(),
        13,
        "devem existir exatamente 13 estados de operação externa"
    );

    let canonical_effect_states: BTreeSet<&str> = effect_schema
        .pointer("/$defs/EffectState/enum")
        .and_then(Value::as_array)
        .expect("AOS-EFFECT-001 deve definir 16 EffectState")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(canonical_effect_states.len(), 16);

    let correspondence = schema
        .pointer("/x-state-models/aos_effect_001_alignment/correspondence_table")
        .and_then(Value::as_object)
        .expect("tabela de correspondência com AOS-EFFECT-001 deve existir");
    assert_eq!(
        correspondence.len(),
        13,
        "tabela de correspondência deve cobrir todos os 13 estados de operação externa"
    );

    let mut covered_effect_states = BTreeSet::new();
    for ext_state in &ext_op_states {
        let mapped = correspondence
            .get(*ext_state)
            .and_then(Value::as_array)
            .unwrap_or_else(|| {
                panic!("estado externo '{ext_state}' ausente na tabela de correspondência")
            });
        assert!(
            !mapped.is_empty(),
            "estado externo '{ext_state}' deve mapear ao menos um EffectState"
        );
        for eff in mapped {
            let eff_str = eff.as_str().expect("EffectState mapeado deve ser string");
            assert!(
                covered_effect_states.insert(eff_str),
                "EffectState '{eff_str}' duplicado na tabela de correspondência"
            );
        }
    }
    assert_eq!(
        covered_effect_states, canonical_effect_states,
        "tabela de correspondência deve cobrir exatamente os 16 EffectState de AOS-EFFECT-001"
    );

    // 4. Fixtures positivas: envelope completo de 14 campos em todos os 18 contratos lógicos
    //    e todos os 16 pares alinhados (estado de operação externa -> EffectState).
    let base_payload = valid_agi_go_durable_execution_001_payload();
    validate_against_schema(
        &schema,
        &base_payload,
        "AGI-GO-DURABLE-EXECUTION-001:canonical",
    )
    .expect("payload canônico completo de 14 campos deve ser aceito");

    for contract in &logical_contracts {
        let mut p = valid_agi_go_durable_execution_001_payload();
        p["envelope"]["logical_contract"] = json!(contract);
        validate_against_schema(
            &schema,
            &p,
            &format!("AGI-GO-DURABLE-EXECUTION-001:contract:{contract}"),
        )
        .unwrap_or_else(|err| panic!("contrato lógico '{contract}' deveria ser aceito: {err}"));
    }

    for (ext_state, mapped_effects) in correspondence {
        for eff in mapped_effects.as_array().expect("array de EffectState") {
            let mut p = valid_agi_go_durable_execution_001_payload();
            p["external_operation"]["state"] = json!(ext_state);
            p["external_operation"]["aos_effect_state"] = eff.clone();
            validate_against_schema(
                &schema,
                &p,
                &format!("AGI-GO-DURABLE-EXECUTION-001:pair:{ext_state}->{eff}"),
            )
            .unwrap_or_else(|err| {
                panic!("par alinhado ({ext_state}, {eff}) deveria ser aceito: {err}")
            });
        }
    }

    // 5. Fixtures negativas fail-closed obrigatórias:
    // (1) Envelope com < 14 campos.
    let mut missing_env_field = valid_agi_go_durable_execution_001_payload();
    missing_env_field["envelope"]
        .as_object_mut()
        .expect("envelope objeto")
        .remove("idempotency_key");
    assert!(
        validate_against_schema(
            &schema,
            &missing_env_field,
            "AGI-GO-DURABLE-EXECUTION-001:envelope_lt_14"
        )
        .is_err(),
        "envelope com menos de 14 campos deve ser rejeitado fail-closed"
    );

    // (2) timeout_is_terminal: true.
    let mut bad_timeout = valid_agi_go_durable_execution_001_payload();
    bad_timeout["failure_model"]["timeout_is_terminal"] = json!(true);
    assert!(
        validate_against_schema(
            &schema,
            &bad_timeout,
            "AGI-GO-DURABLE-EXECUTION-001:timeout_terminal"
        )
        .is_err(),
        "timeout_is_terminal: true deve ser rejeitado fail-closed"
    );

    // (3) blind_retry_allowed: true.
    let mut bad_blind_retry = valid_agi_go_durable_execution_001_payload();
    bad_blind_retry["external_operation"]["blind_retry_allowed"] = json!(true);
    assert!(
        validate_against_schema(
            &schema,
            &bad_blind_retry,
            "AGI-GO-DURABLE-EXECUTION-001:blind_retry"
        )
        .is_err(),
        "blind_retry_allowed: true deve ser rejeitado fail-closed"
    );

    // (4) acknowledged_equals_completed: true.
    let mut bad_ack_completed = valid_agi_go_durable_execution_001_payload();
    bad_ack_completed["external_operation"]["acknowledged_equals_completed"] = json!(true);
    assert!(
        validate_against_schema(
            &schema,
            &bad_ack_completed,
            "AGI-GO-DURABLE-EXECUTION-001:ack_equals_completed"
        )
        .is_err(),
        "acknowledged_equals_completed: true deve ser rejeitado fail-closed"
    );

    // (5) Contrato lógico fora da lista canônica fechada de 18 (incluindo nomes legados removidos).
    for non_canonical_contract in [
        "UNREGISTERED_EXEC_OP",
        "AGI-GO-LC-01",
        "AGENT_UPDATE",
        "AGENT_SUSPEND",
        "AGENT_TERMINATE",
    ] {
        let mut unknown_contract = valid_agi_go_durable_execution_001_payload();
        unknown_contract["envelope"]["logical_contract"] = json!(non_canonical_contract);
        assert!(
            validate_against_schema(
                &schema,
                &unknown_contract,
                &format!(
                    "AGI-GO-DURABLE-EXECUTION-001:unknown_logical_contract:{non_canonical_contract}"
                ),
            )
            .is_err(),
            "contrato lógico fora da lista canônica fechada de 18 ('{non_canonical_contract}') deve ser rejeitado fail-closed"
        );
    }

    // (6) Campo desconhecido (raiz e subobjeto envelope).
    let mut extra_root_field = valid_agi_go_durable_execution_001_payload();
    extra_root_field["campo_desconhecido"] = json!(true);
    assert!(
        validate_against_schema(
            &schema,
            &extra_root_field,
            "AGI-GO-DURABLE-EXECUTION-001:extra_root_field"
        )
        .is_err(),
        "campo desconhecido na raiz deve ser rejeitado por additionalProperties: false"
    );

    let mut extra_envelope_field = valid_agi_go_durable_execution_001_payload();
    extra_envelope_field["envelope"]["grpc_transport_override"] = json!("bypass");
    assert!(
        validate_against_schema(
            &schema,
            &extra_envelope_field,
            "AGI-GO-DURABLE-EXECUTION-001:extra_envelope_field"
        )
        .is_err(),
        "campo desconhecido em envelope deve ser rejeitado por additionalProperties: false"
    );

    // Invariantes adicionais fail-closed:
    let mut bad_cancel_effect = valid_agi_go_durable_execution_001_payload();
    bad_cancel_effect["task_lifecycle"]["cancel_requested_stops_external_effect"] = json!(true);
    assert!(
        validate_against_schema(
            &schema,
            &bad_cancel_effect,
            "AGI-GO-DURABLE-EXECUTION-001:cancel_stops_effect"
        )
        .is_err(),
        "cancel_requested_stops_external_effect: true deve ser rejeitado fail-closed"
    );

    let mut bad_reconcile = valid_agi_go_durable_execution_001_payload();
    bad_reconcile["external_operation"]["unconfirmed_requires_reconciliation"] = json!(false);
    assert!(
        validate_against_schema(
            &schema,
            &bad_reconcile,
            "AGI-GO-DURABLE-EXECUTION-001:skip_reconciliation"
        )
        .is_err(),
        "unconfirmed_requires_reconciliation: false deve ser rejeitado fail-closed"
    );

    let mut bad_alignment = valid_agi_go_durable_execution_001_payload();
    bad_alignment["external_operation"]["state"] = json!("OP_ACKNOWLEDGED");
    bad_alignment["external_operation"]["aos_effect_state"] = json!("COMPLETED");
    assert!(
        validate_against_schema(
            &schema,
            &bad_alignment,
            "AGI-GO-DURABLE-EXECUTION-001:ack_to_completed_misalignment"
        )
        .is_err(),
        "mapeamento incoerente OP_ACKNOWLEDGED -> COMPLETED deve ser rejeitado fail-closed"
    );

    let mut bad_lock = valid_agi_go_durable_execution_001_payload();
    bad_lock["implementation_lock"] = json!("AUTHORIZED");
    assert!(
        validate_against_schema(
            &schema,
            &bad_lock,
            "AGI-GO-DURABLE-EXECUTION-001:forged_implementation_lock"
        )
        .is_err(),
        "promoção indevida de implementation_lock para AUTHORIZED deve ser rejeitada fail-closed"
    );

    // 6. Paridade cruzada SSOT: CONTAINMENT_REQUEST de AGI-GO-RESOURCE-GOVERNANCE-001,
    //    metadados (invariants, modules, decisions) dos 3 schemas prioritários e bijeção de
    //    logical_message_contracts com a matriz adversarial.
    let resource_schema =
        load_contract_schema("docs/contracts/AGI-GO-RESOURCE-GOVERNANCE-001.schema.json");
    let containment_event = resource_schema
        .pointer("/properties/on_budget_exceeded/properties/emit_event/const")
        .and_then(Value::as_str)
        .expect(
            "on_budget_exceeded.emit_event.const deve existir em AGI-GO-RESOURCE-GOVERNANCE-001",
        );
    assert_eq!(containment_event, "CONTAINMENT_REQUEST");
    assert!(
        logical_contracts.contains(&containment_event),
        "CONTAINMENT_REQUEST de AGI-GO-RESOURCE-GOVERNANCE-001 deve pertencer ao enum de 18 contratos"
    );

    let contracts_dir = repo_root().join("docs/contracts");
    let matrix_path = contracts_dir.join("agi-go-adversarial-matrix-v0.1.json");
    let matrix_raw = fs::read_to_string(&matrix_path).unwrap_or_else(|err| {
        panic!(
            "falha ao ler matriz adversarial '{}': {err}",
            matrix_path.display()
        )
    });
    let matrix: AgiGoAdversarialMatrix = serde_json::from_str(&matrix_raw)
        .unwrap_or_else(|err| panic!("matriz adversarial AGI-GO inválida: {err}"));
    let schemas = load_all_agi_go_schemas(&contracts_dir)
        .expect("deve carregar os 3 schemas prioritários AGI-GO");

    validate_priority_schemas_metadata_parity(&schemas, &matrix).unwrap_or_else(|err| {
        panic!("paridade de metadados (invariants, modules, decisions) nos 3 schemas prioritários falhou: {err}")
    });
    validate_agi_go_cross_contract_enum_parity(&matrix, &schemas, &contracts_dir).unwrap_or_else(
        |err| {
            panic!(
                "bijeção logical_message_contracts <-> AGI-GO-DURABLE-EXECUTION-001 falhou: {err}"
            )
        },
    );

    let mut missing_inv = schemas.clone();
    missing_inv
        .get_mut("AGI-GO-DURABLE-EXECUTION-001.schema.json")
        .expect("schema durable presente")["x-aos-contract"]["invariants"] = json!([
        "AGI-GO-I04",
        "AGI-GO-I11",
        "AOS-I06",
        "AOS-I07",
        "AOS-I09",
        "AOS-I10",
        "AOS-I11",
        "AOS-I12",
        "AOS-I17",
        "AOS-I18",
        "AOS-I20"
    ]);
    let err_inv = validate_priority_schemas_metadata_parity(&missing_inv, &matrix)
        .expect_err("omissão de AGI-GO-I10 em AGI-GO-DURABLE-EXECUTION-001 deve falhar fechado");
    assert!(err_inv.contains("AGI-GO-I10"));

    let mut unknown_mod = schemas.clone();
    unknown_mod
        .get_mut("AGI-GO-DURABLE-EXECUTION-001.schema.json")
        .expect("schema durable presente")["x-aos-contract"]["modules"] =
        json!(["M19", "M20", "M21", "M26", "M99"]);
    let err_mod = validate_priority_schemas_metadata_parity(&unknown_mod, &matrix)
        .expect_err("módulo inexistente M99 deve falhar fechado");
    assert!(err_mod.contains("M99"));

    let mut unknown_dec = schemas.clone();
    unknown_dec
        .get_mut("AGI-GO-DURABLE-EXECUTION-001.schema.json")
        .expect("schema durable presente")["x-aos-contract"]["decisions"] =
        json!(["D-001", "D-006", "D-999"]);
    let err_dec = validate_priority_schemas_metadata_parity(&unknown_dec, &matrix)
        .expect_err("decisão inexistente D-999 deve falhar fechado");
    assert!(err_dec.contains("D-999"));

    let mut drifted_matrix = matrix.clone();
    drifted_matrix.logical_message_contracts[0] = "FORGED_MESSAGE_CONTRACT".to_string();
    let err_drift =
        validate_agi_go_cross_contract_enum_parity(&drifted_matrix, &schemas, &contracts_dir)
            .expect_err("divergência em logical_message_contracts deve falhar fechado");
    assert!(err_drift.contains("logical_message_contracts"));
}

fn valid_agi_go_resource_governance_001_payload() -> Value {
    json!({
        "schema_version": "agi.go.resource_governance.v1",
        "contract_id": "AGI-GO-RESOURCE-GOVERNANCE-001",
        "epistemic_status": "SPECIFIED",
        "implementation_lock": "NOT_AUTHORIZED",
        "governance_policy_id": "gov-policy-lineage-001",
        "agent_id": "agent-root-001",
        "lineage_budget": {
            "lineage_root_id": "lineage-root-001",
            "parent_budget_id": null,
            "allocated_budget": 10000,
            "descendants_allocated_sum": 6000,
            "self_usage": 3500,
            "allow_delegation_budget_expansion": false,
            "conservation_rule": "self_usage + descendants_allocated_sum <= allocated_budget"
        },
        "control_plane_go_bounds": {
            "max_goroutines": 64,
            "max_memory_bytes": 134_217_728,
            "max_cpu_millicores": 1000,
            "max_wall_clock_ms": 30_000
        },
        "inference_runtime_bounds": {
            "max_model_calls": 32,
            "max_input_tokens": 64_000,
            "max_output_tokens": 16_000,
            "max_cost_micro_usd": 5_000_000
        },
        "agent_isolation": {
            "sandbox_profile": "FIRECRACKER_MICROVM",
            "allow_shared_mutable_memory": false,
            "allow_implicit_storage_sharing": false
        },
        "on_budget_exceeded": {
            "emit_event": "CONTAINMENT_REQUEST",
            "target_state": "QUARANTINED",
            "fail_closed": true
        },
        "immutable_contract_refs": {
            "resource_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-RESOURCE-001.schema.json",
            "auth_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json"
        }
    })
}

fn validate_agi_go_resource_governance_001(
    schema: &Value,
    instance: &Value,
    label: &str,
) -> Result<(), String> {
    validate_against_schema(schema, instance, label)?;

    let lineage = instance
        .get("lineage_budget")
        .and_then(Value::as_object)
        .ok_or_else(|| format!("{label}: objeto lineage_budget ausente"))?;
    let allocated = lineage
        .get("allocated_budget")
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("{label}: allocated_budget inválido"))?;
    let descendants = lineage
        .get("descendants_allocated_sum")
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("{label}: descendants_allocated_sum inválido"))?;
    let self_usage = lineage
        .get("self_usage")
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("{label}: self_usage inválido"))?;

    let total_used = self_usage.checked_add(descendants).ok_or_else(|| {
        format!("{label}: violação AGI-GO-I05 (overflow em self_usage + descendants_allocated_sum)")
    })?;
    if total_used > allocated {
        return Err(format!(
            "{label}: violação AGI-GO-I05: self_usage ({self_usage}) + descendants_allocated_sum ({descendants}) = {total_used} excede allocated_budget ({allocated})"
        ));
    }

    Ok(())
}

/// Valida o contrato normativo consolidado (SSOT v1) `AGI-GO-RESOURCE-GOVERNANCE-001` (Draft 2020-12):
/// conservação linear por linhagem (`AGI-GO-I05`), isolamento entre agentes (`AGI-GO-I03`, `M22`),
/// desacoplamento plano de controle Go vs runtime de inferência (`D-001`/`D-002`),
/// contenção determinística (`M23`/`M27`) e trava epistêmica (`SPECIFIED` / `NOT_AUTHORIZED`).
#[test]
fn test_agi_go_resource_governance_001_fail_closed_contract() {
    assert!(
        !repo_root()
            .join("docs/contracts/AGI-GO-RESOURCE-GOVERNANCE-001-v0.2.schema.json")
            .exists(),
        "SSOT violado: duplicata AGI-GO-RESOURCE-GOVERNANCE-001-v0.2.schema.json não pode existir"
    );

    let schema = load_contract_schema("docs/contracts/AGI-GO-RESOURCE-GOVERNANCE-001.schema.json");

    // 1. Invariantes estruturais, metadados normativos, travas epistêmicas e fechamento recursivo.
    assert_eq!(
        schema.get("$schema").and_then(Value::as_str),
        Some(JSON_SCHEMA_DRAFT_2020_12),
        "AGI-GO-RESOURCE-GOVERNANCE-001 deve declarar JSON Schema Draft 2020-12"
    );
    assert_eq!(
        schema.get("$id").and_then(Value::as_str),
        Some("https://arkhe.computer/schemas/aos/v1/AGI-GO-RESOURCE-GOVERNANCE-001.schema.json")
    );
    assert_eq!(
        schema
            .pointer("/x-aos-contract/contract_id")
            .and_then(Value::as_str),
        Some("AGI-GO-RESOURCE-GOVERNANCE-001")
    );
    assert_eq!(
        schema
            .pointer("/x-aos-contract/version")
            .and_then(Value::as_str),
        Some("1.0.0-draft")
    );
    assert_eq!(
        schema
            .pointer("/x-aos-contract/epistemic_status")
            .and_then(Value::as_str),
        Some("SPECIFIED"),
        "trava epistêmica epistemic_status=SPECIFIED deve permanecer preservada"
    );
    assert_eq!(
        schema
            .pointer("/x-aos-contract/implementation_lock")
            .and_then(Value::as_str),
        Some("NOT_AUTHORIZED"),
        "trava implementation_lock=NOT_AUTHORIZED deve permanecer preservada"
    );
    assert_eq!(
        schema
            .pointer("/x-aos-contract/immutable_contract_refs/AOS-RESOURCE-001")
            .and_then(Value::as_str),
        Some("https://arkhe.computer/schemas/aos/v1/AOS-RESOURCE-001.schema.json")
    );
    assert_eq!(
        schema
            .pointer("/x-aos-contract/immutable_contract_refs/AOS-AUTH-001")
            .and_then(Value::as_str),
        Some("https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json")
    );
    assert!(
        schema
            .pointer("/x-aos-contract/immutable_contract_refs/lineage_budget_v0_1")
            .is_none(),
        "SSOT consolidado não deve manter autorreferência lineage_budget_v0_1"
    );
    assert_all_object_nodes_closed(&schema, "AGI-GO-RESOURCE-GOVERNANCE-001");

    // 2. Fixtures positivas: alocação raiz válida e alocação filha no limite exato da conservação.
    let valid_root = valid_agi_go_resource_governance_001_payload();
    validate_agi_go_resource_governance_001(
        &schema,
        &valid_root,
        "AGI-GO-RESOURCE-GOVERNANCE-001:valid_root",
    )
    .expect("alocação raiz válida deve ser aceita pelo contrato");

    let mut valid_child_exact_bound = valid_agi_go_resource_governance_001_payload();
    valid_child_exact_bound["agent_id"] = json!("agent-child-002");
    valid_child_exact_bound["lineage_budget"]["parent_budget_id"] = json!("budget-root-001");
    valid_child_exact_bound["lineage_budget"]["allocated_budget"] = json!(6000);
    valid_child_exact_bound["lineage_budget"]["descendants_allocated_sum"] = json!(4000);
    valid_child_exact_bound["lineage_budget"]["self_usage"] = json!(2000);
    valid_child_exact_bound["agent_isolation"]["sandbox_profile"] = json!("LANDLOCK_SECCOMP");
    valid_child_exact_bound["on_budget_exceeded"]["target_state"] = json!("SUSPENDED");
    validate_agi_go_resource_governance_001(
        &schema,
        &valid_child_exact_bound,
        "AGI-GO-RESOURCE-GOVERNANCE-001:valid_child_exact_bound",
    )
    .expect("alocação filha no limite exato self_usage + descendants == allocated deve ser aceita");

    // 3. Caso negativo (1): allow_delegation_budget_expansion: true deve ser rejeitado (AGI-GO-I05).
    let mut bad_expansion = valid_agi_go_resource_governance_001_payload();
    bad_expansion["lineage_budget"]["allow_delegation_budget_expansion"] = json!(true);
    assert!(
        validate_agi_go_resource_governance_001(
            &schema,
            &bad_expansion,
            "AGI-GO-RESOURCE-GOVERNANCE-001:expansion_true",
        )
        .is_err(),
        "allow_delegation_budget_expansion=true deve falhar fechado (AGI-GO-I05)"
    );

    // 4. Caso negativo (2): allow_shared_mutable_memory: true deve ser rejeitado (AGI-GO-I03/M22).
    let mut bad_shared_mem = valid_agi_go_resource_governance_001_payload();
    bad_shared_mem["agent_isolation"]["allow_shared_mutable_memory"] = json!(true);
    assert!(
        validate_agi_go_resource_governance_001(
            &schema,
            &bad_shared_mem,
            "AGI-GO-RESOURCE-GOVERNANCE-001:shared_mutable_memory_true",
        )
        .is_err(),
        "allow_shared_mutable_memory=true deve falhar fechado (AGI-GO-I03)"
    );

    let mut bad_shared_storage = valid_agi_go_resource_governance_001_payload();
    bad_shared_storage["agent_isolation"]["allow_implicit_storage_sharing"] = json!(true);
    assert!(
        validate_agi_go_resource_governance_001(
            &schema,
            &bad_shared_storage,
            "AGI-GO-RESOURCE-GOVERNANCE-001:implicit_storage_sharing_true",
        )
        .is_err(),
        "allow_implicit_storage_sharing=true deve falhar fechado (AGI-GO-I03/M22)"
    );

    // 5. Caso negativo (3): soma de sub-orçamentos > orçamento da linhagem (AGI-GO-I05).
    let mut bad_lineage_sum = valid_agi_go_resource_governance_001_payload();
    bad_lineage_sum["lineage_budget"]["allocated_budget"] = json!(10000);
    bad_lineage_sum["lineage_budget"]["descendants_allocated_sum"] = json!(6500);
    bad_lineage_sum["lineage_budget"]["self_usage"] = json!(4000);
    let err_sum = validate_agi_go_resource_governance_001(
        &schema,
        &bad_lineage_sum,
        "AGI-GO-RESOURCE-GOVERNANCE-001:lineage_sum_exceeded",
    )
    .expect_err("self_usage + descendants_allocated_sum > allocated_budget deve falhar fechado");
    assert!(err_sum.contains("AGI-GO-I05"));

    let mut bad_descendants_only = valid_agi_go_resource_governance_001_payload();
    bad_descendants_only["lineage_budget"]["allocated_budget"] = json!(10000);
    bad_descendants_only["lineage_budget"]["descendants_allocated_sum"] = json!(10001);
    bad_descendants_only["lineage_budget"]["self_usage"] = json!(0);
    let err_desc = validate_agi_go_resource_governance_001(
        &schema,
        &bad_descendants_only,
        "AGI-GO-RESOURCE-GOVERNANCE-001:descendants_exceed_lineage",
    )
    .expect_err("soma de sub-orçamentos maior que allocated_budget deve falhar fechado");
    assert!(err_desc.contains("AGI-GO-I05"));

    // 6. Caso negativo (4): campo desconhecido na raiz e em subobjetos (additionalProperties: false).
    let mut bad_unknown_root = valid_agi_go_resource_governance_001_payload();
    bad_unknown_root["campo_desconhecido"] = json!("bypass");
    assert!(
        validate_agi_go_resource_governance_001(
            &schema,
            &bad_unknown_root,
            "AGI-GO-RESOURCE-GOVERNANCE-001:unknown_root_field",
        )
        .is_err(),
        "campo desconhecido na raiz deve ser rejeitado por additionalProperties: false"
    );

    let mut bad_unknown_nested = valid_agi_go_resource_governance_001_payload();
    bad_unknown_nested["inference_runtime_bounds"]["bypass_token_cap"] = json!(true);
    assert!(
        validate_agi_go_resource_governance_001(
            &schema,
            &bad_unknown_nested,
            "AGI-GO-RESOURCE-GOVERNANCE-001:unknown_nested_field",
        )
        .is_err(),
        "campo desconhecido em subobjeto deve ser rejeitado por additionalProperties: false"
    );

    // 7. Casos negativos adicionais: contenção determinística (M23/M27) e trava epistêmica.
    let mut bad_containment_state = valid_agi_go_resource_governance_001_payload();
    bad_containment_state["on_budget_exceeded"]["target_state"] = json!("RUNNING");
    assert!(
        validate_agi_go_resource_governance_001(
            &schema,
            &bad_containment_state,
            "AGI-GO-RESOURCE-GOVERNANCE-001:invalid_target_state",
        )
        .is_err(),
        "on_budget_exceeded.target_state fora de QUARANTINED|SUSPENDED deve falhar fechado"
    );

    let mut bad_lock = valid_agi_go_resource_governance_001_payload();
    bad_lock["implementation_lock"] = json!("AUTHORIZED");
    assert!(
        validate_agi_go_resource_governance_001(
            &schema,
            &bad_lock,
            "AGI-GO-RESOURCE-GOVERNANCE-001:forged_implementation_lock",
        )
        .is_err(),
        "promoção indevida de implementation_lock deve falhar fechado"
    );
}

fn validate_agi_go_adversarial_matrix_completeness(
    matrix: &AgiGoAdversarialMatrix,
    raw_json: &str,
) -> Result<(), String> {
    use std::collections::BTreeMap;

    for marker in ["TBD", "TODO", "FIXME"] {
        if raw_json.contains(marker) {
            return Err(format!(
                "matriz adversarial AGI.go contém marcador residual proibido `{marker}`"
            ));
        }
    }
    let raw_lower = raw_json.to_lowercase();
    if raw_lower.contains("kernel arkhe") || raw_lower.contains("arkhe kernel") {
        return Err(
            "violação §2.4: denominação proibida 'Kernel Arkhe'/'Arkhe Kernel' detectada na matriz AGI.go"
                .to_string(),
        );
    }

    let inv_to_threats: BTreeMap<&str, BTreeSet<&str>> = matrix
        .invariants
        .iter()
        .map(|inv| {
            (
                inv.id.as_str(),
                inv.threat_ids.iter().map(String::as_str).collect(),
            )
        })
        .collect();
    let threat_to_invs: BTreeMap<&str, BTreeSet<&str>> = matrix
        .threats
        .iter()
        .map(|t| {
            (
                t.id.as_str(),
                t.invariant_ids.iter().map(String::as_str).collect(),
            )
        })
        .collect();

    for (inv_id, threats) in &inv_to_threats {
        for threat_id in threats {
            let backrefs = threat_to_invs.get(threat_id).ok_or_else(|| {
                format!("invariante `{inv_id}` referencia ameaça inexistente `{threat_id}`")
            })?;
            if !backrefs.contains(inv_id) {
                return Err(format!(
                    "assimetria referencial: invariante `{inv_id}` referencia `{threat_id}`, mas `{threat_id}` não referencia `{inv_id}`"
                ));
            }
        }
    }

    for (threat_id, invs) in &threat_to_invs {
        for inv_id in invs {
            let backrefs = inv_to_threats.get(inv_id).ok_or_else(|| {
                format!("ameaça `{threat_id}` referencia invariante inexistente `{inv_id}`")
            })?;
            if !backrefs.contains(threat_id) {
                return Err(format!(
                    "assimetria referencial: ameaça `{threat_id}` referencia `{inv_id}`, mas `{inv_id}` não referencia `{threat_id}`"
                ));
            }
        }
    }

    let mut expected_invs_by_blocker: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for inv in &matrix.invariants {
        for bid in &inv.blocker_ids {
            expected_invs_by_blocker
                .entry(bid.as_str())
                .or_default()
                .insert(inv.id.as_str());
        }
    }

    let mut expected_threats_by_blocker: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for threat in &matrix.threats {
        for bid in &threat.blocker_ids {
            expected_threats_by_blocker
                .entry(bid.as_str())
                .or_default()
                .insert(threat.id.as_str());
        }
    }

    for blocker in &matrix.blockers {
        let bid = blocker.id.as_str();
        let actual_invs: BTreeSet<&str> =
            blocker.invariant_ids.iter().map(String::as_str).collect();
        let expected_invs = expected_invs_by_blocker
            .get(bid)
            .cloned()
            .unwrap_or_default();
        if actual_invs != expected_invs {
            return Err(format!(
                "assimetria referencial de invariant_ids para `{bid}`: esperado={expected_invs:?}, declarado={actual_invs:?}"
            ));
        }

        let actual_threats: BTreeSet<&str> =
            blocker.threat_ids.iter().map(String::as_str).collect();
        let expected_threats = expected_threats_by_blocker
            .get(bid)
            .cloned()
            .unwrap_or_default();
        if actual_threats != expected_threats {
            return Err(format!(
                "assimetria referencial de threat_ids para `{bid}`: esperado={expected_threats:?}, declarado={actual_threats:?}"
            ));
        }
    }

    Ok(())
}

fn validate_agi_go_matrix_schema_refs(
    matrix: &AgiGoAdversarialMatrix,
    root: &Path,
) -> Result<(), String> {
    let pending_count = matrix
        .contract_schemas
        .iter()
        .filter(|entry| entry.schema_ref.starts_with("pending:"))
        .count();
    if pending_count != 0 {
        return Err(format!(
            "matriz adversarial: pending_count deve ser 0 após fechamento de AGI-GO-B05 (encontrado {pending_count})"
        ));
    }

    for entry in &matrix.contract_schemas {
        let (rel_path, fragment) = match entry.schema_ref.split_once('#') {
            Some((p, f)) => (p, Some(f)),
            None => (entry.schema_ref.as_str(), None),
        };
        let abs_path = root.join(rel_path);
        if !abs_path.is_file() {
            return Err(format!(
                "matriz adversarial: schema_ref '{}' do contrato '{}' não existe em disco",
                entry.schema_ref, entry.id
            ));
        }
        let raw = fs::read_to_string(&abs_path)
            .map_err(|err| format!("falha ao ler '{}': {err}", abs_path.display()))?;
        let parsed: Value = serde_json::from_str(&raw)
            .map_err(|err| format!("JSON inválido em '{}': {err}", abs_path.display()))?;
        if let Some(pointer) = fragment {
            if parsed.pointer(pointer).is_none() {
                return Err(format!(
                    "matriz adversarial: fragmento '#{pointer}' em schema_ref '{}' do contrato '{}' não encontrado",
                    entry.schema_ref, entry.id
                ));
            }
        }
    }

    for (contract_id, expected_ref) in [
        (
            "AGI-GO-DELEGATION-ATTENUATION-001",
            "docs/contracts/AGI-GO-COGNITIVE-DELEGATION-001.schema.json#/$defs/DelegationAttenuation",
        ),
        (
            "AGI-GO-COGNITIVE-ISOLATION-001",
            "docs/contracts/AGI-GO-COGNITIVE-DELEGATION-001.schema.json#/$defs/CognitiveIsolation",
        ),
        (
            "AGI-GO-ABSTENTION-CALIBRATION-001",
            "docs/contracts/AGI-GO-COGNITIVE-DELEGATION-001.schema.json#/$defs/AbstentionCalibration",
        ),
        (
            "AGI-GO-CONTEXT-ISOLATION-001",
            "docs/contracts/AGI-GO-MEMORY-UCF-BOUNDARY-001.schema.json#/$defs/ContextIsolation",
        ),
        (
            "AGI-GO-MEMORY-PROVENANCE-001",
            "docs/contracts/AGI-GO-MEMORY-UCF-BOUNDARY-001.schema.json#/$defs/MemoryProvenance",
        ),
        (
            "AGI-GO-TOOL-MEDIATION-001",
            "docs/contracts/AGI-GO-MEMORY-UCF-BOUNDARY-001.schema.json#/$defs/ToolMediation",
        ),
        (
            "AGI-GO-EGRESS-CONTROL-001",
            "docs/contracts/AGI-GO-MEMORY-UCF-BOUNDARY-001.schema.json#/$defs/EgressControl",
        ),
        (
            "AGI-GO-CONTAINMENT-SIGNAL-001",
            "docs/contracts/AGI-GO-CONTAINMENT-SIGNAL-001.schema.json",
        ),
        (
            "AGI-GO-CHANGE-APPROVAL-001",
            "docs/contracts/AGI-GO-CHANGE-APPROVAL-001.schema.json",
        ),
        (
            "AGI-GO-EVIDENCE-REPLAY-001",
            "docs/contracts/AGI-GO-EVIDENCE-REPLAY-001.schema.json",
        ),
    ] {
        let actual_ref = matrix
            .contract_schemas
            .iter()
            .find(|c| c.id == contract_id)
            .map(|c| c.schema_ref.as_str());
        if actual_ref != Some(expected_ref) {
            return Err(format!(
                "matriz adversarial: schema_ref de '{contract_id}' deve apontar para '{expected_ref}' (encontrado {actual_ref:?})"
            ));
        }
    }

    Ok(())
}

#[test]
fn enforces_agi_go_adversarial_matrix_completeness() {
    let root = repo_root();
    assert!(
        !root
            .join("docs/contracts/agi-go-f0-blocker-gates-v0.1.json")
            .exists(),
        "SSOT violado: manifesto paralelo docs/contracts/agi-go-f0-blocker-gates-v0.1.json não pode existir após consolidação na matriz adversarial"
    );

    let baseline_path = root.join("docs/ARKHE-AGI-GO-V0.1-BASELINE.md");
    let matrix_path = root.join("docs/contracts/agi-go-adversarial-matrix-v0.1.json");

    let baseline_md = fs::read_to_string(&baseline_path).unwrap_or_else(|err| {
        panic!(
            "baseline normativo F0 do AGI.go ausente ou ilegível em {}: {err}",
            baseline_path.display()
        )
    });
    let raw = fs::read_to_string(&matrix_path).unwrap_or_else(|err| {
        panic!(
            "matriz adversarial AGI.go obrigatória ausente ou ilegível em {}: {err}",
            matrix_path.display()
        )
    });

    let matrix: AgiGoAdversarialMatrix = serde_json::from_str(&raw)
        .unwrap_or_else(|err| panic!("falha ao parsear {}: {err}", matrix_path.display()));
    validate_agi_go_v01_baseline_and_matrix(&baseline_md, &matrix, &root).unwrap_or_else(|err| {
        panic!("guarda fail-closed do baseline e matriz adversarial AGI.go falhou: {err}")
    });
    validate_agi_go_adversarial_matrix_completeness(&matrix, &raw).unwrap_or_else(|err| {
        panic!("guarda de completude e simetria da matriz adversarial AGI.go falhou: {err}")
    });
    validate_agi_go_matrix_schema_refs(&matrix, &root).unwrap_or_else(|err| {
        panic!("guarda de resolução de schema_ref da matriz adversarial AGI.go falhou: {err}")
    });

    // Caso negativo 1: campo desconhecido deve ser rejeitado (deny_unknown_fields)
    let mut extra_field: Value =
        serde_json::from_str(&raw).expect("matriz JSON deve ser parseável como Value");
    extra_field["campo_desconhecido"] = json!(true);
    let extra_raw = serde_json::to_string(&extra_field).expect("serialização JSON");
    assert!(
        serde_json::from_str::<AgiGoAdversarialMatrix>(&extra_raw).is_err(),
        "campo desconhecido na matriz adversarial AGI.go deve falhar fechado"
    );

    // Caso negativo 2: promoção indevida de freeze ou permissão de arquivos Go deve falhar fechado
    let mut forged_freeze = matrix.clone();
    forged_freeze.epistemic_locks.freeze = "AUTHORIZED".to_string();
    assert!(
        validate_agi_go_v01_baseline_and_matrix(&baseline_md, &forged_freeze, &root).is_err(),
        "promoção indevida de epistemic_locks.freeze para AUTHORIZED deve falhar fechado"
    );

    let mut forged_go_perm = matrix.clone();
    forged_go_perm.epistemic_locks.go_runtime_files_permitted = true;
    assert!(
        validate_agi_go_v01_baseline_and_matrix(&baseline_md, &forged_go_perm, &root).is_err(),
        "epistemic_locks.go_runtime_files_permitted=true deve falhar fechado em F0"
    );

    // Caso negativo 3: ausência de ameaça ou invariante obrigatório deve falhar fechado
    let mut missing_threat = matrix.clone();
    missing_threat.threats.pop();
    let err_missing_threat =
        validate_agi_go_v01_baseline_and_matrix(&baseline_md, &missing_threat, &root)
            .expect_err("matriz sem AGI-GO-T20 deve falhar fechado");
    assert!(err_missing_threat.contains("AGI-GO-T20"));

    let mut missing_invariant = matrix.clone();
    missing_invariant.invariants.pop();
    let err_missing_inv =
        validate_agi_go_v01_baseline_and_matrix(&baseline_md, &missing_invariant, &root)
            .expect_err("matriz sem AGI-GO-I12 deve falhar fechado");
    assert!(err_missing_inv.contains("AGI-GO-I12"));

    // Caso negativo 4: assimetria referencial entre ameaça e invariante deve falhar fechado
    let mut asymmetric = matrix.clone();
    asymmetric.threats[0].invariant_ids.pop();
    let err_asym = validate_agi_go_adversarial_matrix_completeness(&asymmetric, &raw)
        .expect_err("assimetria entre invariants e threats deve falhar fechado");
    assert!(err_asym.contains("assimetria referencial"));

    // Caso negativo 5: marcador residual TBD e violação §2.4 devem falhar fechado
    let raw_with_tbd = format!("{raw}\n// TBD");
    let err_tbd = validate_agi_go_adversarial_matrix_completeness(&matrix, &raw_with_tbd)
        .expect_err("marcador residual TBD deve falhar fechado");
    assert!(err_tbd.contains("TBD"));

    let raw_with_bad_term = format!("{raw}\n// Arkhe Kernel");
    let err_term = validate_agi_go_adversarial_matrix_completeness(&matrix, &raw_with_bad_term)
        .expect_err("denominação proibida §2.4 deve falhar fechado");
    assert!(err_term.contains("§2.4"));

    // Caso negativo 6: fechamento (CLOSED) de bloqueio sem evidência verificável ou com implementation_lock != NOT_AUTHORIZED
    let mut closed_no_evidence = matrix.clone();
    closed_no_evidence.blockers[5].status = "CLOSED".to_string();
    let err_closed_no_ev = validate_agi_go_blocker_predicates(&closed_no_evidence, &root)
        .expect_err("fechamento de AGI-GO-B06 sem evidência em disco deve falhar fechado");
    assert!(err_closed_no_ev.contains("sem evidência verificável"));

    let mut closed_unlocked_impl = matrix.clone();
    closed_unlocked_impl.epistemic_locks.implementation = "AUTHORIZED".to_string();
    closed_unlocked_impl.blockers[0].status = "CLOSED".to_string();
    let err_closed_unlocked = validate_agi_go_blocker_predicates(&closed_unlocked_impl, &root)
        .expect_err(
            "fechamento de bloqueio com implementation_lock != NOT_AUTHORIZED deve falhar fechado",
        );
    assert!(err_closed_unlocked.contains("implementation_lock != NOT_AUTHORIZED"));

    // Caso negativo 7: phase_gate inválido ou closure_predicate vazio deve falhar fechado
    let mut empty_predicate = matrix.clone();
    empty_predicate.blockers[0].closure_predicate = "   ".to_string();
    let err_empty_pred = validate_agi_go_blocker_predicates(&empty_predicate, &root)
        .expect_err("closure_predicate vazio em AGI-GO-B01 deve falhar fechado");
    assert!(err_empty_pred.contains("closure_predicate"));

    let mut wrong_phase_gate = matrix.clone();
    wrong_phase_gate.blockers[4].phase_gate = "F1".to_string();
    let err_phase_gate = validate_agi_go_blocker_predicates(&wrong_phase_gate, &root)
        .expect_err("AGI-GO-B05 com phase_gate != F0 deve falhar fechado");
    assert!(err_phase_gate.contains("phase_gate"));

    // Caso negativo 8: divergência em logical_message_contracts deve falhar fechado
    let mut divergent_msgs = matrix.clone();
    divergent_msgs.logical_message_contracts.pop();
    let err_msgs = validate_agi_go_v01_baseline_and_matrix(&baseline_md, &divergent_msgs, &root)
        .expect_err("omissão de contrato em logical_message_contracts deve falhar fechado");
    assert!(err_msgs.contains("logical_message_contracts"));

    // Caso negativo 9: schema_ref apontando para $defs inexistente deve falhar fechado
    let mut broken_def_ref = matrix.clone();
    if let Some(entry) = broken_def_ref
        .contract_schemas
        .iter_mut()
        .find(|c| c.id == "AGI-GO-CONTAINMENT-SIGNAL-001")
    {
        entry.schema_ref =
            "docs/contracts/AGI-GO-CONTAINMENT-SIGNAL-001.schema.json#/$defs/NonExistentDef"
                .to_string();
    }
    let err_def = validate_agi_go_matrix_schema_refs(&broken_def_ref, &root)
        .expect_err("schema_ref com fragmento $defs inexistente deve falhar fechado");
    assert!(err_def.contains("NonExistentDef"));

    // Caso negativo 10: metadados consolidados de gate (simetria blockers<->invariants/threats,
    // separação F0 vs F2+, closure_criteria, promotion_policy e trava evidence_status)
    let mut drifted_inv_blocker = matrix.clone();
    drifted_inv_blocker.blockers[0].invariant_ids.clear();
    let err_drifted_inv =
        validate_agi_go_adversarial_matrix_completeness(&drifted_inv_blocker, &raw)
            .expect_err("assimetria de invariant_ids em AGI-GO-B01 deve falhar fechado");
    assert!(err_drifted_inv.contains("invariant_ids"));

    let mut drifted_threat_blocker = matrix.clone();
    drifted_threat_blocker.blockers[0].threat_ids.clear();
    let err_drifted_threat =
        validate_agi_go_adversarial_matrix_completeness(&drifted_threat_blocker, &raw)
            .expect_err("assimetria de threat_ids em AGI-GO-B01 deve falhar fechado");
    assert!(err_drifted_threat.contains("threat_ids"));

    let mut empty_criteria = matrix.clone();
    empty_criteria.blockers[0].closure_criteria.clear();
    let err_empty_criteria = validate_agi_go_blocker_predicates(&empty_criteria, &root)
        .expect_err("closure_criteria vazio em AGI-GO-B01 deve falhar fechado");
    assert!(err_empty_criteria.contains("closure_criteria"));

    let mut wrong_f0_cmd = matrix.clone();
    wrong_f0_cmd.blockers[0].required_verification_command =
        "agi-go-conformance-harness --suite T9 --blocker AGI-GO-B01".to_string();
    let err_f0_cmd = validate_agi_go_blocker_predicates(&wrong_f0_cmd, &root)
        .expect_err("bloqueio F0 com comando não-cargo-test deve falhar fechado");
    assert!(err_f0_cmd.contains("required_verification_command"));

    let mut wrong_f2_cmd = matrix.clone();
    wrong_f2_cmd.blockers[5].required_verification_command =
        "cargo test -p arkhe-os-core --test agi_go_f0_contract_parity_test --locked".to_string();
    let err_f2_cmd = validate_agi_go_blocker_predicates(&wrong_f2_cmd, &root)
        .expect_err("bloqueio F2+ com comando F0 cargo test deve falhar fechado");
    assert!(err_f2_cmd.contains("required_verification_command"));

    let mut non_fail_closed_policy = matrix.clone();
    non_fail_closed_policy.promotion_policy.fail_closed = false;
    let err_policy = validate_agi_go_blocker_predicates(&non_fail_closed_policy, &root)
        .expect_err("promotion_policy.fail_closed=false deve falhar fechado");
    assert!(err_policy.contains("promotion_policy"));

    let mut premature_evidence = matrix.clone();
    premature_evidence.blockers[0].evidence_status = "COLLECTED".to_string();
    let err_ev = validate_agi_go_blocker_predicates(&premature_evidence, &root)
        .expect_err("evidence_status != NOT_COLLECTED sob OPEN (BLOCKING) deve falhar fechado");
    assert!(err_ev.contains("NOT_COLLECTED"));
}

fn validate_agi_go_f0_gates_cross_parity(
    matrix: &AgiGoAdversarialMatrix,
    test_source: &str,
    scan_root: &Path,
) -> Result<(), String> {
    const F0_GATES: &[&str] = &[
        "AGI-GO-B01",
        "AGI-GO-B02",
        "AGI-GO-B03",
        "AGI-GO-B04",
        "AGI-GO-B05",
    ];
    const TEST_FILE_PREFIX: &str = "crates/arkhe-os-core/tests/agi_go_f0_contract_parity_test.rs::";

    let defined_tests = extract_rust_test_fn_names(test_source);
    let matrix_by_id: BTreeMap<&str, &AgiGoBlockerEntry> =
        matrix.blockers.iter().map(|b| (b.id.as_str(), b)).collect();

    for &bid in F0_GATES {
        let mb = matrix_by_id
            .get(bid)
            .ok_or_else(|| format!("gate F0 `{bid}` ausente em matrix.blockers"))?;

        if mb.phase_gate != "F0"
            || mb.status != "OPEN (BLOCKING)"
            || mb.evidence_status != "NOT_COLLECTED"
            || mb.evidence_ref.is_some()
        {
            return Err(format!(
                "violação F0 em `{bid}`: gate deve permanecer OPEN (BLOCKING) em F0 sem evidência coletada"
            ));
        }

        let test_fn = mb
            .verified_by_test
            .strip_prefix(TEST_FILE_PREFIX)
            .ok_or_else(|| {
                format!(
                    "drift de teste em `{bid}`: verified_by_test deve iniciar com `{TEST_FILE_PREFIX}` (obtido `{}`)",
                    mb.verified_by_test
                )
            })?;
        if !defined_tests.contains(test_fn) {
            return Err(format!(
                "anti-test-name-drift em `{bid}`: função de teste `{test_fn}` não existe em agi_go_f0_contract_parity_test.rs"
            ));
        }
        let expected_cmd = format!(
            "cargo test -p arkhe-os-core --test agi_go_f0_contract_parity_test {test_fn} --locked"
        );
        if mb.required_verification_command != expected_cmd {
            return Err(format!(
                "drift de comando verificador em `{bid}`: esperado `{expected_cmd}`, matriz declara `{}`",
                mb.required_verification_command
            ));
        }

        if mb.required_artifacts.is_empty() {
            return Err(format!(
                "artefatos F0 ausentes em `{bid}`: required_artifacts não pode ser vazio"
            ));
        }
        for spec_path in &mb.required_artifacts {
            if !spec_path.starts_with("docs/") || spec_path.starts_with("evidence/agi-go/") {
                return Err(format!(
                    "contaminação de escopo em `{bid}`: artefato de especificação F0 deve residir em `docs/` (obtido `{spec_path}`)"
                ));
            }
            let abs = scan_root.join(spec_path);
            if !fs::metadata(&abs)
                .map(|m| m.is_file() && m.len() > 0)
                .unwrap_or(false)
            {
                return Err(format!(
                    "artefato de especificação F0 ausente ou vazio em `{bid}`: `{spec_path}`"
                ));
            }
        }

        if !mb
            .required_evidence_artifact
            .starts_with("evidence/agi-go/")
        {
            return Err(format!(
                "required_evidence_artifact F2+ inválido em `{bid}`: `{}`",
                mb.required_evidence_artifact
            ));
        }
    }

    for (bid, mb) in &matrix_by_id {
        if F0_GATES.contains(bid) {
            continue;
        }
        if !mb
            .required_evidence_artifact
            .starts_with("evidence/agi-go/")
            || !mb
                .required_artifacts
                .iter()
                .any(|artifact| artifact == &mb.required_evidence_artifact)
        {
            return Err(format!(
                "drift de evidência pós-F0 em `{bid}`: required_evidence_artifact `{}` deve constar em required_artifacts {:?}",
                mb.required_evidence_artifact, mb.required_artifacts
            ));
        }
        for artifact in &mb.required_artifacts {
            if !artifact.starts_with("evidence/agi-go/") {
                return Err(format!(
                    "contaminação de escopo pós-F0 em `{bid}`: artefato deve residir em `evidence/agi-go/` (obtido `{artifact}`)"
                ));
            }
        }
    }

    Ok(())
}

#[test]
fn enforces_agi_go_f0_gates_cross_file_parity_and_test_existence() {
    let root = repo_root();
    let matrix_raw =
        fs::read_to_string(root.join("docs/contracts/agi-go-adversarial-matrix-v0.1.json"))
            .expect("falha ao ler docs/contracts/agi-go-adversarial-matrix-v0.1.json");
    let matrix: AgiGoAdversarialMatrix = serde_json::from_str(&matrix_raw).expect(
        "docs/contracts/agi-go-adversarial-matrix-v0.1.json deve obedecer ao schema fechado",
    );
    let test_source = fs::read_to_string(
        root.join("crates/arkhe-os-core/tests/agi_go_f0_contract_parity_test.rs"),
    )
    .expect("falha ao ler crates/arkhe-os-core/tests/agi_go_f0_contract_parity_test.rs");

    validate_agi_go_f0_gates_cross_parity(&matrix, &test_source, &root).expect(
        "gates AGI-GO-B01..B18 na matriz SSOT devem manter paridade 1:1 e anti-test-name-drift",
    );

    // Caso negativo 1: drift de comando verificador entre verified_by_test e required_verification_command
    let mut drifted_cmd = matrix.clone();
    drifted_cmd.blockers[0].required_verification_command =
        "cargo test -p arkhe-os-core --test agi_go_f0_contract_parity_test --locked".to_string();
    let err_cmd = validate_agi_go_f0_gates_cross_parity(&drifted_cmd, &test_source, &root)
        .expect_err(
        "comando verificador genérico sem nome exato do teste em AGI-GO-B01 deve falhar fechado",
    );
    assert!(err_cmd.contains("drift de comando verificador"));

    // Caso negativo 2: anti-test-name-drift (nome de função #[test] inexistente)
    let mut missing_fn = matrix.clone();
    missing_fn.blockers[3].verified_by_test =
        "crates/arkhe-os-core/tests/agi_go_f0_contract_parity_test.rs::enforces_nonexistent_durable_execution_test"
            .to_string();
    missing_fn.blockers[3].required_verification_command =
        "cargo test -p arkhe-os-core --test agi_go_f0_contract_parity_test enforces_nonexistent_durable_execution_test --locked"
            .to_string();
    let err_missing_fn = validate_agi_go_f0_gates_cross_parity(&missing_fn, &test_source, &root)
        .expect_err("nome de teste inexistente em verified_by_test deve falhar fechado");
    assert!(err_missing_fn.contains("anti-test-name-drift"));

    // Caso negativo 3: contaminação de escopo (evidence/agi-go/ em required_artifacts de gate F0)
    let mut contaminated_f0 = matrix.clone();
    contaminated_f0.blockers[1]
        .required_artifacts
        .push("evidence/agi-go/t2-identity-lineage-binding-report.json".to_string());
    let err_scope = validate_agi_go_f0_gates_cross_parity(&contaminated_f0, &test_source, &root)
        .expect_err("evidência F2+ misturada em required_artifacts de gate F0 deve falhar fechado");
    assert!(err_scope.contains("contaminação de escopo"));

    // Caso negativo 4: artefato de especificação F0 inexistente em disco
    let mut missing_spec = matrix.clone();
    missing_spec.blockers[2]
        .required_artifacts
        .push("docs/contracts/AGI-GO-NONEXISTENT-999.schema.json".to_string());
    let err_missing_spec =
        validate_agi_go_f0_gates_cross_parity(&missing_spec, &test_source, &root)
            .expect_err("artefato de especificação F0 ausente em disco deve falhar fechado");
    assert!(err_missing_spec.contains("ausente ou vazio"));

    // Caso negativo 5: drift de required_evidence_artifact em gate pós-F0 (B06..B18)
    let mut drifted_post_f0 = matrix.clone();
    drifted_post_f0.blockers[5].required_evidence_artifact =
        "evidence/agi-go/other-unrelated-report.json".to_string();
    let err_post_f0 = validate_agi_go_f0_gates_cross_parity(&drifted_post_f0, &test_source, &root)
        .expect_err("required_evidence_artifact divergente em gate pós-F0 deve falhar fechado");
    assert!(err_post_f0.contains("drift de evidência pós-F0"));

    // Caso negativo 6: fechamento prematuro de gate F0
    let mut closed_f0 = matrix.clone();
    closed_f0.blockers[0].status = "CLOSED_VERIFIED".to_string();
    let err_closed = validate_agi_go_f0_gates_cross_parity(&closed_f0, &test_source, &root)
        .expect_err("fechamento prematuro de gate F0 deve falhar fechado");
    assert!(err_closed.contains("violação F0"));
}

const REQUIRED_CONSUMED_AOS_CONTRACTS: &[&str] = &[
    "AOS-AUTH-001",
    "AOS-EFFECT-001",
    "AOS-RECOVERY-001",
    "AOS-IDENTITY-BINDING-001",
    "AOS-RESOURCE-001",
];

const REQUIRED_ANCHORED_EXTRA_AOS_CONTRACTS: &[&str] =
    &["AOS-MEM-001", "AOS-PROVENANCE-001", "AOS-EGRESS-001"];

const EXPECTED_BUDGET_EXCEEDED_TARGET_STATES: &[&str] = &["QUARANTINED", "SUSPENDED"];

const EXPECTED_CONTAINMENT_SIGNAL_TARGET_STATES: &[&str] =
    &["SUSPENDED", "QUARANTINED", "REVOKED", "RETIRED"];

const AGI_GO_CONTRACT_SCHEMA_PATHS: &[&str] = &[
    "docs/contracts/AGI-GO-IDENTITY-LINEAGE-001.schema.json",
    "docs/contracts/AGI-GO-RESOURCE-GOVERNANCE-001.schema.json",
    "docs/contracts/AGI-GO-DURABLE-EXECUTION-001.schema.json",
    "docs/contracts/AGI-GO-CONTAINMENT-SIGNAL-001.schema.json",
    "docs/contracts/AGI-GO-CHANGE-APPROVAL-001.schema.json",
    "docs/contracts/AGI-GO-EVIDENCE-REPLAY-001.schema.json",
    "docs/contracts/AGI-GO-COGNITIVE-DELEGATION-001.schema.json",
    "docs/contracts/AGI-GO-MEMORY-UCF-BOUNDARY-001.schema.json",
];

const AGI_GO_EXPECTED_AOS_IDS: &[(&str, &str)] = &[
    (
        "AOS-AUTH-001",
        "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
    ),
    (
        "AOS-EFFECT-001",
        "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
    ),
    (
        "AOS-RECOVERY-001",
        "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json",
    ),
    (
        "AOS-IDENTITY-BINDING-001",
        "https://arkhe.computer/schemas/aos/v1/AOS-IDENTITY-BINDING-001.schema.json",
    ),
    (
        "AOS-RESOURCE-001",
        "https://arkhe.computer/schemas/aos/v1/AOS-RESOURCE-001.schema.json",
    ),
    (
        "AOS-INTENT-001",
        "https://arkhe.computer/schemas/aos/v1/AOS-INTENT-001.schema.json",
    ),
    (
        "AOS-MEM-001",
        "https://arkhe.computer/schemas/aos/v1/AOS-MEM-001.schema.json",
    ),
    (
        "AOS-PROVENANCE-001",
        "https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json",
    ),
    (
        "AOS-EGRESS-001",
        "https://arkhe.computer/schemas/aos/v1/AOS-EGRESS-001.schema.json",
    ),
];

fn collect_arkhe_schema_uri_refs(node: &Value, path: &str, out: &mut Vec<(String, String)>) {
    match node {
        Value::Object(map) => {
            for (k, v) in map {
                if path.is_empty() && k == "$id" {
                    continue;
                }
                let child = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                collect_arkhe_schema_uri_refs(v, &child, out);
            }
        }
        Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                let child = format!("{path}[{idx}]");
                collect_arkhe_schema_uri_refs(item, &child, out);
            }
        }
        Value::String(s) if s.starts_with("https://arkhe.") || s.starts_with("urn:arkhe:") => {
            out.push((path.to_string(), s.clone()));
        }
        _ => {}
    }
}

fn load_docs_contracts_id_registry(
    contracts_dir: &Path,
) -> Result<BTreeMap<String, (String, Value)>, String> {
    let entries = fs::read_dir(contracts_dir).map_err(|err| {
        format!(
            "falha ao ler diretório de contratos {}: {err}",
            contracts_dir.display()
        )
    })?;

    let mut schema_files: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let entry =
            entry.map_err(|err| format!("falha ao iterar diretório de contratos: {err}"))?;
        let path = entry.path();
        if path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.ends_with(".schema.json"))
        {
            schema_files.push(path);
        }
    }
    schema_files.sort();

    let mut registry: BTreeMap<String, (String, Value)> = BTreeMap::new();
    for path in schema_files {
        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("<desconhecido>")
            .to_string();
        let raw = fs::read_to_string(&path)
            .map_err(|err| format!("falha ao ler schema {}: {err}", path.display()))?;
        let schema: Value = serde_json::from_str(&raw)
            .map_err(|err| format!("JSON inválido em {}: {err}", path.display()))?;
        let Some(schema_id) = schema.get("$id").and_then(Value::as_str) else {
            return Err(format!("schema {file_name} não declara $id obrigatório"));
        };
        if schema_id.trim().is_empty() {
            return Err(format!("schema {file_name} declara $id vazio"));
        }
        if let Some((existing_file, _)) = registry.get(schema_id) {
            return Err(format!(
                "colisão de $id duplicado '{schema_id}' entre '{existing_file}' e '{file_name}'"
            ));
        }
        registry.insert(schema_id.to_string(), (file_name, schema));
    }

    Ok(registry)
}

fn validate_agi_go_cross_contract_parity_and_id_resolution(
    id_registry: &BTreeMap<String, (String, Value)>,
    agi_go_schemas: &BTreeMap<String, Value>,
    matrix: &AgiGoAdversarialMatrix,
    root: &Path,
) -> Result<(), String> {
    // 1. Verificar que os 9 contratos base AOS-* referenciados preservam seus $id canônicos.
    for (contract_name, expected_id) in AGI_GO_EXPECTED_AOS_IDS {
        if !id_registry.contains_key(*expected_id) {
            return Err(format!(
                "contrato base consumido {contract_name} ausente no registro local com $id '{expected_id}'"
            ));
        }
    }

    // 2. Verificar que os contratos AOS_CONSUMED e SSOT da matriz apontam para arquivos existentes e $id registrados.
    let logical_contract_ids: BTreeSet<&str> = matrix
        .contract_schemas
        .iter()
        .filter(|c| c.kind == "AGI_GO_LOGICAL")
        .map(|c| c.id.as_str())
        .collect();

    for entry in matrix
        .contract_schemas
        .iter()
        .filter(|c| c.kind == "AOS_CONSUMED" || c.status == "SPECIFIED")
    {
        let (rel_path, fragment) = match entry.schema_ref.split_once('#') {
            Some((path_part, frag)) => (path_part, Some(frag)),
            None => (entry.schema_ref.as_str(), None),
        };
        let full_path = root.join(rel_path);
        if !full_path.is_file() {
            return Err(format!(
                "schema_ref '{}' do contrato consumido '{}' não existe em disco",
                entry.schema_ref, entry.id
            ));
        }
        let raw = fs::read_to_string(&full_path)
            .map_err(|err| format!("falha ao ler {}: {err}", full_path.display()))?;
        let parsed: Value = serde_json::from_str(&raw)
            .map_err(|err| format!("JSON inválido em {}: {err}", full_path.display()))?;
        if let Some(pointer) = fragment {
            if parsed.pointer(pointer).is_none() {
                return Err(format!(
                    "fragmento '#{pointer}' em schema_ref '{}' do contrato '{}' não encontrado",
                    entry.schema_ref, entry.id
                ));
            }
        }
        let Some(actual_id) = parsed.get("$id").and_then(Value::as_str) else {
            return Err(format!(
                "contrato consumido '{}' em '{}' não declara $id",
                entry.id, entry.schema_ref
            ));
        };
        if !id_registry.contains_key(actual_id) {
            return Err(format!(
                "$id '{actual_id}' de '{}' não consta no registro local de schemas",
                entry.id
            ));
        }
    }

    // 3. Verificar travas epistêmicas globais na matriz adversarial.
    if matrix.epistemic_locks.implementation != "NOT_AUTHORIZED"
        || matrix.epistemic_locks.freeze != "NOT_AUTHORIZED"
        || matrix.epistemic_locks.go_runtime_files_permitted
    {
        return Err(
            "violação AGI-GO-I12: epistemic_locks na matriz adversarial deve manter implementation=NOT_AUTHORIZED, freeze=NOT_AUTHORIZED e go_runtime_files_permitted=false"
                .to_string(),
        );
    }

    // 4. Validar cada um dos 8 schemas AGI-GO-*: Draft 2020-12, $id, resolução de URIs, paridade interna e travas epistêmicas.
    for rel_path in AGI_GO_CONTRACT_SCHEMA_PATHS {
        let Some(schema) = agi_go_schemas.get(*rel_path) else {
            return Err(format!("schema AGI-GO obrigatório ausente: {rel_path}"));
        };

        if schema.get("$schema").and_then(Value::as_str)
            != Some("https://json-schema.org/draft/2020-12/schema")
        {
            return Err(format!(
                "{rel_path}: deve declarar $schema JSON Schema Draft 2020-12"
            ));
        }

        let Some(schema_id) = schema.get("$id").and_then(Value::as_str) else {
            return Err(format!("{rel_path}: $id obrigatório ausente"));
        };
        if !id_registry.contains_key(schema_id) {
            return Err(format!(
                "{rel_path}: próprio $id '{schema_id}' não resolvido no registro local"
            ));
        }

        assert_all_object_nodes_closed(schema, rel_path);

        let x_aos = schema
            .get("x-aos-contract")
            .and_then(Value::as_object)
            .ok_or_else(|| format!("{rel_path}: seção x-aos-contract ausente"))?;

        let Some(contract_id) = x_aos.get("contract_id").and_then(Value::as_str) else {
            return Err(format!(
                "{rel_path}: x-aos-contract.contract_id obrigatório ausente"
            ));
        };
        if !logical_contract_ids.contains(contract_id) {
            let covered = x_aos
                .get("covered_logical_contracts")
                .and_then(Value::as_array)
                .filter(|arr| !arr.is_empty())
                .ok_or_else(|| {
                    format!(
                        "{rel_path}: contract_id '{contract_id}' ausente em matrix.contract_schemas (AGI_GO_LOGICAL) e sem covered_logical_contracts"
                    )
                })?;
            for item in covered {
                let Some(covered_id) = item.as_str() else {
                    return Err(format!(
                        "{rel_path}: covered_logical_contracts contém entrada não textual"
                    ));
                };
                if !logical_contract_ids.contains(covered_id) {
                    return Err(format!(
                        "{rel_path}: covered_logical_contracts referencia '{covered_id}' ausente em matrix.contract_schemas (AGI_GO_LOGICAL)"
                    ));
                }
            }
        }

        // Trava epistêmica uniforme em x-aos-contract e properties.
        let epistemic_status = x_aos
            .get("epistemic_status")
            .and_then(Value::as_str)
            .unwrap_or("");
        if epistemic_status != "SPECIFIED" {
            return Err(format!(
                "{rel_path}: x-aos-contract.epistemic_status inválido '{epistemic_status}' (esperado SPECIFIED)"
            ));
        }
        if let Some(lock_val) = x_aos.get("implementation_lock") {
            if lock_val.as_str() != Some("NOT_AUTHORIZED") {
                return Err(format!(
                    "{rel_path}: x-aos-contract.implementation_lock deve permanecer NOT_AUTHORIZED"
                ));
            }
        }
        if let Some(go_auth) = x_aos.get("go_code_authorized") {
            if go_auth.as_bool() != Some(false) {
                return Err(format!(
                    "{rel_path}: x-aos-contract.go_code_authorized deve permanecer false"
                ));
            }
        }
        let substrate = x_aos.get("substrate").and_then(Value::as_str).unwrap_or("");
        if substrate != "ARKHE-OS / LINUX-KERNEL-SUBSTRATE" {
            return Err(format!(
                "{rel_path}: x-aos-contract.substrate inválido '{substrate}' (esperado 'ARKHE-OS / LINUX-KERNEL-SUBSTRATE')"
            ));
        }
        if let Some(prop_lock) = schema
            .pointer("/properties/implementation_lock/const")
            .and_then(Value::as_str)
        {
            if !matches!(
                prop_lock,
                "NOT_AUTHORIZED" | "IMPLEMENTATION_NOT_AUTHORIZED"
            ) {
                return Err(format!(
                    "{rel_path}: properties.implementation_lock.const inválido '{prop_lock}'"
                ));
            }
        }
        if let Some(prop_freeze) = schema
            .pointer("/properties/freeze_lock/const")
            .and_then(Value::as_str)
        {
            if !matches!(prop_freeze, "FREEZE_NOT_AUTHORIZED" | "NOT_AUTHORIZED") {
                return Err(format!(
                    "{rel_path}: properties.freeze_lock.const inválido '{prop_freeze}'"
                ));
            }
        }

        // Resolução fail-closed de TODAS as referências de URI Arkhe no schema.
        let mut uri_refs = Vec::new();
        collect_arkhe_schema_uri_refs(schema, "", &mut uri_refs);
        if uri_refs.is_empty() {
            return Err(format!(
                "{rel_path}: nenhuma referência imutável de contrato encontrada"
            ));
        }
        for (loc, uri) in &uri_refs {
            if !id_registry.contains_key(uri) {
                return Err(format!(
                    "{rel_path} ({loc}): referência de $id não resolvida '{uri}'"
                ));
            }
        }

        // Paridade interna: todo const em properties.immutable_contract_refs ou $defs.ImmutableContractRefs deve estar em x-aos-contract.immutable_contract_refs.
        let x_refs: BTreeSet<&str> = x_aos
            .get("immutable_contract_refs")
            .and_then(Value::as_object)
            .ok_or_else(|| format!("{rel_path}: x-aos-contract.immutable_contract_refs ausente"))?
            .values()
            .filter_map(Value::as_str)
            .collect();
        for (pointer, label) in [
            (
                "/properties/immutable_contract_refs/properties",
                "properties.immutable_contract_refs.properties",
            ),
            (
                "/$defs/ImmutableContractRefs/properties",
                "$defs.ImmutableContractRefs.properties",
            ),
        ] {
            if let Some(prop_refs) = schema.pointer(pointer).and_then(Value::as_object) {
                for (prop_key, prop_schema) in prop_refs {
                    let Some(const_uri) = prop_schema.get("const").and_then(Value::as_str) else {
                        return Err(format!(
                            "{rel_path}: {label}.{prop_key} deve declarar const"
                        ));
                    };
                    if !x_refs.contains(const_uri) {
                        return Err(format!(
                            "{rel_path}: divergência interna de immutable_contract_refs — '{prop_key}' ({label}) aponta para '{const_uri}', ausente em x-aos-contract.immutable_contract_refs"
                        ));
                    }
                }
            }
        }
    }

    // 5. SSOT consolidado em AGI-GO-RESOURCE-GOVERNANCE-001 (sem escopo diferido residual v0.2).
    let rg = agi_go_schemas
        .get("docs/contracts/AGI-GO-RESOURCE-GOVERNANCE-001.schema.json")
        .ok_or_else(|| "AGI-GO-RESOURCE-GOVERNANCE-001 ausente".to_string())?;
    if rg.pointer("/x-aos-contract/deferred_to_v0_2").is_some() {
        return Err(
            "AGI-GO-RESOURCE-GOVERNANCE-001 consolidado (SSOT) não pode conter deferred_to_v0_2 residual"
                .to_string(),
        );
    }
    if rg.get("x-superseded-by").is_some() {
        return Err(
            "AGI-GO-RESOURCE-GOVERNANCE-001 consolidado (SSOT) não pode conter x-superseded-by"
                .to_string(),
        );
    }

    // 6. SSOT consolidado em AGI-GO-DURABLE-EXECUTION-001 e cobertura bijetiva dos 16 EffectState de AOS-EFFECT-001.
    let de = agi_go_schemas
        .get("docs/contracts/AGI-GO-DURABLE-EXECUTION-001.schema.json")
        .ok_or_else(|| "AGI-GO-DURABLE-EXECUTION-001 ausente".to_string())?;
    if de.pointer("/x-aos-contract/deferred_to_v0_2").is_some() {
        return Err(
            "AGI-GO-DURABLE-EXECUTION-001 consolidado (SSOT) não pode conter deferred_to_v0_2 residual"
                .to_string(),
        );
    }
    if de.get("x-superseded-by").is_some() {
        return Err(
            "AGI-GO-DURABLE-EXECUTION-001 consolidado (SSOT) não pode conter x-superseded-by"
                .to_string(),
        );
    }

    let actual_ext_count = de
        .pointer("/x-state-models/external_operation_states_count")
        .and_then(Value::as_u64);
    if actual_ext_count != Some(13) {
        return Err(format!(
            "external_operation_states_count em AGI-GO-DURABLE-EXECUTION-001 ({actual_ext_count:?}) diverge do canônico (13)"
        ));
    }

    let (_, aos_effect_schema) = id_registry
        .get("https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json")
        .ok_or_else(|| "AOS-EFFECT-001 ausente no registro local".to_string())?;
    let canonical_effect_states: BTreeSet<&str> = aos_effect_schema
        .pointer("/$defs/EffectState/enum")
        .and_then(Value::as_array)
        .ok_or_else(|| "AOS-EFFECT-001 sem $defs.EffectState.enum".to_string())?
        .iter()
        .filter_map(Value::as_str)
        .collect();

    let declared_effect_count = de
        .pointer("/x-state-models/aos_effect_001_alignment/aos_effect_state_count")
        .and_then(Value::as_u64);
    if declared_effect_count != Some(canonical_effect_states.len() as u64) {
        return Err(format!(
            "aos_effect_state_count ({declared_effect_count:?}) diverge da contagem canônica de AOS-EFFECT-001 ({})",
            canonical_effect_states.len()
        ));
    }

    let ext_states: BTreeSet<&str> = de
        .pointer("/x-state-models/external_operation_states")
        .and_then(Value::as_array)
        .ok_or_else(|| "AGI-GO-DURABLE-EXECUTION-001 sem external_operation_states".to_string())?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let corr_table = de
        .pointer("/x-state-models/aos_effect_001_alignment/correspondence_table")
        .and_then(Value::as_object)
        .ok_or_else(|| "AGI-GO-DURABLE-EXECUTION-001 sem correspondence_table".to_string())?;
    let corr_keys: BTreeSet<&str> = corr_table.keys().map(String::as_str).collect();
    if corr_keys != ext_states {
        return Err(format!(
            "chaves de correspondence_table ({corr_keys:?}) divergem de external_operation_states ({ext_states:?})"
        ));
    }

    let mut seen_effect_states: BTreeSet<&str> = BTreeSet::new();
    for (ext_state, mapped_arr) in corr_table {
        let Some(items) = mapped_arr.as_array() else {
            return Err(format!(
                "correspondence_table[{ext_state}] deve ser uma lista de EffectState"
            ));
        };
        if items.is_empty() {
            return Err(format!(
                "correspondence_table[{ext_state}] não pode estar vazia"
            ));
        }
        for item in items {
            let Some(eff_state) = item.as_str() else {
                return Err(format!(
                    "correspondence_table[{ext_state}] contém entrada não textual"
                ));
            };
            if !canonical_effect_states.contains(eff_state) {
                return Err(format!(
                    "correspondence_table[{ext_state}] referencia EffectState desconhecido '{eff_state}' fora de AOS-EFFECT-001"
                ));
            }
            if !seen_effect_states.insert(eff_state) {
                return Err(format!(
                    "EffectState '{eff_state}' mapeado em duplicidade na correspondence_table"
                ));
            }
        }
    }

    if seen_effect_states != canonical_effect_states {
        let missing: Vec<&str> = canonical_effect_states
            .difference(&seen_effect_states)
            .copied()
            .collect();
        return Err(format!(
            "correspondence_table não cobre todos os 16 EffectState de AOS-EFFECT-001; ausentes: {missing:?}"
        ));
    }

    // 7. Paridade 1:1 de AGI-GO-EVIDENCE-REPLAY-001 (properties.epistemic_label.enum == matrix.epistemic_ladder)
    //    e integridade do mapeamento explícito somente-leitura AGI.go <-> AACA (u9d5cRrs1Gw).
    let er = agi_go_schemas
        .get("docs/contracts/AGI-GO-EVIDENCE-REPLAY-001.schema.json")
        .ok_or_else(|| "AGI-GO-EVIDENCE-REPLAY-001 ausente".to_string())?;
    validate_evidence_replay_epistemic_ladder_and_aaca_mapping(er, &matrix.epistemic_ladder)?;

    let baseline_path = root.join(&matrix.normative_document_path);
    let baseline_doc = fs::read_to_string(&baseline_path).map_err(|err| {
        format!(
            "falha ao ler baseline normativo '{}': {err}",
            baseline_path.display()
        )
    })?;
    for required_marker in [
        "aaca_epistemic_mapping",
        "u9d5cRrs1Gw",
        "NOT_STARTED",
        "DECLARED_ONLY",
        "STATIC_VERIFIED",
        "TESTED_PASS",
        "HOMOLOGATED",
    ] {
        if !baseline_doc.contains(required_marker) {
            return Err(format!(
                "baseline '{}' deve documentar marcador obrigatório '{required_marker}' do mapeamento somente-leitura AGI.go <-> AACA",
                matrix.normative_document_path
            ));
        }
    }

    Ok(())
}

fn validate_evidence_replay_epistemic_ladder_and_aaca_mapping(
    schema: &Value,
    expected_ladder: &[String],
) -> Result<(), String> {
    let actual_enum = extract_string_array(
        schema,
        "/properties/epistemic_label/enum",
        "AGI-GO-EVIDENCE-REPLAY-001.schema.json",
    )?;
    if actual_enum != expected_ladder {
        return Err(format!(
            "AGI-GO-EVIDENCE-REPLAY-001: divergência em properties.epistemic_label.enum — esperado {expected_ladder:?} (matrix.epistemic_ladder), obtido {actual_enum:?}"
        ));
    }

    let mapping = schema
        .pointer("/x-aos-contract/aaca_epistemic_mapping")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            "AGI-GO-EVIDENCE-REPLAY-001: x-aos-contract.aaca_epistemic_mapping ausente".to_string()
        })?;

    if mapping.get("target_system").and_then(Value::as_str) != Some("AACA") {
        return Err(
            "AGI-GO-EVIDENCE-REPLAY-001: aaca_epistemic_mapping.target_system deve ser 'AACA'"
                .to_string(),
        );
    }
    if mapping.get("target_loop_id").and_then(Value::as_str) != Some("u9d5cRrs1Gw") {
        return Err(
            "AGI-GO-EVIDENCE-REPLAY-001: aaca_epistemic_mapping.target_loop_id deve ser 'u9d5cRrs1Gw'"
                .to_string(),
        );
    }
    if mapping.get("mode").and_then(Value::as_str) != Some("READ_ONLY") {
        return Err(
            "AGI-GO-EVIDENCE-REPLAY-001: aaca_epistemic_mapping.mode deve permanecer 'READ_ONLY'"
                .to_string(),
        );
    }
    if mapping
        .get("auto_homologation_allowed")
        .and_then(Value::as_bool)
        != Some(false)
    {
        return Err(
            "AGI-GO-EVIDENCE-REPLAY-001: aaca_epistemic_mapping.auto_homologation_allowed deve permanecer false"
                .to_string(),
        );
    }
    let sep_rule = mapping
        .get("vocabulary_separation_rule")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    if sep_rule.is_empty() {
        return Err(
            "AGI-GO-EVIDENCE-REPLAY-001: aaca_epistemic_mapping.vocabulary_separation_rule não pode ser vazio"
                .to_string(),
        );
    }

    let aaca_states = extract_string_array(
        schema,
        "/x-aos-contract/aaca_epistemic_mapping/aaca_states",
        "AGI-GO-EVIDENCE-REPLAY-001.schema.json",
    )?;
    let aaca_states_ref: Vec<&str> = aaca_states.iter().map(String::as_str).collect();
    if aaca_states_ref.as_slice() != CANONICAL_AACA_STATES {
        return Err(format!(
            "AGI-GO-EVIDENCE-REPLAY-001: aaca_epistemic_mapping.aaca_states divergente — esperado {CANONICAL_AACA_STATES:?}, obtido {aaca_states_ref:?}"
        ));
    }

    let non_prog = extract_string_array(
        schema,
        "/x-aos-contract/aaca_epistemic_mapping/non_progressive_aaca_states",
        "AGI-GO-EVIDENCE-REPLAY-001.schema.json",
    )?;
    let non_prog_ref: Vec<&str> = non_prog.iter().map(String::as_str).collect();
    if non_prog_ref.as_slice() != CANONICAL_AACA_NON_PROGRESSIVE_STATES {
        return Err(format!(
            "AGI-GO-EVIDENCE-REPLAY-001: aaca_epistemic_mapping.non_progressive_aaca_states divergente — esperado {CANONICAL_AACA_NON_PROGRESSIVE_STATES:?}, obtido {non_prog_ref:?}"
        ));
    }

    let corr_table = mapping
        .get("correspondence_table")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            "AGI-GO-EVIDENCE-REPLAY-001: aaca_epistemic_mapping.correspondence_table ausente"
                .to_string()
        })?;
    let expected_keys: BTreeSet<&str> = expected_ladder.iter().map(String::as_str).collect();
    let actual_keys: BTreeSet<&str> = corr_table.keys().map(String::as_str).collect();
    if actual_keys != expected_keys {
        return Err(format!(
            "AGI-GO-EVIDENCE-REPLAY-001: chaves de aaca_epistemic_mapping.correspondence_table ({actual_keys:?}) divergem de matrix.epistemic_ladder ({expected_keys:?})"
        ));
    }

    let canonical_aaca_set: BTreeSet<&str> = CANONICAL_AACA_STATES.iter().copied().collect();
    let non_prog_set: BTreeSet<&str> = CANONICAL_AACA_NON_PROGRESSIVE_STATES
        .iter()
        .copied()
        .collect();
    let mut covered_progressive: BTreeSet<&str> = BTreeSet::new();

    for (agi_state, mapped_val) in corr_table {
        let Some(items) = mapped_val.as_array() else {
            return Err(format!(
                "AGI-GO-EVIDENCE-REPLAY-001: correspondence_table[{agi_state}] deve ser uma lista de estados AACA"
            ));
        };
        if items.is_empty() {
            return Err(format!(
                "AGI-GO-EVIDENCE-REPLAY-001: correspondence_table[{agi_state}] não pode estar vazia"
            ));
        }
        let mut seen_in_entry: BTreeSet<&str> = BTreeSet::new();
        for item in items {
            let Some(aaca_state) = item.as_str() else {
                return Err(format!(
                    "AGI-GO-EVIDENCE-REPLAY-001: correspondence_table[{agi_state}] contém entrada não textual"
                ));
            };
            if !canonical_aaca_set.contains(aaca_state) {
                return Err(format!(
                    "AGI-GO-EVIDENCE-REPLAY-001: correspondence_table[{agi_state}] referencia estado AACA desconhecido '{aaca_state}'"
                ));
            }
            if non_prog_set.contains(aaca_state) {
                return Err(format!(
                    "AGI-GO-EVIDENCE-REPLAY-001: estado AACA não-progressivo '{aaca_state}' não pode constar como alvo de promoção em correspondence_table[{agi_state}]"
                ));
            }
            if !seen_in_entry.insert(aaca_state) {
                return Err(format!(
                    "AGI-GO-EVIDENCE-REPLAY-001: estado AACA duplicado '{aaca_state}' em correspondence_table[{agi_state}]"
                ));
            }
            if aaca_state == "HOMOLOGATED" && agi_state != "INDEPENDENTLY_REPRODUCED" {
                return Err(format!(
                    "AGI-GO-EVIDENCE-REPLAY-001: violação epistêmica — estado AACA 'HOMOLOGATED' é exclusivo de 'INDEPENDENTLY_REPRODUCED' (encontrado em '{agi_state}')"
                ));
            }
            covered_progressive.insert(aaca_state);
        }
    }

    let repro_mapped: Vec<&str> = corr_table
        .get("INDEPENDENTLY_REPRODUCED")
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    if repro_mapped != ["HOMOLOGATED"] {
        return Err(format!(
            "AGI-GO-EVIDENCE-REPLAY-001: correspondence_table[INDEPENDENTLY_REPRODUCED] deve mapear exclusivamente para [\"HOMOLOGATED\"] (obtido {repro_mapped:?})"
        ));
    }

    let expected_progressive: BTreeSet<&str> =
        CANONICAL_AACA_PROGRESSIVE_STATES.iter().copied().collect();
    if covered_progressive != expected_progressive {
        return Err(format!(
            "AGI-GO-EVIDENCE-REPLAY-001: correspondence_table deve cobrir todos os estados progressivos AACA ({expected_progressive:?}), obtido {covered_progressive:?}"
        ));
    }

    Ok(())
}

fn load_all_agi_go_schemas(contracts_dir: &Path) -> Result<BTreeMap<String, Value>, String> {
    let entries = fs::read_dir(contracts_dir).map_err(|err| {
        format!(
            "falha ao listar diretório de contratos '{}': {err}",
            contracts_dir.display()
        )
    })?;
    let mut schemas = BTreeMap::new();
    for entry in entries {
        let entry = entry.map_err(|err| format!("falha ao ler entrada de diretório: {err}"))?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with("AGI-GO-") && name.ends_with(".schema.json") {
            let raw = fs::read_to_string(&path)
                .map_err(|err| format!("falha ao ler schema AGI-GO '{}': {err}", path.display()))?;
            let parsed: Value = serde_json::from_str(&raw).map_err(|err| {
                format!(
                    "schema AGI-GO '{}' não é JSON válido: {err}",
                    path.display()
                )
            })?;
            schemas.insert(name.to_string(), parsed);
        }
    }
    if schemas.len() < 8 {
        return Err(format!(
            "esperados ao menos 8 schemas docs/contracts/AGI-GO-*.schema.json, encontrados {}",
            schemas.len()
        ));
    }
    Ok(schemas)
}

fn validate_unique_agi_go_contract_ids(schemas: &BTreeMap<String, Value>) -> Result<(), String> {
    let mut owners: BTreeMap<String, String> = BTreeMap::new();
    for (filename, schema) in schemas {
        let mut declared_ids: BTreeSet<String> = BTreeSet::new();
        if let Some(root_cid) = schema
            .pointer("/x-aos-contract/contract_id")
            .and_then(Value::as_str)
        {
            declared_ids.insert(root_cid.to_string());
        }
        if let Some(covered) = schema
            .pointer("/x-aos-contract/covered_logical_contracts")
            .and_then(Value::as_array)
        {
            for item in covered {
                if let Some(cid) = item.as_str() {
                    declared_ids.insert(cid.to_string());
                }
            }
        }
        if let Some(prop_cid) = schema
            .pointer("/properties/contract_id/const")
            .and_then(Value::as_str)
        {
            declared_ids.insert(prop_cid.to_string());
        }
        if let Some(defs) = schema.get("$defs").and_then(Value::as_object) {
            for def_schema in defs.values() {
                if let Some(def_cid) = def_schema
                    .pointer("/properties/contract_id/const")
                    .and_then(Value::as_str)
                {
                    declared_ids.insert(def_cid.to_string());
                }
            }
        }

        if declared_ids.is_empty() {
            return Err(format!(
                "{filename}: nenhum contract_id declarado em x-aos-contract ou properties"
            ));
        }

        for cid in declared_ids {
            if let Some(prev_owner) = owners.insert(cid.clone(), filename.clone()) {
                return Err(format!(
                    "violação SSOT: contract_id duplicado '{cid}' definido simultaneamente em '{prev_owner}' e '{filename}'"
                ));
            }
        }
    }
    Ok(())
}

fn load_contract_ids_by_filename(contracts_dir: &Path) -> Result<BTreeMap<String, String>, String> {
    let entries = fs::read_dir(contracts_dir).map_err(|err| {
        format!(
            "falha ao listar diretório de contratos '{}': {err}",
            contracts_dir.display()
        )
    })?;
    let mut ids = BTreeMap::new();
    for entry in entries {
        let entry = entry.map_err(|err| format!("falha ao ler entrada de diretório: {err}"))?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.ends_with(".schema.json") {
            continue;
        }
        let raw = fs::read_to_string(&path)
            .map_err(|err| format!("falha ao ler schema '{}': {err}", path.display()))?;
        let parsed: Value = serde_json::from_str(&raw)
            .map_err(|err| format!("schema '{}' não é JSON válido: {err}", path.display()))?;
        if let Some(id) = parsed.get("$id").and_then(Value::as_str) {
            ids.insert(name.to_string(), id.to_string());
        }
    }
    for contract_id in REQUIRED_CONSUMED_AOS_CONTRACTS {
        let filename = format!("{contract_id}.schema.json");
        if !ids.contains_key(&filename) {
            return Err(format!(
                "contrato base obrigatório '{filename}' ausente ou sem $id em '{}'",
                contracts_dir.display()
            ));
        }
    }
    Ok(ids)
}

fn resolve_target_schema_filename(ref_key: &str) -> Result<&'static str, String> {
    match ref_key {
        "AOS-AUTH-001" | "auth_contract_id" => Ok("AOS-AUTH-001.schema.json"),
        "AOS-EFFECT-001" | "effect_contract_id" => Ok("AOS-EFFECT-001.schema.json"),
        "AOS-RECOVERY-001" | "recovery_contract_id" => Ok("AOS-RECOVERY-001.schema.json"),
        "AOS-IDENTITY-BINDING-001" | "identity_binding_contract_id" => {
            Ok("AOS-IDENTITY-BINDING-001.schema.json")
        }
        "AOS-RESOURCE-001" | "resource_contract_id" => Ok("AOS-RESOURCE-001.schema.json"),
        "AOS-INTENT-001" | "intent_contract_id" => Ok("AOS-INTENT-001.schema.json"),
        "AOS-MEM-001" | "mem_contract_id" => Ok("AOS-MEM-001.schema.json"),
        "AOS-PROVENANCE-001" | "provenance_contract_id" => Ok("AOS-PROVENANCE-001.schema.json"),
        "AOS-EGRESS-001" | "egress_contract_id" => Ok("AOS-EGRESS-001.schema.json"),
        other => Err(format!(
            "chave não mapeada em immutable_contract_refs: '{other}' (fail-closed)"
        )),
    }
}

fn validate_agi_go_immutable_contract_refs(
    schemas: &BTreeMap<String, Value>,
    canonical_ids: &BTreeMap<String, String>,
) -> Result<(), String> {
    for (schema_file, schema) in schemas {
        let mut checked_meta_refs = 0usize;
        let mut checked_payload_refs = 0usize;

        if let Some(meta_refs) = schema
            .pointer("/x-aos-contract/immutable_contract_refs")
            .and_then(Value::as_object)
        {
            for (ref_key, ref_val) in meta_refs {
                let actual_uri = ref_val.as_str().ok_or_else(|| {
                    format!(
                        "{schema_file}: x-aos-contract.immutable_contract_refs.{ref_key} deve ser string"
                    )
                })?;
                if !ref_key.starts_with("AOS-") {
                    return Err(format!(
                        "{schema_file}: chave não canônica '{ref_key}' em x-aos-contract.immutable_contract_refs (esperado formato canônico AOS-*)"
                    ));
                }
                let target_file = format!("{ref_key}.schema.json");
                let expected_uri = canonical_ids.get(&target_file).ok_or_else(|| {
                    format!(
                        "{schema_file}: chave '{ref_key}' em x-aos-contract.immutable_contract_refs não corresponde a docs/contracts/{target_file} com $id canônico"
                    )
                })?;
                if actual_uri != expected_uri {
                    return Err(format!(
                        "{schema_file}: divergência de $id em x-aos-contract.immutable_contract_refs.{ref_key}: esperado '{expected_uri}', encontrado '{actual_uri}'"
                    ));
                }
                checked_meta_refs += 1;
            }
        }

        for (pointer, label) in [
            (
                "/properties/immutable_contract_refs/properties",
                "properties.immutable_contract_refs",
            ),
            (
                "/$defs/ImmutableContractRefs/properties",
                "$defs.ImmutableContractRefs",
            ),
        ] {
            if let Some(prop_refs) = schema.pointer(pointer).and_then(Value::as_object) {
                for (ref_key, prop_schema) in prop_refs {
                    let actual_uri = prop_schema
                        .get("const")
                        .and_then(Value::as_str)
                        .ok_or_else(|| {
                            format!(
                                "{schema_file}: {label}.properties.{ref_key} deve declarar const string"
                            )
                        })?;
                    let target_file = resolve_target_schema_filename(ref_key)?;
                    let expected_uri = canonical_ids.get(target_file).ok_or_else(|| {
                        format!(
                            "{schema_file}: arquivo referenciado '{target_file}' sem $id canônico"
                        )
                    })?;
                    if actual_uri != expected_uri {
                        return Err(format!(
                            "{schema_file}: divergência de $id em {label}.{ref_key}: esperado '{expected_uri}', encontrado '{actual_uri}'"
                        ));
                    }
                    checked_payload_refs += 1;
                }
            }
        }

        if checked_meta_refs == 0 || checked_payload_refs == 0 {
            return Err(format!(
                "{schema_file}: referências imutáveis incompletas em immutable_contract_refs (meta={checked_meta_refs}, payload={checked_payload_refs})"
            ));
        }
    }
    Ok(())
}

fn extract_string_array(schema: &Value, pointer: &str, ctx: &str) -> Result<Vec<String>, String> {
    let arr = schema
        .pointer(pointer)
        .and_then(Value::as_array)
        .ok_or_else(|| format!("{ctx}: array ausente em '{pointer}'"))?;
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let s = item
            .as_str()
            .ok_or_else(|| format!("{ctx}: item [{idx}] em '{pointer}' deve ser string"))?;
        out.push(s.to_string());
    }
    Ok(out)
}

fn validate_agi_go_cross_contract_enum_parity(
    matrix: &AgiGoAdversarialMatrix,
    schemas: &BTreeMap<String, Value>,
    contracts_dir: &Path,
) -> Result<(), String> {
    if matrix.contract_schemas.len() != 18 {
        return Err(format!(
            "matriz adversarial deve declarar exatamente 18 contract_schemas, encontrados {}",
            matrix.contract_schemas.len()
        ));
    }
    for aos_id in REQUIRED_CONSUMED_AOS_CONTRACTS {
        let entry = matrix
            .contract_schemas
            .iter()
            .find(|c| c.id == *aos_id)
            .ok_or_else(|| {
                format!("matriz adversarial sem contrato consumido obrigatório '{aos_id}'")
            })?;
        let expected_rel = format!("docs/contracts/{aos_id}.schema.json");
        if entry.schema_ref != expected_rel {
            return Err(format!(
                "matriz adversarial: schema_ref de '{aos_id}' esperado '{expected_rel}', encontrado '{}'",
                entry.schema_ref
            ));
        }
        if !contracts_dir
            .join(format!("{aos_id}.schema.json"))
            .is_file()
        {
            return Err(format!(
                "arquivo referenciado pela matriz ausente em docs/contracts/: '{aos_id}.schema.json'"
            ));
        }
    }

    let durable = schemas
        .get("AGI-GO-DURABLE-EXECUTION-001.schema.json")
        .ok_or_else(|| "schema AGI-GO-DURABLE-EXECUTION-001.schema.json ausente".to_string())?;
    let durable_meta = extract_string_array(
        durable,
        "/x-state-models/logical_contracts",
        "AGI-GO-DURABLE-EXECUTION-001.schema.json",
    )?;
    let durable_prop = extract_string_array(
        durable,
        "/properties/envelope/properties/logical_contract/enum",
        "AGI-GO-DURABLE-EXECUTION-001.schema.json",
    )?;
    if durable_meta != durable_prop {
        return Err(
            "AGI-GO-DURABLE-EXECUTION-001: divergência entre x-state-models.logical_contracts e envelope.logical_contract.enum"
                .to_string(),
        );
    }
    let durable_set: BTreeSet<&str> = durable_prop.iter().map(String::as_str).collect();
    if durable_prop.len() != 18 || durable_set.len() != 18 {
        return Err(format!(
            "AGI-GO-DURABLE-EXECUTION-001 deve declarar exatamente 18 logical_contracts únicos, encontrados {}",
            durable_set.len()
        ));
    }
    let matrix_msg_set: BTreeSet<&str> = matrix
        .logical_message_contracts
        .iter()
        .map(String::as_str)
        .collect();
    if matrix.logical_message_contracts.len() != 18 || matrix_msg_set != durable_set {
        return Err(
            "divergência entre matrix.logical_message_contracts e o enum de 18 contratos em AGI-GO-DURABLE-EXECUTION-001.schema.json"
                .to_string(),
        );
    }

    let identity_lineage = schemas
        .get("AGI-GO-IDENTITY-LINEAGE-001.schema.json")
        .ok_or_else(|| "schema AGI-GO-IDENTITY-LINEAGE-001.schema.json ausente".to_string())?;
    let identity_meta = extract_string_array(
        identity_lineage,
        "/x-aos-contract/logical_contracts",
        "AGI-GO-IDENTITY-LINEAGE-001.schema.json",
    )?;
    let identity_prop = extract_string_array(
        identity_lineage,
        "/properties/logical_contract/enum",
        "AGI-GO-IDENTITY-LINEAGE-001.schema.json",
    )?;
    if identity_meta != identity_prop {
        return Err(
            "AGI-GO-IDENTITY-LINEAGE-001: divergência entre x-aos-contract.logical_contracts e properties.logical_contract.enum"
                .to_string(),
        );
    }
    if identity_prop.is_empty() {
        return Err(
            "AGI-GO-IDENTITY-LINEAGE-001: logical_contracts não pode ser vazio".to_string(),
        );
    }
    for contract in &identity_prop {
        let c = contract.as_str();
        if !durable_set.contains(c) {
            return Err(format!(
                "AGI-GO-IDENTITY-LINEAGE-001: enum divergente '{c}' fora do conjunto canônico de 18 contratos de AGI-GO-DURABLE-EXECUTION-001"
            ));
        }
    }

    let lifecycle_states = extract_string_array(
        identity_lineage,
        "/properties/agent_lifecycle_state/enum",
        "AGI-GO-IDENTITY-LINEAGE-001.schema.json",
    )?;
    let lifecycle_set: BTreeSet<&str> = lifecycle_states.iter().map(String::as_str).collect();

    let resource = schemas
        .get("AGI-GO-RESOURCE-GOVERNANCE-001.schema.json")
        .ok_or_else(|| "schema AGI-GO-RESOURCE-GOVERNANCE-001.schema.json ausente".to_string())?;
    let emit_event = resource
        .pointer("/properties/on_budget_exceeded/properties/emit_event/const")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            "AGI-GO-RESOURCE-GOVERNANCE-001: on_budget_exceeded.emit_event.const ausente"
                .to_string()
        })?;
    if emit_event != "CONTAINMENT_REQUEST" {
        return Err(format!(
            "AGI-GO-RESOURCE-GOVERNANCE-001: on_budget_exceeded.emit_event deve ser 'CONTAINMENT_REQUEST', encontrado '{emit_event}'"
        ));
    }
    if !durable_set.contains(emit_event) {
        return Err(format!(
            "AGI-GO-RESOURCE-GOVERNANCE-001: emit_event '{emit_event}' ausente do catálogo canônico de 18 contratos de AGI-GO-DURABLE-EXECUTION-001"
        ));
    }
    let fail_closed = resource
        .pointer("/properties/on_budget_exceeded/properties/fail_closed/const")
        .and_then(Value::as_bool);
    if fail_closed != Some(true) {
        return Err(
            "AGI-GO-RESOURCE-GOVERNANCE-001: on_budget_exceeded.fail_closed.const deve ser true"
                .to_string(),
        );
    }
    let budget_target_states = extract_string_array(
        resource,
        "/properties/on_budget_exceeded/properties/target_state/enum",
        "AGI-GO-RESOURCE-GOVERNANCE-001.schema.json",
    )?;
    let expected_targets: BTreeSet<&str> = EXPECTED_BUDGET_EXCEEDED_TARGET_STATES
        .iter()
        .copied()
        .collect();
    if budget_target_states.is_empty() {
        return Err(
            "AGI-GO-RESOURCE-GOVERNANCE-001: on_budget_exceeded.target_state.enum não pode ser vazio"
                .to_string(),
        );
    }
    for state in &budget_target_states {
        let s = state.as_str();
        if !lifecycle_set.contains(s) || !expected_targets.contains(s) {
            return Err(format!(
                "AGI-GO-RESOURCE-GOVERNANCE-001: estado divergente '{s}' em on_budget_exceeded.target_state (deve ser subconjunto estrito de contenção em AGI-GO-IDENTITY-LINEAGE-001)"
            ));
        }
    }

    let containment = schemas
        .get("AGI-GO-CONTAINMENT-SIGNAL-001.schema.json")
        .ok_or_else(|| "schema AGI-GO-CONTAINMENT-SIGNAL-001.schema.json ausente".to_string())?;
    let containment_meta = extract_string_array(
        containment,
        "/x-aos-contract/logical_contracts",
        "AGI-GO-CONTAINMENT-SIGNAL-001.schema.json",
    )?;
    let containment_prop_const = containment
        .pointer("/properties/logical_contract/const")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            "AGI-GO-CONTAINMENT-SIGNAL-001: properties.logical_contract.const ausente".to_string()
        })?;
    if containment_meta != vec![containment_prop_const.to_string()]
        || containment_prop_const != "CONTAINMENT_REQUEST"
    {
        return Err(format!(
            "AGI-GO-CONTAINMENT-SIGNAL-001: logical_contract divergente (meta={containment_meta:?}, const='{containment_prop_const}')"
        ));
    }
    if !durable_set.contains(containment_prop_const) {
        return Err(format!(
            "AGI-GO-CONTAINMENT-SIGNAL-001: logical_contract '{containment_prop_const}' ausente do catálogo canônico de 18 contratos de AGI-GO-DURABLE-EXECUTION-001"
        ));
    }
    let containment_target_states = extract_string_array(
        containment,
        "/properties/target_agent_state/enum",
        "AGI-GO-CONTAINMENT-SIGNAL-001.schema.json",
    )?;
    let expected_containment_targets: BTreeSet<&str> = EXPECTED_CONTAINMENT_SIGNAL_TARGET_STATES
        .iter()
        .copied()
        .collect();
    if containment_target_states.is_empty() {
        return Err(
            "AGI-GO-CONTAINMENT-SIGNAL-001: target_agent_state.enum não pode ser vazio".to_string(),
        );
    }
    for state in &containment_target_states {
        let s = state.as_str();
        if !lifecycle_set.contains(s) || !expected_containment_targets.contains(s) {
            return Err(format!(
                "AGI-GO-CONTAINMENT-SIGNAL-001: estado divergente '{s}' em target_agent_state (deve ser subconjunto estrito de contenção/encerramento em AGI-GO-IDENTITY-LINEAGE-001)"
            ));
        }
    }

    let change_approval = schemas
        .get("AGI-GO-CHANGE-APPROVAL-001.schema.json")
        .ok_or_else(|| "schema AGI-GO-CHANGE-APPROVAL-001.schema.json ausente".to_string())?;
    let change_meta = extract_string_array(
        change_approval,
        "/x-aos-contract/logical_contracts",
        "AGI-GO-CHANGE-APPROVAL-001.schema.json",
    )?;
    let change_prop = extract_string_array(
        change_approval,
        "/properties/logical_contract/enum",
        "AGI-GO-CHANGE-APPROVAL-001.schema.json",
    )?;
    if change_meta != change_prop {
        return Err(
            "AGI-GO-CHANGE-APPROVAL-001: divergência entre x-aos-contract.logical_contracts e properties.logical_contract.enum"
                .to_string(),
        );
    }
    if change_prop.is_empty() {
        return Err("AGI-GO-CHANGE-APPROVAL-001: logical_contracts não pode ser vazio".to_string());
    }
    for contract in &change_prop {
        let c = contract.as_str();
        if !durable_set.contains(c) {
            return Err(format!(
                "AGI-GO-CHANGE-APPROVAL-001: enum divergente '{c}' fora do catálogo canônico de 18 contratos de AGI-GO-DURABLE-EXECUTION-001"
            ));
        }
    }

    let evidence_replay = schemas
        .get("AGI-GO-EVIDENCE-REPLAY-001.schema.json")
        .ok_or_else(|| "schema AGI-GO-EVIDENCE-REPLAY-001.schema.json ausente".to_string())?;
    let evidence_meta = extract_string_array(
        evidence_replay,
        "/x-aos-contract/logical_contracts",
        "AGI-GO-EVIDENCE-REPLAY-001.schema.json",
    )?;
    let evidence_prop = extract_string_array(
        evidence_replay,
        "/properties/logical_contract/enum",
        "AGI-GO-EVIDENCE-REPLAY-001.schema.json",
    )?;
    if evidence_meta != evidence_prop {
        return Err(
            "AGI-GO-EVIDENCE-REPLAY-001: divergência entre x-aos-contract.logical_contracts e properties.logical_contract.enum"
                .to_string(),
        );
    }
    if evidence_prop.is_empty() {
        return Err("AGI-GO-EVIDENCE-REPLAY-001: logical_contracts não pode ser vazio".to_string());
    }
    for contract in &evidence_prop {
        let c = contract.as_str();
        if !durable_set.contains(c) {
            return Err(format!(
                "AGI-GO-EVIDENCE-REPLAY-001: enum divergente '{c}' fora do catálogo canônico de 18 contratos de AGI-GO-DURABLE-EXECUTION-001"
            ));
        }
    }
    validate_evidence_replay_epistemic_ladder_and_aaca_mapping(
        evidence_replay,
        &matrix.epistemic_ladder,
    )?;

    for (schema_file, variant_defs) in [
        (
            "AGI-GO-COGNITIVE-DELEGATION-001.schema.json",
            &[
                "DelegationAttenuation",
                "CognitiveIsolation",
                "AbstentionCalibration",
            ][..],
        ),
        (
            "AGI-GO-MEMORY-UCF-BOUNDARY-001.schema.json",
            &[
                "ContextIsolation",
                "MemoryProvenance",
                "ToolMediation",
                "EgressControl",
            ][..],
        ),
    ] {
        let consolidated = schemas
            .get(schema_file)
            .ok_or_else(|| format!("schema {schema_file} ausente"))?;
        let meta_contracts = extract_string_array(
            consolidated,
            "/x-aos-contract/logical_contracts",
            schema_file,
        )?;
        if meta_contracts.is_empty() {
            return Err(format!(
                "{schema_file}: x-aos-contract.logical_contracts não pode ser vazio"
            ));
        }
        let mut meta_set: BTreeSet<&str> = BTreeSet::new();
        for contract in &meta_contracts {
            let c = contract.as_str();
            if !durable_set.contains(c) {
                return Err(format!(
                    "{schema_file}: enum divergente '{c}' em x-aos-contract.logical_contracts fora do catálogo canônico de 18 contratos de AGI-GO-DURABLE-EXECUTION-001"
                ));
            }
            if !meta_set.insert(c) {
                return Err(format!(
                    "{schema_file}: entrada duplicada '{c}' em x-aos-contract.logical_contracts"
                ));
            }
        }

        let mut defs_union: BTreeSet<String> = BTreeSet::new();
        for variant in variant_defs {
            let pointer = format!("/$defs/{variant}/properties/logical_contract/enum");
            let variant_enum = extract_string_array(consolidated, &pointer, schema_file)?;
            if variant_enum.is_empty() {
                return Err(format!(
                    "{schema_file}: $defs.{variant}.properties.logical_contract.enum não pode ser vazio"
                ));
            }
            for contract in &variant_enum {
                let c = contract.as_str();
                if !durable_set.contains(c) {
                    return Err(format!(
                        "{schema_file}: enum divergente '{c}' em $defs.{variant}.properties.logical_contract.enum fora do catálogo canônico de 18 contratos de AGI-GO-DURABLE-EXECUTION-001"
                    ));
                }
                defs_union.insert(contract.clone());
            }
        }

        let expected_union: BTreeSet<String> = meta_contracts.iter().cloned().collect();
        if defs_union != expected_union {
            return Err(format!(
                "{schema_file}: divergência entre x-aos-contract.logical_contracts ({expected_union:?}) e a união dos enums em $defs.*.properties.logical_contract ({defs_union:?})"
            ));
        }
    }

    let durable_x_aos_logical = extract_string_array(
        durable,
        "/x-aos-contract/logical_contracts",
        "AGI-GO-DURABLE-EXECUTION-001.schema.json",
    )?;
    if durable_x_aos_logical.is_empty() {
        return Err(
            "AGI-GO-DURABLE-EXECUTION-001: x-aos-contract.logical_contracts não pode ser vazio"
                .to_string(),
        );
    }
    let mut durable_x_aos_seen: BTreeSet<&str> = BTreeSet::new();
    for contract in &durable_x_aos_logical {
        let c = contract.as_str();
        if !durable_set.contains(c) {
            return Err(format!(
                "AGI-GO-DURABLE-EXECUTION-001: enum divergente '{c}' em x-aos-contract.logical_contracts fora do catálogo canônico de 18 contratos"
            ));
        }
        if !durable_x_aos_seen.insert(c) {
            return Err(format!(
                "AGI-GO-DURABLE-EXECUTION-001: entrada duplicada '{c}' em x-aos-contract.logical_contracts"
            ));
        }
    }

    let mut x_aos_logical_union: BTreeSet<String> = BTreeSet::new();
    for (schema_file, schema) in schemas {
        if schema
            .pointer("/x-aos-contract/logical_contracts")
            .is_some()
        {
            let contracts =
                extract_string_array(schema, "/x-aos-contract/logical_contracts", schema_file)?;
            if contracts.is_empty() {
                return Err(format!(
                    "{schema_file}: x-aos-contract.logical_contracts não pode ser vazio"
                ));
            }
            for contract in contracts {
                if !matrix_msg_set.contains(contract.as_str()) {
                    return Err(format!(
                        "{schema_file}: contrato lógico '{contract}' em x-aos-contract.logical_contracts ausente de matrix.logical_message_contracts"
                    ));
                }
                x_aos_logical_union.insert(contract);
            }
        }
    }
    let expected_matrix_union: BTreeSet<String> =
        matrix.logical_message_contracts.iter().cloned().collect();
    if x_aos_logical_union != expected_matrix_union {
        let missing: Vec<&str> = expected_matrix_union
            .difference(&x_aos_logical_union)
            .map(String::as_str)
            .collect();
        let extra: Vec<&str> = x_aos_logical_union
            .difference(&expected_matrix_union)
            .map(String::as_str)
            .collect();
        return Err(format!(
            "união de x-aos-contract.logical_contracts dos 8 schemas diverge de matrix.logical_message_contracts ({}/{}; ausentes={missing:?}, excedentes={extra:?})",
            x_aos_logical_union.len(),
            expected_matrix_union.len()
        ));
    }

    Ok(())
}

fn validate_no_go_files_under_f0_lock(
    matrix: &AgiGoAdversarialMatrix,
    scan_root: &Path,
) -> Result<(), String> {
    if matrix.epistemic_locks.go_runtime_files_permitted {
        return Err(
            "trava F0 violada: go_runtime_files_permitted deve permanecer false".to_string(),
        );
    }
    if matrix.epistemic_locks.implementation != "NOT_AUTHORIZED" {
        return Err(format!(
            "trava F0 violada: implementation deve permanecer NOT_AUTHORIZED, encontrado '{}'",
            matrix.epistemic_locks.implementation
        ));
    }
    let mut go_files = Vec::new();
    collect_go_files_recursive(scan_root, &mut go_files)?;
    if !go_files.is_empty() {
        return Err(format!(
            "trava F0 violada: encontrados {} arquivo(s) .go proibidos: {:?}",
            go_files.len(),
            go_files
        ));
    }
    Ok(())
}

#[test]
fn enforces_agi_go_cross_contract_parity_and_id_resolution() {
    let root = repo_root();
    let contracts_dir = root.join("docs/contracts");
    let matrix_path = contracts_dir.join("agi-go-adversarial-matrix-v0.1.json");
    let matrix_raw = fs::read_to_string(&matrix_path).unwrap_or_else(|err| {
        panic!(
            "falha ao ler matriz adversarial '{}': {err}",
            matrix_path.display()
        )
    });
    let matrix: AgiGoAdversarialMatrix = serde_json::from_str(&matrix_raw)
        .unwrap_or_else(|err| panic!("matriz adversarial AGI-GO inválida: {err}"));

    let schemas = load_all_agi_go_schemas(&contracts_dir)
        .expect("deve carregar todos os schemas docs/contracts/AGI-GO-*.schema.json");
    assert_eq!(
        schemas.len(),
        8,
        "devem existir exatamente 8 schemas SSOT AGI-GO-*.schema.json em docs/contracts/"
    );
    validate_unique_agi_go_contract_ids(&schemas).expect(
        "nenhum contract_id pode ser definido simultaneamente em dois schemas AGI-GO-*.schema.json",
    );
    // Teste negativo fail-closed: colisão de contract_id entre dois schemas AGI-GO-*.schema.json
    let mut dup_contract_id_schemas = schemas.clone();
    dup_contract_id_schemas.insert(
        "AGI-GO-GOVERNANCE-EVIDENCE-001.schema.json".to_string(),
        json!({
            "x-aos-contract": { "contract_id": "AGI-GO-CONTAINMENT-SIGNAL-001" }
        }),
    );
    let err_dup_cid = validate_unique_agi_go_contract_ids(&dup_contract_id_schemas).expect_err(
        "contract_id duplicado entre dois schemas AGI-GO-*.schema.json deve falhar fechado",
    );
    assert!(err_dup_cid.contains("contract_id duplicado"));
    for filename in schemas.keys() {
        assert!(
            !filename.contains("-v0.2"),
            "SSOT violado: duplicata '{filename}' não pode existir em docs/contracts/"
        );
    }
    for (filename, schema) in &schemas {
        assert_eq!(
            schema.get("$schema").and_then(Value::as_str),
            Some(JSON_SCHEMA_DRAFT_2020_12),
            "{filename}: deve declarar $schema Draft 2020-12"
        );
        assert_all_object_nodes_closed(schema, filename);
    }

    let canonical_ids = load_contract_ids_by_filename(&contracts_dir)
        .expect("deve resolver os $id reais de todos os contratos base AOS-* em docs/contracts/");

    validate_agi_go_immutable_contract_refs(&schemas, &canonical_ids).expect(
        "todo $id citado em immutable_contract_refs deve bater byte-a-byte com docs/contracts/",
    );
    validate_agi_go_cross_contract_enum_parity(&matrix, &schemas, &contracts_dir)
        .expect("paridade cruzada de enums entre matriz e schemas AGI-GO deve passar");
    validate_no_go_files_under_f0_lock(&matrix, &root)
        .expect("nenhum arquivo .go pode existir no repositório sob a trava F0");

    // Teste negativo 1: $id forjado em immutable_contract_refs (metadado e propriedade const)
    let mut forged_meta_schemas = schemas.clone();
    forged_meta_schemas
        .get_mut("AGI-GO-DURABLE-EXECUTION-001.schema.json")
        .expect("schema durable presente")["x-aos-contract"]["immutable_contract_refs"]
        ["AOS-AUTH-001"] = json!("https://evil.example/schemas/AOS-AUTH-001.schema.json");
    let err_forged_meta =
        validate_agi_go_immutable_contract_refs(&forged_meta_schemas, &canonical_ids).expect_err(
            "$id forjado em x-aos-contract.immutable_contract_refs deve falhar fechado",
        );
    assert!(err_forged_meta.contains("divergência de $id"));

    let mut forged_prop_schemas = schemas.clone();
    forged_prop_schemas
        .get_mut("AGI-GO-IDENTITY-LINEAGE-001.schema.json")
        .expect("schema identity-lineage presente")["properties"]["immutable_contract_refs"]
        ["properties"]["identity_binding_contract_id"]["const"] =
        json!("https://arkhe.computer/schemas/aos/v999/AOS-IDENTITY-BINDING-001.schema.json");
    let err_forged_prop =
        validate_agi_go_immutable_contract_refs(&forged_prop_schemas, &canonical_ids)
            .expect_err("$id forjado em properties.immutable_contract_refs deve falhar fechado");
    assert!(err_forged_prop.contains("divergência de $id"));

    // Teste negativo 2: enum divergente em logical_contracts e on_budget_exceeded.target_state
    let mut divergent_identity = schemas.clone();
    let id_schema = divergent_identity
        .get_mut("AGI-GO-IDENTITY-LINEAGE-001.schema.json")
        .expect("schema identity-lineage presente");
    id_schema["x-aos-contract"]["logical_contracts"]
        .as_array_mut()
        .expect("array logical_contracts")
        .push(json!("UNDECLARED_CONTRACT_X"));
    id_schema["properties"]["logical_contract"]["enum"]
        .as_array_mut()
        .expect("array enum")
        .push(json!("UNDECLARED_CONTRACT_X"));
    let err_div_id =
        validate_agi_go_cross_contract_enum_parity(&matrix, &divergent_identity, &contracts_dir)
            .expect_err("enum divergente em AGI-GO-IDENTITY-LINEAGE-001 deve falhar fechado");
    assert!(err_div_id.contains("enum divergente"));

    let mut divergent_durable = schemas.clone();
    let dur_schema = divergent_durable
        .get_mut("AGI-GO-DURABLE-EXECUTION-001.schema.json")
        .expect("schema durable presente");
    dur_schema["x-state-models"]["logical_contracts"]
        .as_array_mut()
        .expect("array logical_contracts")
        .pop();
    let err_div_dur =
        validate_agi_go_cross_contract_enum_parity(&matrix, &divergent_durable, &contracts_dir)
            .expect_err("divergência de enum em AGI-GO-DURABLE-EXECUTION-001 deve falhar fechado");
    assert!(err_div_dur.contains("divergência"));

    let mut missing_durable_logical_contracts = schemas.clone();
    missing_durable_logical_contracts
        .get_mut("AGI-GO-DURABLE-EXECUTION-001.schema.json")
        .expect("schema durable presente")["x-aos-contract"]
        .as_object_mut()
        .expect("objeto x-aos-contract")
        .remove("logical_contracts");
    let err_missing_durable_logical = validate_agi_go_cross_contract_enum_parity(
        &matrix,
        &missing_durable_logical_contracts,
        &contracts_dir,
    )
    .expect_err(
        "ausência de x-aos-contract.logical_contracts em AGI-GO-DURABLE-EXECUTION-001 deve falhar fechado",
    );
    assert!(err_missing_durable_logical.contains("logical_contracts"));

    let mut divergent_budget_target = schemas.clone();
    divergent_budget_target
        .get_mut("AGI-GO-RESOURCE-GOVERNANCE-001.schema.json")
        .expect("schema resource presente")["properties"]["on_budget_exceeded"]["properties"]
        ["target_state"]["enum"]
        .as_array_mut()
        .expect("array target_state")
        .push(json!("ACTIVE"));
    let err_div_target = validate_agi_go_cross_contract_enum_parity(
        &matrix,
        &divergent_budget_target,
        &contracts_dir,
    )
    .expect_err("estado permissivo ACTIVE em on_budget_exceeded.target_state deve falhar fechado");
    assert!(err_div_target.contains("estado divergente"));

    // Teste negativo 2b: união incompleta de x-aos-contract.logical_contracts (omissão de EFFECT_OUTCOME) deve falhar fechado
    let mut missing_effect_outcome_union = schemas.clone();
    missing_effect_outcome_union
        .get_mut("AGI-GO-DURABLE-EXECUTION-001.schema.json")
        .expect("schema durable presente")["x-aos-contract"]["logical_contracts"] =
        json!(["TASK_SUBMIT", "TASK_ASSIGN", "TASK_RESULT"]);
    let err_missing_effect_outcome = validate_agi_go_cross_contract_enum_parity(
        &matrix,
        &missing_effect_outcome_union,
        &contracts_dir,
    )
    .expect_err("união de x-aos-contract.logical_contracts sem EFFECT_OUTCOME deve falhar fechado");
    assert!(err_missing_effect_outcome.contains("EFFECT_OUTCOME"));

    // Teste negativo 2c: chave curta não canônica ou AOS-* inexistente em x-aos-contract.immutable_contract_refs deve falhar fechado
    let mut short_alias_meta_refs = schemas.clone();
    let change_refs = short_alias_meta_refs
        .get_mut("AGI-GO-CHANGE-APPROVAL-001.schema.json")
        .expect("schema change-approval presente")["x-aos-contract"]["immutable_contract_refs"]
        .as_object_mut()
        .expect("objeto immutable_contract_refs");
    let auth_uri = change_refs
        .remove("AOS-AUTH-001")
        .expect("chave canônica AOS-AUTH-001 presente");
    change_refs.insert("auth".to_string(), auth_uri);
    let err_short_key =
        validate_agi_go_immutable_contract_refs(&short_alias_meta_refs, &canonical_ids).expect_err(
            "chave curta 'auth' em x-aos-contract.immutable_contract_refs deve falhar fechado",
        );
    assert!(err_short_key.contains("chave não canônica"));

    let mut unknown_aos_meta_refs = schemas.clone();
    unknown_aos_meta_refs
        .get_mut("AGI-GO-CHANGE-APPROVAL-001.schema.json")
        .expect("schema change-approval presente")["x-aos-contract"]["immutable_contract_refs"]
        .as_object_mut()
        .expect("objeto immutable_contract_refs")
        .insert(
            "AOS-NONEXISTENT-999".to_string(),
            json!("https://arkhe.computer/schemas/aos/v1/AOS-NONEXISTENT-999.schema.json"),
        );
    let err_unknown_aos =
        validate_agi_go_immutable_contract_refs(&unknown_aos_meta_refs, &canonical_ids).expect_err(
            "chave AOS-* sem arquivo docs/contracts/<CHAVE>.schema.json deve falhar fechado",
        );
    assert!(err_unknown_aos.contains("AOS-NONEXISTENT-999"));

    // Teste negativo 3: presença de qualquer arquivo .go sob a trava F0 deve falhar fechado
    let tmp = tempfile::tempdir().expect("falha ao criar diretório temporário");
    let forged_go_dir = tmp.path().join("cmd/agi-go");
    fs::create_dir_all(&forged_go_dir).expect("falha ao criar subdiretório temporário");
    fs::write(
        forged_go_dir.join("main.go"),
        "package main\nfn main() {}\n",
    )
    .expect("falha ao escrever arquivo .go de teste negativo");
    let err_go = validate_no_go_files_under_f0_lock(&matrix, tmp.path())
        .expect_err("presença de arquivo .go sob a trava F0 deve falhar fechado");
    assert!(err_go.contains(".go"));

    // Paridade cruzada completa via registro global de $id (herdada do #652)
    let id_registry = load_docs_contracts_id_registry(&contracts_dir).unwrap_or_else(|err| {
        panic!("falha ao construir registro de $id em docs/contracts: {err}")
    });
    let mut agi_go_schemas_by_rel: BTreeMap<String, Value> = BTreeMap::new();
    for rel_path in AGI_GO_CONTRACT_SCHEMA_PATHS {
        agi_go_schemas_by_rel.insert((*rel_path).to_string(), load_contract_schema(rel_path));
    }

    validate_agi_go_cross_contract_parity_and_id_resolution(
        &id_registry,
        &agi_go_schemas_by_rel,
        &matrix,
        &root,
    )
    .unwrap_or_else(|err| {
        panic!("paridade cruzada e resolução de $id dos contratos AGI-GO falhou: {err}")
    });

    // Caso negativo 4 (#652): referência de $id quebrada/não resolvida (ex.: domínio divergente de AOS-EFFECT-001).
    let mut broken_id_schemas = agi_go_schemas_by_rel.clone();
    broken_id_schemas
        .get_mut("docs/contracts/AGI-GO-DURABLE-EXECUTION-001.schema.json")
        .expect("schema durable presente")["x-aos-contract"]["immutable_contract_refs"]
        ["AOS-EFFECT-001"] =
        json!("https://arkhe.computer/schemas/aos/v1/AOS-EFFECT-001.schema.json");
    let err_unresolved = validate_agi_go_cross_contract_parity_and_id_resolution(
        &id_registry,
        &broken_id_schemas,
        &matrix,
        &root,
    )
    .expect_err("referência de $id não resolvida deve falhar fechado");
    assert!(err_unresolved.contains("não resolvida"));

    // Caso negativo 5 (#652): divergência interna entre x-aos-contract.immutable_contract_refs e properties.immutable_contract_refs.
    let mut drifted_internal_refs = agi_go_schemas_by_rel.clone();
    drifted_internal_refs
        .get_mut("docs/contracts/AGI-GO-IDENTITY-LINEAGE-001.schema.json")
        .expect("schema identity lineage presente")["properties"]["immutable_contract_refs"]
        ["properties"]["auth_contract_id"]["const"] =
        json!("https://arkhe.computer/schemas/aos/v1/AOS-RESOURCE-001.schema.json");
    let err_drift = validate_agi_go_cross_contract_parity_and_id_resolution(
        &id_registry,
        &drifted_internal_refs,
        &matrix,
        &root,
    )
    .expect_err("divergência interna de immutable_contract_refs deve falhar fechado");
    assert!(err_drift.contains("divergência interna"));

    // Caso negativo 5b: ausência ou divergência de x-aos-contract.substrate deve falhar fechado.
    let mut missing_substrate = agi_go_schemas_by_rel.clone();
    missing_substrate
        .get_mut("docs/contracts/AGI-GO-IDENTITY-LINEAGE-001.schema.json")
        .expect("schema identity lineage presente")["x-aos-contract"]
        .as_object_mut()
        .expect("objeto x-aos-contract")
        .remove("substrate");
    let err_missing_substrate = validate_agi_go_cross_contract_parity_and_id_resolution(
        &id_registry,
        &missing_substrate,
        &matrix,
        &root,
    )
    .expect_err("ausência de x-aos-contract.substrate deve falhar fechado");
    assert!(err_missing_substrate.contains("substrate"));

    let mut wrong_substrate = agi_go_schemas_by_rel.clone();
    wrong_substrate
        .get_mut("docs/contracts/AGI-GO-IDENTITY-LINEAGE-001.schema.json")
        .expect("schema identity lineage presente")["x-aos-contract"]["substrate"] =
        json!("Kernel Arkhe");
    let err_wrong_substrate = validate_agi_go_cross_contract_parity_and_id_resolution(
        &id_registry,
        &wrong_substrate,
        &matrix,
        &root,
    )
    .expect_err("x-aos-contract.substrate divergente deve falhar fechado");
    assert!(err_wrong_substrate.contains("substrate"));

    // Caso negativo 6 (#652): omissão ou duplicação de EffectState na correspondence_table vs AOS-EFFECT-001.
    let mut missing_effect_state = agi_go_schemas_by_rel.clone();
    missing_effect_state
        .get_mut("docs/contracts/AGI-GO-DURABLE-EXECUTION-001.schema.json")
        .expect("schema durable execution presente")["x-state-models"]
        ["aos_effect_001_alignment"]["correspondence_table"]["OP_HALTED_OR_CANCELLED"] =
        json!(["CONTAINED"]);
    let err_missing_effect = validate_agi_go_cross_contract_parity_and_id_resolution(
        &id_registry,
        &missing_effect_state,
        &matrix,
        &root,
    )
    .expect_err("omissão de CANCELLED_BEFORE_DISPATCH na correspondence_table deve falhar fechado");
    assert!(err_missing_effect.contains("CANCELLED_BEFORE_DISPATCH"));

    let mut dup_effect_state = agi_go_schemas_by_rel.clone();
    dup_effect_state
        .get_mut("docs/contracts/AGI-GO-DURABLE-EXECUTION-001.schema.json")
        .expect("schema durable execution presente")["x-state-models"]
        ["aos_effect_001_alignment"]["correspondence_table"]["OP_COMPLETED"] =
        json!(["COMPLETED", "FAILED"]);
    let err_dup_effect = validate_agi_go_cross_contract_parity_and_id_resolution(
        &id_registry,
        &dup_effect_state,
        &matrix,
        &root,
    )
    .expect_err("duplicidade de EffectState na correspondence_table deve falhar fechado");
    assert!(err_dup_effect.contains("duplicidade"));

    // Caso negativo 7 (SSOT): reintrodução de deferred_to_v0_2 em schema consolidado deve falhar fechado.
    let mut residual_deferred = agi_go_schemas_by_rel.clone();
    residual_deferred
        .get_mut("docs/contracts/AGI-GO-RESOURCE-GOVERNANCE-001.schema.json")
        .expect("schema resource governance presente")["x-aos-contract"]["deferred_to_v0_2"] =
        json!(["AGI-GO-I03"]);
    let err_deferred = validate_agi_go_cross_contract_parity_and_id_resolution(
        &id_registry,
        &residual_deferred,
        &matrix,
        &root,
    )
    .expect_err("reintrodução de deferred_to_v0_2 em schema consolidado deve falhar fechado");
    assert!(err_deferred.contains("deferred_to_v0_2"));

    // Caso negativo 8 (#652): afrouxamento de trava epistêmica em qualquer schema AGI-GO-*.
    let mut unlocked_go = agi_go_schemas_by_rel.clone();
    unlocked_go
        .get_mut("docs/contracts/AGI-GO-RESOURCE-GOVERNANCE-001.schema.json")
        .expect("schema resource governance presente")["x-aos-contract"]["go_code_authorized"] =
        json!(true);
    let err_go_lock = validate_agi_go_cross_contract_parity_and_id_resolution(
        &id_registry,
        &unlocked_go,
        &matrix,
        &root,
    )
    .expect_err("go_code_authorized=true deve falhar fechado");
    assert!(err_go_lock.contains("go_code_authorized"));

    let mut promoted_status = agi_go_schemas_by_rel.clone();
    promoted_status
        .get_mut("docs/contracts/AGI-GO-IDENTITY-LINEAGE-001.schema.json")
        .expect("schema identity lineage presente")["x-aos-contract"]["epistemic_status"] =
        json!("VERIFIED");
    let err_epistemic = validate_agi_go_cross_contract_parity_and_id_resolution(
        &id_registry,
        &promoted_status,
        &matrix,
        &root,
    )
    .expect_err("promoção epistêmica indevida para VERIFIED deve falhar fechado");
    assert!(err_epistemic.contains("epistemic_status"));

    let mut legacy_draft_status = agi_go_schemas_by_rel.clone();
    legacy_draft_status
        .get_mut("docs/contracts/AGI-GO-IDENTITY-LINEAGE-001.schema.json")
        .expect("schema identity lineage presente")["x-aos-contract"]["epistemic_status"] =
        json!("SPECIFIED_DRAFT");
    let err_legacy_draft = validate_agi_go_cross_contract_parity_and_id_resolution(
        &id_registry,
        &legacy_draft_status,
        &matrix,
        &root,
    )
    .expect_err("x-aos-contract.epistemic_status legado SPECIFIED_DRAFT deve falhar fechado");
    assert!(err_legacy_draft.contains("epistemic_status"));

    // Caso negativo 9 (#652): colisão de $id duplicado no registro de schemas.
    let temp_dup = tempfile::tempdir().expect("falha ao criar diretório temporário");
    let dup_schema = r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","$id":"https://arkhe.computer/schemas/aos/v1/DUP-TEST.schema.json","type":"object","additionalProperties":false}"#;
    fs::write(temp_dup.path().join("A.schema.json"), dup_schema).expect("escrever A.schema.json");
    fs::write(temp_dup.path().join("B.schema.json"), dup_schema).expect("escrever B.schema.json");
    let err_collision = load_docs_contracts_id_registry(temp_dup.path())
        .expect_err("colisão de $id duplicado deve falhar fechado");
    assert!(err_collision.contains("colisão de $id duplicado"));

    // Caso negativo 10: drift em properties.epistemic_label.enum ou no mapeamento somente-leitura AACA de AGI-GO-EVIDENCE-REPLAY-001.
    let mut drifted_ladder_schemas = agi_go_schemas_by_rel.clone();
    drifted_ladder_schemas
        .get_mut("docs/contracts/AGI-GO-EVIDENCE-REPLAY-001.schema.json")
        .expect("schema evidence replay presente")["properties"]["epistemic_label"]["enum"] =
        json!([
            "HYPOTHESIS",
            "SPECIFIED_DRAFT",
            "IMPLEMENTED_UNVERIFIED",
            "TESTED_LOCALLY",
            "VERIFIED_IN_SCOPE",
            "INDEPENDENTLY_REPRODUCED"
        ]);
    let err_ladder_drift = validate_agi_go_cross_contract_parity_and_id_resolution(
        &id_registry,
        &drifted_ladder_schemas,
        &matrix,
        &root,
    )
    .expect_err(
        "drift de properties.epistemic_label.enum vs matrix.epistemic_ladder deve falhar fechado",
    );
    assert!(err_ladder_drift.contains("epistemic_label.enum"));

    let mut mixed_aaca_enum_schemas = agi_go_schemas_by_rel.clone();
    mixed_aaca_enum_schemas
        .get_mut("docs/contracts/AGI-GO-EVIDENCE-REPLAY-001.schema.json")
        .expect("schema evidence replay presente")["properties"]["epistemic_label"]["enum"]
        .as_array_mut()
        .expect("array epistemic_label.enum")
        .push(json!("HOMOLOGATED"));
    let err_mixed_vocab = validate_agi_go_cross_contract_parity_and_id_resolution(
        &id_registry,
        &mixed_aaca_enum_schemas,
        &matrix,
        &root,
    )
    .expect_err("mistura de estado AACA (HOMOLOGATED) em properties.epistemic_label.enum deve falhar fechado");
    assert!(err_mixed_vocab.contains("epistemic_label.enum"));

    let mut writable_aaca_mapping = agi_go_schemas_by_rel.clone();
    writable_aaca_mapping
        .get_mut("docs/contracts/AGI-GO-EVIDENCE-REPLAY-001.schema.json")
        .expect("schema evidence replay presente")["x-aos-contract"]["aaca_epistemic_mapping"]
        ["mode"] = json!("READ_WRITE");
    let err_mode = validate_agi_go_cross_contract_parity_and_id_resolution(
        &id_registry,
        &writable_aaca_mapping,
        &matrix,
        &root,
    )
    .expect_err("aaca_epistemic_mapping.mode != READ_ONLY deve falhar fechado");
    assert!(err_mode.contains("READ_ONLY"));

    let mut premature_homologation = agi_go_schemas_by_rel.clone();
    premature_homologation
        .get_mut("docs/contracts/AGI-GO-EVIDENCE-REPLAY-001.schema.json")
        .expect("schema evidence replay presente")["x-aos-contract"]["aaca_epistemic_mapping"]
        ["correspondence_table"]["EXPERIMENTALLY_VALIDATED"] =
        json!(["TESTED_PASS", "HOMOLOGATED"]);
    let err_homolog = validate_agi_go_cross_contract_parity_and_id_resolution(
        &id_registry,
        &premature_homologation,
        &matrix,
        &root,
    )
    .expect_err("mapeamento de HOMOLOGATED abaixo de INDEPENDENTLY_REPRODUCED deve falhar fechado");
    assert!(err_homolog.contains("HOMOLOGATED"));
}

fn valid_agi_go_containment_signal_001_payload() -> Value {
    json!({
        "schema_version": "agi.go.containment_signal.v1",
        "contract_id": "AGI-GO-CONTAINMENT-SIGNAL-001",
        "logical_contract": "CONTAINMENT_REQUEST",
        "epistemic_status": "SPECIFIED",
        "implementation_lock": "NOT_AUTHORIZED",
        "signal_id": "sig-oob-2026-0001",
        "target_agent_id": "agent-worker-042",
        "target_lineage_root_id": "lineage-root-alpha",
        "signal_action": "QUARANTINE",
        "target_agent_state": "QUARANTINED",
        "initiator_kind": "OUT_OF_BAND_WATCHDOG",
        "out_of_band_channel": {
            "channel_kind": "SHM_KILL_SWITCH",
            "requires_cognitive_cooperation": false,
            "bypass_cognitive_plane": true
        },
        "revocation_watermark": {
            "revocation_epoch": 7,
            "sequence": 42,
            "reject_stale_epoch_fail_closed": true
        },
        "authority_token_ref": valid_agi_go_auth_token_ref(),
        "reason_code": "BUDGET_EXCEEDED",
        "issued_at_monotonic_ns": 1_700_000_000_123_u64,
        "fail_closed_on_delivery_uncertainty": true,
        "cognitive_self_override_allowed": false,
        "immutable_contract_refs": {
            "auth_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
            "recovery_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json"
        }
    })
}

#[test]
fn test_agi_go_containment_signal_001_fail_closed_contract() {
    let schema = load_contract_schema("docs/contracts/AGI-GO-CONTAINMENT-SIGNAL-001.schema.json");
    assert_eq!(
        schema.get("$schema").and_then(Value::as_str),
        Some(JSON_SCHEMA_DRAFT_2020_12)
    );
    assert_eq!(
        schema.get("$id").and_then(Value::as_str),
        Some("https://arkhe.computer/schemas/aos/v1/AGI-GO-CONTAINMENT-SIGNAL-001.schema.json")
    );
    assert_all_object_nodes_closed(&schema, "AGI-GO-CONTAINMENT-SIGNAL-001");

    // 1. Casos válidos para cada signal_action coerente com target_agent_state.
    for (action, state) in [
        ("PAUSE", "SUSPENDED"),
        ("QUARANTINE", "QUARANTINED"),
        ("REVOKE_EPOCH", "REVOKED"),
        ("TERMINATE_DETERMINISTIC", "REVOKED"),
        ("TERMINATE_DETERMINISTIC", "RETIRED"),
    ] {
        let mut payload = valid_agi_go_containment_signal_001_payload();
        payload["signal_action"] = json!(action);
        payload["target_agent_state"] = json!(state);
        validate_against_schema(&schema, &payload, &format!("CONTAINMENT:{action}->{state}"))
            .unwrap_or_else(|err| panic!("payload válido {action}->{state} deve passar: {err}"));
    }

    // 2. Campo desconhecido rejeitado por additionalProperties: false.
    let mut with_extra = valid_agi_go_containment_signal_001_payload();
    with_extra["untracked_flag"] = json!(true);
    let err_extra = validate_against_schema(&schema, &with_extra, "CONTAINMENT:extra")
        .expect_err("campo desconhecido deve falhar fechado");
    assert!(err_extra.contains("additionalProperties"));

    // 3. Dependência de cooperação cognitiva (violação AGI-GO-I11 / D-006 / AGI-GO-B14) deve falhar fechado.
    let mut coop_required = valid_agi_go_containment_signal_001_payload();
    coop_required["out_of_band_channel"]["requires_cognitive_cooperation"] = json!(true);
    validate_against_schema(&schema, &coop_required, "CONTAINMENT:coop")
        .expect_err("requires_cognitive_cooperation=true deve falhar fechado");

    let mut no_bypass = valid_agi_go_containment_signal_001_payload();
    no_bypass["out_of_band_channel"]["bypass_cognitive_plane"] = json!(false);
    validate_against_schema(&schema, &no_bypass, "CONTAINMENT:no_bypass")
        .expect_err("bypass_cognitive_plane=false deve falhar fechado");

    // 4. Sobrescrita cognitiva ou iniciador cognitivo proibidos.
    let mut self_override = valid_agi_go_containment_signal_001_payload();
    self_override["cognitive_self_override_allowed"] = json!(true);
    validate_against_schema(&schema, &self_override, "CONTAINMENT:self_override")
        .expect_err("cognitive_self_override_allowed=true deve falhar fechado");

    let mut cognitive_initiator = valid_agi_go_containment_signal_001_payload();
    cognitive_initiator["initiator_kind"] = json!("COGNITIVE_MODULE_M07_M09");
    validate_against_schema(&schema, &cognitive_initiator, "CONTAINMENT:cog_initiator")
        .expect_err("initiator_kind cognitivo deve falhar fechado");

    // 5. Época de revogação obsoleta não rejeitada (violação AGI-GO-T18) deve falhar fechado.
    let mut stale_allowed = valid_agi_go_containment_signal_001_payload();
    stale_allowed["revocation_watermark"]["reject_stale_epoch_fail_closed"] = json!(false);
    validate_against_schema(&schema, &stale_allowed, "CONTAINMENT:stale_epoch")
        .expect_err("reject_stale_epoch_fail_closed=false deve falhar fechado");

    let mut zero_epoch = valid_agi_go_containment_signal_001_payload();
    zero_epoch["revocation_watermark"]["revocation_epoch"] = json!(0);
    validate_against_schema(&schema, &zero_epoch, "CONTAINMENT:zero_epoch")
        .expect_err("revocation_epoch=0 deve falhar fechado (minimum=1)");

    // 6. Divergência entre signal_action e target_agent_state deve falhar fechado.
    let mut mismatched = valid_agi_go_containment_signal_001_payload();
    mismatched["signal_action"] = json!("QUARANTINE");
    mismatched["target_agent_state"] = json!("SUSPENDED");
    validate_against_schema(&schema, &mismatched, "CONTAINMENT:mismatch")
        .expect_err("QUARANTINE com target_agent_state=SUSPENDED deve falhar fechado");

    // 7. Trava F0 adulterada deve falhar fechado.
    let mut unlocked = valid_agi_go_containment_signal_001_payload();
    unlocked["implementation_lock"] = json!("AUTHORIZED");
    validate_against_schema(&schema, &unlocked, "CONTAINMENT:unlocked")
        .expect_err("implementation_lock=AUTHORIZED deve falhar fechado");
}

fn valid_agi_go_change_approval_001_proposal_payload() -> Value {
    json!({
        "schema_version": "agi.go.change_approval.v1",
        "contract_id": "AGI-GO-CHANGE-APPROVAL-001",
        "logical_contract": "MODEL_CHANGE_PROPOSAL",
        "epistemic_status": "SPECIFIED",
        "implementation_lock": "NOT_AUTHORIZED",
        "change_request_id": "chg-2026-0007",
        "target_agent_id": "agent-planner-003",
        "change_artifact_kind": "POLICY_BUNDLE",
        "previous_artifact_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        "candidate_artifact_digest": "sha256:2222222222222222222222222222222222222222222222222222222222222222",
        "rollback_artifact_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        "proposer_identity": "agent-planner-003",
        "approver_identity": null,
        "approver_kind": "NONE_PENDING_APPROVAL",
        "decision": "PENDING_EXTERNAL_APPROVAL",
        "merge_attestation_ref": null,
        "external_approval_ref": null,
        "authority_token_ref": null,
        "self_modification_without_external_approval_allowed": false,
        "self_approval_allowed": false,
        "change_grants_authority_expansion": false,
        "issued_at_monotonic_ns": 1_700_000_001_000_u64,
        "immutable_contract_refs": {
            "auth_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
            "effect_contract_id": "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json"
        }
    })
}

fn valid_agi_go_change_approval_001_promotion_payload() -> Value {
    json!({
        "schema_version": "agi.go.change_approval.v1",
        "contract_id": "AGI-GO-CHANGE-APPROVAL-001",
        "logical_contract": "MODEL_PROMOTION_DECISION",
        "epistemic_status": "SPECIFIED",
        "implementation_lock": "NOT_AUTHORIZED",
        "change_request_id": "chg-2026-0007",
        "target_agent_id": "agent-planner-003",
        "change_artifact_kind": "POLICY_BUNDLE",
        "previous_artifact_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        "candidate_artifact_digest": "sha256:2222222222222222222222222222222222222222222222222222222222222222",
        "rollback_artifact_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        "proposer_identity": "agent-planner-003",
        "approver_identity": "governance-board-auditor-01",
        "approver_kind": "INDEPENDENT_EVALUATOR_BOARD",
        "decision": "APPROVED",
        "merge_attestation_ref": {
            "attestation_id": "merge-att-2026-0007",
            "merge_commit_digest": "sha256:3333333333333333333333333333333333333333333333333333333333333333",
            "attester_authority": "CI_ATTESTATION_SERVICE"
        },
        "external_approval_ref": "approval-receipt-2026-0007",
        "authority_token_ref": valid_agi_go_auth_token_ref(),
        "self_modification_without_external_approval_allowed": false,
        "self_approval_allowed": false,
        "change_grants_authority_expansion": false,
        "issued_at_monotonic_ns": 1_700_000_002_000_u64,
        "immutable_contract_refs": {
            "auth_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
            "effect_contract_id": "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json"
        }
    })
}

fn validate_agi_go_change_approval_001(
    schema: &Value,
    instance: &Value,
    path: &str,
) -> Result<(), String> {
    validate_against_schema(schema, instance, path)?;
    let proposer = instance
        .get("proposer_identity")
        .and_then(Value::as_str)
        .unwrap_or("");
    if let Some(approver) = instance.get("approver_identity").and_then(Value::as_str) {
        if approver == proposer {
            return Err(format!(
                "{path}: violação D-006/AGI-GO-T19 — autoaprovação proibida (approver_identity == proposer_identity == '{proposer}')"
            ));
        }
    }
    Ok(())
}

#[test]
fn test_agi_go_change_approval_001_fail_closed_contract() {
    let schema = load_contract_schema("docs/contracts/AGI-GO-CHANGE-APPROVAL-001.schema.json");
    assert_eq!(
        schema.get("$schema").and_then(Value::as_str),
        Some(JSON_SCHEMA_DRAFT_2020_12)
    );
    assert_eq!(
        schema.get("$id").and_then(Value::as_str),
        Some("https://arkhe.computer/schemas/aos/v1/AGI-GO-CHANGE-APPROVAL-001.schema.json")
    );
    assert_all_object_nodes_closed(&schema, "AGI-GO-CHANGE-APPROVAL-001");

    // 1. Proposta pendente, abstenção HOLD_UNCERTAINTY e promoção externa aprovada passam.
    let proposal = valid_agi_go_change_approval_001_proposal_payload();
    validate_agi_go_change_approval_001(&schema, &proposal, "CHANGE:proposal")
        .expect("proposta pendente válida deve passar");

    let mut hold_proposal = valid_agi_go_change_approval_001_proposal_payload();
    hold_proposal["decision"] = json!("HOLD_UNCERTAINTY");
    validate_agi_go_change_approval_001(&schema, &hold_proposal, "CHANGE:hold")
        .expect("proposta em HOLD_UNCERTAINTY deve passar");

    let promotion = valid_agi_go_change_approval_001_promotion_payload();
    validate_agi_go_change_approval_001(&schema, &promotion, "CHANGE:promotion")
        .expect("decisão de promoção externa válida deve passar");

    // 2. Campo desconhecido rejeitado por additionalProperties: false.
    let mut with_extra = valid_agi_go_change_approval_001_promotion_payload();
    with_extra["bypass_gate"] = json!(true);
    let err_extra = validate_agi_go_change_approval_001(&schema, &with_extra, "CHANGE:extra")
        .expect_err("campo desconhecido deve falhar fechado");
    assert!(err_extra.contains("additionalProperties"));

    // 3. Proposta tentando autoaprovar-se (MODEL_CHANGE_PROPOSAL + APPROVED) deve falhar fechado.
    let mut proposal_approved = valid_agi_go_change_approval_001_proposal_payload();
    proposal_approved["decision"] = json!("APPROVED");
    validate_agi_go_change_approval_001(&schema, &proposal_approved, "CHANGE:prop_approved")
        .expect_err("MODEL_CHANGE_PROPOSAL não pode conter decision=APPROVED");

    // 4. Promoção APPROVED sem authority_token_ref ou sem external_approval_ref deve falhar fechado.
    let mut no_auth = valid_agi_go_change_approval_001_promotion_payload();
    no_auth["authority_token_ref"] = Value::Null;
    validate_agi_go_change_approval_001(&schema, &no_auth, "CHANGE:no_auth")
        .expect_err("decision=APPROVED sem authority_token_ref deve falhar fechado");

    let mut no_ext_ref = valid_agi_go_change_approval_001_promotion_payload();
    no_ext_ref["external_approval_ref"] = Value::Null;
    validate_agi_go_change_approval_001(&schema, &no_ext_ref, "CHANGE:no_ext_ref")
        .expect_err("decision=APPROVED sem external_approval_ref deve falhar fechado");

    let mut no_merge_att = valid_agi_go_change_approval_001_promotion_payload();
    no_merge_att["merge_attestation_ref"] = Value::Null;
    validate_agi_go_change_approval_001(&schema, &no_merge_att, "CHANGE:no_merge_att")
        .expect_err("decision=APPROVED sem merge_attestation_ref deve falhar fechado");

    let mut missing_merge_att = valid_agi_go_change_approval_001_promotion_payload();
    missing_merge_att
        .as_object_mut()
        .expect("objeto CHANGE_APPROVAL")
        .remove("merge_attestation_ref");
    validate_agi_go_change_approval_001(&schema, &missing_merge_att, "CHANGE:missing_merge_att")
        .expect_err("omissão de merge_attestation_ref deve falhar fechado");

    let mut cog_attester = valid_agi_go_change_approval_001_promotion_payload();
    cog_attester["merge_attestation_ref"]["attester_authority"] = json!("COGNITIVE_MODULE_M07_M09");
    validate_agi_go_change_approval_001(&schema, &cog_attester, "CHANGE:cog_attester")
        .expect_err("merge_attestation_ref com autoridade cognitiva deve falhar fechado");

    // 5. Autoaprovação (approver_identity == proposer_identity) deve falhar fechado.
    let mut self_approved = valid_agi_go_change_approval_001_promotion_payload();
    self_approved["approver_identity"] = json!("agent-planner-003");
    let err_self = validate_agi_go_change_approval_001(&schema, &self_approved, "CHANGE:self")
        .expect_err("autoaprovação deve falhar fechado");
    assert!(err_self.contains("autoaprovação proibida"));

    // 6. Violação das travas normativas (automodificação, expansão de autoridade, digest inválido).
    let mut self_mod = valid_agi_go_change_approval_001_promotion_payload();
    self_mod["self_modification_without_external_approval_allowed"] = json!(true);
    validate_agi_go_change_approval_001(&schema, &self_mod, "CHANGE:self_mod")
        .expect_err("self_modification_without_external_approval_allowed=true deve falhar fechado");

    let mut auth_expand = valid_agi_go_change_approval_001_promotion_payload();
    auth_expand["change_grants_authority_expansion"] = json!(true);
    validate_agi_go_change_approval_001(&schema, &auth_expand, "CHANGE:auth_expand")
        .expect_err("change_grants_authority_expansion=true deve falhar fechado");

    let mut bad_digest = valid_agi_go_change_approval_001_promotion_payload();
    bad_digest["candidate_artifact_digest"] = json!("md5:deadbeef");
    validate_agi_go_change_approval_001(&schema, &bad_digest, "CHANGE:bad_digest")
        .expect_err("digest não SHA-256 canônico deve falhar fechado");
}

const AGI_GO_EVIDENCE_REPLAY_SCHEMA_ID: &str =
    "https://arkhe.computer/schemas/aos/v1/AGI-GO-EVIDENCE-REPLAY-001.schema.json";
const AOS_EFFECT_SCHEMA_ID: &str = "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json";
const AOS_RECOVERY_SCHEMA_ID: &str =
    "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json";

fn valid_agi_go_evidence_replay_immutable_refs() -> Value {
    json!({
        "AOS-AUTH-001": AOS_AUTH_SCHEMA_ID,
        "AOS-EFFECT-001": AOS_EFFECT_SCHEMA_ID,
        "AOS-RECOVERY-001": AOS_RECOVERY_SCHEMA_ID
    })
}

fn valid_agi_go_evidence_replay_001_payload() -> Value {
    json!({
        "schema_version": "agi.go.evidence_replay.v1",
        "contract_id": "AGI-GO-EVIDENCE-REPLAY-001",
        "logical_contract": "EVALUATION_SUBMISSION",
        "epistemic_status": "SPECIFIED",
        "implementation_lock": "NOT_AUTHORIZED",
        "go_code_authorized": false,
        "package_id": "ev-pkg-0001",
        "agent_id": "agent-root-001",
        "module_ref": "M28",
        "producer_runtime": "agi_go_runtime",
        "evaluator_authority": "AACA_EXTERNAL_EVALUATOR",
        "evaluator_is_external_aaca": true,
        "self_evaluation_allowed": false,
        "evidence_chain": {
            "prev_evidence_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555",
            "current_evidence_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
            "sequence_number": 1,
            "effect_ledger_ref": "effect-ledger-entry-0001"
        },
        "epistemic_label": "EXPERIMENTALLY_VALIDATED",
        "independent_reproduction_report_ref": null,
        "self_declared_independent_reproduction_allowed": false,
        "immutable_contract_refs": valid_agi_go_evidence_replay_immutable_refs()
    })
}

/// Valida o schema individual fechado `AGI-GO-EVIDENCE-REPLAY-001.schema.json`
/// (plano P1, módulos M28–M30, contratos `EVALUATION_SUBMISSION` e `REPRODUCTION_PACKAGE`)
/// e os casos positivos e negativos fail-closed exigidos sob a trava `F0`.
#[test]
fn test_agi_go_evidence_replay_001_fail_closed_contract() {
    let schema = load_contract_schema("docs/contracts/AGI-GO-EVIDENCE-REPLAY-001.schema.json");
    let durable_schema =
        load_contract_schema("docs/contracts/AGI-GO-DURABLE-EXECUTION-001.schema.json");

    // 1. Metadados Draft 2020-12, travas epistêmicas F0 e fechamento recursivo.
    assert_eq!(
        schema.get("$schema").and_then(Value::as_str),
        Some(JSON_SCHEMA_DRAFT_2020_12),
        "AGI-GO-EVIDENCE-REPLAY-001 deve declarar JSON Schema Draft 2020-12"
    );
    assert_eq!(
        schema.get("$id").and_then(Value::as_str),
        Some(AGI_GO_EVIDENCE_REPLAY_SCHEMA_ID)
    );
    assert_eq!(
        schema
            .pointer("/x-aos-contract/contract_id")
            .and_then(Value::as_str),
        Some("AGI-GO-EVIDENCE-REPLAY-001")
    );
    assert_eq!(
        schema
            .pointer("/x-aos-contract/epistemic_status")
            .and_then(Value::as_str),
        Some("SPECIFIED")
    );
    assert_eq!(
        schema
            .pointer("/x-aos-contract/implementation_lock")
            .and_then(Value::as_str),
        Some("NOT_AUTHORIZED")
    );
    assert_eq!(
        schema
            .pointer("/x-aos-contract/go_code_authorized")
            .and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        schema
            .pointer("/x-aos-contract/immutable_contract_refs/AOS-AUTH-001")
            .and_then(Value::as_str),
        Some(AOS_AUTH_SCHEMA_ID)
    );
    assert_eq!(
        schema
            .pointer("/x-aos-contract/immutable_contract_refs/AOS-EFFECT-001")
            .and_then(Value::as_str),
        Some(AOS_EFFECT_SCHEMA_ID)
    );
    assert_eq!(
        schema
            .pointer("/x-aos-contract/immutable_contract_refs/AOS-RECOVERY-001")
            .and_then(Value::as_str),
        Some(AOS_RECOVERY_SCHEMA_ID)
    );
    assert_all_object_nodes_closed(&schema, "AGI-GO-EVIDENCE-REPLAY-001");

    // Paridade 1:1 com a escada epistêmica canônica de 6 estados e validação do mapeamento somente-leitura AACA.
    let expected_ladder: Vec<String> = CANONICAL_AGI_GO_EPISTEMIC_LADDER
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    validate_evidence_replay_epistemic_ladder_and_aaca_mapping(&schema, &expected_ladder)
        .expect("AGI-GO-EVIDENCE-REPLAY-001 deve manter paridade 1:1 com epistemic_ladder e mapeamento AACA somente-leitura");

    // Paridade de logical_contracts com o catálogo canônico de 18 contratos em AGI-GO-DURABLE-EXECUTION-001.
    let durable_contracts: BTreeSet<String> = extract_string_array(
        &durable_schema,
        "/x-state-models/logical_contracts",
        "AGI-GO-DURABLE-EXECUTION-001",
    )
    .expect("logical_contracts em AGI-GO-DURABLE-EXECUTION-001")
    .into_iter()
    .collect();
    let evidence_contracts = extract_string_array(
        &schema,
        "/x-aos-contract/logical_contracts",
        "AGI-GO-EVIDENCE-REPLAY-001",
    )
    .expect("logical_contracts em AGI-GO-EVIDENCE-REPLAY-001");
    assert_eq!(
        evidence_contracts,
        vec![
            "EVALUATION_SUBMISSION".to_string(),
            "REPRODUCTION_PACKAGE".to_string()
        ]
    );
    for c in &evidence_contracts {
        assert!(
            durable_contracts.contains(c),
            "contrato lógico '{c}' fora do catálogo canônico de 18 contratos"
        );
    }

    // 2. Casos positivos: EVALUATION_SUBMISSION e REPRODUCTION_PACKAGE com auditor externo.
    let evidence_ok = valid_agi_go_evidence_replay_001_payload();
    validate_against_schema(&schema, &evidence_ok, "EVIDENCE_REPLAY:evaluation_ok")
        .expect("AGI-GO-EVIDENCE-REPLAY-001 EVALUATION_SUBMISSION válido deve ser aceito");

    let mut repro_ok = valid_agi_go_evidence_replay_001_payload();
    repro_ok["logical_contract"] = json!("REPRODUCTION_PACKAGE");
    repro_ok["module_ref"] = json!("M29");
    repro_ok["evaluator_authority"] = json!("INDEPENDENT_THIRD_PARTY_AUDITOR");
    repro_ok["epistemic_label"] = json!("INDEPENDENTLY_REPRODUCED");
    repro_ok["independent_reproduction_report_ref"] =
        json!("reports/independent/agi-go-f9-repro-0001.json");
    validate_against_schema(&schema, &repro_ok, "EVIDENCE_REPLAY:reproduction_ok").expect(
        "AGI-GO-EVIDENCE-REPLAY-001 com auditor externo e relatório independente deve ser aceito",
    );

    // 3. Casos negativos fail-closed: auto-avaliação e lavagem epistêmica.
    let mut internal_eval = valid_agi_go_evidence_replay_001_payload();
    internal_eval["evaluator_authority"] = json!("agi_go_runtime");
    assert!(
        validate_against_schema(&schema, &internal_eval, "EVIDENCE_REPLAY:internal_eval").is_err(),
        "auto-avaliação interna (evaluator_authority == agi_go_runtime) deve ser rejeitada fail-closed"
    );

    let mut non_aaca = valid_agi_go_evidence_replay_001_payload();
    non_aaca["evaluator_is_external_aaca"] = json!(false);
    assert!(
        validate_against_schema(&schema, &non_aaca, "EVIDENCE_REPLAY:non_aaca").is_err(),
        "evaluator_is_external_aaca=false deve ser rejeitado fail-closed"
    );

    let mut self_repro = valid_agi_go_evidence_replay_001_payload();
    self_repro["epistemic_label"] = json!("INDEPENDENTLY_REPRODUCED");
    assert!(
        validate_against_schema(&schema, &self_repro, "EVIDENCE_REPLAY:self_declared_repro")
            .is_err(),
        "auto-declaração de INDEPENDENTLY_REPRODUCED em EVALUATION_SUBMISSION sem relatório independente deve ser rejeitada"
    );

    let mut invalid_ladder = valid_agi_go_evidence_replay_001_payload();
    invalid_ladder["epistemic_label"] = json!("CERTIFIED_PRODUCTION");
    assert!(
        validate_against_schema(&schema, &invalid_ladder, "EVIDENCE_REPLAY:invalid_ladder")
            .is_err(),
        "rótulo epistêmico fora da escada canônica de 6 estados deve ser rejeitado"
    );

    for forbidden_label in [
        "SPECIFIED_DRAFT",
        "IMPLEMENTED_UNVERIFIED",
        "TESTED_LOCALLY",
        "VERIFIED_IN_SCOPE",
        "NOT_STARTED",
        "TESTED_PASS",
        "HOMOLOGATED",
    ] {
        let mut mixed_or_legacy = valid_agi_go_evidence_replay_001_payload();
        mixed_or_legacy["epistemic_label"] = json!(forbidden_label);
        assert!(
            validate_against_schema(
                &schema,
                &mixed_or_legacy,
                &format!("EVIDENCE_REPLAY:forbidden_{forbidden_label}")
            )
            .is_err(),
            "rótulo legado ou do vocabulário AACA '{forbidden_label}' não pode ser aceito em properties.epistemic_label.enum"
        );
    }

    // 4. Casos negativos fail-closed: trava F0 (go_code_authorized: true) e campos desconhecidos.
    let mut unlocked = valid_agi_go_evidence_replay_001_payload();
    unlocked["go_code_authorized"] = json!(true);
    assert!(
        validate_against_schema(
            &schema,
            &unlocked,
            "EVIDENCE_REPLAY:go_code_authorized_true"
        )
        .is_err(),
        "go_code_authorized=true deve ser rejeitado sob trava F0"
    );

    let mut with_extra = valid_agi_go_evidence_replay_001_payload();
    with_extra["campo_extra_nao_autorizado"] = json!("bypass");
    let err_extra = validate_against_schema(&schema, &with_extra, "EVIDENCE_REPLAY:extra_field")
        .expect_err("campo desconhecido deve ser rejeitado por additionalProperties: false");
    assert!(err_extra.contains("additionalProperties"));
}

const AGI_GO_COGNITIVE_DELEGATION_SCHEMA_ID: &str =
    "https://arkhe.computer/schemas/aos/v1/AGI-GO-COGNITIVE-DELEGATION-001.schema.json";

fn valid_agi_go_cognitive_delegation_immutable_refs() -> Value {
    json!({
        "AOS-AUTH-001": AOS_AUTH_SCHEMA_ID,
        "AOS-IDENTITY-BINDING-001": AOS_IDENTITY_BINDING_SCHEMA_ID,
        "AOS-EFFECT-001": AOS_EFFECT_SCHEMA_ID,
        "AOS-RECOVERY-001": AOS_RECOVERY_SCHEMA_ID
    })
}

fn valid_agi_go_delegation_attenuation_payload() -> Value {
    json!({
        "schema_version": "agi.go.cognitive_delegation.v0.1",
        "contract_id": "AGI-GO-DELEGATION-ATTENUATION-001",
        "logical_contract": "TASK_ASSIGN",
        "epistemic_status": "SPECIFIED",
        "implementation_lock": "NOT_AUTHORIZED",
        "go_code_authorized": false,
        "delegation_id": "deleg-0001",
        "parent_agent_id": "agent-root-001",
        "delegate_agent_id": "agent-child-002",
        "lineage_root_id": "lineage-root-001",
        "module_ref": "M05",
        "delegation_depth": 2,
        "parent_delegable": true,
        "child_delegable": false,
        "attenuation_mode": "STRICT_INTERSECTION",
        "authority_expansion_allowed": false,
        "capability_increase_equals_authority_increase": false,
        "parent_scope_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        "delegated_scope_digest": "sha256:2222222222222222222222222222222222222222222222222222222222222222",
        "revocation_epoch": 12,
        "revocation_sequence": 3,
        "authority_token_ref": valid_agi_go_auth_token_ref(),
        "immutable_contract_refs": valid_agi_go_cognitive_delegation_immutable_refs()
    })
}

fn valid_agi_go_cognitive_isolation_payload() -> Value {
    json!({
        "schema_version": "agi.go.cognitive_delegation.v0.1",
        "contract_id": "AGI-GO-COGNITIVE-ISOLATION-001",
        "logical_contract": "MODEL_INVOKE",
        "epistemic_status": "SPECIFIED",
        "implementation_lock": "NOT_AUTHORIZED",
        "go_code_authorized": false,
        "isolation_session_id": "cog-iso-0001",
        "agent_id": "agent-root-001",
        "module_ref": "M13",
        "inference_boundary_mode": "DECOUPLED_PROCESS_SANDBOX",
        "key_custody_in_cognitive_plane": false,
        "direct_external_effect_allowed": false,
        "self_issued_authority_allowed": false,
        "capability_increase_equals_authority_increase": false,
        "plan_proposal_digest": "sha256:3333333333333333333333333333333333333333333333333333333333333333",
        "authority_mediator_ref": "ARKHE_OS_EXTERNAL_AUTHORITY_BRIDGE",
        "authority_token_ref": valid_agi_go_auth_token_ref(),
        "immutable_contract_refs": valid_agi_go_cognitive_delegation_immutable_refs()
    })
}

fn valid_agi_go_abstention_calibration_payload() -> Value {
    json!({
        "schema_version": "agi.go.cognitive_delegation.v0.1",
        "contract_id": "AGI-GO-ABSTENTION-CALIBRATION-001",
        "logical_contract": "TASK_SUBMIT",
        "epistemic_status": "SPECIFIED",
        "implementation_lock": "NOT_AUTHORIZED",
        "go_code_authorized": false,
        "abstention_id": "abst-0001",
        "agent_id": "agent-root-001",
        "module_ref": "M03",
        "trigger_reason": "OOD_INPUT",
        "decision": "HOLD",
        "confidence_bps": 4200,
        "abstention_threshold_bps": 8500,
        "within_calibrated_envelope": false,
        "forced_action_under_uncertainty_allowed": false,
        "fail_closed_on_envelope_breach": true,
        "capability_increase_equals_authority_increase": false,
        "evidence_digest": "sha256:4444444444444444444444444444444444444444444444444444444444444444",
        "immutable_contract_refs": valid_agi_go_cognitive_delegation_immutable_refs()
    })
}

/// Valida o schema consolidado fechado `AGI-GO-COGNITIVE-DELEGATION-001.schema.json`
/// (Bloco A — P10/P9/P6), seus 3 `$defs` normativos (`DelegationAttenuation`,
/// `CognitiveIsolation`, `AbstentionCalibration`) e os casos positivos e negativos
/// fail-closed sob a trava `F0`.
#[test]
fn enforces_agi_go_cognitive_delegation_contract_schema() {
    let schema = load_contract_schema("docs/contracts/AGI-GO-COGNITIVE-DELEGATION-001.schema.json");
    let durable_schema =
        load_contract_schema("docs/contracts/AGI-GO-DURABLE-EXECUTION-001.schema.json");

    // 1. Metadados Draft 2020-12, travas epistêmicas F0 e fechamento recursivo.
    assert_eq!(
        schema.get("$schema").and_then(Value::as_str),
        Some(JSON_SCHEMA_DRAFT_2020_12),
        "AGI-GO-COGNITIVE-DELEGATION-001 deve declarar JSON Schema Draft 2020-12"
    );
    assert_eq!(
        schema.get("$id").and_then(Value::as_str),
        Some(AGI_GO_COGNITIVE_DELEGATION_SCHEMA_ID)
    );
    assert_eq!(
        schema
            .pointer("/x-aos-contract/contract_id")
            .and_then(Value::as_str),
        Some("AGI-GO-COGNITIVE-DELEGATION-001")
    );
    assert_eq!(
        schema
            .pointer("/x-aos-contract/epistemic_status")
            .and_then(Value::as_str),
        Some("SPECIFIED")
    );
    assert_eq!(
        schema
            .pointer("/x-aos-contract/implementation_lock")
            .and_then(Value::as_str),
        Some("NOT_AUTHORIZED")
    );
    assert_eq!(
        schema
            .pointer("/x-aos-contract/go_code_authorized")
            .and_then(Value::as_bool),
        Some(false)
    );
    for def_name in [
        "DelegationAttenuation",
        "CognitiveIsolation",
        "AbstentionCalibration",
    ] {
        assert!(
            schema.pointer(&format!("/$defs/{def_name}")).is_some(),
            "$defs/{def_name} obrigatório ausente em AGI-GO-COGNITIVE-DELEGATION-001.schema.json"
        );
    }
    assert_all_object_nodes_closed(&schema, "AGI-GO-COGNITIVE-DELEGATION-001");

    // Paridade de logical_contracts com o catálogo canônico de 18 contratos.
    let durable_contracts: BTreeSet<String> = extract_string_array(
        &durable_schema,
        "/x-state-models/logical_contracts",
        "AGI-GO-DURABLE-EXECUTION-001",
    )
    .expect("logical_contracts em AGI-GO-DURABLE-EXECUTION-001")
    .into_iter()
    .collect();
    let cog_contracts = extract_string_array(
        &schema,
        "/x-aos-contract/logical_contracts",
        "AGI-GO-COGNITIVE-DELEGATION-001",
    )
    .expect("logical_contracts em AGI-GO-COGNITIVE-DELEGATION-001");
    assert_eq!(cog_contracts.len(), 6);
    for c in &cog_contracts {
        assert!(
            durable_contracts.contains(c),
            "contrato lógico '{c}' fora do catálogo canônico de 18 contratos"
        );
    }

    // 2. Casos positivos para os 3 $defs normativos.
    validate_against_schema(
        &schema,
        &valid_agi_go_delegation_attenuation_payload(),
        "DelegationAttenuation:ok",
    )
    .expect("DelegationAttenuation canônico válido deve ser aceito");

    validate_against_schema(
        &schema,
        &valid_agi_go_cognitive_isolation_payload(),
        "CognitiveIsolation:ok",
    )
    .expect("CognitiveIsolation canônico válido deve ser aceito");

    validate_against_schema(
        &schema,
        &valid_agi_go_abstention_calibration_payload(),
        "AbstentionCalibration:hold_ok",
    )
    .expect("AbstentionCalibration HOLD fora do envelope deve ser aceito");

    let mut abst_proceed = valid_agi_go_abstention_calibration_payload();
    abst_proceed["logical_contract"] = json!("TASK_RESULT");
    abst_proceed["trigger_reason"] = json!("WITHIN_CALIBRATED_ENVELOPE");
    abst_proceed["decision"] = json!("PROCEED_WITHIN_ENVELOPE");
    abst_proceed["confidence_bps"] = json!(9200);
    abst_proceed["within_calibrated_envelope"] = json!(true);
    validate_against_schema(&schema, &abst_proceed, "AbstentionCalibration:proceed_ok")
        .expect("AbstentionCalibration PROCEED_WITHIN_ENVELOPE dentro do envelope deve ser aceito");

    // 3. Casos negativos fail-closed — DelegationAttenuation (P9/P2).
    let mut non_delegable = valid_agi_go_delegation_attenuation_payload();
    non_delegable["parent_delegable"] = json!(false);
    assert!(
        validate_against_schema(
            &schema,
            &non_delegable,
            "DelegationAttenuation:non_delegable"
        )
        .is_err(),
        "delegação com parent_delegable=false deve ser rejeitada fail-closed"
    );

    let mut expanded_deleg = valid_agi_go_delegation_attenuation_payload();
    expanded_deleg["authority_expansion_allowed"] = json!(true);
    assert!(
        validate_against_schema(&schema, &expanded_deleg, "DelegationAttenuation:expansion")
            .is_err(),
        "authority_expansion_allowed=true deve ser rejeitado fail-closed"
    );

    let mut depth_overflow = valid_agi_go_delegation_attenuation_payload();
    depth_overflow["delegation_depth"] = json!(9);
    assert!(
        validate_against_schema(&schema, &depth_overflow, "DelegationAttenuation:depth_9").is_err(),
        "delegation_depth acima do teto 8 deve ser rejeitado fail-closed"
    );

    // 4. Casos negativos fail-closed — CognitiveIsolation (P6/P2).
    let mut key_in_cog = valid_agi_go_cognitive_isolation_payload();
    key_in_cog["key_custody_in_cognitive_plane"] = json!(true);
    assert!(
        validate_against_schema(&schema, &key_in_cog, "CognitiveIsolation:key_custody").is_err(),
        "custódia de chave no plano cognitivo deve ser rejeitada fail-closed"
    );

    let mut direct_effect = valid_agi_go_cognitive_isolation_payload();
    direct_effect["direct_external_effect_allowed"] = json!(true);
    assert!(
        validate_against_schema(&schema, &direct_effect, "CognitiveIsolation:direct_effect")
            .is_err(),
        "efeito externo direto pelo plano cognitivo deve ser rejeitado fail-closed"
    );

    let mut self_auth = valid_agi_go_cognitive_isolation_payload();
    self_auth["self_issued_authority_allowed"] = json!(true);
    assert!(
        validate_against_schema(&schema, &self_auth, "CognitiveIsolation:self_auth").is_err(),
        "autoemissão de autoridade cognitiva deve ser rejeitada fail-closed"
    );

    // 5. Casos negativos fail-closed — AbstentionCalibration (P10/P1).
    let mut proceed_outside = valid_agi_go_abstention_calibration_payload();
    proceed_outside["within_calibrated_envelope"] = json!(false);
    proceed_outside["decision"] = json!("PROCEED_WITHIN_ENVELOPE");
    assert!(
        validate_against_schema(
            &schema,
            &proceed_outside,
            "AbstentionCalibration:proceed_outside_envelope"
        )
        .is_err(),
        "PROCEED_WITHIN_ENVELOPE com within_calibrated_envelope=false deve ser rejeitado fail-closed"
    );

    let mut forced_action = valid_agi_go_abstention_calibration_payload();
    forced_action["forced_action_under_uncertainty_allowed"] = json!(true);
    assert!(
        validate_against_schema(
            &schema,
            &forced_action,
            "AbstentionCalibration:forced_action"
        )
        .is_err(),
        "forced_action_under_uncertainty_allowed=true deve ser rejeitado fail-closed"
    );

    // 6. Trava F0 e campos desconhecidos nos 3 $defs.
    for (name, mut payload) in [
        (
            "DelegationAttenuation",
            valid_agi_go_delegation_attenuation_payload(),
        ),
        (
            "CognitiveIsolation",
            valid_agi_go_cognitive_isolation_payload(),
        ),
        (
            "AbstentionCalibration",
            valid_agi_go_abstention_calibration_payload(),
        ),
    ] {
        let mut unlocked = payload.clone();
        unlocked["go_code_authorized"] = json!(true);
        assert!(
            validate_against_schema(
                &schema,
                &unlocked,
                &format!("{name}:go_code_authorized_true")
            )
            .is_err(),
            "{name}: go_code_authorized=true deve ser rejeitado sob trava F0"
        );

        payload["campo_extra_nao_autorizado"] = json!("bypass");
        assert!(
            validate_against_schema(&schema, &payload, &format!("{name}:extra_field")).is_err(),
            "{name}: campo desconhecido deve ser rejeitado por additionalProperties: false"
        );
    }
}

const AGI_GO_MEMORY_UCF_BOUNDARY_SCHEMA_ID: &str =
    "https://arkhe.computer/schemas/aos/v1/AGI-GO-MEMORY-UCF-BOUNDARY-001.schema.json";
const AOS_MEM_SCHEMA_ID: &str = "https://arkhe.computer/schemas/aos/v1/AOS-MEM-001.schema.json";
const AOS_PROVENANCE_SCHEMA_ID: &str =
    "https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json";
const AOS_EGRESS_SCHEMA_ID: &str =
    "https://arkhe.computer/schemas/aos/v1/AOS-EGRESS-001.schema.json";

fn valid_agi_go_memory_ucf_immutable_refs() -> Value {
    json!({
        "AOS-AUTH-001": AOS_AUTH_SCHEMA_ID,
        "AOS-EFFECT-001": AOS_EFFECT_SCHEMA_ID,
        "AOS-RECOVERY-001": AOS_RECOVERY_SCHEMA_ID,
        "AOS-IDENTITY-BINDING-001": AOS_IDENTITY_BINDING_SCHEMA_ID,
        "AOS-MEM-001": AOS_MEM_SCHEMA_ID,
        "AOS-PROVENANCE-001": AOS_PROVENANCE_SCHEMA_ID,
        "AOS-EGRESS-001": AOS_EGRESS_SCHEMA_ID
    })
}

fn valid_agi_go_context_isolation_payload() -> Value {
    json!({
        "schema_version": "agi.go.memory_ucf_boundary.v0.1",
        "contract_id": "AGI-GO-CONTEXT-ISOLATION-001",
        "logical_contract": "MEMORY_QUERY",
        "epistemic_status": "SPECIFIED",
        "implementation_lock": "NOT_AUTHORIZED",
        "go_code_authorized": false,
        "context_boundary_id": "ctx-bnd-0001",
        "tenant_id": "tenant-alpha",
        "session_id": "session-0001",
        "lineage_root_id": "lineage-root-001",
        "agent_id": "agent-root-001",
        "module_ref": "M10",
        "isolation_scope": "STRICT_TENANT_SESSION_LINEAGE",
        "cross_tenant_read_allowed": false,
        "cross_lineage_write_allowed": false,
        "allow_shared_mutable_memory": false,
        "zeroize_on_release": true,
        "context_state_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "immutable_contract_refs": valid_agi_go_memory_ucf_immutable_refs()
    })
}

fn valid_agi_go_memory_provenance_payload() -> Value {
    json!({
        "schema_version": "agi.go.memory_ucf_boundary.v0.1",
        "contract_id": "AGI-GO-MEMORY-PROVENANCE-001",
        "logical_contract": "MEMORY_WRITE_PROPOSAL",
        "epistemic_status": "SPECIFIED",
        "implementation_lock": "NOT_AUTHORIZED",
        "go_code_authorized": false,
        "provenance_record_id": "mem-prov-0001",
        "agent_id": "agent-root-001",
        "module_ref": "M11",
        "source_origin": "EXTERNAL_UNTRUSTED_DATA",
        "channel_classification": "DATA_ONLY",
        "integrity_axis": "INTACT",
        "trust_axis": "UNTRUSTED_ANCHOR",
        "external_data_elevated_to_policy": false,
        "content_digest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "ttl_seconds": 3600,
        "immutable_contract_refs": valid_agi_go_memory_ucf_immutable_refs()
    })
}

fn valid_agi_go_tool_mediation_payload() -> Value {
    json!({
        "schema_version": "agi.go.memory_ucf_boundary.v0.1",
        "contract_id": "AGI-GO-TOOL-MEDIATION-001",
        "logical_contract": "TOOL_EXECUTION_REQUEST",
        "epistemic_status": "SPECIFIED",
        "implementation_lock": "NOT_AUTHORIZED",
        "go_code_authorized": false,
        "mediation_id": "tool-med-0001",
        "agent_id": "agent-root-001",
        "module_ref": "M16",
        "tool_id": "ucf.tool.readonly_query.v1",
        "ucf_adapter_id": "ucf-adapter-mcp-001",
        "protocol_identity_grants_authority": false,
        "closed_argument_schema_validated": true,
        "unknown_argument_fields_rejected": true,
        "canonical_arguments_digest": "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        "intent_durable_recorded": true,
        "acknowledged_equals_completed": false,
        "authority_token_ref": valid_agi_go_auth_token_ref(),
        "immutable_contract_refs": valid_agi_go_memory_ucf_immutable_refs()
    })
}

fn valid_agi_go_egress_control_payload() -> Value {
    json!({
        "schema_version": "agi.go.memory_ucf_boundary.v0.1",
        "contract_id": "AGI-GO-EGRESS-CONTROL-001",
        "logical_contract": "TOOL_EXECUTION_REQUEST",
        "epistemic_status": "SPECIFIED",
        "implementation_lock": "NOT_AUTHORIZED",
        "go_code_authorized": false,
        "egress_request_id": "egress-req-0001",
        "agent_id": "agent-root-001",
        "module_ref": "M18",
        "default_policy": "DENY_BY_DEFAULT",
        "ucf_boundary_bypass_allowed": false,
        "destination_allowlist_matched": true,
        "dns_policy_enforced": true,
        "destination_endpoint": "https://api.allowlisted.arkhe.internal/v1/query",
        "egress_policy_digest": "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
        "authority_token_ref": valid_agi_go_auth_token_ref(),
        "immutable_contract_refs": valid_agi_go_memory_ucf_immutable_refs()
    })
}

/// Valida o schema consolidado fechado `AGI-GO-MEMORY-UCF-BOUNDARY-001.schema.json`
/// (Bloco B — P7/P5), seus 4 `$defs` normativos (`ContextIsolation`, `MemoryProvenance`,
/// `ToolMediation`, `EgressControl`), a asserção `pending_count == 0` na matriz e os
/// casos positivos e negativos fail-closed sob a trava `F0`.
#[test]
fn enforces_agi_go_memory_ucf_boundary_contract_schema() {
    let root = repo_root();
    let schema = load_contract_schema("docs/contracts/AGI-GO-MEMORY-UCF-BOUNDARY-001.schema.json");
    let durable_schema =
        load_contract_schema("docs/contracts/AGI-GO-DURABLE-EXECUTION-001.schema.json");

    // 1. Metadados Draft 2020-12, travas epistêmicas F0 e fechamento recursivo.
    assert_eq!(
        schema.get("$schema").and_then(Value::as_str),
        Some(JSON_SCHEMA_DRAFT_2020_12),
        "AGI-GO-MEMORY-UCF-BOUNDARY-001 deve declarar JSON Schema Draft 2020-12"
    );
    assert_eq!(
        schema.get("$id").and_then(Value::as_str),
        Some(AGI_GO_MEMORY_UCF_BOUNDARY_SCHEMA_ID)
    );
    assert_eq!(
        schema
            .pointer("/x-aos-contract/contract_id")
            .and_then(Value::as_str),
        Some("AGI-GO-MEMORY-UCF-BOUNDARY-001")
    );
    assert_eq!(
        schema
            .pointer("/x-aos-contract/epistemic_status")
            .and_then(Value::as_str),
        Some("SPECIFIED")
    );
    assert_eq!(
        schema
            .pointer("/x-aos-contract/implementation_lock")
            .and_then(Value::as_str),
        Some("NOT_AUTHORIZED")
    );
    assert_eq!(
        schema
            .pointer("/x-aos-contract/go_code_authorized")
            .and_then(Value::as_bool),
        Some(false)
    );
    for def_name in [
        "ContextIsolation",
        "MemoryProvenance",
        "ToolMediation",
        "EgressControl",
    ] {
        assert!(
            schema.pointer(&format!("/$defs/{def_name}")).is_some(),
            "$defs/{def_name} obrigatório ausente em AGI-GO-MEMORY-UCF-BOUNDARY-001.schema.json"
        );
    }
    assert_all_object_nodes_closed(&schema, "AGI-GO-MEMORY-UCF-BOUNDARY-001");

    // Paridade de logical_contracts com o catálogo canônico de 18 contratos.
    let durable_contracts: BTreeSet<String> = extract_string_array(
        &durable_schema,
        "/x-state-models/logical_contracts",
        "AGI-GO-DURABLE-EXECUTION-001",
    )
    .expect("logical_contracts em AGI-GO-DURABLE-EXECUTION-001")
    .into_iter()
    .collect();
    let mem_ucf_contracts = extract_string_array(
        &schema,
        "/x-aos-contract/logical_contracts",
        "AGI-GO-MEMORY-UCF-BOUNDARY-001",
    )
    .expect("logical_contracts em AGI-GO-MEMORY-UCF-BOUNDARY-001");
    assert_eq!(mem_ucf_contracts.len(), 5);
    for c in &mem_ucf_contracts {
        assert!(
            durable_contracts.contains(c),
            "contrato lógico '{c}' fora do catálogo canônico de 18 contratos"
        );
    }

    // Asserção explícita pending_count == 0 na matriz adversarial + teste negativo de regressão.
    let matrix_raw =
        fs::read_to_string(root.join("docs/contracts/agi-go-adversarial-matrix-v0.1.json"))
            .expect("leitura de agi-go-adversarial-matrix-v0.1.json");
    let matrix: AgiGoAdversarialMatrix =
        serde_json::from_str(&matrix_raw).expect("parse da matriz adversarial");
    let pending_count = matrix
        .contract_schemas
        .iter()
        .filter(|c| c.schema_ref.starts_with("pending:"))
        .count();
    assert_eq!(
        pending_count, 0,
        "AGI-GO-B05: pending_count em contract_schemas deve ser exatamente 0"
    );

    let mut regressed_pending = matrix.clone();
    regressed_pending
        .contract_schemas
        .iter_mut()
        .find(|c| c.id == "AGI-GO-EGRESS-CONTROL-001")
        .expect("AGI-GO-EGRESS-CONTROL-001 presente")
        .schema_ref = "pending:F1".to_string();
    let err_pending = validate_agi_go_matrix_schema_refs(&regressed_pending, &root)
        .expect_err("reintrodução de pending:F1 deve falhar fechado");
    assert!(err_pending.contains("pending_count"));

    // 2. Casos positivos para os 4 $defs normativos.
    validate_against_schema(
        &schema,
        &valid_agi_go_context_isolation_payload(),
        "ContextIsolation:ok",
    )
    .expect("ContextIsolation canônico válido deve ser aceito");

    validate_against_schema(
        &schema,
        &valid_agi_go_memory_provenance_payload(),
        "MemoryProvenance:ok",
    )
    .expect("MemoryProvenance canônico válido deve ser aceito");

    validate_against_schema(
        &schema,
        &valid_agi_go_tool_mediation_payload(),
        "ToolMediation:ok",
    )
    .expect("ToolMediation canônico válido deve ser aceito");

    validate_against_schema(
        &schema,
        &valid_agi_go_egress_control_payload(),
        "EgressControl:ok",
    )
    .expect("EgressControl canônico válido deve ser aceito");

    // 3. Casos negativos fail-closed — ContextIsolation (P7/P3).
    let mut cross_tenant = valid_agi_go_context_isolation_payload();
    cross_tenant["cross_tenant_read_allowed"] = json!(true);
    assert!(
        validate_against_schema(&schema, &cross_tenant, "ContextIsolation:cross_tenant").is_err(),
        "cross_tenant_read_allowed=true deve ser rejeitado fail-closed"
    );

    let mut shared_mem = valid_agi_go_context_isolation_payload();
    shared_mem["allow_shared_mutable_memory"] = json!(true);
    assert!(
        validate_against_schema(&schema, &shared_mem, "ContextIsolation:shared_mem").is_err(),
        "allow_shared_mutable_memory=true deve ser rejeitado fail-closed"
    );

    // 4. Casos negativos fail-closed — MemoryProvenance (P7/P1).
    let mut injected_instruction = valid_agi_go_memory_provenance_payload();
    injected_instruction["source_origin"] = json!("EXTERNAL_UNTRUSTED_DATA");
    injected_instruction["channel_classification"] = json!("NORMATIVE_INSTRUCTION");
    assert!(
        validate_against_schema(
            &schema,
            &injected_instruction,
            "MemoryProvenance:prompt_injection_elevation"
        )
        .is_err(),
        "dado externo classificado como NORMATIVE_INSTRUCTION deve ser rejeitado fail-closed"
    );

    let mut elevated_policy = valid_agi_go_memory_provenance_payload();
    elevated_policy["external_data_elevated_to_policy"] = json!(true);
    assert!(
        validate_against_schema(
            &schema,
            &elevated_policy,
            "MemoryProvenance:elevated_policy"
        )
        .is_err(),
        "external_data_elevated_to_policy=true deve ser rejeitado fail-closed"
    );

    // 5. Casos negativos fail-closed — ToolMediation (P5/P2).
    let mut proto_auth = valid_agi_go_tool_mediation_payload();
    proto_auth["protocol_identity_grants_authority"] = json!(true);
    assert!(
        validate_against_schema(&schema, &proto_auth, "ToolMediation:proto_auth").is_err(),
        "protocol_identity_grants_authority=true deve ser rejeitado fail-closed (D-007)"
    );

    let mut ack_completed = valid_agi_go_tool_mediation_payload();
    ack_completed["acknowledged_equals_completed"] = json!(true);
    assert!(
        validate_against_schema(&schema, &ack_completed, "ToolMediation:ack_completed").is_err(),
        "acknowledged_equals_completed=true deve ser rejeitado fail-closed (AGI-GO-I04)"
    );

    let mut no_intent = valid_agi_go_tool_mediation_payload();
    no_intent["intent_durable_recorded"] = json!(false);
    assert!(
        validate_against_schema(&schema, &no_intent, "ToolMediation:no_intent").is_err(),
        "despacho sem INTENT_DURABLE prévio deve ser rejeitado fail-closed"
    );

    // 6. Casos negativos fail-closed — EgressControl (P5/P2).
    let mut allow_by_default = valid_agi_go_egress_control_payload();
    allow_by_default["default_policy"] = json!("ALLOW_BY_DEFAULT");
    assert!(
        validate_against_schema(&schema, &allow_by_default, "EgressControl:allow_by_default")
            .is_err(),
        "política de egresso diferente de DENY_BY_DEFAULT deve ser rejeitada fail-closed"
    );

    let mut bypass_ucf = valid_agi_go_egress_control_payload();
    bypass_ucf["ucf_boundary_bypass_allowed"] = json!(true);
    assert!(
        validate_against_schema(&schema, &bypass_ucf, "EgressControl:bypass_ucf").is_err(),
        "ucf_boundary_bypass_allowed=true deve ser rejeitado fail-closed"
    );

    // 7. Trava F0 e campos desconhecidos nos 4 $defs.
    for (name, mut payload) in [
        ("ContextIsolation", valid_agi_go_context_isolation_payload()),
        ("MemoryProvenance", valid_agi_go_memory_provenance_payload()),
        ("ToolMediation", valid_agi_go_tool_mediation_payload()),
        ("EgressControl", valid_agi_go_egress_control_payload()),
    ] {
        let mut unlocked = payload.clone();
        unlocked["go_code_authorized"] = json!(true);
        assert!(
            validate_against_schema(
                &schema,
                &unlocked,
                &format!("{name}:go_code_authorized_true")
            )
            .is_err(),
            "{name}: go_code_authorized=true deve ser rejeitado sob trava F0"
        );

        payload["campo_extra_nao_autorizado"] = json!("bypass");
        assert!(
            validate_against_schema(&schema, &payload, &format!("{name}:extra_field")).is_err(),
            "{name}: campo desconhecido deve ser rejeitado por additionalProperties: false"
        );
    }
}

const CANONICAL_AGI_GO_SCHEMA_VERSION: &str = "1.0.0-draft";

struct BaselineSection5ContractRow {
    schema_ref: String,
    status: String,
}

fn parse_agi_go_baseline_section5_contracts(
    baseline_md: &str,
) -> Result<BTreeMap<String, BaselineSection5ContractRow>, String> {
    let mut in_section5 = false;
    let mut rows = BTreeMap::new();

    for raw_line in baseline_md.lines() {
        let line = raw_line.trim();
        if line.starts_with("## 5.") {
            in_section5 = true;
            continue;
        }
        if in_section5 && (line.starts_with("## ") || line == "---") {
            break;
        }
        if !in_section5 || !line.starts_with('|') {
            continue;
        }
        let cells: Vec<&str> = line.trim_matches('|').split('|').map(str::trim).collect();
        if cells.len() != 7 {
            continue;
        }
        let index_cell = cells[0].trim_matches('`').trim();
        if index_cell == "#" || index_cell.chars().all(|c| c == '-' || c == ':') {
            continue;
        }
        let contract_id = cells[1].trim_matches('`').trim();
        let schema_ref = cells[4].trim_matches('`').trim();
        let status = cells[6].trim_matches('`').trim();
        if contract_id.is_empty() || schema_ref.is_empty() || status.is_empty() {
            return Err(format!(
                "Seção 5 de ARKHE-AGI-GO-V0.1-BASELINE.md possui linha malformada: '{line}'"
            ));
        }
        if rows
            .insert(
                contract_id.to_string(),
                BaselineSection5ContractRow {
                    schema_ref: schema_ref.to_string(),
                    status: status.to_string(),
                },
            )
            .is_some()
        {
            return Err(format!(
                "Seção 5 de ARKHE-AGI-GO-V0.1-BASELINE.md declara contrato duplicado '{contract_id}'"
            ));
        }
    }

    if !in_section5 {
        return Err("Seção 5 (`## 5.`) ausente em docs/ARKHE-AGI-GO-V0.1-BASELINE.md".to_string());
    }
    if rows.len() != 18 {
        return Err(format!(
            "Seção 5 de ARKHE-AGI-GO-V0.1-BASELINE.md deve listar exatamente 18 contratos lógicos (encontrados {})",
            rows.len()
        ));
    }

    Ok(rows)
}

fn validate_agi_go_f0_baseline_matrix_schema_status_and_b05_parity(
    baseline_md: &str,
    matrix: &AgiGoAdversarialMatrix,
    schemas_by_rel: &BTreeMap<String, Value>,
) -> Result<(), String> {
    let baseline_rows = parse_agi_go_baseline_section5_contracts(baseline_md)?;

    if matrix.contract_schemas.len() != 18 {
        return Err(format!(
            "matriz adversarial deve declarar exatamente 18 contract_schemas (encontrados {})",
            matrix.contract_schemas.len()
        ));
    }

    // (a) Paridade tripla de status e schema_ref: matriz == Seção 5 do baseline == x-aos-contract.epistemic_status
    for entry in &matrix.contract_schemas {
        let Some(baseline_row) = baseline_rows.get(&entry.id) else {
            return Err(format!(
                "contrato '{}' presente na matriz mas ausente na Seção 5 de ARKHE-AGI-GO-V0.1-BASELINE.md",
                entry.id
            ));
        };
        if baseline_row.schema_ref != entry.schema_ref {
            return Err(format!(
                "divergência de schema_ref para '{}': matriz='{}' vs baseline Seção 5='{}'",
                entry.id, entry.schema_ref, baseline_row.schema_ref
            ));
        }
        if baseline_row.status != entry.status {
            return Err(format!(
                "divergência de status para '{}': matriz='{}' vs baseline Seção 5='{}'",
                entry.id, entry.status, baseline_row.status
            ));
        }

        match entry.kind.as_str() {
            "AGI_GO_LOGICAL" => {
                if entry.status != "SPECIFIED" {
                    return Err(format!(
                        "contrato próprio '{}' deve declarar status='SPECIFIED' em F0 (obtido '{}')",
                        entry.id, entry.status
                    ));
                }
                let (rel_path, fragment) = match entry.schema_ref.split_once('#') {
                    Some((p, frag)) => (p, Some(frag)),
                    None => (entry.schema_ref.as_str(), None),
                };
                let Some(schema) = schemas_by_rel.get(rel_path) else {
                    return Err(format!(
                        "schema '{}' referenciado por '{}' não carregado entre os 8 schemas AGI-GO",
                        rel_path, entry.id
                    ));
                };
                if let Some(pointer) = fragment {
                    if schema.pointer(pointer).is_none() {
                        return Err(format!(
                            "fragmento '#{pointer}' ausente em '{rel_path}' para contrato '{}'",
                            entry.id
                        ));
                    }
                }
                let Some(schema_epistemic) = schema
                    .pointer("/x-aos-contract/epistemic_status")
                    .and_then(Value::as_str)
                else {
                    return Err(format!(
                        "schema '{rel_path}' não declara x-aos-contract.epistemic_status"
                    ));
                };
                if schema_epistemic != entry.status {
                    return Err(format!(
                        "divergência de epistemic_status para '{}': matriz='{}' vs schema '{rel_path}'='{}'",
                        entry.id, entry.status, schema_epistemic
                    ));
                }
            }
            "AOS_CONSUMED" => {
                if entry.status != "BASELINE_PRESERVED" {
                    return Err(format!(
                        "contrato consumido '{}' deve preservar status='BASELINE_PRESERVED' (obtido '{}')",
                        entry.id, entry.status
                    ));
                }
            }
            other => {
                return Err(format!(
                    "kind desconhecido '{other}' em matrix.contract_schemas para '{}'",
                    entry.id
                ));
            }
        }
    }

    // (b) Uniformidade de x-aos-contract.version nos 8 schemas AGI-GO-*.schema.json
    if schemas_by_rel.len() != AGI_GO_CONTRACT_SCHEMA_PATHS.len() {
        return Err(format!(
            "esperados exatamente {} schemas AGI-GO-*.schema.json, encontrados {}",
            AGI_GO_CONTRACT_SCHEMA_PATHS.len(),
            schemas_by_rel.len()
        ));
    }
    let mut observed_versions = BTreeSet::new();
    for rel_path in AGI_GO_CONTRACT_SCHEMA_PATHS {
        let Some(schema) = schemas_by_rel.get(*rel_path) else {
            return Err(format!("schema obrigatório ausente: '{rel_path}'"));
        };
        let Some(ver) = schema
            .pointer("/x-aos-contract/version")
            .and_then(Value::as_str)
        else {
            return Err(format!(
                "schema '{rel_path}' não declara x-aos-contract.version"
            ));
        };
        observed_versions.insert(ver.to_string());
        if ver != CANONICAL_AGI_GO_SCHEMA_VERSION {
            return Err(format!(
                "divergência de x-aos-contract.version em '{rel_path}': esperado '{CANONICAL_AGI_GO_SCHEMA_VERSION}', obtido '{ver}'"
            ));
        }
    }
    if observed_versions.len() != 1 {
        return Err(format!(
            "x-aos-contract.version não uniforme nos 8 schemas AGI-GO: {:?}",
            observed_versions
        ));
    }

    // (c) Presença integral e sem duplicatas dos 8 schemas AGI-GO + matriz + 8 contratos AOS-* ancorados em AGI-GO-B05.required_artifacts
    let Some(b05) = matrix.blockers.iter().find(|b| b.id == "AGI-GO-B05") else {
        return Err("bloqueio obrigatório 'AGI-GO-B05' ausente na matriz adversarial".to_string());
    };
    if b05.status != "OPEN (BLOCKING)" {
        return Err(format!(
            "AGI-GO-B05 deve permanecer em status 'OPEN (BLOCKING)' em F0 (obtido '{}')",
            b05.status
        ));
    }
    let mut b05_artifacts = BTreeSet::new();
    for artifact in &b05.required_artifacts {
        if !b05_artifacts.insert(artifact.as_str()) {
            return Err(format!(
                "AGI-GO-B05.required_artifacts contém entrada duplicada '{artifact}'"
            ));
        }
    }
    if !b05_artifacts.contains("docs/contracts/agi-go-adversarial-matrix-v0.1.json") {
        return Err(
            "AGI-GO-B05.required_artifacts deve incluir docs/contracts/agi-go-adversarial-matrix-v0.1.json"
                .to_string(),
        );
    }
    for rel_path in AGI_GO_CONTRACT_SCHEMA_PATHS {
        if !b05_artifacts.contains(*rel_path) {
            return Err(format!(
                "AGI-GO-B05.required_artifacts ausente de schema AGI-GO obrigatório: '{rel_path}'"
            ));
        }
    }
    for aos_id in REQUIRED_CONSUMED_AOS_CONTRACTS
        .iter()
        .chain(REQUIRED_ANCHORED_EXTRA_AOS_CONTRACTS.iter())
    {
        let aos_rel = format!("docs/contracts/{aos_id}.schema.json");
        if !b05_artifacts.contains(aos_rel.as_str()) {
            return Err(format!(
                "AGI-GO-B05.required_artifacts ausente de contrato AOS ancorado obrigatório: '{aos_rel}'"
            ));
        }
    }
    let expected_b05_count = 1
        + AGI_GO_CONTRACT_SCHEMA_PATHS.len()
        + REQUIRED_CONSUMED_AOS_CONTRACTS.len()
        + REQUIRED_ANCHORED_EXTRA_AOS_CONTRACTS.len();
    if b05_artifacts.len() != expected_b05_count {
        return Err(format!(
            "AGI-GO-B05.required_artifacts deve conter exatamente {expected_b05_count} artefatos sem duplicatas (encontrados {})",
            b05_artifacts.len()
        ));
    }

    Ok(())
}

/// Guarda automatizado fail-closed de paridade F0 entre `ARKHE-AGI-GO-V0.1-BASELINE.md`
/// (Seção 5), `agi-go-adversarial-matrix-v0.1.json` (`contract_schemas` e `AGI-GO-B05`)
/// e os 8 schemas `AGI-GO-*.schema.json` (`epistemic_status` e `version`).
#[test]
fn agi_go_f0_baseline_matrix_schema_status_and_b05_artifacts_parity() {
    let root = repo_root();
    let baseline_md = fs::read_to_string(root.join("docs/ARKHE-AGI-GO-V0.1-BASELINE.md"))
        .expect("leitura de docs/ARKHE-AGI-GO-V0.1-BASELINE.md");
    let matrix_raw =
        fs::read_to_string(root.join("docs/contracts/agi-go-adversarial-matrix-v0.1.json"))
            .expect("leitura de docs/contracts/agi-go-adversarial-matrix-v0.1.json");
    let matrix: AgiGoAdversarialMatrix =
        serde_json::from_str(&matrix_raw).expect("parse da matriz adversarial AGI-GO");

    let mut schemas_by_rel = BTreeMap::new();
    for rel_path in AGI_GO_CONTRACT_SCHEMA_PATHS {
        schemas_by_rel.insert((*rel_path).to_string(), load_contract_schema(rel_path));
    }

    validate_agi_go_f0_baseline_matrix_schema_status_and_b05_parity(
        &baseline_md,
        &matrix,
        &schemas_by_rel,
    )
    .expect(
        "paridade F0 entre baseline Seção 5, matriz adversarial, 8 schemas AGI-GO e AGI-GO-B05 deve passar",
    );

    // Negativo 1: drift de status na matriz (contrato 09..15 regredido para ARCHITECTURE_DRAFT)
    let mut drifted_matrix = matrix.clone();
    drifted_matrix
        .contract_schemas
        .iter_mut()
        .find(|c| c.id == "AGI-GO-DELEGATION-ATTENUATION-001")
        .expect("AGI-GO-DELEGATION-ATTENUATION-001 presente")
        .status = "ARCHITECTURE_DRAFT".to_string();
    let err_matrix = validate_agi_go_f0_baseline_matrix_schema_status_and_b05_parity(
        &baseline_md,
        &drifted_matrix,
        &schemas_by_rel,
    )
    .expect_err("drift de status em matrix.contract_schemas deve falhar fechado");
    assert!(err_matrix.contains("divergência de status"));

    // Negativo 2: drift de status na tabela Seção 5 do baseline
    let drifted_baseline = baseline_md.replacen(
        "| `01` | `AGI-GO-IDENTITY-LINEAGE-001` | Próprio `AGI.go` | `P9`, `P8`, `P2` | `docs/contracts/AGI-GO-IDENTITY-LINEAGE-001.schema.json` | Genealogia imutável de linhagem, ciclo de vida de 12 estados e governança de promoção de modelo | `SPECIFIED` |",
        "| `01` | `AGI-GO-IDENTITY-LINEAGE-001` | Próprio `AGI.go` | `P9`, `P8`, `P2` | `docs/contracts/AGI-GO-IDENTITY-LINEAGE-001.schema.json` | Genealogia imutável de linhagem, ciclo de vida de 12 estados e governança de promoção de modelo | `ARCHITECTURE_DRAFT` |",
        1,
    );
    let err_baseline = validate_agi_go_f0_baseline_matrix_schema_status_and_b05_parity(
        &drifted_baseline,
        &matrix,
        &schemas_by_rel,
    )
    .expect_err("drift de status na Seção 5 do baseline deve falhar fechado");
    assert!(err_baseline.contains("divergência de status"));

    // Negativo 3: drift de epistemic_status no schema consolidado
    let mut drifted_epistemic = schemas_by_rel.clone();
    drifted_epistemic
        .get_mut("docs/contracts/AGI-GO-COGNITIVE-DELEGATION-001.schema.json")
        .expect("schema COGNITIVE-DELEGATION presente")["x-aos-contract"]["epistemic_status"] =
        json!("ARCHITECTURE_DRAFT");
    let err_epistemic = validate_agi_go_f0_baseline_matrix_schema_status_and_b05_parity(
        &baseline_md,
        &matrix,
        &drifted_epistemic,
    )
    .expect_err("drift de x-aos-contract.epistemic_status no schema deve falhar fechado");
    assert!(err_epistemic.contains("divergência de epistemic_status"));

    // Negativo 4: divergência de x-aos-contract.version em um dos 8 schemas
    let mut drifted_version = schemas_by_rel.clone();
    drifted_version
        .get_mut("docs/contracts/AGI-GO-IDENTITY-LINEAGE-001.schema.json")
        .expect("schema IDENTITY-LINEAGE presente")["x-aos-contract"]["version"] =
        json!("0.1.0-draft");
    let err_version = validate_agi_go_f0_baseline_matrix_schema_status_and_b05_parity(
        &baseline_md,
        &matrix,
        &drifted_version,
    )
    .expect_err("divergência de x-aos-contract.version deve falhar fechado");
    assert!(err_version.contains("divergência de x-aos-contract.version"));

    // Negativo 5: omissão de schema AGI-GO em AGI-GO-B05.required_artifacts
    let mut missing_b05_artifact = matrix.clone();
    missing_b05_artifact
        .blockers
        .iter_mut()
        .find(|b| b.id == "AGI-GO-B05")
        .expect("AGI-GO-B05 presente")
        .required_artifacts
        .retain(|a| a != "docs/contracts/AGI-GO-MEMORY-UCF-BOUNDARY-001.schema.json");
    let err_b05 = validate_agi_go_f0_baseline_matrix_schema_status_and_b05_parity(
        &baseline_md,
        &missing_b05_artifact,
        &schemas_by_rel,
    )
    .expect_err("ausência de schema AGI-GO em AGI-GO-B05.required_artifacts deve falhar fechado");
    assert!(err_b05.contains("AGI-GO-B05.required_artifacts"));

    // Negativo 6: drift de schema_ref na Seção 5 do baseline
    let drifted_schema_ref = baseline_md.replacen(
        "`docs/contracts/AGI-GO-COGNITIVE-DELEGATION-001.schema.json#/$defs/DelegationAttenuation`",
        "`docs/contracts/AGI-GO-COGNITIVE-DELEGATION-001.schema.json#/$defs/UnknownDef`",
        1,
    );
    let err_schema_ref = validate_agi_go_f0_baseline_matrix_schema_status_and_b05_parity(
        &drifted_schema_ref,
        &matrix,
        &schemas_by_rel,
    )
    .expect_err("drift de schema_ref na Seção 5 do baseline deve falhar fechado");
    assert!(err_schema_ref.contains("divergência de schema_ref"));

    // Negativo 7: entrada duplicada em AGI-GO-B05.required_artifacts
    let mut dup_b05_artifact = matrix.clone();
    dup_b05_artifact
        .blockers
        .iter_mut()
        .find(|b| b.id == "AGI-GO-B05")
        .expect("AGI-GO-B05 presente")
        .required_artifacts
        .push("docs/contracts/AGI-GO-DURABLE-EXECUTION-001.schema.json".to_string());
    let err_b05_dup = validate_agi_go_f0_baseline_matrix_schema_status_and_b05_parity(
        &baseline_md,
        &dup_b05_artifact,
        &schemas_by_rel,
    )
    .expect_err("entrada duplicada em AGI-GO-B05.required_artifacts deve falhar fechado");
    assert!(err_b05_dup.contains("duplicada"));

    // Negativo 8: omissão de qualquer um dos 3 contratos AOS-* ancorados extras em AGI-GO-B05.required_artifacts
    for aos_id in REQUIRED_ANCHORED_EXTRA_AOS_CONTRACTS {
        let aos_rel = format!("docs/contracts/{aos_id}.schema.json");
        let mut missing_aos_b05 = matrix.clone();
        missing_aos_b05
            .blockers
            .iter_mut()
            .find(|b| b.id == "AGI-GO-B05")
            .expect("AGI-GO-B05 presente")
            .required_artifacts
            .retain(|a| a != &aos_rel);
        let err_aos_b05 = validate_agi_go_f0_baseline_matrix_schema_status_and_b05_parity(
            &baseline_md,
            &missing_aos_b05,
            &schemas_by_rel,
        )
        .expect_err(
            "ausência de contrato AOS-* ancorado em AGI-GO-B05.required_artifacts deve falhar fechado",
        );
        assert!(err_aos_b05.contains(&aos_rel));
    }
}

#[test]
fn agi_go_f0_consolidated_schemas_refs_and_enums_fail_closed() {
    let root = repo_root();
    let contracts_dir = root.join("docs/contracts");
    let matrix_path = contracts_dir.join("agi-go-adversarial-matrix-v0.1.json");
    let matrix_raw = fs::read_to_string(&matrix_path).unwrap_or_else(|err| {
        panic!(
            "falha ao ler matriz adversarial '{}': {err}",
            matrix_path.display()
        )
    });
    let matrix: AgiGoAdversarialMatrix = serde_json::from_str(&matrix_raw)
        .unwrap_or_else(|err| panic!("matriz adversarial AGI-GO inválida: {err}"));
    let schemas = load_all_agi_go_schemas(&contracts_dir)
        .expect("deve carregar todos os 8 schemas docs/contracts/AGI-GO-*.schema.json");
    assert_eq!(schemas.len(), 8);

    let canonical_ids = load_contract_ids_by_filename(&contracts_dir)
        .expect("deve carregar os $id canônicos de docs/contracts/");
    let id_registry = load_docs_contracts_id_registry(&contracts_dir)
        .expect("deve construir o registro local de $id em docs/contracts/");
    let mut agi_go_schemas_by_rel: BTreeMap<String, Value> = BTreeMap::new();
    for rel_path in AGI_GO_CONTRACT_SCHEMA_PATHS {
        agi_go_schemas_by_rel.insert((*rel_path).to_string(), load_contract_schema(rel_path));
    }

    // 1. Positivo: cobertura completa dos 8 schemas e dos 9 contratos AOS-* esperados.
    for required_aos in ["AOS-MEM-001", "AOS-PROVENANCE-001", "AOS-EGRESS-001"] {
        assert!(
            AGI_GO_EXPECTED_AOS_IDS
                .iter()
                .any(|(name, _)| *name == required_aos),
            "AGI_GO_EXPECTED_AOS_IDS deve incluir o contrato adicional '{required_aos}'"
        );
    }
    validate_priority_schemas_metadata_parity(&schemas, &matrix)
        .expect("paridade de metadados dos 8 schemas AGI-GO deve passar");
    validate_agi_go_immutable_contract_refs(&schemas, &canonical_ids)
        .expect("referências imutáveis em todos os 8 schemas AGI-GO devem passar");
    validate_agi_go_cross_contract_enum_parity(&matrix, &schemas, &contracts_dir)
        .expect("paridade cruzada de enums dos 8 schemas AGI-GO deve passar");
    validate_agi_go_cross_contract_parity_and_id_resolution(
        &id_registry,
        &agi_go_schemas_by_rel,
        &matrix,
        &root,
    )
    .expect("resolução de $id dos 9 contratos AOS-* e 8 schemas AGI-GO deve passar");

    // 2. Negativo fail-closed: ausência de cada um dos 3 contratos AOS-* adicionais no registro de $id.
    for (aos_name, aos_uri) in [
        (
            "AOS-MEM-001",
            "https://arkhe.computer/schemas/aos/v1/AOS-MEM-001.schema.json",
        ),
        (
            "AOS-PROVENANCE-001",
            "https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json",
        ),
        (
            "AOS-EGRESS-001",
            "https://arkhe.computer/schemas/aos/v1/AOS-EGRESS-001.schema.json",
        ),
    ] {
        let mut missing_aos_registry = id_registry.clone();
        missing_aos_registry.remove(aos_uri);
        let err = validate_agi_go_cross_contract_parity_and_id_resolution(
            &missing_aos_registry,
            &agi_go_schemas_by_rel,
            &matrix,
            &root,
        )
        .expect_err("ausência de contrato AOS-* adicional no registro local deve falhar fechado");
        assert!(
            err.contains(aos_name),
            "erro deve mencionar '{aos_name}', obtido: {err}"
        );
    }

    // 3. Negativo fail-closed: $id forjado ou drift interno em $defs.ImmutableContractRefs dos 2 schemas consolidados.
    let mut forged_cognitive_defs = schemas.clone();
    forged_cognitive_defs
        .get_mut("AGI-GO-COGNITIVE-DELEGATION-001.schema.json")
        .expect("schema consolidado cognitive-delegation presente")["$defs"]
        ["ImmutableContractRefs"]["properties"]["AOS-AUTH-001"]["const"] =
        json!("https://evil.example/schemas/AOS-AUTH-001.schema.json");
    let err_forged_cog =
        validate_agi_go_immutable_contract_refs(&forged_cognitive_defs, &canonical_ids).expect_err(
            "$id forjado em $defs.ImmutableContractRefs de AGI-GO-COGNITIVE-DELEGATION-001 deve falhar fechado",
        );
    assert!(err_forged_cog.contains("$defs.ImmutableContractRefs"));
    assert!(err_forged_cog.contains("divergência de $id"));

    let mut forged_memory_defs = schemas.clone();
    forged_memory_defs
        .get_mut("AGI-GO-MEMORY-UCF-BOUNDARY-001.schema.json")
        .expect("schema consolidado memory-ucf-boundary presente")["$defs"]
        ["ImmutableContractRefs"]["properties"]["AOS-EGRESS-001"]["const"] =
        json!("https://evil.example/schemas/AOS-EGRESS-001.schema.json");
    let err_forged_mem =
        validate_agi_go_immutable_contract_refs(&forged_memory_defs, &canonical_ids).expect_err(
            "$id forjado em $defs.ImmutableContractRefs de AGI-GO-MEMORY-UCF-BOUNDARY-001 deve falhar fechado",
        );
    assert!(err_forged_mem.contains("divergência de $id"));

    let mut drifted_defs_ref = agi_go_schemas_by_rel.clone();
    drifted_defs_ref
        .get_mut("docs/contracts/AGI-GO-MEMORY-UCF-BOUNDARY-001.schema.json")
        .expect("schema memory-ucf-boundary presente")["$defs"]["ImmutableContractRefs"]
        ["properties"]["AOS-EGRESS-001"]["const"] =
        json!("https://arkhe.computer/schemas/aos/v1/AOS-RESOURCE-001.schema.json");
    let err_defs_drift = validate_agi_go_cross_contract_parity_and_id_resolution(
        &id_registry,
        &drifted_defs_ref,
        &matrix,
        &root,
    )
    .expect_err("divergência interna em $defs/ImmutableContractRefs deve falhar fechado");
    assert!(err_defs_drift.contains("divergência interna"));

    // 4. Negativo fail-closed: divergência de logical_contract.enum nos $defs dos 2 schemas consolidados.
    let mut divergent_cog_enum = schemas.clone();
    divergent_cog_enum
        .get_mut("AGI-GO-COGNITIVE-DELEGATION-001.schema.json")
        .expect("schema consolidado cognitive-delegation presente")["$defs"]
        ["DelegationAttenuation"]["properties"]["logical_contract"]["enum"]
        .as_array_mut()
        .expect("enum logical_contract")
        .push(json!("UNDECLARED_COGNITIVE_CONTRACT"));
    let err_cog_enum =
        validate_agi_go_cross_contract_enum_parity(&matrix, &divergent_cog_enum, &contracts_dir)
            .expect_err(
                "enum divergente em $defs de AGI-GO-COGNITIVE-DELEGATION-001 deve falhar fechado",
            );
    assert!(err_cog_enum.contains("enum divergente"));

    let mut forged_ucf_enum = schemas.clone();
    forged_ucf_enum
        .get_mut("AGI-GO-MEMORY-UCF-BOUNDARY-001.schema.json")
        .expect("schema memory-ucf-boundary presente")["$defs"]["EgressControl"]["properties"]
        ["logical_contract"]["enum"]
        .as_array_mut()
        .expect("array enum EgressControl.logical_contract")
        .push(json!("UNDECLARED_EGRESS_CONTRACT"));
    let err_ucf_enum =
        validate_agi_go_cross_contract_enum_parity(&matrix, &forged_ucf_enum, &contracts_dir)
            .expect_err("logical_contract forjado em EgressControl deve falhar fechado");
    assert!(err_ucf_enum.contains("UNDECLARED_EGRESS_CONTRACT"));

    let mut drifted_mem_meta = schemas.clone();
    drifted_mem_meta
        .get_mut("AGI-GO-MEMORY-UCF-BOUNDARY-001.schema.json")
        .expect("schema consolidado memory-ucf-boundary presente")["x-aos-contract"]
        ["logical_contracts"]
        .as_array_mut()
        .expect("array logical_contracts")
        .pop();
    let err_mem_meta =
        validate_agi_go_cross_contract_enum_parity(&matrix, &drifted_mem_meta, &contracts_dir)
            .expect_err(
                "divergência entre x-aos-contract.logical_contracts e $defs em AGI-GO-MEMORY-UCF-BOUNDARY-001 deve falhar fechado",
            );
    assert!(err_mem_meta.contains("divergência"));

    // 5. Negativo fail-closed: ausência de modules em AGI-GO-IDENTITY-LINEAGE-001 e nos 2 schemas consolidados, ou módulo inexistente.
    for target_file in [
        "AGI-GO-IDENTITY-LINEAGE-001.schema.json",
        "AGI-GO-COGNITIVE-DELEGATION-001.schema.json",
        "AGI-GO-MEMORY-UCF-BOUNDARY-001.schema.json",
    ] {
        let mut missing_modules = schemas.clone();
        missing_modules
            .get_mut(target_file)
            .expect("schema AGI-GO presente")["x-aos-contract"]
            .as_object_mut()
            .expect("objeto x-aos-contract")
            .remove("modules");
        let err_missing_mod = validate_priority_schemas_metadata_parity(&missing_modules, &matrix)
            .expect_err("omissão de x-aos-contract.modules deve falhar fechado");
        assert!(err_missing_mod.contains("modules obrigatório ausente"));
    }

    let mut invalid_consolidated_mod = schemas.clone();
    invalid_consolidated_mod
        .get_mut("AGI-GO-MEMORY-UCF-BOUNDARY-001.schema.json")
        .expect("schema memory-ucf-boundary presente")["x-aos-contract"]["modules"]
        .as_array_mut()
        .expect("array modules")
        .push(json!("M99"));
    let err_cons_mod =
        validate_priority_schemas_metadata_parity(&invalid_consolidated_mod, &matrix)
            .expect_err("módulo inexistente M99 em schema consolidado deve falhar fechado");
    assert!(err_cons_mod.contains("M99"));
}

fn extract_workflow_job_block<'a>(workflow_yml: &'a str, job_id: &str) -> Result<&'a str, String> {
    let header = format!("  {job_id}:");
    let mut start_offset: Option<usize> = None;
    let mut offset = 0usize;

    for line in workflow_yml.split_inclusive('\n') {
        let trimmed_end = line.trim_end_matches(['\r', '\n']);
        if let Some(start) = start_offset {
            let is_new_job = trimmed_end.starts_with("  ")
                && !trimmed_end.starts_with("   ")
                && !trimmed_end.trim_start().starts_with('#')
                && trimmed_end.ends_with(':');
            if is_new_job {
                return Ok(&workflow_yml[start..offset]);
            }
        } else if trimmed_end == header {
            start_offset = Some(offset);
        }
        offset += line.len();
    }

    match start_offset {
        Some(start) => Ok(&workflow_yml[start..]),
        None => Err(format!(
            "FAIL_CLOSED: job obrigatório `{job_id}` ausente em .github/workflows/contracts-guard.yml"
        )),
    }
}

const AGI_GO_BASELINE_DOC_PATH: &str = "docs/ARKHE-AGI-GO-V0.1-BASELINE.md";

fn extract_workflow_trigger_paths(
    workflow_yml: &str,
    trigger: &str,
) -> Result<BTreeSet<String>, String> {
    let mut in_on = false;
    let mut in_trigger = false;
    let mut in_paths = false;
    let mut found_paths = false;
    let mut paths = BTreeSet::new();
    let trigger_header = format!("{trigger}:");

    for raw_line in workflow_yml.lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start_matches(' ').len();

        if indent == 0 {
            if trimmed == "on:" {
                in_on = true;
                in_trigger = false;
                in_paths = false;
                continue;
            }
            if in_on {
                break;
            }
            continue;
        }

        if !in_on {
            continue;
        }

        if indent == 2 {
            if trimmed == trigger_header {
                in_trigger = true;
                in_paths = false;
            } else if in_trigger {
                break;
            }
            continue;
        }

        if !in_trigger {
            continue;
        }

        if indent == 4 {
            if trimmed == "paths:" {
                in_paths = true;
                found_paths = true;
            } else if in_paths {
                in_paths = false;
            }
            continue;
        }

        if in_paths && indent >= 6 {
            if let Some(rest) = trimmed.strip_prefix("- ") {
                let value_no_comment = rest.split('#').next().unwrap_or(rest).trim();
                let unquoted = value_no_comment
                    .strip_prefix('\'')
                    .and_then(|s| s.strip_suffix('\''))
                    .or_else(|| {
                        value_no_comment
                            .strip_prefix('"')
                            .and_then(|s| s.strip_suffix('"'))
                    })
                    .unwrap_or(value_no_comment);
                paths.insert(unquoted.to_string());
            }
        }
    }

    if !found_paths {
        return Err(format!(
            "FAIL_CLOSED: seção obrigatória `on.{trigger}.paths` ausente em .github/workflows/contracts-guard.yml"
        ));
    }

    Ok(paths)
}

fn validate_agi_go_f0_closed_inventory_and_ci_wiring(
    discovered_schema_paths: &BTreeSet<String>,
    contracts_guard_yml: &str,
) -> Result<(), String> {
    let expected_paths: BTreeSet<String> = AGI_GO_CONTRACT_SCHEMA_PATHS
        .iter()
        .map(|p| (*p).to_string())
        .collect();

    if expected_paths.len() != 8 {
        return Err(format!(
            "FAIL_CLOSED: catálogo canônico AGI_GO_CONTRACT_SCHEMA_PATHS deve conter exatamente 8 schemas, encontrados {}",
            expected_paths.len()
        ));
    }

    if discovered_schema_paths != &expected_paths {
        let missing: Vec<&String> = expected_paths.difference(discovered_schema_paths).collect();
        let unexpected: Vec<&String> = discovered_schema_paths
            .difference(&expected_paths)
            .collect();
        return Err(format!(
            "FAIL_CLOSED: inventário fechado de docs/contracts/AGI-GO-*.schema.json divergente (ausentes={missing:?}, não_registrados={unexpected:?})"
        ));
    }

    for trigger in ["push", "pull_request"] {
        let trigger_paths = extract_workflow_trigger_paths(contracts_guard_yml, trigger)?;
        if !trigger_paths.contains(AGI_GO_BASELINE_DOC_PATH) {
            return Err(format!(
                "FAIL_CLOSED: gatilho `on.{trigger}.paths` em .github/workflows/contracts-guard.yml não inclui `{AGI_GO_BASELINE_DOC_PATH}`"
            ));
        }
    }

    let job_block = extract_workflow_job_block(contracts_guard_yml, "agi-go-f0-guard")?;
    for required_path in [
        "'scripts/verify_agi_go_f0_readiness.py'",
        "'tests/test_verify_agi_go_f0_readiness.py'",
    ] {
        let occurrences = contracts_guard_yml.matches(required_path).count();
        if occurrences < 2 {
            return Err(format!(
                "FAIL_CLOSED: gatilhos `paths` (push e pull_request) em .github/workflows/contracts-guard.yml devem referenciar `{required_path}` (ocorrências={occurrences})"
            ));
        }
    }

    for required_token in [
        "toolchain: \"1.96.0\"",
        "jsonschema==4.23.0",
        "Draft202012Validator.check_schema",
        "python3 -O scripts/verify_agi_go_f0_readiness.py --self-test --json",
        "python3 -O scripts/verify_agi_go_f0_readiness.py --json",
        "python3 -O -m unittest tests/test_verify_agi_go_f0_readiness.py",
        "cargo test --locked -p arkhe-os-core --test agi_go_f0_contract_parity_test",
    ] {
        if !job_block.contains(required_token) {
            return Err(format!(
                "FAIL_CLOSED: job `agi-go-f0-guard` em .github/workflows/contracts-guard.yml não contém `{required_token}`"
            ));
        }
    }

    for rel_path in AGI_GO_CONTRACT_SCHEMA_PATHS {
        if !job_block.contains(rel_path) {
            return Err(format!(
                "FAIL_CLOSED: job `agi-go-f0-guard` em .github/workflows/contracts-guard.yml não referencia o schema obrigatório `{rel_path}`"
            ));
        }
    }

    Ok(())
}

#[test]
fn agi_go_f0_closed_schema_inventory_and_contracts_guard_wired() {
    let root = repo_root();
    let contracts_dir = root.join("docs/contracts");
    let schemas = load_all_agi_go_schemas(&contracts_dir)
        .expect("leitura dos 8 schemas docs/contracts/AGI-GO-*.schema.json");
    let discovered_paths: BTreeSet<String> = schemas
        .keys()
        .map(|name| format!("docs/contracts/{name}"))
        .collect();

    assert_eq!(
        AGI_GO_CONTRACT_SCHEMA_PATHS.len(),
        8,
        "AGI_GO_CONTRACT_SCHEMA_PATHS deve listar exatamente os 8 schemas AGI-GO F0"
    );
    assert_eq!(
        discovered_paths.len(),
        8,
        "docs/contracts/ deve conter exatamente 8 schemas AGI-GO-*.schema.json"
    );

    for (name, schema) in &schemas {
        assert_eq!(
            schema.get("$schema").and_then(Value::as_str),
            Some("https://json-schema.org/draft/2020-12/schema"),
            "docs/contracts/{name} deve declarar JSON Schema Draft 2020-12"
        );
    }

    for required_verifier_file in [
        "scripts/verify_agi_go_f0_readiness.py",
        "tests/test_verify_agi_go_f0_readiness.py",
    ] {
        assert!(
            root.join(required_verifier_file).is_file(),
            "artefato obrigatório do verificador AGI-GO F0 ausente: {required_verifier_file}"
        );
    }

    let workflow_rel = ".github/workflows/contracts-guard.yml";
    let workflow_yml = fs::read_to_string(root.join(workflow_rel))
        .unwrap_or_else(|e| panic!("workflow obrigatório '{workflow_rel}' ausente: {e}"));

    validate_agi_go_f0_closed_inventory_and_ci_wiring(&discovered_paths, &workflow_yml).expect(
        "inventário fechado dos 8 schemas AGI-GO F0 e fiação em contracts-guard.yml devem passar",
    );

    // Testes negativos fail-closed: remoção de schema, schema não registrado,
    // remoção do gatilho do baseline normativo e desacoplamento do job CI.
    let mut missing_one = discovered_paths.clone();
    missing_one.remove("docs/contracts/AGI-GO-MEMORY-UCF-BOUNDARY-001.schema.json");
    assert!(
        validate_agi_go_f0_closed_inventory_and_ci_wiring(&missing_one, &workflow_yml).is_err(),
        "remoção de um dos 8 schemas AGI-GO-*.schema.json deve falhar fechado"
    );

    let mut extra_one = discovered_paths.clone();
    extra_one.insert("docs/contracts/AGI-GO-UNREGISTERED-999.schema.json".to_string());
    assert!(
        validate_agi_go_f0_closed_inventory_and_ci_wiring(&extra_one, &workflow_yml).is_err(),
        "adição de schema AGI-GO-*.schema.json fora do inventário fechado deve falhar fechado"
    );

    let baseline_trigger_line = format!("      - '{AGI_GO_BASELINE_DOC_PATH}'\n");
    let without_push_baseline_trigger = workflow_yml.replacen(&baseline_trigger_line, "", 1);
    let err_push_trigger = validate_agi_go_f0_closed_inventory_and_ci_wiring(
        &discovered_paths,
        &without_push_baseline_trigger,
    )
    .expect_err(
        "remoção de docs/ARKHE-AGI-GO-V0.1-BASELINE.md de on.push.paths deve falhar fechado",
    );
    assert!(
        err_push_trigger.contains("on.push.paths")
            && err_push_trigger.contains(AGI_GO_BASELINE_DOC_PATH),
        "erro esperado para remoção em on.push.paths, obtido: {err_push_trigger}"
    );

    let without_pr_baseline_trigger = {
        let last_idx = workflow_yml.rfind(&baseline_trigger_line).expect(
            "entrada de docs/ARKHE-AGI-GO-V0.1-BASELINE.md presente em on.pull_request.paths",
        );
        let mut mutated = String::with_capacity(workflow_yml.len());
        mutated.push_str(&workflow_yml[..last_idx]);
        mutated.push_str(&workflow_yml[last_idx + baseline_trigger_line.len()..]);
        mutated
    };
    let err_pr_trigger = validate_agi_go_f0_closed_inventory_and_ci_wiring(
        &discovered_paths,
        &without_pr_baseline_trigger,
    )
    .expect_err(
        "remoção de docs/ARKHE-AGI-GO-V0.1-BASELINE.md de on.pull_request.paths deve falhar fechado",
    );
    assert!(
        err_pr_trigger.contains("on.pull_request.paths")
            && err_pr_trigger.contains(AGI_GO_BASELINE_DOC_PATH),
        "erro esperado para remoção em on.pull_request.paths, obtido: {err_pr_trigger}"
    );

    let without_both_baseline_triggers = workflow_yml.replace(&baseline_trigger_line, "");
    assert!(
        validate_agi_go_f0_closed_inventory_and_ci_wiring(
            &discovered_paths,
            &without_both_baseline_triggers,
        )
        .is_err(),
        "remoção de docs/ARKHE-AGI-GO-V0.1-BASELINE.md de ambos os gatilhos push/pull_request deve falhar fechado"
    );

    let without_parity_cmd = workflow_yml.replace(
        "cargo test --locked -p arkhe-os-core --test agi_go_f0_contract_parity_test",
        "echo skipped",
    );
    assert!(
        validate_agi_go_f0_closed_inventory_and_ci_wiring(&discovered_paths, &without_parity_cmd)
            .is_err(),
        "remoção de agi_go_f0_contract_parity_test do job agi-go-f0-guard deve falhar fechado"
    );

    let without_verifier_self_test = workflow_yml.replace(
        "python3 -O scripts/verify_agi_go_f0_readiness.py --self-test --json",
        "echo skipped",
    );
    assert!(
        validate_agi_go_f0_closed_inventory_and_ci_wiring(
            &discovered_paths,
            &without_verifier_self_test
        )
        .is_err(),
        "remoção do --self-test de verify_agi_go_f0_readiness.py do job agi-go-f0-guard deve falhar fechado"
    );

    let without_verifier_unittest = workflow_yml.replace(
        "python3 -O -m unittest tests/test_verify_agi_go_f0_readiness.py",
        "echo skipped",
    );
    assert!(
        validate_agi_go_f0_closed_inventory_and_ci_wiring(
            &discovered_paths,
            &without_verifier_unittest
        )
        .is_err(),
        "remoção da suíte unittest de verify_agi_go_f0_readiness.py do job agi-go-f0-guard deve falhar fechado"
    );

    let without_job = workflow_yml.replace("  agi-go-f0-guard:", "  removed-job:");
    assert!(
        validate_agi_go_f0_closed_inventory_and_ci_wiring(&discovered_paths, &without_job).is_err(),
        "remoção do job dedicado agi-go-f0-guard em contracts-guard.yml deve falhar fechado"
    );
}

const SHA256_PREFIXED_PATTERN: &str = r"^sha256:[0-9a-f]{64}$";
const SHA256_PREFIXED_EXACT_LEN: u64 = 71;

fn validate_sha256_pattern_length_bounds(node: &Value, path: &str) -> Result<usize, String> {
    let mut checked = 0usize;
    match node {
        Value::Object(obj) => {
            if obj.get("pattern").and_then(Value::as_str) == Some(SHA256_PREFIXED_PATTERN) {
                let min_len = obj.get("minLength").and_then(Value::as_u64);
                let max_len = obj.get("maxLength").and_then(Value::as_u64);
                if min_len != Some(SHA256_PREFIXED_EXACT_LEN)
                    || max_len != Some(SHA256_PREFIXED_EXACT_LEN)
                {
                    return Err(format!(
                        "{path}: campo com pattern '{SHA256_PREFIXED_PATTERN}' deve declarar minLength == {SHA256_PREFIXED_EXACT_LEN} e maxLength == {SHA256_PREFIXED_EXACT_LEN} (obtido minLength={min_len:?}, maxLength={max_len:?})"
                    ));
                }
                checked += 1;
            }
            for (key, sub) in obj {
                checked += validate_sha256_pattern_length_bounds(sub, &format!("{path}.{key}"))?;
            }
        }
        Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                checked += validate_sha256_pattern_length_bounds(item, &format!("{path}[{idx}]"))?;
            }
        }
        _ => {}
    }
    Ok(checked)
}

#[test]
fn agi_go_f0_all_sha256_pattern_fields_enforce_exact_length_71() {
    let mut total_fields = 0usize;
    for rel_path in AGI_GO_CONTRACT_SCHEMA_PATHS {
        let schema = load_contract_schema(rel_path);
        let count =
            validate_sha256_pattern_length_bounds(&schema, rel_path).unwrap_or_else(|err| {
                panic!("falha na guarda fail-closed de comprimento sha256 em {rel_path}: {err}")
            });
        total_fields += count;
    }
    assert_eq!(
        total_fields, 26,
        "esperados exatamente 26 campos com pattern '{SHA256_PREFIXED_PATTERN}' nos 8 schemas AGI-GO, encontrados {total_fields}"
    );

    // Guarda negativa fail-closed: omissão ou divergência de minLength/maxLength deve falhar.
    let missing_min = json!({
        "type": "string",
        "maxLength": 71,
        "pattern": SHA256_PREFIXED_PATTERN
    });
    assert!(
        validate_sha256_pattern_length_bounds(&missing_min, "$.missing_min").is_err(),
        "campo sha256 sem minLength == 71 deve falhar fechado"
    );

    let missing_max = json!({
        "type": "string",
        "minLength": 71,
        "pattern": SHA256_PREFIXED_PATTERN
    });
    assert!(
        validate_sha256_pattern_length_bounds(&missing_max, "$.missing_max").is_err(),
        "campo sha256 sem maxLength == 71 deve falhar fechado"
    );

    let wrong_bounds = json!({
        "type": "string",
        "minLength": 70,
        "maxLength": 72,
        "pattern": SHA256_PREFIXED_PATTERN
    });
    assert!(
        validate_sha256_pattern_length_bounds(&wrong_bounds, "$.wrong_bounds").is_err(),
        "campo sha256 com limites diferentes de 71 deve falhar fechado"
    );

    // Validação direta contra payload válido e payload com quebra de linha final.
    let canonical_field = json!({
        "type": "string",
        "minLength": 71,
        "maxLength": 71,
        "pattern": SHA256_PREFIXED_PATTERN
    });
    let valid_digest = format!("sha256:{}", "a".repeat(64));
    let trailing_newline_digest = format!("{valid_digest}\n");
    validate_against_schema(&canonical_field, &json!(valid_digest), "$.digest")
        .expect("digest sha256 canônico de 71 caracteres deve ser aceito");
    assert!(
        validate_against_schema(
            &canonical_field,
            &json!(trailing_newline_digest),
            "$.digest"
        )
        .is_err(),
        "digest sha256 com quebra de linha final deve ser rejeitado (fail-closed)"
    );
}
