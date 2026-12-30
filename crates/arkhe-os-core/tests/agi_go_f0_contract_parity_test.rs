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
    let schema_obj = schema
        .as_object()
        .ok_or_else(|| format!("{path}: nó de schema deve ser objeto JSON"))?;

    if let Some(one_of) = schema_obj.get("oneOf").and_then(Value::as_array) {
        let mut matches = 0usize;
        let mut errors = Vec::new();
        for branch in one_of {
            match validate_against_schema(branch, instance, path) {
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
            validate_against_schema(branch, instance, &format!("{path}.allOf[{idx}]"))?;
        }
    }

    if let Some(if_schema) = schema_obj.get("if") {
        if validate_against_schema(if_schema, instance, &format!("{path}.if")).is_ok() {
            if let Some(then_schema) = schema_obj.get("then") {
                validate_against_schema(then_schema, instance, &format!("{path}.then"))?;
            }
        } else if let Some(else_schema) = schema_obj.get("else") {
            validate_against_schema(else_schema, instance, &format!("{path}.else"))?;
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
                validate_against_schema(item_schema, item, &format!("{path}[{idx}]"))?;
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
                    validate_against_schema(prop_schema, val, &format!("{path}.{key}"))?;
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

const REQUIRED_AGI_GO_CANONICAL_PLANES: &[&str] =
    &["P10", "P9", "P8", "P7", "P6", "P5", "P4", "P3", "P2", "P1"];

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
    "a5wCKwJtJzo",
    "canonical_taxonomy",
    "legacy_aliases",
    "P10..P1",
    "#531",
    "#527",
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
    non_duplication_boundaries: Vec<AgiGoBoundaryEntry>,
    planes: Vec<AgiGoPlaneEntry>,
    modules: Vec<AgiGoModuleEntry>,
    logical_contracts: Vec<AgiGoContractEntry>,
    decisions: Vec<AgiGoSimpleEntry>,
    test_categories: Vec<AgiGoNamedEntry>,
    blockers: Vec<AgiGoBlockerEntry>,
    roadmap_phases: Vec<AgiGoPhaseEntry>,
    invariants: Vec<AgiGoInvariantEntry>,
    threats: Vec<AgiGoThreatEntry>,
    canonical_taxonomy: AgiGoCanonicalTaxonomy,
    legacy_aliases: AgiGoLegacyAliases,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgiGoCanonicalTaxonomy {
    taxonomy_status: String,
    loop_id: String,
    plane_order: String,
    planes: Vec<AgiGoPlaneEntry>,
    modules: Vec<AgiGoModuleEntry>,
    invariants: Vec<AgiGoCanonicalInvariantEntry>,
    decisions: Vec<AgiGoSimpleEntry>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgiGoCanonicalInvariantEntry {
    id: String,
    name: String,
    statement: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgiGoLegacyAliases {
    source_prs: Vec<String>,
    deprecation_policy: String,
    planes: Vec<AgiGoAliasMapping>,
    modules: Vec<AgiGoAliasMapping>,
    invariants: Vec<AgiGoAliasMapping>,
    decisions: Vec<AgiGoAliasMapping>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct AgiGoAliasMapping {
    legacy_id: String,
    canonical_id: String,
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
struct AgiGoBlockerEntry {
    id: String,
    target_phase: String,
    status: String,
    summary: String,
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

    if matrix.logical_contracts.len() != 18 {
        return Err(format!(
            "matriz AGI.go deve declarar exatamente 18 contratos lógicos (obtido {})",
            matrix.logical_contracts.len()
        ));
    }
    let contract_ids: BTreeSet<&str> = matrix
        .logical_contracts
        .iter()
        .map(|c| c.id.as_str())
        .collect();
    if contract_ids.len() != 18 {
        return Err("contratos lógicos duplicados na matriz AGI.go".to_string());
    }
    for req_contract in REQUIRED_AGI_GO_KEY_CONTRACTS {
        if !contract_ids.contains(*req_contract) {
            return Err(format!(
                "contrato lógico obrigatório `{req_contract}` ausente na matriz AGI.go"
            ));
        }
    }
    for contract in &matrix.logical_contracts {
        if contract.kind.trim().is_empty()
            || contract.status.trim().is_empty()
            || contract.schema_ref.trim().is_empty()
        {
            return Err(format!(
                "contrato lógico {} possui campos obrigatórios vazios",
                contract.id
            ));
        }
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
    for blocker in &matrix.blockers {
        if blocker.status != "OPEN (BLOCKING)"
            || blocker.target_phase.trim().is_empty()
            || blocker.summary.trim().is_empty()
        {
            return Err(format!(
                "bloqueio {} deve permanecer em `OPEN (BLOCKING)` na Fase F0 (obtido `{}`)",
                blocker.id, blocker.status
            ));
        }
    }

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

    validate_agi_go_canonical_taxonomy_and_legacy_aliases(matrix)?;

    let mut go_files = Vec::new();
    collect_go_files_recursive(scan_root, &mut go_files)?;
    if !go_files.is_empty() {
        return Err(format!(
            "violação AGI-GO-I12 / D-008: código Go proibido detectado sob trava IMPLEMENTATION=NOT_AUTHORIZED: {:?}",
            go_files
        ));
    }

    for contract in &matrix.logical_contracts {
        if contract.schema_ref == "pending:F1" {
            continue;
        }
        let rel = Path::new(&contract.schema_ref);
        if rel.is_absolute()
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
    }

    Ok(())
}

fn validate_agi_go_alias_bijection<'a>(
    kind: &str,
    entries: &'a [AgiGoAliasMapping],
    expected_legacy: &[&str],
    expected_canonical: &[&str],
) -> Result<BTreeMap<&'a str, &'a str>, String> {
    let mut legacy_to_canonical = BTreeMap::new();
    let mut seen_canonical = BTreeSet::new();
    for entry in entries {
        if legacy_to_canonical
            .insert(entry.legacy_id.as_str(), entry.canonical_id.as_str())
            .is_some()
        {
            return Err(format!(
                "violação de bijeção em legacy_aliases.{kind}: legacy_id duplicado `{}`",
                entry.legacy_id
            ));
        }
        if !seen_canonical.insert(entry.canonical_id.as_str()) {
            return Err(format!(
                "violação de bijeção em legacy_aliases.{kind}: canonical_id duplicado `{}`",
                entry.canonical_id
            ));
        }
    }

    let expected_legacy_set: BTreeSet<&str> = expected_legacy.iter().copied().collect();
    let actual_legacy_set: BTreeSet<&str> = legacy_to_canonical.keys().copied().collect();
    if actual_legacy_set != expected_legacy_set {
        return Err(format!(
            "violação de bijeção em legacy_aliases.{kind}: domínio legado divergente (esperado {}, obtido {})",
            expected_legacy_set.len(),
            actual_legacy_set.len()
        ));
    }

    let expected_canonical_set: BTreeSet<&str> = expected_canonical.iter().copied().collect();
    if seen_canonical != expected_canonical_set {
        return Err(format!(
            "violação de bijeção em legacy_aliases.{kind}: contradomínio canônico divergente (esperado {}, obtido {})",
            expected_canonical_set.len(),
            seen_canonical.len()
        ));
    }

    Ok(legacy_to_canonical)
}

fn validate_agi_go_canonical_taxonomy_and_legacy_aliases(
    matrix: &AgiGoAdversarialMatrix,
) -> Result<(), String> {
    let canonical = &matrix.canonical_taxonomy;
    if canonical.taxonomy_status != "PRIMARY_CANONICAL" {
        return Err(format!(
            "canonical_taxonomy.taxonomy_status inválido: `{}` (obrigatório PRIMARY_CANONICAL)",
            canonical.taxonomy_status
        ));
    }
    if canonical.loop_id != "a5wCKwJtJzo" {
        return Err(format!(
            "canonical_taxonomy.loop_id inválido: `{}` (obrigatório a5wCKwJtJzo)",
            canonical.loop_id
        ));
    }
    if canonical.plane_order != "P10..P1" {
        return Err(format!(
            "canonical_taxonomy.plane_order inválido: `{}` (obrigatório P10..P1)",
            canonical.plane_order
        ));
    }

    let canonical_plane_ids: Vec<&str> = canonical.planes.iter().map(|p| p.id.as_str()).collect();
    if canonical_plane_ids != REQUIRED_AGI_GO_CANONICAL_PLANES {
        return Err(format!(
            "canonical_taxonomy.planes deve seguir estritamente a ordem canônica P10..P1 (obtido {:?})",
            canonical_plane_ids
        ));
    }

    let canonical_module_ids: Vec<&str> = canonical.modules.iter().map(|m| m.id.as_str()).collect();
    validate_id_coverage(
        "módulo canônico AGI.go",
        REQUIRED_AGI_GO_MODULES,
        &canonical_module_ids,
    )?;

    let mut plane_module_coverage = BTreeSet::new();
    for plane in &canonical.planes {
        if plane.name.trim().is_empty() || plane.modules.len() != 3 {
            return Err(format!(
                "plano canônico {} deve possuir nome não vazio e exatamente 3 módulos",
                plane.id
            ));
        }
        for mid in &plane.modules {
            if !plane_module_coverage.insert(mid.as_str()) {
                return Err(format!(
                    "módulo canônico `{mid}` atribuído a mais de um plano em canonical_taxonomy"
                ));
            }
        }
    }
    if plane_module_coverage.len() != REQUIRED_AGI_GO_MODULES.len() {
        return Err("canonical_taxonomy.planes não cobre 100% dos módulos M01..M30".to_string());
    }

    let mut module_plane_map = BTreeMap::new();
    for module in &canonical.modules {
        if module.status != "NOT_AUTHORIZED"
            || module.name.trim().is_empty()
            || !REQUIRED_AGI_GO_CANONICAL_PLANES.contains(&module.plane.as_str())
        {
            return Err(format!(
                "módulo canônico {} inválido ou fora de NOT_AUTHORIZED em F0",
                module.id
            ));
        }
        module_plane_map.insert(module.id.as_str(), module.plane.as_str());
    }
    for (mid, expected_plane) in [
        ("M07", "P8"),
        ("M08", "P8"),
        ("M09", "P8"),
        ("M22", "P3"),
        ("M23", "P3"),
        ("M27", "P2"),
    ] {
        if module_plane_map.get(mid).copied() != Some(expected_plane) {
            return Err(format!(
                "ancoragem canônica quebrada: módulo `{mid}` deve pertencer ao plano `{expected_plane}`"
            ));
        }
    }

    let canonical_inv_ids: Vec<&str> = canonical.invariants.iter().map(|i| i.id.as_str()).collect();
    validate_id_coverage(
        "invariante canônico AGI.go",
        REQUIRED_AGI_GO_INVARIANTS,
        &canonical_inv_ids,
    )?;
    for inv in &canonical.invariants {
        if inv.name.trim().is_empty() || inv.statement.trim().is_empty() {
            return Err(format!("invariante canônico {} incompleto", inv.id));
        }
    }

    let canonical_dec_ids: Vec<&str> = canonical.decisions.iter().map(|d| d.id.as_str()).collect();
    validate_id_coverage(
        "decisão canônica AGI.go",
        REQUIRED_AGI_GO_DECISIONS,
        &canonical_dec_ids,
    )?;
    for dec in &canonical.decisions {
        if dec.title.trim().is_empty() {
            return Err(format!("decisão canônica {} sem título", dec.id));
        }
    }

    let aliases = &matrix.legacy_aliases;
    if !aliases.source_prs.iter().any(|pr| pr == "#531")
        || !aliases.source_prs.iter().any(|pr| pr == "#527")
    {
        return Err(
            "legacy_aliases.source_prs deve referenciar explicitamente #531 e #527".to_string(),
        );
    }
    if aliases.deprecation_policy != "TRANSITIONAL_READ_ONLY_COMPATIBILITY" {
        return Err(format!(
            "legacy_aliases.deprecation_policy inválido: `{}`",
            aliases.deprecation_policy
        ));
    }

    let legacy_plane_ids: Vec<&str> = matrix.planes.iter().map(|p| p.id.as_str()).collect();
    let legacy_module_ids: Vec<&str> = matrix.modules.iter().map(|m| m.id.as_str()).collect();
    let legacy_inv_ids: Vec<&str> = matrix.invariants.iter().map(|i| i.id.as_str()).collect();
    let legacy_dec_ids: Vec<&str> = matrix.decisions.iter().map(|d| d.id.as_str()).collect();

    let plane_bijection = validate_agi_go_alias_bijection(
        "planes",
        &aliases.planes,
        &legacy_plane_ids,
        &canonical_plane_ids,
    )?;
    let module_bijection = validate_agi_go_alias_bijection(
        "modules",
        &aliases.modules,
        &legacy_module_ids,
        &canonical_module_ids,
    )?;
    let inv_bijection = validate_agi_go_alias_bijection(
        "invariants",
        &aliases.invariants,
        &legacy_inv_ids,
        &canonical_inv_ids,
    )?;
    let dec_bijection = validate_agi_go_alias_bijection(
        "decisions",
        &aliases.decisions,
        &legacy_dec_ids,
        &canonical_dec_ids,
    )?;

    for (legacy, canonical_expected) in [("P1", "P10"), ("P6", "P8"), ("P10", "P1")] {
        if plane_bijection.get(legacy).copied() != Some(canonical_expected) {
            return Err(format!(
                "bijeção legacy_aliases.planes divergente para `{legacy}` -> `{canonical_expected}`"
            ));
        }
    }
    for (legacy, canonical_expected) in [
        ("M16", "M07"),
        ("M17", "M08"),
        ("M18", "M09"),
        ("M07", "M22"),
        ("M08", "M23"),
        ("M27", "M27"),
    ] {
        if module_bijection.get(legacy).copied() != Some(canonical_expected) {
            return Err(format!(
                "bijeção legacy_aliases.modules divergente para `{legacy}` -> `{canonical_expected}`"
            ));
        }
    }
    for (legacy, canonical_expected) in [
        ("AGI-GO-I08", "AGI-GO-I03"),
        ("AGI-GO-I04", "AGI-GO-I05"),
        ("AGI-GO-I11", "AGI-GO-I07"),
        ("AGI-GO-I07", "AGI-GO-I10"),
    ] {
        if inv_bijection.get(legacy).copied() != Some(canonical_expected) {
            return Err(format!(
                "bijeção legacy_aliases.invariants divergente para `{legacy}` -> `{canonical_expected}`"
            ));
        }
    }
    for (legacy, canonical_expected) in [("D-001", "D-001"), ("D-003", "D-002"), ("D-002", "D-003")]
    {
        if dec_bijection.get(legacy).copied() != Some(canonical_expected) {
            return Err(format!(
                "bijeção legacy_aliases.decisions divergente para `{legacy}` -> `{canonical_expected}`"
            ));
        }
    }

    Ok(())
}

fn valid_agi_go_resource_governance_payload() -> Value {
    json!({
        "schema_version": "agi.go.resource_governance.v0.1",
        "contract_id": "AGI-GO-RESOURCE-GOVERNANCE-001",
        "governance_policy_id": "agi-go-lineage-budget-policy-001",
        "lineage_id": "lineage-root-001",
        "root_agent_id": "agent-root-001",
        "parent_agent_id": null,
        "delegation_depth": 0,
        "max_delegation_depth": 4,
        "budget_conservation": {
            "invariant_id": "AGI-GO-I05",
            "formula": "B_descendentes <= B_linhagem",
            "accounting_unit": "COMPUTE_UNITS",
            "lineage_budget_ceiling": 1000,
            "parent_reserved_budget": 250,
            "descendants_allocated_budget": 600,
            "remaining_budget": 150,
            "allow_delegation_budget_expansion": false,
            "allow_unaccounted_spawn": false,
            "overflow_policy": "FAIL_CLOSED_DENY",
            "verdict": "CONSERVED_ALLOW",
            "denial_reasons": [],
            "descendant_allocations": [
                {
                    "agent_id": "agent-child-001",
                    "parent_agent_id": "agent-root-001",
                    "lineage_id": "lineage-root-001",
                    "delegation_depth": 1,
                    "allocated_budget": 400,
                    "sub_delegable": true
                },
                {
                    "agent_id": "agent-child-002",
                    "parent_agent_id": "agent-root-001",
                    "lineage_id": "lineage-root-001",
                    "delegation_depth": 1,
                    "allocated_budget": 200,
                    "sub_delegable": false
                }
            ]
        },
        "sandbox_isolation_amendment": "DEFERRED_TO_V0_2_AGI_GO_I03_M22",
        "epistemic_local_equals_verified": false,
        "implementation_lock": "IMPLEMENTATION_NOT_AUTHORIZED",
        "freeze_lock": "FREEZE_NOT_AUTHORIZED",
        "resource_policy_ref": "aos-resource-policy-001",
        "intent_record_ref": "aos-intent-record-001",
        "immutable_contract_refs": {
            "resource_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-RESOURCE-001.schema.json",
            "auth_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
            "effect_contract_id": "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
            "recovery_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json"
        },
        "evidence_digest": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    })
}

fn validate_agi_go_lineage_budget_conservation(
    schema: &Value,
    instance: &Value,
    label: &str,
) -> Result<(), String> {
    validate_against_schema(schema, instance, label)?;

    let root_lineage = instance["lineage_id"]
        .as_str()
        .ok_or_else(|| format!("{label}: lineage_id ausente"))?;
    let delegation_depth = instance["delegation_depth"]
        .as_u64()
        .ok_or_else(|| format!("{label}: delegation_depth inválido"))?;
    let max_delegation_depth = instance["max_delegation_depth"]
        .as_u64()
        .ok_or_else(|| format!("{label}: max_delegation_depth inválido"))?;

    let bc = &instance["budget_conservation"];
    let ceiling = bc["lineage_budget_ceiling"]
        .as_u64()
        .ok_or_else(|| format!("{label}: lineage_budget_ceiling inválido"))?;
    let parent_reserved = bc["parent_reserved_budget"]
        .as_u64()
        .ok_or_else(|| format!("{label}: parent_reserved_budget inválido"))?;
    let descendants_allocated = bc["descendants_allocated_budget"]
        .as_u64()
        .ok_or_else(|| format!("{label}: descendants_allocated_budget inválido"))?;
    let remaining = bc["remaining_budget"]
        .as_u64()
        .ok_or_else(|| format!("{label}: remaining_budget inválido"))?;
    let verdict = bc["verdict"]
        .as_str()
        .ok_or_else(|| format!("{label}: verdict inválido"))?;
    let descendants = bc["descendant_allocations"]
        .as_array()
        .ok_or_else(|| format!("{label}: descendant_allocations inválido"))?;

    let mut descendants_sum = 0u64;
    let mut depth_overflow = delegation_depth > max_delegation_depth;
    for (idx, desc) in descendants.iter().enumerate() {
        let desc_lineage = desc["lineage_id"]
            .as_str()
            .ok_or_else(|| format!("{label}: descendant_allocations[{idx}].lineage_id ausente"))?;
        if desc_lineage != root_lineage {
            return Err(format!(
                "{label}: violação AGI-GO-I05 — descendente[{idx}] pertence à linhagem '{desc_lineage}' divergente de '{root_lineage}'"
            ));
        }
        let desc_depth = desc["delegation_depth"].as_u64().ok_or_else(|| {
            format!("{label}: descendant_allocations[{idx}].delegation_depth inválido")
        })?;
        if desc_depth <= delegation_depth {
            return Err(format!(
                "{label}: violação AGI-GO-I05 — descendente[{idx}] deve ter delegation_depth ({desc_depth}) > raiz ({delegation_depth})"
            ));
        }
        if desc_depth > max_delegation_depth {
            depth_overflow = true;
        }
        let alloc = desc["allocated_budget"].as_u64().ok_or_else(|| {
            format!("{label}: descendant_allocations[{idx}].allocated_budget inválido")
        })?;
        descendants_sum = descendants_sum.checked_add(alloc).ok_or_else(|| {
            format!("{label}: overflow aritmético ao somar descendant_allocations")
        })?;
    }

    if descendants_sum != descendants_allocated {
        return Err(format!(
            "{label}: violação AGI-GO-I05 — soma das sub-alocações ({descendants_sum}) difere de descendants_allocated_budget ({descendants_allocated})"
        ));
    }

    let total_committed = parent_reserved.checked_add(descendants_allocated);
    let budget_overflow = descendants_allocated > ceiling
        || total_committed.is_none_or(|committed| committed > ceiling);

    match verdict {
        "CONSERVED_ALLOW" => {
            if depth_overflow {
                return Err(format!(
                    "{label}: violação AGI-GO-I05 — CONSERVED_ALLOW proibido quando delegation_depth excede max_delegation_depth ({max_delegation_depth})"
                ));
            }
            if budget_overflow {
                return Err(format!(
                    "{label}: violação AGI-GO-I05 — B_descendentes ({descendants_allocated}) ou total comprometido excede B_linhagem ({ceiling})"
                ));
            }
            let total_accounted = total_committed
                .and_then(|c| c.checked_add(remaining))
                .ok_or_else(|| {
                    format!("{label}: overflow aritmético na conservação de orçamento")
                })?;
            if total_accounted != ceiling {
                return Err(format!(
                    "{label}: violação AGI-GO-I05 — conservação exata quebrada (parent_reserved + descendants_allocated + remaining = {total_accounted} != ceiling {ceiling})"
                ));
            }
        }
        "OVERFLOW_DENY" => {
            if !budget_overflow && !depth_overflow {
                return Err(format!(
                    "{label}: OVERFLOW_DENY exige condição real de estouro de orçamento ou profundidade"
                ));
            }
            if remaining != 0 {
                return Err(format!(
                    "{label}: OVERFLOW_DENY deve declarar remaining_budget == 0 (obtido {remaining})"
                ));
            }
        }
        "INDETERMINATE_DENY" => {}
        other => {
            return Err(format!("{label}: veredito desconhecido '{other}'"));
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

    // Caso negativo fail-closed: schema_ref quebrado em logical_contracts
    let mut broken_schema_ref_matrix = matrix.clone();
    if let Some(contract) = broken_schema_ref_matrix
        .logical_contracts
        .iter_mut()
        .find(|c| c.id == "AGI-GO-IDENTITY-LINEAGE-001")
    {
        contract.schema_ref = "docs/contracts/AGI-GO-INEXISTENTE-999.schema.json".to_string();
    }
    let err_broken_schema =
        validate_agi_go_v01_baseline_and_matrix(&baseline_md, &broken_schema_ref_matrix, &root)
            .expect_err("schema_ref quebrado em logical_contracts deve falhar fechado");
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

    // Casos negativos fail-closed: bijeção legacy_aliases <-> canonical_taxonomy e loop a5wCKwJtJzo
    let mut dup_canonical_inv = matrix.clone();
    dup_canonical_inv.legacy_aliases.invariants[0].canonical_id = "AGI-GO-I05".to_string();
    let err_dup = validate_agi_go_v01_baseline_and_matrix(&baseline_md, &dup_canonical_inv, &root)
        .expect_err("colisão de canonical_id em legacy_aliases.invariants deve quebrar bijeção");
    assert!(err_dup.contains("violação de bijeção"));

    let mut missing_plane_alias = matrix.clone();
    missing_plane_alias.legacy_aliases.planes.pop();
    let err_missing_alias =
        validate_agi_go_v01_baseline_and_matrix(&baseline_md, &missing_plane_alias, &root)
            .expect_err("omissão de alias em legacy_aliases.planes deve quebrar bijeção");
    assert!(err_missing_alias.contains("violação de bijeção"));

    let mut wrong_loop = matrix.clone();
    wrong_loop.canonical_taxonomy.loop_id = "invalid-loop".to_string();
    let err_loop = validate_agi_go_v01_baseline_and_matrix(&baseline_md, &wrong_loop, &root)
        .expect_err("loop_id divergente de a5wCKwJtJzo deve falhar fechado");
    assert!(err_loop.contains("a5wCKwJtJzo"));

    let mut inverted_planes = matrix.clone();
    inverted_planes.canonical_taxonomy.planes.reverse();
    let err_order = validate_agi_go_v01_baseline_and_matrix(&baseline_md, &inverted_planes, &root)
        .expect_err("ordem invertida P1..P10 em canonical_taxonomy.planes deve falhar fechado");
    assert!(err_order.contains("P10..P1"));

    let missing_loop_doc = baseline_md.replace("a5wCKwJtJzo", "loop-invalido");
    assert!(
        validate_agi_go_v01_baseline_and_matrix(&missing_loop_doc, &matrix, &root).is_err(),
        "omissão do loop canônico a5wCKwJtJzo no baseline deve falhar fechado"
    );
}

/// Valida o contrato fechado `AGI-GO-RESOURCE-GOVERNANCE-001` (v0.1.0), garantindo
/// exclusivamente a conservação de orçamento por linhagem (`AGI-GO-I05`: `B_descendentes <= B_linhagem`)
/// e mantendo os parâmetros de isolamento de sandbox (`AGI-GO-I03`/`M22`) diferidos para a emenda v0.2.
#[test]
fn test_agi_go_resource_governance_001_budget_conservation() {
    let schema = load_contract_schema("docs/contracts/AGI-GO-RESOURCE-GOVERNANCE-001.schema.json");

    // 1. Invariantes estruturais, metadados normativos, diferimento v0.2 e fechamento recursivo.
    assert_eq!(
        schema.get("$schema").and_then(Value::as_str),
        Some(JSON_SCHEMA_DRAFT_2020_12),
        "AGI-GO-RESOURCE-GOVERNANCE-001 deve declarar JSON Schema Draft 2020-12"
    );
    assert_eq!(
        schema.get("$id").and_then(Value::as_str),
        Some("https://arkhe.computer/schemas/aos/v1/AGI-GO-RESOURCE-GOVERNANCE-001.schema.json"),
        "AGI-GO-RESOURCE-GOVERNANCE-001 deve declarar $id canônico"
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
        Some("0.1.0")
    );
    assert_eq!(
        schema
            .pointer("/x-aos-contract/epistemic_status")
            .and_then(Value::as_str),
        Some("SPECIFIED_DRAFT"),
        "AGI-GO-RESOURCE-GOVERNANCE-001 não pode ser promovido automaticamente de SPECIFIED_DRAFT"
    );
    let invariants: Vec<&str> = schema
        .pointer("/x-aos-contract/invariants")
        .and_then(Value::as_array)
        .expect("x-aos-contract.invariants deve ser array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        invariants.contains(&"AGI-GO-I05"),
        "schema deve declarar o invariante obrigatório AGI-GO-I05"
    );
    let deferred: Vec<&str> = schema
        .pointer("/x-aos-contract/deferred_to_v0_2")
        .and_then(Value::as_array)
        .expect("x-aos-contract.deferred_to_v0_2 deve ser array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        deferred.contains(&"AGI-GO-I03") && deferred.contains(&"M22"),
        "isolamento de sandbox (AGI-GO-I03/M22) deve permanecer explicitamente diferido para v0.2"
    );
    assert_all_object_nodes_closed(&schema, "AGI-GO-RESOURCE-GOVERNANCE-001");

    // 2. Fixtures positivas: conservação válida (CONSERVED_ALLOW) e recusa fail-closed em estouro (OVERFLOW_DENY).
    let valid_conserved = valid_agi_go_resource_governance_payload();
    validate_agi_go_lineage_budget_conservation(
        &schema,
        &valid_conserved,
        "AGI-GO-RESOURCE-GOVERNANCE-001:conserved_allow",
    )
    .expect("payload canônico com conservação de orçamento por linhagem deve ser aceito");

    let mut valid_overflow_deny = valid_agi_go_resource_governance_payload();
    valid_overflow_deny["budget_conservation"]["descendants_allocated_budget"] = json!(1100);
    valid_overflow_deny["budget_conservation"]["remaining_budget"] = json!(0);
    valid_overflow_deny["budget_conservation"]["verdict"] = json!("OVERFLOW_DENY");
    valid_overflow_deny["budget_conservation"]["denial_reasons"] =
        json!(["AGI-GO-I05: soma de descendentes (1100) excede B_linhagem (1000)"]);
    valid_overflow_deny["budget_conservation"]["descendant_allocations"][0]["allocated_budget"] =
        json!(900);
    validate_agi_go_lineage_budget_conservation(
        &schema,
        &valid_overflow_deny,
        "AGI-GO-RESOURCE-GOVERNANCE-001:overflow_deny",
    )
    .expect("estouro de orçamento recusado em modo fail-closed (OVERFLOW_DENY) deve ser aceito");

    // 3. Fixtures negativas fail-closed (AGI-GO-I05 e escopo v0.1).
    let mut allow_expansion = valid_agi_go_resource_governance_payload();
    allow_expansion["budget_conservation"]["allow_delegation_budget_expansion"] = json!(true);
    assert!(
        validate_agi_go_lineage_budget_conservation(
            &schema,
            &allow_expansion,
            "AGI-GO-RESOURCE-GOVERNANCE-001:expansion_true",
        )
        .is_err(),
        "AGI-GO-I05: allow_delegation_budget_expansion=true deve ser rejeitado"
    );

    let mut allow_unaccounted = valid_agi_go_resource_governance_payload();
    allow_unaccounted["budget_conservation"]["allow_unaccounted_spawn"] = json!(true);
    assert!(
        validate_agi_go_lineage_budget_conservation(
            &schema,
            &allow_unaccounted,
            "AGI-GO-RESOURCE-GOVERNANCE-001:unaccounted_spawn",
        )
        .is_err(),
        "AGI-GO-I05: allow_unaccounted_spawn=true deve ser rejeitado"
    );

    let mut overflow_allow_bypass = valid_agi_go_resource_governance_payload();
    overflow_allow_bypass["budget_conservation"]["descendants_allocated_budget"] = json!(1050);
    overflow_allow_bypass["budget_conservation"]["remaining_budget"] = json!(0);
    overflow_allow_bypass["budget_conservation"]["descendant_allocations"][0]["allocated_budget"] =
        json!(850);
    assert!(
        validate_agi_go_lineage_budget_conservation(
            &schema,
            &overflow_allow_bypass,
            "AGI-GO-RESOURCE-GOVERNANCE-001:overflow_allow_bypass",
        )
        .is_err(),
        "AGI-GO-I05: B_descendentes > B_linhagem nunca pode receber CONSERVED_ALLOW"
    );

    let mut mismatched_sum = valid_agi_go_resource_governance_payload();
    mismatched_sum["budget_conservation"]["descendant_allocations"][1]["allocated_budget"] =
        json!(250);
    assert!(
        validate_agi_go_lineage_budget_conservation(
            &schema,
            &mismatched_sum,
            "AGI-GO-RESOURCE-GOVERNANCE-001:mismatched_sum",
        )
        .is_err(),
        "AGI-GO-I05: divergência entre soma de descendentes e descendants_allocated_budget deve falhar fechado"
    );

    let mut cross_lineage = valid_agi_go_resource_governance_payload();
    cross_lineage["budget_conservation"]["descendant_allocations"][0]["lineage_id"] =
        json!("lineage-foreign-999");
    assert!(
        validate_agi_go_lineage_budget_conservation(
            &schema,
            &cross_lineage,
            "AGI-GO-RESOURCE-GOVERNANCE-001:cross_lineage",
        )
        .is_err(),
        "AGI-GO-I05: descendente de outra linhagem deve ser rejeitado"
    );

    let mut premature_sandbox_param = valid_agi_go_resource_governance_payload();
    premature_sandbox_param["sandbox_isolation"] = json!({
        "seccomp_profile": "strict",
        "cgroups_v2_enforced": true
    });
    assert!(
        validate_agi_go_lineage_budget_conservation(
            &schema,
            &premature_sandbox_param,
            "AGI-GO-RESOURCE-GOVERNANCE-001:premature_sandbox_v0_1",
        )
        .is_err(),
        "escopo v0.1 deve rejeitar parâmetros prematuros de isolamento de sandbox (AGI-GO-I03/M22 diferidos para v0.2)"
    );

    let mut altered_amendment_marker = valid_agi_go_resource_governance_payload();
    altered_amendment_marker["sandbox_isolation_amendment"] = json!("INCLUDED_IN_V0_1");
    assert!(
        validate_agi_go_lineage_budget_conservation(
            &schema,
            &altered_amendment_marker,
            "AGI-GO-RESOURCE-GOVERNANCE-001:bad_amendment_marker",
        )
        .is_err(),
        "sandbox_isolation_amendment deve permanecer estritamente DEFERRED_TO_V0_2_AGI_GO_I03_M22 na v0.1"
    );

    let mut silent_overflow_deny = valid_overflow_deny;
    silent_overflow_deny["budget_conservation"]["denial_reasons"] = json!([]);
    assert!(
        validate_agi_go_lineage_budget_conservation(
            &schema,
            &silent_overflow_deny,
            "AGI-GO-RESOURCE-GOVERNANCE-001:silent_overflow_deny",
        )
        .is_err(),
        "OVERFLOW_DENY sem denial_reasons deve ser rejeitado em modo fail-closed"
    );

    let mut forged_epistemic = valid_agi_go_resource_governance_payload();
    forged_epistemic["epistemic_local_equals_verified"] = json!(true);
    assert!(
        validate_agi_go_lineage_budget_conservation(
            &schema,
            &forged_epistemic,
            "AGI-GO-RESOURCE-GOVERNANCE-001:forged_epistemic",
        )
        .is_err(),
        "disciplina epistêmica: epistemic_local_equals_verified=true deve ser rejeitado"
    );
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
            .pointer("/x-aos-contract/immutable_contract_refs/identity_binding")
            .and_then(Value::as_str),
        Some(AOS_IDENTITY_BINDING_SCHEMA_ID)
    );
    assert_eq!(
        schema
            .pointer("/x-aos-contract/immutable_contract_refs/auth")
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

const REQUIRED_AGI_GO_ENVELOPE_FIELDS: &[&str] = &[
    "schema_version",
    "contract_id",
    "logical_contract_id",
    "envelope_id",
    "execution_id",
    "task_id",
    "lineage_id",
    "idempotency_key",
    "attempt",
    "fencing_epoch",
    "policy_version",
    "auth_decision_ref",
    "payload_digest",
    "emitted_at_monotonic_ns",
];

const REQUIRED_AGI_GO_LOGICAL_CONTRACTS: &[&str] = &[
    "AGI-GO-LC-01",
    "AGI-GO-LC-02",
    "AGI-GO-LC-03",
    "AGI-GO-LC-04",
    "AGI-GO-LC-05",
    "AGI-GO-LC-06",
    "AGI-GO-LC-07",
    "AGI-GO-LC-08",
    "AGI-GO-LC-09",
    "AGI-GO-LC-10",
    "AGI-GO-LC-11",
    "AGI-GO-LC-12",
    "AGI-GO-LC-13",
    "AGI-GO-LC-14",
    "AGI-GO-LC-15",
    "AGI-GO-LC-16",
    "AGI-GO-LC-17",
    "AGI-GO-LC-18",
];

fn valid_agi_go_durable_execution_envelope_payload() -> Value {
    json!({
        "schema_version": "agi.go.durable.execution.v0.1",
        "contract_id": "AGI-GO-DURABLE-EXECUTION-001",
        "logical_contract_id": "AGI-GO-LC-01",
        "envelope_id": "env-go-durable-0001",
        "execution_id": "exec-go-wf-0001",
        "task_id": "task-go-act-0001",
        "lineage_id": "lineage-agi-root-0001",
        "idempotency_key": "idem-go-durable-exec-0001-key",
        "attempt": 1,
        "fencing_epoch": 1,
        "policy_version": "policy-durable-v0.1.0",
        "auth_decision_ref": "aos-auth-decision-0001",
        "payload_digest": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "emitted_at_monotonic_ns": 1000000
    })
}

/// Valida o contrato v0.1 `AGI-GO-DURABLE-EXECUTION-001`: Envelope Mínimo de 14 campos
/// (fail-closed), catálogo fechado dos 18 contratos lógicos (`AGI-GO-LC-01`..`AGI-GO-LC-18`)
/// e diferimento explícito do mapeamento de 13 estados externos para `AOS-EFFECT-001` e
/// regras de reconciliação (`I10`) para a emenda v0.2.
#[test]
fn test_agi_go_durable_execution_001_envelope() {
    let schema = load_contract_schema("docs/contracts/AGI-GO-DURABLE-EXECUTION-001.schema.json");

    // 1. Metadados Draft 2020-12, disciplina epistêmica e fechamento recursivo fail-closed.
    assert_eq!(
        schema.get("$schema").and_then(Value::as_str),
        Some(JSON_SCHEMA_DRAFT_2020_12),
        "AGI-GO-DURABLE-EXECUTION-001 deve declarar JSON Schema Draft 2020-12"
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
        Some("SPECIFIED_DRAFT"),
        "AGI-GO-DURABLE-EXECUTION-001 não pode promover automaticamente de SPECIFIED_DRAFT (AOS-I20)"
    );
    assert_eq!(
        schema
            .pointer("/x-aos-contract/deferred_to_v0_2/status")
            .and_then(Value::as_str),
        Some("DEFERRED_TO_V0_2")
    );
    assert_eq!(
        schema
            .pointer("/x-aos-contract/deferred_to_v0_2/external_state_mapping_count")
            .and_then(Value::as_u64),
        Some(13),
        "mapeamento dos 13 estados externos para AOS-EFFECT-001 deve estar explicitamente diferido para v0.2"
    );
    assert_eq!(
        schema
            .pointer("/x-aos-contract/deferred_to_v0_2/target_effect_contract")
            .and_then(Value::as_str),
        Some("AOS-EFFECT-001")
    );
    assert_eq!(
        schema
            .pointer("/x-aos-contract/deferred_to_v0_2/reconciliation_invariant")
            .and_then(Value::as_str),
        Some("I10")
    );
    assert_all_object_nodes_closed(&schema, "AGI-GO-DURABLE-EXECUTION-001");

    // 2. Envelope Mínimo de exatamente 14 campos obrigatórios e fechados na raiz.
    let required_fields: Vec<&str> = schema
        .get("required")
        .and_then(Value::as_array)
        .expect("required deve ser array na raiz")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(
        required_fields.len(),
        14,
        "Envelope Mínimo deve exigir exatamente 14 campos"
    );
    let props = schema
        .get("properties")
        .and_then(Value::as_object)
        .expect("properties deve ser objeto na raiz");
    assert_eq!(
        props.len(),
        14,
        "Envelope Mínimo v0.1 deve declarar exatamente 14 propriedades na raiz"
    );
    let required_set: BTreeSet<&str> = required_fields.iter().copied().collect();
    let expected_fields_set: BTreeSet<&str> =
        REQUIRED_AGI_GO_ENVELOPE_FIELDS.iter().copied().collect();
    assert_eq!(
        required_set, expected_fields_set,
        "conjunto dos 14 campos obrigatórios do Envelope Mínimo diverge do esperado"
    );

    // 3. Catálogo fechado dos 18 contratos lógicos em paridade 1-para-1 com logical_contract_id.enum.
    let catalog = schema
        .pointer("/x-aos-contract/logical_contracts_catalog")
        .and_then(Value::as_array)
        .expect("x-aos-contract.logical_contracts_catalog deve ser array");
    assert_eq!(
        catalog.len(),
        18,
        "catálogo lógico deve conter exatamente 18 contratos"
    );

    let mut catalog_ids = BTreeSet::new();
    let mut catalog_slugs = BTreeSet::new();
    for entry in catalog {
        let id = entry
            .get("id")
            .and_then(Value::as_str)
            .expect("entrada do catálogo deve conter id");
        let slug = entry
            .get("slug")
            .and_then(Value::as_str)
            .expect("entrada do catálogo deve conter slug");
        let domain = entry
            .get("domain")
            .and_then(Value::as_str)
            .expect("entrada do catálogo deve conter domain");
        let summary = entry
            .get("summary")
            .and_then(Value::as_str)
            .expect("entrada do catálogo deve conter summary");
        assert!(!domain.trim().is_empty(), "domain vazio em {id}");
        assert!(!summary.trim().is_empty(), "summary vazio em {id}");
        assert!(catalog_ids.insert(id), "id duplicado no catálogo: {id}");
        assert!(
            catalog_slugs.insert(slug),
            "slug duplicado no catálogo: {slug}"
        );
    }

    let enum_ids: BTreeSet<&str> = schema
        .pointer("/properties/logical_contract_id/enum")
        .and_then(Value::as_array)
        .expect("properties.logical_contract_id.enum deve ser array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let expected_lc_set: BTreeSet<&str> =
        REQUIRED_AGI_GO_LOGICAL_CONTRACTS.iter().copied().collect();
    assert_eq!(
        catalog_ids, expected_lc_set,
        "IDs do catálogo lógico devem cobrir exatamente AGI-GO-LC-01..AGI-GO-LC-18"
    );
    assert_eq!(
        enum_ids, expected_lc_set,
        "enum logical_contract_id deve estar em paridade 1-para-1 com o catálogo de 18 contratos"
    );

    // 4. Fixtures positivas: envelope mínimo de 14 campos aceito para todos os 18 contratos lógicos.
    for lc_id in REQUIRED_AGI_GO_LOGICAL_CONTRACTS {
        let mut payload = valid_agi_go_durable_execution_envelope_payload();
        payload["logical_contract_id"] = json!(lc_id);
        validate_against_schema(
            &schema,
            &payload,
            &format!("AGI-GO-DURABLE-EXECUTION-001:{lc_id}"),
        )
        .unwrap_or_else(|err| panic!("envelope canônico para {lc_id} deveria passar: {err}"));
    }

    // 5. Fixtures negativas fail-closed.
    // 5.1 Campo extra na raiz deve ser rejeitado (additionalProperties: false).
    let mut extra_field = valid_agi_go_durable_execution_envelope_payload();
    extra_field["external_state_mapping"] = json!("PREMATURE_V0_2_FIELD");
    assert!(
        validate_against_schema(
            &schema,
            &extra_field,
            "AGI-GO-DURABLE-EXECUTION-001:extra_field"
        )
        .is_err(),
        "campo desconhecido na raiz deve ser rejeitado fail-closed"
    );

    // 5.2 Ausência de campo obrigatório deve ser rejeitada.
    let mut missing_field = valid_agi_go_durable_execution_envelope_payload();
    missing_field
        .as_object_mut()
        .unwrap()
        .remove("idempotency_key");
    assert!(
        validate_against_schema(
            &schema,
            &missing_field,
            "AGI-GO-DURABLE-EXECUTION-001:missing_idempotency_key"
        )
        .is_err(),
        "envelope sem idempotency_key deve ser rejeitado"
    );

    // 5.3 Contrato lógico fora do catálogo de 18 entradas deve ser rejeitado.
    let mut unknown_lc = valid_agi_go_durable_execution_envelope_payload();
    unknown_lc["logical_contract_id"] = json!("AGI-GO-LC-19");
    assert!(
        validate_against_schema(
            &schema,
            &unknown_lc,
            "AGI-GO-DURABLE-EXECUTION-001:unknown_lc"
        )
        .is_err(),
        "logical_contract_id fora do catálogo de 18 contratos deve ser rejeitado"
    );

    // 5.4 payload_digest malformado deve ser rejeitado.
    let mut bad_digest = valid_agi_go_durable_execution_envelope_payload();
    bad_digest["payload_digest"] = json!("md5:1234");
    assert!(
        validate_against_schema(
            &schema,
            &bad_digest,
            "AGI-GO-DURABLE-EXECUTION-001:bad_digest"
        )
        .is_err(),
        "payload_digest fora do padrão sha256:<64 hex> deve ser rejeitado"
    );

    // 5.5 attempt == 0 e fencing_epoch == 0 devem ser rejeitados.
    let mut zero_attempt = valid_agi_go_durable_execution_envelope_payload();
    zero_attempt["attempt"] = json!(0);
    assert!(
        validate_against_schema(
            &schema,
            &zero_attempt,
            "AGI-GO-DURABLE-EXECUTION-001:zero_attempt"
        )
        .is_err(),
        "attempt == 0 deve ser rejeitado (minimum: 1)"
    );

    let mut zero_epoch = valid_agi_go_durable_execution_envelope_payload();
    zero_epoch["fencing_epoch"] = json!(0);
    assert!(
        validate_against_schema(
            &schema,
            &zero_epoch,
            "AGI-GO-DURABLE-EXECUTION-001:zero_epoch"
        )
        .is_err(),
        "fencing_epoch == 0 deve ser rejeitado (minimum: 1)"
    );

    // 5.6 idempotency_key curta (< 16 chars) e schema_version divergente devem ser rejeitadas.
    let mut short_idem = valid_agi_go_durable_execution_envelope_payload();
    short_idem["idempotency_key"] = json!("short-key");
    assert!(
        validate_against_schema(
            &schema,
            &short_idem,
            "AGI-GO-DURABLE-EXECUTION-001:short_idempotency_key"
        )
        .is_err(),
        "idempotency_key com menos de 16 caracteres deve ser rejeitada"
    );

    let mut wrong_version = valid_agi_go_durable_execution_envelope_payload();
    wrong_version["schema_version"] = json!("agi.go.durable.execution.v0.2");
    assert!(
        validate_against_schema(
            &schema,
            &wrong_version,
            "AGI-GO-DURABLE-EXECUTION-001:wrong_version"
        )
        .is_err(),
        "schema_version divergente de v0.1 deve ser rejeitada"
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

/// Valida o contrato normativo fechado v0.2 `AGI-GO-DURABLE-EXECUTION-001` (JSON Schema Draft 2020-12):
/// trava epistêmica (`SPECIFIED` / `NOT_AUTHORIZED`), `additionalProperties: false` em todos os
/// objetos, `immutable_contract_refs` (`AOS-AUTH-001`, `AOS-EFFECT-001`, `AOS-RECOVERY-001`),
/// envelope mínimo de 14 campos para os 18 contratos lógicos (`AGENT_CREATE`..`REPRODUCTION_PACKAGE`),
/// 10 estados de falha, 10 estados de tarefa e alinhamento dos 13 estados de operação externa aos
/// 16 `EffectState` de `AOS-EFFECT-001`.
#[test]
fn test_agi_go_durable_execution_001_fail_closed_contract() {
    let schema =
        load_contract_schema("docs/contracts/AGI-GO-DURABLE-EXECUTION-001-v0.2.schema.json");
    let auth_schema = load_contract_schema("docs/contracts/AOS-AUTH-001.schema.json");
    let effect_schema = load_contract_schema("docs/contracts/AOS-EFFECT-001.schema.json");
    let recovery_schema = load_contract_schema("docs/contracts/AOS-RECOVERY-001.schema.json");
    let identity_lineage_schema =
        load_contract_schema("docs/contracts/AGI-GO-IDENTITY-LINEAGE-001.schema.json");
    let durable_v01_schema =
        load_contract_schema("docs/contracts/AGI-GO-DURABLE-EXECUTION-001.schema.json");
    let resource_v01_schema =
        load_contract_schema("docs/contracts/AGI-GO-RESOURCE-GOVERNANCE-001.schema.json");
    let resource_v02_schema =
        load_contract_schema("docs/contracts/AGI-GO-RESOURCE-GOVERNANCE-001-v0.2.schema.json");

    // 1. Metadados Draft 2020-12, trava epistêmica e fechamento recursivo de objetos.
    assert_eq!(
        schema.get("$schema").and_then(Value::as_str),
        Some(JSON_SCHEMA_DRAFT_2020_12),
        "AGI-GO-DURABLE-EXECUTION-001-v0.2 deve declarar JSON Schema Draft 2020-12"
    );
    assert_eq!(
        schema.get("$id").and_then(Value::as_str),
        Some(
            "https://arkhe.computer/schemas/aos/v0.2/AGI-GO-DURABLE-EXECUTION-001-v0.2.schema.json"
        )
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
    assert_all_object_nodes_closed(&schema, "AGI-GO-DURABLE-EXECUTION-001-v0.2");

    // 1.1 Cadeia explícita v0.1 -> v0.2 anotada via x-superseded-by nos dois schemas v0.1.
    assert_eq!(
        durable_v01_schema
            .get("x-superseded-by")
            .and_then(Value::as_str),
        schema.get("$id").and_then(Value::as_str),
        "AGI-GO-DURABLE-EXECUTION-001 v0.1 deve declarar x-superseded-by apontando para o $id de v0.2"
    );
    assert_eq!(
        resource_v01_schema
            .get("x-superseded-by")
            .and_then(Value::as_str),
        resource_v02_schema.get("$id").and_then(Value::as_str),
        "AGI-GO-RESOURCE-GOVERNANCE-001 v0.1 deve declarar x-superseded-by apontando para o $id de v0.2"
    );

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

    const EXPECTED_CANONICAL_LOGICAL_CONTRACTS: [&str; 18] = [
        "AGENT_CREATE",
        "AGENT_REGISTER",
        "MODEL_CHANGE_PROPOSAL",
        "MODEL_PROMOTION_DECISION",
        "TASK_SUBMIT",
        "TASK_DISPATCH",
        "TASK_HEARTBEAT",
        "TASK_CHECKPOINT",
        "TASK_CANCEL_REQUEST",
        "TASK_COMPLETE",
        "AUTHORITY_EVALUATE",
        "AUTHORITY_REVOKE",
        "EXTERNAL_OP_INTENT",
        "EXTERNAL_OP_DISPATCH",
        "EXTERNAL_OP_STATUS_QUERY",
        "EXTERNAL_OP_OUTCOME_REPORT",
        "RECOVERY_RECONCILE",
        "REPRODUCTION_PACKAGE",
    ];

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
        EXPECTED_CANONICAL_LOGICAL_CONTRACTS,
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
            "contrato lógico '{identity_contract}' de AGI-GO-IDENTITY-LINEAGE-001 deve constar em AGI-GO-DURABLE-EXECUTION-001-v0.2"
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
        "AGI-GO-DURABLE-EXECUTION-001-v0.2:canonical",
    )
    .expect("payload canônico completo de 14 campos deve ser aceito");

    for contract in &logical_contracts {
        let mut p = valid_agi_go_durable_execution_001_payload();
        p["envelope"]["logical_contract"] = json!(contract);
        validate_against_schema(
            &schema,
            &p,
            &format!("AGI-GO-DURABLE-EXECUTION-001-v0.2:contract:{contract}"),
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
                &format!("AGI-GO-DURABLE-EXECUTION-001-v0.2:pair:{ext_state}->{eff}"),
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
            "AGI-GO-DURABLE-EXECUTION-001-v0.2:envelope_lt_14"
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
            "AGI-GO-DURABLE-EXECUTION-001-v0.2:timeout_terminal"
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
            "AGI-GO-DURABLE-EXECUTION-001-v0.2:blind_retry"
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
            "AGI-GO-DURABLE-EXECUTION-001-v0.2:ack_equals_completed"
        )
        .is_err(),
        "acknowledged_equals_completed: true deve ser rejeitado fail-closed"
    );

    // (5) Contrato lógico fora da lista canônica fechada de 18 (incluindo nomes legados removidos).
    for non_canonical_contract in [
        "UNREGISTERED_EXEC_OP",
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
                    "AGI-GO-DURABLE-EXECUTION-001-v0.2:unknown_logical_contract:{non_canonical_contract}"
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
            "AGI-GO-DURABLE-EXECUTION-001-v0.2:extra_root_field"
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
            "AGI-GO-DURABLE-EXECUTION-001-v0.2:extra_envelope_field"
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
            "AGI-GO-DURABLE-EXECUTION-001-v0.2:cancel_stops_effect"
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
            "AGI-GO-DURABLE-EXECUTION-001-v0.2:skip_reconciliation"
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
            "AGI-GO-DURABLE-EXECUTION-001-v0.2:ack_to_completed_misalignment"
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
            "AGI-GO-DURABLE-EXECUTION-001-v0.2:forged_implementation_lock"
        )
        .is_err(),
        "promoção indevida de implementation_lock para AUTHORIZED deve ser rejeitada fail-closed"
    );
}

fn valid_agi_go_resource_governance_v0_2_payload() -> Value {
    json!({
        "schema_version": "agi.go.resource.governance.v0.2",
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

/// Valida a emenda normativa fechada `AGI-GO-RESOURCE-GOVERNANCE-001` v0.2 (Draft 2020-12):
/// conservação linear por linhagem (`AGI-GO-I05`), isolamento entre agentes (`AGI-GO-I03`, `M22`),
/// desacoplamento plano de controle Go vs runtime de inferência (`D-001`/`D-002`),
/// contenção determinística (`M23`/`M27`) e trava epistêmica (`SPECIFIED` / `NOT_AUTHORIZED`).
#[test]
fn test_agi_go_resource_governance_001_fail_closed_contract() {
    let schema =
        load_contract_schema("docs/contracts/AGI-GO-RESOURCE-GOVERNANCE-001-v0.2.schema.json");

    // 1. Invariantes estruturais, metadados normativos, travas epistêmicas e fechamento recursivo.
    assert_eq!(
        schema.get("$schema").and_then(Value::as_str),
        Some(JSON_SCHEMA_DRAFT_2020_12),
        "AGI-GO-RESOURCE-GOVERNANCE-001 v0.2 deve declarar JSON Schema Draft 2020-12"
    );
    assert_eq!(
        schema.get("$id").and_then(Value::as_str),
        Some("https://arkhe.computer/schemas/aos/v0.2/AGI-GO-RESOURCE-GOVERNANCE-001-v0.2.schema.json")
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
        Some("0.2.0")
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
            .pointer("/x-aos-contract/immutable_contract_refs/resource")
            .and_then(Value::as_str),
        Some("https://arkhe.computer/schemas/aos/v1/AOS-RESOURCE-001.schema.json")
    );
    assert_eq!(
        schema
            .pointer("/x-aos-contract/immutable_contract_refs/auth")
            .and_then(Value::as_str),
        Some("https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json")
    );
    assert_eq!(
        schema
            .pointer("/x-aos-contract/immutable_contract_refs/lineage_budget_v0_1")
            .and_then(Value::as_str),
        Some("https://arkhe.computer/schemas/aos/v1/AGI-GO-RESOURCE-GOVERNANCE-001.schema.json")
    );
    assert_all_object_nodes_closed(&schema, "AGI-GO-RESOURCE-GOVERNANCE-001-v0.2");

    // 2. Fixtures positivas: alocação raiz válida e alocação filha no limite exato da conservação.
    let valid_root = valid_agi_go_resource_governance_v0_2_payload();
    validate_agi_go_resource_governance_001(
        &schema,
        &valid_root,
        "AGI-GO-RESOURCE-GOVERNANCE-001-v0.2:valid_root",
    )
    .expect("alocação raiz válida deve ser aceita pelo contrato");

    let mut valid_child_exact_bound = valid_agi_go_resource_governance_v0_2_payload();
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
        "AGI-GO-RESOURCE-GOVERNANCE-001-v0.2:valid_child_exact_bound",
    )
    .expect("alocação filha no limite exato self_usage + descendants == allocated deve ser aceita");

    // 3. Caso negativo (1): allow_delegation_budget_expansion: true deve ser rejeitado (AGI-GO-I05).
    let mut bad_expansion = valid_agi_go_resource_governance_v0_2_payload();
    bad_expansion["lineage_budget"]["allow_delegation_budget_expansion"] = json!(true);
    assert!(
        validate_agi_go_resource_governance_001(
            &schema,
            &bad_expansion,
            "AGI-GO-RESOURCE-GOVERNANCE-001-v0.2:expansion_true",
        )
        .is_err(),
        "allow_delegation_budget_expansion=true deve falhar fechado (AGI-GO-I05)"
    );

    // 4. Caso negativo (2): allow_shared_mutable_memory: true deve ser rejeitado (AGI-GO-I03/M22).
    let mut bad_shared_mem = valid_agi_go_resource_governance_v0_2_payload();
    bad_shared_mem["agent_isolation"]["allow_shared_mutable_memory"] = json!(true);
    assert!(
        validate_agi_go_resource_governance_001(
            &schema,
            &bad_shared_mem,
            "AGI-GO-RESOURCE-GOVERNANCE-001-v0.2:shared_mutable_memory_true",
        )
        .is_err(),
        "allow_shared_mutable_memory=true deve falhar fechado (AGI-GO-I03)"
    );

    let mut bad_shared_storage = valid_agi_go_resource_governance_v0_2_payload();
    bad_shared_storage["agent_isolation"]["allow_implicit_storage_sharing"] = json!(true);
    assert!(
        validate_agi_go_resource_governance_001(
            &schema,
            &bad_shared_storage,
            "AGI-GO-RESOURCE-GOVERNANCE-001-v0.2:implicit_storage_sharing_true",
        )
        .is_err(),
        "allow_implicit_storage_sharing=true deve falhar fechado (AGI-GO-I03/M22)"
    );

    // 5. Caso negativo (3): soma de sub-orçamentos > orçamento da linhagem (AGI-GO-I05).
    let mut bad_lineage_sum = valid_agi_go_resource_governance_v0_2_payload();
    bad_lineage_sum["lineage_budget"]["allocated_budget"] = json!(10000);
    bad_lineage_sum["lineage_budget"]["descendants_allocated_sum"] = json!(6500);
    bad_lineage_sum["lineage_budget"]["self_usage"] = json!(4000);
    let err_sum = validate_agi_go_resource_governance_001(
        &schema,
        &bad_lineage_sum,
        "AGI-GO-RESOURCE-GOVERNANCE-001-v0.2:lineage_sum_exceeded",
    )
    .expect_err("self_usage + descendants_allocated_sum > allocated_budget deve falhar fechado");
    assert!(err_sum.contains("AGI-GO-I05"));

    let mut bad_descendants_only = valid_agi_go_resource_governance_v0_2_payload();
    bad_descendants_only["lineage_budget"]["allocated_budget"] = json!(10000);
    bad_descendants_only["lineage_budget"]["descendants_allocated_sum"] = json!(10001);
    bad_descendants_only["lineage_budget"]["self_usage"] = json!(0);
    let err_desc = validate_agi_go_resource_governance_001(
        &schema,
        &bad_descendants_only,
        "AGI-GO-RESOURCE-GOVERNANCE-001-v0.2:descendants_exceed_lineage",
    )
    .expect_err("soma de sub-orçamentos maior que allocated_budget deve falhar fechado");
    assert!(err_desc.contains("AGI-GO-I05"));

    // 6. Caso negativo (4): campo desconhecido na raiz e em subobjetos (additionalProperties: false).
    let mut bad_unknown_root = valid_agi_go_resource_governance_v0_2_payload();
    bad_unknown_root["campo_desconhecido"] = json!("bypass");
    assert!(
        validate_agi_go_resource_governance_001(
            &schema,
            &bad_unknown_root,
            "AGI-GO-RESOURCE-GOVERNANCE-001-v0.2:unknown_root_field",
        )
        .is_err(),
        "campo desconhecido na raiz deve ser rejeitado por additionalProperties: false"
    );

    let mut bad_unknown_nested = valid_agi_go_resource_governance_v0_2_payload();
    bad_unknown_nested["inference_runtime_bounds"]["bypass_token_cap"] = json!(true);
    assert!(
        validate_agi_go_resource_governance_001(
            &schema,
            &bad_unknown_nested,
            "AGI-GO-RESOURCE-GOVERNANCE-001-v0.2:unknown_nested_field",
        )
        .is_err(),
        "campo desconhecido em subobjeto deve ser rejeitado por additionalProperties: false"
    );

    // 7. Casos negativos adicionais: contenção determinística (M23/M27) e trava epistêmica.
    let mut bad_containment_state = valid_agi_go_resource_governance_v0_2_payload();
    bad_containment_state["on_budget_exceeded"]["target_state"] = json!("RUNNING");
    assert!(
        validate_agi_go_resource_governance_001(
            &schema,
            &bad_containment_state,
            "AGI-GO-RESOURCE-GOVERNANCE-001-v0.2:invalid_target_state",
        )
        .is_err(),
        "on_budget_exceeded.target_state fora de QUARANTINED|SUSPENDED deve falhar fechado"
    );

    let mut bad_lock = valid_agi_go_resource_governance_v0_2_payload();
    bad_lock["implementation_lock"] = json!("AUTHORIZED");
    assert!(
        validate_agi_go_resource_governance_001(
            &schema,
            &bad_lock,
            "AGI-GO-RESOURCE-GOVERNANCE-001-v0.2:forged_implementation_lock",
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

    Ok(())
}

#[test]
fn enforces_agi_go_adversarial_matrix_completeness() {
    let root = repo_root();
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
}

const REQUIRED_CONSUMED_AOS_CONTRACTS: &[&str] = &[
    "AOS-AUTH-001",
    "AOS-EFFECT-001",
    "AOS-RECOVERY-001",
    "AOS-IDENTITY-BINDING-001",
    "AOS-RESOURCE-001",
];

const EXPECTED_BUDGET_EXCEEDED_TARGET_STATES: &[&str] = &["QUARANTINED", "SUSPENDED"];

const AGI_GO_CONTRACT_SCHEMA_PATHS: &[&str] = &[
    "docs/contracts/AGI-GO-IDENTITY-LINEAGE-001.schema.json",
    "docs/contracts/AGI-GO-RESOURCE-GOVERNANCE-001.schema.json",
    "docs/contracts/AGI-GO-RESOURCE-GOVERNANCE-001-v0.2.schema.json",
    "docs/contracts/AGI-GO-DURABLE-EXECUTION-001.schema.json",
    "docs/contracts/AGI-GO-DURABLE-EXECUTION-001-v0.2.schema.json",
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
    // 1. Verificar que os 6 contratos base AOS-* referenciados preservam seus $id canônicos.
    for (contract_name, expected_id) in AGI_GO_EXPECTED_AOS_IDS {
        if !id_registry.contains_key(*expected_id) {
            return Err(format!(
                "contrato base consumido {contract_name} ausente no registro local com $id '{expected_id}'"
            ));
        }
    }

    // 2. Verificar que os contratos AOS_CONSUMED da matriz apontam para arquivos existentes e $id registrados.
    let logical_contract_ids: BTreeSet<&str> = matrix
        .logical_contracts
        .iter()
        .filter(|c| c.kind == "AGI_GO_LOGICAL")
        .map(|c| c.id.as_str())
        .collect();

    for entry in matrix
        .logical_contracts
        .iter()
        .filter(|c| c.kind == "AOS_CONSUMED")
    {
        let full_path = root.join(&entry.schema_ref);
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

    // 4. Validar cada um dos 5 schemas AGI-GO-*: Draft 2020-12, $id, resolução de URIs, paridade interna e travas epistêmicas.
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
            return Err(format!(
                "{rel_path}: contract_id '{contract_id}' ausente em matrix.logical_contracts (AGI_GO_LOGICAL)"
            ));
        }

        // Trava epistêmica uniforme em x-aos-contract e properties.
        let epistemic_status = x_aos
            .get("epistemic_status")
            .and_then(Value::as_str)
            .unwrap_or("");
        if !matches!(epistemic_status, "SPECIFIED" | "SPECIFIED_DRAFT") {
            return Err(format!(
                "{rel_path}: x-aos-contract.epistemic_status inválido '{epistemic_status}' (esperado SPECIFIED ou SPECIFIED_DRAFT)"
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

        // Paridade interna: todo const em properties.immutable_contract_refs deve estar em x-aos-contract.immutable_contract_refs.
        let x_refs: BTreeSet<&str> = x_aos
            .get("immutable_contract_refs")
            .and_then(Value::as_object)
            .ok_or_else(|| format!("{rel_path}: x-aos-contract.immutable_contract_refs ausente"))?
            .values()
            .filter_map(Value::as_str)
            .collect();
        if let Some(prop_refs) = schema
            .pointer("/properties/immutable_contract_refs/properties")
            .and_then(Value::as_object)
        {
            for (prop_key, prop_schema) in prop_refs {
                let Some(const_uri) = prop_schema.get("const").and_then(Value::as_str) else {
                    return Err(format!(
                        "{rel_path}: properties.immutable_contract_refs.properties.{prop_key} deve declarar const"
                    ));
                };
                if !x_refs.contains(const_uri) {
                    return Err(format!(
                        "{rel_path}: divergência interna de immutable_contract_refs — '{prop_key}' aponta para '{const_uri}', ausente em x-aos-contract.immutable_contract_refs"
                    ));
                }
            }
        }
    }

    // 5. Paridade de emenda v0.1 -> v0.2 em AGI-GO-RESOURCE-GOVERNANCE-001.
    let rg_v1 = agi_go_schemas
        .get("docs/contracts/AGI-GO-RESOURCE-GOVERNANCE-001.schema.json")
        .ok_or_else(|| "AGI-GO-RESOURCE-GOVERNANCE-001 v0.1 ausente".to_string())?;
    let rg_v2 = agi_go_schemas
        .get("docs/contracts/AGI-GO-RESOURCE-GOVERNANCE-001-v0.2.schema.json")
        .ok_or_else(|| "AGI-GO-RESOURCE-GOVERNANCE-001 v0.2 ausente".to_string())?;

    let rg_v1_id = rg_v1
        .get("$id")
        .and_then(Value::as_str)
        .ok_or_else(|| "AGI-GO-RESOURCE-GOVERNANCE-001 v0.1 sem $id".to_string())?;
    let rg_v2_parent_ref = rg_v2
        .pointer("/x-aos-contract/immutable_contract_refs/lineage_budget_v0_1")
        .and_then(Value::as_str);
    if rg_v2_parent_ref != Some(rg_v1_id) {
        return Err(format!(
            "AGI-GO-RESOURCE-GOVERNANCE-001 v0.2 deve referenciar o $id exato da v0.1 ('{rg_v1_id}'), obtido {rg_v2_parent_ref:?}"
        ));
    }

    let rg_v1_deferred: BTreeSet<&str> = rg_v1
        .pointer("/x-aos-contract/deferred_to_v0_2")
        .and_then(Value::as_array)
        .ok_or_else(|| "AGI-GO-RESOURCE-GOVERNANCE-001 v0.1 sem deferred_to_v0_2".to_string())?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let rg_v2_closed: BTreeSet<&str> = rg_v2
        .pointer("/x-aos-contract/closes_deferred_scope_from_v0_1")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            "AGI-GO-RESOURCE-GOVERNANCE-001 v0.2 sem closes_deferred_scope_from_v0_1".to_string()
        })?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    if rg_v1_deferred != rg_v2_closed {
        return Err(format!(
            "divergência de escopo diferido entre AGI-GO-RESOURCE-GOVERNANCE-001 v0.1 ({rg_v1_deferred:?}) e v0.2 ({rg_v2_closed:?})"
        ));
    }

    // 6. Paridade de emenda v0.1 -> v0.2 em AGI-GO-DURABLE-EXECUTION-001 e cobertura bijetiva dos 16 EffectState de AOS-EFFECT-001.
    let de_v1 = agi_go_schemas
        .get("docs/contracts/AGI-GO-DURABLE-EXECUTION-001.schema.json")
        .ok_or_else(|| "AGI-GO-DURABLE-EXECUTION-001 v0.1 ausente".to_string())?;
    let de_v2 = agi_go_schemas
        .get("docs/contracts/AGI-GO-DURABLE-EXECUTION-001-v0.2.schema.json")
        .ok_or_else(|| "AGI-GO-DURABLE-EXECUTION-001 v0.2 ausente".to_string())?;

    let de_v1_id = de_v1
        .get("$id")
        .and_then(Value::as_str)
        .ok_or_else(|| "AGI-GO-DURABLE-EXECUTION-001 v0.1 sem $id".to_string())?;
    let de_v2_parent_ref = de_v2
        .pointer("/x-aos-contract/immutable_contract_refs/AGI-GO-DURABLE-EXECUTION-001-v0.1")
        .and_then(Value::as_str);
    if de_v2_parent_ref != Some(de_v1_id) {
        return Err(format!(
            "AGI-GO-DURABLE-EXECUTION-001 v0.2 deve referenciar o $id exato da v0.1 ('{de_v1_id}'), obtido {de_v2_parent_ref:?}"
        ));
    }

    let expected_ext_count = de_v1
        .pointer("/x-aos-contract/deferred_to_v0_2/external_state_mapping_count")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            "AGI-GO-DURABLE-EXECUTION-001 v0.1 sem deferred_to_v0_2.external_state_mapping_count"
                .to_string()
        })?;
    let actual_ext_count = de_v2
        .pointer("/x-state-models/external_operation_states_count")
        .and_then(Value::as_u64);
    if actual_ext_count != Some(expected_ext_count) {
        return Err(format!(
            "external_operation_states_count em AGI-GO-DURABLE-EXECUTION-001 v0.2 ({actual_ext_count:?}) diverge do diferido na v0.1 ({expected_ext_count})"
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

    let declared_effect_count = de_v2
        .pointer("/x-state-models/aos_effect_001_alignment/aos_effect_state_count")
        .and_then(Value::as_u64);
    if declared_effect_count != Some(canonical_effect_states.len() as u64) {
        return Err(format!(
            "aos_effect_state_count ({declared_effect_count:?}) diverge da contagem canônica de AOS-EFFECT-001 ({})",
            canonical_effect_states.len()
        ));
    }

    let ext_states: BTreeSet<&str> = de_v2
        .pointer("/x-state-models/external_operation_states")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            "AGI-GO-DURABLE-EXECUTION-001 v0.2 sem external_operation_states".to_string()
        })?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let corr_table = de_v2
        .pointer("/x-state-models/aos_effect_001_alignment/correspondence_table")
        .and_then(Value::as_object)
        .ok_or_else(|| "AGI-GO-DURABLE-EXECUTION-001 v0.2 sem correspondence_table".to_string())?;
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
    if schemas.len() < 3 {
        return Err(format!(
            "esperados ao menos 3 schemas docs/contracts/AGI-GO-*.schema.json, encontrados {}",
            schemas.len()
        ));
    }
    Ok(schemas)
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
        "auth" | "AOS-AUTH-001" | "auth_contract_id" => Ok("AOS-AUTH-001.schema.json"),
        "effect" | "AOS-EFFECT-001" | "effect_contract_id" => Ok("AOS-EFFECT-001.schema.json"),
        "recovery" | "AOS-RECOVERY-001" | "recovery_contract_id" => {
            Ok("AOS-RECOVERY-001.schema.json")
        }
        "identity_binding" | "AOS-IDENTITY-BINDING-001" | "identity_binding_contract_id" => {
            Ok("AOS-IDENTITY-BINDING-001.schema.json")
        }
        "resource" | "AOS-RESOURCE-001" | "resource_contract_id" => {
            Ok("AOS-RESOURCE-001.schema.json")
        }
        "intent" | "AOS-INTENT-001" | "intent_contract_id" => Ok("AOS-INTENT-001.schema.json"),
        "AGI-GO-DURABLE-EXECUTION-001-v0.1" => Ok("AGI-GO-DURABLE-EXECUTION-001.schema.json"),
        "lineage_budget_v0_1" => Ok("AGI-GO-RESOURCE-GOVERNANCE-001.schema.json"),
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
        let mut checked_refs = 0usize;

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
                let target_file = resolve_target_schema_filename(ref_key)?;
                let expected_uri = canonical_ids.get(target_file).ok_or_else(|| {
                    format!("{schema_file}: arquivo referenciado '{target_file}' sem $id canônico")
                })?;
                if actual_uri != expected_uri {
                    return Err(format!(
                        "{schema_file}: divergência de $id em x-aos-contract.immutable_contract_refs.{ref_key}: esperado '{expected_uri}', encontrado '{actual_uri}'"
                    ));
                }
                checked_refs += 1;
            }
        }

        if let Some(prop_refs) = schema
            .pointer("/properties/immutable_contract_refs/properties")
            .and_then(Value::as_object)
        {
            for (ref_key, prop_schema) in prop_refs {
                let actual_uri = prop_schema
                    .get("const")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        format!(
                            "{schema_file}: properties.immutable_contract_refs.properties.{ref_key} deve declarar const string"
                        )
                    })?;
                let target_file = resolve_target_schema_filename(ref_key)?;
                let expected_uri = canonical_ids.get(target_file).ok_or_else(|| {
                    format!("{schema_file}: arquivo referenciado '{target_file}' sem $id canônico")
                })?;
                if actual_uri != expected_uri {
                    return Err(format!(
                        "{schema_file}: divergência de $id em properties.immutable_contract_refs.{ref_key}: esperado '{expected_uri}', encontrado '{actual_uri}'"
                    ));
                }
                checked_refs += 1;
            }
        }

        if checked_refs == 0 {
            return Err(format!(
                "{schema_file}: nenhuma referência encontrada em immutable_contract_refs"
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
    if matrix.logical_contracts.len() != 18 {
        return Err(format!(
            "matriz adversarial deve declarar exatamente 18 logical_contracts, encontrados {}",
            matrix.logical_contracts.len()
        ));
    }
    for aos_id in REQUIRED_CONSUMED_AOS_CONTRACTS {
        let entry = matrix
            .logical_contracts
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

    let durable_v1 = schemas
        .get("AGI-GO-DURABLE-EXECUTION-001.schema.json")
        .ok_or_else(|| "schema AGI-GO-DURABLE-EXECUTION-001.schema.json ausente".to_string())?;
    let durable_v1_enum = extract_string_array(
        durable_v1,
        "/properties/logical_contract_id/enum",
        "AGI-GO-DURABLE-EXECUTION-001.schema.json",
    )?;
    let durable_v1_set: BTreeSet<&str> = durable_v1_enum.iter().map(String::as_str).collect();
    if durable_v1_enum.len() != 18 || durable_v1_set.len() != 18 {
        return Err(format!(
            "AGI-GO-DURABLE-EXECUTION-001 v0.1 deve declarar 18 logical_contract_id únicos, encontrados {}",
            durable_v1_set.len()
        ));
    }

    let durable_v2 = schemas
        .get("AGI-GO-DURABLE-EXECUTION-001-v0.2.schema.json")
        .ok_or_else(|| {
            "schema AGI-GO-DURABLE-EXECUTION-001-v0.2.schema.json ausente".to_string()
        })?;
    let durable_v2_meta = extract_string_array(
        durable_v2,
        "/x-state-models/logical_contracts",
        "AGI-GO-DURABLE-EXECUTION-001-v0.2.schema.json",
    )?;
    let durable_v2_prop = extract_string_array(
        durable_v2,
        "/properties/envelope/properties/logical_contract/enum",
        "AGI-GO-DURABLE-EXECUTION-001-v0.2.schema.json",
    )?;
    if durable_v2_meta != durable_v2_prop {
        return Err(
            "AGI-GO-DURABLE-EXECUTION-001-v0.2: divergência entre x-state-models.logical_contracts e envelope.logical_contract.enum"
                .to_string(),
        );
    }
    let durable_v2_set: BTreeSet<&str> = durable_v2_prop.iter().map(String::as_str).collect();
    if durable_v2_prop.len() != 18 || durable_v2_set.len() != 18 {
        return Err(format!(
            "AGI-GO-DURABLE-EXECUTION-001-v0.2 deve declarar exatamente 18 logical_contracts únicos, encontrados {}",
            durable_v2_set.len()
        ));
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
        if !durable_v2_set.contains(c) {
            return Err(format!(
                "AGI-GO-IDENTITY-LINEAGE-001: enum divergente '{c}' fora do conjunto canônico de 18 contratos de AGI-GO-DURABLE-EXECUTION-001-v0.2"
            ));
        }
    }

    let lifecycle_states = extract_string_array(
        identity_lineage,
        "/properties/agent_lifecycle_state/enum",
        "AGI-GO-IDENTITY-LINEAGE-001.schema.json",
    )?;
    let lifecycle_set: BTreeSet<&str> = lifecycle_states.iter().map(String::as_str).collect();

    let resource_v2 = schemas
        .get("AGI-GO-RESOURCE-GOVERNANCE-001-v0.2.schema.json")
        .ok_or_else(|| {
            "schema AGI-GO-RESOURCE-GOVERNANCE-001-v0.2.schema.json ausente".to_string()
        })?;
    let emit_event = resource_v2
        .pointer("/properties/on_budget_exceeded/properties/emit_event/const")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            "AGI-GO-RESOURCE-GOVERNANCE-001-v0.2: on_budget_exceeded.emit_event.const ausente"
                .to_string()
        })?;
    if emit_event != "CONTAINMENT_REQUEST" {
        return Err(format!(
            "AGI-GO-RESOURCE-GOVERNANCE-001-v0.2: on_budget_exceeded.emit_event deve ser 'CONTAINMENT_REQUEST', encontrado '{emit_event}'"
        ));
    }
    let fail_closed = resource_v2
        .pointer("/properties/on_budget_exceeded/properties/fail_closed/const")
        .and_then(Value::as_bool);
    if fail_closed != Some(true) {
        return Err(
            "AGI-GO-RESOURCE-GOVERNANCE-001-v0.2: on_budget_exceeded.fail_closed.const deve ser true"
                .to_string(),
        );
    }
    let budget_target_states = extract_string_array(
        resource_v2,
        "/properties/on_budget_exceeded/properties/target_state/enum",
        "AGI-GO-RESOURCE-GOVERNANCE-001-v0.2.schema.json",
    )?;
    let expected_targets: BTreeSet<&str> = EXPECTED_BUDGET_EXCEEDED_TARGET_STATES
        .iter()
        .copied()
        .collect();
    if budget_target_states.is_empty() {
        return Err(
            "AGI-GO-RESOURCE-GOVERNANCE-001-v0.2: on_budget_exceeded.target_state.enum não pode ser vazio"
                .to_string(),
        );
    }
    for state in &budget_target_states {
        let s = state.as_str();
        if !lifecycle_set.contains(s) || !expected_targets.contains(s) {
            return Err(format!(
                "AGI-GO-RESOURCE-GOVERNANCE-001-v0.2: estado divergente '{s}' em on_budget_exceeded.target_state (deve ser subconjunto estrito de contenção em AGI-GO-IDENTITY-LINEAGE-001)"
            ));
        }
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
        5,
        "todos os 5 schemas AGI-GO-*.schema.json publicados em docs/contracts/ devem estar cobertos"
    );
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
        .get_mut("AGI-GO-DURABLE-EXECUTION-001-v0.2.schema.json")
        .expect("schema durable v0.2 presente")["x-aos-contract"]["immutable_contract_refs"]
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
        .get_mut("AGI-GO-DURABLE-EXECUTION-001-v0.2.schema.json")
        .expect("schema durable v0.2 presente");
    dur_schema["x-state-models"]["logical_contracts"]
        .as_array_mut()
        .expect("array logical_contracts")
        .pop();
    let err_div_dur =
        validate_agi_go_cross_contract_enum_parity(&matrix, &divergent_durable, &contracts_dir)
            .expect_err(
                "divergência de enum em AGI-GO-DURABLE-EXECUTION-001-v0.2 deve falhar fechado",
            );
    assert!(err_div_dur.contains("divergência"));

    let mut divergent_budget_target = schemas.clone();
    divergent_budget_target
        .get_mut("AGI-GO-RESOURCE-GOVERNANCE-001-v0.2.schema.json")
        .expect("schema resource v0.2 presente")["properties"]["on_budget_exceeded"]["properties"]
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
        .get_mut("docs/contracts/AGI-GO-DURABLE-EXECUTION-001-v0.2.schema.json")
        .expect("schema v0.2 presente")["x-aos-contract"]["immutable_contract_refs"]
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

    // Caso negativo 6 (#652): omissão ou duplicação de EffectState na correspondence_table vs AOS-EFFECT-001.
    let mut missing_effect_state = agi_go_schemas_by_rel.clone();
    missing_effect_state
        .get_mut("docs/contracts/AGI-GO-DURABLE-EXECUTION-001-v0.2.schema.json")
        .expect("schema durable execution v0.2 presente")["x-state-models"]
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
        .get_mut("docs/contracts/AGI-GO-DURABLE-EXECUTION-001-v0.2.schema.json")
        .expect("schema durable execution v0.2 presente")["x-state-models"]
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

    // Caso negativo 7 (#652): divergência de escopo diferido entre AGI-GO-RESOURCE-GOVERNANCE-001 v0.1 e v0.2.
    let mut mismatched_deferred = agi_go_schemas_by_rel.clone();
    mismatched_deferred
        .get_mut("docs/contracts/AGI-GO-RESOURCE-GOVERNANCE-001-v0.2.schema.json")
        .expect("schema resource governance v0.2 presente")["x-aos-contract"]
        ["closes_deferred_scope_from_v0_1"] = json!(["AGI-GO-I03"]);
    let err_deferred = validate_agi_go_cross_contract_parity_and_id_resolution(
        &id_registry,
        &mismatched_deferred,
        &matrix,
        &root,
    )
    .expect_err("escopo diferido incompleto em v0.2 deve falhar fechado");
    assert!(err_deferred.contains("escopo diferido"));

    // Caso negativo 8 (#652): afrouxamento de trava epistêmica em qualquer schema AGI-GO-*.
    let mut unlocked_go = agi_go_schemas_by_rel.clone();
    unlocked_go
        .get_mut("docs/contracts/AGI-GO-RESOURCE-GOVERNANCE-001-v0.2.schema.json")
        .expect("schema resource governance v0.2 presente")["x-aos-contract"]
        ["go_code_authorized"] = json!(true);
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

    // Caso negativo 9 (#652): colisão de $id duplicado no registro de schemas.
    let temp_dup = tempfile::tempdir().expect("falha ao criar diretório temporário");
    let dup_schema = r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","$id":"https://arkhe.computer/schemas/aos/v1/DUP-TEST.schema.json","type":"object","additionalProperties":false}"#;
    fs::write(temp_dup.path().join("A.schema.json"), dup_schema).expect("escrever A.schema.json");
    fs::write(temp_dup.path().join("B.schema.json"), dup_schema).expect("escrever B.schema.json");
    let err_collision = load_docs_contracts_id_registry(temp_dup.path())
        .expect_err("colisão de $id duplicado deve falhar fechado");
    assert!(err_collision.contains("colisão de $id duplicado"));
}
