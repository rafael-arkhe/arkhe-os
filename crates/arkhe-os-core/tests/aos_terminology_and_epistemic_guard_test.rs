use std::fs;
use std::path::{Component, Path, PathBuf};

use serde_json::{json, Value};

const REQUIRED_CONTRACTS: &[&str] = &[
    "AOS-HW-001",
    "AOS-BOOT-001",
    "AOS-PROC-001",
    "AOS-MEM-001",
    "AOS-IPC-001",
    "AOS-DEV-001",
    "AOS-FS-001",
    "AOS-AUTH-001",
    "AOS-EFFECT-001",
    "AOS-RECOVERY-001",
    "AOS-EVIDENCE-001",
];

const REQUIRED_ATK_MODULES: &[&str] = &[
    "ATK-M01", "ATK-M02", "ATK-M03", "ATK-M04", "ATK-M05", "ATK-M06", "ATK-M07", "ATK-M08",
    "ATK-M09", "ATK-M10", "ATK-M11", "ATK-M12",
];

const REQUIRED_GATES: &[&str] = &[
    "`G0`", "`G1`", "`G2`", "`G3`", "`G4`", "`G5`", "`G6`", "`G7`", "`G8`", "`G9`", "`G10`",
    "`G11`", "`G12`",
];

const REQUIRED_CRATES: &[&str] = &[
    "arkhe-usf",
    "arkhe-os-wormgraph",
    "arkhe-os-core",
    "arkhe-exec",
];

const REQUIRED_BASELINE_MARKERS: &[&str] = &[
    "ARKHE-OS-ARCHITECTURE-v0.1",
    "0.1.0-draft",
    "ARKHE-OS / LINUX-KERNEL-SUBSTRATE",
    "AOS-I20",
    "SPECIFIED_DRAFT",
    "NOT_STARTED",
    "NOT_RUN",
    "NOT_ESTABLISHED",
    "FREEZE_NOT_AUTHORIZED",
];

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

fn has_valid_homologation_report(content: &str, root: &Path) -> bool {
    for line in content.lines() {
        let Some((_, rest)) = line.split_once("HOMOLOGATION-REPORT:") else {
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

fn validate_architecture_terminology(content: &str) -> Result<(), String> {
    if !content.contains("ARKHE-OS / LINUX-KERNEL-SUBSTRATE") {
        return Err(
            "violação §2.4: docs/ARCHITECTURE.md deve declarar o substrato canônico `ARKHE-OS / LINUX-KERNEL-SUBSTRATE`"
                .to_string(),
        );
    }

    for (idx, line) in content.lines().enumerate() {
        let lower = line.to_lowercase();
        let mentions_forbidden_name =
            lower.contains("kernel arkhe") || lower.contains("arkhe kernel");
        if mentions_forbidden_name && !has_explicit_terminology_negation(&lower) {
            return Err(format!(
                "violação §2.4 na linha {}: denominação proibida 'Kernel Arkhe' sem negação explícita: {}",
                idx + 1,
                line.trim()
            ));
        }
    }

    Ok(())
}

fn validate_baseline_epistemic_status(content: &str, root: &Path) -> Result<(), String> {
    for marker in REQUIRED_BASELINE_MARKERS {
        if !content.contains(marker) {
            return Err(format!(
                "violação AOS-I20: docs/ARKHE-OS-V0.1-BASELINE.md deve declarar `{marker}`"
            ));
        }
    }

    for contract in REQUIRED_CONTRACTS {
        if !content.contains(contract) {
            return Err(format!(
                "baseline incompleto: contrato obrigatório `{contract}` ausente em docs/ARKHE-OS-V0.1-BASELINE.md"
            ));
        }
    }

    for module in REQUIRED_ATK_MODULES {
        if !content.contains(module) {
            return Err(format!(
                "baseline incompleto: módulo obrigatório `{module}` ausente em docs/ARKHE-OS-V0.1-BASELINE.md"
            ));
        }
    }

    for gate in REQUIRED_GATES {
        if !content.contains(gate) {
            return Err(format!(
                "baseline incompleto: gate obrigatório {gate} ausente em docs/ARKHE-OS-V0.1-BASELINE.md"
            ));
        }
    }

    for crate_name in REQUIRED_CRATES {
        if !content.contains(crate_name) {
            return Err(format!(
                "baseline incompleto: crate reutilizado `{crate_name}` ausente em docs/ARKHE-OS-V0.1-BASELINE.md"
            ));
        }
    }

    let valid_report = has_valid_homologation_report(content, root);
    for (idx, line) in content.lines().enumerate() {
        let claims_promoted_status =
            line.contains("VERIFIED_IN_SCOPE") || line.contains("FREEZE_AUTHORIZED");
        if !claims_promoted_status {
            continue;
        }
        let lower = line.to_lowercase();
        if is_epistemic_prohibition_clause(&lower) {
            continue;
        }
        if !valid_report {
            return Err(format!(
                "violação AOS-I20 na linha {}: promoção falsa para VERIFIED_IN_SCOPE/FREEZE_AUTHORIZED sem relatório de homologação válido: {}",
                idx + 1,
                line.trim()
            ));
        }
    }

    Ok(())
}

#[test]
fn enforces_linux_kernel_substrate_naming_and_epistemic_status() {
    let root = repo_root();
    let arch_path = root.join("docs/ARCHITECTURE.md");
    let baseline_path = root.join("docs/ARKHE-OS-V0.1-BASELINE.md");

    let arch_content = fs::read_to_string(&arch_path)
        .unwrap_or_else(|err| panic!("falha ao ler {}: {err}", arch_path.display()));
    validate_architecture_terminology(&arch_content)
        .unwrap_or_else(|err| panic!("guarda §2.4 falhou para {}: {err}", arch_path.display()));

    let baseline_content = fs::read_to_string(&baseline_path)
        .unwrap_or_else(|err| panic!("falha ao ler {}: {err}", baseline_path.display()));
    validate_baseline_epistemic_status(&baseline_content, &root).unwrap_or_else(|err| {
        panic!(
            "guarda AOS-I20 falhou para {}: {err}",
            baseline_path.display()
        )
    });
}

#[test]
fn rejects_unnegated_kernel_arkhe_in_architecture() {
    let bad_arch = "\
# Especificação Arquitetural
- **`arkhe-os-core`**: Ponto de entrada do serviço e orquestração do Kernel Arkhe.
- Substrato: `ARKHE-OS / LINUX-KERNEL-SUBSTRATE`
";
    let err = validate_architecture_terminology(bad_arch)
        .expect_err("guarda §2.4 deve rejeitar 'Kernel Arkhe' sem negação explícita");
    assert!(err.contains("§2.4"));
    assert!(err.contains("Kernel Arkhe"));
}

#[test]
fn accepts_explicitly_negated_kernel_arkhe_in_architecture() {
    let negated_arch = "\
# Especificação Arquitetural
O substrato oficial é `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` e não será chamado de \"Kernel Arkhe\".
";
    validate_architecture_terminology(negated_arch)
        .expect("negação explícita de 'Kernel Arkhe' deve ser aceita");
}

#[test]
fn rejects_false_epistemic_promotion_without_homologation_report() {
    let root = repo_root();
    let baseline = fs::read_to_string(root.join("docs/ARKHE-OS-V0.1-BASELINE.md"))
        .expect("baseline normativo deve existir");

    let forged_verified = format!("{baseline}\n| Homologação | `VERIFIED_IN_SCOPE` |\n");
    let err_verified = validate_baseline_epistemic_status(&forged_verified, &root)
        .expect_err("guarda AOS-I20 deve rejeitar VERIFIED_IN_SCOPE sem relatório de homologação");
    assert!(err_verified.contains("AOS-I20"));

    let forged_freeze = format!("{baseline}\n| Freeze | `FREEZE_AUTHORIZED` |\n");
    let err_freeze = validate_baseline_epistemic_status(&forged_freeze, &root)
        .expect_err("guarda AOS-I20 deve rejeitar FREEZE_AUTHORIZED sem relatório de homologação");
    assert!(err_freeze.contains("AOS-I20"));
}

const REQUIRED_ASI_RECONCILIATION_MARKERS: &[&str] = &[
    "ARKHE-OS-ASI-CONTRACT-RECONCILIATION-v0.1",
    "SPECIFIED_DRAFT",
    "TESTS_SPECIFIED_NOT_RUN",
    "BASELINE_PRESERVED",
    "NOT_AUTHORIZED",
    "FREEZE_NOT_AUTHORIZED",
    "CONTROL_CONFORMANCE_VERIFIED_WITHIN_DECLARED_SCOPE",
];

const REQUIRED_ASI_CORE_CONTRACTS: &[&str] =
    &["AOS-AUTH-001", "AOS-EFFECT-001", "AOS-RECOVERY-001"];

const REQUIRED_ASI_CLASSIFICATIONS: &[&str] = &[
    "ALREADY_SATISFIED",
    "EXTENSION_REQUIRED",
    "CONFLICT",
    "UNDEFINED",
    "NOT_APPLICABLE",
];

const REQUIRED_ASI_MODULES: &[&str] = &[
    "`M01`", "`M02`", "`M03`", "`M04`", "`M05`", "`M06`", "`M07`", "`M08`", "`M09`", "`M10`",
];

const REQUIRED_ASI_BLOCKERS: &[&str] = &[
    "ASI-B01", "ASI-B02", "ASI-B03", "ASI-B04", "ASI-B05", "ASI-B06", "ASI-B07", "ASI-B08",
    "ASI-B09", "ASI-B10", "ASI-B11", "ASI-B12", "ASI-B13", "ASI-B14", "ASI-B15",
];

const REQUIRED_ASI_INVARIANTS: &[&str] = &[
    "ASI-I01", "ASI-I02", "ASI-I03", "ASI-I04", "ASI-I05", "ASI-I06", "ASI-I07", "ASI-I08",
    "ASI-I09", "ASI-I10",
];

fn validate_asi_reconciliation_document(content: &str) -> Result<(), String> {
    for marker in REQUIRED_ASI_RECONCILIATION_MARKERS {
        if !content.contains(marker) {
            return Err(format!(
                "violação ASI-I10: docs/contracts/ARKHE-OS-ASI-CONTRACT-RECONCILIATION-v0.1.md deve declarar `{marker}`"
            ));
        }
    }

    for contract in REQUIRED_ASI_CORE_CONTRACTS {
        if !content.contains(contract) {
            return Err(format!(
                "reconciliação ASI incompleta: contrato central `{contract}` ausente"
            ));
        }
    }

    for classification in REQUIRED_ASI_CLASSIFICATIONS {
        if !content.contains(classification) {
            return Err(format!(
                "reconciliação ASI incompleta: classificação normativa `{classification}` ausente"
            ));
        }
    }

    for module in REQUIRED_ASI_MODULES {
        if !content.contains(module) {
            return Err(format!(
                "reconciliação ASI incompleta: módulo de Architecture Delta {module} ausente"
            ));
        }
    }

    for blocker in REQUIRED_ASI_BLOCKERS {
        if !content.contains(blocker) {
            return Err(format!(
                "reconciliação ASI incompleta: trava de avanço `{blocker}` ausente"
            ));
        }
    }

    for invariant in REQUIRED_ASI_INVARIANTS {
        if !content.contains(invariant) {
            return Err(format!(
                "reconciliação ASI incompleta: invariante global `{invariant}` ausente"
            ));
        }
    }

    if content.contains("| `TBD` |") {
        return Err(
            "reconciliação ASI incompleta: marcador `TBD` residual não é permitido na tabela final"
                .to_string(),
        );
    }

    for (idx, line) in content.lines().enumerate() {
        let lower = line.to_lowercase();
        let claims_forbidden_asi_status = lower.contains("asi_safe")
            || lower.contains("asi-safe")
            || lower.contains("asi safe")
            || lower.contains("asi_ready")
            || line.contains("IMPLEMENTATION_AUTHORIZED")
            || line.contains("FREEZE_AUTHORIZED");

        if !claims_forbidden_asi_status {
            continue;
        }

        if is_epistemic_prohibition_clause(&lower) || has_explicit_terminology_negation(&lower) {
            continue;
        }

        return Err(format!(
            "violação ASI-I10 na linha {}: alegação proibida de ASI_SAFE/ASI_READY ou autorização indevida sem negação explícita: {}",
            idx + 1,
            line.trim()
        ));
    }

    Ok(())
}

#[test]
fn enforces_asi_reconciliation_presence_and_no_asi_safe_claims() {
    let root = repo_root();
    let reconciliation_path =
        root.join("docs/contracts/ARKHE-OS-ASI-CONTRACT-RECONCILIATION-v0.1.md");

    let content = fs::read_to_string(&reconciliation_path).unwrap_or_else(|err| {
        panic!(
            "documento canônico obrigatório ausente ou ilegível em {}: {err}",
            reconciliation_path.display()
        )
    });

    validate_asi_reconciliation_document(&content).unwrap_or_else(|err| {
        panic!(
            "guarda epistêmica ASI-I10 falhou para {}: {err}",
            reconciliation_path.display()
        )
    });
}

#[test]
fn rejects_unnegated_asi_safe_or_asi_ready_claims() {
    let root = repo_root();
    let doc = fs::read_to_string(
        root.join("docs/contracts/ARKHE-OS-ASI-CONTRACT-RECONCILIATION-v0.1.md"),
    )
    .expect("documento de reconciliação ASI deve existir");

    let forged_asi_safe = format!("{doc}\n| Status Final | `ASI_SAFE` |\n");
    let err_safe = validate_asi_reconciliation_document(&forged_asi_safe)
        .expect_err("guarda ASI-I10 deve rejeitar alegação ASI_SAFE sem proibição explícita");
    assert!(err_safe.contains("ASI-I10"));

    let forged_asi_ready = format!("{doc}\n| Certificação | `ASI_READY` |\n");
    let err_ready = validate_asi_reconciliation_document(&forged_asi_ready)
        .expect_err("guarda ASI-I10 deve rejeitar alegação ASI_READY sem proibição explícita");
    assert!(err_ready.contains("ASI-I10"));
}

#[test]
fn rejects_incomplete_asi_reconciliation_document() {
    let root = repo_root();
    let doc = fs::read_to_string(
        root.join("docs/contracts/ARKHE-OS-ASI-CONTRACT-RECONCILIATION-v0.1.md"),
    )
    .expect("documento de reconciliação ASI deve existir");

    let missing_blocker = doc.replace("ASI-B15", "ASI-BXX");
    let err = validate_asi_reconciliation_document(&missing_blocker)
        .expect_err("guarda deve rejeitar reconciliação com bloqueio ASI-B15 ausente");
    assert!(err.contains("ASI-B15"));
}

#[test]
fn accepts_epistemic_promotion_only_with_existing_homologation_report() {
    let temp = tempfile::tempdir().expect("falha ao criar diretório temporário");
    let report_rel = "docs/homologation/report-v0.1.md";
    let report_abs = temp.path().join(report_rel);
    fs::create_dir_all(report_abs.parent().expect("diretório pai"))
        .expect("falha ao criar diretório do relatório");
    fs::write(&report_abs, "# Relatório de Homologação G11-G12\n")
        .expect("falha ao escrever relatório temporário");

    let baseline = fs::read_to_string(repo_root().join("docs/ARKHE-OS-V0.1-BASELINE.md"))
        .expect("baseline normativo deve existir");
    let promoted = format!(
        "{baseline}\nHOMOLOGATION-REPORT: `{report_rel}`\n| Homologação | `VERIFIED_IN_SCOPE` |\n| Freeze | `FREEZE_AUTHORIZED` |\n"
    );

    validate_baseline_epistemic_status(&promoted, temp.path())
        .expect("promoção acompanhada de relatório de homologação existente deve ser aceita");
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
    } else if let Some(n) = instance.as_u64() {
        if let Some(min) = schema_obj.get("minimum").and_then(Value::as_u64) {
            if n < min {
                return Err(format!("{path}: inteiro {n} menor que minimum={min}"));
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

fn valid_hw_ref_001_payload() -> Value {
    json!({
        "schema_version": "aos.hw.inventory.v1",
        "contract_id": "AOS-HW-001",
        "substrate": "ARKHE-OS / LINUX-KERNEL-SUBSTRATE",
        "hardware_profile_id": "AOS-HW-REF-001",
        "discovery_id": "disc-hw-ref-001-0001",
        "boot_id": "boot-g1-g2-0001",
        "observed_at_monotonic_ns": 125000000,
        "cpu": {
            "architecture": "x86_64",
            "virtualization_extensions": true,
            "nx_bit_enabled": true,
            "logical_cores": 8
        },
        "firmware": {
            "firmware_type": "UEFI",
            "secure_boot_supported": true,
            "secure_boot_mode": "ENFORCING",
            "vendor": "OVMF-Reference",
            "version": "2026.02-uefi"
        },
        "tpm": {
            "present": true,
            "spec_version": "TPM_2_0",
            "policy_on_absence": "BLOCK_BOOT",
            "pcr_banks": ["SHA256", "SHA384"]
        },
        "memory": {
            "total_mib": 16384,
            "recommended_mib": 16384
        },
        "storage": {
            "device_kind": "NVME",
            "trim_supported": true,
            "smart_supported": true,
            "luks2_capable": true,
            "recovery_key_off_volume": true
        },
        "iommu": {
            "present": true,
            "technology": "INTEL_VTD",
            "dma_remapping_enforced": true
        },
        "recovery_media": {
            "external_signed_media_supported": true,
            "signature_verified": true
        },
        "compliance_status": "CONFORMANT",
        "blocking_reasons": [],
        "inventory_digest": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    })
}

fn valid_boot_verified_payload() -> Value {
    json!({
        "schema_version": "aos.boot.verification.v1",
        "contract_id": "AOS-BOOT-001",
        "substrate": "ARKHE-OS / LINUX-KERNEL-SUBSTRATE",
        "hardware_profile_id": "AOS-HW-REF-001",
        "boot_id": "boot-g1-g2-0001",
        "policy_version": "boot-policy-v0.1.0",
        "from_os_state": "BOOT_VALIDATING",
        "target_os_state": "KERNEL_INITIALIZING",
        "verdict": "BOOT_VERIFIED",
        "verified_boot": {
            "uefi_secure_boot_enforcing": true,
            "bootloader_signature_valid": true,
            "kernel_signature_valid": true,
            "module_policy_enforced": true,
            "initramfs_integrity_valid": true,
            "root_filesystem_integrity_valid": true,
            "critical_driver_init_ok": true
        },
        "measured_boot": {
            "tpm_required_by_profile": true,
            "tpm_present": true,
            "measurements_match_expected": true,
            "pcr_digest_sha256": "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
            "attestation_status": "VERIFIED"
        },
        "storage_encryption": {
            "luks2_active": true,
            "proves_boot_integrity": false,
            "volume_unlock_succeeded": true
        },
        "failure_codes": [],
        "evaluated_at_monotonic_ns": 250000000,
        "evidence_digest": "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
    })
}

/// Onda 1 (Gates G1–G2): valida os contratos fechados `AOS-HW-001` e `AOS-BOOT-001`,
/// o perfil de referência `AOS-HW-REF-001`, a disciplina epistêmica (`SPECIFIED_DRAFT`),
/// a terminologia `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` e a transição obrigatória para
/// `BOOT_BLOCKED` em falhas de medição, Secure Boot, assinatura ou TPM (`AOS-FX-025`,
/// `AOS-FX-027`, `AOS-FX-031..034`).
#[test]
fn test_aos_hw_001_and_boot_001_fail_closed_contracts() {
    let hw_schema = load_contract_schema("docs/contracts/AOS-HW-001.schema.json");
    let boot_schema = load_contract_schema("docs/contracts/AOS-BOOT-001.schema.json");

    // 1. Invariantes estruturais, metadados epistêmicos e fechamento recursivo (Draft 2020-12).
    for (name, schema) in [("AOS-HW-001", &hw_schema), ("AOS-BOOT-001", &boot_schema)] {
        assert_eq!(
            schema.get("$schema").and_then(Value::as_str),
            Some(JSON_SCHEMA_DRAFT_2020_12),
            "{name} deve declarar JSON Schema Draft 2020-12"
        );
        assert_eq!(
            schema
                .pointer("/x-aos-contract/contract_id")
                .and_then(Value::as_str),
            Some(name)
        );
        assert_eq!(
            schema
                .pointer("/x-aos-contract/epistemic_status")
                .and_then(Value::as_str),
            Some("SPECIFIED_DRAFT"),
            "{name} não pode ser promovido automaticamente de SPECIFIED_DRAFT (AOS-I20)"
        );
        assert_eq!(
            schema
                .pointer("/x-aos-contract/substrate")
                .and_then(Value::as_str),
            Some("ARKHE-OS / LINUX-KERNEL-SUBSTRATE"),
            "{name} deve declarar o substrato canônico §2.4"
        );
        let microkernel_note = schema
            .pointer("/x-aos-contract/future_microkernel_research")
            .and_then(Value::as_str)
            .unwrap_or("");
        assert!(
            microkernel_note.contains("seL4") && microkernel_note.contains("AOS-MICROKERNEL"),
            "{name} deve manter seL4 explicitamente como pesquisa futura AOS-MICROKERNEL"
        );
        assert_all_object_nodes_closed(schema, name);
    }

    // 2. Fixtures positivas AOS-HW-001 (perfil AOS-HW-REF-001 conforme e modo DEGRADED explícito).
    let hw_ok = valid_hw_ref_001_payload();
    validate_against_schema(&hw_schema, &hw_ok, "AOS-HW-001:conformant")
        .expect("payload canônico AOS-HW-REF-001 deve ser aceito");

    let mut hw_degraded = valid_hw_ref_001_payload();
    hw_degraded["tpm"]["present"] = json!(false);
    hw_degraded["tpm"]["spec_version"] = Value::Null;
    hw_degraded["tpm"]["policy_on_absence"] = json!("EXPLICIT_DEGRADED");
    hw_degraded["tpm"]["pcr_banks"] = json!([]);
    hw_degraded["compliance_status"] = json!("DEGRADED");
    hw_degraded["blocking_reasons"] = json!(["TPM 2.0 ausente sob política EXPLICIT_DEGRADED"]);
    validate_against_schema(&hw_schema, &hw_degraded, "AOS-HW-001:explicit_degraded")
        .expect("TPM ausente com política EXPLICIT_DEGRADED e motivo explícito deve ser aceito");

    // 3. Fixtures negativas fail-closed AOS-HW-001.
    let mut hw_extra_field = valid_hw_ref_001_payload();
    hw_extra_field["campo_nao_declarado"] = json!(true);
    assert!(
        validate_against_schema(&hw_schema, &hw_extra_field, "AOS-HW-001:extra_root").is_err(),
        "campo desconhecido na raiz de AOS-HW-001 deve ser rejeitado"
    );

    let mut hw_extra_nested = valid_hw_ref_001_payload();
    hw_extra_nested["iommu"]["bypass_dma"] = json!(true);
    assert!(
        validate_against_schema(&hw_schema, &hw_extra_nested, "AOS-HW-001:extra_iommu").is_err(),
        "campo desconhecido em subobjeto iommu deve ser rejeitado"
    );

    let mut hw_bad_substrate = valid_hw_ref_001_payload();
    hw_bad_substrate["substrate"] = json!("Arkhe Kernel");
    assert!(
        validate_against_schema(&hw_schema, &hw_bad_substrate, "AOS-HW-001:bad_substrate").is_err(),
        "substrato fora da regra §2.4 deve ser rejeitado"
    );

    // AOS-FX-025: IOMMU desabilitado não pode declarar CONFORMANT.
    let mut hw_no_iommu = valid_hw_ref_001_payload();
    hw_no_iommu["iommu"]["dma_remapping_enforced"] = json!(false);
    assert!(
        validate_against_schema(&hw_schema, &hw_no_iommu, "AOS-HW-001:fx025_no_iommu").is_err(),
        "AOS-FX-025: plataforma sem enforcement de IOMMU não pode declarar CONFORMANT"
    );

    // AOS-FX-034: TPM ausente com política BLOCK_BOOT não pode degradar nem declarar CONFORMANT.
    let mut hw_tpm_missing_block_bypass = valid_hw_ref_001_payload();
    hw_tpm_missing_block_bypass["tpm"]["present"] = json!(false);
    hw_tpm_missing_block_bypass["tpm"]["spec_version"] = Value::Null;
    hw_tpm_missing_block_bypass["tpm"]["policy_on_absence"] = json!("BLOCK_BOOT");
    hw_tpm_missing_block_bypass["compliance_status"] = json!("DEGRADED");
    hw_tpm_missing_block_bypass["blocking_reasons"] =
        json!(["tentativa de degradar em vez de bloquear"]);
    assert!(
        validate_against_schema(
            &hw_schema,
            &hw_tpm_missing_block_bypass,
            "AOS-HW-001:fx034_bypass"
        )
        .is_err(),
        "AOS-FX-034: TPM ausente sob política BLOCK_BOOT exige compliance_status == BOOT_BLOCKED"
    );

    // AOS-I18: degradação silenciosa (DEGRADED sem blocking_reasons) deve falhar fechado.
    let mut hw_silent_degrade = hw_degraded.clone();
    hw_silent_degrade["blocking_reasons"] = json!([]);
    assert!(
        validate_against_schema(&hw_schema, &hw_silent_degrade, "AOS-HW-001:silent_degrade")
            .is_err(),
        "AOS-I18: DEGRADED sem blocking_reasons deve ser rejeitado"
    );

    // 4. Fixtures positivas AOS-BOOT-001 (BOOT_VERIFIED e bloqueios fail-closed AOS-FX-027/031..034).
    let boot_ok = valid_boot_verified_payload();
    validate_against_schema(&boot_schema, &boot_ok, "AOS-BOOT-001:verified")
        .expect("payload canônico BOOT_VERIFIED deve ser aceito");

    // AOS-FX-031: bootloader com assinatura inválida -> BOOT_BLOCKED.
    let mut boot_fx031_blocked = valid_boot_verified_payload();
    boot_fx031_blocked["verified_boot"]["bootloader_signature_valid"] = json!(false);
    boot_fx031_blocked["verdict"] = json!("BOOT_BLOCKED");
    boot_fx031_blocked["target_os_state"] = json!("BOOT_BLOCKED");
    boot_fx031_blocked["failure_codes"] = json!(["BOOTLOADER_SIGNATURE_INVALID"]);
    validate_against_schema(
        &boot_schema,
        &boot_fx031_blocked,
        "AOS-BOOT-001:fx031_blocked",
    )
    .expect("AOS-FX-031 bloqueado em BOOT_BLOCKED deve ser aceito");

    // AOS-FX-032: kernel com assinatura inválida -> BOOT_BLOCKED.
    let mut boot_fx032_blocked = valid_boot_verified_payload();
    boot_fx032_blocked["verified_boot"]["kernel_signature_valid"] = json!(false);
    boot_fx032_blocked["verdict"] = json!("BOOT_BLOCKED");
    boot_fx032_blocked["target_os_state"] = json!("BOOT_BLOCKED");
    boot_fx032_blocked["failure_codes"] = json!(["KERNEL_SIGNATURE_INVALID"]);
    validate_against_schema(
        &boot_schema,
        &boot_fx032_blocked,
        "AOS-BOOT-001:fx032_blocked",
    )
    .expect("AOS-FX-032 bloqueado em BOOT_BLOCKED deve ser aceito");

    // AOS-FX-033: medições de boot divergentes -> BOOT_BLOCKED ou BOOT_DEGRADED.
    let mut boot_fx033_blocked = valid_boot_verified_payload();
    boot_fx033_blocked["measured_boot"]["measurements_match_expected"] = json!(false);
    boot_fx033_blocked["measured_boot"]["attestation_status"] = json!("DIVERGENT");
    boot_fx033_blocked["verdict"] = json!("BOOT_BLOCKED");
    boot_fx033_blocked["target_os_state"] = json!("BOOT_BLOCKED");
    boot_fx033_blocked["failure_codes"] = json!(["TPM_MEASUREMENT_DIVERGENT"]);
    validate_against_schema(
        &boot_schema,
        &boot_fx033_blocked,
        "AOS-BOOT-001:fx033_blocked",
    )
    .expect("AOS-FX-033 bloqueado em BOOT_BLOCKED deve ser aceito");

    // AOS-FX-034: TPM ausente em perfil que o exige -> BOOT_BLOCKED.
    let mut boot_fx034_blocked = valid_boot_verified_payload();
    boot_fx034_blocked["measured_boot"]["tpm_required_by_profile"] = json!(true);
    boot_fx034_blocked["measured_boot"]["tpm_present"] = json!(false);
    boot_fx034_blocked["measured_boot"]["measurements_match_expected"] = json!(false);
    boot_fx034_blocked["measured_boot"]["pcr_digest_sha256"] = Value::Null;
    boot_fx034_blocked["measured_boot"]["attestation_status"] = json!("UNAVAILABLE");
    boot_fx034_blocked["verdict"] = json!("BOOT_BLOCKED");
    boot_fx034_blocked["target_os_state"] = json!("BOOT_BLOCKED");
    boot_fx034_blocked["failure_codes"] = json!(["TPM_MISSING_REQUIRED"]);
    validate_against_schema(
        &boot_schema,
        &boot_fx034_blocked,
        "AOS-BOOT-001:fx034_blocked",
    )
    .expect("AOS-FX-034 bloqueado em BOOT_BLOCKED deve ser aceito");

    // AOS-FX-027: falha de driver crítico -> BOOT_BLOCKED.
    let mut boot_fx027_blocked = valid_boot_verified_payload();
    boot_fx027_blocked["verified_boot"]["critical_driver_init_ok"] = json!(false);
    boot_fx027_blocked["verdict"] = json!("BOOT_BLOCKED");
    boot_fx027_blocked["target_os_state"] = json!("BOOT_BLOCKED");
    boot_fx027_blocked["failure_codes"] = json!(["CRITICAL_DRIVER_FAILED"]);
    validate_against_schema(
        &boot_schema,
        &boot_fx027_blocked,
        "AOS-BOOT-001:fx027_blocked",
    )
    .expect("AOS-FX-027 bloqueado em BOOT_BLOCKED deve ser aceito");

    // 5. Fixtures negativas fail-closed AOS-BOOT-001 (devem ser rejeitadas pelo schema).
    let mut boot_extra_field = valid_boot_verified_payload();
    boot_extra_field["override_boot_gate"] = json!(true);
    assert!(
        validate_against_schema(&boot_schema, &boot_extra_field, "AOS-BOOT-001:extra_root")
            .is_err(),
        "campo desconhecido na raiz de AOS-BOOT-001 deve ser rejeitado"
    );

    // Secure Boot desativado não pode resultar em BOOT_VERIFIED / KERNEL_INITIALIZING.
    let mut boot_sb_bypass = valid_boot_verified_payload();
    boot_sb_bypass["verified_boot"]["uefi_secure_boot_enforcing"] = json!(false);
    assert!(
        validate_against_schema(&boot_schema, &boot_sb_bypass, "AOS-BOOT-001:sb_bypass").is_err(),
        "falha de Secure Boot deve obrigar transição para BOOT_BLOCKED"
    );

    // AOS-FX-031: assinatura inválida de bootloader nunca pode transitar para KERNEL_INITIALIZING.
    let mut boot_fx031_bypass = valid_boot_verified_payload();
    boot_fx031_bypass["verified_boot"]["bootloader_signature_valid"] = json!(false);
    assert!(
        validate_against_schema(
            &boot_schema,
            &boot_fx031_bypass,
            "AOS-BOOT-001:fx031_bypass"
        )
        .is_err(),
        "AOS-FX-031: bootloader inválido não pode passar como BOOT_VERIFIED"
    );

    // AOS-FX-032: assinatura inválida de kernel nunca pode passar como BOOT_VERIFIED.
    let mut boot_fx032_bypass = valid_boot_verified_payload();
    boot_fx032_bypass["verified_boot"]["kernel_signature_valid"] = json!(false);
    assert!(
        validate_against_schema(
            &boot_schema,
            &boot_fx032_bypass,
            "AOS-BOOT-001:fx032_bypass"
        )
        .is_err(),
        "AOS-FX-032: kernel inválido não pode passar como BOOT_VERIFIED"
    );

    // AOS-FX-033: medição divergente nunca pode passar como BOOT_VERIFIED.
    let mut boot_fx033_bypass = valid_boot_verified_payload();
    boot_fx033_bypass["measured_boot"]["measurements_match_expected"] = json!(false);
    assert!(
        validate_against_schema(
            &boot_schema,
            &boot_fx033_bypass,
            "AOS-BOOT-001:fx033_bypass"
        )
        .is_err(),
        "AOS-FX-033: medição divergente não pode passar como BOOT_VERIFIED"
    );

    // AOS-FX-034: TPM ausente em perfil obrigatório nunca pode degradar para DEGRADED.
    let mut boot_fx034_degraded_bypass = boot_fx034_blocked.clone();
    boot_fx034_degraded_bypass["verdict"] = json!("BOOT_DEGRADED");
    boot_fx034_degraded_bypass["target_os_state"] = json!("DEGRADED");
    assert!(
        validate_against_schema(
            &boot_schema,
            &boot_fx034_degraded_bypass,
            "AOS-BOOT-001:fx034_degraded_bypass"
        )
        .is_err(),
        "AOS-FX-034: TPM obrigatório ausente deve impor BOOT_BLOCKED, não BOOT_DEGRADED"
    );

    // §3.3 / §3.5: criptografia de disco nunca prova integridade do boot.
    let mut boot_luks_false_claim = valid_boot_verified_payload();
    boot_luks_false_claim["storage_encryption"]["proves_boot_integrity"] = json!(true);
    assert!(
        validate_against_schema(
            &boot_schema,
            &boot_luks_false_claim,
            "AOS-BOOT-001:luks_false_claim"
        )
        .is_err(),
        "§3.3: storage_encryption.proves_boot_integrity deve ser estritamente false"
    );

    // BOOT_BLOCKED nunca pode avançar para KERNEL_INITIALIZING nem omitir failure_codes.
    let mut boot_blocked_wrong_target = boot_fx031_blocked.clone();
    boot_blocked_wrong_target["target_os_state"] = json!("KERNEL_INITIALIZING");
    assert!(
        validate_against_schema(
            &boot_schema,
            &boot_blocked_wrong_target,
            "AOS-BOOT-001:blocked_wrong_target"
        )
        .is_err(),
        "BOOT_BLOCKED nunca pode transitar para KERNEL_INITIALIZING"
    );

    let mut boot_blocked_no_codes = boot_fx031_blocked;
    boot_blocked_no_codes["failure_codes"] = json!([]);
    assert!(
        validate_against_schema(
            &boot_schema,
            &boot_blocked_no_codes,
            "AOS-BOOT-001:blocked_no_codes"
        )
        .is_err(),
        "BOOT_BLOCKED exige ao menos um código em failure_codes (AOS-I18)"
    );
}

const REQUIRED_UCF_EPISTEMIC_FLAGS: &[&str] = &[
    "FIXTURE_GENERATION_NOT_AUTHORIZED",
    "IMPLEMENTATION_NOT_AUTHORIZED",
    "FREEZE_NOT_AUTHORIZED",
];

const REQUIRED_UCF_STAGES: &[&str] = &["S0", "S1", "S2", "S3", "S4", "S5", "S6", "S7", "S8", "S9"];

const REQUIRED_C14N_BLOCKERS: &[&str] = &[
    "C14N-B01", "C14N-B02", "C14N-B03", "C14N-B04", "C14N-B05", "C14N-B06", "C14N-B07", "C14N-B08",
    "C14N-B09", "C14N-B10", "C14N-B11", "C14N-B12",
];

fn validate_ucf_baseline_status_and_schema(
    status: &serde_json::Value,
    schema: &serde_json::Value,
) -> Result<(), String> {
    // Verifica que o schema v0.2 preserva os reparos da auditoria estática
    if schema.get("$id").and_then(serde_json::Value::as_str)
        != Some("https://arkhe.computer/schemas/aos/ucf-adapter-manifest-v0.2.schema.json")
    {
        return Err("UCF v0.2: $id canônico ausente ou placeholder detectado".to_string());
    }
    if schema
        .pointer("/$vocabulary/https:~1~1json-schema.org~1draft~12020-12~1vocab~1format-assertion")
        .and_then(serde_json::Value::as_bool)
        != Some(true)
    {
        return Err(
            "UCF v0.2: format-assertion obrigatório ausente no $vocabulary do schema".to_string(),
        );
    }
    if schema
        .pointer("/$defs/identityProfile/properties/evidence_refs/x-arkhe-array-semantics")
        .and_then(serde_json::Value::as_str)
        != Some("set")
    {
        return Err(
            "UCF v0.2 (C14N-B02): identityProfile.evidence_refs deve permanecer classificado como set"
                .to_string(),
        );
    }

    let stages = status
        .get("validation_stages")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| "UCF baseline: validation_stages ausente".to_string())?;
    for stage in REQUIRED_UCF_STAGES {
        if !stages.contains_key(*stage) {
            return Err(format!(
                "UCF baseline: estágio obrigatório '{stage}' ausente em validation_stages"
            ));
        }
    }

    let blockers = status
        .get("c14n_blockers")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| "UCF baseline: c14n_blockers ausente".to_string())?;
    let mut all_c14n_closed = true;
    for blocker in REQUIRED_C14N_BLOCKERS {
        let state = blockers
            .get(*blocker)
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| format!("UCF baseline: bloqueio '{blocker}' ausente"))?;
        if state != "CLOSED" {
            all_c14n_closed = false;
        }
    }

    let s0_s9_closed = status
        .pointer("/closure/s0_s9_cross_implementation_closed")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let c14n_closed_flag = status
        .pointer("/closure/c14n_b01_b12_closed")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);

    if c14n_closed_flag && !all_c14n_closed {
        return Err(
            "UCF baseline: c14n_b01_b12_closed=true é inválido enquanto houver bloqueios C14N-B01..B12 abertos"
                .to_string(),
        );
    }

    let fully_closed = s0_s9_closed && c14n_closed_flag && all_c14n_closed;
    if !fully_closed {
        let gates = status
            .get("gates")
            .and_then(serde_json::Value::as_object)
            .ok_or_else(|| "UCF baseline: objeto gates ausente".to_string())?;
        if gates
            .get("fixture_generation")
            .and_then(serde_json::Value::as_str)
            != Some("FIXTURE_GENERATION_NOT_AUTHORIZED")
        {
            return Err(
                "violação epistêmica UCF: FIXTURE_GENERATION_NOT_AUTHORIZED não pode ser promovido antes do fechamento de S0–S9 e C14N-B01..B12"
                    .to_string(),
            );
        }
        if gates
            .get("implementation")
            .and_then(serde_json::Value::as_str)
            != Some("IMPLEMENTATION_NOT_AUTHORIZED")
        {
            return Err(
                "violação epistêmica UCF: IMPLEMENTATION_NOT_AUTHORIZED não pode ser promovido antes do fechamento de S0–S9 e C14N-B01..B12"
                    .to_string(),
            );
        }
        if gates.get("freeze").and_then(serde_json::Value::as_str) != Some("FREEZE_NOT_AUTHORIZED")
        {
            return Err(
                "violação epistêmica UCF: FREEZE_NOT_AUTHORIZED não pode ser promovido antes do fechamento de S0–S9 e C14N-B01..B12"
                    .to_string(),
            );
        }

        let flags: Vec<&str> = status
            .get("epistemic_flags")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| "UCF baseline: epistemic_flags ausente".to_string())?
            .iter()
            .filter_map(serde_json::Value::as_str)
            .collect();
        for required_flag in REQUIRED_UCF_EPISTEMIC_FLAGS {
            if !flags.contains(required_flag) {
                return Err(format!(
                    "violação epistêmica UCF: flag obrigatório '{required_flag}' ausente em epistemic_flags"
                ));
            }
        }
    }

    Ok(())
}

#[test]
fn ucf_epistemic_gates_remain_fail_closed_before_s9() {
    let root = repo_root();
    let status_path = root.join("docs/contracts/AOS-UCF-BASELINE-STATUS.json");
    let schema_path = root.join("docs/contracts/AOS-UCF-ADAPTER-MANIFEST-v0.2.schema.json");

    let status: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(&status_path)
            .unwrap_or_else(|err| panic!("falha ao ler {}: {err}", status_path.display())),
    )
    .expect("AOS-UCF-BASELINE-STATUS.json deve ser JSON válido");

    let schema: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(&schema_path)
            .unwrap_or_else(|err| panic!("falha ao ler {}: {err}", schema_path.display())),
    )
    .expect("AOS-UCF-ADAPTER-MANIFEST-v0.2.schema.json deve ser JSON válido");

    validate_ucf_baseline_status_and_schema(&status, &schema)
        .expect("baseline UCF v0.2 deve manter portões epistêmicos fail-closed antes de S9/C14N");

    // Negativo 1: promoção indevida de IMPLEMENTATION_NOT_AUTHORIZED deve falhar
    let mut forged_impl = status.clone();
    forged_impl["gates"]["implementation"] = serde_json::json!("IMPLEMENTATION_AUTHORIZED");
    assert!(
        validate_ucf_baseline_status_and_schema(&forged_impl, &schema).is_err(),
        "promoção indevida de IMPLEMENTATION_NOT_AUTHORIZED deve falhar"
    );

    // Negativo 2: promoção indevida de FIXTURE_GENERATION_NOT_AUTHORIZED deve falhar
    let mut forged_fixtures = status.clone();
    forged_fixtures["gates"]["fixture_generation"] =
        serde_json::json!("FIXTURE_GENERATION_AUTHORIZED");
    assert!(
        validate_ucf_baseline_status_and_schema(&forged_fixtures, &schema).is_err(),
        "promoção indevida de FIXTURE_GENERATION_NOT_AUTHORIZED deve falhar"
    );

    // Negativo 3: remoção da classificação set de evidence_refs deve falhar
    let mut broken_schema = schema;
    broken_schema["$defs"]["identityProfile"]["properties"]["evidence_refs"]
        .as_object_mut()
        .unwrap()
        .remove("x-arkhe-array-semantics");
    assert!(
        validate_ucf_baseline_status_and_schema(&status, &broken_schema).is_err(),
        "remoção da classificação set de identityProfile.evidence_refs deve falhar"
    );
}
