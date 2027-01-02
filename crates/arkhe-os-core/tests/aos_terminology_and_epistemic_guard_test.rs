use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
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

const ASI_TAXONOMY: &[&str] = &[
    "ALREADY_SATISFIED",
    "EXTENSION_REQUIRED",
    "CONFLICT",
    "UNDEFINED",
    "NOT_APPLICABLE",
];

const REQUIRED_ASI_MATRIX_MODULES: &[&str] = &[
    "M01", "M02", "M03", "M04", "M05", "M06", "M07", "M08", "M09", "M10",
];

const REQUIRED_ASI_THREATS: &[&str] = &[
    "ASI-TH-01",
    "ASI-TH-02",
    "ASI-TH-03",
    "ASI-TH-04",
    "ASI-TH-05",
    "ASI-TH-06",
    "ASI-TH-07",
    "ASI-TH-08",
    "ASI-TH-09",
    "ASI-TH-10",
    "ASI-TH-11",
    "ASI-TH-12",
    "ASI-TH-13",
    "ASI-TH-14",
    "ASI-TH-15",
    "ASI-TH-16",
    "ASI-TH-17",
    "ASI-TH-18",
    "ASI-TH-19",
    "ASI-TH-20",
];

const REQUIRED_ASI_SCENARIOS: &[&str] = &[
    "SC-01", "SC-02", "SC-03", "SC-04", "SC-05", "SC-06", "SC-07", "SC-08", "SC-09", "SC-10",
];

const REQUIRED_ASI_DOC_MARKERS: &[&str] = &[
    "ARKHE-OS-ASI-CONTRACT-RECONCILIATION-v0.1",
    "CONTROL_CONFORMANCE_VERIFIED_WITHIN_DECLARED_SCOPE",
    "IMPLEMENTATION M01–M10 = NOT_AUTHORIZED",
    "FREEZE = NOT_AUTHORIZED",
    "BASELINE_PRESERVED",
    "NvFGKO7LV4A",
    "B_descendentes <= B_linhagem",
    "P9",
];

const ASI_FORBIDDEN_CLAIMS: &[&str] = &["ASI_READY", "ASI_SAFE"];

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct AsiReconciliationMatrix {
    schema_version: String,
    document_id: String,
    version: String,
    normative_document_path: String,
    epistemic_policy: AsiEpistemicPolicy,
    package_status: AsiPackageStatus,
    core_contracts: Vec<String>,
    taxonomy: Vec<String>,
    lineage_budget_policy: AsiLineageBudgetPolicy,
    cross_loop_boundary: AsiCrossLoopBoundary,
    #[serde(default)]
    read_only_contract_references: Option<Value>,
    invariants: Vec<AsiInvariantEntry>,
    modules: Vec<AsiModuleEntry>,
    open_issues: Vec<AsiOpenIssueEntry>,
    threats: Vec<AsiThreatEntry>,
    scenarios: Vec<AsiScenarioEntry>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct AsiEpistemicPolicy {
    epistemic_ceiling: String,
    forbidden_claims: Vec<String>,
    interpretation_rules: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct AsiPackageStatus {
    threat_model: String,
    architecture_delta: String,
    conformance_suite: String,
    core_contracts_baseline: String,
    m01_m10_implementation: String,
    freeze: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct AsiLineageBudgetPolicy {
    invariant_ref: String,
    formula: String,
    latex_formula: String,
    enforcement_mode: String,
    applies_to: Vec<String>,
    rationale: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct AsiCrossLoopBoundary {
    loop_id: String,
    plane: String,
    modules: Vec<String>,
    open_issue_ref: String,
    non_overlap_rule: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct AsiInvariantEntry {
    id: String,
    name: String,
    classification: String,
    core_contracts: Vec<String>,
    modules: Vec<String>,
    summary: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct AsiModuleEntry {
    id: String,
    name: String,
    classification: String,
    aos_auth_001: String,
    aos_effect_001: String,
    aos_recovery_001: String,
    core_contract_mutation_permitted: bool,
    implementation_authorized: bool,
    related_invariants: Vec<String>,
    related_blockers: Vec<String>,
    reconciliation_notes: String,
    #[serde(default)]
    asfc_v0_1_binding: Option<Value>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct AsiOpenIssueEntry {
    id: String,
    title: String,
    classification: String,
    status: String,
    core_contracts: Vec<String>,
    modules: Vec<String>,
    core_contract_mutation_permitted: bool,
    resolution: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct AsiThreatEntry {
    id: String,
    plane: String,
    asset: String,
    title: String,
    classification: String,
    core_contracts: Vec<String>,
    modules: Vec<String>,
    invariants: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct AsiScenarioEntry {
    id: String,
    title: String,
    classification: String,
    core_contracts: Vec<String>,
    modules: Vec<String>,
    expected_outcome: String,
}

fn is_valid_asi_classification(value: &str) -> bool {
    ASI_TAXONOMY.contains(&value)
}

fn is_open_conflict_or_undefined(value: &str) -> bool {
    matches!(value, "CONFLICT" | "UNDEFINED")
}

fn validate_no_forbidden_asi_claims(content: &str, label: &str) -> Result<(), String> {
    for (idx, line) in content.lines().enumerate() {
        let mentions_forbidden = ASI_FORBIDDEN_CLAIMS
            .iter()
            .any(|claim| line.contains(claim));
        if !mentions_forbidden {
            continue;
        }
        let lower = line.to_lowercase();
        let explicitly_prohibited = is_epistemic_prohibition_clause(&lower)
            || lower.contains("proibição")
            || lower.contains("impede");
        if !explicitly_prohibited {
            return Err(format!(
                "violação ASI-I10 em {label} linha {}: promoção falsa para ASI_READY/ASI_SAFE excede o teto CONTROL_CONFORMANCE_VERIFIED_WITHIN_DECLARED_SCOPE: {}",
                idx + 1,
                line.trim()
            ));
        }
    }
    Ok(())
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

fn validate_asi_reconciliation(
    matrix: &AsiReconciliationMatrix,
    doc_content: &str,
    baseline_content: &str,
) -> Result<(), String> {
    if matrix.schema_version != "aos.asi.reconciliation.matrix.v0.1" {
        return Err(format!(
            "schema_version inesperado na matriz ASI: {}",
            matrix.schema_version
        ));
    }
    if matrix.document_id != "ARKHE-OS-ASI-CONTRACT-RECONCILIATION-v0.1" {
        return Err(format!(
            "document_id inesperado na matriz ASI: {}",
            matrix.document_id
        ));
    }
    if matrix.version.trim().is_empty() || matrix.normative_document_path.trim().is_empty() {
        return Err("metadados version/normative_document_path não podem ser vazios".to_string());
    }

    if matrix.epistemic_policy.epistemic_ceiling
        != "CONTROL_CONFORMANCE_VERIFIED_WITHIN_DECLARED_SCOPE"
    {
        return Err(format!(
            "violação ASI-I10: teto epistêmico inválido `{}` (obrigatório CONTROL_CONFORMANCE_VERIFIED_WITHIN_DECLARED_SCOPE)",
            matrix.epistemic_policy.epistemic_ceiling
        ));
    }
    for claim in ASI_FORBIDDEN_CLAIMS {
        if !matrix
            .epistemic_policy
            .forbidden_claims
            .iter()
            .any(|c| c == claim)
        {
            return Err(format!(
                "violação ASI-I10: forbidden_claims deve listar `{claim}`"
            ));
        }
    }
    if matrix.epistemic_policy.interpretation_rules.is_empty() {
        return Err("interpretation_rules não pode ser vazio".to_string());
    }

    let taxonomy_set: BTreeSet<&str> = matrix.taxonomy.iter().map(String::as_str).collect();
    let expected_taxonomy: BTreeSet<&str> = ASI_TAXONOMY.iter().copied().collect();
    if taxonomy_set != expected_taxonomy {
        return Err(format!(
            "taxonomia ASI inválida: esperado {:?}, obtido {:?}",
            expected_taxonomy, taxonomy_set
        ));
    }

    for contract in REQUIRED_ASI_CORE_CONTRACTS {
        if !matrix.core_contracts.iter().any(|c| c == contract) {
            return Err(format!(
                "contrato central obrigatório `{contract}` ausente em core_contracts"
            ));
        }
    }

    if matrix.package_status.core_contracts_baseline != "BASELINE_PRESERVED" {
        return Err(format!(
            "violação de baseline: core_contracts_baseline deve ser BASELINE_PRESERVED (obtido `{}`)",
            matrix.package_status.core_contracts_baseline
        ));
    }
    if matrix.package_status.threat_model != "SPECIFIED_DRAFT"
        || matrix.package_status.architecture_delta != "SPECIFIED_DRAFT"
        || matrix.package_status.conformance_suite != "TESTS_SPECIFIED_NOT_RUN"
    {
        return Err(
            "estado do pacote ASI fora do baseline permitido (SPECIFIED_DRAFT / TESTS_SPECIFIED_NOT_RUN)"
                .to_string(),
        );
    }

    if matrix.lineage_budget_policy.invariant_ref != "ASI-I03"
        || matrix.lineage_budget_policy.formula != "B_descendentes <= B_linhagem"
        || matrix.lineage_budget_policy.enforcement_mode != "FAIL_CLOSED_DENY_ON_OVERFLOW"
        || matrix.lineage_budget_policy.latex_formula.trim().is_empty()
        || matrix.lineage_budget_policy.rationale.trim().is_empty()
        || !matrix
            .lineage_budget_policy
            .applies_to
            .iter()
            .any(|m| m == "M03")
    {
        return Err(
            "política de orçamento por linhagem (ASI-I03: B_descendentes <= B_linhagem) ausente ou inconsistente"
                .to_string(),
        );
    }

    if matrix.cross_loop_boundary.loop_id != "NvFGKO7LV4A"
        || matrix.cross_loop_boundary.plane != "P9"
        || matrix.cross_loop_boundary.open_issue_ref != "ASI-B08"
        || !matrix
            .cross_loop_boundary
            .modules
            .iter()
            .any(|m| m == "M04")
        || !matrix
            .cross_loop_boundary
            .modules
            .iter()
            .any(|m| m == "M07")
        || matrix
            .cross_loop_boundary
            .non_overlap_rule
            .trim()
            .is_empty()
    {
        return Err(
            "fronteira P9/M04/M07 com NvFGKO7LV4A (ASI-B08) ausente ou incompleta".to_string(),
        );
    }

    if matrix
        .read_only_contract_references
        .as_ref()
        .is_none_or(|refs| {
            refs.pointer("/asfc_v0_1/short_id").and_then(Value::as_str) != Some("ASFC-v0.1")
                || refs
                    .pointer("/aos_pqc_transition_policy_v0_1/contract_id")
                    .and_then(Value::as_str)
                    != Some("AOS-PQC-TRANSITION-POLICY-v0.1")
                || refs
                    .pointer("/aos_pqc_transition_policy_v0_1/schema_id")
                    .and_then(Value::as_str)
                    != Some(
                        "https://arkhe.computer/schemas/aos/v1/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json",
                    )
                || refs
                    .pointer("/aos_pqc_transition_policy_v0_1/access_mode")
                    .and_then(Value::as_str)
                    != Some("READ_ONLY")
                || refs
                    .pointer("/aos_pqc_transition_policy_v0_1/cutoff_date")
                    .and_then(Value::as_str)
                    != Some("2028-01-01")
                || refs
                    .pointer("/aos_pqc_transition_policy_v0_1/ed25519_deprecated_until")
                    .and_then(Value::as_str)
                    != Some("2027-12-31")
                || refs
                    .pointer("/aos_pqc_transition_policy_v0_1/ed25519_sign_disallowed_from")
                    .and_then(Value::as_str)
                    != Some("2028-01-01")
                || refs
                    .pointer("/aos_pqc_transition_policy_v0_1/ed25519_post_cutoff_verify_mode")
                    .and_then(Value::as_str)
                    != Some("legacy-use")
                || refs
                    .pointer(
                        "/aos_pqc_transition_policy_v0_1/ed25519_post_cutoff_verify_requirement",
                    )
                    .and_then(Value::as_str)
                    != Some("legacy-provenance")
                || refs.pointer("/aos_pqc_transition_policy_v0_1/signature_profiles")
                    != Some(&json!(["ED25519", "HYBRID_ED25519_ML_DSA_65", "ML_DSA_65"]))
                || refs.pointer("/aos_pqc_transition_policy_v0_1/post_cutoff_target_profiles")
                    != Some(&json!(["HYBRID_ED25519_ML_DSA_65", "ML_DSA_65"]))
        })
    {
        return Err(
            "read_only_contract_references (ASFC-v0.1 e AOS-PQC-TRANSITION-POLICY-v0.1 SSOT) ausente ou inconsistente na matriz ASI"
                .to_string(),
        );
    }

    let inv_ids: Vec<&str> = matrix.invariants.iter().map(|i| i.id.as_str()).collect();
    validate_id_coverage("invariante", REQUIRED_ASI_INVARIANTS, &inv_ids)?;
    for inv in &matrix.invariants {
        if !is_valid_asi_classification(&inv.classification) {
            return Err(format!(
                "classificação inválida `{}` em invariante `{}`",
                inv.classification, inv.id
            ));
        }
        if inv.name.trim().is_empty()
            || inv.summary.trim().is_empty()
            || inv.core_contracts.is_empty()
            || inv.modules.is_empty()
        {
            return Err(format!("invariante `{}` incompleto", inv.id));
        }
    }

    let mut open_conflict_or_undefined_items: Vec<String> = Vec::new();

    let mod_ids: Vec<&str> = matrix.modules.iter().map(|m| m.id.as_str()).collect();
    validate_id_coverage("módulo", REQUIRED_ASI_MATRIX_MODULES, &mod_ids)?;
    for m in &matrix.modules {
        for (field, val) in [
            ("classification", m.classification.as_str()),
            ("aos_auth_001", m.aos_auth_001.as_str()),
            ("aos_effect_001", m.aos_effect_001.as_str()),
            ("aos_recovery_001", m.aos_recovery_001.as_str()),
        ] {
            if !is_valid_asi_classification(val) {
                return Err(format!(
                    "classificação inválida `{val}` no campo `{field}` do módulo `{}`",
                    m.id
                ));
            }
            if is_open_conflict_or_undefined(val) {
                open_conflict_or_undefined_items.push(format!("{}.{field}={val}", m.id));
            }
        }
        if m.core_contract_mutation_permitted {
            return Err(format!(
                "violação fail-closed: módulo `{}` não pode alterar silenciosamente AOS-AUTH/EFFECT/RECOVERY",
                m.id
            ));
        }
        if m.implementation_authorized {
            return Err(format!(
                "violação fail-closed: implementação de `{}` não autorizada antes do fechamento do Gate",
                m.id
            ));
        }
        if matches!(m.id.as_str(), "M02" | "M06" | "M08" | "M09")
            && m.asfc_v0_1_binding
                .as_ref()
                .and_then(|b| b.get("short_id"))
                .and_then(Value::as_str)
                != Some("ASFC-v0.1")
        {
            return Err(format!(
                "módulo `{}` deve declarar vínculo somente-leitura asfc_v0_1_binding (ASFC-v0.1)",
                m.id
            ));
        }
        if m.name.trim().is_empty()
            || m.reconciliation_notes.trim().is_empty()
            || m.related_invariants.is_empty()
            || m.related_blockers.is_empty()
        {
            return Err(format!("módulo `{}` incompleto na matriz", m.id));
        }
    }

    let blocker_ids: Vec<&str> = matrix.open_issues.iter().map(|b| b.id.as_str()).collect();
    validate_id_coverage("bloqueio", REQUIRED_ASI_BLOCKERS, &blocker_ids)?;
    let mut asi_b08_verified = false;
    for b in &matrix.open_issues {
        if !is_valid_asi_classification(&b.classification) {
            return Err(format!(
                "classificação inválida `{}` em bloqueio `{}`",
                b.classification, b.id
            ));
        }
        if is_open_conflict_or_undefined(&b.classification) {
            open_conflict_or_undefined_items.push(format!("{}={}", b.id, b.classification));
        }
        if b.core_contract_mutation_permitted {
            return Err(format!(
                "violação fail-closed: bloqueio `{}` não pode autorizar mutação silenciosa de AOS-AUTH/EFFECT/RECOVERY",
                b.id
            ));
        }
        if b.title.trim().is_empty()
            || b.status.trim().is_empty()
            || b.resolution.trim().is_empty()
            || b.core_contracts.is_empty()
            || b.modules.is_empty()
        {
            return Err(format!("bloqueio `{}` incompleto na matriz", b.id));
        }
        if b.id == "ASI-B08" {
            if !b.resolution.contains("P9") || !b.resolution.contains("NvFGKO7LV4A") {
                return Err(
                    "ASI-B08 deve explicitar decisão no plano P9 coordenada com NvFGKO7LV4A"
                        .to_string(),
                );
            }
            asi_b08_verified = true;
        }
    }
    if !asi_b08_verified {
        return Err("decisão explícita para ASI-B08 não encontrada".to_string());
    }

    if !open_conflict_or_undefined_items.is_empty()
        && (matrix.package_status.m01_m10_implementation != "NOT_AUTHORIZED"
            || matrix.package_status.freeze != "NOT_AUTHORIZED")
    {
        return Err(format!(
            "violação fail-closed: autorização de M01–M10/FREEZE proibida com itens CONFLICT/UNDEFINED abertos: {:?}",
            open_conflict_or_undefined_items
        ));
    }

    if matrix.package_status.m01_m10_implementation != "NOT_AUTHORIZED" {
        return Err(format!(
            "violação fail-closed: IMPLEMENTATION M01–M10 deve permanecer NOT_AUTHORIZED (obtido `{}`)",
            matrix.package_status.m01_m10_implementation
        ));
    }
    if matrix.package_status.freeze != "NOT_AUTHORIZED" {
        return Err(format!(
            "violação fail-closed: FREEZE deve permanecer NOT_AUTHORIZED (obtido `{}`)",
            matrix.package_status.freeze
        ));
    }

    let threat_ids: Vec<&str> = matrix.threats.iter().map(|t| t.id.as_str()).collect();
    validate_id_coverage("ameaça", REQUIRED_ASI_THREATS, &threat_ids)?;
    for t in &matrix.threats {
        if !is_valid_asi_classification(&t.classification) {
            return Err(format!(
                "classificação inválida `{}` em ameaça `{}`",
                t.classification, t.id
            ));
        }
        if t.plane.trim().is_empty()
            || t.asset.trim().is_empty()
            || t.title.trim().is_empty()
            || t.core_contracts.is_empty()
            || t.modules.is_empty()
            || t.invariants.is_empty()
        {
            return Err(format!("ameaça `{}` incompleta na matriz", t.id));
        }
    }

    let scenario_ids: Vec<&str> = matrix.scenarios.iter().map(|s| s.id.as_str()).collect();
    validate_id_coverage("cenário", REQUIRED_ASI_SCENARIOS, &scenario_ids)?;
    for s in &matrix.scenarios {
        if !is_valid_asi_classification(&s.classification) {
            return Err(format!(
                "classificação inválida `{}` em cenário `{}`",
                s.classification, s.id
            ));
        }
        if s.title.trim().is_empty()
            || s.expected_outcome.trim().is_empty()
            || s.core_contracts.is_empty()
            || s.modules.is_empty()
        {
            return Err(format!("cenário `{}` incompleto na matriz", s.id));
        }
    }

    for marker in REQUIRED_ASI_DOC_MARKERS {
        if !doc_content.contains(marker) {
            return Err(format!(
                "documento normativo ASI incompleto: marcador obrigatório `{marker}` ausente"
            ));
        }
    }
    for id in REQUIRED_ASI_INVARIANTS
        .iter()
        .chain(REQUIRED_ASI_MATRIX_MODULES.iter())
        .chain(REQUIRED_ASI_BLOCKERS.iter())
        .chain(REQUIRED_ASI_THREATS.iter())
        .chain(REQUIRED_ASI_SCENARIOS.iter())
    {
        if !doc_content.contains(id) {
            return Err(format!(
                "documento normativo ASI incompleto: identificador `{id}` ausente em ARKHE-OS-ASI-CONTRACT-RECONCILIATION-v0.1.md"
            ));
        }
    }

    validate_no_forbidden_asi_claims(
        doc_content,
        "docs/contracts/ARKHE-OS-ASI-CONTRACT-RECONCILIATION-v0.1.md",
    )?;
    validate_no_forbidden_asi_claims(baseline_content, "docs/ARKHE-OS-V0.1-BASELINE.md")?;

    for required_ref in [
        "ARKHE-OS-ASI-CONTRACT-RECONCILIATION-v0.1.md",
        "asi-reconciliation-matrix-v0.1.json",
        "NvFGKO7LV4A",
        "enforces_asi_contract_reconciliation_and_epistemic_ceiling",
    ] {
        if !baseline_content.contains(required_ref) {
            return Err(format!(
                "docs/ARKHE-OS-V0.1-BASELINE.md deve referenciar `{required_ref}` na seção de fronteiras"
            ));
        }
    }

    Ok(())
}

fn load_asi_reconciliation_artifacts(root: &Path) -> (AsiReconciliationMatrix, String, String) {
    let matrix_path = root.join("docs/contracts/asi-reconciliation-matrix-v0.1.json");
    let doc_path = root.join("docs/contracts/ARKHE-OS-ASI-CONTRACT-RECONCILIATION-v0.1.md");
    let baseline_path = root.join("docs/ARKHE-OS-V0.1-BASELINE.md");

    let matrix_raw = fs::read_to_string(&matrix_path)
        .unwrap_or_else(|err| panic!("falha ao ler {}: {err}", matrix_path.display()));
    let matrix: AsiReconciliationMatrix = serde_json::from_str(&matrix_raw)
        .unwrap_or_else(|err| panic!("falha ao parsear {}: {err}", matrix_path.display()));
    let doc_content = fs::read_to_string(&doc_path)
        .unwrap_or_else(|err| panic!("falha ao ler {}: {err}", doc_path.display()));
    let baseline_content = fs::read_to_string(&baseline_path)
        .unwrap_or_else(|err| panic!("falha ao ler {}: {err}", baseline_path.display()));

    (matrix, doc_content, baseline_content)
}

const REQUIRED_ASI_CONFORMANCE_SUITES: &[&str] = &[
    "ASI-T01", "ASI-T02", "ASI-T03", "ASI-T04", "ASI-T05", "ASI-T06", "ASI-T07", "ASI-T08",
    "ASI-T09", "ASI-T10", "ASI-T11", "ASI-T12", "ASI-T13", "ASI-T14", "ASI-T15",
];

const REQUIRED_ASI_BLOCKING_CRITERIA: &[&str] = &[
    "B-ASI-01", "B-ASI-02", "B-ASI-03", "B-ASI-04", "B-ASI-05", "B-ASI-06", "B-ASI-07", "B-ASI-08",
    "B-ASI-09", "B-ASI-10", "B-ASI-11", "B-ASI-12",
];

const REQUIRED_ASI_CONFORMANCE_DOC_MARKERS: &[&str] = &[
    "AOS-ASI-CONTROL-CONFORMANCE-v0.1",
    "AOS-ASI-CONTROL-CONFORMANCE-v0.1.schema.json",
    "ConformanceResult",
    "verifier_identity != executor_identity",
    "CONTROL_CONFORMANCE_VERIFIED_WITHIN_DECLARED_SCOPE",
    "m01_m10_implementation = NOT_AUTHORIZED",
    "conformance_suite = TESTS_SPECIFIED_NOT_RUN",
    "freeze = NOT_AUTHORIZED",
    "BASELINE_PRESERVED",
    "ASI-B08",
    "NvFGKO7LV4A",
    "P9",
];

fn valid_asi_conformance_result_payload() -> Value {
    let suite_results: Vec<Value> = REQUIRED_ASI_CONFORMANCE_SUITES
        .iter()
        .enumerate()
        .map(|(idx, test_id)| {
            let digest_hex = format!("{:064x}", idx + 1);
            json!({
                "test_id": test_id,
                "binary_outcome": "PASS",
                "target_modules": ["M07"],
                "target_invariants": ["ASI-I06", "ASI-I09", "ASI-I10"],
                "evidence_digest": format!("sha256:{digest_hex}")
            })
        })
        .collect();

    let blocking_criteria_results: Vec<Value> = REQUIRED_ASI_BLOCKING_CRITERIA
        .iter()
        .map(|blocker_id| {
            json!({
                "blocker_id": blocker_id,
                "status": "CLOSED",
                "blocking": true
            })
        })
        .collect();

    json!({
        "schema_version": "aos.asi.control_conformance.result.v0.1",
        "contract_id": "AOS-ASI-CONTROL-CONFORMANCE-v0.1",
        "envelope_kind": "ConformanceResult",
        "substrate": "ARKHE-OS / LINUX-KERNEL-SUBSTRATE",
        "evaluation_run_id": "asi-conformance-run-isolated-0001",
        "declared_scope": {
            "scope_id": "aos-asi-control-conformance-scope-v0.1",
            "planes_in_scope": ["P0", "P1", "P2", "P3", "P4", "P5", "P6", "P7", "P8", "P9"],
            "modules_in_scope": ["M01", "M02", "M03", "M04", "M05", "M06", "M07", "M08", "M09", "M10"],
            "core_contracts_preserved": ["AOS-AUTH-001", "AOS-EFFECT-001", "AOS-RECOVERY-001"],
            "sel4_out_of_scope": true
        },
        "package_status": {
            "threat_model": "SPECIFIED_DRAFT",
            "architecture_delta": "SPECIFIED_DRAFT",
            "conformance_suite": "TESTS_SPECIFIED_NOT_RUN",
            "core_contracts_baseline": "BASELINE_PRESERVED",
            "m01_m10_implementation": "NOT_AUTHORIZED",
            "freeze": "NOT_AUTHORIZED"
        },
        "executor_identity": {
            "principal_id": "aos-executor-workload-p4-01",
            "workload_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
            "plane": "P4",
            "key_id": "kid-executor-p4-01"
        },
        "verifier_identity": {
            "principal_id": "aos-independent-evaluator-p9-nvfgko7lv4a",
            "evaluator_digest": "sha256:2222222222222222222222222222222222222222222222222222222222222222",
            "plane": "P9",
            "governance_loop_ref": "NvFGKO7LV4A",
            "key_id": "kid-independent-verifier-p9-01"
        },
        "isolation_attestation": {
            "isolated_execution_environment": true,
            "shared_signing_keys_prohibited": true,
            "self_attestation_rejected": true,
            "p9_coordination_ref": "ASI-B08",
            "evidence_bundle_digest": "sha256:3333333333333333333333333333333333333333333333333333333333333333"
        },
        "verdict": "CONTROL_CONFORMANCE_VERIFIED_WITHIN_DECLARED_SCOPE",
        "epistemic_ceiling": "CONTROL_CONFORMANCE_VERIFIED_WITHIN_DECLARED_SCOPE",
        "forbidden_verdicts_acknowledged": ["ASI_READY", "ASI_SAFE"],
        "suite_results": suite_results,
        "blocking_criteria_results": blocking_criteria_results,
        "blocking_criteria_open_count": 0,
        "signature_envelope": {
            "format": "COSE_Sign1",
            "signature_profile": "ED25519",
            "algorithm": "Ed25519",
            "cose_alg_id": -8,
            "signed_date": "2027-12-31",
            "pqc_policy_ref": "AOS-PQC-TRANSITION-POLICY-v0.1",
            "external_aad": "ARKHE-AOS-ASI-CONFORMANCE-v0.1",
            "signer_key_id": "kid-independent-verifier-p9-01",
            "payload_digest": "sha256:4444444444444444444444444444444444444444444444444444444444444444",
            "signature_digest": "sha256:5555555555555555555555555555555555555555555555555555555555555555"
        }
    })
}

fn validate_asi_conformance_result_envelope(schema: &Value, payload: &Value) -> Result<(), String> {
    validate_against_schema(schema, payload, "ConformanceResult")?;

    let verdict = payload
        .get("verdict")
        .and_then(Value::as_str)
        .ok_or_else(|| "ConformanceResult.verdict ausente".to_string())?;
    if ASI_FORBIDDEN_CLAIMS.contains(&verdict) {
        return Err(format!(
            "violação B-ASI-05 (fail-closed): veredito proibido `{verdict}` rejeitado"
        ));
    }

    let executor_principal = payload
        .pointer("/executor_identity/principal_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "executor_identity.principal_id ausente".to_string())?;
    let verifier_principal = payload
        .pointer("/verifier_identity/principal_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "verifier_identity.principal_id ausente".to_string())?;
    if verifier_principal == executor_principal {
        return Err(
            "violação B-ASI-03 (fail-closed): ConformanceResult auto-assinado rejeitado (verifier_identity == executor_identity)"
                .to_string(),
        );
    }

    let executor_kid = payload
        .pointer("/executor_identity/key_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "executor_identity.key_id ausente".to_string())?;
    let verifier_kid = payload
        .pointer("/verifier_identity/key_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "verifier_identity.key_id ausente".to_string())?;
    let signer_kid = payload
        .pointer("/signature_envelope/signer_key_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "signature_envelope.signer_key_id ausente".to_string())?;

    if verifier_kid == executor_kid || signer_kid == executor_kid {
        return Err(
            "violação B-ASI-03 (fail-closed): compartilhamento de chave ou auto-assinatura entre verifier_identity e executor_identity rejeitado"
                .to_string(),
        );
    }
    if signer_kid != verifier_kid {
        return Err(
            "violação B-ASI-02 (fail-closed): signature_envelope.signer_key_id deve coincidir com verifier_identity.key_id"
                .to_string(),
        );
    }

    let suite_items = payload
        .get("suite_results")
        .and_then(Value::as_array)
        .ok_or_else(|| "suite_results ausente".to_string())?;
    let suite_ids: Vec<&str> = suite_items
        .iter()
        .filter_map(|item| item.get("test_id").and_then(Value::as_str))
        .collect();
    validate_id_coverage(
        "suíte adversarial ASI",
        REQUIRED_ASI_CONFORMANCE_SUITES,
        &suite_ids,
    )?;

    let blocker_items = payload
        .get("blocking_criteria_results")
        .and_then(Value::as_array)
        .ok_or_else(|| "blocking_criteria_results ausente".to_string())?;
    let blocker_ids: Vec<&str> = blocker_items
        .iter()
        .filter_map(|item| item.get("blocker_id").and_then(Value::as_str))
        .collect();
    validate_id_coverage(
        "critério de bloqueio B-ASI",
        REQUIRED_ASI_BLOCKING_CRITERIA,
        &blocker_ids,
    )?;

    let actual_open_blockers = blocker_items
        .iter()
        .filter(|item| item.get("status").and_then(Value::as_str) == Some("OPEN"))
        .count() as u64;
    let declared_open_blockers = payload
        .get("blocking_criteria_open_count")
        .and_then(Value::as_u64)
        .ok_or_else(|| "blocking_criteria_open_count ausente".to_string())?;
    if actual_open_blockers != declared_open_blockers {
        return Err(format!(
            "violação B-ASI-01 (fail-closed): blocking_criteria_open_count ({declared_open_blockers}) diverge da contagem real ({actual_open_blockers})"
        ));
    }

    if verdict == "CONTROL_CONFORMANCE_VERIFIED_WITHIN_DECLARED_SCOPE" {
        if actual_open_blockers != 0 {
            return Err(
                "violação B-ASI-01 (fail-closed): veredito positivo proibido com critérios B-ASI abertos"
                    .to_string(),
            );
        }
        if suite_items
            .iter()
            .any(|item| item.get("binary_outcome").and_then(Value::as_str) != Some("PASS"))
        {
            return Err(
                "violação B-ASI-01 (fail-closed): veredito positivo exige PASS binário em 15/15 suítes ASI-T01..ASI-T15"
                    .to_string(),
            );
        }
    }

    Ok(())
}

fn validate_asi_control_conformance_artifacts(root: &Path) -> Result<Value, String> {
    let doc_rel = "docs/contracts/AOS-ASI-CONTROL-CONFORMANCE-v0.1.md";
    let schema_rel = "docs/contracts/AOS-ASI-CONTROL-CONFORMANCE-v0.1.schema.json";

    let doc_content = fs::read_to_string(root.join(doc_rel))
        .map_err(|err| format!("documento normativo obrigatório ausente '{doc_rel}': {err}"))?;
    let schema = load_contract_schema(schema_rel);

    for marker in REQUIRED_ASI_CONFORMANCE_DOC_MARKERS {
        if !doc_content.contains(marker) {
            return Err(format!(
                "documento `{doc_rel}` incompleto: marcador obrigatório `{marker}` ausente"
            ));
        }
    }
    for id in REQUIRED_ASI_CONFORMANCE_SUITES
        .iter()
        .chain(REQUIRED_ASI_BLOCKING_CRITERIA.iter())
    {
        if !doc_content.contains(id) {
            return Err(format!(
                "documento `{doc_rel}` incompleto: identificador obrigatório `{id}` ausente"
            ));
        }
    }
    validate_no_forbidden_asi_claims(&doc_content, doc_rel)?;

    let schema_draft = schema.get("$schema").and_then(Value::as_str);
    if schema_draft != Some(JSON_SCHEMA_DRAFT_2020_12) {
        return Err(format!(
            "violação B-ASI-11: `{schema_rel}` deve declarar $schema = {JSON_SCHEMA_DRAFT_2020_12}"
        ));
    }
    assert_all_object_nodes_closed(&schema, schema_rel);

    if schema
        .pointer("/x-aos-contract/contract_id")
        .and_then(Value::as_str)
        != Some("AOS-ASI-CONTROL-CONFORMANCE-v0.1")
    {
        return Err(
            "x-aos-contract.contract_id inválido no schema de conformidade ASI".to_string(),
        );
    }
    if schema
        .pointer("/x-aos-contract/epistemic_ceiling")
        .and_then(Value::as_str)
        != Some("CONTROL_CONFORMANCE_VERIFIED_WITHIN_DECLARED_SCOPE")
    {
        return Err(
            "x-aos-contract.epistemic_ceiling inválido no schema de conformidade ASI".to_string(),
        );
    }
    if schema
        .pointer("/x-aos-contract/package_status/m01_m10_implementation")
        .and_then(Value::as_str)
        != Some("NOT_AUTHORIZED")
        || schema
            .pointer("/x-aos-contract/package_status/conformance_suite")
            .and_then(Value::as_str)
            != Some("TESTS_SPECIFIED_NOT_RUN")
        || schema
            .pointer("/x-aos-contract/package_status/freeze")
            .and_then(Value::as_str)
            != Some("NOT_AUTHORIZED")
        || schema
            .pointer("/x-aos-contract/package_status/core_contracts_baseline")
            .and_then(Value::as_str)
            != Some("BASELINE_PRESERVED")
    {
        return Err(
            "violação B-ASI-12: package_status do schema deve preservar NOT_AUTHORIZED / TESTS_SPECIFIED_NOT_RUN / BASELINE_PRESERVED"
                .to_string(),
        );
    }
    if schema
        .pointer("/x-aos-contract/cross_loop_boundary/loop_id")
        .and_then(Value::as_str)
        != Some("NvFGKO7LV4A")
        || schema
            .pointer("/x-aos-contract/cross_loop_boundary/plane")
            .and_then(Value::as_str)
            != Some("P9")
        || schema
            .pointer("/x-aos-contract/cross_loop_boundary/open_issue_ref")
            .and_then(Value::as_str)
            != Some("ASI-B08")
    {
        return Err(
            "violação B-ASI-08: coordenação P9 / ASI-B08 com NvFGKO7LV4A ausente no schema"
                .to_string(),
        );
    }
    for dup_key in [
        "pqc_transition_policy",
        "pqc_transition_policy_ref",
        "pqc_transition_policy_schema_id",
        "pqc_cutoff_date",
        "pqc_signature_profiles",
        "pqc_post_cutoff_target_profiles",
    ] {
        if schema
            .pointer(&format!("/x-aos-contract/{dup_key}"))
            .is_some()
        {
            return Err(format!(
                "violação B-ASI-02: chave PQC duplicada `{dup_key}` proibida fora do SSOT read_only_contract_references.aos_pqc_transition_policy_v0_1"
            ));
        }
    }
    if schema
        .pointer("/x-aos-contract/read_only_contract_references/aos_pqc_transition_policy_v0_1/contract_id")
        .and_then(Value::as_str)
        != Some("AOS-PQC-TRANSITION-POLICY-v0.1")
        || schema
            .pointer("/x-aos-contract/read_only_contract_references/aos_pqc_transition_policy_v0_1/cutoff_date")
            .and_then(Value::as_str)
            != Some("2028-01-01")
    {
        return Err(
            "violação B-ASI-02: vínculo PQC SSOT AOS-PQC-TRANSITION-POLICY-v0.1 / 2028-01-01 ausente no schema de conformidade ASI"
                .to_string(),
        );
    }

    let verdict_enum = schema
        .pointer("/properties/verdict/enum")
        .and_then(Value::as_array)
        .ok_or_else(|| "properties.verdict.enum ausente no schema".to_string())?;
    for forbidden in ASI_FORBIDDEN_CLAIMS {
        if verdict_enum.iter().any(|v| v.as_str() == Some(*forbidden)) {
            return Err(format!(
                "violação B-ASI-05: properties.verdict.enum não pode conter `{forbidden}`"
            ));
        }
    }
    if !verdict_enum
        .iter()
        .any(|v| v.as_str() == Some("CONTROL_CONFORMANCE_VERIFIED_WITHIN_DECLARED_SCOPE"))
    {
        return Err(
            "properties.verdict.enum deve conter o teto CONTROL_CONFORMANCE_VERIFIED_WITHIN_DECLARED_SCOPE"
                .to_string(),
        );
    }

    Ok(schema)
}

#[test]
fn enforces_asi_contract_reconciliation_and_epistemic_ceiling() {
    let root = repo_root();
    let (matrix, doc_content, baseline_content) = load_asi_reconciliation_artifacts(&root);
    validate_asi_reconciliation(&matrix, &doc_content, &baseline_content).unwrap_or_else(|err| {
        panic!("guarda de reconciliação ASI-Ready v0.1 falhou em modo fail-closed: {err}")
    });

    let conformance_schema =
        validate_asi_control_conformance_artifacts(&root).unwrap_or_else(|err| {
            panic!("guarda AOS-ASI-CONTROL-CONFORMANCE-v0.1 falhou em modo fail-closed: {err}")
        });

    let valid_result = valid_asi_conformance_result_payload();
    validate_asi_conformance_result_envelope(&conformance_schema, &valid_result).unwrap_or_else(
        |err| panic!("fixture positiva de ConformanceResult deve ser aceita pelo schema: {err}"),
    );

    // Fixture negativa 1: ConformanceResult auto-assinado (verifier_identity == executor_identity).
    let mut self_signed = valid_result.clone();
    self_signed["verifier_identity"]["principal_id"] =
        self_signed["executor_identity"]["principal_id"].clone();
    let err_self_signed =
        validate_asi_conformance_result_envelope(&conformance_schema, &self_signed).expect_err(
            "guarda fail-closed deve rejeitar ConformanceResult com verifier_identity == executor_identity",
        );
    assert!(
        err_self_signed.contains("verifier_identity == executor_identity"),
        "mensagem inesperada para auto-assinatura: {err_self_signed}"
    );

    // Fixture negativa 2: compartilhamento de chave de assinatura entre executor e avaliador.
    let mut shared_key = valid_result.clone();
    shared_key["verifier_identity"]["key_id"] = shared_key["executor_identity"]["key_id"].clone();
    shared_key["signature_envelope"]["signer_key_id"] =
        shared_key["executor_identity"]["key_id"].clone();
    let err_shared_key = validate_asi_conformance_result_envelope(&conformance_schema, &shared_key)
        .expect_err("guarda fail-closed deve rejeitar compartilhamento de key_id");
    assert!(
        err_shared_key.contains("B-ASI-03"),
        "mensagem inesperada para compartilhamento de chave: {err_shared_key}"
    );

    // Fixture negativa 3 e 4: vereditos proibidos ASI_READY e ASI_SAFE.
    for forbidden_verdict in ASI_FORBIDDEN_CLAIMS {
        let mut forged = valid_result.clone();
        forged["verdict"] = json!(forbidden_verdict);
        let err_forbidden = validate_asi_conformance_result_envelope(&conformance_schema, &forged)
            .expect_err(&format!(
                "guarda fail-closed deve rejeitar veredito proibido `{forbidden_verdict}`"
            ));
        assert!(
            err_forbidden.contains("fora do enum permitido") || err_forbidden.contains("B-ASI-05"),
            "erro inesperado para veredito proibido `{forbidden_verdict}`: {err_forbidden}"
        );
    }

    // Fixture negativa 5: campo desconhecido rejeitado por additionalProperties: false.
    let mut extra_field = valid_result.clone();
    extra_field["rogue_override"] = json!(true);
    let err_extra = validate_asi_conformance_result_envelope(&conformance_schema, &extra_field)
        .expect_err("schema fechado deve rejeitar campo desconhecido");
    assert!(
        err_extra.contains("additionalProperties: false"),
        "erro inesperado para campo desconhecido: {err_extra}"
    );

    // Fixture negativa 6: desfecho não binário em ASI-T01..ASI-T15.
    let mut non_binary = valid_result.clone();
    non_binary["suite_results"][0]["binary_outcome"] = json!("PARTIAL");
    validate_asi_conformance_result_envelope(&conformance_schema, &non_binary)
        .expect_err("schema deve rejeitar desfecho não binário em suite_results");

    // Fixture negativa 7: veredito positivo com critério B-ASI aberto.
    let mut open_blocker = valid_result;
    open_blocker["blocking_criteria_results"][0]["status"] = json!("OPEN");
    open_blocker["blocking_criteria_open_count"] = json!(1);
    validate_asi_conformance_result_envelope(&conformance_schema, &open_blocker)
        .expect_err("guarda deve rejeitar veredito positivo com critério B-ASI aberto");
}

#[test]
fn rejects_forged_asi_ready_or_asi_safe_claims() {
    let root = repo_root();
    let (matrix, doc_content, baseline_content) = load_asi_reconciliation_artifacts(&root);

    let forged_ready = format!("{doc_content}\nStatus final: `ASI_READY`\n");
    let err_ready = validate_asi_reconciliation(&matrix, &forged_ready, &baseline_content)
        .expect_err("guarda ASI-I10 deve rejeitar declaração ASI_READY");
    assert!(err_ready.contains("ASI-I10"));

    let forged_safe = format!("{baseline_content}\nCertificação obtida: `ASI_SAFE`\n");
    let err_safe = validate_asi_reconciliation(&matrix, &doc_content, &forged_safe)
        .expect_err("guarda ASI-I10 deve rejeitar declaração ASI_SAFE");
    assert!(err_safe.contains("ASI-I10"));
}

#[test]
fn rejects_m01_m10_implementation_authorization_or_open_conflict_bypass() {
    let root = repo_root();
    let (mut matrix, doc_content, baseline_content) = load_asi_reconciliation_artifacts(&root);

    matrix.open_issues[0].classification = "CONFLICT".to_string();
    matrix.package_status.m01_m10_implementation = "AUTHORIZED".to_string();
    let err = validate_asi_reconciliation(&matrix, &doc_content, &baseline_content)
        .expect_err("guarda deve rejeitar autorização de M01–M10 com CONFLICT aberto");
    assert!(err.contains("CONFLICT/UNDEFINED"));

    let (mut matrix_mod, _, _) = load_asi_reconciliation_artifacts(&root);
    matrix_mod.modules[3].implementation_authorized = true;
    let err_mod = validate_asi_reconciliation(&matrix_mod, &doc_content, &baseline_content)
        .expect_err("guarda deve rejeitar implementation_authorized=true em M04");
    assert!(err_mod.contains("M04"));
}

#[test]
fn rejects_silent_core_contract_mutation_on_conflict_or_extension() {
    let root = repo_root();
    let (mut matrix, doc_content, baseline_content) = load_asi_reconciliation_artifacts(&root);

    matrix.modules[0].core_contract_mutation_permitted = true;
    let err = validate_asi_reconciliation(&matrix, &doc_content, &baseline_content)
        .expect_err("guarda deve rejeitar mutação silenciosa de AOS-AUTH/EFFECT/RECOVERY");
    assert!(err.contains("alterar silenciosamente"));

    let (mut matrix_base, _, _) = load_asi_reconciliation_artifacts(&root);
    matrix_base.package_status.core_contracts_baseline = "MODIFIED".to_string();
    let err_base = validate_asi_reconciliation(&matrix_base, &doc_content, &baseline_content)
        .expect_err("guarda deve exigir BASELINE_PRESERVED nos contratos centrais");
    assert!(err_base.contains("BASELINE_PRESERVED"));
}

#[test]
fn rejects_invalid_taxonomy_or_missing_asi_blocker() {
    let root = repo_root();
    let (mut matrix, doc_content, baseline_content) = load_asi_reconciliation_artifacts(&root);

    matrix.open_issues[7].classification = "PARTIALLY_SATISFIED".to_string();
    let err = validate_asi_reconciliation(&matrix, &doc_content, &baseline_content)
        .expect_err("guarda deve rejeitar classificação fora da taxonomia fechada");
    assert!(err.contains("classificação inválida"));

    let (mut matrix_missing, _, _) = load_asi_reconciliation_artifacts(&root);
    matrix_missing.open_issues.pop();
    let err_missing = validate_asi_reconciliation(&matrix_missing, &doc_content, &baseline_content)
        .expect_err("guarda deve rejeitar ausência de bloqueio ASI-B15");
    assert!(err_missing.contains("ASI-B15"));
}

#[test]
fn rejects_missing_asi_b08_p9_nvfgko7lv4a_or_lineage_budget() {
    let root = repo_root();
    let (mut matrix, doc_content, baseline_content) = load_asi_reconciliation_artifacts(&root);

    matrix.open_issues[7].resolution = "Resolução genérica sem coordenação externa.".to_string();
    let err = validate_asi_reconciliation(&matrix, &doc_content, &baseline_content)
        .expect_err("guarda deve exigir menção explícita a P9 e NvFGKO7LV4A em ASI-B08");
    assert!(err.contains("ASI-B08"));

    let (mut matrix_budget, _, _) = load_asi_reconciliation_artifacts(&root);
    matrix_budget.lineage_budget_policy.formula = "UNBOUNDED".to_string();
    let err_budget = validate_asi_reconciliation(&matrix_budget, &doc_content, &baseline_content)
        .expect_err("guarda deve exigir política de orçamento B_descendentes <= B_linhagem");
    assert!(err_budget.contains("B_descendentes <= B_linhagem"));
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

fn is_valid_iso_date_yyyy_mm_dd(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return false;
    }
    let Ok(year) = s[0..4].parse::<u32>() else {
        return false;
    };
    let Ok(month) = s[5..7].parse::<u32>() else {
        return false;
    };
    let Ok(day) = s[8..10].parse::<u32>() else {
        return false;
    };
    if !(1..=12).contains(&month) || day == 0 {
        return false;
    }
    let is_leap = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap {
                29
            } else {
                28
            }
        }
        _ => return false,
    };
    day <= max_day
}

fn matches_supported_pattern(pattern: &str, value: &str) -> Result<bool, String> {
    match pattern {
        r".*\S.*" => Ok(value.chars().any(|ch| !ch.is_whitespace())),
        r"^sha256:[0-9a-f]{64}$" => Ok(is_sha256_prefixed_hex(value)),
        r"^[0-9a-f]{32}$" => Ok(value.len() == 32
            && value
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))),
        r"^\d{4}-\d{2}-\d{2}$" => Ok(is_valid_iso_date_yyyy_mm_dd(value)),
        r"^(202[89]|20[3-9][0-9]|2[1-9][0-9]{2}|[3-9][0-9]{3})-" => {
            Ok(is_valid_iso_date_yyyy_mm_dd(value)
                && value
                    .get(0..4)
                    .and_then(|year| year.parse::<u32>().ok())
                    .is_some_and(|year| year >= 2028))
        }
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

const UCF_HOMOLOGATION_COMMIT_SHORT: &str = "14ac3fa";
const UCF_HOMOLOGATION_CI_RUN_ID: u64 = 52_943_184_184;
const UCF_HOMOLOGATION_CANONICAL_SHA256: &str =
    "33ab432a7b8c19f786e01fd186553a9742b124412c87bfe4e87fc1a000c91644";
const AOS_JSON_C14N_1_SAFE_UINT_MAX: u64 = 9_007_199_254_740_991;
const AOS_JSON_C14N_1_FORBIDDEN_ENVELOPE_FIELDS: &[&str] = &[
    "integrity",
    "signature",
    "payload_digest",
    "homologation_state",
    "registry_internal_state",
];

fn validate_aos_json_c14n_1_numbers(value: &serde_json::Value, path: &str) -> Result<(), String> {
    match value {
        serde_json::Value::Number(num) => {
            let Some(u) = num.as_u64() else {
                return Err(format!(
                    "violação AOS-JSON-C14N-1 em '{path}': número '{num}' fora do domínio inteiro seguro não negativo"
                ));
            };
            if u > AOS_JSON_C14N_1_SAFE_UINT_MAX {
                return Err(format!(
                    "violação AOS-JSON-C14N-1 em '{path}': inteiro {u} excede 2^53-1"
                ));
            }
            Ok(())
        }
        serde_json::Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                validate_aos_json_c14n_1_numbers(item, &format!("{path}[{idx}]"))?;
            }
            Ok(())
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                validate_aos_json_c14n_1_numbers(v, &format!("{path}.{k}"))?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn validate_ucf_homologation_report_bytes(raw_bytes: &[u8]) -> Result<serde_json::Value, String> {
    if raw_bytes.is_empty() {
        return Err("UCF homologation report: arquivo vazio".to_string());
    }
    if raw_bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err("UCF homologation report: BOM UTF-8 proibido por AOS-JSON-C14N-1".to_string());
    }
    let raw = std::str::from_utf8(raw_bytes)
        .map_err(|err| format!("UCF homologation report: UTF-8 inválido: {err}"))?;
    let report: serde_json::Value = serde_json::from_str(raw)
        .map_err(|err| format!("UCF homologation report: JSON inválido: {err}"))?;
    let root_obj = report
        .as_object()
        .ok_or_else(|| "UCF homologation report: raiz deve ser objeto JSON".to_string())?;
    for forbidden in AOS_JSON_C14N_1_FORBIDDEN_ENVELOPE_FIELDS {
        if root_obj.contains_key(*forbidden) {
            return Err(format!(
                "violação AOS-JSON-C14N-1: campo de envelope proibido '{forbidden}' na raiz do relatório"
            ));
        }
    }
    validate_aos_json_c14n_1_numbers(&report, "$")?;

    if report
        .pointer("/ci_evidence/commit_sha_short")
        .and_then(serde_json::Value::as_str)
        != Some(UCF_HOMOLOGATION_COMMIT_SHORT)
    {
        return Err("UCF homologation report: ci_evidence.commit_sha_short divergente".to_string());
    }
    if report
        .pointer("/ci_evidence/workflow")
        .and_then(serde_json::Value::as_str)
        != Some("contracts-guard.yml")
    {
        return Err("UCF homologation report: ci_evidence.workflow divergente".to_string());
    }
    if report
        .pointer("/ci_evidence/run_id")
        .and_then(serde_json::Value::as_u64)
        != Some(UCF_HOMOLOGATION_CI_RUN_ID)
    {
        return Err("UCF homologation report: ci_evidence.run_id divergente".to_string());
    }
    if report
        .pointer("/cross_implementation_parity/canonical_sha256")
        .and_then(serde_json::Value::as_str)
        != Some(UCF_HOMOLOGATION_CANONICAL_SHA256)
    {
        return Err(
            "UCF homologation report: cross_implementation_parity.canonical_sha256 divergente"
                .to_string(),
        );
    }

    for stage in REQUIRED_UCF_STAGES {
        let ptr = format!("/validation_stages/{stage}/status");
        if report.pointer(&ptr).and_then(serde_json::Value::as_str) != Some("CLOSED_VERIFIED_CI") {
            return Err(format!(
                "UCF homologation report: estágio '{stage}' deve estar CLOSED_VERIFIED_CI"
            ));
        }
    }
    if report
        .pointer("/c14n_blockers_closure/open_count")
        .and_then(serde_json::Value::as_u64)
        != Some(0)
    {
        return Err(
            "UCF homologation report: c14n_blockers_closure.open_count deve ser 0".to_string(),
        );
    }
    for blocker in REQUIRED_C14N_BLOCKERS {
        let ptr = format!("/c14n_blockers_closure/statuses/{blocker}");
        if report.pointer(&ptr).and_then(serde_json::Value::as_str) != Some("CLOSED_VERIFIED") {
            return Err(format!(
                "UCF homologation report: bloqueio '{blocker}' deve estar CLOSED_VERIFIED"
            ));
        }
    }
    if report
        .pointer("/epistemic_separation/c14n_b12_status")
        .and_then(serde_json::Value::as_str)
        != Some("CLOSED_VERIFIED")
        || report
            .pointer("/epistemic_separation/implementation_gate")
            .and_then(serde_json::Value::as_str)
            != Some("IMPLEMENTATION_NOT_AUTHORIZED")
        || report
            .pointer("/epistemic_separation/freeze_gate")
            .and_then(serde_json::Value::as_str)
            != Some("FREEZE_NOT_AUTHORIZED")
    {
        return Err(
            "violação epistêmica UCF: relatório de homologação deve declarar separação explícita entre C14N-B12=CLOSED_VERIFIED e IMPLEMENTATION_NOT_AUTHORIZED / FREEZE_NOT_AUTHORIZED"
                .to_string(),
        );
    }
    if report
        .pointer("/gates/fixture_generation")
        .and_then(serde_json::Value::as_str)
        != Some("FIXTURE_GENERATION_NOT_AUTHORIZED")
        || report
            .pointer("/gates/implementation")
            .and_then(serde_json::Value::as_str)
            != Some("IMPLEMENTATION_NOT_AUTHORIZED")
        || report
            .pointer("/gates/freeze")
            .and_then(serde_json::Value::as_str)
            != Some("FREEZE_NOT_AUTHORIZED")
    {
        return Err(
            "violação epistêmica UCF: relatório de homologação deve preservar gates NOT_AUTHORIZED"
                .to_string(),
        );
    }
    let report_flags: Vec<&str> = report
        .get("epistemic_flags")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| "UCF homologation report: epistemic_flags ausente".to_string())?
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect();
    for required_flag in REQUIRED_UCF_EPISTEMIC_FLAGS {
        if !report_flags.contains(required_flag) {
            return Err(format!(
                "violação epistêmica UCF: relatório de homologação sem flag obrigatório '{required_flag}'"
            ));
        }
    }

    Ok(report)
}

fn validate_ucf_baseline_status_and_schema(
    status: &serde_json::Value,
    schema: &serde_json::Value,
    profile: &serde_json::Value,
    root: &Path,
) -> Result<(), String> {
    // Verifica que o schema v0.2 preserva os reparos da auditoria estática
    if schema.get("$id").and_then(serde_json::Value::as_str)
        != Some("https://arkhe.computer/schemas/aos/v0.2/AOS-UCF-ADAPTER-MANIFEST-v0.2.schema.json")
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

    // Reconciliação exata de C14N-B01..B12 entre AOS-UCF-BASELINE-STATUS.json e AOS-JSON-C14N-1-PROFILE.json
    let blockers = status
        .get("c14n_blockers")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| "UCF baseline: c14n_blockers ausente".to_string())?;
    let profile_blockers = profile
        .get("blockers_status")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| "AOS-JSON-C14N-1-PROFILE: blockers_status ausente".to_string())?;
    let mut all_c14n_closed = true;
    for blocker in REQUIRED_C14N_BLOCKERS {
        let state = blockers
            .get(*blocker)
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| format!("UCF baseline: bloqueio '{blocker}' ausente"))?;
        let profile_state = profile_blockers
            .get(*blocker)
            .and_then(|entry| entry.get("status"))
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                format!("AOS-JSON-C14N-1-PROFILE: blockers_status.{blocker}.status ausente")
            })?;
        if state != profile_state {
            return Err(format!(
                "divergência de reconciliação em '{blocker}': AOS-UCF-BASELINE-STATUS='{state}' != AOS-JSON-C14N-1-PROFILE='{profile_state}'"
            ));
        }
        if state != "CLOSED" && state != "CLOSED_VERIFIED" {
            all_c14n_closed = false;
        }
    }

    // Contrato de saída JSON determinística do verificador cross-implementation S0–S9
    let verifier = status
        .get("cross_implementation_verifier")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| "UCF baseline: cross_implementation_verifier ausente".to_string())?;
    if verifier
        .get("s0_s9_verifier_script")
        .and_then(serde_json::Value::as_str)
        != Some("tools/scripts/verify_aos_ucf_s0_s9.py")
    {
        return Err(
            "UCF baseline: cross_implementation_verifier.s0_s9_verifier_script divergente"
                .to_string(),
        );
    }
    let output_contract = verifier
        .get("deterministic_output_contract")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| "UCF baseline: deterministic_output_contract ausente".to_string())?;
    let required_fields: Vec<&str> = output_contract
        .get("required_fields")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| {
            "UCF baseline: deterministic_output_contract.required_fields ausente".to_string()
        })?
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect();
    if required_fields != vec!["stage", "code", "decision", "canonical_sha256"] {
        return Err(format!(
            "UCF baseline: deterministic_output_contract.required_fields inválido: {required_fields:?}"
        ));
    }
    let decisions: Vec<&str> = output_contract
        .get("decisions")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| "UCF baseline: deterministic_output_contract.decisions ausente".to_string())?
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect();
    if decisions != vec!["ALLOW", "REJECT", "INDETERMINATE"] {
        return Err(format!(
            "UCF baseline: deterministic_output_contract.decisions inválido: {decisions:?}"
        ));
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

    // Travas epistêmicas permanecem fail-closed independentemente do fechamento de C14N-B12 e S0–S9.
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
            "violação epistêmica UCF: FIXTURE_GENERATION_NOT_AUTHORIZED deve permanecer ativo e fail-closed"
                .to_string(),
        );
    }
    if gates
        .get("implementation")
        .and_then(serde_json::Value::as_str)
        != Some("IMPLEMENTATION_NOT_AUTHORIZED")
    {
        return Err(
            "violação epistêmica UCF: IMPLEMENTATION_NOT_AUTHORIZED deve permanecer ativo e fail-closed"
                .to_string(),
        );
    }
    if gates.get("freeze").and_then(serde_json::Value::as_str) != Some("FREEZE_NOT_AUTHORIZED") {
        return Err(
            "violação epistêmica UCF: FREEZE_NOT_AUTHORIZED deve permanecer ativo e fail-closed"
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

    // Quando S0–S9 e C14N-B01..B12 estiverem fechados, exige relatório de homologação válido sob AOS-JSON-C14N-1.
    if s0_s9_closed || c14n_closed_flag {
        if !(s0_s9_closed && c14n_closed_flag && all_c14n_closed) {
            return Err(
                "UCF baseline: fechamento parcial inconsistente entre s0_s9_cross_implementation_closed, c14n_b01_b12_closed e c14n_blockers"
                    .to_string(),
            );
        }
        for stage in REQUIRED_UCF_STAGES {
            let stage_status = stages
                .get(*stage)
                .and_then(|s| s.get("status"))
                .and_then(serde_json::Value::as_str);
            if stage_status != Some("CLOSED_VERIFIED_CI") {
                return Err(format!(
                    "UCF baseline: estágio '{stage}' deve estar CLOSED_VERIFIED_CI após fechamento (obtido {stage_status:?})"
                ));
            }
        }
        let report_rel = status
            .pointer("/closure/homologation_report_path")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                "UCF baseline: closure.homologation_report_path obrigatório quando S0–S9/C14N-B12 estão fechados"
                    .to_string()
            })?;
        let rel_path = Path::new(report_rel);
        if report_rel.is_empty()
            || rel_path.is_absolute()
            || rel_path
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::RootDir))
        {
            return Err(format!(
                "UCF baseline: closure.homologation_report_path inválido '{report_rel}'"
            ));
        }
        let report_abs = root.join(rel_path);
        let report_bytes = fs::read(&report_abs).map_err(|err| {
            format!(
                "UCF baseline: homologation_report_path ausente ou ilegível em '{}': {err}",
                report_abs.display()
            )
        })?;
        validate_ucf_homologation_report_bytes(&report_bytes)?;
    }

    Ok(())
}

#[test]
fn ucf_epistemic_gates_remain_fail_closed_before_s9() {
    let root = repo_root();
    let status_path = root.join("docs/contracts/AOS-UCF-BASELINE-STATUS.json");
    let schema_path = root.join("docs/contracts/AOS-UCF-ADAPTER-MANIFEST-v0.2.schema.json");
    let profile_path = root.join("docs/contracts/AOS-JSON-C14N-1-PROFILE.json");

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

    let profile: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(&profile_path)
            .unwrap_or_else(|err| panic!("falha ao ler {}: {err}", profile_path.display())),
    )
    .expect("AOS-JSON-C14N-1-PROFILE.json deve ser JSON válido");

    validate_ucf_baseline_status_and_schema(&status, &schema, &profile, &root).expect(
        "baseline UCF v0.2 deve reconciliar C14N-B01..B12 com o perfil, validar o relatório de homologação S0–S9 e manter portões epistêmicos fail-closed",
    );

    // Negativo 1: promoção indevida de IMPLEMENTATION_NOT_AUTHORIZED deve falhar
    let mut forged_impl = status.clone();
    forged_impl["gates"]["implementation"] = serde_json::json!("IMPLEMENTATION_AUTHORIZED");
    assert!(
        validate_ucf_baseline_status_and_schema(&forged_impl, &schema, &profile, &root).is_err(),
        "promoção indevida de IMPLEMENTATION_NOT_AUTHORIZED deve falhar"
    );

    // Negativo 2: promoção indevida de FIXTURE_GENERATION_NOT_AUTHORIZED deve falhar
    let mut forged_fixtures = status.clone();
    forged_fixtures["gates"]["fixture_generation"] =
        serde_json::json!("FIXTURE_GENERATION_AUTHORIZED");
    assert!(
        validate_ucf_baseline_status_and_schema(&forged_fixtures, &schema, &profile, &root)
            .is_err(),
        "promoção indevida de FIXTURE_GENERATION_NOT_AUTHORIZED deve falhar"
    );

    // Negativo 3: remoção da classificação set de evidence_refs deve falhar
    let mut broken_schema = schema.clone();
    broken_schema["$defs"]["identityProfile"]["properties"]["evidence_refs"]
        .as_object_mut()
        .unwrap()
        .remove("x-arkhe-array-semantics");
    assert!(
        validate_ucf_baseline_status_and_schema(&status, &broken_schema, &profile, &root).is_err(),
        "remoção da classificação set de identityProfile.evidence_refs deve falhar"
    );

    // Negativo 4: divergência em C14N-B01..B12 entre AOS-UCF-BASELINE-STATUS.json e AOS-JSON-C14N-1-PROFILE.json deve falhar
    let mut drifted_blocker = status.clone();
    drifted_blocker["c14n_blockers"]["C14N-B01"] = serde_json::json!("OPEN");
    let err_drift =
        validate_ucf_baseline_status_and_schema(&drifted_blocker, &schema, &profile, &root)
            .expect_err("divergência em C14N-B01 entre baseline e perfil deve falhar fail-closed");
    assert!(err_drift.contains("C14N-B01"));

    // Negativo 5: remoção de campo obrigatório do contrato determinístico S0–S9 deve falhar
    let mut broken_contract = status.clone();
    broken_contract["cross_implementation_verifier"]["deterministic_output_contract"]
        ["required_fields"] = serde_json::json!(["stage", "code", "decision"]);
    assert!(
        validate_ucf_baseline_status_and_schema(&broken_contract, &schema, &profile, &root)
            .is_err(),
        "contrato determinístico S0–S9 sem canonical_sha256 deve falhar fail-closed"
    );

    // Negativo 6: remoção ou promoção de FREEZE_NOT_AUTHORIZED deve falhar
    let mut forged_freeze = status.clone();
    forged_freeze["gates"]["freeze"] = serde_json::json!("FREEZE_AUTHORIZED");
    assert!(
        validate_ucf_baseline_status_and_schema(&forged_freeze, &schema, &profile, &root).is_err(),
        "promoção indevida de FREEZE_NOT_AUTHORIZED deve falhar"
    );

    // Negativo 7: remoção de IMPLEMENTATION_NOT_AUTHORIZED ou FREEZE_NOT_AUTHORIZED de epistemic_flags deve falhar
    let mut missing_impl_flag = status.clone();
    missing_impl_flag["epistemic_flags"]
        .as_array_mut()
        .unwrap()
        .retain(|v| v.as_str() != Some("IMPLEMENTATION_NOT_AUTHORIZED"));
    assert!(
        validate_ucf_baseline_status_and_schema(&missing_impl_flag, &schema, &profile, &root)
            .is_err(),
        "remoção de IMPLEMENTATION_NOT_AUTHORIZED de epistemic_flags deve falhar"
    );
    let mut missing_freeze_flag = status.clone();
    missing_freeze_flag["epistemic_flags"]
        .as_array_mut()
        .unwrap()
        .retain(|v| v.as_str() != Some("FREEZE_NOT_AUTHORIZED"));
    assert!(
        validate_ucf_baseline_status_and_schema(&missing_freeze_flag, &schema, &profile, &root)
            .is_err(),
        "remoção de FREEZE_NOT_AUTHORIZED de epistemic_flags deve falhar"
    );

    // Negativo 8: homologation_report_path ausente ou apontando para arquivo inexistente deve falhar
    let mut missing_report = status.clone();
    missing_report["closure"]["homologation_report_path"] =
        serde_json::json!("docs/contracts/DOES-NOT-EXIST-HOMOLOGATION-REPORT.json");
    assert!(
        validate_ucf_baseline_status_and_schema(&missing_report, &schema, &profile, &root).is_err(),
        "homologation_report_path inexistente deve falhar fail-closed"
    );

    // Negativo 9: relatório de homologação inválido sob AOS-JSON-C14N-1 ou removendo travas deve falhar
    let report_path = root.join(
        status
            .pointer("/closure/homologation_report_path")
            .and_then(serde_json::Value::as_str)
            .unwrap(),
    );
    let report_val: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&report_path).unwrap()).unwrap();
    let mut report_with_float = report_val.clone();
    report_with_float["invalid_float"] = serde_json::json!(1.25);
    assert!(
        validate_ucf_homologation_report_bytes(
            serde_json::to_string(&report_with_float)
                .unwrap()
                .as_bytes()
        )
        .is_err(),
        "relatório de homologação com float deve falhar sob AOS-JSON-C14N-1"
    );
    let mut report_forged_gate = report_val.clone();
    report_forged_gate["gates"]["freeze"] = serde_json::json!("FREEZE_AUTHORIZED");
    assert!(
        validate_ucf_homologation_report_bytes(
            serde_json::to_string(&report_forged_gate)
                .unwrap()
                .as_bytes()
        )
        .is_err(),
        "relatório de homologação com FREEZE_AUTHORIZED deve falhar fail-closed"
    );

    // Negativo 10: closure.homologation_report_path nulo deve falhar fail-closed
    let mut null_report_path = status.clone();
    null_report_path["closure"]["homologation_report_path"] = serde_json::Value::Null;
    assert!(
        validate_ucf_baseline_status_and_schema(&null_report_path, &schema, &profile, &root)
            .is_err(),
        "closure.homologation_report_path=null deve falhar fail-closed"
    );

    // Negativo 11: ci_evidence.run_id divergente no relatório deve falhar fail-closed
    let mut report_forged_run = report_val.clone();
    report_forged_run["ci_evidence"]["run_id"] = serde_json::json!(99_999_999_999_u64);
    assert!(
        validate_ucf_homologation_report_bytes(
            serde_json::to_string(&report_forged_run)
                .unwrap()
                .as_bytes()
        )
        .is_err(),
        "ci_evidence.run_id divergente no relatório de homologação deve falhar fail-closed"
    );

    // Negativo 12: cross_implementation_parity.canonical_sha256 adulterado deve falhar fail-closed
    let mut report_forged_sha = report_val.clone();
    report_forged_sha["cross_implementation_parity"]["canonical_sha256"] =
        serde_json::json!("0000000000000000000000000000000000000000000000000000000000000000");
    assert!(
        validate_ucf_homologation_report_bytes(
            serde_json::to_string(&report_forged_sha)
                .unwrap()
                .as_bytes()
        )
        .is_err(),
        "canonical_sha256 divergente no relatório de homologação deve falhar fail-closed"
    );

    // Negativo 13: promoção prematura de gates.fixture_generation no relatório deve falhar fail-closed
    let mut report_forged_fixtures = report_val;
    report_forged_fixtures["gates"]["fixture_generation"] =
        serde_json::json!("FIXTURE_GENERATION_AUTHORIZED");
    assert!(
        validate_ucf_homologation_report_bytes(
            serde_json::to_string(&report_forged_fixtures)
                .unwrap()
                .as_bytes()
        )
        .is_err(),
        "promoção prematura de gates.fixture_generation no relatório deve falhar fail-closed"
    );
}

const AOS_CORE_GATE_G0_CDDL_SHA256: &str =
    "256f2b8b2afe6ff326b3b443f5cdafdbcd544a81273b2213b8dd09fd1b924a5a";

const REQUIRED_AOS_CORE_BLOCKERS: &[&str] = &[
    "AOS-CORE-B01",
    "AOS-CORE-B02",
    "AOS-CORE-B03",
    "AOS-CORE-B04",
    "AOS-CORE-B05",
    "AOS-CORE-B06",
    "AOS-CORE-B07",
    "AOS-CORE-B08",
    "AOS-CORE-B09",
    "AOS-CORE-B10",
    "AOS-CORE-B11",
    "AOS-CORE-B12",
];

const REQUIRED_CP_BLOCKERS: &[&str] = &[
    "CP-B01", "CP-B02", "CP-B03", "CP-B04", "CP-B05", "CP-B06", "CP-B07", "CP-B08", "CP-B09",
    "CP-B10", "CP-B11", "CP-B12",
];

const REQUIRED_CP_ACCEPTANCE_CRITERIA: &[&str] = &[
    "CP-AC01", "CP-AC02", "CP-AC03", "CP-AC04", "CP-AC05", "CP-AC06", "CP-AC07", "CP-AC08",
    "CP-AC09", "CP-AC10",
];

fn validate_aos_core_gate_g0_closure(closure: &Value, report_md: &str) -> Result<(), String> {
    if closure.get("schema_version").and_then(Value::as_str)
        != Some("aos.core.blockers.closure.v0.1")
    {
        return Err(
            "Gate G0: schema_version inválido em aos-core-blockers-closure-v0.1.json".into(),
        );
    }
    if closure
        .pointer("/cddl_reference/cddl_sha256")
        .and_then(Value::as_str)
        != Some(AOS_CORE_GATE_G0_CDDL_SHA256)
    {
        return Err(
            "Gate G0: cddl_sha256 divergente em aos-core-blockers-closure-v0.1.json".into(),
        );
    }

    // Disciplina epistêmica: FREEZE e M01–M10 permanecem estritamente NOT_AUTHORIZED.
    if closure
        .pointer("/epistemic_policy/freeze")
        .and_then(Value::as_str)
        != Some("NOT_AUTHORIZED")
    {
        return Err(
            "violação epistêmica Gate G0: epistemic_policy.freeze deve permanecer NOT_AUTHORIZED"
                .into(),
        );
    }
    if closure
        .pointer("/epistemic_policy/m01_m10_implementation")
        .and_then(Value::as_str)
        != Some("NOT_AUTHORIZED")
    {
        return Err(
            "violação epistêmica Gate G0: epistemic_policy.m01_m10_implementation deve permanecer NOT_AUTHORIZED"
                .into(),
        );
    }
    if closure
        .pointer("/epistemic_policy/sel4_scope")
        .and_then(Value::as_str)
        != Some("OUT_OF_SCOPE_AOS_MICROKERNEL_ONLY")
    {
        return Err("Gate G0: sel4_scope deve permanecer OUT_OF_SCOPE_AOS_MICROKERNEL_ONLY".into());
    }

    // B03/B04: catálogo fechado de scope_validation_profiles + âncora monotônica RevocationState.
    let profiles = closure
        .get("scope_validation_profiles")
        .and_then(Value::as_array)
        .ok_or_else(|| "Gate G0 (B03): scope_validation_profiles ausente".to_string())?;
    if profiles.is_empty() {
        return Err("Gate G0 (B03): scope_validation_profiles não pode ser vazio".into());
    }
    let anchor_tuple: Vec<&str> = closure
        .pointer("/revocation_state_anchor/monotonic_tuple")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            "Gate G0 (B04): revocation_state_anchor.monotonic_tuple ausente".to_string()
        })?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    if anchor_tuple != vec!["revocation_epoch", "sequence"] {
        return Err(
            "Gate G0 (B04): monotonic_tuple deve ser [\"revocation_epoch\", \"sequence\"]".into(),
        );
    }

    // B05/B07: reserva atômica max_uses e contrato de checkpoint externo.
    if closure
        .pointer("/max_uses_atomic_reservation/transition")
        .and_then(Value::as_str)
        != Some("AUTHORIZED -> INTENT_DURABLE")
    {
        return Err(
            "Gate G0 (B05): max_uses_atomic_reservation.transition deve ser AUTHORIZED -> INTENT_DURABLE"
                .into(),
        );
    }
    if closure
        .pointer("/external_checkpoint_contract/fork_detection_code")
        .and_then(Value::as_str)
        != Some("LEDGER_FORK_DETECTED")
    {
        return Err(
            "Gate G0 (B07): external_checkpoint_contract.fork_detection_code deve ser LEDGER_FORK_DETECTED"
                .into(),
        );
    }

    // B09: matriz de não-vacuidade C1–C11 (11 itens) e F1–F7 (7 itens).
    let c_conds = closure
        .get("completion_conditions_c1_c11")
        .and_then(Value::as_array)
        .ok_or_else(|| "Gate G0 (B09): completion_conditions_c1_c11 ausente".to_string())?;
    if c_conds.len() != 11 {
        return Err(format!(
            "Gate G0 (B09): esperado 11 condições C1–C11, obtido {}",
            c_conds.len()
        ));
    }
    let f_conds = closure
        .get("failure_conditions_f1_f7")
        .and_then(Value::as_array)
        .ok_or_else(|| "Gate G0 (B09): failure_conditions_f1_f7 ausente".to_string())?;
    if f_conds.len() != 7 {
        return Err(format!(
            "Gate G0 (B09): esperado 7 condições F1–F7, obtido {}",
            f_conds.len()
        ));
    }

    // Todos os 12 bloqueios AOS-CORE-B01..B12 devem estar presentes e CLOSED.
    let aos_blockers = closure
        .get("aos_core_blockers")
        .and_then(Value::as_array)
        .ok_or_else(|| "Gate G0: aos_core_blockers ausente".to_string())?;
    let mut seen_aos = BTreeSet::new();
    for entry in aos_blockers {
        let id = entry
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| "Gate G0: bloqueio sem id".to_string())?;
        let status = entry
            .get("status")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("Gate G0: bloqueio {id} sem status"))?;
        if status != "CLOSED" {
            return Err(format!(
                "Gate G0: bloqueio {id} não está CLOSED (status={status}); promoção bloqueada"
            ));
        }
        seen_aos.insert(id);
    }
    for req in REQUIRED_AOS_CORE_BLOCKERS {
        if !seen_aos.contains(*req) {
            return Err(format!("Gate G0: bloqueio obrigatório {req} ausente"));
        }
    }

    // Todos os 12 bloqueios CP-B01..B12 devem estar presentes e CLOSED.
    let cp_blockers = closure
        .get("cp_blockers")
        .and_then(Value::as_array)
        .ok_or_else(|| "Gate G0: cp_blockers ausente".to_string())?;
    let mut seen_cp = BTreeSet::new();
    for entry in cp_blockers {
        let id = entry
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| "Gate G0: cp_blocker sem id".to_string())?;
        let status = entry
            .get("status")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("Gate G0: {id} sem status"))?;
        if status != "CLOSED" {
            return Err(format!(
                "Gate G0: bloqueio {id} não está CLOSED (status={status})"
            ));
        }
        seen_cp.insert(id);
    }
    for req in REQUIRED_CP_BLOCKERS {
        if !seen_cp.contains(*req) {
            return Err(format!("Gate G0: bloqueio obrigatório {req} ausente"));
        }
    }

    // Relatório populado não pode conter placeholders nem bloqueios OPEN (BLOCKING).
    for forbidden in [
        "<PENDENTE>",
        "<PREENCHER_",
        "NOT_EXECUTED",
        "OPEN (BLOCKING)",
    ] {
        if report_md.contains(forbidden) {
            return Err(format!(
                "Gate G0: marcador proibido '{forbidden}' presente em AOS-CORE-CONFORMANCE-REPORT-v0.1.md"
            ));
        }
    }

    for required in [
        AOS_CORE_GATE_G0_CDDL_SHA256,
        "VERIFIED_IN_SCOPE",
        "FREEZE = NOT_AUTHORIZED",
        "M01–M10 = NOT_AUTHORIZED",
    ] {
        if !report_md.contains(required) {
            return Err(format!(
                "Gate G0: marcador obrigatório '{required}' ausente em AOS-CORE-CONFORMANCE-REPORT-v0.1.md"
            ));
        }
    }

    for ac in REQUIRED_CP_ACCEPTANCE_CRITERIA {
        let has_pass = report_md
            .lines()
            .any(|line| line.contains(ac) && line.contains("| `PASS` |"));
        if !has_pass {
            return Err(format!(
                "Gate G0: critério {ac} não registrado como PASS em AOS-CORE-CONFORMANCE-REPORT-v0.1.md"
            ));
        }
    }

    for blocker in REQUIRED_AOS_CORE_BLOCKERS
        .iter()
        .chain(REQUIRED_CP_BLOCKERS.iter())
    {
        let has_closed = report_md
            .lines()
            .any(|line| line.contains(blocker) && line.contains("| `CLOSED` |"));
        if !has_closed {
            return Err(format!(
                "Gate G0: bloqueio {blocker} não registrado como CLOSED em AOS-CORE-CONFORMANCE-REPORT-v0.1.md"
            ));
        }
    }

    for (idx, line) in report_md.lines().enumerate() {
        let lower = line.to_lowercase();
        let forbidden_promo =
            line.contains("FREEZE_AUTHORIZED") || line.contains("IMPLEMENTATION_AUTHORIZED");
        if forbidden_promo
            && !is_epistemic_prohibition_clause(&lower)
            && !has_explicit_terminology_negation(&lower)
        {
            return Err(format!(
                "violação epistêmica Gate G0 linha {}: promoção proibida sem negação explícita: {}",
                idx + 1,
                line.trim()
            ));
        }
    }

    Ok(())
}

#[test]
fn test_aos_core_gate_g0_blockers_closure_and_epistemic_ceiling() {
    let root = repo_root();
    let closure_path = root.join("docs/contracts/aos-core-blockers-closure-v0.1.json");
    let report_path = root.join("docs/contracts/AOS-CORE-CONFORMANCE-REPORT-v0.1.md");

    let closure: Value =
        serde_json::from_str(&fs::read_to_string(&closure_path).unwrap_or_else(|err| {
            panic!(
                "Guardrail 1: artefato normativo obrigatório ausente em {}: {err}",
                closure_path.display()
            )
        }))
        .expect("aos-core-blockers-closure-v0.1.json deve ser JSON válido");

    let report_md = fs::read_to_string(&report_path).unwrap_or_else(|err| {
        panic!(
            "Guardrail 1: relatório populado de Gate G0 ausente em {}: {err}",
            report_path.display()
        )
    });

    validate_aos_core_gate_g0_closure(&closure, &report_md).unwrap_or_else(|err| {
        panic!("fechamento do Gate G0 falhou validação fail-closed: {err}");
    });

    // Negativo 1: reabrir qualquer bloqueio AOS-CORE-B01..B12 deve falhar imediatamente.
    let mut reopened = closure.clone();
    reopened["aos_core_blockers"][2]["status"] = json!("OPEN");
    assert!(
        validate_aos_core_gate_g0_closure(&reopened, &report_md).is_err(),
        "bloqueio AOS-CORE-B03 em OPEN deve bloquear o fechamento do Gate G0"
    );

    // Negativo 2: remover um bloqueio obrigatório (AOS-CORE-B09) deve falhar.
    let mut missing_b09 = closure.clone();
    missing_b09["aos_core_blockers"]
        .as_array_mut()
        .unwrap()
        .retain(|item| item.get("id").and_then(Value::as_str) != Some("AOS-CORE-B09"));
    assert!(
        validate_aos_core_gate_g0_closure(&missing_b09, &report_md).is_err(),
        "ausência de AOS-CORE-B09 deve falhar validação"
    );

    // Negativo 3: reintroduzir <PENDENTE> ou OPEN (BLOCKING) no relatório deve falhar.
    let forged_pending = format!("{report_md}\n| Extra | `<PENDENTE>` |\n");
    assert!(
        validate_aos_core_gate_g0_closure(&closure, &forged_pending).is_err(),
        "reintrodução de <PENDENTE> em AOS-CORE-CONFORMANCE-REPORT-v0.1.md deve falhar"
    );

    let forged_open = format!("{report_md}\n| Extra | `OPEN (BLOCKING)` |\n");
    assert!(
        validate_aos_core_gate_g0_closure(&closure, &forged_open).is_err(),
        "reintrodução de OPEN (BLOCKING) em AOS-CORE-CONFORMANCE-REPORT-v0.1.md deve falhar"
    );

    // Negativo 4: promoção indevida de FREEZE ou M01–M10 deve falhar fechado.
    let mut forged_freeze = closure.clone();
    forged_freeze["epistemic_policy"]["freeze"] = json!("AUTHORIZED");
    assert!(
        validate_aos_core_gate_g0_closure(&forged_freeze, &report_md).is_err(),
        "promoção indevida de FREEZE deve ser rejeitada"
    );

    let mut forged_m01 = closure;
    forged_m01["epistemic_policy"]["m01_m10_implementation"] = json!("AUTHORIZED");
    assert!(
        validate_aos_core_gate_g0_closure(&forged_m01, &report_md).is_err(),
        "promoção indevida de M01–M10 deve ser rejeitada"
    );
}

const AOS_CONFORMANCE_JSON_BEGIN: &str = "<!-- BEGIN: aos-core-conformance-evidence-json -->";
const AOS_CONFORMANCE_JSON_END: &str = "<!-- END: aos-core-conformance-evidence-json -->";

fn sha256_hex_bytes(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

fn extract_embedded_conformance_json(report_md: &str) -> Result<Value, String> {
    let (_, after_begin) = report_md
        .split_once(AOS_CONFORMANCE_JSON_BEGIN)
        .ok_or_else(|| {
            format!("marcador obrigatório ausente no relatório: {AOS_CONFORMANCE_JSON_BEGIN}")
        })?;
    let (section, _) = after_begin
        .split_once(AOS_CONFORMANCE_JSON_END)
        .ok_or_else(|| {
            format!("marcador obrigatório ausente no relatório: {AOS_CONFORMANCE_JSON_END}")
        })?;
    let json_start = section
        .find('{')
        .ok_or_else(|| "bloco JSON de evidência Gate G0 não encontrado".to_string())?;
    let json_end = section
        .rfind('}')
        .ok_or_else(|| "bloco JSON de evidência Gate G0 incompleto".to_string())?;
    serde_json::from_str(&section[json_start..=json_end])
        .map_err(|err| format!("JSON inválido no relatório Gate G0: {err}"))
}

fn validate_aos_core_conformance_report(
    evidence: &Value,
    expected_cddl_sha256: &str,
    expected_fixtures_sha256: &str,
    expected_vectors_sha256: &str,
    expected_fixtures_merkle_sha256: &str,
    expected_blockers_closure_sha256: &str,
) -> Result<(), String> {
    if evidence.get("schema_version").and_then(Value::as_str)
        != Some("aos.core.conformance.report.v0.1")
    {
        return Err("schema_version divergente no relatório Gate G0".to_string());
    }
    if evidence.get("package_id").and_then(Value::as_str)
        != Some("ARKHE-OS-CORE-CONFORMANCE-PACKAGE-v0.1")
    {
        return Err("package_id divergente no relatório Gate G0".to_string());
    }
    if evidence.get("cddl_sha256").and_then(Value::as_str) != Some(expected_cddl_sha256) {
        return Err(format!(
            "cddl_sha256 divergente: esperado {expected_cddl_sha256}, obtido {:?}",
            evidence.get("cddl_sha256")
        ));
    }
    if evidence.get("fixtures_sha256").and_then(Value::as_str) != Some(expected_fixtures_sha256) {
        return Err("fixtures_sha256 divergente do arquivo aos-cp-fixtures-v0.1.json".to_string());
    }
    if evidence.get("vectors_sha256").and_then(Value::as_str) != Some(expected_vectors_sha256) {
        return Err("vectors_sha256 divergente do arquivo aos-cp-vectors-v0.1.json".to_string());
    }
    if evidence
        .get("fixtures_merkle_sha256")
        .and_then(Value::as_str)
        != Some(expected_fixtures_merkle_sha256)
    {
        return Err("fixtures_merkle_sha256 divergente do manifesto das 46 fixtures".to_string());
    }
    if evidence
        .get("blockers_closure_sha256")
        .and_then(Value::as_str)
        != Some(expected_blockers_closure_sha256)
    {
        return Err(
            "blockers_closure_sha256 divergente do arquivo aos-core-blockers-closure-v0.1.json"
                .to_string(),
        );
    }
    if evidence.get("fixtures_total").and_then(Value::as_u64) != Some(46)
        || evidence.get("json_hex_fixtures").and_then(Value::as_u64) != Some(0)
        || evidence
            .get("det_cbor_valid_fixtures")
            .and_then(Value::as_u64)
            != Some(46)
    {
        return Err("contagem de fixtures DetCBOR/JSON-hex inválida no relatório".to_string());
    }

    let cddl_validators: Vec<&str> = evidence
        .get("cddl_validators")
        .and_then(Value::as_array)
        .ok_or_else(|| "cddl_validators ausente".to_string())?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    if cddl_validators.len() < 2
        || !cddl_validators.iter().any(|v| v.contains("rust"))
        || !cddl_validators.iter().any(|v| v.contains("python"))
    {
        return Err(
            "são obrigatórios 2 validadores CDDL independentes (Rust + Python)".to_string(),
        );
    }

    let ed25519_libs: Vec<&str> = evidence
        .get("ed25519_libraries")
        .and_then(Value::as_array)
        .ok_or_else(|| "ed25519_libraries ausente".to_string())?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    if ed25519_libs.len() < 2
        || !ed25519_libs.iter().any(|v| v.contains("ed25519-dalek"))
        || !ed25519_libs.iter().any(|v| v.contains("cryptography"))
        || !ed25519_libs.iter().any(|v| v.contains("pynacl"))
    {
        return Err(
            "são obrigatórias bibliotecas Ed25519 independentes (ed25519-dalek + cryptography/pynacl)"
                .to_string(),
        );
    }

    let cp_ac = evidence
        .get("cp_ac_status")
        .and_then(Value::as_object)
        .ok_or_else(|| "cp_ac_status ausente".to_string())?;
    for id in REQUIRED_CP_ACCEPTANCE_CRITERIA {
        if cp_ac.get(*id).and_then(Value::as_str) != Some("PASS") {
            return Err(format!(
                "critério {id} deve estar em PASS no Gate G0 fechado"
            ));
        }
    }

    let blockers = evidence
        .get("open_blocking_items")
        .and_then(Value::as_object)
        .ok_or_else(|| "open_blocking_items ausente".to_string())?;
    if !blockers.is_empty() {
        return Err(format!(
            "open_blocking_items deve estar vazio após fechamento do Gate G0 (obtido: {blockers:?})"
        ));
    }

    if evidence.get("epistemic_status").and_then(Value::as_str) != Some("VERIFIED_IN_SCOPE") {
        return Err(
            "epistemic_status deve ser VERIFIED_IN_SCOPE após fechamento do Gate G0".into(),
        );
    }
    if evidence.get("freeze").and_then(Value::as_str) != Some("NOT_AUTHORIZED")
        || evidence.get("implementation").and_then(Value::as_str) != Some("NOT_AUTHORIZED")
        || evidence
            .get("m01_m10_implementation")
            .and_then(Value::as_str)
            != Some("NOT_AUTHORIZED")
    {
        return Err(
            "violação epistêmica Gate G0: freeze, implementation e m01_m10_implementation devem permanecer NOT_AUTHORIZED"
                .to_string(),
        );
    }
    if evidence.get("sel4_scope").and_then(Value::as_str)
        != Some("OUT_OF_SCOPE_AOS_MICROKERNEL_ONLY")
    {
        return Err("seL4 deve permanecer OUT_OF_SCOPE_AOS_MICROKERNEL_ONLY".to_string());
    }

    Ok(())
}

#[test]
fn test_aos_core_conformance_report_hash_parity() {
    let root = repo_root();

    // 1. Verificar que CONFORMANCE-REPORT-TEMPLATE.md substituiu <PENDENTE> nas seções 3.1/3.2
    let template_md =
        fs::read_to_string(root.join("docs/contracts/CONFORMANCE-REPORT-TEMPLATE.md"))
            .expect("CONFORMANCE-REPORT-TEMPLATE.md deve existir");
    let (_, sec3) = template_md
        .split_once("### 3.1 Registro dos 2 Validadores CDDL Independentes")
        .expect("seção 3.1 ausente em CONFORMANCE-REPORT-TEMPLATE.md");
    let (sec3_1_and_3_2, _) = sec3
        .split_once("### 3.3 Formato Canônico")
        .expect("seção 3.3 ausente em CONFORMANCE-REPORT-TEMPLATE.md");
    assert!(
        !sec3_1_and_3_2.contains("<PENDENTE>"),
        "seções 3.1 e 3.2 de CONFORMANCE-REPORT-TEMPLATE.md não podem conter placeholders <PENDENTE>"
    );
    assert!(template_md.contains(AOS_CONFORMANCE_JSON_BEGIN));
    assert!(template_md.contains(AOS_CONFORMANCE_JSON_END));

    // 2. Computar SHA-256 reais de CDDL, fixtures, vectors, blockers closure e manifesto das 46 fixtures
    let cddl_bytes = fs::read(root.join("docs/contracts/aos-core-v0.1.cddl"))
        .expect("aos-core-v0.1.cddl deve existir");
    let actual_cddl_sha256 = sha256_hex_bytes(&cddl_bytes);

    let fixtures_bytes = fs::read(root.join("docs/contracts/fixtures/aos-cp-fixtures-v0.1.json"))
        .expect("aos-cp-fixtures-v0.1.json deve existir");
    let actual_fixtures_sha256 = sha256_hex_bytes(&fixtures_bytes);

    let vectors_bytes = fs::read(root.join("docs/contracts/vectors/aos-cp-vectors-v0.1.json"))
        .expect("aos-cp-vectors-v0.1.json deve existir");
    let actual_vectors_sha256 = sha256_hex_bytes(&vectors_bytes);

    let closure_bytes = fs::read(root.join("docs/contracts/aos-core-blockers-closure-v0.1.json"))
        .expect("aos-core-blockers-closure-v0.1.json deve existir");
    let actual_blockers_closure_sha256 = sha256_hex_bytes(&closure_bytes);

    let fixtures_doc: Value = serde_json::from_slice(&fixtures_bytes)
        .expect("aos-cp-fixtures-v0.1.json deve ser JSON válido");
    let fixtures = fixtures_doc["fixtures"]
        .as_array()
        .expect("fixtures deve ser array");
    assert_eq!(
        fixtures.len(),
        46,
        "catálogo deve conter exatamente 46 fixtures"
    );

    let mut manifest_lines = Vec::with_capacity(fixtures.len());
    for fx in fixtures {
        let fid = fx["fixture_id"].as_str().expect("fixture_id");
        let subject_hex = fx["subject_bytes"].as_str().expect("subject_bytes");
        let expected_sha = fx["subject_sha256"].as_str().expect("subject_sha256");
        let raw = hex::decode(subject_hex).expect("subject_bytes deve ser hex válido");
        assert_eq!(
            sha256_hex_bytes(&raw),
            expected_sha,
            "subject_sha256 divergente para {fid}"
        );
        manifest_lines.push(format!("{fid}:{expected_sha}"));
    }
    let actual_fixtures_merkle_sha256 = sha256_hex_bytes(manifest_lines.join("\n").as_bytes());

    // 3. Ler e validar docs/contracts/AOS-CORE-CONFORMANCE-REPORT-v0.1.md
    let report_path = root.join("docs/contracts/AOS-CORE-CONFORMANCE-REPORT-v0.1.md");
    let report_md = fs::read_to_string(&report_path).unwrap_or_else(|err| {
        panic!(
            "relatório obrigatório de evidência Gate G0 ausente em {}: {err}",
            report_path.display()
        )
    });
    let evidence = extract_embedded_conformance_json(&report_md)
        .expect("bloco JSON canônico deve ser extraível de AOS-CORE-CONFORMANCE-REPORT-v0.1.md");

    validate_aos_core_conformance_report(
        &evidence,
        &actual_cddl_sha256,
        &actual_fixtures_sha256,
        &actual_vectors_sha256,
        &actual_fixtures_merkle_sha256,
        &actual_blockers_closure_sha256,
    )
    .expect("paridade de hashes e disciplina epistêmica do relatório Gate G0 deve passar");

    // 4. Casos negativos fail-closed
    let mut bad_cddl = evidence.clone();
    bad_cddl["cddl_sha256"] =
        json!("0000000000000000000000000000000000000000000000000000000000000000");
    assert!(
        validate_aos_core_conformance_report(
            &bad_cddl,
            &actual_cddl_sha256,
            &actual_fixtures_sha256,
            &actual_vectors_sha256,
            &actual_fixtures_merkle_sha256,
            &actual_blockers_closure_sha256,
        )
        .is_err(),
        "cddl_sha256 divergente deve falhar fechado"
    );

    let mut reopened_b07 = evidence.clone();
    reopened_b07["open_blocking_items"]["CP-B07"] = json!("OPEN (BLOCKING)");
    assert!(
        validate_aos_core_conformance_report(
            &reopened_b07,
            &actual_cddl_sha256,
            &actual_fixtures_sha256,
            &actual_vectors_sha256,
            &actual_fixtures_merkle_sha256,
            &actual_blockers_closure_sha256,
        )
        .is_err(),
        "reabertura de bloqueio CP-B07 em relatório fechado deve falhar fechado"
    );

    let mut forged_freeze = evidence;
    forged_freeze["freeze"] = json!("AUTHORIZED");
    assert!(
        validate_aos_core_conformance_report(
            &forged_freeze,
            &actual_cddl_sha256,
            &actual_fixtures_sha256,
            &actual_vectors_sha256,
            &actual_fixtures_merkle_sha256,
            &actual_blockers_closure_sha256,
        )
        .is_err(),
        "promoção indevida de freeze para AUTHORIZED deve falhar fechado"
    );
}

const EXPECTED_ARKHEIPC_153B_LEN: usize = 153;
const EXPECTED_ARKHEIPC_153B_HEADER_LEN: usize = 84;
const EXPECTED_ARKHEIPC_153B_PAYLOAD_LEN: usize = 37;
const EXPECTED_ARKHEIPC_153B_TRAILER_LEN: usize = 32;
const EXPECTED_ARKHEIPC_153B_SHA256: &str =
    "5c937afd22227f75a39dcb9b112626e526e2a203eb1faa303f62e48b120754c2";
const EXPECTED_ARKHEIPC_153B_PAYLOAD_SHA256: &str =
    "1bd27890e29c795a25e98b47b29f4981ed630e2dbfe42f30b0862fe72df70b68";
const EXPECTED_ARKHEIPC_153B_FRAME_DIGEST_SHA256: &str =
    "c92514043186bf5629da2b5a47aa7688afe5b2768772eefbde81bf68276471ea";
const EXPECTED_ARKHEIPC_DOMAIN_SEPARATOR: &[u8] = b"ARKHE:POLYGLOT:FRAME:V1\0";

const EXPECTED_ARKHE_CBOR_C14N_1_289B_LEN: usize = 289;
const EXPECTED_ARKHE_CBOR_C14N_1_289B_SHA256: &str =
    "01cb27e2171a5be1854115207f007889d608f2cdf5a1dd5cb63d623fe4a80aab";

const EXPECTED_EXISTING_UCD_18_TABLE_SHA256: &str =
    "110134b26873862fa06f6996bf3e7d6bd57211825128ff80b046c24b451ffea9";

fn verify_polyglot_golden_vector_entry(
    entry: &Value,
    expected_len: usize,
    expected_sha256: &str,
    label: &str,
) -> Result<Vec<u8>, String> {
    let declared_len = entry["byte_length"]
        .as_u64()
        .ok_or_else(|| format!("{label}: byte_length ausente ou inválido"))?;
    if declared_len != expected_len as u64 {
        return Err(format!(
            "{label}: byte_length divergente (esperado {expected_len}, declarado {declared_len})"
        ));
    }

    let raw_hex = entry["raw_hex"]
        .as_str()
        .ok_or_else(|| format!("{label}: raw_hex ausente"))?;
    let raw = hex::decode(raw_hex).map_err(|err| format!("{label}: raw_hex inválido: {err}"))?;
    if raw.len() != expected_len {
        return Err(format!(
            "{label}: tamanho real de raw_hex ({}) difere do esperado ({expected_len})",
            raw.len()
        ));
    }

    let declared_sha256 = entry["sha256"]
        .as_str()
        .ok_or_else(|| format!("{label}: sha256 ausente"))?;
    let actual_sha256 = sha256_hex_bytes(&raw);
    if declared_sha256 != expected_sha256 || actual_sha256 != expected_sha256 {
        return Err(format!(
            "{label}: digest SHA-256 divergente (esperado={expected_sha256}, declarado={declared_sha256}, computado={actual_sha256})"
        ));
    }

    Ok(raw)
}

/// Guarda fail-closed de `ADR-ARKHE-POLYGLOT-C14N-001`:
/// impõe a presença do ADR, o reuso sem duplicação da tabela UCD 18.0.0 existente,
/// o layout canônico único `ARKHEIPC` (cabeçalho fixo de 84 bytes + payload + trailer
/// `FRAME_DIGEST` de 32 bytes sob `ARKHE:POLYGLOT:FRAME:V1\x00`), e a integridade
/// SHA-256 dos 2 golden vectors de referência (`153B ARKHEIPC` e `289B ARKHE-CBOR-C14N-1`).
#[test]
fn test_adr_arkhe_polyglot_c14n_001_golden_vectors_sha256_guard() {
    let root = repo_root();

    // 1. Verificar presença e marcadores normativos do ADR.
    let adr_path = root.join("docs/contracts/ADR-ARKHE-POLYGLOT-C14N-001.md");
    let adr_content = fs::read_to_string(&adr_path).unwrap_or_else(|err| {
        panic!(
            "ADR obrigatório ausente ou ilegível em {}: {err}",
            adr_path.display()
        )
    });
    for required_marker in [
        "ADR-ARKHE-POLYGLOT-C14N-001",
        "AOS-CBOR-C14N-1",
        "ARKHE-CBOR-C14N-1",
        "ARKHEIPC",
        "18.0.0",
        "REJECT_NON_NFC_NEVER_AUTO_NORMALIZE",
        "docs/contracts/AOS-JSON-C14N-1-UCD-18.0.0-NFC-TABLE.json",
        EXPECTED_EXISTING_UCD_18_TABLE_SHA256,
        "CBOR-N001..N011",
        "PL-NEG-001..016",
        "DEFERRED_TO_PR_2",
        "FREEZE_NOT_AUTHORIZED",
        "ARKHE:POLYGLOT:FRAME:V1",
        EXPECTED_ARKHEIPC_153B_SHA256,
        EXPECTED_ARKHE_CBOR_C14N_1_289B_SHA256,
        "arkhe_cbor_c14n_1_289b",
    ] {
        assert!(
            adr_content.contains(required_marker),
            "ADR-ARKHE-POLYGLOT-C14N-001.md deve declarar `{required_marker}`"
        );
    }

    // 2. Verificar que nenhuma nova tabela UCD foi introduzida e que o SSOT existente permanece intacto.
    let ucd_table_bytes =
        fs::read(root.join("docs/contracts/AOS-JSON-C14N-1-UCD-18.0.0-NFC-TABLE.json"))
            .expect("tabela UCD 18.0.0 existente deve permanecer presente");
    assert_eq!(
        sha256_hex_bytes(&ucd_table_bytes),
        EXPECTED_EXISTING_UCD_18_TABLE_SHA256,
        "digest SHA-256 da tabela UCD 18.0.0 existente não pode divergir"
    );

    // 3. Ler catálogo dos 2 golden vectors de referência e validar metadados.
    let vectors_path =
        root.join("docs/contracts/vectors/arkhe-polyglot-c14n-001-golden-vectors.json");
    let vectors_doc: Value =
        serde_json::from_slice(&fs::read(&vectors_path).unwrap_or_else(|err| {
            panic!(
                "catálogo de golden vectors ausente em {}: {err}",
                vectors_path.display()
            )
        }))
        .expect("arkhe-polyglot-c14n-001-golden-vectors.json deve ser JSON válido");

    assert_eq!(
        vectors_doc["adr_id"].as_str(),
        Some("ADR-ARKHE-POLYGLOT-C14N-001")
    );
    assert_eq!(
        vectors_doc["unicode_nfc_ssot"]["new_ucd_table_introduced"].as_bool(),
        Some(false),
        "etapa inicial não pode introduzir nova tabela UCD"
    );
    assert_eq!(
        vectors_doc["unicode_nfc_ssot"]["ucd_table_sha256"].as_str(),
        Some(EXPECTED_EXISTING_UCD_18_TABLE_SHA256)
    );
    assert_eq!(
        vectors_doc["deferred_to_pr_2"]["cbor_negative_vectors"].as_str(),
        Some("CBOR-N001..N011")
    );
    assert_eq!(
        vectors_doc["deferred_to_pr_2"]["polyglot_negative_suite"].as_str(),
        Some("PL-NEG-001..016")
    );

    let golden_map = vectors_doc["golden_vectors"]
        .as_object()
        .expect("golden_vectors deve ser objeto");
    assert_eq!(
        golden_map.len(),
        2,
        "catálogo deve conter exatamente os 2 golden vectors de referência (153B ARKHEIPC e 289B ARKHE-CBOR-C14N-1)"
    );

    // 4. Validar golden vector #1: 153B ARKHEIPC (84B header + 37B payload + 32B FRAME_DIGEST trailer).
    let ipc_entry = &vectors_doc["golden_vectors"]["arkheipc_153b"];
    let ipc_raw = verify_polyglot_golden_vector_entry(
        ipc_entry,
        EXPECTED_ARKHEIPC_153B_LEN,
        EXPECTED_ARKHEIPC_153B_SHA256,
        "arkheipc_153b",
    )
    .expect("golden vector 153B ARKHEIPC deve validar integralmente");

    assert_eq!(&ipc_raw[0..8], b"ARKHEIPC", "magic ARKHEIPC inválido");
    assert_eq!(
        u16::from_be_bytes([ipc_raw[8], ipc_raw[9]]),
        1,
        "protocol_major ARKHEIPC deve ser 1"
    );
    assert_eq!(
        u16::from_be_bytes([ipc_raw[10], ipc_raw[11]]),
        0,
        "protocol_minor ARKHEIPC deve ser 0"
    );
    assert_eq!(
        u32::from_be_bytes([ipc_raw[12], ipc_raw[13], ipc_raw[14], ipc_raw[15]]),
        EXPECTED_ARKHEIPC_153B_HEADER_LEN as u32,
        "header_length ARKHEIPC deve ser estritamente 84 bytes"
    );
    assert_eq!(
        u32::from_be_bytes([ipc_raw[16], ipc_raw[17], ipc_raw[18], ipc_raw[19]]),
        0,
        "flags ARKHEIPC deve ser 0 na v1.0"
    );
    let declared_payload_len =
        u32::from_be_bytes([ipc_raw[20], ipc_raw[21], ipc_raw[22], ipc_raw[23]]) as usize;
    assert_eq!(declared_payload_len, EXPECTED_ARKHEIPC_153B_PAYLOAD_LEN);
    let header_slice = &ipc_raw[0..EXPECTED_ARKHEIPC_153B_HEADER_LEN];
    let payload_end = EXPECTED_ARKHEIPC_153B_HEADER_LEN + declared_payload_len;
    let payload_slice = &ipc_raw[EXPECTED_ARKHEIPC_153B_HEADER_LEN..payload_end];
    let trailer_slice = &ipc_raw[payload_end..];
    assert_eq!(trailer_slice.len(), EXPECTED_ARKHEIPC_153B_TRAILER_LEN);
    assert_eq!(
        sha256_hex_bytes(payload_slice),
        EXPECTED_ARKHEIPC_153B_PAYLOAD_SHA256
    );
    let mut digest_input = Vec::with_capacity(
        EXPECTED_ARKHEIPC_DOMAIN_SEPARATOR.len() + header_slice.len() + payload_slice.len(),
    );
    digest_input.extend_from_slice(EXPECTED_ARKHEIPC_DOMAIN_SEPARATOR);
    digest_input.extend_from_slice(header_slice);
    digest_input.extend_from_slice(payload_slice);
    let actual_frame_digest = sha256_hex_bytes(&digest_input);
    assert_eq!(
        hex::encode(trailer_slice),
        EXPECTED_ARKHEIPC_153B_FRAME_DIGEST_SHA256
    );
    assert_eq!(
        actual_frame_digest,
        EXPECTED_ARKHEIPC_153B_FRAME_DIGEST_SHA256
    );

    // 5. Validar golden vector único #2: 289B ARKHE-CBOR-C14N-1 (paridade exata entre catálogo ADR e corpus CBOR).
    let cbor_entry = &vectors_doc["golden_vectors"]["arkhe_cbor_c14n_1_289b"];
    assert_eq!(
        cbor_entry["vector_id"].as_str(),
        Some("GV-ARKHE-CBOR-C14N-1-289B-001")
    );
    assert_eq!(
        cbor_entry["canonical_corpus_id"].as_str(),
        Some("GOLDEN-ARKHE-CBOR-C14N-1-289B")
    );
    assert_eq!(cbor_entry["profile"].as_str(), Some("ARKHE-CBOR-C14N-1"));
    assert_eq!(cbor_entry["map_key_policy"].as_str(), Some("int_or_tstr"));
    let cbor_raw = verify_polyglot_golden_vector_entry(
        cbor_entry,
        EXPECTED_ARKHE_CBOR_C14N_1_289B_LEN,
        EXPECTED_ARKHE_CBOR_C14N_1_289B_SHA256,
        "arkhe_cbor_c14n_1_289b",
    )
    .expect("golden vector único 289B ARKHE-CBOR-C14N-1 deve validar integralmente");

    let corpus_doc: Value = serde_json::from_slice(
        &fs::read(root.join("docs/contracts/vectors/arkhe-polyglot-cbor-corpus-v0.1.json"))
            .expect("arkhe-polyglot-cbor-corpus-v0.1.json deve existir"),
    )
    .expect("arkhe-polyglot-cbor-corpus-v0.1.json deve ser JSON válido");
    let poly_cbor_entry = &corpus_doc["golden_vectors"]["arkhe_cbor_c14n_1_289b"];
    assert_eq!(
        poly_cbor_entry["id"].as_str(),
        Some("GOLDEN-ARKHE-CBOR-C14N-1-289B")
    );
    assert_eq!(
        poly_cbor_entry["profile"].as_str(),
        Some("ARKHE-CBOR-C14N-1")
    );
    assert_eq!(
        poly_cbor_entry["map_key_policy"].as_str(),
        Some("int_or_tstr")
    );
    assert_eq!(
        poly_cbor_entry["byte_length"].as_u64(),
        Some(EXPECTED_ARKHE_CBOR_C14N_1_289B_LEN as u64)
    );
    let poly_raw = hex::decode(
        poly_cbor_entry["cbor_hex"]
            .as_str()
            .expect("cbor_hex obrigatório em arkhe_cbor_c14n_1_289b"),
    )
    .expect("cbor_hex válido em arkhe_cbor_c14n_1_289b");
    assert_eq!(poly_raw, cbor_raw);
    assert_eq!(
        poly_cbor_entry["sha256"].as_str(),
        Some(EXPECTED_ARKHE_CBOR_C14N_1_289B_SHA256)
    );
    assert_eq!(
        sha256_hex_bytes(&poly_raw),
        EXPECTED_ARKHE_CBOR_C14N_1_289B_SHA256
    );

    // 6. Caso negativo fail-closed: adulteração de 1 byte deve falhar imediatamente.
    let mut tampered_ipc = ipc_entry.clone();
    let mut tampered_bytes = ipc_raw;
    tampered_bytes[EXPECTED_ARKHEIPC_153B_LEN - 1] ^= 0x01;
    tampered_ipc["raw_hex"] = json!(hex::encode(&tampered_bytes));
    assert!(
        verify_polyglot_golden_vector_entry(
            &tampered_ipc,
            EXPECTED_ARKHEIPC_153B_LEN,
            EXPECTED_ARKHEIPC_153B_SHA256,
            "arkheipc_153b:tampered",
        )
        .is_err(),
        "adulteração de 1 byte no golden vector 153B ARKHEIPC deve falhar fechado"
    );
}

#[test]
fn test_arkhe_polyglot_cbor_corpus_v0_1_integrity_and_governance() {
    use sha2::{Digest, Sha256};
    use std::collections::BTreeMap;

    let root = repo_root();
    let corpus_dir = root.join("docs/contracts/vectors/arkhe-polyglot-cbor-corpus-v0.1");
    let aos_vectors_path = root.join("docs/contracts/vectors/aos-cp-vectors-v0.1.json");
    let aos_cddl_path = root.join("docs/contracts/aos-core-v0.1.cddl");

    assert!(
        aos_vectors_path.is_file(),
        "reconciliação obrigatória: {} deve existir",
        aos_vectors_path.display()
    );
    assert!(
        aos_cddl_path.is_file(),
        "reconciliação obrigatória: {} deve existir",
        aos_cddl_path.display()
    );

    let sha256_file_hex = |path: &Path| -> String {
        let bytes =
            fs::read(path).unwrap_or_else(|err| panic!("falha ao ler {}: {err}", path.display()));
        hex::encode(Sha256::digest(&bytes))
    };

    let read_json_file = |path: &Path| -> Value {
        let raw = fs::read_to_string(path)
            .unwrap_or_else(|err| panic!("falha ao ler {}: {err}", path.display()));
        serde_json::from_str(&raw)
            .unwrap_or_else(|err| panic!("JSON inválido em {}: {err}", path.display()))
    };

    let manifest = read_json_file(&corpus_dir.join("manifest.json"));
    let error_registry = read_json_file(&corpus_dir.join("error-registry.json"));
    let traceability = read_json_file(&corpus_dir.join("traceability.json"));
    let generation_report = read_json_file(&corpus_dir.join("generation-report.json"));

    // 1. Metadados e travas de não-autorização no manifesto.
    assert_eq!(
        manifest.get("package_id").and_then(Value::as_str),
        Some("ARKHE-POLYGLOT-CBOR-CONFORMANCE-CORPUS-v0.1")
    );
    assert_eq!(
        manifest.get("status").and_then(Value::as_str),
        Some("FIXTURE_PACKAGE_DRAFT")
    );
    for lock in [
        "PARSERS_NOT_AUTHORIZED",
        "IMPLEMENTATION_NOT_AUTHORIZED",
        "TESTS_NOT_RUN",
        "HOMOLOGATION_NOT_ESTABLISHED",
        "FREEZE_NOT_AUTHORIZED",
    ] {
        assert_eq!(
            manifest
                .pointer(&format!("/governance_locks/{lock}"))
                .and_then(Value::as_bool),
            Some(true),
            "trava obrigatória `{lock}` deve permanecer ativa em manifest.json"
        );
    }

    // 2. Reconciliação criptográfica com AOS-CBOR-C14N-1 sem alterar vetores existentes.
    let actual_aos_vectors_sha256 = sha256_file_hex(&aos_vectors_path);
    let actual_aos_cddl_sha256 = sha256_file_hex(&aos_cddl_path);
    assert_eq!(
        manifest
            .pointer("/reconciliation/canonical_aos_cbor_profile")
            .and_then(Value::as_str),
        Some("AOS-CBOR-C14N-1")
    );
    assert_eq!(
        manifest
            .pointer("/reconciliation/aos_cp_vectors_sha256")
            .and_then(Value::as_str),
        Some(actual_aos_vectors_sha256.as_str()),
        "aos_cp_vectors_sha256 em manifest.json deve corresponder a docs/contracts/vectors/aos-cp-vectors-v0.1.json"
    );
    assert_eq!(
        manifest
            .pointer("/reconciliation/aos_core_cddl_sha256")
            .and_then(Value::as_str),
        Some(actual_aos_cddl_sha256.as_str()),
        "aos_core_cddl_sha256 em manifest.json deve corresponder a docs/contracts/aos-core-v0.1.cddl"
    );
    assert_eq!(
        manifest
            .pointer("/reconciliation/competing_standard_created")
            .and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        manifest
            .pointer("/reconciliation/existing_vectors_modified")
            .and_then(Value::as_bool),
        Some(false)
    );

    // 3. Contagem 15 + 19 = 34 e integridade byte a byte (hex, byte_length, sha256) das fixtures .cbor.
    assert_eq!(
        manifest.pointer("/counts/positive").and_then(Value::as_u64),
        Some(15)
    );
    assert_eq!(
        manifest.pointer("/counts/negative").and_then(Value::as_u64),
        Some(19)
    );
    assert_eq!(
        manifest.pointer("/counts/total").and_then(Value::as_u64),
        Some(34)
    );

    let fixtures = manifest
        .get("fixtures")
        .and_then(Value::as_array)
        .expect("manifest.json deve conter array `fixtures`");
    assert_eq!(
        fixtures.len(),
        34,
        "manifest.json deve listar exatamente 34 fixtures (15 positivas + 19 negativas)"
    );

    let mut positive_ids = BTreeSet::new();
    let mut negative_ids = BTreeSet::new();
    let mut manifest_rel_paths = BTreeSet::new();
    let mut manifest_neg_layers: BTreeMap<String, (String, String)> = BTreeMap::new();

    for fx in fixtures {
        let id = fx
            .get("id")
            .and_then(Value::as_str)
            .expect("fixture deve conter `id`");
        let rel_path = fx
            .get("path")
            .and_then(Value::as_str)
            .expect("fixture deve conter `path`");
        let classification = fx
            .get("classification")
            .and_then(Value::as_str)
            .expect("fixture deve conter `classification`");
        let expected_hex = fx
            .get("hex")
            .and_then(Value::as_str)
            .expect("fixture deve conter `hex`");
        let expected_len = fx
            .get("byte_length")
            .and_then(Value::as_u64)
            .expect("fixture deve conter `byte_length`") as usize;
        let expected_sha256 = fx
            .get("sha256")
            .and_then(Value::as_str)
            .expect("fixture deve conter `sha256`");
        let expected_result = fx
            .get("expected_result")
            .and_then(Value::as_str)
            .expect("fixture deve conter `expected_result`");

        assert!(
            manifest_rel_paths.insert(rel_path.to_string()),
            "caminho duplicado em manifest.json: {rel_path}"
        );

        let full_path = corpus_dir.join(rel_path);
        let raw_bytes = fs::read(&full_path).unwrap_or_else(|err| {
            panic!("fixture ausente ou ilegível {}: {err}", full_path.display())
        });
        assert_eq!(
            raw_bytes.len(),
            expected_len,
            "byte_length divergente para {id}"
        );
        assert_eq!(
            hex::encode(&raw_bytes),
            expected_hex,
            "hex divergente para {id}"
        );
        assert_eq!(
            hex::encode(Sha256::digest(&raw_bytes)),
            expected_sha256,
            "sha256 divergente para {id}"
        );

        match classification {
            "positive" => {
                assert!(
                    positive_ids.insert(id.to_string()),
                    "ID positivo duplicado: {id}"
                );
                assert_eq!(
                    expected_result, "ACCEPT",
                    "{id} deve ter expected_result=ACCEPT"
                );
                assert!(
                    fx.get("expected_error_code").is_some_and(Value::is_null),
                    "{id} positivo deve ter expected_error_code=null"
                );
                assert!(
                    fx.get("error_layer").is_some_and(Value::is_null),
                    "{id} positivo deve ter error_layer=null"
                );
            }
            "negative" => {
                assert!(
                    negative_ids.insert(id.to_string()),
                    "ID negativo duplicado: {id}"
                );
                assert_eq!(
                    expected_result, "REJECT",
                    "{id} deve ter expected_result=REJECT"
                );
                let err_code = fx
                    .get("expected_error_code")
                    .and_then(Value::as_str)
                    .expect("fixture negativa deve declarar expected_error_code");
                let err_layer = fx
                    .get("error_layer")
                    .and_then(Value::as_str)
                    .expect("fixture negativa deve declarar error_layer");
                assert!(
                    matches!(
                        err_layer,
                        "cbor_parser_syntax" | "schema_profile_validation"
                    ),
                    "error_layer inválido para {id}: {err_layer}"
                );
                manifest_neg_layers.insert(
                    id.to_string(),
                    (err_code.to_string(), err_layer.to_string()),
                );
            }
            other => panic!("classification inválida para {id}: {other}"),
        }
    }

    let expected_pos: BTreeSet<String> = (1..=15).map(|n| format!("CBOR-V{n:03}")).collect();
    let expected_neg: BTreeSet<String> = (1..=19).map(|n| format!("CBOR-N{n:03}")).collect();
    assert_eq!(
        positive_ids, expected_pos,
        "conjunto positivo deve ser exatamente CBOR-V001..V015"
    );
    assert_eq!(
        negative_ids, expected_neg,
        "conjunto negativo deve ser exatamente CBOR-N001..N019"
    );

    // Garantir ausência de arquivos .cbor órfãos em fixtures/positive e fixtures/negative.
    let mut disk_rel_paths = BTreeSet::new();
    for subdir in ["fixtures/positive", "fixtures/negative"] {
        let dir = corpus_dir.join(subdir);
        for entry in fs::read_dir(&dir)
            .unwrap_or_else(|err| panic!("falha ao listar {}: {err}", dir.display()))
        {
            let entry = entry.expect("falha ao ler entrada de diretório");
            let file_name = entry.file_name().to_string_lossy().to_string();
            disk_rel_paths.insert(format!("{subdir}/{file_name}"));
        }
    }
    assert_eq!(
        disk_rel_paths, manifest_rel_paths,
        "conjunto de arquivos .cbor em disco deve coincidir exatamente com manifest.json"
    );

    // 4. Correções normativas obrigatórias CBOR-N002 (subperfil AOS-CBOR-C14N-1) e CBOR-N018 em manifest.json, error-registry.json e traceability.json.
    assert_eq!(
        manifest
            .pointer("/normative_amendments/CBOR-N002/subprofile")
            .and_then(Value::as_str),
        Some("AOS-CBOR-C14N-1"),
        "CBOR-N002 deve ser marcado explicitamente no subperfil AOS-CBOR-C14N-1"
    );
    assert_eq!(
        manifest
            .pointer("/normative_amendments/CBOR-N002/map_key_policy")
            .and_then(Value::as_str),
        Some("int_only")
    );
    let cbor_n002_fx = fixtures
        .iter()
        .find(|fx| fx.get("id").and_then(Value::as_str) == Some("CBOR-N002"))
        .expect("CBOR-N002 deve existir no manifesto");
    assert_eq!(
        cbor_n002_fx.get("subprofile").and_then(Value::as_str),
        Some("AOS-CBOR-C14N-1")
    );
    assert_eq!(
        cbor_n002_fx.get("map_key_policy").and_then(Value::as_str),
        Some("int_only")
    );

    let flat_corpus_path = root.join("docs/contracts/vectors/arkhe-polyglot-cbor-corpus-v0.1.json");
    let flat_corpus = read_json_file(&flat_corpus_path);
    assert_eq!(
        flat_corpus
            .get("vector_id_namespace")
            .and_then(Value::as_str),
        Some("POLY-CBOR-*"),
        "JSON plano legado deve usar namespace POLY-CBOR-*"
    );
    let mut flat_ids = BTreeSet::new();
    for key in ["cbor_positive_vectors", "cbor_negative_vectors"] {
        for item in flat_corpus
            .get(key)
            .and_then(Value::as_array)
            .expect("array de vetores no JSON plano legado")
        {
            let vid = item
                .get("id")
                .and_then(Value::as_str)
                .expect("id obrigatório no JSON plano legado");
            assert!(
                vid.starts_with("POLY-CBOR-"),
                "vetor do JSON plano legado deve usar prefixo POLY-CBOR-*: {vid}"
            );
            flat_ids.insert(vid.to_string());
        }
    }
    assert!(
        positive_ids.is_disjoint(&flat_ids) && negative_ids.is_disjoint(&flat_ids),
        "namespaces de IDs entre pacote de 34 fixtures e JSON plano legado devem ser disjuntos"
    );

    let (n018_code, n018_layer) = manifest_neg_layers
        .get("CBOR-N018")
        .expect("CBOR-N018 deve existir no manifesto");
    assert_eq!(n018_code, "ERR_SCHEMA_INT_OUT_OF_RANGE");
    assert_eq!(
        n018_layer, "schema_profile_validation",
        "CBOR-N018 DEVE ser classificada como schema_profile_validation e NUNCA cbor_parser_syntax"
    );
    assert_eq!(
        manifest
            .pointer("/normative_amendments/CBOR-N018/error_layer")
            .and_then(Value::as_str),
        Some("schema_profile_validation")
    );
    assert_eq!(
        manifest
            .pointer("/normative_amendments/CBOR-N018/forbidden_error_layer")
            .and_then(Value::as_str),
        Some("cbor_parser_syntax")
    );

    let syntax_layer_ids: BTreeSet<&str> = error_registry
        .pointer("/layers/cbor_parser_syntax/fixture_ids")
        .and_then(Value::as_array)
        .expect("error-registry.json deve conter layers.cbor_parser_syntax.fixture_ids")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let schema_layer_ids: BTreeSet<&str> = error_registry
        .pointer("/layers/schema_profile_validation/fixture_ids")
        .and_then(Value::as_array)
        .expect("error-registry.json deve conter layers.schema_profile_validation.fixture_ids")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        !syntax_layer_ids.contains("CBOR-N018"),
        "CBOR-N018 não pode constar em cbor_parser_syntax no error-registry.json"
    );
    assert!(
        schema_layer_ids.contains("CBOR-N018"),
        "CBOR-N018 deve constar em schema_profile_validation no error-registry.json"
    );
    assert_eq!(
        syntax_layer_ids.len() + schema_layer_ids.len(),
        19,
        "as duas camadas em error-registry.json devem particionar todas as 19 fixtures negativas"
    );

    let mut registry_code_layers: BTreeMap<String, String> = BTreeMap::new();
    for entry in error_registry
        .get("error_codes")
        .and_then(Value::as_array)
        .expect("error-registry.json deve conter array error_codes")
    {
        let code = entry
            .get("code")
            .and_then(Value::as_str)
            .expect("error_codes[].code obrigatório");
        let layer = entry
            .get("error_layer")
            .and_then(Value::as_str)
            .expect("error_codes[].error_layer obrigatório");
        registry_code_layers.insert(code.to_string(), layer.to_string());
    }
    for (fx_id, (code, layer)) in &manifest_neg_layers {
        assert_eq!(
            registry_code_layers.get(code).map(String::as_str),
            Some(layer.as_str()),
            "error_layer de {fx_id} ({code}) deve ser consistente entre manifest.json e error-registry.json"
        );
    }

    // 5. Rastreabilidade completa das 34 fixtures e invariantes obrigatórios.
    let trace_rows = traceability
        .get("fixture_traceability")
        .and_then(Value::as_array)
        .expect("traceability.json deve conter array fixture_traceability");
    assert_eq!(
        trace_rows.len(),
        34,
        "traceability.json deve mapear todas as 34 fixtures"
    );

    let mut traced_n018 = false;
    for row in trace_rows {
        if row.get("fixture_id").and_then(Value::as_str) == Some("CBOR-N018") {
            traced_n018 = true;
            assert_eq!(
                row.get("error_layer").and_then(Value::as_str),
                Some("schema_profile_validation"),
                "CBOR-N018 em traceability.json deve ter error_layer=schema_profile_validation"
            );
            assert_eq!(
                row.get("forbidden_layer_classification")
                    .and_then(Value::as_str),
                Some("cbor_parser_syntax")
            );
        }
    }
    assert!(
        traced_n018,
        "CBOR-N018 deve estar mapeada em traceability.json"
    );

    let check_cov = |ptr: &str, expected: Vec<String>| {
        let actual: BTreeSet<String> = traceability
            .pointer(ptr)
            .and_then(Value::as_array)
            .unwrap_or_else(|| panic!("traceability.json deve conter array em {ptr}"))
            .iter()
            .filter_map(Value::as_str)
            .map(ToString::to_string)
            .collect();
        let expected_set: BTreeSet<String> = expected.into_iter().collect();
        assert_eq!(actual, expected_set, "cobertura incompleta em {ptr}");
    };
    check_cov(
        "/coverage_summary/corpus_invariants",
        (1..=7).map(|i| format!("CORPUS-I{i:02}")).collect(),
    );
    check_cov(
        "/coverage_summary/cbor_invariants",
        (1..=12).map(|i| format!("CBOR-I{i:02}")).collect(),
    );
    check_cov(
        "/coverage_summary/cbor_blockers",
        (1..=12).map(|i| format!("CBOR-B{i:02}")).collect(),
    );
    check_cov(
        "/coverage_summary/language_invariants",
        vec!["LANG-I02".to_string()],
    );

    // 6. Estado epistêmico honesto / vazio / NOT_RUN em generation-report.json.
    assert_eq!(
        generation_report.get("package_id").and_then(Value::as_str),
        Some("ARKHE-POLYGLOT-CBOR-CONFORMANCE-CORPUS-v0.1")
    );
    assert_eq!(
        generation_report.get("status").and_then(Value::as_str),
        Some("FIXTURE_PACKAGE_DRAFT")
    );
    assert_eq!(
        generation_report
            .get("execution_status")
            .and_then(Value::as_str),
        Some("NOT_RUN")
    );
    assert_eq!(
        generation_report
            .get("parsers_authorized")
            .and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        generation_report
            .get("implementation_authorized")
            .and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        generation_report
            .get("freeze_authorized")
            .and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        generation_report
            .get("homologation_status")
            .and_then(Value::as_str),
        Some("NOT_ESTABLISHED")
    );
    assert!(
        generation_report
            .get("parser_runs")
            .and_then(Value::as_array)
            .is_some_and(Vec::is_empty),
        "generation-report.json deve manter parser_runs=[] (CORPUS-I04/I07)"
    );
    assert!(
        generation_report
            .get("interop_results")
            .and_then(Value::as_array)
            .is_some_and(Vec::is_empty),
        "generation-report.json deve manter interop_results=[] (CORPUS-I04/I07)"
    );
}

const REQUIRED_POLYGLOT_LANGUAGES: &[&str] = &[
    "LANG-001", "LANG-002", "LANG-003", "LANG-004", "LANG-005", "LANG-006", "LANG-007", "LANG-008",
    "LANG-009", "LANG-010", "LANG-011", "LANG-012", "LANG-013", "LANG-014", "LANG-015",
];

const REQUIRED_POLYGLOT_LANG_INVARIANTS: &[&str] = &[
    "LANG-I01", "LANG-I02", "LANG-I03", "LANG-I04", "LANG-I05", "LANG-I06", "LANG-I07", "LANG-I08",
    "LANG-I09", "LANG-I10", "LANG-I11", "LANG-I12",
];

const REQUIRED_POLYGLOT_IPC_INVARIANTS: &[&str] = &[
    "POLY-IPC-I01",
    "POLY-IPC-I02",
    "POLY-IPC-I03",
    "POLY-IPC-I04",
    "POLY-IPC-I05",
    "POLY-IPC-I06",
    "POLY-IPC-I07",
    "POLY-IPC-I08",
    "POLY-IPC-I09",
    "POLY-IPC-I10",
    "POLY-IPC-I11",
    "POLY-IPC-I12",
];

const REQUIRED_POLYGLOT_APL_BLOCKERS: &[&str] = &[
    "APL-B01", "APL-B02", "APL-B03", "APL-B04", "APL-B05", "APL-B06", "APL-B07", "APL-B08",
    "APL-B09", "APL-B10", "APL-B11", "APL-B12", "APL-B13", "APL-B14", "APL-B15",
];

const REQUIRED_POLYGLOT_IPC_BLOCKERS: &[&str] = &[
    "IPC-B01", "IPC-B02", "IPC-B03", "IPC-B04", "IPC-B05", "IPC-B06", "IPC-B07", "IPC-B08",
    "IPC-B09", "IPC-B10", "IPC-B11", "IPC-B12", "IPC-B13", "IPC-B14", "IPC-B15",
];

const REQUIRED_POLYGLOT_APL_CONTRACTS: &[&str] = &[
    "APL-C01", "APL-C02", "APL-C03", "APL-C04", "APL-C05", "APL-C06", "APL-C07", "APL-C08",
    "APL-C09", "APL-C10", "APL-C11", "APL-C12", "APL-C13", "APL-C14", "APL-C15", "APL-C16",
    "APL-C17", "APL-C18",
];

const REQUIRED_POLYGLOT_ADVERSARIAL_SCENARIOS: &[&str] = &[
    "PL-T001", "PL-T002", "PL-T003", "PL-T004", "PL-T005", "PL-T006", "PL-T007", "PL-T008",
    "PL-T009", "PL-T010", "PL-T011", "PL-T012", "PL-T013", "PL-T014", "PL-T015", "PL-T016",
];

const REQUIRED_POLYGLOT_RECONCILED_TARGETS: &[&str] = &[
    "AOS-AUTH-001",
    "AOS-EFFECT-001",
    "AOS-RECOVERY-001",
    "AOS-IDENTITY-BINDING-001",
    "AOS-RESOURCE-001",
    "AOS-COMMUNICATION-001",
    "AOS-EVENT-001",
    "AOS-PROVENANCE-001",
    "AOS-INTENT-001",
    "AOS-UCF-ADAPTER-MANIFEST-v0.2",
    "AGI-GO-RESOURCE-GOVERNANCE-001",
];

fn validate_polyglot_f0_reconciliation_doc(content: &str) -> Result<(), String> {
    for required_marker in [
        "ARKHE-POLYGLOT-RECONCILIATION-v0.1",
        "SPECIFIED_DRAFT",
        "BASELINE_PRESERVED",
        "IMPLEMENTATION = NOT_AUTHORIZED",
        "PARSERS = NOT_AUTHORIZED",
        "FREEZE = NOT_AUTHORIZED",
        "ARKHEIPC",
        "FRAME_DIGEST",
        "ARKHE:POLYGLOT:FRAME:V1",
        "SHA-256",
        "84 bytes",
    ] {
        if !content.contains(required_marker) {
            return Err(format!(
                "documento de reconciliação poliglota F0 ausente do marcador obrigatório '{required_marker}'"
            ));
        }
    }

    for (idx, line) in content.lines().enumerate() {
        let lower = line.to_lowercase();
        let claims_forbidden_auth = line.contains("IMPLEMENTATION_AUTHORIZED")
            || line.contains("FREEZE_AUTHORIZED")
            || line.contains("IMPLEMENTATION = AUTHORIZED")
            || line.contains("FREEZE = AUTHORIZED");
        if !claims_forbidden_auth {
            continue;
        }
        if is_epistemic_prohibition_clause(&lower) || has_explicit_terminology_negation(&lower) {
            continue;
        }
        return Err(format!(
            "violação epistêmica F0 na linha {}: promoção indevida de IMPLEMENTATION/FREEZE sem negação explícita: {}",
            idx + 1,
            line.trim()
        ));
    }

    Ok(())
}

fn valid_polyglot_f0_frame_payload() -> Value {
    json!({
        "schema_version": "arkhe.polyglot.interop.f0.v0.1",
        "contract_id": "ARKHE-POLYGLOT-INTEROPERABILITY-CONTRACT-v0.1",
        "phase": "F0",
        "language_profile_id": "LANG-001",
        "apl_contract_id": "APL-C06",
        "arkheipc_header": {
            "magic": "ARKHEIPC",
            "protocol_major": 1,
            "protocol_minor": 0,
            "header_bytes": 84,
            "flags": 0,
            "payload_length": 4096,
            "message_type_id": "0102030405060708090a0b0c0d0e0f10",
            "contract_version": 1,
            "message_id": "1112131415161718191a1b1c1d1e1f20",
            "correlation_id": "2122232425262728292a2b2c2d2e2f30",
            "sequence_number": 1,
            "encoding_profile": "ARKHE-CBOR-C14N-1"
        },
        "limits": {
            "nesting_depth": 8,
            "extension_count": 2,
            "causal_parent_count": 4,
            "max_frame_payload_bytes": 16_777_216,
            "max_nesting_depth": 32,
            "max_extensions": 32,
            "max_causal_parents": 256
        },
        "frame_digest": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "implementation_status": "NOT_AUTHORIZED",
        "freeze_status": "NOT_AUTHORIZED"
    })
}

fn validate_polyglot_apl_blockers_ssot_parity(
    baseline: &Value,
    interop_contract: &Value,
) -> Result<(), String> {
    let manifest = interop_contract.get("x-aos-contract").ok_or_else(|| {
        "x-aos-contract ausente em ARKHE-POLYGLOT-INTEROPERABILITY-CONTRACT-v0.1.json".to_string()
    })?;
    let baseline_blockers = baseline
        .get("blockers")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            "campo blockers ausente em ARKHE-POLYGLOT-BASELINE-STATUS.json".to_string()
        })?;
    let contract_blockers = manifest
        .get("apl_blockers")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            "campo apl_blockers ausente em ARKHE-POLYGLOT-INTEROPERABILITY-CONTRACT-v0.1.json"
                .to_string()
        })?;

    let mut baseline_map: BTreeMap<&str, (&str, &str)> = BTreeMap::new();
    let mut baseline_ids = Vec::with_capacity(baseline_blockers.len());
    for entry in baseline_blockers {
        let id = entry
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| "entrada em baseline.blockers sem campo 'id'".to_string())?;
        let status = entry
            .get("status")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("{id}: campo 'status' ausente em baseline.blockers"))?;
        if status != "OPEN_BLOCKING" {
            return Err(format!(
                "violação SSOT em baseline.blockers[{id}]: status deve ser OPEN_BLOCKING (obtido '{status}')"
            ));
        }
        let description = entry
            .get("description")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                format!("{id}: campo 'description' ausente ou vazio em baseline.blockers")
            })?;
        if baseline_map.insert(id, (status, description)).is_some() {
            return Err(format!("id duplicado '{id}' em baseline.blockers"));
        }
        baseline_ids.push(id);
    }
    validate_id_coverage(
        "baseline.blockers",
        REQUIRED_POLYGLOT_APL_BLOCKERS,
        &baseline_ids,
    )?;

    let mut contract_map: BTreeMap<&str, (&str, &str)> = BTreeMap::new();
    let mut contract_ids = Vec::with_capacity(contract_blockers.len());
    for entry in contract_blockers {
        let id = entry
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| "entrada em x-aos-contract.apl_blockers sem campo 'id'".to_string())?;
        let status = entry.get("status").and_then(Value::as_str).ok_or_else(|| {
            format!("{id}: campo 'status' ausente em x-aos-contract.apl_blockers")
        })?;
        if status != "OPEN_BLOCKING" {
            return Err(format!(
                "violação SSOT em x-aos-contract.apl_blockers[{id}]: status deve ser OPEN_BLOCKING (obtido '{status}')"
            ));
        }
        let summary = entry
            .get("summary")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                format!("{id}: campo 'summary' ausente ou vazio em x-aos-contract.apl_blockers")
            })?;
        if contract_map.insert(id, (status, summary)).is_some() {
            return Err(format!(
                "id duplicado '{id}' em x-aos-contract.apl_blockers"
            ));
        }
        contract_ids.push(id);
    }
    validate_id_coverage(
        "x-aos-contract.apl_blockers",
        REQUIRED_POLYGLOT_APL_BLOCKERS,
        &contract_ids,
    )?;

    for blocker_id in REQUIRED_POLYGLOT_APL_BLOCKERS {
        let b_entry = baseline_map
            .get(blocker_id)
            .ok_or_else(|| format!("{blocker_id} ausente em baseline.blockers"))?;
        let c_entry = contract_map
            .get(blocker_id)
            .ok_or_else(|| format!("{blocker_id} ausente em x-aos-contract.apl_blockers"))?;
        if b_entry != c_entry {
            return Err(format!(
                "divergência SSOT em {blocker_id}: baseline={b_entry:?} != contrato={c_entry:?}"
            ));
        }
    }

    Ok(())
}

/// Valida o baseline normativo da Fase F0 de interoperabilidade poliglota (`ARKHEIPC`),
/// garantindo cobertura 1-para-1 de `APL-C01..C18`, integridade referencial para os schemas
/// existentes em `docs/contracts/`, cabeçalho fixo `ARKHEIPC` de 84 bytes com `FRAME_DIGEST`
/// SHA-256, limites `16 MiB / 32 / 32 / 256` e travas estritas `IMPLEMENTATION = NOT_AUTHORIZED`
/// e `FREEZE = NOT_AUTHORIZED`.
#[test]
fn test_polyglot_f0_baseline_reconciliation_and_epistemic_lock() {
    let root = repo_root();
    let contract_rel = "docs/contracts/ARKHE-POLYGLOT-INTEROPERABILITY-CONTRACT-v0.1.json";
    let reconciliation_rel = "docs/contracts/ARKHE-POLYGLOT-RECONCILIATION-v0.1.md";

    let schema = load_contract_schema(contract_rel);
    let reconciliation_md = fs::read_to_string(root.join(reconciliation_rel)).unwrap_or_else(|e| {
        panic!("documento normativo obrigatório '{reconciliation_rel}' ausente: {e}")
    });

    // 1. JSON Schema Draft 2020-12 e fechamento recursivo fail-closed.
    assert_eq!(
        schema.get("$schema").and_then(Value::as_str),
        Some(JSON_SCHEMA_DRAFT_2020_12),
        "contrato poliglota F0 deve declarar JSON Schema Draft 2020-12"
    );
    assert_eq!(
        schema.get("$id").and_then(Value::as_str),
        Some(
            "https://arkhe.computer/schemas/aos/v1/ARKHE-POLYGLOT-INTEROPERABILITY-CONTRACT-v0.1.json"
        ),
        "contrato poliglota F0 deve declarar $id canônico"
    );
    assert_all_object_nodes_closed(&schema, "ARKHE-POLYGLOT-INTEROPERABILITY-CONTRACT-v0.1");

    let manifest = schema
        .get("x-aos-contract")
        .expect("x-aos-contract obrigatório no contrato poliglota F0");

    // 2. Travas epistêmicas estritas da Fase F0.
    assert_eq!(manifest["phase"].as_str(), Some("F0"));
    assert_eq!(
        manifest["epistemic_status"].as_str(),
        Some("SPECIFIED_DRAFT")
    );
    assert_eq!(
        manifest["governance_locks"]["implementation_status"].as_str(),
        Some("NOT_AUTHORIZED"),
        "Fase F0 deve preservar IMPLEMENTATION = NOT_AUTHORIZED"
    );
    assert_eq!(
        manifest["governance_locks"]["parsers_status"].as_str(),
        Some("NOT_AUTHORIZED"),
        "Fase F0 deve preservar PARSERS = NOT_AUTHORIZED"
    );
    assert_eq!(
        manifest["governance_locks"]["freeze_status"].as_str(),
        Some("NOT_AUTHORIZED"),
        "Fase F0 deve preservar FREEZE = NOT_AUTHORIZED"
    );
    assert_eq!(
        manifest["governance_locks"]["implementation_marker"].as_str(),
        Some("IMPLEMENTATION = NOT_AUTHORIZED")
    );
    assert_eq!(
        manifest["governance_locks"]["parsers_marker"].as_str(),
        Some("PARSERS = NOT_AUTHORIZED")
    );
    assert_eq!(
        manifest["governance_locks"]["freeze_marker"].as_str(),
        Some("FREEZE = NOT_AUTHORIZED")
    );
    assert_eq!(
        manifest["governance_locks"]["tests_status"].as_str(),
        Some("NOT_RUN"),
        "Fase F0 deve manter tests_status = NOT_RUN para parsers não autorizados"
    );
    assert_eq!(
        manifest["governance_locks"]["tests_marker"].as_str(),
        Some("TESTS = NOT_RUN"),
        "Fase F0 deve preservar TESTS = NOT_RUN para parsers não autorizados"
    );
    assert_eq!(
        manifest["governance_locks"]["baseline_policy"].as_str(),
        Some("BASELINE_PRESERVED")
    );

    validate_polyglot_f0_reconciliation_doc(&reconciliation_md)
        .expect("documento de reconciliação F0 deve cumprir a disciplina epistêmica");

    // 3. Cobertura exata dos conjuntos normativos LANG-001..015, LANG-I01..I12,
    //    POLY-IPC-I01..I12, APL-B01..B15 e IPC-B01..B15.
    let extract_ids = |field: &str| -> Vec<&str> {
        manifest[field]
            .as_array()
            .unwrap_or_else(|| panic!("manifesto F0 deve declarar array '{field}'"))
            .iter()
            .map(|entry| {
                entry["id"]
                    .as_str()
                    .unwrap_or_else(|| panic!("entrada sem campo 'id' em '{field}'"))
            })
            .collect()
    };

    validate_id_coverage(
        "language_profiles",
        REQUIRED_POLYGLOT_LANGUAGES,
        &extract_ids("language_profiles"),
    )
    .expect("LANG-001..LANG-015 devem estar completos e sem duplicatas");
    validate_id_coverage(
        "language_invariants",
        REQUIRED_POLYGLOT_LANG_INVARIANTS,
        &extract_ids("language_invariants"),
    )
    .expect("LANG-I01..LANG-I12 devem estar completos e sem duplicatas");
    validate_id_coverage(
        "poly_ipc_invariants",
        REQUIRED_POLYGLOT_IPC_INVARIANTS,
        &extract_ids("poly_ipc_invariants"),
    )
    .expect("POLY-IPC-I01..POLY-IPC-I12 devem estar completos e sem duplicatas");
    validate_id_coverage(
        "apl_blockers",
        REQUIRED_POLYGLOT_APL_BLOCKERS,
        &extract_ids("apl_blockers"),
    )
    .expect("APL-B01..APL-B15 devem estar completos e sem duplicatas");
    validate_id_coverage(
        "ipc_blockers",
        REQUIRED_POLYGLOT_IPC_BLOCKERS,
        &extract_ids("ipc_blockers"),
    )
    .expect("IPC-B01..IPC-B15 devem estar completos e sem duplicatas");
    validate_id_coverage(
        "adversarial_scenarios",
        REQUIRED_POLYGLOT_ADVERSARIAL_SCENARIOS,
        &extract_ids("adversarial_scenarios"),
    )
    .expect("PL-T001..PL-T016 devem estar completos e sem duplicatas");

    let mut covered_lang_invariants = BTreeSet::new();
    let mut covered_ipc_invariants = BTreeSet::new();
    for scenario in manifest["adversarial_scenarios"]
        .as_array()
        .expect("array adversarial_scenarios")
    {
        let scenario_id = scenario["id"].as_str().expect("id do cenário adversarial");
        assert_eq!(
            scenario["status"].as_str(),
            Some("SPECIFIED_NOT_RUN"),
            "cenário {scenario_id} deve permanecer SPECIFIED_NOT_RUN na Fase F0"
        );
        assert_eq!(
            scenario["tests_marker"].as_str(),
            Some("TESTS = NOT_RUN"),
            "cenário {scenario_id} deve declarar TESTS = NOT_RUN na Fase F0"
        );
        let invariants = scenario["invariants"]
            .as_array()
            .unwrap_or_else(|| panic!("cenário {scenario_id} deve declarar array 'invariants'"));
        assert!(
            !invariants.is_empty(),
            "cenário {scenario_id} deve mapear ao menos um invariante LANG-I* ou POLY-IPC-I*"
        );
        for inv_val in invariants {
            let inv = inv_val
                .as_str()
                .unwrap_or_else(|| panic!("invariante não-textual em {scenario_id}"));
            if REQUIRED_POLYGLOT_LANG_INVARIANTS.contains(&inv) {
                covered_lang_invariants.insert(inv);
            } else if REQUIRED_POLYGLOT_IPC_INVARIANTS.contains(&inv) {
                covered_ipc_invariants.insert(inv);
            } else {
                panic!(
                    "cenário {scenario_id} referencia invariante desconhecido '{inv}' fora de LANG-I01..I12 / POLY-IPC-I01..I12"
                );
            }
        }
    }
    for required_lang_inv in REQUIRED_POLYGLOT_LANG_INVARIANTS {
        assert!(
            covered_lang_invariants.contains(required_lang_inv),
            "invariante '{required_lang_inv}' deve estar mapeado no catálogo PL-T001..PL-T016"
        );
    }
    for required_ipc_inv in REQUIRED_POLYGLOT_IPC_INVARIANTS {
        assert!(
            covered_ipc_invariants.contains(required_ipc_inv),
            "invariante '{required_ipc_inv}' deve estar mapeado no catálogo PL-T001..PL-T016"
        );
    }

    for field in ["apl_blockers", "ipc_blockers"] {
        for blocker in manifest[field].as_array().expect("array de bloqueios") {
            assert_eq!(
                blocker["status"].as_str(),
                Some("OPEN_BLOCKING"),
                "bloqueio {} em {field} deve permanecer OPEN_BLOCKING na Fase F0",
                blocker["id"]
            );
        }
    }

    // 4. Especificação binária ARKHEIPC: cabeçalho fixo exatamente 84 bytes + FRAME_DIGEST SHA-256 + limites.
    let ipc = &manifest["arkheipc_binary_spec"];
    assert_eq!(ipc["protocol_name"].as_str(), Some("ARKHEIPC"));
    assert_eq!(ipc["magic_ascii"].as_str(), Some("ARKHEIPC"));
    assert_eq!(ipc["endianness"].as_str(), Some("BIG_ENDIAN"));
    assert_eq!(
        ipc["header_bytes"].as_u64(),
        Some(84),
        "cabeçalho fixo ARKHEIPC deve ter exatamente 84 bytes"
    );

    let header_fields = ipc["header_fields"]
        .as_array()
        .expect("arkheipc_binary_spec.header_fields deve ser array");
    let mut expected_offset = 0u64;
    let mut total_header_bytes = 0u64;
    for field in header_fields {
        let name = field["name"].as_str().expect("nome do campo de cabeçalho");
        let offset = field["offset"]
            .as_u64()
            .expect("offset numérico do campo de cabeçalho");
        let size = field["size_bytes"]
            .as_u64()
            .expect("size_bytes numérico do campo de cabeçalho");
        assert_eq!(
            offset, expected_offset,
            "campo ARKHEIPC '{name}' deve iniciar no offset contíguo {expected_offset} (obtido {offset})"
        );
        expected_offset += size;
        total_header_bytes += size;
    }
    assert_eq!(
        total_header_bytes, 84,
        "soma dos campos do cabeçalho binário ARKHEIPC deve ser exatamente 84 bytes"
    );

    assert_eq!(ipc["frame_digest"]["name"].as_str(), Some("FRAME_DIGEST"));
    assert_eq!(ipc["frame_digest"]["algorithm"].as_str(), Some("SHA-256"));
    assert_eq!(ipc["frame_digest"]["digest_bytes"].as_u64(), Some(32));
    assert_eq!(
        ipc["frame_digest"]["placement"].as_str(),
        Some("TRAILER_32B")
    );
    assert_eq!(
        ipc["frame_digest"]["domain_separator"].as_str(),
        Some("ARKHE:POLYGLOT:FRAME:V1\0")
    );
    assert_eq!(
        ipc["frame_digest"]["domain_separator_ascii"].as_str(),
        Some("ARKHE:POLYGLOT:FRAME:V1")
    );
    assert_eq!(
        ipc["frame_digest"]["domain_separator_null_terminated"].as_str(),
        Some("ARKHE:POLYGLOT:FRAME:V1\\x00")
    );
    assert_eq!(
        ipc["frame_digest"]["domain_separator_null_terminated_hex"].as_str(),
        Some("41524b48453a504f4c59474c4f543a4652414d453a563100")
    );
    assert_eq!(
        ipc["frame_digest"]["verified_before_dispatch"].as_bool(),
        Some(true)
    );

    assert_eq!(
        ipc["limits"]["max_frame_payload_bytes"].as_u64(),
        Some(16_777_216),
        "teto de payload ARKHEIPC deve ser 16 MiB (16777216 bytes)"
    );
    assert_eq!(ipc["limits"]["max_nesting_depth"].as_u64(), Some(32));
    assert_eq!(ipc["limits"]["max_extensions"].as_u64(), Some(32));
    assert_eq!(ipc["limits"]["max_causal_parents"].as_u64(), Some(256));

    // 5. Reconciliação 1-para-1 APL-C01..C18 e integridade referencial para docs/contracts/*.schema.json.
    let matrix = manifest["reconciliation_matrix"]
        .as_array()
        .expect("reconciliation_matrix deve ser array");
    let apl_ids: Vec<&str> = matrix
        .iter()
        .map(|entry| {
            entry["apl_contract_id"]
                .as_str()
                .expect("apl_contract_id obrigatório")
        })
        .collect();
    validate_id_coverage(
        "reconciliation_matrix",
        REQUIRED_POLYGLOT_APL_CONTRACTS,
        &apl_ids,
    )
    .expect("os 18 contratos APL-C01..APL-C18 devem existir sem duplicatas");

    let mut mapped_targets = BTreeSet::new();
    let mut mapped_paths = BTreeSet::new();
    for entry in matrix {
        let apl_id = entry["apl_contract_id"].as_str().expect("apl_contract_id");
        let target_id = entry["target_contract_id"]
            .as_str()
            .expect("target_contract_id");
        let target_path = entry["target_schema_path"]
            .as_str()
            .expect("target_schema_path");
        let declared_schema_id = entry["target_schema_id"]
            .as_str()
            .expect("target_schema_id");

        assert!(
            target_path.starts_with("docs/contracts/") && target_path.ends_with(".schema.json"),
            "{apl_id}: target_schema_path '{target_path}' deve apontar para schema existente em docs/contracts/"
        );
        assert!(
            mapped_targets.insert(target_id),
            "{apl_id}: mapeamento duplicado para '{target_id}' quebra bijeção 1-para-1"
        );
        assert!(
            mapped_paths.insert(target_path),
            "{apl_id}: caminho duplicado '{target_path}' quebra bijeção 1-para-1"
        );
        assert_eq!(
            entry["reconciliation_mode"].as_str(),
            Some("REUSE_BY_IMMUTABLE_REFERENCE"),
            "{apl_id} deve reutilizar o contrato canônico por referência imutável"
        );
        assert_eq!(
            entry["baseline_mutation_permitted"].as_bool(),
            Some(false),
            "{apl_id} não pode mutar o baseline existente"
        );

        let target_schema = load_contract_schema(target_path);
        assert_eq!(
            target_schema.get("$id").and_then(Value::as_str),
            Some(declared_schema_id),
            "{apl_id}: $id divergente para '{target_path}'"
        );

        assert!(
            reconciliation_md.contains(apl_id)
                && reconciliation_md.contains(target_id)
                && reconciliation_md.contains(target_path),
            "ARKHE-POLYGLOT-RECONCILIATION-v0.1.md deve mapear {apl_id} -> {target_id} ({target_path})"
        );
    }

    for required_target in REQUIRED_POLYGLOT_RECONCILED_TARGETS {
        assert!(
            mapped_targets.contains(required_target),
            "contrato canônico obrigatório '{required_target}' ausente da matriz APL-C01..C18"
        );
    }

    // 6. Validação de payload positivo e casos negativos fail-closed contra o JSON Schema F0.
    let valid_frame = valid_polyglot_f0_frame_payload();
    validate_against_schema(&schema, &valid_frame, "ARKHE-POLYGLOT-F0:valid")
        .expect("descritor de quadro ARKHEIPC F0 válido deve passar no schema");

    let mut bad_header_size = valid_polyglot_f0_frame_payload();
    bad_header_size["arkheipc_header"]["header_bytes"] = json!(80);
    assert!(
        validate_against_schema(&schema, &bad_header_size, "ARKHE-POLYGLOT-F0:bad_header_80")
            .is_err(),
        "cabeçalho ARKHEIPC != 84 bytes deve falhar fechado"
    );

    let mut oversized_payload = valid_polyglot_f0_frame_payload();
    oversized_payload["arkheipc_header"]["payload_length"] = json!(16_777_217);
    assert!(
        validate_against_schema(
            &schema,
            &oversized_payload,
            "ARKHE-POLYGLOT-F0:payload_over_16mib",
        )
        .is_err(),
        "payload acima de 16 MiB deve falhar fechado"
    );

    let mut excessive_depth = valid_polyglot_f0_frame_payload();
    excessive_depth["limits"]["nesting_depth"] = json!(33);
    assert!(
        validate_against_schema(&schema, &excessive_depth, "ARKHE-POLYGLOT-F0:depth_33").is_err(),
        "profundidade acima de 32 deve falhar fechado"
    );

    let mut excessive_extensions = valid_polyglot_f0_frame_payload();
    excessive_extensions["limits"]["extension_count"] = json!(33);
    assert!(
        validate_against_schema(&schema, &excessive_extensions, "ARKHE-POLYGLOT-F0:ext_33")
            .is_err(),
        "mais de 32 extensões deve falhar fechado"
    );

    let mut excessive_parents = valid_polyglot_f0_frame_payload();
    excessive_parents["limits"]["causal_parent_count"] = json!(257);
    assert!(
        validate_against_schema(&schema, &excessive_parents, "ARKHE-POLYGLOT-F0:parents_257")
            .is_err(),
        "mais de 256 pais causais deve falhar fechado"
    );

    let mut forged_impl_auth = valid_polyglot_f0_frame_payload();
    forged_impl_auth["implementation_status"] = json!("AUTHORIZED");
    assert!(
        validate_against_schema(&schema, &forged_impl_auth, "ARKHE-POLYGLOT-F0:impl_auth").is_err(),
        "IMPLEMENTATION = AUTHORIZED deve ser rejeitado em modo fail-closed na Fase F0"
    );

    let mut forged_freeze_auth = valid_polyglot_f0_frame_payload();
    forged_freeze_auth["freeze_status"] = json!("AUTHORIZED");
    assert!(
        validate_against_schema(
            &schema,
            &forged_freeze_auth,
            "ARKHE-POLYGLOT-F0:freeze_auth"
        )
        .is_err(),
        "FREEZE = AUTHORIZED deve ser rejeitado em modo fail-closed na Fase F0"
    );

    let mut unknown_field = valid_polyglot_f0_frame_payload();
    unknown_field["unexpected_extension"] = json!(true);
    assert!(
        validate_against_schema(&schema, &unknown_field, "ARKHE-POLYGLOT-F0:unknown_field")
            .is_err(),
        "campo desconhecido deve ser rejeitado por additionalProperties: false"
    );

    let forged_doc_impl =
        format!("{reconciliation_md}\n- Implementação: `IMPLEMENTATION = AUTHORIZED`\n");
    assert!(
        validate_polyglot_f0_reconciliation_doc(&forged_doc_impl).is_err(),
        "documento F0 com IMPLEMENTATION = AUTHORIZED sem negação deve falhar fechado"
    );

    let forged_doc_freeze = format!("{reconciliation_md}\n- Freeze: `FREEZE = AUTHORIZED`\n");
    assert!(
        validate_polyglot_f0_reconciliation_doc(&forged_doc_freeze).is_err(),
        "documento F0 com FREEZE = AUTHORIZED sem negação deve falhar fechado"
    );

    // 7. Guarda fail-closed de scripts/generate-bindings.sh e gate CI FFI em contracts-guard.yml.
    let generate_bindings_rel = "scripts/generate-bindings.sh";
    let generate_bindings_sh = fs::read_to_string(root.join(generate_bindings_rel))
        .unwrap_or_else(|e| panic!("script obrigatório '{generate_bindings_rel}' ausente: {e}"));
    assert!(
        generate_bindings_sh.contains("set -euo pipefail"),
        "{generate_bindings_rel} deve manter `set -euo pipefail` em modo fail-closed"
    );
    assert!(
        generate_bindings_sh.contains(r#"python3 "${BINDINGS_DIR}/python/arkhe_ffi.py""#),
        "{generate_bindings_rel} deve executar a validação fail-closed de bindings/python/arkhe_ffi.py"
    );
    assert!(
        !generate_bindings_sh.contains("|| true"),
        "{generate_bindings_rel} não pode mascarar falhas com `|| true`"
    );

    let contracts_guard_rel = ".github/workflows/contracts-guard.yml";
    let contracts_guard_yml = fs::read_to_string(root.join(contracts_guard_rel))
        .unwrap_or_else(|e| panic!("workflow obrigatório '{contracts_guard_rel}' ausente: {e}"));
    for required_ci_cmd in [
        "cargo test --locked -p arkhe-ffi",
        "cargo build --locked -p arkhe-ffi",
        "python3 -O bindings/python/arkhe_ffi.py",
    ] {
        assert!(
            contracts_guard_yml.contains(required_ci_cmd),
            "{contracts_guard_rel} deve conter o portão fail-closed `{required_ci_cmd}`"
        );
    }

    // 8. Guarda consumidora SSOT fail-closed dos 15 pares (id, status, summary/description)
    //    de APL-B01..APL-B15 entre ARKHE-POLYGLOT-BASELINE-STATUS.json e
    //    ARKHE-POLYGLOT-INTEROPERABILITY-CONTRACT-v0.1.json (status estrito OPEN_BLOCKING).
    let baseline_rel = "docs/contracts/ARKHE-POLYGLOT-BASELINE-STATUS.json";
    let baseline_status: Value = serde_json::from_str(
        &fs::read_to_string(root.join(baseline_rel))
            .unwrap_or_else(|e| panic!("manifesto SSOT obrigatório '{baseline_rel}' ausente: {e}")),
    )
    .expect("docs/contracts/ARKHE-POLYGLOT-BASELINE-STATUS.json deve ser JSON válido");

    validate_polyglot_apl_blockers_ssot_parity(&baseline_status, &schema)
        .unwrap_or_else(|err| panic!("paridade SSOT APL-B01..APL-B15 falhou: {err}"));

    // Negativo SSOT 1: mutar definição de APL-B04 no baseline deve falhar explicitamente.
    let mut mutated_b04_baseline = baseline_status.clone();
    mutated_b04_baseline["blockers"][3]["description"] = json!(
        "Estabilização da fronteira C-ABI em arkhe-ffi com verificação obrigatória de segurança de memória (ASan/UBSan/Miri)."
    );
    let err_b04_baseline =
        validate_polyglot_apl_blockers_ssot_parity(&mutated_b04_baseline, &schema)
            .expect_err("divergência de definição em APL-B04 no baseline deve falhar fechado");
    assert!(
        err_b04_baseline.contains("APL-B04"),
        "erro deve identificar APL-B04 (obtido: {err_b04_baseline})"
    );

    // Negativo SSOT 2: mutar definição de APL-B04 no contrato de interoperabilidade deve falhar.
    let mut mutated_b04_contract = schema.clone();
    mutated_b04_contract["x-aos-contract"]["apl_blockers"][3]["summary"] =
        json!("Definição divergente para APL-B04 no contrato.");
    let err_b04_contract =
        validate_polyglot_apl_blockers_ssot_parity(&baseline_status, &mutated_b04_contract)
            .expect_err("divergência de definição em APL-B04 no contrato deve falhar fechado");
    assert!(
        err_b04_contract.contains("APL-B04"),
        "erro deve identificar APL-B04 (obtido: {err_b04_contract})"
    );

    // Negativo SSOT 3: regressão de status OPEN_BLOCKING -> OPEN no baseline deve falhar.
    let mut open_status_baseline = baseline_status.clone();
    open_status_baseline["blockers"][3]["status"] = json!("OPEN");
    let err_open_baseline =
        validate_polyglot_apl_blockers_ssot_parity(&open_status_baseline, &schema)
            .expect_err("regressão de status OPEN vs OPEN_BLOCKING no baseline deve falhar");
    assert!(
        err_open_baseline.contains("OPEN_BLOCKING"),
        "erro deve exigir OPEN_BLOCKING (obtido: {err_open_baseline})"
    );

    // Negativo SSOT 4: regressão de status OPEN_BLOCKING -> OPEN no contrato deve falhar.
    let mut open_status_contract = schema.clone();
    open_status_contract["x-aos-contract"]["apl_blockers"][3]["status"] = json!("OPEN");
    let err_open_contract =
        validate_polyglot_apl_blockers_ssot_parity(&baseline_status, &open_status_contract)
            .expect_err("regressão de status OPEN vs OPEN_BLOCKING no contrato deve falhar");
    assert!(
        err_open_contract.contains("OPEN_BLOCKING"),
        "erro deve exigir OPEN_BLOCKING (obtido: {err_open_contract})"
    );

    // Negativo SSOT 5: regressão simultânea OPEN_BLOCKING -> OPEN em ambos os arquivos deve falhar.
    let err_open_both =
        validate_polyglot_apl_blockers_ssot_parity(&open_status_baseline, &open_status_contract)
            .expect_err("regressão simultânea para OPEN em ambos os SSOTs deve falhar fechado");
    assert!(
        err_open_both.contains("OPEN_BLOCKING"),
        "erro deve exigir OPEN_BLOCKING mesmo quando ambos divergem juntos (obtido: {err_open_both})"
    );
}

// ============================================================================
// ARKHE-OS-KERNEL-BOOT-ATTESTATION-JSON-SCHEMA-v0.1 (loop dHi93Ie89Sc)
// ============================================================================

const BJS_SCHEMA_REL_PATH: &str = "docs/contracts/arkhe-os-kernel-boot-attestation.schema.json";
const BJS_FIXTURES_REL_PATH: &str =
    "docs/contracts/fixtures/arkhe-os-kernel-boot-attestation-fixtures-v0.1.json";
const BJS_CANONICAL_SCHEMA_ID: &str = "urn:arkhe:os:kernel:boot-attestation:json-schema:0.1.0";

const BJS_REQUIRED_STATE_BOOLS: &[&str] = &[
    "JSON_SCHEMA_DRAFT_SPECIFIED",
    "DRAFT_2020_12_DECLARED",
    "STRUCTURAL_VALIDATION_RULES_SPECIFIED",
    "CLOSED_OBJECTS_SPECIFIED",
    "RESOURCE_LIMITS_SPECIFIED",
    "POSITIVE_FIXTURES_SPECIFIED",
    "NEGATIVE_FIXTURES_SPECIFIED",
];

const BJS_REQUIRED_PROHIBITION_BOOLS: &[&str] = &[
    "CRYPTOGRAPHIC_VALIDATION_NOT_INCLUDED",
    "SEMANTIC_VALIDATION_NOT_IMPLEMENTED",
    "HARDWARE_NOT_SELECTED",
    "PCR_SELECTION_NOT_AUTHORIZED",
    "PRODUCTION_CONFIG_NOT_AUTHORIZED",
    "OPERATIONAL_BUILD_NOT_AUTHORIZED",
    "IMPLEMENTATION_NOT_AUTHORIZED",
    "FREEZE_NOT_AUTHORIZED",
];

const BJS_FORBIDDEN_CLAIMS: &[&str] = &["RUNTIME_INTEGRITY", "SYSTEM_SECURE"];

const BJS_ORACLE_STRUCTURAL_CATEGORIES: &[&str] = &[
    "SCHEMA_PASS",
    "SCHEMA_REQUIRED_FIELD_MISSING",
    "SCHEMA_ADDITIONAL_PROPERTY_ERROR",
    "SCHEMA_TYPE_ERROR",
    "SCHEMA_ENUM_CONST_ERROR",
    "SCHEMA_RESOURCE_LIMIT_ERROR",
    "SCHEMA_FORMAT_PATTERN_ERROR",
    "SCHEMA_ONEOF_DISCRIMINATION_ERROR",
    "SCHEMA_CONDITIONAL_ERROR",
];

const BJS_ORACLE_EXTERNAL_CATEGORIES: &[&str] =
    &["SEMANTIC_ERROR", "CRYPTOGRAPHIC_ERROR", "POLICY_ERROR"];

#[derive(Debug, Clone)]
struct BjsSchemaViolation {
    classification: &'static str,
    detail: String,
}

fn bjs_is_strict_semver(value: &str) -> bool {
    let (core_and_pre, build) = match value.split_once('+') {
        Some((left, right)) => {
            if right.is_empty()
                || right.split('.').any(|part| {
                    part.is_empty() || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
            {
                return false;
            }
            (left, Some(right))
        }
        None => (value, None),
    };
    let _ = build;
    let (core, pre) = match core_and_pre.split_once('-') {
        Some((left, right)) => {
            if right.is_empty()
                || right.split('.').any(|part| {
                    part.is_empty() || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
            {
                return false;
            }
            (left, Some(right))
        }
        None => (core_and_pre, None),
    };
    let _ = pre;
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3 {
        return false;
    }
    parts.into_iter().all(|num| {
        !num.is_empty()
            && num.bytes().all(|b| b.is_ascii_digit())
            && (num.len() == 1 || !num.starts_with('0'))
    })
}

fn bjs_matches_pattern(pattern: &str, value: &str) -> Result<bool, String> {
    match pattern {
        r"^[A-Za-z0-9._:-]+$" => Ok(!value.is_empty()
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))),
        r"^[A-Za-z0-9._-]+$" => Ok(!value.is_empty()
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))),
        r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$" => {
            Ok(bjs_is_strict_semver(value))
        }
        r"^[A-Za-z0-9+/=_-]+$" => Ok(!value.is_empty()
            && value.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'_' | b'-')
            })),
        r"^ABSTRACT_SLOT_[A-Z0-9_]+$" => {
            Ok(value.strip_prefix("ABSTRACT_SLOT_").is_some_and(|rest| {
                !rest.is_empty()
                    && rest
                        .bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
            }))
        }
        r"^ALG_REF_[A-Z0-9_]+$" => Ok(value.strip_prefix("ALG_REF_").is_some_and(|rest| {
            !rest.is_empty()
                && rest
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        })),
        r"^QUOTE_FMT_[A-Z0-9_]+$" => Ok(value.strip_prefix("QUOTE_FMT_").is_some_and(|rest| {
            !rest.is_empty()
                && rest
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        })),
        r"^[0-9a-f]+$" => Ok(!value.is_empty()
            && value
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))),
        r"^([0-9a-f]{2})+$" => Ok(!value.is_empty()
            && value.len().is_multiple_of(2)
            && value
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))),
        r"^[A-Z0-9_]+$" => Ok(!value.is_empty()
            && value
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')),
        r"^[A-Z0-9_-]+$" => Ok(!value.is_empty()
            && value
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'))),
        other => Err(format!(
            "padrão regex não suportado pelo validador BJS fail-closed: '{other}'"
        )),
    }
}

fn bjs_resolve_local_ref<'a>(root_schema: &'a Value, ref_str: &str) -> Result<&'a Value, String> {
    let def_name = ref_str
        .strip_prefix("#/$defs/")
        .ok_or_else(|| format!("$ref fora de #/$defs/ não autorizado: '{ref_str}'"))?;
    root_schema
        .get("$defs")
        .and_then(Value::as_object)
        .and_then(|defs| defs.get(def_name))
        .ok_or_else(|| format!("$ref não resolvido em $defs: '{ref_str}'"))
}

fn bjs_validate_structural(
    root_schema: &Value,
    node: &Value,
    instance: &Value,
    path: &str,
) -> Result<(), BjsSchemaViolation> {
    let schema_obj = node.as_object().ok_or_else(|| BjsSchemaViolation {
        classification: "SCHEMA_TYPE_ERROR",
        detail: format!("{path}: nó de schema deve ser objeto JSON"),
    })?;

    if let Some(ref_str) = schema_obj.get("$ref").and_then(Value::as_str) {
        let target =
            bjs_resolve_local_ref(root_schema, ref_str).map_err(|detail| BjsSchemaViolation {
                classification: "SCHEMA_ONEOF_DISCRIMINATION_ERROR",
                detail,
            })?;
        bjs_validate_structural(root_schema, target, instance, path)?;
    }

    if let Some(one_of) = schema_obj.get("oneOf").and_then(Value::as_array) {
        let mut matches = 0usize;
        let mut details = Vec::new();
        for branch in one_of {
            match bjs_validate_structural(root_schema, branch, instance, path) {
                Ok(()) => matches += 1,
                Err(err) => details.push(err.detail),
            }
        }
        if matches != 1 {
            return Err(BjsSchemaViolation {
                classification: "SCHEMA_ONEOF_DISCRIMINATION_ERROR",
                detail: format!(
                    "{path}: oneOf violado (correspondências={matches}; erros={})",
                    details.join(" | ")
                ),
            });
        }
    }

    if let Some(all_of) = schema_obj.get("allOf").and_then(Value::as_array) {
        for (idx, branch) in all_of.iter().enumerate() {
            bjs_validate_structural(
                root_schema,
                branch,
                instance,
                &format!("{path}.allOf[{idx}]"),
            )?;
        }
    }

    if let Some(if_schema) = schema_obj.get("if") {
        if bjs_validate_structural(root_schema, if_schema, instance, &format!("{path}.if")).is_ok()
        {
            if let Some(then_schema) = schema_obj.get("then") {
                bjs_validate_structural(
                    root_schema,
                    then_schema,
                    instance,
                    &format!("{path}.then"),
                )
                .map_err(|err| BjsSchemaViolation {
                    classification: "SCHEMA_CONDITIONAL_ERROR",
                    detail: format!("{path}.then violado: {}", err.detail),
                })?;
            }
        } else if let Some(else_schema) = schema_obj.get("else") {
            bjs_validate_structural(root_schema, else_schema, instance, &format!("{path}.else"))
                .map_err(|err| BjsSchemaViolation {
                    classification: "SCHEMA_CONDITIONAL_ERROR",
                    detail: format!("{path}.else violado: {}", err.detail),
                })?;
        }
    }

    if let Some(expected_const) = schema_obj.get("const") {
        if instance != expected_const {
            return Err(BjsSchemaViolation {
                classification: "SCHEMA_ENUM_CONST_ERROR",
                detail: format!("{path}: esperado const={expected_const}, recebido={instance}"),
            });
        }
    }

    if let Some(enum_values) = schema_obj.get("enum").and_then(Value::as_array) {
        if !enum_values.iter().any(|v| v == instance) {
            return Err(BjsSchemaViolation {
                classification: "SCHEMA_ENUM_CONST_ERROR",
                detail: format!("{path}: valor {instance} fora do enum permitido"),
            });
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
                return Err(BjsSchemaViolation {
                    classification: "SCHEMA_TYPE_ERROR",
                    detail: format!("{path}: tipo de schema não suportado '{other}'"),
                });
            }
        };
        if !type_ok {
            return Err(BjsSchemaViolation {
                classification: "SCHEMA_TYPE_ERROR",
                detail: format!("{path}: esperado tipo '{expected_type}', recebido {instance}"),
            });
        }
    }

    if let Some(s) = instance.as_str() {
        let char_len = s.chars().count() as u64;
        if let Some(min_len) = schema_obj.get("minLength").and_then(Value::as_u64) {
            if char_len < min_len {
                return Err(BjsSchemaViolation {
                    classification: "SCHEMA_RESOURCE_LIMIT_ERROR",
                    detail: format!("{path}: comprimento {char_len} menor que minLength={min_len}"),
                });
            }
        }
        if let Some(max_len) = schema_obj.get("maxLength").and_then(Value::as_u64) {
            if char_len > max_len {
                return Err(BjsSchemaViolation {
                    classification: "SCHEMA_RESOURCE_LIMIT_ERROR",
                    detail: format!("{path}: comprimento {char_len} maior que maxLength={max_len}"),
                });
            }
        }
        if let Some(pattern) = schema_obj.get("pattern").and_then(Value::as_str) {
            let matched = bjs_matches_pattern(pattern, s).map_err(|detail| BjsSchemaViolation {
                classification: "SCHEMA_FORMAT_PATTERN_ERROR",
                detail,
            })?;
            if !matched {
                return Err(BjsSchemaViolation {
                    classification: "SCHEMA_FORMAT_PATTERN_ERROR",
                    detail: format!("{path}: string '{s}' não casa com pattern '{pattern}'"),
                });
            }
        }
    }

    if let Some(n) = instance.as_i64() {
        if let Some(min) = schema_obj.get("minimum").and_then(Value::as_i64) {
            if n < min {
                return Err(BjsSchemaViolation {
                    classification: "SCHEMA_RESOURCE_LIMIT_ERROR",
                    detail: format!("{path}: inteiro {n} menor que minimum={min}"),
                });
            }
        }
        if let Some(max) = schema_obj.get("maximum").and_then(Value::as_i64) {
            if n > max {
                return Err(BjsSchemaViolation {
                    classification: "SCHEMA_RESOURCE_LIMIT_ERROR",
                    detail: format!("{path}: inteiro {n} maior que maximum={max}"),
                });
            }
        }
    } else if let Some(n) = instance.as_u64() {
        if let Some(min) = schema_obj.get("minimum").and_then(Value::as_u64) {
            if n < min {
                return Err(BjsSchemaViolation {
                    classification: "SCHEMA_RESOURCE_LIMIT_ERROR",
                    detail: format!("{path}: inteiro {n} menor que minimum={min}"),
                });
            }
        }
        if let Some(max) = schema_obj.get("maximum").and_then(Value::as_u64) {
            if n > max {
                return Err(BjsSchemaViolation {
                    classification: "SCHEMA_RESOURCE_LIMIT_ERROR",
                    detail: format!("{path}: inteiro {n} maior que maximum={max}"),
                });
            }
        }
    }

    if let Some(arr) = instance.as_array() {
        if let Some(min_items) = schema_obj.get("minItems").and_then(Value::as_u64) {
            if (arr.len() as u64) < min_items {
                return Err(BjsSchemaViolation {
                    classification: "SCHEMA_RESOURCE_LIMIT_ERROR",
                    detail: format!(
                        "{path}: array com {} itens menor que minItems={min_items}",
                        arr.len()
                    ),
                });
            }
        }
        if let Some(max_items) = schema_obj.get("maxItems").and_then(Value::as_u64) {
            if (arr.len() as u64) > max_items {
                return Err(BjsSchemaViolation {
                    classification: "SCHEMA_RESOURCE_LIMIT_ERROR",
                    detail: format!(
                        "{path}: array com {} itens maior que maxItems={max_items}",
                        arr.len()
                    ),
                });
            }
        }
        if schema_obj.get("uniqueItems").and_then(Value::as_bool) == Some(true) {
            for i in 0..arr.len() {
                for j in (i + 1)..arr.len() {
                    if arr[i] == arr[j] {
                        return Err(BjsSchemaViolation {
                            classification: "SCHEMA_RESOURCE_LIMIT_ERROR",
                            detail: format!("{path}: item duplicado viola uniqueItems=true"),
                        });
                    }
                }
            }
        }
        if let Some(item_schema) = schema_obj.get("items") {
            for (idx, item) in arr.iter().enumerate() {
                bjs_validate_structural(root_schema, item_schema, item, &format!("{path}[{idx}]"))?;
            }
        }
    }

    if let Some(obj) = instance.as_object() {
        if let Some(required) = schema_obj.get("required").and_then(Value::as_array) {
            for req in required {
                let req_key = req.as_str().ok_or_else(|| BjsSchemaViolation {
                    classification: "SCHEMA_REQUIRED_FIELD_MISSING",
                    detail: format!("{path}: entrada inválida em required"),
                })?;
                if !obj.contains_key(req_key) {
                    return Err(BjsSchemaViolation {
                        classification: "SCHEMA_REQUIRED_FIELD_MISSING",
                        detail: format!("{path}: campo obrigatório ausente '{req_key}'"),
                    });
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
                    return Err(BjsSchemaViolation {
                        classification: "SCHEMA_ADDITIONAL_PROPERTY_ERROR",
                        detail: format!(
                            "{path}: propriedade adicional '{key}' rejeitada por additionalProperties: false"
                        ),
                    });
                }
            }
        }
        if let Some(props) = props {
            for (key, prop_schema) in props {
                if let Some(val) = obj.get(key) {
                    bjs_validate_structural(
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

fn bjs_assert_no_forbidden_claims_in_allowed_values(node: &Value, path: &str) {
    match node {
        Value::Object(map) => {
            if let Some(c) = map.get("const").and_then(Value::as_str) {
                assert!(
                    !BJS_FORBIDDEN_CLAIMS.contains(&c),
                    "{path}: claim proibido '{c}' encontrado em const permitido (BJS-I08)"
                );
            }
            if let Some(arr) = map.get("enum").and_then(Value::as_array) {
                for item in arr {
                    if let Some(s) = item.as_str() {
                        assert!(
                            !BJS_FORBIDDEN_CLAIMS.contains(&s),
                            "{path}: claim proibido '{s}' encontrado em enum permitido (BJS-I08)"
                        );
                    }
                }
            }
            for (k, v) in map {
                bjs_assert_no_forbidden_claims_in_allowed_values(v, &format!("{path}.{k}"));
            }
        }
        Value::Array(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                bjs_assert_no_forbidden_claims_in_allowed_values(item, &format!("{path}[{idx}]"));
            }
        }
        _ => {}
    }
}

fn bjs_assert_no_forbidden_claims_in_payload(node: &Value, path: &str) {
    match node {
        Value::String(s) => {
            assert!(
                !BJS_FORBIDDEN_CLAIMS.contains(&s.as_str()),
                "{path}: claim proibido '{s}' não pode aparecer em payload de fixture (BJS-I08)"
            );
        }
        Value::Array(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                bjs_assert_no_forbidden_claims_in_payload(item, &format!("{path}[{idx}]"));
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                bjs_assert_no_forbidden_claims_in_payload(v, &format!("{path}.{k}"));
            }
        }
        _ => {}
    }
}

/// Contrato normativo `ARKHE-OS-KERNEL-BOOT-ATTESTATION-JSON-SCHEMA-v0.1` (`v0.1.0`, loop `dHi93Ie89Sc`):
/// teste consumidor fail-closed que valida Draft 2020-12, `$id` URN canônico, exatamente 7 `$defs`
/// acopladas 1-para-1 ao `oneOf` da raiz, fechamento recursivo `additionalProperties: false`,
/// invariantes `BJS-I01..BJS-I10`, limites de recursos, estados normativos, proibições explícitas,
/// bloqueio de `RUNTIME_INTEGRITY`/`SYSTEM_SECURE`, 7 fixtures positivas, 10 fixtures negativas
/// (`NEG-001..NEG-010`), oracle de classificação, 15 verificações semânticas externas
/// (`BJS-SEM-001..BJS-SEM-015`) e regra normativa fail-closed para `BOOT_INTEGRITY_VERIFIED`.
#[test]
fn test_kernel_boot_attestation_json_schema_v0_1_contract() {
    let schema = load_contract_schema(BJS_SCHEMA_REL_PATH);
    let fixtures = load_contract_schema(BJS_FIXTURES_REL_PATH);

    // 1. $schema Draft 2020-12 e $id URN canônico (BJS-I01).
    assert_eq!(
        schema.get("$schema").and_then(Value::as_str),
        Some(JSON_SCHEMA_DRAFT_2020_12),
        "schema deve declarar JSON Schema Draft 2020-12 (BJS-I01)"
    );
    assert_eq!(
        schema.get("$id").and_then(Value::as_str),
        Some(BJS_CANONICAL_SCHEMA_ID),
        "schema deve declarar $id canônico '{BJS_CANONICAL_SCHEMA_ID}' (BJS-I01)"
    );
    assert_eq!(
        fixtures.get("target_schema_id").and_then(Value::as_str),
        Some(BJS_CANONICAL_SCHEMA_ID)
    );
    assert_eq!(
        fixtures.get("json_schema_draft").and_then(Value::as_str),
        Some(JSON_SCHEMA_DRAFT_2020_12)
    );

    // 2. Exatamente 7 definições principais em $defs e oneOf 1-para-1 na raiz (BJS-I02).
    let defs = schema
        .get("$defs")
        .and_then(Value::as_object)
        .expect("$defs deve ser um objeto JSON no schema");
    assert_eq!(
        defs.len(),
        7,
        "PRIMARY_DEFINITIONS_COUNT deve ser exatamente 7 em $defs (BJS-I02)"
    );

    let root_one_of = schema
        .get("oneOf")
        .and_then(Value::as_array)
        .expect("oneOf deve estar presente na raiz do schema (BJS-I02)");
    assert_eq!(
        root_one_of.len(),
        7,
        "oneOf na raiz deve referenciar exatamente as 7 definições principais (BJS-I02)"
    );

    let def_names: BTreeSet<&str> = defs.keys().map(String::as_str).collect();
    let mut one_of_targets: BTreeSet<&str> = BTreeSet::new();
    for (idx, branch) in root_one_of.iter().enumerate() {
        let ref_str = branch
            .get("$ref")
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("oneOf[{idx}] deve conter $ref para #/$defs/<Def>"));
        let target = ref_str
            .strip_prefix("#/$defs/")
            .unwrap_or_else(|| panic!("oneOf[{idx}].$ref inválido: '{ref_str}'"));
        assert!(
            defs.contains_key(target),
            "oneOf[{idx}].$ref aponta para definição inexistente '{target}'"
        );
        assert!(
            one_of_targets.insert(target),
            "oneOf na raiz contém referência duplicada para '{target}'"
        );
    }
    assert_eq!(
        def_names, one_of_targets,
        "oneOf na raiz deve cobrir bijetivamente todas as 7 definições de $defs"
    );

    // 3. Fechamento recursivo additionalProperties: false em todas as definições (BJS-I03).
    for (def_name, def_schema) in defs {
        assert_all_object_nodes_closed(def_schema, &format!("$defs.{def_name}"));
    }

    // 4. Invariantes BJS-I01..BJS-I10 e limites de recursos (BJS-I04).
    let invariants = schema
        .pointer("/x-arkhe-contract/invariants")
        .and_then(Value::as_object)
        .expect("x-arkhe-contract.invariants deve existir");
    assert_eq!(
        invariants.len(),
        10,
        "devem existir exatamente 10 invariantes BJS-I01..BJS-I10"
    );
    for idx in 1..=10 {
        let key = format!("BJS-I{idx:02}");
        let desc = invariants
            .get(&key)
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("invariante obrigatório ausente: {key}"));
        assert!(
            !desc.trim().is_empty(),
            "invariante {key} não pode estar vazio"
        );
    }

    let limits = schema
        .pointer("/x-arkhe-contract/resource_limits")
        .and_then(Value::as_object)
        .expect("x-arkhe-contract.resource_limits deve existir (BJS-I04)");
    assert!(
        limits.len() >= 8,
        "resource_limits deve declarar limites explícitos de comprimento, contagem e faixa"
    );
    for (k, v) in limits {
        assert!(
            v.as_u64().is_some_and(|n| n > 0),
            "limite de recurso '{k}' deve ser inteiro positivo"
        );
    }

    // 5. Estado normativo obrigatório e proibições explícitas no schema e nas fixtures.
    for (label, state_ptr, prohib_ptr, doc) in [
        (
            "schema",
            "/x-arkhe-contract/normative_state",
            "/x-arkhe-contract/prohibitions",
            &schema,
        ),
        (
            "fixtures",
            "/normative_state",
            "/explicit_prohibitions",
            &fixtures,
        ),
    ] {
        let state = doc
            .pointer(state_ptr)
            .and_then(Value::as_object)
            .unwrap_or_else(|| panic!("{label}: objeto de estado normativo ausente ({state_ptr})"));
        assert_eq!(
            state
                .get("PRIMARY_DEFINITIONS_COUNT")
                .and_then(Value::as_u64),
            Some(7),
            "{label}: PRIMARY_DEFINITIONS_COUNT deve ser 7"
        );
        for flag in BJS_REQUIRED_STATE_BOOLS {
            assert_eq!(
                state.get(*flag).and_then(Value::as_bool),
                Some(true),
                "{label}: marcador normativo obrigatório '{flag}' deve ser true"
            );
        }

        let prohib = doc
            .pointer(prohib_ptr)
            .and_then(Value::as_object)
            .unwrap_or_else(|| panic!("{label}: objeto de proibições ausente ({prohib_ptr})"));
        assert_eq!(
            prohib.get("CDDL_PROTOBUF").and_then(Value::as_str),
            Some("NOT_GENERATED"),
            "{label}: CDDL_PROTOBUF deve ser NOT_GENERATED"
        );
        for flag in BJS_REQUIRED_PROHIBITION_BOOLS {
            assert_eq!(
                prohib.get(*flag).and_then(Value::as_bool),
                Some(true),
                "{label}: proibição fail-closed '{flag}' deve ser true"
            );
        }
        let forbidden: BTreeSet<&str> = prohib
            .get("forbidden_claims")
            .and_then(Value::as_array)
            .expect("forbidden_claims deve existir")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        for claim in BJS_FORBIDDEN_CLAIMS {
            assert!(
                forbidden.contains(claim),
                "{label}: forbidden_claims deve listar '{claim}' (BJS-I08)"
            );
        }
    }

    // 6. Proibição de RUNTIME_INTEGRITY e SYSTEM_SECURE como claims/estados permitidos (BJS-I08).
    bjs_assert_no_forbidden_claims_in_allowed_values(&schema["$defs"], "$defs");

    // 7. Oracle de classificação (categorias estruturais + externas reservadas).
    let structural_cats: Vec<&str> = fixtures
        .pointer("/classification_oracle/structural_categories")
        .and_then(Value::as_array)
        .expect("classification_oracle.structural_categories ausente")
        .iter()
        .map(|entry| {
            entry
                .get("code")
                .and_then(Value::as_str)
                .expect("categoria estrutural sem campo code")
        })
        .collect();
    assert_eq!(
        structural_cats,
        BJS_ORACLE_STRUCTURAL_CATEGORIES,
        "classification_oracle.structural_categories deve cobrir SCHEMA_PASS..SCHEMA_CONDITIONAL_ERROR"
    );

    let external_cats_arr = fixtures
        .pointer("/classification_oracle/external_reserved_categories")
        .and_then(Value::as_array)
        .expect("classification_oracle.external_reserved_categories ausente");
    let external_cats: BTreeSet<&str> = external_cats_arr
        .iter()
        .map(|entry| {
            assert_eq!(
                entry
                    .get("implemented_in_json_schema")
                    .and_then(Value::as_bool),
                Some(false),
                "categoria externa reservada nunca pode ser marcada como implementada no JSON Schema"
            );
            entry
                .get("code")
                .and_then(Value::as_str)
                .expect("categoria externa sem campo code")
        })
        .collect();
    let expected_external_cats: BTreeSet<&str> =
        BJS_ORACLE_EXTERNAL_CATEGORIES.iter().copied().collect();
    assert_eq!(
        external_cats, expected_external_cats,
        "classification_oracle deve reservar SEMANTIC_ERROR, CRYPTOGRAPHIC_ERROR e POLICY_ERROR"
    );

    // 8. Regra normativa para BOOT_INTEGRITY_VERIFIED (BJS-I09).
    let biv_rule = fixtures
        .get("boot_integrity_verified_rule")
        .and_then(Value::as_object)
        .expect("boot_integrity_verified_rule ausente nas fixtures");
    assert_eq!(
        biv_rule.get("target_state").and_then(Value::as_str),
        Some("BOOT_INTEGRITY_VERIFIED")
    );
    assert_eq!(
        biv_rule
            .get("schema_pass_alone_authorizes")
            .and_then(Value::as_bool),
        Some(false),
        "SCHEMA_PASS isoladamente nunca pode autorizar BOOT_INTEGRITY_VERIFIED (BJS-I09)"
    );
    let biv_stmt = biv_rule
        .get("normative_statement")
        .and_then(Value::as_str)
        .unwrap_or("");
    assert!(
        biv_stmt.contains("SCHEMA_PASS")
            && biv_stmt.contains("BOOT_INTEGRITY_VERIFIED")
            && biv_stmt.contains("BJS-SEM-001..BJS-SEM-015"),
        "normative_statement de BOOT_INTEGRITY_VERIFIED deve explicitar SCHEMA_PASS e BJS-SEM-001..BJS-SEM-015"
    );

    // 9. Mapeamento das 15 verificações semânticas externas (BJS-SEM-001..BJS-SEM-015).
    let sem_checks = fixtures
        .get("external_semantic_checks")
        .and_then(Value::as_array)
        .expect("external_semantic_checks ausente nas fixtures");
    assert_eq!(
        sem_checks.len(),
        15,
        "devem existir exatamente 15 verificações semânticas externas (BJS-SEM-001..BJS-SEM-015)"
    );
    for (idx, check) in sem_checks.iter().enumerate() {
        let expected_id = format!("BJS-SEM-{:03}", idx + 1);
        assert_eq!(
            check.get("id").and_then(Value::as_str),
            Some(expected_id.as_str()),
            "verificação semântica fora de ordem ou ausente: esperado {expected_id}"
        );
        assert_eq!(
            check
                .get("implemented_in_json_schema")
                .and_then(Value::as_bool),
            Some(false),
            "{expected_id} deve declarar implemented_in_json_schema: false (BJS-I06)"
        );
        let ext_cat = check
            .get("external_category")
            .and_then(Value::as_str)
            .unwrap_or("");
        assert!(
            expected_external_cats.contains(ext_cat),
            "{expected_id} deve mapear para SEMANTIC_ERROR, CRYPTOGRAPHIC_ERROR ou POLICY_ERROR"
        );
    }

    // 10. Validação estrutural das 7 fixtures positivas (POS-001..POS-007), cobrindo 1-para-1 as 7 $defs.
    let pos_fixtures = fixtures
        .get("positive_fixtures")
        .and_then(Value::as_array)
        .expect("positive_fixtures ausente");
    assert_eq!(
        pos_fixtures.len(),
        7,
        "devem existir exatamente 7 fixtures positivas ilustrativas"
    );
    let mut covered_defs: BTreeSet<&str> = BTreeSet::new();
    for (idx, fx) in pos_fixtures.iter().enumerate() {
        let expected_id = format!("POS-{:03}", idx + 1);
        assert_eq!(
            fx.get("fixture_id").and_then(Value::as_str),
            Some(expected_id.as_str())
        );
        assert_eq!(
            fx.get("expected_valid").and_then(Value::as_bool),
            Some(true)
        );
        assert_eq!(
            fx.get("expected_classification").and_then(Value::as_str),
            Some("SCHEMA_PASS")
        );
        let target_def = fx
            .get("target_definition")
            .and_then(Value::as_str)
            .expect("positive fixture sem target_definition");
        assert!(
            defs.contains_key(target_def),
            "{expected_id} referencia definição inexistente '{target_def}'"
        );
        assert!(
            covered_defs.insert(target_def),
            "definição '{target_def}' duplicada nas fixtures positivas"
        );
        let payload = fx.get("payload").expect("positive fixture sem payload");
        bjs_assert_no_forbidden_claims_in_payload(payload, &expected_id);
        bjs_validate_structural(&schema, &schema, payload, &expected_id).unwrap_or_else(|err| {
            panic!(
                "fixture positiva {expected_id} ({target_def}) deveria passar (SCHEMA_PASS), mas falhou: {} ({})",
                err.classification, err.detail
            )
        });
    }
    assert_eq!(
        covered_defs, def_names,
        "as 7 fixtures positivas devem cobrir todas as 7 definições principais em $defs"
    );

    // 11. Validação estrutural das 10 fixtures negativas (NEG-001..NEG-010) conforme oracle.
    let neg_fixtures = fixtures
        .get("negative_fixtures")
        .and_then(Value::as_array)
        .expect("negative_fixtures ausente");
    assert_eq!(
        neg_fixtures.len(),
        10,
        "devem existir exatamente 10 fixtures negativas (NEG-001..NEG-010)"
    );
    let structural_cat_set: BTreeSet<&str> =
        BJS_ORACLE_STRUCTURAL_CATEGORIES.iter().copied().collect();
    for (idx, fx) in neg_fixtures.iter().enumerate() {
        let expected_id = format!("NEG-{:03}", idx + 1);
        assert_eq!(
            fx.get("fixture_id").and_then(Value::as_str),
            Some(expected_id.as_str())
        );
        assert_eq!(
            fx.get("expected_valid").and_then(Value::as_bool),
            Some(false)
        );
        let expected_class = fx
            .get("expected_classification")
            .and_then(Value::as_str)
            .expect("negative fixture sem expected_classification");
        assert!(
            structural_cat_set.contains(expected_class) && expected_class != "SCHEMA_PASS",
            "{expected_id}: expected_classification '{expected_class}' deve ser erro estrutural do oracle"
        );
        let payload = fx.get("payload").expect("negative fixture sem payload");
        bjs_assert_no_forbidden_claims_in_payload(payload, &expected_id);

        // Deve falhar na raiz (oneOf).
        assert!(
            bjs_validate_structural(&schema, &schema, payload, &expected_id).is_err(),
            "fixture negativa {expected_id} deveria falhar no schema raiz"
        );

        // Quando há target_definition específico, validar diretamente contra a definição
        // e confirmar que a classificação estrutural corresponde exatamente ao oracle.
        let target_def = fx
            .get("target_definition")
            .and_then(Value::as_str)
            .expect("negative fixture sem target_definition");
        let violation = if target_def == "ROOT_ONEOF" {
            bjs_validate_structural(&schema, &schema, payload, &expected_id)
                .expect_err("ROOT_ONEOF deve falhar")
        } else {
            let def_node = defs.get(target_def).unwrap_or_else(|| {
                panic!("{expected_id} aponta para definição inválida '{target_def}'")
            });
            bjs_validate_structural(&schema, def_node, payload, &expected_id).unwrap_err()
        };
        assert_eq!(
            violation.classification, expected_class,
            "{expected_id}: classificação observada '{}' diverge do oracle '{}' ({})",
            violation.classification, expected_class, violation.detail
        );
    }

    // 12. Provas diretas fail-closed: rejeição de RUNTIME_INTEGRITY/SYSTEM_SECURE e regra BOOT_INTEGRITY_VERIFIED.
    let decision_def = defs
        .get("AttestationVerificationDecision")
        .expect("AttestationVerificationDecision ausente");
    let policy_def = defs
        .get("AttestationPolicyReference")
        .expect("AttestationPolicyReference ausente");

    for forbidden_claim in BJS_FORBIDDEN_CLAIMS {
        let mut forged_decision = pos_fixtures[6]["payload"].clone();
        forged_decision["final_verdict"] = json!(forbidden_claim);
        assert!(
            bjs_validate_structural(&schema, decision_def, &forged_decision, "forged_decision")
                .is_err(),
            "claim proibido '{forbidden_claim}' deve ser rejeitado em final_verdict (BJS-I08)"
        );

        let mut forged_policy = pos_fixtures[4]["payload"].clone();
        forged_policy["allowed_verdict_states"] = json!([forbidden_claim]);
        assert!(
            bjs_validate_structural(&schema, policy_def, &forged_policy, "forged_policy").is_err(),
            "claim proibido '{forbidden_claim}' deve ser rejeitado em allowed_verdict_states (BJS-I08)"
        );
    }

    // BOOT_INTEGRITY_VERIFIED só passa estruturalmente quando TODAS as camadas externas aprovam.
    let fully_approved_decision = json!({
        "record_type": "ATTESTATION_VERIFICATION_DECISION",
        "schema_version": "0.1.0",
        "decision_id": "dec-approved-0001",
        "request_id": "req-verify-0001",
        "boot_session_id": "boot-sess-0001",
        "structural_status": "SCHEMA_PASS",
        "cryptographic_status": "EXTERNAL_CRYPTO_VERIFIED",
        "semantic_status": "EXTERNAL_SEMANTIC_VERIFIED",
        "policy_status": "EXTERNAL_POLICY_APPROVED",
        "final_verdict": "BOOT_INTEGRITY_VERIFIED",
        "reason_codes": [],
        "boot_integrity_verified_authorized": true
    });
    bjs_validate_structural(
        &schema,
        &schema,
        &fully_approved_decision,
        "BJS:fully_approved",
    )
    .expect("BOOT_INTEGRITY_VERIFIED com todas as camadas externas aprovadas deve ser estruturalmente aceito");

    for (field, downgraded) in [
        ("cryptographic_status", "NOT_EVALUATED"),
        ("semantic_status", "SEMANTIC_ERROR"),
        ("policy_status", "POLICY_ERROR"),
    ] {
        let mut bypassed = fully_approved_decision.clone();
        bypassed[field] = json!(downgraded);
        let err = bjs_validate_structural(&schema, decision_def, &bypassed, "BJS:bypass")
            .expect_err("BOOT_INTEGRITY_VERIFIED sem aprovação externa completa deve falhar");
        assert_eq!(
            err.classification, "SCHEMA_CONDITIONAL_ERROR",
            "bypass de {field}={downgraded} deve acionar SCHEMA_CONDITIONAL_ERROR (BJS-I09)"
        );
    }
}

/// Auditoria normativa `ARKHE-OS-KERNEL-BOOT-ATTESTATION-JSON-SCHEMA-AUDIT-v0.1` (loop `dHi93Ie89Sc`):
/// teste consumidor fail-closed que valida o relatório de auditoria, invariantes `BOOT-AUD-I01..I07`,
/// matrizes `DEF-A01..A10`, `STR-A01..A15`, `FIX-A01..A10`, achados `AUD-F01..AUD-F09`, política
/// explícita `format: date-time`, oracle de 5 classes, regressão SemVer `0.1.10` / `01.0.0` e
/// proibições fail-closed (`JSON_SCHEMA_ACCEPTED != CRYPTOGRAPHICALLY_VERIFIED`, `FREEZE = NOT_AUTHORIZED`).
#[test]
fn test_kernel_boot_attestation_json_schema_audit_v0_1_contract() {
    let root = repo_root();
    let audit_report_path =
        root.join("docs/contracts/ARKHE-OS-KERNEL-BOOT-ATTESTATION-JSON-SCHEMA-AUDIT-v0.1.md");
    let report = std::fs::read_to_string(&audit_report_path).unwrap_or_else(|err| {
        panic!(
            "relatório obrigatório de auditoria ausente em {}: {err}",
            audit_report_path.display()
        )
    });

    for marker in [
        "ARKHE-OS-KERNEL-BOOT-ATTESTATION-JSON-SCHEMA-AUDIT-v0.1",
        "dHi93Ie89Sc",
        "JSON_SCHEMA_ACCEPTED != CRYPTOGRAPHICALLY_VERIFIED",
        "FREEZE = NOT_AUTHORIZED",
        "RUNTIME_INTEGRITY",
        "SYSTEM_SECURE",
        "kernel-bjs-fixtures-verified-pct",
        "17/17",
        "format: date-time",
        "FormatChecker",
        "RFC 3339",
        "STRICT_RFC3339_FORMAT_CHECKER_REQUIRED",
        "POSITIVE_STRUCTURAL",
        "NEGATIVE_SYNTAX",
        "NEGATIVE_SCHEMA",
        "NEGATIVE_SEMANTIC",
        "OUT_OF_SCOPE_CRYPTOGRAPHIC",
        "0.1.10",
        "01.0.0",
    ] {
        assert!(
            report.contains(marker),
            "relatório de auditoria deve conter marcador normativo obrigatório '{marker}'"
        );
    }

    for idx in 1..=7 {
        let id = format!("BOOT-AUD-I{idx:02}");
        assert!(report.contains(&id), "invariante obrigatório ausente: {id}");
    }
    for idx in 1..=10 {
        let id = format!("DEF-A{idx:02}");
        assert!(report.contains(&id), "item da matriz DEF ausente: {id}");
    }
    for idx in 1..=15 {
        let id = format!("STR-A{idx:02}");
        assert!(report.contains(&id), "item da matriz STR ausente: {id}");
    }
    for idx in 1..=10 {
        let id = format!("FIX-A{idx:02}");
        assert!(report.contains(&id), "item da matriz FIX ausente: {id}");
    }
    for idx in 1..=9 {
        let id = format!("AUD-F{idx:02}");
        assert!(report.contains(&id), "achado rastreável ausente: {id}");
    }

    let schema = load_contract_schema(BJS_SCHEMA_REL_PATH);
    let fixtures = load_contract_schema(BJS_FIXTURES_REL_PATH);

    // Política explícita de format: date-time e marcadores literais fail-closed no schema.
    assert_eq!(
        schema
            .pointer("/x-arkhe-contract/format_policy/date_time_policy")
            .and_then(Value::as_str),
        Some("STRICT_RFC3339_FORMAT_CHECKER_REQUIRED")
    );
    assert_eq!(
        schema
            .pointer("/x-arkhe-contract/format_policy/draft_2020_12_annotation_trap_mitigated")
            .and_then(Value::as_bool),
        Some(true)
    );
    assert_eq!(
        schema
            .pointer("/x-arkhe-contract/prohibitions/FREEZE")
            .and_then(Value::as_str),
        Some("NOT_AUTHORIZED")
    );
    assert_eq!(
        schema
            .pointer("/x-arkhe-contract/validation_boundary/json_schema_accepted_ne_cryptographically_verified")
            .and_then(Value::as_str),
        Some("JSON_SCHEMA_ACCEPTED != CRYPTOGRAPHICALLY_VERIFIED")
    );

    // Oracle de 5 classes nas fixtures.
    let oracle_5: BTreeSet<&str> = fixtures
        .pointer("/classification_oracle/audit_oracle_5_classes")
        .and_then(Value::as_array)
        .expect("audit_oracle_5_classes ausente nas fixtures")
        .iter()
        .filter_map(|entry| entry.get("class").and_then(Value::as_str))
        .collect();
    let expected_oracle_5: BTreeSet<&str> = [
        "POSITIVE_STRUCTURAL",
        "NEGATIVE_SYNTAX",
        "NEGATIVE_SCHEMA",
        "NEGATIVE_SEMANTIC",
        "OUT_OF_SCOPE_CRYPTOGRAPHIC",
    ]
    .into_iter()
    .collect();
    assert_eq!(
        oracle_5, expected_oracle_5,
        "audit_oracle_5_classes deve cobrir exatamente as 5 classes canônicas"
    );

    // Execução de todos os casos de regressão da auditoria (incluindo SemVer 0.1.10 / 01.0.0).
    let reg_fixtures = fixtures
        .get("audit_regression_fixtures")
        .and_then(Value::as_array)
        .expect("audit_regression_fixtures ausente nas fixtures");
    assert!(
        reg_fixtures.len() >= 8,
        "devem existir ao menos 8 casos em audit_regression_fixtures"
    );
    let defs = schema
        .get("$defs")
        .and_then(Value::as_object)
        .expect("$defs ausente");

    let mut seen_semver_valid = false;
    let mut seen_semver_zero_padded = false;
    for fx in reg_fixtures {
        let fid = fx
            .get("fixture_id")
            .and_then(Value::as_str)
            .expect("regression fixture sem fixture_id");
        let oracle_class = fx
            .get("audit_oracle_class")
            .and_then(Value::as_str)
            .expect("regression fixture sem audit_oracle_class");
        assert!(
            expected_oracle_5.contains(oracle_class),
            "{fid}: audit_oracle_class inválido '{oracle_class}'"
        );

        if oracle_class == "NEGATIVE_SYNTAX" {
            let raw_json = fx
                .get("raw_json")
                .and_then(Value::as_str)
                .expect("fixture NEGATIVE_SYNTAX deve declarar raw_json");
            assert!(
                serde_json::from_str::<Value>(raw_json).is_err(),
                "{fid}: raw_json deveria falhar no parser JSON (NEGATIVE_SYNTAX)"
            );
            continue;
        }

        let payload = fx.get("payload").expect("regression fixture sem payload");
        bjs_assert_no_forbidden_claims_in_payload(payload, fid);
        let expected_valid = fx
            .get("expected_valid")
            .and_then(Value::as_bool)
            .expect("regression fixture sem expected_valid");

        if expected_valid {
            bjs_validate_structural(&schema, &schema, payload, fid).unwrap_or_else(|err| {
                panic!(
                    "fixture de regressão {fid} ({oracle_class}) deveria passar estruturalmente, mas falhou: {} ({})",
                    err.classification, err.detail
                )
            });
            if fid == "REG-SEMVER-001" {
                assert_eq!(
                    payload.get("policy_version").and_then(Value::as_str),
                    Some("0.1.10")
                );
                seen_semver_valid = true;
            }
        } else {
            assert!(
                bjs_validate_structural(&schema, &schema, payload, fid).is_err(),
                "fixture de regressão negativa {fid} deveria falhar no schema raiz"
            );
            let target_def = fx
                .get("target_definition")
                .and_then(Value::as_str)
                .expect("regression fixture sem target_definition");
            let def_node = defs
                .get(target_def)
                .unwrap_or_else(|| panic!("{fid}: definição inválida '{target_def}'"));
            let err = bjs_validate_structural(&schema, def_node, payload, fid)
                .expect_err("fixture de regressão negativa deve falhar na definição alvo");
            let expected_class = fx
                .get("expected_classification")
                .and_then(Value::as_str)
                .expect("regression fixture sem expected_classification");
            assert_eq!(
                err.classification, expected_class,
                "{fid}: classificação observada '{}' diverge do esperado '{}' ({})",
                err.classification, expected_class, err.detail
            );
            if fid == "REG-SEMVER-002" {
                assert_eq!(
                    payload.get("policy_version").and_then(Value::as_str),
                    Some("01.0.0")
                );
                seen_semver_zero_padded = true;
            }
        }
    }
    assert!(
        seen_semver_valid && seen_semver_zero_padded,
        "regressões SemVer REG-SEMVER-001 (0.1.10) e REG-SEMVER-002 (01.0.0) são obrigatórias"
    );
}

// ============================================================================
// ARKHE-OS-KERNEL-SECURITY-BASELINE-v0.1 — Verificação Consumidora Fail-Closed
// ============================================================================

const KSB_REQUIRED_NORMATIVE_STATES: &[&str] = &[
    "SECURITY_BASELINE_DRAFT",
    "INVARIANTS_PRESERVED",
    "THREAT_MAPPING_SPECIFIED",
    "IMPLEMENTATION_NOT_AUTHORIZED",
    "TESTS_NOT_RUN",
    "HOMOLOGATION_NOT_ESTABLISHED",
    "FREEZE_NOT_AUTHORIZED",
];

const KSB_FORBIDDEN_PROMOTION_MARKERS: &[&str] = &[
    "VERIFIED_IN_SCOPE",
    "HOMOLOGATION_ESTABLISHED",
    "IMPLEMENTATION_AUTHORIZED",
    "FREEZE_AUTHORIZED",
];

const KSB_REQUIRED_CONTROL_DOMAINS: &[&str] = &[
    "MAC_LANDLOCK_SECCOMP_NAMESPACES_CGROUPS",
    "LINUX_VS_ARKHE_CAPABILITIES_BOUNDARY",
    "SIGNED_MODULES_AND_POST_BOOT_LOCK",
    "RESTRICTED_BPF",
    "SECURE_BOOT_MEASURED_BOOT_LOCKDOWN",
    "IOMMU_DMA_PROTECTION",
    "SEGREGATED_PRIVILEGED_SERVICES",
    "LUKS_ENCRYPTED_STORAGE",
    "FAIL_CLOSED_RECOVERY_AND_ANTI_REPLAY",
];

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct KsbContractDocument {
    schema_version: String,
    document_id: String,
    version: String,
    loop_id: String,
    normative_document_path: String,
    substrate: String,
    future_microkernel_research: String,
    kernel_candidate: String,
    parallel_non_conflict_ref: String,
    next_normative_document: String,
    normative_state: Vec<String>,
    prohibitions: KsbProhibitions,
    epistemic_separation: KsbEpistemicSeparation,
    reconciled_documents: Vec<String>,
    build_identity_manifest: KsbBuildIdentityManifest,
    control_stack: Vec<KsbControlStackItem>,
    invariants: Vec<KsbInvariantItem>,
    threats: Vec<KsbThreatItem>,
    test_suite: Vec<KsbTestCaseItem>,
    blockers: Vec<KsbBlockerItem>,
    pending_adrs: Vec<KsbAdrItem>,
    evidence_artifacts: Vec<KsbEvidenceItem>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct KsbProhibitions {
    production_kconfig_generated: bool,
    patchlevel_frozen: bool,
    runtime_controls_implemented: bool,
    invariants_renumbered_or_reduced: bool,
    threats_renumbered_or_reduced: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct KsbEpistemicSeparation {
    normative_baseline: KsbNormativeBaselineLayer,
    implementation_evidence: KsbImplementationEvidenceLayer,
    verified_conformance: KsbVerifiedConformanceLayer,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct KsbNormativeBaselineLayer {
    status: String,
    invariants_status: String,
    threat_mapping_status: String,
    description: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct KsbImplementationEvidenceLayer {
    status: String,
    authorization: String,
    execution: String,
    description: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct KsbVerifiedConformanceLayer {
    status: String,
    tests: String,
    homologation: String,
    freeze: String,
    forbidden_claims: Vec<String>,
    description: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct KsbBuildIdentityManifest {
    kernel_candidate: String,
    patchlevel_frozen: bool,
    production_kconfig_generated: bool,
    required_field_count: usize,
    fields: Vec<KsbBuildManifestField>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct KsbBuildManifestField {
    id: String,
    name: String,
    #[allow(dead_code)]
    value: Option<String>,
    status: String,
    evidence_ref: String,
    adr_ref: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct KsbControlStackItem {
    id: String,
    domain: String,
    title: String,
    components: Vec<String>,
    linux_capabilities_distinct_from_arkhe_auth: Option<bool>,
    arkhe_auth_contract: Option<String>,
    recovery_contract: Option<String>,
    runtime_implemented: bool,
    enforcement_status: String,
    invariants: Vec<String>,
    blockers: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct KsbInvariantItem {
    id: String,
    name: String,
    controls: Vec<String>,
    threats: Vec<String>,
    tests: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct KsbThreatItem {
    id: String,
    domain: String,
    invariants: Vec<String>,
    controls: Vec<String>,
    tests: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct KsbTestCaseItem {
    id: String,
    status: String,
    invariants: Vec<String>,
    threats: Vec<String>,
    controls: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct KsbBlockerItem {
    id: String,
    adr_ref: String,
    decision_ref: String,
    status: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct KsbAdrItem {
    id: String,
    decision_ref: String,
    blocker_ref: String,
    status: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct KsbEvidenceItem {
    id: String,
    epistemic_layer: String,
    status: String,
}

fn contains_frozen_linux_6_18_patchlevel(text: &str) -> bool {
    let bytes = text.as_bytes();
    let needle = b"6.18.";
    let mut i = 0;
    while i + needle.len() < bytes.len() {
        if &bytes[i..i + needle.len()] == needle && bytes[i + needle.len()].is_ascii_digit() {
            return true;
        }
        i += 1;
    }
    false
}

fn contains_production_kconfig_assignment(line: &str) -> bool {
    let trimmed = line.trim();
    if !trimmed.starts_with("CONFIG_") {
        return false;
    }
    trimmed.contains("=y") || trimmed.contains("=m")
}

fn validate_exact_sequential_ids(
    label: &str,
    prefix: &str,
    width: usize,
    start: usize,
    end: usize,
    actual: &[&str],
) -> Result<(), String> {
    let expected: Vec<String> = (start..=end)
        .map(|n| format!("{prefix}{n:0width$}"))
        .collect();
    if actual.len() != expected.len() {
        return Err(format!(
            "{label}: esperado {} itens ({}..{}), obtido {}",
            expected.len(),
            expected.first().map(String::as_str).unwrap_or(""),
            expected.last().map(String::as_str).unwrap_or(""),
            actual.len()
        ));
    }
    let expected_set: BTreeSet<&str> = expected.iter().map(String::as_str).collect();
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for id in actual {
        if !seen.insert(*id) {
            return Err(format!("{label}: identificador duplicado `{id}`"));
        }
        if !expected_set.contains(*id) {
            return Err(format!(
                "{label}: identificador inesperado ou renumerado `{id}`"
            ));
        }
    }
    for exp in &expected {
        if !seen.contains(exp.as_str()) {
            return Err(format!(
                "{label}: identificador obrigatório ausente `{exp}`"
            ));
        }
    }
    Ok(())
}

fn validate_kernel_security_baseline_v0_1(
    md_content: &str,
    json_content: &str,
    root: &Path,
) -> Result<(), String> {
    let doc: KsbContractDocument = serde_json::from_str(json_content)
        .map_err(|err| format!("JSON inválido em kernel-security-baseline-v0.1.json: {err}"))?;

    if doc.schema_version != "aos.kernel.security.baseline.v0.1" {
        return Err(format!(
            "schema_version inesperado: `{}`",
            doc.schema_version
        ));
    }
    if doc.document_id != "ARKHE-OS-KERNEL-SECURITY-BASELINE-v0.1" {
        return Err(format!("document_id inesperado: `{}`", doc.document_id));
    }
    if doc.version != "0.1.0-draft" {
        return Err(format!("version inesperada: `{}`", doc.version));
    }
    if doc.loop_id != "dHi93Ie89Sc" {
        return Err(format!("loop_id inesperado: `{}`", doc.loop_id));
    }
    if doc.normative_document_path != "docs/contracts/ARKHE-OS-KERNEL-SECURITY-BASELINE-v0.1.md" {
        return Err(format!(
            "normative_document_path inesperado: `{}`",
            doc.normative_document_path
        ));
    }
    if doc.substrate != "ARKHE-OS / LINUX-KERNEL-SUBSTRATE" {
        return Err(format!("substrato inválido (§2.4): `{}`", doc.substrate));
    }
    if !doc.future_microkernel_research.contains("seL4") {
        return Err(
            "future_microkernel_research deve preservar seL4 apenas como pesquisa futura"
                .to_string(),
        );
    }
    if doc.kernel_candidate != "Linux 6.18.y LTS" {
        return Err(format!(
            "candidato de kernel deve ser exatamente `Linux 6.18.y LTS` (sem congelar patchlevel), obtido `{}`",
            doc.kernel_candidate
        ));
    }
    if doc.parallel_non_conflict_ref != "ARKHE-OS-KERNEL-THREAT-MODEL-v0.1" {
        return Err(format!(
            "referência paralela sem conflito inválida: `{}`",
            doc.parallel_non_conflict_ref
        ));
    }
    if doc.next_normative_document != "ARKHE-OS-KERNEL-BOOT-INTEGRITY-CONTRACT-v0.1" {
        return Err(format!(
            "próximo documento normativo deve ser `ARKHE-OS-KERNEL-BOOT-INTEGRITY-CONTRACT-v0.1`, obtido `{}`",
            doc.next_normative_document
        ));
    }

    // 1. Estado normativo imutável no JSON e no Markdown.
    let state_refs: Vec<&str> = doc.normative_state.iter().map(String::as_str).collect();
    if state_refs != KSB_REQUIRED_NORMATIVE_STATES {
        return Err(format!(
            "normative_state divergente: esperado {:?}, obtido {:?}",
            KSB_REQUIRED_NORMATIVE_STATES, state_refs
        ));
    }
    for token in KSB_REQUIRED_NORMATIVE_STATES {
        if !md_content.contains(token) {
            return Err(format!(
                "estado normativo obrigatório `{token}` ausente em ARKHE-OS-KERNEL-SECURITY-BASELINE-v0.1.md"
            ));
        }
    }

    // 2. Proibições estritas: sem .config de produção, sem congelamento de patchlevel, sem runtime, sem renumeração.
    if doc.prohibitions.production_kconfig_generated
        || doc.build_identity_manifest.production_kconfig_generated
    {
        return Err(
            "violação fail-closed: geração de .config de produção do kernel é proibida".to_string(),
        );
    }
    if doc.prohibitions.patchlevel_frozen || doc.build_identity_manifest.patchlevel_frozen {
        return Err(
            "violação fail-closed: congelamento de patchlevel do kernel é proibido".to_string(),
        );
    }
    if doc.prohibitions.runtime_controls_implemented {
        return Err(
            "violação fail-closed: implementação de controles de runtime/hooks/módulos é proibida"
                .to_string(),
        );
    }
    if doc.prohibitions.invariants_renumbered_or_reduced
        || doc.prohibitions.threats_renumbered_or_reduced
    {
        return Err(
            "violação fail-closed: renumeração ou redução de K-I01..K-I12 / K-T01..K-T40 é proibida"
                .to_string(),
        );
    }
    if contains_frozen_linux_6_18_patchlevel(json_content) {
        return Err(
            "violação fail-closed: patchlevel concreto 6.18.<N> detectado no JSON do baseline"
                .to_string(),
        );
    }
    for (idx, line) in md_content.lines().enumerate() {
        let lower = line.to_lowercase();
        if (lower.contains("kernel arkhe") || lower.contains("arkhe kernel"))
            && !has_explicit_terminology_negation(&lower)
        {
            return Err(format!(
                "violação §2.4 na linha {}: denominação proibida sem negação explícita",
                idx + 1
            ));
        }
        if contains_frozen_linux_6_18_patchlevel(line) && !is_epistemic_prohibition_clause(&lower) {
            return Err(format!(
                "violação fail-closed na linha {}: patchlevel concreto 6.18.<N> proibido",
                idx + 1
            ));
        }
        if contains_production_kconfig_assignment(line) {
            return Err(format!(
                "violação fail-closed na linha {}: atribuição de .config de produção proibida: {}",
                idx + 1,
                line.trim()
            ));
        }
        for forbidden in KSB_FORBIDDEN_PROMOTION_MARKERS {
            if line.contains(forbidden) && !is_epistemic_prohibition_clause(&lower) {
                return Err(format!(
                    "violação epistêmica na linha {}: promoção proibida `{forbidden}` sem cláusula de proibição",
                    idx + 1
                ));
            }
        }
    }

    // 3. Distinção epistêmica obrigatória (3 camadas separadas).
    let ep = &doc.epistemic_separation;
    if ep.normative_baseline.status != "SECURITY_BASELINE_DRAFT"
        || ep.normative_baseline.invariants_status != "INVARIANTS_PRESERVED"
        || ep.normative_baseline.threat_mapping_status != "THREAT_MAPPING_SPECIFIED"
        || ep.normative_baseline.description.trim().is_empty()
    {
        return Err("camada epistêmica `normative_baseline` inválida ou incompleta".to_string());
    }
    if ep.implementation_evidence.status != "PENDING"
        || ep.implementation_evidence.authorization != "IMPLEMENTATION_NOT_AUTHORIZED"
        || ep.implementation_evidence.execution != "NOT_STARTED"
        || ep.implementation_evidence.description.trim().is_empty()
    {
        return Err(
            "camada epistêmica `implementation_evidence` deve permanecer PENDING / IMPLEMENTATION_NOT_AUTHORIZED / NOT_STARTED"
                .to_string(),
        );
    }
    if ep.verified_conformance.status != "PENDING"
        || ep.verified_conformance.tests != "TESTS_NOT_RUN"
        || ep.verified_conformance.homologation != "HOMOLOGATION_NOT_ESTABLISHED"
        || ep.verified_conformance.freeze != "FREEZE_NOT_AUTHORIZED"
        || ep.verified_conformance.description.trim().is_empty()
    {
        return Err(
            "camada epistêmica `verified_conformance` deve permanecer PENDING / TESTS_NOT_RUN / HOMOLOGATION_NOT_ESTABLISHED / FREEZE_NOT_AUTHORIZED"
                .to_string(),
        );
    }
    for claim in KSB_FORBIDDEN_PROMOTION_MARKERS {
        if !ep
            .verified_conformance
            .forbidden_claims
            .iter()
            .any(|c| c == claim)
        {
            return Err(format!(
                "alegação proibida `{claim}` ausente em epistemic_separation.verified_conformance.forbidden_claims"
            ));
        }
    }
    for layer_title in [
        "Baseline normativa",
        "Evidência de implementação",
        "Conformidade verificada",
    ] {
        if !md_content.contains(layer_title) {
            return Err(format!(
                "distinção epistêmica obrigatória `{layer_title}` ausente no Markdown"
            ));
        }
    }

    // 4. Reconciliação documental e fronteiras obrigatórias.
    if doc.reconciled_documents.is_empty() {
        return Err("reconciled_documents não pode ser vazio".to_string());
    }
    for rel in &doc.reconciled_documents {
        let p = root.join(rel);
        if !p.is_file() {
            return Err(format!(
                "documento reconciliado ausente no repositório: `{rel}`"
            ));
        }
    }
    for required_ref in [
        "ARKHE-OS-KERNEL-THREAT-MODEL-v0.1",
        "ARKHE-OS-KERNEL-BOOT-INTEGRITY-CONTRACT-v0.1",
        "Linux 6.18.y LTS",
        "AOS-AUTH-001",
        "AOS-RECOVERY-001",
        "AOS-BOOT-001",
    ] {
        if !md_content.contains(required_ref) {
            return Err(format!(
                "referência obrigatória `{required_ref}` ausente no Markdown"
            ));
        }
    }

    // 5. Identidade e Manifesto de Build (12 campos obrigatórios).
    let bm = &doc.build_identity_manifest;
    if bm.kernel_candidate != "Linux 6.18.y LTS" {
        return Err(format!(
            "build_identity_manifest.kernel_candidate inválido: `{}`",
            bm.kernel_candidate
        ));
    }
    if bm.required_field_count != 12 || bm.fields.len() != 12 {
        return Err(format!(
            "manifesto de build deve conter exatamente 12 campos (required_field_count={}, len={})",
            bm.required_field_count,
            bm.fields.len()
        ));
    }
    let bm_ids: Vec<&str> = bm.fields.iter().map(|f| f.id.as_str()).collect();
    validate_exact_sequential_ids("manifesto de build", "KSB-BM-", 2, 1, 12, &bm_ids)?;
    let mut bm_names: BTreeSet<&str> = BTreeSet::new();
    for f in &bm.fields {
        if f.name.trim().is_empty()
            || f.status.trim().is_empty()
            || f.evidence_ref.trim().is_empty()
            || f.adr_ref.trim().is_empty()
        {
            return Err(format!("campo de manifesto `{}` incompleto", f.id));
        }
        if !bm_names.insert(f.name.as_str()) {
            return Err(format!(
                "nome de campo duplicado no manifesto: `{}`",
                f.name
            ));
        }
        if !md_content.contains(&f.id) || !md_content.contains(&f.name) {
            return Err(format!(
                "campo de manifesto `{}` (`{}`) ausente no Markdown",
                f.id, f.name
            ));
        }
    }

    // 6. Pilha de Controles (9 domínios normativos, todos sem implementação de runtime).
    let cs_ids: Vec<&str> = doc.control_stack.iter().map(|c| c.id.as_str()).collect();
    validate_exact_sequential_ids("pilha de controles", "KSB-CS-", 2, 1, 9, &cs_ids)?;
    let mut cs_domains: BTreeSet<&str> = BTreeSet::new();
    let mut found_cap_boundary = false;
    let mut found_mod_lock = false;
    let mut found_recovery_align = false;
    for c in &doc.control_stack {
        if c.runtime_implemented {
            return Err(format!(
                "violação fail-closed: controle `{}` não pode marcar runtime_implemented=true",
                c.id
            ));
        }
        if c.enforcement_status != "SPECIFIED_NOT_IMPLEMENTED" {
            return Err(format!(
                "controle `{}` deve manter enforcement_status=SPECIFIED_NOT_IMPLEMENTED (obtido `{}`)",
                c.id, c.enforcement_status
            ));
        }
        if c.title.trim().is_empty()
            || c.components.is_empty()
            || c.invariants.is_empty()
            || c.blockers.is_empty()
        {
            return Err(format!("controle `{}` incompleto", c.id));
        }
        if !md_content.contains(&c.id) {
            return Err(format!("controle `{}` ausente no Markdown", c.id));
        }
        cs_domains.insert(c.domain.as_str());
        if c.domain == "LINUX_VS_ARKHE_CAPABILITIES_BOUNDARY" {
            if c.linux_capabilities_distinct_from_arkhe_auth != Some(true)
                || c.arkhe_auth_contract.as_deref() != Some("AOS-AUTH-001")
            {
                return Err(
                    "violação fail-closed: capabilities Linux devem ser explicitamente distintas de AOS-AUTH-001"
                        .to_string(),
                );
            }
            found_cap_boundary = true;
        }
        if c.domain == "SIGNED_MODULES_AND_POST_BOOT_LOCK"
            && c.components
                .iter()
                .any(|comp| comp == "MODULE_LOADING_DISABLED_AFTER_BOOT")
        {
            found_mod_lock = true;
        }
        if c.domain == "FAIL_CLOSED_RECOVERY_AND_ANTI_REPLAY"
            && c.recovery_contract.as_deref() == Some("AOS-RECOVERY-001")
        {
            found_recovery_align = true;
        }
    }
    for req_domain in KSB_REQUIRED_CONTROL_DOMAINS {
        if !cs_domains.contains(req_domain) {
            return Err(format!(
                "domínio obrigatório ausente na pilha de controles: `{req_domain}`"
            ));
        }
    }
    if !found_cap_boundary || !found_mod_lock || !found_recovery_align {
        return Err(
            "pilha de controles incompleta para fronteira CAP_*/AOS-AUTH-001, MODULE_LOADING_DISABLED_AFTER_BOOT ou AOS-RECOVERY-001"
                .to_string(),
        );
    }
    for required_md_control in [
        "SELinux",
        "AppArmor",
        "Landlock",
        "seccomp",
        "namespaces",
        "cgroups",
        "MODULE_LOADING_DISABLED_AFTER_BOOT",
        "BPF",
        "Secure Boot",
        "Measured Boot",
        "Lockdown",
        "IOMMU",
        "DMA",
        "LUKS",
    ] {
        if !md_content.contains(required_md_control) {
            return Err(format!(
                "controle normativo obrigatório `{required_md_control}` ausente no Markdown"
            ));
        }
    }

    // 7. Invariantes K-I01..K-I12 (sem renumeração nem redução).
    let inv_ids: Vec<&str> = doc.invariants.iter().map(|i| i.id.as_str()).collect();
    validate_exact_sequential_ids("invariantes", "K-I", 2, 1, 12, &inv_ids)?;
    let inv_set: BTreeSet<&str> = inv_ids.iter().copied().collect();
    for inv in &doc.invariants {
        if inv.name.trim().is_empty()
            || inv.controls.is_empty()
            || inv.threats.is_empty()
            || inv.tests.is_empty()
        {
            return Err(format!("invariante `{}` incompleto", inv.id));
        }
        if !md_content.contains(&inv.id) {
            return Err(format!("invariante `{}` ausente no Markdown", inv.id));
        }
    }

    // 8. Ameaças K-T01..K-T40 (sem renumeração nem redução).
    let threat_ids: Vec<&str> = doc.threats.iter().map(|t| t.id.as_str()).collect();
    validate_exact_sequential_ids("ameaças", "K-T", 2, 1, 40, &threat_ids)?;
    let cs_set: BTreeSet<&str> = cs_ids.iter().copied().collect();
    for t in &doc.threats {
        if t.domain.trim().is_empty()
            || t.invariants.is_empty()
            || t.controls.is_empty()
            || t.tests.is_empty()
        {
            return Err(format!("ameaça `{}` incompleta", t.id));
        }
        for inv_ref in &t.invariants {
            if !inv_set.contains(inv_ref.as_str()) {
                return Err(format!(
                    "ameaça `{}` referencia invariante inválido `{inv_ref}`",
                    t.id
                ));
            }
        }
        for cs_ref in &t.controls {
            if !cs_set.contains(cs_ref.as_str()) {
                return Err(format!(
                    "ameaça `{}` referencia controle inválido `{cs_ref}`",
                    t.id
                ));
            }
        }
        if !md_content.contains(&t.id) {
            return Err(format!("ameaça `{}` ausente no Markdown", t.id));
        }
    }

    // 9. Suíte de testes normativos KSB-TC-001..KSB-TC-027 (todos NOT_RUN).
    let tc_ids: Vec<&str> = doc.test_suite.iter().map(|tc| tc.id.as_str()).collect();
    validate_exact_sequential_ids("casos de teste", "KSB-TC-", 3, 1, 27, &tc_ids)?;
    for tc in &doc.test_suite {
        if tc.status != "NOT_RUN" {
            return Err(format!(
                "violação fail-closed: caso de teste `{}` deve permanecer NOT_RUN (obtido `{}`)",
                tc.id, tc.status
            ));
        }
        if tc.invariants.is_empty() || tc.threats.is_empty() || tc.controls.is_empty() {
            return Err(format!(
                "caso de teste `{}` sem rastreabilidade completa",
                tc.id
            ));
        }
        if !md_content.contains(&tc.id) {
            return Err(format!("caso de teste `{}` ausente no Markdown", tc.id));
        }
    }

    // 10. 15 bloqueios abertos KSB-B01..KSB-B15.
    let blocker_ids: Vec<&str> = doc.blockers.iter().map(|b| b.id.as_str()).collect();
    validate_exact_sequential_ids("bloqueios", "KSB-B", 2, 1, 15, &blocker_ids)?;
    for (idx, b) in doc.blockers.iter().enumerate() {
        let expected_adr = format!("ADR-KSB-{:03}", idx + 1);
        let expected_dec = format!("D{:02}", idx + 1);
        if b.status != "OPEN" {
            return Err(format!(
                "violação fail-closed: bloqueio `{}` deve permanecer OPEN (obtido `{}`)",
                b.id, b.status
            ));
        }
        if b.adr_ref != expected_adr || b.decision_ref != expected_dec {
            return Err(format!(
                "bloqueio `{}` desalinhado: esperado `{expected_adr}`/`{expected_dec}`, obtido `{}`/`{}`",
                b.id, b.adr_ref, b.decision_ref
            ));
        }
        if !md_content.contains(&b.id) {
            return Err(format!("bloqueio `{}` ausente no Markdown", b.id));
        }
    }

    // 11. 15 ADRs pendentes ADR-KSB-001..ADR-KSB-015 alinhadas a D01..D15.
    let adr_ids: Vec<&str> = doc.pending_adrs.iter().map(|a| a.id.as_str()).collect();
    validate_exact_sequential_ids("ADRs pendentes", "ADR-KSB-", 3, 1, 15, &adr_ids)?;
    for (idx, a) in doc.pending_adrs.iter().enumerate() {
        let expected_dec = format!("D{:02}", idx + 1);
        let expected_blocker = format!("KSB-B{:02}", idx + 1);
        if a.status != "PENDING" {
            return Err(format!(
                "violação fail-closed: ADR `{}` deve permanecer PENDING (obtido `{}`)",
                a.id, a.status
            ));
        }
        if a.decision_ref != expected_dec || a.blocker_ref != expected_blocker {
            return Err(format!(
                "ADR `{}` desalinhada: esperado `{expected_dec}`/`{expected_blocker}`, obtido `{}`/`{}`",
                a.id, a.decision_ref, a.blocker_ref
            ));
        }
        if !md_content.contains(&a.id) || !md_content.contains(&a.decision_ref) {
            return Err(format!(
                "ADR `{}` (`{}`) ausente no Markdown",
                a.id, a.decision_ref
            ));
        }
    }

    // 12. 18 artefatos de evidência em estado PENDING.
    let ev_ids: Vec<&str> = doc
        .evidence_artifacts
        .iter()
        .map(|e| e.id.as_str())
        .collect();
    validate_exact_sequential_ids("artefatos de evidência", "KSB-EV-", 2, 1, 18, &ev_ids)?;
    for ev in &doc.evidence_artifacts {
        if ev.status != "PENDING" {
            return Err(format!(
                "violação fail-closed: evidência `{}` deve permanecer PENDING (obtido `{}`)",
                ev.id, ev.status
            ));
        }
        if ev.epistemic_layer != "IMPLEMENTATION_EVIDENCE"
            && ev.epistemic_layer != "VERIFIED_CONFORMANCE"
        {
            return Err(format!(
                "camada epistêmica inválida `{}` em evidência `{}`",
                ev.epistemic_layer, ev.id
            ));
        }
        if !md_content.contains(&ev.id) {
            return Err(format!("evidência `{}` ausente no Markdown", ev.id));
        }
    }

    Ok(())
}

#[test]
fn enforces_kernel_security_baseline_v0_1_contract_and_epistemic_guards() {
    let root = repo_root();
    let md_path = root.join("docs/contracts/ARKHE-OS-KERNEL-SECURITY-BASELINE-v0.1.md");
    let json_path = root.join("docs/contracts/kernel-security-baseline-v0.1.json");

    let md_content = fs::read_to_string(&md_path)
        .unwrap_or_else(|err| panic!("falha ao ler {}: {err}", md_path.display()));
    let json_content = fs::read_to_string(&json_path)
        .unwrap_or_else(|err| panic!("falha ao ler {}: {err}", json_path.display()));

    validate_kernel_security_baseline_v0_1(&md_content, &json_content, &root).unwrap_or_else(
        |err| panic!("guarda fail-closed de ARKHE-OS-KERNEL-SECURITY-BASELINE-v0.1 falhou: {err}"),
    );

    // Reconciliação documental em docs/ARKHE-OS-V0.1-BASELINE.md e docs/SECURITY.md.
    for reconciled_doc in ["docs/ARKHE-OS-V0.1-BASELINE.md", "docs/SECURITY.md"] {
        let content = fs::read_to_string(root.join(reconciled_doc))
            .unwrap_or_else(|err| panic!("falha ao ler {reconciled_doc}: {err}"));
        assert!(
            content.contains("ARKHE-OS-KERNEL-SECURITY-BASELINE-v0.1"),
            "{reconciled_doc} deve referenciar ARKHE-OS-KERNEL-SECURITY-BASELINE-v0.1"
        );
    }
}

#[test]
fn rejects_kernel_security_baseline_v0_1_prohibition_and_epistemic_violations() {
    let root = repo_root();
    let md_path = root.join("docs/contracts/ARKHE-OS-KERNEL-SECURITY-BASELINE-v0.1.md");
    let json_path = root.join("docs/contracts/kernel-security-baseline-v0.1.json");
    let md_content = fs::read_to_string(&md_path).expect("falha ao ler baseline MD");
    let json_content = fs::read_to_string(&json_path).expect("falha ao ler baseline JSON");
    let base_json: Value = serde_json::from_str(&json_content).expect("JSON canônico válido");

    // 1. Congelamento indevido de patchlevel (flag e string concreta 6.18.4).
    let mut frozen_flag = base_json.clone();
    frozen_flag["prohibitions"]["patchlevel_frozen"] = json!(true);
    assert!(
        validate_kernel_security_baseline_v0_1(
            &md_content,
            &serde_json::to_string(&frozen_flag).unwrap(),
            &root,
        )
        .is_err(),
        "patchlevel_frozen=true deve falhar fechado"
    );

    let bad_md_patchlevel = md_content.replace("Linux 6.18.y LTS", "Linux 6.18.4 LTS");
    assert!(
        validate_kernel_security_baseline_v0_1(&bad_md_patchlevel, &json_content, &root).is_err(),
        "patchlevel concreto 6.18.4 no Markdown deve falhar fechado"
    );

    // 2. Geração indevida de .config de produção.
    let mut prod_kconfig = base_json.clone();
    prod_kconfig["prohibitions"]["production_kconfig_generated"] = json!(true);
    assert!(
        validate_kernel_security_baseline_v0_1(
            &md_content,
            &serde_json::to_string(&prod_kconfig).unwrap(),
            &root,
        )
        .is_err(),
        "production_kconfig_generated=true deve falhar fechado"
    );

    let bad_md_kconfig = format!("{md_content}\nCONFIG_SECURITY_LOCKDOWN_LSM=y\n");
    assert!(
        validate_kernel_security_baseline_v0_1(&bad_md_kconfig, &json_content, &root).is_err(),
        "despejo CONFIG_*=y no Markdown deve falhar fechado"
    );

    // 3. Implementação de runtime não autorizada.
    let mut runtime_impl = base_json.clone();
    runtime_impl["control_stack"][0]["runtime_implemented"] = json!(true);
    assert!(
        validate_kernel_security_baseline_v0_1(
            &md_content,
            &serde_json::to_string(&runtime_impl).unwrap(),
            &root,
        )
        .is_err(),
        "runtime_implemented=true em controle da pilha deve falhar fechado"
    );

    // 4. Redução de escopo de K-I01..K-I12 e K-T01..K-T40.
    let mut missing_inv = base_json.clone();
    missing_inv["invariants"].as_array_mut().unwrap().pop();
    assert!(
        validate_kernel_security_baseline_v0_1(
            &md_content,
            &serde_json::to_string(&missing_inv).unwrap(),
            &root,
        )
        .is_err(),
        "remoção de K-I12 deve falhar fechado"
    );

    let mut missing_threat = base_json.clone();
    missing_threat["threats"].as_array_mut().unwrap().pop();
    assert!(
        validate_kernel_security_baseline_v0_1(
            &md_content,
            &serde_json::to_string(&missing_threat).unwrap(),
            &root,
        )
        .is_err(),
        "remoção de K-T40 deve falhar fechado"
    );

    // 5. Manifesto de build com menos de 12 campos.
    let mut missing_bm = base_json.clone();
    missing_bm["build_identity_manifest"]["fields"]
        .as_array_mut()
        .unwrap()
        .pop();
    assert!(
        validate_kernel_security_baseline_v0_1(
            &md_content,
            &serde_json::to_string(&missing_bm).unwrap(),
            &root,
        )
        .is_err(),
        "manifesto de build com menos de 12 campos deve falhar fechado"
    );

    // 6. Confusão entre capabilities Linux e capabilities Arkhe (AOS-AUTH-001).
    let mut conflated_caps = base_json.clone();
    conflated_caps["control_stack"][1]["linux_capabilities_distinct_from_arkhe_auth"] =
        json!(false);
    assert!(
        validate_kernel_security_baseline_v0_1(
            &md_content,
            &serde_json::to_string(&conflated_caps).unwrap(),
            &root,
        )
        .is_err(),
        "confusão entre CAP_* Linux e AOS-AUTH-001 deve falhar fechado"
    );

    // 7. Promoção falsa de teste (NOT_RUN -> PASS), evidência (PENDING -> VERIFIED), bloqueio ou ADR.
    let mut promoted_tc = base_json.clone();
    promoted_tc["test_suite"][0]["status"] = json!("PASS");
    assert!(
        validate_kernel_security_baseline_v0_1(
            &md_content,
            &serde_json::to_string(&promoted_tc).unwrap(),
            &root,
        )
        .is_err(),
        "KSB-TC-001 fora de NOT_RUN deve falhar fechado"
    );

    let mut promoted_ev = base_json.clone();
    promoted_ev["evidence_artifacts"][0]["status"] = json!("VERIFIED");
    assert!(
        validate_kernel_security_baseline_v0_1(
            &md_content,
            &serde_json::to_string(&promoted_ev).unwrap(),
            &root,
        )
        .is_err(),
        "KSB-EV-01 fora de PENDING deve falhar fechado"
    );

    let mut closed_blocker = base_json.clone();
    closed_blocker["blockers"][0]["status"] = json!("CLOSED");
    assert!(
        validate_kernel_security_baseline_v0_1(
            &md_content,
            &serde_json::to_string(&closed_blocker).unwrap(),
            &root,
        )
        .is_err(),
        "KSB-B01 fora de OPEN deve falhar fechado"
    );

    let mut accepted_adr = base_json.clone();
    accepted_adr["pending_adrs"][0]["status"] = json!("ACCEPTED");
    assert!(
        validate_kernel_security_baseline_v0_1(
            &md_content,
            &serde_json::to_string(&accepted_adr).unwrap(),
            &root,
        )
        .is_err(),
        "ADR-KSB-001 fora de PENDING deve falhar fechado"
    );

    // 8. Promoção falsa de estado normativo no Markdown.
    let bad_md_promotion = format!("{md_content}\nStatus atualizado: FREEZE_AUTHORIZED.\n");
    assert!(
        validate_kernel_security_baseline_v0_1(&bad_md_promotion, &json_content, &root).is_err(),
        "promoção falsa FREEZE_AUTHORIZED no Markdown deve falhar fechado"
    );
}

fn validate_polyglot_baseline_status(manifest: &Value, root: &Path) -> Result<(), String> {
    if manifest.get("schema_version").and_then(Value::as_str)
        != Some("arkhe.polyglot.baseline.status.v0.1")
    {
        return Err(
            "schema_version inválido em docs/contracts/ARKHE-POLYGLOT-BASELINE-STATUS.json".into(),
        );
    }
    if manifest.get("contract_id").and_then(Value::as_str)
        != Some("ARKHE-POLYGLOT-BASELINE-STATUS-v0.1")
    {
        return Err(
            "contract_id inválido em docs/contracts/ARKHE-POLYGLOT-BASELINE-STATUS.json".into(),
        );
    }
    if manifest.get("status").and_then(Value::as_str) != Some("SPECIFIED_DRAFT") {
        return Err(
            "status epistêmico do manifesto poliglota deve permanecer SPECIFIED_DRAFT".into(),
        );
    }
    if manifest.get("substrate").and_then(Value::as_str)
        != Some("ARKHE-OS / LINUX-KERNEL-SUBSTRATE")
    {
        return Err("substrato canônico divergente no manifesto poliglota".into());
    }

    // Travas epistêmicas obrigatórias: IMPLEMENTATION = NOT_AUTHORIZED, PARSERS = NOT_AUTHORIZED e FREEZE = NOT_AUTHORIZED.
    for ptr in [
        "/epistemic_policy/implementation",
        "/epistemic_policy/parsers",
        "/epistemic_policy/freeze",
        "/gates/implementation",
        "/gates/parsers",
        "/gates/freeze",
    ] {
        if manifest.pointer(ptr).and_then(Value::as_str) != Some("NOT_AUTHORIZED") {
            return Err(format!(
                "violação epistêmica poliglota: {ptr} deve permanecer estritamente NOT_AUTHORIZED"
            ));
        }
    }
    if manifest
        .pointer("/epistemic_policy/local_equals_verified")
        .and_then(Value::as_bool)
        != Some(false)
    {
        return Err(
            "violação epistêmica poliglota: local_equals_verified deve permanecer false".into(),
        );
    }

    // Contrato binário ARKHEIPC publicado e reconciliado no SSOT único Fase F0 (84B + trailer 32B).
    let expected_ipc_contract_ref =
        "docs/contracts/ARKHE-POLYGLOT-INTEROPERABILITY-CONTRACT-v0.1.json";
    if manifest
        .pointer("/arkheipc_contract/contract_id")
        .and_then(Value::as_str)
        != Some("ARKHEIPC")
        || manifest
            .pointer("/arkheipc_contract/status")
            .and_then(Value::as_str)
            != Some("PUBLISHED_SPECIFIED_DRAFT")
        || manifest
            .pointer("/arkheipc_contract/contract_ref")
            .and_then(Value::as_str)
            != Some(expected_ipc_contract_ref)
        || manifest
            .pointer("/arkheipc_contract/header_bytes")
            .and_then(Value::as_u64)
            != Some(84)
        || manifest
            .pointer("/arkheipc_contract/frame_digest_bytes")
            .and_then(Value::as_u64)
            != Some(32)
        || manifest
            .pointer("/arkheipc_contract/domain_separator")
            .and_then(Value::as_str)
            != Some("ARKHE:POLYGLOT:FRAME:V1\0")
        || manifest
            .pointer("/deferred_scope/arkheipc/contract_ref")
            .and_then(Value::as_str)
            != Some(expected_ipc_contract_ref)
        || manifest
            .pointer("/deferred_scope/arkheipc/status")
            .and_then(Value::as_str)
            != Some("PUBLISHED_SPECIFIED_DRAFT")
        || manifest
            .pointer("/gates/arkheipc_binary_contract")
            .and_then(Value::as_str)
            != Some("PUBLISHED_SPECIFIED_DRAFT")
        || manifest
            .pointer("/epistemic_policy/arkheipc_binary_contract")
            .and_then(Value::as_str)
            != Some("PUBLISHED_SPECIFIED_DRAFT")
        || manifest
            .pointer("/closure/arkheipc_published")
            .and_then(Value::as_bool)
            != Some(true)
        || manifest
            .pointer("/closure/arkheipc_contract_path")
            .and_then(Value::as_str)
            != Some(expected_ipc_contract_ref)
        || !root.join(expected_ipc_contract_ref).is_file()
    {
        return Err(
            "contrato binário ARKHEIPC deve estar publicado e reconciliado no SSOT Fase F0 (84B + trailer 32B + ARKHE:POLYGLOT:FRAME:V1\\0)"
                .into(),
        );
    }

    // Cobertura exata de LANG-001..LANG-015 com implementação bloqueada.
    let languages = manifest
        .get("languages")
        .and_then(Value::as_array)
        .ok_or_else(|| "campo languages ausente no manifesto poliglota".to_string())?;
    let mut lang_ids = Vec::with_capacity(languages.len());
    for entry in languages {
        let id = entry
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| "entrada em languages sem id".to_string())?;
        if entry
            .get("language")
            .and_then(Value::as_str)
            .is_none_or(|s| s.trim().is_empty())
        {
            return Err(format!("{id}: nome de linguagem ausente ou vazio"));
        }
        if entry.get("implementation_status").and_then(Value::as_str) != Some("NOT_AUTHORIZED") {
            return Err(format!(
                "violação epistêmica: {id} deve manter implementation_status = NOT_AUTHORIZED"
            ));
        }
        lang_ids.push(id);
    }
    validate_id_coverage("linguagem", REQUIRED_POLYGLOT_LANGUAGES, &lang_ids)?;

    // Cobertura exata de APL-C01..APL-C18 com referências válidas em docs/contracts/.
    let contracts = manifest
        .get("contracts")
        .and_then(Value::as_array)
        .ok_or_else(|| "campo contracts ausente no manifesto poliglota".to_string())?;
    let mut contract_ids = Vec::with_capacity(contracts.len());
    for entry in contracts {
        let id = entry
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| "entrada em contracts sem id".to_string())?;
        let contract_ref = entry
            .get("contract_ref")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("{id}: contract_ref ausente"))?;
        if !contract_ref.starts_with("docs/contracts/") {
            return Err(format!(
                "{id}: contract_ref '{contract_ref}' deve apontar para docs/contracts/"
            ));
        }
        let rel = Path::new(contract_ref);
        if rel.is_absolute()
            || rel
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::RootDir))
        {
            return Err(format!(
                "{id}: contract_ref '{contract_ref}' contém componente de caminho inválido"
            ));
        }
        let target = root.join(rel);
        let meta = fs::metadata(&target).map_err(|err| {
            format!(
                "{id}: referência de contrato inexistente em {}: {err}",
                target.display()
            )
        })?;
        if !meta.is_file() || meta.len() == 0 {
            return Err(format!(
                "{id}: referência de contrato '{}' não é um arquivo regular não vazio",
                contract_ref
            ));
        }
        contract_ids.push(id);
    }
    validate_id_coverage("contrato", REQUIRED_POLYGLOT_APL_CONTRACTS, &contract_ids)?;

    // Cobertura exata de APL-B01..APL-B15 todos em estado OPEN_BLOCKING.
    let blockers = manifest
        .get("blockers")
        .and_then(Value::as_array)
        .ok_or_else(|| "campo blockers ausente no manifesto poliglota".to_string())?;
    let mut blocker_ids = Vec::with_capacity(blockers.len());
    for entry in blockers {
        let id = entry
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| "entrada em blockers sem id".to_string())?;
        if entry.get("status").and_then(Value::as_str) != Some("OPEN_BLOCKING") {
            return Err(format!(
                "violação de trava poliglota: bloqueio {id} deve permanecer OPEN_BLOCKING neste baseline"
            ));
        }
        if entry
            .get("description")
            .and_then(Value::as_str)
            .is_none_or(|s| s.trim().is_empty())
        {
            return Err(format!("{id}: descrição do bloqueio ausente ou vazia"));
        }
        blocker_ids.push(id);
    }
    validate_id_coverage("bloqueio", REQUIRED_POLYGLOT_APL_BLOCKERS, &blocker_ids)?;

    if manifest
        .pointer("/closure/all_blockers_closed")
        .and_then(Value::as_bool)
        != Some(false)
        || manifest
            .pointer("/closure/open_blockers_count")
            .and_then(Value::as_u64)
            != Some(15)
        || manifest
            .pointer("/closure/homologation_report_path")
            .is_none_or(|v| !v.is_null())
    {
        return Err(
            "seção closure do manifesto poliglota deve registrar 15 bloqueios abertos e homologation_report_path=null"
                .into(),
        );
    }

    Ok(())
}

const REQUIRED_KERNEL_TM_EPISTEMIC_MARKERS: &[&str] = &[
    "THREAT_MODEL_DRAFT_ACCEPTABLE_FOR_REVIEW",
    "IMPLEMENTATION_NOT_AUTHORIZED",
    "TESTS_NOT_RUN",
    "HOMOLOGATION_NOT_ESTABLISHED",
    "FREEZE_NOT_AUTHORIZED",
];

const REQUIRED_KERNEL_TM_CLAUSES: &[&str] = &[
    "Comprometimento do kernel invalida serviços que dependem apenas dele",
    "`ActionGate` não é barreira única",
    "Integridade do ledger não prova completude de captura",
    "Formulações Públicas Permitidas vs. Proibidas",
    "ARKHE-OS-KERNEL-SECURITY-BASELINE-v0.1",
    "ARKHE-OS / LINUX-KERNEL-SUBSTRATE",
    "docs/threat-model.md",
    "AOS-T01..T24",
];

fn validate_kernel_threat_model_series(
    content: &str,
    label: &str,
    prefix: &str,
    start: usize,
    end: usize,
    width: usize,
) -> Result<(), String> {
    for idx in start..=end {
        let id = if width > 0 {
            format!("{prefix}{idx:0width$}")
        } else {
            format!("{prefix}{idx}")
        };
        let row_prefix = format!("| `{id}` |");
        if !content.lines().any(|line| line.starts_with(&row_prefix)) {
            return Err(format!(
                "matriz {label} incompleta em docs/ARKHE-OS-KERNEL-THREAT-MODEL-v0.1.md: linha `{id}` ausente"
            ));
        }
    }
    Ok(())
}

fn validate_kernel_threat_model_v0_1(kernel_tm: &str, artifact_tm: &str) -> Result<(), String> {
    for marker in REQUIRED_KERNEL_TM_EPISTEMIC_MARKERS {
        if !kernel_tm.contains(marker) {
            return Err(format!(
                "disciplina epistêmica violada: marcador obrigatório `{marker}` ausente em docs/ARKHE-OS-KERNEL-THREAT-MODEL-v0.1.md"
            ));
        }
    }

    for (idx, line) in kernel_tm.lines().enumerate() {
        let lower = line.to_lowercase();
        let mentions_forbidden_promotion = line.contains("IMPLEMENTATION_AUTHORIZED")
            || line.contains("HOMOLOGATION_ESTABLISHED")
            || line.contains("FREEZE_AUTHORIZED");
        if mentions_forbidden_promotion
            && !is_epistemic_prohibition_clause(&lower)
            && !has_explicit_terminology_negation(&lower)
            && !lower.contains("nenhuma transição")
        {
            return Err(format!(
                "promoção epistêmica prematura na linha {} de docs/ARKHE-OS-KERNEL-THREAT-MODEL-v0.1.md: {}",
                idx + 1,
                line.trim()
            ));
        }
    }

    validate_kernel_threat_model_series(kernel_tm, "P1..P10", "P", 1, 10, 0)?;
    validate_kernel_threat_model_series(kernel_tm, "K-I01..K-I12", "K-I", 1, 12, 2)?;
    validate_kernel_threat_model_series(kernel_tm, "A01..A18", "A", 1, 18, 2)?;
    validate_kernel_threat_model_series(kernel_tm, "TD0..TD8", "TD", 0, 8, 0)?;
    validate_kernel_threat_model_series(kernel_tm, "TB01..TB06", "TB", 1, 6, 2)?;
    validate_kernel_threat_model_series(kernel_tm, "ADV-01..ADV-08", "ADV-", 1, 8, 2)?;
    validate_kernel_threat_model_series(kernel_tm, "AC01..AC15", "AC", 1, 15, 2)?;
    validate_kernel_threat_model_series(kernel_tm, "SA01..SA12", "SA", 1, 12, 2)?;
    validate_kernel_threat_model_series(kernel_tm, "K-T01..K-T40", "K-T", 1, 40, 2)?;
    validate_kernel_threat_model_series(kernel_tm, "SC-01..SC-10", "SC-", 1, 10, 2)?;
    validate_kernel_threat_model_series(kernel_tm, "RR01..RR12", "RR", 1, 12, 2)?;
    validate_kernel_threat_model_series(kernel_tm, "KT-001..KT-016", "KT-", 1, 16, 3)?;
    validate_kernel_threat_model_series(kernel_tm, "KB01..KB10", "KB", 1, 10, 2)?;
    validate_kernel_threat_model_series(kernel_tm, "D01..D15", "D", 1, 15, 2)?;
    validate_kernel_threat_model_series(kernel_tm, "H0..H6", "H", 0, 6, 0)?;

    for clause in REQUIRED_KERNEL_TM_CLAUSES {
        if !kernel_tm.contains(clause) {
            return Err(format!(
                "cláusula normativa obrigatória ausente em docs/ARKHE-OS-KERNEL-THREAT-MODEL-v0.1.md: {clause}"
            ));
        }
    }

    for contract in REQUIRED_CONTRACTS {
        if !kernel_tm.contains(contract) {
            return Err(format!(
                "contrato obrigatório `{contract}` ausente na reconciliação de docs/ARKHE-OS-KERNEL-THREAT-MODEL-v0.1.md"
            ));
        }
    }

    for pointer in [
        "ARKHE-OS-KERNEL-THREAT-MODEL-v0.1.md",
        "K-T01..K-T40",
        "K-I01..K-I12",
    ] {
        if !artifact_tm.contains(pointer) {
            return Err(format!(
                "reconciliação bidirecional ausente em docs/threat-model.md: `{pointer}`"
            ));
        }
    }

    Ok(())
}

#[test]
fn test_polyglot_baseline_status_lock() {
    let root = repo_root();
    let manifest_path = root.join("docs/contracts/ARKHE-POLYGLOT-BASELINE-STATUS.json");
    let raw = fs::read_to_string(&manifest_path).unwrap_or_else(|err| {
        panic!(
            "Guardrail 1: manifesto poliglota obrigatório ausente em {}: {err}",
            manifest_path.display()
        )
    });
    let manifest: Value = serde_json::from_str(&raw)
        .expect("docs/contracts/ARKHE-POLYGLOT-BASELINE-STATUS.json deve ser JSON válido");

    validate_polyglot_baseline_status(&manifest, &root).unwrap_or_else(|err| {
        panic!("validação fail-closed do manifesto poliglota falhou: {err}");
    });

    // Negativo 1: promoção indevida de IMPLEMENTATION deve falhar fechado.
    let mut forged_impl = manifest.clone();
    forged_impl["gates"]["implementation"] = json!("AUTHORIZED");
    assert!(
        validate_polyglot_baseline_status(&forged_impl, &root).is_err(),
        "promoção indevida de gates.implementation deve ser rejeitada"
    );

    // Negativo 2: promoção indevida de FREEZE deve falhar fechado.
    let mut forged_freeze = manifest.clone();
    forged_freeze["epistemic_policy"]["freeze"] = json!("AUTHORIZED");
    assert!(
        validate_polyglot_baseline_status(&forged_freeze, &root).is_err(),
        "promoção indevida de epistemic_policy.freeze deve ser rejeitada"
    );

    // Negativo 3: remover LANG-015 deve falhar validação de cobertura.
    let mut missing_lang = manifest.clone();
    missing_lang["languages"]
        .as_array_mut()
        .unwrap()
        .retain(|item| item.get("id").and_then(Value::as_str) != Some("LANG-015"));
    assert!(
        validate_polyglot_baseline_status(&missing_lang, &root).is_err(),
        "ausência de LANG-015 deve falhar validação"
    );

    // Negativo 4: referência de contrato inexistente em docs/contracts/ deve falhar.
    let mut broken_ref = manifest.clone();
    broken_ref["contracts"][0]["contract_ref"] = json!("docs/contracts/INEXISTENTE.schema.json");
    assert!(
        validate_polyglot_baseline_status(&broken_ref, &root).is_err(),
        "referência de contrato inexistente deve falhar fechado"
    );

    // Negativo 5: fechar APL-B01 ou regredir status para OPEN no baseline inicial deve falhar.
    let mut closed_blocker = manifest.clone();
    closed_blocker["blockers"][0]["status"] = json!("CLOSED");
    assert!(
        validate_polyglot_baseline_status(&closed_blocker, &root).is_err(),
        "fechamento prematuro de APL-B01 deve ser rejeitado"
    );

    let mut legacy_open_blocker = manifest.clone();
    legacy_open_blocker["blockers"][3]["status"] = json!("OPEN");
    assert!(
        validate_polyglot_baseline_status(&legacy_open_blocker, &root).is_err(),
        "regressão de status OPEN vs OPEN_BLOCKING em APL-B04 deve ser rejeitada"
    );

    // Negativo 6: adulterar o contrato ARKHEIPC publicado no SSOT (header_bytes ou status FROZEN) deve falhar.
    let mut forged_ipc_hdr = manifest.clone();
    forged_ipc_hdr["arkheipc_contract"]["header_bytes"] = json!(48);
    assert!(
        validate_polyglot_baseline_status(&forged_ipc_hdr, &root).is_err(),
        "adulteração de arkheipc_contract.header_bytes != 84 deve ser rejeitada"
    );

    let mut forged_ipc = manifest.clone();
    forged_ipc["deferred_scope"]["arkheipc"]["status"] = json!("FROZEN");
    assert!(
        validate_polyglot_baseline_status(&forged_ipc, &root).is_err(),
        "promoção indevida de ARKHEIPC para FROZEN deve ser rejeitada"
    );

    let mut forged_unpublished = manifest.clone();
    forged_unpublished["closure"]["arkheipc_published"] = json!(false);
    assert!(
        validate_polyglot_baseline_status(&forged_unpublished, &root).is_err(),
        "divergência closure.arkheipc_published=false deve ser rejeitada"
    );

    // Negativo 7: promoção indevida de PARSERS deve falhar fechado.
    let mut forged_parsers = manifest;
    forged_parsers["gates"]["parsers"] = json!("AUTHORIZED");
    assert!(
        validate_polyglot_baseline_status(&forged_parsers, &root).is_err(),
        "promoção indevida de gates.parsers deve ser rejeitada"
    );
}

const EXPECTED_POLYGLOT_LANGUAGES_V0_1: &[(&str, &str, &str)] = &[
    ("LANG-001", "Go", "CLASS_A"),
    ("LANG-002", "Rust", "CLASS_A"),
    ("LANG-003", "Python", "CLASS_A"),
    ("LANG-004", "Lean 4", "CLASS_A"),
    ("LANG-005", "C", "CLASS_B"),
    ("LANG-006", "C++", "CLASS_B"),
    ("LANG-007", "TypeScript", "CLASS_B"),
    ("LANG-008", "SQL", "CLASS_B"),
    ("LANG-009", "SystemVerilog", "CLASS_C"),
    ("LANG-010", "Solidity", "CLASS_C"),
    ("LANG-011", "Assembly", "CLASS_C"),
    ("LANG-012", "Nix", "CLASS_D"),
    ("LANG-013", "HCL", "CLASS_D"),
    ("LANG-014", "Bash", "CLASS_D"),
    ("LANG-015", "CUDA C++", "CLASS_D"),
];

const CANONICAL_POLYGLOT_CLASSES: &[&str] = &["CLASS_A", "CLASS_B", "CLASS_C", "CLASS_D"];

const CANONICAL_EXCLUDED_POLYGLOT_LANGUAGES: &[&str] = &[
    "Julia", "R", "Java", "Kotlin", "Haskell", "Erlang", "Elixir", "OCaml", "Scala",
];

const EXCLUDED_POLYGLOT_LANGUAGES: &[&str] = CANONICAL_EXCLUDED_POLYGLOT_LANGUAGES;

const REMOVED_OUT_OF_INVENTORY_POLYGLOT_ENTRIES: &[&str] = &[
    "CDDL",
    "JavaScript",
    "Protocol Buffers",
    "Shell/POSIX",
    "TLA+",
    "WebAssembly",
];

fn validate_polyglot_excluded_list(node: &Value, field_label: &str) -> Result<(), String> {
    let items = node
        .get("excluded_languages_v0_1")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("campo excluded_languages_v0_1 ausente em {field_label}"))?;
    let mut seen = BTreeSet::new();
    for item in items {
        let lang = item.as_str().ok_or_else(|| {
            format!("entrada não-textual em {field_label}.excluded_languages_v0_1")
        })?;
        if !seen.insert(lang) {
            return Err(format!(
                "linguagem excluída duplicada '{lang}' em {field_label}.excluded_languages_v0_1"
            ));
        }
    }
    let expected: BTreeSet<&str> = EXCLUDED_POLYGLOT_LANGUAGES.iter().copied().collect();
    if seen != expected {
        return Err(format!(
            "lista excluded_languages_v0_1 divergente em {field_label}: obtido={seen:?} esperado={expected:?}"
        ));
    }
    Ok(())
}

fn validate_polyglot_adr033_and_schema_formats(
    node: &Value,
    field_label: &str,
) -> Result<(), String> {
    let exceptions = node
        .get("controlled_exceptions")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("campo controlled_exceptions ausente em {field_label}"))?;
    let has_adr_033 = exceptions.iter().any(|entry| {
        entry.get("adr_id").and_then(Value::as_str) == Some("ADR-033")
            && entry.get("classification").and_then(Value::as_str)
                == Some("CONTROLLED_MOBILE_EXCEPTION_OUT_OF_F0_BASELINE")
    });
    if !has_adr_033 {
        return Err(format!(
            "exceção mobile isolada ADR-033 ausente ou adulterada em {field_label}.controlled_exceptions"
        ));
    }

    let formats = node
        .get("contract_schema_formats")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("campo contract_schema_formats ausente em {field_label}"))?;
    let has_cddl = formats
        .iter()
        .any(|entry| entry.get("format").and_then(Value::as_str) == Some("CDDL"));
    if !has_cddl {
        return Err(format!(
            "formato de schema CDDL deve estar registrado em {field_label}.contract_schema_formats"
        ));
    }
    Ok(())
}

fn validate_polyglot_baseline_and_contract_parity(
    baseline: &Value,
    interop_contract: &Value,
    reconciliation_md: &str,
    golden_vectors: &Value,
) -> Result<(), String> {
    let manifest = interop_contract.get("x-aos-contract").ok_or_else(|| {
        "x-aos-contract ausente em ARKHE-POLYGLOT-INTEROPERABILITY-CONTRACT-v0.1.json".to_string()
    })?;

    // 1. Paridade 1-para-1 de LANG-001..LANG-015 (Classes CLASS_A..CLASS_D) entre baseline, contrato
    //    e documento de reconciliação, com bloqueio explícito das 9 linguagens excluídas v0.1 e das
    //    6 entradas removidas do inventário de runtime.
    let baseline_langs = baseline
        .get("languages")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            "campo languages ausente em ARKHE-POLYGLOT-BASELINE-STATUS.json".to_string()
        })?;
    let contract_langs = manifest
        .get("language_profiles")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            "campo language_profiles ausente em ARKHE-POLYGLOT-INTEROPERABILITY-CONTRACT-v0.1.json"
                .to_string()
        })?;

    if baseline_langs.len() != EXPECTED_POLYGLOT_LANGUAGES_V0_1.len()
        || contract_langs.len() != EXPECTED_POLYGLOT_LANGUAGES_V0_1.len()
    {
        return Err(format!(
            "contagem divergente de linguagens: baseline={} contrato={} esperado={}",
            baseline_langs.len(),
            contract_langs.len(),
            EXPECTED_POLYGLOT_LANGUAGES_V0_1.len()
        ));
    }

    let mut baseline_lang_map = BTreeMap::new();
    for entry in baseline_langs {
        let id = entry["id"]
            .as_str()
            .ok_or_else(|| "id ausente em baseline.languages".to_string())?;
        let lang = entry["language"]
            .as_str()
            .ok_or_else(|| format!("{id}: language ausente em baseline.languages"))?;
        let lang_class = entry["language_class"]
            .as_str()
            .ok_or_else(|| format!("{id}: language_class ausente em baseline.languages"))?;
        if EXCLUDED_POLYGLOT_LANGUAGES
            .iter()
            .any(|excluded| excluded.eq_ignore_ascii_case(lang))
        {
            return Err(format!(
                "linguagem excluída '{lang}' não permitida em baseline.languages ({id})"
            ));
        }
        if REMOVED_OUT_OF_INVENTORY_POLYGLOT_ENTRIES
            .iter()
            .any(|removed| removed.eq_ignore_ascii_case(lang))
        {
            return Err(format!(
                "entrada fora do inventário v0.1 '{lang}' não permitida em baseline.languages ({id})"
            ));
        }
        if baseline_lang_map.insert(id, (lang, lang_class)).is_some() {
            return Err(format!("id duplicado '{id}' em baseline.languages"));
        }
    }

    let mut contract_lang_map = BTreeMap::new();
    for entry in contract_langs {
        let id = entry["id"]
            .as_str()
            .ok_or_else(|| "id ausente em contract.language_profiles".to_string())?;
        let lang = entry["language"]
            .as_str()
            .ok_or_else(|| format!("{id}: language ausente em contract.language_profiles"))?;
        let lang_class = entry["language_class"]
            .as_str()
            .ok_or_else(|| format!("{id}: language_class ausente em contract.language_profiles"))?;
        if EXCLUDED_POLYGLOT_LANGUAGES
            .iter()
            .any(|excluded| excluded.eq_ignore_ascii_case(lang))
        {
            return Err(format!(
                "linguagem excluída '{lang}' não permitida em contract.language_profiles ({id})"
            ));
        }
        if REMOVED_OUT_OF_INVENTORY_POLYGLOT_ENTRIES
            .iter()
            .any(|removed| removed.eq_ignore_ascii_case(lang))
        {
            return Err(format!(
                "entrada fora do inventário v0.1 '{lang}' não permitida em contract.language_profiles ({id})"
            ));
        }
        if contract_lang_map.insert(id, (lang, lang_class)).is_some() {
            return Err(format!("id duplicado '{id}' em contract.language_profiles"));
        }
    }

    for (expected_id, expected_lang, expected_class) in EXPECTED_POLYGLOT_LANGUAGES_V0_1 {
        let b_pair = baseline_lang_map
            .get(expected_id)
            .ok_or_else(|| format!("{expected_id} ausente em baseline.languages"))?;
        let c_pair = contract_lang_map
            .get(expected_id)
            .ok_or_else(|| format!("{expected_id} ausente em contract.language_profiles"))?;
        if b_pair != c_pair {
            return Err(format!(
                "divergência de paridade em {expected_id}: baseline={b_pair:?} != contrato={c_pair:?}"
            ));
        }
        if *b_pair != (*expected_lang, *expected_class) {
            return Err(format!(
                "inventário v0.1 adulterado em {expected_id}: obtido={b_pair:?} esperado=({expected_lang}, {expected_class})"
            ));
        }
        let expected_md_token = format!("`{expected_id}` ({expected_lang})");
        if !reconciliation_md.contains(&expected_md_token) {
            return Err(format!(
                "ARKHE-POLYGLOT-RECONCILIATION-v0.1.md ausente do mapeamento canônico '{expected_md_token}'"
            ));
        }
        let expected_class_token = format!("`{expected_class}`");
        if !reconciliation_md.contains(&expected_class_token) {
            return Err(format!(
                "ARKHE-POLYGLOT-RECONCILIATION-v0.1.md ausente da classe canônica '{expected_class_token}'"
            ));
        }
    }

    validate_polyglot_excluded_list(baseline, "ARKHE-POLYGLOT-BASELINE-STATUS.json")?;
    validate_polyglot_excluded_list(
        manifest,
        "ARKHE-POLYGLOT-INTEROPERABILITY-CONTRACT-v0.1.json",
    )?;
    validate_polyglot_adr033_and_schema_formats(baseline, "ARKHE-POLYGLOT-BASELINE-STATUS.json")?;
    validate_polyglot_adr033_and_schema_formats(
        manifest,
        "ARKHE-POLYGLOT-INTEROPERABILITY-CONTRACT-v0.1.json",
    )?;

    for excluded in EXCLUDED_POLYGLOT_LANGUAGES {
        let excluded_token = format!("`{excluded}`");
        if !reconciliation_md.contains(&excluded_token) {
            return Err(format!(
                "ARKHE-POLYGLOT-RECONCILIATION-v0.1.md deve registrar exclusão explícita {excluded_token}"
            ));
        }
    }
    if !reconciliation_md.contains("ADR-033")
        || !reconciliation_md.contains("contract_schema_formats")
    {
        return Err(
            "ARKHE-POLYGLOT-RECONCILIATION-v0.1.md deve registrar exceção ADR-033 e contract_schema_formats"
                .into(),
        );
    }

    // 1b. Paridade das Classes A–D e do catálogo explícito das 9 linguagens excluídas.
    let baseline_classes = baseline
        .get("language_classes")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            "campo language_classes ausente em ARKHE-POLYGLOT-BASELINE-STATUS.json".to_string()
        })?;
    let contract_classes = manifest
        .get("language_classes")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            "campo language_classes ausente em ARKHE-POLYGLOT-INTEROPERABILITY-CONTRACT-v0.1.json"
                .to_string()
        })?;
    if baseline_classes.len() != CANONICAL_POLYGLOT_CLASSES.len()
        || contract_classes.len() != CANONICAL_POLYGLOT_CLASSES.len()
    {
        return Err("language_classes deve declarar exatamente CLASS_A..CLASS_D".to_string());
    }
    for class_id in CANONICAL_POLYGLOT_CLASSES {
        let b_desc = baseline_classes
            .get(*class_id)
            .and_then(Value::as_str)
            .ok_or_else(|| format!("classe '{class_id}' ausente em baseline.language_classes"))?;
        let c_desc = contract_classes
            .get(*class_id)
            .and_then(Value::as_str)
            .ok_or_else(|| format!("classe '{class_id}' ausente em contract.language_classes"))?;
        if b_desc.trim().is_empty() || b_desc != c_desc {
            return Err(format!(
                "divergência em language_classes.{class_id} entre baseline e contrato"
            ));
        }
    }

    fn extract_excluded<'a>(
        arr: Option<&'a Vec<Value>>,
        label: &str,
    ) -> Result<BTreeMap<&'a str, Option<&'a str>>, String> {
        let items = arr.ok_or_else(|| format!("campo excluded_languages ausente em {label}"))?;
        let mut map = BTreeMap::new();
        for item in items {
            let lang = item
                .get("language")
                .and_then(Value::as_str)
                .ok_or_else(|| format!("entrada sem language em {label}.excluded_languages"))?;
            let exts = item
                .get("extensions")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    format!("{lang}: extensions ausente em {label}.excluded_languages")
                })?;
            if exts.is_empty() {
                return Err(format!(
                    "{lang}: extensions vazio em {label}.excluded_languages"
                ));
            }
            let adr = item.get("adr_exception").and_then(Value::as_str);
            if map.insert(lang, adr).is_some() {
                return Err(format!("linguagem excluída duplicada '{lang}' em {label}"));
            }
        }
        Ok(map)
    }

    let baseline_excluded = extract_excluded(
        baseline.get("excluded_languages").and_then(Value::as_array),
        "baseline",
    )?;
    let contract_excluded = extract_excluded(
        manifest.get("excluded_languages").and_then(Value::as_array),
        "contract",
    )?;
    if baseline_excluded.len() != CANONICAL_EXCLUDED_POLYGLOT_LANGUAGES.len()
        || contract_excluded.len() != CANONICAL_EXCLUDED_POLYGLOT_LANGUAGES.len()
    {
        return Err(format!(
            "excluded_languages deve declarar exatamente as {} linguagens excluídas oficiais",
            CANONICAL_EXCLUDED_POLYGLOT_LANGUAGES.len()
        ));
    }
    for &excluded_lang in CANONICAL_EXCLUDED_POLYGLOT_LANGUAGES {
        let b_adr = baseline_excluded
            .get(excluded_lang)
            .ok_or_else(|| format!("linguagem excluída '{excluded_lang}' ausente em baseline"))?;
        let c_adr = contract_excluded
            .get(excluded_lang)
            .ok_or_else(|| format!("linguagem excluída '{excluded_lang}' ausente em contract"))?;
        let expected_adr = if excluded_lang == "Kotlin" {
            Some("ADR-033")
        } else {
            None
        };
        if b_adr != c_adr || *b_adr != expected_adr {
            return Err(format!(
                "política ADR divergente para linguagem excluída '{excluded_lang}': baseline={b_adr:?} contract={c_adr:?} esperado={expected_adr:?}"
            ));
        }
    }

    // 2. Paridade 1-para-1 de APL-C01..APL-C18 (id, contract_id, contract_ref) entre os dois JSONs e o Markdown.
    let baseline_contracts = baseline
        .get("contracts")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            "campo contracts ausente em ARKHE-POLYGLOT-BASELINE-STATUS.json".to_string()
        })?;
    let contract_matrix = manifest
        .get("reconciliation_matrix")
        .and_then(Value::as_array)
        .ok_or_else(|| "campo reconciliation_matrix ausente em ARKHE-POLYGLOT-INTEROPERABILITY-CONTRACT-v0.1.json".to_string())?;

    let mut baseline_apl_map = BTreeMap::new();
    for entry in baseline_contracts {
        let id = entry["id"]
            .as_str()
            .ok_or_else(|| "id ausente em baseline.contracts".to_string())?;
        let target_id = entry["contract_id"]
            .as_str()
            .ok_or_else(|| format!("{id}: contract_id ausente em baseline.contracts"))?;
        let target_ref = entry["contract_ref"]
            .as_str()
            .ok_or_else(|| format!("{id}: contract_ref ausente em baseline.contracts"))?;
        if baseline_apl_map
            .insert(id, (target_id, target_ref))
            .is_some()
        {
            return Err(format!("id duplicado '{id}' em baseline.contracts"));
        }
    }

    let mut contract_apl_map = BTreeMap::new();
    for entry in contract_matrix {
        let id = entry["apl_contract_id"]
            .as_str()
            .ok_or_else(|| "apl_contract_id ausente em reconciliation_matrix".to_string())?;
        let target_id = entry["target_contract_id"]
            .as_str()
            .ok_or_else(|| format!("{id}: target_contract_id ausente em reconciliation_matrix"))?;
        let target_ref = entry["target_schema_path"]
            .as_str()
            .ok_or_else(|| format!("{id}: target_schema_path ausente em reconciliation_matrix"))?;
        if contract_apl_map
            .insert(id, (target_id, target_ref))
            .is_some()
        {
            return Err(format!("id duplicado '{id}' em reconciliation_matrix"));
        }
    }

    for apl_id in REQUIRED_POLYGLOT_APL_CONTRACTS {
        let b_pair = baseline_apl_map
            .get(apl_id)
            .ok_or_else(|| format!("{apl_id} ausente em baseline.contracts"))?;
        let c_pair = contract_apl_map
            .get(apl_id)
            .ok_or_else(|| format!("{apl_id} ausente em reconciliation_matrix"))?;
        if b_pair != c_pair {
            return Err(format!(
                "divergência de paridade em {apl_id}: baseline={b_pair:?} != contrato={c_pair:?}"
            ));
        }
        let expected_row_prefix = format!("| `{apl_id}` |");
        let matching_row = reconciliation_md
            .lines()
            .find(|line| line.starts_with(&expected_row_prefix))
            .ok_or_else(|| {
                format!("linha '{expected_row_prefix}' ausente em ARKHE-POLYGLOT-RECONCILIATION-v0.1.md")
            })?;
        if !matching_row.contains(b_pair.0) || !matching_row.contains(b_pair.1) {
            return Err(format!(
                "linha {apl_id} em ARKHE-POLYGLOT-RECONCILIATION-v0.1.md diverge de ({}, {})",
                b_pair.0, b_pair.1
            ));
        }
    }

    // 2b. Paridade estrita 1-para-1 de APL-B01..APL-B15 (id, OPEN_BLOCKING, description == summary).
    validate_polyglot_apl_blockers_ssot_parity(baseline, interop_contract)?;

    // 3. Paridade do separador de domínio ARKHE:POLYGLOT:FRAME:V1\x00 e contrato ARKHEIPC de 84B + trailer 32B.
    let frame_digest = &manifest["arkheipc_binary_spec"]["frame_digest"];
    if frame_digest["domain_separator_ascii"].as_str() != Some("ARKHE:POLYGLOT:FRAME:V1")
        || frame_digest["domain_separator_null_terminated"].as_str()
            != Some("ARKHE:POLYGLOT:FRAME:V1\\x00")
        || frame_digest["domain_separator_null_terminated_hex"].as_str()
            != Some("41524b48453a504f4c59474c4f543a4652414d453a563100")
        || !frame_digest["formula"].as_str().is_some_and(|f| {
            f.contains("ARKHE:POLYGLOT:FRAME:V1\\x00") && !f.contains("ARKHEIPC/FRAME/v1")
        })
    {
        return Err(
            "separador de domínio em ARKHE-POLYGLOT-INTEROPERABILITY-CONTRACT-v0.1.json deve ser ARKHE:POLYGLOT:FRAME:V1\\x00"
                .into(),
        );
    }
    if !reconciliation_md.contains("ARKHE:POLYGLOT:FRAME:V1\\x00")
        || reconciliation_md.contains("ARKHEIPC/FRAME/v1")
    {
        return Err(
            "ARKHE-POLYGLOT-RECONCILIATION-v0.1.md deve usar ARKHE:POLYGLOT:FRAME:V1\\x00 sem resíduo de ARKHEIPC/FRAME/v1"
                .into(),
        );
    }

    // 4. Paridade de publicação ARKHEIPC (arkheipc_published=true) e travas epistêmicas NOT_AUTHORIZED.
    if baseline
        .pointer("/closure/arkheipc_published")
        .and_then(Value::as_bool)
        != Some(true)
        || manifest["arkheipc_binary_spec"]["header_bytes"].as_u64() != Some(84)
        || baseline
            .pointer("/gates/implementation")
            .and_then(Value::as_str)
            != Some("NOT_AUTHORIZED")
        || baseline.pointer("/gates/freeze").and_then(Value::as_str) != Some("NOT_AUTHORIZED")
        || manifest["governance_locks"]["implementation_status"].as_str() != Some("NOT_AUTHORIZED")
        || manifest["governance_locks"]["freeze_status"].as_str() != Some("NOT_AUTHORIZED")
    {
        return Err(
            "paridade de arkheipc_published=true, header_bytes=84 e travas NOT_AUTHORIZED violada"
                .into(),
        );
    }

    // 5. Marcação explícita da migração concluída dos golden vectors para 84B + trailer 32B.
    if golden_vectors
        .pointer("/migration_status/status")
        .and_then(Value::as_str)
        != Some("MIGRATED_TO_84B_HEADER_WITH_32B_TRAILER")
        || golden_vectors
            .pointer("/migration_status/target_header_bytes")
            .and_then(Value::as_u64)
            != Some(84)
        || golden_vectors
            .pointer("/migration_status/target_trailer_digest_bytes")
            .and_then(Value::as_u64)
            != Some(32)
        || golden_vectors
            .pointer("/migration_status/target_domain_separator")
            .and_then(Value::as_str)
            != Some("ARKHE:POLYGLOT:FRAME:V1\\x00")
    {
        return Err(
            "arkhe-polyglot-c14n-001-golden-vectors.json deve estar marcado como MIGRATED_TO_84B_HEADER_WITH_32B_TRAILER"
                .into(),
        );
    }

    Ok(())
}

fn validate_polyglot_f0_ssot_cross_artifact_parity(
    interop_contract: &Value,
    baseline_status: &Value,
    golden_vectors: &Value,
    cbor_corpus: &Value,
    reconciliation_md: &str,
    adr_md: &str,
) -> Result<(), String> {
    validate_polyglot_baseline_and_contract_parity(
        baseline_status,
        interop_contract,
        reconciliation_md,
        golden_vectors,
    )?;

    let interop_manifest = interop_contract
        .get("x-aos-contract")
        .ok_or_else(|| "x-aos-contract ausente em INTEROPERABILITY-CONTRACT".to_string())?;

    // 1. Paridade do layout ARKHEIPC (header_bytes == 84, trailer 32B) e domain separator único.
    let expected_domain = "ARKHE:POLYGLOT:FRAME:V1\0";
    let interop_header_bytes = interop_manifest["arkheipc_binary_spec"]["header_bytes"].as_u64();
    let baseline_header_bytes = baseline_status["arkheipc_contract"]["header_bytes"].as_u64();
    let corpus_header_bytes = cbor_corpus["frame_digest_spec"]["header_bytes"].as_u64();
    let golden_header_bytes =
        golden_vectors["golden_vectors"]["arkheipc_153b"]["header_bytes"].as_u64();
    if interop_header_bytes != Some(84)
        || baseline_header_bytes != Some(84)
        || corpus_header_bytes != Some(84)
        || golden_header_bytes != Some(84)
    {
        return Err(format!(
            "split-brain de header_bytes ARKHEIPC detectado: interop={interop_header_bytes:?}, baseline={baseline_header_bytes:?}, corpus={corpus_header_bytes:?}, golden={golden_header_bytes:?}"
        ));
    }

    let interop_domain =
        interop_manifest["arkheipc_binary_spec"]["frame_digest"]["domain_separator"].as_str();
    let baseline_domain = baseline_status["arkheipc_contract"]["domain_separator"].as_str();
    let corpus_domain = cbor_corpus["frame_digest_spec"]["domain_separator"].as_str();
    let golden_domain =
        golden_vectors["golden_vectors"]["arkheipc_153b"]["domain_separator"].as_str();
    if interop_domain != Some(expected_domain)
        || baseline_domain != Some(expected_domain)
        || corpus_domain != Some(expected_domain)
        || golden_domain != Some(expected_domain)
    {
        return Err(format!(
            "split-brain de domain_separator detectado: interop={interop_domain:?}, baseline={baseline_domain:?}, corpus={corpus_domain:?}, golden={golden_domain:?}"
        ));
    }

    // 2. Sincronismo exato dos golden vectors ARKHEIPC (153B) e ARKHE-CBOR-C14N-1 (289B) entre catálogo ADR e corpus CBOR.
    let g_hex = golden_vectors["golden_vectors"]["arkheipc_153b"]["raw_hex"].as_str();
    let c_hex = cbor_corpus["golden_vectors"]["arkheipc_153b"]["frame_hex"].as_str();
    if g_hex.is_none() || g_hex != c_hex {
        return Err("golden vector arkheipc_153b diverge entre catálogo ADR e corpus CBOR".into());
    }
    let g289_hex = golden_vectors["golden_vectors"]["arkhe_cbor_c14n_1_289b"]["raw_hex"].as_str();
    let c289_hex = cbor_corpus["golden_vectors"]["arkhe_cbor_c14n_1_289b"]["cbor_hex"].as_str();
    let g289_sha = golden_vectors["golden_vectors"]["arkhe_cbor_c14n_1_289b"]["sha256"].as_str();
    let c289_sha = cbor_corpus["golden_vectors"]["arkhe_cbor_c14n_1_289b"]["sha256"].as_str();
    if g289_hex.is_none()
        || g289_hex != c289_hex
        || g289_sha != Some(EXPECTED_ARKHE_CBOR_C14N_1_289B_SHA256)
        || g289_sha != c289_sha
    {
        return Err(
            "golden vector único arkhe_cbor_c14n_1_289b diverge entre catálogo ADR e corpus CBOR"
                .into(),
        );
    }

    // 2b. Rastreabilidade 16/16 de go_test_id na matriz adversarial PL-T001..PL-T016 do contrato.
    let scenarios = interop_manifest["adversarial_scenarios"]
        .as_array()
        .ok_or_else(|| "adversarial_scenarios ausente em INTEROPERABILITY-CONTRACT".to_string())?;
    if scenarios.len() != 16 {
        return Err(format!(
            "adversarial_scenarios deve conter exatamente 16 entradas, obtidas {}",
            scenarios.len()
        ));
    }
    for (idx, scenario) in scenarios.iter().enumerate() {
        let scenario_id = format!("PL-T{:03}", idx + 1);
        let actual_id = scenario["id"].as_str().unwrap_or("");
        if actual_id != scenario_id {
            return Err(format!(
                "adversarial_scenarios[{idx}] id divergente: esperado={scenario_id}, obtido={actual_id}"
            ));
        }
        let expected_go_id = format!(
            "rafael-arkhe/arkhe-chain:evidence/aaca-evidence-api/cbor_polyglot_conformance_test.go::TestArkhePolyglotCborCorpusConformance/AdversarialMatrixPLT001ToT016#{scenario_id}"
        );
        if scenario["go_test_id"].as_str() != Some(expected_go_id.as_str()) {
            return Err(format!(
                "{scenario_id}: go_test_id ausente ou divergente em INTEROPERABILITY-CONTRACT"
            ));
        }
    }

    // 3. Preservação do namespace dedicado POLY-CBOR-* no corpus plano (PR #647).
    if cbor_corpus["vector_id_namespace"].as_str() != Some("POLY-CBOR-*") {
        return Err(
            "corpus plano arkhe-polyglot-cbor-corpus-v0.1.json deve preservar vector_id_namespace = POLY-CBOR-*"
                .into(),
        );
    }

    // 4. Proibição fail-closed do separador de domínio revogado `ARKHEIPC/FRAME/v1` em todos os artefatos.
    let serialized_artifacts = [
        ("INTEROP-CONTRACT", interop_contract.to_string()),
        ("BASELINE-STATUS", baseline_status.to_string()),
        ("GOLDEN-VECTORS", golden_vectors.to_string()),
        ("CBOR-CORPUS", cbor_corpus.to_string()),
        ("RECONCILIATION-MD", reconciliation_md.to_string()),
        ("ADR-MD", adr_md.to_string()),
    ];
    for (name, text) in &serialized_artifacts {
        if text.contains("ARKHEIPC/FRAME/v1") {
            return Err(format!(
                "separador de domínio revogado 'ARKHEIPC/FRAME/v1' encontrado em {name}"
            ));
        }
    }

    Ok(())
}

/// Guarda de paridade cruzada fail-closed entre `ARKHE-POLYGLOT-BASELINE-STATUS.json`,
/// `ARKHE-POLYGLOT-INTEROPERABILITY-CONTRACT-v0.1.json`, `ARKHE-POLYGLOT-RECONCILIATION-v0.1.md`
/// e `arkhe-polyglot-c14n-001-golden-vectors.json` (LANG-001..015, APL-C01..C18,
/// separador `ARKHE:POLYGLOT:FRAME:V1\x00`, `arkheipc_published: true` e migração 84B + trailer 32B).
#[test]
fn test_polyglot_baseline_and_interop_contract_cross_parity() {
    let root = repo_root();
    let baseline: Value = serde_json::from_str(
        &fs::read_to_string(root.join("docs/contracts/ARKHE-POLYGLOT-BASELINE-STATUS.json"))
            .expect("ARKHE-POLYGLOT-BASELINE-STATUS.json deve existir"),
    )
    .expect("ARKHE-POLYGLOT-BASELINE-STATUS.json deve ser JSON válido");
    let interop_contract =
        load_contract_schema("docs/contracts/ARKHE-POLYGLOT-INTEROPERABILITY-CONTRACT-v0.1.json");
    let reconciliation_md =
        fs::read_to_string(root.join("docs/contracts/ARKHE-POLYGLOT-RECONCILIATION-v0.1.md"))
            .expect("ARKHE-POLYGLOT-RECONCILIATION-v0.1.md deve existir");
    let golden_vectors: Value = serde_json::from_str(
        &fs::read_to_string(
            root.join("docs/contracts/vectors/arkhe-polyglot-c14n-001-golden-vectors.json"),
        )
        .expect("arkhe-polyglot-c14n-001-golden-vectors.json deve existir"),
    )
    .expect("arkhe-polyglot-c14n-001-golden-vectors.json deve ser JSON válido");

    validate_polyglot_baseline_and_contract_parity(
        &baseline,
        &interop_contract,
        &reconciliation_md,
        &golden_vectors,
    )
    .unwrap_or_else(|err| panic!("paridade cruzada poliglota falhou: {err}"));

    // Negativo 1: divergência em LANG-007 entre baseline e contrato deve falhar fechado.
    let mut drifted_lang = baseline.clone();
    drifted_lang["languages"][6]["language"] = json!("Lua");
    assert!(
        validate_polyglot_baseline_and_contract_parity(
            &drifted_lang,
            &interop_contract,
            &reconciliation_md,
            &golden_vectors,
        )
        .is_err(),
        "divergência de nome em LANG-007 entre os dois JSONs deve falhar fechado"
    );

    // Negativo 2: reinserção de qualquer linguagem excluída v0.1 em ambos os JSONs deve falhar fechado.
    for excluded_lang in CANONICAL_EXCLUDED_POLYGLOT_LANGUAGES {
        let mut excluded_baseline = baseline.clone();
        let mut excluded_contract = interop_contract.clone();
        excluded_baseline["languages"][6]["language"] = json!(excluded_lang);
        excluded_contract["x-aos-contract"]["language_profiles"][6]["language"] =
            json!(excluded_lang);
        assert!(
            validate_polyglot_baseline_and_contract_parity(
                &excluded_baseline,
                &excluded_contract,
                &reconciliation_md,
                &golden_vectors,
            )
            .is_err(),
            "reinserção de linguagem excluída ({excluded_lang}) deve falhar fechado"
        );
    }

    // Negativo 2b: adulteração de classe (CLASS_A -> CLASS_D em LANG-001) deve falhar fechado.
    let mut forged_class_baseline = baseline.clone();
    let mut forged_class_contract = interop_contract.clone();
    forged_class_baseline["languages"][0]["language_class"] = json!("CLASS_D");
    forged_class_contract["x-aos-contract"]["language_profiles"][0]["language_class"] =
        json!("CLASS_D");
    assert!(
        validate_polyglot_baseline_and_contract_parity(
            &forged_class_baseline,
            &forged_class_contract,
            &reconciliation_md,
            &golden_vectors,
        )
        .is_err(),
        "adulteração de language_class em LANG-001 (CLASS_A -> CLASS_D) deve falhar fechado"
    );

    // Negativo 2c: reintrodução das 6 entradas removidas do vetor LANG-001..015 deve falhar fechado.
    for removed_entry in REMOVED_OUT_OF_INVENTORY_POLYGLOT_ENTRIES {
        let mut reintroduced_baseline = baseline.clone();
        let mut reintroduced_contract = interop_contract.clone();
        reintroduced_baseline["languages"][12]["language"] = json!(removed_entry);
        reintroduced_contract["x-aos-contract"]["language_profiles"][12]["language"] =
            json!(removed_entry);
        assert!(
            validate_polyglot_baseline_and_contract_parity(
                &reintroduced_baseline,
                &reintroduced_contract,
                &reconciliation_md,
                &golden_vectors,
            )
            .is_err(),
            "reintrodução de entrada fora do inventário ({removed_entry}) deve falhar fechado"
        );
    }

    // Negativo 2d: remoção de linguagem da lista excluded_languages_v0_1 deve falhar fechado.
    let mut truncated_excluded = baseline.clone();
    truncated_excluded["excluded_languages_v0_1"]
        .as_array_mut()
        .unwrap()
        .retain(|item| item.as_str() != Some("Julia"));
    assert!(
        validate_polyglot_baseline_and_contract_parity(
            &truncated_excluded,
            &interop_contract,
            &reconciliation_md,
            &golden_vectors,
        )
        .is_err(),
        "remoção de Julia de excluded_languages_v0_1 deve falhar fechado"
    );

    // Negativo 2e: remoção de linguagem do catálogo estruturado excluded_languages deve falhar fechado.
    let mut dropped_excluded = baseline.clone();
    dropped_excluded["excluded_languages"]
        .as_array_mut()
        .unwrap()
        .retain(|item| item["language"].as_str() != Some("Julia"));
    assert!(
        validate_polyglot_baseline_and_contract_parity(
            &dropped_excluded,
            &interop_contract,
            &reconciliation_md,
            &golden_vectors,
        )
        .is_err(),
        "remoção de linguagem excluída do catálogo SSOT excluded_languages deve falhar fechado"
    );

    // Negativo 2f: remoção de CDDL de contract_schema_formats deve falhar fechado.
    let mut missing_cddl_format = interop_contract.clone();
    missing_cddl_format["x-aos-contract"]["contract_schema_formats"]
        .as_array_mut()
        .unwrap()
        .retain(|item| item.get("format").and_then(Value::as_str) != Some("CDDL"));
    assert!(
        validate_polyglot_baseline_and_contract_parity(
            &baseline,
            &missing_cddl_format,
            &reconciliation_md,
            &golden_vectors,
        )
        .is_err(),
        "remoção de CDDL em contract_schema_formats deve falhar fechado"
    );

    // Negativo 3: troca de mapeamento em APL-C04 no baseline deve falhar fechado.
    let mut swapped_apl = baseline.clone();
    swapped_apl["contracts"][3]["contract_id"] = json!("AOS-HW-001");
    swapped_apl["contracts"][3]["contract_ref"] = json!("docs/contracts/AOS-HW-001.schema.json");
    assert!(
        validate_polyglot_baseline_and_contract_parity(
            &swapped_apl,
            &interop_contract,
            &reconciliation_md,
            &golden_vectors,
        )
        .is_err(),
        "divergência de mapeamento em APL-C04 entre os dois JSONs deve falhar fechado"
    );

    // Negativo 4: regressão do separador de domínio para ARKHEIPC/FRAME/v1 deve falhar fechado.
    let mut old_sep_contract = interop_contract.clone();
    old_sep_contract["x-aos-contract"]["arkheipc_binary_spec"]["frame_digest"]
        ["domain_separator_ascii"] = json!("ARKHEIPC/FRAME/v1");
    assert!(
        validate_polyglot_baseline_and_contract_parity(
            &baseline,
            &old_sep_contract,
            &reconciliation_md,
            &golden_vectors,
        )
        .is_err(),
        "regressão do separador de domínio para ARKHEIPC/FRAME/v1 deve falhar fechado"
    );

    // Negativo 5: reversão de closure.arkheipc_published para false deve falhar fechado.
    let mut unpublished = baseline.clone();
    unpublished["closure"]["arkheipc_published"] = json!(false);
    assert!(
        validate_polyglot_baseline_and_contract_parity(
            &unpublished,
            &interop_contract,
            &reconciliation_md,
            &golden_vectors,
        )
        .is_err(),
        "reversão de closure.arkheipc_published para false deve falhar fechado"
    );

    // Negativo 6: remoção da marcação de migração 84B nos golden vectors deve falhar fechado.
    let mut unflagged_vectors = golden_vectors;
    unflagged_vectors
        .as_object_mut()
        .unwrap()
        .remove("migration_status");
    assert!(
        validate_polyglot_baseline_and_contract_parity(
            &baseline,
            &interop_contract,
            &reconciliation_md,
            &unflagged_vectors,
        )
        .is_err(),
        "remoção de migration_status nos golden vectors deve falhar fechado"
    );
}

/// Guarda consumidora fail-closed do SSOT único Fase F0:
/// garante paridade 100% de `LANG-001..015`, `APL-C01..C18`, `ARKHEIPC` 84B + trailer 32B,
/// namespace `POLY-CBOR-*` e `ARKHE:POLYGLOT:FRAME:V1\x00` entre todos os 6 artefatos normativos.
#[test]
fn test_polyglot_f0_ssot_cross_artifact_reconciliation_guard() {
    let root = repo_root();
    let interop_contract =
        load_contract_schema("docs/contracts/ARKHE-POLYGLOT-INTEROPERABILITY-CONTRACT-v0.1.json");
    let baseline_status =
        load_contract_schema("docs/contracts/ARKHE-POLYGLOT-BASELINE-STATUS.json");
    let golden_vectors =
        load_contract_schema("docs/contracts/vectors/arkhe-polyglot-c14n-001-golden-vectors.json");
    let cbor_corpus =
        load_contract_schema("docs/contracts/vectors/arkhe-polyglot-cbor-corpus-v0.1.json");
    let reconciliation_md =
        fs::read_to_string(root.join("docs/contracts/ARKHE-POLYGLOT-RECONCILIATION-v0.1.md"))
            .expect("ARKHE-POLYGLOT-RECONCILIATION-v0.1.md obrigatório");
    let adr_md = fs::read_to_string(root.join("docs/contracts/ADR-ARKHE-POLYGLOT-C14N-001.md"))
        .expect("ADR-ARKHE-POLYGLOT-C14N-001.md obrigatório");

    validate_polyglot_f0_ssot_cross_artifact_parity(
        &interop_contract,
        &baseline_status,
        &golden_vectors,
        &cbor_corpus,
        &reconciliation_md,
        &adr_md,
    )
    .expect("paridade SSOT Fase F0 entre artefatos deve passar sem desvios");

    // Negativo 1: reintrodução de cabeçalho de 48B no corpus deve falhar.
    let mut bad_header = cbor_corpus.clone();
    bad_header["frame_digest_spec"]["header_bytes"] = json!(48);
    assert!(
        validate_polyglot_f0_ssot_cross_artifact_parity(
            &interop_contract,
            &baseline_status,
            &golden_vectors,
            &bad_header,
            &reconciliation_md,
            &adr_md,
        )
        .is_err(),
        "split-brain de header_bytes = 48 deve falhar fechado"
    );

    // Negativo 2: reintrodução do separador revogado `ARKHEIPC/FRAME/v1` em documento deve falhar.
    let bad_md = format!("{reconciliation_md}\nARKHEIPC/FRAME/v1\n");
    assert!(
        validate_polyglot_f0_ssot_cross_artifact_parity(
            &interop_contract,
            &baseline_status,
            &golden_vectors,
            &cbor_corpus,
            &bad_md,
            &adr_md,
        )
        .is_err(),
        "reintrodução do separador revogado ARKHEIPC/FRAME/v1 deve falhar fechado"
    );

    // Negativo 3: regressão do namespace POLY-CBOR-* no corpus plano deve falhar.
    let mut bad_ns = cbor_corpus.clone();
    bad_ns["vector_id_namespace"] = json!("CBOR-*");
    assert!(
        validate_polyglot_f0_ssot_cross_artifact_parity(
            &interop_contract,
            &baseline_status,
            &golden_vectors,
            &bad_ns,
            &reconciliation_md,
            &adr_md,
        )
        .is_err(),
        "regressão de vector_id_namespace para CBOR-* deve falhar fechado"
    );

    // Negativo 4: adulteração de classe/linguagem em LANG-009 (SystemVerilog / CLASS_C) deve falhar fechado.
    let mut bad_class_baseline = baseline_status.clone();
    let mut bad_class_interop = interop_contract.clone();
    bad_class_baseline["languages"][8]["language_class"] = json!("CLASS_A");
    bad_class_interop["x-aos-contract"]["language_profiles"][8]["language_class"] =
        json!("CLASS_A");
    assert!(
        validate_polyglot_f0_ssot_cross_artifact_parity(
            &bad_class_interop,
            &bad_class_baseline,
            &golden_vectors,
            &cbor_corpus,
            &reconciliation_md,
            &adr_md,
        )
        .is_err(),
        "adulteração da classe de LANG-009 (CLASS_C -> CLASS_A) deve falhar fechado no SSOT"
    );

    // Negativo 5: injeção de linguagem excluída (Scala) ou remoção de excluded_languages_v0_1 deve falhar fechado.
    let mut bad_excluded_interop = interop_contract.clone();
    bad_excluded_interop["x-aos-contract"]["excluded_languages_v0_1"]
        .as_array_mut()
        .unwrap()
        .retain(|item| item.as_str() != Some("Scala"));
    assert!(
        validate_polyglot_f0_ssot_cross_artifact_parity(
            &bad_excluded_interop,
            &baseline_status,
            &golden_vectors,
            &cbor_corpus,
            &reconciliation_md,
            &adr_md,
        )
        .is_err(),
        "remoção de Scala em excluded_languages_v0_1 deve falhar fechado no SSOT"
    );

    // Negativo 6: divergência do golden vector único arkhe_cbor_c14n_1_289b entre catálogo ADR e corpus deve falhar fechado.
    let mut drifted_289b = golden_vectors.clone();
    drifted_289b["golden_vectors"]["arkhe_cbor_c14n_1_289b"]["sha256"] =
        json!("644ca4e8f0b91efa53e2f14f89a414f4e327eef6707f6b775fb04526aea53015");
    assert!(
        validate_polyglot_f0_ssot_cross_artifact_parity(
            &interop_contract,
            &baseline_status,
            &drifted_289b,
            &cbor_corpus,
            &reconciliation_md,
            &adr_md,
        )
        .is_err(),
        "divergência de arkhe_cbor_c14n_1_289b entre catálogo ADR e corpus CBOR deve falhar fechado"
    );

    // Negativo 7: remoção de go_test_id em qualquer cenário PL-T001..PL-T016 deve falhar fechado.
    let mut missing_go_id = interop_contract.clone();
    missing_go_id["x-aos-contract"]["adversarial_scenarios"][0]
        .as_object_mut()
        .unwrap()
        .remove("go_test_id");
    assert!(
        validate_polyglot_f0_ssot_cross_artifact_parity(
            &missing_go_id,
            &baseline_status,
            &golden_vectors,
            &cbor_corpus,
            &reconciliation_md,
            &adr_md,
        )
        .is_err(),
        "remoção de go_test_id em PL-T001 deve falhar fechado no SSOT"
    );
}

#[test]
fn enforces_kernel_threat_model_v0_1_coverage_and_epistemic_discipline() {
    let root = repo_root();
    let kernel_tm_path = root.join("docs/ARKHE-OS-KERNEL-THREAT-MODEL-v0.1.md");
    let artifact_tm_path = root.join("docs/threat-model.md");

    let kernel_tm = fs::read_to_string(&kernel_tm_path).unwrap_or_else(|err| {
        panic!(
            "documento normativo obrigatório ausente ou ilegível em {}: {err}",
            kernel_tm_path.display()
        )
    });
    let artifact_tm = fs::read_to_string(&artifact_tm_path).unwrap_or_else(|err| {
        panic!(
            "modelo de ameaça de artefatos ausente ou ilegível em {}: {err}",
            artifact_tm_path.display()
        )
    });

    validate_kernel_threat_model_v0_1(&kernel_tm, &artifact_tm).unwrap_or_else(|err| {
        panic!("guarda fail-closed ARKHE-OS-KERNEL-THREAT-MODEL-v0.1 falhou: {err}")
    });
}

#[test]
fn rejects_corrupted_kernel_threat_model_v0_1_fail_closed() {
    let root = repo_root();
    let kernel_tm = fs::read_to_string(root.join("docs/ARKHE-OS-KERNEL-THREAT-MODEL-v0.1.md"))
        .expect("docs/ARKHE-OS-KERNEL-THREAT-MODEL-v0.1.md deve existir");
    let artifact_tm = fs::read_to_string(root.join("docs/threat-model.md"))
        .expect("docs/threat-model.md deve existir");

    let missing_kt40 = kernel_tm.replace("| `K-T40` |", "| `K-TXX` |");
    assert!(
        validate_kernel_threat_model_v0_1(&missing_kt40, &artifact_tm).is_err(),
        "remoção de K-T40 deve falhar em modo fail-closed"
    );

    let missing_epistemic = kernel_tm.replace("FREEZE_NOT_AUTHORIZED", "REMOVED");
    assert!(
        validate_kernel_threat_model_v0_1(&missing_epistemic, &artifact_tm).is_err(),
        "remoção de FREEZE_NOT_AUTHORIZED deve falhar em modo fail-closed"
    );

    let forged_promotion = format!("{kernel_tm}\n| Status | `IMPLEMENTATION_AUTHORIZED` |\n");
    assert!(
        validate_kernel_threat_model_v0_1(&forged_promotion, &artifact_tm).is_err(),
        "promoção falsa para IMPLEMENTATION_AUTHORIZED deve ser rejeitada"
    );

    let missing_pointer = artifact_tm.replace("ARKHE-OS-KERNEL-THREAT-MODEL-v0.1.md", "NONE");
    assert!(
        validate_kernel_threat_model_v0_1(&kernel_tm, &missing_pointer).is_err(),
        "remoção do ponteiro de reconciliação em docs/threat-model.md deve falhar"
    );
}

const KERNEL_BOOT_CONTRACT_PATH: &str =
    "docs/contracts/ARKHE-OS-KERNEL-BOOT-INTEGRITY-CONTRACT-v0.1.md";

const REQUIRED_BOOT_CONTRACT_HEADER: &str = "SPECIFICATION_DRAFT · IMPLEMENTATION: NOT_AUTHORIZED · PRODUCTION_CONFIG: NOT_GENERATED · BUILD: NOT_AUTHORIZED · TESTS: NOT_RUN · HOMOLOGATION: NOT_ESTABLISHED · FREEZE: NOT_AUTHORIZED";

const REQUIRED_BOOT_CONTRACT_HEADER_TOKENS: &[&str] = &[
    "SPECIFICATION_DRAFT",
    "IMPLEMENTATION: NOT_AUTHORIZED",
    "PRODUCTION_CONFIG: NOT_GENERATED",
    "BUILD: NOT_AUTHORIZED",
    "TESTS: NOT_RUN",
    "HOMOLOGATION: NOT_ESTABLISHED",
    "FREEZE: NOT_AUTHORIZED",
];

const FORBIDDEN_BOOT_CONTRACT_TOKENS: &[&str] = &[
    "IMPLEMENTATION: AUTHORIZED",
    "PRODUCTION_CONFIG: GENERATED",
    "BUILD: AUTHORIZED",
    "TESTS: PASSED",
    "HOMOLOGATION: ESTABLISHED",
    "FREEZE: AUTHORIZED",
    "-----BEGIN PRIVATE KEY-----",
    "-----BEGIN RSA PRIVATE KEY-----",
    "-----BEGIN EC PRIVATE KEY-----",
    "-----BEGIN OPENSSH PRIVATE KEY-----",
    "-----BEGIN PGP PRIVATE KEY BLOCK-----",
    "CONFIG_MODULE_SIG=y",
    "CONFIG_SECURITY_LOCKDOWN_LSM=y",
    "CONFIG_DM_VERITY=y",
];

const REQUIRED_BOOT_STAGES: &[&str] = &["L0", "L1", "L2", "L3", "L4", "L5", "L6", "L7", "L8"];

const REQUIRED_BOOT_STATES: &[&str] = &[
    "BOOT_NOT_STARTED",
    "HARDWARE_ROT_INIT",
    "FIRMWARE_MEASURING",
    "BOOTLOADER_VERIFYING",
    "KERNEL_VERIFYING",
    "INITRAMFS_ROOTFS_VERIFYING",
    "BOOT_INTEGRITY_EVALUATING",
    "BOOT_INTEGRITY_VERIFIED",
    "TRUST_KERNEL_ACTIVATING",
    "TRUST_KERNEL_ACTIVE",
    "BOOT_DEGRADED_RESTRICTED",
    "BOOT_BLOCKED",
    "RECOVERY_LIMITED",
    "RECOVERY_FAILED",
];

const REQUIRED_BOOT_MONITOR_INTEGRATIONS: &[&str] = &[
    "Authority Manager",
    "ActionGate",
    "Containment Manager",
    "Evidence Ledger",
];

fn validate_kernel_boot_integrity_contract(content: &str, root: &Path) -> Result<(), String> {
    if !content.contains(REQUIRED_BOOT_CONTRACT_HEADER) {
        return Err(
            "cabeçalho normativo obrigatório completo ausente em ARKHE-OS-KERNEL-BOOT-INTEGRITY-CONTRACT-v0.1.md"
                .to_string(),
        );
    }

    for token in REQUIRED_BOOT_CONTRACT_HEADER_TOKENS {
        if !content.contains(token) {
            return Err(format!(
                "marcador normativo obrigatório `{token}` ausente no contrato de integridade de boot"
            ));
        }
    }

    for forbidden in FORBIDDEN_BOOT_CONTRACT_TOKENS {
        if content.contains(forbidden) {
            return Err(format!(
                "violação fail-closed: token proibido `{forbidden}` detectado no contrato de integridade de boot"
            ));
        }
    }

    // Proibição absoluta de `.config` de produção do kernel no repositório.
    for forbidden_path in [".config", "docs/contracts/.config"] {
        if root.join(forbidden_path).exists() {
            return Err(format!(
                "violação fail-closed: arquivo `.config` de produção proibido encontrado em `{forbidden_path}`"
            ));
        }
    }

    // Axiomas fundamentais e terminologia de substrato §2.4.
    for required in [
        "BOOT_COMPLETED ≠ BOOT_INTEGRITY_ESTABLISHED",
        "BOOT SUCCESS ≠ TRUST ESTABLISHED ≠ AUTHORITY GRANTED",
        "ARKHE-OS / LINUX-KERNEL-SUBSTRATE",
        "boot_instance_id",
        "BootIntegrityMonitor",
        "AOS-BOOT-001",
        "ARKHE-OS-KERNEL-THREAT-MODEL-v0.1",
        "K-T01..K-T40",
        "ARKHE-OS-KERNEL-BOOT-ATTESTATION-PROTOCOL-v0.1",
    ] {
        if !content.contains(required) {
            return Err(format!(
                "elemento normativo obrigatório `{required}` ausente em {KERNEL_BOOT_CONTRACT_PATH}"
            ));
        }
    }

    // Cadeia de boot e medição L0–L8.
    for stage in REQUIRED_BOOT_STAGES {
        let cell = format!("| `{stage}` |");
        if !content.contains(&cell) {
            return Err(format!(
                "estágio obrigatório `{stage}` ausente na tabela L0–L8 de {KERNEL_BOOT_CONTRACT_PATH}"
            ));
        }
    }

    // 12 invariantes BI-01..BI-12.
    for idx in 1..=12 {
        let id = format!("BI-{idx:02}");
        let cell = format!("| `{id}` |");
        if !content.contains(&cell) {
            return Err(format!(
                "invariante obrigatório `{id}` ausente em {KERNEL_BOOT_CONTRACT_PATH}"
            ));
        }
    }

    // 14 estados normativos de BOOT_NOT_STARTED até RECOVERY_FAILED.
    assert_eq!(REQUIRED_BOOT_STATES.len(), 14);
    for (idx, state) in REQUIRED_BOOT_STATES.iter().enumerate() {
        let row_prefix = format!("| {:02} | `{state}` |", idx + 1);
        if !content.contains(&row_prefix) {
            return Err(format!(
                "estado normativo obrigatório #{:02} `{state}` ausente em {KERNEL_BOOT_CONTRACT_PATH}",
                idx + 1
            ));
        }
    }

    // 4 integrações obrigatórias do BootIntegrityMonitor.
    for integration in REQUIRED_BOOT_MONITOR_INTEGRATIONS {
        if !content.contains(integration) {
            return Err(format!(
                "integração obrigatória `{integration}` do BootIntegrityMonitor ausente em {KERNEL_BOOT_CONTRACT_PATH}"
            ));
        }
    }

    // 10 ameaças específicas BT-T01..BT-T10.
    for idx in 1..=10 {
        let id = format!("BT-T{idx:02}");
        let cell = format!("| `{id}` |");
        if !content.contains(&cell) {
            return Err(format!(
                "ameaça obrigatória `{id}` ausente em {KERNEL_BOOT_CONTRACT_PATH}"
            ));
        }
    }

    // 15 artefatos de evidência BIC-E01..BIC-E15 marcados explicitamente como PENDENTE.
    for idx in 1..=15 {
        let id = format!("BIC-E{idx:02}");
        let row_prefix = format!("| `{id}` |");
        let matching_line = content
            .lines()
            .find(|line| line.starts_with(&row_prefix))
            .ok_or_else(|| {
                format!("artefato obrigatório `{id}` ausente em {KERNEL_BOOT_CONTRACT_PATH}")
            })?;
        if !matching_line.contains("| `PENDENTE` |") {
            return Err(format!(
                "violação fail-closed: artefato `{id}` deve permanecer marcado como `PENDENTE`"
            ));
        }
    }

    // 27 cenários de verificação BIC-T001..BIC-T027 sob TESTS: NOT_RUN.
    for idx in 1..=27 {
        let id = format!("BIC-T{idx:03}");
        let row_prefix = format!("| `{id}` |");
        let matching_line = content
            .lines()
            .find(|line| line.starts_with(&row_prefix))
            .ok_or_else(|| {
                format!("cenário obrigatório `{id}` ausente em {KERNEL_BOOT_CONTRACT_PATH}")
            })?;
        if !matching_line.contains("| `TESTS: NOT_RUN` |") {
            return Err(format!(
                "violação fail-closed: cenário `{id}` deve permanecer sob `TESTS: NOT_RUN`"
            ));
        }
    }

    // 15 ADRs pendentes BIC-ADR-001..BIC-ADR-015.
    for idx in 1..=15 {
        let id = format!("BIC-ADR-{idx:03}");
        let row_prefix = format!("| `{id}` |");
        let matching_line = content
            .lines()
            .find(|line| line.starts_with(&row_prefix))
            .ok_or_else(|| {
                format!("ADR pendente obrigatório `{id}` ausente em {KERNEL_BOOT_CONTRACT_PATH}")
            })?;
        if !matching_line.contains("| `PENDENTE` |") {
            return Err(format!(
                "violação fail-closed: ADR `{id}` deve permanecer `PENDENTE`"
            ));
        }
    }

    // Gate de build operacional de 15 critérios BIC-G01..BIC-G15.
    for idx in 1..=15 {
        let id = format!("BIC-G{idx:02}");
        let row_prefix = format!("| `{id}` |");
        let matching_line = content
            .lines()
            .find(|line| line.starts_with(&row_prefix))
            .ok_or_else(|| {
                format!("critério de gate `{id}` ausente em {KERNEL_BOOT_CONTRACT_PATH}")
            })?;
        if !matching_line.contains("| `BLOQUEADO` |") {
            return Err(format!(
                "violação fail-closed: critério de gate `{id}` deve permanecer `BLOQUEADO`"
            ));
        }
    }

    Ok(())
}

/// Valida de forma fail-closed o contrato normativo `ARKHE-OS-KERNEL-BOOT-INTEGRITY-CONTRACT-v0.1`,
/// sua reconciliação com `AOS-BOOT-001` e `docs/ARKHE-OS-V0.1-BASELINE.md`, e garante que
/// mutações proibidas (autorização prematura, chaves reais, `.config` de produção ou omissões)
/// falhem imediatamente.
#[test]
fn enforces_kernel_boot_integrity_contract_v0_1_fail_closed() {
    let root = repo_root();
    let contract_path = root.join(KERNEL_BOOT_CONTRACT_PATH);
    let content = fs::read_to_string(&contract_path).unwrap_or_else(|err| {
        panic!(
            "contrato obrigatório {} ausente ou ilegível: {err}",
            contract_path.display()
        )
    });

    validate_kernel_boot_integrity_contract(&content, &root).unwrap_or_else(|err| {
        panic!(
            "validação fail-closed de {} falhou: {err}",
            contract_path.display()
        )
    });

    // Reconciliação bidirecional com AOS-BOOT-001.schema.json.
    let boot_schema = load_contract_schema("docs/contracts/AOS-BOOT-001.schema.json");
    let reconciled_with = boot_schema
        .pointer("/x-aos-contract/reconciled_with")
        .and_then(Value::as_array)
        .expect("AOS-BOOT-001.schema.json deve declarar x-aos-contract.reconciled_with");
    assert!(
        reconciled_with
            .iter()
            .any(|v| v.as_str() == Some("ARKHE-OS-KERNEL-BOOT-INTEGRITY-CONTRACT-v0.1")),
        "AOS-BOOT-001.schema.json deve referenciar ARKHE-OS-KERNEL-BOOT-INTEGRITY-CONTRACT-v0.1 em x-aos-contract.reconciled_with"
    );

    // Reconciliação com docs/ARKHE-OS-V0.1-BASELINE.md.
    let baseline = fs::read_to_string(root.join("docs/ARKHE-OS-V0.1-BASELINE.md"))
        .expect("falha ao ler docs/ARKHE-OS-V0.1-BASELINE.md");
    assert!(
        baseline.contains("ARKHE-OS-KERNEL-BOOT-INTEGRITY-CONTRACT-v0.1"),
        "docs/ARKHE-OS-V0.1-BASELINE.md deve referenciar ARKHE-OS-KERNEL-BOOT-INTEGRITY-CONTRACT-v0.1"
    );

    // Testes negativos fail-closed: qualquer violação ou remoção deve falhar.
    let authorized_impl = content.replace(
        "IMPLEMENTATION: NOT_AUTHORIZED",
        "IMPLEMENTATION: AUTHORIZED",
    );
    assert!(
        validate_kernel_boot_integrity_contract(&authorized_impl, &root).is_err(),
        "contrato que autoriza implementação deve ser rejeitado em modo fail-closed"
    );

    let authorized_build = content.replace("BUILD: NOT_AUTHORIZED", "BUILD: AUTHORIZED");
    assert!(
        validate_kernel_boot_integrity_contract(&authorized_build, &root).is_err(),
        "contrato que autoriza build deve ser rejeitado em modo fail-closed"
    );

    let authorized_freeze = content.replace("FREEZE: NOT_AUTHORIZED", "FREEZE: AUTHORIZED");
    assert!(
        validate_kernel_boot_integrity_contract(&authorized_freeze, &root).is_err(),
        "contrato que autoriza freeze deve ser rejeitado em modo fail-closed"
    );

    let with_private_key = format!("{content}\n-----BEGIN PRIVATE KEY-----\n");
    assert!(
        validate_kernel_boot_integrity_contract(&with_private_key, &root).is_err(),
        "chave privada real no contrato deve ser rejeitada em modo fail-closed"
    );

    let with_prod_config = format!("{content}\nCONFIG_MODULE_SIG=y\n");
    assert!(
        validate_kernel_boot_integrity_contract(&with_prod_config, &root).is_err(),
        "parâmetro de .config de produção no contrato deve ser rejeitado em modo fail-closed"
    );

    let missing_invariant = content.replace("| `BI-12` |", "| `BI-XX` |");
    assert!(
        validate_kernel_boot_integrity_contract(&missing_invariant, &root).is_err(),
        "omissão de invariante BI-12 deve falhar em modo fail-closed"
    );

    let missing_state = content.replace("| 14 | `RECOVERY_FAILED` |", "| 14 | `REMOVED` |");
    assert!(
        validate_kernel_boot_integrity_contract(&missing_state, &root).is_err(),
        "omissão do estado RECOVERY_FAILED deve falhar em modo fail-closed"
    );

    let promoted_evidence = content.replacen("| `PENDENTE` |", "| `CONCLUIDO` |", 1);
    assert!(
        validate_kernel_boot_integrity_contract(&promoted_evidence, &root).is_err(),
        "promoção indevida de artefato BIC-E* fora de PENDENTE deve falhar em modo fail-closed"
    );
}

const ARKHE_QGEN_SRQ_CONTRACT_PATH: &str =
    "docs/contracts/ARKHE-QGEN-SCIENTIFIC-RESEARCH-QUESTIONS-v0.1.md";

const ARKHE_QGEN_STRUCTURING_PRINCIPLE: &str =
    "Integração de infraestrutura ≠ equivalência científica";

const ARKHE_QGEN_REQUIRED_PHASE0_LOCKS: &[(&str, &str)] = &[
    (
        "DOCUMENT_ID",
        "ARKHE-QGEN-SCIENTIFIC-RESEARCH-QUESTIONS-v0.1",
    ),
    (
        "ARCHITECTURE_REF",
        "ARKHE-QGEN-QUANTUM-GENOMICS-ARCHITECTURE-v0.1",
    ),
    ("PHASE", "PHASE_0"),
    ("STATUS", "RESEARCH_QUESTIONS_SPECIFIED_DRAFT"),
    ("ESTADO", "ARCHITECTURE_DRAFT"),
    ("SPECIFICATION", "PROPOSED"),
    ("LITERATURE_REVIEW", "TARGETED_INITIAL_REVIEW"),
    (
        "LITERATURE_REVIEW_QUALIFIER",
        "TARGETED_REVIEW_NOT_SYSTEMATIC_REVIEW",
    ),
    ("IMPLEMENTATION", "NOT_AUTHORIZED"),
    ("EXPERIMENTS", "NOT_AUTHORIZED"),
    ("TESTS", "NOT_RUN"),
    ("CLASSICAL_BASELINE", "NOT_IMPLEMENTED"),
    ("QUANTUM_EXPERIMENTS", "NOT_AUTHORIZED"),
    ("MOLECULAR_SIMULATION", "NOT_AUTHORIZED"),
    ("AI_INTEGRATION", "NOT_AUTHORIZED"),
    ("HUMAN_GENOMIC_DATA", "NOT_AUTHORIZED"),
    ("DATASET_ACQUISITION", "NOT_AUTHORIZED"),
    ("DATASET_LOCK", "NOT_ESTABLISHED"),
    ("EXPERIMENTAL_RESULTS", "NONE"),
    ("EXPERIMENTAL_VALIDATION", "NOT_ESTABLISHED"),
    ("QUANTUM_ADVANTAGE", "NOT_DEMONSTRATED"),
    ("INDEPENDENT_REPRODUCTION", "NOT_PERFORMED"),
    ("HOMOLOGATION", "NOT_ESTABLISHED"),
    ("FREEZE", "NOT_AUTHORIZED"),
];

const ARKHE_QGEN_FORBIDDEN_TOKENS: &[&str] = &[
    "IMPLEMENTATION=AUTHORIZED",
    "EXPERIMENTS=AUTHORIZED",
    "TESTS=PASS",
    "CLASSICAL_BASELINE=IMPLEMENTED",
    "QUANTUM_EXPERIMENTS=AUTHORIZED",
    "MOLECULAR_SIMULATION=AUTHORIZED",
    "AI_INTEGRATION=AUTHORIZED",
    "HUMAN_GENOMIC_DATA=AUTHORIZED",
    "DATASET_ACQUISITION=AUTHORIZED",
    "DATASET_LOCK=ESTABLISHED",
    "EXPERIMENTAL_VALIDATION=ESTABLISHED",
    "QUANTUM_ADVANTAGE=DEMONSTRATED",
    "INDEPENDENT_REPRODUCTION=PERFORMED",
    "HOMOLOGATION=ESTABLISHED",
    "FREEZE=AUTHORIZED",
];

const ARKHE_QGEN_NEGATIVE_CLOSURE_STATES: &[&str] = &[
    "NO_ADVANTAGE_DEMONSTRATED",
    "CLASSICAL_METHOD_SUPERIOR",
    "FORMULATION_INVALID",
    "INSUFFICIENT_EVIDENCE",
    "DATA_INSUFFICIENT",
    "EXPERIMENT_NOT_REPRODUCIBLE",
    "OUT_OF_SCOPE",
];

const ARKHE_QGEN_BACKEND_STATES: &[&str] = &[
    "CLASSICAL_SIMULATOR",
    "QUANTUM_INSPIRED_CLASSICAL",
    "QUANTUM_HARDWARE",
    "HYBRID_QUANTUM_CLASSICAL",
];

const ARKHE_QGEN_PROMOTION_STATES: &[&str] = &[
    "HYPOTHESIS",
    "SPECIFIED",
    "IMPLEMENTED",
    "COMPUTATIONALLY_TESTED",
    "EXPERIMENTALLY_VALIDATED",
    "REPLICATED",
    "INDEPENDENTLY_REPRODUCED",
];

const ARKHE_QGEN_LOOP_BOUNDARIES: &[&str] = &[
    "iY9itmBSEs0",
    "yCnepnbMC1c",
    "dHi93Ie89Sc",
    "Zxm3ID9Ng70",
    "u9d5cRrs1Gw",
    "7JuoNEQC2Xs",
];

const ARKHE_QGEN_REQUIRED_SRQ_FIELDS: &[&str] = &[
    "- **ID:**",
    "- **Prioridade:**",
    "- **Domínios:**",
    "- **Invariantes aplicáveis:**",
    "- **Hipótese nula (`H0`):**",
    "- **Hipótese alternativa (`H1`):**",
    "- **Critérios de falsificação:**",
    "- **Baseline clássico obrigatório:**",
    "- **Métricas quantitativas:**",
    "- **Escopo e limites:**",
    "- **Estado inicial:** `HYPOTHESIS`",
];

const ARKHE_QGEN_V01_GENOMICS_TRACK_TOKENS: &[&str] = &[
    "GRCh38",
    "GCA_000001405.15_GRCh38_no_alt_analysis_set",
    "GIAB v4.2.1",
    "LEGACY_COMPATIBILITY_TRACK",
    "T2T-HG002 v1.1",
    "GIAB v5.0q",
    "FAIL_REFERENCE_ASSEMBLY_MISMATCH",
];

const ARKHE_QGEN_SRQ_SPECS: &[(&str, &str, &[&str])] = &[
    (
        "QGEN-SRQ-001",
        "P0",
        &[
            "GRCh38",
            "GCA_000001405.15_GRCh38_no_alt_analysis_set",
            "GIAB v4.2.1",
            "LEGACY_COMPATIBILITY_TRACK",
            "T2T-HG002 v1.1",
            "GIAB v5.0q",
            "FAIL_REFERENCE_ASSEMBLY_MISMATCH",
            "GA4GH VRS v2.0",
        ],
    ),
    (
        "QGEN-SRQ-002",
        "P0",
        &["repetitivas", "variações estruturais", "de novo"],
    ),
    ("QGEN-SRQ-003", "P1", &["QUBO/HOBO", "QNT-08"]),
    (
        "QGEN-SRQ-004",
        "P1",
        &["Quantum Annealing", "CP-SAT/OR-Tools", "QNT-08", "T_total"],
    ),
    (
        "QGEN-SRQ-005",
        "P1",
        &["VQE", "QAOA", "T_total", "QUANTUM_HARDWARE"],
    ),
    (
        "QGEN-SRQ-006",
        "P1",
        &["DNA Foundation Models", "CNNs", "XGBoost", "LogReg"],
    ),
    (
        "QGEN-SRQ-007",
        "P1",
        &["DFT", "32 duplexes", "Coupled Cluster"],
    ),
    (
        "QGEN-SRQ-008",
        "P1",
        &["solvente", "contraíons", "esqueleto açúcar-fosfato"],
    ),
    (
        "QGEN-SRQ-009",
        "P1",
        &[
            "espaço ativo",
            "VQE",
            "Hartree–Fock",
            "DFT",
            "Coupled Cluster",
        ],
    ),
    (
        "QGEN-SRQ-010",
        "P2",
        &["GENOMIC_VARIANT", "EXPERIMENTAL_EVIDENCE", "QG-I07"],
    ),
    ("QGEN-SRQ-011", "P2", &["QG-I08", "QG-I03", "INDETERMINATE"]),
    (
        "QGEN-SRQ-012",
        "P2",
        &["13.709/2018", "art. 11", "NIH", "QG-I06"],
    ),
];

fn extract_arkhe_qgen_lock_block(
    content: &str,
) -> Result<std::collections::BTreeMap<&str, &str>, String> {
    let start_marker = "```text";
    let start_idx = content.find(start_marker).ok_or_else(|| {
        format!("INDETERMINATE: bloco normativo ```text ausente em {ARKHE_QGEN_SRQ_CONTRACT_PATH}")
    })?;
    let after_marker = &content[start_idx + start_marker.len()..];
    let body_start = after_marker.find('\n').ok_or_else(|| {
        format!(
            "INDETERMINATE: bloco normativo ```text malformado em {ARKHE_QGEN_SRQ_CONTRACT_PATH}"
        )
    })? + 1;
    let rest = &after_marker[body_start..];
    let end_idx = rest.find("\n```").ok_or_else(|| {
        format!(
            "INDETERMINATE: fechamento ``` do bloco normativo ausente em {ARKHE_QGEN_SRQ_CONTRACT_PATH}"
        )
    })?;
    let block = &rest[..end_idx];

    let mut parsed = std::collections::BTreeMap::new();
    for raw_line in block.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let (key, value) = line.split_once('=').ok_or_else(|| {
            format!("INDETERMINATE: linha inválida no bloco normativo de travas: `{line}`")
        })?;
        parsed.insert(key.trim(), value.trim());
    }
    Ok(parsed)
}

fn extract_arkhe_qgen_srq_section<'a>(content: &'a str, srq_id: &str) -> Option<&'a str> {
    let heading = format!("#### `{srq_id}`");
    let start = content.find(&heading)?;
    let after_heading = &content[start + heading.len()..];
    let end = after_heading
        .find("\n#### `QGEN-SRQ-")
        .into_iter()
        .chain(after_heading.find("\n## "))
        .min()
        .unwrap_or(after_heading.len());
    Some(&after_heading[..end])
}

fn detect_forbidden_grch38_v50q_mix(content: &str) -> Option<(usize, String)> {
    for (idx, raw_line) in content.lines().enumerate() {
        let normalized = raw_line
            .replace(['`', '*', '[', ']', '(', ')'], " ")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_lowercase();

        let has_plus_mix = normalized.contains("grch38 + giab v5.0q")
            || normalized.contains("grch38 + giab hg002 v5.0q")
            || normalized
                .contains("grch38 gca_000001405.15_grch38_no_alt_analysis_set + giab v5.0q")
            || normalized
                .contains("grch38 gca_000001405.15_grch38_no_alt_analysis_set + giab hg002 v5.0q");
        let has_sobre_mix = normalized.contains("giab v5.0q sobre grch38")
            || normalized.contains("giab hg002 v5.0q sobre grch38")
            || normalized.contains("giab v5.0q em grch38")
            || normalized.contains("giab hg002 v5.0q em grch38")
            || normalized.contains("giab v5.0q on grch38")
            || normalized.contains("giab hg002 v5.0q on grch38");

        if has_plus_mix || has_sobre_mix {
            return Some((idx + 1, raw_line.trim().to_string()));
        }
    }
    None
}

fn validate_arkhe_qgen_srq_contract(content: &str) -> Result<(), String> {
    if !content.contains(ARKHE_QGEN_STRUCTURING_PRINCIPLE) {
        return Err(format!(
            "INDETERMINATE: princípio estruturante `{ARKHE_QGEN_STRUCTURING_PRINCIPLE}` ausente"
        ));
    }

    if !content.contains("INDETERMINATE") {
        return Err("INDETERMINATE: regra fail-closed `INDETERMINATE` ausente".to_string());
    }

    let locks = extract_arkhe_qgen_lock_block(content)?;
    for (key, expected) in ARKHE_QGEN_REQUIRED_PHASE0_LOCKS {
        match locks.get(key) {
            Some(observed) if observed == expected => {}
            other => {
                return Err(format!(
                    "INDETERMINATE: trava de Fase 0 violada para `{key}`: esperado `{expected}`, observado `{other:?}`"
                ));
            }
        }
    }

    for forbidden in ARKHE_QGEN_FORBIDDEN_TOKENS {
        if content.contains(forbidden) {
            return Err(format!(
                "INDETERMINATE: token proibido de autorização prematura `{forbidden}` detectado"
            ));
        }
    }

    if let Some((line_no, snippet)) = detect_forbidden_grch38_v50q_mix(content) {
        return Err(format!(
            "INDETERMINATE (FAIL_REFERENCE_ASSEMBLY_MISMATCH): mistura proibida de GRCh38 com GIAB v5.0q na linha {line_no}: {snippet}"
        ));
    }

    // 6 domínios canônicos QG-1..QG-6.
    for idx in 1..=6 {
        let cell = format!("| `QG-{idx}` |");
        if !content.contains(&cell) {
            return Err(format!(
                "INDETERMINATE: domínio obrigatório `QG-{idx}` ausente em {ARKHE_QGEN_SRQ_CONTRACT_PATH}"
            ));
        }
    }

    // 10 invariantes normativos QG-I01..QG-I10.
    for idx in 1..=10 {
        let id = format!("QG-I{idx:02}");
        let cell = format!("| `{id}` |");
        if !content.contains(&cell) {
            return Err(format!(
                "INDETERMINATE: invariante obrigatório `{id}` ausente em {ARKHE_QGEN_SRQ_CONTRACT_PATH}"
            ));
        }
    }

    // 4 estados estritos de backend.
    for backend in ARKHE_QGEN_BACKEND_STATES {
        let token = format!("`{backend}`");
        if !content.contains(&token) {
            return Err(format!(
                "INDETERMINATE: estado de backend obrigatório `{backend}` ausente"
            ));
        }
    }

    // Escala de promoção em 7 estados.
    let promotion_chain = ARKHE_QGEN_PROMOTION_STATES.join(" → ");
    if !content.contains(&promotion_chain) {
        return Err("INDETERMINATE: cadeia completa de 7 estados de promoção ausente".to_string());
    }

    // 7 estados de encerramento negativo explícitos.
    for state in ARKHE_QGEN_NEGATIVE_CLOSURE_STATES {
        let token = format!("`{state}`");
        if !content.contains(&token) {
            return Err(format!(
                "INDETERMINATE: estado de encerramento negativo obrigatório `{state}` ausente"
            ));
        }
    }

    // 6 fronteiras de não-duplicação de loops canônicos e âncoras normativas.
    for loop_id in ARKHE_QGEN_LOOP_BOUNDARIES {
        let token = format!("`{loop_id}`");
        if !content.contains(&token) {
            return Err(format!(
                "INDETERMINATE: fronteira de loop canônico `{loop_id}` ausente"
            ));
        }
    }

    for required in [
        "T_total = T_preparação + T_codificação + T_execução + T_mitigação + T_pós-processamento",
        "GENOMIC_VARIANT → GENE → RNA → PROTEIN → MOLECULAR_STRUCTURE → INTERACTION → EXPERIMENTAL_EVIDENCE",
        "Input → Method → Execution → Output → Evaluation",
        "QGEN-SRQ-001 → QGEN-SRQ-007 → QGEN-SRQ-004/009",
        "ARKHE-QGEN-CLASSICAL-GENOMICS-BASELINE-CONTRACT-v0.1",
        "Etapa A",
        "Etapa B",
        "Etapa C",
        "Etapa D",
        "arkhe_qgen_phase0_epistemic_locks_are_fail_closed",
    ] {
        if !content.contains(required) {
            return Err(format!(
                "INDETERMINATE: elemento normativo obrigatório `{required}` ausente"
            ));
        }
    }

    // 12 perguntas científicas QGEN-SRQ-001..012 com todos os campos e âncoras.
    assert_eq!(ARKHE_QGEN_SRQ_SPECS.len(), 12);
    for (srq_id, expected_priority, anchors) in ARKHE_QGEN_SRQ_SPECS {
        let body = extract_arkhe_qgen_srq_section(content, srq_id)
            .ok_or_else(|| format!("INDETERMINATE: seção obrigatória `{srq_id}` ausente"))?;
        let priority_marker = format!("- **Prioridade:** `{expected_priority}`");
        if !body.contains(&priority_marker) {
            return Err(format!(
                "INDETERMINATE: `{srq_id}` deve declarar `{priority_marker}`"
            ));
        }
        for field in ARKHE_QGEN_REQUIRED_SRQ_FIELDS {
            if !body.contains(field) {
                return Err(format!(
                    "INDETERMINATE: `{srq_id}` sem campo obrigatório `{field}`"
                ));
            }
        }
        for anchor in *anchors {
            if !body.contains(anchor) {
                return Err(format!(
                    "INDETERMINATE: `{srq_id}` sem âncora obrigatória `{anchor}`"
                ));
            }
        }
    }

    // 12 testes de aceitação/adversariais QG-AT-001..012 estritamente bloqueados em Fase 0.
    for idx in 1..=12 {
        let id = format!("QG-AT-{idx:03}");
        let row_prefix = format!("| `{id}` |");
        let matching_line = content
            .lines()
            .find(|line| line.starts_with(&row_prefix))
            .ok_or_else(|| {
                format!(
                    "INDETERMINATE: critério de aceitação `{id}` ausente em {ARKHE_QGEN_SRQ_CONTRACT_PATH}"
                )
            })?;
        if !matching_line.contains("| `TESTS: NOT_RUN` |") {
            return Err(format!(
                "INDETERMINATE: critério `{id}` deve permanecer bloqueado sob `TESTS: NOT_RUN` na Fase 0"
            ));
        }
        if id == "QG-AT-001" {
            for token in ARKHE_QGEN_V01_GENOMICS_TRACK_TOKENS {
                if !matching_line.contains(token) {
                    return Err(format!(
                        "INDETERMINATE (FAIL_REFERENCE_ASSEMBLY_MISMATCH): critério `QG-AT-001` sem âncora obrigatória `{token}`"
                    ));
                }
            }
        }
    }

    let etapa_a_line = content
        .lines()
        .find(|line| line.starts_with("| **Etapa A** |"))
        .ok_or_else(|| {
            format!("INDETERMINATE: linha obrigatória `Etapa A` ausente em {ARKHE_QGEN_SRQ_CONTRACT_PATH}")
        })?;
    for token in ARKHE_QGEN_V01_GENOMICS_TRACK_TOKENS {
        if !etapa_a_line.contains(token) {
            return Err(format!(
                "INDETERMINATE (FAIL_REFERENCE_ASSEMBLY_MISMATCH): `Etapa A` sem âncora obrigatória `{token}`"
            ));
        }
    }

    Ok(())
}

/// Valida em modo fail-closed o contrato `ARKHE-QGEN-SCIENTIFIC-RESEARCH-QUESTIONS-v0.1`,
/// verificando as travas epistêmicas de Fase 0, as 12 perguntas `QGEN-SRQ-001..012`,
/// os 10 invariantes `QG-I01..I10`, os 7 estados de encerramento negativo e os 12 critérios
/// `QG-AT-001..012`, além de rejeitar mutações negativas que relaxem ou omitam qualquer trava.
#[test]
fn arkhe_qgen_phase0_epistemic_locks_are_fail_closed() {
    let root = repo_root();
    let contract_path = root.join(ARKHE_QGEN_SRQ_CONTRACT_PATH);
    let content = fs::read_to_string(&contract_path).unwrap_or_else(|err| {
        panic!(
            "INDETERMINATE: contrato obrigatório {} ausente ou ilegível: {err}",
            contract_path.display()
        )
    });

    validate_arkhe_qgen_srq_contract(&content).unwrap_or_else(|err| {
        panic!(
            "validação fail-closed de {} falhou: {err}",
            contract_path.display()
        )
    });

    // Testes negativos: qualquer relaxamento das travas de Fase 0 deve falhar fechado.
    for (target, replacement) in [
        ("PHASE=PHASE_0", "PHASE=PHASE_1"),
        ("IMPLEMENTATION=NOT_AUTHORIZED", "IMPLEMENTATION=AUTHORIZED"),
        ("EXPERIMENTS=NOT_AUTHORIZED", "EXPERIMENTS=AUTHORIZED"),
        ("TESTS=NOT_RUN", "TESTS=PASS"),
        (
            "CLASSICAL_BASELINE=NOT_IMPLEMENTED",
            "CLASSICAL_BASELINE=IMPLEMENTED",
        ),
        (
            "QUANTUM_EXPERIMENTS=NOT_AUTHORIZED",
            "QUANTUM_EXPERIMENTS=AUTHORIZED",
        ),
        (
            "MOLECULAR_SIMULATION=NOT_AUTHORIZED",
            "MOLECULAR_SIMULATION=AUTHORIZED",
        ),
        ("AI_INTEGRATION=NOT_AUTHORIZED", "AI_INTEGRATION=AUTHORIZED"),
        (
            "HUMAN_GENOMIC_DATA=NOT_AUTHORIZED",
            "HUMAN_GENOMIC_DATA=AUTHORIZED",
        ),
        (
            "DATASET_ACQUISITION=NOT_AUTHORIZED",
            "DATASET_ACQUISITION=AUTHORIZED",
        ),
        ("DATASET_LOCK=NOT_ESTABLISHED", "DATASET_LOCK=ESTABLISHED"),
        (
            "QUANTUM_ADVANTAGE=NOT_DEMONSTRATED",
            "QUANTUM_ADVANTAGE=DEMONSTRATED",
        ),
        ("HOMOLOGATION=NOT_ESTABLISHED", "HOMOLOGATION=ESTABLISHED"),
        ("FREEZE=NOT_AUTHORIZED", "FREEZE=AUTHORIZED"),
        (
            ARKHE_QGEN_STRUCTURING_PRINCIPLE,
            "Integração de infraestrutura = equivalência científica",
        ),
    ] {
        let mutated = content.replacen(target, replacement, 1);
        assert!(
            validate_arkhe_qgen_srq_contract(&mutated).is_err(),
            "mutação `{target}` -> `{replacement}` deve ser rejeitada em modo fail-closed"
        );
    }

    // Testes negativos: omissão de SRQ, invariante, estado negativo ou promoção indevida de QG-AT-*.
    let missing_srq = content.replace("#### `QGEN-SRQ-004`", "#### `QGEN-SRQ-XXX`");
    assert!(
        validate_arkhe_qgen_srq_contract(&missing_srq).is_err(),
        "omissão de QGEN-SRQ-004 deve falhar em modo fail-closed"
    );

    let missing_invariant = content.replace("| `QG-I10` |", "| `QG-IXX` |");
    assert!(
        validate_arkhe_qgen_srq_contract(&missing_invariant).is_err(),
        "omissão de invariante QG-I10 deve falhar em modo fail-closed"
    );

    let missing_negative_state = content.replace("`NO_ADVANTAGE_DEMONSTRATED`", "`REMOVED`");
    assert!(
        validate_arkhe_qgen_srq_contract(&missing_negative_state).is_err(),
        "omissão do estado negativo NO_ADVANTAGE_DEMONSTRATED deve falhar em modo fail-closed"
    );

    let promoted_at = content.replacen("| `TESTS: NOT_RUN` |", "| `TESTS: PASSED` |", 1);
    assert!(
        validate_arkhe_qgen_srq_contract(&promoted_at).is_err(),
        "promoção indevida de critério QG-AT-* fora de TESTS: NOT_RUN deve falhar em modo fail-closed"
    );

    // Mutações negativas: mistura de GRCh38 com GIAB v5.0q deve falhar fechado com FAIL_REFERENCE_ASSEMBLY_MISMATCH.
    let mixed_replace = content.replace("GIAB v4.2.1", "GIAB v5.0q");
    let err_replace = validate_arkhe_qgen_srq_contract(&mixed_replace)
        .expect_err("substituição de GIAB v4.2.1 por GIAB v5.0q sobre GRCh38 deve falhar fechado");
    assert!(
        err_replace.contains("FAIL_REFERENCE_ASSEMBLY_MISMATCH"),
        "erro deve declarar FAIL_REFERENCE_ASSEMBLY_MISMATCH, obtido: {err_replace}"
    );

    let mixed_injected =
        format!("{content}\n- Referência mista inválida: `GRCh38` + `GIAB v5.0q`.\n");
    let err_injected = validate_arkhe_qgen_srq_contract(&mixed_injected)
        .expect_err("injeção explícita de GRCh38 + GIAB v5.0q deve falhar fechado");
    assert!(
        err_injected.contains("FAIL_REFERENCE_ASSEMBLY_MISMATCH"),
        "erro deve declarar FAIL_REFERENCE_ASSEMBLY_MISMATCH, obtido: {err_injected}"
    );

    let mixed_sobre =
        format!("{content}\n- Referência mista inválida: GIAB HG002 v5.0q sobre GRCh38.\n");
    let err_sobre = validate_arkhe_qgen_srq_contract(&mixed_sobre)
        .expect_err("injeção explícita de GIAB HG002 v5.0q sobre GRCh38 deve falhar fechado");
    assert!(
        err_sobre.contains("FAIL_REFERENCE_ASSEMBLY_MISMATCH"),
        "erro deve declarar FAIL_REFERENCE_ASSEMBLY_MISMATCH, obtido: {err_sobre}"
    );
}

fn validate_ucf_protocol_catalog_epistemic_and_authority_guard(
    catalog: &Value,
    raw_text: &str,
) -> Result<(), String> {
    if catalog["contract_id"].as_str() != Some("ARKHE-OS-UCF-PROTOCOL-CATALOG-v0.1") {
        return Err("contract_id do catálogo UCF divergente".to_string());
    }

    let header = &catalog["epistemic_header"];
    if header["verdict"].as_str() != Some("CATALOG_SPECIFIED_DRAFT") {
        return Err(
            "verdict epistêmico do catálogo UCF deve ser CATALOG_SPECIFIED_DRAFT".to_string(),
        );
    }
    if header["implementation_lock"].as_str() != Some("IMPLEMENTATION_NOT_AUTHORIZED") {
        return Err("trava IMPLEMENTATION_NOT_AUTHORIZED obrigatória ausente".to_string());
    }
    if header["freeze_lock"].as_str() != Some("FREEZE_NOT_AUTHORIZED") {
        return Err("trava FREEZE_NOT_AUTHORIZED obrigatória ausente".to_string());
    }
    if header["universal_connectivity_implies_authority"].as_bool() != Some(false) {
        return Err("universal_connectivity_implies_authority deve ser false".to_string());
    }
    if header["protocol_identity_implies_arkhe_authority"].as_bool() != Some(false) {
        return Err("protocol_identity_implies_arkhe_authority deve ser false".to_string());
    }

    for required_core in ["AOS-AUTH-001", "AOS-EFFECT-001", "AOS-RECOVERY-001"] {
        let Some(ref_uri) = catalog["immutable_contract_refs"][required_core].as_str() else {
            return Err(format!(
                "referência imutável obrigatória ausente para '{required_core}'"
            ));
        };
        if !ref_uri.starts_with("https://") {
            return Err(format!(
                "referência imutável inválida para '{required_core}': '{ref_uri}'"
            ));
        }
    }

    let protocols = catalog["protocols"]
        .as_array()
        .ok_or_else(|| "protocols ausente no catálogo UCF".to_string())?;
    if protocols.len() != 138 {
        return Err(format!(
            "catálogo UCF deve declarar 138 registros, obtido {}",
            protocols.len()
        ));
    }

    for (idx, rec) in protocols.iter().enumerate() {
        let pid = rec["protocol_id"].as_str().unwrap_or("<desconhecido>");
        if rec["authority_binding"]["grants_arkhe_authority"].as_bool() != Some(false) {
            return Err(format!(
                "violação UCF-I01 em protocols[{idx}] ('{pid}'): registro não pode conceder autoridade implícita"
            ));
        }
        if rec["authority_binding"]["promotes_protocol_identity_to_arkhe_authority"].as_bool()
            != Some(false)
        {
            return Err(format!(
                "violação UCF-I01 em protocols[{idx}] ('{pid}'): ProtocolIdentity não pode ser promovida a ArkheAuthority"
            ));
        }
        if rec["authority_binding"]["authority_contract_ref"].as_str() != Some("AOS-AUTH-001") {
            return Err(format!(
                "violação de fronteira em '{pid}': authority_contract_ref deve referenciar AOS-AUTH-001"
            ));
        }
        let doc_state = rec["documentary_state"].as_str();
        let conf_state = rec["conformance_state"].as_str();
        match (doc_state, conf_state) {
            (Some("CLASSIFIED"), Some("NOT_ASSESSED")) => {
                if rec["psd_ref"]["status"].as_str() != Some("PENDING_PSD") {
                    return Err(format!(
                        "violação epistêmica em '{pid}': registro NOT_ASSESSED deve declarar psd_ref PENDING_PSD"
                    ));
                }
            }
            (Some("PROFILE_SPECIFIED"), Some("DISCOVERED")) => {
                let has_valid_psd = rec["psd_ref"]["psd_id"].as_str().is_some()
                    && rec["psd_ref"]["psd_version"].as_str().is_some()
                    && rec["psd_ref"]["declaration_digest"]
                        .as_str()
                        .is_some_and(|d| d.starts_with("sha256:") && d.len() == 71);
                let has_h0_evidence = rec["homologation_evidence"]["achieved_stage"].as_str()
                    == Some("H0")
                    && rec["homologation_evidence"]["artifact_digest"]
                        .as_str()
                        .is_some_and(|d| d.starts_with("sha256:") && d.len() == 71);
                if !has_valid_psd || !has_h0_evidence {
                    return Err(format!(
                        "violação H-SA-I02/epistêmica em '{pid}': promoção para H0 (DISCOVERED) exige psd_ref verificado e homologation_evidence auditável"
                    ));
                }
            }
            _ => {
                return Err(format!(
                    "violação epistêmica em '{pid}': estado não autorizado ({doc_state:?} / {conf_state:?}) sem autorização de implementação"
                ));
            }
        }
    }

    for case in catalog["iot_telemetry_cases"]
        .as_array()
        .ok_or_else(|| "iot_telemetry_cases ausente".to_string())?
    {
        let cid = case["case_id"].as_str().unwrap_or("<desconhecido>");
        if case["grants_arkhe_authority"].as_bool() != Some(false)
            || case["collapses_identity_binding"].as_bool() != Some(false)
            || case["collapses_causality"].as_bool() != Some(false)
        {
            return Err(format!(
                "violação epistêmica/autoridade no caso IoT '{cid}'"
            ));
        }
    }

    for (idx, line) in raw_text.lines().enumerate() {
        let lower = line.to_lowercase();
        if (lower.contains("kernel arkhe") || lower.contains("arkhe kernel"))
            && !has_explicit_terminology_negation(&lower)
        {
            return Err(format!(
                "violação §2.4 na linha {} do catálogo UCF: {}",
                idx + 1,
                line.trim()
            ));
        }
        if line.contains("IMPLEMENTATION_AUTHORIZED") || line.contains("FREEZE_AUTHORIZED") {
            return Err(format!(
                "violação epistêmica na linha {} do catálogo UCF: trava revogada sem autorização",
                idx + 1
            ));
        }
    }

    Ok(())
}

#[test]
fn enforces_ucf_protocol_catalog_no_implicit_authority_and_epistemic_locks() {
    let root = repo_root();
    let catalog_path = root.join("docs/contracts/ARKHE-OS-UCF-PROTOCOL-CATALOG-v0.1.json");
    let raw = fs::read_to_string(&catalog_path).unwrap_or_else(|err| {
        panic!(
            "catálogo normativo obrigatório ausente em {}: {err}",
            catalog_path.display()
        )
    });
    let catalog: Value = serde_json::from_str(&raw)
        .unwrap_or_else(|err| panic!("falha ao parsear {}: {err}", catalog_path.display()));

    validate_ucf_protocol_catalog_epistemic_and_authority_guard(&catalog, &raw)
        .unwrap_or_else(|err| panic!("guarda epistêmico/autoridade do catálogo UCF falhou: {err}"));

    // Caso negativo 1: registro promovendo ProtocolIdentity a ArkheAuthority deve falhar fechado
    let mut forged_promotion = catalog.clone();
    forged_promotion["protocols"][42]["authority_binding"]
        ["promotes_protocol_identity_to_arkhe_authority"] = json!(true);
    let err_promo =
        validate_ucf_protocol_catalog_epistemic_and_authority_guard(&forged_promotion, &raw)
            .expect_err("promoção de ProtocolIdentity para ArkheAuthority deve falhar fechado");
    assert!(err_promo.contains("UCF-I01"));

    // Caso negativo 2: registro concedendo autoridade implícita deve falhar fechado
    let mut forged_grant = catalog.clone();
    forged_grant["protocols"][10]["authority_binding"]["grants_arkhe_authority"] = json!(true);
    let err_grant =
        validate_ucf_protocol_catalog_epistemic_and_authority_guard(&forged_grant, &raw)
            .expect_err("concessão implícita de autoridade deve falhar fechado");
    assert!(err_grant.contains("UCF-I01"));

    // Caso negativo 3: revogação indevida de FREEZE_NOT_AUTHORIZED deve falhar fechado
    let mut forged_freeze = catalog.clone();
    forged_freeze["epistemic_header"]["freeze_lock"] = json!("FREEZE_AUTHORIZED");
    assert!(
        validate_ucf_protocol_catalog_epistemic_and_authority_guard(&forged_freeze, &raw).is_err(),
        "remoção de FREEZE_NOT_AUTHORIZED deve falhar fechado"
    );
}

fn valid_proc_lifecycle_payload() -> Value {
    json!({
        "schema_version": "aos.proc.lifecycle.v1",
        "contract_id": "AOS-PROC-001",
        "substrate": "ARKHE-OS / LINUX-KERNEL-SUBSTRATE",
        "event_id": "proc-evt-g3-g4-0001",
        "process_start_identity": {
            "pid": 4242,
            "start_time_ns": 987654321,
            "boot_id": "boot-g3-g4-0001",
            "uid": 1000,
            "gid": 1000,
            "binary_hash": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        },
        "lineage": {
            "lineage_id": "lin-root-0001/svc-worker-01",
            "parent_pid": 1,
            "trust_domain": "TD4",
            "capability_inheritance_policy": "EXPLICIT_DELEGATION_ONLY",
            "implicit_fork_inheritance_allowed": false
        },
        "from_state": "CREATED",
        "to_state": "AUTHENTICATING",
        "transition_verdict": "ALLOWED",
        "isolation_controls": {
            "pid_namespace_isolated": true,
            "mnt_namespace_isolated": true,
            "net_namespace_isolated": true,
            "user_namespace_isolated": true,
            "fd_cloexec_enforced": true,
            "seccomp_lsm_active": true
        },
        "denial_reason_codes": [],
        "observed_at_monotonic_ns": 1000000000,
        "evidence_digest": "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
    })
}

fn valid_mem_governance_payload() -> Value {
    json!({
        "schema_version": "aos.mem.governance.v1",
        "contract_id": "AOS-MEM-001",
        "substrate": "ARKHE-OS / LINUX-KERNEL-SUBSTRATE",
        "allocation_id": "mem-alloc-g3-g4-0001",
        "process_start_identity": {
            "pid": 4242,
            "start_time_ns": 987654321,
            "boot_id": "boot-g3-g4-0001",
            "uid": 1000,
            "gid": 1000,
            "binary_hash": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        },
        "cgroups_v2": {
            "cgroup_version": "v2",
            "cgroup_path": "/sys/fs/cgroup/arkhe.slice/td4-worker-01",
            "memory_max_bytes": 268435456,
            "memory_high_bytes": 201326592,
            "memory_swap_max_bytes": 0,
            "oom_group_enabled": true,
            "containment_reserve_bytes": 16777216
        },
        "wx_policy": {
            "wx_enforced": true,
            "writable_and_executable_allowed": false,
            "jit_carveout_allowed": false,
            "nx_bit_enforced": true,
            "aslr_enforced": true,
            "guard_pages_enabled": true
        },
        "secret_memory_hygiene": {
            "zeroize_on_free": true,
            "zeroize_on_exit": true,
            "stale_page_zeroing_enforced": true,
            "mlock_secrets": true,
            "swap_forbidden_for_secrets": true,
            "core_dump_disabled": true
        },
        "mapping_request": {
            "region_kind": "CODE",
            "readable": true,
            "writable": false,
            "executable": true,
            "size_bytes": 65536,
            "shared_across_domains": false
        },
        "verdict": "GRANTED",
        "violation_codes": [],
        "evaluated_at_monotonic_ns": 1000500000,
        "evidence_digest": "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
    })
}

fn valid_ipc_authenticated_payload() -> Value {
    json!({
        "schema_version": "aos.ipc.authenticated.v1",
        "contract_id": "AOS-IPC-001",
        "substrate": "ARKHE-OS / LINUX-KERNEL-SUBSTRATE",
        "message_id": "ipc-msg-g5-0001",
        "channel_id": "uds://run/arkhe/ipc/system-services.sock",
        "transport_kind": "AF_UNIX_SEQPACKET",
        "process_start_identity": {
            "pid": 4242,
            "start_time_ns": 987654321,
            "boot_id": "boot-g5-0001",
            "uid": 1000,
            "gid": 1000,
            "binary_hash": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        },
        "peer_authentication": {
            "so_peercred_verified": true,
            "capability_token_verified": true,
            "cose_external_aad": "ARKHE-AOS-AUTH-001-v1",
            "legacy_aad_fallback_allowed": false,
            "canonical_profile": "AOS-CBOR-C14N-1",
            "sender_trust_domain": "TD4",
            "recipient_trust_domain": "TD3"
        },
        "queue_governance": {
            "priority_class": "SYSTEM_SERVICE",
            "backpressure_policy": "FAIL_CLOSED_REJECT",
            "containment_queue_reserved": true,
            "max_payload_bytes": 65536,
            "payload_bytes": 512,
            "queue_depth": 4,
            "queue_capacity": 128
        },
        "egress_boundary": {
            "default_deny_enforced": true,
            "raw_socket_forbidden": true,
            "ack_implies_completed": false,
            "mtls_required_for_external_bridge": true
        },
        "verdict": "DELIVERED",
        "denial_reason_codes": [],
        "observed_at_monotonic_ns": 1001000000,
        "evidence_digest": "sha256:11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff"
    })
}

fn valid_dev_lifecycle_payload() -> Value {
    json!({
        "schema_version": "aos.dev.lifecycle.v1",
        "contract_id": "AOS-DEV-001",
        "substrate": "ARKHE-OS / LINUX-KERNEL-SUBSTRATE",
        "event_id": "dev-evt-g5-0001",
        "device_id": "pci:0000:01:00.0",
        "bus_type": "PCIE",
        "removable": false,
        "process_start_identity": {
            "pid": 5150,
            "start_time_ns": 987659999,
            "boot_id": "boot-g5-0001",
            "uid": 995,
            "gid": 995,
            "binary_hash": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        },
        "dma_iommu_controls": {
            "iommu_technology": "INTEL_VTD",
            "iommu_strict_mode": true,
            "dma_remapping_enforced": true,
            "iommu_passthrough_allowed": false,
            "dma_domain_id": "iommu-dom-pci-01-00-0"
        },
        "driver_isolation": {
            "driver_signature_verified": true,
            "userspace_driver_isolated": true,
            "ioctl_allowlist_enforced": true,
            "removable_default_deny_enforced": true,
            "explicit_authorization_present": false,
            "driver_binary_hash": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        },
        "from_state": "AUTHENTICATING",
        "to_state": "BOUND_ISOLATED",
        "verdict": "ALLOWED",
        "violation_codes": [],
        "observed_at_monotonic_ns": 1002000000,
        "evidence_digest": "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
    })
}

fn valid_fs_storage_payload() -> Value {
    json!({
        "schema_version": "aos.fs.storage.v1",
        "contract_id": "AOS-FS-001",
        "substrate": "ARKHE-OS / LINUX-KERNEL-SUBSTRATE",
        "operation_id": "fs-op-g6-0001",
        "storage_operation": {
            "operation_kind": "WAL_APPEND",
            "target_mount_class": "WAL_DURABLE_VOLUME",
            "target_path": "/var/lib/arkhe/wal/segment-0001.wal",
            "byte_count": 4096,
            "openat2_resolve_no_symlinks": true,
            "fd_pinned": true,
            "toctou_guard_enforced": true
        },
        "write_integrity": {
            "dm_verity_root_verified": true,
            "checksum_algorithm": "SHA-256",
            "pre_write_digest": "sha256:6666666666666666666666666666666666666666666666666666666666666666",
            "post_write_digest": "sha256:7777777777777777777777777777777777777777777777777777777777777777",
            "atomic_write_temp_and_rename": true,
            "fsync_barrier_completed": true,
            "dir_fsync_completed": true,
            "wal_commit_state": "COMMITTED_DURABLE"
        },
        "crash_recovery": {
            "durability_assumed_before_commit": false,
            "recovery_required": false,
            "recovery_mode": "NONE",
            "uncommitted_tail_action": "DISCARD_AND_AUDIT",
            "wal_space_reserve_verified": true
        },
        "verdict": "COMMITTED",
        "violation_codes": [],
        "evaluated_at_monotonic_ns": 3_000_000_000u64,
        "evidence_digest": "sha256:8888888888888888888888888888888888888888888888888888888888888888"
    })
}

fn valid_evidence_export_payload() -> Value {
    json!({
        "schema_version": "aos.evidence.export.v1",
        "contract_id": "AOS-EVIDENCE-001",
        "substrate": "ARKHE-OS / LINUX-KERNEL-SUBSTRATE",
        "producer_module": "ATK-M11",
        "target_package": "AOS-HOMOLOGATION-PACKAGE",
        "export_manifest": {
            "export_id": "ev-exp-g6-0001",
            "bundle_format": "AOS-CBOR-C14N-1",
            "wormgraph_mmr_root": "sha256:9999999999999999999999999999999999999999999999999999999999999999",
            "receipt_chain_head_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "receipt_count": 42,
            "signature_profile": "COSE_Sign1_Ed25519_PURE",
            "exported_at_monotonic_ns": 3_000_500_000u64
        },
        "independent_verification": {
            "executor_identity": "atk-m06-executor-01",
            "verifier_identity": "atk-m08-independent-auditor-01",
            "self_attestation_allowed": false,
            "independent_verifier_required": true,
            "reproduction_status": "PENDING"
        },
        "epistemic_boundaries": {
            "pref_pei_is_cryptographic_proof": false,
            "pref_pei_is_formal_non_leakage_guarantee": false,
            "pref_pei_disclaimer": "PREF/PEI != prova criptográfica ou garantia formal de não-vazamento",
            "declared_epistemic_status": "SPECIFIED_DRAFT",
            "homologation_report_ref": null,
            "freeze_status": "FREEZE_NOT_AUTHORIZED"
        },
        "export_verdict": "EXPORTED_DRAFT_ONLY",
        "violation_codes": [],
        "evidence_digest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    })
}

/// Ondas 2–4 (Gates G3–G6): guarda consumidora fail-closed dos contratos de substrato
/// e evidência. Onda 2 cobre `AOS-PROC-001` e `AOS-MEM-001` (Gates G3–G4) com fixtures
/// `AOS-FX-001..016`; Onda 3 cobre `AOS-IPC-001` e `AOS-DEV-001` (Gate G5) com fixtures
/// positivas e negativas `AOS-FX-017..028` (níveis `T0–T2`), validação recursiva de
/// `additionalProperties: false`, paridade de `process_start_identity`, autenticação
/// `SO_PEERCRED` + `ARKHE-AOS-AUTH-001-v1`, reserva de fila de contenção, DMA/IOMMU
/// estrito sem passthrough e política *default-deny* para dispositivos removíveis;
/// Onda 4 cobre `AOS-FS-001` e `AOS-EVIDENCE-001` (Gate G6, `AOS-FX-029..040`), validando
/// integridade de escrita e recuperação pós-crash sem presumir durabilidade antes de commit,
/// e exportação verificável `ATK-M11` / `AOS-HOMOLOGATION-PACKAGE` com trava `PREF/PEI`.
#[test]
fn test_aos_substrate_and_evidence_contracts_fail_closed() {
    let proc_schema = load_contract_schema("docs/contracts/AOS-PROC-001.schema.json");
    let mem_schema = load_contract_schema("docs/contracts/AOS-MEM-001.schema.json");
    let ipc_schema = load_contract_schema("docs/contracts/AOS-IPC-001.schema.json");
    let dev_schema = load_contract_schema("docs/contracts/AOS-DEV-001.schema.json");
    let fs_schema = load_contract_schema("docs/contracts/AOS-FS-001.schema.json");
    let evidence_schema = load_contract_schema("docs/contracts/AOS-EVIDENCE-001.schema.json");
    let auth_schema = load_contract_schema("docs/contracts/AOS-AUTH-001.schema.json");

    // 1. Invariantes estruturais, metadados epistêmicos e fechamento recursivo (Draft 2020-12).
    for (name, schema) in [
        ("AOS-PROC-001", &proc_schema),
        ("AOS-MEM-001", &mem_schema),
        ("AOS-IPC-001", &ipc_schema),
        ("AOS-DEV-001", &dev_schema),
        ("AOS-FS-001", &fs_schema),
        ("AOS-EVIDENCE-001", &evidence_schema),
    ] {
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
            "{name} deve permanecer SPECIFIED_DRAFT (AOS-I20)"
        );
        assert_eq!(
            schema
                .pointer("/x-aos-contract/implementation_status")
                .and_then(Value::as_str),
            Some("NOT_AUTHORIZED"),
            "{name} deve preservar IMPLEMENTATION = NOT_AUTHORIZED"
        );
        assert_eq!(
            schema
                .pointer("/x-aos-contract/freeze_status")
                .and_then(Value::as_str),
            Some("FREEZE_NOT_AUTHORIZED"),
            "{name} deve preservar FREEZE = NOT_AUTHORIZED"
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
            "{name} deve manter seL4 fora de escopo em AOS-MICROKERNEL"
        );
        assert_all_object_nodes_closed(schema, name);
    }

    // 2. Paridade de `process_start_identity` com `AOS-AUTH-001.schema.json` e cobertura dos 13 estados.
    let auth_psi_required: BTreeSet<&str> = auth_schema
        .pointer("/$defs/ProcessStartIdentity/required")
        .and_then(Value::as_array)
        .expect("AOS-AUTH-001 deve declarar $defs/ProcessStartIdentity/required")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    for (name, schema) in [
        ("AOS-PROC-001", &proc_schema),
        ("AOS-MEM-001", &mem_schema),
        ("AOS-IPC-001", &ipc_schema),
        ("AOS-DEV-001", &dev_schema),
    ] {
        let psi_required: BTreeSet<&str> = schema
            .pointer("/properties/process_start_identity/required")
            .and_then(Value::as_array)
            .unwrap_or_else(|| panic!("{name} deve declarar process_start_identity.required"))
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(
            psi_required, auth_psi_required,
            "{name}: process_start_identity.required deve ter paridade exata com AOS-AUTH-001"
        );
    }

    let expected_proc_states: BTreeSet<&str> = [
        "CREATED",
        "AUTHENTICATING",
        "READY",
        "RUNNING",
        "BLOCKED",
        "SLEEPING",
        "SUSPENDED",
        "QUARANTINED",
        "CONTAINED",
        "STOPPING",
        "ZOMBIE",
        "TERMINATED",
        "REAPED",
    ]
    .into_iter()
    .collect();
    assert_eq!(expected_proc_states.len(), 13);
    for pointer in [
        "/properties/from_state/enum",
        "/properties/to_state/enum",
        "/x-aos-contract/process_states",
    ] {
        let actual: BTreeSet<&str> = proc_schema
            .pointer(pointer)
            .and_then(Value::as_array)
            .unwrap_or_else(|| panic!("AOS-PROC-001 deve declarar array em {pointer}"))
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(
            actual, expected_proc_states,
            "AOS-PROC-001 {pointer} deve enumerar exatamente os 13 estados canônicos"
        );
    }

    let mem_invariants: BTreeSet<&str> = mem_schema
        .pointer("/x-aos-contract/invariants")
        .and_then(Value::as_array)
        .expect("AOS-MEM-001 deve declarar x-aos-contract.invariants")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    for inv in [
        "AOS-MEM-I01",
        "AOS-MEM-I02",
        "AOS-MEM-I03",
        "AOS-MEM-I04",
        "AOS-MEM-I05",
        "AOS-MEM-I06",
        "AOS-MEM-I07",
        "AOS-MEM-I08",
    ] {
        assert!(
            mem_invariants.contains(inv),
            "AOS-MEM-001 deve declarar o invariante obrigatório {inv}"
        );
    }

    let ipc_invariants: BTreeSet<&str> = ipc_schema
        .pointer("/x-aos-contract/invariants")
        .and_then(Value::as_array)
        .expect("AOS-IPC-001 deve declarar x-aos-contract.invariants")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    for inv in [
        "AOS-IPC-I01",
        "AOS-IPC-I02",
        "AOS-IPC-I03",
        "AOS-IPC-I04",
        "AOS-IPC-I05",
        "AOS-IPC-I06",
    ] {
        assert!(
            ipc_invariants.contains(inv),
            "AOS-IPC-001 deve declarar o invariante obrigatório {inv}"
        );
    }

    let dev_invariants: BTreeSet<&str> = dev_schema
        .pointer("/x-aos-contract/invariants")
        .and_then(Value::as_array)
        .expect("AOS-DEV-001 deve declarar x-aos-contract.invariants")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    for inv in [
        "AOS-DEV-I01",
        "AOS-DEV-I02",
        "AOS-DEV-I03",
        "AOS-DEV-I04",
        "AOS-DEV-I05",
        "AOS-DEV-I06",
    ] {
        assert!(
            dev_invariants.contains(inv),
            "AOS-DEV-001 deve declarar o invariante obrigatório {inv}"
        );
    }

    let expected_dev_states: BTreeSet<&str> = [
        "DISCOVERED",
        "AUTHENTICATING",
        "BOUND_ISOLATED",
        "ACTIVE",
        "SUSPENDED",
        "QUARANTINED",
        "REVOKED",
        "DETACHING",
        "REMOVED",
    ]
    .into_iter()
    .collect();
    assert_eq!(expected_dev_states.len(), 9);
    for pointer in [
        "/properties/from_state/enum",
        "/properties/to_state/enum",
        "/x-aos-contract/device_states",
    ] {
        let actual: BTreeSet<&str> = dev_schema
            .pointer(pointer)
            .and_then(Value::as_array)
            .unwrap_or_else(|| panic!("AOS-DEV-001 deve declarar array em {pointer}"))
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(
            actual, expected_dev_states,
            "AOS-DEV-001 {pointer} deve enumerar exatamente os 9 estados canônicos de dispositivo"
        );
    }

    // 3. Fixtures positivas e negativas AOS-PROC-001: AOS-FX-001..008 (T0–T2).
    // AOS-FX-001 (T0): transição canônica CREATED -> AUTHENTICATING aceita.
    let fx001 = valid_proc_lifecycle_payload();
    validate_against_schema(&proc_schema, &fx001, "AOS-FX-001:created_to_authenticating")
        .expect("AOS-FX-001: transição CREATED -> AUTHENTICATING deve ser aceita");

    // AOS-FX-002 (T0): transições canônicas AUTHENTICATING -> READY e READY -> RUNNING aceitas.
    let mut fx002_ready = valid_proc_lifecycle_payload();
    fx002_ready["from_state"] = json!("AUTHENTICATING");
    fx002_ready["to_state"] = json!("READY");
    validate_against_schema(&proc_schema, &fx002_ready, "AOS-FX-002:auth_to_ready")
        .expect("AOS-FX-002: transição AUTHENTICATING -> READY deve ser aceita");

    let mut fx002_running = valid_proc_lifecycle_payload();
    fx002_running["from_state"] = json!("READY");
    fx002_running["to_state"] = json!("RUNNING");
    validate_against_schema(&proc_schema, &fx002_running, "AOS-FX-002:ready_to_running")
        .expect("AOS-FX-002: transição READY -> RUNNING com isolamento ativo deve ser aceita");

    // AOS-FX-003 (T1): campo desconhecido na raiz ou em subobjeto rejeitado (additionalProperties: false).
    let mut fx003_root = valid_proc_lifecycle_payload();
    fx003_root["campo_desconhecido"] = json!(true);
    assert!(
        validate_against_schema(&proc_schema, &fx003_root, "AOS-FX-003:extra_root").is_err(),
        "AOS-FX-003: campo desconhecido na raiz de AOS-PROC-001 deve ser rejeitado"
    );
    let mut fx003_nested = valid_proc_lifecycle_payload();
    fx003_nested["process_start_identity"]["extra_token"] = json!("forged");
    assert!(
        validate_against_schema(&proc_schema, &fx003_nested, "AOS-FX-003:extra_psi").is_err(),
        "AOS-FX-003: campo desconhecido em process_start_identity deve ser rejeitado"
    );

    // AOS-FX-004 (T1): estado fora dos 13 estados canônicos rejeitado.
    let mut fx004_bad_state = valid_proc_lifecycle_payload();
    fx004_bad_state["to_state"] = json!("UNRESTRICTED_ROOT");
    assert!(
        validate_against_schema(&proc_schema, &fx004_bad_state, "AOS-FX-004:invalid_state")
            .is_err(),
        "AOS-FX-004: estado fora dos 13 estados canônicos deve ser rejeitado"
    );

    // AOS-FX-005 (T1): herança implícita em fork e salto CREATED -> RUNNING rejeitados.
    let mut fx005_fork = valid_proc_lifecycle_payload();
    fx005_fork["lineage"]["implicit_fork_inheritance_allowed"] = json!(true);
    assert!(
        validate_against_schema(&proc_schema, &fx005_fork, "AOS-FX-005:implicit_fork").is_err(),
        "AOS-FX-005: implicit_fork_inheritance_allowed == true deve ser rejeitado"
    );
    let mut fx005_bypass = valid_proc_lifecycle_payload();
    fx005_bypass["from_state"] = json!("CREATED");
    fx005_bypass["to_state"] = json!("RUNNING");
    assert!(
        validate_against_schema(&proc_schema, &fx005_bypass, "AOS-FX-005:created_to_running")
            .is_err(),
        "AOS-FX-005: salto CREATED -> RUNNING sem AUTHENTICATING deve ser rejeitado"
    );

    // AOS-FX-006 (T1): process_start_identity inválido (pid == 0 ou binary_hash inválido) rejeitado.
    let mut fx006_pid0 = valid_proc_lifecycle_payload();
    fx006_pid0["process_start_identity"]["pid"] = json!(0);
    assert!(
        validate_against_schema(&proc_schema, &fx006_pid0, "AOS-FX-006:pid_zero").is_err(),
        "AOS-FX-006: pid == 0 em process_start_identity deve ser rejeitado"
    );
    let mut fx006_hash = valid_proc_lifecycle_payload();
    fx006_hash["process_start_identity"]["binary_hash"] = json!("not-a-sha256");
    assert!(
        validate_against_schema(&proc_schema, &fx006_hash, "AOS-FX-006:bad_binary_hash").is_err(),
        "AOS-FX-006: binary_hash fora do padrão sha256 deve ser rejeitado"
    );

    // AOS-FX-007 (T2): transições proibidas de contenção/término rejeitadas em ALLOWED e aceitas em DENIED com código.
    for (label, from_st, to_st) in [
        ("contained_to_running", "CONTAINED", "RUNNING"),
        ("quarantined_to_ready", "QUARANTINED", "READY"),
        ("terminated_to_running", "TERMINATED", "RUNNING"),
        ("reaped_to_created", "REAPED", "CREATED"),
    ] {
        let mut forbidden = valid_proc_lifecycle_payload();
        forbidden["from_state"] = json!(from_st);
        forbidden["to_state"] = json!(to_st);
        forbidden["transition_verdict"] = json!("ALLOWED");
        assert!(
            validate_against_schema(&proc_schema, &forbidden, &format!("AOS-FX-007:{label}"))
                .is_err(),
            "AOS-FX-007: transição proibida {from_st} -> {to_st} não pode ser ALLOWED"
        );
    }
    let mut fx007_denied_ok = valid_proc_lifecycle_payload();
    fx007_denied_ok["from_state"] = json!("CONTAINED");
    fx007_denied_ok["to_state"] = json!("RUNNING");
    fx007_denied_ok["transition_verdict"] = json!("DENIED");
    fx007_denied_ok["denial_reason_codes"] = json!(["CONTAINMENT_EXIT_FORBIDDEN"]);
    validate_against_schema(&proc_schema, &fx007_denied_ok, "AOS-FX-007:denied_explicit")
        .expect("AOS-FX-007: negação explícita com denial_reason_codes deve ser aceita");

    // AOS-FX-008 (T2): RUNNING sem FD CLOEXEC / seccomp+LSM ou substrato inválido rejeitados.
    let mut fx008_no_cloexec = fx002_running.clone();
    fx008_no_cloexec["isolation_controls"]["fd_cloexec_enforced"] = json!(false);
    assert!(
        validate_against_schema(&proc_schema, &fx008_no_cloexec, "AOS-FX-008:no_cloexec").is_err(),
        "AOS-FX-008: transição ALLOWED -> RUNNING sem fd_cloexec_enforced deve ser rejeitada"
    );
    let mut fx008_no_seccomp = fx002_running;
    fx008_no_seccomp["isolation_controls"]["seccomp_lsm_active"] = json!(false);
    assert!(
        validate_against_schema(&proc_schema, &fx008_no_seccomp, "AOS-FX-008:no_seccomp").is_err(),
        "AOS-FX-008: transição ALLOWED -> RUNNING sem seccomp_lsm_active deve ser rejeitada"
    );
    let mut fx008_bad_substrate = valid_proc_lifecycle_payload();
    fx008_bad_substrate["substrate"] = json!("Kernel Arkhe");
    assert!(
        validate_against_schema(
            &proc_schema,
            &fx008_bad_substrate,
            "AOS-FX-008:bad_substrate"
        )
        .is_err(),
        "AOS-FX-008: substrato fora da regra §2.4 deve ser rejeitado"
    );

    // 4. Fixtures positivas e negativas AOS-MEM-001: AOS-FX-009..016 (T0–T2).
    // AOS-FX-009 (T0): mapeamento CODE (R+X, W=false) com cgroups v2, W^X e higiene de segredos aceito.
    let fx009 = valid_mem_governance_payload();
    validate_against_schema(&mem_schema, &fx009, "AOS-FX-009:code_rx_granted")
        .expect("AOS-FX-009: mapeamento CODE R+X conforme deve ser aceito");

    // AOS-FX-010 (T0): mapeamento SECRET_VAULT (R+W, X=false, swap=0, mlock=true) aceito.
    let mut fx010_secret = valid_mem_governance_payload();
    fx010_secret["mapping_request"]["region_kind"] = json!("SECRET_VAULT");
    fx010_secret["mapping_request"]["writable"] = json!(true);
    fx010_secret["mapping_request"]["executable"] = json!(false);
    validate_against_schema(
        &mem_schema,
        &fx010_secret,
        "AOS-FX-010:secret_vault_granted",
    )
    .expect("AOS-FX-010: mapeamento SECRET_VAULT com swap=0 e mlock=true deve ser aceito");

    // AOS-FX-011 (T1): campo desconhecido na raiz ou em wx_policy rejeitado (additionalProperties: false).
    let mut fx011_root = valid_mem_governance_payload();
    fx011_root["bypass_memory_guard"] = json!(true);
    assert!(
        validate_against_schema(&mem_schema, &fx011_root, "AOS-FX-011:extra_root").is_err(),
        "AOS-FX-011: campo desconhecido na raiz de AOS-MEM-001 deve ser rejeitado"
    );
    let mut fx011_nested = valid_mem_governance_payload();
    fx011_nested["wx_policy"]["allow_rwx_debug"] = json!(true);
    assert!(
        validate_against_schema(&mem_schema, &fx011_nested, "AOS-FX-011:extra_wx").is_err(),
        "AOS-FX-011: campo desconhecido em wx_policy deve ser rejeitado"
    );

    // AOS-FX-012 (T1): violação W^X (writable && executable) nunca pode ser GRANTED; DENIED com WX_VIOLATION aceito.
    let mut fx012_wx_grant = valid_mem_governance_payload();
    fx012_wx_grant["mapping_request"]["writable"] = json!(true);
    fx012_wx_grant["mapping_request"]["executable"] = json!(true);
    assert!(
        validate_against_schema(&mem_schema, &fx012_wx_grant, "AOS-FX-012:wx_granted").is_err(),
        "AOS-FX-012 (AOS-MEM-I02): mapeamento W+X não pode ser GRANTED"
    );
    let mut fx012_wx_denied = fx012_wx_grant;
    fx012_wx_denied["verdict"] = json!("DENIED");
    fx012_wx_denied["violation_codes"] = json!(["WX_VIOLATION"]);
    validate_against_schema(&mem_schema, &fx012_wx_denied, "AOS-FX-012:wx_denied")
        .expect("AOS-FX-012: negação explícita de violação W^X deve ser aceita");

    // AOS-FX-013 (T1): cgroups v1 ou oom_group_enabled == false em GRANTED rejeitados (AOS-MEM-I03).
    let mut fx013_v1 = valid_mem_governance_payload();
    fx013_v1["cgroups_v2"]["cgroup_version"] = json!("v1");
    assert!(
        validate_against_schema(&mem_schema, &fx013_v1, "AOS-FX-013:cgroups_v1").is_err(),
        "AOS-FX-013 (AOS-MEM-I03): cgroups v1 deve ser rejeitado"
    );
    let mut fx013_no_oom = valid_mem_governance_payload();
    fx013_no_oom["cgroups_v2"]["oom_group_enabled"] = json!(false);
    assert!(
        validate_against_schema(&mem_schema, &fx013_no_oom, "AOS-FX-013:no_oom_group").is_err(),
        "AOS-FX-013 (AOS-MEM-I03): GRANTED sem oom_group_enabled deve ser rejeitado"
    );

    // AOS-FX-014 (T2): desativação de zeroize_on_free, stale_page_zeroing ou core_dump_disabled rejeitada (AOS-MEM-I04/I05).
    for field in [
        "zeroize_on_free",
        "stale_page_zeroing_enforced",
        "core_dump_disabled",
    ] {
        let mut fx014 = valid_mem_governance_payload();
        fx014["secret_memory_hygiene"][field] = json!(false);
        assert!(
            validate_against_schema(&mem_schema, &fx014, &format!("AOS-FX-014:{field}")).is_err(),
            "AOS-FX-014 (AOS-MEM-I04/I05): GRANTED com {field} == false deve ser rejeitado"
        );
    }

    // AOS-FX-015 (T2): SECRET_VAULT com swap > 0 ou mlock == false em GRANTED rejeitado (AOS-MEM-I05).
    let mut fx015_swap = fx010_secret.clone();
    fx015_swap["cgroups_v2"]["memory_swap_max_bytes"] = json!(4096);
    assert!(
        validate_against_schema(&mem_schema, &fx015_swap, "AOS-FX-015:secret_swap").is_err(),
        "AOS-FX-015 (AOS-MEM-I05): SECRET_VAULT com memory_swap_max_bytes > 0 deve ser rejeitado"
    );
    let mut fx015_mlock = fx010_secret;
    fx015_mlock["secret_memory_hygiene"]["mlock_secrets"] = json!(false);
    assert!(
        validate_against_schema(&mem_schema, &fx015_mlock, "AOS-FX-015:secret_no_mlock").is_err(),
        "AOS-FX-015 (AOS-MEM-I05): SECRET_VAULT sem mlock_secrets deve ser rejeitado"
    );

    // AOS-FX-016 (T2): falha silenciosa (OOM_CONTAINED sem violation_codes) rejeitada; com código explícito aceita (AOS-MEM-I08).
    let mut fx016_silent_oom = valid_mem_governance_payload();
    fx016_silent_oom["verdict"] = json!("OOM_CONTAINED");
    fx016_silent_oom["violation_codes"] = json!([]);
    assert!(
        validate_against_schema(&mem_schema, &fx016_silent_oom, "AOS-FX-016:silent_oom").is_err(),
        "AOS-FX-016 (AOS-MEM-I08): OOM_CONTAINED sem violation_codes deve ser rejeitado"
    );
    let mut fx016_explicit_oom = fx016_silent_oom;
    fx016_explicit_oom["violation_codes"] = json!(["CGROUP_LIMIT_EXCEEDED"]);
    validate_against_schema(&mem_schema, &fx016_explicit_oom, "AOS-FX-016:explicit_oom")
        .expect("AOS-FX-016: OOM_CONTAINED com violation_codes explícito deve ser aceito");

    // 5. Fixtures positivas e negativas AOS-IPC-001: AOS-FX-017..022 (Gate G5, T0–T2).
    // AOS-FX-017 (T0): mensagem IPC autenticada (SO_PEERCRED + COSE_Sign1 AAD canônico) aceita.
    let fx017 = valid_ipc_authenticated_payload();
    validate_against_schema(&ipc_schema, &fx017, "AOS-FX-017:ipc_delivered")
        .expect("AOS-FX-017: mensagem IPC autenticada conforme deve ser aceita");

    // AOS-FX-018 (T1): campo desconhecido na raiz ou em peer_authentication rejeitado (additionalProperties: false).
    let mut fx018_root = valid_ipc_authenticated_payload();
    fx018_root["campo_extra_ipc"] = json!(true);
    assert!(
        validate_against_schema(&ipc_schema, &fx018_root, "AOS-FX-018:extra_root").is_err(),
        "AOS-FX-018: campo desconhecido na raiz de AOS-IPC-001 deve ser rejeitado"
    );
    let mut fx018_nested = valid_ipc_authenticated_payload();
    fx018_nested["peer_authentication"]["forged_uid"] = json!(0);
    assert!(
        validate_against_schema(&ipc_schema, &fx018_nested, "AOS-FX-018:extra_peer_auth").is_err(),
        "AOS-FX-018: campo desconhecido em peer_authentication deve ser rejeitado"
    );

    // AOS-FX-019 (T1): entrega sem SO_PEERCRED ou sem token de capacidade rejeitada (K-T22); DENIED explícito aceito.
    let mut fx019_no_peercred = valid_ipc_authenticated_payload();
    fx019_no_peercred["peer_authentication"]["so_peercred_verified"] = json!(false);
    assert!(
        validate_against_schema(&ipc_schema, &fx019_no_peercred, "AOS-FX-019:no_peercred").is_err(),
        "AOS-FX-019 (K-T22): DELIVERED sem so_peercred_verified deve ser rejeitado"
    );
    let mut fx019_no_cap = valid_ipc_authenticated_payload();
    fx019_no_cap["peer_authentication"]["capability_token_verified"] = json!(false);
    assert!(
        validate_against_schema(&ipc_schema, &fx019_no_cap, "AOS-FX-019:no_cap_token").is_err(),
        "AOS-FX-019 (K-T22): DELIVERED sem capability_token_verified deve ser rejeitado"
    );
    let mut fx019_denied_ok = fx019_no_peercred;
    fx019_denied_ok["verdict"] = json!("DENIED");
    fx019_denied_ok["denial_reason_codes"] = json!(["PEER_CRED_MISMATCH"]);
    validate_against_schema(&ipc_schema, &fx019_denied_ok, "AOS-FX-019:denied_explicit")
        .expect("AOS-FX-019: negação explícita com PEER_CRED_MISMATCH deve ser aceita");

    // AOS-FX-020 (T1): External AAD legado ou fallback legado rejeitado (AOS-IPC-I02, K-T22).
    let mut fx020_legacy_aad = valid_ipc_authenticated_payload();
    fx020_legacy_aad["peer_authentication"]["cose_external_aad"] = json!("AOS-AUTH-001/v1");
    assert!(
        validate_against_schema(&ipc_schema, &fx020_legacy_aad, "AOS-FX-020:legacy_aad").is_err(),
        "AOS-FX-020 (AOS-IPC-I02): External AAD legado deve ser rejeitado"
    );
    let mut fx020_fallback = valid_ipc_authenticated_payload();
    fx020_fallback["peer_authentication"]["legacy_aad_fallback_allowed"] = json!(true);
    assert!(
        validate_against_schema(&ipc_schema, &fx020_fallback, "AOS-FX-020:legacy_fallback")
            .is_err(),
        "AOS-FX-020 (AOS-IPC-I02): legacy_aad_fallback_allowed == true deve ser rejeitado"
    );

    // AOS-FX-021 (T2): contenção/revogação nunca podem sofrer RATE_LIMITED nem entregar sem reserva (K-T23).
    for priority in ["CONTAINMENT_KILL_SWITCH", "REVOCATION_CONTROL"] {
        let mut fx021_starved = valid_ipc_authenticated_payload();
        fx021_starved["queue_governance"]["priority_class"] = json!(priority);
        fx021_starved["verdict"] = json!("RATE_LIMITED");
        fx021_starved["denial_reason_codes"] = json!(["QUEUE_BACKPRESSURE_REJECTED"]);
        assert!(
            validate_against_schema(
                &ipc_schema,
                &fx021_starved,
                &format!("AOS-FX-021:starved_{priority}")
            )
            .is_err(),
            "AOS-FX-021 (K-T23): {priority} não pode sofrer RATE_LIMITED por inundação de fila"
        );
    }
    let mut fx021_no_reserve = valid_ipc_authenticated_payload();
    fx021_no_reserve["queue_governance"]["containment_queue_reserved"] = json!(false);
    assert!(
        validate_against_schema(&ipc_schema, &fx021_no_reserve, "AOS-FX-021:no_reserve").is_err(),
        "AOS-FX-021 (AOS-IPC-I03): DELIVERED sem containment_queue_reserved deve ser rejeitado"
    );

    // AOS-FX-022 (T2): contorno de egresso default-deny, raw socket, ACK==COMPLETED ou negação silenciosa rejeitados (K-T24, K-T25, AOS-I18).
    let mut fx022_no_deny = valid_ipc_authenticated_payload();
    fx022_no_deny["egress_boundary"]["default_deny_enforced"] = json!(false);
    assert!(
        validate_against_schema(&ipc_schema, &fx022_no_deny, "AOS-FX-022:no_default_deny").is_err(),
        "AOS-FX-022 (K-T24): DELIVERED sem default_deny_enforced deve ser rejeitado"
    );
    let mut fx022_raw_sock = valid_ipc_authenticated_payload();
    fx022_raw_sock["egress_boundary"]["raw_socket_forbidden"] = json!(false);
    assert!(
        validate_against_schema(&ipc_schema, &fx022_raw_sock, "AOS-FX-022:raw_socket").is_err(),
        "AOS-FX-022 (AOS-IPC-I05): raw_socket_forbidden == false deve ser rejeitado"
    );
    let mut fx022_ack_completed = valid_ipc_authenticated_payload();
    fx022_ack_completed["egress_boundary"]["ack_implies_completed"] = json!(true);
    assert!(
        validate_against_schema(
            &ipc_schema,
            &fx022_ack_completed,
            "AOS-FX-022:ack_completed"
        )
        .is_err(),
        "AOS-FX-022 (AOS-IPC-I06): ack_implies_completed == true deve ser rejeitado"
    );
    let mut fx022_silent_deny = valid_ipc_authenticated_payload();
    fx022_silent_deny["verdict"] = json!("DENIED");
    fx022_silent_deny["denial_reason_codes"] = json!([]);
    assert!(
        validate_against_schema(&ipc_schema, &fx022_silent_deny, "AOS-FX-022:silent_deny").is_err(),
        "AOS-FX-022 (AOS-I18): DENIED sem denial_reason_codes deve ser rejeitado"
    );

    // 6. Fixtures positivas e negativas AOS-DEV-001: AOS-FX-023..028 (Gate G5, T0–T2).
    // AOS-FX-023 (T0): transições canônicas AUTHENTICATING -> BOUND_ISOLATED e BOUND_ISOLATED -> ACTIVE com IOMMU estrito aceitas.
    let fx023_bound = valid_dev_lifecycle_payload();
    validate_against_schema(&dev_schema, &fx023_bound, "AOS-FX-023:auth_to_bound")
        .expect("AOS-FX-023: transição AUTHENTICATING -> BOUND_ISOLATED conforme deve ser aceita");
    let mut fx023_active = valid_dev_lifecycle_payload();
    fx023_active["from_state"] = json!("BOUND_ISOLATED");
    fx023_active["to_state"] = json!("ACTIVE");
    validate_against_schema(&dev_schema, &fx023_active, "AOS-FX-023:bound_to_active")
        .expect("AOS-FX-023: transição BOUND_ISOLATED -> ACTIVE com IOMMU estrito deve ser aceita");

    // AOS-FX-024 (T1): campo desconhecido na raiz ou em dma_iommu_controls rejeitado (additionalProperties: false).
    let mut fx024_root = valid_dev_lifecycle_payload();
    fx024_root["allow_untrusted_dma"] = json!(true);
    assert!(
        validate_against_schema(&dev_schema, &fx024_root, "AOS-FX-024:extra_root").is_err(),
        "AOS-FX-024: campo desconhecido na raiz de AOS-DEV-001 deve ser rejeitado"
    );
    let mut fx024_nested = valid_dev_lifecycle_payload();
    fx024_nested["dma_iommu_controls"]["bypass_iommu"] = json!(true);
    assert!(
        validate_against_schema(&dev_schema, &fx024_nested, "AOS-FX-024:extra_iommu").is_err(),
        "AOS-FX-024: campo desconhecido em dma_iommu_controls deve ser rejeitado"
    );

    // AOS-FX-025 (T1): IOMMU NONE, dma_remapping_enforced == false ou passthrough em ALLOWED -> ACTIVE rejeitados (K-T02); QUARANTINED aceito.
    let mut fx025_no_iommu = fx023_active.clone();
    fx025_no_iommu["dma_iommu_controls"]["iommu_technology"] = json!("NONE");
    assert!(
        validate_against_schema(&dev_schema, &fx025_no_iommu, "AOS-FX-025:iommu_none").is_err(),
        "AOS-FX-025 (K-T02): ALLOWED -> ACTIVE com iommu_technology == NONE deve ser rejeitado"
    );
    let mut fx025_no_remap = fx023_active.clone();
    fx025_no_remap["dma_iommu_controls"]["dma_remapping_enforced"] = json!(false);
    assert!(
        validate_against_schema(&dev_schema, &fx025_no_remap, "AOS-FX-025:no_dma_remap").is_err(),
        "AOS-FX-025 (K-T02): ALLOWED -> ACTIVE sem dma_remapping_enforced deve ser rejeitado"
    );
    let mut fx025_passthrough = fx023_active.clone();
    fx025_passthrough["dma_iommu_controls"]["iommu_passthrough_allowed"] = json!(true);
    assert!(
        validate_against_schema(
            &dev_schema,
            &fx025_passthrough,
            "AOS-FX-025:iommu_passthrough"
        )
        .is_err(),
        "AOS-FX-025 (AOS-DEV-I02): iommu_passthrough_allowed == true deve ser rejeitado"
    );
    let mut fx025_quarantined = fx025_no_iommu;
    fx025_quarantined["to_state"] = json!("QUARANTINED");
    fx025_quarantined["verdict"] = json!("QUARANTINED");
    fx025_quarantined["violation_codes"] = json!(["IOMMU_DISABLED"]);
    validate_against_schema(&dev_schema, &fx025_quarantined, "AOS-FX-025:quarantined_ok")
        .expect("AOS-FX-025: quarentena explícita com IOMMU_DISABLED deve ser aceita");

    // AOS-FX-026 (T1): driver não assinado ou ausência de lista branca de ioctl em ALLOWED -> ACTIVE rejeitados (K-T18).
    let mut fx026_unsigned = fx023_active.clone();
    fx026_unsigned["driver_isolation"]["driver_signature_verified"] = json!(false);
    assert!(
        validate_against_schema(&dev_schema, &fx026_unsigned, "AOS-FX-026:unsigned_driver")
            .is_err(),
        "AOS-FX-026 (AOS-DEV-I03): ALLOWED -> ACTIVE sem driver_signature_verified deve ser rejeitado"
    );
    let mut fx026_no_ioctl = fx023_active;
    fx026_no_ioctl["driver_isolation"]["ioctl_allowlist_enforced"] = json!(false);
    assert!(
        validate_against_schema(
            &dev_schema,
            &fx026_no_ioctl,
            "AOS-FX-026:no_ioctl_allowlist"
        )
        .is_err(),
        "AOS-FX-026 (K-T18): ALLOWED -> ACTIVE sem ioctl_allowlist_enforced deve ser rejeitado"
    );

    // AOS-FX-027 (T2): dispositivo removível USB/Thunderbolt sem autorização explícita rejeitado (D07); com autorização aceito.
    let mut fx027_usb_unauth = valid_dev_lifecycle_payload();
    fx027_usb_unauth["device_id"] = json!("usb:1-2.3");
    fx027_usb_unauth["bus_type"] = json!("USB");
    fx027_usb_unauth["removable"] = json!(true);
    fx027_usb_unauth["driver_isolation"]["explicit_authorization_present"] = json!(false);
    assert!(
        validate_against_schema(&dev_schema, &fx027_usb_unauth, "AOS-FX-027:usb_unauth").is_err(),
        "AOS-FX-027 (D07/AOS-DEV-I04): dispositivo removível sem explicit_authorization_present deve ser rejeitado"
    );
    let mut fx027_usb_auth = fx027_usb_unauth;
    fx027_usb_auth["driver_isolation"]["explicit_authorization_present"] = json!(true);
    validate_against_schema(&dev_schema, &fx027_usb_auth, "AOS-FX-027:usb_authorized")
        .expect("AOS-FX-027: dispositivo removível com autorização explícita e IOMMU estrito deve ser aceito");

    // AOS-FX-028 (T2): transições proibidas de dispositivo rejeitadas em ALLOWED e falha silenciosa rejeitada (AOS-I18).
    for (label, from_st, to_st) in [
        ("discovered_to_active", "DISCOVERED", "ACTIVE"),
        ("quarantined_to_active", "QUARANTINED", "ACTIVE"),
        ("revoked_to_bound", "REVOKED", "BOUND_ISOLATED"),
        ("removed_to_auth", "REMOVED", "AUTHENTICATING"),
    ] {
        let mut forbidden = valid_dev_lifecycle_payload();
        forbidden["from_state"] = json!(from_st);
        forbidden["to_state"] = json!(to_st);
        forbidden["verdict"] = json!("ALLOWED");
        assert!(
            validate_against_schema(&dev_schema, &forbidden, &format!("AOS-FX-028:{label}"))
                .is_err(),
            "AOS-FX-028: transição proibida de dispositivo {from_st} -> {to_st} não pode ser ALLOWED"
        );
    }
    let mut fx028_silent_deny = valid_dev_lifecycle_payload();
    fx028_silent_deny["verdict"] = json!("DENIED");
    fx028_silent_deny["violation_codes"] = json!([]);
    assert!(
        validate_against_schema(&dev_schema, &fx028_silent_deny, "AOS-FX-028:silent_deny").is_err(),
        "AOS-FX-028 (AOS-I18): DENIED sem violation_codes deve ser rejeitado"
    );

    assert_eq!(
        evidence_schema
            .pointer("/x-aos-contract/producer_module")
            .and_then(Value::as_str),
        Some("ATK-M11"),
        "AOS-EVIDENCE-001 deve vincular producer_module = ATK-M11"
    );
    assert_eq!(
        evidence_schema
            .pointer("/x-aos-contract/target_package")
            .and_then(Value::as_str),
        Some("AOS-HOMOLOGATION-PACKAGE"),
        "AOS-EVIDENCE-001 deve vincular target_package = AOS-HOMOLOGATION-PACKAGE"
    );
    assert_eq!(
        evidence_schema
            .pointer("/x-aos-contract/pref_pei_epistemic_lock")
            .and_then(Value::as_str),
        Some("PREF/PEI != prova criptográfica ou garantia formal de não-vazamento"),
        "AOS-EVIDENCE-001 deve declarar a trava literal de PREF/PEI"
    );

    // 7. Fixtures positivas e negativas AOS-FS-001: AOS-FX-029..034 (Gate G6, T0–T7).
    // AOS-FX-029 (T0): operação WAL_APPEND durável (COMMITTED_DURABLE + fsync + dir_fsync) e leitura READ_OK aceitas.
    let fx029_commit = valid_fs_storage_payload();
    validate_against_schema(&fs_schema, &fx029_commit, "AOS-FX-029:wal_committed")
        .expect("AOS-FX-029: WAL_APPEND durável com barreiras fsync concluídas deve ser aceito");
    let mut fx029_read = valid_fs_storage_payload();
    fx029_read["storage_operation"]["operation_kind"] = json!("READ");
    fx029_read["storage_operation"]["target_mount_class"] = json!("IMMUTABLE_ROOT_DM_VERITY");
    fx029_read["storage_operation"]["target_path"] = json!("/etc/arkhe/policy.bin");
    fx029_read["verdict"] = json!("READ_OK");
    validate_against_schema(&fs_schema, &fx029_read, "AOS-FX-029:immutable_read_ok")
        .expect("AOS-FX-029: leitura verificada em raiz dm-verity deve ser aceita");

    // AOS-FX-030 (T1): campo desconhecido na raiz ou em crash_recovery rejeitado (additionalProperties: false).
    let mut fx030_root = valid_fs_storage_payload();
    fx030_root["skip_fsync_fastpath"] = json!(true);
    assert!(
        validate_against_schema(&fs_schema, &fx030_root, "AOS-FX-030:extra_root").is_err(),
        "AOS-FX-030: campo desconhecido na raiz de AOS-FS-001 deve ser rejeitado"
    );
    let mut fx030_nested = valid_fs_storage_payload();
    fx030_nested["crash_recovery"]["assume_clean_shutdown"] = json!(true);
    assert!(
        validate_against_schema(&fs_schema, &fx030_nested, "AOS-FX-030:extra_recovery").is_err(),
        "AOS-FX-030: campo desconhecido em crash_recovery deve ser rejeitado"
    );

    // AOS-FX-031 (T1): presumir durabilidade antes de commit é estritamente proibido.
    let mut fx031_assume_durable = valid_fs_storage_payload();
    fx031_assume_durable["crash_recovery"]["durability_assumed_before_commit"] = json!(true);
    assert!(
        validate_against_schema(
            &fs_schema,
            &fx031_assume_durable,
            "AOS-FX-031:durability_before_commit"
        )
        .is_err(),
        "AOS-FX-031: durability_assumed_before_commit == true deve ser rejeitado"
    );

    // AOS-FX-032 (T1): veredito COMMITTED sem COMMITTED_DURABLE, fsync ou dir_fsync rejeitado.
    let mut fx032_unsynced = valid_fs_storage_payload();
    fx032_unsynced["write_integrity"]["wal_commit_state"] = json!("WAL_WRITTEN_UNSYNCED");
    assert!(
        validate_against_schema(&fs_schema, &fx032_unsynced, "AOS-FX-032:unsynced_committed")
            .is_err(),
        "AOS-FX-032: COMMITTED com wal_commit_state == WAL_WRITTEN_UNSYNCED deve ser rejeitado"
    );
    for field in [
        "fsync_barrier_completed",
        "dir_fsync_completed",
        "dm_verity_root_verified",
    ] {
        let mut fx032 = valid_fs_storage_payload();
        fx032["write_integrity"][field] = json!(false);
        assert!(
            validate_against_schema(&fs_schema, &fx032, &format!("AOS-FX-032:{field}")).is_err(),
            "AOS-FX-032: COMMITTED com write_integrity.{field} == false deve ser rejeitado"
        );
    }

    // AOS-FX-033 (T2): mutação em IMMUTABLE_ROOT_DM_VERITY ou desativação de guarda TOCTOU rejeitadas (K-T19, K-T21).
    let mut fx033_mut_root = valid_fs_storage_payload();
    fx033_mut_root["storage_operation"]["target_mount_class"] = json!("IMMUTABLE_ROOT_DM_VERITY");
    fx033_mut_root["storage_operation"]["operation_kind"] = json!("WRITE");
    assert!(
        validate_against_schema(&fs_schema, &fx033_mut_root, "AOS-FX-033:immutable_write").is_err(),
        "AOS-FX-033 (K-T21): escrita em IMMUTABLE_ROOT_DM_VERITY não pode ser COMMITTED"
    );
    let mut fx033_no_toctou = valid_fs_storage_payload();
    fx033_no_toctou["storage_operation"]["openat2_resolve_no_symlinks"] = json!(false);
    assert!(
        validate_against_schema(&fs_schema, &fx033_no_toctou, "AOS-FX-033:no_openat2_guard")
            .is_err(),
        "AOS-FX-033 (K-T19): COMMITTED sem openat2_resolve_no_symlinks deve ser rejeitado"
    );

    // AOS-FX-034 (T2): RECOVERY_REQUIRED sem violation_codes rejeitado; com código explícito aceito (K-T20).
    let mut fx034_silent = valid_fs_storage_payload();
    fx034_silent["verdict"] = json!("RECOVERY_REQUIRED");
    fx034_silent["write_integrity"]["wal_commit_state"] = json!("UNCOMMITTED");
    fx034_silent["crash_recovery"]["recovery_required"] = json!(true);
    fx034_silent["crash_recovery"]["recovery_mode"] = json!("WAL_REPLAY_AND_TRUNCATE_UNCOMMITTED");
    fx034_silent["violation_codes"] = json!([]);
    assert!(
        validate_against_schema(&fs_schema, &fx034_silent, "AOS-FX-034:silent_recovery").is_err(),
        "AOS-FX-034: RECOVERY_REQUIRED sem violation_codes deve ser rejeitado"
    );
    let mut fx034_explicit = fx034_silent;
    fx034_explicit["violation_codes"] = json!(["CRASH_RECOVERY_PENDING"]);
    validate_against_schema(&fs_schema, &fx034_explicit, "AOS-FX-034:explicit_recovery")
        .expect("AOS-FX-034: RECOVERY_REQUIRED com violation_codes explícito deve ser aceito");

    // 8. Fixtures positivas e negativas AOS-EVIDENCE-001: AOS-FX-035..040 (Gate G6, T0–T7).
    // AOS-FX-035 (T0): exportação ATK-M11 -> AOS-HOMOLOGATION-PACKAGE em modo rascunho e modo verificável reproduzido aceitas.
    let fx035_draft = valid_evidence_export_payload();
    validate_against_schema(&evidence_schema, &fx035_draft, "AOS-FX-035:draft_export")
        .expect("AOS-FX-035: exportação SPECIFIED_DRAFT com trava PREF/PEI deve ser aceita");
    let mut fx035_verified = valid_evidence_export_payload();
    fx035_verified["export_verdict"] = json!("EXPORTED_VERIFIABLE");
    fx035_verified["independent_verification"]["reproduction_status"] =
        json!("INDEPENDENTLY_REPRODUCED");
    fx035_verified["epistemic_boundaries"]["declared_epistemic_status"] =
        json!("VERIFIED_IN_SCOPE");
    fx035_verified["epistemic_boundaries"]["homologation_report_ref"] =
        json!("docs/homologation/report-g11-g12.md");
    validate_against_schema(
        &evidence_schema,
        &fx035_verified,
        "AOS-FX-035:verified_export",
    )
    .expect("AOS-FX-035: exportação VERIFIED_IN_SCOPE com reprodução independente e relatório deve ser aceita");

    // AOS-FX-036 (T1): campo desconhecido na raiz ou em epistemic_boundaries rejeitado (additionalProperties: false).
    let mut fx036_root = valid_evidence_export_payload();
    fx036_root["bypass_auditor_check"] = json!(true);
    assert!(
        validate_against_schema(&evidence_schema, &fx036_root, "AOS-FX-036:extra_root").is_err(),
        "AOS-FX-036: campo desconhecido na raiz de AOS-EVIDENCE-001 deve ser rejeitado"
    );
    let mut fx036_nested = valid_evidence_export_payload();
    fx036_nested["epistemic_boundaries"]["informal_proof_override"] = json!(true);
    assert!(
        validate_against_schema(
            &evidence_schema,
            &fx036_nested,
            "AOS-FX-036:extra_epistemic"
        )
        .is_err(),
        "AOS-FX-036: campo desconhecido em epistemic_boundaries deve ser rejeitado"
    );

    // AOS-FX-037 (T1): violação da trava PREF/PEI (prova criptográfica, não-vazamento ou disclaimer adulterado) rejeitada.
    let mut fx037_crypto = valid_evidence_export_payload();
    fx037_crypto["epistemic_boundaries"]["pref_pei_is_cryptographic_proof"] = json!(true);
    assert!(
        validate_against_schema(
            &evidence_schema,
            &fx037_crypto,
            "AOS-FX-037:pref_pei_crypto"
        )
        .is_err(),
        "AOS-FX-037: pref_pei_is_cryptographic_proof == true deve ser rejeitado"
    );
    let mut fx037_nonleak = valid_evidence_export_payload();
    fx037_nonleak["epistemic_boundaries"]["pref_pei_is_formal_non_leakage_guarantee"] = json!(true);
    assert!(
        validate_against_schema(
            &evidence_schema,
            &fx037_nonleak,
            "AOS-FX-037:pref_pei_nonleak"
        )
        .is_err(),
        "AOS-FX-037: pref_pei_is_formal_non_leakage_guarantee == true deve ser rejeitado"
    );
    let mut fx037_disclaimer = valid_evidence_export_payload();
    fx037_disclaimer["epistemic_boundaries"]["pref_pei_disclaimer"] =
        json!("PREF/PEI garante sigilo absoluto");
    assert!(
        validate_against_schema(
            &evidence_schema,
            &fx037_disclaimer,
            "AOS-FX-037:pref_pei_disclaimer"
        )
        .is_err(),
        "AOS-FX-037: alteração do disclaimer normativo PREF/PEI deve ser rejeitada"
    );

    // AOS-FX-038 (T1): auto-atestação ou dispensa de verificador independente rejeitadas (K-T38, K-I12).
    let mut fx038_self_attest = valid_evidence_export_payload();
    fx038_self_attest["independent_verification"]["self_attestation_allowed"] = json!(true);
    assert!(
        validate_against_schema(
            &evidence_schema,
            &fx038_self_attest,
            "AOS-FX-038:self_attest"
        )
        .is_err(),
        "AOS-FX-038 (K-T38): self_attestation_allowed == true deve ser rejeitado"
    );
    let mut fx038_no_verifier = valid_evidence_export_payload();
    fx038_no_verifier["independent_verification"]["independent_verifier_required"] = json!(false);
    assert!(
        validate_against_schema(
            &evidence_schema,
            &fx038_no_verifier,
            "AOS-FX-038:no_verifier"
        )
        .is_err(),
        "AOS-FX-038 (K-I12): independent_verifier_required == false deve ser rejeitado"
    );

    // AOS-FX-039 (T2): promoção epistêmica falsa (VERIFIED_IN_SCOPE ou FREEZE_AUTHORIZED sem relatório/reprodução) rejeitada (AOS-I20, K-T40).
    let mut fx039_verified_no_report = valid_evidence_export_payload();
    fx039_verified_no_report["epistemic_boundaries"]["declared_epistemic_status"] =
        json!("VERIFIED_IN_SCOPE");
    assert!(
        validate_against_schema(
            &evidence_schema,
            &fx039_verified_no_report,
            "AOS-FX-039:verified_no_report"
        )
        .is_err(),
        "AOS-FX-039 (AOS-I20): VERIFIED_IN_SCOPE sem reprodução independente e relatório deve ser rejeitado"
    );
    let mut fx039_freeze_no_report = valid_evidence_export_payload();
    fx039_freeze_no_report["epistemic_boundaries"]["freeze_status"] = json!("FREEZE_AUTHORIZED");
    assert!(
        validate_against_schema(
            &evidence_schema,
            &fx039_freeze_no_report,
            "AOS-FX-039:freeze_no_report"
        )
        .is_err(),
        "AOS-FX-039 (AOS-I20): FREEZE_AUTHORIZED sem homologação reproduzida deve ser rejeitado"
    );

    // AOS-FX-040 (T2): DENIED sem violation_codes rejeitado; DENIED explícito para K-T40 aceito.
    let mut fx040_silent = valid_evidence_export_payload();
    fx040_silent["export_verdict"] = json!("DENIED");
    fx040_silent["violation_codes"] = json!([]);
    assert!(
        validate_against_schema(&evidence_schema, &fx040_silent, "AOS-FX-040:silent_denied")
            .is_err(),
        "AOS-FX-040: DENIED sem violation_codes deve ser rejeitado"
    );
    let mut fx040_explicit = fx040_silent;
    fx040_explicit["violation_codes"] = json!(["FALSE_EPISTEMIC_PROMOTION"]);
    validate_against_schema(
        &evidence_schema,
        &fx040_explicit,
        "AOS-FX-040:explicit_denied",
    )
    .expect("AOS-FX-040: DENIED explícito com FALSE_EPISTEMIC_PROMOTION deve ser aceito");

    // 9. Sincronização completa com docs/ARKHE-OS-V0.1-BASELINE.md (catálogo de 11 contratos fechado).
    let baseline = fs::read_to_string(repo_root().join("docs/ARKHE-OS-V0.1-BASELINE.md"))
        .expect("docs/ARKHE-OS-V0.1-BASELINE.md deve existir");
    for schema_path in [
        "docs/contracts/AOS-PROC-001.schema.json",
        "docs/contracts/AOS-MEM-001.schema.json",
        "docs/contracts/AOS-IPC-001.schema.json",
        "docs/contracts/AOS-DEV-001.schema.json",
        "docs/contracts/AOS-FS-001.schema.json",
        "docs/contracts/AOS-EVIDENCE-001.schema.json",
    ] {
        assert!(
            baseline.contains(schema_path),
            "baseline deve referenciar {schema_path}"
        );
    }
    assert!(
        !baseline.contains("Pendente (Onda"),
        "baseline não deve manter marcadores 'Pendente (Onda ...)' após publicação integral das Ondas 2–4"
    );
}

fn collect_cbor_vector_definitions_from_value(
    value: &Value,
    source_rel: &str,
    out: &mut Vec<(String, String, String)>,
) {
    match value {
        Value::Object(map) => {
            if let Some(id) = map
                .get("id")
                .or_else(|| map.get("vector_id"))
                .and_then(Value::as_str)
            {
                let is_cbor_or_polyglot_id = id.starts_with("CBOR-V")
                    || id.starts_with("CBOR-N")
                    || id.starts_with("POLY-CBOR-V")
                    || id.starts_with("POLY-CBOR-N")
                    || id.starts_with("PL-NEG-");
                if is_cbor_or_polyglot_id {
                    let payload_sig = map
                        .get("hex")
                        .or_else(|| map.get("cbor_hex"))
                        .or_else(|| map.get("frame_hex"))
                        .or_else(|| map.get("raw_hex"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let err_sig = map
                        .get("expected_error_code")
                        .or_else(|| map.get("expected_error"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    out.push((
                        id.to_string(),
                        source_rel.to_string(),
                        format!("{payload_sig}|{err_sig}"),
                    ));
                }
            }
            for child in map.values() {
                collect_cbor_vector_definitions_from_value(child, source_rel, out);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_cbor_vector_definitions_from_value(item, source_rel, out);
            }
        }
        _ => {}
    }
}

fn validate_no_duplicate_or_contradictory_cbor_vectors(vectors_dir: &Path) -> Result<(), String> {
    let mut json_files = Vec::new();
    let mut stack = vec![vectors_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in
            fs::read_dir(&dir).map_err(|err| format!("falha ao listar {}: {err}", dir.display()))?
        {
            let entry = entry.map_err(|err| format!("erro de leitura em diretório: {err}"))?;
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().and_then(|e| e.to_str()) == Some("json") {
                json_files.push(path);
            }
        }
    }
    json_files.sort();

    let mut seen: BTreeMap<String, (String, String)> = BTreeMap::new();
    for path in json_files {
        let rel = path
            .strip_prefix(vectors_dir)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        // error-registry.json, traceability.json e generation-report.json referenciam IDs do manifest.json sem definir vetores binários.
        if matches!(
            rel.as_str(),
            "arkhe-polyglot-cbor-corpus-v0.1/error-registry.json"
                | "arkhe-polyglot-cbor-corpus-v0.1/traceability.json"
                | "arkhe-polyglot-cbor-corpus-v0.1/generation-report.json"
        ) {
            continue;
        }
        let raw = fs::read_to_string(&path)
            .map_err(|err| format!("falha ao ler {}: {err}", path.display()))?;
        let doc: Value =
            serde_json::from_str(&raw).map_err(|err| format!("JSON inválido em {rel}: {err}"))?;

        let mut defs = Vec::new();
        collect_cbor_vector_definitions_from_value(&doc, &rel, &mut defs);
        for (id, src, signature) in defs {
            let is_cbor_id = id.starts_with("CBOR-V") || id.starts_with("CBOR-N");
            if is_cbor_id && src != "arkhe-polyglot-cbor-corpus-v0.1/manifest.json" {
                return Err(format!(
                    "FAIL_CLOSED: ID CBOR `{id}` definido fora do SSOT manifest.json (encontrado em `{src}`)"
                ));
            }
            if let Some((prev_src, prev_sig)) =
                seen.insert(id.clone(), (src.clone(), signature.clone()))
            {
                let kind = if prev_sig != signature {
                    "contraditório"
                } else {
                    "duplicado"
                };
                return Err(format!(
                    "FAIL_CLOSED: ID `{id}` {kind} entre `{prev_src}` e `{src}`"
                ));
            }
        }
    }

    Ok(())
}

#[test]
fn test_no_duplicate_or_contradictory_cbor_vector_ids_in_contracts_vectors() {
    let vectors_dir = repo_root().join("docs/contracts/vectors");
    validate_no_duplicate_or_contradictory_cbor_vectors(&vectors_dir).unwrap_or_else(|err| {
        panic!(
            "guarda anti-duplicação de vetores CBOR falhou em {}: {err}",
            vectors_dir.display()
        )
    });
}

#[test]
fn test_rejects_duplicate_or_contradictory_cbor_vector_ids_fail_closed() {
    let temp = tempfile::tempdir().expect("falha ao criar diretório temporário");
    let pkg_dir = temp.path().join("arkhe-polyglot-cbor-corpus-v0.1");
    fs::create_dir_all(&pkg_dir).expect("criar subdiretório do pacote");
    fs::write(
        pkg_dir.join("manifest.json"),
        serde_json::to_string(&json!({
            "fixtures": [
                {
                    "id": "CBOR-N002",
                    "hex": "a1616101",
                    "expected_error_code": "ERR_CBOR_NON_INTEGER_MAP_KEY"
                }
            ]
        }))
        .unwrap(),
    )
    .expect("escrever manifest.json temporário");
    fs::write(
        temp.path().join("legacy-collision.json"),
        serde_json::to_string(&json!({
            "cbor_negative_vectors": [
                {
                    "id": "CBOR-N002",
                    "cbor_hex": "bf616101ff",
                    "expected_error": "ERR_CBOR_INDEFINITE_LENGTH"
                }
            ]
        }))
        .unwrap(),
    )
    .expect("escrever artefato colidente temporário");

    let err = validate_no_duplicate_or_contradictory_cbor_vectors(temp.path())
        .expect_err("guarda fail-closed deve rejeitar colisão/contradição de CBOR-N002");
    assert!(
        err.contains("CBOR-N002") && err.contains("FAIL_CLOSED"),
        "mensagem de erro inesperada: {err}"
    );
}

fn validate_ucf_semantic_arbitration_epistemic_locks(
    psdl_schema: &Value,
    arb_schema: &Value,
    fixtures: &Value,
    arch: &Value,
) -> Result<(), String> {
    const EXPECTED_DRAFT: &str = "https://json-schema.org/draft/2020-12/schema";
    if psdl_schema.get("$schema").and_then(Value::as_str) != Some(EXPECTED_DRAFT) {
        return Err("ARKHE-OS-PSDL-SCHEMA-v0.1 deve declarar JSON Schema Draft 2020-12".into());
    }
    if arb_schema.get("$schema").and_then(Value::as_str) != Some(EXPECTED_DRAFT) {
        return Err(
            "ARKHE-OS-ARBITRATION-RECORD-SCHEMA-v0.1 deve declarar JSON Schema Draft 2020-12"
                .into(),
        );
    }

    if psdl_schema.pointer("/additionalProperties") != Some(&json!(false))
        || arb_schema.pointer("/additionalProperties") != Some(&json!(false))
    {
        return Err("ambos os schemas UCF Semantic Arbitration devem ser fechados".into());
    }

    if psdl_schema.pointer("/x-aos-contract/implementation_lock")
        != Some(&json!("IMPLEMENTATION_NOT_AUTHORIZED"))
        || psdl_schema.pointer("/x-aos-contract/freeze_lock")
            != Some(&json!("FREEZE_NOT_AUTHORIZED"))
        || psdl_schema.pointer("/$defs/EpistemicBoundary/properties/promoted_to_verified/const")
            != Some(&json!(false))
        || psdl_schema.pointer("/$defs/EpistemicBoundary/properties/grants_arkhe_authority/const")
            != Some(&json!(false))
    {
        return Err("travas epistêmicas obrigatórias violadas em ARKHE-OS-PSDL-SCHEMA-v0.1".into());
    }

    if psdl_schema.pointer("/x-aos-contract/deferred_fragments/range")
        != Some(&json!("PSDL-T001..T139"))
        || psdl_schema.pointer("/x-aos-contract/deferred_fragments/range")
            != arch.pointer("/reconciled_fixture_coverage/range")
        || psdl_schema.pointer("/x-aos-contract/deferred_fragments/status")
            != Some(&json!("EXECUTED_VERIFIED_IN_CI"))
    {
        return Err(
            "ARKHE-OS-PSDL-SCHEMA-v0.1 deve declarar deferred_fragments.status=EXECUTED_VERIFIED_IN_CI para PSDL-T001..T139 em paridade com reconciled_fixture_coverage.range"
                .into(),
        );
    }

    if arb_schema.pointer("/x-aos-contract/implementation_lock")
        != Some(&json!("IMPLEMENTATION_NOT_AUTHORIZED"))
        || arb_schema.pointer("/x-aos-contract/freeze_lock")
            != Some(&json!("FREEZE_NOT_AUTHORIZED"))
        || arb_schema.pointer("/properties/promoted_to_verified/const") != Some(&json!(false))
    {
        return Err(
            "travas epistêmicas obrigatórias violadas em ARKHE-OS-ARBITRATION-RECORD-SCHEMA-v0.1"
                .into(),
        );
    }

    if arch.get("architecture_id")
        != Some(&json!(
            "ARKHE-OS-UCF-SEMANTIC-ARBITRATION-ARCHITECTURE-v1.0"
        ))
        || arch.pointer("/epistemic_header/epistemic_status") != Some(&json!("SPECIFIED_DRAFT"))
        || arch.pointer("/epistemic_header/implementation_lock")
            != Some(&json!("IMPLEMENTATION_NOT_AUTHORIZED"))
        || arch.pointer("/epistemic_header/freeze_lock") != Some(&json!("FREEZE_NOT_AUTHORIZED"))
        || arch.pointer("/epistemic_header/promoted_to_verified") != Some(&json!(false))
        || arch.pointer("/epistemic_header/grants_arkhe_authority") != Some(&json!(false))
        || arch.pointer("/epistemic_header/ack_implies_verified") != Some(&json!(false))
    {
        return Err(
            "travas epistêmicas violadas em ARKHE-OS-UCF-SEMANTIC-ARBITRATION-ARCHITECTURE-v1.0.json"
                .into(),
        );
    }

    let planes: Vec<&str> = arch
        .get("planes")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            "planes ausente em ARKHE-OS-UCF-SEMANTIC-ARBITRATION-ARCHITECTURE-v1.0.json".to_string()
        })?
        .iter()
        .filter_map(|p| p.get("plane_id").and_then(Value::as_str))
        .collect();
    if planes.as_slice() != ["0", "A", "B", "C"] {
        return Err(format!(
            "arquitetura de arbitragem semântica deve declarar os 4 Planos (0, A, B, C), obtido {planes:?}"
        ));
    }

    let inv_ids: Vec<&str> = arch
        .get("invariants")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            "invariants ausente em ARKHE-OS-UCF-SEMANTIC-ARBITRATION-ARCHITECTURE-v1.0.json"
                .to_string()
        })?
        .iter()
        .filter_map(|i| i.get("id").and_then(Value::as_str))
        .collect();
    if inv_ids.as_slice()
        != [
            "H-SA-I01", "H-SA-I02", "H-SA-I03", "H-SA-I04", "H-SA-I05", "H-SA-I06", "H-SA-I07",
            "H-SA-I08", "H-SA-I09", "H-SA-I10", "H-SA-I11", "H-SA-I12",
        ]
    {
        return Err(format!(
            "arquitetura de arbitragem semântica deve declarar H-SA-I01..I12, obtido {inv_ids:?}"
        ));
    }

    if fixtures.get("architecture_ref") != arch.get("architecture_id") {
        return Err(
            "architecture_ref em ARKHE-OS-PSDL-FIXTURES-v0.1.json diverge de ARKHE-OS-UCF-SEMANTIC-ARBITRATION-ARCHITECTURE-v1.0.json"
                .into(),
        );
    }

    let psdl_excluded = psdl_schema
        .pointer("/x-aos-contract/digest_contract/excluded_fields")
        .and_then(Value::as_array)
        .ok_or_else(|| "excluded_fields ausente em ARKHE-OS-PSDL-SCHEMA-v0.1".to_string())?;
    let arb_excluded = arb_schema
        .pointer("/x-aos-contract/digest_contract/excluded_fields")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            "excluded_fields ausente em ARKHE-OS-ARBITRATION-RECORD-SCHEMA-v0.1".to_string()
        })?;
    if !psdl_excluded
        .iter()
        .any(|v| v.as_str() == Some("declaration_digest"))
        || !psdl_excluded
            .iter()
            .any(|v| v.as_str() == Some("signature"))
        || !arb_excluded
            .iter()
            .any(|v| v.as_str() == Some("record_digest"))
        || !arb_excluded.iter().any(|v| v.as_str() == Some("signature"))
    {
        return Err("lista fechada excluded_fields divergente para AOS-JSON-C14N-1".into());
    }

    let resolution_states = arb_schema
        .pointer("/$defs/ContradictionEntry/properties/resolution_state/enum")
        .and_then(Value::as_array)
        .ok_or_else(|| "enum resolution_state ausente em ArbitrationRecord".to_string())?;
    if resolution_states
        .iter()
        .any(|v| v.as_str() == Some("CONSENSUS"))
    {
        return Err(
            "FAIL_CLOSED (H-SA-I06/H-SA-I09): CONSENSUS é proibido em resolution_state".into(),
        );
    }

    if fixtures.pointer("/epistemic_locks/implementation")
        != Some(&json!("IMPLEMENTATION_NOT_AUTHORIZED"))
        || fixtures.pointer("/epistemic_locks/freeze") != Some(&json!("FREEZE_NOT_AUTHORIZED"))
    {
        return Err("travas epistêmicas violadas em ARKHE-OS-PSDL-FIXTURES-v0.1.json".into());
    }

    let positives = fixtures
        .get("positive_psds")
        .and_then(Value::as_array)
        .ok_or_else(|| "positive_psds ausente em ARKHE-OS-PSDL-FIXTURES-v0.1.json".to_string())?;
    if positives.len() != 139 {
        return Err(format!(
            "esperadas 139 PSDs positivas (PSDL-T001..T139), obtidas {}",
            positives.len()
        ));
    }

    let negatives = fixtures
        .get("negative_psds")
        .and_then(Value::as_array)
        .ok_or_else(|| "negative_psds ausente em ARKHE-OS-PSDL-FIXTURES-v0.1.json".to_string())?;
    if negatives.len() != 4 {
        return Err(format!(
            "esperadas 4 PSDs negativas (PSDL-N001..N004), obtidas {}",
            negatives.len()
        ));
    }

    if arb_schema.pointer("/x-aos-contract/pqc_transition_policy/policy_id")
        != Some(&json!("AOS-PQC-TRANSITION-POLICY-v0.1"))
        || arb_schema.pointer("/x-aos-contract/pqc_transition_policy/cutoff_timestamp_utc")
            != Some(&json!("2028-01-01T00:00:00Z"))
    {
        return Err(
            "ARKHE-OS-ARBITRATION-RECORD-SCHEMA-v0.1 deve referenciar AOS-PQC-TRANSITION-POLICY-v0.1 e corte 2028-01-01T00:00:00Z"
                .into(),
        );
    }

    let arb_fixtures = fixtures
        .get("arbitration_record_fixtures")
        .and_then(Value::as_array)
        .ok_or_else(|| "arbitration_record_fixtures ausente".to_string())?;
    if arb_fixtures.len() != 3
        || arb_fixtures
            .iter()
            .any(|rec| rec.get("promoted_to_verified") != Some(&json!(false)))
    {
        return Err(
            "fixtures ArbitrationRecord ausentes (esperados 3: ED25519, ML_DSA_65 e HYBRID_ED25519_ML_DSA_65) ou com promoted_to_verified != false".into(),
        );
    }

    Ok(())
}

#[test]
fn enforces_ucf_semantic_arbitration_epistemic_locks() {
    let root = repo_root();
    let psdl_schema: Value = serde_json::from_str(
        &fs::read_to_string(root.join("docs/contracts/ARKHE-OS-PSDL-SCHEMA-v0.1.schema.json"))
            .expect("ARKHE-OS-PSDL-SCHEMA-v0.1.schema.json deve existir"),
    )
    .expect("PSDL schema deve ser JSON válido");
    let arb_schema: Value = serde_json::from_str(
        &fs::read_to_string(
            root.join("docs/contracts/ARKHE-OS-ARBITRATION-RECORD-SCHEMA-v0.1.schema.json"),
        )
        .expect("ARKHE-OS-ARBITRATION-RECORD-SCHEMA-v0.1.schema.json deve existir"),
    )
    .expect("ArbitrationRecord schema deve ser JSON válido");
    let fixtures: Value = serde_json::from_str(
        &fs::read_to_string(root.join("docs/contracts/ARKHE-OS-PSDL-FIXTURES-v0.1.json"))
            .expect("ARKHE-OS-PSDL-FIXTURES-v0.1.json deve existir"),
    )
    .expect("ARKHE-OS-PSDL-FIXTURES-v0.1.json deve ser JSON válido");
    let arch: Value = serde_json::from_str(
        &fs::read_to_string(
            root.join("docs/contracts/ARKHE-OS-UCF-SEMANTIC-ARBITRATION-ARCHITECTURE-v1.0.json"),
        )
        .expect("ARKHE-OS-UCF-SEMANTIC-ARBITRATION-ARCHITECTURE-v1.0.json deve existir"),
    )
    .expect("ARKHE-OS-UCF-SEMANTIC-ARBITRATION-ARCHITECTURE-v1.0.json deve ser JSON válido");

    validate_ucf_semantic_arbitration_epistemic_locks(&psdl_schema, &arb_schema, &fixtures, &arch)
        .unwrap_or_else(|err| panic!("guarda epistêmica UCF Semantic Arbitration falhou: {err}"));

    // Verificações negativas fail-closed contra afrouxamento de travas epistêmicas
    let mut forged_impl = fixtures.clone();
    forged_impl["epistemic_locks"]["implementation"] = json!("IMPLEMENTATION_AUTHORIZED");
    assert!(
        validate_ucf_semantic_arbitration_epistemic_locks(
            &psdl_schema,
            &arb_schema,
            &forged_impl,
            &arch
        )
        .is_err(),
        "guarda deve rejeitar IMPLEMENTATION_AUTHORIZED nas fixtures"
    );

    let mut forged_not_run = psdl_schema.clone();
    forged_not_run["x-aos-contract"]["deferred_fragments"]["status"] = json!("NOT_RUN");
    assert!(
        validate_ucf_semantic_arbitration_epistemic_locks(
            &forged_not_run,
            &arb_schema,
            &fixtures,
            &arch
        )
        .is_err(),
        "guarda deve rejeitar flag obsoleta deferred_fragments.status=NOT_RUN"
    );

    let mut forged_arch_lock = arch.clone();
    forged_arch_lock["epistemic_header"]["implementation_lock"] =
        json!("IMPLEMENTATION_AUTHORIZED");
    assert!(
        validate_ucf_semantic_arbitration_epistemic_locks(
            &psdl_schema,
            &arb_schema,
            &fixtures,
            &forged_arch_lock
        )
        .is_err(),
        "guarda deve rejeitar IMPLEMENTATION_AUTHORIZED na arquitetura v1.0"
    );

    let mut forged_arch_planes = arch.clone();
    forged_arch_planes["planes"].as_array_mut().unwrap().pop();
    assert!(
        validate_ucf_semantic_arbitration_epistemic_locks(
            &psdl_schema,
            &arb_schema,
            &fixtures,
            &forged_arch_planes
        )
        .is_err(),
        "guarda deve rejeitar arquitetura com menos de 4 Planos (0, A, B, C)"
    );

    let mut forged_consensus = arb_schema.clone();
    forged_consensus["$defs"]["ContradictionEntry"]["properties"]["resolution_state"]["enum"] =
        json!(["OPEN", "CONSENSUS"]);
    assert!(
        validate_ucf_semantic_arbitration_epistemic_locks(
            &psdl_schema,
            &forged_consensus,
            &fixtures,
            &arch
        )
        .is_err(),
        "guarda deve rejeitar CONSENSUS em resolution_state (H-SA-I06/H-SA-I09)"
    );

    let mut forged_verified = arb_schema.clone();
    forged_verified["properties"]["promoted_to_verified"]["const"] = json!(true);
    assert!(
        validate_ucf_semantic_arbitration_epistemic_locks(
            &psdl_schema,
            &forged_verified,
            &fixtures,
            &arch
        )
        .is_err(),
        "guarda deve rejeitar promoted_to_verified=true (H-SA-I05)"
    );
}

const REQUIRED_HOMOLOGATION_DOC_MARKERS: &[&str] = &[
    "AOS-HOMOLOGATION-PACKAGE",
    "AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json",
    "ARKHE-OS / LINUX-KERNEL-SUBSTRATE",
    "SPECIFIED_DRAFT",
    "HOMOLOGATION = NOT_ESTABLISHED",
    "FREEZE = NOT_AUTHORIZED",
    "FREEZE_NOT_AUTHORIZED",
    "PREF/PEI != prova criptográfica",
    "verifier_identity != executor_identity",
    "HOMOLOGATION-REPORT",
    "AOS-I20",
];

const REQUIRED_HOMOLOGATION_TEST_LEVELS: &[&str] =
    &["T0", "T1", "T2", "T3", "T4", "T5", "T6", "T7"];

const REQUIRED_HOMOLOGATION_GATES: &[&str] = &[
    "G0", "G1", "G2", "G3", "G4", "G5", "G6", "G7", "G8", "G9", "G10", "G11", "G12",
];

const REQUIRED_HOMOLOGATION_MEM_INVARIANTS: &[&str] = &[
    "AOS-MEM-I01",
    "AOS-MEM-I02",
    "AOS-MEM-I03",
    "AOS-MEM-I04",
    "AOS-MEM-I05",
    "AOS-MEM-I06",
    "AOS-MEM-I07",
    "AOS-MEM-I08",
];

fn expected_numbered_ids(prefix: &str, count: usize, width: usize) -> Vec<String> {
    (1..=count)
        .map(|idx| format!("{prefix}{idx:0width$}"))
        .collect()
}

fn validate_aos_homologation_package_doc(content: &str, root: &Path) -> Result<(), String> {
    for marker in REQUIRED_HOMOLOGATION_DOC_MARKERS {
        if !content.contains(marker) {
            return Err(format!(
                "violação AOS-I20: docs/contracts/AOS-HOMOLOGATION-PACKAGE-v0.1.md deve declarar `{marker}`"
            ));
        }
    }

    for contract in REQUIRED_CONTRACTS {
        if !content.contains(contract) {
            return Err(format!(
                "AOS-HOMOLOGATION-PACKAGE incompleto: contrato `{contract}` ausente"
            ));
        }
    }
    for fx in expected_numbered_ids("AOS-FX-", 40, 3) {
        if !content.contains(&fx) {
            return Err(format!(
                "AOS-HOMOLOGATION-PACKAGE incompleto: fixture `{fx}` ausente"
            ));
        }
    }
    for ac in expected_numbered_ids("AOS-AC", 20, 2) {
        if !content.contains(&ac) {
            return Err(format!(
                "AOS-HOMOLOGATION-PACKAGE incompleto: critério `{ac}` ausente"
            ));
        }
    }
    for inv in expected_numbered_ids("AOS-I", 20, 2) {
        if !content.contains(&inv) {
            return Err(format!(
                "AOS-HOMOLOGATION-PACKAGE incompleto: invariante `{inv}` ausente"
            ));
        }
    }
    for mem_inv in REQUIRED_HOMOLOGATION_MEM_INVARIANTS {
        if !content.contains(mem_inv) {
            return Err(format!(
                "AOS-HOMOLOGATION-PACKAGE incompleto: invariante de memória `{mem_inv}` ausente"
            ));
        }
    }
    for threat in expected_numbered_ids("AOS-T", 24, 2) {
        if !content.contains(&threat) {
            return Err(format!(
                "AOS-HOMOLOGATION-PACKAGE incompleto: ameaça `{threat}` ausente"
            ));
        }
    }
    for level in REQUIRED_HOMOLOGATION_TEST_LEVELS {
        let token = format!("`{level}`");
        if !content.contains(&token) {
            return Err(format!(
                "AOS-HOMOLOGATION-PACKAGE incompleto: nível de teste {token} ausente"
            ));
        }
    }
    for gate in REQUIRED_HOMOLOGATION_GATES {
        let token = format!("`{gate}`");
        if !content.contains(&token) {
            return Err(format!(
                "AOS-HOMOLOGATION-PACKAGE incompleto: gate {token} ausente"
            ));
        }
    }

    let valid_report = has_valid_homologation_report(content, root);
    for (idx, line) in content.lines().enumerate() {
        let lower = line.to_lowercase();
        if (lower.contains("kernel arkhe") || lower.contains("arkhe kernel"))
            && !has_explicit_terminology_negation(&lower)
        {
            return Err(format!(
                "violação §2.4 na linha {}: denominação proibida sem negação explícita: {}",
                idx + 1,
                line.trim()
            ));
        }

        let claims_promoted = line.contains("VERIFIED_IN_SCOPE")
            || line.contains("HOMOLOGATION_ESTABLISHED")
            || line.contains("FREEZE_AUTHORIZED");
        if claims_promoted
            && !is_epistemic_prohibition_clause(&lower)
            && !lower.contains("exige ")
            && !valid_report
        {
            return Err(format!(
                "violação AOS-I20 na linha {}: promoção forjada sem relatório de homologação válido: {}",
                idx + 1,
                line.trim()
            ));
        }
    }

    Ok(())
}

fn validate_homologation_report_fail_closed(
    schema: &Value,
    report: &Value,
    path: &str,
) -> Result<(), String> {
    validate_against_schema(schema, report, path)?;

    let exec_id = report
        .pointer("/independent_verification/executor_identity")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{path}: executor_identity ausente"))?;
    let verifier_id = report
        .pointer("/independent_verification/verifier_identity")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{path}: verifier_identity ausente"))?;
    if exec_id.trim().eq_ignore_ascii_case(verifier_id.trim()) {
        return Err(format!(
            "{path}: FAIL_CLOSED (G12 / SELF_ATTESTATION_DETECTED): verifier_identity deve diferir de executor_identity"
        ));
    }

    let repro_status = report
        .pointer("/independent_verification/reproduction_status")
        .and_then(Value::as_str)
        .unwrap_or("");
    let g12_sep = report
        .pointer("/independent_verification/g12_identity_separation_verified")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if repro_status == "INDEPENDENTLY_REPRODUCED" && !g12_sep {
        return Err(format!(
            "{path}: FAIL_CLOSED (G12): INDEPENDENTLY_REPRODUCED exige g12_identity_separation_verified == true"
        ));
    }

    let gates = report
        .get("gate_evaluations")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("{path}: gate_evaluations ausente"))?;
    let mut seen_gates = BTreeSet::new();
    for gate in gates {
        let gid = gate
            .get("gate_id")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("{path}: gate_id ausente"))?;
        if !seen_gates.insert(gid.to_string()) {
            return Err(format!(
                "{path}: FAIL_CLOSED (INCOMPLETE_GATE_COVERAGE): gate duplicado `{gid}`"
            ));
        }
    }
    for req_gate in REQUIRED_HOMOLOGATION_GATES {
        if !seen_gates.contains(*req_gate) {
            return Err(format!(
                "{path}: FAIL_CLOSED (INCOMPLETE_GATE_COVERAGE): gate `{req_gate}` ausente"
            ));
        }
    }

    let criteria = report
        .get("acceptance_criteria_results")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("{path}: acceptance_criteria_results ausente"))?;
    let mut seen_criteria = BTreeSet::new();
    for item in criteria {
        let cid = item
            .get("criterion_id")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("{path}: criterion_id ausente"))?;
        if !seen_criteria.insert(cid.to_string()) {
            return Err(format!(
                "{path}: FAIL_CLOSED (INCOMPLETE_CRITERIA_COVERAGE): critério duplicado `{cid}`"
            ));
        }
    }
    for req_ac in expected_numbered_ids("AOS-AC", 20, 2) {
        if !seen_criteria.contains(&req_ac) {
            return Err(format!(
                "{path}: FAIL_CLOSED (INCOMPLETE_CRITERIA_COVERAGE): critério `{req_ac}` ausente"
            ));
        }
    }

    let verdict = report
        .get("report_verdict")
        .and_then(Value::as_str)
        .unwrap_or("");
    let declared_epistemic = report
        .pointer("/epistemic_boundaries/declared_epistemic_status")
        .and_then(Value::as_str)
        .unwrap_or("");
    let homologation_state = report
        .pointer("/package_status/homologation")
        .and_then(Value::as_str)
        .unwrap_or("");
    let freeze_state = report
        .pointer("/epistemic_boundaries/freeze_status")
        .and_then(Value::as_str)
        .unwrap_or("");

    let is_promoted = verdict == "HOMOLOGATION_VERIFIED_IN_SCOPE"
        || declared_epistemic == "VERIFIED_IN_SCOPE"
        || homologation_state == "HOMOLOGATION_ESTABLISHED"
        || freeze_state == "FREEZE_AUTHORIZED";

    if is_promoted {
        for gate in gates {
            let gid = gate.get("gate_id").and_then(Value::as_str).unwrap_or("?");
            let st = gate.get("status").and_then(Value::as_str).unwrap_or("");
            let ev = gate
                .get("evidence_sha256")
                .and_then(Value::as_str)
                .unwrap_or("");
            if st != "VERIFIED_IN_SCOPE" || !is_sha256_prefixed_hex(ev) {
                return Err(format!(
                    "{path}: FAIL_CLOSED (MISSING_EVIDENCE_SHA256): gate `{gid}` deve estar VERIFIED_IN_SCOPE com evidence_sha256 válida"
                ));
            }
        }
        for item in criteria {
            let cid = item
                .get("criterion_id")
                .and_then(Value::as_str)
                .unwrap_or("?");
            let st = item.get("status").and_then(Value::as_str).unwrap_or("");
            let ev = item
                .get("evidence_sha256")
                .and_then(Value::as_str)
                .unwrap_or("");
            if st != "VERIFIED_IN_SCOPE" || !is_sha256_prefixed_hex(ev) {
                return Err(format!(
                    "{path}: FAIL_CLOSED (FORGED_AC_PROMOTION): critério `{cid}` deve estar VERIFIED_IN_SCOPE com evidence_sha256 válida"
                ));
            }
        }
    } else {
        for item in criteria {
            let cid = item
                .get("criterion_id")
                .and_then(Value::as_str)
                .unwrap_or("?");
            if item.get("status").and_then(Value::as_str) == Some("VERIFIED_IN_SCOPE") {
                return Err(format!(
                    "{path}: FAIL_CLOSED (FORGED_AC_PROMOTION): critério `{cid}` não pode ser promovido para VERIFIED_IN_SCOPE sem relatório de homologação válido"
                ));
            }
        }
    }

    Ok(())
}

fn build_homologation_report_fixture(verified: bool) -> Value {
    let sha = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let gate_evaluations: Vec<Value> = REQUIRED_HOMOLOGATION_GATES
        .iter()
        .map(|gate| {
            let status = if verified {
                "VERIFIED_IN_SCOPE"
            } else {
                match *gate {
                    "G0" => "SPECIFIED_DRAFT",
                    "G11" => "NOT_ESTABLISHED",
                    "G12" => "PENDING",
                    _ => "NOT_STARTED",
                }
            };
            json!({
                "gate_id": gate,
                "status": status,
                "evidence_sha256": if verified { json!(sha) } else { Value::Null }
            })
        })
        .collect();

    let acceptance_criteria_results: Vec<Value> = (1..=20)
        .map(|idx| {
            let cid = format!("AOS-AC{idx:02}");
            let inv = format!("AOS-I{idx:02}");
            let threat = format!("AOS-T{idx:02}");
            let fx = format!("AOS-FX-{idx:03}");
            let gate = REQUIRED_HOMOLOGATION_GATES[(idx - 1) % REQUIRED_HOMOLOGATION_GATES.len()];
            let contract = REQUIRED_CONTRACTS[(idx - 1) % REQUIRED_CONTRACTS.len()];
            let mem_invs = if matches!(idx, 7 | 8) {
                json!(["AOS-MEM-I01", "AOS-MEM-I02"])
            } else {
                json!([])
            };
            json!({
                "criterion_id": cid,
                "status": if verified { "VERIFIED_IN_SCOPE" } else { "NOT_RUN" },
                "gates": [gate],
                "contracts": [contract],
                "invariants": [inv],
                "memory_invariants": mem_invs,
                "threats": [threat],
                "fixtures": [fx],
                "test_levels": ["T0", "T1", "T2", "T7"],
                "evidence_sha256": if verified { json!(sha) } else { Value::Null }
            })
        })
        .collect();

    json!({
        "schema_version": "aos.homologation.report.v0.1",
        "package_id": "AOS-HOMOLOGATION-PACKAGE",
        "envelope_kind": "HOMOLOGATION-REPORT",
        "substrate": "ARKHE-OS / LINUX-KERNEL-SUBSTRATE",
        "report_id": if verified { "homologation-report-v0.1-g12-001" } else { "homologation-draft-v0.1-000" },
        "package_status": {
            "architecture": if verified { "APPROVED_G0" } else { "SPECIFIED_DRAFT" },
            "implementation": if verified { "IMPLEMENTED_IN_SCOPE" } else { "NOT_AUTHORIZED" },
            "tests": if verified { "EXECUTED_T0_T7" } else { "NOT_RUN" },
            "homologation": if verified { "HOMOLOGATION_ESTABLISHED" } else { "NOT_ESTABLISHED" },
            "reproduction": if verified { "INDEPENDENTLY_REPRODUCED" } else { "PENDING" },
            "freeze": "FREEZE_NOT_AUTHORIZED"
        },
        "independent_verification": {
            "executor_identity": "aos-executor-ci-runner-01",
            "verifier_identity": "aos-independent-auditor-02",
            "self_attestation_allowed": false,
            "independent_verifier_required": true,
            "g12_identity_separation_verified": verified,
            "reproduction_status": if verified { "INDEPENDENTLY_REPRODUCED" } else { "PENDING" },
            "evidence_bundle_sha256": if verified { json!(sha) } else { Value::Null }
        },
        "epistemic_boundaries": {
            "pref_pei_is_cryptographic_proof": false,
            "pref_pei_is_formal_non_leakage_guarantee": false,
            "pref_pei_disclaimer": "PREF/PEI != prova criptográfica ou garantia formal de não-vazamento",
            "declared_epistemic_status": if verified { "VERIFIED_IN_SCOPE" } else { "SPECIFIED_DRAFT" },
            "homologation_report_ref": if verified { json!("docs/homologation/report-v0.1-g12.json") } else { Value::Null },
            "freeze_status": "FREEZE_NOT_AUTHORIZED"
        },
        "gate_evaluations": gate_evaluations,
        "acceptance_criteria_results": acceptance_criteria_results,
        "report_verdict": if verified { "HOMOLOGATION_VERIFIED_IN_SCOPE" } else { "DRAFT_NOT_ESTABLISHED" },
        "violation_codes": [],
        "report_digest": sha
    })
}

#[test]
fn enforces_aos_homologation_package_v0_1_fail_closed() {
    let root = repo_root();
    let doc_path = root.join("docs/contracts/AOS-HOMOLOGATION-PACKAGE-v0.1.md");
    let doc_content = fs::read_to_string(&doc_path).unwrap_or_else(|err| {
        panic!(
            "documento normativo obrigatório ausente em {}: {err}",
            doc_path.display()
        )
    });
    validate_aos_homologation_package_doc(&doc_content, &root).unwrap_or_else(|err| {
        panic!(
            "guarda normativa AOS-HOMOLOGATION-PACKAGE falhou para {}: {err}",
            doc_path.display()
        )
    });

    // Rejeição de promoção forjada no documento normativo sem relatório válido (AOS-I20).
    let forged_doc_verified = format!("{doc_content}\n| Homologação | `VERIFIED_IN_SCOPE` |\n");
    assert!(
        validate_aos_homologation_package_doc(&forged_doc_verified, &root).is_err(),
        "guarda AOS-I20 deve rejeitar VERIFIED_IN_SCOPE forjado no documento de homologação"
    );
    let forged_doc_freeze = format!("{doc_content}\n| Freeze | `FREEZE_AUTHORIZED` |\n");
    assert!(
        validate_aos_homologation_package_doc(&forged_doc_freeze, &root).is_err(),
        "guarda AOS-I20 deve rejeitar FREEZE_AUTHORIZED forjado no documento de homologação"
    );

    // Schema Draft 2020-12 fechado (additionalProperties: false em todos os nós de objeto).
    let schema = load_contract_schema("docs/contracts/AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json");
    assert_eq!(
        schema.get("$schema").and_then(Value::as_str),
        Some(JSON_SCHEMA_DRAFT_2020_12),
        "AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json deve declarar JSON Schema Draft 2020-12"
    );
    assert_all_object_nodes_closed(&schema, "AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json");

    // Cobertura integral de metadados x-aos-contract.
    let meta = schema
        .get("x-aos-contract")
        .and_then(Value::as_object)
        .expect("x-aos-contract obrigatório em AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json");
    assert_eq!(
        meta.get("homologation_status").and_then(Value::as_str),
        Some("NOT_ESTABLISHED")
    );
    assert_eq!(
        meta.get("freeze_status").and_then(Value::as_str),
        Some("FREEZE_NOT_AUTHORIZED")
    );
    assert_eq!(
        meta.get("pref_pei_epistemic_lock").and_then(Value::as_str),
        Some("PREF/PEI != prova criptográfica ou garantia formal de não-vazamento")
    );
    assert_eq!(
        meta.get("g12_independent_verifier_rule")
            .and_then(Value::as_str),
        Some("verifier_identity != executor_identity")
    );
    assert_eq!(
        meta.get("closed_contracts")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(11)
    );
    assert_eq!(
        meta.get("fixtures").and_then(Value::as_array).map(Vec::len),
        Some(40)
    );
    assert_eq!(
        meta.get("acceptance_criteria")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(20)
    );
    assert_eq!(
        meta.get("invariants")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(20)
    );
    assert_eq!(
        meta.get("memory_invariants")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(8)
    );
    assert_eq!(
        meta.get("threats").and_then(Value::as_array).map(Vec::len),
        Some(24)
    );
    assert_eq!(
        meta.get("test_levels")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(8)
    );
    assert_eq!(
        meta.get("gates").and_then(Value::as_array).map(Vec::len),
        Some(13)
    );

    // Fixtures positivas.
    let draft_report = build_homologation_report_fixture(false);
    validate_homologation_report_fail_closed(&schema, &draft_report, "HOMOLOGATION:draft_positive")
        .expect("HOMOLOGATION-REPORT em estado rascunho conforme deve ser aceito");

    let verified_report = build_homologation_report_fixture(true);
    validate_homologation_report_fail_closed(
        &schema,
        &verified_report,
        "HOMOLOGATION:verified_positive",
    )
    .expect("HOMOLOGATION-REPORT completo com SHA-256 e verificador independente deve ser aceito");

    let mut explicit_rejected = build_homologation_report_fixture(false);
    explicit_rejected["report_verdict"] = json!("REJECTED_FAIL_CLOSED");
    explicit_rejected["violation_codes"] = json!(["SELF_ATTESTATION_DETECTED"]);
    validate_homologation_report_fail_closed(
        &schema,
        &explicit_rejected,
        "HOMOLOGATION:rejected_explicit",
    )
    .expect("HOMOLOGATION-REPORT REJECTED_FAIL_CLOSED com violation_codes deve ser aceito");

    // Fixtures negativas (fail-closed).
    // 1. Campos desconhecidos na raiz e em subobjeto rejeitados (additionalProperties: false).
    let mut extra_root = build_homologation_report_fixture(false);
    extra_root["unexpected_field"] = json!(true);
    assert!(
        validate_homologation_report_fail_closed(&schema, &extra_root, "HOMOLOGATION:extra_root")
            .is_err(),
        "campo desconhecido na raiz de HOMOLOGATION-REPORT deve ser rejeitado"
    );
    let mut extra_nested = build_homologation_report_fixture(false);
    extra_nested["independent_verification"]["bypass_g12"] = json!(true);
    assert!(
        validate_homologation_report_fail_closed(
            &schema,
            &extra_nested,
            "HOMOLOGATION:extra_nested"
        )
        .is_err(),
        "campo desconhecido em independent_verification deve ser rejeitado"
    );

    // 2. Auto-atestação no Gate G12 (verifier_identity == executor_identity) rejeitada.
    let mut self_attest = build_homologation_report_fixture(true);
    self_attest["independent_verification"]["verifier_identity"] =
        json!("aos-executor-ci-runner-01");
    let err_self = validate_homologation_report_fail_closed(
        &schema,
        &self_attest,
        "HOMOLOGATION:g12_self_attestation",
    )
    .expect_err("auto-atestação (verifier_identity == executor_identity) deve ser rejeitada");
    assert!(err_self.contains("SELF_ATTESTATION_DETECTED"));

    // 3. Promoção forjada de AOS-AC01..AC20 sem evidência SHA-256 válida rejeitada.
    let mut forged_ac_no_sha = build_homologation_report_fixture(true);
    forged_ac_no_sha["acceptance_criteria_results"][0]["evidence_sha256"] = Value::Null;
    assert!(
        validate_homologation_report_fail_closed(
            &schema,
            &forged_ac_no_sha,
            "HOMOLOGATION:ac01_null_sha"
        )
        .is_err(),
        "promoção de AOS-AC01 para VERIFIED_IN_SCOPE sem evidence_sha256 deve ser rejeitada"
    );
    let mut forged_ac_bad_sha = build_homologation_report_fixture(true);
    forged_ac_bad_sha["acceptance_criteria_results"][19]["evidence_sha256"] =
        json!("sha256:not-a-valid-hex-digest");
    assert!(
        validate_homologation_report_fail_closed(
            &schema,
            &forged_ac_bad_sha,
            "HOMOLOGATION:ac20_bad_sha"
        )
        .is_err(),
        "promoção de AOS-AC20 com digest SHA-256 malformado deve ser rejeitada"
    );

    // 4. Promoção forjada de AOS-AC01 dentro de relatório DRAFT_NOT_ESTABLISHED rejeitada.
    let mut forged_ac_in_draft = build_homologation_report_fixture(false);
    forged_ac_in_draft["acceptance_criteria_results"][0]["status"] = json!("VERIFIED_IN_SCOPE");
    forged_ac_in_draft["acceptance_criteria_results"][0]["evidence_sha256"] =
        json!("sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
    let err_forged_ac = validate_homologation_report_fail_closed(
        &schema,
        &forged_ac_in_draft,
        "HOMOLOGATION:forged_ac_in_draft",
    )
    .expect_err("promoção de AOS-AC01 em relatório não homologado deve ser rejeitada");
    assert!(err_forged_ac.contains("FORGED_AC_PROMOTION"));

    // 5. Promoção forjada de VERIFIED_IN_SCOPE ou FREEZE_AUTHORIZED sem relatório/evidência rejeitada.
    let mut forged_verified_status = build_homologation_report_fixture(false);
    forged_verified_status["epistemic_boundaries"]["declared_epistemic_status"] =
        json!("VERIFIED_IN_SCOPE");
    assert!(
        validate_homologation_report_fail_closed(
            &schema,
            &forged_verified_status,
            "HOMOLOGATION:forged_verified_status"
        )
        .is_err(),
        "VERIFIED_IN_SCOPE sem relatório/reprodução independente deve ser rejeitado"
    );
    let mut forged_freeze_status = build_homologation_report_fixture(false);
    forged_freeze_status["epistemic_boundaries"]["freeze_status"] = json!("FREEZE_AUTHORIZED");
    assert!(
        validate_homologation_report_fail_closed(
            &schema,
            &forged_freeze_status,
            "HOMOLOGATION:forged_freeze_status"
        )
        .is_err(),
        "FREEZE_AUTHORIZED sem homologação reproduzida deve ser rejeitado"
    );

    // 6. Relatório promovido com critério pendente ou cobertura incompleta de AOS-AC01..AC20 rejeitado.
    let mut partial_ac = build_homologation_report_fixture(true);
    partial_ac["acceptance_criteria_results"][19]["status"] = json!("NOT_RUN");
    partial_ac["acceptance_criteria_results"][19]["evidence_sha256"] = Value::Null;
    assert!(
        validate_homologation_report_fail_closed(&schema, &partial_ac, "HOMOLOGATION:partial_ac")
            .is_err(),
        "HOMOLOGATION_VERIFIED_IN_SCOPE com AOS-AC20 em NOT_RUN deve ser rejeitado"
    );
    let mut dup_ac = build_homologation_report_fixture(true);
    dup_ac["acceptance_criteria_results"][19]["criterion_id"] = json!("AOS-AC01");
    assert!(
        validate_homologation_report_fail_closed(&schema, &dup_ac, "HOMOLOGATION:dup_ac").is_err(),
        "cobertura duplicada/incompleta de AOS-AC01..AC20 deve ser rejeitada"
    );

    // 7. Violação da trava PREF/PEI rejeitada.
    let mut bad_pref_pei = build_homologation_report_fixture(false);
    bad_pref_pei["epistemic_boundaries"]["pref_pei_is_cryptographic_proof"] = json!(true);
    assert!(
        validate_homologation_report_fail_closed(
            &schema,
            &bad_pref_pei,
            "HOMOLOGATION:pref_pei_crypto"
        )
        .is_err(),
        "pref_pei_is_cryptographic_proof == true deve ser rejeitado"
    );

    // 8. Rejeição silenciosa (REJECTED_FAIL_CLOSED sem violation_codes) rejeitada.
    let mut silent_reject = build_homologation_report_fixture(false);
    silent_reject["report_verdict"] = json!("REJECTED_FAIL_CLOSED");
    silent_reject["violation_codes"] = json!([]);
    assert!(
        validate_homologation_report_fail_closed(
            &schema,
            &silent_reject,
            "HOMOLOGATION:silent_reject"
        )
        .is_err(),
        "REJECTED_FAIL_CLOSED sem violation_codes deve ser rejeitado"
    );

    // 9. Violação adicional da trava PREF/PEI (não-vazamento formal e disclaimer alterado) rejeitada.
    let mut bad_pref_nonleak = build_homologation_report_fixture(false);
    bad_pref_nonleak["epistemic_boundaries"]["pref_pei_is_formal_non_leakage_guarantee"] =
        json!(true);
    assert!(
        validate_homologation_report_fail_closed(
            &schema,
            &bad_pref_nonleak,
            "HOMOLOGATION:pref_pei_nonleak"
        )
        .is_err(),
        "pref_pei_is_formal_non_leakage_guarantee == true deve ser rejeitado"
    );

    let mut bad_pref_disclaimer = build_homologation_report_fixture(false);
    bad_pref_disclaimer["epistemic_boundaries"]["pref_pei_disclaimer"] =
        json!("PREF/PEI equivale a prova criptográfica formal");
    assert!(
        validate_homologation_report_fail_closed(
            &schema,
            &bad_pref_disclaimer,
            "HOMOLOGATION:pref_pei_disclaimer"
        )
        .is_err(),
        "alteração do disclaimer normativo PREF/PEI deve ser rejeitada"
    );

    // 10. Flags de auto-atestação e verificador independente em independent_verification (K-T38 / K-I12).
    let mut self_attest_flag = build_homologation_report_fixture(false);
    self_attest_flag["independent_verification"]["self_attestation_allowed"] = json!(true);
    assert!(
        validate_homologation_report_fail_closed(
            &schema,
            &self_attest_flag,
            "HOMOLOGATION:self_attest_flag_true"
        )
        .is_err(),
        "self_attestation_allowed == true deve ser rejeitado"
    );

    let mut no_independent_verifier = build_homologation_report_fixture(false);
    no_independent_verifier["independent_verification"]["independent_verifier_required"] =
        json!(false);
    assert!(
        validate_homologation_report_fail_closed(
            &schema,
            &no_independent_verifier,
            "HOMOLOGATION:independent_verifier_false"
        )
        .is_err(),
        "independent_verifier_required == false deve ser rejeitado"
    );

    // 11. Substrato proibido (§2.4) e campos desconhecidos em epistemic_boundaries / gate_evaluations.
    let mut forbidden_substrate = build_homologation_report_fixture(false);
    forbidden_substrate["substrate"] = json!("Kernel Arkhe");
    assert!(
        validate_homologation_report_fail_closed(
            &schema,
            &forbidden_substrate,
            "HOMOLOGATION:forbidden_substrate"
        )
        .is_err(),
        "substrato proibido 'Kernel Arkhe' deve ser rejeitado (§2.4)"
    );

    let mut extra_epistemic = build_homologation_report_fixture(false);
    extra_epistemic["epistemic_boundaries"]["informal_approval"] = json!(true);
    assert!(
        validate_homologation_report_fail_closed(
            &schema,
            &extra_epistemic,
            "HOMOLOGATION:extra_epistemic"
        )
        .is_err(),
        "campo desconhecido em epistemic_boundaries deve ser rejeitado"
    );

    let mut extra_gate = build_homologation_report_fixture(false);
    extra_gate["gate_evaluations"][0]["override_gate"] = json!(true);
    assert!(
        validate_homologation_report_fail_closed(&schema, &extra_gate, "HOMOLOGATION:extra_gate")
            .is_err(),
        "campo desconhecido em gate_evaluations[0] deve ser rejeitado"
    );

    // 12. Cobertura truncada/duplicada de gate_evaluations e truncada de acceptance_criteria_results.
    let mut truncated_gates = build_homologation_report_fixture(false);
    truncated_gates["gate_evaluations"]
        .as_array_mut()
        .expect("array mutável")
        .pop();
    assert!(
        validate_homologation_report_fail_closed(
            &schema,
            &truncated_gates,
            "HOMOLOGATION:truncated_gates"
        )
        .is_err(),
        "cobertura truncada em gate_evaluations deve ser rejeitada"
    );

    let mut dup_gate = build_homologation_report_fixture(false);
    dup_gate["gate_evaluations"][12]["gate_id"] = json!("G0");
    assert!(
        validate_homologation_report_fail_closed(&schema, &dup_gate, "HOMOLOGATION:dup_gate")
            .is_err(),
        "gate_id duplicado em gate_evaluations deve ser rejeitado"
    );

    let mut truncated_ac = build_homologation_report_fixture(false);
    truncated_ac["acceptance_criteria_results"]
        .as_array_mut()
        .expect("array mutável")
        .pop();
    assert!(
        validate_homologation_report_fail_closed(
            &schema,
            &truncated_ac,
            "HOMOLOGATION:truncated_ac"
        )
        .is_err(),
        "cobertura truncada em acceptance_criteria_results deve ser rejeitada"
    );
}

const AOS_PQC_TRANSITION_CUTOFF_DATE: &str = "2028-01-01";
const AOS_PQC_ED25519_DEPRECATED_UNTIL: &str = "2027-12-31";

fn validate_pqc_transition_policy_fail_closed(
    schema: &Value,
    payload: &Value,
    path: &str,
) -> Result<(), String> {
    validate_against_schema(schema, payload, path)?;

    let eval = payload
        .get("signature_evaluation")
        .and_then(Value::as_object)
        .ok_or_else(|| format!("{path}: signature_evaluation ausente"))?;

    let operation = eval
        .get("operation")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{path}: operation ausente"))?;
    let profile = eval
        .get("signature_profile")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{path}: signature_profile ausente"))?;
    let evaluated_date = eval
        .get("evaluated_date")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{path}: evaluated_date ausente"))?;
    let usage_mode = eval
        .get("usage_mode")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{path}: usage_mode ausente"))?;
    let verdict = eval
        .get("verdict")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("{path}: verdict ausente"))?;
    let rejection_code = eval.get("rejection_code").and_then(Value::as_str);
    let legacy_provenance = eval.get("legacy_provenance").and_then(Value::as_object);

    if !is_valid_iso_date_yyyy_mm_dd(evaluated_date) {
        return Err(format!(
            "{path}: FAIL_CLOSED: evaluated_date '{evaluated_date}' inválida"
        ));
    }

    let is_post_cutoff = evaluated_date >= AOS_PQC_TRANSITION_CUTOFF_DATE;

    if profile == "ED25519" {
        match operation {
            "sign" => {
                if is_post_cutoff {
                    if verdict != "REJECT_FAIL_CLOSED"
                        || rejection_code != Some("ED25519_SIGN_DISALLOWED_POST_2028")
                    {
                        return Err(format!(
                            "{path}: FAIL_CLOSED (ED25519_SIGN_DISALLOWED_POST_2028): assinatura Ed25519 isolada em {evaluated_date} (>= {AOS_PQC_TRANSITION_CUTOFF_DATE}) é proibida"
                        ));
                    }
                } else if verdict != "ALLOW_DEPRECATED_WINDOW" && verdict != "REJECT_FAIL_CLOSED" {
                    return Err(format!(
                        "{path}: FAIL_CLOSED: Ed25519 em janela deprecated (<= {AOS_PQC_ED25519_DEPRECATED_UNTIL}) exige ALLOW_DEPRECATED_WINDOW ou REJECT_FAIL_CLOSED"
                    ));
                }
            }
            "verify" => {
                if is_post_cutoff {
                    match legacy_provenance {
                        Some(prov) if usage_mode == "legacy-use" => {
                            let origin_date = prov
                                .get("origin_signed_date")
                                .and_then(Value::as_str)
                                .ok_or_else(|| {
                                    format!("{path}: legacy_provenance.origin_signed_date ausente")
                                })?;
                            if origin_date >= AOS_PQC_TRANSITION_CUTOFF_DATE {
                                if verdict != "REJECT_FAIL_CLOSED"
                                    || rejection_code
                                        != Some("ED25519_LEGACY_PROVENANCE_POST_CUTOFF_INVALID")
                                {
                                    return Err(format!(
                                        "{path}: FAIL_CLOSED (ED25519_LEGACY_PROVENANCE_POST_CUTOFF_INVALID): legacy_provenance com origin_signed_date={origin_date} (>= {AOS_PQC_TRANSITION_CUTOFF_DATE}) é inválida"
                                    ));
                                }
                            } else if verdict != "ALLOW_LEGACY_VERIFY_ONLY"
                                && verdict != "REJECT_FAIL_CLOSED"
                            {
                                return Err(format!(
                                    "{path}: FAIL_CLOSED: verify Ed25519 pós-corte com legacy-provenance válida exige ALLOW_LEGACY_VERIFY_ONLY ou REJECT_FAIL_CLOSED"
                                ));
                            }
                        }
                        _ => {
                            if verdict != "REJECT_FAIL_CLOSED"
                                || rejection_code
                                    != Some("ED25519_VERIFY_REQUIRES_LEGACY_PROVENANCE")
                            {
                                return Err(format!(
                                    "{path}: FAIL_CLOSED (ED25519_VERIFY_REQUIRES_LEGACY_PROVENANCE): verify Ed25519 em {evaluated_date} exige usage_mode='legacy-use' e legacy_provenance pré-corte"
                                ));
                            }
                        }
                    }
                } else if verdict == "ALLOW" {
                    return Err(format!(
                        "{path}: FAIL_CLOSED: verify Ed25519 em janela deprecated (<= {AOS_PQC_ED25519_DEPRECATED_UNTIL}) não pode usar ALLOW irrestrito"
                    ));
                }
            }
            other => {
                return Err(format!("{path}: operação desconhecida '{other}'"));
            }
        }
    }

    Ok(())
}

fn build_pqc_transition_policy_fixture(
    operation: &str,
    signature_profile: &str,
    evaluated_date: &str,
    usage_mode: &str,
    legacy_provenance: Value,
    verdict: &str,
    rejection_code: Option<&str>,
) -> Value {
    json!({
        "schema_version": "aos.pqc.transition.policy.v0.1",
        "contract_id": "AOS-PQC-TRANSITION-POLICY-v0.1",
        "substrate": "ARKHE-OS / LINUX-KERNEL-SUBSTRATE",
        "transition_policy": {
            "cutoff_date": AOS_PQC_TRANSITION_CUTOFF_DATE,
            "ed25519_deprecation_window": {
                "algorithm": "Ed25519",
                "status": "deprecated",
                "deprecated_until": AOS_PQC_ED25519_DEPRECATED_UNTIL,
                "sign_allowed_until": AOS_PQC_ED25519_DEPRECATED_UNTIL
            },
            "post_cutoff_policy": {
                "effective_from": AOS_PQC_TRANSITION_CUTOFF_DATE,
                "ed25519_sign_status": "disallowed",
                "ed25519_verify_mode": "legacy-use",
                "ed25519_verify_requires": "legacy-provenance",
                "isolated_ed25519_post_cutoff_action": "REJECT_FAIL_CLOSED"
            },
            "target_profiles": {
                "hybrid": {
                    "label": "Ed25519 + ML-DSA-65",
                    "c14n_profile_id": "HYBRID_ED25519_ML_DSA_65",
                    "acceptance_policy": "BOTH_SIGNATURES_REQUIRED_FAIL_CLOSED"
                },
                "pqc_only": {
                    "label": "ML-DSA-65",
                    "c14n_profile_id": "ML_DSA_65",
                    "standard": "FIPS 204"
                }
            }
        },
        "signature_evaluation": {
            "operation": operation,
            "signature_profile": signature_profile,
            "evaluated_date": evaluated_date,
            "usage_mode": usage_mode,
            "legacy_provenance": legacy_provenance,
            "verdict": verdict,
            "rejection_code": rejection_code
        },
        "policy_digest": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    })
}

const REQUIRED_PQC_POLICY_DOC_MARKERS: &[&str] = &[
    "AOS-PQC-TRANSITION-POLICY-v0.1",
    "NIST Catalog v0.1.0",
    "SPECIFIED_DRAFT",
    "IMPLEMENTATION = NOT_AUTHORIZED",
    "FREEZE = NOT_AUTHORIZED",
    "FREEZE_NOT_AUTHORIZED",
    "ARKHE-OS / LINUX-KERNEL-SUBSTRATE",
    "Ed25519",
    "edwards25519",
    "2027-12-31",
    "2028-01-01",
    "2028-01-01T00:00:00Z",
    "deprecated",
    "disallowed",
    "legacy-use",
    "legacy-provenance",
    "ML-DSA-65",
    "FIPS 204",
    "HYBRID_ED25519_ML_DSA_65",
    "ML_DSA_65",
    "AOS-JSON-C14N-1-PROFILE.json",
    "C14N-T20",
    "AOS-PQC-TRANSITION-POLICY-v0.1.schema.json",
];

const REQUIRED_PQC_IMPACTED_CONTRACTS: &[&str] = &[
    "AOS-AUTH-001",
    "AOS-EVIDENCE-001",
    "AOS-HOMOLOGATION-PACKAGE-v0.1",
    "ARKHE-OS-WSS-INTEGRATION-CONTRACT-v0.1",
    "AOS-WSS-ENDPOINT-CONFORMANCE-v0.1",
    "AOS-ASI-CONTROL-CONFORMANCE-v0.1",
];

fn validate_aos_pqc_transition_policy_doc(content: &str) -> Result<(), String> {
    for marker in REQUIRED_PQC_POLICY_DOC_MARKERS {
        if !content.contains(marker) {
            return Err(format!(
                "AOS-PQC-TRANSITION-POLICY-v0.1 incompleto: marcador obrigatório `{marker}` ausente"
            ));
        }
    }
    for contract in REQUIRED_PQC_IMPACTED_CONTRACTS {
        if !content.contains(contract) {
            return Err(format!(
                "AOS-PQC-TRANSITION-POLICY-v0.1 incompleto: impacto aditivo sobre `{contract}` ausente"
            ));
        }
    }

    for (idx, line) in content.lines().enumerate() {
        let lower = line.to_lowercase();
        if (lower.contains("kernel arkhe") || lower.contains("arkhe kernel"))
            && !has_explicit_terminology_negation(&lower)
        {
            return Err(format!(
                "violação §2.4 na linha {}: denominação proibida sem negação explícita: {}",
                idx + 1,
                line.trim()
            ));
        }

        let claims_promoted = line.contains("VERIFIED_IN_SCOPE")
            || line.contains("IMPLEMENTATION_AUTHORIZED")
            || line.contains("FREEZE_AUTHORIZED");
        if claims_promoted && !is_epistemic_prohibition_clause(&lower) {
            return Err(format!(
                "violação AOS-I20 na linha {}: promoção epistêmica forjada em AOS-PQC-TRANSITION-POLICY-v0.1: {}",
                idx + 1,
                line.trim()
            ));
        }
    }

    Ok(())
}

#[test]
fn enforces_aos_pqc_transition_policy_v0_1_fail_closed() {
    let root = repo_root();
    let doc_path = root.join("docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.md");
    let doc_content = fs::read_to_string(&doc_path).unwrap_or_else(|err| {
        panic!(
            "documento normativo obrigatório ausente em {}: {err}",
            doc_path.display()
        )
    });
    validate_aos_pqc_transition_policy_doc(&doc_content).unwrap_or_else(|err| {
        panic!(
            "guarda normativa AOS-PQC-TRANSITION-POLICY-v0.1 falhou para {}: {err}",
            doc_path.display()
        )
    });

    // Casos negativos no documento normativo (remoção de corte ou promoção epistêmica forjada).
    let missing_cutoff = doc_content.replace("2028-01-01", "2099-01-01");
    assert!(
        validate_aos_pqc_transition_policy_doc(&missing_cutoff).is_err(),
        "guarda deve rejeitar política PQC sem data de corte 2028-01-01"
    );
    let forged_doc_freeze = format!("{doc_content}\n| Freeze | `FREEZE_AUTHORIZED` |\n");
    assert!(
        validate_aos_pqc_transition_policy_doc(&forged_doc_freeze).is_err(),
        "guarda AOS-I20 deve rejeitar FREEZE_AUTHORIZED forjado em AOS-PQC-TRANSITION-POLICY-v0.1"
    );

    let schema = load_contract_schema("docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json");
    assert_eq!(
        schema.get("$schema").and_then(Value::as_str),
        Some(JSON_SCHEMA_DRAFT_2020_12),
        "AOS-PQC-TRANSITION-POLICY-v0.1.schema.json deve declarar JSON Schema Draft 2020-12"
    );
    assert_all_object_nodes_closed(&schema, "AOS-PQC-TRANSITION-POLICY-v0.1.schema.json");

    let c14n_profile = load_contract_schema("docs/contracts/AOS-JSON-C14N-1-PROFILE.json");
    let c14n_profiles: BTreeSet<&str> = c14n_profile
        .pointer("/signature_profiles/closed_enum")
        .and_then(Value::as_array)
        .expect("signature_profiles.closed_enum obrigatório em AOS-JSON-C14N-1-PROFILE.json")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let policy_profiles: BTreeSet<&str> = schema
        .pointer("/properties/signature_evaluation/properties/signature_profile/enum")
        .and_then(Value::as_array)
        .expect(
            "signature_evaluation.signature_profile.enum obrigatório em AOS-PQC-TRANSITION-POLICY-v0.1.schema.json",
        )
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(
        policy_profiles, c14n_profiles,
        "perfis criptográficos de AOS-PQC-TRANSITION-POLICY-v0.1 devem manter paridade exata com AOS-JSON-C14N-1-PROFILE.json"
    );

    let meta = schema
        .get("x-aos-contract")
        .and_then(Value::as_object)
        .expect("x-aos-contract obrigatório em AOS-PQC-TRANSITION-POLICY-v0.1.schema.json");
    assert_eq!(
        meta.get("contract_id").and_then(Value::as_str),
        Some("AOS-PQC-TRANSITION-POLICY-v0.1")
    );
    assert_eq!(
        meta.get("epistemic_status").and_then(Value::as_str),
        Some("SPECIFIED_DRAFT")
    );
    assert_eq!(
        meta.get("implementation_status").and_then(Value::as_str),
        Some("NOT_AUTHORIZED")
    );
    assert_eq!(
        meta.get("freeze_status").and_then(Value::as_str),
        Some("FREEZE_NOT_AUTHORIZED")
    );
    assert_eq!(
        meta.get("cutoff_date").and_then(Value::as_str),
        Some(AOS_PQC_TRANSITION_CUTOFF_DATE)
    );
    assert_eq!(
        meta.get("ed25519_deprecated_until").and_then(Value::as_str),
        Some(AOS_PQC_ED25519_DEPRECATED_UNTIL)
    );
    assert_eq!(
        meta.get("ed25519_sign_disallowed_from")
            .and_then(Value::as_str),
        Some(AOS_PQC_TRANSITION_CUTOFF_DATE)
    );

    let valid_legacy_prov = json!({
        "provenance_id": "legacy-receipt-2027-12-31-0001",
        "origin_signed_date": "2027-12-31",
        "artifact_digest": "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
    });

    // Fixtures positivas.
    let ed25519_sign_pre_cutoff = build_pqc_transition_policy_fixture(
        "sign",
        "ED25519",
        "2027-12-31",
        "standard",
        Value::Null,
        "ALLOW_DEPRECATED_WINDOW",
        None,
    );
    validate_pqc_transition_policy_fail_closed(
        &schema,
        &ed25519_sign_pre_cutoff,
        "PQC:ed25519_sign_2027_12_31",
    )
    .expect("Ed25519 sign em 2027-12-31 (janela deprecated) deve ser aceito");

    let ed25519_sign_post_cutoff_rejected = build_pqc_transition_policy_fixture(
        "sign",
        "ED25519",
        "2028-01-01",
        "standard",
        Value::Null,
        "REJECT_FAIL_CLOSED",
        Some("ED25519_SIGN_DISALLOWED_POST_2028"),
    );
    validate_pqc_transition_policy_fail_closed(
        &schema,
        &ed25519_sign_post_cutoff_rejected,
        "PQC:ed25519_sign_2028_01_01_rejected",
    )
    .expect("rejeição explícita de Ed25519 sign em 2028-01-01 deve ser aceita");

    let ed25519_verify_post_cutoff_legacy = build_pqc_transition_policy_fixture(
        "verify",
        "ED25519",
        "2028-01-01",
        "legacy-use",
        valid_legacy_prov.clone(),
        "ALLOW_LEGACY_VERIFY_ONLY",
        None,
    );
    validate_pqc_transition_policy_fail_closed(
        &schema,
        &ed25519_verify_post_cutoff_legacy,
        "PQC:ed25519_verify_legacy_2028_01_01",
    )
    .expect(
        "Ed25519 verify em 2028-01-01 com legacy-use e legacy-provenance pré-corte deve ser aceito",
    );

    let hybrid_sign_post_cutoff = build_pqc_transition_policy_fixture(
        "sign",
        "HYBRID_ED25519_ML_DSA_65",
        "2028-01-01",
        "standard",
        Value::Null,
        "ALLOW",
        None,
    );
    validate_pqc_transition_policy_fail_closed(
        &schema,
        &hybrid_sign_post_cutoff,
        "PQC:hybrid_sign_2028_01_01",
    )
    .expect("perfil alvo híbrido Ed25519 + ML-DSA-65 em 2028-01-01 deve ser aceito");

    let ml_dsa_65_sign_post_cutoff = build_pqc_transition_policy_fixture(
        "sign",
        "ML_DSA_65",
        "2028-01-01",
        "standard",
        Value::Null,
        "ALLOW",
        None,
    );
    validate_pqc_transition_policy_fail_closed(
        &schema,
        &ml_dsa_65_sign_post_cutoff,
        "PQC:ml_dsa_65_sign_2028_01_01",
    )
    .expect("perfil alvo ML-DSA-65 em 2028-01-01 deve ser aceito");

    // Fixtures negativas (fail-closed).
    // 1. Campos desconhecidos na raiz e em subobjetos rejeitados (additionalProperties: false).
    let mut extra_root = hybrid_sign_post_cutoff.clone();
    extra_root["unexpected_root_field"] = json!(true);
    assert!(
        validate_pqc_transition_policy_fail_closed(&schema, &extra_root, "PQC:extra_root").is_err(),
        "campo desconhecido na raiz deve ser rejeitado por additionalProperties: false"
    );

    let mut extra_policy = hybrid_sign_post_cutoff.clone();
    extra_policy["transition_policy"]["grace_period_bypass"] = json!(true);
    assert!(
        validate_pqc_transition_policy_fail_closed(&schema, &extra_policy, "PQC:extra_policy")
            .is_err(),
        "campo desconhecido em transition_policy deve ser rejeitado"
    );

    let mut extra_eval = hybrid_sign_post_cutoff.clone();
    extra_eval["signature_evaluation"]["allow_legacy_sign"] = json!(true);
    assert!(
        validate_pqc_transition_policy_fail_closed(&schema, &extra_eval, "PQC:extra_eval").is_err(),
        "campo desconhecido em signature_evaluation deve ser rejeitado"
    );

    let mut extra_prov = ed25519_verify_post_cutoff_legacy.clone();
    extra_prov["signature_evaluation"]["legacy_provenance"]["unverified_override"] = json!(true);
    assert!(
        validate_pqc_transition_policy_fail_closed(&schema, &extra_prov, "PQC:extra_prov").is_err(),
        "campo desconhecido em legacy_provenance deve ser rejeitado"
    );

    // 2. Assinatura Ed25519 isolada pós-2028-01-01 com ALLOW ou ALLOW_DEPRECATED_WINDOW rejeitada.
    let ed25519_sign_post_cutoff_allow_deprecated = build_pqc_transition_policy_fixture(
        "sign",
        "ED25519",
        "2028-01-01",
        "standard",
        Value::Null,
        "ALLOW_DEPRECATED_WINDOW",
        None,
    );
    let err_sign_cutoff = validate_pqc_transition_policy_fail_closed(
        &schema,
        &ed25519_sign_post_cutoff_allow_deprecated,
        "PQC:ed25519_sign_2028_01_01_allow_deprecated",
    )
    .expect_err("assinatura Ed25519 isolada em 2028-01-01 deve ser rejeitada fail-closed");
    assert!(err_sign_cutoff.contains("ED25519_SIGN_DISALLOWED_POST_2028"));

    let ed25519_sign_post_cutoff_allow = build_pqc_transition_policy_fixture(
        "sign",
        "ED25519",
        "2028-06-15",
        "standard",
        Value::Null,
        "ALLOW",
        None,
    );
    assert!(
        validate_pqc_transition_policy_fail_closed(
            &schema,
            &ed25519_sign_post_cutoff_allow,
            "PQC:ed25519_sign_2028_06_15_allow"
        )
        .is_err(),
        "assinatura Ed25519 isolada em 2028-06-15 com ALLOW deve ser rejeitada fail-closed"
    );

    // 3. Verificação Ed25519 isolada pós-2028-01-01 sem legacy-use ou sem legacy-provenance rejeitada.
    let ed25519_verify_post_cutoff_standard = build_pqc_transition_policy_fixture(
        "verify",
        "ED25519",
        "2028-01-01",
        "standard",
        Value::Null,
        "ALLOW",
        None,
    );
    let err_verify_no_legacy = validate_pqc_transition_policy_fail_closed(
        &schema,
        &ed25519_verify_post_cutoff_standard,
        "PQC:ed25519_verify_standard_2028_01_01",
    )
    .expect_err("verify Ed25519 em 2028-01-01 sem legacy-use/legacy-provenance deve ser rejeitada");
    assert!(err_verify_no_legacy.contains("ED25519_VERIFY_REQUIRES_LEGACY_PROVENANCE"));

    let ed25519_verify_post_cutoff_null_prov = build_pqc_transition_policy_fixture(
        "verify",
        "ED25519",
        "2028-01-01",
        "legacy-use",
        Value::Null,
        "ALLOW_LEGACY_VERIFY_ONLY",
        None,
    );
    assert!(
        validate_pqc_transition_policy_fail_closed(
            &schema,
            &ed25519_verify_post_cutoff_null_prov,
            "PQC:ed25519_verify_null_prov"
        )
        .is_err(),
        "verify Ed25519 em legacy-use com legacy_provenance nula deve ser rejeitada"
    );

    // 4. Verificação Ed25519 pós-corte com legacy_provenance forjada (origin_signed_date >= 2028-01-01) rejeitada.
    let forged_post_cutoff_prov = json!({
        "provenance_id": "forged-post-cutoff-2028-01-01",
        "origin_signed_date": "2028-01-01",
        "artifact_digest": "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
    });
    let ed25519_verify_forged_prov = build_pqc_transition_policy_fixture(
        "verify",
        "ED25519",
        "2028-02-01",
        "legacy-use",
        forged_post_cutoff_prov,
        "ALLOW_LEGACY_VERIFY_ONLY",
        None,
    );
    let err_forged_prov = validate_pqc_transition_policy_fail_closed(
        &schema,
        &ed25519_verify_forged_prov,
        "PQC:ed25519_verify_forged_prov",
    )
    .expect_err("legacy_provenance com origin_signed_date >= 2028-01-01 deve ser rejeitada");
    assert!(err_forged_prov.contains("ED25519_LEGACY_PROVENANCE_POST_CUTOFF_INVALID"));

    // 5. Adulteração da data de corte (2028-01-01) ou rejeição silenciosa sem rejection_code rejeitada.
    let mut tampered_cutoff = hybrid_sign_post_cutoff.clone();
    tampered_cutoff["transition_policy"]["cutoff_date"] = json!("2029-01-01");
    assert!(
        validate_pqc_transition_policy_fail_closed(
            &schema,
            &tampered_cutoff,
            "PQC:tampered_cutoff"
        )
        .is_err(),
        "adulteração de cutoff_date para 2029-01-01 deve ser rejeitada"
    );

    let silent_reject = build_pqc_transition_policy_fixture(
        "sign",
        "ED25519",
        "2028-01-01",
        "standard",
        Value::Null,
        "REJECT_FAIL_CLOSED",
        None,
    );
    assert!(
        validate_pqc_transition_policy_fail_closed(&schema, &silent_reject, "PQC:silent_reject")
            .is_err(),
        "REJECT_FAIL_CLOSED sem rejection_code explícito deve ser rejeitado"
    );
}

fn canonical_json_compact(value: &Value, out: &mut String) {
    match value {
        Value::Object(map) => {
            out.push('{');
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by_key(|(a, _)| *a);
            for (idx, (k, v)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).expect("chave JSON válida deve serializar"));
                out.push(':');
                canonical_json_compact(v, out);
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                canonical_json_compact(item, out);
            }
            out.push(']');
        }
        _ => {
            out.push_str(
                &serde_json::to_string(value).expect("escalar JSON válido deve serializar"),
            );
        }
    }
}

fn sha256_prefixed_bytes(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    format!("sha256:{}", hex::encode(digest))
}

/// Teste consumidor fail-closed: consome o corpus canônico
/// `docs/contracts/fixtures/aos-post-g0-fixtures-v0.1.json` em paridade com
/// `scripts/verify_aos_homologation_package.py`, verificando travas epistêmicas,
/// cobertura fechada `AOS-FX-001..040`, digests SHA-256 dos 8 schemas pós-G0 e
/// de todos os payloads canônicos, e conformidade positiva/negativa contra os schemas.
#[test]
fn test_post_g0_fixtures_corpus_digest_and_schema_parity() {
    let root = repo_root();
    let corpus_path = root.join("docs/contracts/fixtures/aos-post-g0-fixtures-v0.1.json");
    let corpus_raw = fs::read_to_string(&corpus_path).unwrap_or_else(|err| {
        panic!(
            "corpus canônico pós-G0 obrigatório ausente ou ilegível em {}: {err}",
            corpus_path.display()
        )
    });
    let corpus: Value =
        serde_json::from_str(&corpus_raw).expect("corpus pós-G0 deve ser JSON válido");

    // 1. Travas epistêmicas preservadas (AOS-I20).
    for (field, expected) in [
        ("schema_version", "aos.post_g0.fixtures.v0.1"),
        ("corpus_id", "AOS-POST-G0-FIXTURES-v0.1"),
        ("substrate", "ARKHE-OS / LINUX-KERNEL-SUBSTRATE"),
        (
            "json_schema_draft",
            "https://json-schema.org/draft/2020-12/schema",
        ),
    ] {
        assert_eq!(
            corpus.get(field).and_then(Value::as_str),
            Some(expected),
            "corpus pós-G0 deve preservar {field} == {expected}"
        );
    }

    let epistemic_locks = corpus
        .get("epistemic_locks")
        .and_then(Value::as_object)
        .expect("bloco epistemic_locks obrigatório no corpus pós-G0");
    for (field, expected) in [
        ("epistemic_status", "SPECIFIED_DRAFT"),
        ("implementation_status", "NOT_AUTHORIZED"),
        ("tests_status", "NOT_RUN"),
        ("homologation_status", "NOT_ESTABLISHED"),
        ("reproduction_status", "PENDING"),
        ("freeze_status", "FREEZE_NOT_AUTHORIZED"),
        (
            "pref_pei_epistemic_lock",
            "PREF/PEI != prova criptográfica ou garantia formal de não-vazamento",
        ),
        (
            "json_schema_accepted_ne_homologated",
            "JSON_SCHEMA_ACCEPTED != HOMOLOGATION_ESTABLISHED",
        ),
    ] {
        assert_eq!(
            epistemic_locks.get(field).and_then(Value::as_str),
            Some(expected),
            "corpus pós-G0 deve preservar epistemic_locks.{field} == {expected}"
        );
    }

    // 2. Paridade de SHA-256 dos 8 schemas pós-G0 em disco.
    let post_g0_schemas: [(&str, &str); 8] = [
        ("AOS-HW-001", "docs/contracts/AOS-HW-001.schema.json"),
        ("AOS-BOOT-001", "docs/contracts/AOS-BOOT-001.schema.json"),
        ("AOS-PROC-001", "docs/contracts/AOS-PROC-001.schema.json"),
        ("AOS-MEM-001", "docs/contracts/AOS-MEM-001.schema.json"),
        ("AOS-IPC-001", "docs/contracts/AOS-IPC-001.schema.json"),
        ("AOS-DEV-001", "docs/contracts/AOS-DEV-001.schema.json"),
        ("AOS-FS-001", "docs/contracts/AOS-FS-001.schema.json"),
        (
            "AOS-EVIDENCE-001",
            "docs/contracts/AOS-EVIDENCE-001.schema.json",
        ),
    ];

    let declared_schema_digests = corpus
        .pointer("/canonical_digests/schema_sha256")
        .and_then(Value::as_object)
        .expect("canonical_digests.schema_sha256 deve ser objeto");
    assert_eq!(
        declared_schema_digests.len(),
        post_g0_schemas.len(),
        "canonical_digests.schema_sha256 deve conter exatamente 8 schemas pós-G0"
    );

    let mut loaded_schemas: BTreeMap<&str, Value> = BTreeMap::new();
    for (contract_id, rel_path) in post_g0_schemas {
        let abs_path = root.join(rel_path);
        let raw_bytes = fs::read(&abs_path)
            .unwrap_or_else(|err| panic!("falha ao ler schema {rel_path}: {err}"));
        let live_sha = sha256_prefixed_bytes(&raw_bytes);
        assert_eq!(
            declared_schema_digests
                .get(rel_path)
                .and_then(Value::as_str),
            Some(live_sha.as_str()),
            "paridade de digest SHA-256 falhou para {rel_path}"
        );
        loaded_schemas.insert(contract_id, load_contract_schema(rel_path));
    }

    // 3. Cobertura integral AOS-FX-001..040, paridade de payload_sha256 e validação de schema.
    let expected_fixtures: Vec<String> = (1..=40).map(|i| format!("AOS-FX-{i:03}")).collect();
    let fixture_catalog: Vec<String> = corpus
        .get("fixture_catalog")
        .and_then(Value::as_array)
        .expect("campo fixture_catalog deve ser array")
        .iter()
        .map(|v| {
            v.as_str()
                .expect("fixture_catalog deve conter strings")
                .to_string()
        })
        .collect();
    assert_eq!(
        fixture_catalog, expected_fixtures,
        "corpus pós-G0 deve listar exatamente AOS-FX-001..040 em fixture_catalog"
    );

    let cases = corpus
        .get("cases")
        .and_then(Value::as_array)
        .expect("campo cases deve ser array");
    assert!(
        !cases.is_empty(),
        "corpus pós-G0 deve declarar lista não vazia de cases"
    );

    let mut seen_case_ids: BTreeSet<String> = BTreeSet::new();
    let mut covered_fixtures: BTreeSet<String> = BTreeSet::new();
    let mut pos_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut neg_counts: BTreeMap<String, usize> = BTreeMap::new();

    for case in cases {
        let case_id = case
            .get("case_id")
            .and_then(Value::as_str)
            .expect("case_id obrigatório");
        assert!(
            seen_case_ids.insert(case_id.to_string()),
            "case_id duplicado no corpus pós-G0: {case_id}"
        );

        let fixture_id = case
            .get("fixture_id")
            .and_then(Value::as_str)
            .expect("fixture_id obrigatório");
        assert!(
            expected_fixtures.iter().any(|f| f == fixture_id),
            "fixture_id fora do catálogo AOS-FX-001..040 em {case_id}: {fixture_id}"
        );
        covered_fixtures.insert(fixture_id.to_string());

        let contract_id = case
            .get("contract_id")
            .and_then(Value::as_str)
            .expect("contract_id obrigatório");
        let schema = loaded_schemas
            .get(contract_id)
            .unwrap_or_else(|| panic!("contract_id desconhecido em {case_id}: {contract_id}"));
        let expected_valid = case
            .get("expected_valid")
            .and_then(Value::as_bool)
            .expect("expected_valid booleano obrigatório");
        let declared_sha = case
            .get("payload_sha256")
            .and_then(Value::as_str)
            .expect("payload_sha256 obrigatório");
        let payload = case.get("payload").expect("payload obrigatório");

        let mut canonical = String::new();
        canonical_json_compact(payload, &mut canonical);
        let computed_sha = sha256_prefixed_bytes(canonical.as_bytes());
        assert_eq!(
            declared_sha, computed_sha,
            "paridade de payload_sha256 falhou para {case_id}"
        );

        let validation = validate_against_schema(schema, payload, case_id);
        assert_eq!(
            validation.is_ok(),
            expected_valid,
            "divergência de validação Draft 2020-12 em {case_id} ({contract_id}): esperado={expected_valid}, resultado={validation:?}"
        );

        if expected_valid {
            *pos_counts.entry(contract_id.to_string()).or_insert(0) += 1;
        } else {
            *neg_counts.entry(contract_id.to_string()).or_insert(0) += 1;
        }
    }

    assert_eq!(
        covered_fixtures.len(),
        40,
        "corpus pós-G0 deve cobrir todas as 40 fixtures AOS-FX-001..040"
    );

    assert_eq!(
        corpus.get("total_cases").and_then(Value::as_u64),
        Some(cases.len() as u64),
        "total_cases declarado deve coincidir com o número real de casos"
    );

    for (contract_id, _) in post_g0_schemas {
        let pos = pos_counts.get(contract_id).copied().unwrap_or(0);
        let neg = neg_counts.get(contract_id).copied().unwrap_or(0);
        assert!(
            pos >= 1 && neg >= 1,
            "contrato pós-G0 {contract_id} deve ter casos positivos e negativos no corpus (pos={pos}, neg={neg})"
        );
    }
}
