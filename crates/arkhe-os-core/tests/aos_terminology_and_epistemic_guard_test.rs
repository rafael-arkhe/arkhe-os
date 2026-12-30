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

#[test]
fn enforces_asi_contract_reconciliation_and_epistemic_ceiling() {
    let root = repo_root();
    let (matrix, doc_content, baseline_content) = load_asi_reconciliation_artifacts(&root);
    validate_asi_reconciliation(&matrix, &doc_content, &baseline_content).unwrap_or_else(|err| {
        panic!("guarda de reconciliação ASI-Ready v0.1 falhou em modo fail-closed: {err}")
    });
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

fn matches_supported_pattern(pattern: &str, value: &str) -> Result<bool, String> {
    match pattern {
        r".*\S.*" => Ok(value.chars().any(|ch| !ch.is_whitespace())),
        r"^sha256:[0-9a-f]{64}$" => Ok(is_sha256_prefixed_hex(value)),
        r"^[0-9a-f]{32}$" => Ok(value.len() == 32
            && value
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))),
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

fn validate_ucf_baseline_status_and_schema(
    status: &serde_json::Value,
    schema: &serde_json::Value,
    profile: &serde_json::Value,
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

    validate_ucf_baseline_status_and_schema(&status, &schema, &profile).expect(
        "baseline UCF v0.2 deve reconciliar C14N-B01..B12 com o perfil e manter portões epistêmicos fail-closed antes de S9/C14N",
    );

    // Negativo 1: promoção indevida de IMPLEMENTATION_NOT_AUTHORIZED deve falhar
    let mut forged_impl = status.clone();
    forged_impl["gates"]["implementation"] = serde_json::json!("IMPLEMENTATION_AUTHORIZED");
    assert!(
        validate_ucf_baseline_status_and_schema(&forged_impl, &schema, &profile).is_err(),
        "promoção indevida de IMPLEMENTATION_NOT_AUTHORIZED deve falhar"
    );

    // Negativo 2: promoção indevida de FIXTURE_GENERATION_NOT_AUTHORIZED deve falhar
    let mut forged_fixtures = status.clone();
    forged_fixtures["gates"]["fixture_generation"] =
        serde_json::json!("FIXTURE_GENERATION_AUTHORIZED");
    assert!(
        validate_ucf_baseline_status_and_schema(&forged_fixtures, &schema, &profile).is_err(),
        "promoção indevida de FIXTURE_GENERATION_NOT_AUTHORIZED deve falhar"
    );

    // Negativo 3: remoção da classificação set de evidence_refs deve falhar
    let mut broken_schema = schema.clone();
    broken_schema["$defs"]["identityProfile"]["properties"]["evidence_refs"]
        .as_object_mut()
        .unwrap()
        .remove("x-arkhe-array-semantics");
    assert!(
        validate_ucf_baseline_status_and_schema(&status, &broken_schema, &profile).is_err(),
        "remoção da classificação set de identityProfile.evidence_refs deve falhar"
    );

    // Negativo 4: divergência em C14N-B01..B12 entre AOS-UCF-BASELINE-STATUS.json e AOS-JSON-C14N-1-PROFILE.json deve falhar
    let mut drifted_blocker = status.clone();
    drifted_blocker["c14n_blockers"]["C14N-B01"] = serde_json::json!("OPEN");
    let err_drift = validate_ucf_baseline_status_and_schema(&drifted_blocker, &schema, &profile)
        .expect_err("divergência em C14N-B01 entre baseline e perfil deve falhar fail-closed");
    assert!(err_drift.contains("C14N-B01"));

    // Negativo 5: remoção de campo obrigatório do contrato determinístico S0–S9 deve falhar
    let mut broken_contract = status;
    broken_contract["cross_implementation_verifier"]["deterministic_output_contract"]
        ["required_fields"] = serde_json::json!(["stage", "code", "decision"]);
    assert!(
        validate_ucf_baseline_status_and_schema(&broken_contract, &schema, &profile).is_err(),
        "contrato determinístico S0–S9 sem canonical_sha256 deve falhar fail-closed"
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
    if matrix.epistemic_ladder.first().map(String::as_str) != Some("HYPOTHESIS")
        || matrix.epistemic_ladder.last().map(String::as_str) != Some("INDEPENDENTLY_REPRODUCED")
    {
        return Err(
            "epistemic_ladder deve cobrir HYPOTHESIS -> INDEPENDENTLY_REPRODUCED".to_string(),
        );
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

    Ok(())
}

fn validate_agi_go_alias_bijection<'a>(
    kind: &str,
    entries: &'a [AgiGoAliasMapping],
    expected_legacy: &[&str],
    expected_canonical: &[&str],
) -> Result<std::collections::BTreeMap<&'a str, &'a str>, String> {
    use std::collections::BTreeMap;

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

    let mut module_plane_map = std::collections::BTreeMap::new();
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
    "644ca4e8f0b91efa53e2f14f89a414f4e327eef6707f6b775fb04526aea53015";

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

    // 5. Validar golden vector #2: 289B ARKHE-CBOR-C14N-1 (tamanho e SHA-256 exato).
    let cbor_entry = &vectors_doc["golden_vectors"]["arkhe_cbor_c14n_1_289b"];
    let _cbor_raw = verify_polyglot_golden_vector_entry(
        cbor_entry,
        EXPECTED_ARKHE_CBOR_C14N_1_289B_LEN,
        EXPECTED_ARKHE_CBOR_C14N_1_289B_SHA256,
        "arkhe_cbor_c14n_1_289b",
    )
    .expect("golden vector 289B ARKHE-CBOR-C14N-1 deve validar integralmente");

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

    // Cobertura exata de APL-B01..APL-B15 todos em estado OPEN.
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
        if entry.get("status").and_then(Value::as_str) != Some("OPEN") {
            return Err(format!(
                "violação de trava poliglota: bloqueio {id} deve permanecer OPEN neste baseline"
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

    // Negativo 5: fechar APL-B01 indevidamente no baseline inicial deve falhar.
    let mut closed_blocker = manifest.clone();
    closed_blocker["blockers"][0]["status"] = json!("CLOSED");
    assert!(
        validate_polyglot_baseline_status(&closed_blocker, &root).is_err(),
        "fechamento prematuro de APL-B01 deve ser rejeitado"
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

const EXCLUDED_POLYGLOT_LANGUAGES: &[&str] =
    &["Java", "Kotlin", "Haskell", "Elixir", "Zig", "Swift", "C#"];

fn validate_polyglot_baseline_and_contract_parity(
    baseline: &Value,
    interop_contract: &Value,
    reconciliation_md: &str,
    golden_vectors: &Value,
) -> Result<(), String> {
    let manifest = interop_contract.get("x-aos-contract").ok_or_else(|| {
        "x-aos-contract ausente em ARKHE-POLYGLOT-INTEROPERABILITY-CONTRACT-v0.1.json".to_string()
    })?;

    // 1. Paridade 1-para-1 de LANG-001..LANG-015 entre baseline, contrato e documento de reconciliação,
    //    com bloqueio explícito das linguagens excluídas (Java/Kotlin/Haskell/Elixir/Zig/Swift/C#).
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

    if baseline_langs.len() != REQUIRED_POLYGLOT_LANGUAGES.len()
        || contract_langs.len() != REQUIRED_POLYGLOT_LANGUAGES.len()
    {
        return Err(format!(
            "contagem divergente de linguagens: baseline={} contrato={} esperado={}",
            baseline_langs.len(),
            contract_langs.len(),
            REQUIRED_POLYGLOT_LANGUAGES.len()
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
        if EXCLUDED_POLYGLOT_LANGUAGES
            .iter()
            .any(|excluded| excluded.eq_ignore_ascii_case(lang))
        {
            return Err(format!(
                "linguagem excluída '{lang}' não permitida em baseline.languages ({id})"
            ));
        }
        if baseline_lang_map.insert(id, lang).is_some() {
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
        if EXCLUDED_POLYGLOT_LANGUAGES
            .iter()
            .any(|excluded| excluded.eq_ignore_ascii_case(lang))
        {
            return Err(format!(
                "linguagem excluída '{lang}' não permitida em contract.language_profiles ({id})"
            ));
        }
        if contract_lang_map.insert(id, lang).is_some() {
            return Err(format!("id duplicado '{id}' em contract.language_profiles"));
        }
    }

    for required_id in REQUIRED_POLYGLOT_LANGUAGES {
        let b_lang = baseline_lang_map
            .get(required_id)
            .ok_or_else(|| format!("{required_id} ausente em baseline.languages"))?;
        let c_lang = contract_lang_map
            .get(required_id)
            .ok_or_else(|| format!("{required_id} ausente em contract.language_profiles"))?;
        if b_lang != c_lang {
            return Err(format!(
                "divergência de paridade em {required_id}: baseline='{b_lang}' != contrato='{c_lang}'"
            ));
        }
        let expected_md_token = format!("`{required_id}` ({b_lang})");
        if !reconciliation_md.contains(&expected_md_token) {
            return Err(format!(
                "ARKHE-POLYGLOT-RECONCILIATION-v0.1.md ausente do mapeamento canônico '{expected_md_token}'"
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

    // 2. Sincronismo exato dos golden vectors ARKHEIPC (153B) entre catálogo ADR e corpus CBOR.
    let g_hex = golden_vectors["golden_vectors"]["arkheipc_153b"]["raw_hex"].as_str();
    let c_hex = cbor_corpus["golden_vectors"]["arkheipc_153b"]["frame_hex"].as_str();
    if g_hex.is_none() || g_hex != c_hex {
        return Err("golden vector arkheipc_153b diverge entre catálogo ADR e corpus CBOR".into());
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

    // Negativo 2: reinserção de linguagem excluída (Java) em ambos os JSONs deve falhar fechado.
    let mut excluded_baseline = baseline.clone();
    let mut excluded_contract = interop_contract.clone();
    excluded_baseline["languages"][6]["language"] = json!("Java");
    excluded_contract["x-aos-contract"]["language_profiles"][6]["language"] = json!("Java");
    assert!(
        validate_polyglot_baseline_and_contract_parity(
            &excluded_baseline,
            &excluded_contract,
            &reconciliation_md,
            &golden_vectors,
        )
        .is_err(),
        "reinserção de linguagem excluída (Java) deve falhar fechado"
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
    let mut bad_ns = cbor_corpus;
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

const ARKHE_QGEN_SRQ_SPECS: &[(&str, &str, &[&str])] = &[
    (
        "QGEN-SRQ-001",
        "P0",
        &["GIAB HG002 v5.0q", "GA4GH VRS v2.0"],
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
    }

    Ok(())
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
        if rec["documentary_state"].as_str() != Some("CLASSIFIED")
            || rec["conformance_state"].as_str() != Some("NOT_ASSESSED")
        {
            return Err(format!(
                "violação epistêmica em '{pid}': estado inicial deve permanecer CLASSIFIED / NOT_ASSESSED"
            ));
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

/// Ondas 2–4 (Gates G3–G6): guarda consumidora fail-closed dos contratos de substrato
/// e evidência. Onda 2 cobre `AOS-PROC-001` e `AOS-MEM-001` (Gates G3–G4) com fixtures
/// positivas e negativas `AOS-FX-001..016` (níveis `T0–T2`), validação recursiva de
/// `additionalProperties: false`, 13 estados de processo, paridade de `process_start_identity`,
/// invariantes `AOS-MEM-I01..I08`, limites `cgroups v2`, `W^X` e limpeza de segredos.
#[test]
fn test_aos_substrate_and_evidence_contracts_fail_closed() {
    let proc_schema = load_contract_schema("docs/contracts/AOS-PROC-001.schema.json");
    let mem_schema = load_contract_schema("docs/contracts/AOS-MEM-001.schema.json");
    let auth_schema = load_contract_schema("docs/contracts/AOS-AUTH-001.schema.json");

    // 1. Invariantes estruturais, metadados epistêmicos e fechamento recursivo (Draft 2020-12).
    for (name, schema) in [("AOS-PROC-001", &proc_schema), ("AOS-MEM-001", &mem_schema)] {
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
    for (name, schema) in [("AOS-PROC-001", &proc_schema), ("AOS-MEM-001", &mem_schema)] {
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

    // 5. Sincronização com docs/ARKHE-OS-V0.1-BASELINE.md (Onda 2 fechada; Ondas 3–4 pendentes).
    let baseline = fs::read_to_string(repo_root().join("docs/ARKHE-OS-V0.1-BASELINE.md"))
        .expect("docs/ARKHE-OS-V0.1-BASELINE.md deve existir");
    assert!(
        baseline.contains("docs/contracts/AOS-PROC-001.schema.json"),
        "baseline deve referenciar docs/contracts/AOS-PROC-001.schema.json"
    );
    assert!(
        baseline.contains("docs/contracts/AOS-MEM-001.schema.json"),
        "baseline deve referenciar docs/contracts/AOS-MEM-001.schema.json"
    );
    assert!(
        !baseline.contains("Pendente (Onda 2)"),
        "baseline não deve manter marcadores 'Pendente (Onda 2)' após publicação dos schemas"
    );
}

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

/// Valida em modo fail-closed a paridade cruzada e a resolução integral de `$id` entre os
/// 5 schemas `AGI-GO-*`, os contratos base `AOS-*` consumidos por referência imutável e a
/// matriz adversarial `docs/contracts/agi-go-adversarial-matrix-v0.1.json`.
#[test]
fn enforces_agi_go_cross_contract_parity_and_id_resolution() {
    let root = repo_root();
    let contracts_dir = root.join("docs/contracts");
    let id_registry = load_docs_contracts_id_registry(&contracts_dir).unwrap_or_else(|err| {
        panic!("falha ao construir registro de $id em docs/contracts: {err}")
    });

    let mut agi_go_schemas: BTreeMap<String, Value> = BTreeMap::new();
    for rel_path in AGI_GO_CONTRACT_SCHEMA_PATHS {
        agi_go_schemas.insert((*rel_path).to_string(), load_contract_schema(rel_path));
    }

    let matrix_path = root.join("docs/contracts/agi-go-adversarial-matrix-v0.1.json");
    let matrix_raw = fs::read_to_string(&matrix_path).unwrap_or_else(|err| {
        panic!(
            "matriz adversarial AGI.go ausente ou ilegível em {}: {err}",
            matrix_path.display()
        )
    });
    let matrix: AgiGoAdversarialMatrix = serde_json::from_str(&matrix_raw)
        .unwrap_or_else(|err| panic!("falha ao parsear {}: {err}", matrix_path.display()));

    // Caso positivo: paridade cruzada e resolução integral de $id no repositório real.
    validate_agi_go_cross_contract_parity_and_id_resolution(
        &id_registry,
        &agi_go_schemas,
        &matrix,
        &root,
    )
    .unwrap_or_else(|err| {
        panic!("paridade cruzada e resolução de $id dos contratos AGI-GO falhou: {err}")
    });

    // Caso negativo 1: referência de $id quebrada/não resolvida (ex.: domínio divergente de AOS-EFFECT-001).
    let mut broken_id_schemas = agi_go_schemas.clone();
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

    // Caso negativo 2: divergência interna entre x-aos-contract.immutable_contract_refs e properties.immutable_contract_refs.
    let mut drifted_internal_refs = agi_go_schemas.clone();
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

    // Caso negativo 3: omissão ou duplicação de EffectState na correspondence_table vs AOS-EFFECT-001.
    let mut missing_effect_state = agi_go_schemas.clone();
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

    let mut dup_effect_state = agi_go_schemas.clone();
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

    // Caso negativo 4: divergência de escopo diferido entre AGI-GO-RESOURCE-GOVERNANCE-001 v0.1 e v0.2.
    let mut mismatched_deferred = agi_go_schemas.clone();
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

    // Caso negativo 5: afrouxamento de trava epistêmica em qualquer schema AGI-GO-*.
    let mut unlocked_go = agi_go_schemas.clone();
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

    let mut promoted_status = agi_go_schemas.clone();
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

    // Caso negativo 6: colisão de $id duplicado no registro de schemas.
    let temp = tempfile::tempdir().expect("falha ao criar diretório temporário");
    let dup_schema = r#"{"$schema":"https://json-schema.org/draft/2020-12/schema","$id":"https://arkhe.computer/schemas/aos/v1/DUP-TEST.schema.json","type":"object","additionalProperties":false}"#;
    fs::write(temp.path().join("A.schema.json"), dup_schema).expect("escrever A.schema.json");
    fs::write(temp.path().join("B.schema.json"), dup_schema).expect("escrever B.schema.json");
    let err_collision = load_docs_contracts_id_registry(temp.path())
        .expect_err("colisão de $id duplicado deve falhar fechado");
    assert!(err_collision.contains("colisão de $id duplicado"));
}
