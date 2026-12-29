use serde::Deserialize;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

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

const REQUIRED_ASI_CORE_CONTRACTS: &[&str] =
    &["AOS-AUTH-001", "AOS-EFFECT-001", "AOS-RECOVERY-001"];

const REQUIRED_ASI_INVARIANTS: &[&str] = &[
    "ASI-I01", "ASI-I02", "ASI-I03", "ASI-I04", "ASI-I05", "ASI-I06", "ASI-I07", "ASI-I08",
    "ASI-I09", "ASI-I10",
];

const REQUIRED_ASI_MODULES: &[&str] = &[
    "M01", "M02", "M03", "M04", "M05", "M06", "M07", "M08", "M09", "M10",
];

const REQUIRED_ASI_BLOCKERS: &[&str] = &[
    "ASI-B01", "ASI-B02", "ASI-B03", "ASI-B04", "ASI-B05", "ASI-B06", "ASI-B07", "ASI-B08",
    "ASI-B09", "ASI-B10", "ASI-B11", "ASI-B12", "ASI-B13", "ASI-B14", "ASI-B15",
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
    validate_id_coverage("módulo", REQUIRED_ASI_MODULES, &mod_ids)?;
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
        .chain(REQUIRED_ASI_MODULES.iter())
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
