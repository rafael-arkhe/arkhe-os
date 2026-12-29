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
