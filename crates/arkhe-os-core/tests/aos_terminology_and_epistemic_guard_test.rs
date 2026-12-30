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
