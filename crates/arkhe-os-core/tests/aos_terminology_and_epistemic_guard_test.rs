use std::fs;
use std::path::{Component, Path, PathBuf};

use serde_json::{json, Value};

const JSON_SCHEMA_DRAFT_2020_12: &str = "https://json-schema.org/draft/2020-12/schema";
const SAMPLE_SHA256_A: &str =
    "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const SAMPLE_SHA256_B: &str =
    "sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
const SAMPLE_SHA256_C: &str =
    "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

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

fn load_contract_schema(root: &Path, rel_path: &str) -> Value {
    let abs = root.join(rel_path);
    let raw = fs::read_to_string(&abs)
        .unwrap_or_else(|err| panic!("falha ao ler schema normativo {}: {err}", abs.display()));
    serde_json::from_str(&raw)
        .unwrap_or_else(|err| panic!("schema {} não é JSON válido: {err}", abs.display()))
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

fn resolve_local_ref<'a>(root_schema: &'a Value, reference: &str) -> Result<&'a Value, String> {
    let Some(def_name) = reference.strip_prefix("#/$defs/") else {
        return Err(format!(
            "referência $ref não suportada pelo validador fail-closed: '{reference}'"
        ));
    };
    root_schema
        .get("$defs")
        .and_then(Value::as_object)
        .and_then(|defs| defs.get(def_name))
        .ok_or_else(|| format!("definição '$defs/{def_name}' ausente no schema"))
}

fn validate_against_schema(
    root_schema: &Value,
    node: &Value,
    instance: &Value,
    path: &str,
) -> Result<(), String> {
    let schema_obj = node
        .as_object()
        .ok_or_else(|| format!("{path}: nó de schema deve ser objeto JSON"))?;

    if let Some(reference) = schema_obj.get("$ref").and_then(Value::as_str) {
        let target = resolve_local_ref(root_schema, reference)?;
        validate_against_schema(root_schema, target, instance, path)?;
    }

    if let Some(expected_type) = schema_obj.get("type").and_then(Value::as_str) {
        let type_matches = match expected_type {
            "object" => instance.is_object(),
            "string" => instance.is_string(),
            "integer" => instance.is_i64() || instance.is_u64(),
            "boolean" => instance.is_boolean(),
            "array" => instance.is_array(),
            "null" => instance.is_null(),
            other => {
                return Err(format!(
                    "{path}: tipo '{other}' não suportado pelo validador fail-closed"
                ));
            }
        };
        if !type_matches {
            return Err(format!(
                "{path}: tipo esperado '{expected_type}', recebido {instance}"
            ));
        }
    }

    if let Some(expected_const) = schema_obj.get("const") {
        if instance != expected_const {
            return Err(format!(
                "{path}: valor esperado const {expected_const}, recebido {instance}"
            ));
        }
    }

    if let Some(enum_values) = schema_obj.get("enum").and_then(Value::as_array) {
        if !enum_values.iter().any(|candidate| candidate == instance) {
            return Err(format!(
                "{path}: valor {instance} fora do enum permitido {enum_values:?}"
            ));
        }
    }

    if let Some(s) = instance.as_str() {
        if let Some(min_len) = schema_obj.get("minLength").and_then(Value::as_u64) {
            if (s.chars().count() as u64) < min_len {
                return Err(format!(
                    "{path}: string menor que minLength={min_len}: '{s}'"
                ));
            }
        }
        if let Some(pattern) = schema_obj.get("pattern").and_then(Value::as_str) {
            if !matches_supported_pattern(pattern, s)? {
                return Err(format!(
                    "{path}: string '{s}' não satisfaz padrão '{pattern}'"
                ));
            }
        }
    }

    if let Some(num) = instance.as_i64() {
        if let Some(minimum) = schema_obj.get("minimum").and_then(Value::as_i64) {
            if num < minimum {
                return Err(format!("{path}: inteiro {num} abaixo do mínimo {minimum}"));
            }
        }
    }

    if let Some(arr) = instance.as_array() {
        if let Some(min_items) = schema_obj.get("minItems").and_then(Value::as_u64) {
            if (arr.len() as u64) < min_items {
                return Err(format!(
                    "{path}: array com {} itens abaixo de minItems={min_items}",
                    arr.len()
                ));
            }
        }
        if schema_obj.get("uniqueItems").and_then(Value::as_bool) == Some(true) {
            for i in 0..arr.len() {
                for j in (i + 1)..arr.len() {
                    if arr[i] == arr[j] {
                        return Err(format!("{path}: array contém item duplicado {}", arr[i]));
                    }
                }
            }
        }
        if let Some(item_schema) = schema_obj.get("items") {
            for (idx, item) in arr.iter().enumerate() {
                let item_path = format!("{path}[{idx}]");
                validate_against_schema(root_schema, item_schema, item, &item_path)?;
            }
        }
        if let Some(contains_schema) = schema_obj.get("contains") {
            let has_match = arr.iter().enumerate().any(|(idx, item)| {
                let item_path = format!("{path}[{idx}]");
                validate_against_schema(root_schema, contains_schema, item, &item_path).is_ok()
            });
            if !has_match {
                return Err(format!(
                    "{path}: array não contém nenhum elemento que satisfaça 'contains'"
                ));
            }
        }
    }

    if let Some(obj) = instance.as_object() {
        if let Some(required) = schema_obj.get("required").and_then(Value::as_array) {
            for req in required {
                let key = req
                    .as_str()
                    .ok_or_else(|| format!("{path}: entrada em 'required' deve ser string"))?;
                if !obj.contains_key(key) {
                    return Err(format!("{path}: campo obrigatório '{key}' ausente"));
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
                let known = props.is_some_and(|p| p.contains_key(key));
                if !known {
                    return Err(format!(
                        "{path}: campo desconhecido '{key}' rejeitado (additionalProperties: false)"
                    ));
                }
            }
        }

        if let Some(props) = props {
            for (key, prop_schema) in props {
                if let Some(val) = obj.get(key) {
                    let child_path = format!("{path}.{key}");
                    validate_against_schema(root_schema, prop_schema, val, &child_path)?;
                }
            }
        }
    }

    if let Some(one_of) = schema_obj.get("oneOf").and_then(Value::as_array) {
        let mut matches = 0usize;
        let mut errors = Vec::new();
        for branch in one_of {
            match validate_against_schema(root_schema, branch, instance, path) {
                Ok(()) => matches += 1,
                Err(err) => errors.push(err),
            }
        }
        if matches != 1 {
            return Err(format!(
                "{path}: oneOf exige exatamente 1 ramo válido, obteve {matches} (erros: {errors:?})"
            ));
        }
    }

    if let Some(all_of) = schema_obj.get("allOf").and_then(Value::as_array) {
        for sub in all_of {
            validate_against_schema(root_schema, sub, instance, path)?;
        }
    }

    if let Some(if_schema) = schema_obj.get("if") {
        if validate_against_schema(root_schema, if_schema, instance, path).is_ok() {
            if let Some(then_schema) = schema_obj.get("then") {
                validate_against_schema(root_schema, then_schema, instance, path)?;
            }
        }
    }

    Ok(())
}

fn assert_schema_is_closed_draft_2020_12(schema: &Value, name: &str) {
    assert_eq!(
        schema.get("$schema").and_then(Value::as_str),
        Some(JSON_SCHEMA_DRAFT_2020_12),
        "{name} deve declarar JSON Schema Draft 2020-12"
    );
    assert_eq!(
        schema.get("additionalProperties").and_then(Value::as_bool),
        Some(false),
        "{name} deve ser fechado na raiz (additionalProperties: false)"
    );
    if let Some(defs) = schema.get("$defs").and_then(Value::as_object) {
        for (def_name, def_schema) in defs {
            if def_schema.get("type").and_then(Value::as_str) == Some("object") {
                assert_eq!(
                    def_schema
                        .get("additionalProperties")
                        .and_then(Value::as_bool),
                    Some(false),
                    "{name}::$defs.{def_name} deve ser fechado (additionalProperties: false)"
                );
            }
        }
    }
}

fn valid_aos_hw_001_payload() -> Value {
    json!({
        "schema_version": "aos.hw.inventory.v1",
        "contract_id": "AOS-HW-001",
        "hardware_profile": "AOS-HW-REF-001",
        "substrate": "ARKHE-OS / LINUX-KERNEL-SUBSTRATE",
        "hardware_inventory_id": "hw-inv-g1-0001",
        "observed_at_monotonic_ns": 1_000_000_u64,
        "architecture": "x86-64",
        "firmware": {
            "type": "UEFI",
            "uefi_version": "2.10",
            "secure_boot_enabled": true,
            "secure_boot_mode": "USER_MODE",
            "pk_fingerprint": SAMPLE_SHA256_A
        },
        "tpm": {
            "present": true,
            "spec_version": "2.0",
            "pcr_banks": ["SHA-256", "SHA-384"],
            "ek_cert_digest": SAMPLE_SHA256_B
        },
        "iommu": {
            "enabled": true,
            "technology": "VT-d",
            "dma_remapping_active": true,
            "interrupt_remapping_active": true
        },
        "storage_encryption": {
            "format": "LUKS2",
            "cipher": "aes-xts-plain64",
            "key_size_bits": 512,
            "pbkdf": "argon2id",
            "tpm_sealed": true
        },
        "resources": {
            "cpu_cores": 8,
            "memory_mib": 16384,
            "storage_gib": 512
        },
        "compliance_verdict": "COMPLIANT",
        "evidence_digest": SAMPLE_SHA256_C
    })
}

fn valid_aos_boot_001_allow_payload() -> Value {
    json!({
        "schema_version": "aos.boot.verification.v1",
        "contract_id": "AOS-BOOT-001",
        "hardware_profile": "AOS-HW-REF-001",
        "hardware_inventory_id": "hw-inv-g1-0001",
        "boot_session_id": "boot-g2-0001",
        "evaluated_at_monotonic_ns": 2_000_000_u64,
        "source_os_state": "BOOT_VALIDATING",
        "target_os_state": "KERNEL_INITIALIZING",
        "boot_decision": "ALLOW_KERNEL_INIT",
        "allow_fallback_boot": false,
        "checks": {
            "uefi_secure_boot_verified": true,
            "tpm_2_0_measured_boot_verified": true,
            "iommu_vtd_verified": true,
            "luks2_volume_verified": true,
            "kernel_image_verified": true,
            "initramfs_verified": true
        },
        "measured_digests": {
            "kernel_digest": SAMPLE_SHA256_A,
            "initramfs_digest": SAMPLE_SHA256_B,
            "pcr_quote_digest": SAMPLE_SHA256_C
        },
        "block_code": null,
        "block_reason": null,
        "evidence_digest": SAMPLE_SHA256_C
    })
}

fn valid_aos_boot_001_blocked_payload() -> Value {
    json!({
        "schema_version": "aos.boot.verification.v1",
        "contract_id": "AOS-BOOT-001",
        "hardware_profile": "AOS-HW-REF-001",
        "hardware_inventory_id": "hw-inv-g1-0001",
        "boot_session_id": "boot-g2-0002",
        "evaluated_at_monotonic_ns": 2_500_000_u64,
        "source_os_state": "BOOT_VALIDATING",
        "target_os_state": "BOOT_BLOCKED",
        "boot_decision": "BOOT_BLOCKED",
        "allow_fallback_boot": false,
        "checks": {
            "uefi_secure_boot_verified": false,
            "tpm_2_0_measured_boot_verified": true,
            "iommu_vtd_verified": true,
            "luks2_volume_verified": true,
            "kernel_image_verified": false,
            "initramfs_verified": false
        },
        "measured_digests": {
            "kernel_digest": null,
            "initramfs_digest": null,
            "pcr_quote_digest": SAMPLE_SHA256_C
        },
        "block_code": "SECURE_BOOT_DISABLED",
        "block_reason": "UEFI Secure Boot desabilitado na plataforma de referência AOS-HW-REF-001",
        "evidence_digest": SAMPLE_SHA256_B
    })
}

#[test]
fn test_aos_hw_001_and_boot_001_fail_closed_contracts() {
    let root = repo_root();
    let hw_schema = load_contract_schema(&root, "docs/contracts/AOS-HW-001.schema.json");
    let boot_schema = load_contract_schema(&root, "docs/contracts/AOS-BOOT-001.schema.json");

    assert_schema_is_closed_draft_2020_12(&hw_schema, "AOS-HW-001.schema.json");
    assert_schema_is_closed_draft_2020_12(&boot_schema, "AOS-BOOT-001.schema.json");

    let baseline = fs::read_to_string(root.join("docs/ARKHE-OS-V0.1-BASELINE.md"))
        .expect("baseline normativo deve existir");
    assert!(
        baseline.contains("docs/contracts/AOS-HW-001.schema.json"),
        "baseline deve referenciar docs/contracts/AOS-HW-001.schema.json"
    );
    assert!(
        baseline.contains("docs/contracts/AOS-BOOT-001.schema.json"),
        "baseline deve referenciar docs/contracts/AOS-BOOT-001.schema.json"
    );

    // 1. Casos positivos canônicos (AOS-HW-001 e AOS-BOOT-001).
    let valid_hw = valid_aos_hw_001_payload();
    validate_against_schema(&hw_schema, &hw_schema, &valid_hw, "$")
        .expect("payload canônico AOS-HW-REF-001 deve ser aceito por AOS-HW-001.schema.json");

    let valid_boot_allow = valid_aos_boot_001_allow_payload();
    validate_against_schema(&boot_schema, &boot_schema, &valid_boot_allow, "$")
        .expect("payload canônico ALLOW_KERNEL_INIT deve ser aceito por AOS-BOOT-001.schema.json");

    let valid_boot_blocked = valid_aos_boot_001_blocked_payload();
    validate_against_schema(&boot_schema, &boot_schema, &valid_boot_blocked, "$")
        .expect("payload canônico BOOT_BLOCKED deve ser aceito por AOS-BOOT-001.schema.json");

    // 2. Casos negativos fail-closed para AOS-HW-001 (AOS-HW-REF-001).
    let hw_negative_cases: Vec<(&str, Value)> = vec![
        ("campo desconhecido na raiz", {
            let mut v = valid_hw.clone();
            v["rogue_field"] = json!(true);
            v
        }),
        ("campo desconhecido em subobjeto firmware", {
            let mut v = valid_hw.clone();
            v["firmware"]["legacy_fallback"] = json!(true);
            v
        }),
        ("arquitetura fora de x86-64", {
            let mut v = valid_hw.clone();
            v["architecture"] = json!("aarch64");
            v
        }),
        ("firmware fora de UEFI", {
            let mut v = valid_hw.clone();
            v["firmware"]["type"] = json!("BIOS");
            v
        }),
        ("Secure Boot desabilitado", {
            let mut v = valid_hw.clone();
            v["firmware"]["secure_boot_enabled"] = json!(false);
            v
        }),
        ("TPM 2.0 ausente", {
            let mut v = valid_hw.clone();
            v["tpm"]["present"] = json!(false);
            v
        }),
        ("versão TPM diferente de 2.0", {
            let mut v = valid_hw.clone();
            v["tpm"]["spec_version"] = json!("1.2");
            v
        }),
        ("banco PCR sem SHA-256", {
            let mut v = valid_hw.clone();
            v["tpm"]["pcr_banks"] = json!(["SHA-384"]);
            v
        }),
        ("IOMMU desabilitado", {
            let mut v = valid_hw.clone();
            v["iommu"]["enabled"] = json!(false);
            v
        }),
        ("IOMMU fora de VT-d", {
            let mut v = valid_hw.clone();
            v["iommu"]["technology"] = json!("AMD-Vi");
            v
        }),
        ("criptografia de disco fora de LUKS2", {
            let mut v = valid_hw.clone();
            v["storage_encryption"]["format"] = json!("LUKS1");
            v
        }),
        ("LUKS2 sem selagem no TPM 2.0", {
            let mut v = valid_hw.clone();
            v["storage_encryption"]["tpm_sealed"] = json!(false);
            v
        }),
    ];

    for (label, payload) in hw_negative_cases {
        validate_against_schema(&hw_schema, &hw_schema, &payload, "$")
            .expect_err(&format!("AOS-HW-001 deve rejeitar fail-closed: {label}"));
    }

    // 3. Casos negativos fail-closed para AOS-BOOT-001 (BOOT_BLOCKED).
    let boot_negative_cases: Vec<(&str, Value)> = vec![
        ("campo desconhecido na raiz", {
            let mut v = valid_boot_allow.clone();
            v["bypass_flag"] = json!(true);
            v
        }),
        ("allow_fallback_boot habilitado", {
            let mut v = valid_boot_blocked.clone();
            v["allow_fallback_boot"] = json!(true);
            v
        }),
        ("ALLOW_KERNEL_INIT com Secure Boot não verificado", {
            let mut v = valid_boot_allow.clone();
            v["checks"]["uefi_secure_boot_verified"] = json!(false);
            v
        }),
        ("ALLOW_KERNEL_INIT com TPM 2.0 não verificado", {
            let mut v = valid_boot_allow.clone();
            v["checks"]["tpm_2_0_measured_boot_verified"] = json!(false);
            v
        }),
        ("ALLOW_KERNEL_INIT com IOMMU VT-d não verificado", {
            let mut v = valid_boot_allow.clone();
            v["checks"]["iommu_vtd_verified"] = json!(false);
            v
        }),
        ("ALLOW_KERNEL_INIT com LUKS2 não verificado", {
            let mut v = valid_boot_allow.clone();
            v["checks"]["luks2_volume_verified"] = json!(false);
            v
        }),
        ("ALLOW_KERNEL_INIT sem digest medido do kernel", {
            let mut v = valid_boot_allow.clone();
            v["measured_digests"]["kernel_digest"] = json!(null);
            v
        }),
        ("BOOT_BLOCKED sem block_code", {
            let mut v = valid_boot_blocked.clone();
            v["block_code"] = json!(null);
            v
        }),
        ("BOOT_BLOCKED sem block_reason", {
            let mut v = valid_boot_blocked.clone();
            v["block_reason"] = json!(null);
            v
        }),
        ("BOOT_BLOCKED tentando avançar para KERNEL_INITIALIZING", {
            let mut v = valid_boot_blocked.clone();
            v["target_os_state"] = json!("KERNEL_INITIALIZING");
            v
        }),
        ("transição direta proibida para OPERATIONAL", {
            let mut v = valid_boot_allow.clone();
            v["target_os_state"] = json!("OPERATIONAL");
            v
        }),
        (
            "tentativa de saída a partir do estado terminal BOOT_BLOCKED",
            {
                let mut v = valid_boot_allow.clone();
                v["source_os_state"] = json!("BOOT_BLOCKED");
                v
            },
        ),
    ];

    for (label, payload) in boot_negative_cases {
        validate_against_schema(&boot_schema, &boot_schema, &payload, "$")
            .expect_err(&format!("AOS-BOOT-001 deve rejeitar fail-closed: {label}"));
    }
}
