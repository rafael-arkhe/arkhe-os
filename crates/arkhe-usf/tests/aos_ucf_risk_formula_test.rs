//! Testes normativos e exaustivos da fórmula determinística `R0–R4` do UCF
//! (`docs/contracts/AOS-UCF-RISK-CLASSIFICATION-v0.1.schema.json`).
//!
//! Valida:
//! 1. Integridade do JSON Schema Draft 2020-12 fechado (`additionalProperties: false`,
//!    paridade entre `$defs/riskProfile` e `x-risk-formula`);
//! 2. Derivação determinística exaustiva sobre todo o produto cartesiano das 6 dimensões
//!    escalares (`8 × 8 × 5 × 5 × 5 × 6 = 48.000` combinações) e sobre todos os `63`
//!    subconjuntos não vazios de `evidence_requirement`;
//! 3. Monotonicidade estrita passo a passo em todas as 7 dimensões;
//! 4. Comportamento *fail-closed* para `reversibility = UNKNOWN` (`R4`), campos ausentes,
//!    campos desconhecidos, valores fora do enum, arrays vazios/duplicados e tentativas de
//!    rebaixamento de `derived_risk_class`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use arkhe_usf::schemas::JSON_SCHEMA_DRAFT_2020_12;
use serde_json::{json, Value};

const RISK_SCHEMA_REL_PATH: &str =
    "../../docs/contracts/AOS-UCF-RISK-CLASSIFICATION-v0.1.schema.json";

const RISK_PROFILE_DIMENSIONS: [&str; 7] = [
    "operation_type",
    "resource_class",
    "exposure",
    "impact",
    "reversibility",
    "authority_required",
    "evidence_requirement",
];

const SCALAR_DIMENSIONS: [&str; 6] = [
    "operation_type",
    "resource_class",
    "exposure",
    "impact",
    "reversibility",
    "authority_required",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum RiskClass {
    R0 = 0,
    R1 = 1,
    R2 = 2,
    R3 = 3,
    R4 = 4,
}

impl RiskClass {
    fn from_str_strict(raw: &str) -> Result<Self, String> {
        match raw {
            "R0" => Ok(Self::R0),
            "R1" => Ok(Self::R1),
            "R2" => Ok(Self::R2),
            "R3" => Ok(Self::R3),
            "R4" => Ok(Self::R4),
            other => Err(format!(
                "classe de risco desconhecida '{other}' rejeitada (fail-closed)"
            )),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::R0 => "R0",
            Self::R1 => "R1",
            Self::R2 => "R2",
            Self::R3 => "R3",
            Self::R4 => "R4",
        }
    }
}

#[derive(Debug, Clone)]
struct EscalationRule {
    rule_id: String,
    min_dimension_values: BTreeMap<String, String>,
    floor_class: RiskClass,
}

#[derive(Debug, Clone)]
struct RiskFormulaSpec {
    dimension_orders: BTreeMap<String, Vec<String>>,
    dimension_ranks: BTreeMap<String, BTreeMap<String, usize>>,
    dimension_floors: BTreeMap<String, BTreeMap<String, RiskClass>>,
    escalation_rules: Vec<EscalationRule>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DerivationOutput {
    derived_risk_class: RiskClass,
    triggered_rules: Vec<String>,
}

fn load_risk_schema() -> Value {
    let schema_path = Path::new(env!("CARGO_MANIFEST_DIR")).join(RISK_SCHEMA_REL_PATH);
    let raw = fs::read_to_string(&schema_path).unwrap_or_else(|err| {
        panic!(
            "falha ao ler schema normativo AOS-UCF-RISK-CLASSIFICATION-v0.1 em '{}': {err}",
            schema_path.display()
        )
    });
    serde_json::from_str(&raw).unwrap_or_else(|err| {
        panic!(
            "schema normativo AOS-UCF-RISK-CLASSIFICATION-v0.1 em '{}' não é JSON válido: {err}",
            schema_path.display()
        )
    })
}

fn parse_formula_from_schema(schema: &Value) -> Result<RiskFormulaSpec, String> {
    let formula = schema
        .get("x-risk-formula")
        .and_then(Value::as_object)
        .ok_or_else(|| "seção normativa x-risk-formula ausente no schema".to_string())?;

    let orders_obj = formula
        .get("dimension_orders")
        .and_then(Value::as_object)
        .ok_or_else(|| "x-risk-formula.dimension_orders ausente".to_string())?;
    let floors_obj = formula
        .get("dimension_floors")
        .and_then(Value::as_object)
        .ok_or_else(|| "x-risk-formula.dimension_floors ausente".to_string())?;

    let mut dimension_orders = BTreeMap::new();
    let mut dimension_ranks = BTreeMap::new();
    let mut dimension_floors = BTreeMap::new();

    for dim in RISK_PROFILE_DIMENSIONS {
        let order_arr = orders_obj
            .get(dim)
            .and_then(Value::as_array)
            .ok_or_else(|| format!("dimension_orders.{dim} ausente"))?;
        let mut ordered_values = Vec::with_capacity(order_arr.len());
        let mut rank_map = BTreeMap::new();
        for (idx, item) in order_arr.iter().enumerate() {
            let val = item
                .as_str()
                .ok_or_else(|| format!("valor não-string em dimension_orders.{dim}[{idx}]"))?;
            if rank_map.insert(val.to_string(), idx).is_some() {
                return Err(format!("valor duplicado '{val}' em dimension_orders.{dim}"));
            }
            ordered_values.push(val.to_string());
        }

        let floor_obj = floors_obj
            .get(dim)
            .and_then(Value::as_object)
            .ok_or_else(|| format!("dimension_floors.{dim} ausente"))?;
        let mut floor_map = BTreeMap::new();
        for (val, class_val) in floor_obj {
            if !rank_map.contains_key(val) {
                return Err(format!(
                    "dimension_floors.{dim} declara valor '{val}' ausente em dimension_orders"
                ));
            }
            let class_str = class_val
                .as_str()
                .ok_or_else(|| format!("piso não-string em dimension_floors.{dim}.{val}"))?;
            let risk_class = RiskClass::from_str_strict(class_str)?;
            floor_map.insert(val.clone(), risk_class);
        }

        if floor_map.len() != ordered_values.len() {
            return Err(format!(
                "paridade violada em '{dim}': {} valores em dimension_orders vs {} pisos em dimension_floors",
                ordered_values.len(),
                floor_map.len()
            ));
        }

        dimension_orders.insert(dim.to_string(), ordered_values);
        dimension_ranks.insert(dim.to_string(), rank_map);
        dimension_floors.insert(dim.to_string(), floor_map);
    }

    let rules_arr = formula
        .get("escalation_rules")
        .and_then(Value::as_array)
        .ok_or_else(|| "x-risk-formula.escalation_rules ausente".to_string())?;
    let mut escalation_rules = Vec::with_capacity(rules_arr.len());
    for (idx, rule_val) in rules_arr.iter().enumerate() {
        let rule_obj = rule_val
            .as_object()
            .ok_or_else(|| format!("escalation_rules[{idx}] deve ser objeto"))?;
        let rule_id = rule_obj
            .get("rule_id")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("escalation_rules[{idx}].rule_id ausente"))?
            .to_string();
        let floor_str = rule_obj
            .get("floor_class")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("escalation_rules[{idx}].floor_class ausente"))?;
        let floor_class = RiskClass::from_str_strict(floor_str)?;
        let min_dims_obj = rule_obj
            .get("min_dimension_values")
            .and_then(Value::as_object)
            .ok_or_else(|| format!("escalation_rules[{idx}].min_dimension_values ausente"))?;
        let mut min_dimension_values = BTreeMap::new();
        for (dim, threshold_val) in min_dims_obj {
            let threshold = threshold_val.as_str().ok_or_else(|| {
                format!("escalation_rules[{idx}].min_dimension_values.{dim} não é string")
            })?;
            let valid_dim = dimension_ranks
                .get(dim)
                .ok_or_else(|| format!("dimensão desconhecida '{dim}' em regra '{rule_id}'"))?;
            if !valid_dim.contains_key(threshold) {
                return Err(format!(
                    "limiar desconhecido '{threshold}' para dimensão '{dim}' em regra '{rule_id}'"
                ));
            }
            min_dimension_values.insert(dim.clone(), threshold.to_string());
        }
        escalation_rules.push(EscalationRule {
            rule_id,
            min_dimension_values,
            floor_class,
        });
    }

    Ok(RiskFormulaSpec {
        dimension_orders,
        dimension_ranks,
        dimension_floors,
        escalation_rules,
    })
}

fn is_valid_identifier(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 128
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

/// Valida estruturalmente um `risk_profile` (fail-closed) e deriva a classe `R0–R4`
/// exclusivamente a partir da tabela normativa carregada do schema.
fn derive_risk_class_fail_closed(
    spec: &RiskFormulaSpec,
    risk_profile: &Value,
) -> Result<DerivationOutput, String> {
    let obj = risk_profile
        .as_object()
        .ok_or_else(|| "risk_profile deve ser um objeto JSON".to_string())?;

    let allowed_keys: BTreeSet<&str> = ["risk_profile_id"]
        .into_iter()
        .chain(RISK_PROFILE_DIMENSIONS)
        .collect();
    for key in obj.keys() {
        if !allowed_keys.contains(key.as_str()) {
            return Err(format!(
                "campo desconhecido '{key}' em risk_profile rejeitado por additionalProperties: false"
            ));
        }
    }

    let profile_id = obj
        .get("risk_profile_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "campo obrigatório ausente ou inválido: 'risk_profile_id'".to_string())?;
    if !is_valid_identifier(profile_id) {
        return Err(format!(
            "risk_profile_id inválido '{profile_id}' rejeitado (fail-closed)"
        ));
    }

    let mut derived = RiskClass::R0;
    let mut scalar_values: BTreeMap<&str, &str> = BTreeMap::new();

    for dim in SCALAR_DIMENSIONS {
        let val = obj
            .get(dim)
            .and_then(Value::as_str)
            .ok_or_else(|| format!("campo obrigatório ausente ou não-string: '{dim}'"))?;
        let floor = spec
            .dimension_floors
            .get(dim)
            .and_then(|map| map.get(val))
            .copied()
            .ok_or_else(|| {
                format!("valor desconhecido '{val}' para dimensão '{dim}' rejeitado (fail-closed)")
            })?;
        derived = derived.max(floor);
        scalar_values.insert(dim, val);
    }

    let evidence_arr = obj
        .get("evidence_requirement")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            "campo obrigatório ausente ou não-array: 'evidence_requirement'".to_string()
        })?;
    if evidence_arr.is_empty() {
        return Err(
            "evidence_requirement vazio rejeitado por minItems: 1 (fail-closed)".to_string(),
        );
    }
    let evidence_floors = spec
        .dimension_floors
        .get("evidence_requirement")
        .ok_or_else(|| "tabela evidence_requirement ausente".to_string())?;
    let mut seen_evidence = BTreeSet::new();
    for (idx, item) in evidence_arr.iter().enumerate() {
        let ev = item
            .as_str()
            .ok_or_else(|| format!("evidence_requirement[{idx}] deve ser string (fail-closed)"))?;
        if !seen_evidence.insert(ev) {
            return Err(format!(
                "item duplicado '{ev}' em evidence_requirement rejeitado por uniqueItems: true"
            ));
        }
        let floor = evidence_floors.get(ev).copied().ok_or_else(|| {
            format!("valor desconhecido '{ev}' em evidence_requirement rejeitado (fail-closed)")
        })?;
        derived = derived.max(floor);
    }

    let mut triggered_rules = Vec::new();
    for rule in &spec.escalation_rules {
        let mut all_satisfied = true;
        for (dim, min_val) in &rule.min_dimension_values {
            let actual = scalar_values
                .get(dim.as_str())
                .ok_or_else(|| format!("dimensão '{dim}' ausente na avaliação da regra"))?;
            let ranks = spec
                .dimension_ranks
                .get(dim)
                .ok_or_else(|| format!("ordem ausente para dimensão '{dim}'"))?;
            let actual_rank = ranks[&(*actual).to_string()];
            let min_rank = ranks[min_val];
            if actual_rank < min_rank {
                all_satisfied = false;
                break;
            }
        }
        if all_satisfied {
            derived = derived.max(rule.floor_class);
            triggered_rules.push(rule.rule_id.clone());
        }
    }

    Ok(DerivationOutput {
        derived_risk_class: derived,
        triggered_rules,
    })
}

/// Valida um envelope completo `AOS-UCF-RISK-CLASSIFICATION-v0.1` contra o schema fechado
/// e exige igualdade exata entre `derived_risk_class`/`triggered_rules` declarados e derivados.
fn validate_classification_payload_fail_closed(
    spec: &RiskFormulaSpec,
    payload: &Value,
) -> Result<DerivationOutput, String> {
    let obj = payload
        .as_object()
        .ok_or_else(|| "payload deve ser um objeto JSON".to_string())?;

    let allowed_root: BTreeSet<&str> = [
        "schema_version",
        "contract_id",
        "formula_id",
        "risk_profile",
        "derived_risk_class",
        "triggered_rules",
    ]
    .into_iter()
    .collect();
    for key in obj.keys() {
        if !allowed_root.contains(key.as_str()) {
            return Err(format!(
                "campo desconhecido '{key}' na raiz rejeitado por additionalProperties: false"
            ));
        }
    }

    if obj.get("schema_version").and_then(Value::as_str) != Some("aos.ucf.risk-classification.v0.1")
    {
        return Err("schema_version inválido ou ausente".to_string());
    }
    if obj.get("contract_id").and_then(Value::as_str) != Some("AOS-UCF-RISK-CLASSIFICATION-v0.1") {
        return Err("contract_id inválido ou ausente".to_string());
    }
    if obj.get("formula_id").and_then(Value::as_str) != Some("AOS-UCF-RISK-FORMULA-v0.1") {
        return Err("formula_id inválido ou ausente".to_string());
    }

    let risk_profile = obj
        .get("risk_profile")
        .ok_or_else(|| "campo obrigatório ausente: 'risk_profile'".to_string())?;
    let expected = derive_risk_class_fail_closed(spec, risk_profile)?;

    let declared_str = obj
        .get("derived_risk_class")
        .and_then(Value::as_str)
        .ok_or_else(|| "campo obrigatório ausente: 'derived_risk_class'".to_string())?;
    let declared_class = RiskClass::from_str_strict(declared_str)?;
    if declared_class != expected.derived_risk_class {
        return Err(format!(
            "divergência fail-closed em derived_risk_class: declarado '{}' difere do derivado '{}'",
            declared_class.as_str(),
            expected.derived_risk_class.as_str()
        ));
    }

    let triggered_arr = obj
        .get("triggered_rules")
        .and_then(Value::as_array)
        .ok_or_else(|| "campo obrigatório ausente: 'triggered_rules'".to_string())?;
    let mut declared_rules = Vec::with_capacity(triggered_arr.len());
    let mut seen = BTreeSet::new();
    for item in triggered_arr {
        let rule_id = item
            .as_str()
            .ok_or_else(|| "item não-string em triggered_rules".to_string())?;
        if !seen.insert(rule_id) {
            return Err(format!("regra duplicada '{rule_id}' em triggered_rules"));
        }
        declared_rules.push(rule_id.to_string());
    }
    if declared_rules != expected.triggered_rules {
        return Err(format!(
            "triggered_rules divergente: declarado {:?} != derivado {:?}",
            declared_rules, expected.triggered_rules
        ));
    }

    Ok(expected)
}

#[allow(clippy::too_many_arguments)]
fn build_profile(
    id: &str,
    operation_type: &str,
    resource_class: &str,
    exposure: &str,
    impact: &str,
    reversibility: &str,
    authority_required: &str,
    evidence_requirement: &[&str],
) -> Value {
    json!({
        "risk_profile_id": id,
        "operation_type": operation_type,
        "resource_class": resource_class,
        "exposure": exposure,
        "impact": impact,
        "reversibility": reversibility,
        "authority_required": authority_required,
        "evidence_requirement": evidence_requirement,
    })
}

fn wrap_payload(profile: Value, out: &DerivationOutput) -> Value {
    json!({
        "schema_version": "aos.ucf.risk-classification.v0.1",
        "contract_id": "AOS-UCF-RISK-CLASSIFICATION-v0.1",
        "formula_id": "AOS-UCF-RISK-FORMULA-v0.1",
        "risk_profile": profile,
        "derived_risk_class": out.derived_risk_class.as_str(),
        "triggered_rules": out.triggered_rules,
    })
}

#[test]
fn derives_deterministic_r0_r4_fail_closed() {
    let schema = load_risk_schema();

    // 1) Verificação do contrato JSON Schema Draft 2020-12 fechado
    assert_eq!(
        schema.get("$schema").and_then(Value::as_str),
        Some(JSON_SCHEMA_DRAFT_2020_12),
        "schema deve declarar JSON Schema Draft 2020-12"
    );
    assert_eq!(
        schema.get("additionalProperties").and_then(Value::as_bool),
        Some(false),
        "raiz do schema deve ser fechada (additionalProperties: false)"
    );
    assert_eq!(
        schema
            .pointer("/$defs/riskProfile/additionalProperties")
            .and_then(Value::as_bool),
        Some(false),
        "$defs/riskProfile deve ser fechado (additionalProperties: false)"
    );

    let required_profile_fields: BTreeSet<&str> = schema
        .pointer("/$defs/riskProfile/required")
        .and_then(Value::as_array)
        .expect("$defs/riskProfile deve declarar required")
        .iter()
        .map(|v| v.as_str().expect("required deve conter strings"))
        .collect();
    assert!(
        required_profile_fields.contains("risk_profile_id"),
        "risk_profile_id deve ser obrigatório"
    );
    for dim in RISK_PROFILE_DIMENSIONS {
        assert!(
            required_profile_fields.contains(dim),
            "dimensão obrigatória '{dim}' ausente em $defs/riskProfile.required"
        );
    }

    let spec = parse_formula_from_schema(&schema)
        .expect("x-risk-formula no schema deve compilar sem erros");

    // Paridade exata entre enums declarados em $defs/riskProfile e x-risk-formula.dimension_orders
    for dim in RISK_PROFILE_DIMENSIONS {
        let enum_pointer = if dim == "evidence_requirement" {
            "/$defs/riskProfile/properties/evidence_requirement/items/enum".to_string()
        } else {
            format!("/$defs/riskProfile/properties/{dim}/enum")
        };
        let schema_enum: Vec<String> = schema
            .pointer(&enum_pointer)
            .and_then(Value::as_array)
            .unwrap_or_else(|| panic!("enum ausente em '{enum_pointer}'"))
            .iter()
            .map(|v| v.as_str().expect("enum deve conter strings").to_string())
            .collect();
        assert_eq!(
            schema_enum, spec.dimension_orders[dim],
            "enum de '{dim}' em $defs/riskProfile deve coincidir exatamente com dimension_orders"
        );
    }

    // 2) Produto cartesiano exaustivo das 6 dimensões escalares (8*8*5*5*5*6 = 48.000 combinações)
    let ops = &spec.dimension_orders["operation_type"];
    let res = &spec.dimension_orders["resource_class"];
    let exps = &spec.dimension_orders["exposure"];
    let imps = &spec.dimension_orders["impact"];
    let revs = &spec.dimension_orders["reversibility"];
    let auths = &spec.dimension_orders["authority_required"];
    let evs = &spec.dimension_orders["evidence_requirement"];

    let total_expected = ops.len() * res.len() * exps.len() * imps.len() * revs.len() * auths.len();
    assert_eq!(
        total_expected, 48_000,
        "produto cartesiano das 6 dimensões escalares deve somar exatamente 48.000 combinações"
    );

    let mut grid = vec![RiskClass::R0; total_expected];
    let mut class_counts = [0usize; 5];
    let mut unknown_rev_count = 0usize;

    let stride_auth = 1usize;
    let stride_rev = auths.len();
    let stride_imp = revs.len() * stride_rev;
    let stride_exp = imps.len() * stride_imp;
    let stride_res = exps.len() * stride_exp;
    let stride_op = res.len() * stride_res;

    for (io, op) in ops.iter().enumerate() {
        for (ir, rc) in res.iter().enumerate() {
            for (ie, exp) in exps.iter().enumerate() {
                for (ii, imp) in imps.iter().enumerate() {
                    for (iv, rev) in revs.iter().enumerate() {
                        for (ia, auth) in auths.iter().enumerate() {
                            let profile = build_profile(
                                "ucf-exhaustive-cell",
                                op,
                                rc,
                                exp,
                                imp,
                                rev,
                                auth,
                                &["TRANSPORT"],
                            );
                            let out1 = derive_risk_class_fail_closed(&spec, &profile)
                                .expect("toda 7-tupla válida deve derivar classe R0–R4");
                            let out2 = derive_risk_class_fail_closed(&spec, &profile)
                                .expect("segunda derivação da mesma 7-tupla deve suceder");
                            assert_eq!(
                                out1, out2,
                                "fórmula deve ser estritamente determinística para toda 7-tupla"
                            );

                            if rev == "UNKNOWN" {
                                unknown_rev_count += 1;
                                assert_eq!(
                                    out1.derived_risk_class,
                                    RiskClass::R4,
                                    "fail-closed: reversibility=UNKNOWN deve sempre derivar R4"
                                );
                            }

                            let idx = io * stride_op
                                + ir * stride_res
                                + ie * stride_exp
                                + ii * stride_imp
                                + iv * stride_rev
                                + ia * stride_auth;
                            grid[idx] = out1.derived_risk_class;
                            class_counts[out1.derived_risk_class as usize] += 1;
                        }
                    }
                }
            }
        }
    }

    assert_eq!(unknown_rev_count, 9_600);
    for (rank, count) in class_counts.iter().enumerate() {
        assert!(
            *count > 0,
            "classe R{rank} deve ser alcançável no espaço válido (contagem atual = 0)"
        );
    }

    // 3) Verificação exaustiva de monotonicidade em TODAS as 6 dimensões escalares
    for io in 0..ops.len() {
        for ir in 0..res.len() {
            for ie in 0..exps.len() {
                for ii in 0..imps.len() {
                    for iv in 0..revs.len() {
                        for ia in 0..auths.len() {
                            let idx = io * stride_op
                                + ir * stride_res
                                + ie * stride_exp
                                + ii * stride_imp
                                + iv * stride_rev
                                + ia * stride_auth;
                            let curr = grid[idx];

                            if io + 1 < ops.len() {
                                assert!(
                                    grid[idx + stride_op] >= curr,
                                    "monotonicidade violada em operation_type ({} -> {})",
                                    ops[io],
                                    ops[io + 1]
                                );
                            }
                            if ir + 1 < res.len() {
                                assert!(
                                    grid[idx + stride_res] >= curr,
                                    "monotonicidade violada em resource_class ({} -> {})",
                                    res[ir],
                                    res[ir + 1]
                                );
                            }
                            if ie + 1 < exps.len() {
                                assert!(
                                    grid[idx + stride_exp] >= curr,
                                    "monotonicidade violada em exposure ({} -> {})",
                                    exps[ie],
                                    exps[ie + 1]
                                );
                            }
                            if ii + 1 < imps.len() {
                                assert!(
                                    grid[idx + stride_imp] >= curr,
                                    "monotonicidade violada em impact ({} -> {})",
                                    imps[ii],
                                    imps[ii + 1]
                                );
                            }
                            if iv + 1 < revs.len() {
                                assert!(
                                    grid[idx + stride_rev] >= curr,
                                    "monotonicidade violada em reversibility ({} -> {})",
                                    revs[iv],
                                    revs[iv + 1]
                                );
                            }
                            if ia + 1 < auths.len() {
                                assert!(
                                    grid[idx + stride_auth] >= curr,
                                    "monotonicidade violada em authority_required ({} -> {})",
                                    auths[ia],
                                    auths[ia + 1]
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    // 4) Monotonicidade exaustiva sobre todos os 2^6 - 1 = 63 subconjuntos de evidence_requirement
    let mut subset_classes = vec![RiskClass::R0; 1 << evs.len()];
    for (mask, slot) in subset_classes.iter_mut().enumerate().skip(1) {
        let chosen: Vec<&str> = evs
            .iter()
            .enumerate()
            .filter_map(|(bit, name)| ((mask & (1 << bit)) != 0).then_some(name.as_str()))
            .collect();
        let profile = build_profile(
            "ucf-evidence-subset",
            "READ",
            "PUBLIC_DATA",
            "LOCAL",
            "NONE",
            "REVERSIBLE",
            "NONE",
            &chosen,
        );
        let out = derive_risk_class_fail_closed(&spec, &profile)
            .expect("subconjunto não vazio de evidence_requirement deve ser válido");
        *slot = out.derived_risk_class;
    }
    for (mask, &base_class) in subset_classes.iter().enumerate().skip(1) {
        for (bit, ev_name) in evs.iter().enumerate() {
            if (mask & (1 << bit)) == 0 {
                let superset = mask | (1 << bit);
                assert!(
                    subset_classes[superset] >= base_class,
                    "monotonicidade violada ao adicionar evidência '{ev_name}' (mask={mask} -> {superset})"
                );
            }
        }
    }

    // 5) Casos canônicos R0..R4 e regras de escalonamento cruzado UCF-RISK-ESC-01..03
    let canonical_cases = [
        (
            build_profile(
                "rp-r0-public-rpc-read",
                "READ",
                "PUBLIC_DATA",
                "PUBLIC",
                "NONE",
                "REVERSIBLE",
                "NONE",
                &["TRANSPORT"],
            ),
            RiskClass::R0,
            vec![],
        ),
        (
            build_profile(
                "rp-r1-private-notify",
                "PUBLISH",
                "PRIVATE_DATA",
                "PRIVATE_NETWORK",
                "LIMITED",
                "REVERSIBLE",
                "READ_CAPABILITY",
                &["TRANSPORT", "IDENTITY"],
            ),
            RiskClass::R1,
            vec![],
        ),
        (
            build_profile(
                "rp-r2-local-reversible-write",
                "WRITE",
                "STORAGE",
                "LOCAL",
                "MATERIAL",
                "COMPENSATABLE",
                "WRITE_CAPABILITY",
                &["TRANSPORT", "IDENTITY", "INTENT"],
            ),
            RiskClass::R2,
            vec![],
        ),
        (
            build_profile(
                "rp-r3-esc01-federated-write",
                "WRITE",
                "STORAGE",
                "FEDERATED",
                "LIMITED",
                "REVERSIBLE",
                "WRITE_CAPABILITY",
                &["TRANSPORT", "IDENTITY", "INTENT"],
            ),
            RiskClass::R3,
            vec!["UCF-RISK-ESC-01".to_string()],
        ),
        (
            build_profile(
                "rp-r4-esc02-financial-transfer-partial",
                "TRANSFER",
                "FINANCIAL",
                "PRIVATE_NETWORK",
                "MATERIAL",
                "PARTIALLY_REVERSIBLE",
                "HUMAN_APPROVAL",
                &["TRANSPORT", "IDENTITY", "INTENT", "EXECUTION", "OUTCOME"],
            ),
            RiskClass::R4,
            vec!["UCF-RISK-ESC-02".to_string()],
        ),
        (
            build_profile(
                "rp-r4-esc03-cross-domain-high",
                "READ",
                "PRIVATE_DATA",
                "CROSS_DOMAIN",
                "HIGH",
                "REVERSIBLE",
                "READ_CAPABILITY",
                &["TRANSPORT", "IDENTITY"],
            ),
            RiskClass::R4,
            vec!["UCF-RISK-ESC-03".to_string()],
        ),
    ];

    for (profile, expected_class, expected_rules) in canonical_cases {
        let out = derive_risk_class_fail_closed(&spec, &profile)
            .expect("perfil canônico deve derivar sem erro");
        assert_eq!(out.derived_risk_class, expected_class);
        assert_eq!(out.triggered_rules, expected_rules);

        let payload = wrap_payload(profile, &out);
        validate_classification_payload_fail_closed(&spec, &payload)
            .expect("envelope canônico completo deve passar na validação fechada");
    }

    // 6) Vetores negativos fail-closed
    let base_profile = build_profile(
        "rp-base-r4",
        "CONTROL",
        "PHYSICAL",
        "PRIVATE_NETWORK",
        "CRITICAL",
        "IRREVERSIBLE",
        "EXTERNAL_APPROVAL",
        &[
            "TRANSPORT",
            "IDENTITY",
            "INTENT",
            "EXECUTION",
            "OUTCOME",
            "INDEPENDENT_VERIFICATION",
        ],
    );
    let base_out = derive_risk_class_fail_closed(&spec, &base_profile)
        .expect("perfil base R4 deve derivar com sucesso");
    assert_eq!(base_out.derived_risk_class, RiskClass::R4);

    // 6a) Omissão individual de cada campo obrigatório em risk_profile
    for field in ["risk_profile_id"]
        .into_iter()
        .chain(RISK_PROFILE_DIMENSIONS)
    {
        let mut mutated = base_profile.clone();
        mutated.as_object_mut().unwrap().remove(field);
        let err = derive_risk_class_fail_closed(&spec, &mutated)
            .expect_err(&format!("omissão de '{field}' deve falhar fechada"));
        assert!(
            err.contains(field),
            "erro deve citar campo ausente '{field}', recebido: {err}"
        );
    }

    // 6b) Valor fora do enum em cada dimensão escalar
    for dim in SCALAR_DIMENSIONS {
        let mut mutated = base_profile.clone();
        mutated[dim] = json!("UNSPECIFIED_VALUE");
        let err = derive_risk_class_fail_closed(&spec, &mutated).expect_err(&format!(
            "valor desconhecido em '{dim}' deve falhar fechado"
        ));
        assert!(err.contains("UNSPECIFIED_VALUE"));
    }

    // 6c) evidence_requirement vazio, duplicado ou desconhecido
    let mut empty_ev = base_profile.clone();
    empty_ev["evidence_requirement"] = json!([]);
    assert!(
        derive_risk_class_fail_closed(&spec, &empty_ev).is_err(),
        "evidence_requirement vazio deve ser rejeitado"
    );

    let mut dup_ev = base_profile.clone();
    dup_ev["evidence_requirement"] = json!(["TRANSPORT", "TRANSPORT"]);
    assert!(
        derive_risk_class_fail_closed(&spec, &dup_ev).is_err(),
        "evidence_requirement duplicado deve ser rejeitado"
    );

    let mut unknown_ev = base_profile.clone();
    unknown_ev["evidence_requirement"] = json!(["TRANSPORT", "SELF_ATTESTATION"]);
    assert!(
        derive_risk_class_fail_closed(&spec, &unknown_ev).is_err(),
        "evidence_requirement desconhecido deve ser rejeitado"
    );

    // 6d) Campo desconhecido em risk_profile e na raiz (additionalProperties: false)
    let mut extra_profile_field = base_profile.clone();
    extra_profile_field["override_risk_class"] = json!("R0");
    assert!(
        derive_risk_class_fail_closed(&spec, &extra_profile_field).is_err(),
        "campo extra em risk_profile deve ser rejeitado"
    );

    let mut extra_root_field = wrap_payload(base_profile.clone(), &base_out);
    extra_root_field["bypass_formula"] = json!(true);
    assert!(
        validate_classification_payload_fail_closed(&spec, &extra_root_field).is_err(),
        "campo extra na raiz do payload deve ser rejeitado"
    );

    // 6e) Tentativa de rebaixamento (downgrade) de derived_risk_class (R4 -> R1)
    let mut downgraded = wrap_payload(base_profile, &base_out);
    downgraded["derived_risk_class"] = json!("R1");
    let err = validate_classification_payload_fail_closed(&spec, &downgraded)
        .expect_err("rebaixamento de derived_risk_class deve ser rejeitado fail-closed");
    assert!(
        err.contains("divergência fail-closed"),
        "erro deve sinalizar divergência fail-closed, recebido: {err}"
    );
}
