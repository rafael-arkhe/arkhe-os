//! Testes de consumidor para a derivação determinística de risco `R0–R4` e os 4 contratos
//! críticos de fronteira UCF em composição estrita com `AOS-AUTH-001`, `AOS-EFFECT-001` e
//! `AOS-RECOVERY-001`:
//! - `docs/contracts/AOS-UCF-RISK-CLASSIFICATION-v0.1.schema.json`
//! - `docs/contracts/AOS-IDENTITY-BINDING-001.schema.json` (`UCF-M04`)
//! - `docs/contracts/AOS-CAUSALITY-001.schema.json` (`UCF-M07`)
//! - `docs/contracts/AOS-INTENT-001.schema.json` (`UCF-M17`)
//! - `docs/contracts/AOS-EGRESS-001.schema.json` (`UCF-M11`/`UCF-M14`)

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use arkhe_usf::canonical::canonical_json_digest_bytes;
use arkhe_usf::schemas::JSON_SCHEMA_DRAFT_2020_12;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const RISK_SCHEMA_REL_PATH: &str =
    "../../docs/contracts/AOS-UCF-RISK-CLASSIFICATION-v0.1.schema.json";
const IDENTITY_SCHEMA_REL_PATH: &str = "../../docs/contracts/AOS-IDENTITY-BINDING-001.schema.json";
const CAUSALITY_SCHEMA_REL_PATH: &str = "../../docs/contracts/AOS-CAUSALITY-001.schema.json";
const INTENT_SCHEMA_REL_PATH: &str = "../../docs/contracts/AOS-INTENT-001.schema.json";
const EGRESS_SCHEMA_REL_PATH: &str = "../../docs/contracts/AOS-EGRESS-001.schema.json";
const NET_SCHEMA_REL_PATH: &str = "../../docs/contracts/AOS-NET-001.schema.json";
const NET_CONTAINMENT_SCHEMA_REL_PATH: &str =
    "../../docs/contracts/AOS-NET-CONTAINMENT-001.schema.json";
const EVENT_SCHEMA_REL_PATH: &str = "../../docs/contracts/AOS-EVENT-001.schema.json";
const PROVENANCE_SCHEMA_REL_PATH: &str = "../../docs/contracts/AOS-PROVENANCE-001.schema.json";
const COMMUNICATION_SCHEMA_REL_PATH: &str =
    "../../docs/contracts/AOS-COMMUNICATION-001.schema.json";
const RESOURCE_SCHEMA_REL_PATH: &str = "../../docs/contracts/AOS-RESOURCE-001.schema.json";

const CORE_AUTH_SCHEMA_REL_PATH: &str = "../../docs/contracts/AOS-AUTH-001.schema.json";
const CORE_EFFECT_SCHEMA_REL_PATH: &str = "../../docs/contracts/AOS-EFFECT-001.schema.json";
const CORE_RECOVERY_SCHEMA_REL_PATH: &str = "../../docs/contracts/AOS-RECOVERY-001.schema.json";
const PSDL_SCHEMA_REL_PATH: &str = "../../docs/contracts/ARKHE-OS-PSDL-SCHEMA-v0.1.schema.json";
const ARBITRATION_RECORD_SCHEMA_REL_PATH: &str =
    "../../docs/contracts/ARKHE-OS-ARBITRATION-RECORD-SCHEMA-v0.1.schema.json";
const SEMANTIC_ARBITRATION_ARCH_REL_PATH: &str =
    "../../docs/contracts/ARKHE-OS-UCF-SEMANTIC-ARBITRATION-ARCHITECTURE-v1.0.json";
const ASFC_SCHEMA_REL_PATH: &str =
    "../../docs/contracts/ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json";

const CORE_AUTH_ID: &str = "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json";
const CORE_EFFECT_ID: &str = "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json";
const CORE_RECOVERY_ID: &str = "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json";
const INTENT_SCHEMA_ID: &str = "https://arkhe.computer/schemas/aos/v1/AOS-INTENT-001.schema.json";
const RISK_CLASSIFICATION_ID: &str =
    "https://arkhe.computer/schemas/aos/v1/AOS-UCF-RISK-CLASSIFICATION-v0.1.schema.json";
const PSDL_SCHEMA_ID: &str =
    "https://arkhe.computer/schemas/aos/v1/ARKHE-OS-PSDL-SCHEMA-v0.1.schema.json";
const ARBITRATION_RECORD_SCHEMA_ID: &str =
    "https://arkhe.computer/schemas/aos/v1/ARKHE-OS-ARBITRATION-RECORD-SCHEMA-v0.1.schema.json";
const ASFC_SCHEMA_ID: &str =
    "https://arkhe.computer/schemas/aos/v0.1/ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json";

const RISK_TIERS: [&str; 5] = ["R0", "R1", "R2", "R3", "R4"];

fn load_schema(rel_path: &str) -> Value {
    let full_path = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel_path);
    let raw = fs::read_to_string(&full_path).unwrap_or_else(|err| {
        panic!(
            "falha ao ler schema normativo em '{}': {err}",
            full_path.display()
        )
    });
    serde_json::from_str(&raw).unwrap_or_else(|err| {
        panic!(
            "schema normativo em '{}' não é JSON válido: {err}",
            full_path.display()
        )
    })
}

fn is_lower_hex_exact(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_prefixed_digest(s: &str, allow_blake3: bool) -> bool {
    if let Some(hex_part) = s.strip_prefix("sha256:") {
        return is_lower_hex_exact(hex_part, 64);
    }
    if allow_blake3 {
        if let Some(hex_part) = s.strip_prefix("blake3:") {
            return is_lower_hex_exact(hex_part, 64);
        }
    }
    false
}

fn is_utc_iso_z(s: &str) -> bool {
    if !s.ends_with('Z') || s.len() < 20 {
        return false;
    }
    let bytes = s.as_bytes();
    bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[10] == b'T'
        && bytes[13] == b':'
        && bytes[16] == b':'
}

fn is_ucf_identifier(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_uppercase()
        && chars.all(|c| {
            c.is_ascii_uppercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | ':' | '-')
        })
}

fn is_general_identifier(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

fn is_semver(s: &str) -> bool {
    let (core, pre) = match s.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (s, None),
    };
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3
        || parts
            .iter()
            .any(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    if let Some(p) = pre {
        if p.is_empty()
            || !p
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        {
            return false;
        }
    }
    true
}

fn is_post_2028_year_prefix(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() >= 5
        && bytes[4] == b'-'
        && bytes[..4].iter().all(u8::is_ascii_digit)
        && s[..4]
            .parse::<u32>()
            .is_ok_and(|year| (2028..=9999).contains(&year))
}

fn matches_supported_pattern(pattern: &str, value: &str) -> Result<bool, String> {
    match pattern {
        r".*\S.*" => Ok(value.chars().any(|ch| !ch.is_whitespace())),
        r"^[A-Z][A-Z0-9._:-]*$" => Ok(is_ucf_identifier(value)),
        r"^[A-Za-z0-9._:-]+$" => Ok(is_general_identifier(value)),
        r"^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$" => Ok(is_semver(value)),
        r"^sha256:[0-9a-f]{64}$" => Ok(is_prefixed_digest(value, false)),
        r"^(sha256|blake3):[0-9a-f]{64}$" => Ok(is_prefixed_digest(value, true)),
        r"^[0-9a-f]{6618}$" => Ok(is_lower_hex_exact(value, 6618)),
        r"^[0-9a-f]{3904}$" => Ok(is_lower_hex_exact(value, 3904)),
        r"^[0-9a-f]{128}$" => Ok(is_lower_hex_exact(value, 128)),
        r"^[0-9a-f]{64}$" => Ok(is_lower_hex_exact(value, 64)),
        r"^[0-9a-f]{32}$" => Ok(is_lower_hex_exact(value, 32)),
        r"^[0-9a-f]{16}$" => Ok(is_lower_hex_exact(value, 16)),
        r"^[0-9a-f]+$" => Ok(!value.is_empty()
            && value
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))),
        r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$" => {
            Ok(is_utc_iso_z(value))
        }
        r"^(202[89]|20[3-9][0-9]|2[1-9][0-9]{2}|[3-9][0-9]{3})-" => {
            Ok(is_post_2028_year_prefix(value))
        }
        other => Err(format!(
            "padrão regex não suportado pelo validador fail-closed: '{other}'"
        )),
    }
}

fn resolve_local_ref<'a>(root_schema: &'a Value, ref_str: &str) -> Result<&'a Value, String> {
    let pointer = ref_str.strip_prefix('#').ok_or_else(|| {
        format!("referência $ref externa não permitida em validação local: '{ref_str}'")
    })?;
    root_schema
        .pointer(pointer)
        .ok_or_else(|| format!("referência local $ref não encontrada: '{ref_str}'"))
}

fn validate_against_schema(
    root_schema: &Value,
    schema: &Value,
    instance: &Value,
    path: &str,
) -> Result<(), String> {
    let schema_obj = schema
        .as_object()
        .ok_or_else(|| format!("{path}: nó de schema deve ser um objeto JSON"))?;

    if let Some(ref_str) = schema_obj.get("$ref").and_then(Value::as_str) {
        let target = resolve_local_ref(root_schema, ref_str)?;
        validate_against_schema(root_schema, target, instance, path)?;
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
                "{path}: valor não satisfaz exatamente uma alternativa em oneOf (correspondências={matches}; erros={errors:?})"
            ));
        }
    }

    if let Some(expected_type) = schema_obj.get("type").and_then(Value::as_str) {
        let type_ok = match expected_type {
            "object" => instance.is_object(),
            "array" => instance.is_array(),
            "string" => instance.is_string(),
            "integer" => instance.as_i64().is_some() || instance.as_u64().is_some(),
            "boolean" => instance.is_boolean(),
            "null" => instance.is_null(),
            other => {
                return Err(format!(
                    "{path}: tipo JSON Schema não suportado '{other}' (fail-closed)"
                ))
            }
        };
        if !type_ok {
            return Err(format!(
                "{path}: tipo inválido — esperado '{expected_type}', recebido {instance}"
            ));
        }
    }

    if let Some(expected_const) = schema_obj.get("const") {
        if instance != expected_const {
            return Err(format!(
                "{path}: valor deve ser exatamente {expected_const}, recebido {instance}"
            ));
        }
    }

    if let Some(enum_values) = schema_obj.get("enum").and_then(Value::as_array) {
        if !enum_values.iter().any(|allowed| allowed == instance) {
            return Err(format!(
                "{path}: valor {instance} fora do conjunto enum permitido"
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
                return Err(format!("{path}: string excede maxLength={max_len}"));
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

    if let Some(num) = instance.as_i64() {
        if let Some(min_val) = schema_obj.get("minimum").and_then(Value::as_i64) {
            if num < min_val {
                return Err(format!("{path}: inteiro {num} menor que minimum={min_val}"));
            }
        }
        if let Some(max_val) = schema_obj.get("maximum").and_then(Value::as_i64) {
            if num > max_val {
                return Err(format!("{path}: inteiro {num} maior que maximum={max_val}"));
            }
        }
    } else if let Some(num) = instance.as_u64() {
        if let Some(min_val) = schema_obj.get("minimum").and_then(Value::as_u64) {
            if num < min_val {
                return Err(format!("{path}: inteiro {num} menor que minimum={min_val}"));
            }
        }
        if let Some(max_val) = schema_obj.get("maximum").and_then(Value::as_u64) {
            if num > max_val {
                return Err(format!("{path}: inteiro {num} maior que maximum={max_val}"));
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
        if schema_obj.get("uniqueItems").and_then(Value::as_bool) == Some(true) {
            let mut seen = Vec::with_capacity(arr.len());
            for item in arr {
                if seen.contains(&item) {
                    return Err(format!("{path}: array contém item duplicado {item}"));
                }
                seen.push(item);
            }
        }
        if let Some(item_schema) = schema_obj.get("items") {
            for (idx, item) in arr.iter().enumerate() {
                validate_against_schema(root_schema, item_schema, item, &format!("{path}[{idx}]"))?;
            }
        }
    }

    if let Some(obj) = instance.as_object() {
        if let Some(required) = schema_obj.get("required").and_then(Value::as_array) {
            for req in required {
                let field = req
                    .as_str()
                    .ok_or_else(|| format!("{path}: entrada inválida em required"))?;
                if !obj.contains_key(field) {
                    return Err(format!("{path}: campo obrigatório ausente '{field}'"));
                }
            }
        }

        let props = schema_obj.get("properties").and_then(Value::as_object);
        let forbid_extra = schema_obj
            .get("additionalProperties")
            .and_then(Value::as_bool)
            == Some(false);

        for (key, val) in obj {
            if let Some(prop_schema) = props.and_then(|p| p.get(key)) {
                validate_against_schema(root_schema, prop_schema, val, &format!("{path}.{key}"))?;
            } else if forbid_extra {
                return Err(format!(
                    "{path}: campo desconhecido '{key}' rejeitado por additionalProperties: false"
                ));
            }
        }
    }

    if let Some(if_schema) = schema_obj.get("if") {
        if validate_against_schema(root_schema, if_schema, instance, path).is_ok() {
            if let Some(then_schema) = schema_obj.get("then") {
                validate_against_schema(root_schema, then_schema, instance, path)?;
            }
        }
    }

    if let Some(all_of) = schema_obj.get("allOf").and_then(Value::as_array) {
        for clause in all_of {
            validate_against_schema(root_schema, clause, instance, path)?;
        }
    }

    Ok(())
}

/// Tabela determinística carregada diretamente de `x-risk-formula` no schema normativo
/// `AOS-UCF-RISK-CLASSIFICATION-v0.1.schema.json`.
#[derive(Debug, Clone)]
struct EscalationRule {
    rule_id: String,
    min_dimension_values: BTreeMap<String, String>,
    floor_rank: u8,
}

#[derive(Debug, Clone)]
struct RiskDerivationTable {
    dimension_ranks: BTreeMap<String, BTreeMap<String, usize>>,
    floors: BTreeMap<String, BTreeMap<String, u8>>,
    escalation_rules: Vec<EscalationRule>,
}

#[derive(Debug, Clone, Copy)]
struct RiskProfileTuple<'a> {
    operation_type: &'a str,
    resource_class: &'a str,
    exposure: &'a str,
    impact: &'a str,
    reversibility: &'a str,
    authority_required: &'a str,
    evidence_requirement: &'a [&'a str],
}

fn parse_risk_rank_str(raw: &str) -> u8 {
    match raw {
        "R0" => 0,
        "R1" => 1,
        "R2" => 2,
        "R3" => 3,
        "R4" => 4,
        other => panic!("classe de risco desconhecida '{other}' no schema normativo"),
    }
}

impl RiskDerivationTable {
    fn from_schema(schema: &Value) -> Self {
        let formula = schema
            .get("x-risk-formula")
            .expect("schema de risco deve declarar x-risk-formula");
        let orders_obj = formula
            .get("dimension_orders")
            .and_then(Value::as_object)
            .expect("dimension_orders deve ser um objeto JSON");
        let dim_floors = formula
            .get("dimension_floors")
            .and_then(Value::as_object)
            .expect("dimension_floors deve ser um objeto JSON");

        let mut dimension_ranks = BTreeMap::new();
        for (dim_name, arr_val) in orders_obj {
            let mut rank_map = BTreeMap::new();
            for (idx, item) in arr_val
                .as_array()
                .expect("cada dimensão em dimension_orders deve ser um array")
                .iter()
                .enumerate()
            {
                let key = item
                    .as_str()
                    .expect("valor de dimension_orders deve ser string");
                rank_map.insert(key.to_string(), idx);
            }
            dimension_ranks.insert(dim_name.clone(), rank_map);
        }

        let mut floors = BTreeMap::new();
        for (dim_name, map_val) in dim_floors {
            let mut inner = BTreeMap::new();
            for (k, v) in map_val
                .as_object()
                .expect("cada dimensão em dimension_floors deve ser um mapa")
            {
                let rank = parse_risk_rank_str(
                    v.as_str()
                        .expect("piso de risco em dimension_floors deve ser string R0..R4"),
                );
                inner.insert(k.clone(), rank);
            }
            floors.insert(dim_name.clone(), inner);
        }

        let rules_arr = formula
            .get("escalation_rules")
            .and_then(Value::as_array)
            .expect("x-risk-formula deve declarar escalation_rules");
        let mut escalation_rules = Vec::with_capacity(rules_arr.len());
        for rule_val in rules_arr {
            let rule_obj = rule_val
                .as_object()
                .expect("regra de escalonamento deve ser objeto");
            let rule_id = rule_obj["rule_id"]
                .as_str()
                .expect("escalation_rules[].rule_id deve ser string")
                .to_string();
            let floor_rank = parse_risk_rank_str(
                rule_obj["floor_class"]
                    .as_str()
                    .expect("escalation_rules[].floor_class deve ser string R0..R4"),
            );
            let mut min_dimension_values = BTreeMap::new();
            for (dim, val) in rule_obj["min_dimension_values"]
                .as_object()
                .expect("min_dimension_values deve ser objeto")
            {
                min_dimension_values.insert(
                    dim.clone(),
                    val.as_str()
                        .expect("valor mínimo em min_dimension_values deve ser string")
                        .to_string(),
                );
            }
            escalation_rules.push(EscalationRule {
                rule_id,
                min_dimension_values,
                floor_rank,
            });
        }

        Self {
            dimension_ranks,
            floors,
            escalation_rules,
        }
    }

    fn floor_for(&self, dimension: &str, value: &str) -> Result<u8, String> {
        self.floors
            .get(dimension)
            .and_then(|m| m.get(value))
            .copied()
            .ok_or_else(|| {
                format!("valor desconhecido '{value}' em '{dimension}' rejeitado (fail-closed)")
            })
    }

    fn derive(
        &self,
        profile: &RiskProfileTuple<'_>,
    ) -> Result<(u8, &'static str, Vec<String>), String> {
        if profile.evidence_requirement.is_empty() {
            return Err("evidence_requirement vazio rejeitado (fail-closed)".to_string());
        }

        let r_op = self.floor_for("operation_type", profile.operation_type)?;
        let r_res = self.floor_for("resource_class", profile.resource_class)?;
        let r_exp = self.floor_for("exposure", profile.exposure)?;
        let r_imp = self.floor_for("impact", profile.impact)?;
        let r_rev = self.floor_for("reversibility", profile.reversibility)?;
        let r_auth = self.floor_for("authority_required", profile.authority_required)?;
        let mut r_evid = 0u8;
        for ev in profile.evidence_requirement {
            r_evid = r_evid.max(self.floor_for("evidence_requirement", ev)?);
        }

        let mut max_rank = [r_op, r_res, r_exp, r_imp, r_rev, r_auth, r_evid]
            .into_iter()
            .max()
            .unwrap_or(4);

        let scalars = [
            ("operation_type", profile.operation_type),
            ("resource_class", profile.resource_class),
            ("exposure", profile.exposure),
            ("impact", profile.impact),
            ("reversibility", profile.reversibility),
            ("authority_required", profile.authority_required),
        ];

        let mut triggered_rules = Vec::new();
        for rule in &self.escalation_rules {
            let mut satisfied = true;
            for (dim, min_val) in &rule.min_dimension_values {
                let actual = scalars
                    .iter()
                    .find_map(|(k, v)| (*k == dim.as_str()).then_some(*v))
                    .ok_or_else(|| format!("dimensão '{dim}' ausente"))?;
                let ranks = &self.dimension_ranks[dim];
                if ranks[actual] < ranks[min_val] {
                    satisfied = false;
                    break;
                }
            }
            if satisfied {
                max_rank = max_rank.max(rule.floor_rank);
                triggered_rules.push(rule.rule_id.clone());
            }
        }

        Ok((max_rank, RISK_TIERS[max_rank as usize], triggered_rules))
    }
}

fn core_refs_json() -> Value {
    json!({
        "auth_contract_id": CORE_AUTH_ID,
        "effect_contract_id": CORE_EFFECT_ID,
        "recovery_contract_id": CORE_RECOVERY_ID
    })
}

fn compute_k_idem_digest(
    intent_id: &str,
    lineage_id: &str,
    target_resource_id: &str,
    target_action_id: &str,
    destination_id: &str,
) -> String {
    let canonical_payload = json!({
        "destination_id": destination_id,
        "intent_id": intent_id,
        "lineage_id": lineage_id,
        "target_action_id": target_action_id,
        "target_resource_id": target_resource_id
    });
    let canonical_digest = canonical_json_digest_bytes(canonical_payload.to_string().as_bytes())
        .expect("payload canônico de K_idem deve gerar digest");
    let mut hasher = Sha256::new();
    hasher.update(b"ARKHE/AOS-INTENT/K_IDEM/v1");
    hasher.update([0x00]);
    hasher.update(canonical_digest.as_bytes());
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

fn valid_identity_binding_payload() -> Value {
    json!({
        "schema_version": "aos.ucf.identity-binding.v0.1",
        "contract_id": "AOS-IDENTITY-BINDING-001",
        "binding_id": "bind-ucf-m04-0001",
        "canonical_agent_id": "arkhe:agent:root-001",
        "protocol_identities": [
            {
                "identity_type": "SPIFFE_X509_SVID",
                "identity_value": "spiffe://arkhe.local/ns/ucf/sa/agent-root-001",
                "verification_method": "SPIRE_X509_BUNDLE_VERIFY",
                "claim_issuer": "spiffe://arkhe.local/spire-server",
                "trust_domain": "arkhe.local",
                "validity_not_before_utc": "2026-12-29T00:00:00Z",
                "validity_not_after_utc": "2026-12-30T00:00:00Z",
                "artifact_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            },
            {
                "identity_type": "DID",
                "identity_value": "did:web:agent.arkhe.local",
                "verification_method": "DID_DOC_ED25519_VERIFY",
                "claim_issuer": "did:web:arkhe.local",
                "trust_domain": "arkhe.local",
                "validity_not_before_utc": "2026-12-29T00:00:00Z",
                "validity_not_after_utc": "2026-12-30T00:00:00Z"
            },
            {
                "identity_type": "UCAN",
                "identity_value": "ucan:cid:bafyreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku",
                "verification_method": "UCAN_PROOF_CHAIN_VERIFY",
                "claim_issuer": "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH",
                "trust_domain": "arkhe.local",
                "validity_not_before_utc": "2026-12-29T00:00:00Z",
                "validity_not_after_utc": "2026-12-30T00:00:00Z"
            }
        ],
        "binding_lifecycle_state": "BOUND",
        "grants_arkhe_authority": false,
        "authority_token_ref": {
            "auth_contract_id": CORE_AUTH_ID,
            "auth_decision_id": "dec-aos-0001",
            "auth_capability_id": "cap-aos-root-0001",
            "auth_decision_digest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        },
        "workload_attestation_ref": "rats://verifier/evidence-0001",
        "device_attestation_ref": null,
        "key_possession_proof_ref": "proof://pop/ed25519-0001",
        "binding_policy_id": "ucf-binding-policy-v1",
        "binding_policy_version": "1.0.0",
        "binding_revocation_epoch": 3,
        "issued_at_utc": "2026-12-29T12:00:00Z",
        "expires_at_utc": "2026-12-29T23:59:59Z",
        "immutable_contract_refs": core_refs_json()
    })
}

fn valid_causality_payload() -> Value {
    json!({
        "schema_version": "aos.ucf.causality.v0.1",
        "contract_id": "AOS-CAUSALITY-001",
        "causality_record_id": "caus-ucf-m07-0001",
        "event_ref": "evt-ucf-0001",
        "consistency_domain": "arkhe.ucf.domain.primary",
        "hlc": {
            "hlc_physical_ms": 1_798_500_000_000_u64,
            "hlc_logical_counter": 4,
            "hlc_node_id": "node-ucf-01",
            "max_physical_drift_ms": 500
        },
        "causal_frontier_ref": {
            "frontier_id": "frontier-domain-primary-0042",
            "frontier_digest": "blake3:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
            "replica_count": 3
        },
        "causal_parent_event_ids": [
            "evt-ucf-0000"
        ],
        "causal_order_basis": "HLC_AND_PARENTS",
        "trace_correlation": {
            "correlation_id": "corr-0001",
            "trace_id": "0123456789abcdef0123456789abcdef",
            "span_id": "0123456789abcdef"
        },
        "trace_correlation_implies_causal_order": false,
        "observed_wall_time_utc": "2026-12-29T12:00:01Z",
        "immutable_contract_refs": core_refs_json()
    })
}

fn valid_intent_payload() -> Value {
    let k_idem_digest = compute_k_idem_digest(
        "intent-ucf-m17-0001",
        "lineage-root-001",
        "res-ledger-transfer-01",
        "transfer.execute",
        "dest-juno-rpc-01",
    );
    json!({
        "schema_version": "aos.ucf.intent.v0.1",
        "contract_id": "AOS-INTENT-001",
        "intent_id": "intent-ucf-m17-0001",
        "lineage_id": "lineage-root-001",
        "destination_id": "dest-juno-rpc-01",
        "risk_tier": "R3",
        "k_idem": {
            "domain_separator": "ARKHE/AOS-INTENT/K_IDEM/v1",
            "intent_id": "intent-ucf-m17-0001",
            "lineage_id": "lineage-root-001",
            "target_resource_id": "res-ledger-transfer-01",
            "target_action_id": "transfer.execute",
            "destination_id": "dest-juno-rpc-01",
            "k_idem_digest": k_idem_digest
        },
        "outbox_record": {
            "outbox_id": "outbox-0001",
            "local_tx_id": "tx-local-0001",
            "outbox_status": "COMMITTED_TO_OUTBOX",
            "atomic_with_local_state": true,
            "durable_fsync_confirmed": true,
            "committed_at_utc": "2026-12-29T12:00:02Z"
        },
        "identity_binding_ref": "bind-ucf-m04-0001",
        "causality_record_ref": "caus-ucf-m07-0001",
        "auth_decision_ref": "dec-aos-0001",
        "effect_ledger_ref": {
            "effect_contract_id": CORE_EFFECT_ID,
            "effect_intent_ref": "eff-intent-0001"
        },
        "redefines_effect_states": false,
        "immutable_contract_refs": core_refs_json()
    })
}

fn valid_egress_payload() -> Value {
    json!({
        "schema_version": "aos.ucf.egress.v0.1",
        "contract_id": "AOS-EGRESS-001",
        "egress_policy_id": "egress-policy-ucf-0001",
        "default_policy": "DENY_BY_DEFAULT",
        "destination_allowlist": [
            {
                "destination_id": "dest-juno-rpc-01",
                "destination_class": "FEDERATED_PEER",
                "endpoint_uri": "wss://juno-rpc.arkhe.local:443",
                "allowed_transports": ["TLS_1_3", "QUIC_TLS_1_3"],
                "require_mtls": true
            }
        ],
        "route_profile": {
            "routing_mode": "MULTIPATH_ALLOWLISTED",
            "max_hops": 3,
            "allow_unlisted_failover": false,
            "egress_budget_bytes_per_sec": 1_048_576
        },
        "metadata_minimization_profile": {
            "strip_identifying_telemetry_metadata": true,
            "forbid_secret_in_headers": true,
            "redacted_fields": ["authorization", "x-client-ip", "spiffe-svid-raw"],
            "privacy_profile_version": "ucf-m14-privacy-v1"
        },
        "risk_tier": "R3",
        "intent_record_ref": "intent-ucf-m17-0001",
        "identity_binding_ref": "bind-ucf-m04-0001",
        "auth_decision_ref": "dec-aos-0001",
        "immutable_contract_refs": core_refs_json()
    })
}

/// Guardrail 1 — Teste de consumidor que falha se a fórmula determinística `R0–R4` ou o
/// invariante `ProtocolIdentity != ArkheAuthority` forem removidos ou enfraquecidos.
#[test]
fn risk_formula_is_total_monotonic_and_identity_never_grants_authority() {
    let risk_schema = load_schema(RISK_SCHEMA_REL_PATH);
    let identity_schema = load_schema(IDENTITY_SCHEMA_REL_PATH);
    let table = RiskDerivationTable::from_schema(&risk_schema);

    assert_eq!(
        risk_schema.get("$schema").and_then(Value::as_str),
        Some(JSON_SCHEMA_DRAFT_2020_12)
    );
    assert_eq!(
        risk_schema
            .get("additionalProperties")
            .and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        risk_schema
            .pointer("/x-risk-formula/aggregation")
            .and_then(Value::as_str),
        Some("MAX_LATTICE_JOIN")
    );
    assert_eq!(
        risk_schema
            .pointer("/x-risk-formula/unknown_behavior")
            .and_then(Value::as_str),
        Some("FAIL_CLOSED_REJECT")
    );

    // 1) Cobertura total de cada dimensão declarada nos enums do schema
    let dim_enum_defs = [
        (
            "operation_type",
            "/$defs/riskProfile/properties/operation_type/enum",
        ),
        (
            "resource_class",
            "/$defs/riskProfile/properties/resource_class/enum",
        ),
        ("exposure", "/$defs/riskProfile/properties/exposure/enum"),
        ("impact", "/$defs/riskProfile/properties/impact/enum"),
        (
            "reversibility",
            "/$defs/riskProfile/properties/reversibility/enum",
        ),
        (
            "authority_required",
            "/$defs/riskProfile/properties/authority_required/enum",
        ),
        (
            "evidence_requirement",
            "/$defs/riskProfile/properties/evidence_requirement/items/enum",
        ),
    ];

    for (dim_name, ptr) in dim_enum_defs {
        let enum_items = risk_schema
            .pointer(ptr)
            .and_then(Value::as_array)
            .unwrap_or_else(|| panic!("enum ausente em '{ptr}'"));
        for item in enum_items {
            let val = item.as_str().expect("valor de enum deve ser string");
            let rank = table
                .floors
                .get(dim_name)
                .and_then(|m| m.get(val))
                .copied()
                .unwrap_or_else(|| {
                    panic!(
                        "função de risco não é total: valor '{val}' de '{dim_name}' ausente em dimension_floors"
                    )
                });
            if val == "UNKNOWN" {
                assert_eq!(
                    rank, 4,
                    "regra fail-closed violada: {dim_name}=UNKNOWN deve promover para R4"
                );
            }
            if val == "CRITICAL" {
                assert_eq!(
                    rank, 4,
                    "regra fail-closed violada: {dim_name}=CRITICAL deve promover para R4"
                );
            }
        }
    }

    // 2) Alcance determinístico de todos os 5 níveis R0..R4 e validação contra o JSON Schema
    let canonical_tier_cases = [
        (
            "rp-r0-observation",
            "READ",
            "PUBLIC_DATA",
            "LOCAL",
            "NONE",
            "REVERSIBLE",
            "READ_CAPABILITY",
            vec!["TRANSPORT"],
            0u8,
            "R0",
        ),
        (
            "rp-r1-communication",
            "PUBLISH",
            "PRIVATE_DATA",
            "PRIVATE_NETWORK",
            "LIMITED",
            "REVERSIBLE",
            "READ_CAPABILITY",
            vec!["TRANSPORT", "IDENTITY"],
            1u8,
            "R1",
        ),
        (
            "rp-r2-reversible-state",
            "WRITE",
            "STORAGE",
            "LOCAL",
            "MATERIAL",
            "COMPENSATABLE",
            "WRITE_CAPABILITY",
            vec!["TRANSPORT", "IDENTITY", "INTENT"],
            2u8,
            "R2",
        ),
        (
            "rp-r3-external-effect",
            "TRANSFER",
            "COMPUTE",
            "FEDERATED",
            "HIGH",
            "PARTIALLY_REVERSIBLE",
            "HUMAN_APPROVAL",
            vec!["TRANSPORT", "IDENTITY", "INTENT", "EXECUTION", "OUTCOME"],
            3u8,
            "R3",
        ),
        (
            "rp-r4-critical-effect",
            "CONTROL",
            "CRITICAL",
            "CROSS_DOMAIN",
            "CRITICAL",
            "IRREVERSIBLE",
            "EXTERNAL_APPROVAL",
            vec!["INDEPENDENT_VERIFICATION"],
            4u8,
            "R4",
        ),
    ];

    for (id, op, res, exp, imp, rev, auth, evid, expected_rank, expected_tier) in
        canonical_tier_cases
    {
        let tuple = RiskProfileTuple {
            operation_type: op,
            resource_class: res,
            exposure: exp,
            impact: imp,
            reversibility: rev,
            authority_required: auth,
            evidence_requirement: &evid,
        };
        let (rank_a, tier_a, rules_a) = table
            .derive(&tuple)
            .unwrap_or_else(|err| panic!("derivação falhou para {id}: {err}"));
        let (rank_b, tier_b, rules_b) = table
            .derive(&tuple)
            .unwrap_or_else(|err| panic!("segunda derivação falhou para {id}: {err}"));
        assert_eq!((rank_a, tier_a, &rules_a), (rank_b, tier_b, &rules_b));
        assert_eq!(rank_a, expected_rank, "posto divergente para {id}");
        assert_eq!(tier_a, expected_tier, "nível divergente para {id}");

        let record = json!({
            "schema_version": "aos.ucf.risk-classification.v0.1",
            "contract_id": "AOS-UCF-RISK-CLASSIFICATION-v0.1",
            "formula_id": "AOS-UCF-RISK-FORMULA-v0.1",
            "risk_profile": {
                "risk_profile_id": id,
                "operation_type": op,
                "resource_class": res,
                "exposure": exp,
                "impact": imp,
                "reversibility": rev,
                "authority_required": auth,
                "evidence_requirement": evid
            },
            "derived_risk_class": tier_a,
            "triggered_rules": rules_a
        });
        validate_against_schema(&risk_schema, &risk_schema, &record, "$")
            .unwrap_or_else(|err| panic!("registro canônico {id} deveria ser válido: {err}"));
    }

    // 3) Monotonicidade estrita: aumentar qualquer dimensão nunca pode rebaixar o nível de risco
    let base = RiskProfileTuple {
        operation_type: "READ",
        resource_class: "PUBLIC_DATA",
        exposure: "LOCAL",
        impact: "NONE",
        reversibility: "REVERSIBLE",
        authority_required: "NONE",
        evidence_requirement: &["TRANSPORT"],
    };

    let op_chain = ["READ", "PUBLISH", "WRITE", "EXECUTE", "CONTROL"];
    let res_chain = ["PUBLIC_DATA", "PRIVATE_DATA", "STORAGE", "CRITICAL"];
    let exp_chain = ["LOCAL", "PRIVATE_NETWORK", "PUBLIC", "CROSS_DOMAIN"];
    let imp_chain = ["NONE", "LIMITED", "MATERIAL", "HIGH", "CRITICAL"];
    let rev_chain = [
        "REVERSIBLE",
        "COMPENSATABLE",
        "PARTIALLY_REVERSIBLE",
        "IRREVERSIBLE",
        "UNKNOWN",
    ];
    let auth_chain = [
        "NONE",
        "WRITE_CAPABILITY",
        "HUMAN_APPROVAL",
        "EXTERNAL_APPROVAL",
    ];
    let evid_chain: [&[&str]; 4] = [
        &["TRANSPORT"],
        &["TRANSPORT", "IDENTITY"],
        &["TRANSPORT", "INTENT"],
        &["TRANSPORT", "INDEPENDENT_VERIFICATION"],
    ];

    for pair in op_chain.windows(2) {
        let (r0, _, _) = table
            .derive(&RiskProfileTuple {
                operation_type: pair[0],
                ..base
            })
            .expect("derivação válida");
        let (r1, _, _) = table
            .derive(&RiskProfileTuple {
                operation_type: pair[1],
                ..base
            })
            .expect("derivação válida");
        assert!(
            r1 >= r0,
            "monotonicidade violada em operation_type: {pair:?}"
        );
    }
    for pair in res_chain.windows(2) {
        let (r0, _, _) = table
            .derive(&RiskProfileTuple {
                resource_class: pair[0],
                ..base
            })
            .expect("derivação válida");
        let (r1, _, _) = table
            .derive(&RiskProfileTuple {
                resource_class: pair[1],
                ..base
            })
            .expect("derivação válida");
        assert!(
            r1 >= r0,
            "monotonicidade violada em resource_class: {pair:?}"
        );
    }
    for pair in exp_chain.windows(2) {
        let (r0, _, _) = table
            .derive(&RiskProfileTuple {
                exposure: pair[0],
                ..base
            })
            .expect("derivação válida");
        let (r1, _, _) = table
            .derive(&RiskProfileTuple {
                exposure: pair[1],
                ..base
            })
            .expect("derivação válida");
        assert!(r1 >= r0, "monotonicidade violada em exposure: {pair:?}");
    }
    for pair in imp_chain.windows(2) {
        let (r0, _, _) = table
            .derive(&RiskProfileTuple {
                impact: pair[0],
                ..base
            })
            .expect("derivação válida");
        let (r1, _, _) = table
            .derive(&RiskProfileTuple {
                impact: pair[1],
                ..base
            })
            .expect("derivação válida");
        assert!(r1 >= r0, "monotonicidade violada em impact: {pair:?}");
    }
    for pair in rev_chain.windows(2) {
        let (r0, _, _) = table
            .derive(&RiskProfileTuple {
                reversibility: pair[0],
                ..base
            })
            .expect("derivação válida");
        let (r1, _, _) = table
            .derive(&RiskProfileTuple {
                reversibility: pair[1],
                ..base
            })
            .expect("derivação válida");
        assert!(
            r1 >= r0,
            "monotonicidade violada em reversibility: {pair:?}"
        );
    }
    for pair in auth_chain.windows(2) {
        let (r0, _, _) = table
            .derive(&RiskProfileTuple {
                authority_required: pair[0],
                ..base
            })
            .expect("derivação válida");
        let (r1, _, _) = table
            .derive(&RiskProfileTuple {
                authority_required: pair[1],
                ..base
            })
            .expect("derivação válida");
        assert!(
            r1 >= r0,
            "monotonicidade violada em authority_required: {pair:?}"
        );
    }
    for pair in evid_chain.windows(2) {
        let (r0, _, _) = table
            .derive(&RiskProfileTuple {
                evidence_requirement: pair[0],
                ..base
            })
            .expect("derivação válida");
        let (r1, _, _) = table
            .derive(&RiskProfileTuple {
                evidence_requirement: pair[1],
                ..base
            })
            .expect("derivação válida");
        assert!(
            r1 >= r0,
            "monotonicidade violada em evidence_requirement: {pair:?}"
        );
    }

    // 4) Fail-closed: reversibility=UNKNOWN e CRITICAL promovem a R4; valores fora do enum e
    //    evidence_requirement vazio são rejeitados fail-closed.
    let rejected_unknown_probes = [
        RiskProfileTuple {
            operation_type: "UNKNOWN",
            ..base
        },
        RiskProfileTuple {
            resource_class: "UNKNOWN",
            ..base
        },
        RiskProfileTuple {
            exposure: "UNKNOWN",
            ..base
        },
        RiskProfileTuple {
            impact: "UNKNOWN",
            ..base
        },
        RiskProfileTuple {
            authority_required: "UNKNOWN",
            ..base
        },
        RiskProfileTuple {
            evidence_requirement: &["UNKNOWN"],
            ..base
        },
        RiskProfileTuple {
            evidence_requirement: &[],
            ..base
        },
    ];
    for (idx, probe) in rejected_unknown_probes.into_iter().enumerate() {
        assert!(
            table.derive(&probe).is_err(),
            "probe fora do enum / vazio #{idx} deveria ser rejeitado fail-closed"
        );
    }

    let (rev_unk_rank, rev_unk_tier, _) = table
        .derive(&RiskProfileTuple {
            reversibility: "UNKNOWN",
            ..base
        })
        .expect("reversibility=UNKNOWN pertence ao enum e deve derivar R4");
    assert_eq!(
        (rev_unk_rank, rev_unk_tier),
        (4, "R4"),
        "reversibility=UNKNOWN deve promover para R4"
    );

    let (crit_res_rank, crit_res_tier, _) = table
        .derive(&RiskProfileTuple {
            resource_class: "CRITICAL",
            ..base
        })
        .expect("resource_class=CRITICAL deve derivar R4");
    assert_eq!((crit_res_rank, crit_res_tier), (4, "R4"));

    let (crit_imp_rank, crit_imp_tier, _) = table
        .derive(&RiskProfileTuple {
            impact: "CRITICAL",
            ..base
        })
        .expect("impact=CRITICAL deve derivar R4");
    assert_eq!((crit_imp_rank, crit_imp_tier), (4, "R4"));

    // 5) ProtocolIdentity != ArkheAuthority em AOS-IDENTITY-BINDING-001 (UCF-M04)
    let valid_binding = valid_identity_binding_payload();
    validate_against_schema(&identity_schema, &identity_schema, &valid_binding, "$")
        .expect("payload canônico AOS-IDENTITY-BINDING-001 deve ser válido");

    // Tentativa de conceder ArkheAuthority diretamente via ProtocolIdentity deve falhar fechada
    let mut forged_authority = valid_binding.clone();
    forged_authority["grants_arkhe_authority"] = json!(true);
    let err_grant =
        validate_against_schema(&identity_schema, &identity_schema, &forged_authority, "$")
            .expect_err(
                "ProtocolIdentity nunca pode conceder ArkheAuthority (grants_arkhe_authority=true)",
            );
    assert!(err_grant.contains("grants_arkhe_authority"));

    // Identidade REVOKED não pode carregar authority_token_ref ativo
    let mut revoked_with_token = valid_binding;
    revoked_with_token["binding_lifecycle_state"] = json!("REVOKED");
    let err_revoked =
        validate_against_schema(&identity_schema, &identity_schema, &revoked_with_token, "$")
            .expect_err("vinculação REVOKED com authority_token_ref não nulo deve falhar");
    assert!(err_revoked.contains("authority_token_ref"));
}

#[test]
fn boundary_contracts_enforce_causality_intent_and_egress_invariants() {
    let causality_schema = load_schema(CAUSALITY_SCHEMA_REL_PATH);
    let intent_schema = load_schema(INTENT_SCHEMA_REL_PATH);
    let egress_schema = load_schema(EGRESS_SCHEMA_REL_PATH);

    // 1) AOS-CAUSALITY-001 (UCF-M07): Trace Correlation != Causal Order
    let valid_causality = valid_causality_payload();
    validate_against_schema(&causality_schema, &causality_schema, &valid_causality, "$")
        .expect("payload canônico AOS-CAUSALITY-001 deve ser válido");

    let mut trace_as_causal = valid_causality;
    trace_as_causal["trace_correlation_implies_causal_order"] = json!(true);
    assert!(
        validate_against_schema(&causality_schema, &causality_schema, &trace_as_causal, "$")
            .is_err(),
        "Trace Correlation nunca pode implicar Causal Order"
    );

    // 2) AOS-INTENT-001 (UCF-M17): K_idem determinístico + Transactional Outbox + sem redefinir AOS-EFFECT-001
    let valid_intent = valid_intent_payload();
    validate_against_schema(&intent_schema, &intent_schema, &valid_intent, "$")
        .expect("payload canônico AOS-INTENT-001 deve ser válido");

    // K_idem é determinístico para mesma intenção e distinto para outra intenção
    let k1 = compute_k_idem_digest(
        "intent-ucf-m17-0001",
        "lineage-root-001",
        "res-ledger-transfer-01",
        "transfer.execute",
        "dest-juno-rpc-01",
    );
    let k2 = compute_k_idem_digest(
        "intent-ucf-m17-0001",
        "lineage-root-001",
        "res-ledger-transfer-01",
        "transfer.execute",
        "dest-juno-rpc-01",
    );
    let k_other = compute_k_idem_digest(
        "intent-ucf-m17-0002",
        "lineage-root-001",
        "res-ledger-transfer-01",
        "transfer.execute",
        "dest-juno-rpc-01",
    );
    assert_eq!(k1, k2);
    assert_ne!(k1, k_other);

    // Outbox COMMITTED_TO_OUTBOX sem durable_fsync_confirmed=true deve falhar
    let mut unsynced_outbox = valid_intent.clone();
    unsynced_outbox["outbox_record"]["durable_fsync_confirmed"] = json!(false);
    assert!(
        validate_against_schema(&intent_schema, &intent_schema, &unsynced_outbox, "$").is_err(),
        "outbox COMMITTED_TO_OUTBOX sem fsync confirmado deve falhar"
    );

    // Tentativa de redefinir estados de efeito em AOS-INTENT-001 deve falhar
    let mut redefining_effects = valid_intent;
    redefining_effects["redefines_effect_states"] = json!(true);
    assert!(
        validate_against_schema(&intent_schema, &intent_schema, &redefining_effects, "$").is_err(),
        "AOS-INTENT-001 não pode redefinir estados de efeito de AOS-EFFECT-001"
    );

    // 3) AOS-EGRESS-001 (UCF-M11/M14): DENY_BY_DEFAULT, sem failover não listado e privacidade ativa
    let valid_egress = valid_egress_payload();
    validate_against_schema(&egress_schema, &egress_schema, &valid_egress, "$")
        .expect("payload canônico AOS-EGRESS-001 deve ser válido");

    let mut open_egress = valid_egress.clone();
    open_egress["default_policy"] = json!("ALLOW_BY_DEFAULT");
    assert!(
        validate_against_schema(&egress_schema, &egress_schema, &open_egress, "$").is_err(),
        "AOS-EGRESS-001 deve rejeitar política diferente de DENY_BY_DEFAULT"
    );

    let mut leaky_telemetry = valid_egress;
    leaky_telemetry["metadata_minimization_profile"]["strip_identifying_telemetry_metadata"] =
        json!(false);
    assert!(
        validate_against_schema(&egress_schema, &egress_schema, &leaky_telemetry, "$").is_err(),
        "AOS-EGRESS-001 (UCF-M14) deve rejeitar desativação de minimização de metadados"
    );

    // 4) AOS-NET-001 (UCF-M09/M10): transporte autenticado, sem conceder autoridade Arkhe e sem override de wall clock
    let net_schema = load_schema(NET_SCHEMA_REL_PATH);
    let valid_net = json!({
        "schema_version": "aos.ucf.net.v0.1",
        "contract_id": "AOS-NET-001",
        "network_profile_id": "net-ucf-m09-0001",
        "channel_kind": "WSS",
        "transport_protocol": "TLS_1_3",
        "require_mutual_auth": true,
        "grants_arkhe_authority": false,
        "partition_detection": {
            "enforce_monotonic_deadline": true,
            "wall_clock_override_allowed": false,
            "max_partition_window_ms": 5000,
            "on_partition_action": "HOLD_QUARANTINE"
        },
        "channel_integrity_policy": {
            "require_cross_channel_digest_match": true,
            "on_digest_divergence": "HOLD_QUARANTINE",
            "allow_unverified_reorg_promotion": false
        },
        "risk_tier": "R3",
        "egress_policy_ref": "egress-policy-ucf-0001",
        "identity_binding_ref": "bind-ucf-m04-0001",
        "immutable_contract_refs": core_refs_json()
    });
    validate_against_schema(&net_schema, &net_schema, &valid_net, "$")
        .expect("payload canônico AOS-NET-001 deve ser válido");

    let mut net_grants_auth = valid_net.clone();
    net_grants_auth["grants_arkhe_authority"] = json!(true);
    assert!(
        validate_against_schema(&net_schema, &net_schema, &net_grants_auth, "$").is_err(),
        "AOS-NET-001 deve rejeitar grants_arkhe_authority=true"
    );

    // 5) AOS-NET-CONTAINMENT-001 (UCF-M12): contenção fail-closed e bloqueio de retorno operacional direto
    let net_containment_schema = load_schema(NET_CONTAINMENT_SCHEMA_REL_PATH);
    let valid_containment = json!({
        "schema_version": "aos.ucf.net-containment.v0.1",
        "contract_id": "AOS-NET-CONTAINMENT-001",
        "containment_directive_id": "contain-ucf-m12-0001",
        "containment_mode": "QUORUM_HOLD",
        "trigger_reason": "MULTICHANNEL_DIGEST_DIVERGENCE",
        "triggers_fail_closed_hold": true,
        "allows_direct_operational_return": false,
        "isolated_channel_ids": ["wss-peer-01", "rpc-node-02"],
        "quarantine_evidence_digest": "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
        "risk_tier": "R4",
        "network_profile_ref": "net-ucf-m09-0001",
        "recovery_protocol_ref": "recovery-proto-aos-001",
        "issued_at_utc": "2026-12-29T12:05:00Z",
        "immutable_contract_refs": core_refs_json()
    });
    validate_against_schema(
        &net_containment_schema,
        &net_containment_schema,
        &valid_containment,
        "$",
    )
    .expect("payload canônico AOS-NET-CONTAINMENT-001 deve ser válido");

    let mut direct_return = valid_containment;
    direct_return["allows_direct_operational_return"] = json!(true);
    assert!(
        validate_against_schema(
            &net_containment_schema,
            &net_containment_schema,
            &direct_return,
            "$",
        )
        .is_err(),
        "AOS-NET-CONTAINMENT-001 deve rejeitar retorno direto para OPERATIONAL (UCF-I16)"
    );

    // 6) AOS-EVENT-001 (UCF-M06): separação event_id != idempotency_key e proibição de retry cego
    let event_schema = load_schema(EVENT_SCHEMA_REL_PATH);
    let valid_event = json!({
        "schema_version": "aos.ucf.event.v0.1",
        "contract_id": "AOS-EVENT-001",
        "event_id": "evt-ucf-m06-0001",
        "event_type": "INTENT_DISPATCHED",
        "idempotency_mode": "NON_IDEMPOTENT",
        "idempotency_key": "idem-scope-ucf-m06-0001",
        "event_id_distinct_from_idempotency_key": true,
        "allow_blind_retry_on_non_idempotent": false,
        "allow_silent_partial_coercion": false,
        "payload_digest": "sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
        "causality_record_ref": "caus-ucf-m07-0001",
        "risk_tier": "R3",
        "emitted_at_utc": "2026-12-29T12:10:00Z",
        "immutable_contract_refs": core_refs_json()
    });
    validate_against_schema(&event_schema, &event_schema, &valid_event, "$")
        .expect("payload canônico AOS-EVENT-001 deve ser válido");

    let mut blind_retry_event = valid_event;
    blind_retry_event["allow_blind_retry_on_non_idempotent"] = json!(true);
    assert!(
        validate_against_schema(&event_schema, &event_schema, &blind_retry_event, "$").is_err(),
        "AOS-EVENT-001 deve rejeitar allow_blind_retry_on_non_idempotent=true (UCF-I12/I13)"
    );

    // 7) AOS-PROVENANCE-001 (UCF-M15): encadeamento AOS-EFFECT-HASH-1 e proibição de autoverificação
    let provenance_schema = load_schema(PROVENANCE_SCHEMA_REL_PATH);
    let valid_provenance = json!({
        "schema_version": "aos.ucf.provenance.v0.1",
        "contract_id": "AOS-PROVENANCE-001",
        "provenance_record_id": "prov-ucf-m15-0001",
        "hash_chain_profile": "AOS-EFFECT-HASH-1",
        "previous_record_digest": "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        "current_record_digest": "sha256:2222222222222222222222222222222222222222222222222222222222222222",
        "external_checkpoint_digest": "blake3:3333333333333333333333333333333333333333333333333333333333333333",
        "executor_identity_ref": "atk-m06.executor.01",
        "independent_verifier_identity_ref": "atk-m08.verifier.01",
        "self_verification_allowed": false,
        "fail_closed_on_fork_or_wal_corruption": true,
        "wal_tail_truncation_audit_required": true,
        "risk_tier": "R4",
        "recorded_at_utc": "2026-12-29T12:11:00Z",
        "immutable_contract_refs": core_refs_json()
    });
    validate_against_schema(
        &provenance_schema,
        &provenance_schema,
        &valid_provenance,
        "$",
    )
    .expect("payload canônico AOS-PROVENANCE-001 deve ser válido");

    let mut self_verify_prov = valid_provenance;
    self_verify_prov["self_verification_allowed"] = json!(true);
    assert!(
        validate_against_schema(
            &provenance_schema,
            &provenance_schema,
            &self_verify_prov,
            "$"
        )
        .is_err(),
        "AOS-PROVENANCE-001 deve rejeitar self_verification_allowed=true (UCF-I04)"
    );

    // 8) AOS-COMMUNICATION-001 (UCF-M05/M08): ACK != COMPLETED, External AAD canônico e sem fallback legado
    let comm_schema = load_schema(COMMUNICATION_SCHEMA_REL_PATH);
    let valid_comm = json!({
        "schema_version": "aos.ucf.communication.v0.1",
        "contract_id": "AOS-COMMUNICATION-001",
        "communication_channel_id": "comm-ucf-m05-0001",
        "canonical_serialization_profile": "AOS-CBOR-C14N-1",
        "strict_canonical_parsing_required": true,
        "cose_external_aad": "ARKHE-AOS-AUTH-001-v1",
        "forbid_legacy_aad_fallback": true,
        "ack_implies_completed": false,
        "forbid_float_in_authority_payload": true,
        "risk_tier": "R3",
        "network_profile_ref": "net-ucf-m09-0001",
        "immutable_contract_refs": core_refs_json()
    });
    validate_against_schema(&comm_schema, &comm_schema, &valid_comm, "$")
        .expect("payload canônico AOS-COMMUNICATION-001 deve ser válido");

    let mut legacy_aad_comm = valid_comm;
    legacy_aad_comm["cose_external_aad"] = json!("AOS-AUTH-001/v1");
    assert!(
        validate_against_schema(&comm_schema, &comm_schema, &legacy_aad_comm, "$").is_err(),
        "AOS-COMMUNICATION-001 deve rejeitar External AAD legado AOS-AUTH-001/v1 (CT-017/UCF-I18)"
    );

    // 9) AOS-RESOURCE-001 (UCF-M13/M16): cotas lineares, disciplina epistêmica e travas S0-S9
    let resource_schema = load_schema(RESOURCE_SCHEMA_REL_PATH);
    let valid_resource = json!({
        "schema_version": "aos.ucf.resource.v0.1",
        "contract_id": "AOS-RESOURCE-001",
        "resource_policy_id": "res-ucf-m13-0001",
        "resource_class": "COMPUTE",
        "quota_bounds": {
            "max_concurrent_dispatches": 16,
            "max_memory_bytes": 67_108_864,
            "allow_delegation_budget_expansion": false
        },
        "epistemic_local_equals_verified": false,
        "degrade_to_inconclusivo_on_unavailable_evidence": true,
        "implementation_lock": "IMPLEMENTATION_NOT_AUTHORIZED",
        "freeze_lock": "FREEZE_NOT_AUTHORIZED",
        "risk_tier": "R3",
        "intent_record_ref": "intent-ucf-m17-0001",
        "immutable_contract_refs": core_refs_json()
    });
    validate_against_schema(&resource_schema, &resource_schema, &valid_resource, "$")
        .expect("payload canônico AOS-RESOURCE-001 deve ser válido");

    let mut forged_verified = valid_resource;
    forged_verified["epistemic_local_equals_verified"] = json!(true);
    assert!(
        validate_against_schema(&resource_schema, &resource_schema, &forged_verified, "$").is_err(),
        "AOS-RESOURCE-001 deve rejeitar epistemic_local_equals_verified=true (UCF-I19)"
    );
}

#[test]
fn ucf_boundary_contracts_reference_core_schemas_immutably_without_property_collision() {
    let core_auth = load_schema(CORE_AUTH_SCHEMA_REL_PATH);
    let core_effect = load_schema(CORE_EFFECT_SCHEMA_REL_PATH);
    let core_recovery = load_schema(CORE_RECOVERY_SCHEMA_REL_PATH);

    // Confirma que os $id dos schemas existentes de dHi93Ie89Sc permanecem intactos
    assert_eq!(
        core_auth.get("$id").and_then(Value::as_str),
        Some(CORE_AUTH_ID)
    );
    assert_eq!(
        core_effect.get("$id").and_then(Value::as_str),
        Some(CORE_EFFECT_ID)
    );
    assert_eq!(
        core_recovery.get("$id").and_then(Value::as_str),
        Some(CORE_RECOVERY_ID)
    );

    // Propriedades exclusivas de domínio dos contratos centrais (excluindo envelope genérico
    // schema_version / contract_id) não podem colidir na raiz dos 4 contratos UCF.
    let core_auth_domain_props: BTreeSet<&str> = core_auth
        .get("properties")
        .and_then(Value::as_object)
        .expect("AOS-AUTH-001 deve declarar properties")
        .keys()
        .map(String::as_str)
        .filter(|k| !matches!(*k, "schema_version" | "contract_id"))
        .collect();

    let forbidden_redefined_defs: BTreeSet<&str> = [
        "EffectState",
        "OutcomeState",
        "EffectRecord",
        "OutcomeReport",
        "SignedOutcomeReport",
        "EffectIntentRecord",
        "EffectTransitionRecord",
        "AuthorizationDecision",
        "ArkheCapability",
        "ProcessStartIdentity",
        "ApprovalReference",
        "OsState",
        "RecoveryRequest",
        "ReconciliationEntry",
        "RecoveryReport",
        "SystemTransitionReceipt",
    ]
    .into_iter()
    .collect();

    let ucf_contracts = [
        (
            "AOS-UCF-RISK-CLASSIFICATION-v0.1",
            RISK_SCHEMA_REL_PATH,
            false,
        ),
        ("AOS-IDENTITY-BINDING-001", IDENTITY_SCHEMA_REL_PATH, true),
        ("AOS-CAUSALITY-001", CAUSALITY_SCHEMA_REL_PATH, true),
        ("AOS-INTENT-001", INTENT_SCHEMA_REL_PATH, true),
        ("AOS-EGRESS-001", EGRESS_SCHEMA_REL_PATH, true),
        ("AOS-NET-001", NET_SCHEMA_REL_PATH, true),
        (
            "AOS-NET-CONTAINMENT-001",
            NET_CONTAINMENT_SCHEMA_REL_PATH,
            true,
        ),
        ("AOS-EVENT-001", EVENT_SCHEMA_REL_PATH, true),
        ("AOS-PROVENANCE-001", PROVENANCE_SCHEMA_REL_PATH, true),
        ("AOS-COMMUNICATION-001", COMMUNICATION_SCHEMA_REL_PATH, true),
        ("AOS-RESOURCE-001", RESOURCE_SCHEMA_REL_PATH, true),
    ];

    let risk_schema = load_schema(RISK_SCHEMA_REL_PATH);
    assert_eq!(
        risk_schema.get("$id").and_then(Value::as_str),
        Some(RISK_CLASSIFICATION_ID),
        "AOS-UCF-RISK-CLASSIFICATION-v0.1 deve preservar $id canônico"
    );

    for (name, rel_path, requires_core_refs) in ucf_contracts {
        let schema = load_schema(rel_path);

        assert_eq!(
            schema.get("$schema").and_then(Value::as_str),
            Some(JSON_SCHEMA_DRAFT_2020_12),
            "{name} deve declarar Draft 2020-12"
        );
        assert_eq!(
            schema.get("additionalProperties").and_then(Value::as_bool),
            Some(false),
            "{name} deve ser fechado na raiz"
        );

        if requires_core_refs {
            // Referência imutável exata aos 3 contratos centrais e à tabela de risco canônica
            assert_eq!(
                schema
                    .pointer("/$defs/ImmutableCoreContractRefs/properties/auth_contract_id/const")
                    .and_then(Value::as_str),
                Some(CORE_AUTH_ID),
                "{name} deve referenciar AOS-AUTH-001 por $id imutável"
            );
            assert_eq!(
                schema
                    .pointer("/$defs/ImmutableCoreContractRefs/properties/effect_contract_id/const")
                    .and_then(Value::as_str),
                Some(CORE_EFFECT_ID),
                "{name} deve referenciar AOS-EFFECT-001 por $id imutável"
            );
            assert_eq!(
                schema
                    .pointer(
                        "/$defs/ImmutableCoreContractRefs/properties/recovery_contract_id/const"
                    )
                    .and_then(Value::as_str),
                Some(CORE_RECOVERY_ID),
                "{name} deve referenciar AOS-RECOVERY-001 por $id imutável"
            );
            assert_eq!(
                schema
                    .pointer("/x-aos-contract/immutable_contract_refs/risk_classification")
                    .and_then(Value::as_str),
                Some(RISK_CLASSIFICATION_ID),
                "{name} deve referenciar AOS-UCF-RISK-CLASSIFICATION-v0.1 por $id imutável"
            );
        }

        // Zero colisão de propriedades de domínio com AOS-AUTH-001
        let root_props: BTreeSet<&str> = schema
            .get("properties")
            .and_then(Value::as_object)
            .expect("contrato UCF deve declarar properties")
            .keys()
            .map(String::as_str)
            .filter(|k| !matches!(*k, "schema_version" | "contract_id"))
            .collect();
        let collisions: Vec<&str> = root_props
            .intersection(&core_auth_domain_props)
            .copied()
            .collect();
        assert!(
            collisions.is_empty(),
            "{name} colide com propriedades de domínio de AOS-AUTH-001: {collisions:?}"
        );

        // Zero redefinição de tipos/estados pertencentes a AOS-AUTH/EFFECT/RECOVERY
        let defs_keys: BTreeSet<&str> = schema
            .get("$defs")
            .and_then(Value::as_object)
            .expect("contrato UCF deve declarar $defs")
            .keys()
            .map(String::as_str)
            .collect();
        let redefined: Vec<&str> = defs_keys
            .intersection(&forbidden_redefined_defs)
            .copied()
            .collect();
        assert!(
            redefined.is_empty(),
            "{name} redefine definições reservadas de AOS-AUTH/EFFECT/RECOVERY: {redefined:?}"
        );

        // Não deve duplicar máquinas de estado de AOS-EFFECT-001 ou AOS-RECOVERY-001
        assert!(
            schema.get("x-state-machine").is_none(),
            "{name} não pode duplicar x-state-machine de AOS-EFFECT-001"
        );
        assert!(
            schema.get("x-os-transition-matrix").is_none(),
            "{name} não pode duplicar x-os-transition-matrix de AOS-RECOVERY-001"
        );
    }
}

fn valid_identity_binding_v04_payload() -> Value {
    let mut payload = valid_identity_binding_payload();
    payload["schema_version"] = json!("aos.ucf.identity-binding.v0.4");
    payload["binding_lifecycle_state"] = json!("VERIFIED_IN_SCOPE");
    payload["binding_scope"] = json!({
        "scope_kind": "SCOPED",
        "scope_id": "scope:ucf:settlement:br-east-1",
        "allowed_target_resources": [
            "res-ledger-transfer-01"
        ]
    });
    payload["partition_policy"] = json!({
        "revocation_freshness_max_age_ms": 30_000,
        "on_revocation_unreachable": "FAIL_CLOSED_HOLD",
        "allow_stale_revocation_under_partition": false
    });
    payload
}

fn valid_intent_v04_payload() -> Value {
    let mut payload = valid_intent_payload();
    payload["schema_version"] = json!("aos.ucf.intent.v0.4");
    payload["finality_profile"] = json!({
        "protocol_family": "ETHEREUM",
        "finality_profile_id": "eth-pos-casper-ffg-v1",
        "observed_state": "FINALIZED",
        "ack_implies_finality": false,
        "reorg_safe": true,
        "requires_independent_outcome_report": true
    });
    payload["fencing_guard"] = json!({
        "generation_epoch": 5,
        "fencing_token_id": "fence-token-res-ledger-transfer-01-gen-5",
        "fencing_scope_resource_id": "res-ledger-transfer-01",
        "allow_stale_generation": false
    });
    payload["partition_containment"] = json!({
        "on_partition_ambiguity": "HOLD_UNCONFIRMED",
        "allow_blind_retry_on_partition": false,
        "require_fencing_revalidation_after_heal": true
    });
    payload
}

fn is_forbidden_universal_token(token: &str) -> bool {
    let trimmed = token.trim();
    trimmed.is_empty()
        || trimmed.contains('*')
        || matches!(
            trimmed.to_ascii_lowercase().as_str(),
            "universal" | "global" | "any" | "all" | "wildcard"
        )
}

fn evaluate_v04_identity_scope_and_partition(
    binding: &Value,
    target_resource: &str,
    min_revocation_epoch: u64,
    revocation_feed_reachable: bool,
    observed_revocation_age_ms: u64,
) -> Result<(), String> {
    let scope = binding
        .get("binding_scope")
        .and_then(Value::as_object)
        .ok_or_else(|| "T-29: binding_scope ausente em payload v0.4".to_string())?;
    let scope_id = scope
        .get("scope_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "T-29: scope_id ausente".to_string())?;
    if is_forbidden_universal_token(scope_id) {
        return Err(format!(
            "T-29: scope_id universal ou curinga '{scope_id}' rejeitado fail-closed"
        ));
    }
    let allowed = scope
        .get("allowed_target_resources")
        .and_then(Value::as_array)
        .ok_or_else(|| "T-29: allowed_target_resources ausente".to_string())?;
    let mut target_matched = false;
    for entry in allowed {
        let res = entry
            .as_str()
            .ok_or_else(|| "T-29: recurso alvo inválido".to_string())?;
        if is_forbidden_universal_token(res) {
            return Err(format!(
                "T-29: recurso alvo universal ou curinga '{res}' rejeitado fail-closed"
            ));
        }
        if res == target_resource {
            target_matched = true;
        }
    }
    if !target_matched {
        return Err(format!(
            "T-29: recurso alvo '{target_resource}' fora de allowed_target_resources"
        ));
    }

    let policy = binding
        .get("partition_policy")
        .and_then(Value::as_object)
        .ok_or_else(|| "T-33: partition_policy ausente em payload v0.4".to_string())?;
    let max_age_ms = policy
        .get("revocation_freshness_max_age_ms")
        .and_then(Value::as_u64)
        .ok_or_else(|| "T-33: revocation_freshness_max_age_ms inválido".to_string())?;
    let epoch = binding
        .get("binding_revocation_epoch")
        .and_then(Value::as_u64)
        .ok_or_else(|| "T-33: binding_revocation_epoch inválido".to_string())?;

    if !revocation_feed_reachable {
        return Err("T-33: FAIL_CLOSED_HOLD — feed de revogação inalcançável sob partição".into());
    }
    if observed_revocation_age_ms > max_age_ms {
        return Err(format!(
            "T-33: FAIL_CLOSED_HOLD — revogação defasada ({observed_revocation_age_ms}ms > {max_age_ms}ms)"
        ));
    }
    if epoch < min_revocation_epoch {
        return Err(format!(
            "T-33: FAIL_CLOSED_HOLD — binding_revocation_epoch obsoleta ({epoch} < {min_revocation_epoch})"
        ));
    }
    Ok(())
}

fn evaluate_v04_intent_fencing_and_partition(
    intent: &Value,
    min_generation_epoch_by_resource: &mut BTreeMap<String, u64>,
    partition_ambiguous: bool,
) -> Result<u64, String> {
    if partition_ambiguous {
        return Err(
            "T-33: HOLD_UNCONFIRMED — despacho bloqueado fail-closed sob ambiguidade de partição"
                .to_string(),
        );
    }
    let k_idem_resource = intent
        .pointer("/k_idem/target_resource_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "T-31: k_idem.target_resource_id ausente".to_string())?;
    let guard = intent
        .get("fencing_guard")
        .and_then(Value::as_object)
        .ok_or_else(|| "T-31: fencing_guard ausente em payload v0.4".to_string())?;
    let scope_resource = guard
        .get("fencing_scope_resource_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "T-31: fencing_scope_resource_id ausente".to_string())?;
    if scope_resource != k_idem_resource {
        return Err(format!(
            "T-31: divergência de recurso de fencing ('{scope_resource}' != '{k_idem_resource}')"
        ));
    }
    let generation_epoch = guard
        .get("generation_epoch")
        .and_then(Value::as_u64)
        .ok_or_else(|| "T-31: generation_epoch inválido".to_string())?;
    let current_floor = min_generation_epoch_by_resource
        .get(scope_resource)
        .copied()
        .unwrap_or(1);
    if generation_epoch < current_floor {
        return Err(format!(
            "T-31: geração obsoleta rejeitada fail-closed ({generation_epoch} < {current_floor})"
        ));
    }
    min_generation_epoch_by_resource.insert(scope_resource.to_string(), generation_epoch);
    Ok(generation_epoch)
}

/// Onda A do fechamento v0.3 — Guardrails mecânicos T-29 (Identidade v0.4 escopada),
/// T-30 (Finalidade tipada por protocolo), T-31 (Generation Fencing monotônico) e
/// T-33 (Contenção fail-closed sob partição de rede).
#[test]
fn v03_identity_finality_fencing_partition_guards() {
    let identity_schema = load_schema(IDENTITY_SCHEMA_REL_PATH);
    let intent_schema = load_schema(INTENT_SCHEMA_REL_PATH);

    assert_eq!(
        identity_schema
            .pointer("/x-aos-contract/version")
            .and_then(Value::as_str),
        Some("0.4.0"),
        "AOS-IDENTITY-BINDING-001 deve declarar versão 0.4.0"
    );
    assert_eq!(
        intent_schema
            .pointer("/x-aos-contract/version")
            .and_then(Value::as_str),
        Some("0.4.0"),
        "AOS-INTENT-001 deve declarar versão 0.4.0"
    );

    // =========================================================================
    // T-29 — Identidade v0.4 (AOS-IDENTITY-BINDING-001): escopo fechado,
    // VERIFIED_IN_SCOPE, proibição de vínculo universal e UCF-I01 preservado.
    // =========================================================================
    let valid_id_v04 = valid_identity_binding_v04_payload();
    validate_against_schema(&identity_schema, &identity_schema, &valid_id_v04, "$")
        .expect("T-29: payload canônico AOS-IDENTITY-BINDING-001 v0.4 deve ser válido");
    evaluate_v04_identity_scope_and_partition(
        &valid_id_v04,
        "res-ledger-transfer-01",
        3,
        true,
        500,
    )
    .expect("T-29: consumidor deve aceitar vínculo escopado válido");

    // T-29.1: ausência de binding_scope em v0.4 falha fechado
    let mut missing_scope = valid_id_v04.clone();
    missing_scope
        .as_object_mut()
        .unwrap()
        .remove("binding_scope");
    assert!(
        validate_against_schema(&identity_schema, &identity_schema, &missing_scope, "$").is_err(),
        "T-29: payload v0.4 sem binding_scope deve falhar fechado"
    );

    // T-29.2: scope_kind = UNIVERSAL falha fechado
    let mut universal_kind = valid_id_v04.clone();
    universal_kind["binding_scope"]["scope_kind"] = json!("UNIVERSAL");
    assert!(
        validate_against_schema(&identity_schema, &identity_schema, &universal_kind, "$").is_err(),
        "T-29: scope_kind=UNIVERSAL deve falhar fechado"
    );

    // T-29.3: curinga '*' em scope_id ou allowed_target_resources falha fechado no schema
    let mut wildcard_scope = valid_id_v04.clone();
    wildcard_scope["binding_scope"]["scope_id"] = json!("scope:ucf:*");
    assert!(
        validate_against_schema(&identity_schema, &identity_schema, &wildcard_scope, "$").is_err(),
        "T-29: curinga em scope_id deve falhar fechado"
    );

    let mut wildcard_resource = valid_id_v04.clone();
    wildcard_resource["binding_scope"]["allowed_target_resources"] = json!(["res-ledger-*"]);
    assert!(
        validate_against_schema(&identity_schema, &identity_schema, &wildcard_resource, "$")
            .is_err(),
        "T-29: curinga em allowed_target_resources deve falhar fechado"
    );

    // T-29.4: lista vazia de recursos alvo falha fechado
    let mut empty_resources = valid_id_v04.clone();
    empty_resources["binding_scope"]["allowed_target_resources"] = json!([]);
    assert!(
        validate_against_schema(&identity_schema, &identity_schema, &empty_resources, "$").is_err(),
        "T-29: allowed_target_resources vazio deve falhar fechado"
    );

    // T-29.5: sentinela global/universal e recurso fora do escopo falham no consumidor
    let mut global_sentinel = valid_id_v04.clone();
    global_sentinel["binding_scope"]["scope_id"] = json!("global");
    assert!(
        evaluate_v04_identity_scope_and_partition(
            &global_sentinel,
            "res-ledger-transfer-01",
            3,
            true,
            500,
        )
        .is_err(),
        "T-29: scope_id='global' deve falhar fechado"
    );
    assert!(
        evaluate_v04_identity_scope_and_partition(
            &valid_id_v04,
            "res-unscoped-vault-99",
            3,
            true,
            500,
        )
        .is_err(),
        "T-29: recurso alvo fora de allowed_target_resources deve falhar fechado"
    );

    // T-29.6: UCF-I01 preservado em v0.4 (grants_arkhe_authority=true e REVOKED com token)
    let mut forged_v04_auth = valid_id_v04.clone();
    forged_v04_auth["grants_arkhe_authority"] = json!(true);
    assert!(
        validate_against_schema(&identity_schema, &identity_schema, &forged_v04_auth, "$").is_err(),
        "T-29: grants_arkhe_authority=true deve falhar fechado em v0.4"
    );
    let mut revoked_v04 = valid_id_v04.clone();
    revoked_v04["binding_lifecycle_state"] = json!("REVOKED");
    assert!(
        validate_against_schema(&identity_schema, &identity_schema, &revoked_v04, "$").is_err(),
        "T-29: REVOKED com authority_token_ref não nulo deve falhar fechado em v0.4"
    );

    // =========================================================================
    // T-30 — Finalidade v0.4 (AOS-INTENT-001): perfil tipado por protocolo,
    // sem enum universal e sem promoção de ACK para conclusão.
    // =========================================================================
    let valid_intent_v04 = valid_intent_v04_payload();
    validate_against_schema(&intent_schema, &intent_schema, &valid_intent_v04, "$")
        .expect("T-30: payload canônico AOS-INTENT-001 v0.4 (ETHEREUM) deve ser válido");

    // Perfis válidos em famílias distintas de protocolo
    let valid_protocol_profiles = [
        json!({
            "protocol_family": "WSS",
            "finality_profile_id": "wss-app-confirm-v1",
            "observed_state": "APPLICATION_CONFIRMED",
            "ack_implies_finality": false,
            "reorg_safe": false,
            "requires_independent_outcome_report": true
        }),
        json!({
            "protocol_family": "A2A",
            "finality_profile_id": "a2a-task-lifecycle-v1",
            "observed_state": "COMPLETED",
            "ack_implies_finality": false,
            "reorg_safe": false,
            "requires_independent_outcome_report": true
        }),
        json!({
            "protocol_family": "COSMOS_IBC",
            "finality_profile_id": "ibc-ics04-commit-v1",
            "observed_state": "COMMITTED",
            "ack_implies_finality": false,
            "reorg_safe": true,
            "requires_independent_outcome_report": true
        }),
        json!({
            "protocol_family": "GRPC",
            "finality_profile_id": "grpc-app-confirm-v1",
            "observed_state": "ACKED",
            "ack_implies_finality": false,
            "reorg_safe": false,
            "requires_independent_outcome_report": true
        }),
        json!({
            "protocol_family": "HTTP_WEBHOOK",
            "finality_profile_id": "webhook-delivery-v1",
            "observed_state": "DELIVERED",
            "ack_implies_finality": false,
            "reorg_safe": false,
            "requires_independent_outcome_report": true
        }),
    ];
    for profile in valid_protocol_profiles {
        let mut candidate = valid_intent_v04.clone();
        candidate["finality_profile"] = profile;
        validate_against_schema(&intent_schema, &intent_schema, &candidate, "$")
            .expect("T-30: perfil tipado de finalidade válido deve ser aceito");
    }

    // T-30.1: ausência de finality_profile em v0.4 falha fechado
    let mut missing_finality = valid_intent_v04.clone();
    missing_finality
        .as_object_mut()
        .unwrap()
        .remove("finality_profile");
    assert!(
        validate_against_schema(&intent_schema, &intent_schema, &missing_finality, "$").is_err(),
        "T-30: payload v0.4 sem finality_profile deve falhar fechado"
    );

    // T-30.2: enum universal e mistura cruzada de estados entre protocolos falham fechado
    let invalid_finality_profiles = [
        json!({
            "protocol_family": "UNIVERSAL",
            "finality_profile_id": "universal-finality-invalid",
            "observed_state": "FINALIZED",
            "ack_implies_finality": false,
            "reorg_safe": false,
            "requires_independent_outcome_report": true
        }),
        json!({
            "protocol_family": "WSS",
            "finality_profile_id": "wss-cross-state-invalid",
            "observed_state": "FINALIZED",
            "ack_implies_finality": false,
            "reorg_safe": false,
            "requires_independent_outcome_report": true
        }),
        json!({
            "protocol_family": "ETHEREUM",
            "finality_profile_id": "eth-cross-state-invalid",
            "observed_state": "APPLICATION_CONFIRMED",
            "ack_implies_finality": false,
            "reorg_safe": false,
            "requires_independent_outcome_report": true
        }),
        json!({
            "protocol_family": "WSS",
            "finality_profile_id": "wss-ack-finality-invalid",
            "observed_state": "DELIVERED",
            "ack_implies_finality": true,
            "reorg_safe": false,
            "requires_independent_outcome_report": true
        }),
        json!({
            "protocol_family": "ETHEREUM",
            "finality_profile_id": "eth-included-reorg-safe-invalid",
            "observed_state": "INCLUDED",
            "ack_implies_finality": false,
            "reorg_safe": true,
            "requires_independent_outcome_report": true
        }),
        json!({
            "protocol_family": "ETHEREUM",
            "finality_profile_id": "eth-reorged-reorg-safe-invalid",
            "observed_state": "REORGED",
            "ack_implies_finality": false,
            "reorg_safe": true,
            "requires_independent_outcome_report": true
        }),
        json!({
            "protocol_family": "COSMOS_IBC",
            "finality_profile_id": "ibc-timedout-reorg-safe-invalid",
            "observed_state": "TIMED_OUT",
            "ack_implies_finality": false,
            "reorg_safe": true,
            "requires_independent_outcome_report": true
        }),
        json!({
            "protocol_family": "A2A",
            "finality_profile_id": "a2a-no-outcome-report-invalid",
            "observed_state": "COMPLETED",
            "ack_implies_finality": false,
            "reorg_safe": false,
            "requires_independent_outcome_report": false
        }),
    ];
    for (idx, bad_profile) in invalid_finality_profiles.into_iter().enumerate() {
        let mut candidate = valid_intent_v04.clone();
        candidate["finality_profile"] = bad_profile;
        assert!(
            validate_against_schema(&intent_schema, &intent_schema, &candidate, "$").is_err(),
            "T-30: perfil de finalidade inválido #{idx} deveria ser rejeitado fail-closed"
        );
    }

    // =========================================================================
    // T-31 — Fencing v0.4 (AOS-INTENT-001): generation_epoch monotônico e
    // rejeição fail-closed de geração obsoleta ou recurso divergente.
    // =========================================================================
    let mut missing_fencing = valid_intent_v04.clone();
    missing_fencing
        .as_object_mut()
        .unwrap()
        .remove("fencing_guard");
    assert!(
        validate_against_schema(&intent_schema, &intent_schema, &missing_fencing, "$").is_err(),
        "T-31: payload v0.4 sem fencing_guard deve falhar fechado"
    );

    let mut zero_gen = valid_intent_v04.clone();
    zero_gen["fencing_guard"]["generation_epoch"] = json!(0);
    assert!(
        validate_against_schema(&intent_schema, &intent_schema, &zero_gen, "$").is_err(),
        "T-31: generation_epoch=0 deve falhar fechado"
    );

    let mut allow_stale_gen = valid_intent_v04.clone();
    allow_stale_gen["fencing_guard"]["allow_stale_generation"] = json!(true);
    assert!(
        validate_against_schema(&intent_schema, &intent_schema, &allow_stale_gen, "$").is_err(),
        "T-31: allow_stale_generation=true deve falhar fechado"
    );

    let mut empty_fence_token = valid_intent_v04.clone();
    empty_fence_token["fencing_guard"]["fencing_token_id"] = json!("   ");
    assert!(
        validate_against_schema(&intent_schema, &intent_schema, &empty_fence_token, "$").is_err(),
        "T-31: fencing_token_id em branco deve falhar fechado"
    );

    // Guarda monotônica de consumidor para generation fencing
    let mut fencing_floors = BTreeMap::new();
    assert_eq!(
        evaluate_v04_intent_fencing_and_partition(&valid_intent_v04, &mut fencing_floors, false)
            .expect("T-31: geração inicial 5 deve ser aceita"),
        5
    );

    let mut gen_6 = valid_intent_v04.clone();
    gen_6["fencing_guard"]["generation_epoch"] = json!(6);
    gen_6["fencing_guard"]["fencing_token_id"] = json!("fence-token-res-ledger-transfer-01-gen-6");
    assert_eq!(
        evaluate_v04_intent_fencing_and_partition(&gen_6, &mut fencing_floors, false)
            .expect("T-31: avanço monotônico para geração 6 deve ser aceito"),
        6
    );

    // Rollback/geração obsoleta (5 < 6) deve falhar fechado
    let err_stale_gen =
        evaluate_v04_intent_fencing_and_partition(&valid_intent_v04, &mut fencing_floors, false)
            .expect_err("T-31: geração obsoleta (5 < 6) deve falhar fechado");
    assert!(err_stale_gen.contains("T-31"));

    // Recurso de fencing divergente de k_idem.target_resource_id deve falhar fechado
    let mut wrong_fence_res = gen_6.clone();
    wrong_fence_res["fencing_guard"]["fencing_scope_resource_id"] = json!("res-other-account-99");
    let err_wrong_res =
        evaluate_v04_intent_fencing_and_partition(&wrong_fence_res, &mut fencing_floors, false)
            .expect_err("T-31: divergência de recurso de fencing deve falhar fechado");
    assert!(err_wrong_res.contains("T-31"));

    // =========================================================================
    // T-33 — Partição de Rede v0.4 (AOS-IDENTITY-BINDING-001 + AOS-INTENT-001):
    // revogação inalcançável/defasada -> FAIL_CLOSED_HOLD; ambiguidade de
    // partição -> HOLD_UNCONFIRMED; revalidação de fencing pós-cicatrização.
    // =========================================================================
    let mut missing_part_policy = valid_id_v04.clone();
    missing_part_policy
        .as_object_mut()
        .unwrap()
        .remove("partition_policy");
    assert!(
        validate_against_schema(
            &identity_schema,
            &identity_schema,
            &missing_part_policy,
            "$"
        )
        .is_err(),
        "T-33: payload identidade v0.4 sem partition_policy deve falhar fechado"
    );

    let mut stale_rev_allowed = valid_id_v04.clone();
    stale_rev_allowed["partition_policy"]["allow_stale_revocation_under_partition"] = json!(true);
    assert!(
        validate_against_schema(&identity_schema, &identity_schema, &stale_rev_allowed, "$")
            .is_err(),
        "T-33: allow_stale_revocation_under_partition=true deve falhar fechado"
    );

    let mut bypass_unreachable = valid_id_v04.clone();
    bypass_unreachable["partition_policy"]["on_revocation_unreachable"] = json!("ALLOW_CACHED");
    assert!(
        validate_against_schema(&identity_schema, &identity_schema, &bypass_unreachable, "$")
            .is_err(),
        "T-33: on_revocation_unreachable diferente de FAIL_CLOSED_HOLD deve falhar fechado"
    );

    let mut zero_freshness = valid_id_v04.clone();
    zero_freshness["partition_policy"]["revocation_freshness_max_age_ms"] = json!(0);
    assert!(
        validate_against_schema(&identity_schema, &identity_schema, &zero_freshness, "$").is_err(),
        "T-33: revocation_freshness_max_age_ms=0 deve falhar fechado"
    );

    let mut missing_part_containment = valid_intent_v04.clone();
    missing_part_containment
        .as_object_mut()
        .unwrap()
        .remove("partition_containment");
    assert!(
        validate_against_schema(
            &intent_schema,
            &intent_schema,
            &missing_part_containment,
            "$"
        )
        .is_err(),
        "T-33: payload intenção v0.4 sem partition_containment deve falhar fechado"
    );

    let mut promote_on_partition = valid_intent_v04.clone();
    promote_on_partition["partition_containment"]["on_partition_ambiguity"] =
        json!("PROMOTE_COMPLETED");
    assert!(
        validate_against_schema(&intent_schema, &intent_schema, &promote_on_partition, "$")
            .is_err(),
        "T-33: on_partition_ambiguity diferente de HOLD_UNCONFIRMED deve falhar fechado"
    );

    let mut blind_retry_on_partition = valid_intent_v04.clone();
    blind_retry_on_partition["partition_containment"]["allow_blind_retry_on_partition"] =
        json!(true);
    assert!(
        validate_against_schema(
            &intent_schema,
            &intent_schema,
            &blind_retry_on_partition,
            "$"
        )
        .is_err(),
        "T-33: allow_blind_retry_on_partition=true deve falhar fechado"
    );

    let mut skip_heal_revalidation = valid_intent_v04.clone();
    skip_heal_revalidation["partition_containment"]["require_fencing_revalidation_after_heal"] =
        json!(false);
    assert!(
        validate_against_schema(&intent_schema, &intent_schema, &skip_heal_revalidation, "$")
            .is_err(),
        "T-33: require_fencing_revalidation_after_heal=false deve falhar fechado"
    );

    // Simulação determinística de partição de rede e cicatrização
    let err_unreachable = evaluate_v04_identity_scope_and_partition(
        &valid_id_v04,
        "res-ledger-transfer-01",
        3,
        false,
        100,
    )
    .expect_err("T-33: feed de revogação inalcançável deve produzir FAIL_CLOSED_HOLD");
    assert!(err_unreachable.contains("FAIL_CLOSED_HOLD"));

    let err_stale_age = evaluate_v04_identity_scope_and_partition(
        &valid_id_v04,
        "res-ledger-transfer-01",
        3,
        true,
        30_001,
    )
    .expect_err("T-33: revogação acima de revocation_freshness_max_age_ms deve falhar fechado");
    assert!(err_stale_age.contains("FAIL_CLOSED_HOLD"));

    let err_stale_epoch = evaluate_v04_identity_scope_and_partition(
        &valid_id_v04,
        "res-ledger-transfer-01",
        4,
        true,
        100,
    )
    .expect_err("T-33: binding_revocation_epoch defasada sob partição deve falhar fechado");
    assert!(err_stale_epoch.contains("FAIL_CLOSED_HOLD"));

    let err_partition_ambiguous =
        evaluate_v04_intent_fencing_and_partition(&gen_6, &mut fencing_floors, true)
            .expect_err("T-33: ambiguidade de partição deve reter em HOLD_UNCONFIRMED");
    assert!(err_partition_ambiguous.contains("HOLD_UNCONFIRMED"));

    // Pós-cicatrização: piso de fencing avança para 8; geração pré-partição (6) falha e 8 passa
    fencing_floors.insert("res-ledger-transfer-01".to_string(), 8);
    assert!(
        evaluate_v04_intent_fencing_and_partition(&gen_6, &mut fencing_floors, false).is_err(),
        "T-33: intenção pré-partição (gen=6) após cicatrização (piso=8) deve falhar fechado"
    );
    let mut post_heal_gen_8 = gen_6;
    post_heal_gen_8["fencing_guard"]["generation_epoch"] = json!(8);
    post_heal_gen_8["fencing_guard"]["fencing_token_id"] =
        json!("fence-token-res-ledger-transfer-01-gen-8");
    validate_against_schema(&intent_schema, &intent_schema, &post_heal_gen_8, "$")
        .expect("T-33: intenção revalidada pós-partição deve satisfazer o schema v0.4");
    assert_eq!(
        evaluate_v04_intent_fencing_and_partition(&post_heal_gen_8, &mut fencing_floors, false)
            .expect("T-33: intenção revalidada pós-cicatrização (gen=8) deve ser aceita"),
        8
    );
}

const UCF_ADAPTER_INTERFACE_CONTRACT_REL_PATH: &str =
    "../../docs/contracts/ARKHE-OS-UCF-ADAPTER-INTERFACE-CONTRACT-v0.1-draft.json";
const UCF_BASELINE_STATUS_REL_PATH: &str = "../../docs/contracts/AOS-UCF-BASELINE-STATUS.json";
const CONTRACTS_GUARD_WORKFLOW_REL_PATH: &str = "../../.github/workflows/contracts-guard.yml";
const PQC_TRANSITION_POLICY_ID: &str =
    "https://arkhe.computer/schemas/aos/v1/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json";
fn validate_ucf_baseline_pqc_policy_ref(baseline: &Value) -> Result<(), String> {
    let pqc_ref = baseline
        .get("pqc_transition_policy_ref")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            "FAIL_CLOSED: pqc_transition_policy_ref ausente em AOS-UCF-BASELINE-STATUS.json"
                .to_string()
        })?;
    for (field, expected) in [
        ("contract_id", "AOS-PQC-TRANSITION-POLICY-v0.1"),
        ("consumption_mode", "IMMUTABLE_REFERENCE_ONLY"),
        ("canonical_schema_id", PQC_TRANSITION_POLICY_ID),
        (
            "canonical_path",
            "docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json",
        ),
        ("schema_ref", PQC_TRANSITION_POLICY_ID),
        ("cutoff_date", "2028-01-01"),
        ("ed25519_sign_post_cutoff", "disallowed"),
        ("ed25519_verify_post_cutoff_mode", "legacy-use"),
        (
            "ed25519_verify_post_cutoff_requirement",
            "legacy-provenance",
        ),
        (
            "rejection_code_post_2028",
            "ED25519_SIGN_DISALLOWED_POST_2028",
        ),
    ] {
        if pqc_ref.get(field).and_then(Value::as_str) != Some(expected) {
            return Err(format!(
                "FAIL_CLOSED: pqc_transition_policy_ref.{field} divergente em AOS-UCF-BASELINE-STATUS.json (esperado '{expected}')"
            ));
        }
    }
    if pqc_ref.get("redefined").and_then(Value::as_bool) != Some(false) {
        return Err(
            "FAIL_CLOSED: pqc_transition_policy_ref.redefined deve ser false em AOS-UCF-BASELINE-STATUS.json"
                .to_string(),
        );
    }
    Ok(())
}

fn validate_ucf_adapter_interface_contract(doc: &Value) -> Result<(), String> {
    if doc.get("contract_id").and_then(Value::as_str)
        != Some("ARKHE-OS-UCF-ADAPTER-INTERFACE-CONTRACT-v0.1-draft")
    {
        return Err("contract_id divergente do contrato normativo v0.1-draft".to_string());
    }

    // 1. Disciplina epistêmica e travas de governança
    let epistemic = doc
        .get("epistemic_discipline")
        .and_then(Value::as_object)
        .ok_or_else(|| "epistemic_discipline ausente".to_string())?;
    if epistemic.get("implementation_lock").and_then(Value::as_str)
        != Some("IMPLEMENTATION_NOT_AUTHORIZED")
    {
        return Err("trava IMPLEMENTATION_NOT_AUTHORIZED ausente ou violada".to_string());
    }
    if epistemic.get("freeze_lock").and_then(Value::as_str) != Some("FREEZE_NOT_AUTHORIZED") {
        return Err("trava FREEZE_NOT_AUTHORIZED ausente ou violada".to_string());
    }
    if epistemic
        .get("computed_locally_equals_verified")
        .and_then(Value::as_bool)
        != Some(false)
    {
        return Err("computed_locally_equals_verified deve ser false".to_string());
    }

    // 2. Fronteiras de não-duplicação (AOS-AUTH-001, AOS-EFFECT-001, AOS-RECOVERY-001, Warden/HumanBoundary, AOS-PQC-TRANSITION-POLICY-v0.1)
    let boundaries = doc
        .get("non_duplication_boundaries")
        .and_then(Value::as_object)
        .ok_or_else(|| "non_duplication_boundaries ausente".to_string())?;
    for (key, expected_id) in [
        ("AOS-AUTH-001", Some(CORE_AUTH_ID)),
        ("AOS-EFFECT-001", Some(CORE_EFFECT_ID)),
        ("AOS-RECOVERY-001", Some(CORE_RECOVERY_ID)),
        ("Warden_HumanBoundary", None),
        (
            "AOS-PQC-TRANSITION-POLICY-v0.1",
            Some(PQC_TRANSITION_POLICY_ID),
        ),
    ] {
        let entry = boundaries
            .get(key)
            .and_then(Value::as_object)
            .ok_or_else(|| format!("fronteira de não-duplicação ausente: {key}"))?;
        if entry.get("redefined").and_then(Value::as_bool) != Some(false) {
            return Err(format!("fronteira {key} não pode ter redefined != false"));
        }
        if let Some(schema_id) = expected_id {
            if entry.get("canonical_schema_id").and_then(Value::as_str) != Some(schema_id) {
                return Err(format!(
                    "fronteira {key} deve referenciar canonical_schema_id imutável '{schema_id}'"
                ));
            }
        }
    }
    let pqc_boundary = &boundaries["AOS-PQC-TRANSITION-POLICY-v0.1"];
    if pqc_boundary.get("consumption_mode").and_then(Value::as_str)
        != Some("IMMUTABLE_REFERENCE_ONLY")
        || pqc_boundary.get("cutoff_date").and_then(Value::as_str) != Some("2028-01-01")
        || pqc_boundary
            .get("rejection_code_post_2028")
            .and_then(Value::as_str)
            != Some("ED25519_SIGN_DISALLOWED_POST_2028")
    {
        return Err(
            "fronteira AOS-PQC-TRANSITION-POLICY-v0.1 deve declarar consumo read-only (IMMUTABLE_REFERENCE_ONLY), corte 2028-01-01 e código ED25519_SIGN_DISALLOWED_POST_2028".to_string(),
        );
    }

    // 3. Cobertura integral e não-colapso dos 11 planos P0..P10
    let expected_planes: BTreeSet<String> = (0..=10).map(|i| format!("P{i}")).collect();
    let planes = doc
        .get("planes")
        .and_then(Value::as_array)
        .ok_or_else(|| "planes ausente".to_string())?;
    let mut seen_planes = BTreeSet::new();
    let mut plane_to_modules: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for plane in planes {
        let obj = plane
            .as_object()
            .ok_or_else(|| "entrada de planes deve ser objeto".to_string())?;
        let pid = obj
            .get("plane_id")
            .and_then(Value::as_str)
            .ok_or_else(|| "plane_id ausente".to_string())?;
        if !seen_planes.insert(pid.to_string()) {
            return Err(format!("plano duplicado: {pid}"));
        }
        for flag in [
            "collapses_identity_authority",
            "collapses_causality_trace",
            "collapses_ack_completed",
            "redefines_core_contracts",
        ] {
            if obj.get(flag).and_then(Value::as_bool) != Some(false) {
                return Err(format!("plano {pid} violou invariante {flag}=false"));
            }
        }
        let mods = obj
            .get("ucf_modules")
            .and_then(Value::as_array)
            .ok_or_else(|| format!("ucf_modules ausente em {pid}"))?;
        if mods.is_empty() {
            return Err(format!("plano {pid} sem módulos UCF atribuídos"));
        }
        let mut mod_set = BTreeSet::new();
        for m in mods {
            let mid = m
                .as_str()
                .ok_or_else(|| format!("ucf_modules inválido em {pid}"))?;
            mod_set.insert(mid.to_string());
        }
        plane_to_modules.insert(pid.to_string(), mod_set);
    }
    if seen_planes != expected_planes {
        return Err(format!(
            "planos P0–P10 incompletos: esperado={expected_planes:?}, obtido={seen_planes:?}"
        ));
    }

    // 4. Cobertura integral e bijetiva dos 20 módulos UCF-M01..M20
    let expected_modules: BTreeSet<String> = (1..=20).map(|i| format!("UCF-M{i:02}")).collect();
    let modules = doc
        .get("ucf_modules")
        .and_then(Value::as_array)
        .ok_or_else(|| "ucf_modules ausente".to_string())?;
    let mut seen_modules = BTreeSet::new();
    let mut modules_in_planes = BTreeSet::new();

    for module in modules {
        let obj = module
            .as_object()
            .ok_or_else(|| "entrada de ucf_modules deve ser objeto".to_string())?;
        let mid = obj
            .get("module_id")
            .and_then(Value::as_str)
            .ok_or_else(|| "module_id ausente".to_string())?;
        let primary_plane = obj
            .get("primary_plane")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("primary_plane ausente em {mid}"))?;
        if !seen_modules.insert(mid.to_string()) {
            return Err(format!("módulo duplicado: {mid}"));
        }
        if obj.get("redefines_core_contracts").and_then(Value::as_bool) != Some(false) {
            return Err(format!(
                "módulo {mid} violou redefines_core_contracts=false"
            ));
        }
        let plane_mods = plane_to_modules.get(primary_plane).ok_or_else(|| {
            format!("módulo {mid} referencia plano desconhecido '{primary_plane}'")
        })?;
        if !plane_mods.contains(mid) {
            return Err(format!(
                "divergência bidirecional: módulo {mid} declara primary_plane={primary_plane} mas está ausente em planes[].ucf_modules"
            ));
        }
        modules_in_planes.insert(mid.to_string());
    }
    if seen_modules != expected_modules {
        return Err(format!(
            "módulos UCF-M01..M20 incompletos: esperado={expected_modules:?}, obtido={seen_modules:?}"
        ));
    }
    let flattened_plane_mods: BTreeSet<String> = plane_to_modules
        .values()
        .flat_map(|s| s.iter().cloned())
        .collect();
    if flattened_plane_mods != expected_modules || modules_in_planes != expected_modules {
        return Err(format!(
            "mapeamento P0–P10 <-> UCF-M01..M20 não é bijetivo: {flattened_plane_mods:?}"
        ));
    }

    // 5. Cobertura integral dos 15 requisitos UCF-REQ-001..015
    let expected_reqs: BTreeSet<String> = (1..=15).map(|i| format!("UCF-REQ-{i:03}")).collect();
    let reqs = doc
        .get("ucf_requirements")
        .and_then(Value::as_array)
        .ok_or_else(|| "ucf_requirements ausente".to_string())?;
    let mut seen_reqs = BTreeSet::new();
    for req in reqs {
        let obj = req
            .as_object()
            .ok_or_else(|| "entrada de ucf_requirements deve ser objeto".to_string())?;
        let rid = obj
            .get("req_id")
            .and_then(Value::as_str)
            .ok_or_else(|| "req_id ausente".to_string())?;
        if !seen_reqs.insert(rid.to_string()) {
            return Err(format!("requisito duplicado: {rid}"));
        }
        let req_planes = obj
            .get("planes")
            .and_then(Value::as_array)
            .ok_or_else(|| format!("planes ausente em {rid}"))?;
        if req_planes.is_empty() {
            return Err(format!("requisito {rid} sem planos associados"));
        }
        for p in req_planes {
            let pstr = p
                .as_str()
                .ok_or_else(|| format!("plano inválido em {rid}"))?;
            if !expected_planes.contains(pstr) {
                return Err(format!(
                    "requisito {rid} referencia plano inválido '{pstr}'"
                ));
            }
        }
        let req_mods = obj
            .get("modules")
            .and_then(Value::as_array)
            .ok_or_else(|| format!("modules ausente em {rid}"))?;
        if req_mods.is_empty() {
            return Err(format!("requisito {rid} sem módulos associados"));
        }
        for m in req_mods {
            let mstr = m
                .as_str()
                .ok_or_else(|| format!("módulo inválido em {rid}"))?;
            if !expected_modules.contains(mstr) {
                return Err(format!(
                    "requisito {rid} referencia módulo inválido '{mstr}'"
                ));
            }
        }
    }
    if seen_reqs != expected_reqs {
        return Err(format!(
            "requisitos UCF-REQ-001..015 incompletos: esperado={expected_reqs:?}, obtido={seen_reqs:?}"
        ));
    }

    Ok(())
}

/// Guardrail 1 — Teste de consumidor que falha fechado se
/// `docs/contracts/ARKHE-OS-UCF-ADAPTER-INTERFACE-CONTRACT-v0.1-draft.json` for deletado,
/// omitir qualquer plano `P0–P10`, módulo `UCF-M01..M20` ou requisito `UCF-REQ-001..015`,
/// colapsar identidade/autoridade/causalidade/efeito ou redefinir contratos centrais.
#[test]
fn ucf_adapter_interface_contract_enforces_p0_p10_m01_m20_req001_015_and_non_duplication() {
    let full_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join(UCF_ADAPTER_INTERFACE_CONTRACT_REL_PATH);
    let raw = fs::read_to_string(&full_path).unwrap_or_else(|err| {
        panic!(
            "FAIL_CLOSED: contrato normativo obrigatório ausente em '{}': {err}",
            full_path.display()
        )
    });

    // O contrato publicado deve obedecer estritamente AOS-JSON-C14N-1.
    let contract = arkhe_usf::aos_json_c14n_1::parse_aos_json_c14n_1_bytes(raw.as_bytes(), true)
        .expect(
            "ARKHE-OS-UCF-ADAPTER-INTERFACE-CONTRACT-v0.1-draft.json deve obedecer AOS-JSON-C14N-1",
        );

    validate_ucf_adapter_interface_contract(&contract)
        .expect("contrato publicado deve satisfazer integralmente P0–P10, UCF-M01..M20, UCF-REQ-001..015 e não-duplicação");

    // Negativo 1: remover qualquer plano P0..P10 deve falhar fechado.
    let mut missing_plane = contract.clone();
    missing_plane["planes"].as_array_mut().unwrap().pop();
    assert!(
        validate_ucf_adapter_interface_contract(&missing_plane).is_err(),
        "ausência de plano em P0–P10 deve falhar fechado"
    );

    // Negativo 2: remover qualquer módulo UCF-M01..M20 deve falhar fechado.
    let mut missing_module = contract.clone();
    missing_module["ucf_modules"].as_array_mut().unwrap().pop();
    assert!(
        validate_ucf_adapter_interface_contract(&missing_module).is_err(),
        "ausência de módulo em UCF-M01..M20 deve falhar fechado"
    );

    // Negativo 3: remover qualquer requisito UCF-REQ-001..015 deve falhar fechado.
    let mut missing_req = contract.clone();
    missing_req["ucf_requirements"]
        .as_array_mut()
        .unwrap()
        .pop();
    assert!(
        validate_ucf_adapter_interface_contract(&missing_req).is_err(),
        "ausência de requisito em UCF-REQ-001..015 deve falhar fechado"
    );

    // Negativo 4: colapsar identidade/autoridade, causalidade/trace, ACK/COMPLETED ou redefinir núcleo deve falhar fechado.
    for collapse_flag in [
        "collapses_identity_authority",
        "collapses_causality_trace",
        "collapses_ack_completed",
        "redefines_core_contracts",
    ] {
        let mut collapsed = contract.clone();
        collapsed["planes"][0][collapse_flag] = json!(true);
        assert!(
            validate_ucf_adapter_interface_contract(&collapsed).is_err(),
            "colapso via {collapse_flag}=true deve falhar fechado"
        );
    }

    // Negativo 5: redefinir AOS-AUTH-001 / AOS-EFFECT-001 / AOS-RECOVERY-001 / Warden_HumanBoundary / AOS-PQC-TRANSITION-POLICY-v0.1 deve falhar fechado.
    for boundary_key in [
        "AOS-AUTH-001",
        "AOS-EFFECT-001",
        "AOS-RECOVERY-001",
        "Warden_HumanBoundary",
        "AOS-PQC-TRANSITION-POLICY-v0.1",
    ] {
        let mut redefined = contract.clone();
        redefined["non_duplication_boundaries"][boundary_key]["redefined"] = json!(true);
        assert!(
            validate_ucf_adapter_interface_contract(&redefined).is_err(),
            "redefinição da fronteira {boundary_key} deve falhar fechado"
        );
    }

    // Referência read-only a AOS-PQC-TRANSITION-POLICY-v0.1 em AOS-UCF-BASELINE-STATUS.json
    let baseline_path = Path::new(env!("CARGO_MANIFEST_DIR")).join(UCF_BASELINE_STATUS_REL_PATH);
    let baseline_raw = fs::read_to_string(&baseline_path).unwrap_or_else(|err| {
        panic!(
            "FAIL_CLOSED: AOS-UCF-BASELINE-STATUS.json ausente em '{}': {err}",
            baseline_path.display()
        )
    });
    let baseline =
        arkhe_usf::aos_json_c14n_1::parse_aos_json_c14n_1_bytes(baseline_raw.as_bytes(), true)
            .expect("AOS-UCF-BASELINE-STATUS.json deve obedecer AOS-JSON-C14N-1");
    validate_ucf_baseline_pqc_policy_ref(&baseline)
        .expect("AOS-UCF-BASELINE-STATUS.json deve declarar referência read-only válida a AOS-PQC-TRANSITION-POLICY-v0.1");

    let mut baseline_missing_pqc = baseline.clone();
    baseline_missing_pqc
        .as_object_mut()
        .unwrap()
        .remove("pqc_transition_policy_ref");
    assert!(
        validate_ucf_baseline_pqc_policy_ref(&baseline_missing_pqc).is_err(),
        "ausência de pqc_transition_policy_ref em AOS-UCF-BASELINE-STATUS.json deve falhar fechado"
    );

    let mut baseline_drifted_cutoff = baseline.clone();
    baseline_drifted_cutoff["pqc_transition_policy_ref"]["cutoff_date"] = json!("2030-01-01");
    assert!(
        validate_ucf_baseline_pqc_policy_ref(&baseline_drifted_cutoff).is_err(),
        "deriva em pqc_transition_policy_ref.cutoff_date em AOS-UCF-BASELINE-STATUS.json deve falhar fechado"
    );

    // Negativo 6: remover travas IMPLEMENTATION_NOT_AUTHORIZED ou FREEZE_NOT_AUTHORIZED deve falhar fechado.
    let mut unlocked_impl = contract.clone();
    unlocked_impl["epistemic_discipline"]["implementation_lock"] = json!("AUTHORIZED");
    assert!(
        validate_ucf_adapter_interface_contract(&unlocked_impl).is_err(),
        "promoção indevida de implementation_lock deve falhar fechado"
    );

    let mut unlocked_freeze = contract.clone();
    unlocked_freeze["epistemic_discipline"]["freeze_lock"] = json!("FREEZE_AUTHORIZED");
    assert!(
        validate_ucf_adapter_interface_contract(&unlocked_freeze).is_err(),
        "promoção indevida de freeze_lock deve falhar fechado"
    );

    // Paridade CI: `ci_conformance_gate` de `ARKHE-OS-UCF-ADAPTER-INTERFACE-CONTRACT-v0.1-draft.json`
    // e `.github/workflows/contracts-guard.yml` devem exigir o job `aos-json-c14n-ucf-guard`,
    // os caminhos gatilho (incluindo `tools/scripts/verify_aos_ucf_s0_s9.py` em `push.paths` e
    // `pull_request.paths`) e todos os comandos normativos exigidos (incluindo
    // `verify_aos_ucf_s0_s9.py --mode self-test` e `--test aos_ucf_protocol_catalog_test`).
    let ci_gate = contract
        .get("ci_conformance_gate")
        .and_then(Value::as_object)
        .expect("ci_conformance_gate ausente em ARKHE-OS-UCF-ADAPTER-INTERFACE-CONTRACT-v0.1-draft.json");
    let contract_trigger_paths: Vec<&str> = ci_gate
        .get("required_trigger_paths")
        .and_then(Value::as_array)
        .expect("ci_conformance_gate.required_trigger_paths ausente")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let contract_checks: Vec<&str> = ci_gate
        .get("required_checks")
        .and_then(Value::as_array)
        .expect("ci_conformance_gate.required_checks ausente")
        .iter()
        .filter_map(Value::as_str)
        .collect();

    let workflow_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join(CONTRACTS_GUARD_WORKFLOW_REL_PATH);
    let workflow_raw = fs::read_to_string(&workflow_path)
        .expect(".github/workflows/contracts-guard.yml deve existir");
    assert!(
        workflow_raw.contains("aos-json-c14n-ucf-guard:"),
        "job aos-json-c14n-ucf-guard ausente em .github/workflows/contracts-guard.yml"
    );
    for required_path in [
        "docs/contracts/**",
        "docs/contracts/AOS-PQC-TRANSITION-POLICY-*",
        "scripts/verify_aos_pqc_transition_policy.py",
        "tests/test_ucf_semantic_arbitration_contract.py",
        "tools/scripts/verify_aos_json_c14n_1.py",
        "tools/scripts/verify_aos_ucf_s0_s9.py",
        "crates/arkhe-usf/**",
        "crates/arkhe-os-core/**",
        "crates/arkhe-os-wormgraph/**",
        "crates/arkhe-ai-mcp/**",
    ] {
        assert!(
            contract_trigger_paths.contains(&required_path),
            "gatilho '{required_path}' ausente em ci_conformance_gate.required_trigger_paths"
        );
        assert!(
            workflow_raw.contains(required_path),
            "gatilho '{required_path}' ausente em .github/workflows/contracts-guard.yml"
        );
    }
    assert!(
        workflow_raw
            .matches("'tools/scripts/verify_aos_ucf_s0_s9.py'")
            .count()
            >= 2,
        "gatilho 'tools/scripts/verify_aos_ucf_s0_s9.py' deve estar presente em push.paths e pull_request.paths de .github/workflows/contracts-guard.yml"
    );
    assert!(
        contract_checks
            .contains(&"python3 -O tools/scripts/verify_aos_ucf_s0_s9.py --mode self-test"),
        "verificador 'python3 -O tools/scripts/verify_aos_ucf_s0_s9.py --mode self-test' ausente em ci_conformance_gate.required_checks"
    );
    assert!(
        contract_checks
            .iter()
            .any(|cmd| cmd.contains("cargo test --locked -p arkhe-usf")
                && cmd.contains("--test aos_ucf_protocol_catalog_test")),
        "'--test aos_ucf_protocol_catalog_test' ausente em ci_conformance_gate.required_checks"
    );
    for required_cmd in [
        "python3 -O scripts/verify_aos_pqc_transition_policy.py --self-test --json",
        "python3 -O -m pytest tests/test_ucf_semantic_arbitration_contract.py -q",
        "python3 -O tools/scripts/verify_aos_json_c14n_1.py",
        "python3 -O tools/scripts/verify_aos_ucf_s0_s9.py --mode self-test",
        "python3 -O tests/test_arkhe_hardware_canonicalization_contract.py",
        "cargo test --locked -p arkhe-usf",
        "--test aos_json_c14n_1_conformance_test",
        "--test arkhe_hardware_c14n_v01_conformance_test",
        "--test aos_ucf_adapter_manifest_s0_s2_test",
        "--test aos_ucf_adapter_manifest_s0_s9_test",
        "--test aos_ucf_boundary_contracts_test",
        "--test aos_ucf_protocol_catalog_test",
        "--test aos_ucf_risk_formula_test",
        "--test aos_ucf_v03_adversarial_invariants_test",
        "--test ucf_chaos_ct001_ct012_contract_test",
        "cargo test --locked -p arkhe-os-core --test aos_terminology_and_epistemic_guard_test",
        "cargo test --locked -p arkhe-ai-mcp --test ucf_p10_boundary_invariants_test",
    ] {
        assert!(
            contract_checks
                .iter()
                .any(|check| check.contains(required_cmd)),
            "comando obrigatório ausente em ci_conformance_gate.required_checks: '{required_cmd}'"
        );
        assert!(
            workflow_raw.contains(required_cmd),
            "comando obrigatório ausente no job aos-json-c14n-ucf-guard: '{required_cmd}'"
        );
    }
}

fn collect_schema_patterns(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            if let Some(Value::String(pat)) = map.get("pattern") {
                out.push(pat.clone());
            }
            for child in map.values() {
                collect_schema_patterns(child, out);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_schema_patterns(item, out);
            }
        }
        _ => {}
    }
}

fn assert_draft_2020_12_schema_compiles(
    schema: &Value,
    expected_id: &str,
    expected_digest_field: &str,
) -> Vec<String> {
    assert_eq!(
        schema.get("$schema").and_then(Value::as_str),
        Some(JSON_SCHEMA_DRAFT_2020_12),
        "schema '{expected_id}' deve declarar $schema Draft 2020-12"
    );
    assert_eq!(
        schema.get("$id").and_then(Value::as_str),
        Some(expected_id),
        "schema deve declarar $id canônico '{expected_id}'"
    );
    assert_eq!(
        schema.get("type").and_then(Value::as_str),
        Some("object"),
        "schema '{expected_id}' deve declarar type=object na raiz"
    );
    assert_eq!(
        schema.get("additionalProperties").and_then(Value::as_bool),
        Some(false),
        "schema '{expected_id}' deve fechar additionalProperties=false na raiz"
    );

    let mut refs = Vec::new();
    arkhe_usf::schemas::collect_schema_refs(schema, &mut refs);
    assert!(
        !refs.is_empty(),
        "schema '{expected_id}' deve definir e referenciar $defs locais"
    );
    for r in &refs {
        resolve_local_ref(schema, r).unwrap_or_else(|err| {
            panic!("falha de compilação Draft 2020-12 em '{expected_id}' ao resolver $ref '{r}': {err}")
        });
    }

    let mut patterns = Vec::new();
    collect_schema_patterns(schema, &mut patterns);
    for pat in &patterns {
        matches_supported_pattern(pat, "probe").unwrap_or_else(|err| {
            panic!("padrão regex inválido/não suportado em '{expected_id}': {err}")
        });
    }

    let digest_contract = schema
        .pointer("/x-aos-contract/digest_contract")
        .and_then(Value::as_object)
        .unwrap_or_else(|| {
            panic!("schema '{expected_id}' deve declarar x-aos-contract.digest_contract")
        });
    assert_eq!(
        digest_contract.get("digest_field").and_then(Value::as_str),
        Some(expected_digest_field)
    );
    assert_eq!(
        digest_contract
            .get("canonicalization_profile")
            .and_then(Value::as_str),
        Some(arkhe_usf::aos_json_c14n_1::AOS_JSON_C14N_1_PROFILE_ID)
    );
    assert_eq!(
        digest_contract.get("algorithm").and_then(Value::as_str),
        Some("SHA-256")
    );

    let excluded_fields: Vec<String> = digest_contract
        .get("excluded_fields")
        .and_then(Value::as_array)
        .expect("digest_contract.excluded_fields deve ser array")
        .iter()
        .map(|v| {
            v.as_str()
                .expect("entrada de excluded_fields deve ser string")
                .to_string()
        })
        .collect();
    assert!(
        excluded_fields.iter().any(|f| f == expected_digest_field),
        "excluded_fields de '{expected_id}' deve excluir '{expected_digest_field}'"
    );
    for envelope_field in arkhe_usf::aos_json_c14n_1::FORBIDDEN_ENVELOPE_PAYLOAD_FIELDS {
        assert!(
            excluded_fields.iter().any(|f| f == envelope_field),
            "excluded_fields de '{expected_id}' deve excluir campo de envelope AOS-JSON-C14N-1 '{envelope_field}'"
        );
    }

    excluded_fields
}

fn compute_excluded_fields_digest(doc: &Value, excluded_fields: &[String]) -> String {
    let mut stripped = doc.clone();
    let map = stripped
        .as_object_mut()
        .expect("documento para cálculo de digest deve ser objeto JSON");
    for field in excluded_fields {
        map.remove(field);
    }
    let raw = serde_json::to_vec(&stripped).expect("serialização JSON para cálculo de digest");
    let canonical = arkhe_usf::aos_json_c14n_1::canonicalize_aos_json_c14n_1(
        &raw,
        &arkhe_usf::aos_json_c14n_1::CanonicalizeOptions::default(),
    )
    .expect("documento sem campos excluídos deve canonicalizar sob AOS-JSON-C14N-1");
    format!("sha256:{}", canonical.sha256_hex)
}

fn synthetic_tcp_psdl_declaration(excluded_fields: &[String]) -> Value {
    let mut doc = json!({
        "schema_version": "aos.ucf.psdl.v0.1",
        "contract_id": "ARKHE-OS-PSDL-SCHEMA-v0.1",
        "psd_id": "PSD-UCF-NET-001-TCP-v0.1",
        "protocol_id": "UCF-NET-001",
        "protocol_name": "TCP",
        "version_profile": "RFC 9293 (TCP)",
        "domain": "UCF-NET",
        "layer": "P2",
        "declaration_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        "epistemic_boundary": {
            "promoted_to_verified": false,
            "grants_arkhe_authority": false,
            "ack_implies_verified": false,
            "does_not_prove": [
                "TCP ACK não comprova execução ou finalização de efeito de aplicação sob AOS-EFFECT-001",
                "Estado de conexão TCP não concede ArkheAuthority nem substitui AOS-AUTH-001"
            ],
            "implementation_lock": "IMPLEMENTATION_NOT_AUTHORIZED",
            "freeze_lock": "FREEZE_NOT_AUTHORIZED"
        },
        "semantic_claims": {
            "identity_semantics": "Endpoint de conexão observável; registrado via AOS-IDENTITY-BINDING-001 sem promoção a ArkheAuthority.",
            "delivery_semantics": "Fluxo confiável orientado a conexão sobre IP; sem garantia de efeito de aplicação.",
            "finality_semantics": "ACKNOWLEDGED de transporte nunca promove para VERIFIED ou COMPLETED.",
            "failure_semantics": "Timeout ou reset pós-despacho permanece UNCONFIRMED até reconciliação explícita via AOS-RECOVERY-001.",
            "timeout_state": "UNCONFIRMED",
            "blind_retry_permitted": false
        },
        "evaluation_policy": {
            "insufficient_evaluation_behavior": "FAIL_CLOSED_REJECT",
            "unknown_claim_behavior": "INSUFFICIENT_EVALUATION"
        },
        "evidence_requirements": [
            "AOS_EFFECT_RECONCILIATION_RECEIPT",
            "TRANSPORT_SESSION_TRANSCRIPT_DIGEST"
        ],
        "immutable_contract_refs": core_refs_json()
    });
    let digest = compute_excluded_fields_digest(&doc, excluded_fields);
    doc["declaration_digest"] = json!(digest);
    doc
}

fn synthetic_tcp_arbitration_record(tcp_psdl: &Value, excluded_fields: &[String]) -> Value {
    let mut doc = json!({
        "schema_version": "aos.ucf.arbitration-record.v0.1",
        "contract_id": "ARKHE-OS-ARBITRATION-RECORD-SCHEMA-v0.1",
        "arbitration_record_id": "arb-ucf-net-001-tcp-0001",
        "psd_ref": {
            "psd_id": tcp_psdl["psd_id"].clone(),
            "psd_version": "0.1.0",
            "protocol_id": tcp_psdl["protocol_id"].clone(),
            "declaration_digest": tcp_psdl["declaration_digest"].clone()
        },
        "native_state": "TCP_ACK_TRANSPORT_ONLY",
        "record_digest": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
        "telemetry_timeout": false,
        "evaluation_complete": true,
        "evaluation_status": "SUFFICIENT_EVALUATION",
        "arbitration_outcome": "CONSENSUS",
        "promoted_to_verified": false,
        "does_not_prove": [
            "Arbitragem semântica de declaração PSDL não promove o protocolo para VERIFIED",
            "Consenso documental não substitui homologação independente H0–H5"
        ],
        "contradiction_ledger": [],
        "evaluator_identities": [
            "arkhe:verifier:psdl-independent-01",
            "arkhe:verifier:psdl-independent-02"
        ],
        "recorded_at_utc": "2026-12-31T00:00:00Z",
        "immutable_contract_refs": core_refs_json()
    });
    let digest = compute_excluded_fields_digest(&doc, excluded_fields);
    doc["record_digest"] = json!(digest);
    doc
}

/// Guardrail Mecânico — Teste consumidor que falha fechado se
/// `docs/contracts/ARKHE-OS-PSDL-SCHEMA-v0.1.schema.json` ou
/// `docs/contracts/ARKHE-OS-ARBITRATION-RECORD-SCHEMA-v0.1.schema.json` forem deletados,
/// falharem na compilação Draft 2020-12, quebrarem o contrato de exclusão de campos de
/// `declaration_digest`/`record_digest` ou aceitarem qualquer caso negativo `PSDL-N001..N004`.
#[test]
fn psdl_and_arbitration_schemas_compile_and_reject_n001_n004() {
    // 1) Carregamento fail-closed + conformidade AOS-JSON-C14N-1 + compilação Draft 2020-12
    let psdl_raw =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(PSDL_SCHEMA_REL_PATH))
            .expect(
                "FAIL_CLOSED: schema obrigatório ARKHE-OS-PSDL-SCHEMA-v0.1.schema.json ausente",
            );
    let arb_raw = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join(ARBITRATION_RECORD_SCHEMA_REL_PATH),
    )
    .expect(
        "FAIL_CLOSED: schema obrigatório ARKHE-OS-ARBITRATION-RECORD-SCHEMA-v0.1.schema.json ausente",
    );

    let psdl_schema =
        arkhe_usf::aos_json_c14n_1::parse_aos_json_c14n_1_bytes(psdl_raw.as_bytes(), true)
            .expect("ARKHE-OS-PSDL-SCHEMA-v0.1.schema.json deve obedecer AOS-JSON-C14N-1");
    let arb_schema =
        arkhe_usf::aos_json_c14n_1::parse_aos_json_c14n_1_bytes(arb_raw.as_bytes(), true).expect(
            "ARKHE-OS-ARBITRATION-RECORD-SCHEMA-v0.1.schema.json deve obedecer AOS-JSON-C14N-1",
        );

    let psdl_excluded =
        assert_draft_2020_12_schema_compiles(&psdl_schema, PSDL_SCHEMA_ID, "declaration_digest");
    let arb_excluded = assert_draft_2020_12_schema_compiles(
        &arb_schema,
        ARBITRATION_RECORD_SCHEMA_ID,
        "record_digest",
    );

    // Fragmentos PSDL-T001..T139 materializados e verificados em CI (sem flag obsoleta NOT_RUN),
    // mantendo IMPLEMENTATION_NOT_AUTHORIZED e FREEZE_NOT_AUTHORIZED.
    assert_eq!(
        psdl_schema
            .pointer("/x-aos-contract/deferred_fragments/range")
            .and_then(Value::as_str),
        Some("PSDL-T001..T139")
    );
    assert_eq!(
        psdl_schema
            .pointer("/x-aos-contract/deferred_fragments/status")
            .and_then(Value::as_str),
        Some("EXECUTED_VERIFIED_IN_CI")
    );
    assert_ne!(
        psdl_schema
            .pointer("/x-aos-contract/deferred_fragments/status")
            .and_then(Value::as_str),
        Some("NOT_RUN"),
        "flag obsoleta deferred_fragments.status=NOT_RUN não é mais permitida"
    );

    // 1b) Exige ARKHE-OS-UCF-SEMANTIC-ARBITRATION-ARCHITECTURE-v1.0.json sob AOS-JSON-C14N-1
    // referenciando os 4 Planos (0, A, B, C), H-SA-I01..I12 e travas epistêmicas sem duplicação.
    let arch_raw = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join(SEMANTIC_ARBITRATION_ARCH_REL_PATH),
    )
    .expect(
        "FAIL_CLOSED: documento normativo ARKHE-OS-UCF-SEMANTIC-ARBITRATION-ARCHITECTURE-v1.0.json ausente",
    );
    let arch_doc = arkhe_usf::aos_json_c14n_1::parse_aos_json_c14n_1_bytes(
        arch_raw.as_bytes(),
        true,
    )
    .expect(
        "ARKHE-OS-UCF-SEMANTIC-ARBITRATION-ARCHITECTURE-v1.0.json deve obedecer AOS-JSON-C14N-1",
    );
    assert_eq!(
        arch_doc.get("architecture_id").and_then(Value::as_str),
        Some("ARKHE-OS-UCF-SEMANTIC-ARBITRATION-ARCHITECTURE-v1.0")
    );
    assert_eq!(
        arch_doc
            .pointer("/epistemic_header/epistemic_status")
            .and_then(Value::as_str),
        Some("SPECIFIED_DRAFT")
    );
    assert_eq!(
        arch_doc
            .pointer("/epistemic_header/implementation_lock")
            .and_then(Value::as_str),
        Some("IMPLEMENTATION_NOT_AUTHORIZED")
    );
    assert_eq!(
        arch_doc
            .pointer("/epistemic_header/freeze_lock")
            .and_then(Value::as_str),
        Some("FREEZE_NOT_AUTHORIZED")
    );
    assert_eq!(
        arch_doc
            .pointer("/epistemic_header/promoted_to_verified")
            .and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        arch_doc
            .pointer("/epistemic_header/grants_arkhe_authority")
            .and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        arch_doc
            .pointer("/immutable_contract_refs/auth")
            .and_then(Value::as_str),
        Some(CORE_AUTH_ID)
    );
    assert_eq!(
        arch_doc
            .pointer("/immutable_contract_refs/effect")
            .and_then(Value::as_str),
        Some(CORE_EFFECT_ID)
    );
    assert_eq!(
        arch_doc
            .pointer("/immutable_contract_refs/recovery")
            .and_then(Value::as_str),
        Some(CORE_RECOVERY_ID)
    );
    assert_eq!(
        arch_doc
            .pointer("/immutable_contract_refs/psdl_schema")
            .and_then(Value::as_str),
        Some(PSDL_SCHEMA_ID)
    );
    assert_eq!(
        arch_doc
            .pointer("/immutable_contract_refs/arbitration_record_schema")
            .and_then(Value::as_str),
        Some(ARBITRATION_RECORD_SCHEMA_ID)
    );
    let plane_ids: Vec<&str> = arch_doc["planes"]
        .as_array()
        .expect("arquitetura deve declarar planes")
        .iter()
        .filter_map(|p| p.get("plane_id").and_then(Value::as_str))
        .collect();
    assert_eq!(
        plane_ids.as_slice(),
        &["0", "A", "B", "C"],
        "arquitetura de arbitragem semântica deve referenciar exatamente os 4 Planos (0, A, B, C)"
    );
    let invariant_ids: Vec<&str> = arch_doc["invariants"]
        .as_array()
        .expect("arquitetura deve declarar invariants")
        .iter()
        .filter_map(|inv| inv.get("id").and_then(Value::as_str))
        .collect();
    assert_eq!(
        invariant_ids.as_slice(),
        &[
            "H-SA-I01", "H-SA-I02", "H-SA-I03", "H-SA-I04", "H-SA-I05", "H-SA-I06", "H-SA-I07",
            "H-SA-I08", "H-SA-I09", "H-SA-I10", "H-SA-I11", "H-SA-I12",
        ],
        "arquitetura deve declarar todos os 12 invariantes H-SA-I01..I12"
    );
    assert_eq!(
        psdl_schema
            .pointer("/x-aos-contract/deferred_fragments/range")
            .and_then(Value::as_str),
        arch_doc
            .pointer("/reconciled_fixture_coverage/range")
            .and_then(Value::as_str),
        "deferred_fragments.range em PSDL deve coincidir exatamente com reconciled_fixture_coverage.range na arquitetura"
    );

    // 2) Caso positivo sintético (TCP / UCF-NET-001) + contrato de exclusão de campos no digest
    let tcp_psdl = synthetic_tcp_psdl_declaration(&psdl_excluded);
    validate_against_schema(&psdl_schema, &psdl_schema, &tcp_psdl, "tcp_psdl").expect(
        "exemplo positivo sintético TCP PSDL deve validar contra ARKHE-OS-PSDL-SCHEMA-v0.1",
    );

    let mut tcp_psdl_alt_excluded = tcp_psdl.clone();
    tcp_psdl_alt_excluded["declaration_digest"] =
        json!("sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    assert_eq!(
        compute_excluded_fields_digest(&tcp_psdl, &psdl_excluded),
        compute_excluded_fields_digest(&tcp_psdl_alt_excluded, &psdl_excluded),
        "alterar declaration_digest (campo excluído) não pode alterar o digest calculado"
    );
    let mut tcp_psdl_mutated_included = tcp_psdl.clone();
    tcp_psdl_mutated_included["protocol_name"] = json!("TCP-MODIFIED");
    assert_ne!(
        compute_excluded_fields_digest(&tcp_psdl, &psdl_excluded),
        compute_excluded_fields_digest(&tcp_psdl_mutated_included, &psdl_excluded),
        "alterar campo incluído deve mudar declaration_digest"
    );

    let tcp_arb = synthetic_tcp_arbitration_record(&tcp_psdl, &arb_excluded);
    validate_against_schema(&arb_schema, &arb_schema, &tcp_arb, "tcp_arbitration")
        .expect("exemplo positivo sintético TCP Arbitration Record deve validar contra ARKHE-OS-ARBITRATION-RECORD-SCHEMA-v0.1");

    let mut tcp_arb_alt_excluded = tcp_arb.clone();
    tcp_arb_alt_excluded["record_digest"] =
        json!("sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee");
    assert_eq!(
        compute_excluded_fields_digest(&tcp_arb, &arb_excluded),
        compute_excluded_fields_digest(&tcp_arb_alt_excluded, &arb_excluded),
        "alterar record_digest (campo excluído) não pode alterar o digest calculado"
    );

    // Caso positivo auxiliar: INSUFFICIENT_EVALUATION com desfecho fail-closed é válido
    let mut valid_insufficient = tcp_arb.clone();
    valid_insufficient["evaluation_status"] = json!("INSUFFICIENT_EVALUATION");
    valid_insufficient["arbitration_outcome"] = json!("INSUFFICIENT_EVALUATION");
    valid_insufficient["record_digest"] = json!(compute_excluded_fields_digest(
        &valid_insufficient,
        &arb_excluded
    ));
    validate_against_schema(
        &arb_schema,
        &arb_schema,
        &valid_insufficient,
        "valid_insufficient_evaluation",
    )
    .expect("INSUFFICIENT_EVALUATION com desfecho fail-closed deve ser aceito");

    // 3) PSDL-N001: ausência ou esvaziamento de does_not_prove deve falhar fechado
    let mut n001_psdl_empty = tcp_psdl.clone();
    n001_psdl_empty["epistemic_boundary"]["does_not_prove"] = json!([]);
    assert!(
        validate_against_schema(
            &psdl_schema,
            &psdl_schema,
            &n001_psdl_empty,
            "PSDL-N001-psdl-empty"
        )
        .is_err(),
        "PSDL-N001: does_not_prove vazio em PSDL deve ser rejeitado fail-closed"
    );
    let mut n001_psdl_missing = tcp_psdl.clone();
    n001_psdl_missing["epistemic_boundary"]
        .as_object_mut()
        .unwrap()
        .remove("does_not_prove");
    assert!(
        validate_against_schema(
            &psdl_schema,
            &psdl_schema,
            &n001_psdl_missing,
            "PSDL-N001-psdl-missing"
        )
        .is_err(),
        "PSDL-N001: ausência de does_not_prove em PSDL deve ser rejeitada fail-closed"
    );
    let mut n001_arb_empty = tcp_arb.clone();
    n001_arb_empty["does_not_prove"] = json!([]);
    assert!(
        validate_against_schema(
            &arb_schema,
            &arb_schema,
            &n001_arb_empty,
            "PSDL-N001-arb-empty"
        )
        .is_err(),
        "PSDL-N001: does_not_prove vazio em Arbitration Record deve ser rejeitado fail-closed"
    );

    // 4) PSDL-N002: tentativa de promoção (promoted_to_verified: true) deve falhar fechado
    let mut n002_psdl = tcp_psdl.clone();
    n002_psdl["epistemic_boundary"]["promoted_to_verified"] = json!(true);
    assert!(
        validate_against_schema(&psdl_schema, &psdl_schema, &n002_psdl, "PSDL-N002-psdl").is_err(),
        "PSDL-N002: promoted_to_verified=true em PSDL deve ser rejeitado fail-closed"
    );
    let mut n002_arb = tcp_arb.clone();
    n002_arb["promoted_to_verified"] = json!(true);
    assert!(
        validate_against_schema(&arb_schema, &arb_schema, &n002_arb, "PSDL-N002-arb").is_err(),
        "PSDL-N002: promoted_to_verified=true em Arbitration Record deve ser rejeitado fail-closed"
    );

    // 5) PSDL-N003: INSUFFICIENT_EVALUATION com desfecho não fail-closed deve falhar fechado
    let mut n003_arb_consensus = tcp_arb.clone();
    n003_arb_consensus["evaluation_status"] = json!("INSUFFICIENT_EVALUATION");
    n003_arb_consensus["arbitration_outcome"] = json!("CONSENSUS");
    assert!(
        validate_against_schema(
            &arb_schema,
            &arb_schema,
            &n003_arb_consensus,
            "PSDL-N003-arb-consensus"
        )
        .is_err(),
        "PSDL-N003: INSUFFICIENT_EVALUATION com arbitration_outcome=CONSENSUS deve ser rejeitado fail-closed"
    );
    let mut n003_arb_contested = tcp_arb.clone();
    n003_arb_contested["evaluation_status"] = json!("INSUFFICIENT_EVALUATION");
    n003_arb_contested["arbitration_outcome"] = json!("CONTESTED");
    assert!(
        validate_against_schema(
            &arb_schema,
            &arb_schema,
            &n003_arb_contested,
            "PSDL-N003-arb-contested"
        )
        .is_err(),
        "PSDL-N003: INSUFFICIENT_EVALUATION com arbitration_outcome=CONTESTED deve ser rejeitado fail-closed"
    );
    let mut n003_psdl_policy = tcp_psdl.clone();
    n003_psdl_policy["evaluation_policy"]["insufficient_evaluation_behavior"] =
        json!("ALLOW_WITH_WARNING");
    assert!(
        validate_against_schema(&psdl_schema, &psdl_schema, &n003_psdl_policy, "PSDL-N003-psdl")
            .is_err(),
        "PSDL-N003: política permissiva para INSUFFICIENT_EVALUATION em PSDL deve ser rejeitada fail-closed"
    );

    // 6) PSDL-N004: proibição de CONSENSUS com contradiction_ledger não vazio ou dentro do ledger
    let open_contradiction = json!({
        "contradiction_id": "ctr-tcp-001",
        "claim_a_ref": "evaluator-01:finality-claim",
        "claim_b_ref": "evaluator-02:finality-claim",
        "conflict_summary": "Divergência entre interpretação de ACK de transporte e finalização de efeito.",
        "resolution_state": "OPEN"
    });
    let mut n004_consensus_with_ledger = tcp_arb.clone();
    n004_consensus_with_ledger["contradiction_ledger"] = json!([open_contradiction]);
    n004_consensus_with_ledger["arbitration_outcome"] = json!("CONSENSUS");
    assert!(
        validate_against_schema(
            &arb_schema,
            &arb_schema,
            &n004_consensus_with_ledger,
            "PSDL-N004-consensus-with-ledger"
        )
        .is_err(),
        "PSDL-N004: arbitration_outcome=CONSENSUS com contradiction_ledger não vazio deve ser rejeitado fail-closed"
    );

    let mut n004_ledger_entry_consensus = tcp_arb.clone();
    n004_ledger_entry_consensus["arbitration_outcome"] = json!("UNRESOLVED_CONTRADICTION");
    n004_ledger_entry_consensus["contradiction_ledger"] = json!([
        {
            "contradiction_id": "ctr-tcp-002",
            "claim_a_ref": "evaluator-01:retry-claim",
            "claim_b_ref": "evaluator-02:retry-claim",
            "conflict_summary": "Tentativa inválida de encerrar contradição como CONSENSUS.",
            "resolution_state": "CONSENSUS"
        }
    ]);
    assert!(
        validate_against_schema(
            &arb_schema,
            &arb_schema,
            &n004_ledger_entry_consensus,
            "PSDL-N004-ledger-resolution-consensus"
        )
        .is_err(),
        "PSDL-N004: resolution_state=CONSENSUS em contradiction_ledger deve ser rejeitado fail-closed"
    );

    // Garantia adicional de fechamento: campos desconhecidos e digests malformados são rejeitados
    let mut extra_psdl = tcp_psdl.clone();
    extra_psdl["unknown_extra_field"] = json!("forbidden");
    assert!(
        validate_against_schema(&psdl_schema, &psdl_schema, &extra_psdl, "extra_psdl").is_err(),
        "additionalProperties=false deve rejeitar campo extra em PSDL"
    );
    let mut bad_digest_arb = tcp_arb.clone();
    bad_digest_arb["record_digest"] = json!("not-a-sha256-digest");
    assert!(
        validate_against_schema(&arb_schema, &arb_schema, &bad_digest_arb, "bad_digest_arb")
            .is_err(),
        "record_digest fora do padrão sha256:<64-hex> deve ser rejeitado"
    );

    // Paridade normativa adicional: native_state e psd_version obrigatórios, e fail-closed sob
    // telemetry_timeout=true ou evaluation_complete=false.
    let mut missing_native_state = tcp_arb.clone();
    missing_native_state
        .as_object_mut()
        .unwrap()
        .remove("native_state");
    assert!(
        validate_against_schema(
            &arb_schema,
            &arb_schema,
            &missing_native_state,
            "missing_native_state"
        )
        .is_err(),
        "ArbitrationRecord sem native_state deve ser rejeitado fail-closed"
    );
    let mut missing_psd_version = tcp_arb.clone();
    missing_psd_version["psd_ref"]
        .as_object_mut()
        .unwrap()
        .remove("psd_version");
    assert!(
        validate_against_schema(
            &arb_schema,
            &arb_schema,
            &missing_psd_version,
            "missing_psd_version"
        )
        .is_err(),
        "ArbitrationRecord sem psd_ref.psd_version deve ser rejeitado fail-closed"
    );
    let mut timeout_consensus = tcp_arb.clone();
    timeout_consensus["telemetry_timeout"] = json!(true);
    timeout_consensus["arbitration_outcome"] = json!("CONSENSUS");
    assert!(
        validate_against_schema(
            &arb_schema,
            &arb_schema,
            &timeout_consensus,
            "telemetry_timeout_consensus"
        )
        .is_err(),
        "telemetry_timeout=true com arbitration_outcome=CONSENSUS deve ser rejeitado fail-closed"
    );
    let mut incomplete_consensus = tcp_arb.clone();
    incomplete_consensus["evaluation_complete"] = json!(false);
    incomplete_consensus["arbitration_outcome"] = json!("CONSENSUS");
    assert!(
        validate_against_schema(
            &arb_schema,
            &arb_schema,
            &incomplete_consensus,
            "evaluation_complete_false_consensus"
        )
        .is_err(),
        "evaluation_complete=false com arbitration_outcome=CONSENSUS deve ser rejeitado fail-closed"
    );

    // 7) Transição PQC (AOS-PQC-TRANSITION-POLICY-v0.1): corte 2028-01-01 para ED25519
    // e suporte fechado a ML_DSA_65 e HYBRID_ED25519_ML_DSA_65.
    assert_eq!(
        arb_schema
            .pointer("/x-aos-contract/pqc_transition_policy/policy_id")
            .and_then(Value::as_str),
        Some("AOS-PQC-TRANSITION-POLICY-v0.1")
    );
    assert_eq!(
        arb_schema
            .pointer("/x-aos-contract/pqc_transition_policy/cutoff_timestamp_utc")
            .and_then(Value::as_str),
        Some("2028-01-01T00:00:00Z")
    );
    assert_eq!(
        arb_schema
            .pointer("/x-aos-contract/immutable_contract_refs/pqc_transition_policy_ref")
            .and_then(Value::as_str),
        Some("https://arkhe.computer/schemas/aos/v1/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json")
    );

    let mut ed_post_cutoff = tcp_arb.clone();
    ed_post_cutoff["recorded_at_utc"] = json!("2028-01-01T00:00:00Z");
    ed_post_cutoff["signature"] = json!({
        "signature_profile": "ED25519",
        "signer_id": "arkhe:verifier:psdl-independent-01",
        "public_key_hex": "aa".repeat(32),
        "signature_hex": "bb".repeat(64),
        "domain": "ARKHE-OS:AOS-UCF-ARBITRATION-RECORD",
        "contract_version": "0.1.0"
    });
    assert!(
        validate_against_schema(&arb_schema, &arb_schema, &ed_post_cutoff, "ed_post_cutoff")
            .is_err(),
        "AOS-PQC-TRANSITION-POLICY-v0.1: assinatura ED25519 com recorded_at_utc >= 2028-01-01T00:00:00Z deve ser rejeitada fail-closed"
    );

    let mut ml_dsa_post_cutoff = tcp_arb.clone();
    ml_dsa_post_cutoff["recorded_at_utc"] = json!("2028-01-01T00:00:00Z");
    ml_dsa_post_cutoff["signature"] = json!({
        "signature_profile": "ML_DSA_65",
        "signer_id": "arkhe:verifier:psdl-independent-01",
        "public_key_hex": "aa".repeat(1952),
        "signature_hex": "bb".repeat(3309),
        "domain": "ARKHE-OS:AOS-UCF-ARBITRATION-RECORD",
        "contract_version": "0.1.0"
    });
    validate_against_schema(
        &arb_schema,
        &arb_schema,
        &ml_dsa_post_cutoff,
        "ml_dsa_post_cutoff",
    )
    .expect("ML_DSA_65 com recorded_at_utc >= 2028-01-01T00:00:00Z deve ser aceito");

    let mut hybrid_post_cutoff = tcp_arb.clone();
    hybrid_post_cutoff["recorded_at_utc"] = json!("2028-01-01T00:00:00Z");
    hybrid_post_cutoff["signature"] = json!({
        "signature_profile": "HYBRID_ED25519_ML_DSA_65",
        "signer_id": "arkhe:verifier:psdl-independent-01",
        "acceptance_policy": "BOTH_SIGNATURES_REQUIRED_FAIL_CLOSED",
        "ed25519_public_key_hex": "aa".repeat(32),
        "ed25519_signature_hex": "bb".repeat(64),
        "ml_dsa_65_public_key_hex": "cc".repeat(1952),
        "ml_dsa_65_signature_hex": "dd".repeat(3309),
        "domain": "ARKHE-OS:AOS-UCF-ARBITRATION-RECORD",
        "contract_version": "0.1.0"
    });
    validate_against_schema(
        &arb_schema,
        &arb_schema,
        &hybrid_post_cutoff,
        "hybrid_post_cutoff",
    )
    .expect("HYBRID_ED25519_ML_DSA_65 com recorded_at_utc >= 2028-01-01T00:00:00Z deve ser aceito");
}

/// Guarda consumidora fail-closed (PR 2 / `eisL3Ou4bH4`): valida o vínculo somente-leitura
/// `AOS-INTENT-001 -> ASFC-v0.1` (`x-aos-contract.immutable_contract_refs.asfc` e
/// `asfc_alignment`), preservando `gate_g0_mutation_allowed: false`, `SPECIFIED_DRAFT`,
/// `IMPLEMENTATION_NOT_AUTHORIZED` e `FREEZE_NOT_AUTHORIZED`.
#[test]
fn aos_intent_001_asfc_v01_alignment_preserves_readonly_and_epistemic_locks() {
    let intent_schema = load_schema(INTENT_SCHEMA_REL_PATH);
    let asfc_schema = load_schema(ASFC_SCHEMA_REL_PATH);

    // 1) Paridade exata de referência imutável com o $id publicado de ASFC-v0.1.
    assert_eq!(
        asfc_schema.get("$id").and_then(Value::as_str),
        Some(ASFC_SCHEMA_ID),
        "ASFC-v0.1 deve preservar $id canônico"
    );
    assert_eq!(
        intent_schema
            .pointer("/x-aos-contract/immutable_contract_refs/asfc")
            .and_then(Value::as_str),
        Some(ASFC_SCHEMA_ID),
        "AOS-INTENT-001 deve declarar x-aos-contract.immutable_contract_refs.asfc apontando para ASFC-v0.1"
    );

    // 2) Metadado x-aos-contract.asfc_alignment preserva os guardrails mecânicos e UCF-I31/UCF-I32.
    assert_eq!(
        intent_schema
            .pointer("/x-aos-contract/asfc_alignment/relation")
            .and_then(Value::as_str),
        Some("READ_ONLY_ALIGNMENT")
    );
    assert_eq!(
        intent_schema
            .pointer("/x-aos-contract/asfc_alignment/gate_g0_mutation_allowed")
            .and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        intent_schema
            .pointer("/x-aos-contract/asfc_alignment/asfc_epistemic_status")
            .and_then(Value::as_str),
        Some("SPECIFIED_DRAFT")
    );
    assert_eq!(
        intent_schema
            .pointer("/x-aos-contract/asfc_alignment/asfc_implementation_status")
            .and_then(Value::as_str),
        Some("IMPLEMENTATION_NOT_AUTHORIZED")
    );
    assert_eq!(
        intent_schema
            .pointer("/x-aos-contract/asfc_alignment/asfc_freeze_status")
            .and_then(Value::as_str),
        Some("FREEZE_NOT_AUTHORIZED")
    );

    // 3) Verifica que ASFC-v0.1 mantém as mesmas travas epistêmicas e bloqueio de mutação Gate G0.
    assert_eq!(
        asfc_schema
            .pointer("/x-arkhe-contract/ra_01_2_traceability_matrix/gate_g0_mutation_allowed")
            .and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        asfc_schema
            .pointer("/x-arkhe-contract/epistemic_locks/epistemic_status")
            .and_then(Value::as_str),
        Some("SPECIFIED_DRAFT")
    );
    assert_eq!(
        asfc_schema
            .pointer("/x-arkhe-contract/epistemic_locks/IMPLEMENTATION")
            .and_then(Value::as_str),
        Some("NOT_AUTHORIZED")
    );
    assert_eq!(
        asfc_schema
            .pointer("/x-arkhe-contract/epistemic_locks/FREEZE")
            .and_then(Value::as_str),
        Some("NOT_AUTHORIZED")
    );

    let mappings = intent_schema
        .pointer("/x-aos-contract/asfc_alignment/aligned_mappings")
        .and_then(Value::as_array)
        .expect("x-aos-contract.asfc_alignment.aligned_mappings deve ser um array");
    let mapped_ucf: BTreeSet<&str> = mappings
        .iter()
        .filter_map(|m| m.get("ucf_invariant").and_then(Value::as_str))
        .collect();
    assert_eq!(
        mapped_ucf,
        BTreeSet::from(["UCF-I31", "UCF-I32"]),
        "asfc_alignment.aligned_mappings deve cobrir exatamente UCF-I31 e UCF-I32"
    );

    // 4) Vetor positivo: payload AOS-INTENT-001 v0.4 com bloco asfc_alignment fechado.
    let mut payload = valid_intent_v04_payload();
    payload["asfc_alignment"] = json!({
        "asfc_contract_id": "ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1",
        "asfc_schema_id": ASFC_SCHEMA_ID,
        "relation": "READ_ONLY_ALIGNMENT",
        "gate_g0_mutation_allowed": false,
        "asfc_epistemic_status": "SPECIFIED_DRAFT",
        "asfc_implementation_status": "IMPLEMENTATION_NOT_AUTHORIZED",
        "asfc_freeze_status": "FREEZE_NOT_AUTHORIZED",
        "fencing_is_rollback": false,
        "no_blind_retry_enforced": true,
        "aligned_invariants": ["UCF-I31", "UCF-I32"]
    });
    validate_against_schema(
        &intent_schema,
        &intent_schema,
        &payload,
        "intent_v04_with_asfc_alignment",
    )
    .expect("payload AOS-INTENT-001 v0.4 com asfc_alignment canônico deve ser aceito");

    // 5) Vetores negativos fail-closed: qualquer relaxamento dos guardrails deve falhar.
    let negative_mutations: [(&str, &str, Value); 8] = [
        (
            "gate_g0_mutation_true",
            "gate_g0_mutation_allowed",
            json!(true),
        ),
        (
            "epistemic_promoted",
            "asfc_epistemic_status",
            json!("IMPLEMENTED"),
        ),
        (
            "implementation_authorized",
            "asfc_implementation_status",
            json!("IMPLEMENTATION_AUTHORIZED"),
        ),
        (
            "freeze_authorized",
            "asfc_freeze_status",
            json!("FREEZE_AUTHORIZED"),
        ),
        ("fencing_as_rollback", "fencing_is_rollback", json!(true)),
        (
            "blind_retry_allowed",
            "no_blind_retry_enforced",
            json!(false),
        ),
        ("missing_ucf_i32", "aligned_invariants", json!(["UCF-I31"])),
        ("extra_unknown_field", "unexpected_field", json!(true)),
    ];

    for (label, field, bad_value) in negative_mutations {
        let mut bad = payload.clone();
        bad["asfc_alignment"][field] = bad_value;
        assert!(
            validate_against_schema(&intent_schema, &intent_schema, &bad, label).is_err(),
            "mutação ilegal '{label}' em asfc_alignment deve ser rejeitada fail-closed"
        );
    }
}

/// Guarda consumidora fail-closed — Vínculo bilateral somente-leitura entre `AOS-INTENT-001`
/// (`UCF-M17`, `UCF-I31`/`UCF-I32`) e `ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1`
/// (`ASFC-v0.1` / Delta `RA-01.2`), preservando intactas as `epistemic_locks` e contratos Gate G0.
#[test]
fn aos_intent_001_and_asfc_v01_maintain_bilateral_readonly_link_and_epistemic_locks() {
    let intent_schema = load_schema(INTENT_SCHEMA_REL_PATH);
    let asfc_schema = load_schema(ASFC_SCHEMA_REL_PATH);

    assert_eq!(
        intent_schema.get("$id").and_then(Value::as_str),
        Some(INTENT_SCHEMA_ID),
        "AOS-INTENT-001 deve preservar $id canônico"
    );
    assert_eq!(
        asfc_schema.get("$id").and_then(Value::as_str),
        Some(ASFC_SCHEMA_ID),
        "ASFC-v0.1 deve preservar $id canônico"
    );

    // 1) AOS-INTENT-001 referencia o $id canônico de ASFC-v0.1 em immutable_contract_refs.asfc
    assert_eq!(
        intent_schema
            .pointer("/x-aos-contract/immutable_contract_refs/asfc")
            .and_then(Value::as_str),
        asfc_schema.get("$id").and_then(Value::as_str),
        "AOS-INTENT-001 deve referenciar o $id canônico de ASFC-v0.1 em x-aos-contract.immutable_contract_refs.asfc"
    );

    // 2) Mapeamento normativo explícito em x-aos-contract.asfc_alignment sem promover consistência semântica
    assert_eq!(
        intent_schema
            .pointer("/x-aos-contract/asfc_alignment/relation")
            .and_then(Value::as_str),
        Some("READ_ONLY_ALIGNMENT"),
        "vínculo asfc_alignment em AOS-INTENT-001 deve ser estritamente READ_ONLY_ALIGNMENT"
    );
    assert_eq!(
        intent_schema
            .pointer("/x-aos-contract/asfc_alignment/CROSS_CONTRACT_SEMANTIC_CONSISTENCY")
            .and_then(Value::as_str),
        Some("NOT_ESTABLISHED"),
        "AOS-INTENT-001 deve preservar CROSS_CONTRACT_SEMANTIC_CONSISTENCY = NOT_ESTABLISHED"
    );
    assert_eq!(
        intent_schema
            .pointer("/x-aos-contract/asfc_alignment/mappings/generation_fencing/ucf_invariant")
            .and_then(Value::as_str),
        Some("UCF-I31")
    );
    assert_eq!(
        intent_schema
            .pointer("/x-aos-contract/asfc_alignment/mappings/generation_fencing/asfc_section")
            .and_then(Value::as_str),
        Some("ASFC-04")
    );
    assert_eq!(
        intent_schema
            .pointer("/x-aos-contract/asfc_alignment/mappings/generation_fencing/asfc_construct")
            .and_then(Value::as_str),
        Some("ExecutionFence")
    );
    assert_eq!(
        intent_schema
            .pointer("/x-aos-contract/asfc_alignment/mappings/generation_fencing/stale_token_rule")
            .and_then(Value::as_str),
        Some("TOKEN_GENERATION < TARGET_MAX_GENERATION => REJECT")
    );
    assert_eq!(
        intent_schema
            .pointer(
                "/x-aos-contract/asfc_alignment/mappings/generation_fencing/fencing_semantics_lock"
            )
            .and_then(Value::as_str),
        Some("FENCING != ROLLBACK")
    );
    assert_eq!(
        intent_schema
            .pointer(
                "/x-aos-contract/asfc_alignment/mappings/idempotency_source_policy/ucf_invariant"
            )
            .and_then(Value::as_str),
        Some("UCF-I32")
    );
    assert_eq!(
        intent_schema
            .pointer(
                "/x-aos-contract/asfc_alignment/mappings/idempotency_source_policy/asfc_section"
            )
            .and_then(Value::as_str),
        Some("ASFC-05")
    );
    assert_eq!(
        intent_schema
            .pointer(
                "/x-aos-contract/asfc_alignment/mappings/idempotency_source_policy/unknown_effect_rule"
            )
            .and_then(Value::as_str),
        Some("EFFECT_STATE_UNKNOWN => QUARANTINE_OR_RECONCILE")
    );
    let intent_policies: BTreeSet<&str> = intent_schema
        .pointer(
            "/x-aos-contract/asfc_alignment/mappings/idempotency_source_policy/intent_policies",
        )
        .and_then(Value::as_array)
        .expect("idempotency_source_policy.intent_policies deve ser array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        intent_policies.contains("NO_BLIND_RETRY")
            && intent_policies.contains("OUTCOME_UNCONFIRMED"),
        "idempotency_source_policy.intent_policies deve declarar NO_BLIND_RETRY e OUTCOME_UNCONFIRMED"
    );

    // 3) ASFC-v0.1 mantém epistemic_locks intactas e preserva Gate G0 somente-leitura
    let expected_locks = [
        ("epistemic_status", "SPECIFIED_DRAFT"),
        ("CROSS_CONTRACT_SEMANTIC_CONSISTENCY", "NOT_ESTABLISHED"),
        ("FORMAL_VERIFICATION", "NOT_PERFORMED"),
        ("IMPLEMENTATION", "NOT_AUTHORIZED"),
        ("FREEZE", "NOT_AUTHORIZED"),
    ];
    for (lock_key, expected_val) in expected_locks {
        assert_eq!(
            asfc_schema
                .pointer(&format!("/x-arkhe-contract/epistemic_locks/{lock_key}"))
                .and_then(Value::as_str),
            Some(expected_val),
            "trava epistêmica ASFC-v0.1 '{lock_key}' deve permanecer exatamente '{expected_val}'"
        );
    }
    assert_eq!(
        asfc_schema
            .pointer("/x-arkhe-contract/ra_01_2_traceability_matrix/gate_g0_mutation_allowed")
            .and_then(Value::as_bool),
        Some(false),
        "ASFC-v0.1 deve manter gate_g0_mutation_allowed = false"
    );

    // 4) Vínculo reverso somente-leitura em ASFC-v0.1 -> AOS-INTENT-001
    let ucf_boundary = asfc_schema
        .pointer("/x-arkhe-contract/ra_01_2_traceability_matrix/ucf_boundary_contracts_readonly")
        .and_then(Value::as_array)
        .expect(
            "ASFC-v0.1 deve declarar ucf_boundary_contracts_readonly em ra_01_2_traceability_matrix",
        );
    let intent_ref = ucf_boundary
        .iter()
        .find(|entry| entry.get("contract_id").and_then(Value::as_str) == Some("AOS-INTENT-001"))
        .expect("ucf_boundary_contracts_readonly deve referenciar AOS-INTENT-001");
    assert_eq!(
        intent_ref.get("schema_id").and_then(Value::as_str),
        Some(INTENT_SCHEMA_ID)
    );
    assert_eq!(
        intent_ref.get("relation").and_then(Value::as_str),
        Some("READ_ONLY_REFERENCE")
    );
    let aligned_invariants: BTreeSet<&str> = intent_ref
        .get("aligned_invariants")
        .and_then(Value::as_array)
        .expect(
            "AOS-INTENT-001 em ucf_boundary_contracts_readonly deve declarar aligned_invariants",
        )
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        aligned_invariants.contains("UCF-I31") && aligned_invariants.contains("UCF-I32"),
        "AOS-INTENT-001 em ASFC-v0.1 deve cobrir UCF-I31 e UCF-I32"
    );
    let covered_sections: BTreeSet<&str> = intent_ref
        .get("covered_sections")
        .and_then(Value::as_array)
        .expect("AOS-INTENT-001 em ucf_boundary_contracts_readonly deve declarar covered_sections")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        covered_sections.contains("ASFC-04") && covered_sections.contains("ASFC-05"),
        "AOS-INTENT-001 em ASFC-v0.1 deve cobrir ASFC-04 e ASFC-05"
    );
}

fn validate_p10_mcp_2026_07_28_contract(contract: &Value) -> Result<(), String> {
    let p10 = contract
        .get("p10_mcp_adapter_interface")
        .and_then(Value::as_object)
        .ok_or_else(|| "p10_mcp_adapter_interface ausente no contrato UCF".to_string())?;

    let eras: Vec<&str> = p10
        .get("supported_protocol_eras")
        .and_then(Value::as_array)
        .ok_or_else(|| "supported_protocol_eras ausente em p10_mcp_adapter_interface".to_string())?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    if eras != vec!["2026-07-28", "2025-03-26", "2024-11-05"] {
        return Err(format!(
            "supported_protocol_eras divergente em p10_mcp_adapter_interface: {eras:?}"
        ));
    }

    let duality = p10
        .get("stdio_handshake_duality")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            "stdio_handshake_duality ausente em p10_mcp_adapter_interface".to_string()
        })?;
    if duality.get("era_2026_07_28_method").and_then(Value::as_str) != Some("server/discover") {
        return Err(
            "stdio_handshake_duality.era_2026_07_28_method deve ser 'server/discover'".to_string(),
        );
    }
    if duality
        .get("era_2026_07_28_requires_prior_initialize")
        .and_then(Value::as_bool)
        != Some(false)
    {
        return Err(
            "stdio_handshake_duality.era_2026_07_28_requires_prior_initialize deve ser false"
                .to_string(),
        );
    }
    if duality.get("legacy_era_method").and_then(Value::as_str) != Some("initialize") {
        return Err("stdio_handshake_duality.legacy_era_method deve ser 'initialize'".to_string());
    }
    let legacy_eras: Vec<&str> = duality
        .get("legacy_eras")
        .and_then(Value::as_array)
        .ok_or_else(|| "stdio_handshake_duality.legacy_eras ausente".to_string())?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    if legacy_eras != vec!["2025-03-26", "2024-11-05"] {
        return Err(format!(
            "stdio_handshake_duality.legacy_eras divergente: {legacy_eras:?}"
        ));
    }

    let roots = p10
        .get("roots_trust_policy")
        .and_then(Value::as_object)
        .ok_or_else(|| "roots_trust_policy ausente em p10_mcp_adapter_interface".to_string())?;
    if roots
        .get("deprecated_in_2026_07_28")
        .and_then(Value::as_bool)
        != Some(true)
    {
        return Err("roots_trust_policy.deprecated_in_2026_07_28 deve ser true".to_string());
    }
    if roots
        .get("trusted_as_security_boundary")
        .and_then(Value::as_bool)
        != Some(false)
    {
        return Err("roots_trust_policy.trusted_as_security_boundary deve ser false".to_string());
    }
    if roots
        .get("server_side_allowlist_required")
        .and_then(Value::as_bool)
        != Some(true)
    {
        return Err("roots_trust_policy.server_side_allowlist_required deve ser true".to_string());
    }

    if p10
        .get("reference_impl_equals_production_ready")
        .and_then(Value::as_bool)
        != Some(false)
    {
        return Err("reference_impl_equals_production_ready deve ser false".to_string());
    }

    let locks: Vec<&str> = p10
        .get("required_epistemic_locks")
        .and_then(Value::as_array)
        .ok_or_else(|| "required_epistemic_locks ausente".to_string())?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    if locks != vec!["IMPLEMENTATION_NOT_AUTHORIZED", "FREEZE_NOT_AUTHORIZED"] {
        return Err(format!("required_epistemic_locks violado: {locks:?}"));
    }

    Ok(())
}

/// Guardrail consumidor fail-closed — Formalização MCP `2026-07-28` (`server/discover` em `stdio`
/// sem `initialize` prévio vs. `initialize` `2025-03-26`/`2024-11-05`), depreciação de `Roots`
/// como fronteira de confiança e trava `reference_impl != production_ready` nos contratos UCF.
#[test]
fn p10_mcp_2026_07_28_discover_roots_and_reference_impl_locks_are_fail_closed() {
    let contract_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join(UCF_ADAPTER_INTERFACE_CONTRACT_REL_PATH);
    let contract_raw = fs::read_to_string(&contract_path)
        .expect("ARKHE-OS-UCF-ADAPTER-INTERFACE-CONTRACT-v0.1-draft.json deve existir");
    let contract =
        arkhe_usf::aos_json_c14n_1::parse_aos_json_c14n_1_bytes(contract_raw.as_bytes(), true)
            .expect(
            "ARKHE-OS-UCF-ADAPTER-INTERFACE-CONTRACT-v0.1-draft.json deve obedecer AOS-JSON-C14N-1",
        );

    validate_p10_mcp_2026_07_28_contract(&contract)
        .expect("p10_mcp_adapter_interface deve formalizar dualidade 2026-07-28, política Roots e reference_impl != production_ready");

    // Vetores negativos fail-closed: qualquer relaxamento das travas P10 deve ser rejeitado.
    let mut trusted_roots = contract.clone();
    trusted_roots["p10_mcp_adapter_interface"]["roots_trust_policy"]
        ["trusted_as_security_boundary"] = json!(true);
    assert!(
        validate_p10_mcp_2026_07_28_contract(&trusted_roots).is_err(),
        "trusted_as_security_boundary = true deve falhar fechado"
    );

    let mut no_allowlist = contract.clone();
    no_allowlist["p10_mcp_adapter_interface"]["roots_trust_policy"]
        ["server_side_allowlist_required"] = json!(false);
    assert!(
        validate_p10_mcp_2026_07_28_contract(&no_allowlist).is_err(),
        "server_side_allowlist_required = false deve falhar fechado"
    );

    let mut ref_is_prod = contract.clone();
    ref_is_prod["p10_mcp_adapter_interface"]["reference_impl_equals_production_ready"] =
        json!(true);
    assert!(
        validate_p10_mcp_2026_07_28_contract(&ref_is_prod).is_err(),
        "reference_impl_equals_production_ready = true deve falhar fechado"
    );

    let mut require_prior_init = contract.clone();
    require_prior_init["p10_mcp_adapter_interface"]["stdio_handshake_duality"]
        ["era_2026_07_28_requires_prior_initialize"] = json!(true);
    assert!(
        validate_p10_mcp_2026_07_28_contract(&require_prior_init).is_err(),
        "era_2026_07_28_requires_prior_initialize = true deve falhar fechado"
    );

    // Paridade com docs/contracts/AOS-UCF-CONFORMANCE-MATRIX-v0.1.json
    let matrix_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/contracts/AOS-UCF-CONFORMANCE-MATRIX-v0.1.json");
    let matrix_raw = fs::read_to_string(&matrix_path)
        .expect("AOS-UCF-CONFORMANCE-MATRIX-v0.1.json deve existir");
    let matrix =
        arkhe_usf::aos_json_c14n_1::parse_aos_json_c14n_1_bytes(matrix_raw.as_bytes(), true)
            .expect("AOS-UCF-CONFORMANCE-MATRIX-v0.1.json deve obedecer AOS-JSON-C14N-1");

    assert_eq!(
        matrix["epistemic_discipline"]["implementation_lock"],
        "IMPLEMENTATION_NOT_AUTHORIZED"
    );
    assert_eq!(
        matrix["epistemic_discipline"]["freeze_lock"],
        "FREEZE_NOT_AUTHORIZED"
    );

    let mcp_2026_ids: Vec<&str> = matrix["mcp_2026_07_28_invariants"]
        .as_array()
        .expect("mcp_2026_07_28_invariants deve ser array em AOS-UCF-CONFORMANCE-MATRIX-v0.1.json")
        .iter()
        .filter_map(|item| item["id"].as_str())
        .collect();
    assert_eq!(
        mcp_2026_ids,
        vec!["UCF-AI-I19", "UCF-AI-I20", "UCF-AI-I21"],
        "AOS-UCF-CONFORMANCE-MATRIX-v0.1.json deve registrar UCF-AI-I19..UCF-AI-I21 para MCP 2026-07-28"
    );
}

const UCF_CONFORMANCE_MATRIX_REL_PATH: &str =
    "../../docs/contracts/AOS-UCF-CONFORMANCE-MATRIX-v0.1.json";

fn validate_p10_mcp_2026_07_28_normative_contract(
    adapter_contract: &Value,
    conformance_matrix: &Value,
) -> Result<(), String> {
    // 1. Travas epistêmicas obrigatórias preservadas em ambos os artefatos normativos.
    for (label, doc) in [
        (
            "ARKHE-OS-UCF-ADAPTER-INTERFACE-CONTRACT-v0.1-draft.json",
            adapter_contract,
        ),
        ("AOS-UCF-CONFORMANCE-MATRIX-v0.1.json", conformance_matrix),
    ] {
        if doc
            .pointer("/epistemic_discipline/implementation_lock")
            .and_then(Value::as_str)
            != Some("IMPLEMENTATION_NOT_AUTHORIZED")
        {
            return Err(format!(
                "FAIL_CLOSED: trava IMPLEMENTATION_NOT_AUTHORIZED violada em {label}"
            ));
        }
        if doc
            .pointer("/epistemic_discipline/freeze_lock")
            .and_then(Value::as_str)
            != Some("FREEZE_NOT_AUTHORIZED")
        {
            return Err(format!(
                "FAIL_CLOSED: trava FREEZE_NOT_AUTHORIZED violada em {label}"
            ));
        }
    }

    // 2. Bloco p10_mcp_adapter_interface.mcp_protocol_governance no contrato de interface UCF.
    let p10 = adapter_contract
        .get("p10_mcp_adapter_interface")
        .and_then(Value::as_object)
        .ok_or_else(|| "FAIL_CLOSED: p10_mcp_adapter_interface ausente".to_string())?;
    let supported_eras_arr = p10
        .get("supported_protocol_eras")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            "FAIL_CLOSED: p10_mcp_adapter_interface.supported_protocol_eras ausente".to_string()
        })?;
    let supported_eras: Vec<&str> = supported_eras_arr
        .iter()
        .filter_map(Value::as_str)
        .collect();
    if supported_eras.len() != supported_eras_arr.len() {
        return Err("FAIL_CLOSED: supported_protocol_eras contém elemento não textual".to_string());
    }

    let gov = p10
        .get("mcp_protocol_governance")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            "FAIL_CLOSED: p10_mcp_adapter_interface.mcp_protocol_governance ausente".to_string()
        })?;
    if gov.get("target_spec_revision").and_then(Value::as_str) != Some("2026-07-28") {
        return Err(
            "FAIL_CLOSED: target_spec_revision deve ser exatamente '2026-07-28'".to_string(),
        );
    }
    if gov.get("rpc_source_ref").and_then(Value::as_str) != Some("crates/arkhe-ai-mcp/src/rpc.rs") {
        return Err(
            "FAIL_CLOSED: rpc_source_ref deve apontar para 'crates/arkhe-ai-mcp/src/rpc.rs'"
                .to_string(),
        );
    }
    let impl_versions_arr = gov
        .get("currently_implemented_protocol_versions")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            "FAIL_CLOSED: currently_implemented_protocol_versions ausente".to_string()
        })?;
    let impl_versions: Vec<&str> = impl_versions_arr.iter().filter_map(Value::as_str).collect();
    if impl_versions.len() != impl_versions_arr.len() {
        return Err(
            "FAIL_CLOSED: currently_implemented_protocol_versions contém elemento não textual"
                .to_string(),
        );
    }
    if impl_versions != vec!["2026-07-28", "2025-03-26", "2024-11-05"] {
        return Err(format!(
            "FAIL_CLOSED: currently_implemented_protocol_versions divergente de rpc.rs: {impl_versions:?}"
        ));
    }
    if supported_eras != impl_versions {
        return Err(format!(
            "FAIL_CLOSED: divergência entre supported_protocol_eras ({supported_eras:?}) e currently_implemented_protocol_versions ({impl_versions:?})"
        ));
    }

    // Dualidade server/discover vs. initialize (server/discover implementado e ativo em rpc.rs).
    let duality = gov
        .get("handshake_duality")
        .and_then(Value::as_object)
        .ok_or_else(|| "FAIL_CLOSED: handshake_duality ausente no contrato P10".to_string())?;
    for (field, expected) in [
        ("stateless_discovery_method", "server/discover"),
        ("stateful_handshake_method", "initialize"),
        ("server_discover_handler_status", "IMPLEMENTED_ACTIVE"),
        ("initialize_handler_status", "IMPLEMENTED_LEGACY_COMPAT"),
    ] {
        if duality.get(field).and_then(Value::as_str) != Some(expected) {
            return Err(format!(
                "FAIL_CLOSED: handshake_duality.{field} divergente (esperado '{expected}')"
            ));
        }
    }
    if duality
        .get("discovery_grants_arkhe_authority")
        .and_then(Value::as_bool)
        != Some(false)
    {
        return Err(
            "FAIL_CLOSED: handshake_duality.discovery_grants_arkhe_authority deve ser false"
                .to_string(),
        );
    }

    // Depreciação de Roots (proibido como fronteira de autoridade ou FHS).
    let roots = gov
        .get("roots_deprecation")
        .and_then(Value::as_object)
        .ok_or_else(|| "FAIL_CLOSED: roots_deprecation ausente no contrato P10".to_string())?;
    if roots.get("primitive").and_then(Value::as_str) != Some("Roots")
        || roots.get("status").and_then(Value::as_str) != Some("DEPRECATED")
        || roots
            .get("accepted_as_authority_or_fhs_boundary")
            .and_then(Value::as_bool)
            != Some(false)
        || roots
            .get("canonical_boundary_replacement")
            .and_then(Value::as_str)
            != Some("AOS-AUTH-001 + FhsMountPolicy")
    {
        return Err(
            "FAIL_CLOSED: roots_deprecation violou depreciação de Roots ou aceitou autoridade FHS"
                .to_string(),
        );
    }
    let deprecated_methods: BTreeSet<&str> = roots
        .get("deprecated_methods")
        .and_then(Value::as_array)
        .ok_or_else(|| "FAIL_CLOSED: roots_deprecation.deprecated_methods ausente".to_string())?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    if !deprecated_methods.contains("roots/list")
        || !deprecated_methods.contains("notifications/roots/list_changed")
    {
        return Err(
            "FAIL_CLOSED: roots_deprecation.deprecated_methods deve listar roots/list e notifications/roots/list_changed"
                .to_string(),
        );
    }

    // Invariante epistêmico reference_impl != production_ready no bloco P10 e em UCF-M20.
    if gov
        .get("reference_impl_equals_production_ready")
        .and_then(Value::as_bool)
        != Some(false)
    {
        return Err(
            "FAIL_CLOSED: reference_impl_equals_production_ready deve ser false no contrato P10"
                .to_string(),
        );
    }
    let gov_invariants: BTreeSet<&str> = gov
        .get("non_collapse_invariants")
        .and_then(Value::as_array)
        .ok_or_else(|| "FAIL_CLOSED: non_collapse_invariants ausente em P10".to_string())?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    if !gov_invariants.contains("reference_impl != production_ready") {
        return Err(
            "FAIL_CLOSED: non_collapse_invariants em P10 deve declarar 'reference_impl != production_ready'"
                .to_string(),
        );
    }
    let m20 = adapter_contract
        .get("ucf_modules")
        .and_then(Value::as_array)
        .and_then(|mods| {
            mods.iter()
                .find(|m| m.get("module_id").and_then(Value::as_str) == Some("UCF-M20"))
        })
        .ok_or_else(|| "FAIL_CLOSED: módulo UCF-M20 ausente".to_string())?;
    let m20_invariants: BTreeSet<&str> = m20
        .get("non_collapse_invariants")
        .and_then(Value::as_array)
        .ok_or_else(|| "FAIL_CLOSED: UCF-M20.non_collapse_invariants ausente".to_string())?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    if !m20_invariants.contains("reference_impl != production_ready") {
        return Err(
            "FAIL_CLOSED: UCF-M20 deve declarar 'reference_impl != production_ready'".to_string(),
        );
    }

    // 3. Paridade cruzada com AOS-UCF-CONFORMANCE-MATRIX-v0.1.json (p10_mcp_protocol_duality_2026_07_28).
    let matrix_p10 = conformance_matrix
        .get("p10_mcp_protocol_duality_2026_07_28")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            "FAIL_CLOSED: p10_mcp_protocol_duality_2026_07_28 ausente na matriz de conformidade"
                .to_string()
        })?;
    if matrix_p10.get("spec_revision").and_then(Value::as_str)
        != gov.get("target_spec_revision").and_then(Value::as_str)
    {
        return Err(
            "FAIL_CLOSED: divergência de spec_revision entre contrato de interface e matriz de conformidade"
                .to_string(),
        );
    }
    if matrix_p10.get("rpc_source_ref").and_then(Value::as_str)
        != gov.get("rpc_source_ref").and_then(Value::as_str)
    {
        return Err(
            "FAIL_CLOSED: divergência de rpc_source_ref entre contrato de interface e matriz de conformidade"
                .to_string(),
        );
    }
    if matrix_p10.get("currently_implemented_protocol_versions")
        != gov.get("currently_implemented_protocol_versions")
    {
        return Err(
            "FAIL_CLOSED: divergência de currently_implemented_protocol_versions entre artefatos P10"
                .to_string(),
        );
    }
    for field in [
        "stateless_discovery_method",
        "stateful_handshake_method",
        "server_discover_handler_status",
        "initialize_handler_status",
        "discovery_grants_arkhe_authority",
    ] {
        if matrix_p10
            .get("handshake_duality")
            .and_then(|v| v.get(field))
            != duality.get(field)
        {
            return Err(format!(
                "FAIL_CLOSED: divergência em handshake_duality.{field} entre contrato P10 e matriz de conformidade"
            ));
        }
    }
    for field in [
        "primitive",
        "status",
        "deprecated_methods",
        "accepted_as_authority_or_fhs_boundary",
        "canonical_boundary_replacement",
    ] {
        if matrix_p10
            .get("roots_deprecation")
            .and_then(|v| v.get(field))
            != roots.get(field)
        {
            return Err(format!(
                "FAIL_CLOSED: divergência em roots_deprecation.{field} entre contrato P10 e matriz de conformidade"
            ));
        }
    }
    let matrix_epistemic = matrix_p10
        .get("epistemic_non_collapse")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            "FAIL_CLOSED: epistemic_non_collapse ausente em p10_mcp_protocol_duality_2026_07_28"
                .to_string()
        })?;
    if matrix_epistemic.get("invariant").and_then(Value::as_str)
        != Some("reference_impl != production_ready")
        || matrix_epistemic
            .get("reference_impl_equals_production_ready")
            .and_then(Value::as_bool)
            != Some(false)
        || matrix_epistemic
            .get("implementation_lock")
            .and_then(Value::as_str)
            != Some("IMPLEMENTATION_NOT_AUTHORIZED")
        || matrix_epistemic.get("freeze_lock").and_then(Value::as_str)
            != Some("FREEZE_NOT_AUTHORIZED")
    {
        return Err(
            "FAIL_CLOSED: epistemic_non_collapse na matriz de conformidade violou reference_impl != production_ready ou travas epistêmicas"
                .to_string(),
        );
    }

    let guards = matrix_p10
        .get("normative_guards")
        .and_then(Value::as_array)
        .ok_or_else(|| "FAIL_CLOSED: normative_guards ausente na matriz P10".to_string())?;
    let guard_ids: Vec<&str> = guards
        .iter()
        .filter_map(|g| g.get("id").and_then(Value::as_str))
        .collect();
    if guard_ids != vec!["P10-MCP-2026-01", "P10-MCP-2026-02", "P10-MCP-2026-03"] {
        return Err(format!(
            "FAIL_CLOSED: normative_guards P10 incompletos ou divergentes: {guard_ids:?}"
        ));
    }
    for guard in guards {
        if guard.get("enforcement_target").and_then(Value::as_str)
            != Some("crates/arkhe-usf/tests/aos_ucf_boundary_contracts_test.rs")
        {
            return Err(
                "FAIL_CLOSED: cada guarda P10-MCP-2026-* deve apontar para crates/arkhe-usf/tests/aos_ucf_boundary_contracts_test.rs"
                    .to_string(),
            );
        }
    }

    Ok(())
}

/// Guardrail 1 — Teste consumidor fail-closed (Contrato Normativo P10 e coerência mútua):
/// valida a paridade entre `ARKHE-OS-UCF-ADAPTER-INTERFACE-CONTRACT-v0.1-draft.json` e
/// `AOS-UCF-CONFORMANCE-MATRIX-v0.1.json` para a revisão MCP `2026-07-28` (dualidade
/// `server/discover` vs. `initialize` com `server/discover` ativo `IMPLEMENTED_ACTIVE` e
/// igualdade entre `supported_protocol_eras` e `currently_implemented_protocol_versions`),
/// depreciação de `Roots`, invariante `reference_impl != production_ready` e preservação
/// das travas `IMPLEMENTATION_NOT_AUTHORIZED` e `FREEZE_NOT_AUTHORIZED`.
#[test]
fn p10_mcp_2026_07_28_duality_roots_deprecation_and_reference_impl_guard() {
    let adapter_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join(UCF_ADAPTER_INTERFACE_CONTRACT_REL_PATH);
    let adapter_raw = fs::read_to_string(&adapter_path).unwrap_or_else(|err| {
        panic!(
            "FAIL_CLOSED: contrato de interface UCF ausente em '{}': {err}",
            adapter_path.display()
        )
    });
    let adapter_contract =
        arkhe_usf::aos_json_c14n_1::parse_aos_json_c14n_1_bytes(adapter_raw.as_bytes(), true)
            .expect(
            "ARKHE-OS-UCF-ADAPTER-INTERFACE-CONTRACT-v0.1-draft.json deve obedecer AOS-JSON-C14N-1",
        );

    let matrix_path = Path::new(env!("CARGO_MANIFEST_DIR")).join(UCF_CONFORMANCE_MATRIX_REL_PATH);
    let matrix_raw = fs::read_to_string(&matrix_path).unwrap_or_else(|err| {
        panic!(
            "FAIL_CLOSED: matriz de conformidade UCF ausente em '{}': {err}",
            matrix_path.display()
        )
    });
    let conformance_matrix =
        arkhe_usf::aos_json_c14n_1::parse_aos_json_c14n_1_bytes(matrix_raw.as_bytes(), true)
            .expect("AOS-UCF-CONFORMANCE-MATRIX-v0.1.json deve obedecer AOS-JSON-C14N-1");

    validate_p10_mcp_2026_07_28_normative_contract(&adapter_contract, &conformance_matrix)
        .expect("contratos normativos P10 publicados devem satisfazer a dualidade MCP 2026-07-28, depreciação de Roots e reference_impl != production_ready");

    // Negativo 1: remover mcp_protocol_governance do contrato de interface deve falhar fechado.
    let mut missing_gov = adapter_contract.clone();
    missing_gov["p10_mcp_adapter_interface"]
        .as_object_mut()
        .unwrap()
        .remove("mcp_protocol_governance");
    assert!(
        validate_p10_mcp_2026_07_28_normative_contract(&missing_gov, &conformance_matrix).is_err(),
        "ausência de mcp_protocol_governance deve falhar fechado"
    );

    // Negativo 2: remover p10_mcp_protocol_duality_2026_07_28 da matriz deve falhar fechado.
    let mut missing_matrix_p10 = conformance_matrix.clone();
    missing_matrix_p10
        .as_object_mut()
        .unwrap()
        .remove("p10_mcp_protocol_duality_2026_07_28");
    assert!(
        validate_p10_mcp_2026_07_28_normative_contract(&adapter_contract, &missing_matrix_p10)
            .is_err(),
        "ausência de p10_mcp_protocol_duality_2026_07_28 na matriz deve falhar fechado"
    );

    // Negativo 3: rebaixar server/discover para DEFERRED_STAGE_2 ou conceder autoridade deve falhar fechado.
    let mut deferred_discover = adapter_contract.clone();
    deferred_discover["p10_mcp_adapter_interface"]["mcp_protocol_governance"]
        ["handshake_duality"]["server_discover_handler_status"] = json!("DEFERRED_STAGE_2");
    assert!(
        validate_p10_mcp_2026_07_28_normative_contract(&deferred_discover, &conformance_matrix)
            .is_err(),
        "regressão de server/discover para DEFERRED_STAGE_2 deve falhar fechado"
    );

    let mut discover_grants_auth = adapter_contract.clone();
    discover_grants_auth["p10_mcp_adapter_interface"]["mcp_protocol_governance"]
        ["handshake_duality"]["discovery_grants_arkhe_authority"] = json!(true);
    assert!(
        validate_p10_mcp_2026_07_28_normative_contract(&discover_grants_auth, &conformance_matrix)
            .is_err(),
        "discovery_grants_arkhe_authority=true deve falhar fechado"
    );

    // Negativo 4: reativar Roots ou aceitar Roots como fronteira de autoridade/FHS deve falhar fechado.
    let mut active_roots = adapter_contract.clone();
    active_roots["p10_mcp_adapter_interface"]["mcp_protocol_governance"]["roots_deprecation"]
        ["status"] = json!("ACTIVE");
    assert!(
        validate_p10_mcp_2026_07_28_normative_contract(&active_roots, &conformance_matrix).is_err(),
        "reativação de Roots (status != DEPRECATED) deve falhar fechado"
    );

    let mut roots_fhs_auth = adapter_contract.clone();
    roots_fhs_auth["p10_mcp_adapter_interface"]["mcp_protocol_governance"]["roots_deprecation"]
        ["accepted_as_authority_or_fhs_boundary"] = json!(true);
    assert!(
        validate_p10_mcp_2026_07_28_normative_contract(&roots_fhs_auth, &conformance_matrix)
            .is_err(),
        "aceitar Roots como fronteira de autoridade ou FHS deve falhar fechado"
    );

    // Negativo 5: colapsar reference_impl != production_ready deve falhar fechado.
    let mut collapsed_ref_impl = adapter_contract.clone();
    collapsed_ref_impl["p10_mcp_adapter_interface"]["mcp_protocol_governance"]
        ["reference_impl_equals_production_ready"] = json!(true);
    assert!(
        validate_p10_mcp_2026_07_28_normative_contract(&collapsed_ref_impl, &conformance_matrix)
            .is_err(),
        "reference_impl_equals_production_ready=true deve falhar fechado"
    );

    let mut matrix_collapsed_ref_impl = conformance_matrix.clone();
    matrix_collapsed_ref_impl["p10_mcp_protocol_duality_2026_07_28"]["epistemic_non_collapse"]
        ["reference_impl_equals_production_ready"] = json!(true);
    assert!(
        validate_p10_mcp_2026_07_28_normative_contract(
            &adapter_contract,
            &matrix_collapsed_ref_impl
        )
        .is_err(),
        "colapso de reference_impl != production_ready na matriz deve falhar fechado"
    );

    // Negativo 6: violar travas IMPLEMENTATION_NOT_AUTHORIZED ou FREEZE_NOT_AUTHORIZED deve falhar fechado.
    let mut unlocked_matrix = conformance_matrix.clone();
    unlocked_matrix["epistemic_discipline"]["implementation_lock"] = json!("AUTHORIZED");
    assert!(
        validate_p10_mcp_2026_07_28_normative_contract(&adapter_contract, &unlocked_matrix)
            .is_err(),
        "remoção da trava IMPLEMENTATION_NOT_AUTHORIZED deve falhar fechado"
    );

    let mut unfrozen_matrix = conformance_matrix.clone();
    unfrozen_matrix["epistemic_discipline"]["freeze_lock"] = json!("FREEZE_AUTHORIZED");
    assert!(
        validate_p10_mcp_2026_07_28_normative_contract(&adapter_contract, &unfrozen_matrix)
            .is_err(),
        "remoção da trava FREEZE_NOT_AUTHORIZED deve falhar fechado"
    );

    // Negativo 7: divergência entre contrato de interface e matriz de conformidade deve falhar fechado.
    let mut drifted_matrix_rev = conformance_matrix.clone();
    drifted_matrix_rev["p10_mcp_protocol_duality_2026_07_28"]["spec_revision"] =
        json!("2025-03-26");
    assert!(
        validate_p10_mcp_2026_07_28_normative_contract(&adapter_contract, &drifted_matrix_rev)
            .is_err(),
        "divergência de spec_revision entre contrato de interface e matriz deve falhar fechado"
    );

    // Negativo 8: divergência entre supported_protocol_eras e currently_implemented_protocol_versions deve falhar fechado.
    let mut drifted_supported_eras = adapter_contract.clone();
    drifted_supported_eras["p10_mcp_adapter_interface"]["supported_protocol_eras"] =
        json!(["2025-03-26", "2024-11-05"]);
    assert!(
        validate_p10_mcp_2026_07_28_normative_contract(
            &drifted_supported_eras,
            &conformance_matrix
        )
        .is_err(),
        "divergência de supported_protocol_eras frente a currently_implemented_protocol_versions deve falhar fechado"
    );

    let mut drifted_impl_versions = adapter_contract.clone();
    drifted_impl_versions["p10_mcp_adapter_interface"]["mcp_protocol_governance"]
        ["currently_implemented_protocol_versions"] = json!(["2025-03-26", "2024-11-05"]);
    let mut drifted_matrix_versions = conformance_matrix.clone();
    drifted_matrix_versions["p10_mcp_protocol_duality_2026_07_28"]
        ["currently_implemented_protocol_versions"] = json!(["2025-03-26", "2024-11-05"]);
    assert!(
        validate_p10_mcp_2026_07_28_normative_contract(
            &drifted_impl_versions,
            &drifted_matrix_versions
        )
        .is_err(),
        "omissão de 2026-07-28 em currently_implemented_protocol_versions deve falhar fechado"
    );
}
