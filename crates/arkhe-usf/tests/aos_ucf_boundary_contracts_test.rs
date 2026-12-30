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

const CORE_AUTH_SCHEMA_REL_PATH: &str = "../../docs/contracts/AOS-AUTH-001.schema.json";
const CORE_EFFECT_SCHEMA_REL_PATH: &str = "../../docs/contracts/AOS-EFFECT-001.schema.json";
const CORE_RECOVERY_SCHEMA_REL_PATH: &str = "../../docs/contracts/AOS-RECOVERY-001.schema.json";

const CORE_AUTH_ID: &str = "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json";
const CORE_EFFECT_ID: &str = "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json";
const CORE_RECOVERY_ID: &str = "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json";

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

fn matches_supported_pattern(pattern: &str, value: &str) -> Result<bool, String> {
    match pattern {
        r".*\S.*" => Ok(value.chars().any(|ch| !ch.is_whitespace())),
        r"^[A-Z][A-Z0-9._:-]*$" => Ok(is_ucf_identifier(value)),
        r"^sha256:[0-9a-f]{64}$" => Ok(is_prefixed_digest(value, false)),
        r"^(sha256|blake3):[0-9a-f]{64}$" => Ok(is_prefixed_digest(value, true)),
        r"^[0-9a-f]{32}$" => Ok(is_lower_hex_exact(value, 32)),
        r"^[0-9a-f]{16}$" => Ok(is_lower_hex_exact(value, 16)),
        r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$" => {
            Ok(is_utc_iso_z(value))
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

/// Tabela determinística carregada diretamente de `x-risk-derivation` no schema normativo.
#[derive(Debug, Clone)]
struct RiskDerivationTable {
    floors: BTreeMap<String, BTreeMap<String, u8>>,
    unknown_min_rank: u8,
    critical_rank: u8,
    empty_evidence_rank: u8,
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

impl RiskDerivationTable {
    fn from_schema(schema: &Value) -> Self {
        let deriv = schema
            .get("x-risk-derivation")
            .expect("schema de risco deve declarar x-risk-derivation");
        let fail_closed = deriv
            .get("fail_closed_rules")
            .expect("x-risk-derivation deve declarar fail_closed_rules");
        let unknown_min_rank = fail_closed["unknown_minimum_rank"]
            .as_u64()
            .expect("unknown_minimum_rank deve ser inteiro") as u8;
        let critical_rank = fail_closed["critical_rank"]
            .as_u64()
            .expect("critical_rank deve ser inteiro") as u8;
        let empty_evidence_rank = fail_closed["empty_evidence_requirement_rank"]
            .as_u64()
            .expect("empty_evidence_requirement_rank deve ser inteiro")
            as u8;

        let dim_floors = deriv
            .get("dimension_floors")
            .and_then(Value::as_object)
            .expect("dimension_floors deve ser um objeto JSON");

        let mut floors = BTreeMap::new();
        for (dim_name, map_val) in dim_floors {
            let mut inner = BTreeMap::new();
            for (k, v) in map_val
                .as_object()
                .expect("cada dimensão em dimension_floors deve ser um mapa")
            {
                let rank = v.as_u64().expect("posto de risco deve ser inteiro 0..=4") as u8;
                assert!(rank <= 4, "posto inválido {rank} em {dim_name}.{k}");
                inner.insert(k.clone(), rank);
            }
            floors.insert(dim_name.clone(), inner);
        }

        Self {
            floors,
            unknown_min_rank,
            critical_rank,
            empty_evidence_rank,
        }
    }

    fn floor_for(&self, dimension: &str, value: &str) -> u8 {
        self.floors
            .get(dimension)
            .and_then(|m| m.get(value))
            .copied()
            // Fail-closed: qualquer valor desconhecido ou fora da tabela promove no mínimo a R3.
            .unwrap_or(self.unknown_min_rank)
    }

    fn derive(&self, profile: &RiskProfileTuple<'_>) -> (u8, &'static str, [u8; 7]) {
        let r_op = self.floor_for("operation_type", profile.operation_type);
        let r_res = self.floor_for("resource_class", profile.resource_class);
        let r_exp = self.floor_for("exposure", profile.exposure);
        let r_imp = self.floor_for("impact", profile.impact);
        let r_rev = self.floor_for("reversibility", profile.reversibility);
        let r_auth = self.floor_for("authority_required", profile.authority_required);
        let r_evid = if profile.evidence_requirement.is_empty() {
            self.empty_evidence_rank
        } else {
            profile
                .evidence_requirement
                .iter()
                .map(|e| self.floor_for("evidence_requirement", e))
                .max()
                .unwrap_or(self.empty_evidence_rank)
        };

        let ranks = [r_op, r_res, r_exp, r_imp, r_rev, r_auth, r_evid];
        let max_rank = ranks.into_iter().max().unwrap_or(self.unknown_min_rank);
        (max_rank, RISK_TIERS[max_rank as usize], ranks)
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
            .pointer("/x-risk-derivation/fail_closed_rules/downgrade_allowed")
            .and_then(Value::as_bool),
        Some(false)
    );

    // 1) Cobertura total de cada dimensão declarada nos enums do schema
    let dim_enum_defs = [
        ("operation_type", "/$defs/OperationType/enum"),
        ("resource_class", "/$defs/ResourceClass/enum"),
        ("exposure", "/$defs/Exposure/enum"),
        ("impact", "/$defs/Impact/enum"),
        ("reversibility", "/$defs/Reversibility/enum"),
        ("authority_required", "/$defs/AuthorityRequired/enum"),
        (
            "evidence_requirement",
            "/$defs/EvidenceRequirementItem/enum",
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
                assert!(
                    rank >= table.unknown_min_rank && rank >= 3,
                    "regra fail-closed violada: {dim_name}=UNKNOWN teve posto {rank} (< R3)"
                );
            }
            if val == "CRITICAL" {
                assert_eq!(
                    rank, table.critical_rank,
                    "regra fail-closed violada: {dim_name}=CRITICAL deve promover para R4"
                );
            }
        }
    }

    // 2) Alcance determinístico de todos os 5 níveis R0..R4 e validação contra o JSON Schema
    let canonical_tier_cases = [
        (
            "RP-R0-OBSERVATION",
            "READ",
            "PUBLIC_DATA",
            "LOCAL",
            "NONE",
            "REVERSIBLE",
            "READ_CAPABILITY",
            vec!["TRANSPORT"],
            0u8,
            "R0",
            false,
        ),
        (
            "RP-R1-COMMUNICATION",
            "PUBLISH",
            "PRIVATE_DATA",
            "PRIVATE_NETWORK",
            "LIMITED",
            "REVERSIBLE",
            "READ_CAPABILITY",
            vec!["TRANSPORT", "IDENTITY"],
            1u8,
            "R1",
            false,
        ),
        (
            "RP-R2-REVERSIBLE-STATE",
            "WRITE",
            "STORAGE",
            "FEDERATED",
            "MATERIAL",
            "COMPENSATABLE",
            "WRITE_CAPABILITY",
            vec!["INTENT", "EXECUTION"],
            2u8,
            "R2",
            false,
        ),
        (
            "RP-R3-EXTERNAL-EFFECT",
            "TRANSFER",
            "COMPUTE",
            "CROSS_DOMAIN",
            "HIGH",
            "PARTIALLY_REVERSIBLE",
            "HUMAN_APPROVAL",
            vec!["OUTCOME", "INDEPENDENT_VERIFICATION"],
            3u8,
            "R3",
            false,
        ),
        (
            "RP-R4-CRITICAL-EFFECT",
            "CONTROL",
            "CRITICAL",
            "CROSS_DOMAIN",
            "CRITICAL",
            "IRREVERSIBLE",
            "EXTERNAL_APPROVAL",
            vec!["INDEPENDENT_VERIFICATION"],
            4u8,
            "R4",
            true,
        ),
    ];

    for (id, op, res, exp, imp, rev, auth, evid, expected_rank, expected_tier, promoted) in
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
        let (rank_a, tier_a, dim_ranks_a) = table.derive(&tuple);
        let (rank_b, tier_b, dim_ranks_b) = table.derive(&tuple);
        assert_eq!((rank_a, tier_a, dim_ranks_a), (rank_b, tier_b, dim_ranks_b));
        assert_eq!(rank_a, expected_rank, "posto divergente para {id}");
        assert_eq!(tier_a, expected_tier, "nível divergente para {id}");

        let record = json!({
            "schema_version": "aos.ucf.risk-classification.v0.1",
            "contract_id": "AOS-UCF-RISK-CLASSIFICATION-v0.1",
            "risk_profile_id": id,
            "risk_profile": {
                "operation_type": op,
                "resource_class": res,
                "exposure": exp,
                "impact": imp,
                "reversibility": rev,
                "authority_required": auth,
                "evidence_requirement": evid
            },
            "derived_risk_tier": tier_a,
            "derived_risk_rank": rank_a,
            "dimension_ranks": {
                "operation_type": dim_ranks_a[0],
                "resource_class": dim_ranks_a[1],
                "exposure": dim_ranks_a[2],
                "impact": dim_ranks_a[3],
                "reversibility": dim_ranks_a[4],
                "authority_required": dim_ranks_a[5],
                "evidence_requirement": dim_ranks_a[6]
            },
            "fail_closed_promoted": promoted,
            "immutable_contract_refs": core_refs_json()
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
        let (r0, _, _) = table.derive(&RiskProfileTuple {
            operation_type: pair[0],
            ..base
        });
        let (r1, _, _) = table.derive(&RiskProfileTuple {
            operation_type: pair[1],
            ..base
        });
        assert!(
            r1 >= r0,
            "monotonicidade violada em operation_type: {pair:?}"
        );
    }
    for pair in res_chain.windows(2) {
        let (r0, _, _) = table.derive(&RiskProfileTuple {
            resource_class: pair[0],
            ..base
        });
        let (r1, _, _) = table.derive(&RiskProfileTuple {
            resource_class: pair[1],
            ..base
        });
        assert!(
            r1 >= r0,
            "monotonicidade violada em resource_class: {pair:?}"
        );
    }
    for pair in exp_chain.windows(2) {
        let (r0, _, _) = table.derive(&RiskProfileTuple {
            exposure: pair[0],
            ..base
        });
        let (r1, _, _) = table.derive(&RiskProfileTuple {
            exposure: pair[1],
            ..base
        });
        assert!(r1 >= r0, "monotonicidade violada em exposure: {pair:?}");
    }
    for pair in imp_chain.windows(2) {
        let (r0, _, _) = table.derive(&RiskProfileTuple {
            impact: pair[0],
            ..base
        });
        let (r1, _, _) = table.derive(&RiskProfileTuple {
            impact: pair[1],
            ..base
        });
        assert!(r1 >= r0, "monotonicidade violada em impact: {pair:?}");
    }
    for pair in rev_chain.windows(2) {
        let (r0, _, _) = table.derive(&RiskProfileTuple {
            reversibility: pair[0],
            ..base
        });
        let (r1, _, _) = table.derive(&RiskProfileTuple {
            reversibility: pair[1],
            ..base
        });
        assert!(
            r1 >= r0,
            "monotonicidade violada em reversibility: {pair:?}"
        );
    }
    for pair in auth_chain.windows(2) {
        let (r0, _, _) = table.derive(&RiskProfileTuple {
            authority_required: pair[0],
            ..base
        });
        let (r1, _, _) = table.derive(&RiskProfileTuple {
            authority_required: pair[1],
            ..base
        });
        assert!(
            r1 >= r0,
            "monotonicidade violada em authority_required: {pair:?}"
        );
    }
    for pair in evid_chain.windows(2) {
        let (r0, _, _) = table.derive(&RiskProfileTuple {
            evidence_requirement: pair[0],
            ..base
        });
        let (r1, _, _) = table.derive(&RiskProfileTuple {
            evidence_requirement: pair[1],
            ..base
        });
        assert!(
            r1 >= r0,
            "monotonicidade violada em evidence_requirement: {pair:?}"
        );
    }

    // 4) Fail-closed: UNKNOWN em qualquer dimensão promove >= R3; CRITICAL promove a R4;
    //    nenhuma combinação com valores baixos nas demais dimensões pode rebaixar.
    let unknown_probes = [
        table.derive(&RiskProfileTuple {
            operation_type: "UNKNOWN",
            ..base
        }),
        table.derive(&RiskProfileTuple {
            resource_class: "UNKNOWN",
            ..base
        }),
        table.derive(&RiskProfileTuple {
            exposure: "UNKNOWN",
            ..base
        }),
        table.derive(&RiskProfileTuple {
            impact: "UNKNOWN",
            ..base
        }),
        table.derive(&RiskProfileTuple {
            reversibility: "UNKNOWN",
            ..base
        }),
        table.derive(&RiskProfileTuple {
            authority_required: "UNKNOWN",
            ..base
        }),
        table.derive(&RiskProfileTuple {
            evidence_requirement: &["UNKNOWN"],
            ..base
        }),
        table.derive(&RiskProfileTuple {
            evidence_requirement: &[],
            ..base
        }),
    ];
    for (idx, (rank, tier, _)) in unknown_probes.into_iter().enumerate() {
        assert!(
            rank >= 3,
            "probe UNKNOWN #{idx} deveria promover no mínimo para R3, recebeu {tier}"
        );
    }

    let (rev_unk_rank, rev_unk_tier, _) = table.derive(&RiskProfileTuple {
        reversibility: "UNKNOWN",
        ..base
    });
    assert_eq!(
        (rev_unk_rank, rev_unk_tier),
        (4, "R4"),
        "reversibility=UNKNOWN deve promover para R4"
    );

    let (crit_res_rank, crit_res_tier, _) = table.derive(&RiskProfileTuple {
        resource_class: "CRITICAL",
        ..base
    });
    assert_eq!((crit_res_rank, crit_res_tier), (4, "R4"));

    let (crit_imp_rank, crit_imp_tier, _) = table.derive(&RiskProfileTuple {
        impact: "CRITICAL",
        ..base
    });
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
        ("AOS-UCF-RISK-CLASSIFICATION-v0.1", RISK_SCHEMA_REL_PATH),
        ("AOS-IDENTITY-BINDING-001", IDENTITY_SCHEMA_REL_PATH),
        ("AOS-CAUSALITY-001", CAUSALITY_SCHEMA_REL_PATH),
        ("AOS-INTENT-001", INTENT_SCHEMA_REL_PATH),
        ("AOS-EGRESS-001", EGRESS_SCHEMA_REL_PATH),
    ];

    for (name, rel_path) in ucf_contracts {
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

        // Referência imutável exata aos 3 contratos centrais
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
                .pointer("/$defs/ImmutableCoreContractRefs/properties/recovery_contract_id/const")
                .and_then(Value::as_str),
            Some(CORE_RECOVERY_ID),
            "{name} deve referenciar AOS-RECOVERY-001 por $id imutável"
        );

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
