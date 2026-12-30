//! Suíte executável adversarial UCF v0.3 (`T-29`, `T-30`, `T-31`, `T-33`, `T-35`, `T-37`, `T-38`)
//! cobrindo os invariantes `UCF-I29..UCF-I38` nos contratos de fronteira:
//! - `docs/contracts/AOS-IDENTITY-BINDING-001.schema.json` (v0.4 — `UCF-I29`, `UCF-I33`, `UCF-I34`)
//! - `docs/contracts/AOS-INTENT-001.schema.json` (v0.4 — `UCF-I30`, `UCF-I31`, `UCF-I32`)
//! - `docs/contracts/AOS-PROVENANCE-001.schema.json` (v0.4 — `UCF-I35`, `UCF-I36`)
//! - `docs/contracts/AOS-CAUSALITY-001.schema.json` (v0.4 — `UCF-I37`)
//! - `docs/contracts/AOS-EGRESS-001.schema.json` (v0.4 — `UCF-I38`)
//! - `docs/contracts/AOS-UCF-CONFORMANCE-MATRIX-v0.1.json` (`UCF-I29..UCF-I38`)

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use arkhe_usf::canonical::canonical_json_digest_bytes;
use arkhe_usf::schemas::JSON_SCHEMA_DRAFT_2020_12;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const IDENTITY_SCHEMA_REL_PATH: &str = "../../docs/contracts/AOS-IDENTITY-BINDING-001.schema.json";
const INTENT_SCHEMA_REL_PATH: &str = "../../docs/contracts/AOS-INTENT-001.schema.json";
const PROVENANCE_SCHEMA_REL_PATH: &str = "../../docs/contracts/AOS-PROVENANCE-001.schema.json";
const CAUSALITY_SCHEMA_REL_PATH: &str = "../../docs/contracts/AOS-CAUSALITY-001.schema.json";
const EGRESS_SCHEMA_REL_PATH: &str = "../../docs/contracts/AOS-EGRESS-001.schema.json";
const CONFORMANCE_MATRIX_REL_PATH: &str =
    "../../docs/contracts/AOS-UCF-CONFORMANCE-MATRIX-v0.1.json";

const CORE_AUTH_SCHEMA_REL_PATH: &str = "../../docs/contracts/AOS-AUTH-001.schema.json";
const CORE_AUTH_ID: &str = "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json";
const CORE_EFFECT_ID: &str = "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json";
const CORE_RECOVERY_ID: &str = "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json";
const RISK_CLASSIFICATION_ID: &str =
    "https://arkhe.computer/schemas/aos/v1/AOS-UCF-RISK-CLASSIFICATION-v0.1.schema.json";

fn load_json(rel_path: &str) -> Value {
    let full_path = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel_path);
    let raw = fs::read_to_string(&full_path).unwrap_or_else(|err| {
        panic!(
            "falha ao ler artefato normativo em '{}': {err}",
            full_path.display()
        )
    });
    serde_json::from_str(&raw).unwrap_or_else(|err| {
        panic!(
            "artefato normativo em '{}' não é JSON válido: {err}",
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

fn matches_supported_pattern(pattern: &str, value: &str) -> Result<bool, String> {
    match pattern {
        r".*\S.*" => Ok(value.chars().any(|ch| !ch.is_whitespace())),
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
        if let Some(max_items) = schema_obj.get("maxItems").and_then(Value::as_u64) {
            if (arr.len() as u64) > max_items {
                return Err(format!(
                    "{path}: array com {} itens excede maxItems={max_items}",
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

fn evaluate_identity_renewal_and_freshness(
    binding: &Value,
    elapsed_since_renewal_seconds: u64,
    renewal_omitted: bool,
) -> Result<&'static str, &'static str> {
    let freshness_window = binding
        .pointer("/validity_interval/freshness_window_seconds")
        .and_then(Value::as_u64)
        .ok_or("DENY_BY_OMISSION")?;
    let svid_ttl = binding
        .pointer("/validity_interval/svid_ttl_seconds")
        .and_then(Value::as_u64)
        .ok_or("DENY_BY_OMISSION")?;

    if renewal_omitted || elapsed_since_renewal_seconds > freshness_window.min(svid_ttl) {
        return Err("DENY_BY_OMISSION");
    }

    match binding
        .pointer("/verification_assertion/status")
        .and_then(Value::as_str)
    {
        Some("VERIFIED") => Err("FORB"),
        Some("VERIFIED_IN_SCOPE") => Ok("VERIFIED_IN_SCOPE"),
        _ => Err("DENY_BY_OMISSION"),
    }
}

fn evaluate_atomic_generation_fence(intent: &Value) -> Result<u64, &'static str> {
    let generation = intent
        .pointer("/generation_fencing/generation")
        .and_then(Value::as_u64)
        .ok_or("REJECT_STALE_GENERATION")?;
    let last_seen = intent
        .pointer("/generation_fencing/last_generation_seen")
        .and_then(Value::as_u64)
        .ok_or("REJECT_STALE_GENERATION")?;
    if generation <= last_seen {
        return Err("REJECT_STALE_GENERATION");
    }
    Ok(generation)
}

fn evaluate_partition_decision(
    binding: &Value,
    observed_staleness_seconds: u64,
    quorum_acks: u64,
) -> Result<&'static str, &'static str> {
    let tier = binding
        .pointer("/partition_policy/risk_tier")
        .and_then(Value::as_str)
        .ok_or("DENY_BY_OMISSION")?;
    let mode = binding
        .pointer("/partition_policy/mode")
        .and_then(Value::as_str)
        .ok_or("DENY_BY_OMISSION")?;
    let max_staleness = binding
        .pointer("/partition_policy/max_staleness")
        .and_then(Value::as_u64)
        .ok_or("DENY_BY_OMISSION")?;
    let quorum_required = binding
        .pointer("/partition_policy/quorum_required")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    let min_quorum = binding
        .pointer("/partition_policy/min_quorum_size")
        .and_then(Value::as_u64)
        .unwrap_or(2);

    match tier {
        "R0" | "R1" => {
            if mode == "ALLOW_BOUNDED_STALENESS" && observed_staleness_seconds <= max_staleness {
                Ok("ALLOW_BOUNDED_STALENESS")
            } else {
                Err("DENY_BY_OMISSION")
            }
        }
        "R2" | "R3" => Err("DENY_BY_OMISSION"),
        "R4" => {
            if mode == "DENY_BY_OMISSION" && quorum_required && quorum_acks >= min_quorum {
                Ok("QUORUM_VERIFIED_R4")
            } else {
                Err("DENY_BY_OMISSION")
            }
        }
        _ => Err("DENY_BY_OMISSION"),
    }
}

fn evaluate_causality_root_guard(
    causality_schema: &Value,
    payload: &Value,
) -> Result<(), &'static str> {
    if validate_against_schema(causality_schema, causality_schema, payload, "$").is_err() {
        return Err("INVALID_CAUSALITY");
    }
    Ok(())
}

fn evaluate_egress_profile_guard(
    egress_schema: &Value,
    payload: &Value,
) -> Result<(), &'static str> {
    if validate_against_schema(egress_schema, egress_schema, payload, "$").is_err() {
        return Err("PROFILE_CONFUSION");
    }
    Ok(())
}

fn valid_identity_binding_v04() -> Value {
    json!({
        "schema_version": "aos.ucf.identity-binding.v0.4",
        "contract_id": "AOS-IDENTITY-BINDING-001",
        "binding_id": "bind-ucf-v04-0001",
        "canonical_agent_id": "arkhe:agent:adversarial-001",
        "protocol_identities": [
            {
                "identity_type": "SPIFFE_X509_SVID",
                "identity_value": "spiffe://arkhe.local/ns/ucf/sa/agent-adv-001",
                "verification_method": "SPIRE_X509_BUNDLE_VERIFY",
                "claim_issuer": "spiffe://arkhe.local/spire-server",
                "trust_domain": "arkhe.local",
                "validity_not_before_utc": "2026-12-29T00:00:00Z",
                "validity_not_after_utc": "2026-12-29T01:00:00Z",
                "artifact_digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            }
        ],
        "binding_lifecycle_state": "BOUND",
        "grants_arkhe_authority": false,
        "authority_token_ref": {
            "auth_contract_id": CORE_AUTH_ID,
            "auth_decision_id": "dec-aos-v04-0001",
            "auth_capability_id": "cap-aos-v04-0001",
            "auth_decision_digest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        },
        "workload_attestation_ref": "rats://verifier/evidence-v04-0001",
        "device_attestation_ref": null,
        "key_possession_proof_ref": "proof://pop/ed25519-v04-0001",
        "binding_policy_id": "ucf-binding-policy-v04",
        "binding_policy_version": "0.4.0",
        "binding_revocation_epoch": 7,
        "issued_at_utc": "2026-12-29T12:00:00Z",
        "expires_at_utc": "2026-12-29T13:00:00Z",
        "validity_interval": {
            "not_before_utc": "2026-12-29T12:00:00Z",
            "not_after_utc": "2026-12-29T13:00:00Z",
            "svid_ttl_seconds": 3600,
            "auto_rotation": true,
            "key_rotation_epoch": 4,
            "freshness_window_seconds": 300,
            "omission_policy": "DENY_BY_OMISSION"
        },
        "binding_scope": {
            "operations": ["ledger.read", "intent.submit"],
            "resources": ["arkhe://domain/primary/outbox"],
            "not_equivalent_to": ["ARKHE_AUTHORITY", "CAPABILITY_GRANT", "UNSCOPED_VERIFIED"]
        },
        "verification_assertion": {
            "status": "VERIFIED_IN_SCOPE",
            "verified_claims": ["spiffe_svid_chain", "key_possession_pop"],
            "unverified_claims": ["hardware_enclave_pcr_quote"],
            "unscoped_verified_policy": "FORB"
        },
        "partition_policy": {
            "risk_tier": "R2",
            "mode": "DENY_BY_OMISSION",
            "max_staleness": 0,
            "quorum_required": false,
            "min_quorum_size": 1
        },
        "immutable_contract_refs": core_refs_json()
    })
}

fn valid_intent_v04() -> Value {
    let k_idem_digest = compute_k_idem_digest(
        "intent-ucf-v04-0001",
        "lineage-adv-001",
        "res-op-stack-bridge-01",
        "bridge.finalize",
        "dest-op-stack-rpc-01",
    );
    json!({
        "schema_version": "aos.ucf.intent.v0.4",
        "contract_id": "AOS-INTENT-001",
        "intent_id": "intent-ucf-v04-0001",
        "lineage_id": "lineage-adv-001",
        "destination_id": "dest-op-stack-rpc-01",
        "risk_tier": "R3",
        "k_idem": {
            "domain_separator": "ARKHE/AOS-INTENT/K_IDEM/v1",
            "intent_id": "intent-ucf-v04-0001",
            "lineage_id": "lineage-adv-001",
            "target_resource_id": "res-op-stack-bridge-01",
            "target_action_id": "bridge.finalize",
            "destination_id": "dest-op-stack-rpc-01",
            "k_idem_digest": k_idem_digest
        },
        "outbox_record": {
            "outbox_id": "outbox-v04-0001",
            "local_tx_id": "tx-local-v04-0001",
            "outbox_status": "COMMITTED_TO_OUTBOX",
            "atomic_with_local_state": true,
            "durable_fsync_confirmed": true,
            "committed_at_utc": "2026-12-29T12:00:02Z"
        },
        "identity_binding_ref": "bind-ucf-v04-0001",
        "causality_record_ref": "caus-ucf-v04-0001",
        "auth_decision_ref": "dec-aos-v04-0001",
        "effect_ledger_ref": {
            "effect_contract_id": CORE_EFFECT_ID,
            "effect_intent_ref": "eff-intent-v04-0001"
        },
        "redefines_effect_states": false,
        "finality_profile": {
            "protocol_family": "OP_STACK",
            "finality_level": "FINALIZED",
            "op_stack_level": "finalized",
            "safe_level_available": true,
            "reorg_detected": false
        },
        "generation_fencing": {
            "generation": 12,
            "last_generation_seen": 11,
            "stale_generation_action": "REJECT_STALE_GENERATION",
            "atomic_fence_enforced": true
        },
        "idempotency_source_policy": {
            "stable_source_coordinates": [
                "chain_id:10",
                "block_height:129440010",
                "log_index:4"
            ],
            "derived_from_stable_coordinates": true,
            "dedup_supported": true,
            "retry_policy": "ALLOW_IDEMPOTENT_RETRY",
            "unconfirmed_outcome_policy": "CONFIRMED_BY_DEDUP_RECEIPT"
        },
        "immutable_contract_refs": core_refs_json()
    })
}

fn valid_provenance_v04() -> Value {
    json!({
        "schema_version": "aos.ucf.provenance.v0.4",
        "contract_id": "AOS-PROVENANCE-001",
        "provenance_record_id": "prov-ucf-v04-0001",
        "artifact_digest": "sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
        "integrity": "INTACT",
        "trust": "TRUSTED_ANCHOR",
        "scope_of_assertion": {
            "asserted_claims": ["payload_sha256_matches", "cose_sign1_ed25519_valid"],
            "excluded_claims": ["runtime_behavioral_correctness"],
            "trust_anchor_ref": "anchor://arkhe-root-ca/key-2026-01",
            "integrity_implies_trust": false
        },
        "evaluated_at_utc": "2026-12-29T12:00:05Z",
        "immutable_contract_refs": core_refs_json()
    })
}

fn valid_causality_v04_root() -> Value {
    json!({
        "schema_version": "aos.ucf.causality.v0.4",
        "contract_id": "AOS-CAUSALITY-001",
        "causality_record_id": "caus-ucf-v04-root-0001",
        "event_ref": "evt-ucf-v04-0001",
        "consistency_domain": "arkhe.ucf.domain.primary",
        "hlc": {
            "hlc_physical_ms": 1_798_500_000_000_u64,
            "hlc_logical_counter": 1,
            "hlc_node_id": "node-ucf-01",
            "max_physical_drift_ms": 500
        },
        "causal_frontier_ref": {
            "frontier_id": "frontier-primary-0001",
            "frontier_digest": "blake3:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
            "replica_count": 3
        },
        "causal_parent_event_ids": [],
        "causality_root": {
            "is_root": true,
            "root_reason": "GENESIS_BOOT"
        },
        "causal_order_basis": "HLC_AND_PARENTS",
        "trace_correlation": {
            "correlation_id": "corr-v04-0001",
            "trace_id": "0123456789abcdef0123456789abcdef",
            "span_id": "0123456789abcdef"
        },
        "trace_correlation_implies_causal_order": false,
        "observed_wall_time_utc": "2026-12-29T12:00:01Z",
        "immutable_contract_refs": core_refs_json()
    })
}

fn valid_egress_v04_didcomm_authcrypt() -> Value {
    json!({
        "schema_version": "aos.ucf.egress.v0.4",
        "contract_id": "AOS-EGRESS-001",
        "egress_policy_id": "egress-policy-v04-0001",
        "default_policy": "DENY_BY_DEFAULT",
        "destination_allowlist": [
            {
                "destination_id": "dest-didcomm-mediator-01",
                "destination_class": "FEDERATED_PEER",
                "endpoint_uri": "https://mediator.arkhe.local/didcomm",
                "allowed_transports": ["TLS_1_3"],
                "require_mtls": true
            }
        ],
        "route_profile": {
            "routing_mode": "PINNED_SINGLE_PATH",
            "max_hops": 2,
            "allow_unlisted_failover": false,
            "egress_budget_bytes_per_sec": 524_288
        },
        "metadata_minimization_profile": {
            "strip_identifying_telemetry_metadata": true,
            "forbid_secret_in_headers": true,
            "redacted_fields": ["authorization", "x-client-ip"],
            "privacy_profile_version": "ucf-m14-privacy-v1"
        },
        "risk_tier": "R2",
        "intent_record_ref": "intent-ucf-v04-0001",
        "identity_binding_ref": "bind-ucf-v04-0001",
        "auth_decision_ref": "dec-aos-v04-0001",
        "envelope_security_profile": {
            "protocol_profile": "DIDCOMM",
            "encryption_mode": "authcrypt",
            "profile_confusion_error_code": "PROFILE_CONFUSION"
        },
        "immutable_contract_refs": core_refs_json()
    })
}

/// Guardrail 1 — Teste em consumidor que falha imediatamente se qualquer guarda adversarial
/// `T-29`, `T-30`, `T-31`, `T-33`, `T-35`, `T-37` ou `T-38` (`UCF-I29..UCF-I38`) for removida
/// ou enfraquecida nos schemas de fronteira ou na matriz de conformidade.
#[test]
fn t29_to_t38_fail_closed_adversarial_guards() {
    let identity_schema = load_json(IDENTITY_SCHEMA_REL_PATH);
    let intent_schema = load_json(INTENT_SCHEMA_REL_PATH);
    let provenance_schema = load_json(PROVENANCE_SCHEMA_REL_PATH);
    let causality_schema = load_json(CAUSALITY_SCHEMA_REL_PATH);
    let egress_schema = load_json(EGRESS_SCHEMA_REL_PATH);
    let matrix = load_json(CONFORMANCE_MATRIX_REL_PATH);

    // 0) Matriz de conformidade deve cobrir exatamente UCF-I29..UCF-I38
    let v03_ids: Vec<&str> = matrix["ucf_v03_adversarial_invariants"]
        .as_array()
        .expect("ucf_v03_adversarial_invariants deve ser array")
        .iter()
        .filter_map(|item| item["id"].as_str())
        .collect();
    let expected_v03_ids: Vec<String> = (29..=38).map(|i| format!("UCF-I{i:02}")).collect();
    assert_eq!(
        v03_ids, expected_v03_ids,
        "AOS-UCF-CONFORMANCE-MATRIX-v0.1.json deve cobrir UCF-I29..UCF-I38"
    );

    // T-29: Omissão de renovação -> DENY_BY_OMISSION e VERIFIED sem escopo -> FORB
    let valid_id = valid_identity_binding_v04();
    validate_against_schema(&identity_schema, &identity_schema, &valid_id, "$")
        .expect("payload v0.4 válido de AOS-IDENTITY-BINDING-001 deve passar");
    assert_eq!(
        evaluate_identity_renewal_and_freshness(&valid_id, 60, false),
        Ok("VERIFIED_IN_SCOPE")
    );
    assert_eq!(
        evaluate_identity_renewal_and_freshness(&valid_id, 60, true),
        Err("DENY_BY_OMISSION")
    );
    assert_eq!(
        evaluate_identity_renewal_and_freshness(&valid_id, 301, false),
        Err("DENY_BY_OMISSION")
    );
    let mut unscoped_verified = valid_id.clone();
    unscoped_verified["verification_assertion"]["status"] = json!("VERIFIED");
    assert!(
        validate_against_schema(&identity_schema, &identity_schema, &unscoped_verified, "$")
            .is_err(),
        "T-29: VERIFIED sem escopo deve ser rejeitado (FORB)"
    );
    assert_eq!(
        evaluate_identity_renewal_and_freshness(&unscoped_verified, 10, false),
        Err("FORB")
    );

    // T-30: Finalidade/reorg em R3/R4 e OP-Stack
    let valid_intent = valid_intent_v04();
    validate_against_schema(&intent_schema, &intent_schema, &valid_intent, "$")
        .expect("payload v0.4 válido de AOS-INTENT-001 deve passar");
    let mut r3_safe_op_stack = valid_intent.clone();
    r3_safe_op_stack["finality_profile"]["finality_level"] = json!("SAFE");
    r3_safe_op_stack["finality_profile"]["op_stack_level"] = json!("safe");
    assert!(
        validate_against_schema(&intent_schema, &intent_schema, &r3_safe_op_stack, "$").is_err(),
        "T-30: R3 abaixo de FINALIZED (OP-Stack safe) deve falhar fechado"
    );
    let mut r4_reorged = valid_intent.clone();
    r4_reorged["risk_tier"] = json!("R4");
    r4_reorged["finality_profile"]["finality_level"] = json!("REORGED");
    r4_reorged["finality_profile"]["reorg_detected"] = json!(true);
    assert!(
        validate_against_schema(&intent_schema, &intent_schema, &r4_reorged, "$").is_err(),
        "T-30: R4 em estado REORGED deve falhar fechado"
    );

    // T-31: Stale generation straggler -> REJECT_STALE_GENERATION e dedup_supported=false -> NO_BLIND_RETRY + OUTCOME_UNCONFIRMED
    assert_eq!(evaluate_atomic_generation_fence(&valid_intent), Ok(12));
    let mut stale_straggler = valid_intent.clone();
    stale_straggler["generation_fencing"]["generation"] = json!(11);
    assert_eq!(
        evaluate_atomic_generation_fence(&stale_straggler),
        Err("REJECT_STALE_GENERATION")
    );
    let mut blind_retry_no_dedup = valid_intent.clone();
    blind_retry_no_dedup["idempotency_source_policy"]["dedup_supported"] = json!(false);
    blind_retry_no_dedup["idempotency_source_policy"]["retry_policy"] =
        json!("ALLOW_IDEMPOTENT_RETRY");
    assert!(
        validate_against_schema(&intent_schema, &intent_schema, &blind_retry_no_dedup, "$")
            .is_err(),
        "T-31: dedup_supported=false com ALLOW_IDEMPOTENT_RETRY deve falhar fechado"
    );

    // T-33: Partição R0/R1 vs R2+ e quórum em R4
    let mut r2_staleness = valid_id.clone();
    r2_staleness["partition_policy"]["risk_tier"] = json!("R2");
    r2_staleness["partition_policy"]["mode"] = json!("ALLOW_BOUNDED_STALENESS");
    r2_staleness["partition_policy"]["max_staleness"] = json!(30);
    assert!(
        validate_against_schema(&identity_schema, &identity_schema, &r2_staleness, "$").is_err(),
        "T-33: R2 com ALLOW_BOUNDED_STALENESS deve falhar fechado"
    );
    let mut r4_no_quorum = valid_id;
    r4_no_quorum["partition_policy"]["risk_tier"] = json!("R4");
    r4_no_quorum["partition_policy"]["mode"] = json!("DENY_BY_OMISSION");
    r4_no_quorum["partition_policy"]["max_staleness"] = json!(0);
    r4_no_quorum["partition_policy"]["quorum_required"] = json!(false);
    assert!(
        validate_against_schema(&identity_schema, &identity_schema, &r4_no_quorum, "$").is_err(),
        "T-33: R4 sem quórum obrigatório deve falhar fechado"
    );

    // T-35: Dois eixos integrity vs trust em AOS-PROVENANCE-001
    let valid_prov = valid_provenance_v04();
    validate_against_schema(&provenance_schema, &provenance_schema, &valid_prov, "$")
        .expect("payload válido de AOS-PROVENANCE-001 deve passar");
    let mut conflated_prov = valid_prov;
    conflated_prov["scope_of_assertion"]["integrity_implies_trust"] = json!(true);
    assert!(
        validate_against_schema(&provenance_schema, &provenance_schema, &conflated_prov, "$")
            .is_err(),
        "T-35: integrity_implies_trust=true deve falhar fechado"
    );

    // T-37: causal_parent_event_ids vazio sem causality_root -> INVALID_CAUSALITY
    let valid_root = valid_causality_v04_root();
    assert_eq!(
        evaluate_causality_root_guard(&causality_schema, &valid_root),
        Ok(())
    );
    let mut orphan_without_root = valid_root;
    orphan_without_root
        .as_object_mut()
        .expect("objeto JSON")
        .remove("causality_root");
    assert_eq!(
        evaluate_causality_root_guard(&causality_schema, &orphan_without_root),
        Err("INVALID_CAUSALITY")
    );

    // T-38: authcrypt fora de DIDComm -> PROFILE_CONFUSION
    let valid_didcomm = valid_egress_v04_didcomm_authcrypt();
    assert_eq!(
        evaluate_egress_profile_guard(&egress_schema, &valid_didcomm),
        Ok(())
    );
    for forbidden_profile in ["HTTP", "GRPC", "WSS", "MQTT", "LIBP2P"] {
        let mut confused = valid_didcomm.clone();
        confused["envelope_security_profile"]["protocol_profile"] = json!(forbidden_profile);
        assert_eq!(
            evaluate_egress_profile_guard(&egress_schema, &confused),
            Err("PROFILE_CONFUSION"),
            "T-38: authcrypt em {forbidden_profile} deve falhar como PROFILE_CONFUSION"
        );
    }
}

#[test]
fn t29_identity_freshness_omission_and_unscoped_verified_fail_closed() {
    let schema = load_json(IDENTITY_SCHEMA_REL_PATH);
    let valid = valid_identity_binding_v04();
    validate_against_schema(&schema, &schema, &valid, "$")
        .expect("vinculação v0.4 com validity_interval e VERIFIED_IN_SCOPE deve ser válida");

    // Negativo 1: omission_policy diferente de DENY_BY_OMISSION
    let mut permissive_omission = valid.clone();
    permissive_omission["validity_interval"]["omission_policy"] = json!("ALLOW_BY_OMISSION");
    assert!(validate_against_schema(&schema, &schema, &permissive_omission, "$").is_err());

    // Negativo 2: VERIFIED_IN_SCOPE sem verified_claims
    let mut empty_claims = valid.clone();
    empty_claims["verification_assertion"]["verified_claims"] = json!([]);
    assert!(validate_against_schema(&schema, &schema, &empty_claims, "$").is_err());

    // Negativo 3: VERIFIED sem escopo (FORB)
    let mut bare_verified = valid.clone();
    bare_verified["verification_assertion"]["status"] = json!("VERIFIED");
    assert!(validate_against_schema(&schema, &schema, &bare_verified, "$").is_err());

    // Negativo 4: v0.4 omitindo validity_interval falha fechado
    let mut missing_validity = valid;
    missing_validity
        .as_object_mut()
        .expect("objeto JSON")
        .remove("validity_interval");
    assert!(validate_against_schema(&schema, &schema, &missing_validity, "$").is_err());
}

#[test]
fn t30_intent_finality_reorg_and_op_stack_fail_closed_for_r3_r4() {
    let schema = load_json(INTENT_SCHEMA_REL_PATH);

    // Positivo 1: R3/R4 em OP_STACK com finalized + FINALIZED
    let valid_r3 = valid_intent_v04();
    validate_against_schema(&schema, &schema, &valid_r3, "$")
        .expect("R3 com FINALIZED/finalized deve ser aceito");

    // Positivo 2: R2 em OP_STACK com safe + SAFE quando safe_level_available=true
    let mut valid_r2_safe = valid_r3.clone();
    valid_r2_safe["risk_tier"] = json!("R2");
    valid_r2_safe["finality_profile"]["finality_level"] = json!("SAFE");
    valid_r2_safe["finality_profile"]["op_stack_level"] = json!("safe");
    validate_against_schema(&schema, &schema, &valid_r2_safe, "$")
        .expect("R2 com SAFE quando safe_level_available=true deve ser aceito");

    // Negativo 1: R3 com LATEST
    let mut r3_latest = valid_r3.clone();
    r3_latest["finality_profile"]["finality_level"] = json!("LATEST");
    r3_latest["finality_profile"]["op_stack_level"] = json!("unsafe");
    assert!(validate_against_schema(&schema, &schema, &r3_latest, "$").is_err());

    // Negativo 2: R4 com OP_STACK unsafe mesmo alegando FINALIZED
    let mut r4_op_unsafe = valid_r3.clone();
    r4_op_unsafe["risk_tier"] = json!("R4");
    r4_op_unsafe["finality_profile"]["op_stack_level"] = json!("unsafe");
    assert!(validate_against_schema(&schema, &schema, &r4_op_unsafe, "$").is_err());

    // Negativo 3: safe_level_available=false não pode usar SAFE
    let mut no_safe_available = valid_r2_safe;
    no_safe_available["finality_profile"]["safe_level_available"] = json!(false);
    assert!(validate_against_schema(&schema, &schema, &no_safe_available, "$").is_err());

    // Negativo 4: OP_STACK sem op_stack_level falha fechado
    let mut missing_op_level = valid_r3;
    missing_op_level["finality_profile"]
        .as_object_mut()
        .expect("objeto finality_profile")
        .remove("op_stack_level");
    assert!(validate_against_schema(&schema, &schema, &missing_op_level, "$").is_err());
}

#[test]
fn t31_atomic_generation_fencing_and_non_dedup_no_blind_retry() {
    let schema = load_json(INTENT_SCHEMA_REL_PATH);
    let valid = valid_intent_v04();

    // Positivo: dedup_supported=false com NO_BLIND_RETRY + OUTCOME_UNCONFIRMED
    let mut valid_no_dedup = valid.clone();
    valid_no_dedup["idempotency_source_policy"]["dedup_supported"] = json!(false);
    valid_no_dedup["idempotency_source_policy"]["retry_policy"] = json!("NO_BLIND_RETRY");
    valid_no_dedup["idempotency_source_policy"]["unconfirmed_outcome_policy"] =
        json!("OUTCOME_UNCONFIRMED");
    validate_against_schema(&schema, &schema, &valid_no_dedup, "$")
        .expect("dedup_supported=false com NO_BLIND_RETRY e OUTCOME_UNCONFIRMED deve ser válido");

    // Negativo 1: dedup_supported=false tentando confirmar por dedup receipt
    let mut forged_confirmed = valid_no_dedup;
    forged_confirmed["idempotency_source_policy"]["unconfirmed_outcome_policy"] =
        json!("CONFIRMED_BY_DEDUP_RECEIPT");
    assert!(validate_against_schema(&schema, &schema, &forged_confirmed, "$").is_err());

    // Negativo 2: geração igual ou anterior (straggler) falha como REJECT_STALE_GENERATION
    for stale_gen in [11u64, 10u64, 1u64] {
        let mut straggler = valid.clone();
        straggler["generation_fencing"]["generation"] = json!(stale_gen);
        assert_eq!(
            evaluate_atomic_generation_fence(&straggler),
            Err("REJECT_STALE_GENERATION")
        );
    }

    // Negativo 3: stale_generation_action alterado ou derived_from_stable_coordinates=false
    let mut bad_fence_action = valid.clone();
    bad_fence_action["generation_fencing"]["stale_generation_action"] = json!("ACCEPT_LATE");
    assert!(validate_against_schema(&schema, &schema, &bad_fence_action, "$").is_err());

    let mut unstable_coords = valid;
    unstable_coords["idempotency_source_policy"]["derived_from_stable_coordinates"] = json!(false);
    assert!(validate_against_schema(&schema, &schema, &unstable_coords, "$").is_err());
}

#[test]
fn t33_partition_staleness_policy_r0_r1_vs_r2_plus_and_r4_quorum() {
    let schema = load_json(IDENTITY_SCHEMA_REL_PATH);
    let base = valid_identity_binding_v04();

    // Positivo 1: R0 e R1 com ALLOW_BOUNDED_STALENESS e max_staleness > 0
    for tier in ["R0", "R1"] {
        let mut p = base.clone();
        p["partition_policy"] = json!({
            "risk_tier": tier,
            "mode": "ALLOW_BOUNDED_STALENESS",
            "max_staleness": 45,
            "quorum_required": false,
            "min_quorum_size": 1
        });
        validate_against_schema(&schema, &schema, &p, "$").unwrap_or_else(|err| {
            panic!("{tier} com ALLOW_BOUNDED_STALENESS deve ser válido: {err}")
        });
        assert_eq!(
            evaluate_partition_decision(&p, 30, 0),
            Ok("ALLOW_BOUNDED_STALENESS")
        );
        assert_eq!(
            evaluate_partition_decision(&p, 46, 0),
            Err("DENY_BY_OMISSION")
        );
    }

    // Positivo 2: R4 com DENY_BY_OMISSION + quórum >= 2
    let mut r4_valid = base.clone();
    r4_valid["partition_policy"] = json!({
        "risk_tier": "R4",
        "mode": "DENY_BY_OMISSION",
        "max_staleness": 0,
        "quorum_required": true,
        "min_quorum_size": 3
    });
    validate_against_schema(&schema, &schema, &r4_valid, "$")
        .expect("R4 com DENY_BY_OMISSION e quorum_required=true deve ser válido");
    assert_eq!(
        evaluate_partition_decision(&r4_valid, 0, 2),
        Err("DENY_BY_OMISSION")
    );
    assert_eq!(
        evaluate_partition_decision(&r4_valid, 0, 3),
        Ok("QUORUM_VERIFIED_R4")
    );

    // Negativo 1: R0 com ALLOW_BOUNDED_STALENESS mas max_staleness=0
    let mut r0_zero = base.clone();
    r0_zero["partition_policy"] = json!({
        "risk_tier": "R0",
        "mode": "ALLOW_BOUNDED_STALENESS",
        "max_staleness": 0,
        "quorum_required": false,
        "min_quorum_size": 1
    });
    assert!(validate_against_schema(&schema, &schema, &r0_zero, "$").is_err());

    // Negativo 2: R2, R3 e R4 com ALLOW_BOUNDED_STALENESS rejeitados
    for tier in ["R2", "R3", "R4"] {
        let mut p = base.clone();
        p["partition_policy"] = json!({
            "risk_tier": tier,
            "mode": "ALLOW_BOUNDED_STALENESS",
            "max_staleness": 10,
            "quorum_required": true,
            "min_quorum_size": 2
        });
        assert!(
            validate_against_schema(&schema, &schema, &p, "$").is_err(),
            "{tier} não pode permitir ALLOW_BOUNDED_STALENESS"
        );
    }
}

#[test]
fn t35_provenance_two_axis_integrity_vs_trust_separation() {
    let schema = load_json(PROVENANCE_SCHEMA_REL_PATH);
    let base = valid_provenance_v04();

    // Positivos: combinações ortogonais válidas (incluindo INTACT sem âncora confiável)
    let valid_cases = [
        ("INTACT", "TRUSTED_ANCHOR", json!("anchor://arkhe/root-01")),
        (
            "INTACT",
            "UNTRUSTED_ANCHOR",
            json!("anchor://external/self-signed"),
        ),
        ("INTACT", "NO_ANCHOR", json!(null)),
        (
            "ALTERED",
            "UNTRUSTED_ANCHOR",
            json!("anchor://external/tampered"),
        ),
        ("NOT_CHECKABLE", "NOT_APPLICABLE", json!(null)),
    ];
    for (integrity, trust, anchor_ref) in valid_cases {
        let mut rec = base.clone();
        rec["integrity"] = json!(integrity);
        rec["trust"] = json!(trust);
        rec["scope_of_assertion"]["trust_anchor_ref"] = anchor_ref;
        validate_against_schema(&schema, &schema, &rec, "$").unwrap_or_else(|err| {
            panic!("combinação ({integrity}, {trust}) deveria ser válida: {err}")
        });
    }

    // Negativo 1: TRUSTED_ANCHOR com trust_anchor_ref nulo
    let mut trusted_without_anchor = base.clone();
    trusted_without_anchor["scope_of_assertion"]["trust_anchor_ref"] = json!(null);
    assert!(validate_against_schema(&schema, &schema, &trusted_without_anchor, "$").is_err());

    // Negativo 2: NO_ANCHOR carregando trust_anchor_ref não nulo
    let mut no_anchor_with_ref = base.clone();
    no_anchor_with_ref["trust"] = json!("NO_ANCHOR");
    assert!(validate_against_schema(&schema, &schema, &no_anchor_with_ref, "$").is_err());

    // Negativo 3: Rótulo único/conflado "VERIFIED" nos eixos integrity ou trust
    let mut conflated_axis = base.clone();
    conflated_axis["integrity"] = json!("VERIFIED");
    assert!(validate_against_schema(&schema, &schema, &conflated_axis, "$").is_err());

    // Negativo 4: asserted_claims vazio
    let mut empty_scope = base;
    empty_scope["scope_of_assertion"]["asserted_claims"] = json!([]);
    assert!(validate_against_schema(&schema, &schema, &empty_scope, "$").is_err());
}

#[test]
fn t37_causality_empty_parents_requires_explicit_root_else_invalid_causality() {
    let schema = load_json(CAUSALITY_SCHEMA_REL_PATH);

    // Positivo 1: causal_parent_event_ids vazio com causality_root explícito
    let valid_root = valid_causality_v04_root();
    assert_eq!(evaluate_causality_root_guard(&schema, &valid_root), Ok(()));

    // Positivo 2: causal_parent_event_ids não vazio sem causality_root
    let mut non_root = valid_root.clone();
    non_root["causal_parent_event_ids"] = json!(["evt-ucf-v04-0000"]);
    non_root
        .as_object_mut()
        .expect("objeto JSON")
        .remove("causality_root");
    assert_eq!(evaluate_causality_root_guard(&schema, &non_root), Ok(()));

    // Negativo 1: causal_parent_event_ids vazio sem causality_root -> INVALID_CAUSALITY
    let mut empty_no_root = valid_root.clone();
    empty_no_root
        .as_object_mut()
        .expect("objeto JSON")
        .remove("causality_root");
    assert_eq!(
        evaluate_causality_root_guard(&schema, &empty_no_root),
        Err("INVALID_CAUSALITY")
    );

    // Negativo 2: causality_root com is_root=false -> INVALID_CAUSALITY
    let mut root_false = valid_root.clone();
    root_false["causality_root"]["is_root"] = json!(false);
    assert_eq!(
        evaluate_causality_root_guard(&schema, &root_false),
        Err("INVALID_CAUSALITY")
    );

    // Negativo 3: root_reason fora do enum fechado -> INVALID_CAUSALITY
    let mut invalid_reason = valid_root;
    invalid_reason["causality_root"]["root_reason"] = json!("UNSPECIFIED");
    assert_eq!(
        evaluate_causality_root_guard(&schema, &invalid_reason),
        Err("INVALID_CAUSALITY")
    );
}

#[test]
fn t38_egress_authcrypt_restricted_to_didcomm_else_profile_confusion() {
    let schema = load_json(EGRESS_SCHEMA_REL_PATH);
    let valid_didcomm = valid_egress_v04_didcomm_authcrypt();

    // Positivo 1: authcrypt estritamente em DIDCOMM
    assert_eq!(
        evaluate_egress_profile_guard(&schema, &valid_didcomm),
        Ok(())
    );

    // Positivo 2: transportes não-DIDComm usando modos de transporte próprios
    for (profile, mode) in [
        ("HTTP", "TLS_1_3_TRANSPORT"),
        ("GRPC", "MTLS_1_3_TRANSPORT"),
        ("WSS", "TLS_1_3_TRANSPORT"),
        ("MQTT", "MTLS_1_3_TRANSPORT"),
        ("LIBP2P", "NOISE_IK_TRANSPORT"),
    ] {
        let mut valid_non_didcomm = valid_didcomm.clone();
        valid_non_didcomm["envelope_security_profile"]["protocol_profile"] = json!(profile);
        valid_non_didcomm["envelope_security_profile"]["encryption_mode"] = json!(mode);
        assert_eq!(
            evaluate_egress_profile_guard(&schema, &valid_non_didcomm),
            Ok(()),
            "{profile} com {mode} deve ser válido"
        );
    }

    // Negativo: authcrypt generalizado para HTTP/gRPC/WSS/MQTT/libp2p -> PROFILE_CONFUSION
    for forbidden in ["HTTP", "GRPC", "WSS", "MQTT", "LIBP2P"] {
        let mut confused = valid_didcomm.clone();
        confused["envelope_security_profile"]["protocol_profile"] = json!(forbidden);
        confused["envelope_security_profile"]["encryption_mode"] = json!("authcrypt");
        assert_eq!(
            evaluate_egress_profile_guard(&schema, &confused),
            Err("PROFILE_CONFUSION")
        );
    }
}

#[test]
fn provenance_schema_preserves_immutable_core_refs_without_duplication() {
    let core_auth = load_json(CORE_AUTH_SCHEMA_REL_PATH);
    let provenance = load_json(PROVENANCE_SCHEMA_REL_PATH);

    assert_eq!(
        provenance.get("$schema").and_then(Value::as_str),
        Some(JSON_SCHEMA_DRAFT_2020_12)
    );
    assert_eq!(
        provenance
            .get("additionalProperties")
            .and_then(Value::as_bool),
        Some(false)
    );
    assert_eq!(
        provenance
            .pointer("/$defs/ImmutableCoreContractRefs/properties/auth_contract_id/const")
            .and_then(Value::as_str),
        Some(CORE_AUTH_ID)
    );
    assert_eq!(
        provenance
            .pointer("/$defs/ImmutableCoreContractRefs/properties/effect_contract_id/const")
            .and_then(Value::as_str),
        Some(CORE_EFFECT_ID)
    );
    assert_eq!(
        provenance
            .pointer("/$defs/ImmutableCoreContractRefs/properties/recovery_contract_id/const")
            .and_then(Value::as_str),
        Some(CORE_RECOVERY_ID)
    );
    assert_eq!(
        provenance
            .pointer("/x-aos-contract/immutable_contract_refs/risk_classification")
            .and_then(Value::as_str),
        Some(RISK_CLASSIFICATION_ID)
    );

    let core_auth_props: BTreeSet<&str> = core_auth["properties"]
        .as_object()
        .expect("AOS-AUTH-001 properties")
        .keys()
        .map(String::as_str)
        .filter(|k| !matches!(*k, "schema_version" | "contract_id"))
        .collect();
    let prov_props: BTreeSet<&str> = provenance["properties"]
        .as_object()
        .expect("AOS-PROVENANCE-001 properties")
        .keys()
        .map(String::as_str)
        .filter(|k| !matches!(*k, "schema_version" | "contract_id"))
        .collect();
    let collisions: Vec<&str> = prov_props.intersection(&core_auth_props).copied().collect();
    assert!(
        collisions.is_empty(),
        "AOS-PROVENANCE-001 não pode colidir com propriedades de AOS-AUTH-001: {collisions:?}"
    );
    assert!(provenance.get("x-state-machine").is_none());
    assert!(provenance.get("x-os-transition-matrix").is_none());
}
