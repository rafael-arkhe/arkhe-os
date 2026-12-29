//! Testes de contrato normativo e vetores adversariais para `AOS-AUTH-001` (Gate G0).
//!
//! Valida o schema JSON fechado em `docs/contracts/AOS-AUTH-001.schema.json`
//! contra payloads canônicos, payloads legados sem os campos obrigatórios da emenda
//! (`arguments_digest`, `revocation_epoch`, `nonce`, `process_start_identity`,
//! `parent_capability_id`, `delegation_depth`, `monotonic_deadline_ns`,
//! `approval_reference` vinculada) e os vetores adversariais:
//! - `AOS-FX-005`: fork tenta herdar capacidade não delegável;
//! - `AOS-FX-006`: reutilização de PID após término do processo;
//! - `AOS-FX-035`: capacidade expirada no relógio monotônico;
//! - `AOS-FX-036`: capacidade revogada antes do despacho (`revocation_epoch`);
//! - `AOS-FX-037`: concorrência por `max_uses = 1` e replay de `nonce`;
//! - `AOS-FX-038`: uso de capacidade pertencente a outro principal ou argumentos adulterados.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::sync::{Arc, Barrier, Mutex};
use std::thread;

use arkhe_usf::canonical::canonical_json_digest_bytes;
use arkhe_usf::schemas::JSON_SCHEMA_DRAFT_2020_12;
use serde_json::{json, Value};

const AOS_AUTH_001_SCHEMA_REL_PATH: &str = "../../docs/contracts/AOS-AUTH-001.schema.json";

const MANDATORY_AMENDMENT_FIELDS: [&str; 8] = [
    "arguments_digest",
    "revocation_epoch",
    "nonce",
    "process_start_identity",
    "parent_capability_id",
    "delegation_depth",
    "monotonic_deadline_ns",
    "approval_reference",
];

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProcessStartIdentity {
    pid: u64,
    start_time_ns: u64,
    boot_id: String,
}

#[derive(Debug, Default)]
struct AtomicUsageLedger {
    uses_by_capability: BTreeMap<String, u64>,
    consumed_nonces: BTreeSet<String>,
}

#[derive(Debug, Clone)]
struct DispatchRuntimeContext {
    requesting_principal_id: String,
    live_process: ProcessStartIdentity,
    actual_arguments_digest: String,
    now_monotonic_ns: u64,
    current_revocation_epoch: u64,
    revoked_capability_ids: BTreeSet<String>,
    parent_delegable_by_id: BTreeMap<String, (bool, u64)>,
}

fn load_aos_auth_001_schema() -> Value {
    let schema_path = Path::new(env!("CARGO_MANIFEST_DIR")).join(AOS_AUTH_001_SCHEMA_REL_PATH);
    let raw = fs::read_to_string(&schema_path).unwrap_or_else(|err| {
        panic!(
            "falha ao ler schema normativo AOS-AUTH-001 em '{}': {err}",
            schema_path.display()
        )
    });
    serde_json::from_str(&raw).unwrap_or_else(|err| {
        panic!(
            "schema normativo AOS-AUTH-001 em '{}' não é JSON válido: {err}",
            schema_path.display()
        )
    })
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

fn is_lower_hex_between(s: &str, min_len: usize, max_len: usize) -> bool {
    (min_len..=max_len).contains(&s.len())
        && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn matches_supported_pattern(pattern: &str, value: &str) -> Result<bool, String> {
    match pattern {
        r".*\S.*" => Ok(value.chars().any(|ch| !ch.is_whitespace())),
        r"^sha256:[0-9a-f]{64}$" => Ok(is_sha256_prefixed_hex(value)),
        r"^[0-9a-f]{32,128}$" => Ok(is_lower_hex_between(value, 32, 128)),
        other => Err(format!(
            "padrão regex não suportado pelo validador fail-closed: '{other}'"
        )),
    }
}

fn validate_against_schema_node(
    schema: &Value,
    instance: &Value,
    path: &str,
) -> Result<(), String> {
    let schema_obj = schema
        .as_object()
        .ok_or_else(|| format!("{path}: nó de schema deve ser um objeto JSON"))?;

    if let Some(one_of) = schema_obj.get("oneOf").and_then(Value::as_array) {
        let mut matches = 0usize;
        let mut errors = Vec::new();
        for branch in one_of {
            match validate_against_schema_node(branch, instance, path) {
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
                validate_against_schema_node(item_schema, item, &format!("{path}[{idx}]"))?;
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
                validate_against_schema_node(prop_schema, val, &format!("{path}.{key}"))?;
            } else if forbid_extra {
                return Err(format!(
                    "{path}: campo desconhecido '{key}' rejeitado por additionalProperties: false"
                ));
            }
        }
    }

    if let Some(all_of) = schema_obj.get("allOf").and_then(Value::as_array) {
        for clause in all_of {
            if let Some(if_schema) = clause.get("if") {
                if validate_against_schema_node(if_schema, instance, path).is_ok() {
                    if let Some(then_schema) = clause.get("then") {
                        validate_against_schema_node(then_schema, instance, path)?;
                    }
                }
            } else {
                validate_against_schema_node(clause, instance, path)?;
            }
        }
    }

    Ok(())
}

/// Valida um payload de decisão `AOS-AUTH-001` contra o JSON Schema normativo e
/// as invariantes estruturais de vinculação (`key_id`, `approval_reference`,
/// `authorized_scope` e prazo monotônico).
fn validate_aos_auth_001_payload(schema: &Value, payload: &Value) -> Result<(), String> {
    validate_against_schema_node(schema, payload, "$")?;

    let key_id = payload
        .get("key_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "key_id ausente".to_string())?;
    let sig_key_id = payload
        .pointer("/signature/key_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "signature.key_id ausente".to_string())?;
    if key_id != sig_key_id {
        return Err(format!(
            "divergência entre key_id ('{key_id}') e signature.key_id ('{sig_key_id}')"
        ));
    }

    let evaluated_at_ns = payload
        .get("evaluated_at_ns")
        .and_then(Value::as_u64)
        .ok_or_else(|| "evaluated_at_ns inválido".to_string())?;
    let monotonic_deadline_ns = payload
        .get("monotonic_deadline_ns")
        .and_then(Value::as_u64)
        .ok_or_else(|| "monotonic_deadline_ns inválido".to_string())?;
    if payload.get("decision").and_then(Value::as_str) == Some("ALLOW")
        && monotonic_deadline_ns <= evaluated_at_ns
    {
        return Err(format!(
            "monotonic_deadline_ns ({monotonic_deadline_ns}) deve ser estritamente maior que evaluated_at_ns ({evaluated_at_ns})"
        ));
    }

    let action = payload
        .get("action")
        .and_then(Value::as_str)
        .ok_or_else(|| "action ausente".to_string())?;
    let permitted = payload
        .pointer("/authorized_scope/permitted_actions")
        .and_then(Value::as_array)
        .ok_or_else(|| "authorized_scope.permitted_actions ausente".to_string())?;
    if !permitted.iter().any(|item| item.as_str() == Some(action)) {
        return Err(format!(
            "ação '{action}' fora de authorized_scope.permitted_actions"
        ));
    }

    if let Some(approval) = payload.get("approval_reference").and_then(Value::as_object) {
        let arguments_digest = payload
            .get("arguments_digest")
            .and_then(Value::as_str)
            .ok_or_else(|| "arguments_digest ausente".to_string())?;
        let capability_id = payload
            .get("capability_id")
            .and_then(Value::as_str)
            .ok_or_else(|| "capability_id ausente".to_string())?;

        let bound_digest = approval
            .get("bound_arguments_digest")
            .and_then(Value::as_str)
            .ok_or_else(|| "approval_reference.bound_arguments_digest ausente".to_string())?;
        if bound_digest != arguments_digest {
            return Err(format!(
                "approval_reference desvinculada: bound_arguments_digest ('{bound_digest}') != arguments_digest ('{arguments_digest}')"
            ));
        }

        let bound_cap = approval
            .get("bound_capability_id")
            .and_then(Value::as_str)
            .ok_or_else(|| "approval_reference.bound_capability_id ausente".to_string())?;
        if bound_cap != capability_id {
            return Err(format!(
                "approval_reference desvinculada: bound_capability_id ('{bound_cap}') != capability_id ('{capability_id}')"
            ));
        }
    }

    Ok(())
}

/// Executa o portão *fail-closed* de despacho `AOS-AUTH-001` cobrindo schema +
/// vetores adversariais `AOS-FX-005/006/035/036/037/038`.
fn authorize_dispatch_fail_closed(
    schema: &Value,
    payload: &Value,
    ctx: &DispatchRuntimeContext,
    ledger: &Mutex<AtomicUsageLedger>,
) -> Result<(), String> {
    validate_aos_auth_001_payload(schema, payload)?;

    let decision = payload
        .get("decision")
        .and_then(Value::as_str)
        .ok_or_else(|| "decision ausente".to_string())?;
    if decision != "ALLOW" {
        return Err(format!(
            "decisão '{decision}' não autoriza despacho (fail-closed)"
        ));
    }

    // AOS-FX-038: vinculação estrita ao principal e ao arguments_digest real
    let principal_id = payload
        .get("principal_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "principal_id ausente".to_string())?;
    if principal_id != ctx.requesting_principal_id {
        return Err(format!(
            "AOS-FX-038: principal solicitante '{}' difere do titular '{}'",
            ctx.requesting_principal_id, principal_id
        ));
    }

    let arguments_digest = payload
        .get("arguments_digest")
        .and_then(Value::as_str)
        .ok_or_else(|| "arguments_digest ausente".to_string())?;
    if arguments_digest != ctx.actual_arguments_digest {
        return Err(format!(
            "AOS-FX-038: arguments_digest divergente (esperado '{}', recebido '{}')",
            ctx.actual_arguments_digest, arguments_digest
        ));
    }

    // AOS-FX-006: identidade de início do processo impede confusão por reutilização de PID
    let pid = payload
        .pointer("/process_start_identity/pid")
        .and_then(Value::as_u64)
        .ok_or_else(|| "process_start_identity.pid ausente".to_string())?;
    let start_time_ns = payload
        .pointer("/process_start_identity/start_time_ns")
        .and_then(Value::as_u64)
        .ok_or_else(|| "process_start_identity.start_time_ns ausente".to_string())?;
    let boot_id = payload
        .pointer("/process_start_identity/boot_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "process_start_identity.boot_id ausente".to_string())?;
    if pid != ctx.live_process.pid
        || start_time_ns != ctx.live_process.start_time_ns
        || boot_id != ctx.live_process.boot_id
    {
        return Err(format!(
            "AOS-FX-006: process_start_identity divergente (possível reutilização de PID {pid})"
        ));
    }

    // AOS-FX-005: delegação proibida a partir de capacidade pai não delegável
    let delegation_depth = payload
        .get("delegation_depth")
        .and_then(Value::as_u64)
        .ok_or_else(|| "delegation_depth ausente".to_string())?;
    if delegation_depth >= 1 {
        let parent_id = payload
            .get("parent_capability_id")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                "AOS-FX-005: parent_capability_id obrigatório para delegation_depth >= 1"
                    .to_string()
            })?;
        let Some(&(parent_delegable, parent_depth)) = ctx.parent_delegable_by_id.get(parent_id)
        else {
            return Err(format!(
                "AOS-FX-005: capacidade pai '{parent_id}' desconhecida (fail-closed)"
            ));
        };
        if !parent_delegable {
            return Err(format!(
                "AOS-FX-005: capacidade pai '{parent_id}' não é delegável (herança em fork bloqueada)"
            ));
        }
        if delegation_depth != parent_depth + 1 {
            return Err(format!(
                "AOS-FX-005: delegation_depth ({delegation_depth}) deve ser exatamente parent_depth + 1 ({})",
                parent_depth + 1
            ));
        }
    }

    // AOS-FX-035: expiração monotônica resistente a manipulação do relógio de parede
    let monotonic_deadline_ns = payload
        .get("monotonic_deadline_ns")
        .and_then(Value::as_u64)
        .ok_or_else(|| "monotonic_deadline_ns ausente".to_string())?;
    if ctx.now_monotonic_ns >= monotonic_deadline_ns {
        return Err(format!(
            "AOS-FX-035: capacidade expirada (now_monotonic_ns={} >= monotonic_deadline_ns={})",
            ctx.now_monotonic_ns, monotonic_deadline_ns
        ));
    }

    // AOS-FX-036: revogação por época monotônica e lista de capacidades revogadas
    let revocation_epoch = payload
        .get("revocation_epoch")
        .and_then(Value::as_u64)
        .ok_or_else(|| "revocation_epoch ausente".to_string())?;
    let capability_id = payload
        .get("capability_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "capability_id ausente".to_string())?;
    if revocation_epoch < ctx.current_revocation_epoch {
        return Err(format!(
            "AOS-FX-036: revocation_epoch ({revocation_epoch}) obsoleto perante época atual ({})",
            ctx.current_revocation_epoch
        ));
    }
    if ctx.revoked_capability_ids.contains(capability_id) {
        return Err(format!(
            "AOS-FX-036: capacidade '{capability_id}' revogada antes do despacho"
        ));
    }

    // AOS-FX-037: reserva atômica de max_uses e anti-replay de nonce
    let max_uses = payload
        .get("max_uses")
        .and_then(Value::as_u64)
        .ok_or_else(|| "max_uses ausente".to_string())?;
    let nonce = payload
        .get("nonce")
        .and_then(Value::as_str)
        .ok_or_else(|| "nonce ausente".to_string())?;

    let mut guard = ledger
        .lock()
        .map_err(|_| "AOS-FX-037: falha ao adquirir lock do ledger atômico".to_string())?;
    if guard.consumed_nonces.contains(nonce) {
        return Err(format!("AOS-FX-037: replay detectado para nonce '{nonce}'"));
    }
    let current_uses = guard
        .uses_by_capability
        .get(capability_id)
        .copied()
        .unwrap_or(0);
    if current_uses >= max_uses {
        return Err(format!(
            "AOS-FX-037: max_uses ({max_uses}) esgotado para capacidade '{capability_id}'"
        ));
    }
    guard.consumed_nonces.insert(nonce.to_string());
    guard
        .uses_by_capability
        .insert(capability_id.to_string(), current_uses + 1);

    Ok(())
}

fn canonical_arguments_digest() -> String {
    canonical_json_digest_bytes(br#"{"path":"/var/lib/arkhe/state.bin","mode":"write"}"#)
        .expect("argumentos JSON canônicos devem gerar digest SHA-256")
}

fn valid_aos_auth_001_payload() -> Value {
    let args_digest = canonical_arguments_digest();
    json!({
        "schema_version": "aos.auth.decision.v1",
        "contract_id": "AOS-AUTH-001",
        "decision_id": "dec-aos-0001",
        "decision": "ALLOW",
        "denial_reason": null,
        "principal_id": "usf://execution/COMPONENT/arkhe-agent-01",
        "capability_id": "cap-aos-root-0001",
        "issuer_id": "aos://authority/local-cap-issuer",
        "key_id": "kid-ed25519-2026-01",
        "target_resource": "aos://fs/var/lib/arkhe/state.bin",
        "action": "fs.write",
        "authorized_scope": {
            "resource_scope": "aos://fs/var/lib/arkhe/*",
            "permitted_actions": ["fs.read", "fs.write"]
        },
        "arguments_digest": args_digest,
        "policy_version": "aos-policy-2026.12.v1",
        "max_uses": 1,
        "delegable": false,
        "revocation_epoch": 7,
        "nonce": "0123456789abcdef0123456789abcdef",
        "process_start_identity": {
            "pid": 4242,
            "start_time_ns": 1_700_000_000_123_u64,
            "boot_id": "boot-uuid-8f1c9a2e-4d5b-4a31-9e12-000000000001"
        },
        "parent_capability_id": null,
        "delegation_depth": 0,
        "evaluated_at_ns": 50_000_000_000_u64,
        "monotonic_deadline_ns": 60_000_000_000_u64,
        "approval_reference": {
            "approval_id": "appr-human-0001",
            "approver_principal_id": "aos://human/operator-rafael",
            "bound_arguments_digest": args_digest,
            "bound_capability_id": "cap-aos-root-0001",
            "approved_at_ns": 49_500_000_000_u64,
            "signature": "ed25519:approval-sig-v1"
        },
        "evidence_reference": "ev://aos-ledger/seq-000001",
        "signature": {
            "algorithm": "EdDSA",
            "key_id": "kid-ed25519-2026-01",
            "value": "ed25519:authority-sig-v1"
        }
    })
}

fn default_runtime_context() -> DispatchRuntimeContext {
    DispatchRuntimeContext {
        requesting_principal_id: "usf://execution/COMPONENT/arkhe-agent-01".to_string(),
        live_process: ProcessStartIdentity {
            pid: 4242,
            start_time_ns: 1_700_000_000_123,
            boot_id: "boot-uuid-8f1c9a2e-4d5b-4a31-9e12-000000000001".to_string(),
        },
        actual_arguments_digest: canonical_arguments_digest(),
        now_monotonic_ns: 55_000_000_000_u64,
        current_revocation_epoch: 7,
        revoked_capability_ids: BTreeSet::new(),
        parent_delegable_by_id: BTreeMap::new(),
    }
}

#[test]
fn aos_auth_001_schema_declares_closed_draft_2020_12_and_required_fields() {
    let schema = load_aos_auth_001_schema();

    assert_eq!(
        schema.get("$schema").and_then(Value::as_str),
        Some(JSON_SCHEMA_DRAFT_2020_12),
        "AOS-AUTH-001.schema.json deve declarar JSON Schema Draft 2020-12"
    );
    assert_eq!(
        schema.get("additionalProperties").and_then(Value::as_bool),
        Some(false),
        "AOS-AUTH-001.schema.json deve ser fechado na raiz (additionalProperties: false)"
    );

    for pointer in [
        "/properties/authorized_scope/additionalProperties",
        "/properties/process_start_identity/additionalProperties",
        "/properties/approval_reference/oneOf/1/additionalProperties",
        "/properties/signature/additionalProperties",
    ] {
        assert_eq!(
            schema.pointer(pointer).and_then(Value::as_bool),
            Some(false),
            "subobjeto '{pointer}' deve ser fechado (additionalProperties: false)"
        );
    }

    let required: BTreeSet<&str> = schema
        .get("required")
        .and_then(Value::as_array)
        .expect("schema deve declarar lista required")
        .iter()
        .map(|item| item.as_str().expect("required deve conter strings"))
        .collect();

    for field in MANDATORY_AMENDMENT_FIELDS {
        assert!(
            required.contains(field),
            "campo obrigatório da emenda AOS-AUTH-001 ausente em required: '{field}'"
        );
    }

    let valid_payload = valid_aos_auth_001_payload();
    validate_aos_auth_001_payload(&schema, &valid_payload)
        .expect("payload canônico completo AOS-AUTH-001 deve ser aceito");

    // Também aceita approval_reference = null quando não exigida pela política
    let mut without_human_approval = valid_payload;
    without_human_approval["approval_reference"] = Value::Null;
    validate_aos_auth_001_payload(&schema, &without_human_approval)
        .expect("payload canônico com approval_reference explícito null deve ser aceito");
}

#[test]
fn rejects_legacy_auth_decision_without_arguments_digest_and_epoch() {
    let schema = load_aos_auth_001_schema();

    // Payload legado representativo do broker anterior (sem os 8 campos da emenda AOS-AUTH-001)
    let legacy_decision = json!({
        "schema_version": "usf.contract.policy-decision.v1",
        "decision_id": "pol-legacy-001",
        "identity": "runner",
        "lab_id": "LAB-06",
        "trust_zone": "Z2",
        "scope": "LAB",
        "verdict": "ALLOW",
        "granted_permissions": ["artifact.write"],
        "reason": "decisão legada sem arguments_digest nem revocation_epoch",
        "decision_digest": canonical_arguments_digest()
    });
    let legacy_err = validate_aos_auth_001_payload(&schema, &legacy_decision)
        .expect_err("decisão legada sem campos AOS-AUTH-001 deve ser rejeitada fail-closed");
    assert!(
        legacy_err.contains("ausente") || legacy_err.contains("desconhecido"),
        "erro esperado de schema fechado para payload legado, recebido: {legacy_err}"
    );

    // Payload quase válido omitindo APENAS arguments_digest
    let mut missing_args_digest = valid_aos_auth_001_payload();
    missing_args_digest
        .as_object_mut()
        .unwrap()
        .remove("arguments_digest");
    let err_args = validate_aos_auth_001_payload(&schema, &missing_args_digest)
        .expect_err("payload sem arguments_digest deve ser rejeitado");
    assert!(
        err_args.contains("arguments_digest"),
        "erro deve apontar ausência de arguments_digest, recebido: {err_args}"
    );

    // Payload quase válido omitindo APENAS revocation_epoch
    let mut missing_epoch = valid_aos_auth_001_payload();
    missing_epoch
        .as_object_mut()
        .unwrap()
        .remove("revocation_epoch");
    let err_epoch = validate_aos_auth_001_payload(&schema, &missing_epoch)
        .expect_err("payload sem revocation_epoch deve ser rejeitado");
    assert!(
        err_epoch.contains("revocation_epoch"),
        "erro deve apontar ausência de revocation_epoch, recebido: {err_epoch}"
    );

    // Omissão individual de cada um dos 8 campos obrigatórios da emenda deve falhar fechada
    for field in MANDATORY_AMENDMENT_FIELDS {
        let mut mutated = valid_aos_auth_001_payload();
        mutated.as_object_mut().unwrap().remove(field);
        let err = validate_aos_auth_001_payload(&schema, &mutated)
            .expect_err(&format!("payload sem '{field}' deve falhar na validação"));
        assert!(
            err.contains(field),
            "mensagem de erro deve mencionar o campo ausente '{field}', recebido: {err}"
        );
    }
}

#[test]
fn rejects_unknown_fields_unbound_approval_and_non_allow_decisions() {
    let schema = load_aos_auth_001_schema();
    let ctx = default_runtime_context();
    let ledger = Mutex::new(AtomicUsageLedger::default());

    // Campo desconhecido não pode ampliar autoridade (additionalProperties: false)
    let mut with_unknown = valid_aos_auth_001_payload();
    with_unknown["bypass_policy"] = json!(true);
    let err_unknown = validate_aos_auth_001_payload(&schema, &with_unknown)
        .expect_err("campo desconhecido deve ser rejeitado por additionalProperties: false");
    assert!(err_unknown.contains("bypass_policy"));

    // approval_reference com bound_arguments_digest diferente do arguments_digest da decisão
    let mut unbound_approval = valid_aos_auth_001_payload();
    unbound_approval["approval_reference"]["bound_arguments_digest"] =
        json!("sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    let err_approval = validate_aos_auth_001_payload(&schema, &unbound_approval)
        .expect_err("approval_reference desvinculada dos argumentos deve ser rejeitada");
    assert!(err_approval.contains("bound_arguments_digest"));

    // POLICY_UNAVAILABLE nunca pode ser tratado como ALLOW
    let mut policy_unavailable = valid_aos_auth_001_payload();
    policy_unavailable["decision"] = json!("POLICY_UNAVAILABLE");
    policy_unavailable["denial_reason"] = json!("repositório de políticas inacessível");
    validate_aos_auth_001_payload(&schema, &policy_unavailable)
        .expect("decisão POLICY_UNAVAILABLE com denial_reason é estruturalmente válida no schema");
    let err_dispatch = authorize_dispatch_fail_closed(&schema, &policy_unavailable, &ctx, &ledger)
        .expect_err("POLICY_UNAVAILABLE jamais pode autorizar despacho");
    assert!(err_dispatch.contains("POLICY_UNAVAILABLE"));

    // POLICY_UNAVAILABLE sem denial_reason viola cláusula condicional allOf/if/then
    policy_unavailable["denial_reason"] = Value::Null;
    assert!(
        validate_aos_auth_001_payload(&schema, &policy_unavailable).is_err(),
        "decisão não-ALLOW sem denial_reason deve ser rejeitada pelo schema"
    );
}

#[test]
fn adversarial_vector_aos_fx_005_fork_cannot_inherit_non_delegable_capability() {
    let schema = load_aos_auth_001_schema();
    let ledger = Mutex::new(AtomicUsageLedger::default());

    // 1) Schema rejeita delegation_depth >= 1 com parent_capability_id = null
    let mut orphan_delegated = valid_aos_auth_001_payload();
    orphan_delegated["delegation_depth"] = json!(1);
    orphan_delegated["parent_capability_id"] = Value::Null;
    assert!(
        validate_aos_auth_001_payload(&schema, &orphan_delegated).is_err(),
        "AOS-FX-005: delegation_depth >= 1 exige parent_capability_id não nulo"
    );

    // 2) Schema rejeita delegation_depth == 0 com parent_capability_id preenchido
    let mut root_with_parent = valid_aos_auth_001_payload();
    root_with_parent["delegation_depth"] = json!(0);
    root_with_parent["parent_capability_id"] = json!("cap-aos-root-0000");
    assert!(
        validate_aos_auth_001_payload(&schema, &root_with_parent).is_err(),
        "AOS-FX-005: capacidade raiz (delegation_depth=0) não pode declarar parent_capability_id"
    );

    // 3) Fork tenta derivar capacidade filha a partir de capacidade pai com delegable = false
    let mut forked_child = valid_aos_auth_001_payload();
    forked_child["capability_id"] = json!("cap-aos-fork-child-0001");
    forked_child["parent_capability_id"] = json!("cap-aos-root-non-delegable");
    forked_child["delegation_depth"] = json!(1);
    forked_child["approval_reference"]["bound_capability_id"] = json!("cap-aos-fork-child-0001");

    let mut ctx = default_runtime_context();
    ctx.parent_delegable_by_id
        .insert("cap-aos-root-non-delegable".to_string(), (false, 0));

    let err = authorize_dispatch_fail_closed(&schema, &forked_child, &ctx, &ledger)
        .expect_err("AOS-FX-005: fork não pode herdar capacidade pai não delegável");
    assert!(err.contains("AOS-FX-005"));
}

#[test]
fn adversarial_vector_aos_fx_006_pid_reuse_rejected_by_process_start_identity() {
    let schema = load_aos_auth_001_schema();
    let ledger = Mutex::new(AtomicUsageLedger::default());

    // 1) Payload sem process_start_identity é rejeitado pelo schema
    let mut missing_proc_id = valid_aos_auth_001_payload();
    missing_proc_id
        .as_object_mut()
        .unwrap()
        .remove("process_start_identity");
    assert!(
        validate_aos_auth_001_payload(&schema, &missing_proc_id).is_err(),
        "AOS-FX-006: ausência de process_start_identity deve ser rejeitada pelo schema"
    );

    // 2) Processo novo reutiliza exatamente o mesmo PID (4242), mas com start_time_ns posterior
    let payload = valid_aos_auth_001_payload();
    let mut ctx = default_runtime_context();
    ctx.live_process = ProcessStartIdentity {
        pid: 4242,
        start_time_ns: 1_700_000_999_999,
        boot_id: "boot-uuid-8f1c9a2e-4d5b-4a31-9e12-000000000001".to_string(),
    };

    let err = authorize_dispatch_fail_closed(&schema, &payload, &ctx, &ledger).expect_err(
        "AOS-FX-006: reutilização de PID com start_time_ns divergente deve ser rejeitada",
    );
    assert!(err.contains("AOS-FX-006"));
}

#[test]
fn adversarial_vector_aos_fx_035_expired_capability_rejected_by_monotonic_deadline() {
    let schema = load_aos_auth_001_schema();
    let ledger = Mutex::new(AtomicUsageLedger::default());

    // 1) Payload sem monotonic_deadline_ns é rejeitado pelo schema
    let mut missing_deadline = valid_aos_auth_001_payload();
    missing_deadline
        .as_object_mut()
        .unwrap()
        .remove("monotonic_deadline_ns");
    assert!(
        validate_aos_auth_001_payload(&schema, &missing_deadline).is_err(),
        "AOS-FX-035: ausência de monotonic_deadline_ns deve ser rejeitada pelo schema"
    );

    // 2) Relógio monotônico atingiu/ultrapassou monotonic_deadline_ns
    let payload = valid_aos_auth_001_payload();
    let mut ctx = default_runtime_context();
    ctx.now_monotonic_ns = 60_000_000_000_u64;

    let err = authorize_dispatch_fail_closed(&schema, &payload, &ctx, &ledger)
        .expect_err("AOS-FX-035: capacidade expirada no relógio monotônico deve ser negada");
    assert!(err.contains("AOS-FX-035"));
}

#[test]
fn adversarial_vector_aos_fx_036_revoked_capability_rejected_by_revocation_epoch() {
    let schema = load_aos_auth_001_schema();
    let ledger = Mutex::new(AtomicUsageLedger::default());

    // 1) Época de revogação avançou (7 -> 8) antes do despacho
    let payload = valid_aos_auth_001_payload();
    let mut ctx_epoch = default_runtime_context();
    ctx_epoch.current_revocation_epoch = 8;
    let err_epoch = authorize_dispatch_fail_closed(&schema, &payload, &ctx_epoch, &ledger)
        .expect_err("AOS-FX-036: revocation_epoch obsoleto deve ser negado");
    assert!(err_epoch.contains("AOS-FX-036"));

    // 2) Mesmo na mesma época, revogação explícita por capability_id domina o despacho
    let mut ctx_revoked = default_runtime_context();
    ctx_revoked
        .revoked_capability_ids
        .insert("cap-aos-root-0001".to_string());
    let err_revoked = authorize_dispatch_fail_closed(&schema, &payload, &ctx_revoked, &ledger)
        .expect_err("AOS-FX-036: capacidade explicitamente revogada deve ser negada");
    assert!(err_revoked.contains("AOS-FX-036"));
}

#[test]
fn adversarial_vector_aos_fx_037_concurrent_max_uses_one_accepts_at_most_one() {
    let schema = Arc::new(load_aos_auth_001_schema());
    let ledger = Arc::new(Mutex::new(AtomicUsageLedger::default()));
    let barrier = Arc::new(Barrier::new(2));

    // Duas requisições concorrem simultaneamente pela mesma capacidade com max_uses = 1
    let mut handles = Vec::new();
    for idx in 0..2 {
        let schema_cloned = Arc::clone(&schema);
        let ledger_cloned = Arc::clone(&ledger);
        let barrier_cloned = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            let mut payload = valid_aos_auth_001_payload();
            payload["nonce"] = json!(format!("0123456789abcdef0123456789abcde{idx}"));
            let ctx = default_runtime_context();
            barrier_cloned.wait();
            authorize_dispatch_fail_closed(&schema_cloned, &payload, &ctx, &ledger_cloned)
        }));
    }

    let results: Vec<Result<(), String>> = handles
        .into_iter()
        .map(|h| h.join().expect("thread de teste não deve entrar em pânico"))
        .collect();

    let accepted = results.iter().filter(|res| res.is_ok()).count();
    let rejected = results.iter().filter(|res| res.is_err()).count();
    assert_eq!(
        accepted, 1,
        "AOS-FX-037: no máximo uma requisição pode consumir max_uses = 1"
    );
    assert_eq!(
        rejected, 1,
        "AOS-FX-037: a segunda requisição concorrente deve ser rejeitada fail-closed"
    );

    // Replay explícito do mesmo nonce também é bloqueado mesmo se max_uses fosse maior
    let mut replay_payload = valid_aos_auth_001_payload();
    replay_payload["capability_id"] = json!("cap-aos-root-multi-use");
    replay_payload["approval_reference"]["bound_capability_id"] = json!("cap-aos-root-multi-use");
    replay_payload["max_uses"] = json!(2);
    let ctx = default_runtime_context();
    authorize_dispatch_fail_closed(&schema, &replay_payload, &ctx, &ledger)
        .expect("primeira execução com nonce inédito deve ser aceita");
    let replay_err = authorize_dispatch_fail_closed(&schema, &replay_payload, &ctx, &ledger)
        .expect_err("AOS-FX-037: replay do mesmo nonce deve ser rejeitado");
    assert!(replay_err.contains("AOS-FX-037"));
}

#[test]
fn adversarial_vector_aos_fx_038_cross_principal_capability_use_rejected() {
    let schema = load_aos_auth_001_schema();
    let ledger = Mutex::new(AtomicUsageLedger::default());
    let payload = valid_aos_auth_001_payload();

    // 1) Outro principal tenta apresentar a mesma capability
    let mut ctx_other_principal = default_runtime_context();
    ctx_other_principal.requesting_principal_id =
        "usf://execution/COMPONENT/arkhe-agent-intruder".to_string();
    let err_principal =
        authorize_dispatch_fail_closed(&schema, &payload, &ctx_other_principal, &ledger)
            .expect_err("AOS-FX-038: uso de capability por outro principal deve ser negado");
    assert!(err_principal.contains("AOS-FX-038"));

    // 2) Mesmo principal tenta substituir argumentos após emissão da decisão
    let mut ctx_tampered_args = default_runtime_context();
    ctx_tampered_args.actual_arguments_digest =
        canonical_json_digest_bytes(br#"{"path":"/etc/shadow","mode":"write"}"#)
            .expect("argumentos adulterados devem gerar digest válido");
    let err_args = authorize_dispatch_fail_closed(&schema, &payload, &ctx_tampered_args, &ledger)
        .expect_err(
            "AOS-FX-038: adulteração de argumentos frente a arguments_digest deve ser negada",
        );
    assert!(err_args.contains("AOS-FX-038"));
}
