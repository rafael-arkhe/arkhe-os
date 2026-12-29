//! Testes de contrato normativo para `AOS-RECOVERY-001` e matriz de transições do OS (§13.2).
//!
//! Este arquivo valida o schema `docs/contracts/AOS-RECOVERY-001.schema.json` em modo
//! fail-closed para os 4 payloads (`RecoveryRequest`, `ReconciliationEntry`,
//! `RecoveryReport` e `SystemTransitionReceipt`), o enum `IdempotencyMode` e todas as
//! 225 combinações `(from_state, to_state)` da máquina de estados do OS (§13.1–§13.2),
//! sem alterar `wal/recovery.rs`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use serde_json::{json, Map, Value};

const CONTRACT_ID: &str = "AOS-RECOVERY-001";
const SCHEMA_VERSION: &str = "1.0.0";

const EXPECTED_OS_STATES: &[&str] = &[
    "POWERED_OFF",
    "FIRMWARE_INITIALIZING",
    "BOOT_VALIDATING",
    "BOOT_BLOCKED",
    "KERNEL_INITIALIZING",
    "INITRAMFS_ACTIVE",
    "ROOT_VALIDATING",
    "TRUST_INITIALIZING",
    "SYSTEM_STARTING",
    "OPERATIONAL",
    "DEGRADED",
    "CONTAINMENT",
    "RECOVERY",
    "SHUTTING_DOWN",
    "HALTED",
];

const EXPECTED_IDEMPOTENCY_MODES: &[&str] = &[
    "IDEMPOTENT_NATIVE",
    "IDEMPOTENT_KEYED",
    "NON_IDEMPOTENT",
    "UNKNOWN_FAIL_CLOSED",
];

/// Tabela normativa de transições permitidas conforme `ARKHE-OS-ARCHITECTURE-v0.1` §13.2.
const ALLOWED_OS_TRANSITIONS: &[(&str, &str)] = &[
    // Caminho nominal de boot (8 transições).
    ("POWERED_OFF", "FIRMWARE_INITIALIZING"),
    ("FIRMWARE_INITIALIZING", "BOOT_VALIDATING"),
    ("BOOT_VALIDATING", "KERNEL_INITIALIZING"),
    ("KERNEL_INITIALIZING", "INITRAMFS_ACTIVE"),
    ("INITRAMFS_ACTIVE", "ROOT_VALIDATING"),
    ("ROOT_VALIDATING", "TRUST_INITIALIZING"),
    ("TRUST_INITIALIZING", "SYSTEM_STARTING"),
    ("SYSTEM_STARTING", "OPERATIONAL"),
    // Transições alternativas (§13.2) (11 transições).
    ("BOOT_VALIDATING", "BOOT_BLOCKED"),
    ("ROOT_VALIDATING", "RECOVERY"),
    ("TRUST_INITIALIZING", "DEGRADED"),
    ("OPERATIONAL", "DEGRADED"),
    ("OPERATIONAL", "CONTAINMENT"),
    ("DEGRADED", "RECOVERY"),
    ("CONTAINMENT", "RECOVERY"),
    ("RECOVERY", "OPERATIONAL"),
    ("RECOVERY", "HALTED"),
    ("OPERATIONAL", "SHUTTING_DOWN"),
    ("SHUTTING_DOWN", "HALTED"),
];

const ALL_COMPLETION_CRITERIA: &[&str] = &[
    "C1", "C2", "C3", "C4", "C5", "C6", "C7", "C8", "C9", "C10", "C11",
];

const ALL_FAILURE_CRITERIA: &[&str] = &["F1", "F2", "F3", "F4", "F5", "F6", "F7"];

const ALL_RECOVERY_STAGES: &[&str] = &[
    "R0_FREEZE_DISPATCH",
    "R1_VALIDATE_LEDGER_CHECKPOINT",
    "R2_REBUILD_PROJECTION",
    "R3_ENUMERATE_PENDING",
    "R4_QUERY_RECEIVER",
    "R5_EVALUATE_PROFILE",
    "R6_DECIDE_RECONCILIATION",
    "R7_RECORD_EVENTS",
    "R8_RELEASE_OR_HALT",
];

struct AosRecoveryContractValidator {
    schema: Value,
    os_states: BTreeSet<String>,
    idempotency_modes: BTreeSet<String>,
    allowed_transitions: BTreeSet<(String, String)>,
}

impl AosRecoveryContractValidator {
    fn load_from_workspace() -> Result<Self, String> {
        let schema_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../docs/contracts/AOS-RECOVERY-001.schema.json");
        let raw = std::fs::read_to_string(&schema_path).map_err(|err| {
            format!(
                "falha ao ler schema obrigatório {}: {err}",
                schema_path.display()
            )
        })?;
        let schema: Value = serde_json::from_str(&raw)
            .map_err(|err| format!("schema JSON inválido em {}: {err}", schema_path.display()))?;

        Self::from_schema(schema)
    }

    fn from_schema(schema: Value) -> Result<Self, String> {
        let draft = schema
            .get("$schema")
            .and_then(Value::as_str)
            .ok_or_else(|| "campo $schema ausente no schema".to_string())?;
        if draft != "https://json-schema.org/draft/2020-12/schema" {
            return Err(format!("draft JSON Schema inesperado: {draft}"));
        }

        let defs = schema
            .get("$defs")
            .and_then(Value::as_object)
            .ok_or_else(|| "seção $defs ausente no schema".to_string())?;

        for required_def in [
            "IdempotencyMode",
            "OsState",
            "AllowedOsTransitionPair",
            "RecoveryRequest",
            "ReconciliationEntry",
            "RecoveryReport",
            "SystemTransitionReceipt",
        ] {
            if !defs.contains_key(required_def) {
                return Err(format!(
                    "definição normativa ausente em $defs: {required_def}"
                ));
            }
        }

        // Todos os objetos de payload devem fechar additionalProperties = false.
        for payload_def in [
            "RecoveryRequest",
            "ReconciliationEntry",
            "RecoverySummary",
            "RecoveryReport",
            "SystemTransitionReceipt",
        ] {
            let additional = defs
                .get(payload_def)
                .and_then(|d| d.get("additionalProperties"))
                .and_then(Value::as_bool);
            if additional != Some(false) {
                return Err(format!(
                    "{payload_def} deve declarar additionalProperties: false"
                ));
            }
        }

        let os_states = extract_string_enum(defs, "OsState")?;
        let idempotency_modes = extract_string_enum(defs, "IdempotencyMode")?;

        let matrix_transitions = extract_transitions_from_matrix(&schema)?;
        let oneof_transitions = extract_transitions_from_oneof(defs)?;
        if matrix_transitions != oneof_transitions {
            return Err(format!(
                "divergência entre x-os-transition-matrix ({} pares) e AllowedOsTransitionPair ({} pares)",
                matrix_transitions.len(),
                oneof_transitions.len()
            ));
        }

        Ok(Self {
            schema,
            os_states,
            idempotency_modes,
            allowed_transitions: matrix_transitions,
        })
    }

    fn is_transition_allowed(&self, from: &str, to: &str) -> bool {
        self.allowed_transitions
            .contains(&(from.to_string(), to.to_string()))
    }

    fn validate_object_shape<'a>(
        &self,
        def_name: &str,
        payload: &'a Value,
    ) -> Result<&'a Map<String, Value>, String> {
        let obj = payload
            .as_object()
            .ok_or_else(|| format!("{def_name} deve ser um objeto JSON"))?;

        let def = self
            .schema
            .get("$defs")
            .and_then(|d| d.get(def_name))
            .ok_or_else(|| format!("definição {def_name} não encontrada"))?;

        let props = def
            .get("properties")
            .and_then(Value::as_object)
            .ok_or_else(|| format!("properties ausente em {def_name}"))?;

        // Rejeita campos desconhecidos (additionalProperties: false).
        for key in obj.keys() {
            if !props.contains_key(key) {
                return Err(format!(
                    "{def_name}: campo desconhecido '{key}' rejeitado (additionalProperties: false)"
                ));
            }
        }

        // Exige todos os campos obrigatórios declarados no schema.
        if let Some(required) = def.get("required").and_then(Value::as_array) {
            for req in required {
                let field = req
                    .as_str()
                    .ok_or_else(|| format!("entrada inválida em required de {def_name}"))?;
                if !obj.contains_key(field) {
                    return Err(format!("{def_name}: campo obrigatório ausente '{field}'"));
                }
            }
        }

        // Proíbe floats em qualquer campo numérico de autoridade/estado/evidência.
        for (key, value) in obj {
            if let Some(num) = value.as_number() {
                if num.is_f64() && !num.is_u64() && !num.is_i64() {
                    return Err(format!(
                        "{def_name}: campo '{key}' contém número de ponto flutuante proibido"
                    ));
                }
            }
        }

        Ok(obj)
    }

    fn validate_common_header(
        &self,
        obj: &Map<String, Value>,
        expected_payload_type: &str,
    ) -> Result<(), String> {
        expect_str_eq(obj, "contract_id", CONTRACT_ID)?;
        expect_str_eq(obj, "schema_version", SCHEMA_VERSION)?;
        expect_str_eq(obj, "payload_type", expected_payload_type)?;
        Ok(())
    }

    fn validate_recovery_request(&self, payload: &Value) -> Result<(), String> {
        let obj = self.validate_object_shape("RecoveryRequest", payload)?;
        self.validate_common_header(obj, "RecoveryRequest")?;

        expect_non_empty_str(obj, "recovery_id")?;
        expect_recovery_nonce(obj, "recovery_nonce")?;
        expect_non_empty_str(obj, "requested_by")?;

        let trigger = expect_non_empty_str(obj, "trigger_reason")?;
        let valid_triggers = extract_string_enum(
            self.schema["$defs"].as_object().unwrap(),
            "RecoveryTriggerReason",
        )?;
        if !valid_triggers.contains(trigger) {
            return Err(format!("trigger_reason inválido: '{trigger}'"));
        }

        let source_state = expect_non_empty_str(obj, "source_os_state")?;
        if !matches!(
            source_state,
            "ROOT_VALIDATING" | "DEGRADED" | "CONTAINMENT" | "RECOVERY"
        ) {
            return Err(format!(
                "source_os_state '{source_state}' não pode iniciar recuperação conforme §13.2"
            ));
        }

        expect_non_negative_u64(obj, "ledger_head_sequence")?;
        expect_digest(obj, "ledger_head_digest")?;
        let require_cp = expect_bool(obj, "require_external_checkpoint")?;
        if require_cp || obj.contains_key("external_checkpoint_digest") {
            expect_digest(obj, "external_checkpoint_digest")?;
        }

        expect_non_empty_str(obj, "policy_version")?;
        let freeze = expect_bool(obj, "dispatch_freeze_confirmed")?;
        if !freeze {
            return Err(
                "pré-condição R0 violada: dispatch_freeze_confirmed deve ser true".to_string(),
            );
        }
        expect_utc_timestamp(obj, "requested_at_utc")?;

        Ok(())
    }

    fn validate_reconciliation_entry(&self, payload: &Value) -> Result<(), String> {
        let obj = self.validate_object_shape("ReconciliationEntry", payload)?;
        self.validate_common_header(obj, "ReconciliationEntry")?;

        expect_non_empty_str(obj, "operation_id")?;
        expect_non_empty_str(obj, "effect_record_id")?;
        expect_non_negative_u64(obj, "ledger_sequence")?;

        let mode = expect_non_empty_str(obj, "idempotency_mode")?;
        if !self.idempotency_modes.contains(mode) {
            return Err(format!("IdempotencyMode inválido: '{mode}'"));
        }

        let defs = self.schema["$defs"].as_object().unwrap();
        let prior = expect_non_empty_str(obj, "prior_effect_state")?;
        if !extract_string_enum(defs, "PendingEffectState")?.contains(prior) {
            return Err(format!("prior_effect_state inválido: '{prior}'"));
        }

        let resolved = expect_non_empty_str(obj, "resolved_effect_state")?;
        if !extract_string_enum(defs, "ResolvedEffectState")?.contains(resolved) {
            return Err(format!("resolved_effect_state inválido: '{resolved}'"));
        }

        let decision = expect_non_empty_str(obj, "reconciliation_decision")?;
        if !extract_string_enum(defs, "ReconciliationDecision")?.contains(decision) {
            return Err(format!("reconciliation_decision inválido: '{decision}'"));
        }

        expect_recovery_nonce(obj, "recovery_nonce")?;
        let _receiver_consulted = expect_bool(obj, "receiver_consulted")?;
        let ack_only = expect_bool(obj, "receiver_ack_only")?;
        let _authority_revalidated = expect_bool(obj, "authority_revalidated")?;

        let blind_retry = expect_bool(obj, "blind_retry_attempted")?;
        if blind_retry {
            return Err("retry cego é proibido por AOS-RECOVERY-001 e AOS-EFFECT-001".to_string());
        }

        if obj.contains_key("evidence_digest") {
            expect_digest(obj, "evidence_digest")?;
        }
        if obj.contains_key("notes") {
            expect_non_empty_str(obj, "notes")?;
        }

        let completion_set = extract_unique_string_array(obj, "completion_criteria_met")?;
        let valid_completion: BTreeSet<String> = ALL_COMPLETION_CRITERIA
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        if !completion_set.is_subset(&valid_completion) {
            return Err("completion_criteria_met contém critério desconhecido".to_string());
        }

        let failure_set = extract_unique_string_array(obj, "failure_criteria_met")?;
        let valid_failure: BTreeSet<String> = ALL_FAILURE_CRITERIA
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        if !failure_set.is_subset(&valid_failure) {
            return Err("failure_criteria_met contém critério desconhecido".to_string());
        }

        expect_utc_timestamp(obj, "reconciled_at_utc")?;

        // Regras normativas de promoção e preservação de incerteza (C1–C11, F1–F7, AOS-I10, AOS-I12).
        match resolved {
            "COMPLETED" => {
                if decision != "PROMOTE_COMPLETED" {
                    return Err(
                        "resolved_effect_state=COMPLETED exige reconciliation_decision=PROMOTE_COMPLETED"
                            .to_string(),
                    );
                }
                if ack_only {
                    return Err(
                        "AOS-I10 / AOS-FX-040 violado: ACK isolado não pode promover efeito a COMPLETED"
                            .to_string(),
                    );
                }
                if !obj.contains_key("evidence_digest") {
                    return Err("promoção a COMPLETED exige evidence_digest".to_string());
                }
                if completion_set != valid_completion {
                    return Err(format!(
                        "promoção a COMPLETED exige todos os 11 critérios C1–C11 (recebido: {})",
                        completion_set.len()
                    ));
                }
            }
            "FAILED" => {
                if decision != "MARK_FAILED" {
                    return Err(
                        "resolved_effect_state=FAILED exige reconciliation_decision=MARK_FAILED"
                            .to_string(),
                    );
                }
                if !obj.contains_key("evidence_digest") {
                    return Err("declaração de FAILED exige evidence_digest".to_string());
                }
                if failure_set != valid_failure {
                    return Err(format!(
                        "declaração de FAILED exige todos os 7 critérios F1–F7 (recebido: {})",
                        failure_set.len()
                    ));
                }
            }
            "PARTIAL" => {
                if !matches!(decision, "PRESERVE_PARTIAL" | "REQUIRE_HUMAN_APPROVAL") {
                    return Err(format!(
                        "PARTIAL deve ser preservado distinto de FAILED (decisão inválida: '{decision}')"
                    ));
                }
            }
            "UNCONFIRMED" => {
                if !matches!(decision, "REMAIN_UNCONFIRMED" | "REQUIRE_HUMAN_APPROVAL") {
                    return Err(format!(
                        "UNCONFIRMED exige REMAIN_UNCONFIRMED ou REQUIRE_HUMAN_APPROVAL (recebido: '{decision}')"
                    ));
                }
            }
            "CONTAINED" => {
                if decision != "CONTAIN" {
                    return Err("CONTAINED exige reconciliation_decision=CONTAIN".to_string());
                }
            }
            "CANCELLED_BEFORE_DISPATCH" => {
                if decision != "CANCEL_BEFORE_DISPATCH" {
                    return Err(
                        "CANCELLED_BEFORE_DISPATCH exige reconciliation_decision=CANCEL_BEFORE_DISPATCH"
                            .to_string(),
                    );
                }
            }
            other => return Err(format!("estado resolvido não suportado: '{other}'")),
        }

        Ok(())
    }

    fn validate_recovery_report(&self, payload: &Value) -> Result<(), String> {
        let obj = self.validate_object_shape("RecoveryReport", payload)?;
        self.validate_common_header(obj, "RecoveryReport")?;

        expect_non_empty_str(obj, "recovery_id")?;
        let report_nonce = expect_recovery_nonce(obj, "recovery_nonce")?;
        expect_digest(obj, "request_digest")?;

        let stages = extract_unique_string_array(obj, "stages_executed")?;
        let expected_stages: BTreeSet<String> = ALL_RECOVERY_STAGES
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        if stages != expected_stages {
            return Err(format!(
                "RecoveryReport deve registrar todos os 9 estágios R0–R8 (recebido: {})",
                stages.len()
            ));
        }

        let ledger_verified = expect_bool(obj, "ledger_verified")?;
        let _checkpoint_verified = expect_bool(obj, "checkpoint_verified")?;
        let wal_tail_truncated = expect_bool(obj, "wal_tail_truncated")?;
        let truncated_bytes = expect_non_negative_u64(obj, "truncated_bytes")?;
        if !wal_tail_truncated && truncated_bytes != 0 {
            return Err("truncated_bytes deve ser 0 quando wal_tail_truncated é false".to_string());
        }
        if wal_tail_truncated && truncated_bytes == 0 {
            return Err(
                "truncated_bytes deve ser >= 1 quando wal_tail_truncated é true".to_string(),
            );
        }

        expect_non_negative_u64(obj, "projection_version")?;

        let entries = obj
            .get("entries")
            .and_then(Value::as_array)
            .ok_or_else(|| "entries deve ser um array".to_string())?;

        let mut counts: BTreeMap<&str, u64> = BTreeMap::from([
            ("COMPLETED", 0),
            ("FAILED", 0),
            ("UNCONFIRMED", 0),
            ("PARTIAL", 0),
            ("CONTAINED", 0),
            ("CANCELLED_BEFORE_DISPATCH", 0),
        ]);

        for (idx, entry) in entries.iter().enumerate() {
            self.validate_reconciliation_entry(entry)
                .map_err(|err| format!("entries[{idx}]: {err}"))?;
            let entry_nonce = entry["recovery_nonce"].as_str().unwrap_or_default();
            if entry_nonce != report_nonce {
                return Err(format!(
                    "entries[{idx}]: recovery_nonce divergente do RecoveryReport"
                ));
            }
            let state = entry["resolved_effect_state"].as_str().unwrap_or_default();
            if let Some(counter) = counts.get_mut(state) {
                *counter += 1;
            }
        }

        let summary_val = obj
            .get("summary")
            .ok_or_else(|| "summary ausente".to_string())?;
        let summary = self.validate_object_shape("RecoverySummary", summary_val)?;
        let total_pending = expect_non_negative_u64(summary, "total_pending")?;
        let completed_count = expect_non_negative_u64(summary, "completed_count")?;
        let failed_count = expect_non_negative_u64(summary, "failed_count")?;
        let unconfirmed_count = expect_non_negative_u64(summary, "unconfirmed_count")?;
        let partial_count = expect_non_negative_u64(summary, "partial_count")?;
        let contained_count = expect_non_negative_u64(summary, "contained_count")?;
        let cancelled_count = expect_non_negative_u64(summary, "cancelled_count")?;

        if total_pending != entries.len() as u64
            || completed_count != counts["COMPLETED"]
            || failed_count != counts["FAILED"]
            || unconfirmed_count != counts["UNCONFIRMED"]
            || partial_count != counts["PARTIAL"]
            || contained_count != counts["CONTAINED"]
            || cancelled_count != counts["CANCELLED_BEFORE_DISPATCH"]
        {
            return Err("contadores de summary divergem do conteúdo de entries".to_string());
        }

        let recommended = expect_non_empty_str(obj, "recommended_os_state")?;
        if !matches!(recommended, "OPERATIONAL" | "HALTED") {
            return Err(format!(
                "recommended_os_state inválido para saída de RECOVERY (§13.2): '{recommended}'"
            ));
        }

        let safe_proven = expect_bool(obj, "safe_recovery_proven")?;
        let _requires_human = expect_bool(obj, "requires_human_approval")?;
        if recommended == "OPERATIONAL" && (!safe_proven || !ledger_verified) {
            return Err(
                "§13.2 violada: recomendar OPERATIONAL exige safe_recovery_proven=true e ledger_verified=true"
                    .to_string(),
            );
        }

        expect_digest(obj, "report_digest")?;
        expect_utc_timestamp(obj, "generated_at_utc")?;

        Ok(())
    }

    fn validate_system_transition_receipt(&self, payload: &Value) -> Result<(), String> {
        let obj = self.validate_object_shape("SystemTransitionReceipt", payload)?;
        self.validate_common_header(obj, "SystemTransitionReceipt")?;

        expect_non_empty_str(obj, "receipt_id")?;
        let from_state = expect_non_empty_str(obj, "from_state")?;
        let to_state = expect_non_empty_str(obj, "to_state")?;

        if !self.os_states.contains(from_state) {
            return Err(format!("from_state desconhecido: '{from_state}'"));
        }
        if !self.os_states.contains(to_state) {
            return Err(format!("to_state desconhecido: '{to_state}'"));
        }

        if !self.is_transition_allowed(from_state, to_state) {
            return Err(format!(
                "transição ilegal do OS conforme §13.2: {from_state} -> {to_state}"
            ));
        }

        expect_non_negative_u64(obj, "transition_sequence")?;
        expect_non_empty_str(obj, "actor_identity")?;
        expect_non_empty_str(obj, "reason")?;
        let checks_passed = expect_bool(obj, "mandatory_checks_passed")?;
        expect_non_empty_str(obj, "policy_version")?;
        expect_digest(obj, "previous_receipt_digest")?;
        expect_digest(obj, "receipt_digest")?;
        expect_utc_timestamp(obj, "transitioned_at_utc")?;

        if obj.contains_key("recovery_report_ref") {
            expect_digest(obj, "recovery_report_ref")?;
        }

        if from_state == "RECOVERY" && !obj.contains_key("recovery_report_ref") {
            return Err(
                "transição a partir de RECOVERY exige recovery_report_ref auditável".to_string(),
            );
        }

        if from_state == "RECOVERY" && to_state == "OPERATIONAL" && !checks_passed {
            return Err(
                "§13.2 violada: RECOVERY -> OPERATIONAL exige mandatory_checks_passed=true"
                    .to_string(),
            );
        }

        Ok(())
    }
}

fn extract_string_enum(defs: &Map<String, Value>, name: &str) -> Result<BTreeSet<String>, String> {
    let values = defs
        .get(name)
        .and_then(|d| d.get("enum"))
        .and_then(Value::as_array)
        .ok_or_else(|| format!("enum ausente em $defs.{name}"))?;
    let mut set = BTreeSet::new();
    for item in values {
        let s = item
            .as_str()
            .ok_or_else(|| format!("valor não textual em $defs.{name}"))?;
        set.insert(s.to_string());
    }
    Ok(set)
}

fn extract_transitions_from_matrix(schema: &Value) -> Result<BTreeSet<(String, String)>, String> {
    let matrix = schema
        .get("x-os-transition-matrix")
        .and_then(|m| m.get("allowed_transitions"))
        .and_then(Value::as_object)
        .ok_or_else(|| "x-os-transition-matrix.allowed_transitions ausente".to_string())?;
    let mut pairs = BTreeSet::new();
    for (from, targets) in matrix {
        let arr = targets
            .as_array()
            .ok_or_else(|| format!("lista de destinos inválida para {from}"))?;
        for target in arr {
            let to = target
                .as_str()
                .ok_or_else(|| format!("estado de destino não textual para {from}"))?;
            pairs.insert((from.clone(), to.to_string()));
        }
    }
    Ok(pairs)
}

fn extract_transitions_from_oneof(
    defs: &Map<String, Value>,
) -> Result<BTreeSet<(String, String)>, String> {
    let branches = defs
        .get("AllowedOsTransitionPair")
        .and_then(|d| d.get("oneOf"))
        .and_then(Value::as_array)
        .ok_or_else(|| "AllowedOsTransitionPair.oneOf ausente".to_string())?;
    let mut pairs = BTreeSet::new();
    for branch in branches {
        let props = branch
            .get("properties")
            .and_then(Value::as_object)
            .ok_or_else(|| "ramo sem properties em AllowedOsTransitionPair".to_string())?;
        let from = props
            .get("from_state")
            .and_then(|f| f.get("const"))
            .and_then(Value::as_str)
            .ok_or_else(|| "from_state.const ausente em AllowedOsTransitionPair".to_string())?;
        let to_obj = props
            .get("to_state")
            .and_then(Value::as_object)
            .ok_or_else(|| "to_state ausente em AllowedOsTransitionPair".to_string())?;
        if let Some(single) = to_obj.get("const").and_then(Value::as_str) {
            pairs.insert((from.to_string(), single.to_string()));
        } else if let Some(list) = to_obj.get("enum").and_then(Value::as_array) {
            for item in list {
                let to = item
                    .as_str()
                    .ok_or_else(|| "to_state.enum contém valor inválido".to_string())?;
                pairs.insert((from.to_string(), to.to_string()));
            }
        } else {
            return Err(format!(
                "to_state sem const nem enum para from_state={from}"
            ));
        }
    }
    Ok(pairs)
}

fn expect_str_eq<'a>(
    obj: &'a Map<String, Value>,
    field: &str,
    expected: &str,
) -> Result<&'a str, String> {
    let actual = expect_non_empty_str(obj, field)?;
    if actual != expected {
        return Err(format!(
            "campo '{field}' esperado '{expected}', recebido '{actual}'"
        ));
    }
    Ok(actual)
}

fn expect_non_empty_str<'a>(obj: &'a Map<String, Value>, field: &str) -> Result<&'a str, String> {
    let s = obj
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("campo '{field}' deve ser string"))?;
    if s.trim().is_empty() {
        return Err(format!("campo '{field}' não pode ser vazio"));
    }
    Ok(s)
}

fn expect_bool(obj: &Map<String, Value>, field: &str) -> Result<bool, String> {
    obj.get(field)
        .and_then(Value::as_bool)
        .ok_or_else(|| format!("campo '{field}' deve ser booleano"))
}

fn expect_non_negative_u64(obj: &Map<String, Value>, field: &str) -> Result<u64, String> {
    obj.get(field)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("campo '{field}' deve ser inteiro não negativo"))
}

fn expect_digest<'a>(obj: &'a Map<String, Value>, field: &str) -> Result<&'a str, String> {
    let s = expect_non_empty_str(obj, field)?;
    let hex_part = s
        .strip_prefix("sha256:")
        .or_else(|| s.strip_prefix("blake3:"))
        .ok_or_else(|| format!("campo '{field}' deve usar prefixo sha256: ou blake3:"))?;
    if hex_part.len() != 64
        || !hex_part
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(format!(
            "campo '{field}' deve conter 64 dígitos hexadecimais minúsculos"
        ));
    }
    Ok(s)
}

fn expect_recovery_nonce<'a>(obj: &'a Map<String, Value>, field: &str) -> Result<&'a str, String> {
    let s = expect_non_empty_str(obj, field)?;
    if !(32..=128).contains(&s.len()) || !s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(format!(
            "campo '{field}' deve ser nonce hexadecimal minúsculo entre 32 e 128 caracteres"
        ));
    }
    Ok(s)
}

fn expect_utc_timestamp<'a>(obj: &'a Map<String, Value>, field: &str) -> Result<&'a str, String> {
    let s = expect_non_empty_str(obj, field)?;
    if !s.contains('T') || !(s.ends_with('Z') || s.contains('+') || s.len() >= 20) {
        return Err(format!(
            "campo '{field}' deve ser timestamp RFC 3339 válido"
        ));
    }
    Ok(s)
}

fn extract_unique_string_array(
    obj: &Map<String, Value>,
    field: &str,
) -> Result<BTreeSet<String>, String> {
    let arr = obj
        .get(field)
        .and_then(Value::as_array)
        .ok_or_else(|| format!("campo '{field}' deve ser um array"))?;
    let mut set = BTreeSet::new();
    for item in arr {
        let s = item
            .as_str()
            .ok_or_else(|| format!("elemento não textual em '{field}'"))?;
        if !set.insert(s.to_string()) {
            return Err(format!("elemento duplicado '{s}' em '{field}'"));
        }
    }
    Ok(set)
}

fn sample_digest(tag: u8) -> String {
    format!("blake3:{}", format!("{tag:02x}").repeat(32))
}

fn sample_nonce() -> String {
    "0123456789abcdef0123456789abcdef".to_string()
}

fn sample_recovery_request() -> Value {
    json!({
        "contract_id": CONTRACT_ID,
        "schema_version": SCHEMA_VERSION,
        "payload_type": "RecoveryRequest",
        "recovery_id": "rec-2026-12-29-0001",
        "recovery_nonce": sample_nonce(),
        "requested_by": "system-manager",
        "trigger_reason": "WAL_TRUNCATED_TAIL",
        "source_os_state": "DEGRADED",
        "ledger_head_sequence": 42,
        "ledger_head_digest": sample_digest(0x11),
        "require_external_checkpoint": true,
        "external_checkpoint_digest": sample_digest(0x22),
        "policy_version": "aos-policy/v1.0.0",
        "dispatch_freeze_confirmed": true,
        "requested_at_utc": "2026-12-29T12:00:00Z"
    })
}

fn sample_entry_completed() -> Value {
    json!({
        "contract_id": CONTRACT_ID,
        "schema_version": SCHEMA_VERSION,
        "payload_type": "ReconciliationEntry",
        "operation_id": "op-001",
        "effect_record_id": "eff-001",
        "ledger_sequence": 40,
        "idempotency_mode": "IDEMPOTENT_KEYED",
        "prior_effect_state": "UNCONFIRMED",
        "resolved_effect_state": "COMPLETED",
        "reconciliation_decision": "PROMOTE_COMPLETED",
        "recovery_nonce": sample_nonce(),
        "receiver_consulted": true,
        "receiver_ack_only": false,
        "authority_revalidated": true,
        "blind_retry_attempted": false,
        "evidence_digest": sample_digest(0x33),
        "completion_criteria_met": ALL_COMPLETION_CRITERIA,
        "failure_criteria_met": [],
        "reconciled_at_utc": "2026-12-29T12:00:05Z"
    })
}

fn sample_entry_unconfirmed() -> Value {
    json!({
        "contract_id": CONTRACT_ID,
        "schema_version": SCHEMA_VERSION,
        "payload_type": "ReconciliationEntry",
        "operation_id": "op-002",
        "effect_record_id": "eff-002",
        "ledger_sequence": 41,
        "idempotency_mode": "NON_IDEMPOTENT",
        "prior_effect_state": "DISPATCHED",
        "resolved_effect_state": "UNCONFIRMED",
        "reconciliation_decision": "REMAIN_UNCONFIRMED",
        "recovery_nonce": sample_nonce(),
        "receiver_consulted": true,
        "receiver_ack_only": true,
        "authority_revalidated": true,
        "blind_retry_attempted": false,
        "completion_criteria_met": ["C1", "C2"],
        "failure_criteria_met": [],
        "reconciled_at_utc": "2026-12-29T12:00:06Z",
        "notes": "Destinatário respondeu apenas ACK; mantido em UNCONFIRMED (AOS-I10/AOS-I12)."
    })
}

fn sample_entry_partial() -> Value {
    json!({
        "contract_id": CONTRACT_ID,
        "schema_version": SCHEMA_VERSION,
        "payload_type": "ReconciliationEntry",
        "operation_id": "op-003",
        "effect_record_id": "eff-003",
        "ledger_sequence": 42,
        "idempotency_mode": "UNKNOWN_FAIL_CLOSED",
        "prior_effect_state": "PARTIAL",
        "resolved_effect_state": "PARTIAL",
        "reconciliation_decision": "PRESERVE_PARTIAL",
        "recovery_nonce": sample_nonce(),
        "receiver_consulted": true,
        "receiver_ack_only": false,
        "authority_revalidated": true,
        "blind_retry_attempted": false,
        "evidence_digest": sample_digest(0x44),
        "completion_criteria_met": [],
        "failure_criteria_met": [],
        "reconciled_at_utc": "2026-12-29T12:00:07Z"
    })
}

fn sample_recovery_report() -> Value {
    json!({
        "contract_id": CONTRACT_ID,
        "schema_version": SCHEMA_VERSION,
        "payload_type": "RecoveryReport",
        "recovery_id": "rec-2026-12-29-0001",
        "recovery_nonce": sample_nonce(),
        "request_digest": sample_digest(0x55),
        "stages_executed": ALL_RECOVERY_STAGES,
        "ledger_verified": true,
        "checkpoint_verified": true,
        "wal_tail_truncated": true,
        "truncated_bytes": 19,
        "projection_version": 7,
        "entries": [
            sample_entry_completed(),
            sample_entry_unconfirmed(),
            sample_entry_partial()
        ],
        "summary": {
            "total_pending": 3,
            "completed_count": 1,
            "failed_count": 0,
            "unconfirmed_count": 1,
            "partial_count": 1,
            "contained_count": 0,
            "cancelled_count": 0
        },
        "recommended_os_state": "OPERATIONAL",
        "safe_recovery_proven": true,
        "requires_human_approval": false,
        "report_digest": sample_digest(0x66),
        "generated_at_utc": "2026-12-29T12:00:10Z"
    })
}

fn sample_transition_receipt(from_state: &str, to_state: &str) -> Value {
    let mut receipt = json!({
        "contract_id": CONTRACT_ID,
        "schema_version": SCHEMA_VERSION,
        "payload_type": "SystemTransitionReceipt",
        "receipt_id": format!("tr-{from_state}-to-{to_state}"),
        "from_state": from_state,
        "to_state": to_state,
        "transition_sequence": 12,
        "actor_identity": "system-manager",
        "reason": "Transição verificada pelo contrato AOS-RECOVERY-001",
        "mandatory_checks_passed": true,
        "policy_version": "aos-policy/v1.0.0",
        "previous_receipt_digest": sample_digest(0x77),
        "receipt_digest": sample_digest(0x88),
        "transitioned_at_utc": "2026-12-29T12:00:12Z"
    });
    if from_state == "RECOVERY" {
        receipt["recovery_report_ref"] = Value::String(sample_digest(0x66));
    }
    receipt
}

#[test]
fn validates_recovery_report_and_forbids_illegal_os_transitions() {
    let validator = AosRecoveryContractValidator::load_from_workspace()
        .expect("schema docs/contracts/AOS-RECOVERY-001.schema.json deve existir e ser válido");

    // 1. Confirma o conjunto fechado de 15 estados do OS (§13.1) e 4 modos de idempotência.
    let expected_states: BTreeSet<String> = EXPECTED_OS_STATES
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    assert_eq!(
        validator.os_states, expected_states,
        "OsState em AOS-RECOVERY-001.schema.json deve conter exatamente os 15 estados de §13.1"
    );

    let expected_modes: BTreeSet<String> = EXPECTED_IDEMPOTENCY_MODES
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    assert_eq!(
        validator.idempotency_modes, expected_modes,
        "IdempotencyMode deve declarar os 4 valores normativos"
    );

    // 2. Confirma que a matriz do schema coincide exatamente com as 19 arestas de §13.2.
    let expected_edges: BTreeSet<(String, String)> = ALLOWED_OS_TRANSITIONS
        .iter()
        .map(|(f, t)| ((*f).to_string(), (*t).to_string()))
        .collect();
    assert_eq!(
        validator.allowed_transitions, expected_edges,
        "matriz de transições do schema deve coincidir exatamente com §13.2"
    );

    // 3. Payloads positivos canônicos devem ser aceitos.
    validator
        .validate_recovery_request(&sample_recovery_request())
        .expect("RecoveryRequest válido deve passar");
    validator
        .validate_recovery_report(&sample_recovery_report())
        .expect("RecoveryReport válido (incluindo wal_tail_truncated auditado) deve passar");

    // 4. Casos negativos obrigatórios em RecoveryRequest, ReconciliationEntry e RecoveryReport.
    // 4a. R0 violado: dispatch_freeze_confirmed = false.
    let mut unfreezed_req = sample_recovery_request();
    unfreezed_req["dispatch_freeze_confirmed"] = json!(false);
    assert!(
        validator.validate_recovery_request(&unfreezed_req).is_err(),
        "RecoveryRequest sem congelamento de despachos (R0) deve ser rejeitado"
    );

    // 4b. Checkpoint externo exigido mas ausente.
    let mut missing_cp_req = sample_recovery_request();
    missing_cp_req
        .as_object_mut()
        .unwrap()
        .remove("external_checkpoint_digest");
    assert!(
        validator
            .validate_recovery_request(&missing_cp_req)
            .is_err(),
        "RecoveryRequest com require_external_checkpoint=true sem digest deve ser rejeitado"
    );

    // 4c. AOS-I10 / AOS-FX-040: ACK isolado não pode promover para COMPLETED.
    let mut ack_promoted = sample_entry_completed();
    ack_promoted["receiver_ack_only"] = json!(true);
    assert!(
        validator
            .validate_reconciliation_entry(&ack_promoted)
            .is_err(),
        "ACK isolado (receiver_ack_only=true) jamais pode promover efeito a COMPLETED"
    );

    // 4d. Critérios C1–C11 incompletos impedem promoção a COMPLETED.
    let mut partial_criteria = sample_entry_completed();
    partial_criteria["completion_criteria_met"] = json!(["C1", "C2", "C3", "C4", "C5"]);
    assert!(
        validator
            .validate_reconciliation_entry(&partial_criteria)
            .is_err(),
        "promoção a COMPLETED sem C1–C11 completo deve ser rejeitada"
    );

    // 4e. FAILED sem todos os 7 critérios F1–F7 (ex.: timeout/socket fechado isolado) é rejeitado.
    let failed_without_f1_f7 = json!({
        "contract_id": CONTRACT_ID,
        "schema_version": SCHEMA_VERSION,
        "payload_type": "ReconciliationEntry",
        "operation_id": "op-fail-bad",
        "effect_record_id": "eff-fail-bad",
        "ledger_sequence": 43,
        "idempotency_mode": "NON_IDEMPOTENT",
        "prior_effect_state": "UNCONFIRMED",
        "resolved_effect_state": "FAILED",
        "reconciliation_decision": "MARK_FAILED",
        "recovery_nonce": sample_nonce(),
        "receiver_consulted": false,
        "receiver_ack_only": false,
        "authority_revalidated": true,
        "blind_retry_attempted": false,
        "evidence_digest": sample_digest(0x99),
        "completion_criteria_met": [],
        "failure_criteria_met": ["F1", "F5"],
        "reconciled_at_utc": "2026-12-29T12:00:08Z"
    });
    assert!(
        validator
            .validate_reconciliation_entry(&failed_without_f1_f7)
            .is_err(),
        "FAILED sem todos os critérios F1–F7 deve ser rejeitado"
    );

    // 4f. Retry cego é proibido.
    let mut blind_retry = sample_entry_unconfirmed();
    blind_retry["blind_retry_attempted"] = json!(true);
    assert!(
        validator
            .validate_reconciliation_entry(&blind_retry)
            .is_err(),
        "blind_retry_attempted=true deve ser rejeitado"
    );

    // 4g. Campo desconhecido é rejeitado (additionalProperties: false).
    let mut unknown_field_report = sample_recovery_report();
    unknown_field_report["silent_override"] = json!(true);
    assert!(
        validator
            .validate_recovery_report(&unknown_field_report)
            .is_err(),
        "campo desconhecido em RecoveryReport deve ser rejeitado fail-closed"
    );

    // 4h. RecoveryReport recomendando OPERATIONAL sem safe_recovery_proven=true é rejeitado.
    let mut unproven_report = sample_recovery_report();
    unproven_report["safe_recovery_proven"] = json!(false);
    assert!(
        validator
            .validate_recovery_report(&unproven_report)
            .is_err(),
        "RecoveryReport não pode recomendar OPERATIONAL com safe_recovery_proven=false"
    );

    // 4i. RecoveryReport com truncamento silencioso incoerente (wal_tail_truncated=false mas bytes > 0).
    let mut silent_trunc_report = sample_recovery_report();
    silent_trunc_report["wal_tail_truncated"] = json!(false);
    silent_trunc_report["truncated_bytes"] = json!(19);
    assert!(
        validator
            .validate_recovery_report(&silent_trunc_report)
            .is_err(),
        "truncated_bytes > 0 com wal_tail_truncated=false deve ser rejeitado"
    );

    // 5. Varredura exaustiva da matriz 15 x 15 = 225 pares da máquina de estados do OS (§13.2).
    let mut allowed_count = 0usize;
    let mut forbidden_count = 0usize;
    for &from_state in EXPECTED_OS_STATES {
        for &to_state in EXPECTED_OS_STATES {
            let receipt = sample_transition_receipt(from_state, to_state);
            let result = validator.validate_system_transition_receipt(&receipt);
            if expected_edges.contains(&(from_state.to_string(), to_state.to_string())) {
                assert!(
                    result.is_ok(),
                    "transição permitida §13.2 {from_state} -> {to_state} falhou: {:?}",
                    result.err()
                );
                allowed_count += 1;
            } else {
                assert!(
                    result.is_err(),
                    "transição PROIBIDA {from_state} -> {to_state} foi aceita indevidamente"
                );
                forbidden_count += 1;
            }
        }
    }

    assert_eq!(
        allowed_count, 19,
        "§13.2 define exatamente 19 transições permitidas"
    );
    assert_eq!(
        forbidden_count, 206,
        "a matriz 15x15 deve bloquear exatamente 206 transições proibidas"
    );

    // 6. Condições obrigatórias de saída de RECOVERY (§13.2).
    let mut recovery_to_op_no_checks = sample_transition_receipt("RECOVERY", "OPERATIONAL");
    recovery_to_op_no_checks["mandatory_checks_passed"] = json!(false);
    assert!(
        validator
            .validate_system_transition_receipt(&recovery_to_op_no_checks)
            .is_err(),
        "RECOVERY -> OPERATIONAL exige mandatory_checks_passed=true"
    );

    let mut recovery_to_halted_no_report = sample_transition_receipt("RECOVERY", "HALTED");
    recovery_to_halted_no_report
        .as_object_mut()
        .unwrap()
        .remove("recovery_report_ref");
    assert!(
        validator
            .validate_system_transition_receipt(&recovery_to_halted_no_report)
            .is_err(),
        "RECOVERY -> HALTED exige recovery_report_ref auditável"
    );
}
