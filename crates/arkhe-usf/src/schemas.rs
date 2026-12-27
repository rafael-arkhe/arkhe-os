//! Catálogo canônico completo dos 9 JSON Schemas fechados (`Draft 2020-12`)
//! da Universal Systems Foundry: `UCC`, `PC`, `EC`, `AC`, `EVC`,
//! `PolicyDecision`, `LifecycleTransition`, `EventEnvelope` e `LabManifest`.

use serde_json::Value;

use crate::contracts::{
    UsfError, SCHEMA_AC_V1, SCHEMA_EC_V1, SCHEMA_EVC_V1, SCHEMA_EVENT_V1, SCHEMA_LAB_MANIFEST_V1,
    SCHEMA_LIFECYCLE_TRANSITION_V1, SCHEMA_PC_V1, SCHEMA_POLICY_DECISION_V1, SCHEMA_UCC_V1,
};

pub const JSON_SCHEMA_DRAFT_2020_12: &str = "https://json-schema.org/draft/2020-12/schema";
pub const SCHEMA_BASE_URI: &str = "https://arkhe.computer/schemas/usf/v1/";

pub const UCC_SCHEMA_JSON: &str = include_str!("../schemas/usf.contract.ucc.v1.schema.json");
pub const PC_SCHEMA_JSON: &str = include_str!("../schemas/usf.contract.pc.v1.schema.json");
pub const EC_SCHEMA_JSON: &str = include_str!("../schemas/usf.contract.ec.v1.schema.json");
pub const AC_SCHEMA_JSON: &str = include_str!("../schemas/usf.contract.ac.v1.schema.json");
pub const EVC_SCHEMA_JSON: &str = include_str!("../schemas/usf.contract.evc.v1.schema.json");
pub const POLICY_DECISION_SCHEMA_JSON: &str =
    include_str!("../schemas/usf.contract.policy-decision.v1.schema.json");
pub const LIFECYCLE_TRANSITION_SCHEMA_JSON: &str =
    include_str!("../schemas/usf.contract.lifecycle-transition.v1.schema.json");
pub const EVENT_SCHEMA_JSON: &str = include_str!("../schemas/usf.event.v1.schema.json");
pub const LAB_MANIFEST_SCHEMA_JSON: &str =
    include_str!("../schemas/usf.lab.manifest.v1.schema.json");

/// Entrada do catálogo canônico de schemas USF (`9/9`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct F1SchemaEntry {
    pub schema_version: &'static str,
    pub filename: &'static str,
    pub id: &'static str,
    pub raw_json: &'static str,
}

/// Os 9 schemas formais fechados da USF (`UCC`, `PC`, `EC`, `AC`, `EVC`,
/// `PolicyDecision`, `LifecycleTransition`, `EventEnvelope`, `LabManifest`).
pub const F1_SCHEMAS: [F1SchemaEntry; 9] = [
    F1SchemaEntry {
        schema_version: SCHEMA_UCC_V1,
        filename: "usf.contract.ucc.v1.schema.json",
        id: "https://arkhe.computer/schemas/usf/v1/usf.contract.ucc.v1.schema.json",
        raw_json: UCC_SCHEMA_JSON,
    },
    F1SchemaEntry {
        schema_version: SCHEMA_PC_V1,
        filename: "usf.contract.pc.v1.schema.json",
        id: "https://arkhe.computer/schemas/usf/v1/usf.contract.pc.v1.schema.json",
        raw_json: PC_SCHEMA_JSON,
    },
    F1SchemaEntry {
        schema_version: SCHEMA_EC_V1,
        filename: "usf.contract.ec.v1.schema.json",
        id: "https://arkhe.computer/schemas/usf/v1/usf.contract.ec.v1.schema.json",
        raw_json: EC_SCHEMA_JSON,
    },
    F1SchemaEntry {
        schema_version: SCHEMA_AC_V1,
        filename: "usf.contract.ac.v1.schema.json",
        id: "https://arkhe.computer/schemas/usf/v1/usf.contract.ac.v1.schema.json",
        raw_json: AC_SCHEMA_JSON,
    },
    F1SchemaEntry {
        schema_version: SCHEMA_EVC_V1,
        filename: "usf.contract.evc.v1.schema.json",
        id: "https://arkhe.computer/schemas/usf/v1/usf.contract.evc.v1.schema.json",
        raw_json: EVC_SCHEMA_JSON,
    },
    F1SchemaEntry {
        schema_version: SCHEMA_POLICY_DECISION_V1,
        filename: "usf.contract.policy-decision.v1.schema.json",
        id: "https://arkhe.computer/schemas/usf/v1/usf.contract.policy-decision.v1.schema.json",
        raw_json: POLICY_DECISION_SCHEMA_JSON,
    },
    F1SchemaEntry {
        schema_version: SCHEMA_LIFECYCLE_TRANSITION_V1,
        filename: "usf.contract.lifecycle-transition.v1.schema.json",
        id:
            "https://arkhe.computer/schemas/usf/v1/usf.contract.lifecycle-transition.v1.schema.json",
        raw_json: LIFECYCLE_TRANSITION_SCHEMA_JSON,
    },
    F1SchemaEntry {
        schema_version: SCHEMA_EVENT_V1,
        filename: "usf.event.v1.schema.json",
        id: "https://arkhe.computer/schemas/usf/v1/usf.event.v1.schema.json",
        raw_json: EVENT_SCHEMA_JSON,
    },
    F1SchemaEntry {
        schema_version: SCHEMA_LAB_MANIFEST_V1,
        filename: "usf.lab.manifest.v1.schema.json",
        id: "https://arkhe.computer/schemas/usf/v1/usf.lab.manifest.v1.schema.json",
        raw_json: LAB_MANIFEST_SCHEMA_JSON,
    },
];

/// Faz o parse do JSON Schema embutido no catálogo USF.
pub fn parse_f1_schema(entry: &F1SchemaEntry) -> Result<Value, UsfError> {
    serde_json::from_str(entry.raw_json).map_err(|err| UsfError::SchemaValidation {
        detail: format!("falha ao analisar JSON Schema '{}': {err}", entry.filename),
    })
}

/// Busca um schema USF pela `schema_version` canônica (ex.: `usf.contract.ucc.v1`).
pub fn find_f1_schema_by_version(schema_version: &str) -> Option<&'static F1SchemaEntry> {
    F1_SCHEMAS
        .iter()
        .find(|entry| entry.schema_version == schema_version)
}

/// Resolve uma referência `$ref` (absoluta, relativa ao `$id` base e com suporte a
/// fragmento JSON Pointer `#/...`) offline no catálogo local `9/9`.
pub fn resolve_f1_schema_ref(
    base_id: &str,
    reference: &str,
) -> Result<&'static F1SchemaEntry, UsfError> {
    let (doc_ref, fragment) = match reference.split_once('#') {
        Some((doc, frag)) => (doc, Some(frag)),
        None => (reference, None),
    };

    let target_uri = if doc_ref.is_empty() {
        base_id.to_string()
    } else if doc_ref.starts_with("https://") || doc_ref.starts_with("http://") {
        doc_ref.to_string()
    } else {
        let base_dir = base_id
            .rsplit_once('/')
            .map(|(prefix, _)| format!("{prefix}/"))
            .unwrap_or_else(|| SCHEMA_BASE_URI.to_string());
        let cleaned = doc_ref.strip_prefix("./").unwrap_or(doc_ref);
        format!("{base_dir}{cleaned}")
    };

    let entry = F1_SCHEMAS
        .iter()
        .find(|entry| entry.id == target_uri)
        .ok_or_else(|| UsfError::SchemaValidation {
            detail: format!(
                "referência $ref '{reference}' (base '{base_id}', resolvida para '{target_uri}') não encontrada no catálogo USF"
            ),
        })?;

    if let Some(pointer) = fragment {
        if !pointer.starts_with('/') {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "fragmento JSON Pointer inválido '#{pointer}' na referência $ref '{reference}'"
                ),
            });
        }
        let parsed = parse_f1_schema(entry)?;
        if parsed.pointer(pointer).is_none() {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "fragmento JSON Pointer '#{pointer}' não encontrado em '{}'",
                    entry.filename
                ),
            });
        }
    }

    Ok(entry)
}

/// Coleta recursivamente todos os valores de `$ref` presentes em um JSON Schema.
pub fn collect_schema_refs(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            if let Some(Value::String(reference)) = map.get("$ref") {
                out.push(reference.clone());
            }
            for child in map.values() {
                collect_schema_refs(child, out);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_schema_refs(item, out);
            }
        }
        _ => {}
    }
}

/// Verifica estruturalmente o catálogo F1 (Draft 2020-12, `$id`, schema fechado e `$ref` resolvidos).
pub fn verify_f1_schema_catalog() -> Result<(), UsfError> {
    for entry in &F1_SCHEMAS {
        let schema = parse_f1_schema(entry)?;

        let draft = schema.get("$schema").and_then(Value::as_str);
        if draft != Some(JSON_SCHEMA_DRAFT_2020_12) {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "schema '{}' deve declarar $schema '{JSON_SCHEMA_DRAFT_2020_12}', recebido {:?}",
                    entry.filename, draft
                ),
            });
        }

        let id = schema.get("$id").and_then(Value::as_str);
        if id != Some(entry.id) {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "schema '{}' deve declarar $id '{}', recebido {:?}",
                    entry.filename, entry.id, id
                ),
            });
        }

        let closed = schema.get("additionalProperties").and_then(Value::as_bool);
        if closed != Some(false) {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "schema '{}' deve declarar additionalProperties: false (USF-SCHEMA-01)",
                    entry.filename
                ),
            });
        }

        let mut refs = Vec::new();
        collect_schema_refs(&schema, &mut refs);
        for reference in refs {
            resolve_f1_schema_ref(entry.id, &reference)?;
        }
    }
    Ok(())
}
