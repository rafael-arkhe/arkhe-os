//! Parser fail-closed de declarações in-toto Statement v1 (`https://in-toto.io/Statement/v1`).

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InTotoSubject {
    pub name: String,
    pub digest: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InTotoStatement {
    #[serde(rename = "_type")]
    pub statement_type: String,
    pub subject: Vec<InTotoSubject>,
    #[serde(rename = "predicateType")]
    pub predicate_type: String,
    pub predicate: Value,
}

/// Faz o parsing e a validação estrutural fail-closed de uma declaração in-toto.
pub fn parse_intoto_real(raw: &[u8]) -> Result<InTotoStatement, String> {
    if raw.is_empty() {
        return Err("FAIL_CLOSED: declaração in-toto vazia".to_string());
    }
    let stmt: InTotoStatement = serde_json::from_slice(raw)
        .map_err(|e| format!("FAIL_CLOSED: JSON in-toto inválido: {e}"))?;
    if !matches!(
        stmt.statement_type.as_str(),
        "https://in-toto.io/Statement/v1" | "https://in-toto.io/Statement/v0.1"
    ) {
        return Err(format!(
            "FAIL_CLOSED: _type in-toto não suportado: '{}'",
            stmt.statement_type
        ));
    }
    if stmt.subject.is_empty() {
        return Err("FAIL_CLOSED: declaração in-toto sem subjects".to_string());
    }
    for (idx, subj) in stmt.subject.iter().enumerate() {
        if subj.name.trim().is_empty() {
            return Err(format!("FAIL_CLOSED: subject[{idx}] com nome vazio"));
        }
        if subj.digest.is_empty() {
            return Err(format!("FAIL_CLOSED: subject[{idx}] sem digests"));
        }
        for (alg, hex_val) in &subj.digest {
            if hex_val.len() < 64 || !hex_val.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!(
                    "FAIL_CLOSED: subject[{idx}] digest '{alg}' inválido"
                ));
            }
        }
    }
    if stmt.predicate_type.trim().is_empty() {
        return Err("FAIL_CLOSED: predicateType in-toto vazio".to_string());
    }
    if !stmt.predicate.is_object() {
        return Err("FAIL_CLOSED: predicate in-toto deve ser objeto JSON".to_string());
    }
    Ok(stmt)
}

#[allow(dead_code)]
fn parse_intoto_legacy_stub() {}

pub fn parse_intoto(raw: &[u8]) -> Result<InTotoStatement, String> {
    parse_intoto_real(raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contract_parse_intoto_stub_vs_real() {
        parse_intoto_legacy_stub();

        let valid = serde_json::json!({
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [{
                "name": "model.safetensors",
                "digest": {"sha256": "a".repeat(64)}
            }],
            "predicateType": "https://slsa.dev/provenance/v1",
            "predicate": {"buildDefinition": {"buildType": "https://arkhe.dev/build/v1"}}
        })
        .to_string();

        let parsed = parse_intoto(valid.as_bytes()).expect("in-toto válido");
        assert_eq!(parsed.subject[0].name, "model.safetensors");
        assert!(parse_intoto(b"").is_err());
        assert!(parse_intoto(b"{}").is_err());
    }
}
