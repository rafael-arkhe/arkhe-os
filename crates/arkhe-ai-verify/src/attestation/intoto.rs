use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Declaração in-toto v0.1 / v1 validada em modo fail-closed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InTotoStatement {
    #[serde(rename = "_type")]
    pub statement_type: String,
    pub subject: Vec<InTotoSubject>,
    #[serde(rename = "predicateType")]
    pub predicate_type: String,
    pub predicate: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InTotoSubject {
    pub name: String,
    pub digest: BTreeMap<String, String>,
}

/// Stub legado a ser restringido no commit 4/4.
pub fn parse_intoto_stub() {}

/// Faz parsing e validação fail-closed de uma declaração in-toto JSON.
pub fn parse_intoto(raw: &str) -> Result<InTotoStatement, String> {
    parse_intoto_real(raw)
}

/// Faz parsing e validação fail-closed de uma declaração in-toto JSON.
pub fn parse_intoto_real(raw: &str) -> Result<InTotoStatement, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("FAIL_CLOSED: declaração in-toto vazia".into());
    }
    let stmt: InTotoStatement = serde_json::from_str(trimmed)
        .map_err(|e| format!("FAIL_CLOSED: JSON in-toto inválido: {e}"))?;
    if stmt.statement_type != "https://in-toto.io/Statement/v0.1"
        && stmt.statement_type != "https://in-toto.io/Statement/v1"
    {
        return Err(format!(
            "FAIL_CLOSED: _type in-toto não suportado: {}",
            stmt.statement_type
        ));
    }
    if stmt.subject.is_empty() {
        return Err("FAIL_CLOSED: declaração in-toto sem subject".into());
    }
    for sub in &stmt.subject {
        if sub.name.trim().is_empty() || sub.digest.is_empty() {
            return Err("FAIL_CLOSED: subject in-toto sem nome ou digest".into());
        }
        for (alg, val) in &sub.digest {
            if alg.trim().is_empty()
                || val.len() < 32
                || !val.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(format!(
                    "FAIL_CLOSED: digest inválido para algoritmo '{alg}' no subject '{}'",
                    sub.name
                ));
            }
        }
    }
    if stmt.predicate_type.trim().is_empty() || !stmt.predicate.is_object() {
        return Err("FAIL_CLOSED: predicateType ausente ou predicate não é objeto JSON".into());
    }
    Ok(stmt)
}

#[cfg(test)]
mod contract_tests {
    use super::*;

    fn assert_intoto_contract<F>(name: &str, parser: F, expect_fail_closed: bool)
    where
        F: Fn(&str) -> Result<(), String>,
    {
        for invalid in ["", "{}", r#"{"_type":"invalid","subject":[],"predicateType":"","predicate":null}"#] {
            let res = parser(invalid);
            if expect_fail_closed {
                assert!(res.is_err(), "{name} deveria rejeitar entrada inválida: {invalid}");
            } else {
                assert!(res.is_ok(), "stub {name} ignora entradas inválidas");
            }
        }
    }

    #[test]
    fn contract_parse_intoto_parametrizado_stub_vs_real() {
        assert_intoto_contract("stub", |_| { parse_intoto_stub(); Ok(()) }, false);
        assert_intoto_contract("real", |raw| parse_intoto(raw).map(|_| ()), true);

        let valid = r#"{
            "_type": "https://in-toto.io/Statement/v1",
            "subject": [{"name": "model.safetensors", "digest": {"sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}],
            "predicateType": "https://slsa.dev/provenance/v1",
            "predicate": {"buildType": "https://arkhe.org/build/v1"}
        }"#;
        let stmt = parse_intoto_real(valid).expect("declaração in-toto válida deve passar");
        assert_eq!(stmt.subject.len(), 1);
    }
}
