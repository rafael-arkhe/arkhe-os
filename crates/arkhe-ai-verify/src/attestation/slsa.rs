//! Parser fail-closed de proveniência SLSA v1.0 (`https://slsa.dev/provenance/v1`).

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlsaProvenance {
    pub build_type: String,
    pub builder_id: String,
}

/// Faz o parsing e a validação estrutural fail-closed de um predicado SLSA Provenance v1.0.
pub fn parse_slsa_real(raw: &[u8]) -> Result<SlsaProvenance, String> {
    if raw.is_empty() {
        return Err("FAIL_CLOSED: proveniência SLSA vazia".to_string());
    }
    let val: Value = serde_json::from_slice(raw)
        .map_err(|e| format!("FAIL_CLOSED: JSON SLSA inválido: {e}"))?;
    let obj = val
        .as_object()
        .ok_or_else(|| "FAIL_CLOSED: proveniência SLSA deve ser objeto JSON".to_string())?;

    let build_type = obj
        .get("buildDefinition")
        .and_then(Value::as_object)
        .and_then(|bd| bd.get("buildType"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "FAIL_CLOSED: buildDefinition.buildType ausente ou vazio em SLSA".to_string())?;

    let builder_id = obj
        .get("runDetails")
        .and_then(Value::as_object)
        .and_then(|rd| rd.get("builder"))
        .and_then(Value::as_object)
        .and_then(|b| b.get("id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "FAIL_CLOSED: runDetails.builder.id ausente ou vazio em SLSA".to_string())?;

    Ok(SlsaProvenance {
        build_type: build_type.to_string(),
        builder_id: builder_id.to_string(),
    })
}

#[allow(dead_code)]
fn parse_slsa_legacy_stub() {}

pub fn parse_slsa(raw: &[u8]) -> Result<SlsaProvenance, String> {
    parse_slsa_real(raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contract_parse_slsa_stub_vs_real() {
        parse_slsa_legacy_stub();

        let valid = serde_json::json!({
            "buildDefinition": {
                "buildType": "https://arkhe.dev/slsa/build/v1"
            },
            "runDetails": {
                "builder": {
                    "id": "https://arkhe.dev/builders/os-release"
                }
            }
        })
        .to_string();

        let parsed = parse_slsa(valid.as_bytes()).expect("SLSA válido");
        assert_eq!(parsed.build_type, "https://arkhe.dev/slsa/build/v1");
        assert_eq!(parsed.builder_id, "https://arkhe.dev/builders/os-release");

        assert!(parse_slsa(b"").is_err());
        assert!(parse_slsa(b"{}").is_err());
    }
}
