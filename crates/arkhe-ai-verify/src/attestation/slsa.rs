/// Faz parsing e validação fail-closed de proveniência SLSA em JSON.
pub fn parse_slsa(raw: &[u8]) -> Result<serde_json::Value, String> {
    if raw.is_empty() {
        return Err("FAIL_CLOSED: proveniência SLSA vazia".into());
    }
    let val: serde_json::Value = serde_json::from_slice(raw)
        .map_err(|e| format!("FAIL_CLOSED: JSON SLSA inválido: {e}"))?;

    let has_slsa_predicate_type = val
        .get("predicateType")
        .and_then(|v| v.as_str())
        .map(|s| s.contains("slsa.dev/provenance"))
        .unwrap_or(false);
    let has_build_def = val.get("buildDefinition").is_some()
        || val
            .get("predicate")
            .and_then(|p| p.get("buildDefinition"))
            .is_some();

    if !has_slsa_predicate_type && !has_build_def {
        return Err("FAIL_CLOSED: documento não contém proveniência SLSA válida".into());
    }
    Ok(val)
}
