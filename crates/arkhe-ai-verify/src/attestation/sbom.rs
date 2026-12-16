/// Faz parsing e validação fail-closed de um documento SBOM (CycloneDX ou SPDX) em JSON.
pub fn parse_sbom(raw: &[u8]) -> Result<serde_json::Value, String> {
    if raw.is_empty() {
        return Err("FAIL_CLOSED: documento SBOM vazio".into());
    }
    let val: serde_json::Value = serde_json::from_slice(raw)
        .map_err(|e| format!("FAIL_CLOSED: JSON SBOM inválido: {e}"))?;

    let is_cyclonedx = val.get("bomFormat").and_then(|v| v.as_str()) == Some("CycloneDX");
    let is_spdx = val
        .get("spdxVersion")
        .and_then(|v| v.as_str())
        .map(|s| s.starts_with("SPDX-"))
        .unwrap_or(false);

    if !is_cyclonedx && !is_spdx {
        return Err("FAIL_CLOSED: formato SBOM não reconhecido (esperado CycloneDX ou SPDX)".into());
    }
    Ok(val)
}
