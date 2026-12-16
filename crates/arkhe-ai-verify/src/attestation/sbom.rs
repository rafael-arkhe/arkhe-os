//! Parser fail-closed de documentos SBOM (SPDX e CycloneDX JSON).

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SbomFormat {
    Spdx,
    CycloneDx,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SbomDocument {
    pub format: SbomFormat,
    pub spec_version: String,
    pub component_count: usize,
}

/// Faz o parsing e a validação estrutural fail-closed de um SBOM SPDX ou CycloneDX.
pub fn parse_sbom_real(raw: &[u8]) -> Result<SbomDocument, String> {
    if raw.is_empty() {
        return Err("FAIL_CLOSED: documento SBOM vazio".to_string());
    }
    let val: Value = serde_json::from_slice(raw)
        .map_err(|e| format!("FAIL_CLOSED: JSON de SBOM inválido: {e}"))?;
    let obj = val
        .as_object()
        .ok_or_else(|| "FAIL_CLOSED: SBOM deve ser objeto JSON".to_string())?;

    if let Some(spdx_ver) = obj.get("spdxVersion").and_then(Value::as_str) {
        if !spdx_ver.starts_with("SPDX-") {
            return Err(format!(
                "FAIL_CLOSED: spdxVersion inválido: '{spdx_ver}'"
            ));
        }
        let packages = obj
            .get("packages")
            .and_then(Value::as_array)
            .ok_or_else(|| "FAIL_CLOSED: SBOM SPDX sem lista 'packages'".to_string())?;
        if packages.is_empty() {
            return Err("FAIL_CLOSED: SBOM SPDX sem pacotes declarados".to_string());
        }
        return Ok(SbomDocument {
            format: SbomFormat::Spdx,
            spec_version: spdx_ver.to_string(),
            component_count: packages.len(),
        });
    }

    if obj.get("bomFormat").and_then(Value::as_str) == Some("CycloneDX") {
        let spec_ver = obj
            .get("specVersion")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "FAIL_CLOSED: SBOM CycloneDX sem specVersion".to_string())?;
        let components = obj
            .get("components")
            .and_then(Value::as_array)
            .ok_or_else(|| "FAIL_CLOSED: SBOM CycloneDX sem lista 'components'".to_string())?;
        if components.is_empty() {
            return Err("FAIL_CLOSED: SBOM CycloneDX sem componentes declarados".to_string());
        }
        return Ok(SbomDocument {
            format: SbomFormat::CycloneDx,
            spec_version: spec_ver.to_string(),
            component_count: components.len(),
        });
    }

    Err("FAIL_CLOSED: formato SBOM não reconhecido (esperado SPDX ou CycloneDX)".to_string())
}

#[allow(dead_code)]
fn parse_sbom_legacy_stub() {}

pub fn parse_sbom(raw: &[u8]) -> Result<SbomDocument, String> {
    parse_sbom_real(raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contract_parse_sbom_stub_vs_real() {
        parse_sbom_legacy_stub();

        let spdx = serde_json::json!({
            "spdxVersion": "SPDX-2.3",
            "name": "arkhe-model-sbom",
            "packages": [{"name": "arkhe-os", "versionInfo": "0.1.0"}]
        })
        .to_string();
        let parsed = parse_sbom(spdx.as_bytes()).expect("SPDX válido");
        assert_eq!(parsed.format, SbomFormat::Spdx);
        assert_eq!(parsed.component_count, 1);

        assert!(parse_sbom(b"").is_err());
        assert!(parse_sbom(b"{}").is_err());
    }
}
