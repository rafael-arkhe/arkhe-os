use serde::{Deserialize, Serialize};

/// Documento SBOM (SPDX ou CycloneDX) validado em modo fail-closed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SbomDocument {
    pub format: String,
    pub spec_version: String,
    pub component_count: usize,
}

/// Stub legado a ser restringido no commit 4/4.
pub fn parse_sbom_stub() {}

/// Faz parsing e validação fail-closed de um documento SBOM JSON (SPDX ou CycloneDX).
pub fn parse_sbom(raw: &str) -> Result<SbomDocument, String> {
    parse_sbom_real(raw)
}

/// Faz parsing e validação fail-closed de um documento SBOM JSON (SPDX ou CycloneDX).
pub fn parse_sbom_real(raw: &str) -> Result<SbomDocument, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("FAIL_CLOSED: documento SBOM vazio".into());
    }
    let val: serde_json::Value = serde_json::from_str(trimmed)
        .map_err(|e| format!("FAIL_CLOSED: JSON SBOM inválido: {e}"))?;
    let obj = val
        .as_object()
        .ok_or_else(|| "FAIL_CLOSED: documento SBOM deve ser um objeto JSON".to_string())?;

    if let Some(spdx_ver) = obj.get("spdxVersion").and_then(|v| v.as_str()) {
        let packages = obj
            .get("packages")
            .and_then(|v| v.as_array())
            .ok_or_else(|| "FAIL_CLOSED: SBOM SPDX sem lista 'packages'".to_string())?;
        if packages.is_empty() {
            return Err("FAIL_CLOSED: SBOM SPDX sem pacotes declarados".into());
        }
        return Ok(SbomDocument {
            format: "SPDX".into(),
            spec_version: spdx_ver.to_string(),
            component_count: packages.len(),
        });
    }

    if obj.get("bomFormat").and_then(|v| v.as_str()) == Some("CycloneDX") {
        let spec_ver = obj
            .get("specVersion")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| "FAIL_CLOSED: SBOM CycloneDX sem specVersion".to_string())?;
        let components = obj
            .get("components")
            .and_then(|v| v.as_array())
            .ok_or_else(|| "FAIL_CLOSED: SBOM CycloneDX sem lista 'components'".to_string())?;
        if components.is_empty() {
            return Err("FAIL_CLOSED: SBOM CycloneDX sem componentes declarados".into());
        }
        return Ok(SbomDocument {
            format: "CycloneDX".into(),
            spec_version: spec_ver.to_string(),
            component_count: components.len(),
        });
    }

    Err("FAIL_CLOSED: formato SBOM não reconhecido (esperado SPDX ou CycloneDX)".into())
}

#[cfg(test)]
mod contract_tests {
    use super::*;

    fn assert_sbom_contract<F>(name: &str, parser: F, expect_fail_closed: bool)
    where
        F: Fn(&str) -> Result<(), String>,
    {
        for invalid in ["", "{}", r#"{"spdxVersion":"SPDX-2.3","packages":[]}"#] {
            let res = parser(invalid);
            if expect_fail_closed {
                assert!(res.is_err(), "{name} deveria rejeitar entrada inválida: {invalid}");
            } else {
                assert!(res.is_ok(), "stub {name} ignora entradas inválidas");
            }
        }
    }

    #[test]
    fn contract_parse_sbom_parametrizado_stub_vs_real() {
        assert_sbom_contract("stub", |_| { parse_sbom_stub(); Ok(()) }, false);
        assert_sbom_contract("real", |raw| parse_sbom(raw).map(|_| ()), true);

        let valid = r#"{"spdxVersion":"SPDX-2.3","packages":[{"name":"arkhe-os"}]}"#;
        let doc = parse_sbom_real(valid).expect("SBOM SPDX válido deve passar");
        assert_eq!(doc.format, "SPDX");
        assert_eq!(doc.component_count, 1);
    }
}
