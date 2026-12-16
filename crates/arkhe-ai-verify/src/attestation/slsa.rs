use serde::{Deserialize, Serialize};

/// Proveniência SLSA v0.2 / v1.0 validada em modo fail-closed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlsaProvenance {
    pub version: String,
    pub build_type: String,
    pub builder_id: String,
}

/// Stub legado a ser restringido no commit 4/4.
pub fn parse_slsa_stub() {}

/// Faz parsing e validação fail-closed de um predicado de proveniência SLSA v0.2 ou v1.0.
pub fn parse_slsa(raw: &str) -> Result<SlsaProvenance, String> {
    parse_slsa_real(raw)
}

/// Faz parsing e validação fail-closed de um predicado de proveniência SLSA v0.2 ou v1.0.
pub fn parse_slsa_real(raw: &str) -> Result<SlsaProvenance, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("FAIL_CLOSED: proveniência SLSA vazia".into());
    }
    let val: serde_json::Value = serde_json::from_str(trimmed)
        .map_err(|e| format!("FAIL_CLOSED: JSON SLSA inválido: {e}"))?;
    let obj = val
        .as_object()
        .ok_or_else(|| "FAIL_CLOSED: proveniência SLSA deve ser um objeto JSON".to_string())?;

    // SLSA v1.0: buildDefinition.buildType + runDetails.builder.id
    if let (Some(build_def), Some(run_details)) =
        (obj.get("buildDefinition"), obj.get("runDetails"))
    {
        let build_type = build_def
            .get("buildType")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| "FAIL_CLOSED: SLSA v1.0 sem buildDefinition.buildType".to_string())?;
        let builder_id = run_details
            .get("builder")
            .and_then(|b| b.get("id"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| "FAIL_CLOSED: SLSA v1.0 sem runDetails.builder.id".to_string())?;
        return Ok(SlsaProvenance {
            version: "1.0".into(),
            build_type: build_type.to_string(),
            builder_id: builder_id.to_string(),
        });
    }

    // SLSA v0.2: buildType + builder.id
    let build_type = obj
        .get("buildType")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "FAIL_CLOSED: SLSA sem buildType válido".to_string())?;
    let builder_id = obj
        .get("builder")
        .and_then(|b| b.get("id"))
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| "FAIL_CLOSED: SLSA sem builder.id válido".to_string())?;

    Ok(SlsaProvenance {
        version: "0.2".into(),
        build_type: build_type.to_string(),
        builder_id: builder_id.to_string(),
    })
}

#[cfg(test)]
mod contract_tests {
    use super::*;

    fn assert_slsa_contract<F>(name: &str, parser: F, expect_fail_closed: bool)
    where
        F: Fn(&str) -> Result<(), String>,
    {
        for invalid in ["", "{}", r#"{"buildType":""}"#] {
            let res = parser(invalid);
            if expect_fail_closed {
                assert!(res.is_err(), "{name} deveria rejeitar entrada inválida: {invalid}");
            } else {
                assert!(res.is_ok(), "stub {name} ignora entradas inválidas");
            }
        }
    }

    #[test]
    fn contract_parse_slsa_parametrizado_stub_vs_real() {
        assert_slsa_contract("stub", |_| { parse_slsa_stub(); Ok(()) }, false);
        assert_slsa_contract("real", |raw| parse_slsa(raw).map(|_| ()), true);

        let valid = r#"{
            "buildDefinition": {"buildType": "https://arkhe.org/build/v1"},
            "runDetails": {"builder": {"id": "https://github.com/actions/runner"}}
        }"#;
        let prov = parse_slsa_real(valid).expect("SLSA v1.0 válido deve passar");
        assert_eq!(prov.version, "1.0");
    }
}
