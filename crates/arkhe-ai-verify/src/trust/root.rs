use serde::{Deserialize, Serialize};
use std::path::Path;

/// Raiz de confiança verificada carregada em modo fail-closed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustRoot {
    pub schema_version: String,
    pub tlogs: Vec<String>,
    pub certificate_authorities: Vec<String>,
}

/// Implementação legada (stub) a ser restringida/removida no commit 4/4.
pub fn load_trust_root_stub() -> Result<(), String> {
    Ok(()) // Dummy implementation
}

/// Carrega e valida a raiz de confiança definida em `ARKHE_TRUST_ROOT_PATH` (fail-closed).
pub fn load_trust_root() -> Result<TrustRoot, String> {
    load_trust_root_real()
}

/// Faz o parsing e validação fail-closed de uma raiz de confiança JSON.
pub fn parse_trust_root_real(raw: &str) -> Result<TrustRoot, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("FAIL_CLOSED: trust root vazio".into());
    }
    let root: TrustRoot = serde_json::from_str(trimmed)
        .map_err(|e| format!("FAIL_CLOSED: JSON de trust root inválido: {e}"))?;
    if root.schema_version.trim().is_empty() {
        return Err("FAIL_CLOSED: schema_version ausente no trust root".into());
    }
    if root.tlogs.is_empty() && root.certificate_authorities.is_empty() {
        return Err(
            "FAIL_CLOSED: trust root sem tlogs nem autoridades certificadoras configuradas".into(),
        );
    }
    if root.tlogs.iter().any(|t| t.trim().is_empty())
        || root
            .certificate_authorities
            .iter()
            .any(|ca| ca.trim().is_empty())
    {
        return Err("FAIL_CLOSED: entrada vazia em tlogs ou certificate_authorities".into());
    }
    Ok(root)
}

/// Carrega e valida a raiz de confiança a partir de um arquivo em disco (fail-closed).
pub fn load_trust_root_from_path(path: &Path) -> Result<TrustRoot, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("FAIL_CLOSED: falha ao ler trust root em {}: {e}", path.display()))?;
    parse_trust_root_real(&raw)
}

/// Carrega e valida a raiz de confiança definida em `ARKHE_TRUST_ROOT_PATH` (fail-closed).
pub fn load_trust_root_real() -> Result<TrustRoot, String> {
    let path = std::env::var("ARKHE_TRUST_ROOT_PATH").map_err(|_| {
        "FAIL_CLOSED: variável ARKHE_TRUST_ROOT_PATH ausente para carregar trust root".to_string()
    })?;
    if path.trim().is_empty() {
        return Err("FAIL_CLOSED: ARKHE_TRUST_ROOT_PATH vazio".into());
    }
    load_trust_root_from_path(Path::new(&path))
}

#[cfg(test)]
mod contract_tests {
    use super::*;

    fn assert_trust_root_contract<F>(name: &str, check_invalid: F, expect_fail_closed: bool)
    where
        F: Fn(&str) -> Result<(), String>,
    {
        let invalid_inputs = ["", "{}", r#"{"schema_version":"1.0","tlogs":[],"certificate_authorities":[]}"#];
        for input in invalid_inputs {
            let res = check_invalid(input);
            if expect_fail_closed {
                assert!(
                    res.is_err(),
                    "implementação {name} deveria rejeitar entrada inválida: {input}"
                );
            } else {
                assert!(res.is_ok(), "stub {name} retorna Ok(()) incondicionalmente");
            }
        }
    }

    #[test]
    fn contract_load_trust_root_parametrizado_stub_vs_real() {
        assert_trust_root_contract("stub", |_| load_trust_root_stub(), false);
        assert_trust_root_contract("real", |raw| parse_trust_root_real(raw).map(|_| ()), true);

        let valid = r#"{"schema_version":"1.0","tlogs":["rekor.sigstore.dev"],"certificate_authorities":["fulcio.sigstore.dev"]}"#;
        let parsed = parse_trust_root_real(valid).expect("trust root válido deve passar");
        assert_eq!(parsed.tlogs.len(), 1);
    }
}
