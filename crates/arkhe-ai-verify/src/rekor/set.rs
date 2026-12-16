//! Validação fail-closed de Signed Entry Timestamp (SET) Rekor.

use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct SignedEntryTimestamp {
    #[serde(rename = "signedEntryTimestamp")]
    signed_entry_timestamp: String,
    #[serde(rename = "logID")]
    log_id: String,
    #[serde(rename = "integratedTime")]
    integrated_time: i64,
}

/// Valida um Signed Entry Timestamp (SET) JSON de forma fail-closed.
pub fn verify_set(set: &str) -> Result<(), String> {
    let trimmed = set.trim();
    if trimmed.is_empty() {
        return Err("FAIL_CLOSED: SET Rekor vazio".to_string());
    }
    let parsed: SignedEntryTimestamp = serde_json::from_str(trimmed)
        .map_err(|e| format!("FAIL_CLOSED: JSON de SET Rekor inválido: {e}"))?;
    if parsed.signed_entry_timestamp.trim().len() < 16 {
        return Err("FAIL_CLOSED: signedEntryTimestamp ausente ou truncado".to_string());
    }
    if parsed.log_id.trim().len() < 32 {
        return Err("FAIL_CLOSED: logID ausente ou inválido no SET".to_string());
    }
    if parsed.integrated_time <= 0 {
        return Err("FAIL_CLOSED: integratedTime inválido no SET".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_set_rejects_empty_and_accepts_valid_set() {
        assert!(verify_set("").is_err());
        assert!(verify_set("{}").is_err());
        let valid = serde_json::json!({
            "signedEntryTimestamp": "MEUCIQDx1234567890abcdef",
            "logID": "a".repeat(64),
            "integratedTime": 1735689600
        })
        .to_string();
        assert!(verify_set(&valid).is_ok());
    }
}
