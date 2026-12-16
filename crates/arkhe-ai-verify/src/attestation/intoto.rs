/// Faz parsing e validação fail-closed de uma declaração in-toto v1 em JSON.
pub fn parse_intoto(raw: &[u8]) -> Result<serde_json::Value, String> {
    if raw.is_empty() {
        return Err("FAIL_CLOSED: declaração in-toto vazia".into());
    }
    let val: serde_json::Value = serde_json::from_slice(raw)
        .map_err(|e| format!("FAIL_CLOSED: JSON in-toto inválido: {e}"))?;
    let stmt_type = val
        .get("_type")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "FAIL_CLOSED: campo '_type' ausente na declaração in-toto".to_string())?;
    if !stmt_type.starts_with("https://in-toto.io/Statement/") {
        return Err(format!(
            "FAIL_CLOSED: '_type' in-toto não reconhecido: {stmt_type}"
        ));
    }
    let subjects = val
        .get("subject")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "FAIL_CLOSED: campo 'subject' ausente na declaração in-toto".to_string())?;
    if subjects.is_empty() {
        return Err("FAIL_CLOSED: declaração in-toto sem nenhum subject".into());
    }
    let predicate_type = val
        .get("predicateType")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if predicate_type.is_empty() {
        return Err("FAIL_CLOSED: campo 'predicateType' ausente na declaração in-toto".into());
    }
    Ok(val)
}
