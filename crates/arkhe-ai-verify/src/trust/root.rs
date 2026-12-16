use arkhe_verify_primitives::{decode_fixed_hex, parse_verifying_key, ED25519_PUBLIC_KEY_LEN};

/// Faz parsing e validação criptográfica estrita (fail-closed) de um trust root JSON
/// contendo chaves públicas Ed25519 em hexadecimal, delegando para `arkhe-verify-primitives`.
pub fn parse_trust_root_json(raw_json: &str) -> Result<Vec<[u8; ED25519_PUBLIC_KEY_LEN]>, String> {
    let trimmed = raw_json.trim();
    if trimmed.is_empty() {
        return Err("FAIL_CLOSED: trust root JSON vazio".into());
    }
    let hex_keys: Vec<String> = serde_json::from_str(trimmed)
        .map_err(|e| format!("FAIL_CLOSED: trust root JSON malformado: {e}"))?;
    if hex_keys.is_empty() {
        return Err("FAIL_CLOSED: trust root não contém nenhuma chave confiável".into());
    }

    let mut keys = Vec::with_capacity(hex_keys.len());
    for (idx, hex_key) in hex_keys.iter().enumerate() {
        let raw: [u8; ED25519_PUBLIC_KEY_LEN] = decode_fixed_hex(hex_key).map_err(|e| {
            format!("FAIL_CLOSED: chave #{idx} do trust root inválida em hex: {e}")
        })?;
        parse_verifying_key(&raw).map_err(|e| {
            format!("FAIL_CLOSED: chave pública Ed25519 #{idx} do trust root rejeitada: {e}")
        })?;
        keys.push(raw);
    }
    Ok(keys)
}

/// Carrega e valida o trust root a partir da variável de ambiente `ARKHE_TRUST_ROOT_JSON`.
/// Falha de forma determinística (fail-closed) se ausente ou inválido.
pub fn load_trust_root() -> Result<(), String> {
    let raw = std::env::var("ARKHE_TRUST_ROOT_JSON")
        .map_err(|_| "FAIL_CLOSED: variável ARKHE_TRUST_ROOT_JSON não configurada".to_string())?;
    parse_trust_root_json(&raw).map(|_| ())
}

/// Stub legado restrito estritamente a `#[cfg(test)]` — indisponível em builds de produção.
#[cfg(test)]
pub fn legacy_stub_load_trust_root() -> Result<(), String> {
    Ok(())
}
