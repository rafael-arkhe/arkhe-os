//! Validação fail-closed de checkpoint assinado Rekor (formato Signed Note).

/// Valida a estrutura mínima de um checkpoint Signed Note Rekor:
/// `origin\ntree_size\nroot_hash\n\n— signer_name signature`.
pub fn verify_checkpoint(checkpoint: &str) -> Result<(), String> {
    let trimmed = checkpoint.trim();
    if trimmed.is_empty() {
        return Err("FAIL_CLOSED: checkpoint Rekor vazio".to_string());
    }
    let (body, sigs) = trimmed
        .split_once("\n\n")
        .ok_or_else(|| "FAIL_CLOSED: checkpoint Rekor sem separador de assinatura".to_string())?;
    let mut lines = body.lines();
    let origin = lines.next().unwrap_or_default().trim();
    let tree_size = lines
        .next()
        .unwrap_or_default()
        .trim()
        .parse::<u64>()
        .map_err(|_| "FAIL_CLOSED: tree_size inválido no checkpoint Rekor".to_string())?;
    let root_hash = lines.next().unwrap_or_default().trim();
    if origin.is_empty() || tree_size == 0 || root_hash.len() < 16 {
        return Err("FAIL_CLOSED: corpo de checkpoint Rekor incompleto ou inválido".to_string());
    }
    let has_sig_line = sigs
        .lines()
        .any(|l| l.starts_with('—') || l.starts_with("--"));
    if !has_sig_line {
        return Err("FAIL_CLOSED: checkpoint Rekor sem linha de assinatura".to_string());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_checkpoint_rejects_empty_and_accepts_signed_note() {
        assert!(verify_checkpoint("").is_err());
        assert!(verify_checkpoint("invalid").is_err());
        let valid = "rekor.sigstore.dev - 12345\n42\nYWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo=\n\n— rekor.sigstore.dev AAAA";
        assert!(verify_checkpoint(valid).is_ok());
    }
}
