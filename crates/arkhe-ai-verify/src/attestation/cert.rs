/// Valida estruturalmente um certificado Fulcio X.509 em codificação ASN.1 DER (fail-closed).
///
/// Rejeita buffers vazios, não-DER (tag diferente de SEQUENCE `0x30`), comprimentos
/// truncados ou inválidos e payloads abaixo do tamanho mínimo de um certificado X.509.
pub fn validate_fulcio_cert(cert_der: &[u8]) -> Result<(), String> {
    if cert_der.is_empty() {
        return Err("FAIL_CLOSED: certificado Fulcio DER vazio".into());
    }
    if cert_der.len() < 64 {
        return Err(format!(
            "FAIL_CLOSED: certificado Fulcio DER muito curto ({} bytes)",
            cert_der.len()
        ));
    }
    if cert_der[0] != 0x30 {
        return Err(format!(
            "FAIL_CLOSED: tag ASN.1 inválida no certificado Fulcio (esperado 0x30 SEQUENCE, recebido 0x{:02x})",
            cert_der[0]
        ));
    }

    // Decodificação estrita do comprimento DER (short-form ou long-form)
    let len_byte = cert_der[1];
    let (header_len, content_len) = if len_byte & 0x80 == 0 {
        (2usize, len_byte as usize)
    } else {
        let num_octets = (len_byte & 0x7f) as usize;
        if num_octets == 0 || num_octets > 4 || cert_der.len() < 2 + num_octets {
            return Err("FAIL_CLOSED: cabeçalho de comprimento DER inválido no certificado Fulcio".into());
        }
        let mut len = 0usize;
        for &b in &cert_der[2..2 + num_octets] {
            len = (len << 8) | (b as usize);
        }
        (2 + num_octets, len)
    };

    if header_len + content_len != cert_der.len() {
        return Err(format!(
            "FAIL_CLOSED: comprimento DER inconsistente no certificado Fulcio (declarado {}, real {})",
            header_len + content_len,
            cert_der.len()
        ));
    }

    // TBSCertificate interno também deve iniciar com SEQUENCE (0x30)
    if cert_der[header_len] != 0x30 {
        return Err("FAIL_CLOSED: TBSCertificate interno não inicia com ASN.1 SEQUENCE".into());
    }

    Ok(())
}

/// Stub legado restrito estritamente a `#[cfg(test)]` — indisponível em builds de produção.
#[cfg(test)]
pub fn legacy_stub_validate_fulcio_cert(_cert_der: &[u8]) -> Result<(), String> {
    Ok(())
}
