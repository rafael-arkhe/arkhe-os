//! Validação estrutural ASN.1 DER fail-closed para certificados X.509 Fulcio.

/// Lê um elemento ASN.1 DER TLV (Tag-Length-Value) e retorna `(tag, value, rest)`.
fn parse_der_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), String> {
    if input.len() < 2 {
        return Err("FAIL_CLOSED: buffer DER truncado antes de tag/tamanho".to_string());
    }
    let tag = input[0];
    let len_byte = input[1];
    let (len, header_len) = if len_byte & 0x80 == 0 {
        (len_byte as usize, 2usize)
    } else {
        let num_octets = (len_byte & 0x7f) as usize;
        if num_octets == 0 || num_octets > 4 {
            return Err("FAIL_CLOSED: codificação de tamanho DER inválida ou indefinida".to_string());
        }
        if input.len() < 2 + num_octets {
            return Err("FAIL_CLOSED: octetos de tamanho DER truncados".to_string());
        }
        let mut val = 0usize;
        for &b in &input[2..2 + num_octets] {
            val = (val << 8) | (b as usize);
        }
        if val < 128 {
            return Err("FAIL_CLOSED: tamanho DER não canônico (forma longa para < 128)".to_string());
        }
        (val, 2 + num_octets)
    };
    let end = header_len
        .checked_add(len)
        .ok_or_else(|| "FAIL_CLOSED: overflow de tamanho DER".to_string())?;
    if end > input.len() {
        return Err("FAIL_CLOSED: payload DER truncado".to_string());
    }
    Ok((tag, &input[header_len..end], &input[end..]))
}

/// Valida um certificado X.509 codificado em DER (`Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }`).
pub fn validate_fulcio_cert_real(cert_der: &[u8]) -> Result<[u8; 32], String> {
    if cert_der.is_empty() {
        return Err("FAIL_CLOSED: certificado Fulcio DER vazio".to_string());
    }
    let (outer_tag, outer_val, trailing) = parse_der_tlv(cert_der)?;
    if outer_tag != 0x30 {
        return Err(format!(
            "FAIL_CLOSED: certificado X.509 deve iniciar com SEQUENCE (0x30), recebido 0x{outer_tag:02x}"
        ));
    }
    if !trailing.is_empty() {
        return Err("FAIL_CLOSED: bytes extras após o SEQUENCE do certificado X.509".to_string());
    }

    let (tbs_tag, tbs_val, rest) = parse_der_tlv(outer_val)?;
    if tbs_tag != 0x30 || tbs_val.is_empty() {
        return Err("FAIL_CLOSED: TBSCertificate ausente ou malformado".to_string());
    }
    let (alg_tag, alg_val, rest) = parse_der_tlv(rest)?;
    if alg_tag != 0x30 || alg_val.is_empty() {
        return Err("FAIL_CLOSED: signatureAlgorithm ausente ou malformado".to_string());
    }
    let (sig_tag, sig_val, rest) = parse_der_tlv(rest)?;
    if sig_tag != 0x03 || sig_val.len() < 2 {
        return Err("FAIL_CLOSED: signatureValue (BIT STRING) ausente ou malformado".to_string());
    }
    if !rest.is_empty() {
        return Err("FAIL_CLOSED: campos inesperados no certificado X.509".to_string());
    }

    Ok(*blake3::hash(cert_der).as_bytes())
}

#[allow(dead_code)]
fn validate_fulcio_cert_legacy_stub(_cert_der: &[u8]) -> Result<(), String> {
    Ok(())
}

pub fn validate_fulcio_cert(cert_der: &[u8]) -> Result<(), String> {
    validate_fulcio_cert_real(cert_der).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_minimal_x509_der() -> Vec<u8> {
        let tbs = [0x30u8, 0x03, 0x02, 0x01, 0x01];
        let alg = [0x30u8, 0x03, 0x06, 0x01, 0x01];
        let sig = [0x03u8, 0x04, 0x00, 0xaa, 0xbb, 0xcc];
        let mut inner = Vec::new();
        inner.extend_from_slice(&tbs);
        inner.extend_from_slice(&alg);
        inner.extend_from_slice(&sig);
        let mut cert = vec![0x30u8, inner.len() as u8];
        cert.extend_from_slice(&inner);
        cert
    }

    #[test]
    fn contract_validate_fulcio_cert_stub_vs_real() {
        let valid = sample_minimal_x509_der();
        let tampered = b"not-a-der-cert";

        assert!(validate_fulcio_cert_legacy_stub(tampered).is_ok());

        assert!(validate_fulcio_cert(&valid).is_ok());
        assert!(validate_fulcio_cert(tampered).is_err());
        assert!(validate_fulcio_cert(b"").is_err());
    }
}
