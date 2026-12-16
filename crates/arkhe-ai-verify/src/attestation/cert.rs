/// Implementação legada (stub) a ser restringida no commit 4/4.
pub fn validate_fulcio_cert_stub(_cert_der: &[u8]) -> Result<(), String> {
    Ok(())
}

/// Valida um certificado X.509 Fulcio em formato DER de forma fail-closed.
pub fn validate_fulcio_cert(cert_der: &[u8]) -> Result<(), String> {
    validate_fulcio_cert_real(cert_der)
}

fn parse_der_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), String> {
    if input.len() < 2 {
        return Err("FAIL_CLOSED: certificado DER truncado".into());
    }
    let tag = input[0];
    let len_byte = input[1];
    let (len, header_len) = if len_byte & 0x80 == 0 {
        (len_byte as usize, 2usize)
    } else {
        let count = (len_byte & 0x7f) as usize;
        if count == 0 || count > 4 || input.len() < 2 + count {
            return Err("FAIL_CLOSED: comprimento DER inválido ou indefinido".into());
        }
        let mut len = 0usize;
        for &b in &input[2..2 + count] {
            len = (len << 8) | (b as usize);
        }
        if len < 128 {
            return Err("FAIL_CLOSED: codificação DER de comprimento não canônica".into());
        }
        (len, 2 + count)
    };
    if input.len() < header_len + len {
        return Err("FAIL_CLOSED: payload DER excede tamanho do buffer".into());
    }
    Ok((
        tag,
        &input[header_len..header_len + len],
        &input[header_len + len..],
    ))
}

/// Valida estruturalmente um certificado X.509 Fulcio em formato DER (fail-closed).
///
/// Exige um envelope `Certificate ::= SEQUENCE { tbsCertificate SEQUENCE,
/// signatureAlgorithm SEQUENCE, signatureValue BIT STRING }` sem bytes excedentes
/// e com todos os três componentes não vazios.
pub fn validate_fulcio_cert_real(cert_der: &[u8]) -> Result<(), String> {
    if cert_der.is_empty() {
        return Err("FAIL_CLOSED: certificado Fulcio DER vazio".into());
    }
    let (outer_tag, outer_body, outer_rest) = parse_der_tlv(cert_der)?;
    if outer_tag != 0x30 {
        return Err("FAIL_CLOSED: certificado X.509 DER deve iniciar com SEQUENCE (0x30)".into());
    }
    if !outer_rest.is_empty() {
        return Err("FAIL_CLOSED: bytes excedentes após certificado X.509 DER".into());
    }

    let (tbs_tag, tbs_body, rest) = parse_der_tlv(outer_body)?;
    if tbs_tag != 0x30 || tbs_body.is_empty() {
        return Err("FAIL_CLOSED: TBSCertificate ausente ou inválido no certificado Fulcio".into());
    }
    let (alg_tag, alg_body, rest) = parse_der_tlv(rest)?;
    if alg_tag != 0x30 || alg_body.is_empty() {
        return Err("FAIL_CLOSED: signatureAlgorithm ausente ou inválido no certificado Fulcio".into());
    }
    let (sig_tag, sig_body, rest) = parse_der_tlv(rest)?;
    if sig_tag != 0x03 || sig_body.len() < 2 {
        return Err("FAIL_CLOSED: signatureValue BIT STRING ausente ou inválido".into());
    }
    if !rest.is_empty() {
        return Err("FAIL_CLOSED: campos inesperados no certificado X.509 DER".into());
    }
    Ok(())
}

#[cfg(test)]
mod contract_tests {
    use super::*;

    fn sample_valid_x509_der() -> Vec<u8> {
        let tbs = [0x30, 0x03, 0x02, 0x01, 0x02];
        let alg = [0x30, 0x03, 0x06, 0x01, 0x01];
        let sig = [0x03, 0x04, 0x00, 0xaa, 0xbb, 0xcc];
        let mut body = Vec::new();
        body.extend_from_slice(&tbs);
        body.extend_from_slice(&alg);
        body.extend_from_slice(&sig);
        let mut cert = vec![0x30, body.len() as u8];
        cert.extend_from_slice(&body);
        cert
    }

    fn assert_cert_contract<F>(name: &str, validator: F, expect_fail_closed: bool)
    where
        F: Fn(&[u8]) -> Result<(), String>,
    {
        let invalid: &[&[u8]] = &[b"", b"not-a-cert", &[0x30, 0x02, 0x01]];
        for bytes in invalid {
            let res = validator(bytes);
            if expect_fail_closed {
                assert!(res.is_err(), "{name} deveria rejeitar certificado inválido");
            } else {
                assert!(res.is_ok(), "stub {name} aceita qualquer entrada");
            }
        }
    }

    #[test]
    fn contract_validate_fulcio_cert_parametrizado_stub_vs_real() {
        assert_cert_contract("stub", validate_fulcio_cert_stub, false);
        assert_cert_contract("real", validate_fulcio_cert, true);

        let valid = sample_valid_x509_der();
        assert!(validate_fulcio_cert_real(&valid).is_ok());
    }
}
