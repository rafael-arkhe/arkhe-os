//! Canonicalização determinística `USF-CANON-1` delegada ao SSOT `usf-contracts::canon`.
//!
//! Toda a lógica de validação estrita (`USF-CANON-1`), serialização **RFC 8785 (JCS)**
//! e cálculo de digest `SHA-256` é provida diretamente por
//! `rafael-arkhe/arkhe-chain/kernel/usf-contracts` (`usf_contracts::canon`).
//!
//! Este módulo mantém apenas a adaptação de fronteira para `UsfError` e os modos de
//! canonicalização do runtime OS (`CanonicalizationMode`, prefixo `sha256:<64 hex>`).

use serde::de::DeserializeOwned;
use serde::Serialize;
use unicode_normalization::UnicodeNormalization;
use usf_contracts::UsfContractError;

pub use usf_contracts::canon::{
    canonical_jcs_bytes, canonical_jcs_string, from_strict_json, parse_strict_json_value,
    sha256_bytes_hex, sha256_jcs_hex, validate_canon_value, validate_nfc, validate_sha256_hex,
    JSON_SAFE_INT_MAX, JSON_SAFE_INT_MIN, JSON_SAFE_UINT_MAX,
};

use crate::contracts::{CanonicalizationMode, UsfError};

/// Valida entrada como `UTF-8` válido e normaliza em Unicode `NFC`.
pub fn canonicalize_utf8_nfc_bytes(input: &[u8]) -> Result<String, UsfError> {
    let text = std::str::from_utf8(input).map_err(|err| UsfError::InvalidUtf8 {
        detail: err.to_string(),
    })?;
    let normalized = normalize_nfc(text);
    validate_nfc(&normalized, "$").map_err(map_contract_error)?;
    Ok(normalized)
}

/// Normaliza uma string `UTF-8` em Unicode `NFC`.
pub fn normalize_nfc(input: &str) -> String {
    input.nfc().collect()
}

/// Calcula o digest `SHA-256` no formato normativo `sha256:<64 hex lowercase>`,
/// delegando o cálculo ao SSOT `usf_contracts::canon::sha256_bytes_hex`.
pub fn sha256_digest(bytes: &[u8]) -> String {
    format!("sha256:{}", sha256_bytes_hex(bytes))
}

/// Aplica o modo de canonicalização declarado em `AC` e retorna os bytes canônicos.
pub fn canonicalize_payload(
    raw_bytes: &[u8],
    mode: CanonicalizationMode,
) -> Result<Vec<u8>, UsfError> {
    match mode {
        CanonicalizationMode::RawBytes => Ok(raw_bytes.to_vec()),
        CanonicalizationMode::Utf8NfcText => {
            let normalized = canonicalize_utf8_nfc_bytes(raw_bytes)?;
            Ok(normalized.into_bytes())
        }
        CanonicalizationMode::Utf8NfcRfc8785Jcs => {
            let canonical_json = canonicalize_jcs_bytes(raw_bytes)?;
            Ok(canonical_json.into_bytes())
        }
    }
}

/// Calcula o digest `SHA-256` de um payload após a canonicalização declarada em `AC`.
pub fn digest_for_mode(raw_bytes: &[u8], mode: CanonicalizationMode) -> Result<String, UsfError> {
    let canonical = canonicalize_payload(raw_bytes, mode)?;
    Ok(sha256_digest(&canonical))
}

/// Valida `UTF-8`, normaliza `NFC`, rejeita chaves duplicadas e números não finitos
/// e serializa em **RFC 8785 (JCS)** via `usf_contracts::canon`.
pub fn canonicalize_jcs_bytes(raw_bytes: &[u8]) -> Result<String, UsfError> {
    let normalized = canonicalize_utf8_nfc_bytes(raw_bytes)?;
    canonicalize_jcs_str(&normalized)
}

/// Canonicaliza um texto JSON em **RFC 8785 (JCS)** após normalização `NFC`,
/// delegando o parsing estrito e a serialização canônica ao SSOT `usf_contracts::canon`.
pub fn canonicalize_jcs_str(raw: &str) -> Result<String, UsfError> {
    let normalized = normalize_nfc(raw);
    let prepared = preprocess_jcs_input(&normalized)?;
    let value = parse_strict_json_value(&prepared).map_err(map_contract_error)?;
    canonical_jcs_string(&value).map_err(map_contract_error)
}

/// Calcula o digest `SHA-256` canônico (`UTF-8` + `NFC` + `RFC 8785 JCS`) de bytes JSON.
pub fn canonical_json_digest_bytes(raw_bytes: &[u8]) -> Result<String, UsfError> {
    let canonical = canonicalize_jcs_bytes(raw_bytes)?;
    Ok(sha256_digest(canonical.as_bytes()))
}

/// Calcula o digest `SHA-256` canônico (`NFC` + `RFC 8785 JCS`) de um valor serializável.
pub fn canonical_struct_digest<T: Serialize>(value: &T) -> Result<String, UsfError> {
    let canonical = canonicalize_struct(value)?;
    Ok(sha256_digest(canonical.as_bytes()))
}

/// Serializa um tipo `Serialize` para JSON canônico **RFC 8785 (JCS)** com `NFC`,
/// delegando a serialização JCS ao SSOT `usf_contracts::canon::canonical_jcs_string`.
pub fn canonicalize_struct<T: Serialize>(value: &T) -> Result<String, UsfError> {
    match canonical_jcs_string(value) {
        Ok(canonical) => Ok(canonical),
        Err(UsfContractError::NonNfcString { .. }) => {
            let raw = serde_json::to_string(value).map_err(|err| UsfError::Canonicalization {
                detail: err.to_string(),
            })?;
            canonicalize_jcs_str(&raw)
        }
        Err(err) => Err(map_contract_error(err)),
    }
}

/// Faz parsing estrito (`UTF-8` + `NFC` + sem chaves duplicadas + sem números não finitos)
/// e desserializa para um contrato fechado (`#[serde(deny_unknown_fields)]`).
pub fn parse_closed_json<T: DeserializeOwned>(raw_bytes: &[u8]) -> Result<T, UsfError> {
    let canonical = canonicalize_jcs_bytes(raw_bytes)?;
    serde_json::from_str(&canonical).map_err(|err| UsfError::SchemaValidation {
        detail: err.to_string(),
    })
}

fn map_contract_error(err: UsfContractError) -> UsfError {
    match err {
        UsfContractError::DuplicateJsonKey { key, .. } => UsfError::DuplicateKey { key },
        other => UsfError::Canonicalization {
            detail: other.to_string(),
        },
    }
}

/// Pré-processamento mínimo de compatibilidade fora de strings JSON:
/// - classifica literais não finitos (`NaN`, `-NaN`, `Infinity`, `-Infinity`) em
///   [`UsfError::NonFiniteNumber`] (fail-closed);
/// - normaliza o inteiro negativo `-0` para `0` conforme RFC 8785 §3.2.2.3 antes do
///   parsing estrito em `usf_contracts::canon::parse_strict_json_value`.
fn preprocess_jcs_input(src: &str) -> Result<String, UsfError> {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    let mut in_string = false;
    let mut escaped = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            let ch = src[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }

        if b == b'"' {
            in_string = true;
            out.push('"');
            i += 1;
            continue;
        }

        let rest = &src[i..];
        if rest.starts_with("NaN")
            || rest.starts_with("-NaN")
            || rest.starts_with("Infinity")
            || rest.starts_with("-Infinity")
        {
            return Err(UsfError::NonFiniteNumber {
                detail: format!("literal numérico não finito rejeitado na posição {i}"),
            });
        }

        if rest.starts_with("-0") {
            let next_byte = bytes.get(i + 2).copied();
            let is_standalone_neg_zero =
                !matches!(next_byte, Some(b'0'..=b'9' | b'.' | b'e' | b'E'));
            if is_standalone_neg_zero {
                out.push('0');
                i += 2;
                continue;
            }
        }

        let ch = rest.chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    Ok(out)
}
