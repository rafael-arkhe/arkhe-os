//! Canonicalização determinística `USF-CANON-01`.
//!
//! Implementa validação estrita de `UTF-8`, normalização Unicode `NFC`,
//! rejeição *fail-closed* de chaves JSON duplicadas e números não finitos
//! (`NaN`, `Infinity`, `-Infinity`), serialização canônica **RFC 8785 (JCS)**
//! e hashing `SHA-256` no formato `sha256:<64 hex lowercase>`.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use serde::de::DeserializeOwned;
use serde::Serialize;
use sha2::{Digest, Sha256};
use unicode_normalization::UnicodeNormalization;

use crate::contracts::{CanonicalizationMode, UsfError};

/// Chave JSON ordenada por unidades de código UTF-16 conforme RFC 8785 §3.2.3.
#[derive(Debug, Clone, PartialEq, Eq)]
struct JcsKey(String);

impl Ord for JcsKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.encode_utf16().cmp(other.0.encode_utf16())
    }
}

impl PartialOrd for JcsKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Debug, Clone)]
enum JcsNumber {
    Int(i64),
    Uint(u64),
    Float(f64),
}

#[derive(Debug, Clone)]
enum JcsValue {
    Null,
    Bool(bool),
    Number(JcsNumber),
    String(String),
    Array(Vec<JcsValue>),
    Object(BTreeMap<JcsKey, JcsValue>),
}

/// Valida entrada como `UTF-8` válido e normaliza em Unicode `NFC`.
pub fn canonicalize_utf8_nfc_bytes(input: &[u8]) -> Result<String, UsfError> {
    let text = std::str::from_utf8(input).map_err(|err| UsfError::InvalidUtf8 {
        detail: err.to_string(),
    })?;
    Ok(text.nfc().collect())
}

/// Normaliza uma string `UTF-8` em Unicode `NFC`.
pub fn normalize_nfc(input: &str) -> String {
    input.nfc().collect()
}

/// Calcula o digest `SHA-256` no formato normativo `sha256:<64 hex lowercase>`.
pub fn sha256_digest(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let out = hasher.finalize();
    format!("sha256:{}", hex::encode(out))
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
/// e serializa em **RFC 8785 (JCS)**.
pub fn canonicalize_jcs_bytes(raw_bytes: &[u8]) -> Result<String, UsfError> {
    let normalized = canonicalize_utf8_nfc_bytes(raw_bytes)?;
    canonicalize_jcs_str(&normalized)
}

/// Canonicaliza um texto JSON em **RFC 8785 (JCS)** após normalização `NFC`.
pub fn canonicalize_jcs_str(raw: &str) -> Result<String, UsfError> {
    let normalized = normalize_nfc(raw);
    let mut parser = StrictJsonParser::new(&normalized);
    let value = parser.parse_value()?;
    parser.skip_ws();
    if !parser.is_eof() {
        return Err(UsfError::Canonicalization {
            detail: format!(
                "dados extras após o fim do documento JSON na posição {}",
                parser.pos
            ),
        });
    }
    let mut out = String::new();
    write_jcs_value(&value, &mut out)?;
    Ok(out)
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

/// Serializa um tipo `Serialize` para JSON canônico **RFC 8785 (JCS)** com `NFC`.
pub fn canonicalize_struct<T: Serialize>(value: &T) -> Result<String, UsfError> {
    let raw = serde_json::to_string(value).map_err(|err| UsfError::Canonicalization {
        detail: err.to_string(),
    })?;
    canonicalize_jcs_str(&raw)
}

/// Faz parsing estrito (`UTF-8` + `NFC` + sem chaves duplicadas + sem números não finitos)
/// e desserializa para um contrato fechado (`#[serde(deny_unknown_fields)]`).
pub fn parse_closed_json<T: DeserializeOwned>(raw_bytes: &[u8]) -> Result<T, UsfError> {
    let canonical = canonicalize_jcs_bytes(raw_bytes)?;
    serde_json::from_str(&canonical).map_err(|err| UsfError::SchemaValidation {
        detail: err.to_string(),
    })
}

struct StrictJsonParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> StrictJsonParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self) -> Result<JcsValue, UsfError> {
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(UsfError::Canonicalization {
                detail: "documento JSON vazio ou truncado".to_string(),
            });
        };
        match b {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => Ok(JcsValue::String(self.parse_string()?)),
            b't' => self.parse_literal("true", JcsValue::Bool(true)),
            b'f' => self.parse_literal("false", JcsValue::Bool(false)),
            b'n' => self.parse_literal("null", JcsValue::Null),
            b'N' | b'I' => Err(UsfError::NonFiniteNumber {
                detail: format!(
                    "literal numérico não finito rejeitado na posição {}",
                    self.pos
                ),
            }),
            b'-' => {
                if self.src[self.pos..].starts_with("-Infinity")
                    || self.src[self.pos..].starts_with("-NaN")
                {
                    return Err(UsfError::NonFiniteNumber {
                        detail: format!(
                            "literal numérico não finito rejeitado na posição {}",
                            self.pos
                        ),
                    });
                }
                self.parse_number()
            }
            b'0'..=b'9' => self.parse_number(),
            other => Err(UsfError::Canonicalization {
                detail: format!(
                    "token JSON inesperado '{}' na posição {}",
                    other as char, self.pos
                ),
            }),
        }
    }

    fn parse_literal(&mut self, expected: &str, value: JcsValue) -> Result<JcsValue, UsfError> {
        if self.src[self.pos..].starts_with(expected) {
            self.pos += expected.len();
            Ok(value)
        } else {
            Err(UsfError::Canonicalization {
                detail: format!("esperado literal '{expected}' na posição {}", self.pos),
            })
        }
    }

    fn parse_object(&mut self) -> Result<JcsValue, UsfError> {
        self.pos += 1; // '{'
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JcsValue::Object(map));
        }

        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(UsfError::Canonicalization {
                    detail: format!("chave de objeto esperada na posição {}", self.pos),
                });
            }
            let key = self.parse_string()?;
            let jcs_key = JcsKey(key.clone());
            if map.contains_key(&jcs_key) {
                return Err(UsfError::DuplicateKey { key });
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(UsfError::Canonicalization {
                    detail: format!("esperado ':' após chave na posição {}", self.pos),
                });
            }
            self.pos += 1;
            let val = self.parse_value()?;
            map.insert(jcs_key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(UsfError::Canonicalization {
                        detail: format!("esperado ',' ou '}}' na posição {}", self.pos),
                    });
                }
            }
        }
        Ok(JcsValue::Object(map))
    }

    fn parse_array(&mut self) -> Result<JcsValue, UsfError> {
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JcsValue::Array(items));
        }

        loop {
            let val = self.parse_value()?;
            items.push(val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(UsfError::Canonicalization {
                        detail: format!("esperado ',' ou ']' na posição {}", self.pos),
                    });
                }
            }
        }
        Ok(JcsValue::Array(items))
    }

    fn parse_string(&mut self) -> Result<String, UsfError> {
        if self.peek() != Some(b'"') {
            return Err(UsfError::Canonicalization {
                detail: format!("esperado '\"' na posição {}", self.pos),
            });
        }
        self.pos += 1;
        let mut out = String::new();
        while !self.is_eof() {
            let rest = &self.src[self.pos..];
            let Some(ch) = rest.chars().next() else {
                break;
            };
            self.pos += ch.len_utf8();
            match ch {
                '"' => return Ok(normalize_nfc(&out)),
                '\\' => {
                    let Some(esc) = self.src[self.pos..].chars().next() else {
                        return Err(UsfError::Canonicalization {
                            detail: "sequência de escape truncada em string JSON".to_string(),
                        });
                    };
                    self.pos += esc.len_utf8();
                    match esc {
                        '"' => out.push('"'),
                        '\\' => out.push('\\'),
                        '/' => out.push('/'),
                        'b' => out.push('\u{0008}'),
                        'f' => out.push('\u{000C}'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                // Par substituto UTF-16
                                if !self.src[self.pos..].starts_with("\\u") {
                                    return Err(UsfError::Canonicalization {
                                        detail: "surrogate UTF-16 alto sem par baixo".to_string(),
                                    });
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(UsfError::Canonicalization {
                                        detail: "surrogate UTF-16 baixo inválido".to_string(),
                                    });
                                }
                                let combined = 0x10000
                                    + (((u32::from(code) - 0xD800) << 10)
                                        | (u32::from(low) - 0xDC00));
                                let Some(decoded) = char::from_u32(combined) else {
                                    return Err(UsfError::Canonicalization {
                                        detail: "codepoint Unicode inválido".to_string(),
                                    });
                                };
                                out.push(decoded);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err(UsfError::Canonicalization {
                                    detail: "surrogate UTF-16 baixo isolado".to_string(),
                                });
                            } else {
                                let Some(decoded) = char::from_u32(u32::from(code)) else {
                                    return Err(UsfError::Canonicalization {
                                        detail: "codepoint Unicode inválido".to_string(),
                                    });
                                };
                                out.push(decoded);
                            }
                        }
                        other => {
                            return Err(UsfError::Canonicalization {
                                detail: format!("escape JSON inválido '\\{other}'"),
                            });
                        }
                    }
                }
                c if (c as u32) < 0x20 => {
                    return Err(UsfError::Canonicalization {
                        detail: format!("caractere de controle não escapado U+{:04X}", c as u32),
                    });
                }
                c => out.push(c),
            }
        }
        Err(UsfError::Canonicalization {
            detail: "string JSON não terminada".to_string(),
        })
    }

    fn parse_hex4(&mut self) -> Result<u16, UsfError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(UsfError::Canonicalization {
                detail: "escape \\uXXXX truncado".to_string(),
            });
        }
        let slice = &self.src[self.pos..self.pos + 4];
        self.pos += 4;
        u16::from_str_radix(slice, 16).map_err(|_| UsfError::Canonicalization {
            detail: format!("escape hexadecimal inválido '\\u{slice}'"),
        })
    }

    fn parse_number(&mut self) -> Result<JcsValue, UsfError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(UsfError::Canonicalization {
                        detail: "zero à esquerda proibido em número JSON".to_string(),
                    });
                }
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => {
                return Err(UsfError::Canonicalization {
                    detail: format!("número JSON inválido na posição {start}"),
                });
            }
        }

        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(UsfError::Canonicalization {
                    detail: "fração decimal sem dígitos".to_string(),
                });
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(UsfError::Canonicalization {
                    detail: "expoente numérico sem dígitos".to_string(),
                });
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }

        let raw = &self.src[start..self.pos];
        if !is_float {
            if raw == "-0" {
                return Ok(JcsValue::Number(JcsNumber::Int(0)));
            }
            if let Ok(v) = raw.parse::<i64>() {
                return Ok(JcsValue::Number(JcsNumber::Int(v)));
            }
            if let Ok(v) = raw.parse::<u64>() {
                return Ok(JcsValue::Number(JcsNumber::Uint(v)));
            }
        }

        let f: f64 = raw.parse().map_err(|_| UsfError::Canonicalization {
            detail: format!("número JSON fora de faixa '{raw}'"),
        })?;
        if !f.is_finite() {
            return Err(UsfError::NonFiniteNumber {
                detail: format!("número não finito rejeitado '{raw}'"),
            });
        }
        let normalized = if f == 0.0 { 0.0 } else { f };
        Ok(JcsValue::Number(JcsNumber::Float(normalized)))
    }
}

fn write_jcs_value(val: &JcsValue, out: &mut String) -> Result<(), UsfError> {
    match val {
        JcsValue::Null => out.push_str("null"),
        JcsValue::Bool(true) => out.push_str("true"),
        JcsValue::Bool(false) => out.push_str("false"),
        JcsValue::Number(n) => write_jcs_number(n, out)?,
        JcsValue::String(s) => write_jcs_string(s, out),
        JcsValue::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_jcs_value(item, out)?;
            }
            out.push(']');
        }
        JcsValue::Object(map) => {
            out.push('{');
            for (idx, (k, v)) in map.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                write_jcs_string(&k.0, out);
                out.push(':');
                write_jcs_value(v, out)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_jcs_number(n: &JcsNumber, out: &mut String) -> Result<(), UsfError> {
    match *n {
        JcsNumber::Int(v) => out.push_str(&v.to_string()),
        JcsNumber::Uint(v) => out.push_str(&v.to_string()),
        JcsNumber::Float(f) => {
            if !f.is_finite() {
                return Err(UsfError::NonFiniteNumber {
                    detail: format!("float não finito rejeitado: {f}"),
                });
            }
            if f == 0.0 {
                out.push('0');
                return Ok(());
            }
            if f.fract() == 0.0 && f.abs() < 1e21 {
                // Inteiro exato em formato canônico sem ".0"
                let as_i128 = f as i128;
                if (as_i128 as f64) == f {
                    out.push_str(&as_i128.to_string());
                    return Ok(());
                }
            }
            // Usa representação mais curta de `serde_json` (ryu), validada como finita.
            let formatted =
                serde_json::to_string(&f).map_err(|err| UsfError::Canonicalization {
                    detail: err.to_string(),
                })?;
            out.push_str(&formatted);
        }
    }
    Ok(())
}

fn write_jcs_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}
