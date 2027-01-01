//! Verificador paralelo em Rust para `ARKHE-HARDWARE-CANONICALIZATION-PROFILE-v0.1`
//! e suíte completa de 32 vetores `CAN-T001..CAN-T032` (RFC 8785 JCS, ponte Unicode
//! 15.1.0 NFC ↔ 18.0.0 NFC, inteiros seguros com sinal `[-(2^53-1), +(2^53-1)]` rejeitando `-0`,
//! limites operacionais fail-closed, 14 invariantes `CAN-I01..I14`, 12 ameaças `CAN-T01..T12`,
//! 27 códigos de erro `CAN-E001..E027`, digest documental separado de arquivo bruto e assinatura
//! PureEdDSA Ed25519 RFC 8032 nos 9 domínios `PARTNER_SUBMISSION..EVIDENCE_EVENT`).
//!
//! Reutiliza diretamente `arkhe_usf::aos_json_c14n_1` (primitivas Ed25519 e constantes pai) e
//! `usf_contracts::canon::sha256_bytes_hex`, garantindo paridade bit-a-bit contra
//! `tests/test_arkhe_hardware_canonicalization_contract.py` no job `aos-json-c14n-ucf-guard`
//! de `.github/workflows/contracts-guard.yml`.
//!
//! Guardrail 1 (teste consumidor que falha se o perfil ou vetores forem removidos/alterados):
//! `crates/arkhe-usf/tests/arkhe_hardware_c14n_v01_conformance_test.rs::verifies_all_can_t001_to_t032_vectors_bit_exact_and_fail_closed`

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use arkhe_usf::aos_json_c14n_1::{
    sign_ed25519_preimage, verify_ed25519_preimage, AOS_JSON_C14N_1_SAFE_UINT_MAX,
    AOS_JSON_C14N_1_UNICODE_VERSION,
};
use serde_json::{Map, Number, Value};
use unicode_normalization::is_nfc;
use usf_contracts::canon::{canonical_jcs_bytes, sha256_bytes_hex};

const PROFILE_REL_PATH: &str = "docs/contracts/ARKHE-HARDWARE-CANONICALIZATION-PROFILE-v0.1.json";
const PARENT_PROFILE_REL_PATH: &str = "docs/contracts/AOS-JSON-C14N-1-PROFILE.json";
const UCD_18_TABLE_PATH: &str = "docs/contracts/AOS-JSON-C14N-1-UCD-18.0.0-NFC-TABLE.json";
const UCD_18_TABLE_SHA256: &str =
    "110134b26873862fa06f6996bf3e7d6bd57211825128ff80b046c24b451ffea9";

const SIG_MAGIC_NULL_TERMINATED: &[u8] = b"ARKHE:HARDWARE:SIG:V1\0";
const DOCUMENT_DIGEST_PREFIX_NULL_TERMINATED: &[u8] = b"ARKHE:HARDWARE:DOCUMENT:DIGEST:V1\0";
const NORMATIVE_SIG_MAGIC_NULL_TERMINATED: &[u8] = b"ARKHE:HARDWARE:SIGNATURE:V1\0";

const SAFE_INT_MIN: i64 = -9_007_199_254_740_991;
const SAFE_INT_MAX: i64 = 9_007_199_254_740_991;
const SAFE_SIGNED_INT_MIN: i64 = SAFE_INT_MIN;
const SAFE_SIGNED_INT_MAX: i64 = SAFE_INT_MAX;
const MAX_DOCUMENT_BYTES: usize = 16_777_216;
const MAX_DEPTH: usize = 32;
const MAX_PROPERTIES: usize = 4_096;
const MAX_ARRAY_ITEMS: usize = 65_536;
const MAX_STRING_BYTES: usize = 1_048_576;
const MAX_KEY_UTF8_BYTES: usize = 256;
const EVIDENCE_V02_MAX_PAYLOAD_BYTES: usize = MAX_DOCUMENT_BYTES;
const EVIDENCE_V02_MAX_NESTING_DEPTH: usize = MAX_DEPTH;
const EVIDENCE_V02_MAX_OBJECT_PROPERTIES: usize = MAX_PROPERTIES;
const EVIDENCE_V02_MAX_ARRAY_ITEMS: usize = MAX_ARRAY_ITEMS;

const PPM_MAX: i64 = 1_000_000;
const PPB_MAX: i64 = 1_000_000_000;
const BPS_MAX: i64 = 10_000;
const MAX_DECIMAL_FRAC_DIGITS: usize = 12;
const MAX_SIGNED_SCALE_POWER10: i64 = 12;
const MAX_LENGTH_PREFIX_BYTES: usize = 65_535;

const FORBIDDEN_HW_ENVELOPE_FIELDS: &[&str] = &[
    "artifact_digest",
    "hardware_digest",
    "signature",
    "signature_envelope",
    "hardware_signature_envelope",
    "integrity",
    "homologation_state",
];

const EXPECTED_DOMAINS: &[(&str, &str)] = &[
    ("ARTIFACT", "ARKHE:HARDWARE:ARTIFACT:V1"),
    ("BENCH_RECORD", "ARKHE:HARDWARE:BENCH_RECORD:V1"),
    ("HSE_CLEARANCE", "ARKHE:HARDWARE:HSE_CLEARANCE:V1"),
    ("HBOM_MANIFEST", "ARKHE:HARDWARE:HBOM_MANIFEST:V1"),
    ("CALIBRATION_CERT", "ARKHE:HARDWARE:CALIBRATION_CERT:V1"),
    (
        "HOMOLOGATION_DOSSIER",
        "ARKHE:HARDWARE:HOMOLOGATION_DOSSIER:V1",
    ),
];

const EXPECTED_SIGNATURE_DOMAINS: &[&str] = &[
    "PARTNER_SUBMISSION",
    "CALIBRATION_CERT",
    "BENCH_RECORD",
    "HSE_CLEARANCE",
    "HBOM_MANIFEST",
    "ARTIFACT",
    "DIGITAL_TWIN_HANDSHAKE",
    "HOMOLOGATION_DOSSIER",
    "EVIDENCE_EVENT",
];

const EXPECTED_V02_DOMAINS: &[(&str, &str)] = &[
    ("ARTIFACT", "ARKHE:HARDWARE:ARTIFACT:V1"),
    ("BENCH_RECORD", "ARKHE:HARDWARE:BENCH_RECORD:V1"),
    ("HSE_CLEARANCE", "ARKHE:HARDWARE:HSE_CLEARANCE:V1"),
    ("HBOM_MANIFEST", "ARKHE:HARDWARE:HBOM_MANIFEST:V1"),
    ("CALIBRATION_CERT", "ARKHE:HARDWARE:CALIBRATION_CERT:V1"),
    (
        "HOMOLOGATION_DOSSIER",
        "ARKHE:HARDWARE:HOMOLOGATION_DOSSIER:V1",
    ),
    ("PARTNER_PACKAGE", "ARKHE:HARDWARE:PARTNER_PACKAGE:V1"),
    (
        "DIGITAL_TWIN_PACKAGE",
        "ARKHE:HARDWARE:DIGITAL_TWIN_PACKAGE:V1",
    ),
    ("INGESTION_RECEIPT", "ARKHE:HARDWARE:INGESTION_RECEIPT:V1"),
];

/// Ordem do subgrupo Ed25519 `L = 2^252 + 27742317777372353535851937790883648493` em little-endian.
const ED25519_ORDER_L_LE: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

#[derive(Debug, Clone)]
enum HwArrayRule {
    Sequence,
    SetStrings,
    SetCatalogByKey(String),
}

type HwArrayPolicy = BTreeMap<String, HwArrayRule>;

fn symbolic_to_can_error(sym: &str) -> &'static str {
    match sym {
        "REJECTED_EMPTY_INPUT" => "CAN-E001",
        "REJECTED_UTF8_BOM" => "CAN-E002",
        "REJECTED_INVALID_UTF8" => "CAN-E003",
        "REJECTED_LONE_SURROGATE" => "CAN-E004",
        "REJECTED_NON_NFC_STRING" => "CAN-E005",
        "REJECTED_JSON_SYNTAX" => "CAN-E006",
        "REJECTED_TRAILING_DATA" => "CAN-E007",
        "REJECTED_ROOT_MUST_BE_OBJECT" => "CAN-E008",
        "REJECTED_DUPLICATE_KEY" => "CAN-E009",
        "REJECTED_FLOAT_OR_EXPONENT" => "CAN-E010",
        "REJECTED_NEGATIVE_ZERO" => "CAN-E011",
        "REJECTED_LEADING_ZERO_NUMBER" => "CAN-E012",
        "REJECTED_NON_FINITE_NUMBER" => "CAN-E013",
        "REJECTED_INTEGER_OUT_OF_SAFE_RANGE" => "CAN-E014",
        "REJECTED_MAX_DOCUMENT_BYTES_EXCEEDED" => "CAN-E015",
        "REJECTED_MAX_DEPTH_EXCEEDED" => "CAN-E016",
        "REJECTED_MAX_PROPERTIES_EXCEEDED" => "CAN-E017",
        "REJECTED_MAX_ARRAY_ITEMS_EXCEEDED" => "CAN-E018",
        "REJECTED_MAX_STRING_BYTES_EXCEEDED" => "CAN-E019",
        "REJECTED_MAX_KEY_UTF8_BYTES_EXCEEDED" => "CAN-E020",
        "REJECTED_HARDWARE_METRIC_OUT_OF_RANGE"
        | "REJECTED_NON_CANONICAL_DECIMAL_STRING"
        | "REJECTED_ZERO_DENOMINATOR"
        | "REJECTED_UNREDUCED_RATIONAL"
        | "REJECTED_INVALID_RATIO_SIGN"
        | "REJECTED_RATIO_SCALE_OUT_OF_BOUNDS" => "CAN-E021",
        "REJECTED_ENVELOPE_FIELD_IN_PAYLOAD" => "CAN-E022",
        "REJECTED_DUPLICATE_SET_MEMBER" | "REJECTED_INVALID_SET_ELEMENT" => "CAN-E023",
        "REJECTED_DIGEST_DOMAIN_CONFUSION" => "CAN-E024",
        "REJECTED_LENGTH_PREFIX_OVERFLOW" | "REJECTED_INVALID_DIGEST" => "CAN-E025",
        "REJECTED_ED25519_INVALID_KEY" | "REJECTED_ED25519_INVALID_SIGNATURE" => "CAN-E026",
        "REJECTED_ED25519_SIGNATURE_MISMATCH" | "REJECTED_ED25519_MALLEABLE_SIGNATURE" => {
            "CAN-E027"
        }
        _ => "CAN-E006",
    }
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .parent()
        .expect("raiz do repositório")
        .to_path_buf()
}

fn load_profile_json() -> Value {
    let raw = std::fs::read_to_string(repo_root().join(PROFILE_REL_PATH))
        .expect("ler ARKHE-HARDWARE-CANONICALIZATION-PROFILE-v0.1.json");
    serde_json::from_str(&raw).expect("JSON válido em ARKHE-HARDWARE-CANONICALIZATION-PROFILE-v0.1")
}

fn cmp_utf16_code_units(a: &str, b: &str) -> Ordering {
    let mut ia = a.encode_utf16();
    let mut ib = b.encode_utf16();
    loop {
        match (ia.next(), ib.next()) {
            (Some(ca), Some(cb)) => {
                if ca != cb {
                    return ca.cmp(&cb);
                }
            }
            (Some(_), None) => return Ordering::Greater,
            (None, Some(_)) => return Ordering::Less,
            (None, None) => return Ordering::Equal,
        }
    }
}

fn gcd_u64(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a
}

fn is_canonical_decimal_string(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    let (int_part, frac_part) = match s.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (s, None),
    };
    if int_part.is_empty() || !int_part.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if int_part.len() > 1 && int_part.starts_with('0') {
        return false;
    }
    if let Some(frac) = frac_part {
        if frac.is_empty()
            || frac.len() > MAX_DECIMAL_FRAC_DIGITS
            || !frac.bytes().all(|b| b.is_ascii_digit())
            || frac.ends_with('0')
        {
            return false;
        }
    }
    true
}

/// Parser JSON lexical estrito dedicado para `ARKHE-HARDWARE-C14N-1` (inteiros seguros com sinal,
/// limites operacionais fail-closed, Unicode 18.0.0 NFC sem auto-normalização e chaves duplicadas).
struct StrictHardwareJsonParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> StrictHardwareJsonParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn parse(&mut self, require_root_object: bool) -> Result<Value, &'static str> {
        self.skip_ws();
        if self.pos >= self.bytes.len() {
            return Err("REJECTED_EMPTY_INPUT");
        }
        let val = self.parse_value(0)?;
        self.skip_ws();
        if self.pos < self.bytes.len() {
            return Err("REJECTED_TRAILING_DATA");
        }
        if require_root_object && !val.is_object() {
            return Err("REJECTED_ROOT_MUST_BE_OBJECT");
        }
        Ok(val)
    }

    fn parse_value(&mut self, depth: usize) -> Result<Value, &'static str> {
        self.skip_ws();
        if self.pos >= self.bytes.len() {
            return Err("REJECTED_JSON_SYNTAX");
        }
        let rest = &self.src[self.pos..];
        match self.bytes[self.pos] {
            b'{' => {
                if depth + 1 > MAX_DEPTH {
                    return Err("REJECTED_MAX_DEPTH_EXCEEDED");
                }
                self.parse_object(depth + 1)
            }
            b'[' => {
                if depth + 1 > MAX_DEPTH {
                    return Err("REJECTED_MAX_DEPTH_EXCEEDED");
                }
                self.parse_array(depth + 1)
            }
            b'"' => Ok(Value::String(self.parse_string(false)?)),
            b't' if rest.starts_with("true") => {
                self.pos += 4;
                Ok(Value::Bool(true))
            }
            b'f' if rest.starts_with("false") => {
                self.pos += 5;
                Ok(Value::Bool(false))
            }
            b'n' if rest.starts_with("null") => {
                self.pos += 4;
                Ok(Value::Null)
            }
            b'N' if rest.starts_with("NaN") => Err("REJECTED_NON_FINITE_NUMBER"),
            b'I' if rest.starts_with("Infinity") => Err("REJECTED_NON_FINITE_NUMBER"),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err("REJECTED_JSON_SYNTAX"),
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<Value, &'static str> {
        self.pos += 1;
        self.skip_ws();
        let mut map = Map::new();
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b'}' {
            self.pos += 1;
            return Ok(Value::Object(map));
        }
        loop {
            self.skip_ws();
            if self.pos >= self.bytes.len() || self.bytes[self.pos] != b'"' {
                return Err("REJECTED_JSON_SYNTAX");
            }
            let key = self.parse_string(true)?;
            if map.contains_key(&key) {
                return Err("REJECTED_DUPLICATE_KEY");
            }
            if map.len() >= MAX_PROPERTIES {
                return Err("REJECTED_MAX_PROPERTIES_EXCEEDED");
            }
            self.skip_ws();
            if self.pos >= self.bytes.len() || self.bytes[self.pos] != b':' {
                return Err("REJECTED_JSON_SYNTAX");
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            map.insert(key, val);
            self.skip_ws();
            if self.pos >= self.bytes.len() {
                return Err("REJECTED_JSON_SYNTAX");
            }
            match self.bytes[self.pos] {
                b',' => {
                    self.pos += 1;
                }
                b'}' => {
                    self.pos += 1;
                    return Ok(Value::Object(map));
                }
                _ => return Err("REJECTED_JSON_SYNTAX"),
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<Value, &'static str> {
        self.pos += 1;
        self.skip_ws();
        let mut items = Vec::new();
        if self.pos < self.bytes.len() && self.bytes[self.pos] == b']' {
            self.pos += 1;
            return Ok(Value::Array(items));
        }
        loop {
            if items.len() >= MAX_ARRAY_ITEMS {
                return Err("REJECTED_MAX_ARRAY_ITEMS_EXCEEDED");
            }
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            if self.pos >= self.bytes.len() {
                return Err("REJECTED_JSON_SYNTAX");
            }
            match self.bytes[self.pos] {
                b',' => {
                    self.pos += 1;
                }
                b']' => {
                    self.pos += 1;
                    return Ok(Value::Array(items));
                }
                _ => return Err("REJECTED_JSON_SYNTAX"),
            }
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, &'static str> {
        if self.pos + 4 > self.bytes.len() {
            return Err("REJECTED_JSON_SYNTAX");
        }
        let chunk = &self.src[self.pos..self.pos + 4];
        let val = u16::from_str_radix(chunk, 16).map_err(|_| "REJECTED_JSON_SYNTAX")?;
        self.pos += 4;
        Ok(val)
    }

    fn parse_string(&mut self, is_key: bool) -> Result<String, &'static str> {
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                if is_key {
                    if out.len() > MAX_KEY_UTF8_BYTES {
                        return Err("REJECTED_MAX_KEY_UTF8_BYTES_EXCEEDED");
                    }
                } else if out.len() > MAX_STRING_BYTES {
                    return Err("REJECTED_MAX_STRING_BYTES_EXCEEDED");
                }
                if !is_nfc(&out) {
                    return Err("REJECTED_NON_NFC_STRING");
                }
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                if self.pos >= self.bytes.len() {
                    return Err("REJECTED_JSON_SYNTAX");
                }
                let esc = self.bytes[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let unit = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&unit) {
                            if !self.src[self.pos..].starts_with("\\u") {
                                return Err("REJECTED_LONE_SURROGATE");
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err("REJECTED_LONE_SURROGATE");
                            }
                            let scalar = 0x10000
                                + ((u32::from(unit) - 0xD800) << 10)
                                + (u32::from(low) - 0xDC00);
                            let ch = char::from_u32(scalar).ok_or("REJECTED_LONE_SURROGATE")?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&unit) {
                            return Err("REJECTED_LONE_SURROGATE");
                        } else {
                            let ch =
                                char::from_u32(u32::from(unit)).ok_or("REJECTED_JSON_SYNTAX")?;
                            out.push(ch);
                        }
                    }
                    _ => return Err("REJECTED_JSON_SYNTAX"),
                }
            } else if b <= 0x1F {
                return Err("REJECTED_JSON_SYNTAX");
            } else {
                let ch = self.src[self.pos..]
                    .chars()
                    .next()
                    .ok_or("REJECTED_JSON_SYNTAX")?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err("REJECTED_JSON_SYNTAX")
    }

    fn parse_number(&mut self) -> Result<Value, &'static str> {
        let start = self.pos;
        let rest = &self.src[start..];
        if rest.starts_with("-NaN") || rest.starts_with("-Infinity") {
            return Err("REJECTED_NON_FINITE_NUMBER");
        }
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b'-' | b'+' | b'0'..=b'9' | b'.' | b'e' | b'E' => self.pos += 1,
                _ => break,
            }
        }
        let token = &self.src[start..self.pos];
        if token.contains('.') || token.contains('e') || token.contains('E') {
            return Err("REJECTED_FLOAT_OR_EXPONENT");
        }
        if token == "-0" {
            return Err("REJECTED_NEGATIVE_ZERO");
        }
        let digits = token.strip_prefix('-').unwrap_or(token);
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err("REJECTED_JSON_SYNTAX");
        }
        if digits.len() > 1 && digits.starts_with('0') {
            return Err("REJECTED_LEADING_ZERO_NUMBER");
        }
        let parsed = token
            .parse::<i64>()
            .map_err(|_| "REJECTED_INTEGER_OUT_OF_SAFE_RANGE")?;
        if !(SAFE_INT_MIN..=SAFE_INT_MAX).contains(&parsed) {
            return Err("REJECTED_INTEGER_OUT_OF_SAFE_RANGE");
        }
        Ok(Value::Number(Number::from(parsed)))
    }
}

fn serialize_jcs_str(text: &str, out: &mut String) {
    out.push('"');
    for ch in text.chars() {
        let code = ch as u32;
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ if code < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{code:04x}");
            }
            _ => out.push(ch),
        }
    }
    out.push('"');
}

fn serialize_jcs_value(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => serialize_jcs_str(s, out),
        Value::Array(items) => {
            out.push('[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                serialize_jcs_value(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|(ka, _), (kb, _)| cmp_utf16_code_units(ka, kb));
            out.push('{');
            for (idx, (k, v)) in entries.into_iter().enumerate() {
                if idx > 0 {
                    out.push(',');
                }
                serialize_jcs_str(k, out);
                out.push(':');
                serialize_jcs_value(v, out);
            }
            out.push('}');
        }
    }
}

fn validate_hardware_metrology_fields(node: &Value) -> Result<(), &'static str> {
    match node {
        Value::Object(map) => {
            if map.len() == 2 && map.contains_key("numerator") && map.contains_key("denominator") {
                let num = map["numerator"].as_i64().ok_or("REJECTED_JSON_SYNTAX")?;
                let den = map["denominator"].as_i64().ok_or("REJECTED_JSON_SYNTAX")?;
                if num < 0 || den < 0 {
                    return Err("REJECTED_HARDWARE_METRIC_OUT_OF_RANGE");
                }
                if den == 0 {
                    return Err("REJECTED_ZERO_DENOMINATOR");
                }
                if num == 0 && den != 1 {
                    return Err("REJECTED_UNREDUCED_RATIONAL");
                }
                if num > 0 && gcd_u64(num as u64, den as u64) != 1 {
                    return Err("REJECTED_UNREDUCED_RATIONAL");
                }
                return Ok(());
            }
            if map.len() == 3
                && map.contains_key("sign")
                && map.contains_key("magnitude_scaled")
                && map.contains_key("scale_power10")
            {
                let sign = map["sign"].as_str().ok_or("REJECTED_INVALID_RATIO_SIGN")?;
                if sign != "POS" && sign != "NEG" {
                    return Err("REJECTED_INVALID_RATIO_SIGN");
                }
                let mag = map["magnitude_scaled"]
                    .as_i64()
                    .ok_or("REJECTED_JSON_SYNTAX")?;
                let scale = map["scale_power10"]
                    .as_i64()
                    .ok_or("REJECTED_JSON_SYNTAX")?;
                if mag < 0 || !(0..=MAX_SIGNED_SCALE_POWER10).contains(&scale) {
                    return Err("REJECTED_RATIO_SCALE_OUT_OF_BOUNDS");
                }
                if mag == 0 && sign == "NEG" {
                    return Err("REJECTED_NEGATIVE_ZERO");
                }
                return Ok(());
            }

            for (key, value) in map {
                if key.ends_with("_ppm") {
                    let v = value
                        .as_i64()
                        .ok_or("REJECTED_HARDWARE_METRIC_OUT_OF_RANGE")?;
                    if !(0..=PPM_MAX).contains(&v) {
                        return Err("REJECTED_HARDWARE_METRIC_OUT_OF_RANGE");
                    }
                } else if key.ends_with("_ppb") {
                    let v = value
                        .as_i64()
                        .ok_or("REJECTED_HARDWARE_METRIC_OUT_OF_RANGE")?;
                    if !(0..=PPB_MAX).contains(&v) {
                        return Err("REJECTED_HARDWARE_METRIC_OUT_OF_RANGE");
                    }
                } else if key.ends_with("_bps") {
                    let v = value
                        .as_i64()
                        .ok_or("REJECTED_HARDWARE_METRIC_OUT_OF_RANGE")?;
                    if !(0..=BPS_MAX).contains(&v) {
                        return Err("REJECTED_HARDWARE_METRIC_OUT_OF_RANGE");
                    }
                } else if key.ends_with("_dec") {
                    let s = value
                        .as_str()
                        .ok_or("REJECTED_NON_CANONICAL_DECIMAL_STRING")?;
                    if !is_canonical_decimal_string(s) {
                        return Err("REJECTED_NON_CANONICAL_DECIMAL_STRING");
                    }
                } else {
                    validate_hardware_metrology_fields(value)?;
                }
            }
            Ok(())
        }
        Value::Array(items) => {
            for item in items {
                validate_hardware_metrology_fields(item)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn build_array_policy(rules_val: Option<&Value>) -> HwArrayPolicy {
    let mut policy = HwArrayPolicy::new();
    let Some(arr) = rules_val.and_then(Value::as_array) else {
        return policy;
    };
    for rule in arr {
        let ptr = rule["pointer"].as_str().expect("pointer string");
        let kind = rule["kind"].as_str().expect("kind string");
        let sem = match kind {
            "sequence" => HwArrayRule::Sequence,
            "set_strings" => HwArrayRule::SetStrings,
            "set_catalog" => {
                let sort_key = rule["sort_key"].as_str().expect("sort_key string");
                HwArrayRule::SetCatalogByKey(sort_key.to_string())
            }
            other => panic!("semântica de array desconhecida: {other}"),
        };
        policy.insert(ptr.to_string(), sem);
    }
    policy
}

fn project_arrays(
    node: Value,
    segments: &mut Vec<String>,
    rules: &HwArrayPolicy,
) -> Result<Value, &'static str> {
    match node {
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                segments.push(k.clone());
                let pv = project_arrays(v, segments, rules)?;
                segments.pop();
                out.insert(k, pv);
            }
            Ok(Value::Object(out))
        }
        Value::Array(items) => {
            let pointer = if segments.is_empty() {
                String::new()
            } else {
                format!("/{}", segments.join("/"))
            };
            let mut projected = Vec::with_capacity(items.len());
            for (idx, item) in items.into_iter().enumerate() {
                segments.push(idx.to_string());
                projected.push(project_arrays(item, segments, rules)?);
                segments.pop();
            }
            match rules.get(&pointer) {
                None | Some(HwArrayRule::Sequence) => Ok(Value::Array(projected)),
                Some(HwArrayRule::SetStrings) => {
                    let mut seen = BTreeSet::new();
                    for item in &projected {
                        let s = item.as_str().ok_or("REJECTED_INVALID_SET_ELEMENT")?;
                        if !seen.insert(s.to_string()) {
                            return Err("REJECTED_DUPLICATE_SET_MEMBER");
                        }
                    }
                    projected.sort_by(|a, b| {
                        cmp_utf16_code_units(a.as_str().unwrap(), b.as_str().unwrap())
                    });
                    Ok(Value::Array(projected))
                }
                Some(HwArrayRule::SetCatalogByKey(sort_key)) => {
                    let mut seen = BTreeSet::new();
                    for item in &projected {
                        let k = item
                            .as_object()
                            .and_then(|o| o.get(sort_key))
                            .and_then(Value::as_str)
                            .ok_or("REJECTED_INVALID_SET_ELEMENT")?;
                        if !seen.insert(k.to_string()) {
                            return Err("REJECTED_DUPLICATE_SET_MEMBER");
                        }
                    }
                    projected.sort_by(|a, b| {
                        let ka = a.as_object().unwrap()[sort_key].as_str().unwrap();
                        let kb = b.as_object().unwrap()[sort_key].as_str().unwrap();
                        cmp_utf16_code_units(ka, kb)
                    });
                    Ok(Value::Array(projected))
                }
            }
        }
        other => Ok(other),
    }
}

fn canonicalize_hardware_json(
    raw: &[u8],
    array_policy: &HwArrayPolicy,
) -> Result<(Vec<u8>, String), &'static str> {
    if raw.len() > MAX_DOCUMENT_BYTES {
        return Err("REJECTED_MAX_DOCUMENT_BYTES_EXCEEDED");
    }
    if raw.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err("REJECTED_UTF8_BOM");
    }
    let text = std::str::from_utf8(raw).map_err(|_| "REJECTED_INVALID_UTF8")?;
    let parsed = StrictHardwareJsonParser::new(text).parse(true)?;
    if let Some(root_map) = parsed.as_object() {
        for field in FORBIDDEN_HW_ENVELOPE_FIELDS {
            if root_map.contains_key(*field) {
                return Err("REJECTED_ENVELOPE_FIELD_IN_PAYLOAD");
            }
        }
    }
    validate_hardware_metrology_fields(&parsed)?;
    let mut segments = Vec::new();
    let projected = project_arrays(parsed, &mut segments, array_policy)?;
    let mut jcs = String::new();
    serialize_jcs_value(&projected, &mut jcs);
    let canon_bytes = jcs.into_bytes();
    let jcs_sha = sha256_bytes_hex(&canon_bytes);
    Ok((canon_bytes, jcs_sha))
}

fn compute_document_digest(canonical_bytes: &[u8]) -> String {
    let mut preimage =
        Vec::with_capacity(DOCUMENT_DIGEST_PREFIX_NULL_TERMINATED.len() + canonical_bytes.len());
    preimage.extend_from_slice(DOCUMENT_DIGEST_PREFIX_NULL_TERMINATED);
    preimage.extend_from_slice(canonical_bytes);
    sha256_bytes_hex(&preimage)
}

fn compute_raw_file_digest(original_file_bytes: &[u8]) -> String {
    sha256_bytes_hex(original_file_bytes)
}

fn is_allowed_domain(domain_ascii: &str) -> bool {
    EXPECTED_DOMAINS
        .iter()
        .any(|(_, ascii)| *ascii == domain_ascii)
}

fn is_allowed_signature_domain(purpose: &str) -> bool {
    EXPECTED_SIGNATURE_DOMAINS.contains(&purpose)
}

fn compute_hardware_domain_digest(
    domain_ascii: &str,
    canonical_bytes: &[u8],
) -> Result<String, &'static str> {
    if !is_allowed_domain(domain_ascii) {
        return Err("REJECTED_DIGEST_DOMAIN_CONFUSION");
    }
    let mut preimage = Vec::with_capacity(domain_ascii.len() + 1 + canonical_bytes.len());
    preimage.extend_from_slice(domain_ascii.as_bytes());
    preimage.push(0x00);
    preimage.extend_from_slice(canonical_bytes);
    Ok(sha256_bytes_hex(&preimage))
}

fn push_length_prefixed(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), &'static str> {
    if bytes.len() > MAX_LENGTH_PREFIX_BYTES {
        return Err("REJECTED_LENGTH_PREFIX_OVERFLOW");
    }
    let len_u32 = u32::try_from(bytes.len()).map_err(|_| "REJECTED_LENGTH_PREFIX_OVERFLOW")?;
    out.extend_from_slice(&len_u32.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn build_normative_ed25519_preimage(
    purpose: &str,
    schema_id: &str,
    schema_version: &str,
    document_digest_hex: &str,
    expected_purpose: Option<&str>,
) -> Result<Vec<u8>, &'static str> {
    if !is_nfc(purpose) || !is_nfc(schema_id) || !is_nfc(schema_version) {
        return Err("REJECTED_NON_NFC_STRING");
    }
    if !is_allowed_signature_domain(purpose) {
        return Err("REJECTED_DIGEST_DOMAIN_CONFUSION");
    }
    if let Some(exp) = expected_purpose {
        if purpose != exp {
            return Err("REJECTED_DIGEST_DOMAIN_CONFUSION");
        }
    }
    let digest_bytes = hex::decode(document_digest_hex).map_err(|_| "REJECTED_INVALID_DIGEST")?;
    if digest_bytes.len() != 32 {
        return Err("REJECTED_INVALID_DIGEST");
    }
    let mut out = Vec::new();
    out.extend_from_slice(NORMATIVE_SIG_MAGIC_NULL_TERMINATED);
    push_length_prefixed(&mut out, purpose.as_bytes())?;
    push_length_prefixed(&mut out, schema_id.as_bytes())?;
    push_length_prefixed(&mut out, schema_version.as_bytes())?;
    out.extend_from_slice(&digest_bytes);
    Ok(out)
}

fn build_hardware_signing_preimage(
    signer_role: &str,
    key_id: &str,
    signature_profile: &str,
    digest_domain: &str,
    payload_digest_hex: &str,
    expected_domain: Option<&str>,
) -> Result<Vec<u8>, &'static str> {
    if !is_nfc(signer_role) || !is_nfc(key_id) {
        return Err("REJECTED_NON_NFC_STRING");
    }
    if !is_allowed_domain(digest_domain) {
        return Err("REJECTED_DIGEST_DOMAIN_CONFUSION");
    }
    if let Some(exp) = expected_domain {
        if digest_domain != exp {
            return Err("REJECTED_DIGEST_DOMAIN_CONFUSION");
        }
    }
    let digest_bytes = hex::decode(payload_digest_hex).map_err(|_| "REJECTED_INVALID_DIGEST")?;
    if digest_bytes.len() != 32 {
        return Err("REJECTED_INVALID_DIGEST");
    }
    let mut out = Vec::new();
    out.extend_from_slice(SIG_MAGIC_NULL_TERMINATED);
    push_length_prefixed(&mut out, signer_role.as_bytes())?;
    push_length_prefixed(&mut out, key_id.as_bytes())?;
    push_length_prefixed(&mut out, signature_profile.as_bytes())?;
    push_length_prefixed(&mut out, digest_domain.as_bytes())?;
    push_length_prefixed(&mut out, &digest_bytes)?;
    Ok(out)
}

fn scalar_s_ge_l(s_le: &[u8; 32]) -> bool {
    for idx in (0..32).rev() {
        if s_le[idx] > ED25519_ORDER_L_LE[idx] {
            return true;
        }
        if s_le[idx] < ED25519_ORDER_L_LE[idx] {
            return false;
        }
    }
    true
}

fn add_order_l_le(s_le: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut carry: u16 = 0;
    for idx in 0..32 {
        let sum = u16::from(s_le[idx]) + u16::from(ED25519_ORDER_L_LE[idx]) + carry;
        out[idx] = (sum & 0xFF) as u8;
        carry = sum >> 8;
    }
    out
}

fn verify_hardware_ed25519(
    public_key: &[u8],
    preimage: &[u8],
    signature: &[u8],
) -> Result<(), &'static str> {
    let pk: [u8; 32] = public_key
        .try_into()
        .map_err(|_| "REJECTED_ED25519_INVALID_KEY")?;
    let sig: [u8; 64] = signature
        .try_into()
        .map_err(|_| "REJECTED_ED25519_INVALID_SIGNATURE")?;
    let s_part: [u8; 32] = sig[32..64]
        .try_into()
        .map_err(|_| "REJECTED_ED25519_INVALID_SIGNATURE")?;
    if scalar_s_ge_l(&s_part) {
        return Err("REJECTED_ED25519_MALLEABLE_SIGNATURE");
    }
    verify_ed25519_preimage(&pk, preimage, &sig).map_err(|_| "REJECTED_ED25519_SIGNATURE_MISMATCH")
}

fn case_raw_bytes(case: &Value) -> Vec<u8> {
    if let Some(hex_str) = case.get("input_hex").and_then(Value::as_str) {
        return hex::decode(hex_str).expect("input_hex válido");
    }
    if let Some(escaped) = case.get("input_json_escaped").and_then(Value::as_str) {
        return escaped.as_bytes().to_vec();
    }
    case["input_json"]
        .as_str()
        .expect("input_json string")
        .as_bytes()
        .to_vec()
}

#[test]
fn verifies_profile_metadata_parent_parity_and_epistemic_locks() {
    assert_eq!(unicode_normalization::UNICODE_VERSION, (18, 0, 0));
    assert_eq!(AOS_JSON_C14N_1_UNICODE_VERSION, (18, 0, 0));

    let profile = load_profile_json();
    let parent_raw = std::fs::read_to_string(repo_root().join(PARENT_PROFILE_REL_PATH))
        .expect("ler AOS-JSON-C14N-1-PROFILE.json");
    let parent: Value = serde_json::from_str(&parent_raw).expect("JSON válido em parent");

    assert_eq!(
        profile["contract_id"].as_str(),
        Some("ARKHE-HARDWARE-CANONICALIZATION-PROFILE-v0.1")
    );
    assert_eq!(
        profile["profile_id"].as_str(),
        Some("ARKHE-HARDWARE-C14N-1")
    );
    assert_eq!(
        profile["unicode_policy"]["pinned_version"].as_str(),
        parent["unicode_policy"]["pinned_version"].as_str()
    );

    // Ponte de compatibilidade Unicode 15.1.0 NFC <-> 18.0.0 NFC
    let bridge = &profile["unicode_policy"]["compatibility_bridge"];
    assert_eq!(
        bridge["baseline_spec_unicode_version"].as_str(),
        Some("15.1.0")
    );
    assert_eq!(
        bridge["pinned_runtime_unicode_version"].as_str(),
        Some("18.0.0")
    );
    assert_eq!(bridge["normalization_form"].as_str(), Some("NFC"));
    assert_eq!(
        bridge["pinned_table_path"].as_str(),
        Some(UCD_18_TABLE_PATH)
    );
    assert_eq!(
        bridge["pinned_table_sha256"].as_str(),
        Some(UCD_18_TABLE_SHA256)
    );

    // Domínio numérico com sinal [-(2^53-1), +(2^53-1)]
    let num = &profile["numeric_domain"];
    assert_eq!(
        num["allowed_kind"].as_str(),
        Some("SIGNED_SAFE_INTEGER_ONLY")
    );
    assert_eq!(num["min_value"].as_i64(), Some(SAFE_INT_MIN));
    assert_eq!(num["max_value"].as_i64(), Some(SAFE_INT_MAX));
    assert_eq!(
        num["max_value"].as_u64(),
        Some(AOS_JSON_C14N_1_SAFE_UINT_MAX)
    );
    assert_eq!(num["forbid_negative"].as_bool(), Some(false));
    assert_eq!(num["forbid_negative_zero"].as_bool(), Some(true));
    assert_eq!(num["forbid_floats"].as_bool(), Some(true));
    assert_eq!(num["forbid_exponents"].as_bool(), Some(true));
    assert_eq!(num["forbid_leading_zeros"].as_bool(), Some(true));

    // Limites operacionais
    let limits = &profile["operational_limits"];
    assert_eq!(
        limits["max_document_bytes"].as_u64(),
        Some(MAX_DOCUMENT_BYTES as u64)
    );
    assert_eq!(limits["max_depth"].as_u64(), Some(MAX_DEPTH as u64));
    assert_eq!(
        limits["max_properties"].as_u64(),
        Some(MAX_PROPERTIES as u64)
    );
    assert_eq!(
        limits["max_array_items"].as_u64(),
        Some(MAX_ARRAY_ITEMS as u64)
    );
    assert_eq!(
        limits["max_string_bytes"].as_u64(),
        Some(MAX_STRING_BYTES as u64)
    );
    assert_eq!(
        limits["max_key_utf8_bytes"].as_u64(),
        Some(MAX_KEY_UTF8_BYTES as u64)
    );
    assert_eq!(
        profile["object_rules"]["max_nesting_depth"].as_u64(),
        Some(MAX_DEPTH as u64)
    );

    // 14 invariantes (CAN-I01..CAN-I14)
    let invs = profile["invariants"].as_array().expect("invariants array");
    assert_eq!(invs.len(), 14);
    for (idx, inv) in invs.iter().enumerate() {
        let expected = format!("CAN-I{:02}", idx + 1);
        assert_eq!(inv["id"].as_str(), Some(expected.as_str()));
    }

    // 12 ameaças (CAN-T01..CAN-T12)
    let threats = profile["threats"].as_array().expect("threats array");
    assert_eq!(threats.len(), 12);
    for (idx, threat) in threats.iter().enumerate() {
        let expected = format!("CAN-T{:02}", idx + 1);
        assert_eq!(threat["id"].as_str(), Some(expected.as_str()));
    }

    // 27 códigos de erro (CAN-E001..CAN-E027)
    let errors = profile["error_codes"]
        .as_array()
        .expect("error_codes array");
    assert_eq!(errors.len(), 27);
    for (idx, err) in errors.iter().enumerate() {
        let expected = format!("CAN-E{:03}", idx + 1);
        assert_eq!(err["code"].as_str(), Some(expected.as_str()));
        let sym = err["symbolic_name"].as_str().expect("symbolic_name");
        assert_eq!(symbolic_to_can_error(sym), expected.as_str());
    }

    // Digest documental
    let doc_dig = &profile["document_digest"];
    assert_eq!(
        doc_dig["domain_prefix_ascii"].as_str(),
        Some("ARKHE:HARDWARE:DOCUMENT:DIGEST:V1")
    );
    assert_eq!(
        doc_dig["domain_prefix_null_terminated_hex"].as_str(),
        Some(hex::encode(DOCUMENT_DIGEST_PREFIX_NULL_TERMINATED).as_str())
    );
    assert_eq!(
        doc_dig["raw_vs_canonical_separation_required"].as_bool(),
        Some(true)
    );

    // Framing Ed25519 normativo e 9 domínios (PARTNER_SUBMISSION..EVIDENCE_EVENT)
    assert_eq!(
        profile["hardware_signature_envelope"]["envelope_schema"]["additionalProperties"].as_bool(),
        Some(false)
    );
    let norm_framing = &profile["hardware_signature_envelope"]["normative_ed25519_framing"];
    assert_eq!(
        norm_framing["magic_ascii"].as_str(),
        Some("ARKHE:HARDWARE:SIGNATURE:V1")
    );
    assert_eq!(
        norm_framing["magic_null_terminated_hex"].as_str(),
        Some(hex::encode(NORMATIVE_SIG_MAGIC_NULL_TERMINATED).as_str())
    );
    assert_eq!(norm_framing["domain_count"].as_u64(), Some(9));
    let doms = norm_framing["domains"]
        .as_array()
        .expect("normative domains");
    assert_eq!(doms.len(), EXPECTED_SIGNATURE_DOMAINS.len());
    for (dom, expected_purpose) in doms.iter().zip(EXPECTED_SIGNATURE_DOMAINS.iter()) {
        assert_eq!(dom["purpose"].as_str(), Some(*expected_purpose));
    }

    let epistemic = &profile["epistemic_state"];
    assert_eq!(
        epistemic["CANONICALIZATION_PROFILE"].as_str(),
        Some("SPECIFIED_DRAFT")
    );
    assert_eq!(epistemic["IMPLEMENTATION"].as_str(), Some("NOT_AUTHORIZED"));
    assert_eq!(
        epistemic["FIXTURE_GENERATION"].as_str(),
        Some("NOT_AUTHORIZED")
    );
    assert_eq!(epistemic["FABRICATION"].as_str(), Some("NOT_AUTHORIZED"));
    assert_eq!(epistemic["FREEZE"].as_str(), Some("NOT_AUTHORIZED"));

    // Valida os 6 separadores de domínio + prefixo documental (prefix-free, null-terminated)
    let entries = profile["domain_separators"]["entries"]
        .as_array()
        .expect("domain_separators.entries");
    assert_eq!(entries.len(), EXPECTED_DOMAINS.len());
    let mut raw_domains = vec![DOCUMENT_DIGEST_PREFIX_NULL_TERMINATED.to_vec()];
    for (entry, (expected_key, expected_ascii)) in entries.iter().zip(EXPECTED_DOMAINS.iter()) {
        assert_eq!(entry["key"].as_str(), Some(*expected_key));
        assert_eq!(entry["ascii"].as_str(), Some(*expected_ascii));
        let mut raw = expected_ascii.as_bytes().to_vec();
        raw.push(0x00);
        assert_eq!(
            entry["null_terminated_hex"].as_str(),
            Some(hex::encode(&raw).as_str())
        );
        assert_eq!(
            entry["byte_length_with_null"].as_u64(),
            Some(raw.len() as u64)
        );
        raw_domains.push(raw);
    }
    for (i, a) in raw_domains.iter().enumerate() {
        for (j, b) in raw_domains.iter().enumerate() {
            if i != j {
                assert!(!b.starts_with(a), "separadores não podem ser prefixos");
            }
        }
    }
}

#[test]
fn verifies_all_can_t001_to_t032_vectors_bit_exact_and_fail_closed() {
    let profile = load_profile_json();
    let vectors = profile["conformance_vectors"]
        .as_object()
        .expect("conformance_vectors object");
    assert_eq!(vectors.len(), 32);

    let empty_policy = HwArrayPolicy::new();

    for idx in 1..=32 {
        let vec_id = format!("CAN-T{idx:03}");
        let vec = vectors
            .get(&vec_id)
            .unwrap_or_else(|| panic!("vetor obrigatório ausente: {vec_id}"));
        assert_eq!(vec["id"].as_str(), Some(vec_id.as_str()));

        let kind = vec["kind"].as_str().expect("kind");
        let cat = vec["category"].as_str().expect("category");

        match kind {
            "positive" => match cat {
                "sha256_six_domain_separation" => {
                    let raw = vec["input_json"].as_str().expect("input_json").as_bytes();
                    let (canon_bytes, jcs_sha) = canonicalize_hardware_json(raw, &empty_policy)
                        .expect("CAN-T025 canonicalize");
                    let doc_sha = compute_document_digest(&canon_bytes);
                    assert_eq!(
                        std::str::from_utf8(&canon_bytes).unwrap(),
                        vec["canonical_utf8"].as_str().unwrap()
                    );
                    assert_eq!(
                        hex::encode(&canon_bytes),
                        vec["canonical_hex"].as_str().unwrap()
                    );
                    assert_eq!(jcs_sha, vec["jcs_sha256"].as_str().unwrap());
                    assert_eq!(doc_sha, vec["document_digest_sha256"].as_str().unwrap());
                    assert_ne!(doc_sha, jcs_sha);

                    let expected_map = vec["expected_domain_digests"]
                        .as_object()
                        .expect("expected_domain_digests");
                    let mut distinct = BTreeSet::new();
                    distinct.insert(doc_sha);
                    for (dom_key, dom_ascii) in EXPECTED_DOMAINS {
                        let actual = compute_hardware_domain_digest(dom_ascii, &canon_bytes)
                            .expect("domain digest");
                        let expected = expected_map[*dom_key].as_str().expect("expected hex");
                        assert_eq!(actual, expected, "{vec_id}:{dom_key}");
                        assert_ne!(actual, jcs_sha, "{vec_id}:{dom_key} == jcs");
                        distinct.insert(actual);
                    }
                    assert_eq!(distinct.len(), 7);
                }
                "sha256_avalanche_sensitivity" => {
                    let raw = vec["input_json"].as_str().expect("input_json").as_bytes();
                    let dom = vec["digest_domain"].as_str().expect("digest_domain");
                    let (canon_bytes, jcs_sha) = canonicalize_hardware_json(raw, &empty_policy)
                        .expect("CAN-T026 canonicalize");
                    let doc_sha = compute_document_digest(&canon_bytes);
                    let dom_sha =
                        compute_hardware_domain_digest(dom, &canon_bytes).expect("dom digest");
                    assert_eq!(jcs_sha, vec["jcs_sha256"].as_str().unwrap());
                    assert_eq!(doc_sha, vec["document_digest_sha256"].as_str().unwrap());
                    assert_eq!(dom_sha, vec["domain_digest_sha256"].as_str().unwrap());

                    let mut mutated = canon_bytes.clone();
                    let flip_idx = vec["flip_byte_index"].as_u64().unwrap() as usize;
                    let mask = vec["flip_xor_mask"].as_u64().unwrap() as u8;
                    mutated[flip_idx] ^= mask;
                    let mut_jcs = sha256_bytes_hex(&mutated);
                    let mut_doc = compute_document_digest(&mutated);
                    let mut_dom =
                        compute_hardware_domain_digest(dom, &mutated).expect("mut dom digest");
                    assert_eq!(mut_jcs, vec["mutated_jcs_sha256"].as_str().unwrap());
                    assert_ne!(mut_jcs, jcs_sha);
                    assert_ne!(mut_doc, doc_sha);
                    assert_eq!(
                        mut_dom,
                        vec["mutated_domain_digest_sha256"].as_str().unwrap()
                    );
                    assert_ne!(mut_dom, dom_sha);
                }
                _ => {
                    let policy = build_array_policy(vec.get("array_policy"));
                    let raw = vec["input_json"].as_str().expect("input_json").as_bytes();
                    let dom = vec["digest_domain"].as_str().expect("digest_domain");

                    let (canon_bytes, jcs_sha) = canonicalize_hardware_json(raw, &policy)
                        .unwrap_or_else(|e| panic!("{vec_id}: falha inesperada: {e}"));
                    let doc_sha = compute_document_digest(&canon_bytes);
                    let dom_sha =
                        compute_hardware_domain_digest(dom, &canon_bytes).expect("dom digest");

                    assert_eq!(
                        std::str::from_utf8(&canon_bytes).unwrap(),
                        vec["canonical_utf8"].as_str().unwrap(),
                        "{vec_id}: canonical_utf8"
                    );
                    assert_eq!(
                        hex::encode(&canon_bytes),
                        vec["canonical_hex"].as_str().unwrap(),
                        "{vec_id}: canonical_hex"
                    );
                    assert_eq!(
                        jcs_sha,
                        vec["jcs_sha256"].as_str().unwrap(),
                        "{vec_id}: jcs_sha256"
                    );
                    assert_eq!(
                        doc_sha,
                        vec["document_digest_sha256"].as_str().unwrap(),
                        "{vec_id}: document_digest_sha256"
                    );
                    assert_ne!(doc_sha, jcs_sha, "{vec_id}: document_digest != jcs_sha256");
                    assert_eq!(
                        dom_sha,
                        vec["domain_digest_sha256"].as_str().unwrap(),
                        "{vec_id}: domain_digest_sha256"
                    );
                    assert_ne!(dom_sha, jcs_sha, "{vec_id}: domain separation");
                    assert_ne!(dom_sha, doc_sha, "{vec_id}: domain vs document");

                    if let Some(expected_raw_sha) =
                        vec.get("raw_file_sha256").and_then(Value::as_str)
                    {
                        let raw_sha = compute_raw_file_digest(raw);
                        assert_eq!(raw_sha, expected_raw_sha, "{vec_id}: raw_file_sha256");
                        assert_ne!(raw_sha, doc_sha, "{vec_id}: raw != document_digest");
                        assert_ne!(raw_sha, jcs_sha, "{vec_id}: raw != jcs_sha256");
                    }

                    // Idempotência
                    let (recanon, rejcs) =
                        canonicalize_hardware_json(&canon_bytes, &policy).expect("idempotência");
                    assert_eq!(recanon, canon_bytes, "{vec_id}: idempotência bytes");
                    assert_eq!(rejcs, jcs_sha, "{vec_id}: idempotência sha256");

                    if let Some(alt) = vec.get("input_json_alt").and_then(Value::as_str) {
                        let (alt_bytes, alt_sha) =
                            canonicalize_hardware_json(alt.as_bytes(), &policy)
                                .expect("input_json_alt");
                        assert_eq!(alt_bytes, canon_bytes, "{vec_id}: alt bytes");
                        assert_eq!(alt_sha, jcs_sha, "{vec_id}: alt sha256");
                    }

                    if let Some(perm) = vec.get("input_json_permuted").and_then(Value::as_str) {
                        let (perm_bytes, perm_sha) =
                            canonicalize_hardware_json(perm.as_bytes(), &policy)
                                .expect("input_json_permuted");
                        assert_ne!(perm_bytes, canon_bytes, "{vec_id}: sequence order");
                        assert_ne!(perm_sha, jcs_sha, "{vec_id}: sequence sha256");
                    }

                    if let Some(env) = vec.get("hardware_signature_envelope") {
                        let preimage = build_hardware_signing_preimage(
                            env["signer_role"].as_str().unwrap(),
                            env["key_id"].as_str().unwrap(),
                            env["signature_profile"].as_str().unwrap(),
                            env["digest_domain"].as_str().unwrap(),
                            env["payload_digest"].as_str().unwrap(),
                            Some(dom),
                        )
                        .expect("signing preimage");
                        assert_eq!(
                            preimage.len() as u64,
                            vec["signing_preimage_byte_length"].as_u64().unwrap(),
                            "{vec_id}: preimage len"
                        );
                        assert_eq!(
                            hex::encode(&preimage),
                            vec["signing_preimage_hex"].as_str().unwrap(),
                            "{vec_id}: preimage hex"
                        );
                        assert_eq!(
                            sha256_bytes_hex(&preimage),
                            vec["signing_preimage_sha256"].as_str().unwrap(),
                            "{vec_id}: preimage sha256"
                        );

                        let seed_vec =
                            hex::decode(vec["ed25519_seed_hex"].as_str().unwrap()).unwrap();
                        let seed: [u8; 32] = seed_vec.try_into().expect("seed 32 bytes");
                        let (pk, sig) = sign_ed25519_preimage(&seed, &preimage);
                        assert_eq!(
                            hex::encode(pk),
                            env["public_key_hex"].as_str().unwrap(),
                            "{vec_id}: pk parity"
                        );
                        assert_eq!(
                            hex::encode(sig),
                            env["signature_hex"].as_str().unwrap(),
                            "{vec_id}: sig parity"
                        );
                        verify_hardware_ed25519(&pk, &preimage, &sig)
                            .expect("Ed25519 verify_strict");
                    }

                    if let Some(nsig) = vec.get("normative_ed25519_signature") {
                        assert_eq!(
                            nsig["document_digest_sha256"].as_str().unwrap(),
                            doc_sha,
                            "{vec_id}: norm doc digest"
                        );
                        let npre = build_normative_ed25519_preimage(
                            nsig["purpose"].as_str().unwrap(),
                            nsig["schema_id"].as_str().unwrap(),
                            nsig["schema_version"].as_str().unwrap(),
                            nsig["document_digest_sha256"].as_str().unwrap(),
                            Some(nsig["purpose"].as_str().unwrap()),
                        )
                        .expect("normative preimage");
                        assert_eq!(
                            npre.len() as u64,
                            nsig["signing_preimage_byte_length"].as_u64().unwrap(),
                            "{vec_id}: norm pre len"
                        );
                        assert_eq!(
                            hex::encode(&npre),
                            nsig["signing_preimage_hex"].as_str().unwrap(),
                            "{vec_id}: norm pre hex"
                        );
                        assert_eq!(
                            sha256_bytes_hex(&npre),
                            nsig["signing_preimage_sha256"].as_str().unwrap(),
                            "{vec_id}: norm pre sha256"
                        );

                        let seed_vec =
                            hex::decode(vec["ed25519_seed_hex"].as_str().unwrap()).unwrap();
                        let seed: [u8; 32] = seed_vec.try_into().expect("seed 32 bytes");
                        let (pk, sig) = sign_ed25519_preimage(&seed, &npre);
                        assert_eq!(
                            hex::encode(pk),
                            nsig["public_key_hex"].as_str().unwrap(),
                            "{vec_id}: norm pk parity"
                        );
                        assert_eq!(
                            hex::encode(sig),
                            nsig["signature_hex"].as_str().unwrap(),
                            "{vec_id}: norm sig parity"
                        );
                        verify_hardware_ed25519(&pk, &npre, &sig)
                            .expect("normative Ed25519 verify");
                    }

                    if let Some(nine_map) = vec
                        .get("normative_nine_domain_signatures")
                        .and_then(Value::as_object)
                    {
                        assert_eq!(nine_map.len(), EXPECTED_SIGNATURE_DOMAINS.len());
                        let seed_vec =
                            hex::decode(vec["ed25519_seed_hex"].as_str().unwrap()).unwrap();
                        let seed: [u8; 32] = seed_vec.try_into().expect("seed 32 bytes");
                        let mut seen_sigs = BTreeSet::new();
                        for dom_purpose in EXPECTED_SIGNATURE_DOMAINS {
                            let entry = &nine_map[*dom_purpose];
                            let npre = build_normative_ed25519_preimage(
                                entry["purpose"].as_str().unwrap(),
                                entry["schema_id"].as_str().unwrap(),
                                entry["schema_version"].as_str().unwrap(),
                                &doc_sha,
                                Some(dom_purpose),
                            )
                            .expect("nine-domain normative preimage");
                            assert_eq!(
                                npre.len() as u64,
                                entry["signing_preimage_byte_length"].as_u64().unwrap(),
                                "{vec_id}:{dom_purpose}: len"
                            );
                            assert_eq!(
                                hex::encode(&npre),
                                entry["signing_preimage_hex"].as_str().unwrap(),
                                "{vec_id}:{dom_purpose}: hex"
                            );
                            assert_eq!(
                                sha256_bytes_hex(&npre),
                                entry["signing_preimage_sha256"].as_str().unwrap(),
                                "{vec_id}:{dom_purpose}: sha256"
                            );
                            let (pk, sig) = sign_ed25519_preimage(&seed, &npre);
                            assert_eq!(
                                hex::encode(pk),
                                entry["public_key_hex"].as_str().unwrap(),
                                "{vec_id}:{dom_purpose}: pk"
                            );
                            assert_eq!(
                                hex::encode(sig),
                                entry["signature_hex"].as_str().unwrap(),
                                "{vec_id}:{dom_purpose}: sig"
                            );
                            verify_hardware_ed25519(&pk, &npre, &sig)
                                .expect("nine-domain Ed25519 verify");
                            seen_sigs.insert(entry["signature_hex"].as_str().unwrap().to_string());
                        }
                        assert_eq!(seen_sigs.len(), 9, "{vec_id}: 9 assinaturas distintas");

                        // Replay cruzado entre PARTNER_SUBMISSION e EVIDENCE_EVENT deve falhar fechado
                        let ps = &nine_map["PARTNER_SUBMISSION"];
                        let ev = &nine_map["EVIDENCE_EVENT"];
                        let pk_ps = hex::decode(ps["public_key_hex"].as_str().unwrap()).unwrap();
                        let sig_ps = hex::decode(ps["signature_hex"].as_str().unwrap()).unwrap();
                        let pre_ev =
                            hex::decode(ev["signing_preimage_hex"].as_str().unwrap()).unwrap();
                        let err = verify_hardware_ed25519(&pk_ps, &pre_ev, &sig_ps)
                            .expect_err("replay cruzado PARTNER_SUBMISSION -> EVIDENCE_EVENT");
                        assert_eq!(err, "REJECTED_ED25519_SIGNATURE_MISMATCH");
                    }
                }
            },
            "negative" => {
                if let Some(cases) = vec.get("cases").and_then(Value::as_array) {
                    assert!(!cases.is_empty(), "{vec_id}: cases vazio");
                    for case in cases {
                        let raw = case_raw_bytes(case);
                        let policy = build_array_policy(case.get("array_policy"));
                        let expected_err = case["expected_error"].as_str().unwrap();
                        let label = case["label"].as_str().unwrap();
                        let err = canonicalize_hardware_json(&raw, &policy)
                            .expect_err(&format!("{vec_id}:{label} deve falhar fechado"));
                        assert_eq!(err, expected_err, "{vec_id}:{label}");
                    }
                } else {
                    match cat {
                        "digest_domain_confusion" => {
                            let src_id = vec["source_vector_ref"].as_str().unwrap();
                            let src = &vectors[src_id]["hardware_signature_envelope"];
                            let err = build_hardware_signing_preimage(
                                src["signer_role"].as_str().unwrap(),
                                src["key_id"].as_str().unwrap(),
                                src["signature_profile"].as_str().unwrap(),
                                vec["substituted_domain"].as_str().unwrap(),
                                src["payload_digest"].as_str().unwrap(),
                                Some(vec["expected_domain"].as_str().unwrap()),
                            )
                            .expect_err("CAN-T027 confusão de domínio deve falhar");
                            assert_eq!(err, vec["expected_error"].as_str().unwrap());
                        }
                        "ed25519_length_prefix_boundary_shift" => {
                            let src_id = vec["source_vector_ref"].as_str().unwrap();
                            let src = &vectors[src_id]["hardware_signature_envelope"];
                            let shifted = build_hardware_signing_preimage(
                                vec["shifted_signer_role"].as_str().unwrap(),
                                vec["shifted_key_id"].as_str().unwrap(),
                                src["signature_profile"].as_str().unwrap(),
                                src["digest_domain"].as_str().unwrap(),
                                src["payload_digest"].as_str().unwrap(),
                                Some(src["digest_domain"].as_str().unwrap()),
                            )
                            .expect("shifted preimage");
                            let pk = hex::decode(src["public_key_hex"].as_str().unwrap()).unwrap();
                            let sig = hex::decode(src["signature_hex"].as_str().unwrap()).unwrap();
                            let err = verify_hardware_ed25519(&pk, &shifted, &sig)
                                .expect_err("CAN-T030 boundary shift deve falhar");
                            assert_eq!(err, vec["expected_error"].as_str().unwrap());
                        }
                        "ed25519_tampered_signature_or_digest" => {
                            let src_id = vec["source_vector_ref"].as_str().unwrap();
                            let src_vec = &vectors[src_id];
                            let src = &src_vec["hardware_signature_envelope"];
                            let pre =
                                hex::decode(src_vec["signing_preimage_hex"].as_str().unwrap())
                                    .unwrap();
                            let pk = hex::decode(src["public_key_hex"].as_str().unwrap()).unwrap();
                            let sig = hex::decode(src["signature_hex"].as_str().unwrap()).unwrap();

                            let mut tampered_sig = sig.clone();
                            let byte_idx =
                                vec["tamper_signature_byte_index"].as_u64().unwrap() as usize;
                            let mask = vec["tamper_xor_mask"].as_u64().unwrap() as u8;
                            tampered_sig[byte_idx] ^= mask;
                            let err_sig = verify_hardware_ed25519(&pk, &pre, &tampered_sig)
                                .expect_err("CAN-T031 assinatura adulterada deve falhar");
                            assert_eq!(err_sig, vec["expected_error"].as_str().unwrap());

                            let mut tampered_pre = pre.clone();
                            let last = tampered_pre.len() - 1;
                            tampered_pre[last] ^= 0x01;
                            let err_dig = verify_hardware_ed25519(&pk, &tampered_pre, &sig)
                                .expect_err("CAN-T031 digest adulterado deve falhar");
                            assert_eq!(err_dig, vec["expected_error"].as_str().unwrap());
                        }
                        "ed25519_malleable_s_and_invalid_lengths" => {
                            let src_id = vec["source_vector_ref"].as_str().unwrap();
                            let src_vec = &vectors[src_id];
                            let src = &src_vec["hardware_signature_envelope"];
                            let pre =
                                hex::decode(src_vec["signing_preimage_hex"].as_str().unwrap())
                                    .unwrap();
                            let pk = hex::decode(src["public_key_hex"].as_str().unwrap()).unwrap();
                            let sig = hex::decode(src["signature_hex"].as_str().unwrap()).unwrap();

                            let s_le: [u8; 32] = sig[32..64].try_into().unwrap();
                            let s_malleable = add_order_l_le(&s_le);
                            let mut malleable_sig = Vec::with_capacity(64);
                            malleable_sig.extend_from_slice(&sig[0..32]);
                            malleable_sig.extend_from_slice(&s_malleable);
                            let err_mal = verify_hardware_ed25519(&pk, &pre, &malleable_sig)
                                .expect_err("CAN-T032 S >= L deve falhar");
                            assert_eq!(err_mal, vec["expected_error"].as_str().unwrap());

                            for bad in vec["invalid_length_cases"].as_array().unwrap() {
                                let pk_bad = bad
                                    .get("public_key_hex")
                                    .and_then(Value::as_str)
                                    .map(|h| hex::decode(h).unwrap())
                                    .unwrap_or_else(|| pk.clone());
                                let sig_bad = bad
                                    .get("signature_hex")
                                    .and_then(Value::as_str)
                                    .map(|h| hex::decode(h).unwrap())
                                    .unwrap_or_else(|| sig.clone());
                                let err = verify_hardware_ed25519(&pk_bad, &pre, &sig_bad)
                                    .expect_err("CAN-T032 comprimento inválido deve falhar");
                                assert_eq!(err, bad["expected_error"].as_str().unwrap());
                            }
                        }
                        other => panic!("categoria negativa não tratada: {vec_id} ({other})"),
                    }
                }
            }
            other => panic!("kind inválido '{other}' em {vec_id}"),
        }
    }
}

#[test]
fn verifies_operational_limits_and_all_27_can_error_codes_fail_closed() {
    let empty_policy = HwArrayPolicy::new();

    // Fronteiras válidas positivas: depth=32, key=256 bytes, inteiro negativo seguro
    let depth_32 = format!(
        "{}{{}}{}",
        "{\"a\":".repeat(MAX_DEPTH - 1),
        "}".repeat(MAX_DEPTH - 1)
    );
    canonicalize_hardware_json(depth_32.as_bytes(), &empty_policy).expect("depth 32 válida");
    let key_256 = format!("{{\"{}\":-1}}", "k".repeat(MAX_KEY_UTF8_BYTES));
    canonicalize_hardware_json(key_256.as_bytes(), &empty_policy)
        .expect("chave 256 bytes e -1 válidos");

    // 6 estouros de limites operacionais (CAN-E015..CAN-E020)
    let mut oversized_doc = Vec::with_capacity(MAX_DOCUMENT_BYTES + 2);
    oversized_doc.push(b'{');
    oversized_doc.resize(MAX_DOCUMENT_BYTES + 1, b' ');
    oversized_doc.push(b'}');

    let depth_33 = format!(
        "{}{{}}{}",
        "{\"a\":".repeat(MAX_DEPTH),
        "}".repeat(MAX_DEPTH)
    );

    let mut props_4097 = String::from("{");
    for idx in 0..=MAX_PROPERTIES {
        if idx > 0 {
            props_4097.push(',');
        }
        use std::fmt::Write as _;
        let _ = write!(props_4097, "\"k{idx}\":0");
    }
    props_4097.push('}');

    let mut items_65537 = String::from("{\"a\":[");
    for idx in 0..=MAX_ARRAY_ITEMS {
        if idx > 0 {
            items_65537.push(',');
        }
        items_65537.push('0');
    }
    items_65537.push_str("]}");

    let str_over_1m = format!("{{\"s\":\"{}\"}}", "x".repeat(MAX_STRING_BYTES + 1));
    let key_257 = format!("{{\"{}\":1}}", "k".repeat(MAX_KEY_UTF8_BYTES + 1));

    let profile = load_profile_json();
    let t028_nsig = &profile["conformance_vectors"]["CAN-T028"]["normative_ed25519_signature"];
    let t028_pk = hex::decode(t028_nsig["public_key_hex"].as_str().unwrap()).unwrap();
    let t028_pre = hex::decode(t028_nsig["signing_preimage_hex"].as_str().unwrap()).unwrap();
    let t028_sig = hex::decode(t028_nsig["signature_hex"].as_str().unwrap()).unwrap();
    let mut bad_pre = t028_pre.clone();
    let last_idx = bad_pre.len() - 1;
    bad_pre[last_idx] ^= 0x01;

    let mut set_policy = HwArrayPolicy::new();
    set_policy.insert("/domains".to_string(), HwArrayRule::SetStrings);

    let mut lp_buf = Vec::new();
    let lp_over = vec![b'x'; MAX_LENGTH_PREFIX_BYTES + 1];

    let results: Vec<(&str, &'static str)> = vec![
        (
            "CAN-E001",
            canonicalize_hardware_json(b"   ", &empty_policy).unwrap_err(),
        ),
        (
            "CAN-E002",
            canonicalize_hardware_json(b"\xef\xbb\xbf{}", &empty_policy).unwrap_err(),
        ),
        (
            "CAN-E003",
            canonicalize_hardware_json(b"{\"a\":\"\xff\xfe\"}", &empty_policy).unwrap_err(),
        ),
        (
            "CAN-E004",
            canonicalize_hardware_json(b"{\"a\":\"\\ud800\"}", &empty_policy).unwrap_err(),
        ),
        (
            "CAN-E005",
            canonicalize_hardware_json(b"{\"a\":\"e\\u0301\"}", &empty_policy).unwrap_err(),
        ),
        (
            "CAN-E006",
            canonicalize_hardware_json(b"{\"a\":}", &empty_policy).unwrap_err(),
        ),
        (
            "CAN-E007",
            canonicalize_hardware_json(b"{} 123", &empty_policy).unwrap_err(),
        ),
        (
            "CAN-E008",
            canonicalize_hardware_json(b"[1,2]", &empty_policy).unwrap_err(),
        ),
        (
            "CAN-E009",
            canonicalize_hardware_json(b"{\"a\":1,\"a\":2}", &empty_policy).unwrap_err(),
        ),
        (
            "CAN-E010",
            canonicalize_hardware_json(b"{\"v\":1.5}", &empty_policy).unwrap_err(),
        ),
        (
            "CAN-E011",
            canonicalize_hardware_json(b"{\"v\":-0}", &empty_policy).unwrap_err(),
        ),
        (
            "CAN-E012",
            canonicalize_hardware_json(b"{\"v\":-01}", &empty_policy).unwrap_err(),
        ),
        (
            "CAN-E013",
            canonicalize_hardware_json(b"{\"v\":NaN}", &empty_policy).unwrap_err(),
        ),
        (
            "CAN-E014",
            canonicalize_hardware_json(b"{\"v\":-9007199254740992}", &empty_policy).unwrap_err(),
        ),
        (
            "CAN-E015",
            canonicalize_hardware_json(&oversized_doc, &empty_policy).unwrap_err(),
        ),
        (
            "CAN-E016",
            canonicalize_hardware_json(depth_33.as_bytes(), &empty_policy).unwrap_err(),
        ),
        (
            "CAN-E017",
            canonicalize_hardware_json(props_4097.as_bytes(), &empty_policy).unwrap_err(),
        ),
        (
            "CAN-E018",
            canonicalize_hardware_json(items_65537.as_bytes(), &empty_policy).unwrap_err(),
        ),
        (
            "CAN-E019",
            canonicalize_hardware_json(str_over_1m.as_bytes(), &empty_policy).unwrap_err(),
        ),
        (
            "CAN-E020",
            canonicalize_hardware_json(key_257.as_bytes(), &empty_policy).unwrap_err(),
        ),
        (
            "CAN-E021",
            canonicalize_hardware_json(b"{\"tolerance_ppm\":-1}", &empty_policy).unwrap_err(),
        ),
        (
            "CAN-E022",
            canonicalize_hardware_json(b"{\"signature\":\"aa\"}", &empty_policy).unwrap_err(),
        ),
        (
            "CAN-E023",
            canonicalize_hardware_json(b"{\"domains\":[\"H01\",\"H01\"]}", &set_policy)
                .unwrap_err(),
        ),
        (
            "CAN-E024",
            build_normative_ed25519_preimage(
                "UNKNOWN_DOMAIN",
                "ARKHE-HARDWARE-RD-ARCHITECTURE-v0.1",
                "0.1.0",
                t028_nsig["document_digest_sha256"].as_str().unwrap(),
                None,
            )
            .unwrap_err(),
        ),
        (
            "CAN-E025",
            push_length_prefixed(&mut lp_buf, &lp_over).unwrap_err(),
        ),
        (
            "CAN-E026",
            verify_hardware_ed25519(&[0xAA; 31], &t028_pre, &t028_sig).unwrap_err(),
        ),
        (
            "CAN-E027",
            verify_hardware_ed25519(&t028_pk, &bad_pre, &t028_sig).unwrap_err(),
        ),
    ];

    assert_eq!(results.len(), 27);
    for (idx, (expected_can, actual_sym)) in results.into_iter().enumerate() {
        let seq_code = format!("CAN-E{:03}", idx + 1);
        assert_eq!(expected_can, seq_code.as_str());
        assert_eq!(
            symbolic_to_can_error(actual_sym),
            expected_can,
            "probe {expected_can} retornou {actual_sym}"
        );
    }
}

struct StrictEvidenceV02Parser<'a> {
    src: &'a [u8],
    pos: usize,
}

impl<'a> StrictEvidenceV02Parser<'a> {
    fn new(src: &'a [u8]) -> Self {
        Self { src, pos: 0 }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.src.len()
            && matches!(self.src[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
    }

    fn parse_root(&mut self) -> Result<Value, &'static str> {
        self.skip_ws();
        if self.pos >= self.src.len() {
            return Err("REJECTED_EMPTY_INPUT");
        }
        let val = self.parse_value(0)?;
        self.skip_ws();
        if self.pos < self.src.len() {
            return Err("REJECTED_TRAILING_DATA");
        }
        if !val.is_object() {
            return Err("REJECTED_ROOT_MUST_BE_OBJECT");
        }
        Ok(val)
    }

    fn parse_value(&mut self, depth: usize) -> Result<Value, &'static str> {
        if depth > EVIDENCE_V02_MAX_NESTING_DEPTH {
            return Err("REJECTED_MAX_DEPTH_EXCEEDED");
        }
        self.skip_ws();
        if self.pos >= self.src.len() {
            return Err("REJECTED_JSON_SYNTAX");
        }
        match self.src[self.pos] {
            b'{' => self.parse_object(depth + 1),
            b'[' => self.parse_array(depth + 1),
            b'"' => self.parse_string().map(Value::String),
            b't' if self.src[self.pos..].starts_with(b"true") => {
                self.pos += 4;
                Ok(Value::Bool(true))
            }
            b'f' if self.src[self.pos..].starts_with(b"false") => {
                self.pos += 5;
                Ok(Value::Bool(false))
            }
            b'n' if self.src[self.pos..].starts_with(b"null") => {
                self.pos += 4;
                Ok(Value::Null)
            }
            b'N' if self.src[self.pos..].starts_with(b"NaN") => Err("REJECTED_NON_FINITE_NUMBER"),
            b'I' if self.src[self.pos..].starts_with(b"Infinity") => {
                Err("REJECTED_NON_FINITE_NUMBER")
            }
            b'+' | b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err("REJECTED_JSON_SYNTAX"),
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<Value, &'static str> {
        if depth > EVIDENCE_V02_MAX_NESTING_DEPTH {
            return Err("REJECTED_MAX_DEPTH_EXCEEDED");
        }
        self.pos += 1;
        self.skip_ws();
        let mut map = Map::new();
        if self.pos < self.src.len() && self.src[self.pos] == b'}' {
            self.pos += 1;
            return Ok(Value::Object(map));
        }
        loop {
            self.skip_ws();
            if self.pos >= self.src.len() || self.src[self.pos] != b'"' {
                return Err("REJECTED_JSON_SYNTAX");
            }
            let key = self.parse_string()?;
            if map.contains_key(&key) {
                return Err("REJECTED_DUPLICATE_KEY");
            }
            if map.len() + 1 > EVIDENCE_V02_MAX_OBJECT_PROPERTIES {
                return Err("REJECTED_MAX_OBJECT_PROPERTIES_EXCEEDED");
            }
            self.skip_ws();
            if self.pos >= self.src.len() || self.src[self.pos] != b':' {
                return Err("REJECTED_JSON_SYNTAX");
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            map.insert(key, val);
            self.skip_ws();
            if self.pos >= self.src.len() {
                return Err("REJECTED_JSON_SYNTAX");
            }
            match self.src[self.pos] {
                b',' => {
                    self.pos += 1;
                }
                b'}' => {
                    self.pos += 1;
                    return Ok(Value::Object(map));
                }
                _ => return Err("REJECTED_JSON_SYNTAX"),
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<Value, &'static str> {
        if depth > EVIDENCE_V02_MAX_NESTING_DEPTH {
            return Err("REJECTED_MAX_DEPTH_EXCEEDED");
        }
        self.pos += 1;
        self.skip_ws();
        let mut items = Vec::new();
        if self.pos < self.src.len() && self.src[self.pos] == b']' {
            self.pos += 1;
            return Ok(Value::Array(items));
        }
        loop {
            if items.len() + 1 > EVIDENCE_V02_MAX_ARRAY_ITEMS {
                return Err("REJECTED_MAX_ARRAY_ITEMS_EXCEEDED");
            }
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            if self.pos >= self.src.len() {
                return Err("REJECTED_JSON_SYNTAX");
            }
            match self.src[self.pos] {
                b',' => {
                    self.pos += 1;
                }
                b']' => {
                    self.pos += 1;
                    return Ok(Value::Array(items));
                }
                _ => return Err("REJECTED_JSON_SYNTAX"),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, &'static str> {
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.src.len() {
            let b = self.src[self.pos];
            if b == b'"' {
                self.pos += 1;
                if !is_nfc(&out) {
                    return Err("REJECTED_NON_NFC_STRING");
                }
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                if self.pos >= self.src.len() {
                    return Err("REJECTED_JSON_SYNTAX");
                }
                let esc = self.src[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let unit = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&unit) {
                            if !self.src[self.pos..].starts_with(b"\\u") {
                                return Err("REJECTED_LONE_SURROGATE");
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err("REJECTED_LONE_SURROGATE");
                            }
                            let scalar = 0x10000
                                + (((unit as u32) - 0xD800) << 10)
                                + ((low as u32) - 0xDC00);
                            let ch = char::from_u32(scalar).ok_or("REJECTED_LONE_SURROGATE")?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&unit) {
                            return Err("REJECTED_LONE_SURROGATE");
                        } else {
                            let ch = char::from_u32(unit as u32).ok_or("REJECTED_JSON_SYNTAX")?;
                            out.push(ch);
                        }
                    }
                    _ => return Err("REJECTED_JSON_SYNTAX"),
                }
            } else if b <= 0x1F {
                return Err("REJECTED_JSON_SYNTAX");
            } else {
                let s = std::str::from_utf8(&self.src[self.pos..])
                    .map_err(|_| "REJECTED_INVALID_UTF8")?;
                let ch = s.chars().next().ok_or("REJECTED_JSON_SYNTAX")?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
        }
        Err("REJECTED_JSON_SYNTAX")
    }

    fn parse_hex4(&mut self) -> Result<u16, &'static str> {
        if self.pos + 4 > self.src.len() {
            return Err("REJECTED_JSON_SYNTAX");
        }
        let s = std::str::from_utf8(&self.src[self.pos..self.pos + 4])
            .map_err(|_| "REJECTED_JSON_SYNTAX")?;
        let val = u16::from_str_radix(s, 16).map_err(|_| "REJECTED_JSON_SYNTAX")?;
        self.pos += 4;
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<Value, &'static str> {
        let start = self.pos;
        if self.src[start..].starts_with(b"-NaN") || self.src[start..].starts_with(b"-Infinity") {
            return Err("REJECTED_NON_FINITE_NUMBER");
        }
        while self.pos < self.src.len()
            && matches!(
                self.src[self.pos],
                b'-' | b'+' | b'0'..=b'9' | b'.' | b'e' | b'E'
            )
        {
            self.pos += 1;
        }
        let token =
            std::str::from_utf8(&self.src[start..self.pos]).map_err(|_| "REJECTED_JSON_SYNTAX")?;
        if token.starts_with('+') {
            return Err("REJECTED_LEADING_ZERO_NUMBER");
        }
        if token.contains('.') || token.contains('e') || token.contains('E') {
            return Err("REJECTED_FLOAT_OR_EXPONENT");
        }
        if token == "-0" {
            return Err("REJECTED_NEGATIVE_OR_NEG_ZERO");
        }
        let digits = token.strip_prefix('-').unwrap_or(token);
        if digits.len() > 1 && digits.starts_with('0') {
            return Err("REJECTED_LEADING_ZERO_NUMBER");
        }
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err("REJECTED_JSON_SYNTAX");
        }
        let parsed: i64 = token
            .parse()
            .map_err(|_| "REJECTED_INTEGER_OUT_OF_SAFE_RANGE")?;
        if !(SAFE_SIGNED_INT_MIN..=SAFE_SIGNED_INT_MAX).contains(&parsed) {
            return Err("REJECTED_INTEGER_OUT_OF_SAFE_RANGE");
        }
        Ok(Value::Number(Number::from(parsed)))
    }
}

fn canonicalize_hardware_evidence_v02_json(raw: &[u8]) -> Result<(Vec<u8>, String), &'static str> {
    if raw.len() > EVIDENCE_V02_MAX_PAYLOAD_BYTES {
        return Err("REJECTED_MAX_PAYLOAD_BYTES_EXCEEDED");
    }
    if raw.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err("REJECTED_UTF8_BOM");
    }
    let text = std::str::from_utf8(raw).map_err(|_| "REJECTED_INVALID_UTF8")?;
    let parsed = StrictEvidenceV02Parser::new(text.as_bytes()).parse_root()?;
    if let Some(root_map) = parsed.as_object() {
        for field in FORBIDDEN_HW_ENVELOPE_FIELDS {
            if root_map.contains_key(*field) {
                return Err("REJECTED_ENVELOPE_FIELD_IN_PAYLOAD");
            }
        }
    }
    validate_hardware_metrology_fields(&parsed)?;
    let canon_bytes = canonical_jcs_bytes(&parsed).map_err(|_| "REJECTED_JSON_SYNTAX")?;
    let sha = sha256_bytes_hex(&canon_bytes);
    Ok((canon_bytes, sha))
}

fn is_allowed_v02_domain(domain_ascii: &str) -> bool {
    EXPECTED_V02_DOMAINS
        .iter()
        .any(|(_, ascii)| *ascii == domain_ascii)
}

fn compute_hardware_v02_domain_digest(
    domain_ascii: &str,
    canonical_bytes: &[u8],
) -> Result<String, &'static str> {
    if !is_allowed_v02_domain(domain_ascii) {
        return Err("REJECTED_DIGEST_DOMAIN_CONFUSION");
    }
    let mut preimage = Vec::with_capacity(domain_ascii.len() + 1 + canonical_bytes.len());
    preimage.extend_from_slice(domain_ascii.as_bytes());
    preimage.push(0x00);
    preimage.extend_from_slice(canonical_bytes);
    Ok(sha256_bytes_hex(&preimage))
}

fn resolve_json_pointer<'a>(doc: &'a Value, pointer: &str) -> &'a Value {
    assert!(
        pointer.starts_with("#/"),
        "ponteiro JSON inválido: '{pointer}'"
    );
    let mut cur = doc;
    for seg in pointer[2..].split('/') {
        cur = cur
            .get(seg)
            .unwrap_or_else(|| panic!("ponteiro JSON '{pointer}' não resolveu segmento '{seg}'"));
    }
    cur
}

fn validate_single_signature_v1_and_unique_can_errors(profile: &Value) -> Result<(), String> {
    fn walk_magic(
        node: &Value,
        path: &str,
        sig_v1_paths: &mut Vec<String>,
        legacy_sig_paths: &mut Vec<String>,
    ) {
        match node {
            Value::Object(map) => {
                if map.get("magic_ascii").and_then(Value::as_str)
                    == Some("ARKHE:HARDWARE:SIGNATURE:V1")
                {
                    sig_v1_paths.push(path.to_string());
                }
                if map.get("magic_ascii").and_then(Value::as_str) == Some("ARKHE:HARDWARE:SIG:V1") {
                    legacy_sig_paths.push(path.to_string());
                }
                for (k, v) in map {
                    walk_magic(v, &format!("{path}/{k}"), sig_v1_paths, legacy_sig_paths);
                }
            }
            Value::Array(arr) => {
                for (idx, item) in arr.iter().enumerate() {
                    walk_magic(
                        item,
                        &format!("{path}[{idx}]"),
                        sig_v1_paths,
                        legacy_sig_paths,
                    );
                }
            }
            _ => {}
        }
    }

    let mut sig_v1_paths = Vec::new();
    let mut legacy_sig_paths = Vec::new();
    walk_magic(profile, "#", &mut sig_v1_paths, &mut legacy_sig_paths);

    if sig_v1_paths != vec!["#/hardware_signature_envelope/normative_ed25519_framing"] {
        return Err(format!(
            "deve existir exatamente um layout normativo sob ARKHE:HARDWARE:SIGNATURE:V1; encontrado: {sig_v1_paths:?}"
        ));
    }
    if legacy_sig_paths != vec!["#/hardware_signature_envelope/signing_input_framing"] {
        return Err(format!(
            "ARKHE:HARDWARE:SIG:V1 deve existir exclusivamente como legado v0.1; encontrado: {legacy_sig_paths:?}"
        ));
    }

    if let Some(binding) = profile
        .get("evidence_v02_binding")
        .and_then(Value::as_object)
    {
        for forbidden_dup in [
            "signature_framing_v1",
            "operational_limits",
            "invariant_and_error_mapping",
        ] {
            if binding.contains_key(forbidden_dup) {
                return Err(format!(
                    "evidence_v02_binding não pode redefinir '{forbidden_dup}' (split-brain proibido)"
                ));
            }
        }
    }

    let top_errors = profile["error_codes"]
        .as_array()
        .ok_or_else(|| "tabela top-level error_codes ausente".to_string())?;
    let mut code_to_symbol = BTreeMap::new();
    for (idx, entry) in top_errors.iter().enumerate() {
        let code = entry["code"]
            .as_str()
            .ok_or_else(|| "error_codes.code ausente".to_string())?;
        let sym = entry["symbolic_name"]
            .as_str()
            .ok_or_else(|| "error_codes.symbolic_name ausente".to_string())?;
        let expected_code = format!("CAN-E{:03}", idx + 1);
        if code != expected_code {
            return Err(format!(
                "esperado '{expected_code}' em error_codes[{idx}], obtido '{code}'"
            ));
        }
        if code_to_symbol
            .insert(code.to_string(), sym.to_string())
            .is_some()
        {
            return Err(format!("código duplicado em error_codes: {code}"));
        }
    }
    if code_to_symbol.len() != 27 {
        return Err(format!(
            "esperados 27 códigos em error_codes, obtido {}",
            code_to_symbol.len()
        ));
    }

    fn is_can_code(s: &str) -> bool {
        s.len() == 8 && s.starts_with("CAN-E") && s[5..].bytes().all(|b| b.is_ascii_digit())
    }

    fn expected_for_key(key: &str) -> Option<&'static str> {
        match key {
            "float_or_exponent" => Some("CAN-E010"),
            "negative_zero" => Some("CAN-E011"),
            "leading_zero" | "leading_zero_or_plus" => Some("CAN-E012"),
            "non_finite" => Some("CAN-E013"),
            "out_of_range" | "out_of_safe_range" => Some("CAN-E014"),
            "max_document_bytes" | "max_payload_bytes_exceeded" => Some("CAN-E015"),
            "max_depth" | "max_nesting_depth_exceeded" => Some("CAN-E016"),
            "max_properties" | "max_object_properties_exceeded" => Some("CAN-E017"),
            "max_array_items" | "max_array_items_exceeded" => Some("CAN-E018"),
            "max_string_bytes" => Some("CAN-E019"),
            "max_key_utf8_bytes" => Some("CAN-E020"),
            "confusion_rejection_code" | "digest_domain_confusion" => Some("CAN-E024"),
            _ => None,
        }
    }

    fn walk_can_codes(
        node: &Value,
        path: &str,
        code_to_symbol: &BTreeMap<String, String>,
    ) -> Result<(), String> {
        match node {
            Value::Object(map) => {
                if map.contains_key("can_error_codes") {
                    return Err(format!(
                        "subseção não pode redefinir 'can_error_codes' em {path}"
                    ));
                }
                for (k, v) in map {
                    let child_path = format!("{path}/{k}");
                    if let Some(s) = v.as_str() {
                        if is_can_code(s) {
                            if !code_to_symbol.contains_key(s) {
                                return Err(format!(
                                    "código CAN desconhecido '{s}' em {child_path}"
                                ));
                            }
                            if let Some(expected) = expected_for_key(k) {
                                if s != expected {
                                    return Err(format!(
                                        "conflito de mapeamento em {child_path}: obtido '{s}', esperado '{expected}'"
                                    ));
                                }
                            }
                        }
                    } else {
                        walk_can_codes(v, &child_path, code_to_symbol)?;
                    }
                }
            }
            Value::Array(arr) => {
                for (idx, item) in arr.iter().enumerate() {
                    if let Some(s) = item.as_str() {
                        if is_can_code(s) && !code_to_symbol.contains_key(s) {
                            return Err(format!("código CAN desconhecido '{s}' em {path}[{idx}]"));
                        }
                    } else {
                        walk_can_codes(item, &format!("{path}[{idx}]"), code_to_symbol)?;
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    walk_can_codes(profile, "#", &code_to_symbol)
}

#[test]
fn verifies_single_normative_signature_v1_layout_and_unique_can_error_codes() {
    let profile = load_profile_json();
    validate_single_signature_v1_and_unique_can_errors(&profile)
        .expect("perfil canônico deve ter SSOT único para SIGNATURE:V1 e CAN-E001..E027");

    // Negativo 1: injetar segundo layout sob ARKHE:HARDWARE:SIGNATURE:V1 falha fechado
    let mut dup_layout = profile.clone();
    dup_layout["evidence_v02_binding"]["signature_framing_v1"] = serde_json::json!({
        "magic_ascii": "ARKHE:HARDWARE:SIGNATURE:V1",
        "layout": "CONFLICTING_LAYOUT"
    });
    let err_dup = validate_single_signature_v1_and_unique_can_errors(&dup_layout)
        .expect_err("split-brain de ARKHE:HARDWARE:SIGNATURE:V1 deve falhar fechado");
    assert!(err_dup.contains("ARKHE:HARDWARE:SIGNATURE:V1"));

    // Negativo 2: colisão CAN-E024 vs CAN-E026 falha fechado
    let mut conflicting_can = profile.clone();
    conflicting_can["evidence_v02_binding"]["domain_separators_v02"]["confusion_rejection_code"] =
        Value::String("CAN-E026".to_string());
    let err_can = validate_single_signature_v1_and_unique_can_errors(&conflicting_can)
        .expect_err("colisão CAN-E024/CAN-E026 deve falhar fechado");
    assert!(err_can.contains("conflito de mapeamento"));
}

#[test]
fn verifies_evidence_v02_binding_limits_mapping_signed_ints_and_signature_v1() {
    let profile = load_profile_json();
    let binding = profile
        .get("evidence_v02_binding")
        .expect("seção aditiva obrigatória evidence_v02_binding ausente");

    assert_eq!(
        binding["binding_id"].as_str(),
        Some("ARKHE-HARDWARE-C14N-EVIDENCE-V02-BINDING")
    );
    assert_eq!(binding["binding_version"].as_str(), Some("0.2.0"));
    assert_eq!(
        binding["mode"].as_str(),
        Some("ADDITIVE_BACKWARD_COMPATIBLE")
    );

    let root = repo_root();
    let target_contracts = binding["target_evidence_contracts"]
        .as_array()
        .expect("target_evidence_contracts");
    assert!(!target_contracts.is_empty());
    for rel in target_contracts {
        let rel_str = rel.as_str().expect("target contract string");
        assert!(
            root.join(rel_str).is_file(),
            "contrato alvo ausente: {rel_str}"
        );
    }

    // 1. Delegação declarativa ao SSOT raiz (sem redefinições locais)
    assert_eq!(
        binding["operational_limits_ref"].as_str(),
        Some("#/operational_limits")
    );
    assert_eq!(binding["invariants_ref"].as_str(), Some("#/invariants"));
    assert_eq!(binding["error_codes_ref"].as_str(), Some("#/error_codes"));
    assert_eq!(
        binding["framing_ref"].as_str(),
        Some("#/hardware_signature_envelope/normative_ed25519_framing")
    );

    let limits = resolve_json_pointer(
        &profile,
        binding["operational_limits_ref"].as_str().unwrap(),
    );
    assert_eq!(limits["enforcement_mode"].as_str(), Some("FAIL_CLOSED"));
    assert_eq!(
        limits["max_document_bytes"].as_u64(),
        Some(MAX_DOCUMENT_BYTES as u64)
    );
    assert_eq!(limits["max_depth"].as_u64(), Some(MAX_DEPTH as u64));
    assert_eq!(
        limits["max_properties"].as_u64(),
        Some(MAX_PROPERTIES as u64)
    );
    assert_eq!(
        limits["max_array_items"].as_u64(),
        Some(MAX_ARRAY_ITEMS as u64)
    );
    assert_eq!(
        limits["error_codes"]["max_document_bytes"].as_str(),
        Some("CAN-E015")
    );
    assert_eq!(
        limits["error_codes"]["max_depth"].as_str(),
        Some("CAN-E016")
    );
    assert_eq!(
        limits["error_codes"]["max_properties"].as_str(),
        Some("CAN-E017")
    );
    assert_eq!(
        limits["error_codes"]["max_array_items"].as_str(),
        Some("CAN-E018")
    );

    // 2. Domínio inteiro seguro com negativos (v0.2) preservando v0.1
    let signed_dom = &binding["signed_safe_integer_domain"];
    assert_eq!(
        signed_dom["allowed_kind"].as_str(),
        Some("SIGNED_SAFE_INTEGER_IEEE754_IJSON")
    );
    assert_eq!(signed_dom["min_value"].as_i64(), Some(SAFE_SIGNED_INT_MIN));
    assert_eq!(signed_dom["max_value"].as_i64(), Some(SAFE_SIGNED_INT_MAX));
    assert_eq!(
        signed_dom["allow_negative_safe_integers"].as_bool(),
        Some(true)
    );
    assert_eq!(signed_dom["forbid_negative_zero"].as_bool(), Some(true));
    assert_eq!(signed_dom["forbid_floats"].as_bool(), Some(true));
    assert_eq!(signed_dom["forbid_exponents"].as_bool(), Some(true));
    assert_eq!(signed_dom["forbid_leading_zeros"].as_bool(), Some(true));
    assert_eq!(signed_dom["forbid_plus_sign"].as_bool(), Some(true));
    assert_eq!(
        signed_dom["rejection_codes"]["float_or_exponent"].as_str(),
        Some("CAN-E010")
    );
    assert_eq!(
        signed_dom["rejection_codes"]["negative_zero"].as_str(),
        Some("CAN-E011")
    );
    assert_eq!(
        signed_dom["rejection_codes"]["leading_zero_or_plus"].as_str(),
        Some("CAN-E012")
    );
    assert_eq!(
        signed_dom["rejection_codes"]["non_finite"].as_str(),
        Some("CAN-E013")
    );
    assert_eq!(
        signed_dom["rejection_codes"]["out_of_safe_range"].as_str(),
        Some("CAN-E014")
    );
    assert_eq!(
        profile["numeric_domain"]["forbid_negative"].as_bool(),
        Some(false)
    );
    assert_eq!(
        profile["numeric_domain"]["forbid_negative_zero"].as_bool(),
        Some(true)
    );
    assert_eq!(
        profile["numeric_domain"]["min_value"].as_i64(),
        Some(SAFE_SIGNED_INT_MIN)
    );

    // 3. 9 domínios prefix-free preservando HW-DOM-01..06 byte-a-byte
    let v01_entries = profile["domain_separators"]["entries"]
        .as_array()
        .expect("v0.1 domain_separators");
    let v02_dom = &binding["domain_separators_v02"];
    let v02_entries = v02_dom["entries"]
        .as_array()
        .expect("v0.2 domain_separators_v02");
    assert_eq!(v02_dom["count"].as_u64(), Some(9));
    assert_eq!(v02_dom["v01_preserved_count"].as_u64(), Some(6));
    assert_eq!(v02_dom["v02_additive_count"].as_u64(), Some(3));
    assert_eq!(
        v02_dom["confusion_rejection_code"].as_str(),
        Some("CAN-E024")
    );
    assert_eq!(v02_entries.len(), EXPECTED_V02_DOMAINS.len());

    let mut raw_domains = Vec::with_capacity(v02_entries.len());
    for (idx, (entry, (expected_key, expected_ascii))) in v02_entries
        .iter()
        .zip(EXPECTED_V02_DOMAINS.iter())
        .enumerate()
    {
        let expected_id = format!("HW-DOM-0{}", idx + 1);
        assert_eq!(entry["id"].as_str(), Some(expected_id.as_str()));
        assert_eq!(entry["key"].as_str(), Some(*expected_key));
        assert_eq!(entry["ascii"].as_str(), Some(*expected_ascii));
        let mut raw = expected_ascii.as_bytes().to_vec();
        raw.push(0x00);
        assert_eq!(
            entry["null_terminated_hex"].as_str(),
            Some(hex::encode(&raw).as_str())
        );
        assert_eq!(
            entry["byte_length_with_null"].as_u64(),
            Some(raw.len() as u64)
        );
        if idx < 6 {
            assert_eq!(entry["compatibility_tier"].as_str(), Some("v0.1_preserved"));
            for field in [
                "id",
                "key",
                "ascii",
                "null_terminated_hex",
                "byte_length_with_null",
            ] {
                assert_eq!(entry[field], v01_entries[idx][field]);
            }
        } else {
            assert_eq!(entry["compatibility_tier"].as_str(), Some("v0.2_additive"));
        }
        raw_domains.push(raw);
    }
    for (i, a) in raw_domains.iter().enumerate() {
        for (j, b) in raw_domains.iter().enumerate() {
            if i != j {
                assert!(!b.starts_with(a), "9 domínios devem ser livres de prefixo");
            }
        }
    }

    // 4. Framing normativo resolvido via framing_ref preservando ARKHE:HARDWARE:SIG:V1 legado
    let framing = resolve_json_pointer(&profile, binding["framing_ref"].as_str().unwrap());
    assert_eq!(
        framing["magic_ascii"].as_str(),
        Some("ARKHE:HARDWARE:SIGNATURE:V1")
    );
    assert_eq!(
        framing["magic_null_terminated_hex"].as_str(),
        Some(hex::encode(NORMATIVE_SIG_MAGIC_NULL_TERMINATED).as_str())
    );
    assert_eq!(
        framing["magic_bytes"].as_u64(),
        Some(NORMATIVE_SIG_MAGIC_NULL_TERMINATED.len() as u64)
    );
    assert_eq!(
        profile["hardware_signature_envelope"]["signing_input_framing"]["magic_ascii"].as_str(),
        Some("ARKHE:HARDWARE:SIG:V1")
    );
    let domains = framing["domains"].as_array().expect("normative domains");
    assert_eq!(domains.len(), 9);

    // 5. Invariantes e códigos de erro resolvidos via ponteiros SSOT
    let can_invs = resolve_json_pointer(&profile, binding["invariants_ref"].as_str().unwrap())
        .as_array()
        .expect("invariants");
    assert_eq!(can_invs.len(), 14);
    for (idx, inv) in can_invs.iter().enumerate() {
        let expected_id = format!("CAN-I{:02}", idx + 1);
        assert_eq!(inv["id"].as_str(), Some(expected_id.as_str()));
    }

    let can_errors = resolve_json_pointer(&profile, binding["error_codes_ref"].as_str().unwrap())
        .as_array()
        .expect("error_codes");
    assert_eq!(can_errors.len(), 27);
    for (idx, err) in can_errors.iter().enumerate() {
        let expected_code = format!("CAN-E{:03}", idx + 1);
        assert_eq!(err["code"].as_str(), Some(expected_code.as_str()));
    }

    // 6. Travas epistêmicas herdadas
    let locks = &binding["epistemic_locks_inherited"];
    assert_eq!(locks["IMPLEMENTATION"].as_str(), Some("NOT_AUTHORIZED"));
    assert_eq!(locks["FIXTURE_GENERATION"].as_str(), Some("NOT_AUTHORIZED"));
    assert_eq!(locks["FABRICATION"].as_str(), Some("NOT_AUTHORIZED"));
    assert_eq!(locks["FREEZE"].as_str(), Some("NOT_AUTHORIZED"));
    assert_eq!(locks["authority_eligible"].as_bool(), Some(false));

    // 7. Validação comportamental em runtime: inteiros negativos seguros (v0.2) vs v0.1
    let signed_payload =
        br#"{"min_safe":-9007199254740991,"neg_one":-1,"zero":0,"max_safe":9007199254740991}"#;
    let (canon_signed, signed_jcs_sha) =
        canonicalize_hardware_evidence_v02_json(signed_payload).expect("signed safe ints v0.2");
    assert_eq!(
        canon_signed.as_slice(),
        br#"{"max_safe":9007199254740991,"min_safe":-9007199254740991,"neg_one":-1,"zero":0}"#
    );
    let empty_policy = HwArrayPolicy::new();
    let (canon_root_neg, _) = canonicalize_hardware_json(br#"{"neg_one":-1}"#, &empty_policy)
        .expect("raiz aceita inteiro negativo seguro");
    assert_eq!(canon_root_neg.as_slice(), br#"{"neg_one":-1}"#);
    assert_eq!(
        canonicalize_hardware_json(br#"{"neg_zero":-0}"#, &empty_policy).unwrap_err(),
        "REJECTED_NEGATIVE_ZERO"
    );
    for (raw_bad, expected_err) in [
        (&b"{\"x\":-0}"[..], "REJECTED_NEGATIVE_OR_NEG_ZERO"),
        (&b"{\"x\":-01}"[..], "REJECTED_LEADING_ZERO_NUMBER"),
        (&b"{\"x\":+1}"[..], "REJECTED_LEADING_ZERO_NUMBER"),
        (
            &b"{\"x\":-9007199254740992}"[..],
            "REJECTED_INTEGER_OUT_OF_SAFE_RANGE",
        ),
        (
            &b"{\"x\":9007199254740992}"[..],
            "REJECTED_INTEGER_OUT_OF_SAFE_RANGE",
        ),
        (&b"{\"x\":-1.5}"[..], "REJECTED_FLOAT_OR_EXPONENT"),
    ] {
        assert_eq!(
            canonicalize_hardware_evidence_v02_json(raw_bad).unwrap_err(),
            expected_err
        );
    }

    // 8. Validação comportamental em runtime: limites operacionais (prof. 32, 4.096 props, 65.536 itens, 16 MiB)
    let depth_32 = format!("{}{{}}{}", "{\"a\":".repeat(31), "}".repeat(31));
    canonicalize_hardware_evidence_v02_json(depth_32.as_bytes()).expect("depth 32");
    let depth_33 = format!("{}{{}}{}", "{\"a\":".repeat(32), "}".repeat(32));
    assert_eq!(
        canonicalize_hardware_evidence_v02_json(depth_33.as_bytes()).unwrap_err(),
        "REJECTED_MAX_DEPTH_EXCEEDED"
    );

    let props_4096 = format!(
        "{{{}}}",
        (0..4096)
            .map(|i| format!("\"k{i}\":1"))
            .collect::<Vec<_>>()
            .join(",")
    );
    canonicalize_hardware_evidence_v02_json(props_4096.as_bytes()).expect("4096 props");
    let props_4097 = format!(
        "{{{}}}",
        (0..4097)
            .map(|i| format!("\"k{i}\":1"))
            .collect::<Vec<_>>()
            .join(",")
    );
    assert_eq!(
        canonicalize_hardware_evidence_v02_json(props_4097.as_bytes()).unwrap_err(),
        "REJECTED_MAX_OBJECT_PROPERTIES_EXCEEDED"
    );

    let items_65536 = format!("{{\"a\":[{}]}}", vec!["0"; 65536].join(","));
    canonicalize_hardware_evidence_v02_json(items_65536.as_bytes()).expect("65536 items");
    let items_65537 = format!("{{\"a\":[{}]}}", vec!["0"; 65537].join(","));
    assert_eq!(
        canonicalize_hardware_evidence_v02_json(items_65537.as_bytes()).unwrap_err(),
        "REJECTED_MAX_ARRAY_ITEMS_EXCEEDED"
    );

    let mut oversize = Vec::with_capacity(EVIDENCE_V02_MAX_PAYLOAD_BYTES + 16);
    oversize.extend_from_slice(br#"{"s":""#);
    oversize.resize(EVIDENCE_V02_MAX_PAYLOAD_BYTES + 8, b'a');
    oversize.extend_from_slice(br#""}"#);
    assert_eq!(
        canonicalize_hardware_evidence_v02_json(&oversize).unwrap_err(),
        "REJECTED_MAX_PAYLOAD_BYTES_EXCEEDED"
    );

    // 9. Validação comportamental em runtime: 9 domínios distintos + framing normativo ARKHE:HARDWARE:SIGNATURE:V1 + Ed25519
    let mut distinct_9 = BTreeSet::new();
    for (_, dom_ascii) in EXPECTED_V02_DOMAINS {
        let d_hex = compute_hardware_v02_domain_digest(dom_ascii, &canon_signed)
            .expect("v0.2 domain digest");
        assert_ne!(d_hex, signed_jcs_sha);
        distinct_9.insert(d_hex);
    }
    assert_eq!(distinct_9.len(), 9);

    let doc_digest = compute_document_digest(&canon_signed);
    let pre_norm = build_normative_ed25519_preimage(
        "EVIDENCE_EVENT",
        "ARKHE-HARDWARE-EVIDENCE-SCHEMA-v0.2",
        "0.2.0",
        &doc_digest,
        Some("EVIDENCE_EVENT"),
    )
    .expect("normative SIGNATURE:V1 preimage");
    assert!(pre_norm.starts_with(NORMATIVE_SIG_MAGIC_NULL_TERMINATED));

    let (pk, sig) = sign_ed25519_preimage(&[0x77u8; 32], &pre_norm);
    verify_hardware_ed25519(&pk, &pre_norm, &sig).expect("Ed25519 SIGNATURE:V1 verify");

    assert_eq!(
        build_normative_ed25519_preimage(
            "PARTNER_SUBMISSION",
            "ARKHE-HARDWARE-EVIDENCE-SCHEMA-v0.2",
            "0.2.0",
            &doc_digest,
            Some("EVIDENCE_EVENT"),
        )
        .unwrap_err(),
        "REJECTED_DIGEST_DOMAIN_CONFUSION"
    );
}
